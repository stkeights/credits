// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! Splitting a packet larger than one datagram into fragments and reassembling it, with 3-tier
//! priority isolation (`Committee` / `Established` / `Unauthenticated`) and per-subnet fairness
//! (`[S3-07]`, `[S3-12]`, `[E-04]`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: The frozen pure `XQF2`/`XQF3` fragment wire codec, replay window, and
//!   address helpers live in `xcr_wire_protocol::transport_frame` and are re-exported/delegated here.
//!
//! Every `XQF2` fragment carries two return-routability cookies ([`StatelessCookieGuard`]):
//! the one the receiver handed the sender (the *echo*), and the sender's own cookie for the
//! receiver (the *return* cookie), which lets the receiver's fragmented answers through the
//! sender's check in turn. A receiver keeps reassembly state for a sender that is not an
//! authenticated peer only once that sender has echoed a valid cookie, which a sender with a
//! forged source address never sees.
//!
//! [`StatelessCookieGuard`]: crate::transport::StatelessCookieGuard

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::kademlia_table::{SubnetBucket, subnet_bucket};

pub use xcr_wire_protocol::MAX_FRAGMENTED_PACKET_BYTES;
pub use xcr_wire_protocol::transport_frame::MAX_FRAGMENTED_XQ02_PACKET_BYTES;
pub(crate) use xcr_wire_protocol::transport_frame::{
    FRAG_AUTH_MAGIC, FRAG_MAGIC, FragReplayWindow, FragmentCookies, FragmentHeader,
    MAX_PENDING_PER_PEER, fragment_message_id, is_unicast_peer, verify_authenticated_fragment,
};
#[cfg(test)]
pub(crate) use xcr_wire_protocol::transport_frame::{
    FRAG_CHUNK_BYTES, FRAG_HEADER_LEN, MAX_FRAGMENTS,
};
pub use xcr_wire_protocol::transport_frame::{
    MAX_DATAGRAM_BYTES, ParsedFragment, can_dial, can_dial_from, can_dial_mode,
    canonical_peer_addr, encode_xqf2_fragment, encode_xqf3_fragment, parse_fragment,
    wire_peer_addr,
};

// Compile-time guard ensuring the unified 4 MiB transport packet ceiling (`[E-04]`) is active so
// full 64-validator `SLH-DSA-256s` committee seals (`~2.36 MiB`) reassemble cleanly.
const _: () = assert!(MAX_FRAGMENTED_PACKET_BYTES >= 4 * 1024 * 1024);

/// Dedicated reserved reassembly slot cap for active consensus committee members (`1,024`
/// assemblies; completely isolated from established & unauthenticated traffic, `[S3-07]`).
pub const MAX_COMMITTEE_REASSEMBLIES: usize = 1_024;
/// Dedicated reserved buffered chunk byte budget (`16 MiB`) for active committee members — can
/// NEVER be evicted by non-committee Sybils or unauthenticated floods (`[S3-07]`).
pub const MAX_COMMITTEE_REASSEMBLY_BYTES: usize = 16 * 1024 * 1024;

/// Scaled in-flight reassembly slot cap for established non-committee peers (`2,048` assemblies).
pub const MAX_KNOWN_PEER_REASSEMBLIES: usize = 2_048;
/// Global buffered chunk byte budget (`16 MiB`) across all established non-committee peer
/// in-flight assemblies (`[S3-07]`).
pub const MAX_KNOWN_REASSEMBLY_BYTES: usize = 16 * 1024 * 1024;

/// Scaled in-flight reassembly slot cap for unauthenticated cookie-verified handshakes (`1,024`,
/// eliminating the legacy 65-IP kill switch at `64`, `[S3-07]`).
pub const MAX_UNKNOWN_PEER_REASSEMBLIES: usize = 1_024;
/// Global buffered chunk byte budget (`4 MiB`) across unauthenticated cookie-verified assemblies.
pub const MAX_UNKNOWN_REASSEMBLY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum concurrent unauthenticated in-flight assemblies admitted from any single non-loopback
/// `/24` IPv4 or `/56` IPv6 subnet (`[S3-07]`, `[S3-12]`).
pub const MAX_UNKNOWN_REASSEMBLIES_PER_SUBNET: usize = 4;
/// Maximum concurrent unauthenticated in-flight assemblies admitted from any single non-loopback
/// canonical IP address across all UDP source ports (`10 F-03`).
pub const MAX_UNKNOWN_REASSEMBLIES_PER_IP: usize = 2;

/// Fixed heap accounting overhead charged per open [`Reassembly`] entry (`10 F-03`).
const REASSEMBLY_ENTRY_OVERHEAD_BYTES: usize = 128;
/// Fixed heap accounting overhead charged per buffered fragment chunk inside `BTreeMap` (`10 F-03`).
const REASSEMBLY_CHUNK_OVERHEAD_BYTES: usize = 64;

#[cfg(test)]
pub(crate) const MAX_PENDING_REASSEMBLIES: usize = MAX_UNKNOWN_PEER_REASSEMBLIES;
pub(crate) const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
const REASSEMBLY_SWEEP_INTERVAL: Duration = Duration::from_millis(250);

/// Isolation tier selecting which dedicated memory/slot pool a fragment reassembly occupies
/// (`[S3-07]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReassemblyTier {
    /// Active BFT committee validator session (`16 MiB` / `1,024` reserved slots).
    Committee,
    /// Authenticated non-committee peer session (`16 MiB` / `2,048` slots).
    Established,
    /// Unauthenticated cookie-verified handshake / RPC (`4 MiB` / `1,024` slots, `<= 4` per subnet).
    Unauthenticated,
}

/// Splits an encoded packet into `XQF3` session-authenticated fragment datagrams (`NODE-04`).
pub(crate) fn fragment_packet_authenticated(
    message_id: u64,
    frag_key: &[u8; 32],
    packet: &[u8],
) -> io::Result<Vec<Vec<u8>>> {
    xcr_wire_protocol::transport_frame::fragment_packet_authenticated(message_id, frag_key, packet)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
}

/// Splits an encoded packet into `XQF2` fragment datagrams (one datagram, unchanged, if it fits).
pub(crate) fn fragment_packet(
    message_id: u64,
    cookies: FragmentCookies,
    packet: &[u8],
) -> io::Result<Vec<Vec<u8>>> {
    xcr_wire_protocol::transport_frame::fragment_packet(message_id, cookies, packet)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
}

/// `socket.send_to(buf, peer)`, with `peer` written for the socket's address family.
pub(crate) fn send_to_peer(
    socket: &UdpSocket,
    socket_is_ipv6: bool,
    buf: &[u8],
    peer: SocketAddr,
) -> io::Result<usize> {
    socket.send_to(buf, wire_peer_addr(socket_is_ipv6, peer))
}

/// Sends `packet` to `peer` using caller-supplied per-peer `message_id`, fragmenting as `XQF3`
/// when it exceeds [`MAX_DATAGRAM_BYTES`] (`NODE-04`, `10 F-02`).
pub(crate) fn send_packet_authenticated_with_id(
    socket: &UdpSocket,
    socket_is_ipv6: bool,
    message_id: u64,
    packet: &[u8],
    peer: SocketAddr,
    frag_key: &[u8; 32],
) -> io::Result<()> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        send_to_peer(socket, socket_is_ipv6, packet, peer)?;
        return Ok(());
    }
    for datagram in fragment_packet_authenticated(message_id, frag_key, packet)? {
        send_to_peer(socket, socket_is_ipv6, &datagram, peer)?;
    }
    Ok(())
}

/// Sends `packet` to `peer` using caller-supplied per-peer `message_id`, fragmenting as `XQF2`
/// when it exceeds [`MAX_DATAGRAM_BYTES`] (`10 F-02`).
pub(crate) fn send_packet_with_id(
    socket: &UdpSocket,
    socket_is_ipv6: bool,
    message_id: u64,
    packet: &[u8],
    peer: SocketAddr,
    cookies: FragmentCookies,
) -> io::Result<()> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        send_to_peer(socket, socket_is_ipv6, packet, peer)?;
        return Ok(());
    }
    for datagram in fragment_packet(message_id, cookies, packet)? {
        send_to_peer(socket, socket_is_ipv6, &datagram, peer)?;
    }
    Ok(())
}

pub(crate) struct Reassembly {
    /// Sparse chunk map (`index -> chunk`) avoiding eager `vec![None; count]` heap amplification
    /// when an attacker sends a single 1-byte final fragment with `count = MAX_FRAGMENTS` (`10 F-03`).
    pub(super) parts: BTreeMap<u16, Vec<u8>>,
    pub(super) expected_count: u16,
    /// `true` iff this reassembly was initiated by an authenticated `XQF3` fragment; strictly
    /// isolates `XQF2` vs `XQF3` so unauthenticated fragments can never contaminate `XQF3` buffers.
    pub(super) is_authenticated: bool,
    /// Key epoch that authenticated this `XQF3` entry (`0` for unauthenticated `XQF2`), isolating
    /// in-flight `prev_frag_rx_key` reassemblies from post-rekey `frag_rx_key` reassemblies (`MD-12`).
    pub(super) auth_key_epoch: u64,
    pub(super) payload_bytes: usize,
    /// Total memory budget charged for this assembly (entry overhead + per-chunk overhead + payload).
    pub(super) stored_bytes: usize,
    pub(super) started: Instant,
}

#[derive(Default)]
pub(super) struct PoolMeta {
    per_peer: HashMap<SocketAddr, VecDeque<u64>>,
    per_ip: HashMap<IpAddr, VecDeque<(SocketAddr, u64)>>,
    per_subnet: HashMap<SubnetBucket, VecDeque<(SocketAddr, u64)>>,
    expiry_queue: VecDeque<(Instant, SocketAddr, u64)>,
    total_bytes: usize,
    last_sweep: Option<Instant>,
    evict_rng: u64,
}

impl PoolMeta {
    fn next_rand(&mut self) -> u64 {
        if self.evict_rng == 0 {
            let mut b = [0u8; 8];
            xcr_crypto::os_random_fill(&mut b);
            self.evict_rng = u64::from_le_bytes(b) | 1;
        }
        let mut s = self.evict_rng;
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        self.evict_rng = s;
        s.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

/// Bounded, priority-isolated 3-pool reassembler of `XQF2`/`XQF3` fragments keyed by
/// `(sender, message id)` (`[S3-07]`):
/// 1. **`Committee` pool:** dedicated `1,024` slots / `16 MiB` — can NEVER be evicted by
///    non-committee or unauthenticated traffic.
/// 2. **`Established` pool (`known_pending`):** `2,048` slots / `16 MiB` for authenticated peers.
/// 3. **`Unauthenticated` pool (`unknown_pending`):** `1,024` slots / `4 MiB` with strict
///    `<= 4` per `/24` IPv4 / `/56` IPv6 subnet cap and per-subnet fair random/LRU eviction.
#[derive(Default)]
pub(crate) struct Reassembler {
    pub(super) committee_pending: HashMap<(SocketAddr, u64), Reassembly>,
    pub(super) known_pending: HashMap<(SocketAddr, u64), Reassembly>,
    pub(super) unknown_pending: HashMap<(SocketAddr, u64), Reassembly>,
    committee_meta: PoolMeta,
    known_meta: PoolMeta,
    unknown_meta: PoolMeta,
    /// Authenticated `(peer, message_id, auth_key_epoch)` entries expired during ANY `absorb_tiered`
    /// call (including unauthenticated `XQF2` arrivals!) so `S4-14` `FragReplayWindow` recording
    /// can NEVER be bypassed (`MD-12`).
    pending_expired_auth: Vec<(SocketAddr, u64, u64)>,
}

impl Reassembler {
    /// Backwards-compatible wrapper routing `is_known_peer == true` to
    /// [`ReassemblyTier::Established`] and `false` to [`ReassemblyTier::Unauthenticated`].
    #[cfg(test)]
    pub(super) fn absorb(
        &mut self,
        src: SocketAddr,
        is_known_peer: bool,
        datagram: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let tier = if is_known_peer {
            ReassemblyTier::Established
        } else {
            ReassemblyTier::Unauthenticated
        };
        self.absorb_tiered(src, tier, datagram, now)
    }

    /// Absorbs one fragment datagram into its strictly isolated [`ReassemblyTier`] pool; returns
    /// the reassembled packet once its final fragment arrives.
    pub(super) fn absorb_tiered(
        &mut self,
        src: SocketAddr,
        tier: ReassemblyTier,
        datagram: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        self.absorb_tiered_with_epoch(src, tier, datagram, 0, now)
    }

    /// Absorbs one fragment datagram bound to `auth_key_epoch` (`0` for unauthenticated `XQF2`)
    /// into its strictly isolated [`ReassemblyTier`] pool, ALWAYS recording any expired
    /// authenticated `XQF3` entries into `self.pending_expired_auth` even when the triggering
    /// datagram is an unauthenticated `XQF2` frame (`MD-12`).
    pub(super) fn absorb_tiered_with_epoch(
        &mut self,
        src: SocketAddr,
        tier: ReassemblyTier,
        datagram: &[u8],
        auth_key_epoch: u64,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let parsed = parse_fragment(datagram)?;
        if parsed.is_authenticated && tier == ReassemblyTier::Unauthenticated {
            return None;
        }
        let src = canonical_peer_addr(src);
        let message_id = parsed.message_id;
        let index = parsed.index;
        let count = parsed.count;
        let chunk = parsed.chunk;
        let is_authenticated = parsed.is_authenticated;

        // O(1) amortized head-expiry of timed-out entries on all 3 isolated pools: ALWAYS record
        // expired authenticated `XQF3` entries into `self.pending_expired_auth` (`MD-12`)!
        Self::expire_stale_collecting(
            &mut self.committee_pending,
            &mut self.committee_meta,
            now,
            Some(&mut self.pending_expired_auth),
        );
        Self::expire_stale_collecting(
            &mut self.known_pending,
            &mut self.known_meta,
            now,
            Some(&mut self.pending_expired_auth),
        );
        Self::expire_stale(&mut self.unknown_pending, &mut self.unknown_meta, now);

        let key = (src, message_id);
        // Strictly honor caller-selected tier — never cross-lookup across pools so unauthenticated
        // `XQF2` fragments in `unknown_pending` can never contaminate or hijack authenticated
        // `XQF3` assemblies in `committee_pending` / `known_pending` (or vice versa).
        let (pool, meta, pool_cap, byte_budget, ip_cap, subnet_cap) = match tier {
            ReassemblyTier::Committee => (
                &mut self.committee_pending,
                &mut self.committee_meta,
                MAX_COMMITTEE_REASSEMBLIES,
                MAX_COMMITTEE_REASSEMBLY_BYTES,
                None,
                None,
            ),
            ReassemblyTier::Established => (
                &mut self.known_pending,
                &mut self.known_meta,
                MAX_KNOWN_PEER_REASSEMBLIES,
                MAX_KNOWN_REASSEMBLY_BYTES,
                None,
                None,
            ),
            ReassemblyTier::Unauthenticated => (
                &mut self.unknown_pending,
                &mut self.unknown_meta,
                MAX_UNKNOWN_PEER_REASSEMBLIES,
                MAX_UNKNOWN_REASSEMBLY_BYTES,
                Some(MAX_UNKNOWN_REASSEMBLIES_PER_IP),
                Some(MAX_UNKNOWN_REASSEMBLIES_PER_SUBNET),
            ),
        };

        let chunk_cost = REASSEMBLY_CHUNK_OVERHEAD_BYTES.saturating_add(chunk.len());
        if !pool.contains_key(&key) {
            let new_entry_cost = REASSEMBLY_ENTRY_OVERHEAD_BYTES.saturating_add(chunk_cost);
            Self::make_room_for_new(
                pool,
                meta,
                src,
                new_entry_cost,
                pool_cap,
                byte_budget,
                ip_cap,
                subnet_cap,
            );
            if pool.len() >= pool_cap
                || meta.total_bytes.saturating_add(new_entry_cost) > byte_budget
            {
                return None;
            }
            pool.insert(
                key,
                Reassembly {
                    parts: BTreeMap::new(),
                    expected_count: count,
                    is_authenticated,
                    auth_key_epoch,
                    payload_bytes: 0,
                    stored_bytes: REASSEMBLY_ENTRY_OVERHEAD_BYTES,
                    started: now,
                },
            );
            meta.total_bytes = meta
                .total_bytes
                .saturating_add(REASSEMBLY_ENTRY_OVERHEAD_BYTES);
            meta.per_peer.entry(src).or_default().push_back(message_id);
            let sb = subnet_bucket(&src.ip());
            if sb != SubnetBucket::Loopback {
                meta.per_ip.entry(src.ip()).or_default().push_back(key);
                meta.per_subnet.entry(sb).or_default().push_back(key);
            }
            meta.expiry_queue.push_back((now, src, message_id));
        }

        let need_insert = {
            let entry = pool.get(&key)?;
            if entry.expected_count != count
                || entry.is_authenticated != is_authenticated
                || entry.auth_key_epoch != auth_key_epoch
            {
                return None;
            }
            !entry.parts.contains_key(&index)
        };

        if need_insert {
            if meta.total_bytes.saturating_add(chunk_cost) > byte_budget {
                Self::free_bytes_excluding(
                    pool,
                    meta,
                    key,
                    chunk_cost,
                    byte_budget,
                    subnet_cap.is_some(),
                );
                if meta.total_bytes.saturating_add(chunk_cost) > byte_budget {
                    return None;
                }
            }
            let entry = pool.get_mut(&key)?;
            entry.parts.insert(index, chunk.to_vec());
            entry.payload_bytes = entry.payload_bytes.saturating_add(chunk.len());
            entry.stored_bytes = entry.stored_bytes.saturating_add(chunk_cost);
            meta.total_bytes = meta.total_bytes.saturating_add(chunk_cost);
            if entry.parts.len() < usize::from(count) {
                return None;
            }
        } else {
            let entry = pool.get(&key)?;
            if entry.parts.len() < usize::from(count) {
                return None;
            }
        }

        let done = Self::remove_entry(pool, meta, key)?;
        let mut packet = Vec::with_capacity(done.payload_bytes);
        for (_, part) in done.parts {
            packet.extend_from_slice(&part);
        }
        Some(packet)
    }

    /// Returns `true` iff `(src, message_id)` is currently an active, unexpired in-progress
    /// authenticated `XQF3` reassembly entry in `tier` (`S4-14`).
    #[cfg(test)]
    pub(super) fn has_active_authenticated(
        &self,
        src: SocketAddr,
        tier: ReassemblyTier,
        message_id: u64,
        now: Instant,
    ) -> bool {
        let key = (canonical_peer_addr(src), message_id);
        let pool = match tier {
            ReassemblyTier::Committee => &self.committee_pending,
            ReassemblyTier::Established => &self.known_pending,
            ReassemblyTier::Unauthenticated => return false,
        };
        pool.get(&key).is_some_and(|entry| {
            entry.is_authenticated
                && now.saturating_duration_since(entry.started) < REASSEMBLY_TIMEOUT
        })
    }

    /// Returns `true` iff `(src, message_id)` is currently an active, unexpired in-progress
    /// authenticated `XQF3` reassembly entry for `auth_key_epoch` in `tier` (`S4-14`, `MD-12`).
    pub(super) fn has_active_authenticated_for_epoch(
        &self,
        src: SocketAddr,
        tier: ReassemblyTier,
        message_id: u64,
        auth_key_epoch: u64,
        now: Instant,
    ) -> bool {
        let key = (canonical_peer_addr(src), message_id);
        let pool = match tier {
            ReassemblyTier::Committee => &self.committee_pending,
            ReassemblyTier::Established => &self.known_pending,
            ReassemblyTier::Unauthenticated => return false,
        };
        pool.get(&key).is_some_and(|entry| {
            entry.is_authenticated
                && entry.auth_key_epoch == auth_key_epoch
                && now.saturating_duration_since(entry.started) < REASSEMBLY_TIMEOUT
        })
    }

    /// Expires timed-out entries across the authenticated (`Committee` and `Established`) pools
    /// AND drains any previously buffered expired entries recorded during `XQF2` arrivals,
    /// returning every expired `(peer, message_id, auth_key_epoch)` so callers can mark them
    /// replayed in [`FragReplayWindow`] (`S4-14`, `MD-12`).
    pub(super) fn expire_stale_authenticated(
        &mut self,
        now: Instant,
    ) -> Vec<(SocketAddr, u64, u64)> {
        let mut expired = std::mem::take(&mut self.pending_expired_auth);
        Self::expire_stale_collecting(
            &mut self.committee_pending,
            &mut self.committee_meta,
            now,
            Some(&mut expired),
        );
        Self::expire_stale_collecting(
            &mut self.known_pending,
            &mut self.known_meta,
            now,
            Some(&mut expired),
        );
        expired
    }

    /// Removes all in-flight committee, established-peer, and unauthenticated assemblies for `peer`.
    pub(super) fn remove_peer(&mut self, peer: SocketAddr) {
        let peer = canonical_peer_addr(peer);
        self.pending_expired_auth.retain(|&(p, _, _)| p != peer);
        Self::remove_peer_from_pool(&mut self.committee_pending, &mut self.committee_meta, peer);
        Self::remove_peer_from_pool(&mut self.known_pending, &mut self.known_meta, peer);
        Self::remove_peer_from_pool(&mut self.unknown_pending, &mut self.unknown_meta, peer);
    }

    fn remove_peer_from_pool(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        meta: &mut PoolMeta,
        peer: SocketAddr,
    ) {
        if let Some(ids) = meta.per_peer.remove(&peer) {
            let sb = subnet_bucket(&peer.ip());
            for msg_id in ids {
                if let Some(removed) = pool.remove(&(peer, msg_id)) {
                    meta.total_bytes = meta.total_bytes.saturating_sub(removed.stored_bytes);
                }
                if sb != SubnetBucket::Loopback {
                    if let Some(iq) = meta.per_ip.get_mut(&peer.ip()) {
                        iq.retain(|&k| k != (peer, msg_id));
                        if iq.is_empty() {
                            meta.per_ip.remove(&peer.ip());
                        }
                    }
                    if let Some(sq) = meta.per_subnet.get_mut(&sb) {
                        sq.retain(|&k| k != (peer, msg_id));
                        if sq.is_empty() {
                            meta.per_subnet.remove(&sb);
                        }
                    }
                }
            }
        }
    }

    fn remove_entry(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        meta: &mut PoolMeta,
        key: (SocketAddr, u64),
    ) -> Option<Reassembly> {
        let removed = pool.remove(&key)?;
        meta.total_bytes = meta.total_bytes.saturating_sub(removed.stored_bytes);
        if let Some(queue) = meta.per_peer.get_mut(&key.0) {
            if let Some(pos) = queue.iter().position(|&id| id == key.1) {
                queue.remove(pos);
            }
            if queue.is_empty() {
                meta.per_peer.remove(&key.0);
            }
        }
        let sb = subnet_bucket(&key.0.ip());
        if sb != SubnetBucket::Loopback {
            if let Some(iqueue) = meta.per_ip.get_mut(&key.0.ip()) {
                if let Some(pos) = iqueue.iter().position(|&k| k == key) {
                    iqueue.remove(pos);
                }
                if iqueue.is_empty() {
                    meta.per_ip.remove(&key.0.ip());
                }
            }
            if let Some(squeue) = meta.per_subnet.get_mut(&sb) {
                if let Some(pos) = squeue.iter().position(|&k| k == key) {
                    squeue.remove(pos);
                }
                if squeue.is_empty() {
                    meta.per_subnet.remove(&sb);
                }
            }
        }
        Some(removed)
    }

    fn expire_stale(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        meta: &mut PoolMeta,
        now: Instant,
    ) {
        Self::expire_stale_collecting(pool, meta, now, None);
    }

    fn expire_stale_collecting(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        meta: &mut PoolMeta,
        now: Instant,
        mut expired_auth: Option<&mut Vec<(SocketAddr, u64, u64)>>,
    ) {
        while let Some(&(started, src, msg_id)) = meta.expiry_queue.front() {
            if now.saturating_duration_since(started) < REASSEMBLY_TIMEOUT {
                break;
            }
            meta.expiry_queue.pop_front();
            if pool
                .get(&(src, msg_id))
                .is_some_and(|r| r.started == started)
                && let Some(removed) = Self::remove_entry(pool, meta, (src, msg_id))
                && removed.is_authenticated
                && let Some(out) = expired_auth.as_deref_mut()
            {
                out.push((src, msg_id, removed.auth_key_epoch));
            }
        }
        let needs_compact = meta.expiry_queue.len()
            > pool.len().saturating_mul(4).saturating_add(128)
            || (meta
                .last_sweep
                .is_some_and(|t| now.saturating_duration_since(t) >= REASSEMBLY_SWEEP_INTERVAL)
                && meta.expiry_queue.len() > pool.len().saturating_mul(2).saturating_add(32));
        if needs_compact {
            meta.expiry_queue.retain(|&(started, src, msg_id)| {
                pool.get(&(src, msg_id))
                    .is_some_and(|r| r.started == started)
            });
            meta.last_sweep = Some(now);
        } else if meta.last_sweep.is_none() {
            meta.last_sweep = Some(now);
        }
    }

    fn evict_one_fair(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        meta: &mut PoolMeta,
        exclude: Option<(SocketAddr, u64)>,
        subnet_fair_random: bool,
    ) -> bool {
        // 1. Per-peer fairness: if any peer holds > 1 in-flight assembly, evict the oldest from
        //    the peer holding the most so single-assembly peers aren't thrashed.
        let heavy_victim = meta
            .per_peer
            .iter()
            .filter_map(|(&peer, ids)| {
                if ids.len() <= 1 {
                    return None;
                }
                let victim_id = ids
                    .iter()
                    .copied()
                    .find(|&id| exclude != Some((peer, id)))?;
                let started = pool.get(&(peer, victim_id))?.started;
                Some((ids.len(), std::cmp::Reverse(started), (peer, victim_id)))
            })
            .max_by_key(|&(cnt, rev_started, _)| (cnt, rev_started))
            .map(|(_, _, key)| key);

        if let Some(victim) = heavy_victim {
            return Self::remove_entry(pool, meta, victim).is_some();
        }

        // 2. Per-IP & per-subnet fairness on unauthenticated pool (`10 F-03`, `[S3-07]`): first
        //    evict from the heaviest non-loopback canonical IP holding > 1 assembly across ports,
        //    then from the heaviest `/24` IPv4 or `/56` IPv6 subnet holding > 1 assembly.
        if subnet_fair_random {
            let heavy_ip_victim = meta
                .per_ip
                .values()
                .filter_map(|keys| {
                    if keys.len() <= 1 {
                        return None;
                    }
                    let victim_key = keys.iter().copied().find(|&k| exclude != Some(k))?;
                    let started = pool.get(&victim_key)?.started;
                    Some((keys.len(), std::cmp::Reverse(started), victim_key))
                })
                .max_by_key(|&(cnt, rev_started, _)| (cnt, rev_started))
                .map(|(_, _, key)| key);
            if let Some(victim) = heavy_ip_victim {
                return Self::remove_entry(pool, meta, victim).is_some();
            }

            let heavy_subnet_victim = meta
                .per_subnet
                .values()
                .filter_map(|keys| {
                    if keys.len() <= 1 {
                        return None;
                    }
                    let victim_key = keys.iter().copied().find(|&k| exclude != Some(k))?;
                    let started = pool.get(&victim_key)?.started;
                    Some((keys.len(), std::cmp::Reverse(started), victim_key))
                })
                .max_by_key(|&(cnt, rev_started, _)| (cnt, rev_started))
                .map(|(_, _, key)| key);
            if let Some(victim) = heavy_subnet_victim {
                return Self::remove_entry(pool, meta, victim).is_some();
            }

            // Randomized selection among a small oldest-window slice so synchronized botnets
            // cannot deterministically flush every honest single-flight handshake via FIFO!
            let mut candidates: Vec<(SocketAddr, u64)> = Vec::with_capacity(16);
            for &(started, src, msg_id) in meta.expiry_queue.iter() {
                let key = (src, msg_id);
                if exclude == Some(key) {
                    continue;
                }
                if pool.get(&key).is_some_and(|r| r.started == started) {
                    candidates.push(key);
                    if candidates.len() >= 16 {
                        break;
                    }
                }
            }
            if !candidates.is_empty() {
                let pick = (meta.next_rand() as usize) % candidates.len();
                if Self::remove_entry(pool, meta, candidates[pick]).is_some() {
                    return true;
                }
            }
        }

        // 3. Otherwise evict the oldest live entry from the FIFO expiry queue.
        let mut skipped: Vec<(Instant, SocketAddr, u64)> = Vec::new();
        let mut evicted = false;
        while let Some((started, src, msg_id)) = meta.expiry_queue.pop_front() {
            let key = (src, msg_id);
            if !pool.get(&key).is_some_and(|r| r.started == started) {
                continue;
            }
            if exclude == Some(key) {
                skipped.push((started, src, msg_id));
                continue;
            }
            if Self::remove_entry(pool, meta, key).is_some() {
                evicted = true;
                break;
            }
        }
        for item in skipped.into_iter().rev() {
            meta.expiry_queue.push_front(item);
        }
        if evicted {
            return true;
        }

        // 4. Fallback if expiry_queue was empty while pool still held an entry.
        if let Some(key) = pool.keys().copied().find(|&k| exclude != Some(k)) {
            return Self::remove_entry(pool, meta, key).is_some();
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn make_room_for_new(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        meta: &mut PoolMeta,
        src: SocketAddr,
        incoming_bytes: usize,
        pool_cap: usize,
        byte_budget: usize,
        ip_cap: Option<usize>,
        subnet_cap: Option<usize>,
    ) {
        // 1. Enforce strict per-peer quota (`<= MAX_PENDING_PER_PEER = 8`) by evicting only
        //    `src`'s own oldest incomplete assembly.
        while meta
            .per_peer
            .get(&src)
            .is_some_and(|q| q.len() >= MAX_PENDING_PER_PEER)
        {
            let Some(oldest_id) = meta.per_peer.get(&src).and_then(|q| q.front().copied()) else {
                break;
            };
            if Self::remove_entry(pool, meta, (src, oldest_id)).is_none()
                && let Some(q) = meta.per_peer.get_mut(&src)
            {
                q.pop_front();
            }
        }

        // 2. Enforce strict per-canonical-IP quota on unauthenticated pool (`<= 2` across all UDP
        //    source ports, loopback exempt) so port-spraying from a single IP cannot crowd out
        //    other hosts in the same subnet or global pool (`10 F-03`).
        let sb = subnet_bucket(&src.ip());
        if let Some(cap) = ip_cap
            && sb != SubnetBucket::Loopback
        {
            let ip = src.ip();
            while meta.per_ip.get(&ip).is_some_and(|q| q.len() >= cap) {
                let Some(oldest_key) = meta.per_ip.get(&ip).and_then(|q| q.front().copied()) else {
                    break;
                };
                if Self::remove_entry(pool, meta, oldest_key).is_none()
                    && let Some(q) = meta.per_ip.get_mut(&ip)
                {
                    q.pop_front();
                }
            }
        }

        // 3. Enforce strict per-subnet quota on unauthenticated pool (`<= 4` per `/24` IPv4 or
        //    `/56` IPv6, loopback exempt) by evicting ONLY from the same subnet (`[S3-07]`).
        if let Some(cap) = subnet_cap
            && sb != SubnetBucket::Loopback
        {
            while meta.per_subnet.get(&sb).is_some_and(|q| q.len() >= cap) {
                let Some(oldest_key) = meta.per_subnet.get(&sb).and_then(|q| q.front().copied())
                else {
                    break;
                };
                if Self::remove_entry(pool, meta, oldest_key).is_none()
                    && let Some(q) = meta.per_subnet.get_mut(&sb)
                {
                    q.pop_front();
                }
            }
        }

        // 3. Enforce global slot cap and global byte budget with per-peer & per-subnet fairness.
        while !pool.is_empty()
            && (pool.len() >= pool_cap
                || meta.total_bytes.saturating_add(incoming_bytes) > byte_budget)
        {
            if !Self::evict_one_fair(pool, meta, None, subnet_cap.is_some()) {
                break;
            }
        }
    }

    fn free_bytes_excluding(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        meta: &mut PoolMeta,
        keep: (SocketAddr, u64),
        incoming_bytes: usize,
        byte_budget: usize,
        subnet_fair_random: bool,
    ) {
        while meta.total_bytes.saturating_add(incoming_bytes) > byte_budget {
            if !Self::evict_one_fair(pool, meta, Some(keep), subnet_fair_random) {
                break;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        self.committee_pending.len() + self.known_pending.len() + self.unknown_pending.len()
    }

    #[cfg(test)]
    pub(crate) fn pending_committee_count(&self) -> usize {
        self.committee_pending.len()
    }

    #[cfg(test)]
    pub(crate) fn total_committee_bytes(&self) -> usize {
        self.committee_meta.total_bytes
    }

    #[cfg(test)]
    pub(crate) fn total_known_bytes(&self) -> usize {
        self.known_meta.total_bytes
    }

    #[cfg(test)]
    pub(crate) fn total_unknown_bytes(&self) -> usize {
        self.unknown_meta.total_bytes
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        self.committee_pending.clear();
        self.known_pending.clear();
        self.unknown_pending.clear();
        self.committee_meta = PoolMeta::default();
        self.known_meta = PoolMeta::default();
        self.unknown_meta = PoolMeta::default();
    }
}

#[cfg(test)]
mod dial_tests {
    use super::{can_dial, can_dial_from, can_dial_mode, canonical_peer_addr};
    use std::net::SocketAddr;

    /// No socket: an IPv4-mapped peer has one IPv4 address, unspecified/multicast addresses are
    /// refused for all families, and IPv4 vs specific-IPv6 vs unspecified `[::]` dual-stack
    /// sockets enforce distinct peer-family rules (`CLAIM-SAFE-07`).
    #[test]
    fn canonical_peer_addr_and_can_dial_refuse_unspecified_and_multicast() {
        let v4: SocketAddr = "203.0.113.7:9400".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:203.0.113.7]:9400".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::7]:9400".parse().unwrap();
        let loopback_v6: SocketAddr = "[::1]:9400".parse().unwrap();
        assert_eq!(canonical_peer_addr(mapped), v4);
        assert_eq!(canonical_peer_addr(v4), v4);
        assert_eq!(canonical_peer_addr(v6), v6);
        assert_eq!(canonical_peer_addr(loopback_v6), loopback_v6);

        let unspecified_v6: SocketAddr = "[::]:9400".parse().unwrap();
        let multicast_v6: SocketAddr = "[ff02::1]:9400".parse().unwrap();
        let unspecified_v4: SocketAddr = "0.0.0.0:9400".parse().unwrap();
        let multicast_v4: SocketAddr = "239.255.88.67:9400".parse().unwrap();
        let broadcast_v4: SocketAddr = "255.255.255.255:9400".parse().unwrap();
        let mapped_unspec: SocketAddr = "[::ffff:0.0.0.0]:9400".parse().unwrap();
        let mapped_mcast: SocketAddr = "[::ffff:239.255.88.67]:9400".parse().unwrap();
        assert_eq!(canonical_peer_addr(mapped_unspec), unspecified_v4);
        assert_eq!(
            canonical_peer_addr(mapped_mcast),
            "239.255.88.67:9400".parse().unwrap()
        );

        // Legacy dual-stack vs IPv4 helper.
        assert!(can_dial(true, v4), "a dual-stack socket dials an IPv4 peer");
        assert!(can_dial(true, mapped));
        assert!(can_dial(true, v6));
        assert!(can_dial(true, loopback_v6));
        assert!(can_dial(false, v4));
        assert!(can_dial(false, mapped));
        assert!(!can_dial(false, v6));
        assert!(!can_dial(false, loopback_v6));

        // 1. IPv4-only binds (`127.0.0.1` and `0.0.0.0`): dial ONLY IPv4 (mapped unwrapped).
        for local in [
            "127.0.0.1:9400".parse().unwrap(),
            "0.0.0.0:9400".parse().unwrap(),
        ] {
            assert!(can_dial_from(local, v4), "{local} -> {v4}");
            assert!(can_dial_from(local, mapped), "{local} -> {mapped}");
            assert!(!can_dial_from(local, v6), "{local} -> {v6}");
            assert!(
                !can_dial_from(local, loopback_v6),
                "{local} -> {loopback_v6}"
            );
        }

        // 2. Specific IPv6 binds (`[::1]` and `[2001:db8::1]`): dial ONLY native IPv6, NEVER IPv4.
        for local in [
            "[::1]:9400".parse().unwrap(),
            "[2001:db8::1]:9400".parse().unwrap(),
        ] {
            assert!(!can_dial_from(local, v4), "{local} must not dial IPv4 {v4}");
            assert!(
                !can_dial_from(local, mapped),
                "{local} must not dial mapped IPv4 {mapped}"
            );
            assert!(can_dial_from(local, v6), "{local} -> {v6}");
            assert!(
                can_dial_from(local, loopback_v6),
                "{local} -> {loopback_v6}"
            );
        }
        assert!(!can_dial_mode(true, false, v4));
        assert!(!can_dial_mode(true, false, mapped));
        assert!(can_dial_mode(true, false, v6));
        assert!(can_dial_mode(true, false, loopback_v6));

        // 3. Unspecified IPv6 dual-stack bind (`[::]`): dials BOTH IPv4 and native IPv6.
        let dual_stack: SocketAddr = "[::]:9400".parse().unwrap();
        assert!(can_dial_from(dual_stack, v4));
        assert!(can_dial_from(dual_stack, mapped));
        assert!(can_dial_from(dual_stack, v6));
        assert!(can_dial_from(dual_stack, loopback_v6));

        for peer in [
            unspecified_v6,
            multicast_v6,
            unspecified_v4,
            multicast_v4,
            broadcast_v4,
            mapped_unspec,
            mapped_mcast,
            "127.0.0.1:0".parse().unwrap(),
            "[::1]:0".parse().unwrap(),
        ] {
            assert!(!can_dial(true, peer), "dual-stack socket dialled {peer}");
            assert!(!can_dial(false, peer), "IPv4 socket dialled {peer}");
            assert!(
                !can_dial_from(dual_stack, peer),
                "dual-stack [::] dialled {peer}"
            );
            assert!(
                !can_dial_from(loopback_v6, peer),
                "specific IPv6 [::1] dialled {peer}"
            );
            assert!(
                !can_dial_from("127.0.0.1:9400".parse().unwrap(), peer),
                "IPv4 socket dialled {peer}"
            );
        }
    }
}
