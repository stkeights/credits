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

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::kademlia_table::{SubnetBucket, subnet_bucket};

pub use xcr_wire_protocol::MAX_FRAGMENTED_PACKET_BYTES;
pub(crate) use xcr_wire_protocol::transport_frame::{
    FRAG_AUTH_MAGIC, FRAG_CHUNK_BYTES, FRAG_HEADER_LEN, FRAG_MAGIC, FragReplayWindow,
    FragmentCookies, FragmentHeader, MAX_FRAGMENTS, MAX_PENDING_PER_PEER, fragment_message_id,
    is_unicast_peer, verify_authenticated_fragment,
};
pub use xcr_wire_protocol::transport_frame::{
    MAX_DATAGRAM_BYTES, can_dial, can_dial_from, can_dial_mode, canonical_peer_addr, wire_peer_addr,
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

/// Sends `packet` to `peer`, fragmenting as `XQF3` when `frag_key` is provided (`NODE-04`).
pub(crate) fn send_packet_authenticated(
    socket: &UdpSocket,
    socket_is_ipv6: bool,
    next_fragment_id: &mut u64,
    packet: &[u8],
    peer: SocketAddr,
    frag_key: &[u8; 32],
) -> io::Result<()> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        send_to_peer(socket, socket_is_ipv6, packet, peer)?;
        return Ok(());
    }
    let id = *next_fragment_id;
    *next_fragment_id = id.wrapping_add(1);
    for datagram in fragment_packet_authenticated(id, frag_key, packet)? {
        send_to_peer(socket, socket_is_ipv6, &datagram, peer)?;
    }
    Ok(())
}

/// Sends `packet` to `peer`, fragmenting it first if it exceeds [`MAX_DATAGRAM_BYTES`].
pub(crate) fn send_packet(
    socket: &UdpSocket,
    socket_is_ipv6: bool,
    next_fragment_id: &mut u64,
    packet: &[u8],
    peer: SocketAddr,
    cookies: FragmentCookies,
) -> io::Result<()> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        send_to_peer(socket, socket_is_ipv6, packet, peer)?;
        return Ok(());
    }
    let id = *next_fragment_id;
    *next_fragment_id = id.wrapping_add(1);
    for datagram in fragment_packet(id, cookies, packet)? {
        send_to_peer(socket, socket_is_ipv6, &datagram, peer)?;
    }
    Ok(())
}

pub(crate) struct Reassembly {
    pub(super) parts: Vec<Option<Vec<u8>>>,
    pub(super) received: usize,
    pub(super) stored_bytes: usize,
    pub(super) started: Instant,
}

#[derive(Default)]
pub(super) struct PoolMeta {
    per_peer: HashMap<SocketAddr, VecDeque<u64>>,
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
        if datagram.len() <= FRAG_HEADER_LEN
            || (datagram[0..4] != FRAG_MAGIC && datagram[0..4] != FRAG_AUTH_MAGIC)
        {
            return None;
        }
        let message_id = u64::from_le_bytes(datagram[20..28].try_into().ok()?);
        let index = u16::from_le_bytes(datagram[28..30].try_into().ok()?) as usize;
        let count = u16::from_le_bytes(datagram[30..32].try_into().ok()?) as usize;
        let chunk = &datagram[FRAG_HEADER_LEN..];
        let is_last = index + 1 == count;
        if !(2..=MAX_FRAGMENTS).contains(&count)
            || index >= count
            || chunk.len() > FRAG_CHUNK_BYTES
            || (!is_last && chunk.len() != FRAG_CHUNK_BYTES)
        {
            return None;
        }

        // O(1) amortized head-expiry of timed-out entries on all 3 isolated pools.
        Self::expire_stale(&mut self.committee_pending, &mut self.committee_meta, now);
        Self::expire_stale(&mut self.known_pending, &mut self.known_meta, now);
        Self::expire_stale(&mut self.unknown_pending, &mut self.unknown_meta, now);

        let key = (src, message_id);
        let active_tier = if self.committee_pending.contains_key(&key) {
            ReassemblyTier::Committee
        } else if self.known_pending.contains_key(&key) {
            ReassemblyTier::Established
        } else if self.unknown_pending.contains_key(&key) {
            ReassemblyTier::Unauthenticated
        } else {
            tier
        };

        let (pool, meta, pool_cap, byte_budget, subnet_cap) = match active_tier {
            ReassemblyTier::Committee => (
                &mut self.committee_pending,
                &mut self.committee_meta,
                MAX_COMMITTEE_REASSEMBLIES,
                MAX_COMMITTEE_REASSEMBLY_BYTES,
                None,
            ),
            ReassemblyTier::Established => (
                &mut self.known_pending,
                &mut self.known_meta,
                MAX_KNOWN_PEER_REASSEMBLIES,
                MAX_KNOWN_REASSEMBLY_BYTES,
                None,
            ),
            ReassemblyTier::Unauthenticated => (
                &mut self.unknown_pending,
                &mut self.unknown_meta,
                MAX_UNKNOWN_PEER_REASSEMBLIES,
                MAX_UNKNOWN_REASSEMBLY_BYTES,
                Some(MAX_UNKNOWN_REASSEMBLIES_PER_SUBNET),
            ),
        };

        if !pool.contains_key(&key) {
            Self::make_room_for_new(
                pool,
                meta,
                src,
                chunk.len(),
                pool_cap,
                byte_budget,
                subnet_cap,
            );
            if pool.len() >= pool_cap || meta.total_bytes.saturating_add(chunk.len()) > byte_budget
            {
                return None;
            }
            pool.insert(
                key,
                Reassembly {
                    parts: vec![None; count],
                    received: 0,
                    stored_bytes: 0,
                    started: now,
                },
            );
            meta.per_peer.entry(src).or_default().push_back(message_id);
            let sb = subnet_bucket(&src.ip());
            if sb != SubnetBucket::Loopback {
                meta.per_subnet.entry(sb).or_default().push_back(key);
            }
            meta.expiry_queue.push_back((now, src, message_id));
        }

        let need_insert = {
            let entry = pool.get(&key)?;
            if entry.parts.len() != count {
                return None;
            }
            entry.parts[index].is_none()
        };

        if need_insert {
            if meta.total_bytes.saturating_add(chunk.len()) > byte_budget {
                Self::free_bytes_excluding(
                    pool,
                    meta,
                    key,
                    chunk.len(),
                    byte_budget,
                    subnet_cap.is_some(),
                );
                if meta.total_bytes.saturating_add(chunk.len()) > byte_budget {
                    return None;
                }
            }
            let entry = pool.get_mut(&key)?;
            entry.parts[index] = Some(chunk.to_vec());
            entry.received += 1;
            entry.stored_bytes = entry.stored_bytes.saturating_add(chunk.len());
            meta.total_bytes = meta.total_bytes.saturating_add(chunk.len());
            if entry.received < count {
                return None;
            }
        } else {
            let entry = pool.get(&key)?;
            if entry.received < count {
                return None;
            }
        }

        let done = Self::remove_entry(pool, meta, key)?;
        let mut packet = Vec::with_capacity(done.stored_bytes);
        for part in done.parts {
            packet.extend_from_slice(&part?);
        }
        Some(packet)
    }

    /// Removes all in-flight committee and established-peer assemblies for `peer`.
    pub(super) fn remove_peer(&mut self, peer: SocketAddr) {
        Self::remove_peer_from_pool(&mut self.committee_pending, &mut self.committee_meta, peer);
        Self::remove_peer_from_pool(&mut self.known_pending, &mut self.known_meta, peer);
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
                if sb != SubnetBucket::Loopback
                    && let Some(sq) = meta.per_subnet.get_mut(&sb)
                {
                    sq.retain(|&k| k != (peer, msg_id));
                    if sq.is_empty() {
                        meta.per_subnet.remove(&sb);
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
        if sb != SubnetBucket::Loopback
            && let Some(squeue) = meta.per_subnet.get_mut(&sb)
        {
            if let Some(pos) = squeue.iter().position(|&k| k == key) {
                squeue.remove(pos);
            }
            if squeue.is_empty() {
                meta.per_subnet.remove(&sb);
            }
        }
        Some(removed)
    }

    fn expire_stale(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        meta: &mut PoolMeta,
        now: Instant,
    ) {
        while let Some(&(started, src, msg_id)) = meta.expiry_queue.front() {
            if now.saturating_duration_since(started) < REASSEMBLY_TIMEOUT {
                break;
            }
            meta.expiry_queue.pop_front();
            if pool
                .get(&(src, msg_id))
                .is_some_and(|r| r.started == started)
            {
                Self::remove_entry(pool, meta, (src, msg_id));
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

        // 2. Per-subnet fairness on unauthenticated pool (`[S3-07]`): evict from the heaviest
        //    non-loopback `/24` IPv4 or `/56` IPv6 subnet holding > 1 assembly.
        if subnet_fair_random {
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

    fn make_room_for_new(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        meta: &mut PoolMeta,
        src: SocketAddr,
        incoming_bytes: usize,
        pool_cap: usize,
        byte_budget: usize,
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

        // 2. Enforce strict per-subnet quota on unauthenticated pool (`<= 4` per `/24` IPv4 or
        //    `/56` IPv6, loopback exempt) by evicting ONLY from the same subnet (`[S3-07]`).
        if let Some(cap) = subnet_cap {
            let sb = subnet_bucket(&src.ip());
            if sb != SubnetBucket::Loopback {
                while meta.per_subnet.get(&sb).is_some_and(|q| q.len() >= cap) {
                    let Some(oldest_key) =
                        meta.per_subnet.get(&sb).and_then(|q| q.front().copied())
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
