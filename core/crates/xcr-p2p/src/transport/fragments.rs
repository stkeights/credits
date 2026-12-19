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

//! Splitting a packet larger than one datagram into fragments and reassembling it, with per-peer bounds.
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

pub use xcr_wire_protocol::MAX_FRAGMENTED_PACKET_BYTES;
pub(crate) use xcr_wire_protocol::transport_frame::{
    FRAG_AUTH_MAGIC, FRAG_CHUNK_BYTES, FRAG_HEADER_LEN, FRAG_MAGIC, FragReplayWindow,
    FragmentCookies, FragmentHeader, MAX_FRAGMENTS, MAX_PENDING_PER_PEER, fragment_message_id,
    is_unicast_peer, verify_authenticated_fragment,
};
pub use xcr_wire_protocol::transport_frame::{
    MAX_DATAGRAM_BYTES, MAX_UNKNOWN_PEER_REASSEMBLIES, can_dial, can_dial_from, can_dial_mode,
    canonical_peer_addr, wire_peer_addr,
};

/// Scaled in-flight reassembly slot cap for established peers (`4,096`, replacing the legacy `192`
/// cap so `2,048+` active sessions never thrash each other's multi-fragment consensus messages).
pub const MAX_KNOWN_PEER_REASSEMBLIES: usize = 4_096;
/// Global buffered chunk byte budget (`32 MiB`) across all established-peer in-flight assemblies.
pub const MAX_KNOWN_REASSEMBLY_BYTES: usize = 32 * 1024 * 1024;
/// Global buffered chunk byte budget (`2 MiB`) across unauthenticated cookie-verified assemblies.
pub const MAX_UNKNOWN_REASSEMBLY_BYTES: usize = 2 * 1024 * 1024;

#[cfg(test)]
pub(crate) const MAX_PENDING_REASSEMBLIES: usize = MAX_UNKNOWN_PEER_REASSEMBLIES;
pub(crate) const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);
const REASSEMBLY_SWEEP_INTERVAL: Duration = Duration::from_millis(250);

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
    expiry_queue: VecDeque<(Instant, SocketAddr, u64)>,
    total_bytes: usize,
    last_sweep: Option<Instant>,
}

/// Bounded, per-peer-fair two-pool reassembly of `XQF2`/`XQF3` fragments keyed by `(sender, message id)`.
///
/// Known/established peers have a dedicated `4,096`-slot / `32 MiB` pool isolated from the
/// `64`-slot / `2 MiB` unknown-sender pool, with per-peer quotas (`MAX_PENDING_PER_PEER = 8`) and
/// O(1) amortized FIFO head-expiry + periodic tombstone compaction (no full-table `.retain()` scan
/// per fragment).
#[derive(Default)]
pub(crate) struct Reassembler {
    pub(super) known_pending: HashMap<(SocketAddr, u64), Reassembly>,
    pub(super) unknown_pending: HashMap<(SocketAddr, u64), Reassembly>,
    known_meta: PoolMeta,
    unknown_meta: PoolMeta,
}

impl Reassembler {
    /// Absorbs one fragment datagram; returns the whole packet once its last fragment arrives.
    /// Malformed, inconsistent, duplicate and over-limit fragments are ignored. The caller has
    /// already checked the sender: an authenticated peer, or one that echoed a valid cookie.
    pub(super) fn absorb(
        &mut self,
        src: SocketAddr,
        is_known_peer: bool,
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

        // O(1) amortized head-expiry of timed-out entries on both pools (no `.retain()` scan per fragment).
        Self::expire_stale(&mut self.known_pending, &mut self.known_meta, now);
        Self::expire_stale(&mut self.unknown_pending, &mut self.unknown_meta, now);

        let key = (src, message_id);
        let use_known_pool = if self.known_pending.contains_key(&key) {
            true
        } else if self.unknown_pending.contains_key(&key) {
            false
        } else {
            is_known_peer
        };

        let (pool, meta, pool_cap, byte_budget) = if use_known_pool {
            (
                &mut self.known_pending,
                &mut self.known_meta,
                MAX_KNOWN_PEER_REASSEMBLIES,
                MAX_KNOWN_REASSEMBLY_BYTES,
            )
        } else {
            (
                &mut self.unknown_pending,
                &mut self.unknown_meta,
                MAX_UNKNOWN_PEER_REASSEMBLIES,
                MAX_UNKNOWN_REASSEMBLY_BYTES,
            )
        };

        if !pool.contains_key(&key) {
            Self::make_room_for_new(pool, meta, src, chunk.len(), pool_cap, byte_budget);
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
                Self::free_bytes_excluding(pool, meta, key, chunk.len(), byte_budget);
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

    /// Removes all in-flight established-peer assemblies for `peer` in `O(MAX_PENDING_PER_PEER)`.
    pub(super) fn remove_peer(&mut self, peer: SocketAddr) {
        if let Some(ids) = self.known_meta.per_peer.remove(&peer) {
            for msg_id in ids {
                if let Some(removed) = self.known_pending.remove(&(peer, msg_id)) {
                    self.known_meta.total_bytes = self
                        .known_meta
                        .total_bytes
                        .saturating_sub(removed.stored_bytes);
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
    ) -> bool {
        // Fairness first: if any peer holds more than 1 in-flight assembly, evict the oldest
        // assembly from the peer holding the most so single-assembly sessions aren't thrashed.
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

        // Otherwise evict the oldest live entry from the FIFO expiry queue.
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

        // Fallback if expiry_queue was empty while pool still held an entry.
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

        // 2. Enforce global slot cap and global byte budget with per-peer fairness.
        while !pool.is_empty()
            && (pool.len() >= pool_cap
                || meta.total_bytes.saturating_add(incoming_bytes) > byte_budget)
        {
            if !Self::evict_one_fair(pool, meta, None) {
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
    ) {
        while meta.total_bytes.saturating_add(incoming_bytes) > byte_budget {
            if !Self::evict_one_fair(pool, meta, Some(keep)) {
                break;
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        self.known_pending.len() + self.unknown_pending.len()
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
        self.known_pending.clear();
        self.unknown_pending.clear();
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
