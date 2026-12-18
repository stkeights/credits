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
//! Every `XQF2` fragment carries two return-routability cookies ([`StatelessCookieGuard`]):
//! the one the receiver handed the sender (the *echo*), and the sender's own cookie for the
//! receiver (the *return* cookie), which lets the receiver's fragmented answers through the
//! sender's check in turn. A receiver keeps reassembly state for a sender that is not an
//! authenticated peer only once that sender has echoed a valid cookie, which a sender with a
//! forged source address never sees.
//!
//! [`StatelessCookieGuard`]: crate::transport::StatelessCookieGuard

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

/// Largest UDP payload sent as a single datagram: fits the IPv6 minimum MTU (1,280 bytes) after
/// IP and UDP headers, and common VPN and tunnel overheads.
pub const MAX_DATAGRAM_BYTES: usize = 1_200;
pub use xcr_wire_protocol::MAX_FRAGMENTED_PACKET_BYTES;

/// `XQF2`: fragments with cookies. `XQF1`, without them, is retired.
pub(crate) const FRAG_MAGIC: [u8; 4] = *b"XQF2";
/// `XQF3`: fragments authenticated per-datagram with a 16-byte session MAC (`NODE-04`).
pub(crate) const FRAG_AUTH_MAGIC: [u8; 4] = *b"XQF3";
// magic (4) + cookie/mac (16) + message id (8) + index (2) + count (2)
pub(crate) const FRAG_HEADER_LEN: usize = 4 + 8 + 8 + 8 + 2 + 2;
pub(crate) const FRAG_CHUNK_BYTES: usize = MAX_DATAGRAM_BYTES - FRAG_HEADER_LEN;
pub(crate) const MAX_FRAGMENTS: usize = MAX_FRAGMENTED_PACKET_BYTES.div_ceil(FRAG_CHUNK_BYTES);

pub(crate) fn compute_frag_mac(
    frag_key: &[u8; 32],
    message_id: u64,
    index: u16,
    count: u16,
    chunk: &[u8],
) -> [u8; 16] {
    let digest = xcr_crypto::domain_hash(
        "XCR.NET.XQF3_FRAG_MAC.V1",
        &[
            frag_key,
            &message_id.to_le_bytes(),
            &index.to_le_bytes(),
            &count.to_le_bytes(),
            chunk,
        ],
    );
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest.0[..16]);
    tag
}

pub(crate) fn verify_authenticated_fragment(datagram: &[u8], frag_key: &[u8; 32]) -> bool {
    if datagram.len() <= FRAG_HEADER_LEN || datagram[0..4] != FRAG_AUTH_MAGIC {
        return false;
    }
    let Some(mac16) = datagram[4..20].try_into().ok() else {
        return false;
    };
    let mac16: [u8; 16] = mac16;
    let message_id = u64::from_le_bytes(datagram[20..28].try_into().unwrap());
    let index = u16::from_le_bytes(datagram[28..30].try_into().unwrap());
    let count = u16::from_le_bytes(datagram[30..32].try_into().unwrap());
    let chunk = &datagram[FRAG_HEADER_LEN..];
    let is_last = (index as usize) + 1 == (count as usize);
    if !(2..=MAX_FRAGMENTS).contains(&(count as usize))
        || (index as usize) >= (count as usize)
        || chunk.len() > FRAG_CHUNK_BYTES
        || (!is_last && chunk.len() != FRAG_CHUNK_BYTES)
    {
        return false;
    }
    let expected = compute_frag_mac(frag_key, message_id, index, count, chunk);
    xcr_crypto::ct_eq_slice(&mac16, &expected)
}

/// Extracts the 64-bit `message_id` from a well-formed `XQF2`/`XQF3` fragment datagram.
pub(crate) fn fragment_message_id(datagram: &[u8]) -> Option<u64> {
    if datagram.len() <= FRAG_HEADER_LEN {
        return None;
    }
    Some(u64::from_le_bytes(datagram[20..28].try_into().ok()?))
}

/// Sliding 128-bit replay window for completed `XQF3` fragment `message_id`s (`M-1`), defeating
/// on-path replay of authenticated fragments to re-open/evict `known_pending` slots.
#[derive(Clone, Debug, Default)]
pub(crate) struct FragReplayWindow {
    initialized: bool,
    highest: u64,
    /// Bit `k` (`0..128`) is set iff `highest.wrapping_sub(k)` was already reassembled.
    bitmap: u128,
}

impl FragReplayWindow {
    pub(crate) fn is_replayed(&self, message_id: u64) -> bool {
        if !self.initialized {
            return false;
        }
        let delta = message_id.wrapping_sub(self.highest) as i64;
        if delta > 0 {
            return false;
        }
        let behind = self.highest.wrapping_sub(message_id);
        if behind >= 128 {
            return true;
        }
        (self.bitmap & (1u128 << behind)) != 0
    }

    pub(crate) fn mark_completed(&mut self, message_id: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = message_id;
            self.bitmap = 1;
            return;
        }
        let delta = message_id.wrapping_sub(self.highest) as i64;
        if delta > 0 {
            let shift = delta as u64;
            if shift >= 128 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest = message_id;
        } else {
            let behind = self.highest.wrapping_sub(message_id);
            if behind < 128 {
                self.bitmap |= 1u128 << behind;
            }
        }
    }
}

/// Incomplete reassemblies kept per sending address, and in segregated known-peer (`192`) vs
/// unknown-sender (`64`) pools so `XQF2` floods from random IPs can never evict an
/// established peer's in-flight hybrid transaction or STARK proof.
pub(crate) const MAX_PENDING_PER_PEER: usize = 8;
pub const MAX_KNOWN_PEER_REASSEMBLIES: usize = 192;
pub const MAX_UNKNOWN_PEER_REASSEMBLIES: usize = 64;
#[cfg(test)]
pub(crate) const MAX_PENDING_REASSEMBLIES: usize = MAX_UNKNOWN_PEER_REASSEMBLIES;
pub(crate) const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(5);

/// The two cookies a fragment carries: the receiver's cookie for the sender (zero when the sender
/// has none) and the sender's cookie for the receiver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FragmentCookies {
    pub(crate) echo: [u8; 8],
    pub(crate) ret: [u8; 8],
}

/// What a fragment's header says, read before any state is kept for it.
pub(crate) struct FragmentHeader {
    pub(crate) cookies: FragmentCookies,
    pub(crate) index: usize,
}

impl FragmentHeader {
    pub(crate) fn parse(datagram: &[u8]) -> Option<Self> {
        if datagram.len() <= FRAG_HEADER_LEN
            || (datagram[0..4] != FRAG_MAGIC && datagram[0..4] != FRAG_AUTH_MAGIC)
        {
            return None;
        }
        Some(Self {
            cookies: FragmentCookies {
                echo: datagram[4..12].try_into().ok()?,
                ret: datagram[12..20].try_into().ok()?,
            },
            index: u16::from_le_bytes(datagram[28..30].try_into().ok()?) as usize,
        })
    }
}

/// Splits an encoded packet into `XQF3` session-authenticated fragment datagrams (`NODE-04`).
pub(crate) fn fragment_packet_authenticated(
    message_id: u64,
    frag_key: &[u8; 32],
    packet: &[u8],
) -> io::Result<Vec<Vec<u8>>> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        return Ok(vec![packet.to_vec()]);
    }
    if packet.len() > MAX_FRAGMENTED_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "packet of {} bytes exceeds the {MAX_FRAGMENTED_PACKET_BYTES}-byte transport limit",
                packet.len()
            ),
        ));
    }
    let count = packet.len().div_ceil(FRAG_CHUNK_BYTES) as u16;
    Ok(packet
        .chunks(FRAG_CHUNK_BYTES)
        .enumerate()
        .map(|(i, chunk)| {
            let idx = i as u16;
            let mac = compute_frag_mac(frag_key, message_id, idx, count, chunk);
            let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
            d.extend_from_slice(&FRAG_AUTH_MAGIC);
            d.extend_from_slice(&mac);
            d.extend_from_slice(&message_id.to_le_bytes());
            d.extend_from_slice(&idx.to_le_bytes());
            d.extend_from_slice(&count.to_le_bytes());
            d.extend_from_slice(chunk);
            d
        })
        .collect())
}

/// Splits an encoded packet into `XQF2` fragment datagrams (one datagram, unchanged, if it fits).
pub(crate) fn fragment_packet(
    message_id: u64,
    cookies: FragmentCookies,
    packet: &[u8],
) -> io::Result<Vec<Vec<u8>>> {
    if packet.len() <= MAX_DATAGRAM_BYTES {
        return Ok(vec![packet.to_vec()]);
    }
    if packet.len() > MAX_FRAGMENTED_PACKET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "packet of {} bytes exceeds the {MAX_FRAGMENTED_PACKET_BYTES}-byte transport limit",
                packet.len()
            ),
        ));
    }
    let count = packet.len().div_ceil(FRAG_CHUNK_BYTES) as u16;
    Ok(packet
        .chunks(FRAG_CHUNK_BYTES)
        .enumerate()
        .map(|(i, chunk)| {
            let mut d = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
            d.extend_from_slice(&FRAG_MAGIC);
            d.extend_from_slice(&cookies.echo);
            d.extend_from_slice(&cookies.ret);
            d.extend_from_slice(&message_id.to_le_bytes());
            d.extend_from_slice(&(i as u16).to_le_bytes());
            d.extend_from_slice(&count.to_le_bytes());
            d.extend_from_slice(chunk);
            d
        })
        .collect())
}

/// The address a socket is given for `peer`. A socket bound to an IPv6 address (`[::]` listens
/// on IPv4 too, where the system allows it) reaches an IPv4 peer at its IPv4-mapped IPv6 address
/// (`::ffff:a.b.c.d`); any other address is used as it is.
pub fn wire_peer_addr(socket_is_ipv6: bool, peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(v4) if socket_is_ipv6 => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        other => other,
    }
}

/// A peer's address as a node keys it: an IPv4-mapped IPv6 address (how a dual-stack socket
/// reports an IPv4 sender) is unwrapped to the IPv4 address, so a peer has one address whichever
/// way it was heard or configured.
pub fn canonical_peer_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
        v4 => v4,
    }
}

/// Whether a socket with the given IPv6 and dual-stack mode may dial `peer`.
///
/// - An IPv4 socket (`socket_is_ipv6 == false`, `socket_is_dual_stack == false`) reaches only
///   IPv4 peers (an IPv4-mapped address counts as its IPv4 form).
/// - A specific-IPv6 socket (`socket_is_ipv6 == true`, `socket_is_dual_stack == false`, such as
///   `[::1]:9400` or `[2001:db8::1]:9400`) reaches only native IPv6 peers, because OS kernels
///   refuse IPv4-mapped (`::ffff:a.b.c.d`) sends from a specific IPv6 bind address.
/// - An unspecified IPv6 dual-stack socket (`[::]`, `socket_is_ipv6 == true`,
///   `socket_is_dual_stack == true`) reaches both IPv4 and IPv6 peers.
///
/// A multicast, broadcast, or unspecified address is never a peer: an unspecified address would
/// reach this host. Port 0 is not a peer. [`crate::DatagramEndpoint::can_dial`] is this check for
/// a bound socket.
pub fn can_dial_mode(socket_is_ipv6: bool, socket_is_dual_stack: bool, peer: SocketAddr) -> bool {
    let canonical = canonical_peer_addr(peer);
    let family_ok = if socket_is_dual_stack {
        true
    } else if socket_is_ipv6 {
        canonical.is_ipv6()
    } else {
        canonical.is_ipv4()
    };
    family_ok && peer.port() != 0 && is_unicast_peer(&canonical)
}

/// Whether a socket bound to `local_addr` may dial `peer`.
///
/// Distinguishes IPv4 (`127.0.0.1` / `0.0.0.0`), specific IPv6 (`[::1]` / `[2001:db8::1]`), and
/// dual-stack unspecified IPv6 (`[::]`).
pub fn can_dial_from(local_addr: SocketAddr, peer: SocketAddr) -> bool {
    let socket_is_ipv6 = local_addr.is_ipv6();
    let socket_is_dual_stack = socket_is_ipv6 && local_addr.ip().is_unspecified();
    can_dial_mode(socket_is_ipv6, socket_is_dual_stack, peer)
}

/// Whether a dual-stack IPv6 (`socket_is_ipv6 = true`) or IPv4 (`socket_is_ipv6 = false`) socket
/// may dial `peer`.
///
/// Prefer [`can_dial_from`] or [`crate::DatagramEndpoint::can_dial`] when a concrete bound address
/// is known so specific-IPv6 sockets (`[::1]`, `[2001:db8::1]`) never dial IPv4 peers.
pub fn can_dial(socket_is_ipv6: bool, peer: SocketAddr) -> bool {
    can_dial_mode(socket_is_ipv6, socket_is_ipv6, peer)
}

/// A unicast address with a real port. Mapped IPv6 addresses are judged as their IPv4 form.
pub(crate) fn is_unicast_peer(peer: &SocketAddr) -> bool {
    let peer = canonical_peer_addr(*peer);
    if peer.port() == 0 {
        return false;
    }
    match peer.ip() {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                && o[0] != 0
                && o[0] < 240
        }
        std::net::IpAddr::V6(v6) => !v6.is_multicast() && !v6.is_unspecified(),
    }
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
    pub(super) started: Instant,
}

/// Bounded two-pool reassembly of `XQF2` fragments keyed by `(sender, message id)`.
///
/// Known/established peers have a dedicated 192-slot pool isolated from the 64-slot unknown-sender
/// pool, preventing unauthenticated IP-spoofed fragment floods from starving active peers.
#[derive(Default)]
pub(crate) struct Reassembler {
    pub(super) known_pending: HashMap<(SocketAddr, u64), Reassembly>,
    pub(super) unknown_pending: HashMap<(SocketAddr, u64), Reassembly>,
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

        self.known_pending
            .retain(|_, r| now.saturating_duration_since(r.started) < REASSEMBLY_TIMEOUT);
        self.unknown_pending
            .retain(|_, r| now.saturating_duration_since(r.started) < REASSEMBLY_TIMEOUT);

        let key = (src, message_id);
        let use_known_pool = if self.known_pending.contains_key(&key) {
            true
        } else if self.unknown_pending.contains_key(&key) {
            false
        } else {
            is_known_peer
        };

        let (pool, pool_cap) = if use_known_pool {
            (&mut self.known_pending, MAX_KNOWN_PEER_REASSEMBLIES)
        } else {
            (&mut self.unknown_pending, MAX_UNKNOWN_PEER_REASSEMBLIES)
        };

        if !pool.contains_key(&key) {
            Self::make_room_in_pool(pool, src, pool_cap);
            pool.insert(
                key,
                Reassembly {
                    parts: vec![None; count],
                    received: 0,
                    started: now,
                },
            );
        }
        let entry = pool.get_mut(&key)?;
        if entry.parts.len() != count {
            return None;
        }
        if entry.parts[index].is_none() {
            entry.parts[index] = Some(chunk.to_vec());
            entry.received += 1;
        }
        if entry.received < count {
            return None;
        }
        let done = pool.remove(&key)?;
        let mut packet = Vec::with_capacity(count * FRAG_CHUNK_BYTES);
        for part in done.parts {
            packet.extend_from_slice(&part?);
        }
        Some(packet)
    }

    pub(super) fn make_room_in_pool(
        pool: &mut HashMap<(SocketAddr, u64), Reassembly>,
        src: SocketAddr,
        pool_cap: usize,
    ) {
        let from_src = pool.keys().filter(|(a, _)| *a == src).count();
        let evict = if from_src >= MAX_PENDING_PER_PEER {
            Self::oldest_in_pool(pool, |(a, _)| *a == src)
        } else if pool.len() >= pool_cap {
            Self::oldest_in_pool(pool, |_| true)
        } else {
            None
        };
        if let Some(k) = evict {
            pool.remove(&k);
        }
    }

    pub(super) fn oldest_in_pool(
        pool: &HashMap<(SocketAddr, u64), Reassembly>,
        pick: impl Fn(&(SocketAddr, u64)) -> bool,
    ) -> Option<(SocketAddr, u64)> {
        pool.iter()
            .filter(|(k, _)| pick(k))
            .min_by_key(|(_, r)| r.started)
            .map(|(k, _)| *k)
    }

    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        self.known_pending.len() + self.unknown_pending.len()
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        self.known_pending.clear();
        self.unknown_pending.clear();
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
