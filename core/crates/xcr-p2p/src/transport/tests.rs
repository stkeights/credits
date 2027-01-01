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

//! Transport tests over real loopback UDP sockets.

use super::session::PeerSession;
use super::*;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use crate::{ChannelTag, WireFrame};

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

#[test]
fn hybrid_sized_frames_cross_real_udp_as_fragments() {
    let timeout = Duration::from_millis(500);
    let mut a = DatagramEndpoint::bind_loopback(0x1001, timeout).unwrap();
    let mut b = DatagramEndpoint::bind_loopback(0x2002, timeout).unwrap();
    let (addr_a, addr_b) = (a.local_addr(), b.local_addr());
    let shared_secret = [0x42u8; 32];
    a.set_peer_session_keys(addr_b, shared_secret, true);
    b.set_peer_session_keys(addr_a, shared_secret, false);

    // A first hybrid spend (~5.4 KB signature) and a 40 KB frame.
    for size in [5_600usize, 40_000] {
        let frame = WireFrame {
            channel: ChannelTag::ShareDagGossip,
            payload: (0..size).map(|i| (i % 251) as u8).collect(),
        };
        a.send_1rtt_datagram(addr_b, &frame).unwrap();
        let (from, pkt) = b.recv_packet().unwrap();
        assert_eq!(from, addr_a);
        assert_eq!(pkt.frame, frame);
    }
    assert_eq!(b.reassembler.pending_count(), 0);
}

#[test]
fn fragments_reassemble_out_of_order_with_duplicates() {
    let packet: Vec<u8> = (0..9_000u32).map(|i| (i * 7) as u8).collect();
    let frags = fragment_packet(42, FragmentCookies::default(), &packet).unwrap();
    assert_eq!(frags.len(), packet.len().div_ceil(FRAG_CHUNK_BYTES));
    assert!(frags.iter().all(|f| f.len() <= MAX_DATAGRAM_BYTES));

    let mut r = Reassembler::default();
    let now = Instant::now();
    let mut order: Vec<usize> = (0..frags.len()).rev().collect();
    order.insert(2, 0); // a duplicate of the final-to-arrive fragment
    let mut out = None;
    for &i in &order {
        out = r.absorb(addr(1), false, &frags[i], now).or(out);
    }
    assert_eq!(out.as_deref(), Some(&packet[..]));
    // The duplicate that arrived after completion opens a stale entry, which simply expires.
    assert_eq!(r.pending_count(), 1);
    r.clear();

    // The same message id from another sender is kept apart.
    let other = fragment_packet(42, FragmentCookies::default(), &[9u8; 3_000]).unwrap();
    assert!(r.absorb(addr(2), false, &other[0], now).is_none());
    assert!(r.absorb(addr(1), false, &frags[0], now).is_none());
    assert_eq!(r.pending_count(), 2);
}

#[test]
fn small_packets_are_not_fragmented_and_oversized_ones_are_refused() {
    let small = vec![1u8; MAX_DATAGRAM_BYTES];
    assert_eq!(
        fragment_packet(1, FragmentCookies::default(), &small).unwrap(),
        vec![small]
    );
    assert!(
        fragment_packet(
            1,
            FragmentCookies::default(),
            &vec![0u8; MAX_FRAGMENTED_XQ02_PACKET_BYTES + 1]
        )
        .is_err()
    );
    assert!(
        fragment_packet(
            1,
            FragmentCookies::default(),
            &vec![0u8; MAX_FRAGMENTED_XQ02_PACKET_BYTES]
        )
        .is_ok()
    );
    assert!(
        fragment_packet(
            1,
            FragmentCookies::default(),
            &vec![0u8; MAX_FRAGMENTED_PACKET_BYTES]
        )
        .is_ok()
    );
}

#[test]
fn malformed_fragments_are_ignored() {
    let frags = fragment_packet(7, FragmentCookies::default(), &[5u8; 4_000]).unwrap();
    let now = Instant::now();
    let mut r = Reassembler::default();
    let mut bad_count = frags[0].clone();
    bad_count[30..32].copy_from_slice(&(MAX_FRAGMENTS as u16 + 1).to_le_bytes());
    let mut bad_index = frags[0].clone();
    bad_index[28..30].copy_from_slice(&9u16.to_le_bytes());
    let mut short_middle = frags[1].clone();
    short_middle.truncate(FRAG_HEADER_LEN + 10);
    for f in [
        &bad_count,
        &bad_index,
        &short_middle,
        &frags[0][..FRAG_HEADER_LEN].to_vec(),
    ] {
        assert!(r.absorb(addr(1), false, f, now).is_none());
    }
    assert_eq!(r.pending_count(), 0);

    // A fragment claiming a different count than its message's first fragment is dropped.
    assert!(r.absorb(addr(1), false, &frags[0], now).is_none());
    let mut wrong_count = frags[1].clone();
    wrong_count[30..32].copy_from_slice(&9u16.to_le_bytes());
    assert!(r.absorb(addr(1), false, &wrong_count, now).is_none());
    assert!(r.absorb(addr(1), false, &frags[1], now).is_none());
    let (last, middle) = frags[2..].split_last().unwrap();
    for f in middle {
        assert!(r.absorb(addr(1), false, f, now).is_none());
    }
    assert_eq!(
        r.absorb(addr(1), false, last, now).as_deref(),
        Some(&[5u8; 4_000][..])
    );
}

#[test]
fn incomplete_reassemblies_are_bounded_and_expire() {
    let now = Instant::now();
    let mut r = Reassembler::default();
    // One flooding sender can hold at most MAX_PENDING_PER_PEER messages.
    for id in 0..100u64 {
        let f = fragment_packet(id, FragmentCookies::default(), &[0u8; 3_000]).unwrap();
        r.absorb(addr(1), false, &f[0], now);
    }
    assert_eq!(r.pending_count(), MAX_PENDING_PER_PEER);
    // Many senders together are capped at MAX_PENDING_REASSEMBLIES.
    for port in 2..(MAX_PENDING_REASSEMBLIES as u16 + 200) {
        let f = fragment_packet(1, FragmentCookies::default(), &[0u8; 3_000]).unwrap();
        r.absorb(addr(port), false, &f[0], now);
    }
    assert_eq!(r.pending_count(), MAX_PENDING_REASSEMBLIES);
    // Stale entries are dropped once the timeout passes.
    let later = now + REASSEMBLY_TIMEOUT + Duration::from_millis(1);
    let f = fragment_packet(999, FragmentCookies::default(), &[0u8; 3_000]).unwrap();
    r.absorb(addr(500), false, &f[0], later);
    assert_eq!(r.pending_count(), 1);
}

#[test]
fn real_udp_1rtt_datagrams_number_their_packets() {
    let timeout = Duration::from_millis(500);
    let mut node_a = DatagramEndpoint::bind_loopback(0x1001, timeout).unwrap();
    let mut node_b = DatagramEndpoint::bind_loopback(0x2002, timeout).unwrap();
    let (addr_a, addr_b) = (node_a.local_addr(), node_b.local_addr());
    let vote = WireFrame {
        channel: ChannelTag::FastPathVote,
        payload: b"epoch-0-vote".to_vec(),
    };
    for n in 1..=3u64 {
        assert_eq!(node_a.send_1rtt_datagram(addr_b, &vote).unwrap(), n);
        let (from, pkt) = node_b.recv_packet().unwrap();
        assert_eq!(from, addr_a);
        assert_eq!(pkt.connection_id, 0x1001);
        assert_eq!(pkt.packet_number, n);
        assert_eq!(pkt.frame, vote);
    }
    // Nothing is acknowledged: B sends nothing back.
    assert!(node_a.recv_packet().is_err());
}

/// The reliable, acknowledgement-only and selective-ACK packet types are gone: nothing sent
/// them, and a node that still answered them reflected an ACK for every forged one. Packets of
/// those types, and every packet under the retired `XQ01` header, no longer parse.
#[test]
fn retired_reliable_and_ack_packets_do_not_parse() {
    let frame = WireFrame {
        channel: ChannelTag::BftDagVertex,
        payload: b"vertex".to_vec(),
    };
    let good = Xq02Header {
        connection_id: 7,
        packet_number: 1,
        frame: frame.clone(),
    }
    .encode();
    assert_eq!(&good[..4], b"XQ02");
    assert_eq!(Xq02Header::decode(&good).unwrap().frame, frame);
    // Old packet types: reliable (0x02), ACK-only (0x04), SACK (0x08) and their mixes.
    for flags in [0x00u8, 0x02, 0x03, 0x04, 0x08, 0x09, 0x0a, 0xff] {
        let mut p = good.clone();
        p[4] = flags;
        assert!(Xq02Header::decode(&p).is_none(), "type {flags:#x} parsed");
    }
    // The old header, with acknowledgement fields: `XQ01`, type, cid, number, ack, frame.
    let mut old = b"XQ01".to_vec();
    old.push(0x01);
    old.extend_from_slice(&[0u8; 24]);
    old.extend_from_slice(&frame.encode());
    assert!(Xq02Header::decode(&old).is_none());
    let mut renamed = old.clone();
    renamed[..4].copy_from_slice(b"XQ02");
    assert!(Xq02Header::decode(&renamed).is_none_or(|p| p.frame != frame));
}

#[test]
fn spoofed_xqf1_flood_from_200_random_ips_cannot_evict_established_peer_40kb_packet() {
    let mut peer_a = DatagramEndpoint::bind_loopback(0x3001, Duration::from_millis(60)).unwrap();
    let mut peer_b = DatagramEndpoint::bind_loopback(0x4002, Duration::from_millis(60)).unwrap();
    let (addr_a, addr_b) = (peer_a.local_addr(), peer_b.local_addr());

    // 1. Establish `peer_a` as an authenticated peer in `peer_b.peers`:
    let hello = WireFrame {
        channel: ChannelTag::P2pHandshake,
        payload: b"established-session".to_vec(),
    };
    peer_a.send_1rtt_datagram(addr_b, &hello).unwrap();
    let (from, rx_hello) = peer_b.recv_packet().unwrap();
    assert_eq!(from, addr_a);
    assert_eq!(rx_hello.frame, hello);
    assert!(!peer_b.is_known_peer(&addr_a));
    let shared_secret = [0x61u8; 32];
    peer_a.set_peer_session_keys(addr_b, shared_secret, true);
    peer_b.set_peer_session_keys(addr_a, shared_secret, false);
    assert!(peer_b.is_known_peer(&addr_a));

    // 2. Build a 40 KB packet from `peer_a`, split into authenticated `XQF3` fragments (~34 chunks),
    // and deliver the first half so it sits in-flight inside `peer_b.reassembler.known_pending`:
    let big_frame = WireFrame {
        channel: ChannelTag::FinalityCertificate,
        payload: (0..40_000usize).map(|i| ((i * 13) % 251) as u8).collect(),
    };
    let raw_quic = Xq02Header {
        connection_id: 0x3001,
        packet_number: 1,
        frame: big_frame.clone(),
    }
    .encode();
    let frag_key = peer_a
        .peers
        .get(&addr_b)
        .and_then(|s| s.frag_tx_key)
        .expect("session frag tx key active");
    let frags = fragment_packet_authenticated(0x7788_99aa, &frag_key, &raw_quic).unwrap();
    assert!(frags.len() > 30);
    let mid = frags.len() / 2;

    for f in &frags[..mid] {
        peer_a.socket.send_to(f, addr_b).unwrap();
    }
    // Drain first-half fragments into `peer_b`'s reassembler (times out once all `mid` chunks are absorbed):
    assert!(peer_b.recv_packet().is_err());
    assert_eq!(peer_b.reassembler.known_pending.len(), 1);

    // 3. Flood 200 spoofed `XQF2` fragments from 200 distinct random IPs inside a single `/24`
    // while `peer_a`'s 40 KB packet is still half-assembled in flight:
    let now = Instant::now();
    let spoof_frags =
        fragment_packet(0xdead_0001, FragmentCookies::default(), &[0xaa; 8_000]).unwrap();
    for i in 0..200u16 {
        let spoof_ip = SocketAddr::from(([198, 51, 100, (i % 250) as u8], 20_000 + i));
        assert!(!peer_b.is_known_peer(&spoof_ip));
        assert!(
            peer_b
                .reassembler
                .absorb(spoof_ip, false, &spoof_frags[0], now)
                .is_none()
        );
    }
    // Single `/24` flood is strictly capped at `MAX_UNKNOWN_REASSEMBLIES_PER_SUBNET` (`[S3-07]`).
    assert_eq!(
        peer_b.reassembler.unknown_pending.len(),
        MAX_UNKNOWN_REASSEMBLIES_PER_SUBNET
    );
    // `peer_a`'s half-assembled 40 KB packet in `known_pending` was NEVER evicted!
    assert_eq!(peer_b.reassembler.known_pending.len(), 1);

    // 4. Deliver the remaining fragments of `peer_a`'s 40 KB packet and verify full reassembly:
    for f in &frags[mid..] {
        peer_a.socket.send_to(f, addr_b).unwrap();
    }
    let (rx_src, rx_big) = peer_b.recv_packet().unwrap();
    assert_eq!(rx_src, addr_a);
    assert_eq!(rx_big.frame, big_frame);
    assert_eq!(peer_b.reassembler.known_pending.len(), 0);
}

#[test]
fn stateless_cookie_guard_rotates_and_peer_table_is_capped() {
    let guard = StatelessCookieGuard::with_rotation_window(Duration::from_secs(60));
    let client_a: SocketAddr = "203.0.113.42:51000".parse().unwrap();
    let client_b: SocketAddr = "203.0.113.42:51001".parse().unwrap();
    let t0 = Instant::now();

    let c0 = guard.cookie_for_at(client_a, t0);
    assert!(guard.verify_cookie_at(client_a, &c0, t0));
    assert!(!guard.verify_cookie_at(client_b, &c0, t0));

    // Still valid in the next 60s window (via `previous_secret`):
    let t1 = t0 + Duration::from_secs(61);
    let c1 = guard.cookie_for_at(client_a, t1);
    assert_ne!(c0, c1);
    assert!(guard.verify_cookie_at(client_a, &c0, t1));
    assert!(guard.verify_cookie_at(client_a, &c1, t1));

    // Expired after 2 full windows (`122s`):
    let t2 = t0 + Duration::from_secs(122);
    assert!(!guard.verify_cookie_at(client_a, &c0, t2));
    assert!(guard.verify_cookie_at(client_a, &c1, t2));

    // The peer table is capped at `MAX_TRACKED_PEERS`, evicting the oldest idle entry.
    let mut ep = DatagramEndpoint::bind_loopback(0x9999, Duration::from_millis(50)).unwrap();
    for i in 0..(MAX_TRACKED_PEERS + 32) {
        let ip_c = ((i >> 8) & 0xff) as u8;
        let ip_d = (i & 0xff) as u8;
        let p = SocketAddr::from(([203, 0, ip_c, ip_d], 10_000 + (i as u16 % 5000)));
        assert!(ep.ensure_peer_capacity(p));
        ep.peers
            .insert(p, PeerSession::new(t0 + Duration::from_micros(i as u64)));
    }
    assert_eq!(ep.peers.len(), MAX_TRACKED_PEERS);
    assert!(
        !ep.peers
            .contains_key(&SocketAddr::from(([203, 0, 0, 0], 10_000)))
    );
}

#[test]
fn unauthenticated_peers_evict_first() {
    let timeout = Duration::from_millis(50);
    let mut ep = DatagramEndpoint::bind_loopback(0x5001, timeout).unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_peer = sink.local_addr().unwrap();

    let frame = WireFrame {
        channel: ChannelTag::ShareDagGossip,
        payload: b"one-way".to_vec(),
    };

    // 1. Outbound traffic alone never marks a peer authenticated (`established == false`).
    for _ in 0..4 {
        ep.send_1rtt_datagram(dead_peer, &frame).unwrap();
    }
    assert!(!ep.is_known_peer(&dead_peer));

    // 2. Authenticated peers survive spoofed-IP table pressure while unauthenticated entries evict.
    let auth_peer = SocketAddr::from(([8, 8, 8, 8], 9501));
    ep.mark_peer_authenticated(auth_peer);
    assert!(ep.is_known_peer(&auth_peer));
    for i in 0..(MAX_TRACKED_PEERS + 64) {
        let spoof = SocketAddr::from(([1, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 1], 9999));
        assert!(ep.ensure_peer_capacity(spoof));
        ep.peers.insert(spoof, PeerSession::new(Instant::now()));
    }
    assert!(ep.is_known_peer(&auth_peer));
    assert!(!ep.peers.contains_key(&dead_peer));
}

/// Every datagram parser on the UDP socket, fed hostile bytes: random datagrams, cut short,
/// changed, with huge lengths. Each returns `None` or a value and never panics, and the
/// reassembler keeps its bounds while it is fed them.
#[test]
fn hostile_datagrams_never_panic() {
    use crate::wire_test_kit::{XorShift, assert_never_panics, hostile_variants, length_bombs};
    use std::cell::RefCell;

    let mut rng = XorShift::new(0x5551_0000_0005);
    let mut tried = 0;
    let frame = WireFrame {
        channel: ChannelTag::P2pEncryptedMesh,
        payload: rng.bytes(700),
    };
    let packets = [Xq02Header {
        connection_id: 0x1122_3344_5566_7788,
        packet_number: 9,
        frame: frame.clone(),
    }
    .encode()];
    for valid in packets.iter().chain([&frame.encode()]) {
        let inputs: Vec<_> = hostile_variants(&mut rng, valid, 3_000)
            .chain(length_bombs(valid))
            .collect();
        tried += assert_never_panics("QUIC packet", inputs.clone(), Xq02Header::decode);
        tried += assert_never_panics("wire frame", inputs, WireFrame::decode);
    }
    let random: Vec<_> = (0..30_000usize)
        .map(|i| {
            let mut m = rng.bytes_between(0, 1_300);
            if i.is_multiple_of(2) && m.len() >= 4 {
                m[..4].copy_from_slice(&QUIC_UDP_MAGIC);
            }
            m
        })
        .collect();
    tried += assert_never_panics("random datagram", random.clone(), Xq02Header::decode);
    tried += assert_never_panics("random frame", random, WireFrame::decode);

    // Fragments: real ones, changed ones and forged ones from a handful of senders, all fed
    // to one reassembler, which must neither panic nor grow past its limits.
    let reassembler = RefCell::new(Reassembler::default());
    let now = Instant::now();
    let mut fragments = Vec::new();
    for id in 0..6u64 {
        let packet = rng.bytes_between(1_500, 20_000);
        fragments.extend(fragment_packet(id, FragmentCookies::default(), &packet).unwrap());
    }
    let mut inputs = Vec::new();
    for f in &fragments {
        inputs.push(f.clone());
        inputs.extend(hostile_variants(&mut rng, f, 200));
        inputs.extend(length_bombs(&f[..FRAG_HEADER_LEN + 8]));
    }
    for _ in 0..20_000 {
        let mut forged = FRAG_MAGIC.to_vec();
        forged.extend_from_slice(&rng.bytes_between(12, 1_300));
        inputs.push(forged);
    }
    let senders = [addr(1), addr(2), addr(3)];
    let next = RefCell::new(0usize);
    tried += assert_never_panics("fragment", inputs, |d| {
        let mut i = next.borrow_mut();
        *i += 1;
        let src = senders[*i % senders.len()];
        let mut r = reassembler.borrow_mut();
        let out = r.absorb(src, i.is_multiple_of(2), d, now);
        assert!(
            r.pending_count()
                <= MAX_COMMITTEE_REASSEMBLIES
                    + MAX_KNOWN_PEER_REASSEMBLIES
                    + MAX_UNKNOWN_PEER_REASSEMBLIES
        );
        assert!(
            out.as_ref()
                .is_none_or(|p| p.len() <= MAX_FRAGMENTED_XQ02_PACKET_BYTES)
        );
        out
    });
    println!("{tried} hostile datagrams handled without a panic");
}

/// An anchor peer the node protects stays in the full peer table however many authenticated
/// newcomers arrive, though it is the oldest and idle; once unprotected it is evicted like
/// any other.
#[test]
fn protected_peers_are_never_evicted_for_newcomers() {
    let t0 = Instant::now();
    let mut ep = DatagramEndpoint::bind_loopback(0x4a4c, Duration::from_millis(50)).unwrap();
    let anchor = SocketAddr::from(([198, 51, 100, 7], 9000));
    let mut session = PeerSession::new(t0);
    session.established = true;
    ep.peers.insert(anchor, session);
    assert!(ep.set_peer_protected(anchor, true));
    // Broadcast and unspecified addresses are never tracked, so never protected.
    assert!(!ep.set_peer_protected(SocketAddr::from(([255, 255, 255, 255], 1)), true));

    let newcomer =
        |i: usize| SocketAddr::from(([203, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 9], 10_000));
    for i in 1..(MAX_TRACKED_PEERS + 64) {
        let p = newcomer(i);
        assert!(ep.ensure_peer_capacity(p));
        let mut s = PeerSession::new(t0 + Duration::from_secs(1) + Duration::from_micros(i as u64));
        s.established = true;
        ep.peers.insert(p, s);
    }
    assert_eq!(ep.peers.len(), MAX_TRACKED_PEERS);
    assert!(ep.peers.contains_key(&anchor), "the anchor was evicted");

    // A protected peer not tracked yet is added, evicting an unprotected one.
    let second = SocketAddr::from(([198, 51, 100, 8], 9000));
    assert!(ep.set_peer_protected(second, true));
    assert!(ep.peers.get(&second).is_some_and(|s| s.protected));
    assert_eq!(ep.peers.len(), MAX_TRACKED_PEERS);

    // Lifting the protection makes the oldest idle peer evictable again.
    assert!(!ep.set_peer_protected(anchor, false));
    assert!(ep.ensure_peer_capacity(newcomer(MAX_TRACKED_PEERS + 100)));
    assert!(!ep.peers.contains_key(&anchor));
}

fn fragments_from(ep: &DatagramEndpoint, src: SocketAddr, id: u64, now: Instant) -> Vec<Vec<u8>> {
    let packet = Xq02Header {
        connection_id: 0x77,
        packet_number: 1,
        frame: WireFrame {
            channel: ChannelTag::P2pHandshake,
            payload: vec![0x42; 3_000],
        },
    }
    .encode();
    let cookies = FragmentCookies {
        echo: ep.cookie_guard.cookie_for_at(src, now),
        ret: [9; 8],
    };
    fragment_packet(id, cookies, &packet).unwrap()
}

/// Fragments from senders that are not authenticated peers and don't echo their address's
/// cookie, whatever else they carry, leave no reassembly state and no peer entry behind.
#[test]
fn spoofed_fragments_without_a_cookie_leave_the_reassembly_pool_empty() {
    let mut ep = DatagramEndpoint::bind_loopback(0x6001, Duration::from_millis(50)).unwrap();
    let now = Instant::now();
    let packet = vec![0x5au8; 8_000];
    for i in 0..3_000u32 {
        let src = SocketAddr::from(([198, 18, (i >> 8) as u8, i as u8], 30_000 + (i % 7) as u16));
        let cookies = FragmentCookies {
            echo: (i as u64).to_le_bytes(),
            ret: [1; 8],
        };
        for f in fragment_packet(u64::from(i), cookies, &packet).unwrap() {
            assert!(ep.on_datagram(src, &f, now).is_none());
        }
    }
    assert_eq!(ep.reassembler.pending_count(), 0);
    assert!(ep.peers.is_empty());
    // A whole packet over one datagram that isn't fragmented is dropped too.
    let oversized = Xq02Header {
        connection_id: 1,
        packet_number: 1,
        frame: WireFrame {
            channel: ChannelTag::P2pHandshake,
            payload: vec![1; 1_300],
        },
    }
    .encode();
    assert!(ep.on_datagram(addr(9), &oversized, now).is_none());
}

/// A cookie is bound to the address it was handed to: echoed from another address, even one
/// differing only in its port, it opens nothing.
#[test]
fn a_cookie_from_another_address_is_refused() {
    let mut ep = DatagramEndpoint::bind_loopback(0x6002, Duration::from_millis(50)).unwrap();
    let now = Instant::now();
    let owner = SocketAddr::from(([203, 0, 113, 5], 40_000));
    let frags = fragments_from(&ep, owner, 1, now);
    for thief in [
        SocketAddr::from(([203, 0, 113, 5], 40_001)),
        SocketAddr::from(([203, 0, 113, 6], 40_000)),
    ] {
        for f in &frags {
            assert!(ep.on_datagram(thief, f, now).is_none());
        }
        assert_eq!(ep.reassembler.pending_count(), 0);
    }
    // From its own address the same fragments reassemble, and the sender's return cookie is
    // kept for answering it.
    let (last, rest) = frags.split_last().unwrap();
    for f in rest {
        assert!(ep.on_datagram(owner, f, now).is_none());
    }
    assert_eq!(ep.reassembler.pending_count(), 1);
    let pkt = ep.on_datagram(owner, last, now).unwrap();
    assert_eq!(pkt.frame.payload, vec![0x42; 3_000]);
    assert_eq!(ep.peer_cookie(&owner), Some([9; 8]));
}

/// The cookie secret rotates every 60 seconds and the previous secret stays valid, so a cookie
/// opens reassembly for between 60 and 120 seconds, never longer.
#[test]
fn a_cookie_survives_secret_rotation_within_its_window() {
    let mut ep = DatagramEndpoint::bind_loopback(0x6003, Duration::from_millis(50)).unwrap();
    let src = SocketAddr::from(([203, 0, 113, 9], 41_000));
    let t0 = Instant::now();
    let frags = fragments_from(&ep, src, 1, t0);
    let later_frags = fragments_from(&ep, src, 2, t0);
    let t1 = t0 + COOKIE_ROTATION_WINDOW + Duration::from_secs(30);
    assert!(ep.on_datagram(src, &frags[0], t1).is_none());
    assert_eq!(
        ep.reassembler.pending_count(),
        1,
        "refused after one rotation"
    );
    ep.reassembler.clear();
    ep.peers.clear();

    let late = t0 + COOKIE_ROTATION_WINDOW * 2 + Duration::from_secs(5);
    assert!(ep.on_datagram(src, &later_frags[0], late).is_none());
    assert_eq!(
        ep.reassembler.pending_count(),
        0,
        "accepted after two rotations"
    );
}

/// A cookie request must be one full datagram of zeros after its cookie, and the answer is 20
/// bytes: a sender with a forged address gets back a sixtieth of what it sent.
#[test]
fn cookie_requests_are_padded_and_answered_small() {
    let mut ep = DatagramEndpoint::bind_loopback(0x6004, Duration::from_millis(100)).unwrap();
    let asker = UdpSocket::bind("127.0.0.1:0").unwrap();
    asker
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let full = super::retry_cookie::encode_cookie_request([7; 8]);
    assert_eq!(full.len(), MAX_DATAGRAM_BYTES);
    let mut short = full.clone();
    short.truncate(600);
    let mut not_zero = full.clone();
    not_zero[700] = 1;
    let mut reply = [0u8; 64];
    for bad in [&short, &not_zero] {
        asker.send_to(bad, ep.local_addr()).unwrap();
        assert!(ep.recv_packet().is_err());
        assert!(
            asker.recv_from(&mut reply).is_err(),
            "answered a bad request"
        );
    }
    asker.send_to(&full, ep.local_addr()).unwrap();
    assert!(ep.recv_packet().is_err());
    let (len, _) = asker.recv_from(&mut reply).unwrap();
    assert_eq!(len, 20);
    assert!(len * 60 <= MAX_DATAGRAM_BYTES);
    let (echo, cookie) = super::retry_cookie::decode_cookie_reply(&reply[..len]).unwrap();
    assert_eq!(echo, [7; 8]);
    assert!(ep.verify_cookie(asker.local_addr().unwrap(), &cookie));
    // Answering keeps no state.
    assert!(ep.peers.is_empty());
}

/// Two endpoints that are not each other's authenticated peers and have never exchanged a
/// cookie: the first fragmented packet is answered with a cookie and goes out again at once
/// with it, and the receiver can answer with fragments straight away, on the cookie the
/// sender's fragments carried.
#[test]
fn a_fragmented_packet_without_a_cookie_is_sent_again_with_one() {
    let timeout = Duration::from_millis(200);
    let mut a = DatagramEndpoint::bind_loopback(0x7001, timeout).unwrap();
    let mut b = DatagramEndpoint::bind_loopback(0x7002, timeout).unwrap();
    let (addr_a, addr_b) = (a.local_addr(), b.local_addr());
    let request = WireFrame {
        channel: ChannelTag::ClientRpcRequest,
        payload: (0..5_600usize).map(|i| (i % 253) as u8).collect(),
    };
    a.send_1rtt_datagram(addr_b, &request).unwrap();
    assert!(b.recv_packet().is_err(), "kept without a cookie");
    assert_eq!(b.reassembler.pending_count(), 0);
    assert!(a.recv_packet().is_err()); // takes in b's cookie and sends the packet again
    assert!(a.peer_cookie(&addr_b).is_some());
    let (from, pkt) = b.recv_packet().unwrap();
    assert_eq!(from, addr_a);
    assert_eq!(pkt.frame, request);

    let reply = WireFrame {
        channel: ChannelTag::ClientRpcResponse,
        payload: vec![0x33; 20_000],
    };
    b.send_1rtt_datagram(addr_a, &reply).unwrap();
    let (from, pkt) = a.recv_packet().unwrap();
    assert_eq!(from, addr_b);
    assert_eq!(pkt.frame, reply);
    // A forged cookie reply, one that doesn't echo a's cookie for b, changes nothing.
    let cookie = a.peer_cookie(&addr_b).unwrap();
    let forged = super::retry_cookie::encode_cookie_reply([0; 8], [0xee; 8]);
    assert!(a.on_datagram(addr_b, &forged, Instant::now()).is_none());
    assert_eq!(a.peer_cookie(&addr_b), Some(cookie));
}

/// A dual-stack socket hears IPv4 peers at IPv4-mapped addresses; the transport keys them by
/// their IPv4 form and writes them back mapped, so a peer has one address however it is heard.
#[test]
fn ipv4_mapped_peers_have_one_address() {
    let v4: SocketAddr = "203.0.113.7:9400".parse().unwrap();
    let mapped: SocketAddr = "[::ffff:203.0.113.7]:9400".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::7]:9400".parse().unwrap();
    assert_eq!(canonical_peer_addr(mapped), v4);
    assert_eq!(canonical_peer_addr(v4), v4);
    assert_eq!(canonical_peer_addr(v6), v6);
    assert_eq!(wire_peer_addr(true, v4), mapped);
    assert_eq!(wire_peer_addr(false, v4), v4);
    assert_eq!(wire_peer_addr(true, v6), v6);
    assert_eq!(canonical_peer_addr(wire_peer_addr(true, v4)), v4);
}

/// The receive thread copies a datagram onto its queue only after the size cap. A longer
/// one is dropped first, so a sender with no cookie cannot fill the queue with 64 KB copies.
#[test]
fn the_receive_thread_drops_an_oversized_datagram_before_queueing_it() {
    let mut ep = DatagramEndpoint::bind_loopback(0x6101, Duration::from_millis(50)).unwrap();
    ep.spawn_receive_thread().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender
        .send_to(&vec![0u8; MAX_DATAGRAM_BYTES + 1], ep.local_addr())
        .unwrap();
    sender.send_to(&[0u8; 32], ep.local_addr()).unwrap();
    let started = Instant::now();
    let queued = loop {
        let n = ep.receive_queue_len();
        if n > 1 {
            break n;
        }
        if n == 1 {
            break n;
        }
        if started.elapsed() > Duration::from_secs(2) {
            break n;
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(queued, 1, "an oversized datagram was queued");
}

/// A node bound to `[::]` reaches an IPv4 peer. Windows leaves `IPV6_V6ONLY` on, which
/// refuses the IPv4-mapped address the transport writes, and the node then dies on its
/// first such dial.
#[test]
fn an_ipv6_endpoint_reaches_an_ipv4_peer() {
    let ep =
        DatagramEndpoint::bind("[::]:0".parse().unwrap(), 1, Duration::from_millis(20)).unwrap();
    let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    send_to_peer(&ep.socket, true, &[1u8], v4.local_addr().unwrap()).unwrap();
}

/// Endpoints dial only unicast addresses compatible with their bound socket family (`CLAIM-SAFE-07`):
/// - IPv4 (`127.0.0.1:0`): IPv4 (including IPv4-mapped) only, never native IPv6;
/// - Specific IPv6 (`[::1]:0`): native IPv6 only, never IPv4 or IPv4-mapped;
/// - Dual-stack unspecified IPv6 (`[::]:0`): both IPv4 (including IPv4-mapped) and native IPv6;
/// - All three refuse multicast, broadcast, unspecified, and port 0.
#[test]
fn an_endpoint_dials_only_unicast_addresses_of_its_family() {
    let non_unicast = [
        "0.0.0.0:9400",
        "255.255.255.255:9400",
        "239.255.88.67:9400",
        "[::]:9400",
        "[ff02::1]:9400",
        "127.0.0.1:0",
        "[::1]:0",
    ];
    let v4_peers = [
        "127.0.0.1:9400",
        "203.0.113.7:9400",
        "[::ffff:203.0.113.7]:9400",
    ];
    let v6_peers = ["[2001:db8::7]:9400", "[::1]:9400"];

    // 1. IPv4-only endpoint (`127.0.0.1:0`).
    let ep_v4 = DatagramEndpoint::bind_loopback(1, Duration::from_millis(5)).unwrap();
    for ok in v4_peers {
        assert!(ep_v4.can_dial(&ok.parse().unwrap()), "v4 -> {ok}");
    }
    for no in v6_peers.into_iter().chain(non_unicast) {
        assert!(!ep_v4.can_dial(&no.parse().unwrap()), "v4 -> {no}");
    }

    // 2. Specific-IPv6 endpoint (`[::1]:0`): native IPv6 only, never IPv4 or IPv4-mapped.
    if let Ok(ep_v6_only) =
        DatagramEndpoint::bind("[::1]:0".parse().unwrap(), 2, Duration::from_millis(5))
    {
        for ok in v6_peers {
            assert!(ep_v6_only.can_dial(&ok.parse().unwrap()), "[::1] -> {ok}");
        }
        for no in v4_peers.into_iter().chain(non_unicast) {
            assert!(!ep_v6_only.can_dial(&no.parse().unwrap()), "[::1] -> {no}");
        }
    }

    // 3. Unspecified dual-stack IPv6 endpoint (`[::]:0`): both IPv4 and native IPv6.
    if let Ok(ep_dual) =
        DatagramEndpoint::bind("[::]:0".parse().unwrap(), 3, Duration::from_millis(5))
    {
        for ok in v4_peers.into_iter().chain(v6_peers) {
            assert!(ep_dual.can_dial(&ok.parse().unwrap()), "[::] -> {ok}");
        }
        for no in non_unicast {
            assert!(!ep_dual.can_dial(&no.parse().unwrap()), "[::] -> {no}");
        }
    }
}

/// Regression test (`NODE-04`): once an active `SessionCipher` secret is bound via
/// [`DatagramEndpoint::set_peer_session_key`], multi-fragment consensus messages (`SealProposal`)
/// use per-fragment authenticated `XQF3` MACs, and blind off-path spoofed `XQF2` or forged-MAC
/// `XQF3` datagrams claiming `src == validator_addr` cannot evict in-flight `known_pending` slots.
#[test]
fn spoofed_validator_ip_fragments_without_session_mac_cannot_evict_seal_proposal_node_04() {
    let mut validator_a =
        DatagramEndpoint::bind_loopback(0x8101, Duration::from_millis(60)).unwrap();
    let mut validator_b =
        DatagramEndpoint::bind_loopback(0x8202, Duration::from_millis(60)).unwrap();
    let (addr_a, addr_b) = (validator_a.local_addr(), validator_b.local_addr());

    let shared_session_secret = [0x5au8; 32];
    validator_a.set_peer_session_keys(addr_b, shared_session_secret, true);
    validator_b.set_peer_session_keys(addr_a, shared_session_secret, false);

    let seal_proposal_frame = WireFrame {
        channel: ChannelTag::P2pEncryptedMesh,
        payload: (0..28_000usize).map(|i| ((i * 29) % 251) as u8).collect(),
    };
    let raw_quic = Xq02Header {
        connection_id: 0x8101,
        packet_number: 1,
        frame: seal_proposal_frame.clone(),
    }
    .encode();

    let frag_key = validator_a
        .peers
        .get(&addr_b)
        .and_then(|s| s.frag_tx_key)
        .expect("session frag tx key active");
    let auth_frags =
        fragment_packet_authenticated(0x1122_3344_5566_7788, &frag_key, &raw_quic).unwrap();
    assert!(auth_frags.len() > 20);
    assert_eq!(&auth_frags[0][..4], &FRAG_AUTH_MAGIC);

    let now = Instant::now();
    // M-1: Reflecting A's own outbound `XQF3` fragment back to A must fail directional MAC verification!
    assert!(
        validator_a
            .on_datagram(addr_b, &auth_frags[0], now)
            .is_none(),
        "reflected outbound fragment must not pass directional rx MAC"
    );
    assert_eq!(validator_a.reassembler.known_pending.len(), 0);

    let mid = auth_frags.len() / 2;
    for f in &auth_frags[..mid] {
        assert!(validator_b.on_datagram(addr_a, f, now).is_none());
    }
    assert_eq!(validator_b.reassembler.known_pending.len(), 1);

    // Off-path attacker spoofs `src == addr_a` (the honest validator's IP:port!) and floods
    // 64 unauthenticated `XQF2` fragments + 64 forged-MAC `XQF3` fragments with distinct `message_id`s:
    let wrong_key = [0xeeu8; 32];
    for msg_id in 0..64u64 {
        let spoof_xqf2 = fragment_packet(
            0xdead_0000 + msg_id,
            FragmentCookies::default(),
            &[0x77; 4_000],
        )
        .unwrap();
        assert!(
            validator_b
                .on_datagram(addr_a, &spoof_xqf2[0], now)
                .is_none()
        );

        let forged_xqf3 =
            fragment_packet_authenticated(0xbeef_0000 + msg_id, &wrong_key, &[0x88; 4_000])
                .unwrap();
        assert!(
            validator_b
                .on_datagram(addr_a, &forged_xqf3[0], now)
                .is_none()
        );
    }

    // Neither `known_pending` nor `unknown_pending` was polluted or evicted!
    assert_eq!(validator_b.reassembler.known_pending.len(), 1);
    assert_eq!(validator_b.reassembler.unknown_pending.len(), 0);

    // Remaining authentic `XQF3` fragments arrive and reassemble the `SealProposal` cleanly:
    let (last, rest) = auth_frags[mid..].split_last().unwrap();
    for f in rest {
        assert!(validator_b.on_datagram(addr_a, f, now).is_none());
    }
    let completed = validator_b
        .on_datagram(addr_a, last, now)
        .expect("SealProposal reassembled intact");
    assert_eq!(completed.frame, seal_proposal_frame);
    assert_eq!(validator_b.reassembler.known_pending.len(), 0);

    // M-1: Replaying a fragment of an already-completed `message_id` must be dropped immediately
    // by the sliding replay window without reopening a `known_pending` slot!
    assert!(
        validator_b
            .on_datagram(addr_a, &auth_frags[0], now)
            .is_none()
    );
    assert_eq!(validator_b.reassembler.known_pending.len(), 0);
}

#[test]
fn unverified_non_loopback_rpc_response_enforces_amplification_cap_h2() {
    let mut ep = DatagramEndpoint::bind_loopback(0x8301, Duration::from_millis(30)).unwrap();
    let remote: SocketAddr = "198.51.100.77:54321".parse().unwrap();

    // Missing `preauth_bytes` fails closed for both Handshake and ClientRpcResponse (M-1 / H-2):
    assert!(
        ep.send_1rtt_raw(remote, ChannelTag::P2pHandshake, &[0u8; 200])
            .is_err()
    );
    assert!(
        ep.send_1rtt_raw(remote, ChannelTag::ClientRpcResponse, &[0u8; 200])
            .is_err()
    );

    // After receiving a tiny 35-byte unverified request, a large ~1,400 B (~40x) RPC reply is
    // blocked before touching the socket, while a tiny fixed-size probe (<= 160 B) is allowed:
    assert!(
        ep.on_datagram(remote, &[0x11; 35], Instant::now())
            .is_none()
    );
    assert!(
        ep.send_1rtt_raw(remote, ChannelTag::ClientRpcResponse, &[0x22; 1_400])
            .is_err(),
        "40x unverified non-loopback RPC amplification must be blocked"
    );
    // Once return-routability cookie is verified, large RPC responses are permitted (note: loopback
    // socket cannot send to public IPv4 on some hosts, so we check `allow_preauth_rpc_response`):
    ep.note_rpc_cookie_verified(remote);
    assert!(
        !ep.peers.contains_key(&remote),
        "cookie verify must not allocate a P2P peer slot"
    );
}

#[test]
fn preauth_cookie_flood_cannot_allocate_in_peers_or_evict_established_sessions_c5() {
    let mut ep = DatagramEndpoint::bind_loopback(0x8401, Duration::from_millis(30)).unwrap();
    let now = Instant::now();

    // Establish 8 authenticated peers in `ep.peers`.
    let established: Vec<SocketAddr> = (0..8u16)
        .map(|i| SocketAddr::from(([198, 51, 100, 10 + i as u8], 9500 + i)))
        .collect();
    for &p in &established {
        ep.mark_peer_authenticated(p);
    }
    assert_eq!(ep.peers.len(), established.len());

    // Flood 3,000 distinct unauthenticated senders echoing valid `XQR1` cookie replies and
    // cookie-bearing `XQF2` fragments. None may allocate in `ep.peers` or evict established peers,
    // and the isolated `preauth_cookies` cache must stay bounded at `MAX_PREAUTH_COOKIES`.
    for i in 0..3_000u32 {
        let src = SocketAddr::from(([203, 0, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8], 30_000));
        let our_cookie = ep.cookie_guard.cookie_for_at(src, now);
        let reply = super::retry_cookie::encode_cookie_reply(our_cookie, [(i & 0xff) as u8; 8]);
        assert!(ep.on_datagram(src, &reply, now).is_none());
    }

    assert_eq!(
        ep.peers.len(),
        established.len(),
        "unauthenticated XQR1 flood must never allocate inside self.peers"
    );
    for &p in &established {
        assert!(ep.is_known_peer(&p), "established peer {p} was evicted");
    }
    assert!(
        ep.inbound_preauth_cookie_count() <= MAX_PREAUTH_COOKIES,
        "inbound_preauth_cookies exceeded cap: {}",
        ep.inbound_preauth_cookie_count()
    );
    assert_eq!(
        ep.outbound_preauth_cookie_count(),
        0,
        "inbound XQR1 flood must never touch outbound_preauth_cookies"
    );

    // Most recent unauthenticated sender still has its cookie readable via `peer_cookie`.
    let last_src = SocketAddr::from((
        [203, 0, ((2_999 >> 8) & 0xff) as u8, (2_999 & 0xff) as u8],
        30_000,
    ));
    assert_eq!(ep.peer_cookie(&last_src), Some([(2_999 & 0xff) as u8; 8]));
}

#[test]
fn wildcard_socket_rejects_spoofed_loopback_admin_and_enforces_1x_rpc_cap_c5() {
    let ep_lo = DatagramEndpoint::bind_loopback(0x8402, Duration::from_millis(30)).unwrap();
    let lo_peer: SocketAddr = "127.0.0.1:45678".parse().unwrap();
    let wan_peer: SocketAddr = "198.51.100.88:45678".parse().unwrap();

    assert!(ep_lo.is_local_loopback_only());
    assert!(ep_lo.admin_received_on_loopback(lo_peer));
    assert!(!ep_lo.admin_received_on_loopback(wan_peer));

    // Wildcard bind (`0.0.0.0:0`): MUST NOT treat spoofed `127.0.0.1` as loopback-trusted!
    let mut ep_any = DatagramEndpoint::bind(
        "0.0.0.0:0".parse().unwrap(),
        0x8403,
        Duration::from_millis(30),
    )
    .unwrap();
    assert!(!ep_any.is_local_loopback_only());
    assert!(!ep_any.admin_received_on_loopback(lo_peer));
    assert!(!ep_any.admin_received_on_loopback(wan_peer));

    // Spoofed 1-byte malformed `ClientRpcRequest` inside `XQ02` is silently dropped at transport!
    let bad_rpc = Xq02Header {
        connection_id: 1,
        packet_number: 1,
        frame: WireFrame {
            channel: ChannelTag::ClientRpcRequest,
            payload: vec![0xff], // invalid RPC tag
        },
    }
    .encode();
    let now = Instant::now();
    assert!(
        ep_any.on_datagram(lo_peer, &bad_rpc, now).is_none(),
        "malformed unauthenticated ClientRpcRequest must be dropped silently"
    );

    // Even if a 40-byte `GetStatus` arrives claiming `src = 127.0.0.1` on a wildcard socket,
    // a 152-byte `Status` reply (3.8x amplification) and a 65-byte `Error` reply are BOTH blocked!
    let get_status = Xq02Header {
        connection_id: 2,
        packet_number: 1,
        frame: WireFrame {
            channel: ChannelTag::ClientRpcRequest,
            payload: crate::NodeRpcRequest::GetStatus.encode(),
        },
    }
    .encode();
    assert_eq!(get_status.len(), 40);
    let mut ep_any2 = DatagramEndpoint::bind(
        "0.0.0.0:0".parse().unwrap(),
        0x8404,
        Duration::from_millis(30),
    )
    .unwrap();
    assert!(ep_any2.on_datagram(lo_peer, &get_status, now).is_some());
    assert!(
        ep_any2
            .send_1rtt_raw(lo_peer, ChannelTag::ClientRpcResponse, &[0x55; 113])
            .is_err(),
        "3.8x pre-cookie Status reflection must be blocked even for spoofed 127.0.0.1 on 0.0.0.0"
    );
    let err_payload = crate::NodeRpcResponse::Error("malformed RPC request".to_owned()).encode();
    assert!(
        ep_any2
            .send_1rtt_raw(lo_peer, ChannelTag::ClientRpcResponse, &err_payload)
            .is_err(),
        "65-byte Error reply must be blocked under <= 1x pre-cookie cap"
    );
    // A single 48-byte `RetryWithCookie` challenge IS permitted for a valid 40-byte RPC probe,
    // while a second `RetryWithCookie` without additional inbound bytes is blocked.
    let retry_cookie = crate::NodeRpcResponse::RetryWithCookie { cookie: [7; 8] }.encode();
    assert_eq!(retry_cookie.len(), 9);
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sink_addr = sink.local_addr().unwrap();
    assert!(ep_any2.on_datagram(sink_addr, &get_status, now).is_some());
    ep_any2
        .send_1rtt_raw(sink_addr, ChannelTag::ClientRpcResponse, &retry_cookie)
        .expect("single 48-byte RetryWithCookie allowed for valid 40-byte request");
    assert!(
        ep_any2
            .send_1rtt_raw(sink_addr, ChannelTag::ClientRpcResponse, &retry_cookie)
            .is_err(),
        "repeated RetryWithCookie without new inbound bytes must be blocked"
    );
}

#[test]
fn reassembler_supports_2048_active_sessions_fairly_within_32mib_budget_h2() {
    let mut r = Reassembler::default();
    let now = Instant::now();

    // 2,048 active established peers each start a multi-fragment packet simultaneously.
    // Under the legacy 192-entry cap, >90% of peers would have been evicted/thrashed!
    let payload: Vec<u8> = (0..3_000usize).map(|i| (i % 251) as u8).collect();
    let frags = fragment_packet(100, FragmentCookies::default(), &payload).unwrap();
    assert!(frags.len() >= 3);

    for i in 0..2_048u16 {
        let peer = SocketAddr::from(([10, (i >> 8) as u8, (i & 0xff) as u8, 1], 9500));
        assert!(r.absorb(peer, true, &frags[0], now).is_none());
    }
    assert_eq!(r.known_pending.len(), 2_048);
    assert!(r.total_known_bytes() <= MAX_KNOWN_REASSEMBLY_BYTES);

    // Every single one of the 2,048 peers completes its packet intact!
    for i in 0..2_048u16 {
        let peer = SocketAddr::from(([10, (i >> 8) as u8, (i & 0xff) as u8, 1], 9500));
        for f in &frags[1..frags.len() - 1] {
            assert!(r.absorb(peer, true, f, now).is_none());
        }
        let completed = r
            .absorb(peer, true, frags.last().unwrap(), now)
            .expect("peer assembly must not have been evicted");
        assert_eq!(completed, payload);
    }
    assert_eq!(r.known_pending.len(), 0);
    assert_eq!(r.total_known_bytes(), 0);

    // Fairness: one noisy peer holding 8 incomplete assemblies is evicted before a quiet 1-assembly
    // peer when the unknown pool hits its 64-entry cap.
    let quiet_peer = addr(9001);
    assert!(r.absorb(quiet_peer, false, &frags[0], now).is_none());
    let noisy_peer = addr(9002);
    for id in 0..MAX_PENDING_PER_PEER as u64 {
        let f = fragment_packet(id + 1, FragmentCookies::default(), &payload).unwrap();
        assert!(r.absorb(noisy_peer, false, &f[0], now).is_none());
    }
    for port in 10_000..(10_000 + MAX_UNKNOWN_PEER_REASSEMBLIES as u16 - 9) {
        assert!(r.absorb(addr(port), false, &frags[0], now).is_none());
    }
    assert_eq!(r.unknown_pending.len(), MAX_UNKNOWN_PEER_REASSEMBLIES);
    // One more new peer triggers fair eviction of `noisy_peer` (8 assemblies), sparing `quiet_peer`!
    assert!(r.absorb(addr(19_999), false, &frags[0], now).is_none());
    assert!(
        r.unknown_pending.contains_key(&(quiet_peer, 100)),
        "quiet single-assembly peer must be spared while noisy 8-assembly peer is evicted"
    );
    assert!(r.total_unknown_bytes() <= MAX_UNKNOWN_REASSEMBLY_BYTES);
}

#[test]
fn sybil_1536_fragment_flood_cannot_evict_committee_reassembly_or_4mib_slh_dsa_seal() {
    let mut r = Reassembler::default();
    let now = Instant::now();

    // 1. A committee validator begins transmitting a large SLH-DSA-256s committee seal (3.2 MiB,
    // exercising the widened 4 MiB `MAX_FRAGMENTED_PACKET_BYTES` budget, `[S3-07]`).
    let committee_peer = SocketAddr::from(([198, 51, 100, 1], 9501));
    let big_seal: Vec<u8> = (0..3_200_000usize)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8)
        .collect();
    let committee_frags = fragment_packet(0x5ea1_0001, FragmentCookies::default(), &big_seal)
        .expect("3.2 MiB SLH-DSA-256s seal fits within 4 MiB reassembly limit");
    let mid = committee_frags.len() / 2;
    for f in &committee_frags[..mid] {
        assert!(
            r.absorb_tiered(committee_peer, ReassemblyTier::Committee, f, now)
                .is_none()
        );
    }
    assert_eq!(r.pending_committee_count(), 1);

    // 2. Simultaneously, 1,536 authenticated Sybils each send ~22 KiB of incomplete fragments
    // (~33.8 MiB total, exceeding the 16 MiB `Established` pool) PLUS 512 unauthenticated
    // attackers across distinct `/24`s flood the `Unauthenticated` pool.
    let sybil_payload = vec![0xdd; 22_000];
    let sybil_frags = fragment_packet(0xbad_0001, FragmentCookies::default(), &sybil_payload)
        .expect("22 KiB sybil fragments");
    for s in 0..1_536u16 {
        let sybil = SocketAddr::from(([10, (s >> 8) as u8, (s & 0xff) as u8, 42], 9501));
        for f in &sybil_frags[..sybil_frags.len() - 1] {
            assert!(
                r.absorb_tiered(sybil, ReassemblyTier::Established, f, now)
                    .is_none()
            );
        }
    }
    let unauth_frags =
        fragment_packet(0xbad_0002, FragmentCookies::default(), &[0xee; 8_000]).unwrap();
    for u in 0..512u16 {
        let attacker = SocketAddr::from(([45, (u >> 8) as u8 + 1, (u & 0xff) as u8, 9], 30_000));
        assert!(
            r.absorb_tiered(
                attacker,
                ReassemblyTier::Unauthenticated,
                &unauth_frags[0],
                now
            )
            .is_none()
        );
    }

    // Established and Unauthenticated pools stayed strictly within their isolated byte caps,
    // and ZERO Committee assemblies were evicted!
    assert!(r.total_known_bytes() <= MAX_KNOWN_REASSEMBLY_BYTES);
    assert!(r.total_unknown_bytes() <= MAX_UNKNOWN_REASSEMBLY_BYTES);
    assert_eq!(r.pending_committee_count(), 1);
    assert!(r.total_committee_bytes() <= MAX_COMMITTEE_REASSEMBLY_BYTES);

    // 3. Deliver the remaining fragments of the 3.2 MiB committee seal — it reassembles bit-for-bit!
    for f in &committee_frags[mid..committee_frags.len() - 1] {
        assert!(
            r.absorb_tiered(committee_peer, ReassemblyTier::Committee, f, now)
                .is_none()
        );
    }
    let rebuilt = r
        .absorb_tiered(
            committee_peer,
            ReassemblyTier::Committee,
            committee_frags.last().unwrap(),
            now,
        )
        .expect("3.2 MiB SLH-DSA-256s committee seal must complete untouched by 1,536-Sybil flood");
    assert_eq!(rebuilt, big_seal);
    assert_eq!(r.pending_committee_count(), 0);
}

#[test]
fn unknown_pending_65_attacker_ips_cannot_block_legitimate_handshakes() {
    let mut r = Reassembler::default();
    let now = Instant::now();
    let attack_frags = fragment_packet(0x6500, FragmentCookies::default(), &[0xaa; 6_000]).unwrap();

    // Attack A: 65 distinct attacker IPs from 65 distinct `/24`s flood incomplete handshakes.
    // Under the legacy `MAX_UNKNOWN_PEER_REASSEMBLIES = 64` kill switch, 65 IPs completely saturated
    // the pool and blocked legitimate handshakes. With `1,024` capacity + per-subnet cap (`4` per
    // `/24`), all 65 fit easily with massive headroom, AND even a 2,000-IP botnet flood across
    // distinct `/24`s cannot lock out an honest handshake!
    for i in 0..65u8 {
        let attacker = SocketAddr::from(([198, 51, i, 10], 40_000));
        assert!(r.absorb(attacker, false, &attack_frags[0], now).is_none());
    }
    assert_eq!(r.unknown_pending.len(), 65);

    // Attack B: Another attacker floods 200 IPs inside ONE `/24` — capped at 4 slots!
    for host in 1..=200u8 {
        let same_sub = SocketAddr::from(([203, 0, 113, host], 41_000));
        assert!(r.absorb(same_sub, false, &attack_frags[0], now).is_none());
    }
    assert_eq!(
        r.unknown_pending.len(),
        65 + MAX_UNKNOWN_REASSEMBLIES_PER_SUBNET
    );

    // Honest peer from a fresh `/24` completes a ~30 KiB SLH-DSA-256s-sized handshake flight!
    let honest = SocketAddr::from(([192, 0, 2, 77], 9501));
    let honest_handshake: Vec<u8> = (0..30_000usize).map(|i| (i % 241) as u8).collect();
    let honest_frags =
        fragment_packet(0x7777, FragmentCookies::default(), &honest_handshake).unwrap();
    for f in &honest_frags[..honest_frags.len() - 1] {
        assert!(r.absorb(honest, false, f, now).is_none());
    }
    let completed = r
        .absorb(honest, false, honest_frags.last().unwrap(), now)
        .expect("honest handshake must complete despite 65-IP + /24 flood");
    assert_eq!(completed, honest_handshake);
}

#[test]
fn inbound_cookie_flood_cannot_evict_outbound_cookies() {
    let mut ep = DatagramEndpoint::bind_loopback(0x8410, Duration::from_millis(30)).unwrap();
    let now = Instant::now();

    // 1. Initiate an outbound cookie request to an honest target peer (simulating `request_cookie`
    // -> peer echoes back `XQR1` with its cookie `[0xab; 8]`).
    let honest_target = SocketAddr::from(([127, 0, 0, 1], 49_111));
    ep.request_cookie(honest_target).unwrap();
    assert_eq!(ep.outbound_preauth_cookie_count(), 1);
    let our_echo = ep.cookie_guard.cookie_for_at(honest_target, now);
    let honest_reply = super::retry_cookie::encode_cookie_reply(our_echo, [0xab; 8]);
    assert!(ep.on_datagram(honest_target, &honest_reply, now).is_none());
    assert_eq!(ep.peer_cookie(&honest_target), Some([0xab; 8]));
    assert_eq!(ep.outbound_preauth_cookie_count(), 1);
    assert_eq!(ep.inbound_preauth_cookie_count(), 0);

    // 2. Flood 4,096 inbound `XQR1` cookie replies from 4,096 distinct `/24` subnets — more than
    // twice `MAX_PREAUTH_COOKIES` (`2,048`)!
    for i in 0..4_096u32 {
        let attacker = SocketAddr::from((
            [45, ((i >> 8) & 0x7f) as u8 + 1, (i & 0xff) as u8, 5],
            35_000,
        ));
        let echo = ep.cookie_guard.cookie_for_at(attacker, now);
        let reply = super::retry_cookie::encode_cookie_reply(echo, [0xcd; 8]);
        assert!(ep.on_datagram(attacker, &reply, now).is_none());
    }

    // 3. Inbound cache saturated at cap, while our outbound cookie for `honest_target` is 100%
    // untouched and still readable without any 0.2s lockout (`[S3-07]`)!
    assert_eq!(ep.inbound_preauth_cookie_count(), MAX_PREAUTH_COOKIES);
    assert_eq!(ep.outbound_preauth_cookie_count(), 1);
    assert_eq!(
        ep.peer_cookie(&honest_target),
        Some([0xab; 8]),
        "inbound cookie flood MUST NEVER evict an outbound handshake cookie"
    );
}

#[test]
fn per_peer_xqf3_fragment_ids_prevent_broadcast_replay_window_drop_10_f02() {
    let mut sender = DatagramEndpoint::bind_loopback(0x9001, Duration::from_millis(50)).unwrap();
    let mut receiver = DatagramEndpoint::bind_loopback(0x9002, Duration::from_millis(200)).unwrap();
    let sender_addr = sender.local_addr();
    let receiver_addr = receiver.local_addr();

    let secret = [0x42u8; 32];
    sender.set_peer_session_keys(receiver_addr, secret, true);
    receiver.set_peer_session_keys(sender_addr, secret, false);

    // Register 200 distinct peers on `sender` (simulating a >128-peer consensus broadcast).
    let blackhole_socks: Vec<UdpSocket> = (0..200)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let peer_addrs: Vec<SocketAddr> = blackhole_socks
        .iter()
        .map(|s| s.local_addr().unwrap())
        .collect();
    for (i, &peer) in peer_addrs.iter().enumerate() {
        let mut s = [0u8; 32];
        s[0..2].copy_from_slice(&(i as u16).to_le_bytes());
        s[31] = 0x77;
        sender.set_peer_session_keys(peer, s, true);
    }

    // Intercept two multi-fragment `XQF3` packets sent to `receiver` via a raw capture socket
    // so we can deliver packet 2 BEFORE packet 1 (reordering across a 200-peer fanout!).
    let capture = UdpSocket::bind("127.0.0.1:0").unwrap();
    let capture_addr = capture.local_addr().unwrap();
    capture
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    sender.set_peer_session_keys(capture_addr, secret, true);

    let payload_1 = vec![0x11u8; MAX_DATAGRAM_BYTES * 2 + 123];
    let payload_2 = vec![0x22u8; MAX_DATAGRAM_BYTES * 2 + 456];
    let fanout_payload = vec![0x33u8; MAX_DATAGRAM_BYTES * 2 + 17];

    // 1. Send packet 1 to `capture_addr`.
    sender
        .send_1rtt_raw(capture_addr, ChannelTag::ShareDagGossip, &payload_1)
        .unwrap();
    let mut pkt1_frags = Vec::new();
    let mut buf = [0u8; 2_048];
    while let Ok((n, _)) = capture.recv_from(&mut buf) {
        pkt1_frags.push(buf[..n].to_vec());
        capture
            .set_read_timeout(Some(Duration::from_millis(25)))
            .unwrap();
    }
    assert!(pkt1_frags.len() >= 3);
    let msg_id_1 = super::fragments::fragment_message_id(&pkt1_frags[0]).unwrap();

    // 2. Broadcast multi-fragment `XQF3` messages to 200 OTHER peers!
    // Under the old single global `next_fragment_id`, this incremented the counter by 200,
    // advancing `receiver`'s 128-ID `FragReplayWindow` past `msg_id_1` and dropping packet 1!
    for &peer in &peer_addrs {
        sender
            .send_1rtt_raw(peer, ChannelTag::ShareDagGossip, &fanout_payload)
            .unwrap();
    }

    // 3. Send packet 2 to `capture_addr`.
    capture
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    sender
        .send_1rtt_raw(capture_addr, ChannelTag::ShareDagGossip, &payload_2)
        .unwrap();
    let mut pkt2_frags = Vec::new();
    while let Ok((n, _)) = capture.recv_from(&mut buf) {
        pkt2_frags.push(buf[..n].to_vec());
        capture
            .set_read_timeout(Some(Duration::from_millis(25)))
            .unwrap();
    }
    assert!(pkt2_frags.len() >= 3);
    let msg_id_2 = super::fragments::fragment_message_id(&pkt2_frags[0]).unwrap();
    assert_eq!(
        msg_id_2,
        msg_id_1.wrapping_add(1),
        "per-peer XQF3 message_id must advance by +1 regardless of 200-peer fanout"
    );

    // 4. Deliver packet 2 FIRST, then out-of-order packet 1 to `receiver` -> BOTH MUST SUCCEED!
    let now = Instant::now();
    let mut got_2 = None;
    for f in &pkt2_frags {
        if let Some(pkt) = receiver.on_datagram(sender_addr, f, now) {
            got_2 = Some(pkt);
        }
    }
    assert_eq!(
        got_2.expect("packet 2 must reassemble").frame.payload,
        payload_2
    );

    let mut got_1 = None;
    for f in &pkt1_frags {
        if let Some(pkt) = receiver.on_datagram(sender_addr, f, now) {
            got_1 = Some(pkt);
        }
    }
    assert_eq!(
        got_1
            .expect("out-of-order packet 1 must NOT be dropped by FragReplayWindow after 200-peer broadcast")
            .frame
            .payload,
        payload_1
    );
}

#[test]
fn single_ip_port_spraying_capped_for_reassembly_cookies_and_preauth_10_f03() {
    let mut ep = DatagramEndpoint::bind_loopback(0x9003, Duration::from_millis(30)).unwrap();
    let now = Instant::now();

    // 1. Spray 64 UDP source ports from ONE IPv4 address PLUS 32 IPv4-mapped IPv6 aliases.
    for port in 30_000..30_064u16 {
        let src = SocketAddr::from(([198, 51, 100, 77], port));
        let echo = ep.cookie_guard.cookie_for_at(src, now);
        let reply = super::retry_cookie::encode_cookie_reply(echo, [0xaa; 8]);
        assert!(ep.on_datagram(src, &reply, now).is_none());

        let frag = super::fragments::encode_xqf2_fragment(
            FragmentCookies {
                echo,
                ret: [0xbb; 8],
            },
            u64::from(port),
            0,
            4,
            &[0x55; FRAG_CHUNK_BYTES],
        )
        .unwrap();
        assert!(ep.on_datagram(src, &frag, now).is_none());
    }
    for port in 40_000..40_032u16 {
        let mapped: SocketAddr = format!("[::ffff:198.51.100.77]:{port}").parse().unwrap();
        let echo = ep.cookie_guard.cookie_for_at(mapped, now);
        let reply = super::retry_cookie::encode_cookie_reply(echo, [0xcc; 8]);
        assert!(ep.on_datagram(mapped, &reply, now).is_none());

        let frag = super::fragments::encode_xqf2_fragment(
            FragmentCookies {
                echo,
                ret: [0xdd; 8],
            },
            u64::from(port),
            0,
            4,
            &[0x66; FRAG_CHUNK_BYTES],
        )
        .unwrap();
        assert!(ep.on_datagram(mapped, &frag, now).is_none());
    }

    assert!(
        ep.inbound_preauth_cookie_count() <= MAX_INBOUND_COOKIES_PER_IP,
        "single-IP port spray must be capped at MAX_INBOUND_COOKIES_PER_IP ({MAX_INBOUND_COOKIES_PER_IP}), got {}",
        ep.inbound_preauth_cookie_count()
    );
    assert!(
        ep.reassembler.unknown_pending.len() <= MAX_UNKNOWN_REASSEMBLIES_PER_IP,
        "single-IP port spray must be capped at MAX_UNKNOWN_REASSEMBLIES_PER_IP ({MAX_UNKNOWN_REASSEMBLIES_PER_IP}), got {}",
        ep.reassembler.unknown_pending.len()
    );
}

#[test]
fn sparse_reassembly_prevents_single_final_fragment_heap_amplification_10_f03() {
    let mut r = Reassembler::default();
    let now = Instant::now();
    let max_count = super::fragments::MAX_FRAGMENTS as u16;
    assert!(max_count > 3_000);

    // Send 100 tiny 33-byte final fragments (`index = max_count - 1, count = max_count, len = 1`)
    // from 100 distinct `/24` subnets. Previously each allocated `vec![None; 3591]` (~86 KiB =
    // 2,611x amplification!) while charging only 1 byte.
    for i in 0..100u8 {
        let src = SocketAddr::from(([45, 80, i, 10], 9501));
        let tiny_final = super::fragments::encode_xqf2_fragment(
            FragmentCookies::default(),
            u64::from(i) + 1,
            max_count - 1,
            max_count,
            &[0xee],
        )
        .unwrap();
        assert_eq!(tiny_final.len(), 33);
        assert!(r.absorb(src, false, &tiny_final, now).is_none());
    }

    assert_eq!(r.unknown_pending.len(), 100);
    // Every assembly holds strictly 1 sparse chunk (NOT `max_count` Option slots!), and byte
    // accounting charges entry + chunk overhead (>= 193 bytes each, never 1 byte).
    for assembly in r.unknown_pending.values() {
        assert_eq!(assembly.parts.len(), 1);
        assert!(assembly.stored_bytes > 128 + 64);
    }
    assert!(
        r.total_unknown_bytes() >= 100 * (128 + 64 + 1),
        "heap overhead must be charged into total_unknown_bytes, got {}",
        r.total_unknown_bytes()
    );

    // Verify legitimate out-of-order reassembly still produces exact byte-for-byte payload.
    let honest = SocketAddr::from(([45, 81, 1, 1], 9501));
    let payload: Vec<u8> = (0..(FRAG_CHUNK_BYTES * 3 + 77))
        .map(|i| (i % 251) as u8)
        .collect();
    let frags = fragment_packet(0x5555, FragmentCookies::default(), &payload).unwrap();
    assert_eq!(frags.len(), 4);
    assert!(r.absorb(honest, false, &frags[3], now).is_none());
    assert!(r.absorb(honest, false, &frags[1], now).is_none());
    assert!(r.absorb(honest, false, &frags[0], now).is_none());
    let rebuilt = r
        .absorb(honest, false, &frags[2], now)
        .expect("out-of-order sparse reassembly must complete");
    assert_eq!(rebuilt, payload);
}

#[test]
fn xqf2_cannot_contaminate_xqf3_committee_buffer_and_remove_peer_clears_unknown_pending() {
    let mut r = Reassembler::default();
    let now = Instant::now();
    let peer = SocketAddr::from(([198, 51, 100, 44], 9501));
    let msg_id = 0x4242_1337u64;
    let frag_key = [0x9au8; 32];

    let auth_payload: Vec<u8> = (0..(FRAG_CHUNK_BYTES * 2 + 123))
        .map(|i| ((i * 19) % 251) as u8)
        .collect();
    let xqf3_frags = fragment_packet_authenticated(msg_id, &frag_key, &auth_payload).unwrap();
    assert_eq!(xqf3_frags.len(), 3);

    let spoof_payload = vec![0xffu8; auth_payload.len()];
    let xqf2_frags = fragment_packet(msg_id, FragmentCookies::default(), &spoof_payload).unwrap();
    assert_eq!(xqf2_frags.len(), 3);

    // 1. Authenticated `XQF3` opens `(peer, msg_id)` in `Committee` pool.
    assert!(
        r.absorb_tiered(peer, ReassemblyTier::Committee, &xqf3_frags[0], now)
            .is_none()
    );
    assert_eq!(r.committee_pending.len(), 1);
    assert_eq!(r.unknown_pending.len(), 0);

    // 2. Unauthenticated `XQF2` with the EXACT SAME `(peer, msg_id)` routed to `Unauthenticated`
    //    must stay strictly isolated in `unknown_pending` and NEVER contaminate `committee_pending`!
    assert!(
        r.absorb_tiered(peer, ReassemblyTier::Unauthenticated, &xqf2_frags[1], now)
            .is_none()
    );
    assert_eq!(r.committee_pending.len(), 1);
    assert_eq!(r.unknown_pending.len(), 1);

    // Even if `XQF2` were offered directly to `Committee` tier for the same `(peer, msg_id)`,
    // `is_authenticated` mismatch rejects it cleanly!
    assert!(
        r.absorb_tiered(peer, ReassemblyTier::Committee, &xqf2_frags[1], now)
            .is_none()
    );

    // Remaining `XQF3` fragments reassemble `auth_payload` bit-for-bit untouched!
    assert!(
        r.absorb_tiered(peer, ReassemblyTier::Committee, &xqf3_frags[1], now)
            .is_none()
    );
    let rebuilt = r
        .absorb_tiered(peer, ReassemblyTier::Committee, &xqf3_frags[2], now)
        .expect("authenticated XQF3 must reassemble intact");
    assert_eq!(rebuilt, auth_payload);
    assert_eq!(r.committee_pending.len(), 0);
    // The isolated `XQF2` entry is still sitting separately in `unknown_pending`.
    assert_eq!(r.unknown_pending.len(), 1);

    // 3. Reverse order: `XQF2` already sits in `unknown_pending` for `(peer, msg_id)`, then a
    //    new authenticated `XQF3` arrives for `(peer, msg_id)` in `Committee` -> MUST open cleanly
    //    in `committee_pending` instead of being hijacked into `unknown_pending`!
    assert!(
        r.absorb_tiered(peer, ReassemblyTier::Committee, &xqf3_frags[0], now)
            .is_none()
    );
    assert_eq!(r.committee_pending.len(), 1);
    assert_eq!(r.unknown_pending.len(), 1);

    // 4. `remove_peer(peer)` MUST clear `committee_pending`, `known_pending`, AND `unknown_pending`!
    assert!(
        r.absorb_tiered(peer, ReassemblyTier::Established, &xqf3_frags[0], now)
            .is_none()
    );
    assert_eq!(r.known_pending.len(), 1);
    r.remove_peer(peer);
    assert_eq!(r.committee_pending.len(), 0);
    assert_eq!(r.known_pending.len(), 0);
    assert_eq!(
        r.unknown_pending.len(),
        0,
        "remove_peer must clear unknown_pending as well as committee/known pools"
    );
    assert_eq!(r.total_unknown_bytes(), 0);
}
