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

use super::*;

#[test]
fn deterministic_daily_rendezvous_info_hash_rotates_and_isolates_chains() {
    let day_100 = rendezvous_info_hash("credits-mainnet", 1, 100);
    let day_100_again = rendezvous_info_hash("credits-mainnet", 1, 100);
    let day_101 = rendezvous_info_hash("credits-mainnet", 1, 101);
    let other_run = rendezvous_info_hash("credits-mainnet", 2, 100);
    let other_chain = rendezvous_info_hash("credits-testnet", 1, 100);

    assert_eq!(day_100, day_100_again);
    assert_ne!(day_100, day_101);
    assert_ne!(day_100, other_run);
    assert_ne!(day_100, other_chain);

    let pair = active_rendezvous_info_hashes("credits-mainnet", 1, 101 * SECONDS_PER_UTC_DAY + 5);
    assert_eq!(pair, [day_101, day_100]);
}

#[test]
fn bep5_krpc_bencode_roundtrips_compact_peer_extraction_and_mock_router_walk() {
    let tx_id = b"x1";
    let local_id = [0x42u8; 20];
    let info_hash = rendezvous_info_hash("credits-mainnet", 1, 20_500);

    // 1. Query round-trips (`get_peers`, `find_node`, `announce_peer`):
    let gp = encode_get_peers(tx_id, &local_id, &info_hash);
    let gp_dec = decode_krpc_peers_and_nodes(&gp).expect("decode get_peers");
    assert_eq!(gp_dec.tx_id, tx_id);
    assert_eq!(gp_dec.query_method.as_deref(), Some("get_peers"));
    assert_eq!(gp_dec.responder_id, Some(local_id));
    assert_eq!(gp_dec.target_or_info_hash, Some(info_hash));

    let fn_pkt = encode_find_node(b"f9", &local_id, &[0x99; 20]);
    let fn_dec = decode_krpc_peers_and_nodes(&fn_pkt).expect("decode find_node");
    assert_eq!(fn_dec.query_method.as_deref(), Some("find_node"));
    assert_eq!(fn_dec.target_or_info_hash, Some([0x99; 20]));

    let ann = encode_announce_peer(b"a7", &local_id, &info_hash, 9501, b"tok-xyz", true);
    let ann_dec = decode_krpc_peers_and_nodes(&ann).expect("decode announce_peer");
    assert_eq!(ann_dec.query_method.as_deref(), Some("announce_peer"));
    assert_eq!(ann_dec.announced_port, Some(9501));
    assert!(ann_dec.implied_port);
    assert_eq!(ann_dec.token.as_deref(), Some(&b"tok-xyz"[..]));

    // 2. Response round-trip with compact 6-byte `values` and 26-byte `nodes`:
    let peer1: SocketAddrV4 = "203.0.113.15:9501".parse().unwrap();
    let peer2: SocketAddrV4 = "198.51.100.88:9502".parse().unwrap();
    let node1 = MainlineDhtNode {
        node_id: [0x11; 20],
        addr: "192.0.2.44:6881".parse().unwrap(),
    };
    let resp_bytes =
        encode_get_peers_response(tx_id, &[0x77; 20], &[peer1, peer2], &[node1], b"write-tok");
    let resp_dec = decode_krpc_peers_and_nodes(&resp_bytes).expect("decode KRPC response");
    assert_eq!(resp_dec.tx_id, tx_id);
    assert_eq!(resp_dec.responder_id, Some([0x77; 20]));
    assert_eq!(
        resp_dec.peers,
        vec![SocketAddr::V4(peer1), SocketAddr::V4(peer2)]
    );
    assert_eq!(resp_dec.nodes, vec![node1]);
    assert_eq!(resp_dec.token.as_deref(), Some(&b"write-tok"[..]));

    // Malformed / deeply nested bencode is safely rejected without panic:
    assert!(decode_krpc_peers_and_nodes(b"").is_none());
    assert!(decode_krpc_peers_and_nodes(b"d1:ti-0ee").is_none());
    assert!(decode_krpc_peers_and_nodes(b"d1:t02:abe").is_none());
    let deep_lists = vec![b'l'; 40];
    assert!(decode_krpc_peers_and_nodes(&deep_lists).is_none());

    // 3. Offline loopback 2-hop BEP-5 DHT walk (`router -> closer node -> target Credits peer`):
    let router_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let closer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let router_addr = router_sock.local_addr().unwrap();
    let SocketAddr::V4(closer_v4) = closer_sock.local_addr().unwrap() else {
        unreachable!()
    };
    let advertised_xcr_peer: SocketAddrV4 = "203.0.113.200:9501".parse().unwrap();

    let server_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 1_500];
        // Hop 1: `router_sock` receives `get_peers` and returns `closer_v4` in `nodes`:
        let (n1, src1) = router_sock.recv_from(&mut buf).unwrap();
        let q1 = decode_krpc_peers_and_nodes(&buf[..n1]).unwrap();
        let reply1 = encode_get_peers_response(
            &q1.tx_id,
            &[0x10; 20],
            &[],
            &[MainlineDhtNode {
                node_id: info_hash,
                addr: closer_v4,
            }],
            b"",
        );
        router_sock.send_to(&reply1, src1).unwrap();

        // Hop 2: `closer_sock` receives `get_peers` and returns `advertised_xcr_peer` + `token`:
        let (n2, src2) = closer_sock.recv_from(&mut buf).unwrap();
        let q2 = decode_krpc_peers_and_nodes(&buf[..n2]).unwrap();
        let reply2 =
            encode_get_peers_response(&q2.tx_id, &info_hash, &[advertised_xcr_peer], &[], b"tok42");
        closer_sock.send_to(&reply2, src2).unwrap();

        // Also verify client automatically sent `announce_peer` with `tok42`:
        closer_sock
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let (n3, _) = closer_sock.recv_from(&mut buf).unwrap();
        let q3 = decode_krpc_peers_and_nodes(&buf[..n3]).unwrap();
        assert_eq!(q3.query_method.as_deref(), Some("announce_peer"));
        assert_eq!(q3.announced_port, Some(9505));
        assert_eq!(q3.token.as_deref(), Some(&b"tok42"[..]));
    });

    let found = query_mainline_dht_endpoints(
        &[router_addr],
        &local_id,
        &info_hash,
        Some(9505),
        Duration::from_millis(500),
    )
    .unwrap();
    assert_eq!(found, vec![SocketAddr::V4(advertised_xcr_peer)]);
    server_thread.join().unwrap();
}

#[test]
fn lan_rendezvous_beacon_is_not_a_dial_target_and_isolates_chain_id() {
    let addr_laptop_a = Address::from_bytes([0xa1; 32]);
    let addr_laptop_b = Address::from_bytes([0xb2; 32]);
    let addr_foreign = Address::from_bytes([0xc3; 32]);

    let mut laptop_b = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:9".parse().unwrap(),
        "credits-lan",
        7,
        addr_laptop_b,
        [0x22; 32],
        9502,
    )
    .unwrap();
    let target = laptop_b.local_beacon_addr().unwrap();
    laptop_b.set_target_addr(target);

    let laptop_a = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        target,
        "credits-lan",
        7,
        addr_laptop_a,
        [0x11; 32],
        9501,
    )
    .unwrap();
    let wrong_chain = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        target,
        "other-chain",
        7,
        addr_foreign,
        [0x33; 32],
        9503,
    )
    .unwrap();
    let wrong_run = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        target,
        "credits-lan",
        8,
        addr_foreign,
        [0x33; 32],
        9504,
    )
    .unwrap();

    // Send self-echo (`laptop_b`), wrong chain, wrong run, and genuine `laptop_a` beacon:
    laptop_b.send_beacon().unwrap();
    wrong_chain.send_beacon().unwrap();
    wrong_run.send_beacon().unwrap();
    laptop_a.send_beacon().unwrap();

    let deadline = Instant::now() + Duration::from_millis(250);
    let mut peers = Vec::new();
    while Instant::now() < deadline && peers.is_empty() {
        peers = laptop_b.poll_discovered_peers();
        if peers.is_empty() {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert!(
        peers.is_empty(),
        "an unkeyed beacon must not become a dial target"
    );

    let good = LanRendezvousFrame {
        node_address: addr_laptop_a,
        static_x25519: [0x11; 32],
        p2p_port: 9501,
        nonce: 1,
    };
    assert_eq!(
        LanRendezvousFrame::decode(&good.encode("credits-lan", 7), "credits-lan", 7),
        Some(good)
    );
    assert!(LanRendezvousFrame::decode(&good.encode("other-chain", 7), "credits-lan", 7).is_none());
    assert!(LanRendezvousFrame::decode(&good.encode("credits-lan", 8), "credits-lan", 7).is_none());
}

#[test]
fn two_packet_udp_hole_punch_coordinator_connects_cone_nat_peers_and_refuses_symmetric() {
    let timeout = Duration::from_millis(250);
    let mut ep_home_a = DatagramEndpoint::bind_loopback(0x1111, timeout).unwrap();
    let mut ep_home_b = DatagramEndpoint::bind_loopback(0x2222, timeout).unwrap();

    let peer_a = PeerDescriptor::new(
        Address::from_bytes([0x0a; 32]),
        [0xaa; 32],
        "192.168.1.10:9400".parse().unwrap(),
    );
    let peer_b = PeerDescriptor::new(
        Address::from_bytes([0x0b; 32]),
        [0xbb; 32],
        "10.0.0.20:9400".parse().unwrap(),
    );
    let peer_sym = PeerDescriptor::new(
        Address::from_bytes([0x0c; 32]),
        [0xcc; 32],
        "10.0.0.30:9400".parse().unwrap(),
    );

    // Classify home routers via `NatDetector` STUN-style quorum observations from 3 distinct /16 peers:
    let r1: SocketAddr = "198.51.100.1:9501".parse().unwrap();
    let r2: SocketAddr = "203.0.113.2:9501".parse().unwrap();
    let r3: SocketAddr = "192.0.2.3:9501".parse().unwrap();

    let mut det_a = NatDetector::new(peer_a.socket_addr);
    det_a.record_observation(r1, ep_home_a.local_addr());
    det_a.record_observation(r2, ep_home_a.local_addr());
    det_a.record_observation(r3, ep_home_a.local_addr());

    let mut det_b = NatDetector::new(peer_b.socket_addr);
    det_b.record_observation(r1, ep_home_b.local_addr());
    det_b.record_observation(r2, ep_home_b.local_addr());
    det_b.record_observation(r3, ep_home_b.local_addr());

    let mut det_sym = NatDetector::new(peer_sym.socket_addr);
    det_sym.record_observation(r1, "203.0.113.55:40001".parse().unwrap());
    det_sym.record_observation(r2, "203.0.113.55:40999".parse().unwrap());
    det_sym.record_observation(r3, "203.0.113.55:41555".parse().unwrap());

    let mut relay = HolePunchRelay::new();
    relay.register_from_detector(peer_a.clone(), &det_a);
    relay.register_from_detector(peer_b.clone(), &det_b);
    relay.register_from_detector(peer_sym.clone(), &det_sym);

    // Symmetric NAT cannot be direct-punched -> coordinator returns `None` so EdgeRelay is used:
    assert!(
        relay
            .coordinate_pair(&peer_a.address, &peer_sym.address)
            .is_none()
    );

    // Two Endpoint-Independent Cone NAT peers get matching 2-packet punch plans:
    let (plan_a, plan_b) = relay
        .coordinate_pair(&peer_a.address, &peer_b.address)
        .expect("coordinate cone NAT pair");
    assert_eq!(plan_a.session_nonce, plan_b.session_nonce);
    assert_eq!(plan_a.probe_packets, 2);
    assert_eq!(plan_a.target_external_addr, ep_home_b.local_addr());
    assert_eq!(plan_b.target_external_addr, ep_home_a.local_addr());

    // Wire round-trip of `HolePunchPlan`:
    let decoded_a = HolePunchPlan::decode(&plan_a.encode()).unwrap();
    assert_eq!(decoded_a, plan_a);

    // Both peers execute their 2-packet UDP punch simultaneously and authenticate each other's probes!
    assert_eq!(
        decoded_a
            .execute_punch(&mut ep_home_a, &peer_a.address)
            .unwrap(),
        2
    );
    assert_eq!(
        plan_b
            .execute_punch(&mut ep_home_b, &peer_b.address)
            .unwrap(),
        2
    );

    for expected_seq in 0..2u8 {
        let (src_on_b, pkt_on_b) = ep_home_b.recv_packet().unwrap();
        assert_eq!(src_on_b, ep_home_a.local_addr());
        let (sender_a, nonce_a, seq_a) = HolePunchPlan::verify_probe_payload(
            &pkt_on_b.frame.payload,
            &peer_b.address,
            Some(plan_b.session_nonce),
        )
        .expect("authentic hole-punch probe from A");
        assert_eq!(sender_a, peer_a.address);
        assert_eq!(nonce_a, plan_b.session_nonce);
        assert_eq!(seq_a, expected_seq);
        assert!(
            HolePunchPlan::return_routability_cookie(&pkt_on_b.frame.payload).is_none(),
            "a probe tag is not a return-routability cookie"
        );
    }
}

#[test]
fn hole_punch_probes_carry_no_return_routability_cookie() {
    let sender = Address::from_bytes([0x11; 32]);
    let target = Address::from_bytes([0x22; 32]);
    let plan = HolePunchPlan {
        session_nonce: 7,
        target_peer: target,
        target_static_x25519: [0x33; 32],
        target_external_addr: "8.8.8.8:9501".parse().unwrap(),
        probe_packets: 2,
        retry_spacing_ms: 25,
    };
    let raw = plan.encode_probe_payload(&sender, 0);
    assert!(HolePunchPlan::verify_probe_payload(&raw, &target, Some(plan.session_nonce)).is_some());
    assert!(
        HolePunchPlan::verify_probe_payload(&raw, &target, None).is_none(),
        "C-5: unsolicited probe without an active expected_session_nonce must be rejected"
    );
    assert!(HolePunchPlan::return_routability_cookie(&raw).is_none());
    let handshake = crate::P2pHandshakePacket::HolePunchProbe { sender }.encode();
    assert!(HolePunchPlan::return_routability_cookie(&handshake).is_none());
}

#[test]
fn hole_punch_bounds_target_validation_relay_cap_and_krpc_tx_id_verification() {
    // 1. `HolePunchPlan` enforces `1 <= probe_packets <= 8` and public IP targets.
    let base_plan = HolePunchPlan {
        session_nonce: 0x1234_5678,
        target_peer: Address::from_bytes([0x44; 32]),
        target_static_x25519: [0x55; 32],
        target_external_addr: "8.8.8.8:9501".parse().unwrap(),
        probe_packets: 8,
        retry_spacing_ms: 25,
    };
    assert_eq!(HolePunchPlan::decode(&base_plan.encode()), Some(base_plan));

    let mut too_many_probes = base_plan;
    too_many_probes.probe_packets = 9;
    assert!(HolePunchPlan::decode(&too_many_probes.encode()).is_none());

    let mut zero_probes = base_plan;
    zero_probes.probe_packets = 0;
    assert!(HolePunchPlan::decode(&zero_probes.encode()).is_none());

    // `execute_punch` also clamps in-memory `probe_packets` at `<= 8` and rejects non-public targets:
    let mut ep = DatagramEndpoint::bind_loopback(0x7001, Duration::from_millis(50)).unwrap();
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut burst_plan = base_plan;
    burst_plan.target_external_addr = sink.local_addr().unwrap();
    burst_plan.probe_packets = 200;
    assert_eq!(
        burst_plan
            .execute_punch(&mut ep, &Address::from_bytes([0x11; 32]))
            .unwrap(),
        8
    );

    for bad_target in [
        "10.0.0.1:9501",
        "192.168.1.5:9501",
        "100.64.0.1:9501",
        "203.0.113.5:9501",
        "224.0.0.1:9501",
        "[2001:db8::1]:9501",
        "[::ffff:10.0.0.1]:9501",
        "8.8.8.8:0",
    ] {
        let mut bad_plan = base_plan;
        bad_plan.target_external_addr = bad_target.parse().unwrap();
        assert!(
            HolePunchPlan::decode(&bad_plan.encode()).is_none(),
            "must reject {bad_target}"
        );
        assert!(
            bad_plan
                .execute_punch(&mut ep, &Address::from_bytes([0x11; 32]))
                .is_err(),
            "execute_punch must reject {bad_target}"
        );
    }

    // 2. `HolePunchRelay` caps `peers <= 4_096` and refuses non-public external mappings.
    let mut relay = HolePunchRelay::new();
    let bad_peer_a = PeerDescriptor::new(
        Address::from_bytes([0xf1; 32]),
        [1; 32],
        "192.168.1.2:9400".parse().unwrap(),
    );
    let bad_peer_b = PeerDescriptor::new(
        Address::from_bytes([0xf2; 32]),
        [2; 32],
        "192.168.1.3:9400".parse().unwrap(),
    );
    relay.register_peer(
        bad_peer_a.clone(),
        NatTopology::PublicDirect("100.64.0.10:9501".parse().unwrap()),
    );
    relay.register_peer(
        bad_peer_b.clone(),
        NatTopology::PublicDirect("8.8.8.8:9501".parse().unwrap()),
    );
    assert!(
        relay
            .coordinate_pair(&bad_peer_a.address, &bad_peer_b.address)
            .is_none()
    );

    for i in 0..(HolePunchRelay::MAX_PEERS + 128) {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        // Spread across distinct `/24` subnets so per-subnet cap does not cap before MAX_PEERS.
        let octet2 = ((i / 250) % 200) as u8 + 1;
        let octet3 = (i % 250) as u8 + 1;
        let sock = SocketAddr::from(([45, octet2, octet3, 1], 9501));
        let desc = PeerDescriptor::new(Address::from_bytes(id), [0x33; 32], sock);
        relay.register_peer(desc, NatTopology::PublicDirect(sock));
    }
    assert_eq!(relay.peer_count(), HolePunchRelay::MAX_PEERS);

    // 3. `query_mainline_dht_endpoints` verifies the 8-byte KRPC `t` transaction ID and sender (`LO-08`).
    let router_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let attacker_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let router_addr = router_sock.local_addr().unwrap();
    let poisoned_peer: SocketAddrV4 = "6.6.6.6:9501".parse().unwrap();
    let genuine_peer: SocketAddrV4 = "8.8.8.8:9501".parse().unwrap();
    let info_hash = rendezvous_info_hash("credits-mainnet", 1, 21_000);

    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 1_500];
        let (n, client_addr) = router_sock.recv_from(&mut buf).unwrap();
        let q = decode_krpc_peers_and_nodes(&buf[..n]).unwrap();
        assert_eq!(q.tx_id.len(), 8);

        // Attacker from an unqueried socket replays the exact `tx_id` with a poisoned peer:
        let spoof_src_reply =
            encode_get_peers_response(&q.tx_id, &[0xaa; 20], &[poisoned_peer], &[], b"");
        attacker_sock
            .send_to(&spoof_src_reply, client_addr)
            .unwrap();

        // Router sends a forged reply with wrong 8-byte `tx_id`:
        let mut wrong_tx = q.tx_id.clone();
        wrong_tx[0] = wrong_tx[0].wrapping_add(1);
        let wrong_tx_reply =
            encode_get_peers_response(&wrong_tx, &[0xbb; 20], &[poisoned_peer], &[], b"");
        router_sock.send_to(&wrong_tx_reply, client_addr).unwrap();

        // Router now sends the genuine reply echoing `q.tx_id`:
        let genuine_reply =
            encode_get_peers_response(&q.tx_id, &[0xcc; 20], &[genuine_peer], &[], b"");
        router_sock.send_to(&genuine_reply, client_addr).unwrap();
    });

    let found = query_mainline_dht_endpoints(
        &[router_addr],
        &[0x55; 20],
        &info_hash,
        None,
        Duration::from_millis(400),
    )
    .unwrap();
    handle.join().unwrap();
    assert_eq!(found, vec![SocketAddr::V4(genuine_peer)]);
}

/// The discovery parsers read packets from anyone on the internet or the LAN: Mainline DHT
/// KRPC, LAN beacons, hole-punch plans and multi-transport peer records. Hostile bytes get
/// `None` or a value, never a panic.
#[test]
fn hostile_discovery_packets_never_panic() {
    use crate::peer_locator::{MultiTransportPeerRecord, TransportLocator};
    use crate::wire_test_kit::{XorShift, assert_never_panics, hostile_variants, length_bombs};

    let mut rng = XorShift::new(0x4b52_5043_0006);
    let mut tried = 0;
    let node = MainlineDhtNode {
        node_id: [7; 20],
        addr: "1.2.3.4:6881".parse().unwrap(),
    };
    let peers: Vec<std::net::SocketAddrV4> = vec![
        "5.6.7.8:9000".parse().unwrap(),
        "9.9.9.9:1".parse().unwrap(),
    ];
    let krpc = [
        encode_get_peers(b"aa", &[1; 20], &[2; 20]),
        encode_find_node(b"bb", &[1; 20], &[3; 20]),
        encode_announce_peer(b"cc", &[1; 20], &[2; 20], 9000, b"tok", true),
        encode_get_peers_response(b"dd", &[4; 20], &peers, &[node, node], b"token"),
    ];
    for valid in &krpc {
        assert!(decode_krpc_peers_and_nodes(valid).is_some());
        let inputs = hostile_variants(&mut rng, valid, 6_000).chain(length_bombs(valid));
        tried += assert_never_panics("KRPC packet", inputs, decode_krpc_peers_and_nodes);
    }
    // Bencode built from random tokens, so the parser goes deep and long.
    let tokens: [&[u8]; 9] = [
        b"d", b"l", b"e", b"i-12e", b"i0e", b"1:y", b"1:r", b"3:abc", b"0:",
    ];
    let nested = (0..20_000).map(|_| {
        let mut m = Vec::new();
        for _ in 0..rng.below(400) {
            m.extend_from_slice(tokens[rng.below(tokens.len())]);
        }
        m
    });
    let nested: Vec<_> = nested.collect();
    tried += assert_never_panics("bencode", nested, decode_krpc_peers_and_nodes);

    let lan = LanRendezvousFrame {
        node_address: Address::from_bytes([3; 32]),
        static_x25519: [4; 32],
        p2p_port: 9500,
        nonce: 77,
    }
    .encode("xcr-test", 1);
    let inputs = hostile_variants(&mut rng, &lan, 3_000).chain(length_bombs(&lan));
    tried += assert_never_panics("LAN beacon", inputs, |b| {
        LanRendezvousFrame::decode(b, "xcr-test", 1)
    });

    let plan = HolePunchPlan {
        session_nonce: 1,
        target_peer: Address::from_bytes([5; 32]),
        target_static_x25519: [6; 32],
        target_external_addr: "[2001:4860::1]:9501".parse().unwrap(),
        probe_packets: 2,
        retry_spacing_ms: 25,
    }
    .encode();
    let inputs = hostile_variants(&mut rng, &plan, 3_000).chain(length_bombs(&plan));
    tried += assert_never_panics("hole-punch plan", inputs, HolePunchPlan::decode);

    let record = MultiTransportPeerRecord {
        node_address: Address::from_bytes([8; 32]),
        locators: vec![
            TransportLocator::UdpIpv4 {
                ip: [1, 2, 3, 4],
                port: 9,
            },
            TransportLocator::DelayTolerantBundle {
                endpoint_id: "dtn://relay".to_owned(),
                one_way_light_secs: 3,
            },
            TransportLocator::BleLocalMesh([1; 6]),
        ],
    }
    .to_bytes()
    .unwrap();
    let inputs = hostile_variants(&mut rng, &record, 3_000).chain(length_bombs(&record));
    tried += assert_never_panics("peer record", inputs, MultiTransportPeerRecord::from_bytes);

    let random: Vec<_> = (0..30_000).map(|_| rng.bytes_between(0, 600)).collect();
    tried += assert_never_panics("random KRPC", random.clone(), decode_krpc_peers_and_nodes);
    tried += assert_never_panics("random plan", random.clone(), HolePunchPlan::decode);
    tried += assert_never_panics(
        "random record",
        random,
        MultiTransportPeerRecord::from_bytes,
    );
    println!("{tried} hostile discovery packets handled without a panic");
}

/// Whether this host has IPv6 loopback. Without it an IPv6 test is skipped, except where
/// `XCR_REQUIRE_IPV6=1` (CI) says the host must have it: then the test fails.
fn ipv6_or_skip(test: &str) -> bool {
    match UdpSocket::bind("[::1]:0") {
        Ok(_) => true,
        Err(e) => {
            assert!(
                std::env::var("XCR_REQUIRE_IPV6").as_deref() != Ok("1"),
                "{test}: XCR_REQUIRE_IPV6=1 but this host can't bind [::1]: {e}"
            );
            eprintln!("{test}: skipped, no IPv6 loopback here ({e})");
            false
        }
    }
}

/// BEP 32: an IPv6 DHT node's `nodes6` contacts and 18-byte `values` survive the round trip,
/// and contacts no one could be reached at (unspecified, multicast, port 0) are dropped.
#[test]
fn bep32_nodes6_and_ipv6_values_round_trip() {
    let contact = |id: u8, addr: &str| MainlineDhtNode6 {
        node_id: [id; 20],
        addr: addr.parse().unwrap(),
    };
    let good = contact(1, "[2001:db8::7]:6881");
    let peer: SocketAddrV6 = "[2001:db8::42]:9501".parse().unwrap();
    let reply = encode_get_peers_response_v6(
        b"t6",
        &[9; 20],
        &[peer],
        &[
            good,
            contact(2, "[::]:6881"),
            contact(3, "[ff02::1]:6881"),
            contact(4, "[2001:db8::8]:0"),
        ],
        b"tok",
    );
    let r = decode_krpc_peers_and_nodes(&reply).unwrap();
    assert_eq!(r.tx_id, b"t6");
    assert_eq!(r.nodes6, vec![good]);
    assert!(r.nodes.is_empty());
    assert_eq!(r.peers, vec![SocketAddr::V6(peer)]);
    assert_eq!(r.token.as_deref(), Some(&b"tok"[..]));
    // A `nodes6` whose length is not a whole number of contacts is ignored.
    let mut bad = encode_get_peers_response_v6(b"t7", &[9; 20], &[], &[good], b"");
    let at = bad.windows(6).position(|w| w == b"nodes6").unwrap();
    // "6:nodes6" then "38:<contact>": change the length prefix to 37 and drop a byte.
    bad.splice(at + 6..at + 9, b"37:".iter().copied());
    bad.remove(at + 9);
    assert!(
        decode_krpc_peers_and_nodes(&bad).is_none_or(|r| r.nodes6.is_empty()),
        "a truncated nodes6 gives no contacts"
    );
}

/// The DHT walk follows IPv6 contacts (`nodes6`) on an IPv6 socket, over real `[::1]` sockets.
#[test]
fn an_ipv6_dht_walk_follows_nodes6_to_a_peer() {
    if !ipv6_or_skip("an_ipv6_dht_walk_follows_nodes6_to_a_peer") {
        return;
    }
    let info_hash = rendezvous_info_hash("credits-mainnet", 1, 20_501);
    let router = UdpSocket::bind("[::1]:0").unwrap();
    let closer = UdpSocket::bind("[::1]:0").unwrap();
    let router_addr = router.local_addr().unwrap();
    let SocketAddr::V6(closer_v6) = closer.local_addr().unwrap() else {
        unreachable!()
    };
    let advertised: SocketAddrV6 = "[2001:db8::200]:9501".parse().unwrap();
    let server = std::thread::spawn(move || {
        let mut buf = [0u8; 1_500];
        let (n, src) = router.recv_from(&mut buf).unwrap();
        let q = decode_krpc_peers_and_nodes(&buf[..n]).unwrap();
        let reply = encode_get_peers_response_v6(
            &q.tx_id,
            &[0x10; 20],
            &[],
            &[MainlineDhtNode6 {
                node_id: info_hash,
                addr: closer_v6,
            }],
            b"",
        );
        router.send_to(&reply, src).unwrap();
        let (n, src) = closer.recv_from(&mut buf).unwrap();
        let q = decode_krpc_peers_and_nodes(&buf[..n]).unwrap();
        let reply = encode_get_peers_response_v6(&q.tx_id, &info_hash, &[advertised], &[], b"");
        closer.send_to(&reply, src).unwrap();
    });
    let found = query_mainline_dht_endpoints(
        &[router_addr],
        &[0x42; 20],
        &info_hash,
        None,
        Duration::from_millis(500),
    )
    .unwrap();
    assert_eq!(found, vec![SocketAddr::V6(advertised)]);
    server.join().unwrap();
}

#[test]
fn lan_beacon_and_krpc_reject_public_wan_and_special_ip_ranges_node_07_15() {
    // `NODE-07`: LAN beacon source filter accepts RFC1918/loopback/link-local/ULA and rejects public WAN:
    for lan_ok in [
        "127.0.0.1",
        "10.0.4.12",
        "172.16.5.9",
        "192.168.1.44",
        "169.254.10.20",
        "::1",
        "fe80::1234",
        "fd12:3456::1",
        "::ffff:192.168.0.5",
    ] {
        assert!(
            super::lan_multicast::is_lan_or_loopback_ip(lan_ok.parse().unwrap()),
            "expected LAN/loopback allowed: {lan_ok}"
        );
    }
    for wan_bad in [
        "8.8.8.8",
        "1.1.1.1",
        "203.0.113.42",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "2001:4860:4860::8888",
        "::ffff:8.8.8.8",
    ] {
        assert!(
            !super::lan_multicast::is_lan_or_loopback_ip(wan_bad.parse().unwrap()),
            "expected WAN/special rejected on LAN beacon: {wan_bad}"
        );
    }

    // `NODE-15`: `is_public_ip` and KRPC decoder drop private, multicast, reserved (`0/8`, `240/4`),
    // 6to4 (`2002::/16`), Teredo (`2001::/32`), NAT64 (`64:ff9b::/96`), and IPv4-mapped IPv6:
    for special in [
        "0.12.34.56",
        "10.1.2.3",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "192.0.0.1",
        "192.88.99.1",
        "192.168.1.1",
        "224.0.0.251",
        "240.1.2.3",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:203.0.113.7",
        "64:ff9b::1.2.3.4",
        "100::1",
        "2001::1",
        "2002:cb00:7101::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
    ] {
        assert!(
            !crate::kademlia_table::is_public_ip(&special.parse().unwrap()),
            "special IP classified as public: {special}"
        );
    }

    // KRPC `values` / `nodes` filter drops private, multicast, and reserved peers while keeping public ones:
    let good_pub: SocketAddrV4 = "8.8.4.4:9501".parse().unwrap();
    let bad_priv: SocketAddrV4 = "10.0.0.8:9501".parse().unwrap();
    let bad_zero: SocketAddrV4 = "0.5.6.7:9501".parse().unwrap();
    let bad_class_e: SocketAddrV4 = "245.1.2.3:9501".parse().unwrap();
    let bad_mcast_node = MainlineDhtNode {
        node_id: [0x33; 20],
        addr: "224.0.0.1:6881".parse().unwrap(),
    };
    let pkt = encode_get_peers_response(
        b"z1",
        &[0x55; 20],
        &[good_pub, bad_priv, bad_zero, bad_class_e],
        &[bad_mcast_node],
        b"t",
    );
    let decoded = decode_krpc_peers_and_nodes(&pkt).expect("decode filtered KRPC");
    assert_eq!(decoded.peers, vec![SocketAddr::V4(good_pub)]);
    assert!(decoded.nodes.is_empty());
}

#[test]
fn lan_discovery_handles_wildcards_mainnet_ports_and_signed_xcl2_beacons() {
    use xcr_crypto::{Keypair, SignatureScheme};

    // 1. `[CRIT-2]` Wildcard binds (`0.0.0.0:port`, `[::]:port`) are eligible for LAN discovery,
    // while loopback and port 0 are rejected.
    assert!(is_lan_discovery_bind_eligible(
        "0.0.0.0:9501".parse().unwrap()
    ));
    assert!(is_lan_discovery_bind_eligible("[::]:9501".parse().unwrap()));
    assert!(is_lan_discovery_bind_eligible(
        "192.168.1.25:9500".parse().unwrap()
    ));
    assert!(!is_lan_discovery_bind_eligible(
        "127.0.0.1:9501".parse().unwrap()
    ));
    assert!(!is_lan_discovery_bind_eligible(
        "[::1]:9501".parse().unwrap()
    ));
    assert!(!is_lan_discovery_bind_eligible(
        "0.0.0.0:0".parse().unwrap()
    ));

    // 2. Mainnet LAN discovery covers BOTH canonical Mainnet ports (`9500` & `9501`) plus active port.
    let mainnet_ports = crate::network_lan_discovery_ports(xcr_consensus::NetworkProfile::Mainnet);
    assert!(mainnet_ports.contains(&9500));
    assert!(mainnet_ports.contains(&9501));
    let with_custom = crate::network_lan_discovery_ports_with_local(
        xcr_consensus::NetworkProfile::Mainnet,
        Some(9555),
    );
    assert!(with_custom.contains(&9555));
    assert!(with_custom.contains(&9500));
    assert!(with_custom.contains(&9501));

    // 3. `LanRendezvousBeacon::bind_for_local_bind` works for `0.0.0.0:9501` and `[::]:9501`.
    let mut kp_a = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xa5; 32]);
    let kp_b = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xb5; 32]);
    let beacon_v4 = LanRendezvousBeacon::bind_for_local_bind(
        "0.0.0.0:9501".parse().unwrap(),
        "credits-mainnet",
        1,
        kp_a.address(),
        [0x11; 32],
    )
    .expect("bind_for_local_bind for 0.0.0.0:9501");
    assert_eq!(beacon_v4.advertised_p2p_port(), 9501);
    for resolved in beacon_v4.resolved_local_addrs() {
        assert!(!resolved.ip().is_unspecified());
        assert!(!resolved.ip().is_loopback());
        assert_eq!(resolved.port(), 9501);
    }

    // 4. Cryptographically signed `XCL2` LAN beacon round-trip over loopback UDP:
    // authentic peer is discovered; tampered / stale / wrong-chain beacons are rejected!
    let receiver = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:9".parse().unwrap(),
        "credits-mainnet",
        1,
        kp_b.address(),
        [0x22; 32],
        9500,
    )
    .unwrap();
    let rx_target = receiver.local_beacon_addr().unwrap();
    let sender = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        rx_target,
        "credits-mainnet",
        1,
        kp_a.address(),
        [0x11; 32],
        9501,
    )
    .unwrap();

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Unit-check tamper, stale timestamp, and chain-id rejection on `SignedLanRendezvousFrame`:
    let signed = SignedLanRendezvousFrame::sign(
        &mut kp_a,
        "credits-mainnet",
        1,
        [0x11; 32],
        9501,
        now_unix,
        42,
    )
    .expect("sign XCL2 frame");
    let wire = signed.encode("credits-mainnet", 1);
    assert!(
        SignedLanRendezvousFrame::decode_and_verify(&wire, "credits-mainnet", 1, now_unix)
            .is_some()
    );
    assert!(
        SignedLanRendezvousFrame::decode_and_verify(&wire, "credits-testnet", 1, now_unix)
            .is_none(),
        "wrong chain_id must fail"
    );
    assert!(
        SignedLanRendezvousFrame::decode_and_verify(
            &wire,
            "credits-mainnet",
            1,
            now_unix + SIGNED_LAN_BEACON_MAX_SKEW_SECS + 5,
        )
        .is_none(),
        "stale timestamp must fail"
    );
    let mut tampered = wire.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        SignedLanRendezvousFrame::decode_and_verify(&tampered, "credits-mainnet", 1, now_unix)
            .is_none(),
        "tampered signature must fail"
    );

    // `10 F-05`: Mix unkeyed `XCL1`, tampered `XCL2`, and genuine `XCL2` on the same receiver
    // socket — `poll_discovered_peers()` must drain all three and return ONLY the verified `XCL2`!
    sender.send_beacon().expect("send legacy unkeyed XCL1");
    let _ = sender.socket.send_to(&tampered, rx_target);
    sender
        .send_signed_beacon(&mut kp_a, now_unix)
        .expect("send signed XCL2 beacon");
    let deadline = Instant::now() + Duration::from_millis(250);
    let mut verified = Vec::new();
    while Instant::now() < deadline && verified.is_empty() {
        verified = receiver.poll_discovered_peers();
        if verified.is_empty() {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].address, kp_a.address());
    assert_eq!(verified[0].socket_addr.port(), 9501);
}

#[test]
fn hole_punch_nonce_survives_minute_boundary_and_circuit_relay_enforces_quotas() {
    use xcr_wire_protocol::p2p::P2pMessage;

    let introducer = Address::from_bytes([0x01; 32]);
    let peer_a_addr = Address::from_bytes([0x0a; 32]);
    let peer_b_addr = Address::from_bytes([0x0b; 32]);

    // 1. `[S3-10]` Minute-boundary rollover test: Peer A generates a probe at `slot_secs = :59`
    // (1 second before minute boundary), Peer B receives it at `:00` (next minute slot).
    let t_before_boundary = 1_000 * HOLE_PUNCH_NONCE_SLOT_SECS - 1; // :59
    let t_after_boundary = 1_000 * HOLE_PUNCH_NONCE_SLOT_SECS; // :00
    let t_two_slots_later = 1_001 * HOLE_PUNCH_NONCE_SLOT_SECS; // +60s later (expired)

    let nonce_at_59 = derive_slot_hole_punch_nonce(
        &introducer,
        &peer_a_addr,
        &peer_b_addr,
        t_before_boundary / HOLE_PUNCH_NONCE_SLOT_SECS,
    );
    let plan = HolePunchPlan {
        target_peer: peer_b_addr,
        target_static_x25519: [0xbb; 32],
        target_external_addr: "203.0.113.50:51000".parse().unwrap(),
        session_nonce: nonce_at_59,
        probe_packets: HolePunchPlan::DEFAULT_STAGGERED_PROBES,
        retry_spacing_ms: HolePunchPlan::DEFAULT_RETRY_SPACING_MS,
    };
    let probe = plan.encode_probe_payload(&peer_a_addr, 0);

    // Must succeed both at `:59` AND across the `:59 -> :00` rollover via `[slot - 1, slot]`!
    assert_eq!(
        HolePunchPlan::verify_probe_payload_for_slot_window(
            &probe,
            &peer_b_addr,
            &introducer,
            &peer_a_addr,
            t_before_boundary,
        ),
        Some((peer_a_addr, nonce_at_59, 0))
    );
    assert_eq!(
        HolePunchPlan::verify_probe_payload_for_slot_window(
            &probe,
            &peer_b_addr,
            &introducer,
            &peer_a_addr,
            t_after_boundary,
        ),
        Some((peer_a_addr, nonce_at_59, 0))
    );
    // Must expire once outside the `[slot - 1, slot]` window!
    assert!(
        HolePunchPlan::verify_probe_payload_for_slot_window(
            &probe,
            &peer_b_addr,
            &introducer,
            &peer_a_addr,
            t_two_slots_later,
        )
        .is_none()
    );

    // 2. `[S3-10]` Wire `P2pMessage::HolePunchRelay` for cone coordination AND symmetric-NAT
    // circuit relay under strict per-peer & global 1-second bandwidth quotas!
    let mut relay = HolePunchRelay::with_circuit_quotas(2_048, 3, 4_096);
    let sym_a_sock = SocketAddr::from(([198, 51, 101, 10], 42_000));
    let cone_b_sock = SocketAddr::from(([198, 51, 102, 20], 43_000));
    let cone_c_sock = SocketAddr::from(([198, 51, 103, 30], 44_000));
    let peer_c_addr = Address::from_bytes([0x0c; 32]);

    relay.register_peer(
        PeerDescriptor::new(peer_a_addr, [0xaa; 32], sym_a_sock),
        NatTopology::SymmetricNatRelayRequired {
            latest_observed: sym_a_sock,
        },
    );
    relay.register_peer(
        PeerDescriptor::new(peer_b_addr, [0xbb; 32], cone_b_sock),
        NatTopology::EndpointIndependentCone {
            local_bind: "10.0.0.2:9501".parse().unwrap(),
            external_mapped: cone_b_sock,
        },
    );
    relay.register_peer(
        PeerDescriptor::new(peer_c_addr, [0xcc; 32], cone_c_sock),
        NatTopology::EndpointIndependentCone {
            local_bind: "10.0.0.3:9501".parse().unwrap(),
            external_mapped: cone_c_sock,
        },
    );

    let now = Instant::now();

    // Direct punch between two Cone NAT peers (`B <-> C`) succeeds with `HolePunchCoordinate`!
    let coord_req = P2pMessage::HolePunchRelay {
        session_nonce: 777,
        initiator: peer_b_addr,
        target: peer_c_addr,
        initiator_addr: cone_b_sock,
        is_circuit_data: false,
        payload: Vec::new(),
    };
    let coord = relay.handle_relay_message(peer_b_addr, cone_b_sock, &coord_req, now);
    assert!(matches!(
        coord,
        RelayForwardAction::HolePunchCoordinate { .. }
    ));

    // Direct punch involving Symmetric NAT (`A -> B`, `is_circuit_data = false`) is denied.
    let bad_direct = P2pMessage::HolePunchRelay {
        session_nonce: 778,
        initiator: peer_a_addr,
        target: peer_b_addr,
        initiator_addr: sym_a_sock,
        is_circuit_data: false,
        payload: Vec::new(),
    };
    assert_eq!(
        relay.handle_relay_message(peer_a_addr, sym_a_sock, &bad_direct, now),
        RelayForwardAction::Denied(RelayDenyReason::NotDirectlyPunchable)
    );

    // Symmetric NAT circuit relay (`is_circuit_data = true`) forwards up to per-peer quota!
    let circuit_msg = HolePunchRelay::build_circuit_data_message(
        888,
        peer_a_addr,
        peer_b_addr,
        sym_a_sock,
        vec![0x5a; 1_000],
    )
    .expect("1,000-byte circuit frame");
    // 1st packet (1,000 B <= 2,048 B): allowed!
    match relay.handle_relay_message(peer_a_addr, sym_a_sock, &circuit_msg, now) {
        RelayForwardAction::ForwardCircuitData { to_addr, message } => {
            assert_eq!(to_addr, cone_b_sock);
            assert_eq!(*message, circuit_msg);
        }
        other => panic!("expected ForwardCircuitData, got {other:?}"),
    }
    // 2nd packet (2,000 B <= 2,048 B): allowed!
    assert!(matches!(
        relay.handle_relay_message(peer_a_addr, sym_a_sock, &circuit_msg, now),
        RelayForwardAction::ForwardCircuitData { .. }
    ));
    // 3rd packet (3,000 B > 2,048 B per-peer cap): denied with `QuotaExceeded`!
    assert_eq!(
        relay.handle_relay_message(peer_a_addr, sym_a_sock, &circuit_msg, now),
        RelayForwardAction::Denied(RelayDenyReason::QuotaExceeded)
    );
    // Spoofed `initiator != authenticated_sender` is denied immediately.
    assert_eq!(
        relay.handle_relay_message(peer_b_addr, cone_b_sock, &circuit_msg, now),
        RelayForwardAction::Denied(RelayDenyReason::InvalidSenderOrMessage)
    );
    // After the 1-second quota window rotates, forwarding resumes cleanly!
    assert!(matches!(
        relay.handle_relay_message(
            peer_a_addr,
            sym_a_sock,
            &circuit_msg,
            now + Duration::from_secs(2)
        ),
        RelayForwardAction::ForwardCircuitData { .. }
    ));
}

#[test]
fn hole_punch_relay_rate_limits_coordination_relays_and_caps_v4_v6_subnets() {
    use xcr_wire_protocol::p2p::P2pMessage;

    // 1. `is_circuit_data == false` coordination relays MUST be rate-limited per peer and recover
    //    after the 1-second window.
    let mut relay = HolePunchRelay::with_circuit_quotas(64 * 1024, 3, 4 * 1024 * 1024);
    let peer_a = Address::from_bytes([0x1a; 32]);
    let peer_b = Address::from_bytes([0x1b; 32]);
    let sock_a: SocketAddr = "8.8.4.10:42000".parse().unwrap();
    let sock_b: SocketAddr = "8.8.8.20:43000".parse().unwrap();
    relay.register_peer(
        PeerDescriptor::new(peer_a, [0xaa; 32], sock_a),
        NatTopology::PublicDirect(sock_a),
    );
    relay.register_peer(
        PeerDescriptor::new(peer_b, [0xbb; 32], sock_b),
        NatTopology::PublicDirect(sock_b),
    );
    let coord_req = P2pMessage::HolePunchRelay {
        session_nonce: 1,
        initiator: peer_a,
        target: peer_b,
        initiator_addr: sock_a,
        is_circuit_data: false,
        payload: Vec::new(),
    };
    let now = Instant::now();
    for _ in 0..3 {
        assert!(matches!(
            relay.handle_relay_message(peer_a, sock_a, &coord_req, now),
            RelayForwardAction::HolePunchCoordinate { .. }
        ));
    }
    assert_eq!(
        relay.handle_relay_message(peer_a, sock_a, &coord_req, now),
        RelayForwardAction::Denied(RelayDenyReason::QuotaExceeded),
        "4th coordination relay in 1s must be denied by per-peer coordination quota"
    );
    assert!(matches!(
        relay.handle_relay_message(peer_a, sock_a, &coord_req, now + Duration::from_secs(2)),
        RelayForwardAction::HolePunchCoordinate { .. }
    ));

    // 2. Per-subnet cap on `register_peer` for BOTH IPv4 `/24` and IPv6 `/48` prevents one
    //    attacker prefix from eclipsing honest peers from other subnets.
    let mut sub_relay = HolePunchRelay::new();
    let honest = Address::from_bytes([0xee; 32]);
    let honest_sock: SocketAddr = "1.1.1.1:9501".parse().unwrap();
    sub_relay.register_peer(
        PeerDescriptor::new(honest, [0xee; 32], honest_sock),
        NatTopology::PublicDirect(honest_sock),
    );
    for i in 0..64u16 {
        let mut id = [0u8; 32];
        id[0] = 0x40;
        id[1..3].copy_from_slice(&i.to_le_bytes());
        let v4 = SocketAddr::from(([45, 77, 1, (i % 250) as u8 + 1], 9501 + i));
        sub_relay.register_peer(
            PeerDescriptor::new(Address::from_bytes(id), [0x11; 32], v4),
            NatTopology::PublicDirect(v4),
        );
    }
    assert_eq!(
        sub_relay.peer_count(),
        1 + MAX_HOLE_PUNCH_RELAY_PEERS_PER_SUBNET,
        "IPv4 /24 flood must be capped at MAX_HOLE_PUNCH_RELAY_PEERS_PER_SUBNET"
    );
    assert_eq!(sub_relay.registered_socket(&honest), Some(honest_sock));

    for i in 0..64u16 {
        let mut id = [0u8; 32];
        id[0] = 0x60;
        id[1..3].copy_from_slice(&i.to_le_bytes());
        // Same IPv6 `/48` prefix `2001:4860:4860::/48` across different `/64`s!
        let v6: SocketAddr = format!("[2001:4860:4860:{:x}::1]:9501", i + 1)
            .parse()
            .unwrap();
        sub_relay.register_peer(
            PeerDescriptor::new(Address::from_bytes(id), [0x22; 32], v6),
            NatTopology::PublicDirect(v6),
        );
    }
    assert_eq!(
        sub_relay.peer_count(),
        1 + 2 * MAX_HOLE_PUNCH_RELAY_PEERS_PER_SUBNET,
        "IPv6 /48 flood must be capped at MAX_HOLE_PUNCH_RELAY_PEERS_PER_SUBNET"
    );
    assert_eq!(sub_relay.registered_socket(&honest), Some(honest_sock));
}

#[test]
fn xcl2_lan_beacon_rejects_non_canonical_x25519_and_replayed_nonces() {
    use xcr_crypto::{Keypair, SignatureScheme};

    let mut kp_a = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xd1; 32]);
    let kp_b = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0xd2; 32]);
    let now_unix = 1_800_000_000u64;

    let receiver = LanRendezvousBeacon::bind_custom(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:9".parse().unwrap(),
        "xcr-mainnet-2027",
        1,
        kp_b.address(),
        [0x22; 32],
        9500,
    )
    .unwrap();
    let rx_target = receiver.local_beacon_addr().unwrap();
    let raw_sender = UdpSocket::bind("127.0.0.1:0").unwrap();

    // 1. Non-canonical / low-order X25519 keys are rejected even with a valid PQ signature!
    let mut low_order_one = [0u8; 32];
    low_order_one[0] = 1;
    let mut non_canonical_high_bit = [0x11u8; 32];
    non_canonical_high_bit[31] |= 0x80;
    for bad_x25519 in [[0u8; 32], low_order_one, non_canonical_high_bit] {
        let bad_frame = SignedLanRendezvousFrame::sign(
            &mut kp_a,
            "xcr-mainnet-2027",
            1,
            bad_x25519,
            9501,
            now_unix,
            100,
        )
        .unwrap();
        let bad_wire = bad_frame.encode("xcr-mainnet-2027", 1);
        assert!(
            decode_and_verify_signed_lan_beacon(&bad_wire, "xcr-mainnet-2027", 1, now_unix)
                .is_none(),
            "non-canonical/low-order X25519 key must be rejected"
        );
        raw_sender.send_to(&bad_wire, rx_target).unwrap();
    }
    std::thread::sleep(Duration::from_millis(20));
    assert!(
        receiver.poll_verified_lan_peers(now_unix).is_empty(),
        "LAN beacon receiver must drop non-canonical/low-order X25519 frames"
    );

    // 2. Valid canonical X25519 beacon is accepted ONCE, then replaying the same `(addr, nonce)`
    //    is deduplicated and dropped!
    let good_frame = SignedLanRendezvousFrame::sign(
        &mut kp_a,
        "xcr-mainnet-2027",
        1,
        [0x11; 32],
        9501,
        now_unix,
        777,
    )
    .unwrap();
    let good_wire = good_frame.encode("xcr-mainnet-2027", 1);
    raw_sender.send_to(&good_wire, rx_target).unwrap();
    let deadline = Instant::now() + Duration::from_millis(250);
    let mut first = Vec::new();
    while Instant::now() < deadline && first.is_empty() {
        first = receiver.poll_verified_lan_peers(now_unix);
        if first.is_empty() {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].address, kp_a.address());

    // Exact replay of the same signed frame with nonce 777 MUST be rejected!
    raw_sender.send_to(&good_wire, rx_target).unwrap();
    std::thread::sleep(Duration::from_millis(25));
    assert!(
        receiver.poll_verified_lan_peers(now_unix).is_empty(),
        "replayed XCL2 beacon nonce must be rejected"
    );
}

#[test]
fn discovery_mainline_dht_filters_private_peers_and_bounds_announces() {
    let router = UdpSocket::bind("127.0.0.1:0").unwrap();
    let router_addr = router.local_addr().unwrap();
    let info_hash = rendezvous_info_hash("credits-mainnet", 1, 21_500);

    let srv = std::thread::spawn(move || {
        let mut buf = [0u8; 1_500];
        let (n, src) = router.recv_from(&mut buf).unwrap();
        let q = decode_krpc_peers_and_nodes(&buf[..n]).unwrap();
        let reply = encode_get_peers_response(
            &q.tx_id,
            &[0xaa; 20],
            &[
                "10.0.0.5:9501".parse().unwrap(),
                "192.168.1.9:9501".parse().unwrap(),
                "127.0.0.1:9501".parse().unwrap(),
                "8.8.8.8:9501".parse().unwrap(),
            ],
            &[],
            b"valid-tok",
        );
        router.send_to(&reply, src).unwrap();
    });

    let found = query_mainline_dht_endpoints(
        &[router_addr],
        &[0x12; 20],
        &info_hash,
        Some(9501),
        Duration::from_millis(300),
    )
    .unwrap();
    srv.join().unwrap();
    assert_eq!(
        found,
        vec!["8.8.8.8:9501".parse::<SocketAddr>().unwrap()],
        "private/loopback peers must be filtered from DHT walk output"
    );
}

#[test]
fn discovery_dyadic_top_down_stops_early_and_falls_back_to_tier0_for_small_swarms_s4_01() {
    use crate::mainline_dht::{
        DHT_DYADIC_TIERS, DHT_SHARD_EPOCH_SECS, DYADIC_BOOTSTRAP_EARLY_STOP_PEERS,
        dyadic_dht_infohash, dyadic_shard_for_node,
    };
    use xcr_consensus::NetworkProfile;
    use xcr_primitives::Hash32;

    let utc_day = 20_850u64;
    let now_unix = utc_day * DHT_SHARD_EPOCH_SECS + 1_800;
    let node_id = Hash32([0x49; 32]);
    let tier15 = DHT_DYADIC_TIERS - 1;
    let shard15 = dyadic_shard_for_node(&node_id, utc_day, tier15);
    let ih15 = dyadic_dht_infohash(NetworkProfile::Mainnet, utc_day, tier15, shard15);
    let ih0 = dyadic_dht_infohash(NetworkProfile::Mainnet, utc_day, 0, 0);

    // 1. Populated high tier (Tier 15): stops immediately after Tier 15 with >= 8 peers.
    let router = UdpSocket::bind("127.0.0.1:0").unwrap();
    let router_addr = router.local_addr().unwrap();
    router
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    let srv = std::thread::spawn(move || {
        let mut buf = [0u8; 2_048];
        let deadline = Instant::now() + Duration::from_millis(700);
        let tier15_peers: Vec<SocketAddrV4> = (1..=8u8)
            .map(|i| SocketAddrV4::new(Ipv4Addr::new(45, 88, i, 7), 9501))
            .collect();
        while Instant::now() < deadline {
            let Ok((n, src)) = router.recv_from(&mut buf) else {
                break;
            };
            let Some(q) = decode_krpc_peers_and_nodes(&buf[..n]) else {
                continue;
            };
            if q.query_method.as_deref() != Some("get_peers") {
                continue;
            }
            const KEY: &[u8] = b"9:info_hash20:";
            let Some(pos) = buf[..n].windows(KEY.len()).position(|w| w == KEY) else {
                continue;
            };
            let ih = &buf[pos + KEY.len()..pos + KEY.len() + 20];
            let peers_slice: &[SocketAddrV4] = if ih == ih15 { &tier15_peers } else { &[] };
            let reply = encode_get_peers_response(&q.tx_id, &[0xbb; 20], peers_slice, &[], b"tok");
            let _ = router.send_to(&reply, src);
        }
    });

    let report = discover_via_dyadic_mainline_dht_with_report(
        NetworkProfile::Mainnet,
        &node_id,
        &[router_addr],
        now_unix,
        None,
        1_000_000_000,
        Duration::from_millis(500),
    )
    .unwrap();
    srv.join().unwrap();
    assert!(report.stopped_early);
    assert!(report.peers.len() >= DYADIC_BOOTSTRAP_EARLY_STOP_PEERS);
    assert_eq!(report.queried_tiers, vec![tier15]);

    // 2. Small Genesis swarm where ONLY Tier 0 holds peers: cold node descends cleanly to Tier 0!
    let router2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let router2_addr = router2.local_addr().unwrap();
    router2
        .set_read_timeout(Some(Duration::from_millis(1_500)))
        .unwrap();
    let srv2 = std::thread::spawn(move || {
        let mut buf = [0u8; 2_048];
        let deadline = Instant::now() + Duration::from_millis(1_800);
        let tier0_peers: Vec<SocketAddrV4> = vec!["8.8.4.4:9501".parse().unwrap()];
        while Instant::now() < deadline {
            let Ok((n, src)) = router2.recv_from(&mut buf) else {
                break;
            };
            let Some(q) = decode_krpc_peers_and_nodes(&buf[..n]) else {
                continue;
            };
            if q.query_method.as_deref() != Some("get_peers") {
                continue;
            }
            const KEY: &[u8] = b"9:info_hash20:";
            let Some(pos) = buf[..n].windows(KEY.len()).position(|w| w == KEY) else {
                continue;
            };
            let ih = &buf[pos + KEY.len()..pos + KEY.len() + 20];
            let peers_slice: &[SocketAddrV4] = if ih == ih0 { &tier0_peers } else { &[] };
            let reply = encode_get_peers_response(&q.tx_id, &[0xcc; 20], peers_slice, &[], b"tok0");
            let _ = router2.send_to(&reply, src);
        }
    });

    let genesis_peers = discover_via_dyadic_mainline_dht(
        NetworkProfile::Mainnet,
        &node_id,
        &[router2_addr],
        now_unix,
        None,
        64,
        Duration::from_millis(1_500),
    )
    .unwrap();
    srv2.join().unwrap();
    assert!(
        genesis_peers.contains(&"8.8.4.4:9501".parse().unwrap()),
        "small Genesis swarm must descend to Tier 0 and find Tier-0 peers: {genesis_peers:?}"
    );

    // 3. `HI-20` + `LO-08`: Even on a short 500 ms budget against a completely silent router
    //    (0 replies), Tier 0 MUST still be queried AND `announced_tiers` MUST stay empty!
    let silent_router = UdpSocket::bind("127.0.0.1:0").unwrap();
    let silent_addr = silent_router.local_addr().unwrap();
    let silent_report = discover_via_dyadic_mainline_dht_with_report(
        NetworkProfile::Mainnet,
        &node_id,
        &[silent_addr],
        now_unix,
        Some(9501),
        64,
        Duration::from_millis(500),
    )
    .unwrap();
    assert!(
        silent_report.queried_tiers.contains(&0),
        "Tier 0 must not be starved on a 500 ms budget: {:?}",
        silent_report.queried_tiers
    );
    assert!(
        silent_report.announced_tiers.is_empty(),
        "0 replies must NOT be counted in announced_tiers: {:?}",
        silent_report.announced_tiers
    );
}
