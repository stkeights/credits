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
fn unacknowledged_gossip_is_resent_until_acked_or_given_up() {
    let a: SocketAddr = "127.0.0.1:7001".parse().unwrap();
    let b: SocketAddr = "127.0.0.1:7002".parse().unwrap();
    let t0 = Instant::now();
    let mut out = GossipOutbox::new(100);
    let payload = Arc::new(vec![20, 1, 2, 3]);
    let ida = out.track(a, Arc::clone(&payload), t0);
    let idb = out.track(b, Arc::clone(&payload), t0);
    assert_ne!(ida, idb);
    assert!(out.due(t0).is_empty(), "nothing is due straight away");

    // B acknowledges; only A's copy is sent again.
    out.acked(b, idb);
    let again = out.due(t0 + GOSSIP_RETRY);
    assert_eq!(again.len(), 1);
    assert!(matches!(
        &again[0],
        (peer, P2pMessage::ReliableGossip { id, payload: p }) if *peer == a && *id == ida && p == &*payload
    ));

    // A never answers: it is retried until its attempts run out, then dropped.
    let mut t = t0 + GOSSIP_RETRY;
    let mut sends = 1 + again.len();
    for _ in 0..10 {
        t += GOSSIP_RETRY;
        sends += out.due(t).len();
    }
    assert_eq!(sends, usize::from(GOSSIP_ATTEMPTS));
    assert_eq!(out.pending_len(), 0);
}

#[test]
fn duplicates_are_delivered_once() {
    let a: SocketAddr = "127.0.0.1:7001".parse().unwrap();
    let b: SocketAddr = "127.0.0.1:7002".parse().unwrap();
    let mut out = GossipOutbox::new(1);
    assert!(out.first_delivery(a, 5));
    assert!(!out.first_delivery(a, 5), "a retransmission is dropped");
    assert!(out.first_delivery(b, 5), "ids are per sender");
    for id in 0..SEEN_GOSSIP as u64 + 10 {
        out.first_delivery(a, 1_000 + id);
    }
    assert!(
        out.first_delivery(a, 5),
        "the memory of ids is bounded at SEEN_GOSSIP so evicted ids are accepted again"
    );
}

#[test]
fn reliable_gossip_round_trips_and_refuses_nesting() {
    let inner = P2pMessage::GossipAck { id: 3 }.encode();
    let wrapped = P2pMessage::ReliableGossip {
        id: 9,
        payload: inner,
    };
    assert_eq!(P2pMessage::decode(&wrapped.encode()), None);
    let ok = P2pMessage::ReliableGossip {
        id: 9,
        payload: P2pMessage::RequestStealthAddress {
            id: Hash32::from_bytes([4; 32]),
        }
        .encode(),
    };
    assert_eq!(P2pMessage::decode(&ok.encode()), Some(ok));
}

#[test]
fn epidemic_gossip_bounds_fanout_and_per_peer_outbox_prevents_saturation() {
    let now = Instant::now();
    let mut sessions = BTreeMap::new();
    for i in 0..64u16 {
        let addr: SocketAddr = format!("127.0.0.1:{}", 20_000 + i).parse().unwrap();
        sessions.insert(
            addr,
            EstablishedPeer {
                address: Address::from_bytes([i as u8; 32]),
                static_x25519: [i as u8; 32],
                session: xcr_p2p::Session::with_default_policy(
                    SessionCipher::new(Hash32::ZERO, [1u8; 32], [2u8; 32]),
                    now,
                ),
                last_heard: now,
                hello: Some((1, 1, 1)),
                hello_sent: true,
                hello_sent_at: now,
                last_hello_sent: Some(now),
                since: now,
                outbound: i % 2 == 0,
                v4_inbound_flight4_pending: false,
                telemetry: PeerTelemetryState::default(),
            },
        );
    }

    let exclude: SocketAddr = "127.0.0.1:20000".parse().unwrap();
    let mut cursor = 0usize;
    let mut covered = BTreeSet::new();
    for _ in 0..6 {
        let targets = select_epidemic_targets(
            &sessions,
            Some(exclude),
            EPIDEMIC_GOSSIP_FANOUT,
            &mut cursor,
        );
        assert_eq!(
            targets.len(),
            EPIDEMIC_GOSSIP_FANOUT,
            "wide mesh must cap eager fanout to EPIDEMIC_GOSSIP_FANOUT"
        );
        assert!(!targets.contains(&exclude));
        covered.extend(targets);
    }
    assert_eq!(
        covered.len(),
        63,
        "rotating epidemic cursor must cover every eligible session over 6 batches"
    );

    // Per-peer cap (`MAX_PENDING_GOSSIP_PER_PEER = 32`) keeps one stalled peer from saturating
    // the global outbox and evicting healthy peers' entries.
    let slow_peer: SocketAddr = "127.0.0.1:21001".parse().unwrap();
    let healthy_peer: SocketAddr = "127.0.0.1:21002".parse().unwrap();
    let mut outbox = GossipOutbox::new(1);
    let payload = Arc::new(vec![1u8; 64]);
    let mut healthy_ids = Vec::new();
    for i in 0..10u64 {
        healthy_ids.push(outbox.track(
            healthy_peer,
            Arc::clone(&payload),
            now + Duration::from_millis(i),
        ));
    }
    let mut slow_ids = Vec::new();
    for i in 0..100u64 {
        slow_ids.push(outbox.track(
            slow_peer,
            Arc::clone(&payload),
            now + Duration::from_millis(100 + i),
        ));
    }
    let slow_count = slow_ids
        .iter()
        .filter(|&&id| outbox.has_pending(slow_peer, id))
        .count();
    let healthy_count = healthy_ids
        .iter()
        .filter(|&&id| outbox.has_pending(healthy_peer, id))
        .count();
    assert_eq!(slow_count, MAX_PENDING_GOSSIP_PER_PEER);
    assert_eq!(healthy_count, 10);
    assert_eq!(outbox.pending_len(), MAX_PENDING_GOSSIP_PER_PEER + 10);
}
