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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! Attack tests (`docs/TESTING.md` §4): each known weakness, attempted against real node
//! processes in a test network. Each test passes only if the node refuses the attack, and each
//! also checks that the honest form of the same request still works.
//!
//! The first three weaknesses come from the external audit of December 2026; the fourth, a
//! minority sealing an Epoch 0 of its own, from the network harness. All are fixed on `main`,
//! so their claims are active (`docs/CLAIMS.md`, `CLAIM-ATK-01` to `CLAIM-ATK-04`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_crypto::{
    InitiatorHandshake, PeerIdentity, SessionCipher, handshake_network_id, os_random_32,
};
use xcr_p2p::{
    ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse, P2pHandshakePacket, P2pMessage,
    SealReserves, SyncItem, hello_chain_id_hash, rpc_call,
};
use xcr_primitives::{
    AccountState, Amount, BITS_PER_CREDIT, DEFAULT_ACCOUNT_DAILY_LIMIT, EpochId, Hash32,
    MIN_BASE_FEE_BITS,
};
use xcr_testnet::{Account, Config, NETWORK, Testnet, wait_for};

const WAIT: Duration = Duration::from_secs(90);
/// How long to listen for an answer that must not come.
const QUIET: Duration = Duration::from_millis(400);

fn xcr(credits: u128) -> Amount {
    Amount::from_credits(credits).unwrap()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A stranger speaking the peer protocol to one node, packet by packet.
struct Stranger {
    endpoint: DatagramEndpoint,
    identity: PeerIdentity,
    node: SocketAddr,
}

impl Stranger {
    fn new(node: SocketAddr) -> Self {
        Self {
            endpoint: DatagramEndpoint::bind_loopback(0x5a77, Duration::from_millis(50)).unwrap(),
            identity: PeerIdentity::from_seed(os_random_32()),
            node,
        }
    }

    fn network_id() -> Hash32 {
        handshake_network_id(NETWORK.chain_id(), NETWORK.run())
    }

    fn send_handshake(&mut self, packet: &P2pHandshakePacket) {
        self.endpoint
            .send_1rtt_raw(self.node, ChannelTag::P2pHandshake, &packet.encode())
            .unwrap();
    }

    /// The next handshake packet from the node within `wait`.
    fn next_handshake(&mut self, wait: Duration) -> Option<P2pHandshakePacket> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            let Ok((src, pkt)) = self.endpoint.recv_packet() else {
                continue;
            };
            if src == self.node && pkt.frame.channel == ChannelTag::P2pHandshake {
                return P2pHandshakePacket::decode(&pkt.frame.payload);
            }
        }
        None
    }

    /// The cookie the node hands this address.
    fn cookie(&mut self) -> [u8; 8] {
        if let Some(c) = self.endpoint.peer_cookie(&self.node) {
            return c;
        }
        self.endpoint.request_cookie(self.node).unwrap();
        wait_for("the node answers a cookie request", WAIT, || {
            let _ = self.endpoint.recv_packet();
            self.endpoint.peer_cookie(&self.node)
        })
    }

    /// Runs the whole handshake and the `Hello` exchange, and returns the session.
    fn connect(&mut self) -> SessionCipher {
        let deadline = Instant::now() + WAIT;
        let (mut state, resp) = loop {
            let cookie = self.cookie();
            let (state, init) =
                InitiatorHandshake::start(&self.identity, &Self::network_id(), &os_random_32());
            self.send_handshake(&P2pHandshakePacket::Init { cookie, init });
            if let Some(P2pHandshakePacket::Resp(resp)) =
                self.next_handshake(Duration::from_secs(2))
            {
                break (state, resp);
            }
            assert!(Instant::now() < deadline, "no flight 2 from the node");
        };
        let flight3 = state.answer(&self.identity, &resp).expect("flight 2");
        self.send_handshake(&P2pHandshakePacket::InitiatorAuth(flight3));
        let Some(P2pHandshakePacket::ResponderAuth(flight4)) = self.next_handshake(WAIT) else {
            panic!("no flight 4 from the node");
        };
        let (mut cipher, _) = state.finish(&self.identity, &flight4).expect("flight 4");
        let hello = P2pMessage::Hello {
            chain_id_hash: hello_chain_id_hash(
                NETWORK.chain_id(),
                NETWORK.run(),
                &NETWORK.genesis_hash(),
            ),
            protocol_version: 1,
            max_known_version: 1,
            build_number: 0,
            feature_bits: 0,
        };
        self.send(&mut cipher, &hello);
        self.next_message(&mut cipher, WAIT, |m| matches!(m, P2pMessage::Hello { .. }))
            .expect("the node's Hello");
        cipher
    }

    fn send(&mut self, cipher: &mut SessionCipher, msg: &P2pMessage) {
        self.endpoint
            .send_1rtt_raw(
                self.node,
                ChannelTag::P2pEncryptedMesh,
                &cipher.seal(&msg.encode()),
            )
            .unwrap();
    }

    /// The next message from the node that `want` picks, within `wait`.
    fn next_message(
        &mut self,
        cipher: &mut SessionCipher,
        wait: Duration,
        want: impl Fn(&P2pMessage) -> bool,
    ) -> Option<P2pMessage> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            let Ok((src, pkt)) = self.endpoint.recv_packet() else {
                continue;
            };
            if src != self.node || pkt.frame.channel != ChannelTag::P2pEncryptedMesh {
                continue;
            }
            let Some(msg) = cipher
                .open(&pkt.frame.payload)
                .and_then(|plain| P2pMessage::decode(&plain))
            else {
                continue;
            };
            let msg = match msg {
                P2pMessage::ReliableGossip { payload, .. } => match P2pMessage::decode(&payload) {
                    Some(m) => m,
                    None => continue,
                },
                m => m,
            };
            if want(&msg) {
                return Some(msg);
            }
        }
        None
    }
}

/// Proves CLAIM-ATK-01: a stranger that is the first peer a starting node hears from, and so
/// the peer it asks for the network's state, serves it a snapshot for an epoch far ahead with
/// a ledger that pays the stranger a million XCR and no certified seal behind it. The node
/// refuses the whole snapshot and adopts nothing. (A node catching up from honest peers, with
/// their certified seals, is `a_crashed_node_rejoins_through_catch_up_sync` in `network.rs`.)
#[test]
fn catch_up_sync_refuses_a_ledger_without_a_seal_certificate() {
    let net = Testnet::start(Config::new("forged-catch-up", 1));
    // The node's only seed never answers, so the node waits for its first peer to sync from.
    let silent_seed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let victim = net.start_lone_node("victim", &[silent_seed.local_addr().unwrap()]);
    let mut thief = Stranger::new(victim.addr);
    let mut cipher = thief.connect();
    let asked = thief.next_message(&mut cipher, WAIT, |m| {
        matches!(m, P2pMessage::SyncChunkRequest { .. })
    });
    assert!(
        asked.is_some(),
        "the starting node never asked the stranger for its state"
    );
    let thief_key = xcr_contracts::keys::account_keypair(&os_random_32());
    let thief_account = thief_key.address();
    let forged_epoch = EpochId(10_000);

    // The forged snapshot: a later epoch, a ledger with the thief's million, the seal contents
    // it claims to follow, and no chain of certified seals.
    let items = vec![
        SyncItem::Header {
            active_epoch: forged_epoch,
            settled_epoch: EpochId(forged_epoch.0 - 1),
            active_epoch_seed: Hash32(os_random_32()),
            circulating_supply: xcr(1_000_000),
            total_burned: Amount::ZERO,
            endurance_balance: Amount::ZERO,
            unsettled_fee_bits: 0,
            seal_time_unix: now_unix(),
        },
        SyncItem::Account {
            address: thief_account,
            public_key: thief_key.public_key(),
            state: AccountState::new(xcr(1_000_000), DEFAULT_ACCOUNT_DAILY_LIMIT),
        },
        SyncItem::SealBody {
            epoch: EpochId(forged_epoch.0 - 1),
            ops: Vec::new(),
            reserves: SealReserves::default(),
            settled_fees: Amount::ZERO,
            shares: Vec::new(),
        },
    ];
    thief.send(
        &mut cipher,
        &P2pMessage::SyncChunkResponse {
            snapshot_id: 0x5eed,
            page: 0,
            total_pages: 1,
            items,
        },
    );

    // Refused, and said so in the node's log.
    let refusal = wait_for("the node refuses the forged state", WAIT, || {
        victim
            .log()
            .lines()
            .find(|l| {
                l.starts_with("[sync] not adopting the state")
                    || l.starts_with("[sync] refusing uncertified sync stream")
            })
            .map(str::to_owned)
    });
    eprintln!("{refusal}");
    let balance = rpc_call(
        victim.addr,
        &NodeRpcRequest::GetAccount {
            address: thief_account,
        },
        Duration::from_secs(2),
    );
    assert!(
        matches!(
            balance,
            Ok(NodeRpcResponse::AccountInfo { found: false, .. })
        ),
        "{balance:?}"
    );
    let Ok(NodeRpcResponse::Status {
        epoch,
        circulating_supply,
        ..
    }) = rpc_call(
        victim.addr,
        &NodeRpcRequest::GetStatus,
        Duration::from_secs(2),
    )
    else {
        panic!("the node no longer answers");
    };
    assert!(epoch < forged_epoch);
    assert!(circulating_supply < xcr(1_000_000));
    drop(net);
}

/// Proves CLAIM-ATK-02: handshakes that do not echo a cookie the node handed to the sender's
/// own address get no answer at all, so a sender with a forged address cannot make the node do
/// ML-KEM or X25519 work: no cookie, a made-up cookie, and a real cookie replayed from another
/// address are all ignored, a flood of them leaves the node answering and sealing, and the
/// same flight 1 with the sender's own cookie is answered.
#[test]
fn spoofed_handshakes_force_no_key_exchange() {
    let net = Testnet::start(Config::new("spoofed-handshakes", 3));
    let all = net.all();
    net.wait_for_epoch(&all, 1, WAIT);
    let node = net.addr(1);
    let mut honest = Stranger::new(node);
    let mut spoofer = Stranger::new(node);
    let (_, init) =
        InitiatorHandshake::start(&spoofer.identity, &Stranger::network_id(), &os_random_32());

    // A made-up cookie, and the honest stranger's real cookie sent from another address.
    let real_cookie = honest.cookie();
    for cookie in [[0u8; 8], [0x17; 8], real_cookie] {
        spoofer.send_handshake(&P2pHandshakePacket::Init {
            cookie,
            init: init.clone(),
        });
        assert!(
            spoofer.next_handshake(QUIET).is_none(),
            "flight 1 with cookie {cookie:?} from the wrong address was answered"
        );
    }

    // A flood of forged flight 1s: no answers, and the node keeps working.
    let started = net.epoch(1).unwrap();
    for n in 0..2_000u32 {
        let mut cookie = [0u8; 8];
        cookie[..4].copy_from_slice(&n.to_le_bytes());
        spoofer.send_handshake(&P2pHandshakePacket::Init {
            cookie,
            init: init.clone(),
        });
    }
    assert!(
        spoofer.next_handshake(QUIET).is_none(),
        "a forged flight 1 was answered"
    );
    let asked = Instant::now();
    assert!(
        rpc_call(node, &NodeRpcRequest::GetStatus, Duration::from_secs(2)).is_ok(),
        "the node stopped answering"
    );
    assert!(asked.elapsed() < Duration::from_secs(2));
    net.wait_for_epoch(&all, started + 2, WAIT);

    // The honest stranger's own cookie, from its own address: flight 2 comes back.
    let (_, init) =
        InitiatorHandshake::start(&honest.identity, &Stranger::network_id(), &os_random_32());
    honest.send_handshake(&P2pHandshakePacket::Init {
        cookie: real_cookie,
        init,
    });
    assert!(matches!(
        honest.next_handshake(WAIT),
        Some(P2pHandshakePacket::Resp(_))
    ));
}

/// Signs a free transfer from `from` and sends it to node `via`; true if it was accepted.
fn free_transfer(
    net: &Testnet,
    from: &Account,
    to: &Account,
    amount: Amount,
    slot: u8,
    via: usize,
) -> bool {
    let day = now_unix() / 86_400;
    let (sender, sender_pubkey, tx_id, signature_bytes) =
        xcr_contracts::free_transfers::sign_free_transfer(
            &NETWORK.chain_domain(),
            &from.seed,
            &to.address,
            day,
            slot,
            amount,
        )
        .unwrap();
    let resp = rpc_call(
        net.addr(via),
        &NodeRpcRequest::FreeDailyTransfer {
            tx_id,
            sender,
            sender_pubkey,
            recipient: to.address,
            utc_day: day,
            slot_index: slot,
            amount,
            signature_bytes,
        },
        xcr_p2p::CONTRACT_SEAL_PATIENCE,
    )
    .expect("the node answers a free transfer");
    matches!(
        resp,
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
    )
}

/// Proves CLAIM-ATK-03: one coin cannot be hopped through new Accounts for free. An Account may
/// make a fee-free transfer only if it keeps 1 XCR after it, so the coin a new Account was given
/// stays where it is: passing on all of it, or part, is refused on every node. An Account is
/// opened only with its own key's signature, so nobody opens Accounts for keys they do not
/// hold. A free transfer that leaves the minimum behind, and a signed registration, go through.
#[test]
fn hopping_one_coin_through_new_accounts_earns_no_free_transfers() {
    let net = Testnet::start(Config::new("free-transfer-farming", 4));
    let all = net.all();
    net.wait_for_epoch(&all, 1, WAIT);

    // A registration signed by another key opens nothing.
    let (address, public_key, _) = xcr_contracts::account_registration::sign_account_registration(
        &NETWORK.chain_domain(),
        &[0x0b; 32],
        DEFAULT_ACCOUNT_DAILY_LIMIT,
        Amount::ZERO,
    );
    let (_, _, other_signature) = xcr_contracts::account_registration::sign_account_registration(
        &NETWORK.chain_domain(),
        &[0x0c; 32],
        DEFAULT_ACCOUNT_DAILY_LIMIT,
        Amount::ZERO,
    );
    let forged = rpc_call(
        net.addr(0),
        &NodeRpcRequest::RegisterAccount {
            address,
            public_key,
            grant_from_miner: Amount::ZERO,
            daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
            signature: other_signature,
        },
        xcr_p2p::CONTRACT_SEAL_PATIENCE,
    );
    assert!(
        !matches!(forged, Ok(NodeRpcResponse::AccountInfo { found: true, .. })),
        "{forged:?}"
    );

    let alice = net.open_account([0xa1; 32], xcr(20), 0);
    let hop1 = net.open_account([0xb2; 32], Amount::ZERO, 1);
    let hop2 = net.open_account([0xc3; 32], Amount::ZERO, 2);
    net.wait_for_balance(&alice.address, xcr(20), &all, WAIT);
    net.wait_for_balance(&hop2.address, Amount::ZERO, &all, WAIT);
    assert_eq!(net.balance(&address, 0), None);

    // Honest: Alice gives one coin away for free and keeps more than the minimum.
    assert!(free_transfer(&net, &alice, &hop1, xcr(1), 0, 0));
    net.wait_for_balance(&hop1.address, xcr(1), &all, WAIT);
    net.wait_for_balance(&alice.address, xcr(19), &all, WAIT);

    // The hop: the new Account passes the coin on, whole or in part, for free. Refused.
    assert!(!free_transfer(&net, &hop1, &hop2, xcr(1), 0, 1));
    assert!(!free_transfer(
        &net,
        &hop1,
        &hop2,
        Amount::from_bits(BITS_PER_CREDIT / 2),
        0,
        2
    ));
    // Nor can Alice spend her own minimum on fee-free transfers.
    assert!(!free_transfer(
        &net,
        &alice,
        &hop1,
        Amount::from_bits(18 * BITS_PER_CREDIT + BITS_PER_CREDIT / 2),
        1,
        3
    ));

    net.wait_for_sealed_epochs(&all, 1, WAIT);
    net.wait_for_agreement(&all, WAIT);
    for i in all {
        assert_eq!(net.balance(&hop1.address, i), Some(xcr(1)), "node {i}");
        assert_eq!(
            net.balance(&hop2.address, i),
            Some(Amount::ZERO),
            "node {i}"
        );
        assert_eq!(net.balance(&alice.address, i), Some(xcr(19)), "node {i}");
    }
}

/// Proves CLAIM-ATK-04: a minority that seals an Epoch 0 of its own cannot pull honest nodes
/// onto it. Seven nodes start together, split from the first moment into four and three: each
/// side seals an Epoch 0 from its own miners and certifies seals after it. The split heals at
/// once, while the four may still hold their Epoch 0 provisionally, and the three keep sending
/// their certified seals. None of the minority's certificates is signed by the four's committee,
/// so the four stay on their own chain, agree on one state and keep sealing (the honest case);
/// no node of the four ever takes the minority's state (the refused case).
#[test]
fn a_minority_that_seals_its_own_epoch_0_cannot_pull_honest_nodes_onto_it() {
    let mut config = Config::new("minority-epoch-0", 7);
    config.founders = 7;
    let (honest, minority) = (vec![0, 1, 2, 3], vec![4, 5, 6]);
    config.split_at_start = vec![honest.clone(), minority.clone()];
    let net = Testnet::start(config);
    // Both sides have sealed an Epoch 0 of their own (`Testnet::start` waits for Epoch 1).
    net.heal();

    // The minority goes on sealing its own chain, which it certifies among itself.
    net.wait_for_epoch(&minority, 3, WAIT);
    let theirs = net.wait_for_agreement(&minority, WAIT);

    // The honest nodes keep their Epoch 0, agree on one state and keep sealing.
    let ours = net.wait_for_agreement(&honest, WAIT);
    net.wait_for_epoch(&honest, ours.epoch.0 + 3, WAIT);
    let ours = net.wait_for_agreement(&honest, WAIT);
    assert_ne!(ours.state_root, theirs.state_root);

    // No honest node ever holds the minority's state: each is read while the minority's nodes
    // are read too, and no root they report is one an honest node reports.
    let until = Instant::now() + Duration::from_secs(6);
    while Instant::now() < until {
        let minority_roots: Vec<Hash32> = minority
            .iter()
            .filter_map(|&i| net.status(i))
            .map(|s| s.state_root)
            .collect();
        for &i in &honest {
            let status = net.status(i).expect("an honest node answers");
            assert!(
                !minority_roots.contains(&status.state_root),
                "honest node {i} took the minority's state at epoch {}",
                status.epoch.0
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    net.wait_for_agreement(&honest, WAIT);
}

/// Proves CLAIM-MINE-02: against a live multi-process network with `edge_relay_rewards` enabled,
/// forged relay receipts, self-signed receipts, and colluding non-mining Sybil bundles earn 0
/// rewards, and deliberate network latency throttling cannot break the `<= 50%` hard cap or daily
/// thermostat step bound on `ForwardingPhi`.
#[test]
fn forged_and_colluding_relay_receipts_and_throttling_cannot_steal_rewards() {
    let relay_active = xcr_ponc::edge_relay_accepted();
    let mut config = Config::new("relay-attacks", 5).with_edge_relay_rewards(relay_active);
    config.epoch_ms = 2_000;
    let net = Testnet::start(config);
    let all = net.all();
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    let base_status = net.wait_for_agreement(&all, WAIT);
    let chain = NETWORK.chain_domain();

    // Connect an adversarial stranger to node 0 and inject forged, self-signed, and non-mining
    // Sybil-colluding relay bundles + EdgeRelay shares across two live epochs.
    let mut thief = Stranger::new(net.addr(0));
    let mut cipher = thief.connect();
    let thief_addr = thief.identity.address();
    let thief_pk = thief.identity.validator_public_key();
    thief.send(
        &mut cipher,
        &P2pMessage::ValidatorKeyBundle {
            bundle: thief.identity.validator_key_bundle().clone(),
        },
    );

    let mut sybil1 = PeerIdentity::from_seed(os_random_32());
    let mut sybil2 = PeerIdentity::from_seed(os_random_32());
    thief.send(
        &mut cipher,
        &P2pMessage::ValidatorKeyBundle {
            bundle: sybil1.validator_key_bundle().clone(),
        },
    );
    thief.send(
        &mut cipher,
        &P2pMessage::ValidatorKeyBundle {
            bundle: sybil2.validator_key_bundle().clone(),
        },
    );

    let attack_epoch = base_status.epoch;

    // Attack 1: Forged receipt claiming signature from honest node 0's validator identity.
    let forged_receipt = xcr_ponc::SignedRelayReceipt {
        chain,
        epoch: attack_epoch,
        relay_node: thief_addr,
        receiver_node: base_status.validator,
        traffic_kind: xcr_ponc::RelayTrafficKind::FastPayment,
        packet_digest: Hash32([0xfe; 32]),
        signature: vec![0xab; 65],
    };
    thief.send(
        &mut cipher,
        &P2pMessage::RelayReceiptBundle {
            epoch: attack_epoch,
            relay_node: thief_addr,
            receipts: vec![forged_receipt],
        },
    );

    // Attack 2: Self-signed receipt (`relay_node == receiver_node`).
    let mut self_receipt = xcr_ponc::SignedRelayReceipt {
        chain,
        epoch: attack_epoch,
        relay_node: thief_addr,
        receiver_node: thief_addr,
        traffic_kind: xcr_ponc::RelayTrafficKind::ContractOp,
        packet_digest: Hash32([0xee; 32]),
        signature: Vec::new(),
    };
    let self_msg = self_receipt.signing_message();
    self_receipt.signature = thief
        .identity
        .validator_keypair_mut()
        .sign(self_msg.as_bytes())
        .to_bytes();
    thief.send(
        &mut cipher,
        &P2pMessage::RelayReceiptBundle {
            epoch: attack_epoch,
            relay_node: thief_addr,
            receipts: vec![self_receipt],
        },
    );

    // Attack 3: Two colluding non-mining Sybils sign valid receipts for `thief_addr`, paired with
    // a syntactically well-formed `EdgeRelay` commitment share. Because neither Sybil is a verified
    // CPU share author or committee member, the seal must score them 0.
    let sybil_r1 = xcr_ponc::SignedRelayReceipt::sign_with_hybrid(
        chain,
        attack_epoch,
        thief_addr,
        xcr_ponc::RelayTrafficKind::FastPayment,
        Hash32([0x51; 32]),
        sybil1.validator_keypair_mut(),
    )
    .expect("sybil1 signs");
    let sybil_r2 = xcr_ponc::SignedRelayReceipt::sign_with_hybrid(
        chain,
        attack_epoch,
        thief_addr,
        xcr_ponc::RelayTrafficKind::ContractOp,
        Hash32([0x52; 32]),
        sybil2.validator_keypair_mut(),
    )
    .expect("sybil2 signs");
    let sybil_bundle = vec![sybil_r1, sybil_r2];
    let sybil_root = xcr_ponc::compute_receipt_root(attack_epoch, thief_addr, &sybil_bundle);
    thief.send(
        &mut cipher,
        &P2pMessage::RelayReceiptBundle {
            epoch: attack_epoch,
            relay_node: thief_addr,
            receipts: sybil_bundle,
        },
    );
    if let Some(edge_share) = xcr_ponc::ComputeShare::new_edge_relay_share(
        attack_epoch,
        thief_addr,
        Vec::new(),
        2,
        sybil_root,
    ) {
        thief.send(
            &mut cipher,
            &P2pMessage::GossipShare {
                share: edge_share,
                author_pubkey: thief_pk,
                reward_pubkey: thief_pk,
            },
        );
    }

    // Wait for two seals and verify attacker earned strictly 0 on every honest node.
    net.wait_for_sealed_epochs(&all, 2, WAIT);
    net.wait_for_agreement(&all, WAIT);
    for &i in &all {
        assert_eq!(
            net.balance(&thief_addr, i),
            None,
            "attacker stole forwarding rewards on node {i}"
        );
    }

    // Attack 4: Deliberate network latency throttling (`set_conditions`) over real traffic cannot
    // spike `ForwardingPhi` past the `<= 50%` hard cap or daily thermostat step bound, and all
    // honest nodes stay in exact consensus.
    let (alice, alice_addr) = net.new_wallet("throttle-alice", [0xc4; 32], 1);
    net.wait_for_balance(&alice_addr, xcr(20), &all, WAIT);
    net.set_conditions(xcr_testnet::LinkConditions {
        latency: Duration::from_millis(120),
        jitter: Duration::from_millis(40),
        loss_ppm: 0,
    });
    let pay_resp = net
        .pay(
            &alice,
            &xcr_testnet::recipient("throttled-merchant"),
            Amount::from_chips(50).unwrap(),
            Amount::from_bits(100 * MIN_BASE_FEE_BITS),
            2,
        )
        .expect("throttled payment answered");
    assert!(
        matches!(
            pay_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "honest payment under throttling failed: {pay_resp:?}"
    );
    net.wait_for_sealed_epochs(&all, 2, WAIT);
    net.set_conditions(xcr_testnet::LinkConditions::PERFECT);
    net.wait_for_agreement(&all, WAIT);

    let mut agreed_phi: Option<xcr_ponc::ForwardingPhi> = None;
    for &i in &all {
        let src = net.data_dir(i).join("credit.wal");
        let copy_path = std::env::temp_dir().join(format!(
            "xcr_testnet_atk_wal_{}_n{i}.wal",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&copy_path);
        std::fs::copy(&src, &copy_path).expect("copy WAL");
        let ledger = xcr_wal_store::PersistentLedger::open(&copy_path).expect("replay WAL");
        let _ = std::fs::remove_file(&copy_path);

        assert!(
            !ledger.miner_balances.contains_key(&thief_addr),
            "thief appeared in miner_balances on node {i}"
        );
        if relay_active {
            let phi_bytes = ledger
                .forwarding_phi_bytes
                .expect("ForwardingPhi persisted");
            let phi =
                xcr_ponc::ForwardingPhi::from_bytes(&phi_bytes).expect("decode ForwardingPhi");
            assert!(phi.phi_bps <= xcr_ponc::PHI_HARD_CAP_BPS);
            // Within a single day (< 1,440 epochs), bounded daily stepping ensures short-term
            // latency throttling cannot spike `phi_bps` above genesis + 1% step.
            assert!(
                phi.phi_bps <= xcr_ponc::PHI_GENESIS_BPS.saturating_add(5),
                "throttling spiked phi_bps beyond bounded step: {phi:?}"
            );
            if let Some(prev) = agreed_phi {
                assert_eq!(phi, prev, "node {i} diverged on ForwardingPhi");
            } else {
                agreed_phi = Some(phi);
            }
        } else {
            assert!(
                ledger.forwarding_phi_bytes.is_none(),
                "ForwardingPhi must stay untouched while EDGE_RELAY_ACTIVATED is false"
            );
        }
    }
}
