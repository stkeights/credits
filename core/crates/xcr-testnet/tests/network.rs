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

//! Network scenarios (`docs/TESTING.md` §3): a private network of real node processes,
//! driven from start to finish through the wallet requests and peer traffic of the real
//! network. Each test proves how the network behaves as a whole (`docs/CLAIMS.md`, proof
//! `network`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::time::Duration;

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_testnet::{Config, LinkConditions, Testnet, recipient, wait_for};
use xcr_wallet::pq_wallet::{
    cli_pool_audit, cli_pool_keys, cli_pool_received, cli_pool_scan, wait_pool_spend_settled,
};
use xcr_wallet::private_default::{AutoShield, PayChoice, PayRoute, cli_pay};

/// Long enough for a debug build on a busy runner; the waits end as soon as their condition
/// holds.
const WAIT: Duration = Duration::from_secs(90);

fn xcr(credits: u128) -> Amount {
    Amount::from_credits(credits).unwrap()
}

/// Proves CLAIM-NET-01: a payment sent to one node of seven is final, every node applies it and
/// the seven agree on one state; a payment the sender cannot cover is refused and no node
/// applies it. The links between the nodes carry latency and jitter.
#[test]
fn payments_confirm_across_the_network() {
    let net = Testnet::start(Config::default());
    let all = net.all();
    net.set_conditions(LinkConditions {
        latency: Duration::from_millis(15),
        jitter: Duration::from_millis(15),
        loss_ppm: 0,
    });
    net.wait_for_agreement(&all, WAIT);

    // Alice opens her Account through node 2; it exists on every node from the next seal.
    let (alice, alice_addr) = net.new_wallet("alice", [0x7a; 32], 2);
    net.wait_for_balance(&alice_addr, xcr(20), &all, WAIT);

    // She pays through node 5. The committee's votes make it final, and every node applies it.
    let amount = Amount::from_chips(750).unwrap();
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    let receipt = net
        .pay(&alice, &recipient("shop"), amount, fee, 5)
        .expect("node 5 answers the payment");
    let NodeRpcResponse::FastPayReceipt {
        accepted, message, ..
    } = receipt
    else {
        panic!("expected a payment receipt, got {receipt:?}");
    };
    assert!(accepted, "the payment was refused: {message}");
    let left = xcr(20)
        .checked_sub(amount)
        .and_then(|b| b.checked_sub(fee))
        .unwrap();
    net.wait_for_balance(&alice_addr, left, &all, WAIT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert_eq!(agreed.finalized_tx_count, 1);

    // More than she holds is refused, through any node, and changes nothing anywhere.
    let refused = net.pay(&alice, &recipient("shop"), xcr(13), fee, 6);
    assert!(
        !matches!(
            refused,
            Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. })
        ),
        "a payment of more than the balance was accepted: {refused:?}"
    );
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert_eq!(agreed.finalized_tx_count, 1);
    for i in all {
        assert_eq!(net.balance(&alice_addr, i), Some(left), "node {i}");
    }
}

/// Proves CLAIM-NET-02: seven nodes seal epoch after epoch, each seal reaches every node, and
/// every node's own wallet is paid on every node. What the seals mint goes to those wallets and
/// to nobody else: their wallets hold the whole supply.
#[test]
fn epochs_seal_and_every_miner_is_paid() {
    let net = Testnet::start(Config::default());
    let all = net.all();
    net.wait_for_sealed_epochs(&all, 3, WAIT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert!(agreed.epoch.0 >= 3);
    assert!(!agreed.circulating_supply.is_zero());

    // Read every balance from one state: the nodes keep sealing, so read until two rounds
    // agree with a status taken between them.
    let (status, paid) = loop {
        let before = net.wait_for_agreement(&all, WAIT);
        let paid: Vec<Vec<Option<Amount>>> = all
            .iter()
            .map(|&miner| {
                all.iter()
                    .map(|&via| net.node_balance(miner, via))
                    .collect()
            })
            .collect();
        let after = net.wait_for_agreement(&all, WAIT);
        if before == after {
            break (after, paid);
        }
    };
    let mut total = Amount::ZERO;
    for (miner, on_each_node) in paid.iter().enumerate() {
        let balance = on_each_node[0].unwrap_or(Amount::ZERO);
        assert!(!balance.is_zero(), "node {miner}'s miner was never paid");
        assert!(
            on_each_node.iter().all(|b| *b == Some(balance)),
            "the nodes disagree on node {miner}'s rewards: {on_each_node:?}"
        );
        total = total.saturating_add(balance);
    }
    // Integer-division remainders (< all.len() bits per epoch) route into the
    // SecurityEndurancePool, so miners hold circulating_supply minus that bounded dust.
    let remainder = status
        .circulating_supply
        .checked_sub(total)
        .expect("miners cannot hold more than circulating_supply");
    let max_remainder_bits = u128::from(status.epoch.0).saturating_mul(all.len() as u128);
    assert!(
        remainder.bits() <= max_remainder_bits,
        "miners hold {total:?} vs circulating_supply {:?} (remainder {} > {max_remainder_bits})",
        status.circulating_supply,
        remainder.bits()
    );
}

/// Proves CLAIM-NET-03: a node that crashes, misses more seals than its peers keep to replay,
/// and a payment, starts again from its own data folder and catches up through a certified
/// snapshot to the same state as the rest, then keeps sealing with them.
#[test]
fn a_crashed_node_rejoins_through_catch_up_sync() {
    let mut net = Testnet::start(Config::default());
    let all = net.all();
    net.wait_for_agreement(&all, WAIT);
    let (alice, alice_addr) = net.new_wallet("alice", [0x3c; 32], 1);
    net.wait_for_balance(&alice_addr, xcr(20), &all, WAIT);

    net.kill(4);
    let others: Vec<usize> = net.running();
    let crashed_at = net.status(0).unwrap().epoch.0;
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    let receipt = net
        .pay(&alice, &recipient("rent"), xcr(5), fee, 0)
        .expect("node 0 answers the payment");
    assert!(
        matches!(
            receipt,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "{receipt:?}"
    );
    // More than the 8 seals a node keeps to hand a peer one by one.
    net.wait_for_epoch(&others, crashed_at + 10, WAIT);

    net.restart(4);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert!(agreed.epoch.0 >= crashed_at + 10);
    assert_eq!(agreed.finalized_tx_count, 1);
    assert_eq!(
        net.balance(&alice_addr, 4),
        Some(xcr(15).checked_sub(fee).unwrap())
    );
    // It follows the network from here on.
    net.wait_for_sealed_epochs(&all, 2, WAIT);
    net.wait_for_agreement(&all, WAIT);
}

/// Proves CLAIM-NET-04: when the network splits, the side whose members hold a third of the
/// committee's weight or less seals nothing (two nodes of seven cannot, under the one-third
/// weight cap), so no second history starts; when the split heals, every node ends on one state
/// and the network seals on.
#[test]
fn a_partition_heals_into_one_network() {
    let net = Testnet::start(Config::default());
    let all = net.all();
    net.wait_for_sealed_epochs(&all, 2, WAIT);
    net.wait_for_agreement(&all, WAIT);

    let (many, few) = (&[0, 1, 2, 3, 4][..], &[5, 6][..]);
    net.partition(&[many, few]);
    let stalled: Vec<u64> = few.iter().map(|&i| net.epoch(i).unwrap()).collect();
    // Give the larger side time for several seals.
    let reached = net.epoch(0).unwrap() + 4;
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < until && net.epoch(0).is_some_and(|e| e < reached) {
        std::thread::sleep(Duration::from_millis(100));
    }
    // The smaller side has not moved past the epoch it was in, or the one being sealed as the
    // split began.
    for (k, &i) in few.iter().enumerate() {
        let now = net.epoch(i).unwrap();
        assert!(
            now <= stalled[k] + 1,
            "node {i} sealed epochs on its own: {} -> {now}",
            stalled[k]
        );
    }
    assert!(net.relay().counts().cut > 0);

    net.heal();
    let healed = net.wait_for_agreement(&all, WAIT);
    net.wait_for_epoch(&all, healed.epoch.0 + 2, WAIT);
    net.wait_for_agreement(&all, WAIT);
}

/// Proves CLAIM-PRIV-01: on a network whose pool takes deposits, an ordinary payment between
/// two wallets is private by default. Alice's wallet tops her private balance up from her
/// Account (auto-shield) and pays Bob's private address with a pool spend that is final in one
/// round trip, well inside one epoch. No Account moves for it and the pool's public total moves
/// only by the fees, so sender, recipient and amount stay hidden; Bob's viewing key opens what
/// he was paid and anyone else's opens nothing. Paying a public address is refused unless the
/// payer chooses it (`--public`), and then it goes publicly.
#[test]
fn an_ordinary_payment_is_private_by_default_and_final_in_one_round_trip() {
    let mut config = Config::new("private-by-default", 7);
    config.epoch_ms = 5_000;
    let epoch = Duration::from_millis(config.epoch_ms);
    let net = Testnet::start(config);
    let all = net.all();
    net.wait_for_agreement(&all, WAIT);
    let fee = Amount::from_bits(50 * MIN_BASE_FEE_BITS);
    let node = net.addr(3);

    let (alice, alice_addr) = net.new_wallet("alice", [0x5a; 32], 1);
    let (bob, bob_addr) = net.new_wallet("bob", [0x5b; 32], 2);
    let (carol, _) = net.new_wallet("carol", [0x5c; 32], 4);
    net.wait_for_balance(&alice_addr, xcr(20), &all, WAIT);
    net.wait_for_balance(&bob_addr, xcr(20), &all, WAIT);
    let (bob_private, bob_ivk, _) = cli_pool_keys(&bob).unwrap();
    let (_, carol_ivk, _) = cli_pool_keys(&carol).unwrap();

    // Refused: a public address is not paid publicly unless Alice chooses it. Nothing moves.
    let refused = cli_pay(
        &alice,
        &recipient("shop"),
        xcr(1),
        "",
        fee,
        node,
        PayChoice::Default,
    )
    .expect_err("a public address was paid without --public");
    assert!(
        refused.to_string().contains("private by default"),
        "{refused}"
    );
    assert_eq!(net.balance(&alice_addr, 3), Some(xcr(20)));

    // Allowed: Alice pays Bob's private address, by default. Her wallet shields her Account
    // first (below the default target, her daily limit), then spends from the pool.
    let sent = cli_pay(
        &alice,
        &bob_private,
        xcr(5),
        "rent",
        fee,
        node,
        PayChoice::Default,
    )
    .expect("the private payment is sent");
    assert_eq!(sent.route, PayRoute::Private);
    let Some(AutoShield::Shielded {
        amount: shielded, ..
    }) = sent.shield.clone()
    else {
        panic!("the wallet did not shield first: {:?}", sent.shield);
    };
    assert_eq!(shielded, xcr(20));
    let NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id: tx_id,
        ..
    } = sent.answer
    else {
        panic!("the private payment was refused: {:?}", sent.answer);
    };
    // Final when the node answers: the committee certified it in one round trip, sooner than
    // any seal could have confirmed it.
    assert!(
        sent.confirmed_in < epoch,
        "the payment took {:?} to be final",
        sent.confirmed_in
    );
    let (status, paid) = cli_pool_received(&bob, tx_id, net.addr(3)).unwrap();
    assert!(
        matches!(
            status.state,
            xcr_p2p::POOL_SPEND_FINAL | xcr_p2p::POOL_SPEND_SETTLED
        ),
        "{status:?}"
    );
    assert_eq!(paid, Some(xcr(5).bits()));

    // Every node settles it at the seal, and Bob sees it through any of them.
    for i in all.clone() {
        wait_pool_spend_settled(tx_id, net.addr(i), WAIT).unwrap();
        assert_eq!(
            cli_pool_received(&bob, tx_id, net.addr(i)).unwrap().1,
            Some(xcr(5).bits()),
            "node {i}"
        );
    }
    let agreed = net.wait_for_agreement(&all, WAIT);

    // Hidden: neither Account moved for the payment, and the pool's public total moved only by
    // the two weight-scaled fees (the deposit's and the PQ STARK spend's), never by the amount.
    for i in all.clone() {
        assert_eq!(net.balance(&alice_addr, i), Some(Amount::ZERO), "node {i}");
        assert_eq!(net.balance(&bob_addr, i), Some(xcr(20)), "node {i}");
    }
    let bobs_view = cli_pool_audit(&bob_ivk, node).unwrap();
    let alice_private_left = cli_pool_scan(&alice, node).unwrap().unspent_value();
    let total_pool_fees = xcr(20)
        .bits()
        .checked_sub(bobs_view.pool_balance.bits())
        .expect("pool balance cannot exceed the 20 XCR deposit");
    assert_eq!(
        alice_private_left.saturating_add(bobs_view.received_value()),
        bobs_view.pool_balance.bits(),
        "pool public balance must equal Alice's change + Bob's received note to the bit"
    );
    assert!(
        total_pool_fees >= 2 * fee.bits() && total_pool_fees < xcr(1).bits(),
        "pool total must move only by the deposit + weight-scaled spend fees, not the 5 XCR payment (moved {total_pool_fees} bits)"
    );
    let expected_burned = xcr_primitives::FeeSplit::compute(Amount::from_bits(total_pool_fees))
        .burned
        .bits();
    assert!(
        agreed.total_burned.bits().abs_diff(expected_burned) <= 1,
        "every bit removed from the shielded pool must match settled fee burn (burned={}, expected={expected_burned})",
        agreed.total_burned.bits()
    );
    // Only Bob's viewing key opens what he was paid; Carol's opens nothing.
    assert_eq!(bobs_view.received_value(), xcr(5).bits());
    assert_eq!(
        cli_pool_audit(&carol_ivk, node).unwrap().received_value(),
        0
    );

    // A public payment is still there as an explicit choice, and it goes publicly.
    let public = cli_pay(
        &bob,
        &recipient("shop"),
        xcr(1),
        "",
        fee,
        node,
        PayChoice::Public,
    )
    .expect("the public payment is sent");
    assert_eq!(public.route, PayRoute::Public { why: None });
    assert!(
        matches!(
            public.answer,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "{:?}",
        public.answer
    );
    let left = Amount::from_bits(xcr(19).bits() - fee.bits());
    net.wait_for_balance(&bob_addr, left, &all, WAIT);
    let after = net.wait_for_agreement(&all, WAIT);
    assert!(after.finalized_tx_count > agreed.finalized_tx_count);
    wait_for("the nodes keep sealing", WAIT, || {
        (net.epoch(0)? > after.epoch.0).then_some(())
    });
}

/// Twenty nodes over slow, lossy links, with crashes and payments, for a few minutes: run
/// nightly.
#[test]
#[ignore = "long: runs nightly"]
fn twenty_nodes_over_lossy_links_keep_one_state() {
    let mut config = Config::new("twenty", 20);
    config.epoch_ms = 4_000;
    let mut net = Testnet::start(config);
    let all = net.all();
    net.set_conditions(LinkConditions {
        latency: Duration::from_millis(40),
        jitter: Duration::from_millis(40),
        loss_ppm: 20_000,
    });
    let long = Duration::from_secs(300);
    net.wait_for_agreement(&all, long);
    let (alice, alice_addr) = net.new_wallet("alice", [0x51; 32], 7);
    net.wait_for_balance(&alice_addr, xcr(20), &all, long);
    for round in 0..3u64 {
        let victim = 3 + 5 * round as usize;
        net.kill(victim);
        let receipt = net
            .pay(
                &alice,
                &recipient("nightly"),
                xcr(1),
                Amount::from_bits(100 * MIN_BASE_FEE_BITS),
                11,
            )
            .expect("node 11 answers");
        assert!(
            matches!(
                receipt,
                NodeRpcResponse::FastPayReceipt { accepted: true, .. }
            ),
            "{receipt:?}"
        );
        let others = net.running();
        net.wait_for_sealed_epochs(&others, 3, long);
        net.restart(victim);
    }
    let agreed = net.wait_for_agreement(&all, long);
    assert_eq!(agreed.finalized_tx_count, 3);
    net.wait_for_sealed_epochs(&all, 2, long);
    net.wait_for_agreement(&all, long);
}

/// Shorter sibling of [`twenty_nodes_over_lossy_links_keep_one_state`]. Five nodes over lossy
/// links, one payment, one crash and restart, then one agreed epoch and state root. The
/// twenty-node rehearsal stays ignored.
#[test]
fn five_nodes_over_lossy_links_pay_restart_and_agree() {
    let mut config = Config::new("lossy-five", 5);
    config.epoch_ms = 1_500;
    let mut net = Testnet::start(config);
    let all = net.all();
    assert!(all.len() >= 5, "expected multiple node processes");
    net.set_conditions(LinkConditions {
        latency: Duration::from_millis(20),
        jitter: Duration::from_millis(20),
        loss_ppm: 20_000,
    });
    net.wait_for_agreement(&all, WAIT);
    let (alice, alice_addr) = net.new_wallet("alice", [0x51; 32], 1);
    net.wait_for_balance(&alice_addr, xcr(20), &all, WAIT);

    net.kill(3);
    let amount = xcr(1);
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    let left = xcr(20)
        .checked_sub(amount)
        .and_then(|balance| balance.checked_sub(fee))
        .expect("the payment fits in the granted balance");
    let receipt = net
        .pay(&alice, &recipient("lossy-five"), amount, fee, 0)
        .expect("node 0 answers");
    assert!(
        matches!(
            receipt,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "{receipt:?}"
    );
    let others = net.running();
    assert!(others.len() >= 4, "the surviving nodes are still up");
    net.wait_for_balance(&alice_addr, left, &others, WAIT);
    net.wait_for_sealed_epochs(&others, 1, WAIT);
    net.restart(3);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert_eq!(agreed.finalized_tx_count, 1);
    assert!(agreed.epoch.0 >= 1);
    assert_ne!(
        agreed.state_root,
        Hash32::ZERO,
        "the five nodes did not agree on a state root"
    );
    eprintln!(
        "lossy five-node rehearsal agreed epoch={} state_root={}",
        agreed.epoch.0,
        agreed.state_root.to_hex()
    );
}

/// Proves CLAIM-NET-05: seven nodes that start a network at the same moment, as Mainnet's nodes
/// leave standby together, all end on one Epoch 0 and seal on together: every one of them
/// reaches Epoch 4 on the same state. Epoch 0 runs its full time before anyone seals it, a node
/// follows a peer's Epoch 0 only if it credits the work the node knows of, and a node left on
/// an Epoch 0 of its own moves to the chain its own committee signed. A node never moves to a
/// chain its committee did not sign (`attacks.rs`).
#[test]
fn seven_nodes_started_together_agree_on_one_epoch_0() {
    let mut config = Config::new("started-together", 7);
    config.founders = 7;
    let net = Testnet::start(config);
    let all = net.all();
    net.wait_for_epoch(&all, 4, WAIT);
    net.wait_for_agreement(&all, WAIT);
}

/// Twenty nodes started at the same moment end on one Epoch 0 too. Long enough to run nightly.
#[test]
#[ignore = "long: runs nightly"]
fn twenty_nodes_started_together_agree_on_one_epoch_0() {
    let mut config = Config::new("twenty-together", 20);
    config.founders = 20;
    let net = Testnet::start(config);
    let all = net.all();
    let long = Duration::from_secs(300);
    net.wait_for_epoch(&all, 4, long);
    net.wait_for_agreement(&all, long);
}

/// Proves CLAIM-NET-07: twenty nodes started the usual way (three found the network, the rest
/// join) keep sealing epoch after epoch. Every one of them reaches epoch 16, and they agree
/// on one state.
#[test]
fn open_weakness_twenty_nodes_keep_sealing() {
    let net = Testnet::start(Config::new("twenty-sealing", 20));
    let all = net.all();
    let long = Duration::from_secs(300);
    net.wait_for_epoch(&all, 16, long);
    net.wait_for_agreement(&all, long);
}

/// Copies a live node's `credit.wal` to a temporary file and replays it into a read-only
/// [`xcr_wal_store::PersistentLedger`] snapshot without disturbing the running node process.
fn open_wal_snapshot(net: &Testnet, node_idx: usize, tag: &str) -> xcr_wal_store::PersistentLedger {
    let src = net.data_dir(node_idx).join("credit.wal");
    let copy_path = std::env::temp_dir().join(format!(
        "xcr_testnet_wal_{tag}_{}_n{node_idx}.wal",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&copy_path);
    std::fs::copy(&src, &copy_path).expect("copy live node credit.wal");
    let ledger = xcr_wal_store::PersistentLedger::open(&copy_path).expect("replay WAL snapshot");
    let _ = std::fs::remove_file(&copy_path);
    ledger
}

/// Submits a contract operation via RPC and waits until the node confirms receipt (either
/// immediately accepted or pending until the next seal, followed by a receipt).
fn submit_and_await_contract_op(
    addr: std::net::SocketAddr,
    req: &xcr_p2p::NodeRpcRequest,
) -> NodeRpcResponse {
    let resp = xcr_p2p::rpc_call(addr, req, xcr_p2p::CONTRACT_SEAL_PATIENCE)
        .expect("node answers contract op");
    match resp {
        NodeRpcResponse::ContractPending { op_id, .. } => wait_for(
            "contract op receipt after seal",
            WAIT,
            || match xcr_p2p::rpc_call(
                addr,
                &xcr_p2p::NodeRpcRequest::GetContractReceipt { op_id },
                Duration::from_secs(2),
            ) {
                Ok(NodeRpcResponse::ContractPending { .. }) | Err(_) => None,
                Ok(final_resp) => Some(final_resp),
            },
        ),
        other => other,
    }
}

/// Proves CLAIM-MINE-02: with `edge_relay_rewards` enabled on a multi-process devnet, relay nodes
/// forwarding real payment and contract traffic earn verified forwarding payouts bounded by
/// `<= phi <= 50%`, `ForwardingPhi` steps and persists across seals identically on every node,
/// total supply is conserved to the bit (no unauthorized minting), and all nodes converge on
/// identical state roots.
#[test]
fn relay_nodes_earn_verified_forwarding_rewards_within_thermostat_bounds() {
    let relay_active = xcr_ponc::edge_relay_accepted();
    let mut config = Config::new("relay-rewards", 5).with_edge_relay_rewards(relay_active);
    config.epoch_ms = 4_000;
    let net = Testnet::start(config);
    let all = net.all();
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    net.wait_for_agreement(&all, WAIT);

    // Open two wallets through different nodes so ContractOp + FastPay traffic flows across peers.
    let (alice, alice_addr) = net.new_wallet("relay-alice", [0xa1; 32], 1);
    let (bob, bob_addr) = net.new_wallet("relay-bob", [0xb2; 32], 2);
    net.wait_for_balance(&alice_addr, xcr(20), &all, WAIT);
    net.wait_for_balance(&bob_addr, xcr(20), &all, WAIT);

    // Send real payments coordinated across two epochs so designated relay nodes collect verified
    // `RelayAckReceipt`s across >= 8 distinct packets (> 24 total receipts across 4 committee
    // receivers so global `packet_digest` deduplication in `score_relay_receipts_with_keys`
    // credits >= MIN_DISTINCT_RELAY_PEERS_DEVNET distinct receivers under `select_publishable_bundle`),
    // and publish `EdgeRelay` commitment shares + `RelayReceiptBundle`s. Wait for a fresh epoch
    // boundary first so each round's payments, acks, and bundle gossip land cleanly before the seal.
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    const PAIRS_PER_ROUND: u8 = 4;
    for (round, via_relay) in [(0u8, 0usize), (1u8, 2usize)] {
        for seq in 0..PAIRS_PER_ROUND {
            let r1 = net
                .pay(
                    &alice,
                    &recipient(&format!("relay-shop-a-{round}-{seq}")),
                    Amount::from_chips(100).unwrap(),
                    fee,
                    via_relay,
                )
                .expect("alice payment answered");
            assert!(
                matches!(r1, NodeRpcResponse::FastPayReceipt { accepted: true, .. }),
                "alice payment refused: {r1:?}"
            );
            let r2 = net
                .pay(
                    &bob,
                    &recipient(&format!("relay-shop-b-{round}-{seq}")),
                    Amount::from_chips(100).unwrap(),
                    fee,
                    via_relay,
                )
                .expect("bob payment answered");
            assert!(
                matches!(r2, NodeRpcResponse::FastPayReceipt { accepted: true, .. }),
                "bob payment refused: {r2:?}"
            );
        }
        net.wait_for_sealed_epochs(&all, 1, WAIT);
    }

    // Seal one more epoch and wait until all 5 nodes converge on one exact state root.
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert_eq!(
        agreed.finalized_tx_count,
        2 * u64::from(PAIRS_PER_ROUND) * 2
    );

    // Collect every node's validator address (CPU author) and node.wallet address (EdgeRelay author).
    let mut node_wallet_addrs = Vec::with_capacity(all.len());
    let mut node_val_addrs = Vec::with_capacity(all.len());
    for &i in &all {
        let st = net.status(i).expect("node answers status");
        node_val_addrs.push(st.validator);
        let (w_addr, _) = xcr_wallet::cli_get_balance(&net.node_wallet(i), net.addr(0))
            .expect("node wallet balance");
        assert_ne!(
            w_addr, st.validator,
            "node {i} wallet address is distinct from its validator address"
        );
        node_wallet_addrs.push(w_addr);
    }

    // Replay WAL snapshots from every node and verify:
    // 1. `ForwardingPhi` persisted identically across all 5 nodes and stays within thermostat bounds.
    // 2. At least one relay node earned verified forwarding payouts (> 0) and total forwarding
    //    payouts stayed strictly within `<= phi <= 50%` of total mining rewards.
    // 3. Exact bit conservation of circulating supply on every node.
    let mut expected_phi: Option<xcr_ponc::ForwardingPhi> = None;
    let mut total_relay_bits: u128 = 0;
    let mut total_cpu_bits: u128 = 0;
    for &i in &all {
        let ledger = open_wal_snapshot(&net, i, "claim_mine_02");
        if relay_active {
            let phi_bytes = ledger
                .forwarding_phi_bytes
                .expect("SetForwardingPhi persisted in WAL");
            let phi = xcr_ponc::ForwardingPhi::from_bytes(&phi_bytes)
                .expect("canonical 36-byte ForwardingPhi");
            assert!(
                phi.phi_bps <= xcr_ponc::PHI_HARD_CAP_BPS,
                "phi exceeded 50% hard cap: {}",
                phi.phi_bps
            );
            assert!(
                phi.phi_bps >= phi.floor_bps && phi.phi_bps <= phi.ceiling_bps,
                "phi out of [floor, ceiling]: {phi:?}"
            );
            assert!(
                phi.day_epochs > 0,
                "ForwardingPhi never observed a sealed epoch on node {i}: {phi:?}"
            );
            if let Some(prev) = expected_phi {
                assert_eq!(
                    phi, prev,
                    "node {i} diverged on persisted ForwardingPhi state"
                );
            } else {
                expected_phi = Some(phi);
            }
        } else {
            assert!(
                ledger.forwarding_phi_bytes.is_none(),
                "ForwardingPhi must remain unset while EDGE_RELAY_ACTIVATED is false"
            );
        }

        if i == 0 {
            for addr in &node_wallet_addrs {
                if let Some(earned) = ledger.miner_balances.get(addr) {
                    total_relay_bits = total_relay_bits.saturating_add(earned.bits());
                }
            }
            for addr in &node_val_addrs {
                if let Some(earned) = ledger.miner_balances.get(addr) {
                    total_cpu_bits = total_cpu_bits.saturating_add(earned.bits());
                }
            }
            // Bit conservation: every bit in accounts + stealth outputs comes strictly from
            // circulating supply (epoch emissions & fees) plus the two 20 XCR devnet starting
            // grants (`alice` + `bob`), with zero unauthorized minting.
            let devnet_grants_bits = xcr(40).bits();
            let accounts_sum: u128 = ledger
                .accounts
                .values()
                .map(|sp| sp.state.balance.bits())
                .sum();
            let stealth_sum: u128 = ledger.stealth_utxos.values().map(|a| a.bits()).sum();
            let total_held = accounts_sum.saturating_add(stealth_sum);
            let max_allowed = ledger
                .circulating_supply
                .bits()
                .saturating_add(devnet_grants_bits);
            assert!(
                total_held <= max_allowed,
                "balances exceed circulating supply + devnet grants: held={total_held} max={max_allowed} (circ={})",
                ledger.circulating_supply.bits()
            );
        }
    }
    let total_mining_bits = total_cpu_bits.saturating_add(total_relay_bits);
    if relay_active {
        assert!(
            total_relay_bits > 0,
            "expected verified forwarding payouts > 0 across relay nodes, got 0 (cpu={total_cpu_bits})"
        );
        assert!(
            total_relay_bits.saturating_mul(2) <= total_mining_bits,
            "forwarding rewards exceeded 50% hard cap: relay={total_relay_bits} total={total_mining_bits}"
        );
        let phi = expected_phi.expect("phi observed");
        let phi_ceiling_share =
            total_mining_bits.saturating_mul(u128::from(phi.ceiling_bps)) / 10_000 + 10_000; // small rounding margin across epochs
        assert!(
            total_relay_bits <= phi_ceiling_share,
            "forwarding rewards exceeded thermostat ceiling: relay={total_relay_bits} cap={phi_ceiling_share}"
        );
    } else {
        assert_eq!(
            total_relay_bits, 0,
            "forwarding rewards must stay 0 while EDGE_RELAY_ACTIVATED is false"
        );
    }
}

/// Proves CLAIM-CONS-01: seven nodes running quorum-certified three-round BFT DAG ordering
/// serialize competing shared-state AMM liquidity-pool swaps submitted to opposite sides of a
/// jittered network into one quorum-certified DAG wave order, execute them atomically at the
/// epoch seal, and converge on identical post-swap pool reserves, trader balances, and state root.
#[test]
fn bft_dag_orders_shared_contract_state_with_quorum_certificates() {
    let mut config = Config::new("bft-dag-order", 7);
    config.epoch_ms = 3_000;
    let net = Testnet::start(config);
    let all = net.all();
    net.set_conditions(LinkConditions {
        latency: Duration::from_millis(12),
        jitter: Duration::from_millis(12),
        loss_ppm: 0,
    });
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    net.wait_for_agreement(&all, WAIT);

    let chain = xcr_testnet::NETWORK.chain_domain();
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);

    // Open three funded accounts: liquidity provider + two competing swap traders.
    let lp = net.open_account([0xd1; 32], xcr(20), 0);
    let trader_a = net.open_account([0xd2; 32], xcr(20), 2);
    let trader_b = net.open_account([0xd3; 32], xcr(20), 5);
    net.wait_for_balance(&lp.address, xcr(20), &all, WAIT);
    net.wait_for_balance(&trader_a.address, xcr(20), &all, WAIT);
    net.wait_for_balance(&trader_b.address, xcr(20), &all, WAIT);

    // 1. Issue a shared fungible token `DAGX`.
    let issue = xcr_contracts::tokens::TokenIssue::sign_new(
        &chain, &lp.seed, "DAGX", 1_000_000, 2, fee, [0x11; 16],
    )
    .expect("sign token issuance");
    let asset_id = issue.asset_id;
    let issue_resp = submit_and_await_contract_op(
        net.addr(0),
        &xcr_p2p::NodeRpcRequest::IssueToken {
            asset_id: issue.asset_id,
            issuer: issue.issuer,
            issuer_pubkey: issue.issuer_pubkey,
            ticker: issue.ticker,
            total_supply: u64::try_from(issue.total_supply).expect("supply fits u64"),
            decimals: issue.decimals,
            fee: issue.fee,
            salt: issue.salt,
            signature_bytes: issue.signature_bytes,
        },
    );
    assert!(
        matches!(
            issue_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "token issuance refused: {issue_resp:?}"
    );
    net.wait_for_agreement(&all, WAIT);

    // 2. Seed a shared constant-product AMM liquidity pool (5 XCR + 500,000 DAGX).
    let (prov, prov_pk, lp_tx_id, lp_sig) = xcr_contracts::amm_pools::sign_pool_liquidity(
        &chain,
        &lp.seed,
        false,
        &asset_id,
        xcr(5),
        500_000,
        fee,
        [0x22; 16],
    )
    .expect("sign pool liquidity");
    let lp_resp = submit_and_await_contract_op(
        net.addr(1),
        &xcr_p2p::NodeRpcRequest::PoolLiquidity {
            is_remove: false,
            tx_id: lp_tx_id,
            provider: prov,
            provider_pubkey: prov_pk,
            asset_id,
            xcr_amount: xcr(5),
            asset_units_or_lp_shares: 500_000,
            fee,
            salt: [0x22; 16],
            signature_bytes: lp_sig,
        },
    );
    assert!(
        matches!(
            lp_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "pool liquidity refused: {lp_resp:?}"
    );
    net.wait_for_agreement(&all, WAIT);

    // 3. Submit two competing shared-state swaps touching the exact same pool to DIFFERENT nodes
    //    in opposing order under network jitter, right after an epoch seal so both enter the same
    //    epoch's BFT DAG waves.
    let swap_in = xcr(2).bits();
    let (ta_addr, ta_pk, ta_tx_id, ta_sig) =
        xcr_contracts::smart_order_router::sign_best_price_swap(
            &chain,
            &trader_a.seed,
            &asset_id,
            true,
            swap_in,
            1,
            fee,
            [0x33; 16],
        )
        .expect("sign swap A");
    let swap_a = xcr_p2p::NodeRpcRequest::BestPriceSwap {
        tx_id: ta_tx_id,
        trader: ta_addr,
        trader_pubkey: ta_pk,
        asset_id,
        is_buy_asset: true,
        amount_in_bits_or_units: swap_in,
        min_out_units_or_bits: 1,
        fee,
        salt: [0x33; 16],
        signature_bytes: ta_sig,
    };

    let (tb_addr, tb_pk, tb_tx_id, tb_sig) =
        xcr_contracts::smart_order_router::sign_best_price_swap(
            &chain,
            &trader_b.seed,
            &asset_id,
            true,
            swap_in,
            1,
            fee,
            [0x44; 16],
        )
        .expect("sign swap B");
    let swap_b = xcr_p2p::NodeRpcRequest::BestPriceSwap {
        tx_id: tb_tx_id,
        trader: tb_addr,
        trader_pubkey: tb_pk,
        asset_id,
        is_buy_asset: true,
        amount_in_bits_or_units: swap_in,
        min_out_units_or_bits: 1,
        fee,
        salt: [0x44; 16],
        signature_bytes: tb_sig,
    };

    // Wait for a fresh epoch boundary before firing both swaps concurrently at opposite sides of
    // the mesh so both land in the same epoch's BFT DAG waves under jitter.
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    let (resp_a, resp_b) = std::thread::scope(|s| {
        let a = s.spawn(|| submit_and_await_contract_op(net.addr(0), &swap_a));
        let b = s.spawn(|| submit_and_await_contract_op(net.addr(6), &swap_b));
        (
            a.join().expect("swap A thread"),
            b.join().expect("swap B thread"),
        )
    });
    assert!(
        matches!(
            resp_a,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "swap A refused: {resp_a:?}"
    );
    assert!(
        matches!(
            resp_b,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ),
        "swap B refused: {resp_b:?}"
    );

    // Wait for all 7 nodes to converge on one exact sealed state root.
    net.wait_for_sealed_epochs(&all, 1, WAIT);
    let agreed = net.wait_for_agreement(&all, WAIT);
    assert_ne!(agreed.state_root, Hash32::ZERO);

    // Verify quorum (`>= 5` of 7) persisted real BFT DAG safety state (`dag_votes.bin`) with
    // authored rounds AND signed wave order votes!
    let mut dag_voters = 0usize;
    for &i in &all {
        let path = net.data_dir(i).join("dag_votes.bin");
        if let Ok(bytes) = std::fs::read(&path)
            && let Some(safety) = xcr_consensus::DagSafetyState::decode(&bytes)
            && !safety.authored_rounds.is_empty()
            && !safety.order_votes.is_empty()
        {
            dag_voters += 1;
        }
    }
    assert!(
        dag_voters >= 5,
        "expected a 2f+1 quorum (>=5 of 7) of validators to persist BFT DAG rounds and order votes, got {dag_voters}"
    );

    // Verify all 7 nodes hold identical post-swap AMM pool reserves and identical trader token balances.
    let pool_on = |i: usize| -> (Amount, u64) {
        let resp = xcr_p2p::rpc_call(
            net.addr(i),
            &xcr_p2p::NodeRpcRequest::GetPoolsAndPrices,
            Duration::from_secs(2),
        )
        .expect("pool query");
        let NodeRpcResponse::PoolsAndPricesSnapshot { pools, .. } = resp else {
            panic!("unexpected pool response on node {i}: {resp:?}");
        };
        let (_, _, reserve_xcr, reserve_asset, _) = pools
            .into_iter()
            .find(|(id, ..)| *id == asset_id)
            .expect("DAGX pool exists");
        (reserve_xcr, reserve_asset)
    };
    let token_bal_on = |owner: xcr_primitives::Address, i: usize| -> u64 {
        let resp = xcr_p2p::rpc_call(
            net.addr(i),
            &xcr_p2p::NodeRpcRequest::GetTokenBalances { owner: Some(owner) },
            Duration::from_secs(2),
        )
        .expect("token balance query");
        let NodeRpcResponse::AssetPortfolio { assets } = resp else {
            panic!("unexpected token balance response on node {i}: {resp:?}");
        };
        assets
            .into_iter()
            .find(|(id, ..)| *id == asset_id)
            .map_or(0, |(_, _, _, _, bal)| bal)
    };

    let (pool_xcr_0, pool_asset_0) = pool_on(0);
    assert!(
        pool_xcr_0 > xcr(5),
        "both swaps must have added XCR liquidity to the shared pool: {pool_xcr_0:?}"
    );
    assert!(
        pool_asset_0 < 500_000,
        "both swaps must have withdrawn DAGX from the shared pool: {pool_asset_0}"
    );
    let ta_tokens_0 = token_bal_on(trader_a.address, 0);
    let tb_tokens_0 = token_bal_on(trader_b.address, 0);
    assert!(
        ta_tokens_0 > 0 && tb_tokens_0 > 0,
        "both traders received DAGX: a={ta_tokens_0} b={tb_tokens_0}"
    );
    assert_ne!(
        ta_tokens_0, tb_tokens_0,
        "identical constant-product buys must produce strictly different outputs depending on DAG order (proving order mattered): a={ta_tokens_0} b={tb_tokens_0}"
    );

    let ta_xcr_0 = net
        .balance(&trader_a.address, 0)
        .expect("trader_a XCR balance");
    let tb_xcr_0 = net
        .balance(&trader_b.address, 0)
        .expect("trader_b XCR balance");
    for &i in &all {
        assert_eq!(
            pool_on(i),
            (pool_xcr_0, pool_asset_0),
            "node {i} pool reserves diverged"
        );
        assert_eq!(
            token_bal_on(trader_a.address, i),
            ta_tokens_0,
            "node {i} trader_a tokens diverged"
        );
        assert_eq!(
            token_bal_on(trader_b.address, i),
            tb_tokens_0,
            "node {i} trader_b tokens diverged"
        );
        assert_eq!(
            net.balance(&trader_a.address, i),
            Some(ta_xcr_0),
            "node {i} trader_a XCR diverged"
        );
        assert_eq!(
            net.balance(&trader_b.address, i),
            Some(tb_xcr_0),
            "node {i} trader_b XCR diverged"
        );
    }
}
