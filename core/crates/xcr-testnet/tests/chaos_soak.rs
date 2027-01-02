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

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

//! End-to-end multi-process adversarial launch and recovery chaos soak (`IFR-16`).

use std::fs;
use std::process::Command;
use std::time::Duration;

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_testnet::chaos_soak::{ChaosSoakConfig, run_chaos_launch_soak};
use xcr_testnet::{Config, Testnet, node_binary, recipient};

#[test]
fn chaos_soak_defaults_and_cli_validation_guards_hold() {
    let cfg = ChaosSoakConfig::default();
    assert_eq!(cfg.nodes, 5);
    assert_eq!(cfg.epoch_ms, 1_500);
    assert_eq!(cfg.packet_loss_ppm, 250_000);
    assert_eq!(cfg.latency_ms, 15);
    assert_eq!(cfg.jitter_ms, 15);
    assert_eq!(cfg.rounds, 1);

    let bin = node_binary();
    for bad_args in [
        &["--chaos-launch-soak", "--nodes", "4"][..],
        &["--chaos-launch-soak", "--nodes", "13"][..],
        &["--chaos-launch-soak", "--rounds", "0"][..],
        &["--chaos-launch-soak", "--loss-ppm", "1000000"][..],
    ] {
        let out = Command::new(bin)
            .args(bad_args)
            .output()
            .expect("invoke xcr-testnet-node CLI validation");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit code 2 for {bad_args:?}, got {}",
            out.status
        );
    }
}

#[test]
fn chaos_launch_soak_survives_loss_partition_sigkill_and_conserves_supply() {
    let report = run_chaos_launch_soak(ChaosSoakConfig::default());
    eprintln!("Chaos soak report: {report:?}");

    assert!(
        report.final_epoch >= 5,
        "expected cluster to advance through multiple sealed epochs, got {}",
        report.final_epoch
    );
    assert_eq!(
        report.finalized_tx_count, 3,
        "expected 3 finalized 1-RTT chaos payments in finalized_txs (the 2 FreeDailyTransfer miner-to-user funding transfers are tracked in spent_nullifiers without duplicating into finalized_txs per DA-P3-3)"
    );
    assert_ne!(
        report.final_state_root,
        Hash32::ZERO,
        "final agreed state_root must be non-zero"
    );
    assert!(
        !report.circulating_supply.is_zero(),
        "circulating_supply must reflect earned PoNC rewards"
    );
    assert!(
        !report.total_burned.is_zero(),
        "total_burned must reflect permanently burned payment fees"
    );
    assert!(
        report.dropped_packets > 0,
        "expected non-zero UDP packets dropped under 25% loss and partition"
    );
    assert_eq!(
        report.wal_crash_restarts, 2,
        "expected two hard SIGKILL WAL crash-and-restart recoveries"
    );
    assert!(
        report.canary_shadow_replay_verified,
        "canary --self-check and --shadow-replay WAL gate must pass"
    );
    assert!(
        report.genesis_standby_unlocked,
        "Bitcoin-header standby must unlock Epoch 0"
    );
    assert!(
        report.seal_chain_pruned,
        "checkpoint handover must prune interior seals"
    );
    assert!(
        report.binary_canary_rolled_back,
        "staged binary must roll back after two failed boots"
    );
    assert!(
        report.supply_delta_conserved,
        "bit-exact supply conservation must hold on every node"
    );
}

/// Debug-build bound for the short rehearsal. Each wait returns as soon as it holds.
const BOUNDED_WAIT: Duration = Duration::from_secs(120);

fn xcr(credits: u128) -> Amount {
    Amount::from_credits(credits).expect("valid whole-XCR test amount")
}

/// Counts `READY` lines in a node's stdout log. A restart appends another one.
fn ready_lines(log: &str) -> usize {
    log.lines()
        .filter(|line| line.starts_with("READY bind="))
        .count()
}

/// Five live node processes, one payment, one hard kill, and a restart that replays that
/// node's on-disk `XCRWAL01` log. The nodes that stay up agree while the killed node is down,
/// and after it restarts every live process agrees on one epoch and one state root.
///
/// This is the bounded sibling of [`chaos_launch_soak_survives_loss_partition_sigkill_and_conserves_supply`].
/// It does not replace that soak or its assertions.
#[test]
fn bounded_five_nodes_pay_kill_restart_and_agree() {
    let mut config = Config::new("bounded-rehearsal", 5);
    config.founders = 3;
    config.min_quorum_peers = 3;
    config.epoch_ms = 1_500;
    let mut net = Testnet::start(config);
    let all = net.all();
    assert_eq!(all.len(), 5, "the rehearsal starts five node processes");
    assert_eq!(net.running().len(), 5, "all five processes are live");

    let (payer, payer_addr) = net.new_wallet("payer", [0xB5; 32], 0);
    net.wait_for_balance(&payer_addr, xcr(20), &all, BOUNDED_WAIT);

    let amount = xcr(1);
    let fee = Amount::from_bits(100 * MIN_BASE_FEE_BITS);
    let left = xcr(20)
        .checked_sub(amount)
        .and_then(|b| b.checked_sub(fee))
        .expect("the payment fits in the granted balance");
    let receipt = net
        .pay(&payer, &recipient("bounded-rehearsal"), amount, fee, 1)
        .expect("node 1 answers the payment");
    assert!(
        matches!(
            receipt,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ),
        "the payment was refused: {receipt:?}"
    );
    net.wait_for_balance(&payer_addr, left, &all, BOUNDED_WAIT);

    const KILLED: usize = 4;
    let wal_path = net.data_dir(KILLED).join("credit.wal");
    let wal = fs::read(&wal_path)
        .unwrap_or_else(|err| panic!("node {KILLED} has no credit.wal to restart from: {err}"));
    assert!(
        wal.starts_with(b"XCRWAL02"),
        "node {KILLED} must restart from its XCRWAL02 log (len={})",
        wal.len()
    );
    let ready_before = ready_lines(&net.log(KILLED));
    assert!(
        ready_before >= 1,
        "node {KILLED} did not log a start before the kill"
    );

    net.kill(KILLED);
    let survivors = net.running();
    assert_eq!(
        survivors.len(),
        4,
        "one killed node leaves four survivors, got {survivors:?}"
    );
    assert!(
        !survivors.contains(&KILLED),
        "the killed node is still running"
    );
    let downed = net.wait_for_agreement(&survivors, BOUNDED_WAIT);
    assert!(downed.epoch.0 >= 1);
    assert_ne!(downed.state_root, Hash32::ZERO);
    assert!(
        downed.finalized_tx_count >= 1,
        "survivors dropped the payment while node {KILLED} was down"
    );

    net.restart(KILLED);
    assert!(
        ready_lines(&net.log(KILLED)) > ready_before,
        "node {KILLED} did not append a READY line when restarted from its log"
    );
    assert_eq!(net.running().len(), 5, "the killed node did not come back");

    let agreed = net.wait_for_agreement(&all, BOUNDED_WAIT);
    assert!(
        agreed.epoch.0 >= downed.epoch.0,
        "the cluster moved backwards after the restart: {} -> {}",
        downed.epoch.0,
        agreed.epoch.0
    );
    assert_ne!(
        agreed.state_root,
        Hash32::ZERO,
        "the agreed state root must be non-zero"
    );
    assert!(
        agreed.finalized_tx_count >= 1,
        "the payment is missing after the restart"
    );
    eprintln!(
        "bounded rehearsal agreed epoch={} state_root={} finalized_tx_count={} survivors_during_outage={}",
        agreed.epoch.0,
        agreed.state_root.to_hex(),
        agreed.finalized_tx_count,
        survivors.len()
    );
}
