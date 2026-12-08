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

#![forbid(unsafe_code)]

//! End-to-end multi-process adversarial launch and recovery chaos soak (`IFR-16`).

use std::process::Command;

use xcr_primitives::Hash32;
use xcr_testnet::chaos_soak::{ChaosSoakConfig, run_chaos_launch_soak};
use xcr_testnet::node_binary;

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
        report.finalized_tx_count, 5,
        "expected 5 finalized transactions (2 miner-to-user funding transfers + 3 chaos 1-RTT payments)"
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
