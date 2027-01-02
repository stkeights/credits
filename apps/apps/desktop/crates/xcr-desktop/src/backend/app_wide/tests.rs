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

//! A decoy session's app-wide changes are its own: the real wallet finds the miner, the GPU
//! boost and the node lists as it left them, and its nodes earning for it again.

use xcr_crypto::PublicKey;
use xcr_node::{
    current_ponc_miner_threads, is_gpu_zk_boost_enabled, set_gpu_zk_boost_enabled,
    set_ponc_miner_threads,
};

use super::super::test_app::{App, PASSWORD, PIN};
use super::super::wallet_route::peer_books;
use super::super::{ActiveNetworkMode, CpuPowerMode, UserCommand, guards_test_lock};
use super::{NodeStep, node_step};

fn key(b: u8) -> PublicKey {
    xcr_sdk::account_keypair(&[b; 32]).public_key()
}

#[test]
fn each_node_comes_back_earning_for_the_wallet_it_earned_for() {
    let (real, decoy) = (key(1), key(2));
    assert_eq!(node_step(None, None), NodeStep::Keep);
    assert_eq!(node_step(Some(real), Some(real)), NodeStep::Keep);
    // The decoy paused earning: the real wallet's node starts again.
    assert_eq!(node_step(Some(real), None), NodeStep::Start(real));
    // The decoy paused and resumed: the node now earns for the decoy.
    assert_eq!(node_step(Some(real), Some(decoy)), NodeStep::Restart(real));
    // The decoy turned earning on where the real wallet had it off.
    assert_eq!(node_step(None, Some(decoy)), NodeStep::Stop);
}

#[test]
fn a_decoys_miner_gpu_and_node_list_changes_go_when_it_locks() {
    let _guards = guards_test_lock();
    let app = App::with_duress_pin("app-wide", &xcr_sdk::new_master_seed());
    // The real wallet's choices.
    set_ponc_miner_threads(3);
    set_gpu_zk_boost_enabled(false);
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    app.run(UserCommand::LockWallet);
    let hand = "10.20.30.40";
    let added = |mode: usize| {
        peer_books()[mode]
            .known()
            .iter()
            .any(|(a, _)| a.ip().to_string() == hand)
    };
    assert!(!added(0));

    // The decoy changes them, and they take effect while it is open.
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    app.run(UserCommand::SetCpuPowerMode(CpuPowerMode::Eco));
    app.run(UserCommand::SetGpuBoostEnabled(true));
    app.run(UserCommand::AddNode(hand.into()));
    assert_eq!(current_ponc_miner_threads(), 1);
    assert!(is_gpu_zk_boost_enabled());
    assert!(added(0));
    assert_eq!(app.snap().active_mode, ActiveNetworkMode::PracticeTestnet);

    // Locking puts back what the real wallet had.
    app.run(UserCommand::LockWallet);
    assert_eq!(current_ponc_miner_threads(), 3);
    assert!(!is_gpu_zk_boost_enabled());
    assert!(
        !added(0),
        "the decoy's node is not in the real wallet's list"
    );
}
