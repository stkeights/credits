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

//! Core keeps one network for the whole process (`xcr_wallet::cli_network`): the scam shield's
//! cancel windows, the Silent SOS kit's name and the decoy's keys follow it. The app tells it
//! the saved network at start and every network chosen after.

use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore};

#[test]
fn core_follows_the_network_the_app_is_on() {
    let dir = std::env::temp_dir().join(format!("xcr-core-network-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store.clone()));
    let follows = |n: Network, want: NetworkProfile| {
        ctrl.send(Command::SetNetwork(n));
        let start = Instant::now();
        while ctrl.snapshot().network != n || xcr_wallet::cli_network() != want {
            assert!(start.elapsed() < Duration::from_secs(30), "{n:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    follows(Network::Testnet, NetworkProfile::TestnetBeta);
    follows(Network::Mainnet, NetworkProfile::Mainnet);
    follows(Network::Testnet, NetworkProfile::TestnetBeta);
    drop(ctrl);

    // A new start with the saved network tells core before anything runs.
    xcr_wallet::set_cli_network(NetworkProfile::Mainnet);
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    assert_eq!(ctrl.snapshot().network, Network::Testnet);
    assert_eq!(xcr_wallet::cli_network(), NetworkProfile::TestnetBeta);
    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}
