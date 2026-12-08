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

//! Groups and staged pledges through the wallet controller: what is read records the wallet
//! and network it was read for, so nothing read on one network shows on the other.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::group_tabs::GroupTabCommand;
use xcr_mobile::core::controller::milestones::MilestoneCommand;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-groups-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn wait(ctrl: &Controller, what: &str, done: impl Fn(&Snapshot) -> bool) -> Arc<Snapshot> {
    let start = Instant::now();
    loop {
        let s = ctrl.snapshot();
        if done(&s) && s.busy.is_none() {
            return s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn here(s: &Snapshot) -> (xcr_primitives::Address, Network) {
    (s.address, s.network)
}

#[test]
fn groups_and_pledges_read_on_one_network_never_show_on_the_other() {
    let dir = temp_dir("networks");
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::CreateWallet {
        passcode: "correct horse".into(),
        recovery_words: None,
    });
    wait(&ctrl, "wallet", |s| s.ready());

    // A group started on mainnet is read for this wallet on mainnet.
    ctrl.send(Command::GroupTabs(GroupTabCommand::Create {
        name: "Flat".into(),
        my_name: "Sam".into(),
    }));
    ctrl.send(Command::Milestones(MilestoneCommand::Refresh));
    let s = wait(&ctrl, "group", |s| {
        s.group_tabs.tabs.len() == 1 && s.milestones.owner.is_some()
    });
    assert_eq!(s.group_tabs.owner, Some(here(&s)));
    assert_eq!(s.milestones.owner, Some(here(&s)));
    assert_eq!(s.group_tabs.of(here(&s)).tabs.len(), 1);

    // On the practice network it is not there, before or after the groups are read again.
    ctrl.send(Command::SetNetwork(Network::Testnet));
    let s = wait(&ctrl, "testnet", |s| s.network == Network::Testnet);
    assert!(s.group_tabs.of(here(&s)).tabs.is_empty());
    assert!(s.group_tabs.of(here(&s)).share.is_none());
    ctrl.send(Command::GroupTabs(GroupTabCommand::Refresh));
    ctrl.send(Command::Milestones(MilestoneCommand::Refresh));
    let s = wait(&ctrl, "testnet groups", |s| {
        s.group_tabs.owner == Some(here(s)) && s.milestones.owner == Some(here(s))
    });
    assert!(s.group_tabs.tabs.is_empty());

    // Back on mainnet, it is read again from that network's book.
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::GroupTabs(GroupTabCommand::Refresh));
    let s = wait(&ctrl, "mainnet groups", |s| {
        s.network == Network::Mainnet && s.group_tabs.owner == Some(here(s))
    });
    assert_eq!(s.group_tabs.tabs.len(), 1);

    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}
