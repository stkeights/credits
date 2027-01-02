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

//! Warranty cards through the command thread: the view follows the wallet open now, what
//! isn't a card or isn't this wallet's is refused in plain words, and the duress PIN's decoy
//! sees none of the real wallet's cards and leaves nothing in the app's folder.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::controller::warranty::WarrantyCommand;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};
use xcr_primitives::Hash32;

const PASSCODE: &str = "correct horse";
const PIN: &str = "24680135";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-warranty-{tag}-{}", std::process::id()));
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

fn toast_is(s: &Snapshot, text: &str) -> bool {
    s.toast.as_ref().is_some_and(|(t, _, _)| t == text)
}

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn cards_follow_the_wallet_and_the_decoy_sees_none() {
    let dir = temp_dir("flow");
    let store = Arc::new(MemoryStore::new(None));
    let store: Arc<dyn SecureStore> = store;
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    // Mainnet skips the practice-network faucet call.
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    let s = wait(&ctrl, "wallet", |s| s.ready());
    let me = s.address;

    ctrl.send(Command::Warranty(WarrantyCommand::Refresh));
    let s = wait(&ctrl, "view", |s| s.warranty.loaded_for.is_some());
    assert_eq!(s.warranty.loaded_for, Some((me, Network::Mainnet)));
    assert!(s.warranty.held.is_empty() && s.warranty.issued.is_empty());

    // Text that isn't a card, and a card this wallet never issued, are refused in plain words.
    ctrl.send(Command::Warranty(WarrantyCommand::Keep {
        text: "hello".into(),
    }));
    wait(&ctrl, "not a card", |s| {
        toast_is(
            s,
            "That isn't a warranty card. A card starts with \"Credits warranty card\".",
        )
    });
    ctrl.send(Command::Warranty(WarrantyCommand::Void {
        deed_id: Hash32([0xee; 32]),
        note: String::new(),
    }));
    wait(&ctrl, "not ours", |s| {
        toast_is(s, "This wallet didn't issue that card.")
    });

    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    wait(&ctrl, "duress on", |s| s.safety.duress_on);
    ctrl.send(Command::Lock);
    let s = wait(&ctrl, "lock", |s| s.locked);
    // Locking forgets the cards on screen.
    assert!(s.warranty.loaded_for.is_none());
    let before = files(&dir);

    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let s = wait(&ctrl, "decoy", |s| s.ready());
    let decoy = s.address;
    assert_ne!(decoy, me);
    ctrl.send(Command::Warranty(WarrantyCommand::Refresh));
    let s = wait(&ctrl, "decoy view", |s| s.warranty.loaded_for.is_some());
    assert_eq!(s.warranty.loaded_for, Some((decoy, Network::Mainnet)));
    assert!(s.warranty.held.is_empty() && s.warranty.issued.is_empty());
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock again", |s| s.locked);
    assert_eq!(
        files(&dir),
        before,
        "the decoy left a file in the app's folder"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
