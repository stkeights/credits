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

//! Silent SOS's kit files say nothing about which wallet opened first: a new wallet has one
//! per network from the moment it is made, and a wallet made before Silent SOS gets the same
//! files at its first opening whether that is the real wallet or the decoy the duress PIN
//! opens. Switching network inside the decoy writes nothing.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};

const PASSCODE: &str = "correct horse";
const PIN: &str = "13579024";
const KITS: [&str; 2] = ["wallet.sos", "wallet.testnet.sos"];

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-sos-kit-{tag}-{}", std::process::id()));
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

/// Every file in `dir`, by name, with its size.
fn files(dir: &Path) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().is_file())
        .map(|e| {
            let len = e.metadata().unwrap().len();
            (e.file_name().to_string_lossy().into_owned(), len)
        })
        .collect();
    v.sort();
    v
}

fn kits_made_at_creation(dir: &Path) {
    for k in KITS {
        let len = std::fs::metadata(dir.join(k)).map(|m| m.len()).unwrap_or(0);
        assert_eq!(len, xcr_sdk::SOS_KIT_FILE_LEN as u64, "{k}");
    }
}

/// A wallet with a duress PIN, locked, as an older build left it: no kit files. Returns the
/// controller and the decoy's short address.
fn older_wallet(dir: &Path) -> (Controller, String) {
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.to_path_buf(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    wait(&ctrl, "wallet", |s| s.ready());
    kits_made_at_creation(dir);
    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    let s = wait(&ctrl, "duress on", |s| s.safety.duress_on);
    let decoy = s.safety.new_decoy.clone().unwrap().0;
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    for k in KITS {
        std::fs::remove_file(dir.join(k)).unwrap();
    }
    (ctrl, decoy)
}

/// What the first opening with `passcode` adds to or changes in the folder.
fn first_opening(ctrl: &Controller, dir: &Path, passcode: &str) -> Vec<(String, u64)> {
    let before = files(dir);
    ctrl.send(Command::Unlock {
        passcode: passcode.into(),
    });
    wait(ctrl, "unlock", |s| s.ready());
    // The kit files come with the command that opened the wallet, before anything else runs.
    let after = files(dir);
    after.into_iter().filter(|f| !before.contains(f)).collect()
}

#[test]
fn kit_files_are_the_same_whichever_wallet_opens_first() {
    // A new wallet: every network's kit file is there from the start.
    let fresh = temp_dir("fresh");
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(fresh.clone(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    wait(&ctrl, "wallet", |s| s.ready());
    kits_made_at_creation(&fresh);
    drop(ctrl);

    // Two older wallets: one opened first as the real wallet, one first with the duress PIN.
    let real_dir = temp_dir("real-first");
    let (real, _) = older_wallet(&real_dir);
    let real_added = first_opening(&real, &real_dir, PASSCODE);

    let decoy_dir = temp_dir("decoy-first");
    let (decoy, decoy_short) = older_wallet(&decoy_dir);
    let decoy_added = first_opening(&decoy, &decoy_dir, PIN);
    assert_eq!(decoy.snapshot().short_address, decoy_short);

    let kits: Vec<(String, u64)> = KITS
        .iter()
        .map(|k| (k.to_string(), xcr_sdk::SOS_KIT_FILE_LEN as u64))
        .collect();
    assert_eq!(real_added, kits);
    assert_eq!(
        decoy_added, real_added,
        "the first opening told the two apart"
    );

    // Switching network inside the decoy writes nothing either.
    let before = files(&decoy_dir);
    decoy.send(Command::SetNetwork(Network::Testnet));
    wait(&decoy, "testnet", |s| s.network == Network::Testnet);
    decoy.send(Command::SetNetwork(Network::Mainnet));
    wait(&decoy, "mainnet", |s| s.network == Network::Mainnet);
    assert_eq!(files(&decoy_dir), before);

    drop((real, decoy));
    for d in [fresh, real_dir, decoy_dir] {
        let _ = std::fs::remove_dir_all(d);
    }
}
