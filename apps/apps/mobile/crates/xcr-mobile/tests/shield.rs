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

//! The scam shield through the wallet controller, offline: turning it on is immediate,
//! loosening it waits and can be withdrawn, trusted recipients come and go, the settings live in
//! the wallet's own sealed file, and nothing of them is left in the snapshot once it locks.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::controller::safety::shield::{ShieldCommand, shield_book_path};
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};
use xcr_primitives::Amount;

const PASSCODE: &str = "correct horse";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-shield-{tag}-{}", std::process::id()));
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
            start.elapsed() < Duration::from_secs(30),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn start(dir: &Path) -> Controller {
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.to_path_buf(), Arc::new(|| {}), Some(store));
    // Mainnet skips the practice-network faucet call, so the test stays offline.
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl
}

fn shield(c: ShieldCommand) -> Command {
    Command::Safety(SafetyCommand::Shield(c))
}

fn xcr(n: u64) -> Amount {
    Amount::from_credits(u128::from(n)).unwrap()
}

#[test]
fn the_shield_tightens_at_once_loosens_later_and_stays_in_its_own_sealed_file() {
    let dir = temp_dir("flow");
    let ctrl = start(&dir);
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    let s = wait(&ctrl, "wallet", |s| s.ready() && s.shield.loaded);
    assert!(!s.shield.policy.enabled, "a new wallet starts with it off");
    assert!(!s.shield.my_code.is_empty(), "the code to give a co-pilot");

    ctrl.send(shield(ShieldCommand::Set {
        on: true,
        threshold: xcr(50),
        window_secs: 4 * 3_600,
    }));
    let s = wait(&ctrl, "on", |s| s.shield.policy.enabled);
    assert_eq!(s.shield.policy.threshold, xcr(50));
    assert!(s.shield.pending.is_none(), "turning it on is immediate");
    let book = shield_book_path(&dir, &s.address, Network::Mainnet);
    let raw = std::fs::read(&book).expect("the settings are saved");
    assert!(
        !String::from_utf8_lossy(&raw).contains("4 h"),
        "sealed, not plain text"
    );

    // A payment the shield holds, as the send review sees it before sending.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(s.shield.preview("@stranger", xcr(60), now).is_shielded());
    assert!(!s.shield.preview("@stranger", xcr(40), now).is_shielded());

    // Turning it off waits a whole window, and can be withdrawn meanwhile.
    ctrl.send(shield(ShieldCommand::Set {
        on: false,
        threshold: xcr(50),
        window_secs: 4 * 3_600,
    }));
    let s = wait(&ctrl, "off asked", |s| s.shield.pending.is_some());
    assert!(
        s.shield.policy.enabled,
        "still on until the wait has passed"
    );
    let (next, at) = s.shield.pending.unwrap();
    assert!(!next.enabled);
    assert!(at >= now + 4 * 3_600 - 5);
    ctrl.send(shield(ShieldCommand::KeepAsIs));
    let s = wait(&ctrl, "withdrawn", |s| s.shield.pending.is_none());
    assert!(s.shield.policy.enabled);

    // Trusted recipients.
    ctrl.send(shield(ShieldCommand::Trust {
        name: "Landlord".into(),
        address: "@landlord".into(),
    }));
    let s = wait(&ctrl, "trusted", |s| s.shield.trusted.len() == 1);
    assert_eq!(s.shield.trusted[0].name.as_deref(), Some("Landlord"));
    // Trusted just now: it doesn't count until a whole window has passed.
    assert!(s.shield.preview("@landlord", xcr(60), now).is_shielded());
    let address = s.shield.trusted[0].address.clone();
    ctrl.send(shield(ShieldCommand::Untrust(address)));
    wait(&ctrl, "untrusted", |s| s.shield.trusted.is_empty());

    // Locked: nothing of the shield stays in view.
    ctrl.send(Command::Lock);
    let s = wait(&ctrl, "lock", |s| s.locked);
    assert!(!s.shield.loaded && !s.shield.policy.enabled);

    // Unlocked again: read back from the sealed file.
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    let s = wait(&ctrl, "unlocked", |s| s.ready() && s.shield.loaded);
    assert!(s.shield.policy.enabled);
    assert_eq!(s.shield.policy.threshold, xcr(50));
    let _ = std::fs::remove_dir_all(&dir);
}
