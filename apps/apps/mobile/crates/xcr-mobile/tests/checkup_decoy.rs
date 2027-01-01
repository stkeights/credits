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

//! The security checkup never gives the duress PIN away. Setting one changes nothing in the
//! checkup, and the wallet the duress PIN opens shows the same steps as a wallet that never set
//! anything up: no step names the duress PIN or Silent SOS, and the steps it lacks are simply
//! "not yet" (`ui/checkup.rs`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};
use xcr_mobile::ui::checkup;

const PASSCODE: &str = "correct horse";
const PIN: &str = "13579024";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-checkup-{tag}-{}", std::process::id()));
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
            "timed out waiting for {what}: {:?}",
            s.toast
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The checkup as a person sees it: every step's title, whether it's done, and its line.
fn seen(s: &Snapshot) -> Vec<(String, bool, String)> {
    checkup(s)
        .into_iter()
        .map(|c| (c.title.to_owned(), c.done, c.detail))
        .collect()
}

#[test]
fn the_decoy_checkup_looks_like_a_wallet_that_set_nothing_up() {
    let dir = temp_dir("decoy");
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    wait(&ctrl, "wallet", |s| s.ready());
    // A decoy is shown as backed up (`clear_wallet_view`: it was never meant to be written
    // down on this phone), so compare it with a real wallet that has done the same and nothing
    // else.
    ctrl.send(Command::ConfirmBackup);
    let before = seen(&wait(&ctrl, "backed up", |s| {
        s.backup_confirmed && s.shield.loaded
    }));

    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    let real = wait(&ctrl, "duress on", |s| s.safety.duress_on);
    assert_eq!(
        seen(&real),
        before,
        "setting a duress PIN changed the checkup"
    );

    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let decoy = wait(&ctrl, "decoy", |s| {
        s.ready() && s.short_address != real.short_address && s.shield.loaded
    });
    let shown = seen(&decoy);
    assert_eq!(
        shown, before,
        "the decoy's checkup differs from the real wallet's"
    );
    for (title, done, detail) in &shown {
        let text = format!("{title} {detail}").to_lowercase();
        for word in ["duress", "sos", "decoy", "pin", "guardian"] {
            assert!(!text.contains(word), "{text}");
        }
        // What a wallet sets up for itself reads "not yet" here, as in any new wallet.
        if title.starts_with("Scam shield") || title.starts_with("A plan") {
            assert!(!done, "{title}");
        }
    }
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    let _ = std::fs::remove_dir_all(&dir);
}
