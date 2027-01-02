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

//! The duress PIN end to end through the wallet controller: set it, unlock with it and see only
//! the decoy, lock, and find the real wallet and its files untouched.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::cancellable::CancellableCommand;
use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::controller::tax::{Method, TaxCommand};
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};
use xcr_primitives::Amount;
use xcr_sdk::payment_receipts::TravelRuleParty;
use xcr_wallet::merchant::MerchantAction;
use xcr_wallet::offline::OfflineAction;
use xcr_wallet::wallet_safety::SafetyAction;

const PASSCODE: &str = "correct horse";
const PIN: &str = "13579024";

/// A duress PIN set inside a decoy lives in the app's process until the decoy locks (one app,
/// one wallet open), so the tests that set one take turns.
fn one_decoy_at_a_time() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-duress-{tag}-{}", std::process::id()));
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

fn start(dir: &Path, store: &Arc<MemoryStore>) -> Controller {
    let store: Arc<dyn SecureStore> = store.clone();
    let ctrl = Controller::start(dir.to_path_buf(), Arc::new(|| {}), Some(store));
    // Mainnet skips the practice-network faucet call, so the test stays offline.
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl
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
fn the_duress_pin_opens_only_the_decoy() {
    let _turn = one_decoy_at_a_time();
    let dir = temp_dir("flow");
    let store = Arc::new(MemoryStore::new(None));
    let ctrl = start(&dir, &store);

    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    let s = wait(&ctrl, "wallet", |s| s.ready());
    let me = s.address;
    let my_words = ctrl.recovery_words().unwrap();
    let file_len = std::fs::read(dir.join("wallet.dat")).unwrap().len();

    // A contact, saved in the real wallet's encrypted notebook.
    ctrl.send(Command::Safety(SafetyCommand::Notebook(
        SafetyAction::AddContact {
            name: "Maya".into(),
            address: xcr_crypto::format_payable_address(&xcr_primitives::Address::from_bytes(
                [0x9f; 32],
            )),
        },
    )));
    wait(&ctrl, "contact", |s| s.safety.notebook.contacts.len() == 1);

    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    let s = wait(&ctrl, "duress on", |s| s.safety.duress_on);
    let (decoy_short, decoy_words) = s.safety.new_decoy.clone().unwrap();
    assert_ne!(decoy_words, my_words);
    // Same file size as before: nothing shows a decoy was added.
    assert_eq!(
        std::fs::read(dir.join("wallet.dat")).unwrap().len(),
        file_len
    );
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    let before = files(&dir);

    // Unlock with the duress PIN: the decoy, and nothing of the real wallet.
    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let s = wait(&ctrl, "decoy", |s| s.ready());
    assert_eq!(s.short_address, decoy_short);
    assert_ne!(s.address, me);
    assert!(!s.safety.duress_on, "the decoy shows the duress PIN as off");
    assert!(s.safety.notebook.contacts.is_empty(), "no real contacts");
    assert_eq!(ctrl.recovery_words().unwrap(), decoy_words);

    // What the decoy saves stays out of the app's folder.
    ctrl.send(Command::Safety(SafetyCommand::Notebook(
        SafetyAction::AddContact {
            name: "Decoy friend".into(),
            address: "@friend".into(),
        },
    )));
    wait(&ctrl, "decoy contact", |s| {
        s.safety.notebook.contacts.len() == 1
    });
    ctrl.send(Command::SetHideFigures(true));
    wait(&ctrl, "hide figures", |s| s.hide_figures);
    // Per-wallet books kept by core go to the decoy's folder too: the cancel-window threshold,
    // the offline limit and the travel-rule details each write a file for this wallet.
    let threshold = Amount::from_credits(7).unwrap();
    ctrl.send(Command::Cancellable(CancellableCommand::SetThreshold(
        threshold,
    )));
    wait(&ctrl, "decoy threshold", |s| {
        s.cancellable.threshold == threshold
    });
    let limit = Amount::from_credits(3).unwrap();
    ctrl.send(Command::Offline(OfflineAction::SetLimit {
        limit: Some(limit),
    }));
    wait(&ctrl, "decoy offline limit", |s| {
        s.toast
            .as_ref()
            .is_some_and(|t| t.0.contains("offline payment"))
    });
    ctrl.send(Command::Merchant(MerchantAction::SaveTravelProfile(
        Box::new(TravelRuleParty {
            primary_name: "Decoy".into(),
            ..Default::default()
        }),
    )));
    wait(&ctrl, "decoy travel details", |s| {
        s.merchant.travel_profile.is_some()
    });
    // The tax report and its price book (`controller/tax.rs`) stay in the decoy's folder too.
    ctrl.send(Command::Tax(TaxCommand::Choose {
        year: xcr_sdk::current_utc_year(),
        currency: "EUR".into(),
        method: Method::Average,
    }));
    wait(&ctrl, "decoy tax report", |s| s.tax.currency_chosen);
    assert_eq!(files(&dir), before, "the decoy wrote to the app's folder");

    // Inside the decoy, "setting a duress PIN" can't touch the real wallet.
    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PIN.into(),
        pin: "24680135".into(),
        decoy_words: String::new(),
    }));
    wait(&ctrl, "pretend duress", |s| s.safety.duress_on);

    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    assert_eq!(files(&dir), before);

    // The real wallet, its contact and its PIN state are as they were.
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    let s = wait(&ctrl, "real", |s| s.ready() && s.address == me);
    assert!(s.safety.duress_on);
    assert_eq!(s.safety.notebook.contacts[0].name, "Maya");
    assert_eq!(ctrl.recovery_words().unwrap(), my_words);
    // The PIN set inside the decoy was never saved.
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::Unlock {
        passcode: "24680135".into(),
    });
    let s = wait(&ctrl, "refused", wrong);
    assert!(s.locked);

    // Turning it off: the PIN no longer opens anything.
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    wait(&ctrl, "real again", |s| s.ready());
    ctrl.send(Command::Safety(SafetyCommand::RemoveDuressPin {
        passcode: PASSCODE.into(),
    }));
    wait(&ctrl, "duress off", |s| !s.safety.duress_on);
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let s = wait(&ctrl, "pin refused", wrong);
    assert!(s.locked);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Locked, with the wrong-passcode message showing.
fn wrong(s: &Snapshot) -> bool {
    s.locked && s.toast.as_ref().is_some_and(|t| t.0 == "Wrong passcode.")
}

/// Sends `cmd` and returns the toast it ends with: its words, and whether it was a success.
fn answer(ctrl: &Controller, cmd: Command) -> (String, bool) {
    let last = ctrl.snapshot().toast.as_ref().map(|t| t.2);
    ctrl.send(cmd);
    let s = wait(ctrl, "an answer", |s| {
        s.toast.as_ref().is_some_and(|t| Some(t.2) != last)
    });
    let t = s.toast.as_ref().unwrap();
    (t.0.clone(), t.1)
}

#[test]
fn a_decoy_takes_only_its_own_passcode_for_the_duress_pin_as_a_real_wallet_does() {
    let _turn = one_decoy_at_a_time();
    let dir = temp_dir("own-passcode");
    let store = Arc::new(MemoryStore::new(None));
    let ctrl = start(&dir, &store);
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    wait(&ctrl, "wallet", |s| s.ready());
    let set = |passcode: &str, pin: &str| {
        answer(
            &ctrl,
            Command::Safety(SafetyCommand::SetDuressPin {
                passcode: passcode.into(),
                pin: pin.into(),
                decoy_words: String::new(),
            }),
        )
    };
    let remove = |passcode: &str| {
        answer(
            &ctrl,
            Command::Safety(SafetyCommand::RemoveDuressPin {
                passcode: passcode.into(),
            }),
        )
    };
    assert_eq!(set(PASSCODE, PIN), ("Duress PIN is on.".into(), true));

    // The real wallet refuses the other wallet's passcode (its duress PIN), and a wrong one,
    // in the same words.
    let refused = (String::from("That isn't this wallet's password."), false);
    assert_eq!(set(PIN, "73190582"), refused);
    assert_eq!(set("not a passcode", "73190582"), refused);
    assert_eq!(remove(PIN), refused);
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);

    // The decoy refuses the other wallet's passcode (the real one) in those words too, and
    // takes its own: the duress PIN that opened it. The file is never written.
    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    wait(&ctrl, "decoy", |s| s.ready());
    let file = std::fs::read(dir.join("wallet.dat")).unwrap();
    assert_eq!(set(PASSCODE, "73190582"), refused);
    assert_eq!(remove(PASSCODE), refused);
    assert_eq!(set("not a passcode", "73190582"), refused);
    assert!(!ctrl.snapshot().safety.duress_on);
    assert_eq!(set(PIN, "73190582"), ("Duress PIN is on.".into(), true));
    // A second PIN is refused as a real wallet refuses one, but only for its own passcode.
    let (second, ok) = set(PIN, "24680219");
    assert!(!ok && second.contains("already set"), "{second}");
    assert_eq!(set(PASSCODE, "24680219"), refused);
    assert_eq!(remove(PASSCODE), refused);
    assert!(ctrl.snapshot().safety.duress_on);
    assert_eq!(remove(PIN), ("Duress PIN is off.".into(), true));
    assert!(!ctrl.snapshot().safety.duress_on);
    assert_eq!(std::fs::read(dir.join("wallet.dat")).unwrap(), file);

    // The real wallet and its duress PIN are as they were.
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    let s = wait(&ctrl, "real", |s| s.ready());
    assert!(s.safety.duress_on);
    let _ = std::fs::remove_dir_all(&dir);
}
