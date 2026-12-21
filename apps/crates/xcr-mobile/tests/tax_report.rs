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

//! The tax report through the wallet controller: the choices are kept per wallet, and the
//! duress PIN's decoy gets a report and a price book of its own that never reach the real
//! wallet's folder (`controller/tax.rs`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::controller::tax::{Method, TaxCommand};
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};

const PASSCODE: &str = "correct horse";
const PIN: &str = "13579024";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-tax-{tag}-{}", std::process::id()));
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

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn method(s: &Snapshot) -> Option<(String, Method)> {
    let r = s.tax.report.as_ref()?;
    Some((r.currency.clone(), r.method))
}

#[test]
fn a_decoys_tax_report_is_its_own_and_leaves_no_trace() {
    let dir = temp_dir("decoy");
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    // Mainnet skips the practice-network faucet call, so the test stays offline.
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    let real = wait(&ctrl, "wallet", |s| s.ready());
    let year = xcr_sdk::current_utc_year();

    // A new wallet's report: nothing yet, first in first out, and the currency still to pick.
    ctrl.send(Command::Tax(TaxCommand::Load { year }));
    let s = wait(&ctrl, "report", |s| s.tax.loaded);
    assert!(!s.tax.currency_chosen);
    assert_eq!(s.tax.owner, Some((real.address, Network::Mainnet)));
    assert_eq!(method(&s), Some(("USD".into(), Method::Fifo)));
    assert!(s.tax.report.as_ref().unwrap().rows.is_empty());
    assert_eq!(s.tax.years, vec![year]);

    ctrl.send(Command::Tax(TaxCommand::Choose {
        year,
        currency: "EUR".into(),
        method: Method::Average,
    }));
    let s = wait(&ctrl, "choice", |s| s.tax.currency_chosen);
    assert_eq!(method(&s), Some(("EUR".into(), Method::Average)));
    // A currency the report doesn't offer is ignored.
    ctrl.send(Command::Tax(TaxCommand::Choose {
        year,
        currency: "XYZ".into(),
        method: Method::Average,
    }));
    ctrl.send(Command::Tax(TaxCommand::Load { year }));
    let s = wait(&ctrl, "choice kept", |s| s.tax.currency_chosen);
    assert_eq!(method(&s), Some(("EUR".into(), Method::Average)));

    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    wait(&ctrl, "duress on", |s| s.safety.duress_on);
    ctrl.send(Command::Lock);
    let locked = wait(&ctrl, "lock", |s| s.locked);
    // Locking clears the report: it holds the decrypted history.
    assert!(!locked.tax.loaded);
    let before = files(&dir);
    assert!(before.iter().any(|f| f.starts_with("taxprices-")));

    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let decoy = wait(&ctrl, "decoy", |s| {
        s.ready() && s.short_address != real.short_address
    });
    ctrl.send(Command::Tax(TaxCommand::Load { year }));
    let s = wait(&ctrl, "decoy report", |s| s.tax.loaded);
    // The decoy knows nothing of the real wallet's choices.
    assert_eq!(s.tax.owner, Some((decoy.address, decoy.network)));
    assert!(!s.tax.currency_chosen);
    assert_eq!(method(&s), Some(("USD".into(), Method::Fifo)));
    ctrl.send(Command::Tax(TaxCommand::Choose {
        year,
        currency: "AUD".into(),
        method: Method::Fifo,
    }));
    wait(&ctrl, "decoy choice", |s| s.tax.currency_chosen);
    assert_eq!(files(&dir), before, "the decoy wrote to the app's folder");

    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    wait(&ctrl, "real again", |s| {
        s.ready() && s.short_address == real.short_address
    });
    ctrl.send(Command::Tax(TaxCommand::Load { year }));
    let s = wait(&ctrl, "real report", |s| {
        s.tax.loaded && s.tax.owner.is_some_and(|o| o.0 == real.address)
    });
    assert_eq!(method(&s), Some(("EUR".into(), Method::Average)));
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    let _ = std::fs::remove_dir_all(&dir);
}
