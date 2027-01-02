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

//! The estate seal through the wallet controller: the owner makes cards, which are never
//! written to disk, and an heir adds them one at a time (a whole card, then one printed in
//! parts) until they open the owner's estate. A repeated card is refused, and locking forgets
//! every card.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::controller::safety::estate::EstateCommand;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-estate-{tag}-{}", std::process::id()));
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

fn start(dir: &Path) -> Controller {
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.to_path_buf(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl
}

fn estate(c: EstateCommand) -> Command {
    Command::Safety(SafetyCommand::Estate(c))
}

fn files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn toast(s: &Snapshot) -> String {
    s.toast.as_ref().map(|t| t.0.clone()).unwrap_or_default()
}

#[test]
fn cards_are_made_handed_over_and_brought_back_together() {
    let dir = temp_dir("flow");
    let ctrl = start(&dir);
    ctrl.send(Command::CreateWallet {
        passcode: "correct horse".into(),
        recovery_words: None,
    });
    let s = wait(&ctrl, "wallet", |s| s.ready());
    let me = s.address;
    let before = files(&dir);

    ctrl.send(estate(EstateCommand::Make {
        threshold: 2,
        total: 3,
        letter: "The papers are in the blue folder.".into(),
    }));
    let s = wait(&ctrl, "cards", |s| s.estate.made.len() == 3);
    assert_eq!(files(&dir), before, "a card was written to disk");
    let made = s.estate.made.clone();
    assert!(made.iter().all(|c| c.threshold == 2 && c.total == 3));
    assert!(made.iter().all(|c| c.estate_id == made[0].estate_id));
    // No card carries the owner's address.
    assert!(!made[0].printable.contains(&me.short_hex()));

    // Leaving the screen forgets them.
    ctrl.send(estate(EstateCommand::Forget));
    wait(&ctrl, "forgotten", |s| s.estate.made.is_empty());

    // An heir adds card 3 whole...
    let whole = made[2]
        .printable
        .lines()
        .filter(|l| l.starts_with("xcrpart1_"))
        .collect::<Vec<_>>()
        .join("\n");
    ctrl.send(estate(EstateCommand::AddCards(whole.clone())));
    let s = wait(&ctrl, "one card", |s| s.estate.cards.len() == 1);
    assert_eq!(s.estate.still_needed(), Some(1));
    assert!(s.estate.opened.is_none());

    // ...is told the same card twice is already in...
    ctrl.send(estate(EstateCommand::AddCards(whole)));
    let s = wait(&ctrl, "refused", |s| toast(s).contains("already added"));
    assert_eq!(s.estate.cards.len(), 1);

    // ...that text holding no card adds nothing, and why, as a first paste would be told...
    let last = ctrl.snapshot().toast.as_ref().map(|t| t.2);
    ctrl.send(estate(EstateCommand::AddCards(
        "hello, here's the card".into(),
    )));
    let s = wait(&ctrl, "nothing added", |s| {
        s.toast.as_ref().is_some_and(|t| Some(t.2) != last)
    });
    assert!(!s.toast.as_ref().unwrap().1, "{}", toast(&s));
    assert!(toast(&s).contains("isn't an estate card"), "{}", toast(&s));
    assert!(!toast(&s).contains("added"), "{}", toast(&s));
    assert_eq!(s.estate.cards.len(), 1);

    // ...then adds card 1 one part at a time.
    let parts = made[0].parts.clone();
    if parts.len() > 1 {
        ctrl.send(estate(EstateCommand::AddCards(parts[0].clone())));
        let s = wait(&ctrl, "a part", |s| s.estate.partial.is_some());
        assert_eq!(s.estate.partial, Some((1, parts.len())));
    }
    let rest = if parts.len() > 1 {
        &parts[1..]
    } else {
        &parts[..]
    };
    ctrl.send(estate(EstateCommand::AddCards(rest.join("\n"))));
    let s = wait(&ctrl, "opened", |s| s.estate.opened.is_some());
    let opened = s.estate.opened.clone().unwrap();
    assert_eq!(opened.owner, me);
    assert_eq!(opened.letter, "The papers are in the blue folder.");
    assert_eq!(files(&dir), before, "an heir's card was written to disk");

    ctrl.send(Command::Lock);
    let s = wait(&ctrl, "lock", |s| s.locked);
    assert!(s.estate.cards.is_empty() && s.estate.opened.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}
