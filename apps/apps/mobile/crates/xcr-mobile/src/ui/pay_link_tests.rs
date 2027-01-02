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

//! Tests of payment links opened from outside the app: where they land, that they never pay
//! by themselves, and that a locked wallet keeps them until it is unlocked (by either
//! passcode, with nothing different on screen).

use std::sync::Arc;
use std::time::{Duration, Instant};

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use super::MobileApp;
use super::nav::Tab;
use crate::core::controller::safety::SafetyCommand;
use crate::core::demo::demo_snapshot;
use crate::core::{Appearance, Command, Controller, MemoryStore, Network, SecureStore, Snapshot};
use crate::runner::Insets;

const REQUEST: &str = "xcr:@maya.xcr?chips=2500&memo=Lunch";
const WEB: &str = "https://xcr-credits.com/pay#xcr%3A%40maya.xcr%3Fchips%3D2500%26memo%3DLunch";
const OPENED: &str = "Filled in from a tag or link.";

fn harness(app: MobileApp) -> Harness<'static, MobileApp> {
    Harness::builder()
        .with_size(egui::vec2(393.0, 852.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        )
}

fn app_with(snap: Snapshot) -> MobileApp {
    MobileApp::new(&egui::Context::default(), Controller::offline(snap))
}

fn locked() -> Snapshot {
    Snapshot {
        initialized: true,
        locked: true,
        ..Snapshot::default()
    }
}

#[test]
fn a_tag_link_fills_in_send_and_waits_for_review() {
    for url in [WEB, REQUEST] {
        let mut h = harness(app_with(demo_snapshot(Appearance::Light)));
        h.run_steps(2);
        h.state_mut().open_link(url);
        h.run_steps(3);
        let app = h.state();
        assert_eq!(app.tab(), Tab::Pay);
        assert_eq!(app.route(), None);
        assert_eq!(app.send.to, REQUEST);
        assert_eq!(app.send.amount, "25");
        assert_eq!(app.send.memo, "Lunch");
        // Nothing is signed or even put on the review sheet by the link itself.
        assert!(app.review.is_none());
        assert!(h.query_all_by_label_contains(OPENED).next().is_some());
        assert!(h.query_by_label("Review").is_some());
    }
}

#[test]
fn a_link_replaces_what_was_half_done() {
    let mut app = app_with(demo_snapshot(Appearance::Light));
    app.open_send();
    app.show_sample_review();
    app.send.to = String::from("@someone.else");
    app.send.amount = String::from("999");
    let mut h = harness(app);
    h.run_steps(2);
    h.state_mut().open_link("xcr:@maya.xcr");
    h.run_steps(3);
    let app = h.state();
    assert!(app.review.is_none(), "the old review sheet stayed open");
    assert_eq!(app.send.to, "xcr:@maya.xcr");
    // The old amount doesn't carry over to the new recipient.
    assert_eq!(app.send.amount, "");
}

#[test]
fn the_notice_goes_once_the_recipient_changes() {
    let mut h = harness(app_with(demo_snapshot(Appearance::Light)));
    h.state_mut().open_link(REQUEST);
    h.run_steps(3);
    assert!(h.query_all_by_label_contains(OPENED).next().is_some());
    h.state_mut().send.to = String::from("@other.xcr");
    h.run_steps(2);
    assert!(h.query_all_by_label_contains(OPENED).next().is_none());
}

#[test]
fn a_refused_link_says_why_and_fills_in_nothing() {
    let mut h = harness(app_with(demo_snapshot(Appearance::Dark)));
    h.state_mut()
        .open_link(&format!("xcr://claim#{}?chips=10", "ab".repeat(32)));
    h.run_steps(3);
    assert_eq!(h.state().tab(), Tab::Pay);
    assert_eq!(h.state().send.to, "");
    assert!(
        h.query_all_by_label_contains("This is a cash link, so it wasn't opened.")
            .next()
            .is_some()
    );
    h.get_by_label("Close").click();
    h.run_steps(2);
    assert!(h.state().send.link.is_none());
    assert!(
        h.query_all_by_label_contains("This is a cash link")
            .next()
            .is_none()
    );
}

#[test]
fn a_scanned_website_link_opens_like_a_tapped_one() {
    let mut app = app_with(demo_snapshot(Appearance::Light));
    app.set_camera(Some(Arc::new(
        crate::core::StillCamera::showing_qr(WEB).unwrap(),
    )));
    let mut h = harness(app);
    h.state_mut().open_send();
    h.run_steps(2);
    h.get_by_label("Scan QR code").click();
    let start = Instant::now();
    while h.state().send.to.is_empty() {
        assert!(start.elapsed() < Duration::from_secs(10), "nothing scanned");
        h.step();
        std::thread::sleep(Duration::from_millis(20));
    }
    h.run_steps(3);
    assert_eq!(h.state().send.to, REQUEST);
    assert_eq!(h.state().send.amount, "25");
}

#[test]
fn a_locked_or_new_wallet_keeps_the_link_out_of_sight() {
    for snap in [locked(), Snapshot::default()] {
        let mut h = harness(app_with(snap));
        h.state_mut().open_link(REQUEST);
        h.run_steps(3);
        assert!(h.state().held_link.is_some(), "the link was dropped");
        assert_eq!(h.state().send.to, "");
        // The unlock screen shows nothing of it.
        assert!(h.query_all_by_label_contains("maya").next().is_none());
        assert!(h.query_all_by_label_contains(OPENED).next().is_none());
    }
}

fn wait(ctrl: &Controller, what: &str, done: impl Fn(&Snapshot) -> bool) {
    let start = Instant::now();
    loop {
        let s = ctrl.snapshot();
        if done(&s) && s.busy.is_none() {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Runs frames until the held link has been shown (or fails after a while).
fn until_shown(h: &mut Harness<'static, MobileApp>) {
    let start = Instant::now();
    while h.state().held_link.is_some() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "link never shown"
        );
        h.step();
        std::thread::sleep(Duration::from_millis(20));
    }
    h.run_steps(3);
}

#[test]
fn a_link_opens_after_unlock_with_either_passcode() {
    const PASSCODE: &str = "correct horse";
    const PIN: &str = "13579024";
    let dir = std::env::temp_dir().join(format!("xcr-pay-links-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    wait(&ctrl, "wallet", |s| s.ready());
    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    wait(&ctrl, "duress PIN", |s| s.safety.duress_on);

    let mut h = harness(MobileApp::new(&egui::Context::default(), ctrl));
    let mut seen = Vec::new();
    for passcode in [PASSCODE, PIN] {
        h.state().ctrl.send(Command::Lock);
        wait(&h.state().ctrl, "lock", |s| s.locked);
        h.run_steps(2);
        h.state_mut().open_link(WEB);
        h.run_steps(3);
        assert!(h.state().held_link.is_some());
        h.state().ctrl.send(Command::Unlock {
            passcode: passcode.into(),
        });
        wait(&h.state().ctrl, "unlock", |s| s.ready());
        until_shown(&mut h);
        let app = h.state();
        assert_eq!(app.tab(), Tab::Pay);
        assert_eq!(app.send.to, REQUEST);
        assert!(app.review.is_none());
        seen.push((
            app.send.to.clone(),
            app.send.amount.clone(),
            app.send.memo.clone(),
            h.query_all_by_label_contains(OPENED).next().is_some(),
        ));
        h.state_mut().send.to.clear();
    }
    // The decoy shows the link exactly as the real wallet does.
    assert_eq!(seen[0], seen[1]);
    let _ = std::fs::remove_dir_all(&dir);
}
