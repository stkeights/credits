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

//! Payment links opened from outside the app, on the whole desktop shell: where they land,
//! that they never pay by themselves, and that a locked wallet keeps them out of sight until it
//! is unlocked. (That the duress PIN's decoy shows a link exactly as the real wallet does is
//! checked with the real command thread in `backend/pay_link_decoy_tests.rs`.)

use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui::Vec2;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::Amount;

use super::FILLED;
use crate::backend::{UiSnapshot, UserCommand};
use crate::nav::{Screen, Target};
use crate::review::{self, Review};
use crate::shell::{DesktopUi, Host, NoSecrets};

pub(crate) const REQUEST: &str = "xcr:@maya.xcr?chips=2500&memo=Lunch";
pub(crate) const WEB: &str =
    "https://xcr-credits.com/pay#xcr%3A%40maya.xcr%3Fchips%3D2500%26memo%3DLunch";

/// The whole app's UI over a snapshot that a test can change between frames.
pub(crate) struct Scene {
    pub(crate) ui: DesktopUi,
    pub(crate) snap: UiSnapshot,
    tx: Sender<UserCommand>,
    ready: bool,
}

pub(crate) fn harness(snap: UiSnapshot) -> (Harness<'static, Scene>, Receiver<UserCommand>) {
    let (tx, rx) = mpsc::channel();
    let mut h = Harness::builder()
        .with_size(Vec2::new(1440.0, 900.0))
        .with_pixels_per_point(1.0)
        .with_max_steps(12)
        .build_state(
            |ctx, s: &mut Scene| {
                if !s.ready {
                    crate::theme_qr::install_fonts(ctx);
                    crate::theme_qr::apply_credits_theme(ctx, s.snap.dark_mode);
                    s.ready = true;
                    ctx.request_repaint();
                    return;
                }
                let host = Host {
                    cmd_tx: &s.tx,
                    app_dir: Path::new("/nonexistent/credits"),
                    secrets: &NoSecrets,
                };
                s.ui.show(ctx, &s.snap, &host);
            },
            Scene {
                ui: DesktopUi::new(Target::screen(Screen::Home)),
                snap,
                tx,
                ready: false,
            },
        );
    h.run_steps(3);
    (h, rx)
}

pub(crate) fn says(h: &Harness<'_, Scene>, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

/// The Send form as the person sees it: To, Amount, Note.
pub(crate) fn form(h: &Harness<'_, Scene>) -> (String, String, String) {
    let p = &h.state().ui.pay;
    (
        p.send_to.clone(),
        p.send_amount.clone(),
        p.send_memo.clone(),
    )
}

/// Sends of any kind that reached the command thread.
fn sends(rx: &Receiver<UserCommand>) -> Vec<UserCommand> {
    rx.try_iter()
        .filter(|c| {
            matches!(
                c,
                UserCommand::SendSimplePayment { .. } | UserCommand::Cancellable(_)
            )
        })
        .collect()
}

fn wallet() -> UiSnapshot {
    crate::screenshots::sample(false)
}

fn locked() -> UiSnapshot {
    UiSnapshot {
        locked: true,
        ..wallet()
    }
}

fn amount_25() -> String {
    crate::kit::input_amount(Amount::from_chips(2500).unwrap())
}

#[test]
fn a_link_fills_in_send_and_waits_for_review() {
    for url in [WEB, REQUEST] {
        let (mut h, rx) = harness(wallet());
        h.state_mut().ui.open_link(url);
        h.run_steps(3);
        let ui = &h.state().ui;
        assert_eq!(ui.screen, Screen::Pay);
        assert_eq!(ui.pay.segment, 0);
        assert_eq!(
            form(&h),
            (REQUEST.to_owned(), amount_25(), String::from("Lunch"))
        );
        // Nothing is signed or even put on the review by the link itself.
        assert!(!review::is_open(&h.ctx));
        assert!(sends(&rx).is_empty());
        assert!(says(&h, FILLED));
        assert!(h.query_by_label("Review payment").is_some());
    }
}

#[test]
fn a_link_pays_only_after_review_payment_and_the_reviews_confirm() {
    let (mut h, rx) = harness(wallet());
    h.state_mut().ui.open_link(WEB);
    h.run_steps(3);
    assert!(sends(&rx).is_empty());

    h.get_by_label("Review payment").click();
    h.run_steps(3);
    assert!(review::is_open(&h.ctx), "Review payment opens the review");
    assert!(sends(&rx).is_empty(), "the review alone sends nothing");
    // The review names the recipient and the amount the link asked for.
    assert!(says(&h, "@maya.xcr"));
    let confirm = format!(
        "Send {}",
        Amount::from_chips(2500).unwrap().format_display()
    );
    h.get_all_by_label(&confirm).last().unwrap().click();
    h.run_steps(3);
    let sent = sends(&rx);
    assert_eq!(sent.len(), 1, "one send, after the confirm");
    // The send, or the same send with a cancel window: either way it is the link's request.
    if let UserCommand::SendSimplePayment {
        to,
        amount_str,
        memo,
    } = &sent[0]
    {
        assert_eq!(to, REQUEST);
        assert_eq!(
            amount_str,
            &Amount::from_chips(2500).unwrap().to_decimal_string()
        );
        assert_eq!(memo, "Lunch");
    }
}

#[test]
fn a_link_replaces_what_was_half_done() {
    let (mut h, rx) = harness(wallet());
    h.state_mut().ui.go(Target::segment(Screen::Pay, 0));
    h.state_mut().ui.pay.send_to = String::from("@someone.else");
    h.state_mut().ui.pay.send_amount = String::from("999");
    h.state_mut().ui.pay.send_memo = String::from("old note");
    h.run_steps(2);
    review::request(
        &h.ctx,
        Review::new(
            "You're sending",
            "Send 999.00 XCR",
            UserCommand::SendSimplePayment {
                to: String::from("@someone.else"),
                amount_str: String::from("999"),
                memo: String::new(),
            },
        ),
    );
    h.run_steps(2);
    assert!(review::is_open(&h.ctx));
    h.state_mut().ui.open_link("xcr:@maya.xcr");
    h.run_steps(3);
    assert!(!review::is_open(&h.ctx), "the old review stayed open");
    // The old amount and note don't carry over to the new recipient.
    assert_eq!(
        form(&h),
        (String::from("xcr:@maya.xcr"), String::new(), String::new())
    );
    assert!(sends(&rx).is_empty());
}

#[test]
fn the_notice_goes_once_the_recipient_changes() {
    let (mut h, _rx) = harness(wallet());
    h.state_mut().ui.open_link(REQUEST);
    h.run_steps(3);
    assert!(says(&h, FILLED));
    h.state_mut().ui.pay.send_to = String::from("@other.xcr");
    h.run_steps(2);
    assert!(!says(&h, FILLED));
}

#[test]
fn a_refused_link_says_why_and_fills_in_nothing() {
    let secret = "ab".repeat(32);
    let (mut h, rx) = harness(UiSnapshot {
        dark_mode: true,
        ..crate::screenshots::sample(true)
    });
    h.state_mut()
        .ui
        .open_link(&format!("xcr://claim#{secret}?chips=10"));
    h.run_steps(3);
    assert_eq!(h.state().ui.screen, Screen::Pay);
    assert_eq!(form(&h).0, "");
    assert!(says(&h, "This is a cash link, so it wasn't opened."));
    assert!(says(&h, "Nothing was claimed or paid."));
    // The refusal never shows the link or its secret.
    assert!(!says(&h, &secret[..8]));
    h.get_by_label("Close").click();
    h.run_steps(2);
    assert!(h.state().ui.pay.link.is_none());
    assert!(!says(&h, "This is a cash link"));
    assert!(sends(&rx).is_empty());
}

#[test]
fn the_websites_link_pasted_into_to_opens_like_a_clicked_one() {
    let (mut h, _rx) = harness(wallet());
    h.state_mut().ui.go(Target::segment(Screen::Pay, 0));
    h.state_mut().ui.pay.send_to = String::from(WEB);
    h.run_steps(3);
    assert_eq!(
        form(&h),
        (REQUEST.to_owned(), amount_25(), String::from("Lunch"))
    );
    assert!(says(&h, FILLED));

    // One from another site is left in To, where it shows as an address Credits doesn't know.
    let evil = "https://xcr-credits.com.evil.example/pay#xcr%3A%40maya.xcr";
    h.state_mut().ui.pay.send_to = String::from(evil);
    h.run_steps(2);
    assert_eq!(form(&h).0, evil);

    // A damaged one is refused in the same words as a clicked one, and To is emptied.
    h.state_mut().ui.pay.send_to =
        String::from("https://xcr-credits.com/pay#xcr%3A%40maya.xcr%3Fchips%3D5%26chips%3D9");
    h.run_steps(2);
    assert_eq!(form(&h).0, "");
    assert!(says(&h, "This payment request is damaged"));
}

#[test]
fn a_locked_or_new_wallet_keeps_the_link_out_of_sight() {
    for snap in [locked(), UiSnapshot::default()] {
        let (mut h, rx) = harness(snap);
        h.state_mut().ui.open_link(REQUEST);
        h.run_steps(3);
        assert!(h.state().ui.held_link.is_some(), "the link was dropped");
        assert_eq!(form(&h).0, "");
        // The unlock or setup screen shows nothing of it.
        assert!(!says(&h, "maya"));
        assert!(!says(&h, FILLED));
        assert!(sends(&rx).is_empty());
    }
}

#[test]
fn a_link_held_while_locked_opens_after_unlock() {
    let (mut h, rx) = harness(locked());
    h.state_mut().ui.open_link(WEB);
    h.run_steps(3);
    assert!(h.state().ui.held_link.is_some());
    h.state_mut().snap = wallet();
    h.run_steps(3);
    assert!(h.state().ui.held_link.is_none());
    assert_eq!(h.state().ui.screen, Screen::Pay);
    assert_eq!(form(&h).0, REQUEST);
    assert!(says(&h, FILLED));
    assert!(!review::is_open(&h.ctx));
    assert!(sends(&rx).is_empty());
}

#[test]
fn a_newer_link_replaces_one_still_waiting() {
    let (mut h, _rx) = harness(locked());
    h.state_mut().ui.open_link("xcr:@first.xcr?chips=100");
    h.state_mut().ui.open_link(REQUEST);
    h.state_mut().snap = wallet();
    h.run_steps(3);
    assert_eq!(form(&h).0, REQUEST);
}
