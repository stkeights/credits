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

//! Tests of the shell: scanning, the tab bar, Back, and hold-to-confirm.

use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{Id, Pos2};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use super::MobileApp;
use super::chrome::TAB_BAR_HEIGHT;
use super::nav::{Route, Tab};
use crate::core::demo::demo_snapshot;
use crate::core::{Appearance, Controller, StillCamera};
use crate::runner::Insets;

const LINK: &str = "xcr:@maya.xcr?chips=2500&memo=Lunch";
const SIZE: egui::Vec2 = egui::vec2(393.0, 852.0);

/// A harness whose frames see the system Back gesture when the test asks for it.
fn harness(app: MobileApp) -> Harness<'static, MobileApp> {
    Harness::builder().with_size(SIZE).build_state(
        |ctx, app: &mut MobileApp| {
            let back = ctx.data_mut(|d| d.remove_temp::<bool>(Id::new("test-back")));
            app.ui(ctx, Insets::default(), back.unwrap_or(false));
        },
        app,
    )
}

fn back(h: &mut Harness<'static, MobileApp>) {
    h.ctx
        .data_mut(|d| d.insert_temp(Id::new("test-back"), true));
    h.run_steps(2);
}

fn pointer(h: &mut Harness<'static, MobileApp>, pos: Pos2, pressed: bool) {
    h.input_mut().events.push(egui::Event::PointerMoved(pos));
    h.input_mut().events.push(egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: Default::default(),
    });
}

fn demo_app() -> MobileApp {
    let ctx = egui::Context::default();
    MobileApp::new(&ctx, Controller::offline(demo_snapshot(Appearance::Light)))
}

#[test]
fn scanning_a_payment_link_fills_in_the_send_screen() {
    let mut app = demo_app();
    app.set_camera(Some(Arc::new(StillCamera::showing_qr(LINK).unwrap())));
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
    assert_eq!(h.state().send.to, LINK);
    assert!(!h.state().scan.is_open(), "scanner stayed open");
    assert_eq!(h.state().tab(), Tab::Pay);
    // The link's amount and note are filled in too.
    assert_eq!(h.state().send.amount, "25");
    assert_eq!(h.state().send.memo, "Lunch");
}

#[test]
fn scan_in_the_home_header_opens_the_scanner() {
    let mut app = demo_app();
    app.set_camera(Some(Arc::new(StillCamera::showing_qr(LINK).unwrap())));
    let mut h = harness(app);
    h.run_steps(2);
    // The header's Scan comes first; the balance card's quick action is the second.
    let scans: Vec<_> = h.query_all_by_label("Scan").collect();
    assert_eq!(scans.len(), 2, "Scan in the header and on the balance card");
    scans[0].click();
    h.run_steps(2);
    assert!(h.state().scan.is_open());
    back(&mut h);
    assert!(!h.state().scan.is_open(), "Back left the scanner open");
}

#[test]
fn without_a_camera_there_is_no_scan_button() {
    let mut app = demo_app();
    app.open_send();
    let mut h = harness(app);
    h.run_steps(2);
    assert!(h.query_by_label("Scan QR code").is_none());
    h.state_mut().set_tab(Tab::Home);
    h.run_steps(2);
    assert!(h.query_by_label("Scan").is_none());
}

#[test]
fn the_tab_bar_switches_destinations() {
    let mut h = harness(demo_app());
    h.run_steps(2);
    let slot = SIZE.x / Tab::ALL.len() as f32;
    for (i, tab) in Tab::ALL.iter().enumerate().rev() {
        let pos = Pos2::new(slot * (i as f32 + 0.5), SIZE.y - TAB_BAR_HEIGHT / 2.0);
        pointer(&mut h, pos, true);
        h.step();
        pointer(&mut h, pos, false);
        h.run_steps(2);
        assert_eq!(h.state().tab(), *tab);
    }
}

#[test]
fn back_closes_the_sheet_then_pops_the_screen_then_goes_home() {
    let mut app = demo_app();
    app.open(Route::Security);
    app.show_sample_review();
    let mut h = harness(app);
    h.run_steps(2);
    assert!(h.state().review.is_some());
    back(&mut h);
    assert!(h.state().review.is_none(), "sheet still open");
    assert_eq!(h.state().route(), Some(Route::Security));
    back(&mut h);
    assert_eq!(h.state().route(), None);
    assert_eq!(h.state().tab(), Tab::You);
    back(&mut h);
    assert_eq!(h.state().tab(), Tab::Home);
}

#[test]
fn a_tap_on_confirm_does_not_sign_but_holding_does() {
    let mut h = harness(demo_app());
    h.state_mut().show_sample_review();
    h.run_steps(4);
    let label = h.state().review.as_ref().unwrap().confirm.clone();
    let b = h.get_by_label(&label).raw_bounds().expect("bounds");
    let c = Pos2::new(((b.x0 + b.x1) / 2.0) as f32, ((b.y0 + b.y1) / 2.0) as f32);
    // A quick tap: pressed and released at once.
    pointer(&mut h, c, true);
    h.step();
    pointer(&mut h, c, false);
    h.run_steps(2);
    assert!(h.state().review.is_some(), "a tap signed");
    // Held long enough: confirmed.
    pointer(&mut h, c, true);
    let start = Instant::now();
    while h.state().review.is_some() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "holding never confirmed"
        );
        h.step();
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// A Bitcoin address for whichever network the demo wallet is on.
fn bitcoin_address(app: &MobileApp) -> String {
    let network = crate::core::controller::external_network(app.ctrl.snapshot().network);
    xcr_multichain::keys::ExternalKeys::derive(&[1; 32], network)
        .unwrap()
        .address(xcr_multichain::ChainId::Bitcoin)
}

#[test]
fn scanning_a_bitcoin_request_opens_other_assets_with_the_form_filled() {
    let mut app = demo_app();
    let address = bitcoin_address(&app);
    let link = format!("bitcoin:{address}?amount=0.0015");
    app.set_camera(Some(Arc::new(StillCamera::showing_qr(&link).unwrap())));
    let mut h = harness(app);
    h.state_mut().open_send();
    h.run_steps(2);
    h.get_by_label("Scan QR code").click();
    let start = Instant::now();
    while h.state().route() != Some(Route::OtherAssets) {
        assert!(start.elapsed() < Duration::from_secs(10), "nothing scanned");
        h.step();
        std::thread::sleep(Duration::from_millis(20));
    }
    let (asset, to, amount) = h.state().external.form();
    assert_eq!(asset, Some(xcr_multichain::ExternalAsset::Btc));
    assert_eq!(to, address);
    assert_eq!(amount, "0.0015");
    // Nothing of it leaked into the Credits send form.
    assert!(h.state().send.to.is_empty());
}

#[test]
fn pasting_decides_between_credits_and_other_chains() {
    let mut app = demo_app();
    let address = bitcoin_address(&app);
    // A Credits link pasted into Send stays in Send.
    app.open_send();
    app.send.paste_requested = true;
    assert!(app.take_paste_request());
    app.deliver_paste(LINK);
    assert_eq!(app.send.to, LINK);
    assert_eq!(app.route(), None);
    // A Bitcoin address pasted there opens Other assets instead.
    app.send.to.clear();
    app.send.paste_requested = true;
    assert!(app.take_paste_request());
    app.deliver_paste(&address);
    assert!(app.send.to.is_empty());
    assert_eq!(app.route(), Some(Route::OtherAssets));
    assert_eq!(app.external.form().1, address);
    // Back goes to the list of assets first, then leaves the screen.
    let snap = app.ctrl.snapshot();
    app.go_back(&snap);
    assert_eq!(app.route(), Some(Route::OtherAssets));
    assert_eq!(app.external.form().0, None);
    app.go_back(&snap);
    assert_eq!(app.route(), None);
}

#[test]
fn a_toast_with_an_undo_offers_it_and_stays_long_enough_to_use() {
    let at = Instant::now();
    let text =
        "Sent 25.00 XCR. You can cancel it for 1 h: Undo here, or under Pending payments on Pay.";
    let snap = crate::core::Snapshot {
        toast: Some((text.into(), true, at)),
        undo: Some((
            at,
            crate::core::Undo::CancelSend(xcr_primitives::Hash32([7; 32])),
        )),
        ..demo_snapshot(Appearance::Light)
    };
    let ctx = egui::Context::default();
    let mut h = harness(MobileApp::new(&ctx, Controller::offline(snap)));
    h.run_steps(2);
    let undo = h.get_by_label("Undo").raw_bounds().expect("bounds");
    // A full-size target, though the word is short (WCAG 2.5.8).
    assert!(
        undo.x1 - undo.x0 >= 44.0 && undo.y1 - undo.y0 >= 44.0,
        "{undo:?}"
    );
    // Long enough to read and to reach: more than the plain 4 s, never forever.
    let d = super::chrome::toast_duration(text, true);
    assert!(
        d >= Duration::from_secs(8) && d <= Duration::from_secs(12),
        "{d:?}"
    );
    assert_eq!(
        super::chrome::toast_duration("Copied", false),
        Duration::from_secs(4)
    );
}

#[test]
fn a_toast_without_an_undo_has_no_action() {
    let snap = crate::core::Snapshot {
        toast: Some((
            "Claimed 5.00 XCR. It's in your wallet now.".into(),
            true,
            Instant::now(),
        )),
        // An undo that belongs to an earlier toast is not offered on this one.
        undo: Some((
            Instant::now() - Duration::from_secs(1),
            crate::core::Undo::CancelCheque(xcr_primitives::Hash32([8; 32])),
        )),
        ..demo_snapshot(Appearance::Light)
    };
    let ctx = egui::Context::default();
    let mut h = harness(MobileApp::new(&ctx, Controller::offline(snap)));
    h.run_steps(2);
    assert!(h.query_by_label("Undo").is_none());
}

/// A camera the user refused access to, on a phone that can open the app's settings page.
struct RefusedCamera {
    opened: Arc<std::sync::atomic::AtomicBool>,
}

impl crate::core::Camera for RefusedCamera {
    fn start(&self, events: crate::core::CameraEvents) -> Result<(), String> {
        (events.denied)("Camera access is off.".into());
        Ok(())
    }
    fn stop(&self) {}
    fn can_open_app_settings(&self) -> bool {
        true
    }
    fn open_app_settings(&self) -> bool {
        self.opened
            .store(true, std::sync::atomic::Ordering::Relaxed);
        true
    }
}

#[test]
fn a_refused_camera_offers_to_open_the_apps_settings() {
    let opened = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut app = demo_app();
    app.set_camera(Some(Arc::new(RefusedCamera {
        opened: Arc::clone(&opened),
    })));
    let mut h = harness(app);
    h.state_mut().open_send();
    h.run_steps(2);
    h.get_by_label("Scan QR code").click();
    h.run_steps(3);
    assert!(h.state().scan.is_open());
    h.get_by_label("Open Settings").click();
    h.run_steps(2);
    assert!(opened.load(std::sync::atomic::Ordering::Relaxed));
    assert!(
        !h.state().scan.is_open(),
        "the scanner stays closed until scanned again"
    );

    // A camera that can't open a settings page offers only Close.
    let mut app = demo_app();
    app.set_camera(Some(Arc::new(StillCamera::showing_qr(LINK).unwrap())));
    let mut h = harness(app);
    h.state_mut().open_send();
    h.run_steps(2);
    h.get_by_label("Scan QR code").click();
    h.run_steps(2);
    assert!(h.query_by_label("Open Settings").is_none());
}

#[test]
fn a_recorded_or_mirrored_screen_shows_only_the_cover() {
    let mut app = demo_app();
    app.set_camera(Some(Arc::new(StillCamera::showing_qr(LINK).unwrap())));
    let mut h = harness(app);
    h.run_steps(2);
    assert_eq!(
        h.query_all_by_label("Scan").count(),
        2,
        "the wallet is on screen"
    );

    h.state_mut().set_screen_captured(true);
    h.run_steps(2);
    assert!(h.query_by_label(super::shell::CAPTURE_COVER_TEXT).is_some());
    assert_eq!(
        h.query_all_by_label("Scan").count(),
        0,
        "the wallet still shows"
    );

    // Sensitive screens too: the recovery-phrase backup shows nothing while captured.
    h.state_mut().open(Route::Backup);
    h.run_steps(2);
    assert!(h.query_by_label(super::shell::CAPTURE_COVER_TEXT).is_some());
    assert!(h.query_all_by_label_contains("word").next().is_none());

    // Recording stops: the wallet comes back where it was.
    h.state_mut().set_screen_captured(false);
    h.run_steps(2);
    assert!(h.query_by_label(super::shell::CAPTURE_COVER_TEXT).is_none());
    assert_eq!(h.state().route(), Some(Route::Backup));
    assert!(
        h.query_all_by_label_contains("word").next().is_some(),
        "the backup screen is back"
    );
}
