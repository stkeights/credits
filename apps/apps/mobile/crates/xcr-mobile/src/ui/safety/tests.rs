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

//! Tests for the look-alike warning and the Live Veto banner.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::Amount;

use super::Section;
use super::send::annotate;
use crate::Insets;
use crate::core::demo::demo_snapshot;
use crate::core::{Appearance, Command, Controller, Snapshot};
use crate::ui::{MobileApp, Review};

#[test]
fn a_look_alike_review_warns_first_and_renames_the_button() {
    let mut snap = Snapshot::default();
    snap.safety
        .notebook
        .add_contact("Maya", "address:9f2c41aa0b7e", 0)
        .unwrap();
    let r = Review::new("You're sending", "Send 5.00 XCR", Command::Refresh)
        .warn("Payments can't be undone.");
    let r = annotate(
        r,
        &snap,
        "address:9f2000000b7e",
        Amount::from_credits(5).unwrap(),
    );
    assert_eq!(r.confirm, "Send anyway");
    assert!(r.warnings[0].contains("Maya's address"));
    assert_eq!(r.warnings.last().unwrap(), "Payments can't be undone.");

    // A known contact: a name, no warning.
    let r = Review::new("You're sending", "Send", Command::Refresh);
    let r = annotate(
        r,
        &snap,
        "address:9f2c41aa0b7e",
        Amount::from_credits(5).unwrap(),
    );
    assert!(r.warnings.is_empty());
    assert!(r.lines.iter().any(|(k, v)| k == "Recipient" && v == "Maya"));
}

#[test]
fn live_veto_banner_shows_on_active_claim_and_unfinalized_gifts_never_surface() {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.legacy.synced = true;
    snap.legacy.status = xcr_p2p::LegacyOwnerStatusWire {
        owner: snap.address,
        has_policy: true,
        recipient_count: 2,
        inactivity_epochs: 525_600,
        grace_epochs: 43_200,
        last_active_epoch: 100,
        claim_started_epoch: Some(525_700),
        finalized_epoch: None,
        active_epoch: 525_800,
    };
    // Even if a synthetic entry with finalized_epoch == 0 were injected, UI skips it, while a
    // finalized entry (`finalized_epoch > 0`) renders its personal message:
    snap.legacy.finalized_gifts = vec![
        xcr_wallet::inheritance::DiscoveredFinalizedLegacy {
            deceased_owner: xcr_primitives::Address::from_bytes([0xAA; 32]),
            finalized_epoch: 0,
            one_time_address: xcr_primitives::Address::from_bytes([0xBB; 32]),
            share_bps: 5_000,
            personal_note: "UNFINALIZED_MUST_NOT_SHOW".into(),
            claimed_amount: Amount::ZERO,
            claimed: false,
        },
        xcr_wallet::inheritance::DiscoveredFinalizedLegacy {
            deceased_owner: xcr_primitives::Address::from_bytes([0xCC; 32]),
            finalized_epoch: 48_000,
            one_time_address: xcr_primitives::Address::from_bytes([0xDD; 32]),
            share_bps: 5_000,
            personal_note: "Always proud of you".into(),
            claimed_amount: Amount::from_credits(12).unwrap(),
            claimed: true,
        },
    ];

    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_safeguards(Section::Legacy);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 2600.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run();

    assert!(
        h.query_all_by_label("Cancel Legacy Claim").next().is_some(),
        "1-tap Cancel Legacy Claim button missing"
    );
    assert!(
        h.query_by_label("Heartbeat Check-In").is_some(),
        "1-tap Heartbeat Check-In button missing"
    );
    assert!(
        h.query_by_label("Always proud of you").is_some(),
        "a carried-out plan's private message did not render"
    );
    // The plan counts people in plain words.
    assert!(
        h.query_by_label_contains("Active plan · 2 people")
            .is_some(),
        "the plan's people did not render in plain words"
    );
    assert!(
        h.query_by_label("UNFINALIZED_MUST_NOT_SHOW").is_none(),
        "unfinalized legacy gift must never render"
    );
}

#[test]
fn vault_actions_require_review_and_never_sign_on_one_tap() {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(Appearance::Light)));
    app.open_safeguards(Section::Vault);
    app.safety.vault_deposit = "10".into();
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 2600.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run_steps(2);
    assert!(h.state().review.is_none());

    // Deposit must open the Review sheet (never sign immediately).
    h.get_by_label("Move into Safety Vault").click();
    h.run_steps(2);
    assert!(
        h.state().review.is_some(),
        "Vault deposit bypassed Review sheet!"
    );
    h.state_mut().review = None;

    // External withdrawal must open Review with a destination warning.
    h.state_mut().safety.vault_withdraw = "20".into();
    h.state_mut().safety.vault_destination = "address:9f2c41aa0b7e".into();
    h.run_steps(2);
    h.get_by_label("Queue withdrawal").click();
    h.run_steps(2);
    let rev = h
        .state()
        .review
        .as_ref()
        .expect("Vault withdrawal bypassed Review sheet!");
    assert!(
        rev.address.is_some(),
        "external destination missing in Review"
    );
    assert!(
        !rev.warnings.is_empty(),
        "external withdrawal missing warning in Review"
    );
    h.state_mut().review = None;

    // Emergency cancel must also open Review.
    h.get_by_label("Emergency cancel").click();
    h.run_steps(2);
    assert!(
        h.state().review.is_some(),
        "Vault emergency cancel bypassed Review sheet!"
    );
}

#[test]
fn legacy_actions_require_review_and_structured_form_compiles() {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.legacy.synced = true;
    snap.legacy.status = xcr_p2p::LegacyOwnerStatusWire {
        owner: snap.address,
        has_policy: true,
        recipient_count: 1,
        inactivity_epochs: 525_600,
        grace_epochs: 43_200,
        last_active_epoch: 100,
        claim_started_epoch: None,
        finalized_epoch: None,
        active_epoch: 200,
    };
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_safeguards(Section::Legacy);
    app.safety.legacy_rows = vec![
        super::LegacyRow {
            who: "@alex.xcr".into(),
            share: "60".into(),
            note: "For the workshop".into(),
        },
        super::LegacyRow {
            who: "@maya.xcr".into(),
            share: "40".into(),
            note: String::new(),
        },
    ];
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 2600.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run_steps(2);
    assert!(h.state().review.is_none());

    // Save Legacy Split Plan opens Review.
    h.get_by_label("Save Legacy Split Plan").click();
    h.run_steps(2);
    assert!(
        h.state().review.is_some(),
        "Save Legacy Split Plan bypassed Review sheet!"
    );
    h.state_mut().review = None;

    // Clear Plan opens Review.
    h.get_by_label("Clear Plan").click();
    h.run_steps(2);
    assert!(
        h.state().review.is_some(),
        "Clear Plan bypassed Review sheet!"
    );
    h.state_mut().review = None;

    // Heartbeat Check-In opens Review.
    h.get_by_label("Heartbeat Check-In").click();
    h.run_steps(2);
    assert!(
        h.state().review.is_some(),
        "Heartbeat Check-In bypassed Review sheet!"
    );
}

#[test]
fn grow_vault_tab_links_truthfully_to_security_safety_vault() {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(Appearance::Light)));
    app.open_vault();
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 1400.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run_steps(2);
    assert!(
        h.query_by_label_contains("This lock is kept by the app on this phone")
            .is_none(),
        "false local-only vault claim must be removed"
    );
    h.get_by_label("Open Safety Vault").click();
    h.run_steps(2);
    assert_eq!(h.state().route(), Some(crate::ui::Route::Safeguards));
    assert_eq!(h.state().safety.section, Section::Vault);
}
