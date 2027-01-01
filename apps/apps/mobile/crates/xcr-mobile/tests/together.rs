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

//! The Together screen: polls only where the network's rules allow them, and nothing that
//! signs happens without the review sheet.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Controller, Snapshot};
use xcr_mobile::ui::{MobileApp, TogetherSection};
use xcr_wallet::community::POLLS_CHANGE_NO_RULE;

/// The notice shows as a banner: its first sentence is the title, the rest the message.
fn notice() -> &'static str {
    POLLS_CHANGE_NO_RULE
        .split_inclusive(". ")
        .next()
        .unwrap()
        .trim_end()
}

fn harness(snap: Snapshot, section: TogetherSection) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_together(section);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 2000.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run();
    h
}

#[test]
fn polls_show_only_where_the_rules_allow_them() {
    let mut snap = demo_snapshot(Appearance::Light);
    let h = harness(snap.clone(), TogetherSection::Polls);
    assert!(h.query_all_by_label(notice()).next().is_some());
    assert!(h.query_by_label("How upgrades really happen").is_some());

    // As on mainnet: no Polls section at all, even when asked for it.
    snap.together.polls_allowed = false;
    snap.together.polls.clear();
    let h = harness(snap, TogetherSection::Polls);
    assert!(h.query_all_by_label(notice()).next().is_none());
    assert!(h.query_by_label("Keep the hall open on Sundays?").is_none());
}

#[test]
fn voting_opens_the_review_with_the_no_rule_notice() {
    let h = harness(demo_snapshot(Appearance::Light), TogetherSection::Polls);
    h.get_by_label("Yes").click();
    let mut h = h;
    h.run();
    assert!(h.query_by_label("Your vote").is_some(), "no review sheet");
    assert!(h.query_all_by_label(notice()).count() >= 2);
}

#[test]
fn back_this_fills_in_the_pledge_to_back() {
    let mut h = harness(demo_snapshot(Appearance::Light), TogetherSection::Pledges);
    // The first is in the list of pledges on this network; pledges paid in stages follow.
    h.query_all_by_label("Back this").next().unwrap().click();
    h.run();
    // The ID is filled in, so the form names the pledge it will back.
    let title = "New roof for the community hall";
    assert_eq!(h.query_all_by_label(title).count(), 2);
}

fn harness_with(snap: Snapshot, setup: impl FnOnce(&mut MobileApp)) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    setup(&mut app);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 3000.0))
        .with_max_steps(16)
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run();
    h
}

const LISBON: xcr_primitives::Hash32 = xcr_primitives::Hash32([0x80; 32]);

#[test]
fn split_shows_where_you_stand_and_opens_a_group_in_one_tap() {
    let mut h = harness(demo_snapshot(Appearance::Light), TogetherSection::Split);
    // The group's row is named with where you stand in it, as it reads on screen.
    let row = h.get_by_label_contains("Lisbon trip, ");
    assert!(row.label().is_some_and(|l| l.contains("people")), "{row:?}");
    assert!(h.query_by_label("Start a group").is_some());
    // Details are one tap away.
    assert!(h.query_by_label("Who pays whom").is_none());
    h.get_by_label_contains("Lisbon trip, ").click();
    h.run();
    assert!(h.query_by_label("Who pays whom").is_some());
    assert!(h.query_by_label("Add a cost you paid").is_some());
}

#[test]
fn agreeing_to_a_share_and_settling_up_go_through_the_review() {
    let mut h = harness_with(demo_snapshot(Appearance::Light), |a| {
        a.open_split_group(LISBON)
    });
    h.get_by_label("Agree").click();
    h.run();
    assert!(h.query_by_label("You're agreeing to your share").is_some());
    assert!(h.query_by_label("Press and hold to confirm").is_some());

    let mut h = harness_with(demo_snapshot(Appearance::Light), |a| {
        a.open_split_group(LISBON)
    });
    h.get_by_label("Settle up 50.00 XCR").click();
    h.run();
    assert!(
        h.query_by_label("You're settling up in Lisbon trip")
            .is_some()
    );
    assert!(h.query_by_label("Press and hold to confirm").is_some());
}

#[test]
fn a_code_to_pass_on_shows_as_text_and_qr_with_copy() {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.group_tabs.share = Some(xcr_mobile::core::controller::group_tabs::ShareCode::new(
        "Invite people to Flat",
        "Send this to your friends.",
        &[String::from("xcrgroup1_AAAA")],
    ));
    let h = harness(snap, TogetherSection::Split);
    assert!(h.query_by_label("Invite people to Flat").is_some());
    assert!(h.query_by_label("Copy").is_some());
    assert!(h.query_by_label("Done").is_some());
}

#[test]
fn a_pledge_can_be_started_in_stages_and_vetoed_through_the_review() {
    let mut h = harness_with(demo_snapshot(Appearance::Light), |a| {
        a.open_together(TogetherSection::Pledges)
    });
    assert!(h.query_by_label("Pledges paid in stages").is_some());
    assert!(h.query_by_label("Footbridge repair").is_some());
    assert!(
        h.query_by_label("Stage 1: paid when the goal is reached")
            .is_none()
    );
    h.get_by_label("In stages").click();
    h.run();
    assert!(
        h.query_by_label("Stage 1: paid when the goal is reached")
            .is_some()
    );

    h.get_by_label("Veto").click();
    h.run();
    assert!(
        h.query_by_label("You're vetoing the stages not yet paid")
            .is_some()
    );
    assert!(h.query_by_label("Press and hold to confirm").is_some());
}
