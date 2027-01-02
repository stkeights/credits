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

//! Restoring from a plate or a damaged phrase, through the first-run screens.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use super::super::MobileApp;
use crate::core::{Appearance, Controller, Snapshot};
use crate::runner::Insets;

const SIZE: egui::Vec2 = egui::vec2(393.0, 852.0);

fn app(snap: Snapshot) -> MobileApp {
    MobileApp::new(&egui::Context::default(), Controller::offline(snap))
}

fn first_run() -> Snapshot {
    Snapshot {
        appearance: Appearance::Light,
        ..Snapshot::default()
    }
}

fn harness(app: MobileApp) -> Harness<'static, MobileApp> {
    Harness::builder()
        .with_size(egui::vec2(SIZE.x, 2400.0))
        .build_state(
            |ctx, a: &mut MobileApp| a.ui(ctx, Insets::default(), false),
            app,
        )
}

fn seed() -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(91) ^ 0xc3;
    }
    s
}

#[test]
fn a_damaged_plate_restores_into_the_normal_flow() {
    let s = seed();
    let mut groups: Vec<String> = xcr_sdk::encode_century_backup_uri(&s)
        .trim_start_matches(xcr_sdk::CENTURY_BACKUP_URI_PREFIX)
        .split('-')
        .map(str::to_owned)
        .collect();
    for i in [0, 9, 30] {
        groups[i] = "???".into();
    }
    let mut a = app(first_run());
    a.open_restore_from_plate();
    a.onboarding.recover.plate.take_code(&groups.join("-"));
    let mut h = harness(a);
    h.run();
    assert!(h.query_by_label("Restore from a metal plate").is_some());
    assert!(
        h.query_by_label("It can still rebuild your wallet with up to 5 more groups unreadable.")
            .is_some()
    );
    h.get_by_label("Rebuild my wallet").click();
    h.run();
    assert!(h.query_by_label("Your plate was read").is_some());
    h.get_by_label("Use this wallet").click();
    h.run();
    let st = &h.state().onboarding;
    assert_eq!(st.words, xcr_sdk::encode_mnemonic_24(&s));
    assert!(!st.recover.is_open());
    assert!(!st.recover.holds_input(), "the groups outlived the restore");
    // Back on the restore form, which still asks for a passcode.
    assert!(
        h.query_by_label("Choose a passcode (6+ characters)")
            .is_some()
    );
}

#[test]
fn a_whole_code_pasted_into_the_words_box_opens_the_plate() {
    let mut a = app(first_run());
    a.open_phrase_fix("");
    a.onboarding.back();
    a.onboarding.words = xcr_sdk::encode_century_backup_uri(&seed());
    let mut h = harness(a);
    h.run();
    assert!(h.query_by_label("Restore from a metal plate").is_some());
    assert!(h.state().onboarding.words.is_empty());
    assert!(h.query_by_label("Rebuild my wallet").is_some());
}

#[test]
fn back_wipes_what_was_typed() {
    let mut a = app(first_run());
    a.open_restore_from_plate();
    a.onboarding
        .recover
        .plate
        .take_code(&xcr_sdk::encode_century_backup_uri(&seed()));
    assert!(a.onboarding.recover.holds_input());
    a.onboarding.back();
    assert!(!a.onboarding.recover.is_open());
    assert!(!a.onboarding.recover.holds_input());

    a.open_phrase_fix("amber ? map? ?leaf");
    assert!(a.onboarding.recover.holds_input());
    let mut h = harness(a);
    h.run();
    h.get_by_label("Back").click();
    h.run();
    assert!(!h.state().onboarding.recover.holds_input());
}

#[test]
fn locking_wipes_what_was_typed() {
    let mut a = app(Snapshot {
        initialized: true,
        locked: true,
        ..first_run()
    });
    a.onboarding.open_plate();
    a.onboarding
        .recover
        .plate
        .take_code(&xcr_sdk::encode_century_backup_uri(&seed()));
    a.onboarding.recover.phrase.prefill("amber ? map?");
    assert!(a.onboarding.recover.holds_input());
    let mut h = harness(a);
    h.run();
    assert!(!h.state().onboarding.recover.holds_input());
    assert!(!h.state().onboarding.recover.is_open());
}

#[test]
fn one_missing_word_is_found_and_restored() {
    let s = xcr_sdk::new_master_seed();
    let words = xcr_sdk::encode_mnemonic_24(&s);
    let mut typed: Vec<&str> = words.split_whitespace().collect();
    typed[13] = "?";
    let mut a = app(first_run());
    a.open_phrase_fix(&typed.join(" "));
    let mut h = harness(a);
    h.run();
    assert!(h.query_by_label("Fix a damaged phrase").is_some());
    h.get_by_label("Find the missing words").click();
    let mut done = false;
    for _ in 0..400 {
        h.run_steps(1);
        if h.query_all_by_label("Use this phrase").next().is_some() {
            done = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(done, "the search never finished");
    // A wallet made by this version carries the mark, so it is listed first.
    h.get_all_by_label("Use this phrase")
        .next()
        .unwrap()
        .click();
    h.run();
    assert_eq!(h.state().onboarding.words, words);
    assert!(!h.state().onboarding.recover.holds_input());
}

#[test]
fn each_helper_draws_in_light_and_dark() {
    for appearance in [Appearance::Light, Appearance::Dark] {
        let mut a = app(Snapshot {
            appearance,
            ..Snapshot::default()
        });
        a.open_phrase_fix("amber ? maple? ?leaf orbitx");
        let mut h = harness(a);
        h.run();
        assert!(h.query_by_label("Find your phrase").is_some());
        let mut a = app(Snapshot {
            appearance,
            ..Snapshot::default()
        });
        a.open_restore_from_plate();
        let mut h = harness(a);
        h.run();
        assert!(h.query_by_label("Enter all 44 groups (44 to go)").is_some());
    }
}
