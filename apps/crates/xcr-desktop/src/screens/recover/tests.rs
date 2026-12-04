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

//! Restoring from a plate or a damaged phrase, through the setup screen, and the plate card
//! on Security and recovery.

use std::sync::mpsc;

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use crate::backend::{UiSnapshot, UserCommand};
use crate::screens::onboarding::{self, OnboardingUi};
use crate::screens::plate::{self, PlateUi};

struct Scene {
    st: OnboardingUi,
    snap: UiSnapshot,
    tx: mpsc::Sender<UserCommand>,
}

fn harness(st: OnboardingUi, snap: UiSnapshot) -> Harness<'static, Scene> {
    let (tx, _rx) = mpsc::channel();
    let mut h = Harness::builder()
        .with_size(egui::vec2(1200.0, 2400.0))
        .build_state(
            |ctx, s: &mut Scene| {
                if !crate::kit::fonts_ready(ctx) {
                    return;
                }
                egui::CentralPanel::default().show(ctx, |ui| {
                    crate::shell::with_cx(&s.snap, &s.tx, |cx| {
                        onboarding::show(ui, cx, &mut s.st);
                    });
                });
            },
            Scene { st, snap, tx },
        );
    h.run();
    h
}

fn first_run(dark: bool) -> UiSnapshot {
    UiSnapshot {
        dark_mode: dark,
        ..UiSnapshot::default()
    }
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
    let mut st = OnboardingUi::default();
    st.open_recover(true, "");
    st.recover.plate.take_code(&groups.join("-"));
    let mut h = harness(st, first_run(false));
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
    let st = &h.state().st;
    assert_eq!(st.words(), xcr_sdk::encode_mnemonic_24(&s));
    assert!(!st.recover.is_open());
    assert!(!st.recover.holds_input(), "the groups outlived the restore");
    // Back on the restore form, which goes on as a restore always does.
    assert!(h.query_by_label("Restore my wallet").is_some());
    assert!(h.query_by_label_contains("Words from your plate").is_some());
}

#[test]
fn typing_a_question_mark_marks_a_group_unreadable() {
    let mut st = OnboardingUi::default();
    st.open_recover(true, "");
    let mut h = harness(st, first_run(false));
    h.get_by_label("Row 1, group 1").type_text("?");
    h.run();
    assert!(
        h.query_by_label("It can still rebuild your wallet with up to 7 more groups unreadable.")
            .is_some()
    );
}

#[test]
fn back_and_escape_wipe_what_was_typed() {
    let mut st = OnboardingUi::default();
    st.open_recover(true, "");
    st.recover
        .plate
        .take_code(&xcr_sdk::encode_century_backup_uri(&seed()));
    assert!(st.recover.holds_input());
    let mut h = harness(st, first_run(false));
    h.get_by_label("Back").click();
    h.run();
    assert!(!h.state().st.recover.is_open());
    assert!(!h.state().st.recover.holds_input());

    let mut st = OnboardingUi::default();
    st.open_recover(false, "amber ? map? ?leaf");
    assert!(st.recover.holds_input());
    let mut h = harness(st, first_run(true));
    h.press_key(egui::Key::Escape);
    h.run();
    assert!(!h.state().st.recover.holds_input());
}

#[test]
fn locking_wipes_what_was_typed() {
    let mut st = OnboardingUi::default();
    st.open_recover(true, "");
    st.recover
        .plate
        .take_code(&xcr_sdk::encode_century_backup_uri(&seed()));
    let locked = UiSnapshot {
        initialized: true,
        onboarding_done: true,
        locked: true,
        ..UiSnapshot::default()
    };
    let h = harness(st, locked);
    assert!(h.query_by_label("Unlock your wallet").is_some());
    assert!(!h.state().st.recover.holds_input());
    assert!(!h.state().st.recover.is_open());
}

#[test]
fn a_plate_code_pasted_into_the_words_box_opens_the_plate() {
    let mut st = OnboardingUi::default();
    st.open_recover(true, "");
    st.recover.scrub();
    let mut h = harness(st, first_run(false));
    h.get_by_label("Some words are missing or hard to read")
        .click();
    h.run();
    assert!(h.query_by_label("Fix a damaged phrase").is_some());
    h.get_by_label("Back").click();
    h.run();
    let words = h
        .query_all_by_role(egui::accesskit::Role::MultilineTextInput)
        .next()
        .expect("the words box");
    words.type_text(xcr_sdk::encode_century_backup_uri(&seed()));
    h.run();
    assert!(h.query_by_label("Restore from a metal plate").is_some());
    assert!(h.state().st.words().is_empty());
    assert!(h.query_by_label("Rebuild my wallet").is_some());
}

#[test]
fn one_missing_word_is_found_and_restored() {
    let s = xcr_sdk::new_master_seed();
    let words = xcr_sdk::encode_mnemonic_24(&s);
    let mut typed: Vec<&str> = words.split_whitespace().collect();
    typed[13] = "?";
    let mut st = OnboardingUi::default();
    st.open_recover(false, &typed.join(" "));
    let mut h = harness(st, first_run(false));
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
    assert_eq!(h.state().st.words(), words);
    assert!(!h.state().st.recover.holds_input());
}

#[test]
fn each_helper_draws_in_light_and_dark() {
    for dark in [false, true] {
        let mut st = OnboardingUi::default();
        st.open_recover(false, "amber ? maple? ?leaf orbitx");
        let h = harness(st, first_run(dark));
        assert!(h.query_by_label("Find your phrase").is_some());
        let mut st = OnboardingUi::default();
        st.open_recover(true, "");
        let h = harness(st, first_run(dark));
        assert!(h.query_by_label("Enter all 44 groups (44 to go)").is_some());
    }
}

#[test]
fn the_plate_card_draws_and_asks_to_unlock_without_a_seed() {
    for dark in [false, true] {
        let (tx, _rx) = mpsc::channel();
        let snap = first_run(dark);
        let mut st = PlateUi::default();
        let mut h = Harness::builder()
            .with_size(egui::vec2(900.0, 1200.0))
            .build(move |ctx| {
                if !crate::kit::fonts_ready(ctx) {
                    return;
                }
                egui::CentralPanel::default().show(ctx, |ui| {
                    crate::shell::with_cx(&snap, &tx, |cx| plate::card(ui, cx, &mut st));
                });
            });
        h.run();
        assert!(h.query_by_label("Metal plate backup").is_some());
        h.get_by_label("Show my plate").click();
        h.run();
        assert!(
            h.query_all_by_label("Unlock to see your plate")
                .next()
                .is_some()
        );
    }
}

#[test]
fn the_plate_sits_under_the_recovery_phrase_and_the_palette_finds_it() {
    use crate::nav::{COMMANDS, Screen, Target, security};
    use crate::shell::{DesktopUi, Host, NoSecrets};

    struct Shell {
        ui: DesktopUi,
        snap: UiSnapshot,
        tx: mpsc::Sender<UserCommand>,
    }
    let (tx, _rx) = mpsc::channel();
    let snap = UiSnapshot {
        initialized: true,
        onboarding_done: true,
        ..crate::screenshots::sample(false)
    };
    let mut h = Harness::builder()
        .with_size(egui::vec2(1440.0, 2400.0))
        .with_max_steps(12)
        .build_state(
            |ctx, s: &mut Shell| {
                if !crate::kit::fonts_ready(ctx) {
                    return;
                }
                let host = Host {
                    cmd_tx: &s.tx,
                    app_dir: std::path::Path::new("."),
                    secrets: &NoSecrets,
                };
                s.ui.show(ctx, &s.snap, &host);
            },
            Shell {
                ui: DesktopUi::new(Target::segment(Screen::Security, security::CHECKUP)),
                snap,
                tx,
            },
        );
    h.run();
    assert!(h.query_all_by_label("Recovery phrase").next().is_some());
    assert!(h.query_all_by_label("Metal plate backup").next().is_some());
    assert!(h.query_by_label("Show my plate").is_some());
    let entry = COMMANDS
        .iter()
        .find(|c| c.title == "Metal plate backup")
        .expect("in the command palette");
    assert!(entry.keywords.contains("steel"));
}
