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

//! Pledges paid in stages: plain words for every state, a veto that says when it ends the
//! pledge, the stage editor's checks, and the review before anything is signed.

use std::sync::mpsc;
use std::time::Instant;

use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_wallet::milestone_pledges::{MilestoneOutcome, MilestonePledgeView, TrancheView};

use super::stages_form::{StageRow, read_stages, span, stage_line, starting_rows};
use super::*;
use crate::backend::milestones::{MAX_STAGE_DAYS, MilestonesView, Stage};
use crate::backend::{UiSnapshot, UserCommand};
use crate::together_tab::TogetherUi;

const NOW: u64 = 1_900_000_000;

fn xcr(n: u64) -> Amount {
    Amount::from_credits(u128::from(n)).unwrap()
}

fn stage(share_bps: u16, unlock_unix: u64, amount: Amount, released: bool) -> TrancheView {
    TrancheView {
        share_bps,
        unlock_unix,
        amount,
        released,
    }
}

/// A footbridge funded and paying out, which this wallet backed, and a garden still open.
pub(crate) fn sample_milestones(now: u64) -> MilestonesView {
    let bridge_deadline = now - 5 * 86_400;
    let bridge = MilestonePledgeView {
        id: Hash32([0x90; 32]),
        title: "Footbridge repair".into(),
        creator: Address::from_bytes([0x91; 32]),
        beneficiary: Address::from_bytes([0x92; 32]),
        goal: xcr(1_000),
        deadline_unix: bridge_deadline,
        outcome: MilestoneOutcome::Funded,
        tranches: vec![
            stage(2_500, 0, xcr(300), true),
            stage(3_500, bridge_deadline + 30 * 86_400, xcr(420), false),
            stage(4_000, bridge_deadline + 90 * 86_400, xcr(480), false),
        ],
        pledged: xcr(1_200),
        released: xcr(300),
        held: xcr(900),
        backers: 14,
        vetoes: 3,
        veto_weight: xcr(380),
        veto_refund: xcr(900),
        my_pledge: xcr(100),
        my_veto: false,
        my_veto_refund: xcr(75),
        my_owed: Amount::ZERO,
    };
    let garden_deadline = now + 12 * 86_400;
    let garden = MilestonePledgeView {
        id: Hash32([0x93; 32]),
        title: "School garden".into(),
        creator: Address::from_bytes([0x94; 32]),
        beneficiary: Address::from_bytes([0x95; 32]),
        goal: xcr(400),
        deadline_unix: garden_deadline,
        outcome: MilestoneOutcome::Open,
        tranches: vec![
            stage(5_000, 0, xcr(90), false),
            stage(5_000, garden_deadline + 60 * 86_400, xcr(90), false),
        ],
        pledged: xcr(180),
        released: Amount::ZERO,
        held: xcr(180),
        backers: 6,
        vetoes: 0,
        veto_weight: Amount::ZERO,
        veto_refund: Amount::ZERO,
        my_pledge: Amount::ZERO,
        my_veto: false,
        my_veto_refund: Amount::ZERO,
        my_owed: Amount::ZERO,
    };
    MilestonesView {
        loaded: true,
        pledges: vec![bridge, garden],
        ..MilestonesView::default()
    }
}

#[test]
fn stages_and_standing_read_in_plain_words() {
    let snap = UiSnapshot::default();
    let m = sample_milestones(NOW);
    let bridge = &m.pledges[0];
    assert_eq!(stage_state(bridge, &bridge.tranches[0], 0, NOW), "Paid");
    assert!(stage_state(bridge, &bridge.tranches[1], 1, NOW).starts_with("Due "));
    assert!(status(bridge, &snap, NOW).starts_with("Goal reached."));
    let mut stopped = bridge.clone();
    stopped.outcome = MilestoneOutcome::Vetoed;
    assert_eq!(
        stage_state(&stopped, &stopped.tranches[2], 2, NOW),
        "Cancelled"
    );
    for p in &m.pledges {
        let s = status(p, &snap, NOW);
        assert!(!s.to_lowercase().contains("tranche"), "{s}");
    }
}

#[test]
fn a_veto_that_would_pass_says_so() {
    let snap = UiSnapshot::default();
    let m = sample_milestones(NOW);
    let mut p = m.pledges[0].clone();
    let calm = veto_review(&snap, &p, false);
    assert!(
        calm.warning_texts()
            .iter()
            .any(|w| w.contains("withdraw your veto"))
    );
    p.my_pledge = p.pledged;
    let final_ = veto_review(&snap, &p, false);
    assert!(
        final_
            .warning_texts()
            .iter()
            .any(|w| w.contains("enough to stop it now"))
    );
    assert!(funds_it(&m.pledges[1], m.pledges[1].goal));
    let back = back_review(&snap, &m.pledges[1], m.pledges[1].goal, NOW);
    assert!(
        back.warning_texts()
            .iter()
            .any(|w| w.contains("reaches the goal"))
    );
}

fn row(p: &str, days: u32) -> StageRow {
    StageRow {
        percent: p.into(),
        days,
    }
}

#[test]
fn the_editor_says_what_the_schedule_is_missing() {
    assert_eq!(read_stages(&starting_rows(), 30, NOW).unwrap().len(), 2);
    let short = read_stages(&[row("25", 0), row("50", 30)], 30, NOW).unwrap_err();
    assert_eq!(short, "Stages add up to 75%, not 100%");
    assert_eq!(
        read_stages(&[row("x", 0), row("50", 30)], 30, NOW).unwrap_err(),
        "Check stage 1's share"
    );
    let order = read_stages(&[row("20", 0), row("40", 60), row("40", 30)], 30, NOW);
    assert!(order.unwrap_err().contains("later than the one before"));
    let ok = read_stages(&[row("25", 0), row("35", 30), row("40", 90)], 30, NOW).unwrap();
    assert_eq!(ok[2].after_days, 90);
    assert_eq!(ok[0].after_days, 0, "the first stage is paid at funding");
}

#[test]
fn stages_read_in_plain_words() {
    let s = Stage {
        share_bps: 2_500,
        after_days: 0,
    };
    let goal = xcr_sdk::parse_decimal_xcr("400").unwrap();
    let line = stage_line(&s, 0, NOW, goal);
    assert!(line.starts_with("25% (about 100") && line.ends_with("when the goal is reached"));
    let later = stage_line(
        &Stage {
            share_bps: 7_500,
            after_days: 30,
        },
        1,
        NOW,
        goal,
    );
    assert!(later.contains("30 days after the deadline"), "{later}");
    assert_eq!(span(1), "1 day");
    assert_eq!(span(MAX_STAGE_DAYS), "2 years");
}

fn harness(snap: UiSnapshot, tx: mpsc::Sender<UserCommand>, st: TogetherUi) -> Harness<'static> {
    let pal = xcr_ui::Palette::light();
    let mut st = st;
    let mut h = Harness::builder()
        .with_size(egui::vec2(1200.0, 2600.0))
        .build(move |ctx| {
            if !crate::kit::fonts_ready(ctx) {
                return;
            }
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    crate::shell::with_cx(&snap, &tx, |cx| {
                        crate::together_tab::render(ui, cx, &mut st)
                    });
                });
            });
            crate::review::show(ctx, &pal, &tx);
        });
    crate::theme_qr::install_fonts(&h.ctx);
    h.run();
    h
}

fn loaded() -> xcr_wallet::community::CommunitySnapshot {
    xcr_wallet::community::CommunitySnapshot {
        loaded: true,
        ..Default::default()
    }
}

fn quiet(snap: &UiSnapshot) -> TogetherUi {
    // Already refreshed, so the test sees only what the user does.
    let mut st = TogetherUi::default();
    st.mark_refreshed(Instant::now(), snap.active_mode);
    st
}

#[test]
fn vetoing_shows_the_line_it_must_cross_then_waits_for_the_review() {
    let now = crate::kit::now_unix();
    let snap = UiSnapshot {
        balance: xcr(50),
        milestones: sample_milestones(now),
        together: loaded(),
        ..UiSnapshot::default()
    };
    let (tx, rx) = mpsc::channel();
    let st = quiet(&snap);
    let mut h = harness(snap, tx, st);
    for label in [
        "Pledges paid in stages",
        "Footbridge repair",
        "Backers who want to stop it",
        "It stops at more than 600.00 XCR",
        "School garden",
    ] {
        assert!(
            h.query_all_by_label_contains(label).next().is_some(),
            "nothing labelled {label:?}"
        );
    }
    h.get_by_label("Veto").click();
    h.run();
    assert!(rx.try_recv().is_err(), "vetoed before the review");
    let buttons: Vec<_> = h.query_all_by_label("Veto").collect();
    buttons.last().unwrap().click();
    h.run();
    assert!(matches!(
        rx.try_recv(),
        Ok(UserCommand::Milestones(MilestoneCommand::Veto {
            withdraw: false,
            ..
        }))
    ));
}

#[test]
fn opening_in_stages_checks_the_schedule_and_reviews_it() {
    let snap = UiSnapshot {
        together: loaded(),
        ..UiSnapshot::default()
    };
    let (tx, rx) = mpsc::channel();
    let mut st = quiet(&snap);
    st.fill_pledge("Hall roof", "@hall", "100");
    let mut h = harness(snap, tx, st);
    h.get_by_label("In stages").click();
    h.run();
    assert!(
        h.query_all_by_label_contains("Stage 1: paid when the goal is reached")
            .next()
            .is_some()
    );
    h.get_by_label("Open the pledge").click();
    h.run();
    assert!(rx.try_recv().is_err(), "opened before the review");
    assert!(
        h.query_all_by_label_contains("You're opening a pledge paid in stages")
            .next()
            .is_some()
    );
    let buttons: Vec<_> = h.query_all_by_label("Open the pledge").collect();
    buttons.last().unwrap().click();
    h.run();
    match rx.try_recv() {
        Ok(UserCommand::Milestones(MilestoneCommand::Create { stages, days, .. })) => {
            assert_eq!(stages.len(), 2);
            assert_eq!(days, 30);
        }
        _ => panic!("no staged pledge was opened"),
    }
}
