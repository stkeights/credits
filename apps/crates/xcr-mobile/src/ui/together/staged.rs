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

//! Pledges paid in stages (`xcr_wallet::milestone_pledges`): the ones this phone follows, with
//! each stage paid or pending and how close its backers are to stopping the rest; looking one
//! up by ID; and vetoing, or withdrawing a veto, through the review sheet.
//!
//! The network keeps no list of these and the wallet's Together book doesn't either, so the
//! phone remembers the IDs this wallet started, backed or looked up and reads each by its ID.

use egui::{RichText, Ui};
use xcr_primitives::Amount;
use xcr_sdk::history::utc_date_string;
use xcr_wallet::community::parse_id;
use xcr_wallet::milestone_pledges::{MilestoneOutcome, MilestonePledgeView, TrancheView};

use super::stages_form::StageRow;
use super::{PasteField, State, copy_line, paste_field, when};
use crate::core::controller::milestones::{MilestoneCommand, percent};
use crate::core::{Command, Controller, Snapshot, fee};
use crate::ui::Review;
use crate::ui::theme::{CAPTION, Palette, SUBHEAD};
use crate::ui::widgets;

/// What the staged part of Pledges keeps between frames.
#[derive(Default)]
pub struct Form {
    pub(super) lookup: String,
    /// "Start a pledge" pays out in stages rather than all at once.
    pub(super) in_stages: bool,
    pub(super) stages: Vec<StageRow>,
}

/// Where a pledge stands, in plain words.
pub(super) fn status(p: &MilestonePledgeView, snap: &Snapshot, now: u64) -> String {
    match p.outcome {
        MilestoneOutcome::Open if now >= p.deadline_unix => {
            String::from("The deadline passed short of the goal. Every backer is being paid back.")
        }
        MilestoneOutcome::Open => format!(
            "{} of {} · Ends {}",
            snap.show(p.pledged),
            p.goal.format_display(),
            when(p.deadline_unix, now)
        ),
        MilestoneOutcome::Funded => format!(
            "Goal reached. {} paid out so far, {} held by the network for the later stages.",
            snap.show(p.released),
            snap.show(p.held)
        ),
        MilestoneOutcome::Refunded => String::from(
            "The goal wasn't reached by the deadline, so every backer got their money back.",
        ),
        MilestoneOutcome::Vetoed => {
            String::from("Its backers stopped it. What wasn't paid out yet went back to them.")
        }
        MilestoneOutcome::Completed => String::from("Every stage has been paid."),
    }
}

/// One stage's state: paid, due on a date, or cancelled.
pub(super) fn stage_state(
    p: &MilestonePledgeView,
    t: &TrancheView,
    index: usize,
    now: u64,
) -> String {
    if t.released {
        return String::from("Paid");
    }
    match p.outcome {
        MilestoneOutcome::Vetoed | MilestoneOutcome::Refunded => String::from("Cancelled"),
        _ if index == 0 => String::from("When the goal is reached"),
        _ => format!(
            "Due {} ({})",
            utc_date_string(t.unlock_unix),
            when(t.unlock_unix, now)
        ),
    }
}

/// Whether some stage is still to be paid, so a veto would change something.
fn unpaid(p: &MilestonePledgeView) -> bool {
    p.tranches.iter().any(|t| !t.released)
}

pub(super) fn staged(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    now: u64,
) -> Option<Review> {
    let mut review = None;
    let m = snap.milestones.of((snap.address, snap.network));
    widgets::group_header(ui, pal, "Pledges paid in stages");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        // Said plainly, so nobody wonders why a pledge they backed elsewhere isn't here.
        widgets::note(
            ui,
            pal,
            "These pay the receiver in stages, and backers who pledged more than half can stop the stages not yet paid. The network doesn't list them, so this phone keeps the ones you start, back or look up.",
        );
        paste_field(
            ui,
            pal,
            "Look one up",
            &mut st.staged.lookup,
            "The pledge ID someone shared",
            PasteField::StagedLookup,
            &mut st.paste,
        );
        let id = parse_id(&st.staged.lookup, "id").ok();
        let missing = if st.staged.lookup.trim().is_empty() {
            Some("Enter a pledge ID")
        } else if id.is_none() {
            Some("A pledge ID is 64 letters and digits")
        } else {
            None
        };
        // Looking up signs nothing: no review.
        if widgets::secondary(ui, pal, missing.unwrap_or("Look up")).clicked() && missing.is_none() {
            ctrl.send(Command::Milestones(MilestoneCommand::Lookup(
                st.staged.lookup.trim().to_owned(),
            )));
            st.staged.lookup.clear();
        }
        if let Some(e) = &m.error {
            widgets::error(ui, pal, &format!("Couldn't reach the network, so some of this may be out of date: {e}"));
        }
        if let Some(id) = m.latest {
            copy_line(ui, pal, "Share this ID with backers", &id.to_hex());
        }
        if m.pledges.is_empty() && m.gone.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Pledge,
                if m.loaded { "None yet" } else { "Loading…" },
                "Start one above with \"In stages\", or look one up by its ID.",
            );
        }
        if !m.gone.is_empty() {
            widgets::note(
                ui,
                pal,
                &format!(
                    "{} you followed finished more than a month ago, so the network no longer has {}.",
                    if m.gone.len() == 1 { "One pledge" } else { "Some pledges" },
                    if m.gone.len() == 1 { "it" } else { "them" },
                ),
            );
            ui.horizontal_wrapped(|ui| {
                for id in &m.gone {
                    let label = format!("Remove {}…", &id.to_hex()[..8]);
                    if widgets::pill(ui, pal, &label).clicked() {
                        ctrl.send(Command::Milestones(MilestoneCommand::Forget(*id)));
                    }
                }
            });
        }
    });
    for p in &m.pledges {
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if let Some(r) = pledge(ui, pal, snap, ctrl, st, p, now) {
                review = Some(r);
            }
        });
    }
    review
}

fn pledge(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    p: &MilestonePledgeView,
    now: u64,
) -> Option<Review> {
    let mut review = None;
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(&p.title).strong().color(pal.text));
        if p.creator == snap.address {
            ui.label(RichText::new("yours").size(CAPTION).color(pal.primary));
        }
        if !p.my_pledge.is_zero() {
            ui.label(
                RichText::new("you backed it")
                    .size(CAPTION)
                    .color(pal.primary),
            );
        }
    });
    if p.outcome == MilestoneOutcome::Open {
        let progress = if p.goal.is_zero() {
            0.0
        } else {
            (p.pledged.bits() as f64 / p.goal.bits() as f64).min(1.0) as f32
        };
        let words = format!(
            "{} pledged of {}",
            snap.show(p.pledged),
            p.goal.format_display()
        );
        widgets::meter(ui, progress, pal.primary, &words);
    }
    ui.add(
        egui::Label::new(
            RichText::new(status(p, snap, now))
                .size(SUBHEAD)
                .color(pal.text_muted),
        )
        .wrap(),
    );
    for (i, t) in p.tranches.iter().enumerate() {
        widgets::kv(
            ui,
            pal,
            &format!(
                "Stage {} · {} · {}",
                i + 1,
                percent(t.share_bps),
                snap.show(t.amount)
            ),
            stage_state(p, t, i, now),
        );
    }
    if p.outcome == MilestoneOutcome::Funded {
        veto_meter(ui, pal, snap, p);
    }
    if !p.my_owed.is_zero() {
        widgets::ok_line(
            ui,
            pal,
            &format!(
                "{} is on its way back to you. The network pays it by itself: there's nothing to do.",
                snap.show(p.my_owed)
            ),
        );
    }
    ui.horizontal_wrapped(|ui| {
        if p.outcome == MilestoneOutcome::Open
            && now < p.deadline_unix
            && widgets::pill(ui, pal, "Back this").clicked()
        {
            st.join_id = p.id.to_hex();
        }
        if widgets::pill(ui, pal, "Copy ID").clicked() {
            ui.ctx().copy_text(p.id.to_hex());
        }
        if p.outcome == MilestoneOutcome::Funded && !p.my_pledge.is_zero() && unpaid(p) {
            if !p.my_veto && widgets::pill(ui, pal, "Veto").clicked() {
                review = Some(veto_review(snap, p, false));
            }
            if p.my_veto && widgets::pill(ui, pal, "Withdraw my veto").clicked() {
                review = Some(veto_review(snap, p, true));
            }
        }
        // Not offered while this wallet has money in a live pledge: losing sight of it would
        // also lose the veto (error prevention).
        let at_stake = !p.my_pledge.is_zero()
            && matches!(p.outcome, MilestoneOutcome::Open | MilestoneOutcome::Funded);
        if !at_stake && widgets::pill(ui, pal, "Remove").clicked() {
            ctrl.send(Command::Milestones(MilestoneCommand::Forget(p.id)));
        }
    });
    review
}

/// How much of the pot has vetoed, against the line it must cross. Shown with words as well
/// as the bar, so it never relies on colour alone.
fn veto_meter(ui: &mut Ui, pal: &Palette, snap: &Snapshot, p: &MilestonePledgeView) {
    let share = if p.pledged.is_zero() {
        0.0
    } else {
        (p.veto_weight.bits() as f64 / p.pledged.bits() as f64).min(1.0) as f32
    };
    widgets::label(ui, pal, "Backers who want to stop it");
    let words = format!(
        "{} of {} wants to stop it",
        snap.show(p.veto_weight),
        snap.show(p.pledged)
    );
    widgets::meter(ui, share, pal.warning, &words);
    let backers = match p.vetoes {
        1 => String::from("1 backer"),
        n => format!("{n} backers"),
    };
    widgets::note(
        ui,
        pal,
        &format!(
            "{backers} with {} of {}. It stops at more than {}.",
            snap.show(p.veto_weight),
            snap.show(p.pledged),
            snap.show(p.veto_needs_more_than())
        ),
    );
    if !p.my_pledge.is_zero() {
        let mine = if p.my_veto {
            "Your veto stands."
        } else {
            "You haven't vetoed."
        };
        widgets::note(
            ui,
            pal,
            &format!(
                "You pledged {}. {mine} If it's stopped now, you get back {}.",
                snap.show(p.my_pledge),
                snap.show(p.my_veto_refund)
            ),
        );
    }
}

/// The review for a veto or for withdrawing one.
pub(super) fn veto_review(snap: &Snapshot, p: &MilestonePledgeView, withdraw: bool) -> Review {
    let cmd = Command::Milestones(MilestoneCommand::Veto { id: p.id, withdraw });
    let common = |r: Review| {
        r.line("Pledge", p.title.clone())
            .line("You pledged", snap.show(p.my_pledge))
            .line(
                "Against it so far",
                format!("{} of {}", snap.show(p.veto_weight), snap.show(p.pledged)),
            )
            .line("Stops at more than", snap.show(p.veto_needs_more_than()))
            .line("Network fee", snap.show(fee()))
    };
    if withdraw {
        return common(
            Review::new("You're withdrawing your veto", "Withdraw", cmd)
                .summary("Your pledge no longer counts towards stopping the stages not yet paid.")
                .detail("You can veto again later, as long as the pledge is still paying out."),
        );
    }
    let passes = u128::from(p.veto_weight.bits()) + u128::from(p.my_pledge.bits());
    let passes = 2 * passes > u128::from(p.pledged.bits());
    let r = common(
        Review::new("You're vetoing the stages not yet paid", "Veto", cmd)
            .summary("Your pledge counts towards stopping the stages not yet paid.")
            .detail(format!(
                "If it's stopped, {} goes back to the backers, {} of it to you.",
                snap.show(p.veto_refund),
                snap.show(p.my_veto_refund)
            )),
    )
    .warn("Stages already paid stay paid.");
    if passes {
        // Loss aversion: say plainly when this tap is the one that ends it for good.
        r.warn("Your veto is enough to stop it now. The stages not yet paid are cancelled at once, and that can't be undone.")
    } else {
        r.warn("You can withdraw your veto until enough backers have vetoed. Once it passes, it can't be undone.")
    }
}

/// Whether the amount a backer is about to add to `p` is all it takes to reach the goal.
pub(super) fn funds_it(p: &MilestonePledgeView, amount: Amount) -> bool {
    p.pledged.saturating_add(amount) >= p.goal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Appearance;
    use crate::core::demo::demo_snapshot;

    #[test]
    fn stages_and_standing_read_in_plain_words() {
        let snap = demo_snapshot(Appearance::Light);
        let now = crate::core::now_secs();
        let bridge = &snap.milestones.pledges[0];
        assert_eq!(stage_state(bridge, &bridge.tranches[0], 0, now), "Paid");
        assert!(stage_state(bridge, &bridge.tranches[1], 1, now).starts_with("Due "));
        assert!(status(bridge, &snap, now).starts_with("Goal reached."));
        let mut stopped = bridge.clone();
        stopped.outcome = MilestoneOutcome::Vetoed;
        assert_eq!(
            stage_state(&stopped, &stopped.tranches[2], 2, now),
            "Cancelled"
        );
        for p in &snap.milestones.pledges {
            let s = status(p, &snap, now);
            assert!(!s.to_lowercase().contains("tranche"), "{s}");
        }
    }

    #[test]
    fn a_veto_that_would_pass_says_so() {
        let snap = demo_snapshot(Appearance::Light);
        let mut p = snap.milestones.pledges[0].clone();
        let calm = veto_review(&snap, &p, false);
        assert!(
            calm.warnings
                .iter()
                .any(|w| w.contains("withdraw your veto"))
        );
        p.my_pledge = p.pledged;
        let final_ = veto_review(&snap, &p, false);
        assert!(
            final_
                .warnings
                .iter()
                .any(|w| w.contains("enough to stop it now"))
        );
        assert!(funds_it(
            &snap.milestones.pledges[1],
            snap.milestones.pledges[1].goal
        ));
    }
}
