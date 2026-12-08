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

//! Together: pledges paid in stages (`xcr_wallet::milestone_pledges`). The ones this wallet
//! follows, with each stage paid or due and how close its backers are to stopping the rest;
//! looking one up by ID; vetoing, or withdrawing a veto, through the review dialog; and the
//! review for backing one. Starting one is the "In stages" choice of Group pledges
//! ([`stages_form`]).
//!
//! The network keeps no list of these and the wallet's Together book doesn't either, so the
//! app remembers the IDs this wallet started, backed or looked up and reads each by its ID.

use std::time::Instant;

use eframe::egui;
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::history::utc_date_string;
use xcr_ui::{Icon, TextField, TextRole, Tone, space};
use xcr_wallet::community::parse_id;
use xcr_wallet::milestone_pledges::{MilestoneOutcome, MilestonePledgeView, TrancheView};

use crate::backend::milestones::{MilestoneCommand, percent};
use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::together_tab::when;

pub mod stages_form;

#[cfg(test)]
mod tests;

fn fee() -> Amount {
    Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS)
}

/// What the staged part of Together keeps between frames.
#[derive(Default)]
pub struct StagedUi {
    pub(crate) lookup: String,
    /// "Start one" pays out in stages rather than all at once.
    pub(crate) in_stages: bool,
    pub(crate) stages: Vec<stages_form::StageRow>,
    pub(crate) last_refresh: Option<(Instant, ActiveNetworkMode)>,
}

fn send(cx: &Cx, c: MilestoneCommand) {
    let _ = cx.host.cmd_tx.send(UserCommand::Milestones(c));
}

/// Where a pledge stands, in plain words.
pub(crate) fn status(p: &MilestonePledgeView, snap: &UiSnapshot, now: u64) -> String {
    match p.outcome {
        MilestoneOutcome::Open if now >= p.deadline_unix => {
            String::from("The deadline passed short of the goal. Every backer is being paid back.")
        }
        MilestoneOutcome::Open => format!(
            "{} of {} · Ends {}",
            snap.display_amount(p.pledged),
            p.goal.format_display(),
            when(p.deadline_unix, now)
        ),
        MilestoneOutcome::Funded => format!(
            "Goal reached. {} paid out so far, {} held by the network for the later stages.",
            snap.display_amount(p.released),
            snap.display_amount(p.held)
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
pub(crate) fn stage_state(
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

/// The "Pledges paid in stages" card. `join_id` is Group pledges' "Back one" box, which
/// "Back this" fills.
pub fn card(ui: &mut egui::Ui, cx: &Cx, st: &mut StagedUi, join_id: &mut String, now: u64) {
    let snap = cx.snap;
    let m = &snap.milestones;
    kit::card(ui, &cx.th, "Pledges paid in stages", |ui| {
        // Said plainly, so nobody wonders why a pledge they backed elsewhere isn't here.
        kit::para(
            ui,
            &cx.th,
            "These pay the receiver in stages, and backers who pledged more than half can stop the stages not yet paid. The network doesn't list them, so this computer keeps the ones you start, back or look up.",
        );
        ui.add_space(space::XS);
        ui.horizontal(|ui| {
            // Room for the button's longest words ("Enter a pledge ID"), so it never runs
            // past the card's edge.
            let w = (ui.available_width() - 190.0).max(160.0);
            ui.allocate_ui(egui::vec2(w, 0.0), |ui| {
                TextField::new("Look one up", &mut st.lookup)
                    .hint("The pledge ID someone shared")
                    .mono()
                    .show(ui, &cx.th);
            });
            let id = parse_id(&st.lookup, "id").ok();
            let missing = if st.lookup.trim().is_empty() {
                Some("Enter a pledge ID")
            } else if id.is_none() {
                Some("Check the pledge ID")
            } else {
                None
            };
            ui.vertical(|ui| {
                ui.add_space(18.0);
                // Looking up signs nothing: no review.
                let b = xcr_ui::Button::secondary("Look up")
                    .icon(Icon::Search)
                    .blocked(missing)
                    .compact()
                    .show(ui, &cx.th);
                if b.clicked() && missing.is_none() {
                    send(cx, MilestoneCommand::Lookup(st.lookup.trim().to_owned()));
                    st.lookup.clear();
                }
                if missing.is_some() && !st.lookup.trim().is_empty() {
                    ui.label(
                        TextRole::Caption
                            .text("A pledge ID is 64 letters and digits")
                            .color(cx.th.pal.text_muted),
                    );
                }
            });
        });
        if let Some(e) = &m.error {
            kit::status_line(
                ui,
                &cx.th,
                Tone::Danger,
                Icon::Warning,
                &format!("Couldn't reach the network, so some of this may be out of date: {e}"),
            );
        }
        if let Some(id) = m.latest {
            kit::copy_field(ui, &cx.th, "Share this ID with backers", &id.to_hex(), true);
        }
        if m.pledges.is_empty() && m.gone.is_empty() {
            kit::note(
                ui,
                &cx.th,
                if m.loaded {
                    "None yet. Start one under Group pledges with \"In stages\", or look one up by its ID."
                } else {
                    "Loading…"
                },
            );
        }
        if !m.gone.is_empty() {
            kit::note(
                ui,
                &cx.th,
                &format!(
                    "{} you followed finished more than a month ago, so the network no longer has {}.",
                    if m.gone.len() == 1 {
                        "One pledge"
                    } else {
                        "Some pledges"
                    },
                    if m.gone.len() == 1 { "it" } else { "them" },
                ),
            );
            kit::button_row(ui, |ui| {
                for id in &m.gone {
                    let label = format!("Remove {}…", &id.to_hex()[..8]);
                    if kit::tertiary(ui, &cx.th, &label).clicked() {
                        send(cx, MilestoneCommand::Forget(*id));
                    }
                }
            });
        }
        for p in &m.pledges {
            ui.add_space(space::XS);
            cx.th.pal.well().show(ui, |ui| {
                ui.set_width(ui.available_width());
                pledge(ui, cx, p, join_id, now);
            });
        }
    });
}

fn pledge(ui: &mut egui::Ui, cx: &Cx, p: &MilestonePledgeView, join_id: &mut String, now: u64) {
    let snap = cx.snap;
    let pal = &cx.th.pal;
    ui.horizontal_wrapped(|ui| {
        ui.label(TextRole::Body.text(&p.title).strong().color(pal.text));
        if p.creator == snap.account_address {
            ui.label(TextRole::Caption.text("yours").color(pal.primary));
        }
        if !p.my_pledge.is_zero() {
            ui.label(TextRole::Caption.text("you backed it").color(pal.primary));
        }
    });
    if p.outcome == MilestoneOutcome::Open {
        let progress = if p.goal.is_zero() {
            0.0
        } else {
            (p.pledged.bits() as f64 / p.goal.bits() as f64).min(1.0) as f32
        };
        kit::progress(ui, &cx.th, progress, &status(p, snap, now), Tone::Info);
    } else {
        kit::para(ui, &cx.th, &status(p, snap, now));
    }
    for (i, t) in p.tranches.iter().enumerate() {
        kit::kv(
            ui,
            &cx.th,
            &format!(
                "Stage {} · {} · {}",
                i + 1,
                percent(t.share_bps),
                snap.display_amount(t.amount)
            ),
            &stage_state(p, t, i, now),
        );
    }
    if p.outcome == MilestoneOutcome::Funded {
        veto_meter(ui, cx, p);
    }
    if !p.my_owed.is_zero() {
        kit::status_line(
            ui,
            &cx.th,
            Tone::Success,
            Icon::Confirmed,
            &format!(
                "{} is on its way back to you. The network pays it by itself: there's nothing to do.",
                snap.display_amount(p.my_owed)
            ),
        );
    }
    kit::button_row(ui, |ui| {
        if p.outcome == MilestoneOutcome::Open
            && now < p.deadline_unix
            && kit::secondary(ui, &cx.th, Icon::Pledge, "Back this")
                .on_hover_text("Puts its ID in \"Back one\" above")
                .clicked()
        {
            *join_id = p.id.to_hex();
        }
        if kit::tertiary(ui, &cx.th, "Copy ID").clicked() {
            ui.ctx().copy_text(p.id.to_hex());
        }
        if p.outcome == MilestoneOutcome::Funded && !p.my_pledge.is_zero() && unpaid(p) {
            if !p.my_veto && kit::secondary(ui, &cx.th, Icon::Cancelled, "Veto").clicked() {
                review::request(ui.ctx(), veto_review(snap, p, false));
            }
            if p.my_veto && kit::secondary(ui, &cx.th, Icon::Undo, "Withdraw my veto").clicked() {
                review::request(ui.ctx(), veto_review(snap, p, true));
            }
        }
        // Not offered while this wallet has money in a live pledge: losing sight of it would
        // also lose the veto (error prevention).
        let at_stake = !p.my_pledge.is_zero()
            && matches!(p.outcome, MilestoneOutcome::Open | MilestoneOutcome::Funded);
        if !at_stake && kit::tertiary(ui, &cx.th, "Remove").clicked() {
            send(cx, MilestoneCommand::Forget(p.id));
        }
    });
}

/// How much of the pot has vetoed, against the line it must cross. Shown with words as well
/// as the bar, so it never relies on colour alone.
fn veto_meter(ui: &mut egui::Ui, cx: &Cx, p: &MilestonePledgeView) {
    let snap = cx.snap;
    let share = if p.pledged.is_zero() {
        0.0
    } else {
        (p.veto_weight.bits() as f64 / p.pledged.bits() as f64).min(1.0) as f32
    };
    let backers = match p.vetoes {
        1 => String::from("1 backer"),
        n => format!("{n} backers"),
    };
    kit::subheading(ui, &cx.th, "Backers who want to stop it");
    kit::progress(
        ui,
        &cx.th,
        share,
        &format!(
            "{backers} with {} of {}. It stops at more than {}.",
            snap.display_amount(p.veto_weight),
            snap.display_amount(p.pledged),
            snap.display_amount(p.veto_needs_more_than())
        ),
        Tone::Warning,
    );
    if !p.my_pledge.is_zero() {
        let mine = if p.my_veto {
            "Your veto stands."
        } else {
            "You haven't vetoed."
        };
        kit::note(
            ui,
            &cx.th,
            &format!(
                "You pledged {}. {mine} If it's stopped now, you get back {}.",
                snap.display_amount(p.my_pledge),
                snap.display_amount(p.my_veto_refund)
            ),
        );
    }
}

/// The review for a veto or for withdrawing one.
pub(crate) fn veto_review(snap: &UiSnapshot, p: &MilestonePledgeView, withdraw: bool) -> Review {
    let cmd = UserCommand::Milestones(MilestoneCommand::Veto { id: p.id, withdraw });
    let common = |r: Review| {
        r.line("Pledge", p.title.clone())
            .line("You pledged", snap.display_amount(p.my_pledge))
            .line(
                "Against it so far",
                format!(
                    "{} of {}",
                    snap.display_amount(p.veto_weight),
                    snap.display_amount(p.pledged)
                ),
            )
            .line(
                "Stops at more than",
                snap.display_amount(p.veto_needs_more_than()),
            )
            .line("Network fee", snap.display_amount(fee()))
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
                snap.display_amount(p.veto_refund),
                snap.display_amount(p.my_veto_refund)
            )),
    )
    .warn("Stages already paid stay paid.");
    if passes {
        // Loss aversion: say plainly when this click is the one that ends it for good.
        r.warn("Your veto is enough to stop it now. The stages not yet paid are cancelled at once, and that can't be undone.")
    } else {
        r.warn("You can withdraw your veto until enough backers have vetoed. Once it passes, it can't be undone.")
    }
}

/// Whether the amount a backer is about to add to `p` is all it takes to reach the goal.
pub(crate) fn funds_it(p: &MilestonePledgeView, amount: Amount) -> bool {
    p.pledged.saturating_add(amount) >= p.goal
}

/// The pledge in stages this wallet follows with the ID typed in "Back one", if it is one.
pub fn followed<'a>(snap: &'a UiSnapshot, join_id: &str) -> Option<&'a MilestonePledgeView> {
    let id: Hash32 = parse_id(join_id, "id").ok()?;
    snap.milestones.pledge(&id)
}

/// The review for backing a pledge paid in stages: the ordinary join, with the stages and the
/// veto said plainly.
pub fn back_review(snap: &UiSnapshot, p: &MilestonePledgeView, amount: Amount, now: u64) -> Review {
    let cmd = UserCommand::Milestones(MilestoneCommand::Back { id: p.id, amount });
    let stages = p
        .tranches
        .iter()
        .map(|t| percent(t.share_bps))
        .collect::<Vec<_>>()
        .join(", ");
    let r = Review::new(
        "You're backing a pledge paid in stages",
        format!("Pledge {}", amount.format_display()),
        cmd,
    )
    .hero(format!("−{}", amount.format_display()))
    .line("Pledge", p.title.clone())
    .line(
        "So far",
        format!(
            "{} of {}",
            snap.display_amount(p.pledged),
            p.goal.format_display()
        ),
    )
    .line("Deadline", when(p.deadline_unix, now))
    .line("Paid out", format!("In {} stages: {stages}", p.tranches.len()))
    .line("Network fee", fee().format_display())
    .warn("Your money is held by the network. If the goal isn't reached by the deadline, it comes back to you. If it is, it's paid out in stages, and backers who pledged more than half of the pot can stop the stages not yet paid. You can't take it out early.");
    if funds_it(p, amount) {
        r.warn("This reaches the goal, so the first stage is paid to the receiver straight away, and the pledge takes no more money.")
    } else {
        r
    }
}
