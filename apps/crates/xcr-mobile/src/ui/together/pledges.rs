// SPDX-License-Identifier: Apache-2.0

//! Group pledges.

use egui::{RichText, Ui};
use xcr_cli::community::{GroupPledgeView, MAX_TITLE_BYTES, PledgeOutcome, parse_id};
use xcr_sdk::parse_decimal_xcr;

use super::{PasteField, State, copy_line, days_chip, paste_field, when, who};
use crate::core::controller::together::{MAX_DAYS, TogetherCommand};
use crate::core::{Command, Snapshot, fee};
use crate::ui::Review;
use crate::ui::theme::{CAPTION, Palette, SUBHEAD};
use crate::ui::widgets::{self, Tone};

pub(super) fn pledges(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    now: u64,
) -> Option<Review> {
    let mut review = None;
    let t = &snap.together;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Pool money towards a goal. It pays out only if the goal is reached by the deadline; otherwise everyone gets their money back. Nobody can stop it or send it anywhere else.",
    );

    widgets::group_header(ui, pal, "Back a pledge");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Pledge ID",
            &mut st.join_id,
            "64 characters, or tap one below",
            PasteField::JoinId,
            &mut st.paste,
        );
        let known = parse_id(&st.join_id, "id")
            .ok()
            .and_then(|id| t.pledges.iter().find(|p| p.id == id));
        if let Some(p) = known {
            widgets::kv(ui, pal, &p.title, format!("{} of {}", p.pledged.format_display(), p.goal.format_display()));
        }
        widgets::amount(ui, pal, "Amount", &mut st.join_amount, "XCR", None);
        let amount = parse_decimal_xcr(st.join_amount.trim()).filter(|a| !a.is_zero());
        let id = parse_id(&st.join_id, "id").ok();
        let open = known.is_none_or(|p| p.outcome == PledgeOutcome::Open);
        let missing = if id.is_none() {
            Some("Enter a pledge ID")
        } else if !open {
            Some("This pledge has closed")
        } else if amount.is_none() {
            Some("Enter an amount")
        } else {
            None
        };
        if widgets::primary(ui, pal, missing.unwrap_or("Pledge"), missing.is_none()).clicked()
            && let (Some(a), Some(id)) = (amount, id)
        {
            let cmd = Command::Together(TogetherCommand::JoinPledge { id, amount: a });
            let mut r = Review::new(
                "You're backing a group pledge",
                format!("Pledge {}", a.format_display()),
                cmd,
            )
            .hero(format!("−{}", a.format_display()));
            r = match known {
                Some(p) => r
                    .line("Pledge", p.title.clone())
                    .line("So far", format!("{} of {}", p.pledged.format_display(), p.goal.format_display()))
                    .line("Deadline", when(p.deadline_unix, now)),
                None => r.line("Pledge ID", st.join_id.trim().to_owned()),
            };
            review = Some(
                r.line("Network fee", fee().format_display())
                    .warn("Your money is held until the pledge closes: it goes to the receiver if the goal is reached, or comes back to you if not. You can't take it out early."),
            );
        }
    });

    widgets::group_header(ui, pal, "Start a pledge");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::field(ui, pal, "What it's for", &mut st.pledge_title, "e.g. New roof for the hall");
        paste_field(
            ui,
            pal,
            "Who receives it",
            &mut st.pledge_for,
            "@name or a registered address",
            PasteField::PledgeFor,
            &mut st.paste,
        );
        widgets::amount(ui, pal, "Goal", &mut st.pledge_goal, "XCR", None);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Deadline").size(SUBHEAD).color(pal.text_muted));
            days_chip(ui, pal, "pledge_days", &mut st.pledge_days, &[7, 14, 30, 60, MAX_DAYS]);
        });
        let title = st.pledge_title.trim().to_owned();
        let goal = parse_decimal_xcr(st.pledge_goal.trim()).filter(|a| !a.is_zero());
        let missing = if title.is_empty() {
            Some("Say what it's for")
        } else if title.len() > MAX_TITLE_BYTES {
            Some("Shorten the title")
        } else if st.pledge_for.trim().is_empty() {
            Some("Enter who receives it")
        } else if goal.is_none() {
            Some("Enter a goal")
        } else {
            None
        };
        if widgets::primary(ui, pal, missing.unwrap_or("Open the pledge"), missing.is_none())
            .clicked()
            && let Some(g) = goal
        {
            let cmd = Command::Together(TogetherCommand::CreatePledge {
                beneficiary: st.pledge_for.trim().to_owned(),
                title: title.clone(),
                goal: g,
                days: st.pledge_days,
            });
            let r = Review::new("You're opening a group pledge", "Open the pledge", cmd)
                .hero(format!("Goal {}", g.format_display()))
                .line("For", title);
            review = Some(
                who(r, "Pays", &st.pledge_for)
                    .line("Deadline", format!("in {} days", st.pledge_days))
                    .line("Cost to open", "Free")
                    .warn("If the goal is reached, everything pledged goes to the receiver. If not, every backer gets their money back. Once open, it can't be changed or cancelled."),
            );
        }
        if let Some(id) = t.latest_pledge {
            copy_line(ui, pal, "Share this ID with backers", &id.to_hex());
        }
    });

    widgets::group_header(ui, pal, "Pledges on this network");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if t.pledges.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Together,
                if t.loaded {
                    "No pledges yet"
                } else {
                    "Loading…"
                },
                "Group pledges anyone opens on this network show up here.",
            );
        }
        for (i, p) in t.pledges.iter().take(30).enumerate() {
            if i > 0 {
                ui.separator();
            }
            if let Some(r) = pledge_row(ui, pal, snap, p, st, now) {
                review = Some(r);
            }
        }
    });
    review
}

fn pledge_row(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    p: &GroupPledgeView,
    st: &mut State,
    now: u64,
) -> Option<Review> {
    let mut review = None;
    ui.horizontal(|ui| {
        ui.label(RichText::new(&p.title).strong().color(pal.text));
        if snap.together.is_mine(&p.id) {
            ui.label(RichText::new("yours").size(CAPTION).color(pal.primary));
        }
    });
    ui.add(
        egui::ProgressBar::new(p.progress())
            .desired_height(8.0)
            .fill(if p.pledged >= p.goal {
                pal.success
            } else {
                pal.primary
            }),
    );
    let status = match p.outcome {
        PledgeOutcome::Open if now >= p.deadline_unix => String::from("Deadline passed"),
        PledgeOutcome::Open => format!("Ends {}", when(p.deadline_unix, now)),
        o => o.label().to_owned(),
    };
    ui.label(
        RichText::new(format!(
            "{} of {} · {status}",
            snap.show(p.pledged),
            p.goal.format_display()
        ))
        .size(SUBHEAD)
        .color(pal.text_muted),
    );
    ui.horizontal_wrapped(|ui| {
        if p.outcome == PledgeOutcome::Open && widgets::pill(ui, pal, "Back this").clicked() {
            st.join_id = p.id.to_hex();
        }
        if widgets::pill(ui, pal, "Copy ID").clicked() {
            ui.ctx().copy_text(p.id.to_hex());
        }
        if p.can_close(now) && widgets::pill(ui, pal, "Close it").clicked() {
            let cmd = Command::Together(TogetherCommand::ClosePledge(p.id));
            review = Some(
                Review::new("You're closing a group pledge", "Close it", cmd)
                    .line("Pledge", p.title.clone())
                    .line(
                        "Pledged",
                        format!(
                            "{} of {}",
                            p.pledged.format_display(),
                            p.goal.format_display()
                        ),
                    )
                    .line("What happens", p.close_effect())
                    .line("Network fee", "None"),
            );
        }
    });
    review
}
