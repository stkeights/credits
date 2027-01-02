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

//! Heartbeat Legacy Split + 1-Tap Check-In + Executor Card + Finalized Gift Scanner, and the
//! Live Veto banner.

use egui::{RichText, Ui};
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::QrCode;
use xcr_ui::{Banner, Button, Card, Icon};
use xcr_wallet::inheritance::parse_legacy_recipient_specs;

use super::{LegacyRow, PasteField, State};
use crate::core::controller::safety::{EPOCHS_PER_DAY, SafetyCommand};
use crate::core::{Command, Controller, Snapshot, format_xcr_bits};
use crate::ui::Review;
use crate::ui::theme::{BODY, CAPTION, Palette};
use crate::ui::widgets::{self, Tone};

const INACTIVITY_DAY_CHOICES: [u64; 5] = [30, 90, 180, 365, 730];

const GRACE_DAY_CHOICES: [u64; 3] = [30, 60, 90];

/// Prominent Live Veto Banner shown whenever `claim_started_epoch.is_some()` and the policy has
/// not finalized yet. Returns a [`Review`] for the confirmation sheet so nothing signs on one tap.
pub fn live_veto_banner(ui: &mut Ui, pal: &Palette, snap: &Snapshot) -> Option<Review> {
    let st = &snap.legacy.status;
    let (Some(started), None) = (st.claim_started_epoch, st.finalized_epoch) else {
        return None;
    };
    let theme = widgets::th(ui, pal);
    let end_epoch = started.saturating_add(st.grace_epochs);
    let epochs_left = end_epoch.saturating_sub(st.active_epoch);
    // Time left to act, as time (DESIGN.md §1.5), and what cancelling costs: nothing.
    let detail = if epochs_left > 0 {
        format!(
            "If you're here, cancel it: it stops at once and has no network fee. You have about {} left to cancel it.",
            epochs_as_time(epochs_left)
        )
    } else {
        String::from("If you're here, cancel it now: it stops at once and has no network fee.")
    };
    let b = Banner::danger("Someone started a Legacy claim on your wallet")
        .icon(Icon::Security)
        .message(&detail)
        .action("Cancel Legacy Claim")
        .show(ui, &theme);
    if b.action_clicked && snap.busy.is_none() {
        return Some(cancel_claim_review());
    }
    None
}

fn cancel_claim_review() -> Review {
    Review::new(
        "Cancel Legacy claim",
        "Cancel Legacy Claim",
        Command::Safety(SafetyCommand::CancelLegacyClaim),
    )
    .summary("Stop the active Legacy claim immediately and keep your wallet active.")
    .line("Network fee", "Free")
}

/// Formats structured recipient rows into the canonical `<who>:<share>[:<note>]` spec parsed by
/// `parse_legacy_recipient_specs`.
pub(super) fn rows_to_spec(rows: &[LegacyRow]) -> String {
    rows.iter()
        .filter(|r| !r.who.trim().is_empty() || !r.share.trim().is_empty())
        .map(|r| {
            let who = r.who.trim();
            let share = r.share.trim().trim_end_matches('%');
            let note = r.note.trim();
            if note.is_empty() {
                format!("{who}:{share}")
            } else {
                format!("{who}:{share}:{note}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Splits a pasted `<who>:<share>[:<note>]` list (newline or `;` separated) into structured rows.
pub(super) fn parse_raw_into_rows(raw: &str) -> Vec<LegacyRow> {
    let mut rows = Vec::new();
    for entry in raw.split(['\n', ';']) {
        let line = entry.trim();
        if line.is_empty() {
            continue;
        }
        // Addresses may start with `address/private:` or `address:` which contain a colon.
        let (who, rest) = if let Some(prefix_end) = line
            .strip_prefix("address/private:")
            .map(|_| "address/private:".len())
            .or_else(|| line.strip_prefix("address:").map(|_| "address:".len()))
        {
            match line[prefix_end..].find(':') {
                Some(idx) => (&line[..prefix_end + idx], &line[prefix_end + idx + 1..]),
                None => (line, ""),
            }
        } else {
            match line.find(':') {
                Some(idx) => (&line[..idx], &line[idx + 1..]),
                None => (line, ""),
            }
        };
        let (share, note) = match rest.find(':') {
            Some(idx) => (&rest[..idx], &rest[idx + 1..]),
            None => (rest, ""),
        };
        rows.push(LegacyRow {
            who: who.trim().to_owned(),
            share: share.trim().trim_end_matches('%').to_owned(),
            note: note.trim().to_owned(),
        });
    }
    if rows.is_empty() {
        rows.push(LegacyRow::default());
    }
    rows
}

pub(super) fn legacy_split(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let busy = snap.busy.is_some();
    let ls = &snap.legacy.status;
    let mut review = None;

    if st.legacy_rows.is_empty() {
        st.legacy_rows.push(LegacyRow::default());
    }

    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Nobody is told while you're alive. The people in your Legacy plan can't see it or find out about it. Someone you name by @handle or private address can get a private message from you, which opens only once the plan has been carried out.",
    );

    let _ = Card::new()
        .title("Heartbeat & Legacy status")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            if ls.has_policy {
                let now = ls.active_epoch.max(snap.epoch);
                widgets::ok_line(
                    ui,
                    pal,
                    &format!("Active plan · {}", people(ls.recipient_count)),
                );
                widgets::kv(
                    ui,
                    pal,
                    "Inactivity window",
                    epochs_as_time(ls.inactivity_epochs),
                );
                widgets::kv(
                    ui,
                    pal,
                    "Live-veto grace",
                    epochs_as_time(ls.grace_epochs),
                );
                if let Some(when) = epochs_ago(ls.last_active_epoch, now) {
                    widgets::kv(ui, pal, "Last active", when);
                }
                if let Some(when) = ls.finalized_epoch.and_then(|fin| epochs_ago(fin, now)) {
                    widgets::kv(ui, pal, "Carried out", when);
                }
            } else if snap.legacy.synced {
                widgets::note(ui, pal, "No Heartbeat Legacy Split plan is set on this network.");
            } else {
                widgets::note(ui, pal, "Connect to the network to see your plan.");
            }

            if ls.claim_started_epoch.is_some() && ls.finalized_epoch.is_none() {
                let veto = Button::destructive_confirm("Cancel Legacy Claim")
                    .icon(Icon::Security)
                    .blocked(busy.then_some("Please wait…"))
                    .full_width()
                    .show(ui, &theme);
                if veto.clicked() {
                    review = Some(cancel_claim_review());
                }
            }

            let ping = Button::secondary("Heartbeat Check-In")
                .icon(Icon::Confirmed)
                .blocked(busy.then_some("Please wait…"))
                .full_width()
                .show(ui, &theme);
            if ping.clicked() {
                review = Some(
                    Review::new(
                        "Heartbeat check-in",
                        "Send check-in",
                        Command::Safety(SafetyCommand::ProofOfLife),
                    )
                    .summary("Reset your Legacy inactivity timer to today.")
                    .line("Network fee", "Free"),
                );
            }
            widgets::note(
                ui,
                pal,
                "Any normal send or Vault deposit refreshes your liveness automatically. Tap Heartbeat Check-In any time for a zero-fee signed check-in.",
            );

            if ls.has_policy && ls.finalized_epoch.is_none() {
                let clr = Button::destructive("Clear Plan")
                    .blocked(busy.then_some("Please wait…"))
                    .full_width()
                    .show(ui, &theme);
                if clr.clicked() {
                    let fee_str = format_xcr_bits(MIN_BASE_FEE_BITS, false);
                    review = Some(
                        Review::new(
                            "Clear Legacy plan",
                            "Clear Plan",
                            Command::Safety(SafetyCommand::ClearLegacyPolicy),
                        )
                        .summary("Remove your active Heartbeat Legacy Split plan from this network.")
                        .warn("Once cleared, no recipients will inherit through this plan until you save a new one.")
                        .line("Network fee", fee_str),
                    );
                }
            }
        });

    let _ = Card::new()
        .title("Set up Heartbeat Legacy Split")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Add each person and their share so the shares add up to 100%. Use their @handle or private address if you want to leave a private note.",
            );

            let mut remove_idx = None;
            let row_count = st.legacy_rows.len();
            for (idx, row) in st.legacy_rows.iter_mut().enumerate() {
                ui.push_id(("legacy-row", idx), |ui| {
                    if idx > 0 {
                        widgets::row_divider(ui, pal, 0.0);
                    }
                    ui.horizontal(|ui| {
                        widgets::label(ui, pal, &format!("Person {}", idx + 1));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if row_count > 1 && widgets::pill(ui, pal, "Remove").clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                    });
                    let (_, pasted) = widgets::field_with_action(
                        ui,
                        pal,
                        "Recipient (@handle or address)",
                        &mut row.who,
                        "@alex.xcr or address/private:…",
                        Some("Paste"),
                    );
                    if pasted {
                        st.paste = Some(PasteField::LegacyRowWho(idx));
                    }
                    widgets::field(ui, pal, "Share (%)", &mut row.share, "e.g. 50");
                    widgets::field(
                        ui,
                        pal,
                        "Private note (optional)",
                        &mut row.note,
                        "Opens only once the plan is carried out",
                    );
                });
            }
            if let Some(i) = remove_idx {
                st.legacy_rows.remove(i);
            }

            ui.horizontal_wrapped(|ui| {
                if widgets::pill_icon(ui, pal, Icon::Add, "Add person").clicked() {
                    st.legacy_rows.push(LegacyRow::default());
                }
                let raw_label = if st.legacy_raw_open {
                    "Hide raw list"
                } else {
                    "Paste a list instead"
                };
                if widgets::pill(ui, pal, raw_label).clicked() {
                    st.legacy_raw_open = !st.legacy_raw_open;
                    if st.legacy_raw_open && st.legacy_specs.trim().is_empty() {
                        st.legacy_specs = rows_to_spec(&st.legacy_rows);
                    }
                }
            });

            if st.legacy_raw_open {
                pal.well().show(ui, |ui| {
                    let resp = ui.add(
                        egui::TextEdit::multiline(&mut st.legacy_specs)
                            .frame(false)
                            .font(xcr_ui::mono(13.5))
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .hint_text("@alex.xcr:60:Private note\n@maya.xcr:40"),
                    );
                    if resp.changed() {
                        st.legacy_rows = parse_raw_into_rows(&st.legacy_specs);
                    }
                });
                ui.horizontal(|ui| {
                    if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
                        st.paste = Some(PasteField::LegacySpecs);
                    }
                    if !st.legacy_specs.is_empty() && widgets::pill(ui, pal, "Clear").clicked() {
                        st.legacy_specs.clear();
                        st.legacy_rows = vec![LegacyRow::default()];
                    }
                });
            }

            let compiled_spec = rows_to_spec(&st.legacy_rows);
            let sum_pct: f64 = st
                .legacy_rows
                .iter()
                .filter_map(|r| r.share.trim().trim_end_matches('%').parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v > 0.0)
                .sum();
            let bar_frac = (sum_pct / 100.0).clamp(0.0, 1.0) as f32;
            let bar_tone = if (sum_pct - 100.0).abs() < 0.005 {
                xcr_ui::Tone::Success
            } else if sum_pct > 100.0 {
                xcr_ui::Tone::Danger
            } else {
                xcr_ui::Tone::Info
            };
            let _ = xcr_ui::ProgressBar::new(bar_frac, &format!("{sum_pct:.0}% of 100% allocated"))
                .tone(bar_tone)
                .show_label(true)
                .show(ui, &theme);

            let parsed_specs = if compiled_spec.trim().is_empty() {
                None
            } else {
                Some(parse_legacy_recipient_specs(&compiled_spec))
            };
            if let Some(res) = &parsed_specs {
                match res {
                    Ok(specs) => widgets::ok_line(
                        ui,
                        pal,
                        &format!("{} · 100.00% allocated", people(specs.len() as u64)),
                    ),
                    Err(err) => widgets::error(ui, pal, err),
                }
            }

            widgets::label(ui, pal, "Inactivity window before grace starts");
            ui.horizontal_wrapped(|ui| {
                for d in INACTIVITY_DAY_CHOICES {
                    let lbl = match d {
                        365 => String::from("1 year (365d)"),
                        730 => String::from("2 years (730d)"),
                        _ => format!("{d} days"),
                    };
                    if widgets::chip(ui, pal, &lbl, st.legacy_inactivity_days == d).clicked() {
                        st.legacy_inactivity_days = d;
                    }
                }
            });

            widgets::label(ui, pal, "Live-veto grace period");
            ui.horizontal_wrapped(|ui| {
                for d in GRACE_DAY_CHOICES {
                    if widgets::chip(ui, pal, &format!("{d} days"), st.legacy_grace_days == d)
                        .clicked()
                    {
                        st.legacy_grace_days = d;
                    }
                }
            });

            let fee_amt = Amount::from_bits(MIN_BASE_FEE_BITS);
            let specs_ok = matches!(parsed_specs, Some(Ok(_)));
            let has_fee = snap.available() >= fee_amt;
            let (label, can) = if !specs_ok {
                ("Enter recipients adding up to 100%", false)
            } else if !has_fee {
                ("Need a small XCR balance for network fee", false)
            } else if busy {
                ("Please wait…", false)
            } else {
                ("Save Legacy Split Plan", true)
            };
            if widgets::primary(ui, pal, label, can).clicked()
                && let Some(Ok(specs)) = &parsed_specs
            {
                let fee_str = format_xcr_bits(fee_amt.bits(), false);
                let count_words = people(specs.len() as u64);
                review = Some(
                    Review::new(
                        "Save Legacy plan",
                        "Save Legacy Split Plan",
                        Command::Safety(SafetyCommand::SaveLegacyPolicy {
                            recipients_spec: compiled_spec,
                            inactivity_days: st.legacy_inactivity_days,
                            grace_days: st.legacy_grace_days,
                        }),
                    )
                    .summary(format!(
                        "Save a Heartbeat Legacy Split plan for {count_words} (100% allocated)."
                    ))
                    .detail("Nobody is informed while you are active. You can cancel or update this plan at any time.")
                    .line("Recipients", count_words)
                    .line("Inactivity window", format!("{} days", st.legacy_inactivity_days))
                    .line("Live-veto grace", format!("{} days", st.legacy_grace_days))
                    .line("Network fee", fee_str),
                );
            }
        });

    let _ = Card::new()
        .title("Executor card")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "A key for the person who carries out your plan. It can't spend anything: once your Legacy plan has been carried out, it only moves this wallet's private balance into the plan's shares. It can see your private balance, so give it only to someone you trust.",
            );
            match &snap.legacy.executor_card {
                None => {
                    if Button::secondary("Export executor card")
                        .icon(Icon::Phrase)
                        .full_width()
                        .show(ui, &theme)
                        .clicked()
                    {
                        ctrl.send(Command::Safety(SafetyCommand::ExportExecutorCard));
                    }
                }
                Some((owner, uri)) => {
                    widgets::kv(
                        ui,
                        pal,
                        "For wallet",
                        RichText::new(owner.short_hex()).monospace().color(pal.text),
                    );
                    let preview: String = uri.chars().take(44).collect();
                    ui.label(
                        RichText::new(format!("{preview}…"))
                            .size(CAPTION)
                            .monospace()
                            .color(pal.text),
                    );
                    ui.horizontal_wrapped(|ui| {
                        if widgets::pill_icon(ui, pal, Icon::Copy, "Copy executor card").clicked() {
                            ui.ctx().copy_text(uri.clone());
                        }
                        let qr_label = if st.show_executor_qr {
                            "Hide QR"
                        } else {
                            "Show QR"
                        };
                        if widgets::pill(ui, pal, qr_label).clicked() {
                            st.show_executor_qr = !st.show_executor_qr;
                        }
                        if widgets::pill(ui, pal, "Hide").clicked() {
                            st.show_executor_qr = false;
                            ctrl.send(Command::Safety(SafetyCommand::DismissExecutorCard));
                        }
                    });
                    if st.show_executor_qr {
                        let code = QrCode::encode_str(uri).ok();
                        widgets::qr(ui, code.as_ref(), 200.0, pal.border);
                    }
                }
            }
        });

    let _ = Card::new()
        .title("Finalized Legacy gifts")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Looks for Legacy plans that have been carried out and left you a share, shows any message left for you, and claims your share into your wallet.",
            );
            let scan_btn = Button::secondary("Check Finalized Legacy Gifts")
                .icon(Icon::Refresh)
                .blocked(busy.then_some("Please wait…"))
                .full_width()
                .show(ui, &theme);
            if scan_btn.clicked() {
                ctrl.send(Command::Safety(SafetyCommand::CheckFinalizedLegacyGifts));
            }
            if snap.legacy.scanned && snap.legacy.finalized_gifts.is_empty() {
                widgets::note(ui, pal, "No finalized Legacy gifts found for this wallet.");
            }
            for gift in &snap.legacy.finalized_gifts {
                if gift.finalized_epoch == 0 {
                    continue;
                }
                widgets::row_divider(ui, pal, 0.0);
                let share_str = format!("{}.{:02}%", gift.share_bps / 100, gift.share_bps % 100);
                widgets::kv(
                    ui,
                    pal,
                    &format!("From {}", gift.deceased_owner.short_hex()),
                    match epochs_ago(gift.finalized_epoch, snap.epoch) {
                        Some(when) => format!("{share_str} · carried out {when}"),
                        None => share_str,
                    },
                );
                if gift.claimed && !gift.claimed_amount.is_zero() {
                    widgets::ok_line(
                        ui,
                        pal,
                        &format!("Claimed {}", snap.show(gift.claimed_amount)),
                    );
                }
                if !gift.personal_note.is_empty() {
                    pal.well().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("Personal message")
                                .size(CAPTION)
                                .color(pal.text_muted),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(&gift.personal_note)
                                    .size(BODY)
                                    .color(pal.text),
                            )
                            .wrap(),
                        );
                    });
                }
            }
        });
    review
}

/// How many people a plan names, as words: "1 person", "3 people" (desktop's Legacy plan card
/// says the same).
fn people(n: impl Into<u64>) -> String {
    match n.into() {
        1 => String::from("1 person"),
        n => format!("{} people", crate::core::group_thousands(u128::from(n))),
    }
}

/// A span of network epochs as time: the network closes one a minute (`EPOCHS_PER_DAY`), so
/// "365 days", "2.5 days", "6 hours" or "45 minutes". People think in time, not in the
/// network's count (`docs/DESIGN.md` §1.5); the count is what the plan stores. Desktop says the
/// same (`state::format_epochs_window`).
fn epochs_as_time(epochs: u64) -> String {
    const PER_HOUR: u64 = EPOCHS_PER_DAY / 24;
    let plural = |n: u64, one: &str| {
        if n == 1 {
            format!("1 {one}")
        } else {
            format!("{} {one}s", crate::core::group_thousands(u128::from(n)))
        }
    };
    if epochs >= EPOCHS_PER_DAY && epochs.is_multiple_of(EPOCHS_PER_DAY) {
        plural(epochs / EPOCHS_PER_DAY, "day")
    } else if epochs >= EPOCHS_PER_DAY {
        format!("{:.1} days", epochs as f64 / EPOCHS_PER_DAY as f64)
    } else if epochs >= PER_HOUR && epochs.is_multiple_of(PER_HOUR) {
        plural(epochs / PER_HOUR, "hour")
    } else if epochs >= PER_HOUR {
        format!("{:.1} hours", epochs as f64 / PER_HOUR as f64)
    } else {
        plural(epochs, "minute")
    }
}

/// How long ago the network epoch `then` was, seen from epoch `now`: "3 days ago", "just now".
/// `None` while the phone doesn't know the network's epoch yet, rather than a wrong answer.
fn epochs_ago(then: u64, now: u64) -> Option<String> {
    match now.checked_sub(then) {
        _ if now == 0 || then == 0 => None,
        Some(0) => Some(String::from("just now")),
        Some(n) => Some(format!("{} ago", epochs_as_time(n))),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_times_read_as_time() {
        assert_eq!(epochs_as_time(365 * EPOCHS_PER_DAY), "365 days");
        assert_eq!(epochs_as_time(EPOCHS_PER_DAY * 5 / 2), "2.5 days");
        assert_eq!(epochs_as_time(6 * 60), "6 hours");
        assert_eq!(epochs_as_time(45), "45 minutes");
        assert_eq!(epochs_as_time(1), "1 minute");
        assert_eq!(
            epochs_ago(1_000, 1_000 + 3 * EPOCHS_PER_DAY).as_deref(),
            Some("3 days ago")
        );
        assert_eq!(epochs_ago(1_000, 1_000).as_deref(), Some("just now"));
        assert_eq!(epochs_ago(1_000, 0), None);
        assert_eq!(epochs_ago(2_000, 1_000), None);
    }
}
