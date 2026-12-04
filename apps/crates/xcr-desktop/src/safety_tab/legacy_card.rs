// SPDX-License-Identifier: Apache-2.0

//! The Heartbeat Legacy Split card.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_cli::vault_and_legacy_cli::parse_legacy_recipient_specs;
use xcr_sdk::MAX_LEGACY_NOTE_TEXT_BYTES;
use xcr_types::{LEGACY_BPS_TOTAL, MAX_LEGACY_RECIPIENTS};
use xcr_ui::{Button, space};

use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::state::{
    LegacyDraftRow, compile_legacy_recipient_specs, format_epochs_window, sum_draft_rows_bps,
};
use crate::theme_qr::{ThemePalette, primary_button};

use super::command::SafetyCommand;
use super::view::SafetyUi;

pub(super) fn legacy_split_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let th = kit::theme(pal);
    kit::card(ui, &th, "Legacy plan", |ui| {
        kit::para(
            ui,
            &th,
            "Pass your XCR, private shielded pool notes, and Deeds on to family, friends, or \
             charities if your wallet goes inactive for your chosen window and a grace period \
             passes without your veto. Strict privacy rule: beneficiaries are never informed and \
             cannot detect your plan while you are alive.",
        );
        ui.add_space(space::XS);

        // Status + 1-Tap Check-In
        ui.horizontal_wrapped(|ui| {
            match &snap.legacy.owner_status {
                Some(os) if os.has_policy => {
                    let state_txt = if let Some(fin_ep) = os.finalized_epoch {
                        format!("Finalized at epoch #{fin_ep}")
                    } else if let Some(cl_ep) = os.claim_started_epoch {
                        format!("Claim in grace window since epoch #{cl_ep}")
                    } else {
                        format!(
                            "Active · {} recipient(s) · inactivity {} · grace {} · last active epoch #{}",
                            os.recipient_count,
                            format_epochs_window(os.inactivity_epochs),
                            format_epochs_window(os.grace_epochs),
                            os.last_active_epoch
                        )
                    };
                    let col = if os.claim_started_epoch.is_some() && os.finalized_epoch.is_none() {
                        pal.danger
                    } else {
                        pal.success
                    };
                    ui.label(RichText::new(state_txt).color(col).strong());
                }
                Some(_) => {
                    ui.label(
                        RichText::new("No Heartbeat Legacy Split plan saved on this network.")
                            .color(pal.text_muted),
                    );
                }
                None => {
                    ui.label(
                        RichText::new("Connect to a node to view on-chain Legacy status.")
                            .color(pal.text_muted),
                    );
                }
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if Button::secondary("Check in")
                .compact()
                .show(ui, &th)
                .clicked()
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::HeartbeatPing));
            }
            if snap.legacy.pending_claim_epoch().is_some()
                && Button::destructive("Cancel claim")
                    .compact()
                    .show(ui, &th)
                    .clicked()
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::CancelLegacyClaim));
            }
            if ui.button("Export executor card").clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::ExportExecutorCard));
            }
            if ui.button("Check for Finalized Legacy Gifts").clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::ScanFinalizedLegacies));
            }
        });

        // Executor Card (`xcrlegacy1_...`) panel:
        if let Some((owner_addr, card_uri)) = &snap.legacy.executor_card {
            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "Shielded Pool Executor Card for {} (holds zero spend authority; only sweeps private pool notes into your finalized Legacy Split):",
                        owner_addr.short_hex()
                    ))
                    .small()
                    .strong()
                    .color(pal.warning),
                );
                ui.label(RichText::new(card_uri).monospace().small());
                ui.horizontal(|ui| {
                    if ui.button("Copy Executor Card").clicked() {
                        ui.ctx().copy_text(card_uri.clone());
                    }
                    if ui.button("Hide").clicked() {
                        let _ =
                            cmd_tx.send(UserCommand::Safety(SafetyCommand::DismissExecutorCard));
                    }
                });
            });
        }

        // Finalized Legacy Gifts discovered strictly post-finalization:
        if let Some(scan_count) = snap.legacy.last_gift_scan_count {
            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if snap.legacy.finalized_gifts.is_empty() || scan_count == 0 {
                    ui.label(
                        RichText::new(
                            "No finalized Legacy gifts addressed to this wallet were found.",
                        )
                        .small()
                        .color(pal.text_muted),
                    );
                } else {
                    ui.label(
                        RichText::new(format!("Finalized Legacy gifts ({scan_count})"))
                            .strong()
                            .color(pal.success),
                    );
                    for g in &snap.legacy.finalized_gifts {
                        ui.label(
                            RichText::new(format!(
                                "From {} · Finalized epoch #{} · Share {}.{:02}% · {}",
                                g.deceased_owner.short_hex(),
                                g.finalized_epoch,
                                g.share_bps / 100,
                                g.share_bps % 100,
                                if g.claimed && !g.claimed_amount.is_zero() {
                                    format!("Claimed {}", snap.display_amount(g.claimed_amount))
                                } else {
                                    String::from("Already claimed or 0 XCR remaining")
                                }
                            ))
                            .small(),
                        );
                        if !g.personal_note.is_empty() {
                            ui.label(
                                RichText::new(format!("Personal message: “{}”", g.personal_note))
                                    .italics()
                                    .color(pal.text),
                            );
                        }
                    }
                }
            });
        }

        ui.add_space(8.0);
        ui.label(RichText::new("Beneficiaries & percentage split (must total 100.00%)").strong());
        let mut remove_idx = None;
        let row_count = st.legacy_rows.len();
        for (idx, row) in st.legacy_rows.iter_mut().enumerate() {
            ui.add_space(4.0);
            ui.push_id(("legacy_row", idx), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("#{}", idx + 1)).monospace());
                    ui.add(
                        egui::TextEdit::singleline(&mut row.recipient)
                            .hint_text("xcrstealth2_…, @handle, or charity xcr1_…")
                            .desired_width(250.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut row.percent)
                            .hint_text("Share % (e.g. 50)")
                            .desired_width(95.0),
                    );
                    ui.label("%");
                    if row_count > 1 && ui.small_button("Remove").clicked() {
                        remove_idx = Some(idx);
                    }
                });
                let note_bytes = row.personal_note.trim().len();
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut row.personal_note)
                            .hint_text("Optional encrypted personal message (stealth/@handle only, up to 512 bytes)")
                            .desired_width(ui.available_width().min(480.0)),
                    );
                    let byte_col = if note_bytes > MAX_LEGACY_NOTE_TEXT_BYTES {
                        pal.danger
                    } else {
                        pal.text_muted
                    };
                    ui.label(
                        RichText::new(format!("{note_bytes}/{MAX_LEGACY_NOTE_TEXT_BYTES} B"))
                            .small()
                            .color(byte_col),
                    );
                });
                if !row.personal_note.trim().is_empty()
                    && is_public_non_stealth_recipient(&row.recipient)
                {
                    ui.label(
                        RichText::new(
                            "Public Pocket addresses cannot hold encrypted personal messages — use an xcrstealth2_… address or @handle, or clear the message.",
                        )
                        .small()
                        .color(pal.danger),
                    );
                }
            });
        }
        if let Some(i) = remove_idx {
            st.legacy_rows.remove(i);
            if usize::from(st.legacy_deeds_index) >= st.legacy_rows.len() {
                st.legacy_deeds_index = 0;
            }
        }

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if st.legacy_rows.len() < MAX_LEGACY_RECIPIENTS && ui.button("Add recipient").clicked()
            {
                st.legacy_rows.push(LegacyDraftRow::default());
            }
            match sum_draft_rows_bps(&st.legacy_rows) {
                Some(bps) if bps == u32::from(LEGACY_BPS_TOTAL) => {
                    ui.label(RichText::new("Total: 100.00%").strong().color(pal.success));
                }
                Some(bps) => {
                    ui.label(
                        RichText::new(format!(
                            "Total: {}.{:02}% (must equal 100.00%)",
                            bps / 100,
                            bps % 100
                        ))
                        .color(pal.warning),
                    );
                }
                None => {
                    ui.label(
                        RichText::new("Enter valid percentages (up to 2 decimals, e.g. 33.33).")
                            .small()
                            .color(pal.text_muted),
                    );
                }
            }
        });

        ui.collapsing("Import semicolon-separated recipient spec", |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut st.legacy_batch_spec)
                    .hint_text("xcrstealth2_…:60:All my love; @charity.xcr:40")
                    .desired_rows(2)
                    .desired_width(ui.available_width() - 16.0),
            );
            if ui.small_button("Load into rows").clicked()
                && let Ok(specs) = parse_legacy_recipient_specs(&st.legacy_batch_spec)
            {
                st.legacy_rows = specs
                    .into_iter()
                    .map(|s| LegacyDraftRow {
                        recipient: s.recipient,
                        percent: if s.share_bps.is_multiple_of(100) {
                            (s.share_bps / 100).to_string()
                        } else {
                            format!("{}.{:02}", s.share_bps / 100, s.share_bps % 100)
                        },
                        personal_note: s.personal_note,
                    })
                    .collect();
                st.legacy_batch_spec.clear();
            }
        });

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Inactivity days");
            ui.add(
                egui::TextEdit::singleline(&mut st.legacy_inactivity_days)
                    .hint_text("365")
                    .desired_width(70.0),
            );
            ui.label("Grace days");
            ui.add(
                egui::TextEdit::singleline(&mut st.legacy_grace_days)
                    .hint_text("30")
                    .desired_width(70.0),
            );
            if st.legacy_rows.len() > 1 {
                ui.label("Deeds recipient");
                let max_idx = (st.legacy_rows.len() - 1) as u8;
                st.legacy_deeds_index = st.legacy_deeds_index.min(max_idx);
                egui::ComboBox::from_id_salt("legacy_deeds_recipient")
                    .selected_text(format!("#{}", st.legacy_deeds_index + 1))
                    .show_ui(ui, |ui| {
                        for idx in 0..=max_idx {
                            ui.selectable_value(
                                &mut st.legacy_deeds_index,
                                idx,
                                format!("#{}", idx + 1),
                            );
                        }
                    });
            }
        });

        let inact_days = st.legacy_inactivity_days.trim().parse::<u64>().ok();
        let grace_days = st.legacy_grace_days.trim().parse::<u64>().ok();
        let specs_valid =
            compile_legacy_recipient_specs(&st.legacy_rows, &st.legacy_batch_spec).is_ok();
        let windows_valid = inact_days.is_some_and(|d| (30..=1_825).contains(&d))
            && grace_days.is_some_and(|d| (30..=90).contains(&d));
        if !windows_valid {
            ui.label(
                RichText::new(
                    "Inactivity window must be 30–1,825 days and live-veto grace window 30–90 days.",
                )
                .small()
                .color(pal.text_muted),
            );
        }

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let can_save = specs_valid && windows_valid;
            if primary_button(ui, pal, "Save plan", can_save).clicked()
                && let (Some(inact), Some(grace)) = (inact_days, grace_days)
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::SaveLegacyPlan {
                    rows: st.legacy_rows.clone(),
                    raw_batch_spec: st.legacy_batch_spec.trim().to_owned(),
                    inactivity_days: inact,
                    grace_days: grace,
                    deeds_recipient_index: st.legacy_deeds_index,
                }));
            }
            if ui.button("Clear Plan").clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::ClearLegacyPlan));
            }
        });
    });
}

/// Whether `raw` is a plain public address, not a stealth address, a name or an email-like
/// handle.
fn is_public_non_stealth_recipient(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    !(t.starts_with("xcrstealth2_")
        || t.starts_with('@')
        || t.starts_with("xcrsid1_")
        || t.contains('@'))
}
