// SPDX-License-Identifier: Apache-2.0

//! The on-chain Safety Vault card.

use std::sync::mpsc::Sender;

use eframe::egui;
use eframe::egui::RichText;
use xcr_cli::guardian::GuardianStatus;
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Amount, MIN_BASE_FEE_BITS};
use xcr_ui::{Button, space};

use crate::backend::{UiSnapshot, UserCommand, format_vault_remaining};
use crate::kit;
use crate::theme_qr::ThemePalette;

use super::command::SafetyCommand;
use super::view::SafetyUi;

pub(super) fn onchain_vault_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let th = kit::theme(pal);
    kit::card(ui, &th, "On-Chain Safety Vault & Guardian Cancel", |ui| {
        kit::para(
            ui,
            &th,
            "Funds parked in your on-chain Safety Vault enforce a cooling window before leaving. \
             Any queued withdrawal can be cancelled at once with zero fee using your device's \
             WOTS+ Guardian key (or your wallet's hybrid account key).",
        );
        ui.add_space(space::XS);
        let guardian_ready = matches!(snap.guardian.status, GuardianStatus::Ready { .. })
            || snap.vault.guardian_threshold > 0;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "In Vault: {}",
                    snap.display_amount(snap.vault.balance)
                ))
                .strong(),
            );
            ui.label(
                RichText::new(format!(
                    "· Cooling window: {}h · Cancel signer: {}",
                    (snap.vault.timelock_ms / 3_600_000).max(1),
                    if guardian_ready {
                        "WOTS+ Guardian key ready"
                    } else {
                        "Owner hybrid key (register WOTS+ Guardian on Grow for post-compromise veto)"
                    }
                ))
                .small()
                .color(pal.muted),
            );
            if ui.small_button("Refresh").clicked() {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::RefreshVaultAndLegacy));
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.vault_amount)
                    .hint_text("Amount (XCR)")
                    .desired_width(130.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut st.vault_withdraw_dest)
                    .hint_text("Withdrawal destination (blank = my wallet)")
                    .desired_width(250.0),
            );
            let amt = parse_decimal_xcr(st.vault_amount.trim()).filter(|a| !a.is_zero());
            let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
            let can_dep =
                amt.is_some_and(|a| a.saturating_add(fee) <= snap.available_wallet_balance());
            if ui
                .add_enabled(can_dep, egui::Button::new("Deposit to Vault"))
                .clicked()
                && let Some(a) = amt
            {
                let _ = cmd_tx.send(UserCommand::VaultDeposit {
                    amount_str: a.to_decimal_string(),
                });
                st.vault_amount.clear();
            }
            let can_wd = amt.is_some_and(|a| a <= snap.vault.balance);
            if ui
                .add_enabled(can_wd, egui::Button::new("Queue Withdrawal"))
                .clicked()
                && let Some(a) = amt
            {
                let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::VaultQueueWithdrawTo {
                    destination: st.vault_withdraw_dest.trim().to_owned(),
                    amount_str: a.to_decimal_string(),
                }));
                st.vault_amount.clear();
            }
        });
        if !snap.vault.pending.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new("Queued Vault withdrawals").strong());
            for w in &snap.vault.pending {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "#{} · {} to {} · {}",
                        w.id,
                        snap.display_amount(w.amount),
                        w.destination.short_hex(),
                        format_vault_remaining(w.unlock_at_ms)
                    ));
                    if Button::destructive("Emergency Cancel")
                        .compact()
                        .show(ui, &th)
                        .clicked()
                    {
                        let _ = cmd_tx.send(UserCommand::VaultEmergencyUndo { id: w.id });
                    }
                });
            }
        }
    });
}

pub(super) fn is_public_non_stealth_recipient(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return false;
    }
    !(t.starts_with("xcrstealth2_")
        || t.starts_with('@')
        || t.starts_with("xcrsid1_")
        || t.contains('@'))
}
