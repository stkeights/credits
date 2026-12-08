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

//! On-Chain Safety Vault (`VaultState` + WOTS+ Guardian Cancel).

use std::time::{SystemTime, UNIX_EPOCH};

use egui::{RichText, Ui};
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::{DEFAULT_SAFETY_VAULT_TIMELOCK_MS, parse_decimal_xcr};
use xcr_ui::{Button, Card, Icon, ListRow, StatusChip, Tone as KitTone};
use xcr_wallet::guardian::GuardianStatus;

use super::{PasteField, State};
use crate::core::controller::safety::SafetyCommand;
use crate::core::{Command, Controller, Snapshot, plain_xcr};
use crate::ui::home::hours_minutes;
use crate::ui::theme::{Palette, SPACE_S};
use crate::ui::widgets;

const VAULT_TIMELOCK_HOURS: [u64; 3] = [24, 72, 168];

pub(super) fn safety_vault(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    let theme = widgets::th(ui, pal);
    let busy = snap.busy.is_some();
    let guardian_ready = matches!(snap.guardian.status, GuardianStatus::Ready { .. })
        || snap.vault.guardian_threshold > 0;

    let _ = Card::new()
        .title("Safety Vault")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
            widgets::kv(
                ui,
                pal,
                "Total in vault",
                RichText::new(snap.show(snap.total_in_vault())).color(pal.text),
            );
            widgets::kv(
                ui,
                pal,
                "Available to queue",
                RichText::new(snap.show(snap.vault.balance)).color(pal.text),
            );
            let tl_hours = (snap.vault.timelock_ms / 3_600_000).max(1);
            widgets::kv(
                ui,
                pal,
                "Cooling timelock",
                RichText::new(format!("{tl_hours} hours")).color(pal.text),
            );
            let auth_mode = if matches!(snap.guardian.status, GuardianStatus::Ready { .. }) {
                "WOTS+ Guardian key on this phone"
            } else if guardian_ready {
                "Owner hybrid key (Guardian on another device)"
            } else {
                "Owner hybrid signature"
            };
            widgets::kv(
                ui,
                pal,
                "Cancel authority",
                RichText::new(auth_mode).color(pal.text),
            );
            widgets::note(
                ui,
                pal,
                "Every node on the network enforces it. Withdrawals wait out the cooling window, and you can emergency-cancel any queued withdrawal with zero network fee.",
            );
        });

    if !snap.vault.pending.is_empty() {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let _ = Card::new()
            .title("Queued withdrawals")
            .show(ui, &theme, |ui| {
                ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
                for w in &snap.vault.pending {
                    let left_secs = w.unlock_at_ms.saturating_sub(now_ms) / 1000;
                    let chip = if left_secs == 0 {
                        StatusChip::new(KitTone::Success, Icon::Confirmed, "Unlocked")
                    } else {
                        StatusChip::new(
                            KitTone::Warning,
                            Icon::Pending,
                            format!("Unlocks in {}", hours_minutes(left_secs)),
                        )
                    };
                    let amt_str = snap.show(w.amount);
                    let sub = format!("#{} · to {}", w.id, w.destination.short_hex());
                    let _ = ListRow::new(&amt_str)
                        .subtitle(&sub)
                        .chip(chip)
                        .static_row()
                        .show(ui, &theme);
                    let b = Button::destructive("Emergency cancel")
                        .compact()
                        .blocked(busy.then_some("Please wait…"))
                        .show(ui, &theme);
                    if b.clicked() {
                        ctrl.send(Command::Safety(SafetyCommand::VaultEmergencyCancel {
                            withdrawal_id: w.id,
                        }));
                    }
                    ui.add_space(SPACE_S);
                }
            });
    }

    let _ = Card::new()
        .title("Deposit into Safety Vault")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            let fee_amt = Amount::from_bits(MIN_BASE_FEE_BITS);
            let max_dep = snap
                .available()
                .checked_sub(fee_amt)
                .unwrap_or(Amount::ZERO);
            let available = format!("Spendable: {}", snap.show(snap.available()));
            let dep = parse_decimal_xcr(st.vault_deposit.trim()).filter(|a| !a.is_zero());
            let over = dep.is_some_and(|a| a.saturating_add(fee_amt) > snap.available());
            let (_, max_clicked) = widgets::amount_full(
                ui,
                pal,
                "Amount",
                &mut st.vault_deposit,
                "XCR",
                &available,
                over.then_some("More than your spendable XCR (after fee)"),
                true,
            );
            if max_clicked {
                st.vault_deposit = plain_xcr(max_dep.bits());
            }
            widgets::label(ui, pal, "Cooling window");
            ui.horizontal_wrapped(|ui| {
                for hrs in VAULT_TIMELOCK_HOURS {
                    let lbl = if hrs == 168 {
                        String::from("7 days")
                    } else {
                        format!("{hrs} hours")
                    };
                    if widgets::chip(ui, pal, &lbl, st.vault_timelock_hours == hrs).clicked() {
                        st.vault_timelock_hours = hrs;
                    }
                }
            });
            let dep = parse_decimal_xcr(st.vault_deposit.trim()).filter(|a| !a.is_zero());
            let (label, can) = if dep.is_none() {
                ("Enter an amount", false)
            } else if dep.is_some_and(|a| a.saturating_add(fee_amt) > snap.available()) {
                ("Not enough spendable XCR", false)
            } else if busy {
                ("Please wait…", false)
            } else {
                ("Move into Safety Vault", true)
            };
            if widgets::primary(ui, pal, label, can).clicked()
                && let Some(amount) = dep
            {
                let timelock_ms = st
                    .vault_timelock_hours
                    .saturating_mul(3_600_000)
                    .max(DEFAULT_SAFETY_VAULT_TIMELOCK_MS);
                ctrl.send(Command::Safety(SafetyCommand::VaultDeposit {
                    amount,
                    timelock_ms,
                }));
                st.vault_deposit.clear();
            }
        });

    let _ = Card::new()
        .title("Queue time-locked withdrawal")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            let in_vault = format!("In vault: {}", snap.show(snap.vault.balance));
            let wd = parse_decimal_xcr(st.vault_withdraw.trim()).filter(|a| !a.is_zero());
            let over = wd.is_some_and(|a| a > snap.vault.balance);
            let (_, max_clicked) = widgets::amount_full(
                ui,
                pal,
                "Amount",
                &mut st.vault_withdraw,
                "XCR",
                &in_vault,
                over.then_some("More than is in the Safety Vault"),
                true,
            );
            if max_clicked {
                st.vault_withdraw = plain_xcr(snap.vault.balance.bits());
            }
            if widgets::field_with_action(
                ui,
                pal,
                "Destination Pocket (optional — blank sends to this wallet)",
                &mut st.vault_destination,
                "Leave blank for your own Pocket",
                Some("Paste"),
            )
            .1
            {
                st.paste = Some(PasteField::VaultDestination);
            }
            let wd = parse_decimal_xcr(st.vault_withdraw.trim()).filter(|a| !a.is_zero());
            let (label, can) = if wd.is_none() {
                ("Enter a withdrawal amount", false)
            } else if wd.is_some_and(|a| a > snap.vault.balance) {
                ("More than is in the Safety Vault", false)
            } else if busy {
                ("Please wait…", false)
            } else {
                ("Queue withdrawal", true)
            };
            let b = Button::secondary(label)
                .icon(Icon::Timer)
                .blocked((!can).then_some(label))
                .full_width()
                .show(ui, &theme);
            if b.clicked()
                && let Some(amount) = wd
            {
                ctrl.send(Command::Safety(SafetyCommand::VaultQueueWithdrawal {
                    amount,
                    destination: std::mem::take(&mut st.vault_destination),
                }));
                st.vault_withdraw.clear();
            }
        });
}
