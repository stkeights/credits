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

//! Grow (`docs/DESIGN.md` §7): the 24-hour Safety Vault, pool liquidity, and on desktop what
//! this computer has earned.

use eframe::egui;
use xcr_primitives::Amount;
use xcr_ui::{AmountInput, Button, EmptyState, Icon, StatusChip, TextRole, Tone, space};

use crate::backend::{UserCommand, format_vault_remaining, vault_unlock_progress};
use crate::exchange::{self, ExchangeUiState};
use crate::kit;
use crate::nav::{self, Screen, Target};
use crate::review::{self, Review};
use crate::shell::Cx;

#[derive(Default)]
pub struct GrowUi {
    amount: String,
    /// Where a withdrawal goes when it shouldn't come back to this wallet (under Details).
    elsewhere: String,
}

/// Grow: liquidity pools that earn trading fees, computer earnings summary, and a clear
/// pointer to the 0%-yield Safety Vault in Security and recovery.
pub fn show(ui: &mut egui::Ui, cx: &mut Cx, _st: &mut GrowUi, ex: &mut ExchangeUiState) {
    let th = cx.th;
    kit::page_header(ui, &th, "Grow", Screen::Grow.blurb(), |_| {});
    exchange::pools_segment(ui, cx, ex);
    ui.add_space(space::CARD_GAP);
    kit::split(
        ui,
        cx,
        |ui, cx| earned_card(ui, cx),
        |ui, cx| vault_pointer_card(ui, cx),
    );
}

/// Renders the full 24-hour Safety Vault (deposit, withdrawals, guardian) inside
/// `Security and recovery > Vault & heirs`.
pub fn render_vault_section(
    ui: &mut egui::Ui,
    cx: &mut Cx,
    st: &mut GrowUi,
    family: &mut crate::family_tab::FamilyUi,
) {
    kit::split_ratio(
        ui,
        0.55,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, st)| vault_card(ui, cx, st),
        |ui, (cx, _)| {
            withdrawals_card(ui, cx);
        },
    );
    crate::family_tab::render_guardian(ui, cx.snap, family, cx.host.cmd_tx, &cx.th.pal);
    ui.add_space(space::MD);
}

fn vault_pointer_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Safety Vault (in Security)", |ui| {
        kit::para(
            ui,
            &th,
            "Looking for the 24-hour Safety Vault? Because vaulting protects your XCR without \
             yield, it lives under Security and recovery.",
        );
        ui.add_space(space::XS);
        kit::kv(
            ui,
            &th,
            "In vault now",
            &snap.display_amount(snap.total_in_vault()),
        );
        ui.add_space(space::SM);
        if kit::secondary(ui, &th, Icon::Vault, "Open Safety Vault").clicked() {
            cx.go = Some(
                Target::segment(Screen::Security, nav::security::SAVINGS).card("Safety Vault"),
            );
        }
    });
}

fn vault_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut GrowUi) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Safety Vault", |ui| {
        kit::para(
            ui,
            &th,
            "Money in the vault takes 24 hours to come out. If someone tricks you or gets into this computer, cancel the withdrawal and keep everything.",
        );
        ui.add_space(space::SM);
        kit::columns(ui, 2, |c| {
            for (col, label, value, tone, icon) in [
                (
                    0,
                    "In the vault",
                    snap.vault.balance,
                    Tone::Warning,
                    Icon::Vault,
                ),
                (
                    1,
                    "Available",
                    snap.available_wallet_balance(),
                    Tone::Success,
                    Icon::Coins,
                ),
            ] {
                let (n, unit) = super::number_and_unit(snap, value);
                xcr_ui::StatTile::new(label, &n)
                    .unit(unit)
                    .icon(icon, tone)
                    .show(&mut c[col], &th);
            }
        });
        ui.add_space(space::MD);
        kit::form(ui, |ui| {
            let amount = xcr_sdk::parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero());
            AmountInput::new("Amount", &mut st.amount, "XCR")
                .available(&format!(
                    "Available {} \u{00b7} in the vault {}",
                    snap.display_amount(snap.available_wallet_balance()),
                    snap.display_amount(snap.vault.balance)
                ))
                .show(ui, &th);
            ui.add_space(space::SM);
            let fee = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS);
            let into_blocked = match amount {
                None => Some("Enter an amount"),
                Some(a) if a.saturating_add(fee) > snap.available_wallet_balance() => {
                    Some("Not enough XCR available")
                }
                _ => None,
            };
            // With no amount the main button says so; this one keeps its name.
            let out_blocked = match amount {
                None => Some("Start a withdrawal"),
                Some(a) if a > snap.vault.balance => Some("Not that much in the vault"),
                _ => None,
            };
            kit::button_row(ui, |ui| {
                if Button::primary("Move into vault")
                    .icon(Icon::Vault)
                    .blocked(into_blocked)
                    .show(ui, &th)
                    .clicked()
                    && let Some(a) = amount
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're moving XCR into the Safety Vault",
                            format!("Move {}", a.format_display()),
                            UserCommand::VaultDeposit {
                                amount_str: a.to_decimal_string(),
                            },
                        )
                        .summary(format!(
                            "You move {} into your Safety Vault.",
                            a.format_display()
                        ))
                        .detail("Taking it out again takes 24 hours, and you can cancel that.")
                        .hero(a.format_display())
                        .line("From", "Your available balance")
                        .line("Network fee (at most)", fee.format_display()),
                    );
                }
            });
            // Taking money out is a different decision from putting it in, so it isn't beside
            // the primary: it has its own row under a hairline, in the quieter tertiary style,
            // so a slip on "Move into vault" can't start a withdrawal (Fitts's law; DESIGN.md
            // §1.7 and §6, one primary per screen). It can be cancelled for 24 hours either way.
            ui.add_space(space::SM);
            kit::divider(ui, &th);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    TextRole::Subhead
                        .text("Taking money out waits 24 hours.")
                        .color(th.pal.text_muted),
                );
                if Button::tertiary("Start a withdrawal")
                    .icon(Icon::Pending)
                    .compact()
                    .blocked(out_blocked)
                    .show(ui, &th)
                    .clicked()
                    && let Some(a) = amount
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're taking XCR out of the Safety Vault",
                            format!("Withdraw {}", a.format_display()),
                            UserCommand::VaultQueueWithdraw {
                                amount_str: a.to_decimal_string(),
                            },
                        )
                        .summary(format!(
                            "You start taking {} out of your Safety Vault.",
                            a.format_display()
                        ))
                        .detail("It reaches your available balance in 24 hours. Until then you can cancel it.")
                        .hero(a.format_display())
                        .line("Arrives", "In 24 hours")
                        .line("Network fee", fee.format_display()),
                    );
                }
            });
            ui.add_space(space::XS);
            // What most people never need stays folded away, so the main path is the amount
            // and the two actions (progressive disclosure, Nielsen 8).
            egui::CollapsingHeader::new("Details")
                .id_salt("vault-details")
                .show(ui, |ui| vault_details(ui, cx, st, amount));
        });
    });
}

/// Who can cancel a withdrawal, how long this vault makes one wait, and a withdrawal to
/// another address. Plain words first; the key names only for those who look for them.
fn vault_details(ui: &mut egui::Ui, cx: &Cx, st: &mut GrowUi, amount: Option<Amount>) {
    let th = cx.th;
    let snap = cx.snap;
    let guardian = matches!(
        snap.guardian.status,
        xcr_wallet::guardian::GuardianStatus::Ready { .. }
    ) || snap.vault.guardian_threshold > 0;
    let hours = (snap.vault.timelock_ms / 3_600_000).max(1);
    kit::kv(ui, &th, "Waiting time", &format!("{hours} hours"));
    kit::kv(
        ui,
        &th,
        "Who can cancel",
        if guardian {
            "This wallet, or the guardian key on this computer"
        } else {
            "This wallet"
        },
    );
    kit::note(
        ui,
        &th,
        if guardian {
            "The guardian key can still cancel a withdrawal if someone steals this wallet's key."
        } else {
            "Add a guardian key below, so a withdrawal can still be cancelled if someone steals \
             this wallet's key."
        },
    );
    kit::note(
        ui,
        &th,
        "For the technically minded: the guardian key is a one-time WOTS+ signature key; the \
         wallet cancels with its hybrid account key. Cancelling costs no fee.",
    );
    ui.add_space(space::SM);
    kit::subheading(ui, &th, "Withdraw to another address");
    xcr_ui::TextField::new("Address or name", &mut st.elsewhere)
        .hint("Where the money goes after the 24 hours")
        .show(ui, &th);
    ui.add_space(space::XS);
    let to = st.elsewhere.trim().to_owned();
    let blocked = match amount {
        _ if to.is_empty() => Some("Enter an address"),
        None => Some("Enter an amount above"),
        Some(a) if a > snap.vault.balance => Some("Not that much in the vault"),
        _ => None,
    };
    if Button::secondary("Start a withdrawal to this address")
        .icon(Icon::Pending)
        .blocked(blocked)
        .show(ui, &th)
        .clicked()
        && let Some(a) = amount
    {
        let fee = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS);
        let r = Review::new(
            "You're taking XCR out of the Safety Vault",
            format!("Withdraw {}", a.format_display()),
            UserCommand::Safety(crate::safety_tab::SafetyCommand::VaultQueueWithdrawTo {
                destination: to.clone(),
                amount_str: a.to_decimal_string(),
            }),
        )
        .summary(format!(
            "You start sending {} from your Safety Vault to another address.",
            a.format_display()
        ))
        .detail("It leaves in 24 hours. Until then you can cancel it.")
        .hero(a.format_display())
        .address("To", to.clone())
        .line("Leaves", "In 24 hours")
        .line("Network fee", fee.format_display());
        review::request(
            ui.ctx(),
            crate::safety_tab::annotate_review(r, snap, &to, a),
        );
        st.elsewhere.clear();
    }
}

fn withdrawals_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Withdrawals on their way", |ui| {
        if snap.vault.pending.is_empty() {
            EmptyState::new(
                Icon::Vault,
                "Nothing on its way",
                "When you take money out of the vault, it waits here for 24 hours.",
            )
            .show(ui, &th);
            return;
        }
        for w in &snap.vault.pending {
            ui.horizontal(|ui| {
                ui.label(kit::figure(snap.display_amount(w.amount), th.pal.text));
                StatusChip::new(
                    Tone::Warning,
                    Icon::Timer,
                    format_vault_remaining(w.unlock_at_ms),
                )
                .show(ui, &th);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::destructive("Cancel withdrawal")
                        .compact()
                        .show(ui, &th)
                        .clicked()
                    {
                        review::request(
                            ui.ctx(),
                            Review::new(
                                "You're cancelling a vault withdrawal",
                                "Cancel withdrawal",
                                UserCommand::VaultEmergencyUndo { id: w.id },
                            )
                            .summary(format!(
                                "You cancel taking {} out of the vault.",
                                w.amount.format_display()
                            ))
                            .detail("It stays safe in your Safety Vault.")
                            .line("Withdrawal", format!("#{}", w.id)),
                        );
                    }
                });
            });
            kit::progress(
                ui,
                &th,
                vault_unlock_progress(w.unlock_at_ms),
                "Cancel it if you didn't start it.",
                Tone::Warning,
            );
            kit::divider(ui, &th);
        }
    });
}

fn earned_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let (_, open) = kit::card_with_action(ui, &th, "Earned by this computer", "Mining", |ui| {
        ui.label(kit::figure(
            format!("+{}", snap.display_amount(snap.session_earned)),
            th.pal.success,
        ));
        ui.label(
            TextRole::Subhead
                .text(if snap.earning_enabled {
                    "Since Credits opened. It keeps earning every 60 seconds."
                } else {
                    "Since Credits opened. Earning is paused."
                })
                .color(th.pal.text_muted),
        );
    });
    if open {
        cx.go = Some(Target::segment(Screen::Node, nav::node::MINING));
    }
}

#[cfg(test)]
mod tests {
    use eframe::egui;
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    use super::{GrowUi, vault_card};
    use crate::backend::{UiSnapshot, UserCommand};
    use crate::kit;
    use crate::shell::{Cx, Host, NoSecrets};

    struct Scene {
        ui: GrowUi,
        snap: UiSnapshot,
        tx: std::sync::mpsc::Sender<UserCommand>,
        ready: bool,
    }

    /// "Start a withdrawal" is not beside "Move into vault": it is on its own row, a hairline
    /// and more than a target gap below, so a slip on the deposit can't start a withdrawal.
    #[test]
    fn a_withdrawal_is_not_one_slip_from_a_deposit() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let mut h = Harness::builder()
            .with_size(egui::vec2(1280.0, 900.0))
            .build_state(
                |ctx, s: &mut Scene| {
                    if !s.ready {
                        crate::theme_qr::install_fonts(ctx);
                        s.ready = true;
                        ctx.request_repaint();
                        return;
                    }
                    let host = Host {
                        cmd_tx: &s.tx,
                        app_dir: std::path::Path::new("."),
                        secrets: &NoSecrets,
                    };
                    let mut cx = Cx {
                        th: kit::theme(&xcr_ui::Palette::light()),
                        snap: &s.snap,
                        host: &host,
                        go: None,
                        ask_update: false,
                    };
                    egui::CentralPanel::default()
                        .show(ctx, |ui| vault_card(ui, &mut cx, &mut s.ui));
                },
                Scene {
                    ui: GrowUi::default(),
                    snap: UiSnapshot::default(),
                    tx,
                    ready: false,
                },
            );
        h.run();
        h.run();
        // With no amount yet, the deposit says what's missing and the withdrawal keeps its name.
        let deposit = h
            .get_by_label("Enter an amount")
            .bounding_box()
            .expect("drawn");
        let withdraw = h
            .get_by_label("Start a withdrawal")
            .bounding_box()
            .expect("drawn");
        assert!(
            withdraw.y0 >= deposit.y1 + 16.0,
            "the withdrawal sits {} px under the deposit",
            withdraw.y0 - deposit.y1
        );
    }
}
