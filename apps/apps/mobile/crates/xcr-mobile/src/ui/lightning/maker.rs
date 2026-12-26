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

//! "Pay for someone": the person with Lightning reads a payer's code, sees what the Credits
//! network says about the lock before paying, pays the invoice in their own Lightning wallet,
//! and claims the XCR with the payment's proof.

use egui::Ui;

use super::{PasteField, State, code_text, invoice_lines, qr_and_copy, rate_lines, scan_paste};
use crate::core::controller::lightning::LightningCommand;
use crate::core::lightning::{self as ln, LnItem, LnState, MakerCheck};
use crate::core::{Command, Controller, Snapshot, now_secs};
use crate::ui::Review;
use crate::ui::theme::Palette;
use crate::ui::widgets::{self, Tone};

pub(super) fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let _ = xcr_ui::Card::new()
        .title("Pay someone's Lightning invoice for XCR")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            if st.code.trim().is_empty() {
                widgets::note(
                    ui,
                    pal,
                    "Someone with XCR locked it for you and sent you a code. Check it here first; only then pay their invoice from your own Lightning wallet, and claim the XCR here with the payment's proof.",
                );
            }
            let _ = widgets::field(
                ui,
                pal,
                "Code from the person paying",
                &mut st.code,
                "Starts with xcrlnpay1_",
            );
            scan_paste(ui, pal, st, PasteField::Code, true);
            if st.code.trim().is_empty() {
                return;
            }
            let code = match ln::parse_code(&st.code) {
                Ok(c) => c,
                Err(e) => return widgets::error(ui, pal, e.words()),
            };
            let inv = match ln::decode_invoice(&code.invoice, snap.network) {
                Ok(i) => i,
                Err(e) => return widgets::error(ui, pal, e.words()),
            };
            invoice_lines(ui, pal, &inv);
            widgets::kv(ui, pal, "You get", snap.show(code.xcr));
            rate_lines(ui, pal, snap, inv.msat, code.xcr);
            // What the network said at its last reading; Check reads it again before keeping it.
            let check = ln::check_lock(&code, &inv, &snap.swaps.htlcs, &snap.address, now_secs());
            check_words(ui, pal, &check);
            let kept = snap
                .lightning
                .items_for(snap.address, snap.network)
                .iter()
                .any(|i| i.escrow_id == code.escrow_id);
            let label = if kept { "Check again" } else { "Check on the network" };
            if widgets::primary(ui, pal, label, snap.busy.is_none()).clicked() {
                ctrl.send(Command::Lightning(LightningCommand::Check {
                    code: st.code.trim().to_owned(),
                }));
                st.open = Some(code.escrow_id);
            }
            widgets::note(
                ui,
                pal,
                "Once it checks out, it's kept below with the invoice to pay. Don't pay before that.",
            );
        });
    None
}

/// The check, in words: safe to pay and until when, or why not.
fn check_words(ui: &mut Ui, pal: &Palette, check: &MakerCheck) {
    match check {
        MakerCheck::Ready {
            expiry_unix, hurry, ..
        } => {
            widgets::ok_line(
                ui,
                pal,
                &format!(
                    "The lock is on the network, for this wallet, tied to this invoice, and holds this amount. You can claim it until {}.",
                    ln::date_words(*expiry_unix)
                ),
            );
            if *hurry {
                widgets::callout(
                    ui,
                    pal,
                    Tone::Warning,
                    &format!(
                        "Only {} left. Pay and claim right away, or don't pay at all: after the time limit the XCR goes back to them even if you paid.",
                        ln::span_words(expiry_unix.saturating_sub(now_secs()))
                    ),
                );
            }
        }
        other => widgets::error(ui, pal, &other.refusal().unwrap_or_default()),
    }
}

/// One invoice you're paying for someone, opened: pay it, then claim with the proof.
pub(super) fn item(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
    item: &LnItem,
    state: LnState,
) -> Option<Review> {
    match state {
        LnState::Paid => {
            widgets::ok_line(
                ui,
                pal,
                &format!("Claimed. {} is yours.", snap.show(item.xcr)),
            );
            super::payer::forget(ui, pal, ctrl, item);
            return None;
        }
        LnState::ComingBack | LnState::Returned => {
            widgets::note(
                ui,
                pal,
                &format!(
                    "Too late: the time limit passed on {}, so the XCR went back to the payer.",
                    ln::date_words(item.expiry_unix)
                ),
            );
            super::payer::forget(ui, pal, ctrl, item);
            return None;
        }
        LnState::NotSeen => {
            widgets::error(
                ui,
                pal,
                "This lock isn't on the network this phone uses right now. Don't pay until it shows again.",
            );
            return None;
        }
        LnState::Waiting { .. } => {}
    }
    let inv = ln::decode_invoice(&item.invoice, snap.network).ok()?;
    let code = ln::LockCode {
        escrow_id: item.escrow_id,
        xcr: item.xcr,
        invoice: item.invoice.clone(),
    };
    let check = ln::check_lock(&code, &inv, &snap.swaps.htlcs, &snap.address, now_secs());
    check_words(ui, pal, &check);
    if !matches!(check, MakerCheck::Ready { .. }) {
        return None;
    }
    widgets::card_title(ui, pal, "1. Pay the invoice");
    widgets::note(
        ui,
        pal,
        &format!(
            "Pay {} with your own Lightning wallet: copy the invoice, or show it as a QR code to a wallet on another device.",
            inv.sats_words()
        ),
    );
    if st.invoice_qr_shown {
        qr_and_copy(ui, pal, st, &item.invoice, "Copy invoice");
        code_text(ui, pal, &item.invoice);
    } else {
        ui.horizontal(|ui| {
            if widgets::pill_icon(ui, pal, xcr_ui::Icon::Copy, "Copy invoice").clicked() {
                ui.ctx().copy_text(item.invoice.clone());
            }
            if widgets::pill_icon(ui, pal, xcr_ui::Icon::QrCode, "Show as QR").clicked() {
                st.invoice_qr_shown = true;
            }
        });
    }
    widgets::card_title(ui, pal, "2. Claim the XCR");
    let _ = widgets::field(
        ui,
        pal,
        "Payment proof",
        &mut st.proof,
        "64 characters your Lightning wallet shows after paying",
    );
    scan_paste(ui, pal, st, PasteField::Proof, false);
    widgets::note(
        ui,
        pal,
        "Your Lightning wallet shows it with the payment, often as \"preimage\" or \"proof of payment\".",
    );
    let pre = ln::parse_preimage(&st.proof);
    // Checked on the phone before anything is sent (error prevention): a wrong proof is said
    // here, not as a refusal from the network.
    let fits = pre.is_some_and(|p| ln::proof_fits(&p, &inv.payment_hash));
    let label = match (st.proof.trim().is_empty(), pre, fits) {
        (true, _, _) => "Paste the payment proof",
        (false, None, _) => {
            widgets::error(
                ui,
                pal,
                "A payment proof is 64 letters and digits. Copy all of it.",
            );
            "Check the proof"
        }
        (false, Some(_), false) => {
            widgets::error(
                ui,
                pal,
                "That isn't the proof for this invoice. Copy the proof of this payment, not another.",
            );
            "Check the proof"
        }
        (false, Some(_), true) => {
            widgets::ok_line(ui, pal, "This proof fits the invoice.");
            "Claim"
        }
    };
    let can = fits && snap.busy.is_none();
    if widgets::primary(ui, pal, label, can).clicked()
        && let Some(preimage) = pre
    {
        let cmd = Command::Lightning(LightningCommand::Claim {
            escrow_id: item.escrow_id,
            preimage,
        });
        return Some(
            Review::new("You're claiming XCR", "Claim", cmd)
                .hero(format!("+{}", snap.show(item.xcr)))
                .summary(format!(
                    "You claim {} with the proof that you paid the invoice of {}.",
                    snap.show(item.xcr),
                    inv.sats_words()
                ))
                .detail("The proof becomes public on the Credits chain: that's how the payer sees the invoice was paid.")
                .line("Time limit", ln::date_words(item.expiry_unix)),
        );
    }
    None
}
