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

use eframe::egui;
use xcr_ui::{Button, Icon, TextField};

use super::{LightningUi, fine, invoice_lines, qr_and_copy, rate_lines, refusal, step};
use crate::backend::UserCommand;
use crate::backend::lightning::LightningCommand;
use crate::kit;
use crate::lightning::{self as ln, LnItem, LnState, MakerCheck};
use crate::review::{self, Review};
use crate::shell::Cx;

pub(super) fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut LightningUi) {
    let (th, snap) = (cx.th, cx.snap);
    kit::card(ui, &th, "Pay someone's Lightning invoice for XCR", |ui| {
        if st.code.trim().is_empty() {
            kit::para(
                ui,
                &th,
                "Someone with XCR locked it for you and sent you a code. Check it here first; only then pay their invoice from your own Lightning wallet, and claim the XCR here with the payment's proof.",
            );
        }
        let _ = TextField::new("Code from the person paying", &mut st.code)
            .hint("Starts with xcrlnpay1_")
            .mono()
            .show(ui, &th);
        if st.code.trim().is_empty() {
            return;
        }
        let code = match ln::parse_code(&st.code) {
            Ok(c) => c,
            Err(e) => return refusal(ui, &th, e.words()),
        };
        let inv = match ln::decode_invoice(&code.invoice, snap.active_mode) {
            Ok(i) => i,
            Err(e) => return refusal(ui, &th, e.words()),
        };
        invoice_lines(ui, &th, &inv);
        kit::kv(ui, &th, "You get", &snap.display_amount(code.xcr));
        rate_lines(ui, cx, inv.msat, code.xcr);
        // What the network said at its last reading; Check reads it again before keeping it.
        let check = ln::check_lock(
            &code,
            &inv,
            &snap.atomic_swaps.htlcs,
            &snap.account_address,
            kit::now_unix(),
        );
        check_words(ui, cx, &check);
        let kept = snap
            .lightning
            .items_for(snap.account_address, snap.active_mode)
            .iter()
            .any(|i| i.escrow_id == code.escrow_id);
        let label = if kept {
            "Check again"
        } else {
            "Check on the network"
        };
        if Button::primary(label)
            .icon(Icon::Refresh)
            .full_width()
            .show(ui, &th)
            .clicked()
        {
            cx.send(UserCommand::Lightning(LightningCommand::Check {
                code: st.code.trim().to_owned(),
            }));
            st.open = Some(code.escrow_id);
        }
        kit::note(
            ui,
            &th,
            "Once it checks out, it's kept on the right with the invoice to pay. Don't pay before that.",
        );
    });
}

/// The check, in words: safe to pay and until when, or why not.
fn check_words(ui: &mut egui::Ui, cx: &Cx, check: &MakerCheck) {
    let th = cx.th;
    match check {
        MakerCheck::Ready {
            expiry_unix, hurry, ..
        } => {
            fine(
                ui,
                &th,
                &format!(
                    "The lock is on the network, for this wallet, tied to this invoice, and holds this amount. You can claim it until {}.",
                    ln::date_words(*expiry_unix)
                ),
            );
            if *hurry {
                let _ = xcr_ui::Banner::warning(&format!(
                    "Only {} left. Pay and claim right away, or don't pay at all: after the time limit the XCR goes back to them even if you paid.",
                    ln::span_words(expiry_unix.saturating_sub(kit::now_unix()))
                ))
                .show(ui, &th);
            }
        }
        other => refusal(ui, &th, &other.refusal().unwrap_or_default()),
    }
}

/// One invoice you're paying for someone, opened: pay it, then claim with the proof.
pub(super) fn item(
    ui: &mut egui::Ui,
    cx: &Cx,
    st: &mut LightningUi,
    item: &LnItem,
    state: LnState,
) {
    let (th, snap) = (cx.th, cx.snap);
    match state {
        LnState::Paid => {
            fine(
                ui,
                &th,
                &format!("Claimed. {} is yours.", snap.display_amount(item.xcr)),
            );
            super::payer::forget(ui, cx, item);
            return;
        }
        LnState::ComingBack | LnState::Returned => {
            kit::note(
                ui,
                &th,
                &format!(
                    "Too late: the time limit passed on {}, so the XCR went back to the payer.",
                    ln::date_words(item.expiry_unix)
                ),
            );
            super::payer::forget(ui, cx, item);
            return;
        }
        LnState::NotSeen => {
            refusal(
                ui,
                &th,
                "This lock isn't on the network this computer uses right now. Don't pay until it shows again.",
            );
            return;
        }
        LnState::Waiting { .. } => {}
    }
    let Ok(inv) = ln::decode_invoice(&item.invoice, snap.active_mode) else {
        return;
    };
    let code = ln::LockCode {
        escrow_id: item.escrow_id,
        xcr: item.xcr,
        invoice: item.invoice.clone(),
    };
    let check = ln::check_lock(
        &code,
        &inv,
        &snap.atomic_swaps.htlcs,
        &snap.account_address,
        kit::now_unix(),
    );
    check_words(ui, cx, &check);
    if !matches!(check, MakerCheck::Ready { .. }) {
        return;
    }
    step(ui, &th, "1. Pay the invoice");
    kit::para(
        ui,
        &th,
        &format!(
            "Pay {} with your own Lightning wallet: copy the invoice, or show it as a QR code to a wallet on your phone.",
            inv.sats_words()
        ),
    );
    if st.invoice_qr_shown {
        qr_and_copy(ui, cx, st, &item.invoice, "Invoice");
    } else {
        kit::button_row(ui, |ui| {
            if kit::secondary(ui, &th, Icon::Copy, "Copy invoice").clicked() {
                ui.ctx().copy_text(item.invoice.clone());
            }
            if kit::secondary(ui, &th, Icon::QrCode, "Show as QR").clicked() {
                st.invoice_qr_shown = true;
            }
        });
    }
    step(ui, &th, "2. Claim the XCR");
    let pre = ln::parse_preimage(&st.proof);
    // Checked on this computer before anything is sent (error prevention): a wrong proof is
    // said here, not as a refusal from the network.
    let fits = pre.is_some_and(|p| ln::proof_fits(&p, &inv.payment_hash));
    let error = match (st.proof.trim().is_empty(), pre, fits) {
        (true, ..) | (false, Some(_), true) => None,
        (false, None, _) => Some("A payment proof is 64 letters and digits. Copy all of it."),
        (false, Some(_), false) => Some(
            "That isn't the proof for this invoice. Copy the proof of this payment, not another.",
        ),
    };
    let _ = TextField::new("Payment proof", &mut st.proof)
        .hint("64 characters your Lightning wallet shows after paying")
        .helper("Your Lightning wallet shows it with the payment, often as \"preimage\" or \"proof of payment\".")
        .error(error)
        .mono()
        .show(ui, &th);
    if fits {
        fine(ui, &th, "This proof fits the invoice.");
    }
    let blocked = match (st.proof.trim().is_empty(), fits) {
        (true, _) => Some("Paste the payment proof"),
        (false, false) => Some("Check the proof"),
        (false, true) => None,
    };
    let clicked = Button::primary("Claim")
        .blocked(blocked)
        .full_width()
        .show(ui, &th)
        .clicked();
    if clicked
        && blocked.is_none()
        && let Some(preimage) = pre
    {
        let cmd = UserCommand::Lightning(LightningCommand::Claim {
            escrow_id: item.escrow_id,
            preimage,
        });
        review::request(
            ui.ctx(),
            Review::new("You're claiming XCR", "Claim", cmd)
                .hero(snap.display_amount(item.xcr))
                .summary(format!(
                    "You claim {} with the proof that you paid the invoice of {}.",
                    snap.display_amount(item.xcr),
                    inv.sats_words()
                ))
                .detail("The proof becomes public on the Credits chain: that's how the payer sees the invoice was paid.")
                .line("Time limit", ln::date_words(item.expiry_unix)),
        );
    }
}
