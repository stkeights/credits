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

//! "Pay an invoice": the invoice, who pays it for you and for how much XCR, the review, and
//! afterwards the code to send them and where the payment stands.

use eframe::egui;
use xcr_primitives::{Address, Amount};
use xcr_sdk::parse_decimal_xcr;
use xcr_ui::{AmountInput, Button, Icon, TextField};

use super::{LightningUi, feeds, invoice_lines, qr_and_copy, rate_lines, refusal};
use crate::backend::UserCommand;
use crate::backend::lightning::LightningCommand;
use crate::kit;
use crate::lightning::{self as ln, LnItem, LnState};
use crate::review::{self, Review};
use crate::shell::Cx;

/// The privacy cost, said where the lock is made and on the review.
pub(super) const PUBLIC_WORDS: &str = "The lock is public. Anyone can see it on the Credits chain, and it carries the invoice's payment hash, which links this Lightning payment to your wallet.";

fn fee() -> Amount {
    Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS)
}

pub(super) fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut LightningUi) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(
        ui,
        &th,
        "Pay with XCR through someone with Lightning",
        |ui| {
            if st.invoice.trim().is_empty() {
                // Progressive disclosure: the three steps first, the form once there's an invoice
                // to pay.
                kit::para(
                    ui,
                    &th,
                    "1. Paste the shop's Lightning invoice. 2. Agree an XCR amount with someone who has Lightning, and lock it for them. 3. They pay the invoice and claim the XCR with the payment's proof. If they don't, it comes back to you after a time limit.",
                );
                let _ = TextField::new("Lightning invoice", &mut st.invoice)
                    .hint("Starts with lnbc or lntb")
                    .mono()
                    .show(ui, &th);
                return;
            }
            let inv = match ln::decode_invoice(&st.invoice, snap.active_mode) {
                Ok(i) => i,
                Err(e) => {
                    refusal(ui, &th, e.words());
                    another_invoice(ui, cx, st);
                    return;
                }
            };
            invoice_lines(ui, &th, &inv);
            let expiry = match ln::lock_expiry(&inv, kit::now_unix()) {
                Ok(x) => x,
                Err(e) => {
                    refusal(ui, &th, e.words());
                    another_invoice(ui, cx, st);
                    return;
                }
            };
            ui.add_space(6.0);
            form(ui, cx, st, &inv, expiry);
            another_invoice(ui, cx, st);
        },
    );
}

fn another_invoice(ui: &mut egui::Ui, cx: &Cx, st: &mut LightningUi) {
    if kit::tertiary(ui, &cx.th, "Use another invoice").clicked() {
        st.invoice.clear();
    }
}

/// Who pays it and for how much, then Review.
fn form(ui: &mut egui::Ui, cx: &Cx, st: &mut LightningUi, inv: &ln::Invoice, expiry: u64) {
    let (th, snap) = (cx.th, cx.snap);
    let maker = ln::parse_address(&st.maker);
    let maker_error = match maker {
        _ if st.maker.trim().is_empty() => None,
        None => Some(
            "That isn't a full Credits address. Ask them for their public address: address: and 64 letters and digits.",
        ),
        Some(a) if a == snap.account_address => Some(
            "That's this wallet's own address. Enter the address of the person with Lightning.",
        ),
        Some(_) => None,
    };
    let _ = TextField::new("Their Credits address", &mut st.maker)
        .hint("address: and 64 characters")
        .helper("The public address of the person with Lightning.")
        .error(maker_error)
        .mono()
        .show(ui, &th);
    let avail = snap.available_wallet_balance();
    let available = format!("Available: {}", snap.display_amount(avail));
    let _ = AmountInput::new("XCR you agreed", &mut st.xcr, "XCR")
        .available(&available)
        .show(ui, &th);
    let xcr = parse_decimal_xcr(st.xcr.trim()).filter(|a| !a.is_zero());
    if let Some(x) = xcr {
        rate_lines(ui, cx, inv.msat, x);
    }
    let _ = xcr_ui::Banner::info(PUBLIC_WORDS).show(ui, &th);
    ui.add_space(6.0);

    let total = xcr.map(|x| x.saturating_add(fee()));
    let missing = if maker.is_none_or(|a| a == snap.account_address) {
        Some(if st.maker.trim().is_empty() {
            "Enter their address"
        } else {
            "Check their address"
        })
    } else if xcr.is_none() {
        Some("Enter the XCR you agreed")
    } else if total.is_some_and(|t| t > avail) {
        Some("Not enough XCR")
    } else {
        None
    };
    let clicked = Button::primary("Review")
        .blocked(missing)
        .full_width()
        .show(ui, &th)
        .clicked();
    if clicked
        && missing.is_none()
        && let (Some(maker), Some(xcr)) = (maker, xcr)
    {
        review::request(ui.ctx(), review_lock(cx, inv, maker, xcr, expiry));
    }
}

/// What the lock does, before it is signed.
pub(super) fn review_lock(
    cx: &Cx,
    inv: &ln::Invoice,
    maker: Address,
    xcr: Amount,
    expiry: u64,
) -> Review {
    let snap = cx.snap;
    let cmd = UserCommand::Lightning(LightningCommand::Lock {
        invoice: inv.text.clone(),
        maker,
        xcr,
    });
    let mut r = Review::new("You're locking XCR for an invoice", "Lock", cmd)
        .hero(snap.display_amount(xcr))
        .summary(format!(
            "You lock {} for a Lightning invoice of {}. The person with Lightning gets it only by paying that invoice.",
            snap.display_amount(xcr),
            inv.sats_words()
        ))
        .detail(format!(
            "If they don't pay it by {}, it comes back to you automatically.",
            ln::date_words(expiry)
        ))
        .address("They can claim it", ln::full_address(&maker))
        .line("Invoice", inv.sats_words())
        .line("The shop says it's for", inv.description_shown());
    if let Some(rate) = ln::centisats_per_xcr(inv.msat, xcr) {
        r = r.line("Rate", ln::rate_words(rate));
        if let Some(w) = ln::reference_centisats(&feeds(snap), kit::now_unix())
            .and_then(|reference| ln::rate_check(rate, reference).warning())
        {
            r = r.warn(w);
        }
    }
    r.line("Time limit", ln::date_words(expiry))
        .line("Network fee", snap.display_amount(fee()))
        .line("Total", snap.display_amount(xcr.saturating_add(fee())))
        .warn(PUBLIC_WORDS)
}

/// One invoice you're paying, opened: where it stands and the code to send.
pub(super) fn item(
    ui: &mut egui::Ui,
    cx: &Cx,
    st: &mut LightningUi,
    item: &LnItem,
    state: LnState,
) {
    let th = cx.th;
    let who = item.other.short_hex();
    match state {
        LnState::NotSeen => {
            kit::note(
                ui,
                &th,
                &format!(
                    "Not on the network yet. If the lock went through it shows here within a minute; until then don't send the code. Time limit: {}.",
                    ln::date_words(item.expiry_unix)
                ),
            );
            if kit::now_unix() >= item.expiry_unix {
                forget(ui, cx, item);
            }
            return;
        }
        LnState::Waiting { until } => {
            kit::para(
                ui,
                &th,
                &format!(
                    "Waiting for {who}. Send them this code with the invoice in it. They can claim the XCR until {}; if they don't pay the invoice by then, it comes back to you automatically.",
                    ln::date_words(until)
                ),
            );
        }
        LnState::Paid => {
            super::fine(
                ui,
                &th,
                "Paid. The payment's proof is on the Credits chain, which means the invoice was paid: the shop has its money.",
            );
            forget(ui, cx, item);
            return;
        }
        LnState::ComingBack => {
            kit::note(
                ui,
                &th,
                &format!(
                    "Nobody paid the invoice before the time limit ({}). The XCR is coming back to you; this computer asks for it whenever it's online.",
                    ln::date_words(item.expiry_unix)
                ),
            );
            if kit::secondary(ui, &th, Icon::Undo, "Take it back now").clicked() {
                cx.send(UserCommand::Lightning(LightningCommand::TakeBack(
                    item.escrow_id,
                )));
            }
            return;
        }
        LnState::Returned => {
            kit::note(
                ui,
                &th,
                &format!(
                    "Returned to you after the time limit on {}. Nobody paid the invoice through this lock.",
                    ln::date_words(item.expiry_unix)
                ),
            );
            forget(ui, cx, item);
            return;
        }
    }
    let code = item.code();
    qr_and_copy(ui, cx, st, &code, "Code to send them");
}

/// Takes a finished payment off the list.
pub(super) fn forget(ui: &mut egui::Ui, cx: &Cx, item: &LnItem) {
    if kit::tertiary(ui, &cx.th, "Remove from this list").clicked() {
        cx.send(UserCommand::Lightning(LightningCommand::Forget(
            item.escrow_id,
        )));
    }
}
