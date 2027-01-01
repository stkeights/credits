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

use egui::Ui;
use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;

use super::{PasteField, State, code_text, invoice_lines, qr_and_copy, rate_lines, scan_paste};
use crate::core::controller::lightning::LightningCommand;
use crate::core::lightning::{self as ln, LnItem, LnState};
use crate::core::{Command, Controller, Snapshot, fee, now_secs};
use crate::ui::Review;
use crate::ui::theme::Palette;
use crate::ui::widgets::{self, Tone};

/// The privacy cost, said where the lock is made and on the review.
pub(super) const PUBLIC_WORDS: &str = "The lock is public. Anyone can see it on the Credits chain, and it carries the invoice's payment hash, which links this Lightning payment to your wallet.";

pub(super) fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let mut review = None;
    let _ = xcr_ui::Card::new()
        .title("Pay with XCR through someone with Lightning")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            if st.invoice.trim().is_empty() {
                // Progressive disclosure: the three steps first, the form once there's an
                // invoice to pay.
                widgets::note(
                    ui,
                    pal,
                    "1. Scan or paste the shop's Lightning invoice. 2. Agree an XCR amount with someone who has Lightning, and lock it for them. 3. They pay the invoice and claim the XCR with the payment's proof. If they don't, it comes back to you after a time limit.",
                );
                let _ = widgets::field(
                    ui,
                    pal,
                    "Lightning invoice",
                    &mut st.invoice,
                    "Starts with lnbc or lntb",
                );
                scan_paste(ui, pal, st, PasteField::Invoice, true);
                return;
            }
            let inv = match ln::decode_invoice(&st.invoice, snap.network) {
                Ok(i) => i,
                Err(e) => {
                    widgets::error(ui, pal, e.words());
                    another_invoice(ui, pal, st);
                    return;
                }
            };
            invoice_lines(ui, pal, &inv);
            let expiry = match ln::lock_expiry(&inv, now_secs()) {
                Ok(x) => x,
                Err(e) => {
                    widgets::error(ui, pal, e.words());
                    another_invoice(ui, pal, st);
                    return;
                }
            };
            review = form(ui, pal, snap, st, &inv, expiry);
            another_invoice(ui, pal, st);
        });
    review
}

fn another_invoice(ui: &mut Ui, pal: &Palette, st: &mut State) {
    if widgets::tertiary(ui, pal, "Use another invoice").clicked() {
        st.invoice.clear();
    }
}

/// Who pays it and for how much, then Review.
fn form(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    inv: &ln::Invoice,
    expiry: u64,
) -> Option<Review> {
    let _ = widgets::field(
        ui,
        pal,
        "Their Credits address",
        &mut st.maker,
        "address: and 64 characters: the person with Lightning",
    );
    scan_paste(ui, pal, st, PasteField::Maker, false);
    let maker = ln::parse_address(&st.maker);
    if !st.maker.trim().is_empty() {
        match maker {
            None => widgets::error(
                ui,
                pal,
                "That isn't a full Credits address. Ask them for their public address: address: and 64 letters and digits.",
            ),
            Some(a) if a == snap.address => widgets::error(
                ui,
                pal,
                "That's this wallet's own address. Enter the address of the person with Lightning.",
            ),
            Some(_) => {}
        }
    }
    let _ = widgets::amount(ui, pal, "XCR you agreed", &mut st.xcr, "XCR", None);
    let xcr = parse_decimal_xcr(st.xcr.trim()).filter(|a| !a.is_zero());
    if let Some(x) = xcr {
        rate_lines(ui, pal, snap, inv.msat, x);
    }
    widgets::callout(ui, pal, Tone::Info, PUBLIC_WORDS);

    let total = xcr.map(|x| x.saturating_add(fee()));
    let missing = if maker.is_none_or(|a| a == snap.address) {
        Some(if st.maker.trim().is_empty() {
            "Enter their address"
        } else {
            "Check their address"
        })
    } else if xcr.is_none() {
        Some("Enter the XCR you agreed")
    } else if total.is_some_and(|t| t > snap.available()) {
        Some("Not enough XCR")
    } else {
        None
    };
    let label = missing.unwrap_or("Review");
    let can = missing.is_none() && snap.busy.is_none();
    if widgets::primary(ui, pal, label, can).clicked()
        && let (Some(maker), Some(xcr)) = (maker, xcr)
    {
        return Some(review(snap, inv, maker, xcr, expiry));
    }
    None
}

/// What the lock does, before it is signed.
pub(super) fn review(
    snap: &Snapshot,
    inv: &ln::Invoice,
    maker: xcr_primitives::Address,
    xcr: Amount,
    expiry: u64,
) -> Review {
    let cmd = Command::Lightning(LightningCommand::Lock {
        invoice: inv.text.clone(),
        maker,
        xcr,
    });
    let exact_xcr = xcr.format_display();
    let mut r = Review::new("You're locking XCR for an invoice", "Lock", cmd)
        .hero(format!("−{exact_xcr}"))
        .summary(format!(
            "You lock {exact_xcr} for a Lightning invoice of {}. The person with Lightning gets it only by paying that invoice.",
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
        if let Some(w) = ln::reference_centisats(&snap.market.feeds, now_secs())
            .and_then(|reference| ln::rate_check(rate, reference).warning())
        {
            r = r.warn(w);
        }
    }
    r.line("Time limit", ln::date_words(expiry))
        .line("Network fee", fee().format_display())
        .total("Total", xcr.saturating_add(fee()).format_display())
        .warn(PUBLIC_WORDS)
}

/// One invoice you're paying, opened: where it stands and the code to send.
pub(super) fn item(
    ui: &mut Ui,
    pal: &Palette,
    ctrl: &Controller,
    st: &mut State,
    item: &LnItem,
    state: LnState,
) {
    let who = item.other.short_hex();
    match state {
        LnState::NotSeen => {
            widgets::note(
                ui,
                pal,
                &format!(
                    "Not on the network yet. If the lock went through it shows here within a minute; until then don't send the code. Time limit: {}.",
                    ln::date_words(item.expiry_unix)
                ),
            );
            if now_secs() >= item.expiry_unix {
                forget(ui, pal, ctrl, item);
            }
            return;
        }
        LnState::Waiting { until } => widgets::note(
            ui,
            pal,
            &format!(
                "Waiting for {who}. Send them this code with the invoice in it. They can claim the XCR until {}; if they don't pay the invoice by then, it comes back to you automatically.",
                ln::date_words(until)
            ),
        ),
        LnState::Paid => {
            widgets::ok_line(
                ui,
                pal,
                "Paid. The payment's proof is on the Credits chain, which means the invoice was paid: the shop has its money.",
            );
            forget(ui, pal, ctrl, item);
            return;
        }
        LnState::ComingBack => {
            widgets::note(
                ui,
                pal,
                &format!(
                    "Nobody paid the invoice before the time limit ({}). The XCR is coming back to you; this phone asks for it whenever it's online.",
                    ln::date_words(item.expiry_unix)
                ),
            );
            if widgets::secondary(ui, pal, "Take it back now").clicked() {
                ctrl.send(Command::Lightning(LightningCommand::TakeBack(
                    item.escrow_id,
                )));
            }
            return;
        }
        LnState::Returned => {
            widgets::note(
                ui,
                pal,
                &format!(
                    "Returned to you after the time limit on {}. Nobody paid the invoice through this lock.",
                    ln::date_words(item.expiry_unix)
                ),
            );
            forget(ui, pal, ctrl, item);
            return;
        }
    }
    let code = item.code();
    qr_and_copy(ui, pal, st, &code, "Copy code");
    code_text(ui, pal, &code);
}

/// Takes a finished payment off the list.
pub(super) fn forget(ui: &mut Ui, pal: &Palette, ctrl: &Controller, item: &LnItem) {
    if widgets::tertiary(ui, pal, "Remove from this list").clicked() {
        ctrl.send(Command::Lightning(LightningCommand::Forget(item.escrow_id)));
    }
}
