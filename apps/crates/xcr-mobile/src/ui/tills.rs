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

//! "Tills", in the merchant tools under Pay (Pay › Merchant tools › Tills, three taps): ask for
//! a payment with a till's or an order's label, see the payments that came in with their
//! labels, refund one, and set this device up as a till.
//!
//! The order on screen follows how often each is used (Hick's law, progressive disclosure):
//! asking for a payment first, refunds second, and this device's setup last, folded away
//! once it is done. The logic is in `core::tills`; a refund goes through the review sheet.

use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use xcr_primitives::Address;
use xcr_sdk::{QrCode, format_utc_minute, parse_decimal_xcr};

use super::Review;
use super::theme::{BODY, Palette, SPACE_S};
use super::widgets::{self, Tone};
use crate::core::controller::tills::TillsCommand;
use crate::core::tills::{
    LABEL_CHARS, MAX_TILL, PaidIn, TillSetup, TillsView, clean_label, request_link,
};
use crate::core::{Command, Controller, Network, Snapshot};

/// A refund being written.
#[derive(Clone, Debug, Default)]
pub struct RefundForm {
    /// The payment it pays back, when it was picked from the list.
    pub paid: Option<PaidIn>,
    pub to: String,
    pub amount: String,
}

#[derive(Default)]
pub struct State {
    loaded_for: Option<(Address, Network)>,
    /// The balance when the list was last read: a change means a payment may have come in.
    seen_balance: Option<xcr_primitives::Amount>,
    setup_loaded: bool,
    /// The label on the request: this till's name, or an order's.
    label: String,
    amount: String,
    qr: Option<(String, QrCode)>,
    copied_at: Option<Instant>,
    pub(super) refund: Option<RefundForm>,
    /// This device's setup, as typed.
    name: String,
    several: bool,
    number: String,
    setup_open: bool,
    /// "Receipts" was tapped: the merchant tools open that section.
    pub(super) go_receipts: bool,
    /// The refund's Paste button was tapped.
    pub(super) paste: bool,
}

impl State {
    /// Opens the refund form for `paid`, or an empty one.
    pub fn open_refund(&mut self, paid: Option<PaidIn>) {
        let amount = paid
            .as_ref()
            .map(|p| crate::core::plain_xcr(p.left().bits()))
            .unwrap_or_default();
        self.refund = Some(RefundForm {
            paid,
            to: String::new(),
            amount,
        });
    }

    pub(super) fn deliver_paste(&mut self, text: &str) {
        if let Some(f) = &mut self.refund {
            f.to = text.trim().to_owned();
        }
    }
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let here = (snap.address, snap.network);
    // Read again when the wallet changes, and when the balance does: a payment may have come
    // in, and the list should show it without a pull to refresh.
    if st.loaded_for != Some(here) || st.seen_balance != Some(snap.balance) {
        // Another wallet (the duress PIN's decoy, say): nothing typed for the last one stays.
        if st.loaded_for.is_some_and(|w| w != here) {
            st.setup_loaded = false;
            st.refund = None;
            st.label.clear();
        }
        st.loaded_for = Some(here);
        st.seen_balance = Some(snap.balance);
        ctrl.send(Command::Tills(TillsCommand::Refresh));
    }
    if !st.setup_loaded && snap.tills.loaded_for == Some(here) {
        let s = &snap.tills.setup;
        st.name = s.name.clone();
        st.several = s.lane().is_some();
        st.number = s.lane().map(|n| n.to_string()).unwrap_or_default();
        st.setup_open = s.name.is_empty();
        if st.label.is_empty() {
            st.label = s.name.clone();
        }
        st.setup_loaded = true;
    }
    // Only what was read for this wallet is shown: right after the duress PIN's decoy opens,
    // the last wallet's till must not show while the decoy's is read.
    let empty = TillsView::default();
    let view = if snap.tills.loaded_for == Some(here) {
        &snap.tills
    } else {
        &empty
    };
    if st.refund.is_some() {
        return refund::refund_form(ui, pal, snap, view, st);
    }
    ask(ui, pal, snap, view, st);
    paid_in(ui, pal, snap, view, st);
    this_device(ui, pal, snap, view, ctrl, st);
    None
}

// ---------------------------------------------------------------------------------------------
// Asking for a payment
// ---------------------------------------------------------------------------------------------

fn ask(ui: &mut Ui, pal: &Palette, snap: &Snapshot, view: &TillsView, st: &mut State) {
    ui.add_space(SPACE_S);
    widgets::group_header(ui, pal, "Ask for a payment");
    widgets::note(
        ui,
        pal,
        "The customer scans this. Its label travels inside their payment, privately, so you \
         see which till or order it was for in Activity.",
    );
    let typed = st.label.trim().to_owned();
    let label = clean_label(&typed);
    widgets::field(
        ui,
        pal,
        "Label",
        &mut st.label,
        "Front counter, or Order 17",
    );
    if !typed.is_empty() && label.is_none() {
        widgets::error(
            ui,
            pal,
            &format!("Labels are up to {LABEL_CHARS} characters"),
        );
    }
    // The till's own name is one tap away after an order label (recognition over recall).
    let name = view.setup.name.clone();
    if !name.is_empty() && typed != name && widgets::chip(ui, pal, &name, false).clicked() {
        st.label = name;
    }
    widgets::amount(ui, pal, "Amount (optional)", &mut st.amount, "XCR", None);
    let amount = parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero());
    if !st.amount.trim().is_empty() && amount.is_none() {
        widgets::error(ui, pal, "Enter an amount like 5 or 2.50");
    }
    // The private address, so the label reaches only this wallet: a payment to a public
    // address carries no note.
    let target = if snap.stealth_code.is_empty() {
        snap.stealth_uri.clone()
    } else {
        snap.stealth_code.clone()
    };
    let link = request_link(&target, label.as_deref().unwrap_or(""), amount);
    if st.qr.as_ref().is_none_or(|(p, _)| *p != link) {
        st.qr = QrCode::encode_str(&link).ok().map(|q| (link.clone(), q));
    }
    ui.vertical_centered(|ui| {
        let size = ui.available_width().min(220.0);
        widgets::qr(ui, st.qr.as_ref().map(|(_, q)| q), size, pal.border);
        let words = match (amount, &label) {
            (Some(a), Some(l)) => format!("{} for {l}", snap.show(a)),
            (Some(a), None) => snap.show(a),
            (None, Some(l)) => format!("Any amount, for {l}"),
            (None, None) => String::from("Any amount, no label"),
        };
        ui.label(RichText::new(words).size(BODY).strong().color(pal.text));
    });
    let copied = st
        .copied_at
        .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
    if widgets::pill(ui, pal, if copied { "Copied" } else { "Copy link" }).clicked() {
        ui.ctx().copy_text(link);
        st.copied_at = Some(Instant::now());
        ui.ctx().request_repaint_after(Duration::from_secs(2));
    }
}

// ---------------------------------------------------------------------------------------------
// Payments in, and refunds
// ---------------------------------------------------------------------------------------------

fn paid_in(ui: &mut Ui, pal: &Palette, snap: &Snapshot, view: &TillsView, st: &mut State) {
    ui.add_space(SPACE_S);
    widgets::group_header(ui, pal, "Payments in");
    if view.paid_in.is_empty() {
        widgets::note(
            ui,
            pal,
            "Payments that come in show here, with their label, so you can refund one.",
        );
    }
    for p in &view.paid_in {
        pal.well().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let label = if p.label.is_empty() {
                "No label"
            } else {
                p.label.as_str()
            };
            ui.label(
                RichText::new(format!("{}  {label}", snap.show(p.amount)))
                    .size(BODY)
                    .strong()
                    .color(pal.text),
            );
            let mut when = format!("{} UTC", format_utc_minute(p.at_unix));
            if !p.refunded.is_zero() {
                when.push_str(&format!(" · refunded {}", snap.show(p.refunded)));
            }
            widgets::note(ui, pal, &when);
            if !p.left().is_zero() && widgets::pill(ui, pal, "Refund").clicked() {
                st.open_refund(Some(p.clone()));
            }
        });
    }
    ui.horizontal_wrapped(|ui| {
        if widgets::pill(ui, pal, "Another refund").clicked() {
            st.open_refund(None);
        }
        let receipts = snap
            .merchant
            .receipts
            .iter()
            .filter(|r| r.can_refund)
            .count();
        if receipts > 0 && widgets::pill(ui, pal, "Refund from a receipt").clicked() {
            st.go_receipts = true;
        }
    });
}

// ---------------------------------------------------------------------------------------------
// This device as a till
// ---------------------------------------------------------------------------------------------

fn this_device(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    view: &TillsView,
    ctrl: &Controller,
    st: &mut State,
) {
    ui.add_space(SPACE_S);
    widgets::group_header(ui, pal, "This phone as a till");
    let saved = &view.setup;
    if !st.setup_open {
        let words = match (saved.name.is_empty(), saved.lane()) {
            (true, _) => String::from("Not set up yet."),
            (false, Some(n)) => format!("{} · till {n}, refunds on its own lane", saved.name),
            (false, None) => format!("{} · the only device that refunds", saved.name),
        };
        widgets::note(ui, pal, &words);
        if widgets::pill(ui, pal, "Change").clicked() {
            st.setup_open = true;
        }
        return;
    }
    widgets::field(ui, pal, "Till name", &mut st.name, "Front counter");
    let name = clean_label(&st.name);
    if !st.name.trim().is_empty() && name.is_none() {
        widgets::error(
            ui,
            pal,
            &format!("Names are up to {LABEL_CHARS} characters"),
        );
    }
    widgets::switch_row(
        ui,
        pal,
        "Several devices refund",
        "Each gets its own number, so their refunds never clash",
        &mut st.several,
    );
    widgets::note(
        ui,
        pal,
        "Taking payments never clashes, however many tills you have: only sending from this \
         wallet on two devices at once can. Leave this off if this is the only one.",
    );
    let number = st
        .number
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=MAX_TILL).contains(n));
    if st.several {
        widgets::field(ui, pal, "This device's till number", &mut st.number, "2");
        if !st.number.trim().is_empty() && number.is_none() {
            widgets::error(ui, pal, &format!("Use a number from 1 to {MAX_TILL}"));
        }
        widgets::note(
            ui,
            pal,
            "Give every device a different number. A refund on a lane goes to a public, \
             registered address or @handle, so anyone can see it. A refund to a private \
             address goes the ordinary way.",
        );
    }
    // Privacy, said where the shop sets up: what can't stay private (DESIGN.md wording rules).
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Customers who pay in another token, converted as they pay, pay your public address \
         or @handle, not a private one-time address. Anyone can see those payments, and they \
         carry no label.",
    );
    let (label, can) = match (&name, st.several, number) {
        (None, ..) => ("Enter a till name", false),
        (_, true, None) => ("Enter this device's number", false),
        _ if snap.busy.is_some() => ("Please wait…", false),
        _ => ("Save", true),
    };
    if widgets::primary(ui, pal, label, can).clicked()
        && let Some(name) = name
    {
        let setup = TillSetup {
            name: name.clone(),
            number: if st.several { number } else { None },
        };
        ctrl.send(Command::Tills(TillsCommand::Save(setup)));
        if st.label.trim().is_empty() || st.label == saved.name {
            st.label = name;
        }
        st.setup_open = false;
    }
}

mod refund;
#[cfg(test)]
mod tests;
