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

//! "Tills" on Pay, Request (two clicks from the sidebar): ask for a payment with a till's or an
//! order's label, see the payments that came in with their labels, refund one, and set this
//! computer up as a till.
//!
//! Two columns on a wide window: the request a customer scans on the left, where the eye
//! starts, and what came in and the refunds on the right. This computer's setup is folded
//! under them once done (progressive disclosure). The rules are in [`crate::tills`], the same
//! as Credits Mobile's; a refund goes through the review dialog.

use std::time::{Duration, Instant};

use eframe::egui;
use xcr_primitives::Address;
use xcr_sdk::{QrCode, format_utc_minute, parse_decimal_xcr};
use xcr_ui::{AmountInput, Banner, Button, Icon, TextField, TextRole, space};

use crate::backend::tills::TillsCommand;
use crate::backend::{ActiveNetworkMode, UserCommand};
use crate::kit;
use crate::shell::Cx;
use crate::tills::{
    LABEL_CHARS, MAX_TILL, PaidIn, TillSetup, TillsView, clean_label, request_link,
};

fn fee() -> xcr_primitives::Amount {
    xcr_primitives::Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS)
}

/// An amount as typed into a form ("12.5"), without its unit or separators.
fn plain_xcr(a: xcr_primitives::Amount) -> String {
    let (w, f) = a.display_parts();
    let f = f.trim_end_matches('0').trim_end_matches('.');
    format!("{}{f}", w.replace(',', ""))
}

/// A refund being written.
#[derive(Clone, Debug, Default)]
pub struct RefundForm {
    /// The payment it pays back, when it was picked from the list.
    pub paid: Option<PaidIn>,
    pub to: String,
    pub amount: String,
}

#[derive(Default)]
pub struct TillsUi {
    loaded_for: Option<(Address, ActiveNetworkMode)>,
    /// The balance when the list was last read: a change means a payment may have come in.
    seen_balance: Option<xcr_primitives::Amount>,
    setup_loaded: bool,
    /// The label on the request: this till's name, or an order's.
    label: String,
    amount: String,
    qr: Option<(String, QrCode)>,
    copied_at: Option<Instant>,
    pub refund: Option<RefundForm>,
    name: String,
    several: bool,
    number: String,
    setup_open: bool,
    /// "Refund from a receipt" was clicked: the receipts card opens.
    pub go_receipts: bool,
}

impl TillsUi {
    /// Opens the refund form for `paid`, or an empty one.
    pub fn open_refund(&mut self, paid: Option<PaidIn>) {
        let amount = paid
            .as_ref()
            .map(|p| plain_xcr(p.left()))
            .unwrap_or_default();
        self.refund = Some(RefundForm {
            paid,
            to: String::new(),
            amount,
        });
    }
}

/// Draws the Tills card.
pub fn render(ui: &mut egui::Ui, cx: &Cx, st: &mut TillsUi) {
    let snap = cx.snap;
    if !snap.initialized || snap.locked {
        return;
    }
    let here = (snap.account_address, snap.active_mode);
    // Read again when the wallet changes, and when the balance does: a payment may have come
    // in, and the list should show it without a refresh button.
    if st.loaded_for != Some(here) || st.seen_balance != Some(snap.balance) {
        // Another wallet (the duress PIN's decoy, say): nothing typed for the last one stays.
        if st.loaded_for.is_some_and(|w| w != here) {
            st.setup_loaded = false;
            st.refund = None;
            st.label.clear();
        }
        st.loaded_for = Some(here);
        st.seen_balance = Some(snap.balance);
        cx.send(UserCommand::Tills(TillsCommand::Refresh));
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
    let th = cx.th;
    kit::card(ui, &th, "Tills", |ui| {
        kit::note(
            ui,
            &th,
            "For a shop with one or more tills: ask for a payment with a label, see what came \
             in, and refund.",
        );
        ui.add_space(space::SM);
        kit::split_ratio(
            ui,
            0.45,
            st,
            |ui, st| ask(ui, cx, view, st),
            |ui, st| {
                if st.refund.is_some() {
                    refund::refund_form(ui, cx, view, st);
                } else {
                    paid_in(ui, cx, view, st);
                }
            },
        );
        kit::divider(ui, &th);
        this_computer(ui, cx, view, st);
    });
}

// ---------------------------------------------------------------------------------------------
// Asking for a payment
// ---------------------------------------------------------------------------------------------

fn ask(ui: &mut egui::Ui, cx: &Cx, view: &TillsView, st: &mut TillsUi) {
    let (th, snap) = (cx.th, cx.snap);
    ui.label(
        TextRole::Headline
            .text("Ask for a payment")
            .color(th.pal.text),
    );
    kit::note(
        ui,
        &th,
        "The customer scans this. Its label travels inside their payment, privately, so you see \
         which till or order it was for in Activity.",
    );
    let typed = st.label.trim().to_owned();
    let label = clean_label(&typed);
    let too_long = format!("Labels are up to {LABEL_CHARS} characters");
    let _ = TextField::new("Label", &mut st.label)
        .hint("Front counter, or Order 17")
        .error((!typed.is_empty() && label.is_none()).then_some(too_long.as_str()))
        .show(ui, &th);
    // The till's own name is one click away after an order label (recognition over recall).
    let name = view.setup.name.clone();
    if !name.is_empty()
        && typed != name
        && kit::tertiary(ui, &th, &format!("Use \"{name}\""))
            .on_hover_text("This till's name")
            .clicked()
    {
        st.label = name;
    }
    ui.add_space(space::XS);
    let amount = parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero());
    let bad = (!st.amount.trim().is_empty() && amount.is_none())
        .then_some("Enter an amount like 5 or 2.50");
    let _ = AmountInput::new("Amount (optional)", &mut st.amount, "XCR")
        .error(bad)
        .show(ui, &th);
    // The private address, so the label reaches only this wallet: a payment to a public address
    // carries no note.
    let link = request_link(&snap.stealth_uri, label.as_deref().unwrap_or(""), amount);
    if st.qr.as_ref().is_none_or(|(p, _)| *p != link) {
        st.qr = QrCode::encode_str(&link).ok().map(|q| (link.clone(), q));
    }
    ui.add_space(space::SM);
    ui.vertical_centered(|ui| {
        xcr_ui::qr(
            ui,
            st.qr.as_ref().map(|(_, q)| q),
            200.0,
            th.pal.border,
            xcr_ui::radius::CARD,
        );
        let words = match (amount, &label) {
            (Some(a), Some(l)) => format!("{} for {l}", snap.display_amount(a)),
            (Some(a), None) => snap.display_amount(a),
            (None, Some(l)) => format!("Any amount, for {l}"),
            (None, None) => String::from("Any amount, no label"),
        };
        ui.label(TextRole::Headline.text(words).color(th.pal.text));
    });
    let copied = st
        .copied_at
        .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
    if kit::secondary(
        ui,
        &th,
        if copied { Icon::Check } else { Icon::Copy },
        if copied { "Copied" } else { "Copy link" },
    )
    .clicked()
    {
        ui.ctx().copy_text(link);
        st.copied_at = Some(Instant::now());
        ui.ctx().request_repaint_after(Duration::from_secs(2));
    }
}

// ---------------------------------------------------------------------------------------------
// Payments in, and refunds
// ---------------------------------------------------------------------------------------------

fn paid_in(ui: &mut egui::Ui, cx: &Cx, view: &TillsView, st: &mut TillsUi) {
    let (th, snap) = (cx.th, cx.snap);
    ui.label(TextRole::Headline.text("Payments in").color(th.pal.text));
    if view.paid_in.is_empty() {
        kit::note(
            ui,
            &th,
            "Payments that come in show here, with their label, so you can refund one.",
        );
    }
    for p in &view.paid_in {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                let label = if p.label.is_empty() {
                    "No label"
                } else {
                    p.label.as_str()
                };
                ui.label(
                    TextRole::Body
                        .text(format!("{}  {label}", snap.display_amount(p.amount)))
                        .color(th.pal.text),
                );
                let mut when = format_utc_minute(p.at_unix);
                if !p.refunded.is_zero() {
                    when.push_str(&format!(" · refunded {}", snap.display_amount(p.refunded)));
                }
                kit::note(ui, &th, &when);
            });
            if !p.left().is_zero() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if kit::secondary(ui, &th, Icon::Undo, "Refund").clicked() {
                        st.open_refund(Some(p.clone()));
                    }
                });
            }
        });
        kit::divider(ui, &th);
    }
    kit::button_row(ui, |ui| {
        if kit::tertiary(ui, &th, "Another refund").clicked() {
            st.open_refund(None);
        }
        let receipts = snap
            .merchant
            .receipts
            .iter()
            .filter(|r| r.can_refund)
            .count();
        if receipts > 0 && kit::tertiary(ui, &th, "Refund from a receipt").clicked() {
            st.go_receipts = true;
        }
    });
}

// ---------------------------------------------------------------------------------------------
// This computer as a till
// ---------------------------------------------------------------------------------------------

fn this_computer(ui: &mut egui::Ui, cx: &Cx, view: &TillsView, st: &mut TillsUi) {
    let th = cx.th;
    let saved = &view.setup;
    ui.label(
        TextRole::Headline
            .text("This computer as a till")
            .color(th.pal.text),
    );
    if !st.setup_open {
        let words = match (saved.name.is_empty(), saved.lane()) {
            (true, _) => String::from("Not set up yet."),
            (false, Some(n)) => format!("{} · till {n}, refunds on its own lane", saved.name),
            (false, None) => format!("{} · the only device that refunds", saved.name),
        };
        kit::note(ui, &th, &words);
        if kit::tertiary(ui, &th, "Change").clicked() {
            st.setup_open = true;
        }
        return;
    }
    kit::form(ui, |ui| {
        let name = clean_label(&st.name);
        let too_long = format!("Names are up to {LABEL_CHARS} characters");
        let name_error =
            (!st.name.trim().is_empty() && name.is_none()).then_some(too_long.as_str());
        let _ = TextField::new("Till name", &mut st.name)
            .hint("Front counter")
            .error(name_error)
            .show(ui, &th);
        ui.add_space(space::XS);
        let _ = kit::toggle_row(
            ui,
            &th,
            &mut st.several,
            "Several devices refund",
            "Each gets its own number, so their refunds never clash",
        );
        kit::note(
            ui,
            &th,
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
            let range = format!("Use a number from 1 to {MAX_TILL}");
            let number_error =
                (!st.number.trim().is_empty() && number.is_none()).then_some(range.as_str());
            let _ = TextField::new("This computer's till number", &mut st.number)
                .hint("2")
                .error(number_error)
                .show(ui, &th);
            kit::note(
                ui,
                &th,
                "Give every device a different number. A refund on a lane goes to a public, \
                 registered address or @handle, so anyone can see it. A refund to a private \
                 address goes the ordinary way.",
            );
        }
        // Privacy, said where the shop sets up: what can't stay private.
        let _ = Banner::info(
            "Customers who pay in another token, converted as they pay, pay your public address \
             or @handle, not a private one-time address. Anyone can see those payments, and \
             they carry no label.",
        )
        .show(ui, &th);
        ui.add_space(space::SM);
        let blocked = match (&name, st.several, number) {
            (None, ..) => Some("Enter a till name"),
            (_, true, None) => Some("Enter this computer's number"),
            _ => None,
        };
        if Button::primary("Save")
            .blocked(blocked)
            .show(ui, &th)
            .clicked()
            && let Some(name) = name
        {
            let setup = TillSetup {
                name: name.clone(),
                number: if st.several { number } else { None },
            };
            cx.send(UserCommand::Tills(TillsCommand::Save(setup)));
            if st.label.trim().is_empty() || st.label == saved.name {
                st.label = name;
            }
            st.setup_open = false;
        }
    });
}

/// The refund form and its review.
mod refund;
#[cfg(test)]
mod tests;
