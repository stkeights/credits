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

//! Warranty cards. A shop issues one in the merchant tools (Pay › Merchant tools › Warranties,
//! three taps from the Pay tab) and hands the customer the card; the customer keeps and shows
//! theirs under You (You › Warranties, two taps; `held`), where anyone can also check a card.
//!
//! A card is a deed the customer holds (`core::warranty`). Issuing signs, so it returns a
//! [`Review`] for the sheet; the form shows the card's exact text first, so what is signed is
//! what was read (Nielsen 1). The same words and checks as Credits Desktop's `warranty_tab`.

use egui::{RichText, Ui};
use xcr_cli::deeds_and_endorsements::deed_fee;
use xcr_sdk::QrCode;
use xcr_types::{Address, Hash32};

use super::Review;
use super::theme::{Palette, SPACE_S};
use super::widgets;
use crate::core::controller::warranty::WarrantyCommand;
use crate::core::untrusted;
use crate::core::warranty::{
    Draft, ITEM_BYTES, REFERENCE_CHARS, TERMS_CHARS, WarrantyView, date_text, new_number,
    plan_issue, today,
};
use crate::core::{Command, Controller, Network, Snapshot};

/// How long a card lasts, as offered: three common lengths, then a date of one's own. Few
/// choices, the usual ones first (Hick's law); none is picked until the shop picks.
const LENGTHS: [(&str, u32); 4] = [
    ("1 year", 1),
    ("2 years", 2),
    ("3 years", 3),
    ("Until a date", 0),
];

/// Receipts offered to link a card to, newest first.
const RECEIPTS_SHOWN: usize = 3;

/// Which input a Paste button is filling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    /// The customer's @handle or address (the shop's form).
    Customer,
    /// A card a customer shows the shop.
    Claim,
    /// A card this wallet was given, or one to check (You › Warranties).
    Card,
}

/// QR codes already encoded for the card on screen.
type QrParts = Vec<(String, QrCode)>;

/// The shop's side, inside the merchant tools.
#[derive(Default)]
pub struct IssueState {
    loaded_for: Option<(Address, Network)>,
    draft: Draft,
    /// Which of [`LENGTHS`] is picked.
    length: Option<usize>,
    voiding: Option<(Hash32, String)>,
    claim: String,
    qr: QrParts,
    pub(super) paste: Option<PasteField>,
}

impl IssueState {
    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        match field {
            PasteField::Customer => self.draft.customer = text.trim().to_owned(),
            _ => self.claim = text.trim().to_owned(),
        }
    }

    /// Fills the form as a shop would, for the screens' tests.
    pub fn fill_for_test(&mut self, customer: &str, item: &str, terms: &str) {
        self.draft.customer = customer.into();
        self.draft.item = item.into();
        self.draft.terms = terms.into();
        self.length = Some(1);
        self.draft.years = 2;
    }
}

/// Asks for the view again when the wallet or network changed. `true` when it was another
/// wallet's (the duress PIN's decoy, say), so nothing typed for it stays.
pub(super) fn follow_wallet(
    snap: &Snapshot,
    ctrl: &Controller,
    loaded_for: &mut Option<(Address, Network)>,
) -> bool {
    let here = (snap.address, snap.network);
    if *loaded_for == Some(here) {
        return false;
    }
    let other = loaded_for.is_some();
    *loaded_for = Some(here);
    ctrl.send(Command::Warranty(WarrantyCommand::Refresh));
    other
}

/// The view, only when it was read for the wallet and network open now.
pub(super) fn view_of(snap: &Snapshot) -> Option<&WarrantyView> {
    (snap.warranty.loaded_for == Some((snap.address, snap.network))).then_some(&snap.warranty)
}

/// Pay › Merchant tools › Warranties.
pub fn issue(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut IssueState,
) -> Option<Review> {
    if follow_wallet(snap, ctrl, &mut st.loaded_for) {
        *st = IssueState {
            loaded_for: st.loaded_for,
            ..IssueState::default()
        };
    }
    if st.draft.number.is_empty() {
        st.draft.number = new_number();
        st.draft.bought = date_text(today());
    }
    let empty = WarrantyView::default();
    let view = view_of(snap).unwrap_or(&empty);
    ui.add_space(SPACE_S);
    // Right after issuing: the card to hand over comes first, with what happens next.
    if let Some(card) = &view.just_issued {
        widgets::group_header(ui, pal, "Give the customer the card");
        widgets::note(
            ui,
            pal,
            "They scan it, or you send them the text. Their wallet keeps it with their \
             warranties and checks it against the deed.",
        );
        hand_over(ui, pal, &card.card, &card.deed_id, &mut st.qr);
    }
    widgets::note(
        ui,
        pal,
        "Give a customer a warranty for what they bought. The card is theirs to keep and show, \
         and anyone can check it came from this wallet.",
    );
    let review = form(ui, pal, snap, st);
    issued(ui, pal, ctrl, view, st);
    widgets::group_header(ui, pal, "A customer is claiming");
    widgets::note(
        ui,
        pal,
        "Paste or scan the card they show you. It's checked against the network and against \
         your own notes.",
    );
    check_box(
        ui,
        pal,
        snap,
        ctrl,
        &mut st.claim,
        &mut st.paste,
        PasteField::Claim,
    );
    review
}

fn form(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut IssueState) -> Option<Review> {
    widgets::group_header(ui, pal, "Issue a card");
    let d = &mut st.draft;
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Customer",
        &mut d.customer,
        "@handle or address: string",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::Customer);
    }
    widgets::field(ui, pal, "Item", &mut d.item, "Espresso machine EM-300");
    if d.item.trim().len() > ITEM_BYTES {
        widgets::error(ui, pal, &format!("Up to {ITEM_BYTES} letters"));
    }
    widgets::field(
        ui,
        pal,
        "Serial or order (optional)",
        &mut d.reference,
        "SN 4471-220",
    );
    if d.reference.trim().chars().count() > REFERENCE_CHARS {
        widgets::error(ui, pal, &format!("Up to {REFERENCE_CHARS} characters"));
    }
    receipt_link(ui, pal, snap, d);
    widgets::field(ui, pal, "Bought on", &mut d.bought, "2026-12-04");
    widgets::label(ui, pal, "Covered for");
    ui.horizontal_wrapped(|ui| {
        for (i, (label, years)) in LENGTHS.iter().enumerate() {
            if widgets::chip(ui, pal, label, st.length == Some(i)).clicked() {
                st.length = Some(i);
                d.years = *years;
            }
        }
    });
    if st.length == Some(LENGTHS.len() - 1) {
        widgets::field(ui, pal, "Covered until", &mut d.until, "2028-12-04");
    }
    widgets::field(
        ui,
        pal,
        "Terms",
        &mut d.terms,
        "Repair or replacement for faults in normal use.",
    );
    if d.terms.trim().chars().count() > TERMS_CHARS {
        widgets::error(
            ui,
            pal,
            &format!("Up to {TERMS_CHARS} letters: keep it short and plain"),
        );
    }
    let handle = snap.handle.trim().to_owned();
    let planned = if st.length.is_none() {
        Err("Pick how long it's covered")
    } else {
        plan_issue(&st.draft, &handle, &snap.address, today())
    };
    // The exact text the customer gets, before anything is signed.
    if let Ok(plan) = &planned {
        widgets::label(ui, pal, "The card, as the customer gets it");
        pal.card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                egui::Label::new(
                    RichText::new(plan.card.to_text())
                        .font(xcr_ui::mono(12.0))
                        .color(pal.text),
                )
                .wrap(),
            );
        });
        if handle.is_empty() {
            widgets::note(
                ui,
                pal,
                "This wallet has no @handle, so the card names the shop by its address only.",
            );
        }
    }
    let (label, can) = match &planned {
        Err(why) => (*why, false),
        Ok(_) if snap.available() < deed_fee() => ("Not enough XCR for the fee", false),
        Ok(_) if snap.busy.is_some() => ("Please wait…", false),
        Ok(_) => ("Review card", true),
    };
    ui.add_space(SPACE_S);
    if widgets::primary(ui, pal, label, can).clicked()
        && let Ok(plan) = planned
    {
        let card = &plan.card;
        let fp = card.fingerprint().to_hex();
        return Some(
            Review::new(
                "You're issuing a warranty card",
                "Issue card",
                Command::Warranty(WarrantyCommand::Issue(plan.clone())),
            )
            .summary(format!(
                "You give {} a warranty card for {}, as a deed their wallet holds.",
                plan.customer, card.item
            ))
            .hero(card.item.clone())
            .address("To", plan.customer.clone())
            .line(
                "Covered",
                format!("{} to {}", date_text(card.bought), date_text(card.until)),
            )
            .line("Card number", card.number.clone())
            .line("Fingerprint", format!("{}…", &fp[..16]))
            .line("Network fee", snap.show(deed_fee()))
            .line("Network", snap.network.label())
            .warn(
                "A card can't be taken back or changed once issued: the deed is the customer's. \
                 Check who gets it and the dates.",
            )
            .warn(
                "Only the card's fingerprint goes on the network. Give the customer the card \
                 afterwards, or they can't show what it covers.",
            ),
        );
    }
    None
}

/// Links the card to one of the receipts customers sent this wallet: it fills in the date and
/// the payment, so nothing is typed twice (recognition over recall).
fn receipt_link(ui: &mut Ui, pal: &Palette, snap: &Snapshot, d: &mut Draft) {
    if let Some(id) = d.receipt {
        widgets::note(
            ui,
            pal,
            &format!("Linked to payment {}…", &id.to_hex()[..12]),
        );
        if widgets::pill(ui, pal, "Unlink").clicked() {
            d.receipt = None;
        }
        return;
    }
    let receipts = &snap.merchant.receipts;
    if receipts.is_empty() {
        return;
    }
    widgets::label(ui, pal, "Or fill in from a receipt");
    let mut rows: Vec<_> = receipts.iter().collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.received_unix));
    for r in rows.into_iter().take(RECEIPTS_SHOWN) {
        // The invoice reference came from the customer's wallet: plain text only.
        let invoice = untrusted::shown(&r.invoice, 24);
        let label = format!(
            "{} · {} · {}",
            if invoice.is_empty() {
                "No invoice"
            } else {
                invoice.as_str()
            },
            snap.show(r.amount),
            xcr_sdk::utc_date_string(r.received_unix)
        );
        if widgets::pill(ui, pal, &label).clicked() {
            d.receipt = Some(r.id);
            d.bought = xcr_sdk::utc_date_string(r.received_unix);
            if d.reference.trim().is_empty() && !invoice.is_empty() {
                d.reference = untrusted::shown(&r.invoice, REFERENCE_CHARS);
            }
        }
    }
}

/// You › Warranties.
mod held;
/// The cards this wallet issued, and marking one void.
mod issued;
/// A card on screen, handing it over, and checking one.
mod show;

pub use held::HeldState;
pub(super) use held::show as show_held;
use issued::issued;
use show::{check_box, hand_over};

impl super::MobileApp {
    /// Opens You › Warranties, on one held card when `card` names it, e.g. for screenshots.
    pub fn open_warranties(&mut self, card: Option<Hash32>) {
        self.open(super::Route::Warranties);
        self.warranties.open = card;
    }

    /// Opens Pay › Merchant tools › Warranties with the form filled as a shop would, for the
    /// screens' tests.
    pub fn open_warranty_form(&mut self, customer: &str, item: &str, terms: &str) {
        self.open_merchant(super::MerchantScreen::Warranties);
        self.merchant.warranty.fill_for_test(customer, item, terms);
    }
}

#[cfg(test)]
mod tests;
