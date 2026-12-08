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

//! "Warranty cards" on Pay, Request (two clicks from the sidebar, next to the receipts): a
//! shop issues a warranty for a sale and hands the customer the card; and "Warranties" on
//! Activity (`held`), where a customer keeps the cards they hold and anyone checks one.
//!
//! A card is a deed the customer holds (`crate::warranty`). Issuing signs, so it goes through
//! the review dialog; the form shows the card's exact text before that, so what is signed is
//! what was read (Nielsen 1, visibility of system status). Two columns on a wide window: the
//! form on the left, where the eye starts, and the cards already issued on the right.

use eframe::egui;
use xcr_primitives::{Address, Hash32};
use xcr_ui::{Banner, Button, Icon, TextField, TextRole, Tone, space};
use xcr_wallet::deed_fee;

use crate::backend::warranty::WarrantyCommand;
use crate::backend::{ActiveNetworkMode, UiSnapshot, UserCommand};
use crate::kit;
use crate::qr_sequence::{QrParts, animated_qr};
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::untrusted;
use crate::warranty::{
    Checked, Draft, ITEM_BYTES, IssuedCard, MAX_TEXT_BYTES, REFERENCE_CHARS, Standing, TERMS_CHARS,
    VOID_NOTE_CHARS, WarrantyCard, WarrantyView, contact_name, date_text, new_number, plan_issue,
    share_text, today,
};

/// The issuing card's title, which the command palette brings into view.
pub const ISSUE_TITLE: &str = "Warranty cards";

/// How long a card lasts, as offered: three common lengths, then a date of one's own. Few
/// choices, the usual ones first (Hick's law); none is picked until the shop picks.
const LENGTHS: [(&str, u32); 4] = [
    ("1 year", 1),
    ("2 years", 2),
    ("3 years", 3),
    ("Until a date", 0),
];

/// Receipts offered to link a card to, newest first.
const RECEIPTS_SHOWN: usize = 4;

/// The shop's side: the form, the card just issued and the void notes.
#[derive(Default)]
pub struct IssueUi {
    loaded_for: Option<(Address, ActiveNetworkMode)>,
    draft: Draft,
    /// Which of [`LENGTHS`] is picked.
    length: Option<usize>,
    /// The card whose void note is being written.
    voiding: Option<(Hash32, String)>,
    claim: String,
    qr: QrParts,
}

impl IssueUi {
    /// Fills the form as a shop would, for the screens' tests.
    #[cfg(test)]
    pub fn fill_for_test(&mut self, customer: &str, item: &str, terms: &str) {
        self.draft.customer = customer.into();
        self.draft.item = item.into();
        self.draft.terms = terms.into();
        self.length = Some(1);
        self.draft.years = 2;
    }
}

/// Asks for the view again when the wallet or network changed; clears what was typed for
/// another wallet (the duress PIN's decoy, say).
pub(crate) fn follow_wallet(
    cx: &Cx,
    loaded_for: &mut Option<(Address, ActiveNetworkMode)>,
) -> bool {
    let snap = cx.snap;
    let here = (snap.account_address, snap.active_mode);
    if *loaded_for == Some(here) {
        return false;
    }
    let other = loaded_for.is_some();
    *loaded_for = Some(here);
    cx.send(UserCommand::Warranty(WarrantyCommand::Refresh));
    other
}

/// The view, only when it was read for the wallet and network open now.
pub(crate) fn view_of(snap: &UiSnapshot) -> Option<&WarrantyView> {
    (snap.warranty.loaded_for == Some((snap.account_address, snap.active_mode)))
        .then_some(&snap.warranty)
}

/// Draws the "Warranty cards" card on Pay, Request.
pub fn render_issue(ui: &mut egui::Ui, cx: &Cx, st: &mut IssueUi) {
    let snap = cx.snap;
    if !snap.initialized || snap.locked {
        return;
    }
    if follow_wallet(cx, &mut st.loaded_for) {
        *st = IssueUi {
            loaded_for: st.loaded_for,
            ..IssueUi::default()
        };
    }
    if st.draft.number.is_empty() {
        st.draft.number = new_number();
        st.draft.bought = date_text(today());
    }
    let empty = WarrantyView::default();
    let view = view_of(snap).unwrap_or(&empty);
    let th = cx.th;
    kit::card(ui, &th, ISSUE_TITLE, |ui| {
        kit::note(
            ui,
            &th,
            "Give a customer a warranty for what they bought. The card is theirs to keep and \
             show, and anyone can check it came from this wallet.",
        );
        ui.add_space(space::SM);
        kit::split_ratio(
            ui,
            0.55,
            st,
            |ui, st| form(ui, cx, st),
            |ui, st| issued(ui, cx, view, st),
        );
    });
}

// ---------------------------------------------------------------------------------------------
// The form
// ---------------------------------------------------------------------------------------------

fn form(ui: &mut egui::Ui, cx: &Cx, st: &mut IssueUi) {
    let (th, snap) = (cx.th, cx.snap);
    ui.label(TextRole::Headline.text("Issue a card").color(th.pal.text));
    kit::form(ui, |ui| {
        let d = &mut st.draft;
        let _ = TextField::new("Customer", &mut d.customer)
            .hint("@handle or address: string")
            .helper("The card goes to their wallet. Ask them for it at the till.")
            .mono()
            .show(ui, &th);
        ui.add_space(space::XS);
        let item_long = format!("Up to {ITEM_BYTES} letters");
        let item_over = d.item.trim().len() > ITEM_BYTES;
        let _ = TextField::new("Item", &mut d.item)
            .hint("Espresso machine EM-300")
            .error(item_over.then_some(item_long.as_str()))
            .show(ui, &th);
        ui.add_space(space::XS);
        let ref_long = format!("Up to {REFERENCE_CHARS} characters");
        let ref_over = d.reference.trim().chars().count() > REFERENCE_CHARS;
        let _ = TextField::new("Serial or order (optional)", &mut d.reference)
            .hint("SN 4471-220")
            .error(ref_over.then_some(ref_long.as_str()))
            .show(ui, &th);
        ui.add_space(space::XS);
        receipt_link(ui, cx, d);
        let _ = TextField::new("Bought on", &mut d.bought)
            .hint("2026-12-04")
            .mono()
            .show(ui, &th);
        ui.add_space(space::XS);
        ui.label(
            TextRole::Caption
                .text("Covered for")
                .color(th.pal.text_muted),
        );
        ui.horizontal_wrapped(|ui| {
            for (i, (label, years)) in LENGTHS.iter().enumerate() {
                if ui.selectable_label(st.length == Some(i), *label).clicked() {
                    st.length = Some(i);
                    d.years = *years;
                }
            }
        });
        if st.length == Some(LENGTHS.len() - 1) {
            let _ = TextField::new("Covered until", &mut d.until)
                .hint("2028-12-04")
                .mono()
                .show(ui, &th);
        }
        ui.add_space(space::XS);
        let terms_long = format!("Up to {TERMS_CHARS} letters: keep it short and plain");
        let terms_over = d.terms.trim().chars().count() > TERMS_CHARS;
        let _ = TextField::new("Terms", &mut d.terms)
            .hint("Repair or replacement for faults in normal use.")
            .error(terms_over.then_some(terms_long.as_str()))
            .show(ui, &th);
    });
    let handle = snap.claimed_handle.trim().to_owned();
    let planned = if st.length.is_none() {
        Err("Pick how long it's covered")
    } else {
        plan_issue(&st.draft, &handle, &snap.account_address, today())
    };
    // The exact text the customer gets and the deed's fingerprint is of, before anything is
    // signed: nothing on the card is a surprise later.
    if let Ok(plan) = &planned {
        ui.add_space(space::SM);
        kit::subheading(ui, &th, "The card, as the customer gets it");
        th.pal.well().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(
                egui::Label::new(
                    egui::RichText::new(plan.card.to_text())
                        .font(xcr_ui::mono(12.0))
                        .color(th.pal.text),
                )
                .wrap(),
            );
        });
        if handle.is_empty() {
            kit::note(
                ui,
                &th,
                "This wallet has no @handle, so the card names the shop by its address only.",
            );
        }
    }
    ui.add_space(space::SM);
    let blocked = match &planned {
        Err(e) => Some(*e),
        Ok(_) if snap.available_wallet_balance() < deed_fee() => Some("Not enough XCR for the fee"),
        Ok(_) => None,
    };
    if Button::primary("Review card")
        .blocked(blocked)
        .show(ui, &th)
        .clicked()
        && let Ok(plan) = planned
    {
        let card = &plan.card;
        let fp = card.fingerprint().to_hex();
        review::request(
            ui.ctx(),
            Review::new(
                "You're issuing a warranty card",
                "Issue card",
                UserCommand::Warranty(WarrantyCommand::Issue(plan.clone())),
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
            .line("Network fee", deed_fee().format_display())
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
}

/// Links the card to one of the receipts customers sent this wallet: it fills in the item,
/// the date and the payment, so nothing is typed twice (recognition over recall).
fn receipt_link(ui: &mut egui::Ui, cx: &Cx, d: &mut Draft) {
    let (th, snap) = (cx.th, cx.snap);
    if let Some(id) = d.receipt {
        ui.horizontal(|ui| {
            kit::note(
                ui,
                &th,
                &format!("Linked to payment {}…", &id.to_hex()[..12]),
            );
            if kit::tertiary(ui, &th, "Unlink").clicked() {
                d.receipt = None;
            }
        });
        ui.add_space(space::XS);
        return;
    }
    let receipts = &snap.merchant.receipts;
    if receipts.is_empty() {
        return;
    }
    ui.label(
        TextRole::Caption
            .text("Or fill in from a receipt")
            .color(th.pal.text_muted),
    );
    ui.horizontal_wrapped(|ui| {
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
                snap.display_amount(r.amount),
                xcr_sdk::utc_date_string(r.received_unix)
            );
            if kit::tertiary(ui, &th, &label).clicked() {
                d.receipt = Some(r.id);
                d.bought = xcr_sdk::utc_date_string(r.received_unix);
                if d.reference.trim().is_empty() && !invoice.is_empty() {
                    d.reference = untrusted::shown(&r.invoice, REFERENCE_CHARS);
                }
            }
        }
    });
    ui.add_space(space::XS);
}

// ---------------------------------------------------------------------------------------------
// Cards issued
// ---------------------------------------------------------------------------------------------

fn issued(ui: &mut egui::Ui, cx: &Cx, view: &WarrantyView, st: &mut IssueUi) {
    let th = cx.th;
    // Right after issuing: the card to hand over, first, with what happens next.
    if let Some(card) = &view.just_issued {
        ui.label(
            TextRole::Headline
                .text("Give the customer the card")
                .color(th.pal.text),
        );
        kit::note(
            ui,
            &th,
            "They scan it, or you send them the text. Their wallet keeps it with their \
             warranties and checks it against the deed.",
        );
        hand_over(ui, cx, &card.card, &card.deed_id, &mut st.qr);
        kit::divider(ui, &th);
    }
    ui.label(
        TextRole::Headline
            .text("Cards you issued")
            .color(th.pal.text),
    );
    if view.issued.is_empty() {
        kit::note(
            ui,
            &th,
            "Cards you issue show here, so you can give one again.",
        );
    }
    let today = today();
    for i in view.issued.iter().take(20) {
        issued_row(ui, cx, i, today, st);
    }
    kit::divider(ui, &th);
    ui.label(
        TextRole::Headline
            .text("A customer is claiming")
            .color(th.pal.text),
    );
    kit::note(
        ui,
        &th,
        "Paste the card they show you. It's checked against the network and against your own \
         notes.",
    );
    check_box(ui, cx, &mut st.claim);
}

fn issued_row(ui: &mut egui::Ui, cx: &Cx, i: &IssuedCard, today: u32, st: &mut IssueUi) {
    let th = cx.th;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                TextRole::Body
                    .text(format!(
                        "{}  ·  {}",
                        untrusted::shown(&i.card.item, ITEM_BYTES),
                        untrusted::shown(&i.customer, 32)
                    ))
                    .color(th.pal.text),
            );
            let mut sub = i.card.standing_words(today);
            if let Some(v) = &i.void {
                sub = format!(
                    "Marked void here on {}{}",
                    xcr_sdk::utc_date_string(v.at_unix),
                    if v.note.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", v.note)
                    }
                );
            }
            kit::note(ui, &th, &sub);
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if i.void.is_none() && kit::tertiary(ui, &th, "Mark void").clicked() {
                st.voiding = Some((i.deed_id, String::new()));
            }
            let _ = kit::copy_button(ui, &th, &share_text(&i.card, &i.deed_id))
                .on_hover_text("Copy the card to give again");
        });
    });
    if let Some((id, note)) = st.voiding.as_mut().filter(|(id, _)| *id == i.deed_id) {
        // Said before the shop relies on it: the mark changes nothing for the customer, and
        // revoking a card isn't built (honest limits, no false sense of control).
        let _ = Banner::warning(
            "Only a note on this computer. The customer keeps the deed, nothing tells them, and \
             anyone checking the card elsewhere still finds it genuine. Revoking a card on the \
             network isn't built.",
        )
        .show(ui, &th);
        let long = format!("Up to {VOID_NOTE_CHARS} characters");
        let note_over = note.chars().count() > VOID_NOTE_CHARS;
        let _ = TextField::new("Why (optional)", note)
            .hint("Returned for a refund")
            .error(note_over.then_some(long.as_str()))
            .show(ui, &th);
        let id = *id;
        let note = note.trim().to_owned();
        kit::button_row(ui, |ui| {
            if Button::secondary("Mark void here")
                .blocked((note.chars().count() > VOID_NOTE_CHARS).then_some("Shorten the note"))
                .show(ui, &th)
                .clicked()
            {
                cx.send(UserCommand::Warranty(WarrantyCommand::Void {
                    deed_id: id,
                    note,
                }));
                st.voiding = None;
            }
            if kit::tertiary(ui, &th, "Cancel").clicked() {
                st.voiding = None;
            }
        });
    }
}

/// The card as text and as a QR code (a run of them when long), with Copy.
pub(crate) fn hand_over(
    ui: &mut egui::Ui,
    cx: &Cx,
    card: &WarrantyCard,
    deed_id: &Hash32,
    qr: &mut QrParts,
) {
    let th = cx.th;
    let text = share_text(card, deed_id);
    let parts =
        xcr_sdk::multipart_qr::split_into_parts(&text, xcr_sdk::multipart_qr::QR_PART_CHARS)
            .unwrap_or_default();
    animated_qr(ui, &th.pal, qr, &parts, 240.0);
    kit::copy_field(ui, &th, "The card", &text, true);
}

// ---------------------------------------------------------------------------------------------
// Showing and checking a card (both sides)
// ---------------------------------------------------------------------------------------------

/// What a card says, with who issued it. `issuer` is the deed's issuer from the network, the
/// only part of "which shop" the network vouches for; the `@handle` is the shop's own words.
pub(crate) fn card_details(
    ui: &mut egui::Ui,
    cx: &Cx,
    card: &WarrantyCard,
    issuer: Option<&Address>,
) {
    let (th, snap) = (cx.th, cx.snap);
    let (tone, icon) = match card.standing(today()) {
        Standing::Covered(_) => (Tone::Success, Icon::Confirmed),
        Standing::NotYet => (Tone::Info, Icon::Calendar),
        Standing::Ended(_) => (Tone::Neutral, Icon::Timer),
    };
    ui.label(
        TextRole::Headline
            .text(untrusted::shown(&card.item, ITEM_BYTES))
            .color(th.pal.text),
    );
    kit::status_line(ui, &th, tone, icon, &card.standing_words(today()));
    if !card.reference.is_empty() {
        kit::kv(
            ui,
            &th,
            "Serial or order",
            &untrusted::shown(&card.reference, REFERENCE_CHARS),
        );
    }
    kit::kv(ui, &th, "Bought", &date_text(card.bought));
    kit::kv(ui, &th, "Covered until", &date_text(card.until));
    kit::kv(ui, &th, "Card number", &card.number);
    if let Some(r) = card.receipt {
        kit::kv(ui, &th, "Payment", &format!("{}…", &r.to_hex()[..12]));
    }
    kit::subheading(ui, &th, "Terms");
    kit::para(ui, &th, &untrusted::shown(&card.terms, TERMS_CHARS));
    if let Some(a) = issuer {
        let contacts = snap
            .safety
            .notebook
            .contacts
            .iter()
            .map(|c| (c.name.as_str(), c.address.as_str()));
        let who = match (contact_name(contacts, a), card.shop.is_empty()) {
            (Some(name), _) => format!("Issued by {name}, a saved contact"),
            (None, false) => format!(
                "Issued by a shop that calls itself {}",
                untrusted::shown(&card.shop, 32)
            ),
            (None, true) => String::from("Issued by this address"),
        };
        kit::subheading(ui, &th, &who);
        kit::copy_field(
            ui,
            &th,
            "Shop's address",
            &xcr_primitives::hex_encode(a.as_bytes()),
            true,
        );
    } else if !card.shop.is_empty() {
        kit::kv(ui, &th, "Shop", &untrusted::shown(&card.shop, 32));
    }
}

/// A box to paste a card into and check it, and what the last check found.
pub(crate) fn check_box(ui: &mut egui::Ui, cx: &Cx, text: &mut String) {
    let th = cx.th;
    ui.add(
        kit::input_multiline(text)
            .hint_text("Credits warranty card 1 …")
            .font(xcr_ui::mono(12.0))
            .desired_rows(3)
            .desired_width(ui.available_width()),
    );
    let blocked = if text.trim().is_empty() {
        Some("Paste a card")
    } else if text.len() > MAX_TEXT_BYTES {
        Some("That's too long to be a card")
    } else {
        None
    };
    if Button::secondary("Check")
        .icon(Icon::Search)
        .blocked(blocked)
        .show(ui, &th)
        .clicked()
    {
        cx.send(UserCommand::Warranty(WarrantyCommand::Check {
            text: text.clone(),
        }));
    }
    if let Some(c) = view_of(cx.snap).and_then(|v| v.check.as_ref()) {
        checked(ui, cx, c);
    }
}

fn checked(ui: &mut egui::Ui, cx: &Cx, c: &Checked) {
    let th = cx.th;
    let me = cx.snap.account_address;
    ui.add_space(space::SM);
    th.pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let (tone, icon) = if c.verdict.is_genuine() {
            (Tone::Success, Icon::Confirmed)
        } else {
            (Tone::Danger, Icon::Warning)
        };
        kit::status_line(ui, &th, tone, icon, &c.verdict.words());
        if let Some(v) = &c.void {
            let _ = Banner::warning(&format!(
                "You marked this card void on {}{}. That note is only on this computer: the \
                 customer still holds the deed.",
                xcr_sdk::utc_date_string(v.at_unix),
                if v.note.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", v.note)
                }
            ))
            .show(ui, &th);
        }
        if let Some(d) = &c.deed {
            let holder = if d.holder == me {
                String::from("Held by this wallet")
            } else {
                format!("Held by {}", d.holder.short_hex())
            };
            kit::note(ui, &th, &holder);
        }
        card_details(ui, cx, &c.card, c.deed.as_ref().map(|d| &d.issuer));
        if kit::tertiary(ui, &th, "Clear").clicked() {
            cx.send(UserCommand::Warranty(WarrantyCommand::DismissCheck));
        }
    });
}

/// The customer's side, on Activity.
mod held;

pub use held::{HELD_TITLE, HeldUi, render_held};
