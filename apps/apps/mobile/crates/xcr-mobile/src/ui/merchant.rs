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

//! "Receipts, refunds and reserves", under the Send tab: pay a shop or exchange with an
//! encrypted receipt (travel-rule details and a one-time return address when wanted), take
//! customers' receipts and refund them privately, and check an exchange's proof of reserves.
//! A customer checking their own entry also types their customer id and the balance they
//! expect: the entry is checked against those, so it can't pass as someone else's.
//!
//! The wallet logic is shared with Credits Desktop (`xcr_wallet::merchant`). Money-moving actions
//! return a [`Review`] for the sheet.

use egui::{RichText, Ui};
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::payment_receipts::{RECEIPT_PREFIX, TravelRuleData, TravelRuleParty};
use xcr_sdk::reserves::{RESERVES_ENTRY_PREFIX, RESERVES_REPORT_PREFIX};
use xcr_sdk::{format_utc_minute, parse_decimal_xcr};
use xcr_wallet::merchant::{MerchantAction, ReceiptRow, read_receipt_link};

use super::Review;
use super::theme::{BODY, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Tone};
use crate::core::{Command, Controller, Network, Snapshot};

/// Which part is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Closed,
    Pay,
    Receipts,
    Reserves,
    /// Labelled requests, payments in and refunds from a till (`super::tills`).
    Tills,
    /// Warranty cards this shop issues (`super::warranty`).
    Warranties,
}

const SECTIONS: &[(Section, &str)] = &[
    (Section::Pay, "Pay"),
    (Section::Receipts, "Receipts"),
    (Section::Tills, "Tills"),
    (Section::Reserves, "Reserves"),
    (Section::Warranties, "Warranties"),
];

/// Which input a Paste button is filling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    PayTo,
    Receipt,
    ReservesSource,
    ReservesEntry,
    TillRefundTo,
    /// The customer, or a card a customer shows (`super::warranty`).
    Warranty(super::warranty::PasteField),
}

#[derive(Default)]
pub struct State {
    pub(super) section: Section,
    loaded_for: Option<(Address, Network)>,
    pay_to: String,
    pay_amount: String,
    no_return_address: bool,
    travel_rule: bool,
    me: TravelRuleParty,
    me_loaded: bool,
    exchange: String,
    their_account: String,
    their_customer_id: String,
    accept_code: String,
    refund: Option<(Hash32, String)>,
    reserves_source: String,
    reserves_entry: String,
    /// The customer's own id at the exchange and the balance they expect. Only ever typed by
    /// them, never filled in from the entry: they are what the entry is checked against.
    reserves_customer_id: String,
    reserves_balance: String,
    pub(super) paste: Option<PasteField>,
    pub(super) tills: super::tills::State,
    pub(super) warranty: super::warranty::IssueState,
}

impl State {
    /// Takes a receipt, reserves entry or report, or a payment link that asks for a receipt.
    pub(super) fn accept_code(&mut self, text: &str) -> bool {
        let t = text.trim();
        if t.starts_with(RECEIPT_PREFIX) {
            self.accept_code = t.to_owned();
            self.section = Section::Receipts;
        } else if t.starts_with(RESERVES_ENTRY_PREFIX) {
            self.reserves_entry = t.to_owned();
            self.section = Section::Reserves;
        } else if t.starts_with(RESERVES_REPORT_PREFIX) || t.ends_with("/api/reserves") {
            self.reserves_source = t.to_owned();
            self.section = Section::Reserves;
        } else if xcr_sdk::payment_receipts::receipt_url(t).is_some() {
            self.pay_to = t.to_owned();
            self.section = Section::Pay;
        } else {
            return false;
        }
        true
    }

    pub(super) fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let t = text.trim().to_owned();
        match field {
            PasteField::PayTo => self.pay_to = t,
            PasteField::Receipt => self.accept_code = t,
            PasteField::ReservesSource => self.reserves_source = t,
            PasteField::ReservesEntry => self.reserves_entry = t,
            PasteField::TillRefundTo => self.tills.deliver_paste(&t),
            PasteField::Warranty(f) => self.warranty.deliver_paste(f, &t),
        }
    }
}

fn act(ctrl: &Controller, a: MerchantAction) {
    ctrl.send(Command::Merchant(a));
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    let here = (snap.address, snap.network);
    if st.loaded_for != Some(here) {
        st.loaded_for = Some(here);
        st.me_loaded = false;
        act(ctrl, MerchantAction::Refresh);
    }
    if !st.me_loaded
        && let Some(p) = &snap.merchant.travel_profile
    {
        st.me = p.clone();
        st.me_loaded = true;
    }
    let mut review = None;
    if st.section == Section::Closed {
        st.section = Section::Pay;
    }
    // Five sections squeeze inside a single segmented track on 360 pt phones; use wrapped
    // accessible touch chips so every label stays legible at full size.
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(xcr_ui::space::XS, xcr_ui::space::XS);
        for &(section, label) in SECTIONS {
            if widgets::chip(ui, pal, label, st.section == section).clicked() {
                st.section = section;
            }
        }
    });
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = super::theme::SPACE_M;
        match st.section {
            Section::Closed => {}
            Section::Pay => review = pay(ui, pal, snap, ctrl, st),
            Section::Receipts => review = receipts(ui, pal, snap, ctrl, st),
            Section::Reserves => reserves(ui, pal, snap, ctrl, st),
            Section::Tills => review = super::tills::show(ui, pal, snap, ctrl, &mut st.tills),
            Section::Warranties => {
                review = super::warranty::issue(ui, pal, snap, ctrl, &mut st.warranty);
            }
        }
    });
    if std::mem::take(&mut st.tills.paste) {
        st.paste = Some(PasteField::TillRefundTo);
    }
    if let Some(f) = st.warranty.paste.take() {
        st.paste = Some(PasteField::Warranty(f));
    }
    if std::mem::take(&mut st.tills.go_receipts) {
        st.section = Section::Receipts;
    }
    review
}

// ---------------------------------------------------------------------------------------------
// Paying with a receipt
// ---------------------------------------------------------------------------------------------

fn pay(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "Your wallet hands the shop or exchange an encrypted receipt, never on the network. It \
         can carry a one-time return address for refunds, and the sender details exchanges must \
         record about who sends them money (the travel rule).",
    );
    if !snap.merchant.receipt_code.is_empty() {
        widgets::callout(
            ui,
            pal,
            Tone::Warning,
            "Receipt ready. Send it to the shop: it's encrypted for them only.",
        );
        ui.horizontal(|ui| {
            if widgets::pill(ui, pal, "Copy receipt").clicked() {
                ui.ctx().copy_text(snap.merchant.receipt_code.clone());
            }
            if widgets::pill(ui, pal, "Done").clicked() {
                act(ctrl, MerchantAction::DismissReceiptCode);
            }
        });
    }
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "Payment link or address",
        &mut st.pay_to,
        "xcr:…?receipt=http://…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::PayTo);
    }
    let to = st.pay_to.trim().to_owned();
    let link = (!to.is_empty()).then(|| read_receipt_link(&to));
    if let Some(Err(e)) = &link {
        widgets::error(ui, pal, e);
    }
    let info = link.and_then(Result::ok);
    if let Some(i) = &info {
        if i.wants_travel_rule {
            st.travel_rule = true;
        }
        if st.exchange.is_empty() && !i.vasp.is_empty() {
            st.exchange = i.vasp.clone();
        }
        widgets::note(
            ui,
            pal,
            &match &i.post_to {
                Some(_) => String::from("The receipt goes straight to them, encrypted."),
                None => String::from("You'll copy the receipt and send it yourself."),
            },
        );
    }
    let fixed = info.as_ref().and_then(|i| i.amount);
    if fixed.is_none() {
        widgets::amount(ui, pal, "Amount", &mut st.pay_amount, "XCR", None);
    }
    let mut with_return = !st.no_return_address;
    widgets::switch_row(
        ui,
        pal,
        "Return address for refunds",
        "A one-time address the shop can refund to",
        &mut with_return,
    );
    st.no_return_address = !with_return;
    let must = info.as_ref().is_some_and(|i| i.wants_travel_rule);
    widgets::switch_row(
        ui,
        pal,
        "Add my sender details",
        if must {
            "This exchange asks for them"
        } else {
            "Only when paying an exchange"
        },
        &mut st.travel_rule,
    );
    if must {
        st.travel_rule = true;
    }
    if st.travel_rule {
        travel_form(ui, pal, ctrl, snap, st);
    }

    let amount = fixed
        .or_else(|| parse_decimal_xcr(st.pay_amount.trim()))
        .filter(|a| !a.is_zero());
    let details = st.travel_rule.then(|| details(snap, st));
    let problem = details
        .as_ref()
        .and_then(|d| d.check().err().map(|e| e.to_string()));
    if let Some(p) = &problem {
        widgets::error(ui, pal, p);
    }
    let fee = if info.as_ref().is_some_and(|i| i.public_account) {
        Amount::ZERO
    } else {
        Amount::from_bits(MIN_BASE_FEE_BITS)
    };
    let (label, can) = match (&info, amount) {
        (None, _) => ("Paste a link or address", false),
        (_, None) => ("Enter an amount", false),
        (_, Some(a)) if a.saturating_add(fee) > snap.available() => ("Not enough XCR", false),
        _ if problem.is_some() => ("Complete the details", false),
        _ if snap.busy.is_some() => ("Please wait…", false),
        _ => ("Review payment", true),
    };
    ui.add_space(SPACE_S);
    let mut review = None;
    if widgets::primary(ui, pal, label, can).clicked()
        && let (Some(i), Some(amount)) = (info, amount)
    {
        let mut r = Review::new(
            "You're paying",
            "Pay",
            Command::Merchant(MerchantAction::PayWithReceipt {
                to,
                amount,
                memo: String::new(),
                travel_rule: details.clone().map(Box::new),
                return_address: with_return,
            }),
        )
        .hero(snap.show(amount))
        .address("To", i.recipient.clone())
        .line(
            "Network fee",
            if fee.is_zero() {
                String::from("Free (daily public transfer)")
            } else {
                snap.show(fee)
            },
        )
        .line(
            "Return address",
            if with_return {
                "Included"
            } else {
                "Not included"
            },
        )
        .line("Network", snap.network.label());
        if let Some(l) = crate::core::tills::label_of(Some(&i.invoice)) {
            r = r.line("Invoice", l);
        }
        if let Some(d) = &details {
            r = r.line("Your details", d.originator.display_name()).warn(
                "Your details go only to this exchange, inside the encrypted receipt. They're never put on the network.",
            );
        }
        review = Some(r.warn("Check the address. Payments can't be undone."));
    }
    review
}

fn travel_form(ui: &mut Ui, pal: &Palette, ctrl: &Controller, snap: &Snapshot, st: &mut State) {
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::group_header(ui, pal, "Your details");
        widgets::note(
            ui,
            pal,
            "Your name, plus your town and country, an id number, or date and place of birth.",
        );
        widgets::field(ui, pal, "Given names", &mut st.me.secondary_name, "Alice");
        widgets::field(ui, pal, "Family name", &mut st.me.primary_name, "Citizen");
        widgets::field(ui, pal, "Town", &mut st.me.town, "Hobart");
        widgets::field(ui, pal, "Country (2 letters)", &mut st.me.country, "AU");
        widgets::field(
            ui,
            pal,
            "Date of birth",
            &mut st.me.date_of_birth,
            "1990-04-30",
        );
        widgets::field(ui, pal, "Place of birth", &mut st.me.place_of_birth, "");
        ui.horizontal_wrapped(|ui| {
            if widgets::pill(ui, pal, "Remember on this phone").clicked() {
                let mut me = st.me.clone();
                me.account.clear();
                act(ctrl, MerchantAction::SaveTravelProfile(Box::new(me)));
            }
            if snap.merchant.travel_profile.is_some() && widgets::pill(ui, pal, "Forget").clicked()
            {
                act(ctrl, MerchantAction::ForgetTravelProfile);
                st.me = TravelRuleParty::default();
            }
        });
        widgets::group_header(ui, pal, "Your account at the exchange");
        widgets::field(ui, pal, "Exchange", &mut st.exchange, "Example Exchange");
        widgets::field(ui, pal, "Account", &mut st.their_account, "EX-88213");
        widgets::field(
            ui,
            pal,
            "Customer number (if any)",
            &mut st.their_customer_id,
            "",
        );
    });
}

fn details(snap: &Snapshot, st: &State) -> TravelRuleData {
    let mut originator = st.me.clone();
    originator.legal_person = false;
    originator.account = snap.address.short_hex();
    let mut d = TravelRuleData {
        beneficiary: TravelRuleParty {
            primary_name: st.me.primary_name.clone(),
            secondary_name: st.me.secondary_name.clone(),
            account: st.their_account.clone(),
            customer_id: st.their_customer_id.clone(),
            ..TravelRuleParty::default()
        },
        originator,
        originating_vasp: String::new(),
        beneficiary_vasp: st.exchange.clone(),
    };
    d.tidy();
    d
}

// ---------------------------------------------------------------------------------------------
// Receipts and refunds
// ---------------------------------------------------------------------------------------------

fn receipts(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) -> Option<Review> {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "For shops: keep a customer's receipt and refund to their one-time return address. You \
         never learn an address they use again.",
    );
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "A customer's receipt",
        &mut st.accept_code,
        "xcrreceipt1_…",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::Receipt);
    }
    let code = st.accept_code.trim().to_owned();
    let ok = code.starts_with(RECEIPT_PREFIX) && snap.busy.is_none();
    if widgets::primary(
        ui,
        pal,
        if code.is_empty() {
            "Paste a receipt"
        } else {
            "Check and keep"
        },
        ok,
    )
    .clicked()
    {
        act(ctrl, MerchantAction::AcceptReceipt { code });
        st.accept_code.clear();
    }
    let mut review = None;
    for r in &snap.merchant.receipts {
        if let Some(rv) = receipt_row(ui, pal, snap, st, r) {
            review = Some(rv);
        }
    }
    review
}

fn receipt_row(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    r: &ReceiptRow,
) -> Option<Review> {
    let mut review = None;
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(
            // The invoice reference came from the customer's payment link: untrusted text.
            RichText::new(format!(
                "{}  {}",
                snap.show(r.amount),
                crate::core::tills::label_of(Some(&r.invoice)).unwrap_or_default()
            ))
            .size(BODY)
            .strong()
            .color(pal.text),
        );
        widgets::note(
            ui,
            pal,
            &format!(
                "{} · from {}{}",
                format_utc_minute(r.received_unix),
                r.payer,
                if r.confirmed { " · confirmed" } else { "" }
            ),
        );
        if !r.travel_rule.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("Sender: {}", r.travel_rule))
                        .size(SUBHEAD)
                        .color(pal.text),
                );
                if widgets::pill(ui, pal, "Copy IVMS101").clicked() {
                    ui.ctx().copy_text(r.ivms101_json.clone());
                }
            });
        }
        if !r.refunded.is_zero() {
            widgets::note(ui, pal, &format!("Refunded {}", snap.show(r.refunded)));
        }
        if !r.can_refund {
            return;
        }
        match &mut st.refund {
            Some((id, amt)) if *id == r.id => {
                widgets::amount(ui, pal, "Refund", amt, "XCR", None);
                let a = parse_decimal_xcr(amt.trim()).filter(|a| !a.is_zero() && *a <= r.amount);
                if widgets::primary(ui, pal, "Review refund", a.is_some()).clicked()
                    && let Some(amount) = a
                {
                    review = Some(
                        Review::new(
                            "You're refunding",
                            "Refund",
                            Command::Merchant(MerchantAction::Refund {
                                receipt: r.id,
                                amount,
                            }),
                        )
                        .hero(snap.show(amount))
                        .line("Paid", snap.show(r.amount))
                        .line("To", "Customer's one-time return address")
                        .line(
                            "Network fee",
                            snap.show(Amount::from_bits(MIN_BASE_FEE_BITS)),
                        )
                        .warn("A return address takes one refund. Refunds can't be undone."),
                    );
                }
            }
            _ => {
                if widgets::pill(ui, pal, "Refund").clicked() {
                    st.refund = Some((r.id, r.amount.format_display().replace(" XCR", "")));
                }
            }
        }
    });
    review
}

// ---------------------------------------------------------------------------------------------
// Reserves
// ---------------------------------------------------------------------------------------------

/// What "Check reserves" sends, or what the button says while something is missing.
///
/// With an entry, the customer's id and the balance they expect are both required and come
/// from what they typed. A balance of zero would agree with any entry, so it counts as missing.
/// Without an entry only the report is checked, and nothing about the customer is sent.
fn reserves_request(st: &State) -> Result<MerchantAction, &'static str> {
    let report = st.reserves_source.trim();
    if report.is_empty() {
        return Err("Add the exchange's report");
    }
    let entry = st.reserves_entry.trim();
    if entry.is_empty() {
        return Ok(MerchantAction::CheckReserves {
            report: report.to_owned(),
            entry: String::new(),
            customer_id: String::new(),
            expected_balance: None,
        });
    }
    let customer_id = st.reserves_customer_id.trim();
    if customer_id.is_empty() {
        return Err("Enter your customer id");
    }
    let Some(expected) = parse_decimal_xcr(st.reserves_balance.trim()).filter(|a| !a.is_zero())
    else {
        return Err("Enter the balance you expect");
    };
    Ok(MerchantAction::CheckReserves {
        report: report.to_owned(),
        entry: entry.to_owned(),
        customer_id: customer_id.to_owned(),
        expected_balance: Some(expected),
    })
}

/// The customer's own id and the balance they expect, asked for once they add an entry.
fn own_balance_form(ui: &mut Ui, pal: &Palette, st: &mut State) {
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::group_header(ui, pal, "Check your own balance");
        widgets::note(
            ui,
            pal,
            "An entry alone doesn't show it was made for you. Type your customer id exactly as \
             the exchange has it (your account email or number), and the balance you expect \
             from your own records.",
        );
        widgets::field(
            ui,
            pal,
            "Your customer id",
            &mut st.reserves_customer_id,
            "alice@example.com",
        );
        let typed = st.reserves_balance.trim();
        let error = match parse_decimal_xcr(typed) {
            _ if typed.is_empty() => None,
            None => Some("Enter an amount like 5 or 2.50"),
            Some(a) if a.is_zero() => Some("Enter a balance above zero"),
            Some(_) => None,
        };
        widgets::amount_full(
            ui,
            pal,
            "Balance you expect",
            &mut st.reserves_balance,
            "XCR",
            "The least the exchange owes you",
            error,
            false,
        );
    });
}

fn reserves(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    ui.add_space(SPACE_S);
    widgets::note(
        ui,
        pal,
        "An exchange holding XCR for you can prove it holds at least what it owes every \
         customer, without showing anyone's balance. Add your entry, your customer id and the \
         balance you expect to check yours is counted.",
    );
    let (_, p1) = widgets::field_with_action(
        ui,
        pal,
        "The exchange's report",
        &mut st.reserves_source,
        "http://exchange/api/reserves",
        Some("Paste"),
    );
    if p1 {
        st.paste = Some(PasteField::ReservesSource);
    }
    let (_, p2) = widgets::field_with_action(
        ui,
        pal,
        "Your entry (optional)",
        &mut st.reserves_entry,
        "xcrreserve1_…",
        Some("Paste"),
    );
    if p2 {
        st.paste = Some(PasteField::ReservesEntry);
    }
    if !st.reserves_entry.trim().is_empty() {
        own_balance_form(ui, pal, st);
    }
    let request = reserves_request(st);
    let (label, can) = match &request {
        Err(missing) => (*missing, false),
        Ok(_) if snap.busy.is_some() => ("Please wait…", false),
        Ok(_) => ("Check reserves", true),
    };
    if widgets::primary(ui, pal, label, can).clicked()
        && let Ok(action) = request
    {
        act(ctrl, action);
    }
    if let Some(c) = &snap.merchant.reserves {
        widgets::callout(
            ui,
            pal,
            if c.ok { Tone::Info } else { Tone::Danger },
            &c.message,
        );
        widgets::note(
            ui,
            pal,
            &format!(
                "{} · made {} · {} entries · holds {} now",
                c.label,
                format_utc_minute(c.as_of_unix),
                c.entries,
                snap.show(c.asset_total_now)
            ),
        );
        if widgets::pill(ui, pal, "Clear").clicked() {
            act(ctrl, MerchantAction::DismissReserves);
        }
    }
}

#[cfg(test)]
mod tests {
    use xcr_sdk::reserves::{Liability, commit_liabilities};

    use super::*;

    const REPORT: &str = "http://exchange/api/reserves";

    fn xcr(text: &str) -> Amount {
        parse_decimal_xcr(text).unwrap()
    }

    /// A real entry, as the exchange would hand it to Alice.
    fn alice_entry() -> String {
        let owed = [Liability {
            customer_id: "alice@example".into(),
            balance: xcr("12.5"),
        }];
        let set = commit_liabilities("Example Exchange", 1_800_000_000, &owed, 0, [5; 32]).unwrap();
        set.entries[0].to_code()
    }

    fn typed(entry: &str, customer_id: &str, balance: &str) -> State {
        State {
            reserves_source: REPORT.into(),
            reserves_entry: entry.into(),
            reserves_customer_id: customer_id.into(),
            reserves_balance: balance.into(),
            ..State::default()
        }
    }

    #[test]
    fn an_entry_is_sent_with_the_id_and_balance_the_customer_typed() {
        let entry = alice_entry();
        let st = typed(&entry, "  alice@example ", "12.5");
        assert_eq!(
            reserves_request(&st),
            Ok(MerchantAction::CheckReserves {
                report: REPORT.into(),
                entry,
                customer_id: "alice@example".into(),
                expected_balance: Some(xcr("12.5")),
            })
        );
    }

    #[test]
    fn an_entry_is_not_sent_without_the_customers_own_id_and_balance() {
        let entry = alice_entry();
        for id in ["", "   "] {
            assert_eq!(
                reserves_request(&typed(&entry, id, "12.5")),
                Err("Enter your customer id")
            );
        }
        // Nothing typed, zero, and something that isn't an amount.
        for balance in ["", "0", "0.00", "1.2345678901234", "twelve"] {
            assert_eq!(
                reserves_request(&typed(&entry, "alice@example", balance)),
                Err("Enter the balance you expect"),
                "{balance:?}"
            );
        }
    }

    /// The entry names a customer and a balance, but those are the exchange's words: the
    /// customer's id and balance are never filled in from it.
    #[test]
    fn a_scanned_entry_does_not_fill_in_the_id_or_balance() {
        let mut st = State {
            reserves_source: REPORT.into(),
            ..State::default()
        };
        assert!(st.accept_code(&alice_entry()));
        assert_eq!(st.section, Section::Reserves);
        assert!(st.reserves_customer_id.is_empty());
        assert!(st.reserves_balance.is_empty());
        assert_eq!(reserves_request(&st), Err("Enter your customer id"));
        // Pasting it into the entry box is no different.
        st.deliver_paste(PasteField::ReservesEntry, &alice_entry());
        assert!(st.reserves_customer_id.is_empty());
        assert!(st.reserves_balance.is_empty());
    }

    #[test]
    fn a_report_alone_is_checked_without_anything_about_the_customer() {
        // Even with an id and balance left over from an earlier check.
        let st = typed("  ", "alice@example", "12.5");
        assert_eq!(
            reserves_request(&st),
            Ok(MerchantAction::CheckReserves {
                report: REPORT.into(),
                entry: String::new(),
                customer_id: String::new(),
                expected_balance: None,
            })
        );
        assert_eq!(
            reserves_request(&State::default()),
            Err("Add the exchange's report")
        );
    }
}
