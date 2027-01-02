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

//! Tills: payment requests that carry a till or order label, which label a payment came in
//! with, and refunds from a till.
//!
//! - **Labels.** A till's request is an ordinary `xcr:` payment request with the label as its
//!   invoice reference (`inv=`, `xcr_sdk::PaymentRequestUri`). The payer's wallet puts that
//!   reference first in the payment's private note ("Till 2", or "Till 2: 2 coffees" with a
//!   note), so it reaches only this wallet. The payer can change it, so a label read back is
//!   untrusted text and is always made safe to show ([`crate::untrusted`]).
//! - **Lanes.** The network numbers each wallet's payments so none is made twice. Receiving
//!   never takes a number, so any number of tills can take payments into one wallet at once.
//!   Sending does: two devices that send from one wallet at the same moment can take the same
//!   number, and one of them is refused. A device given its own till number sends its refunds
//!   on that payment lane (`xcr_sdk::sign_parallel_lane_pay`), which has numbers of its own.
//!   A lane payment goes to a public, registered address, so a refund to a private address
//!   goes the ordinary way.
//!
//! The till's name, its number and the refunds it made are kept in an encrypted book per
//! wallet and network under the wallet's data folder, so a decoy session's book stays in its
//! own folder. The same rules and words as Credits Mobile's `core::tills`.

use std::path::{Path, PathBuf};

use xcr_primitives::{Address, Amount};
use xcr_sdk::history::EncryptedActivityLog;
use xcr_sdk::{ActivityEntry, PaymentRequestUri, Recipient, parse_decimal_xcr, parse_recipient};

use crate::backend::ActiveNetworkMode;
use crate::untrusted;

/// The longest label, in characters. Short enough to read on a receipt line and to leave room
/// for a note in the payment's 64-character memo.
pub const LABEL_CHARS: usize = 32;
/// The highest till number. Till `n` sends on payment lane `n`.
pub const MAX_TILL: u32 = 99;
/// Payments shown on the Tills card, newest first.
pub const PAID_IN_SHOWN: usize = 20;

/// The book's entry kinds.
const KIND_SETUP: &str = "till_setup";
const KIND_REFUND: &str = "till_refund";

/// This device as a till: its name and, when several devices refund from this wallet, its
/// number (which is also its payment lane).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TillSetup {
    pub name: String,
    pub number: Option<u32>,
}

impl TillSetup {
    /// The payment lane this device's refunds use, if it has one.
    pub fn lane(&self) -> Option<u32> {
        self.number.filter(|n| (1..=MAX_TILL).contains(n))
    }
}

/// A payment that came in, as the Tills screen lists it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaidIn {
    pub at_unix: u64,
    pub amount: Amount,
    /// The label it came with, already made safe to show. Empty when it had none.
    pub label: String,
    /// What this device has refunded of it.
    pub refunded: Amount,
}

impl PaidIn {
    /// How this payment is named in the book of refunds.
    pub fn key(&self) -> String {
        paid_in_key(self.at_unix, self.amount)
    }

    /// What can still be refunded.
    pub fn left(&self) -> Amount {
        self.amount
            .checked_sub(self.refunded)
            .unwrap_or(Amount::ZERO)
    }
}

fn paid_in_key(at_unix: u64, amount: Amount) -> String {
    format!("{at_unix}:{}", amount.bits())
}

/// What the Tills screen shows, for the wallet and network it was read for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TillsView {
    pub loaded_for: Option<(Address, ActiveNetworkMode)>,
    pub setup: TillSetup,
    /// Payments that came in, newest first.
    pub paid_in: Vec<PaidIn>,
}

// ---------------------------------------------------------------------------------------------
// Labels
// ---------------------------------------------------------------------------------------------

/// A label as typed, brought to one plain line. `None` when it is empty or too long: the till
/// says so instead of cutting it short, so what the payer sees is what was typed.
pub fn clean_label(text: &str) -> Option<String> {
    let s = untrusted::shown(text, usize::MAX);
    (!s.is_empty() && s.chars().count() <= LABEL_CHARS).then_some(s)
}

/// The payment request a till shows: `address` with the label as its invoice reference, and
/// the amount when one is asked for.
pub fn request_link(address: &str, label: &str, amount: Option<Amount>) -> String {
    let mut req = PaymentRequestUri::new(address);
    if let Some(l) = clean_label(label) {
        req = req.with_invoice(l);
    }
    if let Some(a) = amount.filter(|a| !a.is_zero()) {
        req = req.with_amount(a);
    }
    req.to_uri()
}

/// The label an incoming payment's note carries, made safe to show, or `None` without one.
pub fn label_of(memo: Option<&str>) -> Option<String> {
    let s = untrusted::shown(memo?, LABEL_CHARS);
    (!s.is_empty()).then_some(s)
}

/// Private payments just collected, as `(amount, note)`, split into the ones that came with a
/// label (each gets its own activity line, "Received 4.95 XCR for Till 2") and the total of
/// the rest. Money moved from the same person's old wallet is never shown as labelled.
pub fn split_incoming<'a>(
    payments: impl IntoIterator<Item = (Amount, Option<&'a str>)>,
) -> (Vec<(Amount, String)>, Amount) {
    let mut labelled = Vec::new();
    let mut rest = Amount::ZERO;
    for (amount, memo) in payments {
        let label = (xcr_sdk::kind_for_private_payment(memo) == xcr_sdk::KIND_RECEIVED)
            .then(|| label_of(memo))
            .flatten();
        match label {
            Some(l) => labelled.push((amount, l)),
            None => rest = rest.saturating_add(amount),
        }
    }
    (labelled, rest)
}

// ---------------------------------------------------------------------------------------------
// Refunds
// ---------------------------------------------------------------------------------------------

/// How a refund leaves this wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefundRoute {
    /// On this device's own payment lane, so tills never take the same number.
    Lane(u32),
    /// In the wallet's ordinary order, like any payment.
    Ordinary,
}

/// The lane when this device has one and the refund goes to a public address or `@handle`;
/// the ordinary way otherwise. A lane payment can only go to a public, registered address.
pub fn refund_route(to: &Recipient, lane: Option<u32>) -> RefundRoute {
    match (lane, to) {
        (Some(l), Recipient::Account(_) | Recipient::Handle(_)) => RefundRoute::Lane(l),
        _ => RefundRoute::Ordinary,
    }
}

/// How a refund leaves, in words for the review sheet.
pub fn route_words(route: RefundRoute, to: &Recipient) -> &'static str {
    match route {
        RefundRoute::Lane(_) => "On this till's own lane",
        RefundRoute::Ordinary if matches!(to, Recipient::Account(_) | Recipient::Handle(_)) => {
            "The ordinary way"
        }
        RefundRoute::Ordinary => "Privately, the ordinary way",
    }
}

/// A refund, checked and ready for the review sheet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefundPlan {
    pub to: Recipient,
    pub amount: Amount,
    pub route: RefundRoute,
    /// The private note an ordinary refund carries ("Refund: Till 2"). A lane payment has no
    /// note.
    pub note: String,
    /// The payment it pays back, by its [`PaidIn::key`].
    pub paid_in: Option<String>,
}

/// Checks a refund before the review sheet. The error is what the button says.
pub fn plan_refund(
    to_text: &str,
    amount_text: &str,
    paid: Option<&PaidIn>,
    lane: Option<u32>,
    available: Amount,
    fee: Amount,
) -> Result<RefundPlan, &'static str> {
    if to_text.trim().is_empty() {
        return Err("Enter who gets the refund");
    }
    let to = parse_recipient(to_text)
        .map_err(|_| "Check the address")?
        .recipient;
    let amount_text = amount_text.trim();
    if amount_text.is_empty() {
        return Err("Enter an amount");
    }
    let amount = parse_decimal_xcr(amount_text)
        .filter(|a| !a.is_zero())
        .ok_or("Enter an amount like 5 or 2.50")?;
    if let Some(p) = paid
        && amount > p.left()
    {
        return Err(if p.refunded.is_zero() {
            "That's more than they paid"
        } else {
            "That's more than is left to refund"
        });
    }
    if amount.saturating_add(fee) > available {
        return Err("Not enough XCR");
    }
    let note = match paid.map(|p| p.label.as_str()).filter(|l| !l.is_empty()) {
        Some(l) => format!("Refund: {l}"),
        None => String::from("Refund"),
    };
    Ok(RefundPlan {
        route: refund_route(&to, lane),
        to,
        amount,
        note,
        paid_in: paid.map(PaidIn::key),
    })
}

// ---------------------------------------------------------------------------------------------
// The book
// ---------------------------------------------------------------------------------------------

/// The till book's file for one wallet on one network.
pub fn till_book_file(dir: &Path, wallet: &Address, net: &str) -> PathBuf {
    dir.join(format!("tills-{}-{net}.dat", wallet.short_hex()))
}

fn append(path: &Path, seed: &[u8; 32], kind: &str, amount: Amount, reference: String) -> bool {
    let mut log = EncryptedActivityLog::load(path, seed);
    let r = xcr_crypto::os_random_32();
    let nonce = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]]);
    log.record_now(kind, amount, reference, "");
    log.save(path, seed, nonce).is_ok()
}

/// Saves this device's name and number. `false` if it couldn't be written.
pub fn save_setup(path: &Path, seed: &[u8; 32], setup: &TillSetup) -> bool {
    let number = u128::from(setup.lane().unwrap_or(0));
    append(
        path,
        seed,
        KIND_SETUP,
        Amount::from_bits(number),
        setup.name.clone(),
    )
}

/// Writes down a refund of `amount` against the payment named `key`.
pub fn save_refund(path: &Path, seed: &[u8; 32], key: &str, amount: Amount) -> bool {
    append(path, seed, KIND_REFUND, amount, key.to_owned())
}

/// The latest setup in the book.
pub fn load_setup(path: &Path, seed: &[u8; 32]) -> TillSetup {
    EncryptedActivityLog::load(path, seed)
        .entries()
        .iter()
        .rev()
        .find(|e| e.kind == KIND_SETUP)
        .map(|e| TillSetup {
            name: untrusted::shown(&e.reference, LABEL_CHARS),
            number: u32::try_from(e.amount.bits()).ok().filter(|n| *n > 0),
        })
        .unwrap_or_default()
}

/// The payments that came in, newest first, with what this device refunded of each.
pub fn paid_in(history: &[ActivityEntry], book: &Path, seed: &[u8; 32]) -> Vec<PaidIn> {
    let refunds = EncryptedActivityLog::load(book, seed);
    history
        .iter()
        .rev()
        .filter(|e| e.kind == xcr_sdk::KIND_RECEIVED)
        .take(PAID_IN_SHOWN)
        .map(|e| {
            let key = paid_in_key(e.timestamp_unix, e.amount);
            let refunded = refunds
                .entries()
                .iter()
                .filter(|r| r.kind == KIND_REFUND && r.reference == key)
                .fold(Amount::ZERO, |s, r| s.saturating_add(r.amount));
            PaidIn {
                at_unix: e.timestamp_unix,
                amount: e.amount,
                label: label_of(Some(&e.memo)).unwrap_or_default(),
                refunded,
            }
        })
        .collect()
}

/// The sample wallet as a shop's till, for the screens' tests: "Front counter", till 2 of
/// several, and three payments in, one already partly refunded.
#[cfg(test)]
pub(crate) fn demo_tills(me: Address, mode: ActiveNetworkMode) -> TillsView {
    // A time on Thu 3 Dec 2026, UTC.
    const DAY: u64 = 1_796_256_000;
    let m = xcr_primitives::BITS_PER_CREDIT / 1_000_000;
    let paid = |at: u64, micros: u128, label: &str, refunded: u128| PaidIn {
        at_unix: DAY + at,
        amount: Amount::from_bits(micros * m),
        label: label.into(),
        refunded: Amount::from_bits(refunded * m),
    };
    TillsView {
        loaded_for: Some((me, mode)),
        setup: TillSetup {
            name: String::from("Front counter"),
            number: Some(2),
        },
        paid_in: vec![
            paid(14 * 3_600 + 12 * 60, 4_950_000, "Front counter", 0),
            paid(13 * 3_600 + 40 * 60, 18_000_000, "Order 17", 6_000_000),
            paid(11 * 3_600 + 5 * 60, 2_500_000, "", 0),
        ],
    }
}

#[cfg(test)]
mod tests;
