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

//! The tax report's arithmetic: what came in and went out in one UTC calendar year, what it was
//! worth in a local currency, and the gain or loss on what left, by first in, first out or by
//! average cost. Pure: no files, no clock, no network, so the same history always gives the
//! same report.
//!
//! Money is counted in millionths of the currency ("micros") as `i128`, and only rounded to
//! cents when shown, so a report never loses a cent to rounding along the way. Nothing here
//! makes a price up: a payment without one stays without one, and every total says what it
//! leaves out.

use std::collections::{BTreeSet, VecDeque};

use xcr_primitives::{Amount, BITS_PER_CREDIT};
use xcr_sdk::ActivityEntry;

use super::prices::{Price, PriceBook};

/// The currencies a report can be in: the ones the app already prices invoices in
/// (`ui/payments/local_currency.rs`), each with a `<CUR>/XCR` reference price on the network.
pub const CURRENCIES: [&str; 6] = ["USD", "EUR", "AUD", "GBP", "NZD", "CAD"];

/// How the cost of XCR that leaves is worked out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Method {
    /// The oldest XCR still held leaves first.
    #[default]
    Fifo,
    /// Every XCR held costs the average of what all of them cost.
    Average,
}

impl Method {
    pub const ALL: [Method; 2] = [Method::Fifo, Method::Average];

    pub fn label(self) -> &'static str {
        match self {
            Method::Fifo => "First in, first out",
            Method::Average => "Average cost",
        }
    }

    /// One line on what it means, under the choice.
    pub fn explain(self) -> &'static str {
        match self {
            Method::Fifo => "The XCR you got first is the XCR that leaves first.",
            Method::Average => "Each XCR that leaves costs the average of all the XCR you held.",
        }
    }

    /// The name in the spreadsheet and in the saved choice.
    pub fn slug(self) -> &'static str {
        match self {
            Method::Fifo => "fifo",
            Method::Average => "average_cost",
        }
    }

    pub fn from_slug(s: &str) -> Option<Method> {
        Method::ALL.into_iter().find(|m| m.slug() == s)
    }
}

/// What a history entry does to the XCR held, for tax purposes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Money that arrived: a payment, a reward, a cash link claimed.
    In,
    /// Money this wallet paid out.
    Out,
    /// Money that left without a payment from this app: network fees, or a payment made from
    /// another device with the same wallet (core can't tell them apart).
    Fee,
    /// Moved to the person's own wallet or vault: not a sale, the cost goes with it.
    OwnOut,
    /// Arrived from the person's own old wallet.
    OwnIn,
    /// Not money (a kind this report doesn't know).
    Ignored,
}

pub fn flow(kind: &str) -> Flow {
    match kind {
        xcr_sdk::KIND_SENT | "voucher_out" => Flow::Out,
        xcr_sdk::KIND_FEE_OR_OTHER => Flow::Fee,
        xcr_sdk::KIND_RECEIVED | "voucher_in" => Flow::In,
        xcr_sdk::KIND_TO_PRIVATE | xcr_sdk::KIND_MOVED_OUT => Flow::OwnOut,
        xcr_sdk::KIND_MOVED_IN => Flow::OwnIn,
        _ => Flow::Ignored,
    }
}

impl Flow {
    /// The plain word for the row.
    pub fn label(self) -> &'static str {
        match self {
            Flow::In => "Received",
            Flow::Out => "Sent",
            Flow::Fee => "Fee or other money out",
            Flow::OwnOut => "Moved to your own wallet",
            Flow::OwnIn => "Moved from your own wallet",
            Flow::Ignored => "Other",
        }
    }

    /// Whether XCR leaves in a way that counts as disposing of it.
    pub fn disposes(self) -> bool {
        matches!(self, Flow::Out | Flow::Fee)
    }

    /// Whether the report needs a price for it: everything but a move to your own wallet,
    /// whose cost travels with it.
    pub fn needs_price(self) -> bool {
        !matches!(self, Flow::OwnOut | Flow::Ignored)
    }
}

/// A history entry's stable name, so a price can be kept beside it without copying what it
/// says: 16 bytes of a hash of its time, kind, amount and reference, in hex.
pub fn entry_key(e: &ActivityEntry) -> String {
    let h = xcr_crypto::domain_hash(
        "XCR.APP.TAX_ENTRY.V1",
        &[
            &e.timestamp_unix.to_le_bytes(),
            e.kind.as_bytes(),
            &e.amount.bits().to_le_bytes(),
            e.reference.as_bytes(),
        ],
    );
    xcr_sdk::hex::hex_encode(&h.0[..16])
}

/// The UTC calendar year of a Unix time.
pub fn utc_year(unix: u64) -> i64 {
    let date = xcr_sdk::utc_date_string(unix);
    date.get(..4).and_then(|y| y.parse().ok()).unwrap_or(1970)
}

/// A reference that is safe to show and to export. A cash link's reference is the link
/// itself, which spends the money while unclaimed, so it is never copied out.
pub fn shown_reference(reference: &str) -> String {
    if reference.contains("claim#") || reference.starts_with("xcr://claim") {
        String::from("Cash link")
    } else {
        reference.to_owned()
    }
}

/// Exact `floor(a * b / c)` for `c > 0` without intermediate `u128` overflow.
fn mul_div_u128(a: u128, b: u128, c: u128) -> u128 {
    if let Some(prod) = a.checked_mul(b) {
        return prod / c;
    }
    let (qa, ra) = (a / c, a % c);
    let (qb, rb) = (b / c, b % c);
    let base = qa.saturating_mul(b).saturating_add(ra.saturating_mul(qb));
    let tail = if let Some(p) = ra.checked_mul(rb) {
        p / c
    } else {
        let mut q = 0u128;
        let mut r = 0u128;
        for bit in (0..128).rev() {
            q <<= 1;
            let carry = r >= c - r;
            r = if carry { r - (c - r) } else { r + r };
            if carry {
                q += 1;
            }
            if (ra >> bit) & 1 == 1 {
                let add_carry = r >= c - rb;
                r = if add_carry { r - (c - rb) } else { r + rb };
                if add_carry {
                    q += 1;
                }
            }
        }
        q
    };
    base.saturating_add(tail)
}

fn prop_i128(total: i128, num: u128, den: u128) -> i128 {
    let mag = mul_div_u128(total.unsigned_abs(), num, den);
    let signed = i128::try_from(mag).unwrap_or(i128::MAX);
    if total < 0 { -signed } else { signed }
}

/// The value of `amount` XCR at `price_micros` per XCR, in micros of the currency.
pub fn value_micros(amount: Amount, price_micros: u64) -> i128 {
    let v = mul_div_u128(amount.bits(), u128::from(price_micros), BITS_PER_CREDIT);
    i128::try_from(v).unwrap_or(i128::MAX)
}

/// One payment in the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub key: String,
    pub timestamp_unix: u64,
    /// Core's kind (`sent`, `received`, ...), the spreadsheet's `event_type`.
    pub kind: String,
    pub flow: Flow,
    pub amount: Amount,
    /// [`shown_reference`] of the entry's reference. Written by this wallet or by core.
    pub reference: String,
    /// The memo as stored. It may come from someone else: sanitise before showing.
    pub memo: String,
    pub price: Option<Price>,
    /// What it was worth at `price`.
    pub value: Option<i128>,
    /// For XCR that left: the part of its cost that is known.
    pub cost: Option<i128>,
    /// For XCR that left: how much of it has no known cost (bought without a price, or held
    /// from before the app's records start).
    pub cost_unknown: Amount,
    /// For a sale or a fee: value minus cost, when both are fully known.
    pub gain: Option<i128>,
}

impl Row {
    /// A sale or fee whose gain can't be worked out yet.
    pub fn gain_incomplete(&self) -> bool {
        self.flow.disposes() && self.gain.is_none()
    }
}

/// The year's totals, in micros of the currency. Each leaves out the rows without a price.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub received: i128,
    pub sent: i128,
    pub fees: i128,
    /// Sum of the positive gains.
    pub gains: i128,
    /// Sum of the losses, as a positive number.
    pub losses: i128,
}

impl Totals {
    pub fn net(&self) -> i128 {
        self.gains - self.losses
    }
}

/// A year's report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub year: i64,
    pub currency: String,
    pub method: Method,
    /// The year's payments, oldest first.
    pub rows: Vec<Row>,
    /// Payments from before the year with no price, whose XCR was still held when the year
    /// began: their cost counts in this year's gains. Oldest first.
    pub earlier: Vec<Row>,
    pub totals: Totals,
    /// XCR that left this year beyond everything the records show arriving: held from before
    /// the app's records start, so its cost isn't known.
    pub before_records: Amount,
}

impl Report {
    /// Rows (this year's and earlier) that need a price and have none.
    pub fn missing(&self) -> impl Iterator<Item = &Row> {
        self.earlier
            .iter()
            .chain(&self.rows)
            .filter(|r| r.flow.needs_price() && r.price.is_none())
    }

    pub fn missing_count(&self) -> usize {
        self.missing().count()
    }

    /// Rows whose price the person typed in.
    pub fn entered_count(&self) -> usize {
        self.earlier
            .iter()
            .chain(&self.rows)
            .filter(|r| r.price.as_ref().is_some_and(Price::entered))
            .count()
    }

    /// Sales and fees this year whose gain isn't in the totals.
    pub fn incomplete_gains(&self) -> usize {
        self.rows.iter().filter(|r| r.gain_incomplete()).count()
    }

    /// Everything in the totals is known.
    pub fn complete(&self) -> bool {
        self.missing_count() == 0 && self.incomplete_gains() == 0
    }

    /// Finds a row by its key, this year's or earlier.
    pub fn row(&self, key: &str) -> Option<&Row> {
        self.rows.iter().chain(&self.earlier).find(|r| r.key == key)
    }
}

/// XCR held, with what it cost, for one method.
enum Holdings {
    /// Lots oldest first: (bits left, cost of those bits if known, key of the payment).
    Fifo(VecDeque<(u128, Option<i128>, String)>),
    /// One pool: bits with a known cost and their cost, and bits without one.
    Average {
        known_bits: u128,
        known_cost: i128,
        unknown_bits: u128,
        /// Payments that put XCR without a known cost into the pool.
        unknown_keys: BTreeSet<String>,
    },
}

/// What a disposal took out of the holdings.
struct Taken {
    cost: i128,
    unknown: u128,
    /// The part of `unknown` that no recorded payment explains.
    beyond: u128,
}

impl Holdings {
    fn new(method: Method) -> Self {
        match method {
            Method::Fifo => Holdings::Fifo(VecDeque::new()),
            Method::Average => Holdings::Average {
                known_bits: 0,
                known_cost: 0,
                unknown_bits: 0,
                unknown_keys: BTreeSet::new(),
            },
        }
    }

    fn add(&mut self, bits: u128, cost: Option<i128>, key: &str) {
        if bits == 0 {
            return;
        }
        match self {
            Holdings::Fifo(lots) => lots.push_back((bits, cost, key.to_owned())),
            Holdings::Average {
                known_bits,
                known_cost,
                unknown_bits,
                unknown_keys,
            } => match cost {
                Some(c) => {
                    *known_bits = known_bits.saturating_add(bits);
                    *known_cost = known_cost.saturating_add(c);
                }
                None => {
                    *unknown_bits = unknown_bits.saturating_add(bits);
                    unknown_keys.insert(key.to_owned());
                }
            },
        }
    }

    fn take(&mut self, mut bits: u128) -> Taken {
        let mut t = Taken {
            cost: 0,
            unknown: 0,
            beyond: 0,
        };
        match self {
            Holdings::Fifo(lots) => {
                while bits > 0 {
                    let Some(lot) = lots.front_mut() else { break };
                    let n = bits.min(lot.0);
                    match &mut lot.1 {
                        // A part of a lot carries its share of the cost; the rest stays with
                        // what is left, so the shares always add up to the lot's cost.
                        Some(c) => {
                            let part = prop_i128(*c, n, lot.0);
                            *c -= part;
                            t.cost += part;
                        }
                        None => t.unknown = t.unknown.saturating_add(n),
                    }
                    lot.0 -= n;
                    bits -= n;
                    if lot.0 == 0 {
                        lots.pop_front();
                    }
                }
            }
            Holdings::Average {
                known_bits,
                known_cost,
                unknown_bits,
                unknown_keys,
            } => {
                let held = known_bits.saturating_add(*unknown_bits);
                let n = bits.min(held);
                if n > 0 {
                    // Without-cost XCR leaves in proportion to how much of the pool it is.
                    let mut k = mul_div_u128(n, *known_bits, held);
                    let mut u = n - k;
                    if u > *unknown_bits {
                        k += u - *unknown_bits;
                        u = *unknown_bits;
                    }
                    if k > 0 {
                        let part = prop_i128(*known_cost, k, *known_bits);
                        *known_cost -= part;
                        *known_bits -= k;
                        t.cost += part;
                    }
                    *unknown_bits -= u;
                    if *unknown_bits == 0 {
                        unknown_keys.clear();
                    }
                    t.unknown = t.unknown.saturating_add(u);
                }
                bits -= n;
            }
        }
        t.unknown = t.unknown.saturating_add(bits);
        t.beyond = bits;
        t
    }

    /// Payments whose XCR is still held without a known cost.
    fn unknown_keys(&self) -> BTreeSet<String> {
        match self {
            Holdings::Fifo(lots) => lots
                .iter()
                .filter(|l| l.1.is_none())
                .map(|l| l.2.clone())
                .collect(),
            Holdings::Average { unknown_keys, .. } => unknown_keys.clone(),
        }
    }
}

/// Works out the report for `year` in `currency` by `method`. `entries` is the whole history
/// (earlier years build up what is held); they are taken in time order.
pub fn build(
    entries: &[ActivityEntry],
    prices: &PriceBook,
    year: i64,
    currency: &str,
    method: Method,
) -> Report {
    let mut sorted: Vec<&ActivityEntry> = entries.iter().collect();
    sorted.sort_by_key(|e| e.timestamp_unix);
    let mut held = Holdings::new(method);
    let mut rows = Vec::new();
    let mut earlier_rows = Vec::new();
    let mut totals = Totals::default();
    let mut before_records = 0u128;
    let mut year_started = false;
    let mut still_unknown_at_start = BTreeSet::new();

    for e in sorted {
        let f = flow(&e.kind);
        if f == Flow::Ignored {
            continue;
        }
        let y = utc_year(e.timestamp_unix);
        if y > year {
            break;
        }
        if y == year && !year_started {
            year_started = true;
            still_unknown_at_start = held.unknown_keys();
        }
        let key = entry_key(e);
        let price = prices.price(&key, currency);
        let value = price.as_ref().map(|p| value_micros(e.amount, p.micros));
        let mut row = Row {
            key: key.clone(),
            timestamp_unix: e.timestamp_unix,
            kind: e.kind.clone(),
            flow: f,
            amount: e.amount,
            reference: shown_reference(&e.reference),
            memo: e.memo.clone(),
            price,
            value,
            cost: None,
            cost_unknown: Amount::ZERO,
            gain: None,
        };
        match f {
            Flow::In | Flow::OwnIn => held.add(e.amount.bits(), value, &key),
            Flow::Out | Flow::Fee | Flow::OwnOut => {
                let t = held.take(e.amount.bits());
                if f != Flow::OwnOut {
                    row.cost = Some(t.cost);
                    row.cost_unknown = Amount::from_bits(t.unknown);
                    row.gain = value.filter(|_| t.unknown == 0).map(|v| v - t.cost);
                    if y == year {
                        before_records += t.beyond;
                    }
                }
            }
            Flow::Ignored => {}
        }
        if y < year {
            earlier_rows.push(row);
            continue;
        }
        if let Some(v) = row.value {
            match f {
                Flow::In => totals.received += v,
                Flow::Out => totals.sent += v,
                Flow::Fee => totals.fees += v,
                _ => {}
            }
        }
        match row.gain {
            Some(g) if g >= 0 => totals.gains += g,
            Some(g) => totals.losses -= g,
            None => {}
        }
        rows.push(row);
    }
    if !year_started {
        still_unknown_at_start = held.unknown_keys();
    }
    let earlier = earlier_rows
        .into_iter()
        .filter(|r| r.price.is_none() && still_unknown_at_start.contains(&r.key))
        .collect();
    Report {
        year,
        currency: currency.to_owned(),
        method,
        rows,
        earlier,
        totals,
        before_records: Amount::from_bits(before_records),
    }
}

/// Every year the history has payments in, newest first, always with `this_year`.
pub fn years(entries: &[ActivityEntry], this_year: i64) -> Vec<i64> {
    let mut ys: BTreeSet<i64> = entries
        .iter()
        .filter(|e| flow(&e.kind) != Flow::Ignored)
        .map(|e| utc_year(e.timestamp_unix))
        .filter(|y| *y <= this_year)
        .collect();
    ys.insert(this_year);
    ys.into_iter().rev().collect()
}

/// Micros of a currency as `1,234.56`, rounded half away from zero to the cent.
pub fn money(micros: i128) -> String {
    let cents = (micros.unsigned_abs() + 5_000) / 10_000;
    let whole = cents / 100;
    let sign = if micros < 0 && cents > 0 { "-" } else { "" };
    format!(
        "{sign}{}.{:02}",
        xcr_primitives::group_thousands(whole),
        cents % 100
    )
}

/// The same without thousands separators, for the spreadsheet.
pub fn money_plain(micros: i128) -> String {
    money(micros).replace(',', "")
}

/// A price in micros per XCR as `2.50` (at least two decimals, at most six, none lost).
pub fn price_text(micros: u64) -> String {
    let frac = format!("{:06}", micros % 1_000_000);
    let trimmed = frac.trim_end_matches('0');
    let frac = if trimmed.len() < 2 {
        &frac[..2]
    } else {
        trimmed
    };
    format!("{}.{frac}", micros / 1_000_000)
}

/// Reads a typed price per XCR (`2.5`, `2,50`, `1 234.5`) as micros. At most six decimals,
/// more than zero, and less than a trillion.
pub fn parse_price(text: &str) -> Result<u64, &'static str> {
    let t: String = text
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '\'')
        .collect();
    if t.is_empty() {
        return Err("Enter a price per XCR.");
    }
    let t = t.replace(',', ".");
    let (whole, frac) = t.split_once('.').unwrap_or((&t, ""));
    if !whole.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return Err("Use digits and one decimal point, like 2.50.");
    }
    if frac.len() > 6 {
        return Err("Use at most six decimal places.");
    }
    if whole.len() > 12 {
        return Err("That price is too large.");
    }
    let w: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| "That price is too large.")?
    };
    let f: u64 = format!("{frac:0<6}").parse().unwrap_or(0);
    let micros = w
        .checked_mul(1_000_000)
        .and_then(|m| m.checked_add(f))
        .ok_or("That price is too large.")?;
    if micros == 0 {
        return Err("A price has to be more than zero.");
    }
    Ok(micros)
}
