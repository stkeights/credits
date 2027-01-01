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

//! Paying a Lightning invoice with XCR through someone who has Lightning.
//!
//! The person paying (here "you") scans a shop's Lightning invoice, agrees an XCR amount with
//! someone who has a Lightning wallet ("the person with Lightning"), and locks that XCR on the
//! Credits chain to the invoice's payment hash, payable to that person
//! (`xcr_wallet::cli_htlc_lock_with_seed`, the lock behind core's `cli_lock_xcr_to_bolt11`). The
//! person with Lightning pays the invoice from their own Lightning wallet, which gives them the
//! payment proof (the preimage); with it they claim the XCR. If they don't claim it before the
//! time limit, the XCR goes back to you. The lock's time limit always ends before the invoice
//! does, as core's `cli_lock_xcr_to_bolt11` sets it.
//!
//! Nothing here finds a person with Lightning or talks to a Lightning node: the two people
//! agree the amount between themselves, and you send them a code ([`encode_code`]) that names
//! the lock, the agreed XCR and the invoice. Their app checks the lock on the Credits network
//! before they pay ([`check_lock`]).
//!
//! The lock is public on chain and carries the invoice's payment hash, which links the
//! Lightning payment to the paying account. The screens say so.
//!
//! What this wallet keeps (the locks it made or checked) is one encrypted file per wallet and
//! network in the open wallet's data folder, so the wallet the duress PIN opens has its own.
//!
//! The same rules, words and code as Credits Mobile's `core::lightning`, so a payer on one app
//! and the person with Lightning on the other read each other's codes.

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{hex_decode_array, hex_encode};

use crate::backend::ActiveNetworkMode as Network;
use crate::untrusted;

mod book;
mod code;

pub use book::*;
pub use code::*;

#[cfg(test)]
mod tests;

/// What every code a payer sends to the person with Lightning starts with.
pub const CODE_PREFIX: &str = "xcrlnpay1_";
/// The longest invoice read. Real invoices with routing hints stay well under this.
pub const MAX_INVOICE_LEN: usize = 2_000;
/// The longest code read: the prefix, the lock, the amount and an invoice.
pub const MAX_CODE_LEN: usize = 2_120;
/// How long before the invoice runs out the XCR time limit ends. 3_600 seconds is
/// Lightning's safe inclusion gap (`SwapChain::Lightning::min_timeout_gap_secs`).
pub const INVOICE_MARGIN_SECS: u64 = 3_600;
/// The shortest time limit a payer locks for: with less, nobody has time to pay the invoice
/// and claim (core's shortest swap lock, `xcr_wallet::atomic_swaps::MIN_TIMELOCK_SECS`).
pub const MIN_LOCK_SECS: u64 = xcr_wallet::atomic_swaps::MIN_TIMELOCK_SECS;
/// The longest: an invoice that lasts a week would otherwise hold the XCR for a week when
/// nobody pays it.
pub const MAX_LOCK_SECS: u64 = 86_400;
/// Worst-case Lightning HTLC CLTV / inclusion delta (`SwapChain::Lightning::min_timeout_gap_secs`).
pub const MAKER_CLTV_DELTA_SECS: u64 =
    xcr_wallet::swap_schedule::SwapChain::Lightning.min_timeout_gap_secs();
/// The person with Lightning is refused with less than this left on the XCR lock: paying a
/// Lightning invoice can keep an HTLC in-flight across the Lightning CLTV delta plus Credits
/// claim inclusion, so a short window is unsafe against slow or held routes.
pub const MAKER_MIN_SECS: u64 = MAKER_CLTV_DELTA_SECS + MIN_LOCK_SECS;
/// And warned with less than this.
pub const MAKER_WARN_SECS: u64 = 2 * MAKER_CLTV_DELTA_SECS;
/// The longest invoice description shown.
pub const DESCRIPTION_CHARS: usize = 120;
/// A rate further than this from the network's reference price is called far off.
pub const FAR_OFF_PERCENT: u64 = 15;

/// A Lightning invoice as read by core (`xcr_wallet::cli_decode_bolt11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invoice {
    /// The invoice in lower case, without `lightning:`.
    pub text: String,
    pub msat: u64,
    pub payment_hash: Hash32,
    /// As the shop wrote it: show it only through [`Invoice::description_shown`].
    pub description: String,
    pub created_unix: u64,
    /// When the invoice can no longer be paid.
    pub expires_unix: u64,
}

impl Invoice {
    /// The shop's description, made safe to show, or a plain fallback.
    pub fn description_shown(&self) -> String {
        untrusted::shown_or(&self.description, DESCRIPTION_CHARS, "No description")
    }

    /// "1,250 sats" (or "1,250.5 sats" for an invoice in millisatoshis).
    pub fn sats_words(&self) -> String {
        sats_words(self.msat)
    }
}

/// Why an invoice can't be paid this way, in words for the person.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvoiceError {
    /// Not a Lightning invoice at all.
    NotInvoice,
    /// It starts like one but doesn't read (a character wrong or missing).
    Damaged,
    /// It names no amount, so there is nothing to agree a rate for.
    NoAmount,
    /// A real-Bitcoin invoice while this wallet is on the practice network, or the other way.
    WrongNetwork,
    /// It can't be paid any more.
    Expired,
    /// It runs out too soon for someone to pay it safely.
    TooSoon,
}

impl InvoiceError {
    pub fn words(self) -> String {
        match self {
            Self::NotInvoice => String::from("That isn't a Lightning invoice."),
            Self::Damaged => String::from(
                "That invoice is incomplete or damaged. Scan it again, or copy all of it.",
            ),
            Self::NoAmount => String::from(
                "This invoice has no amount in it. Ask the shop for one with the amount filled in.",
            ),
            Self::WrongNetwork => String::from(
                "This invoice is for another network than the one this wallet is on: real Bitcoin goes with Mainnet, test Bitcoin with the practice network.",
            ),
            Self::Expired => String::from("This invoice has run out. Ask the shop for a new one."),
            Self::TooSoon => format!(
                "This invoice runs out in less than {} minutes, too soon for someone to pay it safely. Ask the shop for a new one.",
                (INVOICE_MARGIN_SECS + MIN_LOCK_SECS) / 60
            ),
        }
    }
}

/// Reads an invoice for a wallet on `network`. Spaces around it and `lightning:` in front are
/// ignored. It doesn't look at the clock: see [`lock_expiry`].
pub fn decode_invoice(text: &str, network: Network) -> Result<Invoice, InvoiceError> {
    let t = text.trim();
    let t = match t.get(..10) {
        Some(p) if p.eq_ignore_ascii_case("lightning:") => &t[10..],
        _ => t,
    };
    let lower = t.to_ascii_lowercase();
    let prefix = ["lnbcrt", "lntbs", "lntb", "lnbc"]
        .into_iter()
        .find(|p| lower.starts_with(p))
        .ok_or(InvoiceError::NotInvoice)?;
    if lower.len() > MAX_INVOICE_LEN || !lower.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(InvoiceError::Damaged);
    }
    let real = prefix == "lnbc";
    if real != (network == Network::MainnetLiveOrStandby) {
        return Err(InvoiceError::WrongNetwork);
    }
    let parsed = xcr_wallet::cli_decode_bolt11(&lower).map_err(|_| InvoiceError::Damaged)?;
    let msat = match parsed.amount_msat {
        Some(m) if m > 0 => m,
        _ => return Err(InvoiceError::NoAmount),
    };
    Ok(Invoice {
        text: lower,
        msat,
        payment_hash: parsed.payment_hash,
        description: parsed.description,
        created_unix: parsed.timestamp_unix,
        expires_unix: parsed.timestamp_unix.saturating_add(parsed.expiry_secs),
    })
}

/// When the XCR time limit ends for a lock made at `now`: [`INVOICE_MARGIN_SECS`] before the
/// invoice runs out and at most a day away, as core's `cli_lock_xcr_to_bolt11` sets it. Refused
/// when that leaves less than [`MIN_LOCK_SECS`].
pub fn lock_expiry(inv: &Invoice, now: u64) -> Result<u64, InvoiceError> {
    if inv.expires_unix <= now {
        return Err(InvoiceError::Expired);
    }
    let window = (inv.expires_unix - now)
        .saturating_sub(INVOICE_MARGIN_SECS)
        .min(MAX_LOCK_SECS);
    if window < MIN_LOCK_SECS {
        return Err(InvoiceError::TooSoon);
    }
    Ok(now + window)
}

/// "1,250 sats", "1,250.5 sats".
pub fn sats_words(msat: u64) -> String {
    let whole = xcr_primitives::group_thousands(u128::from(msat / 1_000));
    let frac = msat % 1_000;
    if frac == 0 {
        format!("{whole} sats")
    } else {
        let f = format!("{frac:03}");
        format!("{whole}.{} sats", f.trim_end_matches('0'))
    }
}

/// Sats per XCR, times 100, for `msat` bought with `xcr`.
pub fn centisats_per_xcr(msat: u64, xcr: Amount) -> Option<u128> {
    if xcr.is_zero() {
        return None;
    }
    // msat / 1000 sats over bits / BITS_PER_CREDIT XCR, times 100.
    Some(u128::from(msat).saturating_mul(xcr_primitives::BITS_PER_CREDIT / 10) / xcr.bits())
}

/// "1 XCR = 1,234.56 sats".
pub fn rate_words(centisats: u128) -> String {
    let whole = centisats / 100;
    let frac = centisats % 100;
    if frac == 0 {
        format!("1 XCR = {} sats", xcr_primitives::group_thousands(whole))
    } else {
        format!(
            "1 XCR = {}.{frac:02} sats",
            xcr_primitives::group_thousands(whole)
        )
    }
}

/// The network's reference price for Bitcoin, as sats per XCR times 100, from a `BTC/XCR` feed
/// (micros of a bitcoin per XCR) updated within core's freshness limit. `None` when the
/// network has none.
pub fn reference_centisats(feeds: &[(String, u64, u32, u64)], now: u64) -> Option<u128> {
    feeds
        .iter()
        .find(|(id, micros, _, updated)| {
            id == "BTC/XCR"
                && *micros > 0
                && now.saturating_sub(*updated) <= xcr_wallet::payments::STALE_PRICE_SECS
        })
        // A micro-bitcoin is 100 sats.
        .map(|(_, micros, _, _)| u128::from(*micros) * 100 * 100)
}

/// How an agreed rate compares with the reference price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateCheck {
    /// Within [`FAR_OFF_PERCENT`].
    Close,
    /// You give more XCR than the reference price says the invoice is worth, by this percent.
    YouGiveMore(u64),
    /// You give less: the person with Lightning gets less than the reference price, by this
    /// percent. Still worth a look: one of you may have mistyped.
    YouGiveLess(u64),
}

/// Compares an agreed rate (sats per XCR) with the reference one.
pub fn rate_check(agreed: u128, reference: u128) -> RateCheck {
    if agreed == 0 || reference == 0 {
        return RateCheck::Close;
    }
    // XCR given is proportional to 1 / rate: the percent more XCR than at the reference price.
    if agreed < reference {
        let more = (reference - agreed) * 100 / agreed;
        if more > u128::from(FAR_OFF_PERCENT) {
            return RateCheck::YouGiveMore(u64::try_from(more).unwrap_or(u64::MAX));
        }
    } else {
        let less = (agreed - reference) * 100 / agreed;
        if less > u128::from(FAR_OFF_PERCENT) {
            return RateCheck::YouGiveLess(u64::try_from(less).unwrap_or(u64::MAX));
        }
    }
    RateCheck::Close
}

impl RateCheck {
    /// The warning to show, if any.
    pub fn warning(self) -> Option<String> {
        match self {
            Self::Close => None,
            Self::YouGiveMore(p) => Some(format!(
                "This rate looks far off: you'd give about {p}% more XCR than the network's reference price says this invoice is worth. Check the amount with them before you lock it."
            )),
            Self::YouGiveLess(p) => Some(format!(
                "This rate looks far off: you'd give about {p}% less XCR than the network's reference price says this invoice is worth. Check you both agreed this amount, so they don't refuse to pay."
            )),
        }
    }
}

/// A full Credits address, `address:` and 64 hex characters (or the 64 alone).
pub fn parse_address(text: &str) -> Option<Address> {
    let t = text.trim();
    let hex = t.strip_prefix("address:").unwrap_or(t);
    if hex.len() != 64 {
        return None;
    }
    hex_decode_array::<32>(hex).map(Address::from_bytes)
}

/// `address:` and the address's 64 hex characters.
pub fn full_address(a: &Address) -> String {
    hex_encode(a.as_bytes())
}

// ------------------------------------------------------------------------------------------
// Words for time
// ------------------------------------------------------------------------------------------

/// "Tue 9 Dec 2026, 14:05 UTC".
pub fn date_words(unix: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix / 86_400;
    let secs = unix % 86_400;
    let (y, m, d) = civil_from_days(days as i64);
    format!(
        "{} {d} {} {y}, {:02}:{:02} UTC",
        WEEKDAYS[(days % 7) as usize],
        MONTHS[(m - 1) as usize],
        secs / 3_600,
        secs / 60 % 60
    )
}

/// "12 minutes", "3 hours", "a minute".
pub fn span_words(secs: u64) -> String {
    match secs {
        0..=89 => String::from("a minute"),
        90..=5_399 => format!("{} minutes", secs / 60),
        _ => format!("{} hours", secs / 3_600),
    }
}

/// Howard Hinnant's civil-from-days: (year, month 1-12, day 1-31).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
