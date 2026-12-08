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

//! The tax price book: for each payment, the network's reference prices the app saw when it
//! wrote the payment down, the prices the person typed in, and their choice of currency and
//! method. One book per wallet and network, under the wallet's data folder, encrypted with the
//! wallet's seed like its history (the same `XCRHIST1` format), so a decoy session's book
//! lives and dies in its own folder and nobody reads either without the wallet.
//!
//! Core keeps no price history: the network only holds the latest median of each feed. So
//! prices are kept from the moment this version runs, and a payment from before that, or one
//! the app wrote down while it had no fresh price, simply has none until the person adds one.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use xcr_primitives::{Address, Amount};
use xcr_sdk::ActivityEntry;
use xcr_sdk::history::EncryptedActivityLog;

use super::report::{CURRENCIES, Method, entry_key, flow};

const KIND_RECORDED: &str = "tax_price_recorded";
const KIND_ENTERED: &str = "tax_price_entered";
const KIND_CHOICE: &str = "tax_choice";

/// A payment is priced with what the app saw within this long of writing it down. The poller
/// fetches prices every few seconds while the app is open, so this only fails when the app
/// had no price at all at the time.
pub const STAMP_WINDOW_SECS: u64 = 300;

/// A reference price older than this when the payment was written down isn't kept: core's own
/// line for warning that a price is stale (`xcr_wallet::payments::STALE_PRICE_SECS`).
pub const FRESH_PRICE_SECS: u64 = xcr_wallet::payments::STALE_PRICE_SECS;

/// One feed as the network reports it: (`USD/XCR`, micros per XCR, reporters, updated).
pub type Feed = (String, u64, u32, u64);

/// Where a price came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PriceSource {
    /// The network's reference price (the trimmed median of independent reporters), as the
    /// app saw it when it wrote the payment down.
    Recorded { reporters: u32, updated_unix: u64 },
    /// Typed in by the person.
    Entered,
}

/// A price per XCR, in micros of the currency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Price {
    pub micros: u64,
    pub source: PriceSource,
}

impl Price {
    pub fn entered(&self) -> bool {
        self.source == PriceSource::Entered
    }

    /// The spreadsheet's `rate_source`.
    pub fn source_slug(&self) -> &'static str {
        match self.source {
            PriceSource::Recorded { .. } => "network_reference_price",
            PriceSource::Entered => "entered_by_you",
        }
    }
}

/// A recorded price: micros per XCR, reporters, when the feed was last updated.
pub type Seen = (u64, u32, u64);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PriceBook {
    /// Entry key → currency → what the network said.
    recorded: BTreeMap<String, BTreeMap<String, Seen>>,
    /// (entry key, currency) → micros per XCR the person typed.
    entered: BTreeMap<(String, String), u64>,
    /// The person's last choices; `None` until they pick.
    pub currency: Option<String>,
    pub method: Method,
}

/// The book's file for one wallet on one network.
pub fn price_book_file(dir: &Path, wallet: &Address, net: &str) -> PathBuf {
    dir.join(format!("taxprices-{}-{net}.dat", wallet.short_hex()))
}

/// The feeds in `feeds` for a currency the report knows, updated within
/// [`FRESH_PRICE_SECS`] of `now`, by currency.
pub fn fresh(feeds: &[Feed], now: u64) -> BTreeMap<String, Seen> {
    feeds
        .iter()
        .filter_map(|(id, micros, reporters, updated)| {
            let cur = currency_code(id.strip_suffix("/XCR")?)?;
            (*micros > 0 && now.saturating_sub(*updated) <= FRESH_PRICE_SECS)
                .then(|| (cur.to_owned(), (*micros, *reporters, *updated)))
        })
        .collect()
}

/// A known currency's code, or `None`.
fn currency_code(s: &str) -> Option<&'static str> {
    CURRENCIES.into_iter().find(|c| *c == s)
}

impl PriceBook {
    /// The price of a payment in `currency`: the person's own first, then the recorded one.
    pub fn price(&self, key: &str, currency: &str) -> Option<Price> {
        if let Some(m) = self.entered.get(&(key.to_owned(), currency.to_owned())) {
            return Some(Price {
                micros: *m,
                source: PriceSource::Entered,
            });
        }
        let (micros, reporters, updated_unix) = *self.recorded.get(key)?.get(currency)?;
        Some(Price {
            micros,
            source: PriceSource::Recorded {
                reporters,
                updated_unix,
            },
        })
    }

    /// Sets (or with `None`, removes) the person's price for one payment in one currency.
    pub fn set_entered(&mut self, key: &str, currency: &str, micros: Option<u64>) {
        let k = (key.to_owned(), currency.to_owned());
        match micros {
            Some(m) if m > 0 => {
                self.entered.insert(k, m);
            }
            _ => {
                self.entered.remove(&k);
            }
        }
    }

    /// Writes down the fresh reference prices in `feeds` for every payment in `entries` that
    /// the app wrote down in the last [`STAMP_WINDOW_SECS`] and has none yet. Returns whether
    /// anything was added. Older payments are left alone: what the app knew then is unknown.
    pub fn stamp(&mut self, entries: &[ActivityEntry], feeds: &[Feed], now: u64) -> bool {
        let fresh = fresh(feeds, now);
        if fresh.is_empty() {
            return false;
        }
        let mut added = false;
        for e in entries {
            let recent = now.saturating_sub(e.timestamp_unix) <= STAMP_WINDOW_SECS
                && e.timestamp_unix <= now.saturating_add(STAMP_WINDOW_SECS);
            if !recent || !flow(&e.kind).needs_price() {
                continue;
            }
            let key = entry_key(e);
            if let std::collections::btree_map::Entry::Vacant(slot) = self.recorded.entry(key) {
                slot.insert(fresh.clone());
                added = true;
            }
        }
        added
    }

    /// Forgets recorded prices of payments the history no longer holds (core keeps the latest
    /// `MAX_HISTORY_ENTRIES`), so the book never outgrows the history.
    pub fn prune(&mut self, entries: &[ActivityEntry]) {
        let keys: std::collections::BTreeSet<String> = entries.iter().map(entry_key).collect();
        self.recorded.retain(|k, _| keys.contains(k));
        self.entered.retain(|(k, _), _| keys.contains(k));
    }

    pub fn load(path: &Path, seed: &[u8; 32]) -> Self {
        let mut book = Self::default();
        for e in EncryptedActivityLog::load(path, seed).entries() {
            match e.kind.as_str() {
                KIND_RECORDED => {
                    let prices: BTreeMap<String, Seen> = e
                        .memo
                        .split(';')
                        .filter_map(|part| {
                            let (cur, rest) = part.split_once('=')?;
                            let mut it = rest.split('/');
                            let micros = it.next()?.parse().ok()?;
                            let reporters = it.next()?.parse().ok()?;
                            let updated = it.next()?.parse().ok()?;
                            Some((currency_code(cur)?.to_owned(), (micros, reporters, updated)))
                        })
                        .collect();
                    if !prices.is_empty() {
                        book.recorded.insert(e.reference.clone(), prices);
                    }
                }
                KIND_ENTERED => {
                    let Some((cur, micros)) = e.memo.split_once('=') else {
                        continue;
                    };
                    if let (Some(cur), Ok(m)) = (currency_code(cur), micros.parse::<u64>()) {
                        book.set_entered(&e.reference, cur, Some(m));
                    }
                }
                KIND_CHOICE => {
                    for part in e.memo.split(';') {
                        match part.split_once('=') {
                            Some(("currency", c)) => {
                                book.currency = currency_code(c).map(str::to_owned);
                            }
                            Some(("method", m)) => {
                                book.method = Method::from_slug(m).unwrap_or_default();
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        book
    }

    /// Writes the whole book again: one line per payment, then the person's choices.
    pub fn save(&self, path: &Path, seed: &[u8; 32]) -> std::io::Result<()> {
        // The log keeps its newest lines when full, so the choice and the person's own
        // prices go last and are the last to go.
        let mut log = EncryptedActivityLog::default();
        for (key, prices) in &self.recorded {
            let memo: Vec<String> = prices
                .iter()
                .map(|(cur, (m, r, u))| format!("{cur}={m}/{r}/{u}"))
                .collect();
            log.record_now(KIND_RECORDED, Amount::ZERO, key.clone(), memo.join(";"));
        }
        for ((key, cur), micros) in &self.entered {
            log.record_now(
                KIND_ENTERED,
                Amount::ZERO,
                key.clone(),
                format!("{cur}={micros}"),
            );
        }
        let choice = format!(
            "currency={};method={}",
            self.currency.as_deref().unwrap_or(""),
            self.method.slug()
        );
        log.record_now(KIND_CHOICE, Amount::ZERO, "", choice);
        let r = xcr_crypto::os_random_32();
        let nonce = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]]);
        log.save(path, seed, nonce)
    }
}
