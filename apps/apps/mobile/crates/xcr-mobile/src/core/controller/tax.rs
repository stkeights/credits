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

//! The tax report: a year's money in and out, what it was worth, and the gain or loss on what
//! left, worked out on this phone from the wallet's encrypted history. Nothing is sent anywhere.
//!
//! Core has the history (`xcr_sdk::AccountBook`) and a plain CSV of it (`xcr_sdk::tax_csv`), but
//! no prices over time: the network keeps only the latest median of each price feed. So the
//! poller writes down the reference prices it sees beside each new payment
//! (`prices::PriceBook::stamp`), the person can add or correct a price for any payment, and
//! the report says plainly which prices are whose and which payments still have none.
//!
//! Built so that a later "share these payments" step can pick rows by `report::Row::key`:
//! the report never mixes rows together, and each row knows its own price, cost and gain.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use xcr_primitives::Address;

use super::shared::{Books, mutate, now_secs, read};
use super::{Shared, Worker};
use crate::core::net::Network;

pub mod csv;
pub mod prices;
pub mod report;
#[cfg(test)]
mod tests;

pub use prices::{Price, PriceBook, PriceSource, price_book_file};
pub use report::{CURRENCIES, Flow, Method, Report, Row};

/// What the tax report asks for.
#[derive(Debug)]
pub enum TaxCommand {
    /// Works the report out for `year` with the saved currency and method.
    Load { year: i64 },
    /// Saves the currency and method, and works the report out again.
    Choose {
        year: i64,
        currency: String,
        method: Method,
    },
    /// Sets the person's price for one payment in the report's currency, or with `None`
    /// removes it (a recorded price, if any, shows again).
    SetPrice {
        year: i64,
        key: String,
        micros: Option<u64>,
    },
}

/// Everything the tax report screen shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaxView {
    pub loaded: bool,
    /// The wallet and network the report belongs to.
    pub owner: Option<(Address, Network)>,
    /// Years with payments, newest first, always with this year.
    pub years: Vec<i64>,
    pub report: Option<Report>,
    /// The person has picked a currency (until then the screen asks first).
    pub currency_chosen: bool,
}

/// The currency a book's report is in until the person picks: the first the app prices in.
pub fn default_currency(book: &PriceBook) -> String {
    book.currency
        .clone()
        .unwrap_or_else(|| report::CURRENCIES[0].to_owned())
}

impl Worker {
    fn tax_book(&self) -> PathBuf {
        let st = read(&self.state);
        price_book_file(&self.paths.data(), &st.address, st.network.tag())
    }

    pub(super) fn handle_tax(&self, cmd: TaxCommand) {
        let Some(seed) = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()) else {
            return;
        };
        let path = self.tax_book();
        let mut book = PriceBook::load(&path, &seed);
        let year = match cmd {
            TaxCommand::Load { year } => year,
            TaxCommand::Choose {
                year,
                currency,
                method,
            } => {
                if report::CURRENCIES.contains(&currency.as_str()) {
                    book.currency = Some(currency);
                }
                book.method = method;
                self.save_book(&book, &path, &seed);
                year
            }
            TaxCommand::SetPrice { year, key, micros } => {
                let currency = default_currency(&book);
                book.set_entered(&key, &currency, micros);
                if self.save_book(&book, &path, &seed) {
                    self.ok(match micros {
                        Some(m) => format!(
                            "Saved {} {currency} per XCR for that payment, marked as entered by you.",
                            report::price_text(m)
                        ),
                        None => String::from("Removed your price for that payment."),
                    });
                }
                year
            }
        };
        let entries = self
            .books
            .current(&self.paths.data(), &self.state, |b| b.entries(&seed));
        let currency = default_currency(&book);
        let built = report::build(&entries, &book, year, &currency, book.method);
        let years = report::years(&entries, xcr_sdk::current_utc_year());
        mutate(&self.state, |s| {
            s.tax = TaxView {
                loaded: true,
                owner: Some((s.address, s.network)),
                years,
                report: Some(built),
                currency_chosen: book.currency.is_some(),
            };
        });
    }

    fn save_book(&self, book: &PriceBook, path: &Path, seed: &[u8; 32]) -> bool {
        match book.save(path, seed) {
            Ok(()) => true,
            Err(e) => {
                self.fail(format!("Couldn't save the price on this phone: {e}"));
                false
            }
        }
    }
}

/// The history file's size and time when its payments were last given prices, per file, so
/// the poller decrypts the history only after something new was written to it.
static STAMPED: Mutex<Option<HashMap<PathBuf, FileMark>>> = Mutex::new(None);

/// A file's size and modification time.
type FileMark = (u64, Option<SystemTime>);

/// Called by the poller with each fresh set of reference prices: writes them down beside the
/// payments the history gained in the last few minutes. `dir` is the wallet's data folder
/// ([`crate::core::storage::Paths::data`]), so a decoy session prices only its own payments,
/// in its own folder.
/// Combined size and newest mtime across legacy monolithic `<history>` and rolling V3
/// `<history>.seg.*` files (`EncryptedSegmentedLog`).
fn history_mark(history: &Path) -> Option<(u64, Option<std::time::SystemTime>)> {
    let mut total_len = 0u64;
    let mut newest: Option<std::time::SystemTime> = None;
    let mut found = false;
    if let Ok(meta) = std::fs::metadata(history) {
        total_len = total_len.saturating_add(meta.len());
        newest = meta.modified().ok();
        found = true;
    }
    if let (Some(parent), Some(base_name)) = (
        history.parent(),
        history.file_name().and_then(|s| s.to_str()),
    ) {
        let prefix = format!("{base_name}.seg.");
        if let Ok(rd) = std::fs::read_dir(parent) {
            for ent in rd.flatten() {
                if ent
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(&prefix))
                    && let Ok(meta) = ent.metadata()
                {
                    total_len = total_len.saturating_add(meta.len());
                    if let Ok(mt) = meta.modified() {
                        newest = Some(match newest {
                            Some(cur) if cur >= mt => cur,
                            _ => mt,
                        });
                    }
                    found = true;
                }
            }
        }
    }
    found.then_some((total_len, newest))
}

pub(super) fn stamp_new_payments(
    dir: &Path,
    books: &Books,
    state: &Shared,
    seed: &[u8; 32],
    feeds: &[prices::Feed],
) {
    let now = now_secs();
    // Without a fresh price there is nothing to write down, and the payments stay unseen
    // until one arrives within the window.
    if prices::fresh(feeds, now).is_empty() {
        return;
    }
    let history = books.current(dir, state, |b| b.history_path().to_owned());
    let Some(mark) = history_mark(&history) else {
        return;
    };
    {
        let seen = STAMPED.lock().unwrap();
        if seen.as_ref().and_then(|m| m.get(&history)) == Some(&mark) {
            return;
        }
    }
    let st = read(state);
    let path = price_book_file(dir, &st.address, st.network.tag());
    let entries = books.current(dir, state, |b| b.entries(seed));
    let mut book = PriceBook::load(&path, seed);
    if book.stamp(&entries, feeds, now) {
        book.prune(&entries);
        if let Err(e) = book.save(&path, seed) {
            log::warn!("couldn't save the tax price book: {e}");
            return;
        }
    }
    STAMPED
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(history, mark);
}
