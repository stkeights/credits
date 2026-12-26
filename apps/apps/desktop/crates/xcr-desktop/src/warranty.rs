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

//! Warranty cards: a shop's warranty for a sale, carried by a deed (`docs/GETTING_STARTED.md`
//! §9: "Deeds are one-of-a-kind items: a ticket, a warranty, a licence…").
//!
//! - **On the network.** The shop issues a deed in the collection [`COLLECTION`] to the
//!   customer's address, with the item as its title. The deed holds only the fingerprint of the
//!   card's text (`xcr_sdk::deed_content_hash`), who issued it and who holds it now. Only the
//!   holder can send it on; nobody can take it back, the shop included.
//! - **The text.** The card's words are written in one fixed layout ([`WarrantyCard::to_text`])
//!   so every wallet reads them the same way, and anyone holding the text can check it against
//!   the deed. The shop gives the customer the text with the deed's id after it
//!   ([`share_text`]); the id is not part of the fingerprint, since the id only exists once the
//!   deed is issued.
//! - **Kept per wallet.** Both sides keep the texts in an encrypted book per wallet and network
//!   under the wallet's data folder ([`WarrantyBook`]), so a decoy session's book stays in its
//!   own folder. A shop's "void" mark lives only there: it changes nothing on the network.
//!
//! Everything read from a card is someone else's text, so it is checked against the same limits
//! as when it was written and is plain one-line text ([`crate::untrusted`]) before it is shown.
//! The same layout, limits and words as Credits Mobile's `core::warranty`.

use xcr_primitives::{Address, Hash32};
use xcr_sdk::{deed_content_hash, utc_date_string};

use crate::backend::ActiveNetworkMode;
use crate::untrusted;

/// The wallet and network a view was read for.
type Here = (Address, ActiveNetworkMode);

/// The deed collection every warranty card is issued in.
pub const COLLECTION: &str = "WARRANTY";
/// The first line of a card's text. The number is the layout's version.
pub const HEADER: &str = "Credits warranty card 1";
/// Longest item name, in bytes: it is also the deed's title, which the network caps at 48.
pub const ITEM_BYTES: usize = 48;
/// Longest serial number or order reference, in characters.
pub const REFERENCE_CHARS: usize = 40;
/// Longest terms, in characters: a short promise in plain words, not a contract.
pub const TERMS_CHARS: usize = 280;
/// Longest shop `@handle`, in characters.
pub const HANDLE_CHARS: usize = 32;
/// Longest warranty, in years.
pub const MAX_YEARS: u32 = 25;
/// Longest text read as a card: anything longer is refused before it is looked at.
pub const MAX_TEXT_BYTES: usize = 2_048;

const ITEM: &str = "Item: ";
const REFERENCE: &str = "Serial or order: ";
const BOUGHT: &str = "Bought: ";
const UNTIL: &str = "Warranty until: ";
const TERMS: &str = "Terms: ";
const SHOP: &str = "Shop: ";
const RECEIPT: &str = "Receipt: ";
const NUMBER: &str = "Card number: ";
const DEED_ID: &str = "Deed id: ";

// ---------------------------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------------------------

/// Today, as a day number (days since 1970-01-01, UTC).
pub fn today() -> u32 {
    day_of(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    )
}

/// The day a Unix time falls on, in UTC.
pub fn day_of(unix: u64) -> u32 {
    u32::try_from(unix / 86_400).unwrap_or(u32::MAX)
}

/// A day as `YYYY-MM-DD`.
pub fn date_text(day: u32) -> String {
    utc_date_string(u64::from(day) * 86_400)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn ymd(s: &str) -> Option<(i64, u32, u32)> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let t = s.get(r)?;
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())?
    };
    Some((i64::from(num(0..4)?), num(5..7)?, num(8..10)?))
}

/// Reads `YYYY-MM-DD` (a real date, 1970 to 2200) as a day number.
pub fn parse_date(text: &str) -> Option<u32> {
    let t = text.trim();
    let (y, m, d) = ymd(t)?;
    if !(1970..=2200).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let day = u32::try_from(days_from_civil(y, m, d)).ok()?;
    // 2026-02-30 comes back as another date: refuse it rather than move it.
    (date_text(day) == t).then_some(day)
}

/// The same date `years` later; 29 February becomes 28 February in a year without one.
pub fn add_years(day: u32, years: u32) -> u32 {
    let Some((y, m, d)) = ymd(&date_text(day)) else {
        return day;
    };
    let y = y + i64::from(years);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let d = if m == 2 && d == 29 && !leap { 28 } else { d };
    u32::try_from(days_from_civil(y, m, d)).unwrap_or(day)
}

// ---------------------------------------------------------------------------------------------
// The card and its text
// ---------------------------------------------------------------------------------------------

/// A warranty card: what the shop promises, for which sale. Every text field is one plain line
/// within its limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarrantyCard {
    pub item: String,
    /// A serial number or order reference; empty when there is none.
    pub reference: String,
    /// The day it was bought.
    pub bought: u32,
    /// The last day it is covered.
    pub until: u32,
    pub terms: String,
    /// The shop's `@handle` as the shop wrote it; empty when it has none. The deed's issuer
    /// address is what the network vouches for, not this.
    pub shop: String,
    /// The payment it was for (a receipt's id), when the shop linked one.
    pub receipt: Option<Hash32>,
    /// Twelve hex digits the shop's app picked, so two cards for the same thing differ.
    pub number: String,
}

/// Why a text isn't a card this app can read.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardError {
    NotACard,
    /// A later layout than this app knows.
    Newer,
    /// The layout is there but a line is missing, out of order, too long or not plain text.
    Damaged,
    TooLong,
}

impl std::fmt::Display for CardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotACard => {
                "That isn't a warranty card. A card starts with \"Credits warranty card\"."
            }
            Self::Newer => "This card was made by a newer app. Update Credits to read it.",
            Self::Damaged => {
                "This card's text is damaged or incomplete. Ask the shop to send it again."
            }
            Self::TooLong => "That's too long to be a warranty card.",
        })
    }
}

/// `text` as one plain line, or `None` when it is empty or longer than `max_chars`. The form says
/// so instead of cutting it short, so the card says exactly what was typed.
pub fn clean(text: &str, max_chars: usize) -> Option<String> {
    let s = untrusted::shown(text, usize::MAX);
    (!s.is_empty() && s.chars().count() <= max_chars).then_some(s)
}

/// A value read from a card: kept only if it is already one plain line within its limit.
fn exact(value: &str, max_chars: usize) -> Result<String, CardError> {
    match clean(value, max_chars) {
        Some(s) if s == value => Ok(s),
        _ => Err(CardError::Damaged),
    }
}

fn hex32(text: &str) -> Result<Hash32, CardError> {
    let id = xcr_primitives::decode_hex_array::<32>(text)
        .map(Hash32::from_bytes)
        .ok_or(CardError::Damaged)?;
    // One spelling only (lower case), so a card has one text.
    if id.to_hex() == text {
        Ok(id)
    } else {
        Err(CardError::Damaged)
    }
}

/// A new card number: twelve random hex digits.
pub fn new_number() -> String {
    xcr_primitives::hex_encode(&xcr_crypto::os_random_32()[..6])
}

/// Where a card stands on `today`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Bought after today: the shop dated it ahead.
    NotYet,
    /// Covered, with this many days after today.
    Covered(u32),
    /// The cover ended this many days ago.
    Ended(u32),
}

impl WarrantyCard {
    /// The card's text in the fixed layout: the exact words the deed's fingerprint is of.
    pub fn to_text(&self) -> String {
        let mut lines = vec![HEADER.to_owned(), format!("{ITEM}{}", self.item)];
        if !self.reference.is_empty() {
            lines.push(format!("{REFERENCE}{}", self.reference));
        }
        lines.push(format!("{BOUGHT}{}", date_text(self.bought)));
        lines.push(format!("{UNTIL}{}", date_text(self.until)));
        lines.push(format!("{TERMS}{}", self.terms));
        if !self.shop.is_empty() {
            lines.push(format!("{SHOP}{}", self.shop));
        }
        if let Some(r) = self.receipt {
            lines.push(format!("{RECEIPT}{}", r.to_hex()));
        }
        lines.push(format!("{NUMBER}{}", self.number));
        lines.join("\n")
    }

    /// The fingerprint the deed carries.
    pub fn fingerprint(&self) -> Hash32 {
        deed_content_hash(&self.to_text())
    }

    /// The deed's title: the item.
    pub fn title(&self) -> &str {
        &self.item
    }

    pub fn standing(&self, today: u32) -> Standing {
        if today < self.bought {
            Standing::NotYet
        } else if today <= self.until {
            Standing::Covered(self.until - today)
        } else {
            Standing::Ended(today - self.until)
        }
    }

    /// Where it stands, in words. Plain dates and no countdown: the person reads when it ends,
    /// not a clock that pushes them (no urgency cues in a money app).
    pub fn standing_words(&self, today: u32) -> String {
        match self.standing(today) {
            Standing::NotYet => format!("Starts on {}", date_text(self.bought)),
            Standing::Covered(0) => String::from("In warranty until the end of today"),
            Standing::Covered(_) => format!("In warranty until {}", date_text(self.until)),
            Standing::Ended(_) => format!("Warranty ended on {}", date_text(self.until)),
        }
    }
}

/// A card's text with its deed's id after it: what the shop gives the customer, and what the
/// customer shows when claiming. Only the lines before `Deed id:` are fingerprinted.
pub fn share_text(card: &WarrantyCard, deed_id: &Hash32) -> String {
    format!("{}\n{DEED_ID}{}", card.to_text(), deed_id.to_hex())
}

/// A card read from text, with the deed id when the text carried one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadCard {
    pub card: WarrantyCard,
    pub deed_id: Option<Hash32>,
}

/// Reads a card's text (or [`share_text`]). Blank lines, spaces around lines and Windows line
/// ends from copy and paste are ignored; anything else must be exactly the layout.
pub fn read_card(text: &str) -> Result<ReadCard, CardError> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(CardError::TooLong);
    }
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    match lines.next() {
        Some(HEADER) => {}
        Some(l) if l.starts_with("Credits warranty card ") => return Err(CardError::Newer),
        _ => return Err(CardError::NotACard),
    }
    let mut lines = lines.peekable();
    let mut take = |label: &str, required: bool| -> Result<Option<String>, CardError> {
        match lines.peek() {
            Some(l) if l.starts_with(label) => {
                let v = l[label.len()..].to_owned();
                lines.next();
                Ok(Some(v))
            }
            _ if required => Err(CardError::Damaged),
            _ => Ok(None),
        }
    };
    let item = exact(&take(ITEM, true)?.unwrap_or_default(), ITEM_BYTES)?;
    if item.len() > ITEM_BYTES {
        return Err(CardError::Damaged);
    }
    let reference = match take(REFERENCE, false)? {
        Some(r) => exact(&r, REFERENCE_CHARS)?,
        None => String::new(),
    };
    let bought = parse_date(&take(BOUGHT, true)?.unwrap_or_default()).ok_or(CardError::Damaged)?;
    let until = parse_date(&take(UNTIL, true)?.unwrap_or_default()).ok_or(CardError::Damaged)?;
    if until < bought || until > add_years(bought, MAX_YEARS) {
        return Err(CardError::Damaged);
    }
    let terms = exact(&take(TERMS, true)?.unwrap_or_default(), TERMS_CHARS)?;
    let shop = match take(SHOP, false)? {
        Some(s) if s.starts_with('@') => exact(&s, HANDLE_CHARS)?,
        Some(_) => return Err(CardError::Damaged),
        None => String::new(),
    };
    let receipt = match take(RECEIPT, false)? {
        Some(r) => Some(hex32(&r)?),
        None => None,
    };
    let number = take(NUMBER, true)?.unwrap_or_default();
    if number.len() != 12
        || !number
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CardError::Damaged);
    }
    let deed_id = match take(DEED_ID, false)? {
        Some(id) => Some(hex32(&id)?),
        None => None,
    };
    if lines.next().is_some() {
        return Err(CardError::Damaged);
    }
    Ok(ReadCard {
        card: WarrantyCard {
            item,
            reference,
            bought,
            until,
            terms,
            shop,
            receipt,
            number,
        },
        deed_id,
    })
}

mod book;
mod issue;

pub use book::*;
pub use issue::*;

#[cfg(test)]
pub(crate) mod demo;
#[cfg(test)]
mod tests;
