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

//! Issuing a warranty card (the shop's form) and checking one against its deed.

use xcr_cli::deeds_and_endorsements::DeedView;
use xcr_sdk::{Recipient, parse_recipient};
use xcr_types::{Address, Hash32};

use super::{
    COLLECTION, HANDLE_CHARS, ITEM_BYTES, MAX_YEARS, REFERENCE_CHARS, TERMS_CHARS, WarrantyCard,
    add_years, clean, parse_date,
};
use crate::core::untrusted;

// ---------------------------------------------------------------------------------------------
// Issuing
// ---------------------------------------------------------------------------------------------

/// The shop's form, as typed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Draft {
    /// The customer's `@handle` or address: the deed goes to them.
    pub customer: String,
    pub item: String,
    pub reference: String,
    pub bought: String,
    /// How long it lasts: a number of years, or `0` for the end date typed in `until`.
    pub years: u32,
    pub until: String,
    pub terms: String,
    pub receipt: Option<Hash32>,
    pub number: String,
}

/// A card checked and ready for the review: who gets the deed and what it says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuePlan {
    pub customer: String,
    pub card: WarrantyCard,
}

/// Checks the shop's form. `shop` is this wallet's own `@handle` (empty without one). The error
/// is what the button says is missing.
pub fn plan_issue(
    d: &Draft,
    shop: &str,
    me: &Address,
    today: u32,
) -> Result<IssuePlan, &'static str> {
    let customer = d.customer.trim();
    if customer.is_empty() {
        return Err("Enter the customer");
    }
    match parse_recipient(customer).map(|p| p.recipient) {
        Ok(Recipient::Pocket(_) | Recipient::Handle(_)) => {}
        _ => return Err("Use the customer's @handle or public address"),
    }
    if xcr_sdk::address_check::canonical_address(customer) == me.short_hex() {
        return Err("That's this wallet: enter the customer");
    }
    if d.item.trim().is_empty() {
        return Err("Name the item");
    }
    let item = clean(&d.item, ITEM_BYTES)
        .filter(|s| s.len() <= ITEM_BYTES)
        .ok_or("Shorten the item to 48 letters")?;
    let reference = if d.reference.trim().is_empty() {
        String::new()
    } else {
        clean(&d.reference, REFERENCE_CHARS).ok_or("Shorten the serial or order to 40")?
    };
    let bought = parse_date(&d.bought).ok_or("Enter the date bought, like 2026-12-04")?;
    if bought > today {
        return Err("The date bought is after today");
    }
    let until = if d.years > 0 {
        add_years(bought, d.years.min(MAX_YEARS))
    } else {
        parse_date(&d.until).ok_or("Enter the end date, like 2028-12-04")?
    };
    if until < bought {
        return Err("The end date is before the date bought");
    }
    if until > add_years(bought, MAX_YEARS) {
        return Err("Pick 25 years or less");
    }
    if d.terms.trim().is_empty() {
        return Err("Write the terms");
    }
    let terms = clean(&d.terms, TERMS_CHARS).ok_or("Shorten the terms to 280 letters")?;
    let shop = clean(shop, HANDLE_CHARS)
        .filter(|s| s.starts_with('@'))
        .unwrap_or_default();
    let number = d.number.clone();
    if number.len() != 12 {
        return Err("Open the form again");
    }
    Ok(IssuePlan {
        customer: customer.to_owned(),
        card: WarrantyCard {
            item,
            reference,
            bought,
            until,
            terms,
            shop,
            receipt: d.receipt,
            number,
        },
    })
}

// ---------------------------------------------------------------------------------------------
// Checking a card against its deed
// ---------------------------------------------------------------------------------------------

/// What checking a card against the network found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A warranty deed with exactly this text.
    Genuine,
    /// The deed is there, but the text isn't what it was issued for.
    TextDiffers,
    /// The deed is there, but it isn't a warranty card.
    NotAWarranty,
    /// No deed with that id is on the network.
    NoSuchDeed,
    /// The text has no deed id, and this wallet doesn't know the card.
    NeedsId,
    /// The network couldn't be asked; the words say why.
    Unchecked(String),
}

/// Checks `card` against `deed`.
pub fn judge(card: &WarrantyCard, deed: &DeedView) -> Verdict {
    if deed.collection != COLLECTION {
        Verdict::NotAWarranty
    } else if !deed.content_matches(&card.to_text()) {
        Verdict::TextDiffers
    } else {
        Verdict::Genuine
    }
}

impl Verdict {
    /// The verdict in plain words.
    pub fn words(&self) -> String {
        match self {
            Self::Genuine => {
                String::from("Genuine: the network holds a warranty deed with exactly this text.")
            }
            Self::TextDiffers => String::from(
                "Don't rely on this card: its text isn't what the shop issued. Ask for the \
                 original text.",
            ),
            Self::NotAWarranty => {
                String::from("Don't rely on this card: its deed isn't a warranty card.")
            }
            Self::NoSuchDeed => {
                String::from("Don't rely on this card: no deed with its id is on the network.")
            }
            Self::NeedsId => String::from(
                "This text has no deed id, so it can't be checked. Ask for the whole card, with \
                 its \"Deed id\" line.",
            ),
            Self::Unchecked(why) => format!("Not checked yet: {why}"),
        }
    }

    pub fn is_genuine(&self) -> bool {
        matches!(self, Self::Genuine)
    }
}

/// The name a saved contact has for `address`, made safe to show. `contacts` are
/// `(name, address)` pairs from the wallet's notebook; only the address is compared, never a
/// `@handle` the card claims.
pub fn contact_name<'a>(
    contacts: impl IntoIterator<Item = (&'a str, &'a str)>,
    address: &Address,
) -> Option<String> {
    let id = address.short_hex();
    contacts
        .into_iter()
        .find(|(_, a)| xcr_sdk::address_check::canonical_address(a) == id)
        .map(|(n, _)| untrusted::shown_or(n, 32, "Saved contact"))
}
