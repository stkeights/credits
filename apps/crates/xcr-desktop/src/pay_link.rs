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

//! Payment links that open Credits Desktop from outside it: the website's "Open in Credits"
//! button, or a link in an email or a chat. The system hands the link to the app as its
//! command line argument (`crate::links`); this module reads it, exactly as Credits Mobile does
//! (xcr-ui `crates/xcr-mobile/`), so a link opens the same way, or is
//! refused with the same sentence, on every Credits app.
//!
//! Two forms are understood, and nothing else:
//!
//! - a payment request as it is everywhere else in Credits, `xcr:<recipient>?chips=…&memo=…`
//!   ([`xcr_sdk::PaymentRequestUri`]);
//! - the same request on the Credits website, `https://xcr-credits.com/pay#<request>`, with the
//!   request URL-encoded after `#`. The part after `#` is never sent to the web server, so the
//!   payment details stay out of its logs. Without the app, the same link shows the request on
//!   the website.
//!
//! Everything here is text someone else wrote, read strictly: one malformed part, an unknown
//! or repeated field, a hidden or control character, or a recipient Credits doesn't recognise
//! refuses the whole link. A cash link (`xcr://claim…`) is always refused: it works like
//! cash, and anyone who can read a link could claim it first.
//!
//! Parsing only reads. A link that passes fills in Pay, Send; the payment still goes through
//! the review like any other.

use std::fmt;

use xcr_primitives::Amount;
use xcr_sdk::{PaymentRequestUri, parse_decimal_xcr, parse_recipient};

use crate::untrusted;

/// The page on the Credits website that payment links point at.
#[cfg(test)]
pub const PAY_PAGE: &str = "https://xcr-credits.com/pay";

/// The host of the website's pay page: the only one whose links open the app.
pub const PAY_HOST: &str = "xcr-credits.com";

/// The longest link read at all. A request with a full private address is about 2,600
/// characters; anything much longer is not a payment request.
pub const MAX_LINK_BYTES: usize = 8 * 1024;

/// The longest note or invoice reference a link may carry, as the Send screen allows.
pub const MAX_NOTE_CHARS: usize = 64;

/// Why a link was not opened. Each one is a plain sentence for the person at the computer, the
/// same as Credits Mobile's, and none repeats the link's own text.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// A cash link: never opened from a tag or a link.
    CashLink,
    /// Not a Credits payment request at all (another site, another kind of link).
    NotPaymentRequest,
    /// Longer than any payment request.
    TooLong,
    /// A Credits payment request with a broken, unknown or repeated part.
    Damaged,
    /// The note or invoice reference has characters that could hide or reorder text.
    HiddenCharacters,
    /// The recipient isn't an address or handle Credits recognises.
    UnknownRecipient,
}

impl LinkError {
    /// What the person reads, as "What happened. What to do." (the second sentence onwards is
    /// the detail of a callout).
    pub fn message(self) -> &'static str {
        match self {
            LinkError::CashLink => {
                "This is a cash link, so it wasn't opened. Anyone who can read a tag or a link could claim the money first. Nothing was claimed or paid."
            }
            LinkError::NotPaymentRequest => {
                "This link isn't a Credits payment request. Nothing was filled in or paid."
            }
            LinkError::TooLong => {
                "This link is too long to be a payment request. Nothing was filled in or paid."
            }
            LinkError::Damaged => {
                "This payment request is damaged or has parts Credits doesn't know. Nothing was filled in or paid. Ask for a new one."
            }
            LinkError::HiddenCharacters => {
                "This payment request's note has hidden characters. Nothing was filled in or paid. Ask for a new one."
            }
            LinkError::UnknownRecipient => {
                "This payment request doesn't name an address or @handle Credits recognises. Nothing was filled in or paid."
            }
        }
    }
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for LinkError {}

/// The website link for `request`, as tags and QR codes carry it.
#[cfg(test)]
pub fn web_link(request: &PaymentRequestUri) -> String {
    format!("{PAY_PAGE}#{}", xcr_sdk::url_encode(&request.to_uri()))
}

/// Reads a link the app was asked to open: `xcr:…` or `https://xcr-credits.com/pay#…`.
pub fn parse_link(url: &str) -> Result<PaymentRequestUri, LinkError> {
    if url.len() > MAX_LINK_BYTES {
        return Err(LinkError::TooLong);
    }
    let t = url.trim_matches(|c: char| c.is_ascii_whitespace());
    if is_cash_link(t) {
        return Err(LinkError::CashLink);
    }
    // Links from the system are percent-encoded ASCII: anything else is not one of ours.
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(LinkError::NotPaymentRequest);
    }
    let request = if starts_with_ignore_case(t, PaymentRequestUri::SCHEME) {
        t.to_owned()
    } else {
        from_web_link(t)?
    };
    parse_request(&request)
}

/// True for a link of the website's form, so a scanned or pasted one can be routed here.
pub fn is_web_link(text: &str) -> bool {
    let t = text.trim();
    starts_with_ignore_case(t, "https://")
        && t.get(8..)
            .and_then(|rest| rest.get(..PAY_HOST.len() + 1))
            .is_some_and(|host| host.eq_ignore_ascii_case(&format!("{PAY_HOST}/")))
}

/// The request after `#` in `https://xcr-credits.com/pay#…`.
fn from_web_link(t: &str) -> Result<String, LinkError> {
    let rest = strip_prefix_ignore_case(t, "https://").ok_or(LinkError::NotPaymentRequest)?;
    let (before, fragment) = rest.split_once('#').ok_or(LinkError::NotPaymentRequest)?;
    let (authority, path) = before
        .find('/')
        .map_or((before, ""), |i| before.split_at(i));
    // The host exactly: no user name, no port, no other subdomain.
    if !authority.eq_ignore_ascii_case(PAY_HOST) {
        return Err(LinkError::NotPaymentRequest);
    }
    // The pay page itself, with nothing in a query: payment details only ever travel after
    // `#`, which the browser never sends to the server.
    if path != "/pay" && path != "/pay/" {
        return Err(LinkError::NotPaymentRequest);
    }
    let request = if starts_with_ignore_case(fragment, PaymentRequestUri::SCHEME) {
        fragment.to_owned()
    } else {
        let bytes = percent_decode(fragment, false).ok_or(LinkError::Damaged)?;
        String::from_utf8(bytes).map_err(|_| LinkError::Damaged)?
    };
    if is_cash_link(&request) {
        return Err(LinkError::CashLink);
    }
    if !starts_with_ignore_case(&request, PaymentRequestUri::SCHEME) {
        return Err(LinkError::NotPaymentRequest);
    }
    if !request.bytes().all(|b| b.is_ascii_graphic()) || request.contains('#') {
        return Err(LinkError::Damaged);
    }
    Ok(request)
}

/// Reads `xcr:<recipient>?…` strictly, then lets the SDK read it the way every other screen
/// does, so what the Send screen fills in is exactly what was checked here.
fn parse_request(request: &str) -> Result<PaymentRequestUri, LinkError> {
    let body = &request[PaymentRequestUri::SCHEME.len()..];
    if body.starts_with("//") {
        return Err(LinkError::NotPaymentRequest);
    }
    let (target, query) = match body.split_once('?') {
        Some((_, "")) => return Err(LinkError::Damaged),
        Some(parts) => parts,
        None => (body, ""),
    };
    let check = strip_prefix_ignore_case(target, "address/private:")
        .or_else(|| strip_prefix_ignore_case(target, "address/shielded:"))
        .unwrap_or(target);
    if check.is_empty()
        || check
            .bytes()
            .any(|b| matches!(b, b'%' | b'?' | b'&' | b'=' | b'#' | b'/' | b'\\'))
    {
        return Err(LinkError::UnknownRecipient);
    }
    check_query(query)?;
    let canonical = format!("{}{body}", PaymentRequestUri::SCHEME);
    let parsed = PaymentRequestUri::parse(&canonical).ok_or(LinkError::Damaged)?;
    parse_recipient(&canonical).map_err(|_| LinkError::UnknownRecipient)?;
    Ok(parsed)
}

/// Each field at most once, each one known, each value well formed. One amount, one invoice
/// reference, one note.
fn check_query(query: &str) -> Result<(), LinkError> {
    if query.is_empty() {
        return Ok(());
    }
    let (mut amount, mut invoice, mut note) = (false, false, false);
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(LinkError::Damaged)?;
        let seen = match key {
            "chips" | "bits" | "amount" => &mut amount,
            "inv" | "invoice" => &mut invoice,
            "memo" | "note" => &mut note,
            _ => return Err(LinkError::Damaged),
        };
        if std::mem::replace(seen, true) {
            return Err(LinkError::Damaged);
        }
        match key {
            "chips" | "bits" | "amount" => check_amount(key, value)?,
            _ => check_text(value)?,
        }
    }
    Ok(())
}

fn check_amount(key: &str, value: &str) -> Result<(), LinkError> {
    let digits = |v: &str, max: usize| {
        !v.is_empty() && v.len() <= max && v.bytes().all(|b| b.is_ascii_digit())
    };
    let amount = match key {
        "chips" if digits(value, 20) => value.parse::<u128>().ok().and_then(Amount::from_chips),
        "bits" if digits(value, 39) => value.parse::<u128>().ok().map(Amount::from_bits),
        "amount" if value.len() <= 40 && value.bytes().all(|b| b.is_ascii_digit() || b == b'.') => {
            parse_decimal_xcr(value)
        }
        _ => None,
    };
    match amount {
        Some(a) if !a.is_zero() => Ok(()),
        _ => Err(LinkError::Damaged),
    }
}

/// A note or invoice reference: valid percent-encoding of UTF-8, something in it, short, and
/// nothing that hides or reorders text.
fn check_text(value: &str) -> Result<(), LinkError> {
    let bytes = percent_decode(value, true).ok_or(LinkError::Damaged)?;
    let text = String::from_utf8(bytes).map_err(|_| LinkError::Damaged)?;
    if text.trim().is_empty() || text.chars().count() > MAX_NOTE_CHARS {
        return Err(LinkError::Damaged);
    }
    if !untrusted::plain(&text) {
        return Err(LinkError::HiddenCharacters);
    }
    Ok(())
}

/// Strict percent-decoding: every `%` is followed by two hex digits. `plus_is_space` reads `+`
/// as a space, as the SDK does inside a request's fields.
fn percent_decode(s: &str, plus_is_space: bool) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hi = (*b.get(i + 1)? as char).to_digit(16)?;
                let lo = (*b.get(i + 2)? as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

/// A cash link, in any letter case, raw or URL-encoded after the website's `#`.
fn is_cash_link(t: &str) -> bool {
    let lower = t.to_ascii_lowercase();
    lower.starts_with("xcr://claim")
        || lower.contains("xcr%3a%2f%2fclaim")
        || lower.contains("#xcr://claim")
}

fn starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

fn strip_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    starts_with_ignore_case(s, prefix).then(|| &s[prefix.len()..])
}

#[cfg(test)]
mod tests;
