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

//! Reading parameters out of a request: form or JSON body fields, the `Host:` header, and amounts.

use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;

use crate::{percent_decode, query_param};

pub(super) fn zeroize_string(s: String) {
    let mut bytes = s.into_bytes();
    xcr_crypto::zeroize_bytes(&mut bytes);
}

pub(super) fn body_string_param(body: &str, key: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        xcr_http_kit::extract_json_str(trimmed, key)
    } else {
        query_param(trimmed, key).map(percent_decode)
    }
}

pub(super) fn body_u8_param(body: &str, key: &str) -> Option<u8> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        let n = xcr_http_kit::extract_json_u64(trimmed, key)?;
        u8::try_from(n).ok()
    } else {
        query_param(trimmed, key).and_then(|v| v.parse::<u8>().ok())
    }
}

/// The `Host:` header of a raw HTTP request, if it's a plain host or host:port.
pub(super) fn request_host(raw_http: &str) -> Option<String> {
    let head = raw_http.split("\r\n\r\n").next()?;
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        let v = v.trim();
        (k.trim().eq_ignore_ascii_case("host")
            && !v.is_empty()
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)))
        .then(|| v.to_owned())
    })
}

/// Parses `?amount=<decimal XCR>` or `?chips=<u128>`.
///
/// Returns `Ok(None)` if neither parameter is present, `Ok(Some(amt))` when valid, and `Err(...)`
/// when a parameter is present but malformed or overflows `Amount` (never falling back to zero).
pub(super) fn parse_explicit_amount_or_chips(query: &str) -> Result<Option<Amount>, &'static str> {
    if let Some(amt_str) = query_param(query, "amount") {
        let dec = percent_decode(amt_str);
        return parse_decimal_xcr(&dec)
            .map(Some)
            .ok_or("invalid or overflowing XCR amount");
    }
    if let Some(chips_str) = query_param(query, "chips") {
        let chips = chips_str
            .parse::<u128>()
            .map_err(|_| "invalid or overflowing chips amount")?;
        return Amount::from_chips(chips)
            .map(Some)
            .ok_or("chips amount overflows maximum XCR supply");
    }
    Ok(None)
}

pub(super) fn parse_amount_or_chips(query: &str, default_chips: u128) -> Option<Amount> {
    match parse_explicit_amount_or_chips(query) {
        Ok(Some(amt)) => Some(amt),
        Ok(None) => Amount::from_chips(default_chips),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_amount_or_chips_rejects_overflow_and_invalid_values() {
        assert_eq!(parse_amount_or_chips("", 100), Amount::from_chips(100));
        assert_eq!(
            parse_amount_or_chips("amount=2.50", 100),
            Amount::from_chips(250)
        );
        assert_eq!(
            parse_amount_or_chips("chips=340282366920938463463374607431768211455", 100),
            None
        );
        assert_eq!(
            parse_amount_or_chips("chips=999999999999999999999999999999999999999", 100),
            None
        );
        assert_eq!(parse_amount_or_chips("amount=notanumber", 100), None);
        assert_eq!(parse_explicit_amount_or_chips(""), Ok(None));
    }
}
