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

//! Payment links from outside the app (the website's button, a link in an email or a chat):
//! what opens and, above all, what is refused. The same cases as Credits Mobile's
//! (xcr-ui `crates/xcr-mobile/tests/pay_links.rs`), so both apps read every link alike.

use xcr_crypto::StealthKeypair;
use xcr_primitives::Amount;
use xcr_sdk::PaymentRequestUri;

use super::{LinkError, MAX_LINK_BYTES, PAY_PAGE, is_web_link, parse_link, web_link};

fn opens(url: &str) -> PaymentRequestUri {
    parse_link(url).unwrap_or_else(|e| panic!("{url:?} refused: {e:?}"))
}

fn refused(url: &str) -> LinkError {
    match parse_link(url) {
        Ok(r) => panic!("{url:?} opened as {r:?}"),
        Err(e) => e,
    }
}

#[test]
fn a_payment_request_opens_in_both_forms() {
    let req = opens("xcr:@maya.xcr?chips=2500&memo=Lunch+on+Friday");
    assert_eq!(req.recipient, "@maya.xcr");
    assert_eq!(req.amount, Amount::from_chips(2500));
    assert_eq!(req.memo.as_deref(), Some("Lunch on Friday"));

    // The website's form, as `web_link` writes it, gives the same request back.
    let link = web_link(&req);
    assert!(link.starts_with("https://xcr-credits.com/pay#xcr%3A@maya.xcr%3Fchips"));
    assert_eq!(opens(&link), req);
    // Letter case in the scheme and host doesn't matter; a trailing slash on the page doesn't.
    assert_eq!(
        opens(&link.replace(
            "https://xcr-credits.com/pay",
            "HTTPS://XCR-Credits.com/pay/"
        )),
        req
    );
    assert_eq!(opens("XCR:@maya.xcr?chips=2500&memo=Lunch+on+Friday"), req);
    // The request may also follow `#` as it is, without encoding.
    assert_eq!(
        opens(&format!(
            "{PAY_PAGE}#xcr:@maya.xcr?chips=2500&memo=Lunch+on+Friday"
        )),
        req
    );

    // Bare recipients of every kind, with an invoice reference and other amount forms.
    let shop_addr =
        xcr_crypto::format_payable_address(&xcr_primitives::Address::from_bytes([0x9f; 32]));
    let shop = opens(&format!("xcr:{shop_addr}?bits=1500&inv=POS-104"));
    assert_eq!(shop.amount, Some(Amount::from_bits(1500)));
    assert_eq!(shop.invoice.as_deref(), Some("POS-104"));
    assert_eq!(
        opens("xcr:@cafe.xcr?amount=4.95").amount,
        Some(Amount::from_chips(495).unwrap())
    );
    assert_eq!(opens("xcr:@cafe.xcr").amount, None);
}

#[test]
fn a_full_private_address_fits_and_opens() {
    let kp = StealthKeypair::from_seed(&[0x55; 32]);
    let req = PaymentRequestUri::new(kp.meta_address().to_uri())
        .with_amount(Amount::from_chips(495).unwrap())
        .with_invoice("POS-900")
        .with_memo("2x Espresso & Croissant");
    let link = web_link(&req);
    assert!(link.len() < MAX_LINK_BYTES, "{} bytes", link.len());
    assert_eq!(opens(&link), req);
    assert_eq!(opens(&req.to_uri()), req);
}

#[test]
fn cash_links_are_never_opened() {
    let secret = "ab".repeat(32);
    for url in [
        format!("xcr://claim#{secret}?chips=10"),
        format!("XCR://CLAIM#{secret}"),
        format!("{PAY_PAGE}#xcr%3A%2F%2Fclaim%23{secret}"),
        format!("{PAY_PAGE}#xcr://claim#{secret}"),
        format!("{PAY_PAGE}#XCR%3a%2f%2fCLAIM%23{secret}"),
        format!("  xcr://claim#{secret}\n"),
    ] {
        assert_eq!(refused(&url), LinkError::CashLink, "{url}");
    }
    // The refusal never repeats the link (or its secret).
    assert!(!LinkError::CashLink.message().contains("xcr"));
}

#[test]
fn other_sites_and_other_pages_are_not_payment_requests() {
    let req = "xcr%3A%40maya.xcr%3Fchips%3D5";
    for url in [
        format!("https://xcr-credits.com.evil.example/pay#{req}"),
        format!("https://evil.example/pay#{req}"),
        format!("https://evil.example/?u=https://xcr-credits.com/pay#{req}"),
        format!("https://user@xcr-credits.com/pay#{req}"),
        format!("https://xcr-credits.com@evil.example/pay#{req}"),
        format!("https://xcr-credits.com:8443/pay#{req}"),
        format!("https://www.xcr-credits.com/pay#{req}"),
        format!("http://xcr-credits.com/pay#{req}"),
        format!("https://xcr-credits.com/pay/x#{req}"),
        format!("https://xcr-credits.com/paylater#{req}"),
        format!("https://xcr-credits.com/pay?{req}"),
        format!("https://xcr-credits.com/pay?x=1#{req}"),
        format!("https://xcr-credits.com/download#{req}"),
        "https://xcr-credits.com/pay".to_owned(),
        "https://xcr-credits.com/pay#".to_owned(),
        "https://xcr-credits.com/pay#bitcoin%3Abc1qxyz".to_owned(),
        "javascript:alert(1)".to_owned(),
        "bitcoin:bc1qxyz?amount=1".to_owned(),
        "xcr://pay/@maya.xcr".to_owned(),
        "file:///etc/passwd".to_owned(),
        String::new(),
        "   ".to_owned(),
        "xcr:@maya.xcr?chips=5\u{00a0}".to_owned(),
        "xcr:@maya.xcr?memo=Caf\u{e9}".to_owned(),
    ] {
        assert!(
            matches!(refused(&url), LinkError::NotPaymentRequest),
            "{url}: {:?}",
            parse_link(&url)
        );
    }
}

#[test]
fn damaged_or_unknown_parts_refuse_the_whole_request() {
    for url in [
        // Repeated fields: a tag can't show one amount on the website and pay another.
        "xcr:@maya.xcr?chips=5&chips=5000",
        "xcr:@maya.xcr?chips=5&bits=5000",
        "xcr:@maya.xcr?memo=a&note=b",
        "xcr:@maya.xcr?inv=a&invoice=b",
        // Unknown fields, fields without values, stray separators.
        "xcr:@maya.xcr?chips=5&callback=https://evil.example",
        "xcr:@maya.xcr?chips",
        "xcr:@maya.xcr?chips=5&",
        "xcr:@maya.xcr?&chips=5",
        "xcr:@maya.xcr?",
        // Amounts that are zero, negative, not numbers or too large.
        "xcr:@maya.xcr?chips=0",
        "xcr:@maya.xcr?chips=-5",
        "xcr:@maya.xcr?chips=5e3",
        "xcr:@maya.xcr?chips=+5",
        "xcr:@maya.xcr?chips=99999999999999999999999",
        "xcr:@maya.xcr?bits=340282366920938463463374607431768211456",
        "xcr:@maya.xcr?amount=1.2345678901234",
        "xcr:@maya.xcr?amount=%E2%88%80%205",
        "xcr:@maya.xcr?amount=5XCR",
        "xcr:@maya.xcr?amount=.",
        // Broken percent-encoding and text that isn't UTF-8.
        "xcr:@maya.xcr?memo=%",
        "xcr:@maya.xcr?memo=%4",
        "xcr:@maya.xcr?memo=%zz",
        "xcr:@maya.xcr?memo=%C3%28",
        "xcr:@maya.xcr?memo=%FF",
        // Empty or too long notes.
        "xcr:@maya.xcr?memo=",
        "xcr:@maya.xcr?memo=+++",
        "https://xcr-credits.com/pay#xcr%3A%40maya.xcr%3Fchips%3D5%",
        "https://xcr-credits.com/pay#%FF",
        "https://xcr-credits.com/pay#xcr%3A%40maya.xcr%23more",
        "https://xcr-credits.com/pay#xcr%3A%40maya.xcr%3Fmemo%3DCaf%C3%A9",
    ] {
        assert_eq!(refused(url), LinkError::Damaged, "{url}");
    }
    let long_note = format!("xcr:@maya.xcr?memo={}", "a".repeat(65));
    assert_eq!(refused(&long_note), LinkError::Damaged);
    let ok_note = format!("xcr:@maya.xcr?memo={}", "a".repeat(64));
    assert!(parse_link(&ok_note).is_ok());
}

#[test]
fn hidden_characters_in_a_note_refuse_the_request() {
    for hostile in [
        "%E2%80%AE5+diap",   // right-to-left override
        "Lunch%E2%80%8B",    // zero-width space
        "a%00b",             // NUL
        "a%0Ab",             // new line
        "a%1B%5B31mred",     // terminal escape
        "%EF%BB%BFLunch",    // byte order mark
        "Lunch%F3%A0%80%81", // tag character
    ] {
        let url = format!("xcr:@maya.xcr?chips=5&memo={hostile}");
        assert_eq!(refused(&url), LinkError::HiddenCharacters, "{url}");
        let url = format!("xcr:@maya.xcr?inv={hostile}");
        assert_eq!(refused(&url), LinkError::HiddenCharacters, "{url}");
    }
}

#[test]
fn recipients_must_be_ones_credits_recognises() {
    for url in [
        "xcr:",
        "xcr:?chips=5",
        "xcr:maya?chips=5",
        "xcr:%40maya.xcr?chips=5",
        "xcr:@maya.xcr/../x",
        "xcr:address:9f2c41aa0b7",
        "xcr:address/private:00",
        "https://xcr-credits.com/pay#xcr%3Amaya",
        "https://xcr-credits.com/pay#xcr%3A%2540maya.xcr",
    ] {
        assert_eq!(refused(url), LinkError::UnknownRecipient, "{url}");
    }
}

#[test]
fn oversized_links_are_refused_before_they_are_read() {
    let huge = format!("xcr:@maya.xcr?memo={}", "a".repeat(MAX_LINK_BYTES));
    assert_eq!(refused(&huge), LinkError::TooLong);
    let huge = format!("{PAY_PAGE}#{}", "%41".repeat(MAX_LINK_BYTES));
    assert_eq!(refused(&huge), LinkError::TooLong);
}

#[test]
fn every_refusal_is_a_plain_sentence() {
    for e in [
        LinkError::CashLink,
        LinkError::NotPaymentRequest,
        LinkError::TooLong,
        LinkError::Damaged,
        LinkError::HiddenCharacters,
        LinkError::UnknownRecipient,
    ] {
        let m = e.message();
        assert!(m.ends_with('.'), "{m}");
        assert!(m.contains("Nothing"), "says nothing happened: {m}");
        assert!(!m.contains('\u{2014}'), "no em-dash: {m}");
        assert!(
            !m.contains("URI") && !m.contains("NDEF"),
            "no protocol names: {m}"
        );
    }
}

#[test]
fn only_the_websites_own_pay_links_are_routed_here() {
    assert!(is_web_link("https://xcr-credits.com/pay#xcr%3A%40maya.xcr"));
    assert!(is_web_link("  HTTPS://XCR-CREDITS.COM/pay#x"));
    assert!(!is_web_link("https://xcr-credits.com.evil.example/pay#x"));
    assert!(!is_web_link("http://xcr-credits.com/pay#x"));
    assert!(!is_web_link("xcr:@maya.xcr"));
}

#[test]
fn bits_and_amount_caps_match_u128_scale_while_rejecting_overflow() {
    // 39-digit u128::MAX bits is accepted cleanly.
    let max_bits = u128::MAX.to_string();
    assert_eq!(max_bits.len(), 39);
    let parsed_bits = opens(&format!("xcr:@maya.xcr?bits={max_bits}"));
    assert_eq!(parsed_bits.amount, Some(Amount::from_bits(u128::MAX)));

    // 40-char decimal amount representing u128::MAX bits is accepted cleanly.
    let max_dec = "340282366920938463463374607.431768211455";
    assert_eq!(max_dec.len(), 40);
    let parsed_dec = opens(&format!("xcr:@maya.xcr?amount={max_dec}"));
    assert_eq!(parsed_dec.amount, Some(Amount::from_bits(u128::MAX)));

    // Strictly reject u128 overflow and over-cap lengths.
    assert_eq!(
        refused("xcr:@maya.xcr?bits=340282366920938463463374607431768211456"),
        LinkError::Damaged
    );
    assert_eq!(
        refused(&format!("xcr:@maya.xcr?bits={}", "1".repeat(40))),
        LinkError::Damaged
    );
    assert_eq!(
        refused("xcr:@maya.xcr?amount=340282366920938463463374607.431768211456"),
        LinkError::Damaged
    );
    assert_eq!(
        refused("xcr:@maya.xcr?amount=0340282366920938463463374607.431768211455"),
        LinkError::Damaged
    );
}
