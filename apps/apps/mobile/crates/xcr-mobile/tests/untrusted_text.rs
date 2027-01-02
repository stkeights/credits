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

//! Text from a QR code, the clipboard or a link is written by a stranger. These tests throw a
//! large, repeatable set of hostile inputs at everything that reads such text (the scanner's
//! multi-part collector, the recipient and payment-link readers, every `xcr…1_` code and the
//! other-chain scan router) and check two things: nothing panics, and what is accepted is
//! exactly what the text said, with no overflow and no look-alike characters.
//!
//! The inputs come from a fixed-seed generator, so a failure always reproduces.

use std::panic::{AssertUnwindSafe, catch_unwind};

use xcr_mobile::core::{GrayFrame, Recipient, parse_recipient};
use xcr_multichain::scan::{Scanned, classify};
use xcr_multichain::{Network, parse_units};
use xcr_sdk::multipart_qr::{PartCollector, PartProgress, parse_part, split_into_parts};
use xcr_sdk::payment_uri::{BearerVoucher, PaymentRequestUri, parse_decimal_xcr, url_decode};

/// xorshift64*: small, fast and the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// Every prefix a scanned code can start with, so the readers get past their first check.
const PREFIXES: &[&str] = &[
    "xcr:",
    "xcr://claim#",
    "address:",
    "address/private:",
    "xcrpart1_",
    "xcroffline1_",
    "xcrrelay1_",
    "xcrfamilyjoin1_",
    "xcrfamilyask1_",
    "xcrfeecover1_",
    "xcrpresigned1_",
    "xcrpresigned2_",
    "xcrlimitkey1_",
    "xcrshare1_",
    "xcrreceipt1_",
    "xcrreserve1_",
    "xcrreserves1_",
    "xcrcheck1_",
    "xcrunsigned1_",
    "xcrsigned2_",
    "xcrsigned1_",
    "xcrscript1_",
    "xcrclaim1_",
    "xcrown1_",
    "xcroffer1_",
    "xcrchan1_",
    "xcrchanp1_",
    "xcrburn1_",
    "xcrmsig1_",
    "xcrcentury1_",
    "xcrivk1_",
    "xcrfvk1_",
    "xcrgroup1_",
    "xcrgroupiou1_",
    "xcrgroupsig1_",
    "xcrcash1_",
    "https://xcr-credits.com/claim#k=xcrcash1_",
    "xcrmeter1_",
    "xcrreading1_",
    "FIAT:",
    "@",
    "$",
    "bitcoin:",
    "litecoin:",
    "ethereum:",
    "solana:",
    "xrpl:",
    "ripple:",
    "xcrundo1_",
    "xcrcopilot1_",
    "xcrestate1_",
    "xcrsos1_",
    "lightning:",
    "lnbc",
    "https://",
    "{\"schema\":\"xcr-pay",
    "0x",
    "bc1q",
    "ltc1q",
    "r",
    "",
];

/// Well-formed texts to damage: one letter changed, a piece cut out, a tail added.
const SEEDS: &[&str] = &[
    "xcr:@maya.xcr?chips=2500&memo=Lunch",
    "xcr:@cafe.xcr?amount=4.95&inv=POS-900&memo=2x+Espresso+%26+Croissant",
    "xcr:address:0123456789ab?bits=1&note=%E2%88%80",
    "@maya.xcr",
    "maya.xcr",
    "maya@example.com",
    "$pay.example.com",
    "address:0123456789ab",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "xcr://claim#abababababababababababababababababababababababababababababababab?chips=10&memo=Hi",
    "xcrpart1_0a1b2c3d_1_3_AAAA",
    "bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?amount=0.001&label=Shop",
    "ethereum:0x52908400098527886E0F7030069857D2E4169EE7@8453?value=1e18",
    "ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48/transfer?address=0x52908400098527886E0F7030069857D2E4169EE7&uint256=1000000",
    "solana:7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV?amount=1.5&spl-token=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v&reference=7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV",
    "xrpl:rN7n7otQDd6FczFgLdSqtcsAUxDkw6fzRH?amount=1.5&dt=4294967295",
    "lightning:lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpuaztrnwngzn3kdzw5hydlzf03qdgm2hdq27cqv3agm2awhz5se903vruatfhq77w3ls4evs3ch9zw97j25emudupq63nyw24cg27h2rspfj9srp",
    "xcrlnpay1_1111111111111111111111111111111111111111111111111111111111111111_2500000_lntb210u1p5n8s6qpp5g6hhwkwr8wuu47pa0ntwhl8j0zyu6gsddpm5laqgfuvz064tf3vqdq2gdhkven9v5xqrrsstfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6q8x0k0",
    "https://pay.example.com/api/pay-button?id=1",
    "{\"schema\":\"xcr-pay-button-v1\",\"to\":\"@cafe.xcr\",\"chips\":495}",
    "1,284.52 XCR",
    "∀ 18446744073709.551615",
];

/// Characters that break byte-indexed slicing, or that pass for ASCII to the eye.
const NASTY: &[char] = &[
    '\0',
    '\t',
    '\n',
    '\r',
    ' ',
    '%',
    '&',
    '=',
    '?',
    '#',
    '+',
    '-',
    '_',
    '.',
    ':',
    '/',
    '@',
    '$',
    '∀',
    'é',
    'ı',        // dotless i
    'а',        // Cyrillic a
    'е',        // Cyrillic e
    'о',        // Cyrillic o
    'ο',        // Greek omicron
    'ｘ',       // fullwidth x
    '１',       // fullwidth 1
    '٣',        // Arabic-Indic 3
    '\u{0301}', // combining acute
    '\u{200b}', // zero-width space
    '\u{200d}', // zero-width joiner
    '\u{202e}', // right-to-left override
    '\u{2028}', // line separator
    '\u{feff}', // byte-order mark
    '\u{fffd}', // replacement character
    '😀',
    '\u{10ffff}',
    '\u{212a}', // Kelvin sign, lower-cases to ASCII k
    '\u{17f}',  // long s, upper-cases to ASCII S
    '\u{130}',  // capital dotted I, lower-cases to two characters
];

const ALPHABETS: &[&str] = &[
    "0123456789",
    "0123456789abcdef",
    "0123456789ABCDEFabcdef",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
    "qpzry9x8gf2tvdw0s3jn54khce6mua7l",
    "abcdefghijklmnopqrstuvwxyz0123456789-_.@",
    "0123456789.,eE+-",
    "?&=%#:/+@._-0123456789abcxyz",
];

fn random_text(rng: &mut Rng, max_len: usize) -> String {
    let len = rng.below(max_len + 1);
    match rng.below(5) {
        // Raw bytes, as a camera or a damaged code would give: mostly not valid UTF-8.
        0 => {
            let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        // Any Unicode scalar value.
        1 => (0..len)
            .filter_map(|_| char::from_u32(rng.next() as u32 % 0x11_0000))
            .collect(),
        // Look-alikes and separators mixed into an alphabet a reader expects.
        2 => {
            let alphabet: Vec<char> = rng.pick(ALPHABETS).chars().collect();
            (0..len)
                .map(|_| {
                    if rng.below(6) == 0 {
                        *rng.pick(NASTY)
                    } else {
                        *rng.pick(&alphabet)
                    }
                })
                .collect()
        }
        // Text entirely inside one alphabet, so it survives the character checks.
        3 => {
            let alphabet: Vec<char> = rng.pick(ALPHABETS).chars().collect();
            (0..len).map(|_| *rng.pick(&alphabet)).collect()
        }
        // Very long runs of one character: digits that overflow, separators that nest.
        _ => {
            let c = *rng.pick(&['9', '0', '1', '_', '%', '&', '=', '.', '😀', 'a']);
            std::iter::repeat_n(c, len * 8).collect()
        }
    }
}

/// A well-formed text with a few edits at character positions.
fn damaged(rng: &mut Rng, seed: &str) -> String {
    let mut chars: Vec<char> = seed.chars().collect();
    for _ in 0..=rng.below(4) {
        let at = rng.below(chars.len() + 1);
        match rng.below(5) {
            0 if at < chars.len() => {
                chars.remove(at);
            }
            1 => chars.insert(at, *rng.pick(NASTY)),
            2 if at < chars.len() => chars[at] = *rng.pick(NASTY),
            3 => chars.truncate(at),
            _ => {
                let extra: Vec<char> = random_text(rng, 24).chars().collect();
                chars.splice(at..at, extra);
            }
        }
    }
    chars.into_iter().collect()
}

/// The whole corpus: random text behind every prefix, damaged seeds, and every cut of every
/// seed (which also cuts multi-byte characters in half when taken as bytes).
fn corpus(rounds: usize) -> Vec<String> {
    let mut rng = Rng(0x5EED_C0DE_2026_1204);
    let mut out: Vec<String> = SEEDS.iter().map(|s| (*s).to_owned()).collect();
    for seed in SEEDS {
        for cut in 0..=seed.len() {
            out.push(String::from_utf8_lossy(&seed.as_bytes()[..cut]).into_owned());
            out.push(String::from_utf8_lossy(&seed.as_bytes()[cut..]).into_owned());
        }
    }
    for _ in 0..rounds {
        let prefix = *rng.pick(PREFIXES);
        out.push(format!("{prefix}{}", random_text(&mut rng, 200)));
        let seed = *rng.pick(SEEDS);
        out.push(damaged(&mut rng, seed));
        // Leading and trailing whitespace, which every reader trims first.
        out.push(format!(" \u{a0}{}\n", damaged(&mut rng, seed)));
    }
    // A code far longer than any QR code can hold.
    out.push(format!(
        "xcr:@maya.xcr?memo={}",
        "%F0%9F%98%80".repeat(40_000)
    ));
    out.push(format!("xcr:{}", "@".repeat(200_000)));
    out.push("9".repeat(100_000));
    out
}

/// Runs `read` over the corpus and fails with every input that made it panic.
fn never_panics(name: &str, inputs: &[String], read: impl Fn(&str)) {
    let failures: Vec<&String> = inputs
        .iter()
        .filter(|text| catch_unwind(AssertUnwindSafe(|| read(text))).is_err())
        .collect();
    assert!(
        failures.is_empty(),
        "{name} panicked on {} of {} inputs, first: {:?}",
        failures.len(),
        inputs.len(),
        failures.iter().take(3).collect::<Vec<_>>()
    );
}

fn is_plain_handle(name: &str) -> bool {
    (3..=24).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

#[test]
fn recipients_and_payment_links_never_panic_and_never_accept_look_alikes() {
    let inputs = corpus(6_000);
    never_panics("parse_recipient", &inputs, |text| {
        let Ok(parsed) = parse_recipient(text) else {
            return;
        };
        match &parsed.recipient {
            // A handle is lower-case ASCII letters, digits, `_` and `-` only: no Cyrillic
            // "а", no fullwidth letters, no invisible characters.
            Recipient::Handle(h) => {
                let name = h.strip_prefix('@').expect("handles start with @");
                assert!(is_plain_handle(name), "handle {h:?} from {text:?}");
            }
            Recipient::Account(p) => assert!(
                p.bytes().all(|b| b.is_ascii_hexdigit()
                    || b == b':'
                    || b == b'_'
                    || b.is_ascii_lowercase()),
                "account {p:?}"
            ),
            // `user@host[:port]` or `$host[:port]`. The host name is plain ASCII letters,
            // digits, dots and hyphens; see `remote_handle_ports_are_digits_only` for the port.
            Recipient::Remote(r) => {
                let host = r.rsplit_once('@').map_or(r.as_str(), |(_, h)| h);
                let name = host.trim_start_matches('$').split(':').next().unwrap();
                assert!(
                    name.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'),
                    "remote handle {r:?} from {text:?}"
                );
            }
            Recipient::Stealth(s) | Recipient::StealthId(s) => {
                assert!(s.is_ascii(), "private address {s:?}");
            }
        }
        assert!(parsed.amount.is_none_or(|a| !a.is_zero()));
    });
    never_panics("PaymentRequestUri::parse", &inputs, |text| {
        if let Some(uri) = PaymentRequestUri::parse(text) {
            // Whatever it read can be written out and read back.
            let _ = uri.to_uri();
        }
    });
    never_panics("BearerVoucher::parse", &inputs, |text| {
        let _ = BearerVoucher::parse(text).map(|v| v.to_uri());
    });
    never_panics("url_decode", &inputs, |text| {
        let _ = url_decode(text);
    });
    never_panics("normalize_xcr_handle", &inputs, |text| {
        if let Some(name) = xcr_sdk::normalize_xcr_handle(text) {
            assert!(is_plain_handle(&name), "handle {name:?} from {text:?}");
        }
    });
}

#[test]
fn look_alike_handles_are_refused() {
    for fake in [
        "@mаya.xcr",  // Cyrillic а
        "@maуa.xcr",  // Cyrillic у
        "@ｍaya.xcr", // fullwidth m
        "@may\u{200b}a.xcr",
        "@maya\u{202e}.xcr",
        "@máya.xcr",
        "@ma\u{0301}ya.xcr",
        "@maya.xcr\u{feff}x",
        "@may a.xcr",
        "@maya.xcr/../x",
        "@\u{17f}am.xcr",   // long s
        "@\u{212a}ate.xcr", // Kelvin sign
        "xcr:@mаya.xcr?chips=5",
        "xcr:%40m%D0%B0ya.xcr?chips=5",
    ] {
        assert!(parse_recipient(fake).is_err(), "{fake:?} was accepted");
    }
    // Upper case is folded, never kept as a different name.
    assert_eq!(
        parse_recipient("@MAYA.XCR").unwrap().recipient,
        Recipient::Handle("@maya".into())
    );
}

/// A remote handle's port is whatever follows the first `:` and must be digits only:
/// `xcr_sdk::recipient` refuses anything else after the host name
/// (`$pay.example.com:@evil.example`, a newline, look-alike letters).
#[test]
fn remote_handle_ports_are_digits_only() {
    for bad in [
        "$pay.example.com:@evil.example",
        "$pay.example.com:443/../x",
        "$pay.example.com:44\n3",
        "$pay.example.com:\u{0661}\u{0662}",
        "maya@pay.example.com:99999999",
        "maya@pay.example.com:",
        "maya@pay.example.com:443:443",
    ] {
        assert!(parse_recipient(bad).is_err(), "{bad:?} was accepted");
    }
    assert!(parse_recipient("maya@pay.example.com:8443").is_ok());
}

/// The exact value of a plain ASCII decimal XCR amount in bits (`10^12` bits per XCR):
/// - `None`: not a plain ASCII decimal with `<= 12` fractional digits;
/// - `Some(Some(bits))`: fits in `u128`;
/// - `Some(None)`: syntactically valid plain decimal, but overflows `u128` (must be refused).
fn exact_bits(text: &str) -> Option<Option<u128>> {
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty() && frac.is_empty() {
        return None;
    }
    if !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
        || frac.len() > xcr_primitives::AMOUNT_DECIMALS as usize
    {
        return None;
    }
    let frac: u128 = format!("{frac:0<12}").parse().ok()?;
    let bits = if whole.is_empty() {
        Some(frac)
    } else {
        whole
            .parse::<u128>()
            .ok()
            .and_then(|w| w.checked_mul(xcr_primitives::BITS_PER_CREDIT))
            .and_then(|w| w.checked_add(frac))
    };
    Some(bits)
}

#[test]
fn decimal_amounts_are_exact_or_refused_never_wrapped() {
    let mut rng = Rng(0xA11_0CA7E);
    let mut amounts: Vec<String> = [
        "0",
        "0.000000000001",
        "0.000001",
        "18446744073709.551615",
        "340282366920938463463374607.431768211455",
        "340282366920938463463374607.431768211456",
        "340282366920938463463374608",
        "99999999999999999999999999999999999999.999999999999",
        "1.0000000000001",
        ".5",
        "5.",
        ".",
        "",
        "-1",
        "1e9",
        "0x10",
        "1,000",
        "١٢٣",
        "１２３",
        "1.２",
        "NaN",
        "inf",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    for _ in 0..20_000 {
        let whole_len = rng.below(32);
        let frac_len = rng.below(15);
        let mut s: String = (0..whole_len)
            .map(|_| char::from(b'0' + rng.below(10) as u8))
            .collect();
        if rng.below(4) != 0 {
            s.push('.');
            s.extend((0..frac_len).map(|_| char::from(b'0' + rng.below(10) as u8)));
        }
        amounts.push(s);
    }
    amounts.extend(corpus(2_000));

    never_panics("parse_decimal_xcr", &amounts, |text| {
        let got = parse_decimal_xcr(text).map(|a| a.bits());
        if let Some(want) = exact_bits(text) {
            assert_eq!(got, want, "{text:?}");
        }
    });
    never_panics("payment link amounts", &amounts, |text| {
        for key in ["chips", "bits", "amount"] {
            let link = format!("xcr:@maya.xcr?{key}={text}");
            let Ok(parsed) = parse_recipient(&link) else {
                continue;
            };
            let Some(got) = parsed.amount.map(|a| a.bits()) else {
                continue;
            };
            let digits = text.bytes().all(|b| b.is_ascii_digit()) && !text.is_empty();
            match key {
                "chips" if digits => {
                    assert_eq!(
                        Some(got),
                        text.parse::<u128>()
                            .ok()
                            .and_then(|c| c.checked_mul(xcr_primitives::BITS_PER_CHIP))
                    );
                }
                "bits" if digits => assert_eq!(Some(got), text.parse::<u128>().ok()),
                _ => {}
            }
        }
    });
    never_panics("parse_units", &amounts, |text| {
        for decimals in [0u8, 6, 8, 9, 18, 30, 38, 39, 77, 255] {
            let _ = parse_units(text, decimals);
        }
    });
    never_panics("parse_cents", &amounts, |text| {
        let _ = xcr_sdk::merchant_checkout::parse_cents(text);
    });
}

type Reader = Box<dyn Fn(&str)>;

/// A reader whose result doesn't matter here, only that it comes back.
/// The network the readers check signatures for. Hostile text must be refused calmly on any
/// network; the app's own one is the practice network until the person picks mainnet.
fn chain() -> xcr_primitives::ChainDomain {
    xcr_mobile::core::Network::Testnet.profile().chain_domain()
}

fn reader<T>(read: impl Fn(&str) -> T + 'static) -> Reader {
    Box::new(move |text| {
        let _ = read(text);
    })
}

#[test]
fn every_scannable_code_reader_survives_hostile_text() {
    let inputs = corpus(4_000);
    let readers: Vec<(&str, Reader)> = vec![
        ("parse_part", reader(parse_part)),
        (
            "PartCollector::add",
            reader(|t| PartCollector::new().add(t)),
        ),
        (
            "text_parts::b64url_decode",
            reader(xcr_sdk::multipart_qr::b64url_decode),
        ),
        (
            "OfflinePayment::from_text",
            reader(xcr_sdk::offline_allowance::OfflinePayment::from_text),
        ),
        (
            "parse_offline_recipient",
            reader(xcr_wallet::offline::parse_offline_recipient),
        ),
        (
            "FamilyJoinCode::parse",
            reader(xcr_sdk::family_accounts::FamilyJoinCode::parse),
        ),
        (
            "FamilyAsk::parse",
            reader(xcr_sdk::family_accounts::FamilyAsk::parse),
        ),
        (
            "FeeCoverRequest::from_code",
            reader(|t| xcr_sdk::merchant_checkout::FeeCoverRequest::from_code(&chain(), t)),
        ),
        (
            "fee_cover_url",
            reader(xcr_sdk::merchant_checkout::fee_cover_url),
        ),
        (
            "PayButton::parse_json",
            reader(xcr_sdk::merchant_checkout::PayButton::parse_json),
        ),
        (
            "LocalCurrencyInvoice::parse",
            reader(xcr_sdk::merchant_checkout::LocalCurrencyInvoice::parse),
        ),
        (
            "PresignedTransfer::from_uri",
            reader(xcr_sdk::PresignedTransfer::from_uri),
        ),
        (
            "ShamirShare::from_uri",
            reader(xcr_sdk::ShamirShare::from_uri),
        ),
        ("decode_mnemonic_24", reader(xcr_sdk::decode_mnemonic_24)),
        (
            "recover_century_backup",
            reader(xcr_sdk::recover_century_backup),
        ),
        (
            "recovery::plate::parse_code",
            reader(xcr_mobile::core::recovery::plate::parse_code),
        ),
        (
            "outbox::keep",
            reader(|t| {
                let mut items = Vec::new();
                let me = xcr_primitives::Address::from_bytes([1; 32]);
                xcr_mobile::core::outbox::keep(&mut items, t, &me, 0)
            }),
        ),
        ("outbox::decode", reader(xcr_mobile::core::outbox::decode)),
        (
            "lightning::parse_code",
            reader(|t| {
                // A code that reads names only letters and digits, never the hostile text.
                if let Ok(c) = xcr_mobile::core::lightning::parse_code(t) {
                    assert!(c.invoice.bytes().all(|b| b.is_ascii_alphanumeric()));
                }
            }),
        ),
        (
            "lightning::decode_invoice",
            reader(|t| {
                for n in [
                    xcr_mobile::core::Network::Testnet,
                    xcr_mobile::core::Network::Mainnet,
                ] {
                    if let Ok(i) = xcr_mobile::core::lightning::decode_invoice(t, n) {
                        let shown = i.description_shown();
                        assert!(!shown.chars().any(char::is_control));
                    }
                }
            }),
        ),
        (
            "lightning::parse_preimage",
            reader(xcr_mobile::core::lightning::parse_preimage),
        ),
        (
            "lightning::decode",
            reader(xcr_mobile::core::lightning::decode),
        ),
        (
            "home_node::parse",
            reader(|t| {
                // Only addresses on a local network ever come out of a code.
                if let Ok(c) = xcr_mobile::core::home_node::parse(t) {
                    assert!(
                        c.addrs
                            .iter()
                            .all(|a| xcr_mobile::core::home_node::is_local_network(&a.ip()))
                    );
                }
            }),
        ),
        (
            "outbox::plain_reason",
            reader(|t| {
                // The network's words are one plain line, never longer than the app allows.
                let r = xcr_mobile::core::outbox::plain_reason(t);
                assert!(!r.contains('\n') && r.chars().count() <= 160, "{r:?}");
            }),
        ),
        (
            "StealthMetaAddress::from_uri",
            reader(xcr_crypto::StealthMetaAddress::from_uri),
        ),
        (
            "parse_stealth_short_code",
            reader(xcr_crypto::parse_stealth_short_code),
        ),
        (
            "decode_fiat_escrow_ticket",
            reader(xcr_wallet::fiat_escrow::decode_fiat_escrow_ticket),
        ),
        (
            "decode_pubkey_hex66",
            reader(xcr_wallet::fiat_escrow::decode_pubkey_hex66),
        ),
        (
            "parse_legacy_recipient_specs",
            reader(xcr_wallet::inheritance::parse_legacy_recipient_specs),
        ),
        (
            "parse_receipt_id",
            reader(xcr_wallet::merchant::parse_receipt_id),
        ),
        (
            "address_chunks",
            reader(|t| {
                // Grouping an address for display keeps every character, in order.
                let (prefix, chunks) = xcr_ui::address_chunks(t);
                assert_eq!(format!("{prefix}{}", chunks.concat()), t);
            }),
        ),
        ("QrCode::encode_str", reader(xcr_sdk::QrCode::encode_str)),
        (
            "Group::from_invite",
            reader(xcr_sdk::group_tabs::Group::from_invite),
        ),
        (
            "SignedExpense::from_code",
            reader(xcr_sdk::group_tabs::SignedExpense::from_code),
        ),
        (
            "Countersignature::from_code",
            reader(xcr_sdk::group_tabs::Countersignature::from_code),
        ),
        (
            "join_code_parts",
            reader(xcr_sdk::group_tabs::join_code_parts),
        ),
        (
            "milestones::parse_percent",
            reader(|t| {
                // A share is read exactly or not at all, and never as 100% or more.
                if let Some(bps) = xcr_mobile::core::controller::milestones::parse_percent(t) {
                    assert!((1..10_000).contains(&bps), "{t:?}");
                }
            }),
        ),
        (
            "untrusted::shown",
            reader(|t| {
                // A name or memo from a code is one plain line of bounded length.
                let s = xcr_mobile::core::untrusted::shown(t, 48);
                assert!(s.chars().count() <= 49, "{t:?}");
                assert!(
                    !s.chars().any(|c| c.is_control() || c == '\u{202e}'),
                    "{t:?}"
                );
            }),
        ),
        ("CashLink::parse", reader(xcr_sdk::CashLink::parse)),
        (
            "normalize_cash_link_pin",
            reader(|t| xcr_sdk::cash_links::normalize_cash_link_pin(t).map(str::to_owned)),
        ),
        (
            "PresignedTransferV2::from_uri",
            reader(xcr_sdk::PresignedTransferV2::from_uri),
        ),
        (
            "SignedPresignedTransferV2::parse",
            reader(|t| xcr_sdk::SignedPresignedTransferV2::parse(&chain(), t)),
        ),
        (
            "MeteredCheque::from_uri",
            reader(|t| xcr_sdk::MeteredCheque::from_uri(&chain(), t)),
        ),
        (
            "MeterReading::from_uri",
            reader(xcr_sdk::MeterReading::from_uri),
        ),
        (
            "metered_check_id_of",
            reader(xcr_wallet::metered_check_id_of),
        ),
        (
            "UndoCode::parse",
            reader(|t| xcr_sdk::recipient_shield::UndoCode::parse(t).map(|c| c.verify(&chain()))),
        ),
        (
            "EstateCard::from_text",
            reader(xcr_sdk::estate_seal::EstateCard::from_text),
        ),
        (
            "read_estate_cards",
            reader(xcr_sdk::estate_seal::read_estate_cards),
        ),
        (
            "GuardianPack::open",
            reader(|t| {
                let me = xcr_sdk::stealth_keypair(&[0x51; 32]);
                xcr_sdk::silent_sos::GuardianPack::open(&chain(), t, &me).is_ok()
            }),
        ),
        (
            "is_protocol_note",
            reader(xcr_mobile::core::controller::safety::shield::is_protocol_note),
        ),
        (
            "parse_copilot_key_code",
            reader(xcr_sdk::cosigner_cancel::parse_copilot_key_code),
        ),
    ];
    for (name, read) in &readers {
        never_panics(name, &inputs, read);
    }
}

#[test]
fn the_other_chain_router_survives_hostile_text_and_never_guesses() {
    let inputs = corpus(6_000);
    for network in [Network::Mainnet, Network::Practice] {
        never_panics("scan::classify", &inputs, |text| {
            match classify(text, network) {
                // Anything of Credits' own is handed on untouched, to the readers above.
                Scanned::Credits(same) => assert_eq!(same, text.trim()),
                Scanned::Payment(request) => {
                    // An address another chain accepts is plain ASCII: a look-alike letter
                    // makes a different address, never a silently "corrected" one.
                    assert!(
                        request.recipient.is_ascii() && !request.recipient.is_empty(),
                        "{:?} from {text:?}",
                        request.recipient
                    );
                }
                Scanned::Lightning(_) | Scanned::Unsupported(_) | Scanned::Unknown => {}
                _ => {}
            }
        });
    }
}

/// A code split across 250 QR codes, or a pasted file, can be hundreds of thousands of
/// characters. Whatever reads it first runs on the screen's own thread, so it has to answer
/// at once: base58 decoding used to take half a minute on a text this long.
#[test]
fn a_wall_of_text_is_answered_at_once() {
    let walls: Vec<String> = [
        "9".repeat(200_000),
        "z".repeat(200_000),
        "ab".repeat(100_000),
        "A".repeat(200_000),
        "r".repeat(200_000),
        "1".repeat(200_000),
        "a=b&".repeat(50_000),
        "%F0%9F%98%80".repeat(20_000),
        "abandon ".repeat(25_000),
        "@".repeat(200_000),
    ]
    .into_iter()
    .flat_map(|wall| {
        [
            "",
            "xcr:@maya.xcr?memo=",
            "bitcoin:",
            "solana:",
            "xrpl:",
            "ethereum:",
            "$",
            "0x",
        ]
        .map(|prefix| format!("{prefix}{wall}"))
    })
    .collect();
    let started = std::time::Instant::now();
    for wall in &walls {
        let one = std::time::Instant::now();
        for network in [Network::Mainnet, Network::Practice] {
            let _ = classify(wall, network);
        }
        let _ = parse_recipient(wall);
        let _ = PartCollector::new().add(wall);
        let _ = parse_decimal_xcr(wall);
        // Generous for an unoptimised test build on a busy CI machine; the quadratic
        // decoder this guards against took minutes here.
        assert!(
            one.elapsed() < std::time::Duration::from_secs(5),
            "{:?} for {}…",
            one.elapsed(),
            wall.chars().take(24).collect::<String>()
        );
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
}

#[test]
fn a_long_code_split_across_qr_codes_joins_in_any_order_and_rejects_strays() {
    let mut rng = Rng(0x9A27_5EED);
    for round in 0..200 {
        let alphabet: Vec<char> = ALPHABETS[3].chars().collect();
        let len = 1 + rng.below(6_000);
        let text: String = (0..len).map(|_| *rng.pick(&alphabet)).collect();
        let size = 1 + rng.below(900);
        let Some(mut parts) = split_into_parts(&text, size) else {
            continue;
        };
        // Shuffle, repeat some, and mix in parts of other codes and plain rubbish.
        for i in (1..parts.len()).rev() {
            parts.swap(i, rng.below(i + 1));
        }
        let mut collector = PartCollector::new();
        let mut done = None;
        for (i, part) in parts.iter().enumerate() {
            if i % 3 == 0 {
                let stray = format!("xcrpart1_{}", random_text(&mut rng, 40));
                let _ = collector.add(&stray);
            }
            match collector.add(part) {
                PartProgress::Whole(t) | PartProgress::Complete(t) => done = Some(t),
                PartProgress::Partial { have, count } => assert!(have <= count),
            }
        }
        if parts.len() == 1 {
            assert_eq!(done.as_deref(), Some(text.as_str()), "round {round}");
        } else if let Some(joined) = done {
            // A stray part with another id resets the collector, so a code may need a
            // second pass; but what it does hand back is the original, never a mixture.
            assert_eq!(joined, text, "round {round}");
        }
    }
    // Counts and indexes a hostile code might claim.
    let mut c = PartCollector::new();
    for bad in [
        "xcrpart1_0a1b2c3d_0_3_AAAA",
        "xcrpart1_0a1b2c3d_4_3_AAAA",
        "xcrpart1_0a1b2c3d_1_0_AAAA",
        "xcrpart1_0a1b2c3d_1_251_AAAA",
        "xcrpart1_0a1b2c3d_1_18446744073709551615_AAAA",
        "xcrpart1_0a1b2c3d_18446744073709551616_3_AAAA",
        "xcrpart1_0a1b2c3d_-1_3_AAAA",
        "xcrpart1_0a1b2c3d_1_3_",
        "xcrpart1_zzzzzzzz_1_3_AAAA",
        "xcrpart1_0a1b2c3d_1_250_AAAA",
    ] {
        let _ = c.add(bad);
        let (have, count) = c.progress();
        assert!(have <= count && count <= 250, "{bad}: {have} of {count}");
    }
}

#[test]
fn the_qr_decoder_survives_any_camera_frame() {
    let mut rng = Rng(0xCA3E_2A00);
    let mut frames = Vec::new();
    // Noise, stripes and hard edges at awkward sizes, including one pixel and one row.
    for (w, h) in [
        (1, 1),
        (1, 64),
        (64, 1),
        (7, 5),
        (21, 21),
        (64, 48),
        (160, 120),
    ] {
        for kind in 0..6 {
            let data: Vec<u8> = (0..w * h)
                .map(|i| match kind {
                    0 => rng.next() as u8,
                    1 => {
                        if rng.below(2) == 0 {
                            0
                        } else {
                            255
                        }
                    }
                    2 => {
                        if (i % w) % 2 == 0 {
                            0
                        } else {
                            255
                        }
                    }
                    3 => {
                        if (i / w + i % w) % 3 == 0 {
                            10
                        } else {
                            240
                        }
                    }
                    4 => 0,
                    _ => 255,
                })
                .collect();
            frames.push(GrayFrame::from_plane(w, h, w, &data, 0).expect("a whole frame"));
        }
    }
    // A real code with blocks of it painted over, flipped or replaced by noise: the finder
    // patterns are found, then the data fails its checks in every possible way.
    let good = xcr_mobile::core::StillCamera::showing_qr("xcr:@maya.xcr?chips=2500&memo=Lunch")
        .expect("a code")
        .frame();
    for _ in 0..150 {
        let mut data = (*good.data).clone();
        for _ in 0..=rng.below(6) {
            let (x0, y0) = (rng.below(good.width), rng.below(good.height));
            let (bw, bh) = (1 + rng.below(120), 1 + rng.below(120));
            let mode = rng.below(3);
            for y in y0..(y0 + bh).min(good.height) {
                for x in x0..(x0 + bw).min(good.width) {
                    let px = &mut data[y * good.width + x];
                    *px = match mode {
                        0 => 255 - *px,
                        1 => rng.next() as u8,
                        _ => 20,
                    };
                }
            }
        }
        frames.push(
            GrayFrame::from_plane(good.width, good.height, good.width, &data, 90)
                .expect("a whole frame"),
        );
    }
    let panicked = frames
        .iter()
        .filter(|f| catch_unwind(AssertUnwindSafe(|| xcr_mobile::core::scan::decode(f))).is_err())
        .count();
    assert_eq!(panicked, 0, "decode panicked on {panicked} frames");
}
