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

//! Paying a Lightning invoice with XCR through someone who has Lightning (`core::lightning`):
//! reading invoices and making their text safe, the code a payer sends (one exact string, the
//! same in Credits Desktop), the checks the person with Lightning sees before paying, the
//! payment proof, where a lock stands, the rate against the reference price, and the
//! encrypted list per wallet and network. The commands are in `lightning_controller.rs`.

use xcr_mobile::core::Network;
use xcr_mobile::core::lightning::*;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_wallet::atomic_swaps::HtlcView;

/// A practice-network invoice for 21,000 sats, "Coffee", made at 1,765,000,000 for an hour.
const INVOICE: &str = "lntb210u1p5n8s6qpp5g6hhwkwr8wuu47pa0ntwhl8j0zyu6gsddpm5laqgfuvz064tf3vqdq2gdhkven9v5xqrrsstfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6q8x0k0";
const PROOF: &str = "0963dd1c96f124a7779157ae93e00742cabfabdf13da75e847bcd30e75766711";
const HASH: &str = "46af7759c33bb9caf83d7cd6ebfcf27889cd220d68774ff4084f1827eaab4c58";
const MADE: u64 = 1_765_000_000;

fn hash() -> Hash32 {
    Hash32(xcr_sdk::hex_decode_array::<32>(HASH).unwrap())
}

fn xcr(whole: u64) -> Amount {
    Amount::from_credits(u128::from(whole)).unwrap()
}

/// An invoice made now (so it can still be paid), with `description` and `expiry`.
fn fresh(sats: u64, description: &str, age: u64, expiry: u64) -> (String, [u8; 32], Hash32) {
    xcr_mobile::core::demo::lightning::invoice(0x21, sats, description, age, expiry)
}

#[test]
fn an_invoice_reads_with_its_amount_hash_and_dates() {
    let inv = decode_invoice(INVOICE, Network::Testnet).unwrap();
    assert_eq!(inv.msat, 21_000_000);
    assert_eq!(inv.sats_words(), "21,000 sats");
    assert_eq!(inv.payment_hash, hash());
    assert_eq!(inv.description_shown(), "Coffee");
    assert_eq!(inv.created_unix, MADE);
    assert_eq!(inv.expires_unix, MADE + 3_600);
    // `lightning:` in front, capitals and spaces around are all the same invoice.
    let upper = format!("  LIGHTNING:{}\n", INVOICE.to_ascii_uppercase());
    assert_eq!(decode_invoice(&upper, Network::Testnet).unwrap(), inv);
}

#[test]
fn bad_invoices_are_refused_with_a_reason() {
    assert_eq!(
        decode_invoice(INVOICE, Network::Mainnet),
        Err(InvoiceError::WrongNetwork)
    );
    assert_eq!(
        decode_invoice("bc1qexample", Network::Testnet),
        Err(InvoiceError::NotInvoice)
    );
    // One character changed breaks the checksum.
    let damaged = INVOICE.replacen("g6hh", "g6hj", 1);
    assert_eq!(
        decode_invoice(&damaged, Network::Testnet),
        Err(InvoiceError::Damaged)
    );
    assert_eq!(
        decode_invoice(&format!("{INVOICE}!"), Network::Testnet),
        Err(InvoiceError::Damaged)
    );
    assert_eq!(
        decode_invoice(&"lntb1".repeat(500), Network::Testnet),
        Err(InvoiceError::Damaged)
    );
    // An invoice without an amount: nothing to agree a rate for.
    let (_, _, open) =
        xcr_wallet::cli_generate_bolt11_swap_invoice("lntb", 0, "Tip jar", 3_600, MADE, [3; 32])
            .unwrap();
    assert_eq!(
        decode_invoice(&open, Network::Testnet),
        Err(InvoiceError::NoAmount)
    );
    let (_, _, real) =
        xcr_wallet::cli_generate_bolt11_swap_invoice("lnbc", 500, "x", 3_600, MADE, [3; 32])
            .unwrap();
    assert!(decode_invoice(&real, Network::Mainnet).is_ok());
    assert_eq!(
        decode_invoice(&real, Network::Testnet),
        Err(InvoiceError::WrongNetwork)
    );
}

#[test]
fn an_invoices_description_is_shown_as_one_safe_line() {
    let hostile = "Pay\u{202e}EVOL\u{200b} to\n\n\tus\u{0} now";
    let (text, _, _) = fresh(1_000, hostile, 0, 3_600);
    let inv = decode_invoice(&text, Network::Testnet).unwrap();
    assert_eq!(inv.description, hostile, "kept as written");
    assert_eq!(inv.description_shown(), "PayEVOL to us now");
    let long = "x".repeat(400);
    let (text, _, _) = fresh(1_000, &long, 0, 3_600);
    let shown = decode_invoice(&text, Network::Testnet)
        .unwrap()
        .description_shown();
    assert_eq!(shown.chars().count(), DESCRIPTION_CHARS + 1);
    assert!(shown.ends_with('…'));
    let (text, _, _) = fresh(1_000, "\u{2066}\u{2069}", 0, 3_600);
    assert_eq!(
        decode_invoice(&text, Network::Testnet)
            .unwrap()
            .description_shown(),
        "No description"
    );
}

#[test]
fn the_time_limit_ends_inside_the_invoice_and_within_a_day() {
    let (long, _, _) = fresh(1_000, "Rent", 0, 2 * INVOICE_MARGIN_SECS + MIN_LOCK_SECS);
    let inv = decode_invoice(&long, Network::Testnet).unwrap();
    let now = inv.created_unix;
    let their = inv.expires_unix;
    assert_eq!(lock_expiry(&inv, now), Ok(their - INVOICE_MARGIN_SECS));
    assert_eq!(
        lock_expiry(&inv, their - INVOICE_MARGIN_SECS - MIN_LOCK_SECS + 1),
        Err(InvoiceError::TooSoon)
    );
    assert!(
        InvoiceError::TooSoon
            .words()
            .contains(&format!("{MIN_INVOICE_LIFETIME_MINS} minutes")),
        "TooSoon error copy must match the real 75-minute minimum"
    );
    assert_eq!(
        lock_expiry(&inv, their - INVOICE_MARGIN_SECS - MIN_LOCK_SECS),
        Ok(their - INVOICE_MARGIN_SECS)
    );
    assert_eq!(lock_expiry(&inv, their), Err(InvoiceError::Expired));
    // An invoice for a week holds the XCR for at most a day.
    let (week, _, _) = fresh(1_000, "Rent", 0, 7 * 86_400);
    let inv = decode_invoice(&week, Network::Testnet).unwrap();
    let now = inv.created_unix;
    assert_eq!(lock_expiry(&inv, now), Ok(now + MAX_LOCK_SECS));
}

#[test]
fn the_code_is_one_exact_string_and_reads_back() {
    let code = LockCode {
        escrow_id: Hash32([0x11; 32]),
        xcr: Amount::from_bits(2_500_000),
        invoice: INVOICE.to_owned(),
    };
    let text = encode_code(&code);
    assert_eq!(
        text,
        "xcrlnpay1_1111111111111111111111111111111111111111111111111111111111111111_2500000_lntb210u1p5n8s6qpp5g6hhwkwr8wuu47pa0ntwhl8j0zyu6gsddpm5laqgfuvz064tf3vqdq2gdhkven9v5xqrrsstfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6tfd95kj6q8x0k0"
    );
    assert_eq!(parse_code(&text), Ok(code.clone()));
    assert_eq!(parse_code(&format!("  {text}\n")), Ok(code.clone()));
    assert_eq!(parse_code(&text.to_ascii_uppercase()), Ok(code));
}

#[test]
fn a_damaged_code_is_refused_never_half_read() {
    let id = "11".repeat(32);
    let ok = format!("xcrlnpay1_{id}_2500000_{INVOICE}");
    assert!(parse_code(&ok).is_ok());
    for bad in [
        format!("xcrlnpay1_{id}_2500000"),
        format!("xcrlnpay1_{id}_2500000_{INVOICE}_extra"),
        format!("xcrlnpay1_{}_2500000_{INVOICE}", &id[..62]),
        format!("xcrlnpay1_{}zz_2500000_{INVOICE}", &id[..62]),
        format!("xcrlnpay1_{id}_0_{INVOICE}"),
        format!("xcrlnpay1_{id}_+25_{INVOICE}"),
        format!("xcrlnpay1_{id}_2.5_{INVOICE}"),
        format!("xcrlnpay1_{id}_2500000_{INVOICE}<script>"),
        format!("xcrlnpay1_{id}_2500000_bc1qnotaninvoice"),
        format!("xcrlnpay1_{id}_2500000_{}", "l".repeat(MAX_CODE_LEN)),
    ] {
        assert_eq!(parse_code(&bad), Err(CodeError::Damaged), "{bad}");
    }
    assert_eq!(parse_code(INVOICE), Err(CodeError::NotACode));
    assert_eq!(
        parse_code("xcrhome1_testnet_1.2.3.4:9"),
        Err(CodeError::NotACode)
    );
}

fn lock(id: u8, sender: Address, recipient: Address, amount: Amount, expiry: u64) -> HtlcView {
    HtlcView {
        escrow_id: Hash32([id; 32]),
        sender,
        recipient,
        amount,
        hashlock: hash(),
        expiry_unix: expiry,
        status: HtlcView::OPEN,
        revealed_preimage: None,
    }
}

#[test]
fn the_person_with_lightning_sees_what_the_network_says_before_paying() {
    let me = Address::from_bytes([0xaa; 32]);
    let payer = Address::from_bytes([0xbb; 32]);
    let (long_inv_text, _, long_hash) = fresh(21_000, "Coffee", 0, 14_400);
    let inv = decode_invoice(&long_inv_text, Network::Testnet).unwrap();
    let now = inv.created_unix + 60;
    let expiry = inv.expires_unix - INVOICE_MARGIN_SECS;
    let code = LockCode {
        escrow_id: Hash32([1; 32]),
        xcr: xcr(25),
        invoice: long_inv_text,
    };
    let mut good = lock(1, payer, me, xcr(25), expiry);
    good.hashlock = long_hash;
    let check = |h: HtlcView, at: u64| check_lock(&code, &inv, &[h], &me, at);

    assert_eq!(
        check(good.clone(), now),
        MakerCheck::Ready {
            payer,
            expiry_unix: expiry,
            hurry: false
        }
    );
    assert_eq!(check_lock(&code, &inv, &[], &me, now), MakerCheck::NotFound);
    // Someone else's lock, one tied to another payment hash, another amount.
    let mut h = good.clone();
    h.recipient = payer;
    assert_eq!(check(h, now), MakerCheck::NotForYou);
    let mut h = good.clone();
    h.hashlock = Hash32([9; 32]);
    assert_eq!(check(h, now), MakerCheck::WrongHash);
    let mut h = good.clone();
    h.amount = xcr(5);
    assert_eq!(check(h, now), MakerCheck::WrongAmount { on_chain: xcr(5) });
    // Claimed already, or past its time limit (refunded or not).
    let mut h = good.clone();
    h.status = HtlcView::CLAIMED;
    assert_eq!(check(h, now), MakerCheck::AlreadyClaimed);
    let mut h = good.clone();
    h.status = HtlcView::REFUNDED;
    assert_eq!(check(h, now), MakerCheck::TooLate);
    assert_eq!(check(good.clone(), expiry), MakerCheck::TooLate);
    // Too little time to survive CLTV delta + claim window is refused; a little more warns.
    const { assert!(MAKER_MIN_SECS >= 4_500) };
    assert_eq!(
        check(good.clone(), expiry - MAKER_MIN_SECS + 1),
        MakerCheck::TooLittleTime {
            left_secs: MAKER_MIN_SECS - 1
        }
    );
    // Even 30 minutes left is no longer safe against a worst-case Lightning CLTV hold.
    assert_eq!(
        check(good.clone(), expiry - 1_800),
        MakerCheck::TooLittleTime { left_secs: 1_800 }
    );
    assert!(matches!(
        check(good.clone(), expiry - MAKER_WARN_SECS + 1),
        MakerCheck::Ready { hurry: true, .. }
    ));
    // An invoice that ran out while the lock is still open.
    let mut h = good;
    h.expiry_unix = inv.expires_unix + 7_200;
    assert_eq!(check(h, inv.expires_unix), MakerCheck::InvoiceExpired);
    // Every refusal says not to pay, in words.
    for c in [
        MakerCheck::NotFound,
        MakerCheck::NotForYou,
        MakerCheck::WrongHash,
        MakerCheck::AlreadyClaimed,
        MakerCheck::TooLate,
        MakerCheck::InvoiceExpired,
        MakerCheck::TooLittleTime { left_secs: 300 },
    ] {
        assert!(c.refusal().unwrap().contains("Don't pay"), "{c:?}");
    }
    assert!(
        MakerCheck::TooLittleTime { left_secs: 300 }
            .refusal()
            .unwrap()
            .contains("Only 5 minutes left")
    );
}

#[test]
fn the_payment_proof_must_be_the_invoices_own() {
    let pre = parse_preimage(PROOF).unwrap();
    assert!(proof_fits(&pre, &hash()));
    let spaced = format!(" 0x{} {} ", PROOF[..32].to_ascii_uppercase(), &PROOF[32..]);
    assert_eq!(parse_preimage(&spaced), Some(pre));
    let mut other = pre;
    other[0] ^= 1;
    assert!(!proof_fits(&other, &hash()));
    assert_eq!(parse_preimage(&PROOF[..63]), None);
    assert_eq!(parse_preimage(&format!("{}zz", &PROOF[..62])), None);
}

#[test]
fn a_lock_stands_waiting_paid_coming_back_or_returned() {
    let me = Address::from_bytes([0xaa; 32]);
    let maker = Address::from_bytes([0xbb; 32]);
    let item = LnItem {
        role: Role::Payer,
        escrow_id: Hash32([1; 32]),
        other: maker,
        xcr: xcr(25),
        expiry_unix: 2_000,
        kept_unix: 1_000,
        invoice: INVOICE.into(),
    };
    let open = lock(1, me, maker, xcr(25), 2_000);
    assert_eq!(state_of(&item, &[], 1_500), LnState::NotSeen);
    assert_eq!(
        state_of(&item, std::slice::from_ref(&open), 1_500),
        LnState::Waiting { until: 2_000 }
    );
    assert_eq!(
        state_of(&item, std::slice::from_ref(&open), 2_000),
        LnState::ComingBack
    );
    let mut paid = open.clone();
    paid.status = HtlcView::CLAIMED;
    assert_eq!(state_of(&item, &[paid], 2_500), LnState::Paid);
    let mut back = open.clone();
    back.status = HtlcView::REFUNDED;
    assert_eq!(state_of(&item, &[back], 2_500), LnState::Returned);

    // Only this wallet's own unclaimed locks past their time limit are taken back.
    let theirs = LnItem {
        role: Role::Maker,
        escrow_id: Hash32([2; 32]),
        ..item.clone()
    };
    let their_lock = lock(2, maker, me, xcr(25), 2_000);
    let items = vec![item.clone(), theirs];
    let locks = vec![open, their_lock];
    assert!(due_back(&items, &locks, &me, 1_999).is_empty());
    let due = due_back(&items, &locks, &me, 2_000);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].escrow_id, item.escrow_id);
}

#[test]
fn the_rate_is_compared_with_the_reference_price() {
    // 21,000 sats for 25 XCR: 840 sats per XCR.
    let agreed = centisats_per_xcr(21_000_000, xcr(25)).unwrap();
    assert_eq!(rate_words(agreed), "1 XCR = 840 sats");
    assert_eq!(
        rate_words(centisats_per_xcr(1_000_000, xcr(3)).unwrap()),
        "1 XCR = 333.33 sats"
    );
    assert_eq!(centisats_per_xcr(1_000, Amount::ZERO), None);
    // A BTC/XCR feed of 8 micro-bitcoin per XCR: 800 sats. Other feeds aren't Bitcoin.
    let now = 1_800_000_000;
    let feeds = vec![
        ("USD/XCR".to_owned(), 1_000_000, 5, now),
        ("BTC/XCR".to_owned(), 8, 5, now),
    ];
    assert_eq!(reference_centisats(&feeds, now), Some(80_000));
    // A stale feed is no reference at all.
    let stale = vec![("BTC/XCR".to_owned(), 8, 5, now - 86_400)];
    assert_eq!(reference_centisats(&stale, now), None);
    assert_eq!(rate_check(agreed, 80_000), RateCheck::Close);
    // Half the reference rate: you'd give twice the XCR.
    assert_eq!(rate_check(40_000, 80_000), RateCheck::YouGiveMore(100));
    assert!(
        RateCheck::YouGiveMore(100)
            .warning()
            .unwrap()
            .contains("about 100% more XCR")
    );
    assert!(matches!(
        rate_check(160_000, 80_000),
        RateCheck::YouGiveLess(50)
    ));
    assert_eq!(sats_words(1_500), "1.5 sats");
}

#[test]
fn dates_are_exact_and_in_words() {
    assert_eq!(date_words(1_796_220_300), "Wed 2 Dec 2026, 14:05 UTC");
    assert_eq!(date_words(MADE), "Sat 6 Dec 2025, 05:46 UTC");
    assert_eq!(span_words(600), "10 minutes");
    assert_eq!(span_words(7_200), "2 hours");
}

#[test]
fn the_list_is_encrypted_per_wallet_and_reads_back() {
    let dir = std::env::temp_dir().join(format!("xcr-ln-book-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let me = Address::from_bytes([0xaa; 32]);
    let path = book_path(&dir, &me, Network::Testnet);
    assert!(path.starts_with(&dir));
    assert_ne!(path, book_path(&dir, &me, Network::Mainnet));
    let seed = [7u8; 32];
    assert_eq!(load(&path, &seed), Ok(Vec::new()));
    let item = LnItem {
        role: Role::Maker,
        escrow_id: Hash32([3; 32]),
        other: Address::from_bytes([4; 32]),
        xcr: xcr(80),
        expiry_unix: 1_900_000_000,
        kept_unix: 1_899_990_000,
        invoice: INVOICE.into(),
    };
    let mut items = Vec::new();
    upsert(&mut items, item.clone());
    upsert(&mut items, item.clone());
    assert_eq!(items.len(), 1);
    save(&path, &seed, &items).unwrap();
    let raw = std::fs::read(&path).unwrap();
    assert!(
        !String::from_utf8_lossy(&raw).contains("lntb"),
        "the invoice is not kept in the clear"
    );
    assert_eq!(load(&path, &seed), Ok(items.clone()));
    assert_eq!(load(&path, &[8u8; 32]), Err(Unreadable));
    // A line that doesn't read spoils nothing silently: the whole file is refused.
    assert_eq!(decode("lightning1\npayer\tzz"), None);
    assert_eq!(decode(&encode(&items)), Some(items));
    let _ = std::fs::remove_dir_all(&dir);
}
