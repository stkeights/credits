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

//! The tax report on small histories: both methods with lots split across sales, missing and
//! typed-in prices, XCR from before the records, the spreadsheet's escaping, and the price
//! book's file per wallet (a decoy's in its own folder). The same cases as Credits Mobile's.

use xcr_primitives::{Address, Amount};
use xcr_sdk::ActivityEntry;

use super::csv::{CSV_HEADER, report_csv};
use super::prices::{FRESH_PRICE_SECS, PriceBook, STAMP_WINDOW_SECS, price_book_file};
use super::report::{self, Flow, Method, build, entry_key, money, parse_price, price_text};

const Y2025: u64 = 1_735_689_600;
const Y2026: u64 = 1_767_225_600;
const DAY: u64 = 86_400;
/// One currency unit in micros.
const UNIT: i128 = 1_000_000;

fn xcr(n: u64) -> Amount {
    Amount::from_credits(u128::from(n)).unwrap()
}

fn entry(ts: u64, kind: &str, amount: Amount) -> ActivityEntry {
    ActivityEntry {
        timestamp_unix: ts,
        kind: kind.into(),
        amount,
        reference: format!("ref-{ts}"),
        memo: String::new(),
    }
}

/// A book with a recorded USD price (in whole dollars) for each `(entry, price)`.
fn priced(entries: &[(&ActivityEntry, u64)]) -> PriceBook {
    let mut book = PriceBook::default();
    for (e, dollars) in entries {
        let feeds = [(
            "USD/XCR".to_owned(),
            dollars * 1_000_000,
            5,
            e.timestamp_unix,
        )];
        assert!(book.stamp(std::slice::from_ref(*e), &feeds, e.timestamp_unix));
    }
    book
}

/// Two buys and two sales: 10 at 2, 10 at 3, then 15 sold at 4 and 5 at 1.
fn two_lots() -> Vec<ActivityEntry> {
    vec![
        entry(Y2026 + DAY, xcr_sdk::KIND_RECEIVED, xcr(10)),
        entry(Y2026 + 2 * DAY, xcr_sdk::KIND_RECEIVED, xcr(10)),
        entry(Y2026 + 3 * DAY, xcr_sdk::KIND_SENT, xcr(15)),
        entry(Y2026 + 4 * DAY, xcr_sdk::KIND_SENT, xcr(5)),
    ]
}

fn two_lots_book(h: &[ActivityEntry]) -> PriceBook {
    priced(&[(&h[0], 2), (&h[1], 3), (&h[2], 4), (&h[3], 1)])
}

#[test]
fn first_in_first_out_splits_a_lot_across_two_sales() {
    let h = two_lots();
    let r = build(&h, &two_lots_book(&h), 2026, "USD", Method::Fifo);
    assert_eq!(r.rows.len(), 4);
    // 15 sold: all of the 10 at 2, then 5 of the 10 at 3.
    assert_eq!(r.rows[2].cost, Some(35 * UNIT));
    assert_eq!(r.rows[2].value, Some(60 * UNIT));
    assert_eq!(r.rows[2].gain, Some(25 * UNIT));
    // 5 sold at 1: the other half of the lot at 3.
    assert_eq!(r.rows[3].cost, Some(15 * UNIT));
    assert_eq!(r.rows[3].gain, Some(-10 * UNIT));
    assert_eq!(r.totals.received, 50 * UNIT);
    assert_eq!(r.totals.sent, 65 * UNIT);
    assert_eq!(r.totals.gains, 25 * UNIT);
    assert_eq!(r.totals.losses, 10 * UNIT);
    assert_eq!(r.totals.net(), 15 * UNIT);
    assert!(r.complete());
    assert_eq!(r.before_records, Amount::ZERO);
}

#[test]
fn average_cost_spreads_the_cost_over_everything_held() {
    let h = two_lots();
    let r = build(&h, &two_lots_book(&h), 2026, "USD", Method::Average);
    // 20 held for 50: 2.50 each.
    assert_eq!(r.rows[2].cost, Some(375 * UNIT / 10));
    assert_eq!(r.rows[2].gain, Some(225 * UNIT / 10));
    assert_eq!(r.rows[3].cost, Some(125 * UNIT / 10));
    assert_eq!(r.rows[3].gain, Some(-75 * UNIT / 10));
    assert_eq!(r.totals.net(), 15 * UNIT);
    assert!(r.complete());
}

#[test]
fn a_part_of_a_lot_keeps_every_cent_of_its_cost() {
    // 3 XCR for 10.00, sold one at a time: 3.333333 + 3.333333 + 3.333334 = 10.00.
    let h = vec![
        entry(Y2026, xcr_sdk::KIND_RECEIVED, xcr(3)),
        entry(Y2026 + 1, xcr_sdk::KIND_SENT, xcr(1)),
        entry(Y2026 + 2, xcr_sdk::KIND_SENT, xcr(1)),
        entry(Y2026 + 3, xcr_sdk::KIND_SENT, xcr(1)),
    ];
    let mut book = PriceBook::default();
    book.set_entered(&entry_key(&h[0]), "USD", Some(3_333_334));
    for method in Method::ALL {
        let r = build(&h, &book, 2026, "USD", method);
        let costs: i128 = r.rows[1..].iter().map(|x| x.cost.unwrap()).sum();
        assert_eq!(costs, r.rows[0].value.unwrap(), "{method:?}");
    }
}

#[test]
fn a_missing_price_leaves_the_gain_out_and_says_so() {
    let h = two_lots();
    // No price for the first buy or the last sale.
    let book = priced(&[(&h[1], 3), (&h[2], 4)]);
    let r = build(&h, &book, 2026, "USD", Method::Fifo);
    assert_eq!(r.missing_count(), 2);
    // The sale of 15 used the 10 without a price: its gain isn't known.
    assert_eq!(r.rows[2].cost_unknown, xcr(10));
    assert_eq!(r.rows[2].cost, Some(15 * UNIT));
    assert_eq!(r.rows[2].gain, None);
    // The last sale has a known cost but no price: still no gain, and no value.
    assert_eq!(r.rows[3].cost, Some(15 * UNIT));
    assert_eq!(r.rows[3].value, None);
    assert_eq!(r.rows[3].gain, None);
    assert_eq!(r.incomplete_gains(), 2);
    assert_eq!(r.totals.gains, 0);
    assert_eq!(r.totals.received, 30 * UNIT);
    assert!(!r.complete());

    // Typing the two missing prices in completes it, and they read as typed in.
    let mut book = book;
    book.set_entered(&entry_key(&h[0]), "USD", Some(2_000_000));
    book.set_entered(&entry_key(&h[3]), "USD", Some(1_000_000));
    let r = build(&h, &book, 2026, "USD", Method::Fifo);
    assert!(r.complete());
    assert_eq!(r.entered_count(), 2);
    assert!(r.rows[0].price.as_ref().unwrap().entered());
    assert!(!r.rows[1].price.as_ref().unwrap().entered());
    assert_eq!(r.totals.net(), 15 * UNIT);
}

#[test]
fn average_cost_with_a_missing_price_takes_its_share_of_the_unknown() {
    let h = two_lots();
    let book = priced(&[(&h[1], 3), (&h[2], 4), (&h[3], 1)]);
    let r = build(&h, &book, 2026, "USD", Method::Average);
    // Half the pool has no cost, so half of the 15 sold has none.
    assert_eq!(r.rows[2].cost_unknown, Amount::from_chips(750).unwrap());
    assert_eq!(r.rows[2].cost, Some(225 * UNIT / 10));
    assert_eq!(r.rows[2].gain, None);
}

#[test]
fn an_earlier_buy_without_a_price_is_asked_for_in_a_later_year() {
    let h = vec![
        entry(Y2025 + DAY, xcr_sdk::KIND_RECEIVED, xcr(10)),
        entry(Y2025 + 2 * DAY, xcr_sdk::KIND_RECEIVED, xcr(1)),
        entry(Y2025 + 3 * DAY, xcr_sdk::KIND_SENT, xcr(1)),
        entry(Y2026 + DAY, xcr_sdk::KIND_SENT, xcr(4)),
    ];
    // The 1 bought and sold in 2025 had prices; the 10 had none.
    let book = priced(&[(&h[1], 1), (&h[2], 1), (&h[3], 5)]);
    for method in Method::ALL {
        let r = build(&h, &book, 2026, "USD", method);
        assert_eq!(r.rows.len(), 1, "{method:?}");
        assert_eq!(r.earlier.len(), 1, "{method:?}");
        assert_eq!(r.earlier[0].key, entry_key(&h[0]));
        assert_eq!(r.missing_count(), 1);
        assert_eq!(r.rows[0].gain, None);
    }
    // 2025's own report lists that year's payments and nothing earlier.
    let r = build(&h, &book, 2025, "USD", Method::Fifo);
    assert_eq!(r.rows.len(), 3);
    assert!(r.earlier.is_empty());
    // First in, first out: the 1 sold came out of the 10 bought first, which has no price.
    assert_eq!(r.rows[2].gain, None);
    assert_eq!(r.rows[2].cost_unknown, xcr(1));
}

#[test]
fn xcr_from_before_the_records_has_no_cost() {
    let h = vec![
        entry(Y2026 + DAY, xcr_sdk::KIND_RECEIVED, xcr(2)),
        entry(Y2026 + 2 * DAY, xcr_sdk::KIND_SENT, xcr(5)),
    ];
    let book = priced(&[(&h[0], 1), (&h[1], 2)]);
    for method in Method::ALL {
        let r = build(&h, &book, 2026, "USD", method);
        assert_eq!(r.before_records, xcr(3), "{method:?}");
        assert_eq!(r.rows[1].cost_unknown, xcr(3));
        assert_eq!(r.rows[1].cost, Some(2 * UNIT));
        assert_eq!(r.rows[1].gain, None);
        assert_eq!(r.missing_count(), 0);
    }
}

#[test]
fn moving_to_your_own_wallet_is_not_a_sale_and_fees_are() {
    let h = vec![
        entry(Y2026 + DAY, xcr_sdk::KIND_RECEIVED, xcr(10)),
        entry(Y2026 + 2 * DAY, xcr_sdk::KIND_MOVED_OUT, xcr(4)),
        entry(Y2026 + 3 * DAY, xcr_sdk::KIND_FEE_OR_OTHER, xcr(1)),
        entry(Y2026 + 4 * DAY, xcr_sdk::KIND_SENT, xcr(5)),
        entry(Y2026 + 5 * DAY, "trade_key_bound", Amount::ZERO),
    ];
    let book = priced(&[(&h[0], 1), (&h[2], 3), (&h[3], 3)]);
    let r = build(&h, &book, 2026, "USD", Method::Fifo);
    assert_eq!(r.rows.len(), 4, "a kind that isn't money is left out");
    assert_eq!(r.rows[1].flow, Flow::OwnOut);
    assert_eq!(r.rows[1].gain, None);
    assert!(!r.rows[1].gain_incomplete());
    assert_eq!(r.rows[2].flow, Flow::Fee);
    assert_eq!(r.rows[2].gain, Some(2 * UNIT));
    assert_eq!(r.rows[3].gain, Some(10 * UNIT));
    assert_eq!(r.totals.fees, 3 * UNIT);
    assert_eq!(r.totals.gains, 12 * UNIT);
    // The move needs no price; everything else has one.
    assert!(r.complete());
}

#[test]
fn the_spreadsheet_is_safe_exact_and_leaves_unknowns_empty() {
    let mut h = two_lots();
    h[0].memo = "=HYPERLINK(\"http://x\"), lunch".into();
    h[1].reference = "xcr://claim#secret-key-material".into();
    h[2].memo = "@SUM(A1)".into();
    let book = priced(&[(&h[0], 2), (&h[1], 3), (&h[2], 4)]);
    let csv = report_csv(&build(&h, &book, 2026, "USD", Method::Fifo));
    let lines: Vec<&str> = csv.split("\r\n").collect();
    assert_eq!(lines[0], CSV_HEADER);
    assert_eq!(lines[0].split(',').count(), 14);
    assert_eq!(lines.len(), 6);
    assert_eq!(
        lines[1],
        "2026-01-02 00:00:00,received,XCR,10.000000000000,USD,2.00,20.00,network_reference_price,,,,,\
         ref-1767312000,\"'=HYPERLINK(\"\"http://x\"\"), lunch\""
    );
    // A cash link's reference spends the money: it never reaches the file.
    assert!(!csv.contains("secret-key-material"));
    assert!(lines[2].contains(",Cash link,"));
    assert_eq!(
        lines[3],
        "2026-01-04 00:00:00,sent,XCR,15.000000000000,USD,4.00,60.00,network_reference_price,35.00,,\
         25.00,fifo,ref-1767484800,'@SUM(A1)"
    );
    // No price for the last sale: no value, no gain, nothing made up.
    assert_eq!(
        lines[4],
        "2026-01-05 00:00:00,sent,XCR,5.000000000000,USD,,,,15.00,,,fifo,ref-1767571200,"
    );
    assert_eq!(lines[5], "");

    // A loss stays a number a spreadsheet can add up.
    let book = two_lots_book(&h);
    let csv = report_csv(&build(&h, &book, 2026, "USD", Method::Fifo));
    assert!(csv.contains(",-10.00,fifo,"));
}

#[test]
fn the_spreadsheet_shows_how_much_has_no_cost() {
    let h = vec![
        entry(Y2026 + DAY, xcr_sdk::KIND_RECEIVED, xcr(2)),
        entry(Y2026 + 2 * DAY, xcr_sdk::KIND_SENT, xcr(5)),
    ];
    let book = priced(&[(&h[0], 1), (&h[1], 2)]);
    let csv = report_csv(&build(&h, &book, 2026, "EUR", Method::Average));
    // Priced in USD only, so in EUR nothing has a price or a cost.
    assert!(csv.contains(",EUR,,,,,5.000000000000,,average_cost,"));
}

#[test]
fn prices_are_written_down_only_for_new_payments_and_fresh_feeds() {
    let now = Y2026 + 10 * DAY;
    let new = entry(now - 30, xcr_sdk::KIND_RECEIVED, xcr(1));
    let old = entry(now - STAMP_WINDOW_SECS - 1, xcr_sdk::KIND_RECEIVED, xcr(1));
    let own = entry(now - 30, xcr_sdk::KIND_MOVED_OUT, xcr(1));
    let feeds = vec![
        ("USD/XCR".to_owned(), 2_500_000, 5, now - 60),
        (
            "EUR/XCR".to_owned(),
            2_300_000,
            4,
            now - FRESH_PRICE_SECS - 1,
        ),
        ("JPY/XCR".to_owned(), 380_000_000, 3, now - 60),
        ("BTC-USD".to_owned(), 1, 3, now - 60),
    ];
    let mut book = PriceBook::default();
    assert!(book.stamp(&[new.clone(), old.clone(), own.clone()], &feeds, now));
    let p = book.price(&entry_key(&new), "USD").unwrap();
    assert_eq!(p.micros, 2_500_000);
    assert!(!p.entered());
    // A stale feed and a currency the report doesn't offer aren't kept.
    assert!(book.price(&entry_key(&new), "EUR").is_none());
    assert!(book.price(&entry_key(&new), "JPY").is_none());
    // What the app knew at an older payment's time is unknown: never guessed.
    assert!(book.price(&entry_key(&old), "USD").is_none());
    assert!(book.price(&entry_key(&own), "USD").is_none());
    // A second pass changes nothing: the first price seen stays.
    let later = vec![("USD/XCR".to_owned(), 9_000_000, 5, now)];
    assert!(!book.stamp(std::slice::from_ref(&new), &later, now + 10));
    assert_eq!(
        book.price(&entry_key(&new), "USD").unwrap().micros,
        2_500_000
    );
    // Only stale feeds: nothing written.
    let stale = vec![("USD/XCR".to_owned(), 1, 5, 0)];
    let fresh_entry = entry(now, xcr_sdk::KIND_SENT, xcr(1));
    assert!(!book.stamp(&[fresh_entry], &stale, now));
}

#[test]
fn a_typed_price_wins_and_removing_it_shows_the_recorded_one_again() {
    let e = entry(Y2026, xcr_sdk::KIND_RECEIVED, xcr(1));
    let mut book = priced(&[(&e, 2)]);
    let key = entry_key(&e);
    book.set_entered(&key, "USD", Some(2_750_000));
    assert_eq!(book.price(&key, "USD").unwrap().micros, 2_750_000);
    assert!(book.price(&key, "USD").unwrap().entered());
    book.set_entered(&key, "USD", None);
    assert_eq!(book.price(&key, "USD").unwrap().micros, 2_000_000);
    assert!(!book.price(&key, "USD").unwrap().entered());
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-desktop-tax-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    xcr_secrets::ensure_owner_only_dir(&d).unwrap();
    d
}

#[test]
fn each_wallet_has_its_own_encrypted_price_book() {
    let dir = temp_dir("book");
    let (alice, bob) = (Address::from_bytes([1; 32]), Address::from_bytes([2; 32]));
    let (seed_a, seed_b) = ([0x31; 32], [0x32; 32]);
    let file_a = price_book_file(&dir, &alice, "mainnet");
    let file_b = price_book_file(&dir, &bob, "mainnet");
    assert_ne!(file_a, file_b);
    assert_ne!(file_a, price_book_file(&dir, &alice, "practice"));

    let e = entry(Y2026, xcr_sdk::KIND_RECEIVED, xcr(1));
    let mut book = priced(&[(&e, 2)]);
    book.set_entered(&entry_key(&e), "AUD", Some(3_100_000));
    book.currency = Some("AUD".into());
    book.method = Method::Average;
    book.save(&file_a, &seed_a).unwrap();

    let back = PriceBook::load(&file_a, &seed_a);
    assert_eq!(back, book);
    // The file says nothing to anyone without the wallet.
    let seg_paths = xcr_sdk::EncryptedActivityLog::open_segmented_log(&file_a, &seed_a)
        .unwrap()
        .segment_paths()
        .unwrap();
    assert!(!seg_paths.is_empty(), "segmented price book should exist");
    for sp in seg_paths {
        let raw = std::fs::read(&sp).unwrap();
        assert!(!raw.windows(3).any(|w| w == b"AUD"));
    }
    assert_eq!(PriceBook::load(&file_a, &seed_b), PriceBook::default());
    // Bob's book is untouched and empty.
    assert!(!xcr_secrets::EncryptedSegmentedLog::has_segments(&file_b));
    assert_eq!(PriceBook::load(&file_b, &seed_b), PriceBook::default());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The report through the command thread: the choices are kept per wallet, and the duress
/// PIN's decoy gets a report and a price book of its own that never reach the real wallet's
/// folder.
#[test]
fn a_decoys_tax_report_is_its_own_and_leaves_no_trace() {
    use super::super::test_app::{App, PASSWORD, PIN, in_decoy};
    use super::super::{UserCommand, guards_test_lock};
    use super::TaxCommand;

    let _guards = guards_test_lock();
    let decoy = xcr_sdk::new_master_seed();
    let app = App::with_duress_pin("tax-decoy", &decoy);
    let year = xcr_sdk::current_utc_year();
    let method = |app: &App| {
        let s = app.snap();
        let r = s.tax.report.clone().unwrap();
        (r.currency, r.method, s.tax.currency_chosen)
    };
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(!in_decoy(&app));
    let real = app.snap().account_address;
    app.run(UserCommand::Tax(TaxCommand::Load { year }));
    assert_eq!(method(&app), ("USD".into(), Method::Fifo, false));
    assert_eq!(app.snap().tax.years, vec![year]);
    app.run(UserCommand::Tax(TaxCommand::Choose {
        year,
        currency: "EUR".into(),
        method: Method::Average,
    }));
    assert_eq!(method(&app), ("EUR".into(), Method::Average, true));
    // A currency the report doesn't offer is ignored.
    app.run(UserCommand::Tax(TaxCommand::Choose {
        year,
        currency: "XYZ".into(),
        method: Method::Average,
    }));
    assert_eq!(method(&app), ("EUR".into(), Method::Average, true));
    app.run(UserCommand::LockWallet);
    // Locking clears the report: it holds the decrypted history.
    assert!(!app.snap().tax.loaded);
    let files = |dir: &std::path::Path| {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    };
    let before = files(&app.dir);
    assert!(before.iter().any(|f| f.starts_with("taxprices-")));

    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(in_decoy(&app));
    app.run(UserCommand::Tax(TaxCommand::Load { year }));
    let s = app.snap();
    assert_ne!(s.account_address, real);
    assert_eq!(s.tax.owner, Some((s.account_address, s.active_mode)));
    assert_eq!(method(&app), ("USD".into(), Method::Fifo, false));
    app.run(UserCommand::Tax(TaxCommand::Choose {
        year,
        currency: "AUD".into(),
        method: Method::Fifo,
    }));
    assert_eq!(method(&app), ("AUD".into(), Method::Fifo, true));
    assert_eq!(
        files(&app.dir),
        before,
        "the decoy wrote to the app's folder"
    );
    app.run(UserCommand::LockWallet);

    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(!in_decoy(&app));
    app.run(UserCommand::Tax(TaxCommand::Load { year }));
    assert_eq!(method(&app), ("EUR".into(), Method::Average, true));
    app.run(UserCommand::LockWallet);
}

#[test]
fn prices_read_and_print_the_way_people_write_them() {
    assert_eq!(parse_price("2.5"), Ok(2_500_000));
    assert_eq!(parse_price(" 2,50 "), Ok(2_500_000));
    assert_eq!(parse_price("1 234.000001"), Ok(1_234_000_001));
    assert_eq!(parse_price(".75"), Ok(750_000));
    assert!(parse_price("").is_err());
    assert!(parse_price("0").is_err());
    assert!(parse_price("1.2345678").is_err());
    assert!(parse_price("-3").is_err());
    assert!(parse_price("1.2.3").is_err());
    assert!(parse_price("=1+1").is_err());
    assert!(parse_price("9999999999999").is_err());
    assert_eq!(price_text(2_500_000), "2.50");
    assert_eq!(price_text(1_234_567), "1.234567");
    assert_eq!(money(1_234_565_000), "1,234.57");
    assert_eq!(money(-10_004_999), "-10.00");
    assert_eq!(money(-4_999), "0.00");
    assert_eq!(report::utc_year(Y2026 - 1), 2025);
    assert_eq!(report::utc_year(Y2026), 2026);
}

#[test]
fn the_years_offered_are_the_ones_with_payments() {
    let h = vec![
        entry(Y2025, xcr_sdk::KIND_RECEIVED, xcr(1)),
        entry(Y2026, "trade_key_bound", Amount::ZERO),
    ];
    assert_eq!(report::years(&h, 2026), vec![2026, 2025]);
    assert_eq!(report::years(&[], 2026), vec![2026]);
}

#[test]
fn the_poller_prices_a_new_payment_in_its_own_wallets_book() {
    use super::super::ActiveNetworkMode;
    use super::super::history::with_book;

    let dir = temp_dir("poller");
    let seed = [0x61; 32];
    let me = xcr_sdk::account_keypair(&seed).address();
    let mode = ActiveNetworkMode::MainnetLiveOrStandby;
    with_book(&dir, me, mode, |b| {
        b.record(&seed, xcr_sdk::KIND_SENT, xcr(2), "@jon", "lunch");
    });
    let now = super::super::worker::now_secs();
    let feeds = vec![("GBP/XCR".to_owned(), 1_900_000, 3, now - 10)];
    super::stamp_new_payments(&dir, me, mode, &seed, &feeds);

    let file = price_book_file(&dir, &me, "mainnet");
    let book = PriceBook::load(&file, &seed);
    let entries = with_book(&dir, me, mode, |b| b.entries(&seed));
    let p = book.price(&entry_key(&entries[0]), "GBP").unwrap();
    assert_eq!(p.micros, 1_900_000);
    // Another wallet's book in the same folder has nothing.
    let other = price_book_file(&dir, &Address::from_bytes([9; 32]), "mainnet");
    assert!(!other.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
