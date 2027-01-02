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

//! The tax report of the sample wallet the screen tests draw: a year of payments, most priced
//! from the network, one price typed in, and two still without one (one from last year). The
//! same as Credits Mobile's demo.

use xcr_primitives::{Address, Amount};
use xcr_sdk::ActivityEntry;

use super::{Method, PriceBook, TaxView, report};
use crate::backend::ActiveNetworkMode;

/// Unix time of 1 January of `year`, 00:00 UTC.
fn year_start(year: i64) -> u64 {
    // Howard Hinnant's days-from-civil, for 1 January.
    let y = year - 1;
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + 306;
    u64::try_from((era * 146_097 + doe - 719_468) * 86_400).unwrap_or(0)
}

fn xcr(whole: u64, frac_micros: u64) -> Amount {
    let per_micro = xcr_primitives::BITS_PER_CREDIT / 1_000_000;
    Amount::from_bits(
        u128::from(whole) * xcr_primitives::BITS_PER_CREDIT + u128::from(frac_micros) * per_micro,
    )
}

pub fn demo_tax(me: Address, network: ActiveNetworkMode) -> TaxView {
    let year = xcr_sdk::current_utc_year();
    let now = crate::backend::tax::now_secs();
    let start = year_start(year);
    // Spread over the part of the year gone so far, so every payment is in this year.
    let at = |tenth: u64| start + now.saturating_sub(start) * tenth / 10;
    let entry = |ts, kind: &str, amount, reference: &str, memo: &str| ActivityEntry {
        timestamp_unix: ts,
        kind: kind.into(),
        amount,
        reference: reference.into(),
        memo: memo.into(),
    };
    let history = vec![
        entry(
            year_start(year - 1) + 200 * 86_400,
            xcr_sdk::KIND_RECEIVED,
            xcr(5, 0),
            "Incoming payment or reward",
            "",
        ),
        entry(
            at(1),
            xcr_sdk::KIND_RECEIVED,
            xcr(120, 0),
            "Incoming payment or reward",
            "",
        ),
        entry(
            at(2),
            xcr_sdk::KIND_RECEIVED,
            xcr(40, 0),
            "Private payment",
            "Rent share",
        ),
        entry(at(4), xcr_sdk::KIND_SENT, xcr(50, 0), "@jon", "Bike"),
        entry(
            at(4) + 20,
            xcr_sdk::KIND_FEE_OR_OTHER,
            xcr(0, 2_000),
            "Network fee, or a payment made elsewhere",
            "",
        ),
        entry(
            at(6),
            xcr_sdk::KIND_RECEIVED,
            xcr(25, 500_000),
            "Incoming payment or reward",
            "",
        ),
        entry(
            at(8),
            xcr_sdk::KIND_SENT,
            xcr(30, 0),
            "@maya",
            "Concert tickets",
        ),
    ];
    let mut book = PriceBook::default();
    for (i, dollars_micros) in [
        (1, 2_100_000),
        (2, 2_350_000),
        (3, 2_800_000),
        (4, 2_800_000),
    ] {
        let e = &history[i];
        let feeds = [(
            "USD/XCR".to_owned(),
            dollars_micros,
            7,
            e.timestamp_unix - 120,
        )];
        book.stamp(std::slice::from_ref(e), &feeds, e.timestamp_unix + 5);
    }
    book.set_entered(&report::entry_key(&history[6]), "USD", Some(2_600_000));
    book.currency = Some("USD".into());
    let built = report::build(&history, &book, year, "USD", Method::Fifo);
    TaxView {
        loaded: true,
        owner: Some((me, network)),
        years: report::years(&history, year),
        report: Some(built),
        currency_chosen: true,
    }
}
