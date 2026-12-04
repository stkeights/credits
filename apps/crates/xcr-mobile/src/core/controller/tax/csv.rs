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

//! The report as a spreadsheet (CSV, RFC 4180, CRLF line ends). Column names follow the
//! other-chain export (`xcr_multichain::tax::CSV_HEADER`) where they mean the same thing, so
//! the two files can be put side by side; the cost-basis columns are this report's own.
//! Amounts are exact decimals and never signed: `event_type` says which way money went.

use super::report::{Report, Row, money_plain, price_text};

pub const CSV_HEADER: &str = "date_utc,event_type,asset,amount,fiat_currency,unit_rate_fiat,\
gross_value_fiat,rate_source,cost_basis_fiat,cost_unknown_amount,gain_fiat,cost_method,\
reference,memo";

/// The year's payments, oldest first. A payment without a price has empty value, cost and gain
/// columns rather than a guess; a cost or gain that is only partly known is left empty too,
/// with the XCR whose cost is unknown in `cost_unknown_amount`.
pub fn report_csv(report: &Report) -> String {
    let mut out = String::from(CSV_HEADER);
    out.push_str("\r\n");
    for r in &report.rows {
        // Only text is defused: a loss is a plain negative number, which a spreadsheet must
        // still read as one.
        let line: Vec<String> = fields(report, r)
            .iter()
            .enumerate()
            .map(|(i, f)| {
                if TEXT_COLUMNS.contains(&i) {
                    csv_field(f)
                } else {
                    f.clone()
                }
            })
            .collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

/// Columns that hold words rather than numbers or dates the app wrote itself.
const TEXT_COLUMNS: [usize; 5] = [1, 4, 7, 12, 13];

fn fields(report: &Report, r: &Row) -> [String; 14] {
    let (rate, source) = match &r.price {
        Some(p) => (price_text(p.micros), p.source_slug().to_owned()),
        None => Default::default(),
    };
    let disposes = r.flow.disposes();
    let known_cost = r.cost.filter(|_| r.cost_unknown.is_zero());
    [
        date_utc(r.timestamp_unix),
        r.kind.clone(),
        String::from("XCR"),
        r.amount.to_decimal_string(),
        report.currency.clone(),
        rate,
        r.value.map(money_plain).unwrap_or_default(),
        source,
        known_cost.map(money_plain).unwrap_or_default(),
        if disposes && !r.cost_unknown.is_zero() {
            r.cost_unknown.to_decimal_string()
        } else {
            String::new()
        },
        r.gain.map(money_plain).unwrap_or_default(),
        if disposes {
            report.method.slug().to_owned()
        } else {
            String::new()
        },
        r.reference.clone(),
        r.memo.clone(),
    ]
}

/// `2026-09-21 14:13:20`, the other-chain export's `date_utc`.
pub fn date_utc(unix: u64) -> String {
    let secs = unix % 86_400;
    format!(
        "{} {:02}:{:02}:{:02}",
        xcr_sdk::utc_date_string(unix),
        secs / 3_600,
        secs / 60 % 60,
        secs % 60
    )
}

/// Quotes a field when it needs it, and defuses text a spreadsheet would run as a formula,
/// since memos and references can come from other people. The same rule as core's
/// `xcr_sdk::tax_csv`.
pub fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}
