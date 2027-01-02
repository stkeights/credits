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

//! The tax export: the encrypted history as a spreadsheet, for a calendar year or an
//! Australian financial year (1 July to 30 June).
//!
//! Built on the device from the decrypted history. Nothing is sent anywhere.

use crate::asset::format_units;
use crate::ledger::LedgerEntry;

/// The local clock a tax period and the local-date column are reckoned in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TaxClock {
    Utc,
    /// New South Wales, Victoria, Tasmania and the ACT: UTC+10, +11 in summer.
    AustraliaEastern,
    /// Queensland: UTC+10 all year.
    Queensland,
    /// South Australia: UTC+9:30, +10:30 in summer.
    SouthAustralia,
    /// Northern Territory: UTC+9:30 all year.
    NorthernTerritory,
    /// Western Australia: UTC+8 all year.
    WesternAustralia,
}

impl TaxClock {
    pub const ALL: [TaxClock; 6] = [
        TaxClock::AustraliaEastern,
        TaxClock::Queensland,
        TaxClock::SouthAustralia,
        TaxClock::NorthernTerritory,
        TaxClock::WesternAustralia,
        TaxClock::Utc,
    ];

    pub fn label(self) -> &'static str {
        match self {
            TaxClock::Utc => "UTC",
            TaxClock::AustraliaEastern => "Sydney, Melbourne, Hobart, Canberra",
            TaxClock::Queensland => "Brisbane",
            TaxClock::SouthAustralia => "Adelaide",
            TaxClock::NorthernTerritory => "Darwin",
            TaxClock::WesternAustralia => "Perth",
        }
    }

    /// Minutes ahead of UTC outside daylight saving, and whether the zone observes it.
    fn standard(self) -> (i64, bool) {
        match self {
            TaxClock::Utc => (0, false),
            TaxClock::AustraliaEastern => (600, true),
            TaxClock::Queensland => (600, false),
            TaxClock::SouthAustralia => (570, true),
            TaxClock::NorthernTerritory => (570, false),
            TaxClock::WesternAustralia => (480, false),
        }
    }

    /// Minutes ahead of UTC at `unix`. Australian daylight saving runs from 2:00 standard time
    /// on the first Sunday of October to 2:00 standard time (3:00 summer time) on the first
    /// Sunday of April, the rule in force since 2008.
    pub fn offset_minutes(self, unix: u64) -> i64 {
        let (standard, observes_dst) = self.standard();
        if !observes_dst {
            return standard;
        }
        // Work in standard local time, where both changeovers fall at 2:00.
        let unix_i64 = i64::try_from(unix).unwrap_or(i64::MAX);
        let local = unix_i64.saturating_add(standard.saturating_mul(60));
        let (year, _, _) = civil_from_days(local.div_euclid(86_400));
        let change = |month| {
            first_sunday(year, month)
                .saturating_mul(86_400)
                .saturating_add(2 * 3600)
        };
        let summer = local < change(4) || local >= change(10);
        standard + if summer { 60 } else { 0 }
    }

    /// The local date and time at `unix`: year, month, day, hour, minute, second.
    pub fn local(self, unix: u64) -> (i64, u32, u32, u32, u32, u32) {
        let unix_i64 = i64::try_from(unix).unwrap_or(i64::MAX);
        let secs = unix_i64.saturating_add(self.offset_minutes(unix).saturating_mul(60));
        civil(secs)
    }
}

/// Which entries an export covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TaxPeriod {
    All,
    /// 1 January to 31 December of this year.
    CalendarYear(i64),
    /// The Australian financial year ending 30 June of this year: `2027` is 1 July 2026 to
    /// 30 June 2027.
    AustralianFinancialYear(i64),
}

impl TaxPeriod {
    pub fn label(self) -> String {
        match self {
            TaxPeriod::All => "All time".into(),
            TaxPeriod::CalendarYear(y) => format!("Calendar year {y}"),
            TaxPeriod::AustralianFinancialYear(y) => {
                format!(
                    "FY {}–{:02} (1 Jul {} to 30 Jun {y})",
                    y - 1,
                    y % 100,
                    y - 1
                )
            }
        }
    }

    /// Whether the moment `unix` falls in this period on `clock`.
    pub fn contains(self, unix: u64, clock: TaxClock) -> bool {
        let (year, month, ..) = clock.local(unix);
        match self {
            TaxPeriod::All => true,
            TaxPeriod::CalendarYear(y) => year == y,
            TaxPeriod::AustralianFinancialYear(y) => {
                (year == y && month <= 6) || (year == y - 1 && month >= 7)
            }
        }
    }

    /// The financial year `unix` falls in on `clock`, for the export screen's default.
    pub fn financial_year_of(unix: u64, clock: TaxClock) -> Self {
        let (year, month, ..) = clock.local(unix);
        TaxPeriod::AustralianFinancialYear(if month >= 7 { year + 1 } else { year })
    }
}

pub const CSV_HEADER: &str = "date_utc,date_local,event_type,chain,asset,amount,fee_amount,\
fee_asset,fiat_currency,unit_rate_fiat,gross_value_fiat,fee_value_fiat,rate_source,\
counterparty_address,tx_id,swap_group_id,memo";

/// The entries in `period`, oldest first, as CSV (RFC 4180, CRLF line ends). Amounts are exact
/// decimals. Entries recorded without a rate have empty value columns rather than a guess.
pub fn tax_csv(entries: &[LedgerEntry], period: TaxPeriod, clock: TaxClock) -> String {
    let mut rows: Vec<&LedgerEntry> = entries
        .iter()
        .filter(|e| period.contains(e.timestamp_unix, clock))
        .collect();
    rows.sort_by_key(|e| e.timestamp_unix);
    let mut out = String::from(CSV_HEADER);
    out.push_str("\r\n");
    for e in rows {
        let (currency, rate, gross, fee_value, source) = match &e.valuation {
            Some(v) => (
                v.currency.clone(),
                format_units(v.unit_rate_micros as u128, 6),
                cents(v.total_cents),
                cents(v.fee_cents),
                v.source.clone(),
            ),
            None => Default::default(),
        };
        let swap = e
            .swap_group
            .map(|id| crate::hex::encode(&id))
            .unwrap_or_default();
        let fields = [
            stamp(civil(i64::try_from(e.timestamp_unix).unwrap_or(i64::MAX))),
            stamp(clock.local(e.timestamp_unix)),
            e.kind.slug().to_owned(),
            e.chain.clone(),
            e.asset_ticker.clone(),
            format_units(e.raw_units, e.decimals),
            format_units(e.fee_raw_units, e.fee_decimals),
            e.fee_asset_ticker.clone(),
            currency,
            rate,
            gross,
            fee_value,
            source,
            e.counterparty.clone(),
            e.tx_reference.clone(),
            swap,
            e.memo.clone(),
        ];
        let line: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

fn cents(c: u64) -> String {
    format!("{}.{:02}", c / 100, c % 100)
}

fn stamp((y, mo, d, h, mi, s): (i64, u32, u32, u32, u32, u32)) -> String {
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

/// Quotes a field when it needs it, and defuses text a spreadsheet would run as a formula,
/// since memos and counterparty names come from other people. Spreadsheets skip leading blanks
/// and a byte-order mark before deciding a cell is a formula, and read the full-width signs
/// (`＝`, `＋`, `－`, `＠`) as the ASCII ones, so the check looks past the blanks and knows those
/// signs too (the same rule as `csv_field` in xcr-sdk's history export). The phone's own tax
/// report uses it as well.
pub fn csv_field(s: &str) -> String {
    let first = s
        .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .chars()
        .next();
    let formula = matches!(
        first,
        Some('=' | '+' | '-' | '@' | '\u{ff1d}' | '\u{ff0b}' | '\u{ff0d}' | '\u{ff20}')
    );
    let s = if formula || s.starts_with(['\t', '\r', '\n']) {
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

/// Seconds since the Unix epoch as a proleptic Gregorian date and time.
fn civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400) as u32;
    (y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Days since the Unix epoch as a date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (
        yoe.saturating_add(era.saturating_mul(400))
            .saturating_add(i64::from(m <= 2)),
        m,
        d,
    )
}

/// A date as days since the Unix epoch.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y.saturating_sub(1) } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

/// The first Sunday of a month, as days since the Unix epoch.
fn first_sunday(year: i64, month: u32) -> i64 {
    let first = days_from_civil(year, month, 1);
    // 1 January 1970 was a Thursday; (days + 4) mod 7 is the weekday with Sunday as 0.
    let weekday = first.saturating_add(4).rem_euclid(7);
    first.saturating_add((7 - weekday) % 7)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::tests::sample;
    use crate::ledger::{EntryKind, LedgerEntry};

    /// Unix seconds for a UTC date and time.
    fn utc(y: i64, m: u32, d: u32, h: i64, mi: i64) -> u64 {
        (days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60) as u64
    }

    #[test]
    fn dates_round_trip() {
        assert_eq!(civil(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(civil(1_790_000_000), (2026, 9, 21, 14, 13, 20));
        for (y, m, d) in [(2000, 2, 29), (2024, 12, 31), (2027, 1, 1), (2100, 3, 1)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        // 4 October 2026 and 4 April 2027 are the first Sundays of those months.
        assert_eq!(civil_from_days(first_sunday(2026, 10)), (2026, 10, 4));
        assert_eq!(civil_from_days(first_sunday(2027, 4)), (2027, 4, 4));
        assert_eq!(civil_from_days(first_sunday(2028, 10)), (2028, 10, 1));
    }

    #[test]
    fn australian_daylight_saving_changeovers() {
        let east = TaxClock::AustraliaEastern;
        // Summer time starts 4 October 2026 at 2:00 AEST, which is 16:00 UTC on the 3rd.
        assert_eq!(east.offset_minutes(utc(2026, 10, 3, 15, 59)), 600);
        assert_eq!(east.offset_minutes(utc(2026, 10, 3, 16, 0)), 660);
        assert_eq!(east.local(utc(2026, 10, 3, 16, 0)), (2026, 10, 4, 3, 0, 0));
        // It ends 4 April 2027 at 3:00 AEDT, which is 16:00 UTC on the 3rd.
        assert_eq!(east.offset_minutes(utc(2027, 4, 3, 15, 59)), 660);
        assert_eq!(east.offset_minutes(utc(2027, 4, 3, 16, 0)), 600);
        assert_eq!(east.local(utc(2027, 4, 3, 16, 0)), (2027, 4, 4, 2, 0, 0));
        // Mid-winter and mid-summer.
        assert_eq!(east.offset_minutes(utc(2026, 7, 1, 0, 0)), 600);
        assert_eq!(east.offset_minutes(utc(2027, 1, 1, 0, 0)), 660);
        assert_eq!(
            TaxClock::Queensland.offset_minutes(utc(2027, 1, 1, 0, 0)),
            600
        );
        assert_eq!(
            TaxClock::SouthAustralia.offset_minutes(utc(2027, 1, 1, 0, 0)),
            630
        );
        assert_eq!(
            TaxClock::NorthernTerritory.offset_minutes(utc(2027, 1, 1, 0, 0)),
            570
        );
        assert_eq!(
            TaxClock::WesternAustralia.offset_minutes(utc(2027, 1, 1, 0, 0)),
            480
        );
    }

    #[test]
    fn financial_year_boundaries_follow_the_local_clock() {
        let fy27 = TaxPeriod::AustralianFinancialYear(2027);
        let east = TaxClock::AustraliaEastern;
        // 1 July 2026 00:00 AEST is 30 June 14:00 UTC.
        assert!(!fy27.contains(utc(2026, 6, 30, 13, 59), east));
        assert!(fy27.contains(utc(2026, 6, 30, 14, 0), east));
        // 30 June 2027 23:59 AEST is 13:59 UTC; midnight starts the next year.
        assert!(fy27.contains(utc(2027, 6, 30, 13, 59), east));
        assert!(!fy27.contains(utc(2027, 6, 30, 14, 0), east));
        // The same instants on a UTC or Perth clock fall differently.
        assert!(!fy27.contains(utc(2026, 6, 30, 14, 0), TaxClock::Utc));
        assert!(!fy27.contains(utc(2026, 6, 30, 14, 0), TaxClock::WesternAustralia));
        assert!(fy27.contains(utc(2026, 6, 30, 16, 0), TaxClock::WesternAustralia));
        // New Year in Sydney is 13:00 UTC on 31 December.
        assert!(TaxPeriod::CalendarYear(2027).contains(utc(2026, 12, 31, 13, 0), east));
        assert!(!TaxPeriod::CalendarYear(2027).contains(utc(2026, 12, 31, 12, 59), east));
        assert_eq!(
            TaxPeriod::financial_year_of(utc(2026, 12, 3, 0, 0), east),
            fy27
        );
        assert_eq!(
            TaxPeriod::financial_year_of(utc(2026, 6, 30, 0, 0), east),
            TaxPeriod::AustralianFinancialYear(2026)
        );
        assert_eq!(
            fy27.label(),
            "FY 2026\u{2013}27 (1 Jul 2026 to 30 Jun 2027)"
        );
    }

    #[test]
    fn csv_is_exact_filtered_and_safe() {
        let mut inside = sample(EntryKind::Sent, true);
        inside.timestamp_unix = utc(2026, 9, 21, 14, 13);
        inside.memo = "=HYPERLINK(\"x\"), lunch".into();
        let mut unvalued = sample(EntryKind::SwapOut, false);
        unvalued.timestamp_unix = utc(2026, 8, 1, 0, 0);
        let mut outside: LedgerEntry = sample(EntryKind::Received, true);
        outside.timestamp_unix = utc(2026, 5, 1, 0, 0);
        let csv = tax_csv(
            &[inside, outside, unvalued],
            TaxPeriod::AustralianFinancialYear(2027),
            TaxClock::AustraliaEastern,
        );
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], CSV_HEADER);
        assert_eq!(lines[0].split(',').count(), 17);
        // Oldest first; no rate means empty value columns.
        assert_eq!(
            lines[1],
            format!(
                "2026-08-01 00:00:00,2026-08-01 10:00:00,swap_out,base,USDC,12.5,0.000021,ETH,,,,,,\
                 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed,0x61d8c11d,{},Coffee café ☕",
                "09".repeat(32)
            )
            .replace("Coffee café", "\"Coffee, café")
            .replace("☕", "☕\"")
        );
        assert_eq!(
            lines[2],
            "2026-09-21 14:13:00,2026-09-22 00:13:00,sent,base,USDC,12.5,0.000021,ETH,AUD,1.52,\
             19.00,0.09,Coinbase,0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed,0x61d8c11d,,\
             \"'=HYPERLINK(\"\"x\"\"), lunch\""
        );
        assert_eq!(lines[3], "");
    }

    #[test]
    fn a_formula_is_defused_after_blanks_a_bom_or_in_full_width() {
        for memo in [
            "=WEBSERVICE(\"http://evil.tld/\")",
            "  =1+1",
            "\u{feff}=1+1",
            "\u{3000}+1",
            " \t-1",
            "\u{ff1d}1+1",
            "\u{ff0b}1",
            "\u{ff0d}1",
            "\u{ff20}SUM(A1)",
            "@SUM(A1)",
            "\tx",
            "\rx",
        ] {
            let field = csv_field(memo);
            let unquoted = field
                .strip_prefix('"')
                .and_then(|f| f.strip_suffix('"'))
                .unwrap_or(&field);
            assert!(unquoted.starts_with('\''), "{memo:?} -> {field:?}");
        }
        for plain in ["lunch", "café ☕", "1+1", "", "a=b"] {
            assert_eq!(csv_field(plain), plain);
        }
    }

    #[test]
    fn extreme_rpc_timestamps_do_not_overflow_or_panic() {
        for ts in [
            u64::MAX,
            u64::MAX - 1,
            i64::MAX as u64,
            (i64::MAX as u64) + 1,
        ] {
            for clock in TaxClock::ALL {
                let _ = clock.offset_minutes(ts);
                let _ = clock.local(ts);
            }
        }
        let mut entry = sample(EntryKind::Received, false);
        entry.timestamp_unix = u64::MAX;
        let csv = tax_csv(&[entry], TaxPeriod::All, TaxClock::AustraliaEastern);
        assert_eq!(csv.lines().count(), 2);
    }
}
