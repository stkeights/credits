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

//! Clock readings and the small formatters the screens share.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_consensus::{GenesisStandbyStatus, MAINNET_GENESIS_UNIX, VerifiableGenesisBeacon};

pub(super) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Seconds left until mainnet's official opening time, core's genesis time
/// (`xcr_consensus::MAINNET_GENESIS_UNIX`); `0` once it has passed. Mainnet can open earlier if
/// the network is ready: that is what `UiSnapshot::mainnet_open` says, not this.
pub(super) fn seconds_to_official_mainnet(now_unix: u64) -> u64 {
    match VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None) {
        GenesisStandbyStatus::StandbyCountdown {
            seconds_remaining, ..
        } => seconds_remaining,
        _ => 0,
    }
}

/// A span of time as people say it: "a minute", "40 minutes", "5 hours", "27 days". Rounded
/// up, and never in seconds.
pub fn coarse_span(secs: u64) -> String {
    match secs {
        0..=89 => String::from("a minute"),
        90..=5_399 => format!("{} minutes", secs.div_ceil(60)),
        5_400..=129_599 => format!("{} hours", secs.div_ceil(3_600)),
        _ => format!("{} days", secs.div_ceil(86_400)),
    }
}

/// When mainnet opens, coarsely: "in 27 days". The exact date is in [`mainnet_opens_text`],
/// for a tooltip. A seconds counter that ticks reads as pressure to act when there is nothing
/// to do, so none of the screens shows one.
pub fn mainnet_opens_in(seconds_to_mainnet: u64) -> String {
    format!("in {}", coarse_span(seconds_to_mainnet))
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// A Unix time as `1 January 2027 at 00:00 UTC`.
pub fn format_utc_moment(unix: u64) -> String {
    // Days to a civil date (Howard Hinnant's algorithm), for any time from 1970 on.
    let days = (unix / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let secs = unix % 86_400;
    format!(
        "{day} {} {year} at {:02}:{:02} UTC",
        MONTHS[(month - 1) as usize],
        secs / 3_600,
        (secs % 3_600) / 60
    )
}

/// Mainnet's official opening time, read from core (`MAINNET_GENESIS_UNIX`), never kept here.
pub fn official_mainnet_date() -> String {
    format_utc_moment(MAINNET_GENESIS_UNIX)
}

/// When mainnet opens, in words: the official date while it is ahead, and "when the network is
/// ready" once it has passed with mainnet still not open.
pub fn mainnet_opens_text(seconds_to_mainnet: u64) -> String {
    if seconds_to_mainnet > 0 {
        format!(
            "Mainnet opens on {}, or earlier if the network is ready.",
            official_mainnet_date()
        )
    } else {
        String::from("Mainnet opens when the network is ready.")
    }
}

/// Formats remaining time until `unlock_at_ms` for pending 24-hour Safety Vault withdrawals,
/// to the minute ("8 h 59 min left"): a ticking seconds counter on Home reads as pressure, and
/// the cancel window is hours long (DESIGN.md §1.8, status chips say "Expires in 2 h").
pub fn format_vault_remaining(unlock_at_ms: u64) -> String {
    vault_remaining_words(unlock_at_ms.saturating_sub(now_unix_ms()) / 1_000)
}

pub(super) fn vault_remaining_words(rem_secs: u64) -> String {
    match rem_secs {
        0 => String::from("Arriving now"),
        1..60 => String::from("Under a minute left"),
        _ => format!(
            "{} left",
            xcr_wallet::cancellable::time_left_label(rem_secs)
        ),
    }
}

/// Computes the 0.0..=1.0 completion fraction of a 24-hour (`86_400_000 ms`) Safety Vault timer.
pub fn vault_unlock_progress(unlock_at_ms: u64) -> f32 {
    const WINDOW_MS: f64 = 86_400_000.0;
    let rem_ms = unlock_at_ms.saturating_sub(now_unix_ms()) as f64;
    ((WINDOW_MS - rem_ms) / WINDOW_MS).clamp(0.01, 1.0) as f32
}

/// Masks `∀ <digits> XCR` substrings inside activity log lines when `hide_figures` is enabled.
pub fn mask_figures_in_line(line: &str, hide_figures: bool) -> String {
    if !hide_figures {
        return line.to_owned();
    }
    // Amounts are written as `1,284.52 XCR` (and older lines as `∀ 1284.520000 XCR`): mask the
    // number in front of every " XCR", plus a `∀ ` prefix if there is one.
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(idx) = rest.find(" XCR") {
        let head = &rest[..idx];
        let digits = head
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_ascii_digit() || *c == ',' || *c == '.')
            .last()
            .map_or(idx, |(i, _)| i);
        if digits == idx {
            // " XCR" with no number in front (e.g. "your XCR"): leave it.
            out.push_str(&rest[..idx + " XCR".len()]);
        } else {
            let before = head[..digits].strip_suffix("∀ ").unwrap_or(&head[..digits]);
            out.push_str(before);
            out.push_str("•••• XCR");
        }
        rest = &rest[idx + " XCR".len()..];
    }
    out.push_str(rest);
    out
}
