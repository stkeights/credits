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

//! Zero-dependency structured logging for `xcr-node` (`XCR_LOG_FORMAT=json`).
//!
//! Emits either human-readable text lines (default) or single-line JSON log records when the
//! environment variable [`LOG_FORMAT_ENV`] (`XCR_LOG_FORMAT`) is set to `"json"`. Every string
//! field is strictly JSON-escaped (including ASCII control characters and ANSI escapes) so
//! untrusted peer/RPC strings cannot break log framing or forge log entries.

use std::fmt::Write as _;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Environment variable selecting node log output format (`"json"` or `"text"`).
pub const LOG_FORMAT_ENV: &str = "XCR_LOG_FORMAT";

/// Log line serialization format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    /// Human-readable `[target] LEVEL: msg` text lines (default).
    Text,
    /// Single-line structured JSON (`{"ts":"...","ts_unix":...,"level":"...","target":"...","msg":"..."}`).
    Json,
}

/// Severity level for structured node log events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    /// Canonical uppercase label used in both text and JSON logs.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

/// Parses an `XCR_LOG_FORMAT` value (`"json"` case-insensitively selects [`LogFormat::Json`]).
pub fn parse_log_format(raw: Option<&str>) -> LogFormat {
    match raw.map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case("json") => LogFormat::Json,
        _ => LogFormat::Text,
    }
}

/// Returns the active [`LogFormat`] selected by [`LOG_FORMAT_ENV`], cached on first lookup in a
/// process-wide [`OnceLock`] so hot logging paths avoid repeated environment lookups (`AUD-09`).
pub fn active_log_format() -> LogFormat {
    static CACHED: OnceLock<LogFormat> = OnceLock::new();
    *CACHED.get_or_init(|| {
        let val = std::env::var(LOG_FORMAT_ENV).ok();
        parse_log_format(val.as_deref())
    })
}

/// Formats a Unix timestamp (seconds since `1970-01-01T00:00:00Z`) as an RFC 3339 UTC string
/// (`YYYY-MM-DDTHH:MM:SSZ`) using pure integer arithmetic (Howard Hinnant's civil-from-days).
pub fn format_rfc3339_utc(ts_unix: u64) -> String {
    let days = (ts_unix / 86_400) as i64;
    let secs_of_day = ts_unix % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Escapes `input` as a JSON string literal body (without surrounding quotes), encoding all
/// quotes, backslashes, and control characters (`< 0x20` and `0x7f`) cleanly.
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Sanitizes a text log string by replacing newlines and ASCII control bytes with spaces.
fn sanitize_text_inline(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Formats one structured log line in either [`LogFormat::Json`] or [`LogFormat::Text`].
pub fn format_log_line(
    format: LogFormat,
    ts_unix: u64,
    level: LogLevel,
    target: &str,
    msg: &str,
) -> String {
    let ts_iso = format_rfc3339_utc(ts_unix);
    match format {
        LogFormat::Json => format!(
            "{{\"ts\":\"{}\",\"ts_unix\":{},\"level\":\"{}\",\"target\":\"{}\",\"msg\":\"{}\"}}",
            ts_iso,
            ts_unix,
            level.as_str(),
            json_escape(target),
            json_escape(msg),
        ),
        LogFormat::Text => format!(
            "{} [{}] {}: {}",
            ts_iso,
            sanitize_text_inline(target),
            level.as_str(),
            sanitize_text_inline(msg),
        ),
    }
}

/// Emits one structured node event to `stderr` using the active [`LOG_FORMAT_ENV`] format.
pub fn log_event(level: LogLevel, target: &str, msg: &str) {
    let ts_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    eprintln!(
        "{}",
        format_log_line(active_log_format(), ts_unix, level, target, msg)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_utc_formats_known_epochs_exactly() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        // Canonical Credits Mainnet genesis timestamp (`2027-01-01T00:00:00Z`).
        assert_eq!(format_rfc3339_utc(1_798_761_600), "2027-01-01T00:00:00Z");
        // Leap day check (`2024-02-29T23:59:59Z`).
        assert_eq!(format_rfc3339_utc(1_709_251_199), "2024-02-29T23:59:59Z");
    }

    #[test]
    fn json_log_line_escapes_quotes_backslashes_and_ansi_controls() {
        let line = format_log_line(
            LogFormat::Json,
            1_798_761_600,
            LogLevel::Warn,
            "node\\startup",
            "bad \"peer\"\n\x1b[31mred\x1b[0m",
        );
        assert_eq!(
            line,
            "{\"ts\":\"2027-01-01T00:00:00Z\",\"ts_unix\":1798761600,\"level\":\"WARN\",\"target\":\"node\\\\startup\",\"msg\":\"bad \\\"peer\\\"\\n\\u001b[31mred\\u001b[0m\"}"
        );
        assert!(!line.contains('\n'));
        assert!(!line.contains('\x1b'));
    }

    #[test]
    fn parse_log_format_handles_json_and_defaults_to_text() {
        assert_eq!(parse_log_format(Some("json")), LogFormat::Json);
        assert_eq!(parse_log_format(Some(" JSON ")), LogFormat::Json);
        assert_eq!(parse_log_format(Some("text")), LogFormat::Text);
        assert_eq!(parse_log_format(None), LogFormat::Text);
    }
}
