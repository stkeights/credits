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

//! Zero-dependency observability helpers: `/healthz` responses, Prometheus text exposition
//! metrics ([`GatewayMetrics`]), and `XCR_LOG_FORMAT=json` structured stderr logging.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::json_escape;

/// Media type required by Prometheus text exposition format 0.0.4.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns `true` when `XCR_LOG_FORMAT` is set to `json` (ASCII case-insensitive).
pub fn log_format_is_json() -> bool {
    std::env::var("XCR_LOG_FORMAT")
        .map(|v| v.trim().eq_ignore_ascii_case("json"))
        .unwrap_or(false)
}

/// Returns `true` when `XCR_GATEWAY_METRICS` requests exposing `GET /metrics` on the public
/// listener (`1`, `true`, `yes`, or `on`).
pub fn metrics_env_enabled() -> bool {
    std::env::var("XCR_GATEWAY_METRICS")
        .map(|v| {
            let trimmed = v.trim();
            trimmed == "1"
                || trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("yes")
                || trimmed.eq_ignore_ascii_case("on")
        })
        .unwrap_or(false)
}

/// Sanitizes an arbitrary string for single-line plain-text logs by stripping/escaping ASCII
/// control characters (including CR, LF, ESC) and Unicode BiDi controls.
fn sanitize_plain_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if ch.is_control()
            || matches!(
                code,
                0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0x061C
            )
        {
            let _ = write!(out, "\\u{{{code:04x}}}");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Formats one structured log record either as single-line JSON (`json == true`) or as sanitized
/// `key=value` plain text (`json == false`).
///
/// # Examples
///
/// ```
/// use xcr_http_kit::observability::format_log_line;
///
/// let line = format_log_line(
///     true,
///     1_798_761_600,
///     "info",
///     "gateway.started",
///     &[("mode", "headless")],
/// );
/// assert_eq!(
///     line,
///     r#"{"ts":1798761600,"level":"info","event":"gateway.started","mode":"headless"}"#
/// );
/// ```
pub fn format_log_line(
    json: bool,
    ts_unix: u64,
    level: &str,
    event: &str,
    fields: &[(&str, &str)],
) -> String {
    if json {
        let mut out = format!(
            r#"{{"ts":{ts_unix},"level":"{}","event":"{}""#,
            json_escape(level),
            json_escape(event)
        );
        for (k, v) in fields {
            let _ = write!(out, r#","{}":"{}""#, json_escape(k), json_escape(v));
        }
        out.push('}');
        out
    } else {
        let mut out = format!(
            "[{}] {}",
            sanitize_plain_value(level),
            sanitize_plain_value(event)
        );
        for (k, v) in fields {
            let _ = write!(
                out,
                " {}={}",
                sanitize_plain_value(k),
                sanitize_plain_value(v)
            );
        }
        out
    }
}

/// Emits one structured event line to `stderr`, formatting as JSON when `XCR_LOG_FORMAT=json`.
pub fn log_event(level: &str, event: &str, fields: &[(&str, &str)]) {
    let line = format_log_line(log_format_is_json(), now_unix_secs(), level, event, fields);
    eprintln!("{line}");
}

/// Formats the lightweight unauthenticated `GET /healthz` JSON payload.
///
/// # Examples
///
/// ```
/// use xcr_http_kit::observability::healthz_json;
///
/// assert_eq!(healthz_json("relay", None), r#"{"ok":true,"mode":"relay"}"#);
/// assert_eq!(
///     healthz_json("headless", Some(false)),
///     r#"{"ok":true,"mode":"headless","wallet_locked":false}"#
/// );
/// ```
pub fn healthz_json(mode: &str, wallet_locked: Option<bool>) -> String {
    match wallet_locked {
        Some(locked) => format!(
            r#"{{"ok":true,"mode":"{}","wallet_locked":{locked}}}"#,
            json_escape(mode)
        ),
        None => format!(r#"{{"ok":true,"mode":"{}"}}"#, json_escape(mode)),
    }
}

/// Lock-free atomic counters rendered on `GET /metrics` in Prometheus text exposition format.
///
/// # Examples
///
/// ```
/// use xcr_http_kit::observability::GatewayMetrics;
///
/// let metrics = GatewayMetrics::default();
/// metrics.record_http_status("200 OK");
/// metrics.record_voucher_accepted();
/// let text = metrics.render_prometheus("headless");
/// assert!(text.contains(r#"xcr_gateway_requests_total{mode="headless"} 1"#));
/// assert!(text.contains(r#"xcr_gateway_vouchers_total{mode="headless",outcome="accepted"} 1"#));
/// ```
#[derive(Debug, Default)]
pub struct GatewayMetrics {
    requests_total: AtomicU64,
    responses_2xx: AtomicU64,
    responses_402: AtomicU64,
    responses_4xx: AtomicU64,
    responses_5xx: AtomicU64,
    vouchers_accepted: AtomicU64,
    vouchers_rejected: AtomicU64,
    relay_submissions: AtomicU64,
    healthz_checks: AtomicU64,
}

impl GatewayMetrics {
    /// Records one completed HTTP response by parsing the leading status code in `status_line`
    /// (for example `"200 OK"`, `"402 Payment Required"`, `"503 Service Unavailable"`).
    pub fn record_http_status(&self, status_line: &str) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        let code = status_line
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        match code {
            200..=299 => {
                self.responses_2xx.fetch_add(1, Ordering::Relaxed);
            }
            402 => {
                self.responses_402.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.responses_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.responses_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Increments the accepted payment-channel voucher counter.
    pub fn record_voucher_accepted(&self) {
        self.vouchers_accepted.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the rejected payment-channel voucher counter.
    pub fn record_voucher_rejected(&self) {
        self.vouchers_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the relay submission counter (`/api/relay`).
    pub fn record_relay_submission(&self) {
        self.relay_submissions.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the `/healthz` check counter.
    pub fn record_healthz_check(&self) {
        self.healthz_checks.fetch_add(1, Ordering::Relaxed);
    }

    /// Renders all counters in Prometheus text exposition format (`0.0.4`).
    pub fn render_prometheus(&self, mode: &str) -> String {
        let mode_esc = json_escape(mode);
        let reqs = self.requests_total.load(Ordering::Relaxed);
        let r2 = self.responses_2xx.load(Ordering::Relaxed);
        let r402 = self.responses_402.load(Ordering::Relaxed);
        let r4 = self.responses_4xx.load(Ordering::Relaxed);
        let r5 = self.responses_5xx.load(Ordering::Relaxed);
        let v_ok = self.vouchers_accepted.load(Ordering::Relaxed);
        let v_err = self.vouchers_rejected.load(Ordering::Relaxed);
        let relays = self.relay_submissions.load(Ordering::Relaxed);
        let healthz = self.healthz_checks.load(Ordering::Relaxed);

        format!(
            "# HELP xcr_gateway_requests_total Total HTTP requests processed by the gateway.\n\
             # TYPE xcr_gateway_requests_total counter\n\
             xcr_gateway_requests_total{{mode=\"{mode_esc}\"}} {reqs}\n\
             # HELP xcr_gateway_responses_total HTTP responses partitioned by status class.\n\
             # TYPE xcr_gateway_responses_total counter\n\
             xcr_gateway_responses_total{{mode=\"{mode_esc}\",class=\"2xx\"}} {r2}\n\
             xcr_gateway_responses_total{{mode=\"{mode_esc}\",class=\"402\"}} {r402}\n\
             xcr_gateway_responses_total{{mode=\"{mode_esc}\",class=\"4xx\"}} {r4}\n\
             xcr_gateway_responses_total{{mode=\"{mode_esc}\",class=\"5xx\"}} {r5}\n\
             # HELP xcr_gateway_vouchers_total Payment-channel vouchers processed by outcome.\n\
             # TYPE xcr_gateway_vouchers_total counter\n\
             xcr_gateway_vouchers_total{{mode=\"{mode_esc}\",outcome=\"accepted\"}} {v_ok}\n\
             xcr_gateway_vouchers_total{{mode=\"{mode_esc}\",outcome=\"rejected\"}} {v_err}\n\
             # HELP xcr_gateway_relay_submissions_total Relay submissions processed by /api/relay.\n\
             # TYPE xcr_gateway_relay_submissions_total counter\n\
             xcr_gateway_relay_submissions_total{{mode=\"{mode_esc}\"}} {relays}\n\
             # HELP xcr_gateway_healthz_checks_total Liveness probes answered on /healthz.\n\
             # TYPE xcr_gateway_healthz_checks_total counter\n\
             xcr_gateway_healthz_checks_total{{mode=\"{mode_esc}\"}} {healthz}\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::is_valid_json_object;

    #[test]
    fn json_and_plain_log_lines_escape_untrusted_control_and_quote_characters() {
        let json_line = format_log_line(
            true,
            1_798_761_600,
            "warn",
            "voucher.rejected",
            &[("reason", "bad \"quote\"\n\x1b[31mred")],
        );
        assert!(is_valid_json_object(&json_line), "{json_line}");
        assert!(!json_line.contains('\n'));
        assert!(!json_line.contains('\x1b'));

        let plain_line = format_log_line(
            false,
            1_798_761_600,
            "warn",
            "voucher.rejected",
            &[("reason", "line1\n\x1b[31m\u{202e}spoof")],
        );
        assert!(!plain_line.contains('\n'), "{plain_line}");
        assert!(!plain_line.contains('\x1b'), "{plain_line}");
        assert!(!plain_line.contains('\u{202e}'), "{plain_line}");
    }

    #[test]
    fn prometheus_metrics_render_valid_counters() {
        let m = GatewayMetrics::default();
        m.record_http_status("200 OK");
        m.record_http_status("402 Payment Required");
        m.record_http_status("404 Not Found");
        m.record_http_status("503 Service Unavailable");
        m.record_voucher_accepted();
        m.record_voucher_rejected();
        m.record_relay_submission();
        m.record_healthz_check();

        let body = m.render_prometheus("relay");
        assert!(body.contains(r#"xcr_gateway_requests_total{mode="relay"} 4"#));
        assert!(body.contains(r#"xcr_gateway_responses_total{mode="relay",class="2xx"} 1"#));
        assert!(body.contains(r#"xcr_gateway_responses_total{mode="relay",class="402"} 1"#));
        assert!(body.contains(r#"xcr_gateway_responses_total{mode="relay",class="4xx"} 1"#));
        assert!(body.contains(r#"xcr_gateway_responses_total{mode="relay",class="5xx"} 1"#));
        assert!(body.contains(r#"xcr_gateway_vouchers_total{mode="relay",outcome="accepted"} 1"#));
        assert!(body.contains(r#"xcr_gateway_vouchers_total{mode="relay",outcome="rejected"} 1"#));
        assert!(body.contains(r#"xcr_gateway_relay_submissions_total{mode="relay"} 1"#));
        assert!(body.contains(r#"xcr_gateway_healthz_checks_total{mode="relay"} 1"#));
    }

    #[test]
    fn healthz_json_is_valid_json_for_both_modes() {
        let relay = healthz_json("relay", None);
        assert!(is_valid_json_object(&relay), "{relay}");
        assert_eq!(relay, r#"{"ok":true,"mode":"relay"}"#);

        let gw = healthz_json("headless", Some(true));
        assert!(is_valid_json_object(&gw), "{gw}");
        assert_eq!(gw, r#"{"ok":true,"mode":"headless","wallet_locked":true}"#);
    }
}
