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

//! Receipts, travel-rule details, private refunds and proof of reserves for the live gateway's
//! point of sale and checkout. The wallet logic is `xcr_wallet::merchant`, shared with the apps.
//!
//! - `POST /api/receipt` (body `xcrreceipt1_…`): a customer's wallet hands over its receipt.
//!   Needs no token: wallets post it straight after paying, like `/api/cover-fee`. It is queued
//!   and opened off the request thread (`crate::live_wallet`'s receipt desk), with the same
//!   answer whether the wallet is locked or not.
//! - `GET /api/receipts` (POS token): the receipt book, with travel-rule details as IVMS101 JSON.
//! - `POST /api/refund?id=…&amount=…` (POS token): refund privately to the receipt's return address.
//! - `GET /api/receipt-key`: the private address receipts are sealed to.
//! - `GET /api/reserves`: the published proof-of-reserves report, for anyone to check.
//! - `POST /api/reserves/publish?label=…&pad=…` (POS token, body: `customer,balance` lines):
//!   builds a report proving this wallet's account covers the listed balances.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_sdk::parse_decimal_xcr;
use xcr_sdk::payment_receipts::with_receipt;
use xcr_wallet::merchant::{ReceiptBook, build_reserves, parse_receipt_id, refund_receipt};

use crate::json_escape;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn fail(e: &str) -> String {
    format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(e))
}

/// The shop's receipt book, next to its wallet file.
pub fn receipts_path(wallet: &Path) -> PathBuf {
    wallet.with_extension("receipts")
}

/// The published reserves report, next to the wallet file. `xcr-cli reserves-build --out` can
/// write it too, for lists too long to upload through the browser.
pub fn reserves_path(wallet: &Path) -> PathBuf {
    wallet.with_extension("reserves")
}

/// Validates that `raw` is a single self-contained balanced JSON object (`{ ... }`) whose outer
/// brace never closes before the final byte and contains no raw control bytes. If invalid or
/// empty, returns `"null"` so untrusted/legacy strings can never inject sibling receipt keys.
fn validated_ivms101_json_value(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "null";
    }
    let bytes = trimmed.as_bytes();
    if bytes.first() != Some(&b'{') || bytes.last() != Some(&b'}') {
        return "null";
    }
    if trimmed
        .chars()
        .any(|c| (c as u32) < 0x20 && !matches!(c, '\n' | '\r' | '\t'))
    {
        return "null";
    }
    let mut stack: Vec<u8> = Vec::new();
    let mut in_str = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => stack.push(b'}'),
            b'[' => stack.push(b']'),
            b'}' | b']' => {
                if stack.pop() != Some(b) {
                    return "null";
                }
                if stack.is_empty() && i + 1 != bytes.len() {
                    // Closed outer object before the end of the slice (sibling key injection attempt).
                    return "null";
                }
            }
            _ => {}
        }
    }
    if in_str || escaped || !stack.is_empty() {
        return "null";
    }
    trimmed
}

/// `GET /api/receipts`.
pub fn receipts_json(seed: Option<&[u8; 32]>, wallet: &Path) -> String {
    let Some(seed) = seed else {
        return String::from(r#"{"receipts":[],"locked":true}"#);
    };
    let rows: Vec<String> = ReceiptBook::load(&receipts_path(wallet), seed)
        .rows()
        .iter()
        .map(|r| {
            format!(
                r#"{{"ivms101":{},"id":"{}","invoice":"{}","amount":"{}","received":"{}","payer":"{}","confirmed":{},"refundable":{},"refunded":"{}","refunded_any":{},"travel_rule":"{}"}}"#,
                validated_ivms101_json_value(&r.ivms101_json),
                r.id.to_hex(),
                json_escape(&r.invoice),
                r.amount.format_symbolic(),
                xcr_sdk::format_utc_minute(r.received_unix),
                json_escape(&r.payer),
                r.confirmed,
                r.can_refund,
                r.refunded.format_symbolic(),
                !r.refunded.is_zero(),
                json_escape(&r.travel_rule),
            )
        })
        .collect();
    format!(r#"{{"receipts":[{}]}}"#, rows.join(","))
}

/// `POST /api/refund`.
pub fn handle_refund(
    seed: Option<&[u8; 32]>,
    wallet: &Path,
    node: SocketAddr,
    id: &str,
    amount: &str,
) -> String {
    let Some(seed) = seed else {
        return fail("Unlock the wallet first.");
    };
    let Some(id) = parse_receipt_id(id) else {
        return fail("Choose a receipt to refund.");
    };
    let Some(amount) = parse_decimal_xcr(amount.trim()) else {
        return fail("Enter the refund amount, e.g. 4.95.");
    };
    match refund_receipt(seed, &receipts_path(wallet), &id, amount, now(), node) {
        Ok(msg) => format!(r#"{{"accepted":true,"message":"{}"}}"#, json_escape(&msg)),
        Err(e) => fail(&e),
    }
}

/// Adds receipt parameters to an invoice link when the checkout asks (`receipt=1`). `rkey` is
/// given for a public-account link, which has no private address of its own to seal to.
pub fn add_receipt_params(
    uri: String,
    query_receipt: bool,
    travel_rule: bool,
    vasp: &str,
    host: Option<&str>,
    rkey: Option<&str>,
) -> String {
    let Some((authority, scheme)) = host
        .filter(|_| query_receipt || travel_rule)
        .and_then(validated_callback_authority)
    else {
        return uri;
    };
    let uri = if vasp.trim().is_empty() {
        uri
    } else {
        let sep = if uri.contains('?') { '&' } else { '?' };
        format!("{uri}{sep}vasp={}", xcr_sdk::url_encode(vasp.trim()))
    };
    with_receipt(
        &uri,
        &format!("{scheme}://{authority}/api/receipt"),
        rkey,
        travel_rule,
    )
}

fn is_valid_port(port: &str) -> bool {
    port.parse::<u16>().is_ok_and(|p| p > 0) && port.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.ends_with('.')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Validates an HTTP `Host` authority (`host` or `host:port` or `[ipv6]:port`) and determines the
/// callback URL scheme: `"http"` strictly for loopback (`127.0.0.0/8`, `[::1]`, or exact
/// `localhost`), and `"https"` for all other valid authorities.
pub(crate) fn validated_callback_authority(raw: &str) -> Option<(&str, &'static str)> {
    let h = raw.trim();
    if h.is_empty() || h.len() > 253 {
        return None;
    }
    if let Some(rest) = h.strip_prefix('[') {
        let (v6_str, tail) = rest.split_once(']')?;
        if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(is_valid_port) {
            return None;
        }
        let v6: std::net::Ipv6Addr = v6_str.parse().ok()?;
        if v6.is_unspecified() {
            return None;
        }
        let scheme = if v6.to_canonical().is_loopback() {
            "http"
        } else {
            "https"
        };
        return Some((h, scheme));
    }
    if h.contains(['[', ']']) {
        return None;
    }
    let name = match h.rsplit_once(':') {
        Some((n, port)) => {
            if n.contains(':') || !is_valid_port(port) {
                return None;
            }
            n
        }
        None => h,
    };
    if let Ok(v4) = name.parse::<std::net::Ipv4Addr>() {
        if v4.is_unspecified() {
            return None;
        }
        let scheme = if v4.is_loopback() { "http" } else { "https" };
        return Some((h, scheme));
    }
    if name.eq_ignore_ascii_case("localhost") {
        return Some((h, "http"));
    }
    is_valid_dns_name(name).then_some((h, "https"))
}

/// `GET /api/reserves`: the report, or `None` before one is published.
pub fn reserves_report(wallet: &Path) -> Option<String> {
    fs::read_to_string(reserves_path(wallet)).ok()
}

/// `POST /api/reserves/publish`.
pub fn handle_reserves_publish(
    seed: Option<&[u8; 32]>,
    wallet: &Path,
    node: SocketAddr,
    label: &str,
    pad: usize,
    csv: &str,
) -> String {
    let Some(seed) = seed else {
        return fail("Unlock the wallet first.");
    };
    match build_reserves(label, csv, &[*seed], pad, now(), node) {
        Ok(built) => {
            if let Err(e) = fs::write(reserves_path(wallet), built.report.to_text()) {
                return fail(&format!("Couldn't save the report: {e}"));
            }
            let entries: Vec<String> = built
                .entries
                .iter()
                .map(|(id, code)| {
                    format!(r#"{{"customer":"{}","entry":"{}"}}"#, json_escape(id), code)
                })
                .collect();
            format!(
                r#"{{"accepted":true,"assets":"{}","customers":{},"leaves":{},"entries":[{}]}}"#,
                built.assets_total.format_symbolic(),
                built.entries.len(),
                built.report.leaves.len(),
                entries.join(",")
            )
        }
        Err(e) => fail(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ivms101_validator_accepts_single_balanced_object_and_blocks_key_overwrite() {
        let valid = r#"{"originator":{"townName":"Hobart"}}"#;
        assert_eq!(validated_ivms101_json_value(valid), valid);
        assert_eq!(validated_ivms101_json_value(""), "null");

        // Key-overwrite / breakout attempts must collapse to "null":
        for bad in [
            r#"{},"confirmed":true,"amount":"∀ 999999.000000 XCR""#,
            r#"null,"confirmed":true"#,
            r#"{"a":1},"confirmed":true,{"b":2}"#,
            r#"{"unterminated":"str}"#,
            r#"[1,2,3]"#,
            "{\"ctrl\":\"\u{0007}\"}",
        ] {
            assert_eq!(validated_ivms101_json_value(bad), "null", "{bad}");
        }
    }

    #[test]
    fn callback_authority_enforces_https_on_non_loopback_and_rejects_malformed_hosts() {
        assert_eq!(
            validated_callback_authority("127.0.0.1:8080"),
            Some(("127.0.0.1:8080", "http"))
        );
        assert_eq!(
            validated_callback_authority("[::1]:8080"),
            Some(("[::1]:8080", "http"))
        );
        assert_eq!(
            validated_callback_authority("localhost:3000"),
            Some(("localhost:3000", "http"))
        );
        // Domain starting with "127.0.0.1." MUST NOT downgrade to cleartext http!
        assert_eq!(
            validated_callback_authority("127.0.0.1.attacker.example"),
            Some(("127.0.0.1.attacker.example", "https"))
        );
        assert_eq!(
            validated_callback_authority("pay.shop.example:8443"),
            Some(("pay.shop.example:8443", "https"))
        );
        for bad in [
            "",
            "0.0.0.0:8080",
            "[::]:8080",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "127.0.0.1:80:80",
            "evil.example.",
            "-bad.example",
            "[::1]evil",
        ] {
            assert_eq!(validated_callback_authority(bad), None, "{bad}");
        }
    }
}
