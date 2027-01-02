// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Merchant checkout status formatting and customer fee sponsorship (`POST /api/cover-fee`).

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_http_kit::json_escape;
use xcr_primitives::{Address, Amount, ChainDomain};
use xcr_sdk::EncryptedActivityLog;

use crate::checkout_index::CLAIM_FEE_KIND;
use crate::invoices::{is_valid_invoice_token, memo_invoice_token};

/// Smallest payment the shop covers the network fee for (0.01 XCR = 1 chip).
pub const COVER_FEE_MIN_PAYMENT_BITS: u128 = xcr_primitives::BITS_PER_CHIP;

/// The checkout's answer for invoice `inv`: paid once what was paid towards it reaches the price
/// the shop set (`expected_bits`). An invoice with no price from the shop is never paid, whatever
/// arrived for it.
pub fn checkout_answer(inv: &str, expected_bits: Option<u128>, settled_bits: u128) -> String {
    match expected_bits {
        Some(expected) if settled_bits >= expected => format!(
            r#"{{"paid":true,"amount":"{}","invoice":"{}"}}"#,
            Amount::from_bits(settled_bits).format_symbolic(),
            json_escape(inv)
        ),
        _ => r#"{"paid":false}"#.to_owned(),
    }
}

/// Result of sponsoring a customer's network fee (`POST /api/cover-fee`).
pub struct CoveredFeeOutcome {
    pub json: String,
    pub settled: Option<(Amount, String, String)>,
}

/// Validates and sponsors an `xcrfeecover1_…` payment to `shop_addr`.
pub fn sponsor_covered_payment(
    seed: Option<&[u8; 32]>,
    chain: Option<ChainDomain>,
    shop_addr: Option<Address>,
    node_addr: SocketAddr,
    code: &str,
) -> CoveredFeeOutcome {
    let fail = |e: &str| CoveredFeeOutcome {
        json: format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(e)),
        settled: None,
    };
    let (Some(seed), Some(chain)) = (seed, chain) else {
        return fail("The shop's wallet is locked. Ask the shop to unlock it.");
    };
    let Some(req) = xcr_sdk::merchant_checkout::FeeCoverRequest::from_code(&chain, code) else {
        return fail("That isn't a covered-fee request.");
    };
    let Some(account_addr) = shop_addr else {
        return fail("wallet is locked");
    };
    if req.recipient != account_addr {
        return fail("This shop only covers fees for payments to itself.");
    };
    if req.amount.bits() < COVER_FEE_MIN_PAYMENT_BITS {
        return fail("This shop covers fees for payments of 0.01 XCR or more.");
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    match xcr_wallet::payments::cover_fee_with_seed(seed, &req, now, node_addr) {
        Ok(msg) => {
            let memo = if req.invoice.is_empty() {
                String::from("fee covered")
            } else {
                format!("{} (fee covered)", req.invoice)
            };
            let payer = req.payer().short_hex();
            let json = format!(
                r#"{{"accepted":true,"message":"{}","amount":"{}","tx":"{}"}}"#,
                json_escape(&msg),
                req.amount.format_symbolic(),
                req.spend_id(&chain)
            );
            CoveredFeeOutcome {
                json,
                settled: Some((req.amount, payer, memo)),
            }
        }
        Err(e) => fail(&e),
    }
}

/// True if a received payment's memo is for order `reference`, exactly: `ORDER-1` never matches
/// a payment for `ORDER-10`.
pub fn memo_names_reference(memo: &str, reference: &str) -> bool {
    is_valid_invoice_token(reference) && memo_invoice_token(memo) == Some(reference)
}

/// What payers have paid towards `reference`, in bits, computed directly from an activity log.
pub fn paid_towards_reference(log: &EncryptedActivityLog, reference: &str) -> u128 {
    log.entries()
        .iter()
        .filter(|e| {
            (e.kind == "received" || e.kind == CLAIM_FEE_KIND)
                && memo_names_reference(&e.memo, reference)
        })
        .map(|e| e.amount.bits())
        .fold(0u128, u128::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payment_counts_for_what_the_payer_paid_and_not_a_bit_more() {
        let dir = std::env::temp_dir().join(format!(
            "xcr-pos-paid-towards-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        xcr_sdk::owner_only::ensure_owner_only_dir(&dir).unwrap();
        let path = dir.join("w.history");
        let seed = [7u8; 32];
        let add = |kind: &str, bits: u128, memo: &str| {
            EncryptedActivityLog::append_and_persist(
                &path,
                &seed,
                kind,
                Amount::from_bits(bits),
                "peer".to_owned(),
                memo,
            );
        };
        add("received", 9_990, "ORDER-1");
        add(CLAIM_FEE_KIND, 10, "ORDER-1");
        add("received", 1, "ORDER-2");
        add("sent", 5_000, "ORDER-1");
        add(CLAIM_FEE_KIND, 10, "ORDER-10");
        let log = EncryptedActivityLog::load(&path, &seed);
        assert_eq!(paid_towards_reference(&log, "ORDER-1"), 10_000);
        assert_eq!(paid_towards_reference(&log, "ORDER-2"), 1);
        assert_eq!(paid_towards_reference(&log, "ORDER-10"), 10);
        assert_eq!(paid_towards_reference(&log, ""), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tiny_payment_does_not_pay_an_order() {
        let price = 4_950_000;
        assert!(checkout_answer("ORDER-1", Some(price), price).contains(r#""paid":true"#));
        assert!(checkout_answer("ORDER-1", Some(price), price + 1).contains(r#""paid":true"#));
        assert_eq!(
            checkout_answer("ORDER-1", Some(price), price - 1),
            r#"{"paid":false}"#
        );
        assert_eq!(
            checkout_answer("ORDER-1", Some(price), 1),
            r#"{"paid":false}"#
        );
        assert_eq!(checkout_answer("ORDER-1", None, price), r#"{"paid":false}"#);
    }

    #[test]
    fn checkout_status_matches_the_reference_exactly() {
        assert!(memo_names_reference("ORDER-1", "ORDER-1"));
        assert!(memo_names_reference("ORDER-1: Coffee", "ORDER-1"));
        assert!(memo_names_reference("ORDER-1 (fee covered)", "ORDER-1"));
        assert!(memo_names_reference("ORDER-10", "ORDER-10"));

        assert!(!memo_names_reference("ORDER-100", "ORDER-10"));
        assert!(!memo_names_reference("ORDER-100: Coffee", "ORDER-10"));
        assert!(!memo_names_reference("ORDER-10", "ORDER-1"));
        assert!(!memo_names_reference("ORDER-10: Coffee", "ORDER-1"));
        assert!(!memo_names_reference("ORDER-10 (fee covered)", "ORDER-1"));
        assert!(!memo_names_reference("RE-ORDER-1", "ORDER-1"));
        assert!(!memo_names_reference("Coffee for ORDER-1", "ORDER-1"));
        assert!(!memo_names_reference("ORDER-1", "ORDER-10"));
        assert!(!memo_names_reference("order-1", "ORDER-1"));
        assert!(!memo_names_reference(
            "ORDER-1 (fee covered) extra",
            "ORDER-1"
        ));
        assert!(!memo_names_reference("", ""));
        assert!(!memo_names_reference("fee covered", ""));
    }
}
