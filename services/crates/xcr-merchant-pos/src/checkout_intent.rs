// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! Merchant-signed checkout intents (`CheckoutIntent`, `sign_checkout_intent`).
//!
//! # Post-Launch Change Impact: `[INTEROP-FROZEN]`
//!
//! Changing the `xcr-checkout-intent.v1.*` HMAC-SHA256 message format or query parameters breaks
//! existing merchant servers and checkout pay-button integrations.
//! See `xcr-org/.github/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use xcr_crypto::ct_eq_slice;
use xcr_http_kit::{percent_decode, query_param};

use crate::hmac::hmac_sha256;

/// The longest a checkout intent may be valid for: 30 days.
pub const MAX_CHECKOUT_INTENT_SECS: u64 = 30 * 86_400;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn checkout_intent_message(invoice: &str, amount_bits: u64, expires_unix: u64) -> String {
    format!("xcr-checkout-intent.v1.{amount_bits}.{expires_unix}.{invoice}")
}

/// Signs a checkout intent: the merchant's server says order `invoice` costs `amount_bits`
/// (1 XCR = 1,000,000 bits) and can be paid until `expires_unix`. Returns the 64-hex `sig`:
/// `HMAC-SHA256(secret, "xcr-checkout-intent.v1.{amount_bits}.{expires_unix}.{invoice}")`.
pub fn sign_checkout_intent(
    secret: &str,
    invoice: &str,
    amount_bits: u64,
    expires_unix: u64,
) -> String {
    hex(&hmac_sha256(
        secret.as_bytes(),
        checkout_intent_message(invoice, amount_bits, expires_unix).as_bytes(),
    ))
}

/// A merchant-signed checkout intent, as the pay button passes it to `GET /api/invoice-uri`
/// and `GET /api/checkout-status`: `invoice`, `amount_bits`, `expires` and `sig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckoutIntent {
    pub invoice: String,
    pub amount_bits: u64,
    pub expires_unix: u64,
    pub sig: String,
}

impl CheckoutIntent {
    /// A new intent signed with `secret` ([`sign_checkout_intent`]).
    pub fn sign(secret: &str, invoice: &str, amount_bits: u64, expires_unix: u64) -> Self {
        Self {
            invoice: invoice.to_owned(),
            amount_bits,
            expires_unix,
            sig: sign_checkout_intent(secret, invoice, amount_bits, expires_unix),
        }
    }

    /// The intent in a query string, if it has one (`sig` present).
    pub fn from_query(query: &str) -> Option<Self> {
        let get = |k: &str| query_param(query, k).map(percent_decode);
        let sig = get("sig")?;
        Some(Self {
            invoice: get("invoice").unwrap_or_default(),
            amount_bits: get("amount_bits").and_then(|v| v.parse().ok()).unwrap_or(0),
            expires_unix: get("expires").and_then(|v| v.parse().ok()).unwrap_or(0),
            sig,
        })
    }

    /// The intent as query parameters.
    pub fn to_query(&self) -> String {
        format!(
            "invoice={}&amount_bits={}&expires={}&sig={}",
            xcr_sdk::url_encode(&self.invoice),
            self.amount_bits,
            self.expires_unix,
            self.sig
        )
    }

    /// Checks the intent was signed with `secret` and is still open at `now_unix`.
    pub fn verify(&self, secret: &str, now_unix: u64) -> Result<(), &'static str> {
        if secret.is_empty() {
            return Err(
                "this shop has no checkout secret (--webhook-secret-file or XCR_WEBHOOK_SECRET), so it cannot take checkout intents",
            );
        }
        if self.invoice.len() < 4
            || self.invoice.len() > 128
            || self.invoice.contains(':')
            || self.invoice.contains(" (fee covered)")
            || self.invoice.chars().any(char::is_control)
        {
            return Err(
                "an invoice is 4 to 128 printable characters without ':' or ' (fee covered)'",
            );
        }
        if self.amount_bits == 0 {
            return Err("a checkout intent needs a price");
        }
        let want = sign_checkout_intent(secret, &self.invoice, self.amount_bits, self.expires_unix);
        if !ct_eq_slice(self.sig.to_ascii_lowercase().as_bytes(), want.as_bytes()) {
            return Err("the checkout intent's signature does not match");
        }
        if self.expires_unix <= now_unix {
            return Err("the checkout intent has expired");
        }
        if self.expires_unix - now_unix > MAX_CHECKOUT_INTENT_SECS {
            return Err("a checkout intent may be valid for 30 days at most");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkout_intents_verify_only_as_signed_and_while_open() {
        let secret = "whsec_merchant_secret";
        let now = 1_765_000_000;
        let intent = CheckoutIntent::sign(secret, "ORDER-1042", 4_950_000, now + 900);
        assert_eq!(intent.verify(secret, now), Ok(()));
        let back = CheckoutIntent::from_query(&format!("memo=x&{}", intent.to_query())).unwrap();
        assert_eq!(back, intent);
        assert_eq!(
            intent.sig,
            hex(&hmac_sha256(
                secret.as_bytes(),
                format!("xcr-checkout-intent.v1.4950000.{}.ORDER-1042", now + 900).as_bytes()
            ))
        );

        let tamper = |f: &dyn Fn(&mut CheckoutIntent)| {
            let mut t = intent.clone();
            f(&mut t);
            t.verify(secret, now)
        };
        assert!(tamper(&|t| t.amount_bits = 1).is_err());
        assert!(tamper(&|t| t.invoice = String::from("ORDER-1043")).is_err());
        assert!(tamper(&|t| t.expires_unix += 1).is_err());
        assert!(tamper(&|t| t.sig = "0".repeat(64)).is_err());
        assert!(intent.verify("another_shop_secret", now).is_err());
        assert!(intent.verify("", now).is_err());
        assert!(intent.verify(secret, now + 900).is_err());
        let forever = CheckoutIntent::sign(secret, "ORDER-1042", 4_950_000, now + 31 * 86_400);
        assert!(forever.verify(secret, now).is_err());
        assert!(
            CheckoutIntent::sign(secret, "ORDER-1", 0, now + 60)
                .verify(secret, now)
                .is_err()
        );
        assert!(
            CheckoutIntent::sign(secret, "AB", 5, now + 60)
                .verify(secret, now)
                .is_err()
        );
        assert!(CheckoutIntent::from_query("invoice=ORDER-1&amount_bits=5").is_none());
    }
}
