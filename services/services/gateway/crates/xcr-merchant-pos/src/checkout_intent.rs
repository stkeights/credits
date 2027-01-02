// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Merchant-signed checkout intents (`CheckoutIntent`, `sign_checkout_intent`),
//! delegated to [`xcr_contracts::gateway_interop`].
//!
//! # Post-Launch Change Impact: `[INTEROP-FROZEN]`
//!
//! Changing the `xcr-checkout-intent.v1.*` HMAC-SHA256 message format or query parameters breaks
//! existing merchant servers and checkout pay-button integrations.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

pub use xcr_contracts::gateway_interop::{
    CheckoutIntent, MAX_CHECKOUT_INTENT_SECS, sign_checkout_intent,
};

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
            xcr_sdk::hex_encode(&crate::hmac::hmac_sha256(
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
