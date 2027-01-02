// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Stateless-MAC `HTTP 402 Payment Required` challenges and single-use anti-replay verification
//! (`Http402Challenge`, `Http402Credential`, `Http402Gate`).
//!
//! # Post-Launch Change Impact: `[INTEROP-FROZEN]`
//!
//! Changing the `XCR-402` `WWW-Authenticate` / `Authorization` header syntax, JSON body fields,
//! or stateless MAC input format breaks deployed HTTP 402 clients and gateways.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub use xcr_contracts::gateway_interop::{
    DEFAULT_402_TTL_SECS, Http402Challenge, Http402Credential, escape_attr, parse_kv_attributes,
};
use xcr_contracts::gateway_interop::{
    format_http402_challenge_id, http402_challenge_mac, verify_http402_challenge_mac,
};
use xcr_crypto::{os_random_16, os_random_32, zeroize_bytes};
use xcr_primitives::Amount;

/// Maximum redeemed challenge / tx IDs kept in the anti-replay window before FIFO eviction.
pub const MAX_REDEEMED_CHALLENGES: usize = 8_192;

/// Stateless-MAC + single-use replay guard for `HTTP 402` API endpoints.
pub struct Http402Gate {
    secret: [u8; 32],
    recipient: String,
    network: String,
    resource_prices: BTreeMap<String, Amount>,
    issued_amounts: BTreeMap<String, (String, u128, u64)>,
    issued_order: VecDeque<String>,
    redeemed_challenges: BTreeSet<String>,
    redeemed_txs: BTreeSet<String>,
    redeemed_order: VecDeque<(String, String, u64)>,
}

impl Drop for Http402Gate {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

impl Http402Gate {
    pub fn new(recipient: String, network: impl Into<String>) -> Self {
        Self::with_secret(os_random_32(), recipient, network)
    }

    pub fn with_secret(secret: [u8; 32], recipient: String, network: impl Into<String>) -> Self {
        Self {
            secret,
            recipient,
            network: network.into(),
            resource_prices: BTreeMap::new(),
            issued_amounts: BTreeMap::new(),
            issued_order: VecDeque::new(),
            redeemed_challenges: BTreeSet::new(),
            redeemed_txs: BTreeSet::new(),
            redeemed_order: VecDeque::new(),
        }
    }

    pub fn set_resource_price(&mut self, resource: impl Into<String>, min_price: Amount) {
        let key = resource.into();
        let canonical = if key.starts_with('/') {
            crate::reverse_proxy::split_and_validate_target(&key)
                .map(|(clean, _)| {
                    if clean == "/" {
                        clean
                    } else {
                        clean.trim_end_matches('/').to_owned()
                    }
                })
                .unwrap_or(key)
        } else {
            key
        };
        self.resource_prices.insert(canonical, min_price);
    }

    /// Returns the configured minimum price for `resource` (checking exact match first, then
    /// canonical path / longest segment-prefix match for `/` paths).
    pub fn resource_price(&self, resource: &str) -> Option<Amount> {
        if let Some(exact) = self.resource_prices.get(resource).copied() {
            return Some(exact);
        }
        if !resource.starts_with('/') {
            return None;
        }
        let (clean, _) = crate::reverse_proxy::split_and_validate_target(resource).ok()?;
        let norm = if clean == "/" {
            clean.as_str()
        } else {
            clean.trim_end_matches('/')
        };
        if let Some(exact) = self.resource_prices.get(norm).copied() {
            return Some(exact);
        }
        let mut best: Option<(usize, Amount)> = None;
        for (prefix, price) in &self.resource_prices {
            if !prefix.starts_with('/') {
                continue;
            }
            let matches = if prefix == "/" {
                norm.starts_with('/')
            } else {
                norm == prefix
                    || (norm.starts_with(prefix.as_str())
                        && norm.as_bytes().get(prefix.len()) == Some(&b'/'))
            };
            if matches && best.is_none_or(|(len, _)| prefix.len() >= len) {
                best = Some((prefix.len(), *price));
            }
        }
        best.map(|(_, amt)| amt)
    }

    pub fn issued_count(&self) -> usize {
        self.issued_amounts.len()
    }

    fn compute_mac(
        &self,
        challenge_id: &str,
        resource: &str,
        amount_bits: u128,
        expires_unix: u64,
    ) -> String {
        http402_challenge_mac(
            &self.secret,
            challenge_id,
            resource,
            &self.recipient,
            amount_bits,
            &self.network,
            expires_unix,
        )
    }

    pub fn issue_challenge(
        &mut self,
        resource: &str,
        amount: Amount,
        now_unix: u64,
    ) -> Http402Challenge {
        let nonce = os_random_16();
        let id = format_http402_challenge_id(&nonce);
        let expires_unix = now_unix.saturating_add(DEFAULT_402_TTL_SECS);
        let mac_hex = self.compute_mac(&id, resource, amount.bits(), expires_unix);

        if self.issued_amounts.len() >= MAX_REDEEMED_CHALLENGES {
            while let Some(front) = self.issued_order.front() {
                let expired = self
                    .issued_amounts
                    .get(front)
                    .is_none_or(|(_, _, exp)| *exp <= now_unix);
                if expired {
                    if let Some(old_id) = self.issued_order.pop_front() {
                        self.issued_amounts.remove(&old_id);
                    }
                } else {
                    break;
                }
            }
            while self.issued_amounts.len() >= MAX_REDEEMED_CHALLENGES {
                let Some(old_id) = self.issued_order.pop_front() else {
                    self.issued_amounts.clear();
                    break;
                };
                self.issued_amounts.remove(&old_id);
            }
        }
        self.issued_amounts.insert(
            id.clone(),
            (resource.to_owned(), amount.bits(), expires_unix),
        );
        self.issued_order.push_back(id.clone());

        Http402Challenge {
            challenge_id: id,
            resource: resource.to_owned(),
            recipient: self.recipient.clone(),
            amount,
            network: self.network.clone(),
            expires_unix,
            mac_hex,
        }
    }

    pub fn check_credential_mac(
        &self,
        cred: &Http402Credential,
        expected_resource: &str,
        expected_min_amount: Amount,
        now_unix: u64,
    ) -> Result<u128, &'static str> {
        if cred.expires_unix <= now_unix {
            return Err("402 challenge has expired");
        }
        if cred.resource != expected_resource {
            return Err("402 credential resource mismatch");
        }
        if cred.tx_id.len() < 16 {
            return Err("invalid transaction id");
        }
        if self.redeemed_challenges.contains(&cred.challenge_id)
            || self.redeemed_txs.contains(&cred.tx_id)
        {
            return Err("402 payment credential already redeemed (replay rejected)");
        }
        let configured_bits = self
            .resource_price(expected_resource)
            .map_or(0, |a| a.bits());
        let min_floor_bits = expected_min_amount.bits().max(configured_bits).max(1);

        let minted_bits =
            if let Some((res, bits, exp)) = self.issued_amounts.get(&cred.challenge_id) {
                if res != expected_resource || *exp != cred.expires_unix {
                    return Err("402 challenge metadata mismatch");
                }
                *bits
            } else {
                cred.paid_bits
            };

        if !verify_http402_challenge_mac(
            &self.secret,
            &cred.challenge_id,
            &cred.resource,
            &self.recipient,
            minted_bits,
            &self.network,
            cred.expires_unix,
            &cred.mac_hex,
        ) {
            return Err("invalid 402 challenge MAC");
        }
        let required_bits = minted_bits.max(min_floor_bits);
        if cred.paid_bits < required_bits {
            return Err("settled payment amount is below required 402 resource price");
        }
        Ok(required_bits)
    }

    pub fn verify_and_redeem(
        &mut self,
        cred: &Http402Credential,
        expected_resource: &str,
        expected_min_amount: Amount,
        settled_bits: u128,
        now_unix: u64,
    ) -> Result<(), &'static str> {
        let required_bits =
            self.check_credential_mac(cred, expected_resource, expected_min_amount, now_unix)?;
        if settled_bits < required_bits {
            return Err("settled payment amount is below required 402 resource price");
        }

        if self.redeemed_order.len() >= MAX_REDEEMED_CHALLENGES {
            let mut retained = VecDeque::with_capacity(self.redeemed_order.len());
            while let Some((old_c, old_tx, exp)) = self.redeemed_order.pop_front() {
                if exp <= now_unix {
                    self.redeemed_challenges.remove(&old_c);
                    self.redeemed_txs.remove(&old_tx);
                } else {
                    retained.push_back((old_c, old_tx, exp));
                }
            }
            self.redeemed_order = retained;
            if self.redeemed_order.len() >= MAX_REDEEMED_CHALLENGES {
                return Err("too many active 402 redemptions in replay window; try again shortly");
            }
        }
        self.issued_amounts.remove(&cred.challenge_id);
        self.redeemed_challenges.insert(cred.challenge_id.clone());
        self.redeemed_txs.insert(cred.tx_id.clone());
        self.redeemed_order.push_back((
            cred.challenge_id.clone(),
            cred.tx_id.clone(),
            cred.expires_unix,
        ));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_402_challenge_roundtrip_dust_rejection_and_anti_replay() {
        let mut gate = Http402Gate::with_secret(
            [0x55; 32],
            "address/private:demo_recipient".to_owned(),
            "xcr-mainnet-2027",
        );
        let price = Amount::from_chips(25).unwrap();
        let now = 1_800_000_000;
        let ch = gate.issue_challenge("/api/v1/inference", price, now);

        let hdr = ch.to_www_authenticate_header();
        let parsed = Http402Challenge::parse_header(&hdr).expect("parse XCR-402 header");
        assert_eq!(parsed, ch);

        let cred = Http402Credential {
            challenge_id: ch.challenge_id.clone(),
            tx_id: "aa".repeat(32),
            paid_bits: price.bits(),
            resource: "/api/v1/inference".to_owned(),
            expires_unix: ch.expires_unix,
            mac_hex: ch.mac_hex.clone(),
        };

        assert!(
            gate.verify_and_redeem(&cred, "/api/v1/inference", price, 1, now + 5)
                .is_err()
        );
        assert!(
            gate.verify_and_redeem(&cred, "/api/v1/inference", price, price.bits(), now + 5)
                .is_ok()
        );
        assert!(
            gate.verify_and_redeem(&cred, "/api/v1/inference", price, price.bits(), now + 6)
                .is_err()
        );
    }

    #[test]
    fn http402_gate_caps_issued_amounts_and_enforces_configured_resource_prices() {
        let mut gate = Http402Gate::with_secret(
            [0x66; 32],
            "address/private:shop".to_owned(),
            "xcr-mainnet-2027",
        );
        let configured = Amount::from_chips(50).unwrap();
        gate.set_resource_price("/v1/pro", configured);
        let now = 1_800_000_000;

        for _ in 0..(MAX_REDEEMED_CHALLENGES + 500) {
            let _ = gate.issue_challenge("/v1/pro", configured, now);
        }
        assert!(gate.issued_count() <= MAX_REDEEMED_CHALLENGES);

        let underpriced = gate.issue_challenge("/v1/pro", Amount::from_chips(1).unwrap(), now);
        let cred = Http402Credential {
            challenge_id: underpriced.challenge_id,
            tx_id: "bb".repeat(32),
            paid_bits: Amount::from_chips(1).unwrap().bits(),
            resource: "/v1/pro".to_owned(),
            expires_unix: underpriced.expires_unix,
            mac_hex: underpriced.mac_hex,
        };
        assert!(
            gate.verify_and_redeem(&cred, "/v1/pro", Amount::from_bits(1), 500_000, now + 1)
                .is_err()
        );
    }
}
