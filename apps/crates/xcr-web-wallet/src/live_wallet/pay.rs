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

//! Sending payments: the code this wallet asks payers to scan, resolving who a payment is for,
//! and paying one recipient or a batch.

use std::time::Duration;

use xcr_bulletproofs::BulletproofRange64;
use xcr_crypto::{
    Scalar, StealthMetaAddress, derive_stealth_output_with_memo_key, domain_hash, seal_stealth_memo,
    zeroize_bytes,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Amount, FeeSplit, Transaction, TransactionKind};
use xcr_sdk::{EncryptedActivityLog, parse_decimal_xcr};

use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::json_escape;

/// Splits a legacy `dest:amount[:memo]` leg even when `dest` contains colons (such as
/// `address/private:...` or `xcr:...`).
fn split_legacy_batch_leg(leg: &str) -> Option<(String, String, String)> {
    let trimmed = leg.trim();
    if trimmed.is_empty() {
        return None;
    }
    let colons: Vec<usize> = trimmed.match_indices(':').map(|(i, _)| i).collect();
    if colons.is_empty() {
        return None;
    }
    // Try matching `dest:amount:memo` (last 2 colons) first, then `dest:amount` (last colon).
    if colons.len() >= 2 {
        let c1 = colons[colons.len() - 2];
        let c2 = colons[colons.len() - 1];
        let dest = trimmed[..c1].trim();
        let amt = trimmed[c1 + 1..c2].trim();
        let memo = trimmed[c2 + 1..].trim();
        if !dest.is_empty() && parse_decimal_xcr(amt).is_some() {
            return Some((
                dest.to_owned(),
                amt.to_owned(),
                if memo.is_empty() {
                    "Batch".to_owned()
                } else {
                    memo.to_owned()
                },
            ));
        }
    }
    let last = *colons.last()?;
    let dest = trimmed[..last].trim();
    let amt = trimmed[last + 1..].trim();
    if !dest.is_empty() {
        return Some((dest.to_owned(), amt.to_owned(), "Batch".to_owned()));
    }
    None
}

/// Parses a strict JSON array of payment legs: `[{"to":"...","amount":"1.50","memo":"..."}, ...]`.
pub(super) fn parse_pay_multi_json_array(raw: &str) -> Result<Vec<(String, String, String)>, String> {
    let s = raw.trim();
    if !xcr_http_kit::is_valid_json(s) {
        return Err("malformed JSON batch payload".into());
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let skip_ws = |idx: &mut usize| {
        while *idx < bytes.len() && matches!(bytes[*idx], b' ' | b'\t' | b'\r' | b'\n') {
            *idx += 1;
        }
    };
    skip_ws(&mut i);
    if bytes.get(i) != Some(&b'[') {
        return Err("expected JSON array of payment legs".into());
    }
    i += 1;
    let mut legs = Vec::new();
    skip_ws(&mut i);
    if bytes.get(i) == Some(&b']') {
        return Ok(legs);
    }
    loop {
        skip_ws(&mut i);
        if bytes.get(i) != Some(&b'{') {
            return Err("each batch leg must be a JSON object".into());
        }
        let start = i;
        let mut depth = 0usize;
        let mut in_str = false;
        let mut esc = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else {
                match b {
                    b'"' => in_str = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        let obj = &s[start..i];
        let dest = xcr_http_kit::extract_json_str(obj, "to")
            .or_else(|| xcr_http_kit::extract_json_str(obj, "recipient"))
            .unwrap_or_default();
        let amount = xcr_http_kit::extract_json_str(obj, "amount").unwrap_or_default();
        let memo = xcr_http_kit::extract_json_str(obj, "memo")
            .or_else(|| xcr_http_kit::extract_json_str(obj, "invoice"))
            .unwrap_or_else(|| "Batch".to_owned());
        legs.push((dest.trim().to_owned(), amount.trim().to_owned(), memo));
        skip_ws(&mut i);
        match bytes.get(i) {
            Some(&b',') => i += 1,
            Some(&b']') => break,
            _ => return Err("malformed JSON array of payment legs".into()),
        }
    }
    Ok(legs)
}

/// Resolves the effective payment amount when both an explicit amount and a URI-embedded amount
/// may be present, refusing conflicting non-zero values rather than silently overriding one.
pub(super) fn resolve_effective_amount(
    explicit_amount: Option<Amount>,
    uri_amount: Option<Amount>,
) -> Result<Amount, &'static str> {
    let uri_amt = uri_amount.filter(|a| !a.is_zero());
    let exp_amt = explicit_amount.filter(|a| !a.is_zero());
    match (exp_amt, uri_amt) {
        (Some(explicit), Some(uri)) if explicit != uri => Err(
            "explicit payment amount conflicts with amount embedded in recipient URI — make them match or omit one",
        ),
        (Some(explicit), _) => Ok(explicit),
        (None, Some(uri)) => Ok(uri),
        (None, None) => Err("invalid XCR amount"),
    }
}

impl LiveWalletGateway {
    /// Resolves a recipient (or, when it's blank, the invoice text) with the resolver every
    /// wallet shares, using this wallet's saved contacts and node. Unrecognised text is an
    /// error, never a hashed address.
    /// What this wallet asks payers to scan: its short code (`xcrsid1_`) once its stealth address
    /// is published to the node, giving a small QR code; otherwise the full address. Returns
    /// `None` when the wallet has never been unlocked and has no verified merchant address yet.
    pub(super) fn receive_code(&mut self) -> Option<String> {
        let meta = self.stealth_meta.clone()?;
        if let Some(code) = &self.published_short_code
            && *code == meta.short_code()
        {
            return Some(code.clone());
        }
        if self
            .last_publish_attempt
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(15))
        {
            self.last_publish_attempt = Some(std::time::Instant::now());
            if let Ok(NodeRpcResponse::StealthAddressPublished { id }) = rpc_call(
                self.node_addr,
                &NodeRpcRequest::PublishStealthAddress {
                    meta_bytes: meta.to_bytes(),
                },
                Duration::from_millis(1_500),
            ) && id == meta.id()
            {
                let code = meta.short_code();
                self.published_short_code = Some(code.clone());
                return Some(code);
            }
        }
        Some(meta.to_uri())
    }

    pub(super) fn resolve_target(
        &self,
        raw: &str,
        invoice_fallback: &str,
    ) -> Result<(StealthMetaAddress, Option<Amount>, Option<String>), String> {
        let target = if raw.trim().is_empty() {
            invoice_fallback
        } else {
            raw
        };
        xcr_wallet::resolve_recipient_destination(Some(&self.wallet_path), target, self.node_addr)
            .map_err(|e| e.to_string())
    }

    pub(super) fn handle_pay(
        &mut self,
        base_amount: Option<Amount>,
        invoice: &str,
        recipient: &str,
    ) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"accepted":false,"error":"wallet is locked — enter passphrase first"}"#
                .to_owned();
        };
        let master_seed = seed_guard.as_bytes();
        let fee = Amount::from_bits(500);

        let (target_meta, uri_amt, uri_memo) = match self.resolve_target(recipient, invoice) {
            Ok(t) => t,
            Err(e) => {
                return format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(&e));
            }
        };
        let amount = match resolve_effective_amount(base_amount, uri_amt) {
            Ok(a) => a,
            Err(e) => {
                return format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(e));
            }
        };

        let mut kp = xcr_sdk::account_keypair(master_seed);
        let account_addr = self.account_addr.unwrap_or_else(|| kp.address());

        let Ok(NodeRpcResponse::AccountInfo {
            found: true, nonce, ..
        }) = rpc_call(
            self.node_addr,
            &NodeRpcRequest::GetAccount {
                address: account_addr,
            },
            LIVE_RPC_TIMEOUT,
        )
        else {
            return r#"{"accepted":false,"error":"wallet Pocket not found on target node"}"#
                .to_owned();
        };

        let effective_memo = if !invoice.trim().is_empty() {
            invoice.trim().to_owned()
        } else {
            uri_memo.unwrap_or_default()
        };

        let mut eph_seed = domain_hash(
            "XCR.CLI.EPH.V1",
            &[
                master_seed,
                &nonce.to_le_bytes(),
                recipient.as_bytes(),
                effective_memo.as_bytes(),
            ],
        )
        .0;
        let Some((stealth_out, _stealth_tweak, mut memo_key)) =
            derive_stealth_output_with_memo_key(&target_meta, &eph_seed)
        else {
            zeroize_bytes(&mut eph_seed);
            return r#"{"accepted":false,"ok":false,"error":"recipient stealth address has an invalid ML-KEM key"}"#
                .to_owned();
        };
        zeroize_bytes(&mut eph_seed);

        // The blinding and the proof's randomness come from the output's memo key, never from
        // `stealth_tweak`, which the recipient publishes when it claims (XCR-07).
        let gamma =
            Scalar::hash_from_parts("XCR.GW.BP_GAMMA.V2", &[&memo_key, &nonce.to_le_bytes()]);
        let mut bp_seed = domain_hash("XCR.GW.BP_SEED.V2", &[&memo_key, &nonce.to_le_bytes()]).0;
        let Some((v_commit, bp_proof)) = BulletproofRange64::prove(amount, gamma, 64, &bp_seed)
        else {
            zeroize_bytes(&mut bp_seed);
            zeroize_bytes(&mut memo_key);
            return r#"{"accepted":false,"error":"Bulletproof prove failed"}"#.to_owned();
        };
        zeroize_bytes(&mut bp_seed);
        let bp_bytes = bp_proof.to_bytes();

        let commitment_hash = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&v_commit.to_bytes()]);
        let kind = TransactionKind::FastTransfer {
            from: account_addr,
            to_stealth: stealth_out.one_time_address,
            stealth_view_tag: stealth_out.view_tag,
            amount,
            fee,
            nonce,
            commitment: commitment_hash,
            innocence_nullifier: None,
        };
        let (tx_id, sig_bytes) =
            xcr_sdk::sign_fast_transfer(&seed_guard.chain_domain(), &mut kp, &kind);

        let req = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: Transaction {
                id: tx_id,
                kind,
                signature_bytes: sig_bytes,
            },
            value_commitment: v_commit.to_bytes(),
            bulletproof_672: bp_bytes.clone(),
        };

        let out = match rpc_call(self.node_addr, &req, LIVE_RPC_TIMEOUT) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: true,
                tx_id,
                finality_latency_ms,
                fee_worker,
                fee_burned,
                new_state_root,
                ..
            }) => {
                let encrypted_memo = seal_stealth_memo(&memo_key, &effective_memo);
                let announce_err = match rpc_call(
                    self.node_addr,
                    &NodeRpcRequest::AnnounceStealthOutputV2 {
                        one_time_address: stealth_out.one_time_address,
                        ephemeral_pub: stealth_out.ephemeral_pub,
                        view_tag: stealth_out.view_tag,
                        encrypted_memo,
                        kem_ciphertext: stealth_out.kem_ciphertext.clone(),
                    },
                    Duration::from_millis(2_500),
                ) {
                    Ok(NodeRpcResponse::AckStealthAnnounce) => None,
                    Ok(other) => Some(format!("unexpected stealth announce reply: {other:?}")),
                    Err(e) => Some(format!("stealth output announcement failed: {e}")),
                };
                self.last_stealth_sweep = None;
                EncryptedActivityLog::append_and_persist(
                    &self.sidecar_path("history"),
                    master_seed,
                    "sent",
                    amount,
                    tx_id.to_hex(),
                    &effective_memo,
                );
                let fs = FeeSplit::compute(fee);
                match announce_err {
                    None => format!(
                        r#"{{"accepted":true,"tx_id":"{}","latency_ms":{},"bulletproof_bytes":{},"fee_worker":"{}","fee_endurance":"{}","fee_burned":"{}","decrypted_invoice":"{}","state_root":"{}","announce_ok":true}}"#,
                        tx_id,
                        finality_latency_ms,
                        bp_bytes.len(),
                        fee_worker,
                        fs.endurance_deposit,
                        fee_burned,
                        json_escape(&effective_memo),
                        new_state_root
                    ),
                    Some(warn) => format!(
                        r#"{{"accepted":true,"tx_id":"{}","latency_ms":{},"bulletproof_bytes":{},"fee_worker":"{}","fee_endurance":"{}","fee_burned":"{}","decrypted_invoice":"{}","state_root":"{}","announce_ok":false,"announce_warning":"{}"}}"#,
                        tx_id,
                        finality_latency_ms,
                        bp_bytes.len(),
                        fee_worker,
                        fs.endurance_deposit,
                        fee_burned,
                        json_escape(&effective_memo),
                        new_state_root,
                        json_escape(&warn)
                    ),
                }
            }
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: false,
                message,
                ..
            }) => format!(
                r#"{{"accepted":false,"error":"{}"}}"#,
                json_escape(&message)
            ),
            Ok(other) => format!(
                r#"{{"accepted":false,"error":"{}"}}"#,
                json_escape(&format!("{other:?}"))
            ),
            Err(e) => format!(
                r#"{{"accepted":false,"error":"RPC error: {}"}}"#,
                json_escape(&e.to_string())
            ),
        };
        zeroize_bytes(&mut memo_key);
        out
    }

    pub(super) fn handle_pay_multi(&mut self, batch_raw: &str, body_raw: &str) -> String {
        if self.unlocked_seed.is_none() {
            return r#"{"ok":false,"error":"wallet is locked — enter passphrase first"}"#.to_owned();
        }
        let trimmed_body = body_raw.trim();
        let parsed_legs: Vec<(String, String, String)> = if trimmed_body.starts_with('[') {
            match parse_pay_multi_json_array(trimmed_body) {
                Ok(v) => v,
                Err(e) => {
                    return format!(
                        r#"{{"ok":false,"error":"{}: nothing was sent"}}"#,
                        json_escape(&e)
                    );
                }
            }
        } else {
            let source = if !batch_raw.trim().is_empty() {
                batch_raw.to_owned()
            } else if trimmed_body.starts_with('{') {
                super::request::body_string_param(trimmed_body, "batch").unwrap_or_default()
            } else {
                String::new()
            };
            let mut out = Vec::new();
            for raw_leg in source
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let Some(parsed) = split_legacy_batch_leg(raw_leg) else {
                    return format!(
                        r#"{{"ok":false,"error":"invalid leg {}: nothing was sent"}}"#,
                        json_escape(raw_leg)
                    );
                };
                out.push(parsed);
            }
            out
        };

        if parsed_legs.is_empty() {
            return r#"{"ok":false,"error":"empty batch: nothing was sent"}"#.to_owned();
        }

        // Pre-validate EVERY leg's amount, destination, and URI-amount consistency BEFORE
        // broadcasting any transaction so a bad leg never leaves the batch half-sent.
        let mut validated: Vec<(String, Amount, String)> = Vec::with_capacity(parsed_legs.len());
        for (idx, (dest, amt_s, note)) in parsed_legs.into_iter().enumerate() {
            let Some(explicit_amt) = parse_decimal_xcr(&amt_s).filter(|a| !a.is_zero()) else {
                return format!(
                    r#"{{"ok":false,"error":"invalid amount '{}' in leg {}: nothing was sent"}}"#,
                    json_escape(&amt_s),
                    idx + 1
                );
            };
            let (_, uri_amt, _) = match self.resolve_target(&dest, "") {
                Ok(t) => t,
                Err(e) => {
                    return format!(
                        r#"{{"ok":false,"error":"leg {}: {}: nothing was sent"}}"#,
                        idx + 1,
                        json_escape(&e)
                    );
                }
            };
            if let Err(e) = resolve_effective_amount(Some(explicit_amt), uri_amt) {
                return format!(
                    r#"{{"ok":false,"error":"leg {}: {}: nothing was sent"}}"#,
                    idx + 1,
                    json_escape(e)
                );
            }
            validated.push((dest, explicit_amt, note));
        }

        let mut count = 0usize;
        for (dest, amt, note) in validated {
            let res = self.handle_pay(Some(amt), &note, &dest);
            if !res.contains(r#""accepted":true"#) {
                return res;
            }
            count += 1;
        }
        format!(r#"{{"ok":true,"settled":{count}}}"#)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn conflicting_explicit_and_uri_amounts_are_rejected() {
        let a = Amount::from_chips(500).unwrap();
        let b = Amount::from_chips(750).unwrap();
        assert!(resolve_effective_amount(Some(a), Some(b)).is_err());
        assert_eq!(resolve_effective_amount(Some(a), Some(a)), Ok(a));
        assert_eq!(resolve_effective_amount(None, Some(b)), Ok(b));
        assert_eq!(resolve_effective_amount(Some(a), None), Ok(a));
        assert!(resolve_effective_amount(None, None).is_err());
    }

    #[test]
    fn pay_multi_parses_json_array_and_prevalidates_all_amounts_before_broadcast() {
        let legs = parse_pay_multi_json_array(
            r#"[{"to":"address/private:abc","amount":"3.50","memo":"Latte"},{"to":"@bob","amount":"0.50"}]"#,
        )
        .unwrap();
        assert_eq!(legs.len(), 2);
        assert_eq!(legs[0].0, "address/private:abc");
        assert_eq!(legs[0].1, "3.50");
        assert_eq!(legs[0].2, "Latte");
        assert_eq!(legs[1].0, "@bob");
        assert_eq!(legs[1].2, "Batch");

        let dir = std::env::temp_dir().join(format!(
            "xcr_ww_pay_multi_{}_{}",
            std::process::id(),
            &xcr_primitives::Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let node: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut gw = LiveWalletGateway::open(
            &dir.join("w.wallet"),
            None,
            node,
            "devnet".into(),
            xcr_consensus::NetworkProfile::LocalDevnet,
        )
        .unwrap();
        let valid_uri = xcr_sdk::stealth_keypair(&[0x33; 32]).meta_address().to_uri();
        // Leg 1 is valid, leg 2 has an invalid amount — must reject before sending leg 1!
        let json = format!(
            r#"[{{"to":"{valid_uri}","amount":"1.00","memo":"ok"}},{{"to":"{valid_uri}","amount":"bad","memo":"oops"}}]"#
        );
        let resp = gw.handle_pay_multi("", &json);
        assert!(resp.contains("nothing was sent"), "{resp}");
        assert!(resp.contains("leg 2"), "{resp}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
