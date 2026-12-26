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

//! Bearer cash vouchers: creating one and claiming one.
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]`
//!
//! Changing the local sealed `XCRVCH01` bearer voucher store format, key derivation, or voucher
//! token encoding strands users' unclaimed bearer vouchers.
//! See `xcr-org/.github/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_contracts::sealed_blobs::{
    PersistedVoucherRecord, open_voucher_records, seal_voucher_records, voucher_commitment_ref,
};
use xcr_crypto::{StealthOutput, domain_hash, os_random_fill, seal_stealth_memo, zeroize_bytes};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{
    Address, Amount, ChainDomain, MIN_BASE_FEE_BITS, TransactionKind,
};
use xcr_sdk::owner_only::write_owner_only_file;
use xcr_sdk::{BearerVoucher, EncryptedActivityLog};

use super::request::zeroize_string;
use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::json_escape;

/// Loads and authenticates locally persisted `XCRVCH01` records using `xcr-protocol`'s
/// canonical [`xcr_contracts::sealed_blobs::open_voucher_records`] codec.
pub(super) fn load_persisted_vouchers(path: &Path, seed: &[u8; 32]) -> Vec<PersistedVoucherRecord> {
    let Ok(raw) = std::fs::read(path) else {
        return Vec::new();
    };
    open_voucher_records(seed, &raw).unwrap_or_default()
}

fn save_persisted_vouchers(
    path: &Path,
    seed: &[u8; 32],
    records: &mut [PersistedVoucherRecord],
) -> std::io::Result<()> {
    let mut nonce = [0u8; 12];
    os_random_fill(&mut nonce);
    let sealed = seal_voucher_records(seed, &nonce, records);

    let res = write_owner_only_file(path, &sealed);
    for r in records.iter_mut() {
        zeroize_bytes(&mut r.secret);
    }
    res
}

pub(super) fn upsert_persisted_voucher(
    path: &Path,
    seed: &[u8; 32],
    rec: &PersistedVoucherRecord,
) -> std::io::Result<()> {
    let mut records = load_persisted_vouchers(path, seed);
    records.retain(|r| r.one_time_address != rec.one_time_address);
    records.push(rec.clone());
    save_persisted_vouchers(path, seed, &mut records)
}

fn remove_persisted_voucher(path: &Path, seed: &[u8; 32], one_time_address: Address) {
    let mut records = load_persisted_vouchers(path, seed);
    let before = records.len();
    records.retain(|r| r.one_time_address != one_time_address);
    if records.len() != before {
        let _ = save_persisted_vouchers(path, seed, &mut records);
    } else {
        for r in &mut records {
            zeroize_bytes(&mut r.secret);
        }
    }
}

/// Builds an IFR-11 compact zero-Bulletproof `SubmitBulletproofFastPay` request (`0`-byte range
/// proof) for minting a bearer voucher of arbitrary `u128` `amount` (including amounts above the
/// `u64::MAX`-bit Bulletproof64 ceiling).
#[cfg(test)]
pub(super) fn build_compact_voucher_fast_pay(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    account_addr: Address,
    nonce: u64,
    stealth_out: &StealthOutput,
    amount: Amount,
    fee: Amount,
) -> Result<NodeRpcRequest, &'static str> {
    let (_, mut kp, _) = xcr_wallet::key_change::resolve_active_account_for_seed(master_seed);
    build_compact_voucher_fast_pay_with_keypair(
        chain,
        &mut kp,
        account_addr,
        nonce,
        stealth_out,
        amount,
        fee,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_compact_voucher_fast_pay_with_keypair(
    chain: &ChainDomain,
    kp: &mut xcr_crypto::Keypair,
    account_addr: Address,
    nonce: u64,
    stealth_out: &StealthOutput,
    amount: Amount,
    fee: Amount,
    expires_epoch: Option<xcr_primitives::EpochId>,
) -> Result<NodeRpcRequest, &'static str> {
    let (v_commit_bytes, commitment_hash) =
        xcr_consensus::plaintext_fast_transfer_commitment(&account_addr, nonce, amount);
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
    let tx = xcr_sdk::sign_fast_transaction_agile(chain, kp, kind, expires_epoch)
        .map_err(|_| "active account keypair failed to sign FastTransfer")?;
    Ok(NodeRpcRequest::SubmitBulletproofFastPay {
        tx,
        value_commitment: v_commit_bytes,
        bulletproof_672: Vec::new(),
    })
}

impl LiveWalletGateway {
    pub(super) fn handle_voucher_create(&self, amount: Amount, memo: &str) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"accepted":false,"error":"wallet is locked"}"#.to_owned();
        };
        let master_seed = seed_guard.as_bytes();
        if amount.is_zero() {
            return r#"{"accepted":false,"error":"invalid XCR amount"}"#.to_owned();
        }
        let (active_addr, mut active_kp) = super::session::active_account_for_wallet_network(
            &self.wallet_path,
            self.network,
            master_seed,
        );
        let account_addr = self.account_addr.unwrap_or(active_addr);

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
            return r#"{"accepted":false,"error":"Pocket not registered"}"#.to_owned();
        };

        let mut os_ent = xcr_crypto::os_random_32();
        let mut secret = domain_hash(
            "XCR.GW.VOUCHER_SK.V1",
            &[master_seed, &nonce.to_le_bytes(), &os_ent],
        )
        .0;
        zeroize_bytes(&mut os_ent);
        let voucher = BearerVoucher::new(
            secret,
            Some(amount),
            if memo.trim().is_empty() {
                None
            } else {
                Some(memo.trim().to_owned())
            },
        );
        let (stealth_out, mut stealth_tweak, _, _) = voucher.derive_claim_material();
        zeroize_bytes(&mut stealth_tweak);
        // Not from `stealth_tweak`: the claim publishes it (XCR-07).
        let mut memo_key = voucher.claim_memo_key();

        let expires_epoch = match xcr_wallet::cli_fast_transfer_expiry(self.node_addr) {
            Ok(exp) => Some(exp),
            Err(e) => {
                zeroize_bytes(&mut secret);
                zeroize_bytes(&mut memo_key);
                return format!(
                    r#"{{"accepted":false,"error":"failed to query node epoch for expiry: {}"}}"#,
                    json_escape(&e.to_string())
                );
            }
        };
        let initial_fee =
            super::pay::fast_transfer_weight_fee(active_kp.public_key().scheme, nonce);
        let req =
            match super::pay::build_weight_fee_request(MIN_BASE_FEE_BITS, initial_fee, |fee| {
                build_compact_voucher_fast_pay_with_keypair(
                    &seed_guard.chain_domain(),
                    &mut active_kp,
                    account_addr,
                    nonce,
                    &stealth_out,
                    amount,
                    fee,
                    expires_epoch,
                )
            }) {
                Ok((req, _)) => req,
                Err(e) => {
                    zeroize_bytes(&mut secret);
                    zeroize_bytes(&mut memo_key);
                    return format!(r#"{{"accepted":false,"error":"{}"}}"#, json_escape(e));
                }
            };

        // Persist the encrypted bearer voucher secret (`pending`) BEFORE broadcasting UDP RPC so
        // a dropped response or crash never strands locked XCR without a recoverable claim secret.
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let pending_path = self.sidecar_path("vouchers-pending");
        let mut pending_rec = PersistedVoucherRecord {
            one_time_address: stealth_out.one_time_address,
            secret,
            amount_bits: amount.bits(),
            created_unix: now_unix,
            status: "pending".to_owned(),
            memo: memo.trim().to_owned(),
        };
        if let Err(e) = upsert_persisted_voucher(&pending_path, master_seed, &pending_rec) {
            zeroize_bytes(&mut pending_rec.secret);
            zeroize_bytes(&mut secret);
            zeroize_bytes(&mut memo_key);
            return format!(
                r#"{{"accepted":false,"error":"failed to persist voucher recovery secret before broadcast: {}"}}"#,
                json_escape(&e.to_string())
            );
        }

        let resp = match rpc_call(self.node_addr, &req, LIVE_RPC_TIMEOUT) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: true,
                tx_id,
                finality_latency_ms,
                ..
            }) => {
                pending_rec.status = "broadcast".to_owned();
                let _ = upsert_persisted_voucher(&pending_path, master_seed, &pending_rec);
                let uri = voucher.to_uri();
                let encrypted_memo = seal_stealth_memo(&memo_key, memo);
                let announce_err = match rpc_call(
                    self.node_addr,
                    &NodeRpcRequest::AnnounceStealthOutputV3 {
                        output_bytes: stealth_out.to_bytes(),
                        encrypted_memo,
                    },
                    Duration::from_millis(2_500),
                ) {
                    Ok(NodeRpcResponse::AckStealthAnnounce) => None,
                    Ok(other) => Some(format!("unexpected stealth announce reply: {other:?}")),
                    Err(e) => Some(format!("stealth output announcement failed: {e}")),
                };
                // Store ONLY a truncated hash commitment in activity history — never raw `xcr://claim#<secret>`.
                let ref_commit = voucher_commitment_ref(&secret);
                EncryptedActivityLog::append_and_persist(
                    &self.sidecar_path("history"),
                    master_seed,
                    "voucher_out",
                    amount,
                    ref_commit,
                    memo,
                );
                let out = match announce_err {
                    None => format!(
                        r#"{{"accepted":true,"uri":"{}","tx_id":"{}","latency_ms":{},"announce_ok":true}}"#,
                        json_escape(&uri),
                        tx_id,
                        finality_latency_ms
                    ),
                    Some(warn) => format!(
                        r#"{{"accepted":true,"uri":"{}","tx_id":"{}","latency_ms":{},"announce_ok":false,"announce_warning":"{}"}}"#,
                        json_escape(&uri),
                        tx_id,
                        finality_latency_ms,
                        json_escape(&warn)
                    ),
                };
                zeroize_string(uri);
                out
            }
            Ok(NodeRpcResponse::FastPayReceipt { message, .. }) => {
                // Definitive node rejection: remove pending voucher record.
                remove_persisted_voucher(&pending_path, master_seed, stealth_out.one_time_address);
                format!(
                    r#"{{"accepted":false,"error":"{}"}}"#,
                    json_escape(&message)
                )
            }
            _ => r#"{"accepted":false,"error":"voucher RPC failed (recovery secret saved in encrypted vouchers-pending sidecar)"}"#.to_owned(),
        };
        zeroize_bytes(&mut pending_rec.secret);
        zeroize_bytes(&mut secret);
        zeroize_bytes(&mut memo_key);
        resp
    }

    pub(super) fn handle_voucher_claim(&self, uri: &str) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"accepted":false,"error":"wallet is locked"}"#.to_owned();
        };
        let master_seed = seed_guard.as_bytes();
        let Some(voucher) = BearerVoucher::parse(uri) else {
            return r#"{"accepted":false,"error":"invalid xcr://claim# voucher URI"}"#.to_owned();
        };
        let (active_addr, account_kp) = super::session::active_account_for_wallet_network(
            &self.wallet_path,
            self.network,
            master_seed,
        );
        let account_addr = self.account_addr.unwrap_or(active_addr);
        let (one_time_address, _spend_pub, mut stealth_tweak, claim_bytes) =
            voucher.sign_claim_for(&seed_guard.chain_domain(), &account_addr);
        zeroize_bytes(&mut stealth_tweak);

        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::ClaimStealthUtxoV3 {
                one_time_address,
                claimant_account: account_addr,
                claimant_pubkey: account_kp.public_key(),
                claim_bytes,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::StealthClaimReceipt {
                accepted: true,
                claimed_amount,
                ..
            }) => {
                EncryptedActivityLog::append_and_persist(
                    &self.sidecar_path("history"),
                    master_seed,
                    "voucher_in",
                    claimed_amount,
                    one_time_address.short_hex(),
                    voucher.memo.as_deref().unwrap_or(""),
                );
                format!(
                    r#"{{"accepted":true,"amount":"{}"}}"#,
                    claimed_amount.format_symbolic()
                )
            }
            Ok(NodeRpcResponse::StealthClaimReceipt { message, .. }) => {
                format!(
                    r#"{{"accepted":false,"error":"{}"}}"#,
                    json_escape(&message)
                )
            }
            _ => r#"{"accepted":false,"error":"claim RPC failed"}"#.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_contracts::sealed_blobs::VOUCHER_STORE_MAGIC;
    use xcr_primitives::Hash32;
    use xcr_sdk::hex_encode;

    #[test]
    fn pending_voucher_store_encrypts_and_commitment_ref_hides_secret() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_ww_voucher_store_{}_{}",
            std::process::id(),
            &Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        xcr_sdk::owner_only::ensure_owner_only_dir(&dir).unwrap();
        let path = dir.join("vouchers-pending");
        let seed = [0x44u8; 32];
        let secret = [0x99u8; 32];
        let rec = PersistedVoucherRecord {
            one_time_address: Address::from_bytes([0x22; 32]),
            secret,
            amount_bits: 5_000_000,
            created_unix: 1_800_000_000,
            status: "pending".into(),
            memo: "gift".into(),
        };
        upsert_persisted_voucher(&path, &seed, &rec).unwrap();

        // Raw file on disk must be encrypted (never contain raw secret hex).
        let raw_bytes = std::fs::read(&path).unwrap();
        assert!(raw_bytes.starts_with(&VOUCHER_STORE_MAGIC));
        assert!(!String::from_utf8_lossy(&raw_bytes).contains(&hex_encode(&secret)));

        let loaded = load_persisted_vouchers(&path, &seed);
        assert_eq!(loaded, vec![rec]);
        assert!(load_persisted_vouchers(&path, &[0x55u8; 32]).is_empty());

        let commit = voucher_commitment_ref(&secret);
        assert!(commit.starts_with("voucher:"));
        assert!(!commit.contains("xcr://claim#"));
        assert!(!commit.contains(&hex_encode(&secret)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_voucher_builds_cleanly_for_u128_amounts_above_u64_max_bits() {
        let chain = xcr_consensus::NetworkProfile::LocalDevnet.chain_domain();
        let master_seed = [0x61u8; 32];
        let sender_kp = xcr_sdk::account_keypair(&master_seed);
        let account_addr = sender_kp.address();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);

        // 25,000,000 XCR = 25 * 10^18 bits > u64::MAX (Bulletproof64 cap).
        let huge_amount = Amount::from_credits(25_000_000).unwrap();
        assert!(huge_amount.bits() > u128::from(u64::MAX));

        for amount in [Amount::from_credits(25).unwrap(), huge_amount] {
            let voucher = BearerVoucher::new([0x77u8; 32], Some(amount), Some("gift".into()));
            let (stealth_out, mut stealth_tweak, _, _) = voucher.derive_claim_material();
            zeroize_bytes(&mut stealth_tweak);

            let req = build_compact_voucher_fast_pay(
                &chain,
                &master_seed,
                account_addr,
                3,
                &stealth_out,
                amount,
                fee,
            )
            .unwrap();
            let (expected_v_commit, expected_commit_hash) =
                xcr_consensus::plaintext_fast_transfer_commitment(&account_addr, 3, amount);
            let encoded = req.encode();
            assert_eq!(NodeRpcRequest::decode(&encoded), Some(req.clone()));

            match req {
                NodeRpcRequest::SubmitBulletproofFastPay {
                    tx,
                    value_commitment,
                    bulletproof_672,
                } => {
                    assert!(bulletproof_672.is_empty());
                    assert_eq!(value_commitment, expected_v_commit);
                    match &tx.kind {
                        TransactionKind::FastTransfer {
                            from,
                            to_stealth,
                            amount: tx_amt,
                            nonce,
                            commitment,
                            ..
                        } => {
                            assert_eq!(*from, account_addr);
                            assert_eq!(*to_stealth, stealth_out.one_time_address);
                            assert_eq!(*tx_amt, amount);
                            assert_eq!(*nonce, 3);
                            assert_eq!(*commitment, expected_commit_hash);
                        }
                        other => panic!("expected FastTransfer, got {other:?}"),
                    }
                    let sig = xcr_crypto::Signature::from_bytes(&tx.signature_bytes)
                        .expect("valid signature bytes");
                    assert!(
                        xcr_crypto::verify_account_spend(
                            &sender_kp.public_key(),
                            tx.id.as_bytes(),
                            &sig,
                            sender_kp.hybrid_key_bundle(),
                        )
                        .is_ok()
                    );
                }
                other => panic!("expected SubmitBulletproofFastPay, got {other:?}"),
            }
        }
    }

    #[test]
    fn compact_voucher_refuses_non_agile_keypair_cleanly_and_scales_slh_dsa_256s_fee() {
        let chain = xcr_consensus::NetworkProfile::LocalDevnet.chain_domain();
        let voucher =
            BearerVoucher::new([0x78u8; 32], Some(Amount::from_credits(1).unwrap()), None);
        let (stealth_out, mut tweak, _, _) = voucher.derive_claim_material();
        zeroize_bytes(&mut tweak);

        // Non-agile Ed25519 keypair must return Err cleanly (no silent fallback to sign_fast_transfer).
        let mut classical_kp =
            xcr_crypto::Keypair::from_seed(xcr_crypto::SignatureScheme::Ed25519, [0x11u8; 32]);
        let classical_addr = classical_kp.address();
        let err = build_compact_voucher_fast_pay_with_keypair(
            &chain,
            &mut classical_kp,
            classical_addr,
            0,
            &stealth_out,
            Amount::from_credits(1).unwrap(),
            Amount::from_bits(MIN_BASE_FEE_BITS),
            None,
        );
        assert!(err.is_err());

        // Rotated SLH-DSA-256s keypair builds cleanly with weight-scaled fee covering 29,857 B sig.
        let mut slh_kp = xcr_sdk::slh_dsa_256s_account_keypair(&[0x79u8; 32]);
        let init_fee =
            super::super::pay::fast_transfer_weight_fee(xcr_crypto::SignatureScheme::SlhDsa256s, 0);
        let (req, fee) =
            super::super::pay::build_weight_fee_request(MIN_BASE_FEE_BITS, init_fee, |f| {
                build_compact_voucher_fast_pay_with_keypair(
                    &chain,
                    &mut slh_kp,
                    Address::from_bytes([0xAB; 32]),
                    0,
                    &stealth_out,
                    Amount::from_credits(1).unwrap(),
                    f,
                    None,
                )
            })
            .unwrap();
        assert_eq!(
            fee,
            xcr_state_transition::weight_scaled_fee(&req, MIN_BASE_FEE_BITS)
        );
        assert!(fee.bits() >= MIN_BASE_FEE_BITS * 59);
    }
}
