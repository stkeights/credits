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

use xcr_bulletproofs::BulletproofRange64;
use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{Scalar, domain_hash, os_random_fill, seal_stealth_memo, zeroize_bytes};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Amount, Hash32, Transaction, TransactionKind};
use xcr_sdk::owner_only::write_owner_only_file;
use xcr_sdk::{BearerVoucher, EncryptedActivityLog, hex_decode_array, hex_encode};

use super::request::zeroize_string;
use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::json_escape;

const VOUCHER_STORE_MAGIC: [u8; 8] = *b"XCRVCH01";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PersistedVoucherRecord {
    pub one_time_address: Address,
    pub secret: [u8; 32],
    pub amount_bits: u64,
    pub created_unix: u64,
    pub status: String,
    pub memo: String,
}

fn voucher_store_key(seed: &[u8; 32]) -> [u8; 32] {
    domain_hash("XCR.GW.VOUCHER_STORE_KEY.V1", &[seed]).0
}

pub(super) fn voucher_commitment_ref(secret: &[u8; 32]) -> String {
    format!(
        "voucher:{}",
        &domain_hash("XCR.GW.VOUCHER_REF.V1", &[secret]).to_hex()[..16]
    )
}

pub(super) fn load_persisted_vouchers(path: &Path, seed: &[u8; 32]) -> Vec<PersistedVoucherRecord> {
    let Ok(raw) = std::fs::read(path) else {
        return Vec::new();
    };
    if raw.len() < 8 + 12 + 16 || raw[..8] != VOUCHER_STORE_MAGIC {
        return Vec::new();
    }
    let Ok(nonce) = <[u8; 12]>::try_from(&raw[8..20]) else {
        return Vec::new();
    };
    let Ok(tag) = <[u8; 16]>::try_from(&raw[raw.len() - 16..]) else {
        return Vec::new();
    };
    let mut data = raw[20..raw.len() - 16].to_vec();
    let mut key = voucher_store_key(seed);
    let ok = open_in_place(&key, &nonce, &VOUCHER_STORE_MAGIC, &mut data, &tag);
    zeroize_bytes(&mut key);
    if !ok {
        zeroize_bytes(&mut data);
        return Vec::new();
    }
    let out = match std::str::from_utf8(&data) {
        Ok(text) => text
            .lines()
            .filter_map(|line| {
                let mut f = line.splitn(6, '\t');
                let one_time_address = Address::from_bytes(hex_decode_array::<32>(f.next()?)?);
                let secret = hex_decode_array::<32>(f.next()?)?;
                let amount_bits = f.next()?.parse().ok()?;
                let created_unix = f.next()?.parse().ok()?;
                let status = f.next()?.to_owned();
                let memo = f.next().unwrap_or("").to_owned();
                Some(PersistedVoucherRecord {
                    one_time_address,
                    secret,
                    amount_bits,
                    created_unix,
                    status,
                    memo,
                })
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    zeroize_bytes(&mut data);
    out
}

fn save_persisted_vouchers(
    path: &Path,
    seed: &[u8; 32],
    records: &mut [PersistedVoucherRecord],
) -> std::io::Result<()> {
    let mut plain = String::new();
    for r in records.iter() {
        let clean_status: String = r
            .status
            .chars()
            .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
            .collect();
        let clean_memo: String = r
            .memo
            .chars()
            .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
            .collect();
        plain.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            Hash32(r.one_time_address.0).to_hex(),
            hex_encode(&r.secret),
            r.amount_bits,
            r.created_unix,
            clean_status,
            clean_memo,
        ));
    }
    let mut data = plain.into_bytes();
    let mut key = voucher_store_key(seed);
    let mut nonce = [0u8; 12];
    os_random_fill(&mut nonce);
    let tag = seal_in_place(&key, &nonce, &VOUCHER_STORE_MAGIC, &mut data);
    zeroize_bytes(&mut key);

    let mut sealed = Vec::with_capacity(8 + 12 + data.len() + 16);
    sealed.extend_from_slice(&VOUCHER_STORE_MAGIC);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&data);
    sealed.extend_from_slice(&tag);
    zeroize_bytes(&mut data);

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

impl LiveWalletGateway {
    pub(super) fn handle_voucher_create(&self, amount: Amount, memo: &str) -> String {
        let Some(ref seed_guard) = self.unlocked_seed else {
            return r#"{"accepted":false,"error":"wallet is locked"}"#.to_owned();
        };
        let master_seed = seed_guard.as_bytes();
        if amount.is_zero() {
            return r#"{"accepted":false,"error":"invalid XCR amount"}"#.to_owned();
        }
        let fee = Amount::from_bits(500);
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
        let (stealth_out, _stealth_tweak, _, _) = voucher.derive_claim_material();
        // Not from `stealth_tweak`: the claim publishes it (XCR-07).
        let mut memo_key = voucher.claim_memo_key();

        let gamma = Scalar::hash_from_parts(
            "XCR.CLI.VOUCHER_GAMMA.V2",
            &[&memo_key, &nonce.to_le_bytes()],
        );
        let mut bp_seed =
            domain_hash("XCR.CLI.VOUCHER_BP.V2", &[&memo_key, &nonce.to_le_bytes()]).0;
        let Some((v_commit, bp_proof)) = BulletproofRange64::prove(amount, gamma, 64, &bp_seed)
        else {
            zeroize_bytes(&mut secret);
            zeroize_bytes(&mut memo_key);
            zeroize_bytes(&mut bp_seed);
            return r#"{"accepted":false,"error":"Bulletproof prove failed"}"#.to_owned();
        };
        zeroize_bytes(&mut bp_seed);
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

        let resp = match rpc_call(
            self.node_addr,
            &NodeRpcRequest::SubmitBulletproofFastPay {
                tx: Transaction {
                    id: tx_id,
                    kind,
                    signature_bytes: sig_bytes,
                },
                value_commitment: v_commit.to_bytes(),
                bulletproof_672: bp_proof.to_bytes(),
            },
            LIVE_RPC_TIMEOUT,
        ) {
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
        let account_kp = xcr_sdk::account_keypair(master_seed);
        let account_addr = self.account_addr.unwrap_or_else(|| account_kp.address());
        let (one_time_address, spend_pub, stealth_tweak, claim_signature) =
            voucher.sign_claim_for(&seed_guard.chain_domain(), &account_addr);

        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::ClaimStealthUtxo {
                one_time_address,
                claimant_account: account_addr,
                claimant_pubkey: account_kp.public_key(),
                spend_pub,
                stealth_tweak,
                claim_signature,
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

    #[test]
    fn pending_voucher_store_encrypts_and_commitment_ref_hides_secret() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_ww_voucher_store_{}_{}",
            std::process::id(),
            &Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        std::fs::create_dir_all(&dir).unwrap();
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
}
