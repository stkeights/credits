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

//! Multi-recipient expiring 1-RTT `BatchFastTransfer` (`1..=8` stealth outputs, `IFR-12`/`IFR-13`),
//! same-nonce priority self-cancel (`0`-output `BatchFastTransfer`, `IFR-14`), and 1-RTT direct
//! stealth-output spending (`DirectStealthTransfer`, `StealthUtxo -> StealthUtxo`, `IFR-10`).

use std::io;
use std::net::SocketAddr;
use std::path::Path;

use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::stealth::scan_unspent_stealth_candidates;
use crate::transfers::resolve_recipient_destination_for_seed;
use crate::wallet_file::{WalletFile, cli_sidecar_path, load_wallet_seed_with_role_zeroizing};
use xcr_consensus::{plain_wire_value_commitment, tx_signing_digest};
use xcr_crypto::{
    StealthClaim, StealthKeypair, StealthMetaAddress, derive_stealth_output_with_memo_key,
    domain_hash, os_random_32, seal_stealth_memo_v2, verify_stealth_claim, zeroize_bytes,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{
    Address, Amount, ChainDomain, DEFAULT_TX_EXPIRY_EPOCHS, EpochId, Hash32,
    MAX_BATCH_FAST_OUTPUTS, MAX_DIRECT_STEALTH_OUTPUTS, MAX_TX_EXPIRY_HORIZON_EPOCHS,
    MIN_BASE_FEE_BITS, StealthTransferOutput, Transaction, TransactionKind,
};
use xcr_sdk::{EncryptedActivityLog, KIND_FEE_OR_OTHER};

/// Announcement tuple `(one_time_address, ephemeral_pub, view_tag, encrypted_memo, kem_ciphertext, janus_tag, out_ciphertext)`
/// published after fast-path finality.
#[allow(clippy::type_complexity)]
pub type PreparedStealthAnnouncement = (Address, [u8; 32], u8, Vec<u8>, Vec<u8>, [u8; 16], Vec<u8>);

/// One recipient entry in a multi-recipient 1-RTT [`cli_send_batch_fast_transfer`] call (`IFR-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchPaymentItem {
    pub recipient: String,
    pub amount: Amount,
    pub memo: String,
}

/// Queries the target node's current active [`EpochId`] via `GetStatus`.
pub fn cli_node_epoch(node_addr: SocketAddr) -> io::Result<EpochId> {
    match rpc_call(node_addr, &NodeRpcRequest::GetStatus, DEFAULT_RPC_TIMEOUT)? {
        NodeRpcResponse::Status { epoch, .. } | NodeRpcResponse::NetworkTelemetry { epoch, .. } => {
            Ok(epoch)
        }
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetStatus response: {other:?}"),
        )),
    }
}

fn clamp_expiry_epoch(current_epoch: EpochId, expiry_horizon_epochs: Option<u64>) -> EpochId {
    let horizon = expiry_horizon_epochs
        .unwrap_or(DEFAULT_TX_EXPIRY_EPOCHS)
        .clamp(1, MAX_TX_EXPIRY_HORIZON_EPOCHS);
    EpochId(current_epoch.0.saturating_add(horizon))
}

/// The signed `XCRE` `expires_epoch` every wallet `FastTransfer` carries (`Z-10` / `IFR-12`):
/// the target node's current epoch plus [`DEFAULT_TX_EXPIRY_EPOCHS`] (clamped to the consensus
/// maximum horizon), so an unsettled payment can never be replayed or held back indefinitely.
pub fn cli_fast_transfer_expiry(node_addr: SocketAddr) -> io::Result<EpochId> {
    Ok(fast_transfer_expiry_from(cli_node_epoch(node_addr)?))
}

/// Pure helper: the canonical wallet `FastTransfer` expiry for a known `current_epoch`.
#[must_use]
pub fn fast_transfer_expiry_from(current_epoch: EpochId) -> EpochId {
    clamp_expiry_epoch(current_epoch, Some(DEFAULT_TX_EXPIRY_EPOCHS))
}

fn publish_stealth_announcements(
    node_addr: SocketAddr,
    announcements: Vec<PreparedStealthAnnouncement>,
) -> io::Result<()> {
    let mut failures = Vec::new();
    for (
        one_time_address,
        ephemeral_pub,
        view_tag,
        encrypted_memo,
        kem_ciphertext,
        janus_tag,
        out_ciphertext,
    ) in announcements
    {
        let out = xcr_crypto::StealthOutput {
            one_time_address,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
            janus_tag,
            out_ciphertext,
        };
        let out_bytes = out.to_bytes();
        if let Err(e) = crate::transfers::announce_stealth_output_with_retry(
            node_addr,
            out_bytes,
            encrypted_memo,
            Hash32::ZERO,
            out.one_time_address,
        ) {
            failures.push(format!("{}: {e}", out.one_time_address.short_hex()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "failed to publish {} stealth announcement(s): {}",
            failures.len(),
            failures.join("; ")
        )))
    }
}

/// Ephemeral seed for one batch output. The domain label stays `XCR.CLI.BATCH_EPH.V1`. Fresh
/// operating-system entropy is mixed in so two payments at the same account nonce and output
/// index are not the same ephemeral. The recipient finds the output from the ephemeral public
/// key on the announcement, not by recomputing this seed.
fn batch_output_ephemeral_seed(master: &[u8; 32], nonce: u64, output_index: u32) -> [u8; 32] {
    let mut os_ent = os_random_32();
    let seed = domain_hash(
        "XCR.CLI.BATCH_EPH.V1",
        &[
            master,
            &nonce.to_le_bytes(),
            &output_index.to_le_bytes(),
            &os_ent,
        ],
    )
    .0;
    zeroize_bytes(&mut os_ent);
    seed
}

/// Builds a signed expiring 1-RTT `BatchFastTransfer` (`1..=8` stealth outputs under one
/// `(from, nonce)` lock and one account signature, `IFR-12` / `IFR-13`) offline using an explicit
/// `(from, signer_kp)` pair (supporting both initial and rotated accounts, `C-30`).
///
/// Returns `(tx, plain_wire_value_commitment(&tx.id), stealth_announcements)`.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_batch_fast_transfer_for_account(
    chain: &ChainDomain,
    from: Address,
    signer_kp: &mut xcr_crypto::Keypair,
    entropy_seed: &[u8; 32],
    nonce: u64,
    expires_epoch: EpochId,
    resolved_outputs: &[(StealthMetaAddress, Amount, String)],
    fee_override: Option<Amount>,
) -> io::Result<(Transaction, [u8; 32], Vec<PreparedStealthAnnouncement>)> {
    if resolved_outputs.is_empty() || resolved_outputs.len() > MAX_BATCH_FAST_OUTPUTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "batch fast transfer requires 1..={MAX_BATCH_FAST_OUTPUTS} outputs (got {})",
                resolved_outputs.len()
            ),
        ));
    }

    let mut total_output_amount = Amount::ZERO;
    for (_, amt, _) in resolved_outputs {
        if amt.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "batch fast transfer output amount must be non-zero",
            ));
        }
        total_output_amount = total_output_amount.checked_add(*amt).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "batch fast transfer total output sum overflow",
            )
        })?;
    }

    let mut outputs = Vec::with_capacity(resolved_outputs.len());
    let mut announcements = Vec::with_capacity(resolved_outputs.len());
    for (idx, (target_meta, amount, memo)) in resolved_outputs.iter().enumerate() {
        let eph_seed = batch_output_ephemeral_seed(entropy_seed, nonce, idx as u32);
        let (stealth_out, _stealth_tweak, memo_key) =
            derive_stealth_output_with_memo_key(target_meta, &eph_seed).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "recipient stealth address has an invalid ML-KEM or X25519 key",
                )
            })?;
        let encrypted_memo = seal_stealth_memo_v2(&memo_key, memo);
        outputs.push(StealthTransferOutput {
            to_stealth: stealth_out.one_time_address,
            stealth_view_tag: stealth_out.view_tag,
            amount: *amount,
        });
        announcements.push((
            stealth_out.one_time_address,
            stealth_out.ephemeral_pub,
            stealth_out.view_tag,
            encrypted_memo,
            stealth_out.kem_ciphertext,
            stealth_out.janus_tag,
            stealth_out.out_ciphertext,
        ));
    }

    let min_fee_bits = xcr_state_transition::consensus_dispatch::required_min_fee_bits(
        outputs.len(),
        MIN_BASE_FEE_BITS,
    );
    let fee = match fee_override {
        Some(f) if f.bits() < min_fee_bits => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "batch fast transfer fee ({} bits) is below required minimum ({min_fee_bits} bits)",
                    f.bits()
                ),
            ));
        }
        Some(f) => f,
        None => Amount::from_bits(min_fee_bits),
    };
    if total_output_amount.checked_add(fee).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "batch fast transfer outputs plus fee overflow",
        ));
    }

    let kind = TransactionKind::BatchFastTransfer {
        from,
        outputs,
        fee,
        nonce,
        expires_epoch,
    };
    let tx_id = tx_signing_digest(chain, &kind);
    let signature_bytes = xcr_sdk::sign_self_contained(signer_kp, tx_id.as_bytes());
    let tx = Transaction::new(tx_id, kind, signature_bytes);
    let value_commitment = plain_wire_value_commitment(&tx.id);
    Ok((tx, value_commitment, announcements))
}

/// Builds a signed expiring 1-RTT `BatchFastTransfer` (`1..=8` stealth outputs under one
/// `(from, nonce)` lock and one account signature, `IFR-12` / `IFR-13`) offline without network I/O.
///
/// Returns `(tx, plain_wire_value_commitment(&tx.id), stealth_announcements)`.
pub fn build_signed_batch_fast_transfer(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    nonce: u64,
    expires_epoch: EpochId,
    resolved_outputs: &[(StealthMetaAddress, Amount, String)],
    fee_override: Option<Amount>,
) -> io::Result<(Transaction, [u8; 32], Vec<PreparedStealthAnnouncement>)> {
    let (from, mut kp) = crate::helpers::active_account_for_seed(master_seed);
    build_signed_batch_fast_transfer_for_account(
        chain,
        from,
        &mut kp,
        master_seed,
        nonce,
        expires_epoch,
        resolved_outputs,
        fee_override,
    )
}

/// Resolves `1..=8` recipients, builds an expiring 1-RTT `BatchFastTransfer`, submits it via
/// `SubmitBulletproofFastPay` (`0`-byte proof), publishes all stealth announcements, and records
/// encrypted local activity history (`IFR-12`, `IFR-13`).
pub fn cli_send_batch_fast_transfer(
    wallet_path: &WalletFile,
    items: &[BatchPaymentItem],
    expiry_horizon_epochs: Option<u64>,
    fee_override: Option<Amount>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    send_batch_fast_transfer_inner(
        master.as_bytes(),
        (!role.is_decoy()).then_some(wallet_path.path()),
        items,
        expiry_horizon_epochs,
        fee_override,
        node_addr,
    )
}

/// In-memory seed variant of [`cli_send_batch_fast_transfer`].
pub fn cli_send_batch_fast_transfer_with_seed(
    seed: &[u8; 32],
    items: &[BatchPaymentItem],
    expiry_horizon_epochs: Option<u64>,
    fee_override: Option<Amount>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    send_batch_fast_transfer_inner(
        seed,
        None,
        items,
        expiry_horizon_epochs,
        fee_override,
        node_addr,
    )
}

fn send_batch_fast_transfer_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    items: &[BatchPaymentItem],
    expiry_horizon_epochs: Option<u64>,
    fee_override: Option<Amount>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if items.is_empty() || items.len() > MAX_BATCH_FAST_OUTPUTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "batch fast transfer requires 1..={MAX_BATCH_FAST_OUTPUTS} recipients (got {})",
                items.len()
            ),
        ));
    }

    let (from, mut signer_kp, _) =
        crate::key_change::active_account_for_wallet(wallet_path_opt, master);
    let current_epoch = cli_node_epoch(node_addr)?;
    let expires_epoch = clamp_expiry_epoch(current_epoch, expiry_horizon_epochs);

    let NodeRpcResponse::AccountInfo {
        found: true, nonce, ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Pocket is not registered on target node",
        ));
    };

    let mut resolved = Vec::with_capacity(items.len());
    let mut shield_targets = Vec::with_capacity(items.len());
    let mut total_sent = Amount::ZERO;
    for item in items {
        let (target_meta, uri_amount, uri_memo) = resolve_recipient_destination_for_seed(
            master,
            wallet_path_opt,
            &item.recipient,
            node_addr,
        )?;
        let final_amount = uri_amount.filter(|a| !a.is_zero()).unwrap_or(item.amount);
        if final_amount.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "batch fast transfer output amount must be non-zero",
            ));
        }
        total_sent = total_sent.checked_add(final_amount).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "batch fast transfer total amount overflow",
            )
        })?;
        let private_address = target_meta.to_uri();
        let shield_to = crate::recipient_shield::ShieldTo {
            text: Some(item.recipient.as_str()),
            private: Some(&private_address),
            address: None,
        };
        crate::recipient_shield::gate(master, &shield_to, final_amount)?;
        let final_memo = if !item.memo.trim().is_empty() {
            item.memo.trim().to_owned()
        } else {
            uri_memo.unwrap_or_default()
        };
        shield_targets.push((item.recipient.clone(), private_address));
        resolved.push((target_meta, final_amount, final_memo));
    }

    let (tx, value_commitment, announcements) = build_signed_batch_fast_transfer_for_account(
        &crate::cli_chain(),
        from,
        &mut signer_kp,
        master,
        nonce,
        expires_epoch,
        &resolved,
        fee_override,
    )?;

    let req = NodeRpcRequest::SubmitBulletproofFastPay {
        tx,
        value_commitment,
        bulletproof_672: Vec::new(),
    };
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    if let NodeRpcResponse::FastPayReceipt {
        accepted: true,
        tx_id,
        ..
    } = &resp
    {
        for (rec_text, priv_uri) in &shield_targets {
            let shield_to = crate::recipient_shield::ShieldTo {
                text: Some(rec_text.as_str()),
                private: Some(priv_uri.as_str()),
                address: None,
            };
            crate::recipient_shield::remember_paid(master, &shield_to)?;
        }
        let ann_res = publish_stealth_announcements(node_addr, announcements);
        if let Some(wp) = wallet_path_opt {
            let summary_memo = if resolved.len() == 1 && !resolved[0].2.is_empty() {
                resolved[0].2.clone()
            } else {
                format!("batch send ({} recipients)", resolved.len())
            };
            EncryptedActivityLog::append_and_persist(
                &cli_sidecar_path(wp, "history"),
                master,
                "sent",
                total_sent,
                tx_id.to_hex(),
                &summary_memo,
            );
        }
        ann_res?;
    }
    Ok(resp)
}

/// Builds a signed `0`-output `BatchFastTransfer` priority self-cancel advancing `(from, nonce)`
/// by `+1` with zero transferred value and `fee >= 2 * MIN_BASE_FEE_BITS` (`IFR-14`), using an
/// explicit `(from, signer_kp)` pair (supporting rotated accounts, `C-30`).
pub fn build_signed_cancel_pending_nonce_for_account(
    chain: &ChainDomain,
    from: Address,
    signer_kp: &mut xcr_crypto::Keypair,
    nonce: u64,
    expires_epoch: EpochId,
    fee_override: Option<Amount>,
) -> Transaction {
    let min_cancel_fee = Amount::from_bits(MIN_BASE_FEE_BITS.saturating_mul(2));
    let fee = fee_override.unwrap_or(min_cancel_fee).max(min_cancel_fee);
    let kind = TransactionKind::BatchFastTransfer {
        from,
        outputs: Vec::new(),
        fee,
        nonce,
        expires_epoch,
    };
    let tx_id = tx_signing_digest(chain, &kind);
    let signature_bytes = xcr_sdk::sign_self_contained(signer_kp, tx_id.as_bytes());
    let tx = Transaction::new(tx_id, kind, signature_bytes);
    debug_assert!(tx.is_nonce_cancel());
    tx
}

/// Builds a signed `0`-output `BatchFastTransfer` priority self-cancel advancing `(from, nonce)`
/// by `+1` with zero transferred value and `fee >= 2 * MIN_BASE_FEE_BITS` (`IFR-14`).
pub fn build_signed_cancel_pending_nonce(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    nonce: u64,
    expires_epoch: EpochId,
    fee_override: Option<Amount>,
) -> Transaction {
    let (from, mut kp) = crate::helpers::active_account_for_seed(master_seed);
    build_signed_cancel_pending_nonce_for_account(
        chain,
        from,
        &mut kp,
        nonce,
        expires_epoch,
        fee_override,
    )
}

/// Queries live `epoch` and current `nonce`, then submits a `0`-output priority self-cancel
/// (`fee >= 2 * MIN_BASE_FEE_BITS`) to clear a stalled or uncertified pending `(from, nonce)` (`IFR-14`).
pub fn cli_cancel_pending_nonce(
    wallet_path: &WalletFile,
    fee_override: Option<Amount>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    cancel_pending_nonce_inner(
        master.as_bytes(),
        (!role.is_decoy()).then_some(wallet_path.path()),
        fee_override,
        node_addr,
    )
}

/// In-memory seed variant of [`cli_cancel_pending_nonce`].
pub fn cli_cancel_pending_nonce_with_seed(
    seed: &[u8; 32],
    fee_override: Option<Amount>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cancel_pending_nonce_inner(seed, None, fee_override, node_addr)
}

fn cancel_pending_nonce_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    fee_override: Option<Amount>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let min_cancel_bits = MIN_BASE_FEE_BITS.saturating_mul(2);
    if let Some(f) = fee_override
        && f.bits() < min_cancel_bits
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "priority nonce cancel fee ({} bits) must be at least 2x base fee ({min_cancel_bits} bits)",
                f.bits()
            ),
        ));
    }

    let (from, mut signer_kp, _) =
        crate::key_change::active_account_for_wallet(wallet_path_opt, master);
    let current_epoch = cli_node_epoch(node_addr)?;
    let expires_epoch = clamp_expiry_epoch(current_epoch, Some(DEFAULT_TX_EXPIRY_EPOCHS));

    let NodeRpcResponse::AccountInfo {
        found: true, nonce, ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Pocket is not registered on target node",
        ));
    };

    let tx = build_signed_cancel_pending_nonce_for_account(
        &crate::cli_chain(),
        from,
        &mut signer_kp,
        nonce,
        expires_epoch,
        fee_override,
    );
    let fee_paid = tx.fee();
    let value_commitment = plain_wire_value_commitment(&tx.id);
    let req = NodeRpcRequest::SubmitBulletproofFastPay {
        tx,
        value_commitment,
        bulletproof_672: Vec::new(),
    };
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    if let NodeRpcResponse::FastPayReceipt {
        accepted: true,
        tx_id,
        ..
    } = &resp
        && let Some(wp) = wallet_path_opt
    {
        EncryptedActivityLog::append_and_persist(
            &cli_sidecar_path(wp, "history"),
            master,
            KIND_FEE_OR_OTHER,
            fee_paid,
            tx_id.to_hex(),
            format!("cancelled pending nonce {nonce}"),
        );
    }
    Ok(resp)
}

/// Verifies the hybrid stealth-spend ownership signature on a [`TransactionKind::DirectStealthTransfer`]
/// (`IFR-10`).
///
/// Convention: `DirectStealthTransfer` binds its domain-separated `tx.id` (`"XCR.TX.DIRECT_STEALTH_TRANSFER.V1"`,
/// committing to `chain`, `input_one_time_address`, `input_amount`, `spend_pub`, `stealth_tweak`,
/// `outputs`, `fee`, and `expires_epoch`) via [`StealthKeypair::sign_claim`] with
/// `claimant_account = Address(tx.id.0)`, verified by [`verify_stealth_claim`].
pub fn verify_direct_stealth_transfer_signature(chain: &ChainDomain, tx: &Transaction) -> bool {
    let TransactionKind::DirectStealthTransfer {
        input_one_time_address,
        outputs,
        ..
    } = &tx.kind
    else {
        return false;
    };
    if outputs.is_empty() || outputs.len() > MAX_DIRECT_STEALTH_OUTPUTS {
        return false;
    }
    if tx.id != tx_signing_digest(chain, &tx.kind) {
        return false;
    }
    let Some(claim) = StealthClaim::from_bytes(&tx.signature_bytes) else {
        return false;
    };
    verify_stealth_claim(chain, input_one_time_address, &Address(tx.id.0), &claim)
}

/// Builds a signed 1-RTT `DirectStealthTransfer` (`StealthUtxo -> StealthUtxo`, zero public
/// `Account` link, `IFR-10`) offline without network I/O.
///
/// - Exact spend (`1` output): when `input_amount == pay_amount + fee` (default `1x` base fee,
///   absorbing up to `0.5x` sub-change dust bits when adding a second output would leave `0` change).
/// - Change spend (`2` outputs): when `input_amount > pay_amount + two_out_fee` (default `1.5x`
///   base fee), routing the remaining stealth change back to `sender_stealth_kp.meta_address()`.
/// - Signature convention: signs `(chain, input_one_time_address, Address(tx_id.0))` with
///   [`StealthKeypair::sign_claim`], verifiable via [`verify_stealth_claim`] /
///   [`verify_direct_stealth_transfer_signature`].
///
/// Returns `(tx, plain_wire_value_commitment(&tx.id), stealth_announcements)`.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_direct_stealth_transfer(
    chain: &ChainDomain,
    sender_stealth_kp: &StealthKeypair,
    input_one_time_address: Address,
    input_amount: Amount,
    stealth_tweak: [u8; 32],
    recipient_meta: &StealthMetaAddress,
    pay_amount: Amount,
    memo: &str,
    expires_epoch: EpochId,
    fee_override: Option<Amount>,
    entropy_seed: &[u8; 32],
) -> io::Result<(Transaction, [u8; 32], Vec<PreparedStealthAnnouncement>)> {
    if pay_amount.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "direct stealth transfer payment amount must be non-zero",
        ));
    }

    let sender_meta = sender_stealth_kp.meta_address();
    let claim_check = xcr_sdk::ColdClaimRequest::new(
        Address::ZERO,
        vec![xcr_sdk::ColdClaim {
            one_time_address: input_one_time_address,
            stealth_tweak,
            amount: input_amount,
        }],
    )
    .and_then(|req| {
        xcr_sdk::ColdClaimReplyCollector::new(*chain, req, sender_meta.spend_schnorr_pk)
    });
    if claim_check.is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "stealth_tweak and sender StealthKeypair do not match input_one_time_address",
        ));
    }

    let one_out_min_bits =
        xcr_state_transition::consensus_dispatch::required_min_fee_bits(1, MIN_BASE_FEE_BITS);
    let two_out_min_bits =
        xcr_state_transition::consensus_dispatch::required_min_fee_bits(2, MIN_BASE_FEE_BITS);
    let one_out_min_fee = Amount::from_bits(one_out_min_bits);
    let two_out_min_fee = Amount::from_bits(two_out_min_bits);

    let rem_after_pay = input_amount.checked_sub(pay_amount).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "input stealth output is smaller than payment amount",
        )
    })?;

    let (fee, change_amount) = match fee_override {
        Some(custom_fee) => {
            let change = rem_after_pay.checked_sub(custom_fee).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "input stealth output cannot cover payment amount plus fee_override",
                )
            })?;
            let required_bits = if change.is_zero() {
                one_out_min_bits
            } else {
                two_out_min_bits
            };
            if custom_fee.bits() < required_bits {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "direct stealth transfer fee ({} bits) is below required minimum ({required_bits} bits)",
                        custom_fee.bits()
                    ),
                ));
            }
            (custom_fee, change)
        }
        None => {
            if rem_after_pay < one_out_min_fee {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "input stealth output cannot cover payment amount plus base fee",
                ));
            }
            if rem_after_pay <= two_out_min_fee {
                // Exact 1-output spend (`rem_after_pay == base_fee`), or `1..=5` sub-output dust
                // bits absorbed into the 1-output fee when a 2nd output would require 1.5x fee.
                (rem_after_pay, Amount::ZERO)
            } else {
                let change = rem_after_pay.checked_sub(two_out_min_fee).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "input stealth output cannot cover payment amount plus two-output fee",
                    )
                })?;
                (two_out_min_fee, change)
            }
        }
    };

    let mut outputs = Vec::with_capacity(if change_amount.is_zero() { 1 } else { 2 });
    let mut announcements = Vec::with_capacity(outputs.capacity());

    let eph_seed_0 = domain_hash(
        "XCR.CLI.DIRECT_STEALTH_EPH.V1",
        &[
            entropy_seed,
            input_one_time_address.as_bytes(),
            &0u32.to_le_bytes(),
        ],
    )
    .0;
    let (pay_out, _pay_tweak, pay_memo_key) =
        derive_stealth_output_with_memo_key(recipient_meta, &eph_seed_0).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "recipient stealth address has an invalid ML-KEM or X25519 key",
            )
        })?;
    let pay_enc_memo = seal_stealth_memo_v2(&pay_memo_key, memo);
    outputs.push(StealthTransferOutput {
        to_stealth: pay_out.one_time_address,
        stealth_view_tag: pay_out.view_tag,
        amount: pay_amount,
    });
    announcements.push((
        pay_out.one_time_address,
        pay_out.ephemeral_pub,
        pay_out.view_tag,
        pay_enc_memo,
        pay_out.kem_ciphertext,
        pay_out.janus_tag,
        pay_out.out_ciphertext,
    ));

    if !change_amount.is_zero() {
        let eph_seed_1 = domain_hash(
            "XCR.CLI.DIRECT_STEALTH_EPH.V1",
            &[
                entropy_seed,
                input_one_time_address.as_bytes(),
                &1u32.to_le_bytes(),
            ],
        )
        .0;
        let (chg_out, _chg_tweak, chg_memo_key) =
            derive_stealth_output_with_memo_key(&sender_meta, &eph_seed_1).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "sender stealth address has an invalid ML-KEM or X25519 key",
                )
            })?;
        let chg_enc_memo = seal_stealth_memo_v2(&chg_memo_key, "");
        outputs.push(StealthTransferOutput {
            to_stealth: chg_out.one_time_address,
            stealth_view_tag: chg_out.view_tag,
            amount: change_amount,
        });
        announcements.push((
            chg_out.one_time_address,
            chg_out.ephemeral_pub,
            chg_out.view_tag,
            chg_enc_memo,
            chg_out.kem_ciphertext,
            chg_out.janus_tag,
            chg_out.out_ciphertext,
        ));
    }

    // `C-11`: Publish zeroed `spend_pub` and `stealth_tweak` with an unlinkable PQ-bound
    // `StealthClaim::Unlinkable` signature so neither static `spend_pub` nor raw memo-decrypting
    // shared secret (`ss`) leaks on chain.
    let kind = TransactionKind::DirectStealthTransfer {
        input_one_time_address,
        input_amount,
        spend_pub: [0u8; 32],
        stealth_tweak: [0u8; 32],
        outputs,
        fee,
        expires_epoch,
    };
    let tx_id = tx_signing_digest(chain, &kind);
    let mut tweak_z = stealth_tweak;
    let signature_bytes = sender_stealth_kp
        .sign_claim(chain, &input_one_time_address, &Address(tx_id.0), &tweak_z)
        .to_bytes();
    zeroize_bytes(&mut tweak_z);
    let tx = Transaction::new(tx_id, kind, signature_bytes);
    debug_assert_eq!(
        tx.checked_output_sum().and_then(|s| s.checked_add(fee)),
        Some(input_amount)
    );
    let value_commitment = plain_wire_value_commitment(&tx.id);
    Ok((tx, value_commitment, announcements))
}

/// Scans unspent network stealth outputs belonging to `wallet_path`, selects the smallest single
/// output covering `amount + fee`, submits a 1-RTT `DirectStealthTransfer` (`0` public `Account`
/// link), and publishes stealth announcements for the recipient and any stealth change (`IFR-10`).
pub fn cli_send_direct_stealth_transfer(
    wallet_path: &WalletFile,
    recipient_str: &str,
    amount: Amount,
    memo: &str,
    expiry_horizon_epochs: Option<u64>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    send_direct_stealth_transfer_inner(
        master.as_bytes(),
        (!role.is_decoy()).then_some(wallet_path.path()),
        recipient_str,
        amount,
        memo,
        expiry_horizon_epochs,
        node_addr,
    )
}

/// In-memory seed variant of [`cli_send_direct_stealth_transfer`].
pub fn cli_send_direct_stealth_transfer_with_seed(
    seed: &[u8; 32],
    recipient_str: &str,
    amount: Amount,
    memo: &str,
    expiry_horizon_epochs: Option<u64>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    send_direct_stealth_transfer_inner(
        seed,
        None,
        recipient_str,
        amount,
        memo,
        expiry_horizon_epochs,
        node_addr,
    )
}

fn send_direct_stealth_transfer_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    recipient_str: &str,
    amount: Amount,
    memo: &str,
    expiry_horizon_epochs: Option<u64>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let stealth_kp = xcr_sdk::stealth_keypair(master);
    let (target_meta, uri_amount, uri_memo) =
        resolve_recipient_destination_for_seed(master, wallet_path_opt, recipient_str, node_addr)?;
    let final_amount = uri_amount.filter(|a| !a.is_zero()).unwrap_or(amount);
    if final_amount.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "direct stealth transfer payment amount must be non-zero",
        ));
    }

    let private_address = target_meta.to_uri();
    let shield_to = crate::recipient_shield::ShieldTo {
        text: Some(recipient_str),
        private: Some(&private_address),
        address: None,
    };
    crate::recipient_shield::gate(master, &shield_to, final_amount)?;
    let final_memo = if !memo.trim().is_empty() {
        memo.trim().to_owned()
    } else {
        uri_memo.unwrap_or_default()
    };

    let current_epoch = cli_node_epoch(node_addr)?;
    let expires_epoch = clamp_expiry_epoch(current_epoch, expiry_horizon_epochs);

    let min_needed = final_amount
        .checked_add(Amount::from_bits(MIN_BASE_FEE_BITS))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "direct stealth transfer amount plus fee overflow",
            )
        })?;

    let candidates = scan_unspent_stealth_candidates(&stealth_kp, node_addr)?;
    let (selected_addr, selected_amt, selected_tweak, _) = candidates
        .into_iter()
        .filter(|(_, utxo_amt, _, _)| *utxo_amt >= min_needed)
        .min_by_key(|(addr, utxo_amt, _, _)| (utxo_amt.bits(), addr.0))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no single unspent stealth output covers payment amount plus fee",
            )
        })?;

    let entropy_seed = domain_hash(
        "XCR.CLI.DIRECT_STEALTH_ENTROPY.V1",
        &[master, &os_random_32(), selected_addr.as_bytes()],
    )
    .0;
    let (tx, value_commitment, announcements) = build_signed_direct_stealth_transfer(
        &crate::cli_chain(),
        &stealth_kp,
        selected_addr,
        selected_amt,
        selected_tweak,
        &target_meta,
        final_amount,
        &final_memo,
        expires_epoch,
        None,
        &entropy_seed,
    )?;

    let req = NodeRpcRequest::SubmitBulletproofFastPay {
        tx,
        value_commitment,
        bulletproof_672: Vec::new(),
    };
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    if let NodeRpcResponse::FastPayReceipt {
        accepted: true,
        tx_id,
        ..
    } = &resp
    {
        crate::recipient_shield::remember_paid(master, &shield_to)?;
        let ann_res = publish_stealth_announcements(node_addr, announcements);
        if let Some(wp) = wallet_path_opt {
            EncryptedActivityLog::append_and_persist(
                &cli_sidecar_path(wp, "history"),
                master,
                "sent",
                final_amount,
                tx_id.to_hex(),
                &final_memo,
            );
        }
        ann_res?;
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::mpsc;
    use std::time::Duration;
    use xcr_crypto::{Signature, StealthOutput, open_stealth_memo, verify_account_spend};
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT;

    fn test_chain() -> ChainDomain {
        ChainDomain::new("xcr-batch-fast-test", Hash32::from_bytes([0xb2; 32]))
    }

    #[test]
    fn batch_fast_transfer_1_and_8_recipients_fee_scaling_expiry_and_wire_round_trip() {
        let chain = test_chain();
        let sender_seed = [0x11; 32];
        let sender_kp = xcr_sdk::account_keypair(&sender_seed);

        // 1. Single-recipient batch (`k = 1`, fee = 10 bits):
        let r0_kp = xcr_sdk::stealth_keypair(&[0x21; 32]);
        let single_out = vec![(
            r0_kp.meta_address(),
            Amount::from_bits(50_000),
            "invoice #1".to_owned(),
        )];
        let (tx1, vc1, ann1) = build_signed_batch_fast_transfer(
            &chain,
            &sender_seed,
            3,
            EpochId(120),
            &single_out,
            None,
        )
        .expect("1-recipient batch builds");
        assert!(tx1.is_single_owner_fast_path());
        assert!(!tx1.is_nonce_cancel());
        assert_eq!(tx1.fee(), Amount::from_bits(MIN_BASE_FEE_BITS));
        assert_eq!(tx1.expires_epoch(), Some(EpochId(120)));
        assert_eq!(tx1.checked_output_sum(), Some(Amount::from_bits(50_000)));
        assert_eq!(tx1.check_expiry_at(EpochId(115)), Ok(()));
        assert!(tx1.check_expiry_at(EpochId(121)).is_err());
        assert_eq!(vc1, plain_wire_value_commitment(&tx1.id));
        assert_eq!(ann1.len(), 1);

        let (tx1_again, _, ann1_again) = build_signed_batch_fast_transfer(
            &chain,
            &sender_seed,
            3,
            EpochId(120),
            &single_out,
            None,
        )
        .expect("rebuilt 1-recipient batch");
        assert_ne!(tx1.id, tx1_again.id);
        assert_ne!(ann1[0].1, ann1_again[0].1);
        assert_ne!(ann1[0].0, ann1_again[0].0);
        let again = StealthOutput {
            one_time_address: ann1_again[0].0,
            ephemeral_pub: ann1_again[0].1,
            view_tag: ann1_again[0].2,
            janus_tag: ann1_again[0].5,
            out_ciphertext: ann1_again[0].6.clone(),
            kem_ciphertext: ann1_again[0].4.clone(),
        };
        let (_, again_memo_key) = r0_kp
            .scan_and_open_with_memo_key(&again)
            .expect("recipient scans the fresh ephemeral");
        assert_eq!(
            open_stealth_memo(&again_memo_key, &ann1_again[0].3).as_deref(),
            Some("invoice #1")
        );

        let sig1 = Signature::from_bytes(&tx1.signature_bytes).expect("valid signature");
        assert!(
            verify_account_spend(&sender_kp.public_key(), tx1.id.as_bytes(), &sig1, None).is_ok()
        );
        assert!(xcr_sdk::verify_address_sig(
            &sender_kp.public_key(),
            &sender_kp.address(),
            &tx1.id,
            &tx1.signature_bytes
        ));

        let req1 = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: tx1,
            value_commitment: vc1,
            bulletproof_672: Vec::new(),
        };
        let bytes1 = req1.encode();
        assert_eq!(bytes1.len(), req1.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes1), Some(req1));

        // 2. Maximum 8-recipient batch (`k = 8`, fee = 10 + 7 * 5 = 45 bits):
        let recipient_kps: Vec<StealthKeypair> = (0..MAX_BATCH_FAST_OUTPUTS)
            .map(|i| xcr_sdk::stealth_keypair(&[(0x30 + i as u8); 32]))
            .collect();
        let resolved_8: Vec<(StealthMetaAddress, Amount, String)> = recipient_kps
            .iter()
            .enumerate()
            .map(|(i, kp)| {
                (
                    kp.meta_address(),
                    Amount::from_bits(10_000 * (i as u128 + 1)),
                    format!("payroll slot #{i}"),
                )
            })
            .collect();

        let (tx8, vc8, ann8) = build_signed_batch_fast_transfer(
            &chain,
            &sender_seed,
            9,
            EpochId(500),
            &resolved_8,
            None,
        )
        .expect("8-recipient batch builds");
        let expected_fee_8 = MIN_BASE_FEE_BITS + 7 * MIN_BASE_FEE_BITS.div_ceil(2);
        assert_eq!(tx8.fee(), Amount::from_bits(expected_fee_8));
        assert_eq!(tx8.required_min_fee_bits(MIN_BASE_FEE_BITS), expected_fee_8);
        assert_eq!(tx8.expires_epoch(), Some(EpochId(500)));
        assert_eq!(
            tx8.checked_output_sum(),
            Some(Amount::from_bits(10_000 * 36))
        );
        assert_eq!(ann8.len(), MAX_BATCH_FAST_OUTPUTS);

        // Every derived one-time address is distinct and opens exclusively for its recipient:
        let unique_addrs: BTreeSet<Address> = ann8.iter().map(|a| a.0).collect();
        assert_eq!(unique_addrs.len(), MAX_BATCH_FAST_OUTPUTS);
        for (i, kp) in recipient_kps.iter().enumerate() {
            for (j, (ot_addr, eph_pub, view_tag, enc_memo, kem_ct, janus_tag, out_ct)) in
                ann8.iter().enumerate()
            {
                let candidate = StealthOutput {
                    one_time_address: *ot_addr,
                    ephemeral_pub: *eph_pub,
                    view_tag: *view_tag,
                    janus_tag: *janus_tag,
                    out_ciphertext: out_ct.clone(),
                    kem_ciphertext: kem_ct.clone(),
                };
                if i == j {
                    let (_, memo_key) = kp
                        .scan_and_open_with_memo_key(&candidate)
                        .expect("recipient matches own batch slot");
                    assert_eq!(
                        open_stealth_memo(&memo_key, enc_memo).as_deref(),
                        Some(format!("payroll slot #{i}").as_str())
                    );
                } else {
                    assert!(kp.scan_and_open_with_memo_key(&candidate).is_none());
                }
            }
        }

        let req8 = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: tx8,
            value_commitment: vc8,
            bulletproof_672: Vec::new(),
        };
        let bytes8 = req8.encode();
        assert_eq!(bytes8.len(), req8.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&bytes8), Some(req8));

        // 3. Rejects 0 outputs, > 8 outputs, zero amount, and fee below scaled minimum:
        assert!(
            build_signed_batch_fast_transfer(&chain, &sender_seed, 1, EpochId(50), &[], None)
                .is_err()
        );
        let mut nine = resolved_8.clone();
        nine.push(resolved_8[0].clone());
        assert!(
            build_signed_batch_fast_transfer(&chain, &sender_seed, 1, EpochId(50), &nine, None)
                .is_err()
        );
        let zero_amt = vec![(r0_kp.meta_address(), Amount::ZERO, String::new())];
        assert!(
            build_signed_batch_fast_transfer(&chain, &sender_seed, 1, EpochId(50), &zero_amt, None)
                .is_err()
        );
        assert!(
            build_signed_batch_fast_transfer(
                &chain,
                &sender_seed,
                1,
                EpochId(50),
                &resolved_8,
                Some(Amount::from_bits(expected_fee_8 - 1)),
            )
            .is_err()
        );
    }

    #[test]
    fn cancel_pending_nonce_builds_zero_output_2x_fee_fast_cancel_and_round_trips() {
        let chain = test_chain();
        let seed = [0x52; 32];
        let kp = xcr_sdk::account_keypair(&seed);

        let tx = build_signed_cancel_pending_nonce(&chain, &seed, 12, EpochId(95), None);
        assert!(tx.is_nonce_cancel());
        assert!(tx.is_single_owner_fast_path());
        assert_eq!(tx.fee(), Amount::from_bits(2 * MIN_BASE_FEE_BITS));
        assert_eq!(
            tx.required_min_fee_bits(MIN_BASE_FEE_BITS),
            2 * MIN_BASE_FEE_BITS
        );
        assert_eq!(tx.checked_output_sum(), Some(Amount::ZERO));
        assert_eq!(tx.expires_epoch(), Some(EpochId(95)));
        assert!(xcr_sdk::verify_address_sig(
            &kp.public_key(),
            &kp.address(),
            &tx.id,
            &tx.signature_bytes
        ));

        // Custom higher priority fee is preserved; sub-2x fee is clamped up to 2x minimum:
        let high_fee = Amount::from_bits(5 * MIN_BASE_FEE_BITS);
        let tx_high =
            build_signed_cancel_pending_nonce(&chain, &seed, 12, EpochId(95), Some(high_fee));
        assert_eq!(tx_high.fee(), high_fee);
        let tx_clamped = build_signed_cancel_pending_nonce(
            &chain,
            &seed,
            12,
            EpochId(95),
            Some(Amount::from_bits(5)),
        );
        assert_eq!(tx_clamped.fee(), Amount::from_bits(2 * MIN_BASE_FEE_BITS));

        let vc = plain_wire_value_commitment(&tx.id);
        let req = NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment: vc,
            bulletproof_672: Vec::new(),
        };
        let encoded = req.encode();
        assert_eq!(encoded.len(), req.encoded_size_hint());
        let decoded = NodeRpcRequest::decode(&encoded).expect("decode cancel RPC");
        assert_eq!(decoded, req);
        if let NodeRpcRequest::SubmitBulletproofFastPay { tx: dec_tx, .. } = decoded {
            assert!(dec_tx.is_nonce_cancel());
        }
    }

    #[test]
    fn direct_stealth_transfer_exact_1_output_and_change_2_outputs_verify_and_round_trip() {
        let chain = test_chain();
        let alice_stealth = xcr_sdk::stealth_keypair(&[0x61; 32]);
        let bob_stealth = xcr_sdk::stealth_keypair(&[0x62; 32]);
        let stranger_stealth = xcr_sdk::stealth_keypair(&[0x63; 32]);

        // Derive an incoming stealth output controlled by Alice:
        let (in_out, in_tweak, _) =
            derive_stealth_output_with_memo_key(&alice_stealth.meta_address(), &[0xa5; 32])
                .expect("derive incoming stealth UTXO");
        assert_eq!(alice_stealth.scan_and_open(&in_out), Some(in_tweak));

        // 1. Exact spend (`fee = MIN_BASE_FEE_BITS`, `1` output):
        let base = MIN_BASE_FEE_BITS;
        let (tx_exact, vc_exact, ann_exact) = build_signed_direct_stealth_transfer(
            &chain,
            &alice_stealth,
            in_out.one_time_address,
            Amount::from_bits(501 * base),
            in_tweak,
            &bob_stealth.meta_address(),
            Amount::from_bits(500 * base),
            "exact private payment",
            EpochId(220),
            None,
            &[0xb1; 32],
        )
        .expect("exact direct stealth spend");

        assert!(tx_exact.is_single_owner_fast_path());
        assert!(!tx_exact.is_nonce_cancel());
        assert_eq!(tx_exact.fee(), Amount::from_bits(base));
        assert_eq!(
            tx_exact.checked_output_sum(),
            Some(Amount::from_bits(500 * base))
        );
        assert_eq!(ann_exact.len(), 1);
        assert!(verify_direct_stealth_transfer_signature(&chain, &tx_exact));

        // Tampering with chain, output amount, or spend key invalidates stealth ownership verification:
        let wrong_chain = ChainDomain::new("xcr-other-net", Hash32::from_bytes([0xff; 32]));
        assert!(!verify_direct_stealth_transfer_signature(
            &wrong_chain,
            &tx_exact
        ));
        let mut tampered = tx_exact.clone();
        if let TransactionKind::DirectStealthTransfer { outputs, .. } = &mut tampered.kind {
            outputs[0].amount = Amount::from_bits(4_999);
        }
        assert!(!verify_direct_stealth_transfer_signature(&chain, &tampered));
        assert!(
            build_signed_direct_stealth_transfer(
                &chain,
                &stranger_stealth,
                in_out.one_time_address,
                Amount::from_bits(501 * base),
                in_tweak,
                &bob_stealth.meta_address(),
                Amount::from_bits(500 * base),
                "",
                EpochId(220),
                None,
                &[0xb1; 32],
            )
            .is_err()
        );

        // Bob opens the exact-spend output and decrypts memo:
        let bob_cand = StealthOutput {
            one_time_address: ann_exact[0].0,
            ephemeral_pub: ann_exact[0].1,
            view_tag: ann_exact[0].2,
            janus_tag: ann_exact[0].5,
            out_ciphertext: ann_exact[0].6.clone(),
            kem_ciphertext: ann_exact[0].4.clone(),
        };
        let (_, bob_memo_key) = bob_stealth
            .scan_and_open_with_memo_key(&bob_cand)
            .expect("Bob recognizes exact direct stealth output");
        assert_eq!(
            open_stealth_memo(&bob_memo_key, &ann_exact[0].3).as_deref(),
            Some("exact private payment")
        );

        let req_exact = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: tx_exact,
            value_commitment: vc_exact,
            bulletproof_672: Vec::new(),
        };
        let enc_exact = req_exact.encode();
        assert_eq!(enc_exact.len(), req_exact.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&enc_exact), Some(req_exact));

        // 2. Change spend (`2` outputs, `fee = 1.5 * base`):
        let two_fee = base + base / 2;
        let chg_input = 1_000 * base;
        let chg_pay = 350 * base;
        let chg_expected = chg_input - chg_pay - two_fee;
        let (tx_chg, vc_chg, ann_chg) = build_signed_direct_stealth_transfer(
            &chain,
            &alice_stealth,
            in_out.one_time_address,
            Amount::from_bits(chg_input),
            in_tweak,
            &bob_stealth.meta_address(),
            Amount::from_bits(chg_pay),
            "dinner share",
            EpochId(240),
            None,
            &[0xb2; 32],
        )
        .expect("2-output change direct stealth spend");

        assert_eq!(tx_chg.fee(), Amount::from_bits(two_fee));
        assert_eq!(tx_chg.required_min_fee_bits(MIN_BASE_FEE_BITS), two_fee);
        assert_eq!(
            tx_chg.checked_output_sum(),
            Some(Amount::from_bits(chg_pay + chg_expected))
        );
        assert_eq!(ann_chg.len(), 2);
        assert_ne!(ann_chg[0].0, ann_chg[1].0);
        assert!(verify_direct_stealth_transfer_signature(&chain, &tx_chg));

        if let TransactionKind::DirectStealthTransfer { outputs, .. } = &tx_chg.kind {
            assert_eq!(outputs.len(), 2);
            assert_eq!(outputs[0].amount, Amount::from_bits(chg_pay));
            assert_eq!(outputs[1].amount, Amount::from_bits(chg_expected));
        } else {
            panic!("expected DirectStealthTransfer");
        }

        // Bob opens Output 0 ONLY; Alice opens Output 1 (stealth change) ONLY:
        let out0_cand = StealthOutput {
            one_time_address: ann_chg[0].0,
            ephemeral_pub: ann_chg[0].1,
            view_tag: ann_chg[0].2,
            janus_tag: ann_chg[0].5,
            out_ciphertext: ann_chg[0].6.clone(),
            kem_ciphertext: ann_chg[0].4.clone(),
        };
        let out1_cand = StealthOutput {
            one_time_address: ann_chg[1].0,
            ephemeral_pub: ann_chg[1].1,
            view_tag: ann_chg[1].2,
            janus_tag: ann_chg[1].5,
            out_ciphertext: ann_chg[1].6.clone(),
            kem_ciphertext: ann_chg[1].4.clone(),
        };
        assert!(
            bob_stealth
                .scan_and_open_with_memo_key(&out0_cand)
                .is_some()
        );
        assert!(
            bob_stealth
                .scan_and_open_with_memo_key(&out1_cand)
                .is_none()
        );
        assert!(
            alice_stealth
                .scan_and_open_with_memo_key(&out0_cand)
                .is_none()
        );
        let (change_tweak, _) = alice_stealth
            .scan_and_open_with_memo_key(&out1_cand)
            .expect("Alice recovers stealth change output for chained spend");
        let chg_req = xcr_sdk::ColdClaimRequest::new(
            Address::ZERO,
            vec![xcr_sdk::ColdClaim {
                one_time_address: ann_chg[1].0,
                stealth_tweak: change_tweak,
                amount: Amount::from_bits(chg_expected),
            }],
        )
        .unwrap();
        assert!(
            xcr_sdk::ColdClaimReplyCollector::new(
                chain,
                chg_req,
                alice_stealth.meta_address().spend_schnorr_pk,
            )
            .is_ok()
        );

        let req_chg = NodeRpcRequest::SubmitBulletproofFastPay {
            tx: tx_chg,
            value_commitment: vc_chg,
            bulletproof_672: Vec::new(),
        };
        let enc_chg = req_chg.encode();
        assert_eq!(enc_chg.len(), req_chg.encoded_size_hint());
        assert_eq!(NodeRpcRequest::decode(&enc_chg), Some(req_chg));
    }

    #[test]
    fn cli_batch_cancel_and_direct_stealth_rpc_flows_select_smallest_utxo_and_announce() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_batch_direct_rpc_test_{}_{}",
            std::process::id(),
            xcr_sdk::hex_encode(&xcr_crypto::os_random_16()[..6])
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("alice.wallet"));
        crate::save_wallet_seed(&wallet, &xcr_sdk::new_master_seed()).unwrap();
        let wallet_net_seed = crate::wallet_file::load_wallet_seed(&wallet).unwrap();
        let alice_stealth = xcr_sdk::stealth_keypair(&wallet_net_seed);
        let bob_stealth = xcr_sdk::stealth_keypair(&[0x91; 32]);
        let carol_stealth = xcr_sdk::stealth_keypair(&[0x92; 32]);

        // Seed 3 stealth outputs on the mock node:
        // - 400 bits (too small for 1,000-bit payment),
        // - 1,500 bits (smallest covering output -> must be chosen!),
        // - 9,000 bits (larger covering output -> must NOT be chosen!).
        let (u_small, _, _) =
            derive_stealth_output_with_memo_key(&alice_stealth.meta_address(), &[0x01; 32])
                .unwrap();
        let (u_best, _, _) =
            derive_stealth_output_with_memo_key(&alice_stealth.meta_address(), &[0x02; 32])
                .unwrap();
        let (u_large, _, _) =
            derive_stealth_output_with_memo_key(&alice_stealth.meta_address(), &[0x03; 32])
                .unwrap();
        let expected_input_addr = u_best.one_time_address;

        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7711_0002,
            Duration::from_secs(4),
        )
        .expect("bind mock node");
        let node_addr = ep.local_addr();
        let (done_tx, done_rx) = mpsc::channel();

        let server = std::thread::spawn(move || {
            let mut batch_outs = 0usize;
            let mut saw_cancel = false;
            let mut direct_in_addr = None;
            let mut announced_count = 0usize;

            while let Ok((src, pkt)) = ep.recv_packet() {
                let req = NodeRpcRequest::decode(&pkt.frame.payload).expect("decode RPC");
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: EpochId(1_000),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 42,
                        state_root: Hash32::from_bytes([0x55; 32]),
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(100).unwrap(),
                        nonce: 7,
                        daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
                    },
                    NodeRpcRequest::GetStealthHeadersSince { .. } => {
                        NodeRpcResponse::Error("unsupported".to_owned())
                    }
                    NodeRpcRequest::GetStealthOutputsSince { from_seq, .. } => {
                        let records = [
                            (
                                u_large.one_time_address,
                                Amount::from_bits(900 * MIN_BASE_FEE_BITS),
                                u_large.ephemeral_pub,
                                u_large.view_tag,
                                Vec::new(),
                                u_large.kem_ciphertext.clone(),
                                u_large.janus_tag,
                                u_large.out_ciphertext.clone(),
                            ),
                            (
                                u_small.one_time_address,
                                Amount::from_bits(40 * MIN_BASE_FEE_BITS),
                                u_small.ephemeral_pub,
                                u_small.view_tag,
                                Vec::new(),
                                u_small.kem_ciphertext.clone(),
                                u_small.janus_tag,
                                u_small.out_ciphertext.clone(),
                            ),
                            (
                                u_best.one_time_address,
                                Amount::from_bits(150 * MIN_BASE_FEE_BITS),
                                u_best.ephemeral_pub,
                                u_best.view_tag,
                                Vec::new(),
                                u_best.kem_ciphertext.clone(),
                                u_best.janus_tag,
                                u_best.out_ciphertext.clone(),
                            ),
                        ];
                        let start = (from_seq as usize).min(records.len());
                        NodeRpcResponse::StealthOutputsSince {
                            outputs: records[start..].to_vec(),
                            next_seq: records.len() as u64,
                            total_seq: records.len() as u64,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::SubmitBulletproofFastPay {
                        tx,
                        bulletproof_672,
                        ..
                    } => {
                        assert!(bulletproof_672.is_empty());
                        match &tx.kind {
                            TransactionKind::BatchFastTransfer { outputs, .. }
                                if outputs.is_empty() =>
                            {
                                saw_cancel = true;
                            }
                            TransactionKind::BatchFastTransfer { outputs, .. } => {
                                batch_outs = outputs.len();
                            }
                            TransactionKind::DirectStealthTransfer {
                                input_one_time_address,
                                outputs,
                                ..
                            } => {
                                assert_eq!(outputs.len(), 2);
                                direct_in_addr = Some(*input_one_time_address);
                            }
                            other => panic!("unexpected tx kind: {other:?}"),
                        }
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: tx.id,
                            finality_latency_ms: 150,
                            fee_worker: Amount::from_bits(7),
                            fee_burned: Amount::from_bits(2),
                            new_state_root: Hash32::from_bytes([0x55; 32]),
                            message: "accepted".to_owned(),
                        }
                    }
                    NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
                        announced_count += 1;
                        NodeRpcResponse::AckStealthAnnounce
                    }
                    other => panic!("unexpected RPC request: {other:?}"),
                };
                ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
                // 2 announcements from 2-recipient batch + 2 announcements from direct stealth (pay + change) = 4
                if saw_cancel && direct_in_addr.is_some() && announced_count == 4 {
                    break;
                }
            }
            done_tx
                .send((batch_outs, saw_cancel, direct_in_addr, announced_count))
                .unwrap();
        });

        let batch_items = vec![
            BatchPaymentItem {
                recipient: bob_stealth.meta_address().to_uri(),
                amount: Amount::from_bits(2_000),
                memo: "bob split".to_owned(),
            },
            BatchPaymentItem {
                recipient: carol_stealth.meta_address().to_uri(),
                amount: Amount::from_bits(3_000),
                memo: "carol split".to_owned(),
            },
        ];
        let batch_resp =
            cli_send_batch_fast_transfer(&wallet, &batch_items, Some(15), None, node_addr)
                .expect("batch send RPC");
        assert!(matches!(
            batch_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));

        let cancel_resp = cli_cancel_pending_nonce(&wallet, None, node_addr).expect("cancel RPC");
        assert!(matches!(
            cancel_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));

        let direct_resp = cli_send_direct_stealth_transfer(
            &wallet,
            &bob_stealth.meta_address().to_uri(),
            Amount::from_bits(100 * MIN_BASE_FEE_BITS),
            "stealth-to-stealth",
            Some(20),
            node_addr,
        )
        .expect("direct stealth send RPC");
        assert!(matches!(
            direct_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));

        let (batch_outs, saw_cancel, direct_in_addr, announced_count) =
            done_rx.recv_timeout(Duration::from_secs(4)).unwrap();
        server.join().unwrap();
        assert_eq!(batch_outs, 2);
        assert!(saw_cancel);
        assert_eq!(direct_in_addr, Some(expected_input_addr));
        assert_eq!(announced_count, 4);

        let history = crate::cli_read_activity_history(&wallet).unwrap();
        assert_eq!(history.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_stealth_transfer_never_leaks_spend_pub_or_tweak_and_uses_canonical_fee() {
        // `C-11` & `BI-H06`: `build_signed_direct_stealth_transfer` emits zeroed `spend_pub` &
        // `stealth_tweak` (unlinkable PQ-bound claim) and computes its fee via canonical
        // `xcr_state_transition::consensus_dispatch::required_min_fee_bits`!
        let chain = ChainDomain::new("xcr-direct-c11-test", Hash32::from_bytes([0x61; 32]));
        let sender_seed = [0x62; 32];
        let recipient_meta = xcr_sdk::stealth_keypair(&[0x63; 32]).meta_address();
        let sender_skp = xcr_sdk::stealth_keypair(&sender_seed);
        let (in_out, tweak, _mk) = xcr_crypto::derive_stealth_output_with_memo_key(
            &sender_skp.meta_address(),
            &[0x64; 32],
        )
        .unwrap();
        let (tx, _vcommit, _anns) = build_signed_direct_stealth_transfer(
            &chain,
            &sender_skp,
            in_out.one_time_address,
            Amount::from_credits(10).unwrap(),
            tweak,
            &recipient_meta,
            Amount::from_credits(3).unwrap(),
            "c11-unlinkable",
            EpochId(99),
            None,
            &[0x65; 32],
        )
        .expect("unlinkable DirectStealthTransfer must build");
        assert_eq!(
            tx.fee().bits(),
            xcr_state_transition::consensus_dispatch::required_min_fee_bits(2, MIN_BASE_FEE_BITS)
        );
        match tx.kind {
            TransactionKind::DirectStealthTransfer {
                spend_pub,
                stealth_tweak,
                ..
            } => {
                assert_eq!(
                    spend_pub, [0u8; 32],
                    "must never leak static spend_pub on-chain"
                );
                assert_eq!(
                    stealth_tweak, [0u8; 32],
                    "must never leak raw stealth_tweak on-chain"
                );
            }
            other => panic!("expected DirectStealthTransfer, got {other:?}"),
        }
    }

    #[test]
    fn rotated_account_batch_fast_transfer_and_cancel_sign_with_active_rotated_key() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_batch_rotated_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let master_seed = [0x74; 32];
        let net_seed = crate::wallet_file::cli_keys_seed(&master_seed);
        let legacy_addr = xcr_sdk::account_keypair(&net_seed).address();
        let rotated_kp =
            xcr_sdk::account_keypair_for_scheme(&net_seed, xcr_crypto::SignatureScheme::SlhDsa256s)
                .unwrap();
        let rotated_pk = rotated_kp.public_key();
        let rotated_addr = Address::from_bytes([0x9a; 32]);

        let wallet_path = dir.join("rotated.wallet");
        let wallet = WalletFile::new(&wallet_path);
        crate::wallet_file::save_wallet_seed(&wallet, &master_seed).unwrap();
        crate::key_change::save_rotated_account_binding(
            &wallet_path,
            &xcr_sdk::RotatedAccountBinding {
                account_address: rotated_addr,
                active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
                generation: 1,
            },
        )
        .unwrap();

        let bob_stealth = xcr_sdk::stealth_keypair(&[0x75; 32]);
        let mut ep = DatagramEndpoint::bind_loopback(0xc761, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let (done_tx, done_rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let mut saw_batch = false;
            let mut saw_cancel = false;
            let mut saw_ann = false;
            let deadline = std::time::Instant::now() + Duration::from_secs(90);
            while std::time::Instant::now() < deadline && !(saw_batch && saw_cancel && saw_ann) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: EpochId(20),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: Hash32::ZERO,
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::GetAccount { address } => {
                        assert_eq!(address, rotated_addr, "must query rotated account address");
                        assert_ne!(address, legacy_addr);
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::from_credits(500).unwrap(),
                            nonce: 7,
                            daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
                        }
                    }
                    NodeRpcRequest::SubmitBulletproofFastPay { tx, .. } => {
                        let sig = Signature::from_bytes(&tx.signature_bytes).unwrap();
                        assert!(
                            verify_account_spend(&rotated_pk, tx.id.as_bytes(), &sig, None).is_ok(),
                            "must sign with active rotated SLH-DSA-256s key"
                        );
                        match &tx.kind {
                            TransactionKind::BatchFastTransfer { from, outputs, .. } => {
                                assert_eq!(*from, rotated_addr);
                                if outputs.is_empty() {
                                    saw_cancel = true;
                                } else {
                                    saw_batch = true;
                                }
                            }
                            other => panic!("unexpected tx kind: {other:?}"),
                        }
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: tx.id,
                            finality_latency_ms: 100,
                            fee_worker: Amount::from_bits(7),
                            fee_burned: Amount::from_bits(2),
                            new_state_root: Hash32::ZERO,
                            message: "accepted".into(),
                        }
                    }
                    NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
                        saw_ann = true;
                        NodeRpcResponse::AckStealthAnnounce
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
            let _ = done_tx.send((saw_batch, saw_cancel, saw_ann));
        });

        let batch_resp = cli_send_batch_fast_transfer(
            &wallet,
            &[BatchPaymentItem {
                recipient: bob_stealth.meta_address().to_uri(),
                amount: Amount::from_bits(1_000),
                memo: "rotated batch".into(),
            }],
            Some(5),
            None,
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            batch_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));

        let cancel_resp = cli_cancel_pending_nonce(&wallet, None, node_addr).unwrap();
        assert!(matches!(
            cancel_resp,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));

        let (saw_batch, saw_cancel, saw_ann) =
            done_rx.recv_timeout(Duration::from_secs(4)).unwrap();
        server.join().unwrap();
        assert!(saw_batch && saw_cancel && saw_ann);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_stealth_announcements_propagates_error_instead_of_swallowing() {
        let mut ep = DatagramEndpoint::bind_loopback(0xc762, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = std::sync::Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(NodeRpcRequest::AnnounceStealthOutputV3 { .. }) =
                    NodeRpcRequest::decode(&pkt.frame.payload)
                else {
                    continue;
                };
                let resp = NodeRpcResponse::Error("stealth announcement rejected".into());
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let bob = xcr_sdk::stealth_keypair(&[0x76; 32]);
        let (out, _, _) =
            derive_stealth_output_with_memo_key(&bob.meta_address(), &[0x77; 32]).unwrap();
        let err = publish_stealth_announcements(
            node_addr,
            vec![(
                out.one_time_address,
                out.ephemeral_pub,
                out.view_tag,
                Vec::new(),
                out.kem_ciphertext,
                out.janus_tag,
                out.out_ciphertext,
            )],
        )
        .expect_err("rejected stealth announcement must return Err instead of being swallowed");
        assert!(
            err.to_string()
                .contains("failed to publish 1 stealth announcement")
        );

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        srv.join().unwrap();
    }
}
