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

//! Pure deterministic 1-RTT fast-pay state validation, record emission, and cross-path
//! `SealReserves` / fast-pay lock conflict rules (`docs/CONSENSUS_PONC.md` §4.3).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Instant-payment state validation, commitment binding, stealth claim
//!   nullifier derivation, finalized record construction, and mutual-exclusion conflict rules
//!   between instant-payment votes and epoch-seal reserves must match identically across all
//!   validators and nodes; any unilateral edit forks Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use xcr_consensus::{
    plain_wire_value_commitment, plaintext_fast_transfer_commitment, tx_signing_digest,
};
use xcr_crypto::{
    HybridKeyBundle, PublicKey, Signature, SignatureScheme, SpendSignatureError, StealthClaim,
    domain_hash, verify_account_spend, verify_stealth_claim,
};
use xcr_primitives::{
    AccountError, Address, Amount, ChainDomain, EpochId, FeeSplit, Hash32, Transaction,
    TransactionKind,
};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::p2p::SealReserves;
use xcr_wire_protocol::rpc::MAX_STEALTH_CLAIM_V3_BYTES;

use crate::charge_split;

/// Number of seconds in one canonical UTC ledger day (`86_400`).
pub const SECS_PER_DAY: u64 = 86_400;

/// Canonical UTC day index derived from a seal timestamp (`seal_time_unix / SECS_PER_DAY`).
#[inline]
pub const fn day_index(seal_time_unix: u64) -> u64 {
    seal_time_unix / SECS_PER_DAY
}

/// Domain-separation tag for Pedersen value commitments carried on `FastTransfer` transactions.
pub const COMMIT_TAG: &str = "XCR.CLI.COMMIT_TAG.V1";
/// Domain-separation tag for the wave-0 stealth output claim nullifier.
pub const STEALTH_CLAIM_NULL_V1: &str = "XCR.STEALTH.CLAIM_NULL.V1";
/// Domain-separation tag for wave `>= 1` stealth output claim nullifiers.
pub const STEALTH_CLAIM_NULL_V2: &str = "XCR.STEALTH.CLAIM_NULL.V2";
/// Maximum wave index scanned when deriving an unused stealth claim nullifier.
pub const MAX_STEALTH_CLAIM_WAVES: u64 = 1_024;

/// Computes the signed `FastTransfer::commitment` binding a 32-byte Pedersen `value_commitment`.
#[inline]
pub fn fast_transfer_commit_tag(value_commitment: &[u8; 32]) -> Hash32 {
    domain_hash(COMMIT_TAG, &[value_commitment])
}

/// Computes the wave-0 stealth output claim nullifier (`XCR.STEALTH.CLAIM_NULL.V1`).
#[inline]
pub fn stealth_claim_nullifier_v1(one_time_address: &Address) -> Hash32 {
    domain_hash(STEALTH_CLAIM_NULL_V1, &[one_time_address.as_bytes()])
}

/// Computes the wave `>= 1` stealth output claim nullifier (`XCR.STEALTH.CLAIM_NULL.V2`).
#[inline]
pub fn stealth_claim_nullifier_v2(one_time_address: &Address, wave: u64) -> Hash32 {
    domain_hash(
        STEALTH_CLAIM_NULL_V2,
        &[one_time_address.as_bytes(), &wave.to_le_bytes()],
    )
}

/// Finds the first unspent stealth claim nullifier for `one_time_address` (wave `0` via
/// [`stealth_claim_nullifier_v1`], then waves `1..=MAX_STEALTH_CLAIM_WAVES` via
/// [`stealth_claim_nullifier_v2`]).
pub fn next_stealth_claim_nullifier(
    state: &LedgerState,
    one_time_address: &Address,
) -> Option<Hash32> {
    let base_nullifier = stealth_claim_nullifier_v1(one_time_address);
    let mut wave = 0u64;
    loop {
        let nf = if wave == 0 {
            base_nullifier
        } else {
            stealth_claim_nullifier_v2(one_time_address, wave)
        };
        if !state.spent_nullifiers.contains(&nf) {
            return Some(nf);
        }
        wave += 1;
        if wave > MAX_STEALTH_CLAIM_WAVES {
            return None;
        }
    }
}

/// The sender's active account key and optional cached hybrid key bundle copied from
/// [`LedgerState`] for deterministic signature verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderKey {
    pub public_key: PublicKey,
    pub bundle: Option<HybridKeyBundle>,
}

impl SenderKey {
    /// Resolves the signing key material required to verify `tx` against `state`.
    pub fn of(tx: &Transaction, state: &LedgerState) -> Option<Self> {
        match &tx.kind {
            TransactionKind::FastTransfer { from, .. }
            | TransactionKind::BatchFastTransfer { from, .. } => {
                let account = state.accounts.get(from)?;
                let public_key = state
                    .key_records
                    .get(from)
                    .map_or(account.public_key, |record| record.active_pubkey);
                Some(Self {
                    public_key,
                    bundle: state.key_bundles.get(from).cloned(),
                })
            }
            TransactionKind::DirectStealthTransfer {
                input_one_time_address,
                spend_pub,
                ..
            } => {
                if !state
                    .stealth_utxos
                    .get(input_one_time_address)
                    .is_some_and(|amt| !amt.is_zero())
                {
                    return None;
                }
                Some(Self {
                    public_key: PublicKey {
                        scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                        merkle_root: Hash32(*spend_pub),
                    },
                    bundle: None,
                })
            }
            _ => None,
        }
    }
}

/// Returns the single-owner non-equivocation lock slot `(address, nonce_or_zero)` for any
/// 1-RTT fast-path payment variant (`FastTransfer`, `BatchFastTransfer`, `DirectStealthTransfer`).
pub fn fast_path_slot(tx: &Transaction) -> Option<(Address, u64)> {
    match &tx.kind {
        TransactionKind::FastTransfer { from, nonce, .. }
        | TransactionKind::BatchFastTransfer { from, nonce, .. } => Some((*from, *nonce)),
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            ..
        } => Some((*input_one_time_address, 0)),
        _ => None,
    }
}

/// Returns `true` when `tx` funds `target` with a non-zero stealth output across any fast-path
/// payment variant (`FastTransfer`, `BatchFastTransfer`, or `DirectStealthTransfer`).
pub fn tx_funds_stealth_output(tx: &Transaction, target: &Address) -> bool {
    match &tx.kind {
        TransactionKind::FastTransfer {
            to_stealth, amount, ..
        } => to_stealth == target && !amount.is_zero(),
        TransactionKind::BatchFastTransfer { outputs, .. }
        | TransactionKind::DirectStealthTransfer { outputs, .. } => outputs
            .iter()
            .any(|o| o.to_stealth == *target && !o.amount.is_zero()),
        _ => false,
    }
}

/// Result of verifying a fast-path payment.
pub type Verdict = Result<(), PaymentRejection>;

/// Converts a Bulletproof verification boolean into a canonical [`Verdict`].
#[inline]
pub const fn bulletproof_verdict(ok: bool) -> Verdict {
    if ok {
        Ok(())
    } else {
        Err(PaymentRejection::InvalidBulletproof)
    }
}

/// Deterministic reason a fast-path payment is rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentRejection {
    Duplicate,
    NotFastTransfer,
    CommitmentMismatch,
    FeeTooLow,
    EquivocationLock,
    UnknownSender,
    InvalidSignature,
    MalformedSignature,
    KeyBundleRequired(SpendSignatureError),
    AmountOverflow,
    Account(AccountError),
    InvalidBulletproof,
    /// The committee is deciding a seal whose operations spend from the sender's Account or
    /// stealth output.
    HeldForSeal,
    /// The payment's `expires_epoch` has passed or exceeds the 24-hour maximum horizon (`IFR-12`).
    Expired(&'static str),
}

impl fmt::Display for PaymentRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate => f.write_str("rejected: duplicate transaction"),
            Self::NotFastTransfer => f.write_str("rejected: expected FastTransfer"),
            Self::CommitmentMismatch => f.write_str(
                "rejected: Pedersen value_commitment does not match signed tx commitment",
            ),
            Self::FeeTooLow => f.write_str("rejected: fee below base minimum"),
            Self::EquivocationLock => {
                f.write_str("rejected: double-spend equivocation lock conflict")
            }
            Self::UnknownSender => f.write_str("rejected: unknown sender Pocket"),
            Self::InvalidSignature => f.write_str("rejected: invalid sender signature"),
            Self::MalformedSignature => f.write_str("rejected: malformed sender signature"),
            Self::KeyBundleRequired(e) => write!(f, "rejected: {e}"),
            Self::AmountOverflow => write!(f, "{}", AccountError::AmountOverflow),
            Self::Account(e) => write!(f, "rejected: {e}"),
            Self::InvalidBulletproof => {
                f.write_str("rejected: 64-bit Bulletproof verification failed")
            }
            Self::HeldForSeal => f.write_str(
                "rejected: a contract operation of this Pocket is being sealed; send the \
                 payment again in a moment",
            ),
            Self::Expired(msg) => {
                if let Some(rest) = msg.strip_prefix("rejected: ") {
                    write!(f, "rejected: {rest}")
                } else {
                    write!(f, "rejected: {msg}")
                }
            }
        }
    }
}

impl core::error::Error for PaymentRejection {}

/// Evaluates compact zero-range-proof commitment bindings (`IFR-11`):
/// - Returns `None` only for `FastTransfer` carrying a non-empty 672-byte `BulletproofRange64`.
/// - Returns `Some(Ok(()))` when `bulletproof_672.is_empty()` and `value_commitment` matches the
///   exact plaintext commitment rule.
/// - Fails closed (`Some(Err(..))`) on any forged commitment or unexpected proof payload.
pub fn plaintext_commitment_verdict(
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
) -> Option<Verdict> {
    match &tx.kind {
        TransactionKind::FastTransfer {
            from,
            amount,
            fee,
            nonce,
            commitment,
            ..
        } => {
            if !bulletproof_672.is_empty() {
                return None;
            }
            if amount.checked_add(*fee).is_none() {
                return Some(Err(PaymentRejection::AmountOverflow));
            }
            let (expected_vc, expected_commit) =
                plaintext_fast_transfer_commitment(from, *nonce, *amount);
            if *value_commitment == expected_vc && *commitment == expected_commit {
                Some(Ok(()))
            } else {
                Some(Err(PaymentRejection::CommitmentMismatch))
            }
        }
        TransactionKind::BatchFastTransfer { fee, .. }
        | TransactionKind::DirectStealthTransfer { fee, .. } => {
            if !bulletproof_672.is_empty() {
                return Some(Err(PaymentRejection::InvalidBulletproof));
            }
            let Some(sum) = tx.checked_output_sum() else {
                return Some(Err(PaymentRejection::AmountOverflow));
            };
            if sum.checked_add(*fee).is_none() {
                return Some(Err(PaymentRejection::AmountOverflow));
            }
            if *value_commitment == plain_wire_value_commitment(&tx.id) {
                Some(Ok(()))
            } else {
                Some(Err(PaymentRejection::CommitmentMismatch))
            }
        }
        _ => Some(Err(PaymentRejection::NotFastTransfer)),
    }
}

/// Checks a fast-path payment's sender or direct stealth-spend signature (`IFR-10`, D4).
pub fn check_fast_transfer_signature(
    chain: &ChainDomain,
    tx: &Transaction,
    sender: &SenderKey,
) -> Verdict {
    if let TransactionKind::DirectStealthTransfer {
        input_one_time_address,
        spend_pub,
        ..
    } = &tx.kind
    {
        if tx.signature_bytes.len() > MAX_STEALTH_CLAIM_V3_BYTES {
            return Err(PaymentRejection::MalformedSignature);
        }
        let Some(claim) = StealthClaim::from_bytes(&tx.signature_bytes) else {
            return Err(PaymentRejection::MalformedSignature);
        };
        let digest = tx_signing_digest(chain, &tx.kind);
        if tx.id != digest
            || sender.public_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
            || sender.public_key.merkle_root != Hash32(*spend_pub)
            || !verify_stealth_claim(chain, input_one_time_address, &Address(digest.0), &claim)
        {
            return Err(PaymentRejection::InvalidSignature);
        }
        return Ok(());
    }
    let sig =
        Signature::from_bytes(&tx.signature_bytes).ok_or(PaymentRejection::MalformedSignature)?;
    let digest = tx_signing_digest(chain, &tx.kind);
    if tx.id != digest {
        return Err(PaymentRejection::InvalidSignature);
    }
    verify_account_spend(
        &sender.public_key,
        digest.as_bytes(),
        &sig,
        sender.bundle.as_ref(),
    )
    .map_err(|e| match e {
        SpendSignatureError::Invalid => PaymentRejection::InvalidSignature,
        SpendSignatureError::KeyBundleRequired => PaymentRejection::KeyBundleRequired(e),
    })
    .map(|_| ())
}

/// Deterministic state validation of a `DirectStealthTransfer` against `state` and active
/// non-equivocation `locks`.
#[allow(clippy::too_many_arguments)]
pub fn validate_direct_stealth_transfer_state(
    chain: &ChainDomain,
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
    state: &LedgerState,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    record_lock: bool,
    min_fee_bits: u128,
    active_epoch: EpochId,
    frozen_stealth: Option<&BTreeSet<Address>>,
) -> Result<(), PaymentRejection> {
    if state.finalized_txs.contains(&tx.id) {
        return Err(PaymentRejection::Duplicate);
    }
    tx.check_expiry_at(active_epoch)
        .map_err(PaymentRejection::Expired)?;
    validate_direct_stealth_transfer_body(
        chain,
        tx,
        value_commitment,
        bulletproof_672,
        state,
        locks,
        record_lock,
        min_fee_bits,
        frozen_stealth,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_direct_stealth_transfer_body(
    chain: &ChainDomain,
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
    state: &LedgerState,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    record_lock: bool,
    min_fee_bits: u128,
    frozen_stealth: Option<&BTreeSet<Address>>,
) -> Result<(), PaymentRejection> {
    let TransactionKind::DirectStealthTransfer {
        input_one_time_address,
        input_amount,
        fee,
        ..
    } = &tx.kind
    else {
        return Err(PaymentRejection::NotFastTransfer);
    };
    if !bulletproof_672.is_empty() {
        return Err(PaymentRejection::InvalidBulletproof);
    }
    if input_amount.is_zero() {
        return Err(PaymentRejection::AmountOverflow);
    }
    let total_out = tx
        .checked_output_sum()
        .ok_or(PaymentRejection::AmountOverflow)?;
    let total_spent = total_out
        .checked_add(*fee)
        .ok_or(PaymentRejection::AmountOverflow)?;
    if total_spent != *input_amount {
        return Err(PaymentRejection::Account(
            AccountError::InsufficientBalance {
                available: *input_amount,
                requested: total_spent,
            },
        ));
    }
    if *value_commitment != plain_wire_value_commitment(&tx.id) {
        return Err(PaymentRejection::CommitmentMismatch);
    }
    if fee.bits() < tx.required_min_fee_bits(min_fee_bits) {
        return Err(PaymentRejection::FeeTooLow);
    }
    if let Some(&locked) = locks.get(&(*input_one_time_address, 0))
        && locked != tx.id
    {
        return Err(PaymentRejection::EquivocationLock);
    }
    if frozen_stealth.is_some_and(|frozen| frozen.contains(input_one_time_address)) {
        return Err(PaymentRejection::HeldForSeal);
    }
    let held = state
        .stealth_utxos
        .get(input_one_time_address)
        .copied()
        .filter(|a| !a.is_zero())
        .ok_or(PaymentRejection::UnknownSender)?;
    if held != *input_amount {
        return Err(PaymentRejection::Account(
            AccountError::InsufficientBalance {
                available: held,
                requested: *input_amount,
            },
        ));
    }
    if tx.id != tx_signing_digest(chain, &tx.kind) {
        return Err(PaymentRejection::InvalidSignature);
    }
    if record_lock {
        locks.insert((*input_one_time_address, 0), tx.id);
    }
    Ok(())
}

/// Deterministic state validation of a fast-path payment (`FastTransfer`, `BatchFastTransfer`, or
/// `DirectStealthTransfer`) against `state`, active non-equivocation `locks`, and active seal
/// reserve freezes (`docs/CONSENSUS_PONC.md` §4.3).
///
/// The signature and optional 672-byte Bulletproof are verified separately.
#[allow(clippy::too_many_arguments)]
pub fn validate_fast_transfer_state(
    chain: &ChainDomain,
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
    state: &LedgerState,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    record_lock: bool,
    min_fee_bits: u128,
    active_epoch: EpochId,
    day: u64,
    frozen_accounts: Option<&BTreeSet<Address>>,
    frozen_stealth: Option<&BTreeSet<Address>>,
) -> Result<(), PaymentRejection> {
    if state.finalized_txs.contains(&tx.id) {
        return Err(PaymentRejection::Duplicate);
    }
    tx.check_expiry_at(active_epoch)
        .map_err(PaymentRejection::Expired)?;

    match &tx.kind {
        TransactionKind::FastTransfer {
            from,
            amount,
            fee,
            nonce,
            commitment,
            ..
        } => {
            if amount.checked_add(*fee).is_none() {
                return Err(PaymentRejection::AmountOverflow);
            }
            if bulletproof_672.is_empty() {
                let (expected_vc, expected_commit) =
                    plaintext_fast_transfer_commitment(from, *nonce, *amount);
                if *value_commitment != expected_vc || *commitment != expected_commit {
                    return Err(PaymentRejection::CommitmentMismatch);
                }
            } else {
                let expected_commitment = fast_transfer_commit_tag(value_commitment);
                if *commitment != expected_commitment {
                    return Err(PaymentRejection::CommitmentMismatch);
                }
            }
            if fee.bits() < tx.required_min_fee_bits(min_fee_bits) {
                return Err(PaymentRejection::FeeTooLow);
            }
            if let Some(&locked) = locks.get(&(*from, *nonce))
                && locked != tx.id
            {
                return Err(PaymentRejection::EquivocationLock);
            }
            if frozen_accounts.is_some_and(|frozen| frozen.contains(from)) {
                return Err(PaymentRejection::HeldForSeal);
            }
            let stored = state
                .accounts
                .get(from)
                .ok_or(PaymentRejection::UnknownSender)?;
            if tx.id != tx_signing_digest(chain, &tx.kind) {
                return Err(PaymentRejection::InvalidSignature);
            }
            let mut dry_run = stored.state.clone();
            let debit = amount
                .checked_add(*fee)
                .ok_or(PaymentRejection::AmountOverflow)?;
            dry_run
                .spend_fast(debit, *nonce, day)
                .map_err(PaymentRejection::Account)?;
            if record_lock {
                locks.insert((*from, *nonce), tx.id);
            }
            Ok(())
        }
        TransactionKind::BatchFastTransfer {
            from, fee, nonce, ..
        } => {
            if !bulletproof_672.is_empty() {
                return Err(PaymentRejection::InvalidBulletproof);
            }
            let total_out = tx
                .checked_output_sum()
                .ok_or(PaymentRejection::AmountOverflow)?;
            if total_out.checked_add(*fee).is_none() {
                return Err(PaymentRejection::AmountOverflow);
            }
            if *value_commitment != plain_wire_value_commitment(&tx.id) {
                return Err(PaymentRejection::CommitmentMismatch);
            }
            if fee.bits() < tx.required_min_fee_bits(min_fee_bits) {
                return Err(PaymentRejection::FeeTooLow);
            }
            if let Some(&locked) = locks.get(&(*from, *nonce))
                && locked != tx.id
            {
                return Err(PaymentRejection::EquivocationLock);
            }
            if frozen_accounts.is_some_and(|frozen| frozen.contains(from)) {
                return Err(PaymentRejection::HeldForSeal);
            }
            let stored = state
                .accounts
                .get(from)
                .ok_or(PaymentRejection::UnknownSender)?;
            if tx.id != tx_signing_digest(chain, &tx.kind) {
                return Err(PaymentRejection::InvalidSignature);
            }
            let mut dry_run = stored.state.clone();
            let debit = total_out
                .checked_add(*fee)
                .ok_or(PaymentRejection::AmountOverflow)?;
            dry_run
                .spend_fast(debit, *nonce, day)
                .map_err(PaymentRejection::Account)?;
            if record_lock {
                locks.insert((*from, *nonce), tx.id);
            }
            Ok(())
        }
        TransactionKind::DirectStealthTransfer { .. } => validate_direct_stealth_transfer_body(
            chain,
            tx,
            value_commitment,
            bulletproof_672,
            state,
            locks,
            record_lock,
            min_fee_bits,
            frozen_stealth,
        ),
        _ => Err(PaymentRejection::NotFastTransfer),
    }
}

/// Pure deterministic records produced when committing a certified fast-path payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FastTransferRecords {
    /// WAL records to append atomically as one batch (or sequentially for `FastTransfer`).
    pub records: Vec<WalRecord>,
    /// Fee split charged under `legacy_supply_floor_bps`.
    pub fee_split: FeeSplit,
    /// Non-equivocation lock slot `(address, nonce_or_zero)` bound by this transaction.
    pub lock_slot: (Address, u64),
}

/// Builds the exact deterministic [`WalRecord`] batch for a certified fast-path payment
/// (`FastTransfer`, `BatchFastTransfer`, or `DirectStealthTransfer`) without touching disk.
///
/// Returns `None` if `tx` is already finalized, expired at `epoch`, or cannot apply against `state`.
pub fn apply_fast_transfer_records(
    tx: &Transaction,
    epoch: EpochId,
    day: u64,
    legacy_supply_floor_bps: u16,
    state: &LedgerState,
) -> Option<FastTransferRecords> {
    if state.finalized_txs.contains(&tx.id) || tx.check_expiry_at(epoch).is_err() {
        return None;
    }
    match &tx.kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            amount,
            fee,
            nonce,
            innocence_nullifier,
            ..
        } => {
            let stored = state.accounts.get(from)?;
            let split = charge_split(legacy_supply_floor_bps, *fee);
            let mut next_state = stored.state.clone();
            let debit = amount.checked_add(*fee)?;
            next_state.spend_fast(debit, *nonce, day).ok()?;
            let sig = Signature::from_bytes(&tx.signature_bytes);
            let mut records = Vec::with_capacity(2);
            if let Some(bundle) = sig.as_ref().and_then(Signature::hybrid_key_bundle)
                && state.key_bundle_fits(from, bundle)
            {
                records.push(WalRecord::PublishKeyBundle {
                    address: *from,
                    bundle: bundle.clone(),
                });
            }
            records.push(WalRecord::RecordFastFinality {
                tx_id: tx.id,
                sender: *from,
                new_nonce: next_state.nonce,
                new_balance: next_state.balance,
                new_daily_spent: next_state.daily_spent,
                day_index: next_state.current_day,
                recipient_stealth: *to_stealth,
                stealth_amount: *amount,
                fee_worker: split.worker_reward,
                fee_burned: split.burned,
                nullifier: *innocence_nullifier,
                epoch,
            });
            Some(FastTransferRecords {
                records,
                fee_split: split,
                lock_slot: (*from, *nonce),
            })
        }
        TransactionKind::BatchFastTransfer {
            from,
            outputs,
            fee,
            nonce,
            ..
        } => {
            let total_out = tx.checked_output_sum()?;
            let stored = state.accounts.get(from)?;
            let split = charge_split(legacy_supply_floor_bps, *fee);
            let mut next_state = stored.state.clone();
            let debit = total_out.checked_add(*fee)?;
            next_state.spend_fast(debit, *nonce, day).ok()?;
            let sig = Signature::from_bytes(&tx.signature_bytes);
            let mut records = Vec::with_capacity(outputs.len() + 2);
            if let Some(bundle) = sig.as_ref().and_then(Signature::hybrid_key_bundle)
                && state.key_bundle_fits(from, bundle)
            {
                records.push(WalRecord::PublishKeyBundle {
                    address: *from,
                    bundle: bundle.clone(),
                });
            }
            let recipient_stealth = outputs.first().map_or(Address::ZERO, |o| o.to_stealth);
            let stealth_amount = outputs.first().map_or(Amount::ZERO, |o| o.amount);
            records.push(WalRecord::RecordFastFinality {
                tx_id: tx.id,
                sender: *from,
                new_nonce: next_state.nonce,
                new_balance: next_state.balance,
                new_daily_spent: next_state.daily_spent,
                day_index: next_state.current_day,
                recipient_stealth,
                stealth_amount,
                fee_worker: split.worker_reward,
                fee_burned: split.burned,
                nullifier: None,
                epoch,
            });
            for extra in outputs.iter().skip(1) {
                records.push(WalRecord::KeepStealthRemainder {
                    one_time_address: extra.to_stealth,
                    amount: extra.amount,
                });
            }
            Some(FastTransferRecords {
                records,
                fee_split: split,
                lock_slot: (*from, *nonce),
            })
        }
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            input_amount,
            outputs,
            fee,
            ..
        } => {
            if input_amount.is_zero() {
                return None;
            }
            let total_out = tx.checked_output_sum()?;
            if total_out.checked_add(*fee) != Some(*input_amount) {
                return None;
            }
            if state.stealth_utxos.get(input_one_time_address).copied() != Some(*input_amount) {
                return None;
            }
            let claim_nullifier = next_stealth_claim_nullifier(state, input_one_time_address)?;
            let split = charge_split(legacy_supply_floor_bps, *fee);
            let mut records = Vec::with_capacity(outputs.len() + 1);
            records.push(WalRecord::ClaimStealthUtxo {
                tx_id: tx.id,
                one_time_address: *input_one_time_address,
                claimant_account: Address::ZERO,
                new_account_balance: Amount::ZERO,
                fee_burned: split.burned,
                claim_nullifier,
            });
            for out in outputs {
                records.push(WalRecord::KeepStealthRemainder {
                    one_time_address: out.to_stealth,
                    amount: out.amount,
                });
            }
            Some(FastTransferRecords {
                records,
                fee_split: split,
                lock_slot: (*input_one_time_address, 0),
            })
        }
        _ => None,
    }
}

/// Whether a node's ledger state matches a seal's [`SealReserves`] preconditions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReserveCheck {
    /// Accounts that have made fewer payments locally than the seal pins, with local nonce.
    pub accounts_behind: Vec<(Address, u64)>,
    /// Stealth outputs holding less locally than the seal reserves.
    pub stealth_behind: Vec<Address>,
    /// First Account that has made more payments locally than the seal pins.
    pub account_ahead: Option<Address>,
}

impl ReserveCheck {
    /// Returns `true` when every reserved account nonce matches and every reserved stealth output
    /// holds at least the reserved amount.
    pub fn ready(&self) -> bool {
        self.accounts_behind.is_empty()
            && self.stealth_behind.is_empty()
            && self.account_ahead.is_none()
    }
}

/// Compares what `reserves` says a seal's operations start from with what `state` holds.
pub fn check_reserves(reserves: &SealReserves, state: &LedgerState) -> ReserveCheck {
    let mut check = ReserveCheck::default();
    for &(account, payments_made) in &reserves.account_nonce_pins {
        let here = state
            .accounts
            .get(&account)
            .map_or(0, |held| held.state.nonce);
        if here < payments_made {
            check.accounts_behind.push((account, here));
        } else if here > payments_made {
            check.account_ahead.get_or_insert(account);
        }
    }
    for &(output, amount) in &reserves.stealth {
        let here = state
            .stealth_utxos
            .get(&output)
            .copied()
            .unwrap_or(Amount::ZERO);
        if here < amount {
            check.stealth_behind.push(output);
        }
    }
    check
}

/// A direct stealth spend applies only while the live output still holds the exact signed input.
/// Returns `true` when the live output amount has changed so the spend can no longer apply.
pub fn direct_stealth_spend_cannot_apply(state: &LedgerState, tx: &Transaction) -> bool {
    let TransactionKind::DirectStealthTransfer {
        input_one_time_address,
        input_amount,
        ..
    } = &tx.kind
    else {
        return false;
    };
    state
        .stealth_utxos
        .get(input_one_time_address)
        .is_some_and(|live| live != input_amount)
}

/// Whether the fast-path lock slot `(addr, number)` for `tx_id` has already been spent or
/// overtaken in `state`.
pub fn payment_slot_is_spent(
    state: &LedgerState,
    addr: &Address,
    number: u64,
    tx_id: &Hash32,
) -> bool {
    if state.finalized_txs.contains(tx_id) {
        return true;
    }
    if let Some(held) = state.accounts.get(addr) {
        return held.state.nonce > number;
    }
    number == 0
        && !state.stealth_utxos.contains_key(addr)
        && state
            .spent_nullifiers
            .contains(&stealth_claim_nullifier_v1(addr))
}

/// First unapplied fast-path payment of `account` numbered `>= from_number` present in `locks`.
pub fn unapplied_payment_vote(
    state: &LedgerState,
    locks: &BTreeMap<(Address, u64), Hash32>,
    account: Address,
    from_number: u64,
) -> Option<(u64, Hash32)> {
    locks
        .range((account, from_number)..=(account, u64::MAX))
        .find(|(_, tx_id)| !state.finalized_txs.contains(tx_id))
        .map(|(&(_, number), &tx_id)| (number, tx_id))
}

/// Whether a locked payment vote for `addr` has been superseded by either an Account key rotation
/// (making its signature invalid against the active key) or a live stealth output amount change
/// (`docs/KEY_ROTATION_PLAN.md` §4, `IFR-10`).
pub fn locked_payment_superseded(
    chain: &ChainDomain,
    state: &LedgerState,
    addr: &Address,
    tx: &Transaction,
) -> bool {
    let stale_after_key_rotation = state.key_records.contains_key(addr)
        && SenderKey::of(tx, state)
            .is_none_or(|key| check_fast_transfer_signature(chain, tx, &key).is_err());
    stale_after_key_rotation || direct_stealth_spend_cannot_apply(state, tx)
}

/// Unapplied `DirectStealthTransfer` spending `stealth_addr` recorded in `locks` or via
/// `lookup_locked_tx_id` (`IFR-10`, rule 1).
pub fn unapplied_stealth_payment_vote_with(
    state: &LedgerState,
    locks: &BTreeMap<(Address, u64), Hash32>,
    lookup_locked_tx_id: impl Fn(&(Address, u64)) -> Option<Hash32>,
    stealth_addr: Address,
) -> Option<Hash32> {
    let slot = (stealth_addr, 0);
    let tx_id = locks
        .get(&slot)
        .copied()
        .or_else(|| lookup_locked_tx_id(&slot))?;
    (!state.finalized_txs.contains(&tx_id)).then_some(tx_id)
}

/// Unapplied `DirectStealthTransfer` spending `stealth_addr` recorded in `locks` or
/// `locked_payments` (`IFR-10`, rule 1).
pub fn unapplied_stealth_payment_vote(
    state: &LedgerState,
    locks: &BTreeMap<(Address, u64), Hash32>,
    locked_payments: Option<&BTreeMap<(Address, u64), Hash32>>,
    stealth_addr: Address,
) -> Option<Hash32> {
    unapplied_stealth_payment_vote_with(
        state,
        locks,
        |slot| locked_payments.and_then(|m| m.get(slot).copied()),
        stealth_addr,
    )
}

/// First Account or stealth output among `reserves` blocked by an unapplied fast-path payment
/// vote (`docs/CONSENSUS_PONC.md` §4.3 rule 1), querying any secondary locked-payment journal via
/// `lookup_locked_tx_id` without allocating an intermediate map.
pub fn reserve_blocked_by_payment_with(
    state: &LedgerState,
    reserves: &SealReserves,
    locks: &BTreeMap<(Address, u64), Hash32>,
    lookup_locked_tx_id: impl Fn(&(Address, u64)) -> Option<Hash32>,
) -> Option<(Address, u64)> {
    if let Some(blocked_account) =
        reserves
            .account_nonce_pins
            .iter()
            .find_map(|&(account, payments_made)| {
                unapplied_payment_vote(state, locks, account, payments_made)
                    .map(|(number, _)| (account, number))
            })
    {
        return Some(blocked_account);
    }
    reserves.stealth.iter().find_map(|&(stealth_addr, _)| {
        unapplied_stealth_payment_vote_with(state, locks, &lookup_locked_tx_id, stealth_addr)
            .map(|_| (stealth_addr, 0))
    })
}

/// First Account or stealth output among `reserves` blocked by an unapplied fast-path payment
/// vote (`docs/CONSENSUS_PONC.md` §4.3 rule 1).
pub fn reserve_blocked_by_payment(
    state: &LedgerState,
    reserves: &SealReserves,
    locks: &BTreeMap<(Address, u64), Hash32>,
    locked_payments: Option<&BTreeMap<(Address, u64), Hash32>>,
) -> Option<(Address, u64)> {
    reserve_blocked_by_payment_with(state, reserves, locks, |slot| {
        locked_payments.and_then(|m| m.get(slot).copied())
    })
}

/// First stealth output in `reserves` that conflicts with a locked `DirectStealthTransfer` slot
/// `(addr, 0)` (`IFR-10`, rule 1).
pub fn blocked_stealth_reserve<V>(
    reserves: &SealReserves,
    locked_slots: &BTreeMap<(Address, u64), V>,
) -> Option<Address> {
    reserves
        .stealth
        .iter()
        .find_map(|&(addr, _)| locked_slots.contains_key(&(addr, 0)).then_some(addr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;
    use xcr_consensus::NetworkProfile;
    use xcr_crypto::{Keypair, StealthKeypair, derive_stealth_output};
    use xcr_primitives::{
        AccountState, DEFAULT_ACCOUNT_DAILY_LIMIT, MIN_BASE_FEE_BITS, StealthTransferOutput,
    };

    fn test_chain() -> ChainDomain {
        NetworkProfile::LocalDevnet.chain_domain()
    }

    fn seed_account(state: &mut LedgerState, seed: [u8; 32], balance: Amount) -> Keypair {
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed);
        state.apply_in_memory(
            WalRecord::RecordEpochSettlement {
                epoch: EpochId(state.latest_epoch.0 + 1),
                minted_emission: balance,
                worker_fees: Amount::ZERO,
                burned_fees: Amount::ZERO,
                payouts: Vec::new(),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(balance, DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
            true,
        );
        kp
    }

    fn sign_account_tx(
        chain: &ChainDomain,
        kp: &mut Keypair,
        kind: TransactionKind,
        publish_bundle: bool,
    ) -> Transaction {
        let id = tx_signing_digest(chain, &kind);
        let sig = if publish_bundle {
            kp.sign_publishing_key_bundle(id.as_bytes()).unwrap()
        } else {
            kp.sign(id.as_bytes())
        };
        Transaction::new(id, kind, sig.to_bytes())
    }

    #[test]
    fn domain_hashes_match_canonical_strings() {
        let vc = [0x42u8; 32];
        assert_eq!(
            fast_transfer_commit_tag(&vc),
            domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&vc])
        );
        let addr = Address::from_bytes([0x19u8; 32]);
        assert_eq!(
            stealth_claim_nullifier_v1(&addr),
            domain_hash("XCR.STEALTH.CLAIM_NULL.V1", &[addr.as_bytes()])
        );
        assert_eq!(
            stealth_claim_nullifier_v2(&addr, 7),
            domain_hash(
                "XCR.STEALTH.CLAIM_NULL.V2",
                &[addr.as_bytes(), &7u64.to_le_bytes()]
            )
        );
    }

    #[test]
    fn fast_transfer_validation_signature_and_record_emission() {
        let chain = test_chain();
        let mut state = LedgerState::new();
        let mut alice = seed_account(&mut state, [0x11; 32], Amount::from_credits(50).unwrap());

        let amount = Amount::from_credits(7).unwrap();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let to_stealth = Address::from_bytes([0x22; 32]);
        let (vc, commit) = plaintext_fast_transfer_commitment(&alice.address(), 0, amount);
        let kind = TransactionKind::FastTransfer {
            from: alice.address(),
            to_stealth,
            stealth_view_tag: 3,
            amount,
            fee,
            nonce: 0,
            commitment: commit,
            innocence_nullifier: None,
        };
        let tx = sign_account_tx(&chain, &mut alice, kind, true);

        let mut locks = BTreeMap::new();
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &tx,
                &vc,
                &[],
                &state,
                &mut locks,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                0,
                None,
                None,
            ),
            Ok(())
        );
        assert_eq!(locks.get(&(alice.address(), 0)), Some(&tx.id));
        assert_eq!(plaintext_commitment_verdict(&tx, &vc, &[]), Some(Ok(())));

        let sender = SenderKey::of(&tx, &state).expect("sender key");
        assert_eq!(check_fast_transfer_signature(&chain, &tx, &sender), Ok(()));

        // Frozen account must be rejected with HeldForSeal.
        let frozen = BTreeSet::from([alice.address()]);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &tx,
                &vc,
                &[],
                &state,
                &mut locks,
                false,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                0,
                Some(&frozen),
                None,
            ),
            Err(PaymentRejection::HeldForSeal)
        );

        let applied = apply_fast_transfer_records(&tx, EpochId(1), 0, 0, &state)
            .expect("fast transfer records");
        assert_eq!(applied.records.len(), 2);
        assert!(matches!(
            applied.records[0],
            WalRecord::PublishKeyBundle { .. }
        ));
        assert!(matches!(
            applied.records[1],
            WalRecord::RecordFastFinality { .. }
        ));
        assert_eq!(applied.lock_slot, (alice.address(), 0));

        for rec in applied.records {
            state.apply_in_memory(rec, true);
        }
        assert_eq!(state.stealth_utxos.get(&to_stealth), Some(&amount));
        assert!(payment_slot_is_spent(&state, &alice.address(), 0, &tx.id));
    }

    #[test]
    fn direct_stealth_transfer_validates_and_advances_nullifier_wave() {
        let chain = test_chain();
        let mut state = LedgerState::new();
        let stealth_seed = [0x44; 32];
        let skp = StealthKeypair::from_seed(&stealth_seed);
        let (derived, tweak) = derive_stealth_output(&skp.meta_address(), &[0x55; 32]).unwrap();
        let input_addr = derived.one_time_address;
        let input_amount = Amount::from_credits(5).unwrap();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let out_amount = input_amount.checked_sub(fee).unwrap();

        state.apply_in_memory(
            WalRecord::KeepStealthRemainder {
                one_time_address: input_addr,
                amount: input_amount,
            },
            true,
        );
        // Simulate wave 0 already spent so wave 1 must be chosen.
        state.insert_nullifier_mem(stealth_claim_nullifier_v1(&input_addr), true);

        let kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: input_addr,
            input_amount,
            spend_pub: skp.meta_address().spend_pub,
            stealth_tweak: tweak,
            outputs: vec![StealthTransferOutput {
                to_stealth: Address::from_bytes([0x66; 32]),
                stealth_view_tag: 7,
                amount: out_amount,
            }],
            fee,
            expires_epoch: EpochId(10),
        };
        let id = tx_signing_digest(&chain, &kind);
        let sig_bytes = skp
            .sign_claim(&chain, &input_addr, &Address(id.0), &tweak)
            .to_bytes();
        let tx = Transaction::new(id, kind, sig_bytes);
        let vc = plain_wire_value_commitment(&tx.id);

        let mut locks = BTreeMap::new();
        assert_eq!(
            validate_direct_stealth_transfer_state(
                &chain,
                &tx,
                &vc,
                &[],
                &state,
                &mut locks,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(2),
                None,
            ),
            Ok(())
        );
        let sender = SenderKey::of(&tx, &state).expect("stealth sender");
        assert_eq!(check_fast_transfer_signature(&chain, &tx, &sender), Ok(()));

        let applied = apply_fast_transfer_records(&tx, EpochId(2), 0, 0, &state)
            .expect("direct stealth records");
        assert_eq!(applied.records.len(), 2);
        match &applied.records[0] {
            WalRecord::ClaimStealthUtxo {
                claim_nullifier, ..
            } => assert_eq!(*claim_nullifier, stealth_claim_nullifier_v2(&input_addr, 1)),
            other => panic!("expected ClaimStealthUtxo, got {other:?}"),
        }

        // Cross-path reserve conflict check.
        let reserves = SealReserves {
            account_nonce_pins: Vec::new(),
            stealth: vec![(input_addr, input_amount)],
            pool: None,
            relay: None,
            dag_batches: None,
        };
        assert_eq!(blocked_stealth_reserve(&reserves, &locks), Some(input_addr));
        assert_eq!(
            reserve_blocked_by_payment(&state, &reserves, &locks, None),
            Some((input_addr, 0))
        );
        assert!(check_reserves(&reserves, &state).ready());
        assert_eq!(
            PaymentRejection::Expired("rejected: tx expired").to_string(),
            "rejected: tx expired"
        );
        assert_eq!(bulletproof_verdict(true), Ok(()));
        assert_eq!(
            bulletproof_verdict(false),
            Err(PaymentRejection::InvalidBulletproof)
        );
        // Generic `blocked_stealth_reserve` and `_with` helpers accept arbitrary locked-journal values.
        let custom_journal: BTreeMap<(Address, u64), (Hash32, u8)> =
            BTreeMap::from([((input_addr, 0), (tx.id, 1))]);
        assert_eq!(
            blocked_stealth_reserve(&reserves, &custom_journal),
            Some(input_addr)
        );
        assert_eq!(
            reserve_blocked_by_payment_with(&state, &reserves, &BTreeMap::new(), |slot| {
                custom_journal.get(slot).map(|(id, _)| *id)
            }),
            Some((input_addr, 0))
        );
        assert!(!locked_payment_superseded(&chain, &state, &input_addr, &tx));
        // Topping up the stealth output supersedes the exact-input direct stealth spend.
        state.apply_in_memory(
            WalRecord::KeepStealthRemainder {
                one_time_address: input_addr,
                amount: Amount::from_bits(1),
            },
            true,
        );
        assert!(locked_payment_superseded(&chain, &state, &input_addr, &tx));
    }

    #[test]
    fn day_index_matches_utc_day_boundaries() {
        assert_eq!(SECS_PER_DAY, 86_400);
        assert_eq!(day_index(0), 0);
        assert_eq!(day_index(SECS_PER_DAY - 1), 0);
        assert_eq!(day_index(SECS_PER_DAY), 1);
        assert_eq!(day_index(20_000 * SECS_PER_DAY + 43_200), 20_000);
    }
}
