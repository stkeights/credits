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

//! Hard-turnstile extension-rollup registration and batch submission (`S-05`).
//!
//! Enables real post-quantum STARK proof suites (`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 = 0x02` and
//! `PROOF_SUITE_RECURSIVE_STARK = 0x04`) while unconditionally rejecting unknown or unverified
//! proof suites. Every batch enforces monotonic `batch_nonce`, `spent_nullifiers` replay
//! protection, weight-scaled fee charging, [`check_turnstile_conservation`] across all withdrawn
//! assets using checked `u128` arithmetic, and atomic decrement of `state.extension_locked`.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use xcr_contracts::extension_rollup::{
    ExtensionBatchSubmission, ExtensionDaCommitment, ExtensionRegistryEntry, MAX_WITHDRAWALS,
    check_turnstile_conservation, extension_batch_digest, extension_batch_digest_with_da,
};
pub use xcr_contracts::extension_rollup::{
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_RECURSIVE_STARK,
};
use xcr_contracts::key_rotation::may_act;
use xcr_crypto::{PublicKey, Signature, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_stark::recursive::{
    AggregatedProof, MAX_STATEMENT_STEPS, RpoStatement, RpoStatementAir, verify_aggregated_proof,
};
use xcr_stark::{Fp, StarkParams, StarkProof384, verify_384};
use xcr_state::{ArchivedAccountStub, LedgerState, WalRecord};
use xcr_wire_protocol::shred::{Da2DCellSample, MAX_DA_2D_K};

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{Change, Ctx, Outcome, charge_split, debit_balance_checked, reject};

/// Maximum number of withdrawals allowed in a single extension batch (aligned with
/// [`MAX_WITHDRAWALS`]).
pub const MAX_EXTENSION_BATCH_WITHDRAWALS: usize = MAX_WITHDRAWALS;

/// Returns whether `suite_id` is an activated extension-rollup proof verifier suite.
///
/// Activated suites:
/// - `0x02` ([`PROOF_SUITE_GOLDILOCKS_SHA3_384_V1`]): Goldilocks STARK with SHA3-384 commitments.
/// - `0x04` ([`PROOF_SUITE_RECURSIVE_STARK`]): Recursive STARK aggregation proof.
#[inline]
pub const fn is_supported_proof_suite(suite_id: u8) -> bool {
    matches!(
        suite_id,
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 | PROOF_SUITE_RECURSIVE_STARK
    )
}

/// Computes the weight-scaled minimum fee for an extension rollup batch submission (`SR-19`).
pub fn extension_batch_weight_min_fee(submission: &ExtensionBatchSubmission, ctx: &Ctx) -> Amount {
    let encoded_len = submission.encoded_len_hint();
    let weight_units = (encoded_len.max(1) as u64).div_ceil(512).max(1);
    Amount::from_bits(ctx.min_fee.bits().saturating_mul(u128::from(weight_units)))
}

fn hash32_to_rpo_digest(h: &Hash32) -> [Fp; 4] {
    let b = h.as_bytes();
    let limb = |i: usize| {
        let raw = u64::from_le_bytes(b[i * 8..(i + 1) * 8].try_into().unwrap());
        Fp::new(raw)
    };
    [limb(0), limb(1), limb(2), limb(3)]
}

/// Verifies a real STARK proof for an activated extension-rollup proof suite (`0x02` or `0x04`).
pub fn verify_extension_stark_proof(
    suite_id: u8,
    prev_state_root: &Hash32,
    batch_digest: &Hash32,
    proof: &[u8],
) -> bool {
    if proof.is_empty() || !is_supported_proof_suite(suite_id) {
        return false;
    }
    let start_digest = hash32_to_rpo_digest(prev_state_root);
    let end_digest = hash32_to_rpo_digest(batch_digest);
    let params = StarkParams::DEFAULT;
    match suite_id {
        PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 => {
            if proof.len() < 4 {
                return false;
            }
            let Ok(steps) = u16::try_from(u32::from_le_bytes(proof[0..4].try_into().unwrap()))
            else {
                return false;
            };
            if steps == 0 || usize::from(steps) > MAX_STATEMENT_STEPS {
                return false;
            }
            let Some(stark_proof) = StarkProof384::from_bytes(&proof[4..]) else {
                return false;
            };
            let air = RpoStatementAir {
                statement: RpoStatement {
                    start_digest,
                    end_digest,
                    steps,
                },
            };
            verify_384(&air, &stark_proof, &params).is_ok()
        }
        PROOF_SUITE_RECURSIVE_STARK => {
            let Some(agg) = AggregatedProof::from_bytes(proof) else {
                return false;
            };
            let first_matches = agg
                .statements
                .first()
                .is_some_and(|s| s.start_digest == start_digest);
            let last_matches = agg
                .statements
                .last()
                .is_some_and(|s| s.end_digest == end_digest);
            if !first_matches || !last_matches {
                return false;
            }
            verify_aggregated_proof(&agg, &params, &params).is_ok()
        }
        _ => false,
    }
}

/// Canonical digest signed by `entry.owner` when registering an extension rollup.
pub fn register_extension_digest(
    chain: &ChainDomain,
    entry: &ExtensionRegistryEntry,
    fee: Amount,
) -> Hash32 {
    chain_domain_hash(
        "XCR.EXTENSION.REGISTER.V1",
        chain,
        &[
            entry.extension_id.as_bytes(),
            &[entry.verifier_suite_id],
            entry.state_root.as_bytes(),
            &entry.batch_nonce.to_le_bytes(),
            entry.owner.as_bytes(),
            &entry.bond.bits().to_le_bytes(),
            &[u8::from(entry.paused)],
            &fee.bits().to_le_bytes(),
        ],
    )
}

/// Registers a new extension rollup (`S-05`), rejecting unknown proof suites.
pub fn register_extension(
    chain: &ChainDomain,
    entry: ExtensionRegistryEntry,
    owner_pubkey: &PublicKey,
    signature_bytes: &[u8],
    fee: Amount,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    if entry.extension_id == Hash32::ZERO {
        return reject(state, entry.extension_id, "extension id must be non-zero");
    }
    if entry.batch_nonce != 0 {
        return reject(
            state,
            entry.extension_id,
            "initial extension batch_nonce must be 0",
        );
    }
    if fee < ctx.min_fee {
        return reject(state, entry.extension_id, "fee below minimum");
    }
    if !is_supported_proof_suite(entry.verifier_suite_id) {
        return reject(
            state,
            entry.extension_id,
            "unknown or unverified extension proof suite",
        );
    }
    if state.extensions.contains_key(&entry.extension_id) {
        return reject(state, entry.extension_id, "extension already registered");
    }
    let digest = register_extension_digest(chain, &entry, fee);
    if !may_act(state, &entry.owner, owner_pubkey)
        || Signature::from_bytes(signature_bytes)
            .is_none_or(|sig| !owner_pubkey.verify(digest.as_bytes(), &sig))
    {
        return reject(
            state,
            entry.extension_id,
            "invalid extension owner signature",
        );
    }
    let Some(total_debit) = entry.bond.checked_add(fee) else {
        return reject(state, entry.extension_id, "extension bond overflow");
    };
    let new_owner_bal = match debit_balance_checked(state, &entry.owner, total_debit) {
        Ok(b) => b,
        Err(err) => return reject(state, entry.extension_id, err),
    };
    let fs = charge_split(ctx.legacy_supply_floor_bps, fee);
    Change::receipt(
        vec![
            WalRecord::RecordExtensionEntry { entry },
            WalRecord::UpsertLaneOrBundle {
                tx_id: digest,
                lane_update: None,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: vec![(entry.owner, new_owner_bal)],
                fee_burned: fs.burned,
            },
        ],
        Some(fs),
        entry.extension_id,
        entry.bond,
        "extension rollup registered",
    )
}

/// Hook for `OP_VERIFY_EXTENSION_BATCH` using the protocol's active STARK proof-suite registry.
pub fn submit_extension_batch(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    submit_extension_batch_with_verifier(
        chain,
        submission,
        state,
        ctx,
        |suite_id, batch_digest, proof| {
            verify_extension_stark_proof(suite_id, &submission.prev_state_root, batch_digest, proof)
        },
    )
}

/// Verifies a slice of 2D Cauchy Reed-Solomon [`Da2DCellSample`] proofs against an
/// [`ExtensionDaCommitment`] (`[E-07]`):
/// - `da` must be valid and non-empty.
/// - `1 <= matrix_k <= MAX_DA_2D_K` and `usize::from(da.shred_count) == 4 * matrix_k * matrix_k`.
/// - Every provided sample must pass `O(log k)` verification against `da.blob_commitment`.
pub fn verify_extension_da_samples(
    da: &ExtensionDaCommitment,
    matrix_k: usize,
    samples: &[Da2DCellSample],
) -> bool {
    if !da.is_valid()
        || da.is_empty()
        || matrix_k == 0
        || matrix_k > MAX_DA_2D_K
        || samples.is_empty()
    {
        return false;
    }
    let expected_shreds = 4usize.saturating_mul(matrix_k).saturating_mul(matrix_k);
    if usize::from(da.shred_count) != expected_shreds {
        return false;
    }
    samples
        .iter()
        .all(|s| s.verify(&da.blob_commitment.0, matrix_k))
}

/// Canonical wire encoder for a `ConsensusTx` (`OP_VERIFY_EXTENSION_BATCH`) payload carrying an
/// [`ExtensionBatchSubmission`] and an optional [`ExtensionDaCommitment`].
pub fn encode_extension_batch_payload(
    submission: &ExtensionBatchSubmission,
    da: Option<&ExtensionDaCommitment>,
) -> Result<Vec<u8>, &'static str> {
    if submission.withdrawals.len() > MAX_EXTENSION_BATCH_WITHDRAWALS.min(MAX_WITHDRAWALS) {
        return Err("too many withdrawals in extension batch");
    }
    let mut out = Vec::with_capacity(submission.encoded_len_hint() + 40);
    out.extend_from_slice(submission.extension_id.as_bytes());
    out.extend_from_slice(&submission.batch_nonce.to_le_bytes());
    out.extend_from_slice(submission.prev_state_root.as_bytes());
    out.extend_from_slice(submission.new_state_root.as_bytes());
    out.push(submission.proof_suite_id);
    out.extend_from_slice(&(submission.withdrawals.len() as u32).to_le_bytes());
    for (recipient, asset_id, amount) in &submission.withdrawals {
        out.extend_from_slice(recipient.as_bytes());
        out.extend_from_slice(asset_id.as_bytes());
        out.extend_from_slice(&amount.bits().to_le_bytes());
    }
    let proof_len =
        u32::try_from(submission.proof.len()).map_err(|_| "extension proof exceeds u32")?;
    out.extend_from_slice(&proof_len.to_le_bytes());
    out.extend_from_slice(&submission.proof);
    match da {
        None => out.push(0),
        Some(c) => {
            out.push(1);
            out.extend_from_slice(&c.encode());
        }
    }
    Ok(out)
}

/// Canonical wire decoder for [`encode_extension_batch_payload`].
pub fn decode_extension_batch_payload(
    bytes: &[u8],
) -> Option<(ExtensionBatchSubmission, Option<ExtensionDaCommitment>)> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let slice = bytes.get(*pos..end)?;
        *pos = end;
        Some(slice)
    };
    let extension_id = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
    let batch_nonce = u64::from_le_bytes(take(&mut pos, 8)?.try_into().ok()?);
    let prev_state_root = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
    let new_state_root = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
    let proof_suite_id = take(&mut pos, 1)?[0];
    let w_count = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
    if w_count > MAX_EXTENSION_BATCH_WITHDRAWALS.min(MAX_WITHDRAWALS) {
        return None;
    }
    let mut withdrawals = Vec::with_capacity(w_count);
    for _ in 0..w_count {
        let recipient = Address::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
        let asset_id = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
        let amount = Amount::from_bits(u128::from_le_bytes(take(&mut pos, 16)?.try_into().ok()?));
        withdrawals.push((recipient, asset_id, amount));
    }
    let proof_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
    if proof_len > xcr_contracts::consensus_tx::MAX_CONSENSUS_PAYLOAD_BYTES {
        return None;
    }
    let proof = take(&mut pos, proof_len)?.to_vec();
    let has_da = take(&mut pos, 1)?[0];
    let da = match has_da {
        0 => None,
        1 => Some(ExtensionDaCommitment::decode(take(
            &mut pos,
            ExtensionDaCommitment::ENCODED_LEN,
        )?)?),
        _ => return None,
    };
    if pos != bytes.len() {
        return None;
    }
    Some((
        ExtensionBatchSubmission {
            extension_id,
            batch_nonce,
            prev_state_root,
            new_state_root,
            withdrawals,
            proof_suite_id,
            proof,
        },
        da,
    ))
}

/// Validates and settles an extension-rollup batch bound to a 2D Cauchy RS
/// [`ExtensionDaCommitment`] (`[E-07]`) using the protocol's active STARK verifier.
#[allow(clippy::too_many_arguments)]
pub fn submit_extension_batch_with_da(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    da: &ExtensionDaCommitment,
    matrix_k: Option<usize>,
    da_samples: &[Da2DCellSample],
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    submit_extension_batch_with_da_and_verifier(
        chain,
        submission,
        da,
        matrix_k,
        da_samples,
        state,
        ctx,
        |suite_id, batch_digest, proof| {
            verify_extension_stark_proof(suite_id, &submission.prev_state_root, batch_digest, proof)
        },
    )
}

/// Like [`submit_extension_batch_with_da`], taking an explicit proof verification closure.
#[allow(clippy::too_many_arguments)]
pub fn submit_extension_batch_with_da_and_verifier<F>(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    da: &ExtensionDaCommitment,
    matrix_k: Option<usize>,
    da_samples: &[Da2DCellSample],
    state: &LedgerState,
    ctx: &Ctx,
    verify_proof: F,
) -> Outcome
where
    F: FnOnce(u8, &Hash32, &[u8]) -> bool,
{
    if !da.is_valid() {
        return reject(
            state,
            submission.extension_id,
            "invalid ExtensionDaCommitment",
        );
    }
    if !da.is_empty() {
        let Some(k) = matrix_k else {
            return reject(
                state,
                submission.extension_id,
                "2D DA matrix dimension k required for non-empty ExtensionDaCommitment",
            );
        };
        if !verify_extension_da_samples(da, k, da_samples) {
            return reject(
                state,
                submission.extension_id,
                "2D Cauchy RS DA cell sample verification failed",
            );
        }
    }
    let batch_digest = extension_batch_digest_with_da(chain, submission, da);
    submit_extension_batch_inner(chain, submission, batch_digest, state, ctx, verify_proof)
}

/// Validates and applies an extension-rollup batch submission using `verify_proof` for the
/// registered proof suite, strictly enforcing monotonic `batch_nonce`, `spent_nullifiers` replay
/// protection, weight-scaled fee payment, [`check_turnstile_conservation`], and atomic turnstile
/// `extension_locked` decrements.
pub fn submit_extension_batch_with_verifier<F>(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    state: &LedgerState,
    ctx: &Ctx,
    verify_proof: F,
) -> Outcome
where
    F: FnOnce(u8, &Hash32, &[u8]) -> bool,
{
    let batch_digest = extension_batch_digest(chain, submission);
    submit_extension_batch_inner(chain, submission, batch_digest, state, ctx, verify_proof)
}

fn submit_extension_batch_inner<F>(
    _chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    batch_digest: Hash32,
    state: &LedgerState,
    ctx: &Ctx,
    verify_proof: F,
) -> Outcome
where
    F: FnOnce(u8, &Hash32, &[u8]) -> bool,
{
    let Some(&entry) = state.extensions.get(&submission.extension_id) else {
        return reject(state, submission.extension_id, "extension not registered");
    };
    if entry.paused {
        return reject(state, submission.extension_id, "extension is paused");
    }
    if submission.prev_state_root != entry.state_root {
        return reject(state, submission.extension_id, "stale extension state root");
    }
    let Some(expected_nonce) = entry.batch_nonce.checked_add(1) else {
        return reject(
            state,
            submission.extension_id,
            "extension batch_nonce overflow",
        );
    };
    if submission.batch_nonce != expected_nonce {
        return reject(
            state,
            submission.extension_id,
            "invalid extension batch_nonce",
        );
    }
    if !is_supported_proof_suite(submission.proof_suite_id)
        || submission.proof_suite_id != entry.verifier_suite_id
    {
        return reject(state, submission.extension_id, "proof suite mismatch");
    }
    if submission.withdrawals.len() > MAX_EXTENSION_BATCH_WITHDRAWALS.min(MAX_WITHDRAWALS) {
        return reject(
            state,
            submission.extension_id,
            "too many withdrawals in extension batch",
        );
    }
    if state.spent_nullifiers.contains(&batch_digest) {
        return reject(
            state,
            submission.extension_id,
            "extension batch already settled",
        );
    }
    if submission.proof.is_empty()
        || !verify_proof(submission.proof_suite_id, &batch_digest, &submission.proof)
    {
        return reject(
            state,
            submission.extension_id,
            "unknown, unverified, or invalid extension batch proof",
        );
    }

    // Charge weight-scaled batch submission fee from the rollup owner.
    let batch_fee = extension_batch_weight_min_fee(submission, ctx);
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut archived_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    if !batch_fee.is_zero() {
        let new_owner_bal = match debit_balance_checked(state, &entry.owner, batch_fee) {
            Ok(b) => b,
            Err(err) => return reject(state, submission.extension_id, err),
        };
        accounts.insert(entry.owner, new_owner_bal);
    }

    // Aggregate per-asset withdrawals and enforce hard-turnstile conservation.
    let mut totals: BTreeMap<Hash32, Amount> = BTreeMap::new();
    for (_, asset_id, amt) in &submission.withdrawals {
        let cur = totals.get(asset_id).copied().unwrap_or(Amount::ZERO);
        let Some(next) = cur.checked_add(*amt) else {
            return reject(state, submission.extension_id, "withdrawal sum overflow");
        };
        totals.insert(*asset_id, next);
    }
    let mut locked_updates: Vec<(Hash32, Amount)> = Vec::new();
    for (asset_id, sum) in &totals {
        if sum.is_zero() {
            continue;
        }
        let locked = state
            .extension_locked
            .get(&(submission.extension_id, *asset_id))
            .copied()
            .unwrap_or(Amount::ZERO);
        if !check_turnstile_conservation(locked, *sum) {
            return reject(
                state,
                submission.extension_id,
                "extension withdrawal exceeds locked turnstile balance",
            );
        }
        let new_locked = locked
            .checked_sub(*sum)
            .expect("checked by check_turnstile_conservation");
        locked_updates.push((*asset_id, new_locked));
    }

    let mut assets: BTreeMap<(Address, Hash32), u64> = BTreeMap::new();
    for (recipient, asset_id, amt) in &submission.withdrawals {
        if amt.is_zero() {
            continue;
        }
        if *asset_id == Hash32::ZERO {
            if let Err(err) = credit_account_or_archived(
                state,
                &mut accounts,
                &mut archived_stubs,
                recipient,
                *amt,
            ) {
                return reject(state, submission.extension_id, err);
            }
        } else {
            let Ok(units) = u64::try_from(amt.bits()) else {
                return reject(
                    state,
                    submission.extension_id,
                    "token withdrawal exceeds u64",
                );
            };
            let cur = assets
                .get(&(*recipient, *asset_id))
                .copied()
                .or_else(|| state.asset_balances.get(&(*recipient, *asset_id)).copied())
                .unwrap_or(0);
            let Some(next) = cur.checked_add(units) else {
                return reject(state, submission.extension_id, "token balance overflow");
            };
            assets.insert((*recipient, *asset_id), next);
        }
    }

    let updated = ExtensionRegistryEntry {
        state_root: submission.new_state_root,
        batch_nonce: submission.batch_nonce,
        ..entry
    };
    let xcr_total = totals.get(&Hash32::ZERO).copied().unwrap_or(Amount::ZERO);
    let fs = (!batch_fee.is_zero()).then(|| charge_split(ctx.legacy_supply_floor_bps, batch_fee));
    let mut records = vec![WalRecord::RecordExtensionEntry { entry: updated }];
    for (asset_id, new_locked) in locked_updates {
        records.push(WalRecord::SetExtensionLocked {
            extension_id: submission.extension_id,
            asset_id,
            amount: new_locked,
        });
    }
    records.push(WalRecord::UpsertLaneOrBundle {
        tx_id: batch_digest,
        lane_update: None,
        order_updates: Vec::new(),
        asset_updates: assets.into_iter().map(|((o, a), u)| (o, a, u)).collect(),
        account_updates: accounts.into_iter().collect(),
        fee_burned: fs.map_or(Amount::ZERO, |f| f.burned),
    });
    if let Some(archive_rec) = archive_stub_record(archived_stubs) {
        records.push(archive_rec);
    }
    Change::receipt(
        records,
        fs,
        submission.extension_id,
        xcr_total,
        "extension rollup batch verified and settled",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::{NetworkProfile, RuleSchedule};
    use xcr_contracts::keys::{account_keypair, sign_self_contained};
    use xcr_primitives::{AccountState, EpochId};
    use xcr_wire_protocol::rpc::NodeRpcResponse;

    fn test_env() -> (ChainDomain, Ctx, LedgerState, [u8; 32], Address, Address) {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
        let owner_seed = [0x61; 32];
        let user_seed = [0x62; 32];
        let owner_kp = account_keypair(&owner_seed);
        let user_kp = account_keypair(&user_seed);
        let mut state = LedgerState::new();
        let bal = Amount::from_credits(100).unwrap();
        for kp in [&owner_kp, &user_kp] {
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(bal, bal),
                },
                true,
            );
        }
        (
            chain,
            ctx,
            state,
            owner_seed,
            owner_kp.address(),
            user_kp.address(),
        )
    }

    #[test]
    fn supported_suites_and_withdrawal_cap_are_aligned() {
        assert!(is_supported_proof_suite(PROOF_SUITE_GOLDILOCKS_SHA3_384_V1));
        assert!(is_supported_proof_suite(PROOF_SUITE_RECURSIVE_STARK));
        assert!(!is_supported_proof_suite(0x00));
        assert!(!is_supported_proof_suite(0x01));
        assert!(!is_supported_proof_suite(0x03));
        assert!(!is_supported_proof_suite(0xFF));
        assert_eq!(MAX_EXTENSION_BATCH_WITHDRAWALS, MAX_WITHDRAWALS);
    }

    #[test]
    fn batch_enforces_nonce_replay_fee_and_decrements_extension_locked() {
        let (chain, ctx, mut state, owner_seed, owner, user) = test_env();
        let mut owner_kp = account_keypair(&owner_seed);
        let ext_id = Hash32([0xE1; 32]);
        let root0 = Hash32([0x01; 32]);
        let root1 = Hash32([0x02; 32]);
        let root2 = Hash32([0x03; 32]);
        let bond = Amount::from_credits(10).unwrap();
        let entry = ExtensionRegistryEntry::new(
            ext_id,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            root0,
            owner,
            bond,
        );
        let reg_digest = register_extension_digest(&chain, &entry, ctx.min_fee);
        let reg_sig = sign_self_contained(&mut owner_kp, reg_digest.as_bytes());
        let Outcome::Write(reg_ch) = register_extension(
            &chain,
            entry,
            &owner_kp.public_key(),
            &reg_sig,
            ctx.min_fee,
            &state,
            &ctx,
        ) else {
            panic!("extension registration for suite 0x02 must succeed");
        };
        for r in reg_ch.records {
            state.apply_in_memory(r, true);
        }
        // Lock 10 XCR into the turnstile.
        let locked_amt = Amount::from_credits(10).unwrap();
        state.set_extension_locked_mem(ext_id, Hash32::ZERO, locked_amt, true);

        // Wrong batch_nonce (0 or 2) rejected.
        for bad_nonce in [0u64, 2u64] {
            let bad = ExtensionBatchSubmission {
                extension_id: ext_id,
                batch_nonce: bad_nonce,
                prev_state_root: root0,
                new_state_root: root1,
                withdrawals: vec![(user, Hash32::ZERO, Amount::from_credits(6).unwrap())],
                proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
                proof: vec![0xAA; 64],
            };
            let Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) =
                submit_extension_batch_with_verifier(&chain, &bad, &state, &ctx, |_, _, _| true)
            else {
                panic!("bad nonce must reject");
            };
            assert!(!accepted);
        }

        // Default verifier rejects malformed/forged STARK proof bytes even for suite 0x02.
        let sub1 = ExtensionBatchSubmission {
            extension_id: ext_id,
            batch_nonce: 1,
            prev_state_root: root0,
            new_state_root: root1,
            withdrawals: vec![(user, Hash32::ZERO, Amount::from_credits(6).unwrap())],
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        let Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) =
            submit_extension_batch(&chain, &sub1, &state, &ctx)
        else {
            panic!("forged proof must reject");
        };
        assert!(!accepted);

        // Valid batch 1 withdraws 6 XCR, charges weight_min_fee, and emits SetExtensionLocked(4 XCR).
        let owner_bal_before = state.accounts[&owner].state.balance;
        let expected_fee = extension_batch_weight_min_fee(&sub1, &ctx);
        let Outcome::Write(ch1) =
            submit_extension_batch_with_verifier(&chain, &sub1, &state, &ctx, |_, _, _| true)
        else {
            panic!("batch 1 must succeed");
        };
        assert_eq!(
            ch1.fees,
            vec![charge_split(ctx.legacy_supply_floor_bps, expected_fee)]
        );
        assert!(ch1.records.iter().any(|r| matches!(
            r,
            WalRecord::SetExtensionLocked {
                extension_id,
                asset_id,
                amount,
            } if *extension_id == ext_id
                && *asset_id == Hash32::ZERO
                && *amount == Amount::from_credits(4).unwrap()
        )));
        for r in ch1.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(state.extensions[&ext_id].batch_nonce, 1);
        assert_eq!(
            state.extension_locked[&(ext_id, Hash32::ZERO)],
            Amount::from_credits(4).unwrap()
        );
        assert_eq!(
            state.accounts[&owner].state.balance,
            owner_bal_before.checked_sub(expected_fee).unwrap()
        );

        // Batch 2 attempting to withdraw 6 XCR again (exceeds remaining 4 XCR) MUST be rejected!
        let sub2 = ExtensionBatchSubmission {
            extension_id: ext_id,
            batch_nonce: 2,
            prev_state_root: root1,
            new_state_root: root2,
            withdrawals: vec![(user, Hash32::ZERO, Amount::from_credits(6).unwrap())],
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof: vec![0xBB; 64],
        };
        let Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) =
            submit_extension_batch_with_verifier(&chain, &sub2, &state, &ctx, |_, _, _| true)
        else {
            panic!("over-withdrawal must reject");
        };
        assert!(!accepted);
    }
}
