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
//! The node's ledger: the requests a node applies to the ledger.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Ledger execution dispatch and deterministic WAL record emission
//!   across accounts, contracts, pools, inheritance, and genesis unlock define canonical state
//!   transitions; unilateral edits fork Mainnet. Pure contract-execution and indivisible WAL
//!   staging/validation orchestration delegates to `xcr_state_transition::tx_driver` +
//!   `xcr_state::wal_engine::WalEngine` in `xcr-protocol`.
//!
//! Accounts, contracts, the exchange, pools, the shielded pool, cancellable sends,
//! guardians, vaults and legacy, and the Bitcoin genesis unlock. The rules of each
//! request live in `xcr-state-transition`. This crate writes the records. It does not open a socket
//! to another node.

#![forbid(unsafe_code)]

pub mod account_ops;
pub mod amm_pools;
pub use xcr_p2p::btc_genesis_fetch;
pub mod cancellable_sends;
pub mod consensus_dispatch;
pub mod contracts;
pub mod custody;
pub mod exchange;
pub mod executor;
pub mod extension_rollup;
pub mod genesis_unlock;
pub mod hygiene;
pub mod inheritance;
pub mod onboarding;
pub mod polls;
pub mod pq_pool;
pub mod restricted_keys;
pub mod stealth_store;
pub mod vault;

// Backwards-compatible module namespace re-exports preserved for `xcr-node`, `xcr-sim`,
// `xcr-testnet`, and `xcr-claims` while shallow pass-through files stay consolidated into
// `onboarding`, `custody`, `polls`, and `amm_pools`.
pub use amm_pools::{fee_market, oracle_feeds};
pub use custody::{cosigner_cancel, family, guardian};
pub use onboarding::{burn_receipts, drops, free_transfers, held_payments};
pub use polls::deposit_filter;

pub use exchange::{
    SignedBatchAuctionOrder, batch_auction_order_digest, execute_signed_batch_auction_clear,
};
pub use executor::{
    ExecutedRpcOutcome, LedgerExecutor, RpcExecutionEnv, agent_quota_policy_epoch_salt,
    batch_auction_commit_id, batch_auction_reveal_nullifier, decode_archive_inclusion_proof,
    decode_batch_auction_order, decode_da_2d_cell_samples, decode_multisig_escape_shares,
    decode_salted_agent_quota_policy, decode_signed_batch_auction_order,
    encode_archive_inclusion_proof, encode_da_2d_cell_samples, encode_multisig_escape_shares,
    encode_salted_agent_quota_policy, encode_signed_batch_auction_order,
    execute_claim_htlc_btc_spv, execute_persisted_agent_quota_spend_rpc,
    execute_revive_archived_account, execute_upsert_agent_quota_policy,
    execute_upsert_agent_quota_policy_at_epoch, is_stage2_rpc_request,
};
pub use held_payments::refund_expired_held_payments;
pub use hygiene::{
    ConsensusExcludedAccounts, PostSealHygieneConfig, PostSealHygieneReport,
    archive_dormant_root_only_batches, archive_dormant_root_only_consensus,
    has_eligible_retired_pool_eras, run_post_seal_hygiene, run_post_seal_hygiene_consensus,
    tidy_ledger_after_seal_consensus_only,
};
#[cfg(test)]
pub use polls::execute_polls_rpc;
#[allow(deprecated)]
pub use polls::execute_polls_rpc_with_rules;
pub use polls::{
    execute_holder_consent_rpc, execute_holder_signal_with_snapshot, execute_polls_rpc_at,
    holder_proposal_id_for_version, is_holder_consent_request,
};
pub use stealth_store::{
    IndexedStealthAnnouncement, MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE,
    MAX_STEALTH_SCAN_RECORDS_PER_QUERY, STEALTH_OUTPUTS_FILE, STEALTH_RECORD_BYTES,
    StealthAnnouncement, StealthAnnouncementLog, StealthOutputsPage, append_stealth_announcement,
    append_stealth_announcement_nosync, append_stealth_announcements_batch,
    append_stealth_announcements_batch_nosync, clamp_stealth_outputs_since_max_items,
    is_valid_stealth_announcement, rewrite_stealth_announcements_durably, stealth_outputs_since,
    stealth_outputs_since_bounded, stealth_outputs_since_indexed, sync_stealth_announcements_file,
};

#[cfg(test)]
use xcr_consensus::{NetworkProfile, ProtocolRules, RuleSchedule};
use xcr_state::LedgerState;
use xcr_wal_store::PersistentLedger;

/// [`execute_pools_rpc_at`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
#[allow(deprecated)]
pub fn execute_pools_rpc(
    req: &xcr_p2p::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
) -> std::io::Result<(xcr_p2p::NodeRpcResponse, bool)> {
    execute_pools_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

#[deprecated(
    since = "0.5.8",
    note = "reads wall-clock SystemTime::now(); pass deterministic seal time via execute_pools_rpc_at(..., now_unix) instead (BI-M05)"
)]
pub fn execute_pools_rpc_with_rules(
    chain: &xcr_primitives::ChainDomain,
    req: &xcr_p2p::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &xcr_consensus::ProtocolRules,
) -> std::io::Result<(xcr_p2p::NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_pools_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Runs an AMM pool, swap or oracle price-feed request at `now_unix`, or hands it to onboarding.
pub fn execute_pools_rpc_at(
    chain: &xcr_primitives::ChainDomain,
    req: &xcr_p2p::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &xcr_consensus::ProtocolRules,
    now_unix: u64,
) -> std::io::Result<(xcr_p2p::NodeRpcResponse, bool)> {
    if let Some(res) = amm_pools::execute_amm_pools_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    if let Some(res) = oracle_feeds::execute_oracle_feeds_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    execute_onboarding_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

pub(crate) fn is_pools_request(req: &xcr_p2p::NodeRpcRequest) -> bool {
    amm_pools::is_amm_pool_request(req) || oracle_feeds::is_oracle_feed_request(req)
}

/// [`execute_onboarding_rpc_at`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
#[allow(deprecated)]
pub fn execute_onboarding_rpc(
    req: &xcr_p2p::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
) -> std::io::Result<(xcr_p2p::NodeRpcResponse, bool)> {
    execute_onboarding_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

#[deprecated(
    since = "0.5.8",
    note = "reads wall-clock SystemTime::now(); pass deterministic seal time via execute_onboarding_rpc_at(..., now_unix) instead (BI-M05)"
)]
pub fn execute_onboarding_rpc_with_rules(
    chain: &xcr_primitives::ChainDomain,
    req: &xcr_p2p::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &xcr_consensus::ProtocolRules,
) -> std::io::Result<(xcr_p2p::NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_onboarding_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Runs an onboarding request (`free_transfers`, `held_payments`, `drops`, `burn_receipts`,
/// `restricted_keys`) at `now_unix`, or hands anything else to the quantum-safe pool.
pub fn execute_onboarding_rpc_at(
    chain: &xcr_primitives::ChainDomain,
    req: &xcr_p2p::NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &xcr_consensus::ProtocolRules,
    now_unix: u64,
) -> std::io::Result<(xcr_p2p::NodeRpcResponse, bool)> {
    if let Some(res) = free_transfers::execute_free_transfers_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    if let Some(res) = held_payments::execute_held_payments_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    if let Some(res) =
        drops::execute_drops_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)?
    {
        return Ok(res);
    }
    if let Some(res) = burn_receipts::execute_burn_receipts_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    if let Some(res) = restricted_keys::execute_restricted_keys_rpc_at(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    Ok(
        pq_pool::execute_pq_pool_rpc(chain, req, ledger, unsettled_fee_bits, rules)?.unwrap_or((
            xcr_p2p::NodeRpcResponse::Error("unsupported contract RPC".to_owned()),
            false,
        )),
    )
}

pub(crate) fn is_onboarding_request(req: &xcr_p2p::NodeRpcRequest) -> bool {
    free_transfers::is_free_transfer_request(req)
        || held_payments::is_held_payment_request(req)
        || drops::is_drop_request(req)
        || burn_receipts::is_burn_receipt_request(req)
        || restricted_keys::is_restricted_key_request(req)
}

/// How a fee is split when it is charged: one rule for every handler, kept with the sealed
/// operations (`xcr_state_transition::charge_split`).
pub use xcr_state_transition::charge_split;
/// Unified `#![no_std]` Sans-I/O transaction, shielded-pool, and contract-op WAL execution driver
/// (`xcr_state_transition::tx_driver`).
pub use xcr_state_transition::tx_driver;

/// Counts a fee that a ledger record has just charged, split by [`charge_split`]. The record
/// burned the fee's burned share (its `fee_burned`, zero where the seal takes the burn); the
/// rest waits here until the epoch's seal settles it (`xcr_epoch_kernel::seal::seal_outcome`).
///
/// Uses checked `i128` widening with zero narrowing `as i64` casts (WAL Audit C-5).
pub fn add_unsettled_fee(unsettled_fee_bits: &mut i128, split: &xcr_primitives::FeeSplit) {
    let delta = i128::try_from(split.unburned().bits()).unwrap_or(i128::MAX);
    *unsettled_fee_bits = unsettled_fee_bits.saturating_add(delta);
}

/// Checked version of [`add_unsettled_fee`] returning `Err(InvalidData)` if adding `split`
/// would overflow `i128::MAX`.
pub fn try_add_unsettled_fee(
    unsettled_fee_bits: &mut i128,
    split: &xcr_primitives::FeeSplit,
) -> std::io::Result<()> {
    let delta = i128::try_from(split.unburned().bits()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsettled fee bits exceed i128::MAX",
        )
    })?;
    *unsettled_fee_bits = unsettled_fee_bits.checked_add(delta).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsettled_fee_bits i128 overflow",
        )
    })?;
    Ok(())
}

/// Everything a node accounts for: the money in the ledger (Accounts, stealth outputs, money
/// locked in contracts, archived Accounts, swept dust), every burned bit, and the fees waiting
/// for the seal. Delegates to [`LedgerState::conserved_supply_bits_with_unsettled`] using checked
/// `u128`/`i128` arithmetic (WAL Audit C-5, Boundary Audit P2.6).
pub fn conserved_bits(ledger: &LedgerState, unsettled_fee_bits: i128) -> Option<u128> {
    ledger.conserved_supply_bits_with_unsettled(unsettled_fee_bits)
}

/// Runs the contract operation `op` atomically inside
/// [`PersistentLedger::execute_atomic_operation_synced`], enforcing bit-for-bit monetary
/// conservation in **both debug and release builds** (WAL Audit C-5) AND rolling back both
/// `LedgerState` and `*unsettled_fee_bits` if `sync_data()` (`fsync`) fails (`13 H-05`).
///
/// If `op` fails, violates [`conserved_bits`] (or overflows `conserved_supply_bits_with_unsettled`),
/// or encounters a WAL write/fsync failure, all staged ledger mutations are rolled back without
/// leaving memory/disk split-brain, `*unsettled_fee_bits` is restored to its pre-call value, and
/// an explicit error is returned.
pub fn conserving<T>(
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    op: impl FnOnce(&mut PersistentLedger, &mut i128) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let fees_before = *unsettled_fee_bits;
    let before = conserved_bits(ledger, fees_before).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "conserved supply overflow/underflow before operation",
        )
    })?;
    let mut staged_fees = fees_before;
    // Commit and `sync_data()` inside ONE atomic stage boundary (`13 H-05`): if WAL write or
    // `fsync` fails, `execute_atomic_operation_synced` truncates the WAL and rolls back
    // `LedgerState` via `LedgerUndoLog` BEFORE returning `Err`, and `*unsettled_fee_bits` is
    // never updated on error.
    let res = ledger.execute_atomic_operation_synced(|staged| {
        let out = op(staged, &mut staged_fees)?;
        let after = conserved_bits(staged, staged_fees);
        if after != Some(before) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "monetary conservation violated: before={before}, after={after:?}, \
                     fees_before={fees_before}, fees_after={staged_fees}"
                ),
            ));
        }
        Ok(out)
    });
    match res {
        Ok(out) => {
            *unsettled_fee_bits = staged_fees;
            Ok(out)
        }
        Err(e) => {
            *unsettled_fee_bits = fees_before;
            Err(e)
        }
    }
}

/// Like [`conserving`], but commits validated records into [`PersistentLedger`]'s in-memory
/// batched WAL group-commit buffer (zero syscalls / zero `fsync` per transaction, `[S2-EXIST-4]`,
/// `[S3-05]`) while still enforcing bit-for-bit monetary conservation in both debug and release
/// builds. Pair with periodic [`PersistentLedger::flush_pending_group_commit`] (e.g. every 25 ms).
pub fn conserving_buffered<T>(
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    op: impl FnOnce(&mut PersistentLedger, &mut i128) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let fees_before = *unsettled_fee_bits;
    let before = conserved_bits(ledger, fees_before).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "conserved supply overflow/underflow before buffered operation",
        )
    })?;
    let mut staged_fees = fees_before;
    let res = ledger.execute_atomic_operation_buffered(|staged| {
        let out = op(staged, &mut staged_fees)?;
        let after = conserved_bits(staged, staged_fees);
        if after != Some(before) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "monetary conservation violated (buffered): before={before}, after={after:?}, \
                     fees_before={fees_before}, fees_after={staged_fees}"
                ),
            ));
        }
        Ok(out)
    });
    match res {
        Ok(out) => {
            *unsettled_fee_bits = staged_fees;
            Ok(out)
        }
        Err(e) => {
            *unsettled_fee_bits = fees_before;
            Err(e)
        }
    }
}

/// No-op [`xcr_state::WalByteSink`] used only while a [`xcr_state::WalEngine`] stage is open
/// during in-memory dry runs (where [`xcr_state::WalEngine::validate_and_append_batch`] never
/// touches the sink).
struct DryRunNoopWalSink;

impl xcr_state::WalByteSink for DryRunNoopWalSink {
    type Error = std::convert::Infallible;

    fn append_bytes(&mut self, _bytes: &[u8], _sync_now: bool) -> Result<(), Self::Error> {
        Ok(())
    }

    fn sync_durably(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Panic-safe RAII guard that swaps a caller's [`LedgerState`] into a temporary
/// [`xcr_state::WalEngine`] for staged dry-run execution and restores the original state
/// bit-for-bit on drop (rolling back any open stage via `O(k)` [`xcr_state::LedgerUndoLog`]).
struct DryRunWalEngineGuard<'a> {
    target: &'a mut LedgerState,
    engine: xcr_state::WalEngine,
}

impl<'a> DryRunWalEngineGuard<'a> {
    fn enter(target: &'a mut LedgerState) -> Self {
        let mut engine = xcr_state::WalEngine::new_empty();
        std::mem::swap(engine.state_mut(), target);
        Self { target, engine }
    }
}

impl Drop for DryRunWalEngineGuard<'_> {
    fn drop(&mut self) {
        if self.engine.has_open_stage() {
            let _ = self.engine.abort_stage();
        }
        std::mem::swap(self.engine.state_mut(), self.target);
    }
}

fn map_dry_run_wal_error(
    err: xcr_state::WalEngineError<std::convert::Infallible>,
) -> std::io::Error {
    match err {
        xcr_state::WalEngineError::PqPoolRefused(msg)
        | xcr_state::WalEngineError::EpochSettlementRefused(msg) => {
            std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
        }
        xcr_state::WalEngineError::UnknownAccount(_)
        | xcr_state::WalEngineError::DailyLimitExceeded(_)
        | xcr_state::WalEngineError::FreeTransferOffSealDay(_)
        | xcr_state::WalEngineError::FrameEncodeFailed
        | xcr_state::WalEngineError::GroupAlreadyOpen
        | xcr_state::WalEngineError::NoGroupOpen
        | xcr_state::WalEngineError::StageAlreadyOpen
        | xcr_state::WalEngineError::NoStageOpen => {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string())
        }
        xcr_state::WalEngineError::SpendGuardBlocked(_)
        | xcr_state::WalEngineError::PreflightStop => std::io::Error::other(err.to_string()),
        xcr_state::WalEngineError::Sink(never) => match never {},
    }
}

/// Evaluates an [`xcr_state_transition::Outcome`] purely in memory by delegating batch validation,
/// frame-encoding checks, and `O(k)` [`xcr_state::LedgerUndoLog`] rollback to
/// [`xcr_state::WalEngine`] (`begin_stage` -> `validate_and_append_batch` -> `abort_stage`),
/// enforcing exact bit-for-bit monetary conservation without mutating `state` or touching disk
/// (WAL Audit C-5, H-7).
///
/// Returns `(projected_state_root, projected_unsettled_fee_bits, record_count)` on success.
pub fn dry_run_outcome_on_state(
    state: &mut LedgerState,
    unsettled_fee_bits: i128,
    outcome: &xcr_state_transition::Outcome,
) -> std::io::Result<(xcr_primitives::Hash32, i128, usize)> {
    match outcome {
        xcr_state_transition::Outcome::Answer(_) => {
            Ok((state.state_merkle_root(), unsettled_fee_bits, 0))
        }
        xcr_state_transition::Outcome::Write(change) => {
            let before = conserved_bits(state, unsettled_fee_bits).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "conserved supply overflow/underflow before dry run",
                )
            })?;
            let mut next_fees = unsettled_fee_bits;
            for split in &change.fees {
                try_add_unsettled_fee(&mut next_fees, split)?;
            }
            let record_count = change.records.len();
            let mut guard = DryRunWalEngineGuard::enter(state);
            guard
                .engine
                .begin_stage()
                .map_err(|e| map_dry_run_wal_error(e.widen()))?;
            let mut sink = DryRunNoopWalSink;
            guard
                .engine
                .validate_and_append_batch(&mut sink, change.records.clone(), false)
                .map_err(map_dry_run_wal_error)?;
            let after = conserved_bits(guard.engine.state(), next_fees);
            if after != Some(before) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "monetary conservation violated during dry run: before={before}, after={after:?}"
                    ),
                ));
            }
            Ok((
                guard.engine.state().state_merkle_root(),
                next_fees,
                record_count,
            ))
        }
    }
}

/// Evaluates a contract [`xcr_p2p::NodeRpcRequest`] purely in memory through
/// [`xcr_state_transition::tx_driver::execute_contract_op_into_wal`] inside a staged
/// [`xcr_state::WalEngine`], verifying every WAL invariant and exact monetary conservation without
/// mutating `state` or touching disk.
///
/// Returns `Ok(None)` when `req` is not handled by [`xcr_state_transition::execute`]; otherwise
/// returns `Ok(Some((response, projected_state_root, projected_unsettled_fee_bits, record_count)))`.
pub fn dry_run_contract_op_on_state(
    chain: &xcr_primitives::ChainDomain,
    req: &xcr_p2p::NodeRpcRequest,
    state: &mut LedgerState,
    unsettled_fee_bits: i128,
    ctx: &xcr_state_transition::Ctx,
) -> std::io::Result<
    Option<(
        xcr_p2p::NodeRpcResponse,
        xcr_primitives::Hash32,
        i128,
        usize,
    )>,
> {
    let before = conserved_bits(state, unsettled_fee_bits).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "conserved supply overflow/underflow before dry run",
        )
    })?;
    let mut guard = DryRunWalEngineGuard::enter(state);
    guard
        .engine
        .begin_stage()
        .map_err(|e| map_dry_run_wal_error(e.widen()))?;
    let mut sink = DryRunNoopWalSink;
    let executed = match xcr_state_transition::tx_driver::execute_contract_op_into_wal(
        &mut guard.engine,
        &mut sink,
        chain,
        req,
        ctx,
        false,
    ) {
        Ok(executed) => executed,
        Err(xcr_state_transition::tx_driver::ContractOpExecError::UnhandledRequest) => {
            return Ok(None);
        }
        Err(xcr_state_transition::tx_driver::ContractOpExecError::Wal(err)) => {
            return Err(map_dry_run_wal_error(err));
        }
    };
    let mut next_fees = unsettled_fee_bits;
    for split in &executed.fees {
        try_add_unsettled_fee(&mut next_fees, split)?;
    }
    if executed.mutated {
        let after = conserved_bits(guard.engine.state(), next_fees);
        if after != Some(before) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "monetary conservation violated during dry run: before={before}, after={after:?}"
                ),
            ));
        }
    }
    Ok(Some((
        executed.response,
        guard.engine.state().state_merkle_root(),
        next_fees,
        executed.records_applied,
    )))
}

/// Refreshes `ContractReceipt::new_state_root` to the committed post-op `state_merkle_root()`
/// after `conserving` commits its staged batch.
pub(crate) fn refresh_receipt_state_root(
    resp: &mut xcr_p2p::NodeRpcResponse,
    mutated: bool,
    ledger: &PersistentLedger,
) {
    if mutated && let xcr_p2p::NodeRpcResponse::ContractReceipt { new_state_root, .. } = resp {
        *new_state_root = ledger.state_merkle_root();
    }
}

/// The local devnet's genesis rules, which unit tests run contract handlers under.
#[cfg(test)]
pub(crate) fn test_genesis_rules() -> ProtocolRules {
    *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(xcr_primitives::EpochId(0))
}

/// The network unit tests sign for: the local devnet's.
#[cfg(test)]
pub(crate) fn test_chain() -> xcr_primitives::ChainDomain {
    NetworkProfile::LocalDevnet.chain_domain()
}

#[cfg(test)]
mod audit_hardening_tests;
#[cfg(test)]
mod cw1_protocol_wiring_tests;
#[cfg(test)]
mod executor_stage2_tests;
