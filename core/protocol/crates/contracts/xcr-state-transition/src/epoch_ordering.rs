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

//! Pure deterministic epoch-seal contract-operation ordering (`SR-05`, `SR-17`, `SR-18`) and
//! canonical [`SealReserves`] verification (`NODE-01`, `NODE-02`, `docs/CONSENSUS_PONC.md` §4.2).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Safety-lane priority, per-asset primary slot caps, epoch-seeded
//!   intra-pool DEX trade ordering (`XCR.DEX.EPOCH_ORDER.V1`), explicit spender extraction, and
//!   canonical `SealReserves` verification are consensus-critical; any unilateral edit forks
//!   Mainnet.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Reverse;

use xcr_crypto::domain_hash;
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_state::LedgerState;
use xcr_wire_protocol::p2p::{
    MAX_SEAL_OPS, MAX_SEAL_RESERVED_ACCOUNTS, MAX_SEAL_RESERVED_STEALTH, SealReserves,
};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::legacy_distribution::estates_due_at;

/// Reserved seal slots (`64` of `MAX_SEAL_OPS = 256`, 25% of seal capacity) for protective user
/// safety and pre-expiry settlement operations (`SR-05`).
pub const SAFETY_SEAL_SLOTS: usize = 64;

/// Maximum primary commercial seal slots (`32` of `MAX_SEAL_OPS = 256`) one asset market may claim
/// while unrelated commercial operations wait (`SR-17`); excess trades on that asset spill into
/// spare seal capacity once waiting unrelated markets are placed.
pub const MAX_SINGLE_POOL_SEAL_SLOTS: usize = 32;

/// Domain-separation tag for epoch-seeded intra-pool DEX trade ordering (`SR-18`).
pub const DEX_EPOCH_ORDER_DOMAIN: &str = "XCR.DEX.EPOCH_ORDER.V1";

/// Computes the deterministic intra-pool DEX ordering digest for `op_id` under `epoch_seed`.
#[inline]
pub fn dex_epoch_order_key(epoch_seed: &Hash32, op_id: &Hash32) -> Hash32 {
    domain_hash(
        DEX_EPOCH_ORDER_DOMAIN,
        &[epoch_seed.as_bytes(), op_id.as_bytes()],
    )
}

/// Whether `req` is a protective user-safety or time-bounded settlement operation that receives
/// reserved priority seal slots and immunity from commercial surge pricing (`SR-05`).
pub fn is_safety_contract_op(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::VaultEmergencyCancel(_)
            | NodeRpcRequest::CancelCancellableSend { .. }
            | NodeRpcRequest::CopilotCancelSend { .. }
            | NodeRpcRequest::ProofOfLife(_)
            | NodeRpcRequest::CancelLegacyClaim(_)
            | NodeRpcRequest::RotateAccountKey(_)
            | NodeRpcRequest::RegisterEscapeKey(_)
            | NodeRpcRequest::VetoGroupPledge { .. }
            | NodeRpcRequest::CancelOrder { .. }
            | NodeRpcRequest::ReleaseHandle { .. }
            | NodeRpcRequest::ClaimHtlc { .. }
            | NodeRpcRequest::RefundHtlc { .. }
            | NodeRpcRequest::ClosePayChannel { .. }
            | NodeRpcRequest::ClosePayChannelSubBit { .. }
            | NodeRpcRequest::ReclaimPayChannel { .. }
            | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            | NodeRpcRequest::CloseOfflineAllowance { .. }
            | NodeRpcRequest::ReclaimDrop { .. }
            | NodeRpcRequest::UndoOrCancelRecurringMandate { .. }
            | NodeRpcRequest::ExecuteLimitedKey {
                is_revoke: true,
                ..
            }
            | NodeRpcRequest::CashOrCancelCheck {
                is_cancel: true,
                ..
            }
            | NodeRpcRequest::CashOrCancelMeteredCheck {
                is_cancel: true,
                ..
            }
    )
}

/// Extracts the XCR fee (in bits) carried by a contract operation for fee-density sorting
/// (`SR-05`).
pub fn contract_op_fee_bits(req: &NodeRpcRequest) -> u128 {
    match req {
        NodeRpcRequest::LockHtlc { fee, .. }
        | NodeRpcRequest::OpenPayChannel { fee, .. }
        | NodeRpcRequest::LockScriptVault { fee, .. }
        | NodeRpcRequest::ExecuteLimitedKey { fee, .. }
        | NodeRpcRequest::IssueToken { fee, .. }
        | NodeRpcRequest::SendToken { fee, .. }
        | NodeRpcRequest::CreateGroupPledge { fee, .. }
        | NodeRpcRequest::JoinGroupPledge { fee, .. }
        | NodeRpcRequest::CreateMilestonePledge { fee, .. }
        | NodeRpcRequest::VetoGroupPledge { fee, .. }
        | NodeRpcRequest::PlaceOrder { fee, .. }
        | NodeRpcRequest::ConvertingPayment { fee, .. }
        | NodeRpcRequest::RegisterOrTransferHandle { fee, .. }
        | NodeRpcRequest::ReleaseHandle { fee, .. }
        | NodeRpcRequest::ParallelLanePay { fee, .. }
        | NodeRpcRequest::ParallelLanePayV2 { fee, .. }
        | NodeRpcRequest::LaneAdvance { fee, .. }
        | NodeRpcRequest::ExecuteBundle { fee, .. }
        | NodeRpcRequest::IssueOrTransferDeed { fee, .. }
        | NodeRpcRequest::IssueOrRevokeEndorsement { fee, .. }
        | NodeRpcRequest::PoolLiquidity { fee, .. }
        | NodeRpcRequest::BestPriceSwap { fee, .. }
        | NodeRpcRequest::LocalCurrencyPayment { fee, .. }
        | NodeRpcRequest::CreateHeldPayment { fee, .. }
        | NodeRpcRequest::CreateDrop { fee, .. }
        | NodeRpcRequest::BurnWithReceipt { fee, .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { fee, .. }
        | NodeRpcRequest::BindTradeKey { fee, .. }
        | NodeRpcRequest::OpenOfflineAllowance { fee, .. }
        | NodeRpcRequest::CreateCancellableSend { fee, .. }
        | NodeRpcRequest::RegisterCopilot { fee, .. }
        | NodeRpcRequest::CreateRecurringMandate { fee, .. }
        | NodeRpcRequest::PullRecurringMandate { fee, .. }
        | NodeRpcRequest::UndoOrCancelRecurringMandate { fee, .. } => fee.bits(),
        NodeRpcRequest::VaultDeposit(w) => w.fee.bits(),
        NodeRpcRequest::VaultQueueWithdrawal(w) => w.fee.bits(),
        NodeRpcRequest::SetLegacySplitPolicy(w) => w.fee.bits(),
        NodeRpcRequest::RegisterEscapeKey(w) => w.fee.bits(),
        NodeRpcRequest::PostSwapOffer { .. }
        | NodeRpcRequest::PollAction { kind: 0, .. }
        | NodeRpcRequest::RegisterGuardianKey(_)
        | NodeRpcRequest::AdjustLimitedKey(_)
        | NodeRpcRequest::RotateAccountKey(_) => MIN_BASE_FEE_BITS,
        _ => 0,
    }
}

/// Identifies the asset market targeted by `req` (if any) and whether `req` is an active
/// price-taking or order-matching trade (`SR-17`, `SR-18`).
pub fn market_asset_and_is_trade(req: &NodeRpcRequest) -> (Option<Hash32>, bool) {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } | NodeRpcRequest::WithAdminToken { inner, .. } => {
            market_asset_and_is_trade(inner)
        }
        NodeRpcRequest::PoolLiquidity { asset_id, .. } => (Some(*asset_id), false),
        NodeRpcRequest::BestPriceSwap { asset_id, .. }
        | NodeRpcRequest::PlaceOrder { asset_id, .. } => (Some(*asset_id), true),
        NodeRpcRequest::ConvertingPayment {
            in_asset_id,
            out_asset_id,
            ..
        } => (
            Some(
                out_asset_id
                    .filter(|a| *a != Hash32::ZERO)
                    .unwrap_or(*in_asset_id),
            ),
            true,
        ),
        _ => (None, false),
    }
}

/// Whether `req` is a contract request (either a mutating contract operation or a contract query).
pub fn is_contract_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::RegisterAccount { .. }
            | NodeRpcRequest::ClaimStealthUtxo { .. }
            | NodeRpcRequest::ClaimStealthUtxoV3 { .. }
            | NodeRpcRequest::LockHtlc { .. }
            | NodeRpcRequest::ClaimHtlc { .. }
            | NodeRpcRequest::RefundHtlc { .. }
            | NodeRpcRequest::GetHtlcs
            | NodeRpcRequest::GetHtlcById { .. }
            | NodeRpcRequest::OpenPayChannel { .. }
            | NodeRpcRequest::ClosePayChannel { .. }
            | NodeRpcRequest::ClosePayChannelSubBit { .. }
            | NodeRpcRequest::ReclaimPayChannel { .. }
            | NodeRpcRequest::GetPayChannels
            | NodeRpcRequest::CashOrCancelCheck { .. }
            | NodeRpcRequest::CashOrCancelMeteredCheck { .. }
            | NodeRpcRequest::PostSwapOffer { .. }
            | NodeRpcRequest::GetSwapOffers
            | NodeRpcRequest::LockScriptVault { .. }
            | NodeRpcRequest::SpendScriptVault { .. }
            | NodeRpcRequest::ExecuteLimitedKey { .. }
            | NodeRpcRequest::IssueToken { .. }
            | NodeRpcRequest::SendToken { .. }
            | NodeRpcRequest::GetTokenBalances { .. }
            | NodeRpcRequest::CreateGroupPledge { .. }
            | NodeRpcRequest::JoinGroupPledge { .. }
            | NodeRpcRequest::FinalizeGroupPledge { .. }
            | NodeRpcRequest::CreateMilestonePledge { .. }
            | NodeRpcRequest::VetoGroupPledge { .. }
            | NodeRpcRequest::GetMilestonePledge { .. }
            | NodeRpcRequest::ListMilestonePledges { .. }
            | NodeRpcRequest::GetCheckStatus { .. }
            | NodeRpcRequest::GetSupplyAndContractsSummary
            | NodeRpcRequest::PlaceOrder { .. }
            | NodeRpcRequest::CancelOrder { .. }
            | NodeRpcRequest::ConvertingPayment { .. }
            | NodeRpcRequest::TokenFeeTransfer { .. }
            | NodeRpcRequest::GetOrderBook { .. }
            | NodeRpcRequest::RegisterOrTransferHandle { .. }
            | NodeRpcRequest::ResolveHandle { .. }
            | NodeRpcRequest::ReleaseHandle { .. }
            | NodeRpcRequest::ParallelLanePay { .. }
            | NodeRpcRequest::ParallelLanePayV2 { .. }
            | NodeRpcRequest::LaneAdvance { .. }
            | NodeRpcRequest::GetDeedsAndEndorsements { .. }
            | NodeRpcRequest::LookupDeedOrEndorsement { .. }
            | NodeRpcRequest::GetDepositFilter { .. }
            | NodeRpcRequest::ExecuteBundle { .. }
            | NodeRpcRequest::IssueOrTransferDeed { .. }
            | NodeRpcRequest::IssueOrRevokeEndorsement { .. }
            | NodeRpcRequest::PollAction { .. }
            | NodeRpcRequest::SetDepositFilter { .. }
            | NodeRpcRequest::GetPollSummary
            | NodeRpcRequest::PqPoolTransact { .. }
            | NodeRpcRequest::GetPqPoolNotes { .. }
            | NodeRpcRequest::CheckPqNullifiers { .. }
            | NodeRpcRequest::PoolLiquidity { .. }
            | NodeRpcRequest::BestPriceSwap { .. }
            | NodeRpcRequest::GetPoolsAndPrices
            | NodeRpcRequest::SubmitPriceReport { .. }
            | NodeRpcRequest::LocalCurrencyPayment { .. }
            | NodeRpcRequest::FreeDailyTransfer { .. }
            | NodeRpcRequest::CreateHeldPayment { .. }
            | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            | NodeRpcRequest::CreateDrop { .. }
            | NodeRpcRequest::ClaimDrop { .. }
            | NodeRpcRequest::ReclaimDrop { .. }
            | NodeRpcRequest::BurnWithReceipt { .. }
            | NodeRpcRequest::BindOrUseRestrictedKey { .. }
            | NodeRpcRequest::BindTradeKey { .. }
            | NodeRpcRequest::GetRestrictedKey { .. }
            | NodeRpcRequest::OpenOfflineAllowance { .. }
            | NodeRpcRequest::ClaimOfflinePayment { .. }
            | NodeRpcRequest::CloseOfflineAllowance { .. }
            | NodeRpcRequest::RegisterGuardianKey(_)
            | NodeRpcRequest::GetGuardianKey { .. }
            | NodeRpcRequest::AdjustLimitedKey(_)
            | NodeRpcRequest::GetFamilyAccount { .. }
            | NodeRpcRequest::CreateCancellableSend { .. }
            | NodeRpcRequest::CancelCancellableSend { .. }
            | NodeRpcRequest::RegisterCopilot { .. }
            | NodeRpcRequest::CopilotCancelSend { .. }
            | NodeRpcRequest::VaultDeposit(_)
            | NodeRpcRequest::VaultQueueWithdrawal(_)
            | NodeRpcRequest::VaultEmergencyCancel(_)
            | NodeRpcRequest::GetVaultState { .. }
            | NodeRpcRequest::SetLegacySplitPolicy(_)
            | NodeRpcRequest::ProofOfLife(_)
            | NodeRpcRequest::CancelLegacyClaim(_)
            | NodeRpcRequest::GetFinalizedLegacies { .. }
            | NodeRpcRequest::GetOwnLegacyStatus(_)
            | NodeRpcRequest::RotateAccountKey(_)
            | NodeRpcRequest::RegisterEscapeKey(_)
            | NodeRpcRequest::GetKeyRecord { .. }
            | NodeRpcRequest::CreateRecurringMandate { .. }
            | NodeRpcRequest::PullRecurringMandate { .. }
            | NodeRpcRequest::UndoOrCancelRecurringMandate { .. }
            | NodeRpcRequest::GetRecurringMandates { .. }
    )
}

/// Whether `req` is a read-only contract query.
pub fn is_contract_query(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::GetHtlcs
            | NodeRpcRequest::GetHtlcById { .. }
            | NodeRpcRequest::GetPayChannels
            | NodeRpcRequest::GetSwapOffers
            | NodeRpcRequest::GetTokenBalances { .. }
            | NodeRpcRequest::GetSupplyAndContractsSummary
            | NodeRpcRequest::GetMilestonePledge { .. }
            | NodeRpcRequest::ListMilestonePledges { .. }
            | NodeRpcRequest::GetCheckStatus { .. }
            | NodeRpcRequest::GetRestrictedKey { .. }
            | NodeRpcRequest::GetOrderBook { .. }
            | NodeRpcRequest::ResolveHandle { .. }
            | NodeRpcRequest::GetDeedsAndEndorsements { .. }
            | NodeRpcRequest::LookupDeedOrEndorsement { .. }
            | NodeRpcRequest::GetDepositFilter { .. }
            | NodeRpcRequest::GetPollSummary
            | NodeRpcRequest::GetPqPoolNotes { .. }
            | NodeRpcRequest::CheckPqNullifiers { .. }
            | NodeRpcRequest::GetPoolsAndPrices
            | NodeRpcRequest::GetGuardianKey { .. }
            | NodeRpcRequest::GetFamilyAccount { .. }
            | NodeRpcRequest::GetKeyRecord { .. }
            | NodeRpcRequest::GetRecurringMandates { .. }
            | NodeRpcRequest::GetVaultState { .. }
            | NodeRpcRequest::GetFinalizedLegacies { .. }
            | NodeRpcRequest::GetOwnLegacyStatus(_)
    )
}

/// Whether `req` is a mutating contract operation that only an epoch seal may run.
#[inline]
pub fn is_contract_operation(req: &NodeRpcRequest) -> bool {
    is_contract_request(req) && !is_contract_query(req)
}

/// Decodes `encoded` as a mutating contract operation, returning `None` for non-contract or
/// read-only requests.
#[inline]
pub fn decode_contract_op(encoded: &[u8]) -> Option<NodeRpcRequest> {
    NodeRpcRequest::decode(encoded).filter(is_contract_operation)
}

/// Deterministic ordering classification for a contract operation (`SR-05`, `SR-17`, `SR-18`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassifiedOp {
    pub is_safety: bool,
    pub fee_density_key: u64,
    pub market_asset: Option<Hash32>,
    pub is_market_trade: bool,
}

/// Computes the deterministic ordering classification for `req` of wire length `encoded_len`.
pub fn classify_contract_op(req: &NodeRpcRequest, encoded_len: usize) -> ClassifiedOp {
    let is_safety = is_safety_contract_op(req);
    let fee_bits = contract_op_fee_bits(req);
    let len = encoded_len.max(1) as u128;
    let fee_density_key = (fee_bits.saturating_mul(1_024) / len).min(u64::MAX as u128) as u64;
    let (market_asset, is_market_trade) = market_asset_and_is_trade(req);
    ClassifiedOp {
        is_safety,
        fee_density_key,
        market_asset,
        is_market_trade,
    }
}

/// Decodes and classifies an encoded wire contract operation (`ClassifiedOp::default()` if
/// `encoded` is not a mutating contract operation).
pub fn classify_encoded_contract_op(encoded: &[u8]) -> ClassifiedOp {
    decode_contract_op(encoded).map_or_else(ClassifiedOp::default, |req| {
        classify_contract_op(&req, encoded.len())
    })
}

/// Pure ordering metadata for one eligible contract operation waiting for an epoch seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EligibleOpMeta {
    pub id: Hash32,
    pub arrival: u64,
    pub is_safety: bool,
    pub fee_density_key: u64,
    pub market_asset: Option<Hash32>,
    pub is_market_trade: bool,
}

/// Orders eligible operations for a seal under `epoch_seed` (`SR-05`, `SR-17`, `SR-18`):
/// 1. Up to [`SAFETY_SEAL_SLOTS`] (`64`) protective safety operations first in `(arrival, id)` order.
/// 2. Remaining eligible operations (including safety overflow beyond `64`) sorted by
///    `(Reverse(fee_density_key), arrival, id)`.
/// 3. Per-pool primary share (`SR-17`): at most [`MAX_SINGLE_POOL_SEAL_SLOTS`] (`32`) operations
///    per `asset_id` enter `primary` ahead of other waiting operations; excess operations for
///    that `asset_id` enter `deferred` and spill over work-conservingly after `primary`.
/// 4. Epoch-seeded intra-pool trade order (`SR-18`): within the first `MAX_SEAL_OPS` (`256`)
///    slots after the safety prefix, when `*epoch_seed != Hash32::ZERO`, positions of
///    `is_market_trade` operations sharing an `asset_id` (`>= 2` trades) are ordered in-place
///    by `(domain_hash("XCR.DEX.EPOCH_ORDER.V1", &[epoch_seed, id]), id)` so fee bracketing
///    cannot dictate intra-pool execution order inside a seal.
pub fn eligible_in_order_for_epoch(ops: &[EligibleOpMeta], epoch_seed: &Hash32) -> Vec<Hash32> {
    let mut by_id: BTreeMap<Hash32, EligibleOpMeta> = BTreeMap::new();
    for &op in ops {
        by_id.entry(op.id).or_insert(op);
    }

    let mut safety: Vec<(u64, Hash32)> = by_id
        .iter()
        .filter(|(_, op)| op.is_safety)
        .map(|(id, op)| (op.arrival, *id))
        .collect();
    safety.sort_unstable();

    let mut rest: Vec<(Reverse<u64>, u64, Hash32)> = Vec::new();
    for (idx, (arrival, op_id)) in safety.iter().enumerate() {
        if idx >= SAFETY_SEAL_SLOTS
            && let Some(op) = by_id.get(op_id)
        {
            rest.push((Reverse(op.fee_density_key), *arrival, *op_id));
        }
    }
    for (id, op) in &by_id {
        if !op.is_safety {
            rest.push((Reverse(op.fee_density_key), op.arrival, *id));
        }
    }
    rest.sort_unstable();

    let mut per_asset_counts: BTreeMap<Hash32, usize> = BTreeMap::new();
    let mut primary: Vec<Hash32> = Vec::with_capacity(rest.len());
    let mut deferred: Vec<Hash32> = Vec::new();
    for (_, _, id) in rest {
        if let Some(asset_id) = by_id.get(&id).and_then(|op| op.market_asset) {
            let count = per_asset_counts.entry(asset_id).or_insert(0);
            if *count < MAX_SINGLE_POOL_SEAL_SLOTS {
                *count += 1;
                primary.push(id);
            } else {
                deferred.push(id);
            }
        } else {
            primary.push(id);
        }
    }

    let mut out: Vec<Hash32> = safety
        .into_iter()
        .take(SAFETY_SEAL_SLOTS)
        .map(|(_, id)| id)
        .collect();
    let safety_prefix_len = out.len();
    out.extend(primary);
    out.extend(deferred);

    if *epoch_seed != Hash32::ZERO && out.len() > safety_prefix_len {
        let commercial_end = out
            .len()
            .min(safety_prefix_len.saturating_add(MAX_SEAL_OPS));
        let mut trades_by_asset: BTreeMap<Hash32, Vec<(usize, Hash32)>> = BTreeMap::new();
        for (offset, &op_id) in out[safety_prefix_len..commercial_end].iter().enumerate() {
            if let Some(op) = by_id.get(&op_id)
                && op.is_market_trade
                && let Some(asset_id) = op.market_asset
            {
                trades_by_asset
                    .entry(asset_id)
                    .or_default()
                    .push((safety_prefix_len + offset, op_id));
            }
        }
        for entries in trades_by_asset.into_values() {
            if entries.len() < 2 {
                continue;
            }
            let positions: Vec<usize> = entries.iter().map(|&(pos, _)| pos).collect();
            let mut ids: Vec<Hash32> = entries.into_iter().map(|(_, id)| id).collect();
            ids.sort_by_key(|id| (dex_epoch_order_key(epoch_seed, id), *id));
            for (pos, id) in positions.into_iter().zip(ids) {
                out[pos] = id;
            }
        }
    }

    out
}

/// Explicit Pocket actors whose spendable state or upfront XCR fee/budget is touched by `req`
/// even if a composite operation (`ExecuteBundle`, `BestPriceSwap`, `PoolLiquidity`,
/// `CancelOrder`) credits `>=` XCR back within the same record (`NODE-01`).
pub fn explicit_operation_spenders(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
) -> BTreeSet<Address> {
    let mut out = BTreeSet::new();
    let mut mark = |addr: &Address| {
        if state.accounts.contains_key(addr) {
            out.insert(*addr);
        }
    };
    match req {
        NodeRpcRequest::LockHtlc { sender, .. }
        | NodeRpcRequest::SendToken { sender, .. }
        | NodeRpcRequest::TokenFeeTransfer { sender, .. }
        | NodeRpcRequest::ParallelLanePay { sender, .. }
        | NodeRpcRequest::ParallelLanePayV2 { sender, .. }
        | NodeRpcRequest::LaneAdvance { sender, .. }
        | NodeRpcRequest::ExecuteBundle { sender, .. }
        | NodeRpcRequest::FreeDailyTransfer { sender, .. }
        | NodeRpcRequest::CreateHeldPayment { sender, .. }
        | NodeRpcRequest::CreateCancellableSend { sender, .. } => mark(sender),
        NodeRpcRequest::OpenPayChannel { payer, .. }
        | NodeRpcRequest::ConvertingPayment { payer, .. }
        | NodeRpcRequest::LocalCurrencyPayment { payer, .. }
        | NodeRpcRequest::CreateRecurringMandate { payer, .. } => mark(payer),
        NodeRpcRequest::PullRecurringMandate {
            mandate_id, payee, ..
        } => {
            mark(payee);
            if let Some(m) = state.recurring_mandates.get(mandate_id) {
                mark(&m.payer);
            }
        }
        NodeRpcRequest::UndoOrCancelRecurringMandate {
            mandate_id, payer, ..
        } => {
            mark(payer);
            if let Some(m) = state.recurring_mandates.get(mandate_id) {
                mark(&m.payee);
            }
        }
        NodeRpcRequest::LockScriptVault { depositor, .. } => mark(depositor),
        NodeRpcRequest::ExecuteLimitedKey {
            grant_bytes,
            sponsor,
            ..
        } => {
            if let Some(grant) = xcr_contracts::session_keys::LimitedKeyGrant::from_bytes_in(
                state,
                chain,
                grant_bytes,
            ) {
                mark(&grant.owner);
            }
            if let Some((sp_addr, _, _)) = sponsor {
                mark(sp_addr);
            }
        }
        NodeRpcRequest::IssueToken { issuer, .. } => mark(issuer),
        NodeRpcRequest::CreateGroupPledge { creator, .. }
        | NodeRpcRequest::CreateMilestonePledge { creator, .. }
        | NodeRpcRequest::CreateDrop { creator, .. } => mark(creator),
        NodeRpcRequest::JoinGroupPledge { backer, .. }
        | NodeRpcRequest::VetoGroupPledge { backer, .. } => mark(backer),
        NodeRpcRequest::PlaceOrder { maker, .. } | NodeRpcRequest::CancelOrder { maker, .. } => {
            mark(maker);
        }
        NodeRpcRequest::RegisterOrTransferHandle { actor, .. }
        | NodeRpcRequest::IssueOrTransferDeed { actor, .. }
        | NodeRpcRequest::PollAction { kind: 0, actor, .. } => mark(actor),
        NodeRpcRequest::ReleaseHandle { owner, .. }
        | NodeRpcRequest::SetDepositFilter { owner, .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { owner, .. }
        | NodeRpcRequest::BindTradeKey { owner, .. }
        | NodeRpcRequest::OpenOfflineAllowance { owner, .. }
        | NodeRpcRequest::RegisterCopilot { owner, .. } => mark(owner),
        NodeRpcRequest::IssueOrRevokeEndorsement { endorser, .. } => mark(endorser),
        NodeRpcRequest::PoolLiquidity { provider, .. } => mark(provider),
        NodeRpcRequest::BestPriceSwap { trader, .. } => mark(trader),
        NodeRpcRequest::SubmitPriceReport { reporter, .. } => mark(reporter),
        NodeRpcRequest::BurnWithReceipt { burner, .. } => mark(burner),
        NodeRpcRequest::PostSwapOffer { offer_bytes } => {
            if let Some(offer) = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::from_bytes_in(
                state,
                chain,
                offer_bytes,
            ) {
                mark(&offer.maker_address);
            }
        }
        NodeRpcRequest::VaultDeposit(w) => mark(&w.owner),
        NodeRpcRequest::VaultQueueWithdrawal(w) => mark(&w.owner),
        NodeRpcRequest::SetLegacySplitPolicy(w) => mark(&w.owner),
        NodeRpcRequest::RegisterEscapeKey(w) => mark(&w.account),
        NodeRpcRequest::RotateAccountKey(w) => mark(&w.account),
        NodeRpcRequest::RegisterGuardianKey(w) => mark(&w.owner),
        NodeRpcRequest::AdjustLimitedKey(w) => {
            if let Some(grant) = xcr_contracts::session_keys::LimitedKeyGrant::from_bytes_in(
                state,
                chain,
                &w.grant_bytes,
            ) {
                mark(&grant.owner);
            }
        }
        _ => {}
    }
    out
}

/// Outcome of dry-running a candidate sealed operation to collect its debited Accounts (`NODE-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealOpSpenderCheck {
    /// The operation would mutate ledger state, debiting these Accounts.
    WouldRun(BTreeSet<Address>),
    /// The operation would answer without mutating ledger state.
    Answer,
    /// Dry-run encountered an unrecoverable error.
    Error,
}

/// Verifies that a proposed seal's `reserves` contains **only** Accounts and stealth UTXOs
/// genuinely spent by `ops` (or due estates at `active_epoch + 1`) and omits **none** of the
/// required spenders of `ops` (`NODE-01`, `NODE-02`), threading a caller-owned mutable context `ctx`
/// so node callers whose dry-run temporarily borrows `&mut self` (e.g. `PersistentLedger` spend
/// guards) incur zero borrow conflicts or extra allocations.
#[allow(clippy::too_many_arguments)]
pub fn verify_canonical_seal_reserves_with_ctx<C>(
    ctx: &mut C,
    chain: &ChainDomain,
    active_epoch: EpochId,
    ops: &[Hash32],
    reserves: &SealReserves,
    state_of: impl Fn(&C) -> &LedgerState,
    decode_op: impl Fn(&C, &Hash32) -> Option<(usize, NodeRpcRequest)>,
    mut check_op_spenders: impl FnMut(&mut C, &NodeRpcRequest, usize) -> SealOpSpenderCheck,
) -> bool {
    if ops.len() > MAX_SEAL_OPS
        || reserves.account_nonce_pins.len() > MAX_SEAL_RESERVED_ACCOUNTS
        || reserves.stealth.len() > MAX_SEAL_RESERVED_STEALTH
    {
        return false;
    }
    let mut pinned_accounts = BTreeMap::new();
    for &(addr, nonce) in &reserves.account_nonce_pins {
        if pinned_accounts.insert(addr, nonce).is_some() {
            return false;
        }
    }
    let mut pinned_stealth = BTreeMap::new();
    for &(addr, amt) in &reserves.stealth {
        if amt.is_zero() || pinned_stealth.insert(addr, amt).is_some() {
            return false;
        }
    }

    let mut required_accounts = BTreeSet::new();
    let mut allowed_accounts = BTreeSet::new();
    let mut required_stealth = BTreeMap::new();

    for id in ops {
        let Some((encoded_len, req)) = decode_op(ctx, id) else {
            return false;
        };
        let explicit = explicit_operation_spenders(chain, &req, state_of(ctx));
        allowed_accounts.extend(explicit.iter().copied());
        match check_op_spenders(ctx, &req, encoded_len) {
            SealOpSpenderCheck::WouldRun(spenders) => {
                allowed_accounts.extend(spenders.iter().copied());
                required_accounts.extend(spenders);
            }
            SealOpSpenderCheck::Answer => {
                required_accounts.extend(explicit);
            }
            SealOpSpenderCheck::Error => return false,
        }
        if let NodeRpcRequest::ClaimStealthUtxo {
            one_time_address, ..
        }
        | NodeRpcRequest::ClaimStealthUtxoV3 {
            one_time_address, ..
        } = &req
        {
            let amt = state_of(ctx)
                .stealth_utxos
                .get(one_time_address)
                .copied()
                .unwrap_or(Amount::ZERO);
            if amt.is_zero() || required_stealth.insert(*one_time_address, amt).is_some() {
                return false;
            }
        }
    }

    let next_epoch = EpochId(active_epoch.0.saturating_add(1));
    for estate_owner in estates_due_at(state_of(ctx), next_epoch) {
        allowed_accounts.insert(estate_owner);
    }

    if !required_accounts
        .iter()
        .all(|req_acc| pinned_accounts.contains_key(req_acc))
    {
        return false;
    }
    if !pinned_accounts
        .keys()
        .all(|pinned_acc| allowed_accounts.contains(pinned_acc))
    {
        return false;
    }
    pinned_stealth == required_stealth
}

/// Verifies that a proposed seal's `reserves` contains **only** Accounts and stealth UTXOs
/// genuinely spent by `ops` (or due estates at `active_epoch + 1`) and omits **none** of the
/// required spenders of `ops` (`NODE-01`, `NODE-02`).
pub fn verify_canonical_seal_reserves(
    chain: &ChainDomain,
    state: &LedgerState,
    active_epoch: EpochId,
    ops: &[Hash32],
    reserves: &SealReserves,
    decode_op: impl Fn(&Hash32) -> Option<(usize, NodeRpcRequest)>,
    mut check_op_spenders: impl FnMut(&NodeRpcRequest, usize) -> SealOpSpenderCheck,
) -> bool {
    let mut state_ref = state;
    verify_canonical_seal_reserves_with_ctx(
        &mut state_ref,
        chain,
        active_epoch,
        ops,
        reserves,
        |s| *s,
        |_, id| decode_op(id),
        |_, req, len| check_op_spenders(req, len),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec;
    use xcr_consensus::NetworkProfile;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::AccountState;
    use xcr_state::WalRecord;

    fn id(n: u8) -> Hash32 {
        Hash32([n; 32])
    }

    fn dummy_pk(byte: u8) -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::Ed25519,
            merkle_root: Hash32([byte; 32]),
        }
    }

    #[test]
    fn safety_lane_single_pool_cap_and_epoch_seed_dex_order_match_spec() {
        let target_asset = Hash32([0xCC; 32]);
        let pk = dummy_pk(0x31);

        let lp_id = id(0x41);
        let lp_req = NodeRpcRequest::PoolLiquidity {
            is_remove: false,
            tx_id: lp_id,
            provider: Address::from_bytes([0x31; 32]),
            provider_pubkey: pk,
            asset_id: target_asset,
            xcr_amount: Amount::from_bits(100_000),
            asset_units_or_lp_shares: 10_000,
            fee: Amount::from_bits(200_000),
            salt: [1; 16],
            signature_bytes: vec![0; 65],
        };
        let lp_cls = classify_contract_op(&lp_req, lp_req.encode().len());

        let t1_id = id(0x42);
        let t2_id = id(0x43);
        let t3_id = id(0x44);
        let mut ops = Vec::new();
        for (idx, (op_id, fee_bits)) in [(t1_id, 100_000u64), (t2_id, 1_000u64), (t3_id, 100u64)]
            .into_iter()
            .enumerate()
        {
            let trade = NodeRpcRequest::BestPriceSwap {
                tx_id: op_id,
                trader: Address::from_bytes([0x32; 32]),
                trader_pubkey: pk,
                asset_id: target_asset,
                is_buy_asset: true,
                amount_in_bits_or_units: 500,
                min_out_units_or_bits: 1,
                fee: Amount::from_bits(u128::from(fee_bits)),
                salt: [idx as u8; 16],
                signature_bytes: vec![0; 65],
            };
            let c = classify_contract_op(&trade, trade.encode().len());
            ops.push(EligibleOpMeta {
                id: op_id,
                arrival: idx as u64,
                is_safety: c.is_safety,
                fee_density_key: c.fee_density_key,
                market_asset: c.market_asset,
                is_market_trade: c.is_market_trade,
            });
        }
        ops.push(EligibleOpMeta {
            id: lp_id,
            arrival: 3,
            is_safety: lp_cls.is_safety,
            fee_density_key: lp_cls.fee_density_key,
            market_asset: lp_cls.market_asset,
            is_market_trade: lp_cls.is_market_trade,
        });
        let unrelated_id = id(0x45);
        let unrelated = NodeRpcRequest::BurnWithReceipt {
            burn_id: unrelated_id,
            burner: Address::from_bytes([0x33; 32]),
            burner_pubkey: pk,
            asset_id: None,
            amount_bits_or_units: 10,
            memo: String::new(),
            fee: Amount::from_bits(500),
            salt: [5; 16],
            signature_bytes: vec![0; 65],
        };
        let u_cls = classify_contract_op(&unrelated, unrelated.encode().len());
        ops.push(EligibleOpMeta {
            id: unrelated_id,
            arrival: 4,
            is_safety: u_cls.is_safety,
            fee_density_key: u_cls.fee_density_key,
            market_asset: u_cls.market_asset,
            is_market_trade: u_cls.is_market_trade,
        });

        // Zero seed preserves pure fee-density order.
        assert_eq!(
            eligible_in_order_for_epoch(&ops, &Hash32::ZERO),
            vec![lp_id, t1_id, t2_id, unrelated_id, t3_id]
        );

        // Non-zero seed permutes only same-asset trade slots in-place using XCR.DEX.EPOCH_ORDER.V1.
        let mut saw_perm = false;
        for seed_byte in 1..=64u8 {
            let seed = Hash32([seed_byte; 32]);
            let ordered = eligible_in_order_for_epoch(&ops, &seed);
            assert_eq!(ordered[0], lp_id);
            assert_eq!(ordered[3], unrelated_id);
            let mut expected = vec![t1_id, t2_id, t3_id];
            expected.sort_by_key(|tid| {
                (
                    domain_hash("XCR.DEX.EPOCH_ORDER.V1", &[seed.as_bytes(), tid.as_bytes()]),
                    *tid,
                )
            });
            assert_eq!(vec![ordered[1], ordered[2], ordered[4]], expected);
            if expected != vec![t1_id, t2_id, t3_id] {
                saw_perm = true;
            }
        }
        assert!(saw_perm);
    }

    #[test]
    fn verify_canonical_seal_reserves_enforces_exact_account_and_stealth_pins() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let mut state = LedgerState::new();
        let alice = Address::from_bytes([0x11; 32]);
        let stealth_addr = Address::from_bytes([0x22; 32]);
        let stealth_amt = Amount::from_credits(3).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice,
                public_key: dummy_pk(0x11),
                state: AccountState::new(
                    Amount::from_credits(10).unwrap(),
                    Amount::from_credits(10).unwrap(),
                ),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::KeepStealthRemainder {
                one_time_address: stealth_addr,
                amount: stealth_amt,
            },
            true,
        );

        let burn_id = id(0x10);
        let burn_req = NodeRpcRequest::BurnWithReceipt {
            burn_id,
            burner: alice,
            burner_pubkey: dummy_pk(0x11),
            asset_id: None,
            amount_bits_or_units: 100,
            memo: String::new(),
            fee: Amount::from_bits(100),
            salt: [0; 16],
            signature_bytes: vec![0; 65],
        };
        let claim_id = id(0x11);
        let claim_req = NodeRpcRequest::ClaimStealthUtxoV3 {
            one_time_address: stealth_addr,
            claimant_account: alice,
            claimant_pubkey: dummy_pk(0x11),
            claim_bytes: vec![0; 32],
        };

        let ops_map = BTreeMap::from([(burn_id, (128, burn_req)), (claim_id, (128, claim_req))]);
        let ops = vec![burn_id, claim_id];

        let good_reserves = SealReserves {
            account_nonce_pins: vec![(alice, 0)],
            stealth: vec![(stealth_addr, stealth_amt)],
            pool: None,
            relay: None,
            dag_batches: None,
        };
        assert!(verify_canonical_seal_reserves(
            &chain,
            &state,
            EpochId(5),
            &ops,
            &good_reserves,
            |op_id| ops_map.get(op_id).cloned(),
            |req, _| {
                if matches!(req, NodeRpcRequest::BurnWithReceipt { .. }) {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([alice]))
                } else {
                    SealOpSpenderCheck::WouldRun(BTreeSet::new())
                }
            },
        ));

        // Missing required account pin must fail.
        let missing_account = SealReserves {
            account_nonce_pins: Vec::new(),
            stealth: vec![(stealth_addr, stealth_amt)],
            ..SealReserves::default()
        };
        assert!(!verify_canonical_seal_reserves(
            &chain,
            &state,
            EpochId(5),
            &ops,
            &missing_account,
            |op_id| ops_map.get(op_id).cloned(),
            |req, _| {
                if matches!(req, NodeRpcRequest::BurnWithReceipt { .. }) {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([alice]))
                } else {
                    SealOpSpenderCheck::WouldRun(BTreeSet::new())
                }
            },
        ));

        // Extra unauthorized account pin must fail.
        let extra_account = SealReserves {
            account_nonce_pins: vec![(alice, 0), (Address::from_bytes([0x99; 32]), 0)],
            stealth: vec![(stealth_addr, stealth_amt)],
            ..SealReserves::default()
        };
        assert!(!verify_canonical_seal_reserves(
            &chain,
            &state,
            EpochId(5),
            &ops,
            &extra_account,
            |op_id| ops_map.get(op_id).cloned(),
            |req, _| {
                if matches!(req, NodeRpcRequest::BurnWithReceipt { .. }) {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([alice]))
                } else {
                    SealOpSpenderCheck::WouldRun(BTreeSet::new())
                }
            },
        ));

        // Verify mutable-context variant (`verify_canonical_seal_reserves_with_ctx`) allows
        // `&mut` dry-run state access without borrow conflicts and `classify_encoded_contract_op`
        // matches `classify_contract_op`.
        struct MockNode {
            ledger: LedgerState,
            ops_map: BTreeMap<Hash32, (usize, NodeRpcRequest)>,
            dry_runs: usize,
        }
        let encoded_burn = ops_map[&burn_id].1.encode();
        assert_eq!(
            classify_encoded_contract_op(&encoded_burn),
            classify_contract_op(&ops_map[&burn_id].1, encoded_burn.len())
        );
        assert_eq!(
            classify_encoded_contract_op(&NodeRpcRequest::GetHtlcs.encode()),
            ClassifiedOp::default()
        );
        let mut node = MockNode {
            ledger: state,
            ops_map,
            dry_runs: 0,
        };
        assert!(verify_canonical_seal_reserves_with_ctx(
            &mut node,
            &chain,
            EpochId(5),
            &ops,
            &good_reserves,
            |n| &n.ledger,
            |n, op_id| n.ops_map.get(op_id).cloned(),
            |n, req, _| {
                n.dry_runs += 1;
                if matches!(req, NodeRpcRequest::BurnWithReceipt { .. }) {
                    SealOpSpenderCheck::WouldRun(BTreeSet::from([alice]))
                } else {
                    SealOpSpenderCheck::WouldRun(BTreeSet::new())
                }
            },
        ));
        assert_eq!(node.dry_runs, 2);
    }
}
