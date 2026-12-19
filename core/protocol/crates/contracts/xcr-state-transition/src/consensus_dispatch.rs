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

//! Canonical [`ConsensusTx`] envelope validation and opcode dispatch.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: `NodeRpcRequest` payload decoding, `weight_min_fee()`, and
//!   `LedgerState::resolve_account_ref` resolution for `BuilderTip::recipient` (`[E-03]`:
//!   canonical 32-byte addresses only; `AccountRef::Index` retired in consensus) are
//!   consensus-critical; any unilateral edit forks mainnet.
//!
//! Enforces envelope version, `chain_id_hash`, `shard_id`, `expiry_epoch`, `fee_cap`, `E-01`
//! [`AccessList`] validation with the `15%` compute-fee discount, `G-02` [`BuilderTip`] resolution
//! and settlement (both sponsored and self-paid), and `F-03` [`PaymasterVoucher`] binding
//! (`tx_id`, `payer`, `fee + tip <= max_xcr_fee`) with zero-clone post-execution settlement.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use xcr_consensus::NetworkProfile;
use xcr_contracts::bundles::OP_ATOMIC_BUNDLE;
use xcr_contracts::consensus_tx::{
    BuilderTip, CONSENSUS_TX_VERSION_V1, ConsensusTx, MAX_CONSENSUS_EXTENSIONS_BYTES,
    MAX_CONSENSUS_PAYLOAD_BYTES, consensus_chain_id_hash, opcodes,
};
use xcr_contracts::cross_shard::{
    CrossShardReceipt, CrossShardReceiptProof, verify_cross_shard_receipt_proof,
};
use xcr_contracts::fee_sponsorship::paymaster_voucher_digest;
use xcr_crypto::chain_domain_hash;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32, ShardId};
use xcr_state::{ArchiveRecord, ArchivedAccountStub, LedgerState, WalRecord};
use xcr_wire_protocol::rpc::NodeRpcRequest;

use crate::staged_ledger::{archive_stub_record, credit_account_or_archived};
use crate::{Change, Ctx, Outcome, charge_split, debit_balance_checked, execute, reject};

/// Compute-fee discount granted when a valid `E-01` `AccessList` is supplied (`15%` = `1_500` bps).
pub const ACCESS_LIST_DISCOUNT_BPS: u128 = 1_500;

/// Resolves a [`BuilderTip`]'s `AccountRef` recipient strictly via
/// [`LedgerState::resolve_account_ref`] (`[E-03]`: rejects retired `AccountRef::Index` refs in
/// consensus so genesis and snapshot-synced nodes can never diverge).
#[inline]
fn resolve_builder_tip_recipient(tip: &BuilderTip, state: &LedgerState) -> Option<Address> {
    state.resolve_account_ref(tip.recipient)
}

/// Computes the minimum required fee for `tx`, applying the `15%` `E-01` discount when a valid
/// `AccessList` is present.
pub fn required_consensus_fee(tx: &ConsensusTx, base_fee: Amount) -> Amount {
    let weight_units = u128::from((tx.payload.len().max(1) as u64).div_ceil(512).max(1));
    let raw = base_fee.bits().saturating_mul(weight_units);
    if tx.access_list.is_some() {
        let discount = raw.saturating_mul(ACCESS_LIST_DISCOUNT_BPS) / 10_000;
        Amount::from_bits(raw.saturating_sub(discount))
    } else {
        Amount::from_bits(raw)
    }
}

fn network_profile_for_chain(chain: &ChainDomain) -> NetworkProfile {
    if chain.chain_id == NetworkProfile::LocalDevnet.chain_id() {
        NetworkProfile::LocalDevnet
    } else if chain.chain_id == NetworkProfile::TestnetBeta.chain_id() {
        NetworkProfile::TestnetBeta
    } else {
        NetworkProfile::Mainnet
    }
}

/// Identifies the primary fee-paying account for an inner [`NodeRpcRequest`].
fn inner_request_payer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
) -> Option<Address> {
    match req {
        NodeRpcRequest::RegisterAccount { address, .. } => Some(*address),
        NodeRpcRequest::LockHtlc { sender, .. }
        | NodeRpcRequest::SendToken { sender, .. }
        | NodeRpcRequest::TokenFeeTransfer { sender, .. }
        | NodeRpcRequest::ParallelLanePay { sender, .. }
        | NodeRpcRequest::ParallelLanePayV2 { sender, .. }
        | NodeRpcRequest::LaneAdvance { sender, .. }
        | NodeRpcRequest::ExecuteBundle { sender, .. }
        | NodeRpcRequest::FreeDailyTransfer { sender, .. }
        | NodeRpcRequest::CreateHeldPayment { sender, .. }
        | NodeRpcRequest::CreateCancellableSend { sender, .. } => Some(*sender),
        NodeRpcRequest::CancelCancellableSend { send_id, .. } => {
            state.cancellable_sends.get(send_id).map(|s| s.sender)
        }
        NodeRpcRequest::CopilotCancelSend { send_id, .. } => {
            state.cancellable_sends.get(send_id).map(|s| s.sender)
        }
        NodeRpcRequest::OpenPayChannel { payer, .. }
        | NodeRpcRequest::ConvertingPayment { payer, .. }
        | NodeRpcRequest::LocalCurrencyPayment { payer, .. }
        | NodeRpcRequest::CreateRecurringMandate { payer, .. }
        | NodeRpcRequest::UndoOrCancelRecurringMandate { payer, .. } => Some(*payer),
        NodeRpcRequest::PullRecurringMandate { payee, .. } => Some(*payee),
        NodeRpcRequest::ClosePayChannel { channel_id, .. }
        | NodeRpcRequest::ClosePayChannelSubBit { channel_id, .. }
        | NodeRpcRequest::ReclaimPayChannel { channel_id, .. } => {
            state.pay_channels.get(channel_id).map(|c| c.payer)
        }
        NodeRpcRequest::CashOrCancelCheck { check_bytes, .. } => {
            xcr_contracts::cheques::DigitalCheque::from_bytes_in(state, chain, check_bytes)
                .map(|c| c.drawer)
        }
        NodeRpcRequest::CashOrCancelMeteredCheck { check_bytes, .. } => {
            xcr_contracts::metered_cheques::MeteredCheque::from_bytes_in(state, chain, check_bytes)
                .map(|c| c.drawer)
        }
        NodeRpcRequest::LockScriptVault { depositor, .. } => Some(*depositor),
        NodeRpcRequest::SpendScriptVault { vault_id, .. } => {
            state.script_vaults.get(vault_id).map(|v| v.depositor)
        }
        NodeRpcRequest::ExecuteLimitedKey {
            grant_bytes,
            sponsor,
            ..
        } => {
            if let Some((sp_addr, _, _)) = sponsor {
                Some(*sp_addr)
            } else {
                xcr_contracts::session_keys::LimitedKeyGrant::from_bytes_in(
                    state,
                    chain,
                    grant_bytes,
                )
                .map(|g| g.owner)
            }
        }
        NodeRpcRequest::IssueToken { issuer, .. } => Some(*issuer),
        NodeRpcRequest::CreateGroupPledge { creator, .. }
        | NodeRpcRequest::CreateMilestonePledge { creator, .. }
        | NodeRpcRequest::CreateDrop { creator, .. }
        | NodeRpcRequest::ReclaimDrop { creator, .. } => Some(*creator),
        NodeRpcRequest::ClaimDrop { claimant, .. } => Some(*claimant),
        NodeRpcRequest::JoinGroupPledge { backer, .. }
        | NodeRpcRequest::VetoGroupPledge { backer, .. } => Some(*backer),
        NodeRpcRequest::PlaceOrder { maker, .. } | NodeRpcRequest::CancelOrder { maker, .. } => {
            Some(*maker)
        }
        NodeRpcRequest::RegisterOrTransferHandle { actor, .. }
        | NodeRpcRequest::IssueOrTransferDeed { actor, .. }
        | NodeRpcRequest::PollAction { actor, .. }
        | NodeRpcRequest::ClaimOrReclaimHeldPayment { actor, .. } => Some(*actor),
        NodeRpcRequest::ReleaseHandle { owner, .. }
        | NodeRpcRequest::SetDepositFilter { owner, .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { owner, .. }
        | NodeRpcRequest::BindTradeKey { owner, .. }
        | NodeRpcRequest::OpenOfflineAllowance { owner, .. }
        | NodeRpcRequest::RegisterCopilot { owner, .. } => Some(*owner),
        NodeRpcRequest::CloseOfflineAllowance { allowance_id } => {
            state.offline_allowances.get(allowance_id).map(|a| a.owner)
        }
        NodeRpcRequest::ClaimOfflinePayment { payment_bytes, .. } => {
            xcr_contracts::offline_allowance::OfflinePayment::decode(payment_bytes)
                .map(|p| p.recipient)
        }
        NodeRpcRequest::IssueOrRevokeEndorsement { endorser, .. } => Some(*endorser),
        NodeRpcRequest::PoolLiquidity { provider, .. } => Some(*provider),
        NodeRpcRequest::BestPriceSwap { trader, .. } => Some(*trader),
        NodeRpcRequest::SubmitPriceReport { reporter, .. } => Some(*reporter),
        NodeRpcRequest::BurnWithReceipt { burner, .. } => Some(*burner),
        NodeRpcRequest::PostSwapOffer { offer_bytes } => {
            xcr_contracts::atomic_swap_offers::AtomicSwapOffer::from_bytes_in(
                state,
                chain,
                offer_bytes,
            )
            .map(|o| o.maker_address)
        }
        NodeRpcRequest::VaultDeposit(w) => Some(w.owner),
        NodeRpcRequest::VaultQueueWithdrawal(w) => Some(w.owner),
        NodeRpcRequest::VaultEmergencyCancel(w) => Some(w.owner),
        NodeRpcRequest::SetLegacySplitPolicy(w) => Some(w.owner),
        NodeRpcRequest::ProofOfLife(w) => Some(w.owner),
        NodeRpcRequest::CancelLegacyClaim(w) => Some(w.owner),
        NodeRpcRequest::RotateAccountKey(w) => Some(w.account),
        NodeRpcRequest::RegisterEscapeKey(w) => Some(w.account),
        NodeRpcRequest::ReplaceEscapeKey(w) => Some(w.account),
        NodeRpcRequest::RegisterGuardianKey(w) => Some(w.owner),
        NodeRpcRequest::ClaimHtlc { escrow_id, .. } => {
            state.htlcs.get(escrow_id).map(|h| h.recipient)
        }
        NodeRpcRequest::RefundHtlc { escrow_id } => state.htlcs.get(escrow_id).map(|h| h.sender),
        _ => None,
    }
}

/// Collects the post-execution live account balances and archived stubs produced by `records`,
/// without cloning [`LedgerState`].
fn collect_post_exec_balances(
    records: &[WalRecord],
) -> (
    BTreeMap<Address, Amount>,
    BTreeMap<Address, ArchivedAccountStub>,
) {
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    for rec in records {
        for &(addr, bal) in rec.account_updates() {
            accounts.insert(addr, bal);
        }
        match rec {
            WalRecord::UpsertAccount {
                address, state: st, ..
            } => {
                accounts.insert(*address, st.balance);
            }
            WalRecord::SettleCheck {
                auto_onboard_account: Some((addr, _, st)),
                ..
            }
            | WalRecord::UpsertHeldFundsOrBurn {
                auto_onboard_account: Some((addr, _, st)),
                ..
            } => {
                accounts.insert(*addr, st.balance);
            }
            WalRecord::Archive(ArchiveRecord::Snapshot { stubs: snap, .. }) => {
                for &(addr, stub) in snap {
                    if stub.nonce_floor == 0 && stub.outstanding == 0 && stub.archived_bits == 0 {
                        stubs.remove(&addr);
                    } else {
                        stubs.insert(addr, stub);
                    }
                }
            }
            _ => {}
        }
    }
    (accounts, stubs)
}

fn post_live_balance(
    state: &LedgerState,
    post_accounts: &BTreeMap<Address, Amount>,
    addr: &Address,
) -> Option<Amount> {
    post_accounts
        .get(addr)
        .copied()
        .or_else(|| state.accounts.get(addr).map(|a| a.state.balance))
}

fn credit_post_exec(
    state: &LedgerState,
    post_accounts: &mut BTreeMap<Address, Amount>,
    post_stubs: &mut BTreeMap<Address, ArchivedAccountStub>,
    touched_accounts: &mut BTreeMap<Address, Amount>,
    touched_stubs: &mut BTreeMap<Address, ArchivedAccountStub>,
    addr: &Address,
    amt: Amount,
) -> Result<(), &'static str> {
    if amt.is_zero() {
        return Ok(());
    }
    if let Some(cur) = post_live_balance(state, post_accounts, addr) {
        let next = cur.checked_add(amt).ok_or("XCR balance overflow")?;
        post_accounts.insert(*addr, next);
        touched_accounts.insert(*addr, next);
        return Ok(());
    }
    if let Some(mut stub) = post_stubs
        .get(addr)
        .copied()
        .or_else(|| state.archived_stubs.get(addr).copied())
    {
        stub.archived_bits = stub
            .archived_bits
            .checked_add(amt.bits())
            .ok_or("XCR balance overflow")?;
        post_stubs.insert(*addr, stub);
        touched_stubs.insert(*addr, stub);
        return Ok(());
    }
    Err("recipient Pocket not found")
}

fn debit_post_exec(
    state: &LedgerState,
    post_accounts: &mut BTreeMap<Address, Amount>,
    touched_accounts: &mut BTreeMap<Address, Amount>,
    addr: &Address,
    amt: Amount,
) -> Result<Amount, &'static str> {
    if amt.is_zero() {
        return post_live_balance(state, post_accounts, addr).ok_or("Pocket not found");
    }
    let cur = post_live_balance(state, post_accounts, addr).ok_or("Pocket not found")?;
    let next = cur.checked_sub(amt).ok_or("insufficient XCR balance")?;
    post_accounts.insert(*addr, next);
    touched_accounts.insert(*addr, next);
    Ok(next)
}

/// Validates and dispatches a canonical [`ConsensusTx`] against `state` on default shard `0`.
pub fn execute_consensus_tx(
    chain: &ChainDomain,
    tx: &ConsensusTx,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    execute_consensus_tx_on_shard(chain, 0, tx, state, ctx)
}

/// Validates and dispatches a canonical [`ConsensusTx`] against `state` for `expected_shard_id`.
pub fn execute_consensus_tx_on_shard(
    chain: &ChainDomain,
    expected_shard_id: ShardId,
    tx: &ConsensusTx,
    state: &LedgerState,
    ctx: &Ctx,
) -> Outcome {
    let tx_id = match tx.try_tx_id(chain) {
        Ok(id) => id,
        Err(_) => return reject(state, Hash32::ZERO, "non-canonical ConsensusTx envelope"),
    };
    if tx.version != CONSENSUS_TX_VERSION_V1 {
        return reject(state, tx_id, "unsupported ConsensusTx version");
    }
    if tx.shard_id != expected_shard_id {
        return reject(state, tx_id, "ConsensusTx shard_id mismatch");
    }
    if tx.chain_id_hash != consensus_chain_id_hash(chain) {
        return reject(state, tx_id, "ConsensusTx chain_id_hash mismatch");
    }
    if tx.payload.len() > MAX_CONSENSUS_PAYLOAD_BYTES {
        return reject(state, tx_id, "ConsensusTx payload exceeds maximum length");
    }
    if tx.extensions.len() > MAX_CONSENSUS_EXTENSIONS_BYTES {
        return reject(state, tx_id, "ConsensusTx extensions exceed maximum length");
    }
    let settle_id = chain_domain_hash("XCR.CONSENSUS_TX.SETTLE.V1", chain, &[tx_id.as_bytes()]);
    if state.spent_nullifiers.contains(&settle_id) {
        return reject(state, tx_id, "ConsensusTx already settled");
    }
    let current_epoch = state.seal_clock().map_or(state.latest_epoch, |c| c.epoch);
    if tx.expiry_epoch.0 < current_epoch.0 {
        return reject(state, tx_id, "ConsensusTx expired");
    }
    if let Some(al) = &tx.access_list
        && al.validate().is_err()
    {
        return reject(state, tx_id, "invalid ConsensusTx access list");
    }

    let req_fee = required_consensus_fee(tx, ctx.min_fee);
    if tx.fee_cap < req_fee {
        return reject(state, tx_id, "ConsensusTx fee_cap below required minimum");
    }

    // Validate optional G-02 builder tip recipient.
    let tip_recipient = if let Some(tip) = &tx.builder_tip {
        let Some(addr) = resolve_builder_tip_recipient(tip, state) else {
            return reject(state, tx_id, "unresolvable builder tip recipient");
        };
        if !state.accounts.contains_key(&addr) && !state.archived_stubs.contains_key(&addr) {
            return reject(state, tx_id, "builder tip recipient Pocket not found");
        }
        Some((addr, tip.amount))
    } else {
        None
    };

    enum DecodedConsensusPayload {
        Rpc(NodeRpcRequest),
        AtomicBundle(
            xcr_contracts::bundles::AtomicOpBundle,
            xcr_crypto::PublicKey,
            Vec<u8>,
        ),
        ExtensionBatch(
            xcr_contracts::extension_rollup::ExtensionBatchSubmission,
            Option<xcr_contracts::extension_rollup::ExtensionDaCommitment>,
        ),
    }

    // Decode inner payload before voucher validation so `voucher.payer` is bound to `inner_payer`.
    let decoded_payload = match tx.opcode {
        opcodes::OP_VERIFY_EXTENSION_BATCH => {
            let Some((submission, da)) =
                crate::extension_rollup::decode_extension_batch_payload(&tx.payload)
            else {
                return reject(
                    state,
                    tx_id,
                    "invalid OP_VERIFY_EXTENSION_BATCH ConsensusTx payload",
                );
            };
            DecodedConsensusPayload::ExtensionBatch(submission, da)
        }
        OP_ATOMIC_BUNDLE => {
            let Some((bundle, pk, sig)) = crate::bundles::decode_atomic_bundle_payload(&tx.payload)
            else {
                return reject(state, tx_id, "invalid OP_ATOMIC_BUNDLE ConsensusTx payload");
            };
            DecodedConsensusPayload::AtomicBundle(bundle, pk, sig)
        }
        opcodes::OP_ORACLE_CURSE => {
            return reject(state, tx_id, "oracle curse opcode not enabled at genesis");
        }
        opcodes::OP_CENSORSHIP_VETO => {
            return reject(
                state,
                tx_id,
                "censorship veto opcode not enabled at genesis",
            );
        }
        opcode if is_contract_opcode(opcode) => {
            let Some(req) = NodeRpcRequest::decode(&tx.payload) else {
                return reject(state, tx_id, "invalid ConsensusTx RPC payload");
            };
            if !opcode_matches_request(opcode, &req) {
                return reject(state, tx_id, "ConsensusTx opcode does not match payload");
            }
            DecodedConsensusPayload::Rpc(req)
        }
        _ => return reject(state, tx_id, "unknown ConsensusTx opcode"),
    };

    let inner_payer = match &decoded_payload {
        DecodedConsensusPayload::Rpc(req) => inner_request_payer(chain, req, state),
        DecodedConsensusPayload::AtomicBundle(bundle, _, _) => Some(bundle.sender),
        DecodedConsensusPayload::ExtensionBatch(sub, _) => {
            state.extensions.get(&sub.extension_id).map(|e| e.owner)
        }
    };
    let tip_amt = tip_recipient.map_or(Amount::ZERO, |(_, amt)| amt);

    // Validate optional F-03 paymaster voucher WITHOUT cloning `LedgerState`.
    let paymaster_info = if let Some(voucher) = &tx.paymaster_voucher {
        let voucher_target_tx_id = match tx.try_paymaster_tx_id(chain) {
            Ok(id) => id,
            Err(_) => return reject(state, tx_id, "non-canonical ConsensusTx envelope"),
        };
        if voucher.tx_id != voucher_target_tx_id {
            return reject(state, tx_id, "paymaster voucher tx_id mismatch");
        }
        if inner_payer != Some(voucher.payer) {
            return reject(state, tx_id, "paymaster voucher payer mismatch");
        }
        if voucher.expiry_epoch.0 < current_epoch.0 {
            return reject(state, tx_id, "paymaster voucher expired");
        }
        let Some(min_total_charge) = req_fee.checked_add(tip_amt) else {
            return reject(state, tx_id, "paymaster charge overflow");
        };
        if min_total_charge > voucher.max_xcr_fee {
            return reject(
                state,
                tx_id,
                "paymaster max_xcr_fee below required fee plus builder tip",
            );
        }
        let voucher_nullifier = paymaster_voucher_digest(chain, voucher);
        if state.spent_nullifiers.contains(&voucher_nullifier) {
            return reject(state, tx_id, "paymaster voucher already spent");
        }
        let Some(sponsor_acct) = state.accounts.get(&voucher.sponsor) else {
            return reject(state, tx_id, "paymaster sponsor Pocket not found");
        };
        if !voucher.verify_signature_in(state, chain, &sponsor_acct.public_key) {
            return reject(state, tx_id, "invalid paymaster voucher signature");
        }
        let reserve_amt = Amount::from_bits(tx.fee_cap.bits().min(voucher.max_xcr_fee.bits()));
        if let Err(err) = debit_balance_checked(state, &voucher.sponsor, reserve_amt) {
            return reject(state, tx_id, err);
        }
        Some((
            voucher.sponsor,
            voucher.payer,
            voucher.max_xcr_fee,
            reserve_amt,
            voucher_nullifier,
        ))
    } else {
        None
    };

    let effective_ctx = Ctx {
        min_fee: if tx.access_list.is_some() {
            let disc = ctx.min_fee.bits().saturating_mul(ACCESS_LIST_DISCOUNT_BPS) / 10_000;
            Amount::from_bits(ctx.min_fee.bits().saturating_sub(disc))
        } else {
            ctx.min_fee
        },
        ..*ctx
    };

    let mut outcome = match &decoded_payload {
        DecodedConsensusPayload::Rpc(decoded_req) => match decoded_req {
            NodeRpcRequest::RegisterAccount { .. } => crate::account_ops::register(
                chain,
                decoded_req,
                state,
                &effective_ctx,
                network_profile_for_chain(chain),
            ),
            _ => execute(chain, decoded_req, state, &effective_ctx)
                .or_else(|| {
                    crate::inheritance::execute_at_epoch(
                        chain,
                        decoded_req,
                        state,
                        &effective_ctx,
                        current_epoch,
                    )
                })
                .or_else(|| {
                    crate::key_rotation::execute_at_epoch(
                        chain,
                        decoded_req,
                        state,
                        &effective_ctx,
                        current_epoch,
                    )
                })
                .unwrap_or_else(|| reject(state, tx_id, "unhandled ConsensusTx payload")),
        },
        DecodedConsensusPayload::AtomicBundle(bundle, pk, sig) => {
            crate::bundles::execute_atomic_op_bundle(chain, bundle, pk, sig, state, &effective_ctx)
        }
        DecodedConsensusPayload::ExtensionBatch(submission, da_opt) => match da_opt {
            Some(da) if !da.is_empty() => reject(
                state,
                tx_id,
                "non-empty ExtensionDaCommitment requires 2D DA cell samples via submit_extension_batch_with_da",
            ),
            Some(empty_da) => crate::extension_rollup::submit_extension_batch_with_da(
                chain,
                submission,
                empty_da,
                None,
                &[],
                state,
                &effective_ctx,
            ),
            None => crate::extension_rollup::submit_extension_batch(
                chain,
                submission,
                state,
                &effective_ctx,
            ),
        },
    };

    // Settle F-03 paymaster sponsorship, fee shortfall (if any), and G-02 builder tip cleanly
    // against post-execution balances without cloning `LedgerState` or double-debiting.
    if let Outcome::Write(ref mut change) = outcome {
        let Some(actual_fee_bits) = change
            .fees
            .iter()
            .try_fold(0u128, |acc, f| acc.checked_add(f.total.bits()))
        else {
            return reject(state, tx_id, "fee total overflow");
        };
        let actual_fee = Amount::from_bits(actual_fee_bits);
        let shortfall = req_fee.checked_sub(actual_fee).unwrap_or(Amount::ZERO);
        let total_fee = actual_fee.max(req_fee);
        if paymaster_info.is_none() && total_fee > tx.fee_cap {
            return reject(state, tx_id, "actual fee exceeds ConsensusTx fee_cap");
        }

        if paymaster_info.is_some() || !tip_amt.is_zero() || !shortfall.is_zero() {
            let (mut post_accounts, mut post_stubs) = collect_post_exec_balances(&change.records);
            let mut touched_accounts: BTreeMap<Address, Amount> = BTreeMap::new();
            let mut touched_stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
            let mut spent_voucher_nullifier = None;

            if let Some((sponsor, payer, max_xcr_fee, reserve_amt, voucher_nullifier)) =
                paymaster_info
            {
                spent_voucher_nullifier = Some(voucher_nullifier);
                if total_fee > reserve_amt {
                    return reject(state, tx_id, "actual fee exceeds paymaster reservation");
                }
                let Some(total_charge) = total_fee.checked_add(tip_amt) else {
                    return reject(state, tx_id, "paymaster charge overflow");
                };
                if total_charge > max_xcr_fee {
                    return reject(
                        state,
                        tx_id,
                        "actual fee plus builder tip exceeds paymaster max_xcr_fee",
                    );
                }
                // Reimburse `payer` for the fee already debited by the inner handler so the
                // sponsor covers `total_fee` with zero double-debit.
                if !actual_fee.is_zero()
                    && let Err(err) = credit_post_exec(
                        state,
                        &mut post_accounts,
                        &mut post_stubs,
                        &mut touched_accounts,
                        &mut touched_stubs,
                        &payer,
                        actual_fee,
                    )
                {
                    return reject(state, tx_id, err);
                }
                // Debit `sponsor` for `total_fee + tip_amt` against its post-exec balance.
                let final_sponsor_bal = match debit_post_exec(
                    state,
                    &mut post_accounts,
                    &mut touched_accounts,
                    &sponsor,
                    total_charge,
                ) {
                    Ok(b) => b,
                    Err(_) => {
                        return reject(
                            state,
                            tx_id,
                            "insufficient paymaster balance for fee and tip",
                        );
                    }
                };
                // Enforce sponsor's daily_limit against its net debit from pre-exec state.
                if let Some(pre_sponsor_bal) = state.accounts.get(&sponsor).map(|a| a.state.balance)
                    && let Some(net_debit) = pre_sponsor_bal.checked_sub(final_sponsor_bal)
                    && !net_debit.is_zero()
                    && let Err(err) = debit_balance_checked(state, &sponsor, net_debit)
                {
                    return reject(state, tx_id, err);
                }
                if let Some((tip_addr, tip_amt)) = tip_recipient
                    && !tip_amt.is_zero()
                    && let Err(err) = credit_post_exec(
                        state,
                        &mut post_accounts,
                        &mut post_stubs,
                        &mut touched_accounts,
                        &mut touched_stubs,
                        &tip_addr,
                        tip_amt,
                    )
                {
                    return reject(state, tx_id, err);
                }
            } else {
                // Non-sponsored envelope: charge any builder tip and/or fee shortfall from `payer`.
                let Some(payer) = inner_payer else {
                    return reject(
                        state,
                        tx_id,
                        "cannot charge builder tip or fee without an identified payer",
                    );
                };
                let Some(extra_debit) = shortfall.checked_add(tip_amt) else {
                    return reject(state, tx_id, "payer tip and fee overflow");
                };
                if total_fee > tx.fee_cap {
                    return reject(state, tx_id, "actual fee exceeds ConsensusTx fee_cap");
                }
                if !extra_debit.is_zero() {
                    let final_payer_bal = match debit_post_exec(
                        state,
                        &mut post_accounts,
                        &mut touched_accounts,
                        &payer,
                        extra_debit,
                    ) {
                        Ok(b) => b,
                        Err(_) => {
                            return reject(
                                state,
                                tx_id,
                                "insufficient payer balance for builder tip and fee",
                            );
                        }
                    };
                    if let Some(pre_payer_bal) = state.accounts.get(&payer).map(|a| a.state.balance)
                        && let Some(net_debit) = pre_payer_bal.checked_sub(final_payer_bal)
                        && !net_debit.is_zero()
                        && let Err(err) = debit_balance_checked(state, &payer, net_debit)
                    {
                        return reject(state, tx_id, err);
                    }
                }
                if let Some((tip_addr, tip_amt)) = tip_recipient
                    && !tip_amt.is_zero()
                    && let Err(err) = credit_post_exec(
                        state,
                        &mut post_accounts,
                        &mut post_stubs,
                        &mut touched_accounts,
                        &mut touched_stubs,
                        &tip_addr,
                        tip_amt,
                    )
                {
                    return reject(state, tx_id, err);
                }
            }

            let shortfall_split = (!shortfall.is_zero())
                .then(|| charge_split(ctx.legacy_supply_floor_bps, shortfall));
            if let Some(fs) = shortfall_split {
                change.fees.push(fs);
            }
            let settle_fee_burned = shortfall_split.map_or(Amount::ZERO, |fs| fs.burned);

            if !touched_accounts.is_empty() || !settle_fee_burned.is_zero() {
                change.records.push(WalRecord::UpsertLaneOrBundle {
                    tx_id: settle_id,
                    lane_update: None,
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: touched_accounts.into_iter().collect(),
                    fee_burned: settle_fee_burned,
                });
            }
            if let Some(archive_rec) = archive_stub_record(touched_stubs) {
                change.records.push(archive_rec);
            }
            if let Some(nullifier) = spent_voucher_nullifier {
                change.records.push(WalRecord::RecordSpentNullifiers {
                    nullifiers: vec![nullifier],
                });
            }
        }
    }

    outcome
}

/// Verifies and settles an inbound [`CrossShardReceipt`] on `expected_dest_shard` against the
/// source shard's finalized outbound receipt Merkle root (`[E-07]`).
///
/// Enforces:
/// 1. `receipt.dest_shard == expected_dest_shard` and `receipt.source_shard != receipt.dest_shard`.
/// 2. Positive `receipt.amount`.
/// 3. Replay protection via [`CrossShardReceipt::receipt_nullifier`] in `state.spent_nullifiers`.
/// 4. Merkle inclusion proof via [`verify_cross_shard_receipt_proof`].
pub fn execute_cross_shard_receipt_claim(
    expected_dest_shard: ShardId,
    receipt: &CrossShardReceipt,
    proof: &CrossShardReceiptProof,
    expected_source_outbound_root: &Hash32,
    state: &LedgerState,
) -> Outcome {
    let nullifier = receipt.receipt_nullifier();
    if state.spent_nullifiers.contains(&nullifier) {
        return crate::already_done(
            state,
            nullifier,
            Amount::ZERO,
            "cross-shard receipt already claimed",
        );
    }
    if receipt.dest_shard != expected_dest_shard {
        return reject(
            state,
            nullifier,
            "cross-shard receipt dest_shard does not match this shard",
        );
    }
    if receipt.source_shard == receipt.dest_shard {
        return reject(
            state,
            nullifier,
            "cross-shard receipt source_shard and dest_shard must differ",
        );
    }
    if receipt.amount.is_zero() {
        return reject(state, nullifier, "cross-shard receipt amount must be > 0");
    }
    if !verify_cross_shard_receipt_proof(receipt, proof, expected_source_outbound_root) {
        return reject(
            state,
            nullifier,
            "invalid CrossShardReceipt Merkle inclusion proof",
        );
    }
    let mut accounts: BTreeMap<Address, Amount> = BTreeMap::new();
    let mut stubs: BTreeMap<Address, ArchivedAccountStub> = BTreeMap::new();
    let mut asset_updates: Vec<(Address, Hash32, u64)> = Vec::new();
    if receipt.asset_id == Hash32::ZERO {
        if let Err(err) = credit_account_or_archived(
            state,
            &mut accounts,
            &mut stubs,
            &receipt.recipient,
            receipt.amount,
        ) {
            return reject(state, nullifier, err);
        }
    } else {
        if !state.tokens.contains_key(&receipt.asset_id) {
            return reject(
                state,
                nullifier,
                "unknown token asset in cross-shard receipt",
            );
        }
        if !state.accounts.contains_key(&receipt.recipient) {
            return reject(state, nullifier, "recipient Pocket not found");
        }
        let Ok(units) = u64::try_from(receipt.amount.bits()) else {
            return reject(
                state,
                nullifier,
                "cross-shard token receipt exceeds u64 units",
            );
        };
        let cur = state
            .asset_balances
            .get(&(receipt.recipient, receipt.asset_id))
            .copied()
            .unwrap_or(0);
        let Some(next) = cur.checked_add(units) else {
            return reject(state, nullifier, "recipient token balance overflow");
        };
        asset_updates.push((receipt.recipient, receipt.asset_id, next));
    }
    let mut records = vec![WalRecord::UpsertLaneOrBundle {
        tx_id: nullifier,
        lane_update: None,
        order_updates: Vec::new(),
        asset_updates,
        account_updates: accounts.into_iter().collect(),
        fee_burned: Amount::ZERO,
    }];
    records.extend(archive_stub_record(stubs));
    Change::receipt(
        records,
        None,
        nullifier,
        receipt.amount,
        alloc::format!(
            "cross-shard receipt settled from shard {} -> shard {} (seq {})",
            receipt.source_shard,
            receipt.dest_shard,
            receipt.sequence
        ),
    )
}

pub(crate) const fn is_contract_opcode(opcode: u16) -> bool {
    opcode >= opcodes::OP_ACCOUNT_REGISTRATION && opcode <= opcodes::OP_VAULT
}

pub(crate) fn opcode_matches_request(opcode: u16, req: &NodeRpcRequest) -> bool {
    matches!(
        (opcode, req),
        (
            opcodes::OP_ACCOUNT_REGISTRATION,
            NodeRpcRequest::RegisterAccount { .. }
        ) | (opcodes::OP_AMM_POOLS, NodeRpcRequest::PoolLiquidity { .. })
            | (
                opcodes::OP_ATOMIC_SWAP_OFFERS,
                NodeRpcRequest::PostSwapOffer { .. }
            )
            | (opcodes::OP_BUNDLES, NodeRpcRequest::ExecuteBundle { .. })
            | (
                opcodes::OP_BURN_RECEIPTS,
                NodeRpcRequest::BurnWithReceipt { .. }
            )
            | (
                opcodes::OP_CANCELLABLE_SENDS,
                NodeRpcRequest::CreateCancellableSend { .. }
                    | NodeRpcRequest::CancelCancellableSend { .. }
            )
            | (
                opcodes::OP_CHEQUES,
                NodeRpcRequest::CashOrCancelCheck { .. }
            )
            | (
                opcodes::OP_COSIGNER_CANCEL,
                NodeRpcRequest::RegisterCopilot { .. } | NodeRpcRequest::CopilotCancelSend { .. }
            )
            | (
                opcodes::OP_CREDSCRIPT,
                NodeRpcRequest::LockScriptVault { .. } | NodeRpcRequest::SpendScriptVault { .. }
            )
            | (
                opcodes::OP_DEEDS,
                NodeRpcRequest::IssueOrTransferDeed { .. }
            )
            | (
                opcodes::OP_DEPOSIT_FILTER,
                NodeRpcRequest::SetDepositFilter { .. }
            )
            | (
                opcodes::OP_DROPS,
                NodeRpcRequest::CreateDrop { .. }
                    | NodeRpcRequest::ClaimDrop { .. }
                    | NodeRpcRequest::ReclaimDrop { .. }
            )
            | (
                opcodes::OP_ENDORSEMENTS,
                NodeRpcRequest::IssueOrRevokeEndorsement { .. }
            )
            | (
                opcodes::OP_FEE_SPONSORSHIP,
                NodeRpcRequest::ExecuteLimitedKey {
                    sponsor: Some(_),
                    ..
                }
            )
            | (
                opcodes::OP_FIAT_INDEXED_PAY,
                NodeRpcRequest::LocalCurrencyPayment { .. }
            )
            | (
                opcodes::OP_FREE_TRANSFERS,
                NodeRpcRequest::FreeDailyTransfer { .. }
            )
            | (
                opcodes::OP_GROUP_PLEDGES,
                NodeRpcRequest::CreateGroupPledge { .. }
                    | NodeRpcRequest::JoinGroupPledge { .. }
                    | NodeRpcRequest::FinalizeGroupPledge { .. }
            )
            | (
                opcodes::OP_GUARDIAN_KEYS,
                NodeRpcRequest::RegisterGuardianKey(_)
            )
            | (
                opcodes::OP_HANDLES,
                NodeRpcRequest::RegisterOrTransferHandle { .. }
                    | NodeRpcRequest::ReleaseHandle { .. }
            )
            | (
                opcodes::OP_HELD_PAYMENTS,
                NodeRpcRequest::CreateHeldPayment { .. }
                    | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            )
            | (
                opcodes::OP_HTLC,
                NodeRpcRequest::LockHtlc { .. }
                    | NodeRpcRequest::ClaimHtlc { .. }
                    | NodeRpcRequest::RefundHtlc { .. }
            )
            | (
                opcodes::OP_INHERITANCE,
                NodeRpcRequest::SetLegacySplitPolicy(_)
                    | NodeRpcRequest::ProofOfLife(_)
                    | NodeRpcRequest::CancelLegacyClaim(_)
            )
            | (
                opcodes::OP_KEY_ROTATION,
                NodeRpcRequest::RotateAccountKey(_)
                    | NodeRpcRequest::RegisterEscapeKey(_)
                    | NodeRpcRequest::ReplaceEscapeKey(_)
            )
            | (
                opcodes::OP_LANES,
                NodeRpcRequest::ParallelLanePay { .. }
                    | NodeRpcRequest::ParallelLanePayV2 { .. }
                    | NodeRpcRequest::LaneAdvance { .. }
            )
            | (
                opcodes::OP_METERED_CHEQUES,
                NodeRpcRequest::CashOrCancelMeteredCheck { .. }
            )
            | (
                opcodes::OP_MILESTONE_PLEDGES,
                NodeRpcRequest::CreateMilestonePledge { .. }
                    | NodeRpcRequest::VetoGroupPledge { .. }
            )
            | (
                opcodes::OP_OFFLINE_ALLOWANCE,
                NodeRpcRequest::OpenOfflineAllowance { .. }
                    | NodeRpcRequest::ClaimOfflinePayment { .. }
                    | NodeRpcRequest::CloseOfflineAllowance { .. }
            )
            | (
                opcodes::OP_ORACLE_FEEDS,
                NodeRpcRequest::SubmitPriceReport { .. }
            )
            | (
                opcodes::OP_ORDER_BOOK,
                NodeRpcRequest::PlaceOrder { .. } | NodeRpcRequest::CancelOrder { .. }
            )
            | (
                opcodes::OP_PAYCHAN,
                NodeRpcRequest::OpenPayChannel { .. }
                    | NodeRpcRequest::ClosePayChannel { .. }
                    | NodeRpcRequest::ClosePayChannelSubBit { .. }
                    | NodeRpcRequest::ReclaimPayChannel { .. }
            )
            | (opcodes::OP_POLLS, NodeRpcRequest::PollAction { .. })
            | (
                opcodes::OP_RECURRING_MANDATES,
                NodeRpcRequest::CreateRecurringMandate { .. }
                    | NodeRpcRequest::PullRecurringMandate { .. }
                    | NodeRpcRequest::UndoOrCancelRecurringMandate { .. }
            )
            | (
                opcodes::OP_RESTRICTED_KEYS,
                NodeRpcRequest::BindOrUseRestrictedKey { .. } | NodeRpcRequest::BindTradeKey { .. }
            )
            | (
                opcodes::OP_SESSION_KEYS,
                NodeRpcRequest::ExecuteLimitedKey { .. }
            )
            | (
                opcodes::OP_SMART_ORDER_ROUTER,
                NodeRpcRequest::BestPriceSwap { .. }
            )
            | (
                opcodes::OP_TOKEN_PAYMENTS,
                NodeRpcRequest::ConvertingPayment { .. } | NodeRpcRequest::TokenFeeTransfer { .. }
            )
            | (
                opcodes::OP_TOKENS,
                NodeRpcRequest::IssueToken { .. } | NodeRpcRequest::SendToken { .. }
            )
            | (
                opcodes::OP_VAULT,
                NodeRpcRequest::VaultDeposit(_)
                    | NodeRpcRequest::VaultQueueWithdrawal(_)
                    | NodeRpcRequest::VaultEmergencyCancel(_)
            )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::RuleSchedule;
    use xcr_contracts::account_registration::sign_account_registration;
    use xcr_contracts::fee_sponsorship::PaymasterVoucher;
    use xcr_contracts::keys::{account_keypair, sign_self_contained};
    use xcr_contracts::lanes::sign_parallel_lane_pay;
    use xcr_primitives::{AccountState, EpochId};
    use xcr_wire_protocol::rpc::NodeRpcResponse;

    fn mk_builder_tip(addr: Address, amount: Amount) -> BuilderTip {
        let mut raw = Vec::with_capacity(48);
        raw.push(0x01);
        raw.extend_from_slice(addr.as_bytes());
        // VarU128 LEB128 encoding for amount.bits()
        let mut v = amount.bits();
        loop {
            let mut byte = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            raw.push(byte);
            if v == 0 {
                break;
            }
        }
        let mut pos = 0;
        BuilderTip::decode_at(&raw, &mut pos).expect("valid BuilderTip")
    }

    fn setup_state(
        seeds: &[&[u8; 32]],
        credits: u128,
    ) -> (ChainDomain, Ctx, LedgerState, Vec<Address>) {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let ctx = Ctx::new(schedule.rules_at(EpochId(0)), 1_900_000_000);
        let mut state = LedgerState::new();
        let bal = Amount::from_credits(credits).unwrap();
        state.circulating_supply = Amount::from_credits(credits * seeds.len() as u128).unwrap();
        let mut addrs = Vec::new();
        for seed in seeds {
            let kp = account_keypair(seed);
            let addr = kp.address();
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: kp.public_key(),
                    state: AccountState::new(bal, bal),
                },
                true,
            );
            addrs.push(addr);
        }
        (chain, ctx, state, addrs)
    }

    fn lane_pay_req(
        chain: &ChainDomain,
        sender_seed: &[u8; 32],
        recipient: &Address,
        amount: Amount,
        fee: Amount,
        seq: u64,
    ) -> NodeRpcRequest {
        let (sender, sender_pubkey, tx_id, signature_bytes) =
            sign_parallel_lane_pay(chain, sender_seed, recipient, 1, seq, amount, fee)
                .expect("sign_parallel_lane_pay");
        NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient: *recipient,
            lane_id: 1,
            lane_seq: seq,
            amount,
            fee,
            signature_bytes,
        }
    }

    fn base_consensus_tx(
        chain: &ChainDomain,
        opcode: u16,
        req: &NodeRpcRequest,
        fee_cap: Amount,
    ) -> ConsensusTx {
        ConsensusTx {
            version: CONSENSUS_TX_VERSION_V1,
            opcode,
            shard_id: 0,
            chain_id_hash: consensus_chain_id_hash(chain),
            expiry_epoch: EpochId(100),
            fee_cap,
            payload: req.encode(),
            access_list: None,
            builder_tip: None,
            paymaster_voucher: None,
            extensions: Vec::new(),
        }
    }

    #[test]
    fn rejects_wrong_chain_id_hash_and_wrong_shard_id() {
        let s_alice = [0x11; 32];
        let s_bob = [0x22; 32];
        let (chain, ctx, state, addrs) = setup_state(&[&s_alice, &s_bob], 100);
        let fee = crate::test_fee(&ctx);
        let req = lane_pay_req(
            &chain,
            &s_alice,
            &addrs[1],
            Amount::from_credits(1).unwrap(),
            fee,
            0,
        );
        let mut bad_chain = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        bad_chain.chain_id_hash = Hash32([0x99; 32]);
        assert!(matches!(
            execute_consensus_tx(&chain, &bad_chain, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        let mut bad_shard = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        bad_shard.shard_id = 7;
        assert!(matches!(
            execute_consensus_tx(&chain, &bad_shard, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));
    }

    #[test]
    fn builder_tip_without_paymaster_debits_payer_and_credits_builder_conservatively() {
        let s_alice = [0x11; 32];
        let s_bob = [0x22; 32];
        let s_builder = [0x33; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_alice, &s_bob, &s_builder], 100);
        let (alice, bob, builder) = (addrs[0], addrs[1], addrs[2]);
        let pay_amt = Amount::from_credits(5).unwrap();
        let fee = crate::test_fee(&ctx);
        let tip = Amount::from_credits(2).unwrap();
        let req = lane_pay_req(&chain, &s_alice, &bob, pay_amt, fee, 0);
        let mut tx = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        tx.builder_tip = Some(mk_builder_tip(builder, tip));

        let initial_sum = state.accounts[&alice].state.balance.bits()
            + state.accounts[&bob].state.balance.bits()
            + state.accounts[&builder].state.balance.bits();

        let Outcome::Write(ch) = execute_consensus_tx(&chain, &tx, &state, &ctx) else {
            panic!("self-paid builder tip tx must succeed");
        };
        let unsettled: u128 = ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum();
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        assert_eq!(
            state.accounts[&alice].state.balance,
            Amount::from_credits(100)
                .unwrap()
                .checked_sub(pay_amt)
                .unwrap()
                .checked_sub(fee)
                .unwrap()
                .checked_sub(tip)
                .unwrap()
        );
        assert_eq!(
            state.accounts[&bob].state.balance,
            Amount::from_credits(105).unwrap()
        );
        assert_eq!(
            state.accounts[&builder].state.balance,
            Amount::from_credits(102).unwrap()
        );
        let final_sum = state.accounts[&alice].state.balance.bits()
            + state.accounts[&bob].state.balance.bits()
            + state.accounts[&builder].state.balance.bits()
            + state.total_burned.bits()
            + unsettled;
        assert_eq!(final_sum, initial_sum, "exact XCR conservation");
    }

    #[test]
    fn paymaster_enforces_tx_id_payer_and_fee_plus_tip_cap_without_double_debit_or_clobber() {
        let s_alice = [0x11; 32];
        let s_sponsor = [0x22; 32];
        let s_builder = [0x33; 32];
        let (chain, ctx, mut state, addrs) = setup_state(&[&s_alice, &s_sponsor, &s_builder], 100);
        let (alice, sponsor, builder) = (addrs[0], addrs[1], addrs[2]);
        let pay_amt = Amount::from_credits(5).unwrap();
        let fee = crate::test_fee(&ctx);
        let tip = Amount::from_credits(1).unwrap();
        // Alice pays `sponsor` directly AND `sponsor` sponsors the fee + tip (tests no clobber!).
        let req = lane_pay_req(&chain, &s_alice, &sponsor, pay_amt, fee, 0);
        let mut tx = base_consensus_tx(&chain, opcodes::OP_LANES, &req, fee);
        tx.builder_tip = Some(mk_builder_tip(builder, tip));
        let target_id = tx.try_paymaster_tx_id(&chain).unwrap();

        let sign_voucher = |payer: Address, tx_id: Hash32, max_xcr_fee: Amount| {
            let mut sp_kp = account_keypair(&s_sponsor);
            let mut v = PaymasterVoucher {
                sponsor,
                payer,
                nonce: 1,
                tx_id,
                token_id: Hash32::ZERO,
                max_token_fee: Amount::ZERO,
                max_xcr_fee,
                expiry_epoch: EpochId(100),
                sponsor_sig: Vec::new(),
            };
            let d = paymaster_voucher_digest(&chain, &v);
            v.sponsor_sig = sign_self_contained(&mut sp_kp, d.as_bytes());
            v
        };

        // 1. Wrong voucher.tx_id rejected.
        let mut bad_txid = tx.clone();
        bad_txid.paymaster_voucher = Some(sign_voucher(
            alice,
            Hash32([0x55; 32]),
            fee.checked_add(tip).unwrap(),
        ));
        assert!(matches!(
            execute_consensus_tx(&chain, &bad_txid, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // 2. Wrong voucher.payer rejected.
        let mut bad_payer = tx.clone();
        bad_payer.paymaster_voucher = Some(sign_voucher(
            builder,
            target_id,
            fee.checked_add(tip).unwrap(),
        ));
        assert!(matches!(
            execute_consensus_tx(&chain, &bad_payer, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // 3. fee + tip > voucher.max_xcr_fee rejected (prevents sponsor drain via builder_tip).
        let mut drain_tx = tx.clone();
        drain_tx.paymaster_voucher = Some(sign_voucher(alice, target_id, fee));
        assert!(matches!(
            execute_consensus_tx(&chain, &drain_tx, &state, &ctx),
            Outcome::Answer(NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            })
        ));

        // 4. Valid voucher succeeds with zero double-debit, zero clobber of sponsor's +5 XCR
        //    receipt from Alice, and exact conservation.
        let max_fee = fee.checked_add(tip).unwrap();
        tx.paymaster_voucher = Some(sign_voucher(alice, target_id, max_fee));
        let initial_sum = state.accounts[&alice].state.balance.bits()
            + state.accounts[&sponsor].state.balance.bits()
            + state.accounts[&builder].state.balance.bits();

        let Outcome::Write(ch) = execute_consensus_tx(&chain, &tx, &state, &ctx) else {
            panic!("valid sponsored tx must succeed");
        };
        let unsettled: u128 = ch
            .fees
            .iter()
            .map(|f| f.worker_reward.bits() + f.endurance_deposit.bits())
            .sum();
        for r in ch.records {
            state.apply_in_memory(r, true);
        }
        // Alice paid ONLY the 5 XCR transfer (fee was reimbursed from sponsor!).
        assert_eq!(
            state.accounts[&alice].state.balance,
            Amount::from_credits(95).unwrap()
        );
        // Sponsor received +5 XCR from Alice and paid `fee + tip` (not clobbered!).
        assert_eq!(
            state.accounts[&sponsor].state.balance,
            Amount::from_credits(105)
                .unwrap()
                .checked_sub(fee)
                .unwrap()
                .checked_sub(tip)
                .unwrap()
        );
        // Builder received +1 XCR tip.
        assert_eq!(
            state.accounts[&builder].state.balance,
            Amount::from_credits(101).unwrap()
        );
        let final_sum = state.accounts[&alice].state.balance.bits()
            + state.accounts[&sponsor].state.balance.bits()
            + state.accounts[&builder].state.balance.bits()
            + state.total_burned.bits()
            + unsettled;
        assert_eq!(final_sum, initial_sum, "exact sponsored XCR conservation");
    }

    #[test]
    fn missing_five_opcodes_match_their_requests() {
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let kp = account_keypair(&[0x77; 32]);
        let limit = Amount::from_credits(10).unwrap();
        let (_, _, sig) = sign_account_registration(&chain, &[0x77; 32], limit, Amount::ZERO);
        let reg = NodeRpcRequest::RegisterAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            grant_from_miner: Amount::ZERO,
            daily_limit: limit,
            signature: sig,
        };
        assert!(opcode_matches_request(
            opcodes::OP_ACCOUNT_REGISTRATION,
            &reg
        ));
        assert!(!opcode_matches_request(opcodes::OP_LANES, &reg));
    }
}
