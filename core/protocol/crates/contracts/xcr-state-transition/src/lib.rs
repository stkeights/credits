// Frozen. A change here breaks the network.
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

//! What each contract request does to the Credits ledger (`xcr-state-transition`).
//!
//! This crate is part of the rules layer (`docs/UPGRADES.md` §10). Every node runs the same
//! contract operations, in the order and at the time the epoch's seal lists them
//! (`docs/CONSENSUS_PONC.md` §4.2.1), and must reach the same state: an operation here is a pure
//! function of the request, the ledger state and the [`Ctx`] it is given. It never reads a clock,
//! a file or a socket (`crates/xcr-contracts/tests/firewall.rs`).
//!
//! An operation returns an [`Outcome`]: either an answer that changes nothing, or the records
//! to write and the reply to give once they are written. The node writes the records to its
//! log, which applies them to the state, and fills in the new state root of the reply. A change
//! to an operation here is a network upgrade.
//!
//! Handlers do not change `AccountState::nonce`, so payment nonces never wait on a contract.

#![forbid(unsafe_code)]

pub mod account_ops;
pub mod amm_pools;
pub mod bundles;
pub mod burns;
pub mod cancellable_sends;
pub mod cheques;
pub mod cosigner_cancel;
pub mod deeds;
pub mod deposit_filter;
pub mod drops;
pub mod endorsements;
pub mod family;
pub mod free_transfers;
pub mod group_pledges;
pub mod guardian;
pub mod handles;
pub mod held_payments;
pub mod htlc;
pub mod inheritance;
pub mod key_rotation;
pub mod lanes;
pub mod metered_cheques;
pub mod milestone_pledges;
pub mod offline_allowance;
pub mod orders;
pub mod partition_heal;
pub mod paychan;
pub mod polls;
pub mod pq_pool;
pub mod prices;
pub mod recurring_mandates;
pub mod restricted_keys;
pub mod script_vaults;
pub mod session_keys;
pub mod smart_order_router;
mod staged_ledger;
pub mod summary;
pub mod token_payments;
pub mod tokens;
pub mod vault;

mod release_probe;
pub use release_probe::release_probe;

use xcr_consensus::{
    CancelWindowRules, HandleExpiryRules, KeyRotationRules, LegacyWindowRules, ProtocolRules,
    StateHygieneRules,
};
use xcr_primitives::{Amount, ChainDomain, FeeSplit, Hash32};
use xcr_state::{LedgerState, WalRecord};
use xcr_wire_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};

/// What an operation may know besides the request and the ledger, computed once per request.
#[derive(Clone, Copy, Debug)]
pub struct Ctx {
    /// The time of the seal that lists the operation.
    pub now_unix: u64,
    /// The lowest fee a contract operation may pay.
    pub min_fee: Amount,
    /// The supply floor in force ([`ProtocolRules::legacy_supply_floor_bps`]), which decides how a fee
    /// is split when it is charged ([`charge_split`]).
    pub legacy_supply_floor_bps: u16,
    pub hybrid_accounts_only: bool,
    pub demo_fiat_mediator_enabled: bool,
    /// Advisory polls are accepted ([`ProtocolRules::polls_enabled`]).
    pub polls_enabled: bool,
    /// The cancel windows a sender may choose and the grace before a send settles
    /// ([`ProtocolRules::cancel_window`]). The longest window is also how long a change to a
    /// co-pilot in force waits.
    pub cancel_window: CancelWindowRules,
    /// Handle release and expiry ([`ProtocolRules::handle_expiry`]).
    pub handle_expiry: HandleExpiryRules,
    /// The bounds on an inheritance plan's windows ([`ProtocolRules::legacy_window`]). A
    /// network whose shortest inactivity window is 100 epochs or less (a local devnet) also
    /// allows the shortest Safety Vault timelock.
    pub legacy_window: LegacyWindowRules,
    /// A guardian may sign with a stateless hybrid key ([`ProtocolRules::stateless_guardian_keys`]).
    pub stateless_guardian_keys: bool,
    /// A full pool note tree starts a new era instead of refusing the note
    /// ([`ProtocolRules::pool_note_eras`]).
    pub pool_note_eras: bool,
    /// The most an offline allowance may lock; zero turns offline allowances off
    /// ([`ProtocolRules::max_offline_allowance_bits`]).
    pub max_offline_allowance: Amount,
    /// Shielded-pool deposits are accepted ([`ProtocolRules::shielded_pool_deposits`]; on
    /// Mainnet, after the external audit). [`pq_pool::transact`] refuses a deposit without it;
    /// spends and withdrawals are never gated.
    pub shielded_pool_deposits: bool,
    /// Key changes ([`ProtocolRules::key_rotation`]): off on every network until a signalled
    /// upgrade (`docs/KEY_ROTATION_PLAN.md`).
    pub key_rotation: KeyRotationRules,
    /// State-hygiene bonds, DEX minimum LP lock, and handle launch decay
    /// ([`ProtocolRules::state_hygiene`]).
    pub state_hygiene: StateHygieneRules,
}

impl Ctx {
    /// The context under `rules` (the rules in force at the operation's epoch) at `now_unix`.
    pub const fn new(rules: &ProtocolRules, now_unix: u64) -> Self {
        Self {
            now_unix,
            min_fee: Amount::from_bits(rules.min_base_fee_bits),
            legacy_supply_floor_bps: if rules.supply_line && rules.legacy_supply_floor_bps == 0 {
                1
            } else {
                rules.legacy_supply_floor_bps
            },
            hybrid_accounts_only: rules.hybrid_accounts_only,
            demo_fiat_mediator_enabled: rules.demo_fiat_mediator_enabled,
            polls_enabled: rules.polls_enabled,
            cancel_window: rules.cancel_window,
            handle_expiry: rules.handle_expiry,
            legacy_window: rules.legacy_window,
            stateless_guardian_keys: rules.stateless_guardian_keys,
            pool_note_eras: rules.pool_note_eras,
            max_offline_allowance: Amount::from_bits(rules.max_offline_allowance_bits),
            shielded_pool_deposits: rules.shielded_pool_deposits,
            key_rotation: rules.key_rotation,
            state_hygiene: rules.state_hygiene,
        }
    }
}

/// How a fee is split when it is charged, under the supply floor in force
/// ([`ProtocolRules::legacy_supply_floor_bps`]). Without a supply floor the record that charges it burns
/// its burned share at once ([`FeeSplit::compute`]); with one nothing burns yet and the whole fee
/// waits for the seal, which takes the burn or, below the floor, sends it to the Endurance Pool
/// ([`FeeSplit::charged_for_seal`], `docs/LONG_TERM_SUSTAINABILITY.md` #16). Every operation that
/// charges a fee splits it here, so the rule is the same on every path.
pub const fn charge_split(legacy_supply_floor_bps: u16, fee: Amount) -> FeeSplit {
    if legacy_supply_floor_bps == 0 {
        FeeSplit::compute(fee)
    } else {
        FeeSplit::charged_for_seal(fee)
    }
}

/// Computes the operation weight units of `req` (`encoded_len` bytes on the wire, `SR-19`).
///
/// - State-freeing operations (`CancelOrder`, `ReleaseHandle`, `ClosePayChannel`,
///   `ClosePayChannelSubBit`, `ReclaimPayChannel`, `CloseOfflineAllowance`, `ReclaimDrop`,
///   `RefundHtlc`, `ClaimOrReclaimHeldPayment`) always cost `1` weight unit regardless of
///   signature size so releasing ledger entries stays inexpensive during congestion.
/// - Shielded pool transactions (`PqPoolTransact`) add `8` proof-verification weight units on top
///   of their `512`-byte payload units.
/// - All other operations cost `ceil(max(encoded_len, 1) / 512)` weight units (at least `1`).
pub fn operation_weight_units(req: &NodeRpcRequest, encoded_len: usize) -> u64 {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } | NodeRpcRequest::WithAdminToken { inner, .. } => {
            operation_weight_units(inner, encoded_len)
        }
        NodeRpcRequest::CancelOrder { .. }
        | NodeRpcRequest::ReleaseHandle { .. }
        | NodeRpcRequest::ClosePayChannel { .. }
        | NodeRpcRequest::ClosePayChannelSubBit { .. }
        | NodeRpcRequest::ReclaimPayChannel { .. }
        | NodeRpcRequest::CloseOfflineAllowance { .. }
        | NodeRpcRequest::ReclaimDrop { .. }
        | NodeRpcRequest::RefundHtlc { .. }
        | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
        | NodeRpcRequest::UndoOrCancelRecurringMandate {
            is_cancel: true, ..
        } => 1,
        NodeRpcRequest::PqPoolTransact { .. } => (encoded_len.max(1) as u64)
            .div_ceil(512)
            .max(1)
            .saturating_add(8),
        _ => (encoded_len.max(1) as u64).div_ceil(512).max(1),
    }
}

/// Computes the weight-scaled minimum fee for `req` from `base_fee` and `encoded_len` (`SR-19`).
pub fn minimum_fee_for_weight(
    base_fee: Amount,
    req: &NodeRpcRequest,
    encoded_len: usize,
) -> Amount {
    Amount::from_bits(
        base_fee
            .bits()
            .saturating_mul(operation_weight_units(req, encoded_len)),
    )
}

/// What stays on record once a payment channel or script vault has been opened under `id`.
/// A closed channel and a spent vault are cleared away in time; without this the signed
/// request that opened one could be sent again to open it, and take the money, a second time,
/// and the voucher or witness that emptied it could then be sent again too.
pub fn opened_marker(id: &Hash32) -> Hash32 {
    xcr_crypto::domain_hash("XCR.CONTRACT.OPENED.V1", &[id.as_bytes()])
}

/// What an operation does.
#[derive(Debug)]
pub enum Outcome {
    /// Answer without changing the ledger.
    Answer(NodeRpcResponse),
    /// Write records, then reply.
    Write(Change),
}

/// The records an operation writes, in order, and what follows from them.
#[derive(Debug)]
pub struct Change {
    pub records: Vec<WalRecord>,
    /// The fees paid. Each is burned in part by the records; the node holds the rest
    /// ([`FeeSplit::unburned`]) until the seal pays it out.
    pub fees: Vec<FeeSplit>,
    pub reply: Reply,
}

/// The reply to an operation that wrote records.
#[derive(Debug)]
pub enum Reply {
    /// An accepted [`NodeRpcResponse::ContractReceipt`], whose state root is the one after the
    /// records were written.
    Receipt {
        contract_id: Hash32,
        amount: Amount,
        message: String,
    },
    /// A [`NodeRpcResponse::AccountInfo`] for an Account the records create, as they leave it.
    AccountInfo {
        balance: Amount,
        nonce: u64,
        daily_limit: Amount,
    },
    /// An accepted [`NodeRpcResponse::StealthClaimReceipt`], whose state root is the one after
    /// the records were written.
    StealthClaim {
        claimed_amount: Amount,
        fee_burned: Amount,
        new_account_balance: Amount,
    },
}

impl Change {
    /// A change that writes `records`, pays `fee` and replies with an accepted receipt.
    pub fn receipt(
        records: Vec<WalRecord>,
        fee: Option<FeeSplit>,
        contract_id: Hash32,
        amount: Amount,
        message: impl Into<String>,
    ) -> Outcome {
        Outcome::Write(Self {
            records,
            fees: fee.into_iter().collect(),
            reply: Reply::Receipt {
                contract_id,
                amount,
                message: message.into(),
            },
        })
    }
}

impl Reply {
    /// The reply, given the state root after the records were written.
    pub fn into_response(self, new_state_root: Hash32) -> NodeRpcResponse {
        match self {
            Self::Receipt {
                contract_id,
                amount,
                message,
            } => NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                amount,
                new_state_root,
                message,
            },
            Self::AccountInfo {
                balance,
                nonce,
                daily_limit,
            } => NodeRpcResponse::AccountInfo {
                found: true,
                balance,
                nonce,
                daily_limit,
            },
            Self::StealthClaim {
                claimed_amount,
                fee_burned,
                new_account_balance,
            } => NodeRpcResponse::StealthClaimReceipt {
                accepted: true,
                claimed_amount,
                fee_burned,
                new_account_balance,
                new_state_root,
                message: "stealth output claimed into Pocket".to_owned(),
            },
        }
    }
}

/// A refused operation: a receipt that is not accepted, with the current state root.
pub fn reject(state: &LedgerState, id: Hash32, msg: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: state.state_merkle_root(),
        message: format!("rejected: {msg}"),
    })
}

/// An accepted receipt that changes nothing (a repeated request), with the current state root.
pub fn unchanged(state: &LedgerState, id: Hash32, amount: Amount, msg: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id: id,
        amount,
        new_state_root: state.state_merkle_root(),
        message: msg.to_owned(),
    })
}

/// A repeated request that some operations refuse as already done: a receipt that is not
/// accepted, with the current state root and `msg` as it is (no `rejected:` prefix).
pub fn already_done(state: &LedgerState, id: Hash32, amount: Amount, msg: &str) -> Outcome {
    Outcome::Answer(NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount,
        new_state_root: state.state_merkle_root(),
        message: msg.to_owned(),
    })
}

/// What `req` does to `state`, or `None` for a request this crate does not handle yet (the
/// node then runs its own handler).
pub fn execute(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    state: &LedgerState,
    ctx: &Ctx,
) -> Option<Outcome> {
    Some(match req {
        NodeRpcRequest::LockHtlc { .. } => htlc::lock(chain, req, state, ctx),
        NodeRpcRequest::ClaimHtlc { .. } => htlc::claim(req, state, ctx),
        NodeRpcRequest::RefundHtlc { .. } => htlc::refund(req, state, ctx),
        NodeRpcRequest::GetHtlcs | NodeRpcRequest::GetHtlcById { .. } => htlc::list(req, state),
        NodeRpcRequest::LockScriptVault { .. } => script_vaults::lock(chain, req, state, ctx),
        NodeRpcRequest::SpendScriptVault { .. } => script_vaults::spend(chain, req, state, ctx),
        NodeRpcRequest::RegisterGuardianKey(_) | NodeRpcRequest::GetGuardianKey { .. } => {
            guardian::execute(chain, req, state, ctx)
        }
        NodeRpcRequest::AdjustLimitedKey(_) | NodeRpcRequest::GetFamilyAccount { .. } => {
            family::execute(chain, req, state, ctx)
        }
        NodeRpcRequest::FreeDailyTransfer { .. } => {
            free_transfers::transfer(chain, req, state, ctx)
        }
        NodeRpcRequest::PoolLiquidity { .. } => amm_pools::pool_liquidity(chain, req, state, ctx),
        NodeRpcRequest::CreateHeldPayment { .. } => held_payments::create(chain, req, state, ctx),
        NodeRpcRequest::ClaimOrReclaimHeldPayment { .. } => {
            held_payments::claim_or_reclaim(chain, req, state, ctx)
        }
        NodeRpcRequest::CreateDrop { .. } => drops::create(chain, req, state, ctx),
        NodeRpcRequest::ClaimDrop { .. } => drops::claim(chain, req, state, ctx),
        NodeRpcRequest::ReclaimDrop { .. } => drops::reclaim(chain, req, state, ctx),
        NodeRpcRequest::GetPoolsAndPrices => prices::pools_and_prices(req, state),
        NodeRpcRequest::SubmitPriceReport { .. } => prices::submit_report(chain, req, state, ctx),
        NodeRpcRequest::LocalCurrencyPayment { .. } => {
            prices::local_currency_payment(chain, req, state, ctx)
        }
        NodeRpcRequest::BestPriceSwap { .. } => smart_order_router::swap(chain, req, state, ctx),
        NodeRpcRequest::BindOrUseRestrictedKey { .. } => {
            restricted_keys::bind_or_use(chain, req, state, ctx)
        }
        NodeRpcRequest::BindTradeKey { .. } => {
            restricted_keys::bind_trade_key(chain, req, state, ctx)
        }
        NodeRpcRequest::GetRestrictedKey { owner, delegate } => Outcome::Answer(
            restricted_keys::key_info(state, owner, delegate, ctx.now_unix),
        ),
        NodeRpcRequest::BurnWithReceipt { .. } => burns::burn_with_receipt(chain, req, state, ctx),
        NodeRpcRequest::RegisterCopilot { .. } => cosigner_cancel::register(chain, req, state, ctx),
        NodeRpcRequest::CopilotCancelSend { .. } => cosigner_cancel::cancel(chain, req, state, ctx),
        NodeRpcRequest::CreateCancellableSend { .. } => {
            cancellable_sends::create(chain, req, state, ctx)
        }
        NodeRpcRequest::CancelCancellableSend { .. } => {
            cancellable_sends::cancel(chain, req, state, ctx)
        }
        NodeRpcRequest::ExecuteLimitedKey { .. } => session_keys::execute(chain, req, state, ctx),
        NodeRpcRequest::OpenPayChannel { .. } => paychan::open(chain, req, state, ctx),
        NodeRpcRequest::ClosePayChannel { .. } => paychan::close(chain, req, state, ctx),
        NodeRpcRequest::ClosePayChannelSubBit { .. } => {
            paychan::close_sub_bit(chain, req, state, ctx)
        }
        NodeRpcRequest::ReclaimPayChannel { .. } => paychan::reclaim(chain, req, state, ctx),
        NodeRpcRequest::GetPayChannels => paychan::list(state),
        NodeRpcRequest::CreateGroupPledge { .. } => group_pledges::create(chain, req, state, ctx),
        // A milestone pledge takes the plain pledge's join and finalize requests too.
        NodeRpcRequest::JoinGroupPledge {
            group_pledge_id, ..
        } => {
            if state.milestone_pledges.contains_key(group_pledge_id) {
                milestone_pledges::join(chain, req, state, ctx)
            } else {
                group_pledges::join(chain, req, state, ctx)
            }
        }
        NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } => {
            if state.milestone_pledges.contains_key(group_pledge_id) {
                milestone_pledges::finalize(req, state)
            } else {
                group_pledges::finalize(req, state, ctx)
            }
        }
        NodeRpcRequest::CreateMilestonePledge { .. } => {
            milestone_pledges::create(chain, req, state, ctx)
        }
        NodeRpcRequest::VetoGroupPledge { .. } => milestone_pledges::veto(chain, req, state, ctx),
        NodeRpcRequest::GetMilestonePledge { .. } => milestone_pledges::status(req, state),
        NodeRpcRequest::ListMilestonePledges { .. } => milestone_pledges::list(req, state),
        NodeRpcRequest::CashOrCancelCheck { .. } => cheques::cash_or_cancel(chain, req, state, ctx),
        NodeRpcRequest::CashOrCancelMeteredCheck { .. } => {
            metered_cheques::cash_or_cancel(chain, req, state, ctx)
        }
        NodeRpcRequest::GetCheckStatus { .. } => cheques::status(req, state),
        NodeRpcRequest::GetSupplyAndContractsSummary => summary::supply_and_contracts(state),
        NodeRpcRequest::OpenOfflineAllowance { .. } => {
            offline_allowance::open(chain, req, state, ctx)
        }
        NodeRpcRequest::ClaimOfflinePayment { .. } => {
            offline_allowance::claim(chain, req, state, ctx)
        }
        NodeRpcRequest::CloseOfflineAllowance { .. } => offline_allowance::close(req, state, ctx),
        NodeRpcRequest::IssueToken { .. } => tokens::issue(chain, req, state, ctx),
        NodeRpcRequest::SendToken { .. } => tokens::send(chain, req, state, ctx),
        NodeRpcRequest::GetTokenBalances { .. } => tokens::balances(req, state),
        NodeRpcRequest::PlaceOrder { .. } => orders::place(chain, req, state, ctx),
        NodeRpcRequest::CancelOrder { .. } => orders::cancel_with_ctx(chain, req, state, ctx),
        NodeRpcRequest::GetOrderBook { .. } => orders::book(req, state),
        NodeRpcRequest::ConvertingPayment { .. } => {
            token_payments::converting_payment(chain, req, state, ctx)
        }
        NodeRpcRequest::TokenFeeTransfer { .. } => {
            token_payments::token_fee_transfer(chain, req, state, ctx)
        }
        NodeRpcRequest::ParallelLanePay { .. } | NodeRpcRequest::ParallelLanePayV2 { .. } => {
            lanes::lane_pay(chain, req, state, ctx)
        }
        NodeRpcRequest::LaneAdvance { .. } => lanes::lane_advance(chain, req, state, ctx),
        NodeRpcRequest::ExecuteBundle { .. } => bundles::bundle(chain, req, state, ctx),
        NodeRpcRequest::RegisterOrTransferHandle { .. } => {
            handles::register_or_transfer(chain, req, state, ctx)
        }
        NodeRpcRequest::ReleaseHandle { .. } => handles::release(chain, req, state, ctx),
        NodeRpcRequest::ResolveHandle { .. } => handles::resolve(req, state),
        NodeRpcRequest::GetDeedsAndEndorsements { .. } => deeds::list(req, state),
        NodeRpcRequest::LookupDeedOrEndorsement { .. } => deeds::lookup(req, state),
        NodeRpcRequest::IssueOrTransferDeed { .. } => {
            deeds::issue_or_transfer_deed(chain, req, state, ctx)
        }
        NodeRpcRequest::IssueOrRevokeEndorsement { .. } => {
            endorsements::issue_or_revoke_endorsement(chain, req, state, ctx)
        }
        NodeRpcRequest::PollAction { .. } => polls::action(chain, req, state, ctx),
        NodeRpcRequest::GetPollSummary => polls::summary(req, state),
        NodeRpcRequest::SetDepositFilter { .. } => deposit_filter::set(chain, req, state),
        NodeRpcRequest::GetDepositFilter { .. } => deposit_filter::get(req, state),
        NodeRpcRequest::CreateRecurringMandate { .. } => {
            recurring_mandates::create(chain, req, state, ctx)
        }
        NodeRpcRequest::PullRecurringMandate { .. } => {
            recurring_mandates::pull(chain, req, state, ctx)
        }
        NodeRpcRequest::UndoOrCancelRecurringMandate { .. } => {
            recurring_mandates::undo_or_cancel(chain, req, state, ctx)
        }
        NodeRpcRequest::GetRecurringMandates { .. } => recurring_mandates::list(req, state, ctx),
        _ => return None,
    })
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "renamed to `smart_order_router`")]
pub mod best_price_swap {
    pub use super::smart_order_router::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "renamed to `cosigner_cancel`")]
pub mod cancel_copilot {
    pub use super::cosigner_cancel::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "renamed to `cheques`")]
pub mod checks {
    pub use super::cheques::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "renamed to `inheritance`")]
pub mod legacy_policy {
    pub use super::inheritance::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "renamed to `session_keys`")]
pub mod limited_keys {
    pub use super::session_keys::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "renamed to `amm_pools`")]
pub mod liquidity_pools {
    pub use super::amm_pools::*;
}

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(since = "0.5.8", note = "renamed to `metered_cheques`")]
pub mod metered_checks {
    pub use super::metered_cheques::*;
}

#[cfg(test)]
mod account_ops_tests;
#[cfg(test)]
mod amm_pools_tests;
#[cfg(test)]
mod bundles_tests;
#[cfg(test)]
mod burns_tests;
#[cfg(test)]
mod cancellable_sends_tests;
#[cfg(test)]
mod cheques_tests;
#[cfg(test)]
mod cosigner_cancel_tests;
#[cfg(test)]
mod deeds_tests;
#[cfg(test)]
mod drops_tests;
#[cfg(test)]
mod endorsements_tests;
#[cfg(test)]
mod family_tests;
#[cfg(test)]
mod free_transfers_tests;
#[cfg(test)]
mod group_pledges_tests;
#[cfg(test)]
mod guardian_tests;
#[cfg(test)]
mod handles_tests;
#[cfg(test)]
mod held_payments_tests;
#[cfg(test)]
mod htlc_tests;
#[cfg(test)]
mod inheritance_tests;
#[cfg(test)]
mod lanes_tests;
#[cfg(test)]
mod metered_cheques_tests;
#[cfg(test)]
mod milestone_pledges_tests;
#[cfg(test)]
mod offline_allowance_tests;
#[cfg(test)]
mod orders_tests;
#[cfg(test)]
mod paychan_tests;
#[cfg(test)]
mod polls_tests;
#[cfg(test)]
mod pq_pool_tests;
#[cfg(test)]
mod prices_tests;
#[cfg(test)]
mod recurring_mandates_tests;
#[cfg(test)]
mod restricted_keys_tests;
#[cfg(test)]
mod script_vaults_tests;
#[cfg(test)]
mod session_keys_tests;
#[cfg(test)]
mod smart_order_router_tests;
#[cfg(test)]
mod tokens_tests;
#[cfg(test)]
mod vault_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::Address;

    fn dummy_pk() -> PublicKey {
        PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::ZERO,
        }
    }

    #[test]
    fn minimum_fee_for_weight_discounts_state_freeing_ops_and_weights_pool_proofs() {
        let base = Amount::from_bits(10);
        let addr = Address::from_bytes([0x11; 32]);
        let pk = dummy_pk();

        // State-freeing operations always weigh 1 unit even with large hybrid signatures.
        let freeing = [
            NodeRpcRequest::CancelOrder {
                order_id: Hash32::ZERO,
                maker: addr,
                maker_pubkey: pk,
                signature_bytes: vec![0u8; 5_359],
            },
            NodeRpcRequest::ReleaseHandle {
                tx_id: Hash32::ZERO,
                normalized_name: "alice".to_owned(),
                owner: addr,
                owner_pubkey: pk,
                fee: base,
                salt: [0u8; 16],
                signature_bytes: vec![0u8; 5_359],
            },
            NodeRpcRequest::ClosePayChannel {
                channel_id: Hash32::ZERO,
                cumulative_amount: Amount::ZERO,
                voucher_signature_bytes: vec![0u8; 5_359],
            },
            NodeRpcRequest::ClosePayChannelSubBit {
                channel_id: Hash32::ZERO,
                cumulative_pico_xcr_le: [0u8; 16],
                voucher_sig: vec![0u8; 5_359],
            },
            NodeRpcRequest::ReclaimPayChannel {
                channel_id: Hash32::ZERO,
                signature_bytes: vec![0u8; 5_359],
            },
            NodeRpcRequest::CloseOfflineAllowance {
                allowance_id: Hash32::ZERO,
            },
            NodeRpcRequest::ReclaimDrop {
                drop_id: Hash32::ZERO,
                creator: addr,
                creator_pubkey: pk,
                signature_bytes: vec![0u8; 5_359],
            },
            NodeRpcRequest::RefundHtlc {
                escrow_id: Hash32::ZERO,
            },
            NodeRpcRequest::ClaimOrReclaimHeldPayment {
                claim_id: Hash32::ZERO,
                actor: addr,
                actor_pubkey: pk,
                signature_bytes: vec![0u8; 5_359],
            },
            NodeRpcRequest::UndoOrCancelRecurringMandate {
                tx_id: Hash32::ZERO,
                mandate_id: Hash32::ZERO,
                is_cancel: true,
                payer: addr,
                payer_pubkey: pk,
                fee: base,
                salt: [0u8; 16],
                signature_bytes: vec![0u8; 5_359],
            },
        ];
        for req in &freeing {
            assert_eq!(operation_weight_units(req, 6_000), 1);
            assert_eq!(minimum_fee_for_weight(base, req, 6_000), base);
        }

        // Standard operations scale at 1 unit per 512 encoded bytes (minimum 1).
        let place = NodeRpcRequest::PlaceOrder {
            order_id: Hash32::ZERO,
            maker: addr,
            maker_pubkey: pk,
            asset_id: Hash32::ZERO,
            is_sell_asset: true,
            asset_units: 10,
            price_bits_per_unit: 100,
            immediate_or_cancel: false,
            fee: base,
            salt: [0u8; 16],
            signature_bytes: Vec::new(),
        };
        assert_eq!(operation_weight_units(&place, 0), 1);
        assert_eq!(operation_weight_units(&place, 512), 1);
        assert_eq!(operation_weight_units(&place, 513), 2);
        assert_eq!(operation_weight_units(&place, 5_360), 11);
        assert_eq!(
            minimum_fee_for_weight(base, &place, 5_360),
            Amount::from_bits(110)
        );

        // Shielded pool transactions add +8 proof-verification weight units on top of byte units.
        let pool_tx = NodeRpcRequest::PqPoolTransact {
            tx_bytes: vec![0u8; 4_096],
        };
        assert_eq!(operation_weight_units(&pool_tx, 4_096), 8 + 8);
        assert_eq!(
            minimum_fee_for_weight(base, &pool_tx, 4_096),
            Amount::from_bits(160)
        );

        // Cookie-wrapped requests inherit their inner operation weight.
        let wrapped_cancel = NodeRpcRequest::WithCookie {
            cookie: [7u8; 8],
            inner: Box::new(freeing[0].clone()),
        };
        assert_eq!(operation_weight_units(&wrapped_cancel, 6_008), 1);
    }
}
