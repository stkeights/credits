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

//! Consensus-sealed P2P atomic swap offer book (`PostSwapOffer`).
//!
//! Long-horizon anti-spam, consensus determinism & monetary-alignment guarantees:
//! 1. **100% Consensus-State Determinism:** Every accept/reject and fee-debit decision reads
//!    strictly from `ledger` (`PersistentLedger` / `LedgerState`), `req`, `rules`, and seal time
//!    `now_unix` — never from the node-local ephemeral `swap_offers` cache — so restarted,
//!    snapshot-synced, and long-running validators always reach the exact same `state_merkle_root`.
//! 2. **No zero-fee state writes:** Every newly published [`AtomicSwapOffer`] pays
//!    `MIN_BASE_FEE_BITS` from the maker's Account, routed through [`crate::charge_split`]
//!    (permanent burn + validator / Security Endurance Pool share).
//! 3. **Proof-of-funds backing:** Unless the maker already locked at least `offer.xcr_amount` into
//!    open, unexpired `StoredHtlc`s on `ledger` under `offer.hashlock`, the maker's Account must
//!    hold `>= offer.xcr_amount + fee`.
//! 4. **Bounded TTL & expiry-first cache hygiene:** Offers past [`MAX_SWAP_OFFER_TTL_SECS`] (7 days)
//!    are rejected, expired cache entries are pruned first, and if the local cache reaches
//!    [`MAX_OPEN_SWAP_OFFERS`], the soonest-expiring cached entry is rotated out locally.

use super::*;
use xcr_primitives::{ChainDomain, MIN_BASE_FEE_BITS};
use xcr_wal_store::WalRecord;

/// Maximum simultaneous live (unexpired) swap offers retained in a node's local offer cache.
pub const MAX_OPEN_SWAP_OFFERS: usize = 1_024;

/// Longest lifetime (`expiry_unix - now_unix`) a posted swap offer may claim (`7 days`),
/// preventing multi-year slot squatting for a single base fee.
pub const MAX_SWAP_OFFER_TTL_SECS: u64 = 7 * 86_400;

/// Total XCR currently locked by `maker` in open, unexpired `StoredHtlc`s matching `hashlock`.
fn active_htlc_locked_amount(
    ledger: &PersistentLedger,
    maker: &xcr_primitives::Address,
    hashlock: &Hash32,
    now_unix: u64,
) -> Amount {
    ledger
        .htlcs
        .values()
        .filter(|htlc| {
            htlc.status == 0
                && htlc.sender == *maker
                && htlc.hashlock == *hashlock
                && htlc.expiry_unix > now_unix
        })
        .fold(Amount::ZERO, |acc, htlc| acc.saturating_add(htlc.amount))
}

pub(super) fn handle_post_swap_offer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    swap_offers: &mut BTreeMap<Hash32, (u64, Vec<u8>)>,
    unsettled_fee_bits: &mut i64,
    rules: &ProtocolRules,
    ctx: &HandlerCtx,
) -> io::Result<(NodeRpcResponse, bool)> {
    let HandlerCtx { now_unix } = *ctx;
    let NodeRpcRequest::PostSwapOffer { offer_bytes } = req else {
        unreachable!("dispatched by request type")
    };

    let Some(offer) = AtomicSwapOffer::from_bytes_in(&**ledger, chain, offer_bytes) else {
        return Ok((
            reject(ledger, Hash32::ZERO, "invalid signed AtomicSwapOffer"),
            false,
        ));
    };

    let req_ctx = xcr_state_transition::Ctx::new(rules, now_unix);
    if req_ctx.hybrid_accounts_only && !offer.maker_pubkey.scheme.is_quantum_safe_account() {
        return Ok((
            reject(
                ledger,
                offer.offer_id,
                "this network requires hybrid post-quantum accounts",
            ),
            false,
        ));
    }

    if chain.chain_id == xcr_consensus::NetworkProfile::Mainnet.chain_id()
        && !xcr_contracts::atomic_swap_offers::swap_offer_open_on_mainnet(&offer.counter_asset)
    {
        return Ok((
            reject(
                ledger,
                offer.offer_id,
                xcr_contracts::atomic_swap_offers::EVM_SWAPS_CLOSED_ON_MAINNET,
            ),
            false,
        ));
    }

    if offer.expiry_unix <= now_unix {
        return Ok((
            reject(ledger, offer.offer_id, "swap offer expiry is in the past"),
            false,
        ));
    }
    if offer.expiry_unix > now_unix.saturating_add(MAX_SWAP_OFFER_TTL_SECS) {
        return Ok((
            reject(
                ledger,
                offer.offer_id,
                "swap offer expiry exceeds 7-day maximum window",
            ),
            false,
        ));
    }

    // Consensus replay check uses strictly `ledger.spent_nullifiers` (persisted in WAL & synced).
    if ledger.spent_nullifiers.contains(&offer.offer_id) {
        swap_offers.retain(|_, (expiry_unix, _)| *expiry_unix > now_unix);
        if swap_offers.len() < MAX_OPEN_SWAP_OFFERS {
            swap_offers
                .entry(offer.offer_id)
                .or_insert_with(|| (offer.expiry_unix, offer_bytes.clone()));
        }
        return Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: offer.offer_id,
                amount: offer.xcr_amount,
                new_state_root: ledger.state_merkle_root(),
                message: "swap offer already published".to_owned(),
            },
            false,
        ));
    }

    // Fixed `MIN_BASE_FEE_BITS` fee (never clobbered to 1 bit by `elastic_fee_rooms`, and deferred
    // during commercial surge congestion when `req_ctx.min_fee > MIN_BASE_FEE_BITS`).
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    if fee < req_ctx.min_fee {
        return Ok((
            reject(
                ledger,
                offer.offer_id,
                "swap offer fee below active congestion minimum",
            ),
            false,
        ));
    }

    let Some(maker_account) = ledger.accounts.get(&offer.maker_address) else {
        return Ok((
            reject(ledger, offer.offer_id, "maker Pocket not found"),
            false,
        ));
    };
    let cur_bal = maker_account.state.balance;

    // Require deterministic ledger proof-of-funds: whatever portion of `offer.xcr_amount` is not
    // already locked in open `StoredHtlc`s under `(maker_address, hashlock)` must sit in Account + `fee`.
    let locked_htlc =
        active_htlc_locked_amount(ledger, &offer.maker_address, &offer.hashlock, now_unix);
    let unbacked_amount = offer
        .xcr_amount
        .checked_sub(locked_htlc)
        .unwrap_or(Amount::ZERO);
    let Some(required_account_balance) = fee.checked_add(unbacked_amount) else {
        return Ok((
            reject(ledger, offer.offer_id, "maker offer amount overflow"),
            false,
        ));
    };
    if cur_bal < required_account_balance {
        return Ok((
            reject(
                ledger,
                offer.offer_id,
                "insufficient maker Pocket balance to back swap offer and fee",
            ),
            false,
        ));
    }

    let Some(new_bal) = cur_bal.checked_sub(fee) else {
        return Ok((
            reject(
                ledger,
                offer.offer_id,
                "insufficient XCR for swap offer fee",
            ),
            false,
        ));
    };

    let fs = crate::charge_split(req_ctx.legacy_supply_floor_bps, fee);
    crate::add_unsettled_fee(unsettled_fee_bits, &fs);

    ledger.append_nosync(WalRecord::UpsertHeldFundsOrBurn {
        tx_id: offer.offer_id,
        held_payment: None,
        drop_entry: None,
        auto_onboard_account: None,
        asset_supply_update: None,
        asset_updates: Vec::new(),
        account_updates: vec![(offer.maker_address, new_bal)],
        total_burned_delta: fs.burned,
    })?;
    ledger.flush_wal()?;

    // Maintain local offer cache: prune expired offers first, then rotate soonest-expiring if full.
    swap_offers.retain(|_, (expiry_unix, _)| *expiry_unix > now_unix);
    if swap_offers.len() >= MAX_OPEN_SWAP_OFFERS
        && let Some(soonest) = swap_offers
            .iter()
            .min_by_key(|(id, (exp, _))| (*exp, **id))
            .map(|(id, _)| *id)
    {
        swap_offers.remove(&soonest);
    }
    swap_offers.insert(offer.offer_id, (offer.expiry_unix, offer_bytes.clone()));

    Ok((
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id: offer.offer_id,
            amount: offer.xcr_amount,
            new_state_root: ledger.state_merkle_root(),
            message: format!(
                "published signed P2P atomic swap offer ({} <-> {} {}, fee {})",
                offer.xcr_amount.format_symbolic(),
                offer.counter_amount,
                offer.counter_asset,
                fee.format_symbolic()
            ),
        },
        true,
    ))
}
