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

//! Automated market-maker liquidity pools (`PoolLiquidity`, `BestPriceSwap`, `GetPoolsAndPrices`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: AMM execution and indivisible WAL batch commits delegate to
//!   `xcr_state_transition::tx_driver` semantics (via `crate::contracts::execute_from_state_transition`)
//!   + `xcr_state::wal_engine::WalEngine` (`PersistentLedger::append_batch`).
//!
//! Reference-price reports and local-currency payments live in [`crate::oracle_feeds`].
//! The sealed rules live in `xcr_state_transition::amm_pools` and
//! `xcr_state_transition::smart_order_router`.

#[cfg(test)]
use std::collections::BTreeMap;
use std::io;
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};
use xcr_consensus::ProtocolRules;
use xcr_crypto::PublicKey;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_wal_store::PersistentLedger;

pub use xcr_contracts::amm_pools::PoolCurve;
pub use xcr_state_transition::amm_pools::stableswap_swap_digest;

#[cfg(test)]
use crate::{execute_pools_rpc, execute_pools_rpc_at};
#[cfg(test)]
use xcr_contracts::restricted_keys::{
    KEY_ROLE_POLL_ONLY, KEY_ROLE_TRADE_ONLY, TradeKeyBand, TradeKeyUsage,
};
#[cfg(test)]
use xcr_primitives::{AccountState, MIN_BASE_FEE_BITS};
#[cfg(test)]
use xcr_wal_store::WalRecord;

/// Whether `req` is an AMM liquidity-pool or best-price swap request.
pub fn is_amm_pool_request(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::PoolLiquidity { .. }
            | NodeRpcRequest::BestPriceSwap { .. }
            | NodeRpcRequest::GetPoolsAndPrices
    )
}

/// Runs an AMM pool or best-price swap request at `now_unix`, returning `None` if `req` is
/// another kind.
pub fn execute_amm_pools_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<Option<(NodeRpcResponse, bool)>> {
    if !is_amm_pool_request(req) {
        return Ok(None);
    }
    crate::contracts::execute_from_state_transition(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )
}

/// Runs a [`NodeRpcRequest::PoolLiquidity`] targeting an explicit [`PoolCurve`]
/// (`PoolCurve::ConstantProduct` or `PoolCurve::StableSwap { amp }`, `[E-07]`) under
/// release-enforced bit-for-bit monetary conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_pool_liquidity_with_curve(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    curve: PoolCurve,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if curve == PoolCurve::ConstantProduct && matches!(req, NodeRpcRequest::PoolLiquidity { .. }) {
        return crate::contracts::execute_contract_op_conserving(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        );
    }
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::amm_pools::pool_liquidity_with_curve(
                chain, req, curve, ledger, &ctx,
            );
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Executes a signed swap directly against a [`PoolCurve::StableSwap`] pool (`[E-07]`) under
/// release-enforced bit-for-bit monetary conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_swap_stableswap(
    chain: &ChainDomain,
    tx_id: Hash32,
    trader: &Address,
    trader_pubkey: &PublicKey,
    pool_key: &Hash32,
    is_buy_asset: bool,
    amount_in: u128,
    min_out: u128,
    fee: Amount,
    salt: &[u8; 16],
    signature_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::amm_pools::swap_stableswap(
                chain,
                tx_id,
                trader,
                trader_pubkey,
                pool_key,
                is_buy_asset,
                amount_in,
                min_out,
                fee,
                salt,
                signature_bytes,
                ledger,
                &ctx,
            );
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Oracle price-feed reports and local-currency payments (`SubmitPriceReport`,
/// `LocalCurrencyPayment`).
pub mod oracle_feeds {
    use std::io;
    use xcr_consensus::ProtocolRules;
    use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
    use xcr_primitives::ChainDomain;
    use xcr_wal_store::PersistentLedger;

    /// Whether `req` is a reference-price report or local-currency payment request.
    pub fn is_oracle_feed_request(req: &NodeRpcRequest) -> bool {
        matches!(
            req,
            NodeRpcRequest::SubmitPriceReport { .. } | NodeRpcRequest::LocalCurrencyPayment { .. }
        )
    }

    /// Runs a reference-price or local-currency payment request at `now_unix`, returning `None` if
    /// `req` is another kind.
    pub fn execute_oracle_feeds_rpc_at(
        chain: &ChainDomain,
        req: &NodeRpcRequest,
        ledger: &mut PersistentLedger,
        unsettled_fee_bits: &mut i128,
        rules: &ProtocolRules,
        now_unix: u64,
    ) -> io::Result<Option<(NodeRpcResponse, bool)>> {
        if !is_oracle_feed_request(req) {
            return Ok(None);
        }
        crate::contracts::execute_from_state_transition(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        )
    }
}

/// Multidimensional fee market & exact locked state-bond execution (`[C-01]`), delegating pure
/// quoting and `WalRecord::SetStateBondLockWithOwner` emission to
/// `xcr_state_transition::fee_market` under release-enforced bit-for-bit monetary conservation.
pub mod fee_market {
    use std::io;

    use xcr_consensus::{MultidimensionalFeeMarket, ProtocolRules, VerifyComputeClass};
    use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
    use xcr_primitives::{Address, ChainDomain};
    use xcr_wal_store::PersistentLedger;

    pub use xcr_state_transition::fee_market::{
        StateBondQuote, classify_request_state_objects, quote_request_with_fee_market,
        state_bond_adjustment_tx_id,
    };

    /// Executes `req` under `market`, atomically locking exact state-rent bonds on state creation
    /// and refunding **strictly** the originally locked bond bits recorded in
    /// `state.state_bond_locks` on deletion (`[C-01]`), enforced under release-mode bit-for-bit
    /// monetary conservation.
    ///
    /// Returns `Ok(None)` when `req` is not handled by `xcr_state_transition::execute`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_with_fee_market(
        chain: &ChainDomain,
        req: &NodeRpcRequest,
        payer: &Address,
        market: &MultidimensionalFeeMarket,
        verify_class: VerifyComputeClass,
        extra_cu: u64,
        ledger: &mut PersistentLedger,
        unsettled_fee_bits: &mut i128,
        rules: &ProtocolRules,
        now_unix: u64,
    ) -> io::Result<Option<(NodeRpcResponse, bool)>> {
        let mut out =
            crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
                let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
                let Some(outcome) = xcr_state_transition::fee_market::execute_with_fee_market(
                    chain,
                    req,
                    payer,
                    market,
                    verify_class,
                    extra_cu,
                    ledger,
                    &ctx,
                ) else {
                    return Ok(None);
                };
                crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
                    .map(Some)
            })?;
        if let Some((ref mut resp, mutated)) = out {
            crate::refresh_receipt_state_root(resp, mutated, ledger);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
