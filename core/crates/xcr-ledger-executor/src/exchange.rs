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

//! Exchange and identity contracts: the order book, converting payments and fees paid in
//! tokens, `@name.xcr` handles, payment lanes and bundles, and deeds and endorsements.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Contract execution and indivisible WAL batch commits delegate to
//!   `xcr_state_transition::tx_driver` semantics (via `crate::contracts::execute_from_state_transition`)
//!   + `xcr_state::wal_engine::WalEngine` (`PersistentLedger::append_batch`).
//!
//! The operations themselves are sealed rules in `xcr-request-handlers` (`orders`, `token_payments`,
//! `handles`, `lanes`, `bundles`, `deeds`, `endorsements`). Advisory polls and deposit filters
//! are [`crate::polls`]. Freeing the handles of abandoned wallets at a seal stays here
//! ([`release_abandoned_handles_at_epoch`]).

use std::io;
use xcr_primitives::ChainDomain;

use xcr_consensus::{CommitRevealOrderPool, ProtocolRules};
use xcr_contracts::bundles::AtomicOpBundle;
use xcr_contracts::order_book::BatchAuctionOrder;
use xcr_crypto::PublicKey;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
#[cfg(test)]
use xcr_primitives::Amount;
use xcr_primitives::Hash32;
use xcr_wal_store::PersistentLedger;
#[cfg(test)]
use xcr_wal_store::WalRecord;

pub use xcr_state_transition::bundles::{
    atomic_bundle_nullifier, decode_atomic_bundle_payload, encode_atomic_bundle_payload,
};
pub use xcr_state_transition::orders::encode_batch_auction_order;

mod handles;

#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use xcr_contracts::{
    bundles::BundleOp, handles::registration_fee_for_handle, order_book::LimitOrder,
};
#[cfg(test)]
use xcr_primitives::{Address, MIN_BASE_FEE_BITS};

pub use handles::{HANDLE_SWEEP_EVERY_EPOCHS, release_abandoned_handles_at_epoch};

/// [`execute_exchange_rpc_with_rules`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_exchange_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
) -> io::Result<(NodeRpcResponse, bool)> {
    execute_exchange_rpc_with_rules(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
    )
}

pub fn execute_exchange_rpc_with_rules(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_exchange_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Runs an exchange or identity request at `now_unix`. Polls go to [`crate::polls`], pools and
/// onboarding go on from there, and any other sealed request is applied here before the pool.
pub fn execute_exchange_rpc_at(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if crate::polls::is_polls_request(req) {
        return crate::polls::execute_polls_rpc_at(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        );
    }
    if crate::is_pools_request(req) || crate::is_onboarding_request(req) {
        return crate::execute_pools_rpc_at(
            chain,
            req,
            ledger,
            unsettled_fee_bits,
            rules,
            now_unix,
        );
    }
    if let Some(res) = crate::contracts::execute_from_state_transition(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )? {
        return Ok(res);
    }
    crate::execute_pools_rpc_at(chain, req, ledger, unsettled_fee_bits, rules, now_unix)
}

/// Executes a bounded (`1..=8` ops, non-nested) [`AtomicOpBundle`] (`[E-07]`, `[E-04]`)
/// all-or-nothing under release-enforced bit-for-bit monetary conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_atomic_op_bundle(
    chain: &ChainDomain,
    bundle: &AtomicOpBundle,
    sender_pubkey: &PublicKey,
    signature_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::bundles::execute_atomic_op_bundle(
                chain,
                bundle,
                sender_pubkey,
                signature_bytes,
                ledger,
                &ctx,
            );
            crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Deterministically clears and settles a uniform-price epoch batch auction (`[H-07]`, `[E-07]`)
/// under release-enforced bit-for-bit monetary conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_batch_auction_clear(
    asset_id: &Hash32,
    auction_id: Hash32,
    orders: &[BatchAuctionOrder],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::orders::execute_batch_auction_clear(
                asset_id, auction_id, orders, ledger, &ctx,
            );
            crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Verifies revealed orders against `pool` at `reveal_wave` and settles the uniform-price batch
/// auction (`[E-07]`) under release-enforced bit-for-bit monetary conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_commit_reveal_batch_auction(
    pool: &mut CommitRevealOrderPool,
    reveal_wave: u64,
    asset_id: &Hash32,
    auction_id: Hash32,
    reveals: &[(Hash32, BatchAuctionOrder, [u8; 32])],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::orders::execute_commit_reveal_batch_auction(
                pool,
                reveal_wave,
                asset_id,
                auction_id,
                reveals,
                ledger,
                &ctx,
            );
            crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

#[cfg(test)]
mod handle_expiry_tests;
#[cfg(test)]
mod tests;
