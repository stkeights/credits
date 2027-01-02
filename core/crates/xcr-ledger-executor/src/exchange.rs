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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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
//! The operations themselves are sealed rules in `xcr-state-transition` (`orders`,
//! `token_payments`, `handles`, `lanes`, `bundles`, `deeds`, `endorsements`). Advisory polls and
//! deposit filters are [`crate::polls`]. Freeing the handles of abandoned wallets at a seal stays
//! here ([`release_abandoned_handles_at_epoch`]).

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
pub use xcr_state_transition::orders::{
    SignedBatchAuctionOrder, batch_auction_order_digest, encode_batch_auction_order,
};

pub use xcr_state_transition::handle_sweep::HANDLE_SWEEP_EVERY_EPOCHS;

/// Frees the handles of abandoned wallets (`LedgerState::abandoned_handles`) at the seal
/// that moves the network to `next_epoch`, at the seal's own time. Called by every node applying
/// the seal, so all free the same handles; it does nothing before the rule table turns handle
/// expiry on. Returns the names freed.
pub fn release_abandoned_handles_at_epoch(
    rules: &ProtocolRules,
    ledger: &mut PersistentLedger,
    next_epoch: u64,
    seal_time_unix: u64,
) -> io::Result<Vec<String>> {
    // `CR-17`: Promote cold-evicted handle owners BEFORE scanning `abandoned_handles_with_dust`
    // so a cold-evicted active account is NEVER mistaken for absent/abandoned and stripped!
    if ledger.has_cold_evicted_accounts()
        && rules.handle_expiry.is_on()
        && next_epoch.is_multiple_of(HANDLE_SWEEP_EVERY_EPOCHS)
    {
        let cold_owners: Vec<xcr_primitives::Address> = ledger
            .handles
            .values()
            .map(|h| h.owner)
            .filter(|owner| !ledger.accounts.contains_key(owner))
            .collect();
        ledger.promote_cold_accounts(&cold_owners)?;
    }
    let sweep = xcr_state_transition::handle_sweep::build_abandoned_handle_release_records(
        rules,
        ledger,
        next_epoch,
        seal_time_unix,
    );
    ledger.append_batch(sweep.records)?;
    Ok(sweep.freed_names)
}

#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use xcr_contracts::{
    bundles::BundleOp, handles::registration_fee_for_handle, order_book::LimitOrder,
};
#[cfg(test)]
use xcr_primitives::{Address, MIN_BASE_FEE_BITS};

/// [`execute_exchange_rpc_at`] under the local devnet's genesis rules, for tests.
#[cfg(test)]
pub fn execute_exchange_rpc(
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    execute_exchange_rpc_at(
        &crate::test_chain(),
        req,
        ledger,
        unsettled_fee_bits,
        &crate::test_genesis_rules(),
        now_unix,
    )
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
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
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
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Deterministically verifies cryptographically signed orders and settles a uniform-price epoch
/// batch auction (`RB1-CRIT-01`, `A3-HIGH-11`) under release-enforced bit-for-bit monetary
/// conservation, delegating 100% of signature/owner/fee verification and clearing to
/// [`xcr_state_transition::orders::execute_signed_batch_auction_clear`].
#[allow(clippy::too_many_arguments)]
pub fn execute_signed_batch_auction_clear(
    chain: &ChainDomain,
    asset_id: &Hash32,
    auction_id: Hash32,
    signed_orders: &[SignedBatchAuctionOrder],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::orders::execute_signed_batch_auction_clear(
                chain,
                asset_id,
                auction_id,
                signed_orders,
                ledger,
                &ctx,
            );
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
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
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

#[cfg(test)]
mod handle_expiry_tests;
#[cfg(test)]
mod tests;
