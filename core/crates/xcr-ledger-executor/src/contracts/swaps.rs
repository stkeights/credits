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

//! Consensus-sealed P2P atomic swap offer book (`PostSwapOffer`, `GetSwapOffers`, and offer
//! create / accept / cancel).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Atomic swap offer validation, escrow, acceptance, cancellation, and
//!   listing delegate directly to `xcr_state_transition::atomic_swap_offers` in `xcr-protocol`.

use std::collections::BTreeMap;
use std::io;

use xcr_consensus::ProtocolRules;
use xcr_contracts::atomic_swap_offers::AtomicSwapOffer;
use xcr_crypto::PublicKey;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_wal_store::PersistentLedger;

pub use xcr_state_transition::atomic_swap_offers::{
    MAX_ACTIVE_SWAP_OFFERS, MAX_SWAP_OFFERS_PER_RESPONSE, swap_accept_digest, swap_cancel_digest,
    swap_htlc_escrow_id,
};

/// Executes a `NodeRpcRequest::PostSwapOffer` via `xcr_state_transition::atomic_swap_offers::post`
/// under release-enforced monetary conservation.
pub fn execute_post_swap_offer(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    crate::contracts::execute_contract_op_conserving(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )
}

/// Validates, escrows, and persists a signed [`AtomicSwapOffer`] via
/// `xcr_state_transition::atomic_swap_offers::create` under release-enforced monetary conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_create_swap_offer(
    chain: &ChainDomain,
    offer: &AtomicSwapOffer,
    fee: Amount,
    board: &mut BTreeMap<Hash32, AtomicSwapOffer>,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let mut staged_board = board.clone();
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::atomic_swap_offers::create(
                chain,
                offer,
                fee,
                &mut staged_board,
                ledger,
                &ctx,
            );
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    if mutated && !ledger.engine().has_open_stage() {
        *board = staged_board;
    }
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Accepts an active swap offer via `xcr_state_transition::atomic_swap_offers::accept` under
/// release-enforced monetary conservation, transitioning escrowed XCR into a `StoredHtlc`.
#[allow(clippy::too_many_arguments)]
pub fn execute_accept_swap_offer(
    chain: &ChainDomain,
    offer_id: &Hash32,
    taker: &Address,
    taker_pubkey: &PublicKey,
    fee: Amount,
    signature_bytes: &[u8],
    board: &mut BTreeMap<Hash32, AtomicSwapOffer>,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let mut staged_board = board.clone();
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::atomic_swap_offers::accept(
                chain,
                offer_id,
                taker,
                taker_pubkey,
                fee,
                signature_bytes,
                &mut staged_board,
                ledger,
                &ctx,
            );
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    if mutated && !ledger.engine().has_open_stage() {
        *board = staged_board;
    }
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Cancels an active swap offer via `xcr_state_transition::atomic_swap_offers::cancel` under
/// release-enforced monetary conservation, refunding the maker's escrowed XCR minus fee.
#[allow(clippy::too_many_arguments)]
pub fn execute_cancel_swap_offer(
    chain: &ChainDomain,
    offer_id: &Hash32,
    maker: &Address,
    maker_pubkey: &PublicKey,
    fee: Amount,
    signature_bytes: &[u8],
    board: &mut BTreeMap<Hash32, AtomicSwapOffer>,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let mut staged_board = board.clone();
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::atomic_swap_offers::cancel(
                chain,
                offer_id,
                maker,
                maker_pubkey,
                fee,
                signature_bytes,
                &mut staged_board,
                ledger,
                &ctx,
            );
            crate::contracts::commit_outcome_into_wal(ledger, unsettled_fee_bits, outcome)
        })?;
    if mutated && !ledger.engine().has_open_stage() {
        *board = staged_board;
    }
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Executes [`NodeRpcRequest::AcceptSwapOffer`] directly against canonical on-chain
/// `ledger.swap_offers` (`C-18`) under release-enforced bit-for-bit monetary conservation.
pub fn execute_accept_swap_offer_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    crate::contracts::execute_contract_op_conserving(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )
}

/// Executes [`NodeRpcRequest::CancelSwapOffer`] directly against canonical on-chain
/// `ledger.swap_offers` (`C-18`) under release-enforced bit-for-bit monetary conservation.
pub fn execute_cancel_swap_offer_rpc(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    crate::contracts::execute_contract_op_conserving(
        chain,
        req,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )
}

/// Deterministically sweeps up to `MAX_SWEEP_ITEMS_PER_SEAL` expired escrowed swap offers at
/// `now_unix` (`C-18`), refunding makers atomically under bit-for-bit conservation and returning
/// the number of WAL records applied.
pub fn sweep_expired_swap_offers(
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    now_unix: u64,
) -> io::Result<usize> {
    // `CR-17`: Promote cold-evicted makers of expired swap offers BEFORE `sweep_expired_swap_offers`
    // checks `ledger.accounts`.
    if ledger.has_cold_evicted_accounts() {
        let cold_makers: Vec<xcr_primitives::Address> = ledger
            .swap_offers
            .values()
            .filter(|o| {
                o.expiry_unix <= now_unix && !ledger.accounts.contains_key(&o.maker_address)
            })
            .map(|o| o.maker_address)
            .collect();
        ledger.promote_cold_accounts(&cold_makers)?;
    }
    crate::conserving(ledger, unsettled_fee_bits, |ledger, _fees| {
        let records =
            xcr_state_transition::atomic_swap_offers::sweep_expired_swap_offers(ledger, now_unix);
        let count = records.len();
        if count > 0 {
            ledger.append_batch(records)?;
        }
        Ok(count)
    })
}
