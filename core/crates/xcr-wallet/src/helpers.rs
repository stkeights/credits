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

//! Small parsing helpers shared by the wallet modules.

use std::io;
use std::path::Path;

use xcr_crypto::Keypair;
use xcr_p2p::NodeRpcRequest;
use xcr_primitives::{Address, Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::{SlotRole, hex_decode_array};

/// Resolves the active post-quantum signing account for `(wallet_path, seed, role)`, honoring any
/// rotated `XCRABND1` `.accountbinding` (`SLH-DSA-256s` `0x07`, `HybridMlDsa87`, `SlhDsa`, or
/// Genesis `Hybrid65`) while strictly isolating `SlotRole::Decoy` sessions.
pub(crate) fn active_account_for_role(
    wallet_path: &Path,
    seed: &[u8; 32],
    role: SlotRole,
) -> (Address, Keypair) {
    let (addr, kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path),
        seed,
    );
    (addr, kp)
}

/// Resolves the active post-quantum signing account for a raw network `seed`, honoring any
/// registered primary wallet `.accountbinding` (and falling back cleanly to Genesis `Hybrid65`).
pub(crate) fn active_account_for_seed(seed: &[u8; 32]) -> (Address, Keypair) {
    let (addr, kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    (addr, kp)
}

/// Baseline weight-scaled fee (`12 * MIN_BASE_FEE_BITS`) covering standard single-signature
/// hybrid contract requests (`~5.5 KB` = `11` 512-byte weight units at Epoch 0).
pub(crate) const HYBRID_CONTRACT_OP_FEE_BITS: u128 = MIN_BASE_FEE_BITS * 12;

/// Computes the exact weight-scaled minimum fee (`SR-19`, `BI-H06`) for `req` at `base_fee_bits`
/// by delegating 100% to `xcr-protocol`'s canonical `xcr_state_transition::consensus_dispatch::weight_scaled_fee`.
pub(crate) fn weight_scaled_fee(base_fee_bits: u128, req: &NodeRpcRequest) -> Amount {
    xcr_state_transition::consensus_dispatch::weight_scaled_fee(req, base_fee_bits)
}

/// Builds and signs a contract `NodeRpcRequest` with a fee guaranteed to satisfy
/// `xcr_state_transition::require_weight_fee` at `base_fee_bits`.
///
/// Starts from `initial_fee`, measures the built request's canonical encoded weight, and
/// re-signs if the measured minimum exceeds the signed fee (for example on multi-signature or
/// variable-size payloads like `ExecuteLimitedKey`, `RegisterOrTransferHandle`, or large
/// `ExecuteBundle` requests).
pub(crate) fn build_weight_fee_request<E>(
    base_fee_bits: u128,
    initial_fee: Amount,
    mut build: impl FnMut(Amount) -> Result<NodeRpcRequest, E>,
) -> Result<(NodeRpcRequest, Amount), E> {
    let mut fee = initial_fee.max(Amount::from_bits(base_fee_bits));
    for _ in 0..3 {
        let req = build(fee)?;
        let needed = weight_scaled_fee(base_fee_bits, &req);
        if fee >= needed {
            return Ok((req, fee));
        }
        fee = needed;
    }
    let req = build(fee)?;
    Ok((req, fee))
}

pub(crate) fn decode_hex32_cli(s: &str) -> Option<[u8; 32]> {
    hex_decode_array::<32>(s.trim())
}

pub(crate) fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

pub(crate) fn csv_items(csv: &str) -> impl Iterator<Item = &str> {
    csv.split(',').map(str::trim).filter(|s| !s.is_empty())
}

pub(crate) fn decode_hex33_cli(s: &str) -> Option<[u8; 33]> {
    hex_decode_array::<33>(s.trim())
}
