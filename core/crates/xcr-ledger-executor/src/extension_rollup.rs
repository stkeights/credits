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

//! Hard-turnstile extension-rollup execution (`S-05`), delegating pure rules to
//! `xcr_state_transition::extension_rollup` under release-enforced monetary conservation.

use std::io;

use xcr_consensus::ProtocolRules;
use xcr_contracts::extension_rollup::{ExtensionBatchSubmission, ExtensionRegistryEntry};
use xcr_crypto::PublicKey;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Amount, ChainDomain};
use xcr_wal_store::PersistentLedger;

pub use xcr_state_transition::extension_rollup::{
    MAX_EXTENSION_BATCH_WITHDRAWALS, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
    PROOF_SUITE_RECURSIVE_STARK, extension_batch_weight_min_fee, is_supported_proof_suite,
    register_extension_digest, verify_extension_stark_proof,
};

/// Registers a new extension rollup via `xcr_state_transition::extension_rollup::register_extension`
/// under release-enforced monetary conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_register_extension(
    chain: &ChainDomain,
    entry: ExtensionRegistryEntry,
    owner_pubkey: &PublicKey,
    signature_bytes: &[u8],
    fee: Amount,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::extension_rollup::register_extension(
                chain,
                entry,
                owner_pubkey,
                signature_bytes,
                fee,
                ledger,
                &ctx,
            );
            crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Validates and applies an extension-rollup batch submission via
/// `xcr_state_transition::extension_rollup::submit_extension_batch` under release-enforced
/// monetary conservation.
pub fn execute_submit_extension_batch(
    chain: &ChainDomain,
    submission: &ExtensionBatchSubmission,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |ledger, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = xcr_state_transition::extension_rollup::submit_extension_batch(
                chain, submission, ledger, &ctx,
            );
            crate::contracts::write_outcome(ledger, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}
