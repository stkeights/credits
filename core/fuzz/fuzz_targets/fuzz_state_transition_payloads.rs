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

#![no_main]
#![forbid(unsafe_code)]

//! Coverage-guided `libFuzzer` harness for `xcr-state-transition` payload decoders:
//! `decode_atomic_bundle_payload`, `decode_contract_op`, `decode_authenticated_extension_proof`,
//! `decode_extension_batch_payload`, `decode_escape_reg_sig_with_pop`, `PoolSpend::decode`,
//! `decode_archive_inclusion_proof`, `decode_multisig_escape_shares`, `decode_da_2d_cell_samples`,
//! `decode_emergency_exit_payload*`, and `decode_legacy_sweep_era_revival_payload`.

use libfuzzer_sys::fuzz_target;
use xcr_consensus::NetworkProfile;
use xcr_state_transition::bundles::{decode_atomic_bundle_payload, encode_atomic_bundle_payload};
use xcr_state_transition::consensus_dispatch::{
    decode_archive_inclusion_proof, decode_da_2d_cell_samples, decode_multisig_escape_shares,
    encode_archive_inclusion_proof, encode_da_2d_cell_samples, encode_multisig_escape_shares,
};
use xcr_state_transition::epoch_ordering::decode_contract_op;
use xcr_state_transition::extension_rollup::{
    decode_authenticated_extension_proof, decode_extension_batch_payload,
};
use xcr_state_transition::key_rotation::decode_escape_reg_sig_with_pop;
use xcr_state_transition::pool_spends::PoolSpend;
use xcr_state_transition::pq_pool::{
    decode_emergency_exit_payload, decode_emergency_exit_payload_with_gap,
    decode_legacy_sweep_era_revival_payload,
};

fuzz_target!(|data: &[u8]| {
    let chain = NetworkProfile::LocalDevnet.chain_domain();

    // 1. AtomicOpBundle consensus payload wrapper.
    if let Some((bundle, pk, sig)) = decode_atomic_bundle_payload(data)
        && let Ok(reencoded) = encode_atomic_bundle_payload(&bundle, &pk, &sig)
    {
        assert!(decode_atomic_bundle_payload(&reencoded).is_some());
    }

    // 2. Contract-op envelope decoder (`epoch_ordering::decode_contract_op`).
    let _ = decode_contract_op(data);

    // 3. Extension-rollup authenticated proof & batch payload decoders.
    let _ = decode_authenticated_extension_proof(data);
    let _ = decode_extension_batch_payload(data);

    // 4. Key-rotation escape registration PoP envelope decoder.
    let _ = decode_escape_reg_sig_with_pop(data);

    // 5. Fast-pool / sealed-pool spend decoder (`PoolSpend::decode`).
    let _ = PoolSpend::decode(&chain, data);

    // 6. Archival inclusion proof, multisig escape shares, and 2D DA cell samples.
    if let Some(proof) = decode_archive_inclusion_proof(data)
        && let Some(reencoded) = encode_archive_inclusion_proof(&proof)
    {
        assert_eq!(decode_archive_inclusion_proof(&reencoded), Some(proof));
    }
    if let Some(shares) = decode_multisig_escape_shares(data)
        && let Some(reencoded) = encode_multisig_escape_shares(&shares)
    {
        assert_eq!(decode_multisig_escape_shares(&reencoded), Some(shares));
    }
    if let Some(samples) = decode_da_2d_cell_samples(data)
        && let Some(reencoded) = encode_da_2d_cell_samples(&samples)
    {
        assert_eq!(decode_da_2d_cell_samples(&reencoded), Some(samples));
    }

    // 7. PQ shielded pool emergency exit & legacy-sweep era revival payloads.
    let _ = decode_emergency_exit_payload(data);
    let _ = decode_emergency_exit_payload_with_gap(data);
    let _ = decode_legacy_sweep_era_revival_payload(data);
});
