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

#![no_main]
#![forbid(unsafe_code)]

//! Coverage-guided `libFuzzer` harness for Mersenne-31 backup STARK (`m31_suite`), Layer-0
//! `committee_air`, `rpo_xmss` (single-tree and 2-layer hypertree), and `verify_384` / `verify_rpo`.

use libfuzzer_sys::fuzz_target;
use xcr_primitives::{Address, Hash32};
use xcr_stark::committee_air::{
    CommitteeQuorumChunkProof, CommitteeQuorumChunkStatement, verify_committee_quorum_chunk,
    verify_committee_quorum_chunk_with_suite,
};
use xcr_stark::m31_suite::{
    M31, M31_BACKUP_PARAMS, StarkProofM31, verify_m31, verify_m31_envelope,
};
use xcr_stark::recursive::{RpoStatement, RpoStatementAir};
use xcr_stark::rpo_xmss::{
    RpoXmssHypertreePublicKey, RpoXmssHypertreeSignature, RpoXmssPublicKey, RpoXmssSignature,
};
use xcr_stark::{
    Fp, PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, ProofEnvelope, StarkParams, StarkProof384,
    StarkProofRpo, verify_384, verify_rpo,
};
use xcr_stark_circuits::pool::{
    EmergencyExitM31Air, EmergencyExitOpening, EmergencyExitStatement, SunsetTrigger,
    TurnstileSunsetCondition,
};

fuzz_target!(|data: &[u8]| {
    // 1. Mersenne-31 backup STARK proof decode + verify_m31 / verify_m31_envelope.
    let m31_stmt = EmergencyExitStatement {
        sunset: TurnstileSunsetCondition {
            trigger: SunsetTrigger::CryptographicSunset,
            sunset_epoch: 100,
            frozen_pool_balance: 1_000_000,
            frozen_total_notes: 16,
            frozen_rpo_era: 0,
            frozen_rpo_root: [Fp::ONE; 4],
            frozen_backup_root: [0x11u8; 48],
        },
        global_position: 0,
        value: 1_000,
        asset_id: Hash32::ZERO,
        recipient: Address::from_bytes([0x22; 32]),
        owner_m31: [M31::ONE; 8],
        exit_nullifier_m31: [M31::TWO; 8],
        opening: EmergencyExitOpening::Suite03BackupRoot {
            backup_salt: [0x33u8; 32],
            backup_merkle_path: Vec::new(),
        },
        binding: [0x44u8; 32],
    };
    if let Some(m31_air) = EmergencyExitM31Air::new(m31_stmt) {
        if let Some(proof) = StarkProofM31::from_bytes(data) {
            let reencoded = proof.to_bytes();
            assert_eq!(StarkProofM31::from_bytes(&reencoded), Some(proof.clone()));
            let _ = verify_m31(&m31_air, &proof, &M31_BACKUP_PARAMS);
        }
        if let Some(env) = ProofEnvelope::decode(data) {
            let _ = verify_m31_envelope(&m31_air, &env, &M31_BACKUP_PARAMS);
        }
    }

    // 2. CommitteeQuorumLayer0Air statement + proof decode + verify.
    if let Some(stmt) = CommitteeQuorumChunkStatement::from_bytes(data) {
        let reencoded = stmt.to_bytes();
        assert_eq!(
            CommitteeQuorumChunkStatement::from_bytes(&reencoded),
            Some(stmt)
        );
    }
    if let Some(proof) = CommitteeQuorumChunkProof::from_bytes(data) {
        let _ = verify_committee_quorum_chunk(&proof, &StarkParams::DEFAULT);
        let _ = verify_committee_quorum_chunk_with_suite(
            &proof,
            &StarkParams::PQ_128,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
        );
    }

    // 3. RPO-XMSS single-tree & 2-layer hypertree public key / signature decode + verify.
    let pk_single = RpoXmssPublicKey::from_bytes(data).unwrap_or(RpoXmssPublicKey([1, 2, 3, 4]));
    if let Some(sig) = RpoXmssSignature::from_bytes(data) {
        let reencoded = sig.to_bytes();
        assert_eq!(RpoXmssSignature::from_bytes(&reencoded), Some(sig.clone()));
        let _ = pk_single.verify(b"fuzz-msg", &sig);
    }
    let pk_ht = RpoXmssHypertreePublicKey::from_bytes(data)
        .unwrap_or(RpoXmssHypertreePublicKey(RpoXmssPublicKey([1, 2, 3, 4])));
    if let Some(sig) = RpoXmssHypertreeSignature::from_bytes(data) {
        let reencoded = sig.to_bytes();
        assert_eq!(
            RpoXmssHypertreeSignature::from_bytes(&reencoded),
            Some(sig.clone())
        );
        let _ = pk_ht.verify(b"fuzz-msg", &sig);
    }

    // 4. Suite 0x02 (`verify_384`) and Suite 0x05 (`verify_rpo`) direct verifier entrypoints.
    let rpo_air = RpoStatementAir {
        statement: RpoStatement {
            steps: 1,
            start_digest: [Fp::ONE; 4],
            end_digest: [Fp::new(2); 4],
        },
    };
    if let Some(p384) = StarkProof384::from_bytes(data) {
        let _ = verify_384(&rpo_air, &p384, &StarkParams::PQ_128);
    }
    if let Some(prpo) = StarkProofRpo::from_bytes(data) {
        let _ = verify_rpo(&rpo_air, &prpo, &StarkParams::RECURSION_INNER);
    }
});
