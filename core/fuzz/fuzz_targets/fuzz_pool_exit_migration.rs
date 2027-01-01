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

//! Coverage-guided `libFuzzer` harness for shielded-pool emergency exit, era migration revival,
//! legacy sweep, `CleanOriginProof`, `CleanSetDelta`, and `PqSolvencyProof`.

use libfuzzer_sys::fuzz_target;
use xcr_primitives::{Address, Hash32};
use xcr_stark::m31_suite::M31;
use xcr_stark::{Fp, ProofEnvelope, StarkParams, StarkProof, StarkProof384};
use xcr_stark_circuits::association_set_air::{
    CleanOriginProof, CleanOriginStatement, verify_clean_origin, verify_clean_origin_pq128,
};
use xcr_stark_circuits::association_set_proof::{CleanSetDelta, InnocentPayment};
use xcr_stark_circuits::pool::{
    EmergencyExitOpening, EmergencyExitProof, EmergencyExitStatement, SunsetTrigger,
    TurnstileSunsetCondition, verify_emergency_exit, verify_rpo_sunset_ask_auth,
};
use xcr_stark_circuits::pool_air::{
    EraMigrationRevivalProof, EraMigrationRevivalStatement, LegacySweepStatement,
    verify_era_migration_revival, verify_era_migration_revival_legacy_sweep,
    verify_era_migration_revival_legacy_sweep_pq128, verify_era_migration_revival_pq128,
    verify_legacy_sweep, verify_legacy_sweep_envelope, verify_legacy_sweep_pq128,
};
use xcr_stark_circuits::pq_reserves::{
    PqCustomerSumSiblingV3, PqSolvencyProof, PqSolvencyStatement, verify_pq_solvency,
    verify_pq_solvency_pq128,
};

fuzz_target!(|data: &[u8]| {
    // 1. Emergency exit (Suite 0x03 M31 + Mode-B RPO sunset ask auth).
    let exit_stmt = EmergencyExitStatement {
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
    if let Some(exit_proof) = EmergencyExitProof::from_bytes(data) {
        let _ = verify_emergency_exit(&exit_stmt, &exit_proof);
    }
    let _ = verify_rpo_sunset_ask_auth(&exit_stmt, &StarkParams::DEFAULT);

    // 2. Era migration revival (owner + legacy-sweep branches, Suite 0x01 and 0x02).
    if let Some(stmt) = EraMigrationRevivalStatement::from_bytes(data) {
        let reencoded = stmt.to_bytes();
        assert_eq!(
            EraMigrationRevivalStatement::from_bytes(&reencoded),
            Some(stmt)
        );
    }
    if let Some(proof) = EraMigrationRevivalProof::from_bytes(data) {
        let stmt = EraMigrationRevivalStatement {
            retired_era: 0,
            active_era: 1,
            retired_era_note_root: [Fp::ONE; 4],
            retired_nullifier_root: [Fp::new(2); 4],
            asset_id: Hash32::ZERO,
            revival_nullifier: [Fp::new(3); 4],
            new_commitment: [Fp::new(4); 4],
            binding: [0x55; 32],
        };
        let _ = verify_era_migration_revival(&stmt, &proof);
        let _ = verify_era_migration_revival_pq128(&stmt, &proof);
        let _ =
            verify_era_migration_revival_legacy_sweep(&stmt, [Fp::ONE; 4], [Fp::new(2); 4], &proof);
        let _ = verify_era_migration_revival_legacy_sweep_pq128(
            &stmt,
            [Fp::ONE; 4],
            [Fp::new(2); 4],
            &proof,
        );
    }

    // 3. Branch-B LegacySweep STARK verifier.
    let ls_stmt = LegacySweepStatement {
        root: [Fp::ONE; 4],
        era: 0,
        owner: [Fp::new(2); 4],
        lk: [Fp::new(3); 4],
        nullifiers: vec![[Fp::new(4); 4]],
        commitments: vec![[Fp::new(5); 4]],
        value_balance: 0,
        binding: [0x66; 32],
    };
    if let Some(p) = StarkProof::from_bytes(data) {
        let _ = verify_legacy_sweep(&ls_stmt, &p);
    }
    if let Some(p384) = StarkProof384::from_bytes(data) {
        let _ = verify_legacy_sweep_pq128(&ls_stmt, &p384);
    }
    if let Some(env) = ProofEnvelope::decode(data) {
        let _ = verify_legacy_sweep_envelope(&ls_stmt, &env);
    }

    // 4. CleanOriginProof, CleanSetDelta, and InnocentPayment codecs + verifiers.
    let clean_stmt = CleanOriginStatement::from_bytes(data).unwrap_or(CleanOriginStatement {
        association_root: [Fp::ONE; 4],
        spend_nullifier: [Fp::new(2); 4],
        exclusion_nullifier: [Fp::new(3); 4],
        tx_binding: [0x77; 32],
    });
    if let Some(cop) = CleanOriginProof::from_bytes(data) {
        let _ = verify_clean_origin(&clean_stmt, &cop);
        let _ = verify_clean_origin_pq128(&clean_stmt, &cop);
    }
    if let Ok(delta) = CleanSetDelta::from_bytes(data) {
        if let Ok(reencoded) = delta.try_to_bytes() {
            assert_eq!(CleanSetDelta::from_bytes(&reencoded).ok(), Some(delta));
        }
    }
    let _ = InnocentPayment::from_bytes(data);

    // 5. PqSolvencyProof (v1/v2) & PqCustomerSumSiblingV3.
    let _ = PqSolvencyStatement::from_bytes(data);
    let _ = PqCustomerSumSiblingV3::from_bytes(data);
    if let Some(solv) = PqSolvencyProof::from_bytes(data) {
        let _ = verify_pq_solvency(&solv);
        let _ = verify_pq_solvency_pq128(&solv);
    }
});
