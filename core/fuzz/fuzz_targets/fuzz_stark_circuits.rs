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

//! Coverage-guided `libFuzzer` harness for `ProofEnvelope`, `StarkProof`, `AggregatedProof`,
//! `EpochCommitteeTransitionProof`, `PoolTx`, `CleanSet`, `PoolInnocence`, `HolderSignalProof`,
//! `PqSolvencyProofV3`, and `ZkFoldBatchProof` decode + `.verify(...)`.

use libfuzzer_sys::fuzz_target;
use xcr_consensus::NetworkProfile;
use xcr_primitives::{EpochId, Hash32};
use xcr_stark::recursive::{
    EpochCommitteeTransitionStatement, verify_aggregated_proof, verify_epoch_committee_transition,
};
use xcr_stark::{
    AggregatedProof, EpochCommitteeTransitionProof, Fp, ProofEnvelope, StarkParams, StarkProof,
};
use xcr_stark_circuits::association_set_proof::{CleanSet, PoolInnocence, verify_pool_innocence};
use xcr_stark_circuits::holder_signal::{
    HolderChoice, HolderSignalProof, HolderSignalStatement, verify_holder_signal,
};
use xcr_stark_circuits::pool_tx::PoolTx;
use xcr_stark_circuits::pq_reserves::{PqSolvencyProofV3, verify_solvency_v3};
use xcr_stark_circuits::zk_fold_air::{ZkFoldBatchStatement, verify_zk_fold_batch_stark};

fuzz_target!(|data: &[u8]| {
    let chain = NetworkProfile::LocalDevnet.chain_domain();

    // 1. Versioned ProofEnvelope + raw StarkProof decode.
    if let Some(env) = ProofEnvelope::decode(data) {
        let reencoded = env.encode();
        assert_eq!(ProofEnvelope::decode(&reencoded), Some(env));
    }
    let _ = StarkProof::from_bytes(data);

    // 2. Recursive AggregatedProof decode + verify.
    if let Some(agg) = AggregatedProof::from_bytes(data) {
        let _ = verify_aggregated_proof(&agg, &StarkParams::DEFAULT, &StarkParams::DEFAULT);
    }

    // 3. EpochCommitteeTransitionProof decode + verify.
    if let Some(ect) = EpochCommitteeTransitionProof::from_bytes(data) {
        let stmt = EpochCommitteeTransitionStatement {
            prev_epoch: 0,
            next_epoch: 1,
            prev_state_root: [0x11; 32],
            next_state_root: [0x22; 32],
            committee_root: [0x33; 32],
            total_committee_weight: 300,
            signed_weight: 300,
            quorum_threshold: 201,
            voter_count: 3,
        };
        let _ = verify_epoch_committee_transition(
            &stmt,
            &ect,
            &StarkParams::DEFAULT,
            &StarkParams::DEFAULT,
        );
    }

    // 4. Shielded PoolTx decode + verify_proof.
    if let Some(tx) = PoolTx::from_bytes(data) {
        let _ = tx.verify_proof(&chain);
        if let Some(poi) = PoolInnocence::from_bytes(data) {
            let _ = verify_pool_innocence(&chain, &tx, &poi, &[[Fp::ONE; 4]]);
        }
    }

    // 5. CleanSet + PoolInnocence decode.
    let _ = CleanSet::from_bytes(data);
    let _ = PoolInnocence::from_bytes(data);

    // 6. HolderSignalProof decode + verify_holder_signal.
    if let Some(hs) = HolderSignalProof::from_bytes(data) {
        let st = HolderSignalStatement {
            snapshot_root: [Fp::ONE; 4],
            unspent_root: [Fp::ONE; 4],
            proposal: [0x11; 32],
            choice: HolderChoice::Yes,
            value: 1,
            signal_nullifier: [Fp::ONE; 4],
        };
        let _ = verify_holder_signal(&st, &hs);
    }

    // 7. PqSolvencyProofV3 decode + verify_solvency_v3.
    if let Some(solv) = PqSolvencyProofV3::from_bytes(data) {
        let _ = verify_solvency_v3(&solv);
    }

    // 8. ZkFoldBatchProof / zk_fold_air direct envelope verification.
    let zk_stmt = ZkFoldBatchStatement {
        epoch: EpochId(1).0,
        epoch_seed: Hash32([0x22; 32]),
        prev_state_root: Hash32([0x33; 32]),
        tx_batch_root: [Fp::ONE; 4],
        new_state: [Fp::new(2), Fp::ONE, Fp::ONE, Fp::ONE],
        verified_tx_count: 1,
    };
    let _ = verify_zk_fold_batch_stark(&zk_stmt, data);
});
