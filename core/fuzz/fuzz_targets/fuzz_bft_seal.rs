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

//! Coverage-guided `libFuzzer` harness for BFT DAG vertices/waves, `SealHeader` (including
//! structured `XCRR` extensions), `SealProposal`, `SealVote` (prevote/precommit + extended),
//! `SealCertificate`, `PolkaCertificate`, `VoteBatch` / `InclusionProof` / `QuorumCertificate`,
//! and `HandoverVote` / `HandoverCertificate`.

use libfuzzer_sys::fuzz_target;
use xcr_consensus::{
    BftDagEngine, CommittedDagWave, HandoverCertificate, HandoverVote, InclusionProof,
    NetworkProfile, PolkaCertificate, QuorumCertificate, QuorumCommittee, QuorumMember,
    SealCertificate, SealProposal, SealVote, VoteBatch,
};
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_primitives::{EpochId, Hash32};
use xcr_wire_protocol::p2p::{P2pMessage, SealHeader, extract_rpo_committee_root_ext};

fuzz_target!(|data: &[u8]| {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x42; 32]);
    let committee = QuorumCommittee::new(
        EpochId(0),
        vec![QuorumMember {
            address: kp.address(),
            public_key: kp.public_key(),
            weight: 100,
            wan_rtt_ms: 25,
        }],
    );

    // 1. SealHeader (v2 + XCRR / release authority extensions).
    let mut pos = 0usize;
    if let Some(hdr) = SealHeader::decode_from(data, &mut pos) {
        let _ = xcr_epoch_kernel::try_seal_header_id(&chain, &hdr);
        let _ = extract_rpo_committee_root_ext(&hdr);
    }

    // 2. SealProposal, SealVote (base & extended prevote/precommit), SealCertificate,
    //    PolkaCertificate.
    let mut p = 0usize;
    if let Some(prop) = SealProposal::decode_from(data, &mut p) {
        let _ = prop.verify_signature(&chain, &committee);
        let mut out = Vec::new();
        if prop.try_encode_into(&mut out).is_ok() {
            let mut rp = 0usize;
            assert_eq!(SealProposal::decode_from(&out, &mut rp), Some(prop));
        }
    }

    let mut v = 0usize;
    if let Some(vote) = SealVote::decode_from(data, &mut v) {
        let _ = vote.verify(&chain, &committee);
        let mut out = Vec::new();
        if vote.try_encode_into(&mut out).is_ok() {
            let mut rp = 0usize;
            assert_eq!(SealVote::decode_from(&out, &mut rp), Some(vote));
        }
    }

    let mut ve = 0usize;
    if let Some(vote) = SealVote::decode_extended_from(data, &mut ve) {
        let _ = vote.verify(&chain, &committee);
        let mut out = Vec::new();
        if vote.try_encode_extended_into(&mut out).is_ok() {
            let mut rp = 0usize;
            assert_eq!(SealVote::decode_extended_from(&out, &mut rp), Some(vote));
        }
    }

    let mut c = 0usize;
    if let Some(cert) = SealCertificate::decode_from(data, &mut c) {
        let _ = cert.verify(&chain, &committee);
        let _ = cert.weighted_median_unix(&committee);
        let mut out = Vec::new();
        if cert.try_encode_into(&mut out).is_ok() {
            let mut rp = 0usize;
            assert_eq!(SealCertificate::decode_from(&out, &mut rp), Some(cert));
        }
    }

    let mut pk = 0usize;
    if let Some(polka) = PolkaCertificate::decode_from(data, &mut pk) {
        let _ = polka.verify(&chain, &committee);
        let mut out = Vec::new();
        if polka.try_encode_into(&mut out).is_ok() {
            let mut rp = 0usize;
            assert_eq!(PolkaCertificate::decode_from(&out, &mut rp), Some(polka));
        }
    }

    // 3. HandoverVote & HandoverCertificate (HandoverProof).
    let mut hv = 0usize;
    if let Some(vote) = HandoverVote::decode_from(data, &mut hv) {
        let _ = vote.verify(&chain, &committee);
        let mut out = Vec::new();
        if vote.try_encode_into(&mut out).is_ok() {
            let mut rp = 0usize;
            assert_eq!(HandoverVote::decode_from(&out, &mut rp), Some(vote));
        }
    }
    let mut hc = 0usize;
    if let Some(cert) = HandoverCertificate::decode_from(data, &mut hc) {
        let _ = cert.verify(&chain, &committee);
        let mut out = Vec::new();
        if cert.try_encode_into(&mut out).is_ok() {
            let mut rp = 0usize;
            assert_eq!(HandoverCertificate::decode_from(&out, &mut rp), Some(cert));
        }
    }

    // 4. VoteBatch / InclusionProof / QuorumCertificate.
    let mut ip = 0usize;
    if let Some(proof) = InclusionProof::decode_from(data, &mut ip) {
        let _ = proof.root_for(&Hash32([0x11; 32]));
        let mut out = Vec::new();
        if proof.try_encode_into(&mut out).is_ok() {
            let mut rp = 0usize;
            assert_eq!(InclusionProof::decode_from(&out, &mut rp), Some(proof));
        }
    }
    let mut qc = 0usize;
    if let Some(cert) = QuorumCertificate::decode_from(data, &mut qc) {
        let _ = cert.verify(&chain, &committee, &Hash32([0x22; 32]), None);
        let mut out = Vec::new();
        if cert.try_encode_into(&mut out).is_ok() {
            let mut rp = 0usize;
            assert_eq!(QuorumCertificate::decode_from(&out, &mut rp), Some(cert));
        }
    }
    if data.len() >= 32 {
        let tx_ids: Vec<Hash32> = data
            .chunks_exact(32)
            .take(8)
            .map(|chunk| {
                let mut h = [0u8; 32];
                h.copy_from_slice(chunk);
                Hash32(h)
            })
            .collect();
        if let Some(batch) = VoteBatch::new(tx_ids.clone()) {
            let _ = batch.proof(0);
            let _ =
                CommittedDagWave::compute_batch_digest(EpochId(0), 0, Hash32([0x33; 32]), &tx_ids);
        }
    }

    // 5. BFT DAG wire messages (`BftDagVertex`, `BftDagOrderVote`, `BftDagOrderCommit`) directly
    //    decoded through P2pMessage tag dispatch and fed into BftDagEngine.
    for tag in [72u8, 73u8, 74u8] {
        let mut framed = Vec::with_capacity(1 + data.len());
        framed.push(tag);
        framed.extend_from_slice(data);
        if let Some(msg) = P2pMessage::decode(&framed)
            && let P2pMessage::BftDagVertex { vertex } = msg
        {
            let _ = vertex.verify(&chain, &committee);
            let mut engine = BftDagEngine::new(committee.clone(), chain.clone());
            let _ = engine.insert_vertex(vertex);
        }
    }
});
