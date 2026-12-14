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

//! Freeze domain-separation inventory for long-lived non-contract digests.
//!
//! Contract signing domains stay in `xcr-contracts` `new_domains` firewall. This inventory covers
//! crypto / mesh / storage / consensus / light / pool string domains and **reserves successors**
//! so a later suite bump activates a pre-named domain instead of inventing one after freeze.
//!
//! Naked [`xcr_primitives::Hash32`] digests are the V1_256 payload of
//! [`xcr_primitives::StateCommitment`]; V2/V3 tags are width successors already in that enum.

/// Long-lived active domain strings (must remain unique; no silent rename).
pub const ACTIVE: &[&str] = &[
    // Crypto / hybrid / FORS / address
    "XCR.HYBRID.ACCOUNT.V1",
    "XCR.HYBRID.KEY_BUNDLE.V1",
    "XCR.HYBRID.ML_DSA_XI.V1",
    "XCR.HYBRID.MLDSA_RND.V1",
    "XCR.ADDRESS.TEXT.V1",
    "XCR.ACCOUNT.ADDR.V1",
    "XCR.ACCOUNT.KEY_ROTATION.V2",
    "XCR.FORS.PUB_SEED.V1",
    "XCR.FORS.SK_LEAF.V1",
    "XCR.FORS.LEAF.V1",
    "XCR.FORS.NODE.V1",
    "XCR.FORS.ROOT.V1",
    "XCR.FORS.MSG_INDEX.V1",
    "XCR.FAST_SIG.SK.V2",
    "XCR.SCHNORR.CHAL.V1",
    "XCR.SCHNORR.HEDGED.V1",
    "XCR.SCHNORR.NONCE.V1",
    "XCR.MULTISIG.POLICY.V1",
    "XCR.MULTISIG.SIGN.V1",
    // Mesh / seal / epoch
    "XCR.MESH.SEAL.V6",
    "XCR.MESH.SEAL_BODY.V1",
    "XCR.MESH.SEAL_BODY.V2",
    "XCR.MESH.SEAL.SHARE.V3",
    "XCR.MESH.COMMITTEE.V1",
    "XCR.MESH.EPOCH0_SEED.V1",
    "XCR.MESH.NEXT_EPOCH_SEED.V1",
    "XCR.MESH.SEAL_ENTROPY.V2",
    "XCR.MESH.SEAL_ENTROPY_STEP.V2",
    "XCR.SEED.PRE_VDF.V1",
    "XCR.SEED.VDF_STEP.V1",
    // Share / PoNC
    "XCR.SHAREDAG.ID.V2",
    "XCR.PONC.FINAL.V2",
    "XCR.PONC.SCRATCH.V2",
    "XCR.PONC.ZK_FOLD_CTX.V3",
    "XCR.PONC.EARN_ONLY_WORKER.V1",
    "XCR.PONC.REWARD_BOUND_WORKER.V1",
    // Storage / light
    "XCR.STORAGE.STATE_ROOT.V3",
    "XCR.STORAGE.STATE_ROOT.V4",
    "XCR.STATE.WORK_RATE.V1",
    "XCR.LIGHT.ACCOUNT_LEAF.V3",
    "XCR.LIGHT.EPOCH_HDR.V1",
    "XCR.LIGHT.CHAIN_SEAL.V2",
    "XCR.LIGHT.EMPTY_STATE_LEAF.V1",
    "XCR.LIGHT.STATE_NODE.V1",
    "XCR.LIGHT.GENESIS_SEAL.V1",
    // Consensus BFT
    "XCR.CONSENSUS.SEAL_PROPOSAL.V2",
    "XCR.CONSENSUS.SEAL_VOTE.V2",
    "XCR.CONSENSUS.SEAL_VOTE.V3",
    "XCR.CONSENSUS.BATCH_VOTE.V2",
    "XCR.CONSENSUS.VOTE_LEAF.V1",
    "XCR.CONSENSUS.VOTE_NODE.V1",
    "XCR.CONSENSUS.VOTE_ROOT.V1",
    "XCR.BFTDAG.BATCH.V1",
    "XCR.BFTDAG.CERT.V1",
    // Relay / networking
    "XCR.RELAY.RECEIPT.V1",
    "XCR.RELAY.RECEIPT_ROOT.V1",
    "XCR.NET.ALT_LINK.V1",
    // Tx signing
    "XCR.TX.FAST_TRANSFER.V3",
    "XCR.TX.BATCH_FAST_TRANSFER.V1",
    "XCR.TX.DIRECT_STEALTH_TRANSFER.V1",
    "XCR.TX.VAULT_QUEUE.V3",
    "XCR.TX.VAULT_CANCEL.V3",
    "XCR.TX.PLAIN_VALUE.V1",
    "XCR.TX.PLAIN_WIRE.V1",
    // Pool string domains (circuit numeric domains pinned in Wave C commit 11)
    "XCR.POOL.TX.ID.V2",
    "XCR.POOL.TX.BINDING.V2",
    "XCR.POOL.NULLIFIER.KEY.V1",
    "XCR.HOLDER.SIGNAL.OP.V1",
    "XCR.STARK.PQ_SOLVENCY_RESERVES.V2",
    // Shards
    "XCR.SHARD.LEAF.V1",
    "XCR.SHARD.NODE.V1",
    "XCR.SHARD.TX_ROOT.V1",
    "XCR.SHARD.ASSIGN.V1",
];

/// Reserved successor domains: named now, unused in production hashing until a signalled suite bump.
pub const RESERVED_SUCCESSORS: &[&str] = &[
    "XCR.HYBRID.ACCOUNT.V2",
    "XCR.ADDRESS.TEXT.V2",
    "XCR.ACCOUNT.KEY_ROTATION.V3",
    "XCR.FORS.PUB_SEED.V2",
    "XCR.FORS.ROOT.V2",
    "XCR.MESH.SEAL.V7",
    "XCR.MESH.SEAL_BODY.V3",
    "XCR.SHAREDAG.ID.V3",
    "XCR.STORAGE.STATE_ROOT.V5",
    "XCR.LIGHT.ACCOUNT_LEAF.V4",
    "XCR.LIGHT.CHAIN_SEAL.V3",
    "XCR.TX.FAST_TRANSFER.V4",
    "XCR.POOL.TX.ID.V3",
    "XCR.POOL.TX.BINDING.V3",
    "XCR.PONC.ZK_FOLD_CTX.V4",
    "XCR.CONSENSUS.SEAL_PROPOSAL.V3",
    "XCR.CONSENSUS.SEAL_VOTE.V4",
    "XCR.STARK.PQ_SOLVENCY_RESERVES.V3",
];

/// Every active and reserved domain string (for uniqueness checks).
pub fn all_listed() -> impl Iterator<Item = &'static str> {
    ACTIVE
        .iter()
        .copied()
        .chain(RESERVED_SUCCESSORS.iter().copied())
}
