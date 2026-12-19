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

//! WOTS+ one-time signature chains (w = 16) used under the account Merkle tree.

use crate::constant_time::ct_eq_slice;
use crate::sha256::domain_hash;
use crate::wots_merkle::WOTS_CHAINS;
use alloc::boxed::Box;
use xcr_primitives::Hash32;

// `V2`/`V3` tags: per-key `pub_seed` and Merkle `(layer, tree_index)` eliminate multi-target
// preimage weaknesses across all WOTS+ chains, leaves, and internal nodes.
pub(crate) const WOTS_PUB_SEED_TAG: &str = "XCR.WOTS.PUB_SEED.V1";
pub(crate) const WOTS_SK_TAG: &str = "XCR.WOTS.SK.V2";
pub(crate) const WOTS_STEP_TAG: &str = "XCR.WOTS.STEP.V2";
pub(crate) const WOTS_LEAF_TAG: &str = "XCR.WOTS.LEAF.V3";
pub(crate) const WOTS_NODE_TAG: &str = "XCR.WOTS.NODE.V3";
pub(crate) const WOTS_ROOT_TAG: &str = "XCR.WOTS.ROOT.V3";

pub(crate) fn wots_pub_seed(master_seed: &[u8; 32]) -> [u8; 32] {
    domain_hash(WOTS_PUB_SEED_TAG, &[master_seed]).0
}

pub(crate) fn wots_secret_seed(master_seed: &[u8; 32], leaf_idx: u32, chain_idx: u8) -> [u8; 32] {
    domain_hash(
        WOTS_SK_TAG,
        &[master_seed, &leaf_idx.to_le_bytes(), &[chain_idx]],
    )
    .0
}

pub(crate) fn wots_chain_advance(
    pub_seed: &[u8; 32],
    start: &[u8; 32],
    start_step: u8,
    steps: u8,
    leaf_idx: u32,
    chain_idx: u8,
) -> [u8; 32] {
    if steps == 0 {
        return *start;
    }
    let leaf_bytes = leaf_idx.to_le_bytes();
    let mut cur = *start;
    for step in start_step..(start_step + steps) {
        let next = domain_hash(
            WOTS_STEP_TAG,
            &[pub_seed, &cur, &leaf_bytes, &[chain_idx, step]],
        )
        .0;
        crate::zeroize_bytes(&mut cur);
        cur = next;
    }
    cur
}

pub(crate) fn wots_message_digits(
    root: &Hash32,
    leaf_idx: u32,
    message: &[u8],
) -> [u8; WOTS_CHAINS] {
    let digest = domain_hash(
        "XCR.WOTS.MSG.V1",
        &[root.as_bytes(), &leaf_idx.to_le_bytes(), message],
    )
    .0;
    let mut digits = [0u8; WOTS_CHAINS];
    let mut checksum: u16 = 0;
    for (i, &byte) in digest.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        checksum += (15 - hi as u16) + (15 - lo as u16);
    }
    digits[64] = ((checksum >> 8) & 0x0f) as u8;
    digits[65] = ((checksum >> 4) & 0x0f) as u8;
    digits[66] = (checksum & 0x0f) as u8;
    digits
}

/// Derives a single-use WOTS+ (`w = 16`, 67 chains) public root for stealth V3 PQ claim binding.
pub(crate) fn wots_one_time_keygen(seed: &[u8; 32], pub_seed: &[u8; 32]) -> [u8; 32] {
    let mut pk_parts = [0u8; WOTS_CHAINS * 32];
    for chain_idx in 0..(WOTS_CHAINS as u8) {
        let mut sk = wots_secret_seed(seed, 0, chain_idx);
        let pk = wots_chain_advance(pub_seed, &sk, 0, 15, 0, chain_idx);
        crate::zeroize_bytes(&mut sk);
        let i = chain_idx as usize;
        pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&pk);
    }
    domain_hash(WOTS_LEAF_TAG, &[pub_seed, &0u32.to_le_bytes(), &pk_parts]).0
}

/// Produces a single-use WOTS+ signature (67 × 32 B) over `message` under `(seed, pub_seed, root)`.
pub(crate) fn wots_one_time_sign(
    seed: &[u8; 32],
    pub_seed: &[u8; 32],
    root: &[u8; 32],
    message: &[u8],
) -> Box<[[u8; 32]; WOTS_CHAINS]> {
    let digits = wots_message_digits(&Hash32(*root), 0, message);
    let mut chains = Box::new([[0u8; 32]; WOTS_CHAINS]);
    for chain_idx in 0..(WOTS_CHAINS as u8) {
        let mut sk = wots_secret_seed(seed, 0, chain_idx);
        chains[chain_idx as usize] =
            wots_chain_advance(pub_seed, &sk, 0, digits[chain_idx as usize], 0, chain_idx);
        crate::zeroize_bytes(&mut sk);
    }
    chains
}

/// Verifies a single-use WOTS+ signature against `root` and `pub_seed`.
pub(crate) fn wots_one_time_verify(
    root: &[u8; 32],
    pub_seed: &[u8; 32],
    message: &[u8],
    chains: &[[u8; 32]; WOTS_CHAINS],
) -> bool {
    let digits = wots_message_digits(&Hash32(*root), 0, message);
    let mut pk_parts = [0u8; WOTS_CHAINS * 32];
    for i in 0..WOTS_CHAINS {
        let remaining = 15u8.saturating_sub(digits[i]);
        let end_node = wots_chain_advance(pub_seed, &chains[i], digits[i], remaining, 0, i as u8);
        pk_parts[i * 32..(i + 1) * 32].copy_from_slice(&end_node);
    }
    let computed = domain_hash(WOTS_LEAF_TAG, &[pub_seed, &0u32.to_le_bytes(), &pk_parts]).0;
    ct_eq_slice(&computed, root)
}
