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

//! Hash Time-Locked Contract (`HTLC`) preimage generation, verification, and lock digests.

use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash, sha256};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

pub fn generate_htlc_secret(entropy: &[u8; 32]) -> ([u8; 32], Hash32) {
    let preimage = domain_hash("XCR.HTLC.PREIMAGE.V1", &[entropy]).0;
    let hashlock = Hash32(sha256(&preimage));
    (preimage, hashlock)
}

/// Verifies `SHA-256(preimage) == hashlock` (compatible with Bitcoin `OP_SHA256` & Lightning HTLCs).
#[inline]
pub fn verify_htlc_preimage(preimage: &[u8; 32], hashlock: &Hash32) -> bool {
    Hash32(sha256(preimage)) == *hashlock
}

/// Computes the canonical `escrow_id` and signing digest for locking an on-chain HTLC.
#[allow(clippy::too_many_arguments)]
pub fn htlc_lock_signing_digest(
    chain: &ChainDomain,
    sender: &Address,
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    hashlock: &Hash32,
    expiry_unix: u64,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.HTLC.LOCK_MSG.V2",
        chain,
        &[
            sender.as_bytes(),
            recipient.as_bytes(),
            &amount.bits().to_le_bytes(),
            &fee.bits().to_le_bytes(),
            hashlock.as_bytes(),
            &expiry_unix.to_le_bytes(),
            salt,
        ],
    )
}

/// Signs an `HtlcLock` request with the sender's `Spending Account` keypair.
#[allow(clippy::too_many_arguments)]
pub fn sign_htlc_lock(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    hashlock: &Hash32,
    expiry_unix: u64,
    salt: [u8; 16],
) -> (Address, PublicKey, Hash32, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let sender = kp.address();
    let pk = kp.public_key();
    let escrow_id = htlc_lock_signing_digest(
        chain,
        &sender,
        recipient,
        amount,
        fee,
        hashlock,
        expiry_unix,
        &salt,
    );
    let sig_vec = crate::keys::sign_self_contained(&mut kp, escrow_id.as_bytes());
    let signature_bytes = sig_vec;
    (sender, pk, escrow_id, signature_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn htlc_preimage_verifies_against_hashlock() {
        let (preimage, hashlock) = generate_htlc_secret(&[0x71; 32]);
        assert!(verify_htlc_preimage(&preimage, &hashlock));
        assert!(!verify_htlc_preimage(&[0u8; 32], &hashlock));
    }
}
