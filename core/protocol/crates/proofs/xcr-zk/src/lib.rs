// Frozen. A change here breaks the network.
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

//! Confidential Commitments, **Curve25519 Pedersen Range Proofs**, and **Opt-In Encrypted
//! ISO-20022 Commercial Receipts**.
//!
//! - Layer-1 transfers remain private and unfreezable by default.
//! - Confidential outputs carry homomorphic Curve25519 `PedersenCommitment`s + AOS zero-knowledge
//!   range proofs (`RangeProof64`) proving exact balance conservation without revealing amounts.
//! - Proofs of Innocence (clean fund provenance, checked at the edge) are zero-knowledge STARKs
//!   bound to the shielded-pool notes a payment spends: `xcr_stark::pool_innocence`.

#![forbid(unsafe_code)]

pub mod borromean_range;
pub mod bulletproof;
pub mod confidential_balance;
pub mod iso20022_receipt;
pub mod light_client;
pub mod pedersen;
#[cfg(test)]
pub(crate) mod torsion_vectors;

pub use borromean_range::{BitOrProof, RangeProof64};
pub use bulletproof::*;
pub use confidential_balance::ConfidentialTransferProof;
pub use iso20022_receipt::{EncryptedIso20022Receipt, Iso20022Memo};
pub use light_client::{
    AuthenticatedStateTree, EpochStateHeader, StateInclusionProof, StateLeaf, SuccinctEpochProof,
};
pub use pedersen::{BlindedCommitment, PedersenCommitment};

#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(
    since = "0.5.8",
    note = "split into `pedersen`, `borromean_range`, and `confidential_balance`"
)]
pub mod range_proof {
    pub use super::borromean_range::*;
    pub use super::confidential_balance::*;
    pub use super::pedersen::*;
}

mod release_probe;

pub use release_probe::release_probe;

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_types::Amount;

    #[test]
    fn encrypted_iso20022_receipt_opens_only_with_its_view_key() {
        let memo = Iso20022Memo {
            message_id: "PACS-2026-0001".to_owned(),
            purpose_code: *b"GDDS",
            jurisdiction: "AU".to_owned(),
            invoice_ref: "INV-8841".to_owned(),
            tax_amount: Amount::from_chips(250).unwrap(),
        };
        let view_key = [0x55; 32];
        let wrong_key = [0x66; 32];
        let receipt = EncryptedIso20022Receipt::encrypt(&memo, &view_key, [0x12; 16]);
        assert_eq!(receipt.decrypt(&view_key).unwrap(), memo);
        assert!(receipt.decrypt(&wrong_key).is_none());
    }
}
