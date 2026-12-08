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

//! Homomorphic Curve25519 Pedersen commitments (`v*B + r*H`) and hash-based blinded commitments.

use xcr_crypto::{EdwardsPoint, Scalar, domain_hash};
use xcr_primitives::{Amount, Hash32};

/// Blinded confidential note commitment hiding an `Amount` on-chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlindedCommitment(pub Hash32);

impl BlindedCommitment {
    pub fn commit(amount: Amount, blinding_factor: &[u8; 32]) -> Self {
        Self(domain_hash(
            "XCR.ZK.COMMIT.V1",
            &[&amount.bits().to_le_bytes(), blinding_factor],
        ))
    }

    pub fn verify_opening(&self, amount: Amount, blinding_factor: &[u8; 32]) -> bool {
        Self::commit(amount, blinding_factor) == *self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PedersenCommitment(pub EdwardsPoint);

impl PedersenCommitment {
    #[inline]
    pub fn commit(amount: Amount, blinding: Scalar) -> Self {
        Self(EdwardsPoint::commit_pedersen_ct(amount.bits(), &blinding))
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Decodes a commitment, accepting only the canonical encoding of a point in the
    /// prime-order subgroup (XCR-20). A torsion component `T` would let `C + T` hash to a
    /// different leaf/output digest while cancelling under homomorphic sums.
    #[inline]
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        EdwardsPoint::from_bytes_torsion_free(bytes).map(Self)
    }

    /// `true` iff the in-memory point lies in the prime-order subgroup. Verifiers call it on
    /// commitments they did not decode themselves (the field is public).
    #[inline]
    pub fn is_torsion_free(&self) -> bool {
        self.0.is_torsion_free()
    }
}
