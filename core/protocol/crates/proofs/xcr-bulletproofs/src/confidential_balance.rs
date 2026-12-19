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

//! Zero-knowledge homomorphic Pedersen balance-conservation proofs (`ConfidentialTransferProof`).

use alloc::vec::Vec;
use xcr_crypto::{EdwardsPoint, Scalar, domain_hash};
use xcr_primitives::Amount;

use crate::borromean_range::RangeProof64;
use crate::pedersen::{PedersenCommitment, scalar_from_u128};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfidentialTransferProof {
    pub inputs: Vec<PedersenCommitment>,
    pub outputs: Vec<(PedersenCommitment, RangeProof64)>,
    pub public_fee: Amount,
    pub excess_nonce_point: [u8; 32],
    pub excess_response: Scalar,
}

/// Hashes all confidential transfer input commitments, output commitments, and AOS range-proof
/// components into a collision-resistant Fiat-Shamir transcript digest.
fn ct_io_transcript_digest(
    inputs: &[PedersenCommitment],
    outputs: &[(PedersenCommitment, RangeProof64)],
) -> [u8; 32] {
    let mut pts = Vec::with_capacity(inputs.len() + outputs.len());
    pts.extend(inputs.iter().map(|c| c.0));
    pts.extend(outputs.iter().map(|(c, _)| c.0));
    let compressed = EdwardsPoint::batch_to_bytes(&pts);
    let (in_bytes, out_bytes) = compressed.split_at(inputs.len());

    let mut buf = Vec::with_capacity(8 + compressed.len() * 32 + outputs.len() * 133);
    buf.extend_from_slice(&(inputs.len() as u32).to_le_bytes());
    for b in in_bytes {
        buf.extend_from_slice(b);
    }
    buf.extend_from_slice(&(outputs.len() as u32).to_le_bytes());
    for (c_bytes, (_, rp)) in out_bytes.iter().zip(outputs.iter()) {
        buf.extend_from_slice(c_bytes);
        buf.push(rp.bit_width);
        buf.extend_from_slice(&(rp.bits.len() as u32).to_le_bytes());
        for bp in &rp.bits {
            buf.extend_from_slice(&bp.bit_commitment);
            buf.extend_from_slice(&bp.e0.0);
            buf.extend_from_slice(&bp.s0.0);
            buf.extend_from_slice(&bp.s1.0);
        }
    }
    domain_hash("XCR.ZK.CT_IO_TRANSCRIPT.V1", &[&buf]).0
}

impl ConfidentialTransferProof {
    /// Constructs a full confidential transfer proof from secret input `(amount, blinding)` notes
    /// and desired `(output_amount, bit_width)` targets plus `public_fee`.
    ///
    /// Prefer [`Self::create_with_blinds`] when the caller must retain or transmit the derived
    /// output blinding scalars to recipients so the outputs remain spendable.
    pub fn create(
        inputs: &[(Amount, Scalar)],
        outputs: &[(Amount, u8)],
        public_fee: Amount,
        entropy_seed: &[u8; 32],
    ) -> Option<Self> {
        let (proof, mut blinds) =
            Self::create_with_blinds(inputs, outputs, public_fee, entropy_seed)?;
        for b in &mut blinds {
            xcr_crypto::zeroize_bytes(&mut b.0);
        }
        Some(proof)
    }

    /// Constructs a confidential transfer proof and returns the derived output blinding scalars
    /// in the same order as `outputs`. The caller is responsible for zeroizing the returned
    /// scalars once encoded/transmitted.
    pub fn create_with_blinds(
        inputs: &[(Amount, Scalar)],
        outputs: &[(Amount, u8)],
        public_fee: Amount,
        entropy_seed: &[u8; 32],
    ) -> Option<(Self, Vec<Scalar>)> {
        let zeroize_vec_scalars = |vs: &mut Vec<Scalar>| {
            for s in vs.iter_mut() {
                xcr_crypto::zeroize_bytes(&mut s.0);
            }
            vs.clear();
        };
        if inputs.is_empty() || outputs.is_empty() {
            return None;
        }
        let mut in_sum: u128 = 0;
        let mut in_blind_sum = Scalar::ZERO;
        let mut input_commits = Vec::with_capacity(inputs.len());
        for &(amt, blind) in inputs {
            let Some(next) = in_sum.checked_add(amt.bits()) else {
                xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
                return None;
            };
            in_sum = next;
            in_blind_sum = in_blind_sum + blind;
            input_commits.push(PedersenCommitment::commit(amt, blind));
        }

        let mut out_sum: u128 = public_fee.bits();
        let mut out_blind_sum = Scalar::ZERO;
        let mut output_bundles = Vec::with_capacity(outputs.len());
        let mut out_blinds = Vec::with_capacity(outputs.len());
        for (idx, &(amt, bit_width)) in outputs.iter().enumerate() {
            let Some(next) = out_sum.checked_add(amt.bits()) else {
                xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
                xcr_crypto::zeroize_bytes(&mut out_blind_sum.0);
                zeroize_vec_scalars(&mut out_blinds);
                return None;
            };
            out_sum = next;
            let idx_bytes = (idx as u32).to_le_bytes();
            let out_blind =
                Scalar::hash_from_parts("XCR.ZK.CT_OUT_BLIND.V1", &[entropy_seed, &idx_bytes]);
            out_blind_sum = out_blind_sum + out_blind;
            let mut sub_seed =
                Scalar::hash_from_parts("XCR.ZK.CT_RANGE_SEED.V1", &[entropy_seed, &idx_bytes]).0;
            let proved = RangeProof64::prove(amt, out_blind, bit_width, &sub_seed);
            xcr_crypto::zeroize_bytes(&mut sub_seed);
            let Some((commit, range_proof)) = proved else {
                let mut ob = out_blind;
                xcr_crypto::zeroize_bytes(&mut ob.0);
                xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
                xcr_crypto::zeroize_bytes(&mut out_blind_sum.0);
                zeroize_vec_scalars(&mut out_blinds);
                return None;
            };
            out_blinds.push(out_blind);
            output_bundles.push((commit, range_proof));
        }

        // Exact conservation check:
        if in_sum != out_sum {
            xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
            xcr_crypto::zeroize_bytes(&mut out_blind_sum.0);
            zeroize_vec_scalars(&mut out_blinds);
            return None;
        }

        // Excess blinding `r_excess = sum(r_in) - sum(r_out)` satisfies `P_excess == r_excess * H`.
        let mut r_excess = in_blind_sum - out_blind_sum;
        xcr_crypto::zeroize_bytes(&mut in_blind_sum.0);
        xcr_crypto::zeroize_bytes(&mut out_blind_sum.0);
        let excess_pt = EdwardsPoint::mul_pedersen_h_ct(&r_excess);

        let io_digest = ct_io_transcript_digest(&input_commits, &output_bundles);
        let mut k = Scalar::hash_from_parts(
            "XCR.ZK.CT_EXCESS_NONCE.V1",
            &[
                &r_excess.0,
                &io_digest,
                &public_fee.bits().to_le_bytes(),
                entropy_seed,
            ],
        );
        let r_pt = EdwardsPoint::mul_pedersen_h_ct(&k);
        let packed = EdwardsPoint::batch_to_bytes(&[excess_pt, r_pt]);
        let excess_bytes = packed[0];
        let r_bytes = packed[1];

        let e = Scalar::hash_from_parts(
            "XCR.ZK.CT_EXCESS_CHAL.V1",
            &[
                &excess_bytes,
                &r_bytes,
                &public_fee.bits().to_le_bytes(),
                &io_digest,
            ],
        );
        let s = k + (e * r_excess);
        xcr_crypto::zeroize_bytes(&mut k.0);
        xcr_crypto::zeroize_bytes(&mut r_excess.0);

        Some((
            Self {
                inputs: input_commits,
                outputs: output_bundles,
                public_fee,
                excess_nonce_point: r_bytes,
                excess_response: s,
            },
            out_blinds,
        ))
    }

    /// Public validator verification: checks every output's zero-knowledge range proof AND
    /// verifies homomorphic balance conservation `sum(C_in) - sum(C_out) - fee*B == r_excess*H`.
    pub fn verify(&self) -> bool {
        if self.inputs.is_empty() || self.outputs.is_empty() {
            return false;
        }
        // Inputs are not range-proved here; refuse any carrying a torsion component (XCR-20).
        // Outputs are checked inside `RangeProof64::verify`.
        if !self.inputs.iter().all(PedersenCommitment::is_torsion_free) {
            return false;
        }
        for (commit, range_proof) in &self.outputs {
            if !range_proof.verify(commit) {
                return false;
            }
        }

        let mut sum_in = EdwardsPoint::identity();
        for c in &self.inputs {
            sum_in = sum_in + c.0;
        }
        let mut sum_out = EdwardsPoint::identity();
        for (c, _) in &self.outputs {
            sum_out = sum_out + c.0;
        }

        let fee_pt = EdwardsPoint::mul_basepoint_ct(&scalar_from_u128(self.public_fee.bits()));
        let excess_pt = sum_in - sum_out - fee_pt;

        let Some(excess_s) = Scalar::from_canonical_bytes(&self.excess_response.0) else {
            return false;
        };
        let Some(r_pt) = EdwardsPoint::from_bytes_torsion_free(&self.excess_nonce_point) else {
            return false;
        };
        let io_digest = ct_io_transcript_digest(&self.inputs, &self.outputs);
        let e = Scalar::hash_from_parts(
            "XCR.ZK.CT_EXCESS_CHAL.V1",
            &[
                &excess_pt.to_bytes(),
                &self.excess_nonce_point,
                &self.public_fee.bits().to_le_bytes(),
                &io_digest,
            ],
        );

        #[cfg(feature = "std")]
        let h_tbl = EdwardsPoint::pedersen_h_table();
        #[cfg(not(feature = "std"))]
        let h_tbl_owned =
            xcr_crypto::PrecomputedPointTable::new(&EdwardsPoint::pedersen_generator_h());
        #[cfg(not(feature = "std"))]
        let h_tbl = &h_tbl_owned;
        EdwardsPoint::vartime_multiscalar_mul_with_tables(&[(excess_s, h_tbl)], &[(-e, excess_pt)])
            == r_pt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::borromean_range::RangeProof64;

    #[test]
    fn confidential_transfer_binds_inputs_outputs_and_rejects_non_canonical_scalars() {
        let b1 = Scalar::hash_from_parts("TEST.CT.BIND", &[b"in1"]);
        let b2 = Scalar::hash_from_parts("TEST.CT.BIND", &[b"in2"]);
        let ct = ConfidentialTransferProof::create(
            &[(Amount::from_bits(120), b1), (Amount::from_bits(80), b2)],
            &[(Amount::from_bits(110), 8), (Amount::from_bits(80), 8)],
            Amount::from_bits(10),
            &[0x5a; 32],
        )
        .unwrap();
        assert!(ct.verify());

        // Reordering inputs preserves `sum(C_in)` and `excess_pt`, but MUST fail verification:
        let mut swapped_in = ct.clone();
        swapped_in.inputs.swap(0, 1);
        assert!(!swapped_in.verify());

        // Reordering outputs preserves `sum(C_out)` and `excess_pt`, but MUST fail verification:
        let mut swapped_out = ct.clone();
        swapped_out.outputs.swap(0, 1);
        assert!(!swapped_out.verify());

        // Injecting a matched `(C*, rp*)` into BOTH inputs and outputs (`C* - C* == O`) MUST fail:
        let b_star = Scalar::hash_from_parts("TEST.CT.BIND", &[b"star"]);
        let (c_star, rp_star) =
            RangeProof64::prove(Amount::from_bits(42), b_star, 8, &[0x99; 32]).unwrap();
        let mut injected = ct.clone();
        injected.inputs.push(c_star);
        injected.outputs.push((c_star, rp_star));
        assert!(!injected.verify());

        // Non-canonical `Scalar([0xff; 32])` (`>= l`) in excess_response or range proof MUST fail:
        let mut non_canon_excess = ct.clone();
        non_canon_excess.excess_response = Scalar([0xff; 32]);
        assert!(!non_canon_excess.verify());

        let mut non_canon_bit_s0 = ct.clone();
        non_canon_bit_s0.outputs[0].1.bits[0].s0 = Scalar([0xff; 32]);
        assert!(!non_canon_bit_s0.verify());

        // Hedged Schnorr excess nonce must NOT repeat if the same `entropy_seed` is reused
        // across transfers with different statements/fees:
        let ct_alt_fee = ConfidentialTransferProof::create(
            &[(Amount::from_bits(120), b1), (Amount::from_bits(80), b2)],
            &[(Amount::from_bits(105), 8), (Amount::from_bits(80), 8)],
            Amount::from_bits(15),
            &[0x5a; 32],
        )
        .unwrap();
        assert!(ct_alt_fee.verify());
        assert_ne!(ct.excess_nonce_point, ct_alt_fee.excess_nonce_point);
    }

    #[test]
    fn create_with_blinds_returns_matching_output_blindings() {
        let b_in = Scalar::hash_from_parts("TEST.CT.BLIND", &[b"in"]);
        let (proof, blinds) = ConfidentialTransferProof::create_with_blinds(
            &[(Amount::from_bits(200), b_in)],
            &[(Amount::from_bits(120), 8), (Amount::from_bits(70), 8)],
            Amount::from_bits(10),
            &[0x33; 32],
        )
        .unwrap();
        assert!(proof.verify());
        assert_eq!(blinds.len(), 2);
        assert_eq!(
            proof.outputs[0].0,
            PedersenCommitment::commit(Amount::from_bits(120), blinds[0])
        );
        assert_eq!(
            proof.outputs[1].0,
            PedersenCommitment::commit(Amount::from_bits(70), blinds[1])
        );
    }
}
