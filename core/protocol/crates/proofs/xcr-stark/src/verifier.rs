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

//! The STARK verifier.

use crate::field::{FieldElement, Fp, Fp3, batch_inverse};
use crate::fri;
use crate::merkle::{DigestTree, MerkleTree, MerkleTree384};
use crate::poly::eval;
use crate::proof::{ProofRef, StarkProof, StarkProof384, StarkProofRpo, query_leaves, row_bytes};
use crate::rpo_merkle::{RpoMerkleTree, digest_from_bytes};
use crate::rpo_transcript::RpoTranscript;
use crate::transcript::{FiatShamirTranscript, Transcript, Transcript384};
use crate::{Air, DigestMode, Layout, ProofEnvelope, StarkParams};
use alloc::vec::Vec;

/// Why a proof was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The AIR or parameters are unusable.
    BadStatement,
    /// The proof has the wrong number of values somewhere.
    Malformed,
    /// The out-of-domain values don't satisfy the constraints.
    OodMismatch,
    ProofOfWork,
    /// A Merkle opening doesn't match its commitment.
    BadOpening,
    /// FRI folding is inconsistent: the committed polynomial is not of low degree.
    FriMismatch,
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let m = match self {
            Self::BadStatement => "unusable statement or parameters",
            Self::Malformed => "malformed proof",
            Self::OodMismatch => "constraints fail at the out-of-domain point",
            Self::ProofOfWork => "insufficient proof of work",
            Self::BadOpening => "opening does not match its commitment",
            Self::FriMismatch => "low-degree test failed",
        };
        f.write_str(m)
    }
}

/// Minimum number of FRI queries accepted by [`verify`]. Prevents callers from accidentally
/// validating proofs under toy parameter sets (e.g. `queries = 1`).
pub const MIN_VERIFIER_QUERIES: usize = 32;

/// Minimum LDE blowup factor accepted by [`verify`]. Prevents callers from accidentally
/// validating proofs under toy parameter sets (e.g. `blowup = 2`).
pub const MIN_VERIFIER_BLOWUP: usize = 16;

pub(crate) fn check_security_floor(params: &StarkParams) -> Result<(), VerifyError> {
    if params.queries < MIN_VERIFIER_QUERIES || params.blowup < MIN_VERIFIER_BLOWUP {
        return Err(VerifyError::BadStatement);
    }
    Ok(())
}

/// Checks `proof` for the statement `air` under `params`, enforcing the minimum security floors
/// [`MIN_VERIFIER_QUERIES`] and [`MIN_VERIFIER_BLOWUP`].
pub fn verify<A: Air>(
    air: &A,
    proof: &StarkProof,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(params)?;
    verify_inner::<A, MerkleTree, Transcript>(air, &proof.as_ref(), params)
}

/// Checks `proof` without enforcing [`MIN_VERIFIER_QUERIES`] / [`MIN_VERIFIER_BLOWUP`].
/// Exposed strictly for unit tests and low-parameter release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_unchecked_params<A: Air>(
    air: &A,
    proof: &StarkProof,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    verify_inner::<A, MerkleTree, Transcript>(air, &proof.as_ref(), params)
}

/// Checks a suite `0x02` (SHA3-384) `proof` for `air` under `params`, enforcing the minimum
/// security floors [`MIN_VERIFIER_QUERIES`] and [`MIN_VERIFIER_BLOWUP`].
pub fn verify_384<A: Air>(
    air: &A,
    proof: &StarkProof384,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(params)?;
    verify_inner::<A, MerkleTree384, Transcript384>(air, &proof.as_ref(), params)
}

/// Checks a suite `0x02` (SHA3-384) `proof` without enforcing [`MIN_VERIFIER_QUERIES`] /
/// [`MIN_VERIFIER_BLOWUP`]. Exposed strictly for unit tests and low-parameter release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_384_unchecked_params<A: Air>(
    air: &A,
    proof: &StarkProof384,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    verify_inner::<A, MerkleTree384, Transcript384>(air, &proof.as_ref(), params)
}

pub(crate) fn check_rpo_roots(proof: &StarkProofRpo) -> Result<(), VerifyError> {
    if digest_from_bytes(&proof.trace_root).is_none()
        || digest_from_bytes(&proof.composition_root).is_none()
        || proof
            .fri_roots
            .iter()
            .any(|r| digest_from_bytes(r).is_none())
    {
        return Err(VerifyError::Malformed);
    }
    Ok(())
}

/// Checks a suite `0x05` (RPO-256) `proof` for `air` under `params`, enforcing the minimum
/// security floors [`MIN_VERIFIER_QUERIES`] and [`MIN_VERIFIER_BLOWUP`].
pub fn verify_rpo<A: Air>(
    air: &A,
    proof: &StarkProofRpo,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(params)?;
    check_rpo_roots(proof)?;
    verify_inner::<A, RpoMerkleTree, RpoTranscript>(air, &proof.as_ref(), params)
}

/// Checks a suite `0x05` (RPO-256) `proof` without enforcing [`MIN_VERIFIER_QUERIES`] /
/// [`MIN_VERIFIER_BLOWUP`]. Exposed strictly for unit tests and low-parameter release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_rpo_unchecked_params<A: Air>(
    air: &A,
    proof: &StarkProofRpo,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_rpo_roots(proof)?;
    verify_inner::<A, RpoMerkleTree, RpoTranscript>(air, &proof.as_ref(), params)
}

/// Verifies a [`ProofEnvelope`] by dispatching on `envelope.suite_id` (`0x01` SHA-256 or `0x02`
/// SHA3-384), enforcing [`MIN_VERIFIER_QUERIES`] and [`MIN_VERIFIER_BLOWUP`].
///
/// Unknown or unsupported suite identifiers return [`VerifyError::BadStatement`]; corrupt or
/// mismatched payload encodings return [`VerifyError::Malformed`].
pub fn verify_envelope<A: Air>(
    air: &A,
    envelope: &ProofEnvelope,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    check_security_floor(params)?;
    verify_envelope_inner(air, envelope, params)
}

/// Verifies a [`ProofEnvelope`] without enforcing [`MIN_VERIFIER_QUERIES`] /
/// [`MIN_VERIFIER_BLOWUP`]. Exposed strictly for unit tests and low-parameter release probes.
#[cfg(any(test, feature = "release-suite"))]
pub fn verify_envelope_unchecked_params<A: Air>(
    air: &A,
    envelope: &ProofEnvelope,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    verify_envelope_inner(air, envelope, params)
}

fn verify_envelope_inner<A: Air>(
    air: &A,
    envelope: &ProofEnvelope,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    match DigestMode::from_suite_id(envelope.suite_id) {
        Some(DigestMode::Sha256) => {
            let proof = StarkProof::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
            verify_inner::<A, MerkleTree, Transcript>(air, &proof.as_ref(), params)
        }
        Some(DigestMode::Sha3_384) => {
            let proof =
                StarkProof384::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
            verify_inner::<A, MerkleTree384, Transcript384>(air, &proof.as_ref(), params)
        }
        Some(DigestMode::Rpo256) => {
            let proof =
                StarkProofRpo::from_bytes(&envelope.payload).ok_or(VerifyError::Malformed)?;
            verify_inner::<A, RpoMerkleTree, RpoTranscript>(air, &proof.as_ref(), params)
        }
        None => Err(VerifyError::BadStatement),
    }
}

pub(crate) fn verify_inner<A: Air, M: DigestTree, T: FiatShamirTranscript>(
    air: &A,
    proof: &ProofRef<'_, M::Digest>,
    params: &StarkParams,
) -> Result<(), VerifyError> {
    let lay = Layout::new(air, params).map_err(|_| VerifyError::BadStatement)?;
    let (n, lde, w) = (lay.n, lay.lde, lay.width);
    let half = lde / 2;
    if proof.ood_trace.len() != w
        || proof.ood_trace_next.len() != w
        || proof.ood_composition.len() != lay.chunks
        || proof.fri_roots.len() != lay.fri_layers
        || proof.fri_remainder.len() != lay.remainder_len
    {
        return Err(VerifyError::Malformed);
    }

    let mut tr = lay.init_transcript::<_, T>(air, params);
    M::absorb_digest(proof.trace_root, &mut tr);
    let alphas: Vec<Fp3> = (0..lay.num_constraints).map(|_| tr.draw_fp3()).collect();
    let betas: Vec<Fp3> = (0..lay.boundaries.len()).map(|_| tr.draw_fp3()).collect();
    M::absorb_digest(proof.composition_root, &mut tr);
    let z = loop {
        let z = tr.draw_fp3();
        if z.pow(n as u64) != Fp3::ONE && z.pow(lde as u64) != Fp3::from(lay.offset.pow(lde as u64))
        {
            break z;
        }
    };
    let zg = z.mul_base(lay.g);

    // The constraints, evaluated at z from the claimed trace values, must match the claimed
    // composition chunks: H(z) = sum_j z^(j * chunk_size) H_j(z).
    let h = lay.composition_at(
        air,
        &alphas,
        &betas,
        proof.ood_trace,
        proof.ood_trace_next,
        z,
    );
    let z_chunk = z.pow(lay.chunk_size as u64);
    let claimed = eval(proof.ood_composition, z_chunk);
    if h != claimed {
        return Err(VerifyError::OodMismatch);
    }
    let mut ood_elems = Vec::with_capacity(
        (proof.ood_trace.len() + proof.ood_trace_next.len() + proof.ood_composition.len()) * 3,
    );
    for e in proof
        .ood_trace
        .iter()
        .chain(proof.ood_trace_next)
        .chain(proof.ood_composition)
    {
        ood_elems.extend_from_slice(&e.0);
    }
    tr.absorb_elements(&ood_elems);

    let a: Vec<Fp3> = (0..w).map(|_| tr.draw_fp3()).collect();
    let a_next: Vec<Fp3> = (0..w).map(|_| tr.draw_fp3()).collect();
    let b: Vec<Fp3> = (0..lay.chunks).map(|_| tr.draw_fp3()).collect();
    let mut fri_betas = Vec::with_capacity(lay.fri_layers + 1);
    for root in proof.fri_roots {
        fri_betas.push(tr.draw_fp3());
        M::absorb_digest(root, &mut tr);
    }
    fri_betas.push(tr.draw_fp3());
    let mut rem_elems = Vec::with_capacity(proof.fri_remainder.len() * 3);
    proof
        .fri_remainder
        .iter()
        .for_each(|c| rem_elems.extend_from_slice(&c.0));
    tr.absorb_elements(&rem_elems);
    if !tr.check_pow(proof.pow_nonce, params.grinding_bits) {
        return Err(VerifyError::ProofOfWork);
    }
    let positions: Vec<usize> = (0..params.queries).map(|_| tr.draw_index(half)).collect();

    // Layer sizes: the uncommitted layer 0 (pairs), then each committed FRI layer (cosets).
    let arity = lay.fri_arity;
    let mut layer_leaves = Vec::with_capacity(lay.fri_layers);
    let mut size = half;
    for _ in 0..lay.fri_layers {
        layer_leaves.push(size / arity);
        size /= arity;
    }
    let leaves = query_leaves(&positions, &layer_leaves);

    // Check every batched opening shape BEFORE allocating/serializing opening bytes.
    let comp_width = lay.chunks + 1;
    let expected_trace_vals = leaves[0]
        .len()
        .checked_mul(2)
        .and_then(|v| v.checked_mul(w));
    let expected_comp_vals = leaves[0]
        .len()
        .checked_mul(2)
        .and_then(|v| v.checked_mul(comp_width));
    if proof.fri.len() != lay.fri_layers
        || expected_trace_vals != Some(proof.trace.values.len())
        || expected_comp_vals != Some(proof.composition.values.len())
        || proof.fri.iter().enumerate().any(|(k, opening)| {
            leaves[k + 1].len().checked_mul(arity) != Some(opening.values.len())
        })
    {
        return Err(VerifyError::BadOpening);
    }

    // Check every batched opening against its commitment.
    let check = |root: &M::Digest,
                 depth: usize,
                 idx: &[usize],
                 values: &[u8],
                 per_leaf: usize,
                 batch_proof: &[M::Digest]| {
        values.len() == idx.len() * per_leaf
            && M::verify_batch(
                root,
                depth,
                &idx.iter()
                    .zip(values.chunks_exact(per_leaf.max(1)))
                    .map(|(&i, v)| (i, v))
                    .collect::<Vec<_>>(),
                batch_proof,
            )
    };
    let elem_bytes = |es: &[Fp3]| row_bytes(es, &[]);
    let trace_bytes = row_bytes(proof.trace.values, &[]);
    let comp_bytes = elem_bytes(proof.composition.values);
    let depth0 = half.trailing_zeros() as usize;
    if !check(
        proof.trace_root,
        depth0,
        &leaves[0],
        &trace_bytes,
        2 * w * Fp::BYTES,
        proof.trace.proof,
    ) || !check(
        proof.composition_root,
        depth0,
        &leaves[0],
        &comp_bytes,
        2 * comp_width * Fp3::BYTES,
        proof.composition.proof,
    ) {
        return Err(VerifyError::BadOpening);
    }
    for (k, opening) in proof.fri.iter().enumerate() {
        if !check(
            &proof.fri_roots[k],
            layer_leaves[k].trailing_zeros() as usize,
            &leaves[k + 1],
            &elem_bytes(opening.values),
            arity * Fp3::BYTES,
            opening.proof,
        ) {
            return Err(VerifyError::BadOpening);
        }
    }
    let find = |idx: &[usize], i: usize| idx.binary_search(&i).unwrap();

    let deep_with_inv = |row: &[Fp], comp: &[Fp3], inv_xe_z: Fp3, inv_xe_zg: Fp3| -> Fp3 {
        let mut at_z = Fp3::ZERO;
        let mut at_zg = Fp3::ZERO;
        for c in 0..w {
            let t = Fp3::from(row[c]);
            at_z += a[c] * (t - proof.ood_trace[c]);
            at_zg += a_next[c] * (t - proof.ood_trace_next[c]);
        }
        for j in 0..lay.chunks {
            at_z += b[j] * (comp[j] - proof.ood_composition[j]);
        }
        at_z * inv_xe_z + at_zg * inv_xe_zg + comp[lay.chunks]
    };

    // Precompute `x = offset * w^p` and invert all `4 * queries` `(+-xe - z)`, `(+-xe - zg)`
    // extension-field denominators with a single Montgomery `batch_inverse` pass:
    let mut query_xs = Vec::with_capacity(positions.len());
    let mut deep_denoms = Vec::with_capacity(positions.len() * 4);
    for &p in &positions {
        let x = lay.offset * lay.w.pow(p as u64);
        let xe = Fp3::from(x);
        let neg_xe = Fp3::from(-x);
        query_xs.push(x);
        deep_denoms.push(xe - z);
        deep_denoms.push(xe - zg);
        deep_denoms.push(neg_xe - z);
        deep_denoms.push(neg_xe - zg);
    }
    let inv_deep_denoms = batch_inverse(&deep_denoms);

    for (q, &p) in positions.iter().enumerate() {
        // Layer 0: the DEEP polynomial at x and -x, from the trace and composition openings.
        let i = find(&leaves[0], p);
        let row = &proof.trace.values[i * 2 * w..(i + 1) * 2 * w];
        let comp = &proof.composition.values[i * 2 * comp_width..(i + 1) * 2 * comp_width];
        let x = query_xs[q];
        let inv_base = 4 * q;
        let pair = [
            deep_with_inv(
                &row[..w],
                &comp[..comp_width],
                inv_deep_denoms[inv_base],
                inv_deep_denoms[inv_base + 1],
            ),
            deep_with_inv(
                &row[w..],
                &comp[comp_width..],
                inv_deep_denoms[inv_base + 2],
                inv_deep_denoms[inv_base + 3],
            ),
        ];
        let mut value = fri::fold_coset(&pair, x, fri_betas[0]);
        let mut layer_offset = lay.offset.square();
        let mut layer_root = lay.w.square();
        let mut pos = p;
        for k in 0..lay.fri_layers {
            let cosets = layer_leaves[k];
            let leaf = pos % cosets;
            let j = find(&leaves[k + 1], leaf);
            let coset = &proof.fri[k].values[j * arity..(j + 1) * arity];
            if coset[pos / cosets] != value {
                return Err(VerifyError::FriMismatch);
            }
            let x = layer_offset * layer_root.pow(leaf as u64);
            value = fri::fold_coset(coset, x, fri_betas[k + 1]);
            layer_offset = layer_offset.pow(arity as u64);
            layer_root = layer_root.pow(arity as u64);
            pos = leaf;
        }
        let y = layer_offset * layer_root.pow(pos as u64);
        if eval(proof.fri_remainder, Fp3::from(y)) != value {
            return Err(VerifyError::FriMismatch);
        }
    }
    Ok(())
}
