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

//! **Quantum-Binding `RPO-256` Merkle-Sum Tree + STARK Proof-of-Reserves**
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #8, `CLAIM-SAFE-08`).
//!
//! Replaces Curve25519 Pedersen commitments (whose **binding** property breaks once Shor's
//! algorithm computes $\log_G(H)$, allowing an insolvent exchange to open a commitment to a
//! negative debt) with **100% hash-based `RPO-256` Merkle-sum commitments and a deterministic
//! Goldilocks STARK solvency AIR**:
//!
//! 1. **Quantum-Binding Customer Merkle-Sum Tree ([`PqCustomerTree`]):**
//!    - Every leaf `(customer_tag, balance_bits, salt)` commits via `RPO-256` in
//!      [`PQ_RES_LEAF_DOMAIN`] with `balance_bits in [0, 2^60)` and distinct `customer_tag`s.
//!    - Every internal node hashes its child digests in [`PQ_RES_NODE_DOMAIN`] and then commits
//!      to `(children_digest, [left_sum, right_sum, left_sum + right_sum, 0])` in
//!      [`PQ_RES_SUM_DOMAIN`], enforcing `0 <= left_sum, right_sum, parent_sum < 2^60` at every
//!      step verified by customers ([`PqCustomerReserveEntry::verify_against_root`]).
//! 2. **Algebraically-Bound Zero-Knowledge STARK Solvency Circuit (`PqSolvencyAir`):**
//!    Proves via `xcr_stark::prove` (`DEEP-ALI + FRI` over Goldilocks $p = 2^{64} - 2^{32} + 1$)
//!    that the custodian knows secret `(root_children_digest, left_sum, right_sum, surplus,
//!    blind[3])` such that:
//!    - **Cycle 0 (`rows 0..=7`):** `RPO_merge(root_children_digest, [left_sum, right_sum,
//!      left_sum + right_sum, 0]; PQ_RES_SUM_DOMAIN) == statement.customer_tree_root`, binding the
//!      Merkle-sum root directly to `total_liabilities = left_sum + right_sum`,
//!    - **Cycle 1 (`rows 8..=15`):** `RPO_merge([left_sum + right_sum, blind0, blind1, blind2],
//!      [public_assets_bits, 0, 0, 0]; PQ_SOLVENCY_DOMAIN) == statement.liability_commitment`,
//!    - **60-bit Range Proofs (`rows 0..=60`):** `left_sum`, `right_sum`, and `surplus` each
//!      decompose into 60 boolean bits (`in [0, 2^60)`), preventing negative modular wraparound,
//!    - **Exact Integer Solvency (`row 60`):** `left_sum + right_sum + surplus ==
//!      public_assets_bits` (exact over $\mathbb{Z}$ because $3 \cdot (2^{60} - 1) < 2^{62} < p$).
//! 3. **Byte-for-Byte Determinism:** All blinding field elements (via unbiased rejection sampling)
//!    and STARK zero-knowledge masks are derived deterministically from `blind_seed`, producing
//!    byte-for-byte identical proofs across runs, core counts, and platforms.

use xcr_crypto::{ct_eq_slice, domain_hash, zeroize_bytes, zeroize_slice};

use crate::pool::{
    MAX_NOTE_VALUE, NF_DOMAIN, VALUE_BITS, digest_bytes, digest_from_bytes, zeroize_fp4,
};
use xcr_stark::air::{Air, BoundaryConstraint};
use xcr_stark::field::{FieldElement, Fp, P};
use xcr_stark::proof::StarkProof;
use xcr_stark::rpo::{self, CAPACITY_START, Digest, NUM_ROUNDS, STATE_WIDTH};
use xcr_stark::rpo_air::{CYCLE, round_constraints, round_periodic_columns};
use xcr_stark::{StarkError, StarkParams, VerifyError, prove, verify};

pub const PQ_RES_LEAF_DOMAIN: u64 = 0x5051_5231;
pub const PQ_RES_NODE_DOMAIN: u64 = 0x5051_5232;
pub const PQ_SOLVENCY_DOMAIN: u64 = 0x5051_5233;
pub const PQ_RES_SUM_DOMAIN: u64 = 0x5051_5234;

// Preserve the pool-wide domain-separation invariant (`notes.rs`): every non-nullifier RPO domain
// tag stays strictly below `NF_DOMAIN` (`2^32`).
const _: () = assert!(PQ_RES_LEAF_DOMAIN < NF_DOMAIN);
const _: () = assert!(PQ_RES_NODE_DOMAIN < NF_DOMAIN);
const _: () = assert!(PQ_SOLVENCY_DOMAIN < NF_DOMAIN);
const _: () = assert!(PQ_RES_SUM_DOMAIN < NF_DOMAIN);

/// Maximum Merkle-sum tree height (`2^32` leaves, matching `leaf_index: u32`).
pub const MAX_CUSTOMER_TREE_DEPTH: usize = 32;

const TRACE_ROWS: usize = 64;
const COL_ACC_LEFT: usize = 12;
const COL_BIT_LEFT: usize = 13;
const COL_ACC_RIGHT: usize = 14;
const COL_BIT_RIGHT: usize = 15;
const COL_ACC_S: usize = 16;
const COL_BIT_S: usize = 17;
const COL_LEFT_CONST: usize = 18;
const COL_RIGHT_CONST: usize = 19;
const TRACE_WIDTH: usize = 20;

/// Periodic selector indices after the 25 `rpo_air::round_periodic_columns()` (`0..25`).
const P_RPO_ACTIVE: usize = 25;
const P_BITS_ACTIVE: usize = 26;
const P_AT_ROW0: usize = 27;
const P_AT_ROW8: usize = 28;
const P_AT_ROW60: usize = 29;

///Encoded byte length of [`PqSolvencyStatement`]: two 32-byte RPO digests + 8-byte `u64`.
pub const PQ_SOLVENCY_STATEMENT_BYTES: usize = 72;

/// Computes the RPO commitment to `(total_liabilities, blind, public_assets_bits)`.
pub fn solvency_liability_commitment(
    total_liabilities: u64,
    blind: &[Fp; 3],
    public_assets_bits: u64,
) -> Digest {
    let left = [Fp::new(total_liabilities), blind[0], blind[1], blind[2]];
    let right = [Fp::new(public_assets_bits), Fp::ZERO, Fp::ZERO, Fp::ZERO];
    rpo::merge_in_domain(&left, &right, Fp::new(PQ_SOLVENCY_DOMAIN))
}

/// Computes a single customer's quantum-binding `RPO-256` leaf commitment.
pub fn customer_leaf_commitment(
    customer_tag: &Digest,
    balance_bits: u64,
    salt: &[Fp; 3],
) -> Digest {
    let right = [Fp::new(balance_bits), salt[0], salt[1], salt[2]];
    rpo::merge_in_domain(customer_tag, &right, Fp::new(PQ_RES_LEAF_DOMAIN))
}

/// Compresses two child node hashes in [`PQ_RES_NODE_DOMAIN`].
#[inline]
pub fn merge_customer_nodes(left: &Digest, right: &Digest) -> Digest {
    rpo::merge_in_domain(left, right, Fp::new(PQ_RES_NODE_DOMAIN))
}

/// Merges two Merkle-sum child nodes `(left_hash, left_sum_bits)` and
/// `(right_hash, right_sum_bits)` into `(parent_hash, parent_sum_bits)`, rejecting any negative/
/// overflowing sum past [`MAX_NOTE_VALUE`] (`2^60 - 1`).
#[inline]
pub fn merge_customer_sum_nodes(
    left_hash: &Digest,
    left_sum_bits: u64,
    right_hash: &Digest,
    right_sum_bits: u64,
) -> Option<(Digest, u64)> {
    if left_sum_bits > MAX_NOTE_VALUE || right_sum_bits > MAX_NOTE_VALUE {
        return None;
    }
    let parent_sum_bits = left_sum_bits.checked_add(right_sum_bits)?;
    if parent_sum_bits > MAX_NOTE_VALUE {
        return None;
    }
    let children_digest = merge_customer_nodes(left_hash, right_hash);
    let sum_block = [
        Fp::new(left_sum_bits),
        Fp::new(right_sum_bits),
        Fp::new(parent_sum_bits),
        Fp::ZERO,
    ];
    let parent_hash =
        rpo::merge_in_domain(&children_digest, &sum_block, Fp::new(PQ_RES_SUM_DOMAIN));
    Some((parent_hash, parent_sum_bits))
}

/// Alias for [`merge_customer_sum_nodes`]: merges two `(hash, sum_u64)` Merkle-sum nodes with
/// checked addition and 60-bit overflow rejection.
#[inline]
pub fn rpo_merge_sum(
    left_hash: &Digest,
    left_sum_bits: u64,
    right_hash: &Digest,
    right_sum_bits: u64,
) -> Option<(Digest, u64)> {
    merge_customer_sum_nodes(left_hash, left_sum_bits, right_hash, right_sum_bits)
}

/// Sibling hash and non-negative subtree liability sum along a customer's Merkle-sum opening path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqCustomerSumSibling {
    pub hash: Digest,
    pub sum_bits: u64,
}

/// Individual customer Merkle-sum opening inside a post-quantum [`PqCustomerTree`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCustomerReserveEntry {
    pub leaf_index: u32,
    pub customer_tag: Digest,
    pub balance_bits: u64,
    pub salt: [Fp; 3],
    pub siblings: Vec<PqCustomerSumSibling>,
}

impl PqCustomerReserveEntry {
    /// Verifies that this customer's `(customer_tag, balance_bits, salt)` is committed at its
    /// canonical `leaf_index` inside `expected_customer_root`, and that every sibling subtree sum
    /// along the path is in `[0, 2^60)` without overflow.
    pub fn verify_against_root(&self, expected_customer_root: &Digest) -> bool {
        if self.customer_tag == [Fp::ZERO; 4]
            || self.balance_bits > MAX_NOTE_VALUE
            || !(1..=MAX_CUSTOMER_TREE_DEPTH).contains(&self.siblings.len())
            || self.siblings.len() > 64
            || (self.leaf_index as u64)
                .checked_shr(self.siblings.len() as u32)
                .unwrap_or(0)
                != 0
        {
            return false;
        }
        let mut cur_hash =
            customer_leaf_commitment(&self.customer_tag, self.balance_bits, &self.salt);
        let mut cur_sum = self.balance_bits;
        let mut idx = self.leaf_index as u64;
        for sib in &self.siblings {
            let merged = if (idx & 1) == 0 {
                merge_customer_sum_nodes(&cur_hash, cur_sum, &sib.hash, sib.sum_bits)
            } else {
                merge_customer_sum_nodes(&sib.hash, sib.sum_bits, &cur_hash, cur_sum)
            };
            let Some((next_hash, next_sum)) = merged else {
                return false;
            };
            cur_hash = next_hash;
            cur_sum = next_sum;
            idx >>= 1;
        }
        if idx != 0 {
            return false;
        }
        let actual = digest_bytes(&cur_hash);
        let expected = digest_bytes(expected_customer_root);
        ct_eq_slice(&actual, &expected)
    }
}

/// Built `RPO-256` Merkle-sum customer liability tree, carrying the public `root` and
/// `total_liabilities` together with the root compression witness consumed by
/// [`prove_pq_solvency`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqCustomerTree {
    pub root: Digest,
    pub total_liabilities: u64,
    root_children_digest: Digest,
    left_sum_bits: u64,
    right_sum_bits: u64,
}

/// Builds a binary `RPO-256` Merkle-sum customer liability tree and returns
/// `(tree, customer_entries)`.
pub fn build_pq_customer_tree(
    customers: &[(Digest, u64, [Fp; 3])],
) -> Result<(PqCustomerTree, Vec<PqCustomerReserveEntry>), &'static str> {
    if customers.is_empty() {
        return Err("at least one customer liability entry is required");
    }
    if customers.len() > (1usize << 31) {
        return Err("customer count exceeds canonical Merkle-sum tree capacity");
    }
    if customers.iter().any(|(tag, _, _)| *tag == [Fp::ZERO; 4]) {
        return Err("all-zero customer tag is reserved for internal tree padding");
    }

    // Deterministically reject duplicate `customer_tag` entries without HashMap nondeterminism.
    let mut sorted_tags: Vec<[u8; 32]> = customers
        .iter()
        .map(|(tag, _, _)| digest_bytes(tag))
        .collect();
    sorted_tags.sort_unstable();
    if sorted_tags.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("duplicate customer tag in liability tree");
    }

    let mut total: u64 = 0;
    for &(_, bal, _) in customers {
        if bal > MAX_NOTE_VALUE {
            return Err("customer balance exceeds 60-bit bound");
        }
        total = total
            .checked_add(bal)
            .ok_or("total customer liabilities overflow u64")?;
        if total > MAX_NOTE_VALUE {
            return Err("total customer liabilities exceed 60-bit STARK bound");
        }
    }

    let padded = customers.len().max(2).next_power_of_two();
    let mut leaves = Vec::with_capacity(padded);
    for &(tag, bal, salt) in customers {
        leaves.push((customer_leaf_commitment(&tag, bal, &salt), bal));
    }
    let empty_leaf = customer_leaf_commitment(&[Fp::ZERO; 4], 0, &[Fp::ZERO; 3]);
    leaves.resize(padded, (empty_leaf, 0));

    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.as_chunks::<2>().0 {
            let (l_hash, l_sum) = pair[0];
            let (r_hash, r_sum) = pair[1];
            let merged = merge_customer_sum_nodes(&l_hash, l_sum, &r_hash, r_sum)
                .ok_or("Merkle-sum node overflowed 60-bit STARK bound")?;
            next.push(merged);
        }
        levels.push(next);
    }

    let depth = levels.len() - 1;
    let top_children = &levels[depth - 1];
    debug_assert_eq!(top_children.len(), 2);
    let (left_hash, left_sum_bits) = top_children[0];
    let (right_hash, right_sum_bits) = top_children[1];
    let root_children_digest = merge_customer_nodes(&left_hash, &right_hash);
    let (root, root_sum) = levels[depth][0];
    debug_assert_eq!(root_sum, total);

    let mut entries = Vec::with_capacity(customers.len());
    for (i, &(customer_tag, balance_bits, salt)) in customers.iter().enumerate() {
        let mut siblings = Vec::with_capacity(depth);
        let mut idx = i;
        for lvl in levels.iter().take(depth) {
            let (hash, sum_bits) = lvl[idx ^ 1];
            siblings.push(PqCustomerSumSibling { hash, sum_bits });
            idx >>= 1;
        }
        entries.push(PqCustomerReserveEntry {
            leaf_index: i as u32,
            customer_tag,
            balance_bits,
            salt,
            siblings,
        });
    }

    let tree = PqCustomerTree {
        root,
        total_liabilities: total,
        root_children_digest,
        left_sum_bits,
        right_sum_bits,
    };
    Ok((tree, entries))
}

/// Public statement proven by [`PqSolvencyProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqSolvencyStatement {
    pub customer_tree_root: Digest,
    pub liability_commitment: Digest,
    pub public_assets_bits: u64,
}

impl PqSolvencyStatement {
    /// Canonical 72-byte encoding (`customer_tree_root || liability_commitment || public_assets_bits`).
    pub fn to_bytes(&self) -> [u8; PQ_SOLVENCY_STATEMENT_BYTES] {
        let mut out = [0u8; PQ_SOLVENCY_STATEMENT_BYTES];
        out[..32].copy_from_slice(&digest_bytes(&self.customer_tree_root));
        out[32..64].copy_from_slice(&digest_bytes(&self.liability_commitment));
        out[64..72].copy_from_slice(&self.public_assets_bits.to_le_bytes());
        out
    }

    /// Parses a canonical 72-byte statement, rejecting non-canonical field elements or
    /// `public_assets_bits > MAX_NOTE_VALUE`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PQ_SOLVENCY_STATEMENT_BYTES {
            return None;
        }
        let customer_tree_root = digest_from_bytes(&bytes[..32])?;
        let liability_commitment = digest_from_bytes(&bytes[32..64])?;
        let public_assets_bits = u64::from_le_bytes(bytes[64..72].try_into().ok()?);
        if public_assets_bits > MAX_NOTE_VALUE {
            return None;
        }
        Some(Self {
            customer_tree_root,
            liability_commitment,
            public_assets_bits,
        })
    }
}

/// Post-quantum STARK proof that the Merkle-sum root `customer_tree_root` has
/// `0 <= total_liabilities <= public_assets_bits`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSolvencyProof {
    pub statement: PqSolvencyStatement,
    pub stark_proof: StarkProof,
}

impl PqSolvencyProof {
    /// Deterministic byte encoding (`72-byte statement || StarkProof::to_bytes()`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let proof_bytes = self.stark_proof.to_bytes();
        let mut out = Vec::with_capacity(PQ_SOLVENCY_STATEMENT_BYTES + proof_bytes.len());
        out.extend_from_slice(&self.statement.to_bytes());
        out.extend_from_slice(&proof_bytes);
        out
    }

    /// Parses a [`PqSolvencyProof`] encoded by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < PQ_SOLVENCY_STATEMENT_BYTES {
            return None;
        }
        let statement = PqSolvencyStatement::from_bytes(&bytes[..PQ_SOLVENCY_STATEMENT_BYTES])?;
        let stark_proof = StarkProof::from_bytes(&bytes[PQ_SOLVENCY_STATEMENT_BYTES..])?;
        Some(Self {
            statement,
            stark_proof,
        })
    }
}

struct PqSolvencyAir {
    statement: PqSolvencyStatement,
}

impl Air for PqSolvencyAir {
    fn id(&self) -> &'static str {
        crate::closed_pool_freeze::PQ_SOLVENCY_AIR_ID
    }

    fn width(&self) -> usize {
        TRACE_WIDTH
    }

    fn trace_rows(&self) -> usize {
        TRACE_ROWS
    }

    fn constraint_degree(&self) -> usize {
        8
    }

    fn num_constraints(&self) -> usize {
        // 12 RPO round constraints
        // + 3 booleanity (`left_sum`, `right_sum`, `surplus` bits)
        // + 3 60-bit MSB-to-LSB accumulators
        // + 2 constant witness columns (`COL_LEFT_CONST`, `COL_RIGHT_CONST`)
        // + 3 row-0 Merkle-sum root input links (`left_sum`, `right_sum`, `left_sum + right_sum`)
        // + 1 row-8 liability-commitment input link (`left_sum + right_sum`)
        // + 3 row-60 range & solvency checks
        // = 27 constraints.
        27
    }

    fn periodic_columns(&self) -> Vec<Vec<Fp>> {
        let mut cols = round_periodic_columns();

        // Cycle 0 (`0..7`) hashes the Merkle-sum root; Cycle 1 (`8..15`) hashes `liability_commitment`.
        let mut rpo_active = vec![Fp::ZERO; TRACE_ROWS];
        for slot in rpo_active.iter_mut().take(NUM_ROUNDS) {
            *slot = Fp::ONE;
        }
        for slot in rpo_active.iter_mut().skip(CYCLE).take(NUM_ROUNDS) {
            *slot = Fp::ONE;
        }

        let mut bits_active = vec![Fp::ZERO; TRACE_ROWS];
        for slot in bits_active.iter_mut().take(VALUE_BITS) {
            *slot = Fp::ONE;
        }

        let mut at_row0 = vec![Fp::ZERO; TRACE_ROWS];
        at_row0[0] = Fp::ONE;
        let mut at_row8 = vec![Fp::ZERO; TRACE_ROWS];
        at_row8[CYCLE] = Fp::ONE;
        let mut at_row60 = vec![Fp::ZERO; TRACE_ROWS];
        at_row60[VALUE_BITS] = Fp::ONE;

        cols.push(rpo_active);
        cols.push(bits_active);
        cols.push(at_row0);
        cols.push(at_row8);
        cols.push(at_row60);
        cols
    }

    fn evaluate<E: FieldElement>(&self, cur: &[E], next: &[E], periodic: &[E], out: &mut [E]) {
        let ark1 = &periodic[1..1 + STATE_WIDTH];
        let ark2 = &periodic[1 + STATE_WIDTH..1 + 2 * STATE_WIDTH];
        let k_rpo = periodic[P_RPO_ACTIVE];
        let k_bits = periodic[P_BITS_ACTIVE];
        let k_row0 = periodic[P_AT_ROW0];
        let k_row8 = periodic[P_AT_ROW8];
        let k_row60 = periodic[P_AT_ROW60];

        let rpo_c = round_constraints(cur, next, ark1, ark2);
        for j in 0..STATE_WIDTH {
            out[j] = rpo_c[j] * k_rpo;
        }

        let one = E::from(Fp::ONE);
        let two = E::from(Fp::new(2));

        // Booleanity on all three bit columns across every row:
        out[12] = cur[COL_BIT_LEFT] * (cur[COL_BIT_LEFT] - one);
        out[13] = cur[COL_BIT_RIGHT] * (cur[COL_BIT_RIGHT] - one);
        out[14] = cur[COL_BIT_S] * (cur[COL_BIT_S] - one);

        // 60-bit MSB-to-LSB accumulation on rows `0..60`, held constant on `60..64`:
        let hold_bits = one - k_bits;
        out[15] = k_bits * (next[COL_ACC_LEFT] - (cur[COL_ACC_LEFT] * two + cur[COL_BIT_LEFT]))
            + hold_bits * (next[COL_ACC_LEFT] - cur[COL_ACC_LEFT]);
        out[16] = k_bits * (next[COL_ACC_RIGHT] - (cur[COL_ACC_RIGHT] * two + cur[COL_BIT_RIGHT]))
            + hold_bits * (next[COL_ACC_RIGHT] - cur[COL_ACC_RIGHT]);
        out[17] = k_bits * (next[COL_ACC_S] - (cur[COL_ACC_S] * two + cur[COL_BIT_S]))
            + hold_bits * (next[COL_ACC_S] - cur[COL_ACC_S]);

        // Constant root child sum columns across all rows:
        out[18] = next[COL_LEFT_CONST] - cur[COL_LEFT_CONST];
        out[19] = next[COL_RIGHT_CONST] - cur[COL_RIGHT_CONST];

        // Row 0 links Cycle 0's `sum_block = [left_sum, right_sum, left_sum + right_sum, 0]`:
        let total_const = cur[COL_LEFT_CONST] + cur[COL_RIGHT_CONST];
        out[20] = k_row0 * (cur[4] - cur[COL_LEFT_CONST]);
        out[21] = k_row0 * (cur[5] - cur[COL_RIGHT_CONST]);
        out[22] = k_row0 * (cur[6] - total_const);

        // Row 8 links Cycle 1's `solvency_liability_commitment` input `cur[0]` to `left_sum + right_sum`:
        out[23] = k_row8 * (cur[0] - total_const);

        // Row 60 proves `left_sum, right_sum in [0, 2^60)` and `left_sum + right_sum + surplus == public_assets`:
        let pub_assets = E::from(Fp::new(self.statement.public_assets_bits));
        out[24] = k_row60 * (cur[COL_ACC_LEFT] - cur[COL_LEFT_CONST]);
        out[25] = k_row60 * (cur[COL_ACC_RIGHT] - cur[COL_RIGHT_CONST]);
        out[26] = k_row60 * (cur[COL_ACC_LEFT] + cur[COL_ACC_RIGHT] + cur[COL_ACC_S] - pub_assets);
    }

    fn boundaries(&self) -> Vec<BoundaryConstraint> {
        let mut b = Vec::with_capacity(24);

        // Cycle 0 (`row 0`): Merkle-sum root padding element `cur[7] = 0` and domain `PQ_RES_SUM_DOMAIN`:
        for col in [7, CAPACITY_START, CAPACITY_START + 2, CAPACITY_START + 3] {
            b.push(BoundaryConstraint {
                column: col,
                row: 0,
                value: Fp::ZERO,
            });
        }
        b.push(BoundaryConstraint {
            column: CAPACITY_START + 1,
            row: 0,
            value: Fp::new(PQ_RES_SUM_DOMAIN),
        });

        // Cycle 0 (`row 7`): RPO digest output MUST equal `statement.customer_tree_root`:
        for (j, &val) in self.statement.customer_tree_root.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: j,
                row: NUM_ROUNDS,
                value: val,
            });
        }

        // Cycle 1 (`row 8`): right rate `[public_assets, 0, 0, 0]` and domain `PQ_SOLVENCY_DOMAIN`:
        b.push(BoundaryConstraint {
            column: 4,
            row: CYCLE,
            value: Fp::new(self.statement.public_assets_bits),
        });
        for col in [
            5,
            6,
            7,
            CAPACITY_START,
            CAPACITY_START + 2,
            CAPACITY_START + 3,
        ] {
            b.push(BoundaryConstraint {
                column: col,
                row: CYCLE,
                value: Fp::ZERO,
            });
        }
        b.push(BoundaryConstraint {
            column: CAPACITY_START + 1,
            row: CYCLE,
            value: Fp::new(PQ_SOLVENCY_DOMAIN),
        });

        // Cycle 1 (`row 15`): RPO digest output MUST equal `statement.liability_commitment`:
        for (j, &val) in self.statement.liability_commitment.iter().enumerate() {
            b.push(BoundaryConstraint {
                column: j,
                row: CYCLE + NUM_ROUNDS,
                value: val,
            });
        }

        // Accumulators start at 0 at row 0:
        for col in [COL_ACC_LEFT, COL_ACC_RIGHT, COL_ACC_S] {
            b.push(BoundaryConstraint {
                column: col,
                row: 0,
                value: Fp::ZERO,
            });
        }
        b
    }

    fn public_inputs(&self) -> Vec<u8> {
        self.statement.to_bytes().to_vec()
    }
}

/// Unbiased rejection-sampled derivation of 3 Goldilocks blinding field elements from `blind_seed`.
fn derive_unbiased_blind(blind_seed: &[u8; 32]) -> [Fp; 4] {
    let mut out = [Fp::ZERO; 4];
    let mut counter = 0u64;
    let mut idx = 0usize;
    while idx < 3 {
        let mut digest = domain_hash(
            "XCR.PQ_RESERVES.BLIND.V2",
            &[blind_seed, &counter.to_le_bytes()],
        );
        counter += 1;
        for chunk in digest.0.as_chunks::<8>().0 {
            let candidate = u64::from_le_bytes(*chunk);
            if candidate < P && idx < 3 {
                out[idx] = Fp::new(candidate);
                idx += 1;
            }
        }
        zeroize_bytes(&mut digest.0);
    }
    out
}

/// Populates the 20-column execution trace for `PqSolvencyAir`.
fn build_solvency_trace(
    root_children_digest: &Digest,
    left_sum_bits: u64,
    right_sum_bits: u64,
    total_liabilities: u64,
    surplus: u64,
    blind: &[Fp; 3],
    public_assets_bits: u64,
) -> Vec<Vec<Fp>> {
    let mut cols: Vec<Vec<Fp>> = (0..TRACE_WIDTH)
        .map(|_| vec![Fp::ZERO; TRACE_ROWS])
        .collect();

    let mut row_states = [[Fp::ZERO; STATE_WIDTH]; TRACE_ROWS];

    // Cycle 0 (`rows 0..=7`): Merkle-sum root compression in `PQ_RES_SUM_DOMAIN`.
    let mut state0 = [Fp::ZERO; STATE_WIDTH];
    state0[..4].copy_from_slice(root_children_digest);
    state0[4] = Fp::new(left_sum_bits);
    state0[5] = Fp::new(right_sum_bits);
    state0[6] = Fp::new(total_liabilities);
    state0[CAPACITY_START + 1] = Fp::new(PQ_RES_SUM_DOMAIN);
    for (r, slot) in row_states[..CYCLE].iter_mut().enumerate() {
        *slot = state0;
        if r < NUM_ROUNDS {
            rpo::apply_round(&mut state0, r);
        }
    }
    zeroize_slice(&mut state0);

    // Cycle 1 (`rows 8..=15`, held across `15..64`): `solvency_liability_commitment` in `PQ_SOLVENCY_DOMAIN`.
    let mut state1 = [Fp::ZERO; STATE_WIDTH];
    state1[0] = Fp::new(total_liabilities);
    state1[1] = blind[0];
    state1[2] = blind[1];
    state1[3] = blind[2];
    state1[4] = Fp::new(public_assets_bits);
    state1[CAPACITY_START + 1] = Fp::new(PQ_SOLVENCY_DOMAIN);
    for (offset, slot) in row_states[CYCLE..].iter_mut().enumerate() {
        *slot = state1;
        if offset < NUM_ROUNDS {
            rpo::apply_round(&mut state1, offset);
        }
    }
    zeroize_slice(&mut state1);

    for (j, col) in cols[..STATE_WIDTH].iter_mut().enumerate() {
        for (cell, row) in col.iter_mut().zip(row_states.iter()) {
            *cell = row[j];
        }
    }
    for row in &mut row_states {
        zeroize_slice(row);
    }

    // Fill 60-bit MSB-to-LSB accumulators across rows `0..60`:
    let mut acc_left = 0u64;
    let mut acc_right = 0u64;
    let mut acc_s = 0u64;
    for r in 0..TRACE_ROWS {
        cols[COL_ACC_LEFT][r] = Fp::new(acc_left);
        cols[COL_ACC_RIGHT][r] = Fp::new(acc_right);
        cols[COL_ACC_S][r] = Fp::new(acc_s);
        cols[COL_LEFT_CONST][r] = Fp::new(left_sum_bits);
        cols[COL_RIGHT_CONST][r] = Fp::new(right_sum_bits);
        if r < VALUE_BITS {
            let shift = VALUE_BITS - 1 - r;
            let bit_l = (left_sum_bits >> shift) & 1;
            let bit_r = (right_sum_bits >> shift) & 1;
            let bit_s = (surplus >> shift) & 1;
            cols[COL_BIT_LEFT][r] = Fp::new(bit_l);
            cols[COL_BIT_RIGHT][r] = Fp::new(bit_r);
            cols[COL_BIT_S][r] = Fp::new(bit_s);
            acc_left = (acc_left << 1) | bit_l;
            acc_right = (acc_right << 1) | bit_r;
            acc_s = (acc_s << 1) | bit_s;
        }
    }

    cols
}

/// Generates a deterministic, post-quantum zero-knowledge STARK solvency proof that the
/// Merkle-sum liability tree `customer_tree` satisfies `total_liabilities <= public_assets_bits`.
///
/// For fixed `(customer_tree, public_assets_bits, blind_seed)`, the returned [`PqSolvencyProof`]
/// is byte-for-byte identical across runs, thread counts, and platforms.
pub fn prove_pq_solvency(
    customer_tree: &PqCustomerTree,
    public_assets_bits: u64,
    blind_seed: &[u8; 32],
) -> Result<PqSolvencyProof, StarkError> {
    if customer_tree.left_sum_bits > MAX_NOTE_VALUE
        || customer_tree.right_sum_bits > MAX_NOTE_VALUE
        || customer_tree
            .left_sum_bits
            .checked_add(customer_tree.right_sum_bits)
            != Some(customer_tree.total_liabilities)
        || customer_tree.total_liabilities > MAX_NOTE_VALUE
    {
        return Err(StarkError::InvalidTrace(
            "customer Merkle-sum witness sums are inconsistent or exceed 60-bit bound",
        ));
    }
    let expected_root = rpo::merge_in_domain(
        &customer_tree.root_children_digest,
        &[
            Fp::new(customer_tree.left_sum_bits),
            Fp::new(customer_tree.right_sum_bits),
            Fp::new(customer_tree.total_liabilities),
            Fp::ZERO,
        ],
        Fp::new(PQ_RES_SUM_DOMAIN),
    );
    if !ct_eq_slice(
        &digest_bytes(&expected_root),
        &digest_bytes(&customer_tree.root),
    ) {
        return Err(StarkError::InvalidTrace(
            "customer Merkle-sum root does not match its root compression witness",
        ));
    }
    if public_assets_bits > MAX_NOTE_VALUE || customer_tree.total_liabilities > public_assets_bits {
        return Err(StarkError::InvalidTrace(
            "insolvent (`total_liabilities > public_assets_bits`) or exceeds 60-bit bound",
        ));
    }

    let surplus = public_assets_bits - customer_tree.total_liabilities;
    let mut blind_fp4 = derive_unbiased_blind(blind_seed);
    let mut blind = [blind_fp4[0], blind_fp4[1], blind_fp4[2]];
    let liability_commitment =
        solvency_liability_commitment(customer_tree.total_liabilities, &blind, public_assets_bits);

    let statement = PqSolvencyStatement {
        customer_tree_root: customer_tree.root,
        liability_commitment,
        public_assets_bits,
    };

    let mut cols = build_solvency_trace(
        &customer_tree.root_children_digest,
        customer_tree.left_sum_bits,
        customer_tree.right_sum_bits,
        customer_tree.total_liabilities,
        surplus,
        &blind,
        public_assets_bits,
    );
    zeroize_fp4(&mut blind_fp4);
    zeroize_slice(&mut blind);

    let stmt_bytes = statement.to_bytes();
    let mut stark_seed = domain_hash("XCR.PQ_RESERVES.STARK_MASK.V2", &[blind_seed, &stmt_bytes]);
    let air = PqSolvencyAir { statement };
    let res = prove(&air, &cols, &StarkParams::DEFAULT, stark_seed.0);

    // Volatile-wipe every secret witness trace column and seed buffer before returning.
    zeroize_bytes(&mut stark_seed.0);
    for col in &mut cols {
        zeroize_slice(col);
    }

    let stark_proof = res?;
    Ok(PqSolvencyProof {
        statement,
        stark_proof,
    })
}

fn prove_pq_solvency_seeded(
    customer_tree: &PqCustomerTree,
    public_assets_bits: u64,
    mut seed: [u8; 32],
) -> Result<PqSolvencyProof, StarkError> {
    let out = prove_pq_solvency(customer_tree, public_assets_bits, &seed);
    zeroize_bytes(&mut seed);
    out
}

/// Convenience wrapper around [`prove_pq_solvency`] drawing a fresh 32-byte blinding seed from
/// the operating-system CSPRNG (`xcr_crypto::os_random_32`).
pub fn prove_pq_solvency_with_os_rng(
    customer_tree: &PqCustomerTree,
    public_assets_bits: u64,
) -> Result<PqSolvencyProof, StarkError> {
    prove_pq_solvency_seeded(
        customer_tree,
        public_assets_bits,
        xcr_crypto::os_random_32(),
    )
}

/// Verifies a post-quantum STARK solvency proof (`PqSolvencyProof`) in `< 1 ms`.
pub fn verify_pq_solvency(proof: &PqSolvencyProof) -> Result<(), VerifyError> {
    if proof.statement.public_assets_bits > MAX_NOTE_VALUE {
        return Err(VerifyError::BadStatement);
    }
    let air = PqSolvencyAir {
        statement: proof.statement,
    };
    verify(&air, &proof.stark_proof, &StarkParams::DEFAULT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_customers() -> Vec<(Digest, u64, [Fp; 3])> {
        vec![
            (
                [Fp::new(101), Fp::new(1), Fp::ZERO, Fp::ZERO],
                40_000_000,
                [Fp::new(7); 3],
            ),
            (
                [Fp::new(202), Fp::new(2), Fp::ZERO, Fp::ZERO],
                55_000_000,
                [Fp::new(9); 3],
            ),
            (
                [Fp::new(303), Fp::new(3), Fp::ZERO, Fp::ZERO],
                25_000_000,
                [Fp::new(11); 3],
            ),
        ]
    }

    /// XCR-21: upgraded Merkle-sum solvency proofs have at least 100 bits of proven soundness.
    #[test]
    fn solvency_proofs_have_100_proven_bits() {
        let air = PqSolvencyAir {
            statement: PqSolvencyStatement {
                customer_tree_root: [Fp::ONE; 4],
                liability_commitment: [Fp::ONE; 4],
                public_assets_bits: 1,
            },
        };
        let r = StarkParams::DEFAULT.proven_security(&air).unwrap();
        assert!(r.proven_bits >= 100.0, "{r:?}");
    }

    #[test]
    fn merkle_sum_tree_rejects_duplicates_tampered_sums_and_index_aliasing() {
        let mut dup = sample_customers();
        dup.push((dup[0].0, 1_000, [Fp::new(99); 3]));
        assert!(build_pq_customer_tree(&dup).is_err());
        assert!(build_pq_customer_tree(&[([Fp::ZERO; 4], 0, [Fp::ZERO; 3])]).is_err());

        let (tree, entries) = build_pq_customer_tree(&sample_customers()).unwrap();
        assert_eq!(tree.total_liabilities, 120_000_000);
        for entry in &entries {
            assert!(entry.verify_against_root(&tree.root));
        }

        // Tampering with a sibling's `sum_bits` (splitting/under-reporting debt) fails verification:
        let mut bad_sum = entries[0].clone();
        bad_sum.siblings[0].sum_bits -= 1;
        assert!(!bad_sum.verify_against_root(&tree.root));

        let mut overflow_sum = entries[0].clone();
        overflow_sum.siblings[0].sum_bits = MAX_NOTE_VALUE;
        assert!(!overflow_sum.verify_against_root(&tree.root));

        // Non-canonical high bits in `leaf_index` (`leaf_index >= 2^depth`) are rejected:
        let mut aliased_idx = entries[0].clone();
        aliased_idx.leaf_index |= 1 << entries[0].siblings.len();
        assert!(!aliased_idx.verify_against_root(&tree.root));

        // Empty or over-deep sibling paths are rejected:
        let mut empty_path = entries[0].clone();
        empty_path.siblings.clear();
        assert!(!empty_path.verify_against_root(&tree.root));
    }

    #[test]
    fn insolvent_exchange_cannot_decouple_customer_root_or_wrap_negative_liabilities() {
        let (real_tree, real_entries) = build_pq_customer_tree(&sample_customers()).unwrap();
        assert_eq!(real_tree.total_liabilities, 120_000_000);

        // Solvent custodian (`150 XCR` >= `120 XCR`) succeeds, and proofs are byte-for-byte deterministic:
        let seed = [0x3c; 32];
        let proof_a = prove_pq_solvency(&real_tree, 150_000_000, &seed).unwrap();
        let proof_b = prove_pq_solvency(&real_tree, 150_000_000, &seed).unwrap();
        let bytes_a = proof_a.to_bytes();
        assert_eq!(bytes_a, proof_b.to_bytes());
        assert_eq!(
            PqSolvencyProof::from_bytes(&bytes_a).as_ref(),
            Some(&proof_a)
        );
        assert_eq!(verify_pq_solvency(&proof_a), Ok(()));

        // Direct shortfall (`100 XCR < 120 XCR`) is rejected:
        assert!(prove_pq_solvency(&real_tree, 100_000_000, &seed).is_err());

        // Regression for Audit Finding F-01 (`CLAIM-SAFE-08`):
        // 1. Forging a `PqCustomerTree` that pairs `real_tree.root` with `total_liabilities = 0`
        //    is rejected before proving AND fails the AIR constraints if proven raw!
        let forged_tree = PqCustomerTree {
            root: real_tree.root,
            total_liabilities: 0,
            root_children_digest: real_tree.root_children_digest,
            left_sum_bits: 0,
            right_sum_bits: 0,
        };
        assert!(prove_pq_solvency(&forged_tree, 50_000_000, &seed).is_err());

        let blind = [Fp::new(11), Fp::new(22), Fp::new(33)];
        let bad_stmt = PqSolvencyStatement {
            customer_tree_root: real_tree.root,
            liability_commitment: solvency_liability_commitment(0, &blind, 50_000_000),
            public_assets_bits: 50_000_000,
        };
        let bad_cols = build_solvency_trace(
            &real_tree.root_children_digest,
            0,
            0,
            0,
            50_000_000,
            &blind,
            50_000_000,
        );
        assert_eq!(
            prove(
                &PqSolvencyAir {
                    statement: bad_stmt
                },
                &bad_cols,
                &StarkParams::DEFAULT,
                [0x55; 32]
            ),
            Err(StarkError::ConstraintsNotSatisfied)
        );

        // 2. Proving against a dummy zero-sum tree and splicing `real_tree.root` onto the statement
        //    is rejected by `verify_pq_solvency`, while leaving the dummy root causes every real
        //    customer's `verify_against_root` check to fail!
        let (zero_tree, _) =
            build_pq_customer_tree(&[([Fp::new(999); 4], 0, [Fp::new(1); 3])]).unwrap();
        let zero_proof = prove_pq_solvency(&zero_tree, 50_000_000, &seed).unwrap();
        assert_eq!(verify_pq_solvency(&zero_proof), Ok(()));
        for entry in &real_entries {
            assert!(!entry.verify_against_root(&zero_proof.statement.customer_tree_root));
        }
        let mut spliced = zero_proof;
        spliced.statement.customer_tree_root = real_tree.root;
        assert!(verify_pq_solvency(&spliced).is_err());
    }

    #[test]
    fn wrong_liability_total_and_swapped_customer_leaf_are_rejected() {
        let (tree, entries) = build_pq_customer_tree(&sample_customers()).unwrap();
        let seed = [0x11; 32];

        let mut short = tree;
        short.total_liabilities = tree.total_liabilities - 1;
        assert!(prove_pq_solvency(&short, 150_000_000, &seed).is_err());

        // Sums that add up, but not to the published root, are still a wrong total.
        let mut rewritten = tree;
        rewritten.total_liabilities = 1;
        rewritten.left_sum_bits = 1;
        rewritten.right_sum_bits = 0;
        assert!(prove_pq_solvency(&rewritten, 1_000, &seed).is_err());

        let mut swapped = entries[0].clone();
        swapped.customer_tag = entries[1].customer_tag;
        swapped.balance_bits = entries[1].balance_bits;
        swapped.salt = entries[1].salt;
        assert!(!swapped.verify_against_root(&tree.root));

        let mut swapped_index = entries[0].clone();
        swapped_index.leaf_index = entries[1].leaf_index;
        assert!(!swapped_index.verify_against_root(&tree.root));

        assert!(entries[0].verify_against_root(&tree.root));
        assert!(entries[1].verify_against_root(&tree.root));
    }
}
