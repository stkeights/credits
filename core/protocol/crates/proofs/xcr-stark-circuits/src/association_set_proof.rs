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

//! **Zero-knowledge Proof of Innocence for pool payments** (`docs/ZK_COMPLIANCE.md` §4).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: Off-chain compliance circuit and proof format (no L1 consensus fork), but
//!   changing constraints or serialization breaks interop across wallets, recipients, and publishers.
//!
//! A [`PoolInnocence`] travels with a shielded-pool payment from the payer's wallet to the
//! recipient. It holds one [`CleanOriginProof`] per note the transaction spends. Each proof shows,
//! in zero knowledge, that the note is a leaf of a published clean-deposit set (the
//! `association_root`) and that its pool spend nullifier is the transaction's nullifier, and it
//! is bound to the transaction by `tx_binding = PoolTx::tx_id`.
//!
//! What the recipient checks ([`verify_pool_innocence`]):
//! - the transaction spends at least one note, and there is exactly one proof per nullifier, in
//!   order, each naming that nullifier: a proof about another note vouches for nothing here;
//! - every proof's `tx_binding` is this transaction's id: a proof made for another transaction
//!   is refused;
//! - every proof's root is one the recipient accepts;
//! - the transaction's own spend proof verifies (so its nullifiers really open notes in the
//!   pool), and every clean-origin proof verifies.
//!
//! A note's nullifier can be spent once, so one clean note vouches for one payment. The
//! recipient also needs the network to accept this very transaction (see the wallet's
//! `accept_pool_payment`), or a payer could show this transaction and settle another one.
//!
//! A set publisher carries proofs forward ([`CleanSet::carry_forward`]): with the same checks
//! against its own published roots, it adds a proven payment's outputs to its set, so received
//! money and change can prove clean again.
//!
//! The recipient learns the clean-set root, the nullifiers (already public in the transaction),
//! an exclusion nullifier per input and the STARK proofs. It learns no Merkle path, leaf, leaf
//! position, note commitment, value or owner.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use xcr_crypto::domain_hash;
use xcr_primitives::ChainDomain;

use crate::association_set_air::{
    CleanOriginProof, CleanOriginStatement, CleanOriginWitness, clean_leaf_in_era,
    prove_clean_origin, verify_clean_origin,
};
use crate::pool::{
    CLEAN_SET_DEPTH, MAX_NOTE_ERA, NoteTree, digest_bytes, digest_from_bytes, nullifier_in_era,
};
use crate::pool_air::SpendInput;
use crate::pool_tx::PoolTx;
use xcr_stark::proof::MAX_PROOF_BYTES;
use xcr_stark::rpo::Digest;
use xcr_stark::{StarkError, VerifyError};

/// Wire tag and version of an encoded [`PoolInnocence`].
const MAGIC: [u8; 4] = *b"XPI2";
/// A pool transaction spends at most two notes.
pub const MAX_POI_INPUTS: usize = 2;
/// Largest encoded [`PoolInnocence`].
pub const MAX_POI_BYTES: usize =
    MAGIC.len() + 1 + MAX_POI_INPUTS * (CleanOriginStatement::WIRE_BYTES + 4 + 1 + MAX_PROOF_BYTES);

/// Maximum encoded byte length accepted by [`CleanSet::from_bytes`] (`16 MiB`) to prevent
/// unbounded OOM allocation DoS on untrusted snapshots.
pub const MAX_CLEAN_SET_BYTES: usize = 16 * 1024 * 1024;

/// A published clean set (`docs/ZK_COMPLIANCE.md` §4): pool notes named at their positions
/// (`clean_leaf(cm, position)`), as a depth-48 RPO Merkle tree ([`CLEAN_SET_DEPTH`], holding up
/// to `2^48` leaves), with every root the publisher has published. A proof against any of those
/// roots counts.
#[derive(Clone)]
pub struct CleanSet {
    tree: NoteTree,
    leaves: BTreeMap<[u8; 32], u64>,
    roots: Vec<Digest>,
}

/// Wire tag and version of an encoded [`CleanSet`] (checked 64-bit little-endian counts).
const CLEAN_SET_MAGIC: [u8; 4] = *b"XCS2";

impl Default for CleanSet {
    fn default() -> Self {
        Self::new()
    }
}

impl CleanSet {
    /// An empty set, with nothing published yet.
    pub fn new() -> Self {
        Self {
            tree: NoteTree::with_depth(CLEAN_SET_DEPTH),
            leaves: BTreeMap::new(),
            roots: Vec::new(),
        }
    }

    /// A set of the pool notes `(cm, position)` (checked deposits, say), published at once.
    pub fn from_notes(notes: &[(Digest, u32)]) -> Self {
        let mut set = Self::new();
        set.add_notes(notes);
        set
    }

    /// Adds the notes not already in the set and, if any were new, publishes the new root.
    /// Returns how many were added. Positions are in note-tree era 0; see
    /// [`CleanSet::add_notes_in_era`].
    pub fn add_notes(&mut self, notes: &[(Digest, u32)]) -> usize {
        self.add_notes_in_era(0, notes)
    }

    /// [`CleanSet::add_notes`] for notes at `(cm, index)` in note-tree era `era`.
    pub fn add_notes_in_era(&mut self, era: u32, notes: &[(Digest, u32)]) -> usize {
        let mut added = 0;
        for (cm, position) in notes {
            let leaf = clean_leaf_in_era(cm, era, *position);
            if let alloc::collections::btree_map::Entry::Vacant(e) =
                self.leaves.entry(digest_bytes(&leaf))
            {
                let pos = self.tree.append(leaf).expect("clean set depth 48 capacity");
                e.insert(pos);
                added += 1;
            }
        }
        if added > 0 {
            self.roots.push(self.tree.root());
        }
        added
    }

    /// Adds notes specified by their full 64-bit [`crate::pool::global_position`]
    /// (`(era << 32) | index`) without truncating high era bits, rejecting positions past
    /// [`MAX_NOTE_ERA`].
    pub fn add_notes_global(&mut self, notes: &[(Digest, u64)]) -> Result<usize, CarryError> {
        let mut resolved = Vec::with_capacity(notes.len());
        for &(cm, global_pos) in notes {
            let era = u32::try_from(global_pos >> 32)
                .ok()
                .filter(|&e| e <= MAX_NOTE_ERA)
                .ok_or(CarryError::PositionOutOfRange)?;
            let index = global_pos as u32;
            resolved.push((era, cm, index));
        }
        Ok(self.add_notes_resolved(&resolved))
    }

    fn add_notes_resolved(&mut self, notes: &[(u32, Digest, u32)]) -> usize {
        let mut added = 0;
        for &(era, cm, index) in notes {
            let leaf = clean_leaf_in_era(&cm, era, index);
            if let alloc::collections::btree_map::Entry::Vacant(e) =
                self.leaves.entry(digest_bytes(&leaf))
            {
                let pos = self.tree.append(leaf).expect("clean set depth 48 capacity");
                e.insert(pos);
                added += 1;
            }
        }
        if added > 0 {
            self.roots.push(self.tree.root());
        }
        added
    }

    /// The current root.
    pub fn root(&self) -> Digest {
        self.tree.root()
    }

    /// Every root published so far, oldest first.
    pub fn roots(&self) -> &[Digest] {
        &self.roots
    }

    pub fn len(&self) -> usize {
        self.tree.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Whether the pool note `cm` at `position` (in era 0) is clean.
    pub fn contains(&self, cm: &Digest, position: u32) -> bool {
        self.contains_in_era(cm, 0, position)
    }

    /// Whether the pool note `cm` at `index` of note-tree era `era` is clean.
    pub fn contains_in_era(&self, cm: &Digest, era: u32, index: u32) -> bool {
        self.leaves
            .contains_key(&digest_bytes(&clean_leaf_in_era(cm, era, index)))
    }

    /// Where the pool note `cm` at `position` (in era 0) sits in the set, if it is clean.
    pub fn leaf(&self, cm: &Digest, position: u32) -> Option<CleanLeaf> {
        self.leaf_in_era(cm, 0, position)
    }

    /// Where the pool note `cm` at `index` of note-tree era `era` sits in the set, if clean.
    pub fn leaf_in_era(&self, cm: &Digest, era: u32, index: u32) -> Option<CleanLeaf> {
        let at = *self
            .leaves
            .get(&digest_bytes(&clean_leaf_in_era(cm, era, index)))?;
        Some(CleanLeaf {
            position: at,
            siblings: self.tree.path(at)?,
        })
    }

    /// Wire form: tag (`XCS2`), checked `u64` root count, the published roots, checked `u64`
    /// leaf count, then the leaves (32 bytes each).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = CLEAN_SET_MAGIC.to_vec();
        let n_roots = u64::try_from(self.roots.len()).expect("clean set root count fits in u64");
        out.extend_from_slice(&n_roots.to_le_bytes());
        for r in &self.roots {
            out.extend_from_slice(&digest_bytes(r));
        }
        let n_leaves = u64::try_from(self.tree.len()).expect("clean set leaf count fits in u64");
        out.extend_from_slice(&n_leaves.to_le_bytes());
        for pos in 0..n_leaves {
            if let Some(leaf) = self.tree.leaf(pos) {
                out.extend_from_slice(&digest_bytes(&leaf));
            }
        }
        out
    }

    /// Parses [`CleanSet::to_bytes`]. Refused if larger than [`MAX_CLEAN_SET_BYTES`] or unless
    /// the last published root is the root of the leaves.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_CLEAN_SET_BYTES {
            return None;
        }
        let rest = bytes.strip_prefix(&CLEAN_SET_MAGIC)?;
        let digests = |b: &[u8], n: usize| -> Option<Vec<Digest>> {
            let (chunks, tail) = b.get(..n.checked_mul(32)?)?.as_chunks::<32>();
            debug_assert!(tail.is_empty());
            chunks.iter().map(|c| digest_from_bytes(c)).collect()
        };
        let n_roots = usize::try_from(u64::from_le_bytes(rest.get(..8)?.try_into().ok()?)).ok()?;
        let roots_end = n_roots.checked_mul(32)?.checked_add(8)?;
        let roots = digests(rest.get(8..roots_end)?, n_roots)?;
        let rest = rest.get(roots_end..)?;
        let n_leaves = usize::try_from(u64::from_le_bytes(rest.get(..8)?.try_into().ok()?)).ok()?;
        let expected_len = n_leaves.checked_mul(32)?.checked_add(8)?;
        if rest.len() != expected_len {
            return None;
        }
        let mut tree = NoteTree::with_depth(CLEAN_SET_DEPTH);
        let mut leaves = BTreeMap::new();
        for leaf in digests(&rest[8..], n_leaves)? {
            let pos = tree.append(leaf).ok()?;
            if leaves.insert(digest_bytes(&leaf), pos).is_some() {
                return None;
            }
        }
        if roots.last().copied().unwrap_or(tree.root()) != tree.root()
            || (n_leaves > 0) == roots.is_empty()
        {
            return None;
        }
        Some(Self {
            tree,
            leaves,
            roots,
        })
    }

    /// **Carry-forward** (`docs/ZK_COMPLIANCE.md` §4 item 6): adds the outputs of `tx` to the set
    /// in the explicit `output_era` (matching [`CleanSet::carry_forward_in_era`]) so cross-era
    /// spends never silently misattribute outputs to `tx.era`.
    pub fn carry_forward(
        &mut self,
        chain: &ChainDomain,
        tx: &PoolTx,
        poi: &PoolInnocence,
        output_era: u32,
        pool: &[Digest],
    ) -> Result<usize, CarryError> {
        self.carry_forward_in_era(chain, tx, poi, output_era, pool)
    }

    /// Explicit-era [`CleanSet::carry_forward`]: records `tx`'s outputs in `output_era` at their
    /// unique index inside `era_pool` (the commitment slice for `output_era`).
    ///
    /// Handles cross-era spends where `tx.era < output_era` without misattributing outputs to
    /// `tx.era`. Rejects `output_era < tx.era`, `output_era > MAX_NOTE_ERA`, or indices `>= 2^32`.
    pub fn carry_forward_in_era(
        &mut self,
        chain: &ChainDomain,
        tx: &PoolTx,
        poi: &PoolInnocence,
        output_era: u32,
        era_pool: &[Digest],
    ) -> Result<usize, CarryError> {
        if tx.deposit.is_some() {
            return Err(CarryError::Innocence(
                InnocenceError::UnscreenedPublicDeposit,
            ));
        }
        verify_pool_innocence(chain, tx, poi, &self.roots).map_err(CarryError::Innocence)?;
        if tx.era > MAX_NOTE_ERA || output_era > MAX_NOTE_ERA || output_era < tx.era {
            return Err(CarryError::PositionOutOfRange);
        }
        let mut outputs = Vec::with_capacity(tx.outputs.len());
        for out in &tx.outputs {
            let mut at = era_pool.iter().enumerate().filter(|(_, cm)| **cm == out.cm);
            match (at.next(), at.next()) {
                (Some((pos, _)), None) => {
                    let note_idx =
                        u32::try_from(pos).map_err(|_| CarryError::PositionOutOfRange)?;
                    outputs.push((output_era, out.cm, note_idx));
                }
                (None, _) => return Err(CarryError::OutputNotInPool),
                (Some(_), Some(_)) => return Err(CarryError::AmbiguousOutput),
            }
        }
        Ok(self.add_notes_resolved(&outputs))
    }
}

/// Why a publisher does not carry a payment's proofs forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarryError {
    /// The proofs don't hold against this set for this payment.
    Innocence(InnocenceError),
    /// An output is not in the pool: the network has not settled this payment.
    OutputNotInPool,
    /// An output commitment appears more than once in the pool, so its position is ambiguous.
    AmbiguousOutput,
    /// Note position or era exceeds the field-safe multi-era pool capacity.
    PositionOutOfRange,
}

impl fmt::Display for CarryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Innocence(e) => e.fmt(f),
            Self::OutputNotInPool => f.write_str("the payment's outputs are not in the pool"),
            Self::AmbiguousOutput => {
                f.write_str("an output commitment appears more than once in the pool")
            }
            Self::PositionOutOfRange => {
                f.write_str("output note position or era exceeds pool capacity")
            }
        }
    }
}

/// Where one spent note sits in the clean-deposit set: its 64-bit leaf position and Merkle
/// siblings. The wallet keeps these; they never leave it.
#[derive(Clone, Debug)]
pub struct CleanLeaf {
    pub position: u64,
    pub siblings: Vec<Digest>,
}

/// The Proof of Innocence for one pool transaction: one clean-origin proof per spent note, in
/// the order of the transaction's nullifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolInnocence {
    pub proofs: Vec<(CleanOriginStatement, CleanOriginProof)>,
}

impl PoolInnocence {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        out.push(self.proofs.len() as u8);
        for (st, pf) in &self.proofs {
            let pf = pf.to_bytes();
            out.extend_from_slice(&st.to_bytes());
            out.extend_from_slice(&(pf.len() as u32).to_le_bytes());
            out.extend_from_slice(&pf);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_POI_BYTES || bytes.get(..MAGIC.len())? != MAGIC {
            return None;
        }
        let n = *bytes.get(MAGIC.len())? as usize;
        if !(1..=MAX_POI_INPUTS).contains(&n) {
            return None;
        }
        let mut pos = MAGIC.len() + 1;
        let mut take = |len: usize| -> Option<&[u8]> {
            let s = bytes.get(pos..pos.checked_add(len)?)?;
            pos += len;
            Some(s)
        };
        let mut proofs = Vec::with_capacity(n);
        for _ in 0..n {
            let st = CleanOriginStatement::from_bytes(take(CleanOriginStatement::WIRE_BYTES)?)?;
            let len = u32::from_le_bytes(take(4)?.try_into().ok()?) as usize;
            let pf = CleanOriginProof::from_bytes(take(len)?)?;
            proofs.push((st, pf));
        }
        (pos == bytes.len()).then_some(Self { proofs })
    }

    /// The clean-deposit set the proofs are against, if they all name the same one.
    pub fn association_root(&self) -> Option<Digest> {
        let first = self.proofs.first()?.0.association_root;
        self.proofs
            .iter()
            .all(|(st, _)| st.association_root == first)
            .then_some(first)
    }
}

/// Why a recipient refuses a Proof of Innocence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InnocenceError {
    /// The transaction spends no pool note (a deposit's source is a public Account).
    NoShieldedInputs,
    /// The transaction mixes an unscreened public deposit alongside shielded inputs.
    UnscreenedPublicDeposit,
    /// There is not exactly one proof per spent note.
    WrongProofCount,
    /// A proof is about a note this transaction does not spend.
    NullifierNotCovered,
    /// A proof was made for another transaction.
    NotThisTransaction,
    /// A proof is against a clean-deposit set the recipient does not accept.
    RootNotAccepted,
    /// Multiple inputs proved against different `association_root`s while `require_shared_root`
    /// was enforced.
    MismatchedAssociationRoots,
    /// The transaction's own spend proof does not verify.
    SpendProof(VerifyError),
    /// A clean-origin proof does not verify.
    CleanOrigin(VerifyError),
}

impl fmt::Display for InnocenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoShieldedInputs => f.write_str("the payment spends no shielded note"),
            Self::UnscreenedPublicDeposit => {
                f.write_str("the payment mixes in an unscreened public deposit")
            }
            Self::WrongProofCount => f.write_str("the proof does not cover every spent note"),
            Self::NullifierNotCovered => {
                f.write_str("the proof is about a note this payment does not spend")
            }
            Self::NotThisTransaction => f.write_str("the proof was made for another payment"),
            Self::RootNotAccepted => f.write_str("the clean-deposit set is not one you accept"),
            Self::MismatchedAssociationRoots => {
                f.write_str("inputs did not share a single clean-deposit association root")
            }
            Self::SpendProof(e) => write!(f, "the payment's spend proof is invalid: {e}"),
            Self::CleanOrigin(e) => write!(f, "the clean-origin proof is invalid: {e}"),
        }
    }
}

/// Proves that every note `tx` spends is in the clean-deposit set `association_root`, bound to
/// `tx` on the network `chain`. `inputs` are the transaction's inputs in order and `leaves` where
/// each sits in the clean set.
pub fn prove_pool_innocence(
    chain: &ChainDomain,
    tx: &PoolTx,
    inputs: &[SpendInput],
    leaves: &[CleanLeaf],
    association_root: Digest,
    seed: [u8; 32],
) -> Result<PoolInnocence, StarkError> {
    if tx.deposit.is_some() || tx.legacy_sweep.is_some() || tx.era > MAX_NOTE_ERA {
        return Err(StarkError::InvalidTrace(
            "mixed public deposits, legacy sweeps, or out-of-range eras cannot prove pool innocence",
        ));
    }
    if inputs.is_empty()
        || inputs.len() > MAX_POI_INPUTS
        || inputs.len() != tx.nullifiers.len()
        || leaves.len() != inputs.len()
    {
        return Err(StarkError::InvalidTrace(
            "one clean leaf per input, and the inputs must be the transaction's",
        ));
    }
    let tx_binding = tx.tx_id(chain).0;
    let mut proofs = Vec::with_capacity(inputs.len());
    for (i, ((input, leaf), nf)) in inputs.iter().zip(leaves).zip(&tx.nullifiers).enumerate() {
        if nullifier_in_era(&input.note.commitment(), &input.nk, tx.era, input.position) != *nf {
            return Err(StarkError::InvalidTrace(
                "input does not match the transaction's nullifier",
            ));
        }
        let witness = CleanOriginWitness::from_note(
            &input.note,
            input.ask,
            input.nk,
            input.position,
            leaf.position,
            leaf.siblings.clone(),
        )
        .in_pool_era(tx.era);
        let input_seed = domain_hash("XCR.POOL.POI.SEED.V1", &[&seed, &[i as u8]]).0;
        proofs.push(prove_clean_origin(
            association_root,
            &witness,
            tx_binding,
            input_seed,
        )?);
    }
    Ok(PoolInnocence { proofs })
}

/// The recipient's check of a Proof of Innocence for `tx` on the network `chain`, against the
/// clean-deposit sets it accepts. Enforces `require_shared_root = true` so multi-input
/// transactions must prove against one consistent `association_root`; use
/// [`verify_pool_innocence_with_policy`] to override.
pub fn verify_pool_innocence(
    chain: &ChainDomain,
    tx: &PoolTx,
    poi: &PoolInnocence,
    accepted_roots: &[Digest],
) -> Result<(), InnocenceError> {
    verify_pool_innocence_with_policy(chain, tx, poi, accepted_roots, true)
}

/// Same as [`verify_pool_innocence`], with explicit `require_shared_root` control.
pub fn verify_pool_innocence_with_policy(
    chain: &ChainDomain,
    tx: &PoolTx,
    poi: &PoolInnocence,
    accepted_roots: &[Digest],
    require_shared_root: bool,
) -> Result<(), InnocenceError> {
    if tx.nullifiers.is_empty() || tx.legacy_sweep.is_some() {
        return Err(InnocenceError::NoShieldedInputs);
    }
    if tx.deposit.is_some() {
        return Err(InnocenceError::UnscreenedPublicDeposit);
    }
    if tx.era > MAX_NOTE_ERA {
        return Err(InnocenceError::SpendProof(VerifyError::BadStatement));
    }
    if poi.proofs.len() != tx.nullifiers.len() {
        return Err(InnocenceError::WrongProofCount);
    }
    let tx_binding = tx.tx_id(chain).0;
    let first_root = poi.proofs[0].0.association_root;
    for ((st, _), nf) in poi.proofs.iter().zip(&tx.nullifiers) {
        if st.spend_nullifier != *nf {
            return Err(InnocenceError::NullifierNotCovered);
        }
        if st.tx_binding != tx_binding {
            return Err(InnocenceError::NotThisTransaction);
        }
        if !accepted_roots.contains(&st.association_root) {
            return Err(InnocenceError::RootNotAccepted);
        }
        if require_shared_root && st.association_root != first_root {
            return Err(InnocenceError::MismatchedAssociationRoots);
        }
    }
    tx.verify_proof(chain).map_err(InnocenceError::SpendProof)?;
    for (st, pf) in &poi.proofs {
        verify_clean_origin(st, pf).map_err(InnocenceError::CleanOrigin)?;
    }
    Ok(())
}
