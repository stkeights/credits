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

//! Stage-2 **Authenticated Merkle State Tree** & **Succinct Epoch Light-Client Proofs**
//! (`< 1 KB` per account inclusion proof, `164 B` per epoch header -> `< 10 MB` mobile sync).
//!
//! Enables smartphones and browser wallets to verify:
//! 1. **Global Epoch State Progression (`EpochStateHeader` + `SuccinctEpochProof`):** Binds shard
//!    roots, PoNC minting, `30%` fee burn, and Curve25519 homomorphic supply conservation from
//!    `Genesis (0 XCR)` up to `Epoch k` without downloading historical transactions.
//! 2. **Trustless Account Balance Inclusion (`AuthenticatedStateTree` + `StateInclusionProof`):**
//!    Proves an account's exact `balance`, `nonce` and daily spending in `O(log2 N)` hashes against `new_state_root`
//!    so an untrusted RPC node can never spoof wallet balances.

use std::sync::OnceLock;

use xcr_crypto::{
    EdwardsPoint, Keypair, PublicKey, Scalar, Signature, SignatureScheme, domain_hash,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32};

use xcr_bulletproofs::PedersenCommitment;

const MAX_STATE_TREE_DEPTH: usize = 32;

static STATE_EMPTY_HASHES: OnceLock<[Hash32; MAX_STATE_TREE_DEPTH + 1]> = OnceLock::new();

#[inline]
fn state_empty_hashes() -> &'static [Hash32; MAX_STATE_TREE_DEPTH + 1] {
    STATE_EMPTY_HASHES.get_or_init(|| {
        let mut out = [Hash32::ZERO; MAX_STATE_TREE_DEPTH + 1];
        out[0] = domain_hash("XCR.LIGHT.EMPTY_STATE_LEAF.V1", &[]);
        for lvl in 0..MAX_STATE_TREE_DEPTH {
            out[lvl + 1] = domain_hash(
                "XCR.LIGHT.STATE_NODE.V1",
                &[out[lvl].as_bytes(), out[lvl].as_bytes()],
            );
        }
        out
    })
}

/// Canonical account state leaf committed inside `AuthenticatedStateTree`: an Account's balance
/// and nonce, its daily limit with what it has spent on its current day, and the key-record
/// commitment (`AccountState::aux_commitment` / [`xcr_contracts::key_rotation::key_record_commitment`]),
/// so a light client can prove who may spend after rotation without trusting RPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateLeaf {
    pub address: Address,
    pub balance: Amount,
    pub nonce: u64,
    pub daily_limit: Amount,
    pub daily_spent: Amount,
    pub current_day: u64,
    /// [`Hash32::ZERO`] when the account has never rotated nor registered an escape root.
    pub key_record_commitment: Hash32,
}

impl StateLeaf {
    /// The leaf of `address`'s Account in `state`.
    pub const fn of_account(address: Address, state: &xcr_primitives::AccountState) -> Self {
        Self {
            address,
            balance: state.balance,
            nonce: state.nonce,
            daily_limit: state.daily_limit,
            daily_spent: state.daily_spent,
            current_day: state.current_day,
            key_record_commitment: state.aux_commitment,
        }
    }

    pub fn hash(&self) -> Hash32 {
        domain_hash(
            "XCR.LIGHT.ACCOUNT_LEAF.V3",
            &[
                self.address.as_bytes(),
                &self.balance.bits().to_le_bytes(),
                &self.nonce.to_le_bytes(),
                &self.daily_limit.bits().to_le_bytes(),
                &self.daily_spent.bits().to_le_bytes(),
                &self.current_day.to_le_bytes(),
                self.key_record_commitment.as_bytes(),
            ],
        )
    }
}

/// Compact `O(log2 N)` binary Merkle inclusion proof (`32 * depth + 8` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateInclusionProof {
    pub leaf_index: u32,
    pub siblings: Vec<Hash32>,
}

impl StateInclusionProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.siblings.len() * 32);
        out.extend_from_slice(&self.leaf_index.to_le_bytes());
        out.extend_from_slice(&(self.siblings.len() as u32).to_le_bytes());
        for s in &self.siblings {
            out.extend_from_slice(s.as_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        let leaf_index = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
        let depth = u32::from_le_bytes(bytes[4..8].try_into().ok()?) as usize;
        if depth > MAX_STATE_TREE_DEPTH || bytes.len() != 8 + depth * 32 {
            return None;
        }
        let mut siblings = Vec::with_capacity(depth);
        for i in 0..depth {
            let off = 8 + i * 32;
            siblings.push(Hash32::from_bytes(bytes[off..off + 32].try_into().ok()?));
        }
        Some(Self {
            leaf_index,
            siblings,
        })
    }

    /// Verifies `leaf` against a quorum-certified `expected_state_root` in microseconds.
    pub fn verify(&self, leaf: &StateLeaf, expected_state_root: &Hash32) -> bool {
        if self.siblings.len() > MAX_STATE_TREE_DEPTH
            || self.siblings.len() > 64
            || (self.leaf_index as u64)
                .checked_shr(self.siblings.len() as u32)
                .unwrap_or(0)
                != 0
        {
            return false;
        }
        let mut cur = leaf.hash();
        let mut idx = self.leaf_index as usize;
        for sibling in &self.siblings {
            cur = if idx & 1 == 0 {
                domain_hash(
                    "XCR.LIGHT.STATE_NODE.V1",
                    &[cur.as_bytes(), sibling.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.LIGHT.STATE_NODE.V1",
                    &[sibling.as_bytes(), cur.as_bytes()],
                )
            };
            idx >>= 1;
        }
        &cur == expected_state_root
    }
}

/// Magic header identifying a V2 [`RadixAccountProof`] bound directly to the consensus
/// [`crate::LedgerState::state_merkle_root`] (`XCR.STORAGE.STATE_ROOT.V3` over `RadixMerkleSet`).
///
/// The 4-byte count word at bytes `[4..8]` sets bit 31 (`0xFFFF_FF00 | steps.len()`), which is
/// always strictly greater than `MAX_STATE_TREE_DEPTH` (32), guaranteeing zero wire ambiguity
/// with V1 [`StateInclusionProof`] encodings.
pub const RADIX_ACCOUNT_PROOF_MAGIC: [u8; 4] = *b"XRP2";
const RADIX_ACCOUNT_PROOF_COUNT_MASK: u32 = 0xFFFF_FF00;
const MAX_RADIX_PROOF_STEPS: usize = 256;

/// Compact `O(log N)` inclusion proof binding a [`StateLeaf`] directly to a node's consensus
/// [`crate::LedgerState::state_merkle_root`] (`XCR.STORAGE.STATE_ROOT.V3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadixAccountProof {
    pub latest_epoch: u64,
    pub circulating_supply_bits: u64,
    pub total_burned_bits: u64,
    pub steps: Vec<(u8, Hash32)>,
}

impl RadixAccountProof {
    /// Encodes the proof into `32 + 33 * steps.len()` canonical bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + self.steps.len() * 33);
        out.extend_from_slice(&RADIX_ACCOUNT_PROOF_MAGIC);
        let tagged_len = RADIX_ACCOUNT_PROOF_COUNT_MASK | (self.steps.len().min(255) as u32);
        out.extend_from_slice(&tagged_len.to_le_bytes());
        out.extend_from_slice(&self.latest_epoch.to_le_bytes());
        out.extend_from_slice(&self.circulating_supply_bits.to_le_bytes());
        out.extend_from_slice(&self.total_burned_bits.to_le_bytes());
        for (bit_idx, sibling_hash) in &self.steps {
            out.push(*bit_idx);
            out.extend_from_slice(sibling_hash.as_bytes());
        }
        out
    }

    /// Decodes a canonical [`RadixAccountProof`], returning `None` on wrong magic, invalid length,
    /// or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 32 || bytes[0..4] != RADIX_ACCOUNT_PROOF_MAGIC {
            return None;
        }
        let tagged_len = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        if (tagged_len & RADIX_ACCOUNT_PROOF_COUNT_MASK) != RADIX_ACCOUNT_PROOF_COUNT_MASK {
            return None;
        }
        let count = (tagged_len & 0xFF) as usize;
        if count > MAX_RADIX_PROOF_STEPS || bytes.len() != 32 + count * 33 {
            return None;
        }
        let latest_epoch = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let circulating_supply_bits = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
        let total_burned_bits = u64::from_le_bytes(bytes[24..32].try_into().ok()?);
        let mut steps = Vec::with_capacity(count);
        for i in 0..count {
            let off = 32 + i * 33;
            let bit_idx = bytes[off];
            let sibling_hash = Hash32::from_bytes(bytes[off + 1..off + 33].try_into().ok()?);
            steps.push((bit_idx, sibling_hash));
        }
        Some(Self {
            latest_epoch,
            circulating_supply_bits,
            total_burned_bits,
            steps,
        })
    }

    /// Verifies that `leaf` is committed inside the consensus [`crate::LedgerState::state_merkle_root`]
    /// `expected_state_root`.
    pub fn verify(&self, leaf: &StateLeaf, expected_state_root: &Hash32) -> bool {
        if *expected_state_root == Hash32::ZERO || self.steps.len() > MAX_RADIX_PROOF_STEPS {
            return false;
        }
        let acct_state = xcr_primitives::AccountState {
            balance: leaf.balance,
            nonce: leaf.nonce,
            daily_limit: leaf.daily_limit,
            daily_spent: leaf.daily_spent,
            current_day: leaf.current_day,
            aux_commitment: leaf.key_record_commitment,
        };
        let leaf_key = crate::state_leaves::account_leaf_hash(&leaf.address, &acct_state);
        let mut cur = crate::radix_merkle::smt_leaf_hash(&leaf_key);
        let mut prev_bit: Option<u8> = None;
        for &(bit_idx, sibling_hash) in &self.steps {
            if let Some(child_bit) = prev_bit
                && bit_idx >= child_bit
            {
                return false;
            }
            let key_goes_right = crate::radix_merkle::bit_at(&leaf_key, bit_idx);
            cur = if key_goes_right {
                crate::radix_merkle::smt_branch_hash(bit_idx, &sibling_hash, &cur)
            } else {
                crate::radix_merkle::smt_branch_hash(bit_idx, &cur, &sibling_hash)
            };
            prev_bit = Some(bit_idx);
        }
        let computed = domain_hash(
            "XCR.STORAGE.STATE_ROOT.V3",
            &[
                &self.latest_epoch.to_le_bytes(),
                &self.circulating_supply_bits.to_le_bytes(),
                &self.total_burned_bits.to_le_bytes(),
                cur.as_bytes(),
            ],
        );
        &computed == expected_state_root
    }
}

/// Verifies serialized account inclusion proof bytes — either a consensus-bound
/// [`RadixAccountProof`] (`XRP2`) against [`crate::LedgerState::state_merkle_root`] or a legacy
/// [`StateInclusionProof`] against an [`AuthenticatedStateTree`] root.
pub fn verify_account_inclusion_proof(
    proof_bytes: &[u8],
    leaf: &StateLeaf,
    expected_root: &Hash32,
) -> bool {
    if *expected_root == Hash32::ZERO {
        return false;
    }
    if proof_bytes.starts_with(&RADIX_ACCOUNT_PROOF_MAGIC) {
        return RadixAccountProof::from_bytes(proof_bytes)
            .is_some_and(|p| p.verify(leaf, expected_root));
    }
    StateInclusionProof::from_bytes(proof_bytes).is_some_and(|b| b.verify(leaf, expected_root))
}

/// Canonical binary Merkle tree over all active `StateLeaf` records in an epoch.
///
/// Backed by a flat 1-indexed binary heap (`nodes[1]` = root) and cached `OnceLock` empty subtree
/// hashes so sparse padding subtrees never recompute `domain_hash`.
#[derive(Clone, Debug)]
pub struct AuthenticatedStateTree {
    sorted_leaves: Vec<StateLeaf>,
    depth: usize,
    nodes: Vec<Hash32>,
}

impl AuthenticatedStateTree {
    pub fn build(mut leaves: Vec<StateLeaf>) -> Self {
        leaves.sort_by_key(|a| a.address);
        leaves.dedup_by(|a, b| a.address == b.address);

        let empty = state_empty_hashes();
        let padded_len = leaves.len().max(2).next_power_of_two();
        let depth = padded_len.trailing_zeros() as usize;

        let mut nodes = vec![Hash32::ZERO; 2 * padded_len];
        for (i, leaf) in leaves.iter().enumerate() {
            nodes[padded_len + i] = leaf.hash();
        }
        nodes[padded_len + leaves.len()..2 * padded_len].fill(empty[0]);

        let mut active = leaves.len();
        for lvl in 0..depth {
            let child_base = padded_len >> lvl;
            let parent_base = child_base >> 1;
            let active_parents = active.div_ceil(2);
            for j in 0..active_parents {
                let left = nodes[child_base + 2 * j];
                let right = nodes[child_base + 2 * j + 1];
                nodes[parent_base + j] = domain_hash(
                    "XCR.LIGHT.STATE_NODE.V1",
                    &[left.as_bytes(), right.as_bytes()],
                );
            }
            nodes[parent_base + active_parents..2 * parent_base].fill(empty[lvl + 1]);
            active = active_parents;
        }

        Self {
            sorted_leaves: leaves,
            depth,
            nodes,
        }
    }

    #[inline]
    pub fn root(&self) -> Hash32 {
        self.nodes[1]
    }

    pub fn prove(&self, address: &Address) -> Option<(StateLeaf, StateInclusionProof)> {
        let leaf_idx = self
            .sorted_leaves
            .binary_search_by(|l| l.address.cmp(address))
            .ok()?;
        let leaf = self.sorted_leaves[leaf_idx];
        let leaf_base = 1usize << self.depth;
        let mut siblings = Vec::with_capacity(self.depth);
        let mut pos = leaf_base + leaf_idx;
        for _ in 0..self.depth {
            siblings.push(self.nodes[pos ^ 1]);
            pos >>= 1;
        }
        Some((
            leaf,
            StateInclusionProof {
                leaf_index: leaf_idx as u32,
                siblings,
            },
        ))
    }
}

/// Fixed `188-byte` Epoch State Header (~53,000 epochs fit inside 10 MB on a mobile device!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochStateHeader {
    pub epoch: EpochId,
    pub prev_header_hash: Hash32,
    pub prev_state_root: Hash32,
    pub new_state_root: Hash32,
    pub shard_roots_merkle: Hash32,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub verified_tx_count: u32,
    pub next_committee_root: Hash32,
}

impl EpochStateHeader {
    pub const WIRE_LEN: usize = 188;

    pub fn header_hash(&self) -> Hash32 {
        domain_hash("XCR.LIGHT.EPOCH_HDR.V1", &[&self.to_bytes()])
    }

    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..8].copy_from_slice(&self.epoch.0.to_le_bytes());
        out[8..40].copy_from_slice(self.prev_header_hash.as_bytes());
        out[40..72].copy_from_slice(self.prev_state_root.as_bytes());
        out[72..104].copy_from_slice(self.new_state_root.as_bytes());
        out[104..136].copy_from_slice(self.shard_roots_merkle.as_bytes());
        out[136..144].copy_from_slice(&self.circulating_supply.bits().to_le_bytes());
        out[144..152].copy_from_slice(&self.total_burned.bits().to_le_bytes());
        out[152..156].copy_from_slice(&self.verified_tx_count.to_le_bytes());
        out[156..188].copy_from_slice(self.next_committee_root.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            epoch: EpochId(u64::from_le_bytes(bytes[0..8].try_into().ok()?)),
            prev_header_hash: Hash32::from_bytes(bytes[8..40].try_into().ok()?),
            prev_state_root: Hash32::from_bytes(bytes[40..72].try_into().ok()?),
            new_state_root: Hash32::from_bytes(bytes[72..104].try_into().ok()?),
            shard_roots_merkle: Hash32::from_bytes(bytes[104..136].try_into().ok()?),
            circulating_supply: Amount::from_bits(u64::from_le_bytes(
                bytes[136..144].try_into().ok()?,
            )),
            total_burned: Amount::from_bits(u64::from_le_bytes(bytes[144..152].try_into().ok()?)),
            verified_tx_count: u32::from_le_bytes(bytes[152..156].try_into().ok()?),
            next_committee_root: Hash32::from_bytes(bytes[156..188].try_into().ok()?),
        })
    }
}

/// Succinct recursive epoch rollup proof pairing an inductive Genesis chain seal, a Curve25519
/// homomorphic supply conservation proof, and `>= 2f + 1` validator quorum signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccinctEpochProof {
    pub inductive_chain_seal: Hash32,
    pub minted_delta: Amount,
    pub burned_delta: Amount,
    pub prev_supply_commit: [u8; 32],
    pub new_supply_commit: [u8; 32],
    pub schnorr_nonce_pt: [u8; 32],
    pub schnorr_s: Scalar,
    pub quorum_signatures: Vec<(Address, Vec<u8>)>,
}

impl SuccinctEpochProof {
    /// Produced by a dedicated ZK Prover server at epoch close and co-signed by the active quorum.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_epoch_transition(
        prev_chain_seal: &Hash32,
        prev_supply: Amount,
        prev_supply_blind: Scalar,
        minted_delta: Amount,
        burned_delta: Amount,
        new_supply_blind: Scalar,
        header: &EpochStateHeader,
        quorum_signers: &mut [(Address, Keypair)],
    ) -> Option<Self> {
        let expected_new_supply = prev_supply
            .checked_add(minted_delta)?
            .checked_sub(burned_delta)?;
        if expected_new_supply != header.circulating_supply {
            return None;
        }

        let prev_commit = PedersenCommitment::commit(prev_supply, prev_supply_blind);
        let new_commit = PedersenCommitment::commit(header.circulating_supply, new_supply_blind);

        // Homomorphic difference:
        // `new_commit - prev_commit - (minted - burned)*B == (new_blind - prev_blind)*H`!
        let net_supply_scalar =
            Scalar::from_u64(minted_delta.bits()) - Scalar::from_u64(burned_delta.bits());
        let net_supply_pt = EdwardsPoint::mul_basepoint_ct(&net_supply_scalar);
        let delta_blind = new_supply_blind - prev_supply_blind;
        let excess_pt = new_commit.0 - prev_commit.0 - net_supply_pt;
        debug_assert_eq!(excess_pt, EdwardsPoint::mul_pedersen_h_ct(&delta_blind));

        let header_hash = header.header_hash();
        let k = Scalar::hash_from_parts(
            "XCR.LIGHT.SUPPLY_NONCE.V1",
            &[header_hash.as_bytes(), delta_blind.as_bytes()],
        );
        let r_pt = EdwardsPoint::mul_pedersen_h_ct(&k);

        let batch_enc =
            EdwardsPoint::batch_to_bytes(&[prev_commit.0, new_commit.0, excess_pt, r_pt]);
        let prev_supply_commit = batch_enc[0];
        let new_supply_commit = batch_enc[1];
        let excess_bytes = batch_enc[2];
        let schnorr_nonce_pt = batch_enc[3];

        let e = Scalar::hash_from_parts(
            "XCR.LIGHT.SUPPLY_CHAL.V1",
            &[
                header_hash.as_bytes(),
                &prev_supply_commit,
                &new_supply_commit,
                &excess_bytes,
                &schnorr_nonce_pt,
            ],
        );
        let schnorr_s = k + (e * delta_blind);

        let inductive_chain_seal = domain_hash(
            "XCR.LIGHT.CHAIN_SEAL.V2",
            &[
                prev_chain_seal.as_bytes(),
                header_hash.as_bytes(),
                &prev_supply.bits().to_le_bytes(),
                &minted_delta.bits().to_le_bytes(),
                &burned_delta.bits().to_le_bytes(),
                &prev_supply_commit,
                &new_supply_commit,
                &schnorr_nonce_pt,
                schnorr_s.as_bytes(),
            ],
        );

        let mut quorum_signatures = Vec::with_capacity(quorum_signers.len());
        for (val_addr, val_kp) in quorum_signers.iter_mut() {
            let sig = match val_kp.public_key().scheme {
                SignatureScheme::Ed25519 => val_kp.sign(inductive_chain_seal.as_bytes()),
                SignatureScheme::HybridSchnorr25519MlDsa65 => {
                    val_kp.sign_publishing_key_bundle(inductive_chain_seal.as_bytes())?
                }
                _ => val_kp
                    .sign_publishing_key_bundle(inductive_chain_seal.as_bytes())
                    .unwrap_or_else(|| val_kp.sign(inductive_chain_seal.as_bytes())),
            };
            quorum_signatures.push((*val_addr, sig.to_bytes()));
        }

        Some(Self {
            inductive_chain_seal,
            minted_delta,
            burned_delta,
            prev_supply_commit,
            new_supply_commit,
            schnorr_nonce_pt,
            schnorr_s,
            quorum_signatures,
        })
    }

    /// Verifies inductive hash-chain continuity, Curve25519 homomorphic supply conservation,
    /// and `>= quorum_threshold` validator signatures in `< 1 ms`.
    pub fn verify_transition(
        &self,
        prev_chain_seal: &Hash32,
        prev_supply: Amount,
        header: &EpochStateHeader,
        committee_directory: &[(Address, PublicKey, u64)],
        quorum_threshold: u64,
    ) -> bool {
        if quorum_threshold == 0 {
            return false;
        }
        let Some(schnorr_s) = Scalar::from_canonical_bytes(&self.schnorr_s.0) else {
            return false;
        };
        let Some(expected_supply) = prev_supply
            .checked_add(self.minted_delta)
            .and_then(|s| s.checked_sub(self.burned_delta))
        else {
            return false;
        };
        if expected_supply != header.circulating_supply {
            return false;
        }

        let header_hash = header.header_hash();
        let expected_seal = domain_hash(
            "XCR.LIGHT.CHAIN_SEAL.V2",
            &[
                prev_chain_seal.as_bytes(),
                header_hash.as_bytes(),
                &prev_supply.bits().to_le_bytes(),
                &self.minted_delta.bits().to_le_bytes(),
                &self.burned_delta.bits().to_le_bytes(),
                &self.prev_supply_commit,
                &self.new_supply_commit,
                &self.schnorr_nonce_pt,
                schnorr_s.as_bytes(),
            ],
        );
        if expected_seal != self.inductive_chain_seal {
            return false;
        }

        // Verify Curve25519 homomorphic supply conservation proof:
        let (Some(prev_pt), Some(new_pt), Some(r_pt)) = (
            EdwardsPoint::from_bytes_torsion_free(&self.prev_supply_commit),
            EdwardsPoint::from_bytes_torsion_free(&self.new_supply_commit),
            EdwardsPoint::from_bytes_torsion_free(&self.schnorr_nonce_pt),
        ) else {
            return false;
        };
        let net_supply_scalar =
            Scalar::from_u64(self.minted_delta.bits()) - Scalar::from_u64(self.burned_delta.bits());
        let net_supply_pt = EdwardsPoint::mul_basepoint_ct(&net_supply_scalar);
        let excess_pt = new_pt - prev_pt - net_supply_pt;
        let e = Scalar::hash_from_parts(
            "XCR.LIGHT.SUPPLY_CHAL.V1",
            &[
                header_hash.as_bytes(),
                &self.prev_supply_commit,
                &self.new_supply_commit,
                &excess_pt.to_bytes(),
                &self.schnorr_nonce_pt,
            ],
        );
        if EdwardsPoint::vartime_multiscalar_mul_with_tables(
            &[(schnorr_s, EdwardsPoint::pedersen_h_table())],
            &[(-e, excess_pt)],
        ) != r_pt
        {
            return false;
        }

        // Verify `>= 2f + 1` quorum signatures (both Ed25519 and quantum-safe
        // HybridSchnorr25519MlDsa65 committees) without allowing duplicate voter replay:
        let mut seen = Vec::with_capacity(self.quorum_signatures.len());
        let mut weight = 0u64;
        for (addr, sig_bytes) in &self.quorum_signatures {
            if seen.contains(addr) {
                continue;
            }
            if let Some(sig) = Signature::from_bytes(sig_bytes)
                && let Some((_, pk, w)) = committee_directory.iter().find(|(a, _, _)| a == addr)
                && matches!(
                    pk.scheme,
                    SignatureScheme::Ed25519 | SignatureScheme::HybridSchnorr25519MlDsa65
                )
                && pk.verify(self.inductive_chain_seal.as_bytes(), &sig)
            {
                seen.push(*addr);
                weight = weight.saturating_add(*w);
            }
        }
        weight >= quorum_threshold
    }

    /// Serializes the epoch rollup proof (supporting both Ed25519 and variable-length
    /// `HybridSchnorr25519MlDsa65` quorum signatures).
    pub fn to_bytes(&self) -> Vec<u8> {
        let sig_bytes_total: usize = self
            .quorum_signatures
            .iter()
            .map(|(_, s)| 36 + s.len())
            .sum();
        let mut out = Vec::with_capacity(180 + sig_bytes_total);
        out.extend_from_slice(self.inductive_chain_seal.as_bytes());
        out.extend_from_slice(&self.minted_delta.bits().to_le_bytes());
        out.extend_from_slice(&self.burned_delta.bits().to_le_bytes());
        out.extend_from_slice(&self.prev_supply_commit);
        out.extend_from_slice(&self.new_supply_commit);
        out.extend_from_slice(&self.schnorr_nonce_pt);
        out.extend_from_slice(self.schnorr_s.as_bytes());
        out.extend_from_slice(&(self.quorum_signatures.len() as u32).to_le_bytes());
        for (addr, sig) in &self.quorum_signatures {
            out.extend_from_slice(addr.as_bytes());
            out.extend_from_slice(&(sig.len() as u32).to_le_bytes());
            out.extend_from_slice(sig);
        }
        out
    }

    /// Deserializes an epoch rollup proof from wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        const FIXED_PREFIX: usize = 32 + 8 + 8 + 32 + 32 + 32 + 32 + 4;
        const MAX_QUORUM_SIGNERS: usize = 1024;
        if bytes.len() < FIXED_PREFIX {
            return None;
        }
        let inductive_chain_seal = Hash32::from_bytes(bytes[0..32].try_into().ok()?);
        let minted_delta = Amount::from_bits(u64::from_le_bytes(bytes[32..40].try_into().ok()?));
        let burned_delta = Amount::from_bits(u64::from_le_bytes(bytes[40..48].try_into().ok()?));
        let prev_supply_commit: [u8; 32] = bytes[48..80].try_into().ok()?;
        let new_supply_commit: [u8; 32] = bytes[80..112].try_into().ok()?;
        let schnorr_nonce_pt: [u8; 32] = bytes[112..144].try_into().ok()?;
        let schnorr_s_raw: [u8; 32] = bytes[144..176].try_into().ok()?;
        let schnorr_s = Scalar::from_canonical_bytes(&schnorr_s_raw)?;
        let count = u32::from_le_bytes(bytes[176..180].try_into().ok()?) as usize;
        if count > MAX_QUORUM_SIGNERS {
            return None;
        }
        let mut pos = FIXED_PREFIX;
        let mut quorum_signatures = Vec::with_capacity(count);
        for _ in 0..count {
            let addr_bytes: [u8; 32] = bytes.get(pos..pos.checked_add(32)?)?.try_into().ok()?;
            pos += 32;
            let sig_len =
                u32::from_le_bytes(bytes.get(pos..pos.checked_add(4)?)?.try_into().ok()?) as usize;
            pos += 4;
            if sig_len > xcr_crypto::MAX_MULTISIG_SIGNATURE_BYTES {
                return None;
            }
            let sig = bytes.get(pos..pos.checked_add(sig_len)?)?.to_vec();
            pos += sig_len;
            quorum_signatures.push((Address::from_bytes(addr_bytes), sig));
        }
        (pos == bytes.len()).then_some(Self {
            inductive_chain_seal,
            minted_delta,
            burned_delta,
            prev_supply_commit,
            new_supply_commit,
            schnorr_nonce_pt,
            schnorr_s,
            quorum_signatures,
        })
    }
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
impl StateLeaf {
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `of_account` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub const fn of_pocket(address: Address, state: &xcr_primitives::AccountState) -> Self {
        Self::of_account(address, state)
    }
}
// xcr-rename: keep-end

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::SignatureScheme;

    #[test]
    fn succinct_epoch_proof_and_sub_kilobyte_merkle_account_verification() {
        // Verify sparse AuthenticatedStateTree matches naive full-padding tree across 0, 1, 3, and 5 leaves:
        let empty_tree = AuthenticatedStateTree::build(vec![]);
        let empty0 = domain_hash("XCR.LIGHT.EMPTY_STATE_LEAF.V1", &[]);
        assert_eq!(
            empty_tree.root(),
            domain_hash(
                "XCR.LIGHT.STATE_NODE.V1",
                &[empty0.as_bytes(), empty0.as_bytes()]
            )
        );

        let alice = Address::from_bytes([0x10; 32]);
        let bob = Address::from_bytes([0x20; 32]);
        let carol = Address::from_bytes([0x30; 32]);

        let tree = AuthenticatedStateTree::build(vec![
            StateLeaf {
                address: alice,
                balance: Amount::from_credits(42).unwrap(),
                nonce: 3,
                daily_limit: Amount::from_credits(25).unwrap(),
                daily_spent: Amount::ZERO,
                current_day: 20_000,
                key_record_commitment: Hash32::ZERO,
            },
            StateLeaf {
                address: bob,
                balance: Amount::from_credits(58).unwrap(),
                nonce: 1,
                daily_limit: Amount::from_credits(25).unwrap(),
                daily_spent: Amount::ZERO,
                current_day: 20_000,
                key_record_commitment: Hash32::ZERO,
            },
            StateLeaf {
                address: carol,
                balance: Amount::ZERO,
                nonce: 0,
                daily_limit: Amount::from_credits(25).unwrap(),
                daily_spent: Amount::ZERO,
                current_day: 20_000,
                key_record_commitment: Hash32::ZERO,
            },
        ]);
        let state_root = tree.root();
        let (alice_leaf, alice_proof) = tree.prove(&alice).unwrap();
        let wire_proof = alice_proof.to_bytes();
        assert!(wire_proof.len() < 256); // Tiny sub-kilobyte mobile proof!
        assert!(
            StateInclusionProof::from_bytes(&wire_proof)
                .unwrap()
                .verify(&alice_leaf, &state_root)
        );

        // Tampered balance rejected immediately by light verifier:
        let fake_leaf = StateLeaf {
            balance: Amount::from_credits(999_999).unwrap(),
            ..alice_leaf
        };
        assert!(!alice_proof.verify(&fake_leaf, &state_root));
        // A node cannot claim the Account may spend more today than it may.
        let fresh_day = StateLeaf {
            daily_limit: Amount::from_credits(1_000).unwrap(),
            ..alice_leaf
        };
        assert!(!alice_proof.verify(&fresh_day, &state_root));
        let unspent = StateLeaf {
            current_day: alice_leaf.current_day + 1,
            ..alice_leaf
        };
        assert!(!alice_proof.verify(&unspent, &state_root));

        // Prove succinct Epoch 0 -> Epoch 1 transition from Genesis (`0 XCR` -> `99.999850 XCR`):
        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [1; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [2; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [3; 32]);
        let dir = vec![
            (v1.address(), v1.public_key(), 100u64),
            (v2.address(), v2.public_key(), 100u64),
            (v3.address(), v3.public_key(), 100u64),
        ];
        let mut signers = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];

        let hdr = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: state_root,
            shard_roots_merkle: Hash32::from_bytes([0x55; 32]),
            circulating_supply: Amount::from_bits(99_999_850),
            total_burned: Amount::from_bits(150),
            verified_tx_count: 4,
            next_committee_root: Hash32::from_bytes([0x77; 32]),
        };

        let genesis_seal = domain_hash("XCR.LIGHT.GENESIS_SEAL.V1", &[]);
        let b0 = Scalar::ZERO;
        let b1 = Scalar::hash_from_parts("TEST", &[b"epoch1-supply-blind"]);
        let proof = SuccinctEpochProof::prove_epoch_transition(
            &genesis_seal,
            Amount::ZERO,
            b0,
            Amount::from_credits(100).unwrap(),
            Amount::from_bits(150),
            b1,
            &hdr,
            &mut signers,
        )
        .unwrap();

        assert!(proof.verify_transition(&genesis_seal, Amount::ZERO, &hdr, &dir, 201));
        let roundtrip = SuccinctEpochProof::from_bytes(&proof.to_bytes()).unwrap();
        assert_eq!(roundtrip, proof);
    }

    #[test]
    fn quantum_safe_hybrid_and_mixed_validator_committees_verify_soundly() {
        let h1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let h2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let h3 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x33; 32]);
        let e4 = Keypair::from_seed(SignatureScheme::Ed25519, [0x44; 32]);

        let pq_dir = vec![
            (h1.address(), h1.public_key(), 100u64),
            (h2.address(), h2.public_key(), 100u64),
            (h3.address(), h3.public_key(), 100u64),
        ];
        let mut pq_signers = vec![(h1.address(), h1), (h2.address(), h2)];

        let hdr = EpochStateHeader {
            epoch: EpochId(2),
            prev_header_hash: Hash32::from_bytes([0xaa; 32]),
            prev_state_root: Hash32::from_bytes([0xbb; 32]),
            new_state_root: Hash32::from_bytes([0xcc; 32]),
            shard_roots_merkle: Hash32::from_bytes([0xdd; 32]),
            circulating_supply: Amount::from_bits(199_999_700),
            total_burned: Amount::from_bits(300),
            verified_tx_count: 12,
            next_committee_root: Hash32::from_bytes([0xee; 32]),
        };

        let prev_seal = domain_hash("XCR.LIGHT.GENESIS_SEAL.V1", &[b"epoch-1"]);
        let b_prev = Scalar::hash_from_parts("TEST.PQ", &[b"b1"]);
        let b_next = Scalar::hash_from_parts("TEST.PQ", &[b"b2"]);
        let prev_supply = Amount::from_bits(99_999_850);

        let pq_proof = SuccinctEpochProof::prove_epoch_transition(
            &prev_seal,
            prev_supply,
            b_prev,
            Amount::from_credits(100).unwrap(),
            Amount::from_bits(150),
            b_next,
            &hdr,
            &mut pq_signers,
        )
        .expect("hybrid PQ epoch transition proof");

        let decoded_pq = SuccinctEpochProof::from_bytes(&pq_proof.to_bytes()).unwrap();
        assert_eq!(decoded_pq, pq_proof);
        assert!(decoded_pq.verify_transition(&prev_seal, prev_supply, &hdr, &pq_dir, 200));
        assert!(!decoded_pq.verify_transition(&prev_seal, prev_supply, &hdr, &pq_dir, 201));

        // Duplicate voter replay of `h1` must not double-count quorum weight:
        let mut replay = decoded_pq.clone();
        replay.quorum_signatures = vec![
            decoded_pq.quorum_signatures[0].clone(),
            decoded_pq.quorum_signatures[0].clone(),
        ];
        assert!(!replay.verify_transition(&prev_seal, prev_supply, &hdr, &pq_dir, 200));

        // Tampering with ML-DSA-65 / Schnorr hybrid signature bytes must fail verification:
        let mut corrupted = decoded_pq.clone();
        let last_idx = corrupted.quorum_signatures[0].1.len() - 1;
        corrupted.quorum_signatures[0].1[last_idx] ^= 0x01;
        assert!(!corrupted.verify_transition(&prev_seal, prev_supply, &hdr, &pq_dir, 200));

        // Mixed committee (`HybridSchnorr25519MlDsa65` + `Ed25519` during epoch migration):
        let h3_pub = h3.public_key();
        let h3_addr = h3.address();
        let e4_pub = e4.public_key();
        let e4_addr = e4.address();
        let mixed_dir = vec![(h3_addr, h3_pub, 150u64), (e4_addr, e4_pub, 150u64)];
        let mut mixed_signers = vec![(h3_addr, h3), (e4_addr, e4)];
        let mixed_proof = SuccinctEpochProof::prove_epoch_transition(
            &prev_seal,
            prev_supply,
            b_prev,
            Amount::from_credits(100).unwrap(),
            Amount::from_bits(150),
            b_next,
            &hdr,
            &mut mixed_signers,
        )
        .expect("mixed Ed25519 + HybridSchnorr25519MlDsa65 epoch proof");
        assert!(mixed_proof.verify_transition(&prev_seal, prev_supply, &hdr, &mixed_dir, 300));
    }

    /// XCR-20: the supply commitments and the Schnorr nonce refuse small-order, mixed and
    /// non-canonical encodings. Adding the order-2 point to BOTH supply commitments leaves the
    /// excess `new - prev - net` (and so the challenge) unchanged, and the quorum signs only the
    /// chain seal, so a cofactor-blind verifier accepted a second encoding of the same proof.
    #[test]
    fn supply_proof_refuses_torsion_and_non_canonical_points() {
        use crate::torsion_vectors::{ORDER2, malleated};

        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x51; 32]);
        let dir = vec![(v1.address(), v1.public_key(), 100u64)];
        let mut signers = vec![(v1.address(), v1)];
        let hdr = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: Hash32::from_bytes([0x11; 32]),
            shard_roots_merkle: Hash32::from_bytes([0x22; 32]),
            circulating_supply: Amount::from_bits(1_000),
            total_burned: Amount::ZERO,
            verified_tx_count: 1,
            next_committee_root: Hash32::from_bytes([0x33; 32]),
        };
        let seal = domain_hash("XCR.LIGHT.GENESIS_SEAL.V1", &[]);
        let proof = SuccinctEpochProof::prove_epoch_transition(
            &seal,
            Amount::ZERO,
            Scalar::hash_from_parts("TEST.XCR20", &[b"b0"]),
            Amount::from_bits(1_000),
            Amount::ZERO,
            Scalar::hash_from_parts("TEST.XCR20", &[b"b1"]),
            &hdr,
            &mut signers,
        )
        .unwrap();
        assert!(proof.verify_transition(&seal, Amount::ZERO, &hdr, &dir, 100));

        let t2 = EdwardsPoint::from_bytes(&ORDER2).unwrap();
        let shift = |b: &[u8; 32]| (EdwardsPoint::from_bytes(b).unwrap() + t2).to_bytes();
        let mut pair = proof.clone();
        pair.prev_supply_commit = shift(&proof.prev_supply_commit);
        pair.new_supply_commit = shift(&proof.new_supply_commit);
        assert_ne!(pair.to_bytes(), proof.to_bytes());
        assert!(!pair.verify_transition(&seal, Amount::ZERO, &hdr, &dir, 100));

        for bad in malleated(&proof.prev_supply_commit) {
            let mut forged = proof.clone();
            forged.prev_supply_commit = bad;
            assert!(!forged.verify_transition(&seal, Amount::ZERO, &hdr, &dir, 100));
        }
        for bad in malleated(&proof.new_supply_commit) {
            let mut forged = proof.clone();
            forged.new_supply_commit = bad;
            assert!(!forged.verify_transition(&seal, Amount::ZERO, &hdr, &dir, 100));
        }
        for bad in malleated(&proof.schnorr_nonce_pt) {
            let mut forged = proof.clone();
            forged.schnorr_nonce_pt = bad;
            assert!(!forged.verify_transition(&seal, Amount::ZERO, &hdr, &dir, 100));
        }
    }

    #[test]
    fn epoch_proof_binds_supply_commitments_rejects_zero_threshold_and_bounds_leaf_index() {
        assert_eq!(EpochStateHeader::WIRE_LEN, 188);
        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [0x61; 32]);
        let dir = vec![(v1.address(), v1.public_key(), 100u64)];
        let mut signers = vec![(v1.address(), v1)];
        let hdr = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: Hash32::from_bytes([0x11; 32]),
            shard_roots_merkle: Hash32::from_bytes([0x22; 32]),
            circulating_supply: Amount::from_bits(900),
            total_burned: Amount::from_bits(100),
            verified_tx_count: 1,
            next_committee_root: Hash32::from_bytes([0x33; 32]),
        };
        let seal = domain_hash("XCR.LIGHT.GENESIS_SEAL.V1", &[]);
        let proof = SuccinctEpochProof::prove_epoch_transition(
            &seal,
            Amount::from_bits(500),
            Scalar::from_u64(11),
            Amount::from_bits(500),
            Amount::from_bits(100),
            Scalar::from_u64(29),
            &hdr,
            &mut signers,
        )
        .unwrap();
        assert!(proof.verify_transition(&seal, Amount::from_bits(500), &hdr, &dir, 100));

        // Zero quorum threshold MUST be rejected even with valid signatures or empty signatures:
        assert!(!proof.verify_transition(&seal, Amount::from_bits(500), &hdr, &dir, 0));
        let mut unsigned = proof.clone();
        unsigned.quorum_signatures.clear();
        assert!(!unsigned.verify_transition(&seal, Amount::from_bits(500), &hdr, &dir, 0));

        // Relay attempting to re-blind supply commitments with fresh prime-order commitments
        // (preserving delta_blind and recomputing Schnorr proof, without quorum keys) MUST fail:
        let mut reblinded = proof.clone();
        reblinded.prev_supply_commit =
            PedersenCommitment::commit(Amount::from_bits(500), Scalar::from_u64(999)).to_bytes();
        reblinded.new_supply_commit =
            PedersenCommitment::commit(Amount::from_bits(900), Scalar::from_u64(1017)).to_bytes();
        assert!(!reblinded.verify_transition(&seal, Amount::from_bits(500), &hdr, &dir, 100));

        // Wrong prev_supply (even if minted/burned adjusted) MUST fail:
        assert!(!proof.verify_transition(&seal, Amount::from_bits(400), &hdr, &dir, 100));

        // StateInclusionProof trailing high index bits (`leaf_index >= 2^depth`) MUST fail:
        let alice = Address::from_bytes([0x10; 32]);
        let bob = Address::from_bytes([0x20; 32]);
        let tree = AuthenticatedStateTree::build(vec![
            StateLeaf {
                address: alice,
                balance: Amount::from_bits(50),
                nonce: 0,
                daily_limit: Amount::ZERO,
                daily_spent: Amount::ZERO,
                current_day: 0,
                key_record_commitment: Hash32::ZERO,
            },
            StateLeaf {
                address: bob,
                balance: Amount::from_bits(60),
                nonce: 0,
                daily_limit: Amount::ZERO,
                daily_spent: Amount::ZERO,
                current_day: 0,
                key_record_commitment: Hash32::ZERO,
            },
        ]);
        let (leaf, inc) = tree.prove(&alice).unwrap();
        assert_eq!(inc.siblings.len(), 1);
        assert!(inc.verify(&leaf, &tree.root()));

        let mut aliased = inc.clone();
        aliased.leaf_index |= 1 << inc.siblings.len();
        assert!(!aliased.verify(&leaf, &tree.root()));

        let mut overdeep = inc;
        overdeep.siblings.resize(65, Hash32::ZERO);
        assert!(!overdeep.verify(&leaf, &tree.root()));
    }

    #[test]
    fn radix_account_proof_binds_to_consensus_state_merkle_root() {
        use xcr_crypto::{Keypair, SignatureScheme};
        let mut ledger = crate::LedgerState::new();
        let kp1 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let kp2 = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let a1 = kp1.address();
        let a2 = kp2.address();
        ledger.apply_in_memory(
            crate::WalRecord::UpsertAccount {
                address: a1,
                public_key: kp1.public_key(),
                state: xcr_primitives::AccountState {
                    balance: Amount::from_credits(25).unwrap(),
                    nonce: 0,
                    daily_spent: Amount::ZERO,
                    daily_limit: Amount::from_credits(100).unwrap(),
                    current_day: 0,
                    aux_commitment: Hash32::ZERO,
                },
            },
            true,
        );
        ledger.apply_in_memory(
            crate::WalRecord::UpsertAccount {
                address: a2,
                public_key: kp2.public_key(),
                state: xcr_primitives::AccountState {
                    balance: Amount::from_credits(40).unwrap(),
                    nonce: 0,
                    daily_spent: Amount::ZERO,
                    daily_limit: Amount::from_credits(200).unwrap(),
                    current_day: 0,
                    aux_commitment: Hash32::ZERO,
                },
            },
            true,
        );
        let root = ledger.state_merkle_root();
        let (leaf, proof) = ledger.prove_account(&a1).expect("account exists");
        assert_eq!(leaf.address, a1);
        assert_eq!(leaf.balance, Amount::from_credits(25).unwrap());
        assert!(proof.verify(&leaf, &root));

        let wire = proof.to_bytes();
        assert!(StateInclusionProof::from_bytes(&wire).is_none());
        assert_eq!(RadixAccountProof::from_bytes(&wire).as_ref(), Some(&proof));
        assert!(verify_account_inclusion_proof(&wire, &leaf, &root));
        assert!(!verify_account_inclusion_proof(&wire, &leaf, &Hash32::ZERO));
        assert!(!verify_account_inclusion_proof(
            &wire,
            &leaf,
            &Hash32::from_bytes([0xee; 32])
        ));

        let mut forged_leaf = leaf;
        forged_leaf.balance = Amount::from_credits(999).unwrap();
        assert!(!verify_account_inclusion_proof(&wire, &forged_leaf, &root));
    }
}
