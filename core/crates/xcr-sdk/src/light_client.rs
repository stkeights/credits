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

//! Stage-2 **`MobileLightClient`** (`< 200 bytes` RAM state, `< 10 MB` for 50,000+ epochs).
//!
//! Tracks quorum-certified `EpochStateHeader` transitions from `Genesis (0 XCR)` and verifies
//! compact `O(log2 N)` `StateInclusionProof`s so mobile and browser wallets never trust RPC nodes.
//!
//! All header verification, genesis seal derivation, and `XCR.MESH.COMMITTEE.V1` commitment logic
//! delegate directly to [`xcr_epoch_kernel::LightClientVerifier`]. `MobileLightClient`
//! intentionally does **not** implement `Default`: production networks (`Mainnet`, `TestnetBeta`)
//! require an explicit non-zero pinned Epoch-1 `expected_committee_root` via
//! [`MobileLightClient::for_network`], [`MobileLightClient::from_pinned_genesis`], or
//! [`MobileLightClient::from_pinned_genesis_for_chain`]. Only local devnets/tests may call
//! [`MobileLightClient::new_unpinned_for_devnet`].

use core::ops::{Deref, DerefMut};

use xcr_consensus::{NetworkProfile, QuorumCommittee};
use xcr_primitives::{ChainDomain, EpochId, Hash32};
use xcr_state::{EpochStateHeader, StateInclusionProof, StateLeaf, SuccinctEpochProof};

pub use xcr_epoch_kernel::{LightClientError, LightClientVerifier};
pub use xcr_stark::{
    CommitteeMember, EpochCommitteeVote, StarkParams, VerifiedEpochCheckpoint,
    VerifiedEpochCheckpointStatement, compute_committee_root, verify_epoch_checkpoint_chain,
    verify_verified_epoch_checkpoint,
};
pub use xcr_state::light_client::{
    LightClientCheckpointError, LightClientVerifier as RecursiveLightClientVerifier,
    PROOF_SUITE_RECURSIVE_STARK, RECURSIVE_LC_CHECKPOINT_MAGIC_V2, RECURSIVE_LC_INNER_PARAMS,
    RECURSIVE_LC_OUTER_PARAMS, RecursiveLightClientCheckpoint, verify_account_inclusion_proof,
    verify_recursive_light_client_header_transition, verify_recursive_light_client_transition,
};

/// Ultra-lightweight client verifier (~200 bytes in memory) suitable for phones, NFC cards, and
/// WASM, supporting both sequential header sync ([`Self::verify_and_advance`]) and `O(1)`
/// epoch-skipping Suite `0x04` Layer-0 committee-quorum recursive STARK sync
/// ([`Self::advance_with_recursive_checkpoint`], `[S5-E6]`, `[S1-E02]`).
///
/// Intentionally does **not** implement `Default` so production wallets can never silently boot
/// without a pinned Epoch-1 committee root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileLightClient {
    inner: LightClientVerifier,
    min_quorum_threshold: u128,
}

impl Deref for MobileLightClient {
    type Target = LightClientVerifier;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for MobileLightClient {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl From<LightClientVerifier> for MobileLightClient {
    #[inline]
    fn from(inner: LightClientVerifier) -> Self {
        Self {
            inner,
            min_quorum_threshold: 1,
        }
    }
}

impl MobileLightClient {
    /// Initializes at Constitutional Fair-Launch Genesis (`Epoch 0`, `0 XCR`) with a mandatory
    /// non-zero `expected_committee_root` for Epoch 1 (`XCR.LIGHT.GENESIS_SEAL.V1`).
    pub fn from_pinned_genesis(expected_committee_root: Hash32) -> Result<Self, LightClientError> {
        LightClientVerifier::from_pinned_genesis(expected_committee_root).map(Self::from)
    }

    /// Initializes at Genesis for `chain` (`XCR.LIGHT.GENESIS_SEAL.V2`), pinning the mandatory
    /// non-zero Epoch-1 `expected_committee_root` so no untrusted RPC can bootstrap the client
    /// onto a forged validator committee or cross-chain replay headers.
    pub fn from_pinned_genesis_for_chain(
        chain: &ChainDomain,
        expected_committee_root: Hash32,
    ) -> Result<Self, LightClientError> {
        LightClientVerifier::from_pinned_genesis_for_chain(chain, expected_committee_root)
            .map(Self::from)
    }

    /// Network-enforced constructor:
    /// - On [`NetworkProfile::Mainnet`] and [`NetworkProfile::TestnetBeta`], strictly requires
    ///   `Some(non_zero_root)` and returns [`LightClientError::UnpinnedGenesisDisallowed`] when
    ///   `None` is passed.
    /// - On [`NetworkProfile::LocalDevnet`], pins `root` when provided or falls back to
    ///   [`Self::new_unpinned_for_devnet`] when `None`.
    pub fn for_network(
        network: NetworkProfile,
        expected_committee_root: Option<Hash32>,
    ) -> Result<Self, LightClientError> {
        LightClientVerifier::for_network(network, expected_committee_root).map(Self::from)
    }

    /// Explicit unpinned constructor strictly for ephemeral local devnets and unit tests.
    ///
    /// **NEVER** use on Mainnet or TestnetBeta: without a pinned Epoch-1 committee root, an
    /// untrusted RPC can bootstrap the client onto a rogue self-signed committee.
    pub fn new_unpinned_for_devnet() -> Self {
        Self {
            inner: LightClientVerifier::new_unpinned_for_devnet(),
            min_quorum_threshold: 1,
        }
    }

    /// Anchors a light client at any trusted Suite `0x04` checkpoint
    /// `(epoch, state_root, committee_root)` with a mandatory non-zero `committee_root` and
    /// `min_quorum_threshold >= 1`.
    pub fn from_recursive_checkpoint_anchor(
        epoch: EpochId,
        state_root: Hash32,
        committee_root: Hash32,
        min_quorum_threshold: u128,
    ) -> Result<Self, LightClientError> {
        let mut inner = LightClientVerifier::from_pinned_genesis(committee_root)?;
        inner.latest_epoch = epoch;
        inner.latest_state_root = state_root;
        Ok(Self {
            inner,
            min_quorum_threshold: min_quorum_threshold.max(1),
        })
    }

    /// Configures the minimum committee quorum weight floor enforced by Suite `0x04` recursive
    /// checkpoint verification (`>= 1`).
    #[inline]
    pub fn with_min_quorum_threshold(mut self, min_quorum_threshold: u128) -> Self {
        self.min_quorum_threshold = min_quorum_threshold.max(1);
        self
    }

    /// Updates the minimum committee quorum weight floor enforced by Suite `0x04` recursive
    /// checkpoint verification (`>= 1`).
    #[inline]
    pub fn set_min_quorum_threshold(&mut self, min_quorum_threshold: u128) {
        self.min_quorum_threshold = min_quorum_threshold.max(1);
    }

    /// Returns the configured minimum quorum weight floor for Suite `0x04` recursive checkpoints.
    #[inline]
    pub const fn min_quorum_threshold(&self) -> u128 {
        self.min_quorum_threshold
    }

    /// Builds a snapshot of the protocol [`RecursiveLightClientVerifier`] anchored at this
    /// client's currently trusted `(latest_epoch, latest_state_root, expected_committee_root)`.
    ///
    /// Refuses unpinned clients (`expected_committee_root` is `None` or `Hash32::ZERO`) so no
    /// attacker can bootstrap recursive sync onto a fabricated committee (`[S1-E02]`).
    pub fn recursive_verifier(
        &self,
    ) -> Result<RecursiveLightClientVerifier, LightClientCheckpointError> {
        let Some(comm) = self.inner.expected_committee_root else {
            return Err(LightClientCheckpointError::CommitteeRootMismatch {
                expected: Hash32::ZERO,
                got: Hash32::ZERO,
            });
        };
        if comm == Hash32::ZERO {
            return Err(LightClientCheckpointError::CommitteeRootMismatch {
                expected: Hash32::ZERO,
                got: Hash32::ZERO,
            });
        }
        Ok(RecursiveLightClientVerifier::new(
            self.inner.latest_epoch,
            self.inner.latest_state_root,
            comm,
            self.min_quorum_threshold.max(1),
        ))
    }

    /// Returns a reference to the underlying protocol [`LightClientVerifier`].
    #[inline]
    pub const fn verifier(&self) -> &LightClientVerifier {
        &self.inner
    }

    /// Consumes this wrapper and returns the underlying protocol [`LightClientVerifier`].
    #[inline]
    pub fn into_verifier(self) -> LightClientVerifier {
        self.inner
    }

    /// Returns `true` iff this client currently pins a non-empty expected committee root.
    #[inline]
    pub const fn is_pinned(&self) -> bool {
        self.inner.is_pinned()
    }

    /// Canonical `XCR.MESH.COMMITTEE.V1` commitment matching `EpochStateHeader::next_committee_root`,
    /// delegated to [`LightClientVerifier::committee_root`].
    pub fn committee_root(committee: &QuorumCommittee) -> Hash32 {
        LightClientVerifier::committee_root(committee)
    }

    /// Verifies an [`EpochStateHeader`] + [`SuccinctEpochProof`] against `committee` and advances
    /// the mobile client's trusted state root without downloading epoch transactions.
    pub fn verify_and_advance(
        &mut self,
        header: &EpochStateHeader,
        proof: &SuccinctEpochProof,
        committee: &QuorumCommittee,
    ) -> Result<(), LightClientError> {
        self.inner.verify_and_advance(header, proof, committee)
    }

    /// Verifies a hardened Suite `0x04` (`XRC2`, `EPOCH_COMMITTEE_PROOF_VERSION = 2`) serialized
    /// [`RecursiveLightClientCheckpoint`] under production STARK parameters
    /// ([`RECURSIVE_LC_INNER_PARAMS`], [`RECURSIVE_LC_OUTER_PARAMS`]) and jumps this client
    /// directly across arbitrary epoch spans (e.g. 100 or 1,000 years in `< 100 KB`, `O(1)`).
    ///
    /// Strictly rejects legacy keyless v1 payloads, zero-key committee forgeries, wrong committee
    /// roots, tampered state roots, and under-quorum checkpoints without mutating client state.
    pub fn advance_with_recursive_checkpoint(
        &mut self,
        checkpoint_bytes: &[u8],
    ) -> Result<(), LightClientCheckpointError> {
        self.advance_with_recursive_checkpoint_with_params(
            checkpoint_bytes,
            &RECURSIVE_LC_INNER_PARAMS,
            &RECURSIVE_LC_OUTER_PARAMS,
        )
    }

    /// Like [`Self::advance_with_recursive_checkpoint`] with explicit STARK parameter profiles
    /// (still enforcing `xcr_stark` security floors and Layer-0 committee-quorum v2).
    pub fn advance_with_recursive_checkpoint_with_params(
        &mut self,
        checkpoint_bytes: &[u8],
        inner_params: &StarkParams,
        outer_params: &StarkParams,
    ) -> Result<(), LightClientCheckpointError> {
        let mut verifier = self.recursive_verifier()?;
        verifier.advance_recursive_bytes_with_params(
            checkpoint_bytes,
            inner_params,
            outer_params,
        )?;
        let decoded = RecursiveLightClientCheckpoint::from_bytes(checkpoint_bytes)
            .ok_or(LightClientCheckpointError::MalformedCheckpointEncoding)?;
        self.apply_verified_recursive_tip(
            verifier.trusted_epoch,
            verifier.trusted_state_root,
            verifier.trusted_committee_root,
            decoded.seal_id,
            checkpoint_bytes.len(),
        );
        Ok(())
    }

    /// Verifies and applies an already-decoded Suite `0x04` [`RecursiveLightClientCheckpoint`]
    /// under production STARK parameters.
    pub fn advance_with_checkpoint(
        &mut self,
        checkpoint: &RecursiveLightClientCheckpoint,
    ) -> Result<(), LightClientCheckpointError> {
        self.advance_with_checkpoint_with_params(
            checkpoint,
            &RECURSIVE_LC_INNER_PARAMS,
            &RECURSIVE_LC_OUTER_PARAMS,
        )
    }

    /// Verifies and applies an already-decoded Suite `0x04` [`RecursiveLightClientCheckpoint`]
    /// under explicit STARK parameter profiles.
    pub fn advance_with_checkpoint_with_params(
        &mut self,
        checkpoint: &RecursiveLightClientCheckpoint,
        inner_params: &StarkParams,
        outer_params: &StarkParams,
    ) -> Result<(), LightClientCheckpointError> {
        let mut verifier = self.recursive_verifier()?;
        verifier.advance_recursive_with_params(checkpoint, inner_params, outer_params)?;
        let wire_len = checkpoint.to_bytes().len();
        self.apply_verified_recursive_tip(
            verifier.trusted_epoch,
            verifier.trusted_state_root,
            verifier.trusted_committee_root,
            checkpoint.seal_id,
            wire_len,
        );
        Ok(())
    }

    /// Atomically verifies a contiguous chain of hardened Suite `0x04`
    /// [`RecursiveLightClientCheckpoint`]s via [`verify_epoch_checkpoint_chain`] under production
    /// STARK parameters, updating client state ONLY if every transition verifies.
    pub fn advance_with_checkpoint_chain(
        &mut self,
        checkpoints: &[RecursiveLightClientCheckpoint],
    ) -> Result<(), LightClientCheckpointError> {
        self.advance_with_checkpoint_chain_with_params(
            checkpoints,
            &RECURSIVE_LC_INNER_PARAMS,
            &RECURSIVE_LC_OUTER_PARAMS,
        )
    }

    /// Atomically verifies a contiguous chain of hardened Suite `0x04` checkpoints under explicit
    /// STARK parameter profiles.
    pub fn advance_with_checkpoint_chain_with_params(
        &mut self,
        checkpoints: &[RecursiveLightClientCheckpoint],
        inner_params: &StarkParams,
        outer_params: &StarkParams,
    ) -> Result<(), LightClientCheckpointError> {
        let mut verifier = self.recursive_verifier()?;
        verifier.advance_recursive_chain_with_params(checkpoints, inner_params, outer_params)?;
        let tip_seal = checkpoints
            .last()
            .map(|c| c.seal_id)
            .unwrap_or(self.inner.latest_header_hash);
        let total_wire_bytes = checkpoints
            .iter()
            .fold(0usize, |acc, c| acc.saturating_add(c.to_bytes().len()));
        self.apply_verified_recursive_tip(
            verifier.trusted_epoch,
            verifier.trusted_state_root,
            verifier.trusted_committee_root,
            tip_seal,
            total_wire_bytes,
        );
        Ok(())
    }

    /// Decodes and atomically verifies a contiguous chain of serialized Suite `0x04` checkpoints
    /// under production STARK parameters.
    pub fn advance_with_checkpoint_chain_bytes(
        &mut self,
        checkpoints_bytes: &[&[u8]],
    ) -> Result<(), LightClientCheckpointError> {
        self.advance_with_checkpoint_chain_bytes_with_params(
            checkpoints_bytes,
            &RECURSIVE_LC_INNER_PARAMS,
            &RECURSIVE_LC_OUTER_PARAMS,
        )
    }

    /// Decodes and atomically verifies a contiguous chain of serialized Suite `0x04` checkpoints
    /// under explicit STARK parameter profiles.
    pub fn advance_with_checkpoint_chain_bytes_with_params(
        &mut self,
        checkpoints_bytes: &[&[u8]],
        inner_params: &StarkParams,
        outer_params: &StarkParams,
    ) -> Result<(), LightClientCheckpointError> {
        if checkpoints_bytes.is_empty() {
            return Err(LightClientCheckpointError::EmptyCheckpointChain);
        }
        let mut decoded = Vec::with_capacity(checkpoints_bytes.len());
        for raw in checkpoints_bytes {
            if raw.first() == Some(&PROOF_SUITE_RECURSIVE_STARK)
                || (raw.len() >= 6
                    && raw[0..4] == RECURSIVE_LC_CHECKPOINT_MAGIC_V2
                    && raw[5] != xcr_stark::EPOCH_COMMITTEE_PROOF_VERSION)
            {
                return Err(LightClientCheckpointError::LegacyUnverifiedCheckpointRejected);
            }
            let ckpt = RecursiveLightClientCheckpoint::from_bytes(raw)
                .ok_or(LightClientCheckpointError::MalformedCheckpointEncoding)?;
            decoded.push(ckpt);
        }
        self.advance_with_checkpoint_chain_with_params(&decoded, inner_params, outer_params)
    }

    fn apply_verified_recursive_tip(
        &mut self,
        epoch: EpochId,
        state_root: Hash32,
        committee_root: Hash32,
        seal_id: Hash32,
        wire_bytes: usize,
    ) {
        self.inner.latest_epoch = epoch;
        self.inner.latest_state_root = state_root;
        self.inner.expected_committee_root = Some(committee_root);
        self.inner.latest_header_hash = seal_id;
        self.inner.verified_headers_bytes =
            self.inner.verified_headers_bytes.saturating_add(wire_bytes);
    }

    /// Cryptographically verifies a wallet's `balance` and `nonce` against `self.latest_state_root`.
    pub fn verify_my_account(
        &self,
        leaf: &StateLeaf,
        inclusion_proof: &StateInclusionProof,
    ) -> bool {
        self.inner.verify_my_account(leaf, inclusion_proof)
    }

    /// Cryptographically verifies serialized account inclusion proof bytes (`RadixAccountProof`
    /// or `StateInclusionProof`) against `self.latest_state_root`.
    pub fn verify_account_inclusion_bytes(&self, proof_bytes: &[u8], leaf: &StateLeaf) -> bool {
        verify_account_inclusion_proof(proof_bytes, leaf, &self.inner.latest_state_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::QuorumMember;
    use xcr_crypto::{Keypair, PublicKey, Scalar, SignatureScheme};
    use xcr_primitives::{Address, Amount, EpochId};
    use xcr_state::AuthenticatedStateTree;

    fn mk_committee(epoch: u64, base_seed: u8) -> (QuorumCommittee, Vec<(Address, Keypair)>) {
        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [base_seed; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [base_seed + 1; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [base_seed + 2; 32]);
        let committee = QuorumCommittee::new(
            EpochId(epoch),
            vec![
                QuorumMember {
                    address: v1.address(),
                    public_key: v1.public_key(),
                    weight: 100,
                    wan_rtt_ms: 150,
                },
                QuorumMember {
                    address: v2.address(),
                    public_key: v2.public_key(),
                    weight: 100,
                    wan_rtt_ms: 170,
                },
                QuorumMember {
                    address: v3.address(),
                    public_key: v3.public_key(),
                    weight: 100,
                    wan_rtt_ms: 190,
                },
            ],
        );
        let signers = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];
        (committee, signers)
    }

    #[test]
    fn mobile_light_client_syncs_in_204_bytes_and_rejects_lying_rpc() {
        let (committee, mut signers) = mk_committee(1, 1);
        let c1_root = MobileLightClient::committee_root(&committee);
        assert_eq!(c1_root, LightClientVerifier::committee_root(&committee));

        let mut mobile = MobileLightClient::from_pinned_genesis(c1_root).unwrap();
        assert!(mobile.is_pinned());

        let alice = Address::from_bytes([0xaa; 32]);
        let tree = AuthenticatedStateTree::build(vec![StateLeaf {
            address: alice,
            public_key: PublicKey {
                scheme: SignatureScheme::Ed25519,
                merkle_root: Hash32::ZERO,
            },
            balance: Amount::from_credits(100).unwrap(),
            nonce: 0,
            daily_limit: Amount::from_credits(250).unwrap(),
            daily_spent: Amount::ZERO,
            current_day: 0,
            last_touched_epoch: EpochId(0),
            key_record_commitment: Hash32::ZERO,
        }]);

        let hdr = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: tree.root(),
            shard_roots_merkle: Hash32::from_bytes([0x11; 32]),
            circulating_supply: Amount::from_credits(100).unwrap(),
            total_burned: Amount::ZERO,
            verified_tx_count: 1,
            next_committee_root: Hash32::from_bytes([0x22; 32]),
        };
        let proof = SuccinctEpochProof::prove_epoch_transition(
            &mobile.inductive_chain_seal,
            Amount::ZERO,
            Scalar::ZERO,
            Amount::from_credits(100).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(42),
            &hdr,
            &mut signers,
        )
        .unwrap();

        mobile.verify_and_advance(&hdr, &proof, &committee).unwrap();
        assert_eq!(mobile.verified_headers_bytes, 204);

        let (honest_leaf, branch) = tree.prove(&alice).unwrap();
        assert!(mobile.verify_my_account(&honest_leaf, &branch));

        // Untrusted RPC tries to lie that Alice has 0 XCR:
        let spoofed_leaf = StateLeaf {
            balance: Amount::ZERO,
            ..honest_leaf
        };
        assert!(!mobile.verify_my_account(&spoofed_leaf, &branch));
    }

    #[test]
    fn mobile_light_client_enforces_committee_continuity_and_epoch_overflow() {
        let mut mobile = MobileLightClient::new_unpinned_for_devnet();
        assert!(!mobile.is_pinned());

        let (c1, mut s1) = mk_committee(1, 11);
        let (c2, mut s2) = mk_committee(2, 21);

        let hdr1 = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: Hash32::from_bytes([0x41; 32]),
            shard_roots_merkle: Hash32::from_bytes([0x11; 32]),
            circulating_supply: Amount::from_credits(50).unwrap(),
            total_burned: Amount::ZERO,
            verified_tx_count: 1,
            next_committee_root: MobileLightClient::committee_root(&c2),
        };
        let proof1 = SuccinctEpochProof::prove_epoch_transition(
            &mobile.inductive_chain_seal,
            Amount::ZERO,
            Scalar::ZERO,
            Amount::from_credits(50).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(7),
            &hdr1,
            &mut s1,
        )
        .unwrap();
        mobile.verify_and_advance(&hdr1, &proof1, &c1).unwrap();
        assert_eq!(
            mobile.expected_committee_root,
            Some(MobileLightClient::committee_root(&c2))
        );

        let hdr2 = EpochStateHeader {
            epoch: EpochId(2),
            prev_header_hash: hdr1.header_hash(),
            prev_state_root: hdr1.new_state_root,
            new_state_root: Hash32::from_bytes([0x42; 32]),
            shard_roots_merkle: Hash32::from_bytes([0x22; 32]),
            circulating_supply: Amount::from_credits(100).unwrap(),
            total_burned: Amount::ZERO,
            verified_tx_count: 1,
            next_committee_root: Hash32::from_bytes([0x33; 32]),
        };

        // Rogue committee with self-signed valid quorum proof must be rejected!
        let (rogue_committee, mut rogue_signers) = mk_committee(2, 31);
        let rogue_proof = SuccinctEpochProof::prove_epoch_transition(
            &mobile.inductive_chain_seal,
            hdr1.circulating_supply,
            Scalar::from_u64(7),
            Amount::from_credits(50).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(9),
            &hdr2,
            &mut rogue_signers,
        )
        .unwrap();
        assert_eq!(
            mobile.verify_and_advance(&hdr2, &rogue_proof, &rogue_committee),
            Err(LightClientError::BrokenCommitteeContinuity {
                expected: MobileLightClient::committee_root(&c2),
                actual: MobileLightClient::committee_root(&rogue_committee),
            })
        );

        // Committed committee c2 succeeds:
        let proof2 = SuccinctEpochProof::prove_epoch_transition(
            &mobile.inductive_chain_seal,
            hdr1.circulating_supply,
            Scalar::from_u64(7),
            Amount::from_credits(50).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(9),
            &hdr2,
            &mut s2,
        )
        .unwrap();
        mobile.verify_and_advance(&hdr2, &proof2, &c2).unwrap();
        assert_eq!(
            mobile.expected_committee_root,
            Some(Hash32::from_bytes([0x33; 32]))
        );

        // Epoch u64::MAX rejects overflow cleanly without wrapping:
        mobile.latest_epoch = EpochId(u64::MAX);
        assert_eq!(
            mobile.verify_and_advance(&hdr2, &proof2, &c2),
            Err(LightClientError::EpochOverflow)
        );
    }

    #[test]
    fn production_networks_require_pinned_genesis_committee_and_reject_rogue_epoch1() {
        // Mainnet and TestnetBeta strictly forbid unpinned genesis (`None`).
        assert_eq!(
            MobileLightClient::for_network(NetworkProfile::Mainnet, None),
            Err(LightClientError::UnpinnedGenesisDisallowed(
                NetworkProfile::Mainnet
            ))
        );
        assert_eq!(
            MobileLightClient::for_network(NetworkProfile::TestnetBeta, None),
            Err(LightClientError::UnpinnedGenesisDisallowed(
                NetworkProfile::TestnetBeta
            ))
        );
        // Zero committee root is always rejected.
        assert!(matches!(
            MobileLightClient::from_pinned_genesis(Hash32::ZERO),
            Err(LightClientError::BrokenCommitteeContinuity { .. })
        ));
        assert!(matches!(
            MobileLightClient::from_pinned_genesis_for_chain(&crate::TEST_CHAIN, Hash32::ZERO),
            Err(LightClientError::BrokenCommitteeContinuity { .. })
        ));
        assert!(matches!(
            MobileLightClient::for_network(NetworkProfile::Mainnet, Some(Hash32::ZERO)),
            Err(LightClientError::BrokenCommitteeContinuity { .. })
        ));

        // LocalDevnet permits explicit unpinned mode.
        let dev = MobileLightClient::for_network(NetworkProfile::LocalDevnet, None).unwrap();
        assert!(!dev.is_pinned());

        let (c1, mut s1) = mk_committee(1, 41);
        let (rogue, mut s_rogue) = mk_committee(1, 51);
        let (c_wrong_epoch, _) = mk_committee(9, 41);
        let c1_root = MobileLightClient::committee_root(&c1);

        let mut mobile =
            MobileLightClient::for_network(NetworkProfile::Mainnet, Some(c1_root)).unwrap();
        assert!(mobile.is_pinned());

        // Rogue Epoch-1 committee is immediately refused by a pinned client.
        let hdr_base = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: Hash32::from_bytes([0x51; 32]),
            shard_roots_merkle: Hash32::from_bytes([0x11; 32]),
            circulating_supply: Amount::from_credits(10).unwrap(),
            total_burned: Amount::ZERO,
            verified_tx_count: 1,
            next_committee_root: Hash32::from_bytes([0x99; 32]),
        };
        let rogue_proof = SuccinctEpochProof::prove_epoch_transition(
            &mobile.inductive_chain_seal,
            Amount::ZERO,
            Scalar::ZERO,
            Amount::from_credits(10).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(3),
            &hdr_base,
            &mut s_rogue,
        )
        .unwrap();
        assert_eq!(
            mobile.verify_and_advance(&hdr_base, &rogue_proof, &rogue),
            Err(LightClientError::BrokenCommitteeContinuity {
                expected: c1_root,
                actual: MobileLightClient::committee_root(&rogue),
            })
        );

        // Zero next_committee_root must be rejected rather than clearing expected_committee_root.
        let zero_next_hdr = EpochStateHeader {
            next_committee_root: Hash32::ZERO,
            ..hdr_base.clone()
        };
        let zero_next_proof = SuccinctEpochProof::prove_epoch_transition(
            &mobile.inductive_chain_seal,
            Amount::ZERO,
            Scalar::ZERO,
            Amount::from_credits(10).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(3),
            &zero_next_hdr,
            &mut s1,
        )
        .unwrap();
        assert_eq!(
            mobile.verify_and_advance(&zero_next_hdr, &zero_next_proof, &c1),
            Err(LightClientError::BrokenCommitteeContinuity {
                expected: c1_root,
                actual: Hash32::ZERO,
            })
        );
        assert_eq!(mobile.expected_committee_root, Some(c1_root));

        // Committee whose epoch does not match header.epoch must be rejected.
        let valid_proof = SuccinctEpochProof::prove_epoch_transition(
            &mobile.inductive_chain_seal,
            Amount::ZERO,
            Scalar::ZERO,
            Amount::from_credits(10).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(3),
            &hdr_base,
            &mut s1,
        )
        .unwrap();
        assert_eq!(
            mobile.verify_and_advance(&hdr_base, &valid_proof, &c_wrong_epoch),
            Err(LightClientError::NonSequentialEpoch {
                expected: EpochId(1),
                actual: EpochId(9),
            })
        );

        // Matching pinned genesis committee + non-zero next_committee_root advances cleanly.
        mobile
            .verify_and_advance(&hdr_base, &valid_proof, &c1)
            .unwrap();
        assert_eq!(
            mobile.expected_committee_root,
            Some(Hash32::from_bytes([0x99; 32]))
        );
    }

    #[test]
    fn mobile_light_client_jumps_1000_years_via_suite_04_recursive_stark_and_rejects_zero_key_forgeries()
     {
        use xcr_stark::RpoXmssKeypair;

        // Security-floor-compliant STARK parameters (`blowup >= 16, queries >= 32`).
        let inner_params = StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 0,
            fri_arity: 2,
            remainder_degree: 64,
        };
        let outer_params = StarkParams {
            blowup: 16,
            queries: 32,
            grinding_bits: 0,
            fri_arity: 8,
            remainder_degree: 16,
        };

        // 3 honest RPO-XMSS validators at Year 0 (Epoch 0), total weight = 300.
        // Strict BFT > 2/3 supermajority (`EX-01`) requires `bft_supermajority_quorum(300) = 201`,
        // met by voters 0 + 1 (`101 + 100 = 201`).
        let mut honest_kps_0: Vec<RpoXmssKeypair> = (0..3u8)
            .map(|i| RpoXmssKeypair::from_seed([0x61 + i; 32]))
            .collect();
        let weights = [101u128, 100, 99];
        let committee_0: Vec<CommitteeMember> = honest_kps_0
            .iter()
            .zip(weights)
            .map(|(kp, weight)| CommitteeMember {
                public_key: kp.public_key(),
                weight,
            })
            .collect();
        let comm_root_0 = Hash32(compute_committee_root(&committee_0));

        // Year-100 committee (Epoch 52,560,000) -> Year-1000 committee (Epoch 525,600,000).
        let mut honest_kps_100: Vec<RpoXmssKeypair> = (0..3u8)
            .map(|i| RpoXmssKeypair::from_seed([0x81 + i; 32]))
            .collect();
        let committee_100: Vec<CommitteeMember> = honest_kps_100
            .iter()
            .zip(weights)
            .map(|(kp, weight)| CommitteeMember {
                public_key: kp.public_key(),
                weight,
            })
            .collect();
        let comm_root_100 = Hash32(compute_committee_root(&committee_100));
        let comm_root_1000 = Hash32::from_bytes([0xCC; 32]);

        let alice = Address::from_bytes([0xAB; 32]);
        let year_1000_tree = AuthenticatedStateTree::build(vec![StateLeaf {
            address: alice,
            public_key: PublicKey {
                scheme: SignatureScheme::SlhDsa256s,
                merkle_root: Hash32::from_bytes([0x77; 32]),
            },
            balance: Amount::from_credits(1_000_000).unwrap(),
            nonce: 42,
            daily_limit: Amount::from_credits(50_000).unwrap(),
            daily_spent: Amount::ZERO,
            current_day: 365_000,
            last_touched_epoch: EpochId(525_600_000),
            key_record_commitment: Hash32::ZERO,
        }]);
        let state_root_100 = Hash32::from_bytes([0x33; 32]);
        let state_root_1000 = year_1000_tree.root();
        let seal_100 = Hash32::from_bytes([0x44; 32]);
        let seal_1000 = Hash32::from_bytes([0x55; 32]);

        // Checkpoint 1: Epoch 0 -> Epoch 52,560,000 (100-year O(1) skip).
        let msg_1 = RecursiveLightClientCheckpoint::vote_message(
            EpochId(0),
            EpochId(52_560_000),
            Hash32::ZERO,
            state_root_100,
            comm_root_0,
            comm_root_100,
            seal_100,
            300,
            201,
            201,
            2,
        );
        let votes_1: Vec<EpochCommitteeVote> = (0..2)
            .map(|i| EpochCommitteeVote {
                member_index: i as u16,
                signature: honest_kps_0[i].sign_for_slot(0, 0, &msg_1).unwrap(),
            })
            .collect();

        // Checkpoint 2: Epoch 52,560,000 -> Epoch 525,600,000 (Year 100 -> Year 1,000 skip).
        let msg_2 = RecursiveLightClientCheckpoint::vote_message(
            EpochId(52_560_000),
            EpochId(525_600_000),
            state_root_100,
            state_root_1000,
            comm_root_100,
            comm_root_1000,
            seal_1000,
            300,
            201,
            201,
            2,
        );
        let votes_2: Vec<EpochCommitteeVote> = (0..2)
            .map(|i| EpochCommitteeVote {
                member_index: i as u16,
                signature: honest_kps_100[i].sign_for_slot(0, 0, &msg_2).unwrap(),
            })
            .collect();

        // Zero-key attacker fabricates their OWN committee keys to attempt a forged state root.
        let mut attacker_kp = RpoXmssKeypair::from_seed([0xE0; 32]);
        let attacker_comm = vec![CommitteeMember {
            public_key: attacker_kp.public_key(),
            weight: 201,
        }];
        let attacker_comm_root = Hash32(compute_committee_root(&attacker_comm));
        let forged_state = Hash32::from_bytes([0xEE; 32]);
        let attacker_msg = RecursiveLightClientCheckpoint::vote_message(
            EpochId(0),
            EpochId(52_560_000),
            Hash32::ZERO,
            forged_state,
            attacker_comm_root,
            comm_root_100,
            seal_100,
            201,
            201,
            201,
            1,
        );
        let attacker_votes = vec![EpochCommitteeVote {
            member_index: 0,
            signature: attacker_kp.sign_for_slot(0, 0, &attacker_msg).unwrap(),
        }];

        // Prove all 3 full security-floor Suite 0x04 checkpoints concurrently to keep tests fast.
        let (ckpt_1, ckpt_2, attacker_ckpt) = std::thread::scope(|s| {
            let h1 = s.spawn(|| {
                RecursiveLightClientCheckpoint::prove_with_params(
                    EpochId(0),
                    EpochId(52_560_000),
                    Hash32::ZERO,
                    state_root_100,
                    comm_root_100,
                    seal_100,
                    201,
                    &committee_0,
                    &votes_1,
                    &inner_params,
                    &outer_params,
                    [0xA1; 32],
                )
                .expect("honest Year-0 -> Year-100 recursive STARK checkpoint")
            });
            let h2 = s.spawn(|| {
                RecursiveLightClientCheckpoint::prove_with_params(
                    EpochId(52_560_000),
                    EpochId(525_600_000),
                    state_root_100,
                    state_root_1000,
                    comm_root_1000,
                    seal_1000,
                    201,
                    &committee_100,
                    &votes_2,
                    &inner_params,
                    &outer_params,
                    [0xA2; 32],
                )
                .expect("honest Year-100 -> Year-1000 recursive STARK checkpoint")
            });
            let h3 = s.spawn(|| {
                RecursiveLightClientCheckpoint::prove_with_params(
                    EpochId(0),
                    EpochId(52_560_000),
                    Hash32::ZERO,
                    forged_state,
                    comm_root_100,
                    seal_100,
                    201,
                    &attacker_comm,
                    &attacker_votes,
                    &inner_params,
                    &outer_params,
                    [0xE1; 32],
                )
                .expect("attacker proves for their own fake committee")
            });
            (h1.join().unwrap(), h2.join().unwrap(), h3.join().unwrap())
        });
        let wire_1 = ckpt_1.to_bytes();
        let wire_2 = ckpt_2.to_bytes();
        // O(1) succinctness: jumping 100 years (52.56M epochs) vs 900 years (473.04M epochs)
        // stays sub-megabyte and constant-size independent of the epoch gap (vs 26-105 TB linear!).
        assert!(
            wire_1.len() < 1024 * 1024 && wire_2.len() < 1024 * 1024,
            "Suite 0x04 checkpoints should stay O(1) sub-MiB, got {} and {} bytes",
            wire_1.len(),
            wire_2.len()
        );
        assert!(
            wire_1.len().abs_diff(wire_2.len()) < 16 * 1024,
            "Suite 0x04 checkpoint size must be O(1) independent of epoch span ({} vs {} bytes)",
            wire_1.len(),
            wire_2.len()
        );

        // Anchor MobileLightClient at Genesis (Epoch 0) with pinned committee root & quorum floor 200.
        let mut mobile = MobileLightClient::from_pinned_genesis(comm_root_0)
            .unwrap()
            .with_min_quorum_threshold(200);

        // Unpinned devnet client refuses recursive checkpoint advancement cleanly.
        let mut unpinned = MobileLightClient::new_unpinned_for_devnet();
        assert!(matches!(
            unpinned.advance_with_recursive_checkpoint_with_params(
                &wire_1,
                &inner_params,
                &outer_params
            ),
            Err(LightClientCheckpointError::CommitteeRootMismatch { .. })
        ));

        // Attack 1: Legacy unverified keyless v1 checkpoint bytes MUST be rejected.
        let mut legacy_v1 = vec![PROOF_SUITE_RECURSIVE_STARK];
        legacy_v1.extend_from_slice(&[0x55u8; 256]);
        assert_eq!(
            mobile.advance_with_recursive_checkpoint_with_params(
                &legacy_v1,
                &inner_params,
                &outer_params
            ),
            Err(LightClientCheckpointError::LegacyUnverifiedCheckpointRejected)
        );
        assert_eq!(mobile.latest_epoch, EpochId(0));

        // Attack 2: Unpatched zero-key attacker bytes rejected via CommitteeRootMismatch.
        assert_eq!(
            mobile.advance_with_recursive_checkpoint_with_params(
                &attacker_ckpt.to_bytes(),
                &inner_params,
                &outer_params
            ),
            Err(LightClientCheckpointError::CommitteeRootMismatch {
                expected: comm_root_0,
                got: attacker_comm_root,
            })
        );

        // Patched attacker checkpoint claiming honest `comm_root_0` rejected by Layer-0 STARK!
        let mut patched = attacker_ckpt.clone();
        patched.prev_committee_root = comm_root_0;
        patched.verified_checkpoint.statement.prev_committee_root = comm_root_0.0;
        patched
            .verified_checkpoint
            .transition_proof
            .statement
            .committee_root = comm_root_0.0;
        assert_eq!(
            mobile.advance_with_checkpoint_with_params(&patched, &inner_params, &outer_params),
            Err(LightClientCheckpointError::InvalidStarkProof)
        );
        assert_eq!(mobile.latest_epoch, EpochId(0));
        assert_eq!(mobile.latest_state_root, Hash32::ZERO);

        // Honest single-checkpoint jump (Year 0 -> Year 100) via raw wire bytes succeeds!
        mobile
            .advance_with_recursive_checkpoint_with_params(&wire_1, &inner_params, &outer_params)
            .expect("honest Suite 0x04 checkpoint advances MobileLightClient");
        assert_eq!(mobile.latest_epoch, EpochId(52_560_000));
        assert_eq!(mobile.latest_state_root, state_root_100);
        assert_eq!(mobile.expected_committee_root, Some(comm_root_100));

        // Second checkpoint (Year 100 -> Year 1,000) completes the 1,000-year sync!
        mobile
            .advance_with_recursive_checkpoint_with_params(&wire_2, &inner_params, &outer_params)
            .expect("second Suite 0x04 checkpoint advances to Year 1,000");
        assert_eq!(mobile.latest_epoch, EpochId(525_600_000));
        assert_eq!(mobile.latest_state_root, state_root_1000);
        assert_eq!(mobile.expected_committee_root, Some(comm_root_1000));

        // Account inclusion proof against the Year-1,000 state root verifies cleanly!
        let (alice_leaf, alice_proof) = year_1000_tree.prove(&alice).unwrap();
        assert!(mobile.verify_my_account(&alice_leaf, &alice_proof));
        assert!(mobile.verify_account_inclusion_bytes(&alice_proof.to_bytes(), &alice_leaf));

        // Full atomic multi-hop chain advance (Year 0 -> Year 100 -> Year 1,000) in one call!
        let mut chain_mobile = MobileLightClient::from_pinned_genesis(comm_root_0)
            .unwrap()
            .with_min_quorum_threshold(200);
        chain_mobile
            .advance_with_checkpoint_chain_bytes_with_params(
                &[wire_1.as_slice(), wire_2.as_slice()],
                &inner_params,
                &outer_params,
            )
            .expect("atomic multi-hop Suite 0x04 chain advances Year 0 -> Year 1,000");
        assert_eq!(chain_mobile.latest_epoch, EpochId(525_600_000));
        assert_eq!(chain_mobile.latest_state_root, state_root_1000);
        assert!(chain_mobile.verify_my_account(&alice_leaf, &alice_proof));
    }
}
