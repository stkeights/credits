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
use xcr_primitives::{ChainDomain, Hash32};
use xcr_state::{EpochStateHeader, StateInclusionProof, StateLeaf, SuccinctEpochProof};

pub use xcr_epoch_kernel::{LightClientError, LightClientVerifier};

/// Ultra-lightweight client verifier (~200 bytes in memory) suitable for phones, NFC cards, and
/// WASM, delegating all consensus verification to [`LightClientVerifier`].
///
/// Intentionally does **not** implement `Default` so production wallets can never silently boot
/// without a pinned Epoch-1 committee root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileLightClient {
    inner: LightClientVerifier,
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
        Self { inner }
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

    /// Compatibility alias for [`Self::from_pinned_genesis_for_chain`].
    pub fn from_genesis_with_committee_root(
        chain: &ChainDomain,
        genesis_committee_root: Hash32,
    ) -> Result<Self, LightClientError> {
        Self::from_pinned_genesis_for_chain(chain, genesis_committee_root)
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
        }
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

    /// Cryptographically verifies a wallet's `balance` and `nonce` against `self.latest_state_root`.
    pub fn verify_my_account(
        &self,
        leaf: &StateLeaf,
        inclusion_proof: &StateInclusionProof,
    ) -> bool {
        self.inner.verify_my_account(leaf, inclusion_proof)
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
            MobileLightClient::from_genesis_with_committee_root(&crate::TEST_CHAIN, Hash32::ZERO),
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
}
