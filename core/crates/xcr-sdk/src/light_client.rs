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

use xcr_consensus::QuorumCommittee;
use xcr_crypto::{PublicKey, domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32};
use xcr_state::{EpochStateHeader, StateInclusionProof, StateLeaf, SuccinctEpochProof};

/// Verification failures raised by `MobileLightClient`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LightClientError {
    EpochOverflow,
    NonSequentialEpoch { expected: EpochId, actual: EpochId },
    BrokenParentHeaderLink,
    BrokenParentStateRoot,
    BrokenCommitteeContinuity { expected: Hash32, actual: Hash32 },
    InvalidEpochTransitionProof,
}

/// Ultra-lightweight client verifier (~200 bytes in memory) suitable for phones, NFC cards, and WASM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileLightClient {
    pub latest_epoch: EpochId,
    pub latest_header_hash: Hash32,
    pub latest_state_root: Hash32,
    pub inductive_chain_seal: Hash32,
    pub circulating_supply: Amount,
    pub expected_committee_root: Option<Hash32>,
    pub verified_headers_bytes: usize,
}

impl Default for MobileLightClient {
    fn default() -> Self {
        Self::from_genesis()
    }
}

impl MobileLightClient {
    /// Initializes at Constitutional Fair-Launch Genesis (`Epoch 0`, `Supply == 0.000000 XCR`).
    pub fn from_genesis() -> Self {
        Self {
            latest_epoch: EpochId(0),
            latest_header_hash: Hash32::ZERO,
            latest_state_root: Hash32::ZERO,
            inductive_chain_seal: domain_hash("XCR.LIGHT.GENESIS_SEAL.V1", &[]),
            circulating_supply: Amount::ZERO,
            expected_committee_root: None,
            verified_headers_bytes: 0,
        }
    }

    /// Initializes at Genesis for `chain`, pinning the expected Epoch-1 committee root so no
    /// untrusted RPC can bootstrap the client onto a forged validator committee.
    ///
    /// Rejects `Hash32::ZERO` because an unpinned committee root would defeat continuity.
    pub fn from_genesis_with_committee_root(
        chain: &ChainDomain,
        genesis_committee_root: Hash32,
    ) -> Result<Self, LightClientError> {
        if genesis_committee_root == Hash32::ZERO {
            return Err(LightClientError::BrokenCommitteeContinuity {
                expected: Hash32::ZERO,
                actual: Hash32::ZERO,
            });
        }
        Ok(Self {
            latest_epoch: EpochId(0),
            latest_header_hash: Hash32::ZERO,
            latest_state_root: Hash32::ZERO,
            inductive_chain_seal: domain_hash(
                "XCR.LIGHT.GENESIS_SEAL.V2",
                &[chain.chain_id.as_bytes(), chain.genesis_hash.as_bytes()],
            ),
            circulating_supply: Amount::ZERO,
            expected_committee_root: Some(genesis_committee_root),
            verified_headers_bytes: 0,
        })
    }

    /// Canonical `XCR.MESH.COMMITTEE.V1` commitment matching `EpochStateHeader::next_committee_root`.
    pub fn committee_root(committee: &QuorumCommittee) -> Hash32 {
        let members = committee.members();
        let mut bytes = Vec::with_capacity(members.len() * 73);
        for m in members {
            bytes.extend_from_slice(m.address.as_bytes());
            bytes.push(m.public_key.scheme as u8);
            bytes.extend_from_slice(m.public_key.merkle_root.as_bytes());
            bytes.extend_from_slice(&m.weight.to_le_bytes());
        }
        domain_hash(
            "XCR.MESH.COMMITTEE.V1",
            &[
                &committee.epoch.0.to_le_bytes(),
                &(members.len() as u32).to_le_bytes(),
                &bytes,
            ],
        )
    }

    /// Verifies a `188-byte` `EpochStateHeader` + `SuccinctEpochProof` against `committee`
    /// and advances the mobile client's trusted state root without downloading epoch transactions.
    pub fn verify_and_advance(
        &mut self,
        header: &EpochStateHeader,
        proof: &SuccinctEpochProof,
        committee: &QuorumCommittee,
    ) -> Result<(), LightClientError> {
        let next_epoch = self
            .latest_epoch
            .0
            .checked_add(1)
            .ok_or(LightClientError::EpochOverflow)?;
        let expected_epoch = EpochId(next_epoch);
        if header.epoch != expected_epoch {
            return Err(LightClientError::NonSequentialEpoch {
                expected: expected_epoch,
                actual: header.epoch,
            });
        }
        if committee.epoch != header.epoch {
            return Err(LightClientError::NonSequentialEpoch {
                expected: header.epoch,
                actual: committee.epoch,
            });
        }
        if header.prev_header_hash != self.latest_header_hash {
            return Err(LightClientError::BrokenParentHeaderLink);
        }
        if header.prev_state_root != self.latest_state_root {
            return Err(LightClientError::BrokenParentStateRoot);
        }
        let actual_committee_root = Self::committee_root(committee);
        if let Some(expected) = self.expected_committee_root
            && actual_committee_root != expected
        {
            return Err(LightClientError::BrokenCommitteeContinuity {
                expected,
                actual: actual_committee_root,
            });
        }
        if header.next_committee_root == Hash32::ZERO {
            return Err(LightClientError::BrokenCommitteeContinuity {
                expected: actual_committee_root,
                actual: Hash32::ZERO,
            });
        }

        let dir: Vec<(Address, PublicKey, u64)> = committee
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect();

        if !proof.verify_transition(
            &self.inductive_chain_seal,
            self.circulating_supply,
            header,
            &dir,
            committee.quorum_threshold(),
        ) {
            return Err(LightClientError::InvalidEpochTransitionProof);
        }

        self.latest_epoch = header.epoch;
        self.latest_header_hash = header.header_hash();
        self.latest_state_root = header.new_state_root;
        self.inductive_chain_seal = proof.inductive_chain_seal;
        self.circulating_supply = header.circulating_supply;
        self.expected_committee_root = Some(header.next_committee_root);
        self.verified_headers_bytes = self
            .verified_headers_bytes
            .saturating_add(EpochStateHeader::WIRE_LEN);
        Ok(())
    }

    /// Cryptographically verifies a wallet's `balance` and `nonce` against `self.latest_state_root`.
    pub fn verify_my_account(
        &self,
        leaf: &StateLeaf,
        inclusion_proof: &StateInclusionProof,
    ) -> bool {
        inclusion_proof.verify(leaf, &self.latest_state_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::QuorumMember;
    use xcr_crypto::{Keypair, Scalar, SignatureScheme};
    use xcr_state::AuthenticatedStateTree;

    #[test]
    fn mobile_light_client_syncs_in_188_bytes_and_rejects_lying_rpc() {
        let mut mobile = MobileLightClient::from_genesis();

        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [1; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [2; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [3; 32]);
        let committee = QuorumCommittee::new(
            EpochId(1),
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
        let mut signers = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];

        let alice = Address::from_bytes([0xaa; 32]);
        let tree = AuthenticatedStateTree::build(vec![StateLeaf {
            address: alice,
            balance: Amount::from_credits(100).unwrap(),
            nonce: 0,
            daily_limit: Amount::from_credits(250).unwrap(),
            daily_spent: Amount::ZERO,
            current_day: 0,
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
        assert_eq!(mobile.verified_headers_bytes, 188);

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
        let mut mobile = MobileLightClient::from_genesis();

        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [11; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [12; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [13; 32]);
        let c1 = QuorumCommittee::new(
            EpochId(1),
            vec![
                QuorumMember {
                    address: v1.address(),
                    public_key: v1.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
                QuorumMember {
                    address: v2.address(),
                    public_key: v2.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
                QuorumMember {
                    address: v3.address(),
                    public_key: v3.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
            ],
        );
        let mut s1 = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];

        let n1 = Keypair::from_seed(SignatureScheme::Ed25519, [21; 32]);
        let n2 = Keypair::from_seed(SignatureScheme::Ed25519, [22; 32]);
        let n3 = Keypair::from_seed(SignatureScheme::Ed25519, [23; 32]);
        let c2 = QuorumCommittee::new(
            EpochId(2),
            vec![
                QuorumMember {
                    address: n1.address(),
                    public_key: n1.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
                QuorumMember {
                    address: n2.address(),
                    public_key: n2.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
                QuorumMember {
                    address: n3.address(),
                    public_key: n3.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
            ],
        );
        let mut s2 = vec![(n1.address(), n1), (n2.address(), n2), (n3.address(), n3)];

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
        let r1 = Keypair::from_seed(SignatureScheme::Ed25519, [31; 32]);
        let r2 = Keypair::from_seed(SignatureScheme::Ed25519, [32; 32]);
        let r3 = Keypair::from_seed(SignatureScheme::Ed25519, [33; 32]);
        let rogue_committee = QuorumCommittee::new(
            EpochId(2),
            vec![
                QuorumMember {
                    address: r1.address(),
                    public_key: r1.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
                QuorumMember {
                    address: r2.address(),
                    public_key: r2.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
                QuorumMember {
                    address: r3.address(),
                    public_key: r3.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
            ],
        );
        let mut rogue_signers = vec![(r1.address(), r1), (r2.address(), r2), (r3.address(), r3)];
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
    fn light_client_rejects_zero_next_committee_root_mismatched_epoch_and_unpinned_genesis() {
        assert!(matches!(
            MobileLightClient::from_genesis_with_committee_root(&crate::TEST_CHAIN, Hash32::ZERO),
            Err(LightClientError::BrokenCommitteeContinuity { .. })
        ));

        let v1 = Keypair::from_seed(SignatureScheme::Ed25519, [41; 32]);
        let v2 = Keypair::from_seed(SignatureScheme::Ed25519, [42; 32]);
        let v3 = Keypair::from_seed(SignatureScheme::Ed25519, [43; 32]);
        let make_members = || {
            vec![
                QuorumMember {
                    address: v1.address(),
                    public_key: v1.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
                QuorumMember {
                    address: v2.address(),
                    public_key: v2.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
                QuorumMember {
                    address: v3.address(),
                    public_key: v3.public_key(),
                    weight: 100,
                    wan_rtt_ms: 100,
                },
            ]
        };
        let c1 = QuorumCommittee::new(EpochId(1), make_members());
        let c_wrong_epoch = QuorumCommittee::new(EpochId(9), make_members());
        let mut signers = vec![(v1.address(), v1), (v2.address(), v2), (v3.address(), v3)];

        let c1_root = MobileLightClient::committee_root(&c1);
        let mut mobile =
            MobileLightClient::from_genesis_with_committee_root(&crate::TEST_CHAIN, c1_root)
                .unwrap();

        // Zero next_committee_root must be rejected rather than clearing expected_committee_root.
        let zero_next_hdr = EpochStateHeader {
            epoch: EpochId(1),
            prev_header_hash: Hash32::ZERO,
            prev_state_root: Hash32::ZERO,
            new_state_root: Hash32::from_bytes([0x51; 32]),
            shard_roots_merkle: Hash32::from_bytes([0x11; 32]),
            circulating_supply: Amount::from_credits(10).unwrap(),
            total_burned: Amount::ZERO,
            verified_tx_count: 1,
            next_committee_root: Hash32::ZERO,
        };
        let zero_next_proof = SuccinctEpochProof::prove_epoch_transition(
            &mobile.inductive_chain_seal,
            Amount::ZERO,
            Scalar::ZERO,
            Amount::from_credits(10).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(3),
            &zero_next_hdr,
            &mut signers,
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
        let valid_hdr = EpochStateHeader {
            next_committee_root: Hash32::from_bytes([0x99; 32]),
            ..zero_next_hdr
        };
        let valid_proof = SuccinctEpochProof::prove_epoch_transition(
            &mobile.inductive_chain_seal,
            Amount::ZERO,
            Scalar::ZERO,
            Amount::from_credits(10).unwrap(),
            Amount::ZERO,
            Scalar::from_u64(3),
            &valid_hdr,
            &mut signers,
        )
        .unwrap();
        assert_eq!(
            mobile.verify_and_advance(&valid_hdr, &valid_proof, &c_wrong_epoch),
            Err(LightClientError::NonSequentialEpoch {
                expected: EpochId(1),
                actual: EpochId(9),
            })
        );

        // Matching pinned genesis committee + non-zero next_committee_root advances cleanly.
        mobile
            .verify_and_advance(&valid_hdr, &valid_proof, &c1)
            .unwrap();
        assert_eq!(
            mobile.expected_committee_root,
            Some(Hash32::from_bytes([0x99; 32]))
        );
    }
}
