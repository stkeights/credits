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

//! The three-round BFT DAG: its vertices and the engine that commits them.

use super::*;
use crate::seal_bft::verify_member_signature;

/// Maximum number of parent vertex hashes permitted in a single [`DagVertex`] (`CONS-04`).
pub const MAX_DAG_VERTEX_PARENTS: usize = 256;

/// Maximum number of shared transaction hashes permitted in a single [`DagVertex`].
pub const MAX_DAG_VERTEX_SHARED_TXS: usize = 4_096;

/// Authenticated BFT DAG vertex for multi-party `Vault` & Phase-2 Reserve state (~450 ms, 3 rounds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagVertex {
    pub id: Hash32,
    pub chain: ChainDomain,
    pub epoch: EpochId,
    pub round: u64,
    pub author: Address,
    pub public_key: PublicKey,
    pub parents: Vec<Hash32>,
    pub shared_tx_ids: Vec<Hash32>,
    pub signature: Signature,
}

impl DagVertex {
    /// Computes the domain-separated, chain- and epoch-bound `Hash32` vertex ID with checked
    /// `u32` byte-length framing separating `parents` and `shared_tx_ids` (`CONS-04`).
    pub fn compute_id(
        chain: &ChainDomain,
        epoch: EpochId,
        round: u64,
        author: &Address,
        parents: &[Hash32],
        shared_tx_ids: &[Hash32],
    ) -> Option<Hash32> {
        if parents.len() > MAX_DAG_VERTEX_PARENTS || shared_tx_ids.len() > MAX_DAG_VERTEX_SHARED_TXS
        {
            return None;
        }
        let parents_bytes = parents.len().checked_mul(32)?;
        let txs_bytes = shared_tx_ids.len().checked_mul(32)?;
        let parents_bytes_len = u32::try_from(parents_bytes).ok()?;
        let txs_bytes_len = u32::try_from(txs_bytes).ok()?;
        let total_framed = parents_bytes.checked_add(txs_bytes)?.checked_add(8)?;
        let epoch_le = epoch.0.to_le_bytes();
        let round_le = round.to_le_bytes();
        if total_framed <= 520 {
            let mut stack_buf = [0u8; 520];
            stack_buf[..4].copy_from_slice(&parents_bytes_len.to_le_bytes());
            let mut off = 4usize;
            for p in parents {
                stack_buf[off..off + 32].copy_from_slice(p.as_bytes());
                off += 32;
            }
            stack_buf[off..off + 4].copy_from_slice(&txs_bytes_len.to_le_bytes());
            off += 4;
            for t in shared_tx_ids {
                stack_buf[off..off + 32].copy_from_slice(t.as_bytes());
                off += 32;
            }
            Some(chain_domain_hash(
                "XCR.BFTDAG.VERTEX.V3",
                chain,
                &[&epoch_le, &round_le, author.as_bytes(), &stack_buf[..off]],
            ))
        } else {
            let mut buf = Vec::with_capacity(total_framed);
            buf.extend_from_slice(&parents_bytes_len.to_le_bytes());
            for p in parents {
                buf.extend_from_slice(p.as_bytes());
            }
            buf.extend_from_slice(&txs_bytes_len.to_le_bytes());
            for t in shared_tx_ids {
                buf.extend_from_slice(t.as_bytes());
            }
            Some(chain_domain_hash(
                "XCR.BFTDAG.VERTEX.V3",
                chain,
                &[&epoch_le, &round_le, author.as_bytes(), &buf],
            ))
        }
    }

    /// Constructs and cryptographically signs a [`DagVertex`] bound to `(chain, epoch, round)`.
    pub fn sign(
        chain: ChainDomain,
        epoch: EpochId,
        round: u64,
        keypair: &mut Keypair,
        parents: Vec<Hash32>,
        shared_tx_ids: Vec<Hash32>,
    ) -> Option<Self> {
        let public_key = keypair.public_key();
        let author = public_key.to_address();
        let id = Self::compute_id(&chain, epoch, round, &author, &parents, &shared_tx_ids)?;
        let signature = keypair.sign(id.as_bytes());
        Some(Self {
            id,
            chain,
            epoch,
            round,
            author,
            public_key,
            parents,
            shared_tx_ids,
            signature,
        })
    }

    /// Verifies structural bounds, canonical `id`, committee membership, and cryptographic
    /// signature authenticity against `(expected_chain, committee)`.
    pub fn verify(&self, expected_chain: &ChainDomain, committee: &QuorumCommittee) -> bool {
        if &self.chain != expected_chain || self.epoch != committee.epoch {
            return false;
        }
        if self.parents.len() > MAX_DAG_VERTEX_PARENTS
            || self.shared_tx_ids.len() > MAX_DAG_VERTEX_SHARED_TXS
        {
            return false;
        }
        if self.round == 0 && !self.parents.is_empty() {
            return false;
        }
        let mut unique_parents = BTreeSet::new();
        for p in &self.parents {
            if !unique_parents.insert(*p) {
                return false;
            }
        }
        let Some(expected_id) = Self::compute_id(
            &self.chain,
            self.epoch,
            self.round,
            &self.author,
            &self.parents,
            &self.shared_tx_ids,
        ) else {
            return false;
        };
        if self.id != expected_id || self.public_key.to_address() != self.author {
            return false;
        }
        let Some(member) = committee.get_member(&self.author) else {
            return false;
        };
        if member.public_key != self.public_key {
            return false;
        }
        verify_member_signature(
            committee,
            &self.author,
            &self.id,
            &self.signature.to_bytes(),
        )
        .is_some()
    }
}

/// Three-round uncertified pipelined BFT DAG ordering shared Vault transactions.
pub struct BftDagEngine {
    chain: ChainDomain,
    committee: QuorumCommittee,
    vertices: BTreeMap<Hash32, DagVertex>,
    by_round: BTreeMap<u64, Vec<Hash32>>,
    author_round_vertex: BTreeMap<(u64, Address), Hash32>,
    equivocators: BTreeSet<(u64, Address)>,
}

impl BftDagEngine {
    pub fn new(committee: QuorumCommittee, chain: ChainDomain) -> Self {
        Self {
            chain,
            committee,
            vertices: BTreeMap::new(),
            by_round: BTreeMap::new(),
            author_round_vertex: BTreeMap::new(),
            equivocators: BTreeSet::new(),
        }
    }

    pub fn attach_key_bundle(&mut self, bundle: &HybridKeyBundle) -> bool {
        self.committee.attach_key_bundle(bundle)
    }

    pub fn equivocators(&self) -> &BTreeSet<(u64, Address)> {
        &self.equivocators
    }

    pub fn insert_vertex(&mut self, vertex: DagVertex) -> bool {
        if !vertex.verify(&self.chain, &self.committee) {
            return false;
        }
        if vertex.round > 0 {
            let prev_round = vertex.round - 1;
            let mut prev_authors = BTreeSet::new();
            let mut prev_weight: u128 = 0;
            for p in &vertex.parents {
                let Some(pv) = self.vertices.get(p) else {
                    return false;
                };
                if pv.round >= vertex.round {
                    return false;
                }
                if pv.round == prev_round
                    && prev_authors.insert(pv.author)
                    && let Some(w) = self.member_weight(&pv.author)
                {
                    prev_weight += u128::from(w);
                }
            }
            // H-1: Every `round > 0` vertex must reference a `>= 2f + 1` quorum of distinct
            // authors from round `r - 1`.
            if prev_weight < u128::from(self.committee.quorum_threshold()) {
                return false;
            }
        }
        let slot = (vertex.round, vertex.author);
        if let Some(&existing_id) = self.author_round_vertex.get(&slot) {
            if existing_id == vertex.id {
                return true;
            }
            // Reject conflicting second vertex from the same `(round, author)` (`CONS-04`),
            // recording the equivocation without retroactively invalidating the already-admitted
            // first vertex so committed anchors remain monotonic (`H-1`).
            self.equivocators.insert(slot);
            return false;
        }
        let id = vertex.id;
        let round = vertex.round;
        self.author_round_vertex.insert(slot, id);
        if self.vertices.insert(id, vertex).is_none() {
            self.by_round.entry(round).or_default().push(id);
        }
        true
    }

    /// Checks whether `anchor_id` at round `r` has achieved `2f + 1` quorum support across
    /// distinct Round-1 (`r + 1`) and Round-2 (`r + 2`) committee authors.
    ///
    /// Because [`Self::insert_vertex`] admits at most one vertex per `(round, author)` and rejects
    /// conflicting follow-ups, already-admitted vertices are never retroactively excluded by late
    /// equivocations, keeping committed anchors strictly monotonic (`H-1`).
    pub fn has_2f_plus_1_round2_support(&self, anchor_id: &Hash32) -> bool {
        let Some(anchor) = self.vertices.get(anchor_id) else {
            return false;
        };
        let Some(r1_round) = anchor.round.checked_add(1) else {
            return false;
        };
        let Some(r2_round) = anchor.round.checked_add(2) else {
            return false;
        };
        let threshold = u128::from(self.committee.quorum_threshold());

        // Round r+1 vertices directly referencing `anchor_id` (deduplicated by validator author).
        let Some(r1_ids) = self.by_round.get(&r1_round) else {
            return false;
        };
        let mut r1_supporter_ids = BTreeSet::new();
        let mut r1_authors = BTreeSet::new();
        let mut r1_weight: u128 = 0;
        for id in r1_ids {
            if let Some(v) = self.vertices.get(id)
                && v.parents.contains(anchor_id)
                && let Some(w) = self.member_weight(&v.author)
            {
                r1_supporter_ids.insert(v.id);
                if r1_authors.insert(v.author) {
                    r1_weight += u128::from(w);
                }
            }
        }
        if r1_weight < threshold {
            return false;
        }

        // Round r+2 vertices referencing at least one round r+1 supporter (deduplicated by author).
        let Some(r2_ids) = self.by_round.get(&r2_round) else {
            return false;
        };
        let mut r2_authors = BTreeSet::new();
        let mut r2_weight: u128 = 0;
        for id in r2_ids {
            if let Some(v) = self.vertices.get(id)
                && v.parents.iter().any(|p| r1_supporter_ids.contains(p))
                && let Some(w) = self.member_weight(&v.author)
                && r2_authors.insert(v.author)
            {
                r2_weight += u128::from(w);
            }
        }

        r2_weight >= threshold
    }

    /// Checks whether `anchor_id` at round `r` has achieved 3-round BFT commit finality
    /// (`round r` proposal -> `round r+1` quorum references -> `round r+2` quorum certificates).
    #[inline]
    pub fn is_committed_3round(&self, anchor_id: &Hash32) -> bool {
        self.has_2f_plus_1_round2_support(anchor_id)
    }

    #[inline]
    fn member_weight(&self, author: &Address) -> Option<u64> {
        self.committee.get_member(author).map(|m| m.weight)
    }
}
