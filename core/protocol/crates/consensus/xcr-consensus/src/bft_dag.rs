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

/// Domain tag for deterministic BFT DAG wave leader selection and linearized wave batch digests
/// (`CLAIM-CONS-01`).
pub const DAG_BATCH_DOMAIN: &str = "XCR.BFTDAG.BATCH.V1";

/// Chain-bound signing domain for quorum certificates over linearized BFT DAG waves
/// (`CLAIM-CONS-01`).
pub const DAG_CERT_DOMAIN: &str = "XCR.BFTDAG.CERT.V1";

/// Maximum entries persisted per map in [`DagSafetyState`].
pub const MAX_DAG_SAFETY_ENTRIES: usize = 8_192;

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

/// Three-round pipelined BFT DAG ordering shared Vault and contract transactions.
pub struct BftDagEngine {
    chain: ChainDomain,
    committee: QuorumCommittee,
    vertices: BTreeMap<Hash32, DagVertex>,
    by_round: BTreeMap<u64, Vec<Hash32>>,
    author_round_vertex: BTreeMap<(u64, Address), Hash32>,
    equivocators: BTreeSet<(u64, Address)>,
    committed_vertices: BTreeSet<Hash32>,
    committed_waves: BTreeSet<u64>,
    ordered_ops: BTreeSet<Hash32>,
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
            committed_vertices: BTreeSet::new(),
            committed_waves: BTreeSet::new(),
            ordered_ops: BTreeSet::new(),
        }
    }

    #[inline]
    pub const fn committee(&self) -> &QuorumCommittee {
        &self.committee
    }

    #[inline]
    pub const fn chain(&self) -> &ChainDomain {
        &self.chain
    }

    pub fn vertex(&self, id: &Hash32) -> Option<&DagVertex> {
        self.vertices.get(id)
    }

    pub fn round_vertices(&self, round: u64) -> &[Hash32] {
        self.by_round.get(&round).map_or(&[], Vec::as_slice)
    }

    pub fn is_wave_committed(&self, wave: u64) -> bool {
        self.committed_waves.contains(&wave)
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

    /// Deterministically linearizes wave `wave` (`anchor_round = 3 * wave`) once the wave leader's
    /// anchor vertex achieves 3-round BFT commit finality.
    ///
    /// Traverses the anchor's uncommitted causal cone via DFS over `parents`, sorts uncommitted
    /// vertices by `(round asc, author asc, id asc)`, marks them committed, collects unique
    /// `shared_tx_ids` (excluding op IDs already ordered in earlier waves of this epoch, capped to
    /// `max_ops`), and returns the [`CommittedDagWave`]. Returns `None` if the wave was already
    /// committed, the leader has no vertex at `3 * wave`, or the anchor lacks 3-round commit.
    pub fn linearize_committed_wave(
        &mut self,
        epoch_seed: Hash32,
        wave: u64,
        max_ops: usize,
    ) -> Option<CommittedDagWave> {
        if self
            .committed_waves
            .iter()
            .next_back()
            .is_some_and(|&last| wave <= last)
        {
            return None;
        }
        let anchor_round = wave.checked_mul(3)?;
        let leader = wave_leader(&self.committee, epoch_seed, wave)?;
        let &anchor_id = self.author_round_vertex.get(&(anchor_round, leader))?;
        if self.committed_vertices.contains(&anchor_id) || !self.is_committed_3round(&anchor_id) {
            return None;
        }

        let mut visited = BTreeSet::new();
        let mut stack = vec![anchor_id];
        while let Some(vid) = stack.pop() {
            if self.committed_vertices.contains(&vid) || !visited.insert(vid) {
                continue;
            }
            if let Some(v) = self.vertices.get(&vid) {
                for &parent in &v.parents {
                    if !self.committed_vertices.contains(&parent) && !visited.contains(&parent) {
                        stack.push(parent);
                    }
                }
            }
        }

        let mut cone: Vec<(u64, Address, Hash32)> = visited
            .into_iter()
            .filter_map(|vid| {
                let v = self.vertices.get(&vid)?;
                Some((v.round, v.author, v.id))
            })
            .collect();
        cone.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));

        self.committed_waves.insert(wave);
        let mut ordered_ops = Vec::new();
        for (_, _, vid) in cone {
            self.committed_vertices.insert(vid);
            if let Some(v) = self.vertices.get(&vid) {
                for &tx_id in &v.shared_tx_ids {
                    if ordered_ops.len() >= max_ops {
                        break;
                    }
                    if self.ordered_ops.insert(tx_id) {
                        ordered_ops.push(tx_id);
                    }
                }
            }
        }

        let batch_digest =
            compute_batch_digest(self.committee.epoch, wave, anchor_id, &ordered_ops);
        Some(CommittedDagWave {
            epoch: self.committee.epoch,
            wave,
            anchor_id,
            ordered_ops,
            batch_digest,
        })
    }

    #[inline]
    fn member_weight(&self, author: &Address) -> Option<u64> {
        self.committee.get_member(author).map(|m| m.weight)
    }
}

/// Deterministic compute-weighted wave leader selection for anchor round `3 * wave`, seeded by
/// `domain_hash(DAG_BATCH_DOMAIN, &[b"leader", &epoch_seed.0, &wave.to_le_bytes()])`.
pub fn wave_leader(committee: &QuorumCommittee, epoch_seed: Hash32, wave: u64) -> Option<Address> {
    let members = committee.members();
    if members.is_empty() {
        return None;
    }
    let total: u128 = members.iter().map(|m| u128::from(m.weight)).sum();
    if total == 0 {
        return None;
    }
    let h = domain_hash(
        DAG_BATCH_DOMAIN,
        &[b"leader", &epoch_seed.0, &wave.to_le_bytes()],
    );
    let draw = u128::from_le_bytes(h.as_bytes()[..16].try_into().expect("16 bytes"));
    let mut target = draw % total;
    for m in members {
        let w = u128::from(m.weight);
        if target < w {
            return Some(m.address);
        }
        target -= w;
    }
    members.last().map(|m| m.address)
}

/// Computes the canonical batch digest over a linearized BFT DAG wave under [`DAG_BATCH_DOMAIN`].
pub fn compute_batch_digest(
    epoch: EpochId,
    wave: u64,
    anchor_id: Hash32,
    ordered_ops: &[Hash32],
) -> Hash32 {
    let mut ops_bytes = Vec::with_capacity(ordered_ops.len().saturating_mul(32));
    for op in ordered_ops {
        ops_bytes.extend_from_slice(op.as_bytes());
    }
    domain_hash(
        DAG_BATCH_DOMAIN,
        &[
            &epoch.0.to_le_bytes(),
            &wave.to_le_bytes(),
            anchor_id.as_bytes(),
            &(ordered_ops.len() as u32).to_le_bytes(),
            &ops_bytes,
        ],
    )
}

/// A committed, deterministically linearized BFT DAG wave (`CLAIM-CONS-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedDagWave {
    pub epoch: EpochId,
    pub wave: u64,
    pub anchor_id: Hash32,
    pub ordered_ops: Vec<Hash32>,
    pub batch_digest: Hash32,
}

impl CommittedDagWave {
    /// Computes the canonical batch digest for `(epoch, wave, anchor_id, ordered_ops)`.
    #[inline]
    pub fn compute_batch_digest(
        epoch: EpochId,
        wave: u64,
        anchor_id: Hash32,
        ordered_ops: &[Hash32],
    ) -> Hash32 {
        compute_batch_digest(epoch, wave, anchor_id, ordered_ops)
    }
}

/// Chain-bound signing digest for a [`DagOrderVote`] / [`DagOrderCertificate`] under
/// [`DAG_CERT_DOMAIN`].
pub fn dag_order_vote_message(
    chain: &ChainDomain,
    epoch: EpochId,
    wave: u64,
    anchor_id: Hash32,
    batch_digest: Hash32,
) -> Hash32 {
    chain_domain_hash(
        DAG_CERT_DOMAIN,
        chain,
        &[
            &epoch.0.to_le_bytes(),
            &wave.to_le_bytes(),
            anchor_id.as_bytes(),
            batch_digest.as_bytes(),
        ],
    )
}

/// One committee member's signed vote attesting the linearized batch of a committed BFT DAG wave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagOrderVote {
    pub epoch: EpochId,
    pub wave: u64,
    pub anchor_id: Hash32,
    pub batch_digest: Hash32,
    pub validator: Address,
    pub signature: Vec<u8>,
}

impl DagOrderVote {
    /// Chain- and epoch-bound signing message covered by `self.signature`.
    pub fn signing_message(&self, chain: &ChainDomain) -> Hash32 {
        dag_order_vote_message(
            chain,
            self.epoch,
            self.wave,
            self.anchor_id,
            self.batch_digest,
        )
    }

    /// Returns the validator's voting weight if it is a member of `committee` and signed this vote.
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> Option<u64> {
        if committee.epoch != self.epoch {
            return None;
        }
        verify_member_signature(
            committee,
            &self.validator,
            &self.signing_message(chain),
            &self.signature,
        )
    }

    /// Deterministic wire layout: `epoch (8) ‖ wave (8) ‖ anchor_id (32) ‖ batch_digest (32) ‖
    /// validator (32) ‖ sig_len (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.wave.to_le_bytes());
        out.extend_from_slice(self.anchor_id.as_bytes());
        out.extend_from_slice(self.batch_digest.as_bytes());
        out.extend_from_slice(self.validator.as_bytes());
        out.extend_from_slice(&(self.signature.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.signature);
    }

    pub fn encoded_len(&self) -> usize {
        8 + 8 + 32 + 32 + 32 + 2 + self.signature.len()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(dag_take_u64(bytes, pos)?);
        let wave = dag_take_u64(bytes, pos)?;
        let anchor_id = Hash32::from_bytes(dag_take_array::<32>(bytes, pos)?);
        let batch_digest = Hash32::from_bytes(dag_take_array::<32>(bytes, pos)?);
        let validator = Address::from_bytes(dag_take_array::<32>(bytes, pos)?);
        let signature = dag_take_signature(bytes, pos)?;
        Some(Self {
            epoch,
            wave,
            anchor_id,
            batch_digest,
            validator,
            signature,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let vote = Self::decode_from(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(vote)
    }
}

/// Quorum certificate (`>= 2f + 1` distinct committee weight) over a linearized BFT DAG wave
/// (`CLAIM-CONS-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagOrderCertificate {
    pub epoch: EpochId,
    pub wave: u64,
    pub anchor_id: Hash32,
    pub batch_digest: Hash32,
    pub votes: Vec<(Address, Vec<u8>)>,
}

impl DagOrderCertificate {
    /// Assembles a verified [`DagOrderCertificate`] from matching valid [`DagOrderVote`]s if their
    /// deduplicated committee weight reaches `quorum_threshold`.
    pub fn from_votes(
        chain: &ChainDomain,
        committee: &QuorumCommittee,
        votes: &[DagOrderVote],
    ) -> Option<Self> {
        let first = votes.first()?;
        let mut collected: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
        for vote in votes {
            if (vote.epoch, vote.wave, vote.anchor_id, vote.batch_digest)
                == (first.epoch, first.wave, first.anchor_id, first.batch_digest)
                && vote.verify(chain, committee).is_some()
            {
                collected.insert(vote.validator, vote.signature.clone());
            }
        }
        let cert = Self {
            epoch: first.epoch,
            wave: first.wave,
            anchor_id: first.anchor_id,
            batch_digest: first.batch_digest,
            votes: collected.into_iter().collect(),
        };
        cert.verify(chain, committee).then_some(cert)
    }

    /// `true` iff every signature comes from a distinct member of `committee` (matching
    /// `self.epoch`), verifies cryptographically (including hybrid key bundles), and the total
    /// verified weight reaches [`QuorumCommittee::quorum_threshold`].
    pub fn verify(&self, chain: &ChainDomain, committee: &QuorumCommittee) -> bool {
        if committee.epoch != self.epoch
            || self.votes.is_empty()
            || self.votes.len() > committee.members().len()
        {
            return false;
        }
        let message = dag_order_vote_message(
            chain,
            self.epoch,
            self.wave,
            self.anchor_id,
            self.batch_digest,
        );
        let mut seen = BTreeSet::new();
        let mut weight: u128 = 0;
        for (validator, signature) in &self.votes {
            if !seen.insert(*validator) {
                return false;
            }
            match verify_member_signature(committee, validator, &message, signature) {
                Some(w) => weight += u128::from(w),
                None => return false,
            }
        }
        weight >= u128::from(committee.quorum_threshold())
    }

    /// Deterministic wire layout: `epoch (8) ‖ wave (8) ‖ anchor_id (32) ‖ batch_digest (32) ‖
    /// vote_count (2) ‖ votes`, each `validator (32) ‖ sig_len (2) ‖ signature`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&self.wave.to_le_bytes());
        out.extend_from_slice(self.anchor_id.as_bytes());
        out.extend_from_slice(self.batch_digest.as_bytes());
        out.extend_from_slice(&(self.votes.len() as u16).to_le_bytes());
        for (validator, sig) in &self.votes {
            out.extend_from_slice(validator.as_bytes());
            out.extend_from_slice(&(sig.len() as u16).to_le_bytes());
            out.extend_from_slice(sig);
        }
    }

    pub fn encoded_len(&self) -> usize {
        8 + 8
            + 32
            + 32
            + 2
            + self
                .votes
                .iter()
                .map(|(_, sig)| 32 + 2 + sig.len())
                .sum::<usize>()
    }

    pub fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<Self> {
        let epoch = EpochId(dag_take_u64(bytes, pos)?);
        let wave = dag_take_u64(bytes, pos)?;
        let anchor_id = Hash32::from_bytes(dag_take_array::<32>(bytes, pos)?);
        let batch_digest = Hash32::from_bytes(dag_take_array::<32>(bytes, pos)?);
        let count = dag_take_u16(bytes, pos)? as usize;
        if count == 0 || count > crate::COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut votes = Vec::with_capacity(count);
        for _ in 0..count {
            let validator = Address::from_bytes(dag_take_array::<32>(bytes, pos)?);
            let signature = dag_take_signature(bytes, pos)?;
            votes.push((validator, signature));
        }
        Some(Self {
            epoch,
            wave,
            anchor_id,
            batch_digest,
            votes,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let cert = Self::decode_from(bytes, &mut pos)?;
        (pos == bytes.len()).then_some(cert)
    }
}

/// Durable anti-equivocation safety state persisted to `dag_votes.bin` so a restarted validator
/// never authors two conflicting DAG vertices for one round or signs two conflicting order votes
/// for one wave (`CLAIM-CONS-01`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DagSafetyState {
    pub epoch: EpochId,
    pub authored_rounds: BTreeMap<u32, Hash32>,
    pub order_votes: BTreeMap<u64, (Hash32, Hash32)>,
}

const DAG_SAFETY_VERSION_V1: u8 = 1;

impl DagSafetyState {
    pub const fn new(epoch: EpochId) -> Self {
        Self {
            epoch,
            authored_rounds: BTreeMap::new(),
            order_votes: BTreeMap::new(),
        }
    }

    /// Records `vertex_id` for `round`. Returns `false` if a different vertex was already authored
    /// for `round` (blocking equivocation).
    pub fn record_authored_round(&mut self, round: u32, vertex_id: Hash32) -> bool {
        match self.authored_rounds.get(&round) {
            Some(&existing) => existing == vertex_id,
            None => {
                self.authored_rounds.insert(round, vertex_id);
                true
            }
        }
    }

    /// Records `(anchor_id, batch_digest)` for `wave`. Returns `false` if a different pair was
    /// already signed for `wave` (blocking equivocation).
    pub fn record_order_vote(
        &mut self,
        wave: u64,
        anchor_id: Hash32,
        batch_digest: Hash32,
    ) -> bool {
        match self.order_votes.get(&wave) {
            Some(&existing) => existing == (anchor_id, batch_digest),
            None => {
                self.order_votes.insert(wave, (anchor_id, batch_digest));
                true
            }
        }
    }

    /// Deterministic wire layout: `version (1) ‖ epoch (8) ‖ authored_count (4) ‖
    /// [round (4) ‖ vertex_id (32)]* ‖ vote_count (4) ‖ [wave (8) ‖ anchor_id (32) ‖ batch_digest (32)]*`.
    pub fn encode(&self) -> Vec<u8> {
        let skip_authored = self
            .authored_rounds
            .len()
            .saturating_sub(MAX_DAG_SAFETY_ENTRIES);
        let kept_authored = self.authored_rounds.len() - skip_authored;
        let skip_votes = self
            .order_votes
            .len()
            .saturating_sub(MAX_DAG_SAFETY_ENTRIES);
        let kept_votes = self.order_votes.len() - skip_votes;
        let mut out = Vec::with_capacity(
            1 + 8 + 4 + kept_authored.saturating_mul(36) + 4 + kept_votes.saturating_mul(72),
        );
        out.push(DAG_SAFETY_VERSION_V1);
        out.extend_from_slice(&self.epoch.0.to_le_bytes());
        out.extend_from_slice(&(kept_authored as u32).to_le_bytes());
        for (&round, vertex_id) in self.authored_rounds.iter().skip(skip_authored) {
            out.extend_from_slice(&round.to_le_bytes());
            out.extend_from_slice(vertex_id.as_bytes());
        }
        out.extend_from_slice(&(kept_votes as u32).to_le_bytes());
        for (&wave, (anchor_id, batch_digest)) in self.order_votes.iter().skip(skip_votes) {
            out.extend_from_slice(&wave.to_le_bytes());
            out.extend_from_slice(anchor_id.as_bytes());
            out.extend_from_slice(batch_digest.as_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let version = dag_take_array::<1>(bytes, &mut pos)?[0];
        if version != DAG_SAFETY_VERSION_V1 {
            return None;
        }
        let epoch = EpochId(dag_take_u64(bytes, &mut pos)?);
        let authored_count = dag_take_u32(bytes, &mut pos)? as usize;
        if authored_count > MAX_DAG_SAFETY_ENTRIES {
            return None;
        }
        let mut authored_rounds = BTreeMap::new();
        for _ in 0..authored_count {
            let round = dag_take_u32(bytes, &mut pos)?;
            let vertex_id = Hash32::from_bytes(dag_take_array::<32>(bytes, &mut pos)?);
            if authored_rounds.insert(round, vertex_id).is_some() {
                return None;
            }
        }
        let vote_count = dag_take_u32(bytes, &mut pos)? as usize;
        if vote_count > MAX_DAG_SAFETY_ENTRIES {
            return None;
        }
        let mut order_votes = BTreeMap::new();
        for _ in 0..vote_count {
            let wave = dag_take_u64(bytes, &mut pos)?;
            let anchor_id = Hash32::from_bytes(dag_take_array::<32>(bytes, &mut pos)?);
            let batch_digest = Hash32::from_bytes(dag_take_array::<32>(bytes, &mut pos)?);
            if order_votes
                .insert(wave, (anchor_id, batch_digest))
                .is_some()
            {
                return None;
            }
        }
        if pos != bytes.len() {
            return None;
        }
        Some(Self {
            epoch,
            authored_rounds,
            order_votes,
        })
    }
}

fn dag_take_array<const N: usize>(bytes: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let arr = bytes.get(*pos..pos.checked_add(N)?)?.try_into().ok()?;
    *pos += N;
    Some(arr)
}

fn dag_take_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    dag_take_array::<2>(bytes, pos).map(u16::from_le_bytes)
}

fn dag_take_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    dag_take_array::<4>(bytes, pos).map(u32::from_le_bytes)
}

fn dag_take_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    dag_take_array::<8>(bytes, pos).map(u64::from_le_bytes)
}

fn dag_take_signature(bytes: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = dag_take_u16(bytes, pos)? as usize;
    if len == 0 || len > crate::MAX_SEAL_SIGNATURE_BYTES {
        return None;
    }
    let sig = bytes.get(*pos..pos.checked_add(len)?)?.to_vec();
    *pos += len;
    Some(sig)
}
