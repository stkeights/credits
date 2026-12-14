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

//! `P2pMessage`: every message two nodes exchange inside an encrypted session.

use super::*;

/// Authenticated & encrypted peer-to-peer mesh messages carried inside `SessionCipher::seal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pMessage {
    DiscoverPing {
        target: Address,
    },
    DiscoverPong {
        observed_caller_addr: SocketAddr,
        closest_peers: Vec<PeerDescriptor>,
    },
    RequestHolePunch {
        target_peer: Address,
    },
    HolePunchRendezvous {
        peer: PeerDescriptor,
    },
    GossipShare {
        share: ComputeShare,
        author_pubkey: PublicKey,
        reward_pubkey: PublicKey,
    },
    QuorumVoteRequest {
        request_id: u64,
        tx: Transaction,
        value_commitment: [u8; 32],
        bulletproof_672: Vec<u8>,
    },
    /// One validator's vote for `tx_id`: a signature over the root of the batch it signed at the
    /// time (`docs/QUANTUM_READINESS.md` D6) and the proof that `tx_id` is in that batch.
    QuorumVoteReply {
        request_id: u64,
        tx_id: Hash32,
        validator: Address,
        epoch: EpochId,
        proof: InclusionProof,
        vote_signature: Vec<u8>,
    },
    /// A finalized transaction with the quorum certificate that proves it. Peers verify the
    /// certificate before applying it.
    FinalityCommit {
        tx: Transaction,
        fee_worker: Amount,
        fee_burned: Amount,
        certificate: QuorumCertificate,
    },
    /// Asks for page `page` of catch-up snapshot `snapshot_id`. A `snapshot_id` of 0 asks
    /// for a new snapshot, starting at page 0.
    SyncChunkRequest {
        snapshot_id: u64,
        page: u32,
    },
    /// Page `page` of `total_pages` of snapshot `snapshot_id`. If the requested snapshot is
    /// gone, the peer answers with page 0 of a new one, and the joiner must start over.
    SyncChunkResponse {
        snapshot_id: u64,
        page: u32,
        total_pages: u32,
        items: Vec<SyncItem>,
    },
    CommitSummary {
        recent_tx_ids: Vec<Hash32>,
    },
    RequestCommits {
        missing_tx_ids: Vec<Hash32>,
    },
    RequestSenderCommits {
        sender: Address,
        from_nonce: u64,
    },
    /// Retired. A bare Bitcoin block hash proves nothing, so nodes never send this and ignore it
    /// when received; `Epoch 0` is unlocked only by [`Self::AnnounceGenesisProof`]. The tag stays
    /// reserved so it is never reused.
    AnnounceGenesisBeacon {
        btc_block_hash_hex: String,
        public_headline: String,
        timestamp_unix: u64,
    },
    GossipStealthOutput {
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        /// ML-KEM-768 ciphertext of the hybrid stealth output.
        kem_ciphertext: Vec<u8>,
    },
    GossipStealthOutputV2 {
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        encrypted_memo: Vec<u8>,
        kem_ciphertext: Vec<u8>,
    },
    /// A contract operation waiting to be put in order (`tag 45`): an encoded
    /// `NodeRpcRequest`. Nodes keep it and pass it on, and run it only when a certified seal
    /// lists it (`docs/CONSENSUS_PONC.md` §4.2), in the seal's order and at the seal's time.
    ContractOp {
        encoded_rpc: Vec<u8>,
    },
    /// Asks for the certified payments that paid into these stealth outputs (`tag 47`). A node
    /// sends it when a seal reserves more of an output than the node holds, which means a
    /// payment into it has not reached the node yet; a peer answers with the
    /// [`Self::FinalityCommit`]s it still keeps.
    RequestStealthFunding {
        one_time_addresses: Vec<Address>,
    },
    /// Asks a peer for the contract operations with these ids (`tag 46`), for a node that holds
    /// a seal naming operations it has not received. The peer answers with one
    /// [`P2pMessage::ContractOp`] for each it holds.
    RequestContractOps {
        ids: Vec<Hash32>,
    },
    /// A hybrid validator key bundle (`docs/QUANTUM_READINESS.md` §6.3). Peers need committee members'
    /// bundles to check their votes; a bundle determines its own address, so it can't be
    /// misattributed.
    ValidatorKeyBundle {
        bundle: HybridKeyBundle,
    },
    /// A published hybrid stealth address (short codes, `xcrsid1_`), spread to every node.
    GossipStealthAddress {
        meta_bytes: Vec<u8>,
    },
    /// Asks peers for a stealth address this node was asked about but doesn't have.
    RequestStealthAddress {
        id: Hash32,
    },
    /// A gossip message the receiver acknowledges, so the sender can send it again if it is
    /// lost. `payload` is an encoded `P2pMessage` (never another `ReliableGossip`).
    ReliableGossip {
        id: u64,
        payload: Vec<u8>,
    },
    /// Acknowledges `ReliableGossip` number `id` from this sender.
    GossipAck {
        id: u64,
    },
    /// Protocol version announcement (`docs/UPGRADES.md`), sent once per session by each side.
    /// Peers that never send one run a release from before it existed (protocol version 1), and
    /// nothing else they send is taken: a node only listens to peers on its own network and run.
    /// Later releases may append fields: decoders ignore bytes past the ones they know, so this
    /// message alone can grow without a wire break.
    Hello {
        /// `hello_chain_id_hash(chain_id, run)`: peers on another network, or another run of the
        /// practice network, are disconnected.
        chain_id_hash: Hash32,
        /// Protocol version in force at the sender's current epoch.
        protocol_version: u16,
        /// Highest protocol version the sender's release knows, active or scheduled.
        max_known_version: u16,
        /// The sender's build number (`xcr_primitives::BUILD_NUMBER`), for operator display.
        build_number: u64,
        /// Optional capabilities; none are defined yet.
        feature_bits: u64,
    },
    /// Bitcoin header chain that unlocks Mainnet `Epoch 0` (`tag 27`): the consecutive 80-byte
    /// headers from the block after the release's pinned checkpoint up to the sixth confirmation
    /// of the first block of 2027 (`xcr_consensus::btc_genesis`). On the wire: a `u16` header
    /// count ([`MIN_GENESIS_CHAIN_HEADERS`]`..=`[`MAX_GENESIS_CHAIN_HEADERS`]) and the headers.
    AnnounceGenesisProof {
        headers: Vec<[u8; 80]>,
    },
    /// Gossips a post-quantum signed `NodeReleaseManifest` (`tag 31`) across the mesh so nodes
    /// learn of new releases without polling GitHub or any central server.
    AnnounceNodeRelease {
        manifest_text: String,
    },
    /// Requests `32 KiB` binary chunk `chunk_index` of `target` for `build_number` from a peer
    /// (`tag 32`, BitTorrent-style P2P swarm distribution).
    RequestReleaseChunk {
        build_number: u64,
        target: String,
        chunk_index: u32,
    },
    /// Delivers `32 KiB` binary chunk `chunk_index` together with its Merkle authentication path
    /// (`tag 33`) so the receiver verifies the chunk immediately before saving or re-seeding it.
    ReleaseChunkData {
        build_number: u64,
        target: String,
        chunk_index: u32,
        total_chunks: u32,
        chunk_bytes: Vec<u8>,
        merkle_proof: Vec<Hash32>,
    },
    /// Sent by a Mainnet node still in genesis standby to ask a peer for its
    /// [`Self::AnnounceGenesisProof`] (`tag 34`, no body). A peer that has unlocked answers with
    /// its proof; one that has not stays silent.
    RequestGenesisProof,
    /// A committee member's nomination of the seal for the active epoch (`tag 40`), with the
    /// seal's contents: the time the epoch closes, the fees it settles, the shares it pays,
    /// the ids of the contract operations it runs, in the order they run, and what those
    /// operations are given to spend ([`SealReserves`]), and what the proposer computed the
    /// seal leads to: the next epoch's seed and committee and the Security Endurance Pool.
    /// `proposal.seal_id` commits to all of them ([`SealHeader`]), and the committee votes on
    /// that id. A validator checks the id before the costly work of checking the shares, and
    /// computes the outcome again itself before it votes.
    SealProposal {
        proposal: SealProposal,
        time_unix: u64,
        settled_fees: Amount,
        shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
        ops: Vec<Hash32>,
        reserves: SealReserves,
        next_epoch_seed: Hash32,
        next_committee_root: Hash32,
        endurance_after: Amount,
    },
    /// One committee member's prevote or precommit on a seal (`tag 41`).
    SealVote {
        vote: SealVote,
    },
    /// The committee's decision on an epoch's seal (`tag 42`): precommits from members holding a
    /// quorum of the committee's weight. A node applies a seal only with this.
    SealCommit {
        certificate: SealCertificate,
    },
    /// Asks a peer for the [`P2pMessage::SealProposal`] whose contents hash to `seal_id`
    /// (`tag 43`), for a node that holds the decision but not what was decided.
    RequestSeal {
        epoch: EpochId,
        seal_id: Hash32,
    },
    /// The seal of Epoch 0 (`tag 44`), the one epoch that has no elected committee to certify
    /// it. Refused for any other epoch. It settles no fees: they stay unsettled until Epoch 1's
    /// committee agrees on them.
    GenesisSeal {
        time_unix: u64,
        shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    },
    /// A checkpoint committee member's handover to the checkpoint seal just applied (`tag 48`):
    /// a member of the committee the previous checkpoint seal elected vouches for it, so
    /// joiners can skip the seals in between (`xcr_epoch_kernel::seal_chain`).
    SealHandoverVote {
        vote: HandoverVote,
    },
    /// A checkpoint committee's handover to a checkpoint seal, signed by members holding a
    /// quorum of its weight (`tag 49`), passed on to nodes that missed the votes.
    SealHandover {
        certificate: HandoverCertificate,
    },
    /// The answer to a [`P2pMessage::RequestSeal`] for a seal this node no longer keeps whole
    /// (`tag 50`): one link of its chain of certified seals, a
    /// [`SyncItem::SealLink`] or a [`SyncItem::HandoverSealLink`], which proves that the epoch
    /// asked about has been sealed. A node far behind starts catching up only on such proof.
    SealLinkProof {
        link: SyncItem,
    },
    /// Asks a committee member to vote for a shielded-pool spend (`tag 60`,
    /// `docs/CONSENSUS_PONC.md` §4.3.1): the whole pool transaction. The member answers with a
    /// [`P2pMessage::QuorumVoteReply`] whose `tx_id` is the spend's vote digest
    /// (`xcr_stark_circuits::pool_tx::pool_spend_vote_digest`). With `request_id` zero nobody is
    /// collecting votes: the spend is passed on so that every node, and the next seal's proposer,
    /// holds it.
    PoolSpendVoteRequest {
        request_id: u64,
        tx_bytes: Vec<u8>,
    },
    /// A pool spend's certificate (`tag 61`): votes worth a quorum of the committee of
    /// `certificate.epoch` over the spend's vote digest. The spend is final. A node that does not
    /// hold the transaction asks for it with [`P2pMessage::RequestPoolSpends`].
    PoolSpendCommit {
        tx_id: Hash32,
        certificate: QuorumCertificate,
    },
    /// A seal's pool-spend list (`tag 62`), which the seal's reserves name by digest.
    SealPoolSpends {
        spends: Vec<Hash32>,
        releases: Vec<Hash32>,
    },
    /// Asks for the pool-spend list with this digest (`tag 63`).
    RequestSealPoolSpends {
        digest: Hash32,
    },
    /// Asks for pool transactions by id (`tag 64`). The answer is one
    /// [`P2pMessage::PoolSpendVoteRequest`] with `request_id` zero per transaction held, and its
    /// [`P2pMessage::PoolSpendCommit`] if it is certified.
    RequestPoolSpends {
        ids: Vec<Hash32>,
    },
    /// Salted 64-bit short-ID sketch of items known to the sender for low-overhead set
    /// reconciliation (`IFR-20`, `tag 65`).
    GossipSketch {
        kind: u8,
        epoch: EpochId,
        salt_nonce: u64,
        short_ids: Vec<u64>,
    },
    /// Requests full items from a peer's `GossipSketch` whose salted short IDs are missing
    /// locally (`IFR-20`, `tag 66`).
    RequestSketchMissing {
        kind: u8,
        epoch: EpochId,
        salt_nonce: u64,
        missing_short_ids: Vec<u64>,
    },
    /// Extended committee member seal vote carrying optional median-clock sample
    /// (`CLAIM-SAFE-10b`) and/or wide (`384`/`512`-bit) state commitment (`CLAIM-SAFE-14`,
    /// `tag 67`). Plain V1 votes without optional extensions stay on [`Self::SealVote`] (tag 41).
    SealVoteV2 {
        vote: SealVote,
    },
    /// Announces a signed transport locator record (e.g. QUIC / MASQUE / obfuscated fallback
    /// endpoints) across the mesh (`CLAIM-SAFE-07b`, `tag 68`, `1..=2048` bytes).
    AnnounceTransportLocators {
        record_bytes: Vec<u8>,
    },
    /// Single signed forwarding acknowledgement receipt issued by an eligible PoNC receiver node
    /// to a relay (`CLAIM-MINE-02`, `tag 69`).
    RelayAckReceipt {
        receipt: SignedRelayReceipt,
    },
    /// Bundle of verified forwarding receipts committed for an epoch relay claim
    /// (`CLAIM-MINE-02`, `tag 70`, `1..=MAX_RELAY_RECEIPTS_PER_BUNDLE`).
    RelayReceiptBundle {
        epoch: EpochId,
        relay_node: Address,
        receipts: Vec<SignedRelayReceipt>,
    },
    /// Requests the relay receipt bundle matching `receipt_bundle_digest` for `epoch`
    /// (`CLAIM-MINE-02`, `tag 71`).
    RequestRelayReceipts {
        epoch: EpochId,
        receipt_bundle_digest: Hash32,
    },
    /// Authenticated BFT DAG vertex carrying causal parents and shared contract op IDs
    /// (`CLAIM-CONS-01`, `tag 72`).
    BftDagVertex {
        vertex: DagVertex,
    },
    /// One committee member's signed vote attesting a linearized BFT DAG wave batch
    /// (`CLAIM-CONS-01`, `tag 73`).
    BftDagOrderVote {
        vote: DagOrderVote,
    },
    /// Quorum-certified BFT DAG wave commit together with its linearized `ordered_ops`
    /// (`CLAIM-CONS-01`, `tag 74`).
    BftDagOrderCommit {
        cert: DagOrderCertificate,
        ordered_ops: Vec<Hash32>,
    },
    /// Requests a certified BFT DAG wave batch by `(epoch, wave, batch_digest)`
    /// (`CLAIM-CONS-01`, `tag 75`).
    RequestBftDagBatch {
        epoch: EpochId,
        wave: u64,
        batch_digest: Hash32,
    },
}

/// Maximum encoded byte length of one signed transport locator record carried in
/// [`P2pMessage::AnnounceTransportLocators`] and `NodeRpcResponse::TransportLocators`
/// (`CLAIM-SAFE-07b`).
pub const MAX_TRANSPORT_LOCATOR_RECORD_BYTES: usize = 2_048;

/// Maximum number of salted 64-bit short IDs carried in one [`P2pMessage::GossipSketch`] or
/// [`P2pMessage::RequestSketchMissing`] (`IFR-20`).
pub const MAX_GOSSIP_SKETCH_IDS: usize = 256;
/// Gossip sketch domain `0`: PoNC compute shares.
pub const GOSSIP_SKETCH_KIND_SHARES: u8 = 0;
/// Gossip sketch domain `1`: pending contract operations.
pub const GOSSIP_SKETCH_KIND_CONTRACT_OPS: u8 = 1;

/// The network commitment carried in [`P2pMessage::Hello`]: the chain id and which run of that
/// network the sender is on (`NetworkProfile::run`), so two runs of the practice network, which
/// share a chain id, never take each other's data.
pub fn hello_chain_id_hash(chain_id: &str, run: u32) -> Hash32 {
    xcr_crypto::domain_hash(
        "XCR.P2P.HELLO_NETWORK.V1",
        &[chain_id.as_bytes(), &run.to_le_bytes()],
    )
}
