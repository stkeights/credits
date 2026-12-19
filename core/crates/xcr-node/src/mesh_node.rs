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

//! **True Distributed Multi-Peer P2P Node Engine (`xcr-headless-node peer`)**.
//!
//! Each `MeshPeerConfig` instance holds **only its own persistent node identity** (`node_identity.bin`)
//! and auto-generated spendable **`node.wallet`** (`XCRSEED1`), discovers peers via Kademlia XOR DHT
//! and STUN reflection + UDP hole-punching, encrypts all mesh traffic with quadruple-DH Noise
//! `SessionCipher`s, continuously mines & seals PoNC epochs (`Epoch 0 -> 1 -> 2 -> ...`) with
//! automatic solo-miner `Account` payouts and `70/15/15` `SecurityEndurancePool` smoothing, settles
//! 1-RTT `FastTransfer` Bulletproof payments, and syncs arbitrarily large ledgers in **`<1,200-byte`
//! MTU-safe WAN chunks**.
//!
//! This file holds `NodeState`, the state one node keeps while it runs. What the node does with
//! it is in the modules below, one topic each: starting up (`startup`), the main loop (`tick`),
//! share computation and sealing (`compute`, `seal_agreement`, `seal_apply`), payments (`fast_pay`,
//! `payment_verify`, `payment_guards`, `fast_path_coordinator`, `vote_batch_signer`, `commits`), contract operations
//! (`contract_ops`, `contract_routing`), peers and sync (`peers`, `peer_handlers`, `frames`,
//! `gossip_outbox`, `dandelion_relay`, `snapshot_server`, `state_sync_client`, `sync_handlers`) and client requests (`client_rpc` and the
//! `rpc_*` and `stealth_*` modules).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_bulletproofs::{BulletproofRange64, PedersenCommitment};
use xcr_consensus::{
    BatchVote, BitcoinGenesisChainProof, COMMITTEE_DECODE_BOUND, GENESIS_CROSSING_CONFIRMATIONS,
    InclusionProof, MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX,
    MAX_VOTE_BATCH, NetworkProfile, ProtocolRules, QuorumCertificate, QuorumCommittee,
    QuorumMember, RuleSchedule, VerifiableGenesisBeacon, VerifiedVoteCache, VoteBatch,
    tx_signing_digest,
};
use xcr_crypto::{
    HybridKeyBundle, InitiatorHandshake, Keypair, PeerIdentity, PublicKey, STEALTH_KEM_CT_BYTES,
    STEALTH_META_ADDRESS_BYTES, SessionCipher, SignatureScheme, StealthMetaAddress, domain_hash,
    handshake_network_id, stealth_address_id,
};
use xcr_epoch_kernel::seal_chain::{SealLink, SealProof};
#[cfg(test)]
use xcr_p2p::MAX_EPOCH_SEAL_SHARES;
use xcr_p2p::SealReserves;
use xcr_p2p::p2p::SealHeader;
use xcr_p2p::{
    ChannelTag, DatagramEndpoint, HolePunchPlan, InboundHandshakes, KademliaRoutingTable,
    LanRendezvousBeacon, NatDetector, NodeRpcRequest, NodeRpcResponse, P2pHandshakePacket,
    P2pMessage, PeerDescriptor, SyncItem, WireFrame, hello_chain_id_hash, paginate_sync_items,
};
#[cfg(test)]
use xcr_ponc::DIFFICULTY_Q8_ONE_BIT;
#[cfg(test)]
use xcr_ponc::MAX_CPU_SHARES_PER_WORKER;
use xcr_ponc::{
    ComputeShare, EpochShareDag, MIN_ZK_ZERO_BITS, PoncVmConfig, WorkProof,
    canonical_cpu_share_weight_at_q8_with_baseline, execute_ponc_vm, share_worker,
    zk_fold_context_hash,
};
#[cfg(test)]
use xcr_primitives::AccountState;
use xcr_primitives::{
    Address, Amount, ChainDomain, EpochId, Hash32, SecurityEndurancePool, Transaction,
    TransactionKind,
};
use xcr_wal_store::{PersistentLedger, StoredAccount, WalRecord};

use crate::build_light_account_proof;
use crate::genesis_unlock::{GenesisProofVerdict, GenesisUnlock, judge_genesis_proof};

mod alt_transports;
mod anchors;
mod bft_dag_ordering;
mod client_rpc;
mod commits;
mod contract_ops;
mod contract_routing;
mod data_folder;
mod epoch_shares;
mod epoch_state;
mod fast_pay;
mod frames;
mod genesis;
mod gossip_outbox;
mod gpu_prover;
mod handovers;
mod identity;
pub use genesis::set_devnet_genesis_standby_rehearsal;
pub use identity::{
    MAX_REWARD_POLICY_TARGETS, PAY_TO_FILE, PAY_TO_POLICY_FILE, REWARD_POLICY_DOMAIN, RewardTarget,
    RewardTargetSpec, SignedRewardPolicy, load_node_wallet_seed, load_reward_policy_from_dir,
    pay_to_bytes, pay_to_handle_bytes, pay_to_pubkey, pay_to_target, read_pay_to_target,
    resolve_epoch_reward_pubkey, reward_policy_digest, save_reward_policy_to_dir,
};
mod compute;
mod dandelion_relay;
mod fast_path_coordinator;
mod fast_path_gossip;
mod payment_guards;
mod payment_verify;
mod peer_handlers;
mod peers;
mod ponc_miner;
mod pool_spend_handlers;
mod pool_spends;
mod rate_limits;
mod relay_rewards;
mod seal_agreement;
mod seal_apply;
mod seal_chain_store;
pub use seal_chain_store::retained_seal_epochs;
mod seal_snapshot_store;
mod share_gossip;
mod side_log;
mod snapshot_server;
mod startup;
mod state_sync_client;
mod stealth_handlers;
mod stealth_store;

pub(crate) use xcr_ledger_executor::{
    STEALTH_OUTPUTS_FILE, STEALTH_RECORD_BYTES, StealthAnnouncement,
};
mod sync_handlers;
mod tick;
mod vote_batch_signer;

use alt_transports::AltTransportManager;
use anchors::*;
use client_rpc::*;
use commits::*;
use contract_routing::*;
pub use data_folder::*;
use epoch_shares::*;
use epoch_state::*;
use fast_pay::*;
use gossip_outbox::*;
pub use gpu_prover::*;
use identity::*;
use payment_guards::check_reserves;
use payment_verify::*;
pub use peers::*;
pub use ponc_miner::*;
use pool_spend_handlers::*;
pub(crate) use pool_spends::*;
use rate_limits::*;
pub(crate) use seal_apply::*;
use snapshot_server::*;
pub use startup::*;
use state_sync_client::*;
pub(crate) use stealth_store::*;
use vote_batch_signer::*;

/// Locks `m`, recovering the data if another thread panicked while holding it. A poisoned
/// lock otherwise makes every later `lock().unwrap()` panic too, spreading one thread's
/// failure to the whole node.
fn lock_or_recover<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What a served catch-up snapshot is: the seal it was taken right after, its versioned state
/// commitment and the length of the chain handed with it.
type SyncSnapshotKey = (EpochId, xcr_primitives::StateCommitment, usize);

/// Everything the mesh node's event loop works on, owned by the loop (`NodeState::step`).
struct NodeState {
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    actual_bind: SocketAddr,
    admin_token: xcr_secrets::ZeroizingSeed,
    alt_transports: AltTransportManager,
    awaiting_initial_sync: bool,
    beacon_file: PathBuf,
    /// Three-round pipelined BFT DAG ordering coordinator for shared contract state (`CLAIM-CONS-01`).
    bft_dag: bft_dag_ordering::BftDagCoordinator,
    bg_gpu_zk_pool: BackgroundGpuZkPool,
    bg_ponc_pool: BackgroundPoncPool,
    boot_instant: Instant,
    bp_pool: BulletproofVerifierPool,
    btc_proof_rx: Option<mpsc::Receiver<BitcoinGenesisChainProof>>,
    bundle_sent_to: BTreeSet<SocketAddr>,
    cfg: MeshPeerConfig,
    /// The network every signature this node checks or makes is bound to, from `cfg.network`.
    chain: ChainDomain,
    commit_tracker: CommitTracker,
    committee: Option<QuorumCommittee>,
    committee_history: VecDeque<QuorumCommittee>,
    consensus_clock: xcr_consensus::bft_median_clock::ConsensusClock,
    dht: KademliaRoutingTable,
    dial_cursor: usize,
    dial_failures: BTreeMap<SocketAddr, (u32, Instant)>,
    cookie_requested_at: BTreeMap<SocketAddr, Instant>,
    discovered_candidates: DiscoveredCandidatePool,
    endpoint: DatagramEndpoint,
    endurance_pool: SecurityEndurancePool,
    epoch_start_tx_count: usize,
    epoch_started_at: Instant,
    epoch_state_writer: EpochStateWriter,
    fee_rooms: xcr_primitives::LaneFeeMarket,
    failed_sync_peers: BTreeMap<SocketAddr, Instant>,
    genesis_headers_file: PathBuf,
    /// The proof this node unlocked `Epoch 0` with, in its shortest form, kept to hand to peers
    /// still in standby.
    genesis_proof: Option<GenesisUnlock>,
    /// When each peer was last sent `genesis_proof` on request, so one peer cannot have the
    /// whole proof sent to it over and over.
    genesis_proof_served: BTreeMap<SocketAddr, Instant>,
    /// When this node, in standby, last asked a peer for the genesis proof, and how many times
    /// it has asked (the peers are asked in turn).
    genesis_proof_asked: (Instant, usize),
    gossip_outbox: GossipOutbox,
    handshake_counter: u64,
    has_mined_current_epoch: bool,
    identity: PeerIdentity,
    in_flight_client_txs: BTreeSet<Hash32>,
    in_flight_peer_votes: BTreeMap<Hash32, Vec<(SocketAddr, u64)>>,
    in_flight_pool_spends: BTreeMap<Hash32, PendingPoolVerify>,
    in_flight_sender_nonces: BTreeSet<(Address, u64)>,
    /// Handshakes other nodes started with us that haven't proven an identity yet. A peer gets
    /// a session only once its handshake has (`xcr_p2p::handshake`).
    inbound_handshakes: InboundHandshakes,
    /// Peers dropped for not saying `Hello` in time, and when: not dialled again until
    /// [`HELLO_BACKOFF`] has passed.
    hello_backoff: BTreeMap<SocketAddr, Instant>,
    /// The peers last written to `peers.txt` ([`PEERS_FILE`]).
    saved_peers: Vec<SocketAddr>,
    /// A few long-standing outbound peers kept across restarts, dialled first and never
    /// evicted for newcomers ([`ANCHORS_FILE`]).
    anchors: AnchorSet,
    known_targets: BTreeSet<SocketAddr>,
    /// When this node last handshook again with a known peer because of a packet it could
    /// not open ([`NodeState::rehandshake_after_unreadable_frame`]).
    rehandshake_at: BTreeMap<SocketAddr, Instant>,
    lan_beacon: Option<LanRendezvousBeacon>,
    last_anti_entropy: Instant,
    last_epoch_difficulty_q8: Option<u32>,
    last_maintenance: Instant,
    last_peer_gossip: Instant,
    last_peer_sweep: Instant,
    last_seal_shares: Vec<(ComputeShare, PublicKey, PublicKey)>,
    /// When `check_peer_versions` last warned that an upgrade is needed.
    last_upgrade_warning: Option<Instant>,
    last_stealth_flush: Instant,
    last_wal_flush: Instant,
    ledger: PersistentLedger,
    local_address: Address,
    fallback_node_pubkey: PublicKey,
    local_reward_pk: PublicKey,
    local_val_pk: PublicKey,
    last_reward_policy_check: Instant,
    last_peer_discovery_refresh: Option<Instant>,
    peer_discovery_rx: Option<mpsc::Receiver<Vec<SocketAddr>>>,
    main_loop_mine_epoch: EpochId,
    main_loop_mine_nonce: u64,
    nat_detector: NatDetector,
    next_vote_req_id: u64,
    non_equivocation_locks: BTreeMap<(Address, u64), Hash32>,
    /// Pure Sans-I/O peer admission, IPv4 `/24` + IPv6 `/32` subnet cap, and misbehavior/ban table
    /// (`xcr_wire_protocol::session_machine::PeerAdmissionTable`).
    peer_admission: PeerAdmissionTable,
    peers_seen: BTreeMap<Address, Instant>,
    pending_handshakes: BTreeMap<SocketAddr, (InitiatorHandshake, Instant)>,
    /// Short-lived local hole-punch plans awaiting matching probes (`C-5`).
    pending_hole_punch_plans: BTreeMap<SocketAddr, (HolePunchPlan, Instant)>,
    /// Per-peer rate limit for inbound `HolePunchRendezvous` messages (`H-7`).
    hole_punch_rendezvous_limits: BTreeMap<SocketAddr, (Instant, u32)>,
    pending_votes: BTreeMap<u64, PendingQuorumRequest>,
    /// Pool spends this node collects committee votes for (`pool_spend_handlers.rs`).
    pending_pool_votes: BTreeMap<u64, PendingPoolSpend>,
    pending_stealth_gossip: VecDeque<(Address, StealthAnnouncement, Vec<u8>, Instant)>,
    pool_bad_proof_sources: BTreeMap<std::net::IpAddr, Instant>,
    /// Pool spends, their certificates, this member's votes and seals' lists (`pool_spends.rs`).
    pool_book: PoolSpendBook,
    /// Single-hop outbound peer forwarding with `350 ms` fallback broadcast (`dandelion_relay.rs`).
    private_relay: dandelion_relay::PrivateRelay,
    /// Epoch-scoped verified forwarding/relay receipts and confirmation latency book (`CLAIM-MINE-02`).
    relay_book: relay_rewards::RelayBook,
    reserved_seal_accounts: Option<BTreeSet<Address>>,
    /// The protocol rules this release defines for the network, looked up by epoch.
    rules: RuleSchedule,
    saved_epoch_state: Option<EpochStateSnapshot>,
    /// How this node and its epoch's committee agree on each seal (`seal_agreement.rs`).
    seal: seal_agreement::SealAgreement,
    /// Every seal this node applied, with what proves it (`seal_chain.bin`).
    seal_chain: seal_chain_store::SealChainStore,
    /// Handovers to checkpoint seals heard and not yet certified (`handovers.rs`).
    handovers: handovers::HandoverGossip,
    /// Epoch 0's seed, where a chain of seals from a peer starts when this node holds none.
    epoch0_seed: Hash32,
    /// The ledger as it stood right after each of the last two seals this node applied, for
    /// joiners: a snapshot is served once the next seal's certificate attests its root.
    seal_snapshots: VecDeque<snapshot_server::SealSnapshot>,
    /// Puts each pinned snapshot on disk, so a restarted node serves joiners at once.
    seal_snapshot_writer: seal_snapshot_store::SealSnapshotWriter,
    sessions: BTreeMap<SocketAddr, EstablishedPeer>,
    share_dag: EpochShareDag,
    share_meta: BTreeMap<Address, (PublicKey, PublicKey)>,
    sketch_tracker: xcr_p2p::GossipSketchTracker,
    sketch_peer_cursor: usize,
    last_sketch_flush: Instant,
    sketch_peer_sent: BTreeMap<SocketAddr, (EpochId, usize, usize, u64, u64)>,
    inbound_sketch_limits: BTreeMap<SocketAddr, (Instant, u32)>,
    rpc_rate_limiter: RpcRateLimiter,
    p2p_request_budget: P2pRequestBudget,
    standby_locked: bool,
    stark_pool: PoolStarkVerifierPool,
    stealth_announcements: BTreeMap<Address, StealthAnnouncement>,
    stealth_dir_order: VecDeque<Hash32>,
    stealth_directory: BTreeMap<Hash32, Vec<u8>>,
    stealth_disk_dirty: bool,
    stealth_extra_candidates: StealthExtraCandidates,
    stealth_id_requests: BTreeMap<Hash32, Instant>,
    stealth_memos: BTreeMap<Address, Vec<u8>>,
    stealth_v3_meta: StealthV3Meta,
    swap_offers: BTreeMap<Hash32, (u64, Vec<u8>)>,
    /// Contract operations waiting for a seal, and the receipts of those that ran.
    contract_ops: contract_ops::ContractOps,
    /// While a seal's operations run: what the seal reserved of each stealth output and no
    /// claim has taken yet.
    sealed_stealth: Option<BTreeMap<Address, Amount>>,
    /// The payment and seal votes this validator is bound by.
    payment_guards: payment_guards::PaymentGuards,
    last_reserve_request: Option<Instant>,
    swarm_updater: crate::self_update::NodeSwarmUpdater,
    sync_snapshots: SyncSnapshotCache<SyncSnapshotKey, SyncPages>,
    unsettled_fee_bits: i128,
    validator_bundles: BTreeMap<Address, HybridKeyBundle>,
    verified_cache: BTreeMap<Hash32, ([u8; 32], Hash32)>,
    vote_cache: VerifiedVoteCache,
    /// Per-(peer, tx) cooldown on re-signing quorum votes for already-finalized active txs (`M-4`).
    vote_reissue_guard: BTreeMap<(SocketAddr, Hash32), Instant>,
    vote_queue: Vec<QueuedVote>,
    vote_queue_since: Option<Instant>,
    wan_sync: InFlightWanSync,
}

impl NodeState {
    /// Monotonic milliseconds elapsed since this node booted (for Sans-I/O session/sync machines).
    pub(super) fn elapsed_boot_ms(&self) -> u64 {
        u64::try_from(self.boot_instant.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Returns active committee member sessions (excluding `exclude`), falling back to a bounded
    /// epidemic subset of sessions only when no committee member session is mapped (`C-2`).
    pub(super) fn committee_or_mesh_targets(
        &mut self,
        exclude: Option<SocketAddr>,
    ) -> Vec<SocketAddr> {
        if let Some(comm) = &self.committee {
            let comm_targets: Vec<SocketAddr> = self
                .sessions
                .iter()
                .filter(|&(&sock, peer)| {
                    Some(sock) != exclude
                        && peer.hello.is_some()
                        && comm.get_member(&peer.address).is_some()
                })
                .map(|(&sock, _)| sock)
                .collect();
            if !comm_targets.is_empty() {
                return comm_targets;
            }
        }
        select_epidemic_targets(
            &self.sessions,
            exclude,
            EPIDEMIC_GOSSIP_FANOUT,
            &mut self.gossip_outbox.broadcast_cursor,
        )
    }

    /// Routes a committee consensus message (`SealProposal`, `SealVote`, `SealCommit`, BFT DAG
    /// vertex/vote/cert, quorum/pool vote requests) strictly to active committee sessions, falling
    /// back to bounded eager mesh only when committee mapping is missing (`C-2`).
    pub(super) fn broadcast_to_committee(&mut self, exclude: Option<SocketAddr>, msg: &P2pMessage) {
        let targets = self.committee_or_mesh_targets(exclude);
        broadcast_encrypted_to_targets(&mut self.endpoint, &mut self.sessions, &targets, msg);
    }

    /// Records `addr` in `self.peers_seen` under a strict `MAX_PEERS_SEEN` cap (`H-4`).
    pub(super) fn record_peer_seen(&mut self, addr: Address, now: Instant) {
        const MAX_PEERS_SEEN: usize = 16_384;
        if !self.peers_seen.contains_key(&addr) && self.peers_seen.len() >= MAX_PEERS_SEEN {
            self.peers_seen
                .retain(|_, t| now.saturating_duration_since(*t) < PEER_SEEN_WINDOW);
            if self.peers_seen.len() >= MAX_PEERS_SEEN
                && let Some(oldest) = self
                    .peers_seen
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(&k, _)| k)
            {
                self.peers_seen.remove(&oldest);
            }
        }
        self.peers_seen.insert(addr, now);
    }

    /// Pushes a vote onto `self.vote_queue` under a strict `MAX_VOTE_QUEUE` bound (`H-4`).
    pub(super) fn push_vote_queue(&mut self, vote: QueuedVote, now: Instant) -> bool {
        const MAX_VOTE_QUEUE: usize = 4_096;
        if self.vote_queue.len() >= MAX_VOTE_QUEUE {
            return false;
        }
        self.vote_queue.push(vote);
        self.vote_queue_since.get_or_insert(now);
        true
    }

    /// Re-evaluates `pay_to.policy` and `pay_to.pub` against `self.ledger` for `self.active_epoch`
    /// whenever this epoch has not yet committed a local share into `self.share_dag`.
    pub(super) fn refresh_reward_pubkey(&mut self) -> bool {
        if self.has_mined_current_epoch || self.share_meta.contains_key(&self.local_address) {
            return false;
        }
        let resolved = resolve_epoch_reward_pubkey(
            &self.cfg.data_dir,
            self.active_epoch,
            &self.ledger,
            &self.fallback_node_pubkey,
        );
        if resolved != self.local_reward_pk {
            self.local_reward_pk = resolved;
            true
        } else {
            false
        }
    }

    pub(super) fn fast_pay_min_fee_bits(&self) -> u128 {
        let r = self.rules.rules_at(self.active_epoch);
        if r.elastic_fee_rooms {
            self.fee_rooms.fast_pay.base_fee().bits()
        } else {
            r.min_base_fee_bits
        }
    }

    pub(super) fn contract_min_fee_bits(&self) -> u128 {
        let r = self.rules.rules_at(self.active_epoch);
        if r.elastic_fee_rooms {
            self.fee_rooms.contract_seal.base_fee().bits()
        } else {
            r.min_base_fee_bits
        }
    }

    pub(super) fn pool_room_min_fee_bits(&self) -> u128 {
        let r = self.rules.rules_at(self.active_epoch);
        if r.elastic_fee_rooms {
            self.fee_rooms.shielded_pool.base_fee().bits()
        } else {
            r.min_base_fee_bits
        }
    }

    /// Local proposed `seal_time_unix` kept strictly monotonic above `consensus_clock.current_mtp_unix`
    /// (`>= current_mtp_unix + 1`, `SR-21`) and within the active `seal_time_cap` window. When
    /// `median_seal_clock` is active and a prior certified median exists (`CLAIM-SAFE-10b`),
    /// anchors directly to `proposed_seal_time(prev_cert_mtp_unix, last_seal_time_unix, cap)`.
    pub(super) fn next_proposed_seal_time(&self) -> u64 {
        let cap = self
            .seal_time_cap_epoch()
            .map(seal_agreement::epoch_interval_ms);
        if self.rules.rules_at(self.active_epoch).median_seal_clock
            && let Some(mtp) = self.seal.prev_cert_mtp_unix
        {
            return xcr_epoch_kernel::seal::proposed_seal_time(
                mtp,
                self.seal.last_seal_time_unix,
                cap,
            );
        }
        let now = current_unix_secs();
        let effective_now = if self.consensus_clock.current_mtp_unix > 0 {
            let mtp_floor = self.consensus_clock.current_mtp_unix.saturating_add(1);
            if self.cfg.epoch_interval >= Duration::from_secs(1)
                || mtp_floor
                    <= now.saturating_add(xcr_epoch_kernel::seal::SEAL_TIME_MAX_AHEAD_SECS / 2)
            {
                now.max(mtp_floor)
            } else {
                now.max(self.consensus_clock.current_mtp_unix)
            }
        } else {
            now
        };
        xcr_epoch_kernel::seal::proposed_seal_time(
            effective_now,
            self.seal.last_seal_time_unix,
            cap,
        )
    }
}

/// Whether the event loop keeps going after a step.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Flow {
    Continue,
    Stop,
    UpgradeRestart(PathBuf),
}

include!("mesh_node/mesh_component_lines.rs");

#[cfg(test)]
mod edge_case_seal_order_tests;
#[cfg(test)]
mod edge_case_snapshot_tests;
#[cfg(test)]
mod epoch_state_tests;
#[cfg(test)]
mod fee_conservation_tests;
#[cfg(test)]
mod fee_floor_wiring_tests;
#[cfg(test)]
mod frames_tests;
#[cfg(test)]
mod gossip_outbox_tests;
#[cfg(test)]
mod hostile_sync_tests;
#[cfg(test)]
mod key_tests;
#[cfg(test)]
mod miner_thread_tests;
#[cfg(test)]
mod paged_sync_tests;
#[cfg(test)]
mod payment_rejection_tests;
#[cfg(test)]
mod pool_spend_attack_tests;
#[cfg(test)]
mod pool_spend_tests;
#[cfg(test)]
mod reward_binding_tests;
#[cfg(test)]
mod seal_chain_store_tests;
#[cfg(test)]
mod seal_clock_tests;
#[cfg(test)]
mod seal_snapshot_store_tests;
#[cfg(test)]
mod share_work_tests;
#[cfg(test)]
mod stale_limit_rescue_tests;
#[cfg(test)]
mod state_commitment_tests;
#[cfg(test)]
mod stealth_page_tests;
#[cfg(test)]
mod supply_line_tests;
#[cfg(test)]
mod sync_snapshot_tests;
#[cfg(test)]
mod tally_tests;
#[cfg(test)]
mod vote_tests;
#[cfg(test)]
mod work_credit_tests;
