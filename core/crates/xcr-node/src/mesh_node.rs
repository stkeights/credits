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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! **True Distributed Multi-Peer P2P Node Engine (`xcr-console peer`)**.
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

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_bulletproofs::{BulletproofRange64, PedersenCommitment};
#[cfg(test)]
use xcr_consensus::tx_signing_digest;
use xcr_consensus::{
    BatchVote, BitcoinGenesisChainProof, COMMITTEE_DECODE_BOUND, GENESIS_CROSSING_CONFIRMATIONS,
    InclusionProof, MAINNET_BTC_GENESIS_CHECKPOINT, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX,
    MAX_VOTE_BATCH, NetworkProfile, ProtocolRules, QuorumCertificate, QuorumCommittee,
    QuorumMember, RuleSchedule, VerifiableGenesisBeacon, VerifiedVoteCache, VoteBatch,
};
#[cfg(test)]
use xcr_crypto::SessionCipher;
use xcr_crypto::{
    HybridKeyBundle, InitiatorHandshake, Keypair, PeerIdentity, PublicKey, STEALTH_KEM_CT_BYTES,
    STEALTH_META_ADDRESS_BYTES, SignatureScheme, StealthMetaAddress, domain_hash,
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
mod consensus_coordinator;
mod dandelion_relay;
mod durability_engine;
mod fast_path_coordinator;
mod fast_path_gossip;
mod local_telemetry;
pub use local_telemetry::{
    FlowCountersSnapshot, LocalNodeTelemetrySnapshot, NatSummary, PeerTelemetryEntry,
    current_local_node_telemetry,
};
mod operational_pins;
mod payment_guards;
mod payment_verify;
mod peer_fabric;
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
mod settlement_coordinator;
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
use commits::*;
use consensus_coordinator::{ConsensusCoordinator, VerifiedSealExecution};
use contract_routing::*;
pub use data_folder::*;
use durability_engine::{
    NodeDurabilityEngine, RecursiveCheckpointJob, RecursiveCheckpointProver,
    derive_checkpoint_rpo_seed,
};
use epoch_shares::*;
use epoch_state::*;
use fast_pay::*;
use gossip_outbox::*;
pub use gpu_prover::*;
pub(in crate::mesh_node) use identity::load_or_create_node_identity;
use identity::*;
use local_telemetry::PeerTelemetryState;
use operational_pins::MainnetOperationalPins;
use payment_guards::check_reserves;
use payment_verify::*;
use peer_fabric::{PeerFabric, RpcReplyTarget};
pub use peers::*;
pub use ponc_miner::*;
use pool_spend_handlers::*;
pub(crate) use pool_spends::*;
use rate_limits::*;
pub(crate) use seal_apply::*;
use settlement_coordinator::SettlementCoordinator;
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

/// Cached verified PoNC share metadata for the active epoch (`[S3-02]`), preventing redundant
/// 2-MiB PoNC VM re-execution across gossip hops and seal proposal verification.
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub(super) struct VerifiedShareEntry {
    pub(super) epoch: EpochId,
    pub(super) epoch_seed: Hash32,
    pub(super) share: ComputeShare,
    pub(super) author_pubkey: PublicKey,
    pub(super) reward_pubkey: PublicKey,
    pub(super) difficulty_q8: u32,
    pub(super) weight_base_q8: u32,
}

/// Maximum total OMR hint metadata entries retained in `omr_hints` (production `XOMRK2` keys are
/// stored compressed on disk under `<data_dir>/omr_hints/` bounded by `MAX_OMR_HINTS_DISK_BYTES`
/// = 256 MiB and lazily expanded in a single-slot worker LRU, NEVER stored decompressed in
/// `omr_hints`, `RB1-C1`).
pub(super) const MAX_OMR_HINTS: usize = 1_024;

/// Maximum verified PoNC shares cached per epoch (`[S3-02]`).
pub(super) const MAX_VERIFIED_SHARE_CACHE: usize = 4_096;
/// Maximum verified seal share bodies cached per epoch (`[S3-02]`).
pub(super) const MAX_VERIFIED_SEAL_CACHE: usize = 8;
/// Maximum multi-hop FastPay `QuorumVoteRequest` relay hops (`[S3-02]`).
pub(super) const FAST_PAY_MAX_RELAY_HOPS: u8 = 4;
/// High bit marking a relayed multi-hop `QuorumVoteRequest` ID (distinct from `POOL_REQUEST_BIT = 1 << 63`).
pub(super) const RELAY_VOTE_REQUEST_BIT: u64 = 1 << 62;
/// Bit shift packing remaining multi-hop FastPay TTL (`0..=7`) inside a relayed `request_id`.
pub(super) const RELAY_TTL_SHIFT: u32 = 59;
pub(super) const RELAY_TTL_MASK: u64 = 0x7 << RELAY_TTL_SHIFT;
/// Hard per-tick send cap in `reconcile_and_retry` (eliminating `4,096 × 2,048 = 8.39M`-send
/// storms, `[S3-06]`).
pub(super) const MAX_RECONCILE_SENDS_PER_TICK: usize = 256;
/// Hard per-tx peer target cap in `reconcile_and_retry` (`[S3-06]`).
pub(super) const MAX_RECONCILE_TARGETS_PER_TX: usize = 8;

/// Pending stealth gossip awaiting the target UTXO's appearance in the ledger (preserving optional
/// V3 `janus_tag` + `out_ciphertext` metadata across deferred promotion, `[C-10]`).
pub(super) struct PendingStealthGossip {
    pub(super) one_time_address: Address,
    pub(super) announcement: StealthAnnouncement,
    pub(super) memo: Vec<u8>,
    pub(super) v3_meta: Option<([u8; 16], Vec<u8>, EpochId)>,
    pub(super) received_at: Instant,
}

/// Name of the owner-only file recording the dedicated loopback admin UDP port on public nodes
/// (`NODE-H1`).
pub const ADMIN_PORT_FILE: &str = "admin_port.txt";

/// Immutable and operational runtime configuration for one mesh node.
pub(super) struct NodeRuntimeConfig {
    pub(super) cfg: MeshPeerConfig,
    /// The network every signature this node checks or makes is bound to, from `cfg.network`.
    pub(super) chain: ChainDomain,
    /// The protocol rules this release defines for the network, looked up by epoch.
    pub(super) rules: RuleSchedule,
    pub(super) boot_instant: Instant,
    /// Automatic midnight cutover flag (`TestnetBeta` -> `Mainnet` at `MAINNET_GENESIS_UNIX`,
    /// `[CRIT-1]`).
    pub(super) auto_cutover_to_mainnet: bool,
    /// Configured hot-account RAM target (retained for option inspection; cold eviction remains
    /// disabled by default until full parity is explicitly enabled, `C-C01`).
    #[allow(dead_code)]
    pub(super) max_hot_accounts: usize,
    /// `xcr-core`-owned operational post-launch pins passed into `xcr-protocol` hooks (`C-C05`).
    pub(super) operational_pins: MainnetOperationalPins,
}

/// Cryptographic identities, suite-agile Handshake V4 key, and pinned reward-routing policy.
pub(super) struct NodeIdentityState {
    pub(super) identity: PeerIdentity,
    /// Suite-agile Handshake V4 identity matching this node's configured scheme (`Item 10`).
    pub(super) agile_identity: xcr_crypto::AgilePeerIdentity,
    /// When `true`, outbound dials initiate Handshake V4 (`SLH-DSA-256s` / `ML-KEM-1024`/`768`).
    pub(super) prefer_handshake_v4: bool,
    pub(super) local_address: Address,
    pub(super) fallback_node_pubkey: PublicKey,
    pub(super) local_reward_pk: PublicKey,
    pub(super) local_val_pk: PublicKey,
    /// Pinned `(owner_pubkey, monotonic_revision)` from the last verified `pay_to.policy` so
    /// tampering, corruption, rollback, or deletion fails closed (`NODE-H6`).
    pub(super) pinned_reward_policy: Option<(PublicKey, u64)>,
    pub(super) last_reward_policy_check: Instant,
}

/// Self-update swarm coordinator and transient error backoff.
pub(super) struct UpdaterState {
    pub(super) swarm_updater: crate::self_update::NodeSwarmUpdater,
    /// Backoff timestamp after a transient self-update I/O failure (`NODE-H4`).
    pub(super) last_self_update_error: Option<Instant>,
}

/// Everything the mesh node's event loop works on, decomposed into 7 cohesive Deep Modules
/// (`NodeState::step`).
struct NodeState {
    config: NodeRuntimeConfig,
    identity: NodeIdentityState,
    durability: NodeDurabilityEngine,
    peers: PeerFabric,
    consensus: ConsensusCoordinator,
    settlement: SettlementCoordinator,
    updater: UpdaterState,
}

impl NodeState {
    /// Monotonic milliseconds elapsed since this node booted (for Sans-I/O session/sync machines).
    pub(super) fn elapsed_boot_ms(&self) -> u64 {
        u64::try_from(self.config.boot_instant.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Returns `true` strictly when the active RPC request arrived from a loopback peer on a
    /// loopback-bound UDP socket (either `self.peers.admin_endpoint` or a loopback-bound
    /// `self.peers.endpoint`, `NODE-H1`, `C-5`).
    pub(super) fn admin_received_on_loopback(&self, src: SocketAddr) -> bool {
        self.peers.admin_received_on_loopback(src)
    }

    /// Synchronizes `self.settlement.fee_rooms` strictly from canonical persisted
    /// `self.durability.ledger.lane_fee_market` (or the active epoch's protocol rule defaults
    /// before Epoch 0 seals, `[C-24]`), guaranteeing identical fee floors across restarts, replay,
    /// and snapshot catch-up.
    pub(super) fn sync_fee_rooms_from_ledger(&mut self) {
        let r_now = self.config.rules.rules_at(self.consensus.active_epoch);
        self.settlement.fee_rooms = match self.durability.ledger.lane_fee_market {
            Some(stored) => {
                let mut market = stored.to_lane_fee_market();
                market.reconfigure_for_rules(
                    r_now.min_base_fee_bits,
                    r_now.elastic_fee_rooms,
                    r_now.fast_path_lane_capacity as usize,
                    r_now.seal_lane_capacity as usize,
                    r_now.shielded_lane_capacity as usize,
                );
                market
            }
            None => xcr_primitives::LaneFeeMarket::new_with_capacities(
                r_now.min_base_fee_bits,
                r_now.elastic_fee_rooms,
                r_now.fast_path_lane_capacity as usize,
                r_now.seal_lane_capacity as usize,
                r_now.shielded_lane_capacity as usize,
            ),
        };
    }

    /// Records peer misbehavior points in `PeerAdmissionTable` using monotonic boot-ms time
    /// (`NODE-H9`, `S4-02`).
    ///
    /// For established authenticated sessions, penalizes the peer's cryptographic identity via
    /// `record_identity_misbehavior` so one misbehaving CGNAT subscriber never blackholes an
    /// entire shared ISP IP; pre-handshake unauthenticated packets still accrue per-IP penalties.
    pub(super) fn record_peer_misbehavior(&mut self, peer: SocketAddr, points: u32) {
        let canon = xcr_p2p::canonical_peer_addr(peer);
        let now_ms = self.elapsed_boot_ms();
        if let Some(established) = self.peers.sessions.get(&canon) {
            let peer_id = Hash32(established.address.0);
            let _ = self
                .peers
                .peer_admission
                .record_identity_misbehavior(&peer_id, canon, points, now_ms);
        } else {
            let _ = self
                .peers
                .peer_admission
                .record_misbehavior(canon, points, now_ms);
        }
    }

    /// Returns the canonical previous-epoch PoNC admission difficulty (`[C-02]`), reading from
    /// persisted `self.durability.ledger.last_epoch_difficulty_q8_opt()` and falling back to
    /// cached `self.consensus.last_epoch_difficulty_q8` only when the ledger has not recorded one.
    pub(super) fn canonical_prev_difficulty_q8(&self) -> Option<u32> {
        self.durability
            .ledger
            .last_epoch_difficulty_q8_opt()
            .or(self.consensus.last_epoch_difficulty_q8)
    }

    /// Computes `(connected_weight, total_weight)` for authenticated active committee members
    /// (deduplicated by committee validator `Address`, including self if on the active committee).
    pub(super) fn active_committee_connected_weight(&self) -> (u128, u128) {
        let Some(comm) = &self.consensus.committee else {
            return (0, 0);
        };
        let total_weight: u128 = comm.members().iter().map(|m| u128::from(m.weight)).sum();
        if total_weight == 0 {
            return (0, 0);
        }
        let mut connected_members: BTreeSet<Address> = BTreeSet::new();
        if comm.get_member(&self.identity.local_address).is_some() {
            connected_members.insert(self.identity.local_address);
        }
        for (&sock, peer) in &self.peers.sessions {
            if peer.hello.is_none() {
                continue;
            }
            if comm.get_member(&peer.address).is_some() {
                connected_members.insert(peer.address);
            } else {
                let canon = xcr_p2p::canonical_peer_addr(sock);
                if let Some(&val_addr) = self.peers.v4_validator_addrs.get(&canon)
                    && comm.get_member(&val_addr).is_some()
                {
                    connected_members.insert(val_addr);
                }
            }
        }
        let connected_weight: u128 = connected_members
            .iter()
            .filter_map(|addr| comm.get_member(addr))
            .map(|m| u128::from(m.weight))
            .sum();
        (connected_weight, total_weight)
    }

    /// Returns whether this node holds direct authenticated sessions covering at least `85%` of
    /// total active committee voting **weight** (counting self if on committee).
    pub(super) fn has_direct_committee_supermajority(&self) -> bool {
        let (connected_weight, total_weight) = self.active_committee_connected_weight();
        total_weight > 0 && connected_weight.saturating_mul(100) >= total_weight.saturating_mul(85)
    }

    /// Returns active committee member sessions (excluding `exclude`), keeping epidemic fallback
    /// active until connected authenticated committee **weight** reaches `>= 85%` of total active
    /// committee weight (not `2/3` by member count, preventing high-weight member starvation).
    pub(super) fn committee_or_mesh_targets(
        &mut self,
        exclude: Option<SocketAddr>,
    ) -> Vec<SocketAddr> {
        let mut targets: Vec<SocketAddr> = Vec::new();
        if let Some(comm) = &self.consensus.committee {
            for (&sock, peer) in &self.peers.sessions {
                if peer.hello.is_some()
                    && self.session_matches_committee(&sock, &peer.address, comm)
                    && Some(sock) != exclude
                {
                    targets.push(sock);
                }
            }
        }
        if self.has_direct_committee_supermajority() {
            return targets;
        }
        let fallback = select_epidemic_targets(
            &self.peers.sessions,
            exclude,
            EPIDEMIC_GOSSIP_FANOUT,
            &mut self.peers.gossip_outbox.broadcast_cursor,
        );
        for sock in fallback {
            if !targets.contains(&sock) {
                targets.push(sock);
            }
        }
        targets
    }

    /// Synchronizes priority receive & reassembly queue protection on `self.peers.endpoint` with
    /// the currently connected active (and trailing) committee member sockets (`[S3-02]`, `[S3-14]`).
    pub(super) fn sync_committee_transport_priority(&mut self) {
        let comm_socks: Vec<SocketAddr> = self
            .peers
            .sessions
            .iter()
            .filter(|(sock, peer)| {
                self.consensus
                    .committee
                    .as_ref()
                    .is_some_and(|c| self.session_matches_committee(sock, &peer.address, c))
                    || self
                        .consensus
                        .committee_history
                        .back()
                        .is_some_and(|c| self.session_matches_committee(sock, &peer.address, c))
            })
            .map(|(&sock, _)| sock)
            .collect();
        self.peers.endpoint.set_committee_peers(comm_socks);
    }

    /// Clears epoch-scoped PoNC share and seal verification caches on epoch transition (`[S3-02]`).
    pub(super) fn clear_epoch_verify_caches(&mut self) {
        self.consensus.clear_epoch_verify_caches();
    }

    /// Canonical previous finalized `state_root` for `C-01` ZK fold batch proof binding.
    pub(super) fn expected_zk_prev_state_root(&self) -> Option<Hash32> {
        let root = self.durability.ledger.state_merkle_root();
        if root != Hash32::ZERO {
            Some(root)
        } else {
            let chain_root = self.durability.seal_chain.last_root();
            (chain_root != Hash32::ZERO).then_some(chain_root)
        }
    }

    /// Canonical consensus-deterministic `tx_batch_root` every ZK fold batch proof for the active
    /// epoch must commit to (`B-04`), anchored to the id of the seal that opened the epoch.
    pub(super) fn expected_zk_tx_batch_root(&self) -> Option<Hash32> {
        let last_seal_id = self.durability.seal_chain.last_seal_id(&self.config.chain);
        (last_seal_id != Hash32::ZERO).then(|| {
            xcr_epoch_kernel::canonical_epoch_tx_batch_root(
                &self.config.chain,
                &last_seal_id,
                self.consensus.active_epoch,
            )
        })
    }

    /// Returns verified [`xcr_ponc::ZkFoldBatchProof`]s cached for `(epoch, epoch_seed)`.
    pub(super) fn epoch_zk_batch_proofs(
        &self,
        epoch: EpochId,
        epoch_seed: &Hash32,
    ) -> Vec<xcr_ponc::ZkFoldBatchProof> {
        self.consensus.epoch_zk_batch_proofs(epoch, epoch_seed)
    }

    /// Records a verified PoNC share in the bounded per-epoch cache (`[S3-02]`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_verified_share(
        &mut self,
        epoch: EpochId,
        epoch_seed: Hash32,
        share: &ComputeShare,
        author_pubkey: PublicKey,
        reward_pubkey: PublicKey,
        difficulty_q8: u32,
        weight_base_q8: u32,
    ) {
        if epoch != self.consensus.active_epoch {
            return;
        }
        if !self.consensus.verified_shares_cache.contains_key(&share.id)
            && self.consensus.verified_shares_cache.len() >= MAX_VERIFIED_SHARE_CACHE
        {
            let live_ids: BTreeSet<Hash32> = self
                .consensus
                .share_dag
                .shares()
                .iter()
                .map(|s| s.id)
                .collect();
            self.consensus
                .verified_shares_cache
                .retain(|id, _| live_ids.contains(id));
            if self.consensus.verified_shares_cache.len() >= MAX_VERIFIED_SHARE_CACHE {
                return;
            }
        }
        self.consensus.verified_shares_cache.insert(
            share.id,
            VerifiedShareEntry {
                epoch,
                epoch_seed,
                share: share.clone(),
                author_pubkey,
                reward_pubkey,
                difficulty_q8,
                weight_base_q8,
            },
        );
    }

    /// Evicts stale `validator_bundles` beyond the trailing active/recent window while keeping
    /// local, active committee, `committee_history`, `seal_chain.bundles`, and active `share_meta`
    /// members pinned (`[S2-HIGH-2]`, `[C-25]`).
    pub(super) fn prune_validator_bundles(&mut self) {
        let cap = MAX_VALIDATOR_BUNDLES
            .min(xcr_epoch_kernel::node_consensus_rules::MAX_VALIDATOR_BUNDLES_CACHE);
        if self.consensus.validator_bundles.len() <= cap {
            return;
        }
        let mut keep: BTreeSet<Address> = BTreeSet::new();
        keep.insert(self.identity.local_address);
        if let Some(c) = &self.consensus.committee {
            for m in c.members() {
                keep.insert(m.address);
            }
        }
        for c in &self.consensus.committee_history {
            for m in c.members() {
                keep.insert(m.address);
            }
        }
        for addr in self.durability.seal_chain.bundles.keys() {
            keep.insert(*addr);
        }
        for addr in self.consensus.share_meta.keys() {
            keep.insert(*addr);
        }
        for peer in self.peers.sessions.values() {
            keep.insert(peer.address);
        }
        self.consensus
            .validator_bundles
            .retain(|addr, _| keep.contains(addr));
        while self.consensus.validator_bundles.len() > cap {
            let evict = self
                .consensus
                .validator_bundles
                .keys()
                .copied()
                .find(|addr| {
                    *addr != self.identity.local_address
                        && !self
                            .consensus
                            .committee
                            .as_ref()
                            .is_some_and(|c| c.get_member(addr).is_some())
                });
            match evict {
                Some(addr) => {
                    self.consensus.validator_bundles.remove(&addr);
                }
                None => break,
            }
        }
    }

    /// Consensus-deterministic eligible `EdgeRelay` addresses for `sealing_epoch` (`DA-P3-1`):
    /// active `current_committee` member addresses plus their reward addresses from the previous
    /// seal (`last_seal_shares`), shared identically across proposer, share verifier, and judge.
    pub(super) fn eligible_edge_relays_for_epoch(
        &self,
        epoch: EpochId,
    ) -> Option<BTreeSet<Address>> {
        let mut set = BTreeSet::new();
        if let Some(comm) = self
            .consensus
            .committee
            .as_ref()
            .filter(|c| c.epoch == epoch)
        {
            for m in comm.members() {
                set.insert(m.address);
            }
            for (sh, _, _) in &self.consensus.last_seal_shares {
                if comm.get_member(&sh.author).is_some()
                    && let Some(rew_addr) = sh.reward
                {
                    set.insert(rew_addr);
                }
            }
        }
        (!set.is_empty()).then_some(set)
    }

    /// Attempts to satisfy `verify_seal_shares_with_zk_proofs_bound_and_eligible_relays` in
    /// `O(|shares|)` microseconds without re-executing 2-MiB PoNC VMs when every share is already
    /// verified in `self.consensus.share_dag` + `self.consensus.verified_shares_cache` (and none
    /// requires ZK fold batch binding or `EdgeRelay` eligibility verification), or when this exact
    /// canonical serialized `(epoch, seed, prev_root, eligible_relays, shares)` tuple was already
    /// verified across any BFT round (`[S3-02]`, `[C-01]`, `[C-02]`, `[MD-16]`, `[DM-B3]`,
    /// `DA-P3-1`, `DA-C3 F-08`).
    pub(super) fn verify_seal_shares_cached(
        &mut self,
        sealing_epoch: EpochId,
        _seal_id: Hash32,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
        max_silence: u64,
    ) -> io::Result<VerifiedSeal> {
        let prev_q8 = self.canonical_prev_difficulty_q8();
        let expected_prev_root = self.expected_zk_prev_state_root();
        let expected_tx_batch_root = self.expected_zk_tx_batch_root();
        let zk_proofs =
            self.epoch_zk_batch_proofs(sealing_epoch, &self.consensus.active_epoch_seed);
        let eligible_relays = self.eligible_edge_relays_for_epoch(sealing_epoch);
        // [DA-C3 F-08]: Bind the cache key to `active_epoch_seed`, exact `Option` discriminants
        // for `prev_q8`, `expected_prev_state_root`, & `expected_tx_batch_root`, `eligible_relays`,
        // `zk_proofs`, AND the full canonical wire serialization of every `(sh, val_pk, rew_pk)` so
        // mutated share fields or key schemes can NEVER collide with a cached entry!
        let mut id_bytes = Vec::with_capacity(shares.len() * 256 + zk_proofs.len() * 32 + 160);
        id_bytes.extend_from_slice(&sealing_epoch.0.to_le_bytes());
        id_bytes.extend_from_slice(self.consensus.active_epoch_seed.as_bytes());
        id_bytes.extend_from_slice(&max_silence.to_le_bytes());
        match prev_q8 {
            Some(q8) => {
                id_bytes.push(1);
                id_bytes.extend_from_slice(&q8.to_le_bytes());
            }
            None => id_bytes.push(0),
        }
        match expected_prev_root {
            Some(root) => {
                id_bytes.push(1);
                id_bytes.extend_from_slice(root.as_bytes());
            }
            None => id_bytes.push(0),
        }
        match expected_tx_batch_root {
            Some(root) => {
                id_bytes.push(1);
                id_bytes.extend_from_slice(root.as_bytes());
            }
            None => id_bytes.push(0),
        }
        match &eligible_relays {
            Some(relays) => {
                id_bytes.push(1);
                id_bytes.extend_from_slice(&(relays.len() as u64).to_le_bytes());
                for addr in relays {
                    id_bytes.extend_from_slice(addr.as_bytes());
                }
            }
            None => id_bytes.push(0),
        }
        id_bytes.extend_from_slice(&(zk_proofs.len() as u64).to_le_bytes());
        for bp in &zk_proofs {
            id_bytes.extend_from_slice(bp.transcript_digest().as_bytes());
        }
        id_bytes.extend_from_slice(&(shares.len() as u64).to_le_bytes());
        for (sh, val_pk, rew_pk) in shares {
            let encoded = P2pMessage::GossipShare {
                share: sh.clone(),
                author_pubkey: *val_pk,
                reward_pubkey: *rew_pk,
            }
            .encode();
            id_bytes.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
            id_bytes.extend_from_slice(&encoded);
        }
        let shares_digest = domain_hash("XCR.SEAL.SHARES_CACHE_KEY.V1", &[&id_bytes]);
        // [DM-B3] / [MD-16]: Key cache by `(sealing_epoch, Hash32::ZERO, shares_digest)` so
        // identical share sets proposed across multiple BFT rounds/timestamps hit in `O(1)`!
        let cache_key = (sealing_epoch, Hash32::ZERO, shares_digest);
        if let Some(hit) = self.consensus.verified_seal_cache.get(&cache_key) {
            return Ok(VerifiedSeal {
                dag: hit.dag.clone(),
                directory: hit.directory.clone(),
                reward_pks: hit.reward_pks.clone(),
            });
        }

        let has_zk_share = shares
            .iter()
            .any(|(sh, _, _)| matches!(sh.work, WorkProof::RecursiveZkState { .. }));
        let has_edge_relay = shares
            .iter()
            .any(|(sh, _, _)| matches!(sh.work, WorkProof::EdgeRelay { .. }));
        if !has_zk_share
            && !has_edge_relay
            && zk_proofs.is_empty()
            && sealing_epoch == self.consensus.active_epoch
            && !shares.is_empty()
            && shares.len() <= self.consensus.share_dag.shares().len()
            && self.consensus.share_dag.epoch == sealing_epoch
            && self.consensus.share_dag.epoch_seed == self.consensus.active_epoch_seed
        {
            let r_sealing = self.config.rules.rules_at(sealing_epoch);
            let max_k = max_silence.min(64);
            let base_q8 = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
                r_sealing,
                prev_q8,
                &self.consensus.last_seal_shares,
            );
            let effective_q8 = xcr_epoch_kernel::epoch::derive_decayed_difficulty_bounded_q8(
                r_sealing,
                prev_q8,
                &self.consensus.last_seal_shares,
                max_k,
            );
            if self.consensus.share_dag.weight_base_q8 == base_q8
                && self.consensus.share_dag.min_difficulty_q8 == effective_q8
            {
                let dag_by_id: HashMap<Hash32, &ComputeShare> = self
                    .consensus
                    .share_dag
                    .shares()
                    .iter()
                    .map(|s| (s.id, s))
                    .collect();
                let mut seen_ids = BTreeSet::new();
                let mut all_match_dag = true;
                let mut all_cached_subset = true;
                let mut keys_named: BTreeMap<Address, PublicKey> = BTreeMap::new();
                let mut directory = Vec::with_capacity(shares.len());
                let mut voting_authors = BTreeSet::new();
                let mut reward_pks = BTreeMap::new();
                for (sh, val_pk, rew_pk) in shares {
                    if !seen_ids.insert(sh.id)
                        || sh.epoch != sealing_epoch
                        || val_pk.to_address() != sh.author
                        || !xcr_epoch_kernel::epoch::share_reward_key_allowed(
                            r_sealing, sh, val_pk, rew_pk,
                        )
                        || keys_named
                            .insert(sh.author, *rew_pk)
                            .is_some_and(|prev| prev != *rew_pk)
                    {
                        all_match_dag = false;
                        all_cached_subset = false;
                        break;
                    }
                    let in_dag = dag_by_id.get(&sh.id).is_some_and(|&dag_sh| dag_sh == sh);
                    let in_cache = self
                        .consensus
                        .verified_shares_cache
                        .get(&sh.id)
                        .is_some_and(|entry| {
                            entry.epoch == sealing_epoch
                                && entry.epoch_seed == self.consensus.active_epoch_seed
                                && entry.share == *sh
                                && entry.author_pubkey == *val_pk
                                && entry.reward_pubkey == *rew_pk
                                && entry.difficulty_q8 == effective_q8
                                && entry.weight_base_q8 == base_q8
                        });
                    if !in_dag {
                        all_match_dag = false;
                    }
                    if !in_dag && !in_cache {
                        all_cached_subset = false;
                        break;
                    }
                    if !matches!(sh.work, WorkProof::EdgeRelay { .. })
                        && voting_authors.insert(sh.author)
                    {
                        directory.push((sh.author, *val_pk, 165u16));
                    }
                    reward_pks.insert(sh.author, *rew_pk);
                }
                if all_match_dag && shares.len() == self.consensus.share_dag.shares().len() {
                    directory.sort_by_key(|(addr, _, _)| *addr);
                    let verified = VerifiedSeal {
                        dag: self.consensus.share_dag.clone(),
                        directory,
                        reward_pks,
                    };
                    if self.consensus.verified_seal_cache.len() >= MAX_VERIFIED_SEAL_CACHE
                        && let Some(oldest) =
                            self.consensus.verified_seal_cache.keys().next().cloned()
                    {
                        self.consensus.verified_seal_cache.remove(&oldest);
                    }
                    self.consensus.verified_seal_cache.insert(
                        cache_key,
                        VerifiedSeal {
                            dag: verified.dag.clone(),
                            directory: verified.directory.clone(),
                            reward_pks: verified.reward_pks.clone(),
                        },
                    );
                    return Ok(verified);
                }
                // Strict subset (`shares.len() < share_dag.shares().len()`): every share verified
                // against `share_dag` / `verified_shares_cache`; construct the exact subset
                // `EpochShareDag` via `verify_seal_shares_with_zk_proofs_bound` so `payout_root`
                // and `next_committee` strictly reflect ONLY the proposed subset, and cache the
                // verified result under `(sealing_epoch, Hash32::ZERO, shares_digest)` across rounds.
                let _ = all_cached_subset;
            }
        }

        let verified = xcr_epoch_kernel::verify_seal_shares_with_zk_proofs_pinned_and_eligible_relays(
            &self.config.rules,
            sealing_epoch,
            &self.consensus.active_epoch_seed,
            prev_q8,
            expected_prev_root,
            expected_tx_batch_root.as_ref(),
            &self.consensus.last_seal_shares,
            shares,
            max_silence,
            &zk_proofs,
            eligible_relays.as_ref(),
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        for (sh, val_pk, rew_pk) in shares {
            self.record_verified_share(
                sealing_epoch,
                self.consensus.active_epoch_seed,
                sh,
                *val_pk,
                *rew_pk,
                verified.dag.min_difficulty_q8,
                verified.dag.weight_base_q8,
            );
        }
        if self.consensus.verified_seal_cache.len() >= MAX_VERIFIED_SEAL_CACHE
            && let Some(oldest) = self.consensus.verified_seal_cache.keys().next().cloned()
        {
            self.consensus.verified_seal_cache.remove(&oldest);
        }
        self.consensus.verified_seal_cache.insert(
            cache_key,
            VerifiedSeal {
                dag: verified.dag.clone(),
                directory: verified.directory.clone(),
                reward_pks: verified.reward_pks.clone(),
            },
        );
        Ok(verified)
    }

    /// Routes a committee consensus message strictly to active committee sessions, falling back to
    /// bounded eager mesh only when committee connectivity is below supermajority (`C-2`).
    pub(super) fn broadcast_to_committee(&mut self, exclude: Option<SocketAddr>, msg: &P2pMessage) {
        let targets = self.committee_or_mesh_targets(exclude);
        broadcast_encrypted_to_targets(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            &targets,
            msg,
        );
    }

    /// Records `addr` in `self.peers.peers_seen` under a strict `MAX_PEERS_SEEN` cap (`H-4`).
    pub(super) fn record_peer_seen(&mut self, addr: Address, now: Instant) {
        const MAX_PEERS_SEEN: usize = 16_384;
        if !self.peers.peers_seen.contains_key(&addr)
            && self.peers.peers_seen.len() >= MAX_PEERS_SEEN
        {
            self.peers
                .peers_seen
                .retain(|_, t| now.saturating_duration_since(*t) < PEER_SEEN_WINDOW);
            if self.peers.peers_seen.len() >= MAX_PEERS_SEEN
                && let Some(oldest) = self
                    .peers
                    .peers_seen
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(&k, _)| k)
            {
                self.peers.peers_seen.remove(&oldest);
            }
        }
        self.peers.peers_seen.insert(addr, now);
    }

    /// Pushes a vote onto `self.settlement.vote_queue` under a strict `MAX_VOTE_QUEUE` bound (`H-4`).
    pub(super) fn push_vote_queue(&mut self, vote: QueuedVote, now: Instant) -> bool {
        const MAX_VOTE_QUEUE: usize = 4_096;
        if self.settlement.vote_queue.len() >= MAX_VOTE_QUEUE {
            return false;
        }
        self.settlement.vote_queue.push(vote);
        self.settlement.vote_queue_since.get_or_insert(now);
        true
    }

    /// Re-evaluates `pay_to.policy` and `pay_to.pub` against `self.durability.ledger` for
    /// `self.consensus.active_epoch` whenever this epoch has not yet committed a local share.
    pub(super) fn refresh_reward_pubkey(&mut self) -> bool {
        if self.consensus.has_mined_current_epoch
            || self
                .consensus
                .share_meta
                .contains_key(&self.identity.local_address)
        {
            return false;
        }
        let resolved = match resolve_epoch_reward_pubkey_pinned(
            &self.config.cfg.data_dir,
            self.consensus.active_epoch,
            &self.durability.ledger,
            &self.identity.fallback_node_pubkey,
            &mut self.identity.pinned_reward_policy,
        ) {
            Ok(pk) => pk,
            Err(e) => {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "SECURITY",
                    &format!(
                        "refusing reward target reload (keeping last verified reward key): {e}"
                    ),
                );
                return false;
            }
        };
        if resolved != self.identity.local_reward_pk {
            self.identity.local_reward_pk = resolved;
            true
        } else {
            false
        }
    }

    pub(super) fn fast_pay_min_fee_bits(&self) -> u128 {
        let r = self.config.rules.rules_at(self.consensus.active_epoch);
        if r.elastic_fee_rooms {
            self.settlement.fee_rooms.fast_pay.base_fee().bits()
        } else {
            r.min_base_fee_bits
        }
    }

    pub(super) fn contract_min_fee_bits(&self) -> u128 {
        let r = self.config.rules.rules_at(self.consensus.active_epoch);
        if r.elastic_fee_rooms {
            self.settlement.fee_rooms.contract_seal.base_fee().bits()
        } else {
            r.min_base_fee_bits
        }
    }

    pub(super) fn pool_room_min_fee_bits(&self) -> u128 {
        let r = self.config.rules.rules_at(self.consensus.active_epoch);
        if r.elastic_fee_rooms {
            self.settlement.fee_rooms.shielded_pool.base_fee().bits()
        } else {
            r.min_base_fee_bits
        }
    }

    /// Local proposed `seal_time_unix` kept strictly monotonic above `consensus_clock.current_mtp_unix`
    /// (`>= current_mtp_unix + 1`, `SR-21`), committee-median aligned (`CLAIM-SAFE-10b`), and
    /// Dead-Man prolonged-blackout recovery aware (`DA-P3-2`, `CR-03`) via
    /// [`xcr_epoch_kernel::seal::propose_seal_time_with_median_and_blackout_recovery`].
    pub(super) fn next_proposed_seal_time(&self) -> u64 {
        let cap = self
            .seal_time_cap_epoch()
            .map(seal_agreement::epoch_interval_ms);
        let prev_cert_mtp_unix = self
            .config
            .rules
            .rules_at(self.consensus.active_epoch)
            .median_seal_clock
            .then_some(self.consensus.seal.prev_cert_mtp_unix)
            .flatten();
        let now = current_unix_secs();
        let effective_now = if self.consensus.consensus_clock.current_mtp_unix > 0 {
            let mtp_floor = self
                .consensus
                .consensus_clock
                .current_mtp_unix
                .saturating_add(1);
            if self.config.cfg.epoch_interval >= Duration::from_secs(1)
                || mtp_floor
                    <= now.saturating_add(xcr_epoch_kernel::seal::SEAL_TIME_MAX_AHEAD_SECS / 2)
            {
                now.max(mtp_floor)
            } else {
                now.max(self.consensus.consensus_clock.current_mtp_unix)
            }
        } else {
            now
        };
        xcr_epoch_kernel::seal::propose_seal_time_with_median_and_blackout_recovery(
            effective_now,
            self.consensus.seal.last_seal_time_unix,
            prev_cert_mtp_unix,
            cap,
        )
    }
}

impl Drop for NodeState {
    fn drop(&mut self) {
        self.consensus.btc_poll_stop.store(true, Ordering::Relaxed);
        if self.peers.telemetry_published {
            local_telemetry::clear_local_node_telemetry(self.config.cfg.network);
        }
        if self.peers.admin_endpoint.is_some() {
            let _ = fs::remove_file(self.config.cfg.data_dir.join(ADMIN_PORT_FILE));
        }
    }
}

/// Whether the event loop keeps going after a step.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Flow {
    Continue,
    Stop,
    UpgradeRestart(PathBuf),
    MainnetCutover,
}

include!("mesh_node/mesh_component_lines.rs");

#[cfg(test)]
mod chaos_remediation_tests;
#[cfg(test)]
mod edge_case_seal_order_tests;
#[cfg(test)]
mod edge_case_snapshot_tests;
#[cfg(test)]
mod epoch_state_tests;
#[cfg(test)]
mod fb4_node_remediation_tests;
#[cfg(test)]
mod fc3_audit_remediation_tests;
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
mod rb3_node_remediation_tests;
#[cfg(test)]
mod reward_binding_tests;
#[cfg(test)]
mod scale_and_hardening_tests;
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
mod w2d_remediation_tests;
#[cfg(test)]
mod wave_d2a_hardening_tests;
#[cfg(test)]
mod work_credit_tests;
