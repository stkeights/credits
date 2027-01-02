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

//! Deep Module 2: [`PeerFabric`] — owns all P2P sockets, Noise/HandshakeV3/HandshakeV4 sessions,
//! Kademlia DHT, gossip outbox, NAT/relay traversal, sync client state, rate limiters, and the
//! typed [`RpcReplyTarget`] channel replacing boolean `handling_admin_socket` dispatch.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use xcr_crypto::InitiatorHandshake;
use xcr_p2p::{
    DatagramEndpoint, HolePunchPlan, InboundHandshakes, KademliaRoutingTable, LanRendezvousBeacon,
    NatDetector, NodeRpcResponse, P2pMessage,
};
use xcr_primitives::{Address, EpochId, Hash32};

use super::alt_transports::AltTransportManager;
use super::anchors::AnchorSet;
use super::client_rpc::send_rpc_reply_limited;
use super::dandelion_relay;
use super::gossip_outbox::GossipOutbox;
use super::peers::{
    CachedV4ResponderAuth, EstablishedPeer, PeerAdmissionTable, PendingHandshakeV4,
};
use super::rate_limits::{P2pRequestBudget, RpcRateLimiter};
use super::state_sync_client::InFlightWanSync;

/// Typed reply routing target for an active RPC dispatch (eliminating the fragile boolean
/// `handling_admin_socket` flag, Phase-3 Deep Module 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RpcReplyTarget {
    /// Arrived on the dedicated loopback-only `admin_endpoint` socket.
    AdminSocket,
    /// Arrived from an authenticated peer over the primary P2P mesh.
    #[allow(dead_code)]
    AuthenticatedPeer,
    /// Arrived as an unauthenticated UDP client RPC datagram on the primary `endpoint`.
    UnauthenticatedUdp,
}

/// Deep Module owning all networking, peer sessions, discovery, gossip, relay, sync, and RPC
/// transport state for a running mesh node.
pub(super) struct PeerFabric {
    pub(super) actual_bind: SocketAddr,
    /// Dedicated loopback-only UDP socket bound automatically whenever `endpoint` binds a
    /// wildcard (`0.0.0.0` / `[::]`) or non-loopback address (`NODE-H1`).
    pub(super) admin_endpoint: Option<DatagramEndpoint>,
    /// Socket address carrying privileged admin RPCs (`admin_endpoint` when present, else
    /// `actual_bind`).
    #[allow(dead_code)]
    pub(super) admin_bind: SocketAddr,
    /// RAII lifecycle guard owning `admin.cookie`, `bound_port.txt`, and `port-<port>.cookie`.
    pub(super) admin_cookie_guard: xcr_secrets::AdminCookieGuard,
    /// Active typed RPC ingress/reply channel.
    pub(super) active_rpc_target: RpcReplyTarget,
    /// Recent loopback client sockets that sent requests on `self.admin_endpoint`, so async RPC
    /// replies (`FastPayReceipt`, `ContractOp` receipts) route back out the admin socket.
    pub(super) admin_rpc_clients: BTreeMap<SocketAddr, Instant>,
    pub(super) alt_transports: AltTransportManager,
    pub(super) endpoint: DatagramEndpoint,
    pub(super) sessions: BTreeMap<SocketAddr, EstablishedPeer>,
    pub(super) inbound_handshakes: InboundHandshakes,
    pub(super) pending_handshakes: BTreeMap<SocketAddr, (InitiatorHandshake, Instant)>,
    /// Outbound agile Handshake V4 (`SLH-DSA-256s` / `ML-KEM-1024` / `ML-KEM-768`) handshakes in
    /// flight (`Item 10`, `RB3-MED-02`).
    pub(super) pending_handshakes_v4: BTreeMap<SocketAddr, PendingHandshakeV4>,
    /// Bounded cache (`<= MAX_V4_RESPONDER_AUTH_CACHE`) of recently emitted V4 Flight-4
    /// `ResponderAuth` payloads keyed by canonical peer socket so duplicate Flight-3
    /// retransmissions under packet loss recover in `O(1)` without re-signing or 600s blacklists
    /// (`C3`).
    pub(super) v4_responder_auth_cache: BTreeMap<SocketAddr, CachedV4ResponderAuth>,
    /// Verified committee/validator address bound to an established Handshake V4 session whose
    /// transport identity uses an agile post-lattice key (`SLH-DSA-256s` / `HybridMlDsa87`,
    /// `RB3-MED-02`), preserving committee eviction protection and priority queueing.
    pub(super) v4_validator_addrs: BTreeMap<SocketAddr, Address>,
    /// Suppressed alternate sockets (`alt_sock -> (peer_id, suppressed_at)`) for peers already
    /// holding a healthy greeted session on another socket, stopping NAT/relay ping-pong
    /// handshake storms while permitting immediate IP migration once disconnected (`C3`).
    pub(super) peer_alt_sockets: BTreeMap<SocketAddr, (Address, Instant)>,
    /// Cryptographically verified V4 dual-key validator bindings
    /// (`(static_x25519, agile_addr) -> consensus_validator_addr`) learned from validator-signed
    /// `PeerEndpointRecord`s (`C3`).
    pub(super) verified_v4_bindings: BTreeMap<([u8; 32], Address), Address>,
    pub(super) handshake_counter: u64,
    pub(super) peer_admission: PeerAdmissionTable,
    pub(super) peers_seen: BTreeMap<Address, Instant>,
    pub(super) dht: KademliaRoutingTable,
    pub(super) kademlia_driver: xcr_p2p::KademliaQueryDriver,
    pub(super) endpoint_store: xcr_p2p::PeerEndpointStore,
    pub(super) endpoint_publish_seq: u64,
    pub(super) last_endpoint_publish: Option<Instant>,
    pub(super) last_kademlia_prune: Option<Instant>,
    pub(super) kademlia_bucket_refreshed: [Option<Instant>; 256],
    pub(super) last_committee_lookup: Instant,
    pub(super) hole_punch_relay: xcr_p2p::HolePunchRelay,
    pub(super) nat_detector: NatDetector,
    pub(super) lan_beacon: Option<LanRendezvousBeacon>,
    pub(super) dial_cursor: usize,
    pub(super) dial_failures: BTreeMap<SocketAddr, (u32, Instant)>,
    pub(super) cookie_requested_at: BTreeMap<SocketAddr, Instant>,
    /// Bounded queue (`<= 64` entries) of outbound hop-2+ Kademlia RPCs waiting for an on-demand
    /// handshake/Hello with `target_addr` to finish (`S4-13`).
    pub(super) pending_dial_rpcs: VecDeque<(SocketAddr, P2pMessage, Instant)>,
    pub(super) eclipse_pool: xcr_p2p::EclipseSafeCandidatePool,
    pub(super) hello_backoff: BTreeMap<SocketAddr, Instant>,
    pub(super) saved_peers: Vec<SocketAddr>,
    pub(super) anchors: AnchorSet,
    pub(super) known_targets: BTreeSet<SocketAddr>,
    pub(super) rehandshake_at: BTreeMap<SocketAddr, Instant>,
    pub(super) bundle_sent_to: BTreeSet<SocketAddr>,
    pub(super) gossip_outbox: GossipOutbox,
    pub(super) sketch_tracker: xcr_p2p::GossipSketchTracker,
    pub(super) inbound_sketch_limits: BTreeMap<SocketAddr, (Instant, u32)>,
    pub(super) private_relay: dandelion_relay::PrivateRelay,
    pub(super) pending_hole_punch_plans: BTreeMap<SocketAddr, (HolePunchPlan, Instant)>,
    pub(super) hole_punch_rendezvous_limits: BTreeMap<SocketAddr, (Instant, u32)>,
    pub(super) rpc_rate_limiter: RpcRateLimiter,
    pub(super) p2p_request_budget: P2pRequestBudget,
    pub(super) last_peer_gossip: Instant,
    pub(super) last_peer_sweep: Instant,
    pub(super) last_rekey_sweep: Instant,
    pub(super) last_anti_entropy: Instant,
    pub(super) last_maintenance: Instant,
    pub(super) last_peer_discovery_refresh: Option<Instant>,
    pub(super) peer_discovery_rx: Option<mpsc::Receiver<Vec<SocketAddr>>>,
    pub(super) peer_discovery_in_flight: Arc<AtomicBool>,
    pub(super) last_upgrade_warning: Option<Instant>,
    pub(super) release_announce_limits: BTreeMap<SocketAddr, (Instant, u32)>,
    pub(super) da_sample_limits: BTreeMap<SocketAddr, (Instant, u32)>,
    pub(super) wan_sync: InFlightWanSync,
    pub(super) awaiting_initial_sync: bool,
    /// Distinct peers that have reported `active_epoch <= self.consensus.active_epoch` (e.g., via
    /// `SyncRefused::NotNewer`) during startup so `awaiting_initial_sync` clears immediately once
    /// `>= 3` distinct peers (or `>= 2/3` of connected committee weight) confirm we are at tip.
    pub(super) initial_sync_not_newer_peers: BTreeSet<SocketAddr>,
    pub(super) failed_sync_peers: BTreeMap<SocketAddr, Instant>,
    /// Rotating peer selection cursor for dead-peer rotation in `reconcile_and_retry` (`Item 12`).
    pub(super) reconcile_peer_cursor: usize,
    /// Multi-hop FastPay dedup table (`tx_id -> forwarded_at`, strictly deduplicated by `tx.id`).
    pub(super) forwarded_vote_requests: BTreeMap<Hash32, Instant>,
    /// Multi-hop FastPay return routes (`relay_req_id -> (origin_peer, origin_req_id, created_at)`).
    pub(super) relayed_vote_origins: BTreeMap<u64, (SocketAddr, u64, Instant)>,
    pub(super) genesis_proof_served: BTreeMap<SocketAddr, Instant>,
    pub(super) genesis_proof_asked: (Instant, usize),
    /// Bounded in-flight outbound `GetRecursiveCheckpoint` requests keyed by `(peer_socket,
    /// from_epoch)` with 30 s TTL (`RC-CORE-2-01`) so unsolicited or replayed `RecursiveCheckpoint`
    /// replies are rejected in `O(1)` before any STARK verification!
    pub(super) pending_recursive_checkpoint_reqs: BTreeMap<(SocketAddr, u64), Instant>,
    /// Rotating peer cursor for `GetRecursiveCheckpoint` queries across greeted sessions
    /// (`RC-CORE-2-01`).
    pub(super) recursive_checkpoint_peer_cursor: usize,
    /// Read-only monotonic flow accumulator and byte-rate state for local node telemetry.
    pub(super) telemetry_flow: super::local_telemetry::LocalFlowTracker,
    /// Timestamp of the last published [`super::local_telemetry::LocalNodeTelemetrySnapshot`].
    pub(super) last_telemetry_publish: Option<Instant>,
    /// Whether this node instance has published a telemetry snapshot into the process registry.
    pub(super) telemetry_published: bool,
}

impl PeerFabric {
    /// Returns `true` strictly when the active RPC request arrived from a loopback peer on a
    /// loopback-bound UDP socket (`RpcReplyTarget::AdminSocket` on `admin_endpoint`, or
    /// loopback-bound primary `endpoint`).
    pub(super) fn admin_received_on_loopback(&self, src: SocketAddr) -> bool {
        match self.active_rpc_target {
            RpcReplyTarget::AdminSocket => self
                .admin_endpoint
                .as_ref()
                .is_some_and(|ep| ep.admin_received_on_loopback(src)),
            RpcReplyTarget::AuthenticatedPeer | RpcReplyTarget::UnauthenticatedUdp => {
                self.endpoint.admin_received_on_loopback(src)
            }
        }
    }

    /// Notes an active loopback admin client so asynchronous receipts route back out
    /// `admin_endpoint`.
    pub(super) fn note_admin_client_if_active(&mut self, src: SocketAddr, now: Instant) {
        if self.active_rpc_target == RpcReplyTarget::AdminSocket {
            self.admin_rpc_clients
                .retain(|_, seen| now.saturating_duration_since(*seen) < Duration::from_secs(120));
            if self.admin_rpc_clients.len() < 1_024 {
                self.admin_rpc_clients.insert(src, now);
            }
        }
    }

    /// Verifies a return-routability cookie on the socket matching `self.active_rpc_target`.
    pub(super) fn verify_rpc_cookie(&mut self, src: SocketAddr, cookie: &[u8; 8]) -> bool {
        match self.active_rpc_target {
            RpcReplyTarget::AdminSocket => {
                if let Some(admin_ep) = self.admin_endpoint.as_mut() {
                    let ok = admin_ep.verify_cookie(src, cookie);
                    if ok {
                        admin_ep.note_rpc_cookie_verified(src);
                    }
                    ok
                } else {
                    false
                }
            }
            RpcReplyTarget::AuthenticatedPeer | RpcReplyTarget::UnauthenticatedUdp => {
                let ok = self.endpoint.verify_cookie(src, cookie);
                if ok {
                    self.endpoint.note_rpc_cookie_verified(src);
                }
                ok
            }
        }
    }

    /// Computes a return-routability cookie on the socket matching `self.active_rpc_target`.
    pub(super) fn rpc_cookie_for(&self, src: SocketAddr) -> [u8; 8] {
        match self.active_rpc_target {
            RpcReplyTarget::AdminSocket => self
                .admin_endpoint
                .as_ref()
                .map_or_else(|| self.endpoint.cookie_for(src), |ep| ep.cookie_for(src)),
            RpcReplyTarget::AuthenticatedPeer | RpcReplyTarget::UnauthenticatedUdp => {
                self.endpoint.cookie_for(src)
            }
        }
    }

    /// Synchronizes consensus epoch freshness across [`xcr_p2p::PeerEndpointStore`] and
    /// [`xcr_p2p::KademliaQueryDriver`] (`RB2-M03`), pruning stale peer endpoint records.
    pub(super) fn sync_kademlia_epoch(&mut self, epoch: EpochId) {
        if self.endpoint_store.current_epoch() != Some(epoch) {
            self.endpoint_store.set_current_epoch(epoch);
        }
        if self.kademlia_driver.current_epoch() != Some(epoch) {
            self.kademlia_driver.set_current_epoch(epoch);
        }
    }

    /// Sends a budgeted RPC response back over `admin_endpoint` when `active_rpc_target ==
    /// RpcReplyTarget::AdminSocket` (or `peer` is a tracked admin client), otherwise over the
    /// primary `endpoint`.
    pub(super) fn send_rpc_reply_budgeted(
        &mut self,
        peer: SocketAddr,
        response: &NodeRpcResponse,
    ) -> io::Result<u64> {
        let use_admin = self.active_rpc_target == RpcReplyTarget::AdminSocket
            || self.admin_rpc_clients.contains_key(&peer);
        if use_admin && let Some(admin_ep) = self.admin_endpoint.as_mut() {
            return send_rpc_reply_limited(admin_ep, &mut self.rpc_rate_limiter, peer, response);
        }
        send_rpc_reply_limited(
            &mut self.endpoint,
            &mut self.rpc_rate_limiter,
            peer,
            response,
        )
    }
}
