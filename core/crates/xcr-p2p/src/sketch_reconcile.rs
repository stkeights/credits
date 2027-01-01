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

//! Salted 64-bit short-ID set-sketch reconciliation for PoNC share and contract-operation gossip
//! (`IFR-20`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Frozen pure per-link salted SipHash-2-4 short-ID derivation and
//!   sketch reconciliation logic live in `xcr_wire_protocol::discovery_wire` and are re-exported
//!   and delegated here.
//!
//! Each node pushes newly admitted shares and contract operations immediately to up to
//! [`EAGER_GOSSIP_FANOUT`] (`3`) eager peers for low-latency propagation, while reconciling with
//! all remaining lazy peers via compact per-link salted SipHash-2-4 `64-bit` short-ID sketches
//! every [`GOSSIP_SKETCH_INTERVAL`] (`250 ms`). Because link keys are derived symmetrically from
//! both peer addresses, the active epoch, and a per-sketch `salt_nonce`, every peer link uses
//! independent unpredictable SipHash keys so no external party can precompute cross-link short-ID
//! collisions.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_primitives::{Address, EpochId, Hash32};
use xcr_wire_protocol::discovery_wire::{derive_sketch_rotation_seed, fingerprint_sketch_ids};
use xcr_wire_protocol::p2p::{
    GOSSIP_SKETCH_KIND_CONTRACT_OPS, GOSSIP_SKETCH_KIND_SHARES, MAX_GOSSIP_SKETCH_IDS, P2pMessage,
};

pub use xcr_wire_protocol::discovery_wire::{
    EAGER_GOSSIP_FANOUT, build_sketch, compute_short_id, derive_link_sketch_keys,
    diff_incoming_sketch, resolve_requested_short_ids, siphash24,
};

/// Cadence (`250 ms`) at which batched 64-bit short-ID sketches are reconciled across lazy peers.
pub const GOSSIP_SKETCH_INTERVAL: Duration = Duration::from_millis(250);

/// Maximum lazy peers contacted per [`GOSSIP_SKETCH_INTERVAL`] (`250 ms`) reconciliation tick
/// (`S4-11`), replacing simultaneous `2,045`-peer fanout bursts with a smooth rotating window.
pub const MAX_LAZY_SKETCH_PEERS_PER_TICK: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerSentSnapshot {
    epoch: EpochId,
    share_count: usize,
    op_count: usize,
    acked_shares_fp: Option<u64>,
    acked_ops_fp: Option<u64>,
    inflight_shares_fp: u64,
    inflight_ops_fp: u64,
    /// Monotonically rotating page cursor across `0..share_total_windows` (`HI-19`): never reset
    /// to `0` on continuous arrivals within an epoch so tail pages (`index >= 256`) never starve.
    next_share_page: usize,
    /// Monotonically rotating page cursor across `0..op_total_windows` (`HI-19`).
    next_op_page: usize,
    /// Number of pages covered for the current unchanged `inflight_shares_fp`.
    share_pages_covered: usize,
    /// Number of pages covered for the current unchanged `inflight_ops_fp`.
    op_pages_covered: usize,
}

/// Per-node tracker partitioning peers into eager full-push neighbors (`<= 3`) and lazy sketch
/// neighbors, suppressing redundant steady-state sketches on idle links while batching up to `256`
/// 64-bit short IDs every `250 ms` across a rotating window of at most
/// [`MAX_LAZY_SKETCH_PEERS_PER_TICK`] (`16`) lazy peers (`IFR-20`, `S4-11`).
#[derive(Clone, Debug)]
pub struct GossipSketchTracker {
    rotation_seed: u64,
    last_sketch_at: Instant,
    next_salt_nonce: u64,
    shares_dirty: bool,
    ops_dirty: bool,
    /// Rotating window offsets across `share_ids` and `contract_op_ids` when either exceeds
    /// [`MAX_GOSSIP_SKETCH_IDS`], advancing ONLY while an unconverged peer still differs from the
    /// full-set homomorphic fingerprint (`M-4`, `S4-11`).
    share_cursor: usize,
    op_cursor: usize,
    /// Rotating round-robin cursor across `lazy_socks` enforcing [`MAX_LAZY_SKETCH_PEERS_PER_TICK`].
    lazy_peer_cursor: usize,
    peer_sent: BTreeMap<SocketAddr, PeerSentSnapshot>,
}

impl Default for GossipSketchTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl GossipSketchTracker {
    /// Creates a tracker with rotation offset `0` starting at [`Instant::now`].
    pub fn new() -> Self {
        Self {
            rotation_seed: 0,
            last_sketch_at: Instant::now(),
            next_salt_nonce: 1,
            shares_dirty: false,
            ops_dirty: false,
            share_cursor: 0,
            op_cursor: 0,
            lazy_peer_cursor: 0,
            peer_sent: BTreeMap::new(),
        }
    }

    /// Creates a tracker deterministically rotated for `local_peer` so distinct nodes in a mesh
    /// select diverse eager push neighborhoods.
    pub fn for_node(local_peer: &Address) -> Self {
        Self::for_node_at(local_peer, Instant::now())
    }

    /// Creates a tracker deterministically rotated for `local_peer` with explicit start `now`.
    pub fn for_node_at(local_peer: &Address, now: Instant) -> Self {
        let (rotation_seed, initial_nonce) = derive_sketch_rotation_seed(local_peer);
        Self {
            rotation_seed,
            last_sketch_at: now,
            next_salt_nonce: initial_nonce,
            shares_dirty: false,
            ops_dirty: false,
            share_cursor: 0,
            op_cursor: 0,
            lazy_peer_cursor: 0,
            peer_sent: BTreeMap::new(),
        }
    }

    /// Marks the local PoNC share set as having new or upgraded items awaiting lazy sketch flush.
    #[inline]
    pub fn mark_shares_dirty(&mut self) {
        self.shares_dirty = true;
    }

    /// Marks the local held contract-operation set as having new items awaiting lazy sketch flush.
    #[inline]
    pub fn mark_ops_dirty(&mut self) {
        self.ops_dirty = true;
    }

    /// Whether at least [`GOSSIP_SKETCH_INTERVAL`] (`250 ms`) has elapsed since the last sketch
    /// pass.
    #[inline]
    pub fn is_due(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_sketch_at) >= GOSSIP_SKETCH_INTERVAL
    }

    /// Allocates the next monotonic 64-bit `salt_nonce`.
    #[inline]
    pub fn alloc_salt_nonce(&mut self) -> u64 {
        let n = self.next_salt_nonce;
        self.next_salt_nonce = self.next_salt_nonce.wrapping_add(1);
        n
    }

    /// Returns the last `(epoch, share_count, op_count)` recorded for `peer`, if any.
    pub fn last_sent_counts(&self, peer: &SocketAddr) -> Option<(EpochId, usize, usize)> {
        self.peer_sent
            .get(peer)
            .map(|s| (s.epoch, s.share_count, s.op_count))
    }

    /// Partitions `peers` (sorted & deduplicated, excluding `exclude`) into
    /// `(eager_peers, lazy_peers)`.
    ///
    /// Anchoring the rotation offset to the full sorted peer set (before skipping `exclude`)
    /// ensures that every peer outside `eager_peers` (and `!= exclude`) is consistently included
    /// in the lazy sketch set on the `250 ms` reconciliation tick.
    pub fn partition_peers(
        &self,
        peers: &[SocketAddr],
        exclude: Option<SocketAddr>,
    ) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
        if peers.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let mut sorted = peers.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let start = (self.rotation_seed as usize) % sorted.len();
        let mut eager = Vec::with_capacity(EAGER_GOSSIP_FANOUT.min(sorted.len()));
        let mut lazy = Vec::new();
        for offset in 0..sorted.len() {
            let addr = sorted[(start + offset) % sorted.len()];
            if Some(addr) == exclude {
                continue;
            }
            if eager.len() < EAGER_GOSSIP_FANOUT {
                eager.push(addr);
            } else {
                lazy.push(addr);
            }
        }
        (eager, lazy)
    }

    /// Emits due [`P2pMessage::GossipSketch`] frames for a rotating window of at most
    /// [`MAX_LAZY_SKETCH_PEERS_PER_TICK`] (`16`) lazy peers whose acknowledged full-set
    /// homomorphic fingerprint differs from the current active sets (`S4-11`).
    ///
    /// - Computes `shares_fp` and `ops_fp` over the **entire** local ID sets (not the rotating
    ///   256-ID slice), eliminating the `> 256`-share `134–268 Mbps` idle sketch storm.
    /// - Advances pagination windows ONLY while `set_fp != peer.acked_set_fp`, and marks a peer
    ///   converged (`acked_*_fp = Some(full_fp)`) once every `256`-ID page of that set has been
    ///   delivered to that peer.
    /// - Returns an empty vector if `< 250 ms` has elapsed since `last_sketch_at`, if `<= 3` ready
    ///   peers are connected, or if all lazy peers have converged on the current static sets.
    pub fn collect_due_sketches(
        &mut self,
        now: Instant,
        local_peer: &Address,
        epoch: EpochId,
        ready_peers: &[(SocketAddr, Address)],
        share_ids: &[Hash32],
        contract_op_ids: &[Hash32],
    ) -> Vec<(SocketAddr, P2pMessage)> {
        if !self.is_due(now) {
            return Vec::new();
        }
        self.last_sketch_at = now;
        self.shares_dirty = false;
        self.ops_dirty = false;

        let mut peer_map: BTreeMap<SocketAddr, Address> = BTreeMap::new();
        for &(sock, addr) in ready_peers {
            peer_map.insert(sock, addr);
        }
        self.peer_sent.retain(|sock, _| peer_map.contains_key(sock));
        if peer_map.len() <= EAGER_GOSSIP_FANOUT {
            return Vec::new();
        }

        let sorted_socks: Vec<SocketAddr> = peer_map.keys().copied().collect();
        let (_eager, lazy_socks) = self.partition_peers(&sorted_socks, None);
        if lazy_socks.is_empty() {
            return Vec::new();
        }

        // `S4-11`: Order-independent XOR-homomorphic fingerprints over the ENTIRE local ID sets
        // so static sets with `> 256` items never flip fingerprint across 250 ms ticks.
        let shares_fp = fingerprint_sketch_ids(epoch, share_ids);
        let ops_fp = fingerprint_sketch_ids(epoch, contract_op_ids);
        let share_total_windows = share_ids.len().div_ceil(MAX_GOSSIP_SKETCH_IDS);
        let op_total_windows = contract_op_ids.len().div_ceil(MAX_GOSSIP_SKETCH_IDS);

        let lazy_len = lazy_socks.len();
        let start_idx = self.lazy_peer_cursor % lazy_len;
        let mut out = Vec::new();
        let mut peers_contacted = 0usize;
        let mut last_scanned_offset = 0usize;
        let mut any_contacted = false;

        for offset in 0..lazy_len {
            if peers_contacted >= MAX_LAZY_SKETCH_PEERS_PER_TICK {
                break;
            }
            let peer_sock = lazy_socks[(start_idx + offset) % lazy_len];
            let Some(&remote_peer) = peer_map.get(&peer_sock) else {
                continue;
            };
            let prev = self.peer_sent.get(&peer_sock).copied();
            let shares_need_sync = !share_ids.is_empty()
                && prev.is_none_or(|p| {
                    p.epoch != epoch
                        || p.share_count != share_ids.len()
                        || p.acked_shares_fp != Some(shares_fp)
                });
            let ops_need_sync = !contract_op_ids.is_empty()
                && prev.is_none_or(|p| {
                    p.epoch != epoch
                        || p.op_count != contract_op_ids.len()
                        || p.acked_ops_fp != Some(ops_fp)
                });

            if !shares_need_sync && !ops_need_sync {
                continue;
            }

            let mut snap = prev.unwrap_or(PeerSentSnapshot {
                epoch,
                share_count: 0,
                op_count: 0,
                acked_shares_fp: None,
                acked_ops_fp: None,
                inflight_shares_fp: 0,
                inflight_ops_fp: 0,
                next_share_page: 0,
                next_op_page: 0,
                share_pages_covered: 0,
                op_pages_covered: 0,
            });
            if snap.epoch != epoch {
                snap.epoch = epoch;
                snap.acked_shares_fp = None;
                snap.acked_ops_fp = None;
                snap.next_share_page = 0;
                snap.next_op_page = 0;
                snap.share_pages_covered = 0;
                snap.op_pages_covered = 0;
            }

            if shares_need_sync {
                if snap.share_count != share_ids.len() || snap.inflight_shares_fp != shares_fp {
                    snap.share_count = share_ids.len();
                    snap.inflight_shares_fp = shares_fp;
                    snap.share_pages_covered = 0;
                    snap.acked_shares_fp = None;
                }
                let page_idx = snap.next_share_page % share_total_windows;
                let share_slice = Self::sketch_page(share_ids, page_idx);
                if !share_slice.is_empty() {
                    let salt_nonce = self.alloc_salt_nonce();
                    out.push((
                        peer_sock,
                        build_sketch(
                            local_peer,
                            &remote_peer,
                            GOSSIP_SKETCH_KIND_SHARES,
                            epoch,
                            salt_nonce,
                            share_slice,
                        ),
                    ));
                }
                snap.next_share_page = (page_idx + 1) % share_total_windows;
                snap.share_pages_covered = snap.share_pages_covered.saturating_add(1);
                if snap.share_pages_covered >= share_total_windows {
                    snap.acked_shares_fp = Some(shares_fp);
                }
                self.share_cursor = if share_ids.len() <= MAX_GOSSIP_SKETCH_IDS {
                    0
                } else {
                    (snap.next_share_page.saturating_mul(MAX_GOSSIP_SKETCH_IDS)) % share_ids.len()
                };
            }

            if ops_need_sync {
                if snap.op_count != contract_op_ids.len() || snap.inflight_ops_fp != ops_fp {
                    snap.op_count = contract_op_ids.len();
                    snap.inflight_ops_fp = ops_fp;
                    snap.op_pages_covered = 0;
                    snap.acked_ops_fp = None;
                }
                let page_idx = snap.next_op_page % op_total_windows;
                let op_slice = Self::sketch_page(contract_op_ids, page_idx);
                if !op_slice.is_empty() {
                    let salt_nonce = self.alloc_salt_nonce();
                    out.push((
                        peer_sock,
                        build_sketch(
                            local_peer,
                            &remote_peer,
                            GOSSIP_SKETCH_KIND_CONTRACT_OPS,
                            epoch,
                            salt_nonce,
                            op_slice,
                        ),
                    ));
                }
                snap.next_op_page = (page_idx + 1) % op_total_windows;
                snap.op_pages_covered = snap.op_pages_covered.saturating_add(1);
                if snap.op_pages_covered >= op_total_windows {
                    snap.acked_ops_fp = Some(ops_fp);
                }
                self.op_cursor = if contract_op_ids.len() <= MAX_GOSSIP_SKETCH_IDS {
                    0
                } else {
                    (snap.next_op_page.saturating_mul(MAX_GOSSIP_SKETCH_IDS))
                        % contract_op_ids.len()
                };
            }

            self.peer_sent.insert(peer_sock, snap);
            peers_contacted += 1;
            last_scanned_offset = offset + 1;
            any_contacted = true;
        }

        if any_contacted {
            self.lazy_peer_cursor = (start_idx + last_scanned_offset) % lazy_len;
        }
        out
    }

    /// Returns the `page_idx`-th slice of at most [`MAX_GOSSIP_SKETCH_IDS`] (`256`) IDs.
    fn sketch_page(ids: &[Hash32], page_idx: usize) -> &[Hash32] {
        if ids.is_empty() {
            return &[];
        }
        let start = page_idx.saturating_mul(MAX_GOSSIP_SKETCH_IDS);
        if start >= ids.len() {
            return &[];
        }
        let end = start.saturating_add(MAX_GOSSIP_SKETCH_IDS).min(ids.len());
        &ids[start..end]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::domain_hash;

    fn peer_addr(tag: u8) -> Address {
        Address::from_bytes([tag; 32])
    }

    fn peer_sock(idx: u16) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, (idx & 0xff) as u8], 9700 + idx))
    }

    #[test]
    fn siphash24_matches_official_reference_test_vector() {
        let k0 = 0x0706_0504_0302_0100u64;
        let k1 = 0x0f0e_0d0c_0b0a_0908u64;
        let msg: Vec<u8> = (0u8..15).collect();
        assert_eq!(siphash24(k0, k1, &msg), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn link_sketch_keys_are_symmetric_per_pair_and_distinct_across_links_epochs_and_salts() {
        let a = peer_addr(0x11);
        let b = peer_addr(0x22);
        let c = peer_addr(0x33);

        let ab = derive_link_sketch_keys(&a, &b, EpochId(7), 42);
        let ba = derive_link_sketch_keys(&b, &a, EpochId(7), 42);
        assert_eq!(
            ab, ba,
            "both link endpoints must derive identical SipHash keys"
        );

        let ac = derive_link_sketch_keys(&a, &c, EpochId(7), 42);
        let ab_next_epoch = derive_link_sketch_keys(&a, &b, EpochId(8), 42);
        let ab_next_salt = derive_link_sketch_keys(&a, &b, EpochId(7), 43);
        assert_ne!(ab, ac, "distinct peer links must derive independent keys");
        assert_ne!(ab, ab_next_epoch, "epoch rotation must rotate link keys");
        assert_ne!(
            ab, ab_next_salt,
            "salt_nonce rotation must rotate link keys"
        );
    }

    #[test]
    fn tracker_suppresses_idle_steady_state_sketches_and_covers_all_peers_under_exclude() {
        let local = peer_addr(0xAA);
        let t0 = Instant::now();
        let mut tracker = GossipSketchTracker::for_node_at(&local, t0);

        let peers: Vec<(SocketAddr, Address)> = (0..10u16)
            .map(|i| (peer_sock(i + 1), peer_addr((i + 1) as u8)))
            .collect();
        let socks: Vec<SocketAddr> = peers.iter().map(|&(s, _)| s).collect();

        // Verify that for every possible `exclude`, the union of `{src} ∪ eager(Some(src)) ∪ lazy(None)`
        // covers 100% of connected peers with zero gaps!
        let (_canonical_eager, canonical_lazy) = tracker.partition_peers(&socks, None);
        assert_eq!(canonical_lazy.len(), socks.len() - EAGER_GOSSIP_FANOUT);
        for &src in &socks {
            let (eager_ex, _) = tracker.partition_peers(&socks, Some(src));
            assert_eq!(eager_ex.len(), EAGER_GOSSIP_FANOUT);
            assert!(!eager_ex.contains(&src));
            for &target in &socks {
                let covered =
                    target == src || eager_ex.contains(&target) || canonical_lazy.contains(&target);
                assert!(covered, "peer {target} missed when relaying from {src}");
            }
        }

        let share_a = domain_hash("XCR.TEST.SKETCH.SHARE", &[b"s1"]);
        let op_a = domain_hash("XCR.TEST.SKETCH.OP", &[b"o1"]);

        // Before 250 ms, batching window holds back sketches:
        assert!(
            tracker
                .collect_due_sketches(
                    t0 + Duration::from_millis(249),
                    &local,
                    EpochId(3),
                    &peers,
                    &[share_a],
                    &[op_a],
                )
                .is_empty()
        );

        // At 250 ms, each of the 7 lazy peers gets 1 share sketch + 1 contract-op sketch (`14` frames):
        let t1 = t0 + GOSSIP_SKETCH_INTERVAL;
        let first_batch =
            tracker.collect_due_sketches(t1, &local, EpochId(3), &peers, &[share_a], &[op_a]);
        assert_eq!(first_batch.len(), 7 * 2);
        for &lazy_sock in &canonical_lazy {
            assert_eq!(
                tracker.last_sent_counts(&lazy_sock),
                Some((EpochId(3), 1, 1))
            );
        }

        // Steady-state idle tick at +500 ms when nothing changed sends ZERO redundant sketches:
        let t2 = t1 + GOSSIP_SKETCH_INTERVAL;
        let idle_batch =
            tracker.collect_due_sketches(t2, &local, EpochId(3), &peers, &[share_a], &[op_a]);
        assert!(idle_batch.is_empty());

        // In-place PoNC share upgrade (same `share_count == 1`, new `Hash32`) triggers a fresh share sketch
        // while keeping contract-op sketches silent:
        let share_b = domain_hash("XCR.TEST.SKETCH.SHARE", &[b"s2_upgraded"]);
        let t3 = t2 + GOSSIP_SKETCH_INTERVAL;
        let upgrade_batch =
            tracker.collect_due_sketches(t3, &local, EpochId(3), &peers, &[share_b], &[op_a]);
        assert_eq!(upgrade_batch.len(), 7);
    }

    #[test]
    fn salted_sketch_reconciliation_cuts_16_peer_32_pq_envelope_bandwidth_by_over_75_percent() {
        let local_addr = peer_addr(0xF0);
        let t0 = Instant::now();
        let mut tracker = GossipSketchTracker::for_node_at(&local_addr, t0);

        // 16 connected peers (`1` ingress source peer + `15` relay peers = `3` eager + `12` lazy).
        let peers: Vec<(SocketAddr, Address)> = (0..16u16)
            .map(|i| (peer_sock(i + 1), peer_addr((i + 1) as u8)))
            .collect();
        let all_socks: Vec<SocketAddr> = peers.iter().map(|&(s, _)| s).collect();
        let ingress_src = peers[0].0;

        // 32 post-quantum `3,800`-byte contract operation envelopes:
        let envelopes: Vec<(Hash32, P2pMessage)> = (0..32u32)
            .map(|idx| {
                let mut payload = vec![0x5Au8; 3_800];
                payload[0..4].copy_from_slice(&idx.to_le_bytes());
                let id = domain_hash("XCR.TEST.PQ_ENVELOPE", &[&payload]);
                (
                    id,
                    P2pMessage::ContractOp {
                        encoded_rpc: payload,
                    },
                )
            })
            .collect();
        let all_ids: Vec<Hash32> = envelopes.iter().map(|(id, _)| *id).collect();
        let by_id: BTreeMap<Hash32, &P2pMessage> =
            envelopes.iter().map(|(id, m)| (*id, m)).collect();

        // Baseline: full flooding sends every 3,800-byte envelope to all 15 non-source peers.
        let flood_bytes: usize = envelopes
            .iter()
            .map(|(_, msg)| msg.encode().len() * (peers.len() - 1))
            .sum();

        // Sketch reconciliation (`EAGER_GOSSIP_FANOUT = 3` eager peers + `12` lazy sketch peers):
        let (eager_targets, _lazy_targets) = tracker.partition_peers(&all_socks, Some(ingress_src));
        assert_eq!(eager_targets.len(), EAGER_GOSSIP_FANOUT);

        let mut reconciled_bytes = 0usize;
        for (_, msg) in &envelopes {
            reconciled_bytes += msg.encode().len() * eager_targets.len();
            tracker.mark_ops_dirty();
        }

        // At +250 ms, emit batched 64-bit sketches to lazy peers:
        let due_sketches = tracker.collect_due_sketches(
            t0 + GOSSIP_SKETCH_INTERVAL,
            &local_addr,
            EpochId(12),
            &peers,
            &[],
            &all_ids,
        );
        // `13` canonical lazy peers total (of which `ingress_src` may be 1 and already holds all 32 items).
        assert!((12..=13).contains(&due_sketches.len()));

        let peer_addr_by_sock: BTreeMap<SocketAddr, Address> = peers.iter().copied().collect();
        let mut repaired_items_total = 0usize;

        for (idx, (lazy_sock, sketch_msg)) in due_sketches.iter().enumerate() {
            let wire = sketch_msg.encode();
            reconciled_bytes += wire.len();
            let decoded = P2pMessage::decode(&wire).expect("valid GossipSketch wire encoding");
            let P2pMessage::GossipSketch {
                kind,
                epoch,
                salt_nonce,
                short_ids,
            } = decoded
            else {
                panic!("expected GossipSketch");
            };
            assert_eq!(kind, GOSSIP_SKETCH_KIND_CONTRACT_OPS);
            assert_eq!(short_ids.len(), 32);

            let remote_addr = peer_addr_by_sock[lazy_sock];
            // Most items already arrived at lazy peers via another eager path; simulate 2 lazy peers
            // each missing 2 envelopes so we also exercise `RequestSketchMissing` + full repair delivery!
            let peer_known_ids: Vec<Hash32> = if *lazy_sock != ingress_src && idx < 2 {
                all_ids[2..].to_vec()
            } else {
                all_ids.clone()
            };

            let missing_short = diff_incoming_sketch(
                &remote_addr,
                &local_addr,
                kind,
                epoch,
                salt_nonce,
                &short_ids,
                &peer_known_ids,
            );
            if !missing_short.is_empty() {
                let req = P2pMessage::RequestSketchMissing {
                    kind,
                    epoch,
                    salt_nonce,
                    missing_short_ids: missing_short,
                };
                let req_wire = req.encode();
                reconciled_bytes += req_wire.len();
                let P2pMessage::RequestSketchMissing {
                    missing_short_ids, ..
                } = P2pMessage::decode(&req_wire).expect("valid RequestSketchMissing wire")
                else {
                    panic!("expected RequestSketchMissing");
                };
                let resolved = resolve_requested_short_ids(
                    &local_addr,
                    &remote_addr,
                    epoch,
                    salt_nonce,
                    &missing_short_ids,
                    &all_ids,
                );
                assert_eq!(resolved, all_ids[..2].to_vec());
                for id in resolved {
                    reconciled_bytes += by_id[&id].encode().len();
                    repaired_items_total += 1;
                }
            }
        }
        assert!(repaired_items_total >= 2);

        let reduction_bps = ((flood_bytes.saturating_sub(reconciled_bytes)) as u128 * 10_000)
            / (flood_bytes as u128);
        assert!(
            reconciled_bytes * 100 <= flood_bytes * 25 && reduction_bps >= 7_500,
            "expected >= 75% byte reduction (<= 25% of flood), got reconciled={reconciled_bytes} B vs flood={flood_bytes} B (reduction={reduction_bps} bps)"
        );
    }

    #[test]
    fn static_512_shares_and_256_lazy_peers_converge_to_zero_idle_sketches_with_16_peer_fanout_s4_11()
     {
        let local = peer_addr(0xEE);
        let t0 = Instant::now();
        let mut tracker = GossipSketchTracker::for_node_at(&local, t0);

        // 259 connected peers = 3 eager + 256 lazy peers!
        let total_peers = EAGER_GOSSIP_FANOUT + 256;
        let peers: Vec<(SocketAddr, Address)> = (0..total_peers as u16)
            .map(|i| {
                let ip3 = ((i / 200) + 1) as u8;
                let ip4 = ((i % 200) + 1) as u8;
                let sock = SocketAddr::from(([198, 51, ip3, ip4], 9700 + i));
                let addr = Address(domain_hash("S4_11.PEER", &[&i.to_le_bytes()]).0);
                (sock, addr)
            })
            .collect();
        let all_socks: Vec<SocketAddr> = peers.iter().map(|&(s, _)| s).collect();
        let (_eager, lazy_socks) = tracker.partition_peers(&all_socks, None);
        assert_eq!(lazy_socks.len(), 256);

        // 512 static shares (> 256-ID slice cap — previously triggered an infinite 250ms storm!).
        let mut shares: Vec<Hash32> = (0..512u32)
            .map(|i| domain_hash("S4_11.SHARE", &[&i.to_le_bytes()]))
            .collect();

        // 256 lazy peers * 2 pages (256 IDs each) / 16 peers per tick = 32 ticks to full convergence.
        let mut per_peer_pages: BTreeMap<SocketAddr, usize> = BTreeMap::new();
        let mut tick = 0u64;
        for step in 1..=32u64 {
            tick = step;
            let now = t0 + GOSSIP_SKETCH_INTERVAL * (step as u32);
            let batch =
                tracker.collect_due_sketches(now, &local, EpochId(77), &peers, &shares, &[]);
            assert!(
                batch.len() <= MAX_LAZY_SKETCH_PEERS_PER_TICK,
                "tick {step} exceeded MAX_LAZY_SKETCH_PEERS_PER_TICK ({}): got {}",
                MAX_LAZY_SKETCH_PEERS_PER_TICK,
                batch.len()
            );
            assert_eq!(batch.len(), MAX_LAZY_SKETCH_PEERS_PER_TICK);
            for (sock, msg) in batch {
                let P2pMessage::GossipSketch {
                    kind, short_ids, ..
                } = msg
                else {
                    panic!("expected GossipSketch");
                };
                assert_eq!(kind, GOSSIP_SKETCH_KIND_SHARES);
                assert_eq!(short_ids.len(), MAX_GOSSIP_SKETCH_IDS);
                *per_peer_pages.entry(sock).or_insert(0) += 1;
            }
        }
        assert_eq!(per_peer_pages.len(), 256);
        assert!(
            per_peer_pages.values().all(|&pages| pages == 2),
            "every lazy peer must receive both 256-ID pages (all 512 shares)"
        );

        // Once converged, 20 consecutive idle 250 ms ticks MUST emit ZERO sketches and freeze cursor!
        let frozen_share_cursor = tracker.share_cursor;
        for step in (tick + 1)..=(tick + 20) {
            let now = t0 + GOSSIP_SKETCH_INTERVAL * (step as u32);
            let idle = tracker.collect_due_sketches(now, &local, EpochId(77), &peers, &shares, &[]);
            assert!(
                idle.is_empty(),
                "expected ZERO idle sketches on converged tick {step}, got {}",
                idle.len()
            );
            assert_eq!(
                tracker.share_cursor, frozen_share_cursor,
                "share_cursor must not advance when all peers converged"
            );
        }

        // Upgrading a single tail share (index 500 > 256) flips the full-set homomorphic
        // fingerprint, triggering bounded <= 16-peer/tick reconciliation and re-converging to 0!
        shares[500] = domain_hash("S4_11.SHARE", &[b"upgraded-tail-500"]);
        let resync_start = tick + 21;
        for step in resync_start..(resync_start + 32) {
            let now = t0 + GOSSIP_SKETCH_INTERVAL * (step as u32);
            let batch =
                tracker.collect_due_sketches(now, &local, EpochId(77), &peers, &shares, &[]);
            assert_eq!(batch.len(), MAX_LAZY_SKETCH_PEERS_PER_TICK);
        }
        let after_resync = t0 + GOSSIP_SKETCH_INTERVAL * ((resync_start + 32) as u32);
        assert!(
            tracker
                .collect_due_sketches(after_resync, &local, EpochId(77), &peers, &shares, &[])
                .is_empty(),
            "idle sketches must drop back to ZERO after tail-share resync convergence"
        );
    }

    #[test]
    fn continuous_arrivals_across_512_shares_and_ops_still_emit_and_reconcile_tail_pages_hi_19() {
        let local = peer_addr(0xAB);
        let t0 = Instant::now();
        let mut tracker = GossipSketchTracker::for_node_at(&local, t0);

        // 4 peers -> 3 eager + 1 lazy peer so every tick contacts the same lazy peer.
        let peers: Vec<(SocketAddr, Address)> = (0..4u16)
            .map(|i| (peer_sock(i + 1), peer_addr((i + 1) as u8)))
            .collect();
        let all_socks: Vec<SocketAddr> = peers.iter().map(|&(s, _)| s).collect();
        let (_eager, lazy_socks) = tracker.partition_peers(&all_socks, None);
        assert_eq!(lazy_socks.len(), 1);
        let lazy_sock = lazy_socks[0];
        let lazy_addr = peers
            .iter()
            .find_map(|&(s, a)| (s == lazy_sock).then_some(a))
            .unwrap();

        let mut shares: Vec<Hash32> = (0..512u32)
            .map(|i| domain_hash("HI_19.SHARE", &[&i.to_le_bytes()]))
            .collect();
        let mut ops: Vec<Hash32> = (0..512u32)
            .map(|i| domain_hash("HI_19.OP", &[&i.to_le_bytes()]))
            .collect();

        // Lazy peer already holds page 0 (`0..256`), but is missing ALL tail items (`index >= 256`).
        let mut peer_known_shares: Vec<Hash32> = shares[..MAX_GOSSIP_SKETCH_IDS].to_vec();
        let mut peer_known_ops: Vec<Hash32> = ops[..MAX_GOSSIP_SKETCH_IDS].to_vec();

        let mut reconciled_tail_shares = 0usize;
        let mut reconciled_tail_ops = 0usize;

        // Simulate continuous arrivals on EVERY SINGLE TICK: previously this reset
        // `share_windows_sent` / `op_windows_sent` to 0 every tick, permanently starving pages 1+!
        for tick in 1..=6u32 {
            // Arrive 1 brand-new share and 1 brand-new contract op before EVERY tick!
            shares.push(domain_hash("HI_19.SHARE.ARRIVAL", &[&tick.to_le_bytes()]));
            ops.push(domain_hash("HI_19.OP.ARRIVAL", &[&tick.to_le_bytes()]));

            let now = t0 + GOSSIP_SKETCH_INTERVAL * tick;
            let batch =
                tracker.collect_due_sketches(now, &local, EpochId(99), &peers, &shares, &ops);
            assert_eq!(
                batch.len(),
                2,
                "tick {tick} must emit 1 share + 1 op sketch"
            );

            for (sock, msg) in batch {
                assert_eq!(sock, lazy_sock);
                let P2pMessage::GossipSketch {
                    kind,
                    epoch,
                    salt_nonce,
                    short_ids,
                } = msg
                else {
                    panic!("expected GossipSketch");
                };
                if kind == GOSSIP_SKETCH_KIND_SHARES {
                    let missing = diff_incoming_sketch(
                        &lazy_addr,
                        &local,
                        kind,
                        epoch,
                        salt_nonce,
                        &short_ids,
                        &peer_known_shares,
                    );
                    let resolved = resolve_requested_short_ids(
                        &local, &lazy_addr, epoch, salt_nonce, &missing, &shares,
                    );
                    for id in resolved {
                        if shares[MAX_GOSSIP_SKETCH_IDS..].contains(&id)
                            && !peer_known_shares.contains(&id)
                        {
                            reconciled_tail_shares += 1;
                            peer_known_shares.push(id);
                        }
                    }
                } else {
                    assert_eq!(kind, GOSSIP_SKETCH_KIND_CONTRACT_OPS);
                    let missing = diff_incoming_sketch(
                        &lazy_addr,
                        &local,
                        kind,
                        epoch,
                        salt_nonce,
                        &short_ids,
                        &peer_known_ops,
                    );
                    let resolved = resolve_requested_short_ids(
                        &local, &lazy_addr, epoch, salt_nonce, &missing, &ops,
                    );
                    for id in resolved {
                        if ops[MAX_GOSSIP_SKETCH_IDS..].contains(&id)
                            && !peer_known_ops.contains(&id)
                        {
                            reconciled_tail_ops += 1;
                            peer_known_ops.push(id);
                        }
                    }
                }
            }
        }

        assert!(
            reconciled_tail_shares >= 256,
            "page 1+ tail shares (index >= 256) must be emitted and reconciled despite continuous arrivals, got {reconciled_tail_shares}"
        );
        assert!(
            reconciled_tail_ops >= 256,
            "page 1+ tail contract ops (index >= 256) must be emitted and reconciled despite continuous arrivals, got {reconciled_tail_ops}"
        );
    }
}
