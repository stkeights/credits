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
//! Each node pushes newly admitted shares and contract operations immediately to up to
//! [`EAGER_GOSSIP_FANOUT`] (`3`) eager peers for low-latency propagation, while reconciling with
//! all remaining lazy peers via compact per-link salted SipHash-2-4 `64-bit` short-ID sketches
//! every [`GOSSIP_SKETCH_INTERVAL`] (`250 ms`). Because link keys are derived symmetrically from
//! both peer addresses, the active epoch, and a per-sketch `salt_nonce`, every peer link uses
//! independent unpredictable SipHash keys so no external party can precompute cross-link short-ID
//! collisions.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_crypto::domain_hash;
use xcr_primitives::{Address, EpochId, Hash32};
use xcr_wire_protocol::p2p::{
    GOSSIP_SKETCH_KIND_CONTRACT_OPS, GOSSIP_SKETCH_KIND_SHARES, MAX_GOSSIP_SKETCH_IDS, P2pMessage,
};

/// Number of connected peers that receive immediate full-envelope push for low latency (`IFR-20`).
pub const EAGER_GOSSIP_FANOUT: usize = 3;

/// Cadence (`250 ms`) at which batched 64-bit short-ID sketches are reconciled across lazy peers.
pub const GOSSIP_SKETCH_INTERVAL: Duration = Duration::from_millis(250);

#[inline]
const fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Zero-dependency **SipHash-2-4** keyed PRF (`2` compression rounds, `4` finalization rounds).
pub fn siphash24(k0: u64, k1: u64, msg: &[u8]) -> u64 {
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    let chunks = msg.chunks_exact(8);
    let rem = chunks.remainder();
    for chunk in chunks {
        let m = u64::from_le_bytes(chunk.try_into().expect("8-byte chunk"));
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut last = ((msg.len() as u64) & 0xff) << 56;
    for (idx, &byte) in rem.iter().enumerate() {
        last |= (byte as u64) << (idx * 8);
    }
    v3 ^= last;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;

    v2 ^= 0xff;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

/// Derives symmetric per-link SipHash-2-4 keys `(k0, k1)` from the ordered pair of endpoint
/// addresses, `epoch`, and `salt_nonce` so both endpoints compute identical keys while distinct
/// peer links never share a key pair.
pub fn derive_link_sketch_keys(
    peer_a: &Address,
    peer_b: &Address,
    epoch: EpochId,
    salt_nonce: u64,
) -> (u64, u64) {
    let (lo, hi) = if peer_a.as_bytes() <= peer_b.as_bytes() {
        (peer_a, peer_b)
    } else {
        (peer_b, peer_a)
    };
    let digest = domain_hash(
        "XCR.P2P.SKETCH_LINK_KEY.V1",
        &[
            lo.as_bytes(),
            hi.as_bytes(),
            &epoch.0.to_le_bytes(),
            &salt_nonce.to_le_bytes(),
        ],
    );
    let k0 = u64::from_le_bytes(digest.0[0..8].try_into().expect("first 8 digest bytes"));
    let k1 = u64::from_le_bytes(digest.0[8..16].try_into().expect("second 8 digest bytes"));
    (k0, k1)
}

/// Computes the 64-bit link-salted short ID of `item_id`.
#[inline]
pub fn compute_short_id(k0: u64, k1: u64, item_id: &Hash32) -> u64 {
    siphash24(k0, k1, item_id.as_bytes())
}

/// Builds a bounded [`P2pMessage::GossipSketch`] carrying up to [`MAX_GOSSIP_SKETCH_IDS`] (`256`)
/// deduplicated 64-bit short IDs for the link `(local_peer, remote_peer)`.
pub fn build_sketch(
    local_peer: &Address,
    remote_peer: &Address,
    kind: u8,
    epoch: EpochId,
    salt_nonce: u64,
    item_ids: &[Hash32],
) -> P2pMessage {
    let (k0, k1) = derive_link_sketch_keys(local_peer, remote_peer, epoch, salt_nonce);
    let mut seen = BTreeSet::new();
    let mut short_ids = Vec::with_capacity(item_ids.len().min(MAX_GOSSIP_SKETCH_IDS));
    for id in item_ids {
        if short_ids.len() >= MAX_GOSSIP_SKETCH_IDS {
            break;
        }
        let sid = compute_short_id(k0, k1, id);
        if seen.insert(sid) {
            short_ids.push(sid);
        }
    }
    P2pMessage::GossipSketch {
        kind,
        epoch,
        salt_nonce,
        short_ids,
    }
}

/// Returns the deduplicated 64-bit short IDs from `remote_short_ids` that are absent from
/// `local_item_ids`, bounded to [`MAX_GOSSIP_SKETCH_IDS`].
pub fn diff_incoming_sketch(
    local_peer: &Address,
    remote_peer: &Address,
    kind: u8,
    epoch: EpochId,
    salt_nonce: u64,
    remote_short_ids: &[u64],
    local_item_ids: &[Hash32],
) -> Vec<u64> {
    if (kind != GOSSIP_SKETCH_KIND_SHARES && kind != GOSSIP_SKETCH_KIND_CONTRACT_OPS)
        || remote_short_ids.is_empty()
    {
        return Vec::new();
    }
    let (k0, k1) = derive_link_sketch_keys(local_peer, remote_peer, epoch, salt_nonce);
    let local_short_ids: BTreeSet<u64> = local_item_ids
        .iter()
        .map(|id| compute_short_id(k0, k1, id))
        .collect();
    let mut seen = BTreeSet::new();
    let mut missing = Vec::new();
    for &sid in remote_short_ids.iter().take(MAX_GOSSIP_SKETCH_IDS) {
        if !local_short_ids.contains(&sid) && seen.insert(sid) {
            missing.push(sid);
        }
    }
    missing
}

/// Resolves `requested_short_ids` back to matching full [`Hash32`] item IDs from `local_item_ids`
/// in `local_item_ids` order, bounded to [`MAX_GOSSIP_SKETCH_IDS`].
pub fn resolve_requested_short_ids(
    local_peer: &Address,
    remote_peer: &Address,
    epoch: EpochId,
    salt_nonce: u64,
    requested_short_ids: &[u64],
    local_item_ids: &[Hash32],
) -> Vec<Hash32> {
    if requested_short_ids.is_empty() || local_item_ids.is_empty() {
        return Vec::new();
    }
    let (k0, k1) = derive_link_sketch_keys(local_peer, remote_peer, epoch, salt_nonce);
    let wanted: BTreeSet<u64> = requested_short_ids
        .iter()
        .copied()
        .take(MAX_GOSSIP_SKETCH_IDS)
        .collect();
    let mut seen_items = BTreeSet::new();
    let mut out = Vec::new();
    for id in local_item_ids {
        if out.len() >= MAX_GOSSIP_SKETCH_IDS {
            break;
        }
        if wanted.contains(&compute_short_id(k0, k1, id)) && seen_items.insert(*id) {
            out.push(*id);
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerSentSnapshot {
    epoch: EpochId,
    share_count: usize,
    op_count: usize,
    shares_fp: u64,
    ops_fp: u64,
}

fn fingerprint_ids(epoch: EpochId, ids: &[Hash32]) -> u64 {
    let mut xor_acc = 0u64;
    let mut sum_acc = 0u64;
    for id in ids {
        let h = siphash24(0x5843_525f_534b_5443, epoch.0, id.as_bytes());
        xor_acc ^= h;
        sum_acc = sum_acc.wrapping_add(h.rotate_left(7));
    }
    xor_acc ^ sum_acc
}

/// Per-node tracker partitioning peers into eager full-push neighbors (`<= 3`) and lazy sketch
/// neighbors, suppressing redundant steady-state sketches on idle links while batching up to `256`
/// 64-bit short IDs every `250 ms` (`IFR-20`).
#[derive(Clone, Debug)]
pub struct GossipSketchTracker {
    rotation_seed: u64,
    last_sketch_at: Instant,
    next_salt_nonce: u64,
    shares_dirty: bool,
    ops_dirty: bool,
    /// Rotating window offsets across `share_ids` and `contract_op_ids` when either exceeds
    /// [`MAX_GOSSIP_SKETCH_IDS`], ensuring tail items are reconciled instead of starved (`M-4`).
    share_cursor: usize,
    op_cursor: usize,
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
        let seed_hash = domain_hash("XCR.P2P.SKETCH_ROTATION.V1", &[local_peer.as_bytes()]);
        let rotation_seed =
            u64::from_le_bytes(seed_hash.0[0..8].try_into().expect("8-byte slice"));
        let initial_nonce =
            u64::from_le_bytes(seed_hash.0[8..16].try_into().expect("8-byte slice")).max(1);
        Self {
            rotation_seed,
            last_sketch_at: now,
            next_salt_nonce: initial_nonce,
            shares_dirty: false,
            ops_dirty: false,
            share_cursor: 0,
            op_cursor: 0,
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

    /// Emits due [`P2pMessage::GossipSketch`] frames for all lazy peers whose last-sent
    /// `(epoch, share_count, op_count)` state differs from the current active sets.
    ///
    /// Returns an empty vector if `< 250 ms` has elapsed since `last_sketch_at`, if `<= 3` ready
    /// peers are connected, or if nothing changed on steady-state idle links.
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

        let share_window = Self::next_sketch_window(share_ids, &mut self.share_cursor);
        let op_window = Self::next_sketch_window(contract_op_ids, &mut self.op_cursor);
        let share_slice = share_window.as_slice();
        let op_slice = op_window.as_slice();
        let shares_fp = fingerprint_ids(epoch, share_slice);
        let ops_fp = fingerprint_ids(epoch, op_slice);

        let mut out = Vec::new();
        for peer_sock in lazy_socks {
            let Some(&remote_peer) = peer_map.get(&peer_sock) else {
                continue;
            };
            let prev = self.peer_sent.get(&peer_sock).copied();
            let shares_changed = !share_slice.is_empty()
                && prev.is_none_or(|p| {
                    p.epoch != epoch
                        || p.share_count != share_slice.len()
                        || p.shares_fp != shares_fp
                });
            let ops_changed = !op_slice.is_empty()
                && prev.is_none_or(|p| {
                    p.epoch != epoch || p.op_count != op_slice.len() || p.ops_fp != ops_fp
                });

            if shares_changed {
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
            if ops_changed {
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

            self.peer_sent.insert(
                peer_sock,
                PeerSentSnapshot {
                    epoch,
                    share_count: share_slice.len(),
                    op_count: op_slice.len(),
                    shares_fp,
                    ops_fp,
                },
            );
        }
        out
    }

    /// Returns a window of at most [`MAX_GOSSIP_SKETCH_IDS`] IDs, rotating `*cursor` across
    /// `ids` whenever `ids.len() > MAX_GOSSIP_SKETCH_IDS` so no tail entries are permanently
    /// excluded from sketch reconciliation (`M-4`).
    fn next_sketch_window(ids: &[Hash32], cursor: &mut usize) -> Vec<Hash32> {
        if ids.len() <= MAX_GOSSIP_SKETCH_IDS {
            *cursor = 0;
            return ids.to_vec();
        }
        let start = *cursor % ids.len();
        let mut out = Vec::with_capacity(MAX_GOSSIP_SKETCH_IDS);
        let first_len = (ids.len() - start).min(MAX_GOSSIP_SKETCH_IDS);
        out.extend_from_slice(&ids[start..start + first_len]);
        let rem = MAX_GOSSIP_SKETCH_IDS - first_len;
        if rem > 0 {
            out.extend_from_slice(&ids[..rem]);
        }
        *cursor = (start + MAX_GOSSIP_SKETCH_IDS) % ids.len();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(ab, ba, "both link endpoints must derive identical SipHash keys");

        let ac = derive_link_sketch_keys(&a, &c, EpochId(7), 42);
        let ab_next_epoch = derive_link_sketch_keys(&a, &b, EpochId(8), 42);
        let ab_next_salt = derive_link_sketch_keys(&a, &b, EpochId(7), 43);
        assert_ne!(ab, ac, "distinct peer links must derive independent keys");
        assert_ne!(ab, ab_next_epoch, "epoch rotation must rotate link keys");
        assert_ne!(ab, ab_next_salt, "salt_nonce rotation must rotate link keys");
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
        let first_batch = tracker.collect_due_sketches(
            t1,
            &local,
            EpochId(3),
            &peers,
            &[share_a],
            &[op_a],
        );
        assert_eq!(first_batch.len(), 7 * 2);
        for &lazy_sock in &canonical_lazy {
            assert_eq!(tracker.last_sent_counts(&lazy_sock), Some((EpochId(3), 1, 1)));
        }

        // Steady-state idle tick at +500 ms when nothing changed sends ZERO redundant sketches:
        let t2 = t1 + GOSSIP_SKETCH_INTERVAL;
        let idle_batch = tracker.collect_due_sketches(
            t2,
            &local,
            EpochId(3),
            &peers,
            &[share_a],
            &[op_a],
        );
        assert!(idle_batch.is_empty());

        // In-place PoNC share upgrade (same `share_count == 1`, new `Hash32`) triggers a fresh share sketch
        // while keeping contract-op sketches silent:
        let share_b = domain_hash("XCR.TEST.SKETCH.SHARE", &[b"s2_upgraded"]);
        let t3 = t2 + GOSSIP_SKETCH_INTERVAL;
        let upgrade_batch = tracker.collect_due_sketches(
            t3,
            &local,
            EpochId(3),
            &peers,
            &[share_b],
            &[op_a],
        );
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
                (id, P2pMessage::ContractOp { encoded_rpc: payload })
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

        let reduction_bps =
            ((flood_bytes.saturating_sub(reconciled_bytes)) as u128 * 10_000) / (flood_bytes as u128);
        assert!(
            reconciled_bytes * 100 <= flood_bytes * 25 && reduction_bps >= 7_500,
            "expected >= 75% byte reduction (<= 25% of flood), got reconciled={reconciled_bytes} B vs flood={flood_bytes} B (reduction={reduction_bps} bps)"
        );
    }
}
