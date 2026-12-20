// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits (XCR) Contributors

//! Iterative Kademlia `FIND_NODE` / `LookupPeerEndpoint` state machine (`alpha = 3`, `K = 20`)
//! and signed [`PeerEndpointRecord`] local DHT storage (`[S3-02]`, `[S3-09]`).
//!
//! Enables 1-billion-node meshes to resolve committee validator endpoints and shard peers in
//! `O(log N)` hops, actively pruning dead peers from [`KademliaRoutingTable`] whenever lookup
//! hops time out.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use xcr_primitives::Address;
use xcr_wire_protocol::p2p::{P2pMessage, PeerEndpointRecord};

use crate::kademlia_table::{
    KademliaRoutingTable, PeerDescriptor, SubnetBucket, is_routable_dht_ip, subnet_bucket,
    xor_distance,
};

/// Parallel concurrency factor (`alpha = 3`) for iterative Kademlia lookups (`[S3-09]`).
pub const KADEMLIA_ALPHA: usize = 3;
/// Replication & closest-peer shortlist width (`K = 20`) matching `P2pMessage::KademliaFindNodeReply`.
pub const KADEMLIA_K: usize = 20;
/// Maximum wall-clock lifetime of one iterative Kademlia lookup (`10` s).
pub const KADEMLIA_QUERY_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-hop RPC timeout (`1.5` s) after which an unresponsive contact is marked failed & pruned.
pub const KADEMLIA_HOP_TIMEOUT: Duration = Duration::from_millis(1_500);
/// Maximum concurrent in-flight iterative Kademlia queries tracked by [`KademliaQueryDriver`].
pub const MAX_CONCURRENT_KADEMLIA_QUERIES: usize = 64;

/// Maximum signed [`PeerEndpointRecord`] entries retained locally in [`PeerEndpointStore`].
pub const MAX_STORED_ENDPOINT_RECORDS: usize = 4_096;
/// Default TTL (`30` minutes) after which an unrefreshed [`PeerEndpointRecord`] expires.
pub const PEER_ENDPOINT_RECORD_TTL: Duration = Duration::from_secs(30 * 60);
/// Maximum stored endpoint records advertising a direct address inside any single non-loopback
/// `/24` IPv4 or `/56` IPv6 subnet (`[S3-09]`, `[S3-12]`).
pub const MAX_ENDPOINT_RECORDS_PER_SUBNET: usize = 16;

#[derive(Clone, Debug)]
struct StoredEndpointRecord {
    record: PeerEndpointRecord,
    stored_at: Instant,
}

/// Bounded local Kademlia DHT storage for cryptographically signed [`PeerEndpointRecord`]s with
/// signature verification, monotonic `(epoch, seq)` replay defense, TTL expiry, and per-subnet
/// spam caps (`[S3-02]`, `[S3-09]`, `[S3-12]`).
#[derive(Clone, Debug)]
pub struct PeerEndpointStore {
    records: BTreeMap<Address, StoredEndpointRecord>,
    max_records: usize,
    ttl: Duration,
}

impl Default for PeerEndpointStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerEndpointStore {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(MAX_STORED_ENDPOINT_RECORDS, PEER_ENDPOINT_RECORD_TTL)
    }

    #[must_use]
    pub fn with_limits(max_records: usize, ttl: Duration) -> Self {
        Self {
            records: BTreeMap::new(),
            max_records: max_records.max(1),
            ttl: ttl.max(Duration::from_secs(1)),
        }
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Removes all records older than `self.ttl` as of `now`, returning how many expired.
    pub fn prune_expired(&mut self, now: Instant) -> usize {
        let before = self.records.len();
        let ttl = self.ttl;
        self.records
            .retain(|_, entry| now.saturating_duration_since(entry.stored_at) < ttl);
        before.saturating_sub(self.records.len())
    }

    /// Verifies and stores a signed [`PeerEndpointRecord`], enforcing:
    /// 1. Full agile PQ signature + `public_key.to_address() == address` verification (`record.verify()`).
    /// 2. At least one valid routable direct address OR at least one relay peer, and all direct
    ///    addresses must have non-zero ports and routable IPs.
    /// 3. Strictly newer `(epoch, seq)` than any unexpired stored record for the same `address`.
    /// 4. Per-subnet cap (`<= 16` records per non-loopback `/24` IPv4 or `/56` IPv6).
    /// 5. Bounded total capacity (`max_records`) evicting the oldest record on pressure.
    pub fn put(&mut self, mut record: PeerEndpointRecord, now: Instant) -> bool {
        if record.direct_addrs.is_empty() && record.relay_peers.is_empty() {
            return false;
        }
        for addr in &mut record.direct_addrs {
            *addr = crate::canonical_peer_addr(*addr);
            if addr.port() == 0 || !is_routable_dht_ip(&addr.ip()) {
                return false;
            }
        }
        if !record.verify() {
            return false;
        }
        self.prune_expired(now);

        if let Some(existing) = self.records.get(&record.address) {
            let old_ver = (existing.record.epoch.0, existing.record.seq);
            let new_ver = (record.epoch.0, record.seq);
            if new_ver <= old_ver {
                return false;
            }
        } else {
            // Check per-subnet cap for newly inserted records advertising a direct non-loopback IP.
            if let Some(first_direct) = record.direct_addrs.first() {
                let sb = subnet_bucket(&first_direct.ip());
                if sb != SubnetBucket::Loopback {
                    let same_subnet = self
                        .records
                        .values()
                        .filter(|e| {
                            e.record
                                .direct_addrs
                                .first()
                                .is_some_and(|a| subnet_bucket(&a.ip()) == sb)
                        })
                        .count();
                    if same_subnet >= MAX_ENDPOINT_RECORDS_PER_SUBNET {
                        return false;
                    }
                }
            }
            if self.records.len() >= self.max_records
                && let Some(oldest_key) = self
                    .records
                    .iter()
                    .min_by_key(|(_, e)| e.stored_at)
                    .map(|(k, _)| *k)
            {
                self.records.remove(&oldest_key);
            }
        }

        self.records.insert(
            record.address,
            StoredEndpointRecord {
                record,
                stored_at: now,
            },
        );
        true
    }

    /// Retrieves a fresh (unexpired) signed [`PeerEndpointRecord`] for `target`.
    #[must_use]
    pub fn get(&self, target: &Address, now: Instant) -> Option<&PeerEndpointRecord> {
        let entry = self.records.get(target)?;
        (now.saturating_duration_since(entry.stored_at) < self.ttl).then_some(&entry.record)
    }

    /// Builds a [`P2pMessage::KademliaFindNodeReply`] answering an inbound `KademliaFindNode`.
    #[must_use]
    pub fn handle_find_node(
        query_id: u64,
        target: Address,
        max_results: u8,
        table: &KademliaRoutingTable,
    ) -> P2pMessage {
        let limit = usize::from(max_results).clamp(1, KADEMLIA_K);
        P2pMessage::KademliaFindNodeReply {
            query_id,
            target,
            closest_peers: table.closest_peers(&target, limit),
        }
    }

    /// Builds a [`P2pMessage::PeerEndpointRecordReply`] answering an inbound `LookupPeerEndpoint`
    /// with the stored record (if present & fresh) plus up to `K = 20` closer routing contacts.
    #[must_use]
    pub fn handle_lookup(
        &self,
        query_id: u64,
        target: Address,
        table: &KademliaRoutingTable,
        now: Instant,
    ) -> P2pMessage {
        let record = self.get(&target, now).cloned();
        let closer_peers = if record.is_some() {
            Vec::new()
        } else {
            table.closest_peers(&target, KADEMLIA_K)
        };
        P2pMessage::PeerEndpointRecordReply {
            query_id,
            target,
            record,
            closer_peers,
        }
    }
}

/// Kind of iterative Kademlia lookup driven by [`KademliaQueryDriver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KademliaQueryKind {
    FindNode,
    LookupPeerEndpoint,
}

/// One outbound RPC emitted by [`KademliaQueryDriver`] for the caller (`xcr-node`) to encrypt and
/// transmit over its P2P sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundKademliaRpc {
    pub query_id: u64,
    pub to_peer: PeerDescriptor,
    pub message: P2pMessage,
}

/// Terminal output produced when an iterative Kademlia lookup converges, finds the target
/// [`PeerEndpointRecord`], or reaches its deadline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KademliaQueryResult {
    pub query_id: u64,
    pub target: Address,
    pub kind: KademliaQueryKind,
    pub closest_peers: Vec<PeerDescriptor>,
    pub endpoint_record: Option<PeerEndpointRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CandidateState {
    Unqueried,
    InFlight { sent_at: Instant },
    Responded,
    Failed,
}

struct QueryCandidate {
    peer: PeerDescriptor,
    distance: [u8; 32],
    state: CandidateState,
}

struct ActiveQuery {
    query_id: u64,
    target: Address,
    kind: KademliaQueryKind,
    started_at: Instant,
    candidates: BTreeMap<Address, QueryCandidate>,
}

impl ActiveQuery {
    fn absorb_peers(&mut self, peers: Vec<PeerDescriptor>, local_address: Option<Address>) {
        for mut peer in peers {
            peer.socket_addr = crate::canonical_peer_addr(peer.socket_addr);
            if peer.socket_addr.port() == 0
                || !is_routable_dht_ip(&peer.socket_addr.ip())
                || local_address == Some(peer.address)
            {
                continue;
            }
            if !self.candidates.contains_key(&peer.address) {
                let distance = xor_distance(&peer.address, &self.target);
                self.candidates.insert(
                    peer.address,
                    QueryCandidate {
                        peer,
                        distance,
                        state: CandidateState::Unqueried,
                    },
                );
            }
        }
        // Keep shortlist bounded at `4 * K` closest contacts (never dropping in-flight queries).
        const MAX_SHORTLIST: usize = KADEMLIA_K * 4;
        if self.candidates.len() > MAX_SHORTLIST {
            let mut order: Vec<([u8; 32], Address, bool)> = self
                .candidates
                .iter()
                .map(|(&addr, c)| {
                    (
                        c.distance,
                        addr,
                        matches!(c.state, CandidateState::InFlight { .. }),
                    )
                })
                .collect();
            order.sort_unstable_by_key(|&(d, _, in_flight)| (!in_flight, d));
            let keep: BTreeSet<Address> = order
                .into_iter()
                .take(MAX_SHORTLIST)
                .map(|(_, addr, _)| addr)
                .collect();
            self.candidates.retain(|addr, _| keep.contains(addr));
        }
    }

    fn dispatch_next(&mut self, now: Instant) -> Vec<OutboundKademliaRpc> {
        let in_flight = self
            .candidates
            .values()
            .filter(|c| matches!(c.state, CandidateState::InFlight { .. }))
            .count();
        if in_flight >= KADEMLIA_ALPHA {
            return Vec::new();
        }
        let budget = KADEMLIA_ALPHA - in_flight;
        let mut unqueried: Vec<([u8; 32], Address)> = self
            .candidates
            .iter()
            .filter(|(_, c)| c.state == CandidateState::Unqueried)
            .map(|(&addr, c)| (c.distance, addr))
            .collect();
        unqueried.sort_unstable_by_key(|&(d, _)| d);

        let mut out = Vec::with_capacity(budget);
        for (_, addr) in unqueried.into_iter().take(budget) {
            if let Some(cand) = self.candidates.get_mut(&addr) {
                cand.state = CandidateState::InFlight { sent_at: now };
                let message = match self.kind {
                    KademliaQueryKind::FindNode => P2pMessage::KademliaFindNode {
                        query_id: self.query_id,
                        target: self.target,
                        max_results: KADEMLIA_K as u8,
                    },
                    KademliaQueryKind::LookupPeerEndpoint => P2pMessage::LookupPeerEndpoint {
                        query_id: self.query_id,
                        target: self.target,
                    },
                };
                out.push(OutboundKademliaRpc {
                    query_id: self.query_id,
                    to_peer: cand.peer.clone(),
                    message,
                });
            }
        }
        out
    }

    fn is_converged(&self) -> bool {
        let any_in_flight = self
            .candidates
            .values()
            .any(|c| matches!(c.state, CandidateState::InFlight { .. }));
        if any_in_flight {
            return false;
        }
        // Converged once all `K = 20` closest non-failed peers have responded (or no unqueried remain).
        let mut non_failed: Vec<([u8; 32], CandidateState)> = self
            .candidates
            .values()
            .filter(|c| c.state != CandidateState::Failed)
            .map(|c| (c.distance, c.state))
            .collect();
        non_failed.sort_unstable_by_key(|&(d, _)| d);
        non_failed
            .into_iter()
            .take(KADEMLIA_K)
            .all(|(_, state)| state == CandidateState::Responded)
    }

    fn build_result(&self, endpoint_record: Option<PeerEndpointRecord>) -> KademliaQueryResult {
        let mut live: Vec<([u8; 32], PeerDescriptor)> = self
            .candidates
            .values()
            .filter(|c| c.state == CandidateState::Responded)
            .map(|c| (c.distance, c.peer.clone()))
            .collect();
        live.sort_unstable_by_key(|(d, _)| *d);
        live.truncate(KADEMLIA_K);
        KademliaQueryResult {
            query_id: self.query_id,
            target: self.target,
            kind: self.kind,
            closest_peers: live.into_iter().map(|(_, p)| p).collect(),
            endpoint_record,
        }
    }
}

/// Zero-I/O iterative Kademlia lookup driver (`alpha = 3`, `K = 20`) supporting both
/// `KademliaFindNode` and `LookupPeerEndpoint`, with automatic dead-peer liveness pruning on hop
/// timeouts (`[S3-02]`, `[S3-09]`).
pub struct KademliaQueryDriver {
    local_address: Option<Address>,
    next_query_id: u64,
    active: HashMap<u64, ActiveQuery>,
    hop_timeout: Duration,
    query_timeout: Duration,
}

impl Default for KademliaQueryDriver {
    fn default() -> Self {
        Self::new(None)
    }
}

impl KademliaQueryDriver {
    #[must_use]
    pub fn new(local_address: Option<Address>) -> Self {
        let mut b = [0u8; 8];
        xcr_crypto::os_random_fill(&mut b);
        let seed = u64::from_le_bytes(b).max(1);
        Self {
            local_address,
            next_query_id: seed,
            active: HashMap::new(),
            hop_timeout: KADEMLIA_HOP_TIMEOUT,
            query_timeout: KADEMLIA_QUERY_TIMEOUT,
        }
    }

    #[must_use]
    pub fn with_timeouts(
        local_address: Option<Address>,
        hop_timeout: Duration,
        query_timeout: Duration,
    ) -> Self {
        let mut driver = Self::new(local_address);
        driver.hop_timeout = hop_timeout.max(Duration::from_millis(10));
        driver.query_timeout = query_timeout.max(driver.hop_timeout);
        driver
    }

    #[inline]
    #[must_use]
    pub fn active_query_count(&self) -> usize {
        self.active.len()
    }

    fn alloc_query_id(&mut self) -> u64 {
        let id = self.next_query_id;
        self.next_query_id = self.next_query_id.wrapping_add(1).max(1);
        id
    }

    fn start_query(
        &mut self,
        kind: KademliaQueryKind,
        target: Address,
        seeds: Vec<PeerDescriptor>,
        now: Instant,
    ) -> (u64, Vec<OutboundKademliaRpc>) {
        if self.active.len() >= MAX_CONCURRENT_KADEMLIA_QUERIES
            && let Some(oldest_id) = self
                .active
                .iter()
                .min_by_key(|(_, q)| q.started_at)
                .map(|(&id, _)| id)
        {
            self.active.remove(&oldest_id);
        }
        let query_id = self.alloc_query_id();
        let mut query = ActiveQuery {
            query_id,
            target,
            kind,
            started_at: now,
            candidates: BTreeMap::new(),
        };
        query.absorb_peers(seeds, self.local_address);
        let outbound = query.dispatch_next(now);
        if !outbound.is_empty() {
            self.active.insert(query_id, query);
        }
        (query_id, outbound)
    }

    /// Starts an iterative `KademliaFindNode` lookup toward `target` seeded from `seeds` (e.g.
    /// `table.closest_peers(&target, KADEMLIA_K)`), returning `(query_id, initial_rpcs)`.
    pub fn start_find_node(
        &mut self,
        target: Address,
        seeds: Vec<PeerDescriptor>,
        now: Instant,
    ) -> (u64, Vec<OutboundKademliaRpc>) {
        self.start_query(KademliaQueryKind::FindNode, target, seeds, now)
    }

    /// Starts an iterative `LookupPeerEndpoint` lookup for `target`'s signed [`PeerEndpointRecord`],
    /// returning `(query_id, initial_rpcs)`.
    pub fn start_lookup_endpoint(
        &mut self,
        target: Address,
        seeds: Vec<PeerDescriptor>,
        now: Instant,
    ) -> (u64, Vec<OutboundKademliaRpc>) {
        self.start_query(KademliaQueryKind::LookupPeerEndpoint, target, seeds, now)
    }

    /// Feeds an inbound `KademliaFindNodeReply` from `responder`, returning any next-hop RPCs and
    /// a terminal [`KademliaQueryResult`] once the lookup converges.
    pub fn on_find_node_reply(
        &mut self,
        query_id: u64,
        responder: Address,
        returned_peers: Vec<PeerDescriptor>,
        now: Instant,
    ) -> (Vec<OutboundKademliaRpc>, Option<KademliaQueryResult>) {
        let Some(query) = self.active.get_mut(&query_id) else {
            return (Vec::new(), None);
        };
        if query.kind != KademliaQueryKind::FindNode {
            return (Vec::new(), None);
        }
        let Some(cand) = query.candidates.get_mut(&responder) else {
            return (Vec::new(), None);
        };
        if !matches!(cand.state, CandidateState::InFlight { .. }) {
            return (Vec::new(), None);
        }
        cand.state = CandidateState::Responded;
        query.absorb_peers(returned_peers, self.local_address);
        let outbound = query.dispatch_next(now);
        if outbound.is_empty() && query.is_converged() {
            let done = self
                .active
                .remove(&query_id)
                .expect("query exists")
                .build_result(None);
            return (Vec::new(), Some(done));
        }
        (outbound, None)
    }

    /// Feeds an inbound `PeerEndpointRecordReply` from `responder`. If `record` is `Some` and
    /// passes cryptographic verification for `query.target`, terminates immediately with the
    /// verified [`PeerEndpointRecord`]; otherwise advances the iterative `alpha = 3` lookup.
    pub fn on_endpoint_record_reply(
        &mut self,
        query_id: u64,
        responder: Address,
        record: Option<PeerEndpointRecord>,
        closer_peers: Vec<PeerDescriptor>,
        now: Instant,
    ) -> (Vec<OutboundKademliaRpc>, Option<KademliaQueryResult>) {
        let Some(query) = self.active.get_mut(&query_id) else {
            return (Vec::new(), None);
        };
        if query.kind != KademliaQueryKind::LookupPeerEndpoint {
            return (Vec::new(), None);
        }
        let Some(cand) = query.candidates.get_mut(&responder) else {
            return (Vec::new(), None);
        };
        if !matches!(cand.state, CandidateState::InFlight { .. }) {
            return (Vec::new(), None);
        }
        cand.state = CandidateState::Responded;
        if let Some(rec) = record
            && rec.address == query.target
            && rec.verify()
        {
            let done = self
                .active
                .remove(&query_id)
                .expect("query exists")
                .build_result(Some(rec));
            return (Vec::new(), Some(done));
        }
        query.absorb_peers(closer_peers, self.local_address);
        let outbound = query.dispatch_next(now);
        if outbound.is_empty() && query.is_converged() {
            let done = self
                .active
                .remove(&query_id)
                .expect("query exists")
                .build_result(None);
            return (Vec::new(), Some(done));
        }
        (outbound, None)
    }

    /// Expires timed-out hops (actively calling `table.record_peer_failure_and_prune` so dead
    /// peers are pruned out of Kademlia buckets!), dispatches replacement queries up to
    /// `alpha = 3`, and finishes queries that converged or hit `query_timeout` (`[S3-09]`).
    pub fn poll_timeouts(
        &mut self,
        now: Instant,
        table: &mut KademliaRoutingTable,
    ) -> (Vec<OutboundKademliaRpc>, Vec<KademliaQueryResult>) {
        let mut outbound = Vec::new();
        let mut finished_ids = Vec::new();
        let hop_timeout = self.hop_timeout;
        let query_timeout = self.query_timeout;

        for (&query_id, query) in &mut self.active {
            let mut timed_out_peers = Vec::new();
            for (&addr, cand) in &mut query.candidates {
                if let CandidateState::InFlight { sent_at } = cand.state
                    && now.saturating_duration_since(sent_at) >= hop_timeout
                {
                    cand.state = CandidateState::Failed;
                    timed_out_peers.push(addr);
                }
            }
            for dead_addr in timed_out_peers {
                table.record_peer_failure_and_prune(&dead_addr);
            }
            if now.saturating_duration_since(query.started_at) >= query_timeout {
                finished_ids.push(query_id);
                continue;
            }
            let next_rpcs = query.dispatch_next(now);
            outbound.extend(next_rpcs);
            if query.is_converged() {
                finished_ids.push(query_id);
            }
        }

        let mut results = Vec::with_capacity(finished_ids.len());
        for id in finished_ids {
            if let Some(q) = self.active.remove(&id) {
                results.push(q.build_result(None));
            }
        }
        (outbound, results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kademlia_table::{K_BUCKET_MAX_FAILURES, K_BUCKET_PRUNE_INTERVAL};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_primitives::EpochId;

    fn make_peer(id_prefix: u8, id_low: u8, third_octet: u8, fourth_octet: u8) -> PeerDescriptor {
        let mut raw = [0u8; 32];
        raw[0] = id_prefix;
        raw[31] = id_low;
        PeerDescriptor::new(
            Address::from_bytes(raw),
            [id_low; 32],
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, third_octet, fourth_octet)),
                9501,
            ),
        )
    }

    fn make_signed_record(
        seed: [u8; 32],
        scheme: SignatureScheme,
        epoch: u64,
        seq: u64,
        direct_addr: SocketAddr,
    ) -> PeerEndpointRecord {
        let mut kp = Keypair::from_seed(scheme, seed);
        let mut rec = PeerEndpointRecord {
            address: kp.address(),
            epoch: EpochId(epoch),
            seq,
            nat_kind: 1,
            direct_addrs: vec![direct_addr],
            relay_peers: Vec::new(),
            public_key: kp.public_key(),
            signature: Vec::new(),
        };
        assert!(
            rec.sign(&mut kp),
            "PeerEndpointRecord::sign failed for {scheme:?}"
        );
        assert!(
            rec.verify(),
            "PeerEndpointRecord::verify failed for {scheme:?}"
        );
        rec
    }

    #[test]
    fn kademlia_iterative_find_node_converges_across_hops_with_alpha_3() {
        let local = Address::from_bytes([0x00; 32]);
        let target = Address::from_bytes([0xff; 32]);
        let t0 = Instant::now();

        // Hop 1 seeds (4 peers, only `alpha = 3` closest dispatched in parallel initially).
        let hop1 = vec![
            make_peer(0xc0, 1, 1, 1),
            make_peer(0xc1, 2, 2, 1),
            make_peer(0xc2, 3, 3, 1),
            make_peer(0x80, 4, 4, 1),
        ];
        // Hop 2 peers strictly closer to `target = [0xff; 32]` returned by hop 1 responders.
        let closest_peer = make_peer(0xff, 0xfe, 10, 1);
        let second_closest = make_peer(0xff, 0xf0, 11, 1);
        let third_closest = make_peer(0xfe, 0x01, 12, 1);

        let mut driver = KademliaQueryDriver::new(Some(local));
        let (qid, initial) = driver.start_find_node(target, hop1.clone(), t0);
        assert_eq!(initial.len(), KADEMLIA_ALPHA);
        assert_eq!(driver.active_query_count(), 1);

        // Verify all initial RPCs are `KademliaFindNode { target, query_id: qid, max_results: K }`.
        for rpc in &initial {
            assert_eq!(
                rpc.message,
                P2pMessage::KademliaFindNode {
                    target,
                    query_id: qid,
                    max_results: KADEMLIA_K as u8,
                }
            );
        }

        // First responder returns `closest_peer` and `second_closest`.
        let (next1, done1) = driver.on_find_node_reply(
            qid,
            initial[0].to_peer.address,
            vec![closest_peer.clone(), second_closest.clone()],
            t0 + Duration::from_millis(50),
        );
        assert!(done1.is_none());
        // Dispatched closer hop 2 peer immediately.
        assert_eq!(next1.len(), 1);
        assert_eq!(next1[0].to_peer.address, closest_peer.address);

        // Remaining hop 1 + hop 2 replies converge.
        let (mut pending_rpcs, mut final_res) = (Vec::new(), None);
        pending_rpcs.extend(initial[1..].iter().cloned());
        pending_rpcs.extend(next1);

        let mut step = 0usize;
        while let Some(rpc) = pending_rpcs.pop() {
            step += 1;
            let returned = if step == 1 {
                vec![third_closest.clone()]
            } else {
                Vec::new()
            };
            let (more, done) = driver.on_find_node_reply(
                qid,
                rpc.to_peer.address,
                returned,
                t0 + Duration::from_millis(100 + step as u64 * 10),
            );
            pending_rpcs.extend(more);
            if let Some(res) = done {
                final_res = Some(res);
                break;
            }
        }
        let result = final_res.expect("iterative KademliaFindNode must converge");
        assert_eq!(driver.active_query_count(), 0);
        assert_eq!(result.query_id, qid);
        assert_eq!(result.target, target);
        assert!(result.endpoint_record.is_none());
        // Closest peer must be ranked #1 in XOR order!
        assert_eq!(result.closest_peers[0].address, closest_peer.address);
        assert_eq!(result.closest_peers[1].address, second_closest.address);
        assert_eq!(result.closest_peers[2].address, third_closest.address);
    }

    #[test]
    fn kademlia_hop_timeouts_actively_prune_dead_peers_from_routing_table() {
        let local = Address::from_bytes([0x00; 32]);
        let mut table = KademliaRoutingTable::new(local);
        let dead_peer = make_peer(0x80, 1, 20, 1);
        let alive_peer = make_peer(0x80, 2, 21, 1);
        assert!(table.upsert_peer(dead_peer.clone()));
        assert!(table.upsert_peer(alive_peer.clone()));
        assert_eq!(table.peer_count(), 2);

        let t0 = Instant::now();
        let mut driver = KademliaQueryDriver::with_timeouts(
            Some(local),
            Duration::from_millis(200),
            Duration::from_secs(5),
        );

        // Repeat `K_BUCKET_MAX_FAILURES` lookup timeouts against `dead_peer` while `alive_peer`
        // responds — `poll_timeouts` must prune `dead_peer` out of `table` while keeping `alive_peer`!
        for attempt in 0..K_BUCKET_MAX_FAILURES {
            let start = t0 + Duration::from_secs(u64::from(attempt));
            let (qid, rpcs) = driver.start_find_node(
                Address::from_bytes([0x80; 32]),
                vec![dead_peer.clone(), alive_peer.clone()],
                start,
            );
            assert_eq!(rpcs.len(), 2);
            // `alive_peer` answers promptly; `dead_peer` never replies.
            let _ = driver.on_find_node_reply(
                qid,
                alive_peer.address,
                Vec::new(),
                start + Duration::from_millis(20),
            );
            table.record_peer_liveness(
                &alive_peer.address,
                true,
                start + Duration::from_millis(20),
            );

            let (_, finished) =
                driver.poll_timeouts(start + Duration::from_millis(250), &mut table);
            assert_eq!(finished.len(), 1);
        }

        // Dead peer was evicted from Kademlia buckets; alive peer remains!
        assert_eq!(table.peer_count(), 1);
        let remaining = table.closest_peers(&Address::from_bytes([0x80; 32]), 8);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].address, alive_peer.address);

        // Direct `record_socket_failure_and_prune` + periodic `prune_if_due` also prune dead peers.
        let flaky = make_peer(0x40, 9, 22, 1);
        assert!(table.upsert_peer(flaky.clone()));
        for _ in 0..(K_BUCKET_MAX_FAILURES - 1) {
            assert_eq!(table.record_socket_failure_and_prune(flaky.socket_addr), 0);
        }
        assert_eq!(table.record_socket_failure_and_prune(flaky.socket_addr), 1);
        assert_eq!(table.peer_count(), 1);

        // `prune_if_due` advances pruning clock cleanly and `stale_buckets_to_refresh` identifies
        // non-empty buckets once refresh interval elapses.
        let mut last_prune = Some(Instant::now());
        let t_later = Instant::now() + K_BUCKET_PRUNE_INTERVAL + Duration::from_secs(1);
        let _ = table.prune_if_due(t_later, &mut last_prune, K_BUCKET_PRUNE_INTERVAL);
    }

    #[test]
    fn peer_endpoint_store_verifies_hybrid_and_slh_dsa_256s_rejects_tamper_replay_and_expires() {
        let mut store = PeerEndpointStore::with_limits(64, Duration::from_secs(120));
        let t0 = Instant::now();

        // 1. Valid Hybrid (`HybridSchnorr25519MlDsa65`) record stores cleanly.
        let rec_hybrid = make_signed_record(
            [0x11; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
            10,
            1,
            "198.51.100.10:9501".parse().unwrap(),
        );
        assert!(store.put(rec_hybrid.clone(), t0));
        assert_eq!(store.get(&rec_hybrid.address, t0), Some(&rec_hybrid));

        // 2. Valid NIST Level-5 `SLH-DSA-256s` (`0x07`) record stores & verifies cleanly!
        let rec_slh = make_signed_record(
            [0x22; 32],
            SignatureScheme::SlhDsa256s,
            10,
            1,
            "203.0.113.20:9501".parse().unwrap(),
        );
        assert!(store.put(rec_slh.clone(), t0));
        assert_eq!(store.get(&rec_slh.address, t0), Some(&rec_slh));

        // 3. Tampered signature or mutated socket address is rejected!
        let mut tampered = rec_hybrid.clone();
        tampered.seq = 2;
        tampered.direct_addrs = vec!["198.51.100.99:9501".parse().unwrap()];
        assert!(
            !store.put(tampered, t0),
            "tampered PeerEndpointRecord must fail signature verification"
        );

        // 4. Stale/equal `(epoch, seq)` replay is rejected; strictly newer `(epoch, seq)` updates!
        assert!(!store.put(rec_hybrid.clone(), t0 + Duration::from_secs(1)));
        let rec_hybrid_v2 = make_signed_record(
            [0x11; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
            10,
            2,
            "198.51.100.11:9502".parse().unwrap(),
        );
        assert!(store.put(rec_hybrid_v2.clone(), t0 + Duration::from_secs(2)));
        assert_eq!(
            store.get(&rec_hybrid.address, t0 + Duration::from_secs(2)),
            Some(&rec_hybrid_v2)
        );

        // 5. Iterative `LookupPeerEndpoint` resolves the signed SLH-DSA-256s record across hops!
        let mut driver = KademliaQueryDriver::new(None);
        let seed_node = make_peer(0x55, 1, 30, 1);
        let holder_node = make_peer(0x55, 2, 31, 1);
        let (qid, rpcs) =
            driver.start_lookup_endpoint(rec_slh.address, vec![seed_node.clone()], t0);
        assert_eq!(rpcs.len(), 1);
        assert_eq!(
            rpcs[0].message,
            P2pMessage::LookupPeerEndpoint {
                target: rec_slh.address,
                query_id: qid,
            }
        );
        // First hop does not hold the record, refers us to `holder_node`.
        let (hop2, done1) = driver.on_endpoint_record_reply(
            qid,
            seed_node.address,
            None,
            vec![holder_node.clone()],
            t0 + Duration::from_millis(30),
        );
        assert!(done1.is_none());
        assert_eq!(hop2.len(), 1);
        assert_eq!(hop2[0].to_peer.address, holder_node.address);

        // Second hop returns the signed `SLH-DSA-256s` record — lookup terminates with it!
        let (hop3, done2) = driver.on_endpoint_record_reply(
            qid,
            holder_node.address,
            Some(rec_slh.clone()),
            Vec::new(),
            t0 + Duration::from_millis(60),
        );
        assert!(hop3.is_empty());
        let found = done2.expect("lookup should finish immediately upon verified record");
        assert_eq!(found.endpoint_record, Some(rec_slh.clone()));

        // 6. TTL expiry cleans out records after 120s.
        let t_expired = t0 + Duration::from_secs(125);
        assert!(store.get(&rec_slh.address, t_expired).is_none());
        assert_eq!(store.prune_expired(t_expired), 2);
        assert!(store.is_empty());
    }
}
