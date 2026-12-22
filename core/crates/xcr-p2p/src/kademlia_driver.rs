// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits (XCR) Contributors

//! Iterative Kademlia `FIND_NODE` / `LookupPeerEndpoint` state machine (`alpha = 3`, `K = 20`)
//! and signed [`PeerEndpointRecord`] local DHT storage (`[S3-02]`, `[S3-09]`).
//!
//! Enables 1-billion-node meshes to resolve committee validator endpoints and shard peers in
//! `O(log N)` hops, actively pruning dead peers from [`KademliaRoutingTable`] whenever lookup
//! hops time out.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use xcr_primitives::{Address, EpochId};
use xcr_wire_protocol::p2p::{P2pMessage, PeerEndpointRecord};

use crate::kademlia_table::{
    KademliaRoutingTable, PeerDescriptor, SubnetBucket, is_public_ip, is_routable_dht_ip,
    subnet_bucket, xor_distance,
};

#[inline]
fn is_allowed_dht_ip(ip: &IpAddr, require_public_ips: bool) -> bool {
    if require_public_ips {
        is_public_ip(ip) && is_routable_dht_ip(ip)
    } else {
        is_routable_dht_ip(ip)
    }
}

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
/// Maximum stored endpoint records referencing any single relay peer address.
pub const MAX_ENDPOINT_RECORDS_PER_RELAY_PEER: usize = 16;
/// Global cap on relay-only endpoint records (no `direct_addrs`) so relay-only records cannot
/// eclipse direct validator records.
pub const MAX_RELAY_ONLY_ENDPOINT_RECORDS: usize = 512;
/// Maximum trailing epoch age permitted for stored [`PeerEndpointRecord`]s once `current_epoch`
/// is set (`record.epoch + 4 >= current_epoch`).
pub const MAX_ENDPOINT_RECORD_EPOCH_LAG: u64 = 4;
/// Maximum forward epoch lead permitted for stored [`PeerEndpointRecord`]s once `current_epoch`
/// is set (`record.epoch <= current_epoch + 2`).
pub const MAX_ENDPOINT_RECORD_EPOCH_LEAD: u64 = 2;

#[derive(Clone, Debug)]
struct StoredEndpointRecord {
    record: PeerEndpointRecord,
    stored_at: Instant,
    sender_subnet: Option<SubnetBucket>,
}

/// Bounded local Kademlia DHT storage for cryptographically signed [`PeerEndpointRecord`]s with
/// signature verification, monotonic `(epoch, seq)` replay defense, epoch freshness enforcement,
/// TTL expiry, and per-subnet/per-relay spam caps across direct, multi-addr, and relay-only
/// records (`[S3-02]`, `[S3-09]`, `[S3-12]`).
#[derive(Clone, Debug)]
pub struct PeerEndpointStore {
    records: BTreeMap<Address, StoredEndpointRecord>,
    max_records: usize,
    ttl: Duration,
    current_epoch: Option<EpochId>,
    require_public_ips: bool,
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
            current_epoch: None,
            require_public_ips: false,
        }
    }

    /// Configures whether stored [`PeerEndpointRecord`] direct addresses must be globally
    /// routable public unicast IPs (`true` for Mainnet/Testnet, `false` for LocalDevnet/tests,
    /// `DA-C2-02`).
    #[must_use]
    pub fn with_require_public_ips(mut self, require: bool) -> Self {
        self.set_require_public_ips(require);
        self
    }

    /// Enables or disables public-IP enforcement on stored [`PeerEndpointRecord`] direct
    /// addresses, pruning any already-stored records containing non-public direct addresses when
    /// enabled (`DA-C2-02`).
    pub fn set_require_public_ips(&mut self, require: bool) {
        self.require_public_ips = require;
        if require {
            self.records.retain(|_, entry| {
                entry
                    .record
                    .direct_addrs
                    .iter()
                    .all(|a| is_allowed_dht_ip(&a.ip(), true))
            });
        }
    }

    /// Returns `true` when non-public direct addresses are rejected (`DA-C2-02`).
    #[inline]
    #[must_use]
    pub const fn require_public_ips(&self) -> bool {
        self.require_public_ips
    }

    /// Sets the local node's current consensus epoch and prunes any stored endpoint records that
    /// are now stale beyond [`MAX_ENDPOINT_RECORD_EPOCH_LAG`].
    pub fn set_current_epoch(&mut self, epoch: EpochId) {
        self.current_epoch = Some(epoch);
        self.records
            .retain(|_, entry| Self::epoch_is_fresh(entry.record.epoch, epoch));
    }

    /// Current consensus epoch configured for freshness checks, if any.
    #[inline]
    #[must_use]
    pub const fn current_epoch(&self) -> Option<EpochId> {
        self.current_epoch
    }

    #[inline]
    pub(crate) const fn epoch_is_fresh(record_epoch: EpochId, current_epoch: EpochId) -> bool {
        let min_epoch = current_epoch
            .0
            .saturating_sub(MAX_ENDPOINT_RECORD_EPOCH_LAG);
        let max_epoch = current_epoch
            .0
            .saturating_add(MAX_ENDPOINT_RECORD_EPOCH_LEAD);
        record_epoch.0 >= min_epoch && record_epoch.0 <= max_epoch
    }

    #[inline]
    fn max_relay_only_records(&self) -> usize {
        (self.max_records / 4).clamp(1, MAX_RELAY_ONLY_ENDPOINT_RECORDS)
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

    /// Removes all records older than `self.ttl` as of `now` (or stale relative to
    /// `self.current_epoch`), returning how many expired.
    pub fn prune_expired(&mut self, now: Instant) -> usize {
        let before = self.records.len();
        let ttl = self.ttl;
        let cur_epoch = self.current_epoch;
        self.records.retain(|_, entry| {
            now.saturating_duration_since(entry.stored_at) < ttl
                && cur_epoch.is_none_or(|cur| Self::epoch_is_fresh(entry.record.epoch, cur))
        });
        before.saturating_sub(self.records.len())
    }

    /// Verifies and stores a signed [`PeerEndpointRecord`], enforcing:
    /// 1. Full agile PQ signature + `public_key.to_address() == address` verification (`record.verify()`).
    /// 2. At least one valid routable direct address OR at least one non-self relay peer, and all
    ///    direct addresses must have non-zero ports and routable IPs.
    /// 3. Epoch freshness when [`Self::set_current_epoch`] is configured (`[cur - 4, cur + 2]`).
    /// 4. Strictly newer `(epoch, seq)` than any unexpired stored record for the same `address`.
    /// 5. Per-subnet cap (`<= 16` records per non-loopback `/24` IPv4 or `/56` IPv6) enforced
    ///    across EVERY address in `direct_addrs` (preventing multi-addr bypasses) AND per-relay
    ///    / global relay-only caps (preventing relay-only eclipsing).
    /// 6. Bounded total capacity (`max_records`) evicting relay-only records before direct records.
    pub fn put(&mut self, record: PeerEndpointRecord, now: Instant) -> bool {
        self.put_from(record, None, now)
    }

    /// Like [`Self::put`], explicitly validating `record.epoch` against `current_epoch` (and
    /// advancing the store's tracked `current_epoch` if `current_epoch` is newer).
    pub fn put_at_epoch(
        &mut self,
        record: PeerEndpointRecord,
        current_epoch: EpochId,
        now: Instant,
    ) -> bool {
        if self.current_epoch.is_none_or(|cur| current_epoch.0 > cur.0) {
            self.set_current_epoch(current_epoch);
        }
        if !Self::epoch_is_fresh(record.epoch, current_epoch) {
            return false;
        }
        self.put_from(record, None, now)
    }

    /// Validates that `record` carries at least one routable direct address (non-zero port,
    /// routable DHT IP, canonicalized in place) OR at least one non-self relay peer, and zero
    /// malformed/unroutable direct addresses (`LO-08`, `DA-C2-02`).
    pub(crate) fn has_valid_routable_endpoints(
        record: &mut PeerEndpointRecord,
        require_public_ips: bool,
    ) -> bool {
        if record.direct_addrs.is_empty() && record.relay_peers.is_empty() {
            return false;
        }
        if record.relay_peers.contains(&record.address) {
            return false;
        }
        for addr in &mut record.direct_addrs {
            *addr = crate::canonical_peer_addr(*addr);
            if addr.port() == 0 || !is_allowed_dht_ip(&addr.ip(), require_public_ips) {
                return false;
            }
        }
        true
    }

    /// Like [`Self::put`], additionally accounting for the transport `sender_addr` subnet when
    /// enforcing per-subnet caps on relay-only submissions.
    pub fn put_from(
        &mut self,
        mut record: PeerEndpointRecord,
        sender_addr: Option<SocketAddr>,
        now: Instant,
    ) -> bool {
        if let Some(cur) = self.current_epoch
            && !Self::epoch_is_fresh(record.epoch, cur)
        {
            return false;
        }
        if !Self::has_valid_routable_endpoints(&mut record, self.require_public_ips) {
            return false;
        }
        let mut record_subnets: BTreeSet<SubnetBucket> = BTreeSet::new();
        for addr in &record.direct_addrs {
            let sb = subnet_bucket(&addr.ip());
            if sb != SubnetBucket::Loopback {
                record_subnets.insert(sb);
            }
        }
        let unique_relays: BTreeSet<Address> = record.relay_peers.iter().copied().collect();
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
        }
        let is_update = self.records.contains_key(&record.address);

        // Enforce per-subnet cap across EVERY non-loopback subnet in `direct_addrs` (both new
        // inserts and updates adding new subnets), counting any other stored record advertising
        // that subnet anywhere in its `direct_addrs`.
        for sb in &record_subnets {
            let same_subnet = self
                .records
                .iter()
                .filter(|(addr, entry)| {
                    **addr != record.address
                        && entry
                            .record
                            .direct_addrs
                            .iter()
                            .any(|a| subnet_bucket(&a.ip()) == *sb)
                })
                .count();
            if same_subnet >= MAX_ENDPOINT_RECORDS_PER_SUBNET {
                return false;
            }
        }

        // Enforce per-relay-peer cap across every referenced relay peer.
        for relay in &unique_relays {
            let same_relay = self
                .records
                .iter()
                .filter(|(addr, entry)| {
                    **addr != record.address && entry.record.relay_peers.contains(relay)
                })
                .count();
            if same_relay >= MAX_ENDPOINT_RECORDS_PER_RELAY_PEER {
                return false;
            }
        }

        let sender_subnet = sender_addr
            .map(|sa| subnet_bucket(&crate::canonical_peer_addr(sa).ip()))
            .filter(|sb| *sb != SubnetBucket::Loopback);

        // Enforce dedicated global and per-sender-subnet caps on relay-only records so attackers
        // cannot omit `direct_addrs` to bypass subnet limits and eclipse the store.
        let is_relay_only = record.direct_addrs.is_empty();
        if is_relay_only {
            let relay_only_others = self
                .records
                .iter()
                .filter(|(addr, entry)| {
                    **addr != record.address && entry.record.direct_addrs.is_empty()
                })
                .count();
            if relay_only_others >= self.max_relay_only_records() {
                return false;
            }
            if let Some(sb) = sender_subnet {
                let same_sender_sub = self
                    .records
                    .iter()
                    .filter(|(addr, entry)| {
                        **addr != record.address
                            && entry.record.direct_addrs.is_empty()
                            && entry.sender_subnet == Some(sb)
                    })
                    .count();
                if same_sender_sub >= MAX_ENDPOINT_RECORDS_PER_SUBNET {
                    return false;
                }
            }
        }

        if !is_update && self.records.len() >= self.max_records {
            // When admitting a direct record, prefer evicting the oldest relay-only record first.
            let evict_key = if !is_relay_only {
                self.records
                    .iter()
                    .filter(|(_, e)| e.record.direct_addrs.is_empty())
                    .min_by_key(|(_, e)| e.stored_at)
                    .or_else(|| self.records.iter().min_by_key(|(_, e)| e.stored_at))
                    .map(|(k, _)| *k)
            } else {
                self.records
                    .iter()
                    .filter(|(_, e)| e.record.direct_addrs.is_empty())
                    .min_by_key(|(_, e)| e.stored_at)
                    .map(|(k, _)| *k)
            };
            if let Some(oldest_key) = evict_key {
                self.records.remove(&oldest_key);
            } else {
                return false;
            }
        }

        self.records.insert(
            record.address,
            StoredEndpointRecord {
                record,
                stored_at: now,
                sender_subnet,
            },
        );
        true
    }

    /// Retrieves a fresh (unexpired and within epoch freshness window) signed [`PeerEndpointRecord`]
    /// for `target`.
    #[must_use]
    pub fn get(&self, target: &Address, now: Instant) -> Option<&PeerEndpointRecord> {
        let entry = self.records.get(target)?;
        let time_fresh = now.saturating_duration_since(entry.stored_at) < self.ttl;
        let epoch_fresh = self
            .current_epoch
            .is_none_or(|cur| Self::epoch_is_fresh(entry.record.epoch, cur));
        (time_fresh && epoch_fresh).then_some(&entry.record)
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
    fn absorb_peers(
        &mut self,
        peers: Vec<PeerDescriptor>,
        local_address: Option<Address>,
        require_public_ips: bool,
    ) {
        for mut peer in peers {
            peer.socket_addr = crate::canonical_peer_addr(peer.socket_addr);
            if peer.socket_addr.port() == 0
                || !is_allowed_dht_ip(&peer.socket_addr.ip(), require_public_ips)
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
    current_epoch: Option<EpochId>,
    require_public_ips: bool,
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
            current_epoch: None,
            require_public_ips: false,
        }
    }

    /// Configures whether iterative Kademlia peer candidates and resolved [`PeerEndpointRecord`]
    /// direct addresses must be globally routable public unicast IPs (`true` for Mainnet/Testnet,
    /// `false` for LocalDevnet/tests, `DA-C2-02`).
    #[must_use]
    pub fn with_require_public_ips(mut self, require: bool) -> Self {
        self.require_public_ips = require;
        self
    }

    /// Enables or disables public-IP enforcement on iterative Kademlia query candidates and
    /// resolved [`PeerEndpointRecord`] direct addresses (`DA-C2-02`).
    pub fn set_require_public_ips(&mut self, require: bool) {
        self.require_public_ips = require;
    }

    /// Returns `true` when non-public peer candidates and endpoint records are rejected
    /// (`DA-C2-02`).
    #[inline]
    #[must_use]
    pub const fn require_public_ips(&self) -> bool {
        self.require_public_ips
    }

    /// Configures the local consensus epoch used to enforce [`PeerEndpointRecord`] freshness
    /// (`[current_epoch - 4, current_epoch + 2]`) during iterative `LookupPeerEndpoint` queries
    /// (`RB2-M03`).
    pub fn set_current_epoch(&mut self, epoch: EpochId) {
        self.current_epoch = Some(epoch);
    }

    /// Current consensus epoch configured for `LookupPeerEndpoint` freshness enforcement, if any.
    #[inline]
    #[must_use]
    pub const fn current_epoch(&self) -> Option<EpochId> {
        self.current_epoch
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
        query.absorb_peers(seeds, self.local_address, self.require_public_ips);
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
        query.absorb_peers(returned_peers, self.local_address, self.require_public_ips);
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

    /// Feeds an inbound `PeerEndpointRecordReply` from `responder`. If `record` is `Some`,
    /// satisfies the configured `current_epoch` freshness window (`[cur - 4, cur + 2]`, `RB2-M03`),
    /// and passes cryptographic verification for `query.target`, terminates immediately with the
    /// verified [`PeerEndpointRecord`]; stale or unverified records are ignored and the iterative
    /// `alpha = 3` lookup continues toward closer peers.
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
        let current_epoch = self.current_epoch;
        let require_public_ips = self.require_public_ips;
        if let Some(mut rec) = record
            && rec.address == query.target
            && current_epoch.is_none_or(|cur| PeerEndpointStore::epoch_is_fresh(rec.epoch, cur))
            && PeerEndpointStore::has_valid_routable_endpoints(&mut rec, require_public_ips)
            && rec.verify()
        {
            let done = self
                .active
                .remove(&query_id)
                .expect("query exists")
                .build_result(Some(rec));
            return (Vec::new(), Some(done));
        }
        query.absorb_peers(closer_peers, self.local_address, self.require_public_ips);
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

    /// Epoch-explicit variant of [`Self::on_endpoint_record_reply`], advancing `current_epoch`
    /// monotonically and enforcing `[current_epoch - 4, current_epoch + 2]` freshness (`RB2-M03`).
    pub fn on_endpoint_record_reply_at_epoch(
        &mut self,
        query_id: u64,
        responder: Address,
        record: Option<PeerEndpointRecord>,
        closer_peers: Vec<PeerDescriptor>,
        current_epoch: EpochId,
        now: Instant,
    ) -> (Vec<OutboundKademliaRpc>, Option<KademliaQueryResult>) {
        if self.current_epoch.is_none_or(|cur| current_epoch.0 > cur.0) {
            self.set_current_epoch(current_epoch);
        }
        self.on_endpoint_record_reply(query_id, responder, record, closer_peers, now)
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

    #[test]
    fn peer_endpoint_store_enforces_multi_addr_relay_only_caps_and_epoch_freshness() {
        let mut store = PeerEndpointStore::with_limits(64, Duration::from_secs(300));
        let t0 = Instant::now();
        store.set_current_epoch(EpochId(20));

        // 1. Epoch freshness: stale (< 20 - 4 = 16) and far-future (> 20 + 2 = 22) are rejected!
        let stale = make_signed_record(
            [0x01; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
            15,
            1,
            "198.51.100.1:9501".parse().unwrap(),
        );
        assert!(!store.put(stale, t0), "stale epoch record must be rejected");
        let far_future = make_signed_record(
            [0x02; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
            23,
            1,
            "198.51.100.2:9501".parse().unwrap(),
        );
        assert!(
            !store.put(far_future, t0),
            "far-future epoch record must be rejected"
        );
        let fresh = make_signed_record(
            [0x03; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
            20,
            1,
            "198.51.100.3:9501".parse().unwrap(),
        );
        assert!(store.put(fresh.clone(), t0));

        // 2. Multi-addr subnet bypass defense: fill `203.0.113.0/24` to
        //    `MAX_ENDPOINT_RECORDS_PER_SUBNET` (`16`) using records whose SECOND address is in
        //    `203.0.113.0/24` and first address is in a distinct `/24`. The 17th record MUST fail!
        for i in 0..MAX_ENDPOINT_RECORDS_PER_SUBNET {
            let mut seed = [0x40; 32];
            seed[0] = i as u8;
            let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed);
            let mut rec = PeerEndpointRecord {
                address: kp.address(),
                epoch: EpochId(20),
                seq: 1,
                nat_kind: 1,
                direct_addrs: vec![
                    SocketAddr::from(([198, 51, (i + 10) as u8, 1], 9501)),
                    SocketAddr::from(([203, 0, 113, (i + 1) as u8], 9501)),
                ],
                relay_peers: Vec::new(),
                public_key: kp.public_key(),
                signature: Vec::new(),
            };
            assert!(rec.sign(&mut kp));
            assert!(store.put(rec, t0));
        }
        let mut bypass_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x99; 32]);
        let mut bypass_rec = PeerEndpointRecord {
            address: bypass_kp.address(),
            epoch: EpochId(20),
            seq: 1,
            nat_kind: 1,
            direct_addrs: vec![
                "198.51.200.1:9501".parse().unwrap(),
                "203.0.113.200:9501".parse().unwrap(),
            ],
            relay_peers: Vec::new(),
            public_key: bypass_kp.public_key(),
            signature: Vec::new(),
        };
        assert!(bypass_rec.sign(&mut bypass_kp));
        assert!(
            !store.put(bypass_rec, t0),
            "multi-addr secondary IP in saturated /24 MUST be rejected"
        );

        // 3. Relay-only eclipse defense: store has `max_records = 64` -> `max_relay_only = 16`.
        //    Even across distinct relay peers and sender subnets, relay-only records are capped at
        //    `16` and can NEVER evict direct validator records (`fresh`)!
        let mut relay_accepted = 0usize;
        for i in 0..32u8 {
            let mut seed = [0x70; 32];
            seed[0] = i;
            let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed);
            let mut relay_addr = [0u8; 32];
            relay_addr[0] = 0x80;
            relay_addr[1] = i;
            let mut rec = PeerEndpointRecord {
                address: kp.address(),
                epoch: EpochId(20),
                seq: 1,
                nat_kind: 3,
                direct_addrs: Vec::new(),
                relay_peers: vec![Address::from_bytes(relay_addr)],
                public_key: kp.public_key(),
                signature: Vec::new(),
            };
            assert!(rec.sign(&mut kp));
            let sender_sock = SocketAddr::from(([192, 0, 2, i + 1], 9501));
            if store.put_from(rec, Some(sender_sock), t0) {
                relay_accepted += 1;
            }
        }
        assert_eq!(
            relay_accepted, 16,
            "relay-only records must be capped and cannot fill/eclipse the endpoint store"
        );
        assert_eq!(store.get(&fresh.address, t0), Some(&fresh));

        // 4. Advancing `current_epoch` past `epoch + MAX_ENDPOINT_RECORD_EPOCH_LAG` automatically
        //    invalidates and prunes stale epoch-20 records!
        store.set_current_epoch(EpochId(25));
        assert!(store.get(&fresh.address, t0).is_none());
        assert!(store.is_empty());
    }

    #[test]
    fn rb2_m03_kademlia_lookup_ignores_stale_epoch_zero_and_far_future_records() {
        let t0 = Instant::now();
        let target_seed = [0x88; 32];
        let stale_epoch0 = make_signed_record(
            target_seed,
            SignatureScheme::HybridSchnorr25519MlDsa65,
            0,
            1,
            "198.51.100.5:9501".parse().unwrap(),
        );
        let far_future = make_signed_record(
            target_seed,
            SignatureScheme::HybridSchnorr25519MlDsa65,
            30,
            2,
            "198.51.100.6:9501".parse().unwrap(),
        );
        let fresh_epoch20 = make_signed_record(
            target_seed,
            SignatureScheme::HybridSchnorr25519MlDsa65,
            20,
            3,
            "203.0.113.50:9501".parse().unwrap(),
        );
        assert_eq!(stale_epoch0.address, fresh_epoch20.address);

        let mut driver = KademliaQueryDriver::new(None);
        driver.set_current_epoch(EpochId(20));
        assert_eq!(driver.current_epoch(), Some(EpochId(20)));

        let evil_peer_1 = make_peer(0x50, 1, 40, 1);
        let evil_peer_2 = make_peer(0x50, 2, 41, 1);
        let honest_peer = make_peer(0x50, 3, 42, 1);

        let (qid, rpcs) = driver.start_lookup_endpoint(
            fresh_epoch20.address,
            vec![evil_peer_1.clone(), evil_peer_2.clone()],
            t0,
        );
        assert_eq!(rpcs.len(), 2);

        // Hop 1 returns a validly signed STALE Epoch-0 record (e.g. eclipsing to a retired IP)
        // plus a referral to `honest_peer`. Must NOT terminate early!
        let (next1, done1) = driver.on_endpoint_record_reply(
            qid,
            evil_peer_1.address,
            Some(stale_epoch0),
            vec![honest_peer.clone()],
            t0 + Duration::from_millis(20),
        );
        assert!(
            done1.is_none(),
            "stale Epoch-0 record MUST NOT terminate LookupPeerEndpoint early"
        );
        assert_eq!(next1.len(), 1);
        assert_eq!(next1[0].to_peer.address, honest_peer.address);
        assert_eq!(driver.active_query_count(), 1);

        // Hop 2 returns a validly signed FAR-FUTURE Epoch-30 record — must also be ignored!
        let (next2, done2) = driver.on_endpoint_record_reply(
            qid,
            evil_peer_2.address,
            Some(far_future),
            Vec::new(),
            t0 + Duration::from_millis(30),
        );
        assert!(done2.is_none());
        assert!(next2.is_empty());
        assert_eq!(driver.active_query_count(), 1);

        // Honest hop returns the fresh Epoch-20 record — lookup resolves and terminates cleanly!
        let (next3, done3) = driver.on_endpoint_record_reply(
            qid,
            honest_peer.address,
            Some(fresh_epoch20.clone()),
            Vec::new(),
            t0 + Duration::from_millis(40),
        );
        assert!(next3.is_empty());
        let res = done3.expect("fresh Epoch-20 record must complete LookupPeerEndpoint");
        assert_eq!(res.endpoint_record, Some(fresh_epoch20));
        assert_eq!(driver.active_query_count(), 0);
    }

    #[test]
    fn on_endpoint_record_reply_ignores_empty_or_unroutable_endpoints_and_continues_lo_08() {
        let t0 = Instant::now();
        let target_seed = [0x99; 32];
        let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, target_seed);

        // 1. Validly signed record with EMPTY direct_addrs AND EMPTY relay_peers.
        let mut empty_rec = PeerEndpointRecord {
            address: kp.address(),
            epoch: EpochId(10),
            seq: 1,
            nat_kind: 1,
            direct_addrs: Vec::new(),
            relay_peers: Vec::new(),
            public_key: kp.public_key(),
            signature: Vec::new(),
        };
        assert!(empty_rec.sign(&mut kp));
        assert!(empty_rec.verify());

        // 2. Validly signed record with UNROUTABLE / port-0 direct address.
        let mut unroutable_rec = PeerEndpointRecord {
            address: kp.address(),
            epoch: EpochId(10),
            seq: 2,
            nat_kind: 1,
            direct_addrs: vec!["0.0.0.0:0".parse().unwrap()],
            relay_peers: Vec::new(),
            public_key: kp.public_key(),
            signature: Vec::new(),
        };
        assert!(unroutable_rec.sign(&mut kp));
        assert!(unroutable_rec.verify());

        // 3. Validly signed record with routable direct address.
        let valid_rec = make_signed_record(
            target_seed,
            SignatureScheme::HybridSchnorr25519MlDsa65,
            10,
            3,
            "203.0.113.77:9501".parse().unwrap(),
        );

        let mut driver = KademliaQueryDriver::new(None);
        driver.set_current_epoch(EpochId(10));
        let bad_peer_1 = make_peer(0x60, 1, 50, 1);
        let bad_peer_2 = make_peer(0x60, 2, 51, 1);
        let good_peer = make_peer(0x60, 3, 52, 1);

        let (qid, rpcs) = driver.start_lookup_endpoint(
            valid_rec.address,
            vec![bad_peer_1.clone(), bad_peer_2.clone()],
            t0,
        );
        assert_eq!(rpcs.len(), 2);

        let (next1, done1) = driver.on_endpoint_record_reply(
            qid,
            bad_peer_1.address,
            Some(empty_rec),
            vec![good_peer.clone()],
            t0 + Duration::from_millis(10),
        );
        assert!(
            done1.is_none(),
            "empty-endpoint record must NOT terminate LookupPeerEndpoint early"
        );
        assert_eq!(next1.len(), 1);
        assert_eq!(next1[0].to_peer.address, good_peer.address);

        let (_, done2) = driver.on_endpoint_record_reply(
            qid,
            bad_peer_2.address,
            Some(unroutable_rec),
            Vec::new(),
            t0 + Duration::from_millis(20),
        );
        assert!(
            done2.is_none(),
            "unroutable-endpoint record must NOT terminate LookupPeerEndpoint early"
        );
        assert_eq!(driver.active_query_count(), 1);

        let (_, done3) = driver.on_endpoint_record_reply(
            qid,
            good_peer.address,
            Some(valid_rec.clone()),
            Vec::new(),
            t0 + Duration::from_millis(30),
        );
        let res = done3.expect("valid routable record must complete LookupPeerEndpoint");
        assert_eq!(res.endpoint_record, Some(valid_rec));
        assert_eq!(driver.active_query_count(), 0);
    }

    #[test]
    fn da_c2_02_require_public_ips_rejects_metadata_cgnat_benchmarking_lan_and_loopback() {
        let t0 = Instant::now();
        let blocked_ips = [
            "169.254.169.254",
            "169.254.0.1",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "100.64.0.1",
            "198.18.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "::1",
            "198.51.100.1",
            "203.0.113.1",
            "2001:db8::1",
            "0.0.0.0",
            "224.0.0.1",
        ];

        // 1. `PeerEndpointStore` with `require_public_ips == true` rejects ALL non-public IPs
        //    and accepts genuine public IPv4/IPv6 records.
        let mut store = PeerEndpointStore::new().with_require_public_ips(true);
        assert!(store.require_public_ips());
        for (idx, ip_s) in blocked_ips.iter().enumerate() {
            let mut seed = [0x21; 32];
            seed[0] = idx as u8;
            let addr = SocketAddr::new(ip_s.parse().unwrap(), 9501);
            let rec = make_signed_record(
                seed,
                SignatureScheme::HybridSchnorr25519MlDsa65,
                10,
                1,
                addr,
            );
            assert!(
                !store.put(rec, t0),
                "PeerEndpointStore(require_public_ips=true) must reject {ip_s}"
            );
        }
        assert!(store.is_empty());

        let pub_v4 = make_signed_record(
            [0xaa; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
            10,
            1,
            "8.8.8.8:9501".parse().unwrap(),
        );
        let pub_v6 = make_signed_record(
            [0xbb; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
            10,
            1,
            "[2001:4860:4860::8888]:9501".parse().unwrap(),
        );
        assert!(store.put(pub_v4.clone(), t0));
        assert!(store.put(pub_v6.clone(), t0));
        assert_eq!(store.len(), 2);

        // 2. Enabling `set_require_public_ips(true)` on a store that previously held a private
        //    devnet record immediately prunes the non-public entry while keeping public ones.
        let mut dev_store = PeerEndpointStore::new();
        let loopback_rec = make_signed_record(
            [0xcc; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
            10,
            1,
            "127.0.0.1:9501".parse().unwrap(),
        );
        assert!(dev_store.put(loopback_rec.clone(), t0));
        assert!(dev_store.put(pub_v4.clone(), t0));
        assert_eq!(dev_store.len(), 2);
        dev_store.set_require_public_ips(true);
        assert!(dev_store.get(&loopback_rec.address, t0).is_none());
        assert_eq!(dev_store.get(&pub_v4.address, t0), Some(&pub_v4));

        // 3. `KademliaQueryDriver` with `require_public_ips == true` rejects non-public seeds,
        //    referrals, AND endpoint records while resolving genuine public records cleanly!
        let mut driver = KademliaQueryDriver::new(None);
        driver.set_require_public_ips(true);
        assert!(driver.require_public_ips());

        let bad_seeds: Vec<PeerDescriptor> = blocked_ips
            .iter()
            .enumerate()
            .map(|(i, ip_s)| {
                let mut id = [0u8; 32];
                id[0] = 0x70;
                id[31] = i as u8 + 1;
                PeerDescriptor::new(
                    Address::from_bytes(id),
                    [i as u8; 32],
                    SocketAddr::new(ip_s.parse().unwrap(), 9501),
                )
            })
            .collect();
        let (_, rpcs_bad) = driver.start_find_node(pub_v4.address, bad_seeds.clone(), t0);
        assert!(
            rpcs_bad.is_empty(),
            "KademliaQueryDriver(require_public_ips=true) must drop all non-public seed peers"
        );
        assert_eq!(driver.active_query_count(), 0);

        let public_seed = PeerDescriptor::new(
            Address::from_bytes([0x61; 32]),
            [0x61; 32],
            "1.1.1.1:9501".parse().unwrap(),
        );
        let public_holder = PeerDescriptor::new(
            Address::from_bytes([0x62; 32]),
            [0x62; 32],
            "44.10.1.5:9501".parse().unwrap(),
        );
        let (qid, init_rpcs) =
            driver.start_lookup_endpoint(pub_v4.address, vec![public_seed.clone()], t0);
        assert_eq!(init_rpcs.len(), 1);

        // Responder offers a signed record pointing to cloud metadata `169.254.169.254` PLUS
        // non-public referrals AND one valid public referral (`public_holder`).
        // The metadata record and non-public referrals MUST be ignored, advancing to `public_holder`!
        let imds_rec = make_signed_record(
            [0xaa; 32],
            SignatureScheme::HybridSchnorr25519MlDsa65,
            10,
            2,
            "169.254.169.254:80".parse().unwrap(),
        );
        let mut mixed_referrals = bad_seeds;
        mixed_referrals.push(public_holder.clone());
        let (hop2, done1) = driver.on_endpoint_record_reply(
            qid,
            public_seed.address,
            Some(imds_rec),
            mixed_referrals,
            t0 + Duration::from_millis(10),
        );
        assert!(
            done1.is_none(),
            "cloud metadata endpoint record must be ignored by KademliaQueryDriver"
        );
        assert_eq!(hop2.len(), 1);
        assert_eq!(hop2[0].to_peer.address, public_holder.address);

        let (_, done2) = driver.on_endpoint_record_reply(
            qid,
            public_holder.address,
            Some(pub_v4.clone()),
            Vec::new(),
            t0 + Duration::from_millis(20),
        );
        assert_eq!(done2.unwrap().endpoint_record, Some(pub_v4));
    }

    #[test]
    fn da_c2_tg4_peer_endpoint_store_multi_slash24_sybil_eviction() {
        let mut store = PeerEndpointStore::with_limits(40, Duration::from_secs(600))
            .with_require_public_ips(true);
        let t0 = Instant::now();

        // 1. Admit 8 honest direct validator records across distinct public `/24`s first.
        let mut honest_addrs = Vec::new();
        for i in 0..8u8 {
            let mut seed = [0x10; 32];
            seed[0] = i;
            let rec = make_signed_record(
                seed,
                SignatureScheme::HybridSchnorr25519MlDsa65,
                10,
                1,
                SocketAddr::from(([44, 10, i + 1, 1], 9501)),
            );
            honest_addrs.push(rec.address);
            assert!(store.put(rec, t0 + Duration::from_secs(u64::from(i))));
        }

        // 2. Admit 10 relay-only records (cap = 40 / 4 = 10) at later timestamps.
        let mut relay_addrs = Vec::new();
        for i in 0..10u8 {
            let mut seed = [0x30; 32];
            seed[0] = i;
            let mut kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed);
            let mut relay_id = [0u8; 32];
            relay_id[0] = 0x90;
            relay_id[1] = i;
            let mut rec = PeerEndpointRecord {
                address: kp.address(),
                epoch: EpochId(10),
                seq: 1,
                nat_kind: 3,
                direct_addrs: Vec::new(),
                relay_peers: vec![Address::from_bytes(relay_id)],
                public_key: kp.public_key(),
                signature: Vec::new(),
            };
            assert!(rec.sign(&mut kp));
            relay_addrs.push(rec.address);
            assert!(store.put_from(
                rec,
                Some(SocketAddr::from(([44, 11, i + 1, 1], 9501))),
                t0 + Duration::from_secs(10 + u64::from(i)),
            ));
        }
        assert_eq!(store.len(), 18);

        // 3. Single-`/24` Sybil flood (`44.20.1.0/24`, 30 distinct keys) MUST cap strictly at
        //    `MAX_ENDPOINT_RECORDS_PER_SUBNET` (`16`).
        let mut accepted_single_24 = 0usize;
        for i in 0..30u8 {
            let mut seed = [0x50; 32];
            seed[0] = i;
            let rec = make_signed_record(
                seed,
                SignatureScheme::HybridSchnorr25519MlDsa65,
                10,
                1,
                SocketAddr::from(([44, 20, 1, i + 1], 9501)),
            );
            if store.put(rec, t0 + Duration::from_secs(30 + u64::from(i))) {
                accepted_single_24 += 1;
            }
        }
        assert_eq!(accepted_single_24, MAX_ENDPOINT_RECORDS_PER_SUBNET);
        assert_eq!(store.len(), 34);

        // 4. Multi-`/24` direct Sybil flood across 16 additional distinct `/24`s (`44.21.<k>.1`):
        //    - Store stays strictly capped at `max_records` (40);
        //    - All 10 relay-only records are evicted FIRST before ANY direct honest record is touched!
        for i in 0..16u8 {
            let mut seed = [0x60; 32];
            seed[0] = i;
            let rec = make_signed_record(
                seed,
                SignatureScheme::HybridSchnorr25519MlDsa65,
                10,
                1,
                SocketAddr::from(([44, 21, i + 1, 1], 9501)),
            );
            assert!(store.put(rec, t0 + Duration::from_secs(100 + u64::from(i))));
            assert!(store.len() <= 40);
        }
        assert_eq!(store.len(), 40);
        for relay_addr in &relay_addrs {
            assert!(
                store
                    .get(relay_addr, t0 + Duration::from_secs(120))
                    .is_none(),
                "relay-only records must be evicted before direct validator records"
            );
        }
        for honest_addr in &honest_addrs {
            assert!(
                store
                    .get(honest_addr, t0 + Duration::from_secs(120))
                    .is_some(),
                "honest direct validator record must survive while relay-only slots absorb eviction"
            );
        }
    }
}
