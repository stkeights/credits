// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits (XCR) Contributors

//! Eclipse-hardened peer candidate pools and expanded subnet-diverse anchor sets (`[S3-12]`,
//! `[S3-13]`).
//!
//! Replaces small FIFO candidate lists (`256` cap) and `4`-slot anchor tables with:
//! 1. [`EclipseSafeCandidatePool`]: `4,096`-slot `new` + `4,096`-slot `tried` tables enforcing
//!    `/24` IPv4 / `/56` IPv6 subnet diversity (`<= 4` per subnet) and **subnet-diverse randomized
//!    reservoir eviction** (eliminating single-walk FIFO poisoning by high-churn Sybils).
//! 2. [`DiverseAnchorSet`]: `>= 16` distinct `/24` IPv4 or `/56` IPv6 long-standing outbound
//!    anchors persisted across restarts and immune to newcomer displacement.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xcr_primitives::Address;

use crate::kademlia_table::{SubnetBucket, is_public_ip, subnet_bucket};

/// Scaled capacity for discovered unverified candidate targets (`4,096`, replacing legacy `256`
/// FIFO cap, `[S3-13]`).
pub const DEFAULT_CANDIDATE_POOL_CAP: usize = 4_096;
/// Scaled capacity for verified long-lived (`tried`) targets (`4,096`, `[S3-13]`).
pub const DEFAULT_KNOWN_TARGETS_CAP: usize = 4_096;
/// Maximum unverified candidates admitted from any single non-loopback `/24` IPv4 or `/56` IPv6
/// subnet (`[S3-12]`, `[S3-13]`).
pub const MAX_CANDIDATES_PER_SUBNET: usize = 4;
/// Expanded anchor diversity cap (`16` distinct `/24` IPv4 or `/56` IPv6 subnets, replacing
/// legacy `MAX_ANCHORS = 4`, `[S3-13]`).
pub const DEFAULT_MAX_ANCHORS: usize = 16;
/// Minimum outbound session age before a healthy peer qualifies as an anchor (`10` minutes).
pub const DEFAULT_ANCHOR_MIN_AGE: Duration = Duration::from_secs(10 * 60);
/// Grace window (`30` minutes) before an unreachable anchor frees its slot.
pub const DEFAULT_ANCHOR_GRACE: Duration = Duration::from_secs(30 * 60);
/// Default peer-online window (`180` seconds) used for anchor health checks.
pub const DEFAULT_ANCHOR_ONLINE_WINDOW: Duration = Duration::from_secs(180);

/// Eclipse-resistant peer candidate pool separating unverified (`new`) discoveries from
/// handshake-verified (`tried`) peers, replacing FIFO eviction with subnet-diverse randomized
/// reservoir eviction (`[S3-12]`, `[S3-13]`).
#[derive(Clone, Debug)]
pub struct EclipseSafeCandidatePool {
    new_peers: Vec<SocketAddr>,
    new_set: BTreeSet<SocketAddr>,
    new_by_subnet: HashMap<SubnetBucket, Vec<SocketAddr>>,
    tried_peers: Vec<SocketAddr>,
    tried_set: BTreeSet<SocketAddr>,
    tried_by_subnet: HashMap<SubnetBucket, Vec<SocketAddr>>,
    max_new: usize,
    max_tried: usize,
    max_per_subnet: usize,
    rng_state: u64,
    total_new_seen: u64,
}

impl Default for EclipseSafeCandidatePool {
    fn default() -> Self {
        Self::new()
    }
}

impl EclipseSafeCandidatePool {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_CANDIDATE_POOL_CAP,
            DEFAULT_KNOWN_TARGETS_CAP,
            MAX_CANDIDATES_PER_SUBNET,
        )
    }

    #[must_use]
    pub fn with_limits(max_new: usize, max_tried: usize, max_per_subnet: usize) -> Self {
        let mut b = [0u8; 8];
        xcr_crypto::os_random_fill(&mut b);
        let seed = u64::from_le_bytes(b) | 1;
        Self {
            new_peers: Vec::new(),
            new_set: BTreeSet::new(),
            new_by_subnet: HashMap::new(),
            tried_peers: Vec::new(),
            tried_set: BTreeSet::new(),
            tried_by_subnet: HashMap::new(),
            max_new: max_new.max(1),
            max_tried: max_tried.max(1),
            max_per_subnet: max_per_subnet.max(1),
            rng_state: seed,
            total_new_seen: 0,
        }
    }

    /// Deterministic seed override for reproducible adversarial tests.
    #[must_use]
    pub fn with_seed(mut self, seed: u64) -> Self {
        self.rng_state = seed | 1;
        self
    }

    fn next_rand(&mut self) -> u64 {
        let mut s = self.rng_state;
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        self.rng_state = s;
        s.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    #[inline]
    #[must_use]
    pub fn new_len(&self) -> usize {
        self.new_peers.len()
    }

    #[inline]
    #[must_use]
    pub fn tried_len(&self) -> usize {
        self.tried_peers.len()
    }

    #[inline]
    #[must_use]
    pub fn total_len(&self) -> usize {
        self.new_peers.len() + self.tried_peers.len()
    }

    #[inline]
    #[must_use]
    pub fn contains(&self, addr: &SocketAddr) -> bool {
        let canon = crate::canonical_peer_addr(*addr);
        self.tried_set.contains(&canon) || self.new_set.contains(&canon)
    }

    #[inline]
    #[must_use]
    pub fn contains_tried(&self, addr: &SocketAddr) -> bool {
        self.tried_set.contains(&crate::canonical_peer_addr(*addr))
    }

    /// Inserts an unverified discovered candidate (from Mainline DHT, LAN, or `DiscoverPong`)
    /// using subnet-diverse randomized reservoir eviction (never FIFO flush!).
    pub fn insert_discovered(&mut self, addr: SocketAddr, self_bind: SocketAddr) -> bool {
        let canonical = crate::canonical_peer_addr(addr);
        let self_canon = crate::canonical_peer_addr(self_bind);
        if canonical == self_canon
            || canonical.port() == 0
            || self.tried_set.contains(&canonical)
            || self.new_set.contains(&canonical)
        {
            return false;
        }
        let sb = subnet_bucket(&canonical.ip());
        if sb != SubnetBucket::Loopback {
            let count = self.new_by_subnet.get(&sb).map_or(0, Vec::len);
            if count >= self.max_per_subnet {
                return false;
            }
        }
        self.total_new_seen = self.total_new_seen.saturating_add(1);

        if self.new_peers.len() >= self.max_new {
            // 1. Prefer evicting a random peer from the most-overrepresented non-loopback subnet
            //    (any subnet holding > 1 entry) so single-subnet clusters shrink first.
            let max_sub_len = self.new_by_subnet.values().map(Vec::len).max().unwrap_or(0);
            if max_sub_len > 1 {
                let mut heavy_subnets: Vec<SubnetBucket> = self
                    .new_by_subnet
                    .iter()
                    .filter(|(_, v)| v.len() == max_sub_len)
                    .map(|(&k, _)| k)
                    .collect();
                heavy_subnets.sort_unstable();
                let sub_pick = (self.next_rand() as usize) % heavy_subnets.len();
                let victim_sub = heavy_subnets[sub_pick];
                let list_len = self.new_by_subnet[&victim_sub].len();
                let idx_pick = (self.next_rand() as usize) % list_len;
                let victim = self.new_by_subnet[&victim_sub][idx_pick];
                self.remove_from_new(victim);
            } else {
                // 2. Classic randomized reservoir replacement (Vitter's Algorithm R): an incoming
                //    Sybil burst cannot deterministically flush older honest entries like FIFO!
                let draw = self.next_rand() % self.total_new_seen;
                if draw >= self.max_new as u64 {
                    return false;
                }
                let victim = self.new_peers[draw as usize];
                self.remove_from_new(victim);
            }
        }

        self.new_peers.push(canonical);
        self.new_set.insert(canonical);
        if sb != SubnetBucket::Loopback {
            self.new_by_subnet.entry(sb).or_default().push(canonical);
        }
        true
    }

    /// Promotes a peer that completed a mutual PQ handshake + `Hello` into the protected `tried`
    /// table (immune to unverified `new` discovery floods!).
    pub fn mark_tried(&mut self, addr: SocketAddr) -> bool {
        let canonical = crate::canonical_peer_addr(addr);
        if canonical.port() == 0 {
            return false;
        }
        self.remove_from_new(canonical);
        if self.tried_set.contains(&canonical) {
            return true;
        }
        let sb = subnet_bucket(&canonical.ip());
        if sb != SubnetBucket::Loopback {
            let count = self.tried_by_subnet.get(&sb).map_or(0, Vec::len);
            if count >= self.max_per_subnet {
                return false;
            }
        }
        if self.tried_peers.len() >= self.max_tried {
            let victim_idx = (self.next_rand() as usize) % self.tried_peers.len();
            let victim = self.tried_peers[victim_idx];
            self.remove_from_tried(victim);
        }
        self.tried_peers.push(canonical);
        self.tried_set.insert(canonical);
        if sb != SubnetBucket::Loopback {
            self.tried_by_subnet.entry(sb).or_default().push(canonical);
        }
        true
    }

    /// Removes `addr` from both `new` and `tried` tables (e.g. after exceeding dial failures).
    pub fn remove(&mut self, addr: &SocketAddr) -> bool {
        let canonical = crate::canonical_peer_addr(*addr);
        let a = self.remove_from_new(canonical);
        let b = self.remove_from_tried(canonical);
        a || b
    }

    fn remove_from_new(&mut self, addr: SocketAddr) -> bool {
        if !self.new_set.remove(&addr) {
            return false;
        }
        if let Some(pos) = self.new_peers.iter().position(|&a| a == addr) {
            self.new_peers.swap_remove(pos);
        }
        let sb = subnet_bucket(&addr.ip());
        if sb != SubnetBucket::Loopback
            && let Some(v) = self.new_by_subnet.get_mut(&sb)
        {
            v.retain(|&a| a != addr);
            if v.is_empty() {
                self.new_by_subnet.remove(&sb);
            }
        }
        true
    }

    fn remove_from_tried(&mut self, addr: SocketAddr) -> bool {
        if !self.tried_set.remove(&addr) {
            return false;
        }
        if let Some(pos) = self.tried_peers.iter().position(|&a| a == addr) {
            self.tried_peers.swap_remove(pos);
        }
        let sb = subnet_bucket(&addr.ip());
        if sb != SubnetBucket::Loopback
            && let Some(v) = self.tried_by_subnet.get_mut(&sb)
        {
            v.retain(|&a| a != addr);
            if v.is_empty() {
                self.tried_by_subnet.remove(&sb);
            }
        }
        true
    }

    /// Returns up to `limit` subnet-diverse dial targets, prioritizing `tried` peers first (at
    /// least half of `limit` when available) blended with randomized `new` candidates.
    #[must_use]
    pub fn sample_dial_targets(&self, limit: usize, entropy: &[u8; 32]) -> Vec<SocketAddr> {
        if limit == 0 {
            return Vec::new();
        }
        let tried_quota = (limit.div_ceil(2)).min(self.tried_peers.len());
        let mut out =
            crate::kademlia_table::varied_sample(&self.tried_peers, tried_quota, Some(1), entropy);
        let remaining = limit.saturating_sub(out.len());
        if remaining > 0 {
            let new_sample =
                crate::kademlia_table::varied_sample(&self.new_peers, remaining, Some(1), entropy);
            for addr in new_sample {
                if !out.contains(&addr) && out.len() < limit {
                    out.push(addr);
                }
            }
        }
        // Fill any remaining budget from remaining tried peers if `new` was sparse.
        if out.len() < limit {
            let extra_tried =
                crate::kademlia_table::varied_sample(&self.tried_peers, limit, Some(2), entropy);
            for addr in extra_tried {
                if !out.contains(&addr) && out.len() < limit {
                    out.push(addr);
                }
            }
        }
        out
    }

    /// Returns count of distinct non-loopback `/24` IPv4 and `/56` IPv6 subnets represented in `new`.
    #[must_use]
    pub fn distinct_new_subnets(&self) -> usize {
        self.new_by_subnet.len()
    }
}

/// Snapshot of an established peer session used by [`DiverseAnchorSet::refresh`].
#[derive(Clone, Copy, Debug)]
pub struct AnchorSessionView {
    pub addr: SocketAddr,
    pub identity: Address,
    pub outbound: bool,
    pub greeted: bool,
    pub since: Instant,
    pub last_heard: Instant,
}

impl AnchorSessionView {
    fn healthy(&self, now: Instant, online_window: Duration) -> bool {
        self.greeted && now.saturating_duration_since(self.last_heard) < online_window
    }
}

/// One persistent long-standing outbound anchor peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorEntry {
    pub addr: SocketAddr,
    pub identity: Address,
    pub last_ok: Instant,
}

/// Expanded eclipse-hardened anchor table retaining up to `max_anchors` (default `16`) outbound
/// peers strictly spread across distinct `/24` IPv4 or `/56` IPv6 subnets (`[S3-12]`, `[S3-13]`).
#[derive(Clone, Debug)]
pub struct DiverseAnchorSet {
    anchors: Vec<AnchorEntry>,
    max_anchors: usize,
    min_age: Duration,
    grace: Duration,
    online_window: Duration,
}

impl Default for DiverseAnchorSet {
    fn default() -> Self {
        Self::new()
    }
}

impl DiverseAnchorSet {
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(
            DEFAULT_MAX_ANCHORS,
            DEFAULT_ANCHOR_MIN_AGE,
            DEFAULT_ANCHOR_GRACE,
            DEFAULT_ANCHOR_ONLINE_WINDOW,
        )
    }

    #[must_use]
    pub fn with_config(
        max_anchors: usize,
        min_age: Duration,
        grace: Duration,
        online_window: Duration,
    ) -> Self {
        Self {
            anchors: Vec::new(),
            max_anchors: max_anchors.max(1),
            min_age,
            grace,
            online_window,
        }
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    #[inline]
    #[must_use]
    pub fn max_anchors(&self) -> usize {
        self.max_anchors
    }

    #[must_use]
    pub fn addrs(&self) -> Vec<SocketAddr> {
        self.anchors.iter().map(|a| a.addr).collect()
    }

    #[must_use]
    pub fn entries(&self) -> &[AnchorEntry] {
        &self.anchors
    }

    #[must_use]
    pub fn contains(&self, addr: &SocketAddr) -> bool {
        let canon = crate::canonical_peer_addr(*addr);
        self.anchors.iter().any(|a| a.addr == canon)
    }

    fn public_subnet(addr: &SocketAddr) -> Option<SubnetBucket> {
        is_public_ip(&addr.ip()).then(|| subnet_bucket(&addr.ip()))
    }

    /// Parses persisted `addr identity_hex` lines, enforcing uniqueness and at most one anchor per
    /// public `/24` IPv4 or `/56` IPv6 subnet up to `max_anchors`.
    #[must_use]
    pub fn from_text(text: &str, now: Instant) -> Self {
        let mut set = Self::new();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(addr_s), Some(id_s), None) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let (Ok(raw_addr), Some(id_bytes)) = (
                addr_s.parse::<SocketAddr>(),
                xcr_primitives::decode_hex_array::<32>(id_s),
            ) else {
                continue;
            };
            let addr = crate::canonical_peer_addr(raw_addr);
            if addr.port() == 0 {
                continue;
            }
            let identity = Address::from_bytes(id_bytes);
            if set.anchors.len() >= set.max_anchors {
                break;
            }
            if set
                .anchors
                .iter()
                .any(|a| a.addr == addr || a.identity == identity)
            {
                continue;
            }
            if let Some(sb) = Self::public_subnet(&addr)
                && set
                    .anchors
                    .iter()
                    .any(|a| Self::public_subnet(&a.addr) == Some(sb))
            {
                continue;
            }
            set.anchors.push(AnchorEntry {
                addr,
                identity,
                last_ok: now,
            });
        }
        set
    }

    #[must_use]
    pub fn to_text(&self) -> String {
        self.anchors
            .iter()
            .map(|a| format!("{} {}\n", a.addr, xcr_primitives::hex_encode(&a.identity.0)))
            .collect()
    }

    /// Refreshes anchor health from live `sessions`, dropping anchors only on identity mismatch or
    /// after `grace` silence, and filling free slots with longest-standing healthy outbound peers
    /// from distinct `/24` IPv4 or `/56` IPv6 subnets. Returns `(dropped_addrs, changed)`.
    pub fn refresh(
        &mut self,
        sessions: &[AnchorSessionView],
        now: Instant,
    ) -> (Vec<SocketAddr>, bool) {
        let by_addr: BTreeMap<SocketAddr, &AnchorSessionView> = sessions
            .iter()
            .map(|s| (crate::canonical_peer_addr(s.addr), s))
            .collect();

        let mut dropped = Vec::new();
        let mut changed = false;

        let grace = self.grace;
        let online_window = self.online_window;
        let mut kept = Vec::with_capacity(self.anchors.len());
        for mut anchor in self.anchors.drain(..) {
            if let Some(view) = by_addr.get(&anchor.addr) {
                if view.identity != anchor.identity {
                    dropped.push(anchor.addr);
                    changed = true;
                    continue;
                }
                if view.outbound && view.healthy(now, online_window) {
                    anchor.last_ok = now;
                }
            }
            if now.saturating_duration_since(anchor.last_ok) > grace {
                dropped.push(anchor.addr);
                changed = true;
                continue;
            }
            kept.push(anchor);
        }
        self.anchors = kept;

        if self.anchors.len() < self.max_anchors {
            let mut eligible: Vec<&AnchorSessionView> = sessions
                .iter()
                .filter(|s| {
                    s.outbound
                        && s.healthy(now, online_window)
                        && now.saturating_duration_since(s.since) >= self.min_age
                })
                .collect();
            // Longest-standing healthy outbound peers first.
            eligible.sort_by_key(|s| (s.since, crate::canonical_peer_addr(s.addr)));

            for cand in eligible {
                if self.anchors.len() >= self.max_anchors {
                    break;
                }
                let addr = crate::canonical_peer_addr(cand.addr);
                if self
                    .anchors
                    .iter()
                    .any(|a| a.addr == addr || a.identity == cand.identity)
                {
                    continue;
                }
                if let Some(sb) = Self::public_subnet(&addr)
                    && self
                        .anchors
                        .iter()
                        .any(|a| Self::public_subnet(&a.addr) == Some(sb))
                {
                    continue;
                }
                self.anchors.push(AnchorEntry {
                    addr,
                    identity: cand.identity,
                    last_ok: now,
                });
                changed = true;
            }
        }

        (dropped, changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn v4(octets: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port)
    }

    fn v6(segments: [u16; 8], port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(segments)), port)
    }

    #[test]
    fn eclipse_safe_candidate_pool_enforces_4096_cap_subnet_diversity_and_resists_sybil_churn() {
        let mut pool = EclipseSafeCandidatePool::new().with_seed(0x5a5a_1234_9999_0001);
        let self_bind = v4([198, 51, 255, 254], 9501);

        // Insert 256 honest candidates spread across 256 distinct /24 subnets.
        let mut honest = Vec::new();
        for s in 0..256u16 {
            let addr = v4([198, 51, (s & 0xff) as u8, 10], 9501);
            assert!(pool.insert_discovered(addr, self_bind));
            honest.push(addr);
        }
        // Promote the first 16 honest peers to `tried`.
        for &a in &honest[..16] {
            assert!(pool.mark_tried(a));
        }
        assert_eq!(pool.tried_len(), 16);
        assert_eq!(pool.new_len(), 240);

        // Single /24 Sybil flood: capped at `MAX_CANDIDATES_PER_SUBNET` (4) regardless of how many
        // IPs the attacker owns inside that /24!
        let mut accepted_same_slash24 = 0usize;
        for host in 1..=200u8 {
            if pool.insert_discovered(v4([203, 0, 113, host], 9501), self_bind) {
                accepted_same_slash24 += 1;
            }
        }
        assert_eq!(accepted_same_slash24, MAX_CANDIDATES_PER_SUBNET);

        // Same check for IPv6 /56 subnet cap!
        let mut accepted_same_slash56 = 0usize;
        for host in 1..=32u16 {
            if pool.insert_discovered(
                v6([0x2001, 0x0db8, 0x0042, 0x1100, 0, 0, 0, host], 9501),
                self_bind,
            ) {
                accepted_same_slash56 += 1;
            }
        }
        assert_eq!(accepted_same_slash56, MAX_CANDIDATES_PER_SUBNET);

        // High-churn Sybil flood across 6,000 distinct /24 subnets (exceeding 4,096 capacity).
        // Under legacy FIFO eviction (`256`-entry cap), 100% of honest peers would be wiped out;
        // with subnet-diverse randomized reservoir eviction + 4,096 cap, both `tried` peers (100%)
        // and a large fraction of honest `new` peers MUST survive!
        for i in 0..6_000u32 {
            let b = ((i >> 8) & 0x7f) as u8 + 1;
            let c = (i & 0xff) as u8;
            let sybil = v4([45, b, c, 7], 9501);
            let _ = pool.insert_discovered(sybil, self_bind);
        }
        assert!(pool.new_len() <= DEFAULT_CANDIDATE_POOL_CAP);
        assert_eq!(pool.new_len(), DEFAULT_CANDIDATE_POOL_CAP);

        // 100% of tried peers survived untouched.
        for &a in &honest[..16] {
            assert!(
                pool.contains(&a),
                "tried honest peer {a} must never be evicted by new flood"
            );
        }
        // Substantial fraction of the 240 older honest `new` peers survived (FIFO would leave 0!).
        let surviving_new_honest = honest[16..].iter().filter(|a| pool.contains(a)).count();
        assert!(
            surviving_new_honest > 50,
            "randomized eviction should preserve many older honest candidates, got {surviving_new_honest}"
        );

        // `sample_dial_targets` returns diverse peers across `/24` & `/56` subnets, prioritizing
        // `tried` peers first.
        let sample = pool.sample_dial_targets(64, &[0x42; 32]);
        assert_eq!(sample.len(), 64);
        let mut seen_subnets = std::collections::HashSet::new();
        for s in &sample {
            assert!(
                seen_subnets.insert(crate::subnet_bucket(&s.ip())),
                "duplicate subnet in diverse sample: {s}"
            );
        }
    }

    #[test]
    fn diverse_anchor_set_pins_16_distinct_slash24_and_slash56_anchors_and_persists() {
        let t0 = Instant::now();
        let t_mature = t0 + Duration::from_secs(3600);
        let mut anchors = DiverseAnchorSet::default();
        assert_eq!(anchors.max_anchors(), DEFAULT_MAX_ANCHORS);
        assert_eq!(DEFAULT_MAX_ANCHORS, 16);

        // Build 20 healthy outbound sessions: 10 distinct IPv4 /24s, 6 distinct IPv6 /56s,
        // PLUS 4 duplicate-subnet peers that must NOT consume extra anchor slots.
        let mut sessions = Vec::new();
        for i in 0..10u8 {
            sessions.push(AnchorSessionView {
                addr: v4([198, 51, i, 10], 9501),
                identity: Address::from_bytes([i + 1; 32]),
                outbound: true,
                greeted: true,
                since: t0,
                last_heard: t_mature,
            });
            if i < 2 {
                // Same /24 as `i`, different host IP: must be rejected for anchor diversity.
                sessions.push(AnchorSessionView {
                    addr: v4([198, 51, i, 99], 9501),
                    identity: Address::from_bytes([0x80 + i; 32]),
                    outbound: true,
                    greeted: true,
                    since: t0,
                    last_heard: t_mature,
                });
            }
        }
        for i in 0..6u16 {
            sessions.push(AnchorSessionView {
                addr: v6([0x2606, 0x4700, 0x1000, i << 8, 0, 0, 0, 1], 9501),
                identity: Address::from_bytes([0x20 + i as u8; 32]),
                outbound: true,
                greeted: true,
                since: t0,
                last_heard: t_mature,
            });
            if i < 2 {
                // Same /56 as `i`, different host suffix: must be rejected!
                sessions.push(AnchorSessionView {
                    addr: v6(
                        [0x2606, 0x4700, 0x1000, (i << 8) | 0x00ff, 0, 0, 0, 2],
                        9501,
                    ),
                    identity: Address::from_bytes([0x90 + i as u8; 32]),
                    outbound: true,
                    greeted: true,
                    since: t0,
                    last_heard: t_mature,
                });
            }
        }

        let (dropped, changed) = anchors.refresh(&sessions, t_mature);
        assert!(dropped.is_empty());
        assert!(changed);
        assert_eq!(anchors.len(), 16);

        // Verify all 16 anchors occupy 16 strictly distinct /24 or /56 subnets.
        let unique_subnets: std::collections::HashSet<_> = anchors
            .entries()
            .iter()
            .map(|e| crate::subnet_bucket(&e.addr.ip()))
            .collect();
        assert_eq!(unique_subnets.len(), 16);

        // Text serialization round-trip preserves all 16 anchors & identities.
        let encoded = anchors.to_text();
        let reloaded = DiverseAnchorSet::from_text(&encoded, t_mature);
        assert_eq!(reloaded.len(), 16);
        assert_eq!(reloaded.addrs(), anchors.addrs());

        // Identity mismatch immediately drops a compromised anchor.
        let mut tampered = sessions.clone();
        tampered[0].identity = Address::from_bytes([0xee; 32]);
        let (dropped2, changed2) = anchors.refresh(&tampered, t_mature + Duration::from_secs(1));
        assert!(changed2);
        assert_eq!(dropped2, vec![v4([198, 51, 0, 10], 9501)]);
    }
}
