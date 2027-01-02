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

//! **Kademlia 256-Bit XOR Routing Table** and subnet-diverse peer sampling.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use xcr_primitives::Address;

/// Maximum peers retained per Kademlia prefix bucket (`k = 16`).
pub const K_BUCKET_SIZE: usize = 16;

/// Duration after which an unrefreshed contact in a full Kademlia bucket becomes stale and
/// eligible for liveness eviction when a fresh contact arrives (`H-1`).
pub const K_BUCKET_STALE_AFTER: Duration = Duration::from_secs(15 * 60);

/// Consecutive failed liveness probes after which a bucket contact is marked unresponsive and
/// immediately eligible for eviction when the bucket is full (`H-1`).
pub const K_BUCKET_MAX_FAILURES: u32 = 3;

/// Default periodic pruning interval for removing dead/stale peers from Kademlia k-buckets (`[S3-09]`).
pub const K_BUCKET_PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// Default Kademlia bucket refresh interval (`15` minutes) for stale prefix buckets (`[S3-09]`).
pub const K_BUCKET_REFRESH_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// Canonical aligned subnet bucket (`[S3-12]`): IPv4 `/24` (including IPv4-mapped IPv6
/// `::ffff:a.b.c.d`) and IPv6 `/56` (subscriber prefix granularity), eliminating the `/16` vs `/24`
/// mismatch and ending nation-scale CGNAT and IPv6 `/32` ISP collateral DoS while exempting
/// loopback and unspecified addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubnetBucket {
    Loopback,
    V4Slash24([u8; 3]),
    V6Slash56([u8; 7]),
}

impl SubnetBucket {
    /// Classifies `ip` into its aligned `/24` IPv4 or `/56` IPv6 subnet bucket.
    #[must_use]
    pub fn of_ip(ip: IpAddr) -> Self {
        let canonical = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };
        if canonical.is_loopback() || canonical.is_unspecified() {
            return Self::Loopback;
        }
        match canonical {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4Slash24([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                Self::V6Slash56([o[0], o[1], o[2], o[3], o[4], o[5], o[6]])
            }
        }
    }

    /// Classifies `addr` into its aligned `/24` IPv4 or `/56` IPv6 subnet bucket.
    #[must_use]
    pub fn of_socket(addr: SocketAddr) -> Self {
        Self::of_ip(crate::transport::canonical_peer_addr(addr).ip())
    }
}

/// Classifies `ip` into its aligned [`SubnetBucket`] (`/24` IPv4 or `/56` IPv6, `[S3-12]`).
#[inline]
#[must_use]
pub fn subnet_bucket(ip: &IpAddr) -> SubnetBucket {
    SubnetBucket::of_ip(*ip)
}

pub use xcr_wire_protocol::peer::{PeerDescriptor, decode_socket_addr, encode_socket_addr};

/// Computes the 256-bit Kademlia XOR distance `a ^ b`.
pub fn xor_distance(a: &Address, b: &Address) -> [u8; 32] {
    let mut dist = [0u8; 32];
    for i in 0..32 {
        dist[i] = a.0[i] ^ b.0[i];
    }
    dist
}

/// Returns the Kademlia bucket index (`0..256` by common prefix length), or `None` if `a == b`.
#[inline]
pub fn bucket_index(local: &Address, remote: &Address) -> Option<usize> {
    for i in 0..32 {
        let diff = local.0[i] ^ remote.0[i];
        if diff != 0 {
            let leading = i * 8 + diff.leading_zeros() as usize;
            return Some(255 - leading);
        }
    }
    None
}

#[derive(Clone, Debug)]
struct BucketEntry {
    peer: PeerDescriptor,
    last_seen: Instant,
    failed_probes: u32,
}

/// Kademlia 256-bucket XOR routing table for decentralized peer discovery without central servers.
#[derive(Clone, Debug)]
pub struct KademliaRoutingTable {
    local_address: Address,
    buckets: Vec<Vec<BucketEntry>>,
    /// 256-bit occupancy bitmap (`word = bucket / 64`, `bit = bucket % 64`) enabling `O(K log K)`
    /// XOR-nearest bucket traversal in [`Self::closest_peers`] without scanning empty buckets.
    non_empty_buckets: [u64; 4],
    require_public_ips: bool,
}

/// Maximum public peers sharing the same IPv4 `/24` or IPv6 `/56` subnet in a single Kademlia bucket.
pub const MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET: usize = 2;

impl KademliaRoutingTable {
    pub fn new(local_address: Address) -> Self {
        Self {
            local_address,
            buckets: vec![Vec::new(); 256],
            non_empty_buckets: [0u64; 4],
            require_public_ips: false,
        }
    }

    /// Configures whether routing-table contacts must carry globally routable public unicast IPs
    /// (`true` for Mainnet/Testnet, `false` for LocalDevnet/tests, `DA-C2-02`).
    #[must_use]
    pub fn with_require_public_ips(mut self, require: bool) -> Self {
        self.set_require_public_ips(require);
        self
    }

    /// Enables or disables public-IP enforcement on routing-table contacts, pruning any existing
    /// non-public contacts when enabled (`DA-C2-02`).
    pub fn set_require_public_ips(&mut self, require: bool) {
        self.require_public_ips = require;
        if require {
            for idx in 0..256 {
                let bucket = &mut self.buckets[idx];
                if !bucket.is_empty() {
                    bucket.retain(|e| {
                        let ip = e.peer.socket_addr.ip();
                        is_public_ip(&ip) && is_routable_dht_ip(&ip)
                    });
                    if bucket.is_empty() {
                        self.set_bucket_occupied(idx, false);
                    }
                }
            }
        }
    }

    /// Returns `true` when non-public IP addresses are rejected by this routing table (`DA-C2-02`).
    #[inline]
    #[must_use]
    pub const fn require_public_ips(&self) -> bool {
        self.require_public_ips
    }

    #[inline]
    pub const fn local_address(&self) -> Address {
        self.local_address
    }

    #[inline]
    fn set_bucket_occupied(&mut self, idx: usize, occupied: bool) {
        let word = idx / 64;
        let bit = 1u64 << (idx % 64);
        if occupied {
            self.non_empty_buckets[word] |= bit;
        } else {
            self.non_empty_buckets[word] &= !bit;
        }
    }

    /// Looks up a known peer in its exact Kademlia XOR bucket in `O(1)` (`<= 16` entries).
    #[inline]
    pub fn get_peer(&self, addr: &Address) -> Option<PeerDescriptor> {
        let idx = bucket_index(&self.local_address, addr)?;
        self.buckets[idx]
            .iter()
            .find(|e| &e.peer.address == addr)
            .map(|e| e.peer.clone())
    }

    /// Inserts or refreshes `peer` in its corresponding XOR distance bucket at `Instant::now()`,
    /// enforcing per-bucket subnet diversity (`<= 2` public peers per `/24` IPv4 or `/56` IPv6)
    /// and evicting the oldest unresponsive/stale contact if the bucket is full (`H-1`, `[S3-12]`).
    pub fn upsert_peer(&mut self, peer: PeerDescriptor) -> bool {
        self.upsert_peer_at(peer, Instant::now())
    }

    /// Deterministic-clock version of [`Self::upsert_peer`] for liveness eviction and tests (`H-1`).
    pub fn upsert_peer_at(&mut self, mut peer: PeerDescriptor, now: Instant) -> bool {
        peer.socket_addr = crate::transport::canonical_peer_addr(peer.socket_addr);
        let peer_ip = peer.socket_addr.ip();
        if peer.socket_addr.port() == 0
            || !is_routable_dht_ip(&peer_ip)
            || (self.require_public_ips && !is_public_ip(&peer_ip))
        {
            return false;
        }
        let Some(idx) = bucket_index(&self.local_address, &peer.address) else {
            return false; // Ignore self
        };
        let peer_subnet = subnet_bucket(&peer_ip);
        let enforce_subnet_cap = peer_subnet != SubnetBucket::Loopback;

        let bucket = &mut self.buckets[idx];
        if let Some(existing_pos) = bucket.iter().position(|e| e.peer.address == peer.address) {
            if enforce_subnet_cap {
                let others_in_range = bucket
                    .iter()
                    .enumerate()
                    .filter(|(i, e)| {
                        *i != existing_pos && subnet_bucket(&e.peer.socket_addr.ip()) == peer_subnet
                    })
                    .count();
                if others_in_range >= MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET {
                    return false;
                }
            }
            // Refresh and move to tail (most-recently-seen).
            bucket.remove(existing_pos);
            bucket.push(BucketEntry {
                peer,
                last_seen: now,
                failed_probes: 0,
            });
            return true;
        }

        let same_range_count = if enforce_subnet_cap {
            bucket
                .iter()
                .filter(|e| subnet_bucket(&e.peer.socket_addr.ip()) == peer_subnet)
                .count()
        } else {
            0
        };

        if bucket.len() < K_BUCKET_SIZE {
            if enforce_subnet_cap && same_range_count >= MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET {
                return false;
            }
            bucket.push(BucketEntry {
                peer,
                last_seen: now,
                failed_probes: 0,
            });
            self.set_bucket_occupied(idx, true);
            return true;
        }

        // Bucket is full: evict the oldest unresponsive (`failed_probes >= K_BUCKET_MAX_FAILURES`)
        // or stale (`now - last_seen >= K_BUCKET_STALE_AFTER`) contact whose removal keeps the
        // subnet diversity cap satisfied. Fresh, responsive long-lived contacts are preserved.
        let can_replace = |entry: &BucketEntry| -> bool {
            if !enforce_subnet_cap || same_range_count < MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET {
                return true;
            }
            subnet_bucket(&entry.peer.socket_addr.ip()) == peer_subnet
        };
        let victim_pos = bucket
            .iter()
            .enumerate()
            .filter(|(_, e)| e.failed_probes >= K_BUCKET_MAX_FAILURES && can_replace(e))
            .min_by_key(|(_, e)| (std::cmp::Reverse(e.failed_probes), e.last_seen))
            .map(|(i, _)| i)
            .or_else(|| {
                bucket
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| {
                        now.saturating_duration_since(e.last_seen) >= K_BUCKET_STALE_AFTER
                            && can_replace(e)
                    })
                    .min_by_key(|(_, e)| e.last_seen)
                    .map(|(i, _)| i)
            });

        let Some(victim_pos) = victim_pos else {
            return false;
        };
        bucket.remove(victim_pos);
        bucket.push(BucketEntry {
            peer,
            last_seen: now,
            failed_probes: 0,
        });
        true
    }

    /// Marks `addr` as freshly responsive, resetting its failure counter and moving it to the
    /// most-recently-seen tail of its bucket.
    pub fn mark_peer_seen(&mut self, addr: &Address) -> bool {
        self.mark_peer_seen_at(addr, Instant::now())
    }

    /// Deterministic-clock version of [`Self::mark_peer_seen`].
    pub fn mark_peer_seen_at(&mut self, addr: &Address, now: Instant) -> bool {
        let Some(idx) = bucket_index(&self.local_address, addr) else {
            return false;
        };
        let bucket = &mut self.buckets[idx];
        let Some(pos) = bucket.iter().position(|e| &e.peer.address == addr) else {
            return false;
        };
        let mut entry = bucket.remove(pos);
        entry.last_seen = now;
        entry.failed_probes = 0;
        bucket.push(entry);
        true
    }

    /// Records a failed contact/liveness probe for `addr`. Returns `true` once the peer reaches
    /// [`K_BUCKET_MAX_FAILURES`] and becomes eligible for immediate eviction on bucket pressure.
    pub fn record_peer_failure(&mut self, addr: &Address) -> bool {
        let Some(idx) = bucket_index(&self.local_address, addr) else {
            return false;
        };
        let Some(entry) = self.buckets[idx]
            .iter_mut()
            .find(|e| &e.peer.address == addr)
        else {
            return false;
        };
        entry.failed_probes = entry.failed_probes.saturating_add(1);
        entry.failed_probes >= K_BUCKET_MAX_FAILURES
    }

    /// Active liveness failure tracking (`[S3-09]`): increments `addr`'s failure count and
    /// immediately evicts it from its k-bucket once `failed_probes >= K_BUCKET_MAX_FAILURES`,
    /// returning `true` when the dead peer was pruned.
    pub fn record_peer_failure_and_prune(&mut self, addr: &Address) -> bool {
        let Some(idx) = bucket_index(&self.local_address, addr) else {
            return false;
        };
        let bucket = &mut self.buckets[idx];
        let Some(pos) = bucket.iter().position(|e| &e.peer.address == addr) else {
            return false;
        };
        bucket[pos].failed_probes = bucket[pos].failed_probes.saturating_add(1);
        if bucket[pos].failed_probes >= K_BUCKET_MAX_FAILURES {
            bucket.remove(pos);
            if bucket.is_empty() {
                self.set_bucket_occupied(idx, false);
            }
            true
        } else {
            false
        }
    }

    /// Records a dial/keepalive failure by `socket_addr` and immediately evicts any matching
    /// k-bucket contact that reaches [`K_BUCKET_MAX_FAILURES`] (`[S3-09]`). Returns how many
    /// dead entries were pruned.
    pub fn record_socket_failure_and_prune(&mut self, socket_addr: SocketAddr) -> usize {
        let target = crate::transport::canonical_peer_addr(socket_addr);
        let mut pruned = 0usize;
        for (w, mut mask) in self.non_empty_buckets.into_iter().enumerate() {
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let idx = w * 64 + bit;
                let bucket = &mut self.buckets[idx];
                let mut i = 0usize;
                while i < bucket.len() {
                    if bucket[i].peer.socket_addr == target {
                        bucket[i].failed_probes = bucket[i].failed_probes.saturating_add(1);
                        if bucket[i].failed_probes >= K_BUCKET_MAX_FAILURES {
                            bucket.remove(i);
                            pruned += 1;
                            continue;
                        }
                    }
                    i += 1;
                }
                if bucket.is_empty() {
                    self.set_bucket_occupied(idx, false);
                }
            }
        }
        pruned
    }

    /// Records either a live response (`responded == true`) or a probe failure (`responded == false`),
    /// actively pruning dead peers that hit [`K_BUCKET_MAX_FAILURES`] (`[S3-09]`).
    pub fn record_peer_liveness(&mut self, addr: &Address, responded: bool, now: Instant) -> bool {
        if responded {
            self.mark_peer_seen_at(addr, now)
        } else {
            self.record_peer_failure_and_prune(addr)
        }
    }

    /// Runs [`Self::prune_stale_at`] when at least `interval` has elapsed since `last_prune`,
    /// updating `last_prune` and returning the number of evicted dead/stale peers (`[S3-09]`).
    pub fn prune_if_due(
        &mut self,
        now: Instant,
        last_prune: &mut Option<Instant>,
        interval: Duration,
    ) -> usize {
        if last_prune.is_some_and(|t| now.saturating_duration_since(t) < interval) {
            return 0;
        }
        *last_prune = Some(now);
        self.prune_stale_at(now)
    }

    /// Returns indices of non-empty buckets that have not been refreshed within `refresh_after`
    /// (suitable for periodic Kademlia bucket-refresh `FIND_NODE` walks, `[S3-09]`).
    pub fn stale_buckets_to_refresh(
        &self,
        now: Instant,
        bucket_last_refreshed: &[Option<Instant>; 256],
        refresh_after: Duration,
    ) -> Vec<usize> {
        let mut stale = Vec::new();
        for (w, &word) in self.non_empty_buckets.iter().enumerate() {
            let mut mask = word;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let idx = w * 64 + bit;
                let needs = bucket_last_refreshed[idx]
                    .is_none_or(|t| now.saturating_duration_since(t) >= refresh_after);
                if needs {
                    stale.push(idx);
                }
            }
        }
        stale
    }

    /// Generates a deterministic target [`Address`] guaranteed to fall inside `bucket_idx` (`0..256`)
    /// relative to `local`, using `entropy` for bits below `bucket_idx`.
    #[must_use]
    pub fn random_target_in_bucket(
        local: &Address,
        bucket_idx: usize,
        entropy: &[u8; 32],
    ) -> Address {
        let idx = bucket_idx.min(255);
        let leading_same = 255 - idx;
        let mut out = local.0;
        let flip_byte = leading_same / 8;
        let flip_bit = 7 - (leading_same % 8);
        // Flip the exact diverging bit at `leading_same`.
        out[flip_byte] ^= 1u8 << flip_bit;
        // Randomize all lower-significance bits in `flip_byte` below `flip_bit`.
        let lower_mask = (1u8 << flip_bit).wrapping_sub(1);
        out[flip_byte] = (out[flip_byte] & !lower_mask) | (entropy[flip_byte] & lower_mask);
        // Randomize all subsequent bytes.
        out[(flip_byte + 1)..32].copy_from_slice(&entropy[(flip_byte + 1)..32]);
        Address::from_bytes(out)
    }

    /// Explicitly removes `addr` from its bucket.
    pub fn remove_peer(&mut self, addr: &Address) -> bool {
        let Some(idx) = bucket_index(&self.local_address, addr) else {
            return false;
        };
        let bucket = &mut self.buckets[idx];
        let Some(pos) = bucket.iter().position(|e| &e.peer.address == addr) else {
            return false;
        };
        bucket.remove(pos);
        if bucket.is_empty() {
            self.set_bucket_occupied(idx, false);
        }
        true
    }

    /// Removes all stale or unresponsive contacts across non-empty buckets as of `now`.
    pub fn prune_stale_at(&mut self, now: Instant) -> usize {
        let mut removed = 0usize;
        for (w, mut mask) in self.non_empty_buckets.into_iter().enumerate() {
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let idx = w * 64 + bit;
                let before = self.buckets[idx].len();
                self.buckets[idx].retain(|e| {
                    e.failed_probes < K_BUCKET_MAX_FAILURES
                        && now.saturating_duration_since(e.last_seen) < K_BUCKET_STALE_AFTER
                });
                let after = self.buckets[idx].len();
                removed += before - after;
                if after == 0 {
                    self.set_bucket_occupied(idx, false);
                }
            }
        }
        removed
    }

    /// Returns the least-recently-seen contact in `bucket_idx`, suitable for periodic liveness pings.
    pub fn lru_peer_in_bucket(&self, bucket_idx: usize) -> Option<PeerDescriptor> {
        self.buckets
            .get(bucket_idx)?
            .first()
            .map(|e| e.peer.clone())
    }

    fn collect_bucket_closest(
        &self,
        bucket_idx: usize,
        target: &Address,
        limit: usize,
        out: &mut Vec<PeerDescriptor>,
    ) {
        let bucket = &self.buckets[bucket_idx];
        if bucket.is_empty() || out.len() >= limit {
            return;
        }
        let mut local: Vec<PeerDescriptor> = bucket.iter().map(|e| e.peer.clone()).collect();
        local.sort_unstable_by_key(|p| xor_distance(&p.address, target));
        let take = (limit - out.len()).min(local.len());
        out.extend(local.into_iter().take(take));
    }

    /// Returns up to `limit` known peers closest in XOR metric to `target` by traversing ONLY
    /// the non-empty buckets in exact XOR-nearest order (`O(K log K + limit)` instead of scanning
    /// and sorting the entire routing table, `H-1`).
    pub fn closest_peers(&self, target: &Address, limit: usize) -> Vec<PeerDescriptor> {
        if limit == 0 {
            return Vec::new();
        }
        let d = xor_distance(&self.local_address, target);
        let d_words = [
            u64::from_be_bytes([d[24], d[25], d[26], d[27], d[28], d[29], d[30], d[31]]),
            u64::from_be_bytes([d[16], d[17], d[18], d[19], d[20], d[21], d[22], d[23]]),
            u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]),
            u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]),
        ];

        let mut out = Vec::with_capacity(limit.min(self.peer_count()));

        // Phase 1: non-empty buckets where bit `b` of `local ^ target` is `1`, from MSB (255) down
        // to LSB (0). Every peer in an earlier bucket has strictly smaller `peer ^ target`.
        for w in (0..4).rev() {
            let mut mask = self.non_empty_buckets[w] & d_words[w];
            while mask != 0 && out.len() < limit {
                let bit = 63 - mask.leading_zeros() as usize;
                mask &= !(1u64 << bit);
                let bucket_idx = w * 64 + bit;
                self.collect_bucket_closest(bucket_idx, target, limit, &mut out);
            }
            if out.len() >= limit {
                return out;
            }
        }

        // Phase 2: non-empty buckets where bit `b` of `local ^ target` is `0`, from LSB (0) up to
        // MSB (255). Every peer here has strictly smaller `peer ^ target` than any later bucket.
        for w in 0..4 {
            let mut mask = self.non_empty_buckets[w] & !d_words[w];
            while mask != 0 && out.len() < limit {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let bucket_idx = w * 64 + bit;
                self.collect_bucket_closest(bucket_idx, target, limit, &mut out);
            }
            if out.len() >= limit {
                return out;
            }
        }

        out
    }

    pub fn all_peers(&self) -> Vec<PeerDescriptor> {
        let mut out = Vec::with_capacity(self.peer_count());
        for (w, &word) in self.non_empty_buckets.iter().enumerate() {
            let mut mask = word;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let idx = w * 64 + bit;
                out.extend(self.buckets[idx].iter().map(|e| e.peer.clone()));
            }
        }
        out
    }

    pub fn peer_count(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }
}

/// The network range an address belongs to: an IPv4 /16 or an IPv6 /32. Introductions take only
/// a few peers from any one range, so a single provider or attacker with many addresses in one
/// place can't make up most of what a node or wallet hears about.
pub fn network_range(ip: &IpAddr) -> [u8; 5] {
    let mut ip = *ip;
    if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        ip = IpAddr::V4(v4);
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [4, o[0], o[1], 0, 0]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            [6, o[0], o[1], o[2], o[3]]
        }
    }
}

/// Validates whether `ip` is eligible for Kademlia/DHT routing (`NODE-15`, `DA-C2-02`):
/// delegates to canonical [`xcr_wire_protocol::discovery_wire::is_routable_dht_ip`] and
/// unconditionally rejects cloud-metadata / link-local (`169.254.0.0/16`, `fe80::/10`),
/// deprecated IPv6 site-local (`fec0::/10`), AWS IMDSv2 IPv6 (`fd00:ec2::/32`), CGNAT
/// (`100.64.0.0/10`), and benchmarking (`198.18.0.0/15`), while still allowing loopback and
/// private LAN addresses for local multi-node devnet meshes. For public Mainnet/Testnet
/// enforcement, pair with [`is_public_ip`] (or enable `require_public_ips`).
pub fn is_routable_dht_ip(ip: &IpAddr) -> bool {
    if !xcr_wire_protocol::discovery_wire::is_routable_dht_ip(ip) {
        return false;
    }
    let ip = match *ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            let is_benchmarking = o[0] == 198 && (o[1] & 0xfe) == 18;
            !v4.is_link_local() && !is_cgnat && !is_benchmarking
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let first = segs[0];
            let is_link_local = (first & 0xffc0) == 0xfe80;
            let is_site_local = (first & 0xffc0) == 0xfec0;
            let is_aws_imds_v6 = first == 0xfd00 && segs[1] == 0x0ec2;
            !is_link_local && !is_site_local && !is_aws_imds_v6
        }
    }
}

/// Whether `ip` is reachable from the public internet — delegated to the canonical frozen
/// `xcr_wire_protocol::discovery_wire::is_public_ip` implementation (`10 F-15`).
pub use xcr_wire_protocol::discovery_wire::is_public_ip;

/// Up to `limit` of `peers`, shuffled by `entropy`, taking at most `per_range` from any one
/// aligned subnet ([`subnet_bucket`]: IPv4 `/24` or IPv6 `/56`, `[S3-12]`); `None` takes any
/// number (for local test networks, where every node shares 127.0.0.1). Duplicates (including
/// IPv4-mapped IPv6 aliases) are canonicalized and dropped.
pub fn varied_sample(
    peers: &[SocketAddr],
    limit: usize,
    per_range: Option<usize>,
    entropy: &[u8; 32],
) -> Vec<SocketAddr> {
    let mut keyed: Vec<([u8; 32], SocketAddr)> = peers
        .iter()
        .map(|raw| {
            let p = crate::transport::canonical_peer_addr(*raw);
            let mut bytes = Vec::with_capacity(19);
            encode_socket_addr(&p, &mut bytes);
            (
                xcr_crypto::domain_hash("XCR.P2P.PEER_SAMPLE.V1", &[entropy, &bytes]).0,
                p,
            )
        })
        .collect();
    keyed.sort();
    keyed.dedup_by(|a, b| a.1 == b.1);
    let mut per: BTreeMap<SubnetBucket, usize> = BTreeMap::new();
    let mut out = Vec::new();
    for (_, p) in keyed {
        if out.len() >= limit {
            break;
        }
        let bucket = subnet_bucket(&p.ip());
        if bucket != SubnetBucket::Loopback {
            let taken = per.entry(bucket).or_insert(0);
            if per_range.is_some_and(|cap| *taken >= cap) {
                continue;
            }
            *taken += 1;
        } else if per_range == Some(0) {
            continue;
        }
        out.push(p);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kademlia_xor_ordering() {
        let local = Address::from_bytes([0x00; 32]);
        let mut dht = KademliaRoutingTable::new(local);

        let p_near = PeerDescriptor::new(
            Address::from_bytes([0x01; 32]),
            [1; 32],
            "127.0.0.1:9001".parse().unwrap(),
        );
        let p_far = PeerDescriptor::new(
            Address::from_bytes([0xff; 32]),
            [2; 32],
            "127.0.0.1:9002".parse().unwrap(),
        );
        assert!(dht.upsert_peer(p_far.clone()));
        assert!(dht.upsert_peer(p_near.clone()));

        let closest = dht.closest_peers(&local, 2);
        assert_eq!(closest[0].address, p_near.address);
        assert_eq!(closest[1].address, p_far.address);
    }

    #[test]
    fn sybil_public_subnet_flood_capped_per_bucket_while_loopback_mesh_stays_unlimited() {
        let local = Address::from_bytes([0x00; 32]);
        let mut public_dht = KademliaRoutingTable::new(local);

        // Same IPv4 /24 (`44.10.1.0/24`) is capped at MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET = 2.
        let mut accepted_in_same_slash24 = 0usize;
        for i in 0..20u8 {
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[31] = i;
            let peer = PeerDescriptor::new(
                Address::from_bytes(id),
                [i; 32],
                SocketAddr::from(([44, 10, 1, 10 + i], 9501)),
            );
            if public_dht.upsert_peer(peer) {
                accepted_in_same_slash24 += 1;
            }
        }
        assert_eq!(
            accepted_in_same_slash24,
            MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET
        );
        assert_eq!(public_dht.peer_count(), 2);

        // Distinct IPv4 /24 inside the same /16 (`44.10.2.1`) is NOT collateral-DoSed!
        let mut other_slash24_id = [0u8; 32];
        other_slash24_id[0] = 0x80;
        other_slash24_id[31] = 0xa0;
        assert!(public_dht.upsert_peer(PeerDescriptor::new(
            Address::from_bytes(other_slash24_id),
            [0xa0; 32],
            SocketAddr::from(([44, 10, 2, 1], 9501)),
        )));
        assert_eq!(public_dht.peer_count(), 3);

        // Same IPv6 /56 (`2001:4860:4860:0100::/56`) is capped at 2, while a distinct /56 under the
        // same ISP /32 (`2001:4860:4860:0200::1`) is admitted without collateral DoS!
        let mut accepted_v6 = 0usize;
        for i in 0..8u8 {
            let mut id = [0u8; 32];
            id[0] = 0xc0;
            id[31] = i;
            let addr: SocketAddr = format!("[2001:4860:4860:01{i:02x}::1]:9501")
                .parse()
                .unwrap();
            let peer = PeerDescriptor::new(Address::from_bytes(id), [0x50 + i; 32], addr);
            if public_dht.upsert_peer(peer) {
                accepted_v6 += 1;
            }
        }
        assert_eq!(accepted_v6, MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET);
        assert_eq!(public_dht.peer_count(), 5);

        let mut other_v6_slash56_id = [0u8; 32];
        other_v6_slash56_id[0] = 0xc0;
        other_v6_slash56_id[31] = 0xb0;
        assert!(public_dht.upsert_peer(PeerDescriptor::new(
            Address::from_bytes(other_v6_slash56_id),
            [0xb0; 32],
            "[2001:4860:4860:0200::1]:9501".parse().unwrap(),
        )));
        assert_eq!(public_dht.peer_count(), 6);

        let mut diverse_peer_id = [0u8; 32];
        diverse_peer_id[0] = 0x90;
        let diverse_peer = PeerDescriptor::new(
            Address::from_bytes(diverse_peer_id),
            [0xaa; 32],
            "149.112.112.7:9501".parse().unwrap(),
        );
        assert!(public_dht.upsert_peer(diverse_peer.clone()));
        let mut hijacked = diverse_peer;
        hijacked.socket_addr = "44.10.1.99:9501".parse().unwrap();
        assert!(!public_dht.upsert_peer(hijacked.clone()));
        hijacked.socket_addr = "[::ffff:44.10.1.88]:9501".parse().unwrap();
        assert!(!public_dht.upsert_peer(hijacked));

        let mut loopback_dht = KademliaRoutingTable::new(local);
        for i in 0..(K_BUCKET_SIZE as u8) {
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[31] = i;
            let peer = PeerDescriptor::new(
                Address::from_bytes(id),
                [i; 32],
                SocketAddr::from(([127, 0, 0, 1], 19_000 + i as u16)),
            );
            assert!(loopback_dht.upsert_peer(peer));
        }
        assert_eq!(loopback_dht.peer_count(), K_BUCKET_SIZE);

        // Non-loopback RFC 1918 private LAN /24 MUST ALSO be capped per bucket (`10 F-11`).
        let mut lan_dht = KademliaRoutingTable::new(local);
        let mut accepted_lan = 0usize;
        for i in 0..8u8 {
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[31] = i;
            let peer = PeerDescriptor::new(
                Address::from_bytes(id),
                [i; 32],
                SocketAddr::from(([192, 168, 1, 10 + i], 9501)),
            );
            if lan_dht.upsert_peer(peer) {
                accepted_lan += 1;
            }
        }
        assert_eq!(accepted_lan, MAX_PUBLIC_PEERS_PER_RANGE_PER_BUCKET);
    }

    #[test]
    fn a_sample_takes_only_a_few_peers_from_any_one_range() {
        let mut peers: Vec<SocketAddr> = (0..20)
            .map(|i| SocketAddr::from(([203, 0, 113, i as u8], 9501)))
            .collect();
        peers.push(SocketAddr::from(([198, 51, 100, 7], 9501)));
        peers.push(SocketAddr::from(([192, 0, 2, 9], 9501)));
        peers.push("[2001:db8::1]:9501".parse().unwrap());
        let s = varied_sample(&peers, 32, Some(2), &[1; 32]);
        assert_eq!(s.len(), 5);
        let crowded = s
            .iter()
            .filter(|p| p.to_string().starts_with("203.0."))
            .count();
        assert_eq!(crowded, 2);
        let t = varied_sample(&peers, 32, Some(2), &[2; 32]);
        assert_eq!(t.len(), 5);
        let mut doubled = peers.clone();
        doubled.extend(peers.iter().copied());
        assert_eq!(
            varied_sample(&doubled, 64, None, &[1; 32]).len(),
            peers.len()
        );
        assert_eq!(varied_sample(&peers, 3, None, &[1; 32]).len(), 3);

        // IPv4-mapped IPv6 duplicates MUST coalesce with native IPv4 after canonicalization.
        let alias_peers: Vec<SocketAddr> = vec![
            "8.8.8.8:9501".parse().unwrap(),
            "[::ffff:8.8.8.8]:9501".parse().unwrap(),
        ];
        assert_eq!(
            varied_sample(&alias_peers, 8, None, &[3; 32]),
            vec!["8.8.8.8:9501".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn public_addresses_are_told_apart_from_local_ones() {
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.5",
            "172.16.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "239.255.88.67",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "198.19.255.254",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:203.0.113.9",
        ] {
            assert!(!is_public_ip(&local.parse().unwrap()), "{local}");
        }
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.254",
            "100.128.0.1",
            "198.17.255.254",
            "198.20.0.1",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_ip(&public.parse().unwrap()), "{public}");
        }

        assert_eq!(
            network_range(&"::ffff:8.8.8.8".parse().unwrap()),
            network_range(&"8.8.8.8".parse().unwrap())
        );
        assert_eq!(
            network_range(&"::ffff:127.0.0.1".parse().unwrap()),
            [4, 127, 0, 0, 0]
        );
    }

    #[test]
    fn kademlia_bucket_evicts_unresponsive_and_stale_contacts_when_full_h1() {
        let local = Address::from_bytes([0x00; 32]);
        let mut dht = KademliaRoutingTable::new(local);
        let t0 = Instant::now();

        // Fill bucket 255 (`id[0] = 0x80`) with K_BUCKET_SIZE = 16 fresh peers at t0.
        let mut addrs = Vec::new();
        for i in 0..K_BUCKET_SIZE as u8 {
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[31] = i;
            let a = Address::from_bytes(id);
            addrs.push(a);
            assert!(dht.upsert_peer_at(
                PeerDescriptor::new(
                    a,
                    [i; 32],
                    SocketAddr::from(([127, 0, 0, 1], 20_000 + i as u16))
                ),
                t0 + Duration::from_secs(u64::from(i)),
            ));
        }
        assert_eq!(dht.peer_count(), K_BUCKET_SIZE);

        // Fresh bucket rejects newcomer when all 16 contacts are healthy & recent.
        let mut newcomer1_id = [0u8; 32];
        newcomer1_id[0] = 0x80;
        newcomer1_id[31] = 0xfe;
        let newcomer1 = PeerDescriptor::new(
            Address::from_bytes(newcomer1_id),
            [0xfe; 32],
            "127.0.0.1:21001".parse().unwrap(),
        );
        assert!(!dht.upsert_peer_at(newcomer1.clone(), t0 + Duration::from_secs(30)));

        // Mark peer 5 unresponsive (`K_BUCKET_MAX_FAILURES` failures) -> newcomer1 evicts peer 5!
        for _ in 0..K_BUCKET_MAX_FAILURES - 1 {
            assert!(!dht.record_peer_failure(&addrs[5]));
        }
        assert!(dht.record_peer_failure(&addrs[5]));
        assert!(dht.upsert_peer_at(newcomer1.clone(), t0 + Duration::from_secs(31)));
        assert!(dht.get_peer(&addrs[5]).is_none());
        assert_eq!(dht.get_peer(&newcomer1.address), Some(newcomer1));
        assert_eq!(dht.peer_count(), K_BUCKET_SIZE);

        // Advance time past `K_BUCKET_STALE_AFTER`: refresh peer 0, leaving peer 1 as oldest stale.
        let t_stale = t0 + K_BUCKET_STALE_AFTER + Duration::from_secs(2);
        assert!(dht.mark_peer_seen_at(&addrs[0], t_stale));
        let mut newcomer2_id = [0u8; 32];
        newcomer2_id[0] = 0x80;
        newcomer2_id[31] = 0xfd;
        let newcomer2 = PeerDescriptor::new(
            Address::from_bytes(newcomer2_id),
            [0xfd; 32],
            "127.0.0.1:21002".parse().unwrap(),
        );
        assert!(dht.upsert_peer_at(newcomer2.clone(), t_stale));
        assert!(dht.get_peer(&addrs[0]).is_some(), "refreshed peer 0 stays");
        assert!(
            dht.get_peer(&addrs[1]).is_none(),
            "oldest stale peer 1 evicted"
        );
        assert_eq!(dht.get_peer(&newcomer2.address), Some(newcomer2));
    }

    #[test]
    fn closest_peers_xor_bucket_traversal_matches_brute_force_across_random_targets_h1() {
        let local = Address::from_bytes(xcr_crypto::domain_hash("TEST.KAD.LOCAL", &[b"0"]).0);
        let mut dht = KademliaRoutingTable::new(local);

        // Insert peers spread across 64 distinct buckets (4 peers per bucket = 256 peers)
        // spanning low, mid, and high XOR bit positions, plus extra random hashes.
        for i in 0..256u32 {
            let mut id = local.0;
            let bit = ((i as usize / 4) * 4) % 256;
            let byte = 31 - (bit / 8);
            id[byte] ^= 1u8 << (bit % 8);
            // Flip lower bits below `bit` to make 4 distinct addresses inside the same bucket.
            let sub = (i % 4) as u8;
            if bit >= 2 {
                let lo_bit = bit - 1;
                let lo_byte = 31 - (lo_bit / 8);
                if (sub & 1) != 0 {
                    id[lo_byte] ^= 1u8 << (lo_bit % 8);
                }
                let lo_bit2 = bit - 2;
                let lo_byte2 = 31 - (lo_bit2 / 8);
                if (sub & 2) != 0 {
                    id[lo_byte2] ^= 1u8 << (lo_bit2 % 8);
                }
            }
            let addr = Address::from_bytes(id);
            let sock = SocketAddr::from(([127, 0, 0, 1], 10_000 + i as u16));
            let _ = dht.upsert_peer(PeerDescriptor::new(addr, [i as u8; 32], sock));
        }
        assert!(dht.peer_count() > 200);

        let all = dht.all_peers();
        for t in 0..40u32 {
            let target = if t == 0 {
                local
            } else {
                Address::from_bytes(
                    xcr_crypto::domain_hash("TEST.KAD.TARGET", &[&t.to_le_bytes()]).0,
                )
            };
            for limit in [1usize, 5, 16, 25, 64, 500] {
                let fast = dht.closest_peers(&target, limit);
                let mut brute = all.clone();
                brute.sort_unstable_by_key(|p| xor_distance(&p.address, &target));
                brute.truncate(limit);

                let fast_ids: Vec<Address> = fast.iter().map(|p| p.address).collect();
                let brute_ids: Vec<Address> = brute.iter().map(|p| p.address).collect();
                assert_eq!(
                    fast_ids, brute_ids,
                    "closest_peers mismatch for target {t}, limit {limit}"
                );
            }
        }
    }

    #[test]
    fn da_c2_02_routable_dht_ip_and_public_table_reject_metadata_cgnat_benchmarking_and_local_ips()
    {
        for always_blocked in [
            "169.254.169.254",
            "169.254.0.1",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "100.64.0.1",
            "100.127.255.254",
            "::ffff:100.64.0.1",
            "198.18.0.1",
            "198.19.255.254",
            "::ffff:198.18.0.1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
        ] {
            let ip: IpAddr = always_blocked.parse().unwrap();
            assert!(
                !is_routable_dht_ip(&ip),
                "{always_blocked} must be unconditionally rejected by is_routable_dht_ip"
            );
            assert!(
                !is_public_ip(&ip),
                "{always_blocked} must be rejected by is_public_ip"
            );
        }

        let local = Address::from_bytes([0x00; 32]);
        let mut public_table = KademliaRoutingTable::new(local).with_require_public_ips(true);
        assert!(public_table.require_public_ips());
        for (idx, blocked_str) in [
            "169.254.169.254",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "100.64.0.1",
            "198.18.0.1",
            "10.0.0.1",
            "127.0.0.1",
            "::1",
            "192.168.1.1",
            "198.51.100.1",
            "203.0.113.1",
            "2001:db8::1",
        ]
        .into_iter()
        .enumerate()
        {
            let mut id = [0u8; 32];
            id[0] = 0x80;
            id[31] = idx as u8 + 1;
            let sock = SocketAddr::new(blocked_str.parse().unwrap(), 9501);
            assert!(
                !public_table.upsert_peer(PeerDescriptor::new(
                    Address::from_bytes(id),
                    [idx as u8; 32],
                    sock
                )),
                "public routing table must reject {blocked_str}"
            );
        }
        assert_eq!(public_table.peer_count(), 0);

        let mut pub_id = [0u8; 32];
        pub_id[0] = 0x80;
        pub_id[31] = 0xaa;
        assert!(public_table.upsert_peer(PeerDescriptor::new(
            Address::from_bytes(pub_id),
            [0xaa; 32],
            "8.8.8.8:9501".parse().unwrap(),
        )));
        assert_eq!(public_table.peer_count(), 1);
    }
}
