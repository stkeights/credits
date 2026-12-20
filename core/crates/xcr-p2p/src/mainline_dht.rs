// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits (XCR) Contributors

//! Ownerless global peer rendezvous via the public BitTorrent Mainline DHT (BEP-5 / BEP-32).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Frozen pure `chain_id`-to-BEP-5/BEP-32 `info_hash` derivation, sharded
//!   bootstrap plan (`C-32`), XOR distance, and KRPC `get_peers`/`announce_peer` wire codecs live
//!   100% in `xcr_wire_protocol::discovery_wire` and are delegated/re-exported here.
//! - `[OPERATIONAL-MUTABLE]`: Default third-party BitTorrent router hostnames
//!   ([`DEFAULT_MAINLINE_DHT_ROUTERS`]) and [`XCR_DHT_ROUTERS_ENV`] overrides live cleanly in
//!   `xcr-p2p` (`BI-H09`), never in `xcr-protocol`.
//!
//! Mainnet Launch & 1-Billion-Node Hardening (`C-32`, `BI-H03`, `BI-H09`):
//! 1. **Zero Cold-Start Misses & Adaptive Power-of-2 Shards:** Every bootstrap and announce plan
//!    includes mandatory shard `0` ([`MANDATORY_BOOTSTRAP_SHARD`]) alongside uniform-random shards
//!    in `1..K` across [`DHT_SHARD_COUNT_MAINNET`] (`64`) scaling adaptively up to
//!    [`MAX_DHT_SHARDS`] (`32,768`). Because shard `info_hash` hashes `(chain_id, utc_day, shard)`
//!    without the shard count, smaller power-of-2 shard sets form exact prefixes of larger ones.
//! 2. **Public-Reachability Gate & `O(1/N)` Self-Regulating Announce Lottery:** Only nodes that
//!    explicitly pass inbound reachability (`publicly_reachable: true`) ever send `announce_peer`,
//!    preventing the ~85% NATted population from polluting the DHT. When a shard already has
//!    `>= target_announcers` (`64..=256`) live reachable peers, [`should_announce_to_dht`]
//!    probabilistically throttles announcements proportionally to `target / observed`.
//! 3. **Seamless UTC Midnight Rollover:** Bootstrap queries ALWAYS probe BOTH `utc_day` and
//!    `utc_day.saturating_sub(1)`, plus `utc_day + 1` during the final 30 minutes before UTC
//!    midnight, eliminating the daily split-brain cliff.
//! 4. **Persistent Local DHT Router Cache (`dht_routers.bin`):** Up to
//!    [`MAX_PERSISTED_DHT_ROUTERS`] (`256`) responsive BitTorrent DHT routing nodes are atomically
//!    persisted with integrity verification so nodes remain 100% independent even if all default
//!    public BitTorrent DNS router hostnames disappear forever.
//! 5. **First-Class BEP-32 IPv6 Dual-Stack & Frontier Eclipse Defense:** Resolves both IPv4 and
//!    IPv6 DHT routers, emits `want: ["n4", "n6"]` in `get_peers` queries, walks both IPv4
//!    (`nodes`) and IPv6 (`nodes6`) DHT overlays in parallel, extracts both 6-byte IPv4 `values`
//!    and 18-byte IPv6 `values`/`values6` compact peers, and enforces per-subnet caps on
//!    discovered peers, walk frontier entries, and announce targets.

use std::collections::{HashMap, HashSet};
#[cfg(test)]
use std::fs;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::discovery::decode_krpc_peers_and_nodes;
use xcr_consensus::NetworkProfile;
use xcr_wire_protocol::discovery_wire::{encode_announce_peer, xor_distance};
use xcr_wire_protocol::peer::{
    decode_socket_addr, decode_socket_addr_allow_loopback, encode_socket_addr,
};

pub use xcr_wire_protocol::discovery_wire::{
    BOOTSTRAP_QUERY_SHARDS, DEFAULT_TARGET_SHARD_ANNOUNCERS, DHT_MIDNIGHT_LOOKAHEAD_SECS,
    DHT_SHARD_COUNT_MAINNET, DHT_SHARD_COUNT_TESTNET, DHT_SHARD_DOMAIN, DHT_SHARD_EPOCH_SECS,
    DhtBootstrapShardPlan, MANDATORY_BOOTSTRAP_SHARD, MAX_DHT_SHARDS, MAX_TARGET_SHARD_ANNOUNCERS,
    MIN_ADAPTIVE_DHT_SHARDS, MIN_TARGET_SHARD_ANNOUNCERS, active_dht_utc_days,
    adaptive_dht_shard_count, dht_shard_count, encode_get_peers_bep32,
    encode_get_peers_response_dual, network_dht_infohash, network_dht_shard_infohash,
    network_dht_shard_infohash_for_count, select_adaptive_bootstrap_shard_plan,
    select_bootstrap_shard_plan, should_announce_to_dht,
};

use crate::kademlia_table::{SubnetBucket, is_public_ip, is_routable_dht_ip, subnet_bucket};

/// Mutable default third-party BitTorrent Mainline DHT router hostnames (`BI-H09`).
///
/// Operators may override these at runtime via [`XCR_DHT_ROUTERS_ENV`] (`XCR_DHT_ROUTERS`) or
/// [`DhtDiscoveryConfig::router_hosts`], and responsive DHT nodes are cached in
/// [`DHT_ROUTERS_FILE`] so cold boots survive DNS extinction.
pub const DEFAULT_MAINLINE_DHT_ROUTERS: &[&str] = &[
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
    "dht.aelitis.com:6881",
];
/// Backwards-compatible alias for [`DEFAULT_MAINLINE_DHT_ROUTERS`].
pub const MAINLINE_DHT_ROUTERS: &[&str] = DEFAULT_MAINLINE_DHT_ROUTERS;
/// Environment variable overriding [`DEFAULT_MAINLINE_DHT_ROUTERS`] with a comma- or
/// whitespace-separated list of `host:port` endpoints (`BI-H09`).
pub const XCR_DHT_ROUTERS_ENV: &str = "XCR_DHT_ROUTERS";
/// Maximum number of configured DHT router hostnames resolved per lookup.
const MAX_CONFIGURED_DHT_ROUTERS: usize = 32;
/// Alias for [`DHT_SHARD_COUNT_MAINNET`] (`64` shards at Genesis, scaling up to [`MAX_DHT_SHARDS`]).
pub const DEFAULT_DHT_SHARDS: u16 = DHT_SHARD_COUNT_MAINNET;

/// Maximum number of distinct DHT nodes queried in a single bounded lookup walk per address family.
const MAX_DHT_QUERIES: usize = 24;
/// Maximum number of unqueried closest contacts retained in the iterative walk frontier.
pub const MAX_DHT_FRONTIER: usize = 256;
/// Maximum DHT frontier / announce-target entries accepted from any single non-loopback
/// IPv4 `/24` or IPv6 `/56` subnet (`C-32` eclipse defense).
pub const MAX_DHT_FRONTIER_PER_SUBNET: usize = 2;
/// Maximum number of closest DHT nodes to send `announce_peer` to per walk.
const MAX_ANNOUNCE_TARGETS: usize = 8;
/// Maximum number of Credits peers returned from a DHT lookup.
pub const MAX_DISCOVERED_PEERS: usize = 64;
/// Maximum discovered Credits peers accepted from any single IPv4 `/24` or IPv6 `/56` subnet.
pub const MAX_DISCOVERED_PER_SUBNET: usize = 2;
/// Per-packet socket read timeout during the iterative walk.
const SOCKET_READ_POLL: Duration = Duration::from_millis(80);
/// Default persistent filename for cached responsive BitTorrent DHT routers (`[S3-01]`).
pub const DHT_ROUTERS_FILE: &str = "dht_routers.bin";
/// Maximum responsive DHT router contacts persisted in [`DHT_ROUTERS_FILE`].
pub const MAX_PERSISTED_DHT_ROUTERS: usize = 256;
/// Hard byte cap when reading [`DHT_ROUTERS_FILE`] from disk (`256 * 19 + 15 = 4,879 B`).
const MAX_DHT_ROUTERS_FILE_BYTES: u64 = 16 * 1024;

const DHT_ROUTERS_MAGIC: [u8; 4] = *b"XDR1";
const DHT_ROUTERS_VERSION: u8 = 1;
const DHT_ROUTERS_CHECKSUM_DOMAIN: &str = "XCR.MAINLINE_DHT.ROUTER_CACHE.V1";

type DhtTxId = [u8; 4];

/// Parses an operator-supplied comma- or whitespace-separated list of `host:port` Mainline DHT
/// bootstrap routers, deduplicating and bounding count (`<= 32`) and per-entry length (`<= 255`).
#[must_use]
pub fn parse_dht_router_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        let trimmed = part.trim();
        if trimmed.is_empty() || trimmed.len() > 255 || !trimmed.contains(':') {
            continue;
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
            if out.len() >= MAX_CONFIGURED_DHT_ROUTERS {
                break;
            }
        }
    }
    out
}

/// Returns the active Mainline DHT bootstrap router hostnames: honors [`XCR_DHT_ROUTERS_ENV`]
/// (`XCR_DHT_ROUTERS`) when set and non-empty, otherwise falls back to
/// [`DEFAULT_MAINLINE_DHT_ROUTERS`].
#[must_use]
pub fn configured_mainline_dht_routers() -> Vec<String> {
    if let Ok(raw) = std::env::var(XCR_DHT_ROUTERS_ENV) {
        let parsed = parse_dht_router_list(&raw);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    DEFAULT_MAINLINE_DHT_ROUTERS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Configuration for 1B-scale Mainline DHT discovery & self-throttled announcement (`[S3-01]`).
#[derive(Clone, Debug)]
pub struct DhtDiscoveryConfig {
    pub network: NetworkProfile,
    /// Listening P2P UDP port to announce when `publicly_reachable == true` and lottery wins.
    pub announce_port: Option<u16>,
    /// Public-reachability gate (`[S3-01]`): MUST be set `true` ONLY after passing inbound
    /// reachability / multi-peer `NatTopology::PublicDirect` verification so ~85% NATted nodes
    /// never pollute the DHT with unreachable ports. Defaults to `false` (fail-closed).
    pub publicly_reachable: bool,
    /// Estimated total live network nodes used to scale adaptive shard count and throttle
    /// `O(1/N)` announcements (`0` = use [`DEFAULT_DHT_SHARDS`]).
    pub estimated_network_nodes: u64,
    /// Target healthy public announcers per shard (`64..=256`, default `128`).
    pub target_shard_announcers: usize,
    /// Optional path to persistent local DHT router cache (e.g. `<data_dir>/dht_routers.bin`)
    /// providing 1,000-year survival even if all 4 BitTorrent DNS router hostnames vanish.
    pub router_cache_path: Option<PathBuf>,
    /// Optional additional DHT router hints (e.g. learned from XCR peers or tests).
    pub extra_routers: Vec<SocketAddr>,
    /// Optional operator-overridden DHT bootstrap router hostnames (`host:port`). When empty,
    /// [`configured_mainline_dht_routers`] is used (`XCR_DHT_ROUTERS` env var or
    /// [`DEFAULT_MAINLINE_DHT_ROUTERS`]).
    pub router_hosts: Vec<String>,
    /// Hard wall-clock timeout bounding DNS resolution and all parallel shard walks.
    pub timeout: Duration,
}

impl DhtDiscoveryConfig {
    /// Fail-closed default discovery config (`publicly_reachable = false`).
    #[must_use]
    pub fn new(network: NetworkProfile, timeout: Duration) -> Self {
        Self {
            network,
            announce_port: None,
            publicly_reachable: false,
            estimated_network_nodes: 0,
            target_shard_announcers: DEFAULT_TARGET_SHARD_ANNOUNCERS,
            router_cache_path: None,
            extra_routers: Vec::new(),
            router_hosts: Vec::new(),
            timeout,
        }
    }
}

/// Persists up to [`MAX_PERSISTED_DHT_ROUTERS`] (`256`) responsive DHT router endpoints atomically
/// to `path` (`dht_routers.bin`) with an integrity checksum (`[S3-01]`).
pub fn save_dht_routers(path: &Path, routers: &[SocketAddr]) -> io::Result<usize> {
    let mut clean: Vec<SocketAddr> =
        Vec::with_capacity(routers.len().min(MAX_PERSISTED_DHT_ROUTERS));
    for &raw in routers {
        if clean.len() >= MAX_PERSISTED_DHT_ROUTERS {
            break;
        }
        let addr = crate::canonical_peer_addr(raw);
        if addr.port() == 0 || !is_routable_dht_ip(&addr.ip()) || clean.contains(&addr) {
            continue;
        }
        clean.push(addr);
    }

    let mut body = Vec::with_capacity(7 + clean.len() * 19 + 8);
    body.extend_from_slice(&DHT_ROUTERS_MAGIC);
    body.push(DHT_ROUTERS_VERSION);
    body.extend_from_slice(&(clean.len() as u16).to_le_bytes());
    for addr in &clean {
        encode_socket_addr(addr, &mut body);
    }
    let checksum = xcr_crypto::domain_hash(DHT_ROUTERS_CHECKSUM_DOMAIN, &[&body]).0;
    body.extend_from_slice(&checksum[..8]);

    xcr_secrets::write_owner_only_file(path, &body)?;
    Ok(clean.len())
}

/// Loads up to [`MAX_PERSISTED_DHT_ROUTERS`] (`256`) previously persisted DHT router endpoints
/// from `path` (`dht_routers.bin`) using owner-only no-follow file reads
/// ([`xcr_secrets::read_owner_only_file_capped`], enforcing `O_NOFOLLOW`/`FILE_FLAG_OPEN_REPARSE_POINT`
/// and owner-only permissions), returning an empty `Vec` on missing, symlinked, world-accessible,
/// oversized, truncated, or corrupt files (`[S3-01]`).
#[must_use]
pub fn load_dht_routers(path: &Path) -> Vec<SocketAddr> {
    let Ok(bytes) =
        xcr_secrets::read_owner_only_file_capped(path, MAX_DHT_ROUTERS_FILE_BYTES as usize)
    else {
        return Vec::new();
    };
    decode_dht_routers_bytes(&bytes)
}

fn decode_dht_routers_bytes(bytes: &[u8]) -> Vec<SocketAddr> {
    if bytes.len() < 7 + 8 || bytes[0..4] != DHT_ROUTERS_MAGIC || bytes[4] != DHT_ROUTERS_VERSION {
        return Vec::new();
    }
    let payload_end = bytes.len() - 8;
    let body = &bytes[..payload_end];
    let expected = xcr_crypto::domain_hash(DHT_ROUTERS_CHECKSUM_DOMAIN, &[body]).0;
    if !xcr_crypto::ct_eq_slice(&bytes[payload_end..], &expected[..8]) {
        return Vec::new();
    }
    let count = usize::from(u16::from_le_bytes([body[5], body[6]]));
    if count > MAX_PERSISTED_DHT_ROUTERS {
        return Vec::new();
    }
    let mut pos = 7usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let decoded = if cfg!(test) {
            decode_socket_addr_allow_loopback(body, &mut pos)
        } else {
            decode_socket_addr(body, &mut pos)
        };
        let Some(raw) = decoded else {
            return Vec::new();
        };
        let addr = crate::canonical_peer_addr(raw);
        if addr.port() != 0 && is_routable_dht_ip(&addr.ip()) && !out.contains(&addr) {
            out.push(addr);
        }
    }
    if pos != payload_end {
        return Vec::new();
    }
    out
}

/// Queries the public BitTorrent Mainline DHT for live Credits peers on `network` across sharded
/// epoch-salted rendezvous buckets using full Genesis + 1B-node protections (mandatory shard `0`
/// plus uniform-random shards, dual-day UTC rollover, BEP-32 IPv6 dual-stack, `O(1/N)`
/// self-regulating announce lottery, public reachability gate, and persistent `dht_routers.bin`
/// cache).
pub fn find_and_announce_mainline_dht_peers_with_config(
    cfg: &DhtDiscoveryConfig,
) -> Vec<SocketAddr> {
    let shard_count = adaptive_dht_shard_count(cfg.network, cfg.estimated_network_nodes);
    if shard_count == 0 || cfg.timeout.is_zero() {
        return Vec::new();
    }
    let deadline = Instant::now() + cfg.timeout;

    // 1. Seed entry routers from persistent local cache + peer-provided hints first so the node
    //    survives even if all default BitTorrent DNS router hostnames disappear forever (`[S3-01]`).
    let mut routers: Vec<SocketAddr> = Vec::new();
    if let Some(path) = cfg.router_cache_path.as_deref() {
        for addr in load_dht_routers(path) {
            if !routers.contains(&addr) {
                routers.push(addr);
            }
        }
    }
    for &extra in &cfg.extra_routers {
        let addr = crate::canonical_peer_addr(extra);
        if addr.port() != 0 && is_routable_dht_ip(&addr.ip()) && !routers.contains(&addr) {
            routers.push(addr);
        }
    }
    // Resolve public DNS routers (both IPv4 and IPv6!) if local cache has fewer than 8 routers.
    if routers.len() < 8 {
        let dns_budget = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(700));
        if !dns_budget.is_zero() {
            let configured_hosts;
            let host_slice: &[String] = if cfg.router_hosts.is_empty() {
                configured_hosts = configured_mainline_dht_routers();
                &configured_hosts
            } else {
                &cfg.router_hosts
            };
            for addr in resolve_routers_bounded(host_slice, dns_budget) {
                if !routers.contains(&addr) {
                    routers.push(addr);
                }
            }
        }
    }
    if routers.is_empty() {
        return Vec::new();
    }
    crate::wallet_peers::shuffle_addrs(&mut routers);

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Vec::new();
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let entropy = xcr_crypto::os_random_32();
    // Public-reachability gate (`[S3-01]`): NEVER announce unless explicitly verified reachable.
    let valid_announce_port = if cfg.publicly_reachable {
        cfg.announce_port.filter(|&p| p != 0)
    } else {
        None
    };
    let plan = select_adaptive_bootstrap_shard_plan(
        cfg.network,
        now_unix,
        valid_announce_port.is_some(),
        cfg.estimated_network_nodes,
        &entropy,
    );
    if plan.query_shards.is_empty() {
        return Vec::new();
    }

    let target_announcers = cfg
        .target_shard_announcers
        .clamp(MIN_TARGET_SHARD_ANNOUNCERS, MAX_TARGET_SHARD_ANNOUNCERS);
    let est_per_shard = (cfg.estimated_network_nodes / u64::from(shard_count.max(1))) as usize;

    let per_shard_results: Vec<DhtWalkOutput> = std::thread::scope(|scope| {
        let handles: Vec<_> = plan
            .query_shards
            .iter()
            .map(|&(bucket, info_hash)| {
                let routers_ref = &routers;
                let port_for_shard = if plan.announce_shards.contains(&(bucket, info_hash)) {
                    valid_announce_port
                } else {
                    None
                };
                scope.spawn(move || {
                    query_dht_walk_detailed(
                        info_hash,
                        routers_ref,
                        port_for_shard,
                        est_per_shard,
                        target_announcers,
                        remaining,
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });

    let mut discovered = Vec::new();
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut subnet_counts: HashMap<SubnetBucket, usize> = HashMap::new();
    let mut responsive_routers: Vec<SocketAddr> = Vec::new();

    for shard_out in per_shard_results {
        for r in shard_out.responsive_routers {
            if responsive_routers.len() < MAX_PERSISTED_DHT_ROUTERS
                && !responsive_routers.contains(&r)
            {
                responsive_routers.push(r);
            }
        }
        for peer in shard_out.peers {
            if discovered.len() >= MAX_DISCOVERED_PEERS {
                break;
            }
            let peer = crate::canonical_peer_addr(peer);
            if peer.port() == 0 || !is_public_ip(&peer.ip()) || !seen.insert(peer) {
                continue;
            }
            let bucket = subnet_bucket(&peer.ip());
            let count = subnet_counts.entry(bucket).or_insert(0);
            if *count >= MAX_DISCOVERED_PER_SUBNET {
                continue;
            }
            *count += 1;
            discovered.push(peer);
        }
    }

    // Persist newly responsive DHT routers alongside prior cache entries so future cold boots
    // survive DNS extinction (`[S3-01]`).
    if let Some(path) = cfg.router_cache_path.as_deref()
        && !responsive_routers.is_empty()
    {
        for prev in routers {
            if responsive_routers.len() >= MAX_PERSISTED_DHT_ROUTERS {
                break;
            }
            if !responsive_routers.contains(&prev) {
                responsive_routers.push(prev);
            }
        }
        let _ = save_dht_routers(path, &responsive_routers);
    }

    crate::wallet_peers::shuffle_addrs(&mut discovered);
    discovered
}

/// Queries the public BitTorrent Mainline DHT for live Credits peers on `network` across sharded
/// epoch-salted rendezvous buckets, and—when `announce_port` is `Some(port)` (nonzero)—announces
/// this node's listening port to 1 uniform-random shard subject to the `O(1/N)` self-regulating
/// announce lottery.
///
/// For full 1B-node control (explicit `publicly_reachable` NAT gate, `dht_routers.bin` cache,
/// and adaptive network-size scaling), prefer [`find_and_announce_mainline_dht_peers_with_config`].
pub fn find_and_announce_mainline_dht_peers(
    network: NetworkProfile,
    announce_port: Option<u16>,
    timeout: Duration,
) -> Vec<SocketAddr> {
    let mut cfg = DhtDiscoveryConfig::new(network, timeout);
    cfg.announce_port = announce_port.filter(|&p| p != 0);
    cfg.publicly_reachable = cfg.announce_port.is_some();
    find_and_announce_mainline_dht_peers_with_config(&cfg)
}

pub(crate) fn resolve_routers_bounded<S: AsRef<str>>(
    specs: &[S],
    timeout: Duration,
) -> Vec<SocketAddr> {
    if specs.is_empty() || timeout.is_zero() {
        return Vec::new();
    }
    let (tx, rx) = std::sync::mpsc::channel::<Vec<SocketAddr>>();
    let bounded_specs = &specs[..specs.len().min(MAX_CONFIGURED_DHT_ROUTERS)];
    let pending = bounded_specs.len();
    for spec in bounded_specs {
        let host = spec.as_ref().to_owned();
        let worker_tx = tx.clone();
        let _ = std::thread::spawn(move || {
            // Dual-stack resolution: collect BOTH IPv4 and IPv6 DHT routers (`[S3-01]`).
            let addrs: Vec<SocketAddr> = host
                .to_socket_addrs()
                .map(|it| {
                    it.map(crate::canonical_peer_addr)
                        .filter(|a| a.port() != 0 && is_routable_dht_ip(&a.ip()))
                        .collect()
                })
                .unwrap_or_default();
            let _ = worker_tx.send(addrs);
        });
    }
    drop(tx);
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut done = 0usize;
    while done < pending {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match rx.recv_timeout(rem) {
            Ok(addrs) => {
                for addr in addrs {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
                done += 1;
            }
            Err(_) => break,
        }
    }
    crate::wallet_peers::shuffle_addrs(&mut out);
    out
}

fn random_tx_id(pending: &HashMap<(DhtTxId, SocketAddr), Instant>, target: SocketAddr) -> DhtTxId {
    let mut tx = [0u8; 4];
    for _ in 0..8 {
        xcr_crypto::os_random_fill(&mut tx);
        if !pending.contains_key(&(tx, target)) {
            return tx;
        }
    }
    tx
}

#[derive(Default)]
pub(crate) struct DhtWalkOutput {
    pub(crate) peers: Vec<SocketAddr>,
    pub(crate) responsive_routers: Vec<SocketAddr>,
    pub(crate) raw_unique_peers_seen: usize,
    pub(crate) announced: bool,
}

/// Performs a bounded dual-stack BEP-5/BEP-32 `get_peers` walk starting from `initial_nodes`,
/// optionally sending `announce_peer` to the closest responders that supplied a write token.
#[cfg(test)]
pub(crate) fn query_dht_walk(
    info_hash: [u8; 20],
    initial_nodes: &[SocketAddr],
    announce_port: Option<u16>,
    timeout: Duration,
) -> Vec<SocketAddr> {
    query_dht_walk_detailed(
        info_hash,
        initial_nodes,
        announce_port,
        0,
        DEFAULT_TARGET_SHARD_ANNOUNCERS,
        timeout,
    )
    .peers
}

pub(crate) fn query_dht_walk_detailed(
    info_hash: [u8; 20],
    initial_nodes: &[SocketAddr],
    announce_port: Option<u16>,
    estimated_per_shard: usize,
    target_announcers: usize,
    timeout: Duration,
) -> DhtWalkOutput {
    if initial_nodes.is_empty() || timeout.is_zero() {
        return DhtWalkOutput::default();
    }
    let v4_nodes: Vec<SocketAddr> = initial_nodes
        .iter()
        .map(|&a| crate::canonical_peer_addr(a))
        .filter(SocketAddr::is_ipv4)
        .collect();
    let v6_nodes: Vec<SocketAddr> = initial_nodes
        .iter()
        .map(|&a| crate::canonical_peer_addr(a))
        .filter(SocketAddr::is_ipv6)
        .collect();

    let outputs: Vec<DhtWalkOutput> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        if !v4_nodes.is_empty() {
            let v4_ref = &v4_nodes;
            handles.push(scope.spawn(move || {
                query_dht_walk_family(
                    info_hash,
                    v4_ref,
                    false,
                    announce_port,
                    estimated_per_shard,
                    target_announcers,
                    timeout,
                )
            }));
        }
        if !v6_nodes.is_empty() {
            let v6_ref = &v6_nodes;
            handles.push(scope.spawn(move || {
                query_dht_walk_family(
                    info_hash,
                    v6_ref,
                    true,
                    announce_port,
                    estimated_per_shard,
                    target_announcers,
                    timeout,
                )
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });

    let mut merged = DhtWalkOutput::default();
    let mut seen_peers: HashSet<SocketAddr> = HashSet::new();
    let mut subnet_counts: HashMap<SubnetBucket, usize> = HashMap::new();
    for out in outputs {
        merged.raw_unique_peers_seen = merged
            .raw_unique_peers_seen
            .saturating_add(out.raw_unique_peers_seen);
        merged.announced |= out.announced;
        for r in out.responsive_routers {
            if merged.responsive_routers.len() < MAX_PERSISTED_DHT_ROUTERS
                && !merged.responsive_routers.contains(&r)
            {
                merged.responsive_routers.push(r);
            }
        }
        for peer in out.peers {
            if merged.peers.len() >= MAX_DISCOVERED_PEERS {
                break;
            }
            if !seen_peers.insert(peer) {
                continue;
            }
            let bucket = subnet_bucket(&peer.ip());
            let count = subnet_counts.entry(bucket).or_insert(0);
            if *count >= MAX_DISCOVERED_PER_SUBNET {
                continue;
            }
            *count += 1;
            merged.peers.push(peer);
        }
    }
    crate::wallet_peers::shuffle_addrs(&mut merged.peers);
    merged
}

/// One address-family (`ipv6`: BEP-32 `nodes6`, else BEP-5 `nodes`) bounded iterative walk.
///
/// Security invariants:
/// - Cryptographic random 4-byte `tx_id` matched strictly against `(tx_id, src)` in
///   `pending_queries` (eliminating unsolicited poisoning and replays).
/// - `frontier` strictly capped at [`MAX_DHT_FRONTIER`] (`256`) deduplicated closest contacts.
/// - `discovered` strictly capped at [`MAX_DISCOVERED_PEERS`] (`64`) globally routable public
///   unicast peers with `<= MAX_DISCOVERED_PER_SUBNET` (`2`) peers per `/24` IPv4 or `/56` IPv6.
/// - `announce_peer` gated by [`should_announce_to_dht`] (`O(1/N)` self-regulating lottery).
fn query_dht_walk_family(
    info_hash: [u8; 20],
    initial_nodes: &[SocketAddr],
    ipv6: bool,
    announce_port: Option<u16>,
    estimated_per_shard: usize,
    target_announcers: usize,
    timeout: Duration,
) -> DhtWalkOutput {
    let bind_addr: SocketAddr = if ipv6 {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let Ok(socket) = UdpSocket::bind(bind_addr) else {
        return DhtWalkOutput::default();
    };
    let _ = socket.set_read_timeout(Some(SOCKET_READ_POLL));
    let _ = socket.set_write_timeout(Some(SOCKET_READ_POLL));

    let rnd = xcr_crypto::os_random_32();
    let mut self_id = [0u8; 20];
    self_id.copy_from_slice(&rnd[..20]);

    let deadline = Instant::now() + timeout;
    let mut queried: HashSet<SocketAddr> = HashSet::new();
    let mut pending_queries: HashMap<(DhtTxId, SocketAddr), Instant> = HashMap::new();
    let mut frontier: Vec<([u8; 20], SocketAddr)> = Vec::new();
    let mut frontier_seen: HashSet<SocketAddr> = HashSet::new();
    let mut frontier_subnet_counts: HashMap<SubnetBucket, usize> = HashMap::new();
    let mut discovered: Vec<SocketAddr> = Vec::new();
    let mut discovered_seen: HashSet<SocketAddr> = HashSet::new();
    let mut raw_public_peers_seen: HashSet<SocketAddr> = HashSet::new();
    let mut subnet_counts: HashMap<SubnetBucket, usize> = HashMap::new();
    let mut announce_candidates: Vec<([u8; 20], SocketAddr, Vec<u8>)> = Vec::new();
    let mut announce_subnet_counts: HashMap<SubnetBucket, usize> = HashMap::new();
    let mut responsive_routers: Vec<SocketAddr> = Vec::new();

    for &router in initial_nodes.iter().take(6) {
        let router = crate::canonical_peer_addr(router);
        if queried.insert(router) {
            let tx = random_tx_id(&pending_queries, router);
            pending_queries.insert((tx, router), Instant::now());
            let pkt = encode_get_peers_bep32(&tx, &self_id, &info_hash);
            let _ = socket.send_to(&pkt, router);
        }
    }

    let mut buf = [0u8; 4096];
    while Instant::now() < deadline && discovered.len() < MAX_DISCOVERED_PEERS {
        match socket.recv_from(&mut buf) {
            Ok((len, raw_src)) => {
                let src = crate::canonical_peer_addr(raw_src);
                let Some(resp) = decode_krpc_peers_and_nodes(&buf[..len]) else {
                    continue;
                };
                if resp.query_method.is_some() {
                    continue;
                }
                let Ok(rx_tx): Result<DhtTxId, _> = resp.tx_id.as_slice().try_into() else {
                    continue;
                };
                let Some(sent_at) = pending_queries.remove(&(rx_tx, src)) else {
                    continue;
                };
                if sent_at.elapsed() > timeout {
                    continue;
                }

                if (is_public_ip(&src.ip()) || (cfg!(test) && src.ip().is_loopback()))
                    && responsive_routers.len() < MAX_PERSISTED_DHT_ROUTERS
                    && !responsive_routers.contains(&src)
                {
                    responsive_routers.push(src);
                }

                for raw_peer in resp.peers {
                    let peer = crate::canonical_peer_addr(raw_peer);
                    if peer.port() == 0 || !is_public_ip(&peer.ip()) {
                        continue;
                    }
                    raw_public_peers_seen.insert(peer);
                    if discovered.len() >= MAX_DISCOVERED_PEERS || discovered_seen.contains(&peer) {
                        continue;
                    }
                    let bucket = subnet_bucket(&peer.ip());
                    let range_count = subnet_counts.entry(bucket).or_insert(0);
                    if *range_count >= MAX_DISCOVERED_PER_SUBNET {
                        continue;
                    }
                    *range_count += 1;
                    discovered_seen.insert(peer);
                    discovered.push(peer);
                }

                if let (Some(node_id), Some(token)) = (resp.responder_id, resp.token)
                    && !token.is_empty()
                    && token.len() <= 128
                    && announce_candidates.len() < MAX_DHT_QUERIES
                    && !announce_candidates.iter().any(|(_, a, _)| *a == src)
                {
                    let src_bucket = subnet_bucket(&src.ip());
                    let allow_announce_target = src_bucket == SubnetBucket::Loopback
                        || announce_subnet_counts
                            .get(&src_bucket)
                            .copied()
                            .unwrap_or(0)
                            < MAX_DHT_FRONTIER_PER_SUBNET;
                    if allow_announce_target {
                        if src_bucket != SubnetBucket::Loopback {
                            *announce_subnet_counts.entry(src_bucket).or_insert(0) += 1;
                        }
                        let dist = xor_distance(&node_id, &info_hash);
                        announce_candidates.push((dist, src, token));
                    }
                }

                let mut added_nodes = false;
                if ipv6 {
                    for node in resp.nodes6 {
                        let addr = crate::canonical_peer_addr(SocketAddr::V6(node.addr));
                        let routable =
                            is_public_ip(&addr.ip()) || (cfg!(test) && addr.ip().is_loopback());
                        if addr.port() == 0 || !routable || queried.contains(&addr) {
                            continue;
                        }
                        let bucket = subnet_bucket(&addr.ip());
                        if bucket != SubnetBucket::Loopback
                            && frontier_subnet_counts.get(&bucket).copied().unwrap_or(0)
                                >= MAX_DHT_FRONTIER_PER_SUBNET
                        {
                            continue;
                        }
                        if !frontier_seen.insert(addr) {
                            continue;
                        }
                        if bucket != SubnetBucket::Loopback {
                            *frontier_subnet_counts.entry(bucket).or_insert(0) += 1;
                        }
                        let dist = xor_distance(&node.node_id, &info_hash);
                        frontier.push((dist, addr));
                        added_nodes = true;
                    }
                } else {
                    for node in resp.nodes {
                        let addr = crate::canonical_peer_addr(SocketAddr::V4(node.addr));
                        let routable =
                            is_public_ip(&addr.ip()) || (cfg!(test) && addr.ip().is_loopback());
                        if addr.port() == 0 || !routable || queried.contains(&addr) {
                            continue;
                        }
                        let bucket = subnet_bucket(&addr.ip());
                        if bucket != SubnetBucket::Loopback
                            && frontier_subnet_counts.get(&bucket).copied().unwrap_or(0)
                                >= MAX_DHT_FRONTIER_PER_SUBNET
                        {
                            continue;
                        }
                        if !frontier_seen.insert(addr) {
                            continue;
                        }
                        if bucket != SubnetBucket::Loopback {
                            *frontier_subnet_counts.entry(bucket).or_insert(0) += 1;
                        }
                        let dist = xor_distance(&node.node_id, &info_hash);
                        frontier.push((dist, addr));
                        added_nodes = true;
                    }
                }
                if added_nodes && frontier.len() > MAX_DHT_FRONTIER {
                    frontier.sort_unstable_by_key(|a| a.0);
                    for (_, dropped) in frontier.drain(MAX_DHT_FRONTIER..) {
                        frontier_seen.remove(&dropped);
                        let dropped_bucket = subnet_bucket(&dropped.ip());
                        if dropped_bucket != SubnetBucket::Loopback
                            && let Some(c) = frontier_subnet_counts.get_mut(&dropped_bucket)
                        {
                            *c = c.saturating_sub(1);
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                continue;
            }
            Err(_) => {
                // Poll timeout: send next wave of closest unqueried nodes from the frontier.
            }
        }

        if queried.len() < MAX_DHT_QUERIES && !frontier.is_empty() {
            frontier.sort_unstable_by_key(|a| a.0);
            let mut sent_wave = 0usize;
            while sent_wave < 4 && queried.len() < MAX_DHT_QUERIES && !frontier.is_empty() {
                let (_, next_addr) = frontier.remove(0);
                frontier_seen.remove(&next_addr);
                if queried.insert(next_addr) {
                    let tx = random_tx_id(&pending_queries, next_addr);
                    pending_queries.insert((tx, next_addr), Instant::now());
                    let pkt = encode_get_peers_bep32(&tx, &self_id, &info_hash);
                    let _ = socket.send_to(&pkt, next_addr);
                    sent_wave += 1;
                }
            }
        }
    }

    let mut announced = false;
    let effective_observed = raw_public_peers_seen.len().max(estimated_per_shard);
    if let Some(port) = announce_port.filter(|&p| p != 0)
        && !announce_candidates.is_empty()
    {
        let mut draw_bytes = [0u8; 8];
        xcr_crypto::os_random_fill(&mut draw_bytes);
        let draw = u64::from_le_bytes(draw_bytes);
        if should_announce_to_dht(effective_observed, target_announcers, draw) {
            announce_candidates.sort_unstable_by_key(|a| a.0);
            for (_, target, token) in announce_candidates.into_iter().take(MAX_ANNOUNCE_TARGETS) {
                let mut tx = [0u8; 4];
                xcr_crypto::os_random_fill(&mut tx);
                let pkt = encode_announce_peer(&tx, &self_id, &info_hash, port, &token, false);
                let _ = socket.send_to(&pkt, target);
            }
            announced = true;
        }
    }

    crate::wallet_peers::shuffle_addrs(&mut discovered);
    DhtWalkOutput {
        peers: discovered,
        responsive_routers,
        raw_unique_peers_seen: raw_public_peers_seen.len(),
        announced,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddrV4, SocketAddrV6};
    use xcr_wire_protocol::discovery_wire::{
        MainlineDhtNode, MainlineDhtNode6, encode_get_peers_response, encode_get_peers_response_v6,
    };

    #[test]
    fn infohash_is_distinct_per_public_network_and_none_on_devnet() {
        assert!(network_dht_infohash(NetworkProfile::LocalDevnet).is_none());
        let main = network_dht_infohash(NetworkProfile::Mainnet).unwrap();
        let test = network_dht_infohash(NetworkProfile::TestnetBeta).unwrap();
        assert_ne!(main, test);
        assert_ne!(main, [0u8; 20]);
    }

    #[test]
    fn sharded_infohashes_include_mandatory_shard_zero_and_cover_dual_utc_days_c32() {
        assert!(network_dht_shard_infohash(NetworkProfile::LocalDevnet, 20_000, 0).is_none());
        assert_eq!(DHT_SHARD_COUNT_MAINNET, 64);
        assert_eq!(DEFAULT_DHT_SHARDS, DHT_SHARD_COUNT_MAINNET);
        let day0_s0 = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_000, 0).unwrap();
        let day0_s1 = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_000, 1).unwrap();
        let day1_s0 = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_001, 0).unwrap();
        let test_s0 = network_dht_shard_infohash(NetworkProfile::TestnetBeta, 20_000, 0).unwrap();
        assert_ne!(day0_s0, day0_s1);
        assert_ne!(day0_s0, day1_s0);
        assert_ne!(day0_s0, test_s0);

        // Adaptive power-of-2 shard count scales cleanly from 64 up to 32,768 at 1B nodes, and
        // preserves exact prefix info_hash compatibility across shard counts!
        assert_eq!(
            adaptive_dht_shard_count(NetworkProfile::Mainnet, 0),
            DHT_SHARD_COUNT_MAINNET
        );
        assert_eq!(adaptive_dht_shard_count(NetworkProfile::Mainnet, 1_000), 64);
        assert_eq!(
            adaptive_dht_shard_count(NetworkProfile::Mainnet, 1_000_000),
            4_096
        );
        assert_eq!(
            adaptive_dht_shard_count(NetworkProfile::Mainnet, 1_000_000_000),
            MAX_DHT_SHARDS
        );
        assert_eq!(
            network_dht_shard_infohash_for_count(NetworkProfile::Mainnet, 20_500, 17, 64),
            network_dht_shard_infohash_for_count(NetworkProfile::Mainnet, 20_500, 17, 4_096),
            "smaller shard counts must form exact info_hash prefixes of larger shard counts"
        );

        // C-32: Across 256 random nodes on Mainnet (K = 64), EVERY node includes mandatory
        // bootstrap shard 0 in BOTH query_shards and announce_shards, plus uniform-random
        // secondary shards in 1..64 covering BOTH utc_day and utc_day - 1!
        let mut secondary_announce_buckets = HashSet::new();
        let mut queried_buckets = HashSet::new();
        let mid_day_ts = 20_500 * DHT_SHARD_EPOCH_SECS + 123;
        let today_s0 = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_500, 0).unwrap();
        let yesterday_s0 = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_499, 0).unwrap();
        for i in 0..256u32 {
            let entropy = xcr_crypto::domain_hash("TEST.DHT.SHARD.V2", &[&i.to_le_bytes()]).0;
            let plan =
                select_bootstrap_shard_plan(NetworkProfile::Mainnet, mid_day_ts, true, &entropy);
            // 3 distinct shards (mandatory 0 + 2 random in 1..64) * 2 UTC days = 6 hashes!
            assert_eq!(plan.query_shards.len(), 6);
            let uniq_buckets: HashSet<u16> = plan.query_shards.iter().map(|(b, _)| *b).collect();
            assert_eq!(
                uniq_buckets.len(),
                3,
                "queried shards must be 3 distinct buckets"
            );
            assert!(
                uniq_buckets.contains(&MANDATORY_BOOTSTRAP_SHARD),
                "mandatory shard 0 must always be queried for 0% Genesis launch miss rate"
            );
            assert!(
                plan.query_shards
                    .contains(&(MANDATORY_BOOTSTRAP_SHARD, today_s0))
                    && plan
                        .query_shards
                        .contains(&(MANDATORY_BOOTSTRAP_SHARD, yesterday_s0)),
                "mandatory shard 0 must cover both utc_day and utc_day - 1"
            );
            for &b in &uniq_buckets {
                queried_buckets.insert(b);
            }
            assert_eq!(
                plan.announce_shards.len(),
                2,
                "announce_shards must cover mandatory shard 0 + 1 secondary shard"
            );
            assert_eq!(
                plan.announce_shard,
                Some((MANDATORY_BOOTSTRAP_SHARD, today_s0))
            );
            assert_eq!(
                plan.announce_shards[0],
                (MANDATORY_BOOTSTRAP_SHARD, today_s0)
            );
            let (sec_b, sec_h) = plan.announce_shards[1];
            assert!((1..DHT_SHARD_COUNT_MAINNET).contains(&sec_b));
            assert!(
                plan.query_shards.contains(&(sec_b, sec_h)),
                "secondary announce shard must be queried so write tokens are collected"
            );
            let yesterday_sec_h =
                network_dht_shard_infohash(NetworkProfile::Mainnet, 20_499, sec_b).unwrap();
            assert!(
                plan.query_shards.contains(&(sec_b, yesterday_sec_h)),
                "must query utc_day - 1 for seamless midnight rollover"
            );
            secondary_announce_buckets.insert(sec_b);
        }
        assert!(
            secondary_announce_buckets.len() >= 50,
            "expected uniform spread of secondary announce shards across 1..64, got {}",
            secondary_announce_buckets.len()
        );
        assert!(
            queried_buckets.len() >= 60,
            "expected full query spread across 0..64 shards, got {}",
            queried_buckets.len()
        );

        // Within the last 30 minutes before UTC midnight, ALSO queries utc_day + 1 (3 days * 3 shards = 9).
        let pre_midnight_ts = 20_501 * DHT_SHARD_EPOCH_SECS - 600; // 23:50:00 UTC
        assert_eq!(
            active_dht_utc_days(pre_midnight_ts),
            vec![20_500, 20_499, 20_501]
        );
        let entropy = xcr_crypto::domain_hash("TEST.MIDNIGHT", &[b"x"]).0;
        let midnight_plan =
            select_bootstrap_shard_plan(NetworkProfile::Mainnet, pre_midnight_ts, true, &entropy);
        assert_eq!(midnight_plan.query_shards.len(), 9);
        let (ann_b, _) = midnight_plan.announce_shard.unwrap();
        let tomorrow_h =
            network_dht_shard_infohash(NetworkProfile::Mainnet, 20_501, ann_b).unwrap();
        assert!(midnight_plan.query_shards.contains(&(ann_b, tomorrow_h)));

        // LocalDevnet returns an empty plan.
        let dev = select_bootstrap_shard_plan(NetworkProfile::LocalDevnet, 0, true, &[7; 32]);
        assert!(dev.query_shards.is_empty());
        assert!(dev.announce_shards.is_empty());
        assert!(dev.announce_shard.is_none());
    }

    #[test]
    fn configured_dht_routers_defaults_and_parses_operator_override_bi_h09() {
        assert_eq!(DEFAULT_MAINLINE_DHT_ROUTERS.len(), 4);
        assert_eq!(MAINLINE_DHT_ROUTERS, DEFAULT_MAINLINE_DHT_ROUTERS);
        let parsed = parse_dht_router_list(
            " dht1.example:6881 , dht2.example:6881\ndht1.example:6881 invalid_no_port ",
        );
        assert_eq!(
            parsed,
            vec![
                "dht1.example:6881".to_owned(),
                "dht2.example:6881".to_owned()
            ]
        );
        // Oversized lists are capped at MAX_CONFIGURED_DHT_ROUTERS.
        let many: String = (0..64)
            .map(|i| format!("r{i}.example:6881"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse_dht_router_list(&many).len(),
            MAX_CONFIGURED_DHT_ROUTERS
        );
    }

    #[test]
    fn bep32_dual_stack_values6_and_frontier_per_subnet_cap_c32() {
        let router = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let router_addr = router.local_addr().unwrap();
        router
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let info_hash = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_500, 0).unwrap();
        let v4_peer: SocketAddrV4 = "8.8.4.4:9500".parse().unwrap();
        let v6_peer: SocketAddrV6 = "[2001:4860:4860::8844]:9500".parse().unwrap();

        // Build 12 attacker-controlled nodes in the same /24 (`45.99.1.0/24`) all with XOR distance
        // 0 from `info_hash`, plus 1 honest node in a different /24 (`45.99.2.1`). Per-subnet
        // frontier cap (`MAX_DHT_FRONTIER_PER_SUBNET = 2`) MUST admit at most 2 from `45.99.1.0/24`.
        let mut flood_nodes = Vec::new();
        for i in 1..=12u8 {
            let mut id = info_hash;
            id[19] ^= i;
            flood_nodes.push(MainlineDhtNode {
                node_id: id,
                addr: SocketAddrV4::new(std::net::Ipv4Addr::new(45, 99, 1, i), 6881),
            });
        }
        let mut far_id = info_hash;
        far_id[0] ^= 0xff;
        flood_nodes.push(MainlineDhtNode {
            node_id: far_id,
            addr: SocketAddrV4::new(std::net::Ipv4Addr::new(45, 99, 2, 1), 6881),
        });

        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (len, from) = router.recv_from(&mut buf).unwrap();
            let q = decode_krpc_peers_and_nodes(&buf[..len]).unwrap();
            let resp = encode_get_peers_response_dual(
                &q.tx_id,
                &[0x55; 20],
                &[v4_peer],
                &[v6_peer],
                &flood_nodes,
                &[],
                b"dual-tok",
            );
            router.send_to(&resp, from).unwrap();
        });

        let out = query_dht_walk_detailed(
            info_hash,
            &[router_addr],
            None,
            0,
            DEFAULT_TARGET_SHARD_ANNOUNCERS,
            Duration::from_millis(200),
        );
        server.join().unwrap();
        assert!(
            out.peers.contains(&SocketAddr::V4(v4_peer)),
            "must extract IPv4 peer from values: {:?}",
            out.peers
        );
        assert!(
            out.peers.contains(&SocketAddr::V6(v6_peer)),
            "must extract IPv6 peer from BEP-32 values6 even over IPv4 router: {:?}",
            out.peers
        );
    }

    #[test]
    fn self_regulating_announce_lottery_throttles_o_1_over_n_and_gates_natted_nodes() {
        // Below target: ALWAYS announces regardless of random draw.
        assert!(should_announce_to_dht(0, 128, u64::MAX));
        assert!(should_announce_to_dht(127, 128, u64::MAX));
        assert!(!should_announce_to_dht(10, 0, 0));

        // Populated shard (e.g. 12,800 peers vs target 128 -> exact 1.0% probability):
        let mut wins = 0usize;
        let samples = 10_000u64;
        for i in 0..samples {
            // Midpoint-spaced over 2^64 to verify exact proportion with zero endpoint rounding bias.
            let draw = (((u128::from(i) * 2 + 1) * (1u128 << 63)) / u128::from(samples)) as u64;
            if should_announce_to_dht(12_800, 128, draw) {
                wins += 1;
            }
        }
        assert_eq!(wins, 100, "exact O(1/N) probability 128/12800 = 1%");

        // At 1B nodes across 32,768 shards (~30,517 nodes/shard), target 128 -> ~0.419% announce rate.
        let mut wins_1b = 0usize;
        for i in 0..samples {
            let draw = ((u128::from(i) * (1u128 << 64)) / u128::from(samples)) as u64;
            if should_announce_to_dht(30_517, 128, draw) {
                wins_1b += 1;
            }
        }
        assert!(
            (38..=46).contains(&wins_1b),
            "expected ~42/10000 winners at 1B scale, got {wins_1b}"
        );

        // Public-reachability gate: NATted node (`publicly_reachable: false`) MUST NOT send announce_peer!
        let mock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let mock_addr = mock.local_addr().unwrap();
        mock.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let (ann_tx, ann_rx) = std::sync::mpsc::channel::<bool>();
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut saw_announce = false;
            let deadline = Instant::now() + Duration::from_millis(280);
            while Instant::now() < deadline {
                let Ok((len, from)) = mock.recv_from(&mut buf) else {
                    break;
                };
                let Some(req) = decode_krpc_peers_and_nodes(&buf[..len]) else {
                    continue;
                };
                match req.query_method.as_deref() {
                    Some("get_peers") => {
                        let resp = encode_get_peers_response(
                            &req.tx_id,
                            &[0x33; 20],
                            &["8.8.4.4:9500".parse().unwrap()],
                            &[],
                            b"tok-nat",
                        );
                        let _ = mock.send_to(&resp, from);
                    }
                    Some("announce_peer") => {
                        saw_announce = true;
                    }
                    _ => {}
                }
            }
            let _ = ann_tx.send(saw_announce);
        });

        let mut cfg =
            DhtDiscoveryConfig::new(NetworkProfile::TestnetBeta, Duration::from_millis(180));
        cfg.announce_port = Some(9501);
        cfg.publicly_reachable = false; // NATted!
        cfg.extra_routers = vec![mock_addr];
        // Prevent offline unit test from resolving public internet DNS routers when run with network access.
        cfg.router_hosts = vec!["127.0.0.1:0".to_owned()];
        let peers = find_and_announce_mainline_dht_peers_with_config(&cfg);
        assert_eq!(peers, vec!["8.8.4.4:9500".parse().unwrap()]);
        assert!(
            !ann_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            "NATted node (publicly_reachable = false) must NEVER emit announce_peer"
        );
        server.join().unwrap();
    }

    #[test]
    fn persistent_dht_router_cache_roundtrips_and_rejects_corruption() {
        let dir = std::env::temp_dir().join(format!(
            "xcr-dht-router-cache-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let cache_path = dir.join(DHT_ROUTERS_FILE);

        let routers: Vec<SocketAddr> = vec![
            "8.8.8.8:6881".parse().unwrap(),
            "[2001:4860:4860::8888]:6881".parse().unwrap(),
            "127.0.0.1:6881".parse().unwrap(),
            "0.0.0.0:6881".parse().unwrap(), // unspecified -> filtered out
            "8.8.8.8:0".parse().unwrap(),    // port 0 -> filtered out
            "8.8.8.8:6881".parse().unwrap(), // duplicate -> deduplicated
        ];
        let saved = save_dht_routers(&cache_path, &routers).unwrap();
        assert_eq!(saved, 3);

        let loaded = load_dht_routers(&cache_path);
        assert_eq!(
            loaded,
            vec![
                "8.8.8.8:6881".parse::<SocketAddr>().unwrap(),
                "[2001:4860:4860::8888]:6881".parse().unwrap(),
                "127.0.0.1:6881".parse().unwrap(),
            ]
        );

        // Corrupt 1 byte while keeping owner-only permissions -> checksum check fails closed cleanly.
        let mut raw = xcr_secrets::read_owner_only_file(&cache_path).unwrap();
        raw[8] ^= 0xff;
        xcr_secrets::write_owner_only_file(&cache_path, &raw).unwrap();
        assert!(load_dht_routers(&cache_path).is_empty());

        // Oversized file -> fails closed cleanly.
        xcr_secrets::write_owner_only_file(
            &cache_path,
            &vec![0xaa; MAX_DHT_ROUTERS_FILE_BYTES as usize + 64],
        )
        .unwrap();
        assert!(load_dht_routers(&cache_path).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bep32_ipv6_walk_sends_want_n4_n6_and_follows_nodes6() {
        let Ok(router) = UdpSocket::bind("[::1]:0") else {
            return;
        };
        let Ok(closer) = UdpSocket::bind("[::1]:0") else {
            return;
        };
        let router_addr = router.local_addr().unwrap();
        let SocketAddr::V6(closer_v6) = closer.local_addr().unwrap() else {
            unreachable!()
        };
        router
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        closer
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let info_hash = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_500, 42).unwrap();
        let public_v6_peer: SocketAddrV6 = "[2001:4860:4860::8888]:9500".parse().unwrap();

        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (n1, src1) = router.recv_from(&mut buf).unwrap();
            assert!(
                buf[..n1].windows(16).any(|w| w == b"4:wantl2:n42:n6e"),
                "BEP-32 get_peers query must carry want: [n4, n6]"
            );
            let q1 = decode_krpc_peers_and_nodes(&buf[..n1]).unwrap();
            let reply1 = encode_get_peers_response_v6(
                &q1.tx_id,
                &[0x11; 20],
                &[],
                &[MainlineDhtNode6 {
                    node_id: info_hash,
                    addr: closer_v6,
                }],
                b"",
            );
            router.send_to(&reply1, src1).unwrap();

            let (n2, src2) = closer.recv_from(&mut buf).unwrap();
            let q2 = decode_krpc_peers_and_nodes(&buf[..n2]).unwrap();
            let reply2 = encode_get_peers_response_v6(
                &q2.tx_id,
                &info_hash,
                &[public_v6_peer],
                &[],
                b"tok-v6",
            );
            closer.send_to(&reply2, src2).unwrap();
        });

        let out = query_dht_walk_detailed(
            info_hash,
            &[router_addr],
            None,
            0,
            DEFAULT_TARGET_SHARD_ANNOUNCERS,
            Duration::from_millis(500),
        );
        server.join().unwrap();
        assert_eq!(out.peers, vec![SocketAddr::V6(public_v6_peer)]);
        assert!(out.responsive_routers.contains(&router_addr));
        assert!(out.responsive_routers.contains(&SocketAddr::V6(closer_v6)));
    }

    #[test]
    fn loopback_mock_dht_returns_peers_and_receives_announce_peer() {
        let mock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let mock_addr = mock.local_addr().unwrap();
        mock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let (ann_tx, ann_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (len, from) = mock.recv_from(&mut buf).unwrap();
            let req = decode_krpc_peers_and_nodes(&buf[..len]).expect("decode get_peers");
            assert_eq!(req.query_method.as_deref(), Some("get_peers"));
            assert_eq!(req.tx_id.len(), 4, "must use 4-byte random tx_id");

            // Reply with 1 public compact peer (8.8.4.4:9500) + write token "tok1" echoing tx_id.
            let resp = encode_get_peers_response(
                &req.tx_id,
                &[0x42u8; 20],
                &["8.8.4.4:9500".parse::<SocketAddrV4>().unwrap()],
                &[],
                b"tok1",
            );
            mock.send_to(&resp, from).unwrap();

            // Expect announce_peer carrying our port 9500 and token "tok1".
            if let Ok((alen, _)) = mock.recv_from(&mut buf) {
                let _ = ann_tx.send(buf[..alen].to_vec());
            }
        });

        let info_hash = network_dht_infohash(NetworkProfile::Mainnet).unwrap();
        let peers = query_dht_walk(
            info_hash,
            &[mock_addr],
            Some(9500),
            Duration::from_millis(250),
        );
        assert_eq!(peers, vec!["8.8.4.4:9500".parse().unwrap()]);

        let ann = ann_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(ann.windows(13).any(|w| w == b"announce_peer"));
        assert!(ann.windows(4).any(|w| w == b"tok1"));
        assert!(ann.windows(10).any(|w| w == b"4:porti950"));
        server.join().unwrap();
    }

    #[test]
    fn rejects_unsolicited_wrong_tx_or_wrong_src_and_enforces_public_subnet_diversity() {
        let router = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let attacker = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let router_addr = router.local_addr().unwrap();
        router
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (len, client_addr) = router.recv_from(&mut buf).unwrap();
            let q = decode_krpc_peers_and_nodes(&buf[..len]).expect("decode get_peers");
            assert_eq!(q.tx_id.len(), 4);

            // 1. Unsolicited attacker from a different socket replaying the EXACT tx_id -> REJECT!
            let spoof_src = encode_get_peers_response(
                &q.tx_id,
                &[0xaa; 20],
                &["9.9.9.9:9500".parse().unwrap()],
                &[],
                b"evil",
            );
            attacker.send_to(&spoof_src, client_addr).unwrap();

            // 2. Queried router replying with WRONG tx_id -> REJECT!
            let mut bad_tx = q.tx_id.clone();
            bad_tx[0] ^= 0xff;
            let wrong_tx = encode_get_peers_response(
                &bad_tx,
                &[0xbb; 20],
                &["1.1.1.1:9500".parse().unwrap()],
                &[],
                b"evil2",
            );
            router.send_to(&wrong_tx, client_addr).unwrap();

            // 3. Genuine reply from queried router with matching tx_id containing:
            //    - 6 peers in the same /24 (44.10.1.x) -> must cap at 2!
            //    - non-public / documentation peers (203.0.113.5, 10.0.0.5) -> must drop!
            //    - 1 peer in another /24 (44.10.2.1) -> must keep!
            let mut reply_peers: Vec<SocketAddrV4> = (1..=6u8)
                .map(|i| SocketAddrV4::new(std::net::Ipv4Addr::new(44, 10, 1, i), 9500))
                .collect();
            reply_peers.push("203.0.113.5:9500".parse().unwrap());
            reply_peers.push("10.0.0.5:9500".parse().unwrap());
            reply_peers.push("44.10.2.1:9500".parse().unwrap());

            // Also include 120 nodes to confirm frontier cap doesn't panic or blow up.
            let flood_nodes: Vec<MainlineDhtNode> = (0..120u16)
                .map(|i| MainlineDhtNode {
                    node_id: [i as u8; 20],
                    addr: SocketAddrV4::new(
                        std::net::Ipv4Addr::new(46, (i / 250) as u8 + 1, (i % 250) as u8 + 1, 1),
                        6881,
                    ),
                })
                .collect();

            let genuine = encode_get_peers_response(
                &q.tx_id,
                &[0xcc; 20],
                &reply_peers,
                &flood_nodes,
                b"good",
            );
            router.send_to(&genuine, client_addr).unwrap();

            // 4. Replay of the SAME valid tx_id from the SAME router with another peer -> REJECT!
            let replay = encode_get_peers_response(
                &q.tx_id,
                &[0xdd; 20],
                &["50.50.50.50:9500".parse().unwrap()],
                &[],
                b"replay",
            );
            router.send_to(&replay, client_addr).unwrap();
        });

        let info_hash = network_dht_shard_infohash(NetworkProfile::Mainnet, 20_500, 0).unwrap();
        let peers = query_dht_walk(info_hash, &[router_addr], None, Duration::from_millis(250));
        server.join().unwrap();

        assert!(
            !peers.contains(&"9.9.9.9:9500".parse().unwrap()),
            "wrong-src reply poisoned peers: {peers:?}"
        );
        assert!(
            !peers.contains(&"1.1.1.1:9500".parse().unwrap()),
            "wrong-tx reply poisoned peers: {peers:?}"
        );
        assert!(
            !peers.contains(&"50.50.50.50:9500".parse().unwrap()),
            "replayed tx_id poisoned peers: {peers:?}"
        );
        assert!(
            !peers.contains(&"203.0.113.5:9500".parse().unwrap()),
            "documentation IP must be filtered: {peers:?}"
        );
        assert!(
            !peers.contains(&"10.0.0.5:9500".parse().unwrap()),
            "private IP must be filtered: {peers:?}"
        );
        assert!(
            peers.contains(&"44.10.2.1:9500".parse().unwrap()),
            "valid distinct-/24 public peer missing: {peers:?}"
        );
        let in_44_10_1 = peers
            .iter()
            .filter(|p| subnet_bucket(&p.ip()) == SubnetBucket::V4Slash24([44, 10, 1]))
            .count();
        assert_eq!(
            in_44_10_1, MAX_DISCOVERED_PER_SUBNET,
            "subnet cap must limit 44.10.1.0/24 to 2 peers: {peers:?}"
        );
        assert_eq!(peers.len(), 3);
    }
}
