// SPDX-License-Identifier: AGPL-3.0-only
//! Background telemetry & sanitized `node.log` polling (`fetch_snapshot`) and rolling sparkline history.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_console_sys::sanitize_terminal_text;
use xcr_p2p::wallet_peers::{PeerBook, find_nearby_nodes_for_network};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Amount, BITS_PER_CREDIT};

use crate::layout::Layout;
use crate::lifecycle::{self, NodeStatus};

const RPC_TIMEOUT: Duration = Duration::from_millis(700);
const REMOTE_TELEMETRY_TIMEOUT: Duration = Duration::from_millis(450);
const MAX_REMOTE_PROBES_PER_TICK: usize = 4;
const LAN_DISCOVERY_WAIT: Duration = Duration::from_millis(120);
const LAN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const PEER_BOOK_INTRODUCE_INTERVAL: Duration = Duration::from_secs(90);
const PEER_BACKOFF_BASE: Duration = Duration::from_secs(2);
const PEER_BACKOFF_MAX: Duration = Duration::from_secs(60);
const MAX_TRACKED_PEER_HEALTH: usize = 128;
const MAX_HISTORY_SAMPLES: usize = 160;
const SEED_CACHE_EMPTY_TTL: Duration = Duration::from_secs(60);
const SEED_CACHE_DEGRADED_TTL: Duration = Duration::from_secs(30);
const SEED_CACHE_POPULATED_TTL: Duration = Duration::from_secs(15 * 60);
const LOG_TAIL_SEEK_BYTES: u64 = 4096;
const LOG_TAIL_MAX_READ_BYTES: u64 = 8192;
const LOG_TAIL_MAX_LINES: usize = 256;

/// Where live network figures came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Via {
    Local,
    Seed,
}

/// Live network-wide consensus telemetry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Net {
    pub epoch: u64,
    pub supply_bits: u128,
    pub burned_bits: u128,
    pub payments: u64,
    pub peers: u64,
    pub miners: u64,
}

impl Net {
    /// Circulating supply as a canonical 12-decimal protocol [`Amount`].
    pub const fn supply(self) -> Amount {
        Amount::from_bits(self.supply_bits)
    }

    /// Total burned supply as a canonical 12-decimal protocol [`Amount`].
    pub const fn burned(self) -> Amount {
        Amount::from_bits(self.burned_bits)
    }
}

/// Live wallet balance snapshot combining public `Account`, Mainnet shielded pool (`pq_pool`),
/// and pending Stealth V3 balances so private-by-default Mainnet users never see `0 XCR` in TUI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub found: bool,
    /// Combined balance (`public_bits + shielded_bits + pending_stealth_bits`).
    pub bits: u128,
    /// Transparent public `Account` balance in bits (`10^-12 XCR`).
    pub public_bits: u128,
    /// Unspent shielded `pq_pool` balance in bits (`10^-12 XCR`).
    pub shielded_bits: u128,
    /// Pending / claimed-settling Stealth V3 balance in bits (`10^-12 XCR`).
    pub pending_stealth_bits: u128,
}

impl Account {
    /// Constructs a public-account-only balance snapshot.
    pub const fn public_only(found: bool, public_bits: u128) -> Self {
        let eff = if found { public_bits } else { 0 };
        Self {
            found,
            bits: eff,
            public_bits: eff,
            shielded_bits: 0,
            pending_stealth_bits: 0,
        }
    }

    /// Constructs a combined Mainnet-aware balance snapshot across Public Account, Shielded Pool,
    /// and Pending Stealth balances.
    pub const fn combined(
        public_found: bool,
        public_bits: u128,
        shielded_bits: u128,
        pending_stealth_bits: u128,
    ) -> Self {
        let eff_public = if public_found { public_bits } else { 0 };
        let total = eff_public
            .saturating_add(shielded_bits)
            .saturating_add(pending_stealth_bits);
        Self {
            found: public_found || shielded_bits > 0 || pending_stealth_bits > 0,
            bits: total,
            public_bits: eff_public,
            shielded_bits,
            pending_stealth_bits,
        }
    }

    /// Combined balance as a canonical 12-decimal protocol [`Amount`].
    pub const fn balance(self) -> Amount {
        Amount::from_bits(self.bits)
    }
}

/// Formats raw `u128` bits (`10^-12 XCR`) with exact 12-decimal precision (`"{whole}.{frac:012} XCR"`).
pub fn format_bits_xcr(bits: u128) -> String {
    Amount::from_bits(bits).to_string()
}

/// Converts raw `u128` bits (`10^-12 XCR`) to floating-point XCR for sparkline plotting.
pub fn bits_to_credits_f64(bits: u128) -> f64 {
    (bits as f64) / (BITS_PER_CREDIT as f64)
}

/// Raw result of a single background telemetry & log poll (`fetch_snapshot`).
pub struct LiveData {
    pub network_name: String,
    pub node_status: NodeStatus,
    pub net: Option<Net>,
    pub via: Option<Via>,
    pub account: Option<Account>,
    pub log_lines: Vec<String>,
    pub outdated_notice: Option<String>,
}

impl LiveData {
    /// Merges scanned Mainnet shielded-pool (`pq_pool`) and pending Stealth V3 balances into
    /// `self.account` when connected to a matching local node (`Via::Local`), ensuring private
    /// balances are always reflected in the combined TUI hero even before a public `Account` is
    /// activated on-chain.
    pub fn apply_private_balances(&mut self, shielded_bits: u128, pending_stealth_bits: u128) {
        if let Some(prev) = self.account {
            self.account = Some(Account::combined(
                prev.found
                    && (prev.public_bits > 0
                        || (prev.shielded_bits == 0 && prev.pending_stealth_bits == 0)),
                prev.public_bits,
                shielded_bits,
                pending_stealth_bits,
            ));
        } else if self.via == Some(Via::Local) && (shielded_bits > 0 || pending_stealth_bits > 0) {
            self.account = Some(Account::combined(
                false,
                0,
                shielded_bits,
                pending_stealth_bits,
            ));
        }
    }
}

/// Accumulated live dashboard state shared lock-briefly between the background worker and UI loop.
pub struct LiveSnapshot {
    pub network_name: String,
    pub node_status: NodeStatus,
    pub net: Option<Net>,
    pub via: Option<Via>,
    pub account: Option<Account>,
    pub log_lines: Vec<String>,
    pub outdated_notice: Option<String>,
    pub balance_history: Vec<f64>,
    pub peer_history: Vec<f64>,
    pub readings: usize,
    pub session_start_bits: Option<u128>,
}

impl LiveSnapshot {
    pub fn empty(network_name: String) -> Self {
        let clean_net = sanitize_terminal_text(&network_name);
        let net_label = if clean_net.is_empty() {
            Layout::default_network_name_now().to_owned()
        } else {
            clean_net
        };
        Self {
            node_status: NodeStatus {
                running: false,
                pid: None,
                network: net_label.clone(),
                reward_line: "Rewards go to the node's own wallet.".to_owned(),
                rpc: None,
            },
            network_name: net_label,
            net: None,
            via: None,
            account: None,
            log_lines: Vec::new(),
            outdated_notice: None,
            balance_history: Vec::new(),
            peer_history: Vec::new(),
            readings: 0,
            session_start_bits: None,
        }
    }

    pub fn clone_snapshot(&self) -> Self {
        Self {
            network_name: self.network_name.clone(),
            node_status: NodeStatus {
                running: self.node_status.running,
                pid: self.node_status.pid,
                network: self.node_status.network.clone(),
                reward_line: self.node_status.reward_line.clone(),
                rpc: self.node_status.rpc,
            },
            net: self.net,
            via: self.via,
            account: self.account,
            log_lines: self.log_lines.clone(),
            outdated_notice: self.outdated_notice.clone(),
            balance_history: self.balance_history.clone(),
            peer_history: self.peer_history.clone(),
            readings: self.readings,
            session_start_bits: self.session_start_bits,
        }
    }

    pub fn reset_wallet_tracking(&mut self) {
        self.account = None;
        self.balance_history.clear();
        self.session_start_bits = None;
    }

    pub fn apply(&mut self, data: LiveData) {
        self.readings = self.readings.saturating_add(1);
        self.network_name = data.network_name;
        self.node_status = data.node_status;
        self.net = data.net;
        self.via = data.via;
        self.account = data.account;
        self.log_lines = data.log_lines;
        self.outdated_notice = data.outdated_notice;

        let peer_sample = match data.net {
            Some(n) => n.peers as f64,
            None => 0.0,
        };
        push_capped(&mut self.peer_history, peer_sample);

        if let Some(acc) = data.account {
            let _ = self.session_start_bits.get_or_insert(acc.bits);
            push_capped(&mut self.balance_history, bits_to_credits_f64(acc.bits));
        }
    }

    pub fn earned_bits(&self, current_bits: u128) -> u128 {
        match self.session_start_bits {
            Some(start) => current_bits.saturating_sub(start),
            None => 0,
        }
    }
}

fn push_capped(buf: &mut Vec<f64>, val: f64) {
    if buf.len() >= MAX_HISTORY_SAMPLES {
        buf.remove(0);
    }
    buf.push(val);
}

#[cfg(test)]
struct SeedCacheEntry {
    network_name: String,
    seeds: Vec<SocketAddr>,
    fetched_at: Instant,
}

#[cfg(test)]
impl SeedCacheEntry {
    fn is_fresh(&self, network_name: &str, now: Instant) -> bool {
        if self.network_name != network_name {
            return false;
        }
        let ttl = if self.seeds.is_empty() {
            SEED_CACHE_EMPTY_TTL
        } else {
            SEED_CACHE_POPULATED_TTL
        };
        now.saturating_duration_since(self.fetched_at) < ttl
    }
}

#[cfg(test)]
fn cached_seeds_with(
    cache: &Mutex<Option<SeedCacheEntry>>,
    network_name: &str,
    now: Instant,
    resolve: impl FnOnce() -> Vec<SocketAddr>,
) -> Vec<SocketAddr> {
    {
        let guard = cache.lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some(entry) = guard.as_ref()
            && entry.is_fresh(network_name, now)
        {
            return entry.seeds.clone();
        }
    }
    let list = resolve();
    let mut guard = cache.lock().unwrap_or_else(|poison| poison.into_inner());
    *guard = Some(SeedCacheEntry {
        network_name: network_name.to_owned(),
        seeds: list.clone(),
        fetched_at: now,
    });
    list
}

/// Per-peer telemetry health and exponential backoff state (`[S5-H3]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PeerHealth {
    consecutive_failures: u32,
    successes: u32,
    avg_latency_ms: u32,
    backoff_until: Option<Instant>,
    last_probed: Option<Instant>,
}

impl PeerHealth {
    fn record_success(&mut self, latency: Duration, now: Instant) {
        self.consecutive_failures = 0;
        self.successes = self.successes.saturating_add(1);
        let sample_ms = u32::try_from(latency.as_millis()).unwrap_or(u32::MAX);
        self.avg_latency_ms = if self.avg_latency_ms == 0 {
            sample_ms
        } else {
            (self.avg_latency_ms.saturating_mul(3) + sample_ms) / 4
        };
        self.backoff_until = None;
        self.last_probed = Some(now);
    }

    fn record_failure(&mut self, now: Instant) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = self.consecutive_failures.saturating_sub(1).min(5);
        let wait = PEER_BACKOFF_BASE
            .saturating_mul(1u32 << shift)
            .min(PEER_BACKOFF_MAX);
        self.backoff_until = Some(now + wait);
        self.last_probed = Some(now);
    }

    fn is_backed_off(&self, now: Instant) -> bool {
        self.backoff_until.is_some_and(|until| now < until)
    }

    /// Lower score sorts first: zero-failure responsive peers rank ahead of slow or degraded ones.
    fn rank_score(&self) -> u64 {
        let fail_penalty = u64::from(self.consecutive_failures).saturating_mul(100_000);
        let latency = if self.avg_latency_ms == 0 {
            500
        } else {
            u64::from(self.avg_latency_ms)
        };
        let bonus = u64::from(self.successes.min(10)).saturating_mul(15);
        fail_penalty.saturating_add(latency).saturating_sub(bonus)
    }
}

/// Dynamic rotating telemetry peer pool combining local RPC, persisted [`PeerBook`] peers,
/// LAN discovery (`find_nearby_nodes_for_network`), health scoring, and exponential failure
/// backoff so dashboard telemetry stays live under extreme peer churn (`[S5-H3]`).
pub struct TelemetryPeerPool {
    network_name: String,
    peer_book_path: Option<std::path::PathBuf>,
    peer_book: PeerBook,
    seeds: Vec<SocketAddr>,
    health: BTreeMap<SocketAddr, PeerHealth>,
    rotation_cursor: usize,
    probe_counter: u64,
    last_seed_refresh: Option<Instant>,
    last_lan_refresh: Option<Instant>,
    last_introduce: Option<Instant>,
    last_remote_succeeded: bool,
}

impl TelemetryPeerPool {
    /// Creates a new telemetry peer pool for `network_name` backed by an optional `PeerBook` file
    /// and initial `seed_peers`.
    pub fn new(
        network_name: impl Into<String>,
        peer_book_path: Option<std::path::PathBuf>,
        seed_peers: &[SocketAddr],
    ) -> Self {
        let peer_book = PeerBook::open(peer_book_path.clone(), seed_peers);
        Self {
            network_name: network_name.into(),
            peer_book_path,
            peer_book,
            seeds: seed_peers.to_vec(),
            health: BTreeMap::new(),
            rotation_cursor: 0,
            probe_counter: 0,
            last_seed_refresh: None,
            last_lan_refresh: None,
            last_introduce: None,
            last_remote_succeeded: true,
        }
    }

    /// Creates a pool synced with `layout`'s persisted `peers-<network>.txt` and any saved node
    /// peers in `<node_dir>/peers.txt`.
    pub fn for_layout(layout: &Layout, network_name: &str) -> Self {
        let book_path = layout.peer_book_file_for_network(network_name);
        let mut pool = Self::new(network_name, Some(book_path), &[]);
        pool.absorb_node_saved_peers(&layout.node_dir_for_network(network_name));
        pool
    }

    /// Reads `<node_dir>/peers.txt` (if present) and registers non-duplicate peers as nearby
    /// telemetry candidates without modifying the node's own peer file.
    fn absorb_node_saved_peers(&mut self, node_dir: &Path) {
        let path = node_dir.join(xcr_node::PEERS_FILE);
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        for line in text.lines().take(64) {
            if let Some(addr) = line
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<SocketAddr>().ok())
            {
                self.peer_book.add_nearby(addr);
            }
        }
    }

    /// Adds a newly discovered peer into the pool's `PeerBook`.
    pub fn add_peer(&mut self, addr: SocketAddr) {
        self.peer_book.add_nearby(addr);
    }

    /// Returns the number of consecutive failures recorded for `addr`.
    pub fn consecutive_failures(&self, addr: &SocketAddr) -> u32 {
        self.health.get(addr).map_or(0, |h| h.consecutive_failures)
    }

    /// Returns `true` if `addr` is currently cooling down in failure backoff at `now`.
    pub fn is_backed_off(&self, addr: &SocketAddr, now: Instant) -> bool {
        self.health.get(addr).is_some_and(|h| h.is_backed_off(now))
    }

    fn matches_layout(&self, layout: &Layout, network_name: &str) -> bool {
        let expected_path = layout.peer_book_file_for_network(network_name);
        self.network_name == network_name && self.peer_book_path.as_ref() == Some(&expected_path)
    }

    fn seed_refresh_due(&self, now: Instant) -> bool {
        let Some(last) = self.last_seed_refresh else {
            return true;
        };
        let ttl = if !self.last_remote_succeeded {
            SEED_CACHE_DEGRADED_TTL
        } else if self.seeds.is_empty() && self.peer_book.known().is_empty() {
            SEED_CACHE_EMPTY_TTL
        } else {
            SEED_CACHE_POPULATED_TTL
        };
        now.saturating_duration_since(last) >= ttl
    }

    fn lan_refresh_due(&self, now: Instant, force_degraded: bool) -> bool {
        match self.last_lan_refresh {
            None => true,
            Some(last) => {
                let interval = if force_degraded {
                    SEED_CACHE_DEGRADED_TTL
                } else {
                    LAN_REFRESH_INTERVAL
                };
                now.saturating_duration_since(last) >= interval
            }
        }
    }

    fn next_entropy(&mut self) -> [u8; 32] {
        self.probe_counter = self.probe_counter.wrapping_add(1);
        let mut out = [0u8; 32];
        let ctr = self.probe_counter.to_le_bytes();
        let rot = (self.rotation_cursor as u64).to_le_bytes();
        let pid = std::process::id().to_le_bytes();
        out[0..8].copy_from_slice(&ctr);
        out[8..16].copy_from_slice(&rot);
        out[16..20].copy_from_slice(&pid);
        for (i, b) in self.network_name.bytes().take(12).enumerate() {
            out[20 + i] = b;
        }
        out
    }

    fn prune_health_cap(&mut self) {
        if self.health.len() <= MAX_TRACKED_PEER_HEALTH {
            return;
        }
        let mut worst: Vec<(u64, SocketAddr)> = self
            .health
            .iter()
            .map(|(&addr, h)| (h.rank_score(), addr))
            .collect();
        worst.sort_by_key(|a| std::cmp::Reverse(a.0));
        let drop_count = self.health.len().saturating_sub(MAX_TRACKED_PEER_HEALTH);
        for (_, addr) in worst.into_iter().take(drop_count) {
            self.health.remove(&addr);
        }
    }

    fn record_success(&mut self, addr: SocketAddr, latency: Duration, now: Instant) {
        self.health
            .entry(addr)
            .or_default()
            .record_success(latency, now);
        self.peer_book.succeeded(addr);
        self.peer_book.save();
        self.last_remote_succeeded = true;
        self.rotation_cursor = self.rotation_cursor.wrapping_add(1);
        self.prune_health_cap();
    }

    fn record_failure(&mut self, addr: SocketAddr, now: Instant) {
        self.health.entry(addr).or_default().record_failure(now);
        self.peer_book.failed(addr);
        self.prune_health_cap();
    }

    /// Builds a rotating, health-ranked remote candidate list (excluding `exclude_local`),
    /// skipping peers in backoff unless every known peer is currently backed off.
    pub fn select_remote_candidates(
        &mut self,
        now: Instant,
        exclude_local: Option<SocketAddr>,
        max_candidates: usize,
    ) -> Vec<SocketAddr> {
        let entropy = self.next_entropy();
        let mut raw = self.peer_book.candidate_peers(&entropy);
        for &seed in &self.seeds {
            if !raw.contains(&seed) {
                raw.push(seed);
            }
        }
        if let Some(local) = exclude_local {
            raw.retain(|&a| a != local);
        }
        if raw.is_empty() {
            return Vec::new();
        }

        let mut ready_healthy = Vec::new();
        let mut ready_recovering = Vec::new();
        let mut backed_off = Vec::new();
        for addr in raw {
            let h = self.health.get(&addr).copied().unwrap_or_default();
            if h.is_backed_off(now) {
                backed_off.push((h.backoff_until.unwrap_or(now), addr));
            } else if h.consecutive_failures == 0 {
                ready_healthy.push((h.rank_score(), addr));
            } else {
                ready_recovering.push((h.rank_score(), addr));
            }
        }

        ready_healthy.sort_by_key(|(score, _)| *score);
        if ready_healthy.len() > 1 {
            let shift = self.rotation_cursor % ready_healthy.len();
            ready_healthy.rotate_left(shift);
        }
        ready_recovering.sort_by_key(|(score, _)| *score);

        let mut ordered: Vec<SocketAddr> = ready_healthy
            .into_iter()
            .map(|(_, a)| a)
            .chain(ready_recovering.into_iter().map(|(_, a)| a))
            .collect();

        // If every known peer is backed off, probe the one closest to backoff expiry so recovery
        // happens quickly without blind waiting.
        if ordered.is_empty() {
            backed_off.sort_by_key(|(until, _)| *until);
            ordered.extend(backed_off.into_iter().map(|(_, a)| a));
        }

        ordered.truncate(max_candidates.max(1));
        ordered
    }

    /// Probes telemetry across Tier 1 (local node), Tier 2 (live rotating `PeerBook`), and
    /// Tier 3 (LAN discovery + adaptive seed refresh) using injectable callbacks for deterministic
    /// testing and production RPC execution (`[S5-H3]`).
    pub fn probe_telemetry<F, L, S, I>(
        &mut self,
        now: Instant,
        local_addr: Option<SocketAddr>,
        mut probe_rpc: F,
        mut discover_lan: L,
        mut refresh_seeds: S,
        mut introduce_peers: I,
    ) -> Option<(Net, Via, SocketAddr)>
    where
        F: FnMut(SocketAddr, Duration) -> Option<(Net, Duration)>,
        L: FnMut() -> Vec<SocketAddr>,
        S: FnMut() -> Vec<SocketAddr>,
        I: FnMut(&mut PeerBook),
    {
        // Tier 1: Local running node always wins first (lowest latency + enables local GetAccount).
        if let Some(local) = local_addr
            && let Some((net, _latency)) = probe_rpc(local, RPC_TIMEOUT)
        {
            return Some((net, Via::Local, local));
        }

        // Refresh bootstrap seeds when empty, expired, or degraded (30s retry vs old 15m cliff).
        if self.seed_refresh_due(now) {
            let fresh_seeds = refresh_seeds();
            self.last_seed_refresh = Some(now);
            if !fresh_seeds.is_empty() {
                self.seeds = fresh_seeds;
                for &addr in &self.seeds {
                    self.peer_book.add_nearby(addr);
                }
            }
        }

        // Periodic LAN discovery when local node is offline/unreachable.
        if self.lan_refresh_due(now, false) {
            let nearby = discover_lan();
            self.last_lan_refresh = Some(now);
            for addr in nearby {
                self.peer_book.add_nearby(addr);
            }
        }

        // Tier 2: Rotating health-scored PeerBook + seed probes.
        let candidates = self.select_remote_candidates(now, local_addr, MAX_REMOTE_PROBES_PER_TICK);
        for addr in &candidates {
            if let Some((net, latency)) = probe_rpc(*addr, REMOTE_TELEMETRY_TIMEOUT) {
                self.record_success(*addr, latency, now);
                if self.peer_book.needs_introductions()
                    && self.last_introduce.is_none_or(|t| {
                        now.saturating_duration_since(t) >= PEER_BOOK_INTRODUCE_INTERVAL
                    })
                {
                    self.last_introduce = Some(now);
                    introduce_peers(&mut self.peer_book);
                }
                return Some((net, Via::Seed, *addr));
            }
            self.record_failure(*addr, now);
        }

        // Tier 3: Every probed candidate failed — immediately probe LAN discovery if due on the
        // degraded schedule so local/LAN peers rescue telemetry without waiting 15 minutes!
        self.last_remote_succeeded = false;
        if self.lan_refresh_due(now, true) {
            let nearby = discover_lan();
            self.last_lan_refresh = Some(now);
            let mut fresh_lan = Vec::new();
            for addr in nearby {
                if Some(addr) != local_addr && !candidates.contains(&addr) {
                    self.peer_book.add_nearby(addr);
                    fresh_lan.push(addr);
                }
            }
            for addr in fresh_lan.into_iter().take(MAX_REMOTE_PROBES_PER_TICK) {
                if let Some((net, latency)) = probe_rpc(addr, REMOTE_TELEMETRY_TIMEOUT) {
                    self.record_success(addr, latency, now);
                    return Some((net, Via::Seed, addr));
                }
                self.record_failure(addr, now);
            }
        }

        None
    }
}

fn network_profile_for_label(network_name: &str) -> NetworkProfile {
    match network_name.trim() {
        "mainnet" => NetworkProfile::Mainnet,
        "devnet" => NetworkProfile::LocalDevnet,
        _ => NetworkProfile::TestnetBeta,
    }
}

fn probe_network_telemetry_rpc(addr: SocketAddr, timeout: Duration) -> Option<(Net, Duration)> {
    let started = Instant::now();
    let Ok(NodeRpcResponse::NetworkTelemetry {
        epoch,
        circulating_supply,
        total_burned,
        finalized_tx_count,
        connected_peers,
        active_miners,
        ..
    }) = rpc_call(addr, &NodeRpcRequest::GetNetworkTelemetry, timeout)
    else {
        return None;
    };
    Some((
        Net {
            epoch: epoch.0,
            supply_bits: circulating_supply.bits(),
            burned_bits: total_burned.bits(),
            payments: finalized_tx_count,
            peers: u64::from(connected_peers),
            miners: u64::from(active_miners),
        },
        started.elapsed(),
    ))
}

fn poll_shared_telemetry_pool(
    layout: &Layout,
    network_name: &str,
    local_addr: Option<SocketAddr>,
) -> Option<(Net, Via, SocketAddr)> {
    static POOL: Mutex<Option<TelemetryPeerPool>> = Mutex::new(None);
    let profile = network_profile_for_label(network_name);
    let local_port = local_addr.map(|a| a.port());
    let mut guard = POOL.lock().unwrap_or_else(|poison| poison.into_inner());
    let pool = if guard
        .as_ref()
        .is_none_or(|p| !p.matches_layout(layout, network_name))
    {
        guard.insert(TelemetryPeerPool::for_layout(layout, network_name))
    } else {
        guard.get_or_insert_with(|| TelemetryPeerPool::for_layout(layout, network_name))
    };
    pool.probe_telemetry(
        Instant::now(),
        local_addr,
        probe_network_telemetry_rpc,
        || {
            if matches!(profile, NetworkProfile::LocalDevnet) {
                Vec::new()
            } else {
                find_nearby_nodes_for_network(profile, local_port, LAN_DISCOVERY_WAIT)
            }
        },
        || lifecycle::seed_peers(profile),
        |book| {
            let _ = book.introduce_over_rpc(REMOTE_TELEMETRY_TIMEOUT);
        },
    )
}

/// Queries local node status, network telemetry + wallet balance (Tier 1 local node, Tier 2
/// health-scored rotating `PeerBook` peers, Tier 3 LAN discovery via
/// `find_nearby_nodes_for_network`), and tails the last 8 sanitized lines of `node.log`.
pub fn fetch_snapshot(layout: &Layout, address: Option<&Address>) -> LiveData {
    let mut raw_status = lifecycle::status_at(layout);
    raw_status.network = sanitize_terminal_text(&raw_status.network);
    if raw_status.network.is_empty() {
        raw_status.network = Layout::default_network_name_now().to_owned();
    }
    raw_status.reward_line = sanitize_terminal_text(&raw_status.reward_line);
    let network_name = raw_status.network.clone();
    let expected_layout_network = layout.network_name();

    // Prefer `raw_status.rpc` when running (including a Testnet daemon mid-cutover handoff) or
    // fall back to `lifecycle::local_rpc(layout)`.
    let local_addr = if raw_status.running {
        raw_status.rpc.or_else(|| lifecycle::local_rpc(layout).ok())
    } else {
        lifecycle::local_rpc(layout).ok()
    };

    let mut net = None;
    let mut via = None;
    let mut account = None;

    if let Some((probed_net, source, addr)) =
        poll_shared_telemetry_pool(layout, &network_name, local_addr)
    {
        net = Some(probed_net);
        via = Some(source);
        // Privacy & network-isolation boundary: NEVER transmit the user's wallet `Address` over
        // unencrypted UDP to remote peers, and only query `GetAccount` when the local node matches
        // the layout's active network.
        account = if source == Via::Local && network_name == expected_layout_network {
            address.and_then(|target_addr| {
                match rpc_call(
                    addr,
                    &NodeRpcRequest::GetAccount {
                        address: xcr_node::NodeAddress::from_bytes(*target_addr.as_bytes()),
                    },
                    RPC_TIMEOUT,
                ) {
                    Ok(NodeRpcResponse::AccountInfo { found, balance, .. }) => {
                        Some(Account::public_only(found, balance.bits()))
                    }
                    _ => None,
                }
            })
        } else {
            None
        };
    }

    let log_lines = tail_log_lines(layout, 8);
    let outdated_notice = local_addr.and_then(outdated_notice_from_node);

    LiveData {
        network_name,
        node_status: raw_status,
        net,
        via,
        account,
        log_lines,
        outdated_notice,
    }
}

/// Asks the local node whether this build is behind a signed release or a connected peer.
fn outdated_notice_from_node(addr: SocketAddr) -> Option<String> {
    let Ok(NodeRpcResponse::NodeUpdateStatus(status)) = rpc_call(
        addr,
        &NodeRpcRequest::GetNodeUpdateStatus,
        Duration::from_millis(800),
    ) else {
        return None;
    };
    if status.latest_seen_build <= status.current_build && status.peers_ahead_count == 0 {
        return None;
    }
    if status.latest_seen_build > status.current_build {
        Some(format!(
            "OUT OF DATE: this build is {}; newest release is build {} ({} of {} peers ahead). Press [U] to update.",
            status.current_build,
            status.latest_seen_build,
            status.peers_ahead_count,
            status.total_peers
        ))
    } else {
        Some(format!(
            "OUT OF DATE: this build is {} ({} of {} peers on a newer build). Press [U] to update.",
            status.current_build, status.peers_ahead_count, status.total_peers
        ))
    }
}

fn tail_log_from_reader<R: Read + Seek>(
    mut reader: R,
    file_len: u64,
    max_lines: usize,
) -> Vec<String> {
    if max_lines == 0 {
        return Vec::new();
    }
    let _ = reader.seek(SeekFrom::Start(
        file_len.saturating_sub(LOG_TAIL_SEEK_BYTES),
    ));
    let mut buf = Vec::with_capacity(LOG_TAIL_SEEK_BYTES as usize);
    if reader
        .take(LOG_TAIL_MAX_READ_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let cleaned: Vec<String> = text
        .lines()
        .map(sanitize_terminal_text)
        .filter(|l| !l.is_empty())
        .collect();
    let keep_from = cleaned.len().saturating_sub(max_lines);
    cleaned[keep_from..].to_vec()
}

/// Reads at most the trailing 8 KiB (seeking to EOF − 4 KiB first) of `node.log` without
/// following symlinks or reparse points (`O_NOFOLLOW | O_NONBLOCK` / `FILE_FLAG_OPEN_REPARSE_POINT`)
/// and returns at most `max_lines.min(LOG_TAIL_MAX_LINES)` non-empty lines after stripping ANSI
/// escapes and control/BiDi characters.
pub fn tail_log_lines(layout: &Layout, max_lines: usize) -> Vec<String> {
    let capped_lines = max_lines.min(LOG_TAIL_MAX_LINES);
    if capped_lines == 0 {
        return Vec::new();
    }
    let Ok(file) = lifecycle::open_log_read_nofollow(&layout.log_file()) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if !meta.file_type().is_file() {
        return Vec::new();
    }
    tail_log_from_reader(file, meta.len(), capped_lines)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::layout::TempLayout;

    #[test]
    fn log_tail_sanitizes_ansi_escapes_from_log_files() {
        let tmp = TempLayout::new("dash-log-sanitize");
        tmp.layout.ensure_dirs().expect("ensure dirs");
        std::fs::write(
            tmp.layout.log_file(),
            "clean line 1\n\x1b[31mred-injected\x1b[0m line 2\n",
        )
        .expect("write log");
        let lines = tail_log_lines(&tmp.layout, 8);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "clean line 1");
        assert_eq!(lines[1], "red-injected line 2");
    }

    #[test]
    fn tail_log_lines_rejects_symlinks_and_directories() {
        let tmp = TempLayout::new("tail-symlink-reject");
        tmp.layout.ensure_dirs().expect("ensure dirs");
        let log_path = tmp.layout.log_file();

        // 1) Directory at `node.log` must return empty:
        std::fs::create_dir(&log_path).expect("create dir at log_path");
        assert!(tail_log_lines(&tmp.layout, 8).is_empty());
        std::fs::remove_dir(&log_path).expect("remove dir");

        // 2) Symlink at `node.log` pointing to a sensitive file must NEVER be read:
        let secret = tmp.layout.root.join("secret.txt");
        xcr_secrets::write_owner_only_file(&secret, b"TOP_SECRET_LINE\n").unwrap();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&secret, &log_path).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&secret, &log_path).is_ok();
        #[cfg(not(any(unix, windows)))]
        let linked = false;

        if linked {
            assert!(
                tail_log_lines(&tmp.layout, 8).is_empty(),
                "tail_log_lines must reject symlinked node.log"
            );
            let _ = std::fs::remove_file(&log_path);
        }

        // 3) On Windows, unprivileged NTFS directory junction at `node.log` must also be rejected:
        #[cfg(windows)]
        {
            let target_dir = tmp.layout.root.join("junction-target");
            xcr_secrets::ensure_owner_only_dir(&target_dir).unwrap();
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &log_path.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            if status.is_ok_and(|s| s.success()) {
                assert!(tail_log_lines(&tmp.layout, 8).is_empty());
                let _ = std::fs::remove_dir(&log_path);
            }
        }
    }

    #[test]
    fn u128_above_u64_max_formats_with_12_decimals_and_tracks_balance_history() {
        // 25,000,000.123456789012 XCR > u64::MAX (~18,446,744.073709551615 XCR)
        let big_bits: u128 = 25_000_000u128 * BITS_PER_CREDIT + 123_456_789_012u128;
        assert!(big_bits > u128::from(u64::MAX));
        assert_eq!(format_bits_xcr(big_bits), "25000000.123456789012 XCR");

        let above_u64 = u128::from(u64::MAX) + 1;
        assert_eq!(format_bits_xcr(above_u64), "18446744.073709551616 XCR");

        let net = Net {
            epoch: 42,
            supply_bits: big_bits,
            burned_bits: u128::from(u64::MAX) + 500,
            payments: 100,
            peers: 8,
            miners: 4,
        };
        assert_eq!(net.supply().to_string(), "25000000.123456789012 XCR");
        assert_eq!(net.burned().to_string(), "18446744.073709552115 XCR");

        let acc = Account::public_only(true, big_bits);
        assert_eq!(acc.balance().to_string(), "25000000.123456789012 XCR");

        let mut snap = LiveSnapshot::empty("mainnet".to_owned());
        let data1 = LiveData {
            network_name: "mainnet".to_owned(),
            node_status: snap.node_status.clone(),
            net: Some(net),
            via: Some(Via::Local),
            account: Some(acc),
            log_lines: Vec::new(),
            outdated_notice: None,
        };
        snap.apply(data1);
        assert_eq!(snap.session_start_bits, Some(big_bits));
        assert_eq!(
            snap.earned_bits(big_bits + BITS_PER_CREDIT),
            BITS_PER_CREDIT
        );
        assert_eq!(snap.balance_history.len(), 1);
        assert!(
            (snap.balance_history[0] - 25_000_000.123_456_789).abs() < 1e-4,
            "sparkline value must divide by 10^12 (BITS_PER_CREDIT), got {}",
            snap.balance_history[0]
        );

        // Mainnet shielded-only recipient (`GetAccount` returns `found=false`, public=0) still
        // reports combined `shielded + pending_stealth` balance and never shows 0 XCR:
        let mut private_data = LiveData {
            network_name: "mainnet".to_owned(),
            node_status: snap.node_status.clone(),
            net: Some(net),
            via: Some(Via::Local),
            account: Some(Account::public_only(false, 0)),
            log_lines: Vec::new(),
            outdated_notice: None,
        };
        private_data.apply_private_balances(42 * BITS_PER_CREDIT, 3 * BITS_PER_CREDIT);
        let merged = private_data.account.expect("combined private account");
        assert!(merged.found);
        assert_eq!(merged.public_bits, 0);
        assert_eq!(merged.shielded_bits, 42 * BITS_PER_CREDIT);
        assert_eq!(merged.pending_stealth_bits, 3 * BITS_PER_CREDIT);
        assert_eq!(merged.bits, 45 * BITS_PER_CREDIT);
    }

    #[test]
    fn seed_cache_uses_60s_ttl_when_empty_and_15m_ttl_when_populated() {
        let cache: Mutex<Option<SeedCacheEntry>> = Mutex::new(None);
        let t0 = Instant::now();
        let mut calls = 0usize;

        // Offline startup returns empty seed list:
        let first = cached_seeds_with(&cache, "mainnet", t0, || {
            calls += 1;
            Vec::new()
        });
        assert!(first.is_empty());
        assert_eq!(calls, 1);

        // Within 60s empty TTL, stays cached without hammering DNS:
        let still_empty =
            cached_seeds_with(&cache, "mainnet", t0 + Duration::from_secs(59), || {
                calls += 1;
                vec!["127.0.0.1:9501".parse().unwrap()]
            });
        assert!(still_empty.is_empty());
        assert_eq!(calls, 1);

        // At 60s, empty cache expires and automatically recovers once network returns:
        let seed_a: SocketAddr = "127.0.0.1:9501".parse().unwrap();
        let recovered = cached_seeds_with(&cache, "mainnet", t0 + Duration::from_secs(60), || {
            calls += 1;
            vec![seed_a]
        });
        assert_eq!(recovered, vec![seed_a]);
        assert_eq!(calls, 2);

        // Populated cache stays fresh for 15 minutes (14m59s still cached):
        let cached_pop = cached_seeds_with(
            &cache,
            "mainnet",
            t0 + Duration::from_secs(60 + 14 * 60 + 59),
            || {
                calls += 1;
                vec!["127.0.0.1:9502".parse().unwrap()]
            },
        );
        assert_eq!(cached_pop, vec![seed_a]);
        assert_eq!(calls, 2);

        // At 15 minutes after population, cache refreshes:
        let seed_b: SocketAddr = "127.0.0.1:9502".parse().unwrap();
        let refreshed = cached_seeds_with(
            &cache,
            "mainnet",
            t0 + Duration::from_secs(60 + 15 * 60),
            || {
                calls += 1;
                vec![seed_b]
            },
        );
        assert_eq!(refreshed, vec![seed_b]);
        assert_eq!(calls, 3);

        // Switching networks invalidates immediately:
        let other_net = cached_seeds_with(
            &cache,
            "testnet",
            t0 + Duration::from_secs(60 + 15 * 60 + 1),
            || {
                calls += 1;
                vec![seed_a]
            },
        );
        assert_eq!(other_net, vec![seed_a]);
        assert_eq!(calls, 4);
    }

    #[test]
    fn tail_log_lines_is_strictly_bounded_on_large_and_growing_logs() {
        // 1) File on disk much larger than 4 KiB / 8 KiB:
        let tmp = TempLayout::new("tail-bounded");
        tmp.layout.ensure_dirs().expect("ensure dirs");
        let mut big = String::with_capacity(64 * 1024);
        for i in 0..2_000 {
            use std::fmt::Write as _;
            let _ = writeln!(big, "log entry number {i:04} with padding payload bytes");
        }
        std::fs::write(tmp.layout.log_file(), &big).expect("write big log");
        let tail = tail_log_lines(&tmp.layout, 5);
        assert_eq!(tail.len(), 5);
        assert!(tail[0].contains("1995"), "got {:?}", tail);
        assert!(tail[4].contains("1999"), "got {:?}", tail);

        // 2) Simulated live-growing reader where more than 8 KiB arrives after initial stat:
        struct GrowingReader {
            pos: u64,
            bytes_read: usize,
            total_available: usize,
        }
        impl Read for GrowingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let rem = self.total_available.saturating_sub(self.bytes_read);
                if rem == 0 {
                    return Ok(0);
                }
                let n = buf.len().min(rem);
                for (idx, slot) in buf[..n].iter_mut().enumerate() {
                    *slot = if (self.bytes_read + idx) % 32 == 31 {
                        b'\n'
                    } else {
                        b'x'
                    };
                }
                self.bytes_read += n;
                Ok(n)
            }
        }
        impl Seek for GrowingReader {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                match pos {
                    SeekFrom::Start(p) => self.pos = p,
                    SeekFrom::Current(d) => self.pos = self.pos.saturating_add_signed(d),
                    SeekFrom::End(_) => {}
                }
                Ok(self.pos)
            }
        }

        let mut reader = GrowingReader {
            pos: 0,
            bytes_read: 0,
            total_available: 10 * 1024 * 1024, // 10 MiB concurrently appended!
        };
        let lines = tail_log_from_reader(&mut reader, 4096, 8);
        assert_eq!(lines.len(), 8);
        assert!(
            reader.bytes_read <= LOG_TAIL_MAX_READ_BYTES as usize,
            "tail_log_from_reader read {} bytes (> {} cap)",
            reader.bytes_read,
            LOG_TAIL_MAX_READ_BYTES
        );
    }

    #[test]
    fn dynamic_telemetry_peer_rotation_fails_over_when_primary_peer_is_dead() {
        let dead_peer: SocketAddr = "127.0.0.1:19501".parse().unwrap();
        let healthy_peer: SocketAddr = "127.0.0.1:19502".parse().unwrap();
        let lan_peer: SocketAddr = "127.0.0.1:19503".parse().unwrap();

        let mut pool = TelemetryPeerPool::new("mainnet", None, &[dead_peer, healthy_peer]);
        let t0 = Instant::now();
        let sample_net = Net {
            epoch: 99,
            supply_bits: 1_000,
            burned_bits: 10,
            payments: 7,
            peers: 12,
            miners: 5,
        };

        // Tick 1: primary `dead_peer` fails, pool immediately falls back to `healthy_peer`:
        let mut probed_t1 = Vec::new();
        let got1 = pool.probe_telemetry(
            t0,
            None,
            |addr, _timeout| {
                probed_t1.push(addr);
                if addr == healthy_peer {
                    Some((sample_net, Duration::from_millis(18)))
                } else {
                    None
                }
            },
            Vec::new,
            || vec![dead_peer, healthy_peer],
            |_| {},
        );
        let (net1, via1, winner1) = got1.expect("must fail over cleanly to healthy peer");
        assert_eq!(net1, sample_net);
        assert_eq!(via1, Via::Seed);
        assert_eq!(winner1, healthy_peer);
        if probed_t1.contains(&dead_peer) {
            assert!(
                pool.is_backed_off(&dead_peer, t0),
                "failed primary peer must enter exponential backoff"
            );
        }

        // Force dead_peer failure explicitly and confirm Tick 2 skips dead_peer while backed off:
        pool.record_failure(dead_peer, t0);
        assert!(pool.is_backed_off(&dead_peer, t0 + Duration::from_secs(1)));

        let mut probed_t2 = Vec::new();
        let got2 = pool.probe_telemetry(
            t0 + Duration::from_secs(1),
            None,
            |addr, _timeout| {
                probed_t2.push(addr);
                if addr == healthy_peer {
                    Some((sample_net, Duration::from_millis(12)))
                } else {
                    None
                }
            },
            Vec::new,
            Vec::new,
            |_| {},
        );
        assert_eq!(got2.map(|(_, _, a)| a), Some(healthy_peer));
        assert!(
            !probed_t2.contains(&dead_peer),
            "backed-off dead peer must not be hammered on next tick: {probed_t2:?}"
        );

        // Tick 3: Now BOTH `dead_peer` and `healthy_peer` die — LAN discovery rescues telemetry
        // immediately and seed refresh TTL shortens to 30s instead of a 15-minute blind window:
        let t3 = t0 + Duration::from_secs(65);
        let mut lan_calls = 0usize;
        let got3 = pool.probe_telemetry(
            t3,
            None,
            |addr, _timeout| {
                if addr == lan_peer {
                    Some((sample_net, Duration::from_millis(4)))
                } else {
                    None
                }
            },
            || {
                lan_calls += 1;
                vec![lan_peer]
            },
            Vec::new,
            |_| {},
        );
        assert!(lan_calls >= 1, "LAN discovery must activate under churn");
        assert_eq!(got3.map(|(_, _, a)| a), Some(lan_peer));

        // Verify live loopback UDP RPC failover end-to-end (dead port + live mock DatagramEndpoint):
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};
        use xcr_primitives::{EpochId, Hash32};

        let dead_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_udp_addr = dead_sock.local_addr().unwrap();
        drop(dead_sock);

        let mut live_server =
            DatagramEndpoint::bind_loopback(0x77b1_0001, Duration::from_millis(40)).unwrap();
        let live_udp_addr = live_server.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = live_server.recv_packet() else {
                    continue;
                };
                if pkt.frame.channel != ChannelTag::ClientRpcRequest {
                    continue;
                }
                if let Some(NodeRpcRequest::GetNetworkTelemetry) =
                    NodeRpcRequest::decode(&pkt.frame.payload)
                {
                    let reply = NodeRpcResponse::NetworkTelemetry {
                        epoch: EpochId(321),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 55,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                        connected_peers: 9,
                        active_miners: 4,
                        peers_seen_24h: 11,
                    };
                    let _ = live_server.send_1rtt_raw(
                        src,
                        ChannelTag::ClientRpcResponse,
                        &reply.encode(),
                    );
                }
            }
        });

        let mut udp_pool = TelemetryPeerPool::new("testnet", None, &[dead_udp_addr, live_udp_addr]);
        let live_res = udp_pool.probe_telemetry(
            Instant::now(),
            None,
            probe_network_telemetry_rpc,
            Vec::new,
            Vec::new,
            |_| {},
        );
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();

        let (live_net, live_via, live_addr) =
            live_res.expect("real UDP telemetry probe must fail over to live peer");
        assert_eq!(live_via, Via::Seed);
        assert_eq!(live_addr, live_udp_addr);
        assert_eq!(live_net.epoch, 321);
        assert_eq!(live_net.peers, 9);
    }
}
