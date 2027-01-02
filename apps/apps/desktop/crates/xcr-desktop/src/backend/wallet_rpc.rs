// SPDX-License-Identifier: AGPL-3.0-only
//! Live Wallet RPC router and 4-bucket balance fetcher (Public Account, Savings Vault,
//! Shielded Pool, and Stealth outputs).
//!
//! Routes wallet queries to the local node ONLY when it is live and caught up with reachable
//! network peers (within [`DEFAULT_EPOCH_LAG_SLACK`] epochs); otherwise seamlessly fails over
//! to a healthy remote peer tracked in [`xcr_p2p::wallet_peers::PeerBook`].

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_console_node::Layout;
use xcr_console_wallet::WalletSessionService;
use xcr_p2p::wallet_peers::{PeerBook, find_nearby_nodes_for_network};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::Address;
use xcr_sdk::{SlotRole, ZeroizingSeed};
use xcr_wallet::pq_wallet::PoolScanOptions;
use xcr_wallet::{StealthScanOptions, WalletSession};

/// Maximum epoch lag allowed for the local node before routing wallet queries to a caught-up peer.
pub const DEFAULT_EPOCH_LAG_SLACK: u64 = 2;

const LOCAL_PROBE_TIMEOUT: Duration = Duration::from_millis(450);
const REMOTE_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const BALANCE_RPC_TIMEOUT: Duration = Duration::from_secs(2);
const LAN_DISCOVERY_TIMEOUT: Duration = Duration::from_millis(350);
const INTRODUCE_RPC_TIMEOUT: Duration = Duration::from_millis(800);

const SEED_REFRESH_INTERVAL: Duration = Duration::from_secs(120);
const SEED_EMPTY_RETRY_INTERVAL: Duration = Duration::from_secs(30);
const LAN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const INTRO_REFRESH_INTERVAL: Duration = Duration::from_secs(90);

const MAX_REMOTE_CANDIDATE_PROBES: usize = 4;
const PEER_BACKOFF_BASE_SECS: u64 = 5;
const PEER_BACKOFF_MAX_SECS: u64 = 60;

/// Selected RPC endpoint backing live wallet queries and telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletRpcSource {
    LocalNode { addr: SocketAddr, epoch: u64 },
    MainnetPeer { addr: SocketAddr, epoch: u64 },
    Unavailable { reason: String },
}

impl WalletRpcSource {
    /// Returns the resolved RPC [`SocketAddr`], if reachable.
    pub fn addr(&self) -> Option<SocketAddr> {
        match *self {
            Self::LocalNode { addr, .. } | Self::MainnetPeer { addr, .. } => Some(addr),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the chain epoch observed at this RPC source (`0` if unavailable).
    pub fn epoch(&self) -> u64 {
        match *self {
            Self::LocalNode { epoch, .. } | Self::MainnetPeer { epoch, .. } => epoch,
            Self::Unavailable { .. } => 0,
        }
    }

    /// Returns `true` when wallet queries are currently routed to the local node.
    pub fn is_local(&self) -> bool {
        matches!(self, Self::LocalNode { .. })
    }

    /// Concise human-readable status label for the desktop header / telemetry bar.
    pub fn label(&self) -> String {
        match self {
            Self::LocalNode { epoch, .. } => format!("Local Node (ep {epoch})"),
            Self::MainnetPeer { addr, epoch } => format!("Network Peer {addr} (ep {epoch})"),
            Self::Unavailable { reason } => format!("Offline ({reason})"),
        }
    }
}

/// Snapshot of live chain telemetry returned by a `GetNetworkTelemetry` probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TelemetryProbe {
    pub epoch: u64,
    pub peers: u64,
    pub miners: u64,
    pub payments: u64,
    pub supply_bits: u128,
    pub burned_bits: u128,
}

impl TelemetryProbe {
    fn from_response(resp: &NodeRpcResponse) -> Option<Self> {
        match *resp {
            NodeRpcResponse::NetworkTelemetry {
                epoch,
                circulating_supply,
                total_burned,
                finalized_tx_count,
                connected_peers,
                active_miners,
                ..
            } => Some(Self {
                epoch: epoch.0,
                peers: u64::from(connected_peers),
                miners: u64::from(active_miners),
                payments: finalized_tx_count,
                supply_bits: circulating_supply.bits(),
                burned_bits: total_burned.bits(),
            }),
            _ => None,
        }
    }
}

/// Pure routing decision comparing a local node telemetry probe against a remote peer probe.
///
/// Rules:
/// - If `local` is reachable:
///   - If `remote` is also reachable: use `LocalNode` ONLY when
///     `l_tel.epoch.saturating_add(epoch_lag_slack) >= r_tel.epoch` AND
///     `(l_tel.epoch > 0 || r_tel.epoch == 0)`; otherwise prefer `MainnetPeer`.
///   - If `remote` is unreachable: use `LocalNode` (whether `l_tel.epoch > 0` or local is the
///     only reachable node).
/// - Else if `remote` is reachable: use `MainnetPeer`.
/// - Else: `Unavailable`.
pub fn choose_wallet_rpc_source(
    local: Option<(SocketAddr, TelemetryProbe)>,
    remote: Option<(SocketAddr, TelemetryProbe)>,
    epoch_lag_slack: u64,
) -> (WalletRpcSource, Option<TelemetryProbe>) {
    match (local, remote) {
        (Some((l_addr, l_tel)), Some((r_addr, r_tel))) => {
            let local_caught_up = l_tel.epoch.saturating_add(epoch_lag_slack) >= r_tel.epoch
                && (l_tel.epoch > 0 || r_tel.epoch == 0);
            if local_caught_up {
                (
                    WalletRpcSource::LocalNode {
                        addr: l_addr,
                        epoch: l_tel.epoch,
                    },
                    Some(l_tel),
                )
            } else {
                (
                    WalletRpcSource::MainnetPeer {
                        addr: r_addr,
                        epoch: r_tel.epoch,
                    },
                    Some(r_tel),
                )
            }
        }
        (Some((l_addr, l_tel)), None) => (
            WalletRpcSource::LocalNode {
                addr: l_addr,
                epoch: l_tel.epoch,
            },
            Some(l_tel),
        ),
        (None, Some((r_addr, r_tel))) => (
            WalletRpcSource::MainnetPeer {
                addr: r_addr,
                epoch: r_tel.epoch,
            },
            Some(r_tel),
        ),
        (None, None) => (
            WalletRpcSource::Unavailable {
                reason: "No local node or reachable network peer".to_owned(),
            },
            None,
        ),
    }
}

#[derive(Clone, Copy, Debug)]
struct PeerFailureState {
    consecutive_failures: u32,
    next_retry_at: Instant,
}

/// Stateful router resolving the freshest RPC endpoint for desktop wallet operations using
/// local node telemetry, persistent [`PeerBook`], bootstrap seed peers, LAN discovery, and
/// bounded failure backoff.
pub struct WalletRpcRouter {
    network: NetworkProfile,
    peer_book: PeerBook,
    seed_peers: Vec<SocketAddr>,
    last_seed_refresh: Option<Instant>,
    last_lan_refresh: Option<Instant>,
    last_intro_refresh: Option<Instant>,
    failure_backoff: BTreeMap<SocketAddr, PeerFailureState>,
    last_source: WalletRpcSource,
    last_telemetry: Option<TelemetryProbe>,
    epoch_lag_slack: u64,
}

impl WalletRpcRouter {
    /// Opens a non-blocking [`WalletRpcRouter`] backed by the network-scoped [`PeerBook`] in
    /// `layout`. Seed discovery and peer probing happen lazily on [`Self::resolve`].
    pub fn new(layout: &Layout) -> Self {
        let network = layout.network_profile();
        let peer_book_path = layout.peer_book_file_for_network(&layout.network_name());
        let peer_book = PeerBook::open(Some(peer_book_path), &[]);
        Self {
            network,
            peer_book,
            seed_peers: Vec::new(),
            last_seed_refresh: None,
            last_lan_refresh: None,
            last_intro_refresh: None,
            failure_backoff: BTreeMap::new(),
            last_source: WalletRpcSource::Unavailable {
                reason: "Not yet probed".to_owned(),
            },
            last_telemetry: None,
            epoch_lag_slack: DEFAULT_EPOCH_LAG_SLACK,
        }
    }

    /// Re-initializes the router when the active [`NetworkProfile`] changes.
    pub fn reset_for_network(&mut self, layout: &Layout) {
        let network = layout.network_profile();
        let peer_book_path = layout.peer_book_file_for_network(&layout.network_name());
        self.network = network;
        self.peer_book = PeerBook::open(Some(peer_book_path), &[]);
        self.seed_peers.clear();
        self.last_seed_refresh = None;
        self.last_lan_refresh = None;
        self.last_intro_refresh = None;
        self.failure_backoff.clear();
        self.last_source = WalletRpcSource::Unavailable {
            reason: "Network switched; probing peers".to_owned(),
        };
        self.last_telemetry = None;
    }

    /// Returns the most recently resolved [`WalletRpcSource`].
    pub fn last_source(&self) -> &WalletRpcSource {
        &self.last_source
    }

    /// Returns the most recently observed [`TelemetryProbe`], if any.
    pub fn last_telemetry(&self) -> Option<TelemetryProbe> {
        self.last_telemetry
    }

    /// Adds a user-specified peer address to the persistent [`PeerBook`] and clears any backoff.
    pub fn add_peer_by_hand(&mut self, addr: SocketAddr) {
        let canonical = xcr_p2p::canonical_peer_addr(addr);
        self.failure_backoff.remove(&canonical);
        self.peer_book.add_by_hand(canonical);
    }

    /// Probes the local node (if running) and up to 4 candidate peers from [`PeerBook`] +
    /// `seed_peers`, persisting healthy peers and returning the best [`WalletRpcSource`] and
    /// [`TelemetryProbe`].
    pub fn resolve(
        &mut self,
        layout: &Layout,
        local_rpc_override: Option<SocketAddr>,
    ) -> (WalletRpcSource, Option<TelemetryProbe>) {
        if layout.network_profile() != self.network {
            self.reset_for_network(layout);
        }

        let now = Instant::now();
        let local_addr = local_rpc_override.or_else(|| xcr_console_node::local_rpc(layout).ok());
        let local_probe = local_addr.and_then(|addr| {
            probe_telemetry(addr, LOCAL_PROBE_TIMEOUT).map(|tel| (addr, tel))
        });

        self.refresh_discovery_if_due(layout, local_addr, now);

        let remote_probe = self.probe_remote_candidates(local_addr, now);

        let (source, telemetry) =
            choose_wallet_rpc_source(local_probe, remote_probe, self.epoch_lag_slack);
        self.last_source = source.clone();
        self.last_telemetry = telemetry;
        (source, telemetry)
    }

    fn refresh_discovery_if_due(
        &mut self,
        layout: &Layout,
        local_addr: Option<SocketAddr>,
        now: Instant,
    ) {
        if matches!(self.network, NetworkProfile::LocalDevnet) {
            return;
        }

        let seed_interval = if self.seed_peers.is_empty() {
            SEED_EMPTY_RETRY_INTERVAL
        } else {
            SEED_REFRESH_INTERVAL
        };
        let should_refresh_seeds = self
            .last_seed_refresh
            .is_none_or(|prev| now.saturating_duration_since(prev) >= seed_interval);

        if should_refresh_seeds {
            self.last_seed_refresh = Some(now);
            let seeds = xcr_console_node::seed_peers(self.network);
            if !seeds.is_empty() {
                self.seed_peers = seeds.clone();
                let book_path = layout.peer_book_file_for_network(&layout.network_name());
                self.peer_book = PeerBook::open(Some(book_path), &seeds);
            }
        }

        let should_refresh_lan = self.peer_book.needs_introductions()
            && self
                .last_lan_refresh
                .is_none_or(|prev| now.saturating_duration_since(prev) >= LAN_REFRESH_INTERVAL);

        if should_refresh_lan {
            self.last_lan_refresh = Some(now);
            let nearby = find_nearby_nodes_for_network(
                self.network,
                local_addr.map(|a| a.port()),
                LAN_DISCOVERY_TIMEOUT,
            );
            let canonical_local = local_addr.map(xcr_p2p::canonical_peer_addr);
            for addr in nearby {
                let canon = xcr_p2p::canonical_peer_addr(addr);
                if canonical_local.is_some_and(|l| l == canon) {
                    continue;
                }
                self.peer_book.add_nearby(canon);
            }
        }

        let should_introduce = self.peer_book.needs_introductions()
            && self
                .last_intro_refresh
                .is_none_or(|prev| now.saturating_duration_since(prev) >= INTRO_REFRESH_INTERVAL);

        if should_introduce {
            self.last_intro_refresh = Some(now);
            let _ = self.peer_book.introduce_over_rpc(INTRODUCE_RPC_TIMEOUT);
        }
    }

    fn probe_remote_candidates(
        &mut self,
        local_addr: Option<SocketAddr>,
        now: Instant,
    ) -> Option<(SocketAddr, TelemetryProbe)> {
        let canonical_local = local_addr.map(xcr_p2p::canonical_peer_addr);
        let entropy = xcr_crypto::os_random_32();

        let mut all_candidates: Vec<SocketAddr> = self.peer_book.candidate_peers(&entropy);
        for &seed in &self.seed_peers {
            let canon = xcr_p2p::canonical_peer_addr(seed);
            if !all_candidates.contains(&canon) {
                all_candidates.push(canon);
            }
        }

        all_candidates.retain(|&addr| {
            let canon = xcr_p2p::canonical_peer_addr(addr);
            canonical_local.is_none_or(|l| l != canon)
        });

        // Prefer candidates not in backoff; fall back to backed-off candidates only if needed.
        let mut ready = Vec::with_capacity(MAX_REMOTE_CANDIDATE_PROBES);
        let mut backed_off: Vec<(Instant, SocketAddr)> = Vec::new();
        for addr in all_candidates {
            if let Some(state) = self.failure_backoff.get(&addr)
                && now < state.next_retry_at
            {
                backed_off.push((state.next_retry_at, addr));
                continue;
            }
            ready.push(addr);
            if ready.len() >= MAX_REMOTE_CANDIDATE_PROBES {
                break;
            }
        }

        if ready.len() < MAX_REMOTE_CANDIDATE_PROBES {
            backed_off.sort_by_key(|(retry_at, _)| *retry_at);
            for (_, addr) in backed_off {
                ready.push(addr);
                if ready.len() >= MAX_REMOTE_CANDIDATE_PROBES {
                    break;
                }
            }
        }

        let mut best: Option<(SocketAddr, TelemetryProbe)> = None;
        let mut any_succeeded = false;

        for peer in ready {
            match probe_telemetry(peer, REMOTE_PROBE_TIMEOUT) {
                Some(tel) => {
                    any_succeeded = true;
                    self.failure_backoff.remove(&peer);
                    self.peer_book.succeeded(peer);

                    let is_better = match best {
                        None => true,
                        Some((_, prev)) => {
                            tel.epoch > prev.epoch
                                || (tel.epoch == prev.epoch && tel.payments > prev.payments)
                        }
                    };
                    if is_better {
                        best = Some((peer, tel));
                    }
                    // Stop early once we have a live, synced peer (`epoch > 0`) to keep polling snappy.
                    if tel.epoch > 0 {
                        break;
                    }
                }
                None => {
                    self.record_peer_failure(peer, now);
                    self.peer_book.failed(peer);
                }
            }
        }

        if any_succeeded {
            self.peer_book.save();
        }

        best
    }

    fn record_peer_failure(&mut self, peer: SocketAddr, now: Instant) {
        let entry = self
            .failure_backoff
            .entry(peer)
            .or_insert(PeerFailureState {
                consecutive_failures: 0,
                next_retry_at: now,
            });
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        let shift = entry.consecutive_failures.saturating_sub(1).min(4);
        let backoff_secs = PEER_BACKOFF_BASE_SECS
            .saturating_mul(1u64 << shift)
            .min(PEER_BACKOFF_MAX_SECS);
        entry.next_retry_at = now + Duration::from_secs(backoff_secs);
    }
}

fn probe_telemetry(addr: SocketAddr, timeout: Duration) -> Option<TelemetryProbe> {
    let resp = WalletSessionService::rpc_call_bounded(
        addr,
        &NodeRpcRequest::GetNetworkTelemetry,
        timeout,
    )
    .ok()?;
    TelemetryProbe::from_response(&resp)
}

/// 4-bucket balance reading returned by [`fetch_full_wallet_balances`].
///
/// Each bucket is `Option<u128>` so callers can merge via [`merge_balance_reading`] without
/// ever zeroing cached balances on transient RPC failures.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FullBalanceReading {
    pub source: Option<WalletRpcSource>,
    pub public_bits: Option<u128>,
    pub vault_bits: Option<u128>,
    pub shielded_bits: Option<u128>,
    pub pending_stealth_bits: Option<u128>,
    pub claimed_stealth_bits: u128,
    pub any_succeeded: bool,
}

/// Merges a fresh [`FullBalanceReading`] into previously cached 4-bucket balances
/// `(public_bits, vault_bits, shielded_bits, pending_stealth_bits)`, preserving each cached
/// bucket whenever the corresponding field in `reading` is `None`.
pub fn merge_balance_reading(
    prev: (u128, u128, u128, u128),
    reading: &FullBalanceReading,
) -> (u128, u128, u128, u128) {
    (
        reading.public_bits.unwrap_or(prev.0),
        reading.vault_bits.unwrap_or(prev.1),
        reading.shielded_bits.unwrap_or(prev.2),
        reading.pending_stealth_bits.unwrap_or(prev.3),
    )
}

/// Fetches all 4 wallet balance buckets from `rpc_addr`:
/// 1. Public `Account` balance via `GetAccount`.
/// 2. On-chain `Savings Vault` balance (locked + all pending/maturing withdrawals) via
///    `GetVaultState`.
/// 3. Shielded Pool unspent notes via `WalletSession::pool_engine()` (when unlocked).
/// 4. Stealth outputs via `WalletSession::stealth_engine()` (when unlocked), optionally claiming
///    matched outputs when `allow_stealth_claim` is `true` and refreshing `public_bits` if newly
///    claimed.
///
/// Strictly scopes `WalletSession` to `wallet_path` (never `for_layout`).
#[allow(clippy::too_many_arguments)]
pub fn fetch_full_wallet_balances(
    rpc_addr: SocketAddr,
    source: WalletRpcSource,
    wallet_path: Option<&Path>,
    network: NetworkProfile,
    master_seed: Option<&ZeroizingSeed>,
    account_address: Address,
    role: SlotRole,
    allow_stealth_claim: bool,
) -> FullBalanceReading {
    let mut reading = FullBalanceReading {
        source: Some(source),
        ..FullBalanceReading::default()
    };

    // 1. Public Account balance (`GetAccount`, timeout 2s).
    if let Ok(NodeRpcResponse::AccountInfo { found, balance, .. }) =
        WalletSessionService::rpc_call_bounded(
            rpc_addr,
            &NodeRpcRequest::GetAccount {
                address: account_address,
            },
            BALANCE_RPC_TIMEOUT,
        )
    {
        reading.public_bits = Some(if found { balance.bits() } else { 0 });
        reading.any_succeeded = true;
    }

    // 2. Savings Vault balance (`GetVaultState`, timeout 2s): locked + pending/maturing withdrawals.
    if let Ok(NodeRpcResponse::VaultInfo(info)) = WalletSessionService::rpc_call_bounded(
        rpc_addr,
        &NodeRpcRequest::GetVaultState {
            owner: account_address,
        },
        BALANCE_RPC_TIMEOUT,
    ) {
        let pending_bits = info
            .pending
            .iter()
            .fold(0u128, |acc, (_, _, amount, _)| acc.saturating_add(amount.bits()));
        reading.vault_bits = Some(info.balance.bits().saturating_add(pending_bits));
        reading.any_succeeded = true;
    }

    // 3 & 4. Shielded Pool + Stealth (unlocked wallets only; strictly scoped to `wallet_path`).
    if let Some(seed) = master_seed {
        let mut session = match wallet_path {
            Some(path) => WalletSessionService::new(path, network)
                .session_from_master_seed(seed, role),
            None => {
                let net_seed =
                    xcr_sdk::wallet_keys::network_seed_zeroizing(seed.as_bytes(), network);
                WalletSession::from_network_seed(*net_seed.as_bytes(), network, None, role)
            }
        };

        if let Ok(view) = session
            .pool_engine()
            .scan_with_options(rpc_addr, &PoolScanOptions::standard())
        {
            reading.shielded_bits = Some(view.unspent_value());
            reading.any_succeeded = true;
        }

        if let Ok((_scanned, _cursor, matched)) = session.stealth_engine().scan_and_claim(
            rpc_addr,
            allow_stealth_claim,
            &StealthScanOptions::default(),
        ) {
            let mut pending_bits = 0u128;
            let mut claimed_bits = 0u128;
            let mut latest_public_after_claim: Option<u128> = None;

            for (_one_time_addr, amount, was_claimed, updated_account_balance, _memo) in matched {
                if was_claimed {
                    claimed_bits = claimed_bits.saturating_add(amount.bits());
                    latest_public_after_claim = Some(updated_account_balance.bits());
                } else {
                    pending_bits = pending_bits.saturating_add(amount.bits());
                }
            }

            reading.pending_stealth_bits = Some(pending_bits);
            reading.claimed_stealth_bits = claimed_bits;
            if claimed_bits > 0 {
                if let Some(updated_pub) = latest_public_after_claim {
                    reading.public_bits = Some(updated_pub);
                } else if let Some(prev_pub) = reading.public_bits {
                    reading.public_bits = Some(prev_pub.saturating_add(claimed_bits));
                }
            }
            reading.any_succeeded = true;
        }
    }

    reading
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tel(epoch: u64) -> TelemetryProbe {
        TelemetryProbe {
            epoch,
            peers: 12,
            miners: 4,
            payments: 99,
            supply_bits: 1_000_000,
            burned_bits: 5_000,
        }
    }

    fn local_addr() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 9500))
    }

    fn peer_addr() -> SocketAddr {
        SocketAddr::from(([203, 0, 113, 42], 9500))
    }

    #[test]
    fn choose_source_uses_peer_when_local_is_off() {
        let (src, probe) = choose_wallet_rpc_source(
            None,
            Some((peer_addr(), tel(4_820))),
            DEFAULT_EPOCH_LAG_SLACK,
        );
        assert_eq!(
            src,
            WalletRpcSource::MainnetPeer {
                addr: peer_addr(),
                epoch: 4_820
            }
        );
        assert_eq!(src.addr(), Some(peer_addr()));
        assert_eq!(src.epoch(), 4_820);
        assert!(!src.is_local());
        assert_eq!(probe, Some(tel(4_820)));
    }

    #[test]
    fn choose_source_uses_peer_when_local_is_lagging() {
        let (src, probe) = choose_wallet_rpc_source(
            Some((local_addr(), tel(285))),
            Some((peer_addr(), tel(4_820))),
            DEFAULT_EPOCH_LAG_SLACK,
        );
        assert_eq!(
            src,
            WalletRpcSource::MainnetPeer {
                addr: peer_addr(),
                epoch: 4_820
            }
        );
        assert!(!src.is_local());
        assert_eq!(probe, Some(tel(4_820)));

        // Unsynced epoch-0 local node must not be chosen over a live peer even within slack.
        let (src_zero, _) = choose_wallet_rpc_source(
            Some((local_addr(), tel(0))),
            Some((peer_addr(), tel(2))),
            DEFAULT_EPOCH_LAG_SLACK,
        );
        assert_eq!(
            src_zero,
            WalletRpcSource::MainnetPeer {
                addr: peer_addr(),
                epoch: 2
            }
        );
    }

    #[test]
    fn choose_source_uses_local_when_caught_up() {
        let (src, probe) = choose_wallet_rpc_source(
            Some((local_addr(), tel(4_819))),
            Some((peer_addr(), tel(4_820))),
            DEFAULT_EPOCH_LAG_SLACK,
        );
        assert_eq!(
            src,
            WalletRpcSource::LocalNode {
                addr: local_addr(),
                epoch: 4_819
            }
        );
        assert_eq!(src.addr(), Some(local_addr()));
        assert_eq!(src.epoch(), 4_819);
        assert!(src.is_local());
        assert_eq!(probe, Some(tel(4_819)));
    }

    #[test]
    fn choose_source_falls_back_to_local_when_remote_unreachable() {
        let (src, probe) = choose_wallet_rpc_source(
            Some((local_addr(), tel(4_819))),
            None,
            DEFAULT_EPOCH_LAG_SLACK,
        );
        assert_eq!(
            src,
            WalletRpcSource::LocalNode {
                addr: local_addr(),
                epoch: 4_819
            }
        );
        assert_eq!(probe, Some(tel(4_819)));

        // Even epoch-0 local node is used when it is the only reachable node.
        let (src_only, _) = choose_wallet_rpc_source(
            Some((local_addr(), tel(0))),
            None,
            DEFAULT_EPOCH_LAG_SLACK,
        );
        assert_eq!(
            src_only,
            WalletRpcSource::LocalNode {
                addr: local_addr(),
                epoch: 0
            }
        );

        // Neither reachable -> Unavailable.
        let (src_none, probe_none) =
            choose_wallet_rpc_source(None, None, DEFAULT_EPOCH_LAG_SLACK);
        assert!(matches!(src_none, WalletRpcSource::Unavailable { .. }));
        assert_eq!(src_none.addr(), None);
        assert_eq!(src_none.epoch(), 0);
        assert!(!src_none.is_local());
        assert_eq!(probe_none, None);
    }

    #[test]
    fn merge_balance_reading_never_clobbers_cached_buckets_with_none() {
        let cached = (10_000u128, 25_000u128, 40_000u128, 3_500u128);

        // Total transient failure preserves every cached bucket.
        let empty = FullBalanceReading::default();
        assert_eq!(merge_balance_reading(cached, &empty), cached);

        // Partial update updates only the succeeded buckets and preserves the rest.
        let partial = FullBalanceReading {
            source: Some(WalletRpcSource::MainnetPeer {
                addr: peer_addr(),
                epoch: 4_820,
            }),
            public_bits: Some(12_500),
            vault_bits: None,
            shielded_bits: Some(0),
            pending_stealth_bits: None,
            claimed_stealth_bits: 0,
            any_succeeded: true,
        };
        assert_eq!(
            merge_balance_reading(cached, &partial),
            (12_500, 25_000, 0, 3_500)
        );
    }
}
