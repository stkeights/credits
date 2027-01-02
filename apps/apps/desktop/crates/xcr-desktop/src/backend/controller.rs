// SPDX-License-Identifier: AGPL-3.0-only
//! Non-blocking desktop backend controller owning the background worker thread,
//! `Arc<RwLock<DesktopSnapshot>>`, multi-wallet session cache, local encrypted Address Book,
//! node/miner manager, and asynchronous live status/explorer polling.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_console_node::Layout;
use xcr_console_sys::sanitize_terminal_text;
use xcr_console_wallet::{WalletSessionService, WatchOnlyDescriptor};
use xcr_crypto::SignatureScheme;
use xcr_primitives::Address;
use xcr_sdk::{DesktopUpdateManifest, EncryptedActivityLog, SlotRole, ZeroizingSeed};

use crate::backend::node_manager::NodeManager;
use crate::backend::status_client;
use crate::backend::wallet_rpc::{
    self, FullBalanceReading, WalletRpcRouter, WalletRpcSource,
};
use crate::domain::address_book::{AddressBook, AddressBookSession};
use crate::domain::state::{
    ActivityRow, AppUpdateUiStatus, BalanceSyncState, BannerLevel, BannerNotice, DesktopCommand,
    DesktopSnapshot, LocalNodeRpcSummary, NodeRunMode, SPARKLINE_HISTORY_CAP, SecuritySummary,
    format_xcr_bits_u128,
};
use crate::domain::status_feed::{ExplorerNetworkSummary, LoadState, NetworkStatusFeed};
use crate::domain::wallet_catalog::{
    WalletKind, discover_all_wallets_on_machine, slugify_wallet_name,
};
use crate::updater::{self, AutoUpdateStatus, UpdateChoice, UpdatePrompt};

const WORKER_TICK: Duration = Duration::from_millis(120);
const TELEMETRY_INTERVAL: Duration = Duration::from_secs(1);
const ROUTER_RESOLVE_INTERVAL: Duration = Duration::from_secs(5);
const WALLET_BALANCE_INTERVAL: Duration = Duration::from_secs(8);
const STATUS_FEED_INTERVAL: Duration = Duration::from_secs(30);
const INITIAL_UPDATE_DELAY: Duration = Duration::from_secs(3);
const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(30 * 60);

struct ActiveWalletSession {
    path: PathBuf,
    master_seed: ZeroizingSeed,
    role: SlotRole,
    account_address: Address,
    wallet_kind: WalletKind,
}

enum StatusFetchResult {
    StatusFeed(Box<Result<NetworkStatusFeed, String>>),
    Explorer(Result<ExplorerNetworkSummary, String>),
}

struct BalanceFetchResult {
    generation: u64,
    reading: FullBalanceReading,
}

struct UpdateBgResult {
    status: AutoUpdateStatus,
    user_initiated: bool,
}

/// Thread-safe handle held by the native UI loop (`xcr-mia-ui`).
///
/// Every call to [`Self::snapshot`] and [`Self::send`] is strictly non-blocking.
pub struct DesktopController {
    snapshot: Arc<RwLock<DesktopSnapshot>>,
    tx: Sender<DesktopCommand>,
    worker: Option<JoinHandle<()>>,
}

impl DesktopController {
    /// Starts the production background controller for `layout`.
    pub fn start(layout: Layout) -> Self {
        let network = layout.network_profile();
        let active_path = xcr_console_wallet::active_wallet_path(&layout);
        let wallets = discover_all_wallets_on_machine(&layout.root, network, Some(&active_path));
        let mut initial = DesktopSnapshot {
            network,
            network_name: layout.network_name(),
            data_dir_display: layout.root.display().to_string(),
            wallets,
            ..DesktopSnapshot::default()
        };
        if let Some(first) = initial.wallets.first() {
            initial.active_wallet_id = Some(first.id.clone());
            initial.active_wallet_path = Some(first.path.clone());
            initial.active_wallet_label = first.label.clone();
            initial.wallet_watch_only = first.kind == WalletKind::WatchOnly;
            initial.security.wallet_kind = Some(first.kind);
        }
        initial.recompute_transparency();

        let snapshot = Arc::new(RwLock::new(initial));
        let snapshot_bg = Arc::clone(&snapshot);
        let (tx, rx) = mpsc::channel();

        let worker = thread::Builder::new()
            .name("xcr-desktop-controller".to_owned())
            .spawn(move || {
                run_live_worker(layout, snapshot_bg, rx);
            })
            .ok();

        Self {
            snapshot,
            tx,
            worker,
        }
    }

    /// Starts the production background controller using `Layout::from_env()`.
    pub fn start_default() -> Self {
        Self::start(Layout::from_env())
    }

    /// Starts an isolated in-memory preview controller backed by [`DesktopSnapshot::preview_sample`].
    /// Performs ZERO disk or network I/O — ideal for deterministic headless UI rendering tests.
    pub fn new_preview() -> Self {
        let snapshot = Arc::new(RwLock::new(DesktopSnapshot::preview_sample()));
        let snapshot_bg = Arc::clone(&snapshot);
        let (tx, rx) = mpsc::channel();

        let worker = thread::Builder::new()
            .name("xcr-desktop-preview".to_owned())
            .spawn(move || {
                run_preview_worker(snapshot_bg, rx);
            })
            .ok();

        Self {
            snapshot,
            tx,
            worker,
        }
    }

    /// Clones the latest UI snapshot without blocking on disk, RPC, or network operations.
    pub fn snapshot(&self) -> DesktopSnapshot {
        self.snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Enqueues a [`DesktopCommand`] for immediate asynchronous execution on the worker thread.
    pub fn send(&self, cmd: DesktopCommand) -> Result<(), String> {
        self.tx
            .send(cmd)
            .map_err(|_| "Desktop backend worker has stopped.".to_owned())
    }

    /// Requests clean shutdown (stopping any running local node/miner) and joins the worker.
    pub fn shutdown(&mut self) {
        let _ = self.tx.send(DesktopCommand::Shutdown);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DesktopController {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn mutate_snapshot(lock: &Arc<RwLock<DesktopSnapshot>>, f: impl FnOnce(&mut DesktopSnapshot)) {
    let mut guard = lock
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(&mut guard);
    guard.last_updated_unix_secs = now_unix_secs();
    guard.recompute_transparency();
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn push_bounded(buf: &mut Vec<u64>, val: u64) {
    if buf.len() >= SPARKLINE_HISTORY_CAP {
        buf.remove(0);
    }
    buf.push(val);
}

fn set_banner(snap: &mut DesktopSnapshot, level: BannerLevel, title: &str, detail: impl Into<String>) {
    snap.banner = Some(BannerNotice {
        level,
        title: title.to_owned(),
        detail: sanitize_terminal_text(&detail.into()),
    });
}

// ============================================================================================== //
// Live Production Worker                                                                         //
// ============================================================================================== //

struct LiveWorkerState {
    layout: Layout,
    snapshot: Arc<RwLock<DesktopSnapshot>>,
    node_mgr: NodeManager,
    wallet_router: WalletRpcRouter,
    update_prompt: UpdatePrompt,
    latest_update_manifest: Option<DesktopUpdateManifest>,
    auto_stage_updates: bool,
    active_wallet: Option<ActiveWalletSession>,
    watch_descriptor: Option<(PathBuf, WatchOnlyDescriptor)>,
    address_book: AddressBookSession,
    status_rx: Receiver<StatusFetchResult>,
    status_tx: Sender<StatusFetchResult>,
    status_in_flight: bool,
    balance_rx: Receiver<BalanceFetchResult>,
    balance_tx: Sender<BalanceFetchResult>,
    balance_in_flight_gen: Option<u64>,
    wallet_generation: u64,
    update_rx: Receiver<UpdateBgResult>,
    update_tx: Sender<UpdateBgResult>,
    update_in_flight: bool,
    started_at: Instant,
    initial_update_check_done: bool,
    last_telemetry_at: Instant,
    last_router_resolve_at: Instant,
    last_wallet_refresh_at: Instant,
    last_status_fetch_at: Instant,
    last_update_check_at: Instant,
}

fn run_live_worker(
    layout: Layout,
    snapshot: Arc<RwLock<DesktopSnapshot>>,
    rx: Receiver<DesktopCommand>,
) {
    let (status_tx, status_rx) = mpsc::channel();
    let (balance_tx, balance_rx) = mpsc::channel();
    let (update_tx, update_rx) = mpsc::channel();
    let wallet_router = WalletRpcRouter::new(&layout);
    let update_prompt = UpdatePrompt::load(layout.root.join(updater::UPDATE_LATER_FILE));
    let now = Instant::now();
    let mut state = LiveWorkerState {
        layout,
        snapshot,
        node_mgr: NodeManager::new(),
        wallet_router,
        update_prompt,
        latest_update_manifest: None,
        auto_stage_updates: true,
        active_wallet: None,
        watch_descriptor: None,
        address_book: AddressBookSession::new_ephemeral_duress(),
        status_rx,
        status_tx,
        status_in_flight: false,
        balance_rx,
        balance_tx,
        balance_in_flight_gen: None,
        wallet_generation: 0,
        update_rx,
        update_tx,
        update_in_flight: false,
        started_at: now,
        initial_update_check_done: false,
        last_telemetry_at: now - TELEMETRY_INTERVAL,
        last_router_resolve_at: now - ROUTER_RESOLVE_INTERVAL,
        last_wallet_refresh_at: now - WALLET_BALANCE_INTERVAL,
        last_status_fetch_at: now - STATUS_FEED_INTERVAL,
        last_update_check_at: now,
    };

    // Kick off initial non-blocking status & explorer fetch immediately.
    state.trigger_status_fetch();

    loop {
        match rx.recv_timeout(WORKER_TICK) {
            Ok(DesktopCommand::Shutdown) | Err(RecvTimeoutError::Disconnected) => {
                state.node_mgr.stop_cleanly(&state.layout);
                break;
            }
            Ok(cmd) => {
                state.handle_command(cmd);
            }
            Err(RecvTimeoutError::Timeout) => {}
        }

        // Drain any completed asynchronous status, balance, and self-updater results.
        state.drain_status_results();
        state.drain_balance_results();
        state.drain_update_results();

        // 1-second local telemetry & rolling sparkline tick.
        if state.last_telemetry_at.elapsed() >= TELEMETRY_INTERVAL {
            state.poll_node_and_telemetry(false);
            state.last_telemetry_at = Instant::now();
        }

        // 8-second unlocked wallet passive balance & activity refresh.
        if state.last_wallet_refresh_at.elapsed() >= WALLET_BALANCE_INTERVAL {
            if state.active_wallet.is_some() || state.watch_descriptor.is_some() {
                state.refresh_active_wallet_view();
                state.trigger_balance_fetch(false);
            }
            state.last_wallet_refresh_at = Instant::now();
        }

        // 30-second public status & explorer refresh.
        if state.last_status_fetch_at.elapsed() >= STATUS_FEED_INTERVAL {
            state.trigger_status_fetch();
        }

        // Initial non-blocking self-update check 3 seconds after launch, then every 30 minutes.
        if !state.initial_update_check_done && state.started_at.elapsed() >= INITIAL_UPDATE_DELAY {
            state.initial_update_check_done = true;
            state.trigger_app_update_check(false);
        } else if state.initial_update_check_done
            && state.last_update_check_at.elapsed() >= UPDATE_CHECK_INTERVAL
        {
            state.trigger_app_update_check(false);
        }
    }
}

impl LiveWorkerState {
    fn active_account_address(&self) -> Option<Address> {
        if let Some(ref w) = self.active_wallet {
            return Some(w.account_address);
        }
        self.watch_descriptor
            .as_ref()
            .map(|(_, d)| d.account_address)
    }

    fn trigger_status_fetch(&mut self) {
        if self.status_in_flight {
            return;
        }
        self.status_in_flight = true;
        self.last_status_fetch_at = Instant::now();

        let tx_status = self.status_tx.clone();
        let _ = thread::Builder::new()
            .name("xcr-status-fetch".to_owned())
            .spawn(move || {
                let status_res = status_client::fetch_network_status();
                let _ = tx_status.send(StatusFetchResult::StatusFeed(Box::new(status_res)));
                let explorer_res = status_client::fetch_explorer_summary();
                let _ = tx_status.send(StatusFetchResult::Explorer(explorer_res));
            });
    }

    fn drain_status_results(&mut self) {
        while let Ok(ev) = self.status_rx.try_recv() {
            match ev {
                StatusFetchResult::StatusFeed(res) => {
                    mutate_snapshot(&self.snapshot, |snap| {
                        snap.status_feed = merge_load_state(*res, &snap.status_feed);
                    });
                }
                StatusFetchResult::Explorer(res) => {
                    self.status_in_flight = false;
                    mutate_snapshot(&self.snapshot, |snap| {
                        snap.explorer_summary = merge_load_state(res, &snap.explorer_summary);
                    });
                }
            }
        }
    }

    fn drain_balance_results(&mut self) {
        while let Ok(res) = self.balance_rx.try_recv() {
            if self.balance_in_flight_gen == Some(res.generation) {
                self.balance_in_flight_gen = None;
            }
            // Discard stale responses from a previously selected wallet.
            if res.generation != self.wallet_generation {
                continue;
            }
            let reading = res.reading;
            mutate_snapshot(&self.snapshot, |snap| {
                let (pub_b, vault_b, sh_b, st_b) = wallet_rpc::merge_balance_reading(
                    (
                        snap.public_balance_bits,
                        snap.vault_balance_bits,
                        snap.shielded_balance_bits,
                        snap.pending_stealth_bits,
                    ),
                    &reading,
                );
                snap.public_balance_bits = pub_b;
                snap.vault_balance_bits = vault_b;
                snap.shielded_balance_bits = sh_b;
                snap.pending_stealth_bits = st_b;
                snap.total_balance_bits = pub_b
                    .saturating_add(sh_b)
                    .saturating_add(st_b)
                    .saturating_add(vault_b);

                if reading.any_succeeded {
                    snap.balance_sync = match reading.source {
                        Some(WalletRpcSource::LocalNode { epoch, .. }) => {
                            BalanceSyncState::Synced {
                                source_label: "Local Node".to_owned(),
                                via_local_node: true,
                                epoch,
                            }
                        }
                        Some(WalletRpcSource::MainnetPeer { epoch, .. }) => {
                            BalanceSyncState::Synced {
                                source_label: "Mainnet Peer".to_owned(),
                                via_local_node: false,
                                epoch,
                            }
                        }
                        Some(WalletRpcSource::Unavailable { reason }) => {
                            BalanceSyncState::Offline { reason }
                        }
                        None => BalanceSyncState::Offline {
                            reason: "No RPC source available".to_owned(),
                        },
                    };
                } else {
                    let reason = match reading.source {
                        Some(WalletRpcSource::Unavailable { reason }) => reason,
                        _ => "Unable to reach local node or Mainnet peer".to_owned(),
                    };
                    snap.balance_sync = BalanceSyncState::Offline { reason };
                }
            });
        }
    }

    fn trigger_balance_fetch(&mut self, force_resolve: bool) {
        let generation = self.wallet_generation;
        if self.balance_in_flight_gen == Some(generation) {
            return;
        }

        let (account_address, wallet_path, master_seed, role, allow_stealth_claim) =
            if let Some(ref w) = self.active_wallet {
                (
                    w.account_address,
                    Some(w.path.clone()),
                    Some(ZeroizingSeed::new(*w.master_seed.as_bytes())),
                    w.role,
                    !w.role.is_decoy() && w.wallet_kind != WalletKind::NodeSeed,
                )
            } else if let Some((ref path, ref desc)) = self.watch_descriptor {
                (
                    desc.account_address,
                    Some(path.clone()),
                    None,
                    SlotRole::Guarded,
                    false,
                )
            } else {
                return;
            };

        let source = if force_resolve || self.wallet_router.last_source().addr().is_none() {
            let local_rpc = xcr_console_node::local_rpc(&self.layout).ok();
            let (src, _tel) = self.wallet_router.resolve(&self.layout, local_rpc);
            self.last_router_resolve_at = Instant::now();
            src
        } else {
            self.wallet_router.last_source().clone()
        };

        let Some(rpc_addr) = source.addr() else {
            let reason = match source {
                WalletRpcSource::Unavailable { reason } => reason,
                _ => "No reachable local node or Mainnet peer".to_owned(),
            };
            mutate_snapshot(&self.snapshot, |snap| {
                snap.balance_sync = BalanceSyncState::Offline { reason };
            });
            return;
        };

        self.balance_in_flight_gen = Some(generation);
        let network = self.layout.network_profile();
        let tx = self.balance_tx.clone();
        let spawn_res = thread::Builder::new()
            .name("xcr-balance-fetch".to_owned())
            .spawn(move || {
                let reading = wallet_rpc::fetch_full_wallet_balances(
                    rpc_addr,
                    source,
                    wallet_path.as_deref(),
                    network,
                    master_seed.as_ref(),
                    account_address,
                    role,
                    allow_stealth_claim,
                );
                let _ = tx.send(BalanceFetchResult {
                    generation,
                    reading,
                });
            });
        if spawn_res.is_err() {
            self.balance_in_flight_gen = None;
        }
    }

    fn current_network_epoch(&self) -> u64 {
        let router_ep = self.wallet_router.last_source().epoch();
        if router_ep > 0 {
            return router_ep;
        }
        self.snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rpc_summary
            .as_ref()
            .map_or(0, |r| r.epoch)
    }

    fn trigger_app_update_check(&mut self, user_initiated: bool) {
        if self.update_in_flight {
            return;
        }
        self.update_in_flight = true;
        self.last_update_check_at = Instant::now();
        if user_initiated {
            mutate_snapshot(&self.snapshot, |snap| {
                snap.app_update_status = AppUpdateUiStatus::Checking;
            });
        }
        let app_dir = self.layout.root.clone();
        let auto_stage = self.auto_stage_updates;
        let tx = self.update_tx.clone();
        let spawn_res = thread::Builder::new()
            .name("xcr-app-updater".to_owned())
            .spawn(move || {
                let status = updater::check_and_stage_update(&app_dir, auto_stage);
                let _ = tx.send(UpdateBgResult {
                    status,
                    user_initiated,
                });
            });
        if spawn_res.is_err() {
            self.update_in_flight = false;
        }
    }

    fn trigger_app_update_download(&mut self) {
        if self.update_in_flight {
            return;
        }
        let Some(manifest) = self.latest_update_manifest.clone() else {
            self.trigger_app_update_check(true);
            return;
        };
        let version = manifest.display_version();
        self.update_in_flight = true;
        mutate_snapshot(&self.snapshot, |snap| {
            snap.app_update_status = AppUpdateUiStatus::Downloading {
                version: version.clone(),
            };
        });
        let app_dir = self.layout.root.clone();
        let tx = self.update_tx.clone();
        let spawn_res = thread::Builder::new()
            .name("xcr-app-update-dl".to_owned())
            .spawn(move || {
                let status = match updater::download_and_stage_verified_update(&app_dir, &manifest)
                {
                    Ok(_) => AutoUpdateStatus::StagedReady { manifest },
                    Err(err) => AutoUpdateStatus::Error(err),
                };
                let _ = tx.send(UpdateBgResult {
                    status,
                    user_initiated: true,
                });
            });
        if spawn_res.is_err() {
            self.update_in_flight = false;
        }
    }

    fn drain_update_results(&mut self) {
        while let Ok(res) = self.update_rx.try_recv() {
            self.update_in_flight = false;
            let current_epoch = self.current_network_epoch();
            let now = now_unix_secs();

            let dismissed_today = match &res.status {
                AutoUpdateStatus::Available { .. } | AutoUpdateStatus::StagedReady { .. } => {
                    self.update_prompt.pending(&res.status).is_none()
                }
                _ => false,
            };

            let ui_status = match res.status {
                AutoUpdateStatus::UpToDate => {
                    self.latest_update_manifest = None;
                    AppUpdateUiStatus::UpToDate
                }
                AutoUpdateStatus::Checking => AppUpdateUiStatus::Checking,
                AutoUpdateStatus::Available { manifest } => {
                    let notice = updater::required_update_notice(
                        manifest.required_by_epoch,
                        current_epoch,
                        now,
                    )
                    .map(|(chip, _)| chip);
                    let ui = AppUpdateUiStatus::Available {
                        version: manifest.display_version(),
                        build: manifest.build_number,
                        required_notice: notice,
                    };
                    self.latest_update_manifest = Some(manifest);
                    ui
                }
                AutoUpdateStatus::Downloading {
                    display_version, ..
                } => AppUpdateUiStatus::Downloading {
                    version: display_version,
                },
                AutoUpdateStatus::StagedReady { manifest } => {
                    let notice = updater::required_update_notice(
                        manifest.required_by_epoch,
                        current_epoch,
                        now,
                    )
                    .map(|(chip, _)| chip);
                    let ui = AppUpdateUiStatus::StagedReady {
                        version: manifest.display_version(),
                        build: manifest.build_number,
                        required_notice: notice,
                    };
                    self.latest_update_manifest = Some(manifest);
                    ui
                }
                AutoUpdateStatus::Error(err) => AppUpdateUiStatus::Error(err),
            };

            mutate_snapshot(&self.snapshot, |snap| {
                snap.app_update_status = ui_status.clone();
                snap.update_prompt_dismissed_today = dismissed_today;
                if res.user_initiated {
                    match &ui_status {
                        AppUpdateUiStatus::UpToDate => {
                            set_banner(
                                snap,
                                BannerLevel::Success,
                                "Credits Desktop Is Up to Date",
                                format!("Running verified build {} ({}).", crate::APP_FULL_VERSION, crate::APP_BUILD_NUMBER),
                            );
                        }
                        AppUpdateUiStatus::StagedReady { version, .. } => {
                            set_banner(
                                snap,
                                BannerLevel::Success,
                                "Signed Update Ready",
                                format!("Credits Desktop v{version} is verified and ready to install."),
                            );
                        }
                        AppUpdateUiStatus::Available { version, .. } => {
                            set_banner(
                                snap,
                                BannerLevel::Info,
                                "Update Available",
                                format!("Signed Credits Desktop v{version} is available."),
                            );
                        }
                        AppUpdateUiStatus::Error(err) => {
                            set_banner(snap, BannerLevel::Warning, "Update Check", err.clone());
                        }
                        _ => {}
                    }
                }
            });
        }
    }

    fn apply_app_update_and_restart(&mut self) {
        let Some(manifest) = self.latest_update_manifest.clone() else {
            mutate_snapshot(&self.snapshot, |snap| {
                set_banner(
                    snap,
                    BannerLevel::Info,
                    "No Update Pending",
                    "Check for updates first to download a signed release.",
                );
            });
            return;
        };

        let version = manifest.display_version();
        let build = manifest.build_number;
        let current_epoch = self.current_network_epoch();
        let required_notice = updater::required_update_notice(
            manifest.required_by_epoch,
            current_epoch,
            now_unix_secs(),
        )
        .map(|(chip, _)| chip);

        let _ = self.update_prompt.answer(&manifest, UpdateChoice::UpdateNow);
        mutate_snapshot(&self.snapshot, |snap| {
            snap.app_update_status = AppUpdateUiStatus::Installing {
                version: version.clone(),
            };
        });

        // Cleanly stop any running local node/miner FIRST before replacing the executable.
        self.node_mgr.stop_cleanly(&self.layout);

        match updater::apply_staged_or_download_and_relaunch(&self.layout.root, &manifest) {
            Ok(()) => {
                std::process::exit(0);
            }
            Err(err) => {
                self.update_prompt.reopen();
                let restored_status = if updater::staged_update_matches(&self.layout.root, &manifest)
                {
                    AppUpdateUiStatus::StagedReady {
                        version,
                        build,
                        required_notice,
                    }
                } else {
                    AppUpdateUiStatus::Error(err.clone())
                };
                mutate_snapshot(&self.snapshot, |snap| {
                    snap.app_update_status = restored_status;
                    snap.update_prompt_dismissed_today = false;
                    set_banner(snap, BannerLevel::Error, "Update Could Not Be Installed", err);
                });
            }
        }
    }

    fn poll_node_and_telemetry(&mut self, force_readiness: bool) {
        let active_addr = self.active_account_address();
        let poll = self
            .node_mgr
            .poll(&self.layout, active_addr.as_ref(), force_readiness);

        let should_resolve = force_readiness
            || self.last_router_resolve_at.elapsed() >= ROUTER_RESOLVE_INTERVAL;
        let (router_source, router_telemetry) = if should_resolve {
            self.last_router_resolve_at = Instant::now();
            self.wallet_router
                .resolve(&self.layout, poll.node_status.rpc)
        } else {
            (
                self.wallet_router.last_source().clone(),
                self.wallet_router.last_telemetry(),
            )
        };

        let merged_rpc_summary = match (&poll.rpc_summary, &router_source, router_telemetry) {
            (Some(local_sum), WalletRpcSource::LocalNode { .. }, _) => Some(local_sum.clone()),
            (_, WalletRpcSource::MainnetPeer { .. }, Some(tel)) => Some(LocalNodeRpcSummary {
                epoch: tel.epoch,
                connected_peers: tel.peers,
                active_miners: tel.miners,
                finalized_tx_count: tel.payments,
                supply_xcr: format_xcr_bits_u128(tel.supply_bits),
                burned_xcr: format_xcr_bits_u128(tel.burned_bits),
                work_credit_rate: poll
                    .rpc_summary
                    .as_ref()
                    .and_then(|s| s.work_credit_rate.clone()),
                state_commitment_epoch: Some(tel.epoch),
                transport_locator_count: poll
                    .rpc_summary
                    .as_ref()
                    .map_or(0, |s| s.transport_locator_count),
                via_label: "Mainnet Peer".to_owned(),
            }),
            (None, WalletRpcSource::LocalNode { .. }, Some(tel)) => Some(LocalNodeRpcSummary {
                epoch: tel.epoch,
                connected_peers: tel.peers,
                active_miners: tel.miners,
                finalized_tx_count: tel.payments,
                supply_xcr: format_xcr_bits_u128(tel.supply_bits),
                burned_xcr: format_xcr_bits_u128(tel.burned_bits),
                work_credit_rate: None,
                state_commitment_epoch: Some(tel.epoch),
                transport_locator_count: 0,
                via_label: "Local Node".to_owned(),
            }),
            (existing, _, _) => existing.clone(),
        };

        let local_source_active = router_source.is_local();

        mutate_snapshot(&self.snapshot, |snap| {
            snap.node_run_mode = self.node_mgr.run_mode();
            snap.node_running = poll.node_status.running;
            snap.node_pid = poll.node_status.pid;
            snap.node_rpc_addr = poll.node_status.rpc.map(|a| a.to_string());
            snap.reward_routing = sanitize_terminal_text(&poll.node_status.reward_line);
            snap.mining_active_now = poll.mining_active_now;
            snap.cpu_preset = self.node_mgr.cpu_preset();
            snap.miner_threads = poll.miner_threads;
            snap.hashrate_hps = poll.hashrate_hps;
            snap.epoch_weight = poll.epoch_weight;
            snap.mining_schedule = self.node_mgr.schedule();

            let tx_bps = poll
                .local_telemetry
                .as_ref()
                .map_or(0, |t| t.flow.tx_bytes_per_sec);
            let rx_bps = poll
                .local_telemetry
                .as_ref()
                .map_or(0, |t| t.flow.rx_bytes_per_sec);
            let peer_count = poll
                .local_telemetry
                .as_ref()
                .map(|t| t.peers.len() as u64)
                .or_else(|| merged_rpc_summary.as_ref().map(|r| r.connected_peers))
                .unwrap_or(0);

            push_bounded(&mut snap.tx_bps_history, tx_bps);
            push_bounded(&mut snap.rx_bps_history, rx_bps);
            push_bounded(&mut snap.peer_count_history, peer_count);

            snap.local_telemetry = poll.local_telemetry;
            snap.rpc_summary = merged_rpc_summary;
            snap.fee_market = poll.fee_market;
            snap.update_status = poll.update_status;
            snap.readiness_checks = poll.readiness_checks;
            snap.all_ready = poll.all_ready;
            snap.logs = poll.logs;
            snap.security.owner_only_verified = snap
                .readiness_checks
                .iter()
                .find(|c| c.label == "Directory permissions")
                .is_some_and(|c| c.ok);

            if local_source_active && let Some(acc) = poll.account_balance {
                snap.public_balance_bits = acc.public_bits;
                if acc.shielded_bits > 0 {
                    snap.shielded_balance_bits = acc.shielded_bits;
                }
                if acc.pending_stealth_bits > 0 {
                    snap.pending_stealth_bits = acc.pending_stealth_bits;
                }
                snap.total_balance_bits = snap
                    .public_balance_bits
                    .saturating_add(snap.shielded_balance_bits)
                    .saturating_add(snap.pending_stealth_bits)
                    .saturating_add(snap.vault_balance_bits);
            }
        });
    }

    fn refresh_wallets_catalog(&self, active_override: Option<&Path>) {
        let network = self.layout.network_profile();
        let active_path = active_override
            .map(Path::to_path_buf)
            .or_else(|| self.active_wallet.as_ref().map(|w| w.path.clone()))
            .or_else(|| self.watch_descriptor.as_ref().map(|(p, _)| p.clone()))
            .unwrap_or_else(|| xcr_console_wallet::active_wallet_path(&self.layout));
        let wallets =
            discover_all_wallets_on_machine(&self.layout.root, network, Some(&active_path));
        mutate_snapshot(&self.snapshot, |snap| {
            snap.network = network;
            snap.network_name = self.layout.network_name();
            snap.wallets = wallets;
            if let Some(active) = snap.wallets.iter().find(|w| w.is_active) {
                snap.active_wallet_id = Some(active.id.clone());
                snap.active_wallet_path = Some(active.path.clone());
                snap.active_wallet_label = active.label.clone();
            }
        });
    }

    fn refresh_active_wallet_view(&mut self) {
        let Some(ref session) = self.active_wallet else {
            return;
        };
        let network = self.layout.network_profile();
        let role = session.role;
        let wallet_path = session.path.clone();
        let svc = WalletSessionService::new(&wallet_path, network);
        let mut ws = svc.session_from_master_seed(&session.master_seed, role);

        let account_addr = ws.account_address();
        let receive_address = xcr_crypto::format_payable_address(&account_addr);
        let shielded_address = Some(ws.pool_engine().shielded_address_uri());
        let stealth_short_code = Some(ws.stealth_engine().stealth_meta_address().short_code());
        let handle_badge = if session.wallet_kind == WalletKind::NodeSeed {
            None
        } else {
            read_handle_sidecar_for_role(&wallet_path, role)
        };
        let scheme_badge = scheme_badge_for_service(&svc, role);

        let (rows, activity_count) = if role.is_decoy() {
            (Vec::new(), 0)
        } else {
            let net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(
                session.master_seed.as_bytes(),
                network,
            );
            let history_path =
                xcr_wallet::sidecar_path_for_network(&wallet_path, network, "history");
            let entries = EncryptedActivityLog::read_tail_checked(
                &history_path,
                net_seed.as_bytes(),
                64,
            )
            .unwrap_or_default();
            let count =
                EncryptedActivityLog::total_entries_checked(&history_path, net_seed.as_bytes())
                    .unwrap_or(entries.len() as u64);
            let formatted = entries
                .iter()
                .rev()
                .take(40)
                .map(activity_row_from_entry)
                .collect();
            (formatted, count)
        };

        mutate_snapshot(&self.snapshot, |snap| {
            snap.receive_address = Some(receive_address);
            snap.shielded_address = shielded_address;
            snap.stealth_short_code = stealth_short_code;
            snap.handle_badge = handle_badge;
            snap.total_balance_bits = snap
                .public_balance_bits
                .saturating_add(snap.shielded_balance_bits)
                .saturating_add(snap.pending_stealth_bits)
                .saturating_add(snap.vault_balance_bits);
            snap.activity = rows;
            snap.activity_count = activity_count;
            snap.security.scheme_badge = scheme_badge;
        });
    }

    fn handle_command(&mut self, cmd: DesktopCommand) {
        match cmd {
            DesktopCommand::SetSection(section) => {
                mutate_snapshot(&self.snapshot, |s| s.section = section);
            }
            DesktopCommand::SetTheme(theme) => {
                mutate_snapshot(&self.snapshot, |s| s.theme = theme);
            }
            DesktopCommand::SetWalletTab(tab) => {
                mutate_snapshot(&self.snapshot, |s| s.wallet_tab = tab);
            }
            DesktopCommand::SetStatusSubTab(tab) => {
                mutate_snapshot(&self.snapshot, |s| s.status_sub_tab = tab);
            }
            DesktopCommand::DismissBanner => {
                mutate_snapshot(&self.snapshot, |s| s.banner = None);
            }
            DesktopCommand::DismissRecoveryWords => {
                mutate_snapshot(&self.snapshot, |s| s.recent_recovery_words = None);
            }
            DesktopCommand::RefreshWallets => {
                self.refresh_wallets_catalog(None);
            }
            DesktopCommand::SelectWallet { path } => {
                self.select_wallet_path(&path);
            }
            DesktopCommand::UnlockWallet { path, passphrase } => {
                self.unlock_wallet(&path, passphrase);
            }
            DesktopCommand::OpenWatchOnly { path } => {
                self.open_watch_only(&path);
            }
            DesktopCommand::OpenNodeSeedWallet { path } => {
                self.open_node_seed_wallet(&path);
            }
            DesktopCommand::LockWallet => {
                self.lock_wallet();
            }
            DesktopCommand::CreateWallet {
                name,
                handle,
                passphrase,
            } => {
                self.create_wallet(&name, handle.as_deref(), passphrase);
            }
            DesktopCommand::RecoverWallet {
                name,
                recovery_words,
                passphrase,
            } => {
                self.recover_wallet(&name, recovery_words, passphrase);
            }
            DesktopCommand::ImportWatchOnlyUri { name, uri } => {
                self.import_watch_only(&name, &uri);
            }
            DesktopCommand::RefreshWalletData => {
                self.refresh_active_wallet_view();
                self.poll_node_and_telemetry(false);
                if self.active_wallet.is_some() || self.watch_descriptor.is_some() {
                    mutate_snapshot(&self.snapshot, |s| {
                        s.balance_sync = BalanceSyncState::Syncing;
                    });
                    self.trigger_balance_fetch(true);
                }
            }
            DesktopCommand::CheckSendRecipient { recipient } => {
                let warn = self.address_book.book.detect_lookalike(&recipient);
                mutate_snapshot(&self.snapshot, |s| s.lookalike_warning = warn);
            }
            DesktopCommand::SendPayment {
                recipient,
                amount_xcr,
                memo,
                allow_public,
                confirm_lookalike_override,
                passphrase,
            } => {
                self.send_payment(
                    &recipient,
                    &amount_xcr,
                    &memo,
                    allow_public,
                    confirm_lookalike_override,
                    passphrase,
                );
            }
            DesktopCommand::SelectContact(id) => {
                mutate_snapshot(&self.snapshot, |s| s.selected_contact_id = id);
            }
            DesktopCommand::UpsertContact(entry) => {
                self.address_book.book.upsert(entry);
                self.persist_address_book();
            }
            DesktopCommand::DeleteContact(id) => {
                if self.address_book.book.delete(&id) {
                    self.persist_address_book();
                }
            }
            DesktopCommand::MarkContactVerified {
                contact_id,
                address,
            } => {
                if self.address_book.book.mark_verified(&contact_id, &address) {
                    self.persist_address_book();
                }
            }
            DesktopCommand::ExportAddressBookJson { target_path } => {
                let json = self.address_book.book.to_canonical_json();
                match xcr_secrets::write_owner_only_file(&target_path, json.as_bytes()) {
                    Ok(()) => mutate_snapshot(&self.snapshot, |s| {
                        set_banner(
                            s,
                            BannerLevel::Success,
                            "Address Book Exported",
                            format!("Saved locally to {}", target_path.display()),
                        );
                    }),
                    Err(e) => mutate_snapshot(&self.snapshot, |s| {
                        set_banner(
                            s,
                            BannerLevel::Error,
                            "Export Failed",
                            format!("Could not export local address book: {e}"),
                        );
                    }),
                }
            }
            DesktopCommand::SetNodeRunMode(mode) => {
                match self.node_mgr.set_run_mode(mode, &self.layout, true) {
                    Ok(()) => {
                        let label = mode.label();
                        mutate_snapshot(&self.snapshot, |s| {
                            s.node_run_mode = mode;
                            set_banner(
                                s,
                                BannerLevel::Info,
                                "Node Mode Updated",
                                format!("Local node mode set to {label}."),
                            );
                        });
                        self.poll_node_and_telemetry(false);
                    }
                    Err(err) => mutate_snapshot(&self.snapshot, |s| {
                        set_banner(s, BannerLevel::Error, "Node Error", err);
                    }),
                }
            }
            DesktopCommand::ToggleMiningOnly => {
                match self.node_mgr.toggle_mining_only(&self.layout, true) {
                    Ok(next) => {
                        mutate_snapshot(&self.snapshot, |s| {
                            s.node_run_mode = next;
                            set_banner(
                                s,
                                BannerLevel::Info,
                                "Mining Toggled",
                                format!("Node mode is now {}.", next.label()),
                            );
                        });
                        self.poll_node_and_telemetry(false);
                    }
                    Err(err) => mutate_snapshot(&self.snapshot, |s| {
                        set_banner(s, BannerLevel::Error, "Mining Toggle Failed", err);
                    }),
                }
            }
            DesktopCommand::SetCpuPreset(preset) => {
                self.node_mgr.set_cpu_preset(preset);
                mutate_snapshot(&self.snapshot, |s| {
                    s.cpu_preset = preset;
                    s.miner_threads = preset.thread_count();
                });
            }
            DesktopCommand::SetMiningSchedule(sched) => {
                self.node_mgr.set_mining_schedule(sched);
                mutate_snapshot(&self.snapshot, |s| {
                    s.mining_schedule = sched;
                });
            }
            DesktopCommand::SetNetwork(net) => match self.layout.set_network_name(&net) {
                Ok(()) => {
                    self.wallet_router.reset_for_network(&self.layout);
                    self.wallet_generation = self.wallet_generation.saturating_add(1);
                    self.refresh_wallets_catalog(None);
                    self.poll_node_and_telemetry(true);
                    if self.active_wallet.is_some() || self.watch_descriptor.is_some() {
                        self.refresh_active_wallet_view();
                        mutate_snapshot(&self.snapshot, |s| {
                            s.public_balance_bits = 0;
                            s.shielded_balance_bits = 0;
                            s.pending_stealth_bits = 0;
                            s.vault_balance_bits = 0;
                            s.total_balance_bits = 0;
                            s.balance_sync = BalanceSyncState::Syncing;
                        });
                        self.trigger_balance_fetch(true);
                    }
                    mutate_snapshot(&self.snapshot, |s| {
                        set_banner(
                            s,
                            BannerLevel::Info,
                            "Network Changed",
                            format!("Active network switched to {}.", self.layout.network_name()),
                        );
                    });
                }
                Err(err) => mutate_snapshot(&self.snapshot, |s| {
                    set_banner(s, BannerLevel::Error, "Network Error", err);
                }),
            },
            DesktopCommand::RefreshReadiness => {
                self.poll_node_and_telemetry(true);
            }
            DesktopCommand::TriggerNodeUpdateCheck => {
                let exe = std::env::current_exe().ok();
                let report = xcr_console_node::trigger_node_update_at(&self.layout, exe.as_deref());
                let level = if report.ok {
                    BannerLevel::Success
                } else {
                    BannerLevel::Warning
                };
                mutate_snapshot(&self.snapshot, |s| {
                    set_banner(s, level, &report.title, report.lines.join(" · "));
                });
            }
            DesktopCommand::RefreshStatusFeed => {
                self.trigger_status_fetch();
            }
            DesktopCommand::CheckForAppUpdate => {
                self.trigger_app_update_check(true);
            }
            DesktopCommand::DownloadAndStageAppUpdate => {
                self.trigger_app_update_download();
            }
            DesktopCommand::ApplyAppUpdateAndRestart => {
                self.apply_app_update_and_restart();
            }
            DesktopCommand::SnoozeAppUpdateLater => {
                if let Some(ref manifest) = self.latest_update_manifest {
                    let _ = self.update_prompt.answer(manifest, UpdateChoice::Later);
                }
                mutate_snapshot(&self.snapshot, |s| {
                    s.update_prompt_dismissed_today = true;
                });
            }
            DesktopCommand::SetAutoStageUpdates(enabled) => {
                self.auto_stage_updates = enabled;
                mutate_snapshot(&self.snapshot, |s| {
                    s.auto_stage_updates = enabled;
                });
            }
            DesktopCommand::Shutdown => {}
        }
    }

    fn select_wallet_path(&mut self, path: &Path) {
        if let Some(slug) = infer_profile_slug_from_path(&self.layout, path) {
            let _ = xcr_console_wallet::switch_wallet_profile(&self.layout, &slug);
        }
        let is_watch = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".watch"));
        if is_watch {
            self.open_watch_only(path);
        } else {
            self.wallet_generation = self.wallet_generation.saturating_add(1);
            self.active_wallet = None;
            self.watch_descriptor = None;
            self.address_book = AddressBookSession::new_ephemeral_duress();
            mutate_snapshot(&self.snapshot, |s| {
                s.wallet_unlocked = false;
                s.wallet_watch_only = false;
                s.duress_active = false;
                s.active_wallet_path = Some(path.to_path_buf());
                s.public_balance_bits = 0;
                s.shielded_balance_bits = 0;
                s.pending_stealth_bits = 0;
                s.vault_balance_bits = 0;
                s.total_balance_bits = 0;
                s.balance_sync = BalanceSyncState::Idle;
                s.contacts.clear();
                s.activity.clear();
                s.activity_count = 0;
                s.receive_address = None;
                s.shielded_address = None;
                s.stealth_short_code = None;
                s.handle_badge = None;
            });
            self.refresh_wallets_catalog(Some(path));
        }
    }

    fn unlock_wallet(&mut self, path: &Path, passphrase: xcr_secrets::ZeroizingPassphrase) {
        // Switching/unlocking wallets NEVER interrupts background mining!
        if let Some(slug) = infer_profile_slug_from_path(&self.layout, path) {
            let _ = xcr_console_wallet::switch_wallet_profile(&self.layout, &slug);
        }
        let network = self.layout.network_profile();
        let wallet_kind = if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("wallet.dat"))
        {
            WalletKind::LegacyDat
        } else {
            WalletKind::Encrypted
        };
        let svc = WalletSessionService::new(path, network);
        match svc.unlock(&passphrase) {
            Ok(session) => {
                let role = session.role();
                let is_decoy = role.is_decoy();
                let master = ZeroizingSeed::new(*session.master_seed());
                let acct = session.account_address();
                let payable = xcr_crypto::format_payable_address(&acct);

                if is_decoy {
                    self.node_mgr.enter_duress_isolation();
                } else if self.node_mgr.is_duress_isolated() {
                    self.node_mgr.exit_duress_isolation();
                }

                let ab_session =
                    AddressBookSession::open_for_wallet(path, master.as_bytes(), is_decoy)
                        .unwrap_or_else(|_| AddressBookSession::new_ephemeral_duress());
                let contacts = ab_session.book.entries.clone();
                self.address_book = ab_session;
                self.watch_descriptor = None;
                self.wallet_generation = self.wallet_generation.saturating_add(1);
                self.active_wallet = Some(ActiveWalletSession {
                    path: path.to_path_buf(),
                    master_seed: master,
                    role,
                    account_address: acct,
                    wallet_kind,
                });

                let duress_configured = role == SlotRole::Guarded;
                let scheme_badge = scheme_badge_for_service(&svc, role);

                mutate_snapshot(&self.snapshot, |s| {
                    s.wallet_unlocked = true;
                    s.wallet_watch_only = false;
                    s.duress_active = is_decoy;
                    s.active_wallet_path = Some(path.to_path_buf());
                    s.public_balance_bits = 0;
                    s.shielded_balance_bits = 0;
                    s.pending_stealth_bits = 0;
                    s.vault_balance_bits = 0;
                    s.total_balance_bits = 0;
                    s.balance_sync = BalanceSyncState::Syncing;
                    s.receive_address = Some(payable);
                    s.contacts = contacts;
                    s.selected_contact_id = s.contacts.first().map(|c| c.id.clone());
                    s.security = SecuritySummary {
                        wallet_kind: Some(wallet_kind),
                        scheme_badge,
                        duress_configured,
                        duress_active: is_decoy,
                        watch_only: false,
                        backup_verified: false,
                        daily_limit_label: "Standard".to_owned(),
                        guardian_summary: "Active".to_owned(),
                        owner_only_verified: s.security.owner_only_verified,
                    };
                    set_banner(
                        s,
                        BannerLevel::Success,
                        "Wallet Unlocked",
                        "Session active in memory; syncing live balances in background.",
                    );
                });
                self.refresh_wallets_catalog(Some(path));
                self.refresh_active_wallet_view();
                self.trigger_balance_fetch(false);
            }
            Err(err) => {
                mutate_snapshot(&self.snapshot, |s| {
                    set_banner(s, BannerLevel::Error, "Unlock Failed", err);
                });
            }
        }
    }

    fn open_node_seed_wallet(&mut self, path: &Path) {
        if self.node_mgr.is_duress_isolated() {
            self.node_mgr.exit_duress_isolation();
        }
        let mut raw = match xcr_secrets::read_owner_only_file(path) {
            Ok(bytes) => bytes,
            Err(err) => {
                mutate_snapshot(&self.snapshot, |s| {
                    set_banner(
                        s,
                        BannerLevel::Error,
                        "Node Wallet Read Failed",
                        format!("Could not read node wallet file: {err}"),
                    );
                });
                return;
            }
        };
        let opened = xcr_sdk::keystore_v6::open_wallet_bytes(&raw, None);
        xcr_secrets::zeroize_vec(&mut raw);

        let master = match opened {
            Ok(seed) => seed,
            Err(err) => {
                mutate_snapshot(&self.snapshot, |s| {
                    set_banner(
                        s,
                        BannerLevel::Error,
                        "Invalid Node Seed Wallet",
                        format!("File is not a valid XCRSEED1 node seed wallet ({err})."),
                    );
                });
                return;
            }
        };

        let network = self.layout.network_profile();
        let svc = WalletSessionService::new(path, network);
        let ws = svc.session_from_master_seed(&master, SlotRole::Guarded);
        let acct = ws.account_address();
        let payable = xcr_crypto::format_payable_address(&acct);
        let scheme_badge = scheme_badge_for_service(&svc, SlotRole::Guarded);

        self.watch_descriptor = None;
        self.address_book = AddressBookSession::new_ephemeral_duress();
        self.wallet_generation = self.wallet_generation.saturating_add(1);
        self.active_wallet = Some(ActiveWalletSession {
            path: path.to_path_buf(),
            master_seed: master,
            role: SlotRole::Guarded,
            account_address: acct,
            wallet_kind: WalletKind::NodeSeed,
        });

        mutate_snapshot(&self.snapshot, |s| {
            s.wallet_unlocked = true;
            s.wallet_watch_only = false;
            s.duress_active = false;
            s.active_wallet_path = Some(path.to_path_buf());
            s.public_balance_bits = 0;
            s.shielded_balance_bits = 0;
            s.pending_stealth_bits = 0;
            s.vault_balance_bits = 0;
            s.total_balance_bits = 0;
            s.balance_sync = BalanceSyncState::Syncing;
            s.receive_address = Some(payable);
            s.handle_badge = None;
            s.contacts.clear();
            s.selected_contact_id = None;
            s.security = SecuritySummary {
                wallet_kind: Some(WalletKind::NodeSeed),
                scheme_badge,
                duress_configured: false,
                duress_active: false,
                watch_only: false,
                backup_verified: false,
                daily_limit_label: "Node Seed (Unencrypted)".to_owned(),
                guardian_summary: "Not configured".to_owned(),
                owner_only_verified: s.security.owner_only_verified,
            };
            set_banner(
                s,
                BannerLevel::Info,
                "Node Wallet Opened",
                "Inspecting local node/miner wallet balances and rewards.",
            );
        });
        self.refresh_wallets_catalog(Some(path));
        self.refresh_active_wallet_view();
        self.trigger_balance_fetch(false);
    }

    fn open_watch_only(&mut self, path: &Path) {
        if self.node_mgr.is_duress_isolated() {
            self.node_mgr.exit_duress_isolation();
        }
        match xcr_sdk::watch_only::WatchOnlyDescriptor::load_watch_file(path) {
            Ok(sdk_desc) => {
                let desc = WatchOnlyDescriptor::from(sdk_desc);
                let payable = xcr_crypto::format_payable_address(&desc.account_address);
                let short_code = Some(desc.stealth_view_key.meta_address().short_code());
                let handle = desc.display_handle();
                self.active_wallet = None;
                self.wallet_generation = self.wallet_generation.saturating_add(1);
                self.watch_descriptor = Some((path.to_path_buf(), desc));
                self.address_book = AddressBookSession::new_ephemeral_duress();
                mutate_snapshot(&self.snapshot, |s| {
                    s.wallet_unlocked = true;
                    s.wallet_watch_only = true;
                    s.duress_active = false;
                    s.active_wallet_path = Some(path.to_path_buf());
                    s.public_balance_bits = 0;
                    s.shielded_balance_bits = 0;
                    s.pending_stealth_bits = 0;
                    s.vault_balance_bits = 0;
                    s.total_balance_bits = 0;
                    s.balance_sync = BalanceSyncState::Syncing;
                    s.receive_address = Some(payable);
                    s.shielded_address = None;
                    s.stealth_short_code = short_code;
                    s.handle_badge = handle;
                    s.contacts.clear();
                    s.activity.clear();
                    s.activity_count = 0;
                    s.security.wallet_kind = Some(WalletKind::WatchOnly);
                    s.security.watch_only = true;
                    s.security.duress_active = false;
                    set_banner(
                        s,
                        BannerLevel::Info,
                        "Watch-Only Wallet Opened",
                        "Cold treasury audit mode active (zero spending keys loaded).",
                    );
                });
                self.refresh_wallets_catalog(Some(path));
                self.trigger_balance_fetch(false);
            }
            Err(err) => mutate_snapshot(&self.snapshot, |s| {
                set_banner(
                    s,
                    BannerLevel::Error,
                    "Watch-Only Load Failed",
                    format!("Could not open watch-only descriptor: {err}"),
                );
            }),
        }
    }

    fn lock_wallet(&mut self) {
        if self.node_mgr.is_duress_isolated() {
            self.node_mgr.exit_duress_isolation();
        }
        self.wallet_generation = self.wallet_generation.saturating_add(1);
        self.active_wallet = None;
        self.watch_descriptor = None;
        self.address_book = AddressBookSession::new_ephemeral_duress();
        mutate_snapshot(&self.snapshot, |s| {
            s.wallet_unlocked = false;
            s.wallet_watch_only = false;
            s.duress_active = false;
            s.public_balance_bits = 0;
            s.shielded_balance_bits = 0;
            s.pending_stealth_bits = 0;
            s.vault_balance_bits = 0;
            s.total_balance_bits = 0;
            s.balance_sync = BalanceSyncState::Idle;
            s.recent_recovery_words = None;
            s.contacts.clear();
            s.selected_contact_id = None;
            s.activity.clear();
            s.activity_count = 0;
            s.lookalike_warning = None;
            set_banner(
                s,
                BannerLevel::Info,
                "Wallet Locked",
                "Keys wiped from memory. Background node & miner continue unaffected.",
            );
        });
    }

    fn create_wallet(
        &mut self,
        name: &str,
        handle: Option<&str>,
        passphrase: xcr_secrets::ZeroizingPassphrase,
    ) {
        let desired = handle
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let slug = slugify_wallet_name(name);
                (slug != "default").then_some(name)
            });

        let res = if desired.is_some() {
            xcr_console_wallet::create_profile_wallet(
                &self.layout,
                desired,
                passphrase.as_str(),
                false,
            )
        } else {
            xcr_console_wallet::create_wallet(&self.layout, passphrase.as_str(), false)
        };

        match res {
            Ok(new_wallet) => {
                let words: Vec<String> = new_wallet
                    .words
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
                let active_path = xcr_console_wallet::active_wallet_path(&self.layout);
                self.unlock_wallet(&active_path, passphrase);
                mutate_snapshot(&self.snapshot, |s| {
                    s.recent_recovery_words = Some(words);
                    set_banner(
                        s,
                        BannerLevel::Success,
                        "Wallet Created",
                        "Write down your 24 recovery words on paper; never copy them to the clipboard.",
                    );
                });
            }
            Err(err) => mutate_snapshot(&self.snapshot, |s| {
                set_banner(s, BannerLevel::Error, "Wallet Creation Failed", err);
            }),
        }
    }

    fn recover_wallet(
        &mut self,
        name: &str,
        recovery_words: xcr_secrets::ZeroizingPassphrase,
        passphrase: xcr_secrets::ZeroizingPassphrase,
    ) {
        let slug = slugify_wallet_name(name);
        if slug != "default" {
            let _ = xcr_console_wallet::switch_wallet_profile(&self.layout, &slug);
        }
        match xcr_console_wallet::restore_wallet(
            &self.layout,
            recovery_words.as_str(),
            passphrase.as_str(),
            false,
        ) {
            Ok(_) => {
                let active_path = xcr_console_wallet::active_wallet_path(&self.layout);
                self.unlock_wallet(&active_path, passphrase);
                mutate_snapshot(&self.snapshot, |s| {
                    set_banner(
                        s,
                        BannerLevel::Success,
                        "Wallet Restored",
                        "Recovered from 24-word phrase and sealed locally.",
                    );
                });
            }
            Err(err) => mutate_snapshot(&self.snapshot, |s| {
                set_banner(s, BannerLevel::Error, "Recovery Failed", err);
            }),
        }
    }

    fn import_watch_only(&mut self, name: &str, uri: &str) {
        let slug = slugify_wallet_name(name);
        match xcr_console_wallet::import_watch_only_profile(&self.layout, &slug, uri) {
            Ok(_) => {
                let watch_path = if slug == "default" {
                    self.layout.root.join("wallet.xcr.watch")
                } else {
                    self.layout
                        .wallets_dir()
                        .join(format!("{slug}.wallet.watch"))
                };
                self.open_watch_only(&watch_path);
            }
            Err(err) => mutate_snapshot(&self.snapshot, |s| {
                set_banner(s, BannerLevel::Error, "Watch-Only Import Failed", err);
            }),
        }
    }

    fn send_payment(
        &mut self,
        recipient: &str,
        amount_xcr: &str,
        memo: &str,
        allow_public: bool,
        confirm_lookalike_override: bool,
        passphrase: xcr_secrets::ZeroizingPassphrase,
    ) {
        if let Some(warn) = self.address_book.book.detect_lookalike(recipient)
            && !confirm_lookalike_override
        {
            let detail = format!(
                "Warning: target looks like saved contact '{}' ({}). {}",
                warn.matched_contact_name, warn.matched_address, warn.reason
            );
            mutate_snapshot(&self.snapshot, |s| {
                s.lookalike_warning = Some(warn);
                set_banner(
                    s,
                    BannerLevel::Warning,
                    "Possible Address-Poisoning Lookalike",
                    detail,
                );
            });
            return;
        }

        match xcr_console_wallet::send_payment_with_choice(
            &self.layout,
            &passphrase,
            recipient,
            amount_xcr,
            memo,
            allow_public,
        ) {
            Ok(msg) => {
                mutate_snapshot(&self.snapshot, |s| {
                    s.lookalike_warning = None;
                    set_banner(s, BannerLevel::Success, "Payment Sent", msg);
                });
                self.refresh_active_wallet_view();
                self.trigger_balance_fetch(false);
            }
            Err(err) => mutate_snapshot(&self.snapshot, |s| {
                set_banner(s, BannerLevel::Error, "Payment Failed", err);
            }),
        }
    }

    fn persist_address_book(&mut self) {
        let contacts = self.address_book.book.entries.clone();
        if let Some(ref w) = self.active_wallet
            && let Err(err) = self.address_book.save(w.master_seed.as_bytes())
        {
            mutate_snapshot(&self.snapshot, |s| {
                set_banner(s, BannerLevel::Error, "Address Book Save Error", err);
            });
            return;
        }
        mutate_snapshot(&self.snapshot, |s| {
            s.contacts = contacts;
        });
    }
}

// ============================================================================================== //
// Isolated Preview Worker (Zero Disk / Zero Network Side Effects)                                //
// ============================================================================================== //

fn run_preview_worker(snapshot: Arc<RwLock<DesktopSnapshot>>, rx: Receiver<DesktopCommand>) {
    let mut book = AddressBook {
        version: 1,
        entries: snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contacts
            .clone(),
    };

    while let Ok(cmd) = rx.recv() {
        match cmd {
            DesktopCommand::Shutdown => break,
            DesktopCommand::SetSection(section) => {
                mutate_snapshot(&snapshot, |s| s.section = section);
            }
            DesktopCommand::SetTheme(theme) => {
                mutate_snapshot(&snapshot, |s| s.theme = theme);
            }
            DesktopCommand::SetWalletTab(tab) => {
                mutate_snapshot(&snapshot, |s| s.wallet_tab = tab);
            }
            DesktopCommand::SetStatusSubTab(tab) => {
                mutate_snapshot(&snapshot, |s| s.status_sub_tab = tab);
            }
            DesktopCommand::DismissBanner => {
                mutate_snapshot(&snapshot, |s| s.banner = None);
            }
            DesktopCommand::DismissRecoveryWords => {
                mutate_snapshot(&snapshot, |s| s.recent_recovery_words = None);
            }
            DesktopCommand::SelectContact(id) => {
                mutate_snapshot(&snapshot, |s| s.selected_contact_id = id);
            }
            DesktopCommand::UpsertContact(entry) => {
                book.upsert(entry);
                let entries = book.entries.clone();
                mutate_snapshot(&snapshot, |s| s.contacts = entries);
            }
            DesktopCommand::DeleteContact(id) => {
                if book.delete(&id) {
                    let entries = book.entries.clone();
                    mutate_snapshot(&snapshot, |s| s.contacts = entries);
                }
            }
            DesktopCommand::MarkContactVerified {
                contact_id,
                address,
            } => {
                if book.mark_verified(&contact_id, &address) {
                    let entries = book.entries.clone();
                    mutate_snapshot(&snapshot, |s| s.contacts = entries);
                }
            }
            DesktopCommand::CheckSendRecipient { recipient } => {
                let warn = book.detect_lookalike(&recipient);
                mutate_snapshot(&snapshot, |s| s.lookalike_warning = warn);
            }
            DesktopCommand::SetNodeRunMode(mode) => {
                mutate_snapshot(&snapshot, |s| {
                    s.node_run_mode = mode;
                    s.node_running = mode.keeps_node_running();
                    s.mining_active_now = mode == NodeRunMode::MineAndValidate;
                });
            }
            DesktopCommand::ToggleMiningOnly => {
                mutate_snapshot(&snapshot, |s| {
                    let next = NodeManager::next_mode_for_mining_toggle(s.node_run_mode);
                    s.node_run_mode = next;
                    s.node_running = next.keeps_node_running();
                    s.mining_active_now = next == NodeRunMode::MineAndValidate;
                });
            }
            DesktopCommand::SetCpuPreset(preset) => {
                mutate_snapshot(&snapshot, |s| {
                    s.cpu_preset = preset;
                    s.miner_threads = preset.thread_count();
                });
            }
            DesktopCommand::SetMiningSchedule(sched) => {
                mutate_snapshot(&snapshot, |s| s.mining_schedule = sched);
            }
            DesktopCommand::SetAutoStageUpdates(enabled) => {
                mutate_snapshot(&snapshot, |s| s.auto_stage_updates = enabled);
            }
            DesktopCommand::SnoozeAppUpdateLater => {
                mutate_snapshot(&snapshot, |s| s.update_prompt_dismissed_today = true);
            }
            DesktopCommand::CheckForAppUpdate => {
                mutate_snapshot(&snapshot, |s| {
                    s.app_update_status = AppUpdateUiStatus::UpToDate;
                    set_banner(
                        s,
                        BannerLevel::Success,
                        "Credits Desktop Is Up to Date",
                        format!(
                            "Preview running {} (build {}).",
                            crate::APP_FULL_VERSION,
                            crate::APP_BUILD_NUMBER
                        ),
                    );
                });
            }
            _ => {}
        }
    }
}

fn merge_load_state<T: Clone>(
    res: Result<T, String>,
    prev: &LoadState<T>,
) -> LoadState<T> {
    match res {
        Ok(fresh) => LoadState::Ready(fresh),
        Err(message) => LoadState::Error {
            message,
            cached: prev.data().cloned(),
        },
    }
}

fn infer_profile_slug_from_path(layout: &Layout, path: &Path) -> Option<String> {
    let file_name = path.file_name()?.to_str()?;
    if path.parent() == Some(layout.root.as_path())
        && matches!(file_name, "wallet.xcr" | "wallet.xcr.watch")
    {
        return Some("default".to_owned());
    }
    if path.parent() == Some(layout.wallets_dir().as_path()) {
        let stem = file_name
            .strip_suffix(".wallet.watch")
            .or_else(|| file_name.strip_suffix(".wallet"))?;
        return Some(slugify_wallet_name(stem));
    }
    None
}

fn read_handle_sidecar_for_role(wallet_path: &Path, role: SlotRole) -> Option<String> {
    if role.is_decoy() {
        return None;
    }
    for suffix in ["claimed_handle", "pending_handle"] {
        let mut os = wallet_path.as_os_str().to_owned();
        os.push(format!(".{suffix}"));
        let sidecar = PathBuf::from(os);
        if let Ok(raw) = xcr_secrets::read_owner_only_file_capped(&sidecar, 256)
            && let Ok(text) = String::from_utf8(raw)
            && let Some(norm) = xcr_sdk::normalize_xcr_handle(text.trim())
        {
            let formatted = xcr_sdk::format_xcr_handle(&norm);
            return Some(if suffix == "pending_handle" {
                format!("{formatted} (pending)")
            } else {
                formatted
            });
        }
    }
    None
}

fn scheme_badge_for_service(svc: &WalletSessionService, role: SlotRole) -> String {
    if let Some(binding) = svc.load_account_binding_for_role(role) {
        format!(
            "{} · gen {}",
            xcr_console_wallet::format_signature_scheme(binding.active_scheme),
            binding.generation
        )
    } else {
        xcr_console_wallet::format_signature_scheme(SignatureScheme::HybridSchnorr25519MlDsa65)
            .to_owned()
    }
}

fn activity_row_from_entry(entry: &xcr_sdk::ActivityEntry) -> ActivityRow {
    let timestamp = if entry.timestamp_unix == 0 {
        "local".to_owned()
    } else {
        xcr_sdk::format_utc_minute(entry.timestamp_unix)
    };
    let clean_kind = sanitize_terminal_text(&entry.kind);
    let (direction, sign, privacy_badge) = match clean_kind.as_str() {
        "sent" | "voucher_out" => ("Sent", "-", "Account"),
        "received" | "voucher_in" => ("Received", "+", "Stealth ML-KEM"),
        "moved_to_new_wallet" => ("Moved out", "-", "Account"),
        "moved_from_old_wallet" => ("Moved in", "+", "Account"),
        "to_private_balance" => ("Shielded", "•", "Shielded PQ"),
        other if !other.is_empty() => (other, "•", "Account"),
        _ => ("Event", "•", "Account"),
    };
    let amt = format!("{sign}{}", format_xcr_bits_u128(entry.amount.bits()));
    let reference = sanitize_terminal_text(&entry.reference);
    let memo = sanitize_terminal_text(&entry.memo);
    ActivityRow {
        timestamp,
        direction: direction.to_owned(),
        amount_display: amt,
        counterparty: String::new(),
        memo,
        privacy_badge: privacy_badge.to_owned(),
        reference,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::state::{AppSection, ThemeMode};

    #[test]
    fn preview_controller_handles_navigation_contacts_and_miner_toggles_without_io() {
        let mut ctrl = DesktopController::new_preview();
        let initial = ctrl.snapshot();
        assert!(initial.preview_mode);
        assert_eq!(initial.section, AppSection::Wallet);
        assert_eq!(initial.node_run_mode, NodeRunMode::MineAndValidate);

        ctrl.send(DesktopCommand::SetSection(AppSection::LocalMesh))
            .expect("send section");
        ctrl.send(DesktopCommand::SetTheme(ThemeMode::Light))
            .expect("send theme");
        ctrl.send(DesktopCommand::ToggleMiningOnly)
            .expect("send toggle");

        // Wait briefly for the preview worker to apply queued commands.
        let mut updated = ctrl.snapshot();
        for _ in 0..40 {
            if updated.section == AppSection::LocalMesh
                && updated.theme == ThemeMode::Light
                && updated.node_run_mode == NodeRunMode::ValidateOnly
            {
                break;
            }
            thread::sleep(Duration::from_millis(10));
            updated = ctrl.snapshot();
        }

        assert_eq!(updated.section, AppSection::LocalMesh);
        assert_eq!(updated.theme, ThemeMode::Light);
        assert_eq!(updated.node_run_mode, NodeRunMode::ValidateOnly);
        assert!(updated.node_running);
        assert!(!updated.mining_active_now);

        ctrl.send(DesktopCommand::SetAutoStageUpdates(false))
            .expect("send auto-stage");
        ctrl.send(DesktopCommand::SnoozeAppUpdateLater)
            .expect("send snooze");
        ctrl.send(DesktopCommand::CheckForAppUpdate)
            .expect("send update check");

        let mut upd2 = ctrl.snapshot();
        for _ in 0..40 {
            if !upd2.auto_stage_updates
                && upd2.update_prompt_dismissed_today
                && upd2.banner.is_some()
            {
                break;
            }
            thread::sleep(Duration::from_millis(10));
            upd2 = ctrl.snapshot();
        }
        assert!(!upd2.auto_stage_updates);
        assert!(upd2.update_prompt_dismissed_today);
        assert_eq!(upd2.app_update_status, AppUpdateUiStatus::UpToDate);

        ctrl.shutdown();
    }
}
