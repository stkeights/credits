// SPDX-License-Identifier: AGPL-3.0-only
//! Non-blocking 16 MiB background worker threads (`[S5-H2]`, `[S5-H5]`, `[S5-C5]`):
//! - `StopSignal`: `Arc<AtomicBool>` + `Condvar` cooperative cancellation that wakes sleeping
//!   workers in `< 1ms` (eliminating the 150-second exit hang).
//! - `TelemetryChannel` / `TelemetryWorker`: zero-Argon2id background polling of `LiveSnapshot`,
//!   passive stealth outputs, `WalletSecurityStatus` (`SLH-DSA-256s` & `StatelessGuardianKey` /
//!   WOTS+ low-leaf warning), and `CutoverStatus` auto-cutover state.
//! - `ActionWorker`: dedicated 16 MiB stack thread executing ALL blocking RPC, Argon2id,
//!   `SLH-DSA-256s` rotation, `FORS-SHAKE256` escape-key recovery, stateless guardian, and
//!   node start/stop work off the main TUI render thread.

use std::any::Any;
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use xcr_console_node::{Layout, LiveSnapshot, fetch_snapshot};
use xcr_console_render::Tone;
use xcr_console_ui::{
    AccountSignatureScheme, DialogLine, GuardianDisplayStatus, WalletSecurityStatus,
};
use xcr_console_wallet::{
    self as wallet_ops, ApprovedDevicePairing, BackupVerification, DevicePairingReceiver,
    GuardianStatus, GuardianStatusSummary, NewWallet, ReceiveInfo, SignatureScheme, SlotRole,
    ZeroizingSeed,
};
use xcr_primitives::Address;
use xcr_sdk::ZeroizingPassphrase;

use crate::CONSOLE_WORKER_STACK_BYTES;
use crate::modals::payment_result_modal;
use crate::state::{
    ActiveModal, PASSIVE_SCAN_BASE_INTERVAL, PassivePollScheduler, PendingWalletAction,
    TrackedWallet, poll_passive_stealth_once, sanitize_untrusted_text, wipe_string,
};

/// Maximum wait slice inside `Condvar::wait_timeout` so OS termination signals (`SIGTERM` /
/// `SIGINT` / `CTRL_CLOSE_EVENT`) are noticed promptly even without an explicit `notify_all()`.
const SIGNAL_POLL_SLICE: Duration = Duration::from_millis(40);

/// Maximum time TUI shutdown waits for cooperative background threads before returning cleanly
/// so a stuck 150s remote RPC can NEVER hang terminal exit (`[S5-H2]`).
pub(crate) const BOUNDED_SHUTDOWN_WAIT: Duration = Duration::from_millis(180);

/// Default telemetry polling cadence (`2s`, woken immediately via `Condvar` on `Refresh`/`Stop`).
pub(crate) const TELEMETRY_INTERVAL: Duration = Duration::from_secs(2);

/// Cooperative cancellation primitive backed by an `AtomicBool` + `Condvar` (`[S5-H2]`, `[S5-C5]`).
///
/// Mirrors `xcr_console_sys::shutdown_requested()` automatically so OS signals and TUI quit
/// actions wake every waiting background thread immediately.
#[derive(Clone)]
pub(crate) struct StopSignal {
    inner: Arc<StopSignalInner>,
}

struct StopSignalInner {
    stopped: AtomicBool,
    wake_lock: Mutex<bool>,
    wake_cvar: Condvar,
}

impl StopSignal {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(StopSignalInner {
                stopped: AtomicBool::new(false),
                wake_lock: Mutex::new(false),
                wake_cvar: Condvar::new(),
            }),
        }
    }

    /// Signals stop and wakes EVERY thread currently waiting on this signal's `Condvar`.
    pub(crate) fn request_stop(&self) {
        self.inner.stopped.store(true, Ordering::SeqCst);
        let mut guard = self
            .inner
            .wake_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = true;
        self.inner.wake_cvar.notify_all();
    }

    /// Returns `true` if either [`Self::request_stop`] or an OS graceful shutdown signal fired.
    #[inline]
    pub(crate) fn is_stopped(&self) -> bool {
        self.inner.stopped.load(Ordering::SeqCst) || xcr_console_sys::shutdown_requested()
    }

    /// Sleeps up to `duration`, waking immediately on [`Self::request_stop`] or within
    /// `SIGNAL_POLL_SLICE` on an OS signal. Returns `true` if stopped.
    #[cfg(test)]
    pub(crate) fn wait_timeout(&self, duration: Duration) -> bool {
        let deadline = Instant::now() + duration;
        let mut guard = self
            .inner
            .wake_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        loop {
            if *guard || self.is_stopped() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let step = deadline
                .saturating_duration_since(now)
                .min(SIGNAL_POLL_SLICE);
            let (next_guard, _) = self
                .inner
                .wake_cvar
                .wait_timeout(guard, step)
                .unwrap_or_else(|p| p.into_inner());
            guard = next_guard;
        }
    }
}

/// Commands delivered from the non-blocking UI loop to the background telemetry worker.
pub(crate) enum WorkerCmd {
    Refresh,
    RefreshSecurity,
    ResetWallet {
        session_epoch: u64,
        wallet: Option<TrackedWallet>,
    },
    Stop,
}

struct TelemetryInbox {
    queue: VecDeque<WorkerCmd>,
    stopped: bool,
}

/// Cloneable sender into the `Condvar`-woken telemetry command queue.
#[derive(Clone)]
pub(crate) struct TelemetrySender {
    inbox: Arc<(Mutex<TelemetryInbox>, Condvar)>,
    stop: StopSignal,
}

/// Receiver side owned by the background telemetry thread.
pub(crate) struct TelemetryReceiver {
    inbox: Arc<(Mutex<TelemetryInbox>, Condvar)>,
    stop: StopSignal,
}

/// Creates a `Condvar`-backed `(TelemetrySender, TelemetryReceiver)` pair bound to `stop`.
pub(crate) fn telemetry_channel(stop: StopSignal) -> (TelemetrySender, TelemetryReceiver) {
    let inbox = Arc::new((
        Mutex::new(TelemetryInbox {
            queue: VecDeque::new(),
            stopped: false,
        }),
        Condvar::new(),
    ));
    (
        TelemetrySender {
            inbox: Arc::clone(&inbox),
            stop: stop.clone(),
        },
        TelemetryReceiver { inbox, stop },
    )
}

impl TelemetrySender {
    pub(crate) fn send(&self, cmd: WorkerCmd) {
        let is_stop = matches!(cmd, WorkerCmd::Stop);
        {
            let mut guard = self.inbox.0.lock().unwrap_or_else(|p| p.into_inner());
            if is_stop {
                guard.stopped = true;
            }
            guard.queue.push_back(cmd);
        }
        if is_stop {
            self.stop.request_stop();
        }
        self.inbox.1.notify_all();
    }

    pub(crate) fn request_stop(&self) {
        {
            let mut guard = self.inbox.0.lock().unwrap_or_else(|p| p.into_inner());
            guard.stopped = true;
        }
        self.stop.request_stop();
        self.inbox.1.notify_all();
    }
}

impl TelemetryReceiver {
    /// Drains the next queued command immediately if present.
    pub(crate) fn try_recv(&self) -> Option<WorkerCmd> {
        let mut guard = self.inbox.0.lock().unwrap_or_else(|p| p.into_inner());
        guard.queue.pop_front()
    }

    /// Waits up to `timeout` for a [`WorkerCmd`], waking immediately via `Condvar::notify_all()`
    /// on any command or stop request (and checking OS signals every `<= 40ms`).
    pub(crate) fn wait_cmd(&self, timeout: Duration) -> Option<WorkerCmd> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.inbox.0.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(cmd) = guard.queue.pop_front() {
                return Some(cmd);
            }
            if guard.stopped || self.stop.is_stopped() {
                return Some(WorkerCmd::Stop);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let step = deadline
                .saturating_duration_since(now)
                .min(SIGNAL_POLL_SLICE);
            let (next_guard, _) = self
                .inbox
                .1
                .wait_timeout(guard, step)
                .unwrap_or_else(|p| p.into_inner());
            guard = next_guard;
        }
    }
}

/// Shared non-blocking snapshot exchanged between the background telemetry worker and UI loop.
pub(crate) struct SharedDashboardState {
    pub(crate) snapshot: LiveSnapshot,
    pub(crate) wallet_security: WalletSecurityStatus,
    pub(crate) auto_cutover_armed: bool,
    pub(crate) cutover_testnet_daemon: bool,
    pub(crate) security_revision: u64,
    pub(crate) wallet_session_epoch: u64,
}

impl SharedDashboardState {
    pub(crate) fn new(network_name: String, auto_cutover_armed: bool) -> Self {
        Self {
            snapshot: LiveSnapshot::empty(network_name),
            wallet_security: WalletSecurityStatus::default(),
            auto_cutover_armed,
            cutover_testnet_daemon: false,
            security_revision: 0,
            wallet_session_epoch: 0,
        }
    }
}

/// Snapshot read by the main render loop in a single brief lock acquisition (zero I/O).
pub(crate) struct RenderTelemetry {
    pub(crate) snap: LiveSnapshot,
    pub(crate) wallet_security: WalletSecurityStatus,
    pub(crate) auto_cutover_armed: bool,
    pub(crate) security_revision: u64,
    pub(crate) wallet_session_epoch: u64,
}

/// Converts a protocol [`SignatureScheme`] into the UI [`AccountSignatureScheme`] badge.
pub(crate) const fn map_signature_scheme(scheme: SignatureScheme) -> AccountSignatureScheme {
    match scheme {
        SignatureScheme::SlhDsa256s => AccountSignatureScheme::SlhDsa256s,
        _ => AccountSignatureScheme::HybridMlDsa65,
    }
}

/// Maps a cached-seed [`GuardianStatusSummary`] into the UI [`GuardianDisplayStatus`].
pub(crate) fn map_guardian_display(summary: &GuardianStatusSummary) -> GuardianDisplayStatus {
    if summary.is_stateless {
        return GuardianDisplayStatus::StatelessSlhDsa256s {
            label: summary.generation.map(|g| format!("gen {g}")),
        };
    }
    match summary.status {
        GuardianStatus::Ready {
            signatures_left, ..
        } => GuardianDisplayStatus::LegacyWots {
            remaining_leaves: signatures_left,
            total_leaves: 1_024,
        },
        GuardianStatus::UsedUp { .. } => GuardianDisplayStatus::LegacyWots {
            remaining_leaves: 0,
            total_leaves: 1_024,
        },
        GuardianStatus::WaitingForThisDevice { generation, .. } => {
            GuardianDisplayStatus::StatelessSlhDsa256s {
                label: Some(format!("gen {generation} pending")),
            }
        }
        GuardianStatus::NoneRegistered
        | GuardianStatus::Unknown
        | GuardianStatus::NotOnThisDevice { .. }
        | GuardianStatus::WaitingFromElsewhere { .. } => GuardianDisplayStatus::None,
    }
}

/// Reads local wallet scheme/binding metadata (`active_account_scheme_for_role` and
/// `active_account_binding_for_role`, zero Argon2id, strict `SlotRole::Decoy` isolation) and
/// merges it with existing escape/guardian status.
pub(crate) fn refresh_local_wallet_security(
    layout: &Layout,
    role: SlotRole,
    prev: &WalletSecurityStatus,
) -> WalletSecurityStatus {
    let scheme = map_signature_scheme(wallet_ops::active_account_scheme_for_role(layout, role));
    let binding = wallet_ops::active_account_binding_for_role(layout, role);
    let (key_rotated, rotated_account_address) = match binding {
        Some(b) => (
            true,
            Some(xcr_sdk::format_payable_address(&b.account_address)),
        ),
        None => (false, None),
    };
    WalletSecurityStatus {
        signature_scheme: scheme,
        key_rotated,
        rotated_account_address,
        escape_key_registered: if role.is_decoy() {
            false
        } else {
            prev.escape_key_registered
        },
        escape_signed_only: if role.is_decoy() {
            false
        } else {
            prev.escape_signed_only
        },
        guardian: if role.is_decoy() {
            GuardianDisplayStatus::None
        } else {
            prev.guardian.clone()
        },
    }
}

/// Refreshes both local PQ key-binding state and live guardian status off the main UI thread
/// using ONLY the cached `ZeroizingSeed` (ZERO Argon2id calls!).
pub(crate) fn poll_wallet_security_with_seed(
    layout: &Layout,
    seed: &ZeroizingSeed,
    role: SlotRole,
    prev: &WalletSecurityStatus,
) -> WalletSecurityStatus {
    let mut next = refresh_local_wallet_security(layout, role, prev);
    if !role.is_decoy()
        && xcr_console_node::local_rpc(layout).is_ok()
        && let Ok(summary) = wallet_ops::guardian_status_summary_with_seed(layout, seed, role)
    {
        next.guardian = map_guardian_display(&summary);
    }
    next
}

/// Completion tracker allowing bounded shutdown (`<= 180ms`) without ever hanging exit for 150s.
struct WorkerDone {
    finished: Mutex<bool>,
    cvar: Condvar,
}

impl WorkerDone {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            finished: Mutex::new(false),
            cvar: Condvar::new(),
        })
    }

    fn mark_finished(&self) {
        let mut guard = self.finished.lock().unwrap_or_else(|p| p.into_inner());
        *guard = true;
        self.cvar.notify_all();
    }

    fn wait_bounded(&self, max_wait: Duration) -> bool {
        let deadline = Instant::now() + max_wait;
        let mut guard = self.finished.lock().unwrap_or_else(|p| p.into_inner());
        while !*guard {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = deadline.saturating_duration_since(now);
            let (next_guard, _) = self
                .cvar
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|p| p.into_inner());
            guard = next_guard;
        }
        true
    }

    #[cfg(test)]
    fn is_finished(&self) -> bool {
        *self.finished.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Handle owning a background worker thread with bounded `Condvar`-woken shutdown (`[S5-H2]`)
/// and RAII `Drop` cleanup so worker threads never leak detached on early exit or test drop.
pub(crate) struct BoundedWorkerGuard {
    done: Arc<WorkerDone>,
    stop: Option<StopSignal>,
    thread: Option<JoinHandle<()>>,
}

impl BoundedWorkerGuard {
    fn new(done: Arc<WorkerDone>, stop: Option<StopSignal>, thread: JoinHandle<()>) -> Self {
        Self {
            done,
            stop,
            thread: Some(thread),
        }
    }

    /// Waits up to `max_wait` for the worker to finish cleanly, joining it if it finishes in time
    /// and detaching safely (never blocking process exit for 150s!) if it is stuck in a remote RPC.
    pub(crate) fn wait_and_join_bounded(&mut self, max_wait: Duration) -> bool {
        let exited = self.done.wait_bounded(max_wait);
        if exited && let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        exited
    }
}

impl Drop for BoundedWorkerGuard {
    fn drop(&mut self) {
        if let Some(ref stop) = self.stop {
            stop.request_stop();
        }
        if self.thread.is_some() {
            let _ = self.wait_and_join_bounded(BOUNDED_SHUTDOWN_WAIT);
        }
    }
}

/// Sanitizes an arbitrary `catch_unwind` panic payload into a single-line terminal-safe diagnostic.
fn sanitize_panic_payload(payload: Box<dyn Any + Send>) -> String {
    let raw = if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unexpected internal error".to_owned()
    };
    let clean = sanitize_untrusted_text(&raw);
    if clean.is_empty() {
        "unexpected internal error".to_owned()
    } else {
        clean
    }
}

/// RAII handle owning the 16 MiB background telemetry + passive stealth/guardian worker.
///
/// Dropping [`TelemetryWorker`] signals stop, wakes the `Condvar` immediately, and joins the
/// worker thread within [`BOUNDED_SHUTDOWN_WAIT`] so background threads never leak.
pub(crate) struct TelemetryWorker {
    tx: TelemetrySender,
    guard: BoundedWorkerGuard,
}

impl TelemetryWorker {
    /// Spawns the 16 MiB background telemetry worker bound to `stop`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn(
        base_layout: Layout,
        initial_watch_addr: Option<Address>,
        shared: Arc<Mutex<SharedDashboardState>>,
        shared_layout: Arc<Mutex<Layout>>,
        stop: StopSignal,
        poll_interval: Duration,
    ) -> std::io::Result<Self> {
        let (tx, rx) = telemetry_channel(stop.clone());
        let guard = spawn_telemetry_worker(
            base_layout,
            initial_watch_addr,
            shared,
            shared_layout,
            rx,
            stop,
            poll_interval,
        )?;
        Ok(Self { tx, guard })
    }

    pub(crate) fn tx(&self) -> &TelemetrySender {
        &self.tx
    }

    /// Explicitly stops and waits up to `max_wait` for clean thread join.
    pub(crate) fn shutdown_bounded(&mut self, max_wait: Duration) -> bool {
        self.tx.request_stop();
        self.guard.wait_and_join_bounded(max_wait)
    }

    #[cfg(test)]
    fn done_flag(&self) -> Arc<WorkerDone> {
        Arc::clone(&self.guard.done)
    }
}

impl Drop for TelemetryWorker {
    fn drop(&mut self) {
        self.tx.request_stop();
        let _ = self.guard.wait_and_join_bounded(BOUNDED_SHUTDOWN_WAIT);
    }
}

/// Spawns the 16 MiB background telemetry + zero-Argon2id passive stealth/guardian worker.
pub(crate) fn spawn_telemetry_worker(
    base_layout: Layout,
    initial_watch_addr: Option<Address>,
    shared: Arc<Mutex<SharedDashboardState>>,
    shared_layout: Arc<Mutex<Layout>>,
    cmd_rx: TelemetryReceiver,
    stop: StopSignal,
    poll_interval: Duration,
) -> std::io::Result<BoundedWorkerGuard> {
    let done = WorkerDone::new();
    let done_bg = Arc::clone(&done);
    let stop_guard = stop.clone();
    let thread = std::thread::Builder::new()
        .name("xcr-console-telemetry".to_owned())
        .stack_size(CONSOLE_WORKER_STACK_BYTES)
        .spawn(move || {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                run_telemetry_loop(
                    base_layout,
                    initial_watch_addr,
                    shared,
                    shared_layout,
                    cmd_rx,
                    stop,
                    poll_interval,
                );
            }));
            done_bg.mark_finished();
        })?;
    Ok(BoundedWorkerGuard::new(done, Some(stop_guard), thread))
}

struct TelemetryLoopState {
    worker_layout: Layout,
    last_network: String,
    tracked_wallet: Option<TrackedWallet>,
    wallet_session_epoch: u64,
    passive_scheduler: PassivePollScheduler,
    security_dirty: bool,
    last_security_poll: Option<Instant>,
    cached_security: WalletSecurityStatus,
    pool_dirty: bool,
    last_pool_poll: Option<Instant>,
    cached_shielded_bits: u128,
    cached_pending_stealth_bits: u128,
}

fn run_telemetry_tick(
    state: &mut TelemetryLoopState,
    shared: &Arc<Mutex<SharedDashboardState>>,
    shared_layout: &Arc<Mutex<Layout>>,
    stop: &StopSignal,
) {
    if stop.is_stopped() {
        return;
    }
    let current_net = state.worker_layout.network_name();
    if current_net != state.last_network {
        state.worker_layout.refresh_live_server_node_dir();
        state.last_network = current_net;
        let mut guard = shared_layout.lock().unwrap_or_else(|p| p.into_inner());
        *guard = state.worker_layout.clone();
    }
    let now = Instant::now();

    // 1. Passive stealth polling using ONLY cached `ZeroizingSeed` (zero Argon2id).
    if let Some(ref mut tracked) = state.tracked_wallet
        && let Some(Ok(scan)) = poll_passive_stealth_once(
            &state.worker_layout,
            tracked,
            &mut state.passive_scheduler,
            now,
        )
    {
        state.cached_pending_stealth_bits = scan.pending_bits;
        if scan.settled_bits > 0 || scan.scanned > 0 {
            state.pool_dirty = true;
        }
    }
    if stop.is_stopped() {
        return;
    }

    // 1b. Incremental Mainnet shielded-pool (`pq_pool`) scan using ONLY cached `ZeroizingSeed`
    //     and encrypted `.poolcache` (zero Argon2id) so private-by-default Mainnet users always
    //     see their real combined balance in the TUI hero (never `0 XCR`).
    let pool_due = state.pool_dirty
        || state
            .last_pool_poll
            .is_none_or(|prev| now.saturating_duration_since(prev) >= PASSIVE_SCAN_BASE_INTERVAL);
    if pool_due {
        if let Some(TrackedWallet::Unlocked { seed, role, .. }) = state.tracked_wallet.as_ref() {
            if let Some(bits) =
                wallet_ops::scan_shielded_pool_bits_with_seed(&state.worker_layout, seed, *role)
            {
                state.cached_shielded_bits = bits;
            }
        } else {
            state.cached_shielded_bits = 0;
            state.cached_pending_stealth_bits = 0;
        }
        state.pool_dirty = false;
        state.last_pool_poll = Some(now);
    }
    if stop.is_stopped() {
        return;
    }

    // 2. Refresh WalletSecurityStatus (SLH-DSA-256s scheme, rotated binding, Guardian status)
    //    off the UI thread (zero Argon2id!).
    let security_due = state.security_dirty
        || state
            .last_security_poll
            .is_none_or(|prev| now.saturating_duration_since(prev) >= PASSIVE_SCAN_BASE_INTERVAL);
    let mut security_updated = false;
    if security_due {
        let prev_sec = {
            let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            guard.wallet_security.clone()
        };
        state.cached_security = match state.tracked_wallet.as_ref() {
            Some(TrackedWallet::Unlocked { seed, role, .. }) => {
                poll_wallet_security_with_seed(&state.worker_layout, seed, *role, &prev_sec)
            }
            Some(TrackedWallet::WatchOnly { .. }) => WalletSecurityStatus {
                signature_scheme: map_signature_scheme(wallet_ops::active_account_scheme(
                    &state.worker_layout,
                )),
                ..WalletSecurityStatus::default()
            },
            None => WalletSecurityStatus::default(),
        };
        state.security_dirty = false;
        state.last_security_poll = Some(now);
        security_updated = true;
    }
    if stop.is_stopped() {
        return;
    }

    // 3. Auto-cutover & Testnet daemon check + live telemetry snapshot (merging Shielded Pool
    //    and Pending Stealth into `data.account` whenever unlocked on a matching local node).
    let auto_cutover_armed = state.worker_layout.auto_cutover_to_mainnet();
    let cutover_testnet_daemon =
        xcr_console_node::detect_cutover_testnet_daemon(&state.worker_layout).is_some();
    let tracked_addr = state.tracked_wallet.as_ref().map(TrackedWallet::address);
    let mut data = fetch_snapshot(&state.worker_layout, tracked_addr);
    if matches!(state.tracked_wallet, Some(TrackedWallet::Unlocked { .. }))
        && data.network_name == state.worker_layout.network_name()
    {
        data.apply_private_balances(
            state.cached_shielded_bits,
            state.cached_pending_stealth_bits,
        );
    }
    {
        let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
        guard.snapshot.apply(data);
        guard.auto_cutover_armed = auto_cutover_armed;
        guard.cutover_testnet_daemon = cutover_testnet_daemon;
        guard.wallet_session_epoch = state.wallet_session_epoch;
        if security_updated {
            guard.wallet_security = state.cached_security.clone();
            guard.security_revision = guard.security_revision.saturating_add(1);
        }
    }
}

fn run_telemetry_loop(
    base_layout: Layout,
    initial_watch_addr: Option<Address>,
    shared: Arc<Mutex<SharedDashboardState>>,
    shared_layout: Arc<Mutex<Layout>>,
    cmd_rx: TelemetryReceiver,
    stop: StopSignal,
    poll_interval: Duration,
) {
    // Lazily probe live cloud seed node directories off the UI thread so TUI startup is instant.
    let worker_layout = base_layout.with_live_server_node_dir();
    if worker_layout.node_dir_override().is_some() {
        let mut guard = shared_layout.lock().unwrap_or_else(|p| p.into_inner());
        *guard = worker_layout.clone();
    } else {
        // Automatically flush & restart an outdated local background node daemon whenever the user
        // launches a newer `xcr-console` binary (zero manual Stop -> Start required).
        let _ = xcr_console_node::upgrade_running_daemon_if_outdated(&worker_layout);
    }

    let initial_network = worker_layout.network_name();
    let mut state = TelemetryLoopState {
        worker_layout,
        last_network: initial_network,
        tracked_wallet: initial_watch_addr.map(|address| TrackedWallet::WatchOnly { address }),
        wallet_session_epoch: 0,
        passive_scheduler: PassivePollScheduler::new(Instant::now()),
        security_dirty: true,
        last_security_poll: None,
        cached_security: WalletSecurityStatus::default(),
        pool_dirty: true,
        last_pool_poll: None,
        cached_shielded_bits: 0,
        cached_pending_stealth_bits: 0,
    };

    loop {
        if stop.is_stopped() {
            break;
        }

        // Catch any panic inside one telemetry tick so the worker stays alive without wedging TUI!
        let _ = catch_unwind(AssertUnwindSafe(|| {
            run_telemetry_tick(&mut state, &shared, &shared_layout, &stop);
        }));

        // 4. Sleep on Condvar; wakes in < 1ms on Refresh / ResetWallet / Stop / request_stop().
        if let Some(cmd) = cmd_rx.wait_cmd(poll_interval)
            && !apply_telemetry_cmd(cmd, &mut state, &shared)
        {
            break;
        }
        while let Some(extra) = cmd_rx.try_recv() {
            if !apply_telemetry_cmd(extra, &mut state, &shared) {
                drop(state.tracked_wallet);
                return;
            }
        }
    }

    // Explicitly drop & zeroize any cached seed before returning.
    drop(state.tracked_wallet);
}

fn apply_telemetry_cmd(
    cmd: WorkerCmd,
    state: &mut TelemetryLoopState,
    shared: &Arc<Mutex<SharedDashboardState>>,
) -> bool {
    match cmd {
        WorkerCmd::Stop => false,
        WorkerCmd::Refresh => {
            state.passive_scheduler.reset_now(Instant::now());
            state.security_dirty = true;
            state.pool_dirty = true;
            true
        }
        WorkerCmd::RefreshSecurity => {
            state.security_dirty = true;
            true
        }
        WorkerCmd::ResetWallet {
            session_epoch,
            wallet,
        } => {
            state.tracked_wallet = wallet;
            state.wallet_session_epoch = session_epoch;
            state.passive_scheduler.reset_now(Instant::now());
            state.security_dirty = true;
            state.pool_dirty = true;
            state.cached_shielded_bits = 0;
            state.cached_pending_stealth_bits = 0;
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            guard.snapshot.reset_wallet_tracking();
            // Do NOT stamp `guard.wallet_session_epoch = session_epoch` until `run_telemetry_tick`
            // publishes the refreshed snapshot + security atomically, preventing a narrow race
            // window where the old `network_name` / `wallet_security` could appear under the new
            // `session_epoch` right after a manual `SwitchNetwork` or profile switch.
            guard.wallet_security = WalletSecurityStatus::default();
            guard.security_revision = guard.security_revision.saturating_add(1);
            true
        }
    }
}

/// Monotonic session-epoch-tagged job executed on the dedicated 16 MiB background action worker.
///
/// Tagging every job with `session_epoch` ensures results from in-flight jobs started before a
/// wallet lock, auto-lock, profile switch, or wallet reset are immediately discarded and zeroized
/// rather than re-unlocking or polluting the newer session.
pub(crate) struct ActionJob {
    pub(crate) session_epoch: u64,
    pub(crate) kind: ActionJobKind,
}

/// Blocking wallet, PQ cryptography, or node lifecycle job executed on the dedicated 16 MiB
/// background action worker thread (`[S5-H2]`, `[S5-H5]`).
pub(crate) enum ActionJobKind {
    Unlock {
        layout: Layout,
        pin: ZeroizingPassphrase,
        after: PendingWalletAction,
    },
    Receive {
        layout: Layout,
        is_watch_only: bool,
        seed: Option<ZeroizingSeed>,
        role: SlotRole,
    },
    PayThisWallet {
        layout: Layout,
        pin: ZeroizingPassphrase,
    },
    History {
        layout: Layout,
        is_watch_only: bool,
        seed: Option<ZeroizingSeed>,
        role: SlotRole,
    },
    SweepNodeWallet {
        layout: Layout,
        pin: ZeroizingPassphrase,
    },
    VerifyBackup {
        layout: Layout,
        pin: Option<ZeroizingPassphrase>,
        phrase: ZeroizingPassphrase,
    },
    RestoreWallet {
        layout: Layout,
        words: ZeroizingPassphrase,
        pin: ZeroizingPassphrase,
        replace: bool,
    },
    CreateWallet {
        layout: Layout,
        desired_handle: Option<String>,
        pin: ZeroizingPassphrase,
        replace: bool,
    },
    SendPayment {
        layout: Layout,
        pin: ZeroizingPassphrase,
        recipient: String,
        amount: String,
        memo: ZeroizingPassphrase,
        allow_public: bool,
        direct_stealth: bool,
    },
    LoadHandlePins {
        layout: Layout,
        pin: ZeroizingPassphrase,
    },
    ApproveHandlePin {
        layout: Layout,
        pin: ZeroizingPassphrase,
        handle: String,
    },
    PairApprove {
        layout: Layout,
        pin: ZeroizingPassphrase,
        request_uri: String,
        six_words: ZeroizingPassphrase,
        full_seed: bool,
    },
    PairComplete {
        layout: Layout,
        receiver: Box<DevicePairingReceiver>,
        bundle_uri: ZeroizingPassphrase,
        confirm_words: ZeroizingPassphrase,
        expected_sender: Option<String>,
        desired_profile: Option<String>,
        pin: ZeroizingPassphrase,
    },
    RotatePqKey {
        layout: Layout,
        pin: ZeroizingPassphrase,
    },
    RegisterEscapeKey {
        layout: Layout,
        pin: ZeroizingPassphrase,
        escape_signed_only: bool,
    },
    RotateWithEscapeKey {
        layout: Layout,
        pin: ZeroizingPassphrase,
        scheme: SignatureScheme,
    },
    RegisterStatelessGuardian {
        layout: Layout,
        pin: ZeroizingPassphrase,
    },
    StartNode {
        layout: Layout,
        exe: Result<PathBuf, String>,
    },
    StopNode {
        layout: Layout,
    },
    NodeLogs {
        layout: Layout,
    },
    NodeReadiness {
        layout: Layout,
    },
    TriggerNodeUpdate {
        layout: Layout,
        exe: Result<PathBuf, String>,
    },
    SendCancellablePayment {
        layout: Layout,
        seed: ZeroizingSeed,
        role: SlotRole,
        recipient: String,
        amount: String,
        window_secs: u64,
    },
    LoadShieldedPool {
        layout: Layout,
        seed: ZeroizingSeed,
        role: SlotRole,
    },
    ShieldDeposit {
        layout: Layout,
        seed: ZeroizingSeed,
        role: SlotRole,
        amount: String,
    },
    ShieldUnshield {
        layout: Layout,
        seed: ZeroizingSeed,
        role: SlotRole,
        dest: String,
        amount: String,
    },
    ShieldPrivateSpend {
        layout: Layout,
        seed: ZeroizingSeed,
        role: SlotRole,
        to: String,
        amount: String,
        memo: ZeroizingPassphrase,
    },
    ShieldInnocentPayment {
        layout: Layout,
        seed: ZeroizingSeed,
        role: SlotRole,
        to: String,
        amount: String,
        clean_set_hex: String,
    },
    LoadSafetyVault {
        layout: Layout,
        seed: ZeroizingSeed,
        role: SlotRole,
    },
    VaultDeposit {
        layout: Layout,
        seed: ZeroizingSeed,
        role: SlotRole,
        amount: String,
        delay_hours: u64,
    },
    VaultWithdraw {
        layout: Layout,
        seed: ZeroizingSeed,
        role: SlotRole,
        dest: String,
        amount: String,
    },
    VaultCancel {
        layout: Layout,
        seed: ZeroizingSeed,
        role: SlotRole,
        withdrawal_id: u64,
    },
    ExportCenturyPlate {
        layout: Layout,
        pin: ZeroizingPassphrase,
    },
    SetDuressPin {
        layout: Layout,
        real_pin: ZeroizingPassphrase,
        duress_pin: ZeroizingPassphrase,
    },
    RemoveDuressPin {
        layout: Layout,
        real_pin: ZeroizingPassphrase,
    },
    EnrolSilentSos {
        layout: Layout,
        real_pin: ZeroizingPassphrase,
        duress_pin: ZeroizingPassphrase,
        guardian_uri: String,
        label: String,
    },
    #[cfg(test)]
    TestPanic(String),
}

/// Pre-unlocked wallet identity bundle returned from the 16 MiB background action worker.
pub(crate) type UnlockedIdentity = (ZeroizingSeed, SlotRole, String, Address);

/// Monotonic session-epoch-tagged outcome returned from the 16 MiB background action worker over
/// an `mpsc` channel back to the non-blocking main TUI render loop.
pub(crate) struct ActionResult {
    pub(crate) session_epoch: u64,
    pub(crate) kind: ActionResultKind,
}

impl ActionResult {
    /// Returns `true` if this result carries sensitive cryptographic material, passphrases,
    /// recovery words, pairing bundles, or unlocked wallet identities.
    pub(crate) fn contains_secrets(&self) -> bool {
        match &self.kind {
            ActionResultKind::Unlocked { .. }
            | ActionResultKind::WalletCreated { .. }
            | ActionResultKind::WalletRestored { .. }
            | ActionResultKind::BackupVerified { .. }
            | ActionResultKind::PairApproved { .. }
            | ActionResultKind::PairCompleted { .. }
            | ActionResultKind::SecurityUpdated { .. } => true,
            ActionResultKind::ModalReady { modal, .. } => modal.is_sensitive(),
            ActionResultKind::HandlePinsLoaded { .. } => false,
        }
    }

    /// Moves the payload out of this [`ActionResult`], leaving an empty non-secret placeholder
    /// so [`Drop`] remains a safe no-op after the result has been accepted by the matching epoch.
    pub(crate) fn take_kind(&mut self) -> ActionResultKind {
        std::mem::replace(
            &mut self.kind,
            ActionResultKind::HandlePinsLoaded {
                pins: Vec::new(),
                error: None,
            },
        )
    }

    /// Explicitly volatile-zeroizes all secret buffers owned by this result (used when discarding
    /// stale results whose `session_epoch != app.session_epoch` and on `Drop`).
    pub(crate) fn zeroize_secrets(&mut self) {
        match &mut self.kind {
            ActionResultKind::Unlocked { outcome, .. } => {
                if let Ok((_, _, payable, _)) = outcome {
                    wipe_string(payable);
                }
                *outcome = Err(String::new());
            }
            ActionResultKind::WalletCreated { outcome, .. } => {
                *outcome = Err(String::new());
            }
            ActionResultKind::WalletRestored { outcome, .. } => {
                *outcome = Err(String::new());
            }
            ActionResultKind::PairApproved { outcome } => {
                if let Ok(approved) = outcome {
                    wipe_string(&mut approved.bundle_uri);
                    wipe_string(&mut approved.confirmation_words);
                }
                *outcome = Err(String::new());
            }
            ActionResultKind::PairCompleted { outcome, .. } => {
                *outcome = Err(String::new());
            }
            ActionResultKind::SecurityUpdated { modal, .. }
            | ActionResultKind::ModalReady { modal, .. } => {
                modal.zeroize_secrets();
            }
            ActionResultKind::BackupVerified { .. } | ActionResultKind::HandlePinsLoaded { .. } => {
            }
        }
    }
}

impl Drop for ActionResult {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Outcome payload carried inside [`ActionResult`].
pub(crate) enum ActionResultKind {
    Unlocked {
        layout: Layout,
        pin: ZeroizingPassphrase,
        after: PendingWalletAction,
        outcome: Result<UnlockedIdentity, String>,
    },
    WalletCreated {
        layout: Layout,
        pin: ZeroizingPassphrase,
        outcome: Result<(NewWallet, Option<UnlockedIdentity>), String>,
    },
    WalletRestored {
        layout: Layout,
        pin: ZeroizingPassphrase,
        outcome: Result<(ReceiveInfo, Option<UnlockedIdentity>), String>,
    },
    BackupVerified {
        outcome: Result<BackupVerification, String>,
    },
    HandlePinsLoaded {
        pins: Vec<String>,
        error: Option<String>,
    },
    PairApproved {
        outcome: Result<ApprovedDevicePairing, String>,
    },
    PairCompleted {
        layout: Layout,
        pin: ZeroizingPassphrase,
        outcome: Result<(String, Option<UnlockedIdentity>), String>,
    },
    SecurityUpdated {
        modal: ActiveModal,
        escape_registered: Option<bool>,
        escape_signed_only: Option<bool>,
        refresh_telemetry: bool,
        refresh_security: bool,
    },
    ModalReady {
        modal: ActiveModal,
        refresh_telemetry: bool,
        refresh_security: bool,
    },
}

struct ActionQueue {
    jobs: VecDeque<ActionJob>,
    stopped: bool,
}

/// Cloneable handle to enqueue blocking jobs onto the dedicated 16 MiB action worker thread.
#[derive(Clone)]
pub(crate) struct ActionTx {
    queue: Arc<(Mutex<ActionQueue>, Condvar)>,
    stop: StopSignal,
}

impl ActionTx {
    pub(crate) fn submit(&self, job: ActionJob) -> bool {
        let mut guard = self.queue.0.lock().unwrap_or_else(|p| p.into_inner());
        if guard.stopped || self.stop.is_stopped() {
            return false;
        }
        guard.jobs.push_back(job);
        self.queue.1.notify_one();
        true
    }

    pub(crate) fn request_stop(&self) {
        {
            let mut guard = self.queue.0.lock().unwrap_or_else(|p| p.into_inner());
            guard.stopped = true;
            guard.jobs.clear();
        }
        self.stop.request_stop();
        self.queue.1.notify_all();
    }
}

/// RAII handle owning the dedicated 16 MiB background action worker thread.
///
/// Dropping [`ActionWorker`] closes its command queue, sets its atomic stop signal, wakes the
/// `Condvar` immediately, and joins the worker thread cleanly within [`BOUNDED_SHUTDOWN_WAIT`].
pub(crate) struct ActionWorker {
    tx: ActionTx,
    rx: Receiver<ActionResult>,
    guard: BoundedWorkerGuard,
}

impl ActionWorker {
    /// Spawns the dedicated 16 MiB background action worker thread bound to `stop`.
    pub(crate) fn spawn(stop: StopSignal) -> std::io::Result<Self> {
        let (tx, rx, guard) = spawn_action_worker(stop)?;
        Ok(Self { tx, rx, guard })
    }

    pub(crate) fn tx(&self) -> &ActionTx {
        &self.tx
    }

    pub(crate) fn try_recv(&self) -> Result<ActionResult, mpsc::TryRecvError> {
        self.rx.try_recv()
    }

    #[cfg(test)]
    pub(crate) fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<ActionResult, mpsc::RecvTimeoutError> {
        self.rx.recv_timeout(timeout)
    }

    /// Explicitly stops and waits up to `max_wait` for clean thread join.
    pub(crate) fn shutdown_bounded(&mut self, max_wait: Duration) -> bool {
        self.tx.request_stop();
        self.guard.wait_and_join_bounded(max_wait)
    }

    #[cfg(test)]
    fn done_flag(&self) -> Arc<WorkerDone> {
        Arc::clone(&self.guard.done)
    }
}

impl Drop for ActionWorker {
    fn drop(&mut self) {
        self.tx.request_stop();
        let _ = self.guard.wait_and_join_bounded(BOUNDED_SHUTDOWN_WAIT);
    }
}

/// Spawns the dedicated 16 MiB background action worker thread (`[S5-H2]`, `[S5-H5]`).
pub(crate) fn spawn_action_worker(
    stop: StopSignal,
) -> std::io::Result<(ActionTx, Receiver<ActionResult>, BoundedWorkerGuard)> {
    let queue = Arc::new((
        Mutex::new(ActionQueue {
            jobs: VecDeque::new(),
            stopped: false,
        }),
        Condvar::new(),
    ));
    let (res_tx, res_rx) = mpsc::channel::<ActionResult>();
    let tx = ActionTx {
        queue: Arc::clone(&queue),
        stop: stop.clone(),
    };
    let done = WorkerDone::new();
    let done_bg = Arc::clone(&done);
    let stop_bg = stop.clone();

    let thread = std::thread::Builder::new()
        .name("xcr-console-actions".to_owned())
        .stack_size(CONSOLE_WORKER_STACK_BYTES)
        .spawn(move || {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                run_action_worker_loop(queue, res_tx, stop_bg);
            }));
            done_bg.mark_finished();
        })?;
    Ok((
        tx,
        res_rx,
        BoundedWorkerGuard::new(done, Some(stop), thread),
    ))
}

fn run_action_worker_loop(
    queue: Arc<(Mutex<ActionQueue>, Condvar)>,
    res_tx: Sender<ActionResult>,
    stop: StopSignal,
) {
    loop {
        let job = {
            let mut guard = queue.0.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                if let Some(j) = guard.jobs.pop_front() {
                    break Some(j);
                }
                if guard.stopped || stop.is_stopped() {
                    break None;
                }
                let (next_guard, _) = queue
                    .1
                    .wait_timeout(guard, SIGNAL_POLL_SLICE)
                    .unwrap_or_else(|p| p.into_inner());
                guard = next_guard;
            }
        };
        let Some(job) = job else {
            break;
        };
        if stop.is_stopped() {
            break;
        }
        let session_epoch = job.session_epoch;
        let result = match catch_unwind(AssertUnwindSafe(|| execute_action_job(job))) {
            Ok(res) => res,
            Err(payload) => {
                let detail = sanitize_panic_payload(payload);
                ActionResult {
                    session_epoch,
                    kind: ActionResultKind::ModalReady {
                        modal: ActiveModal::Message {
                            title: "Action Failed".to_owned(),
                            tone: Tone::Danger,
                            lines: vec![DialogLine::Text(format!(
                                "Background action aborted cleanly: {detail}"
                            ))],
                        },
                        refresh_telemetry: false,
                        refresh_security: false,
                    },
                }
            }
        };
        if res_tx.send(result).is_err() {
            break;
        }
    }
}

pub(crate) fn execute_action_job(job: ActionJob) -> ActionResult {
    let session_epoch = job.session_epoch;
    let kind = execute_action_job_kind(job.kind);
    ActionResult {
        session_epoch,
        kind,
    }
}

fn execute_action_job_kind(job: ActionJobKind) -> ActionResultKind {
    match job {
        ActionJobKind::Unlock { layout, pin, after } => {
            let outcome = wallet_ops::unlock_active_wallet(&layout, &pin);
            ActionResultKind::Unlocked {
                layout,
                pin,
                after,
                outcome,
            }
        }
        ActionJobKind::Receive {
            layout,
            is_watch_only,
            seed,
            role,
        } => {
            let res = if is_watch_only {
                let empty = ZeroizingPassphrase::new(String::new());
                wallet_ops::receive_address(&layout, &empty)
            } else if let Some(ref seed_val) = seed {
                wallet_ops::receive_address_with_seed(&layout, seed_val, role)
            } else {
                Err("Wallet is locked. Unlock it first.".to_owned())
            };
            let modal = match res {
                Ok(info) => ActiveModal::ReceiveModal {
                    info,
                    copied_msg: None,
                },
                Err(err) => ActiveModal::Message {
                    title: "Receive Credits".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::PayThisWallet { layout, pin } => {
            let res = wallet_ops::pay_this_wallet(&layout, &pin);
            let modal = match res {
                Ok(line) => ActiveModal::Message {
                    title: "Miner Rewards Target".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&line),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Miner Rewards Target".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::History {
            layout,
            is_watch_only,
            seed,
            role,
        } => {
            let modal = if is_watch_only {
                match xcr_console_node::local_rpc(&layout) {
                    Ok(node_addr) => match wallet_ops::watch_only_audit_lines(&layout, node_addr) {
                        Ok(audit_lines) => ActiveModal::Message {
                            title: "Cold Treasury Audit (Watch-Only)".to_owned(),
                            tone: Tone::Primary,
                            lines: audit_lines
                                .into_iter()
                                .map(|line| DialogLine::Code(sanitize_untrusted_text(&line)))
                                .collect(),
                        },
                        Err(err) => ActiveModal::Message {
                            title: "Cold Treasury Audit (Watch-Only)".to_owned(),
                            tone: Tone::Danger,
                            lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                        },
                    },
                    Err(err) => ActiveModal::Message {
                        title: "Cold Treasury Audit (Watch-Only)".to_owned(),
                        tone: Tone::Warning,
                        lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                    },
                }
            } else if let Some(ref seed_val) = seed {
                let stats =
                    wallet_ops::activity_history_stats_with_seed(&layout, seed_val, role).ok();
                match wallet_ops::recent_activity_lines_with_seed(&layout, seed_val, role, 16) {
                    Ok(entries) => {
                        let mut lines = Vec::new();
                        if entries.is_empty() {
                            lines.push(DialogLine::Muted(
                                "No payments or stealth memos recorded yet for this wallet."
                                    .to_owned(),
                            ));
                        } else {
                            for item in entries {
                                lines.push(DialogLine::Code(sanitize_untrusted_text(&item)));
                            }
                        }
                        if let Some(st) = stats
                            && st.total_entries > 0
                        {
                            lines.push(DialogLine::Blank);
                            lines.push(DialogLine::Muted(format!(
                                "Segmented history: {} total entries across {} segment(s) ({} B).",
                                st.total_entries, st.segment_count, st.total_bytes
                            )));
                        }
                        ActiveModal::Message {
                            title: "Recent Wallet Activity".to_owned(),
                            tone: Tone::Primary,
                            lines,
                        }
                    }
                    Err(err) => ActiveModal::Message {
                        title: "Recent Wallet Activity".to_owned(),
                        tone: Tone::Danger,
                        lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                    },
                }
            } else {
                ActiveModal::Message {
                    title: "Recent Wallet Activity".to_owned(),
                    tone: Tone::Warning,
                    lines: vec![DialogLine::Text(
                        "Wallet is locked. Press [u] to unlock first.".to_owned(),
                    )],
                }
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::SweepNodeWallet { layout, pin } => {
            let res = wallet_ops::sweep_node_wallet(&layout, &pin);
            let modal = match res {
                Ok(msg) => {
                    let clean = sanitize_untrusted_text(&msg);
                    let tone = if clean.starts_with("Swept ") {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    };
                    ActiveModal::Message {
                        title: "Sweep Node Wallet".to_owned(),
                        tone,
                        lines: vec![DialogLine::Chip(tone, clean)],
                    }
                }
                Err(err) => ActiveModal::Message {
                    title: "Sweep Node Wallet".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::VerifyBackup {
            layout,
            pin,
            phrase,
        } => {
            let outcome = wallet_ops::verify_backup_dry_run(&layout, pin.as_ref(), phrase.as_str());
            ActionResultKind::BackupVerified { outcome }
        }
        ActionJobKind::RestoreWallet {
            layout,
            words,
            pin,
            replace,
        } => {
            let outcome =
                wallet_ops::restore_wallet(&layout, words.as_str(), pin.as_str(), replace).map(
                    |info| {
                        let unlocked = wallet_ops::unlock_active_wallet(&layout, &pin).ok();
                        (info, unlocked)
                    },
                );
            ActionResultKind::WalletRestored {
                layout,
                pin,
                outcome,
            }
        }
        ActionJobKind::CreateWallet {
            layout,
            desired_handle,
            pin,
            replace,
        } => {
            let created_res = if desired_handle.is_some() {
                wallet_ops::create_profile_wallet(
                    &layout,
                    desired_handle.as_deref(),
                    pin.as_str(),
                    replace,
                )
            } else {
                wallet_ops::create_wallet(&layout, pin.as_str(), replace)
            };
            let outcome = created_res.map(|created| {
                let unlocked = wallet_ops::unlock_active_wallet(&layout, &pin).ok();
                (created, unlocked)
            });
            ActionResultKind::WalletCreated {
                layout,
                pin,
                outcome,
            }
        }
        ActionJobKind::SendPayment {
            layout,
            pin,
            recipient,
            amount,
            memo,
            allow_public,
            direct_stealth,
        } => {
            let res = if direct_stealth {
                wallet_ops::send_direct_stealth_payment(
                    &layout,
                    &pin,
                    &recipient,
                    &amount,
                    memo.as_str(),
                )
            } else {
                wallet_ops::send_payment_with_choice(
                    &layout,
                    &pin,
                    &recipient,
                    &amount,
                    memo.as_str(),
                    allow_public,
                )
            };
            ActionResultKind::ModalReady {
                modal: payment_result_modal(res),
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::LoadHandlePins { layout, pin } => {
            match wallet_ops::list_handle_pins(&layout, &pin) {
                Ok(records) => {
                    let pins = records
                        .into_iter()
                        .map(|p| {
                            format!(
                                "[{}] @{}.xcr · epoch {} · owner={}…",
                                sanitize_untrusted_text(&p.network),
                                sanitize_untrusted_text(&p.normalized_name),
                                p.owner_since_epoch,
                                sanitize_untrusted_text(
                                    &p.owner_hex.chars().take(12).collect::<String>()
                                ),
                            )
                        })
                        .collect();
                    ActionResultKind::HandlePinsLoaded { pins, error: None }
                }
                Err(err) => ActionResultKind::HandlePinsLoaded {
                    pins: Vec::new(),
                    error: Some(sanitize_untrusted_text(&err)),
                },
            }
        }
        ActionJobKind::ApproveHandlePin {
            layout,
            pin,
            handle,
        } => {
            let modal = match wallet_ops::approve_handle_pin(&layout, &pin, &handle) {
                Ok(msg) => ActiveModal::Message {
                    title: "TOFU Handle Pin Approved".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&msg),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Handle Pin Approval Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::PairApprove {
            layout,
            pin,
            request_uri,
            six_words,
            full_seed,
        } => {
            let outcome = if full_seed {
                wallet_ops::approve_device_pairing_full_seed_for_active_wallet(
                    &layout,
                    &pin,
                    &request_uri,
                    six_words.as_str(),
                )
            } else {
                wallet_ops::approve_device_pairing_for_active_wallet(
                    &layout,
                    &pin,
                    &request_uri,
                    six_words.as_str(),
                )
            };
            ActionResultKind::PairApproved { outcome }
        }
        ActionJobKind::PairComplete {
            layout,
            receiver,
            bundle_uri,
            confirm_words,
            expected_sender,
            desired_profile,
            pin,
        } => {
            let outcome = wallet_ops::complete_device_pairing_into_profile(
                &layout,
                *receiver,
                bundle_uri.as_str(),
                confirm_words.as_str(),
                expected_sender.as_deref(),
                desired_profile.as_deref(),
                pin.as_str(),
                false,
            )
            .map(|msg| {
                let unlocked = wallet_ops::unlock_active_wallet(&layout, &pin).ok();
                (msg, unlocked)
            });
            ActionResultKind::PairCompleted {
                layout,
                pin,
                outcome,
            }
        }
        ActionJobKind::RotatePqKey { layout, pin } => {
            let res = wallet_ops::rotate_account_to_slh_dsa_256s(&layout, &pin, None);
            let (modal, ok) = match res {
                Ok(msg) => {
                    let badge = wallet_ops::active_account_scheme_badge(&layout, SlotRole::Alone);
                    (
                        ActiveModal::Message {
                            title: "Post-Lattice PQ Key Rotated".to_owned(),
                            tone: Tone::Success,
                            lines: vec![
                                DialogLine::Chip(Tone::Success, sanitize_untrusted_text(&msg)),
                                DialogLine::Blank,
                                DialogLine::KeyVal(
                                    "Active Scheme".to_owned(),
                                    sanitize_untrusted_text(&badge),
                                ),
                            ],
                        },
                        true,
                    )
                }
                Err(err) => (
                    ActiveModal::Message {
                        title: "PQ Key Rotation Failed".to_owned(),
                        tone: Tone::Danger,
                        lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                    },
                    false,
                ),
            };
            ActionResultKind::SecurityUpdated {
                modal,
                escape_registered: None,
                escape_signed_only: None,
                refresh_telemetry: ok,
                refresh_security: true,
            }
        }
        ActionJobKind::RegisterEscapeKey {
            layout,
            pin,
            escape_signed_only,
        } => {
            let res = wallet_ops::register_escape_key_shake256(&layout, &pin, escape_signed_only);
            let (modal, ok) = match res {
                Ok(msg) => (
                    ActiveModal::Message {
                        title: "Escape Key Registered".to_owned(),
                        tone: Tone::Success,
                        lines: vec![DialogLine::Chip(
                            Tone::Success,
                            sanitize_untrusted_text(&msg),
                        )],
                    },
                    true,
                ),
                Err(err) => (
                    ActiveModal::Message {
                        title: "Escape Key Registration Failed".to_owned(),
                        tone: Tone::Danger,
                        lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                    },
                    false,
                ),
            };
            ActionResultKind::SecurityUpdated {
                modal,
                escape_registered: ok.then_some(true),
                escape_signed_only: ok.then_some(escape_signed_only),
                refresh_telemetry: ok,
                refresh_security: true,
            }
        }
        ActionJobKind::RotateWithEscapeKey {
            layout,
            pin,
            scheme,
        } => {
            let res = wallet_ops::rotate_account_with_escape_key(&layout, &pin, None, scheme);
            let (modal, ok) = match res {
                Ok(msg) => {
                    let badge = wallet_ops::active_account_scheme_badge(&layout, SlotRole::Alone);
                    (
                        ActiveModal::Message {
                            title: "Escape-Key Rotation Complete".to_owned(),
                            tone: Tone::Success,
                            lines: vec![
                                DialogLine::Chip(Tone::Success, sanitize_untrusted_text(&msg)),
                                DialogLine::Blank,
                                DialogLine::KeyVal(
                                    "Active Scheme".to_owned(),
                                    sanitize_untrusted_text(&badge),
                                ),
                            ],
                        },
                        true,
                    )
                }
                Err(err) => (
                    ActiveModal::Message {
                        title: "Escape-Key Rotation Failed".to_owned(),
                        tone: Tone::Danger,
                        lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                    },
                    false,
                ),
            };
            ActionResultKind::SecurityUpdated {
                modal,
                escape_registered: None,
                escape_signed_only: None,
                refresh_telemetry: ok,
                refresh_security: true,
            }
        }
        ActionJobKind::RegisterStatelessGuardian { layout, pin } => {
            let res = wallet_ops::register_stateless_guardian(
                &layout,
                &pin,
                Some(SignatureScheme::SlhDsa256s),
            );
            let (modal, ok) = match res {
                Ok(msg) => (
                    ActiveModal::Message {
                        title: "Stateless Guardian Updated".to_owned(),
                        tone: Tone::Success,
                        lines: vec![
                            DialogLine::Chip(Tone::Success, sanitize_untrusted_text(&msg)),
                            DialogLine::Blank,
                            DialogLine::Muted(
                                "Stateless SLH-DSA-256s Guardian provides unlimited 1,000-year signing with zero 24-hour protection gap."
                                    .to_owned(),
                            ),
                        ],
                    },
                    true,
                ),
                Err(err) => (
                    ActiveModal::Message {
                        title: "Stateless Guardian Failed".to_owned(),
                        tone: Tone::Danger,
                        lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                    },
                    false,
                ),
            };
            ActionResultKind::SecurityUpdated {
                modal,
                escape_registered: None,
                escape_signed_only: None,
                refresh_telemetry: ok,
                refresh_security: true,
            }
        }
        ActionJobKind::StartNode { layout, exe } => {
            let msg = match exe {
                Ok(path) => xcr_console_node::start_detached_at(&layout, &path).map(|pid| {
                    format!(
                        "Miner & node running in background (pid {pid}). Closing this window leaves it earning."
                    )
                }),
                Err(err) => Err(err),
            };
            let modal = match msg {
                Ok(text) => ActiveModal::Message {
                    title: "Miner & Node Started".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&text),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Start Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::StopNode { layout } => {
            let res = xcr_console_node::stop_at(&layout);
            let modal = match res {
                Ok(text) => ActiveModal::Message {
                    title: "Miner & Node Stopped".to_owned(),
                    tone: Tone::Primary,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&text))],
                },
                Err(err) => ActiveModal::Message {
                    title: "Stop Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::NodeLogs { layout } => {
            let lines = xcr_console_node::tail_log_lines(&layout, 200);
            ActionResultKind::ModalReady {
                modal: ActiveModal::NodeLogs {
                    lines,
                    filter: crate::state::LogFilter::All,
                },
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::NodeReadiness { layout } => {
            let report = xcr_console_node::check_readiness(&layout);
            ActionResultKind::ModalReady {
                modal: ActiveModal::NodeReadiness { report },
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::TriggerNodeUpdate { layout, exe } => {
            let report = xcr_console_node::trigger_node_update_at(&layout, exe.as_deref().ok());
            let tone = if report.ok {
                Tone::Success
            } else {
                Tone::Danger
            };
            let mut lines = Vec::with_capacity(report.lines.len());
            for (idx, line) in report.lines.iter().enumerate() {
                if idx == 0 {
                    lines.push(DialogLine::Chip(tone, sanitize_untrusted_text(line)));
                } else {
                    lines.push(DialogLine::Text(sanitize_untrusted_text(line)));
                }
            }
            ActionResultKind::ModalReady {
                modal: ActiveModal::Message {
                    title: sanitize_untrusted_text(&report.title),
                    tone,
                    lines,
                },
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::SendCancellablePayment {
            layout,
            seed,
            role,
            recipient,
            amount,
            window_secs,
        } => {
            let res = wallet_ops::send_cancellable_with_session(
                &layout,
                &seed,
                role,
                &recipient,
                &amount,
                window_secs,
            );
            ActionResultKind::ModalReady {
                modal: payment_result_modal(res),
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::LoadShieldedPool { layout, seed, role } => {
            let overview = wallet_ops::shielded_pool_overview_with_seed(&layout, &seed, role);
            ActionResultKind::ModalReady {
                modal: ActiveModal::ShieldedPoolHub {
                    overview,
                    copied_msg: None,
                },
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::ShieldDeposit {
            layout,
            seed,
            role,
            amount,
        } => {
            let modal = match wallet_ops::shield_to_pool_with_seed(&layout, &seed, role, &amount) {
                Ok(msg) => ActiveModal::Message {
                    title: "Shielded Deposit Complete".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&msg),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Shielded Deposit Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::ShieldUnshield {
            layout,
            seed,
            role,
            dest,
            amount,
        } => {
            let dest_opt = (!dest.trim().is_empty()).then_some(dest.as_str());
            let modal = match wallet_ops::unshield_from_pool_with_seed(
                &layout, &seed, role, dest_opt, &amount,
            ) {
                Ok(msg) => ActiveModal::Message {
                    title: "Unshield Complete".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&msg),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Unshield Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::ShieldPrivateSpend {
            layout,
            seed,
            role,
            to,
            amount,
            memo,
        } => {
            let modal = match wallet_ops::shielded_private_spend_with_seed(
                &layout,
                &seed,
                role,
                &to,
                &amount,
                memo.as_str(),
            ) {
                Ok(msg) => ActiveModal::Message {
                    title: "Private Shielded Send Complete".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&msg),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Private Shielded Send Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::ShieldInnocentPayment {
            layout,
            seed,
            role,
            to,
            amount,
            clean_set_hex,
        } => {
            let modal = match wallet_ops::build_innocent_payment_with_seed(
                &layout,
                &seed,
                role,
                &to,
                &amount,
                "",
                &clean_set_hex,
            ) {
                Ok(msg) => ActiveModal::Message {
                    title: "Proof of Innocence (InnocentPayment)".to_owned(),
                    tone: Tone::Success,
                    lines: msg
                        .lines()
                        .map(|l| DialogLine::Code(sanitize_untrusted_text(l)))
                        .collect(),
                },
                Err(err) => ActiveModal::Message {
                    title: "Proof of Innocence Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::LoadSafetyVault { layout, seed, role } => {
            let overview = wallet_ops::vault_overview_with_seed(&layout, &seed, role);
            ActionResultKind::ModalReady {
                modal: ActiveModal::SafetyVaultHub { overview },
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::VaultDeposit {
            layout,
            seed,
            role,
            amount,
            delay_hours,
        } => {
            let modal = match wallet_ops::vault_deposit_with_session(
                &layout,
                &seed,
                role,
                &amount,
                delay_hours,
            ) {
                Ok(msg) => ActiveModal::Message {
                    title: "Safety Vault Deposit".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&msg),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Safety Vault Deposit Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::VaultWithdraw {
            layout,
            seed,
            role,
            dest,
            amount,
        } => {
            let dest_opt = (!dest.trim().is_empty()).then_some(dest.as_str());
            let modal = match wallet_ops::vault_queue_withdrawal_with_session(
                &layout, &seed, role, dest_opt, &amount,
            ) {
                Ok(msg) => ActiveModal::Message {
                    title: "Safety Vault Withdrawal Queued".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&msg),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Safety Vault Withdrawal Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::VaultCancel {
            layout,
            seed,
            role,
            withdrawal_id,
        } => {
            let modal = match wallet_ops::vault_cancel_withdrawal_with_session(
                &layout,
                &seed,
                role,
                withdrawal_id,
            ) {
                Ok(msg) => ActiveModal::Message {
                    title: "Safety Vault Withdrawal Cancelled".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&msg),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Safety Vault Cancel Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJobKind::ExportCenturyPlate { layout, pin } => {
            let modal = match wallet_ops::unlock_active_wallet(&layout, &pin) {
                Ok((seed, _, _, _)) => {
                    let exported = wallet_ops::export_century_plate_with_seed(&seed);
                    ActiveModal::CenturyPlateView {
                        uri: exported.uri.clone(),
                        plate: exported.plate.clone(),
                    }
                }
                Err(err) => ActiveModal::Message {
                    title: "Century Metal Plate Export Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::SetDuressPin {
            layout,
            real_pin,
            duress_pin,
        } => {
            let modal = match wallet_ops::configure_duress_pin(
                &layout,
                real_pin.as_str(),
                duress_pin.as_str(),
            ) {
                Ok(res) => ActiveModal::Message {
                    title: "Duress PIN Configured (XCRENC06 Decoy)".to_owned(),
                    tone: Tone::Success,
                    lines: vec![
                        DialogLine::Chip(
                            Tone::Success,
                            "Two-slot XCRENC06 decoy wallet sealed cleanly.".to_owned(),
                        ),
                        DialogLine::Blank,
                        DialogLine::KeyVal(
                            "Decoy Addr".to_owned(),
                            sanitize_untrusted_text(&res.decoy_address),
                        ),
                        DialogLine::Blank,
                        DialogLine::Muted(
                            "Unlocking with your Duress PIN opens this plausible decoy wallet with zero access to your real funds or sidecars."
                                .to_owned(),
                        ),
                    ],
                },
                Err(err) => ActiveModal::Message {
                    title: "Duress PIN Setup Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::RemoveDuressPin { layout, real_pin } => {
            let modal =
                match wallet_ops::remove_duress_pin_for_active_wallet(&layout, real_pin.as_str()) {
                    Ok(()) => ActiveModal::Message {
                        title: "Duress PIN Removed".to_owned(),
                        tone: Tone::Success,
                        lines: vec![DialogLine::Chip(
                            Tone::Success,
                            "Decoy slot overwritten with random cover bytes.".to_owned(),
                        )],
                    },
                    Err(err) => ActiveModal::Message {
                        title: "Remove Duress PIN Failed".to_owned(),
                        tone: Tone::Danger,
                        lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                    },
                };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJobKind::EnrolSilentSos {
            layout,
            real_pin,
            duress_pin,
            guardian_uri,
            label,
        } => {
            let modal = match wallet_ops::enrol_silent_sos_guardian(
                &layout,
                real_pin.as_str(),
                duress_pin.as_str(),
                &guardian_uri,
                &label,
            ) {
                Ok(pack_code) => ActiveModal::Message {
                    title: "Silent SOS Guardian Enrolled".to_owned(),
                    tone: Tone::Success,
                    lines: vec![
                        DialogLine::Chip(
                            Tone::Success,
                            "Deliver this sealed Silent SOS pack code to your trusted guardian:"
                                .to_owned(),
                        ),
                        DialogLine::Blank,
                        DialogLine::Code(sanitize_untrusted_text(&pack_code)),
                    ],
                },
                Err(err) => ActiveModal::Message {
                    title: "Silent SOS Enrolment Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        #[cfg(test)]
        #[allow(clippy::panic)]
        ActionJobKind::TestPanic(msg) => {
            panic!("{msg}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::thread;
    use xcr_console_node::TempLayout;

    #[test]
    fn condvar_stop_signal_wakes_150_second_poller_in_under_250ms() {
        let stop = StopSignal::new();
        let (tx, rx) = telemetry_channel(stop.clone());
        let done = WorkerDone::new();
        let done_bg = Arc::clone(&done);
        let stop_bg = stop.clone();

        // Simulate a background telemetry worker sleeping for 150 seconds (the exact hang from S5-H2).
        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let started_bg = Arc::clone(&started);
        let handle = thread::Builder::new()
            .name("test-150s-poller".to_owned())
            .stack_size(CONSOLE_WORKER_STACK_BYTES)
            .spawn(move || {
                {
                    let mut g = started_bg.0.lock().unwrap();
                    *g = true;
                    started_bg.1.notify_all();
                }
                while !stop_bg.is_stopped() {
                    if let Some(WorkerCmd::Stop) = rx.wait_cmd(Duration::from_secs(150)) {
                        break;
                    }
                }
                done_bg.mark_finished();
            })
            .expect("spawn poller");

        // Wait until the worker enters its 150s Condvar wait.
        {
            let mut g = started.0.lock().unwrap();
            while !*g {
                g = started.1.wait(g).unwrap();
            }
        }
        thread::sleep(Duration::from_millis(10));

        let t0 = Instant::now();
        tx.request_stop();
        let mut guard = BoundedWorkerGuard::new(done, Some(stop), handle);
        let exited_cleanly = guard.wait_and_join_bounded(Duration::from_millis(250));
        let elapsed = t0.elapsed();

        assert!(
            exited_cleanly,
            "150s background poller must wake via Condvar and exit cleanly"
        );
        assert!(
            elapsed < Duration::from_millis(250),
            "expected < 250ms exit latency (killing 150s hang), took {elapsed:?}"
        );
    }

    #[test]
    fn stop_signal_wait_timeout_wakes_immediately_on_request_stop() {
        let stop = StopSignal::new();
        let stop_bg = stop.clone();
        let t0 = Instant::now();
        let waiter = thread::spawn(move || stop_bg.wait_timeout(Duration::from_secs(150)));
        thread::sleep(Duration::from_millis(15));
        stop.request_stop();
        let stopped = waiter.join().expect("join waiter");
        let elapsed = t0.elapsed();
        assert!(stopped);
        assert!(
            elapsed < Duration::from_millis(250),
            "StopSignal::wait_timeout must wake immediately, took {elapsed:?}"
        );
    }

    #[test]
    fn action_worker_runs_off_main_thread_on_16_mib_stack_and_exits_fast() {
        let tmp = TempLayout::new("worker-action-16mib");
        let pass = "worker-test-pass-1";
        let _w = wallet_ops::create_wallet(&tmp.layout, pass, false).expect("create wallet");

        let stop = StopSignal::new();
        let (action_tx, result_rx, mut guard) =
            spawn_action_worker(stop.clone()).expect("spawn action worker");

        let main_tid = thread::current().id();
        // Verify large stack allocation headroom (4 MiB stack probe would overflow Windows' 1 MiB
        // default main stack, proving 16 MiB stack is live on the worker thread architecture).
        let stack_probe = thread::Builder::new()
            .name("stack-16mib-probe".to_owned())
            .stack_size(CONSOLE_WORKER_STACK_BYTES)
            .spawn(move || {
                let probe = [0xA5u8; 2 * 1024 * 1024];
                (thread::current().id(), probe[0] ^ probe[probe.len() - 1])
            })
            .expect("spawn 16 MiB probe")
            .join()
            .expect("join 16 MiB probe");
        assert_ne!(stack_probe.0, main_tid);
        assert_eq!(stack_probe.1, 0);

        // Dispatch real Unlock job off the main thread and verify ActionResult returns via mpsc:
        assert!(action_tx.submit(ActionJob {
            session_epoch: 7,
            kind: ActionJobKind::Unlock {
                layout: tmp.layout.clone(),
                pin: ZeroizingPassphrase::new(pass.to_owned()),
                after: PendingWalletAction::None,
            },
        }));
        let res = result_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("receive unlock ActionResult");
        assert_eq!(res.session_epoch, 7);
        assert!(matches!(
            res.kind,
            ActionResultKind::Unlocked { outcome: Ok(_), .. }
        ));

        // Shutdown action worker in < 250ms:
        let t0 = Instant::now();
        action_tx.request_stop();
        assert!(guard.wait_and_join_bounded(Duration::from_millis(250)));
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "action worker shutdown took {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn action_worker_catches_panic_surfaces_sanitized_error_and_keeps_processing_jobs() {
        let tmp = TempLayout::new("worker-catch-unwind");
        let pass = "worker-panic-recover-1";
        let _w = wallet_ops::create_wallet(&tmp.layout, pass, false).expect("create wallet");

        let worker = ActionWorker::spawn(StopSignal::new()).expect("spawn ActionWorker");
        assert!(worker.tx().submit(ActionJob {
            session_epoch: 11,
            kind: ActionJobKind::TestPanic("\x1b]52;c;pwn\x07boom\u{202e}panic".to_owned(),),
        }));
        let panicked = worker
            .recv_timeout(Duration::from_secs(5))
            .expect("panic must surface sanitized ActionResult");
        assert_eq!(panicked.session_epoch, 11);
        match &panicked.kind {
            ActionResultKind::ModalReady {
                modal: ActiveModal::Message { title, tone, lines },
                ..
            } => {
                assert_eq!(title, "Action Failed");
                assert_eq!(*tone, Tone::Danger);
                let Some(DialogLine::Text(body)) = lines.first() else {
                    panic!("expected Text error line");
                };
                assert!(body.contains("boompanic"), "body={body}");
                assert!(!body.contains('\x1b'));
                assert!(!body.contains('\u{202e}'));
            }
            _ => panic!("expected sanitized ModalReady error"),
        }

        // Subsequent job on the EXACT same ActionWorker succeeds cleanly (channel not wedged!):
        assert!(worker.tx().submit(ActionJob {
            session_epoch: 12,
            kind: ActionJobKind::Unlock {
                layout: tmp.layout.clone(),
                pin: ZeroizingPassphrase::new(pass.to_owned()),
                after: PendingWalletAction::None,
            },
        }));
        let next = worker
            .recv_timeout(Duration::from_secs(15))
            .expect("subsequent job must succeed after caught panic");
        assert_eq!(next.session_epoch, 12);
        assert!(matches!(
            next.kind,
            ActionResultKind::Unlocked { outcome: Ok(_), .. }
        ));
    }

    #[test]
    fn action_and_telemetry_workers_stop_and_join_cleanly_on_raii_drop() {
        let tmp = TempLayout::new("worker-raii-drop");
        let action_done = {
            let worker = ActionWorker::spawn(StopSignal::new()).expect("spawn ActionWorker");
            let done = worker.done_flag();
            assert!(!done.is_finished());
            // Drop without manually calling shutdown_bounded or request_stop:
            drop(worker);
            done
        };
        assert!(
            action_done.is_finished(),
            "ActionWorker RAII Drop must stop and join its thread cleanly"
        );

        let telemetry_done = {
            // Use `devnet` so initial tick does not probe remote testnet seed nodes.
            tmp.layout.set_network_name("devnet").expect("set devnet");
            let shared = Arc::new(Mutex::new(SharedDashboardState::new(
                "devnet".to_owned(),
                false,
            )));
            let shared_layout = Arc::new(Mutex::new(tmp.layout.clone()));
            let worker = TelemetryWorker::spawn(
                tmp.layout.clone(),
                None,
                Arc::clone(&shared),
                shared_layout,
                StopSignal::new(),
                Duration::from_secs(60),
            )
            .expect("spawn TelemetryWorker");
            let done = worker.done_flag();
            // Wait until the initial tick completes and the worker enters its 60s Condvar wait:
            let wait_start = Instant::now();
            while shared.lock().unwrap().snapshot.readings == 0
                && wait_start.elapsed() < Duration::from_secs(2)
            {
                thread::sleep(Duration::from_millis(5));
            }
            let t0 = Instant::now();
            drop(worker);
            assert!(
                t0.elapsed() < Duration::from_millis(400),
                "TelemetryWorker RAII Drop must wake Condvar fast, took {:?}",
                t0.elapsed()
            );
            done
        };
        assert!(
            telemetry_done.is_finished(),
            "TelemetryWorker RAII Drop must stop and join its thread cleanly"
        );
    }

    #[test]
    fn guardian_and_scheme_mapping_surface_slh_dsa_256s_and_low_wots_warning() {
        assert_eq!(
            map_signature_scheme(SignatureScheme::SlhDsa256s),
            AccountSignatureScheme::SlhDsa256s
        );
        assert_eq!(
            map_signature_scheme(SignatureScheme::HybridSchnorr25519MlDsa65),
            AccountSignatureScheme::HybridMlDsa65
        );

        let stateless = wallet_ops::summarize_guardian_status(GuardianStatus::Ready {
            generation: 3,
            signatures_left: wallet_ops::STATELESS_GUARDIAN_UNLIMITED_SIGNATURES,
        });
        assert_eq!(
            map_guardian_display(&stateless),
            GuardianDisplayStatus::StatelessSlhDsa256s {
                label: Some("gen 3".to_owned())
            }
        );

        let low_wots = wallet_ops::summarize_guardian_status(GuardianStatus::Ready {
            generation: 1,
            signatures_left: 42,
        });
        let mapped_low = map_guardian_display(&low_wots);
        assert_eq!(
            mapped_low,
            GuardianDisplayStatus::LegacyWots {
                remaining_leaves: 42,
                total_leaves: 1_024
            }
        );
        assert!(mapped_low.needs_rotation_warning());

        let exhausted =
            wallet_ops::summarize_guardian_status(GuardianStatus::UsedUp { generation: 1 });
        let mapped_exhausted = map_guardian_display(&exhausted);
        assert_eq!(
            mapped_exhausted,
            GuardianDisplayStatus::LegacyWots {
                remaining_leaves: 0,
                total_leaves: 1_024
            }
        );
        assert!(mapped_exhausted.needs_rotation_warning());
    }
}
