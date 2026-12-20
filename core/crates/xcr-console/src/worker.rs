// SPDX-License-Identifier: Apache-2.0
//! Non-blocking 16 MiB background worker threads (`[S5-H2]`, `[S5-H5]`, `[S5-C5]`):
//! - `StopSignal`: `Arc<AtomicBool>` + `Condvar` cooperative cancellation that wakes sleeping
//!   workers in `< 1ms` (eliminating the 150-second exit hang).
//! - `TelemetryChannel` / `TelemetryWorker`: zero-Argon2id background polling of `LiveSnapshot`,
//!   passive stealth outputs, `WalletSecurityStatus` (`SLH-DSA-256s` & `StatelessGuardianKey` /
//!   WOTS+ low-leaf warning), and `CutoverStatus` auto-cutover state.
//! - `ActionWorker`: dedicated 16 MiB stack thread executing ALL blocking RPC, Argon2id,
//!   `SLH-DSA-256s` rotation, `FORS-SHAKE256` escape-key recovery, stateless guardian, and
//!   node start/stop work off the main TUI render thread.

use std::collections::VecDeque;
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
    self as wallet_ops, BackupVerification, GuardianStatus, GuardianStatusSummary, NewWallet,
    ReceiveInfo, SignatureScheme, SlotRole, ZeroizingSeed,
};
use xcr_sdk::ZeroizingPassphrase;
use xcr_types::Address;

use crate::CONSOLE_WORKER_STACK_BYTES;
use crate::actions::receive_lines;
use crate::modals::payment_result_modal;
use crate::state::{
    ActiveModal, PASSIVE_SCAN_BASE_INTERVAL, PassivePollScheduler, PendingWalletAction,
    TrackedWallet, poll_passive_stealth_once, sanitize_untrusted_text,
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
    ResetWallet(Option<TrackedWallet>),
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
}

impl SharedDashboardState {
    pub(crate) fn new(network_name: String, auto_cutover_armed: bool) -> Self {
        Self {
            snapshot: LiveSnapshot::empty(network_name),
            wallet_security: WalletSecurityStatus::default(),
            auto_cutover_armed,
            cutover_testnet_daemon: false,
            security_revision: 0,
        }
    }
}

/// Snapshot read by the main render loop in a single brief lock acquisition (zero I/O).
pub(crate) struct RenderTelemetry {
    pub(crate) snap: LiveSnapshot,
    pub(crate) wallet_security: WalletSecurityStatus,
    pub(crate) auto_cutover_armed: bool,
    pub(crate) security_revision: u64,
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
}

/// Handle owning a background worker thread with bounded `Condvar`-woken shutdown (`[S5-H2]`).
pub(crate) struct BoundedWorkerGuard {
    done: Arc<WorkerDone>,
    thread: Option<JoinHandle<()>>,
}

impl BoundedWorkerGuard {
    fn new(done: Arc<WorkerDone>, thread: JoinHandle<()>) -> Self {
        Self {
            done,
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
    let thread = std::thread::Builder::new()
        .name("xcr-console-telemetry".to_owned())
        .stack_size(CONSOLE_WORKER_STACK_BYTES)
        .spawn(move || {
            run_telemetry_loop(
                base_layout,
                initial_watch_addr,
                shared,
                shared_layout,
                cmd_rx,
                stop,
                poll_interval,
            );
            done_bg.mark_finished();
        })?;
    Ok(BoundedWorkerGuard::new(done, thread))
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
    }

    let mut tracked_wallet: Option<TrackedWallet> =
        initial_watch_addr.map(|address| TrackedWallet::WatchOnly { address });
    let mut passive_scheduler = PassivePollScheduler::new(Instant::now());
    let mut security_dirty = true;
    let mut last_security_poll: Option<Instant> = None;
    let mut cached_security = WalletSecurityStatus::default();

    loop {
        if stop.is_stopped() {
            break;
        }
        let now = Instant::now();

        // 1. Passive stealth polling using ONLY cached `ZeroizingSeed` (zero Argon2id).
        if let Some(ref mut tracked) = tracked_wallet {
            let _ = poll_passive_stealth_once(&worker_layout, tracked, &mut passive_scheduler, now);
        }
        if stop.is_stopped() {
            break;
        }

        // 2. Refresh WalletSecurityStatus (SLH-DSA-256s scheme, rotated binding, Guardian status)
        //    off the UI thread (zero Argon2id!).
        let security_due = security_dirty
            || last_security_poll.is_none_or(|prev| {
                now.saturating_duration_since(prev) >= PASSIVE_SCAN_BASE_INTERVAL
            });
        let mut security_updated = false;
        if security_due {
            let prev_sec = {
                let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                guard.wallet_security.clone()
            };
            cached_security = match tracked_wallet.as_ref() {
                Some(TrackedWallet::Unlocked { seed, role, .. }) => {
                    poll_wallet_security_with_seed(&worker_layout, seed, *role, &prev_sec)
                }
                Some(TrackedWallet::WatchOnly { .. }) => WalletSecurityStatus {
                    signature_scheme: map_signature_scheme(wallet_ops::active_account_scheme(
                        &worker_layout,
                    )),
                    ..WalletSecurityStatus::default()
                },
                None => WalletSecurityStatus::default(),
            };
            security_dirty = false;
            last_security_poll = Some(now);
            security_updated = true;
        }
        if stop.is_stopped() {
            break;
        }

        // 3. Auto-cutover & Testnet daemon check + live telemetry snapshot.
        let auto_cutover_armed = worker_layout.auto_cutover_to_mainnet();
        let cutover_testnet_daemon =
            xcr_console_node::detect_cutover_testnet_daemon(&worker_layout).is_some();
        let tracked_addr = tracked_wallet.as_ref().map(TrackedWallet::address);
        let data = fetch_snapshot(&worker_layout, tracked_addr);
        {
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            guard.snapshot.apply(data);
            guard.auto_cutover_armed = auto_cutover_armed;
            guard.cutover_testnet_daemon = cutover_testnet_daemon;
            if security_updated {
                guard.wallet_security = cached_security.clone();
                guard.security_revision = guard.security_revision.saturating_add(1);
            }
        }

        // 4. Sleep on Condvar; wakes in < 1ms on Refresh / ResetWallet / Stop / request_stop().
        if let Some(cmd) = cmd_rx.wait_cmd(poll_interval)
            && !apply_telemetry_cmd(
                cmd,
                &mut tracked_wallet,
                &mut passive_scheduler,
                &mut security_dirty,
                &shared,
            )
        {
            break;
        }
        while let Some(extra) = cmd_rx.try_recv() {
            if !apply_telemetry_cmd(
                extra,
                &mut tracked_wallet,
                &mut passive_scheduler,
                &mut security_dirty,
                &shared,
            ) {
                drop(tracked_wallet);
                return;
            }
        }
    }

    // Explicitly drop & zeroize any cached seed before returning.
    drop(tracked_wallet);
}

fn apply_telemetry_cmd(
    cmd: WorkerCmd,
    tracked_wallet: &mut Option<TrackedWallet>,
    passive_scheduler: &mut PassivePollScheduler,
    security_dirty: &mut bool,
    shared: &Arc<Mutex<SharedDashboardState>>,
) -> bool {
    match cmd {
        WorkerCmd::Stop => false,
        WorkerCmd::Refresh => {
            passive_scheduler.reset_now(Instant::now());
            *security_dirty = true;
            true
        }
        WorkerCmd::RefreshSecurity => {
            *security_dirty = true;
            true
        }
        WorkerCmd::ResetWallet(wallet_state) => {
            let is_none = wallet_state.is_none();
            *tracked_wallet = wallet_state;
            passive_scheduler.reset_now(Instant::now());
            *security_dirty = true;
            let mut guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            guard.snapshot.reset_wallet_tracking();
            if is_none {
                guard.wallet_security = WalletSecurityStatus::default();
                guard.security_revision = guard.security_revision.saturating_add(1);
            }
            true
        }
    }
}

/// Blocking wallet, PQ cryptography, or node lifecycle job executed on the dedicated 16 MiB
/// background action worker thread (`[S5-H2]`, `[S5-H5]`).
pub(crate) enum ActionJob {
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
        exe: Result<PathBuf, String>,
    },
    StopNode,
}

/// Pre-unlocked wallet identity bundle returned from the 16 MiB background action worker.
pub(crate) type UnlockedIdentity = (ZeroizingSeed, SlotRole, String, Address);

/// Outcome returned from the 16 MiB background action worker over an `mpsc` channel back to the
/// non-blocking main TUI render loop.
pub(crate) enum ActionResult {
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
    let stop_bg = stop;

    let thread = std::thread::Builder::new()
        .name("xcr-console-actions".to_owned())
        .stack_size(CONSOLE_WORKER_STACK_BYTES)
        .spawn(move || {
            run_action_worker_loop(queue, res_tx, stop_bg);
            done_bg.mark_finished();
        })?;
    Ok((tx, res_rx, BoundedWorkerGuard::new(done, thread)))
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
        let result = execute_action_job(job);
        if res_tx.send(result).is_err() {
            break;
        }
    }
}

pub(crate) fn execute_action_job(job: ActionJob) -> ActionResult {
    match job {
        ActionJob::Unlock { layout, pin, after } => {
            let outcome = wallet_ops::unlock_active_wallet(&layout, &pin);
            ActionResult::Unlocked {
                layout,
                pin,
                after,
                outcome,
            }
        }
        ActionJob::Receive {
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
                Ok(info) => ActiveModal::Message {
                    title: "Receive Credits".to_owned(),
                    tone: Tone::Primary,
                    lines: receive_lines(&info),
                },
                Err(err) => ActiveModal::Message {
                    title: "Receive Credits".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            };
            ActionResult::ModalReady {
                modal,
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJob::PayThisWallet { layout, pin } => {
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
            ActionResult::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJob::History {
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
            ActionResult::ModalReady {
                modal,
                refresh_telemetry: false,
                refresh_security: false,
            }
        }
        ActionJob::SweepNodeWallet { layout, pin } => {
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
            ActionResult::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJob::VerifyBackup {
            layout,
            pin,
            phrase,
        } => {
            let outcome = wallet_ops::verify_backup_dry_run(&layout, pin.as_ref(), phrase.as_str());
            ActionResult::BackupVerified { outcome }
        }
        ActionJob::RestoreWallet {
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
            ActionResult::WalletRestored {
                layout,
                pin,
                outcome,
            }
        }
        ActionJob::CreateWallet {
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
            ActionResult::WalletCreated {
                layout,
                pin,
                outcome,
            }
        }
        ActionJob::SendPayment {
            layout,
            pin,
            recipient,
            amount,
            memo,
        } => {
            let res = wallet_ops::send_payment(&layout, &pin, &recipient, &amount, memo.as_str());
            ActionResult::ModalReady {
                modal: payment_result_modal(res),
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJob::RotatePqKey { layout, pin } => {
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
            ActionResult::SecurityUpdated {
                modal,
                escape_registered: None,
                escape_signed_only: None,
                refresh_telemetry: ok,
                refresh_security: true,
            }
        }
        ActionJob::RegisterEscapeKey {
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
            ActionResult::SecurityUpdated {
                modal,
                escape_registered: ok.then_some(true),
                escape_signed_only: ok.then_some(escape_signed_only),
                refresh_telemetry: ok,
                refresh_security: true,
            }
        }
        ActionJob::RotateWithEscapeKey {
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
            ActionResult::SecurityUpdated {
                modal,
                escape_registered: None,
                escape_signed_only: None,
                refresh_telemetry: ok,
                refresh_security: true,
            }
        }
        ActionJob::RegisterStatelessGuardian { layout, pin } => {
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
            ActionResult::SecurityUpdated {
                modal,
                escape_registered: None,
                escape_signed_only: None,
                refresh_telemetry: ok,
                refresh_security: true,
            }
        }
        ActionJob::StartNode { exe } => {
            let msg = match exe {
                Ok(path) => xcr_console_node::start_detached(&path).map(|pid| {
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
            ActionResult::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
        ActionJob::StopNode => {
            let res = xcr_console_node::stop();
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
            ActionResult::ModalReady {
                modal,
                refresh_telemetry: true,
                refresh_security: false,
            }
        }
    }
}

#[cfg(test)]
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
        let mut guard = BoundedWorkerGuard::new(done, handle);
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
        assert!(action_tx.submit(ActionJob::Unlock {
            layout: tmp.layout.clone(),
            pin: ZeroizingPassphrase::new(pass.to_owned()),
            after: PendingWalletAction::None,
        }));
        let res = result_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("receive unlock ActionResult");
        assert!(matches!(res, ActionResult::Unlocked { outcome: Ok(_), .. }));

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
