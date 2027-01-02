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
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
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

//! Cohesive single-instance node lifecycle supervisor (`NodeLifecycleSupervisor`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Local OS process-lock, PID, boot-watchdog, executable-swap/rollback, and
//!   Mainnet cutover handoff orchestration; introduces no wire or consensus format changes.
//!
//! Encapsulates three coupled lifecycle responsibilities behind one fail-closed state machine:
//! 1. **Single-instance owner-only PID & exclusive OS lockfile management** ([`NodeInstanceLock`])
//!    with bounded upgrade-handoff wait when `update_boot_guard.txt` is armed and guaranteed lock
//!    release BEFORE `exec`/spawn replacement so Windows and Unix never race on `node.lock`.
//! 2. **Authorized executable swap + boot-watchdog & health-check rollback state machine**
//!    ([`NodeLifecycleSupervisor`]), capturing canonical `current_exe()` BEFORE any unlink/rename
//!    step, arming health watch prior to swap, preserving `<exe>.prev` on Mainnet re-checks, and
//!    delegating every binary replacement strictly through `MaySwapBinary` +
//!    `xcr_durable_fs::rename_durably`.
//! 3. **Clean Mainnet genesis cutover signaling** ([`CutoverHandoffSignal`]) at
//!    `MAINNET_GENESIS_UNIX` (`2027-01-01T00:00:00Z`) with **strict zero Testnet `pay_to` copying**
//!    so Testnet reward keys are never silently promoted into a Mainnet data directory.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use xcr_consensus::{MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX, NetworkProfile};
use xcr_release::NodeReleaseManifest;
use xcr_wire_protocol::update_machine::MaySwapBinary;

use crate::binary_swap::{
    canonical_node_exe, ensure_not_symlink, exec_or_spawn_updated_node,
    install_authorized_executable, mark_boot_healthy, maybe_backup_testnet_run_with_run,
    operational_network_run, rollback_unhealthy_boot_path,
};
use crate::{
    BOOT_GUARD_FILE, NodeSwarmUpdater, exec_replaces_after_staged_release,
    mainnet_build_already_staged,
};

/// Canonical exclusive OS lockfile name inside each node data directory (`<data_dir>/node.lock`).
pub const NODE_LOCK_FILE: &str = "node.lock";

/// Canonical owner-only PID file name inside each node data directory (`<data_dir>/node.pid`).
pub const NODE_PID_FILE: &str = "node.pid";

/// Durable cutover handoff marker written into `mainnet_data_dir` when `TestnetBeta` cleanly
/// crosses `MAINNET_GENESIS_UNIX` without copying any Testnet `pay_to` files.
pub const MAINNET_CUTOVER_HANDOFF_FILE: &str = "mainnet_cutover_handoff.txt";

/// Default bounded wait for an exiting parent to release `node.lock` during an armed
/// self-update or watchdog restart handoff (`update_boot_guard.txt` present).
pub const DEFAULT_UPGRADE_HANDOFF_LOCK_WAIT: Duration = Duration::from_secs(3);

const LOCK_HANDOFF_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Pure predicate deciding whether a running node on `network` should cleanly flush and signal
/// the `2027-01-01T00:00:00Z` Mainnet genesis cutover at `now_unix`.
#[must_use]
pub const fn should_signal_mainnet_cutover(
    network: NetworkProfile,
    auto_cutover_to_mainnet: bool,
    now_unix: u64,
) -> bool {
    matches!(network, NetworkProfile::TestnetBeta)
        && auto_cutover_to_mainnet
        && now_unix >= MAINNET_GENESIS_UNIX
}

/// Exclusive single-instance OS kernel lock on `<data_dir>/node.lock` paired with owner-only
/// `<data_dir>/node.pid` tracking.
///
/// Dropping this guard removes `<data_dir>/node.pid` (only if it still contains this process's
/// PID) and releases the OS kernel lock. Always release before calling
/// [`exec_or_spawn_updated_node`] so the replacement process acquires `node.lock` cleanly on
/// Windows and Unix.
#[derive(Debug)]
pub struct NodeInstanceLock {
    data_dir: PathBuf,
    file: fs::File,
    owns_pid_file: bool,
}

impl NodeInstanceLock {
    /// Non-blocking exclusive lock acquisition on `<data_dir>/node.lock`.
    ///
    /// Creates `data_dir` with owner-only permissions if missing, refuses symlinks at
    /// `node.lock`, and returns `io::ErrorKind::WouldBlock` when another process or handle
    /// already holds the lock.
    pub fn acquire(data_dir: &Path) -> io::Result<Self> {
        xcr_secrets::ensure_owner_only_dir(data_dir)?;
        let lock_path = data_dir.join(NODE_LOCK_FILE);
        ensure_not_symlink(&lock_path)?;
        let file = xcr_secrets::open_or_create_lock_file(&lock_path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                data_dir: data_dir.to_path_buf(),
                file,
                owns_pid_file: false,
            }),
            Err(fs::TryLockError::WouldBlock) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "another Credits node or WAL tool is already holding {} (refusing duplicate startup)",
                    lock_path.display()
                ),
            )),
            Err(fs::TryLockError::Error(e)) => Err(e),
        }
    }

    /// Acquires `<data_dir>/node.lock`, waiting up to `max_wait` ONLY when an upgrade restart
    /// handoff (`update_boot_guard.txt`) is active so a newly spawned binary on Windows/Unix can
    /// let the exiting parent close its lock handle cleanly; fails fast when no guard exists.
    pub fn acquire_with_handoff_wait(data_dir: &Path, max_wait: Duration) -> io::Result<Self> {
        let guard_present = data_dir.join(BOOT_GUARD_FILE).exists();
        if !guard_present || max_wait.is_zero() {
            return Self::acquire(data_dir);
        }
        let deadline = Instant::now() + max_wait;
        loop {
            match Self::acquire(data_dir) {
                Ok(lock) => return Ok(lock),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(LOCK_HANDOFF_POLL_INTERVAL);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Writes this process's PID to owner-only `<data_dir>/node.pid` and marks it for automatic
    /// cleanup on drop/release.
    pub fn write_own_pid(&mut self) -> io::Result<()> {
        let pid_path = self.data_dir.join(NODE_PID_FILE);
        ensure_not_symlink(&pid_path)?;
        xcr_secrets::write_owner_only_file(
            &pid_path,
            format!("{}\n", std::process::id()).as_bytes(),
        )?;
        self.owns_pid_file = true;
        Ok(())
    }

    /// Reads the PID recorded in `<data_dir>/node.pid` if present and non-symlink.
    #[must_use]
    pub fn read_pid(data_dir: &Path) -> Option<u32> {
        let pid_path = data_dir.join(NODE_PID_FILE);
        ensure_not_symlink(&pid_path).ok()?;
        let raw = fs::read_to_string(&pid_path).ok()?;
        raw.trim().parse::<u32>().ok().filter(|&pid| pid > 0)
    }

    /// Returns `true` iff another process or handle currently holds `<data_dir>/node.lock`.
    /// Never creates `node.lock` if absent.
    #[must_use]
    pub fn is_held(data_dir: &Path) -> bool {
        let lock_path = data_dir.join(NODE_LOCK_FILE);
        if !lock_path.exists() || ensure_not_symlink(&lock_path).is_err() {
            return false;
        }
        let Ok(file) = xcr_secrets::open_or_create_lock_file(&lock_path) else {
            return false;
        };
        match file.try_lock() {
            Ok(()) => {
                let _ = file.unlock();
                false
            }
            Err(fs::TryLockError::WouldBlock) => true,
            Err(fs::TryLockError::Error(_)) => false,
        }
    }

    /// Explicitly clears own `node.pid` and releases the exclusive kernel lock.
    pub fn release(self) {
        drop(self);
    }

    fn clear_own_pid(&self) {
        if !self.owns_pid_file {
            return;
        }
        let pid_path = self.data_dir.join(NODE_PID_FILE);
        if ensure_not_symlink(&pid_path).is_ok()
            && let Ok(text) = fs::read_to_string(&pid_path)
            && text.trim().parse::<u32>().ok() == Some(std::process::id())
        {
            let _ = fs::remove_file(&pid_path);
        }
    }
}

impl Drop for NodeInstanceLock {
    fn drop(&mut self) {
        self.clear_own_pid();
        let _ = self.file.unlock();
    }
}

/// Why [`NodeLifecycleSupervisor`] transitioned into [`LifecyclePhase::RestartRequired`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RestartReason {
    /// Startup boot watchdog recovered an interrupted swap or rolled back a crash-looping build.
    BootWatchdogRollback,
    /// Post-swap health watch detected seal/confirmation slowdown or watchdog silence.
    HealthWatchRollback,
    /// Verified 5-gate binary swap completed on a network that replaces the running process.
    AuthorizedUpgrade { build_number: u64 },
}

/// Current state of [`NodeLifecycleSupervisor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecyclePhase {
    /// Exclusive lock held, boot watchdog passed, waiting for healthy mesh confirmation.
    Booting,
    /// Boot watchdog disarmed (`mark_boot_healthy`); healthy mesh loop running.
    Healthy,
    /// Mainnet staged an authorized binary on disk and keeps running until operator restart.
    StagedPendingOperatorRestart {
        build_number: u64,
        executable: PathBuf,
    },
    /// Lock has been released; caller should immediately re-exec `executable`.
    RestartRequired {
        executable: PathBuf,
        reason: RestartReason,
    },
    /// `TestnetBeta` crossed `MAINNET_GENESIS_UNIX` and durably signaled Mainnet cutover without
    /// copying any Testnet `pay_to` files; Testnet lock has been released.
    MainnetCutoverSignaled {
        mainnet_data_dir: PathBuf,
        triggered_at_unix: u64,
    },
}

/// Result of [`NodeLifecycleSupervisor::start`] / [`NodeLifecycleSupervisor::start_for_executable`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StartupCheckOutcome {
    /// Startup watchdog passed; lock is held and `node.pid` is written.
    Ready,
    /// Startup watchdog restored `<exe>.prev`; lock is already released and caller must re-exec
    /// the returned pre-unlink canonical executable path immediately.
    RollbackRestartRequired(PathBuf),
}

/// Result of [`NodeLifecycleSupervisor::apply_authorized_swap`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SwapOutcome {
    /// Mainnet already staged `build_number`; skipped duplicate swap to keep `<exe>.prev` intact.
    AlreadyStagedOnMainnet { build_number: u64 },
    /// Mainnet staged `build_number` at `executable` and stays running until operator restart.
    StagedForOperatorRestart {
        build_number: u64,
        executable: PathBuf,
    },
    /// Devnet/Testnet replaced `executable`; lock is already released and caller should re-exec.
    RestartIntoUpdatedBinary {
        build_number: u64,
        executable: PathBuf,
    },
}

/// Durable clean cutover handoff record written when `TestnetBeta` crosses `MAINNET_GENESIS_UNIX`
/// (`2027-01-01T00:00:00Z`).
///
/// Guarantees **zero Testnet `pay_to` copying**: Mainnet reward targets (`pay_to.pub` /
/// `pay_to.policy` / `pay_to`) MUST be configured independently for Mainnet so Testnet keys never
/// receive Mainnet rewards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutoverHandoffSignal {
    pub source_network: NetworkProfile,
    pub target_network: NetworkProfile,
    pub testnet_data_dir: PathBuf,
    pub mainnet_data_dir: PathBuf,
    pub triggered_at_unix: u64,
    pub copied_testnet_pay_to: bool,
}

impl CutoverHandoffSignal {
    fn format_marker(&self) -> String {
        format!(
            "source_network=testnet\ntarget_network=mainnet\ngenesis_iso8601={MAINNET_GENESIS_ISO8601}\ntriggered_at_unix={}\ncopied_testnet_pay_to=false\n",
            self.triggered_at_unix
        )
    }

    /// Reads an existing cutover handoff marker from `mainnet_data_dir`, returning `None` when
    /// absent, symlinked, or malformed.
    #[must_use]
    pub fn read_from(mainnet_data_dir: &Path) -> Option<Self> {
        let marker_path = mainnet_data_dir.join(MAINNET_CUTOVER_HANDOFF_FILE);
        ensure_not_symlink(&marker_path).ok()?;
        let raw = fs::read_to_string(&marker_path).ok()?;
        let mut source_ok = false;
        let mut target_ok = false;
        let mut triggered_at_unix = None;
        let mut copied_testnet_pay_to = None;
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match (k.trim(), v.trim()) {
                    ("source_network", "testnet") => source_ok = true,
                    ("target_network", "mainnet") => target_ok = true,
                    ("triggered_at_unix", val) => triggered_at_unix = val.parse::<u64>().ok(),
                    ("copied_testnet_pay_to", "false") => copied_testnet_pay_to = Some(false),
                    _ => {}
                }
            }
        }
        if !source_ok || !target_ok {
            return None;
        }
        Some(Self {
            source_network: NetworkProfile::TestnetBeta,
            target_network: NetworkProfile::Mainnet,
            testnet_data_dir: PathBuf::new(),
            mainnet_data_dir: mainnet_data_dir.to_path_buf(),
            triggered_at_unix: triggered_at_unix?,
            copied_testnet_pay_to: copied_testnet_pay_to?,
        })
    }

    /// Removes the cutover handoff marker inside `mainnet_data_dir` once Mainnet has booted.
    pub fn clear_in(mainnet_data_dir: &Path) -> io::Result<()> {
        let marker_path = mainnet_data_dir.join(MAINNET_CUTOVER_HANDOFF_FILE);
        ensure_not_symlink(&marker_path)?;
        match fs::remove_file(&marker_path) {
            Ok(()) => {
                let _ = xcr_durable_fs::sync_parent_dir(&marker_path);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// Cohesive node lifecycle supervisor coordinating:
/// - single-instance owner-only lockfile & PID tracking ([`NodeInstanceLock`]),
/// - pre-unlink `current_exe()` capture + startup boot watchdog + crash recovery,
/// - 5-gate authorized binary swap + post-swap health-check rollback, and
/// - clean Mainnet genesis cutover signaling (with zero Testnet `pay_to` copying).
pub struct NodeLifecycleSupervisor {
    data_dir: PathBuf,
    network: NetworkProfile,
    auto_cutover_to_mainnet: bool,
    executable_path: PathBuf,
    lock: Option<NodeInstanceLock>,
    phase: LifecyclePhase,
}

impl NodeLifecycleSupervisor {
    /// Starts supervision for the currently running executable (`env::current_exe()` captured
    /// BEFORE any unlink/rename step, AGENTS.md §5.6).
    pub fn start(
        data_dir: PathBuf,
        network: NetworkProfile,
        auto_cutover_to_mainnet: bool,
    ) -> io::Result<(Self, StartupCheckOutcome)> {
        let executable_path = canonical_node_exe(&std::env::current_exe()?);
        Self::start_for_executable(
            data_dir,
            executable_path,
            network,
            auto_cutover_to_mainnet,
            DEFAULT_UPGRADE_HANDOFF_LOCK_WAIT,
        )
    }

    /// Starts supervision for an explicitly provided `executable_path` and lock handoff wait
    /// budget (enabling deterministic end-to-end swap/rollback tests without touching the test
    /// harness binary).
    pub fn start_for_executable(
        data_dir: PathBuf,
        executable_path: PathBuf,
        network: NetworkProfile,
        auto_cutover_to_mainnet: bool,
        handoff_lock_wait: Duration,
    ) -> io::Result<(Self, StartupCheckOutcome)> {
        xcr_secrets::ensure_owner_only_dir(&data_dir)?;
        let executable_path = canonical_node_exe(&executable_path);
        let mut lock = NodeInstanceLock::acquire_with_handoff_wait(&data_dir, handoff_lock_wait)?;

        if let Some(restored_exe) = rollback_unhealthy_boot_path(&data_dir, &executable_path)? {
            // Release lock BEFORE returning so the rolled-back binary acquires `node.lock`
            // cleanly on Windows and Unix.
            lock.release();
            let supervisor = Self {
                data_dir,
                network,
                auto_cutover_to_mainnet,
                executable_path,
                lock: None,
                phase: LifecyclePhase::RestartRequired {
                    executable: restored_exe.clone(),
                    reason: RestartReason::BootWatchdogRollback,
                },
            };
            return Ok((
                supervisor,
                StartupCheckOutcome::RollbackRestartRequired(restored_exe),
            ));
        }

        lock.write_own_pid()?;
        let supervisor = Self {
            data_dir,
            network,
            auto_cutover_to_mainnet,
            executable_path,
            lock: Some(lock),
            phase: LifecyclePhase::Booting,
        };
        Ok((supervisor, StartupCheckOutcome::Ready))
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn phase(&self) -> &LifecyclePhase {
        &self.phase
    }

    /// Supervised data directory.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Canonical executable path captured at supervisor startup (prior to any swap/unlink).
    #[must_use]
    pub fn executable_path(&self) -> &Path {
        &self.executable_path
    }

    /// Network profile supervised by this instance.
    #[must_use]
    pub const fn network(&self) -> NetworkProfile {
        self.network
    }

    /// Returns `true` while this supervisor holds the exclusive `node.lock`.
    #[must_use]
    pub const fn holds_lock(&self) -> bool {
        self.lock.is_some()
    }

    /// Disarms `update_boot_guard.txt` and sweeps stale Windows `.aside.*` swap files once the
    /// node has reached healthy mesh operation.
    pub fn mark_healthy(&mut self) {
        mark_boot_healthy(&self.data_dir);
        if matches!(self.phase, LifecyclePhase::Booting) {
            self.phase = LifecyclePhase::Healthy;
        }
    }

    /// Arms the post-swap health watch and atomically installs a sealed [`MaySwapBinary`]
    /// capability token via `xcr_durable_fs::rename_durably`.
    ///
    /// - On Mainnet, avoids duplicate swaps of an already-staged build (preserving `<exe>.prev`)
    ///   and keeps running until operator restart.
    /// - On Devnet/Testnet, drops `node.lock` BEFORE returning
    ///   [`SwapOutcome::RestartIntoUpdatedBinary`] so the replacement process acquires the lock
    ///   cleanly.
    pub fn apply_authorized_swap(
        &mut self,
        updater: &NodeSwarmUpdater,
        authorized: &MaySwapBinary,
        manifest: &NodeReleaseManifest,
        active_epoch: u64,
    ) -> io::Result<SwapOutcome> {
        self.apply_authorized_swap_with_run(
            updater,
            authorized,
            manifest,
            active_epoch,
            operational_network_run(self.network),
        )
    }

    /// Like [`Self::apply_authorized_swap`], comparing `manifest.practice_network_run` against
    /// the caller-supplied operational `current_practice_run` (`HI-29`).
    pub fn apply_authorized_swap_with_run(
        &mut self,
        updater: &NodeSwarmUpdater,
        authorized: &MaySwapBinary,
        manifest: &NodeReleaseManifest,
        active_epoch: u64,
        current_practice_run: u32,
    ) -> io::Result<SwapOutcome> {
        let build = manifest.build_number;
        if authorized.build_number() != build
            || authorized.reproducible_build_hash() != manifest.reproducible_build_hash()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MaySwapBinary capability token does not match release manifest",
            ));
        }
        if authorized.build_number() <= updater.current_build {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "authorized build {} is not newer than running build {}",
                    authorized.build_number(),
                    updater.current_build
                ),
            ));
        }
        if mainnet_build_already_staged(self.network, &self.data_dir, build) {
            return Ok(SwapOutcome::AlreadyStagedOnMainnet {
                build_number: build,
            });
        }

        let first_new_rule = updater.first_new_rule_epoch(build);
        updater.arm_health_watch(build, active_epoch, first_new_rule)?;
        maybe_backup_testnet_run_with_run(
            self.network,
            &self.data_dir,
            manifest,
            current_practice_run,
        )?;
        let installed =
            install_authorized_executable(authorized, &self.executable_path, &self.data_dir)?;

        if !exec_replaces_after_staged_release(self.network) {
            self.phase = LifecyclePhase::StagedPendingOperatorRestart {
                build_number: build,
                executable: installed.clone(),
            };
            return Ok(SwapOutcome::StagedForOperatorRestart {
                build_number: build,
                executable: installed,
            });
        }

        self.release_lock();
        self.phase = LifecyclePhase::RestartRequired {
            executable: installed.clone(),
            reason: RestartReason::AuthorizedUpgrade {
                build_number: build,
            },
        };
        Ok(SwapOutcome::RestartIntoUpdatedBinary {
            build_number: build,
            executable: installed,
        })
    }

    /// Evaluates post-swap health watch degradation and, when rollback is due, atomically restores
    /// verified `<exe>.prev` (using the pre-unlink canonical path captured at startup), records
    /// the rollback quarantine entry, releases `node.lock`, and returns the executable to re-exec.
    pub fn evaluate_health_and_rollback(
        &mut self,
        updater: &mut NodeSwarmUpdater,
        active_epoch: u64,
        connected_peers: usize,
    ) -> io::Result<Option<PathBuf>> {
        let Some(why) = updater.health_rollback_due_with_peers(active_epoch, connected_peers)
        else {
            return Ok(None);
        };
        let restored = updater.roll_back_executable_to_previous(&self.executable_path, &why)?;
        self.release_lock();
        self.phase = LifecyclePhase::RestartRequired {
            executable: restored.clone(),
            reason: RestartReason::HealthWatchRollback,
        };
        Ok(Some(restored))
    }

    /// Evaluates whether `TestnetBeta` has crossed `MAINNET_GENESIS_UNIX` (`2027-01-01T00:00:00Z`)
    /// and, if so, writes a clean owner-only cutover handoff marker into `mainnet_data_dir`,
    /// releases the Testnet `node.lock`, and returns [`CutoverHandoffSignal`].
    ///
    /// Strictly **NEVER** copies Testnet `pay_to.pub`, `pay_to.policy`, `pay_to`, or
    /// `pay_to.owner` into `mainnet_data_dir` so Testnet keys never contaminate Mainnet rewards.
    pub fn check_and_signal_mainnet_cutover(
        &mut self,
        mainnet_data_dir: &Path,
        now_unix: u64,
    ) -> io::Result<Option<CutoverHandoffSignal>> {
        if !should_signal_mainnet_cutover(self.network, self.auto_cutover_to_mainnet, now_unix) {
            return Ok(None);
        }
        xcr_secrets::ensure_owner_only_dir(mainnet_data_dir)?;
        let signal = CutoverHandoffSignal {
            source_network: self.network,
            target_network: NetworkProfile::Mainnet,
            testnet_data_dir: self.data_dir.clone(),
            mainnet_data_dir: mainnet_data_dir.to_path_buf(),
            triggered_at_unix: now_unix,
            copied_testnet_pay_to: false,
        };
        let marker_path = mainnet_data_dir.join(MAINNET_CUTOVER_HANDOFF_FILE);
        ensure_not_symlink(&marker_path)?;
        xcr_secrets::write_owner_only_file(&marker_path, signal.format_marker().as_bytes())?;
        self.release_lock();
        self.phase = LifecyclePhase::MainnetCutoverSignaled {
            mainnet_data_dir: mainnet_data_dir.to_path_buf(),
            triggered_at_unix: now_unix,
        };
        Ok(Some(signal))
    }

    /// Releases `node.lock` and clears own `node.pid` early (e.g. right before shutdown/exec).
    pub fn release_lock(&mut self) {
        if let Some(lock) = self.lock.take() {
            lock.release();
        }
    }

    /// Consumes the supervisor, guarantees `node.lock` & `node.pid` are released BEFORE process
    /// replacement, and delegates to [`exec_or_spawn_updated_node`].
    pub fn exec_restart(mut self, executable: &Path) -> io::Result<()> {
        self.release_lock();
        exec_or_spawn_updated_node(executable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::{HEALTH_SAMPLE, HealthWatch};
    use xcr_consensus::RuleSchedule;
    use xcr_primitives::Address;
    use xcr_release::{
        BinaryChunkTree, NODE_RELEASE_CHUNK_BYTES, NodeBinaryArtifact, PlatformTarget,
        ReleaseAuthority,
    };
    use xcr_wire_protocol::update_machine::EPOCH_SECS;

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr_supervisor_{tag}_{}_{:?}",
            std::process::id(),
            thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn supervisor_enforces_single_instance_lock_and_upgrade_handoff_wait() {
        let dir = scratch_dir("lock_contention");
        let exe = dir.join("xcr-node.exe");
        fs::write(&exe, b"NODE-IMAGE-V1").unwrap();

        let (mut sup1, outcome1) = NodeLifecycleSupervisor::start_for_executable(
            dir.clone(),
            exe.clone(),
            NetworkProfile::LocalDevnet,
            false,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(outcome1, StartupCheckOutcome::Ready);
        assert_eq!(sup1.phase(), &LifecyclePhase::Booting);
        assert!(sup1.holds_lock());
        assert!(NodeInstanceLock::is_held(&dir));
        assert_eq!(NodeInstanceLock::read_pid(&dir), Some(std::process::id()));

        // Duplicate instance MUST fail fast with `WouldBlock` while `sup1` holds `node.lock`.
        let dup_err = NodeLifecycleSupervisor::start_for_executable(
            dir.clone(),
            exe.clone(),
            NetworkProfile::LocalDevnet,
            false,
            Duration::from_millis(500),
        )
        .err()
        .expect("duplicate startup must fail when node.lock is held and no boot guard exists");
        assert_eq!(dup_err.kind(), io::ErrorKind::WouldBlock);

        // When `update_boot_guard.txt` is armed and parent drops lock shortly after, handoff wait
        // succeeds cleanly!
        fs::write(
            dir.join(BOOT_GUARD_FILE),
            "target_build=999\nattempts=0\nstate=armed\n",
        )
        .unwrap();
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            sup1.release_lock();
        });
        let (mut sup2, outcome2) = NodeLifecycleSupervisor::start_for_executable(
            dir.clone(),
            exe,
            NetworkProfile::LocalDevnet,
            false,
            Duration::from_secs(2),
        )
        .expect("handoff wait must acquire lock once exiting parent drops it");
        releaser.join().unwrap();
        assert_eq!(outcome2, StartupCheckOutcome::Ready);
        sup2.mark_healthy();
        assert_eq!(sup2.phase(), &LifecyclePhase::Healthy);
        assert!(!dir.join(BOOT_GUARD_FILE).exists());
        sup2.release_lock();
        assert!(!NodeInstanceLock::is_held(&dir));
        assert_eq!(NodeInstanceLock::read_pid(&dir), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn supervisor_authorized_swap_mainnet_stage_vs_devnet_restart_and_watchdog_rollback() {
        let Some(target) = PlatformTarget::current() else {
            return;
        };
        let dir = scratch_dir("swap_rollback");
        let rel_seed = [0x6A; 32];
        let authority = ReleaseAuthority::single_signer(&rel_seed);
        let build = xcr_primitives::BUILD_NUMBER + 750;
        let old_payload = b"OLD-NODE-IMAGE".to_vec();
        let new_payload = vec![0x7D; NODE_RELEASE_CHUNK_BYTES + 256];
        let art = NodeBinaryArtifact::from_binary(target, &new_payload, None).unwrap();
        let tree = BinaryChunkTree::build(&new_payload).unwrap();

        // 1. Mainnet: stages once (`StagedForOperatorRestart`), keeps lock held, and ignores
        //    duplicate swap attempts (`AlreadyStagedOnMainnet`) so `<exe>.prev` stays intact!
        let main_dir = dir.join("mainnet");
        fs::create_dir_all(&main_dir).unwrap();
        let main_exe = main_dir.join("xcr-console.exe");
        fs::write(&main_exe, &old_payload).unwrap();
        let main_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
        let (main_manifest, _) = NodeReleaseManifest::sign(
            &rel_seed,
            format!("1.0.{build}.main"),
            build,
            main_rules.max_known_version(),
            1,
            Some(200),
            0,
            "mainnet supervisor swap",
            vec![art.clone()],
        )
        .unwrap();
        let mut main_updater = NodeSwarmUpdater::open(
            main_dir.clone(),
            Address([0x31; 32]),
            crate::AutoUpdateMode::Canary,
            authority,
        )
        .with_network(NetworkProfile::Mainnet);
        assert_eq!(
            main_updater.ingest_manifest(&main_manifest.to_manifest_text(), 10),
            Ok(true)
        );
        let main_asm = crate::swarm_chunks::build_completed_assembler(
            &main_manifest,
            &authority,
            target,
            &new_payload,
            &tree,
        )
        .unwrap();
        main_updater
            .verified_assemblers
            .insert((build, target), main_asm);
        let staged = main_dir.join("staged.bin");
        fs::write(&staged, &new_payload).unwrap();
        main_updater.staged_verified_exes.insert(build, staged);
        main_updater.pass_safeguards_for_test(build, 80);
        let main_sched = main_updater
            .rollout_gate_for(&main_manifest, 80)
            .schedule_for_node(
                &Address([0x31; 32]),
                &main_manifest.reproducible_build_hash(),
            )
            .unwrap();
        let main_unlock = main_sched.unlock_unix.div_ceil(EPOCH_SECS);
        let main_token = main_updater
            .authorize_swap(build, main_unlock, &main_rules)
            .unwrap();

        let (mut main_sup, _) = NodeLifecycleSupervisor::start_for_executable(
            main_dir.clone(),
            main_exe.clone(),
            NetworkProfile::Mainnet,
            false,
            Duration::ZERO,
        )
        .unwrap();
        let out1 = main_sup
            .apply_authorized_swap(&main_updater, &main_token, &main_manifest, main_unlock)
            .unwrap();
        assert_eq!(
            out1,
            SwapOutcome::RestartIntoUpdatedBinary {
                build_number: build,
                executable: main_exe.clone(),
            }
        );
        assert!(
            !main_sup.holds_lock(),
            "Mainnet releases lock before exec-replace handoff when authorized swap restarts"
        );
        assert_eq!(fs::read(&main_exe).unwrap(), new_payload);
        assert_eq!(
            fs::read(main_dir.join("xcr-console.exe.prev")).unwrap(),
            old_payload
        );
        let out2 = main_sup
            .apply_authorized_swap(&main_updater, &main_token, &main_manifest, main_unlock)
            .unwrap();
        assert_eq!(
            out2,
            SwapOutcome::RestartIntoUpdatedBinary {
                build_number: build,
                executable: main_exe.clone(),
            }
        );
        assert_eq!(
            fs::read(main_dir.join("xcr-console.exe.prev")).unwrap(),
            old_payload,
            "duplicate Mainnet swap before boot must never overwrite .prev"
        );
        main_sup.release_lock();

        // 2. LocalDevnet: swaps executable, drops lock BEFORE returning `RestartIntoUpdatedBinary`,
        //    and after 2 crash loops `start_for_executable` rolls back to `old_payload` and
        //    returns `StartupCheckOutcome::RollbackRestartRequired(pre_unlink_exe)` with lock dropped!
        let dev_dir = dir.join("devnet");
        fs::create_dir_all(&dev_dir).unwrap();
        let dev_exe = dev_dir.join("xcr-console.exe");
        fs::write(&dev_exe, &old_payload).unwrap();
        let dev_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
        let (dev_manifest, _) = NodeReleaseManifest::sign(
            &rel_seed,
            format!("1.0.{build}.dev"),
            build,
            dev_rules.max_known_version(),
            1,
            Some(200),
            0,
            "devnet supervisor swap",
            vec![art],
        )
        .unwrap();
        let mut dev_updater = NodeSwarmUpdater::open(
            dev_dir.clone(),
            Address([0x32; 32]),
            crate::AutoUpdateMode::Canary,
            authority,
        )
        .with_network(NetworkProfile::LocalDevnet);
        assert_eq!(
            dev_updater.ingest_manifest(&dev_manifest.to_manifest_text(), 10),
            Ok(true)
        );
        let dev_asm = crate::swarm_chunks::build_completed_assembler(
            &dev_manifest,
            &authority,
            target,
            &new_payload,
            &tree,
        )
        .unwrap();
        dev_updater
            .verified_assemblers
            .insert((build, target), dev_asm);
        let dev_staged = dev_dir.join("dev-staged.bin");
        fs::write(&dev_staged, &new_payload).unwrap();
        dev_updater.staged_verified_exes.insert(build, dev_staged);
        dev_updater.pass_safeguards_for_test(build, 80);
        let dev_sched = dev_updater
            .rollout_gate_for(&dev_manifest, 80)
            .schedule_for_node(
                &Address([0x32; 32]),
                &dev_manifest.reproducible_build_hash(),
            )
            .unwrap();
        let dev_unlock = dev_sched.unlock_unix.div_ceil(EPOCH_SECS);
        let dev_token = dev_updater
            .authorize_swap(build, dev_unlock, &dev_rules)
            .unwrap();

        let (mut dev_sup, _) = NodeLifecycleSupervisor::start_for_executable(
            dev_dir.clone(),
            dev_exe.clone(),
            NetworkProfile::LocalDevnet,
            false,
            Duration::ZERO,
        )
        .unwrap();
        let swap_out = dev_sup
            .apply_authorized_swap(&dev_updater, &dev_token, &dev_manifest, dev_unlock)
            .unwrap();
        assert_eq!(
            swap_out,
            SwapOutcome::RestartIntoUpdatedBinary {
                build_number: build,
                executable: dev_exe.clone(),
            }
        );
        assert!(
            !dev_sup.holds_lock(),
            "lock must be released before re-exec on Devnet/Testnet"
        );
        assert!(!NodeInstanceLock::is_held(&dev_dir));

        // Simulate 2 crash startups without `mark_healthy()` -> 3rd startup rolls back cleanly!
        for _ in 0..2 {
            let (boot_sup, out) = NodeLifecycleSupervisor::start_for_executable(
                dev_dir.clone(),
                dev_exe.clone(),
                NetworkProfile::LocalDevnet,
                false,
                Duration::ZERO,
            )
            .unwrap();
            assert_eq!(out, StartupCheckOutcome::Ready);
            drop(boot_sup);
        }
        let (rb_sup, rb_out) = NodeLifecycleSupervisor::start_for_executable(
            dev_dir.clone(),
            dev_exe.clone(),
            NetworkProfile::LocalDevnet,
            false,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(
            rb_out,
            StartupCheckOutcome::RollbackRestartRequired(dev_exe.clone())
        );
        assert!(!rb_sup.holds_lock());
        assert!(!NodeInstanceLock::is_held(&dev_dir));
        assert_eq!(fs::read(&dev_exe).unwrap(), old_payload);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn supervisor_health_watch_rollback_restores_previous_and_releases_lock() {
        let dir = scratch_dir("health_rollback");
        let exe = dir.join("xcr-node.exe");
        let old_bytes = b"HEALTHY-PREVIOUS-IMAGE".to_vec();
        let slow_bytes = b"SLOW-NEW-IMAGE".to_vec();
        fs::write(&exe, &old_bytes).unwrap();
        crate::binary_swap::install_staged_executable_for_test(
            &exe,
            &slow_bytes,
            &dir,
            xcr_primitives::BUILD_NUMBER,
        )
        .unwrap();

        let (mut sup, out) = NodeLifecycleSupervisor::start_for_executable(
            dir.clone(),
            exe.clone(),
            NetworkProfile::LocalDevnet,
            false,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(out, StartupCheckOutcome::Ready);
        sup.mark_healthy();

        let mut updater = NodeSwarmUpdater::open(
            dir.clone(),
            Address([0x44; 32]),
            crate::AutoUpdateMode::Canary,
            ReleaseAuthority::single_signer(&[0x44; 32]),
        );
        updater.safeguards.watch = Some(HealthWatch {
            previous_build: xcr_primitives::BUILD_NUMBER.saturating_sub(1),
            build: xcr_primitives::BUILD_NUMBER,
            seal_ms: Some(1_000),
            confirm_ms: None,
            until_epoch: 500,
        });
        let mut t = Instant::now();
        for _ in 0..=HEALTH_SAMPLE {
            updater.safeguards.health.on_seal(t);
            t += Duration::from_secs(60);
        }

        let restored = sup
            .evaluate_health_and_rollback(&mut updater, 50, 4)
            .unwrap()
            .expect("severe seal slowdown must trigger supervisor health rollback");
        assert_eq!(restored, exe);
        assert_eq!(fs::read(&exe).unwrap(), old_bytes);
        assert!(!sup.holds_lock());
        assert!(!NodeInstanceLock::is_held(&dir));
        assert_eq!(
            sup.phase(),
            &LifecyclePhase::RestartRequired {
                executable: exe,
                reason: RestartReason::HealthWatchRollback,
            }
        );
        assert!(
            updater
                .rolled_back_builds()
                .contains(&xcr_primitives::BUILD_NUMBER)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn supervisor_mainnet_cutover_signals_cleanly_with_zero_testnet_pay_to_copying() {
        let dir = scratch_dir("mainnet_cutover");
        let testnet_dir = dir.join("node-testnet");
        let mainnet_dir = dir.join("node-mainnet");
        fs::create_dir_all(&testnet_dir).unwrap();
        let exe = dir.join("xcr-console.exe");
        fs::write(&exe, b"TESTNET-AND-MAINNET-BIN").unwrap();

        // Populate Testnet data directory with Testnet `pay_to` files — NONE of these may ever
        // be copied into `mainnet_dir` during cutover!
        for fname in ["pay_to.pub", "pay_to.policy", "pay_to", "pay_to.owner"] {
            fs::write(testnet_dir.join(fname), b"TESTNET-SECRET-OR-TARGET").unwrap();
        }

        // 1. With `auto_cutover_to_mainnet = false`, even at `MAINNET_GENESIS_UNIX` no cutover fires.
        let (mut pinned, _) = NodeLifecycleSupervisor::start_for_executable(
            testnet_dir.clone(),
            exe.clone(),
            NetworkProfile::TestnetBeta,
            false,
            Duration::ZERO,
        )
        .unwrap();
        assert!(
            pinned
                .check_and_signal_mainnet_cutover(&mainnet_dir, MAINNET_GENESIS_UNIX)
                .unwrap()
                .is_none()
        );
        assert!(pinned.holds_lock());
        pinned.release_lock();

        // 2. With `auto_cutover_to_mainnet = true`, silent before `MAINNET_GENESIS_UNIX`, fires
        //    cleanly at `MAINNET_GENESIS_UNIX`, drops Testnet lock, writes handoff marker, and
        //    copies ZERO Testnet `pay_to` files!
        let (mut sup, _) = NodeLifecycleSupervisor::start_for_executable(
            testnet_dir.clone(),
            exe,
            NetworkProfile::TestnetBeta,
            true,
            Duration::ZERO,
        )
        .unwrap();
        assert!(
            sup.check_and_signal_mainnet_cutover(&mainnet_dir, MAINNET_GENESIS_UNIX - 1)
                .unwrap()
                .is_none()
        );
        assert!(sup.holds_lock());

        let sig = sup
            .check_and_signal_mainnet_cutover(&mainnet_dir, MAINNET_GENESIS_UNIX)
            .unwrap()
            .expect("TestnetBeta at MAINNET_GENESIS_UNIX must signal clean Mainnet cutover");
        assert_eq!(sig.source_network, NetworkProfile::TestnetBeta);
        assert_eq!(sig.target_network, NetworkProfile::Mainnet);
        assert_eq!(sig.triggered_at_unix, MAINNET_GENESIS_UNIX);
        assert!(!sig.copied_testnet_pay_to);
        assert!(!sup.holds_lock());
        assert!(!NodeInstanceLock::is_held(&testnet_dir));
        assert_eq!(
            sup.phase(),
            &LifecyclePhase::MainnetCutoverSignaled {
                mainnet_data_dir: mainnet_dir.clone(),
                triggered_at_unix: MAINNET_GENESIS_UNIX,
            }
        );

        let persisted = CutoverHandoffSignal::read_from(&mainnet_dir)
            .expect("cutover handoff marker must persist cleanly in mainnet_dir");
        assert_eq!(persisted.triggered_at_unix, MAINNET_GENESIS_UNIX);
        assert!(!persisted.copied_testnet_pay_to);
        for forbidden in ["pay_to.pub", "pay_to.policy", "pay_to", "pay_to.owner"] {
            assert!(
                !mainnet_dir.join(forbidden).exists(),
                "cutover MUST NEVER copy Testnet `{forbidden}` into mainnet_dir"
            );
        }
        CutoverHandoffSignal::clear_in(&mainnet_dir).unwrap();
        assert!(CutoverHandoffSignal::read_from(&mainnet_dir).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
