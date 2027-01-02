// SPDX-License-Identifier: AGPL-3.0-only
//! Local Credits mesh node & PoNC miner lifecycle manager.
//!
//! Fixes both WIP state-machine bugs:
//! 1. Duress decoy lock/unlock snapshots and cleanly restores `xcr_node::is_local_mining_enabled()`
//!    and `xcr_node::current_local_mining_schedule()`.
//! 2. `toggle_mining_only()` flips `ValidateOnly <-> MineAndValidate` (or `Off -> MineAndValidate`)
//!    without ever killing a running `ValidateOnly` node.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_console_node::{Layout, NodeStatus, Via};
use xcr_console_sys::sanitize_terminal_text;
use xcr_node::{LocalNodeTelemetrySnapshot, MiningSchedule};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::Address;

use crate::domain::state::{
    CpuPreset, FeeMarketSummary, LocalNodeRpcSummary, LogRow, MiningScheduleUi, NodeRunMode,
    NodeUpdateSummary, ReadinessCheckRow, format_xcr_bits_u128,
};

const READINESS_POLL_INTERVAL: Duration = Duration::from_secs(15);
const RPC_QUERY_TIMEOUT: Duration = Duration::from_millis(500);
const LOG_TAIL_LINES: usize = 120;

/// Saved mining runtime settings captured when entering duress decoy mode so exiting
/// duress restores the user's exact pre-duress mining enabled flag & schedule (Bug 1 fix).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavedMiningRuntimeState {
    pub run_mode: NodeRunMode,
    pub mining_enabled: bool,
    pub schedule: Option<MiningSchedule>,
}

struct InProcessNode {
    stop_flag: Arc<AtomicBool>,
    handle: JoinHandle<()>,
    network: NetworkProfile,
}

/// Output of one non-blocking local node & telemetry poll tick.
#[derive(Clone, Debug)]
pub struct NodePollResult {
    pub node_status: NodeStatus,
    pub local_telemetry: Option<LocalNodeTelemetrySnapshot>,
    pub rpc_summary: Option<LocalNodeRpcSummary>,
    pub fee_market: Option<FeeMarketSummary>,
    pub update_status: Option<NodeUpdateSummary>,
    pub readiness_checks: Vec<ReadinessCheckRow>,
    pub all_ready: bool,
    pub logs: Vec<LogRow>,
    pub account_balance: Option<xcr_console_node::Account>,
    pub mining_active_now: bool,
    pub hashrate_hps: u64,
    pub epoch_weight: u64,
    pub miner_threads: usize,
}

/// Owns the local node run mode, CPU preset, daily mining schedule, duress save/restore state,
/// and optional in-process mesh node thread.
pub struct NodeManager {
    run_mode: NodeRunMode,
    cpu_preset: CpuPreset,
    schedule: MiningScheduleUi,
    in_process: Option<InProcessNode>,
    saved_duress_mining: Option<SavedMiningRuntimeState>,
    last_readiness_at: Option<Instant>,
    cached_readiness: (Vec<ReadinessCheckRow>, bool),
}

impl Default for NodeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeManager {
    pub fn new() -> Self {
        Self {
            run_mode: NodeRunMode::Off,
            cpu_preset: CpuPreset::Balanced,
            schedule: MiningScheduleUi::default(),
            in_process: None,
            saved_duress_mining: None,
            last_readiness_at: None,
            cached_readiness: (Vec::new(), false),
        }
    }

    pub const fn run_mode(&self) -> NodeRunMode {
        self.run_mode
    }

    pub const fn cpu_preset(&self) -> CpuPreset {
        self.cpu_preset
    }

    pub const fn schedule(&self) -> MiningScheduleUi {
        self.schedule
    }

    pub fn is_duress_isolated(&self) -> bool {
        self.saved_duress_mining.is_some()
    }

    pub fn saved_duress_state(&self) -> Option<SavedMiningRuntimeState> {
        self.saved_duress_mining
    }

    /// Pure state transition for `toggle_mining_only` (Bug 2 fix):
    /// - `MineAndValidate` -> `ValidateOnly` (keeps node running!)
    /// - `ValidateOnly` -> `MineAndValidate` (resumes mining without restarting node!)
    /// - `Off` -> `MineAndValidate`
    pub const fn next_mode_for_mining_toggle(current: NodeRunMode) -> NodeRunMode {
        match current {
            NodeRunMode::MineAndValidate => NodeRunMode::ValidateOnly,
            NodeRunMode::ValidateOnly | NodeRunMode::Off => NodeRunMode::MineAndValidate,
        }
    }

    /// Applies `self.run_mode`, `self.cpu_preset`, and `self.schedule` directly to `xcr_node`
    /// runtime atomics (zero node restart required).
    pub fn apply_runtime_controls(&self) {
        xcr_node::set_ponc_miner_threads(self.cpu_preset.thread_count());
        match self.run_mode {
            NodeRunMode::Off | NodeRunMode::ValidateOnly => {
                xcr_node::set_local_mining_enabled(false);
                xcr_node::set_local_mining_schedule(None);
            }
            NodeRunMode::MineAndValidate => {
                xcr_node::set_local_mining_enabled(true);
                xcr_node::set_local_mining_schedule(self.schedule.to_schedule());
            }
        }
    }

    /// Transitions to an explicit 3-state [`NodeRunMode`].
    ///
    /// When `allow_spawn` is `true`, starts or stops the in-process local mesh node accordingly;
    /// when transitioning between `ValidateOnly` and `MineAndValidate`, the running node is
    /// NEVER stopped or restarted.
    pub fn set_run_mode(
        &mut self,
        mode: NodeRunMode,
        layout: &Layout,
        allow_spawn: bool,
    ) -> Result<(), String> {
        self.run_mode = mode;
        self.apply_runtime_controls();

        if !allow_spawn {
            return Ok(());
        }

        match mode {
            NodeRunMode::Off => {
                self.stop_cleanly(layout);
                Ok(())
            }
            NodeRunMode::ValidateOnly | NodeRunMode::MineAndValidate => {
                self.ensure_in_process_running(layout)
            }
        }
    }

    /// Toggles mining on/off without ever stopping a running `ValidateOnly` node (Bug 2 fix).
    pub fn toggle_mining_only(
        &mut self,
        layout: &Layout,
        allow_spawn: bool,
    ) -> Result<NodeRunMode, String> {
        let next = Self::next_mode_for_mining_toggle(self.run_mode);
        self.set_run_mode(next, layout, allow_spawn)?;
        Ok(next)
    }

    /// Updates the CPU mining preset immediately without restarting the node.
    pub fn set_cpu_preset(&mut self, preset: CpuPreset) {
        self.cpu_preset = preset;
        xcr_node::set_ponc_miner_threads(preset.thread_count());
    }

    /// Updates the daily local-time mining schedule immediately without restarting the node.
    pub fn set_mining_schedule(&mut self, schedule: MiningScheduleUi) {
        self.schedule = schedule;
        if self.run_mode == NodeRunMode::MineAndValidate {
            xcr_node::set_local_mining_schedule(schedule.to_schedule());
        }
    }

    /// Saves the current `xcr_node` mining enabled & schedule state and pauses local mining
    /// during duress decoy mode (Bug 1 fix).
    pub fn enter_duress_isolation(&mut self) {
        if self.saved_duress_mining.is_none() {
            self.saved_duress_mining = Some(SavedMiningRuntimeState {
                run_mode: self.run_mode,
                mining_enabled: xcr_node::is_local_mining_enabled(),
                schedule: xcr_node::current_local_mining_schedule(),
            });
        }
        xcr_node::set_local_mining_enabled(false);
        xcr_node::set_local_mining_schedule(None);
    }

    /// Restores the exact mining enabled flag, schedule, and run mode captured before duress
    /// decoy mode was entered (Bug 1 fix).
    pub fn exit_duress_isolation(&mut self) {
        if let Some(saved) = self.saved_duress_mining.take() {
            self.run_mode = saved.run_mode;
            xcr_node::set_local_mining_enabled(saved.mining_enabled);
            xcr_node::set_local_mining_schedule(saved.schedule);
            if let Some(sched) = saved.schedule {
                self.schedule = MiningScheduleUi {
                    enabled: true,
                    start_minute: sched.start_minute,
                    end_minute: sched.end_minute,
                };
            }
        }
    }

    /// Ensures a local node is running for `layout`. If an external daemon already holds the
    /// directory's RPC/lock, attaches cleanly instead of spawning a duplicate.
    fn ensure_in_process_running(&mut self, layout: &Layout) -> Result<(), String> {
        let target_net = layout.network_profile();

        if let Some(ref node) = self.in_process {
            if !node.handle.is_finished() && node.network == target_net {
                return Ok(());
            }
            self.stop_in_process_thread();
        }

        // If an external `xcr-console` node is already live for this layout, reuse it cleanly.
        let st = xcr_console_node::status_at(layout);
        if st.running || xcr_console_node::is_node_lock_held(&layout.node_dir()) {
            return Ok(());
        }

        layout
            .ensure_dirs()
            .map_err(|e| format!("Failed creating node directories: {e}"))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let layout_bg = layout.clone();
        let handle = thread::Builder::new()
            .name("xcr-desktop-node".to_owned())
            .spawn(move || {
                let _ = xcr_console_node::run_at_with_stop_flag(&layout_bg, stop_bg);
            })
            .map_err(|e| format!("Failed spawning local node thread: {e}"))?;

        self.in_process = Some(InProcessNode {
            stop_flag,
            handle,
            network: target_net,
        });
        Ok(())
    }

    /// Cleanly stops any in-process local node/miner thread on quit or mode change to `Off`.
    pub fn stop_cleanly(&mut self, layout: &Layout) {
        xcr_node::set_local_mining_enabled(false);
        xcr_node::set_local_mining_schedule(None);
        if self.in_process.is_some() {
            self.stop_in_process_thread();
        } else {
            let st = xcr_console_node::status_at(layout);
            if st.running {
                let _ = xcr_console_node::stop_at(layout);
            }
        }
    }

    fn stop_in_process_thread(&mut self) {
        if let Some(node) = self.in_process.take() {
            node.stop_flag.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !node.handle.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(25));
            }
            if node.handle.is_finished() {
                let _ = node.handle.join();
            }
        }
    }

    /// Polls live in-process telemetry, local RPC summaries, readiness checks, and recent logs.
    pub fn poll(
        &mut self,
        layout: &Layout,
        active_addr: Option<&Address>,
        force_readiness: bool,
    ) -> NodePollResult {
        let network = layout.network_profile();
        let local_telemetry = xcr_node::current_local_node_telemetry(network);
        let live = xcr_console_node::fetch_snapshot(layout, active_addr);

        let mut node_status = live.node_status;
        if let Some(ref in_proc) = self.in_process
            && !in_proc.handle.is_finished()
        {
            node_status.running = true;
            if node_status.pid.is_none() {
                node_status.pid = Some(std::process::id());
            }
        }

        let rpc_addr = node_status
            .rpc
            .or_else(|| xcr_console_node::local_rpc(layout).ok());
        if node_status.rpc.is_none() {
            node_status.rpc = rpc_addr;
        }

        let (fee_market, work_credit_rate, state_commitment_epoch, locator_count, update_status) =
            match rpc_addr {
                Some(addr) => poll_local_rpc_extras(addr),
                None => (None, None, None, 0, None),
            };

        let rpc_summary = live.net.map(|net| LocalNodeRpcSummary {
            epoch: net.epoch,
            connected_peers: net.peers,
            active_miners: net.miners,
            finalized_tx_count: net.payments,
            supply_xcr: format_xcr_bits_u128(net.supply_bits),
            burned_xcr: format_xcr_bits_u128(net.burned_bits),
            work_credit_rate,
            state_commitment_epoch,
            transport_locator_count: locator_count,
            via_label: match live.via {
                Some(Via::Local) => "Local Node".to_owned(),
                Some(Via::Seed) => "Seed Peer".to_owned(),
                _ => "Offline".to_owned(),
            },
        });

        let readiness_due = force_readiness
            || self
                .last_readiness_at
                .is_none_or(|t| t.elapsed() >= READINESS_POLL_INTERVAL);
        if readiness_due {
            let report = xcr_console_node::check_readiness(layout);
            let rows = report
                .checks
                .into_iter()
                .map(|c| ReadinessCheckRow {
                    label: c.label.to_owned(),
                    ok: c.ok,
                    detail: sanitize_terminal_text(&c.detail),
                })
                .collect();
            self.cached_readiness = (rows, report.all_ready);
            self.last_readiness_at = Some(Instant::now());
        }

        let raw_logs = if live.log_lines.is_empty() {
            xcr_console_node::tail_log_lines(layout, LOG_TAIL_LINES)
        } else {
            live.log_lines
        };
        let logs = raw_logs
            .into_iter()
            .map(|line| {
                let clean = sanitize_terminal_text(&line);
                let level = classify_log_level(&clean).to_owned();
                LogRow { line: clean, level }
            })
            .collect();

        let mining_active_now = self.run_mode == NodeRunMode::MineAndValidate
            && self.saved_duress_mining.is_none()
            && xcr_node::is_local_mining_active_now();

        NodePollResult {
            node_status,
            local_telemetry,
            rpc_summary,
            fee_market,
            update_status,
            readiness_checks: self.cached_readiness.0.clone(),
            all_ready: self.cached_readiness.1,
            logs,
            account_balance: live.account,
            mining_active_now,
            hashrate_hps: xcr_node::local_ponc_hashrate_hps(),
            epoch_weight: xcr_node::local_ponc_epoch_weight(),
            miner_threads: xcr_node::current_ponc_miner_threads(),
        }
    }
}

fn poll_local_rpc_extras(
    rpc_addr: SocketAddr,
) -> (
    Option<FeeMarketSummary>,
    Option<String>,
    Option<u64>,
    usize,
    Option<NodeUpdateSummary>,
) {
    let fee_market = xcr_wallet::node_rpc::cli_get_fee_market(rpc_addr)
        .ok()
        .map(|fm| FeeMarketSummary {
            epoch: fm.epoch.0,
            elastic_active: fm.elastic_active,
            base_fee_xcr: format_xcr_bits_u128(fm.base_fee.bits()),
            fast_pay_min_xcr: format_xcr_bits_u128(fm.fast_pay_min_fee.bits()),
            contract_min_xcr: format_xcr_bits_u128(fm.contract_min_fee.bits()),
            pool_min_xcr: format_xcr_bits_u128(fm.pool_min_fee.bits()),
        });

    let work_credit_rate = xcr_wallet::node_rpc::cli_get_work_credit_rate(rpc_addr)
        .ok()
        .map(|wr| {
            let whole = wr.work_per_credit_micros_ema / 1_000_000;
            let frac = (wr.work_per_credit_micros_ema % 1_000_000) / 10_000;
            format!("{whole}.{frac:02} work/XCR")
        });

    let state_commitment_epoch = xcr_wallet::node_rpc::cli_get_state_commitment(rpc_addr)
        .ok()
        .map(|sc| sc.epoch.0);

    let locator_count = xcr_wallet::node_rpc::cli_get_transport_locators(None, rpc_addr)
        .map_or(0, |v| v.len());

    let update_status = xcr_p2p::rpc_call(
        rpc_addr,
        &NodeRpcRequest::GetNodeUpdateStatus,
        RPC_QUERY_TIMEOUT,
    )
    .ok()
    .and_then(|resp| match resp {
        NodeRpcResponse::NodeUpdateStatus(st) => Some(NodeUpdateSummary {
            current_build: st.current_build,
            current_version: sanitize_terminal_text(&st.current_version),
            latest_seen_build: st.latest_seen_build,
            staged_ready_build: st.staged_ready_build,
            auto_update_mode: sanitize_terminal_text(&st.auto_update_mode),
            canary_wave: sanitize_terminal_text(&st.canary_wave),
            peers_ahead_count: u64::from(st.peers_ahead_count),
            total_peers: u64::from(st.total_peers),
        }),
        _ => None,
    });

    (
        fee_market,
        work_credit_rate,
        state_commitment_epoch,
        locator_count,
        update_status,
    )
}

fn classify_log_level(line: &str) -> &'static str {
    let upper = line.to_ascii_uppercase();
    if upper.contains("ERROR") || upper.contains("FATAL") || upper.contains("ALERT") {
        "ERROR"
    } else if upper.contains("WARN") {
        "WARN"
    } else {
        "INFO"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use xcr_console_node::TempLayout;

    // Serialize tests that touch process-global `xcr_node` mining atomics.
    static MINING_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn toggle_mining_only_never_stops_validate_only_node() {
        let _guard = MINING_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tmp = TempLayout::new("node-mgr-toggle");
        let mut mgr = NodeManager::new();

        // Start in Off -> toggle -> MineAndValidate.
        let m1 = mgr
            .toggle_mining_only(&tmp.layout, false)
            .expect("off -> mine");
        assert_eq!(m1, NodeRunMode::MineAndValidate);
        assert!(xcr_node::is_local_mining_enabled());

        // MineAndValidate -> toggle -> ValidateOnly (keeps node running, never Off!).
        let m2 = mgr
            .toggle_mining_only(&tmp.layout, false)
            .expect("mine -> validate");
        assert_eq!(m2, NodeRunMode::ValidateOnly);
        assert!(m2.keeps_node_running());
        assert!(!xcr_node::is_local_mining_enabled());

        // ValidateOnly -> toggle -> MineAndValidate (never Off!).
        let m3 = mgr
            .toggle_mining_only(&tmp.layout, false)
            .expect("validate -> mine");
        assert_eq!(m3, NodeRunMode::MineAndValidate);
        assert!(xcr_node::is_local_mining_enabled());
    }

    #[test]
    fn duress_enter_and_exit_restores_saved_mining_enabled_and_schedule() {
        let _guard = MINING_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tmp = TempLayout::new("node-mgr-duress");
        let mut mgr = NodeManager::new();

        let sched = MiningScheduleUi {
            enabled: true,
            start_minute: MiningSchedule::OVERNIGHT.start_minute,
            end_minute: MiningSchedule::OVERNIGHT.end_minute,
        };
        mgr.set_mining_schedule(sched);
        mgr.set_run_mode(NodeRunMode::MineAndValidate, &tmp.layout, false)
            .expect("set mine mode");

        assert!(xcr_node::is_local_mining_enabled());
        assert_eq!(
            xcr_node::current_local_mining_schedule(),
            Some(MiningSchedule::OVERNIGHT)
        );

        // Enter duress isolation: mining runtime paused, prior state preserved.
        mgr.enter_duress_isolation();
        assert!(mgr.is_duress_isolated());
        assert!(!xcr_node::is_local_mining_enabled());
        assert_eq!(xcr_node::current_local_mining_schedule(), None);

        // Calling enter_duress_isolation a second time must NOT overwrite saved state with false/None.
        mgr.enter_duress_isolation();
        assert_eq!(
            mgr.saved_duress_state(),
            Some(SavedMiningRuntimeState {
                run_mode: NodeRunMode::MineAndValidate,
                mining_enabled: true,
                schedule: Some(MiningSchedule::OVERNIGHT),
            })
        );

        // Exit duress isolation: exact enabled flag & schedule restored!
        mgr.exit_duress_isolation();
        assert!(!mgr.is_duress_isolated());
        assert_eq!(mgr.run_mode(), NodeRunMode::MineAndValidate);
        assert!(xcr_node::is_local_mining_enabled());
        assert_eq!(
            xcr_node::current_local_mining_schedule(),
            Some(MiningSchedule::OVERNIGHT)
        );
    }
}
