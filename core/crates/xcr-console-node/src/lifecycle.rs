// SPDX-License-Identifier: Apache-2.0
//! Start, stop, and inspect the local Credits node without spawning OS utility subprocesses.

use std::fs;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_node::{MeshPeerConfig, RewardTarget};

use crate::headless;
use crate::layout::{self, Layout};

/// Shown when a wallet command needs the local node and it is not running.
pub const START_NODE: &str =
    "Miner/node is not running. Switch to Miner / Node [Tab] and press [1] Start.";

/// Snapshot of local node state. `rpc` is the local wallet port while the process is alive.
#[derive(Clone, Debug)]
pub struct NodeStatus {
    pub running: bool,
    pub pid: Option<u32>,
    pub network: String,
    pub reward_line: String,
    pub rpc: Option<SocketAddr>,
}

/// Maximum total wall-clock wait when resolving DNS seed hostnames at startup.
pub const SEED_DNS_TIMEOUT: Duration = Duration::from_millis(1_500);

/// Entrypoint for `xcr-console run`. Blocks until shut down or terminated.
pub fn run_blocking() -> Result<(), String> {
    run_at(&Layout::from_env())
}

pub(crate) const fn to_node_network(network: NetworkProfile) -> xcr_node::NetworkProfile {
    match network {
        NetworkProfile::Mainnet => xcr_node::NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta => xcr_node::NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet => xcr_node::NetworkProfile::LocalDevnet,
    }
}

pub fn run_at(layout: &Layout) -> Result<(), String> {
    let mut prepared = prepare(layout)?;
    if headless::configure_runtime_and_watchdog(
        &prepared.cfg.mesh.data_dir,
        &mut prepared.cfg.mesh.seed_peers,
        prepared.cfg.mesh.bind_addr,
        layout.network_profile(),
        None,
    )
    .is_err()
    {
        return Err("node startup aborted by runtime configuration or boot watchdog".to_owned());
    }
    println!("xcr-console is running on {}.", prepared.cfg.network_name);
    println!("{}", prepared.reward_line);
    let _ = io::stdout().flush();
    xcr_node::run_mesh_peer(prepared.cfg.mesh).map_err(|e| e.to_string())
}

struct Prepared {
    cfg: PreparedConfig,
    reward_line: String,
}

struct PreparedConfig {
    mesh: MeshPeerConfig,
    network_name: String,
}

fn prepare(layout: &Layout) -> Result<Prepared, String> {
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let network = layout.network_profile();
    let devnet = network == NetworkProfile::LocalDevnet;
    let reward_line = reward_target_line(layout);
    Ok(Prepared {
        cfg: PreparedConfig {
            mesh: MeshPeerConfig {
                network: to_node_network(network),
                bind_addr: select_bind_addr(9501),
                data_dir: layout.node_dir(),
                seed_peers: seed_peers(network),
                min_quorum_peers: if devnet { 1 } else { 3 },
                epoch_interval: Duration::from_secs(if devnet { 1 } else { 60 }),
                rules: None,
            },
            network_name: layout.network_name(),
        },
        reward_line,
    })
}

fn probe_v4_bind(port: u16) -> bool {
    std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).is_ok()
}

fn probe_v6_dual_stack_bind(port: u16) -> bool {
    xcr_p2p::DatagramEndpoint::bind(
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
        0,
        Duration::from_millis(1),
    )
    .is_ok()
}

/// Selects a UDP bind address preferring dual-stack IPv6 `[::]:preferred_port`, falling back to
/// IPv4 `0.0.0.0:preferred_port` on IPv4-only hosts, then ports `9502..=9510` (or `+1..=+9`) when
/// `preferred_port` is occupied on either IPv6 or IPv4, and finally ephemeral port `0`.
pub fn select_bind_addr(preferred_port: u16) -> SocketAddr {
    let v6_supported = probe_v6_dual_stack_bind(0);
    if preferred_port > 0 {
        let mut candidates = Vec::with_capacity(10);
        candidates.push(preferred_port);
        if preferred_port == 9501 {
            candidates.extend(9502..=9510);
        } else {
            for delta in 1..=9u16 {
                if let Some(next_port) = preferred_port.checked_add(delta) {
                    candidates.push(next_port);
                }
            }
        }
        for port in candidates {
            if v6_supported {
                // Verify both `0.0.0.0:port` and `[::]:port` are unoccupied because Winsock allows
                // `AF_INET` and `AF_INET6` wildcard binds on the same port without `SO_EXCLUSIVEADDRUSE`.
                if probe_v4_bind(port) && probe_v6_dual_stack_bind(port) {
                    return SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
                }
            } else if probe_v4_bind(port) {
                return SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
            }
        }
    }
    if v6_supported {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }
}

pub fn seed_peers(network: NetworkProfile) -> Vec<SocketAddr> {
    let specs: &[&str] = match network {
        NetworkProfile::TestnetBeta => xcr_consensus::TESTNET_SEED_NODES,
        NetworkProfile::Mainnet => xcr_consensus::MAINNET_SEED_NODES,
        NetworkProfile::LocalDevnet => &[],
    };
    resolve_seed_specs_bounded(specs, SEED_DNS_TIMEOUT)
}

pub(crate) fn resolve_seed_specs_bounded(specs: &[&str], timeout: Duration) -> Vec<SocketAddr> {
    resolve_seed_specs_with(specs, timeout, |spec| {
        spec.to_socket_addrs()
            .map(Iterator::collect)
            .unwrap_or_default()
    })
}

fn resolve_seed_specs_with<F>(specs: &[&str], timeout: Duration, resolver: F) -> Vec<SocketAddr>
where
    F: Fn(&str) -> Vec<SocketAddr> + Send + Sync + Clone + 'static,
{
    if specs.is_empty() {
        return Vec::new();
    }
    let mut slots: Vec<Option<Vec<SocketAddr>>> = vec![None; specs.len()];
    let mut dns_jobs: Vec<(usize, String)> = Vec::new();
    for (idx, &raw) in specs.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            slots[idx] = Some(Vec::new());
        } else if let Ok(literal) = trimmed.parse::<SocketAddr>() {
            slots[idx] = Some(vec![literal]);
        } else {
            dns_jobs.push((idx, trimmed.to_owned()));
        }
    }
    if !dns_jobs.is_empty() {
        let (tx, rx) = mpsc::channel::<(usize, Vec<SocketAddr>)>();
        let pending = dns_jobs.len();
        for (idx, host_spec) in dns_jobs {
            let worker_tx = tx.clone();
            let worker_resolver = resolver.clone();
            let _ = std::thread::spawn(move || {
                let resolved = worker_resolver(&host_spec);
                let _ = worker_tx.send((idx, resolved));
            });
        }
        drop(tx);
        let deadline = Instant::now() + timeout;
        let mut done = 0usize;
        while done < pending {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            match rx.recv_timeout(deadline - now) {
                Ok((idx, addrs)) => {
                    if idx < slots.len() {
                        slots[idx] = Some(addrs);
                    }
                    done += 1;
                }
                Err(_) => break,
            }
        }
    }
    let mut peers = Vec::new();
    for resolved in slots.into_iter().flatten() {
        for addr in resolved {
            if !peers.contains(&addr) {
                peers.push(addr);
            }
        }
    }
    peers
}

fn format_reward_target_label(target: &RewardTarget) -> String {
    match target {
        RewardTarget::Handle(h) => format!("@{h}.xcr"),
        RewardTarget::Pubkey(pk) => xcr_node::format_node_payable_address(&pk.to_address()),
    }
}

pub(crate) fn describe_reward_routing(node_dir: &Path) -> String {
    if let Ok(Some(policy)) = xcr_node::load_reward_policy_from_dir(node_dir) {
        if policy.targets.len() == 1 {
            return match &policy.targets[0].target {
                RewardTarget::Handle(h) => {
                    format!("Rewards go to @{h}.xcr (signed policy).")
                }
                RewardTarget::Pubkey(pk) => {
                    let address = xcr_node::format_node_payable_address(&pk.to_address());
                    format!("Rewards go to the wallet {address} (signed policy).")
                }
            };
        }
        let total_weight: u64 = policy.targets.iter().map(|t| u64::from(t.weight)).sum();
        if total_weight > 0 {
            let parts: Vec<String> = policy
                .targets
                .iter()
                .map(|spec| {
                    let label = format_reward_target_label(&spec.target);
                    let bps = (u64::from(spec.weight) * 10_000 + total_weight / 2) / total_weight;
                    if bps.is_multiple_of(100) {
                        format!("{label} ({}%)", bps / 100)
                    } else {
                        format!("{label} ({}.{:02}%)", bps / 100, bps % 100)
                    }
                })
                .collect();
            return format!("Rewards split across {}.", parts.join(", "));
        }
    }
    match xcr_node::read_pay_to_target(node_dir) {
        Some(RewardTarget::Handle(h)) => format!("Rewards go to @{h}.xcr."),
        Some(RewardTarget::Pubkey(pk)) => {
            let address = xcr_node::format_node_payable_address(&pk.to_address());
            format!("Rewards go to the wallet {address}.")
        }
        None => "Rewards go to the node's own wallet.".to_owned(),
    }
}

fn reward_target_line(layout: &Layout) -> String {
    describe_reward_routing(&layout.node_dir())
}

/// Spawns `xcr-console run` detached. Returns an existing live pid without starting a duplicate.
pub fn start_detached(exe: &Path) -> Result<u32, String> {
    start_detached_at(&Layout::from_env(), exe)
}

pub fn start_detached_at(layout: &Layout, exe: &Path) -> Result<u32, String> {
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    if let Some(pid) = live_pid(layout) {
        return Ok(pid);
    }
    let resolved = resolve_node_exe(exe);
    let child = spawn_detached(&resolved, layout)?;
    let pid = child.id();
    std::thread::spawn(move || {
        let mut child = child;
        let _ = child.wait();
    });
    layout.write_pid(pid).map_err(|e| {
        format!("xcr-console started (pid {pid}) but its pid could not be recorded: {e}")
    })?;
    Ok(pid)
}

fn resolve_node_exe(exe: &Path) -> PathBuf {
    let stem = exe
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if matches!(
        stem.as_str(),
        "xcr-console" | "xcr-console-node" | "xcr-tui-node"
    ) {
        return exe.to_path_buf();
    }

    #[cfg(windows)]
    const CANDIDATES: &[&str] = &[
        "xcr-console.exe",
        "xcr-console",
        "xcr-tui-node.exe",
        "xcr-tui-node",
    ];
    #[cfg(not(windows))]
    const CANDIDATES: &[&str] = &[
        "xcr-console",
        "xcr-tui-node",
        "xcr-console.exe",
        "xcr-tui-node.exe",
    ];

    if exe.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
        for name in CANDIDATES {
            let candidate = exe.with_file_name(name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    exe.to_path_buf()
}

fn spawn_detached(exe: &Path, layout: &Layout) -> Result<Child, String> {
    #[cfg(windows)]
    {
        match spawn_child(exe, layout, true) {
            Ok(child) => Ok(child),
            Err(_) => {
                spawn_child(exe, layout, false).map_err(|e| format!("could not start node: {e}"))
            }
        }
    }
    #[cfg(not(windows))]
    {
        spawn_child(exe, layout, false).map_err(|e| format!("could not start node: {e}"))
    }
}

fn open_owner_only_log(path: &Path) -> io::Result<fs::File> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is not a regular file", path.display()),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match xcr_secrets::create_new_owner_only_file(path) {
                Ok(_created) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    if !fs::symlink_metadata(path)?.file_type().is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("{} is not a regular file", path.display()),
                        ));
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(e) => return Err(e),
    }
    let file = fs::OpenOptions::new().append(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn spawn_child(exe: &Path, layout: &Layout, breakaway: bool) -> io::Result<Child> {
    let log = open_owner_only_log(&layout.log_file())?;
    let log_err = log.try_clone()?;
    let mut cmd = Command::new(exe);
    cmd.arg("run")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .current_dir(&layout.root);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let _ = breakaway;
        let _ = cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        let mut flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP;
        if breakaway {
            flags |= CREATE_BREAKAWAY_FROM_JOB;
        }
        let _ = cmd.creation_flags(flags);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = breakaway;
    }
    cmd.spawn()
}

/// Stops the recorded node process gracefully via `ShutdownDaemon` RPC (with native OS termination fallback).
pub fn stop() -> Result<String, String> {
    stop_at(&Layout::from_env())
}

pub fn stop_at(layout: &Layout) -> Result<String, String> {
    let data_pid_file = layout.node_dir().join("node.pid");
    let pid_opt = live_pid(layout);

    if pid_opt.is_none() {
        let _ = layout.clear_pid();
        let _ = fs::remove_file(&data_pid_file);
        // Even if no PID file is present (e.g. external node), attempt clean `ShutdownDaemon` RPC.
        if let Some(addr) = live_external_rpc(layout)
            && let Some(token) = xcr_secrets::read_admin_token(&layout.node_dir())
        {
            let req = xcr_p2p::NodeRpcRequest::WithAdminToken {
                token,
                inner: Box::new(xcr_p2p::NodeRpcRequest::ShutdownDaemon),
            };
            if matches!(
                xcr_p2p::rpc_call(addr, &req, Duration::from_millis(600)),
                Ok(xcr_p2p::NodeRpcResponse::AckShutdown)
            ) {
                return Ok("Stopped xcr-console node via ShutdownDaemon RPC.".to_owned());
            }
        }
        return Ok("The node is stopped.".to_owned());
    }

    let pid = pid_opt.expect("checked Some above");
    let mut rpc_acked = false;
    if let Some(addr) = rpc_addr(layout)
        && let Some(token) = xcr_secrets::read_admin_token(&layout.node_dir())
    {
        let req = xcr_p2p::NodeRpcRequest::WithAdminToken {
            token,
            inner: Box::new(xcr_p2p::NodeRpcRequest::ShutdownDaemon),
        };
        if matches!(
            xcr_p2p::rpc_call(addr, &req, Duration::from_millis(600)),
            Ok(xcr_p2p::NodeRpcResponse::AckShutdown)
        ) {
            rpc_acked = true;
            if wait_for_exit(pid, Duration::from_millis(900)) {
                let _ = layout.clear_pid();
                let _ = fs::remove_file(&data_pid_file);
                return Ok(format!("Stopped xcr-console node (pid {pid})."));
            }
        }
    }

    let terminated = xcr_console_sys::terminate_process(pid);
    if terminated || rpc_acked || !node_process_alive(pid) {
        if wait_for_exit(pid, Duration::from_millis(1500)) {
            let _ = layout.clear_pid();
            let _ = fs::remove_file(&data_pid_file);
            Ok(format!("Stopped xcr-console node (pid {pid})."))
        } else {
            Ok(format!(
                "Stop sent to xcr-console node (pid {pid}). It is shutting down."
            ))
        }
    } else {
        Err(format!("could not stop xcr-console node (pid {pid})"))
    }
}

fn wait_for_exit(pid: u32, max_wait: Duration) -> bool {
    let deadline = Instant::now() + max_wait;
    while node_process_alive(pid) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    true
}

pub fn status() -> NodeStatus {
    status_at(&Layout::from_env())
}

pub fn status_at(layout: &Layout) -> NodeStatus {
    status_at_with(layout, node_process_alive)
}

fn status_at_with(layout: &Layout, check_alive: impl Fn(u32) -> bool) -> NodeStatus {
    let pid = live_pid_with(layout, check_alive);
    let rpc = match pid {
        Some(_) => rpc_addr(layout),
        None => live_external_rpc(layout),
    };
    let running = pid.is_some() || rpc.is_some();
    NodeStatus {
        running,
        pid,
        network: layout.network_name(),
        reward_line: reward_target_line(layout),
        rpc,
    }
}

/// The wallet RPC address when a node process is alive and has written its port.
pub fn local_rpc(layout: &Layout) -> Result<SocketAddr, String> {
    if live_pid(layout).is_some() {
        return rpc_addr(layout).ok_or_else(|| START_NODE.to_owned());
    }
    live_external_rpc(layout).ok_or_else(|| START_NODE.to_owned())
}

fn live_external_rpc(layout: &Layout) -> Option<SocketAddr> {
    probe_live_rpc_in_dir(&layout.node_dir())
}

/// Probes `node_dir/bound_port` with a fast `GetNetworkTelemetry` RPC to confirm a live node.
pub(crate) fn probe_live_rpc_in_dir(node_dir: &Path) -> Option<SocketAddr> {
    let addr = rpc_addr_in_dir(node_dir)?;
    matches!(
        xcr_p2p::rpc_call(
            addr,
            &xcr_p2p::NodeRpcRequest::GetNetworkTelemetry,
            Duration::from_millis(120),
        ),
        Ok(xcr_p2p::NodeRpcResponse::NetworkTelemetry { .. })
    )
    .then_some(addr)
}

/// Returns `Some(Some(pid))` if a live Credits node PID is recorded for `data_dir`,
/// `Some(None)` if a live node answers RPC on `data_dir`'s bound port, or `None` if stopped.
pub(crate) fn live_node_in_data_dir(data_dir: &Path) -> Option<Option<u32>> {
    let data_pid_file = data_dir.join("node.pid");
    if let Ok(text) = fs::read_to_string(&data_pid_file)
        && let Ok(pid) = text.trim().parse::<u32>()
        && node_process_alive(pid)
    {
        return Some(Some(pid));
    }
    let env_layout = Layout::from_env();
    let matches_env_dir = env_layout.node_dir() == data_dir
        || (fs::canonicalize(env_layout.node_dir()).ok() == fs::canonicalize(data_dir).ok()
            && fs::canonicalize(data_dir).is_ok());
    if matches_env_dir && let Some(pid) = live_pid(&env_layout) {
        return Some(Some(pid));
    }
    if probe_live_rpc_in_dir(data_dir).is_some() {
        return Some(None);
    }
    None
}

fn rpc_addr(layout: &Layout) -> Option<SocketAddr> {
    rpc_addr_in_dir(&layout.node_dir())
}

fn rpc_addr_in_dir(node_dir: &Path) -> Option<SocketAddr> {
    let text = fs::read_to_string(layout::bound_port_file(node_dir)).ok()?;
    let port: u16 = text.trim().parse().ok()?;
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

fn live_pid(layout: &Layout) -> Option<u32> {
    live_pid_with(layout, node_process_alive)
}

fn live_pid_with(layout: &Layout, check_alive: impl Fn(u32) -> bool) -> Option<u32> {
    if layout.pid_file().exists() {
        match layout.read_pid() {
            Some(pid) if check_alive(pid) => return Some(pid),
            _ => {
                let _ = layout.clear_pid();
            }
        }
    }
    let data_pid_file = layout.node_dir().join("node.pid");
    if let Ok(text) = fs::read_to_string(&data_pid_file) {
        if let Ok(pid) = text.trim().parse::<u32>()
            && check_alive(pid)
        {
            return Some(pid);
        }
        let _ = fs::remove_file(&data_pid_file);
    }
    None
}

fn is_expected_node_image(name: &str) -> bool {
    let trimmed = name.trim();
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "xcr-console"
            | "xcr-console.exe"
            | "xcr-console-node"
            | "xcr-console-node.exe"
            | "xcr-console-nod"
            | "xcr-tui-node"
            | "xcr-tui-node.exe"
            | "xcr-headless-node"
            | "xcr-headless-node.exe"
            | "xcr-headless-no"
    )
}

fn node_process_alive(pid: u32) -> bool {
    xcr_console_sys::process_image_name(pid).is_some_and(|name| is_expected_node_image(&name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::TempLayout;

    #[test]
    fn devnet_is_local_and_testnet_has_seeds() {
        let tmp = TempLayout::new("mesh");
        tmp.layout.set_network_name("devnet").unwrap();
        let prepared = prepare(&tmp.layout).unwrap();
        assert_eq!(prepared.cfg.mesh.min_quorum_peers, 1);
        assert_eq!(prepared.cfg.mesh.epoch_interval, Duration::from_secs(1));
        assert!(prepared.cfg.mesh.seed_peers.is_empty());
        assert!(prepared.cfg.mesh.rules.is_none());
        assert!(prepared.cfg.mesh.bind_addr.ip().is_unspecified());
        assert!(
            (9501..=9510).contains(&prepared.cfg.mesh.bind_addr.port())
                || prepared.cfg.mesh.bind_addr.port() == 0
        );
        assert_eq!(
            prepared.cfg.mesh.network,
            xcr_node::NetworkProfile::LocalDevnet
        );
        assert!(prepared.reward_line.contains("node's own wallet"));

        tmp.layout.set_network_name("mainnet").unwrap();
        let prepared = prepare(&tmp.layout).unwrap();
        assert_eq!(prepared.cfg.mesh.min_quorum_peers, 3);
        assert_eq!(prepared.cfg.mesh.epoch_interval, Duration::from_secs(60));
        assert!(!prepared.cfg.mesh.seed_peers.is_empty());
        assert_eq!(prepared.cfg.mesh.network, xcr_node::NetworkProfile::Mainnet);
    }

    #[test]
    fn stale_pid_is_removed_and_wrong_image_is_ignored() {
        let tmp = TempLayout::new("alive");
        let layout = &tmp.layout;
        layout.write_pid(u32::MAX).unwrap();
        let status = status_at(layout);
        assert!(!status.running);
        assert_eq!(status.pid, None);
        assert_eq!(layout.read_pid(), None);
        assert_eq!(status.network, "testnet");
        assert!(status.rpc.is_none());

        let self_pid = std::process::id();
        assert!(xcr_console_sys::process_image_name(self_pid).is_some());
        layout.write_pid(self_pid).unwrap();
        let wrong_proc = status_at(layout);
        assert!(!wrong_proc.running);
        assert_eq!(layout.read_pid(), None);

        layout.write_pid(self_pid).unwrap();
        let stopped_wrong = stop_at(layout).unwrap();
        assert!(stopped_wrong.contains("stopped"));
        assert_eq!(layout.read_pid(), None);

        layout.write_pid(self_pid).unwrap();
        let status = status_at_with(layout, |pid| pid == self_pid);
        assert!(status.running);
        assert_eq!(status.pid, Some(self_pid));

        assert!(is_expected_node_image("xcr-console"));
        assert!(is_expected_node_image("xcr-console.exe"));
        assert!(is_expected_node_image("xcr-headless-node"));
        assert!(is_expected_node_image("/usr/local/bin/xcr-console"));
        assert!(!is_expected_node_image("explorer.exe"));
        assert!(!is_expected_node_image("systemd"));
    }

    #[test]
    fn stop_on_a_dead_pid_clears_the_file() {
        let tmp = TempLayout::new("stop");
        tmp.layout.write_pid(u32::MAX).unwrap();
        let message = stop_at(&tmp.layout).unwrap();
        assert!(message.contains("stopped"));
        assert_eq!(tmp.layout.read_pid(), None);
    }

    #[test]
    fn unified_console_resolves_itself_and_missing_binary_errors() {
        let tmp = TempLayout::new("resolve");
        tmp.layout.ensure_dirs().unwrap();
        let unified = tmp.layout.root.join("xcr-console.exe");
        assert_eq!(resolve_node_exe(&unified), unified);

        let err = start_detached_at(&tmp.layout, Path::new("xcr-console-is-not-here")).unwrap_err();
        assert!(!err.is_empty());
        assert_eq!(tmp.layout.read_pid(), None);
    }

    #[test]
    fn select_bind_addr_prefers_dual_stack_ipv6_and_falls_back_when_port_is_busy() {
        // Bind an ephemeral dual-stack port to discover a guaranteed occupied port `busy_port`:
        let blocker = xcr_p2p::DatagramEndpoint::bind(
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            0,
            Duration::from_millis(1),
        )
        .or_else(|_| {
            xcr_p2p::DatagramEndpoint::bind(
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                0,
                Duration::from_millis(1),
            )
        })
        .expect("bind ephemeral blocker");
        let busy_port = blocker.local_addr().port();

        let chosen = select_bind_addr(busy_port);
        assert!(chosen.ip().is_unspecified());
        assert_ne!(
            chosen.port(),
            busy_port,
            "busy port {busy_port} must fall back to a free port"
        );
        let verified_ep =
            xcr_p2p::DatagramEndpoint::bind(chosen, 0, Duration::from_millis(1)).unwrap();
        drop(verified_ep);
        drop(blocker);

        let reopened = select_bind_addr(busy_port);
        assert!(reopened.ip().is_unspecified());
        // On dual-stack hosts, `[::]` is chosen once `busy_port` is free again.
        if probe_v6_dual_stack_bind(0) {
            assert!(reopened.is_ipv6());
        }

        // Also verify an IPv4-only listener on `0.0.0.0:v4_busy` triggers port fallback:
        let v4_blocker =
            std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).unwrap();
        let v4_busy = v4_blocker.local_addr().unwrap().port();
        let after_v4 = select_bind_addr(v4_busy);
        assert_ne!(after_v4.port(), v4_busy);
    }

    #[test]
    fn bounded_seed_resolution_returns_fast_peers_without_blocking_on_stalled_dns() {
        let start = Instant::now();
        let specs = [
            "167.172.203.11:9501",
            "stalled-seed.invalid:9501",
            "fast-dns-seed.example:9501",
        ];
        let peers = resolve_seed_specs_with(&specs, Duration::from_millis(120), |host| {
            if host.starts_with("stalled-") {
                std::thread::sleep(Duration::from_secs(3));
                vec!["198.51.100.99:9501".parse().unwrap()]
            } else {
                vec!["203.0.113.7:9501".parse().unwrap()]
            }
        });
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "bounded seed resolution took {elapsed:?} instead of timing out promptly"
        );
        assert_eq!(
            peers,
            vec![
                "167.172.203.11:9501".parse().unwrap(),
                "203.0.113.7:9501".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn status_reward_line_describes_signed_split_policy_and_handle_routing() {
        let tmp = TempLayout::new("reward-lines");
        tmp.layout.ensure_dirs().unwrap();
        let node_dir = tmp.layout.node_dir();

        assert_eq!(
            status_at(&tmp.layout).reward_line,
            "Rewards go to the node's own wallet."
        );

        fs::write(
            node_dir.join(xcr_node::PAY_TO_FILE),
            xcr_node::pay_to_handle_bytes("@alice.xcr").unwrap(),
        )
        .unwrap();
        assert_eq!(
            status_at(&tmp.layout).reward_line,
            "Rewards go to @alice.xcr."
        );

        let split = xcr_node::SignedRewardPolicy::sign(
            &[0x42; 32],
            1,
            vec![
                xcr_node::RewardTargetSpec::handle("@alice.xcr", 1).unwrap(),
                xcr_node::RewardTargetSpec::handle("@bob.xcr", 1).unwrap(),
            ],
        )
        .unwrap();
        xcr_node::save_reward_policy_to_dir(&node_dir, &split).unwrap();
        assert_eq!(
            status_at(&tmp.layout).reward_line,
            "Rewards split across @alice.xcr (50%), @bob.xcr (50%)."
        );
    }
}
