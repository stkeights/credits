//! Start, stop, and inspect the local Credits node without spawning OS utility subprocesses.

use std::fs;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_crypto::PublicKey;
use xcr_node::MeshPeerConfig;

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

struct RewardTarget {
    pubkey: Option<PublicKey>,
    line: String,
}

/// Entrypoint for `xcr-console run`. Blocks until shut down or terminated.
pub fn run_blocking() -> Result<(), String> {
    run_at(&Layout::from_env())
}

pub fn run_at(layout: &Layout) -> Result<(), String> {
    let mut prepared = prepare(layout)?;
    if headless::configure_runtime_and_watchdog(
        &prepared.cfg.mesh.data_dir,
        &mut prepared.cfg.mesh.seed_peers,
        prepared.cfg.mesh.bind_addr,
        prepared.cfg.mesh.network,
        None,
    )
    .is_err()
    {
        return Err("node startup aborted by runtime configuration or boot watchdog".to_owned());
    }
    println!("xcr-console is running on {}.", prepared.cfg.network_name);
    println!("{}", prepared.reward_line);
    let _ = io::stdout().flush();
    let result = if let Some(pk) = prepared.reward_pubkey {
        xcr_node::run_mesh_peer_with_reward_pubkey(prepared.cfg.mesh, Some(pk))
    } else {
        xcr_node::run_mesh_peer(prepared.cfg.mesh)
    };
    result.map_err(|e| e.to_string())
}

struct Prepared {
    cfg: PreparedConfig,
    reward_pubkey: Option<PublicKey>,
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
    let reward = reward_target(layout);
    Ok(Prepared {
        cfg: PreparedConfig {
            mesh: MeshPeerConfig {
                network,
                bind_addr: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 9501)),
                data_dir: layout.node_dir(),
                seed_peers: seed_peers(network),
                min_quorum_peers: if devnet { 1 } else { 3 },
                epoch_interval: Duration::from_secs(if devnet { 1 } else { 60 }),
                rules: None,
            },
            network_name: layout.network_name(),
        },
        reward_pubkey: reward.pubkey,
        reward_line: reward.line,
    })
}

pub fn seed_peers(network: NetworkProfile) -> Vec<SocketAddr> {
    let specs: &[&str] = match network {
        NetworkProfile::TestnetBeta => xcr_consensus::TESTNET_SEED_NODES,
        NetworkProfile::Mainnet => xcr_consensus::MAINNET_SEED_NODES,
        NetworkProfile::LocalDevnet => &[],
    };
    let mut peers = Vec::new();
    for spec in specs {
        if let Ok(addrs) = (*spec).to_socket_addrs() {
            peers.extend(addrs);
        }
    }
    peers
}

fn reward_target(layout: &Layout) -> RewardTarget {
    let path = layout.node_dir().join(xcr_node::PAY_TO_FILE);
    let pubkey = fs::read(&path)
        .ok()
        .and_then(|bytes| xcr_node::pay_to_pubkey(&bytes));
    match pubkey {
        Some(pk) => {
            let address = xcr_crypto::format_payable_address(&pk.to_address());
            RewardTarget {
                pubkey: Some(pk),
                line: format!("Rewards go to the wallet {address}."),
            }
        }
        None => RewardTarget {
            pubkey: None,
            line: "Rewards go to the node's own wallet.".to_owned(),
        },
    }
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

fn spawn_child(exe: &Path, layout: &Layout, breakaway: bool) -> io::Result<Child> {
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(layout.log_file())?;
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
    let Some(pid) = layout.read_pid() else {
        let _ = layout.clear_pid();
        return Ok("The node is stopped.".to_owned());
    };
    if !node_process_alive(pid) {
        layout.clear_pid().map_err(|e| e.to_string())?;
        return Ok("The node is stopped.".to_owned());
    }

    let mut rpc_acked = false;
    if let Some(addr) = rpc_addr(layout)
        && let Some(token) = xcr_secrets::read_admin_token(&layout.node_dir())
    {
        let req = xcr_net_link::NodeRpcRequest::WithAdminToken {
            token,
            inner: Box::new(xcr_net_link::NodeRpcRequest::ShutdownDaemon),
        };
        if matches!(
            xcr_net_link::rpc_call(addr, &req, Duration::from_millis(600)),
            Ok(xcr_net_link::NodeRpcResponse::AckShutdown)
        ) {
            rpc_acked = true;
            if wait_for_exit(pid, Duration::from_millis(900)) {
                let _ = layout.clear_pid();
                return Ok(format!("Stopped xcr-console node (pid {pid})."));
            }
        }
    }

    let terminated = xcr_console_sys::terminate_process(pid);
    if terminated || rpc_acked || !node_process_alive(pid) {
        if wait_for_exit(pid, Duration::from_millis(1500)) {
            let _ = layout.clear_pid();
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
        reward_line: reward_target(layout).line,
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
    let addr = rpc_addr(layout)?;
    matches!(
        xcr_net_link::rpc_call(
            addr,
            &xcr_net_link::NodeRpcRequest::GetNetworkTelemetry,
            Duration::from_millis(120),
        ),
        Ok(xcr_net_link::NodeRpcResponse::NetworkTelemetry { .. })
    )
    .then_some(addr)
}

fn rpc_addr(layout: &Layout) -> Option<SocketAddr> {
    let text = fs::read_to_string(layout::bound_port_file(&layout.node_dir())).ok()?;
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
        assert_eq!(prepared.cfg.mesh.bind_addr, "0.0.0.0:9501".parse().unwrap());
        assert_eq!(prepared.cfg.mesh.network, NetworkProfile::LocalDevnet);
        assert!(prepared.reward_pubkey.is_none());
        assert!(prepared.reward_line.contains("node's own wallet"));

        tmp.layout.set_network_name("mainnet").unwrap();
        let prepared = prepare(&tmp.layout).unwrap();
        assert_eq!(prepared.cfg.mesh.min_quorum_peers, 3);
        assert_eq!(prepared.cfg.mesh.epoch_interval, Duration::from_secs(60));
        assert!(!prepared.cfg.mesh.seed_peers.is_empty());
        assert_eq!(prepared.cfg.mesh.network, NetworkProfile::Mainnet);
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
}
