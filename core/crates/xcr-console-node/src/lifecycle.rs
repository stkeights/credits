// SPDX-License-Identifier: Apache-2.0
//! Start, stop, and inspect the local Credits node without spawning OS utility subprocesses.

use std::fs;
use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_node::{MeshPeerConfig, RewardTarget};

use crate::headless;
use crate::layout::{self, Layout};

/// Shown when a wallet command needs the local node and it is not running.
pub const START_NODE: &str =
    "Miner/node is not running. Switch to Miner / Node [Tab] and press [1] Start.";

/// Canonical exclusive OS lockfile name inside each node data directory (`<node_dir>/node.lock`).
pub const NODE_LOCK_FILE: &str = "node.lock";

/// Maximum active `node.log` size (`10 MiB`) before rotating to `node.log.1` (`2 × 10 MiB` cap).
pub const MAX_NODE_LOG_BYTES: u64 = 10 * 1024 * 1024;

/// Maximum wait after `AckShutdown` for a graceful WAL flush before falling back to OS termination.
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Persistent exclusive OS kernel lock on `<node_dir>/node.lock`.
///
/// Held for the entire lifetime of any running node (`run_at`, `peer`, `daemon`) or exclusive
/// WAL maintenance command (`compact-wal`, `repair-wal`) so duplicate processes can never corrupt
/// `credit.wal`. Automatically released by the OS kernel on exit or crash.
#[derive(Debug)]
pub struct NodeLockGuard {
    file: fs::File,
}

impl Drop for NodeLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Attempts a non-blocking exclusive OS kernel lock on `<data_dir>/node.lock`.
pub fn try_acquire_node_lock(data_dir: &Path) -> Result<NodeLockGuard, String> {
    let lock_path = data_dir.join(NODE_LOCK_FILE);
    let file = xcr_secrets::open_or_create_lock_file(&lock_path)
        .map_err(|e| format!("could not open node lock {}: {e}", lock_path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(NodeLockGuard { file }),
        Err(fs::TryLockError::WouldBlock) => Err(format!(
            "another Credits node or WAL tool is already holding {} (refusing duplicate startup)",
            lock_path.display()
        )),
        Err(fs::TryLockError::Error(e)) => {
            Err(format!("could not lock {}: {e}", lock_path.display()))
        }
    }
}

/// Returns `true` if another handle/process currently holds the exclusive OS lock on
/// `<data_dir>/node.lock`. Never creates `node.lock` if it does not already exist.
pub fn is_node_lock_held(data_dir: &Path) -> bool {
    let lock_path = data_dir.join(NODE_LOCK_FILE);
    if !lock_path.exists() {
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

pub(crate) fn clear_own_pid_in_dir(data_dir: &Path) {
    let pid_path = data_dir.join("node.pid");
    if let Ok(text) = fs::read_to_string(&pid_path)
        && text.trim().parse::<u32>().ok() == Some(std::process::id())
    {
        let _ = fs::remove_file(&pid_path);
    }
}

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
    let data_dir = prepared.cfg.mesh.data_dir.clone();
    let _node_lock = match headless::configure_runtime_and_watchdog_with_lock(
        &data_dir,
        &mut prepared.cfg.mesh.seed_peers,
        prepared.cfg.mesh.bind_addr,
        layout.network_profile(),
        None,
    ) {
        Ok(lock) => lock,
        Err((code, msg)) => {
            if code == std::process::ExitCode::SUCCESS {
                return Ok(());
            }
            return Err(msg);
        }
    };
    println!("xcr-console is running on {}.", prepared.cfg.network_name);
    println!("{}", prepared.reward_line);
    let _ = io::stdout().flush();
    let res = xcr_node::run_mesh_peer(prepared.cfg.mesh).map_err(|e| e.to_string());
    clear_own_pid_in_dir(&data_dir);
    res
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
    let reward_line = reward_target_line(layout);
    Ok(Prepared {
        cfg: PreparedConfig {
            mesh: MeshPeerConfig {
                network: to_node_network(network),
                bind_addr: select_bind_addr(9501),
                data_dir: layout.node_dir(),
                // Bootstrap/seed discovery runs once inside `configure_runtime_and_watchdog` (Audit M2).
                seed_peers: Vec::new(),
                min_quorum_peers: network.min_genesis_quorum_peers(),
                epoch_interval: Duration::from_millis(network.epoch_interval_ms()),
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
    xcr_p2p::resolve_network_bootstrap_peers(network, SEED_DNS_TIMEOUT)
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
    // Probe exclusive OS `node.lock` before spawning so duplicate nodes can never corrupt `credit.wal`.
    match try_acquire_node_lock(&layout.node_dir()) {
        Ok(probe_lock) => drop(probe_lock),
        Err(err) => {
            if let Some(pid) = live_pid(layout) {
                return Ok(pid);
            }
            return Err(err);
        }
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

#[cfg(unix)]
const fn unix_o_nofollow() -> Option<i32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0100)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        Some(0x8000)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        Some(0x20000)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        None
    }
}

#[cfg(unix)]
const fn unix_o_nonblock() -> Option<i32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0004)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        Some(0x0080)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        Some(0x4000)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        Some(0x0800)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        None
    }
}

#[cfg(unix)]
fn current_uid() -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    let (reader, _writer) = io::pipe()?;
    Ok(fs::File::from(std::os::fd::OwnedFd::from(reader))
        .metadata()?
        .uid())
}

fn rotated_log_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

/// Opens `path` for append without following symbolic links and enforces owner-only permissions
/// directly on the opened handle (eliminating close-then-reopen TOCTOU races).
fn open_log_handle_nofollow(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let mut opts = fs::OpenOptions::new();
        opts.append(true).create(true).mode(0o600);
        let flags = match (unix_o_nofollow(), unix_o_nonblock()) {
            (Some(nf), Some(nb)) => Some(nf | nb),
            (Some(nf), None) => Some(nf),
            (None, Some(nb)) => Some(nb),
            (None, None) => None,
        };
        if let Some(f) = flags {
            opts.custom_flags(f);
        }
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        if meta.uid() != current_uid()? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} belongs to another user", path.display()),
            ));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        if let Ok(meta) = fs::symlink_metadata(path)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        let file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }
}

fn open_owner_only_log_with_cap(path: &Path, max_bytes: u64) -> io::Result<fs::File> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        xcr_secrets::create_owner_only_dir(parent)?;
    }
    let file = open_log_handle_nofollow(path)?;
    if file.metadata()?.len() > max_bytes {
        drop(file);
        let rotated = rotated_log_path(path);
        match fs::symlink_metadata(&rotated) {
            Ok(meta) if meta.file_type().is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is a directory", rotated.display()),
                ));
            }
            Ok(_) => {
                fs::remove_file(&rotated)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fs::rename(path, &rotated)?;
        return open_log_handle_nofollow(path);
    }
    Ok(file)
}

fn open_owner_only_log(path: &Path) -> io::Result<fs::File> {
    open_owner_only_log_with_cap(path, MAX_NODE_LOG_BYTES)
}

fn spawn_child(exe: &Path, layout: &Layout, breakaway: bool) -> io::Result<Child> {
    let log = open_owner_only_log(&layout.log_file())?;
    let log_err = log.try_clone()?;
    let mut cmd = Command::new(exe);
    cmd.arg("run")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .current_dir(&layout.root)
        .env("CREDITS_HOME", &layout.root);
    if let Some(override_dir) = layout.node_dir_override() {
        cmd.env("CREDITS_NODE_DIR", override_dir);
    }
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

/// Stops the recorded node process gracefully via `ShutdownDaemon` RPC (waiting up to 5s for
/// WAL flush before verified native OS termination fallback).
pub fn stop() -> Result<String, String> {
    stop_at(&Layout::from_env().with_live_server_node_dir())
}

pub fn stop_at(layout: &Layout) -> Result<String, String> {
    let node_dir = layout.node_dir();
    let pid_opt = live_pid(layout);

    if pid_opt.is_none() {
        let _ = layout.clear_pid();
        // Even if no PID file is present (e.g. external node), attempt clean `ShutdownDaemon` RPC.
        if let Some(addr) = live_external_rpc(layout)
            && let Some(token) = xcr_secrets::read_admin_token(&node_dir)
        {
            let req = xcr_p2p::NodeRpcRequest::WithAdminToken {
                token,
                inner: Box::new(xcr_p2p::NodeRpcRequest::ShutdownDaemon),
            };
            if matches!(
                xcr_p2p::rpc_call(addr, &req, Duration::from_millis(600)),
                Ok(xcr_p2p::NodeRpcResponse::AckShutdown)
            ) {
                let _ = wait_for_lock_release(&node_dir, GRACEFUL_SHUTDOWN_TIMEOUT);
                return Ok("Stopped xcr-console node via ShutdownDaemon RPC.".to_owned());
            }
        }
        if is_node_lock_held(&node_dir) {
            return Err(format!(
                "a node is holding {} but has no verifiable PID or responsive admin RPC",
                layout.lock_file().display()
            ));
        }
        return Ok("The node is stopped.".to_owned());
    }

    let pid = pid_opt.expect("checked Some above");
    let mut rpc_acked = false;
    if let Some(addr) = rpc_addr(layout)
        && let Some(token) = xcr_secrets::read_admin_token(&node_dir)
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
            if wait_for_exit(pid, GRACEFUL_SHUTDOWN_TIMEOUT) {
                let _ = layout.clear_pid();
                return Ok(format!("Stopped xcr-console node (pid {pid})."));
            }
        }
    }

    // Never send a hard OS termination signal unless we verified both image name + target data_dir
    // / headless subcommand (Linux `/proc/<pid>/cmdline`) AND that `node.lock` is actively held.
    if !verify_pid_for_termination(pid, &node_dir) {
        if rpc_acked {
            let _ = wait_for_lock_release(&node_dir, Duration::from_millis(500));
            let _ = layout.clear_pid();
            return Ok(format!(
                "Stop sent to xcr-console node via ShutdownDaemon RPC (did not hard-signal unverified pid {pid})."
            ));
        }
        if !is_node_lock_held(&node_dir) {
            let _ = layout.clear_pid();
            return Ok("The node is stopped.".to_owned());
        }
        return Err(format!(
            "refusing to terminate pid {pid}: process does not match target node in {}",
            node_dir.display()
        ));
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

fn wait_for_lock_release(node_dir: &Path, max_wait: Duration) -> bool {
    let deadline = Instant::now() + max_wait;
    while is_node_lock_held(node_dir) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    true
}

pub fn status() -> NodeStatus {
    status_at(&Layout::from_env().with_live_server_node_dir())
}

pub fn status_at(layout: &Layout) -> NodeStatus {
    let node_dir = layout.node_dir();
    status_at_with(layout, |pid| is_live_node_pid_for_dir(pid, &node_dir))
}

fn status_at_with(layout: &Layout, check_alive: impl Fn(u32) -> bool) -> NodeStatus {
    let lock_held = is_node_lock_held(&layout.node_dir());
    let pid = live_pid_with(layout, check_alive);
    let rpc = match pid {
        Some(_) => rpc_addr(layout),
        None => live_external_rpc(layout),
    };
    let running = pid.is_some() || rpc.is_some() || lock_held;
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
    if live_pid(layout).is_some() || is_node_lock_held(&layout.node_dir()) {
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
/// `Some(None)` if `node.lock` is held or a live node answers RPC on `data_dir`'s bound port,
/// or `None` if stopped.
#[cfg(test)]
pub(crate) fn live_node_in_data_dir(data_dir: &Path) -> Option<Option<u32>> {
    let data_pid_file = data_dir.join("node.pid");
    let parsed_pid = fs::read_to_string(&data_pid_file)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok());
    if is_node_lock_held(data_dir) {
        let verified = parsed_pid.filter(|&pid| is_live_node_pid_for_dir(pid, data_dir));
        return Some(verified);
    }
    if let Some(pid) = parsed_pid
        && is_live_node_pid_for_dir(pid, data_dir)
    {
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
    let node_dir = layout.node_dir();
    live_pid_with(layout, |pid| is_live_node_pid_for_dir(pid, &node_dir))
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

#[cfg(any(target_os = "linux", test))]
fn parse_proc_cmdline(raw: &[u8]) -> Vec<String> {
    raw.split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

#[cfg(any(target_os = "linux", test))]
fn paths_equivalent(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Verifies a parsed `/proc/<pid>/cmdline` belongs to a headless node subcommand (`run`, `peer`,
/// `daemon`) rather than an interactive TUI (`xcr-console`, `--wallet`, `--miner`) or a different
/// `--data-dir` profile.
#[cfg(any(target_os = "linux", test))]
fn cmdline_matches_node_for_dir(args: &[String], data_dir: &Path) -> bool {
    let Some(exe) = args.first() else {
        return false;
    };
    if !is_expected_node_image(exe) {
        return false;
    }
    let Some(subcmd) = args.get(1).map(String::as_str) else {
        return false;
    };
    match subcmd {
        "run" => true,
        "peer" | "daemon" => {
            let mut explicit_dir: Option<&str> = None;
            let mut i = 2usize;
            while i < args.len() {
                if args[i] == "--data-dir" && i + 1 < args.len() {
                    explicit_dir = Some(args[i + 1].as_str());
                    i += 2;
                } else if let Some(val) = args[i].strip_prefix("--data-dir=") {
                    explicit_dir = Some(val);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            match explicit_dir {
                Some(dir) => paths_equivalent(Path::new(dir), data_dir),
                None => true,
            }
        }
        _ => false,
    }
}

#[cfg(any(target_os = "linux", test))]
fn env_matches_data_dir(environ_raw: &[u8], data_dir: &Path) -> bool {
    let mut credits_node_dir: Option<String> = None;
    let mut credits_home: Option<String> = None;
    for entry in environ_raw.split(|&b| b == 0) {
        if let Some(rest) = entry.strip_prefix(b"CREDITS_NODE_DIR=")
            && !rest.is_empty()
        {
            credits_node_dir = Some(String::from_utf8_lossy(rest).into_owned());
        } else if let Some(rest) = entry.strip_prefix(b"CREDITS_HOME=")
            && !rest.is_empty()
        {
            credits_home = Some(String::from_utf8_lossy(rest).into_owned());
        }
    }
    if let Some(node_dir) = credits_node_dir {
        return paths_equivalent(Path::new(&node_dir), data_dir);
    }
    if let Some(home) = credits_home {
        let home_path = Path::new(&home);
        if data_dir.starts_with(home_path) {
            return true;
        }
        if let (Ok(c_data), Ok(c_home)) = (fs::canonicalize(data_dir), fs::canonicalize(home_path))
        {
            return c_data.starts_with(c_home);
        }
        return false;
    }
    true
}

#[cfg(target_os = "linux")]
fn read_proc_capped(path: &str, cap: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(cap).read_to_end(&mut buf).ok()?;
    Some(buf)
}

#[cfg(target_os = "linux")]
fn proc_cmdline_matches_node_for_dir(pid: u32, data_dir: &Path) -> bool {
    let Some(raw) = read_proc_capped(&format!("/proc/{pid}/cmdline"), 16_384) else {
        return false;
    };
    let args = parse_proc_cmdline(&raw);
    if !cmdline_matches_node_for_dir(&args, data_dir) {
        return false;
    }
    if args.get(1).map(String::as_str) == Some("run")
        && let Some(env_raw) = read_proc_capped(&format!("/proc/{pid}/environ"), 65_536)
        && !env_raw.is_empty()
        && !env_matches_data_dir(&env_raw, data_dir)
    {
        return false;
    }
    true
}

#[cfg(not(target_os = "linux"))]
fn proc_cmdline_matches_node_for_dir(_pid: u32, _data_dir: &Path) -> bool {
    true
}

/// Checks if `pid` appears to be the live Credits node for `data_dir` (used by `status_at` and
/// `live_pid`). Rejects wrong image names, Linux interactive TUIs or foreign `--data-dir`s, and
/// stale PIDs left behind after a crash once `node.lock` is released.
fn is_live_node_pid_for_dir(pid: u32, data_dir: &Path) -> bool {
    if !node_process_alive(pid) || !proc_cmdline_matches_node_for_dir(pid, data_dir) {
        return false;
    }
    if is_node_lock_held(data_dir) {
        return true;
    }
    // If `node.lock` already exists on disk and is NOT held, allow only a brief startup window
    // right after `start_detached_at` wrote `node.pid` before the child enters `run_at`.
    if data_dir.join(NODE_LOCK_FILE).exists() {
        let freshly_spawned = fs::metadata(data_dir.join("node.pid"))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(2));
        return freshly_spawned;
    }
    true
}

/// Strict pre-termination guard before ever calling `xcr_console_sys::terminate_process(pid)`:
/// requires non-self PID, expected node image, active exclusive `node.lock` in `data_dir`, and
/// matching Linux `/proc/<pid>/cmdline` + environment so we NEVER kill an interactive TUI or a
/// different profile's node.
fn verify_pid_for_termination(pid: u32, data_dir: &Path) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    node_process_alive(pid)
        && is_node_lock_held(data_dir)
        && proc_cmdline_matches_node_for_dir(pid, data_dir)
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

    #[test]
    fn node_lock_prevents_duplicate_node_startup_and_releases_on_drop() {
        let tmp = TempLayout::new("node-lock-dup");
        tmp.layout.ensure_dirs().unwrap();
        let node_dir = tmp.layout.node_dir();

        assert!(!is_node_lock_held(&node_dir));

        let guard = try_acquire_node_lock(&node_dir).expect("acquire initial node.lock");
        assert!(is_node_lock_held(&node_dir));
        assert!(status_at(&tmp.layout).running);

        // Second lock attempt fails immediately:
        let dup_lock = try_acquire_node_lock(&node_dir).unwrap_err();
        assert!(
            dup_lock.contains("already holding"),
            "unexpected lock error: {dup_lock}"
        );

        // `run_at` refuses duplicate node startup while lock is held:
        let run_err = run_at(&tmp.layout).unwrap_err();
        assert!(
            run_err.contains("already holding"),
            "unexpected run_at error: {run_err}"
        );

        // `start_detached_at` refuses spawning a second node while lock is held:
        let spawn_err =
            start_detached_at(&tmp.layout, Path::new("xcr-console-never-spawned")).unwrap_err();
        assert!(
            spawn_err.contains("already holding"),
            "unexpected start_detached_at error: {spawn_err}"
        );

        drop(guard);
        assert!(!is_node_lock_held(&node_dir));
        let reacquired = try_acquire_node_lock(&node_dir).expect("reacquire after drop");
        drop(reacquired);
    }

    #[test]
    fn node_log_rotates_at_10_mib_and_caps_to_two_files() {
        let tmp = TempLayout::new("log-rotate-10mib");
        tmp.layout.ensure_dirs().unwrap();
        let log_path = tmp.layout.log_file();
        let rotated_path = rotated_log_path(&log_path);

        // Under 10 MiB: appends without rotating:
        {
            let mut f = open_owner_only_log(&log_path).expect("open fresh log");
            f.write_all(b"initial line\n").unwrap();
        }
        assert!(!rotated_path.exists());

        // Exceed 10 MiB (`MAX_NODE_LOG_BYTES + 1`): next open rotates `node.log` -> `node.log.1`:
        let oversized_len = MAX_NODE_LOG_BYTES + 1;
        {
            let f = fs::OpenOptions::new().write(true).open(&log_path).unwrap();
            f.set_len(oversized_len).unwrap();
        }
        {
            let mut fresh = open_owner_only_log(&log_path).expect("rotate and open fresh log");
            assert_eq!(fresh.metadata().unwrap().len(), 0);
            fresh.write_all(b"post-rotation line\n").unwrap();
        }
        assert!(rotated_path.is_file());
        assert_eq!(fs::metadata(&rotated_path).unwrap().len(), oversized_len);
        assert_eq!(
            fs::read_to_string(&log_path).unwrap(),
            "post-rotation line\n"
        );

        // Second rotation overwrites `node.log.1` (strict 2 x 10 MiB cap, no `.2` file):
        {
            let f = fs::OpenOptions::new().write(true).open(&log_path).unwrap();
            f.set_len(MAX_NODE_LOG_BYTES + 64).unwrap();
        }
        {
            let mut fresh2 = open_owner_only_log(&log_path).expect("second rotation");
            fresh2.write_all(b"third generation\n").unwrap();
        }
        assert_eq!(
            fs::metadata(&rotated_path).unwrap().len(),
            MAX_NODE_LOG_BYTES + 64
        );
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "third generation\n");

        // Directory at log path is refused:
        let dir_as_log = tmp.layout.root.join("dir-log");
        fs::create_dir_all(&dir_as_log).unwrap();
        assert!(open_owner_only_log(&dir_as_log).is_err());
    }

    #[test]
    fn stop_pid_verification_never_matches_tui_or_other_profile() {
        assert_eq!(GRACEFUL_SHUTDOWN_TIMEOUT, Duration::from_secs(5));

        let target_dir = Path::new("/var/lib/credits/node-mainnet");
        let other_dir = Path::new("/var/lib/credits/node-testnet");

        // Interactive TUI and short CLI commands must NEVER match:
        assert!(!cmdline_matches_node_for_dir(
            &parse_proc_cmdline(b"/usr/local/bin/xcr-console\0"),
            target_dir
        ));
        assert!(!cmdline_matches_node_for_dir(
            &parse_proc_cmdline(b"/usr/local/bin/xcr-console\0--wallet\0"),
            target_dir
        ));
        assert!(!cmdline_matches_node_for_dir(
            &parse_proc_cmdline(b"/usr/local/bin/xcr-console\0--miner\0"),
            target_dir
        ));
        assert!(!cmdline_matches_node_for_dir(
            &parse_proc_cmdline(b"/usr/local/bin/xcr-console\0status\0"),
            target_dir
        ));

        // Different profile's `--data-dir` must NEVER match:
        assert!(!cmdline_matches_node_for_dir(
            &parse_proc_cmdline(
                b"/usr/local/bin/xcr-console\0peer\0--mainnet\0--data-dir\0/var/lib/credits/node-testnet\0"
            ),
            target_dir
        ));
        assert!(!cmdline_matches_node_for_dir(
            &parse_proc_cmdline(
                b"/usr/local/bin/xcr-console\0daemon\0--data-dir=/var/lib/credits/node-testnet\0"
            ),
            target_dir
        ));

        // Matching headless subcommands (`run`, `peer`, `daemon`) match:
        assert!(cmdline_matches_node_for_dir(
            &parse_proc_cmdline(b"/usr/local/bin/xcr-console\0run\0"),
            target_dir
        ));
        assert!(cmdline_matches_node_for_dir(
            &parse_proc_cmdline(
                b"/usr/local/bin/xcr-console\0peer\0--mainnet\0--data-dir\0/var/lib/credits/node-mainnet\0"
            ),
            target_dir
        ));
        assert!(cmdline_matches_node_for_dir(
            &parse_proc_cmdline(
                b"/usr/local/bin/xcr-console\0daemon\0--data-dir=/var/lib/credits/node-mainnet\0"
            ),
            target_dir
        ));

        // Environment scoping rejects mismatched `CREDITS_HOME` / `CREDITS_NODE_DIR`:
        assert!(env_matches_data_dir(
            b"PATH=/usr/bin\0CREDITS_HOME=/var/lib/credits\0",
            target_dir
        ));
        assert!(!env_matches_data_dir(
            b"CREDITS_HOME=/home/other\0",
            target_dir
        ));
        assert!(env_matches_data_dir(
            b"CREDITS_NODE_DIR=/var/lib/credits/node-mainnet\0",
            target_dir
        ));
        assert!(!env_matches_data_dir(
            b"CREDITS_NODE_DIR=/var/lib/credits/node-testnet\0",
            target_dir
        ));
        let _ = other_dir;

        // `verify_pid_for_termination` refuses self PID and unlocked directories:
        let tmp = TempLayout::new("verify-term");
        tmp.layout.ensure_dirs().unwrap();
        assert!(!verify_pid_for_termination(
            std::process::id(),
            &tmp.layout.node_dir()
        ));
        assert!(!verify_pid_for_termination(0, &tmp.layout.node_dir()));
    }
}
