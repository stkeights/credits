// SPDX-License-Identifier: AGPL-3.0-only
//! Start, stop, and inspect the local Credits node without spawning OS utility subprocesses.

use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_node::{
    DEFAULT_MAX_HOT_ACCOUNTS, MeshPeerConfig, NodeRunOptions, NodeShutdownReason, RewardTarget,
};
use xcr_primitives::ChainDomain;

use crate::headless;
use crate::layout::{self, Layout};

/// Shown when a wallet command needs the local node and it is not running.
pub const START_NODE: &str =
    "Miner/node is not running. Switch to Miner / Node [Tab] and press [1] Start.";

/// Canonical exclusive OS lockfile name inside each node data directory (`<node_dir>/node.lock`).
pub const NODE_LOCK_FILE: &str = "node.lock";

/// Canonical node validator/peer identity file (`<node_dir>/node_identity.bin`).
pub const NODE_IDENTITY_FILE: &str = "node_identity.bin";

/// Cooperative stop request marker file (`<node_dir>/shutdown.req`) polled by running daemons
/// alongside OS termination signals (`[S5-C5]`).
pub const STOP_REQUEST_FILE: &str = "shutdown.req";

/// Persisted daemon build/version stamp (`<node_dir>/node_version.txt`) used to detect and
/// automatically restart an outdated local background node when a newer `xcr-console` launches.
pub const NODE_VERSION_FILE: &str = "node_version.txt";

/// Canonical version + workspace build-number stamp for this `xcr-console` binary.
pub fn current_node_version_stamp() -> String {
    format!(
        "{}+build.{}",
        env!("CARGO_PKG_VERSION"),
        include_str!("../../../../../BUILD_NUMBER").trim()
    )
}

pub(crate) fn write_node_version_in_dir(data_dir: &Path) {
    let stamp = format!("{}\n", current_node_version_stamp());
    let _ =
        xcr_secrets::write_owner_only_file(&data_dir.join(NODE_VERSION_FILE), stamp.as_bytes());
}

/// Returns `true` iff `<data_dir>/node_version.txt` matches [`current_node_version_stamp`].
pub fn running_daemon_matches_current_version(data_dir: &Path) -> bool {
    fs::read_to_string(data_dir.join(NODE_VERSION_FILE))
        .ok()
        .is_some_and(|raw| raw.trim() == current_node_version_stamp())
}

/// Environment variable passing the active `node.log` path to a detached child so it runs
/// continuous runtime log rotation (`[S5-C6]`).
pub(crate) const NODE_LOG_FILE_ENV: &str = "XCR_NODE_LOG_FILE";

/// Maximum active `node.log` size (`16 MiB`) before rotating into `node.log.1`..`node.log.4`
/// (`<= 80 MiB` total bounded disk usage forever, `[S5-C6]`).
pub const MAX_NODE_LOG_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of rotated historical log generations (`node.log.1`..`node.log.4`) retained
/// alongside the active `node.log` (`5 × 16 MiB = 80 MiB` hard ceiling, `[S5-C6]`).
pub const MAX_ROTATED_LOG_FILES: usize = 4;

/// Maximum cooperative wait (`30s`) for a running node to flush its WAL and exit cleanly before
/// falling back to verified OS termination (`[S5-C5]`).
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// Poll interval (`100ms`) used while waiting for graceful WAL flush and clean process exit.
pub const GRACEFUL_STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);

const NODE_LOG_MONITOR_INTERVAL: Duration = Duration::from_secs(5);
const MAX_PAY_TO_PUB_MIGRATE_BYTES: usize = 64 * 1024;
const MAX_PAY_TO_POLICY_MIGRATE_BYTES: usize = 256 * 1024;
const MAX_PAY_TO_META_MIGRATE_BYTES: usize = 4 * 1024;
const NODE_IDENTITY_FILE_LEN: usize = 40;
const PAY_TO_HANDLE_FILE: &str = "pay_to";
const PAY_TO_OWNER_FILE: &str = "pay_to.owner";

/// Canonical filename for pre-staged Mainnet reward target (`pay_to.pub`) written by Mainnet-aware
/// wallet setup before Launch-Night cutover (`C-C08`).
pub const MAINNET_STAGED_PAY_TO_FILE: &str = "mainnet_pay_to.pub";

/// Canonical filename for pre-staged Mainnet owner-signed reward policy (`XCRPOL01`) written by
/// Mainnet-aware wallet setup before Launch-Night cutover (`C-C08`).
pub const MAINNET_STAGED_PAY_TO_POLICY_FILE: &str = "mainnet_pay_to.policy";

/// Canonical companion owner metadata for pre-staged Mainnet reward target (`C-C08`).
pub const MAINNET_STAGED_PAY_TO_OWNER_FILE: &str = "mainnet_pay_to.owner";

/// Explicit `ChainDomain` / network tag file attesting that pre-staged `mainnet_pay_to.pub` (and
/// companion files) were derived for `NetworkProfile::Mainnet` (`xcr-mainnet-2027`, `C-C08`).
pub const MAINNET_STAGED_PAY_TO_DOMAIN_FILE: &str = "mainnet_pay_to.domain";

/// Explicit `ChainDomain` / network tag file attesting that pre-staged `mainnet_pay_to.policy`
/// was signed for `NetworkProfile::Mainnet` (`xcr-mainnet-2027`, `C-C08`).
pub const MAINNET_STAGED_PAY_TO_POLICY_DOMAIN_FILE: &str = "mainnet_pay_to.policy.domain";

/// Network-neutral handle intent sidecar (`@handle.xcr`) migrated during cutover when no
/// pre-staged Mainnet key exists, leaving `node-mainnet/pay_to.pub` clean (`C-C08`).
pub const PAY_TO_HANDLE_MIGRATE_FILE: &str = "pay_to.handle";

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

/// Bounded retry variant of [`try_acquire_node_lock`] used ONLY when a self-update restart
/// handoff (`update_boot_guard.txt`) is in flight so a newly spawned binary on Windows can wait
/// briefly for the exiting parent process to close its `node.lock` handle (`20 HIGH-09`).
pub(crate) fn try_acquire_node_lock_for_upgrade_handoff(
    data_dir: &Path,
    max_wait: Duration,
) -> Result<NodeLockGuard, String> {
    let deadline = Instant::now() + max_wait;
    loop {
        match try_acquire_node_lock(data_dir) {
            Ok(guard) => return Ok(guard),
            Err(err) => {
                if Instant::now() >= deadline {
                    return Err(err);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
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
        let _ = fs::remove_file(data_dir.join(NODE_VERSION_FILE));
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

/// Summary of reward-routing files atomically preserved during Testnet -> Mainnet cutover
/// (`[HIGH-1]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PayToCutoverMigration {
    pub copied_pay_to_pub: bool,
    pub copied_pay_to_policy: bool,
    pub copied_pay_to_handle: bool,
    pub copied_pay_to_owner: bool,
}

impl PayToCutoverMigration {
    /// Returns `true` if at least one reward-routing file was migrated into `node-mainnet/`.
    pub const fn any_copied(&self) -> bool {
        self.copied_pay_to_pub
            || self.copied_pay_to_policy
            || self.copied_pay_to_handle
            || self.copied_pay_to_owner
    }
}

/// Formats the canonical `ChainDomain` / network tag for staged reward files (`C-C08`).
///
/// Binds strictly to `network.chain_id()` (which matches `xcr_secrets::network_seed` key
/// derivation across pre-checkpoint and post-checkpoint builds).
pub fn format_reward_chain_domain_tag(network: NetworkProfile) -> String {
    format!("chain_id={}\n", network.chain_id())
}

/// Formats an exact `ChainDomain` tag committing to both `chain_id` and `genesis_hash` (`C-C08`).
pub fn format_reward_chain_domain_tag_exact(chain: &ChainDomain) -> String {
    format!(
        "chain_id={}\ngenesis_hash={}\n",
        chain.chain_id,
        chain.genesis_hash.to_hex()
    )
}

/// Verifies a staged reward file's `ChainDomain` / network tag matches `expected` (`C-C08`),
/// failing closed on missing, malformed, or cross-network tags (such as `TestnetBeta` entering
/// `Mainnet`).
pub fn verify_reward_chain_domain_tag(raw: &str, expected: NetworkProfile) -> io::Result<()> {
    let mut found_chain_id: Option<&str> = None;
    let mut found_genesis_hash: Option<&str> = None;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            let key = key.trim();
            let val = val.trim();
            match key {
                "chain_id" => {
                    if found_chain_id.is_some() || val.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed or duplicate chain_id in reward domain tag",
                        ));
                    }
                    found_chain_id = Some(val);
                }
                "genesis_hash" => {
                    if found_genesis_hash.is_some() || val.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed or duplicate genesis_hash in reward domain tag",
                        ));
                    }
                    found_genesis_hash = Some(val);
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unknown field '{key}' in reward domain tag"),
                    ));
                }
            }
        } else if found_chain_id.is_none() && found_genesis_hash.is_none() {
            found_chain_id = Some(line);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed reward domain tag",
            ));
        }
    }

    let Some(chain_id) = found_chain_id else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing chain_id in reward domain tag",
        ));
    };
    if chain_id != expected.chain_id() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "reward domain tag targets '{chain_id}', refusing migration into '{}'",
                expected.chain_id()
            ),
        ));
    }
    if let Some(genesis_hex) = found_genesis_hash {
        let expected_hex = expected.chain_domain().genesis_hash.to_hex();
        if !genesis_hex.eq_ignore_ascii_case(&expected_hex) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "reward domain tag genesis_hash mismatch for '{}'",
                    expected.chain_id()
                ),
            ));
        }
    }
    Ok(())
}

/// Pre-stages a Mainnet-derived reward target (`mainnet_pay_to.pub` + `mainnet_pay_to.domain` +
/// optional `mainnet_pay_to.owner`) inside `testnet_dir` so Launch-Night auto-cutover promotes the
/// true Mainnet wallet key instead of stranding rewards in Testnet keys (`C-C08`).
pub fn stage_mainnet_pay_to(
    testnet_dir: &Path,
    pay_to_bytes: &[u8],
    owner_line: Option<&str>,
) -> io::Result<()> {
    if pay_to_bytes.is_empty()
        || pay_to_bytes.len() > MAX_PAY_TO_PUB_MIGRATE_BYTES
        || xcr_node::pay_to_target(pay_to_bytes).is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pre-staged mainnet_pay_to.pub must be a valid 33-byte public key or @handle.xcr",
        ));
    }
    xcr_secrets::ensure_owner_only_dir(testnet_dir)?;
    xcr_secrets::write_owner_only_file(
        &testnet_dir.join(MAINNET_STAGED_PAY_TO_FILE),
        pay_to_bytes,
    )?;
    xcr_secrets::write_owner_only_file(
        &testnet_dir.join(MAINNET_STAGED_PAY_TO_DOMAIN_FILE),
        format_reward_chain_domain_tag(NetworkProfile::Mainnet).as_bytes(),
    )?;
    if let Some(owner) = owner_line
        && !owner.trim().is_empty()
    {
        xcr_secrets::write_owner_only_file(
            &testnet_dir.join(MAINNET_STAGED_PAY_TO_OWNER_FILE),
            owner.as_bytes(),
        )?;
    }
    Ok(())
}

/// Pre-stages a Mainnet-signed `SignedRewardPolicy` (`mainnet_pay_to.policy` +
/// `mainnet_pay_to.policy.domain`) inside `testnet_dir` for Launch-Night auto-cutover (`C-C08`).
pub fn stage_mainnet_reward_policy(
    testnet_dir: &Path,
    policy: &xcr_node::SignedRewardPolicy,
) -> io::Result<()> {
    if !policy.verify() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to stage invalid SignedRewardPolicy",
        ));
    }
    xcr_secrets::ensure_owner_only_dir(testnet_dir)?;
    xcr_secrets::write_owner_only_file(
        &testnet_dir.join(MAINNET_STAGED_PAY_TO_POLICY_FILE),
        &policy.to_bytes(),
    )?;
    xcr_secrets::write_owner_only_file(
        &testnet_dir.join(MAINNET_STAGED_PAY_TO_POLICY_DOMAIN_FILE),
        format_reward_chain_domain_tag(NetworkProfile::Mainnet).as_bytes(),
    )?;
    Ok(())
}

/// Verifies BOTH the Mainnet `ChainDomain` tag AND the cryptographic signature of a staged
/// `XCRPOL01` reward policy before allowing it into `node-mainnet/` (`C-C08`).
pub fn verify_staged_mainnet_policy(
    policy_bytes: &[u8],
    domain_tag: &str,
) -> io::Result<xcr_node::SignedRewardPolicy> {
    verify_reward_chain_domain_tag(domain_tag, NetworkProfile::Mainnet)?;
    xcr_node::SignedRewardPolicy::from_bytes(policy_bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message()))
}

fn read_owner_only_if_present(path: &Path, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let src_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if !is_non_symlink_regular_file(&src_meta) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to read non-regular or symlink reward file {}",
                path.display()
            ),
        ));
    }
    if src_meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "reward file {} exceeds {} byte safety cap",
                path.display(),
                max_bytes
            ),
        ));
    }
    let bytes = xcr_secrets::read_owner_only_file_capped(path, max_bytes)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn write_if_missing_owner_only(dst: &Path, bytes: &[u8]) -> io::Result<bool> {
    // NEVER overwrite an existing Mainnet file (including pre-configured Mainnet `pay_to.pub` or
    // `pay_to.policy`, or any pre-existing entry at `dst`).
    match fs::symlink_metadata(dst) {
        Ok(_) => return Ok(false),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    xcr_secrets::write_owner_only_file(dst, bytes)?;
    Ok(true)
}

fn cutover_dirs_same(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Safely promotes pre-staged Mainnet reward configuration into `mainnet_dir` during automatic
/// Testnet -> Mainnet cutover without EVER copying TestnetBeta-derived keys or policies (`C-C08`).
///
/// - **NEVER** verbatim-copies TestnetBeta `pay_to.pub`, `pay_to.policy`, or `pay_to.owner` into
///   `mainnet_dir` (which would strand 100% of Mainnet rewards in Testnet-derived keys invisible
///   to the Mainnet wallet and lock out reassignment via `check_reward_hijack_guard`).
/// - Promotes pre-staged Mainnet files (`mainnet_pay_to.pub`, `mainnet_pay_to.policy`,
///   `mainnet_pay_to.owner`) **only** after verifying their `NetworkProfile::Mainnet` `ChainDomain`
///   attestation (`mainnet_pay_to.domain` / `mainnet_pay_to.policy.domain`) and cryptographic
///   validity (`SignedRewardPolicy::from_bytes` / `pay_to_target`), failing closed if a staged
///   file is untagged, TestnetBeta-tagged, symlinked, or corrupt.
/// - When no pre-staged Mainnet `pay_to.pub` exists, migrates **only** network-neutral
///   `@handle.xcr` text (`pay_to.handle` / `pay_to`) into `mainnet_dir/pay_to.handle`, leaving
///   `mainnet_dir/pay_to.pub`, `pay_to.policy`, and `pay_to.owner` clean so the Mainnet wallet
///   registers its true Mainnet key on first start without hijack-guard lockout.
/// - **NEVER** overwrites any already-existing file in `mainnet_dir`.
pub fn migrate_pay_to_for_mainnet_cutover(
    testnet_dir: &Path,
    mainnet_dir: &Path,
) -> io::Result<PayToCutoverMigration> {
    if cutover_dirs_same(testnet_dir, mainnet_dir) || !testnet_dir.is_dir() {
        return Ok(PayToCutoverMigration::default());
    }
    xcr_secrets::ensure_owner_only_dir(mainnet_dir)?;

    let mut result = PayToCutoverMigration::default();

    // 1) Pre-staged Mainnet `mainnet_pay_to.pub` (requires verified Mainnet ChainDomain tag).
    let staged_pub_path = testnet_dir.join(MAINNET_STAGED_PAY_TO_FILE);
    if let Some(staged_pub_bytes) =
        read_owner_only_if_present(&staged_pub_path, MAX_PAY_TO_PUB_MIGRATE_BYTES)?
    {
        let domain_bytes = read_owner_only_if_present(
            &testnet_dir.join(MAINNET_STAGED_PAY_TO_DOMAIN_FILE),
            MAX_PAY_TO_META_MIGRATE_BYTES,
        )?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "refusing to promote {}: missing {} Mainnet ChainDomain attestation",
                    staged_pub_path.display(),
                    MAINNET_STAGED_PAY_TO_DOMAIN_FILE
                ),
            )
        })?;
        let domain_str = std::str::from_utf8(&domain_bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "pre-staged mainnet_pay_to.domain is not valid UTF-8",
            )
        })?;
        verify_reward_chain_domain_tag(domain_str, NetworkProfile::Mainnet)?;
        if xcr_node::pay_to_target(&staged_pub_bytes).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "pre-staged {} is neither a 33-byte public key nor a valid @handle.xcr",
                    staged_pub_path.display()
                ),
            ));
        }
        result.copied_pay_to_pub = write_if_missing_owner_only(
            &mainnet_dir.join(xcr_node::PAY_TO_FILE),
            &staged_pub_bytes,
        )?;

        if let Some(owner_bytes) = read_owner_only_if_present(
            &testnet_dir.join(MAINNET_STAGED_PAY_TO_OWNER_FILE),
            MAX_PAY_TO_META_MIGRATE_BYTES,
        )? {
            let _ = std::str::from_utf8(&owner_bytes).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "pre-staged mainnet_pay_to.owner is not valid UTF-8",
                )
            })?;
            result.copied_pay_to_owner =
                write_if_missing_owner_only(&mainnet_dir.join(PAY_TO_OWNER_FILE), &owner_bytes)?;
        }
    }

    // 2) Pre-staged Mainnet `mainnet_pay_to.policy` (requires verified Mainnet ChainDomain tag
    //    AND valid cryptographic `SignedRewardPolicy` signature).
    let staged_policy_path = testnet_dir.join(MAINNET_STAGED_PAY_TO_POLICY_FILE);
    if let Some(staged_policy_bytes) =
        read_owner_only_if_present(&staged_policy_path, MAX_PAY_TO_POLICY_MIGRATE_BYTES)?
    {
        let policy_domain_bytes = match read_owner_only_if_present(
            &testnet_dir.join(MAINNET_STAGED_PAY_TO_POLICY_DOMAIN_FILE),
            MAX_PAY_TO_META_MIGRATE_BYTES,
        )? {
            Some(bytes) => bytes,
            None => read_owner_only_if_present(
                &testnet_dir.join(MAINNET_STAGED_PAY_TO_DOMAIN_FILE),
                MAX_PAY_TO_META_MIGRATE_BYTES,
            )?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "refusing to promote {}: missing Mainnet ChainDomain attestation ({} or {})",
                        staged_policy_path.display(),
                        MAINNET_STAGED_PAY_TO_POLICY_DOMAIN_FILE,
                        MAINNET_STAGED_PAY_TO_DOMAIN_FILE
                    ),
                )
            })?,
        };
        let policy_domain_str = std::str::from_utf8(&policy_domain_bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "pre-staged Mainnet policy domain tag is not valid UTF-8",
            )
        })?;
        let _verified_policy =
            verify_staged_mainnet_policy(&staged_policy_bytes, policy_domain_str)?;
        result.copied_pay_to_policy = write_if_missing_owner_only(
            &mainnet_dir.join(xcr_node::PAY_TO_POLICY_FILE),
            &staged_policy_bytes,
        )?;
    }

    // 3) If no Mainnet `pay_to.pub` was promoted and none already exists in `mainnet_dir`,
    //    migrate ONLY network-neutral `@handle.xcr` text (`pay_to.handle`, `pay_to`, or a
    //    handle-encoded `pay_to.pub` — strictly NEVER a 33-byte TestnetBeta pubkey!) into BOTH
    //    `mainnet_dir/pay_to.handle` AND canonical `mainnet_dir/pay_to.pub` (`HI-33`).
    //    NEVER copy TestnetBeta 33-byte `pay_to.pub`, `pay_to.policy`, or `pay_to.owner` into
    //    `mainnet_dir`.
    if !result.copied_pay_to_pub
        && fs::symlink_metadata(mainnet_dir.join(xcr_node::PAY_TO_FILE)).is_err()
    {
        let mut handle_norm: Option<String> = None;
        for candidate_name in [PAY_TO_HANDLE_MIGRATE_FILE, PAY_TO_HANDLE_FILE] {
            if let Some(raw_handle) = read_owner_only_if_present(
                &testnet_dir.join(candidate_name),
                MAX_PAY_TO_META_MIGRATE_BYTES,
            )? && let Ok(text) = std::str::from_utf8(&raw_handle)
                && let Some(RewardTarget::Handle(norm)) = RewardTarget::from_handle(text.trim())
            {
                handle_norm = Some(norm);
                break;
            }
        }
        if handle_norm.is_none()
            && let Some(raw_pub) = read_owner_only_if_present(
                &testnet_dir.join(xcr_node::PAY_TO_FILE),
                MAX_PAY_TO_PUB_MIGRATE_BYTES,
            )?
            && let Some(RewardTarget::Handle(norm)) = xcr_node::pay_to_target(&raw_pub)
        {
            handle_norm = Some(norm);
        }
        if let Some(norm) = handle_norm {
            let canonical_line = format!("@{norm}.xcr\n");
            result.copied_pay_to_handle = write_if_missing_owner_only(
                &mainnet_dir.join(PAY_TO_HANDLE_MIGRATE_FILE),
                canonical_line.as_bytes(),
            )?;
            if let Some(canonical_pay_to) = xcr_node::pay_to_handle_bytes(&norm) {
                result.copied_pay_to_pub = write_if_missing_owner_only(
                    &mainnet_dir.join(xcr_node::PAY_TO_FILE),
                    &canonical_pay_to,
                )?;
            }
        }
    }

    Ok(result)
}

/// Validates an existing `<data_dir>/node_identity.bin` before starting `xcr-node`, failing closed
/// with an explicit diagnostic if the file is unreadable, symlinked, open to other users,
/// truncated, zeroed, or corrupt instead of allowing silent validator identity regeneration
/// (`[MED-1]`).
///
/// Returns `Ok(())` when `node_identity.bin` does not yet exist (first-run fresh directory) or
/// holds a valid 40-byte owner-only `XCRNKEY1` identity record.
pub fn verify_existing_node_identity(data_dir: &Path) -> Result<(), String> {
    let key_path = data_dir.join(NODE_IDENTITY_FILE);
    let meta = match fs::symlink_metadata(&key_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!(
                "refusing to start node: could not inspect existing node identity {}: {err}",
                key_path.display()
            ));
        }
    };
    if !is_non_symlink_regular_file(&meta) {
        return Err(format!(
            "refusing to start node: {} is not a regular file (symlink or directory detected). \
             Restore a valid {} file from backup before starting.",
            key_path.display(),
            NODE_IDENTITY_FILE
        ));
    }
    let mut raw = xcr_secrets::read_owner_only_file(&key_path).map_err(|err| {
        format!(
            "refusing to start node: existing node identity {} is unreadable or not owner-only ({err}). \
             Fix permissions or restore from backup; refusing silent validator identity replacement.",
            key_path.display()
        )
    })?;
    let newer_res = xcr_secrets::key_file::NODE_IDENTITY.refuse_newer(&key_path, &raw);
    let expected_magic = xcr_secrets::key_file::NODE_IDENTITY.magic(1);
    let version_ok = xcr_secrets::key_file::NODE_IDENTITY.version(&raw) == Some(1);
    let raw_len = raw.len();
    let seed_nonzero = raw_len == NODE_IDENTITY_FILE_LEN && raw[8..40] != [0u8; 32];
    xcr_secrets::zeroize_bytes(&mut raw);
    newer_res.map_err(|err| err.to_string())?;
    if !version_ok || !seed_nonzero {
        return Err(format!(
            "refusing to replace corrupt node identity {} (expected {}-byte {} file with non-zero seed, got {} bytes). \
             Restore {} from backup, or manually move/remove it to explicitly generate a new validator identity.",
            key_path.display(),
            NODE_IDENTITY_FILE_LEN,
            expected_magic,
            raw_len,
            key_path.display()
        ));
    }
    Ok(())
}

/// Information about a Testnet daemon still running across the `MAINNET_GENESIS_UNIX` cutover
/// transition (`[CRIT-1]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutoverDaemonInfo {
    pub data_dir: PathBuf,
    pub pid: Option<u32>,
    pub rpc: Option<SocketAddr>,
    pub lock_held: bool,
}

/// Detects an active Testnet daemon (`node-testnet/node.pid`, `node.lock`, or live RPC) when the
/// active `Layout` has flipped to Mainnet at/after `MAINNET_GENESIS_UNIX`, eliminating midnight
/// TUI/CLI split-brain (`[CRIT-1]`).
pub fn detect_cutover_testnet_daemon(layout: &Layout) -> Option<CutoverDaemonInfo> {
    if layout.node_dir_override().is_some() || layout.network_name() != "mainnet" {
        return None;
    }
    let active_dir = layout.node_dir();
    let testnet_dir = layout.node_dir_for_network("testnet");
    if testnet_dir == active_dir || !testnet_dir.is_dir() {
        return None;
    }
    let lock_held = is_node_lock_held(&testnet_dir);
    let pid = live_pid_in_dir(&testnet_dir, |p| is_live_node_pid_for_dir(p, &testnet_dir));
    let rpc = match pid {
        Some(_) => rpc_addr_in_dir(&testnet_dir),
        None => probe_live_rpc_in_dir(&testnet_dir),
    };
    if pid.is_some() || rpc.is_some() || lock_held {
        Some(CutoverDaemonInfo {
            data_dir: testnet_dir,
            pid,
            rpc,
            lock_held,
        })
    } else {
        None
    }
}

/// Entrypoint for `xcr-console run`. Blocks until shut down or terminated, automatically cutting
/// over from `TestnetBeta` to `Mainnet` at `MAINNET_GENESIS_UNIX` unless explicitly pinned.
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

/// Runs the node foreground loop for `layout` with OS signal graceful shutdown (`[S5-C5]`),
/// continuous runtime `node.log` rotation (`[S5-C6]`), and automatic Testnet -> Mainnet midnight
/// cutover with `pay_to` preservation (`[CRIT-1]`, `[HIGH-1]`).
pub fn run_at(layout: &Layout) -> Result<(), String> {
    run_at_with_stop_flag(layout, Arc::new(AtomicBool::new(false)))
}

/// Same as [`run_at`], additionally observing a caller-owned cooperative `stop` flag (`[S5-C5]`).
pub fn run_at_with_stop_flag(layout: &Layout, stop: Arc<AtomicBool>) -> Result<(), String> {
    let _ = xcr_console_sys::install_graceful_shutdown_handlers();
    // Capture the running executable path BEFORE any cutover or upgrade file mutation (`AGENTS.md`).
    let current_exe = std::env::current_exe().ok();
    let mut log_rotator = start_log_rotation_monitor_from_env_or_path(Some(layout.log_file()));

    let mut prepared = prepare(layout)?;
    let mut current_network = layout.network_profile();
    let mut auto_cutover =
        current_network == NetworkProfile::TestnetBeta && layout.auto_cutover_to_mainnet();

    // If starting directly on Mainnet (e.g., first boot after 2027-01-01), promote only verified
    // pre-staged Mainnet reward files (or network-neutral handle text) without ever copying
    // TestnetBeta keys or overwriting existing Mainnet files (`C-C08`).
    if current_network == NetworkProfile::Mainnet && layout.node_dir_override().is_none() {
        let testnet_dir = layout.node_dir_for_network("testnet");
        if testnet_dir != prepared.cfg.mesh.data_dir && testnet_dir.is_dir() {
            let migrated =
                migrate_pay_to_for_mainnet_cutover(&testnet_dir, &prepared.cfg.mesh.data_dir)
                    .map_err(|e| format!("failed promoting Mainnet reward routing: {e}"))?;
            if migrated.any_copied() {
                prepared.reward_line = describe_reward_routing(&prepared.cfg.mesh.data_dir);
                println!(
                    "[CUTOVER] Promoted Mainnet reward routing into {} ({}).",
                    prepared.cfg.mesh.data_dir.display(),
                    prepared.reward_line
                );
            }
        }
    }

    loop {
        if xcr_console_sys::sync_shutdown_into(&stop) {
            return Ok(());
        }
        let data_dir = prepared.cfg.mesh.data_dir.clone();
        let node_lock = match headless::configure_runtime_and_watchdog_with_lock(
            &data_dir,
            &mut prepared.cfg.mesh.seed_peers,
            prepared.cfg.mesh.bind_addr,
            current_network,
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
        let stop_guard = CooperativeStopGuard::start(data_dir.clone(), Arc::clone(&stop));
        write_node_version_in_dir(&data_dir);

        println!("xcr-console is running on {}.", prepared.cfg.network_name);
        println!("{}", prepared.reward_line);
        let _ = io::stdout().flush();

        let opts = NodeRunOptions {
            reward_pubkey_override: None,
            auto_cutover_to_mainnet: auto_cutover,
            max_hot_accounts: DEFAULT_MAX_HOT_ACCOUNTS,
        };
        let res = xcr_node::run_mesh_peer_with_options(prepared.cfg.mesh, opts)
            .map_err(|e| e.to_string());
        drop(stop_guard);
        clear_own_pid_in_dir(&data_dir);
        drop(node_lock);

        match res? {
            NodeShutdownReason::Stopped => return Ok(()),
            NodeShutdownReason::UpgradeRestart(new_exe) => {
                // `node_lock` has already been dropped above so the upgraded binary acquires
                // `node.lock` cleanly on Windows without handle-teardown contention (`20 HIGH-09`).
                xcr_node::self_update::exec_or_spawn_updated_node(&new_exe)
                    .map_err(|e| format!("failed launching upgraded node: {e}"))?;
                return Ok(());
            }
            NodeShutdownReason::MainnetCutoverReached => {
                if xcr_console_sys::sync_shutdown_into(&stop) {
                    return Ok(());
                }
                let mainnet_dir = if layout.node_dir_override().is_some() {
                    crate::layout::derive_mainnet_cutover_dir(&data_dir)
                } else {
                    layout.node_dir_for_network("mainnet")
                };
                println!(
                    "[CUTOVER] Mainnet genesis reached ({}); TestnetBeta flushed cleanly. Transitioning to Mainnet in {}...",
                    xcr_consensus::MAINNET_GENESIS_ISO8601,
                    mainnet_dir.display()
                );
                let _ = io::stdout().flush();

                let migrated = migrate_pay_to_for_mainnet_cutover(&data_dir, &mainnet_dir)
                    .map_err(|e| {
                        format!(
                            "failed promoting Mainnet reward routing from {} into {}: {e}",
                            data_dir.display(),
                            mainnet_dir.display()
                        )
                    })?;
                if migrated.any_copied() {
                    println!(
                        "[CUTOVER] Promoted Mainnet reward routing files into {} (pub={}, policy={}, handle={}).",
                        mainnet_dir.display(),
                        migrated.copied_pay_to_pub,
                        migrated.copied_pay_to_policy,
                        migrated.copied_pay_to_handle
                    );
                }
                let _ = io::stdout().flush();

                // MD-22: Stop rotating `node-testnet/node.log` immediately upon cutover.
                drop(log_rotator.take());

                // When running detached with stdout/stderr redirected to `node-testnet/node.log`
                // (`XCR_NODE_LOG_FILE` set by `spawn_child`), hand off to a fresh `xcr-console run`
                // targeting `mainnet_dir` with stdout/stderr and `XCR_NODE_LOG_FILE` bound to
                // `mainnet_dir/node.log` so TUI "Recent node log" stays live post-cutover and
                // Mainnet logs never bleed into `node-testnet/node.log`.
                if std::env::var_os(NODE_LOG_FILE_ENV).is_some()
                    && let Some(exe) = current_exe.as_deref()
                {
                    let child =
                        spawn_cutover_mainnet_detached(exe, layout, &mainnet_dir).map_err(|e| {
                            format!(
                                "failed re-execing Mainnet node with log bound to {}: {e}",
                                mainnet_dir.join("node.log").display()
                            )
                        })?;
                    let child_pid = child.id();
                    let _ = xcr_secrets::write_owner_only_file(
                        &mainnet_dir.join("node.pid"),
                        format!("{child_pid}\n").as_bytes(),
                    );
                    return Ok(());
                }

                // Foreground / systemd mode (no `XCR_NODE_LOG_FILE` redirect): rebind log rotation
                // monitor onto `mainnet_dir/node.log` and continue in-process on Mainnet.
                log_rotator =
                    start_log_rotation_monitor_for_explicit_path(mainnet_dir.join("node.log"));

                current_network = NetworkProfile::Mainnet;
                auto_cutover = false;
                let reward_line = describe_reward_routing(&mainnet_dir);
                prepared = Prepared {
                    cfg: PreparedConfig {
                        mesh: MeshPeerConfig {
                            network: to_node_network(current_network),
                            bind_addr: select_bind_addr(9501),
                            data_dir: mainnet_dir,
                            seed_peers: Vec::new(),
                            min_quorum_peers: current_network.min_genesis_quorum_peers(),
                            epoch_interval: Duration::from_millis(
                                current_network.epoch_interval_ms(),
                            ),
                            rules: None,
                        },
                        network_name: "mainnet".to_owned(),
                    },
                    reward_line,
                };
            }
            _ => return Ok(()),
        }
    }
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

/// Loads and cryptographically verifies `<node_dir>/pay_to.policy` via `xcr-node` (`DM-C1`).
pub fn load_reward_policy_from_dir(
    node_dir: &Path,
) -> io::Result<Option<xcr_node::SignedRewardPolicy>> {
    xcr_node::load_reward_policy_from_dir(node_dir)
}

/// Verifies owner consistency and atomically persists `<node_dir>/pay_to.policy` via `xcr-node`
/// (`DM-C1`).
pub fn save_reward_policy_to_dir(
    node_dir: &Path,
    policy: &xcr_node::SignedRewardPolicy,
) -> io::Result<()> {
    xcr_node::save_reward_policy_to_dir(node_dir, policy)
}

/// Reads the configured plain `pay_to.pub` reward target (`PublicKey` or `@handle.xcr`) from
/// `node_dir` via `xcr-node` (`DM-C1`).
pub fn read_pay_to_target(node_dir: &Path) -> Option<RewardTarget> {
    xcr_node::read_pay_to_target(node_dir)
}

/// Human-readable description of the active reward routing configured inside `node_dir`.
pub fn describe_reward_routing(node_dir: &Path) -> String {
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

/// Spawns `xcr-console run` detached using the same unified server `Layout` as [`stop`] and
/// [`status`] (`18 H-06`). Returns an existing live pid without starting a duplicate.
pub fn start_detached(exe: &Path) -> Result<u32, String> {
    start_detached_at(&Layout::from_env().with_live_server_node_dir(), exe)
}

pub fn start_detached_at(layout: &Layout, exe: &Path) -> Result<u32, String> {
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let active_dir = layout.node_dir();
    verify_existing_node_identity(&active_dir)?;
    if let Some(pid) = live_pid(layout) {
        if running_daemon_matches_current_version(&active_dir) {
            return Ok(pid);
        }
        // A background daemon from an older build is still running: flush & stop it cleanly so
        // the newly launched `xcr-console` binary upgrades it automatically without manual Stop/Start.
        let _ = stop_node_in_dir(&active_dir)?;
    }

    // Across the 2027-01-01 Mainnet cutover, if an older/in-flight Testnet daemon is still running
    // in `node-testnet/`, hand off cleanly (flushing WAL & releasing port 9501) and promote only
    // verified pre-staged Mainnet reward files (never TestnetBeta keys) into `node-mainnet/`
    // before spawning Mainnet (`[CRIT-1]`, `C-C08`).
    if layout.node_dir_override().is_none() && layout.network_name() == "mainnet" {
        if let Some(cutover_info) = detect_cutover_testnet_daemon(layout) {
            let _ = stop_node_in_dir(&cutover_info.data_dir)?;
            // If the Testnet daemon self-cutover into `node-mainnet/` while we waited, return it!
            if let Some(pid) = live_pid(layout) {
                return Ok(pid);
            }
        }
        let testnet_dir = layout.node_dir_for_network("testnet");
        if testnet_dir != active_dir && testnet_dir.is_dir() {
            migrate_pay_to_for_mainnet_cutover(&testnet_dir, &active_dir)
                .map_err(|e| format!("failed promoting Mainnet reward routing: {e}"))?;
        }
    }

    // Probe exclusive OS `node.lock` before spawning so duplicate nodes can never corrupt `credit.wal`.
    match try_acquire_node_lock(&active_dir) {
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
    // Avoid PID-clobber race (`18 M-05`): only create `node.pid` atomically (`O_CREAT | O_EXCL`)
    // when absent, or replace a stale dead PID when `node.lock` is not already held by a winning
    // concurrent daemon that wrote its own PID.
    let pid_path = layout.pid_file();
    let pid_payload = format!("{pid}\n");
    match xcr_secrets::create_new_owner_only_file(&pid_path) {
        Ok(mut f) => {
            use std::io::Write as _;
            f.write_all(pid_payload.as_bytes()).map_err(|e| {
                format!("xcr-console started (pid {pid}) but its pid could not be recorded: {e}")
            })?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if let Some(winner) = live_pid(layout)
                && winner != pid
            {
                return Ok(winner);
            }
            if !is_node_lock_held(&active_dir) {
                layout.write_pid(pid).map_err(|e| {
                    format!(
                        "xcr-console started (pid {pid}) but its pid could not be recorded: {e}"
                    )
                })?;
            }
        }
        Err(e) => {
            return Err(format!(
                "xcr-console started (pid {pid}) but its pid could not be recorded: {e}"
            ));
        }
    }
    write_node_version_in_dir(&active_dir);
    Ok(pid)
}

/// Automatically upgrades an already-running local background node daemon (or lingering pre-cutover
/// Testnet daemon) when a newer `xcr-console` binary launches, flushing `credit.wal` cleanly and
/// restarting the daemon on [`std::env::current_exe`] without requiring manual Stop -> Start.
///
/// Strictly no-ops when:
/// - `layout.node_dir_override().is_some()` (never touches external `systemd` / cloud seed dirs),
/// - the current executable is not `xcr-console` (e.g. unit test runners),
/// - no local daemon is running, or
/// - the running daemon already matches [`current_node_version_stamp`].
pub fn upgrade_running_daemon_if_outdated(layout: &Layout) -> Option<Result<u32, String>> {
    if layout.node_dir_override().is_some() {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let stem = exe
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)?;
    if stem != "xcr-console" {
        return None;
    }
    let active_dir = layout.node_dir();
    let needs_upgrade = (live_pid(layout).is_some()
        && !running_daemon_matches_current_version(&active_dir))
        || detect_cutover_testnet_daemon(layout).is_some();
    if !needs_upgrade {
        return None;
    }
    Some(start_detached_at(layout, &exe))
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
    spawn_detached_with_auto_update(exe, layout, None)
}

fn spawn_detached_with_auto_update(
    exe: &Path,
    layout: &Layout,
    auto_update_override: Option<&str>,
) -> Result<Child, String> {
    #[cfg(windows)]
    {
        match spawn_child(exe, layout, true, auto_update_override) {
            Ok(child) => Ok(child),
            Err(_) => spawn_child(exe, layout, false, auto_update_override)
                .map_err(|e| format!("could not start node: {e}")),
        }
    }
    #[cfg(not(windows))]
    {
        spawn_child(exe, layout, false, auto_update_override)
            .map_err(|e| format!("could not start node: {e}"))
    }
}

/// Summary returned to the interactive TUI when the operator presses `[u]` on the red
/// `Out of date` warning banner.
#[derive(Clone, Debug)]
pub struct NodeUpdateTriggerReport {
    pub title: String,
    pub ok: bool,
    pub lines: Vec<String>,
}

/// Checks local node update state and triggers an immediate update when possible:
/// 1. If the running local daemon is behind `exe` on disk, restarts it onto `exe` immediately.
/// 2. If a newer signed P2P release is announced on the mesh and the managed local daemon is not
///    already running in `eager` auto-update mode, restarts it with `XCR_AUTO_UPDATE=eager` so the
///    5-gate self-updater pulls, verifies, and applies the release without waiting for canary waves.
/// 3. Otherwise reports the exact swarm status (staged build, safeguard stage, or peers ahead).
pub fn trigger_node_update_at(layout: &Layout, exe: Option<&Path>) -> NodeUpdateTriggerReport {
    if let Some(res) = upgrade_running_daemon_if_outdated(layout) {
        return match res {
            Ok(pid) => NodeUpdateTriggerReport {
                title: "Node Updated & Restarted".to_owned(),
                ok: true,
                lines: vec![format!(
                    "Background node restarted onto the newer xcr-console binary (pid {pid})."
                )],
            },
            Err(err) => NodeUpdateTriggerReport {
                title: "Node Update Failed".to_owned(),
                ok: false,
                lines: vec![err],
            },
        };
    }

    let rpc_addr = match local_rpc(layout) {
        Ok(addr) => addr,
        Err(err) => {
            return NodeUpdateTriggerReport {
                title: "Local Node Not Reachable".to_owned(),
                ok: false,
                lines: vec![
                    format!("No running local node answered RPC ({err})."),
                    "Start the node with [1] or replace xcr-console with the newer build."
                        .to_owned(),
                ],
            };
        }
    };

    let status = match xcr_p2p::rpc_call(
        rpc_addr,
        &xcr_p2p::NodeRpcRequest::GetNodeUpdateStatus,
        Duration::from_secs(2),
    ) {
        Ok(xcr_p2p::NodeRpcResponse::NodeUpdateStatus(st)) => st,
        Ok(other) => {
            return NodeUpdateTriggerReport {
                title: "Update Check Failed".to_owned(),
                ok: false,
                lines: vec![format!("Unexpected RPC response from local node: {other:?}")],
            };
        }
        Err(err) => {
            return NodeUpdateTriggerReport {
                title: "Update Check Failed".to_owned(),
                ok: false,
                lines: vec![format!("Could not query local node update status: {err}")],
            };
        }
    };

    if status.latest_seen_build <= status.current_build && status.peers_ahead_count == 0 {
        return NodeUpdateTriggerReport {
            title: "Node Up to Date".to_owned(),
            ok: true,
            lines: vec![format!(
                "Running build {} ({}). No newer release or peers ahead detected.",
                status.current_build, status.current_version
            )],
        };
    }

    let mut lines = vec![format!(
        "Running: {} (build {}, auto-update mode: {})",
        status.current_version, status.current_build, status.auto_update_mode
    )];

    if status.latest_seen_build > status.current_build {
        lines.push(format!(
            "Signed P2P release available: build {} ({} of {} peers ahead)",
            status.latest_seen_build, status.peers_ahead_count, status.total_peers
        ));
        if status.staged_ready_build > status.current_build {
            lines.push(format!(
                "Staged & pre-flight passed: build {} (stage: {}, unlock epoch {})",
                status.staged_ready_build, status.canary_wave, status.rollout_unlock_epoch
            ));
        } else {
            lines.push(format!(
                "Swarm stage: {} (unlock epoch {})",
                status.canary_wave, status.rollout_unlock_epoch
            ));
        }

        // Avoid killing a daemon already running `canary`/`eager`/`locked-in` while a shadow
        // replay is in flight (which would reset its 24h shadow progress back to 0). Only restart
        // into `eager` when auto-update is currently disabled/stage-only, or when the new build is
        // already staged and ready to boot.
        let needs_restart_to_enable = status.auto_update_mode.eq_ignore_ascii_case("off")
            || status.auto_update_mode.eq_ignore_ascii_case("stage")
            || status.staged_ready_build > status.current_build;
        if layout.node_dir_override().is_none()
            && needs_restart_to_enable
            && let Some(exe_path) = exe
        {
            let active_dir = layout.node_dir();
            if let Err(err) = stop_node_in_dir(&active_dir) {
                lines.push(format!(
                    "Could not restart local node into eager auto-update mode: {err}"
                ));
                return NodeUpdateTriggerReport {
                    title: "Update Trigger Incomplete".to_owned(),
                    ok: false,
                    lines,
                };
            }
            let resolved = resolve_node_exe(exe_path);
            match spawn_detached_with_auto_update(&resolved, layout, Some("eager")) {
                Ok(child) => {
                    let pid = child.id();
                    std::thread::spawn(move || {
                        let mut child = child;
                        let _ = child.wait();
                    });
                    let _ = layout.write_pid(pid);
                    write_node_version_in_dir(&active_dir);
                    lines.push(format!(
                        "Restarted local node (pid {pid}) with auto-update=eager to pull, verify, and apply build {} automatically.",
                        status.latest_seen_build
                    ));
                    return NodeUpdateTriggerReport {
                        title: "Update Triggered (Eager Swarm)".to_owned(),
                        ok: true,
                        lines,
                    };
                }
                Err(err) => {
                    lines.push(format!("Failed restarting local node in eager mode: {err}"));
                    return NodeUpdateTriggerReport {
                        title: "Update Trigger Failed".to_owned(),
                        ok: false,
                        lines,
                    };
                }
            }
        }

        lines.push(
            "Self-update is already active and will swap automatically once the 5 safety gates (constitution check, shadow replay, and notice period) complete."
                .to_owned(),
        );
        return NodeUpdateTriggerReport {
            title: "Verified Update In Progress".to_owned(),
            ok: true,
            lines,
        };
    }

    lines.push(format!(
        "Peers ahead: {} of {} connected peers are running a newer build.",
        status.peers_ahead_count, status.total_peers
    ));
    lines.push(
        "No signed P2P swarm release manifest is announced on the mesh yet. Once a signed release is seeded, pressing [u] (or auto-update) will pull and install it automatically; for local/unseeded builds, replace xcr-console with the newer binary and restart."
            .to_owned(),
    );
    NodeUpdateTriggerReport {
        title: "Newer Peers Detected (No Signed Manifest Yet)".to_owned(),
        ok: true,
        lines,
    }
}

#[cfg(unix)]
fn current_uid() -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    use std::sync::OnceLock;
    static CACHED_UID: OnceLock<u32> = OnceLock::new();
    if let Some(&uid) = CACHED_UID.get() {
        return Ok(uid);
    }
    let (reader, _writer) = io::pipe()?;
    let uid = fs::File::from(std::os::fd::OwnedFd::from(reader))
        .metadata()?
        .uid();
    let _ = CACHED_UID.set(uid);
    Ok(uid)
}

fn rotated_log_path_for(path: &Path, index: usize) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

#[cfg(test)]
fn rotated_log_path(path: &Path) -> PathBuf {
    rotated_log_path_for(path, 1)
}

#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

fn is_non_symlink_regular_file(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
    }
    true
}

fn is_non_symlink_dir(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
    }
    true
}

/// Verifies `path` has a valid filename and its parent directory (if non-empty) is a real
/// non-symlink / non-reparse-point owner-only directory so log operations and rotations cannot be
/// redirected via symlink/directory races or world-writable directories.
fn verify_log_parent_dir_safe(path: &Path) -> io::Result<()> {
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a valid log file path", path.display()),
        ));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let pmeta = fs::symlink_metadata(parent)?;
        if !is_non_symlink_dir(&pmeta) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "log parent directory {} is not a real non-symlink directory",
                    parent.display()
                ),
            ));
        }
        if !xcr_secrets::is_owner_only(parent) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "log parent directory {} is not restricted to owner-only permissions",
                    parent.display()
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn unix_nofollow_nonblock_flags() -> Option<i32> {
    match (
        xcr_secrets::unix_o_nofollow(),
        xcr_secrets::unix_o_nonblock(),
    ) {
        (Some(nf), Some(nb)) => Some(nf | nb),
        (Some(nf), None) => Some(nf),
        (None, Some(nb)) => Some(nb),
        (None, None) => None,
    }
}

/// Opens an existing regular file for reading strictly without following symlinks or reparse
/// points (verifying file type, non-reparse-point attributes, `(dev, ino)` match, and UID
/// ownership on Unix). Used by log rotation, `tail_log_lines`, and offline WAL readiness checks.
pub(crate) fn open_log_read_nofollow(path: &Path) -> io::Result<fs::File> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let pmeta = fs::symlink_metadata(parent)?;
        if !is_non_symlink_dir(&pmeta) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} parent is not a real directory", path.display()),
            ));
        }
    }
    let seen = fs::symlink_metadata(path)?;
    if !is_non_symlink_regular_file(&seen) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        if let Some(f) = unix_nofollow_nonblock_flags() {
            opts.custom_flags(f);
        }
        let file = opts.open(path)?;
        let fmeta = file.metadata()?;
        if !is_non_symlink_regular_file(&fmeta)
            || (fmeta.dev(), fmeta.ino()) != (seen.dev(), seen.ino())
            || fmeta.uid() != current_uid()?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} failed no-follow regular-file ownership check",
                    path.display()
                ),
            ));
        }
        Ok(file)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let fmeta = file.metadata()?;
        if !is_non_symlink_regular_file(&fmeta) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let file = fs::OpenOptions::new().read(true).open(path)?;
        if !is_non_symlink_regular_file(&file.metadata()?) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }
}

/// Ensures `path` exists as a regular owner-only file inside a verified owner-only parent
/// directory before opening for append (creating it exclusively via
/// `xcr_secrets::create_new_owner_only_file` when absent so Windows gets an explicit owner-only
/// DACL as well as Unix `0600`), then opens for append without following symbolic links or
/// reparse points.
fn open_log_handle_nofollow(path: &Path) -> io::Result<fs::File> {
    verify_log_parent_dir_safe(path)?;
    let existed_meta = match fs::symlink_metadata(path) {
        Ok(meta) if !is_non_symlink_regular_file(&meta) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(meta) => Some(meta),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            match xcr_secrets::create_new_owner_only_file(path) {
                Ok(created) => drop(created),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            None
        }
        Err(err) => return Err(err),
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let mut opts = fs::OpenOptions::new();
        opts.append(true).mode(0o600);
        if let Some(f) = unix_nofollow_nonblock_flags() {
            opts.custom_flags(f);
        }
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if !is_non_symlink_regular_file(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        if let Some(seen) = existed_meta
            && (meta.dev(), meta.ino()) != (seen.dev(), seen.ino())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} changed while opening", path.display()),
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
        let _ = existed_meta;
        let file = fs::OpenOptions::new()
            .append(true)
            .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        if !is_non_symlink_regular_file(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        if !xcr_secrets::is_owner_only(path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is not restricted to owner-only permissions",
                    path.display()
                ),
            ));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = existed_meta;
        if let Ok(meta) = fs::symlink_metadata(path)
            && !is_non_symlink_regular_file(&meta)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        let file = fs::OpenOptions::new().append(true).open(path)?;
        if !is_non_symlink_regular_file(&file.metadata()?) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }
}

/// Opens an existing log file for read+write without following symlinks/reparse points and
/// verifies parent safety, file type, `(dev, ino)` consistency, and ownership so copy-truncate
/// rotation performs stat, copy, and truncate on the exact same verified handle (zero TOCTOU).
fn open_log_rw_nofollow(path: &Path) -> io::Result<fs::File> {
    verify_log_parent_dir_safe(path)?;
    let seen = fs::symlink_metadata(path)?;
    if !is_non_symlink_regular_file(&seen) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true);
        if let Some(f) = unix_nofollow_nonblock_flags() {
            opts.custom_flags(f);
        }
        let file = opts.open(path)?;
        let fmeta = file.metadata()?;
        if !is_non_symlink_regular_file(&fmeta)
            || (fmeta.dev(), fmeta.ino()) != (seen.dev(), seen.ino())
            || fmeta.uid() != current_uid()?
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not an owner-only regular file", path.display()),
            ));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        if !is_non_symlink_regular_file(&file.metadata()?) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        if !xcr_secrets::is_owner_only(path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is not restricted to owner-only permissions",
                    path.display()
                ),
            ));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
        if !is_non_symlink_regular_file(&file.metadata()?) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }
}

/// Validates an untrusted `XCR_NODE_LOG_FILE` path before opening, rotating, or truncating it:
/// - Filename must end with `.log` (case-insensitive) so env overrides can never truncate
///   `credit.wal`, `wallet.xcr`, `node_identity.bin`, or system files like `/etc/passwd`.
/// - Parent directory must be a real non-symlink, owner-only directory.
/// - If the file already exists, it must pass `open_log_rw_nofollow` (non-symlink regular file,
///   not a FIFO/device/directory, owned by the current user with owner-only permissions).
pub fn validate_node_log_file_path(path: &Path) -> io::Result<()> {
    let Some(name_str) = path.file_name().and_then(|n| n.to_str()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a valid UTF-8 log filename", path.display()),
        ));
    };
    if !name_str.to_ascii_lowercase().ends_with(".log") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing non-.log path {} for {NODE_LOG_FILE_ENV}",
                path.display()
            ),
        ));
    }
    verify_log_parent_dir_safe(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => {
            let _verified = open_log_rw_nofollow(path)?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn remove_rotated_slot_safely(slot: &Path) -> io::Result<()> {
    match fs::symlink_metadata(slot) {
        Ok(meta) if meta.file_type().is_dir() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is a directory", slot.display()),
        )),
        Ok(meta) if !is_non_symlink_regular_file(&meta) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is a symlink or non-regular file", slot.display()),
        )),
        Ok(_) => fs::remove_file(slot),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn shift_rotated_slots(base: &Path, max_rotated: usize) -> io::Result<()> {
    if max_rotated == 0 {
        return Ok(());
    }
    verify_log_parent_dir_safe(base)?;
    // Remove oldest slot `.<max_rotated>` first to cap total generations strictly at `max_rotated`.
    let oldest = rotated_log_path_for(base, max_rotated);
    remove_rotated_slot_safely(&oldest)?;

    // Shift `.(max_rotated - 1) -> .max_rotated`, ..., `.1 -> .2`.
    for idx in (1..max_rotated).rev() {
        let src = rotated_log_path_for(base, idx);
        let dst = rotated_log_path_for(base, idx + 1);
        match fs::symlink_metadata(&src) {
            Ok(meta) if !is_non_symlink_regular_file(&meta) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is not a regular file", src.display()),
                ));
            }
            Ok(meta) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.uid() != current_uid()? {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("{} belongs to another user", src.display()),
                        ));
                    }
                }
                let src_len = meta.len();
                remove_rotated_slot_safely(&dst)?;
                if let Err(rename_err) = fs::rename(&src, &dst) {
                    #[cfg(windows)]
                    {
                        let _ = rename_err;
                        let mut reader = open_log_read_nofollow(&src)?;
                        copy_handle_to_owner_only_slot(&mut reader, &dst, src_len)?;
                        drop(reader);
                        let _ = fs::remove_file(&src);
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = src_len;
                        return Err(rename_err);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn copy_handle_to_owner_only_slot(
    reader: &mut fs::File,
    dst: &Path,
    copy_cap: u64,
) -> io::Result<()> {
    verify_log_parent_dir_safe(dst)?;
    let mut nonce = [0u8; 8];
    xcr_crypto::os_random_fill(&mut nonce);
    let mut tmp_name = dst
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("node.log.1"));
    tmp_name.push(format!(
        ".{}.{:016x}.rot.tmp",
        std::process::id(),
        u64::from_le_bytes(nonce)
    ));
    let tmp = dst.with_file_name(tmp_name);

    let mut writer = xcr_secrets::create_new_owner_only_file(&tmp)?;
    reader.seek(SeekFrom::Start(0))?;
    let mut remaining = copy_cap;
    let mut buf = [0u8; 64 * 1024];
    let copy_res = (|| -> io::Result<()> {
        while remaining > 0 {
            let to_read = (buf.len() as u64).min(remaining) as usize;
            let n = reader.read(&mut buf[..to_read])?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            remaining = remaining.saturating_sub(n as u64);
        }
        writer.sync_all()?;
        Ok(())
    })();
    drop(writer);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    remove_rotated_slot_safely(dst)?;
    if let Err(err) = xcr_secrets::replace_file_write_through_preserving_acl(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Performs copy-truncate rotation on `path` when its size exceeds `max_bytes`:
/// opens `path` once via `open_log_rw_nofollow`, shifts `node.log.1..max_rotated`, copies from
/// that verified handle into an owner-only `node.log.1`, and truncates the same handle in place
/// to 0 bytes so open `O_APPEND` / `FILE_APPEND_DATA` child FDs resume at byte 0 with zero
/// symlink/ACL TOCTOU (`[S5-C6]`, `[MED-1]`).
pub fn rotate_log_file_copy_truncate(
    path: &Path,
    max_bytes: u64,
    max_rotated: usize,
) -> io::Result<bool> {
    verify_log_parent_dir_safe(path)?;
    let mut file = match open_log_rw_nofollow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let cur_len = file.metadata()?.len();
    if cur_len <= max_bytes {
        return Ok(false);
    }
    if max_rotated > 0 {
        shift_rotated_slots(path, max_rotated)?;
        let slot1 = rotated_log_path_for(path, 1);
        copy_handle_to_owner_only_slot(&mut file, &slot1, cur_len)?;
    }
    file.set_len(0)?;
    let _ = file.sync_data();
    Ok(true)
}

fn rotate_log_ring(path: &Path, max_rotated: usize, copy_cap: u64) -> io::Result<()> {
    verify_log_parent_dir_safe(path)?;
    let verified = open_log_rw_nofollow(path)?;
    let cur_len = verified.metadata()?.len();
    if max_rotated == 0 {
        verified.set_len(0)?;
        return Ok(());
    }
    drop(verified);
    shift_rotated_slots(path, max_rotated)?;
    let slot1 = rotated_log_path_for(path, 1);
    remove_rotated_slot_safely(&slot1)?;
    match fs::rename(path, &slot1) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Windows open-file fallback (`[MED-1]`): if another terminal (`Get-Content -Wait`)
            // holds `node.log` open for reading, copy from a verified no-follow handle into
            // owner-only `node.log.1` and truncate that same handle in place.
            let mut file = open_log_rw_nofollow(path)?;
            copy_handle_to_owner_only_slot(&mut file, &slot1, copy_cap.max(cur_len))?;
            file.set_len(0)?;
            Ok(())
        }
    }
}

/// Continuous runtime size-rotating, symlink-safe, owner-only node log writer (`[S5-C6]`).
///
/// Enforces a hard per-file cap (`max_bytes`, default [`MAX_NODE_LOG_BYTES`] = 16 MiB) and
/// bounded archive ring (`max_rotated`, default [`MAX_ROTATED_LOG_FILES`] = 4 -> `node.log` plus
/// `node.log.1`..`node.log.4`, total `<= 80 MiB` forever).
pub struct RotatingNodeLog {
    path: PathBuf,
    max_bytes: u64,
    max_rotated: usize,
    file: Option<fs::File>,
    current_len: u64,
}

impl RotatingNodeLog {
    /// Opens or creates a rotating owner-only log at `path` with explicit size and archive caps.
    pub fn open(path: impl Into<PathBuf>, max_bytes: u64, max_rotated: usize) -> io::Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            xcr_secrets::create_owner_only_dir(parent)?;
        }
        let max_bytes = max_bytes.max(1);
        let mut file = open_log_handle_nofollow(&path)?;
        let mut current_len = file.metadata()?.len();
        if current_len > max_bytes {
            drop(file);
            rotate_log_ring(&path, max_rotated, current_len)?;
            file = open_log_handle_nofollow(&path)?;
            current_len = file.metadata()?.len();
        }
        Ok(Self {
            path,
            max_bytes,
            max_rotated,
            file: Some(file),
            current_len,
        })
    }

    /// Opens or creates a rotating log using canonical defaults ([`MAX_NODE_LOG_BYTES`] = 16 MiB,
    /// [`MAX_ROTATED_LOG_FILES`] = 4).
    pub fn open_default(path: impl Into<PathBuf>) -> io::Result<Self> {
        Self::open(path, MAX_NODE_LOG_BYTES, MAX_ROTATED_LOG_FILES)
    }

    /// Path of the `index`-th rotated generation (`<base>.<index>`, 1-based).
    pub fn rotated_path(base: &Path, index: usize) -> PathBuf {
        rotated_log_path_for(base, index)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    pub const fn max_rotated(&self) -> usize {
        self.max_rotated
    }

    pub const fn current_len(&self) -> u64 {
        self.current_len
    }

    /// Forces an immediate atomic rotation of the active log file into `.1`..`.max_rotated`.
    pub fn rotate_now(&mut self) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
        }
        rotate_log_ring(&self.path, self.max_rotated, self.current_len)?;
        let reopened = open_log_handle_nofollow(&self.path)?;
        self.current_len = reopened.metadata()?.len();
        self.file = Some(reopened);
        Ok(())
    }

    /// Appends a single log line (adding a trailing `\n` when absent) and rotates if needed.
    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        self.write_all(line.as_bytes())?;
        if !line.ends_with('\n') {
            self.write_all(b"\n")?;
        }
        Ok(())
    }
}

impl Write for RotatingNodeLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_chunk = usize::try_from(self.max_bytes).unwrap_or(usize::MAX).max(1);
        let mut written_total = 0usize;
        while written_total < buf.len() {
            let remaining = &buf[written_total..];
            let chunk_len = remaining.len().min(max_chunk);
            if self.current_len > 0
                && self.current_len.saturating_add(chunk_len as u64) > self.max_bytes
            {
                self.rotate_now()?;
            }
            if self.file.is_none() {
                let reopened = open_log_handle_nofollow(&self.path)?;
                self.current_len = reopened.metadata()?.len();
                self.file = Some(reopened);
            }
            let Some(file) = self.file.as_mut() else {
                return Err(io::Error::other("rotating log handle unavailable"));
            };
            file.write_all(&remaining[..chunk_len])?;
            self.current_len = self.current_len.saturating_add(chunk_len as u64);
            written_total += chunk_len;
        }
        Ok(written_total)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = self.file.as_mut() {
            file.flush()?;
        }
        Ok(())
    }
}

/// RAII background monitor that continuously rotates an active `node.log` during multi-year
/// unattended uptime via [`rotate_log_file_copy_truncate`] (`[S5-C6]`). Wakes and joins
/// immediately on [`Drop`].
pub(crate) struct LogRotationMonitorGuard {
    cancel: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl LogRotationMonitorGuard {
    pub(crate) fn start(
        log_path: PathBuf,
        max_bytes: u64,
        max_rotated: usize,
        poll_interval: Duration,
    ) -> Self {
        let cancel = Arc::new((Mutex::new(false), Condvar::new()));
        let cancel_bg = Arc::clone(&cancel);
        let interval = poll_interval.clamp(Duration::from_millis(20), Duration::from_secs(60));
        let thread = std::thread::Builder::new()
            .name("xcr-log-rotator".to_owned())
            .spawn(move || {
                let (lock, cvar) = &*cancel_bg;
                let Ok(mut stopped) = lock.lock() else {
                    return;
                };
                while !*stopped {
                    let _ = rotate_log_file_copy_truncate(&log_path, max_bytes, max_rotated);
                    match cvar.wait_timeout(stopped, interval) {
                        Ok((guard, _)) => stopped = guard,
                        Err(_) => break,
                    }
                }
            })
            .ok();
        Self { cancel, thread }
    }
}

impl Drop for LogRotationMonitorGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.cancel;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn start_log_rotation_monitor_for_explicit_path(path: PathBuf) -> Option<LogRotationMonitorGuard> {
    match validate_node_log_file_path(&path) {
        Ok(()) => Some(LogRotationMonitorGuard::start(
            path,
            MAX_NODE_LOG_BYTES,
            MAX_ROTATED_LOG_FILES,
            NODE_LOG_MONITOR_INTERVAL,
        )),
        Err(err) => {
            eprintln!("[xcr-console] warning: disabling log rotation for unsafe path ({err})");
            None
        }
    }
}

pub(crate) fn start_log_rotation_monitor_from_env_or_path(
    fallback_path: Option<PathBuf>,
) -> Option<LogRotationMonitorGuard> {
    let validated_env = std::env::var_os(NODE_LOG_FILE_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .and_then(|env_path| match validate_node_log_file_path(&env_path) {
            Ok(()) => Some(env_path),
            Err(err) => {
                eprintln!(
                    "[xcr-console] warning: ignoring unsafe {NODE_LOG_FILE_ENV} ({err}); \
                     refusing to open or truncate untrusted path."
                );
                None
            }
        });
    let target = validated_env.or_else(|| {
        let path = fallback_path?;
        match validate_node_log_file_path(&path) {
            Ok(()) => Some(path),
            Err(err) => {
                eprintln!("[xcr-console] warning: disabling log rotation for unsafe path ({err})");
                None
            }
        }
    })?;
    Some(LogRotationMonitorGuard::start(
        target,
        MAX_NODE_LOG_BYTES,
        MAX_ROTATED_LOG_FILES,
        NODE_LOG_MONITOR_INTERVAL,
    ))
}

/// RAII watcher thread translating OS termination signals (`xcr_console_sys::shutdown_requested`),
/// caller `stop: Arc<AtomicBool>`, and cooperative `<data_dir>/shutdown.req` markers into an
/// authenticated loopback `ShutdownDaemon` RPC so `xcr-node` flushes `credit.wal` cleanly before
/// exiting (`[S5-C5]`).
pub(crate) struct CooperativeStopGuard {
    data_dir: PathBuf,
    cancel: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl CooperativeStopGuard {
    pub(crate) fn start(data_dir: PathBuf, stop: Arc<AtomicBool>) -> Self {
        let req_path = data_dir.join(STOP_REQUEST_FILE);
        // Clear any stale stop marker from a prior shutdown before entering the node loop.
        let _ = fs::remove_file(&req_path);
        let cancel = Arc::new((Mutex::new(false), Condvar::new()));
        let cancel_bg = Arc::clone(&cancel);
        let dir_bg = data_dir.clone();
        let thread = std::thread::Builder::new()
            .name("xcr-stop-watcher".to_owned())
            .spawn(move || {
                let (lock, cvar) = &*cancel_bg;
                let Ok(mut done) = lock.lock() else {
                    return;
                };
                let mut announced = false;
                while !*done {
                    let triggered = xcr_console_sys::sync_shutdown_into(&stop)
                        || dir_bg.join(STOP_REQUEST_FILE).exists();
                    if triggered {
                        stop.store(true, Ordering::SeqCst);
                        if !announced {
                            announced = true;
                            let sig = xcr_console_sys::shutdown_signal();
                            eprintln!(
                                "[SHUTDOWN] Graceful stop requested (signal={sig}); flushing WAL via loopback ShutdownDaemon RPC..."
                            );
                        }
                        if send_local_shutdown_rpc(&dir_bg, Duration::from_millis(500)) {
                            break;
                        }
                    }
                    let wait = if triggered {
                        Duration::from_millis(200)
                    } else {
                        GRACEFUL_STOP_POLL_INTERVAL
                    };
                    match cvar.wait_timeout(done, wait) {
                        Ok((guard, _)) => done = guard,
                        Err(_) => break,
                    }
                }
            })
            .ok();
        Self {
            data_dir,
            cancel,
            thread,
        }
    }
}

impl Drop for CooperativeStopGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.cancel;
        if let Ok(mut done) = lock.lock() {
            *done = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(self.data_dir.join(STOP_REQUEST_FILE));
    }
}

fn send_local_shutdown_rpc(node_dir: &Path, timeout: Duration) -> bool {
    let Some(addr) = rpc_addr_in_dir(node_dir) else {
        return false;
    };
    let Some(token) = xcr_secrets::read_admin_token(node_dir) else {
        return false;
    };
    let req = xcr_p2p::NodeRpcRequest::WithAdminToken {
        token,
        inner: Box::new(xcr_p2p::NodeRpcRequest::ShutdownDaemon),
    };
    matches!(
        xcr_p2p::rpc_call(addr, &req, timeout),
        Ok(xcr_p2p::NodeRpcResponse::AckShutdown)
    )
}

fn open_owner_only_log_with_cap(path: &Path, max_bytes: u64) -> io::Result<fs::File> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        xcr_secrets::create_owner_only_dir(parent)?;
    }
    let file = open_log_handle_nofollow(path)?;
    let cur_len = file.metadata()?.len();
    if cur_len > max_bytes {
        drop(file);
        rotate_log_ring(path, MAX_ROTATED_LOG_FILES, cur_len)?;
        return open_log_handle_nofollow(path);
    }
    Ok(file)
}

fn open_owner_only_log(path: &Path) -> io::Result<fs::File> {
    open_owner_only_log_with_cap(path, MAX_NODE_LOG_BYTES)
}

fn configure_detached_command(cmd: &mut Command, breakaway: bool) {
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
}

fn build_cutover_mainnet_command(
    exe: &Path,
    layout: &Layout,
    mainnet_dir: &Path,
    breakaway: bool,
) -> io::Result<(Command, PathBuf)> {
    xcr_secrets::ensure_owner_only_dir(mainnet_dir)?;
    let log_path = mainnet_dir.join("node.log");
    let log = open_owner_only_log(&log_path)?;
    let log_err = log.try_clone()?;
    let mut cmd = Command::new(exe);
    cmd.arg("run")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .current_dir(&layout.root)
        .env("CREDITS_HOME", &layout.root)
        .env("CREDITS_NETWORK", "mainnet")
        .env(NODE_LOG_FILE_ENV, &log_path);
    if layout.node_dir_override().is_some() {
        cmd.env("CREDITS_NODE_DIR", mainnet_dir);
    } else {
        cmd.env_remove("CREDITS_NODE_DIR");
    }
    configure_detached_command(&mut cmd, breakaway);
    Ok((cmd, log_path))
}

fn spawn_cutover_mainnet_detached(
    exe: &Path,
    layout: &Layout,
    mainnet_dir: &Path,
) -> io::Result<Child> {
    let resolved = resolve_node_exe(exe);
    #[cfg(windows)]
    {
        match build_cutover_mainnet_command(&resolved, layout, mainnet_dir, true)
            .and_then(|(mut cmd, _)| cmd.spawn())
        {
            Ok(child) => Ok(child),
            Err(_) => {
                let (mut cmd, _) =
                    build_cutover_mainnet_command(&resolved, layout, mainnet_dir, false)?;
                cmd.spawn()
            }
        }
    }
    #[cfg(not(windows))]
    {
        let (mut cmd, _) = build_cutover_mainnet_command(&resolved, layout, mainnet_dir, false)?;
        cmd.spawn()
    }
}

fn spawn_child(
    exe: &Path,
    layout: &Layout,
    breakaway: bool,
    auto_update_override: Option<&str>,
) -> io::Result<Child> {
    let log_path = layout.log_file();
    let log = open_owner_only_log(&log_path)?;
    let log_err = log.try_clone()?;
    let mut cmd = Command::new(exe);
    cmd.arg("run")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .current_dir(&layout.root)
        .env("CREDITS_HOME", &layout.root)
        .env(NODE_LOG_FILE_ENV, &log_path);
    if let Some(mode) = auto_update_override {
        cmd.env(xcr_node::self_update::AUTO_UPDATE_ENV, mode);
    }
    if let Some(override_dir) = layout.node_dir_override() {
        cmd.env("CREDITS_NODE_DIR", override_dir);
    } else {
        cmd.env_remove("CREDITS_NODE_DIR");
    }
    if let Some(network_override) = layout.network_override() {
        cmd.env("CREDITS_NETWORK", network_override);
    } else {
        cmd.env_remove("CREDITS_NETWORK");
    }
    configure_detached_command(&mut cmd, breakaway);
    cmd.spawn()
}

/// Stops the recorded node process gracefully via cooperative stop marker + `ShutdownDaemon` RPC,
/// polling every 100ms for up to 30 seconds (`GRACEFUL_SHUTDOWN_TIMEOUT`) so `credit.wal` flushes
/// cleanly before falling back to verified native OS termination (`[S5-C5]`).
pub fn stop() -> Result<String, String> {
    stop_at(&Layout::from_env().with_live_server_node_dir())
}

pub fn stop_at(layout: &Layout) -> Result<String, String> {
    let active_dir = layout.node_dir();
    let active_has_node =
        live_pid_in_dir(&active_dir, |p| is_live_node_pid_for_dir(p, &active_dir)).is_some()
            || is_node_lock_held(&active_dir)
            || probe_live_rpc_in_dir(&active_dir).is_some();

    if active_has_node {
        return stop_node_in_dir(&active_dir);
    }

    // Clear any stale PID in the active directory, then check whether a Testnet daemon is still
    // running across the `2027-01-01` midnight cutover so `xcr-console stop` never orphans it
    // (`[CRIT-1]`).
    clear_pid_in_dir(&active_dir);
    if let Some(cutover) = detect_cutover_testnet_daemon(layout) {
        return stop_node_in_dir(&cutover.data_dir);
    }

    Ok("The node is stopped.".to_owned())
}

fn clear_pid_in_dir(node_dir: &Path) {
    let _ = fs::remove_file(node_dir.join("node.pid"));
}

fn stop_node_in_dir(node_dir: &Path) -> Result<String, String> {
    let Some(pid) = live_pid_in_dir(node_dir, |p| is_live_node_pid_for_dir(p, node_dir)) else {
        clear_pid_in_dir(node_dir);
        let has_external_rpc = probe_live_rpc_in_dir(node_dir).is_some();
        let lock_held = is_node_lock_held(node_dir);
        if !has_external_rpc && !lock_held {
            return Ok("The node is stopped.".to_owned());
        }
        // Write cooperative stop marker and request graceful WAL flush via ShutdownDaemon RPC.
        let stop_marker = node_dir.join(STOP_REQUEST_FILE);
        let _ = xcr_secrets::write_owner_only_file(&stop_marker, b"stop\n");
        let rpc_acked = send_local_shutdown_rpc(node_dir, Duration::from_millis(800));
        if rpc_acked {
            let released = wait_for_lock_release(node_dir, GRACEFUL_SHUTDOWN_TIMEOUT);
            let _ = fs::remove_file(&stop_marker);
            if released {
                return Ok("Stopped xcr-console node via ShutdownDaemon RPC.".to_owned());
            }
            return Ok(
                "Stop sent to xcr-console node via ShutdownDaemon RPC; WAL flush still finishing."
                    .to_owned(),
            );
        }
        if wait_for_lock_release(node_dir, GRACEFUL_SHUTDOWN_TIMEOUT) {
            let _ = fs::remove_file(&stop_marker);
            return Ok("Stopped xcr-console node.".to_owned());
        }
        let _ = fs::remove_file(&stop_marker);
        if is_node_lock_held(node_dir) {
            return Err(format!(
                "a node is holding {} but has no verifiable PID or responsive admin RPC",
                node_dir.join(NODE_LOCK_FILE).display()
            ));
        }
        return Ok("The node is stopped.".to_owned());
    };

    let stop_marker = node_dir.join(STOP_REQUEST_FILE);
    let _ = xcr_secrets::write_owner_only_file(&stop_marker, b"stop\n");

    let mut rpc_acked = send_local_shutdown_rpc(node_dir, Duration::from_millis(800));
    if wait_for_graceful_exit_and_unlock(pid, node_dir, GRACEFUL_SHUTDOWN_TIMEOUT, &mut rpc_acked) {
        let _ = fs::remove_file(&stop_marker);
        clear_pid_in_dir(node_dir);
        return Ok(format!("Stopped xcr-console node (pid {pid})."));
    }

    // Never send a hard OS termination signal unless we waited the full 30s WAL-flush budget AND
    // verified both image name + target data_dir / headless subcommand (Linux `/proc/<pid>/cmdline`)
    // AND that `node.lock` is actively held.
    if !verify_pid_for_termination(pid, node_dir) {
        let _ = fs::remove_file(&stop_marker);
        if rpc_acked {
            let _ = wait_for_lock_release(node_dir, Duration::from_millis(500));
            clear_pid_in_dir(node_dir);
            return Ok(format!(
                "Stop sent to xcr-console node via ShutdownDaemon RPC (did not hard-signal unverified pid {pid})."
            ));
        }
        if !is_node_lock_held(node_dir) {
            clear_pid_in_dir(node_dir);
            return Ok("The node is stopped.".to_owned());
        }
        return Err(format!(
            "refusing to terminate pid {pid}: process does not match target node in {}",
            node_dir.display()
        ));
    }

    let terminated = xcr_console_sys::terminate_process_if_image_matches(pid, EXPECTED_NODE_IMAGES);
    let _ = fs::remove_file(&stop_marker);
    if terminated || rpc_acked || !node_process_alive(pid) {
        if wait_for_exit(pid, Duration::from_millis(2_000)) {
            clear_pid_in_dir(node_dir);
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

fn wait_for_graceful_exit_and_unlock(
    pid: u32,
    node_dir: &Path,
    max_wait: Duration,
    rpc_acked: &mut bool,
) -> bool {
    let started = Instant::now();
    let deadline = started + max_wait;
    let mut last_rpc_retry = started;
    #[cfg(unix)]
    let mut sent_sigterm = false;

    loop {
        if !node_process_alive(pid) && !is_node_lock_held(node_dir) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        if !*rpc_acked && now.saturating_duration_since(last_rpc_retry) >= Duration::from_secs(2) {
            last_rpc_retry = now;
            if send_local_shutdown_rpc(node_dir, Duration::from_millis(500)) {
                *rpc_acked = true;
            }
        }
        // On Unix, `terminate_process` sends cooperative `SIGTERM` (caught by our graceful
        // shutdown handler). If RPC was not yet acknowledged after 1s, send `SIGTERM` once while
        // still honoring the full 30s WAL-flush budget. On Windows, `TerminateProcess` is an
        // instant hard kill so we NEVER call it before the full 30s deadline.
        #[cfg(unix)]
        if !*rpc_acked
            && !sent_sigterm
            && now.saturating_duration_since(started) >= Duration::from_secs(1)
            && verify_pid_for_termination(pid, node_dir)
        {
            sent_sigterm = true;
            let _ = xcr_console_sys::terminate_process_if_image_matches(pid, EXPECTED_NODE_IMAGES);
        }
        let sleep_for = GRACEFUL_STOP_POLL_INTERVAL.min(deadline.saturating_duration_since(now));
        std::thread::sleep(sleep_for);
    }
}

fn wait_for_exit(pid: u32, max_wait: Duration) -> bool {
    let deadline = Instant::now() + max_wait;
    while node_process_alive(pid) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(GRACEFUL_STOP_POLL_INTERVAL);
    }
    true
}

fn wait_for_lock_release(node_dir: &Path, max_wait: Duration) -> bool {
    let deadline = Instant::now() + max_wait;
    while is_node_lock_held(node_dir) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(GRACEFUL_STOP_POLL_INTERVAL);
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
    let active_dir = layout.node_dir();
    let active_net = layout.network_name();
    let lock_held = is_node_lock_held(&active_dir);
    let pid = live_pid_with(layout, check_alive);
    let rpc = match pid {
        Some(_) => rpc_addr_in_dir(&active_dir),
        None => probe_live_rpc_in_dir(&active_dir),
    };
    let running = pid.is_some() || rpc.is_some() || lock_held;
    if running {
        return NodeStatus {
            running: true,
            pid,
            network: active_net,
            reward_line: describe_reward_routing(&active_dir),
            rpc,
        };
    }

    // Across `MAINNET_GENESIS_UNIX` midnight cutover, report a still-running Testnet daemon in
    // `node-testnet/` as running on `"testnet"` instead of falsely claiming `STOPPED` while port
    // `9501` is bound (`[CRIT-1]`).
    if let Some(cutover) = detect_cutover_testnet_daemon(layout) {
        return NodeStatus {
            running: true,
            pid: cutover.pid,
            network: "testnet".to_owned(),
            reward_line: describe_reward_routing(&cutover.data_dir),
            rpc: cutover.rpc,
        };
    }

    NodeStatus {
        running: false,
        pid: None,
        network: active_net,
        reward_line: describe_reward_routing(&active_dir),
        rpc: None,
    }
}

/// The wallet RPC address when a node process is alive and has written its port.
pub fn local_rpc(layout: &Layout) -> Result<SocketAddr, String> {
    let node_dir = layout.node_dir();
    if live_pid(layout).is_some() || is_node_lock_held(&node_dir) {
        return rpc_addr_in_dir(&node_dir).ok_or_else(|| START_NODE.to_owned());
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

fn rpc_addr_in_dir(node_dir: &Path) -> Option<SocketAddr> {
    let port_path = layout::bound_port_file(node_dir);
    let meta = fs::symlink_metadata(&port_path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let text = fs::read_to_string(&port_path).ok()?;
    let port: u16 = text.trim().parse().ok()?;
    (port != 0).then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

fn live_pid(layout: &Layout) -> Option<u32> {
    let node_dir = layout.node_dir();
    live_pid_in_dir(&node_dir, |pid| is_live_node_pid_for_dir(pid, &node_dir))
}

fn live_pid_with(layout: &Layout, check_alive: impl Fn(u32) -> bool) -> Option<u32> {
    live_pid_in_dir(&layout.node_dir(), check_alive)
}

fn live_pid_in_dir(node_dir: &Path, check_alive: impl Fn(u32) -> bool) -> Option<u32> {
    let pid_path = node_dir.join("node.pid");
    if pid_path.exists() {
        let parsed = fs::read_to_string(&pid_path)
            .ok()
            .and_then(|t| t.trim().parse::<u32>().ok());
        match parsed {
            Some(pid) if check_alive(pid) => return Some(pid),
            _ => {
                let _ = fs::remove_file(&pid_path);
            }
        }
    }
    None
}

const EXPECTED_NODE_IMAGES: &[&str] = &[
    "xcr-console",
    "xcr-console.exe",
    "xcr-console-node",
    "xcr-console-node.exe",
    "xcr-console-nod",
    "xcr-tui-node",
    "xcr-tui-node.exe",
    "xcr-headless-node",
    "xcr-headless-node.exe",
    "xcr-headless-no",
];

fn is_expected_node_image(name: &str) -> bool {
    let trimmed = name.trim();
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    EXPECTED_NODE_IMAGES.contains(&base.as_str())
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

#[cfg(windows)]
fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path
    }
}

fn collapse_lexical_path(path: &Path) -> PathBuf {
    let mut parts: Vec<std::path::Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if matches!(parts.last(), Some(std::path::Component::Normal(_))) {
                    parts.pop();
                } else if !matches!(
                    parts.last(),
                    Some(std::path::Component::RootDir | std::path::Component::Prefix(_))
                ) {
                    parts.push(comp);
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        PathBuf::from(".")
    } else {
        parts.into_iter().collect()
    }
}

/// Normalizes `p` for collision-safe path equivalence (`RC1-M2`):
/// 1. Resolves directly via `fs::canonicalize` when `p` already exists.
/// 2. Absolutizes relative paths against `std::env::current_dir()` and lexically collapses `.`/`..`.
/// 3. Walks upward to canonicalize the deepest existing ancestor (resolving symlinked/junctioned
///    parents even when the leaf path does not exist yet), re-appends the non-existent tail, and
///    strips any Windows `\\?\` verbatim prefix consistently.
fn normalize_path_for_compare(p: &Path) -> PathBuf {
    if p.as_os_str().is_empty() {
        return PathBuf::new();
    }
    if let Ok(canon) = fs::canonicalize(p) {
        #[cfg(windows)]
        return strip_windows_verbatim_prefix(canon);
        #[cfg(not(windows))]
        return canon;
    }
    let abs = if p.is_relative() {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(p),
            Err(_) => p.to_path_buf(),
        }
    } else {
        p.to_path_buf()
    };
    let collapsed = collapse_lexical_path(&abs);
    let mut ancestor = collapsed.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let resolved = loop {
        if let Ok(canon) = fs::canonicalize(ancestor) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            break out;
        }
        let Some(name) = ancestor.file_name() else {
            break collapsed;
        };
        tail.push(name.to_os_string());
        match ancestor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() && parent != ancestor => {
                ancestor = parent;
            }
            _ => break collapsed,
        }
    };
    let final_path = collapse_lexical_path(&resolved);
    #[cfg(windows)]
    {
        strip_windows_verbatim_prefix(final_path)
    }
    #[cfg(not(windows))]
    {
        final_path
    }
}

pub(crate) fn paths_equivalent(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let na = normalize_path_for_compare(a);
    let nb = normalize_path_for_compare(b);
    if na == nb {
        return true;
    }
    #[cfg(windows)]
    {
        na.to_string_lossy()
            .eq_ignore_ascii_case(&nb.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Space-safe parser for unsplit `ps -o args=` output on macOS/BSD (`MD-22`):
/// validates the executable image name from `ps -o comm=`, skips any spaces inside the executable
/// directory path (e.g. `/Applications/Credits App/xcr-console`), verifies the headless subcommand
/// (`run`, `peer`, `daemon`), and extracts `--data-dir <path>` / `--data-dir=<path>` without
/// splitting on spaces inside paths such as `/Users/Alice Smith/Library/Application Support/...`.
#[cfg(any(all(unix, not(target_os = "linux")), test))]
fn raw_ps_cmdline_matches_node_for_dir(
    comm_name: &str,
    raw_cmdline: &str,
    data_dir: &Path,
) -> bool {
    if !is_expected_node_image(comm_name) {
        return false;
    }
    let comm_base = comm_name
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(comm_name.trim());
    if comm_base.is_empty() {
        return false;
    }
    let trimmed = raw_cmdline.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Locate the executable basename token at the start of `raw_cmdline`, allowing spaces inside
    // parent directory names (e.g. `/Applications/Credits Wallet/xcr-console peer ...`).
    let mut after_exe: Option<&str> = None;
    let mut search_from = 0usize;
    while let Some(rel) = trimmed[search_from..].find(comm_base) {
        let start = search_from + rel;
        let end = start + comm_base.len();
        let preceded_ok = start == 0 || matches!(trimmed.as_bytes()[start - 1], b'/' | b'\\');
        let followed_ok =
            end == trimmed.len() || trimmed[end..].starts_with(|c: char| c.is_ascii_whitespace());
        if preceded_ok && followed_ok {
            after_exe = Some(trimmed[end..].trim_start());
            break;
        }
        search_from = start + 1;
    }
    let Some(rest) = after_exe else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }

    let (subcmd, flags_raw) = match rest.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&rest[..idx], rest[idx..].trim_start()),
        None => (rest, ""),
    };
    match subcmd {
        "run" => true,
        "peer" | "daemon" => {
            let explicit_dir = extract_ps_data_dir(flags_raw);
            match explicit_dir {
                Some(dir) => paths_equivalent(Path::new(dir), data_dir),
                None => true,
            }
        }
        _ => false,
    }
}

#[cfg(any(all(unix, not(target_os = "linux")), test))]
fn is_known_peer_or_daemon_flag_prefix(s: &str) -> bool {
    const KNOWN_FLAGS: &[&str] = &[
        "--testnet",
        "--mainnet",
        "--devnet",
        "--network",
        "--stay-on-testnet",
        "--no-auto-cutover",
        "--bind",
        "--data-dir",
        "--mainnet-data-dir",
        "--seed",
        "--min-quorum-peers",
        "--epoch-ms",
        "--threads",
        "--no-gpu",
        "--validate-only",
        "--no-mine",
        "--mine-schedule",
        "--auto-update",
        "--help",
        "-h",
    ];
    KNOWN_FLAGS.iter().any(|flag| {
        s.strip_prefix(flag).is_some_and(|tail| {
            tail.is_empty()
                || tail.starts_with('=')
                || tail.starts_with(|c: char| c.is_ascii_whitespace())
        })
    })
}

/// Extracts the last `--data-dir <path>` or `--data-dir=<path>` value from an unsplit `ps -o args=`
/// flag tail while preserving internal spaces inside `<path>`.
#[cfg(any(all(unix, not(target_os = "linux")), test))]
fn extract_ps_data_dir(flags: &str) -> Option<&str> {
    let mut last_dir: Option<&str> = None;
    let bytes = flags.as_bytes();
    let needle = "--data-dir";
    let mut pos = 0usize;
    while let Some(rel) = flags[pos..].find(needle) {
        let start = pos + rel;
        let boundary_before = start == 0 || bytes[start - 1].is_ascii_whitespace();
        let after_flag = start + needle.len();
        if boundary_before && after_flag < flags.len() {
            let sep = bytes[after_flag];
            if sep == b'=' || sep.is_ascii_whitespace() {
                let val_start = if sep == b'=' {
                    after_flag + 1
                } else {
                    let mut idx = after_flag;
                    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                        idx += 1;
                    }
                    idx
                };
                if val_start < flags.len() {
                    let tail = &flags[val_start..];
                    // Find the earliest whitespace followed by a known CLI flag boundary,
                    // preserving any spaces inside the directory path itself.
                    let mut val_end = tail.len();
                    let tbytes = tail.as_bytes();
                    let mut k = 0usize;
                    while k < tbytes.len() {
                        if tbytes[k].is_ascii_whitespace() {
                            let mut next_tok = k;
                            while next_tok < tbytes.len() && tbytes[next_tok].is_ascii_whitespace()
                            {
                                next_tok += 1;
                            }
                            if next_tok < tail.len()
                                && is_known_peer_or_daemon_flag_prefix(&tail[next_tok..])
                            {
                                val_end = k;
                                break;
                            }
                            k = next_tok;
                        } else {
                            k += 1;
                        }
                    }
                    let candidate = tail[..val_end].trim().trim_matches('"').trim_matches('\'');
                    if !candidate.is_empty() {
                        last_dir = Some(candidate);
                    }
                }
            }
        }
        pos = after_flag;
    }
    last_dir
}

/// Verifies a parsed `/proc/<pid>/cmdline` or `ps -o args=` belongs to a headless node subcommand
/// (`run`, `peer`, `daemon`) rather than an interactive TUI (`xcr-console`, `--wallet`, `--miner`)
/// or a different `--data-dir` profile.
#[cfg(any(unix, test))]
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

#[cfg(all(unix, not(target_os = "linux")))]
fn proc_cmdline_matches_node_for_dir(pid: u32, data_dir: &Path) -> bool {
    // Tighten non-Linux Unix (`macOS` / `BSD`) PID check via `ps -o comm=` + unsplit
    // `ps -o args=` (`MD-22`, `18 M-04`) so paths containing spaces (e.g.
    // `/Users/Alice Smith/Library/Application Support/...`) work without splitting on whitespace,
    // while interactive TUIs or other `--data-dir` daemons are never signaled.
    let Some(comm) = xcr_console_sys::process_image_name(pid) else {
        return false;
    };
    let Some(cmdline) = xcr_console_sys::process_cmdline(pid) else {
        return false;
    };
    raw_ps_cmdline_matches_node_for_dir(&comm, &cmdline, data_dir)
}

#[cfg(not(unix))]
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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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
        assert_eq!(status.network, Layout::default_network_name_now());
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

        xcr_secrets::write_owner_only_file(
            &node_dir.join(xcr_node::PAY_TO_FILE),
            &xcr_node::pay_to_handle_bytes("@alice.xcr").unwrap(),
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
    fn node_log_rotates_at_16_mib_and_caps_to_four_rotated_files() {
        assert_eq!(MAX_NODE_LOG_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_ROTATED_LOG_FILES, 4);

        let tmp = TempLayout::new("log-rotate-16mib");
        tmp.layout.ensure_dirs().unwrap();
        let log_path = tmp.layout.log_file();
        let rotated_1 = rotated_log_path(&log_path);

        // Under 16 MiB: appends without rotating:
        {
            let mut f = open_owner_only_log(&log_path).expect("open fresh log");
            f.write_all(b"initial line\n").unwrap();
        }
        assert!(!rotated_1.exists());

        // Exceed 16 MiB (`MAX_NODE_LOG_BYTES + 1`): next open rotates `node.log` -> `node.log.1`:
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
        assert!(rotated_1.is_file());
        assert_eq!(fs::metadata(&rotated_1).unwrap().len(), oversized_len);
        assert_eq!(
            fs::read_to_string(&log_path).unwrap(),
            "post-rotation line\n"
        );

        // Second rotation shifts `.1 -> .2` and moves active -> `.1`:
        {
            let f = fs::OpenOptions::new().write(true).open(&log_path).unwrap();
            f.set_len(MAX_NODE_LOG_BYTES + 64).unwrap();
        }
        {
            let mut fresh2 = open_owner_only_log(&log_path).expect("second rotation");
            fresh2.write_all(b"third generation\n").unwrap();
        }
        let rotated_2 = RotatingNodeLog::rotated_path(&log_path, 2);
        assert!(rotated_2.is_file());
        assert_eq!(
            fs::metadata(&rotated_1).unwrap().len(),
            MAX_NODE_LOG_BYTES + 64
        );
        assert_eq!(fs::metadata(&rotated_2).unwrap().len(), oversized_len);
        assert_eq!(fs::read_to_string(&log_path).unwrap(), "third generation\n");

        // Directory at log path is refused:
        let dir_as_log = tmp.layout.root.join("dir-log");
        fs::create_dir_all(&dir_as_log).unwrap();
        assert!(open_owner_only_log(&dir_as_log).is_err());
    }

    #[test]
    fn rotating_node_log_rotates_continuously_and_caps_rotated_files() {
        let tmp = TempLayout::new("rotating-runtime-log");
        tmp.layout.ensure_dirs().unwrap();
        let log_path = tmp.layout.root.join("runtime.log");

        // Use a small 128-byte cap to exercise 10+ continuous runtime rotations fast:
        let max_bytes = 128u64;
        let mut log =
            RotatingNodeLog::open(&log_path, max_bytes, MAX_ROTATED_LOG_FILES).expect("open log");
        for i in 0..40usize {
            log.write_line(&format!(
                "epoch={i:04} continuous-uptime-log-payload-0123456789"
            ))
            .expect("write log line");
        }
        log.flush().expect("flush");
        assert!(log.current_len() <= max_bytes);

        // Active log and `.1..=.4` must all exist, be owner-only, and stay `<= max_bytes`:
        assert!(log_path.is_file());
        assert!(fs::metadata(&log_path).unwrap().len() <= max_bytes);
        for idx in 1..=MAX_ROTATED_LOG_FILES {
            let slot = RotatingNodeLog::rotated_path(&log_path, idx);
            assert!(slot.is_file(), "expected rotated slot {}", slot.display());
            assert!(
                fs::metadata(&slot).unwrap().len() <= max_bytes,
                "rotated slot {} exceeded cap",
                slot.display()
            );
        }
        // `.5` MUST NEVER exist (`<= MAX_ROTATED_LOG_FILES` hard ceiling):
        assert!(
            !RotatingNodeLog::rotated_path(&log_path, MAX_ROTATED_LOG_FILES + 1).exists(),
            "rotated files must never exceed MAX_ROTATED_LOG_FILES"
        );

        // Verify continuous copy-truncate rotation works even while an append handle remains open:
        let ct_path = tmp.layout.root.join("copy-truncate.log");
        {
            let mut open_append = open_log_handle_nofollow(&ct_path).unwrap();
            open_append.write_all(&[b'A'; 200]).unwrap();
            open_append.flush().unwrap();
            let rotated = rotate_log_file_copy_truncate(&ct_path, 128, MAX_ROTATED_LOG_FILES)
                .expect("copy-truncate rotation while append handle is open");
            assert!(rotated);
            assert_eq!(fs::metadata(&ct_path).unwrap().len(), 0);
            assert_eq!(
                fs::metadata(RotatingNodeLog::rotated_path(&ct_path, 1))
                    .unwrap()
                    .len(),
                200
            );
            // Subsequent write on the existing open append handle lands cleanly at offset 0:
            open_append.write_all(b"after-rotate\n").unwrap();
            open_append.flush().unwrap();
        }
        assert_eq!(fs::read_to_string(&ct_path).unwrap(), "after-rotate\n");
    }

    #[test]
    fn c_c08_testnet_pay_to_pub_and_policy_are_never_copied_into_mainnet() {
        let tmp = TempLayout::new("pay-to-cutover-c-c08-isolate");
        let testnet_dir = tmp.layout.root.join("node-testnet");
        let mainnet_dir = tmp.layout.root.join("node-mainnet");
        xcr_secrets::ensure_owner_only_dir(&testnet_dir).unwrap();

        let master = [0x44u8; 32];
        let testnet_seed = xcr_secrets::network_seed(&master, NetworkProfile::TestnetBeta);
        let testnet_pk = xcr_node::SignedRewardPolicy::sign(
            &testnet_seed,
            1,
            vec![xcr_node::RewardTargetSpec::handle("@alice.xcr", 1).unwrap()],
        )
        .unwrap()
        .owner_pubkey;
        let testnet_pub_bytes = xcr_node::pay_to_bytes(&testnet_pk);
        let testnet_policy = xcr_node::SignedRewardPolicy::sign(
            &testnet_seed,
            1,
            vec![xcr_node::RewardTargetSpec::pubkey(testnet_pk, 1).unwrap()],
        )
        .unwrap();

        xcr_secrets::write_owner_only_file(
            &testnet_dir.join(xcr_node::PAY_TO_FILE),
            &testnet_pub_bytes,
        )
        .unwrap();
        xcr_node::save_reward_policy_to_dir(&testnet_dir, &testnet_policy).unwrap();
        xcr_secrets::write_owner_only_file(
            &testnet_dir.join(PAY_TO_OWNER_FILE),
            b"default\taddress:testnet\n",
        )
        .unwrap();

        // TestnetBeta `pay_to.pub`, `pay_to.policy`, and `pay_to.owner` MUST NEVER enter Mainnet:
        let migrated = migrate_pay_to_for_mainnet_cutover(&testnet_dir, &mainnet_dir)
            .expect("cutover with ordinary testnet files must succeed cleanly");
        assert!(!migrated.copied_pay_to_pub);
        assert!(!migrated.copied_pay_to_policy);
        assert!(!migrated.copied_pay_to_owner);
        assert!(!migrated.copied_pay_to_handle);
        assert!(!migrated.any_copied());
        assert!(
            !mainnet_dir.join(xcr_node::PAY_TO_FILE).exists(),
            "TestnetBeta pay_to.pub must NEVER be copied into node-mainnet/"
        );
        assert!(
            !mainnet_dir.join(xcr_node::PAY_TO_POLICY_FILE).exists(),
            "TestnetBeta pay_to.policy must NEVER be copied into node-mainnet/"
        );
        assert!(
            !mainnet_dir.join(PAY_TO_OWNER_FILE).exists(),
            "TestnetBeta pay_to.owner must NEVER be copied into node-mainnet/"
        );

        // When network-neutral `@handle.xcr` text is present and no pre-staged Mainnet key exists,
        // migrate BOTH `pay_to.handle` AND canonical `@alice.xcr` into `node-mainnet/pay_to.pub`
        // (`HI-33`) so `xcr-node` routes Mainnet rewards to `@alice.xcr` immediately on cutover,
        // while strictly NEVER copying any 33-byte TestnetBeta pubkey!
        xcr_secrets::write_owner_only_file(&testnet_dir.join(PAY_TO_HANDLE_FILE), b"@Alice.XCR\n")
            .unwrap();
        let handle_migrated = migrate_pay_to_for_mainnet_cutover(&testnet_dir, &mainnet_dir)
            .expect("network-neutral handle migration");
        assert!(handle_migrated.copied_pay_to_pub);
        assert!(!handle_migrated.copied_pay_to_policy);
        assert!(!handle_migrated.copied_pay_to_owner);
        assert!(handle_migrated.copied_pay_to_handle);
        assert_eq!(
            fs::read_to_string(mainnet_dir.join(PAY_TO_HANDLE_MIGRATE_FILE)).unwrap(),
            "@alice.xcr\n"
        );
        assert_eq!(
            fs::read(mainnet_dir.join(xcr_node::PAY_TO_FILE)).unwrap(),
            xcr_node::pay_to_handle_bytes("alice").unwrap()
        );
        assert_eq!(
            read_pay_to_target(&mainnet_dir),
            Some(RewardTarget::Handle("alice".to_owned()))
        );
    }

    #[test]
    fn c_c08_prestaged_mainnet_pay_to_and_policy_promote_cleanly_without_overwrite() {
        let tmp = TempLayout::new("pay-to-cutover-c-c08-staged");
        let testnet_dir = tmp.layout.root.join("node-testnet");
        let mainnet_dir = tmp.layout.root.join("node-mainnet");
        xcr_secrets::ensure_owner_only_dir(&testnet_dir).unwrap();

        let master = [0x55u8; 32];
        let testnet_seed = xcr_secrets::network_seed(&master, NetworkProfile::TestnetBeta);
        let mainnet_seed = xcr_secrets::network_seed(&master, NetworkProfile::Mainnet);
        let testnet_policy = xcr_node::SignedRewardPolicy::sign(
            &testnet_seed,
            1,
            vec![xcr_node::RewardTargetSpec::handle("@testnet_only.xcr", 1).unwrap()],
        )
        .unwrap();
        let mainnet_policy = xcr_node::SignedRewardPolicy::sign(
            &mainnet_seed,
            1,
            vec![xcr_node::RewardTargetSpec::handle("@mainnet_alice.xcr", 1).unwrap()],
        )
        .unwrap();
        let testnet_pk = testnet_policy.owner_pubkey;
        let mainnet_pk = mainnet_policy.owner_pubkey;
        assert_ne!(testnet_pk, mainnet_pk);

        // Place TestnetBeta active files AND pre-staged Mainnet files in `node-testnet/`:
        xcr_secrets::write_owner_only_file(
            &testnet_dir.join(xcr_node::PAY_TO_FILE),
            &xcr_node::pay_to_bytes(&testnet_pk),
        )
        .unwrap();
        xcr_node::save_reward_policy_to_dir(&testnet_dir, &testnet_policy).unwrap();

        let mainnet_pub_bytes = xcr_node::pay_to_bytes(&mainnet_pk);
        stage_mainnet_pay_to(
            &testnet_dir,
            &mainnet_pub_bytes,
            Some("default\tmainnet-owner\n"),
        )
        .unwrap();
        stage_mainnet_reward_policy(&testnet_dir, &mainnet_policy).unwrap();

        let migrated = migrate_pay_to_for_mainnet_cutover(&testnet_dir, &mainnet_dir)
            .expect("pre-staged Mainnet files must promote cleanly");
        assert!(migrated.copied_pay_to_pub);
        assert!(migrated.copied_pay_to_policy);
        assert!(migrated.copied_pay_to_owner);
        assert!(!migrated.copied_pay_to_handle);

        let dst_pub = mainnet_dir.join(xcr_node::PAY_TO_FILE);
        let dst_pol = mainnet_dir.join(xcr_node::PAY_TO_POLICY_FILE);
        assert!(xcr_secrets::is_owner_only(&dst_pub));
        assert!(xcr_secrets::is_owner_only(&dst_pol));
        assert_eq!(fs::read(&dst_pub).unwrap(), mainnet_pub_bytes);
        let loaded_pol = xcr_node::load_reward_policy_from_dir(&mainnet_dir)
            .unwrap()
            .expect("promoted Mainnet policy verifies");
        assert_eq!(loaded_pol.owner_pubkey, mainnet_pk);
        assert_ne!(loaded_pol.owner_pubkey, testnet_pk);

        // Existing Mainnet `pay_to.pub` is NEVER overwritten on subsequent runs:
        let mainnet_custom = xcr_node::pay_to_handle_bytes("@mainnet_boss.xcr").unwrap();
        xcr_secrets::write_owner_only_file(&dst_pub, &mainnet_custom).unwrap();
        let second = migrate_pay_to_for_mainnet_cutover(&testnet_dir, &mainnet_dir)
            .expect("second migration is a safe no-op");
        assert!(!second.copied_pay_to_pub);
        assert!(!second.copied_pay_to_policy);
        assert!(!second.copied_pay_to_owner);
        assert!(!second.any_copied());
        assert_eq!(
            fs::read(&dst_pub).unwrap(),
            mainnet_custom,
            "existing Mainnet pay_to.pub must NEVER be overwritten"
        );
    }

    #[test]
    fn c_c08_testnet_tagged_or_untagged_staged_policy_and_pub_are_rejected() {
        let tmp = TempLayout::new("pay-to-cutover-c-c08-reject");
        let testnet_dir = tmp.layout.root.join("node-testnet");
        let mainnet_dir = tmp.layout.root.join("node-mainnet");
        xcr_secrets::ensure_owner_only_dir(&testnet_dir).unwrap();

        let policy = xcr_node::SignedRewardPolicy::sign(
            &[0x66u8; 32],
            1,
            vec![xcr_node::RewardTargetSpec::handle("@alice.xcr", 1).unwrap()],
        )
        .unwrap();

        // 1) TestnetBeta-tagged `mainnet_pay_to.policy` MUST be rejected:
        xcr_secrets::write_owner_only_file(
            &testnet_dir.join(MAINNET_STAGED_PAY_TO_POLICY_FILE),
            &policy.to_bytes(),
        )
        .unwrap();
        xcr_secrets::write_owner_only_file(
            &testnet_dir.join(MAINNET_STAGED_PAY_TO_POLICY_DOMAIN_FILE),
            format_reward_chain_domain_tag(NetworkProfile::TestnetBeta).as_bytes(),
        )
        .unwrap();
        let err = migrate_pay_to_for_mainnet_cutover(&testnet_dir, &mainnet_dir).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!mainnet_dir.join(xcr_node::PAY_TO_POLICY_FILE).exists());

        // 2) Untagged `mainnet_pay_to.policy` MUST be rejected:
        fs::remove_file(testnet_dir.join(MAINNET_STAGED_PAY_TO_POLICY_DOMAIN_FILE)).unwrap();
        let err_untagged =
            migrate_pay_to_for_mainnet_cutover(&testnet_dir, &mainnet_dir).unwrap_err();
        assert_eq!(err_untagged.kind(), io::ErrorKind::InvalidData);
        assert!(!mainnet_dir.join(xcr_node::PAY_TO_POLICY_FILE).exists());

        // 3) Direct `verify_staged_mainnet_policy` rejects TestnetBeta & LocalDevnet tags:
        assert!(
            verify_staged_mainnet_policy(
                &policy.to_bytes(),
                &format_reward_chain_domain_tag(NetworkProfile::TestnetBeta)
            )
            .is_err()
        );
        assert!(
            verify_staged_mainnet_policy(
                &policy.to_bytes(),
                &format_reward_chain_domain_tag(NetworkProfile::LocalDevnet)
            )
            .is_err()
        );
        assert!(
            verify_staged_mainnet_policy(
                &policy.to_bytes(),
                &format_reward_chain_domain_tag(NetworkProfile::Mainnet)
            )
            .is_ok()
        );
        assert!(
            verify_staged_mainnet_policy(
                &policy.to_bytes(),
                &format_reward_chain_domain_tag_exact(&NetworkProfile::Mainnet.chain_domain())
            )
            .is_ok()
        );

        // 4) TestnetBeta-tagged `mainnet_pay_to.pub` MUST be rejected:
        fs::remove_file(testnet_dir.join(MAINNET_STAGED_PAY_TO_POLICY_FILE)).unwrap();
        xcr_secrets::write_owner_only_file(
            &testnet_dir.join(MAINNET_STAGED_PAY_TO_FILE),
            &xcr_node::pay_to_bytes(&policy.owner_pubkey),
        )
        .unwrap();
        xcr_secrets::write_owner_only_file(
            &testnet_dir.join(MAINNET_STAGED_PAY_TO_DOMAIN_FILE),
            format_reward_chain_domain_tag(NetworkProfile::TestnetBeta).as_bytes(),
        )
        .unwrap();
        let err_pub = migrate_pay_to_for_mainnet_cutover(&testnet_dir, &mainnet_dir).unwrap_err();
        assert_eq!(err_pub.kind(), io::ErrorKind::InvalidData);
        assert!(!mainnet_dir.join(xcr_node::PAY_TO_FILE).exists());
    }

    #[test]
    fn rotating_node_log_and_env_validator_reject_symlinks_and_non_log_paths() {
        let tmp = TempLayout::new("log-symlink-hardening");
        tmp.layout.ensure_dirs().unwrap();
        let node_dir = tmp.layout.node_dir();

        // 1) `validate_node_log_file_path` rejects non-`.log` files (protects `credit.wal`,
        //    `wallet.xcr`, `node_identity.bin`, `/etc/passwd`, etc. from env-driven truncation):
        for forbidden in ["credit.wal", "wallet.xcr", "node_identity.bin", "passwd"] {
            let p = node_dir.join(forbidden);
            xcr_secrets::write_owner_only_file(&p, b"do-not-truncate").unwrap();
            let err = validate_node_log_file_path(&p).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::PermissionDenied,
                "expected PermissionDenied for {forbidden}"
            );
            assert_eq!(fs::read(&p).unwrap(), b"do-not-truncate");
        }

        // Valid `.log` inside owner-only dir is accepted:
        let ok_log = node_dir.join("node.log");
        assert!(validate_node_log_file_path(&ok_log).is_ok());

        // 2) Directory masquerading as `.log` is rejected by `RotatingNodeLog`,
        //    `rotate_log_file_copy_truncate`, and `validate_node_log_file_path`:
        let dir_log = node_dir.join("dir.log");
        fs::create_dir(&dir_log).unwrap();
        assert!(RotatingNodeLog::open(&dir_log, 128, 2).is_err());
        assert!(rotate_log_file_copy_truncate(&dir_log, 128, 2).is_err());
        assert!(validate_node_log_file_path(&dir_log).is_err());

        // 3) Symlink / reparse point at `.log` MUST be refused without modifying the target:
        let victim = node_dir.join("victim.txt");
        xcr_secrets::write_owner_only_file(&victim, b"sensitive-victim-data-0123456789").unwrap();
        let link_log = node_dir.join("evil.log");
        #[cfg(unix)]
        let link_created = std::os::unix::fs::symlink(&victim, &link_log).is_ok();
        #[cfg(windows)]
        let link_created = std::os::windows::fs::symlink_file(&victim, &link_log).is_ok();
        #[cfg(not(any(unix, windows)))]
        let link_created = false;

        if link_created {
            assert!(RotatingNodeLog::open(&link_log, 16, 2).is_err());
            assert!(rotate_log_file_copy_truncate(&link_log, 16, 2).is_err());
            assert!(validate_node_log_file_path(&link_log).is_err());
            assert_eq!(
                fs::read(&victim).unwrap(),
                b"sensitive-victim-data-0123456789",
                "symlink target must never be truncated or modified"
            );
        }

        // 4) On Windows, directory junction (`mklink /J`) creates an unprivileged NTFS reparse
        //    point; verify reparse points are also refused even without symlink privileges:
        #[cfg(windows)]
        {
            let target_dir = node_dir.join("real-target-dir");
            xcr_secrets::ensure_owner_only_dir(&target_dir).unwrap();
            let junction_log = node_dir.join("junction.log");
            let status = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junction_log.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if status.is_ok_and(|s| s.success()) {
                assert!(RotatingNodeLog::open(&junction_log, 16, 2).is_err());
                assert!(rotate_log_file_copy_truncate(&junction_log, 16, 2).is_err());
                assert!(validate_node_log_file_path(&junction_log).is_err());
                let _ = fs::remove_dir(&junction_log);
            }
        }
    }

    #[test]
    fn corrupt_existing_node_identity_fails_closed_without_regenerating() {
        let tmp = TempLayout::new("corrupt-identity");
        tmp.layout.ensure_dirs().unwrap();
        let node_dir = tmp.layout.node_dir();
        let key_path = node_dir.join(NODE_IDENTITY_FILE);

        // Fresh directory without `node_identity.bin` is permitted (first run):
        assert!(verify_existing_node_identity(&node_dir).is_ok());

        // Valid 40-byte `XCRNKEY1` identity passes:
        let mut valid = Vec::with_capacity(NODE_IDENTITY_FILE_LEN);
        valid.extend_from_slice(xcr_secrets::key_file::NODE_IDENTITY.magic(1).as_bytes());
        valid.extend_from_slice(&xcr_secrets::new_master_seed());
        xcr_secrets::write_owner_only_file(&key_path, &valid).unwrap();
        assert!(verify_existing_node_identity(&node_dir).is_ok());

        // Corrupt/truncated `node_identity.bin` MUST fail closed and remain untouched on disk:
        let corrupt_bytes = b"CORRUPTED_IDENTITY_BYTES".to_vec();
        xcr_secrets::write_owner_only_file(&key_path, &corrupt_bytes).unwrap();
        let err = verify_existing_node_identity(&node_dir).unwrap_err();
        assert!(
            err.contains("refusing to replace corrupt node identity"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read(&key_path).unwrap(),
            corrupt_bytes,
            "corrupt node_identity.bin must not be silently overwritten or moved"
        );
        assert!(
            !node_dir.join("node_identity.unreadable.bin").exists(),
            "must not silently rename to node_identity.unreadable.bin"
        );

        // `run_at` and `start_detached_at` BOTH refuse to launch on corrupt identity:
        let run_err = run_at(&tmp.layout).unwrap_err();
        assert!(run_err.contains("corrupt node identity"), "err={run_err}");
        let start_err =
            start_detached_at(&tmp.layout, Path::new("xcr-console-never-spawned")).unwrap_err();
        assert!(
            start_err.contains("corrupt node identity"),
            "err={start_err}"
        );

        // Zero-filled 40-byte file (power-loss zeroed block) also fails closed:
        let mut zeroed = Vec::with_capacity(NODE_IDENTITY_FILE_LEN);
        zeroed.extend_from_slice(xcr_secrets::key_file::NODE_IDENTITY.magic(1).as_bytes());
        zeroed.extend_from_slice(&[0u8; 32]);
        xcr_secrets::write_owner_only_file(&key_path, &zeroed).unwrap();
        assert!(verify_existing_node_identity(&node_dir).is_err());
    }

    #[test]
    fn cutover_status_detects_active_testnet_daemon_instead_of_claiming_stopped() {
        let tmp = TempLayout::new("cutover-status-split-brain");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();
        // Simulate post-midnight Mainnet view while a Testnet daemon still holds `node-testnet/node.lock`:
        layout.set_network_name("mainnet").unwrap();
        let testnet_dir = layout.node_dir_for_network("testnet");
        xcr_secrets::ensure_owner_only_dir(&testnet_dir).unwrap();
        let _testnet_lock = try_acquire_node_lock(&testnet_dir).unwrap();

        let cutover = detect_cutover_testnet_daemon(layout)
            .expect("must detect active Testnet daemon during midnight cutover");
        assert_eq!(cutover.data_dir, testnet_dir);
        assert!(cutover.lock_held);

        let st = status_at(layout);
        assert!(
            st.running,
            "status_at must not claim STOPPED while Testnet daemon holds lock/port"
        );
        assert_eq!(st.network, "testnet");
    }

    #[test]
    fn cooperative_stop_guard_and_cutover_stop_send_authenticated_shutdown_rpc() {
        use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse};
        use xcr_primitives::{Address, Amount, EpochId, Hash32};

        let tmp = TempLayout::new("coop-stop-and-cutover");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();
        layout.set_network_name("mainnet").unwrap();
        let testnet_dir = layout.node_dir_for_network("testnet");
        xcr_secrets::ensure_owner_only_dir(&testnet_dir).unwrap();

        let expected_token = xcr_secrets::load_or_create_admin_token(&testnet_dir).unwrap();
        let mut server =
            DatagramEndpoint::bind_loopback(0x77c1_0001, Duration::from_millis(25)).unwrap();
        let port = server.local_addr().port();
        xcr_secrets::write_owner_only_file(
            &layout::bound_port_file(&testnet_dir),
            format!("{port}\n").as_bytes(),
        )
        .unwrap();

        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let shutdown_seen_bg = Arc::clone(&shutdown_seen);
        let server_stop = Arc::new(AtomicBool::new(false));
        let server_stop_bg = Arc::clone(&server_stop);
        let lock_dir_bg = testnet_dir.clone();
        let server_handle = std::thread::spawn(move || {
            let mut lock_guard = Some(try_acquire_node_lock(&lock_dir_bg).unwrap());
            while !server_stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                if pkt.frame.channel != ChannelTag::ClientRpcRequest {
                    continue;
                }
                match NodeRpcRequest::decode(&pkt.frame.payload) {
                    Some(NodeRpcRequest::GetNetworkTelemetry) => {
                        let reply = NodeRpcResponse::NetworkTelemetry {
                            epoch: EpochId(5),
                            circulating_supply: Amount::ZERO,
                            total_burned: Amount::ZERO,
                            finalized_tx_count: 1,
                            state_root: Hash32::ZERO,
                            validator_address: Address::from_bytes([0u8; 32]),
                            connected_peers: 1,
                            active_miners: 1,
                            peers_seen_24h: 1,
                        };
                        let _ = server.send_1rtt_raw(
                            src,
                            ChannelTag::ClientRpcResponse,
                            &reply.encode(),
                        );
                    }
                    Some(NodeRpcRequest::WithAdminToken { token, inner })
                        if token == expected_token
                            && matches!(*inner, NodeRpcRequest::ShutdownDaemon) =>
                    {
                        shutdown_seen_bg.store(true, Ordering::SeqCst);
                        // Simulate clean WAL flush + lock release on shutdown:
                        lock_guard.take();
                        let _ = server.send_1rtt_raw(
                            src,
                            ChannelTag::ClientRpcResponse,
                            &NodeRpcResponse::AckShutdown.encode(),
                        );
                    }
                    _ => {}
                }
            }
        });

        // Wait briefly for mock server to acquire `node-testnet/node.lock`:
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while !is_node_lock_held(&testnet_dir) && Instant::now() < wait_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(is_node_lock_held(&testnet_dir));

        // 1) `stop_at` on a Mainnet layout cleanly stops the lingering Testnet cutover daemon:
        let stop_msg = stop_at(layout).expect("cutover stop_at must stop Testnet daemon");
        assert!(
            stop_msg.contains("ShutdownDaemon"),
            "expected graceful RPC stop message, got: {stop_msg}"
        );
        assert!(shutdown_seen.load(Ordering::SeqCst));
        assert!(!is_node_lock_held(&testnet_dir));

        // 2) `CooperativeStopGuard` responds to `stop: Arc<AtomicBool>` by sending ShutdownDaemon:
        shutdown_seen.store(false, Ordering::SeqCst);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let guard = CooperativeStopGuard::start(testnet_dir.clone(), Arc::clone(&stop_flag));
        stop_flag.store(true, Ordering::SeqCst);
        let rpc_deadline = Instant::now() + Duration::from_secs(2);
        while !shutdown_seen.load(Ordering::SeqCst) && Instant::now() < rpc_deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(
            shutdown_seen.load(Ordering::SeqCst),
            "CooperativeStopGuard must deliver authenticated ShutdownDaemon RPC"
        );
        drop(guard);

        server_stop.store(true, Ordering::Relaxed);
        let _ = server_handle.join();
    }

    #[test]
    fn log_rotation_monitor_guard_rotates_live_file_and_drops_cleanly() {
        let tmp = TempLayout::new("log-monitor-guard");
        tmp.layout.ensure_dirs().unwrap();
        let log_path = tmp.layout.log_file();
        xcr_secrets::write_owner_only_file(&log_path, &[b'X'; 256]).unwrap();

        let monitor = LogRotationMonitorGuard::start(
            log_path.clone(),
            128,
            MAX_ROTATED_LOG_FILES,
            Duration::from_millis(25),
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while fs::metadata(&log_path).map(|m| m.len()).unwrap_or(999) > 128
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);
        assert_eq!(
            fs::metadata(RotatingNodeLog::rotated_path(&log_path, 1))
                .unwrap()
                .len(),
            256
        );
        let drop_start = Instant::now();
        drop(monitor);
        assert!(
            drop_start.elapsed() < Duration::from_millis(500),
            "LogRotationMonitorGuard must wake and join immediately on Drop"
        );
    }

    #[test]
    fn stop_pid_verification_never_matches_tui_or_other_profile() {
        assert_eq!(GRACEFUL_SHUTDOWN_TIMEOUT, Duration::from_secs(30));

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

    #[test]
    fn macos_bsd_ps_cmdline_matching_handles_paths_with_spaces_and_rejects_foreign_dirs() {
        let space_dir =
            Path::new("/Users/Alice Smith/Library/Application Support/Credits/node-mainnet");
        let other_space_dir =
            Path::new("/Users/Alice Smith/Library/Application Support/Credits/node-testnet");

        // Spaces in BOTH executable path and `--data-dir` path match cleanly (`MD-22`):
        let cmd_with_spaces = "/Applications/Credits Wallet/xcr-console peer --testnet --data-dir /Users/Alice Smith/Library/Application Support/Credits/node-mainnet --threads 4";
        assert!(raw_ps_cmdline_matches_node_for_dir(
            "xcr-console",
            cmd_with_spaces,
            space_dir
        ));
        assert!(!raw_ps_cmdline_matches_node_for_dir(
            "xcr-console",
            cmd_with_spaces,
            other_space_dir
        ));

        // `--data-dir=<path with spaces>` form at end-of-line also matches cleanly:
        let cmd_eq_spaces = "/usr/local/bin/xcr-console daemon --data-dir=/Users/Alice Smith/Library/Application Support/Credits/node-mainnet";
        assert!(raw_ps_cmdline_matches_node_for_dir(
            "xcr-console",
            cmd_eq_spaces,
            space_dir
        ));
        assert!(!raw_ps_cmdline_matches_node_for_dir(
            "xcr-console",
            cmd_eq_spaces,
            Path::new("/Users/Alice Smith/Library/Application Support/Credits/node-mainnet2")
        ));

        // `run` subcommand matches; interactive TUI and foreign binaries are rejected:
        assert!(raw_ps_cmdline_matches_node_for_dir(
            "xcr-console",
            "/Applications/Credits Wallet/xcr-console run",
            space_dir
        ));
        assert!(!raw_ps_cmdline_matches_node_for_dir(
            "xcr-console",
            "/Applications/Credits Wallet/xcr-console --wallet",
            space_dir
        ));
        assert!(!raw_ps_cmdline_matches_node_for_dir(
            "python3",
            "python3 peer --data-dir /Users/Alice Smith/Library/Application Support/Credits/node-mainnet",
            space_dir
        ));
    }

    #[test]
    fn cutover_mainnet_command_binds_log_and_env_to_mainnet_dir() {
        let tmp = TempLayout::new("cutover-log-handoff");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();
        let testnet_log = layout.node_dir_for_network("testnet").join("node.log");
        let mainnet_dir = layout.node_dir_for_network("mainnet");

        let (cmd, bound_log) = build_cutover_mainnet_command(
            Path::new("/usr/local/bin/xcr-console"),
            layout,
            &mainnet_dir,
            false,
        )
        .expect("build cutover mainnet command");
        assert_eq!(bound_log, mainnet_dir.join("node.log"));
        assert_ne!(bound_log, testnet_log);
        assert!(bound_log.is_file());
        assert!(xcr_secrets::is_owner_only(&bound_log));

        let envs: Vec<_> = cmd
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().into_owned(),
                    v?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        assert!(
            envs.iter()
                .any(|(k, v)| k == "CREDITS_NETWORK" && v == "mainnet")
        );
        assert!(
            envs.iter()
                .any(|(k, v)| k == NODE_LOG_FILE_ENV && Path::new(v) == bound_log)
        );
    }

    #[test]
    fn rc1_m2_paths_equivalent_handles_relative_parent_collapse_and_symlinked_parents() {
        let tmp = TempLayout::new("paths-equiv-rc1-m2");
        fs::create_dir_all(&tmp.layout.root).unwrap();

        // 1. Relative vs absolute non-existent paths match:
        let cwd = std::env::current_dir().expect("cwd");
        let unique_leaf = format!("xcr-nonexistent-rc1-m2-{}", std::process::id());
        let rel = PathBuf::from(".").join(&unique_leaf);
        let abs = cwd.join(&unique_leaf);
        assert!(
            paths_equivalent(&rel, &abs),
            "relative {:?} must match absolute {:?}",
            rel,
            abs
        );

        // 2. Uncollapsed `..` non-existent paths match:
        let uncollapsed = tmp.layout.root.join("missing-sub").join("..").join("node");
        let direct = tmp.layout.root.join("node");
        assert!(
            paths_equivalent(&uncollapsed, &direct),
            "uncollapsed {:?} must match {:?}",
            uncollapsed,
            direct
        );

        // 3. Symlinked / NTFS-junctioned parent with non-existent leaf matches real parent:
        let real_parent = tmp.layout.root.join("real-parent");
        let link_parent = tmp.layout.root.join("link-parent");
        fs::create_dir_all(&real_parent).unwrap();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&real_parent, &link_parent).is_ok();
        #[cfg(windows)]
        let linked = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link_parent)
            .arg(&real_parent)
            .status()
            .is_ok_and(|s| s.success());
        #[cfg(not(any(unix, windows)))]
        let linked = false;
        assert!(linked, "must create parent directory symlink/junction");
        assert!(
            paths_equivalent(
                &link_parent.join("future-node"),
                &real_parent.join("future-node")
            ),
            "symlinked parent with non-existent leaf must resolve equivalent"
        );
        #[cfg(windows)]
        let _ = fs::remove_dir(&link_parent);
        #[cfg(not(windows))]
        let _ = fs::remove_file(&link_parent);

        // 4. Distinct paths and empty paths still return false:
        assert!(!paths_equivalent(
            &tmp.layout.root.join("node-a"),
            &tmp.layout.root.join("node-b")
        ));
        assert!(!paths_equivalent(Path::new(""), Path::new(".")));
    }
}
