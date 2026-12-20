// SPDX-License-Identifier: Apache-2.0
//! Where the wallet and the node keep their files (`CREDITS_HOME`, `CREDITS_NODE_DIR`,
//! and automatic `/root/testnet-peer` / `/root/mainnet-peer` detection on cloud seed servers).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use xcr_consensus::NetworkProfile;

/// Automatic network mode (`network.txt = "auto"`): runs Testnet before `MAINNET_GENESIS_UNIX`
/// (`2027-01-01T00:00:00Z`) and automatically cuts over to Mainnet at genesis (`[CRIT-1]`).
pub const NETWORK_MODE_AUTO: &str = "auto";
/// Explicit operator opt-out (`network.txt = "testnet-pinned"`): keeps the node on Testnet even
/// on and after `MAINNET_GENESIS_UNIX` (`[CRIT-1]`).
pub const NETWORK_MODE_TESTNET_PINNED: &str = "testnet-pinned";
/// Alias for [`NETWORK_MODE_TESTNET_PINNED`] accepted in `network.txt` and `set_network_name`.
pub const NETWORK_MODE_TESTNET_ONLY: &str = "testnet-only";

/// Root directory for this computer's wallet and node.
#[derive(Clone, Debug)]
pub struct Layout {
    pub root: PathBuf,
    node_dir_override: Option<PathBuf>,
}

impl Layout {
    /// `CREDITS_HOME` when it is set. Otherwise the per-user Credits directory.
    /// Respects `CREDITS_NODE_DIR` when pointing at an external/systemd node data folder.
    ///
    /// This constructor is strictly non-blocking (performs zero UDP probes). Call
    /// [`Self::with_live_server_node_dir`] or [`Self::detect_live_server_node_dir`] explicitly
    /// when attaching to a live cloud seed server (`/root/testnet-peer`, `/root/mainnet-peer`).
    ///
    /// Refuses any unsafe shared-temp fallback directory (for example a pre-created symlink or
    /// foreign-owned `/tmp/credits-<user>`) when standard user-home environment variables are
    /// unset, falling back to an owner-only `.xcr-console` folder inside the current working
    /// directory before returning an error.
    pub fn try_from_env() -> io::Result<Self> {
        let temp_dir = std::env::temp_dir();
        let cwd = std::env::current_dir().ok();
        Self::try_from_env_with(env_nonempty, &temp_dir, cwd.as_deref())
    }

    /// Non-blocking environment layout (`CREDITS_HOME`, `CREDITS_NODE_DIR`).
    ///
    /// Never panics even in minimal headless/container environments missing `HOME`, `USERPROFILE`,
    /// `APPDATA`, and `LOCALAPPDATA` (`[S5-M4]`): when [`Self::try_from_env`] cannot verify a
    /// standard home or owner-only temp root, emits a diagnostic warning to `stderr` and falls
    /// back cleanly to `<cwd>/.xcr-console` or `<temp_dir>/xcr-console`.
    pub fn from_env() -> Self {
        let temp_dir = std::env::temp_dir();
        let cwd = std::env::current_dir().ok();
        Self::from_env_with(env_nonempty, &temp_dir, cwd.as_deref())
    }

    fn try_from_env_with(
        env_get: impl Fn(&str) -> Option<OsString>,
        temp_dir: &Path,
        cwd: Option<&Path>,
    ) -> io::Result<Self> {
        let root = match env_get("CREDITS_HOME") {
            Some(home) => PathBuf::from(home),
            None => try_default_root_with(&env_get, temp_dir, cwd)?,
        };
        let node_dir_override = env_get("CREDITS_NODE_DIR").map(PathBuf::from);
        Ok(Self {
            root,
            node_dir_override,
        })
    }

    fn from_env_with(
        env_get: impl Fn(&str) -> Option<OsString>,
        temp_dir: &Path,
        cwd: Option<&Path>,
    ) -> Self {
        match Self::try_from_env_with(&env_get, temp_dir, cwd) {
            Ok(layout) => layout,
            Err(err) => {
                let fallback = cwd
                    .map(|dir| dir.join(".xcr-console"))
                    .unwrap_or_else(|| temp_dir.join("xcr-console"));
                eprintln!(
                    "[xcr-console] warning: could not resolve standard CREDITS_HOME ({err}); \
                     falling back to {} (set CREDITS_HOME or HOME to override).",
                    fallback.display()
                );
                Self {
                    root: fallback,
                    node_dir_override: env_get("CREDITS_NODE_DIR").map(PathBuf::from),
                }
            }
        }
    }

    /// Explicitly probes well-known cloud seed directories (`/root/mainnet-peer`,
    /// `/root/testnet-peer`, `/var/lib/credits/node`) for a live RPC node when `CREDITS_HOME`
    /// and `CREDITS_NODE_DIR` are unset and no local node has written a `bound_port` file.
    pub fn detect_live_server_node_dir(&self) -> Option<PathBuf> {
        if self.node_dir_override.is_some() {
            return self.node_dir_override.clone();
        }
        detect_server_node_dir(&self.root, Self::current_unix_secs())
    }

    /// Returns `self` attached to a live cloud seed server data directory when detected by
    /// [`Self::detect_live_server_node_dir`].
    pub fn with_live_server_node_dir(mut self) -> Self {
        if self.node_dir_override.is_none() {
            self.node_dir_override = self.detect_live_server_node_dir();
        }
        self
    }

    /// Explicit `CREDITS_NODE_DIR` or attached server override, if any.
    pub fn node_dir_override(&self) -> Option<&Path> {
        self.node_dir_override.as_deref()
    }

    /// A layout rooted at `root`. Tests use this so they never touch the real home directory.
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            node_dir_override: None,
        }
    }

    pub fn wallet_file(&self) -> PathBuf {
        if let Some(slug) = self.active_profile()
            && slug != "default"
        {
            return self.wallets_dir().join(format!("{slug}.wallet"));
        }
        self.root.join("wallet.xcr")
    }

    pub fn wallets_dir(&self) -> PathBuf {
        self.root.join("wallets")
    }

    pub fn active_profile_file(&self) -> PathBuf {
        self.root.join("active_profile.txt")
    }

    /// Normalizes a profile slug or `@handle.xcr` into lowercase `[a-z0-9][a-z0-9_-]{2,23}`,
    /// stripping an optional leading `@` and trailing `.xcr`.
    pub fn normalize_profile_name(raw: &str) -> Option<String> {
        let mut s = raw.trim().to_ascii_lowercase();
        if let Some(stripped) = s.strip_prefix('@') {
            s = stripped.to_owned();
        }
        if let Some(stripped) = s.strip_suffix(".xcr") {
            s = stripped.to_owned();
        }
        if !(3..=24).contains(&s.len()) {
            return None;
        }
        if !s
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return None;
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return None;
        }
        Some(s)
    }

    /// Resolves the wallet file path for `profile` (`"default"` maps to legacy `wallet.xcr`;
    /// named profiles map to `wallets/<slug>.wallet`).
    pub fn profile_wallet_file(&self, profile: &str) -> Result<PathBuf, String> {
        let slug = Self::normalize_profile_name(profile).ok_or_else(|| {
            "Profile name must be 3 to 24 characters of a-z, 0-9, _, or - (for example @alice.xcr)."
                .to_owned()
        })?;
        if slug == "default" {
            Ok(self.root.join("wallet.xcr"))
        } else {
            Ok(self.wallets_dir().join(format!("{slug}.wallet")))
        }
    }

    /// Currently selected profile slug from `active_profile.txt`, if valid.
    pub fn active_profile(&self) -> Option<String> {
        let text = fs::read_to_string(self.active_profile_file()).ok()?;
        Self::normalize_profile_name(&text)
    }

    /// Selects `Some(profile)` (persisted owner-only in `active_profile.txt`) or clears back to
    /// the default `wallet.xcr` when `profile` is `None`.
    pub fn set_active_profile(&self, profile: Option<&str>) -> Result<(), String> {
        match profile.map(str::trim) {
            None | Some("") => match fs::remove_file(self.active_profile_file()) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.to_string()),
            },
            Some(raw) => {
                let slug = Self::normalize_profile_name(raw).ok_or_else(|| {
                    "Profile name must be 3 to 24 characters of a-z, 0-9, _, or - (for example @alice.xcr)."
                        .to_owned()
                })?;
                self.ensure_dirs().map_err(|e| e.to_string())?;
                xcr_secrets::write_owner_only_file(
                    &self.active_profile_file(),
                    format!("{slug}\n").as_bytes(),
                )
                .map_err(|e| e.to_string())
            }
        }
    }

    /// Lists available wallet profiles on disk (`"default"` when `wallet.xcr` exists, followed by
    /// sorted slugs from `wallets/<slug>.wallet`).
    pub fn list_profiles(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.root.join("wallet.xcr").is_file() {
            out.push("default".to_owned());
        }
        let mut named = BTreeSet::new();
        if let Ok(entries) = fs::read_dir(self.wallets_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && path.extension().and_then(|e| e.to_str()) == Some("wallet")
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                    && let Some(slug) = Self::normalize_profile_name(stem)
                    && slug != "default"
                {
                    named.insert(slug);
                }
            }
        }
        out.extend(named);
        out
    }

    /// Resolves the node data directory for `network_name` (`"mainnet"`, `"testnet"`, or `"devnet"`):
    /// - Explicit `CREDITS_NODE_DIR` / attached server override wins if set.
    /// - Otherwise scopes per network (`root/node-mainnet`, `root/node-testnet`, `root/node-devnet`)
    ///   to isolate Testnet and Mainnet chains across the automatic 2027-01-01 Mainnet cutover,
    ///   preserving backward compatibility with a legacy `root/node` directory ONLY when
    ///   `root/node/network.txt` explicitly matches `network_name` and the scoped directory does
    ///   not yet exist.
    pub fn node_dir_for_network(&self, network_name: &str) -> PathBuf {
        if let Some(ref override_dir) = self.node_dir_override {
            return override_dir.clone();
        }
        let canonical_net = match network_name.trim() {
            "mainnet" => "mainnet",
            "devnet" => "devnet",
            _ => "testnet",
        };
        let scoped = self.root.join(format!("node-{canonical_net}"));
        if !scoped.exists() {
            let legacy = self.root.join("node");
            if legacy_node_dir_matches_network(&legacy, canonical_net) {
                return legacy;
            }
        }
        scoped
    }

    /// Resolves the active node data directory at Unix timestamp `now_unix`.
    pub fn node_dir_at(&self, now_unix: u64) -> PathBuf {
        let net = self.network_name_at(now_unix);
        self.node_dir_for_network(&net)
    }

    pub fn node_dir(&self) -> PathBuf {
        self.node_dir_for_network(&self.network_name())
    }

    /// Canonical PID file path unified inside [`Self::node_dir`] (`<node_dir>/node.pid`).
    pub fn pid_file(&self) -> PathBuf {
        self.node_dir().join("node.pid")
    }

    /// Canonical exclusive OS node lockfile inside [`Self::node_dir`] (`<node_dir>/node.lock`).
    pub fn lock_file(&self) -> PathBuf {
        self.node_dir().join("node.lock")
    }

    pub fn log_file(&self) -> PathBuf {
        self.root.join("node.log")
    }

    pub fn network_file(&self) -> PathBuf {
        self.root.join("network.txt")
    }

    /// Per-network `PeerBook` persistence path (`<root>/peers-<network>.txt`), aligned with
    /// `xcr-wallet` (`peers-mainnet.txt` / `peers-testnet.txt` / `peers-devnet.txt`).
    pub fn peer_book_file_for_network(&self, network_name: &str) -> PathBuf {
        let canonical = match network_name.trim() {
            "mainnet" => "mainnet",
            "devnet" => "devnet",
            _ => "testnet",
        };
        self.root.join(format!("peers-{canonical}.txt"))
    }

    /// Active network's `PeerBook` persistence path (`<root>/peers-<active>.txt`).
    pub fn peer_book_file(&self) -> PathBuf {
        self.peer_book_file_for_network(&self.network_name())
    }

    /// Returns `true` when `root/network.txt` explicitly pins this installation to stay on
    /// Testnet (`"testnet-pinned"` or `"testnet-only"`) even on and after `MAINNET_GENESIS_UNIX`.
    pub fn is_testnet_pinned(&self) -> bool {
        matches!(
            fs::read_to_string(self.network_file())
                .ok()
                .as_deref()
                .map(str::trim),
            Some(NETWORK_MODE_TESTNET_PINNED | NETWORK_MODE_TESTNET_ONLY)
        )
    }

    /// Returns `true` when a Testnet node launched under this `Layout` should automatically flush
    /// and cut over to Mainnet at `MAINNET_GENESIS_UNIX` (`2027-01-01T00:00:00Z`, `[CRIT-1]`).
    ///
    /// Missing `network.txt`, `"auto"`, and legacy pre-launch `"testnet"` all honor automatic
    /// cutover unless explicitly opted out via `"testnet-pinned"`/`"testnet-only"`,
    /// `XCR_PIN_TESTNET=1`, or [`xcr_node::set_auto_cutover_to_mainnet`].
    pub fn auto_cutover_to_mainnet(&self) -> bool {
        if self.is_testnet_pinned() || !xcr_node::auto_cutover_to_mainnet_enabled() {
            return false;
        }
        !matches!(
            fs::read_to_string(self.network_file())
                .ok()
                .as_deref()
                .map(str::trim),
            Some("mainnet" | "devnet")
        )
    }

    /// Creates the root, wallets, and node data directories with owner-only permissions
    /// (refusing symbolic links via `xcr_secrets::ensure_owner_only_dir`).
    pub fn ensure_dirs(&self) -> io::Result<()> {
        xcr_secrets::ensure_owner_only_dir(&self.root)?;
        xcr_secrets::ensure_owner_only_dir(&self.wallets_dir())?;
        xcr_secrets::ensure_owner_only_dir(&self.node_dir())?;
        Ok(())
    }

    /// Default network name at `now_unix`: `"testnet"` before `xcr_consensus::MAINNET_GENESIS_UNIX`
    /// (`2027-01-01T00:00:00Z`), flipping automatically to `"mainnet"` on and after Mainnet genesis
    /// so existing installs transition with zero manual release required.
    pub fn default_network_name_at(now_unix: u64) -> &'static str {
        if now_unix >= xcr_consensus::MAINNET_GENESIS_UNIX {
            "mainnet"
        } else {
            "testnet"
        }
    }

    /// Default network name at the current system UTC timestamp.
    pub fn default_network_name_now() -> &'static str {
        Self::default_network_name_at(Self::current_unix_secs())
    }

    fn current_unix_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// `testnet`, `mainnet`, or `devnet` evaluated at Unix timestamp `now_unix`.
    /// A missing or unrecognised `network.txt` defaults via [`Self::default_network_name_at`].
    pub fn network_name_at(&self, now_unix: u64) -> String {
        resolve_active_network_in_root(&self.root, now_unix).to_owned()
    }

    /// `testnet`, `mainnet`, or `devnet`. A missing or unrecognised file defaults to `testnet`
    /// before `2027-01-01T00:00:00Z` and automatically flips to `mainnet` at Mainnet genesis.
    pub fn network_name(&self) -> String {
        self.network_name_at(Self::current_unix_secs())
    }

    pub fn network_profile(&self) -> NetworkProfile {
        network_profile_for_name(&self.network_name())
    }

    /// Writes the network selection to `network.txt` with owner-only permissions and ensures the
    /// newly selected network's node data directory exists. Does not start or stop a node.
    ///
    /// Accepted values:
    /// - `"auto"`: Testnet before `MAINNET_GENESIS_UNIX`, automatic Mainnet cutover at launch.
    /// - `"testnet"`: Testnet with automatic Mainnet cutover when selected pre-launch, or explicit
    ///   `"testnet-pinned"` if deliberately chosen on/after `MAINNET_GENESIS_UNIX`.
    /// - `"testnet-pinned"` / `"testnet-only"`: Explicit opt-out staying on Testnet past launch.
    /// - `"mainnet"` / `"devnet"`: Direct network selection.
    pub fn set_network_name(&self, name: &str) -> Result<(), String> {
        self.set_network_name_at(name, Self::current_unix_secs())
    }

    /// Timestamp-parameterized variant of [`Self::set_network_name`] for deterministic tests.
    pub fn set_network_name_at(&self, name: &str, now_unix: u64) -> Result<(), String> {
        let persisted = match name.trim() {
            NETWORK_MODE_AUTO => NETWORK_MODE_AUTO,
            "mainnet" => "mainnet",
            "devnet" => "devnet",
            NETWORK_MODE_TESTNET_PINNED | NETWORK_MODE_TESTNET_ONLY => NETWORK_MODE_TESTNET_PINNED,
            "testnet" => {
                if now_unix >= xcr_consensus::MAINNET_GENESIS_UNIX {
                    NETWORK_MODE_TESTNET_PINNED
                } else {
                    "testnet"
                }
            }
            _ => {
                return Err(
                    "Network must be auto, testnet, testnet-pinned, mainnet, or devnet.".to_owned(),
                );
            }
        };
        xcr_secrets::ensure_owner_only_dir(&self.root).map_err(|e| e.to_string())?;
        xcr_secrets::ensure_owner_only_dir(&self.wallets_dir()).map_err(|e| e.to_string())?;
        xcr_secrets::write_owner_only_file(
            &self.network_file(),
            format!("{persisted}\n").as_bytes(),
        )
        .map_err(|e| e.to_string())?;
        xcr_secrets::ensure_owner_only_dir(&self.node_dir_at(now_unix)).map_err(|e| e.to_string())
    }

    /// Explicitly opts this installation out of automatic Mainnet cutover (`"testnet-pinned"`).
    pub fn pin_testnet(&self) -> Result<(), String> {
        self.set_network_name(NETWORK_MODE_TESTNET_PINNED)
    }

    /// Configures automatic Testnet-to-Mainnet cutover at `MAINNET_GENESIS_UNIX` (`"auto"`).
    pub fn set_network_auto(&self) -> Result<(), String> {
        self.set_network_name(NETWORK_MODE_AUTO)
    }

    pub fn read_pid(&self) -> Option<u32> {
        let text = fs::read_to_string(self.pid_file()).ok()?;
        text.trim().parse().ok()
    }

    pub fn write_pid(&self, pid: u32) -> io::Result<()> {
        self.ensure_dirs()?;
        xcr_secrets::write_owner_only_file(&self.pid_file(), format!("{pid}\n").as_bytes())
    }

    pub fn clear_pid(&self) -> io::Result<()> {
        match fs::remove_file(self.pid_file()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn network_profile_for_name(name: &str) -> NetworkProfile {
    match name {
        "mainnet" => NetworkProfile::Mainnet,
        "devnet" => NetworkProfile::LocalDevnet,
        _ => NetworkProfile::TestnetBeta,
    }
}

fn resolve_active_network_in_root(root: &Path, now_unix: u64) -> &'static str {
    match fs::read_to_string(root.join("network.txt")) {
        Ok(text) => match text.trim() {
            "mainnet" => "mainnet",
            "devnet" => "devnet",
            NETWORK_MODE_TESTNET_PINNED | NETWORK_MODE_TESTNET_ONLY => "testnet",
            // `"auto"` and legacy pre-launch `"testnet"` both honor automatic Mainnet cutover at
            // `MAINNET_GENESIS_UNIX` so pre-launch users are never trapped off Mainnet (`[CRIT-1]`).
            NETWORK_MODE_AUTO | "testnet" => Layout::default_network_name_at(now_unix),
            _ => Layout::default_network_name_at(now_unix),
        },
        Err(_) => Layout::default_network_name_at(now_unix),
    }
}

/// Derives the sibling Mainnet node data directory for an explicit `--data-dir` / `CREDITS_NODE_DIR`
/// override when a `TestnetBeta` node automatically cuts over to Mainnet at `MAINNET_GENESIS_UNIX`.
///
/// Always maps to a distinct directory from a Testnet directory so Mainnet never attempts to open
/// a Testnet `credit.wal`.
pub fn derive_mainnet_cutover_dir(testnet_dir: &Path) -> PathBuf {
    let Some(name_os) = testnet_dir.file_name() else {
        return testnet_dir.join("node-mainnet");
    };
    let name = name_os.to_string_lossy();
    let mapped = if name == "node-testnet" {
        "node-mainnet".to_owned()
    } else if name == "testnet-peer" {
        "mainnet-peer".to_owned()
    } else if let Some(prefix) = name.strip_suffix("-testnet") {
        format!("{prefix}-mainnet")
    } else if let Some(suffix) = name.strip_prefix("testnet-") {
        format!("mainnet-{suffix}")
    } else if name == "node-mainnet" || name == "mainnet-peer" {
        name.into_owned()
    } else {
        format!("{name}-mainnet")
    };
    testnet_dir.with_file_name(mapped)
}

/// Returns `true` ONLY when `legacy_dir/network.txt` exists and explicitly matches `network_name`
/// (either the short network name `"mainnet"`/`"testnet"`/`"devnet"` or `xcr-node`'s canonical
/// `"<chain_id> run <run>"` marker). Missing or mismatched markers return `false` so a legacy
/// Testnet `credit.wal` can never collide with Mainnet on 2027-01-01.
fn legacy_node_dir_matches_network(legacy_dir: &Path, network_name: &str) -> bool {
    let Ok(raw) = fs::read_to_string(legacy_dir.join("network.txt")) else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed == network_name {
        return true;
    }
    let profile = network_profile_for_name(network_name);
    let canonical = format!("{} run {}", profile.chain_id(), profile.run());
    trimmed == canonical
}

fn env_nonempty(key: &str) -> Option<std::ffi::OsString> {
    let value = std::env::var_os(key)?;
    if value.is_empty() { None } else { Some(value) }
}

#[cfg(any(unix, test))]
fn server_node_dir_candidates_for_network(active_net: &str) -> &'static [&'static str] {
    match active_net {
        "mainnet" => &["/root/mainnet-peer", "/var/lib/credits/node"],
        "testnet" => &["/root/testnet-peer", "/var/lib/credits/node"],
        _ => &[],
    }
}

fn detect_server_node_dir(root: &Path, now_unix: u64) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        detect_server_node_dir_with(
            root,
            now_unix,
            env_nonempty("CREDITS_HOME").is_some(),
            |path| crate::lifecycle::probe_live_rpc_in_dir(path).is_some(),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (root, now_unix);
        None
    }
}

#[cfg(any(unix, test))]
fn server_candidate_dir_safe_for_network(path: &Path, active_net: &str) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return false;
    }
    let marker = path.join("network.txt");
    if marker.exists() {
        return legacy_node_dir_matches_network(path, active_net);
    }
    true
}

#[cfg(any(unix, test))]
fn detect_server_node_dir_with(
    root: &Path,
    now_unix: u64,
    credits_home_set: bool,
    mut probe_live: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    detect_server_node_dir_candidates_with(
        root,
        now_unix,
        credits_home_set,
        server_node_dir_candidates_for_network(resolve_active_network_in_root(root, now_unix)),
        &mut probe_live,
    )
}

#[cfg(any(unix, test))]
fn detect_server_node_dir_candidates_with(
    root: &Path,
    now_unix: u64,
    credits_home_set: bool,
    candidates: &[&str],
    probe_live: &mut impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    if credits_home_set {
        return None;
    }
    let active_net = resolve_active_network_in_root(root, now_unix);
    let local_layout = Layout::from_root(root);
    let local_node = local_layout.node_dir_for_network(active_net);
    // Always verify live RPC before letting a stale `bound_port` left by SIGKILL shadow a live
    // server node directory (`[MED-1]`).
    if bound_port_file(&local_node).exists() && probe_live(&local_node) {
        return None;
    }
    for candidate in candidates {
        let path = Path::new(candidate);
        if server_candidate_dir_safe_for_network(path, active_net)
            && bound_port_file(path).exists()
            && probe_live(path)
        {
            return Some(path.to_path_buf());
        }
    }
    None
}

/// Validates and creates (or verifies owner-only) a shared-temp fallback directory
/// `<temp_root>/credits-<user>`, refusing pre-created symlinks or foreign-owned directories.
fn validated_temp_fallback_dir(temp_root: &Path, user: &str) -> io::Result<PathBuf> {
    let dir = temp_root.join(format!("credits-{user}"));
    xcr_secrets::create_owner_only_dir(&dir)?;
    Ok(dir)
}

fn sanitize_fallback_username(env_get: &impl Fn(&str) -> Option<OsString>) -> String {
    env_get("USER")
        .or_else(|| env_get("LOGNAME"))
        .or_else(|| env_get("USERNAME"))
        .and_then(|u| u.into_string().ok())
        .filter(|u| {
            !u.is_empty()
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
        .unwrap_or_else(|| "local".to_owned())
}

fn try_default_root_with(
    env_get: &impl Fn(&str) -> Option<OsString>,
    temp_dir: &Path,
    cwd: Option<&Path>,
) -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(local) = env_get("LOCALAPPDATA") {
            return Ok(PathBuf::from(local).join("Credits"));
        }
        if let Some(profile) = env_get("USERPROFILE") {
            return Ok(PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("Credits"));
        }
        if let Some(appdata) = env_get("APPDATA") {
            return Ok(PathBuf::from(appdata).join("Credits"));
        }
        if let Some(home) = env_get("HOME") {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("credits"));
        }
        let user = sanitize_fallback_username(env_get);
        if let Ok(dir) = validated_temp_fallback_dir(temp_dir, &user) {
            return Ok(dir);
        }
        if let Some(cwd_path) = cwd {
            let local_fallback = cwd_path.join(".xcr-console");
            xcr_secrets::create_owner_only_dir(&local_fallback)?;
            return Ok(local_fallback);
        }
        validated_temp_fallback_dir(temp_dir, &user)
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env_get("XDG_DATA_HOME") {
            return Ok(PathBuf::from(xdg).join("credits"));
        }
        if let Some(home) = env_get("HOME") {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("credits"));
        }
        let user = sanitize_fallback_username(env_get);
        match validated_temp_fallback_dir(temp_dir, &user) {
            Ok(dir) => Ok(dir),
            Err(temp_err) => {
                if let Some(cwd_path) = cwd {
                    let local_fallback = cwd_path.join(".xcr-console");
                    if xcr_secrets::create_owner_only_dir(&local_fallback).is_ok() {
                        return Ok(local_fallback);
                    }
                }
                Err(temp_err)
            }
        }
    }
}

/// The port file the node writes in its data directory (`xcr_secrets::BOUND_PORT_FILE`).
pub fn bound_port_file(node_dir: &Path) -> PathBuf {
    node_dir.join(xcr_secrets::BOUND_PORT_FILE)
}

/// Ephemeral isolated `Layout` for unit tests across workspace crates.
pub struct TempLayout {
    pub layout: Layout,
}

impl TempLayout {
    pub fn new(name: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("xcr-console-{name}-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        Self {
            layout: Layout::from_root(root),
        }
    }
}

impl Drop for TempLayout {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.layout.root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_round_trip_and_missing_defaults_to_testnet() {
        let tmp = TempLayout::new("network");
        let layout = &tmp.layout;
        let pre_cutover = xcr_consensus::MAINNET_GENESIS_UNIX - 1;
        layout.ensure_dirs().unwrap();
        assert_eq!(layout.network_name_at(pre_cutover), "testnet");
        assert_eq!(layout.network_name(), Layout::default_network_name_now());

        layout.set_network_name("mainnet").unwrap();
        assert_eq!(layout.network_name(), "mainnet");
        assert_eq!(
            fs::read_to_string(layout.network_file()).unwrap().trim(),
            "mainnet"
        );
        assert_eq!(layout.network_profile(), NetworkProfile::Mainnet);

        layout.set_network_name("devnet").unwrap();
        assert_eq!(layout.network_name(), "devnet");
        assert_eq!(layout.network_profile(), NetworkProfile::LocalDevnet);

        layout.set_network_name_at("testnet", pre_cutover).unwrap();
        assert_eq!(layout.network_name_at(pre_cutover), "testnet");

        fs::write(layout.network_file(), "nope\n").unwrap();
        assert_eq!(layout.network_name_at(pre_cutover), "testnet");
        assert!(layout.set_network_name("sidechain").is_err());
        assert_eq!(layout.network_name_at(pre_cutover), "testnet");
    }

    #[test]
    fn network_txt_auto_and_legacy_testnet_cutover_while_testnet_pinned_stays() {
        let genesis = xcr_consensus::MAINNET_GENESIS_UNIX;
        let pre = genesis - 1;
        let at = genesis;
        let post = genesis + 3_600;

        let tmp = TempLayout::new("network-cutover-modes");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();

        // 1) Missing `network.txt` defaults to auto cutover:
        assert!(!layout.is_testnet_pinned());
        assert!(layout.auto_cutover_to_mainnet());
        assert_eq!(layout.network_name_at(pre), "testnet");
        assert_eq!(layout.network_name_at(at), "mainnet");
        assert_eq!(layout.network_name_at(post), "mainnet");

        // 2) Explicit `"auto"` runs Testnet before genesis and cuts over at genesis:
        layout.set_network_auto().unwrap();
        assert_eq!(
            fs::read_to_string(layout.network_file()).unwrap().trim(),
            NETWORK_MODE_AUTO
        );
        assert!(!layout.is_testnet_pinned());
        assert!(layout.auto_cutover_to_mainnet());
        assert_eq!(layout.network_name_at(pre), "testnet");
        assert_eq!(layout.network_name_at(at), "mainnet");
        assert_eq!(layout.node_dir_at(at), layout.root.join("node-mainnet"));

        // 3) Legacy pre-launch `network.txt = "testnet"` does NOT trap users off Mainnet:
        fs::write(layout.network_file(), "testnet\n").unwrap();
        assert!(!layout.is_testnet_pinned());
        assert!(layout.auto_cutover_to_mainnet());
        assert_eq!(layout.network_name_at(pre), "testnet");
        assert_eq!(layout.network_name_at(at), "mainnet");
        assert_eq!(layout.node_dir_at(at), layout.root.join("node-mainnet"));

        // 4) Explicit `"testnet-pinned"` (and `"testnet-only"`) opts out and stays on Testnet:
        layout.pin_testnet().unwrap();
        assert_eq!(
            fs::read_to_string(layout.network_file()).unwrap().trim(),
            NETWORK_MODE_TESTNET_PINNED
        );
        assert!(layout.is_testnet_pinned());
        assert!(!layout.auto_cutover_to_mainnet());
        assert_eq!(layout.network_name_at(pre), "testnet");
        assert_eq!(layout.network_name_at(at), "testnet");
        assert_eq!(layout.network_name_at(post), "testnet");
        assert_eq!(layout.node_dir_at(at), layout.root.join("node-testnet"));

        fs::write(layout.network_file(), "testnet-only\n").unwrap();
        assert!(layout.is_testnet_pinned());
        assert!(!layout.auto_cutover_to_mainnet());
        assert_eq!(layout.network_name_at(at), "testnet");

        // 5) Selecting `"testnet"` AFTER genesis pins explicitly so post-launch testnet testing works:
        layout.set_network_name_at("testnet", post).unwrap();
        assert!(layout.is_testnet_pinned());
        assert_eq!(layout.network_name_at(post), "testnet");

        // 6) Verify Mainnet cutover dir derivation for explicit overrides:
        assert_eq!(
            derive_mainnet_cutover_dir(Path::new("/root/testnet-peer")),
            PathBuf::from("/root/mainnet-peer")
        );
        assert_eq!(
            derive_mainnet_cutover_dir(Path::new("/var/lib/credits/node-testnet")),
            PathBuf::from("/var/lib/credits/node-mainnet")
        );
        assert_eq!(
            derive_mainnet_cutover_dir(Path::new("/srv/my-testnet")),
            PathBuf::from("/srv/my-mainnet")
        );
        assert_eq!(
            derive_mainnet_cutover_dir(Path::new("./peer-data")),
            PathBuf::from("./peer-data-mainnet")
        );
    }

    #[test]
    fn from_env_never_panics_when_all_home_env_vars_are_unset() {
        let tmp = TempLayout::new("no-env-fallback");
        let fake_temp = tmp.layout.root.join("tmp");
        let fake_cwd = tmp.layout.root.join("cwd");
        fs::create_dir_all(&fake_temp).unwrap();
        fs::create_dir_all(&fake_cwd).unwrap();

        // All HOME/USERPROFILE/APPDATA/LOCALAPPDATA/XDG_DATA_HOME/CREDITS_HOME unset:
        let no_env = |_key: &str| -> Option<OsString> { None };
        let resolved = Layout::try_from_env_with(no_env, &fake_temp, Some(&fake_cwd))
            .expect("missing env vars must fall back cleanly without panicking");
        assert!(resolved.root.starts_with(&fake_temp));
        assert!(xcr_secrets::is_owner_only(&resolved.root));

        let non_panicking = Layout::from_env_with(no_env, &fake_temp, Some(&fake_cwd));
        assert_eq!(non_panicking.root, resolved.root);

        // Even when temp fallback is poisoned by a regular file AND all env vars are unset,
        // `try_from_env_with` falls back to owner-only `<cwd>/.xcr-console`, and `from_env_with`
        // NEVER panics even when `cwd` is also unavailable:
        let poisoned_temp = tmp.layout.root.join("poisoned-tmp");
        fs::create_dir_all(&poisoned_temp).unwrap();
        fs::write(poisoned_temp.join("credits-local"), b"poisoned").unwrap();

        let cwd_fallback = Layout::try_from_env_with(no_env, &poisoned_temp, Some(&fake_cwd))
            .expect("poisoned temp must fall back cleanly to cwd/.xcr-console");
        assert_eq!(cwd_fallback.root, fake_cwd.join(".xcr-console"));
        assert!(xcr_secrets::is_owner_only(&cwd_fallback.root));

        // Even with BOTH poisoned temp AND no cwd, `from_env_with` still does NOT panic:
        assert!(Layout::try_from_env_with(no_env, &poisoned_temp, None).is_err());
        let emergency = Layout::from_env_with(no_env, &poisoned_temp, None);
        assert_eq!(emergency.root, poisoned_temp.join("xcr-console"));
    }

    #[test]
    fn stale_local_bound_port_is_probed_before_blocking_live_server_attach() {
        let tmp = TempLayout::new("stale-bound-port");
        let genesis = xcr_consensus::MAINNET_GENESIS_UNIX;
        let local_node = tmp.layout.node_dir_at(genesis);
        let server_node = tmp.layout.root.join("live-server-mainnet");
        fs::create_dir_all(&local_node).unwrap();
        fs::create_dir_all(&server_node).unwrap();
        // Local node left behind a stale `bound_port` after SIGKILL; server node is live:
        fs::write(bound_port_file(&local_node), "9501\n").unwrap();
        fs::write(bound_port_file(&server_node), "9501\n").unwrap();
        fs::write(server_node.join("network.txt"), "mainnet\n").unwrap();

        let server_str = server_node.to_string_lossy().into_owned();
        let candidates = [server_str.as_str()];
        let found = detect_server_node_dir_candidates_with(
            &tmp.layout.root,
            genesis,
            false,
            &candidates,
            &mut |p| p == server_node,
        );
        assert_eq!(
            found,
            Some(server_node.clone()),
            "stale local bound_port must not shadow a live server node"
        );

        // When local node IS live, local node wins and server node is not attached:
        let found_when_local_live = detect_server_node_dir_candidates_with(
            &tmp.layout.root,
            genesis,
            false,
            &candidates,
            &mut |p| p == local_node || p == server_node,
        );
        assert_eq!(found_when_local_live, None);

        // Mismatched `network.txt` on server dir is refused:
        fs::write(server_node.join("network.txt"), "testnet\n").unwrap();
        let found_wrong_net = detect_server_node_dir_candidates_with(
            &tmp.layout.root,
            genesis,
            false,
            &candidates,
            &mut |p| p == server_node,
        );
        assert_eq!(found_wrong_net, None);
    }

    #[test]
    fn pid_read_and_write() {
        let tmp = TempLayout::new("pid");
        let layout = &tmp.layout;
        assert_eq!(layout.read_pid(), None);
        layout.write_pid(4242).unwrap();
        assert_eq!(layout.read_pid(), Some(4242));
        assert_eq!(layout.pid_file(), layout.node_dir().join("node.pid"));
        assert_eq!(layout.lock_file(), layout.node_dir().join("node.lock"));
        assert!(layout.pid_file().starts_with(&layout.root));
        assert!(layout.wallet_file().ends_with("wallet.xcr"));
        assert!(
            layout
                .node_dir()
                .ends_with(format!("node-{}", layout.network_name()))
        );
        assert!(layout.log_file().ends_with("node.log"));
        layout.clear_pid().unwrap();
        assert_eq!(layout.read_pid(), None);
        layout.clear_pid().unwrap();
    }

    #[test]
    fn multi_profile_switching_and_legacy_wallet_xcr_compatibility() {
        let tmp = TempLayout::new("profiles");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();

        // Legacy default when no active profile is set:
        assert_eq!(layout.active_profile(), None);
        assert_eq!(layout.wallet_file(), layout.root.join("wallet.xcr"));
        assert!(layout.list_profiles().is_empty());

        // Normalization strips `@` and `.xcr` and rejects invalid/traversal strings:
        assert_eq!(
            Layout::normalize_profile_name("  @Alice_2027.XCR "),
            Some("alice_2027".to_owned())
        );
        assert_eq!(Layout::normalize_profile_name("ab"), None);
        assert_eq!(Layout::normalize_profile_name("../evil"), None);
        assert_eq!(Layout::normalize_profile_name("bad/name"), None);
        assert!(layout.profile_wallet_file("../evil").is_err());

        // Switch to `@alice.xcr`:
        layout.set_active_profile(Some("@Alice.xcr")).unwrap();
        assert_eq!(layout.active_profile(), Some("alice".to_owned()));
        assert_eq!(
            layout.wallet_file(),
            layout.wallets_dir().join("alice.wallet")
        );
        assert_eq!(
            layout.profile_wallet_file("@Alice.XCR").unwrap(),
            layout.wallets_dir().join("alice.wallet")
        );

        // Create legacy `wallet.xcr` and two named profile files and check `list_profiles`:
        xcr_secrets::write_owner_only_file(&layout.root.join("wallet.xcr"), b"legacy").unwrap();
        xcr_secrets::write_owner_only_file(&layout.wallets_dir().join("bob.wallet"), b"bob")
            .unwrap();
        xcr_secrets::write_owner_only_file(&layout.wallets_dir().join("alice.wallet"), b"alice")
            .unwrap();
        assert_eq!(
            layout.list_profiles(),
            vec!["default".to_owned(), "alice".to_owned(), "bob".to_owned()]
        );

        // Switching to `"default"` or `None` routes `wallet_file()` back to legacy `wallet.xcr`:
        layout.set_active_profile(Some("default")).unwrap();
        assert_eq!(layout.active_profile(), Some("default".to_owned()));
        assert_eq!(layout.wallet_file(), layout.root.join("wallet.xcr"));
        assert_eq!(
            layout.profile_wallet_file("default").unwrap(),
            layout.root.join("wallet.xcr")
        );

        layout.set_active_profile(None).unwrap();
        assert_eq!(layout.active_profile(), None);
        assert_eq!(layout.wallet_file(), layout.root.join("wallet.xcr"));
    }

    #[test]
    fn per_network_node_dir_isolation_across_2027_mainnet_cutover() {
        let genesis = xcr_consensus::MAINNET_GENESIS_UNIX;
        let pre_cutover = genesis - 1;
        let at_cutover = genesis;

        assert_eq!(Layout::default_network_name_at(pre_cutover), "testnet");
        assert_eq!(Layout::default_network_name_at(at_cutover), "mainnet");

        // Fresh install scopes per network: node-testnet before 2027-01-01, node-mainnet on/after:
        let tmp = TempLayout::new("cutover-fresh");
        let layout = &tmp.layout;
        assert_eq!(
            layout.node_dir_at(pre_cutover),
            layout.root.join("node-testnet")
        );
        assert_eq!(
            layout.node_dir_at(at_cutover),
            layout.root.join("node-mainnet")
        );
        assert_eq!(
            layout.node_dir_for_network("devnet"),
            layout.root.join("node-devnet")
        );

        // Legacy `root/node` with Testnet marker is preserved for Testnet, but NEVER reused for Mainnet
        // on 2027-01-01 cutover (isolating old testnet `credit.wal` from Mainnet):
        let legacy_tmp = TempLayout::new("cutover-legacy-testnet");
        let legacy_layout = &legacy_tmp.layout;
        let legacy_dir = legacy_layout.root.join("node");
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("credit.wal"), b"testnet-chain").unwrap();
        let testnet_marker = format!(
            "{} run {}\n",
            NetworkProfile::TestnetBeta.chain_id(),
            NetworkProfile::TestnetBeta.run()
        );
        fs::write(legacy_dir.join("network.txt"), &testnet_marker).unwrap();

        assert_eq!(legacy_layout.node_dir_at(pre_cutover), legacy_dir);
        assert_eq!(
            legacy_layout.node_dir_at(at_cutover),
            legacy_layout.root.join("node-mainnet"),
            "Mainnet cutover must NOT collide with legacy testnet root/node"
        );

        // Legacy `root/node` WITHOUT `network.txt` is never reused for Mainnet or Testnet:
        let unmarked_tmp = TempLayout::new("cutover-unmarked");
        let unmarked = &unmarked_tmp.layout;
        fs::create_dir_all(unmarked.root.join("node")).unwrap();
        fs::write(unmarked.root.join("node").join("credit.wal"), b"old").unwrap();
        assert_eq!(
            unmarked.node_dir_at(pre_cutover),
            unmarked.root.join("node-testnet")
        );
        assert_eq!(
            unmarked.node_dir_at(at_cutover),
            unmarked.root.join("node-mainnet")
        );

        // Legacy `root/node` explicitly marked for Mainnet IS preserved for Mainnet:
        let legacy_main_tmp = TempLayout::new("cutover-legacy-mainnet");
        let legacy_main = &legacy_main_tmp.layout;
        let legacy_main_dir = legacy_main.root.join("node");
        fs::create_dir_all(&legacy_main_dir).unwrap();
        fs::write(legacy_main_dir.join("network.txt"), "mainnet\n").unwrap();
        assert_eq!(legacy_main.node_dir_at(at_cutover), legacy_main_dir);
        assert_eq!(
            legacy_main.node_dir_at(pre_cutover),
            legacy_main.root.join("node-testnet")
        );
    }

    #[test]
    fn from_env_is_non_blocking_and_server_detection_respects_2027_cutover() {
        let start = std::time::Instant::now();
        let _layout = Layout::from_env();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "Layout::from_env() must not block on 120ms UDP probes (took {elapsed:?})"
        );

        // Verify candidate resolution uses `default_network_name_at` when `network.txt` is absent:
        let tmp = TempLayout::new("server-detect");
        fs::create_dir_all(&tmp.layout.root).unwrap();
        let genesis = xcr_consensus::MAINNET_GENESIS_UNIX;
        assert_eq!(
            resolve_active_network_in_root(&tmp.layout.root, genesis - 1),
            "testnet"
        );
        assert_eq!(
            resolve_active_network_in_root(&tmp.layout.root, genesis),
            "mainnet"
        );
        assert_eq!(
            server_node_dir_candidates_for_network("testnet")[0],
            "/root/testnet-peer"
        );
        assert_eq!(
            server_node_dir_candidates_for_network("mainnet")[0],
            "/root/mainnet-peer"
        );
        // When `CREDITS_HOME` is set, server auto-detect is disabled and never probes:
        let mut probed = false;
        let found = detect_server_node_dir_with(&tmp.layout.root, genesis, true, |_| {
            probed = true;
            true
        });
        assert!(found.is_none());
        assert!(!probed);
    }

    #[test]
    fn shared_temp_fallback_refuses_non_directory_or_poisoned_path() {
        let tmp = TempLayout::new("temp-fallback");
        fs::create_dir_all(&tmp.layout.root).unwrap();

        // Clean path succeeds and is created owner-only:
        let ok_dir = validated_temp_fallback_dir(&tmp.layout.root, "alice").unwrap();
        assert_eq!(ok_dir, tmp.layout.root.join("credits-alice"));
        assert!(xcr_secrets::is_owner_only(&ok_dir));

        // Pre-created regular file at `credits-bob` is refused:
        let poisoned = tmp.layout.root.join("credits-bob");
        fs::write(&poisoned, b"not a directory").unwrap();
        let err = validated_temp_fallback_dir(&tmp.layout.root, "bob").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
