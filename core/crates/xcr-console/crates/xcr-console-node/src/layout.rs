// SPDX-License-Identifier: AGPL-3.0-only
//! Where the wallet and the node keep their files (`CREDITS_HOME`, `CREDITS_NODE_DIR`,
//! and automatic `/root/testnet-peer` / `/root/mainnet-peer` detection on cloud seed servers).

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use xcr_consensus::NetworkProfile;

/// Automatic network mode (`network.txt = "auto"`): runs Testnet before `MAINNET_GENESIS_UNIX`
/// (`2027-01-01T00:00:00Z`) and automatically cuts over to Mainnet at genesis (`[CRIT-1]`).
pub const NETWORK_MODE_AUTO: &str = "auto";
/// Explicit operator opt-out (`network.txt = "testnet-pinned"`): keeps the node on Testnet even
/// on and after `MAINNET_GENESIS_UNIX` (`[CRIT-1]`).
pub const NETWORK_MODE_TESTNET_PINNED: &str = "testnet-pinned";
/// Alias for [`NETWORK_MODE_TESTNET_PINNED`] accepted in `network.txt` and `set_network_name`.
pub const NETWORK_MODE_TESTNET_ONLY: &str = "testnet-only";

#[derive(Clone, Debug, PartialEq, Eq)]
enum NodeDirOverride {
    /// Explicit `CREDITS_NODE_DIR` environment override: applies to all networks.
    Explicit(PathBuf),
    /// Auto-attached live cloud seed server directory (`/root/testnet-peer`, `/root/mainnet-peer`,
    /// `/var/lib/credits/node`), scoped strictly to the canonical network it was detected for so
    /// switching networks or crossing `MAINNET_GENESIS_UNIX` automatically invalidates it.
    AutoAttached {
        path: PathBuf,
        network: &'static str,
    },
}

/// Root directory for this computer's wallet and node.
#[derive(Clone, Debug)]
pub struct Layout {
    pub root: PathBuf,
    node_dir_override: Option<NodeDirOverride>,
    network_override: Option<&'static str>,
    clock_override: Option<u64>,
}

fn parse_credits_network_env(val: Option<OsString>) -> Option<&'static str> {
    let raw = val?.into_string().ok()?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Some("mainnet"),
        "testnet" => Some("testnet"),
        "devnet" => Some("devnet"),
        _ => None,
    }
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
        let node_dir_override =
            env_get("CREDITS_NODE_DIR").map(|p| NodeDirOverride::Explicit(PathBuf::from(p)));
        let network_override = parse_credits_network_env(env_get("CREDITS_NETWORK"));
        Ok(Self {
            root,
            node_dir_override,
            network_override,
            clock_override: None,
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
                let fallback = if let Some(dir) = cwd {
                    let local = dir.join(".xcr-console");
                    let _ = xcr_secrets::create_owner_only_dir(&local);
                    local
                } else {
                    // Never fall back to a predictable world-writable `/tmp/xcr-console` path:
                    // scope strictly by kernel UID (Unix) or user + PID with owner-only creation.
                    let scope = private_temp_user_scope(&env_get);
                    let unique =
                        temp_dir.join(format!("xcr-console-{scope}-pid-{}", std::process::id()));
                    let _ = xcr_secrets::create_owner_only_dir(&unique);
                    unique
                };
                eprintln!(
                    "[xcr-console] warning: could not resolve standard CREDITS_HOME ({err}); \
                     falling back to {} (set CREDITS_HOME or HOME to override).",
                    fallback.display()
                );
                Self {
                    root: fallback,
                    node_dir_override: env_get("CREDITS_NODE_DIR")
                        .map(|p| NodeDirOverride::Explicit(PathBuf::from(p))),
                    network_override: parse_credits_network_env(env_get("CREDITS_NETWORK")),
                    clock_override: None,
                }
            }
        }
    }

    /// Explicitly probes well-known cloud seed directories (`/root/mainnet-peer`,
    /// `/root/testnet-peer`, `/var/lib/credits/node`) for a live RPC node when `CREDITS_HOME`
    /// and `CREDITS_NODE_DIR` are unset and no local node has written a `bound_port` file.
    pub fn detect_live_server_node_dir(&self) -> Option<PathBuf> {
        let active_net = Self::canonical_network_name(&self.network_name());
        match &self.node_dir_override {
            Some(NodeDirOverride::Explicit(dir)) => return Some(dir.clone()),
            Some(NodeDirOverride::AutoAttached { path, network }) if *network == active_net => {
                return Some(path.clone());
            }
            _ => {}
        }
        detect_server_node_dir(&self.root, Self::current_unix_secs(), self.network_override)
    }

    /// Re-probes live cloud seed server directories for the currently active network, updating or
    /// clearing any prior auto-attached directory while preserving an explicit `CREDITS_NODE_DIR`.
    pub fn refresh_live_server_node_dir(&mut self) {
        if matches!(self.node_dir_override, Some(NodeDirOverride::Explicit(_))) {
            return;
        }
        let active_net = Self::canonical_network_name(&self.network_name());
        self.node_dir_override =
            detect_server_node_dir(&self.root, Self::current_unix_secs(), self.network_override)
                .map(|path| NodeDirOverride::AutoAttached {
                    path,
                    network: active_net,
                });
    }

    /// Clears any auto-attached cloud seed server directory while preserving an explicit
    /// `CREDITS_NODE_DIR` environment override.
    pub fn clear_auto_attached_node_dir(&mut self) {
        if matches!(
            self.node_dir_override,
            Some(NodeDirOverride::AutoAttached { .. })
        ) {
            self.node_dir_override = None;
        }
    }

    /// Returns `self` attached to a live cloud seed server data directory when detected by
    /// [`Self::detect_live_server_node_dir`].
    pub fn with_live_server_node_dir(mut self) -> Self {
        self.refresh_live_server_node_dir();
        self
    }

    /// Explicit `CREDITS_NODE_DIR` or active-network auto-attached server override, if any.
    pub fn node_dir_override(&self) -> Option<&Path> {
        match &self.node_dir_override {
            Some(NodeDirOverride::Explicit(dir)) => Some(dir.as_path()),
            Some(NodeDirOverride::AutoAttached { path, network }) => {
                let active_net = Self::canonical_network_name(&self.network_name());
                (*network == active_net).then_some(path.as_path())
            }
            None => None,
        }
    }

    #[inline]
    fn canonical_network_name(network_name: &str) -> &'static str {
        match network_name.trim() {
            "mainnet" => "mainnet",
            "devnet" => "devnet",
            _ => "testnet",
        }
    }

    /// Explicit validated `CREDITS_NETWORK` override (`"mainnet"`, `"testnet"`, or `"devnet"`),
    /// if set in the process environment (`RC1-M1`).
    pub fn network_override(&self) -> Option<&'static str> {
        self.network_override
    }

    /// A layout rooted at `root`. Tests use this so they never touch the real home directory.
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            node_dir_override: None,
            network_override: None,
            clock_override: None,
        }
    }

    /// Pins this layout's clock for deterministic pre-/post-launch tests.
    #[must_use]
    pub fn with_clock_unix(mut self, unix: u64) -> Self {
        self.clock_override = Some(unix);
        self
    }

    pub fn wallet_file(&self) -> PathBuf {
        if let Some(slug) = self.read_active_profile_owner_only()
            && slug != "default"
        {
            return self.wallets_dir().join(format!("{slug}.wallet"));
        }
        self.root.join("wallet.xcr")
    }

    pub fn wallets_dir(&self) -> PathBuf {
        self.root.join("wallets")
    }

    fn active_profile_file(&self) -> PathBuf {
        self.root.join("active_profile.txt")
    }

    fn read_active_profile_owner_only(&self) -> Option<String> {
        let raw =
            xcr_secrets::read_owner_only_file_capped(&self.active_profile_file(), 256).ok()?;
        let text = String::from_utf8(raw).ok()?;
        Self::normalize_profile_name(&text)
    }

    /// Normalizes a profile slug or `@handle.xcr` into lowercase `[a-z0-9][a-z0-9_-]{2,23}`,
    /// stripping an optional leading `@` and trailing `.xcr` and rejecting Windows reserved DOS
    /// device names (`con`, `prn`, `aux`, `nul`, `com0`..=`com9`, `lpt0`..=`lpt9`, `18 L-05`).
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
        if is_windows_reserved_device_name(&s) {
            return None;
        }
        Some(s)
    }

    /// Resolves the node data directory for `network_name` (`"mainnet"`, `"testnet"`, or `"devnet"`):
    /// - Explicit `CREDITS_NODE_DIR` / attached server override wins if set.
    /// - Otherwise scopes per network (`root/node-mainnet`, `root/node-testnet`, `root/node-devnet`)
    ///   to isolate Testnet and Mainnet chains across the automatic 2027-01-01 Mainnet cutover,
    ///   preserving backward compatibility with a legacy `root/node` directory ONLY when
    ///   `root/node/network.txt` explicitly matches `network_name` and the scoped directory does
    ///   not yet exist.
    pub fn node_dir_for_network(&self, network_name: &str) -> PathBuf {
        let canonical_net = Self::canonical_network_name(network_name);
        match &self.node_dir_override {
            Some(NodeDirOverride::Explicit(override_dir)) => return override_dir.clone(),
            Some(NodeDirOverride::AutoAttached { path, network }) if *network == canonical_net => {
                return path.clone();
            }
            _ => {}
        }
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

    /// Network-scoped `node.log` path (`<node_dir>/node.log`) so Testnet and Mainnet logs never
    /// interleave or race across the 2027-01-01 Mainnet cutover (`18 H-03`).
    pub fn log_file(&self) -> PathBuf {
        self.node_dir().join("node.log")
    }

    /// Network-scoped `node.log` path for `network_name`.
    pub fn log_file_for_network(&self, network_name: &str) -> PathBuf {
        self.node_dir_for_network(network_name).join("node.log")
    }

    /// Network-scoped `node.log` path at Unix timestamp `now_unix`.
    pub fn log_file_at(&self, now_unix: u64) -> PathBuf {
        self.node_dir_at(now_unix).join("node.log")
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
        if self.network_override.is_some() {
            return false;
        }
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
    /// Honors a validated `CREDITS_NETWORK` override (`RC1-M1`) before consulting `network.txt`;
    /// a missing or unrecognised `network.txt` defaults via [`Self::default_network_name_at`].
    pub fn network_name_at(&self, now_unix: u64) -> String {
        if let Some(net) = self.network_override {
            return net.to_owned();
        }
        resolve_active_network_in_root(&self.root, now_unix).to_owned()
    }

    fn effective_unix_secs(&self) -> u64 {
        self.clock_override.unwrap_or_else(Self::current_unix_secs)
    }

    /// `testnet`, `mainnet`, or `devnet`. A missing or unrecognised file defaults to `testnet`
    /// before `2027-01-01T00:00:00Z` and automatically flips to `mainnet` at Mainnet genesis.
    pub fn network_name(&self) -> String {
        self.network_name_at(self.effective_unix_secs())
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
        self.set_network_name_at(name, self.effective_unix_secs())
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
        let persisted_net = resolve_active_network_in_root(&self.root, now_unix);
        xcr_secrets::ensure_owner_only_dir(&self.node_dir_for_network(persisted_net))
            .map_err(|e| e.to_string())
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

pub(crate) fn network_profile_for_name(name: &str) -> NetworkProfile {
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

/// Strips trailing `.` (`Component::CurDir`) components so paths like `/srv/node-testnet/.`
/// normalize cleanly to `/srv/node-testnet` before deriving sibling cutover directories.
fn strip_trailing_curdir(path: &Path) -> PathBuf {
    let mut comps: Vec<Component<'_>> = path.components().collect();
    while comps.len() > 1 && matches!(comps.last(), Some(Component::CurDir)) {
        comps.pop();
    }
    comps.into_iter().collect()
}

fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Derives the sibling Mainnet node data directory for an explicit `--data-dir` / `CREDITS_NODE_DIR`
/// override when a `TestnetBeta` node automatically cuts over to Mainnet at `MAINNET_GENESIS_UNIX`.
///
/// Guarantees `derive_mainnet_cutover_dir(src) != src` (never colliding on already-mainnet or
/// custom directory names) and falls back to a per-UID private temp directory when `testnet_dir`
/// is a filesystem root without a writable sibling parent.
pub fn derive_mainnet_cutover_dir(testnet_dir: &Path) -> PathBuf {
    let cleaned = strip_trailing_curdir(testnet_dir);
    let Some(name_os) = cleaned.file_name() else {
        // Filesystem root (`/` or `C:\`) has no writable sibling parent; use a per-UID private
        // owner-only temp directory rather than a predictable world-writable path.
        if cleaned.is_absolute() && cleaned.parent().is_none() {
            return private_temp_fallback_root().join("node-mainnet");
        }
        return cleaned.join("node-mainnet");
    };
    let name = name_os.to_string_lossy();
    let mapped = if name == "node-testnet" {
        "node-mainnet".to_owned()
    } else if name == "testnet-peer" {
        "mainnet-peer".to_owned()
    } else if let Some(prefix) = name.strip_suffix("-testnet")
        && !prefix.is_empty()
    {
        format!("{prefix}-mainnet")
    } else if let Some(suffix) = name.strip_prefix("testnet-")
        && !suffix.is_empty()
    {
        format!("mainnet-{suffix}")
    } else if name == "node-mainnet" || name == "mainnet-peer" || name.ends_with("-mainnet") {
        // Never collide `src == dst` when a Testnet node was explicitly pointed at a path already
        // named `node-mainnet` / `mainnet-peer` / `*-mainnet`.
        format!("{name}-cutover")
    } else {
        format!("{name}-mainnet")
    };
    let candidate = cleaned.with_file_name(&mapped);
    if !paths_refer_to_same_dir(&candidate, &cleaned)
        && !paths_refer_to_same_dir(&candidate, testnet_dir)
    {
        return candidate;
    }
    let disambiguated = cleaned.with_file_name(format!("{name}-mainnet-cutover"));
    if !paths_refer_to_same_dir(&disambiguated, &cleaned)
        && !paths_refer_to_same_dir(&disambiguated, testnet_dir)
    {
        return disambiguated;
    }
    private_temp_fallback_root().join("node-mainnet-cutover")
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

fn detect_server_node_dir(
    root: &Path,
    now_unix: u64,
    network_override: Option<&'static str>,
) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let active_net =
            network_override.unwrap_or_else(|| resolve_active_network_in_root(root, now_unix));
        detect_server_node_dir_candidates_with(
            root,
            active_net,
            env_nonempty("CREDITS_HOME").is_some(),
            server_node_dir_candidates_for_network(active_net),
            &mut |path| crate::lifecycle::probe_live_rpc_in_dir(path).is_some(),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (root, now_unix, network_override);
        None
    }
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    matches!(
        name,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com0"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt0"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

#[cfg(unix)]
fn current_effective_uid() -> Option<u32> {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    use std::sync::OnceLock;
    static CACHED_UID: OnceLock<u32> = OnceLock::new();
    if let Some(&uid) = CACHED_UID.get() {
        return Some(uid);
    }
    let (reader, _writer) = io::pipe().ok()?;
    let file = fs::File::from(OwnedFd::from(reader));
    let uid = file.metadata().ok()?.uid();
    let _ = CACHED_UID.set(uid);
    Some(uid)
}

/// Validates a shared-Linux server node candidate directory (`/var/lib/credits/node`,
/// `/root/*-peer`) before auto-attaching (`18 H-02`):
/// 1. Must be a real directory (NEVER a symlink).
/// 2. On Unix, MUST be owned by the current effective UID and NOT group/world writable
///    (`mode & 0o022 == 0`), and `bound_port` must likewise be a non-symlink regular file
///    owned by the current UID and not group/world writable.
/// 3. `network.txt` MUST exist, MUST NOT be a symlink, and MUST explicitly match `active_net`
///    (fail closed when `network.txt` is missing or mismatched).
#[cfg(any(unix, test))]
fn server_candidate_dir_safe_for_network(path: &Path, active_net: &str) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return false;
    }
    let bp_path = bound_port_file(path);
    let Ok(bp_meta) = fs::symlink_metadata(&bp_path) else {
        return false;
    };
    if bp_meta.file_type().is_symlink() || !bp_meta.file_type().is_file() {
        return false;
    }
    let marker = path.join("network.txt");
    let Ok(marker_meta) = fs::symlink_metadata(&marker) else {
        return false;
    };
    if marker_meta.file_type().is_symlink() || !marker_meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Some(uid) = current_effective_uid() else {
            return false;
        };
        if meta.uid() != uid || (meta.mode() & 0o022) != 0 {
            return false;
        }
        if bp_meta.uid() != uid || (bp_meta.mode() & 0o022) != 0 {
            return false;
        }
        if marker_meta.uid() != uid || (marker_meta.mode() & 0o022) != 0 {
            return false;
        }
    }
    legacy_node_dir_matches_network(path, active_net)
}

#[cfg(test)]
fn detect_server_node_dir_with(
    root: &Path,
    now_unix: u64,
    credits_home_set: bool,
    mut probe_live: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    let active_net = resolve_active_network_in_root(root, now_unix);
    detect_server_node_dir_candidates_with(
        root,
        active_net,
        credits_home_set,
        server_node_dir_candidates_for_network(active_net),
        &mut probe_live,
    )
}

#[cfg(any(unix, test))]
fn detect_server_node_dir_candidates_with(
    root: &Path,
    active_net: &str,
    credits_home_set: bool,
    candidates: &[&str],
    probe_live: &mut impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    if credits_home_set {
        return None;
    }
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

/// Validates and creates (or verifies owner-only) a per-UID/user private temp fallback directory
/// `<temp_root>/credits-<scope>`, refusing pre-created symlinks or foreign-owned directories.
fn validated_temp_fallback_dir(temp_root: &Path, scope: &str) -> io::Result<PathBuf> {
    let dir = temp_root.join(format!("credits-{scope}"));
    xcr_secrets::create_owner_only_dir(&dir)?;
    Ok(dir)
}

/// Returns an unguessable per-UID (Unix) or per-user/PID (Windows) directory scope component
/// for private temp fallbacks, never falling back to a shared world-writable `/tmp/credits-local`.
fn private_temp_user_scope(env_get: &impl Fn(&str) -> Option<OsString>) -> String {
    #[cfg(unix)]
    {
        let _ = env_get;
        if let Some(uid) = current_effective_uid() {
            return format!("uid-{uid}");
        }
        format!("pid-{}", std::process::id())
    }
    #[cfg(not(unix))]
    {
        env_get("USERNAME")
            .or_else(|| env_get("USER"))
            .or_else(|| env_get("LOGNAME"))
            .and_then(|u| u.into_string().ok())
            .filter(|u| {
                !u.is_empty()
                    && u.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
            .map(|u| format!("user-{u}"))
            .unwrap_or_else(|| format!("pid-{}", std::process::id()))
    }
}

/// Creates or returns a per-UID/user owner-only temp directory root for emergency fallbacks.
fn private_temp_fallback_root() -> PathBuf {
    let temp_dir = std::env::temp_dir();
    let scope = private_temp_user_scope(&env_nonempty);
    if let Ok(dir) = validated_temp_fallback_dir(&temp_dir, &scope) {
        return dir;
    }
    let unique = temp_dir.join(format!("credits-{scope}-pid-{}", std::process::id()));
    let _ = xcr_secrets::create_owner_only_dir(&unique);
    unique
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
        let scope = private_temp_user_scope(env_get);
        if let Ok(dir) = validated_temp_fallback_dir(temp_dir, &scope) {
            return Ok(dir);
        }
        if let Some(cwd_path) = cwd {
            let local_fallback = cwd_path.join(".xcr-console");
            xcr_secrets::create_owner_only_dir(&local_fallback)?;
            return Ok(local_fallback);
        }
        validated_temp_fallback_dir(temp_dir, &scope)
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
        let scope = private_temp_user_scope(env_get);
        match validated_temp_fallback_dir(temp_dir, &scope) {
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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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
        // NEVER panics or falls back to predictable `/tmp/xcr-console` even when `cwd` is `None`:
        let poisoned_temp = tmp.layout.root.join("poisoned-tmp");
        fs::create_dir_all(&poisoned_temp).unwrap();
        let expected_scope = private_temp_user_scope(&no_env);
        assert_ne!(
            expected_scope, "local",
            "temp scope must be UID/PID-scoped, never shared 'local'"
        );
        fs::write(
            poisoned_temp.join(format!("credits-{expected_scope}")),
            b"poisoned",
        )
        .unwrap();

        let cwd_fallback = Layout::try_from_env_with(no_env, &poisoned_temp, Some(&fake_cwd))
            .expect("poisoned temp must fall back cleanly to cwd/.xcr-console");
        assert_eq!(cwd_fallback.root, fake_cwd.join(".xcr-console"));
        assert!(xcr_secrets::is_owner_only(&cwd_fallback.root));

        // Even with BOTH poisoned temp AND no cwd, `from_env_with` uses a private per-UID/PID dir:
        assert!(Layout::try_from_env_with(no_env, &poisoned_temp, None).is_err());
        let emergency = Layout::from_env_with(no_env, &poisoned_temp, None);
        assert_ne!(
            emergency.root,
            poisoned_temp.join("xcr-console"),
            "emergency fallback must never use predictable shared xcr-console dir"
        );
        assert!(emergency.root.starts_with(&poisoned_temp));
        assert!(xcr_secrets::is_owner_only(&emergency.root));
    }

    #[test]
    fn derive_mainnet_cutover_dir_never_collides_with_source_or_uses_predictable_tmp() {
        // Standard mappings remain clean and distinct:
        assert_eq!(
            derive_mainnet_cutover_dir(Path::new("/root/testnet-peer")),
            PathBuf::from("/root/mainnet-peer")
        );
        assert_eq!(
            derive_mainnet_cutover_dir(Path::new("/var/lib/credits/node-testnet")),
            PathBuf::from("/var/lib/credits/node-mainnet")
        );
        assert_eq!(
            derive_mainnet_cutover_dir(Path::new("/var/lib/credits/node-testnet/.")),
            PathBuf::from("/var/lib/credits/node-mainnet")
        );
        assert_eq!(
            derive_mainnet_cutover_dir(Path::new("/srv/testnet-alpha")),
            PathBuf::from("/srv/mainnet-alpha")
        );

        // Already-mainnet and custom paths MUST NEVER collide `src == dst`:
        for src_str in [
            "/var/lib/credits/node-mainnet",
            "/root/mainnet-peer",
            "/srv/custom-mainnet",
            "/srv/custom-data",
            "-testnet",
            "testnet-",
            ".",
            "..",
        ] {
            let src = Path::new(src_str);
            let dst = derive_mainnet_cutover_dir(src);
            assert_ne!(
                dst, src,
                "derive_mainnet_cutover_dir({src_str:?}) collided with source directory"
            );
        }
        assert_eq!(
            derive_mainnet_cutover_dir(Path::new("/var/lib/credits/node-mainnet")),
            PathBuf::from("/var/lib/credits/node-mainnet-cutover")
        );
        assert_eq!(
            derive_mainnet_cutover_dir(Path::new("/root/mainnet-peer")),
            PathBuf::from("/root/mainnet-peer-cutover")
        );

        // Filesystem root falls back to a per-UID/user private temp directory (never `/node-mainnet`
        // or world-writable `/tmp/xcr-console`):
        #[cfg(unix)]
        let fs_root = Path::new("/");
        #[cfg(windows)]
        let fs_root = Path::new(r"C:\");
        let root_dst = derive_mainnet_cutover_dir(fs_root);
        assert_ne!(root_dst, fs_root);
        assert!(root_dst.starts_with(std::env::temp_dir()));
        assert!(root_dst.ends_with("node-mainnet"));
        let parent = root_dst.parent().expect("private temp parent");
        assert!(xcr_secrets::is_owner_only(parent));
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
            "mainnet",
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
            "mainnet",
            false,
            &candidates,
            &mut |p| p == local_node || p == server_node,
        );
        assert_eq!(found_when_local_live, None);

        // Mismatched `network.txt` on server dir is refused:
        fs::write(server_node.join("network.txt"), "testnet\n").unwrap();
        let found_wrong_net = detect_server_node_dir_candidates_with(
            &tmp.layout.root,
            "mainnet",
            false,
            &candidates,
            &mut |p| p == server_node,
        );
        assert_eq!(found_wrong_net, None);

        // Missing `network.txt` on server dir MUST also fail closed (`18 H-02`):
        fs::remove_file(server_node.join("network.txt")).unwrap();
        let found_missing_net = detect_server_node_dir_candidates_with(
            &tmp.layout.root,
            "mainnet",
            false,
            &candidates,
            &mut |p| p == server_node,
        );
        assert_eq!(found_missing_net, None);
    }

    #[test]
    fn normalize_profile_name_rejects_windows_reserved_dos_devices() {
        for reserved in [
            "con", "PRN", "aux", "nul", "com1", "COM9", "lpt1", "LPT9", "@con.xcr", "@nul.xcr",
        ] {
            assert_eq!(
                Layout::normalize_profile_name(reserved),
                None,
                "reserved DOS device name `{reserved}` must be rejected"
            );
        }
        assert_eq!(
            Layout::normalize_profile_name("console"),
            Some("console".to_owned())
        );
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
        assert_eq!(layout.log_file(), layout.node_dir().join("node.log"));
        assert_eq!(
            layout.log_file_at(xcr_consensus::MAINNET_GENESIS_UNIX - 1),
            layout.root.join("node-testnet").join("node.log")
        );
        assert_eq!(
            layout.log_file_at(xcr_consensus::MAINNET_GENESIS_UNIX),
            layout.root.join("node-mainnet").join("node.log")
        );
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
        assert_eq!(layout.wallet_file(), layout.root.join("wallet.xcr"));

        // Normalization strips `@` and `.xcr` and rejects invalid/traversal strings:
        assert_eq!(
            Layout::normalize_profile_name("  @Alice_2027.XCR "),
            Some("alice_2027".to_owned())
        );
        assert_eq!(Layout::normalize_profile_name("ab"), None);
        assert_eq!(Layout::normalize_profile_name("../evil"), None);
        assert_eq!(Layout::normalize_profile_name("bad/name"), None);
        assert_eq!(Layout::normalize_profile_name("con"), None);

        // Switch to `@alice.xcr` via owner-only `active_profile.txt`:
        xcr_secrets::write_owner_only_file(&layout.active_profile_file(), b"alice\n").unwrap();
        assert_eq!(
            layout.wallet_file(),
            layout.wallets_dir().join("alice.wallet")
        );

        // Switching to `"default"` or removing `active_profile.txt` routes back to legacy `wallet.xcr`:
        xcr_secrets::write_owner_only_file(&layout.active_profile_file(), b"default\n").unwrap();
        assert_eq!(layout.wallet_file(), layout.root.join("wallet.xcr"));

        fs::remove_file(layout.active_profile_file()).unwrap();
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

    #[test]
    fn rc1_m1_credits_network_env_overrides_clock_and_falls_back_cleanly_on_invalid() {
        let tmp = TempLayout::new("credits-network-env");
        fs::create_dir_all(&tmp.layout.root).unwrap();
        let pre_genesis = xcr_consensus::MAINNET_GENESIS_UNIX - 3_600;
        let at_genesis = xcr_consensus::MAINNET_GENESIS_UNIX;
        let fake_temp = std::env::temp_dir();

        // Even with clock before `MAINNET_GENESIS_UNIX` (e.g. NTP backward step during cutover
        // re-exec) and `network.txt = "auto"`, `CREDITS_NETWORK=mainnet` deterministically forces
        // Mainnet and disables re-cutover:
        fs::write(tmp.layout.network_file(), "auto\n").unwrap();
        let mainnet_layout = Layout::from_env_with(
            |key| match key {
                "CREDITS_HOME" => Some(tmp.layout.root.as_os_str().to_owned()),
                "CREDITS_NETWORK" => Some(OsString::from("  MainNet \t")),
                _ => None,
            },
            &fake_temp,
            None,
        );
        assert_eq!(mainnet_layout.network_override(), Some("mainnet"));
        assert_eq!(mainnet_layout.network_name_at(pre_genesis), "mainnet");
        assert_eq!(mainnet_layout.network_profile(), NetworkProfile::Mainnet);
        assert_eq!(
            mainnet_layout.node_dir_at(pre_genesis),
            tmp.layout.root.join("node-mainnet")
        );
        assert!(!mainnet_layout.auto_cutover_to_mainnet());

        // `CREDITS_NETWORK=devnet` and `CREDITS_NETWORK=testnet` are also honored cleanly:
        let devnet_layout = Layout::from_env_with(
            |key| match key {
                "CREDITS_HOME" => Some(tmp.layout.root.as_os_str().to_owned()),
                "CREDITS_NETWORK" => Some(OsString::from("devnet")),
                _ => None,
            },
            &fake_temp,
            None,
        );
        assert_eq!(devnet_layout.network_override(), Some("devnet"));
        assert_eq!(devnet_layout.network_name_at(at_genesis), "devnet");
        assert_eq!(devnet_layout.network_profile(), NetworkProfile::LocalDevnet);
        assert!(!devnet_layout.auto_cutover_to_mainnet());

        let testnet_layout = Layout::from_env_with(
            |key| match key {
                "CREDITS_HOME" => Some(tmp.layout.root.as_os_str().to_owned()),
                "CREDITS_NETWORK" => Some(OsString::from("TESTNET")),
                _ => None,
            },
            &fake_temp,
            None,
        );
        assert_eq!(testnet_layout.network_override(), Some("testnet"));
        assert_eq!(testnet_layout.network_name_at(at_genesis), "testnet");
        assert!(
            !testnet_layout.auto_cutover_to_mainnet(),
            "RC2-M1a: explicit CREDITS_NETWORK=testnet must disable automatic Mainnet cutover"
        );

        // Invalid `CREDITS_NETWORK=bogus` falls back safely without panicking:
        let bogus_layout = Layout::from_env_with(
            |key| match key {
                "CREDITS_HOME" => Some(tmp.layout.root.as_os_str().to_owned()),
                "CREDITS_NETWORK" => Some(OsString::from("bogus")),
                _ => None,
            },
            &fake_temp,
            None,
        );
        assert_eq!(bogus_layout.network_override(), None);
        assert_eq!(bogus_layout.network_name_at(pre_genesis), "testnet");
        assert_eq!(bogus_layout.network_name_at(at_genesis), "mainnet");

        // RC2-M1b: `set_network_name_at` ensures the newly persisted network's data directory even
        // when `CREDITS_NETWORK` overrides the active view:
        mainnet_layout
            .set_network_name_at("devnet", pre_genesis)
            .unwrap();
        assert!(tmp.layout.root.join("node-devnet").is_dir());
    }

    #[test]
    fn auto_attached_server_node_dir_invalidates_on_network_switch_and_cutover() {
        let tmp = TempLayout::new("auto-attach-network-scope");
        let pre_genesis = xcr_consensus::MAINNET_GENESIS_UNIX - 60;
        let at_genesis = xcr_consensus::MAINNET_GENESIS_UNIX;

        let mut layout = tmp.layout.clone();
        layout.set_network_name_at("auto", pre_genesis).unwrap();
        let attached_testnet = tmp.layout.root.join("server-testnet-peer");
        layout.node_dir_override = Some(NodeDirOverride::AutoAttached {
            path: attached_testnet.clone(),
            network: "testnet",
        });

        // On Testnet (pre-genesis), AutoAttached testnet dir is honored:
        assert_eq!(layout.node_dir_at(pre_genesis), attached_testnet);
        assert_eq!(layout.node_dir_for_network("testnet"), attached_testnet);
        // On Mainnet (either via cutover timestamp or explicit network switch), the stale
        // testnet AutoAttached dir MUST NOT be returned:
        assert_eq!(
            layout.node_dir_at(at_genesis),
            tmp.layout.root.join("node-mainnet")
        );
        assert_eq!(
            layout.node_dir_for_network("mainnet"),
            tmp.layout.root.join("node-mainnet")
        );

        layout.set_network_name_at("mainnet", pre_genesis).unwrap();
        assert_eq!(
            layout.node_dir_override(),
            None,
            "stale testnet auto-attach must not masquerade as a mainnet override"
        );
        assert_eq!(layout.node_dir(), tmp.layout.root.join("node-mainnet"));

        layout.clear_auto_attached_node_dir();
        assert_eq!(layout.node_dir_override, None);

        // Explicit CREDITS_NODE_DIR override remains honored across all networks and survives
        // `clear_auto_attached_node_dir` / `refresh_live_server_node_dir`:
        let explicit_dir = tmp.layout.root.join("custom-explicit");
        layout.node_dir_override = Some(NodeDirOverride::Explicit(explicit_dir.clone()));
        layout.clear_auto_attached_node_dir();
        layout.refresh_live_server_node_dir();
        assert_eq!(layout.node_dir_override(), Some(explicit_dir.as_path()));
        assert_eq!(layout.node_dir_for_network("mainnet"), explicit_dir);
        assert_eq!(layout.node_dir_for_network("testnet"), explicit_dir);
    }
}
