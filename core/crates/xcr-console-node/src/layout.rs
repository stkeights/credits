// SPDX-License-Identifier: Apache-2.0
//! Where the wallet and the node keep their files (`CREDITS_HOME`, `CREDITS_NODE_DIR`,
//! and automatic `/root/testnet-peer` / `/root/mainnet-peer` detection on cloud seed servers).

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use xcr_consensus::NetworkProfile;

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
    /// foreign-owned `/tmp/credits-<user>`) when neither `CREDITS_HOME`, `XDG_DATA_HOME`, nor
    /// `HOME` is set.
    pub fn try_from_env() -> io::Result<Self> {
        let root = match env_nonempty("CREDITS_HOME") {
            Some(home) => PathBuf::from(home),
            None => try_default_root()?,
        };
        let node_dir_override = env_nonempty("CREDITS_NODE_DIR").map(PathBuf::from);
        Ok(Self {
            root,
            node_dir_override,
        })
    }

    /// Non-blocking environment layout (`CREDITS_HOME`, `CREDITS_NODE_DIR`).
    ///
    /// Panics fail-closed if no home directory is configured and the shared-temp fallback cannot
    /// be created/verified as owner-only (`Audit P2.6`); use [`Self::try_from_env`] to handle
    /// that error explicitly.
    pub fn from_env() -> Self {
        Self::try_from_env().unwrap_or_else(|err| {
            panic!("refusing insecure CREDITS_HOME fallback ({err}); set CREDITS_HOME or HOME")
        })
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

    /// Writes `testnet`, `mainnet`, or `devnet` with owner-only permissions and ensures the
    /// newly selected network's node data directory exists. Does not start or stop a node.
    pub fn set_network_name(&self, name: &str) -> Result<(), String> {
        let name = name.trim();
        if !matches!(name, "testnet" | "mainnet" | "devnet") {
            return Err("Network must be testnet, mainnet, or devnet.".to_owned());
        }
        xcr_secrets::ensure_owner_only_dir(&self.root).map_err(|e| e.to_string())?;
        xcr_secrets::ensure_owner_only_dir(&self.wallets_dir()).map_err(|e| e.to_string())?;
        xcr_secrets::write_owner_only_file(&self.network_file(), format!("{name}\n").as_bytes())
            .map_err(|e| e.to_string())?;
        xcr_secrets::ensure_owner_only_dir(&self.node_dir()).map_err(|e| e.to_string())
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
            "testnet" => "testnet",
            _ => Layout::default_network_name_at(now_unix),
        },
        Err(_) => Layout::default_network_name_at(now_unix),
    }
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
fn detect_server_node_dir_with(
    root: &Path,
    now_unix: u64,
    credits_home_set: bool,
    mut probe_live: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    if credits_home_set {
        return None;
    }
    let active_net = resolve_active_network_in_root(root, now_unix);
    let local_layout = Layout::from_root(root);
    let local_node = local_layout.node_dir_for_network(active_net);
    if bound_port_file(&local_node).exists() {
        return None;
    }
    for candidate in server_node_dir_candidates_for_network(active_net) {
        let path = Path::new(candidate);
        if bound_port_file(path).exists() && probe_live(path) {
            return Some(path.to_path_buf());
        }
    }
    None
}

/// Validates and creates (or verifies owner-only) a shared-temp fallback directory
/// `<temp_root>/credits-<user>`, refusing pre-created symlinks or foreign-owned directories.
#[cfg(any(not(windows), test))]
fn validated_temp_fallback_dir(temp_root: &Path, user: &str) -> io::Result<PathBuf> {
    let dir = temp_root.join(format!("credits-{user}"));
    xcr_secrets::create_owner_only_dir(&dir)?;
    Ok(dir)
}

fn try_default_root() -> io::Result<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(local) = env_nonempty("LOCALAPPDATA") {
            return Ok(PathBuf::from(local).join("Credits"));
        }
        if let Some(profile) = env_nonempty("USERPROFILE") {
            return Ok(PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("Credits"));
        }
        Ok(PathBuf::from(r"C:\Users\Default\AppData\Local\Credits"))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env_nonempty("XDG_DATA_HOME") {
            return Ok(PathBuf::from(xdg).join("credits"));
        }
        if let Some(home) = env_nonempty("HOME") {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("credits"));
        }
        let user = env_nonempty("USER")
            .or_else(|| env_nonempty("LOGNAME"))
            .and_then(|u| u.into_string().ok())
            .filter(|u| {
                !u.is_empty()
                    && u.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
            .unwrap_or_else(|| "local".to_owned());
        validated_temp_fallback_dir(&std::env::temp_dir(), &user)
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
        layout.ensure_dirs().unwrap();
        assert_eq!(layout.network_name(), "testnet");
        assert_eq!(layout.network_profile(), NetworkProfile::TestnetBeta);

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

        layout.set_network_name("testnet").unwrap();
        assert_eq!(layout.network_name(), "testnet");

        fs::write(layout.network_file(), "nope\n").unwrap();
        assert_eq!(layout.network_name(), "testnet");
        assert!(layout.set_network_name("sidechain").is_err());
        assert_eq!(layout.network_name(), "testnet");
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
