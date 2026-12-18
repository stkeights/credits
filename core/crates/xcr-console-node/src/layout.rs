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
    /// Respects `CREDITS_NODE_DIR` when pointing at an external/systemd node data folder,
    /// and auto-attaches to `/root/testnet-peer` on seed droplets when no local node dir exists.
    pub fn from_env() -> Self {
        let root = match env_nonempty("CREDITS_HOME") {
            Some(home) => PathBuf::from(home),
            None => default_root(),
        };
        let node_dir_override = if let Some(explicit) = env_nonempty("CREDITS_NODE_DIR") {
            Some(PathBuf::from(explicit))
        } else {
            detect_server_node_dir(&root)
        };
        Self {
            root,
            node_dir_override,
        }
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

    pub fn node_dir(&self) -> PathBuf {
        self.node_dir_override
            .clone()
            .unwrap_or_else(|| self.root.join("node"))
    }

    pub fn pid_file(&self) -> PathBuf {
        self.root.join("node.pid")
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

    /// Default network name at `now_unix`: `"testnet"` before `2027-01-01T00:00:00Z`
    /// (`1_798_761_600`), flipping automatically to `"mainnet"` on and after Mainnet genesis so
    /// existing installs transition with zero manual release required.
    pub fn default_network_name_at(now_unix: u64) -> &'static str {
        let genesis = xcr_consensus::MAINNET_GENESIS_UNIX.max(1_798_761_600);
        if now_unix >= genesis {
            "mainnet"
        } else {
            "testnet"
        }
    }

    fn current_unix_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// `testnet`, `mainnet`, or `devnet`. A missing or unrecognised file defaults to `testnet`
    /// before `2027-01-01T00:00:00Z` and automatically flips to `mainnet` at Mainnet genesis.
    pub fn network_name(&self) -> String {
        match fs::read_to_string(self.network_file()) {
            Ok(text) => match text.trim() {
                "mainnet" => "mainnet".to_owned(),
                "devnet" => "devnet".to_owned(),
                "testnet" => "testnet".to_owned(),
                _ => Self::default_network_name_at(Self::current_unix_secs()).to_owned(),
            },
            Err(_) => Self::default_network_name_at(Self::current_unix_secs()).to_owned(),
        }
    }

    pub fn network_profile(&self) -> NetworkProfile {
        match self.network_name().as_str() {
            "mainnet" => NetworkProfile::Mainnet,
            "devnet" => NetworkProfile::LocalDevnet,
            _ => NetworkProfile::TestnetBeta,
        }
    }

    /// Writes `testnet`, `mainnet`, or `devnet` with owner-only permissions. Does not start or stop a node.
    pub fn set_network_name(&self, name: &str) -> Result<(), String> {
        let name = name.trim();
        if !matches!(name, "testnet" | "mainnet" | "devnet") {
            return Err("Network must be testnet, mainnet, or devnet.".to_owned());
        }
        self.ensure_dirs().map_err(|e| e.to_string())?;
        xcr_secrets::write_owner_only_file(&self.network_file(), format!("{name}\n").as_bytes())
            .map_err(|e| e.to_string())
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

fn env_nonempty(key: &str) -> Option<std::ffi::OsString> {
    let value = std::env::var_os(key)?;
    if value.is_empty() { None } else { Some(value) }
}

fn detect_server_node_dir(root: &Path) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        if env_nonempty("CREDITS_HOME").is_some() {
            return None;
        }
        let default_node = root.join("node");
        if bound_port_file(&default_node).exists() {
            return None;
        }
        let active_net = match fs::read_to_string(root.join("network.txt")) {
            Ok(text) => match text.trim() {
                "mainnet" => "mainnet",
                "devnet" => "devnet",
                _ => "testnet",
            },
            Err(_) => "testnet",
        };
        let candidates: &[&str] = match active_net {
            "mainnet" => &["/root/mainnet-peer", "/var/lib/credits/node"],
            "testnet" => &["/root/testnet-peer", "/var/lib/credits/node"],
            _ => &[],
        };
        for candidate in candidates {
            let path = Path::new(candidate);
            if bound_port_file(path).exists()
                && crate::lifecycle::probe_live_rpc_in_dir(path).is_some()
            {
                return Some(path.to_path_buf());
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = root;
        None
    }
}

fn default_root() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = env_nonempty("LOCALAPPDATA") {
            return PathBuf::from(local).join("Credits");
        }
        if let Some(profile) = env_nonempty("USERPROFILE") {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("Credits");
        }
        PathBuf::from(r"C:\Users\Default\AppData\Local\Credits")
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = env_nonempty("XDG_DATA_HOME") {
            return PathBuf::from(xdg).join("credits");
        }
        if let Some(home) = env_nonempty("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("credits");
        }
        let user = env_nonempty("USER")
            .or_else(|| env_nonempty("LOGNAME"))
            .and_then(|u| u.into_string().ok())
            .filter(|u| {
                u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
            .unwrap_or_else(|| "local".to_owned());
        std::env::temp_dir().join(format!("credits-{user}"))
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
        assert!(layout.pid_file().starts_with(&layout.root));
        assert!(layout.wallet_file().ends_with("wallet.xcr"));
        assert!(layout.node_dir().ends_with("node"));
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
}
