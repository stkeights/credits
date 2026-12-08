//! Where the wallet and the node keep their files (`CREDITS_HOME`, `CREDITS_NODE_DIR`,
//! and automatic `/root/testnet-peer` detection on cloud seed servers).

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
        self.root.join("wallet.xcr")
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

    /// Creates the root directory and the node data directory with owner-only permissions
    /// (refusing symbolic links via `xcr_secrets::ensure_owner_only_dir`).
    pub fn ensure_dirs(&self) -> io::Result<()> {
        xcr_secrets::ensure_owner_only_dir(&self.root)?;
        xcr_secrets::ensure_owner_only_dir(&self.node_dir())?;
        Ok(())
    }

    /// `testnet`, `mainnet`, or `devnet`. A missing or unrecognised file means testnet.
    pub fn network_name(&self) -> String {
        match fs::read_to_string(self.network_file()) {
            Ok(text) => match text.trim() {
                "mainnet" => "mainnet".to_owned(),
                "devnet" => "devnet".to_owned(),
                _ => "testnet".to_owned(),
            },
            Err(_) => "testnet".to_owned(),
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
        for candidate in [
            "/root/testnet-peer",
            "/root/mainnet-peer",
            "/var/lib/credits/node",
        ] {
            let path = Path::new(candidate);
            if bound_port_file(path).exists() {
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
}
