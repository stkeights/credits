// SPDX-License-Identifier: AGPL-3.0-only
//! Multi-location wallet discovery across `Credits Local` (`wallet.xcr`, `wallet.xcr.watch`,
//! `*.watch`, `wallets/*.wallet`, `wallets/*.wallet.watch`, `wallet.dat`), legacy Desktop
//! Roaming (`%APPDATA%/Credits`), Home (`~/.credits`), and local node/miner wallets
//! (`node-mainnet/node.wallet`, `node-testnet/node.wallet`, `node/node.wallet`,
//! `droplet-node-wallets/*.wallet`).

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use xcr_consensus::NetworkProfile;
use xcr_console_sys::sanitize_terminal_text;
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_primitives::Hash32;
use xcr_sdk::watch_only::WatchOnlyDescriptor;

use crate::domain::address_book::address_book_path_for_wallet;

/// Location label for the primary Credits data directory.
pub const LOCATION_CREDITS_LOCAL: &str = "Credits Local";
/// Location label for the legacy Credits Desktop roaming directory.
pub const LOCATION_DESKTOP_ROAMING: &str = "Credits Desktop (Roaming)";
/// Location label for `~/.credits`.
pub const LOCATION_HOME_DOT_CREDITS: &str = "Home (~/.credits)";
/// Location label for local node and miner seed wallets.
pub const LOCATION_NODE_MINER: &str = "Node / Miner Wallets";

const PLAIN_NODE_SEED_LEN: usize = 40;
const PLAIN_NODE_SEED_MAGIC: &[u8; 8] = b"XCRSEED1";
const MAX_PUBLIC_IDENTITY_BYTES: u64 = 4096;

/// Classification of a wallet file discovered on the local machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalletKind {
    /// Full encrypted spending wallet (`wallet.xcr` or `wallets/<slug>.wallet`).
    Encrypted,
    /// Cold-treasury watch-only descriptor (`*.watch`) holding zero spending keys.
    WatchOnly,
    /// Legacy pre-v6 `wallet.dat` file detected in the data directory or roaming folder.
    LegacyDat,
    /// Plaintext 40-byte `XCRSEED1` local node / miner / droplet wallet.
    NodeSeed,
}

impl WalletKind {
    /// Human-readable label for UI badges.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Encrypted => "Encrypted",
            Self::WatchOnly => "Watch-Only",
            Self::LegacyDat => "Legacy (.dat)",
            Self::NodeSeed => "Node Wallet",
        }
    }
}

/// Metadata summary for one discovered wallet on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredWallet {
    pub id: String,
    pub label: String,
    pub location_label: String,
    pub path: PathBuf,
    pub kind: WalletKind,
    pub address_preview: Option<String>,
    pub handle_preview: Option<String>,
    pub file_size_bytes: u64,
    pub modified_unix_secs: u64,
    pub is_active: bool,
    pub has_address_book: bool,
    pub network: NetworkProfile,
}

const WINDOWS_RESERVED_NAMES: [&str; 24] = [
    "con", "prn", "aux", "nul", "com0", "com1", "com2", "com3", "com4", "com5", "com6", "com7",
    "com8", "com9", "lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Returns the legacy Credits Desktop roaming configuration directory for the current OS:
/// - Windows: `%APPDATA%\Credits`
/// - macOS: `~/Library/Application Support/Credits`
/// - Linux / Unix: `$XDG_CONFIG_HOME/Credits` or `~/.config/Credits`
pub fn legacy_desktop_roaming_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|dir| PathBuf::from(dir).join("Credits"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|home| {
                PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("Credits")
            })
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(|cfg| PathBuf::from(cfg).join("Credits"))
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|home| PathBuf::from(home).join(".config").join("Credits"))
            })
    }
}

/// Returns the user's `~/.credits` directory (`%USERPROFILE%\.credits` on Windows,
/// `$HOME/.credits` on Unix/macOS).
pub fn home_dot_credits_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()))
            .map(|home| PathBuf::from(home).join(".credits"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|home| PathBuf::from(home).join(".credits"))
    }
}

/// Converts an arbitrary wallet label or `@handle.xcr` into a safe lowercase filesystem slug
/// (`[a-z0-9][a-z0-9_-]*`, capped at 24 characters, never a Windows reserved device name).
pub fn slugify_wallet_name(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let stripped = trimmed
        .strip_prefix('@')
        .unwrap_or(&trimmed)
        .strip_suffix(".xcr")
        .unwrap_or_else(|| trimmed.strip_prefix('@').unwrap_or(&trimmed));

    let mut out = String::with_capacity(stripped.len().min(24));
    let mut prev_sep = false;
    for ch in stripped.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_sep = false;
        } else if (ch == '-' || ch == '_' || ch == ' ' || ch == '.') && !out.is_empty() && !prev_sep
        {
            out.push(if ch == '_' { '_' } else { '-' });
            prev_sep = true;
        }
        if out.len() >= 24 {
            break;
        }
    }
    while out.ends_with(['-', '_']) {
        out.pop();
    }
    if out.is_empty() {
        return String::from("wallet");
    }
    if !out
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        out.insert(0, 'w');
    }
    if out.len() > 24 {
        out.truncate(24);
        while out.ends_with(['-', '_']) {
            out.pop();
        }
    }
    if WINDOWS_RESERVED_NAMES.contains(&out.as_str()) {
        return format!("{out}-wallet");
    }
    out
}

/// Computes the next non-colliding wallet path inside `base_dir` for `name` and `watch_only`.
///
/// `"default"` maps to `base_dir/wallet.xcr` (or `wallet.xcr.watch` when `watch_only` is true)
/// if unoccupied; named wallets map to `base_dir/wallets/<slug>.wallet` (or `.wallet.watch`).
/// Collisions are resolved by appending `-2`, `-3`, ... to the slug.
pub fn next_wallet_path(base_dir: &Path, name: &str, watch_only: bool) -> PathBuf {
    let slug = slugify_wallet_name(name);
    let wallets_dir = base_dir.join("wallets");

    if slug == "default" {
        let candidate = if watch_only {
            base_dir.join("wallet.xcr.watch")
        } else {
            base_dir.join("wallet.xcr")
        };
        let sibling = if watch_only {
            base_dir.join("wallet.xcr")
        } else {
            base_dir.join("wallet.xcr.watch")
        };
        if !candidate.exists() && !sibling.exists() {
            return candidate;
        }
    }

    let make_candidate = |s: &str| -> (PathBuf, PathBuf) {
        let spending = wallets_dir.join(format!("{s}.wallet"));
        let watch = wallets_dir.join(format!("{s}.wallet.watch"));
        if watch_only {
            (watch, spending)
        } else {
            (spending, watch)
        }
    };

    let (primary, sibling) = make_candidate(&slug);
    if !primary.exists() && !sibling.exists() {
        return primary;
    }

    for idx in 2u32..10_000 {
        let suffix = format!("-{idx}");
        let max_stem = 24usize.saturating_sub(suffix.len()).max(1);
        let prefix: String = slug.chars().take(max_stem).collect();
        let trimmed_prefix = prefix.trim_end_matches(['-', '_']);
        let base_stem = if trimmed_prefix.is_empty() {
            "w"
        } else {
            trimmed_prefix
        };
        let numbered = format!("{base_stem}{suffix}");
        let (cand, sib) = make_candidate(&numbered);
        if !cand.exists() && !sib.exists() {
            return cand;
        }
    }

    primary
}

/// Scans `base_dir` for all local Credits wallets:
/// - `wallet.xcr`
/// - `wallet.xcr.watch`
/// - `*.watch` in `base_dir`
/// - `wallets/*.wallet`
/// - `wallets/*.wallet.watch`
/// - legacy `wallet.dat` (reading sibling `public_identity.hex` for non-secret address preview)
///
/// Never unlocks Argon2id keystores or reads secret material; returns entries sorted cleanly.
pub fn discover_wallets(
    base_dir: &Path,
    network: NetworkProfile,
    active_path: Option<&Path>,
) -> Vec<DiscoveredWallet> {
    let mut seen_paths = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut out = Vec::new();

    scan_standard_wallet_dir(
        base_dir,
        LOCATION_CREDITS_LOCAL,
        true,
        network,
        active_path,
        &mut seen_paths,
        &mut seen_ids,
        &mut out,
    );

    sort_discovered_wallets(&mut out);
    out
}

/// Discovers wallets across all standard Credits locations on the local machine:
/// - `primary_dir` (`"Credits Local"`)
/// - Legacy Desktop Roaming directory (`"Credits Desktop (Roaming)"`), when distinct & existing
/// - Home `~/.credits` (`"Home (~/.credits)"`), when distinct & existing
/// - Local node & miner wallets inside `primary_dir` (`"Node / Miner Wallets"`):
///   `node-mainnet/node.wallet`, `node-testnet/node.wallet`, `node/node.wallet`, and
///   `droplet-node-wallets/*.wallet`.
pub fn discover_all_wallets_on_machine(
    primary_dir: &Path,
    network: NetworkProfile,
    active_path: Option<&Path>,
) -> Vec<DiscoveredWallet> {
    let roaming = legacy_desktop_roaming_dir();
    let home = home_dot_credits_dir();

    let mut extra: Vec<(&Path, &str)> = Vec::new();
    if let Some(ref dir) = roaming
        && dir.is_dir()
    {
        extra.push((dir.as_path(), LOCATION_DESKTOP_ROAMING));
    }
    if let Some(ref dir) = home
        && dir.is_dir()
    {
        extra.push((dir.as_path(), LOCATION_HOME_DOT_CREDITS));
    }

    discover_wallets_across_dirs(primary_dir, &extra, network, active_path)
}

/// Testable multi-directory wallet scanner across `primary_dir`, `extra_dirs`, and local
/// node/miner seed locations inside `primary_dir`.
///
/// Deduplicates by canonical path, never unlocks Argon2id keystores, immediately zeroizes any
/// read 40-byte `XCRSEED1` bytes after deriving the non-secret public address preview, and
/// sorts cleanly: active first, then `Primary Wallet` (`wallet.xcr`), then Desktop `wallet.dat`,
/// then named encrypted wallets, then watch-only, then `NodeSeed`.
pub fn discover_wallets_across_dirs(
    primary_dir: &Path,
    extra_dirs: &[(&Path, &str)],
    network: NetworkProfile,
    active_path: Option<&Path>,
) -> Vec<DiscoveredWallet> {
    let mut seen_dirs = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut out = Vec::new();

    if primary_dir.is_dir() {
        seen_dirs.insert(canonical_key(primary_dir));
        scan_standard_wallet_dir(
            primary_dir,
            LOCATION_CREDITS_LOCAL,
            true,
            network,
            active_path,
            &mut seen_paths,
            &mut seen_ids,
            &mut out,
        );
    }

    for &(extra_dir, location_label) in extra_dirs {
        if !extra_dir.is_dir() {
            continue;
        }
        if !seen_dirs.insert(canonical_key(extra_dir)) {
            continue;
        }
        scan_standard_wallet_dir(
            extra_dir,
            location_label,
            false,
            network,
            active_path,
            &mut seen_paths,
            &mut seen_ids,
            &mut out,
        );
    }

    if primary_dir.is_dir() {
        scan_node_and_miner_wallets(
            primary_dir,
            network,
            active_path,
            &mut seen_paths,
            &mut seen_ids,
            &mut out,
        );
    }

    sort_discovered_wallets(&mut out);
    out
}

#[allow(clippy::too_many_arguments)]
fn scan_standard_wallet_dir(
    dir: &Path,
    location_label: &str,
    is_primary_dir: bool,
    network: NetworkProfile,
    active_path: Option<&Path>,
    seen_paths: &mut BTreeSet<PathBuf>,
    seen_ids: &mut BTreeSet<String>,
    out: &mut Vec<DiscoveredWallet>,
) {
    let loc_prefix = if is_primary_dir {
        None
    } else {
        Some(slugify_wallet_name(location_label))
    };

    let make_id = |base: &str, ids: &mut BTreeSet<String>| -> String {
        let candidate = match &loc_prefix {
            Some(prefix) => format!("{prefix}-{base}"),
            None => base.to_owned(),
        };
        unique_id(candidate, ids)
    };

    // 1. Canonical root files: `wallet.xcr`, `wallet.xcr.watch`, legacy `wallet.dat`.
    let primary_label = if is_primary_dir {
        "Primary Wallet".to_owned()
    } else {
        format!("Primary Wallet ({location_label})")
    };
    let watch_label = if is_primary_dir {
        "Primary Watch-Only".to_owned()
    } else {
        format!("Primary Watch-Only ({location_label})")
    };
    let dat_label = if location_label == LOCATION_DESKTOP_ROAMING {
        "Desktop Wallet (wallet.dat)".to_owned()
    } else {
        "Legacy wallet.dat".to_owned()
    };

    let root_candidates = [
        (
            dir.join("wallet.xcr"),
            WalletKind::Encrypted,
            "default",
            primary_label,
        ),
        (
            dir.join("wallet.xcr.watch"),
            WalletKind::WatchOnly,
            "default-watch",
            watch_label,
        ),
        (
            dir.join("wallet.dat"),
            WalletKind::LegacyDat,
            "legacy-dat",
            dat_label,
        ),
    ];

    for (path, kind, id_stem, label) in root_candidates {
        if is_regular_file(&path) && seen_paths.insert(canonical_key(&path)) {
            let id = make_id(id_stem, seen_ids);
            out.push(build_discovered(
                id,
                label,
                location_label.to_owned(),
                path,
                kind,
                None,
                network,
                active_path,
            ));
        }
    }

    // 2. Additional root `*.watch` descriptors (excluding already-scanned `wallet.xcr.watch`).
    if let Ok(entries) = fs::read_dir(dir) {
        let mut extra_watches: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                is_regular_file(p)
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".watch") && n != "wallet.xcr.watch")
            })
            .collect();
        extra_watches.sort();
        for path in extra_watches {
            if !seen_paths.insert(canonical_key(&path)) {
                continue;
            }
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("watch");
            let stem = file_name
                .strip_suffix(".wallet.watch")
                .or_else(|| file_name.strip_suffix(".xcr.watch"))
                .or_else(|| file_name.strip_suffix(".watch"))
                .unwrap_or(file_name);
            let id = make_id(&format!("watch-{}", slugify_wallet_name(stem)), seen_ids);
            let label = humanize_slug(stem);
            out.push(build_discovered(
                id,
                label,
                location_label.to_owned(),
                path,
                WalletKind::WatchOnly,
                None,
                network,
                active_path,
            ));
        }
    }

    // 3. Multi-profile `wallets/*.wallet` and `wallets/*.wallet.watch`.
    let wallets_dir = dir.join("wallets");
    if let Ok(entries) = fs::read_dir(&wallets_dir) {
        let mut profile_files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| is_regular_file(p))
            .collect();
        profile_files.sort();
        for path in profile_files {
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let (kind, stem) = if let Some(stem) = file_name.strip_suffix(".wallet.watch") {
                (WalletKind::WatchOnly, stem)
            } else if let Some(stem) = file_name.strip_suffix(".wallet") {
                (WalletKind::Encrypted, stem)
            } else {
                continue;
            };
            if stem.is_empty() || !seen_paths.insert(canonical_key(&path)) {
                continue;
            }
            let slug = slugify_wallet_name(stem);
            let id_base = match kind {
                WalletKind::Encrypted => slug,
                WalletKind::WatchOnly => format!("{slug}-watch"),
                WalletKind::LegacyDat => format!("{slug}-legacy"),
                WalletKind::NodeSeed => format!("{slug}-node"),
            };
            let id = make_id(&id_base, seen_ids);
            let label = humanize_slug(stem);
            out.push(build_discovered(
                id,
                label,
                location_label.to_owned(),
                path,
                kind,
                None,
                network,
                active_path,
            ));
        }
    }
}

fn scan_node_and_miner_wallets(
    primary_dir: &Path,
    network: NetworkProfile,
    active_path: Option<&Path>,
    seen_paths: &mut BTreeSet<PathBuf>,
    seen_ids: &mut BTreeSet<String>,
    out: &mut Vec<DiscoveredWallet>,
) {
    let fixed_node_wallets = [
        (
            primary_dir.join("node-mainnet").join("node.wallet"),
            "node-mainnet",
            "Mainnet Node Wallet",
            NetworkProfile::Mainnet,
        ),
        (
            primary_dir.join("node-testnet").join("node.wallet"),
            "node-testnet",
            "Testnet Node Wallet",
            NetworkProfile::TestnetBeta,
        ),
        (
            primary_dir.join("node").join("node.wallet"),
            "node-local",
            "Local Node Wallet",
            network,
        ),
    ];

    for (path, id_base, label, effective_network) in fixed_node_wallets {
        if !is_regular_file(&path) || !seen_paths.insert(canonical_key(&path)) {
            continue;
        }
        let (kind, preview) = classify_node_wallet_file(&path, effective_network);
        let id = unique_id(id_base.to_owned(), seen_ids);
        out.push(build_discovered(
            id,
            label.to_owned(),
            LOCATION_NODE_MINER.to_owned(),
            path,
            kind,
            preview,
            effective_network,
            active_path,
        ));
    }

    let droplet_dir = primary_dir.join("droplet-node-wallets");
    if let Ok(entries) = fs::read_dir(&droplet_dir) {
        let mut droplet_files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                is_regular_file(p)
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".wallet"))
            })
            .collect();
        droplet_files.sort();

        for path in droplet_files {
            if !seen_paths.insert(canonical_key(&path)) {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = file_name.strip_suffix(".wallet") else {
                continue;
            };
            if stem.is_empty() {
                continue;
            }
            let (kind, preview) = classify_node_wallet_file(&path, network);
            let id = unique_id(format!("droplet-{}", slugify_wallet_name(stem)), seen_ids);
            let human = humanize_slug(stem);
            let label = if human.to_ascii_lowercase().starts_with("droplet") {
                human
            } else {
                format!("Droplet {human}")
            };
            out.push(build_discovered(
                id,
                label,
                LOCATION_NODE_MINER.to_owned(),
                path,
                kind,
                preview,
                network,
                active_path,
            ));
        }
    }
}

/// Classifies a node/miner wallet file without ever invoking Argon2id:
/// - A 40-byte `XCRSEED1` file is classified as [`WalletKind::NodeSeed`], its non-secret public
///   address preview is derived for `network`, and raw seed bytes are immediately zeroized.
/// - Any other wallet file (e.g. an encrypted keystore) is classified as [`WalletKind::Encrypted`]
///   with `None` address preview.
fn classify_node_wallet_file(path: &Path, network: NetworkProfile) -> (WalletKind, Option<String>) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (WalletKind::Encrypted, None);
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != PLAIN_NODE_SEED_LEN as u64
    {
        return (WalletKind::Encrypted, None);
    }

    let Ok(file) = fs::File::open(path) else {
        return (WalletKind::Encrypted, None);
    };
    let mut raw = Vec::with_capacity(PLAIN_NODE_SEED_LEN);
    if file
        .take((PLAIN_NODE_SEED_LEN + 1) as u64)
        .read_to_end(&mut raw)
        .is_err()
    {
        xcr_secrets::zeroize_vec(&mut raw);
        return (WalletKind::Encrypted, None);
    }
    if raw.len() != PLAIN_NODE_SEED_LEN || &raw[..8] != PLAIN_NODE_SEED_MAGIC {
        xcr_secrets::zeroize_vec(&mut raw);
        return (WalletKind::Encrypted, None);
    }

    let opened = xcr_sdk::keystore_v6::open_wallet_bytes(&raw, None);
    xcr_secrets::zeroize_vec(&mut raw);

    let Ok(master_seed) = opened else {
        return (WalletKind::Encrypted, None);
    };
    let net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), network);
    let addr = xcr_sdk::account_keypair(net_seed.as_bytes()).address();
    let full_addr = xcr_crypto::format_payable_address(&addr);
    (WalletKind::NodeSeed, Some(abbreviate_address(&full_addr)))
}

fn sort_discovered_wallets(wallets: &mut [DiscoveredWallet]) {
    wallets.sort_by(|a, b| {
        b.is_active
            .cmp(&a.is_active)
            .then_with(|| sort_tier(a).cmp(&sort_tier(b)))
            .then_with(|| {
                a.label
                    .to_ascii_lowercase()
                    .cmp(&b.label.to_ascii_lowercase())
            })
            .then_with(|| a.path.cmp(&b.path))
    });
}

fn sort_tier(w: &DiscoveredWallet) -> u8 {
    match w.kind {
        WalletKind::Encrypted if w.id == "default" => 0,
        WalletKind::LegacyDat => 1,
        WalletKind::Encrypted => 2,
        WalletKind::WatchOnly => 3,
        WalletKind::NodeSeed => 4,
    }
}

fn unique_id(base: String, seen_ids: &mut BTreeSet<String>) -> String {
    if seen_ids.insert(base.clone()) {
        return base;
    }
    for idx in 2u32..10_000 {
        let candidate = format!("{base}-{idx}");
        if seen_ids.insert(candidate.clone()) {
            return candidate;
        }
    }
    base
}

#[allow(clippy::too_many_arguments)]
fn build_discovered(
    id: String,
    label: String,
    location_label: String,
    path: PathBuf,
    kind: WalletKind,
    precomputed_address_preview: Option<String>,
    network: NetworkProfile,
    active_path: Option<&Path>,
) -> DiscoveredWallet {
    let meta = fs::symlink_metadata(&path).ok();
    let file_size_bytes = meta.as_ref().map_or(0, fs::Metadata::len);
    let modified_unix_secs = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());

    let is_active = active_path.is_some_and(|act| paths_equivalent(act, &path));
    let ab_path = address_book_path_for_wallet(&path);
    let has_address_book = is_regular_file(&ab_path);

    let (address_preview, handle_preview) = match kind {
        WalletKind::WatchOnly => inspect_watch_preview(&path),
        WalletKind::LegacyDat => (
            precomputed_address_preview
                .or_else(|| inspect_public_identity_preview(&path, network)),
            read_handle_sidecar_preview(&path),
        ),
        WalletKind::Encrypted => (
            precomputed_address_preview,
            read_handle_sidecar_preview(&path),
        ),
        WalletKind::NodeSeed => (precomputed_address_preview, None),
    };

    DiscoveredWallet {
        id,
        label,
        location_label,
        path,
        kind,
        address_preview,
        handle_preview,
        file_size_bytes,
        modified_unix_secs,
        is_active,
        has_address_book,
        network,
    }
}

/// Reads a sibling `public_identity.hex` file alongside `wallet.dat` (`mainnet=<66 hex>` /
/// `practice=<66 hex>`) to populate a non-secret address preview without unlocking the keystore.
fn inspect_public_identity_preview(wallet_path: &Path, network: NetworkProfile) -> Option<String> {
    let id_path = wallet_path.parent()?.join("public_identity.hex");
    if !is_regular_file(&id_path) {
        return None;
    }
    let file = fs::File::open(&id_path).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_PUBLIC_IDENTITY_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_PUBLIC_IDENTITY_BYTES {
        return None;
    }
    let text = String::from_utf8(raw).ok()?;
    let key_prefix = match network {
        NetworkProfile::Mainnet => "mainnet=",
        NetworkProfile::TestnetBeta | NetworkProfile::LocalDevnet => "practice=",
    };
    let hex_val = text
        .lines()
        .find_map(|line| line.trim().strip_prefix(key_prefix))?
        .trim();
    let pk = parse_pubkey_hex66(hex_val)?;
    let addr = pk.to_address();
    let full = xcr_crypto::format_payable_address(&addr);
    Some(abbreviate_address(&full))
}

fn parse_pubkey_hex66(hex_str: &str) -> Option<PublicKey> {
    let bytes = decode_hex_33(hex_str)?;
    let scheme = SignatureScheme::from_u8(bytes[0])?;
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[1..33]);
    Some(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    })
}

fn decode_hex_33(s: &str) -> Option<[u8; 33]> {
    let raw = s.as_bytes();
    if raw.len() != 66 {
        return None;
    }
    let mut out = [0u8; 33];
    let (pairs, rem) = raw.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    for (idx, chunk) in pairs.iter().enumerate() {
        let hi = decode_hex_nibble(chunk[0])?;
        let lo = decode_hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn inspect_watch_preview(watch_path: &Path) -> (Option<String>, Option<String>) {
    let Ok(desc) = WatchOnlyDescriptor::load_watch_file(watch_path) else {
        return (None, None);
    };
    let full_addr = xcr_crypto::format_payable_address(&desc.account_address);
    let preview = abbreviate_address(&full_addr);
    let handle = desc.handle_hint.and_then(|h| {
        xcr_sdk::normalize_xcr_handle(&h)
            .map(|n| xcr_sdk::format_xcr_handle(&n))
            .or_else(|| {
                let clean = sanitize_terminal_text(&h);
                (!clean.is_empty()).then_some(clean)
            })
    });
    (Some(preview), handle)
}

fn read_handle_sidecar_preview(wallet_path: &Path) -> Option<String> {
    for suffix in ["claimed_handle", "pending_handle"] {
        let mut os = wallet_path.as_os_str().to_owned();
        os.push(format!(".{suffix}"));
        let sidecar = PathBuf::from(os);
        if let Ok(raw) = xcr_secrets::read_owner_only_file_capped(&sidecar, 256)
            && let Ok(text) = String::from_utf8(raw)
            && let Some(norm) = xcr_sdk::normalize_xcr_handle(text.trim())
        {
            let formatted = xcr_sdk::format_xcr_handle(&norm);
            return Some(if suffix == "pending_handle" {
                format!("{formatted} (pending)")
            } else {
                formatted
            });
        }
    }
    None
}

fn abbreviate_address(addr: &str) -> String {
    if addr.len() <= 24 {
        return addr.to_owned();
    }
    let head: String = addr.chars().take(14).collect();
    let tail: String = addr
        .chars()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail}")
}

fn humanize_slug(stem: &str) -> String {
    let clean = sanitize_terminal_text(stem);
    if clean.is_empty() {
        return String::from("Wallet");
    }
    clean
        .split(['-', '_'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    let mut s = first.to_uppercase().to_string();
                    s.push_str(chars.as_str());
                    s
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn canonical_key(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn paths_equivalent(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "xcr_desktop_catalog_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn make_plain_node_seed(byte: u8) -> [u8; 40] {
        let mut raw = [0u8; 40];
        raw[..8].copy_from_slice(b"XCRSEED1");
        raw[8..].fill(byte);
        raw
    }

    fn pubkey_hex66(pk: &PublicKey) -> String {
        format!("{:02x}{}", pk.scheme as u8, pk.merkle_root)
    }

    #[test]
    fn discovers_all_supported_wallet_formats_and_marks_active() {
        let root = unique_temp_dir("all_formats");
        let wallets_dir = root.join("wallets");
        fs::create_dir_all(&wallets_dir).expect("create wallets dir");

        let default_enc = root.join("wallet.xcr");
        let default_watch = root.join("wallet.xcr.watch");
        let extra_watch = root.join("treasury.watch");
        let savings_enc = wallets_dir.join("savings.wallet");
        let cold_watch = wallets_dir.join("cold.wallet.watch");
        let legacy_dat = root.join("wallet.dat");

        for p in [
            &default_enc,
            &default_watch,
            &extra_watch,
            &savings_enc,
            &cold_watch,
            &legacy_dat,
        ] {
            fs::write(p, b"placeholder-wallet-bytes").expect("write fixture");
        }

        // Add an address book companion for `savings.wallet`.
        let savings_ab = address_book_path_for_wallet(&savings_enc);
        fs::write(&savings_ab, b"sealed-contacts").expect("write contacts fixture");

        let discovered = discover_wallets(&root, NetworkProfile::Mainnet, Some(&savings_enc));
        assert_eq!(discovered.len(), 6, "discovered: {discovered:?}");

        // Active wallet must sort first.
        assert_eq!(discovered[0].path, savings_enc);
        assert!(discovered[0].is_active);
        assert_eq!(discovered[0].kind, WalletKind::Encrypted);
        assert_eq!(discovered[0].location_label, LOCATION_CREDITS_LOCAL);
        assert!(discovered[0].has_address_book);

        let by_path = |p: &Path| {
            discovered
                .iter()
                .find(|w| w.path == p)
                .expect("expected discovered wallet")
        };

        assert_eq!(by_path(&default_enc).kind, WalletKind::Encrypted);
        assert_eq!(by_path(&default_watch).kind, WalletKind::WatchOnly);
        assert_eq!(by_path(&extra_watch).kind, WalletKind::WatchOnly);
        assert_eq!(by_path(&cold_watch).kind, WalletKind::WatchOnly);
        assert_eq!(by_path(&legacy_dat).kind, WalletKind::LegacyDat);
        assert!(!by_path(&default_enc).has_address_book);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discovers_wallets_across_dirs_including_roaming_identity_and_node_seeds() {
        let primary = unique_temp_dir("multi_primary");
        let roaming = unique_temp_dir("multi_roaming");
        let home_dir = unique_temp_dir("multi_home");

        fs::create_dir_all(primary.join("wallets")).expect("primary wallets");
        fs::create_dir_all(primary.join("node-mainnet")).expect("node-mainnet");
        fs::create_dir_all(primary.join("node-testnet")).expect("node-testnet");
        fs::create_dir_all(primary.join("droplet-node-wallets")).expect("droplet dir");

        let primary_wallet = primary.join("wallet.xcr");
        let named_wallet = primary.join("wallets").join("vault-savings.wallet");
        let watch_wallet = primary.join("cold.watch");
        fs::write(&primary_wallet, b"XCRENC06-placeholder-primary").expect("write primary");
        fs::write(&named_wallet, b"XCRENC06-placeholder-savings").expect("write named");
        fs::write(&watch_wallet, b"XCRWCH01-placeholder").expect("write watch");

        // Legacy Roaming wallet.dat + sibling public_identity.hex
        let roaming_dat = roaming.join("wallet.dat");
        fs::write(&roaming_dat, b"XCRENC04-legacy-roaming").expect("write roaming dat");
        let main_pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([0xAB; 32]),
        };
        let prac_pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([0xCD; 32]),
        };
        let id_hex = format!(
            "practice={}\nmainnet={}\n",
            pubkey_hex66(&prac_pk),
            pubkey_hex66(&main_pk)
        );
        fs::write(roaming.join("public_identity.hex"), id_hex).expect("write public_identity");

        // Home (~/.credits) wallet
        let home_wallet = home_dir.join("wallet.xcr");
        fs::write(&home_wallet, b"XCRENC06-home-wallet").expect("write home wallet");

        // Local node & droplet XCRSEED1 wallets
        let node_main = primary.join("node-mainnet").join("node.wallet");
        let node_test = primary.join("node-testnet").join("node.wallet");
        let droplet_1 = primary.join("droplet-node-wallets").join("nyc3-node-1.wallet");
        fs::write(&node_main, make_plain_node_seed(0x11)).expect("write node-mainnet");
        fs::write(&node_test, make_plain_node_seed(0x22)).expect("write node-testnet");
        fs::write(&droplet_1, make_plain_node_seed(0x33)).expect("write droplet");

        // Pass `primary` again inside `extra_dirs` and duplicate `roaming` to verify deduplication.
        let extra = [
            (roaming.as_path(), LOCATION_DESKTOP_ROAMING),
            (roaming.as_path(), LOCATION_DESKTOP_ROAMING),
            (primary.as_path(), LOCATION_CREDITS_LOCAL),
            (home_dir.as_path(), LOCATION_HOME_DOT_CREDITS),
        ];

        let discovered = discover_wallets_across_dirs(
            &primary,
            &extra,
            NetworkProfile::Mainnet,
            Some(&primary_wallet),
        );

        assert_eq!(discovered.len(), 8, "discovered: {discovered:?}");

        // Unique IDs across every discovered wallet.
        let ids: BTreeSet<&str> = discovered.iter().map(|w| w.id.as_str()).collect();
        assert_eq!(ids.len(), discovered.len(), "IDs must be unique: {ids:?}");

        // Ordering: active primary -> Desktop wallet.dat -> named encrypted -> watch-only -> NodeSeed
        assert_eq!(discovered[0].path, primary_wallet);
        assert!(discovered[0].is_active);
        assert_eq!(discovered[1].path, roaming_dat);
        assert_eq!(discovered[1].kind, WalletKind::LegacyDat);
        assert_eq!(discovered[1].location_label, LOCATION_DESKTOP_ROAMING);
        let expected_roaming_preview =
            abbreviate_address(&xcr_crypto::format_payable_address(&main_pk.to_address()));
        assert_eq!(
            discovered[1].address_preview.as_deref(),
            Some(expected_roaming_preview.as_str())
        );

        // Next come named/extra encrypted wallets (`home_wallet`, `named_wallet`), then watch-only, then NodeSeed.
        let first_watch_idx = discovered
            .iter()
            .position(|w| w.kind == WalletKind::WatchOnly)
            .expect("watch wallet present");
        let first_node_idx = discovered
            .iter()
            .position(|w| w.kind == WalletKind::NodeSeed)
            .expect("node wallet present");
        assert!(first_watch_idx > 1);
        assert!(first_node_idx > first_watch_idx);

        // Verify NodeSeed classification and derived non-secret address previews.
        for (path, seed_byte, expected_net) in [
            (&node_main, 0x11u8, NetworkProfile::Mainnet),
            (&node_test, 0x22u8, NetworkProfile::TestnetBeta),
            (&droplet_1, 0x33u8, NetworkProfile::Mainnet),
        ] {
            let entry = discovered
                .iter()
                .find(|w| w.path == *path)
                .expect("expected node seed wallet");
            assert_eq!(entry.kind, WalletKind::NodeSeed);
            assert_eq!(entry.kind.label(), "Node Wallet");
            assert_eq!(entry.location_label, LOCATION_NODE_MINER);
            let master = [seed_byte; 32];
            let net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(&master, expected_net);
            let expected_addr = xcr_sdk::account_keypair(net_seed.as_bytes()).address();
            let expected_preview =
                abbreviate_address(&xcr_crypto::format_payable_address(&expected_addr));
            assert_eq!(
                entry.address_preview.as_deref(),
                Some(expected_preview.as_str())
            );
        }

        let _ = fs::remove_dir_all(&primary);
        let _ = fs::remove_dir_all(&roaming);
        let _ = fs::remove_dir_all(&home_dir);
    }

    #[test]
    fn slugify_and_next_wallet_path_avoid_collisions_and_reserved_names() {
        assert_eq!(slugify_wallet_name(" @Alice.xcr "), "alice");
        assert_eq!(slugify_wallet_name("My Savings #1!"), "my-savings-1");
        assert_eq!(slugify_wallet_name("CON"), "con-wallet");
        assert_eq!(slugify_wallet_name("   "), "wallet");

        let root = unique_temp_dir("next_path");
        fs::create_dir_all(root.join("wallets")).expect("create wallets dir");

        let first = next_wallet_path(&root, "Savings", false);
        assert_eq!(first, root.join("wallets").join("savings.wallet"));
        fs::write(&first, b"v1").expect("write first");

        let second = next_wallet_path(&root, "Savings", false);
        assert_eq!(second, root.join("wallets").join("savings-2.wallet"));

        let watch_first = next_wallet_path(&root, "Cold Vault", true);
        assert_eq!(
            watch_first,
            root.join("wallets").join("cold-vault.wallet.watch")
        );

        let _ = fs::remove_dir_all(&root);
    }
}
