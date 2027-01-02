// SPDX-License-Identifier: AGPL-3.0-only
//! Multi-wallet discovery across `wallet.xcr`, `wallet.xcr.watch`, `*.watch`,
//! `wallets/*.wallet`, `wallets/*.wallet.watch`, and legacy `wallet.dat`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use xcr_consensus::NetworkProfile;
use xcr_console_sys::sanitize_terminal_text;
use xcr_sdk::watch_only::WatchOnlyDescriptor;

use crate::domain::address_book::address_book_path_for_wallet;

/// Classification of a wallet file discovered in the local Credits data directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalletKind {
    /// Full encrypted spending wallet (`wallet.xcr` or `wallets/<slug>.wallet`).
    Encrypted,
    /// Cold-treasury watch-only descriptor (`*.watch`) holding zero spending keys.
    WatchOnly,
    /// Legacy pre-v6 `wallet.dat` file detected in the data directory.
    LegacyDat,
}

impl WalletKind {
    /// Human-readable label for UI badges.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Encrypted => "Encrypted",
            Self::WatchOnly => "Watch-Only",
            Self::LegacyDat => "Legacy (.dat)",
        }
    }
}

/// Metadata summary for one discovered wallet on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredWallet {
    pub id: String,
    pub label: String,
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
/// - legacy `wallet.dat`
///
/// Never unlocks Argon2id keystores or reads secret material; returns entries sorted with the
/// active wallet first, then default wallets, then alphabetically by label.
pub fn discover_wallets(
    base_dir: &Path,
    network: NetworkProfile,
    active_path: Option<&Path>,
) -> Vec<DiscoveredWallet> {
    let mut seen_paths = BTreeSet::new();
    let mut out = Vec::new();

    // 1. Canonical root files: `wallet.xcr`, `wallet.xcr.watch`, legacy `wallet.dat`.
    let root_candidates = [
        (base_dir.join("wallet.xcr"), WalletKind::Encrypted, "default", "Primary Wallet"),
        (
            base_dir.join("wallet.xcr.watch"),
            WalletKind::WatchOnly,
            "default-watch",
            "Primary Watch-Only",
        ),
        (
            base_dir.join("wallet.dat"),
            WalletKind::LegacyDat,
            "legacy-dat",
            "Legacy wallet.dat",
        ),
    ];

    for (path, kind, id, label) in root_candidates {
        if is_regular_file(&path) && seen_paths.insert(canonical_key(&path)) {
            out.push(build_discovered(
                id.to_owned(),
                label.to_owned(),
                path,
                kind,
                network,
                active_path,
            ));
        }
    }

    // 2. Additional root `*.watch` descriptors (excluding already-scanned `wallet.xcr.watch`).
    if let Ok(entries) = fs::read_dir(base_dir) {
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
            let id = format!("watch-{}", slugify_wallet_name(stem));
            let label = humanize_slug(stem);
            out.push(build_discovered(
                id,
                label,
                path,
                WalletKind::WatchOnly,
                network,
                active_path,
            ));
        }
    }

    // 3. Multi-profile `wallets/*.wallet` and `wallets/*.wallet.watch`.
    let wallets_dir = base_dir.join("wallets");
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
            let id = match kind {
                WalletKind::Encrypted => slug.clone(),
                WalletKind::WatchOnly => format!("{slug}-watch"),
                WalletKind::LegacyDat => format!("{slug}-legacy"),
            };
            let label = humanize_slug(stem);
            out.push(build_discovered(
                id,
                label,
                path,
                kind,
                network,
                active_path,
            ));
        }
    }

    out.sort_by(|a, b| {
        b.is_active
            .cmp(&a.is_active)
            .then_with(|| (a.id != "default").cmp(&(b.id != "default")))
            .then_with(|| {
                a.label
                    .to_ascii_lowercase()
                    .cmp(&b.label.to_ascii_lowercase())
            })
            .then_with(|| a.path.cmp(&b.path))
    });

    out
}

fn build_discovered(
    id: String,
    label: String,
    path: PathBuf,
    kind: WalletKind,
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
        WalletKind::Encrypted | WalletKind::LegacyDat => (None, read_handle_sidecar_preview(&path)),
    };

    DiscoveredWallet {
        id,
        label,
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
