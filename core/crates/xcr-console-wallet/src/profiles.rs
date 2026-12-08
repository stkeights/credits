//! Multi-profile wallet path resolution, profile switching, and `<wallet>.pending_handle` /
//! `<wallet>.claimed_handle` sidecar lifecycle.

use std::fs;
use std::path::{Path, PathBuf};

use xcr_console_node::Layout;

/// Built-in backward-compatible profile name backed by `layout.wallet_file()` (`wallet.xcr`).
pub const DEFAULT_PROFILE: &str = "default";

const ACTIVE_PROFILE_FILE: &str = "active_profile.txt";
const WALLETS_DIR: &str = "wallets";

/// Returns the active wallet profile name (`"default"` unless `active_profile.txt` names a valid
/// non-default profile slug).
pub fn active_profile_name(layout: &Layout) -> String {
    let active_file = layout.root.join(ACTIVE_PROFILE_FILE);
    let Ok(raw) = fs::read_to_string(active_file) else {
        return DEFAULT_PROFILE.to_owned();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(DEFAULT_PROFILE) {
        return DEFAULT_PROFILE.to_owned();
    }
    match normalize_profile_slug(trimmed) {
        Ok(slug) if slug != DEFAULT_PROFILE => slug,
        _ => DEFAULT_PROFILE.to_owned(),
    }
}

/// Resolves the active wallet file path on disk:
/// `layout.root.join("wallets/<slug>.wallet")` when an active non-default profile is set,
/// otherwise `layout.wallet_file()` (`wallet.xcr`) for 100% backward compatibility.
pub fn active_wallet_path(layout: &Layout) -> PathBuf {
    let profile = active_profile_name(layout);
    profile_wallet_path(layout, &profile)
}

/// Returns the wallet file path for a normalized profile slug.
pub(crate) fn profile_wallet_path(layout: &Layout, slug: &str) -> PathBuf {
    if slug == DEFAULT_PROFILE {
        layout.root.join("wallet.xcr")
    } else {
        layout
            .root
            .join(WALLETS_DIR)
            .join(format!("{slug}.wallet"))
    }
}

/// Returns `true` when the currently active profile already has a spending `.wallet` or
/// watch-only `.watch` file on disk.
pub fn has_active_wallet(layout: &Layout) -> bool {
    let path = active_wallet_path(layout);
    fs::symlink_metadata(&path).is_ok()
        || fs::symlink_metadata(crate::watch_only::watch_sidecar_path(&path)).is_ok()
}

/// Returns `true` if ANY wallet file (`wallet.xcr`, `wallet.xcr.watch`, `wallets/*.wallet`, or
/// `wallets/*.wallet.watch`) already exists under `layout`.
pub(crate) fn any_wallet_exists(layout: &Layout) -> bool {
    !list_wallet_profiles(layout).is_empty()
}

/// Lists all wallet profiles present under `layout` (`"default"` if `wallet.xcr` or
/// `wallet.xcr.watch` exists, plus sorted `<slug>` names from `wallets/<slug>.wallet` and
/// `wallets/<slug>.wallet.watch`).
pub fn list_wallet_profiles(layout: &Layout) -> Vec<String> {
    let mut profiles = Vec::new();
    let default_path = layout.root.join("wallet.xcr");
    if fs::symlink_metadata(&default_path).is_ok()
        || fs::symlink_metadata(crate::watch_only::watch_sidecar_path(&default_path)).is_ok()
    {
        profiles.push(DEFAULT_PROFILE.to_owned());
    }
    let wallets_dir = layout.root.join(WALLETS_DIR);
    if let Ok(entries) = fs::read_dir(wallets_dir) {
        let mut named = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Some(stem) = name_str
                .strip_suffix(".wallet")
                .or_else(|| name_str.strip_suffix(".wallet.watch"))
            else {
                continue;
            };
            if let Ok(slug) = normalize_profile_slug(stem)
                && slug != DEFAULT_PROFILE
            {
                named.push(slug);
            }
        }
        named.sort();
        named.dedup();
        profiles.extend(named);
    }
    profiles
}

/// Switches the active profile in `layout.root.join("active_profile.txt")` to `name` (accepting
/// `"default"`, a profile slug, or `@handle.xcr`, including `.wallet.watch` profiles), returning
/// the normalized active profile slug.
pub fn switch_wallet_profile(layout: &Layout, name: &str) -> Result<String, String> {
    let cleaned = name
        .trim()
        .strip_suffix("[watch-only]")
        .or_else(|| name.trim().strip_suffix("(watch-only)"))
        .unwrap_or(name)
        .trim();
    let slug = normalize_profile_slug(cleaned)?;
    let target_path = profile_wallet_path(layout, &slug);
    if fs::symlink_metadata(&target_path).is_err()
        && fs::symlink_metadata(crate::watch_only::watch_sidecar_path(&target_path)).is_err()
    {
        return Err(format!(
            "Profile '{slug}' does not have a wallet yet. Create it first."
        ));
    }
    write_active_profile(layout, &slug)?;
    Ok(slug)
}

pub(crate) fn write_active_profile(layout: &Layout, slug: &str) -> Result<(), String> {
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let active_file = layout.root.join(ACTIVE_PROFILE_FILE);
    xcr_sdk::owner_only::write_owner_only_file(&active_file, format!("{slug}\n").as_bytes())
        .map_err(|e| e.to_string())
}

/// Normalizes a profile identifier (`"default"`, `"@sam.xcr"`, `"sam.xcr"`, or `"sam"`) into a
/// safe filesystem slug with zero path-traversal characters.
pub(crate) fn normalize_profile_slug(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Profile name cannot be empty.".to_owned());
    }
    if trimmed.eq_ignore_ascii_case(DEFAULT_PROFILE) {
        return Ok(DEFAULT_PROFILE.to_owned());
    }
    if let Some(norm) = xcr_sdk::normalize_xcr_handle(trimmed) {
        return Ok(norm);
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.len() <= 32
        && lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && lower
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        Ok(lower)
    } else {
        Err(
            "Invalid profile or @handle.xcr name. Use lowercase letters, digits, hyphens, or underscores."
                .to_owned(),
        )
    }
}

pub(crate) fn pending_handle_path(wallet_path: &Path) -> PathBuf {
    dot_sidecar(wallet_path, "pending_handle")
}

pub(crate) fn claimed_handle_path(wallet_path: &Path) -> PathBuf {
    dot_sidecar(wallet_path, "claimed_handle")
}

fn dot_sidecar(wallet_path: &Path, suffix: &str) -> PathBuf {
    let mut os = wallet_path.as_os_str().to_owned();
    os.push(format!(".{suffix}"));
    PathBuf::from(os)
}

pub(crate) fn read_claimed_handle_norm(wallet_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(claimed_handle_path(wallet_path)).ok()?;
    xcr_sdk::normalize_xcr_handle(raw.trim())
}

pub(crate) fn read_pending_handle_norm(wallet_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(pending_handle_path(wallet_path)).ok()?;
    xcr_sdk::normalize_xcr_handle(raw.trim())
}

/// Reads the owned (`@handle.xcr`) or pending (`@handle.xcr (pending auto-claim)`) handle badge
/// for the currently active wallet profile without unlocking Argon2id (including watch-only profiles).
pub fn active_handle_badge(layout: &Layout) -> Option<String> {
    let path = active_wallet_path(layout);
    read_wallet_handle_display(&path).or_else(|| {
        crate::watch_only::is_wallet_path_watch_only(&path)
            .then(|| {
                crate::watch_only::load_watch_descriptor(&path)
                    .ok()
                    .and_then(|d| d.display_handle())
            })
            .flatten()
    })
}

/// Reads the display string for any owned (`@handle.xcr`) or pending
/// (`@handle.xcr (pending auto-claim)`) handle attached to `wallet_path`.
pub(crate) fn read_wallet_handle_display(wallet_path: &Path) -> Option<String> {
    if let Some(claimed) = read_claimed_handle_norm(wallet_path) {
        return Some(xcr_sdk::format_xcr_handle(&claimed));
    }
    if let Some(pending) = read_pending_handle_norm(wallet_path) {
        return Some(format!(
            "{} (pending auto-claim)",
            xcr_sdk::format_xcr_handle(&pending)
        ));
    }
    None
}

pub(crate) fn save_pending_handle(wallet_path: &Path, norm: &str) -> Result<(), String> {
    let _ = fs::remove_file(claimed_handle_path(wallet_path));
    xcr_sdk::owner_only::write_owner_only_file(
        &pending_handle_path(wallet_path),
        format!("{norm}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())
}

pub(crate) fn promote_pending_handle(wallet_path: &Path, norm: &str) -> Result<(), String> {
    xcr_sdk::owner_only::write_owner_only_file(
        &claimed_handle_path(wallet_path),
        format!("{norm}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    let _ = fs::remove_file(pending_handle_path(wallet_path));
    Ok(())
}
