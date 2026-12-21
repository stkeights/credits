// SPDX-License-Identifier: Apache-2.0
//! Multi-profile wallet path resolution, profile switching, and `<wallet>.pending_handle` /
//! `<wallet>.claimed_handle` sidecar lifecycle.

use std::fs;
use std::path::{Path, PathBuf};

use xcr_console_node::Layout;
use xcr_crypto::SignatureScheme;
use xcr_sdk::{RotatedAccountBinding, SlotRole};

use crate::session_service::WalletSessionService;

/// Built-in backward-compatible profile name backed by `layout.wallet_file()` (`wallet.xcr`).
pub const DEFAULT_PROFILE: &str = "default";

const ACTIVE_PROFILE_FILE: &str = "active_profile.txt";
const WALLETS_DIR: &str = "wallets";

fn read_owner_only_utf8(path: &Path) -> Option<String> {
    let raw = xcr_secrets::read_owner_only_file(path).ok()?;
    String::from_utf8(raw).ok()
}

/// Returns the active wallet profile name (`"default"` unless `active_profile.txt` names a valid
/// non-default profile slug).
pub fn active_profile_name(layout: &Layout) -> String {
    let active_file = layout.root.join(ACTIVE_PROFILE_FILE);
    let Some(raw) = read_owner_only_utf8(&active_file) else {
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

/// Returns the owner-only per-profile state directory (`layout.wallets_dir()/state/<slug>`)
/// used to isolate profile-scoped atomic-swap secrets/expectations and offline allowance books
/// so separate profiles under the same `Layout` never share or collide in `layout.root` (`S6 #10`).
pub(crate) fn active_profile_state_dir(layout: &Layout) -> Result<PathBuf, String> {
    let slug = active_profile_name(layout);
    let wallets_dir = layout.wallets_dir();
    let state_root = wallets_dir.join("state");
    let profile_dir = state_root.join(slug);
    xcr_secrets::ensure_owner_only_dir(&layout.root).map_err(|e| e.to_string())?;
    xcr_secrets::ensure_owner_only_dir(&wallets_dir).map_err(|e| e.to_string())?;
    xcr_secrets::ensure_owner_only_dir(&state_root).map_err(|e| e.to_string())?;
    xcr_secrets::ensure_owner_only_dir(&profile_dir).map_err(|e| e.to_string())?;
    Ok(profile_dir)
}

/// Returns the wallet file path for a normalized profile slug.
pub(crate) fn profile_wallet_path(layout: &Layout, slug: &str) -> PathBuf {
    if slug == DEFAULT_PROFILE {
        layout.root.join("wallet.xcr")
    } else {
        layout.root.join(WALLETS_DIR).join(format!("{slug}.wallet"))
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
    xcr_secrets::write_owner_only_file(&active_file, format!("{slug}\n").as_bytes())
        .map_err(|e| e.to_string())
}

/// Normalizes a profile identifier (`"default"`, `"@sam.xcr"`, `"sam.xcr"`, or `"sam"`) into a
/// safe filesystem slug with zero path-traversal characters, unified with [`Layout::normalize_profile_name`].
pub(crate) fn normalize_profile_slug(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Profile name cannot be empty.".to_owned());
    }
    if trimmed.eq_ignore_ascii_case(DEFAULT_PROFILE) {
        return Ok(DEFAULT_PROFILE.to_owned());
    }
    Layout::normalize_profile_name(trimmed).ok_or_else(|| {
        "Invalid profile or @handle.xcr name. Use 3-24 lowercase letters, digits, hyphens, or underscores starting with a letter or digit."
            .to_owned()
    })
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
    let raw = read_owner_only_utf8(&claimed_handle_path(wallet_path))?;
    xcr_sdk::normalize_xcr_handle(raw.trim())
}

pub(crate) fn read_pending_handle_norm(wallet_path: &Path) -> Option<String> {
    let raw = read_owner_only_utf8(&pending_handle_path(wallet_path))?;
    xcr_sdk::normalize_xcr_handle(raw.trim())
}

/// Role-aware variant of [`read_claimed_handle_norm`] that isolates duress decoy sessions (`H3`):
/// when `role.is_decoy()`, never reads or exposes the real wallet's `.claimed_handle` sidecar.
pub(crate) fn read_claimed_handle_norm_for_role(
    wallet_path: &Path,
    role: SlotRole,
) -> Option<String> {
    if role.is_decoy() {
        return None;
    }
    read_claimed_handle_norm(wallet_path)
}

/// Role-aware variant of [`read_pending_handle_norm`] that isolates duress decoy sessions (`H3`):
/// when `role.is_decoy()`, never reads or exposes the real wallet's `.pending_handle` sidecar.
pub(crate) fn read_pending_handle_norm_for_role(
    wallet_path: &Path,
    role: SlotRole,
) -> Option<String> {
    if role.is_decoy() {
        return None;
    }
    read_pending_handle_norm(wallet_path)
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

/// Role-aware variant of [`active_handle_badge`] for unlocked sessions (`H3`).
///
/// When unlocked under a duress PIN (`SlotRole::Decoy`), always returns `None` so the real
/// wallet's `.claimed_handle` / `.pending_handle` sidecar is never exposed.
pub fn active_handle_badge_for_role(layout: &Layout, role: SlotRole) -> Option<String> {
    if role.is_decoy() {
        return None;
    }
    active_handle_badge(layout)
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

/// Role-aware variant of [`read_wallet_handle_display`] (`H3`).
pub(crate) fn read_wallet_handle_display_for_role(
    wallet_path: &Path,
    role: SlotRole,
) -> Option<String> {
    if role.is_decoy() {
        return None;
    }
    read_wallet_handle_display(wallet_path)
}

pub(crate) fn save_pending_handle(wallet_path: &Path, norm: &str) -> Result<(), String> {
    let _ = fs::remove_file(claimed_handle_path(wallet_path));
    xcr_secrets::write_owner_only_file(
        &pending_handle_path(wallet_path),
        format!("{norm}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())
}

pub(crate) fn promote_pending_handle(wallet_path: &Path, norm: &str) -> Result<(), String> {
    xcr_secrets::write_owner_only_file(
        &claimed_handle_path(wallet_path),
        format!("{norm}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    let _ = fs::remove_file(pending_handle_path(wallet_path));
    Ok(())
}

/// Role-aware variant of [`promote_pending_handle`] (`H3`): no-op under `SlotRole::Decoy` so real
/// handle sidecars are never modified or deleted.
pub(crate) fn promote_pending_handle_for_role(
    wallet_path: &Path,
    norm: &str,
    role: SlotRole,
) -> Result<(), String> {
    if role.is_decoy() {
        return Ok(());
    }
    promote_pending_handle(wallet_path, norm)
}

/// Human-readable display label for a [`SignatureScheme`] suitable for Console status badges.
pub fn format_signature_scheme(scheme: SignatureScheme) -> &'static str {
    match scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 => "Hybrid65 (Schnorr25519+ML-DSA-65)",
        SignatureScheme::HybridMlDsa87 => "Hybrid87 (Schnorr25519+ML-DSA-87)",
        SignatureScheme::SlhDsa => "SLH-DSA-128s (0x03)",
        SignatureScheme::SlhDsa256s => "SLH-DSA-256s (0x07)",
        SignatureScheme::HybridMultisig => "Hybrid Multisig",
        SignatureScheme::WotsPlusMerkle => "WOTS+ Merkle",
        SignatureScheme::AccountSchnorr25519 => "Schnorr25519",
        SignatureScheme::Ed25519 => "Ed25519",
    }
}

/// Loads any persisted rotated-account binding (`<wallet>.accountbinding`) for the active
/// spending profile without running Argon2id (`[S5-E5]`). Returns `None` for unrotated or
/// watch-only profiles.
pub fn active_account_binding(layout: &Layout) -> Option<RotatedAccountBinding> {
    WalletSessionService::for_layout(layout).load_account_binding_for_role(SlotRole::Alone)
}

/// Role-aware variant of [`active_account_binding`] enforcing strict duress decoy isolation (`H3`):
/// under `SlotRole::Decoy`, NEVER reads or exposes the real wallet's `<wallet>.accountbinding`.
pub fn active_account_binding_for_role(
    layout: &Layout,
    role: SlotRole,
) -> Option<RotatedAccountBinding> {
    if role.is_decoy() {
        return None;
    }
    active_account_binding(layout)
}

/// Returns the active signing [`SignatureScheme`] for the active profile by inspecting
/// `<wallet>.accountbinding` (or the watch-only descriptor's public key scheme), defaulting to
/// Genesis [`xcr_sdk::ACCOUNT_SCHEME`] (`HybridSchnorr25519MlDsa65`) when unrotated (`[S5-E5]`).
pub fn active_account_scheme(layout: &Layout) -> SignatureScheme {
    let path = active_wallet_path(layout);
    if crate::watch_only::is_wallet_path_watch_only(&path) {
        return crate::watch_only::load_watch_descriptor(&path)
            .map(|d| d.account_pubkey.scheme)
            .unwrap_or(xcr_sdk::ACCOUNT_SCHEME);
    }
    active_account_binding(layout).map_or(xcr_sdk::ACCOUNT_SCHEME, |b| b.active_scheme)
}

/// Role-aware variant of [`active_account_scheme`] (`H3`): always reports the default Genesis
/// scheme under `SlotRole::Decoy` so a duress session never reveals that the real wallet rotated
/// to `SLH-DSA-256s`.
pub fn active_account_scheme_for_role(layout: &Layout, role: SlotRole) -> SignatureScheme {
    if role.is_decoy() {
        return xcr_sdk::ACCOUNT_SCHEME;
    }
    active_account_scheme(layout)
}

/// Concise UI badge text for the active account's signing scheme (e.g.
/// `"SLH-DSA-256s (0x07) · gen 1"` after post-lattice rotation, or
/// `"Hybrid65 (Schnorr25519+ML-DSA-65)"` before rotation; `[S5-E5]`), isolated under
/// `SlotRole::Decoy`.
pub fn active_account_scheme_badge(layout: &Layout, role: SlotRole) -> String {
    if let Some(binding) = active_account_binding_for_role(layout, role) {
        format!(
            "{} · gen {}",
            format_signature_scheme(binding.active_scheme),
            binding.generation
        )
    } else {
        format_signature_scheme(active_account_scheme_for_role(layout, role)).to_owned()
    }
}
