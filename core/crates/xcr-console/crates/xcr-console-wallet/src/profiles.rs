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

/// Returns the per-profile state directory path (`layout.wallets_dir()/state/<slug>`).
pub(crate) fn profile_state_dir(layout: &Layout, slug: &str) -> PathBuf {
    layout.wallets_dir().join("state").join(slug)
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

/// Role-aware variant of [`active_profile_state_dir`] (`HI-30`): routes duress decoy sessions
/// (`SlotRole::Decoy`) into [`xcr_wallet::SidecarScope::for_role`]'s isolated `temp_dir()` scratch
/// directory so decoy operations behave indistinguishably from an empty primary wallet while
/// writing ZERO files into primary `wallets/state/<slug>` or `layout.root`.
pub(crate) fn profile_state_dir_for_role(
    layout: &Layout,
    wallet_path: &Path,
    net_seed: &[u8; 32],
    role: SlotRole,
) -> Result<PathBuf, String> {
    match xcr_wallet::SidecarScope::for_role(wallet_path, net_seed, role) {
        xcr_wallet::SidecarScope::Primary => active_profile_state_dir(layout),
        xcr_wallet::SidecarScope::Decoy { slot_dir } => {
            let state_dir = slot_dir.join("profile_state");
            xcr_secrets::ensure_owner_only_dir(&slot_dir).map_err(|e| e.to_string())?;
            xcr_secrets::ensure_owner_only_dir(&state_dir).map_err(|e| e.to_string())?;
            Ok(state_dir)
        }
    }
}

/// Isolated owner-only scratch node directory inside [`xcr_wallet::SidecarScope::for_role`]'s
/// `temp_dir()` slot used for duress decoy reward-routing / `node.wallet` isolation (`HI-30`)
/// without ever reading or mutating `layout.node_dir()`.
pub(crate) fn decoy_node_dir(wallet_path: &Path, net_seed: &[u8; 32]) -> Result<PathBuf, String> {
    match xcr_wallet::SidecarScope::for_role(wallet_path, net_seed, SlotRole::Decoy) {
        xcr_wallet::SidecarScope::Decoy { slot_dir } => {
            let node_dir = slot_dir.join("node");
            xcr_secrets::ensure_owner_only_dir(&slot_dir).map_err(|e| e.to_string())?;
            xcr_secrets::ensure_owner_only_dir(&node_dir).map_err(|e| e.to_string())?;
            Ok(node_dir)
        }
        xcr_wallet::SidecarScope::Primary => unreachable!(),
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_directory_typed(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        meta.is_dir() || (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0
    }
    #[cfg(not(windows))]
    {
        meta.is_dir()
    }
}

/// Removes `wallets/state/<slug>` (old atomic-swap secrets/expectations and offline allowance
/// books) cleanly without traversing parent symlinks/junctions or following link targets
/// (`HI-34`, `RC1-H3`). Returns `Ok(true)` if an entry was removed, `Ok(false)` if absent.
pub(crate) fn wipe_profile_state_dir(layout: &Layout, slug: &str) -> std::io::Result<bool> {
    let mut comps = Path::new(slug).components();
    let single_normal = matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::Normal(_)), None)
    );
    if slug.is_empty()
        || slug == "."
        || slug == ".."
        || slug.contains(['/', '\\', ':', '\0'])
        || !single_normal
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid profile state directory slug",
        ));
    }
    let wallets_dir = layout.wallets_dir();
    let state_root = wallets_dir.join("state");
    for parent in [&wallets_dir, &state_root] {
        let parent_meta = match fs::symlink_metadata(parent) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        if is_symlink_or_reparse(&parent_meta) || !parent_meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to wipe profile state through non-directory or symlink/reparse parent {}",
                    parent.display()
                ),
            ));
        }
    }
    let dir = profile_state_dir(layout, slug);
    let meta = match fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if is_symlink_or_reparse(&meta) {
        if is_directory_typed(&meta) {
            fs::remove_dir(&dir)?;
        } else {
            fs::remove_file(&dir)?;
        }
    } else if meta.is_dir() {
        fs::remove_dir_all(&dir)?;
    } else {
        fs::remove_file(&dir)?;
    }
    Ok(true)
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use xcr_console_node::TempLayout;

    fn create_dir_link(link: &Path, target: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
        #[cfg(windows)]
        {
            // NTFS directory junction works without administrator privileges on Windows:
            std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .status()
                .is_ok_and(|s| s.success())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (link, target);
            false
        }
    }

    fn unlink_dir_link_cleanup(link: &Path) {
        #[cfg(windows)]
        {
            let _ = fs::remove_dir(link);
        }
        #[cfg(not(windows))]
        {
            let _ = fs::remove_file(link);
        }
    }

    #[test]
    fn rc1_h3_wipe_profile_state_dir_hardened_against_parent_and_leaf_links() {
        let tmp = TempLayout::new("profiles-rc1-h3-wipe");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();

        // 1. Real `wallets/state/alice` with nested files is wiped cleanly:
        let real_state = layout.wallets_dir().join("state").join("alice");
        xcr_secrets::ensure_owner_only_dir(&layout.wallets_dir().join("state")).unwrap();
        xcr_secrets::ensure_owner_only_dir(&real_state).unwrap();
        xcr_secrets::write_owner_only_file(&real_state.join("swap.dat"), b"secret").unwrap();
        assert!(wipe_profile_state_dir(layout, "alice").unwrap());
        assert!(!real_state.exists());
        assert!(!wipe_profile_state_dir(layout, "alice").unwrap());

        // Invalid traversal slugs are rejected fail-closed:
        assert_eq!(
            wipe_profile_state_dir(layout, "..").unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            wipe_profile_state_dir(layout, "a/b").unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );

        // External target directory outside `wallets/state` that MUST NEVER lose files:
        let external = layout.root.join("external_precious");
        let external_alice = external.join("alice");
        fs::create_dir_all(&external_alice).unwrap();
        let precious_file = external_alice.join("important.txt");
        fs::write(&precious_file, b"do not delete").unwrap();

        // 2. Symlink / NTFS junction at `wallets/state/alice` unlinks ONLY the link and preserves
        //    external target files:
        let leaf_link = layout.wallets_dir().join("state").join("alice");
        assert!(
            create_dir_link(&leaf_link, &external_alice),
            "test must create directory symlink/junction at leaf"
        );
        assert!(wipe_profile_state_dir(layout, "alice").unwrap());
        assert!(
            fs::symlink_metadata(&leaf_link).is_err(),
            "leaf link itself must be removed"
        );
        assert!(
            precious_file.is_file(),
            "external target file MUST survive wiping a symlink/junction leaf!"
        );

        // 3. Symlink / NTFS junction at `wallets/state` itself MUST fail closed and preserve
        //    external target files:
        let state_root = layout.wallets_dir().join("state");
        fs::remove_dir_all(&state_root).unwrap();
        assert!(
            create_dir_link(&state_root, &external),
            "test must create directory symlink/junction at wallets/state"
        );
        let parent_err = wipe_profile_state_dir(layout, "alice")
            .expect_err("symlink/junction wallets/state must fail closed");
        assert_eq!(parent_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            precious_file.is_file(),
            "external target file MUST survive refused symlinked wallets/state!"
        );
        unlink_dir_link_cleanup(&state_root);

        // 4. Symlink / NTFS junction at `wallets` itself MUST fail closed:
        let wallets_dir = layout.wallets_dir();
        fs::remove_dir_all(&wallets_dir).unwrap();
        let external_wallets = layout.root.join("external_wallets");
        let ext_state_alice = external_wallets.join("state").join("alice");
        fs::create_dir_all(&ext_state_alice).unwrap();
        let ext_wallets_file = ext_state_alice.join("keep.txt");
        fs::write(&ext_wallets_file, b"keep").unwrap();
        assert!(
            create_dir_link(&wallets_dir, &external_wallets),
            "test must create directory symlink/junction at wallets"
        );
        let wallets_err = wipe_profile_state_dir(layout, "alice")
            .expect_err("symlink/junction wallets dir must fail closed");
        assert_eq!(wallets_err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            ext_wallets_file.is_file(),
            "external target file MUST survive refused symlinked wallets dir!"
        );
        unlink_dir_link_cleanup(&wallets_dir);

        // 5. RC2-H3: Windows drive-relative (`D:foo`) and NUL-containing slugs MUST fail closed
        //    with `InvalidInput` even on direct library calls:
        for bad_slug in ["D:foo", "C:bar", "alice\0bob", "../escape", ""] {
            let err = wipe_profile_state_dir(layout, bad_slug)
                .expect_err("drive-relative, NUL, and traversal slugs must be rejected");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }
}
