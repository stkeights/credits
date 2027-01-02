// SPDX-License-Identifier: AGPL-3.0-only
//! Owner-signed node reward-split policies (`pay_to.policy`) and post-quantum `ML-KEM-768`
//! 6-word peer-to-peer device pairing helpers for Credits Console (`IFR-21`).

use std::fs;

use xcr_consensus::NetworkProfile;
use xcr_console_node::Layout;
use xcr_console_sys::{is_unsafe_terminal_char, sanitize_terminal_text};
use xcr_contracts::reward_policy::{RewardTargetSpec, SignedRewardPolicy};
pub use xcr_sdk::device_pairing::DevicePairingReceiver;
use xcr_sdk::{ZeroizingPassphrase, ZeroizingSeed};
use xcr_wallet::SidecarKind;
use xcr_wallet::handle_onboarding::{
    CompletedWalletPairingKind, cli_approve_device_pairing, cli_approve_device_pairing_full_seed,
    cli_complete_device_pairing_into_wallet_verified,
};

use crate::passphrase::{PIN_REFUSED, parse_pin, parse_unlock_secret};
use crate::profiles::{
    active_handle_badge_for_role, active_profile_name, active_wallet_path, decoy_node_dir,
    has_active_wallet, normalize_profile_slug, profile_wallet_path, write_active_profile,
};
use crate::session_service::WalletSessionService;

fn open_active_wallet(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<xcr_wallet::WalletFile, String> {
    if crate::watch_only::is_active_profile_watch_only(layout) {
        return Err(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                .to_owned(),
        );
    }
    if !has_active_wallet(layout) {
        return Err("No wallet yet.".to_owned());
    }
    if parse_unlock_secret(pin.as_str()).is_err() {
        return Err(PIN_REFUSED.to_owned());
    }
    Ok(xcr_wallet::WalletFile::with_passphrase(
        active_wallet_path(layout),
        pin.clone(),
    ))
}

/// Parses a comma-separated reward split specification such as `"@alice.xcr=50,@bob.xcr=50"`
/// or `"@alice.xcr"` into weighted [`RewardTargetSpec`] entries.
pub fn parse_reward_split_spec(spec_csv: &str) -> Result<Vec<RewardTargetSpec>, String> {
    let mut targets = Vec::new();
    for raw_part in spec_csv.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let (target_str, weight) = match part.split_once('=') {
            Some((lhs, rhs)) => {
                let w: u16 = rhs.trim().parse().map_err(|_| {
                    format!(
                        "Invalid weight in '{}': expected a positive integer (e.g. @alice.xcr=50).",
                        sanitize_terminal_text(part)
                    )
                })?;
                if w == 0 {
                    return Err("Reward split weights must be at least 1.".to_owned());
                }
                (lhs.trim(), w)
            }
            None => (part, 100u16),
        };
        let stripped_pk = target_str.strip_prefix("pubkey:").unwrap_or(target_str);
        let spec = if stripped_pk.len() == 66
            && stripped_pk.bytes().all(|b| b.is_ascii_hexdigit())
            && let Some(bytes) = xcr_sdk::hex_decode(stripped_pk)
            && let Some(pk) = xcr_contracts::reward_policy::pay_to_pubkey(&bytes)
        {
            RewardTargetSpec::pubkey(pk, weight).ok_or_else(|| {
                format!(
                    "Invalid 33-byte public key in reward target: '{}'.",
                    sanitize_terminal_text(target_str)
                )
            })?
        } else {
            RewardTargetSpec::handle(target_str, weight).ok_or_else(|| {
                format!(
                    "Invalid @handle.xcr or 66-hex public key in reward target: '{}'.",
                    sanitize_terminal_text(target_str)
                )
            })?
        };
        targets.push(spec);
    }
    if targets.is_empty() {
        return Err(
            "Provide at least one @handle.xcr target (for example: @alice.xcr=50,@bob.xcr=50)."
                .to_owned(),
        );
    }
    Ok(targets)
}

/// Signs and saves an owner-locked `pay_to.policy` in `layout.node_dir()` using the unlocked
/// active wallet (honoring rotated `SLH-DSA-256s` accounts and isolating `SlotRole::Decoy` into
/// its scratch node directory for plausible deniability without touching primary `layout.node_dir()`).
/// If an existing `pay_to.policy` is already signed by a different owner,
/// [`xcr_console_node::save_reward_policy_to_dir`] refuses the overwrite (`PermissionDenied`).
///
/// When operating on Testnet / `auto` mode with Mainnet auto-cutover armed (`C-C08`), ALSO
/// pre-stages a `ChainDomain::Mainnet`-bound, Mainnet-key-signed reward policy via
/// [`xcr_console_node::stage_mainnet_reward_policy`] so Launch-Night auto-cutover promotes the
/// true Mainnet owner key instead of stranding rewards in Testnet keys.
pub fn set_reward_split_policy(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    spec_csv: &str,
) -> Result<String, String> {
    let targets = parse_reward_split_spec(spec_csv)?;
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(pin)?;
    let network = svc.network();
    // `[HIGH-1]`: Sign `SignedRewardPolicy` with the stable genesis account keypair derived from
    // `session.network_seed()` so `owner_pubkey.to_address()` remains consistent with `xcr-node`
    // `[C-C07]` owner verification before and after in-place `SLH-DSA-256s` rotation (zero owner
    // self-lockout).
    let mut genesis_kp = xcr_sdk::account_keypair(session.network_seed());

    // HI-30: Under a duress decoy session, route `pay_to.policy` strictly to the isolated
    // `SidecarScope::Decoy` scratch node dir so primary `layout.node_dir()/pay_to.policy` is
    // NEVER read, parsed, created, or overwritten, while avoiding a decoy-only oracle refusal.
    if session.is_decoy() {
        let decoy_dir = decoy_node_dir(svc.wallet_path(), session.network_seed())?;
        let next_rev = match xcr_console_node::load_reward_policy_from_dir(&decoy_dir) {
            Ok(Some(existing)) => existing.revision.saturating_add(1),
            Ok(None) | Err(_) => 1,
        };
        let policy = SignedRewardPolicy::sign_with_keypair(&mut genesis_kp, next_rev, targets)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        xcr_console_node::save_reward_policy_to_dir(&decoy_dir, &policy)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        let reward_line = xcr_console_node::describe_reward_routing(&decoy_dir);
        return Ok(format!(
            "Saved owner-signed reward policy (revision {next_rev}). {}",
            sanitize_terminal_text(&reward_line)
        ));
    }

    layout.ensure_dirs().map_err(|e| e.to_string())?;
    crate::ops::verify_owner_for_reward_policy(
        layout,
        &active_profile_name(layout),
        &genesis_kp.public_key(),
    )?;
    let node_dir = layout.node_dir();
    let next_rev = match xcr_console_node::load_reward_policy_from_dir(&node_dir) {
        Ok(Some(existing)) => existing.revision.saturating_add(1),
        Ok(None) => 1,
        Err(e) => return Err(sanitize_terminal_text(&e.to_string())),
    };
    let policy = SignedRewardPolicy::sign_with_keypair(&mut genesis_kp, next_rev, targets.clone())
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    xcr_console_node::save_reward_policy_to_dir(&node_dir, &policy)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    // C-C08: Pre-stage Mainnet-derived, ChainDomain::Mainnet-tagged reward policy on Testnet/auto.
    if network == NetworkProfile::TestnetBeta && layout.auto_cutover_to_mainnet() {
        let master = ZeroizingSeed::new(*session.master_seed());
        let mainnet_session = WalletSessionService::new(svc.wallet_path(), NetworkProfile::Mainnet)
            .session_from_master_seed(&master, session.role());
        let mut mainnet_genesis_kp = xcr_sdk::account_keypair(mainnet_session.network_seed());
        let mainnet_policy =
            SignedRewardPolicy::sign_with_keypair(&mut mainnet_genesis_kp, next_rev, targets)
                .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        xcr_console_node::stage_mainnet_reward_policy(&node_dir, &mainnet_policy)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    }

    let status = xcr_console_node::status_at(layout);
    Ok(format!(
        "Saved owner-signed reward policy (revision {next_rev}). {}",
        sanitize_terminal_text(&status.reward_line)
    ))
}

/// Output of approving a mutually-authenticated V2 `ML-KEM-768` device pairing request (`C-29a`).
///
/// Display BOTH `confirmation_words` (6-word mutual SAS) AND `sender_address` (the active signing
/// key's address verified by `pair-receive --sender <...>`) on the approving device so the
/// receiving device can verify them before importing `bundle_uri` (`S1-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedDevicePairing {
    /// Post-quantum encrypted & sender-signed `xcrpaired2:...` bundle URI.
    pub bundle_uri: String,
    /// 6-word mutual SAS derived over `(receiver_pk || sender_pk || payload_digest)` (`C-29a`).
    pub confirmation_words: String,
    /// Canonical `address:...` of the approving wallet's active signing key
    /// (`sender_pubkey.to_address()`), matching `pair-receive --sender` pinning even after
    /// in-place key rotation (`S1-09`).
    pub sender_address: String,
    /// Canonical `address:...` of the approving wallet's on-chain account (equals
    /// `sender_address` unless rotated in-place to a different signing keypair; `S1-09`).
    pub account_address: String,
    /// `true` when issued as a revocable scoped `LimitedKeyGrant` (recommended default), `false`
    /// only when `--full-seed` was explicitly requested.
    pub scoped_grant: bool,
}

fn approve_device_pairing_inner(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    request_uri: &str,
    expected_six_words: &str,
    full_seed: bool,
) -> Result<ApprovedDevicePairing, String> {
    let svc = WalletSessionService::for_layout(layout);
    let session = svc.unlock(pin)?;
    let role = session.role();
    let active = session.active_account();
    // `[S1-09]`: Pin against the active signing key's address (`sender_pubkey.to_address()`),
    // which equals `completed.sender_pubkey.to_address()` verified by
    // `DevicePairingReceiver::complete` even after in-place key rotation where
    // `active.address` remains the genesis account address.
    let signing_key_addr = active.public_key().to_address();
    let account_addr = active.address;
    let wallet = open_active_wallet(layout, pin)?;
    let badge = active_handle_badge_for_role(layout, role);
    let clean_hint = badge.as_deref().map(|b| {
        b.split_whitespace()
            .next()
            .unwrap_or(b)
            .trim_start_matches('@')
            .trim_end_matches(".xcr")
    });
    let approved = svc
        .run_legacy_cli(|| {
            if full_seed {
                cli_approve_device_pairing_full_seed(
                    &wallet,
                    request_uri.trim(),
                    expected_six_words.trim(),
                    clean_hint,
                )
            } else {
                cli_approve_device_pairing(
                    &wallet,
                    request_uri.trim(),
                    expected_six_words.trim(),
                    clean_hint,
                )
            }
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    Ok(ApprovedDevicePairing {
        bundle_uri: approved.bundle_uri,
        confirmation_words: approved.confirmation_words,
        sender_address: xcr_crypto::format_payable_address(&signing_key_addr),
        account_address: xcr_crypto::format_payable_address(&account_addr),
        scoped_grant: !full_seed,
    })
}

/// **Recommended default (`C-29a`):** approves a mutually-authenticated V2 `xcrpair2:...` request
/// by issuing a revocable scoped `LimitedKeyGrant` (`25 XCR`, `30 days`) + fresh companion sub-key
/// seed, NEVER exposing the active wallet's root `master_seed`.
pub fn approve_device_pairing_for_active_wallet(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    request_uri: &str,
    expected_six_words: &str,
) -> Result<ApprovedDevicePairing, String> {
    approve_device_pairing_inner(layout, pin, request_uri, expected_six_words, false)
}

/// **Explicit full-authority migration (`C-29a`):** approves a V2 `xcrpair2:...` request transferring
/// the active wallet's root `master_seed`. Only call after explicit `--full-seed` opt-in.
pub fn approve_device_pairing_full_seed_for_active_wallet(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    request_uri: &str,
    expected_six_words: &str,
) -> Result<ApprovedDevicePairing, String> {
    approve_device_pairing_inner(layout, pin, request_uri, expected_six_words, true)
}

/// Completes a mutually-authenticated V2 `ML-KEM-768` (`xcrpaired2:...`) device pairing on the
/// receiving machine (`C-29a`), consuming `receiver` by value so its ephemeral decapsulation key
/// is zeroized immediately.
///
/// Verifies `confirmation_words` (6-word mutual SAS shown on the approving device), AEAD tag,
/// sender PQ signature, and optional `expected_sender` (`address:...`) pinning; rejects legacy
/// V1 `xcrpaired1:` bundles and MITM seed-injection attempts.
#[allow(clippy::too_many_arguments)]
pub fn complete_device_pairing_into_profile(
    layout: &Layout,
    receiver: DevicePairingReceiver,
    bundle_uri: &str,
    confirmation_words: &str,
    expected_sender: Option<&str>,
    desired_profile: Option<&str>,
    pin: &str,
    replace: bool,
) -> Result<String, String> {
    parse_pin(pin)?;
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let expected_sender_addr = match expected_sender.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(xcr_crypto::parse_payable_address(raw).ok_or_else(|| {
            format!(
                "Invalid expected sender address '{}': expected address:<hex>.",
                sanitize_terminal_text(raw)
            )
        })?),
        None => None,
    };

    // Determine provisional target path (using a temporary owner-only staging wallet when handle
    // hint is not known until bundle decryption so we NEVER clobber an existing profile on bad SAS).
    let stage_dir = layout.wallets_dir();
    xcr_secrets::ensure_owner_only_dir(&stage_dir).map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 8];
    xcr_crypto::os_random_fill(&mut nonce);
    let stage_path = stage_dir.join(format!(
        ".pair_stage_{:016x}.wallet",
        u64::from_le_bytes(nonce)
    ));
    let passphrase = ZeroizingPassphrase::new(pin.to_owned());
    let stage_wallet = xcr_wallet::WalletFile::with_passphrase(&stage_path, passphrase.clone());

    let network = layout.network_profile();
    let stage_grant_path = SidecarKind::PairedGrant.path_for(&stage_path, network);
    let node_addr = xcr_console_node::local_rpc(layout).ok();
    let completed = WalletSessionService::run_legacy_cli_for_network(network, || {
        cli_complete_device_pairing_into_wallet_verified(
            receiver,
            bundle_uri.trim(),
            confirmation_words.trim(),
            expected_sender_addr.as_ref(),
            None,
            node_addr,
            &stage_wallet,
        )
    })
    .map_err(|e| {
        let _ = fs::remove_file(&stage_path);
        let _ = fs::remove_file(&stage_grant_path);
        sanitize_terminal_text(&e.to_string())
    })?;

    let cleanup_stage = || {
        let _ = fs::remove_file(&stage_path);
        let _ = fs::remove_file(&stage_grant_path);
    };

    let chosen_handle = desired_profile.or(completed.handle_hint.as_deref());
    let (target_path, paired_slug) = if let Some(raw_h) = chosen_handle {
        let slug = match normalize_profile_slug(raw_h) {
            Ok(s) => s,
            Err(e) => {
                cleanup_stage();
                return Err(e);
            }
        };
        (profile_wallet_path(layout, &slug), Some(slug))
    } else {
        (active_wallet_path(layout), None)
    };

    if let Some(parent) = target_path.parent()
        && let Err(e) = xcr_secrets::ensure_owner_only_dir(parent)
    {
        cleanup_stage();
        return Err(e.to_string());
    }
    let watch_path = crate::watch_only::watch_sidecar_path(&target_path);
    let replacing_existing =
        fs::symlink_metadata(&target_path).is_ok() || fs::symlink_metadata(&watch_path).is_ok();
    if replacing_existing && !replace {
        cleanup_stage();
        return Err("A wallet already exists for that profile. It was left as it is.".to_owned());
    }

    let mut sealed_bytes = match xcr_secrets::read_owner_only_file(&stage_path) {
        Ok(b) => b,
        Err(e) => {
            cleanup_stage();
            return Err(e.to_string());
        }
    };
    let write_res = xcr_secrets::write_owner_only_file(&target_path, &sealed_bytes);
    xcr_secrets::zeroize_vec(&mut sealed_bytes);
    if let Err(e) = write_res {
        cleanup_stage();
        return Err(e.to_string());
    }
    if replacing_existing {
        let target_slug = paired_slug
            .clone()
            .unwrap_or_else(|| active_profile_name(layout));
        if let Err(e) = WalletSessionService::new(&target_path, network)
            .wipe_all_sidecars_and_profile_state(layout, &target_slug)
        {
            cleanup_stage();
            return Err(e.to_string());
        }
    }
    if let CompletedWalletPairingKind::ScopedDeviceGrant { ref grant_uri } = completed.kind {
        let target_grant_path = SidecarKind::PairedGrant.path_for(&target_path, network);
        if let Err(e) = xcr_secrets::write_owner_only_file(&target_grant_path, grant_uri.as_bytes())
        {
            cleanup_stage();
            return Err(e.to_string());
        }
    }
    cleanup_stage();

    crate::watch_only::remove_watch_sidecars(&target_path)?;
    if let Some(ref slug) = paired_slug {
        write_active_profile(layout, slug)?;
    }

    let target_svc = WalletSessionService::new(&target_path, network);
    let target_session = target_svc.unlock(&passphrase)?;
    let active_addr = target_session.account_address();
    let address = xcr_crypto::format_payable_address(&active_addr);
    let sender_fmt = xcr_crypto::format_payable_address(&completed.sender_address);
    let kind_label = match completed.kind {
        CompletedWalletPairingKind::ScopedDeviceGrant { .. } => {
            "scoped companion grant (25 XCR / 30d limit; root seed not exposed)"
        }
        CompletedWalletPairingKind::FullMasterSeed => "full master seed migration",
    };

    if let Some(raw_h) = chosen_handle
        && let Ok(norm) = xcr_wallet::save_pending_handle(&target_path, raw_h)
    {
        return Ok(format!(
            "Paired wallet profile @{norm}.xcr ({address}) via {kind_label} from verified sender {sender_fmt}."
        ));
    }
    Ok(format!(
        "Paired wallet ({address}) via {kind_label} from verified sender {sender_fmt}."
    ))
}

/// Sends a 1-RTT `DirectStealthTransfer` (`StealthUtxo -> StealthUtxo`, `IFR-10`) from an unspent
/// stealth output owned by the active wallet without touching any public `Account`.
pub fn send_direct_stealth_payment(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    to: &str,
    amount_str: &str,
    memo: &str,
) -> Result<String, String> {
    if to.chars().any(is_unsafe_terminal_char)
        || amount_str.chars().any(is_unsafe_terminal_char)
        || memo.chars().any(is_unsafe_terminal_char)
    {
        return Err(
            "Payment fields cannot contain control, BiDi, or hidden formatting characters."
                .to_owned(),
        );
    }
    let wallet = open_active_wallet(layout, pin)?;
    let addr = xcr_console_node::local_rpc(layout)?;
    let amount = xcr_sdk::parse_decimal_xcr(amount_str)
        .ok_or_else(|| "Could not read that amount. Use a number such as 1.50.".to_owned())?;
    let svc = WalletSessionService::for_layout(layout);
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::cli_send_direct_stealth_transfer(
                &wallet,
                to.trim(),
                amount,
                memo,
                None,
                addr,
            )
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        xcr_p2p::NodeRpcResponse::FastPayReceipt { accepted: true, .. } => Ok(
            "Sent privately via 1-RTT direct stealth spend (no public Account link).".to_owned(),
        ),
        xcr_p2p::NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        }
        | xcr_p2p::NodeRpcResponse::Error(message) => Err(sanitize_terminal_text(&message)),
        _ => Err("Unexpected node reply.".to_owned()),
    }
}

/// Sends a 1-RTT multi-recipient `BatchFastTransfer` (`1..=8` `recipient=amount` pairs under one
/// hybrid signature, `IFR-12` & `IFR-13`).
pub fn send_batch_payment_csv(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    batch_csv: &str,
    memo: &str,
) -> Result<String, String> {
    if batch_csv.chars().any(is_unsafe_terminal_char) || memo.chars().any(is_unsafe_terminal_char) {
        return Err(
            "Batch payment fields cannot contain control, BiDi, or hidden formatting characters."
                .to_owned(),
        );
    }
    let wallet = open_active_wallet(layout, pin)?;
    let mut items = Vec::new();
    for entry in batch_csv.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((rcpt, amt_str)) = entry.split_once('=') else {
            return Err(format!(
                "Invalid batch item '{}': use recipient=amount (e.g. @alice.xcr=2.5,@bob.xcr=1.0).",
                sanitize_terminal_text(entry)
            ));
        };
        let amount = xcr_sdk::parse_decimal_xcr(amt_str.trim()).ok_or_else(|| {
            format!(
                "Invalid amount in '{}': use decimal XCR such as 1.50.",
                sanitize_terminal_text(entry)
            )
        })?;
        items.push(xcr_wallet::BatchPaymentItem {
            recipient: rcpt.trim().to_owned(),
            amount,
            memo: memo.to_owned(),
        });
    }
    if items.is_empty() {
        return Err(
            "Provide at least one recipient=amount entry (for example: @alice.xcr=2.5,@bob.xcr=1.0)."
                .to_owned(),
        );
    }
    let addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let resp = svc
        .run_legacy_cli(|| {
            xcr_wallet::cli_send_batch_fast_transfer(&wallet, &items, None, None, addr)
        })
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        xcr_p2p::NodeRpcResponse::FastPayReceipt { accepted: true, .. } => Ok(format!(
            "Sent batch payment to {} recipient(s) under 1 hybrid signature.",
            items.len()
        )),
        xcr_p2p::NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        }
        | xcr_p2p::NodeRpcResponse::Error(message) => Err(sanitize_terminal_text(&message)),
        _ => Err("Unexpected node reply.".to_owned()),
    }
}

/// Advances/clears a stuck fast-path `(from, nonce)` lock via a 1-RTT `0`-output priority
/// self-cancel (`IFR-14`).
pub fn cancel_stuck_nonce(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<String, String> {
    let wallet = open_active_wallet(layout, pin)?;
    let addr = xcr_console_node::local_rpc(layout)?;
    let svc = WalletSessionService::for_layout(layout);
    let resp = svc
        .run_legacy_cli(|| xcr_wallet::cli_cancel_pending_nonce(&wallet, None, addr))
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        xcr_p2p::NodeRpcResponse::FastPayReceipt { accepted: true, .. } => {
            Ok("Cleared pending nonce lock.".to_owned())
        }
        xcr_p2p::NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        }
        | xcr_p2p::NodeRpcResponse::Error(message) => Err(sanitize_terminal_text(&message)),
        _ => Err("Unexpected node reply.".to_owned()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::ops::create_profile_wallet;

    #[test]
    fn signed_reward_split_policy_locks_owner_and_blocks_second_profile_hijack() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_console_pol_pair_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let layout = Layout::from_root(&dir);
        let _alice = create_profile_wallet(&layout, Some("@alice.xcr"), "alice-secret-99", false)
            .expect("alice profile");
        let alice_pin = ZeroizingPassphrase::new("alice-secret-99".to_owned());
        let saved = set_reward_split_policy(&layout, &alice_pin, "@alice.xcr=50,@bob.xcr=50")
            .expect("owner saves 50/50 split");
        assert!(saved.contains("revision 1"));
        assert!(saved.contains("@alice.xcr") && saved.contains("@bob.xcr"));

        // Second user Bob logs onto the same machine and tries to overwrite Alice's signed policy:
        let _bob = create_profile_wallet(&layout, Some("@bob.xcr"), "bob-secret-8888", false)
            .expect("bob profile");
        let bob_pin = ZeroizingPassphrase::new("bob-secret-8888".to_owned());
        let hijack = set_reward_split_policy(&layout, &bob_pin, "@bob.xcr=100");
        assert!(
            hijack.is_err(),
            "guest profile must not overwrite owner policy"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn post_quantum_device_pairing_round_trips_into_named_profile() {
        let src_dir = std::env::temp_dir().join(format!(
            "xcr_pair_src_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dst_dir = src_dir.with_extension("dst");
        let dst_full_dir = src_dir.with_extension("dst_full");
        let src_layout = Layout::from_root(&src_dir);
        let dst_layout = Layout::from_root(&dst_dir);
        let dst_full_layout = Layout::from_root(&dst_full_dir);

        let created =
            create_profile_wallet(&src_layout, Some("@sam.xcr"), "first-device-99", false)
                .expect("create source wallet");
        let src_pin = ZeroizingPassphrase::new("first-device-99".to_owned());

        let receiver = DevicePairingReceiver::new();
        let req_uri = receiver.request_uri();
        let six_words = receiver.verification_words();
        assert!(req_uri.starts_with("xcrpair2:"));

        // Wrong 6 words must fail closed:
        assert!(
            approve_device_pairing_for_active_wallet(
                &src_layout,
                &src_pin,
                &req_uri,
                "abandon abandon abandon abandon abandon abandon"
            )
            .is_err()
        );

        // 1. Default pairing issues scoped companion grant (NOT root master seed, `C-29a`):
        let approved =
            approve_device_pairing_for_active_wallet(&src_layout, &src_pin, &req_uri, six_words)
                .expect("approve V2 scoped PQ pairing");
        assert!(approved.scoped_grant);
        assert!(approved.bundle_uri.starts_with("xcrpaired2:"));
        assert_eq!(approved.sender_address, created.address);
        assert_eq!(approved.confirmation_words.split_whitespace().count(), 6);

        let paired_msg = complete_device_pairing_into_profile(
            &dst_layout,
            receiver,
            &approved.bundle_uri,
            &approved.confirmation_words,
            Some(&approved.sender_address),
            None,
            "second-device-77",
            false,
        )
        .expect("complete V2 scoped PQ pairing on new device");
        assert!(paired_msg.contains("@sam.xcr"), "msg={paired_msg}");
        assert!(
            paired_msg.contains("scoped companion grant"),
            "msg={paired_msg}"
        );
        assert!(paired_msg.contains(&created.address), "msg={paired_msg}");
        assert!(
            SidecarKind::PairedGrant
                .path_for(
                    &active_wallet_path(&dst_layout),
                    dst_layout.network_profile()
                )
                .is_file(),
            "scoped paired_grant sidecar must be persisted"
        );

        // 2. Explicit `--full-seed` opt-in transfers root master seed cleanly:
        let full_rx = DevicePairingReceiver::new();
        let full_req = full_rx.request_uri();
        let full_words = full_rx.verification_words();
        let full_approved = approve_device_pairing_full_seed_for_active_wallet(
            &src_layout,
            &src_pin,
            &full_req,
            full_words,
        )
        .expect("approve full-seed migration");
        assert!(!full_approved.scoped_grant);
        let full_msg = complete_device_pairing_into_profile(
            &dst_full_layout,
            full_rx,
            &full_approved.bundle_uri,
            &full_approved.confirmation_words,
            Some(&full_approved.sender_address),
            None,
            "full-device-88",
            false,
        )
        .expect("complete full-seed migration");
        assert!(
            full_msg.contains("full master seed migration"),
            "msg={full_msg}"
        );
        assert!(full_msg.contains(&created.address), "msg={full_msg}");

        // 3. Security regression (`C-29a`): wrong confirmation SAS, wrong expected sender, and
        // legacy V1 `xcrpaired1:` bundles MUST fail closed without creating any wallet file:
        let bad_sas_rx = DevicePairingReceiver::new();
        let bad_sas_req = bad_sas_rx.request_uri();
        let bad_sas_words = bad_sas_rx.verification_words();
        let bad_sas_approved = approve_device_pairing_for_active_wallet(
            &src_layout,
            &src_pin,
            &bad_sas_req,
            bad_sas_words,
        )
        .unwrap();
        let reject_dir = src_dir.with_extension("reject");
        let reject_layout = Layout::from_root(&reject_dir);
        assert!(
            complete_device_pairing_into_profile(
                &reject_layout,
                bad_sas_rx,
                &bad_sas_approved.bundle_uri,
                "wrong wrong wrong wrong wrong wrong",
                None,
                None,
                "reject-pass-99",
                false,
            )
            .is_err(),
            "wrong 6-word mutual SAS must fail closed"
        );
        assert!(!has_active_wallet(&reject_layout));

        let v1_rx = DevicePairingReceiver::new();
        assert!(
            complete_device_pairing_into_profile(
                &reject_layout,
                v1_rx,
                "xcrpaired1:deadbeef",
                "abandon abandon abandon abandon abandon abandon",
                None,
                None,
                "reject-pass-99",
                false,
            )
            .is_err(),
            "legacy V1 xcrpaired1: bundle must be rejected"
        );

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dst_dir);
        let _ = fs::remove_dir_all(&dst_full_dir);
        let _ = fs::remove_dir_all(&reject_dir);
    }

    #[test]
    fn batch_stealth_and_policy_enforce_watch_only_empty_and_bidi_guards() {
        let tmp = xcr_console_node::TempLayout::new("pol-guards");
        let layout = &tmp.layout;
        let _w = create_profile_wallet(layout, Some("@alice.xcr"), "alice-pass-99", false).unwrap();
        let pin = ZeroizingPassphrase::new("alice-pass-99".to_owned());

        assert!(
            send_batch_payment_csv(layout, &pin, " , , ", "")
                .unwrap_err()
                .contains("at least one")
        );
        assert!(
            send_batch_payment_csv(layout, &pin, "@bob.xcr=1.0", "bad\u{202e}memo")
                .unwrap_err()
                .contains("BiDi")
        );
        assert!(
            send_direct_stealth_payment(layout, &pin, "@bob.xcr", "1.0", "\x1b[31mmemo")
                .unwrap_err()
                .contains("BiDi")
        );

        let uri = crate::watch_only::export_active_watch_descriptor(layout, "alice-pass-99")
            .expect("export watch");
        crate::watch_only::import_watch_only_profile(layout, "cold", &uri).expect("import watch");
        let empty_pin = ZeroizingPassphrase::new(String::new());
        assert!(
            set_reward_split_policy(layout, &empty_pin, "@alice.xcr=100")
                .unwrap_err()
                .contains("watch-only")
        );
        assert!(
            send_batch_payment_csv(layout, &empty_pin, "@bob.xcr=1.0", "")
                .unwrap_err()
                .contains("watch-only")
        );
        assert!(
            send_direct_stealth_payment(layout, &empty_pin, "@bob.xcr", "1.0", "")
                .unwrap_err()
                .contains("watch-only")
        );
        assert!(
            cancel_stuck_nonce(layout, &empty_pin)
                .unwrap_err()
                .contains("watch-only")
        );
    }

    #[test]
    fn reward_split_policy_pre_stages_mainnet_domain_signed_policy_for_launch_night_cutover() {
        let tmp = xcr_console_node::TempLayout::new("pol-c-c08-cutover");
        let pre_launch = xcr_console_node::MAINNET_GENESIS_UNIX - 3_600;
        let layout = &tmp.layout.clone().with_clock_unix(pre_launch);
        layout.set_network_name_at("auto", pre_launch).unwrap();

        let _alice =
            create_profile_wallet(layout, Some("@alice.xcr"), "alice-cutover-99", false).unwrap();
        let alice_pin = ZeroizingPassphrase::new("alice-cutover-99".to_owned());

        let saved = set_reward_split_policy(layout, &alice_pin, "@alice.xcr=70,@bob.xcr=30")
            .expect("save Testnet + pre-stage Mainnet policy");
        assert!(saved.contains("revision 1"));

        let testnet_dir = layout.node_dir_for_network("testnet");
        let mainnet_dir = layout.node_dir_for_network("mainnet");

        // Verify Testnet policy is signed by Testnet key, while staged Mainnet policy is signed by
        // Mainnet-derived key AND carries ChainDomain::Mainnet attestation:
        let testnet_pol = xcr_console_node::load_reward_policy_from_dir(&testnet_dir)
            .unwrap()
            .expect("testnet pay_to.policy");
        let staged_bytes = xcr_secrets::read_owner_only_file(
            &testnet_dir.join(xcr_console_node::MAINNET_STAGED_PAY_TO_POLICY_FILE),
        )
        .expect("staged mainnet_pay_to.policy");
        let staged_domain = String::from_utf8(
            xcr_secrets::read_owner_only_file(
                &testnet_dir.join(xcr_console_node::MAINNET_STAGED_PAY_TO_POLICY_DOMAIN_FILE),
            )
            .expect("staged mainnet_pay_to.policy.domain"),
        )
        .unwrap();
        let staged_pol =
            xcr_console_node::verify_staged_mainnet_policy(&staged_bytes, &staged_domain)
                .expect("staged Mainnet policy must verify with Mainnet ChainDomain");

        let mainnet_session =
            WalletSessionService::new(active_wallet_path(layout), NetworkProfile::Mainnet)
                .unlock(&alice_pin)
                .expect("unlock mainnet session");
        assert_eq!(
            staged_pol.owner_pubkey,
            mainnet_session.active_account().public_key(),
            "staged Mainnet policy must be signed by the Mainnet-derived key"
        );
        assert_ne!(
            staged_pol.owner_pubkey, testnet_pol.owner_pubkey,
            "Mainnet policy owner key must NEVER equal the Testnet key"
        );

        // Execute Launch-Night cutover migration and confirm node-mainnet receives the Mainnet policy:
        let migrated =
            xcr_console_node::migrate_pay_to_for_mainnet_cutover(&testnet_dir, &mainnet_dir)
                .expect("cutover migration");
        assert!(migrated.copied_pay_to_policy);
        let promoted = xcr_console_node::load_reward_policy_from_dir(&mainnet_dir)
            .unwrap()
            .expect("promoted mainnet pay_to.policy");
        assert_eq!(promoted.owner_pubkey, staged_pol.owner_pubkey);
        assert_eq!(promoted.targets, staged_pol.targets);
    }

    #[test]
    fn reward_split_policy_preserves_genesis_owner_key_after_in_place_slh_dsa_256s_rotation() {
        let tmp = xcr_console_node::TempLayout::new("pol-high1-slh-rotation");
        let pre_launch = xcr_console_node::MAINNET_GENESIS_UNIX - 3_600;
        let layout = &tmp.layout.clone().with_clock_unix(pre_launch);
        layout.set_network_name_at("auto", pre_launch).unwrap();

        let _alice =
            create_profile_wallet(layout, Some("@alice.xcr"), "alice-rot-pol-99", false).unwrap();
        let alice_pin = ZeroizingPassphrase::new("alice-rot-pol-99".to_owned());

        // Revision 1 saved before rotation:
        set_reward_split_policy(layout, &alice_pin, "@alice.xcr=60,@bob.xcr=40")
            .expect("rev 1 before rotation");

        // Rotate in-place to SLH-DSA-256s on both Testnet and Mainnet (account_address == genesis_addr):
        let wallet_path = active_wallet_path(layout);
        for net in [NetworkProfile::TestnetBeta, NetworkProfile::Mainnet] {
            let mut sess = WalletSessionService::new(&wallet_path, net)
                .unlock(&alice_pin)
                .expect("unlock");
            let genesis_addr = xcr_sdk::account_keypair(sess.network_seed()).address();
            sess.save_account_binding(&xcr_sdk::RotatedAccountBinding {
                account_address: genesis_addr,
                active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
                generation: 1,
            })
            .expect("save in-place slh-dsa-256s binding");
        }

        // Revision 2 AFTER in-place rotation must NOT self-lockout against revision 1's owner key!
        let rev2 = set_reward_split_policy(layout, &alice_pin, "@alice.xcr=80,@bob.xcr=20")
            .expect("rev 2 after in-place SLH-DSA-256s rotation must succeed");
        assert!(rev2.contains("revision 2"));

        let testnet_dir = layout.node_dir_for_network("testnet");
        let pol = xcr_console_node::load_reward_policy_from_dir(&testnet_dir)
            .unwrap()
            .expect("rev 2 testnet policy");
        let testnet_sess = WalletSessionService::new(&wallet_path, NetworkProfile::TestnetBeta)
            .unlock(&alice_pin)
            .unwrap();
        let expected_genesis_pk =
            xcr_sdk::account_keypair(testnet_sess.network_seed()).public_key();
        assert_eq!(pol.revision, 2);
        assert_eq!(
            pol.owner_pubkey, expected_genesis_pk,
            "policy owner_pubkey must remain genesis_pk matching xcr-node [C-C07]"
        );

        // Staged Mainnet policy must also carry Mainnet genesis_pk (not rotated SLH-DSA pubkey):
        let staged_bytes = xcr_secrets::read_owner_only_file(
            &testnet_dir.join(xcr_console_node::MAINNET_STAGED_PAY_TO_POLICY_FILE),
        )
        .unwrap();
        let staged_domain = String::from_utf8(
            xcr_secrets::read_owner_only_file(
                &testnet_dir.join(xcr_console_node::MAINNET_STAGED_PAY_TO_POLICY_DOMAIN_FILE),
            )
            .unwrap(),
        )
        .unwrap();
        let staged =
            xcr_console_node::verify_staged_mainnet_policy(&staged_bytes, &staged_domain).unwrap();
        let mainnet_sess = WalletSessionService::new(&wallet_path, NetworkProfile::Mainnet)
            .unlock(&alice_pin)
            .unwrap();
        let expected_mainnet_genesis_pk =
            xcr_sdk::account_keypair(mainnet_sess.network_seed()).public_key();
        assert_eq!(staged.owner_pubkey, expected_mainnet_genesis_pk);
        assert_eq!(staged.revision, 2);
    }

    #[test]
    fn duress_pin_cannot_read_or_overwrite_reward_split_policy() {
        let tmp = xcr_console_node::TempLayout::new("pol-s1-12-duress");
        let layout = &tmp.layout;
        let real_pass = "duress-pol-real-99";
        let decoy_pass = "duress-pol-decoy-88";
        let _alice = create_profile_wallet(layout, Some("@alice.xcr"), real_pass, false)
            .expect("create wallet");
        let wallet_path = active_wallet_path(layout);

        let mut decoy_raw = xcr_sdk::new_master_seed();
        let decoy_words = xcr_sdk::encode_mnemonic_24(&decoy_raw);
        xcr_secrets::zeroize_bytes(&mut decoy_raw);
        xcr_wallet::duress_pin::set_duress_pin(
            &wallet_path,
            real_pass,
            decoy_pass,
            Some(&decoy_words),
        )
        .expect("install duress decoy slot");

        let real_pin = ZeroizingPassphrase::new(real_pass.to_owned());
        let decoy_pin = ZeroizingPassphrase::new(decoy_pass.to_owned());
        let policy_path = layout.node_dir().join("pay_to.policy");

        // 1. Before any policy exists: duress PIN MUST isolate into decoy scratch dir (returning a
        //    plausible normal response with ZERO decoy-only oracle text) without creating `pay_to.policy`.
        let decoy_msg_1 = set_reward_split_policy(layout, &decoy_pin, "@decoy.xcr=100")
            .expect("HI-30: decoy policy save must behave plausibly without oracle refusal");
        assert!(
            decoy_msg_1.contains("Saved owner-signed reward policy")
                && decoy_msg_1.contains("@decoy.xcr"),
            "unexpected decoy message: {decoy_msg_1}"
        );
        assert!(
            !policy_path.exists(),
            "duress PIN must never create primary pay_to.policy"
        );

        // 2. Owner saves a real policy; duress PIN MUST NOT overwrite, alter, or leak it.
        set_reward_split_policy(layout, &real_pin, "@alice.xcr=60,@bob.xcr=40")
            .expect("real owner saves policy");
        let owner_policy_bytes =
            xcr_secrets::read_owner_only_file(&policy_path).expect("read owner pay_to.policy");
        let decoy_msg_2 = set_reward_split_policy(layout, &decoy_pin, "@decoy.xcr=100")
            .expect("HI-30: decoy policy update must isolate cleanly");
        assert!(
            !decoy_msg_2.contains("@alice.xcr") && !decoy_msg_2.contains("@bob.xcr"),
            "decoy response must never leak primary reward targets: {decoy_msg_2}"
        );
        assert_eq!(
            xcr_secrets::read_owner_only_file(&policy_path).unwrap(),
            owner_policy_bytes,
            "pay_to.policy bytes must remain untouched after duress attempt"
        );

        // 3. Even if `pay_to.policy` is corrupt on disk, duress PIN MUST NOT read or fail on it
        // (proving decoy isolation short-circuits before touching `layout.node_dir()/pay_to.policy`).
        xcr_secrets::write_owner_only_file(&policy_path, b"corrupt-policy-bytes").unwrap();
        let decoy_msg_3 = set_reward_split_policy(layout, &decoy_pin, "@decoy.xcr=100")
            .expect("duress PIN must not read/parse corrupt primary pay_to.policy");
        assert!(decoy_msg_3.contains("Saved owner-signed reward policy"));
        assert_eq!(
            xcr_secrets::read_owner_only_file(&policy_path).unwrap(),
            b"corrupt-policy-bytes"
        );
    }

    #[test]
    fn rotated_account_device_pairing_pins_signing_key_sender_and_roundtrips() {
        let src_tmp = xcr_console_node::TempLayout::new("pair-s1-09-rot-src");
        let dst_scoped_tmp = xcr_console_node::TempLayout::new("pair-s1-09-rot-dst-scoped");
        let dst_full_tmp = xcr_console_node::TempLayout::new("pair-s1-09-rot-dst-full");
        let dst_bad_pin_tmp = xcr_console_node::TempLayout::new("pair-s1-09-rot-dst-bad");

        let src_layout = &src_tmp.layout;
        let pass = "rotated-pair-pass-99";
        let created = create_profile_wallet(src_layout, Some("@sam.xcr"), pass, false)
            .expect("create source wallet");
        let src_pin = ZeroizingPassphrase::new(pass.to_owned());
        let src_wallet = active_wallet_path(src_layout);
        let net = src_layout.network_profile();

        // Rotate source account in-place to HybridMlDsa87 (`account_address == genesis_addr`,
        // active signing key == HybridMlDsa87 whose `to_address()` differs from `genesis_addr`).
        let mut src_sess = WalletSessionService::new(&src_wallet, net)
            .unlock(&src_pin)
            .expect("unlock source");
        let genesis_addr = xcr_sdk::account_keypair(src_sess.network_seed()).address();
        src_sess
            .save_account_binding(&xcr_sdk::RotatedAccountBinding {
                account_address: genesis_addr,
                active_scheme: xcr_crypto::SignatureScheme::HybridMlDsa87,
                generation: 1,
            })
            .expect("save HybridMlDsa87 binding");
        let rotated_active = WalletSessionService::new(&src_wallet, net)
            .unlock(&src_pin)
            .unwrap()
            .active_account();
        assert_eq!(rotated_active.address, genesis_addr);
        let expected_signing_addr =
            xcr_crypto::format_payable_address(&rotated_active.public_key().to_address());
        assert_ne!(
            expected_signing_addr, created.address,
            "in-place rotated signing key address must differ from genesis account address"
        );

        // 1. Default scoped companion grant pairing on rotated account:
        let rx_scoped = DevicePairingReceiver::new();
        let req_scoped = rx_scoped.request_uri();
        let words_scoped = rx_scoped.verification_words();
        let approved = approve_device_pairing_for_active_wallet(
            src_layout,
            &src_pin,
            &req_scoped,
            words_scoped,
        )
        .expect("approve rotated scoped pairing");
        assert!(approved.scoped_grant);
        assert_eq!(approved.sender_address, expected_signing_addr);
        assert_eq!(approved.account_address, created.address);
        assert_ne!(approved.sender_address, approved.account_address);

        let paired_msg = complete_device_pairing_into_profile(
            &dst_scoped_tmp.layout,
            rx_scoped,
            &approved.bundle_uri,
            &approved.confirmation_words,
            Some(&approved.sender_address),
            None,
            "companion-pin-77",
            false,
        )
        .expect("pair-receive --sender <approved.sender_address> must succeed on rotated account");
        assert!(
            paired_msg.contains(&expected_signing_addr),
            "msg={paired_msg}"
        );

        // Verify persisted LimitedKeyGrant sidecar targets the rotated account (`genesis_addr`)
        // and was signed by the rotated HybridMlDsa87 keypair (`S1-09`):
        struct SingleRotatedKey {
            addr: xcr_primitives::Address,
            pk: xcr_crypto::PublicKey,
        }
        impl xcr_contracts::key_rotation::AccountKeys for SingleRotatedKey {
            fn key_record(
                &self,
                account: &xcr_primitives::Address,
            ) -> Option<xcr_contracts::key_rotation::KeyRecord> {
                (*account == self.addr).then_some(xcr_contracts::key_rotation::KeyRecord {
                    generation: 1,
                    active_pubkey: self.pk,
                    escape_root: None,
                    escape_signed_only: false,
                })
            }
        }
        let dst_wallet = active_wallet_path(&dst_scoped_tmp.layout);
        let grant_path = SidecarKind::PairedGrant.path_for(&dst_wallet, net);
        let grant_uri =
            String::from_utf8(xcr_secrets::read_owner_only_file(&grant_path).unwrap()).unwrap();
        let chain = net.chain_domain();
        assert!(
            xcr_sdk::LimitedKeyGrant::from_uri(&chain, grant_uri.trim()).is_none(),
            "stateless NotRotated verification must reject grant signed by rotated key"
        );
        let grant_hex = grant_uri
            .trim()
            .strip_prefix(xcr_sdk::LimitedKeyGrant::PREFIX)
            .expect("grant prefix");
        let grant_raw = xcr_sdk::hex_decode(grant_hex).expect("grant hex");
        let rotated_keys = SingleRotatedKey {
            addr: genesis_addr,
            pk: rotated_active.public_key(),
        };
        let grant = xcr_sdk::LimitedKeyGrant::from_bytes_in(&rotated_keys, &chain, &grant_raw)
            .expect("decode persisted rotated LimitedKeyGrant");
        assert_eq!(grant.owner, genesis_addr);
        assert_eq!(grant.owner_pubkey, rotated_active.public_key());

        // 2. Pinning the old account address instead of `approved.sender_address` MUST fail with
        // UnexpectedSender (proving why `sender_address` must be `sender_pubkey.to_address()`):
        let rx_bad = DevicePairingReceiver::new();
        let req_bad = rx_bad.request_uri();
        let words_bad = rx_bad.verification_words();
        let approved_bad =
            approve_device_pairing_for_active_wallet(src_layout, &src_pin, &req_bad, words_bad)
                .unwrap();
        assert!(
            complete_device_pairing_into_profile(
                &dst_bad_pin_tmp.layout,
                rx_bad,
                &approved_bad.bundle_uri,
                &approved_bad.confirmation_words,
                Some(&approved_bad.account_address),
                None,
                "bad-pin-88",
                false,
            )
            .is_err(),
            "pinning genesis account address on a rotated signing key must fail UnexpectedSender"
        );

        // 3. Explicit `--full-seed` pairing also pins cleanly on an SLH-DSA-256s rotated account:
        let mut slh_sess = WalletSessionService::new(&src_wallet, net)
            .unlock(&src_pin)
            .unwrap();
        slh_sess
            .save_account_binding(&xcr_sdk::RotatedAccountBinding {
                account_address: genesis_addr,
                active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
                generation: 2,
            })
            .expect("save SLH-DSA-256s binding");
        let slh_active = WalletSessionService::new(&src_wallet, net)
            .unlock(&src_pin)
            .unwrap()
            .active_account();
        let expected_slh_signing_addr =
            xcr_crypto::format_payable_address(&slh_active.public_key().to_address());
        assert_ne!(expected_slh_signing_addr, created.address);

        let rx_full = DevicePairingReceiver::new();
        let req_full = rx_full.request_uri();
        let words_full = rx_full.verification_words();
        let approved_full = approve_device_pairing_full_seed_for_active_wallet(
            src_layout, &src_pin, &req_full, words_full,
        )
        .expect("approve rotated SLH-DSA-256s full-seed pairing");
        assert!(!approved_full.scoped_grant);
        assert_eq!(approved_full.sender_address, expected_slh_signing_addr);
        assert_eq!(approved_full.account_address, created.address);
        let full_msg = complete_device_pairing_into_profile(
            &dst_full_tmp.layout,
            rx_full,
            &approved_full.bundle_uri,
            &approved_full.confirmation_words,
            Some(&approved_full.sender_address),
            None,
            "full-pin-99",
            false,
        )
        .expect("full-seed pair-receive --sender must succeed on SLH-DSA-256s rotated account");
        assert!(
            full_msg.contains(&expected_slh_signing_addr),
            "msg={full_msg}"
        );

        // 4. HI-34: Replacing an existing profile via `complete_device_pairing_into_profile(..., replace=true)`
        //    MUST wipe its stale `wallets/state/<slug>` directory (old swap secrets / offline books):
        let dst_state = crate::profiles::active_profile_state_dir(&dst_full_tmp.layout).unwrap();
        let stale_swap = dst_state.join("swap_secrets.dat");
        xcr_secrets::write_owner_only_file(&stale_swap, b"old-paired-swap-secret").unwrap();
        assert!(stale_swap.is_file());
        let rx_replace = DevicePairingReceiver::new();
        let approved_replace = approve_device_pairing_for_active_wallet(
            src_layout,
            &src_pin,
            &rx_replace.request_uri(),
            rx_replace.verification_words(),
        )
        .unwrap();
        complete_device_pairing_into_profile(
            &dst_full_tmp.layout,
            rx_replace,
            &approved_replace.bundle_uri,
            &approved_replace.confirmation_words,
            Some(&approved_replace.sender_address),
            None,
            "full-pin-replace-100",
            true,
        )
        .expect("pairing overwrite with replace=true");
        assert!(
            !dst_state.exists(),
            "HI-34: pairing replace=true must wipe stale wallets/state/<slug>"
        );
    }

    #[test]
    fn pairing_verifies_rotated_account_address_via_live_node_get_key_record() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse};

        let src_tmp = xcr_console_node::TempLayout::new("pair-w2p3-src");
        let dst_tmp = xcr_console_node::TempLayout::new("pair-w2p3-dst");
        let pass = "pair-w2p3-pass-99";
        let _w = create_profile_wallet(&src_tmp.layout, Some("@rotpair.xcr"), pass, false).unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let src_wallet = active_wallet_path(&src_tmp.layout);
        let net = src_tmp.layout.network_profile();

        let mut sess = WalletSessionService::new(&src_wallet, net)
            .unlock(&pin)
            .unwrap();
        let genesis_addr = xcr_sdk::account_keypair(sess.network_seed()).address();
        sess.save_account_binding(&xcr_sdk::RotatedAccountBinding {
            account_address: genesis_addr,
            active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
            generation: 1,
        })
        .unwrap();
        let rotated_pk = WalletSessionService::new(&src_wallet, net)
            .unlock(&pin)
            .unwrap()
            .active_account()
            .public_key();

        let rx = DevicePairingReceiver::new();
        let approved = approve_device_pairing_for_active_wallet(
            &src_tmp.layout,
            &pin,
            &rx.request_uri(),
            rx.verification_words(),
        )
        .unwrap();

        // Bind a mock local node on `dst_tmp.layout` serving authentic `GetKeyRecord(genesis_addr)`:
        dst_tmp.layout.ensure_dirs().unwrap();
        let mut server =
            DatagramEndpoint::bind_loopback(0xc6d3, Duration::from_millis(25)).unwrap();
        let port = server.local_addr().port();
        let _lock = xcr_console_node::try_acquire_node_lock(&dst_tmp.layout.node_dir()).unwrap();
        xcr_secrets::write_owner_only_file(
            &xcr_console_node::layout::bound_port_file(&dst_tmp.layout.node_dir()),
            format!("{port}\n").as_bytes(),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                if let NodeRpcRequest::GetKeyRecord { account } = req {
                    assert_eq!(account, genesis_addr);
                    let resp = NodeRpcResponse::KeyRecordInfo {
                        account,
                        record: Some(xcr_contracts::key_rotation::KeyRecord {
                            generation: 1,
                            active_pubkey: rotated_pk,
                            escape_root: None,
                            escape_signed_only: false,
                        }),
                    };
                    let _ =
                        server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            }
        });

        // With live local node serving on-chain `GetKeyRecord`, pinning the persistent rotated
        // `approved.account_address` succeeds via `cli_complete_device_pairing_into_wallet_verified`!
        let msg = complete_device_pairing_into_profile(
            &dst_tmp.layout,
            rx,
            &approved.bundle_uri,
            &approved.confirmation_words,
            Some(&approved.account_address),
            None,
            "verified-pin-88",
            false,
        )
        .expect("on-chain GetKeyRecord verifies rotated sender account address");
        assert!(msg.contains("Paired wallet"), "msg={msg}");

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }
}
