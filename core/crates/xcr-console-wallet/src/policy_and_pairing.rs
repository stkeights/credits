//! Owner-signed node reward-split policies (`pay_to.policy`) and post-quantum `ML-KEM-768`
//! 6-word peer-to-peer device pairing helpers for Credits Console (`IFR-21`).

use std::fs;

use xcr_console_node::Layout;
use xcr_console_sys::sanitize_terminal_text;
use xcr_node::{RewardTargetSpec, SignedRewardPolicy};
use xcr_sdk::{DevicePairingReceiver, ZeroizingPassphrase, ZeroizingSeed};

use crate::passphrase::{PIN_REFUSED, parse_pin, parse_unlock_secret};
use crate::profiles::{active_handle_badge, active_wallet_path, has_active_wallet};

fn open_active_wallet(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<xcr_wallet::WalletFile, String> {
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
        let spec = RewardTargetSpec::handle(target_str, weight).ok_or_else(|| {
            format!(
                "Invalid @handle.xcr in reward split: '{}'.",
                sanitize_terminal_text(target_str)
            )
        })?;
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
/// active wallet. If an existing `pay_to.policy` is already signed by a different owner,
/// [`xcr_node::save_reward_policy_to_dir`] refuses the overwrite (`PermissionDenied`).
pub fn set_reward_split_policy(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    spec_csv: &str,
) -> Result<String, String> {
    let targets = parse_reward_split_spec(spec_csv)?;
    let wallet = open_active_wallet(layout, pin)?;
    let master = ZeroizingSeed::new(
        xcr_wallet::load_master_seed(&wallet).map_err(|_| PIN_REFUSED.to_owned())?,
    );
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let node_dir = layout.node_dir();
    let next_rev = match xcr_node::load_reward_policy_from_dir(&node_dir) {
        Ok(Some(existing)) => existing.revision.saturating_add(1),
        Ok(None) => 1,
        Err(e) => return Err(sanitize_terminal_text(&e.to_string())),
    };
    let policy = SignedRewardPolicy::sign_for_network(
        master.as_bytes(),
        layout.network_profile(),
        next_rev,
        targets,
    )
    .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    xcr_node::save_reward_policy_to_dir(&node_dir, &policy)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    let status = xcr_console_node::status_at(layout);
    Ok(format!(
        "Saved owner-signed reward policy (revision {next_rev}). {}",
        sanitize_terminal_text(&status.reward_line)
    ))
}

/// Approves a new device's `xcrpair1:...` pairing request from the active unlocked wallet after
/// constant-time verification of the 6-word pairing code, returning the `xcrpaired1:...` bundle.
pub fn approve_device_pairing_for_active_wallet(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    request_uri: &str,
    expected_six_words: &str,
) -> Result<String, String> {
    let wallet = open_active_wallet(layout, pin)?;
    let badge = active_handle_badge(layout);
    let clean_hint = badge.as_deref().map(|b| {
        b.split_whitespace()
            .next()
            .unwrap_or(b)
            .trim_start_matches('@')
            .trim_end_matches(".xcr")
    });
    xcr_wallet::cli_approve_device_pairing(
        &wallet,
        request_uri.trim(),
        expected_six_words.trim(),
        clean_hint,
    )
    .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Completes a post-quantum `ML-KEM-768` device pairing on the receiving machine, sealing the
/// transferred seed under `pin` into a named profile (when a handle hint was included or requested)
/// or the active wallet path.
pub fn complete_device_pairing_into_profile(
    layout: &Layout,
    receiver: &DevicePairingReceiver,
    bundle_uri: &str,
    desired_profile: Option<&str>,
    pin: &str,
    replace: bool,
) -> Result<String, String> {
    parse_pin(pin)?;
    layout.ensure_dirs().map_err(|e| e.to_string())?;
    let (seed, handle_hint) = receiver
        .complete(bundle_uri.trim())
        .map_err(sanitize_terminal_text)?;
    let seed = ZeroizingSeed::new(seed);
    let chosen_handle = desired_profile.or(handle_hint.as_deref());

    let target_path = if let Some(raw_h) = chosen_handle {
        let slug = Layout::normalize_profile_name(raw_h).ok_or_else(|| {
            "Invalid paired profile name. Use 3-24 lowercase letters, digits, hyphens, or underscores."
                .to_owned()
        })?;
        layout.set_active_profile(Some(&slug))?;
        layout.profile_wallet_file(&slug)?
    } else {
        active_wallet_path(layout)
    };

    if let Some(parent) = target_path.parent() {
        xcr_sdk::owner_only::ensure_owner_only_dir(parent).map_err(|e| e.to_string())?;
    }
    if fs::symlink_metadata(&target_path).is_ok() {
        if !replace {
            return Err("A wallet already exists for that profile. It was left as it is.".to_owned());
        }
        fs::remove_file(&target_path).map_err(|e| e.to_string())?;
    }

    let wallet = xcr_wallet::WalletFile::with_passphrase(
        &target_path,
        ZeroizingPassphrase::new(pin.to_owned()),
    );
    xcr_wallet::save_wallet_seed(&wallet, seed.as_bytes()).map_err(|e| e.to_string())?;
    if let Some(raw_h) = chosen_handle
        && let Ok(norm) = xcr_wallet::save_pending_handle(&target_path, raw_h)
    {
        let keys = ZeroizingSeed::new(xcr_sdk::network_seed(
            seed.as_bytes(),
            layout.network_profile(),
        ));
        let address =
            xcr_crypto::format_payable_address(&xcr_sdk::account_keypair(keys.as_bytes()).address());
        return Ok(format!(
            "Paired wallet profile @{norm}.xcr ({address})."
        ));
    }
    let keys = ZeroizingSeed::new(xcr_sdk::network_seed(
        seed.as_bytes(),
        layout.network_profile(),
    ));
    let address =
        xcr_crypto::format_payable_address(&xcr_sdk::account_keypair(keys.as_bytes()).address());
    Ok(format!("Paired wallet ({address})."))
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
    let addr = xcr_console_node::local_rpc(layout)?;
    let amount = xcr_sdk::parse_decimal_xcr(amount_str)
        .ok_or_else(|| "Could not read that amount. Use a number such as 1.50.".to_owned())?;
    let wallet = open_active_wallet(layout, pin)?;
    xcr_wallet::set_cli_network(layout.network_profile());
    let resp = xcr_wallet::cli_send_direct_stealth_transfer(&wallet, to.trim(), amount, memo, None, addr)
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    match resp {
        xcr_p2p::NodeRpcResponse::FastPayReceipt { accepted: true, .. } => {
            Ok("Sent privately via 1-RTT direct stealth spend (no public Account link).".to_owned())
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

/// Sends a 1-RTT multi-recipient `BatchFastTransfer` (`1..=8` `recipient=amount` pairs under one
/// hybrid signature, `IFR-12` & `IFR-13`).
pub fn send_batch_payment_csv(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    batch_csv: &str,
    memo: &str,
) -> Result<String, String> {
    let addr = xcr_console_node::local_rpc(layout)?;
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
    xcr_wallet::set_cli_network(layout.network_profile());
    let resp = xcr_wallet::cli_send_batch_fast_transfer(&wallet, &items, None, None, addr)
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
    let addr = xcr_console_node::local_rpc(layout)?;
    let wallet = open_active_wallet(layout, pin)?;
    xcr_wallet::set_cli_network(layout.network_profile());
    let resp = xcr_wallet::cli_cancel_pending_nonce(&wallet, None, addr)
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
        assert!(hijack.is_err(), "guest profile must not overwrite owner policy");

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
        let src_layout = Layout::from_root(&src_dir);
        let dst_layout = Layout::from_root(&dst_dir);

        let created =
            create_profile_wallet(&src_layout, Some("@sam.xcr"), "first-device-99", false)
                .expect("create source wallet");
        let src_pin = ZeroizingPassphrase::new("first-device-99".to_owned());

        let receiver = DevicePairingReceiver::new();
        let req_uri = receiver.request_uri();
        let six_words = receiver.verification_words();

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

        let bundle = approve_device_pairing_for_active_wallet(
            &src_layout,
            &src_pin,
            &req_uri,
            &six_words,
        )
        .expect("approve PQ pairing");

        let paired_msg = complete_device_pairing_into_profile(
            &dst_layout,
            &receiver,
            &bundle,
            None,
            "second-device-77",
            false,
        )
        .expect("complete PQ pairing on new device");
        assert!(paired_msg.contains("@sam.xcr"));
        assert!(paired_msg.contains(&created.address));

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dst_dir);
    }
}
