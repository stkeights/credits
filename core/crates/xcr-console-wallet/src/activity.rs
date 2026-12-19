// SPDX-License-Identifier: Apache-2.0
//! Local AEAD-encrypted wallet activity log (`<wallet>.history`) and decrypted stealth memo feed
//! with strict terminal-escape sanitization (`sanitize_terminal_text`).

use std::path::Path;

use xcr_consensus::NetworkProfile;
use xcr_console_node::Layout;
use xcr_console_sys::sanitize_terminal_text;
use xcr_sdk::{ActivityEntry, EncryptedActivityLog, SlotRole, ZeroizingPassphrase, ZeroizingSeed};
use xcr_types::{Amount, BITS_PER_CREDIT};

use crate::ops::{open_wallet_for_layout, with_network_lock};
use crate::passphrase::PIN_REFUSED;
use crate::profiles::active_wallet_path;

/// Reads up to `limit` recent activity lines (newest first) from the wallet's AEAD-encrypted
/// `<wallet>.history` log plus any live unclaimed stealth outputs on the local node, sanitizing
/// every string through [`sanitize_terminal_text`].
///
/// Unlocks the wallet ONCE via [`xcr_wallet::load_master_seed_with_role_zeroizing`]. Under a
/// duress PIN (`SlotRole::Decoy`), never reads the real wallet's `<wallet>.history` sidecar (`H3`).
/// Returns `Ok(Vec::new())` when the wallet has no recorded activity yet.
pub fn recent_activity_lines(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
    limit: usize,
) -> Result<Vec<String>, String> {
    let wallet = open_wallet_for_layout(layout, pin)?;
    let (master, role) = xcr_wallet::load_master_seed_with_role_zeroizing(&wallet)
        .map_err(|_| PIN_REFUSED.to_owned())?;
    recent_activity_lines_with_seed(layout, &master, role, limit)
}

/// Zero-Argon2id cached-session variant of [`recent_activity_lines`], taking a pre-unlocked
/// master seed and [`SlotRole`] (`C3` & `H3`).
pub fn recent_activity_lines_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
    limit: usize,
) -> Result<Vec<String>, String> {
    if limit == 0 {
        return Ok(Vec::new());
    }

    let network = layout.network_profile();
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), network);
    let wallet_path = active_wallet_path(layout);

    // H3: Under a duress decoy PIN, never read or expose the real wallet's `.history` sidecar.
    let entries: Vec<ActivityEntry> = if role.is_decoy() {
        Vec::new()
    } else {
        let history_path = xcr_wallet::sidecar_path_for_network(&wallet_path, network, "history");
        EncryptedActivityLog::load(&history_path, keys.as_bytes())
            .entries()
            .to_vec()
    };

    let mut lines = Vec::new();

    // Best-effort live scan for unclaimed stealth outputs (with decrypted memos) when local node is online:
    if let Ok(addr) = xcr_console_node::local_rpc(layout)
        && let Ok((_scanned, live_matches)) = with_network_lock(network, || {
            xcr_wallet::cli_scan_and_claim_stealth_v2_with_seed(keys.as_bytes(), addr, false, None)
        })
    {
        for (one_time_addr, amt, _claimed, _bal, dec_memo) in live_matches.into_iter().rev() {
            if lines.len() >= limit {
                break;
            }
            let short_ref = one_time_addr.short_hex();
            let already_logged = entries.iter().any(|e| e.reference == short_ref);
            if !already_logged {
                let memo_clean = dec_memo
                    .as_deref()
                    .map(sanitize_terminal_text)
                    .unwrap_or_default();
                let line = if memo_clean.is_empty() {
                    format!(
                        "[pending stealth] +{}  ref {}",
                        format_exact_xcr(amt),
                        sanitize_terminal_text(&short_ref)
                    )
                } else {
                    format!(
                        "[pending stealth] +{}  ref {}  memo: \"{}\"",
                        format_exact_xcr(amt),
                        sanitize_terminal_text(&short_ref),
                        memo_clean
                    )
                };
                lines.push(sanitize_terminal_text(&line));
            }
        }
    }

    for entry in entries.iter().rev() {
        if lines.len() >= limit {
            break;
        }
        lines.push(format_sanitized_activity_entry(entry));
    }

    Ok(lines)
}

fn format_sanitized_activity_entry(entry: &ActivityEntry) -> String {
    let ts = if entry.timestamp_unix == 0 {
        "local".to_owned()
    } else {
        xcr_sdk::format_utc_minute(entry.timestamp_unix)
    };
    let clean_kind = sanitize_terminal_text(&entry.kind);
    let (verb, sign) = match clean_kind.as_str() {
        "sent" | "voucher_out" => ("Sent", "-"),
        "received" | "voucher_in" => ("Received", "+"),
        "moved_to_new_wallet" => ("Moved out", "-"),
        "moved_from_old_wallet" => ("Moved in", "+"),
        "to_private_balance" => ("Shielded", "•"),
        other if !other.is_empty() => (other, "•"),
        _ => ("Activity", "•"),
    };

    let clean_ref = sanitize_terminal_text(&entry.reference);
    let short_ref = if clean_ref.chars().count() > 16 {
        let prefix: String = clean_ref.chars().take(12).collect();
        format!("{prefix}…")
    } else {
        clean_ref
    };

    let clean_memo = sanitize_terminal_text(&entry.memo);
    let mut line = format!("{ts}  {verb} {sign}{}", format_exact_xcr(entry.amount));
    if !short_ref.is_empty() {
        line.push_str(&format!("  ref {short_ref}"));
    }
    if !clean_memo.is_empty() {
        line.push_str(&format!("  memo: \"{clean_memo}\""));
    }
    sanitize_terminal_text(&line)
}

/// Appends an entry to `<wallet>.history` if no entry with the same `(kind, reference)` exists yet.
/// No-op when `role.is_decoy()` so a duress session never reads or overwrites the real wallet's
/// `<wallet>.history` sidecar (`H3`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn append_history_dedup(
    wallet_path: &Path,
    network: NetworkProfile,
    net_seed: &[u8; 32],
    role: SlotRole,
    kind: &str,
    amount: Amount,
    reference: &str,
    memo: &str,
) {
    if role.is_decoy() {
        return;
    }
    let history_path = xcr_wallet::sidecar_path_for_network(wallet_path, network, "history");
    let existing = EncryptedActivityLog::load(&history_path, net_seed);
    if existing
        .entries()
        .iter()
        .any(|e| e.kind == kind && !reference.is_empty() && e.reference == reference)
    {
        return;
    }
    EncryptedActivityLog::append_and_persist(
        &history_path,
        net_seed,
        kind,
        amount,
        reference,
        memo,
    );
}

fn format_exact_xcr(amount: Amount) -> String {
    let bits = amount.bits();
    format!(
        "{}.{:012} XCR",
        bits / BITS_PER_CREDIT,
        bits % BITS_PER_CREDIT
    )
}
