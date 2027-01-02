// SPDX-License-Identifier: AGPL-3.0-only
//! Local AEAD-encrypted segmented wallet activity log (`<wallet>.history` rolling 4 MiB segments,
//! `[S5-E7]`, `[S5-C3]`) and streaming decrypted stealth memo feed with strict terminal-escape
//! sanitization (`sanitize_terminal_text`).

use std::fs;
use std::path::Path;

use xcr_consensus::NetworkProfile;
use xcr_console_node::Layout;
use xcr_console_sys::sanitize_terminal_text;
use xcr_primitives::{Amount, BITS_PER_CREDIT};
use xcr_sdk::{
    ActivityEntry, EncryptedActivityLog, EncryptedSegmentedLog, SlotRole, ZeroizingPassphrase,
    ZeroizingSeed,
};
use xcr_wallet::stealth::StealthScanOptions;

use crate::profiles::active_wallet_path;
use crate::session_service::WalletSessionService;

/// Bounded tail window inspected for duplicate `(kind, reference)` suppression on append so
/// appends remain strictly `O(1)` even when the segmented history holds 100,000+ entries.
const DEDUP_TAIL_WINDOW: usize = 256;

/// Storage metrics for the wallet's rolling AEAD-encrypted segmented activity log
/// (`[S5-E7]`, `[S5-C3]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActivityLogStats {
    pub total_entries: u64,
    pub segment_count: usize,
    pub total_bytes: u64,
}

/// Counts total authenticated activity entries across rolling segmented (and any legacy
/// monolithic) history files for the active wallet (`[S5-E7]`, `[S5-C3]`).
///
/// Under a duress decoy PIN (`SlotRole::Decoy`), always returns `Ok(0)` without reading disk.
pub fn activity_history_count(layout: &Layout, pin: &ZeroizingPassphrase) -> Result<u64, String> {
    let session = WalletSessionService::for_layout(layout).unlock(pin)?;
    let master = ZeroizingSeed::new(*session.master_seed());
    activity_history_count_with_seed(layout, &master, session.role())
}

/// Zero-Argon2id cached-session variant of [`activity_history_count`] (`[S5-E7]`, `[S5-C3]`).
pub fn activity_history_count_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
) -> Result<u64, String> {
    if role.is_decoy() {
        return Ok(0);
    }
    let network = layout.network_profile();
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), network);
    let wallet_path = active_wallet_path(layout);
    let history_path = xcr_wallet::sidecar_path_for_network(&wallet_path, network, "history");
    EncryptedActivityLog::total_entries_checked(&history_path, keys.as_bytes())
        .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

/// Returns entry count, rolling segment count, and total encrypted byte footprint for the active
/// wallet's segmented activity history via [`EncryptedActivityLog::open_segmented_log`] and
/// [`EncryptedActivityLog::total_entries_checked`] (`[S5-E7]`, `[S5-C3]`).
///
/// Under `SlotRole::Decoy` or when no history exists yet, returns zero stats without creating any
/// sidecar or lock files on disk.
pub fn activity_history_stats_with_seed(
    layout: &Layout,
    master_seed: &ZeroizingSeed,
    role: SlotRole,
) -> Result<ActivityLogStats, String> {
    if role.is_decoy() {
        return Ok(ActivityLogStats::default());
    }
    let network = layout.network_profile();
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), network);
    let wallet_path = active_wallet_path(layout);
    let history_path = xcr_wallet::sidecar_path_for_network(&wallet_path, network, "history");

    let total_entries = EncryptedActivityLog::total_entries_checked(&history_path, keys.as_bytes())
        .map_err(|e| sanitize_terminal_text(&e.to_string()))?;

    let mut segment_count = 0usize;
    let mut total_bytes = 0u64;

    if EncryptedSegmentedLog::has_segments(&history_path) {
        let seg_log = EncryptedActivityLog::open_segmented_log(&history_path, keys.as_bytes())
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        segment_count = seg_log
            .segment_paths()
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?
            .len();
        total_bytes = seg_log
            .total_bytes()
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
    }
    if let Ok(meta) = fs::symlink_metadata(&history_path)
        && meta.is_file()
    {
        segment_count = segment_count.saturating_add(1);
        total_bytes = total_bytes.saturating_add(meta.len());
    }

    Ok(ActivityLogStats {
        total_entries,
        segment_count,
        total_bytes,
    })
}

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
    let session = WalletSessionService::for_layout(layout).unlock(pin)?;
    let master = ZeroizingSeed::new(*session.master_seed());
    recent_activity_lines_with_seed(layout, &master, session.role(), limit)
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
    // S5-E7 / S5-C3: Read ONLY the bounded authenticated tail in O(limit) I/O from rolling 4 MiB
    // AEAD segments without loading the full multi-year history or swallowing corruption errors.
    let entries: Vec<ActivityEntry> = if role.is_decoy() {
        Vec::new()
    } else {
        let history_path = xcr_wallet::sidecar_path_for_network(&wallet_path, network, "history");
        let tail_window = limit.max(64);
        EncryptedActivityLog::read_tail_checked(&history_path, keys.as_bytes(), tail_window)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?
    };

    let mut lines = Vec::new();

    // Best-effort live streaming compact-header scan for unclaimed stealth outputs (with decrypted
    // memos) when local node is online. Delegated through `StealthSyncEngine` on an explicit
    // `WalletSession` so scan-only UI refreshes honor rotated accounts, enforce `MAX_STEALTH_SCAN_PAGES`,
    // isolate `SlotRole::Decoy`, and never silently skip unclaimed hits (`[S5-E3]`, `[S5-H6]`).
    if let Ok(addr) = xcr_console_node::local_rpc(layout) {
        let svc = WalletSessionService::new(&wallet_path, network);
        let mut session = svc
            .session_from_network_seed(keys.as_bytes(), role, false)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        let existing_cursor = svc
            .session_from_network_seed(keys.as_bytes(), role, true)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?
            .load_stealth_cursor(addr);
        session
            .save_stealth_cursor(addr, existing_cursor)
            .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        if let Ok((_scanned, _next_seq, live_matches)) =
            session
                .stealth_engine()
                .scan_and_claim(addr, false, &StealthScanOptions::default())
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

/// Appends an entry in `O(1)` to the wallet's rolling 4 MiB AEAD-encrypted segmented history log
/// (`<wallet>.history.seg.*`) if no entry with the same `(kind, reference)` appears in the recent
/// authenticated tail (`[S5-E7]`, `[S5-C3]`).
///
/// No-op when `role.is_decoy()` so a duress session never reads or overwrites the real wallet's
/// `<wallet>.history` sidecars (`H3`). Never silently drops I/O or AEAD authentication errors.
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
) -> Result<(), String> {
    if role.is_decoy() {
        return Ok(());
    }
    let history_path = xcr_wallet::sidecar_path_for_network(wallet_path, network, "history");
    if !reference.is_empty() {
        let recent =
            EncryptedActivityLog::read_tail_checked(&history_path, net_seed, DEDUP_TAIL_WINDOW)
                .map_err(|e| sanitize_terminal_text(&e.to_string()))?;
        if recent
            .iter()
            .any(|e| e.kind == kind && e.reference == reference)
        {
            return Ok(());
        }
    }
    EncryptedActivityLog::try_append_and_persist(
        &history_path,
        net_seed,
        kind,
        amount,
        reference,
        memo,
    )
    .map_err(|e| sanitize_terminal_text(&e.to_string()))
}

fn format_exact_xcr(amount: Amount) -> String {
    let bits = amount.bits();
    format!(
        "{}.{:012} XCR",
        bits / BITS_PER_CREDIT,
        bits % BITS_PER_CREDIT
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use xcr_console_node::TempLayout;
    use xcr_primitives::Amount;

    use crate::ops::{create_wallet, unlock_active_wallet};

    #[test]
    fn segmented_activity_log_exceeds_16_mib_and_10000_entries_without_draining_or_decoy_leak() {
        let tmp = TempLayout::new("seg-activity-s5");
        let layout = &tmp.layout;
        let real_pass = "segmented-history-pass-1";
        let decoy_pass = "decoy-history-pass-99";

        let _w = create_wallet(layout, real_pass, false).expect("create wallet");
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
        let (real_master, real_role, _, _) = unlock_active_wallet(layout, &real_pin).unwrap();
        let (decoy_master, decoy_role, _, _) = unlock_active_wallet(layout, &decoy_pin).unwrap();
        assert!(!real_role.is_decoy());
        assert!(decoy_role.is_decoy());

        let network = layout.network_profile();
        let real_net =
            xcr_sdk::wallet_keys::network_seed_zeroizing(real_master.as_bytes(), network);
        let history_path = xcr_wallet::sidecar_path_for_network(&wallet_path, network, "history");

        // Write 10,050 authenticated activity entries (~1.8 KiB memo each => > 18 MiB across
        // >= 5 rolling 4 MiB segments) directly through `EncryptedActivityLog::open_segmented_log`,
        // surpassing BOTH the legacy 10,000-entry silent-drain cap ([S5-C3]) AND the 16 MiB
        // monolithic owner-only ceiling ([S5-E7])!
        const TOTAL_BULK: usize = 10_050;
        let pad_memo = "M".repeat(1_800);
        let seg_log =
            EncryptedActivityLog::open_segmented_log(&history_path, real_net.as_bytes()).unwrap();
        let mut encoded_batch: Vec<Vec<u8>> = Vec::with_capacity(TOTAL_BULK);
        for i in 0..TOTAL_BULK {
            let mut pt = Vec::with_capacity(1_900);
            let ts: u64 = 1_800_000_000 + i as u64;
            let amt = Amount::from_bits((i as u128 + 1) * BITS_PER_CREDIT);
            let kind = b"received";
            let reference = format!("tx_seg_{i:06}");
            let memo = format!("entry-{i:06} {pad_memo}");
            pt.extend_from_slice(&ts.to_le_bytes());
            pt.extend_from_slice(&amt.bits().to_le_bytes());
            pt.extend_from_slice(&(kind.len() as u32).to_le_bytes());
            pt.extend_from_slice(kind);
            pt.extend_from_slice(&(reference.len() as u32).to_le_bytes());
            pt.extend_from_slice(reference.as_bytes());
            pt.extend_from_slice(&(memo.len() as u32).to_le_bytes());
            pt.extend_from_slice(memo.as_bytes());
            encoded_batch.push(pt);
        }
        let refs: Vec<&[u8]> = encoded_batch.iter().map(Vec::as_slice).collect();
        seg_log.append_batch(&refs).expect("batch append >18 MiB");
        for buf in &mut encoded_batch {
            xcr_secrets::zeroize_vec(buf);
        }

        // Now perform an O(1) deduplicated append via `append_history_dedup` (and verify a repeat
        // with the same `(kind, reference)` is suppressed without rewriting the whole log!):
        append_history_dedup(
            &wallet_path,
            network,
            real_net.as_bytes(),
            real_role,
            "sent",
            Amount::from_credits(42).unwrap(),
            "tx_latest_tail",
            "final segmented entry",
        )
        .expect("O(1) segmented append");
        append_history_dedup(
            &wallet_path,
            network,
            real_net.as_bytes(),
            real_role,
            "sent",
            Amount::from_credits(42).unwrap(),
            "tx_latest_tail",
            "final segmented entry",
        )
        .expect("duplicate suppressed cleanly");

        let count = activity_history_count_with_seed(layout, &real_master, real_role).unwrap();
        assert_eq!(
            count,
            (TOTAL_BULK + 1) as u64,
            "segmented history must preserve all >10,000 entries with zero drain"
        );
        let stats = activity_history_stats_with_seed(layout, &real_master, real_role).unwrap();
        assert_eq!(stats.total_entries, (TOTAL_BULK + 1) as u64);
        assert!(
            stats.segment_count >= 5,
            "expected >= 5 rolling 4 MiB segments, got {}",
            stats.segment_count
        );
        assert!(
            stats.total_bytes > 16 * 1024 * 1024,
            "expected > 16 MiB total segmented history, got {} bytes",
            stats.total_bytes
        );

        // `recent_activity_lines_with_seed` reads ONLY the tail in O(limit) without hitting 16 MiB!
        let tail = recent_activity_lines_with_seed(layout, &real_master, real_role, 3).unwrap();
        assert_eq!(tail.len(), 3);
        assert!(
            tail[0].contains("Sent -42.000000000000 XCR")
                && tail[0].contains("final segmented entry"),
            "tail[0]={}",
            tail[0]
        );
        assert!(tail[1].contains("entry-010049"), "tail[1]={}", tail[1]);
        assert!(tail[2].contains("entry-010048"), "tail[2]={}", tail[2]);

        // Decoy session sees zero history, zero count, and zero storage stats:
        assert!(
            recent_activity_lines_with_seed(layout, &decoy_master, decoy_role, 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            activity_history_count_with_seed(layout, &decoy_master, decoy_role).unwrap(),
            0
        );
        assert_eq!(
            activity_history_stats_with_seed(layout, &decoy_master, decoy_role).unwrap(),
            ActivityLogStats::default()
        );
    }

    #[test]
    fn recent_activity_uses_rotated_account_address_for_stealth_cursor() {
        use std::sync::Arc;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse};
        use xcr_sdk::RotatedAccountBinding;

        let tmp = TempLayout::new("activity-rotated-cursor");
        let layout = &tmp.layout;
        let pass = "rotated-cursor-pass-1";
        let _w = create_wallet(layout, pass, false).expect("create wallet");
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let (master, role, _, genesis_addr) = unlock_active_wallet(layout, &pin).unwrap();
        let wallet_path = active_wallet_path(layout);
        let network = layout.network_profile();

        // Persist a rotated account binding targeting a distinct rotated account address,
        // and write `.stealthcursor` bound strictly to that rotated account address at seq=77.
        let rotated_addr = xcr_primitives::Address::from_bytes([0x9c; 32]);
        assert_ne!(rotated_addr, genesis_addr);
        let binding = RotatedAccountBinding {
            account_address: rotated_addr,
            active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
            generation: 2,
        };
        let mut session = WalletSessionService::new(&wallet_path, network)
            .session_from_master_seed(&master, role);
        session
            .save_account_binding(&binding)
            .expect("save rotated accountbinding");

        let cursor_path =
            xcr_wallet::sidecar_path_for_network(&wallet_path, network, "stealthcursor");
        let cursor_bytes = xcr_crypto::custody_codecs::encode_stealth_cursor(&rotated_addr, 77);
        xcr_secrets::write_owner_only_file(&cursor_path, &cursor_bytes)
            .expect("write rotated stealthcursor");

        let mut server =
            DatagramEndpoint::bind_loopback(0xc6a1, Duration::from_millis(25)).unwrap();
        let server_addr = server.local_addr();
        layout.ensure_dirs().unwrap();
        let _node_lock = xcr_console_node::try_acquire_node_lock(&layout.node_dir()).unwrap();
        fs::write(
            xcr_console_node::layout::bound_port_file(&layout.node_dir()),
            format!("{}\n", server_addr.port()),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let seen_from_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
        let seen_bg = Arc::clone(&seen_from_seqs);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let inner = match req {
                    NodeRpcRequest::WithCookie { inner, .. } => *inner,
                    other => other,
                };
                let resp = match inner {
                    NodeRpcRequest::GetStealthOutputsSince { from_seq, .. } => {
                        seen_bg.lock().unwrap().push(from_seq);
                        NodeRpcResponse::StealthOutputsSince {
                            outputs: Vec::new(),
                            next_seq: from_seq,
                            total_seq: from_seq,
                            has_more: false,
                        }
                    }
                    _ => NodeRpcResponse::Error("unexpected".to_owned()),
                };
                let _ = server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let _lines = recent_activity_lines_with_seed(layout, &master, role, 10)
            .expect("recent_activity_lines_with_seed");
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        assert_eq!(
            *seen_from_seqs.lock().unwrap(),
            vec![77],
            "activity stealth scan must resume from rotated account cursor (77), not genesis (0)"
        );
    }
}
