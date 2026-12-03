// SPDX-License-Identifier: Apache-2.0

//! Clock readings and the small formatters the screens share.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_consensus::MAINNET_GENESIS_ISO8601;

pub(super) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn format_countdown(secs: u64) -> String {
    if secs == 0 {
        return format!("LIVE ({MAINNET_GENESIS_ISO8601})");
    }
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3_600;
    let m = (secs % 3_600) / 60;
    let s = secs % 60;
    format!("{d}d {h:02}h {m:02}m {s:02}s")
}

/// Formats remaining time until `unlock_at_ms` for pending 24-hour Safety Vault withdrawals.
pub fn format_vault_remaining(unlock_at_ms: u64) -> String {
    let rem_secs = unlock_at_ms.saturating_sub(now_unix_ms()) / 1_000;
    if rem_secs == 0 {
        return String::from("Releasing now...");
    }
    let h = rem_secs / 3_600;
    let m = (rem_secs % 3_600) / 60;
    let s = rem_secs % 60;
    format!("{h}h {m:02}m {s:02}s left")
}

/// Computes the 0.0..=1.0 completion fraction of a 24-hour (`86_400_000 ms`) Safety Vault timer.
pub fn vault_unlock_progress(unlock_at_ms: u64) -> f32 {
    const WINDOW_MS: f64 = 86_400_000.0;
    let rem_ms = unlock_at_ms.saturating_sub(now_unix_ms()) as f64;
    ((WINDOW_MS - rem_ms) / WINDOW_MS).clamp(0.01, 1.0) as f32
}

/// Masks `∀ <digits> XCR` substrings inside activity log lines when `hide_figures` is enabled.
pub fn mask_figures_in_line(line: &str, hide_figures: bool) -> String {
    if !hide_figures {
        return line.to_owned();
    }
    // Amounts are written as `1,284.52 XCR` (and older lines as `∀ 1284.520000 XCR`): mask the
    // number in front of every " XCR", plus a `∀ ` prefix if there is one.
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(idx) = rest.find(" XCR") {
        let head = &rest[..idx];
        let digits = head
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_ascii_digit() || *c == ',' || *c == '.')
            .last()
            .map_or(idx, |(i, _)| i);
        if digits == idx {
            // " XCR" with no number in front (e.g. "your XCR"): leave it.
            out.push_str(&rest[..idx + " XCR".len()]);
        } else {
            let before = head[..digits].strip_suffix("∀ ").unwrap_or(&head[..digits]);
            out.push_str(before);
            out.push_str("•••• XCR");
        }
        rest = &rest[idx + " XCR".len()..];
    }
    out.push_str(rest);
    out
}
