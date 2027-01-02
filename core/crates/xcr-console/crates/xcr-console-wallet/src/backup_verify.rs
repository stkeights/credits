// SPDX-License-Identifier: AGPL-3.0-only
//! Zero-write in-memory backup verification (`verify_backup_dry_run`) for 24-word recovery phrases,
//! numbered recovery cards, and `RS(44, 36)` Century Backup plates / URIs.

use std::fs;

use xcr_console_node::Layout;
use xcr_sdk::{ZeroizingPassphrase, ZeroizingSeed};

use crate::passphrase::{PIN_REFUSED, parse_unlock_secret};
use crate::profiles::active_wallet_path;

/// Result of an in-memory dry-run backup verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupVerification {
    /// Payable `address:...` derived in memory from the backup phrase or `RS(44,36)` plate.
    pub derived_address: String,
    /// Compact `xcrsid1_...` stealth short code derived in memory.
    pub short_code: String,
    /// `Some(true)` if `derived_address` matches the active wallet on disk, `Some(false)` if it
    /// belongs to a different wallet, or `None` when no active wallet exists on disk yet.
    pub matches_active: Option<bool>,
    /// Human-readable verification summary line.
    pub summary: String,
}

/// Derives the `Account` address from a 24-word mnemonic (or numbered recovery card, or
/// `RS(44,36)` Century Backup plate/URI) strictly in memory without writing a single byte to disk,
/// and checks whether it matches the currently active wallet on disk.
pub fn verify_backup_dry_run(
    layout: &Layout,
    pin: Option<&ZeroizingPassphrase>,
    backup_input: &str,
) -> Result<BackupVerification, String> {
    let backup_seed = decode_backup_seed_in_memory(backup_input)?;
    let network = layout.network_profile();
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(backup_seed.as_bytes(), network);
    let derived_address =
        xcr_crypto::format_payable_address(&xcr_sdk::account_keypair(keys.as_bytes()).address());
    let short_code = xcr_sdk::stealth_keypair(keys.as_bytes())
        .meta_address()
        .short_code();

    let path = active_wallet_path(layout);
    if fs::symlink_metadata(&path).is_err() {
        return Ok(BackupVerification {
            summary: format!(
                "Backup checksum valid (no active wallet on disk to compare). Derives {derived_address}."
            ),
            derived_address,
            short_code,
            matches_active: None,
        });
    }

    if let Some(secret) = pin
        && parse_unlock_secret(secret.as_str()).is_err()
    {
        return Err(PIN_REFUSED.to_owned());
    }

    let active_seed =
        xcr_wallet::load_wallet_seed_with_password(&path, pin.map(ZeroizingPassphrase::as_str))
            .map_err(|_| PIN_REFUSED.to_owned())?;
    let active_keys = xcr_sdk::wallet_keys::network_seed_zeroizing(active_seed.as_bytes(), network);
    let active_address = xcr_crypto::format_payable_address(
        &xcr_sdk::account_keypair(active_keys.as_bytes()).address(),
    );

    let matched = derived_address == active_address;
    let summary = if matched {
        format!(
            "Verified: backup matches the active wallet ({derived_address}). Zero bytes written to disk."
        )
    } else {
        format!(
            "MISMATCH: backup derives {derived_address}, which does NOT match the active wallet ({active_address})."
        )
    };

    Ok(BackupVerification {
        derived_address,
        short_code,
        matches_active: Some(matched),
        summary,
    })
}

fn decode_backup_seed_in_memory(raw: &str) -> Result<ZeroizingSeed, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "Enter your 24 recovery words or RS(44,36) Century Backup plate to verify.".to_owned(),
        );
    }

    if let Ok(mut seed) = xcr_sdk::decode_mnemonic_24(trimmed) {
        let out = ZeroizingSeed::new(seed);
        xcr_secrets::zeroize_bytes(&mut seed);
        return Ok(out);
    }

    if let Some(mut extracted_words) = extract_numbered_recovery_card_words(trimmed) {
        let decoded = xcr_sdk::decode_mnemonic_24(&extracted_words);
        let mut word_bytes = std::mem::take(&mut extracted_words).into_bytes();
        xcr_secrets::zeroize_vec(&mut word_bytes);
        if let Ok(mut seed) = decoded {
            let out = ZeroizingSeed::new(seed);
            xcr_secrets::zeroize_bytes(&mut seed);
            return Ok(out);
        }
    }

    if let Ok(seed) = xcr_sdk::recover_century_backup(trimmed) {
        return Ok(seed);
    }

    let looks_like_century = trimmed.starts_with(xcr_sdk::CENTURY_BACKUP_URI_PREFIX)
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_digit() || b == b'-' || b == b'?')
            && !trimmed.bytes().any(|b| b.is_ascii_alphabetic());

    if looks_like_century {
        Err(xcr_sdk::recover_century_backup(trimmed).err().map_or_else(
            || "Invalid Century Backup plate.".to_owned(),
            |e| e.to_string(),
        ))
    } else {
        Err(xcr_sdk::decode_mnemonic_24(trimmed).err().map_or_else(
            || "Invalid 24-word recovery phrase.".to_owned(),
            |e| e.to_string(),
        ))
    }
}

/// Reassembles `1..=24` ordered words from `xcr_sdk::format_backup_card_24` output where columns
/// are printed as `1. word1   7. word7   13. word13   19. word19`.
fn extract_numbered_recovery_card_words(text: &str) -> Option<String> {
    let mut slots: [Option<&str>; 24] = [None; 24];
    let mut iter = text.split_whitespace();
    while let Some(tok) = iter.next() {
        let num_str = tok.strip_suffix('.')?;
        let idx: usize = num_str.parse().ok()?;
        if !(1..=24).contains(&idx) || slots[idx - 1].is_some() {
            return None;
        }
        let word = iter.next()?;
        slots[idx - 1] = Some(word);
    }
    let mut ordered = Vec::with_capacity(24);
    for slot in slots {
        ordered.push(slot?);
    }
    Some(ordered.join(" "))
}
