// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! User-configurable **Daily Spending Limit** (`<wallet>.dailylimit`).
//!
//! Defaults to [`DEFAULT_ACCOUNT_DAILY_LIMIT`] (`250 XCR / day`) when unconfigured.
//! - **Decreases** take effect **immediately** (clearing any pending increase).
//! - **Increases** (including removing the cap via `Amount::MAX` / Unlimited) enter a mandatory
//!   **24-hour cooling-down period** ([`DAILY_LIMIT_COOLDOWN_SECS`] = `86,400` seconds) before
//!   activating, and can be cancelled at any time during the window.
//! - **Duress isolation**: unlocking under [`SlotRole::Decoy`] never reads, exposes, creates, or
//!   overwrites the primary wallet's `<wallet>.dailylimit` sidecar.

use std::io;
use std::path::{Path, PathBuf};

use xcr_primitives::{Amount, DEFAULT_ACCOUNT_DAILY_LIMIT};
use xcr_sdk::{SlotRole, parse_decimal_xcr};

use crate::wallet_file::{WalletFile, load_wallet_seed_with_role_zeroizing};

/// Mandatory 24-hour cooling-down window (`86,400` seconds) before any daily spending limit
/// increase (or Unlimited / No-limit removal) takes effect.
pub const DAILY_LIMIT_COOLDOWN_SECS: u64 = 86_400;

/// Canonical owner-only sidecar path `<wallet_path>.dailylimit`, appending `.dailylimit` directly
/// to `wallet_path.as_os_str()` (matching `pool_target_path` in `private_default.rs`).
pub fn daily_limit_path(wallet_path: &Path) -> PathBuf {
    let mut name = wallet_path.as_os_str().to_owned();
    name.push(".dailylimit");
    PathBuf::from(name)
}

/// A pending upward change to the wallet's daily spending limit waiting out its 24-hour cooldown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingDailyLimit {
    /// Requested higher daily spending limit (`Amount::MAX` for Unlimited / No limit).
    pub target_limit: Amount,
    /// Unix timestamp (seconds) at or after which `target_limit` automatically promotes to active.
    pub activates_at_unix: u64,
}

/// Active and optional pending daily spending limit policy stored in `<wallet>.dailylimit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DailyLimitPolicy {
    /// Currently enforced daily spending limit (`Amount::MAX` = Unlimited / no daily cap).
    pub active_limit: Amount,
    /// Optional upward limit change waiting out the 24-hour cooling-down window.
    pub pending: Option<PendingDailyLimit>,
}

impl Default for DailyLimitPolicy {
    fn default() -> Self {
        Self {
            active_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
            pending: None,
        }
    }
}

impl DailyLimitPolicy {
    /// Promotes `self.pending` into `self.active_limit` if `now_unix >= p.activates_at_unix`,
    /// returning `(updated_policy, was_promoted)`.
    pub fn promoted(self, now_unix: u64) -> (Self, bool) {
        if let Some(p) = self.pending
            && now_unix >= p.activates_at_unix
        {
            return (
                Self {
                    active_limit: p.target_limit,
                    pending: None,
                },
                true,
            );
        }
        (self, false)
    }
}

/// Returns `true` when `amt` represents Unlimited / No daily spending cap (`Amount::MAX`).
#[inline]
pub fn is_unlimited_daily_limit(amt: Amount) -> bool {
    amt == Amount::MAX
}

/// Formats a daily limit amount for display: `"Unlimited (no daily cap)"` when `amt == Amount::MAX`,
/// otherwise `"<XCR> / day"` via [`Amount::format_symbolic`].
pub fn format_daily_limit(amt: Amount) -> String {
    if is_unlimited_daily_limit(amt) {
        "Unlimited (no daily cap)".to_owned()
    } else {
        format!("{} / day", amt.format_symbolic())
    }
}

/// Formats a remaining cooling-down duration in seconds as `"<H>h <MM>m <SS>s"`.
pub fn format_cooldown_remaining(remaining_secs: u64) -> String {
    let hours = remaining_secs / 3_600;
    let minutes = (remaining_secs % 3_600) / 60;
    let seconds = remaining_secs % 60;
    format!("{hours}h {minutes:02}m {seconds:02}s")
}

/// Formats a Unix timestamp in seconds as `"YYYY-MM-DD HH:MM:SS UTC"` using pure integer calendar
/// arithmetic (Howard Hinnant's `civil_from_days`, zero external crates).
pub fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = i128::from(unix_secs / 86_400);
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u128;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i128) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i128::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Parses a user-supplied daily limit specification:
/// - `"unlimited"`, `"none"`, `"no-limit"`, `"nolimit"`, or `"max"` (case-insensitive) -> [`Amount::MAX`]
/// - Any non-negative decimal XCR string (e.g. `"250"`, `"50.00"`, `"10000"`) -> [`Amount`]
pub fn parse_daily_limit_spec(raw: &str) -> io::Result<Amount> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "daily limit cannot be empty (pass a decimal XCR amount such as `250` or `unlimited`)",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "unlimited" | "none" | "no-limit" | "nolimit" | "no limit" | "max"
    ) {
        return Ok(Amount::MAX);
    }
    let cleaned = lower
        .strip_suffix("/day")
        .unwrap_or(&lower)
        .trim()
        .strip_suffix("xcr")
        .unwrap_or(&lower)
        .trim();
    parse_decimal_xcr(cleaned).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid daily limit `{trimmed}` (expected decimal XCR amount such as `250` or `unlimited`)"
            ),
        )
    })
}

/// Applies a requested daily limit change at `now_unix`:
/// 1. First promotes `current` if an existing pending increase has already matured at `now_unix`.
/// 2. If `requested.bits() <= current.active_limit.bits()` (lowering or keeping the active limit),
///    takes effect **immediately** and clears any pending increase.
/// 3. If `requested.bits() > current.active_limit.bits()` (raising the limit or setting
///    [`Amount::MAX`] Unlimited), preserves `active_limit` and schedules `pending` for
///    `now_unix.saturating_add(DAILY_LIMIT_COOLDOWN_SECS)`.
pub fn apply_daily_limit_change(
    current: DailyLimitPolicy,
    requested: Amount,
    now_unix: u64,
) -> DailyLimitPolicy {
    let (current, _) = current.promoted(now_unix);
    if requested.bits() <= current.active_limit.bits() {
        DailyLimitPolicy {
            active_limit: requested,
            pending: None,
        }
    } else {
        DailyLimitPolicy {
            active_limit: current.active_limit,
            pending: Some(PendingDailyLimit {
                target_limit: requested,
                activates_at_unix: now_unix.saturating_add(DAILY_LIMIT_COOLDOWN_SECS),
            }),
        }
    }
}

/// Cancels any unmatured pending daily limit increase at `now_unix`:
/// - First promotes `current` at `now_unix` (if the 24-hour window already elapsed, the limit is
///   already active and nothing is pending).
/// - If still pending, clears `pending = None` and returns `(updated, true)`.
pub fn cancel_pending_daily_limit(
    current: DailyLimitPolicy,
    now_unix: u64,
) -> (DailyLimitPolicy, bool) {
    let (current, _) = current.promoted(now_unix);
    if current.pending.is_some() {
        (
            DailyLimitPolicy {
                active_limit: current.active_limit,
                pending: None,
            },
            true,
        )
    } else {
        (current, false)
    }
}

/// Encodes `policy` in the canonical UTF-8 `.dailylimit` sidecar text format:
/// - Line 1: `active_bits=<u128>`
/// - Optional Line 2: `pending_bits=<u128> activates_unix=<u64>`
pub fn encode_daily_limit_policy(policy: &DailyLimitPolicy) -> String {
    match policy.pending {
        Some(p) => format!(
            "active_bits={}\npending_bits={} activates_unix={}\n",
            policy.active_limit.bits(),
            p.target_limit.bits(),
            p.activates_at_unix,
        ),
        None => format!("active_bits={}\n", policy.active_limit.bits()),
    }
}

/// Decodes a [`DailyLimitPolicy`] from canonical UTF-8 `.dailylimit` text.
pub fn decode_daily_limit_policy(text: &str) -> io::Result<DailyLimitPolicy> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "unreadable daily limit policy");
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next().ok_or_else(invalid)?;
    let active_bits = first
        .strip_prefix("active_bits=")
        .ok_or_else(invalid)?
        .parse::<u128>()
        .map_err(|_| invalid())?;
    let pending = match lines.next() {
        None => None,
        Some(second) => {
            let mut parts = second.split_whitespace();
            let p_part = parts.next().ok_or_else(invalid)?;
            let a_part = parts.next().ok_or_else(invalid)?;
            if parts.next().is_some() {
                return Err(invalid());
            }
            let pending_bits = p_part
                .strip_prefix("pending_bits=")
                .ok_or_else(invalid)?
                .parse::<u128>()
                .map_err(|_| invalid())?;
            let activates_at_unix = a_part
                .strip_prefix("activates_unix=")
                .ok_or_else(invalid)?
                .parse::<u64>()
                .map_err(|_| invalid())?;
            Some(PendingDailyLimit {
                target_limit: Amount::from_bits(pending_bits),
                activates_at_unix,
            })
        }
    };
    if lines.next().is_some() {
        return Err(invalid());
    }
    Ok(DailyLimitPolicy {
        active_limit: Amount::from_bits(active_bits),
        pending,
    })
}

/// Reads `<wallet_path>.dailylimit` without promoting matured pending increases; returns
/// [`DailyLimitPolicy::default`] (`250 XCR / day`) when the sidecar does not exist.
pub fn load_raw_daily_limit_policy(wallet_path: &Path) -> io::Result<DailyLimitPolicy> {
    match xcr_sdk::owner_only::read_owner_only_file(&daily_limit_path(wallet_path)) {
        Ok(raw) => {
            let text = String::from_utf8(raw).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "unreadable daily limit policy")
            })?;
            decode_daily_limit_policy(&text)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(DailyLimitPolicy::default()),
        Err(e) => Err(e),
    }
}

/// Writes `policy` owner-only to `<wallet_path>.dailylimit`.
pub fn save_daily_limit_policy(wallet_path: &Path, policy: &DailyLimitPolicy) -> io::Result<()> {
    xcr_sdk::owner_only::write_owner_only_file(
        &daily_limit_path(wallet_path),
        encode_daily_limit_policy(policy).as_bytes(),
    )
}

/// Loads `<wallet_path>.dailylimit`, automatically promoting and persisting any pending increase
/// whose 24-hour cooldown has completed at `now_unix`.
pub fn load_daily_limit_policy(wallet_path: &Path, now_unix: u64) -> io::Result<DailyLimitPolicy> {
    let raw = load_raw_daily_limit_policy(wallet_path)?;
    let (policy, promoted) = raw.promoted(now_unix);
    if promoted {
        save_daily_limit_policy(wallet_path, &policy)?;
    }
    Ok(policy)
}

/// Loads the currently effective `active_limit` for `wallet_path` at `now_unix` (defaulting to
/// [`DEFAULT_ACCOUNT_DAILY_LIMIT`] = `250 XCR` when `<wallet_path>.dailylimit` does not exist).
pub fn load_effective_daily_limit(wallet_path: &Path, now_unix: u64) -> io::Result<Amount> {
    Ok(load_daily_limit_policy(wallet_path, now_unix)?.active_limit)
}

/// Applies `requested` to `<wallet_path>.dailylimit` at `now_unix` and persists it owner-only.
pub fn set_daily_limit_at_path(
    wallet_path: &Path,
    requested: Amount,
    now_unix: u64,
) -> io::Result<DailyLimitPolicy> {
    let current = load_raw_daily_limit_policy(wallet_path)?;
    let updated = apply_daily_limit_change(current, requested, now_unix);
    save_daily_limit_policy(wallet_path, &updated)?;
    Ok(updated)
}

/// Cancels any pending daily limit increase in `<wallet_path>.dailylimit` at `now_unix`.
pub fn cancel_daily_limit_at_path(
    wallet_path: &Path,
    now_unix: u64,
) -> io::Result<(DailyLimitPolicy, bool)> {
    let raw = load_raw_daily_limit_policy(wallet_path)?;
    let (promoted, did_promote) = raw.promoted(now_unix);
    let (updated, cancelled) = cancel_pending_daily_limit(promoted, now_unix);
    if did_promote || cancelled {
        save_daily_limit_policy(wallet_path, &updated)?;
    }
    Ok((updated, cancelled))
}

/// Role-isolated loader: under [`SlotRole::Decoy`], returns [`DailyLimitPolicy::default`] without
/// touching `<wallet_path>.dailylimit`.
pub fn load_daily_limit_policy_for_role(
    wallet_path: &Path,
    role: SlotRole,
    now_unix: u64,
) -> io::Result<DailyLimitPolicy> {
    if role.is_decoy() {
        return Ok(DailyLimitPolicy::default());
    }
    load_daily_limit_policy(wallet_path, now_unix)
}

/// Role-isolated setter: under [`SlotRole::Decoy`], returns [`DailyLimitPolicy::default`] without
/// reading or modifying `<wallet_path>.dailylimit`.
pub fn set_daily_limit_for_role(
    wallet_path: &Path,
    role: SlotRole,
    requested: Amount,
    now_unix: u64,
) -> io::Result<DailyLimitPolicy> {
    if role.is_decoy() {
        return Ok(DailyLimitPolicy::default());
    }
    set_daily_limit_at_path(wallet_path, requested, now_unix)
}

/// Role-isolated cancel: under [`SlotRole::Decoy`], returns `(DailyLimitPolicy::default(), false)`
/// without reading or modifying `<wallet_path>.dailylimit`.
pub fn cancel_daily_limit_for_role(
    wallet_path: &Path,
    role: SlotRole,
    now_unix: u64,
) -> io::Result<(DailyLimitPolicy, bool)> {
    if role.is_decoy() {
        return Ok((DailyLimitPolicy::default(), false));
    }
    cancel_daily_limit_at_path(wallet_path, now_unix)
}

/// Loads the daily spending limit policy for an unlocked [`WalletFile`].
/// Under a duress decoy PIN (`SlotRole::Decoy`), returns the default `250 XCR` policy without
/// reading or promoting the primary wallet's `<wallet>.dailylimit` sidecar.
pub fn cli_load_daily_limit_policy(
    wallet_path: &WalletFile,
    now_unix: u64,
) -> io::Result<DailyLimitPolicy> {
    let (_seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    load_daily_limit_policy_for_role(wallet_path.path(), role, now_unix)
}

/// Updates the daily spending limit policy for an unlocked [`WalletFile`].
/// Under a duress decoy PIN (`SlotRole::Decoy`), succeeds returning the default `250 XCR` policy
/// without creating or modifying the primary wallet's `<wallet>.dailylimit` sidecar.
pub fn cli_set_daily_limit(
    wallet_path: &WalletFile,
    requested: Amount,
    now_unix: u64,
) -> io::Result<DailyLimitPolicy> {
    let (_seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    set_daily_limit_for_role(wallet_path.path(), role, requested, now_unix)
}

/// Cancels any pending daily limit increase for an unlocked [`WalletFile`].
/// Under a duress decoy PIN (`SlotRole::Decoy`), succeeds without reading or modifying the primary
/// wallet's `<wallet>.dailylimit` sidecar.
pub fn cli_cancel_daily_limit(
    wallet_path: &WalletFile,
    now_unix: u64,
) -> io::Result<(DailyLimitPolicy, bool)> {
    let (_seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    cancel_daily_limit_for_role(wallet_path.path(), role, now_unix)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest, NodeRpcResponse};
    use xcr_primitives::{Address, EpochId, Hash32, MIN_BASE_FEE_BITS};
    use xcr_sdk::ZeroizingPassphrase;

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-daily-limit-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn default_policy_is_250_xcr_and_sidecar_path_matches_pooltarget_convention() {
        let dir = scratch_dir("default");
        let wallet = dir.join("credit.wallet");
        assert_eq!(
            daily_limit_path(&wallet),
            dir.join("credit.wallet.dailylimit")
        );
        let policy = load_daily_limit_policy(&wallet, 1_800_000_000).unwrap();
        assert_eq!(policy.active_limit, DEFAULT_ACCOUNT_DAILY_LIMIT);
        assert_eq!(policy.active_limit, Amount::from_credits(250).unwrap());
        assert_eq!(policy.pending, None);
        assert!(!is_unlimited_daily_limit(policy.active_limit));
        assert_eq!(
            format_daily_limit(policy.active_limit),
            format!("{} / day", DEFAULT_ACCOUNT_DAILY_LIMIT.format_symbolic())
        );
        assert!(is_unlimited_daily_limit(Amount::MAX));
        assert_eq!(format_daily_limit(Amount::MAX), "Unlimited (no daily cap)");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decrease_takes_effect_immediately_and_clears_any_pending_increase() {
        let dir = scratch_dir("decrease");
        let wallet = dir.join("credit.wallet");
        let t0 = 1_800_000_000u64;

        // First schedule an increase 250 -> 10,000 XCR.
        let ten_k = Amount::from_credits(10_000).unwrap();
        let raised = set_daily_limit_at_path(&wallet, ten_k, t0).unwrap();
        assert_eq!(raised.active_limit, Amount::from_credits(250).unwrap());
        assert_eq!(
            raised.pending,
            Some(PendingDailyLimit {
                target_limit: ten_k,
                activates_at_unix: t0 + DAILY_LIMIT_COOLDOWN_SECS,
            })
        );

        // Now lower 250 -> 50 XCR: takes effect immediately and clears pending!
        let fifty = Amount::from_credits(50).unwrap();
        let lowered = set_daily_limit_at_path(&wallet, fifty, t0 + 120).unwrap();
        assert_eq!(lowered.active_limit, fifty);
        assert_eq!(lowered.pending, None);

        let on_disk = fs::read_to_string(daily_limit_path(&wallet)).unwrap();
        assert_eq!(on_disk, format!("active_bits={}\n", fifty.bits()));
        assert_eq!(
            load_effective_daily_limit(&wallet, t0 + 120).unwrap(),
            fifty
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn increase_to_10k_or_unlimited_enforces_24h_cooldown_boundary_and_cancel() {
        let dir = scratch_dir("cooldown");
        let wallet = dir.join("credit.wallet");
        let t0 = 1_800_000_000u64;
        let default_250 = Amount::from_credits(250).unwrap();
        let ten_k = Amount::from_credits(10_000).unwrap();

        // 1. Raise 250 -> 10,000 XCR at t0.
        let p1 = set_daily_limit_at_path(&wallet, ten_k, t0).unwrap();
        assert_eq!(p1.active_limit, default_250);
        assert_eq!(
            p1.pending,
            Some(PendingDailyLimit {
                target_limit: ten_k,
                activates_at_unix: t0 + 86_400,
            })
        );

        // Canonical UTF-8 sidecar format verification.
        let raw_text = fs::read_to_string(daily_limit_path(&wallet)).unwrap();
        assert_eq!(
            raw_text,
            format!(
                "active_bits={}\npending_bits={} activates_unix={}\n",
                default_250.bits(),
                ten_k.bits(),
                t0 + 86_400
            )
        );

        // 2. Non-promotion at t0 + 86,399s (1 second short of 24h).
        let before = load_daily_limit_policy(&wallet, t0 + 86_399).unwrap();
        assert_eq!(before.active_limit, default_250);
        assert!(before.pending.is_some());

        // 3. Automatic promotion at exact boundary t0 + 86,400s, persisted to disk.
        let at_boundary = load_daily_limit_policy(&wallet, t0 + 86_400).unwrap();
        assert_eq!(at_boundary.active_limit, ten_k);
        assert_eq!(at_boundary.pending, None);
        let promoted_text = fs::read_to_string(daily_limit_path(&wallet)).unwrap();
        assert_eq!(promoted_text, format!("active_bits={}\n", ten_k.bits()));

        // 4. Raise 10,000 -> Unlimited (Amount::MAX), then test emergency cancel during cooldown.
        let t1 = t0 + 100_000;
        let unlim_pending = set_daily_limit_at_path(&wallet, Amount::MAX, t1).unwrap();
        assert_eq!(unlim_pending.active_limit, ten_k);
        assert_eq!(
            unlim_pending.pending,
            Some(PendingDailyLimit {
                target_limit: Amount::MAX,
                activates_at_unix: t1 + 86_400,
            })
        );

        let (after_cancel, was_cancelled) =
            cancel_daily_limit_at_path(&wallet, t1 + 3_600).unwrap();
        assert!(was_cancelled);
        assert_eq!(after_cancel.active_limit, ten_k);
        assert_eq!(after_cancel.pending, None);

        // Second cancel when nothing is pending returns false.
        let (_, second_cancel) = cancel_daily_limit_at_path(&wallet, t1 + 3_601).unwrap();
        assert!(!second_cancel);

        // 5. Re-request Unlimited and verify promotion at t2 + 86,400s.
        let t2 = t1 + 5_000;
        set_daily_limit_at_path(&wallet, Amount::MAX, t2).unwrap();
        assert_eq!(
            load_effective_daily_limit(&wallet, t2 + 86_399).unwrap(),
            ten_k
        );
        assert_eq!(
            load_effective_daily_limit(&wallet, t2 + 86_400).unwrap(),
            Amount::MAX
        );
        assert!(is_unlimited_daily_limit(
            load_effective_daily_limit(&wallet, t2 + 86_400).unwrap()
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duress_decoy_session_never_reads_exposes_or_modifies_primary_daily_limit() {
        let dir = scratch_dir("duress-decoy");
        let path = dir.join("guarded.wallet");
        let real_seed = xcr_sdk::new_master_seed();
        let real_wallet = WalletFile::with_passphrase(
            &path,
            ZeroizingPassphrase::new("real-daily-limit-pass".to_owned()),
        );
        crate::save_wallet_seed(&real_wallet, &real_seed).unwrap();
        let _decoy_seed =
            crate::duress_pin::set_duress_pin(&path, "real-daily-limit-pass", "87654321", None)
                .unwrap();
        let decoy_wallet =
            WalletFile::with_passphrase(&path, ZeroizingPassphrase::new("87654321".to_owned()));

        let t0 = 1_800_000_000u64;
        // Primary owner lowers limit to 40 XCR/day and schedules a 5,000 XCR increase.
        let forty = Amount::from_credits(40).unwrap();
        let five_k = Amount::from_credits(5_000).unwrap();
        cli_set_daily_limit(&real_wallet, forty, t0).unwrap();
        cli_set_daily_limit(&real_wallet, five_k, t0 + 10).unwrap();
        let sidecar_before = fs::read(daily_limit_path(&path)).unwrap();

        // Decoy session sees only default 250 XCR / None, and set/cancel do not touch disk.
        let decoy_loaded = cli_load_daily_limit_policy(&decoy_wallet, t0 + 20).unwrap();
        assert_eq!(decoy_loaded, DailyLimitPolicy::default());

        let decoy_set =
            cli_set_daily_limit(&decoy_wallet, Amount::from_credits(1).unwrap(), t0 + 30).unwrap();
        assert_eq!(decoy_set, DailyLimitPolicy::default());

        let (decoy_cancelled, did_cancel) = cli_cancel_daily_limit(&decoy_wallet, t0 + 40).unwrap();
        assert!(!did_cancel);
        assert_eq!(decoy_cancelled, DailyLimitPolicy::default());

        // Primary sidecar bytes are 100% untouched!
        assert_eq!(fs::read(daily_limit_path(&path)).unwrap(), sidecar_before);
        let real_loaded = cli_load_daily_limit_policy(&real_wallet, t0 + 50).unwrap();
        assert_eq!(real_loaded.active_limit, forty);
        assert_eq!(
            real_loaded.pending,
            Some(PendingDailyLimit {
                target_limit: five_k,
                activates_at_unix: t0 + 10 + DAILY_LIMIT_COOLDOWN_SECS,
            })
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_spec_and_utc_formatting_are_exact() {
        assert_eq!(parse_daily_limit_spec("unlimited").unwrap(), Amount::MAX);
        assert_eq!(parse_daily_limit_spec("UNLIMITED").unwrap(), Amount::MAX);
        assert_eq!(parse_daily_limit_spec("none").unwrap(), Amount::MAX);
        assert_eq!(parse_daily_limit_spec("no-limit").unwrap(), Amount::MAX);
        assert_eq!(
            parse_daily_limit_spec("250").unwrap(),
            Amount::from_credits(250).unwrap()
        );
        assert_eq!(
            parse_daily_limit_spec("50.25 XCR").unwrap(),
            parse_decimal_xcr("50.25").unwrap()
        );
        assert!(parse_daily_limit_spec("").is_err());
        assert!(parse_daily_limit_spec("abc").is_err());

        assert_eq!(format_utc_timestamp(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            format_utc_timestamp(1_798_761_600),
            "2027-01-01 00:00:00 UTC"
        );
        assert_eq!(format_cooldown_remaining(86_400), "24h 00m 00s");
        assert_eq!(format_cooldown_remaining(3_661), "1h 01m 01s");
    }

    #[test]
    fn cli_pay_enforces_lowered_daily_limit_and_auto_routes_large_public_sends_to_safety_vault() {
        use crate::private_default::{PayChoice, cli_pay};
        use std::thread;

        let dir = scratch_dir("vault-auto-route");
        let wallet = WalletFile::new(dir.join("payer.wallet"));
        crate::save_wallet_seed(&wallet, &[0x47; 32]).unwrap();

        let target_account = Address::from_bytes([0x8c; 32]);
        let payable_text = xcr_crypto::format_payable_address(&target_account);

        // 1. User lowers wallet daily limit to 50 XCR/day -> 60 XCR send is immediately refused
        //    with `InvalidInput` before touching the network!
        set_daily_limit_at_path(
            wallet.path(),
            Amount::from_credits(50).unwrap(),
            1_800_000_000,
        )
        .unwrap();
        let dead_node: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
        let mut server =
            DatagramEndpoint::bind_loopback(0xa177, Duration::from_millis(400)).unwrap();
        let server_addr = server.local_addr();

        let expected_target = target_account;
        let server_thread = thread::spawn(move || {
            let mut saw_deposit = false;
            let mut saw_queue = false;
            while !(saw_deposit && saw_queue) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: EpochId(0),
                        circulating_supply: Amount::from_credits(10_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: Hash32::from_bytes([0x21; 32]),
                        validator_address: Address::from_bytes([0x01; 32]),
                    },
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(1_000).unwrap(),
                        nonce: 0,
                        daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT, // 250 XCR on-chain cap
                    },
                    NodeRpcRequest::VaultDeposit(v) => {
                        assert_eq!(v.amount, Amount::from_credits(500).unwrap());
                        assert_eq!(v.timelock_ms, 86_400_000);
                        saw_deposit = true;
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: v.tx_id,
                            amount: v.amount,
                            new_state_root: Hash32::from_bytes([0x22; 32]),
                            message: "deposited into 24h Safety Vault".to_owned(),
                        }
                    }
                    NodeRpcRequest::VaultQueueWithdrawal(q) => {
                        assert_eq!(q.destination, expected_target);
                        assert_eq!(q.amount, Amount::from_credits(500).unwrap());
                        saw_queue = true;
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: q.tx_id,
                            amount: q.amount,
                            new_state_root: Hash32::from_bytes([0x23; 32]),
                            message: "queued withdrawal #1".to_owned(),
                        }
                    }
                    other => {
                        panic!("unexpected RPC during Safety Vault auto-route test: {other:?}")
                    }
                };
                server
                    .send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
        });

        let _ = dead_node;
        let err = cli_pay(
            &wallet,
            &payable_text,
            Amount::from_credits(60).unwrap(),
            "over-lowered-cap",
            Amount::from_bits(MIN_BASE_FEE_BITS),
            server_addr,
            PayChoice::Public,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("daily-limit set"),
            "unexpected error text: {err}"
        );

        // 2. Restore default 250 XCR/day wallet policy (remove lowered `.dailylimit`), then send
        //    500 XCR (> 250 XCR on-chain Pocket instant-tap cap): automatically routes through
        //    24h Safety Vault (`VaultDeposit` + `VaultQueueWithdrawal`)!
        fs::remove_file(daily_limit_path(wallet.path())).unwrap();
        let sent = cli_pay(
            &wallet,
            &payable_text,
            Amount::from_credits(500).unwrap(),
            "treasury-settlement",
            Amount::from_bits(MIN_BASE_FEE_BITS),
            server_addr,
            PayChoice::Public,
        )
        .unwrap();
        match sent.answer {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                amount,
                ..
            } => {
                assert_eq!(amount, Amount::from_credits(500).unwrap());
                assert!(
                    message.contains("24-hour Safety Vault") && message.contains("vault-cancel"),
                    "expected Safety Vault explanation, got: {message}"
                );
            }
            other => panic!("expected accepted ContractReceipt, got {other:?}"),
        }

        server_thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
