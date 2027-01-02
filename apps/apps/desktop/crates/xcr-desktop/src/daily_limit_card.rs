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

//! Everyday Pocket daily spending limit (`<wallet_path>.dailylimit`) and its card under
//! Security and recovery, Everyday payments.
//!
//! Shares the canonical owner-only `<wallet_path>.dailylimit` sidecar format with Credits CLI
//! and Console:
//!
//! - Line 1: `active_bits=<u128>` (`u128::MAX` means no daily cap; absent file defaults to
//!   [`DEFAULT_ACCOUNT_DAILY_LIMIT`] = `250 XCR`).
//! - Optional Line 2 (while an increase is cooling down):
//!   `pending_bits=<u128> activates_unix=<u64>`
//!
//! Lower limits apply right away and clear any waiting increase. Higher limits (including
//! removing the cap) wait 24 hours (`86,400` seconds) before taking effect so an unauthorized
//! change on an unlocked device can be cancelled. During a duress PIN decoy session, changes stay
//! in memory only and never touch the real `wallet.dat.dailylimit` file.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use eframe::egui;
use xcr_primitives::{Amount, BITS_PER_CREDIT, DEFAULT_ACCOUNT_DAILY_LIMIT, group_thousands};
use xcr_sdk::owner_only::{read_owner_only_file, write_owner_only_file};
use xcr_sdk::parse_decimal_xcr;
use xcr_ui::{Banner, Button, Icon, StatusChip, TextField, Theme, Tone, space};

use crate::backend::{
    SharedUiState, UiSnapshot, UnlockedSeed, UserCommand, mutate_state, read_state, set_toast,
};
use crate::kit;

/// Card title used for deep-link focus and the Safeguards index.
pub const TITLE: &str = "Daily spending limit";

/// Cooling-down period before a higher daily spending limit takes effect (24 hours).
pub const DAILY_LIMIT_COOLDOWN_SECS: u64 = 86_400;

/// Sentinel bit value in `<wallet_path>.dailylimit` representing no daily spending cap.
pub const UNLIMITED_DAILY_LIMIT_BITS: u128 = u128::MAX;

/// Built-in preset bit values offered on the card.
pub const PRESET_250_BITS: u128 = DEFAULT_ACCOUNT_DAILY_LIMIT.bits();
pub const PRESET_1000_BITS: u128 = 1_000 * BITS_PER_CREDIT;
pub const PRESET_10000_BITS: u128 = 10_000 * BITS_PER_CREDIT;

const PRESETS: [(&str, u128); 4] = [
    ("250 XCR (default)", PRESET_250_BITS),
    ("1,000 XCR", PRESET_1000_BITS),
    ("10,000 XCR", PRESET_10000_BITS),
    ("No limit", UNLIMITED_DAILY_LIMIT_BITS),
];

/// A higher daily limit waiting out its 24-hour cooling-down window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingDailyLimit {
    pub pending_bits: u128,
    pub activates_unix: u64,
}

/// Active daily spending limit and any pending 24-hour increase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DailyLimitPolicy {
    pub active_bits: u128,
    pub pending: Option<PendingDailyLimit>,
}

impl Default for DailyLimitPolicy {
    fn default() -> Self {
        Self {
            active_bits: DEFAULT_ACCOUNT_DAILY_LIMIT.bits(),
            pending: None,
        }
    }
}

/// Outcome of requesting a new daily spending limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DailyLimitChange {
    Unchanged,
    AppliedImmediately {
        active_bits: u128,
        cleared_pending: bool,
    },
    QueuedIncrease {
        active_bits: u128,
        pending_bits: u128,
        activates_unix: u64,
    },
}

impl DailyLimitPolicy {
    /// Promotes a pending increase to `active_bits` when `now_unix >= activates_unix`.
    /// Returns `true` if a matured pending change was promoted.
    pub fn promote_if_due(&mut self, now_unix: u64) -> bool {
        if let Some(p) = self.pending
            && now_unix >= p.activates_unix
        {
            self.active_bits = p.pending_bits;
            self.pending = None;
            return true;
        }
        false
    }

    /// Evaluates the effective policy at `now_unix` without mutating `self`.
    #[must_use]
    pub fn effective_at(mut self, now_unix: u64) -> Self {
        let _ = self.promote_if_due(now_unix);
        self
    }

    /// Effective active daily limit as an [`Amount`] at `now_unix`.
    #[must_use]
    pub fn effective_amount(self, now_unix: u64) -> Amount {
        Amount::from_bits(self.effective_at(now_unix).active_bits)
    }

    /// Applies `requested_bits` at `now_unix`:
    /// - Lowering or matching `active_bits` takes effect immediately and clears any pending change.
    /// - Raising above `active_bits` (including `u128::MAX` = No limit) keeps `active_bits` in
    ///   force and queues a 24-hour cooling-down change.
    pub fn apply_request(&mut self, requested_bits: u128, now_unix: u64) -> DailyLimitChange {
        let _ = self.promote_if_due(now_unix);
        if requested_bits <= self.active_bits {
            let cleared_pending = self.pending.take().is_some();
            if self.active_bits == requested_bits && !cleared_pending {
                return DailyLimitChange::Unchanged;
            }
            self.active_bits = requested_bits;
            DailyLimitChange::AppliedImmediately {
                active_bits: requested_bits,
                cleared_pending,
            }
        } else {
            let activates_unix = now_unix.saturating_add(DAILY_LIMIT_COOLDOWN_SECS);
            self.pending = Some(PendingDailyLimit {
                pending_bits: requested_bits,
                activates_unix,
            });
            DailyLimitChange::QueuedIncrease {
                active_bits: self.active_bits,
                pending_bits: requested_bits,
                activates_unix,
            }
        }
    }

    /// Cancels an unmatured pending increase so `active_bits` remains in force.
    pub fn cancel_pending(&mut self, now_unix: u64) -> bool {
        let _ = self.promote_if_due(now_unix);
        self.pending.take().is_some()
    }
}

/// Appends `".dailylimit"` to `wallet_path` (e.g. `app_dir/wallet.dat.dailylimit`).
#[must_use]
pub fn daily_limit_sidecar_path(wallet_path: &Path) -> PathBuf {
    let mut os = wallet_path.as_os_str().to_os_string();
    os.push(".dailylimit");
    PathBuf::from(os)
}

/// Formats `policy` in the canonical UTF-8 `<wallet_path>.dailylimit` wire text.
#[must_use]
pub fn format_daily_limit_policy(policy: &DailyLimitPolicy) -> String {
    match policy.pending {
        Some(p) => format!(
            "active_bits={}\npending_bits={} activates_unix={}\n",
            policy.active_bits, p.pending_bits, p.activates_unix
        ),
        None => format!("active_bits={}\n", policy.active_bits),
    }
}

/// Parses canonical UTF-8 `<wallet_path>.dailylimit` contents.
pub fn parse_daily_limit_policy(text: &str) -> Result<DailyLimitPolicy, String> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Err(String::from("Daily limit file is empty."));
    }
    if lines.len() > 2 {
        return Err(String::from("Daily limit file has unexpected lines."));
    }
    let active_raw = lines[0]
        .strip_prefix("active_bits=")
        .ok_or_else(|| String::from("Daily limit file is missing active_bits."))?;
    let active_bits = active_raw
        .trim()
        .parse::<u128>()
        .map_err(|_| String::from("Daily limit active_bits is invalid."))?;

    let pending = if let Some(line2) = lines.get(1) {
        let mut pending_bits = None;
        let mut activates_unix = None;
        for tok in line2.split_whitespace() {
            if let Some(v) = tok.strip_prefix("pending_bits=") {
                if pending_bits.is_some() {
                    return Err(String::from("Duplicate pending_bits in daily limit file."));
                }
                pending_bits = Some(
                    v.parse::<u128>()
                        .map_err(|_| String::from("Daily limit pending_bits is invalid."))?,
                );
            } else if let Some(v) = tok.strip_prefix("activates_unix=") {
                if activates_unix.is_some() {
                    return Err(String::from(
                        "Duplicate activates_unix in daily limit file.",
                    ));
                }
                activates_unix = Some(
                    v.parse::<u64>()
                        .map_err(|_| String::from("Daily limit activates_unix is invalid."))?,
                );
            } else {
                return Err(String::from(
                    "Unexpected token on pending line of daily limit file.",
                ));
            }
        }
        match (pending_bits, activates_unix) {
            (Some(p), Some(a)) => Some(PendingDailyLimit {
                pending_bits: p,
                activates_unix: a,
            }),
            _ => {
                return Err(String::from(
                    "Pending daily limit line must specify pending_bits and activates_unix.",
                ));
            }
        }
    } else {
        None
    };

    Ok(DailyLimitPolicy {
        active_bits,
        pending,
    })
}

/// Reads `<wallet_path>.dailylimit` (defaulting to `250 XCR` when absent) and promotes any
/// matured pending increase at `now_unix`, persisting the promoted file when `persist_promotion`
/// is `true`.
pub fn load_daily_limit_policy(
    wallet_path: &Path,
    now_unix: u64,
    persist_promotion: bool,
) -> Result<DailyLimitPolicy, String> {
    let sidecar = daily_limit_sidecar_path(wallet_path);
    match read_owner_only_file(&sidecar) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(DailyLimitPolicy::default()),
        Err(e) => Err(format!("Couldn't read daily limit settings: {e}")),
        Ok(bytes) => {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| String::from("Daily limit settings are not valid UTF-8."))?;
            let mut policy = parse_daily_limit_policy(text)?;
            if policy.promote_if_due(now_unix) && persist_promotion {
                let body = format_daily_limit_policy(&policy);
                let _ = write_owner_only_file(&sidecar, body.as_bytes());
            }
            Ok(policy)
        }
    }
}

/// Writes `policy` to `<wallet_path>.dailylimit` with strict owner-only permissions.
pub fn save_daily_limit_policy(
    wallet_path: &Path,
    policy: &DailyLimitPolicy,
) -> Result<(), String> {
    let sidecar = daily_limit_sidecar_path(wallet_path);
    let body = format_daily_limit_policy(policy);
    write_owner_only_file(&sidecar, body.as_bytes())
        .map_err(|e| format!("Couldn't save daily limit settings: {e}"))
}

/// Loads the session's daily limit policy: isolated default in a duress decoy session, or read
/// from `<real_app_dir>/wallet.dat.dailylimit` in a primary session.
#[must_use]
pub fn load_policy_for_session(
    real_app_dir: &Path,
    is_decoy: bool,
    now_unix: u64,
) -> DailyLimitPolicy {
    if is_decoy {
        return DailyLimitPolicy::default();
    }
    let wallet_path = real_app_dir.join("wallet.dat");
    load_daily_limit_policy(&wallet_path, now_unix, true).unwrap_or_default()
}

/// Loads the effective active daily spending limit [`Amount`] for account registration, defaulting
/// to `250 XCR` ([`DEFAULT_ACCOUNT_DAILY_LIMIT`]) when unset or in decoy mode.
#[must_use]
pub fn effective_limit_for_session(real_app_dir: &Path, is_decoy: bool, now_unix: u64) -> Amount {
    load_policy_for_session(real_app_dir, is_decoy, now_unix).effective_amount(now_unix)
}

/// Commands emitted by the Daily spending limit card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DailyLimitCommand {
    /// Refreshes and persists any matured 24-hour promotion.
    Refresh,
    /// Requests a new daily spending limit in bits (`u128::MAX` for No limit).
    SetBits(u128),
    /// Cancels a pending 24-hour daily limit increase.
    CancelPending,
}

/// Applies `cmd` for either a real session (persisting to `<real_app_dir>/wallet.dat.dailylimit`)
/// or a duress decoy session (updating `current` in memory only, never writing to the real file).
pub fn apply_command_for_session(
    cmd: DailyLimitCommand,
    current: DailyLimitPolicy,
    real_app_dir: &Path,
    is_decoy: bool,
    hide_figures: bool,
    now_unix: u64,
) -> Result<(DailyLimitPolicy, Option<String>), String> {
    let wallet_path = real_app_dir.join("wallet.dat");
    let mut policy = if is_decoy {
        current.effective_at(now_unix)
    } else {
        load_daily_limit_policy(&wallet_path, now_unix, true)?
    };

    match cmd {
        DailyLimitCommand::Refresh => Ok((policy, None)),
        DailyLimitCommand::SetBits(requested_bits) => {
            let outcome = policy.apply_request(requested_bits, now_unix);
            if !is_decoy && outcome != DailyLimitChange::Unchanged {
                save_daily_limit_policy(&wallet_path, &policy)?;
            }
            let msg = match outcome {
                DailyLimitChange::Unchanged => None,
                DailyLimitChange::AppliedImmediately {
                    active_bits,
                    cleared_pending,
                } => {
                    let shown = format_limit_label(active_bits, hide_figures, true);
                    if cleared_pending {
                        Some(format!(
                            "Daily spending limit set to {shown} and the waiting increase was cancelled."
                        ))
                    } else {
                        Some(format!("Daily spending limit set to {shown}."))
                    }
                }
                DailyLimitChange::QueuedIncrease {
                    active_bits,
                    pending_bits,
                    ..
                } => {
                    let next_shown = format_limit_label(pending_bits, hide_figures, false);
                    let active_shown = format_limit_label(active_bits, hide_figures, false);
                    Some(format!(
                        "New daily limit ({next_shown}) will take effect in 24 hours. Until then, {active_shown} stays in force."
                    ))
                }
            };
            Ok((policy, msg))
        }
        DailyLimitCommand::CancelPending => {
            let cancelled = policy.cancel_pending(now_unix);
            if !is_decoy && cancelled {
                save_daily_limit_policy(&wallet_path, &policy)?;
            }
            let msg = cancelled.then(|| {
                let active_shown = format_limit_label(policy.active_bits, hide_figures, false);
                format!(
                    "Pending daily limit increase cancelled. Your limit stays at {active_shown}."
                )
            });
            Ok((policy, msg))
        }
    }
}

/// Runs a [`DailyLimitCommand`] on the desktop backend worker thread.
pub(crate) fn handle_backend_command(
    cmd: DailyLimitCommand,
    real_app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
) {
    if unlocked_seed.lock().unwrap().is_none() {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false);
        });
        return;
    }
    let is_decoy = crate::safety_tab::decoy_open(real_app_dir);
    let snap = read_state(state);
    let now = kit::now_unix();
    match apply_command_for_session(
        cmd,
        snap.daily_limit,
        real_app_dir,
        is_decoy,
        snap.hide_figures,
        now,
    ) {
        Ok((policy, toast_opt)) => {
            mutate_state(state, |st| {
                st.daily_limit = policy;
                if let Some(msg) = toast_opt {
                    set_toast(st, msg, true);
                }
            });
        }
        Err(err) => {
            mutate_state(state, |st| {
                set_toast(st, err, false);
            });
        }
    }
}

/// Formats a daily limit bit count for display:
/// - `250 XCR` (when `mark_default` is `true`): `"250 XCR per day (default)"`
/// - `u128::MAX`: `"Unlimited (no daily cap)"`
/// - Other amounts: `"1,000 XCR per day"` or `"125.50 XCR per day"`
#[must_use]
pub fn format_limit_label(bits: u128, hide_figures: bool, mark_default: bool) -> String {
    if bits == UNLIMITED_DAILY_LIMIT_BITS {
        return String::from("Unlimited (no daily cap)");
    }
    if hide_figures {
        return String::from("•••• XCR per day");
    }
    let base = if bits.is_multiple_of(BITS_PER_CREDIT) {
        format!("{} XCR per day", group_thousands(bits / BITS_PER_CREDIT))
    } else {
        format!("{} per day", Amount::from_bits(bits).format_display())
    };
    if mark_default && bits == DEFAULT_ACCOUNT_DAILY_LIMIT.bits() {
        format!("{base} (default)")
    } else {
        base
    }
}

/// Formats remaining cooldown seconds as `"Xh Ym left"` (rounded up to the next minute so a
/// newly queued 24-hour wait reads `"24h 0m left"` and ticks down cleanly by the minute).
#[must_use]
pub fn format_cooldown_remaining(remaining_secs: u64) -> String {
    let total_mins = remaining_secs.div_ceil(60);
    let hours = total_mins / 60;
    let mins = total_mins % 60;
    format!("{hours}h {mins}m left")
}

/// UI form state for the Daily spending limit card.
#[derive(Default)]
pub struct DailyLimitForm {
    pub custom_xcr: String,
    promoted_notified_for: Option<u64>,
}

impl DailyLimitForm {
    pub fn clear(&mut self) {
        self.custom_xcr.clear();
        self.promoted_notified_for = None;
    }
}

/// Renders the **Daily spending limit** card in `Security` -> **Everyday payments**.
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    th: &Theme,
    form: &mut DailyLimitForm,
    cmd_tx: &Sender<UserCommand>,
) {
    let now = kit::now_unix();
    if let Some(p) = snap.daily_limit.pending {
        if now >= p.activates_unix && form.promoted_notified_for != Some(p.activates_unix) {
            form.promoted_notified_for = Some(p.activates_unix);
            let _ = cmd_tx.send(UserCommand::DailyLimit(DailyLimitCommand::Refresh));
        } else if now < p.activates_unix {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_secs(30));
        }
    }

    let effective = snap.daily_limit.effective_at(now);
    let active_label = format_limit_label(effective.active_bits, snap.hide_figures, true);

    kit::card(ui, th, TITLE, |ui| {
        let chip = if effective.active_bits == UNLIMITED_DAILY_LIMIT_BITS {
            StatusChip::new(Tone::Warning, Icon::Unlock, "No daily cap")
        } else if effective.active_bits == DEFAULT_ACCOUNT_DAILY_LIMIT.bits() {
            StatusChip::new(Tone::Success, Icon::Security, "Default cap active")
        } else {
            StatusChip::new(Tone::Info, Icon::Security, "Custom cap active")
        };
        let _ = chip.show(ui, th);
        ui.add_space(space::XXS);
        kit::kv(ui, th, "Active limit", &active_label);
        ui.add_space(space::XXS);
        kit::para(
            ui,
            th,
            "Protects your everyday Pocket balance if this device is unlocked. Lower limits apply right away; raising or removing your limit waits 24 hours so you can cancel an unauthorized change. Large transfers can always go through your 24-hour Safety Vault or private balance.",
        );

        if let Some(pending) = effective.pending {
            ui.add_space(space::XS);
            let remaining = pending.activates_unix.saturating_sub(now);
            let queued = format_limit_label(pending.pending_bits, snap.hide_figures, false);
            let current_short = format_limit_label(effective.active_bits, snap.hide_figures, false);
            let countdown = format_cooldown_remaining(remaining);
            let _ = Banner::warning("A higher daily limit is cooling down")
                .icon(Icon::Pending)
                .message(&format!(
                    "Queued limit: {queued} ({countdown}). Until then, {current_short} stays in force. If you didn't ask for this change, cancel it now."
                ))
                .show(ui, th);
            ui.add_space(space::XS);
            if Button::secondary("Cancel change")
                .icon(Icon::Undo)
                .compact()
                .show(ui, th)
                .clicked()
            {
                let _ = cmd_tx.send(UserCommand::DailyLimit(DailyLimitCommand::CancelPending));
            }
        }

        ui.add_space(space::SM);
        kit::subheading(ui, th, "Presets");
        ui.add_space(space::XXS);
        kit::button_row(ui, |ui| {
            for (label, bits) in PRESETS {
                let is_active_only = effective.active_bits == bits && effective.pending.is_none();
                let is_queued = effective.pending.is_some_and(|p| p.pending_bits == bits);
                let mut btn = Button::secondary(label).compact();
                if is_active_only {
                    btn = btn.icon(Icon::Check);
                } else if is_queued {
                    btn = btn.icon(Icon::Pending);
                }
                if btn.show(ui, th).clicked() && !is_active_only {
                    form.custom_xcr.clear();
                    let _ = cmd_tx.send(UserCommand::DailyLimit(DailyLimitCommand::SetBits(bits)));
                }
            }
        });

        ui.add_space(space::SM);
        let field_resp = TextField::new("Custom daily limit (XCR)", &mut form.custom_xcr)
            .id_salt("daily_limit_custom_xcr")
            .hint("e.g. 500")
            .show(ui, th);
        let pressed_enter =
            field_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let trimmed = form.custom_xcr.trim();
        let parsed = parse_decimal_xcr(trimmed);

        let blocked = match (trimmed.is_empty(), parsed) {
            (true, _) => Some("Enter a custom daily limit in XCR"),
            (false, None) => Some("Enter a valid XCR amount, such as 500"),
            (false, Some(a)) if a.is_zero() => Some("Daily limit must be above 0 XCR"),
            (false, Some(a))
                if a.bits() == effective.active_bits && effective.pending.is_none() =>
            {
                Some("Already your active daily limit")
            }
            (false, Some(_)) => None,
        };

        ui.add_space(space::XS);
        let apply_clicked = Button::primary("Apply")
            .compact()
            .blocked(blocked)
            .show(ui, th)
            .clicked();
        if (apply_clicked || pressed_enter)
            && blocked.is_none()
            && let Some(amt) = parsed
        {
            form.custom_xcr.clear();
            let _ = cmd_tx.send(UserCommand::DailyLimit(DailyLimitCommand::SetBits(
                amt.bits(),
            )));
        }

        if let Some(amt) = parsed.filter(|a| !a.is_zero()) {
            ui.add_space(space::XXS);
            if amt.bits() > effective.active_bits {
                kit::note(
                    ui,
                    th,
                    "Higher than your current limit: this change waits 24 hours before taking effect.",
                );
            } else if amt.bits() < effective.active_bits || effective.pending.is_some() {
                kit::note(ui, th, "Lower limits apply right away.");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::mpsc;

    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use xcr_ui::Palette;

    use super::*;

    fn temp_wallet_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr_desk_dailylimit_{tag}_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_sdk::owner_only::create_owner_only_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn absent_sidecar_defaults_to_250_xcr_and_sidecar_path_appends_suffix() {
        let dir = temp_wallet_dir("default");
        let wallet = dir.join("wallet.dat");
        assert_eq!(
            daily_limit_sidecar_path(&wallet),
            dir.join("wallet.dat.dailylimit")
        );

        let loaded = load_daily_limit_policy(&wallet, 1_700_000_000, true).unwrap();
        assert_eq!(loaded, DailyLimitPolicy::default());
        assert_eq!(loaded.active_bits, 250 * BITS_PER_CREDIT);
        assert_eq!(
            loaded.effective_amount(1_700_000_000),
            DEFAULT_ACCOUNT_DAILY_LIMIT
        );
        assert!(!daily_limit_sidecar_path(&wallet).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parser_and_formatter_roundtrip_canonical_single_and_pending_lines() {
        let single = DailyLimitPolicy {
            active_bits: PRESET_1000_BITS,
            pending: None,
        };
        let encoded_single = format_daily_limit_policy(&single);
        assert_eq!(encoded_single, format!("active_bits={PRESET_1000_BITS}\n"));
        assert_eq!(parse_daily_limit_policy(&encoded_single).unwrap(), single);

        let unlimited_pending = DailyLimitPolicy {
            active_bits: PRESET_250_BITS,
            pending: Some(PendingDailyLimit {
                pending_bits: UNLIMITED_DAILY_LIMIT_BITS,
                activates_unix: 1_700_086_400,
            }),
        };
        let encoded_two = format_daily_limit_policy(&unlimited_pending);
        assert_eq!(
            encoded_two,
            format!(
                "active_bits={PRESET_250_BITS}\npending_bits={} activates_unix=1700086400\n",
                u128::MAX
            )
        );
        assert_eq!(
            parse_daily_limit_policy(&encoded_two).unwrap(),
            unlimited_pending
        );
        // CRLF line endings also parse cleanly.
        let crlf = encoded_two.replace('\n', "\r\n");
        assert_eq!(parse_daily_limit_policy(&crlf).unwrap(), unlimited_pending);

        // Malformed files are rejected cleanly.
        assert!(parse_daily_limit_policy("").is_err());
        assert!(parse_daily_limit_policy("active_bits=notanumber\n").is_err());
        assert!(parse_daily_limit_policy("active_bits=100\npending_bits=200\n").is_err());
        assert!(
            parse_daily_limit_policy("active_bits=1\npending_bits=2 activates_unix=3\nextra=4\n")
                .is_err()
        );
    }

    #[test]
    fn raising_waits_24h_promotes_when_due_cancels_and_lowers_immediately() {
        let dir = temp_wallet_dir("transitions");
        let wallet = dir.join("wallet.dat");
        let sidecar = daily_limit_sidecar_path(&wallet);
        let t0 = 1_700_000_000u64;

        // 1. Raising 250 XCR -> 1,000 XCR queues a 24h pending change and keeps 250 XCR active.
        let (p1, msg1) = apply_command_for_session(
            DailyLimitCommand::SetBits(PRESET_1000_BITS),
            DailyLimitPolicy::default(),
            &dir,
            false,
            false,
            t0,
        )
        .unwrap();
        assert_eq!(p1.active_bits, PRESET_250_BITS);
        assert_eq!(
            p1.pending,
            Some(PendingDailyLimit {
                pending_bits: PRESET_1000_BITS,
                activates_unix: t0 + DAILY_LIMIT_COOLDOWN_SECS,
            })
        );
        assert!(msg1.unwrap().contains("24 hours"));
        assert!(xcr_sdk::owner_only::is_owner_only(&sidecar));

        // 1 second before 24h: still 250 XCR active.
        let before_due =
            load_daily_limit_policy(&wallet, t0 + DAILY_LIMIT_COOLDOWN_SECS - 1, true).unwrap();
        assert_eq!(before_due.active_bits, PRESET_250_BITS);
        assert!(before_due.pending.is_some());

        // 2. Cancelling removes Line 2 immediately so 250 XCR stays in force.
        let (p_cancel, msg_cancel) = apply_command_for_session(
            DailyLimitCommand::CancelPending,
            before_due,
            &dir,
            false,
            false,
            t0 + 600,
        )
        .unwrap();
        assert_eq!(p_cancel.active_bits, PRESET_250_BITS);
        assert_eq!(p_cancel.pending, None);
        assert!(msg_cancel.unwrap().contains("cancelled"));
        let disk_after_cancel = std::str::from_utf8(&read_owner_only_file(&sidecar).unwrap())
            .unwrap()
            .to_owned();
        assert_eq!(
            disk_after_cancel,
            format!("active_bits={PRESET_250_BITS}\n")
        );

        // 3. Raising to No limit (`u128::MAX`), then maturing at t + 86,400 promotes and clears Line 2.
        let (p_unlim, _) = apply_command_for_session(
            DailyLimitCommand::SetBits(UNLIMITED_DAILY_LIMIT_BITS),
            p_cancel,
            &dir,
            false,
            false,
            t0 + 1_000,
        )
        .unwrap();
        assert_eq!(p_unlim.active_bits, PRESET_250_BITS);
        assert_eq!(
            p_unlim.pending.unwrap().pending_bits,
            UNLIMITED_DAILY_LIMIT_BITS
        );

        let matured =
            load_daily_limit_policy(&wallet, t0 + 1_000 + DAILY_LIMIT_COOLDOWN_SECS, true).unwrap();
        assert_eq!(matured.active_bits, UNLIMITED_DAILY_LIMIT_BITS);
        assert_eq!(matured.pending, None);
        let disk_matured = std::str::from_utf8(&read_owner_only_file(&sidecar).unwrap())
            .unwrap()
            .to_owned();
        assert_eq!(
            disk_matured,
            format!("active_bits={UNLIMITED_DAILY_LIMIT_BITS}\n")
        );

        // 4. Lowering from Unlimited -> 100 XCR applies immediately (and clears any pending increase).
        let custom_100 = 100 * BITS_PER_CREDIT;
        let (p_lower, msg_lower) = apply_command_for_session(
            DailyLimitCommand::SetBits(custom_100),
            matured,
            &dir,
            false,
            false,
            t0 + 100_000,
        )
        .unwrap();
        assert_eq!(p_lower.active_bits, custom_100);
        assert_eq!(p_lower.pending, None);
        assert!(msg_lower.unwrap().contains("100 XCR per day"));

        // Queue 10,000 XCR, then lower to 50 XCR: applies immediately and clears pending Line 2!
        let (p_q2, _) = apply_command_for_session(
            DailyLimitCommand::SetBits(PRESET_10000_BITS),
            p_lower,
            &dir,
            false,
            false,
            t0 + 100_100,
        )
        .unwrap();
        assert!(p_q2.pending.is_some());
        let custom_50 = 50 * BITS_PER_CREDIT;
        let (p_low2, _) = apply_command_for_session(
            DailyLimitCommand::SetBits(custom_50),
            p_q2,
            &dir,
            false,
            false,
            t0 + 100_200,
        )
        .unwrap();
        assert_eq!(p_low2.active_bits, custom_50);
        assert_eq!(p_low2.pending, None);
        let disk_low2 = std::str::from_utf8(&read_owner_only_file(&sidecar).unwrap())
            .unwrap()
            .to_owned();
        assert_eq!(disk_low2, format!("active_bits={custom_50}\n"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duress_decoy_mode_never_reads_or_writes_real_dailylimit_file() {
        let dir = temp_wallet_dir("decoy");
        let wallet = dir.join("wallet.dat");
        let sidecar = daily_limit_sidecar_path(&wallet);

        // Real wallet has a tighter 100 XCR daily limit saved on disk.
        let real_policy = DailyLimitPolicy {
            active_bits: 100 * BITS_PER_CREDIT,
            pending: None,
        };
        save_daily_limit_policy(&wallet, &real_policy).unwrap();
        let real_bytes_before = read_owner_only_file(&sidecar).unwrap();

        // Decoy session starts from the unremarkable 250 XCR default without reading real file.
        let decoy_start = load_policy_for_session(&dir, true, 1_700_000_000);
        assert_eq!(decoy_start, DailyLimitPolicy::default());

        // Raising, lowering, and cancelling in decoy mode never modifies the real sidecar file.
        let (d1, _) = apply_command_for_session(
            DailyLimitCommand::SetBits(UNLIMITED_DAILY_LIMIT_BITS),
            decoy_start,
            &dir,
            true,
            false,
            1_700_000_010,
        )
        .unwrap();
        assert!(d1.pending.is_some());

        let (d2, _) = apply_command_for_session(
            DailyLimitCommand::SetBits(80 * BITS_PER_CREDIT),
            d1,
            &dir,
            true,
            false,
            1_700_000_020,
        )
        .unwrap();
        assert_eq!(d2.active_bits, 80 * BITS_PER_CREDIT);

        let real_bytes_after = read_owner_only_file(&sidecar).unwrap();
        assert_eq!(real_bytes_before, real_bytes_after);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cooldown_countdown_and_labels_format_cleanly() {
        assert_eq!(format_cooldown_remaining(86_400), "24h 0m left");
        assert_eq!(format_cooldown_remaining(86_399), "24h 0m left");
        assert_eq!(format_cooldown_remaining(86_340), "23h 59m left");
        assert_eq!(format_cooldown_remaining(4_500), "1h 15m left");
        assert_eq!(format_cooldown_remaining(15), "0h 1m left");
        assert_eq!(format_cooldown_remaining(0), "0h 0m left");

        assert_eq!(
            format_limit_label(PRESET_250_BITS, false, true),
            "250 XCR per day (default)"
        );
        assert_eq!(
            format_limit_label(PRESET_1000_BITS, false, true),
            "1,000 XCR per day"
        );
        assert_eq!(
            format_limit_label(UNLIMITED_DAILY_LIMIT_BITS, false, true),
            "Unlimited (no daily cap)"
        );
        assert_eq!(
            format_limit_label(PRESET_1000_BITS, true, true),
            "•••• XCR per day"
        );
    }

    #[test]
    fn card_renders_presets_pending_banner_and_emits_commands() {
        let now = kit::now_unix();
        let snap = UiSnapshot {
            initialized: true,
            daily_limit: DailyLimitPolicy {
                active_bits: PRESET_250_BITS,
                pending: Some(PendingDailyLimit {
                    pending_bits: PRESET_10000_BITS,
                    activates_unix: now + 7_500,
                }),
            },
            ..UiSnapshot::default()
        };
        let (tx, rx) = mpsc::channel();
        let pal = Palette::light();
        let mut h = Harness::builder()
            .with_size(egui::vec2(1000.0, 900.0))
            .build_state(
                move |ctx, form: &mut DailyLimitForm| {
                    if !kit::fonts_ready(ctx) {
                        return;
                    }
                    let th = kit::theme(&pal);
                    egui::CentralPanel::default().show(ctx, |ui| {
                        render(ui, &snap, &th, form, &tx);
                    });
                },
                DailyLimitForm::default(),
            );
        crate::theme_qr::install_fonts(&h.ctx);
        crate::theme_qr::apply_credits_theme(&h.ctx, false);
        h.run();
        h.run();

        assert!(
            h.query_all_by_label_contains("250 XCR per day (default)")
                .next()
                .is_some()
        );
        assert!(
            h.query_all_by_label_contains("10,000 XCR per day")
                .next()
                .is_some()
        );
        assert!(h.query_by_label("Cancel change").is_some());
        assert!(h.query_by_label("No limit").is_some());

        h.get_by_label("Cancel change").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::DailyLimit(DailyLimitCommand::CancelPending))
        ));

        h.get_by_label("No limit").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::DailyLimit(DailyLimitCommand::SetBits(
                UNLIMITED_DAILY_LIMIT_BITS
            )))
        ));

        h.state_mut().custom_xcr = String::from("500");
        h.run();
        h.get_by_label("Apply").click();
        h.run();
        assert!(matches!(
            rx.try_recv(),
            Ok(UserCommand::DailyLimit(DailyLimitCommand::SetBits(bits)))
                if bits == 500 * BITS_PER_CREDIT
        ));
    }
}
