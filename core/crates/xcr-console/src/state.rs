// SPDX-License-Identifier: Apache-2.0
//! Application state, scoped background telemetry worker, zeroizing secret input buffers,
//! single-unlock session caching, and adaptive low-power / SSH-friendly render/event loop.

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_console_node::{Layout, LiveSnapshot, fetch_snapshot};
use xcr_console_render::{BackdropCache, Canvas, Mode, RainField, ScreenPainter, Tone};
use xcr_console_sys::{Event, Key, RawSession, is_unsafe_terminal_char};
use xcr_console_ui::{
    AppTab, DialogLine, Identity, ModalInput, ModalView, build_dashboard_canvas, overlay_modal,
};
use xcr_console_wallet::{
    self as wallet_ops, NewWallet, PassiveStealthScan, SlotRole, ZeroizingSeed,
};
use xcr_sdk::ZeroizingPassphrase;
use xcr_types::Address;

use crate::actions::handle_dashboard_key;
use crate::modals::{build_modal_view, handle_modal_key};

/// Active local 40-FPS render cadence while the user is interacting with the console.
pub(crate) const ACTIVE_FRAME_BUDGET: Duration = Duration::from_millis(25);
/// Inactivity threshold after which local ambient animation drops to low-power idle cadence (`M2`).
pub(crate) const IDLE_ANIMATION_THRESHOLD: Duration = Duration::from_secs(15);
/// Low-power idle poll cadence once local keyboard input has been quiet for `> 15s` (`M2`).
pub(crate) const IDLE_FRAME_BUDGET: Duration = Duration::from_millis(350);
/// Low-power poll cadence when ambient rain is paused (SSH sessions or `--no-rain`, `M2`).
pub(crate) const STATIC_POLL_BUDGET: Duration = Duration::from_millis(250);

const TELEMETRY_INTERVAL: Duration = Duration::from_secs(2);
pub(crate) const PASSIVE_SCAN_BASE_INTERVAL: Duration = Duration::from_secs(30);
pub(crate) const PASSIVE_SCAN_MAX_IDLE_INTERVAL: Duration = Duration::from_secs(180);
pub(crate) const PASSIVE_SCAN_MAX_ERROR_INTERVAL: Duration = Duration::from_secs(300);
pub(crate) const IDLE_LOCK_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Sanitizes untrusted RPC, handle, memo, receipt, or error text for single-line terminal/modal
/// display (`H6`), stripping ANSI/C1 escape sequences (CSI, OSC, DCS, SOS, PM, APC, nF), C0/DEL/C1
/// controls, Unicode BiDi overrides/isolates/marks, zero-width marks, and Unicode Tag characters.
pub(crate) fn sanitize_untrusted_text(raw: &str) -> String {
    let pass1 = wallet_ops::sanitize_terminal_text(raw);
    xcr_sdk::sanitize_terminal_text(&pass1)
}

/// Sanitizes multi-line text (such as numbered 24-word recovery cards) line-by-line while
/// preserving explicit line breaks and ASCII column alignment (`H6`).
pub(crate) fn sanitize_untrusted_multiline(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (idx, line) in raw.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let clean = xcr_console_sys::sanitize_terminal_preserve_spaces(line);
        out.push_str(&xcr_sdk::sanitize_terminal_text(&clean));
    }
    out
}

/// Wipes every byte of `s` (including spare capacity) with volatile zero writes (`H5`).
pub(crate) fn wipe_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    xcr_secrets::zeroize_vec(&mut bytes);
}

/// Fixed-capacity UTF-8 secret input buffer (`H5`) that:
/// - Preallocates its backing `Vec<u8>` up front so typing passphrases, PINs, or 24-word seeds
///   never triggers heap reallocations that leave stale secret prefixes in freed chunks.
/// - Volatile-zeroizes popped UTF-8 bytes in place on every `Key::Backspace` before truncating.
/// - Volatile-zeroizes its entire allocation (live + spare capacity) on `clear()` and `Drop`.
/// - Intentionally omits `Clone` and redacts `Debug` output.
pub(crate) struct SecretInputBuf {
    bytes: Vec<u8>,
    max_chars: usize,
}

impl SecretInputBuf {
    /// Creates a preallocated secret input buffer capped at `max_chars` Unicode scalars and
    /// `byte_capacity` bytes (minimum `256` bytes so no reallocation ever occurs while typing).
    pub(crate) fn with_limits(max_chars: usize, byte_capacity: usize) -> Self {
        let cap = byte_capacity.max(256);
        Self {
            bytes: Vec::with_capacity(cap),
            max_chars,
        }
    }

    /// Preallocated buffer for passphrases / PINs (up to 256 chars, 1 KiB fixed heap buffer).
    pub(crate) fn passphrase() -> Self {
        Self::with_limits(256, 1024)
    }

    /// Preallocated buffer for 24-word recovery phrases (up to 512 chars, 2 KiB fixed heap buffer).
    pub(crate) fn recovery_phrase() -> Self {
        Self::with_limits(512, 2048)
    }

    /// Preallocated buffer for 24-word phrases or `RS(44,36)` Century Backup plates (up to 1024 chars).
    pub(crate) fn backup_plate() -> Self {
        Self::with_limits(1024, 4096)
    }

    /// Constructs a preallocated `SecretInputBuf` initialized from `text` without reallocating.
    pub(crate) fn from_secret_str(text: &str, max_chars: usize) -> Self {
        let cap = text.len().max(256);
        let mut bytes = Vec::with_capacity(cap);
        bytes.extend_from_slice(text.as_bytes());
        Self { bytes, max_chars }
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub(crate) fn char_count(&self) -> usize {
        self.as_str().chars().count()
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    #[cfg(test)]
    pub(crate) fn as_ptr(&self) -> *const u8 {
        self.bytes.as_ptr()
    }

    /// Processes a typing or backspace keystroke without ever reallocating the heap buffer.
    /// Removed UTF-8 bytes on `Key::Backspace` are overwritten in place via
    /// `xcr_secrets::zeroize_bytes` before truncating.
    pub(crate) fn edit(&mut self, key: Key) -> bool {
        match key {
            Key::Backspace => {
                if let Some((idx, _)) = self.as_str().char_indices().next_back() {
                    xcr_secrets::zeroize_bytes(&mut self.bytes[idx..]);
                    self.bytes.truncate(idx);
                }
                true
            }
            Key::Char(ch) if !is_unsafe_terminal_char(ch) && self.char_count() < self.max_chars => {
                let need = ch.len_utf8();
                if self.bytes.len().saturating_add(need) <= self.bytes.capacity() {
                    let mut tmp = [0u8; 4];
                    let encoded = ch.encode_utf8(&mut tmp);
                    self.bytes.extend_from_slice(encoded.as_bytes());
                    xcr_secrets::zeroize_bytes(&mut tmp);
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    /// Volatile-zeroizes every byte in the allocation (live + spare capacity) in place without
    /// reallocating, then resets length to `0`.
    pub(crate) fn clear(&mut self) {
        let cap = self.bytes.capacity();
        self.bytes.resize(cap, 0);
        xcr_secrets::zeroize_bytes(&mut self.bytes);
        self.bytes.clear();
    }

    /// Extracts a trimmed `ZeroizingPassphrase` (single exact-size allocation) and volatile-zeroizes
    /// this buffer in place.
    pub(crate) fn take_passphrase(&mut self) -> ZeroizingPassphrase {
        let trimmed = self.as_str().trim_end_matches(&['\r', '\n'][..]);
        let mut owned = String::with_capacity(trimmed.len());
        owned.push_str(trimmed);
        self.clear();
        ZeroizingPassphrase::new(owned)
    }

    /// Extracts a trimmed `SecretInputBuf` and volatile-zeroizes this buffer in place.
    pub(crate) fn take_trimmed(&mut self, max_chars: usize) -> Self {
        let out = Self::from_secret_str(self.as_str().trim(), max_chars);
        self.clear();
        out
    }
}

impl core::fmt::Debug for SecretInputBuf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretInputBuf {
    fn drop(&mut self) {
        xcr_secrets::zeroize_vec(&mut self.bytes);
    }
}

/// Active unlocked wallet session cached in memory after ONE Argon2id unlock (`C3`, `H3`).
///
/// Both `pin` and `seed` automatically volatile-zeroize their buffers on `Drop`.
pub(crate) struct UnlockedSession {
    pub(crate) pin: ZeroizingPassphrase,
    pub(crate) seed: ZeroizingSeed,
    pub(crate) role: SlotRole,
    pub(crate) address: Address,
    pub(crate) stealth_cursor: Option<u64>,
}

impl core::fmt::Debug for UnlockedSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnlockedSession")
            .field("pin", &"[REDACTED]")
            .field("seed", &"[REDACTED]")
            .field("role", &self.role)
            .field("address", &self.address)
            .field("stealth_cursor", &self.stealth_cursor)
            .finish()
    }
}

impl Drop for UnlockedSession {
    fn drop(&mut self) {
        self.stealth_cursor = None;
    }
}

/// Wallet tracking state owned by the background telemetry/passive-scan worker (`C3`, `H3`).
///
/// Intentionally holds NO passphrase so background polling can NEVER run Argon2id.
pub(crate) enum TrackedWallet {
    WatchOnly {
        address: Address,
    },
    Unlocked {
        address: Address,
        seed: ZeroizingSeed,
        role: SlotRole,
        stealth_cursor: Option<u64>,
    },
}

impl TrackedWallet {
    pub(crate) fn address(&self) -> &Address {
        match self {
            Self::WatchOnly { address } | Self::Unlocked { address, .. } => address,
        }
    }
}

pub(crate) enum WorkerCmd {
    Refresh,
    ResetWallet(Option<TrackedWallet>),
    Stop,
}

/// Jittered exponential backoff scheduler for background passive stealth polling (`C3`).
pub(crate) struct PassivePollScheduler {
    next_due: Instant,
    idle_streak: u32,
    error_streak: u32,
    rng: u64,
}

impl PassivePollScheduler {
    pub(crate) fn new(now: Instant) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x517c_c1b7_2722_0a95);
        let pid = u64::from(std::process::id()).rotate_left(17);
        Self::with_seed(now, nanos ^ pid ^ 0x9e37_79b9_7f4a_7c15)
    }

    pub(crate) fn with_seed(now: Instant, seed: u64) -> Self {
        Self {
            next_due: now,
            idle_streak: 0,
            error_streak: 0,
            rng: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    pub(crate) fn is_due(&self, now: Instant) -> bool {
        now >= self.next_due
    }

    #[cfg(test)]
    pub(crate) fn next_due(&self) -> Instant {
        self.next_due
    }

    pub(crate) fn reset_now(&mut self, now: Instant) {
        self.idle_streak = 0;
        self.error_streak = 0;
        self.next_due = now;
    }

    fn next_jittered(&mut self, base: Duration) -> Duration {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        // Uniform jitter in [85%, 115%] of `base` (basis points 8500..=11500).
        let bps = 8_500u64 + (x % 3_001);
        let ms = base.as_millis() as u64;
        Duration::from_millis(ms.saturating_mul(bps) / 10_000)
    }

    pub(crate) fn record_activity(&mut self, now: Instant) -> Duration {
        self.idle_streak = 0;
        self.error_streak = 0;
        let delay = self.next_jittered(PASSIVE_SCAN_BASE_INTERVAL);
        self.next_due = now + delay;
        delay
    }

    pub(crate) fn record_idle(&mut self, now: Instant) -> Duration {
        self.error_streak = 0;
        self.idle_streak = self.idle_streak.saturating_add(1).min(4);
        let mult = 1u32 << self.idle_streak;
        let scaled = PASSIVE_SCAN_BASE_INTERVAL
            .saturating_mul(mult)
            .min(PASSIVE_SCAN_MAX_IDLE_INTERVAL);
        let delay = self.next_jittered(scaled);
        self.next_due = now + delay;
        delay
    }

    pub(crate) fn record_error(&mut self, now: Instant) -> Duration {
        self.error_streak = self.error_streak.saturating_add(1).min(4);
        let mult = 1u32 << self.error_streak;
        let scaled = PASSIVE_SCAN_BASE_INTERVAL
            .saturating_mul(mult)
            .min(PASSIVE_SCAN_MAX_ERROR_INTERVAL);
        let delay = self.next_jittered(scaled);
        self.next_due = now + delay;
        delay
    }
}

/// Runs one zero-Argon2id passive stealth scan step using the cached `ZeroizingSeed`, `SlotRole`,
/// and monotonically advancing `stealth_cursor`, updating the jittered backoff scheduler (`C3`, `H3`).
pub(crate) fn poll_passive_stealth_with<F>(
    tracked: &mut TrackedWallet,
    scheduler: &mut PassivePollScheduler,
    now: Instant,
    scan_fn: F,
) -> Option<Result<PassiveStealthScan, String>>
where
    F: FnOnce(&ZeroizingSeed, SlotRole, Option<u64>) -> Result<PassiveStealthScan, String>,
{
    let TrackedWallet::Unlocked {
        seed,
        role,
        stealth_cursor,
        ..
    } = tracked
    else {
        return None;
    };
    if !scheduler.is_due(now) {
        return None;
    }

    let prev_cursor = *stealth_cursor;
    match scan_fn(seed, *role, prev_cursor) {
        Ok(scan) => {
            let next_cursor = prev_cursor.map_or(scan.next_seq, |prev| prev.max(scan.next_seq));
            let cursor_advanced = prev_cursor.is_some_and(|prev| next_cursor > prev);
            *stealth_cursor = Some(next_cursor);
            if scan.scanned > 0 || scan.pending_bits > 0 || scan.settled_bits > 0 || cursor_advanced
            {
                let _ = scheduler.record_activity(now);
            } else {
                let _ = scheduler.record_idle(now);
            }
            Some(Ok(scan))
        }
        Err(err) => {
            let _ = scheduler.record_error(now);
            Some(Err(err))
        }
    }
}

/// Production passive stealth scan step wired directly to
/// `xcr_console_wallet::scan_and_claim_passive_with_seed` (ZERO Argon2id derivations, monotonic
/// stealth cursor, decoy-safe, jittered backoff on idle/error).
pub(crate) fn poll_passive_stealth_once(
    layout: &Layout,
    tracked: &mut TrackedWallet,
    scheduler: &mut PassivePollScheduler,
    now: Instant,
) -> Option<Result<PassiveStealthScan, String>> {
    poll_passive_stealth_with(tracked, scheduler, now, |seed, role, from_seq| {
        let _ = xcr_console_node::local_rpc(layout)?;
        wallet_ops::scan_and_claim_passive_with_seed(layout, seed, role, from_seq)
    })
}

/// Detects whether the console is running inside an SSH session (`SSH_CONNECTION`, `SSH_TTY`, or
/// `SSH_CLIENT`) so animation can pause automatically to eliminate bandwidth/CPU spin (`M2`).
pub(crate) fn is_ssh_session_from_env(
    ssh_connection: Option<&str>,
    ssh_tty: Option<&str>,
    ssh_client: Option<&str>,
) -> bool {
    [ssh_connection, ssh_tty, ssh_client]
        .into_iter()
        .flatten()
        .any(|v| !v.trim().is_empty())
}

pub(crate) fn is_ssh_session() -> bool {
    let conn = std::env::var("SSH_CONNECTION").ok();
    let tty = std::env::var("SSH_TTY").ok();
    let client = std::env::var("SSH_CLIENT").ok();
    is_ssh_session_from_env(conn.as_deref(), tty.as_deref(), client.as_deref())
}

/// Launch options controlling ambient rain and SSH/low-power frame pacing (`M2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TuiOptions {
    pub(crate) disable_rain: bool,
    pub(crate) ssh_session: bool,
}

impl TuiOptions {
    pub(crate) fn from_env(no_rain_flag: bool) -> Self {
        let env_no_rain = std::env::var("CREDITS_NO_RAIN").ok().is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        Self {
            disable_rain: no_rain_flag || env_no_rain,
            ssh_session: is_ssh_session(),
        }
    }

    pub(crate) const fn rain_disabled(self) -> bool {
        self.disable_rain || self.ssh_session
    }
}

/// Adaptive frame-rate and animation decision for the TUI render loop (`M2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FramePacing {
    /// Whether to draw ambient rain glyphs onto the canvas backdrop.
    pub(crate) paint_rain: bool,
    /// Whether to advance rain animation physics on this tick (forces repaint).
    pub(crate) animate_rain: bool,
    /// Poll timeout before the next idle check (wakes immediately on any keypress).
    pub(crate) frame_budget: Duration,
}

/// Computes adaptive frame pacing (`M2`):
/// - Over SSH or with `--no-rain`: pauses rain completely (`paint_rain = false`) and sleeps up to
///   `STATIC_POLL_BUDGET` (`250ms`) while waking immediately on keypress.
/// - Local interactive idle (`idle_for >= 15s`): pauses rain stepping and drops wake cadence from
///   40 FPS (`25ms`) to `IDLE_FRAME_BUDGET` (`350ms`).
/// - Local interactive active (`idle_for < 15s`): full smooth 40-FPS (`25ms`) animation.
pub(crate) fn compute_frame_pacing(opts: TuiOptions, idle_for: Duration) -> FramePacing {
    if opts.rain_disabled() {
        return FramePacing {
            paint_rain: false,
            animate_rain: false,
            frame_budget: STATIC_POLL_BUDGET,
        };
    }
    if idle_for >= IDLE_ANIMATION_THRESHOLD {
        return FramePacing {
            paint_rain: true,
            animate_rain: false,
            frame_budget: IDLE_FRAME_BUDGET,
        };
    }
    FramePacing {
        paint_rain: true,
        animate_rain: true,
        frame_budget: ACTIVE_FRAME_BUDGET,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingWalletAction {
    None,
    Receive,
    Send,
    PayThisWallet,
    History,
    VerifyBackup,
    SweepNodeWallet,
}

pub(crate) enum ActiveModal {
    Message {
        title: String,
        tone: Tone,
        lines: Vec<DialogLine>,
    },
    Unlock {
        buf: SecretInputBuf,
        error: Option<String>,
        after: PendingWalletAction,
    },
    ChooseHandle {
        buf: String,
        error: Option<String>,
    },
    ConfirmReplace {
        buf: String,
        desired_handle: Option<String>,
        for_restore_words: Option<SecretInputBuf>,
    },
    NewPinFirst {
        buf: SecretInputBuf,
        error: Option<String>,
        replace: bool,
        desired_handle: Option<String>,
        restore_words: Option<SecretInputBuf>,
    },
    NewPinConfirm {
        first: ZeroizingPassphrase,
        buf: SecretInputBuf,
        replace: bool,
        desired_handle: Option<String>,
        restore_words: Option<SecretInputBuf>,
    },
    BackupWords {
        created: NewWallet,
        buf: String,
        reminded: bool,
    },
    RestoreWords {
        buf: SecretInputBuf,
        error: Option<String>,
    },
    Profiles {
        profiles: Vec<String>,
        active: String,
        buf: String,
        error: Option<String>,
    },
    VerifyBackup {
        buf: SecretInputBuf,
        error: Option<String>,
    },
    SendRecipient {
        buf: String,
        error: Option<String>,
    },
    SendAmount {
        to: String,
        buf: String,
        error: Option<String>,
    },
    SendMemo {
        to: String,
        amount: String,
        buf: String,
    },
    SendConfirm {
        to: String,
        amount: String,
        memo: String,
        buf: String,
    },
    SelectNetwork {
        current: String,
        was_running: bool,
    },
}

impl ActiveModal {
    /// Returns `true` for any modal that handles passphrases, PINs, 24-word recovery seeds,
    /// backup verification, wallet creation/restoration, or private payment details (`H5`).
    pub(crate) fn is_sensitive(&self) -> bool {
        matches!(
            self,
            Self::Unlock { .. }
                | Self::ConfirmReplace { .. }
                | Self::NewPinFirst { .. }
                | Self::NewPinConfirm { .. }
                | Self::BackupWords { .. }
                | Self::RestoreWords { .. }
                | Self::VerifyBackup { .. }
                | Self::SendRecipient { .. }
                | Self::SendAmount { .. }
                | Self::SendMemo { .. }
                | Self::SendConfirm { .. }
        )
    }

    fn zeroize_secrets(&mut self) {
        match self {
            Self::Unlock { buf, .. }
            | Self::NewPinFirst { buf, .. }
            | Self::NewPinConfirm { buf, .. }
            | Self::RestoreWords { buf, .. }
            | Self::VerifyBackup { buf, .. } => buf.clear(),
            Self::BackupWords { buf, .. } | Self::SendMemo { buf, .. } => wipe_string(buf),
            Self::SendConfirm { memo, buf, .. } => {
                wipe_string(memo);
                wipe_string(buf);
            }
            _ => {}
        }
        if let Self::NewPinFirst {
            restore_words: Some(w),
            ..
        }
        | Self::NewPinConfirm {
            restore_words: Some(w),
            ..
        }
        | Self::ConfirmReplace {
            for_restore_words: Some(w),
            ..
        } = self
        {
            w.clear();
        }
    }
}

impl Drop for ActiveModal {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Formats the unlocked dashboard `Identity::Open { text }` string with strict `SlotRole`
/// isolation (`H3`): under `SlotRole::Decoy`, never leaks the real wallet's handle sidecar.
pub(crate) fn format_identity_label(layout: &Layout, payable_addr: &str, role: SlotRole) -> String {
    let clean_addr = sanitize_untrusted_text(payable_addr);
    let profile = wallet_ops::active_profile_name(layout);
    let watch_tag = if wallet_ops::is_active_profile_watch_only(layout) {
        " [watch-only]"
    } else {
        ""
    };
    if let Some(handle) = wallet_ops::active_handle_badge_for_role(layout, role) {
        format!(
            "{} · profile: {}{}\n{}",
            sanitize_untrusted_text(&handle),
            sanitize_untrusted_text(&profile),
            watch_tag,
            clean_addr
        )
    } else if profile != wallet_ops::DEFAULT_PROFILE || !watch_tag.is_empty() {
        format!(
            "Profile: {}{}\n{}",
            sanitize_untrusted_text(&profile),
            watch_tag,
            clean_addr
        )
    } else {
        clean_addr
    }
}

/// Derives the active network's dashboard identity label and account `Address` directly from a
/// cached `ZeroizingSeed` and `SlotRole` with ZERO Argon2id KDF derivations (`C3`, `H3`).
pub(crate) fn derive_identity_from_seed(
    layout: &Layout,
    seed: &ZeroizingSeed,
    role: SlotRole,
) -> (String, Address) {
    let keys =
        xcr_sdk::wallet_keys::network_seed_zeroizing(seed.as_bytes(), layout.network_profile());
    let address = xcr_sdk::account_keypair(keys.as_bytes()).address();
    let payable_addr = xcr_sdk::format_payable_address(&address);
    let label = format_identity_label(layout, &payable_addr, role);
    (label, address)
}

/// Formats the unlocked dashboard `Identity::Open { text }` string using a role-aware unlock
/// (`H3`, also used for zero-passphrase watch-only profiles).
pub(crate) fn open_identity_label(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(String, Address), String> {
    let (payable_addr, address, role) = wallet_ops::account_identity_with_role(layout, pin)?;
    Ok((format_identity_label(layout, &payable_addr, role), address))
}

pub(crate) struct AppState {
    pub(crate) tab: AppTab,
    pub(crate) selected_action: usize,
    pub(crate) session: Option<UnlockedSession>,
    pub(crate) watch_only: bool,
    pub(crate) watch_address: Option<Address>,
    pub(crate) who: Identity,
    pub(crate) modal: Option<ActiveModal>,
    pub(crate) last_activity: Instant,
    pub(crate) needs_sensitive_wipe: bool,
    pub(crate) should_quit: bool,
}

impl AppState {
    pub(crate) fn new(layout: &Layout, initial_tab: AppTab) -> Self {
        let now = Instant::now();
        if wallet_ops::is_active_profile_watch_only(layout) {
            let empty_pin = ZeroizingPassphrase::new(String::new());
            if let Ok((text, addr)) = open_identity_label(layout, &empty_pin) {
                return Self {
                    tab: initial_tab,
                    selected_action: 0,
                    session: None,
                    watch_only: true,
                    watch_address: Some(addr),
                    who: Identity::Open { text },
                    modal: None,
                    last_activity: now,
                    needs_sensitive_wipe: false,
                    should_quit: false,
                };
            }
        }
        let has_wallet = wallet_ops::has_active_wallet(layout);
        let who = if has_wallet {
            Identity::Locked
        } else {
            Identity::Missing
        };
        let modal = if initial_tab == AppTab::Wallet && has_wallet {
            Some(ActiveModal::Unlock {
                buf: SecretInputBuf::passphrase(),
                error: None,
                after: PendingWalletAction::None,
            })
        } else {
            None
        };
        Self {
            tab: initial_tab,
            selected_action: 0,
            session: None,
            watch_only: false,
            watch_address: None,
            who,
            modal,
            last_activity: now,
            needs_sensitive_wipe: false,
            should_quit: false,
        }
    }

    pub(crate) fn is_unlocked(&self) -> bool {
        self.session.is_some()
    }

    pub(crate) fn set_tab(&mut self, next: AppTab) {
        if self.tab != next {
            self.tab = next;
            self.selected_action = 0;
        }
    }

    pub(crate) fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    pub(crate) fn mark_sensitive_wipe(&mut self) {
        self.needs_sensitive_wipe = true;
    }

    pub(crate) fn take_sensitive_wipe(&mut self) -> bool {
        std::mem::replace(&mut self.needs_sensitive_wipe, false)
    }

    /// Caches the single-Argon2id unlocked `(ZeroizingSeed, SlotRole, stealth_cursor)` session
    /// and notifies the background worker to poll passively with ZERO Argon2id derivations (`C3`, `H3`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn unlock_with_session(
        &mut self,
        layout: &Layout,
        pin: ZeroizingPassphrase,
        seed: ZeroizingSeed,
        role: SlotRole,
        payable_addr: &str,
        address: Address,
        cmd_tx: &Sender<WorkerCmd>,
    ) {
        let label = format_identity_label(layout, payable_addr, role);
        self.who = Identity::Open { text: label };
        self.watch_only = false;
        self.watch_address = None;
        let worker_seed = seed.clone();
        self.session = Some(UnlockedSession {
            pin,
            seed,
            role,
            address,
            stealth_cursor: None,
        });
        let _ = cmd_tx.send(WorkerCmd::ResetWallet(Some(TrackedWallet::Unlocked {
            address,
            seed: worker_seed,
            role,
            stealth_cursor: None,
        })));
        let _ = cmd_tx.send(WorkerCmd::Refresh);
    }

    /// Immediately wipes & drops the cached seed and passphrase, notifies the background worker
    /// to drop its cached seed, and schedules a sensitive framebuffer/input wipe (`C3`, `H5`).
    pub(crate) fn lock_wallet(&mut self, layout: &Layout, cmd_tx: &Sender<WorkerCmd>) {
        self.session = None;
        self.who = if wallet_ops::has_active_wallet(layout) {
            Identity::Locked
        } else {
            Identity::Missing
        };
        self.needs_sensitive_wipe = true;
        let _ = cmd_tx.send(WorkerCmd::ResetWallet(None));
    }

    /// Closes any open modal, flagging a sensitive wipe if the closed modal held sensitive content.
    pub(crate) fn close_modal(&mut self) {
        if let Some(prev) = self.modal.take()
            && prev.is_sensitive()
        {
            self.needs_sensitive_wipe = true;
        }
    }

    /// Wipes all cached secrets and open modals immediately on TUI exit (`H5`).
    pub(crate) fn clear_sensitive_state(&mut self) {
        self.close_modal();
        self.session = None;
        self.needs_sensitive_wipe = true;
    }

    /// Automatically wipes the unlocked seed, passphrase, AND any open sensitive modal (INCLUDING
    /// `BackupWords` — never exempted! `H5`) after `IDLE_LOCK_TIMEOUT` (15 minutes) of inactivity,
    /// scheduling a framebuffer + input buffer wipe.
    pub(crate) fn maybe_auto_lock(
        &mut self,
        layout: &Layout,
        now: Instant,
        cmd_tx: &Sender<WorkerCmd>,
    ) -> bool {
        let was_backup_words = matches!(self.modal, Some(ActiveModal::BackupWords { .. }));
        if (self.watch_only || self.session.is_none()) && !was_backup_words {
            return false;
        }
        if now.saturating_duration_since(self.last_activity) < IDLE_LOCK_TIMEOUT {
            return false;
        }
        self.session = None;
        self.who = if wallet_ops::has_active_wallet(layout) {
            Identity::Locked
        } else {
            Identity::Missing
        };
        self.needs_sensitive_wipe = true;
        let _ = cmd_tx.send(WorkerCmd::ResetWallet(None));
        let notice = if was_backup_words {
            "Wallet automatically locked after 15 minutes of inactivity; recovery words, seed, and passphrase were wiped from memory and screen buffers. Press [u] to unlock."
        } else {
            "Wallet automatically locked after 15 minutes of inactivity; seed and passphrase were wiped from memory and screen buffers. Press [u] to unlock."
        };
        self.modal = Some(ActiveModal::Message {
            title: "Session Auto-Locked".to_owned(),
            tone: Tone::Warning,
            lines: vec![DialogLine::Text(notice.to_owned())],
        });
        true
    }
}

/// Flushes a pending sensitive wipe across `Canvas` (when provided), `ScreenPainter`, and
/// `RawSession` input buffers (`H5`), returning `true` if a wipe was performed.
pub(crate) fn flush_sensitive_wipe(
    app: &mut AppState,
    canvas: Option<&mut Canvas>,
    painter: &mut ScreenPainter,
    raw: &mut RawSession,
) -> bool {
    if !app.take_sensitive_wipe() {
        return false;
    }
    if let Some(c) = canvas {
        c.wipe_sensitive();
    }
    painter.wipe_sensitive();
    raw.wipe_input_buffers();
    true
}

/// Runs the interactive TUI with adaptive SSH/idle frame pacing (or emits a plain snapshot when
/// stdout is piped).
pub fn run_tui(initial_tab: AppTab) -> ExitCode {
    run_tui_with_options(initial_tab, TuiOptions::from_env(false))
}

pub(crate) fn run_tui_with_options(initial_tab: AppTab, opts: TuiOptions) -> ExitCode {
    // M2: Strictly non-blocking startup (zero UDP probes on the UI thread).
    let layout = Layout::from_env();
    let mode = xcr_console_render::mode();

    if !xcr_console_sys::is_interactive_tty() || mode == Mode::Plain {
        return run_plain_snapshot(&layout, initial_tab);
    }

    {
        let mut raw = RawSession::enter(true);
        let mut painter = ScreenPainter::new();
        let mut backdrop_cache = BackdropCache::new();
        let (mut cols, mut rows) = xcr_console_sys::size();
        let mut rain = RainField::new(cols, rows);
        let mut app = AppState::new(&layout, initial_tab);

        let shared = Mutex::new(LiveSnapshot::empty(layout.network_name()));
        let shared_layout = Mutex::new(layout.clone());
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>();
        let initial_watch_addr = app.watch_address;

        std::thread::scope(|scope| {
            let shared_ref = &shared;
            let shared_layout_ref = &shared_layout;
            let base_layout = layout.clone();
            scope.spawn(move || {
                // M2: Lazily probe live cloud seed node directories off the UI thread so TUI
                // startup is instant while still auto-attaching on droplet servers.
                let worker_layout = base_layout.with_live_server_node_dir();
                if worker_layout.node_dir_override().is_some() {
                    let mut guard = shared_layout_ref.lock().unwrap_or_else(|p| p.into_inner());
                    *guard = worker_layout.clone();
                }

                let mut tracked_wallet: Option<TrackedWallet> =
                    initial_watch_addr.map(|address| TrackedWallet::WatchOnly { address });
                let mut passive_scheduler = PassivePollScheduler::new(Instant::now());

                loop {
                    let now = Instant::now();
                    if let Some(ref mut tracked) = tracked_wallet {
                        let _ = poll_passive_stealth_once(
                            &worker_layout,
                            tracked,
                            &mut passive_scheduler,
                            now,
                        );
                    }
                    let tracked_addr = tracked_wallet.as_ref().map(TrackedWallet::address);
                    let data = fetch_snapshot(&worker_layout, tracked_addr);
                    {
                        let mut guard = shared_ref.lock().unwrap_or_else(|p| p.into_inner());
                        guard.apply(data);
                    }
                    match cmd_rx.recv_timeout(TELEMETRY_INTERVAL) {
                        Ok(WorkerCmd::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                        Ok(WorkerCmd::Refresh) => {
                            passive_scheduler.reset_now(Instant::now());
                        }
                        Ok(WorkerCmd::ResetWallet(wallet_state)) => {
                            tracked_wallet = wallet_state;
                            passive_scheduler.reset_now(Instant::now());
                            let mut guard = shared_ref.lock().unwrap_or_else(|p| p.into_inner());
                            guard.reset_wallet_tracking();
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                    while let Ok(extra) = cmd_rx.try_recv() {
                        match extra {
                            WorkerCmd::Stop => return,
                            WorkerCmd::Refresh => {
                                passive_scheduler.reset_now(Instant::now());
                            }
                            WorkerCmd::ResetWallet(wallet_state) => {
                                tracked_wallet = wallet_state;
                                passive_scheduler.reset_now(Instant::now());
                                let mut guard =
                                    shared_ref.lock().unwrap_or_else(|p| p.into_inner());
                                guard.reset_wallet_tracking();
                            }
                        }
                    }
                }
            });

            let mut last_tick = Instant::now();
            let mut dirty = true;
            let mut last_rendered_readings = usize::MAX;

            while !app.should_quit {
                let now = Instant::now();
                let dt = (now - last_tick).as_secs_f32().clamp(0.001, 0.08);
                last_tick = now;

                if app.maybe_auto_lock(&layout, now, &cmd_tx) {
                    dirty = true;
                }

                if flush_sensitive_wipe(&mut app, None, &mut painter, &mut raw) {
                    dirty = true;
                }

                let (cur_c, cur_r) = xcr_console_sys::size();
                if (cur_c, cur_r) != (cols, rows) {
                    cols = cur_c;
                    rows = cur_r;
                    rain.resize(cols, rows);
                    painter.invalidate();
                    dirty = true;
                }

                let idle_for = now.saturating_duration_since(app.last_activity);
                let pacing = compute_frame_pacing(opts, idle_for);
                if pacing.animate_rain {
                    rain.step(dt);
                    dirty = true;
                }

                let snap = {
                    let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                    guard.clone_snapshot()
                };
                if snap.readings != last_rendered_readings {
                    dirty = true;
                }

                let rain_ref = pacing.paint_rain.then_some(&rain);

                if dirty {
                    let mut canvas = build_dashboard_canvas(
                        app.tab,
                        &snap.network_name,
                        &app.who,
                        &snap,
                        app.selected_action,
                        cols,
                        rows,
                        &mut backdrop_cache,
                        rain_ref,
                    );

                    let is_sensitive_frame =
                        app.modal.as_ref().is_some_and(ActiveModal::is_sensitive);
                    let cursor = if let Some(modal_state) = &app.modal {
                        let built = build_modal_view(modal_state);
                        let view = ModalView {
                            title: &built.title,
                            tone: built.tone,
                            lines: &built.lines,
                            input: built.input.as_ref().map(|inp| ModalInput {
                                label: &inp.label,
                                value: &inp.value,
                                secret: inp.secret,
                                placeholder: &inp.placeholder,
                            }),
                            footer_hint: &built.footer_hint,
                        };
                        overlay_modal(&mut canvas, &view)
                    } else {
                        None
                    };

                    painter.present(&canvas, mode, cursor);
                    if is_sensitive_frame {
                        canvas.wipe_sensitive();
                    }
                    last_rendered_readings = snap.readings;
                    dirty = false;
                }

                let elapsed = last_tick.elapsed();
                let wait = pacing.frame_budget.saturating_sub(elapsed);
                if let Some(first_ev) = raw.poll_event(wait) {
                    let active_layout = shared_layout
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    handle_event(
                        first_ev,
                        &mut app,
                        &active_layout,
                        &snap,
                        cols,
                        rows,
                        &mut painter,
                        &mut backdrop_cache,
                        rain_ref,
                        mode,
                        &cmd_tx,
                    );
                    for _ in 0..32 {
                        let Some(ev) = raw.poll_event(Duration::ZERO) else {
                            break;
                        };
                        handle_event(
                            ev,
                            &mut app,
                            &active_layout,
                            &snap,
                            cols,
                            rows,
                            &mut painter,
                            &mut backdrop_cache,
                            rain_ref,
                            mode,
                            &cmd_tx,
                        );
                        if app.should_quit {
                            break;
                        }
                    }
                    dirty = true;
                }
            }

            app.clear_sensitive_state();
            let _ = flush_sensitive_wipe(&mut app, None, &mut painter, &mut raw);
            let _ = cmd_tx.send(WorkerCmd::ResetWallet(None));
            let _ = cmd_tx.send(WorkerCmd::Stop);
        });
    }

    println!("Credits console closed. The background miner/node keeps running if started.");
    ExitCode::SUCCESS
}

fn run_plain_snapshot(base_layout: &Layout, tab: AppTab) -> ExitCode {
    let layout = base_layout.clone().with_live_server_node_dir();
    let (who, watch_addr) = if wallet_ops::is_active_profile_watch_only(&layout) {
        let empty = ZeroizingPassphrase::new(String::new());
        match open_identity_label(&layout, &empty) {
            Ok((text, addr)) => (Identity::Open { text }, Some(addr)),
            Err(_) => (Identity::Locked, None),
        }
    } else if wallet_ops::has_active_wallet(&layout) {
        (Identity::Locked, None)
    } else {
        (Identity::Missing, None)
    };
    let data = fetch_snapshot(&layout, watch_addr.as_ref());
    let mut snap = LiveSnapshot::empty(layout.network_name());
    snap.apply(data);
    let mut cache = BackdropCache::new();
    let mut canvas = build_dashboard_canvas(
        tab,
        &snap.network_name,
        &who,
        &snap,
        0,
        100,
        30,
        &mut cache,
        None,
    );
    print!("{}", canvas.render_full(Mode::Plain, None));
    canvas.wipe_sensitive();
    let _ = io::stdout().flush();
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments)]
fn handle_event(
    ev: Event,
    app: &mut AppState,
    layout: &Layout,
    snap: &LiveSnapshot,
    cols: usize,
    rows: usize,
    painter: &mut ScreenPainter,
    backdrop_cache: &mut BackdropCache,
    rain: Option<&RainField>,
    mode: Mode,
    cmd_tx: &Sender<WorkerCmd>,
) {
    match ev {
        Event::Resize(_, _) => {
            painter.invalidate();
        }
        Event::Key(Key::CtrlC) => {
            app.clear_sensitive_state();
            app.should_quit = true;
        }
        Event::Key(key) => {
            app.touch_activity();
            if app.modal.is_some() {
                handle_modal_key(
                    key,
                    app,
                    layout,
                    snap,
                    cols,
                    rows,
                    painter,
                    backdrop_cache,
                    rain,
                    mode,
                    cmd_tx,
                );
            } else {
                handle_dashboard_key(
                    key,
                    app,
                    layout,
                    snap,
                    cols,
                    rows,
                    painter,
                    backdrop_cache,
                    rain,
                    mode,
                    cmd_tx,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_console_node::TempLayout;

    #[test]
    fn initial_state_reflects_wallet_presence_and_tab_switching_resets_cursor() {
        let tmp = TempLayout::new("app-state");
        let mut st = AppState::new(&tmp.layout, AppTab::Wallet);
        assert!(matches!(st.who, Identity::Missing));
        assert!(st.modal.is_none());

        st.selected_action = 4;
        st.set_tab(AppTab::Node);
        assert_eq!(st.tab, AppTab::Node);
        assert_eq!(st.selected_action, 0);
    }

    #[test]
    fn watch_only_auto_opens_without_unlock_prompt_and_idle_auto_lock_wipes_session() {
        let src_tmp = TempLayout::new("state-watch-src");
        let dst_tmp = TempLayout::new("state-watch-dst");
        let _w = wallet_ops::create_profile_wallet(
            &src_tmp.layout,
            Some("@cold.xcr"),
            "cold-secret-pass1",
            false,
        )
        .unwrap();
        let uri = wallet_ops::export_active_watch_descriptor(&src_tmp.layout, "cold-secret-pass1")
            .unwrap();
        wallet_ops::import_watch_only_profile(&dst_tmp.layout, "cold", &uri).unwrap();

        let watch_state = AppState::new(&dst_tmp.layout, AppTab::Wallet);
        assert!(watch_state.watch_only);
        assert!(!watch_state.is_unlocked());
        assert!(watch_state.modal.is_none());
        assert!(matches!(watch_state.who, Identity::Open { .. }));

        // Full spending wallet auto-locks after IDLE_LOCK_TIMEOUT:
        let pin = ZeroizingPassphrase::new("cold-secret-pass1".to_owned());
        let (seed, role, payable, addr) =
            wallet_ops::unlock_active_wallet(&src_tmp.layout, &pin).unwrap();
        let mut full_state = AppState::new(&src_tmp.layout, AppTab::Wallet);
        let (tx, rx) = mpsc::channel();
        full_state.unlock_with_session(&src_tmp.layout, pin, seed, role, &payable, addr, &tx);
        // Drain initial unlock worker commands:
        assert!(matches!(
            rx.try_recv(),
            Ok(WorkerCmd::ResetWallet(Some(TrackedWallet::Unlocked { .. })))
        ));
        assert!(matches!(rx.try_recv(), Ok(WorkerCmd::Refresh)));
        full_state.modal = None;
        full_state.needs_sensitive_wipe = false;

        let future = full_state.last_activity + IDLE_LOCK_TIMEOUT + Duration::from_secs(1);
        assert!(full_state.maybe_auto_lock(&src_tmp.layout, future, &tx));
        assert!(!full_state.is_unlocked());
        assert!(full_state.needs_sensitive_wipe);
        assert!(matches!(full_state.who, Identity::Locked));
        assert!(matches!(rx.try_recv(), Ok(WorkerCmd::ResetWallet(None))));
    }

    #[test]
    fn backup_words_modal_is_never_exempt_from_15_minute_auto_lock_and_triggers_wipe() {
        let tmp = TempLayout::new("state-backup-autolock");
        let created = wallet_ops::create_wallet(&tmp.layout, "backup-passphrase-1", false).unwrap();
        let pin = ZeroizingPassphrase::new("backup-passphrase-1".to_owned());
        let (seed, role, payable, addr) =
            wallet_ops::unlock_active_wallet(&tmp.layout, &pin).unwrap();

        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);
        let (tx, rx) = mpsc::channel();
        app.unlock_with_session(&tmp.layout, pin, seed, role, &payable, addr, &tx);
        let _ = rx.try_recv();
        let _ = rx.try_recv();

        app.modal = Some(ActiveModal::BackupWords {
            created,
            buf: String::new(),
            reminded: false,
        });
        app.needs_sensitive_wipe = false;

        // Before 15 minutes: BackupWords stays open.
        let before = app.last_activity + IDLE_LOCK_TIMEOUT - Duration::from_secs(1);
        assert!(!app.maybe_auto_lock(&tmp.layout, before, &tx));
        assert!(matches!(app.modal, Some(ActiveModal::BackupWords { .. })));
        assert!(app.is_unlocked());

        // At/after 15 minutes: BackupWords MUST auto-lock, wipe seed/words, and trigger screen wipe!
        let after = app.last_activity + IDLE_LOCK_TIMEOUT;
        assert!(app.maybe_auto_lock(&tmp.layout, after, &tx));
        assert!(!app.is_unlocked());
        assert!(matches!(app.who, Identity::Locked));
        assert!(
            app.needs_sensitive_wipe,
            "closing BackupWords via auto-lock must request sensitive framebuffer/input wipe"
        );
        assert!(matches!(
            app.modal,
            Some(ActiveModal::Message { ref title, .. }) if title == "Session Auto-Locked"
        ));
        assert!(matches!(rx.try_recv(), Ok(WorkerCmd::ResetWallet(None))));

        // Verify flush_sensitive_wipe wipes canvas, painter, and raw session buffers cleanly:
        let mut cache = BackdropCache::new();
        let mut canvas = Canvas::with_backdrop(80, 24, 72, &mut cache, None);
        canvas.put_str(
            4,
            4,
            40,
            "secret recovery word",
            xcr_console_render::WHITE,
            true,
        );
        let mut painter = ScreenPainter::new();
        let _ = painter.diff_into(&canvas, Mode::True, None);
        let mut raw = RawSession::enter(false);

        assert!(flush_sensitive_wipe(
            &mut app,
            Some(&mut canvas),
            &mut painter,
            &mut raw
        ));
        assert!(!app.needs_sensitive_wipe);
        assert!(
            canvas.cells.iter().all(|c| c.ch == ' '),
            "canvas.wipe_sensitive must overwrite every cell"
        );
        // Subsequent call is a no-op once flushed:
        assert!(!flush_sensitive_wipe(
            &mut app,
            Some(&mut canvas),
            &mut painter,
            &mut raw
        ));
    }

    #[test]
    fn secret_input_buf_preallocates_without_reallocating_and_zeroizes_on_backspace_and_clear() {
        let mut buf = SecretInputBuf::passphrase();
        let initial_cap = buf.capacity();
        let initial_ptr = buf.as_ptr();
        assert!(initial_cap >= 256);

        let typed = "correct-horse-battery-staple-99-🚀-secret-passphrase";
        for ch in typed.chars() {
            assert!(buf.edit(Key::Char(ch)));
        }
        assert_eq!(buf.as_str(), typed);
        assert_eq!(
            buf.capacity(),
            initial_cap,
            "secret buffer must never reallocate during typing"
        );
        assert_eq!(
            buf.as_ptr(),
            initial_ptr,
            "heap address must stay pinned during typing"
        );

        // Reject unsafe terminal / BiDi / tag characters:
        assert!(!buf.edit(Key::Char('\x1b')));
        assert!(!buf.edit(Key::Char('\u{202e}')));
        assert!(!buf.edit(Key::Char('\u{e0041}')));

        // Backspace removes full multi-byte and ASCII chars without reallocating:
        for _ in 0..10 {
            assert!(buf.edit(Key::Backspace));
        }
        assert_eq!(buf.as_ptr(), initial_ptr);
        assert_eq!(buf.char_count(), typed.chars().count() - 10);

        // Debug redaction:
        assert_eq!(format!("{buf:?}"), "[REDACTED]");

        // take_passphrase returns exact secret and wipes buffer in place without moving allocation:
        let expected = buf.as_str().to_owned();
        let extracted = buf.take_passphrase();
        assert_eq!(extracted.as_str(), expected);
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), initial_cap);
        assert_eq!(buf.as_ptr(), initial_ptr);
    }

    #[test]
    fn ssh_no_rain_and_idle_inactivity_throttle_frame_rate_and_restore_on_activity() {
        let local_opts = TuiOptions {
            disable_rain: false,
            ssh_session: false,
        };
        let active = compute_frame_pacing(local_opts, Duration::from_secs(0));
        assert!(active.paint_rain);
        assert!(active.animate_rain);
        assert_eq!(active.frame_budget, ACTIVE_FRAME_BUDGET);

        let just_before_idle = compute_frame_pacing(
            local_opts,
            IDLE_ANIMATION_THRESHOLD - Duration::from_millis(1),
        );
        assert!(just_before_idle.animate_rain);
        assert_eq!(just_before_idle.frame_budget, ACTIVE_FRAME_BUDGET);

        let idle = compute_frame_pacing(local_opts, IDLE_ANIMATION_THRESHOLD);
        assert!(idle.paint_rain);
        assert!(!idle.animate_rain);
        assert_eq!(idle.frame_budget, IDLE_FRAME_BUDGET);
        assert!(idle.frame_budget >= Duration::from_millis(250));

        // SSH detection across all three canonical environment variables:
        assert!(!is_ssh_session_from_env(None, None, None));
        assert!(!is_ssh_session_from_env(Some("  "), Some(""), None));
        assert!(is_ssh_session_from_env(
            Some("::1 54321 ::1 22"),
            None,
            None
        ));
        assert!(is_ssh_session_from_env(None, Some("/dev/pts/1"), None));
        assert!(is_ssh_session_from_env(None, None, Some("::1 54321 22")));

        let ssh_opts = TuiOptions {
            disable_rain: false,
            ssh_session: true,
        };
        let ssh_pacing = compute_frame_pacing(ssh_opts, Duration::ZERO);
        assert!(!ssh_pacing.paint_rain);
        assert!(!ssh_pacing.animate_rain);
        assert_eq!(ssh_pacing.frame_budget, STATIC_POLL_BUDGET);

        let no_rain_opts = TuiOptions {
            disable_rain: true,
            ssh_session: false,
        };
        let no_rain_pacing = compute_frame_pacing(no_rain_opts, Duration::ZERO);
        assert!(!no_rain_pacing.paint_rain);
        assert!(!no_rain_pacing.animate_rain);
        assert_eq!(no_rain_pacing.frame_budget, STATIC_POLL_BUDGET);
    }

    #[test]
    fn cached_session_passive_poll_advances_cursor_monotonically_with_zero_argon2_and_jittered_backoff()
     {
        let tmp = TempLayout::new("state-cached-passive");
        let real_pass = "real-owner-passphrase-1";
        let decoy_pin = "decoy-duress-pin-99";
        let _real =
            wallet_ops::create_profile_wallet(&tmp.layout, Some("@owner.xcr"), real_pass, false)
                .unwrap();

        // Install a duress decoy slot directly via xcr_sdk so we verify H3 isolation in AppState!
        let wallet_path = wallet_ops::active_wallet_path(&tmp.layout);
        let sealed_orig = xcr_secrets::read_owner_only_file(&wallet_path).unwrap();
        let mut decoy_raw = xcr_sdk::new_master_seed();
        let paired = xcr_sdk::set_decoy(&sealed_orig, real_pass, &decoy_raw, decoy_pin)
            .expect("pair duress decoy slot");
        xcr_secrets::zeroize_bytes(&mut decoy_raw);
        xcr_secrets::write_owner_only_file(&wallet_path, &paired).unwrap();

        // Single Argon2id unlock for real wallet and decoy wallet:
        let real_pw = ZeroizingPassphrase::new(real_pass.to_owned());
        let decoy_pw = ZeroizingPassphrase::new(decoy_pin.to_owned());
        let (real_seed, real_role, real_payable, real_addr) =
            wallet_ops::unlock_active_wallet(&tmp.layout, &real_pw).unwrap();
        let (decoy_seed, decoy_role, decoy_payable, decoy_addr) =
            wallet_ops::unlock_active_wallet(&tmp.layout, &decoy_pw).unwrap();
        assert_eq!(real_role, SlotRole::Guarded);
        assert!(decoy_role.is_decoy());
        assert_ne!(real_addr, decoy_addr);

        // H3: Real label surfaces `@owner.xcr`; Decoy label NEVER leaks `@owner.xcr`!
        let real_label = format_identity_label(&tmp.layout, &real_payable, real_role);
        let decoy_label = format_identity_label(&tmp.layout, &decoy_payable, decoy_role);
        assert!(real_label.contains("@owner.xcr"), "real={real_label}");
        assert!(
            !decoy_label.contains("@owner.xcr"),
            "decoy must NEVER leak real handle: {decoy_label}"
        );
        // Zero-Argon2id network identity derivation matches unlock_active_wallet:
        let (derived_label, derived_addr) =
            derive_identity_from_seed(&tmp.layout, &decoy_seed, decoy_role);
        assert_eq!(derived_addr, decoy_addr);
        assert_eq!(derived_label, decoy_label);

        // Passive polling with cached ZeroizingSeed + SlotRole + advancing stealth_cursor:
        let mut tracked = TrackedWallet::Unlocked {
            address: real_addr,
            seed: real_seed,
            role: real_role,
            stealth_cursor: None,
        };
        let t0 = Instant::now();
        let mut sched = PassivePollScheduler::with_seed(t0, 0x1234_5678_9abc_def0);
        let mut seen_from_seqs = Vec::new();

        // Tick 1 (initial): cursor None -> returns next_seq = 5, scanned = 5 -> active cadence (~30s +/- 15%).
        let res1 = poll_passive_stealth_with(&mut tracked, &mut sched, t0, |_, role, from_seq| {
            assert_eq!(role, SlotRole::Guarded);
            seen_from_seqs.push(from_seq);
            Ok(PassiveStealthScan {
                scanned: 5,
                next_seq: 5,
                pending_bits: 0,
                settled_bits: 0,
                updated_balance: None,
            })
        })
        .expect("tick 1 due")
        .unwrap();
        assert_eq!(res1.next_seq, 5);
        let d1 = sched.next_due().saturating_duration_since(t0);
        assert!(
            d1 >= Duration::from_secs(25) && d1 <= Duration::from_secs(35),
            "expected ~30s +/-15% active delay, got {d1:?}"
        );

        // Before due time: skipped without calling scan_fn!
        let early = t0 + Duration::from_secs(10);
        assert!(
            poll_passive_stealth_with(&mut tracked, &mut sched, early, |_, _, _| {
                panic!("must not poll before scheduler is due");
            })
            .is_none()
        );

        // Tick 2 (idle): passes Some(5), returns scanned=0, next_seq=5 -> backs off (~60s +/- 15%).
        let t1 = sched.next_due();
        let _ = poll_passive_stealth_with(&mut tracked, &mut sched, t1, |_, _, from_seq| {
            seen_from_seqs.push(from_seq);
            Ok(PassiveStealthScan {
                scanned: 0,
                next_seq: 5,
                pending_bits: 0,
                settled_bits: 0,
                updated_balance: None,
            })
        })
        .expect("tick 2 due")
        .unwrap();
        let d2 = sched.next_due().saturating_duration_since(t1);
        assert!(
            d2 >= Duration::from_secs(50) && d2 <= Duration::from_secs(70),
            "expected ~60s +/-15% idle backoff, got {d2:?}"
        );

        // Tick 3 (error): passes Some(5), fails -> error backoff (~60s +/- 15%) and preserves cursor=Some(5).
        let t2 = sched.next_due();
        assert!(
            poll_passive_stealth_with(&mut tracked, &mut sched, t2, |_, _, from_seq| {
                seen_from_seqs.push(from_seq);
                Err("local node offline".to_owned())
            })
            .expect("tick 3 due")
            .is_err()
        );
        let d3 = sched.next_due().saturating_duration_since(t2);
        assert!(
            d3 >= Duration::from_secs(50) && d3 <= Duration::from_secs(70),
            "expected ~60s +/-15% error backoff, got {d3:?}"
        );

        // Tick 4 (new stealth output): passes Some(5), advances cursor to Some(8) and resets backoff to ~30s!
        let t3 = sched.next_due();
        let _ = poll_passive_stealth_with(&mut tracked, &mut sched, t3, |_, _, from_seq| {
            seen_from_seqs.push(from_seq);
            Ok(PassiveStealthScan {
                scanned: 3,
                next_seq: 8,
                pending_bits: 0,
                settled_bits: 0,
                updated_balance: None,
            })
        })
        .expect("tick 4 due")
        .unwrap();
        let d4 = sched.next_due().saturating_duration_since(t3);
        assert!(
            d4 >= Duration::from_secs(25) && d4 <= Duration::from_secs(35),
            "activity must reset backoff to ~30s +/-15%, got {d4:?}"
        );

        // Verify monotonic sequence progression with zero page-0 rescans after tick 1:
        assert_eq!(seen_from_seqs, vec![None, Some(5), Some(5), Some(5)]);
        assert!(matches!(
            tracked,
            TrackedWallet::Unlocked {
                stealth_cursor: Some(8),
                ..
            }
        ));
    }
}
