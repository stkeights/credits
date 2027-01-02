// SPDX-License-Identifier: AGPL-3.0-only
//! Application state, non-blocking 16 MiB background telemetry & action dispatch (`[S5-H2]`,
//! `[S5-H5]`), OS graceful shutdown (`[S5-C5]`), zeroizing secret input buffers, single-unlock
//! session caching, `DashboardExtras` (`SLH-DSA-256s` / Stateless Guardian / Auto-Cutover),
//! and adaptive low-power / SSH-friendly render/event loop.

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_console_node::{Layout, LiveSnapshot, MAINNET_GENESIS_UNIX, Via, fetch_snapshot};
use xcr_console_render::{BackdropCache, Canvas, Mode, RainField, ScreenPainter, Tone};
use xcr_console_sys::{
    DesktopHost, Event, FrameCell, Key, MouseButton, RawSession, TrayCommand, TrayStatus,
    is_unsafe_terminal_char,
};
use xcr_console_ui::{
    AccountBalanceView, AppTab, ConnectionVia, CutoverStatus, DashboardExtras,
    DashboardSnapshotView, DialogLine, GuardianDisplayStatus, Identity, ModalInput, ModalView,
    NetworkMetricsView, NodeStatusView, WalletSecurityStatus, build_dashboard_canvas_with_extras,
    hit_test_action_bar, hit_test_top_bar_tab, overlay_modal,
};
use xcr_console_wallet::{
    self as wallet_ops, DevicePairingReceiver, NewWallet, PassiveStealthScan, SignatureScheme,
    SlotRole, ZeroizingSeed,
};
use xcr_primitives::Address;
use xcr_sdk::ZeroizingPassphrase;

use crate::actions::{
    execute_wallet_action, handle_dashboard_key, receive_lines, trigger_action_code,
};
use crate::modals::{build_modal_view, handle_modal_key};
use crate::worker::{
    ActionResult, ActionResultKind, ActionTx, ActionWorker, BOUNDED_SHUTDOWN_WAIT, RenderTelemetry,
    SharedDashboardState, StopSignal, TELEMETRY_INTERVAL, TelemetrySender, TelemetryWorker,
    WorkerCmd, map_signature_scheme, refresh_local_wallet_security,
};

/// Active local 40-FPS render cadence while the user is interacting with the console.
pub(crate) const ACTIVE_FRAME_BUDGET: Duration = Duration::from_millis(25);
/// Inactivity threshold after which local ambient animation drops to low-power idle cadence (`M2`).
pub(crate) const IDLE_ANIMATION_THRESHOLD: Duration = Duration::from_secs(15);
/// Smooth 20-FPS continuous ambient animation cadence once keyboard input is quiet for `> 15s`.
pub(crate) const IDLE_FRAME_BUDGET: Duration = Duration::from_millis(50);
/// Low-power poll cadence when ambient rain is paused (SSH sessions or `--no-rain`, `M2`).
pub(crate) const STATIC_POLL_BUDGET: Duration = Duration::from_millis(250);

pub(crate) const PASSIVE_SCAN_BASE_INTERVAL: Duration = Duration::from_secs(30);
pub(crate) const PASSIVE_SCAN_MAX_IDLE_INTERVAL: Duration = Duration::from_secs(180);
pub(crate) const PASSIVE_SCAN_MAX_ERROR_INTERVAL: Duration = Duration::from_secs(300);
pub(crate) const IDLE_LOCK_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Maximum single `poll_event` wait slice so OS signals and completed async worker results wake
/// the TUI promptly without busy-spinning or unnecessary redraws (`[S5-H2]`, `[S5-C5]`).
const EVENT_POLL_SIGNAL_SLICE: Duration = Duration::from_millis(50);

/// Sanitizes untrusted RPC, handle, memo, receipt, or error text for single-line terminal/modal
/// display (`H6`), delegating directly to the canonical single-pass sanitizer in `xcr-console-sys`
/// (stripping ANSI/C1 CSI/OSC/DCS/SOS/PM/APC/nF escapes, C0/DEL/C1 controls, Unicode BiDi
/// overrides/isolates/marks, zero-width marks, and Unicode Tag characters without double-sanitizing).
pub(crate) fn sanitize_untrusted_text(raw: &str) -> String {
    xcr_console_sys::sanitize_terminal_text(raw)
}

/// Sanitizes multi-line text (such as numbered 24-word recovery cards) in a single pass via
/// `xcr_console_sys::sanitize_terminal_multiline`, preserving explicit line breaks and ASCII
/// column alignment while closing multi-line OSC/DCS/APC escapes cleanly (`H6`).
pub(crate) fn sanitize_untrusted_multiline(raw: &str) -> String {
    xcr_console_sys::sanitize_terminal_multiline(raw)
}

/// Current system Unix timestamp in seconds (monotonic fallback `0` if pre-epoch).
pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Zero-I/O adapter converting a live [`LiveSnapshot`] (`xcr-console-node`) into the pure UI
/// [`DashboardSnapshotView`] (`xcr-console-ui`).
pub(crate) struct DashboardSnapshotAdapter<'a>(pub(crate) &'a LiveSnapshot);

impl From<DashboardSnapshotAdapter<'_>> for DashboardSnapshotView {
    fn from(adapter: DashboardSnapshotAdapter<'_>) -> Self {
        let snap = adapter.0;
        DashboardSnapshotView {
            network_name: snap.network_name.clone(),
            node_status: NodeStatusView {
                running: snap.node_status.running,
                pid: snap.node_status.pid,
                network: snap.node_status.network.clone(),
                reward_line: snap.node_status.reward_line.clone(),
                rpc: snap.node_status.rpc.map(|addr| addr.to_string()),
            },
            net: snap.net.map(|n| NetworkMetricsView {
                epoch: n.epoch,
                supply_bits: n.supply_bits,
                burned_bits: n.burned_bits,
                payments: n.payments,
                peers: n.peers,
                miners: n.miners,
            }),
            via: snap.via.map(|v| match v {
                Via::Local => ConnectionVia::Local,
                Via::Seed => ConnectionVia::Seed,
                _ => ConnectionVia::Seed,
            }),
            account: snap.account.map(|a| AccountBalanceView {
                found: a.found,
                bits: a.bits,
                public_bits: a.public_bits,
                shielded_bits: a.shielded_bits,
                pending_stealth_bits: a.pending_stealth_bits,
            }),
            log_lines: snap.log_lines.clone(),
            outdated_notice: snap.outdated_notice.clone(),
            balance_history: snap.balance_history.clone(),
            peer_history: snap.peer_history.clone(),
            readings: snap.readings,
            session_start_bits: snap.session_start_bits,
        }
    }
}

/// Projects a live [`LiveSnapshot`] (from `xcr-console-node`) into the pure zero-I/O
/// [`DashboardSnapshotView`] consumed by `xcr-console-ui`, preserving Mainnet shielded-pool,
/// pending-stealth, and public-account balance breakdowns cleanly.
pub(crate) fn live_snapshot_to_view(snap: &LiveSnapshot) -> DashboardSnapshotView {
    DashboardSnapshotView::from(DashboardSnapshotAdapter(snap))
}

/// Builds zero-I/O [`DashboardExtras`] combining cached [`WalletSecurityStatus`] (`SLH-DSA-256s`
/// scheme badge, rotated account ID, escape policy, `StatelessGuardianKey` / WOTS+ low-leaf
/// warning) and deterministic [`CutoverStatus`] countdown (`[S5-E5]`, `[S5-C4]`, `[CRIT-1]`).
pub(crate) fn build_dashboard_extras(
    wallet_security: &WalletSecurityStatus,
    now_unix: u64,
    network_name: &str,
    auto_cutover_armed: bool,
    hide_balance: bool,
) -> DashboardExtras {
    DashboardExtras {
        wallet_security: wallet_security.clone(),
        cutover: CutoverStatus::from_unix_clock(
            now_unix,
            MAINNET_GENESIS_UNIX,
            network_name,
            auto_cutover_armed,
        ),
        hide_balance,
        desktop_container: false,
    }
}

/// Wipes every byte of `s` (including spare capacity) with volatile zero writes (`H5`).
pub(crate) fn wipe_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    xcr_secrets::zeroize_vec(&mut bytes);
}

/// Fixed-capacity UTF-8 secret input buffer (`H5`) with full cursor line-editing (`←`, `→`,
/// `Home`, `End`, `Backspace`, `Delete`, `Ctrl+U`, `Ctrl+W`) that:
/// - Preallocates its backing `Vec<u8>` up front so typing passphrases, PINs, or 24-word seeds
///   never triggers heap reallocations that leave stale secret prefixes in freed chunks.
/// - Volatile-zeroizes deleted/vacated UTF-8 bytes in place before truncating.
/// - Volatile-zeroizes its entire allocation (live + spare capacity) on `clear()` and `Drop`.
/// - Intentionally omits `Clone` and redacts `Debug` output.
pub(crate) struct SecretInputBuf {
    bytes: Vec<u8>,
    char_len: usize,
    cursor_byte: usize,
    cursor_char: usize,
    max_chars: usize,
}

impl SecretInputBuf {
    /// Creates a preallocated secret input buffer capped at `max_chars` Unicode scalars and
    /// `byte_capacity` bytes (minimum `256` bytes so no reallocation ever occurs while typing).
    pub(crate) fn with_limits(max_chars: usize, byte_capacity: usize) -> Self {
        let cap = byte_capacity.max(256);
        Self {
            bytes: Vec::with_capacity(cap),
            char_len: 0,
            cursor_byte: 0,
            cursor_char: 0,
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
        let char_len = text.chars().count();
        let cursor_byte = bytes.len();
        Self {
            bytes,
            char_len,
            cursor_byte,
            cursor_char: char_len,
            max_chars,
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub(crate) fn char_count(&self) -> usize {
        self.char_len
    }

    pub(crate) fn cursor_char(&self) -> usize {
        self.cursor_char
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    #[cfg(test)]
    pub(crate) fn as_ptr(&self) -> *const u8 {
        self.bytes.as_ptr()
    }

    fn remove_byte_range(&mut self, start: usize, end: usize, removed_chars: usize) {
        if start >= end || end > self.bytes.len() {
            return;
        }
        let old_len = self.bytes.len();
        let tail_len = old_len - end;
        if tail_len > 0 {
            self.bytes.copy_within(end..old_len, start);
        }
        let new_len = old_len - (end - start);
        xcr_secrets::zeroize_bytes(&mut self.bytes[new_len..old_len]);
        self.bytes.truncate(new_len);
        self.char_len = self.char_len.saturating_sub(removed_chars);
        if self.cursor_byte >= end {
            self.cursor_byte -= end - start;
            self.cursor_char = self.cursor_char.saturating_sub(removed_chars);
        } else if self.cursor_byte > start {
            self.cursor_byte = start;
            self.cursor_char = self.as_str()[..start].chars().count();
        }
    }

    /// Processes full cursor line-editing (`←`, `→`, `Home`, `End`, `Backspace`, `Delete`,
    /// `Ctrl+U`, `Ctrl+W`, typing) without ever reallocating the heap buffer. Vacated bytes are
    /// volatile-zeroized in place before truncating.
    pub(crate) fn edit(&mut self, key: Key) -> bool {
        match key {
            Key::Left => {
                if self.cursor_byte > 0
                    && let Some((prev_b, _)) =
                        self.as_str()[..self.cursor_byte].char_indices().next_back()
                {
                    self.cursor_byte = prev_b;
                    self.cursor_char = self.cursor_char.saturating_sub(1);
                }
                true
            }
            Key::Right => {
                if self.cursor_byte < self.bytes.len()
                    && let Some(ch) = self.as_str()[self.cursor_byte..].chars().next()
                {
                    self.cursor_byte += ch.len_utf8();
                    self.cursor_char = self.cursor_char.saturating_add(1).min(self.char_len);
                }
                true
            }
            Key::Home => {
                self.cursor_byte = 0;
                self.cursor_char = 0;
                true
            }
            Key::End => {
                self.cursor_byte = self.bytes.len();
                self.cursor_char = self.char_len;
                true
            }
            Key::Backspace => {
                if self.cursor_byte > 0
                    && let Some((prev_b, _)) =
                        self.as_str()[..self.cursor_byte].char_indices().next_back()
                {
                    let end = self.cursor_byte;
                    self.remove_byte_range(prev_b, end, 1);
                }
                true
            }
            Key::Delete => {
                if self.cursor_byte < self.bytes.len()
                    && let Some(ch) = self.as_str()[self.cursor_byte..].chars().next()
                {
                    let start = self.cursor_byte;
                    let end = start + ch.len_utf8();
                    self.remove_byte_range(start, end, 1);
                }
                true
            }
            Key::CtrlU => {
                if self.cursor_byte > 0 {
                    let end = self.cursor_byte;
                    let chars = self.cursor_char;
                    self.remove_byte_range(0, end, chars);
                }
                true
            }
            Key::CtrlW => {
                if self.cursor_byte > 0 {
                    let prefix = &self.as_str()[..self.cursor_byte];
                    let trimmed_end = prefix.trim_end_matches(char::is_whitespace).len();
                    let word_start = prefix[..trimmed_end]
                        .rfind(char::is_whitespace)
                        .map_or(0, |idx| {
                            idx + prefix[idx..].chars().next().map_or(1, char::len_utf8)
                        });
                    let end = self.cursor_byte;
                    let chars = self.as_str()[word_start..end].chars().count();
                    self.remove_byte_range(word_start, end, chars);
                }
                true
            }
            Key::CtrlV => {
                let avail_bytes = self.bytes.capacity().saturating_sub(self.bytes.len());
                if avail_bytes > 0
                    && let Some(mut pasted) = xcr_console_sys::read_clipboard_text(avail_bytes)
                {
                    let mut prev_space = false;
                    for raw_ch in pasted.chars() {
                        let ch = match raw_ch {
                            '\r' | '\n' | '\t' => ' ',
                            c => c,
                        };
                        if ch == ' ' && prev_space {
                            continue;
                        }
                        prev_space = ch == ' ';
                        if is_unsafe_terminal_char(ch) || self.char_len >= self.max_chars {
                            continue;
                        }
                        let need = ch.len_utf8();
                        if self.bytes.len().saturating_add(need) > self.bytes.capacity() {
                            break;
                        }
                        let mut tmp = [0u8; 4];
                        let encoded = ch.encode_utf8(&mut tmp);
                        let old_len = self.bytes.len();
                        let pos = self.cursor_byte.min(old_len);
                        self.bytes.resize(old_len + need, 0);
                        self.bytes.copy_within(pos..old_len, pos + need);
                        self.bytes[pos..pos + need].copy_from_slice(encoded.as_bytes());
                        xcr_secrets::zeroize_bytes(&mut tmp);
                        self.cursor_byte = pos + need;
                        self.cursor_char += 1;
                        self.char_len += 1;
                    }
                    wipe_string(&mut pasted);
                }
                true
            }
            Key::Char(ch) if !is_unsafe_terminal_char(ch) && self.char_len < self.max_chars => {
                let need = ch.len_utf8();
                if self.bytes.len().saturating_add(need) <= self.bytes.capacity() {
                    let mut tmp = [0u8; 4];
                    let encoded = ch.encode_utf8(&mut tmp);
                    let old_len = self.bytes.len();
                    let pos = self.cursor_byte.min(old_len);
                    self.bytes.resize(old_len + need, 0);
                    if pos < old_len {
                        self.bytes.copy_within(pos..old_len, pos + need);
                    }
                    self.bytes[pos..pos + need].copy_from_slice(encoded.as_bytes());
                    xcr_secrets::zeroize_bytes(&mut tmp);
                    self.cursor_byte = pos + need;
                    self.cursor_char = self.cursor_char.saturating_add(1);
                    self.char_len = self.char_len.saturating_add(1);
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    /// Volatile-zeroizes every byte in the allocation (live + spare capacity) in place without
    /// reallocating, then resets length and cursor to `0`.
    pub(crate) fn clear(&mut self) {
        let cap = self.bytes.capacity();
        self.bytes.resize(cap, 0);
        xcr_secrets::zeroize_bytes(&mut self.bytes);
        self.bytes.clear();
        self.char_len = 0;
        self.cursor_byte = 0;
        self.cursor_char = 0;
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

/// Controls whether interactive runs launch inside the native desktop application container
/// (with system tray / "Hidden Icons") or in the classic in-terminal TUI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LaunchMode {
    #[default]
    Auto,
    DesktopApp,
    TerminalTui,
}

/// Launch options controlling ambient rain, static snapshot dump, desktop container mode, and
/// SSH/low-power frame pacing (`M2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TuiOptions {
    pub(crate) disable_rain: bool,
    pub(crate) ssh_session: bool,
    pub(crate) snapshot: bool,
    pub(crate) launch_mode: LaunchMode,
}

impl TuiOptions {
    pub(crate) fn from_env(no_rain_flag: bool) -> Self {
        let env_no_rain = std::env::var("CREDITS_NO_RAIN").ok().is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        let launch_mode = match std::env::var("CREDITS_UI_MODE")
            .ok()
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("app" | "desktop" | "window") => LaunchMode::DesktopApp,
            Some("tui" | "terminal") => LaunchMode::TerminalTui,
            _ => LaunchMode::Auto,
        };
        Self {
            disable_rain: no_rain_flag || env_no_rain,
            ssh_session: is_ssh_session(),
            snapshot: false,
            launch_mode,
        }
    }

    pub(crate) const fn rain_disabled(self) -> bool {
        self.disable_rain || self.ssh_session
    }
}

/// Pure launch-mode decision choosing between the native Desktop Application Container (with
/// system tray) and the in-terminal TUI / plain snapshot.
pub(crate) const fn should_launch_desktop_container(
    opts: TuiOptions,
    display_available: bool,
    mode: Mode,
    interactive_tty: bool,
    launched_without_parent_terminal: bool,
    ci_env: bool,
) -> bool {
    if opts.snapshot {
        return false;
    }
    match opts.launch_mode {
        LaunchMode::TerminalTui => false,
        LaunchMode::DesktopApp => display_available,
        LaunchMode::Auto => {
            display_available
                && !opts.ssh_session
                && !ci_env
                && !matches!(mode, Mode::Plain)
                && (interactive_tty || launched_without_parent_terminal)
        }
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

/// Persistent user preference file disabling ambient background rain (`[a]` toggle).
const RAIN_OFF_PREF_FILE: &str = "ui_rain_off.txt";

fn load_rain_disabled_pref(layout: &Layout) -> bool {
    layout.root.join(RAIN_OFF_PREF_FILE).is_file()
}

/// Computes adaptive frame pacing (`M2`):
/// - Over SSH, with `--no-rain`, or when toggled off via `[a]`: disables rain completely
///   (`paint_rain = false`) and sleeps up to `STATIC_POLL_BUDGET` (`250ms`).
/// - Local interactive idle (`idle_for >= 15s`): keeps rain animating smoothly at 20 FPS (`50ms`)
///   so the background never freezes mid-fall.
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
            animate_rain: true,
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
    RotatePqKey,
    EscapeKey,
    Guardian,
    ApproveHandlePin,
    ShieldedPool,
    SafetyVault,
    CenturyPlate,
    DuressSetup,
}

/// High-impact cryptographic account mutation awaiting passphrase confirmation via `SecretInputBuf`
/// before execution on the 16 MiB background action worker (`[S5-E5]`, `[S5-C4]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecurityConfirmOp {
    RotatePqKey,
    RegisterEscapeKey { escape_signed_only: bool },
    RotateWithEscapeKey { scheme: SignatureScheme },
    RegisterStatelessGuardian,
    ExportCenturyPlate,
    SetupDuressPin,
    RemoveDuressPin,
    SetupSilentSos,
}

pub(crate) enum ShieldVaultConfirmOp {
    ShieldDeposit {
        amount: String,
    },
    ShieldUnshield {
        dest: String,
        amount: String,
    },
    ShieldPrivateSpend {
        to: String,
        amount: String,
        memo: String,
    },
    ShieldInnocentPayment {
        to: String,
        amount: String,
        clean_set_hex: String,
    },
    VaultDeposit {
        amount: String,
        delay_hours: u64,
    },
    VaultWithdraw {
        amount: String,
        dest: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LogFilter {
    All,
    WarnErr,
    Errors,
}

impl LogFilter {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::WarnErr => "Warn+Err",
            Self::Errors => "Errors",
        }
    }

    pub(crate) fn matches(self, line: &str) -> bool {
        match self {
            Self::All => true,
            Self::WarnErr => {
                let up = line.to_ascii_uppercase();
                up.contains("WARN") || up.contains("ERROR") || up.contains("FAIL")
            }
            Self::Errors => {
                let up = line.to_ascii_uppercase();
                up.contains("ERROR") || up.contains("FAIL") || up.contains("PANIC")
            }
        }
    }
}

pub(crate) enum ActiveModal {
    Message {
        title: String,
        tone: Tone,
        lines: Vec<DialogLine>,
    },
    ConfirmQuit {
        in_flight: bool,
    },
    CommandPalette {
        selected: usize,
        filter: String,
    },
    ReceiveModal {
        info: wallet_ops::ReceiveInfo,
        copied_msg: Option<String>,
    },
    NodeLogs {
        lines: Vec<String>,
        filter: LogFilter,
    },
    NodeReadiness {
        report: xcr_console_node::ReadinessReport,
    },
    Working {
        title: String,
        detail: String,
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
        active_profile: String,
        active_handle: Option<String>,
        balance_bits: Option<u128>,
        error: Option<String>,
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
    BackupSpotCheck {
        created: NewWallet,
        idx1: usize,
        idx2: usize,
        buf: SecretInputBuf,
        error: Option<String>,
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
    SendCancelWindow {
        to: String,
        amount: String,
        memo: String,
        buf: String,
        error: Option<String>,
    },
    SendConfirm {
        to: String,
        amount: String,
        memo: String,
        cancel_window_secs: Option<u64>,
        available_bits: Option<u128>,
        network: String,
        self_send_warning: bool,
        lookalike_warning: Option<String>,
        buf: String,
        error: Option<String>,
    },
    SelectNetwork {
        current: String,
        was_running: bool,
        auto_cutover_armed: bool,
        testnet_pinned: bool,
    },
    PqKeyRotation {
        account_address: String,
        security: WalletSecurityStatus,
        buf: String,
        error: Option<String>,
    },
    EscapeKeyRecovery {
        account_address: String,
        security: WalletSecurityStatus,
        buf: String,
        error: Option<String>,
    },
    StatelessGuardian {
        account_address: String,
        guardian: GuardianDisplayStatus,
        buf: String,
        error: Option<String>,
    },
    SecurityConfirm {
        title: String,
        summary: String,
        buf: SecretInputBuf,
        error: Option<String>,
        op: SecurityConfirmOp,
    },
    ApproveHandlePin {
        pins: Vec<String>,
        buf: String,
        error: Option<String>,
    },
    PairChoose {
        has_unlocked: bool,
    },
    PairApproveRequest {
        full_seed: bool,
        buf: String,
        error: Option<String>,
    },
    PairApproveWords {
        full_seed: bool,
        request_uri: String,
        buf: SecretInputBuf,
        error: Option<String>,
    },
    PairApproveResult {
        scoped_grant: bool,
        confirmation_words: String,
        sender_address: String,
        account_address: Option<String>,
        bundle_uri: String,
    },
    PairReceiveBundle {
        receiver: Option<Box<DevicePairingReceiver>>,
        verification_words: String,
        request_uri: String,
        buf: SecretInputBuf,
        error: Option<String>,
    },
    PairReceiveConfirm {
        receiver: Option<Box<DevicePairingReceiver>>,
        bundle_uri: SecretInputBuf,
        buf: SecretInputBuf,
        error: Option<String>,
    },
    PairReceivePin {
        receiver: Option<Box<DevicePairingReceiver>>,
        bundle_uri: SecretInputBuf,
        confirm_words: SecretInputBuf,
        buf: SecretInputBuf,
        error: Option<String>,
    },
    // Wave 5: PQ ZK Shielded Pool (`[z]`)
    ShieldedPoolHub {
        overview: wallet_ops::ShieldedPoolOverview,
        copied_msg: Option<String>,
    },
    ShieldedViewingKeys {
        shielded_address: String,
        ivk_uri: String,
        fvk_uri: String,
        copied_msg: Option<String>,
    },
    ShieldedDeposit {
        buf: String,
        error: Option<String>,
    },
    ShieldedUnshieldDest {
        buf: String,
        error: Option<String>,
    },
    ShieldedUnshieldAmount {
        dest: String,
        buf: String,
        error: Option<String>,
    },
    ShieldedSendTo {
        buf: String,
        error: Option<String>,
    },
    ShieldedSendAmount {
        to: String,
        buf: String,
        error: Option<String>,
    },
    ShieldedSendMemo {
        to: String,
        amount: String,
        buf: String,
    },
    ShieldedInnocentTo {
        buf: String,
        error: Option<String>,
    },
    ShieldedInnocentAmount {
        to: String,
        buf: String,
        error: Option<String>,
    },
    ShieldedInnocentCleanSet {
        to: String,
        amount: String,
        buf: String,
        error: Option<String>,
    },
    // Wave 5: On-Chain Safety Vault (`[v]`)
    SafetyVaultHub {
        overview: wallet_ops::VaultOverview,
    },
    VaultDepositAmount {
        buf: String,
        error: Option<String>,
    },
    VaultDepositHours {
        amount: String,
        buf: String,
        error: Option<String>,
    },
    VaultWithdrawAmount {
        buf: String,
        error: Option<String>,
    },
    VaultWithdrawDest {
        amount: String,
        buf: String,
        error: Option<String>,
    },
    VaultCancelId {
        buf: String,
        error: Option<String>,
    },
    ShieldVaultConfirm {
        op: ShieldVaultConfirmOp,
        available_bits: Option<u128>,
        network: String,
        buf: String,
        error: Option<String>,
    },
    // Wave 5: Century Metal Plate (`RS(44,36)`) & Duress PIN / Silent SOS
    CenturyPlateView {
        uri: String,
        plate: String,
    },
    DuressSetupHub,
    DuressSetPin {
        real_pin: ZeroizingPassphrase,
        buf: SecretInputBuf,
        error: Option<String>,
    },
    DuressConfirmPin {
        real_pin: ZeroizingPassphrase,
        first_duress_pin: ZeroizingPassphrase,
        buf: SecretInputBuf,
        error: Option<String>,
    },
    ConfirmPayThisWallet {
        current_target: Option<String>,
        new_profile: String,
        new_address: String,
        pin: ZeroizingPassphrase,
        buf: String,
        error: Option<String>,
    },
    SilentSosPin {
        real_pin: ZeroizingPassphrase,
        buf: SecretInputBuf,
        error: Option<String>,
    },
    SilentSosGuardianUri {
        real_pin: ZeroizingPassphrase,
        duress_pin: ZeroizingPassphrase,
        buf: String,
        error: Option<String>,
    },
    SilentSosLabel {
        real_pin: ZeroizingPassphrase,
        duress_pin: ZeroizingPassphrase,
        guardian_uri: String,
        buf: String,
    },
}

impl ActiveModal {
    /// Returns `true` for any modal that handles passphrases, PINs, 24-word recovery seeds,
    /// backup verification, Century Metal Plates, Duress PIN / Silent SOS setup, wallet
    /// creation/restoration, PQ key / escape-key / guardian authorization, device pairing
    /// bundles/SAS, viewing keys, or private payment details (`H5`).
    pub(crate) fn is_sensitive(&self) -> bool {
        matches!(
            self,
            Self::Unlock { .. }
                | Self::ConfirmReplace { .. }
                | Self::NewPinFirst { .. }
                | Self::NewPinConfirm { .. }
                | Self::BackupWords { .. }
                | Self::BackupSpotCheck { .. }
                | Self::RestoreWords { .. }
                | Self::VerifyBackup { .. }
                | Self::SendRecipient { .. }
                | Self::SendAmount { .. }
                | Self::SendMemo { .. }
                | Self::SendCancelWindow { .. }
                | Self::SendConfirm { .. }
                | Self::PqKeyRotation { .. }
                | Self::EscapeKeyRecovery { .. }
                | Self::StatelessGuardian { .. }
                | Self::SecurityConfirm { .. }
                | Self::PairApproveRequest { .. }
                | Self::PairApproveWords { .. }
                | Self::PairApproveResult { .. }
                | Self::PairReceiveBundle { .. }
                | Self::PairReceiveConfirm { .. }
                | Self::PairReceivePin { .. }
                | Self::ShieldedViewingKeys { .. }
                | Self::ShieldedSendMemo { .. }
                | Self::ShieldVaultConfirm { .. }
                | Self::CenturyPlateView { .. }
                | Self::DuressSetPin { .. }
                | Self::DuressConfirmPin { .. }
                | Self::ConfirmPayThisWallet { .. }
                | Self::SilentSosPin { .. }
                | Self::SilentSosGuardianUri { .. }
                | Self::SilentSosLabel { .. }
        )
    }

    pub(crate) fn zeroize_secrets(&mut self) {
        match self {
            Self::Unlock { buf, .. }
            | Self::NewPinFirst { buf, .. }
            | Self::NewPinConfirm { buf, .. }
            | Self::BackupSpotCheck { buf, .. }
            | Self::RestoreWords { buf, .. }
            | Self::VerifyBackup { buf, .. }
            | Self::SecurityConfirm { buf, .. }
            | Self::PairApproveWords { buf, .. }
            | Self::DuressSetPin { buf, .. }
            | Self::DuressConfirmPin { buf, .. }
            | Self::SilentSosPin { buf, .. } => buf.clear(),
            Self::CenturyPlateView { uri, plate } => {
                wipe_string(uri);
                wipe_string(plate);
            }
            Self::ShieldedViewingKeys {
                ivk_uri, fvk_uri, ..
            } => {
                wipe_string(ivk_uri);
                wipe_string(fvk_uri);
            }
            Self::PairApproveResult {
                confirmation_words,
                bundle_uri,
                ..
            } => {
                wipe_string(confirmation_words);
                wipe_string(bundle_uri);
            }
            Self::PairReceiveBundle {
                receiver,
                verification_words,
                request_uri,
                buf,
                ..
            } => {
                *receiver = None;
                wipe_string(verification_words);
                wipe_string(request_uri);
                buf.clear();
            }
            Self::PairReceiveConfirm {
                receiver,
                bundle_uri,
                buf,
                ..
            } => {
                *receiver = None;
                bundle_uri.clear();
                buf.clear();
            }
            Self::PairReceivePin {
                receiver,
                bundle_uri,
                confirm_words,
                buf,
                ..
            } => {
                *receiver = None;
                bundle_uri.clear();
                confirm_words.clear();
                buf.clear();
            }
            Self::BackupWords { buf, .. }
            | Self::SendMemo { buf, .. }
            | Self::ShieldedSendMemo { buf, .. }
            | Self::PqKeyRotation { buf, .. }
            | Self::EscapeKeyRecovery { buf, .. }
            | Self::StatelessGuardian { buf, .. }
            | Self::ApproveHandlePin { buf, .. }
            | Self::PairApproveRequest { buf, .. }
            | Self::SilentSosGuardianUri { buf, .. }
            | Self::SilentSosLabel { buf, .. } => wipe_string(buf),
            Self::SendCancelWindow { memo, buf, .. } | Self::SendConfirm { memo, buf, .. } => {
                wipe_string(memo);
                wipe_string(buf);
            }
            Self::ShieldVaultConfirm { op, buf, .. } => {
                wipe_string(buf);
                if let ShieldVaultConfirmOp::ShieldPrivateSpend { memo, .. } = op {
                    wipe_string(memo);
                }
            }
            Self::ConfirmPayThisWallet { buf, .. } => {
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

/// Derives the active network's dashboard identity label and persistent account `Address` directly
/// from a cached `ZeroizingSeed` and `SlotRole` with ZERO Argon2id KDF derivations (`C3`, `H3`,
/// `[S5-E5]`). Honors any persisted `<wallet>.accountbinding` when `!role.is_decoy()`.
pub(crate) fn derive_identity_from_seed(
    layout: &Layout,
    seed: &ZeroizingSeed,
    role: SlotRole,
) -> (String, Address) {
    let address = wallet_ops::active_account_binding_for_role(layout, role).map_or_else(
        || {
            let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(
                seed.as_bytes(),
                layout.network_profile(),
            );
            xcr_sdk::account_keypair(keys.as_bytes()).address()
        },
        |binding| binding.account_address,
    );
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
    pub(crate) session_epoch: u64,
    pub(crate) session: Option<UnlockedSession>,
    pub(crate) watch_only: bool,
    pub(crate) watch_address: Option<Address>,
    pub(crate) who: Identity,
    pub(crate) wallet_security: WalletSecurityStatus,
    pub(crate) last_network_name: String,
    pub(crate) applied_security_revision: u64,
    pub(crate) modal: Option<ActiveModal>,
    pub(crate) modal_scroll: usize,
    pub(crate) input_cursor: Option<usize>,
    pub(crate) input_reveal: bool,
    pub(crate) in_paste: bool,
    pub(crate) hide_balance: bool,
    pub(crate) rain_off: bool,
    pub(crate) last_known_balance_bits: Option<u128>,
    pub(crate) last_activity: Instant,
    pub(crate) needs_sensitive_wipe: bool,
    pub(crate) desktop_container: bool,
    pub(crate) pending_hide_to_tray: bool,
    pub(crate) hidden_to_tray: bool,
    pub(crate) hide_balloon_shown: bool,
    pub(crate) stop_miner_on_exit: bool,
    pub(crate) should_quit: bool,
}

impl AppState {
    pub(crate) fn new(layout: &Layout, initial_tab: AppTab) -> Self {
        let now = Instant::now();
        let initial_network = layout.network_name();
        if wallet_ops::is_active_profile_watch_only(layout) {
            let empty_pin = ZeroizingPassphrase::new(String::new());
            if let Ok((text, addr)) = open_identity_label(layout, &empty_pin) {
                let security = WalletSecurityStatus {
                    signature_scheme: map_signature_scheme(wallet_ops::active_account_scheme(
                        layout,
                    )),
                    ..WalletSecurityStatus::default()
                };
                return Self {
                    tab: initial_tab,
                    selected_action: 0,
                    session_epoch: 0,
                    session: None,
                    watch_only: true,
                    watch_address: Some(addr),
                    who: Identity::Open { text },
                    wallet_security: security,
                    last_network_name: initial_network,
                    applied_security_revision: 0,
                    modal: None,
                    modal_scroll: 0,
                    input_cursor: None,
                    input_reveal: false,
                    in_paste: false,
                    hide_balance: false,
                    rain_off: load_rain_disabled_pref(layout),
                    last_known_balance_bits: None,
                    last_activity: now,
                    needs_sensitive_wipe: false,
                    desktop_container: false,
                    pending_hide_to_tray: false,
                    hidden_to_tray: false,
                    hide_balloon_shown: false,
                    stop_miner_on_exit: false,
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
            session_epoch: 0,
            session: None,
            watch_only: false,
            watch_address: None,
            who,
            wallet_security: WalletSecurityStatus::default(),
            last_network_name: initial_network,
            applied_security_revision: 0,
            modal,
            modal_scroll: 0,
            input_cursor: None,
            input_reveal: false,
            in_paste: false,
            hide_balance: false,
            rain_off: load_rain_disabled_pref(layout),
            last_known_balance_bits: None,
            last_activity: now,
            needs_sensitive_wipe: false,
            desktop_container: false,
            pending_hide_to_tray: false,
            hidden_to_tray: false,
            hide_balloon_shown: false,
            stop_miner_on_exit: false,
            should_quit: false,
        }
    }

    /// Resets transient modal scroll/cursor/reveal/paste UI state when switching modals.
    pub(crate) fn reset_modal_ui(&mut self) {
        self.modal_scroll = 0;
        self.input_cursor = None;
        self.input_reveal = false;
        self.in_paste = false;
    }

    /// Monotonically advances the session epoch so any in-flight background job started under a
    /// previous lock/profile/network state is discarded and zeroized upon arrival.
    pub(crate) fn bump_session_epoch(&mut self) -> u64 {
        self.session_epoch = self.session_epoch.saturating_add(1);
        self.session_epoch
    }

    pub(crate) fn is_unlocked(&self) -> bool {
        self.session.is_some()
    }

    pub(crate) fn is_working(&self) -> bool {
        matches!(self.modal, Some(ActiveModal::Working { .. }))
    }

    pub(crate) fn active_account_address_display(&self) -> String {
        if let Some(ref rot) = self.wallet_security.rotated_account_address
            && !rot.is_empty()
        {
            return sanitize_untrusted_text(rot);
        }
        if let Some(ref session) = self.session {
            return xcr_sdk::format_payable_address(&session.address);
        }
        if let Some(addr) = self.watch_address {
            return xcr_sdk::format_payable_address(&addr);
        }
        String::new()
    }

    /// Toggles ambient background animation (`[a]`) and persists the preference in `layout.root`.
    pub(crate) fn toggle_rain(&mut self, layout: &Layout) {
        self.rain_off = !self.rain_off;
        let pref_path = layout.root.join(RAIN_OFF_PREF_FILE);
        if self.rain_off {
            let _ = std::fs::create_dir_all(&layout.root);
            let _ = std::fs::write(&pref_path, b"1\n");
        } else {
            let _ = std::fs::remove_file(&pref_path);
        }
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

    /// Caches the single-Argon2id unlocked `(ZeroizingSeed, SlotRole, stealth_cursor)` session,
    /// refreshes local `SLH-DSA-256s` / rotated-binding metadata, bumps `session_epoch`, and
    /// notifies the background telemetry worker to poll stealth & guardian status with ZERO
    /// Argon2id derivations (`C3`, `H3`, `[S5-E5]`, `[S5-C4]`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn unlock_with_session(
        &mut self,
        layout: &Layout,
        pin: ZeroizingPassphrase,
        seed: ZeroizingSeed,
        role: SlotRole,
        payable_addr: &str,
        address: Address,
        cmd_tx: &TelemetrySender,
    ) {
        let next_epoch = self.bump_session_epoch();
        let label = format_identity_label(layout, payable_addr, role);
        self.who = Identity::Open { text: label };
        self.watch_only = false;
        self.watch_address = None;
        self.last_network_name = layout.network_name();
        self.wallet_security =
            refresh_local_wallet_security(layout, role, &WalletSecurityStatus::default());
        let worker_seed = seed.clone();
        self.session = Some(UnlockedSession {
            pin,
            seed,
            role,
            address,
            stealth_cursor: None,
        });
        cmd_tx.send(WorkerCmd::ResetWallet {
            session_epoch: next_epoch,
            wallet: Some(TrackedWallet::Unlocked {
                address,
                seed: worker_seed,
                role,
                stealth_cursor: None,
            }),
        });
        cmd_tx.send(WorkerCmd::Refresh);
    }

    /// Immediately wipes & drops the cached seed and passphrase, bumps `session_epoch` so any
    /// in-flight background job from the prior session is discarded on arrival, resets security
    /// badges, notifies the background worker to drop its cached seed, and schedules a sensitive
    /// wipe (`C3`, `H5`).
    pub(crate) fn lock_wallet(&mut self, layout: &Layout, cmd_tx: &TelemetrySender) {
        let next_epoch = self.bump_session_epoch();
        self.session = None;
        self.wallet_security = WalletSecurityStatus::default();
        self.who = if wallet_ops::has_active_wallet(layout) {
            Identity::Locked
        } else {
            Identity::Missing
        };
        self.needs_sensitive_wipe = true;
        cmd_tx.send(WorkerCmd::ResetWallet {
            session_epoch: next_epoch,
            wallet: None,
        });
    }

    /// Detects an automatic or manual network transition (including the `2027-01-01T00:00:00Z`
    /// Testnet -> Mainnet midnight cutover, `[CRIT-1]`) and re-derives the active account identity
    /// and tracked wallet from the cached seed with ZERO Argon2id derivations so the TUI never
    /// polls a Testnet address against Mainnet.
    pub(crate) fn sync_network_transition(
        &mut self,
        layout: &Layout,
        next_network_name: &str,
        cmd_tx: &TelemetrySender,
    ) -> bool {
        if next_network_name.is_empty() || next_network_name == self.last_network_name {
            return false;
        }
        self.last_network_name = next_network_name.to_owned();
        let next_epoch = self.bump_session_epoch();
        if self.watch_only {
            let empty = ZeroizingPassphrase::new(String::new());
            if let Ok((text, addr)) = open_identity_label(layout, &empty) {
                self.who = Identity::Open { text };
                self.watch_address = Some(addr);
                self.wallet_security = WalletSecurityStatus {
                    signature_scheme: map_signature_scheme(wallet_ops::active_account_scheme(
                        layout,
                    )),
                    ..WalletSecurityStatus::default()
                };
                cmd_tx.send(WorkerCmd::ResetWallet {
                    session_epoch: next_epoch,
                    wallet: Some(TrackedWallet::WatchOnly { address: addr }),
                });
            } else {
                cmd_tx.send(WorkerCmd::ResetWallet {
                    session_epoch: next_epoch,
                    wallet: None,
                });
            }
            cmd_tx.send(WorkerCmd::Refresh);
            return true;
        }
        if let Some(session) = self.session.as_mut() {
            let (text, addr) = derive_identity_from_seed(layout, &session.seed, session.role);
            session.address = addr;
            session.stealth_cursor = None;
            let role = session.role;
            let seed_clone = session.seed.clone();
            self.who = Identity::Open { text };
            self.wallet_security =
                refresh_local_wallet_security(layout, role, &WalletSecurityStatus::default());
            cmd_tx.send(WorkerCmd::ResetWallet {
                session_epoch: next_epoch,
                wallet: Some(TrackedWallet::Unlocked {
                    address: addr,
                    seed: seed_clone,
                    role,
                    stealth_cursor: None,
                }),
            });
            cmd_tx.send(WorkerCmd::Refresh);
            return true;
        }
        self.wallet_security = WalletSecurityStatus::default();
        cmd_tx.send(WorkerCmd::Refresh);
        true
    }

    /// Merges updated background `WalletSecurityStatus` while preserving session-local escape-key
    /// registration flags when unlocked (`!role.is_decoy()`).
    pub(crate) fn merge_background_security(&mut self, bg: &WalletSecurityStatus, revision: u64) {
        self.applied_security_revision = revision;
        if let Some(ref session) = self.session {
            if session.role.is_decoy() {
                self.wallet_security = WalletSecurityStatus::default();
                return;
            }
            let prev_esc_reg = self.wallet_security.escape_key_registered;
            let prev_esc_only = self.wallet_security.escape_signed_only;
            self.wallet_security = WalletSecurityStatus {
                signature_scheme: bg.signature_scheme,
                key_rotated: bg.key_rotated,
                rotated_account_address: bg.rotated_account_address.clone(),
                escape_key_registered: bg.escape_key_registered || prev_esc_reg,
                escape_signed_only: bg.escape_signed_only || prev_esc_only,
                guardian: bg.guardian.clone(),
            };
        } else if self.watch_only {
            self.wallet_security = bg.clone();
        } else {
            self.wallet_security = WalletSecurityStatus::default();
        }
    }

    /// Applies a [`RenderTelemetry`] snapshot to `AppState`, returning `true` if UI state changed.
    ///
    /// **Stale-epoch guard (`[MEDIUM-1]`):** When `telemetry.wallet_session_epoch != self.session_epoch`
    /// (for example immediately after an auto-lock, profile switch, or manual `SwitchNetwork` while
    /// the background telemetry thread is still finishing an earlier tick), masks stale account
    /// balances AND refuses to merge stale `WalletSecurityStatus` or trigger
    /// `sync_network_transition`, ensuring stale telemetry can NEVER leak security badges across
    /// profiles or spuriously revert a manual network switch.
    pub(crate) fn apply_render_telemetry(
        &mut self,
        telemetry: &mut RenderTelemetry,
        active_layout: &Layout,
        cmd_tx: &TelemetrySender,
    ) -> bool {
        if telemetry.wallet_session_epoch != self.session_epoch {
            telemetry.snap.account = None;
            telemetry.snap.balance_history.clear();
            telemetry.snap.session_start_bits = None;
            return false;
        }
        let mut changed = false;
        if telemetry.security_revision != self.applied_security_revision {
            self.merge_background_security(&telemetry.wallet_security, telemetry.security_revision);
            changed = true;
        }
        if telemetry.snap.network_name != self.last_network_name
            && self.sync_network_transition(active_layout, &telemetry.snap.network_name, cmd_tx)
        {
            changed = true;
        }
        self.last_known_balance_bits = telemetry.snap.account.map(|a| {
            a.public_bits
                .saturating_add(a.shielded_bits)
                .saturating_add(a.pending_stealth_bits)
                .max(a.bits)
        });
        changed
    }

    /// Applies an [`ActionResult`] delivered from the 16 MiB background action worker back into
    /// the UI state (`[S5-H2]`, `[S5-H5]`, `[S5-E5]`, `[S5-C4]`).
    ///
    /// **Stale-session epoch guard:** If `result.session_epoch != self.session_epoch` (e.g. an
    /// in-flight unlock, scan, or balance job completed after auto-lock, manual lock, profile
    /// switch, or network change), the result is **immediately discarded and volatile-zeroized**
    /// so it can NEVER re-unlock a locked session or leak stale data into a switched profile!
    pub(crate) fn apply_action_result(
        &mut self,
        mut result: ActionResult,
        active_layout: &Layout,
        cmd_tx: &TelemetrySender,
        action_tx: &ActionTx,
    ) {
        if result.session_epoch != self.session_epoch {
            if result.contains_secrets() {
                self.mark_sensitive_wipe();
            }
            result.zeroize_secrets();
            return;
        }
        self.touch_activity();
        match result.take_kind() {
            ActionResultKind::Unlocked {
                layout,
                pin,
                after,
                outcome,
            } => {
                self.mark_sensitive_wipe();
                match outcome {
                    Ok((seed, role, payable_addr, address)) => {
                        self.modal = None;
                        self.unlock_with_session(
                            &layout,
                            pin,
                            seed,
                            role,
                            &payable_addr,
                            address,
                            cmd_tx,
                        );
                        execute_wallet_action(after, self, &layout, cmd_tx, action_tx);
                    }
                    Err(err) => {
                        self.modal = Some(ActiveModal::Unlock {
                            buf: SecretInputBuf::passphrase(),
                            error: Some(sanitize_untrusted_text(&err)),
                            after,
                        });
                    }
                }
            }
            ActionResultKind::WalletCreated {
                layout,
                pin,
                outcome,
            } => {
                self.mark_sensitive_wipe();
                match outcome {
                    Ok((created, unlocked)) => {
                        if let Some((seed, role, payable_addr, addr)) = unlocked {
                            self.unlock_with_session(
                                &layout,
                                pin,
                                seed,
                                role,
                                &payable_addr,
                                addr,
                                cmd_tx,
                            );
                        }
                        self.modal = Some(ActiveModal::BackupWords {
                            created,
                            buf: String::new(),
                            reminded: false,
                        });
                    }
                    Err(err) => {
                        self.modal = Some(ActiveModal::Message {
                            title: "Create Wallet Failed".to_owned(),
                            tone: Tone::Danger,
                            lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                        });
                    }
                }
            }
            ActionResultKind::WalletRestored {
                layout,
                pin,
                outcome,
            } => {
                self.mark_sensitive_wipe();
                match outcome {
                    Ok((info, unlocked)) => {
                        if let Some((seed, role, payable_addr, addr)) = unlocked {
                            self.unlock_with_session(
                                &layout,
                                pin,
                                seed,
                                role,
                                &payable_addr,
                                addr,
                                cmd_tx,
                            );
                        }
                        let mut lines = vec![
                            DialogLine::Chip(
                                Tone::Success,
                                "Wallet restored and unlocked.".to_owned(),
                            ),
                            DialogLine::Blank,
                        ];
                        lines.extend(receive_lines(&info));
                        self.modal = Some(ActiveModal::Message {
                            title: "Wallet Restored".to_owned(),
                            tone: Tone::Success,
                            lines,
                        });
                    }
                    Err(err) => {
                        self.modal = Some(ActiveModal::Message {
                            title: "Restore Failed".to_owned(),
                            tone: Tone::Danger,
                            lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                        });
                    }
                }
            }
            ActionResultKind::BackupVerified { outcome } => {
                self.mark_sensitive_wipe();
                match outcome {
                    Ok(report) => {
                        let tone = match report.matches_active {
                            Some(true) => Tone::Success,
                            Some(false) => Tone::Warning,
                            None => Tone::Primary,
                        };
                        let title = match report.matches_active {
                            Some(true) => "Backup Verified — Exact Match",
                            Some(false) => "Backup Mismatch — Different Wallet!",
                            None => "Backup Checksum Valid (Dry-Run)",
                        };
                        self.modal = Some(ActiveModal::Message {
                            title: title.to_owned(),
                            tone,
                            lines: vec![
                                DialogLine::Chip(tone, sanitize_untrusted_text(&report.summary)),
                                DialogLine::Blank,
                                DialogLine::Muted("Derived stealth short code:".to_owned()),
                                DialogLine::Code(sanitize_untrusted_text(&report.short_code)),
                                DialogLine::Muted("Derived payable address:".to_owned()),
                                DialogLine::Address(sanitize_untrusted_text(
                                    &report.derived_address,
                                )),
                            ],
                        });
                    }
                    Err(err) => {
                        self.modal = Some(ActiveModal::VerifyBackup {
                            buf: SecretInputBuf::backup_plate(),
                            error: Some(sanitize_untrusted_text(&err)),
                        });
                    }
                }
            }
            ActionResultKind::HandlePinsLoaded { pins, error } => {
                self.modal = Some(ActiveModal::ApproveHandlePin {
                    pins,
                    buf: String::new(),
                    error,
                });
            }
            ActionResultKind::PairApproved { outcome } => {
                self.mark_sensitive_wipe();
                match outcome {
                    Ok(approved) => {
                        let account_address = (approved.account_address != approved.sender_address)
                            .then_some(approved.account_address);
                        self.modal = Some(ActiveModal::PairApproveResult {
                            scoped_grant: approved.scoped_grant,
                            confirmation_words: approved.confirmation_words,
                            sender_address: approved.sender_address,
                            account_address,
                            bundle_uri: approved.bundle_uri,
                        });
                    }
                    Err(err) => {
                        self.modal = Some(ActiveModal::Message {
                            title: "Device Pairing Refused".to_owned(),
                            tone: Tone::Danger,
                            lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                        });
                    }
                }
            }
            ActionResultKind::PairCompleted {
                layout,
                pin,
                outcome,
            } => {
                self.mark_sensitive_wipe();
                match outcome {
                    Ok((msg, unlocked)) => {
                        if let Some((seed, role, payable_addr, addr)) = unlocked {
                            self.unlock_with_session(
                                &layout,
                                pin,
                                seed,
                                role,
                                &payable_addr,
                                addr,
                                cmd_tx,
                            );
                        }
                        self.modal = Some(ActiveModal::Message {
                            title: "Device Paired (V2 ML-KEM-768)".to_owned(),
                            tone: Tone::Success,
                            lines: vec![DialogLine::Chip(
                                Tone::Success,
                                sanitize_untrusted_text(&msg),
                            )],
                        });
                    }
                    Err(err) => {
                        self.modal = Some(ActiveModal::Message {
                            title: "Device Pairing Failed".to_owned(),
                            tone: Tone::Danger,
                            lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                        });
                    }
                }
            }
            ActionResultKind::SecurityUpdated {
                modal,
                escape_registered,
                escape_signed_only,
                refresh_telemetry,
                refresh_security,
            } => {
                self.mark_sensitive_wipe();
                if let Some(ref session) = self.session {
                    let mut next_sec = refresh_local_wallet_security(
                        active_layout,
                        session.role,
                        &self.wallet_security,
                    );
                    if !session.role.is_decoy() {
                        if let Some(reg) = escape_registered {
                            next_sec.escape_key_registered = reg;
                        }
                        if let Some(only) = escape_signed_only {
                            next_sec.escape_signed_only = only;
                        }
                    }
                    self.wallet_security = next_sec;
                }
                if refresh_telemetry {
                    cmd_tx.send(WorkerCmd::Refresh);
                } else if refresh_security {
                    cmd_tx.send(WorkerCmd::RefreshSecurity);
                }
                self.modal = Some(modal);
            }
            ActionResultKind::ModalReady {
                modal,
                refresh_telemetry,
                refresh_security,
            } => {
                if refresh_telemetry {
                    cmd_tx.send(WorkerCmd::Refresh);
                } else if refresh_security {
                    cmd_tx.send(WorkerCmd::RefreshSecurity);
                }
                self.reset_modal_ui();
                self.modal = Some(modal);
            }
        }
    }

    /// Closes any open modal, flagging a sensitive wipe if the closed modal held sensitive content.
    pub(crate) fn close_modal(&mut self) {
        self.reset_modal_ui();
        if let Some(prev) = self.modal.take()
            && prev.is_sensitive()
        {
            self.needs_sensitive_wipe = true;
        }
    }

    /// Wipes all cached secrets and open modals immediately on TUI exit (`H5`).
    pub(crate) fn clear_sensitive_state(&mut self) {
        let _ = self.bump_session_epoch();
        self.close_modal();
        self.session = None;
        self.wallet_security = WalletSecurityStatus::default();
        self.needs_sensitive_wipe = true;
    }

    /// Automatically wipes the unlocked seed, passphrase, AND any open sensitive modal (INCLUDING
    /// `BackupWords` — never exempted! `H5`) after `IDLE_LOCK_TIMEOUT` (15 minutes) of inactivity,
    /// bumping `session_epoch` so in-flight jobs cannot re-unlock the session, and scheduling a
    /// framebuffer + input buffer wipe.
    pub(crate) fn maybe_auto_lock(
        &mut self,
        layout: &Layout,
        now: Instant,
        cmd_tx: &TelemetrySender,
    ) -> bool {
        let was_backup_words = matches!(
            self.modal,
            Some(ActiveModal::BackupWords { .. } | ActiveModal::BackupSpotCheck { .. })
        );
        if (self.watch_only || self.session.is_none()) && !was_backup_words {
            return false;
        }
        if now.saturating_duration_since(self.last_activity) < IDLE_LOCK_TIMEOUT {
            return false;
        }
        let next_epoch = self.bump_session_epoch();
        self.session = None;
        self.wallet_security = WalletSecurityStatus::default();
        self.who = if wallet_ops::has_active_wallet(layout) {
            Identity::Locked
        } else {
            Identity::Missing
        };
        self.needs_sensitive_wipe = true;
        cmd_tx.send(WorkerCmd::ResetWallet {
            session_epoch: next_epoch,
            wallet: None,
        });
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
#[cfg_attr(not(test), allow(dead_code))]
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

/// Unified presentation & event surface driving either the classic terminal raw session or the
/// native Windows/Linux Desktop Application Container + System Tray host.
enum UiSurface {
    Terminal {
        raw: Box<RawSession>,
        painter: ScreenPainter,
    },
    Desktop {
        host: Box<DesktopHost>,
        frame_buf: Vec<FrameCell>,
    },
}

impl UiSurface {
    #[inline]
    const fn is_desktop(&self) -> bool {
        matches!(self, Self::Desktop { .. })
    }

    fn size(&self) -> (usize, usize) {
        match self {
            Self::Terminal { .. } => xcr_console_sys::size(),
            Self::Desktop { host, .. } => host.size(),
        }
    }

    fn invalidate(&mut self) {
        match self {
            Self::Terminal { painter, .. } => painter.invalidate(),
            Self::Desktop { .. } => {}
        }
    }

    fn wipe_sensitive(&mut self) {
        match self {
            Self::Terminal { raw, painter } => {
                painter.wipe_sensitive();
                raw.wipe_input_buffers();
            }
            Self::Desktop { host, frame_buf } => {
                xcr_secrets::zeroize_slice(frame_buf);
                frame_buf.clear();
                host.wipe_framebuffer();
            }
        }
    }

    fn present(
        &mut self,
        canvas: &Canvas,
        mode: Mode,
        cursor: Option<(usize, usize)>,
        sensitive: bool,
    ) {
        match self {
            Self::Terminal { painter, .. } => {
                painter.present(canvas, mode, cursor);
            }
            Self::Desktop { host, frame_buf } => {
                if !host.is_visible() {
                    return;
                }
                let needed = canvas.cols.saturating_mul(canvas.rows);
                if frame_buf.len() != needed {
                    frame_buf.resize(needed, FrameCell::default());
                }
                for (dst, src) in frame_buf.iter_mut().zip(canvas.cells.iter()) {
                    *dst = FrameCell {
                        ch: src.ch,
                        fg: [src.fg.0, src.fg.1, src.fg.2],
                        bg: [src.bg.0, src.bg.1, src.bg.2],
                        bold: src.bold,
                    };
                }
                host.present_cells(canvas.cols, canvas.rows, frame_buf, cursor);
                if sensitive {
                    xcr_secrets::zeroize_slice(frame_buf);
                }
            }
        }
    }

    fn poll_event(&mut self, timeout: Duration) -> Option<Event> {
        match self {
            Self::Terminal { raw, .. } => raw.poll_event(timeout),
            Self::Desktop { host, .. } => host.poll_event(timeout),
        }
    }

    fn hide_to_tray(&mut self) {
        if let Self::Desktop { host, .. } = self {
            host.hide_to_tray();
        }
    }

    fn show_window(&mut self) {
        if let Self::Desktop { host, .. } = self {
            host.show_window();
        }
    }

    fn update_tray_status(&mut self, status: &TrayStatus) {
        if let Self::Desktop { host, .. } = self {
            host.update_tray_status(status);
        }
    }

    fn show_tray_balloon(&mut self, title: &str, body: &str) {
        if let Self::Desktop { host, .. } = self {
            host.show_tray_balloon(title, body);
        }
    }
}

fn flush_sensitive_wipe_surface(
    app: &mut AppState,
    canvas: Option<&mut Canvas>,
    surface: &mut UiSurface,
) -> bool {
    if !app.take_sensitive_wipe() {
        return false;
    }
    if let Some(c) = canvas {
        c.wipe_sensitive();
    }
    surface.wipe_sensitive();
    true
}

fn tray_status_from_snapshot(snap: &LiveSnapshot) -> TrayStatus {
    TrayStatus {
        network: snap.network_name.clone(),
        miner_running: snap.node_status.running,
        miner_pid: snap.node_status.pid,
        epoch: snap.net.map(|n| n.epoch),
        peers: snap.net.map(|n| n.peers),
    }
}

fn on_hidden_to_tray(app: &mut AppState, surface: &mut UiSurface, miner_running: bool) {
    app.hidden_to_tray = true;
    if app.modal.as_ref().is_some_and(ActiveModal::is_sensitive) {
        app.modal = None;
        app.mark_sensitive_wipe();
    }
    surface.wipe_sensitive();
    if !app.hide_balloon_shown {
        app.hide_balloon_shown = true;
        let body = if miner_running {
            "Your miner stays active in the background. Click the Credits icon in Hidden Icons to reopen, or right-click → Quit to stop mining."
        } else {
            "Credits Console is minimized to Hidden Icons. Click the Credits icon to reopen, or right-click → Quit to exit."
        };
        surface.show_tray_balloon("Credits Console is still running", body);
    }
}

/// Runs the interactive Desktop Application Container or Terminal TUI with adaptive SSH/idle frame
/// pacing, non-blocking 16 MiB background workers, and OS graceful shutdown signal handling (or
/// emits a plain snapshot when piped).
pub fn run_tui(initial_tab: AppTab) -> ExitCode {
    run_tui_with_options(initial_tab, TuiOptions::from_env(false))
}

pub(crate) fn run_tui_with_options(initial_tab: AppTab, opts: TuiOptions) -> ExitCode {
    let _ = xcr_console_sys::install_graceful_shutdown_handlers();

    // M2: Strictly non-blocking startup (zero UDP probes on the UI thread).
    let layout = Layout::from_env();
    let mode = xcr_console_render::mode();
    let interactive_tty = xcr_console_sys::is_interactive_tty();
    let display_available = DesktopHost::desktop_display_available();
    let launched_standalone = DesktopHost::launched_without_parent_terminal();
    let ci_env = std::env::var_os("CI").is_some();

    let want_desktop = should_launch_desktop_container(
        opts,
        display_available,
        mode,
        interactive_tty,
        launched_standalone,
        ci_env,
    );

    let mut surface = if want_desktop {
        if DesktopHost::try_activate_existing() {
            return ExitCode::SUCCESS;
        }
        let initial_tray = TrayStatus {
            network: layout.network_name(),
            ..TrayStatus::default()
        };
        match DesktopHost::open("Credits Console (∀)", 112, 34, &initial_tray) {
            Ok(host) => UiSurface::Desktop {
                host: Box::new(host),
                frame_buf: Vec::new(),
            },
            Err(_) => {
                if !interactive_tty || mode == Mode::Plain || opts.snapshot {
                    return run_plain_snapshot(&layout, initial_tab);
                }
                UiSurface::Terminal {
                    raw: Box::new(RawSession::enter(true)),
                    painter: ScreenPainter::new(),
                }
            }
        }
    } else {
        if !interactive_tty || mode == Mode::Plain || opts.snapshot {
            return run_plain_snapshot(&layout, initial_tab);
        }
        UiSurface::Terminal {
            raw: Box::new(RawSession::enter(true)),
            painter: ScreenPainter::new(),
        }
    };

    let was_desktop = surface.is_desktop();

    let stop_signal = StopSignal::new();
    let mut action_worker = match ActionWorker::spawn(stop_signal.clone()) {
        Ok(worker) => worker,
        Err(err) => {
            drop(surface);
            if !was_desktop {
                let _ = writeln!(
                    io::stderr(),
                    "Could not spawn 16 MiB background action worker: {}",
                    sanitize_untrusted_text(&err.to_string())
                );
            }
            return ExitCode::from(1);
        }
    };

    let shared = Arc::new(Mutex::new(SharedDashboardState::new(
        layout.network_name(),
        layout.auto_cutover_to_mainnet(),
    )));
    let shared_layout = Arc::new(Mutex::new(layout.clone()));

    let mut backdrop_cache = BackdropCache::new();
    let (mut cols, mut rows) = surface.size();
    let mut rain = RainField::new(cols, rows);
    let mut app = AppState::new(&layout, initial_tab);
    app.desktop_container = was_desktop;
    let initial_watch_addr = app.watch_address;

    let mut telemetry_worker = match TelemetryWorker::spawn(
        layout.clone(),
        initial_watch_addr,
        Arc::clone(&shared),
        Arc::clone(&shared_layout),
        stop_signal.clone(),
        TELEMETRY_INTERVAL,
    ) {
        Ok(worker) => worker,
        Err(err) => {
            app.clear_sensitive_state();
            let _ = flush_sensitive_wipe_surface(&mut app, None, &mut surface);
            drop(surface);
            let _ = action_worker.shutdown_bounded(BOUNDED_SHUTDOWN_WAIT);
            if !was_desktop {
                let _ = writeln!(
                    io::stderr(),
                    "Could not spawn 16 MiB telemetry worker: {}",
                    sanitize_untrusted_text(&err.to_string())
                );
            }
            return ExitCode::from(1);
        }
    };
    let cmd_tx = telemetry_worker.tx().clone();
    let action_tx = action_worker.tx().clone();

    let mut last_tick = Instant::now();
    let mut dirty = true;
    let mut last_rendered_readings = usize::MAX;
    let mut last_cutover_minute = u64::MAX;
    let mut last_tray_status = TrayStatus::default();
    let render_mode = if was_desktop { Mode::True } else { mode };

    while !app.should_quit {
        if xcr_console_sys::shutdown_requested() {
            app.clear_sensitive_state();
            app.should_quit = true;
            break;
        }

        let now = Instant::now();
        let dt = (now - last_tick).as_secs_f32().clamp(0.001, 0.08);
        last_tick = now;

        let active_layout = shared_layout
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();

        // Drain completed jobs from the 16 MiB background action worker without blocking rendering.
        while let Ok(action_res) = action_worker.try_recv() {
            app.apply_action_result(action_res, &active_layout, &cmd_tx, &action_tx);
            dirty = true;
        }

        if app.maybe_auto_lock(&active_layout, now, &cmd_tx) {
            dirty = true;
        }

        if flush_sensitive_wipe_surface(&mut app, None, &mut surface) {
            dirty = true;
        }

        let (cur_c, cur_r) = surface.size();
        if (cur_c, cur_r) != (cols, rows) {
            cols = cur_c;
            rows = cur_r;
            rain.resize(cols, rows);
            surface.invalidate();
            dirty = true;
        }

        let mut telemetry = {
            let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
            RenderTelemetry {
                snap: guard.snapshot.clone_snapshot(),
                wallet_security: guard.wallet_security.clone(),
                auto_cutover_armed: guard.auto_cutover_armed,
                security_revision: guard.security_revision,
                wallet_session_epoch: guard.wallet_session_epoch,
            }
        };
        if app.apply_render_telemetry(&mut telemetry, &active_layout, &cmd_tx) {
            dirty = true;
        }
        if telemetry.snap.readings != last_rendered_readings {
            dirty = true;
        }

        if was_desktop {
            let next_tray = tray_status_from_snapshot(&telemetry.snap);
            if next_tray != last_tray_status {
                surface.update_tray_status(&next_tray);
                last_tray_status = next_tray;
            }
        }

        let idle_for = now.saturating_duration_since(app.last_activity);
        let effective_opts = TuiOptions {
            disable_rain: opts.disable_rain || app.rain_off,
            ..opts
        };
        let pacing = if app.hidden_to_tray {
            FramePacing {
                paint_rain: false,
                animate_rain: false,
                frame_budget: STATIC_POLL_BUDGET,
            }
        } else {
            compute_frame_pacing(effective_opts, idle_for)
        };
        if pacing.animate_rain {
            rain.step(dt);
            dirty = true;
        }

        let now_unix = current_unix_secs();
        let cutover_minute = now_unix / 60;
        if app.tab == AppTab::Node && cutover_minute != last_cutover_minute {
            last_cutover_minute = cutover_minute;
            dirty = true;
        }

        let rain_ref = if render_mode == Mode::Monochrome {
            None
        } else {
            pacing.paint_rain.then_some(&rain)
        };

        if dirty && !app.hidden_to_tray {
            let mut extras = build_dashboard_extras(
                &app.wallet_security,
                now_unix,
                &telemetry.snap.network_name,
                telemetry.auto_cutover_armed,
                app.hide_balance,
            );
            extras.desktop_container = app.desktop_container;
            let snap_view = live_snapshot_to_view(&telemetry.snap);
            let mut canvas = build_dashboard_canvas_with_extras(
                app.tab,
                &telemetry.snap.network_name,
                &app.who,
                &snap_view,
                &extras,
                app.selected_action,
                cols,
                rows,
                &mut backdrop_cache,
                rain_ref,
            );

            let is_sensitive_frame = app.modal.as_ref().is_some_and(ActiveModal::is_sensitive);
            let cursor = if let Some(modal_state) = &app.modal {
                let built = build_modal_view(modal_state, app.input_reveal, app.input_cursor);
                let view = ModalView {
                    title: &built.title,
                    tone: built.tone,
                    lines: &built.lines,
                    input: built.input.as_ref().map(|inp| ModalInput {
                        label: &inp.label,
                        value: &inp.value,
                        secret: inp.secret,
                        placeholder: &inp.placeholder,
                        cursor: inp.cursor,
                    }),
                    footer_hint: &built.footer_hint,
                    scroll: app.modal_scroll,
                };
                overlay_modal(&mut canvas, &view)
            } else {
                None
            };

            surface.present(&canvas, render_mode, cursor, is_sensitive_frame);
            if is_sensitive_frame {
                canvas.wipe_sensitive();
            }
            last_rendered_readings = telemetry.snap.readings;
            dirty = false;
        }

        // Wait up to `frame_budget` in <= 50ms slices so OS signals & completed async jobs wake
        // immediately while keeping idle/hidden redraws at 0 FPS (zero CPU/SSH spin).
        let budget_deadline = last_tick + pacing.frame_budget;
        let max_slice = if app.is_working() {
            Duration::from_millis(25)
        } else {
            EVENT_POLL_SIGNAL_SLICE
        };
        let mut polled_first: Option<Event> = None;
        loop {
            if xcr_console_sys::shutdown_requested() {
                app.clear_sensitive_state();
                app.should_quit = true;
                break;
            }
            if let Ok(action_res) = action_worker.try_recv() {
                app.apply_action_result(action_res, &active_layout, &cmd_tx, &action_tx);
                dirty = true;
                break;
            }
            let remaining = budget_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let slice = remaining.min(max_slice);
            if let Some(ev) = surface.poll_event(slice) {
                polled_first = Some(ev);
                break;
            }
        }

        if let Some(first_ev) = polled_first {
            handle_event(
                first_ev,
                &mut app,
                &active_layout,
                &telemetry.snap,
                telemetry.auto_cutover_armed,
                cols,
                rows,
                &mut surface,
                &cmd_tx,
                &action_tx,
            );
            for _ in 0..32 {
                if app.should_quit || xcr_console_sys::shutdown_requested() {
                    break;
                }
                let Some(ev) = surface.poll_event(Duration::ZERO) else {
                    break;
                };
                handle_event(
                    ev,
                    &mut app,
                    &active_layout,
                    &telemetry.snap,
                    telemetry.auto_cutover_armed,
                    cols,
                    rows,
                    &mut surface,
                    &cmd_tx,
                    &action_tx,
                );
            }
            if app.pending_hide_to_tray {
                app.pending_hide_to_tray = false;
                surface.hide_to_tray();
                on_hidden_to_tray(&mut app, &mut surface, telemetry.snap.node_status.running);
            }
            dirty = true;
        }
    }

    // Immediate sensitive memory/framebuffer wipe + surface teardown BEFORE bounded worker join
    // so quit / SIGTERM / SIGINT / CTRL_CLOSE_EVENT exits cleanly in < 250ms!
    let final_layout = shared_layout
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let stop_miner_on_exit = app.stop_miner_on_exit;

    app.clear_sensitive_state();
    let _ = flush_sensitive_wipe_surface(&mut app, None, &mut surface);
    stop_signal.request_stop();
    cmd_tx.send(WorkerCmd::ResetWallet {
        session_epoch: app.session_epoch,
        wallet: None,
    });
    cmd_tx.request_stop();
    action_tx.request_stop();
    drop(surface);

    let _ = telemetry_worker.shutdown_bounded(BOUNDED_SHUTDOWN_WAIT);
    let _ = action_worker.shutdown_bounded(BOUNDED_SHUTDOWN_WAIT);

    if stop_miner_on_exit {
        let live_layout = final_layout.clone().with_live_server_node_dir();
        let _ = xcr_console_node::stop_at(&live_layout);
        if live_layout.root != final_layout.root
            || live_layout.node_dir() != final_layout.node_dir()
        {
            let _ = xcr_console_node::stop_at(&final_layout);
        }
    }

    if !was_desktop {
        let mut out = io::stdout();
        if stop_miner_on_exit {
            let _ = writeln!(
                out,
                "Credits console closed and stopped the local miner/node."
            );
        } else if xcr_console_sys::shutdown_requested() {
            let _ = writeln!(
                out,
                "Credits console closed cleanly (signal={}). The background miner/node keeps running if started.",
                xcr_console_sys::shutdown_signal()
            );
        } else {
            let _ = writeln!(
                out,
                "Credits console closed. The background miner/node keeps running if started."
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_plain_snapshot(base_layout: &Layout, tab: AppTab) -> ExitCode {
    let layout = base_layout.clone().with_live_server_node_dir();
    let (who, watch_addr, wallet_security) = if wallet_ops::is_active_profile_watch_only(&layout) {
        let empty = ZeroizingPassphrase::new(String::new());
        let sec = WalletSecurityStatus {
            signature_scheme: map_signature_scheme(wallet_ops::active_account_scheme(&layout)),
            ..WalletSecurityStatus::default()
        };
        match open_identity_label(&layout, &empty) {
            Ok((text, addr)) => (Identity::Open { text }, Some(addr), sec),
            Err(_) => (Identity::Locked, None, WalletSecurityStatus::default()),
        }
    } else if wallet_ops::has_active_wallet(&layout) {
        (Identity::Locked, None, WalletSecurityStatus::default())
    } else {
        (Identity::Missing, None, WalletSecurityStatus::default())
    };
    let data = fetch_snapshot(&layout, watch_addr.as_ref());
    let mut snap = LiveSnapshot::empty(layout.network_name());
    snap.apply(data);
    let extras = build_dashboard_extras(
        &wallet_security,
        current_unix_secs(),
        &snap.network_name,
        layout.auto_cutover_to_mainnet(),
        false,
    );
    let mut cache = BackdropCache::new();
    let snap_view = live_snapshot_to_view(&snap);
    let mut canvas = build_dashboard_canvas_with_extras(
        tab,
        &snap.network_name,
        &who,
        &snap_view,
        &extras,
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
    auto_cutover_armed: bool,
    cols: usize,
    rows: usize,
    surface: &mut UiSurface,
    cmd_tx: &TelemetrySender,
    action_tx: &ActionTx,
) {
    match ev {
        Event::Resize(_, _) => {
            surface.invalidate();
        }
        Event::WindowHidden => {
            on_hidden_to_tray(app, surface, snap.node_status.running);
        }
        Event::WindowShown | Event::TrayCommand(TrayCommand::ShowWindow) => {
            surface.show_window();
            app.hidden_to_tray = false;
            app.touch_activity();
            surface.invalidate();
            cmd_tx.send(WorkerCmd::Refresh);
        }
        Event::TrayCommand(TrayCommand::ToggleMiner) => {
            app.touch_activity();
            let code = if snap.node_status.running {
                "node-stop"
            } else {
                "node-start"
            };
            trigger_action_code(
                code,
                app,
                layout,
                snap,
                auto_cutover_armed,
                cmd_tx,
                action_tx,
            );
        }
        Event::TrayCommand(TrayCommand::QuitAndStopMiner) => {
            app.clear_sensitive_state();
            app.stop_miner_on_exit = true;
            app.should_quit = true;
        }
        Event::MouseClick {
            col,
            row,
            button: MouseButton::Left,
        } => {
            app.touch_activity();
            if app.modal.is_none() {
                if let Some(tab) = hit_test_top_bar_tab(col, row, cols, app.tab) {
                    app.set_tab(tab);
                } else if let Some((idx, code)) = hit_test_action_bar(
                    col,
                    row,
                    cols,
                    rows,
                    app.tab,
                    &app.who,
                    app.selected_action,
                ) {
                    app.selected_action = idx;
                    trigger_action_code(
                        code,
                        app,
                        layout,
                        snap,
                        auto_cutover_armed,
                        cmd_tx,
                        action_tx,
                    );
                }
            }
        }
        Event::MouseScroll { delta } => {
            app.touch_activity();
            if app.modal.is_some() {
                if matches!(app.modal, Some(ActiveModal::CommandPalette { .. })) {
                    let key = if delta > 0 { Key::Up } else { Key::Down };
                    handle_modal_key(
                        key,
                        app,
                        layout,
                        snap,
                        auto_cutover_armed,
                        cmd_tx,
                        action_tx,
                    );
                } else if delta > 0 {
                    app.modal_scroll = app.modal_scroll.saturating_sub(3);
                } else if delta < 0 {
                    app.modal_scroll = app.modal_scroll.saturating_add(3);
                }
            }
        }
        Event::Key(Key::CtrlC) => {
            app.clear_sensitive_state();
            app.should_quit = true;
        }
        Event::Key(Key::PasteStart) => {
            app.in_paste = true;
        }
        Event::Key(Key::PasteEnd) => {
            app.in_paste = false;
        }
        Event::Key(raw_key) => {
            app.touch_activity();
            // Inside bracketed paste, convert newlines/tabs to spaces so multi-line 24-word
            // recovery phrases paste smoothly into a single input well without prematurely
            // submitting on line 1.
            let key = if app.in_paste && matches!(raw_key, Key::Enter | Key::Tab) {
                Key::Char(' ')
            } else {
                raw_key
            };
            if app.modal.is_some() {
                handle_modal_key(
                    key,
                    app,
                    layout,
                    snap,
                    auto_cutover_armed,
                    cmd_tx,
                    action_tx,
                );
            } else {
                handle_dashboard_key(
                    key,
                    app,
                    layout,
                    snap,
                    auto_cutover_armed,
                    cols,
                    cmd_tx,
                    action_tx,
                );
            }
        }
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::worker::telemetry_channel;
    use xcr_console_node::TempLayout;
    use xcr_console_ui::AccountSignatureScheme;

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
        let (tx, rx) = telemetry_channel(StopSignal::new());
        full_state.unlock_with_session(&src_tmp.layout, pin, seed, role, &payable, addr, &tx);
        // Drain initial unlock worker commands:
        assert!(matches!(
            rx.try_recv(),
            Some(WorkerCmd::ResetWallet {
                wallet: Some(TrackedWallet::Unlocked { .. }),
                ..
            })
        ));
        assert!(matches!(rx.try_recv(), Some(WorkerCmd::Refresh)));
        full_state.modal = None;
        full_state.needs_sensitive_wipe = false;

        let future = full_state.last_activity + IDLE_LOCK_TIMEOUT + Duration::from_secs(1);
        assert!(full_state.maybe_auto_lock(&src_tmp.layout, future, &tx));
        assert!(!full_state.is_unlocked());
        assert!(full_state.needs_sensitive_wipe);
        assert!(matches!(full_state.who, Identity::Locked));
        assert!(matches!(
            rx.try_recv(),
            Some(WorkerCmd::ResetWallet { wallet: None, .. })
        ));
    }

    #[test]
    fn backup_words_modal_is_never_exempt_from_15_minute_auto_lock_and_triggers_wipe() {
        let tmp = TempLayout::new("state-backup-autolock");
        let created = wallet_ops::create_wallet(&tmp.layout, "backup-passphrase-1", false).unwrap();
        let pin = ZeroizingPassphrase::new("backup-passphrase-1".to_owned());
        let (seed, role, payable, addr) =
            wallet_ops::unlock_active_wallet(&tmp.layout, &pin).unwrap();

        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);
        let (tx, rx) = telemetry_channel(StopSignal::new());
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
        assert!(matches!(
            rx.try_recv(),
            Some(WorkerCmd::ResetWallet { wallet: None, .. })
        ));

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

        // Full cursor editing (Left/Right/Home/End/Delete/CtrlU/CtrlW) without reallocation:
        for ch in "alpha beta gamma".chars() {
            assert!(buf.edit(Key::Char(ch)));
        }
        assert!(buf.edit(Key::CtrlW));
        assert_eq!(buf.as_str(), "alpha beta ");
        assert!(buf.edit(Key::Home));
        assert!(buf.edit(Key::Delete));
        assert_eq!(buf.as_str(), "lpha beta ");
        assert!(buf.edit(Key::Char('A')));
        assert_eq!(buf.as_str(), "Alpha beta ");
        assert!(buf.edit(Key::Right));
        assert!(buf.edit(Key::Right));
        assert!(buf.edit(Key::CtrlU));
        assert_eq!(buf.as_str(), "ha beta ");
        assert!(buf.edit(Key::End));
        assert!(buf.edit(Key::Left));
        assert!(buf.edit(Key::Backspace));
        assert_eq!(buf.as_str(), "ha bet ");
        assert_eq!(buf.as_ptr(), initial_ptr);
        buf.clear();
    }

    #[test]
    fn ssh_no_rain_and_idle_inactivity_throttle_frame_rate_and_restore_on_activity() {
        let local_opts = TuiOptions {
            disable_rain: false,
            ssh_session: false,
            snapshot: false,
            launch_mode: LaunchMode::Auto,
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
        assert!(idle.animate_rain);
        assert_eq!(idle.frame_budget, IDLE_FRAME_BUDGET);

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
            snapshot: false,
            launch_mode: LaunchMode::Auto,
        };
        let ssh_pacing = compute_frame_pacing(ssh_opts, Duration::ZERO);
        assert!(!ssh_pacing.paint_rain);
        assert!(!ssh_pacing.animate_rain);
        assert_eq!(ssh_pacing.frame_budget, STATIC_POLL_BUDGET);

        let no_rain_opts = TuiOptions {
            disable_rain: true,
            ssh_session: false,
            snapshot: false,
            launch_mode: LaunchMode::Auto,
        };
        let no_rain_pacing = compute_frame_pacing(no_rain_opts, Duration::ZERO);
        assert!(!no_rain_pacing.paint_rain);
        assert!(!no_rain_pacing.animate_rain);
        assert_eq!(no_rain_pacing.frame_budget, STATIC_POLL_BUDGET);

        // Desktop container launch policy:
        assert!(should_launch_desktop_container(
            local_opts,
            true,
            Mode::True,
            true,
            false,
            false
        ));
        // Double-click / Start Menu shortcut (no parent terminal):
        assert!(should_launch_desktop_container(
            local_opts,
            true,
            Mode::True,
            false,
            true,
            false
        ));
        // SSH, CI, Plain, piped tests, --snapshot, and --tui must stay out of desktop mode:
        assert!(!should_launch_desktop_container(
            ssh_opts,
            true,
            Mode::True,
            true,
            false,
            false
        ));
        assert!(!should_launch_desktop_container(
            local_opts,
            true,
            Mode::True,
            true,
            false,
            true
        ));
        assert!(!should_launch_desktop_container(
            local_opts,
            true,
            Mode::Plain,
            true,
            false,
            false
        ));
        assert!(!should_launch_desktop_container(
            local_opts,
            true,
            Mode::True,
            false,
            false,
            false
        ));
        assert!(!should_launch_desktop_container(
            TuiOptions {
                snapshot: true,
                ..local_opts
            },
            true,
            Mode::True,
            true,
            false,
            false
        ));
        assert!(!should_launch_desktop_container(
            TuiOptions {
                launch_mode: LaunchMode::TerminalTui,
                ..local_opts
            },
            true,
            Mode::True,
            true,
            false,
            false
        ));
        assert!(should_launch_desktop_container(
            TuiOptions {
                launch_mode: LaunchMode::DesktopApp,
                ..ssh_opts
            },
            true,
            Mode::True,
            false,
            false,
            false
        ));
        assert!(!should_launch_desktop_container(
            TuiOptions {
                launch_mode: LaunchMode::DesktopApp,
                ..local_opts
            },
            false,
            Mode::True,
            true,
            false,
            false
        ));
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

    #[test]
    fn dashboard_extras_populates_slh_dsa_256s_badge_guardian_warning_and_cutover_countdown() {
        let security = WalletSecurityStatus {
            signature_scheme: AccountSignatureScheme::SlhDsa256s,
            key_rotated: true,
            rotated_account_address: Some("address:deadbeef12345678".to_owned()),
            escape_key_registered: true,
            escape_signed_only: false,
            guardian: GuardianDisplayStatus::LegacyWots {
                remaining_leaves: 42,
                total_leaves: 1_024,
            },
        };
        let pre_genesis_clock = MAINNET_GENESIS_UNIX - (5 * 86_400 + 3 * 3_600 + 20 * 60);
        let extras = build_dashboard_extras(&security, pre_genesis_clock, "testnet", true, false);

        assert_eq!(
            extras.wallet_security.signature_scheme,
            AccountSignatureScheme::SlhDsa256s
        );
        assert!(extras.wallet_security.guardian.needs_rotation_warning());
        assert!(matches!(
            extras.cutover,
            CutoverStatus::Countdown {
                auto_cutover_armed: true,
                target_unix,
                ..
            } if target_unix == MAINNET_GENESIS_UNIX
        ));

        let snap = LiveSnapshot::empty("testnet".to_owned());
        let snap_view = live_snapshot_to_view(&snap);
        let id = Identity::Open {
            text: format!("@alice.xcr\naddress:{}", "ab12".repeat(16)),
        };
        let mut cache = BackdropCache::new();
        let wallet_plain = build_dashboard_canvas_with_extras(
            AppTab::Wallet,
            "testnet",
            &id,
            &snap_view,
            &extras,
            0,
            104,
            32,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);
        assert!(
            wallet_plain.contains("SLH-DSA-256s (Post-Lattice)"),
            "{wallet_plain}"
        );
        assert!(wallet_plain.contains("WOTS+ LOW"), "{wallet_plain}");

        let node_plain = build_dashboard_canvas_with_extras(
            AppTab::Node,
            "testnet",
            &id,
            &snap_view,
            &extras,
            0,
            104,
            32,
            &mut cache,
            None,
        )
        .render_full(Mode::Plain, None);
        assert!(node_plain.contains("AUTO-CUTOVER"), "{node_plain}");
        assert!(node_plain.contains("5d 03h 20m"), "{node_plain}");
    }

    #[test]
    fn stale_action_result_after_auto_lock_or_manual_lock_is_discarded_and_zeroized() {
        let tmp = TempLayout::new("state-stale-session-epoch");
        let pass = "epoch-guard-pass-1";
        let _w = wallet_ops::create_wallet(&tmp.layout, pass, false).unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let (seed, role, payable, addr) =
            wallet_ops::unlock_active_wallet(&tmp.layout, &pin).unwrap();

        let stop = StopSignal::new();
        let (cmd_tx, _cmd_rx) = telemetry_channel(stop.clone());
        let action_worker = ActionWorker::spawn(stop).expect("spawn ActionWorker");
        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);

        // 1. Unlock job was submitted during session_epoch == 0, then auto-lock / lock bumped epoch:
        let submitted_epoch = app.session_epoch;
        app.unlock_with_session(
            &tmp.layout,
            pin.clone(),
            seed.clone(),
            role,
            &payable,
            addr,
            &cmd_tx,
        );
        let unlocked_epoch = app.session_epoch;
        assert!(unlocked_epoch > submitted_epoch);

        // Auto-lock after 15 minutes increments session_epoch again:
        let future = app.last_activity + IDLE_LOCK_TIMEOUT + Duration::from_secs(1);
        assert!(app.maybe_auto_lock(&tmp.layout, future, &cmd_tx));
        let locked_epoch = app.session_epoch;
        assert!(locked_epoch > unlocked_epoch);
        assert!(!app.is_unlocked());
        assert!(matches!(app.who, Identity::Locked));
        app.needs_sensitive_wipe = false;

        // An in-flight Unlock ActionResult from `submitted_epoch` arrives AFTER auto-lock:
        let stale_unlock = ActionResult {
            session_epoch: submitted_epoch,
            kind: ActionResultKind::Unlocked {
                layout: tmp.layout.clone(),
                pin: pin.clone(),
                after: PendingWalletAction::Receive,
                outcome: Ok((seed.clone(), role, payable.clone(), addr)),
            },
        };
        app.apply_action_result(stale_unlock, &tmp.layout, &cmd_tx, action_worker.tx());

        // MUST remain locked, keep the Session Auto-Locked modal, and flag sensitive wipe!
        assert!(
            !app.is_unlocked(),
            "stale unlock result must NEVER re-unlock a locked session"
        );
        assert!(matches!(app.who, Identity::Locked));
        assert!(app.needs_sensitive_wipe);
        assert!(matches!(
            app.modal,
            Some(ActiveModal::Message { ref title, .. }) if title == "Session Auto-Locked"
        ));

        // 2. A stale non-unlock modal result from `unlocked_epoch` is ALSO discarded:
        let stale_balance = ActionResult {
            session_epoch: unlocked_epoch,
            kind: ActionResultKind::ModalReady {
                modal: ActiveModal::Message {
                    title: "Stale Balance".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Text("999 XCR".to_owned())],
                },
                refresh_telemetry: true,
                refresh_security: false,
            },
        };
        app.apply_action_result(stale_balance, &tmp.layout, &cmd_tx, action_worker.tx());
        assert!(matches!(
            app.modal,
            Some(ActiveModal::Message { ref title, .. }) if title == "Session Auto-Locked"
        ));

        // 3. A fresh Unlock ActionResult tagged with the CURRENT `locked_epoch` IS accepted:
        let fresh_unlock = ActionResult {
            session_epoch: locked_epoch,
            kind: ActionResultKind::Unlocked {
                layout: tmp.layout.clone(),
                pin,
                after: PendingWalletAction::None,
                outcome: Ok((seed, role, payable, addr)),
            },
        };
        app.apply_action_result(fresh_unlock, &tmp.layout, &cmd_tx, action_worker.tx());
        assert!(app.is_unlocked());
        assert!(app.session_epoch > locked_epoch);
        assert!(matches!(app.who, Identity::Open { .. }));
    }

    #[test]
    fn sanitize_untrusted_text_and_multiline_delegate_directly_to_xcr_console_sys() {
        let hostile_single = "\x1b]52;c;pwn\x07Hello\x1b[31m\u{202e}\u{e0041} world\nnext";
        assert_eq!(
            sanitize_untrusted_text(hostile_single),
            xcr_console_sys::sanitize_terminal_text(hostile_single)
        );
        assert_eq!(sanitize_untrusted_text(hostile_single), "Hello world next");

        // Multi-line OSC escape across newline MUST be stripped in a single pass without leaking line 2:
        let hostile_multi = " 1. alpha\x1b]52;c;line1\nline2_hidden\x07  2. beta\n 3. gamma";
        assert_eq!(
            sanitize_untrusted_multiline(hostile_multi),
            xcr_console_sys::sanitize_terminal_multiline(hostile_multi)
        );
        let clean_multi = sanitize_untrusted_multiline(hostile_multi);
        assert!(clean_multi.contains(" 1. alpha  2. beta"), "{clean_multi}");
        assert!(clean_multi.contains(" 3. gamma"), "{clean_multi}");
        assert!(!clean_multi.contains("line2_hidden"), "{clean_multi}");
    }

    #[test]
    fn stale_epoch_telemetry_neither_poisons_wallet_security_nor_reverts_manual_switch_network() {
        let tmp = TempLayout::new("state-medium1-stale-telemetry");
        let pass = "medium1-epoch-pass-1";
        let _w = wallet_ops::create_wallet(&tmp.layout, pass, false).unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let (seed, role, payable, addr) =
            wallet_ops::unlock_active_wallet(&tmp.layout, &pin).unwrap();

        let (cmd_tx, cmd_rx) = telemetry_channel(StopSignal::new());
        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);
        app.unlock_with_session(&tmp.layout, pin, seed, role, &payable, addr, &cmd_tx);
        while cmd_rx.try_recv().is_some() {}

        let old_epoch = app.session_epoch;
        // User manually switches network from testnet -> mainnet (bumps session_epoch & updates last_network_name):
        tmp.layout.set_network_name("mainnet").unwrap();
        app.last_network_name = "mainnet".to_owned();
        let new_epoch = app.bump_session_epoch();
        assert!(new_epoch > old_epoch);
        app.wallet_security = WalletSecurityStatus::default();
        app.applied_security_revision = 0;

        // A stale background tick from `old_epoch` arrives carrying the OLD "testnet" network name
        // and the OLD profile's SLH-DSA-256s / Guardian security status + old balance:
        let mut stale_snap = LiveSnapshot::empty("testnet".to_owned());
        stale_snap.account = Some(xcr_console_node::Account {
            found: true,
            bits: 5_000_000_000_000,
            public_bits: 5_000_000_000_000,
            shielded_bits: 0,
            pending_stealth_bits: 0,
        });
        stale_snap.balance_history.push(5.0);
        stale_snap.session_start_bits = Some(5_000_000_000_000);

        let mut stale_telemetry = RenderTelemetry {
            snap: stale_snap,
            wallet_security: WalletSecurityStatus {
                signature_scheme: AccountSignatureScheme::SlhDsa256s,
                key_rotated: true,
                rotated_account_address: Some("address:stale1234".to_owned()),
                escape_key_registered: true,
                escape_signed_only: true,
                guardian: GuardianDisplayStatus::StatelessSlhDsa256s {
                    label: Some("stale".to_owned()),
                },
            },
            auto_cutover_armed: true,
            security_revision: 42,
            wallet_session_epoch: old_epoch,
        };

        let changed = app.apply_render_telemetry(&mut stale_telemetry, &tmp.layout, &cmd_tx);
        assert!(!changed, "stale epoch telemetry must not mutate AppState");
        assert!(
            stale_telemetry.snap.account.is_none(),
            "stale account balance must be masked"
        );
        assert!(stale_telemetry.snap.balance_history.is_empty());
        assert_eq!(
            app.last_network_name, "mainnet",
            "stale telemetry must NEVER revert manual SwitchNetwork"
        );
        assert_eq!(
            app.session_epoch, new_epoch,
            "stale telemetry must NEVER spuriously re-trigger sync_network_transition"
        );
        assert_eq!(
            app.wallet_security,
            WalletSecurityStatus::default(),
            "stale telemetry must NEVER poison WalletSecurityStatus"
        );
        assert_eq!(app.applied_security_revision, 0);
        assert!(cmd_rx.try_recv().is_none());

        // Once a fresh tick arrives with `wallet_session_epoch == new_epoch`, security IS merged:
        let mut fresh_telemetry = RenderTelemetry {
            snap: LiveSnapshot::empty("mainnet".to_owned()),
            wallet_security: WalletSecurityStatus {
                signature_scheme: AccountSignatureScheme::SlhDsa256s,
                key_rotated: true,
                rotated_account_address: Some("address:fresh5678".to_owned()),
                escape_key_registered: false,
                escape_signed_only: false,
                guardian: GuardianDisplayStatus::None,
            },
            auto_cutover_armed: false,
            security_revision: 43,
            wallet_session_epoch: new_epoch,
        };
        assert!(app.apply_render_telemetry(&mut fresh_telemetry, &tmp.layout, &cmd_tx));
        assert_eq!(
            app.wallet_security.signature_scheme,
            AccountSignatureScheme::SlhDsa256s
        );
        assert_eq!(
            app.wallet_security.rotated_account_address.as_deref(),
            Some("address:fresh5678")
        );
        assert_eq!(app.applied_security_revision, 43);
    }
}
