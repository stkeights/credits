// SPDX-License-Identifier: AGPL-3.0-only
//! Pure zero-I/O modal keystroke state machine (`ModalMachine`).
//!
//! Separates deterministic modal input editing, validation, secret clearing, and state
//! transitions from filesystem, network, and background-worker side effects (`ModalEffect`).
//! Zero disk, socket, channel, or `Layout` dependencies live in this module.

use xcr_console_render::Tone;
use xcr_console_sys::{Key, is_unsafe_terminal_char};
use xcr_console_ui::DialogLine;
use xcr_console_wallet::{
    self as wallet_ops, DevicePairingReceiver, SignatureScheme, SlotRole, ZeroizingSeed,
};
use xcr_sdk::ZeroizingPassphrase;

use crate::state::{
    ActiveModal, PendingWalletAction, SecretInputBuf, SecurityConfirmOp, ShieldVaultConfirmOp,
    sanitize_untrusted_text, wipe_string,
};

/// Categorized entries in the `[?]` Command Palette modal: `(category, action_code, display_label)`.
pub(crate) const PALETTE_COMMANDS: &[(&str, &str, &str)] = &[
    // Payments
    (
        "Payments",
        "send",
        "[s] Send Credits (Private / Public / Cancellable)",
    ),
    ("Payments", "receive", "[r] Receive Credits & Copy Address"),
    (
        "Payments",
        "history",
        "[h] Activity History / Cold Treasury Audit",
    ),
    ("Payments", "sweep-node", "    Sweep Node Wallet Rewards"),
    (
        "Payments",
        "pay-this-wallet",
        "[5] Route Miner Rewards to This Wallet",
    ),
    // Privacy & Vault (Epoch 0)
    (
        "Privacy & Vault",
        "shielded",
        "[z] PQ ZK Shielded Pool (Shield / Spend / Viewing Keys / PoI)",
    ),
    (
        "Privacy & Vault",
        "vault",
        "[v] On-Chain Safety Vault (24h Delay / Cancel)",
    ),
    (
        "Privacy & Vault",
        "b",
        "[b] Toggle Hide-Balance Privacy Mask",
    ),
    (
        "Privacy & Vault",
        "a",
        "[a] Toggle Ambient Background Animation (On / Off)",
    ),
    // Custody & Security
    (
        "Custody & Security",
        "new-wallet",
        "[3] Create New Wallet (+ 2-Word Backup Check)",
    ),
    (
        "Custody & Security",
        "restore",
        "[4] Restore Wallet from 24 Words",
    ),
    (
        "Custody & Security",
        "profiles",
        "[p] Switch / Create @handle.xcr Profiles",
    ),
    (
        "Custody & Security",
        "verify-backup",
        "    Verify Paper / RS(44,36) Backup (RAM Dry-Run)",
    ),
    (
        "Custody & Security",
        "century-plate",
        "    Export Century Metal Plate (RS(44,36))",
    ),
    (
        "Custody & Security",
        "duress-sos",
        "    Configure Duress PIN (XCRENC06) & Silent SOS",
    ),
    (
        "Custody & Security",
        "rotate-pq",
        "[k] Rotate Account Key to SLH-DSA-256s (0x07)",
    ),
    (
        "Custody & Security",
        "escape-key",
        "[e] FORS-SHAKE256 Escape Key Registration & Recovery",
    ),
    (
        "Custody & Security",
        "guardian",
        "[g] Stateless SLH-DSA-256s Guardian",
    ),
    (
        "Custody & Security",
        "handle-pins",
        "[t] Inspect & Approve @handle.xcr TOFU Key Pins",
    ),
    (
        "Custody & Security",
        "pair-device",
        "[d] Pair Device (V2 ML-KEM-768 6-Word SAS)",
    ),
    (
        "Custody & Security",
        "unlock-lock",
        "[u] Unlock / Lock Wallet Session",
    ),
    // Miner & Node
    ("Miner & Node", "node-start", "[1] Start Local Miner & Node"),
    ("Miner & Node", "node-stop", "[2] Stop Local Miner & Node"),
    (
        "Miner & Node",
        "node-network",
        "[3] Switch Network (Testnet / Mainnet / Devnet / Auto)",
    ),
    (
        "Miner & Node",
        "node-logs",
        "[l] Full-Screen Sanitized Node Log Viewer",
    ),
    (
        "Miner & Node",
        "node-readiness",
        "[i] Launch-Night Pre-Flight Readiness Check",
    ),
    ("Miner & Node", "refresh", "[R] Refresh Live Telemetry Now"),
    (
        "Miner & Node",
        "quit-stop-miner",
        "[Q] Quit Credits Console & Stop Local Miner",
    ),
];

/// Read-only snapshot of external facts needed by [`ModalMachine::step`] without performing I/O.
pub(crate) struct ModalContext<'a> {
    pub(crate) has_active_wallet: bool,
    pub(crate) is_watch_only: bool,
    pub(crate) existing_profiles: &'a [String],
    pub(crate) active_profile: &'a str,
    pub(crate) active_handle: Option<&'a str>,
    pub(crate) network: &'a str,
    pub(crate) session_pin: Option<&'a ZeroizingPassphrase>,
    pub(crate) session_seed: Option<&'a ZeroizingSeed>,
    pub(crate) session_role: SlotRole,
    pub(crate) available_bits: Option<u128>,
    pub(crate) own_addresses: &'a [String],
    pub(crate) known_contacts: &'a [String],
}

/// Returns `true` when `amount` represents `>= 25%` of a positive `available_bits` balance.
pub(crate) fn is_large_send(amount: &str, available_bits: Option<u128>) -> bool {
    let Some(avail) = available_bits.filter(|&a| a > 0) else {
        return false;
    };
    let Some(amt) = xcr_sdk::parse_decimal_xcr(amount.trim()) else {
        return false;
    };
    amt.bits().saturating_mul(4) >= avail
}

/// Computes `amount / available_bits` in tenths of a percent (`431` = `43.1%`), capped at `9999`.
pub(crate) fn send_balance_pct_tenths(amount: &str, available_bits: Option<u128>) -> Option<u64> {
    let avail = available_bits.filter(|&a| a > 0)?;
    let amt_bits = xcr_sdk::parse_decimal_xcr(amount.trim())?.bits();
    let tenths = amt_bits.saturating_mul(1000) / avail;
    Some(u64::try_from(tenths.min(9999)).unwrap_or(9999))
}

/// Formats a balance percentage in tenths (e.g. `431` -> `"43.1%"`, `1000` -> `"100.0%"`).
pub(crate) fn format_pct_tenths(tenths: u64) -> String {
    format!("{}.{}%", tenths / 10, tenths % 10)
}

/// Formats a Safety Vault lock duration in hours into human-readable days + hours.
pub(crate) fn format_lock_duration_hours(hours: u64) -> String {
    let h_word = |n: u64| if n == 1 { "hour" } else { "hours" };
    let d_word = |n: u64| if n == 1 { "day" } else { "days" };
    if hours < 24 {
        return format!("{hours} {}", h_word(hours));
    }
    let days = hours / 24;
    let rem = hours % 24;
    if rem == 0 {
        format!("{hours} hours ({days} {})", d_word(days))
    } else {
        format!(
            "{hours} hours ({days} {} {rem} {})",
            d_word(days),
            h_word(rem)
        )
    }
}

/// Returns `true` when `network` is Mainnet (real XCR).
pub(crate) fn is_mainnet_network(network: &str) -> bool {
    network.trim().eq_ignore_ascii_case("mainnet")
}

/// Picks two distinct 1-indexed word positions (`1..=24`) for the new-wallet backup spot-check.
pub(crate) fn backup_spot_check_indices(address: &str) -> (usize, usize) {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in address.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let a = ((hash % 12) as usize) + 1;
    let b = (((hash >> 16) % 12) as usize) + 13;
    (a, b)
}

/// Returns `true` if `candidate` matches any of the active wallet's own addresses or handles.
pub(crate) fn is_self_send(candidate: &str, own_addrs: &[String]) -> bool {
    let norm = strip_route_prefix(candidate).to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    own_addrs
        .iter()
        .any(|own| !own.is_empty() && strip_route_prefix(own).to_ascii_lowercase() == norm)
}

fn strip_route_prefix(raw: &str) -> &str {
    let t = raw.trim();
    t.strip_prefix("stealth:")
        .or_else(|| t.strip_prefix("public:"))
        .unwrap_or(t)
        .trim()
}

fn address_body(raw: &str) -> &str {
    let t = strip_route_prefix(raw);
    t.strip_prefix("address/shielded:")
        .or_else(|| t.strip_prefix("address/private:"))
        .or_else(|| t.strip_prefix("address:"))
        .unwrap_or(t)
}

fn levenshtein_capped(a: &str, b: &str, max_dist: usize) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.len().abs_diff(b_chars.len()) > max_dist {
        return max_dist + 1;
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ac) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        let mut row_min = curr[0];
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
            row_min = row_min.min(curr[j + 1]);
        }
        if row_min > max_dist {
            return max_dist + 1;
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

/// Detects address-poisoning look-alike addresses or typosquatted `@handle.xcr` names against
/// `known` contacts/recent recipients. Returns the closely matched known contact if suspicious.
pub(crate) fn detect_lookalike_address(candidate: &str, known: &[String]) -> Option<String> {
    let cand_full = strip_route_prefix(candidate).to_ascii_lowercase();
    let cand_body = address_body(&cand_full);
    if cand_body.len() < 4 {
        return None;
    }
    for contact in known {
        let known_full = strip_route_prefix(contact).to_ascii_lowercase();
        let known_body = address_body(&known_full);
        if known_full.is_empty() || cand_full == known_full || cand_body == known_body {
            continue;
        }
        // Handle typosquat check (`@alice.xcr` vs `@a1ice.xcr` within edit distance <= 2):
        if cand_full.starts_with('@') && known_full.starts_with('@') {
            if levenshtein_capped(&cand_full, &known_full, 2) <= 2 {
                return Some(sanitize_untrusted_text(contact));
            }
            continue;
        }
        // Classic address-poisoning check: matching >= 4 prefix AND >= 4 suffix characters on
        // different long addresses, OR edit distance <= 2 on medium-length addresses.
        if cand_body.len() >= 12 && known_body.len() >= 12 {
            let c_chars: Vec<char> = cand_body.chars().collect();
            let k_chars: Vec<char> = known_body.chars().collect();
            let prefix_match = c_chars
                .iter()
                .zip(k_chars.iter())
                .take_while(|(a, b)| a == b)
                .count();
            let suffix_match = c_chars
                .iter()
                .rev()
                .zip(k_chars.iter().rev())
                .take_while(|(a, b)| a == b)
                .count();
            if prefix_match >= 4 && suffix_match >= 4 {
                return Some(sanitize_untrusted_text(contact));
            }
        }
    }
    None
}

/// Pure specification of a background worker job produced by [`ModalMachine::step`].
pub(crate) enum ModalJobSpec {
    Unlock {
        pin: ZeroizingPassphrase,
        after: PendingWalletAction,
    },
    VerifyBackup {
        pin: Option<ZeroizingPassphrase>,
        phrase: ZeroizingPassphrase,
    },
    RestoreWallet {
        words: ZeroizingPassphrase,
        pin: ZeroizingPassphrase,
        replace: bool,
    },
    CreateWallet {
        desired_handle: Option<String>,
        pin: ZeroizingPassphrase,
        replace: bool,
    },
    SendPayment {
        pin: ZeroizingPassphrase,
        recipient: String,
        amount: String,
        memo: ZeroizingPassphrase,
        allow_public: bool,
        direct_stealth: bool,
    },
    SendCancellablePayment {
        seed: ZeroizingSeed,
        role: SlotRole,
        recipient: String,
        amount: String,
        window_secs: u64,
    },
    RotatePqKey {
        pin: ZeroizingPassphrase,
    },
    RegisterEscapeKey {
        pin: ZeroizingPassphrase,
        escape_signed_only: bool,
    },
    RotateWithEscapeKey {
        pin: ZeroizingPassphrase,
        scheme: SignatureScheme,
    },
    RegisterStatelessGuardian {
        pin: ZeroizingPassphrase,
    },
    ApproveHandlePin {
        pin: ZeroizingPassphrase,
        handle: String,
    },
    PairApprove {
        pin: ZeroizingPassphrase,
        request_uri: String,
        six_words: ZeroizingPassphrase,
        full_seed: bool,
    },
    PairComplete {
        receiver: Box<DevicePairingReceiver>,
        bundle_uri: ZeroizingPassphrase,
        confirm_words: ZeroizingPassphrase,
        pin: ZeroizingPassphrase,
    },
    ShieldDeposit {
        seed: ZeroizingSeed,
        role: SlotRole,
        amount: String,
    },
    ShieldUnshield {
        seed: ZeroizingSeed,
        role: SlotRole,
        dest: String,
        amount: String,
    },
    ShieldPrivateSpend {
        seed: ZeroizingSeed,
        role: SlotRole,
        to: String,
        amount: String,
        memo: ZeroizingPassphrase,
    },
    ShieldInnocentPayment {
        seed: ZeroizingSeed,
        role: SlotRole,
        to: String,
        amount: String,
        clean_set_hex: String,
    },
    VaultDeposit {
        seed: ZeroizingSeed,
        role: SlotRole,
        amount: String,
        delay_hours: u64,
    },
    VaultWithdraw {
        seed: ZeroizingSeed,
        role: SlotRole,
        dest: String,
        amount: String,
    },
    VaultCancel {
        seed: ZeroizingSeed,
        role: SlotRole,
        withdrawal_id: u64,
    },
    ExportCenturyPlate {
        pin: ZeroizingPassphrase,
    },
    SetDuressPin {
        real_pin: ZeroizingPassphrase,
        duress_pin: ZeroizingPassphrase,
    },
    RemoveDuressPin {
        real_pin: ZeroizingPassphrase,
    },
    PayThisWallet {
        pin: ZeroizingPassphrase,
    },
    EnrolSilentSos {
        real_pin: ZeroizingPassphrase,
        duress_pin: ZeroizingPassphrase,
        guardian_uri: String,
        label: String,
    },
}

/// Network target chosen from the `SelectNetwork` modal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetworkChoice {
    Named(&'static str),
    Auto,
    PinnedTestnet,
}

/// Side effect requested by [`ModalMachine::step`] for the outer shell (`modals.rs`) to execute.
pub(crate) enum ModalEffect {
    None,
    ConfirmQuitNow,
    TriggerPaletteAction(&'static str),
    RefreshNodeLogs,
    SwitchNetwork {
        choice: NetworkChoice,
        was_running: bool,
    },
    OpenWatchOnlyProfile {
        after: PendingWalletAction,
    },
    SwitchProfile {
        target: String,
    },
    DispatchJob {
        title: &'static str,
        detail: &'static str,
        spec: ModalJobSpec,
    },
}

/// Result of one pure [`ModalMachine::step`] transition.
pub(crate) struct ModalTransition {
    pub(crate) next_modal: Option<ActiveModal>,
    pub(crate) effect: ModalEffect,
    /// `true` whenever this keystroke closed or transitioned out of a sensitive modal (`H5`),
    /// signaling the shell to wipe terminal framebuffers and raw input buffers.
    pub(crate) left_sensitive: bool,
}

fn char_to_byte_index(s: &str, char_idx: usize) -> usize {
    s.char_indices().nth(char_idx).map_or(s.len(), |(b, _)| b)
}

/// Full cursor-aware single-line non-secret text editor supporting `←`, `→`, `Home`, `End`,
/// `Backspace`, `Delete`, `Ctrl+U`, `Ctrl+W`, and printable character insertion.
pub(crate) fn edit_text_buffer_at(
    buf: &mut String,
    cursor: &mut Option<usize>,
    key: Key,
    max_chars: usize,
) -> bool {
    let total = buf.chars().count();
    let cur = cursor.unwrap_or(total).min(total);
    match key {
        Key::Left => {
            *cursor = Some(cur.saturating_sub(1));
            true
        }
        Key::Right => {
            *cursor = Some((cur + 1).min(total));
            true
        }
        Key::Home => {
            *cursor = Some(0);
            true
        }
        Key::End => {
            *cursor = Some(total);
            true
        }
        Key::Backspace => {
            if cur > 0 {
                let start = char_to_byte_index(buf, cur - 1);
                let end = char_to_byte_index(buf, cur);
                buf.drain(start..end);
                *cursor = Some(cur - 1);
            }
            true
        }
        Key::Delete => {
            if cur < total {
                let start = char_to_byte_index(buf, cur);
                let end = char_to_byte_index(buf, cur + 1);
                buf.drain(start..end);
                *cursor = Some(cur);
            }
            true
        }
        Key::CtrlU => {
            if cur > 0 {
                let end = char_to_byte_index(buf, cur);
                buf.drain(0..end);
                *cursor = Some(0);
            }
            true
        }
        Key::CtrlW => {
            if cur > 0 {
                let end = char_to_byte_index(buf, cur);
                let prefix = &buf[..end];
                let trimmed_end = prefix.trim_end_matches(char::is_whitespace).len();
                let word_start = prefix[..trimmed_end]
                    .rfind(char::is_whitespace)
                    .map_or(0, |idx| {
                        idx + prefix[idx..].chars().next().map_or(1, char::len_utf8)
                    });
                let new_cur = buf[..word_start].chars().count();
                buf.drain(word_start..end);
                *cursor = Some(new_cur);
            }
            true
        }
        Key::CtrlV => {
            let remaining = max_chars.saturating_sub(total);
            if remaining > 0
                && let Some(mut pasted) =
                    xcr_console_sys::read_clipboard_text(remaining.saturating_mul(4))
            {
                let mut cur_pos = cur;
                let mut count_now = total;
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
                    if is_unsafe_terminal_char(ch) || count_now >= max_chars {
                        continue;
                    }
                    let pos = char_to_byte_index(buf, cur_pos);
                    buf.insert(pos, ch);
                    cur_pos += 1;
                    count_now += 1;
                }
                *cursor = Some(cur_pos);
                wipe_string(&mut pasted);
            }
            true
        }
        Key::Char(ch) if !is_unsafe_terminal_char(ch) && total < max_chars => {
            let pos = char_to_byte_index(buf, cur);
            buf.insert(pos, ch);
            *cursor = Some(cur + 1);
            true
        }
        _ => false,
    }
}

/// Convenience wrapper for pure end-of-line text buffer editing (used by unit tests).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn edit_text_buffer(buf: &mut String, key: Key, max_chars: usize) -> bool {
    let mut cursor = None;
    edit_text_buffer_at(buf, &mut cursor, key, max_chars)
}

fn normalize_profile_candidate(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim()
        .strip_suffix("[watch-only]")
        .or_else(|| raw.trim().strip_suffix("(watch-only)"))
        .unwrap_or(raw)
        .trim();
    if cleaned.eq_ignore_ascii_case(wallet_ops::DEFAULT_PROFILE) {
        return Some(wallet_ops::DEFAULT_PROFILE.to_owned());
    }
    xcr_sdk::normalize_xcr_handle(cleaned)
}

/// Pure zero-I/O modal state machine.
pub(crate) struct ModalMachine;

impl ModalMachine {
    /// Advances `modal` by one keypress using read-only `ctx`, returning the next modal state,
    /// any requested side effect, and whether sensitive state was exited.
    pub(crate) fn step(
        modal: ActiveModal,
        key: Key,
        ctx: &ModalContext<'_>,
        cursor: &mut Option<usize>,
    ) -> ModalTransition {
        let prev_disc = std::mem::discriminant(&modal);
        let was_sensitive = modal.is_sensitive();
        let (next_modal, effect) = step_inner(modal, key, ctx, cursor);
        let switched_modal = next_modal
            .as_ref()
            .is_none_or(|next| std::mem::discriminant(next) != prev_disc);
        if switched_modal {
            *cursor = None;
        }
        let left_sensitive = was_sensitive && switched_modal;
        ModalTransition {
            next_modal,
            effect,
            left_sensitive,
        }
    }
}

/// Returns the subset of [`PALETTE_COMMANDS`] matching `filter` case-insensitively on category,
/// shortcut code, or label.
pub(crate) fn filtered_palette_commands(
    filter: &str,
) -> Vec<(&'static str, &'static str, &'static str)> {
    let q = filter.trim().to_ascii_lowercase();
    if q.is_empty() {
        return PALETTE_COMMANDS.to_vec();
    }
    PALETTE_COMMANDS
        .iter()
        .copied()
        .filter(|(cat, code, label)| {
            cat.to_ascii_lowercase().contains(&q)
                || code.to_ascii_lowercase().contains(&q)
                || label.to_ascii_lowercase().contains(&q)
        })
        .collect()
}

/// Computes the exact rendered line index of `selected` inside `ActiveModal::CommandPalette`
/// (accounting for filter header, category chips, and blank separators) so scroll tracking never
/// drifts on large palettes.
pub(crate) fn palette_selected_line_index(filter: &str, selected: usize) -> usize {
    let items = filtered_palette_commands(filter);
    // 2 header lines: filter chip + blank separator
    let mut row = 2usize;
    let mut last_cat: Option<&str> = None;
    for (idx, (cat, _, _)) in items.iter().enumerate() {
        if last_cat != Some(*cat) {
            if last_cat.is_some() {
                row += 1; // blank separator between categories
            }
            row += 1; // category chip
            last_cat = Some(*cat);
        }
        if idx == selected {
            return row;
        }
        row += 1;
    }
    0
}

fn step_inner(
    mut modal: ActiveModal,
    key: Key,
    ctx: &ModalContext<'_>,
    cursor: &mut Option<usize>,
) -> (Option<ActiveModal>, ModalEffect) {
    match &mut modal {
        ActiveModal::Message { .. } => {
            if matches!(key, Key::Enter | Key::Esc | Key::Char('q' | ' ')) {
                return (None, ModalEffect::None);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ConfirmQuit { .. } => match key {
            Key::Enter | Key::Char('y' | 'Y' | 'q' | 'Q') | Key::CtrlQ => {
                (None, ModalEffect::ConfirmQuitNow)
            }
            Key::Esc | Key::Char('n' | 'N') => (None, ModalEffect::None),
            _ => (Some(modal), ModalEffect::None),
        },
        ActiveModal::CommandPalette { selected, filter } => {
            let items = filtered_palette_commands(filter);
            let count = items.len();
            match key {
                Key::Esc => {
                    if !filter.is_empty() {
                        filter.clear();
                        *selected = 0;
                        (Some(modal), ModalEffect::None)
                    } else {
                        (None, ModalEffect::None)
                    }
                }
                Key::Char('?') if filter.is_empty() => (None, ModalEffect::None),
                Key::Up => {
                    if count > 0 {
                        *selected = if *selected == 0 { count - 1 } else { *selected - 1 };
                    }
                    (Some(modal), ModalEffect::None)
                }
                Key::Down => {
                    if count > 0 {
                        *selected = (*selected + 1) % count;
                    }
                    (Some(modal), ModalEffect::None)
                }
                Key::PageUp => {
                    *selected = selected.saturating_sub(6);
                    (Some(modal), ModalEffect::None)
                }
                Key::PageDown => {
                    if count > 0 {
                        *selected = (*selected + 6).min(count - 1);
                    }
                    (Some(modal), ModalEffect::None)
                }
                Key::Home => {
                    *selected = 0;
                    (Some(modal), ModalEffect::None)
                }
                Key::End => {
                    *selected = count.saturating_sub(1);
                    (Some(modal), ModalEffect::None)
                }
                Key::Backspace => {
                    filter.pop();
                    let new_count = filtered_palette_commands(filter).len();
                    if new_count == 0 {
                        *selected = 0;
                    } else if *selected >= new_count {
                        *selected = new_count - 1;
                    }
                    (Some(modal), ModalEffect::None)
                }
                Key::CtrlU => {
                    filter.clear();
                    *selected = 0;
                    (Some(modal), ModalEffect::None)
                }
                Key::Char(ch)
                    if !is_unsafe_terminal_char(ch)
                        && !ch.is_control()
                        && filter.chars().count() < 48 =>
                {
                    filter.push(ch);
                    *selected = 0;
                    (Some(modal), ModalEffect::None)
                }
                Key::Enter => {
                    if let Some((_, code, _)) = items.get(*selected) {
                        (None, ModalEffect::TriggerPaletteAction(code))
                    } else {
                        (Some(modal), ModalEffect::None)
                    }
                }
                _ => (Some(modal), ModalEffect::None),
            }
        }
        ActiveModal::ReceiveModal { info, copied_msg } => match key {
            Key::Enter | Key::Esc | Key::Char('q' | ' ') => (None, ModalEffect::None),
            Key::Char('1') => {
                *copied_msg = Some(match info.handle.as_deref() {
                    Some(h) => match xcr_console_sys::copy_to_clipboard(h) {
                        Ok(ok) => format!("@handle: {ok}"),
                        Err(err) => err,
                    },
                    None => "No @handle registered on this profile yet.".to_owned(),
                });
                (Some(modal), ModalEffect::None)
            }
            Key::Char('2') => {
                *copied_msg = Some(match info.short_code.as_deref() {
                    Some(s) => match xcr_console_sys::copy_to_clipboard(s) {
                        Ok(ok) => format!("Short code: {ok}"),
                        Err(err) => err,
                    },
                    None => "No short code available.".to_owned(),
                });
                (Some(modal), ModalEffect::None)
            }
            Key::Char('3') => {
                *copied_msg = Some(match xcr_console_sys::copy_to_clipboard(&info.address) {
                    Ok(ok) => format!("Address: {ok}"),
                    Err(err) => err,
                });
                (Some(modal), ModalEffect::None)
            }
            Key::Char('4') => {
                let uri = info.shielded.as_deref().or(info.stealth.as_deref());
                *copied_msg = Some(match uri {
                    Some(u) => match xcr_console_sys::copy_to_clipboard(u) {
                        Ok(ok) => format!("Private URI: {ok}"),
                        Err(err) => err,
                    },
                    None => "No private stealth/shielded URI available.".to_owned(),
                });
                (Some(modal), ModalEffect::None)
            }
            Key::Char('c' | 'C') => {
                let target = info
                    .short_code
                    .as_deref()
                    .or(info.shielded.as_deref())
                    .unwrap_or(&info.address);
                *copied_msg = Some(match xcr_console_sys::copy_to_clipboard(target) {
                    Ok(ok) => ok.to_owned(),
                    Err(err) => err,
                });
                (Some(modal), ModalEffect::None)
            }
            _ => (Some(modal), ModalEffect::None),
        },
        ActiveModal::NodeLogs { filter, .. } => match key {
            Key::Esc | Key::Enter | Key::Char('q' | ' ') => (None, ModalEffect::None),
            Key::Char('a' | 'A') => {
                *filter = crate::state::LogFilter::All;
                (Some(modal), ModalEffect::None)
            }
            Key::Char('w' | 'W') => {
                *filter = crate::state::LogFilter::WarnErr;
                (Some(modal), ModalEffect::None)
            }
            Key::Char('e' | 'E') => {
                *filter = crate::state::LogFilter::Errors;
                (Some(modal), ModalEffect::None)
            }
            Key::Char('r' | 'R') => (None, ModalEffect::RefreshNodeLogs),
            _ => (Some(modal), ModalEffect::None),
        },
        ActiveModal::NodeReadiness { .. } => {
            if matches!(key, Key::Enter | Key::Esc | Key::Char('q' | ' ')) {
                return (None, ModalEffect::None);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::Working { .. } => {
            // Keep Working card active until the 16 MiB background worker returns an ActionResult.
            // `Ctrl+C` is intercepted before modal dispatch in `handle_event` so exit is instant.
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::BackupWords {
            created,
            buf,
            reminded,
        } => {
            if edit_text_buffer_at(buf, cursor, key, 16) {
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if buf.trim().eq_ignore_ascii_case("yes") {
                    let (idx1, idx2) = backup_spot_check_indices(&created.address);
                    let cloned = created.clone();
                    wipe_string(buf);
                    return (
                        Some(ActiveModal::BackupSpotCheck {
                            created: cloned,
                            idx1,
                            idx2,
                            buf: SecretInputBuf::passphrase(),
                            error: None,
                        }),
                        ModalEffect::None,
                    );
                }
                *reminded = true;
                wipe_string(buf);
                *cursor = None;
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::BackupSpotCheck {
            created,
            idx1,
            idx2,
            buf,
            error,
        } => {
            if key == Key::Esc {
                let cloned = created.clone();
                buf.clear();
                return (
                    Some(ActiveModal::BackupWords {
                        created: cloned,
                        buf: String::new(),
                        reminded: false,
                    }),
                    ModalEffect::None,
                );
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let words: Vec<&str> = created.words.split_whitespace().collect();
                let exp1 = words.get(idx1.saturating_sub(1)).copied().unwrap_or("");
                let exp2 = words.get(idx2.saturating_sub(1)).copied().unwrap_or("");
                let entered: Vec<&str> = buf.as_str().split_whitespace().collect();
                if entered.len() == 2
                    && entered[0].eq_ignore_ascii_case(exp1)
                    && entered[1].eq_ignore_ascii_case(exp2)
                {
                    buf.clear();
                    return (
                        Some(ActiveModal::Message {
                            title: "Backup Spot-Check Passed".to_owned(),
                            tone: Tone::Success,
                            lines: vec![DialogLine::Chip(
                                Tone::Success,
                                format!(
                                    "Words #{idx1} and #{idx2} verified. Store your 24-word sheet offline safely."
                                ),
                            )],
                        }),
                        ModalEffect::None,
                    );
                }
                buf.clear();
                *error = Some(format!(
                    "Words #{idx1} and #{idx2} did not match. Type both words separated by a space, or press [Esc] to re-check your 24 words."
                ));
                return (Some(modal), ModalEffect::None);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::SelectNetwork { was_running, .. } => {
            let chosen = match key {
                Key::Esc => return (None, ModalEffect::None),
                Key::Char('1') => Some(NetworkChoice::Named("testnet")),
                Key::Char('2') => Some(NetworkChoice::Named("mainnet")),
                Key::Char('3') => Some(NetworkChoice::Named("devnet")),
                Key::Char('4') => Some(NetworkChoice::Auto),
                Key::Char('5') => Some(NetworkChoice::PinnedTestnet),
                _ => None,
            };
            if let Some(choice) = chosen {
                let running = *was_running;
                (
                    None,
                    ModalEffect::SwitchNetwork {
                        choice,
                        was_running: running,
                    },
                )
            } else {
                (Some(modal), ModalEffect::None)
            }
        }
        ActiveModal::Unlock { buf, error, after } => {
            if key == Key::Esc {
                buf.clear();
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let next_action = *after;
                if ctx.is_watch_only {
                    buf.clear();
                    return (
                        None,
                        ModalEffect::OpenWatchOnlyProfile { after: next_action },
                    );
                }
                if buf.is_empty() {
                    return (None, ModalEffect::None);
                }
                let trimmed = buf.as_str().trim_end_matches(&['\r', '\n'][..]);
                if let Err(msg) = wallet_ops::parse_unlock_secret(trimmed) {
                    buf.clear();
                    *error = Some(msg);
                    return (Some(modal), ModalEffect::None);
                }
                let candidate = buf.take_passphrase();
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title: "Unlocking Wallet",
                        detail: "Decrypting Argon2id key bundle on 16 MiB worker…",
                        spec: ModalJobSpec::Unlock {
                            pin: candidate,
                            after: next_action,
                        },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ChooseHandle { buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let raw = buf.trim();
                if raw.is_empty() {
                    let next = if ctx.has_active_wallet {
                        ActiveModal::ConfirmReplace {
                            buf: String::new(),
                            desired_handle: None,
                            for_restore_words: None,
                            active_profile: ctx.active_profile.to_owned(),
                            active_handle: ctx.active_handle.map(str::to_owned),
                            balance_bits: ctx.available_bits,
                            error: None,
                        }
                    } else {
                        ActiveModal::NewPinFirst {
                            buf: SecretInputBuf::passphrase(),
                            error: None,
                            replace: false,
                            desired_handle: None,
                            restore_words: None,
                        }
                    };
                    return (Some(next), ModalEffect::None);
                }
                let Some(norm) = xcr_sdk::normalize_xcr_handle(raw) else {
                    *error = Some(
                        "Invalid @handle.xcr. Use lowercase letters, digits, hyphens, or underscores."
                            .to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                };
                let next = if ctx.existing_profiles.iter().any(|p| p == &norm) {
                    ActiveModal::ConfirmReplace {
                        buf: String::new(),
                        desired_handle: Some(norm),
                        for_restore_words: None,
                        active_profile: ctx.active_profile.to_owned(),
                        active_handle: ctx.active_handle.map(str::to_owned),
                        balance_bits: ctx.available_bits,
                        error: None,
                    }
                } else {
                    ActiveModal::NewPinFirst {
                        buf: SecretInputBuf::passphrase(),
                        error: None,
                        replace: false,
                        desired_handle: Some(norm),
                        restore_words: None,
                    }
                };
                return (Some(next), ModalEffect::None);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::Profiles {
            profiles,
            buf,
            error,
            ..
        } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let entered = buf.trim().to_owned();
                if entered.is_empty() {
                    return (None, ModalEffect::None);
                }
                let target = if let Ok(num) = entered.parse::<usize>()
                    && (1..=profiles.len()).contains(&num)
                {
                    profiles[num - 1].clone()
                } else {
                    entered
                };

                let matches_existing = profiles.iter().any(|p| p == &target)
                    || normalize_profile_candidate(&target)
                        .is_some_and(|slug| profiles.iter().any(|p| p == &slug));
                if matches_existing {
                    return (None, ModalEffect::SwitchProfile { target });
                }

                if let Some(norm) = xcr_sdk::normalize_xcr_handle(&target) {
                    return (
                        Some(ActiveModal::NewPinFirst {
                            buf: SecretInputBuf::passphrase(),
                            error: None,
                            replace: false,
                            desired_handle: Some(norm),
                            restore_words: None,
                        }),
                        ModalEffect::None,
                    );
                }

                *error = Some(
                    "Enter an existing profile number/name to switch, or a valid new @handle.xcr."
                        .to_owned(),
                );
                return (Some(modal), ModalEffect::None);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::VerifyBackup { buf, error } => {
            if key == Key::Esc {
                buf.clear();
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if buf.as_str().trim().is_empty() {
                    *error = Some(
                        "Paste your 24 recovery words or RS(44,36) Century Backup plate."
                            .to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                }
                let phrase = buf.take_passphrase();
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title: "Verifying Backup (Dry-Run)",
                        detail: "Deriving recovery keys strictly in RAM on 16 MiB worker…",
                        spec: ModalJobSpec::VerifyBackup {
                            pin: ctx.session_pin.cloned(),
                            phrase,
                        },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ConfirmReplace {
            buf,
            desired_handle,
            for_restore_words,
            error,
            ..
        } => {
            if key == Key::Esc {
                if let Some(words) = for_restore_words.as_mut() {
                    words.clear();
                }
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 16) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if buf.trim().eq_ignore_ascii_case("replace") {
                    let words = for_restore_words.take();
                    let handle = desired_handle.take();
                    return (
                        Some(ActiveModal::NewPinFirst {
                            buf: SecretInputBuf::passphrase(),
                            error: None,
                            replace: true,
                            desired_handle: handle,
                            restore_words: words,
                        }),
                        ModalEffect::None,
                    );
                }
                *error = Some(
                    "Type 'REPLACE' to permanently overwrite this wallet, or press [Esc] to keep it safe."
                        .to_owned(),
                );
                buf.clear();
                *cursor = None;
                return (Some(modal), ModalEffect::None);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::NewPinFirst {
            buf,
            error,
            replace,
            desired_handle,
            restore_words,
        } => {
            if key == Key::Esc {
                buf.clear();
                if let Some(words) = restore_words.as_mut() {
                    words.clear();
                }
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let trimmed = buf.as_str().trim_end_matches(&['\r', '\n'][..]);
                if let Err(msg) = wallet_ops::parse_pin(trimmed) {
                    buf.clear();
                    *error = Some(msg);
                    return (Some(modal), ModalEffect::None);
                }
                let first = buf.take_passphrase();
                let rep = *replace;
                let handle = desired_handle.take();
                let words = restore_words.take();
                return (
                    Some(ActiveModal::NewPinConfirm {
                        first,
                        buf: SecretInputBuf::passphrase(),
                        replace: rep,
                        desired_handle: handle,
                        restore_words: words,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::NewPinConfirm {
            first,
            buf,
            replace,
            desired_handle,
            restore_words,
        } => {
            if key == Key::Esc {
                buf.clear();
                if let Some(words) = restore_words.as_mut() {
                    words.clear();
                }
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let matches_first =
                    first.as_str() == buf.as_str().trim_end_matches(&['\r', '\n'][..]);
                buf.clear();
                if !matches_first {
                    let rep = *replace;
                    let handle = desired_handle.take();
                    let words = restore_words.take();
                    return (
                        Some(ActiveModal::NewPinFirst {
                            buf: SecretInputBuf::passphrase(),
                            error: Some("Passphrases did not match. Try again.".to_owned()),
                            replace: rep,
                            desired_handle: handle,
                            restore_words: words,
                        }),
                        ModalEffect::None,
                    );
                }
                let rep = *replace;
                let handle_opt = desired_handle.take();
                let words_opt = restore_words.take();
                let chosen = first.clone();

                if let Some(mut words_phrase) = words_opt {
                    let words_secret = words_phrase.take_passphrase();
                    return (
                        None,
                        ModalEffect::DispatchJob {
                            title: "Restoring Wallet",
                            detail: "Deriving post-quantum keys & sealing wallet on 16 MiB worker…",
                            spec: ModalJobSpec::RestoreWallet {
                                words: words_secret,
                                pin: chosen,
                                replace: rep,
                            },
                        },
                    );
                }
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title: "Creating Wallet",
                        detail: "Generating 24-word seed & sealing wallet on 16 MiB worker…",
                        spec: ModalJobSpec::CreateWallet {
                            desired_handle: handle_opt,
                            pin: chosen,
                            replace: rep,
                        },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::RestoreWords { buf, error } => {
            if key == Key::Esc {
                buf.clear();
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let trimmed = buf.as_str().trim();
                if trimmed.split_whitespace().count() != 24 {
                    *error = Some("Please enter all 24 recovery words.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                match xcr_sdk::decode_mnemonic_24(trimmed) {
                    Ok(mut seed) => {
                        xcr_secrets::zeroize_bytes(&mut seed);
                    }
                    Err(e) => {
                        *error = Some(sanitize_untrusted_text(&e.to_string()));
                        return (Some(modal), ModalEffect::None);
                    }
                }
                let words = buf.take_trimmed(512);
                let next = if ctx.has_active_wallet {
                    ActiveModal::ConfirmReplace {
                        buf: String::new(),
                        desired_handle: None,
                        for_restore_words: Some(words),
                        active_profile: ctx.active_profile.to_owned(),
                        active_handle: ctx.active_handle.map(str::to_owned),
                        balance_bits: ctx.available_bits,
                        error: None,
                    }
                } else {
                    ActiveModal::NewPinFirst {
                        buf: SecretInputBuf::passphrase(),
                        error: None,
                        replace: false,
                        desired_handle: None,
                        restore_words: Some(words),
                    }
                };
                return (Some(next), ModalEffect::None);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::SendRecipient { buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 4096) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let to = buf.trim().to_owned();
                if to.is_empty() {
                    *error = Some(
                        "Enter a recipient @handle.xcr, xcrsid1_... short code, or address."
                            .to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::SendAmount {
                        to,
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::SendAmount { to, buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let amt = buf.trim().to_owned();
                if xcr_sdk::parse_decimal_xcr(&amt).is_none() {
                    *error = Some("Enter a valid decimal XCR amount (e.g. 12.50).".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                let recipient = to.clone();
                return (
                    Some(ActiveModal::SendMemo {
                        to: recipient,
                        amount: amt,
                        buf: String::new(),
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::SendMemo { to, amount, buf } => {
            if key == Key::Esc {
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 180) {
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let memo = buf.trim().to_owned();
                wipe_string(buf);
                return (
                    Some(ActiveModal::SendCancelWindow {
                        to: to.clone(),
                        amount: amount.clone(),
                        memo,
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::SendCancelWindow {
            to,
            amount,
            memo,
            buf,
            error,
        } => {
            if key == Key::Esc {
                wipe_string(memo);
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 24) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let raw = buf.trim();
                let cancel_window_secs = if raw.is_empty() || raw.eq_ignore_ascii_case("none") || raw == "0" {
                    None
                } else if let Some(secs) = wallet_ops::parse_cancel_window(raw) {
                    if !(600..=86_400).contains(&secs) {
                        *error = Some(
                            "Cancel window must be between 10m and 24h (e.g. 10m, 1h, 24h), or leave blank for instant."
                                .to_owned(),
                        );
                        return (Some(modal), ModalEffect::None);
                    }
                    Some(secs)
                } else {
                    *error = Some(
                        "Enter a cancel window like 10m, 1h, 24h — or press Enter for instant (~1s) finality."
                            .to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                };
                let self_send_warning = is_self_send(to, ctx.own_addresses);
                let lookalike_warning = detect_lookalike_address(to, ctx.known_contacts);
                let to_owned = to.clone();
                let amt_owned = amount.clone();
                let memo_owned = std::mem::take(memo);
                wipe_string(buf);
                return (
                    Some(ActiveModal::SendConfirm {
                        to: to_owned,
                        amount: amt_owned,
                        memo: memo_owned,
                        cancel_window_secs,
                        available_bits: ctx.available_bits,
                        network: ctx.network.to_owned(),
                        self_send_warning,
                        lookalike_warning,
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::SendConfirm {
            to,
            amount,
            memo,
            cancel_window_secs,
            available_bits,
            buf,
            error,
            ..
        } => {
            if key == Key::Esc {
                wipe_string(memo);
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 40) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let confirm = buf.trim();
                let trimmed_to = to.trim();
                let expected_amt = amount.trim();
                let large_send = is_large_send(expected_amt, *available_bits);
                let is_public_addr = trimmed_to.starts_with("address:")
                    && !trimmed_to.starts_with("address/shielded:")
                    && !trimmed_to.starts_with("address/private:");

                if let Some(window_secs) = *cancel_window_secs {
                    let ok = if large_send {
                        confirm == expected_amt
                    } else {
                        confirm.eq_ignore_ascii_case("yes")
                    };
                    if !ok {
                        *error = Some(if large_send {
                            format!(
                                "Large send (>=25% of balance): type '{expected_amt}' to confirm this cancellable send, or press [Esc] to cancel."
                            )
                        } else {
                            "Type 'yes' to confirm this cancellable send, or press [Esc] to cancel."
                                .to_owned()
                        });
                        wipe_string(buf);
                        *cursor = None;
                        return (Some(modal), ModalEffect::None);
                    }
                    let Some(seed) = ctx.session_seed else {
                        return (None, ModalEffect::None);
                    };
                    let recipient = trimmed_to.to_owned();
                    let amt = amount.clone();
                    wipe_string(memo);
                    wipe_string(buf);
                    return (
                        None,
                        ModalEffect::DispatchJob {
                            title: "Broadcasting Cancellable Payment",
                            detail: "Signing & submitting reversible payment with cancel window on 16 MiB worker…",
                            spec: ModalJobSpec::SendCancellablePayment {
                                seed: seed.clone(),
                                role: ctx.session_role,
                                recipient,
                                amount: amt,
                                window_secs,
                            },
                        },
                    );
                }

                // Consistent & unambiguous confirmation:
                // - Public `address:...` requires explicit 'public' or 'stealth' (plus exact amount for large sends >=25%).
                // - Large sends (>=25% of balance) require typing the exact amount (or 'stealth <amount>') to prevent extra-zero typos.
                let mut direct_stealth_choice = false;
                let mut allow_public_choice = false;
                if is_public_addr {
                    if large_send {
                        let lower = confirm.to_ascii_lowercase();
                        if let Some(rest) = lower.strip_prefix("public")
                            && rest.trim() == expected_amt.to_ascii_lowercase()
                        {
                            allow_public_choice = true;
                        } else if let Some(rest) = lower.strip_prefix("stealth")
                            && rest.trim() == expected_amt.to_ascii_lowercase()
                        {
                            direct_stealth_choice = true;
                        } else {
                            *error = Some(format!(
                                "Large public send (>=25% of balance): type 'public {expected_amt}' or 'stealth {expected_amt}' — press [Esc] to cancel."
                            ));
                            wipe_string(buf);
                            *cursor = None;
                            return (Some(modal), ModalEffect::None);
                        }
                    } else if confirm.eq_ignore_ascii_case("public") {
                        allow_public_choice = true;
                    } else if confirm.eq_ignore_ascii_case("stealth") {
                        direct_stealth_choice = true;
                    } else {
                        *error = Some(
                            "Public address requires typing 'public' (transparent) or 'stealth' (private) — press [Esc] to cancel."
                                .to_owned(),
                        );
                        wipe_string(buf);
                        *cursor = None;
                        return (Some(modal), ModalEffect::None);
                    }
                } else if large_send {
                    let lower = confirm.to_ascii_lowercase();
                    if confirm == expected_amt {
                        // private default route
                    } else if let Some(rest) = lower.strip_prefix("stealth")
                        && rest.trim() == expected_amt.to_ascii_lowercase()
                    {
                        direct_stealth_choice = true;
                    } else {
                        *error = Some(format!(
                            "Large send (>=25% of balance): type '{expected_amt}' (or 'stealth {expected_amt}') to confirm — press [Esc] to cancel."
                        ));
                        wipe_string(buf);
                        *cursor = None;
                        return (Some(modal), ModalEffect::None);
                    }
                } else if confirm.eq_ignore_ascii_case("stealth") {
                    direct_stealth_choice = true;
                } else if !confirm.eq_ignore_ascii_case("yes") {
                    wipe_string(memo);
                    wipe_string(buf);
                    return (
                        Some(ActiveModal::Message {
                            title: "Payment Cancelled".to_owned(),
                            tone: Tone::Neutral,
                            lines: vec![DialogLine::Text("Payment was not sent.".to_owned())],
                        }),
                        ModalEffect::None,
                    );
                }

                let direct_stealth = direct_stealth_choice || trimmed_to.starts_with("stealth:");
                let allow_public =
                    !direct_stealth && (allow_public_choice || trimmed_to.starts_with("public:"));
                let recipient = trimmed_to
                    .strip_prefix("stealth:")
                    .map(|r| r.trim().to_owned())
                    .unwrap_or_else(|| to.clone());
                let amt = amount.clone();
                let note = ZeroizingPassphrase::new(std::mem::take(memo));
                wipe_string(buf);
                let Some(pin) = ctx.session_pin else {
                    return (None, ModalEffect::None);
                };
                let (title, detail) = if direct_stealth {
                    (
                        "Broadcasting Direct Stealth Payment",
                        "Signing 1-RTT StealthUtxo -> StealthUtxo spend (IFR-10) on 16 MiB worker…",
                    )
                } else {
                    (
                        "Broadcasting Payment",
                        "Signing & submitting payment to your local node on 16 MiB worker…",
                    )
                };
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title,
                        detail,
                        spec: ModalJobSpec::SendPayment {
                            pin: pin.clone(),
                            recipient,
                            amount: amt,
                            memo: note,
                            allow_public,
                            direct_stealth,
                        },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::PqKeyRotation {
            security,
            buf,
            error,
            ..
        } => {
            if key == Key::Esc {
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 48) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if security.escape_signed_only {
                    *error = Some(
                        "Escape-only policy active — press [Esc] then [e] Escape key to rotate."
                            .to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                }
                let choice = buf.trim().to_ascii_lowercase();
                match choice.as_str() {
                    "" | "slh-dsa-256s" | "slh-dsa" | "slh" | "0x07" | "post-lattice" => {
                        wipe_string(buf);
                        return (
                            Some(ActiveModal::SecurityConfirm {
                                title: "Authorize SLH-DSA-256s Key Rotation".to_owned(),
                                summary: "Rotate account signing key to FIPS 205 SLH-DSA-256s (0x07) while preserving persistent account address.".to_owned(),
                                buf: SecretInputBuf::passphrase(),
                                error: None,
                                op: SecurityConfirmOp::RotatePqKey,
                            }),
                            ModalEffect::None,
                        );
                    }
                    "hybrid" | "ml-dsa-65" => {
                        *error = Some(
                            "Standard [k] rotates to Post-Lattice SLH-DSA-256s (0x07). Use [e] Escape key with 'rotate-hybrid' if you specifically need Hybrid ML-DSA-65."
                                .to_owned(),
                        );
                        return (Some(modal), ModalEffect::None);
                    }
                    _ => {
                        *error = Some(
                            "Enter 'slh-dsa-256s' (or leave blank for SLH-DSA-256s 0x07)."
                                .to_owned(),
                        );
                        return (Some(modal), ModalEffect::None);
                    }
                }
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::EscapeKeyRecovery {
            security,
            buf,
            error,
            ..
        } => {
            if key == Key::Esc {
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let raw = buf.trim().to_ascii_lowercase();
                let resolved = match raw.as_str() {
                    "" => {
                        if security.escape_key_registered || security.escape_signed_only {
                            Some((
                                "Authorize Escape-Key Rotation (SLH-DSA-256s)",
                                "Rotate account via hash-based FORS escape key to SLH-DSA-256s (0x07).",
                                SecurityConfirmOp::RotateWithEscapeKey {
                                    scheme: SignatureScheme::SlhDsa256s,
                                },
                            ))
                        } else {
                            Some((
                                "Authorize FORS-SHAKE256 Escape Key Registration",
                                "Register century-hardened FORS-SHAKE256-32x8 escape key on-chain.",
                                SecurityConfirmOp::RegisterEscapeKey {
                                    escape_signed_only: false,
                                },
                            ))
                        }
                    }
                    "register" | "reg" => Some((
                        "Authorize FORS-SHAKE256 Escape Key Registration",
                        "Register century-hardened FORS-SHAKE256-32x8 escape key (standard + escape rotation).",
                        SecurityConfirmOp::RegisterEscapeKey {
                            escape_signed_only: false,
                        },
                    )),
                    "register-escape-only" | "register --escape-only" | "escape-only" => Some((
                        "Authorize Escape-Only FORS-SHAKE256 Registration",
                        "IRREVERSIBLE ON-CHAIN POLICY: locks out standard [k] key rotation — ONLY your hash-based FORS escape key will be able to rotate this account.",
                        SecurityConfirmOp::RegisterEscapeKey {
                            escape_signed_only: true,
                        },
                    )),
                    "rotate-slh-dsa-256s" | "rotate" | "slh-dsa-256s" | "0x07" => Some((
                        "Authorize Escape-Key Rotation (SLH-DSA-256s)",
                        "Rotate account via hash-based FORS escape key to SLH-DSA-256s (0x07).",
                        SecurityConfirmOp::RotateWithEscapeKey {
                            scheme: SignatureScheme::SlhDsa256s,
                        },
                    )),
                    "rotate-hybrid" | "hybrid" | "ml-dsa-65" => Some((
                        "Authorize Escape-Key Rotation (Hybrid ML-DSA-65)",
                        "Rotate account via hash-based FORS escape key to Hybrid ML-DSA-65.",
                        SecurityConfirmOp::RotateWithEscapeKey {
                            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                        },
                    )),
                    _ => None,
                };
                if let Some((title, summary, op)) = resolved {
                    wipe_string(buf);
                    return (
                        Some(ActiveModal::SecurityConfirm {
                            title: title.to_owned(),
                            summary: summary.to_owned(),
                            buf: SecretInputBuf::passphrase(),
                            error: None,
                            op,
                        }),
                        ModalEffect::None,
                    );
                }
                *error = Some(
                    "Enter 'register', 'register-escape-only', 'rotate-slh-dsa-256s', or 'rotate-hybrid'."
                        .to_owned(),
                );
                return (Some(modal), ModalEffect::None);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::StatelessGuardian { buf, error, .. } => {
            if key == Key::Esc {
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 48) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let raw = buf.trim().to_ascii_lowercase();
                match raw.as_str() {
                    "" | "register" | "rotate-stateless" | "rotate" | "slh-dsa-256s" => {
                        wipe_string(buf);
                        return (
                            Some(ActiveModal::SecurityConfirm {
                                title: "Authorize Stateless SLH-DSA-256s Guardian".to_owned(),
                                summary: "Register or proactively rotate (zero 24h gap) to Stateless SLH-DSA-256s Guardian (unlimited 1,000-year signatures).".to_owned(),
                                buf: SecretInputBuf::passphrase(),
                                error: None,
                                op: SecurityConfirmOp::RegisterStatelessGuardian,
                            }),
                            ModalEffect::None,
                        );
                    }
                    _ => {
                        *error = Some(
                            "Enter 'register' or 'rotate-stateless' (default: Stateless SLH-DSA-256s)."
                                .to_owned(),
                        );
                        return (Some(modal), ModalEffect::None);
                    }
                }
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::SecurityConfirm { buf, error, op, .. } => {
            if key == Key::Esc {
                buf.clear();
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if buf.is_empty() {
                    *error = Some("Enter your wallet passphrase to confirm.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                let entered = buf.take_passphrase();
                if let Some(session_pin) = ctx.session_pin
                    && !wallet_ops::ct_eq_secret_str(entered.as_str(), session_pin.as_str())
                {
                    *error = Some("Passphrase did not match the active wallet session.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                let chosen_op = *op;
                let effect = match chosen_op {
                    SecurityConfirmOp::RotatePqKey => ModalEffect::DispatchJob {
                        title: "Rotating to SLH-DSA-256s (0x07)",
                        detail: "Generating FIPS 205 SLH-DSA-256s key & submitting rotation on 16 MiB worker…",
                        spec: ModalJobSpec::RotatePqKey { pin: entered },
                    },
                    SecurityConfirmOp::RegisterEscapeKey { escape_signed_only } => {
                        ModalEffect::DispatchJob {
                            title: "Registering FORS-SHAKE256 Escape Key",
                            detail: "Deriving FORS-SHAKE256-32x8 escape root & submitting on 16 MiB worker…",
                            spec: ModalJobSpec::RegisterEscapeKey {
                                pin: entered,
                                escape_signed_only,
                            },
                        }
                    }
                    SecurityConfirmOp::RotateWithEscapeKey { scheme } => ModalEffect::DispatchJob {
                        title: "Rotating Account via Escape Key",
                        detail: "Signing FORS escape rotation & updating binding on 16 MiB worker…",
                        spec: ModalJobSpec::RotateWithEscapeKey {
                            pin: entered,
                            scheme,
                        },
                    },
                    SecurityConfirmOp::RegisterStatelessGuardian => ModalEffect::DispatchJob {
                        title: "Updating Stateless Guardian",
                        detail: "Registering Stateless SLH-DSA-256s Guardian on 16 MiB worker…",
                        spec: ModalJobSpec::RegisterStatelessGuardian { pin: entered },
                    },
                    SecurityConfirmOp::ExportCenturyPlate => ModalEffect::DispatchJob {
                        title: "Exporting Century Metal Plate",
                        detail: "Deriving RS(44,36) language-neutral metal plate backup…",
                        spec: ModalJobSpec::ExportCenturyPlate { pin: entered },
                    },
                    SecurityConfirmOp::SetupDuressPin => {
                        return (
                            Some(ActiveModal::DuressSetPin {
                                real_pin: entered,
                                buf: SecretInputBuf::passphrase(),
                                error: None,
                            }),
                            ModalEffect::None,
                        );
                    }
                    SecurityConfirmOp::RemoveDuressPin => ModalEffect::DispatchJob {
                        title: "Removing Duress PIN",
                        detail: "Overwriting XCRENC06 decoy slot with random cover bytes…",
                        spec: ModalJobSpec::RemoveDuressPin { real_pin: entered },
                    },
                    SecurityConfirmOp::SetupSilentSos => {
                        return (
                            Some(ActiveModal::SilentSosPin {
                                real_pin: entered,
                                buf: SecretInputBuf::passphrase(),
                                error: None,
                            }),
                            ModalEffect::None,
                        );
                    }
                };
                return (None, effect);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ApproveHandlePin { buf, error, .. } => {
            if key == Key::Esc {
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let raw = buf.trim().to_owned();
                if raw.is_empty() {
                    *error =
                        Some("Enter a @handle.xcr to approve its updated TOFU pin.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                let Some(pin) = ctx.session_pin else {
                    return (None, ModalEffect::None);
                };
                wipe_string(buf);
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title: "Approving TOFU Handle Pin",
                        detail: "Fetching current handle key & updating TOFU pin on 16 MiB worker…",
                        spec: ModalJobSpec::ApproveHandlePin {
                            pin: pin.clone(),
                            handle: raw,
                        },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::PairChoose { has_unlocked } => match key {
            Key::Esc => (None, ModalEffect::None),
            Key::Char('1') => {
                let receiver = Box::new(DevicePairingReceiver::new());
                let verification_words = receiver.verification_words().to_owned();
                let request_uri = receiver.request_uri();
                (
                    Some(ActiveModal::PairReceiveBundle {
                        receiver: Some(receiver),
                        verification_words,
                        request_uri,
                        buf: SecretInputBuf::with_limits(
                            xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
                            xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
                        ),
                        error: None,
                    }),
                    ModalEffect::None,
                )
            }
            Key::Char('2') if *has_unlocked => (
                Some(ActiveModal::PairApproveRequest {
                    full_seed: false,
                    buf: String::new(),
                    error: None,
                }),
                ModalEffect::None,
            ),
            Key::Char('3') if *has_unlocked => (
                Some(ActiveModal::PairApproveRequest {
                    full_seed: true,
                    buf: String::new(),
                    error: None,
                }),
                ModalEffect::None,
            ),
            _ => (Some(modal), ModalEffect::None),
        },
        ActiveModal::PairApproveRequest {
            full_seed,
            buf,
            error,
        } => {
            if key == Key::Esc {
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 16_384) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let req = buf.trim().to_owned();
                if !req.starts_with("xcrpair2:") {
                    *error =
                        Some("Expected a V2 pairing request starting with `xcrpair2:`.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                let fs_flag = *full_seed;
                wipe_string(buf);
                return (
                    Some(ActiveModal::PairApproveWords {
                        full_seed: fs_flag,
                        request_uri: req,
                        buf: SecretInputBuf::passphrase(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::PairApproveWords {
            full_seed,
            request_uri,
            buf,
            error,
        } => {
            if key == Key::Esc {
                buf.clear();
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if buf.as_str().split_whitespace().count() != 6 {
                    *error =
                        Some("Enter all 6 verification words shown on the new device.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                let Some(pin) = ctx.session_pin else {
                    return (None, ModalEffect::None);
                };
                let words = buf.take_passphrase();
                let req = request_uri.clone();
                let fs_flag = *full_seed;
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title: "Approving V2 Device Pairing",
                        detail: "Encapsulating ML-KEM-768 bundle & deriving 6-word Mutual SAS on 16 MiB worker…",
                        spec: ModalJobSpec::PairApprove {
                            pin: pin.clone(),
                            request_uri: req,
                            six_words: words,
                            full_seed: fs_flag,
                        },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::PairApproveResult { .. } => {
            if matches!(key, Key::Enter | Key::Esc | Key::Char('q' | ' ')) {
                return (None, ModalEffect::None);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::PairReceiveBundle {
            receiver,
            buf,
            error,
            ..
        } => {
            if key == Key::Esc {
                buf.clear();
                *receiver = None;
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let trimmed = buf.as_str().trim();
                if !trimmed.starts_with("xcrpaired2:") {
                    *error = Some(
                        "Expected a V2 pairing bundle starting with `xcrpaired2:`.".to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                }
                let bundle_buf = buf.take_trimmed(xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY);
                let rx = receiver.take();
                return (
                    Some(ActiveModal::PairReceiveConfirm {
                        receiver: rx,
                        bundle_uri: bundle_buf,
                        buf: SecretInputBuf::passphrase(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::PairReceiveConfirm {
            receiver,
            bundle_uri,
            buf,
            error,
        } => {
            if key == Key::Esc {
                buf.clear();
                bundle_uri.clear();
                *receiver = None;
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if buf.as_str().split_whitespace().count() != 6 {
                    *error = Some(
                        "Enter all 6 Mutual SAS confirmation words shown on the approving device."
                            .to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                }
                let sas_buf = buf.take_trimmed(256);
                let b_buf = bundle_uri.take_trimmed(xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY);
                let rx = receiver.take();
                return (
                    Some(ActiveModal::PairReceivePin {
                        receiver: rx,
                        bundle_uri: b_buf,
                        confirm_words: sas_buf,
                        buf: SecretInputBuf::passphrase(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::PairReceivePin {
            receiver,
            bundle_uri,
            confirm_words,
            buf,
            error,
        } => {
            if key == Key::Esc {
                buf.clear();
                bundle_uri.clear();
                confirm_words.clear();
                *receiver = None;
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let trimmed = buf.as_str().trim_end_matches(&['\r', '\n'][..]);
                if let Err(msg) = wallet_ops::parse_pin(trimmed) {
                    buf.clear();
                    *error = Some(msg);
                    return (Some(modal), ModalEffect::None);
                }
                let Some(rx) = receiver.take() else {
                    return (None, ModalEffect::None);
                };
                let pin_secret = buf.take_passphrase();
                let bundle_secret = bundle_uri.take_passphrase();
                let sas_secret = confirm_words.take_passphrase();
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title: "Completing V2 Device Pairing",
                        detail: "Verifying ML-KEM-768 Mutual SAS & sealing paired wallet on 16 MiB worker…",
                        spec: ModalJobSpec::PairComplete {
                            receiver: rx,
                            bundle_uri: bundle_secret,
                            confirm_words: sas_secret,
                            pin: pin_secret,
                        },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        // ====================================================================
        // Wave 5: PQ ZK Shielded Pool (`[z]`)
        // ====================================================================
        ActiveModal::ShieldedPoolHub {
            overview,
            copied_msg,
        } => match key {
            Key::Esc | Key::Char('q') => (None, ModalEffect::None),
            Key::Char('1') => (
                Some(ActiveModal::ShieldedDeposit {
                    buf: String::new(),
                    error: None,
                }),
                ModalEffect::None,
            ),
            Key::Char('2') => (
                Some(ActiveModal::ShieldedUnshieldDest {
                    buf: String::new(),
                    error: None,
                }),
                ModalEffect::None,
            ),
            Key::Char('3') => (
                Some(ActiveModal::ShieldedSendTo {
                    buf: String::new(),
                    error: None,
                }),
                ModalEffect::None,
            ),
            Key::Char('4') => (
                Some(ActiveModal::ShieldedViewingKeys {
                    shielded_address: overview.shielded_address.clone(),
                    ivk_uri: overview.ivk_uri.clone(),
                    fvk_uri: overview.fvk_uri.clone(),
                    copied_msg: None,
                }),
                ModalEffect::None,
            ),
            Key::Char('5') => (
                Some(ActiveModal::ShieldedInnocentTo {
                    buf: String::new(),
                    error: None,
                }),
                ModalEffect::None,
            ),
            Key::Char('c' | 'C') => {
                *copied_msg = Some(
                    match xcr_console_sys::copy_to_clipboard(&overview.shielded_address) {
                        Ok(ok) => format!("Shielded address: {ok}"),
                        Err(err) => err,
                    },
                );
                (Some(modal), ModalEffect::None)
            }
            _ => (Some(modal), ModalEffect::None),
        },
        ActiveModal::ShieldedViewingKeys {
            shielded_address,
            ivk_uri,
            fvk_uri,
            copied_msg,
        } => match key {
            Key::Esc | Key::Enter | Key::Char('q') => (None, ModalEffect::None),
            Key::Char('1') => {
                *copied_msg = Some(match xcr_console_sys::copy_to_clipboard(ivk_uri) {
                    Ok(ok) => format!("IVK (xcrivk1_): {ok}"),
                    Err(err) => err,
                });
                (Some(modal), ModalEffect::None)
            }
            Key::Char('2') => {
                *copied_msg = Some(match xcr_console_sys::copy_to_clipboard(fvk_uri) {
                    Ok(ok) => format!("FVK (xcrfvk1_): {ok}"),
                    Err(err) => err,
                });
                (Some(modal), ModalEffect::None)
            }
            Key::Char('c' | 'C') => {
                *copied_msg = Some(match xcr_console_sys::copy_to_clipboard(shielded_address) {
                    Ok(ok) => format!("Shielded address: {ok}"),
                    Err(err) => err,
                });
                (Some(modal), ModalEffect::None)
            }
            _ => (Some(modal), ModalEffect::None),
        },
        ActiveModal::ShieldedDeposit { buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let amt = buf.trim().to_owned();
                if xcr_sdk::parse_decimal_xcr(&amt).is_none_or(|a| a.is_zero()) {
                    *error = Some("Enter a positive decimal XCR amount to shield.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::ShieldVaultConfirm {
                        op: ShieldVaultConfirmOp::ShieldDeposit { amount: amt },
                        available_bits: ctx.available_bits,
                        network: ctx.network.to_owned(),
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ShieldedUnshieldDest { buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 256) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let dest = buf.trim().to_owned();
                if !dest.is_empty() && xcr_sdk::parse_payable_address(&dest).is_none() {
                    *error = Some(
                        "Enter a valid public `address:...` destination, or leave blank for your own Account."
                            .to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::ShieldedUnshieldAmount {
                        dest,
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ShieldedUnshieldAmount { dest, buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let amt = buf.trim().to_owned();
                if xcr_sdk::parse_decimal_xcr(&amt).is_none_or(|a| a.is_zero()) {
                    *error = Some("Enter a positive decimal XCR amount to unshield.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                let dest_owned = dest.clone();
                return (
                    Some(ActiveModal::ShieldVaultConfirm {
                        op: ShieldVaultConfirmOp::ShieldUnshield {
                            dest: dest_owned,
                            amount: amt,
                        },
                        available_bits: ctx.available_bits,
                        network: ctx.network.to_owned(),
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ShieldedSendTo { buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 4096) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let to = buf.trim().to_owned();
                if !to.starts_with("address/shielded:") {
                    *error = Some("Recipient must start with `address/shielded:`.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::ShieldedSendAmount {
                        to,
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ShieldedSendAmount { to, buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let amt = buf.trim().to_owned();
                if xcr_sdk::parse_decimal_xcr(&amt).is_none_or(|a| a.is_zero()) {
                    *error = Some("Enter a positive decimal XCR amount.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::ShieldedSendMemo {
                        to: to.clone(),
                        amount: amt,
                        buf: String::new(),
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ShieldedSendMemo { to, amount, buf } => {
            if key == Key::Esc {
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 180) {
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let memo = buf.trim().to_owned();
                wipe_string(buf);
                return (
                    Some(ActiveModal::ShieldVaultConfirm {
                        op: ShieldVaultConfirmOp::ShieldPrivateSpend {
                            to: to.clone(),
                            amount: amount.clone(),
                            memo,
                        },
                        available_bits: ctx.available_bits,
                        network: ctx.network.to_owned(),
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ShieldedInnocentTo { buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 4096) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let to = buf.trim().to_owned();
                if !to.starts_with("address/shielded:") {
                    *error = Some("Recipient must start with `address/shielded:`.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::ShieldedInnocentAmount {
                        to,
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ShieldedInnocentAmount { to, buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let amt = buf.trim().to_owned();
                if xcr_sdk::parse_decimal_xcr(&amt).is_none_or(|a| a.is_zero()) {
                    *error = Some("Enter a positive decimal XCR amount.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::ShieldedInnocentCleanSet {
                        to: to.clone(),
                        amount: amt,
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ShieldedInnocentCleanSet {
            to,
            amount,
            buf,
            error,
        } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 65_536) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let clean_hex = buf.trim().to_owned();
                if clean_hex.is_empty() || xcr_sdk::hex_decode(&clean_hex).is_none() {
                    *error = Some("Paste valid hex-encoded CleanSet bytes.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::ShieldVaultConfirm {
                        op: ShieldVaultConfirmOp::ShieldInnocentPayment {
                            to: to.clone(),
                            amount: amount.clone(),
                            clean_set_hex: clean_hex,
                        },
                        available_bits: ctx.available_bits,
                        network: ctx.network.to_owned(),
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        // ====================================================================
        // Wave 5: On-Chain Safety Vault (`[v]`)
        // ====================================================================
        ActiveModal::SafetyVaultHub { .. } => match key {
            Key::Esc | Key::Char('q') => (None, ModalEffect::None),
            Key::Char('1') => (
                Some(ActiveModal::VaultDepositAmount {
                    buf: String::new(),
                    error: None,
                }),
                ModalEffect::None,
            ),
            Key::Char('2') => (
                Some(ActiveModal::VaultWithdrawAmount {
                    buf: String::new(),
                    error: None,
                }),
                ModalEffect::None,
            ),
            Key::Char('3') => (
                Some(ActiveModal::VaultCancelId {
                    buf: String::new(),
                    error: None,
                }),
                ModalEffect::None,
            ),
            _ => (Some(modal), ModalEffect::None),
        },
        ActiveModal::VaultDepositAmount { buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let amt = buf.trim().to_owned();
                if xcr_sdk::parse_decimal_xcr(&amt).is_none_or(|a| a.is_zero()) {
                    *error = Some("Enter a positive decimal XCR amount.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::VaultDepositHours {
                        amount: amt,
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::VaultDepositHours { amount, buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 16) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let raw = buf.trim();
                let hours = if raw.is_empty() {
                    24u64
                } else {
                    match raw.parse::<u64>() {
                        Ok(h) if (1..=8760).contains(&h) => h,
                        _ => {
                            *error = Some("Enter cooling delay in hours (1–8760, default 24).".to_owned());
                            return (Some(modal), ModalEffect::None);
                        }
                    }
                };
                return (
                    Some(ActiveModal::ShieldVaultConfirm {
                        op: ShieldVaultConfirmOp::VaultDeposit {
                            amount: amount.clone(),
                            delay_hours: hours,
                        },
                        available_bits: ctx.available_bits,
                        network: ctx.network.to_owned(),
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::VaultWithdrawAmount { buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let amt = buf.trim().to_owned();
                if xcr_sdk::parse_decimal_xcr(&amt).is_none_or(|a| a.is_zero()) {
                    *error = Some("Enter a positive decimal XCR amount.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::VaultWithdrawDest {
                        amount: amt,
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::VaultWithdrawDest { amount, buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 256) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let dest = buf.trim().to_owned();
                if !dest.is_empty() && xcr_sdk::parse_payable_address(&dest).is_none() {
                    *error = Some(
                        "Enter a valid public `address:...` destination, or leave blank for self."
                            .to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                }
                return (
                    Some(ActiveModal::ShieldVaultConfirm {
                        op: ShieldVaultConfirmOp::VaultWithdraw {
                            amount: amount.clone(),
                            dest,
                        },
                        available_bits: ctx.available_bits,
                        network: ctx.network.to_owned(),
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::VaultCancelId { buf, error } => {
            if key == Key::Esc {
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 24) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let Ok(id) = buf.trim().parse::<u64>() else {
                    *error = Some("Enter the numeric pending withdrawal ID (e.g. 1).".to_owned());
                    return (Some(modal), ModalEffect::None);
                };
                if id == 0 {
                    *error = Some("Withdrawal ID must be >= 1.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                let Some(seed) = ctx.session_seed else {
                    return (None, ModalEffect::None);
                };
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title: "Cancelling Safety Vault Withdrawal",
                        detail: "Submitting zero-fee emergency cancel on 16 MiB worker…",
                        spec: ModalJobSpec::VaultCancel {
                            seed: seed.clone(),
                            role: ctx.session_role,
                            withdrawal_id: id,
                        },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ShieldVaultConfirm {
            op,
            available_bits,
            buf,
            error,
            ..
        } => {
            if key == Key::Esc {
                wipe_string(buf);
                if let ShieldVaultConfirmOp::ShieldPrivateSpend { memo, .. } = op {
                    wipe_string(memo);
                }
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 40) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let confirm = buf.trim();
                let required_phrase: String = match op {
                    ShieldVaultConfirmOp::VaultDeposit { delay_hours, .. }
                        if *delay_hours > 48 =>
                    {
                        "LOCK".to_owned()
                    }
                    ShieldVaultConfirmOp::ShieldDeposit { amount }
                    | ShieldVaultConfirmOp::ShieldPrivateSpend { amount, .. }
                    | ShieldVaultConfirmOp::ShieldInnocentPayment { amount, .. }
                        if is_large_send(amount, *available_bits) =>
                    {
                        amount.trim().to_owned()
                    }
                    _ => "yes".to_owned(),
                };
                let matches = if required_phrase == "yes" || required_phrase == "LOCK" {
                    confirm.eq_ignore_ascii_case(&required_phrase)
                } else {
                    confirm == required_phrase
                };
                if !matches {
                    *error = Some(format!(
                        "Type '{required_phrase}' to confirm, or press [Esc] to cancel."
                    ));
                    wipe_string(buf);
                    *cursor = None;
                    return (Some(modal), ModalEffect::None);
                }
                let Some(seed) = ctx.session_seed else {
                    wipe_string(buf);
                    return (None, ModalEffect::None);
                };
                wipe_string(buf);
                let (title, detail, spec) = match op {
                    ShieldVaultConfirmOp::ShieldDeposit { amount } => (
                        "Shielding Credits into PQ ZK Pool",
                        "Generating note commitment & submitting Shield Deposit on 16 MiB worker…",
                        ModalJobSpec::ShieldDeposit {
                            seed: seed.clone(),
                            role: ctx.session_role,
                            amount: amount.clone(),
                        },
                    ),
                    ShieldVaultConfirmOp::ShieldUnshield { dest, amount } => (
                        "Unshielding from PQ ZK Pool",
                        "Proving STARK spend & withdrawing to transparent Account on 16 MiB worker…",
                        ModalJobSpec::ShieldUnshield {
                            seed: seed.clone(),
                            role: ctx.session_role,
                            dest: dest.clone(),
                            amount: amount.clone(),
                        },
                    ),
                    ShieldVaultConfirmOp::ShieldPrivateSpend { to, amount, memo } => (
                        "Sending Private Shielded Transfer",
                        "Proving PQ ZK shielded spend on 16 MiB worker…",
                        ModalJobSpec::ShieldPrivateSpend {
                            seed: seed.clone(),
                            role: ctx.session_role,
                            to: to.clone(),
                            amount: amount.clone(),
                            memo: ZeroizingPassphrase::new(std::mem::take(memo)),
                        },
                    ),
                    ShieldVaultConfirmOp::ShieldInnocentPayment {
                        to,
                        amount,
                        clean_set_hex,
                    } => (
                        "Building Proof of Innocence",
                        "Proving clean-set membership (InnocentPayment) on 16 MiB worker…",
                        ModalJobSpec::ShieldInnocentPayment {
                            seed: seed.clone(),
                            role: ctx.session_role,
                            to: to.clone(),
                            amount: amount.clone(),
                            clean_set_hex: clean_set_hex.clone(),
                        },
                    ),
                    ShieldVaultConfirmOp::VaultDeposit {
                        amount,
                        delay_hours,
                    } => (
                        "Depositing to Safety Vault",
                        "Signing on-chain Safety Vault deposit on 16 MiB worker…",
                        ModalJobSpec::VaultDeposit {
                            seed: seed.clone(),
                            role: ctx.session_role,
                            amount: amount.clone(),
                            delay_hours: *delay_hours,
                        },
                    ),
                    ShieldVaultConfirmOp::VaultWithdraw { amount, dest } => (
                        "Requesting Safety Vault Withdrawal",
                        "Queuing time-locked Safety Vault withdrawal on 16 MiB worker…",
                        ModalJobSpec::VaultWithdraw {
                            seed: seed.clone(),
                            role: ctx.session_role,
                            dest: dest.clone(),
                            amount: amount.clone(),
                        },
                    ),
                };
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title,
                        detail,
                        spec,
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        // ====================================================================
        // Wave 5: Century Metal Plate & Duress PIN / Silent SOS
        // ====================================================================
        ActiveModal::CenturyPlateView { .. } => {
            if matches!(key, Key::Enter | Key::Esc | Key::Char('q' | ' ')) {
                return (None, ModalEffect::None);
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::DuressSetupHub => match key {
            Key::Esc | Key::Char('q') => (None, ModalEffect::None),
            Key::Char('1') => (
                Some(ActiveModal::SecurityConfirm {
                    title: "Authorize Duress PIN Setup (XCRENC06)".to_owned(),
                    summary: "Enter your REAL wallet passphrase to seal a two-slot XCRENC06 decoy wallet."
                        .to_owned(),
                    buf: SecretInputBuf::passphrase(),
                    error: None,
                    op: SecurityConfirmOp::SetupDuressPin,
                }),
                ModalEffect::None,
            ),
            Key::Char('2') => (
                Some(ActiveModal::SecurityConfirm {
                    title: "Authorize Duress PIN Removal".to_owned(),
                    summary: "Enter your REAL wallet passphrase to clear the decoy slot back to cover bytes."
                        .to_owned(),
                    buf: SecretInputBuf::passphrase(),
                    error: None,
                    op: SecurityConfirmOp::RemoveDuressPin,
                }),
                ModalEffect::None,
            ),
            Key::Char('3') => (
                Some(ActiveModal::SecurityConfirm {
                    title: "Authorize Silent SOS Guardian Enrolment".to_owned(),
                    summary: "Enter your REAL wallet passphrase to enrol a Silent SOS guardian for your decoy vault."
                        .to_owned(),
                    buf: SecretInputBuf::passphrase(),
                    error: None,
                    op: SecurityConfirmOp::SetupSilentSos,
                }),
                ModalEffect::None,
            ),
            _ => (Some(modal), ModalEffect::None),
        },
        ActiveModal::DuressSetPin {
            real_pin,
            buf,
            error,
        } => {
            if key == Key::Esc {
                buf.clear();
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let trimmed = buf.as_str().trim_end_matches(&['\r', '\n'][..]);
                if let Err(msg) = wallet_ops::parse_pin(trimmed) {
                    buf.clear();
                    *error = Some(msg);
                    return (Some(modal), ModalEffect::None);
                }
                if wallet_ops::ct_eq_secret_str(trimmed, real_pin.as_str()) {
                    buf.clear();
                    *error = Some(
                        "Duress PIN must differ from your real wallet passphrase.".to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                }
                let duress_pin = buf.take_passphrase();
                return (
                    Some(ActiveModal::DuressConfirmPin {
                        real_pin: real_pin.clone(),
                        first_duress_pin: duress_pin,
                        buf: SecretInputBuf::passphrase(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::DuressConfirmPin {
            real_pin,
            first_duress_pin,
            buf,
            error,
        } => {
            if key == Key::Esc {
                buf.clear();
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let confirm = buf.as_str().trim_end_matches(&['\r', '\n'][..]);
                if !wallet_ops::ct_eq_secret_str(confirm, first_duress_pin.as_str()) {
                    buf.clear();
                    return (
                        Some(ActiveModal::DuressSetPin {
                            real_pin: real_pin.clone(),
                            buf: SecretInputBuf::passphrase(),
                            error: Some("Duress PINs did not match — please enter it again.".to_owned()),
                        }),
                        ModalEffect::None,
                    );
                }
                let duress_pin = first_duress_pin.clone();
                buf.clear();
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title: "Configuring Duress PIN (XCRENC06)",
                        detail: "Sealing two-slot decoy wallet on 16 MiB worker…",
                        spec: ModalJobSpec::SetDuressPin {
                            real_pin: real_pin.clone(),
                            duress_pin,
                        },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::ConfirmPayThisWallet {
            pin, buf, error, ..
        } => {
            if key == Key::Esc {
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 16) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if !buf.trim().eq_ignore_ascii_case("yes") {
                    *error = Some(
                        "Type 'yes' to update the miner reward destination, or press [Esc] to keep it unchanged."
                            .to_owned(),
                    );
                    wipe_string(buf);
                    *cursor = None;
                    return (Some(modal), ModalEffect::None);
                }
                let pin_owned = pin.clone();
                wipe_string(buf);
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title: "Miner Rewards Target",
                        detail: "Saving reward public key for your local miner/node…",
                        spec: ModalJobSpec::PayThisWallet { pin: pin_owned },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::SilentSosPin {
            real_pin,
            buf,
            error,
        } => {
            if key == Key::Esc {
                buf.clear();
                return (None, ModalEffect::None);
            }
            if buf.edit(key) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if buf.is_empty() {
                    *error = Some("Enter your configured Duress PIN.".to_owned());
                    return (Some(modal), ModalEffect::None);
                }
                let duress_pin = buf.take_passphrase();
                return (
                    Some(ActiveModal::SilentSosGuardianUri {
                        real_pin: real_pin.clone(),
                        duress_pin,
                        buf: String::new(),
                        error: None,
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::SilentSosGuardianUri {
            real_pin,
            duress_pin,
            buf,
            error,
        } => {
            if key == Key::Esc {
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 4096) {
                *error = None;
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let uri = buf.trim().to_owned();
                if !uri.starts_with("address/private:") {
                    *error = Some(
                        "Guardian address must start with `address/private:` stealth URI."
                            .to_owned(),
                    );
                    return (Some(modal), ModalEffect::None);
                }
                wipe_string(buf);
                return (
                    Some(ActiveModal::SilentSosLabel {
                        real_pin: real_pin.clone(),
                        duress_pin: duress_pin.clone(),
                        guardian_uri: uri,
                        buf: String::new(),
                    }),
                    ModalEffect::None,
                );
            }
            (Some(modal), ModalEffect::None)
        }
        ActiveModal::SilentSosLabel {
            real_pin,
            duress_pin,
            guardian_uri,
            buf,
        } => {
            if key == Key::Esc {
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer_at(buf, cursor, key, 64) {
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let label = buf.trim().to_owned();
                wipe_string(buf);
                return (
                    None,
                    ModalEffect::DispatchJob {
                        title: "Enrolling Silent SOS Guardian",
                        detail: "Pre-signing decoy vault cancellation tickets on 16 MiB worker…",
                        spec: ModalJobSpec::EnrolSilentSos {
                            real_pin: real_pin.clone(),
                            duress_pin: duress_pin.clone(),
                            guardian_uri: guardian_uri.clone(),
                            label,
                        },
                    },
                );
            }
            (Some(modal), ModalEffect::None)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use xcr_console_ui::{GuardianDisplayStatus, WalletSecurityStatus};

    fn default_ctx<'a>() -> ModalContext<'a> {
        ModalContext {
            has_active_wallet: false,
            is_watch_only: false,
            existing_profiles: &[],
            active_profile: "default",
            active_handle: None,
            network: "testnet",
            session_pin: None,
            session_seed: None,
            session_role: SlotRole::Alone,
            available_bits: None,
            own_addresses: &[],
            known_contacts: &[],
        }
    }

    fn step(modal: ActiveModal, key: Key, ctx: &ModalContext<'_>) -> ModalTransition {
        let mut cursor = None;
        ModalMachine::step(modal, key, ctx, &mut cursor)
    }

    fn type_str(mut modal: ActiveModal, text: &str, ctx: &ModalContext<'_>) -> ActiveModal {
        for ch in text.chars() {
            let tr = step(modal, Key::Char(ch), ctx);
            assert!(matches!(tr.effect, ModalEffect::None));
            modal = tr.next_modal.expect("modal remains open while typing");
        }
        modal
    }

    #[test]
    fn unlock_wizard_validates_passphrase_and_dispatches_job_with_sensitive_wipe() {
        let ctx = default_ctx();
        let modal = ActiveModal::Unlock {
            buf: SecretInputBuf::passphrase(),
            error: None,
            after: PendingWalletAction::Receive,
        };

        // Short invalid passphrase stays in Unlock with validation error (not left_sensitive):
        let modal = type_str(modal, "abc", &ctx);
        let bad = step(modal, Key::Enter, &ctx);
        assert!(!bad.left_sensitive);
        assert!(matches!(bad.effect, ModalEffect::None));
        let retry = bad.next_modal.expect("retry Unlock modal");
        assert!(matches!(retry, ActiveModal::Unlock { error: Some(_), .. }));

        // Valid passphrase emits DispatchJob::Unlock and marks left_sensitive = true:
        let retry = type_str(retry, "strong-passphrase-99", &ctx);
        let ok = step(retry, Key::Enter, &ctx);
        assert!(ok.next_modal.is_none());
        assert!(ok.left_sensitive);
        match ok.effect {
            ModalEffect::DispatchJob {
                spec: ModalJobSpec::Unlock { pin, after },
                ..
            } => {
                assert_eq!(pin.as_str(), "strong-passphrase-99");
                assert_eq!(after, PendingWalletAction::Receive);
            }
            _ => panic!("expected DispatchJob::Unlock"),
        }

        // Watch-only profile bypasses passphrase check cleanly:
        let watch_ctx = ModalContext {
            is_watch_only: true,
            ..default_ctx()
        };
        let watch_tr = step(
            ActiveModal::Unlock {
                buf: SecretInputBuf::passphrase(),
                error: None,
                after: PendingWalletAction::History,
            },
            Key::Enter,
            &watch_ctx,
        );
        assert!(watch_tr.left_sensitive);
        assert!(matches!(
            watch_tr.effect,
            ModalEffect::OpenWatchOnlyProfile {
                after: PendingWalletAction::History
            }
        ));
    }

    #[test]
    fn create_wallet_wizard_handles_handle_replace_mismatch_and_dispatch() {
        let existing = vec!["default".to_owned(), "alice".to_owned()];
        let ctx = ModalContext {
            has_active_wallet: true,
            existing_profiles: &existing,
            ..default_ctx()
        };

        // Existing handle `@alice.xcr` routes through ConfirmReplace:
        let m = type_str(
            ActiveModal::ChooseHandle {
                buf: String::new(),
                error: None,
            },
            "@alice.xcr",
            &ctx,
        );
        let tr = step(m, Key::Enter, &ctx);
        let m = tr.next_modal.expect("ConfirmReplace");
        assert!(matches!(
            m,
            ActiveModal::ConfirmReplace {
                desired_handle: Some(ref h),
                ..
            } if h == "alice"
        ));

        // Casual "yes" is rejected on ConfirmReplace — must explicitly type "REPLACE":
        let m = type_str(m, "yes", &ctx);
        let rejected = step(m, Key::Enter, &ctx);
        assert!(matches!(rejected.effect, ModalEffect::None));
        let m = rejected.next_modal.expect("ConfirmReplace stays open on 'yes'");
        assert!(matches!(m, ActiveModal::ConfirmReplace { error: Some(_), .. }));

        // Typing "REPLACE" transitions to NewPinFirst(replace = true):
        let m = type_str(m, "REPLACE", &ctx);
        let tr = step(m, Key::Enter, &ctx);
        assert!(tr.left_sensitive);
        let m = tr.next_modal.expect("NewPinFirst");

        // Enter first passphrase -> NewPinConfirm:
        let m = type_str(m, "vault-secret-2027", &ctx);
        let tr = step(m, Key::Enter, &ctx);
        let m = tr.next_modal.expect("NewPinConfirm");

        // Mismatch returns to NewPinFirst with error:
        let m = type_str(m, "wrong-confirmation", &ctx);
        let tr = step(m, Key::Enter, &ctx);
        let m = tr.next_modal.expect("NewPinFirst after mismatch");
        assert!(matches!(
            m,
            ActiveModal::NewPinFirst {
                error: Some(_),
                replace: true,
                ..
            }
        ));

        // Matching passphrases dispatch CreateWallet(replace = true, desired_handle = Some("alice")):
        let m = type_str(m, "vault-secret-2027", &ctx);
        let m = step(m, Key::Enter, &ctx).next_modal.unwrap();
        let m = type_str(m, "vault-secret-2027", &ctx);
        let done = step(m, Key::Enter, &ctx);
        assert!(done.left_sensitive);
        match done.effect {
            ModalEffect::DispatchJob {
                spec:
                    ModalJobSpec::CreateWallet {
                        desired_handle,
                        pin,
                        replace,
                    },
                ..
            } => {
                assert_eq!(desired_handle.as_deref(), Some("alice"));
                assert_eq!(pin.as_str(), "vault-secret-2027");
                assert!(replace);
            }
            _ => panic!("expected DispatchJob::CreateWallet"),
        }
    }

    #[test]
    fn send_wizard_routes_private_public_stealth_cancellable_and_lookalike_safely() {
        let pin = ZeroizingPassphrase::new("send-pass-1".to_owned());
        let seed = ZeroizingSeed::new(xcr_sdk::new_master_seed());
        let own = vec!["address:11112222333344445555666677778888".to_owned()];
        let contacts = vec![
            "@alice.xcr".to_owned(),
            "address:abcd111111111111111111111111ef90".to_owned(),
        ];
        let ctx = ModalContext {
            session_pin: Some(&pin),
            session_seed: Some(&seed),
            available_bits: Some(50 * 1_000_000_000_000),
            own_addresses: &own,
            known_contacts: &contacts,
            ..default_ctx()
        };

        // Step 1 -> Step 2 -> Step 3 (memo) -> Step 4 (cancel window blank) -> Confirm:
        let m = type_str(
            ActiveModal::SendRecipient {
                buf: String::new(),
                error: None,
            },
            "stealth:@bob.xcr",
            &ctx,
        );
        let m = step(m, Key::Enter, &ctx).next_modal.unwrap();
        let m = type_str(m, "12.50", &ctx);
        let m = step(m, Key::Enter, &ctx).next_modal.unwrap();
        let m = type_str(m, "lunch", &ctx);
        let cancel_step = step(m, Key::Enter, &ctx).next_modal.unwrap();
        assert!(matches!(cancel_step, ActiveModal::SendCancelWindow { .. }));
        let confirm = step(cancel_step, Key::Enter, &ctx).next_modal.unwrap();

        // 12.50 out of 50 XCR is 25% (large send guardrail): requires "stealth 12.50":
        let confirm = type_str(confirm, "stealth 12.50", &ctx);
        let sent = step(confirm, Key::Enter, &ctx);
        assert!(sent.left_sensitive);
        match sent.effect {
            ModalEffect::DispatchJob {
                spec:
                    ModalJobSpec::SendPayment {
                        recipient,
                        amount,
                        memo,
                        allow_public,
                        direct_stealth,
                        ..
                    },
                ..
            } => {
                assert_eq!(recipient, "@bob.xcr");
                assert_eq!(amount, "12.50");
                assert_eq!(memo.as_str(), "lunch");
                assert!(!allow_public);
                assert!(direct_stealth);
            }
            _ => panic!("expected DispatchJob::SendPayment"),
        }

        // Public address rejects "yes" cleanly with an inline error (no prompt/handler contradiction!):
        let pub_yes = type_str(
            ActiveModal::SendConfirm {
                to: "address:abcd000000000000000000000000ef90".to_owned(),
                amount: "1.0".to_owned(),
                memo: String::new(),
                cancel_window_secs: None,
                available_bits: Some(50 * 1_000_000_000_000),
                network: "testnet".to_owned(),
                self_send_warning: false,
                lookalike_warning: detect_lookalike_address(
                    "address:abcd000000000000000000000000ef90",
                    &contacts,
                ),
                buf: String::new(),
                error: None,
            },
            "yes",
            &ctx,
        );
        let rejected = step(pub_yes, Key::Enter, &ctx);
        assert!(matches!(rejected.effect, ModalEffect::None));
        assert!(matches!(
            rejected.next_modal,
            Some(ActiveModal::SendConfirm {
                error: Some(ref e),
                lookalike_warning: Some(_),
                ..
            }) if e.contains("'public'") && e.contains("'stealth'")
        ));

        // Cancellable send window ("1h") dispatches SendCancellablePayment:
        let c_step = type_str(
            ActiveModal::SendCancelWindow {
                to: "@bob.xcr".to_owned(),
                amount: "5.00".to_owned(),
                memo: String::new(),
                buf: String::new(),
                error: None,
            },
            "1h",
            &ctx,
        );
        let c_confirm = step(c_step, Key::Enter, &ctx).next_modal.unwrap();
        let c_confirm = type_str(c_confirm, "yes", &ctx);
        let c_sent = step(c_confirm, Key::Enter, &ctx);
        assert!(matches!(
            c_sent.effect,
            ModalEffect::DispatchJob {
                spec: ModalJobSpec::SendCancellablePayment {
                    window_secs: 3600,
                    ..
                },
                ..
            }
        ));

        // Look-alike & self-send detectors catch poisoning & typosquats:
        assert!(is_self_send(
            "address:11112222333344445555666677778888",
            &own
        ));
        assert!(detect_lookalike_address("@a1ice.xcr", &contacts).is_some());
        assert!(
            detect_lookalike_address("address:abcd999999999999999999999999ef90", &contacts)
                .is_some()
        );
    }

    #[test]
    fn backup_two_word_spot_check_and_text_cursor_editing_work() {
        let ctx = default_ctx();
        let words: String = (1..=24)
            .map(|i| format!("w{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let created = wallet_ops::NewWallet {
            words: words.clone(),
            card: words,
            address: "address:deadbeef12345678".to_owned(),
            stealth: None,
            short_code: None,
            handle: None,
            note: String::new(),
        };
        let bw = type_str(
            ActiveModal::BackupWords {
                created,
                buf: String::new(),
                reminded: false,
            },
            "yes",
            &ctx,
        );
        let spot = step(bw, Key::Enter, &ctx)
            .next_modal
            .expect("BackupSpotCheck");
        let (i1, i2) = match &spot {
            ActiveModal::BackupSpotCheck { idx1, idx2, .. } => (*idx1, *idx2),
            _ => panic!("expected BackupSpotCheck"),
        };
        assert_ne!(i1, i2);
        assert!((1..=24).contains(&i1) && (1..=24).contains(&i2));

        // Wrong words stay on BackupSpotCheck with error:
        let bad = type_str(spot, "wrong words", &ctx);
        let retry = step(bad, Key::Enter, &ctx).next_modal.unwrap();
        assert!(matches!(
            retry,
            ActiveModal::BackupSpotCheck { error: Some(_), .. }
        ));

        // Exact 2 words pass the spot check:
        let ok = type_str(retry, &format!("w{i1} w{i2}"), &ctx);
        let passed = step(ok, Key::Enter, &ctx);
        assert!(matches!(
            passed.next_modal,
            Some(ActiveModal::Message {
                tone: Tone::Success,
                ..
            })
        ));

        // Full cursor editing on non-secret text buffer:
        let mut s = "hello world".to_owned();
        let mut cur = None;
        assert!(edit_text_buffer_at(&mut s, &mut cur, Key::CtrlW, 64));
        assert_eq!(s, "hello ");
        assert!(edit_text_buffer_at(&mut s, &mut cur, Key::Home, 64));
        assert!(edit_text_buffer_at(&mut s, &mut cur, Key::Delete, 64));
        assert!(edit_text_buffer_at(&mut s, &mut cur, Key::Char('H'), 64));
        assert_eq!(s, "Hello ");
    }

    #[test]
    fn pq_rotation_enforces_escape_only_guard_and_security_confirm_checks_session_pin() {
        let pin = ZeroizingPassphrase::new("active-session-pw".to_owned());
        let ctx = ModalContext {
            session_pin: Some(&pin),
            ..default_ctx()
        };

        // escape_signed_only blocks standard [k] rotation:
        let blocked = step(
            ActiveModal::PqKeyRotation {
                account_address: "address:1234".to_owned(),
                security: WalletSecurityStatus {
                    escape_signed_only: true,
                    ..WalletSecurityStatus::default()
                },
                buf: String::new(),
                error: None,
            },
            Key::Enter,
            &ctx,
        );
        assert!(matches!(
            blocked.next_modal,
            Some(ActiveModal::PqKeyRotation {
                error: Some(ref e),
                ..
            }) if e.contains("Escape-only")
        ));

        // Standard [k] transitions to SecurityConfirm, rejects wrong session pin, accepts exact pin:
        let tr = step(
            ActiveModal::PqKeyRotation {
                account_address: "address:1234".to_owned(),
                security: WalletSecurityStatus::default(),
                buf: String::new(),
                error: None,
            },
            Key::Enter,
            &ctx,
        );
        assert!(tr.left_sensitive);
        let confirm = tr.next_modal.expect("SecurityConfirm");

        let confirm = type_str(confirm, "wrong-passphrase", &ctx);
        let wrong = step(confirm, Key::Enter, &ctx);
        let confirm = wrong.next_modal.expect("SecurityConfirm error");
        assert!(matches!(
            confirm,
            ActiveModal::SecurityConfirm {
                error: Some(ref e),
                ..
            } if e.contains("did not match")
        ));

        let confirm = type_str(confirm, "active-session-pw", &ctx);
        let ok = step(confirm, Key::Enter, &ctx);
        assert!(ok.left_sensitive);
        assert!(matches!(
            ok.effect,
            ModalEffect::DispatchJob {
                spec: ModalJobSpec::RotatePqKey { .. },
                ..
            }
        ));

        // Stateless guardian default -> SecurityConfirm -> RegisterStatelessGuardian:
        let g = step(
            ActiveModal::StatelessGuardian {
                account_address: "address:1234".to_owned(),
                guardian: GuardianDisplayStatus::None,
                buf: String::new(),
                error: None,
            },
            Key::Enter,
            &ctx,
        )
        .next_modal
        .unwrap();
        let g = type_str(g, "active-session-pw", &ctx);
        let g_ok = step(g, Key::Enter, &ctx);
        assert!(matches!(
            g_ok.effect,
            ModalEffect::DispatchJob {
                spec: ModalJobSpec::RegisterStatelessGuardian { .. },
                ..
            }
        ));
    }

    #[test]
    fn select_network_and_profiles_emit_exact_effects_without_io() {
        let ctx = default_ctx();
        let net_tr = step(
            ActiveModal::SelectNetwork {
                current: "testnet".to_owned(),
                was_running: true,
                auto_cutover_armed: true,
                testnet_pinned: false,
            },
            Key::Char('4'),
            &ctx,
        );
        assert!(net_tr.next_modal.is_none());
        assert!(matches!(
            net_tr.effect,
            ModalEffect::SwitchNetwork {
                choice: NetworkChoice::Auto,
                was_running: true
            }
        ));

        // Profiles numeric selection switches profile; unknown valid handle starts NewPinFirst:
        let prof = type_str(
            ActiveModal::Profiles {
                profiles: vec!["default".to_owned(), "cold".to_owned()],
                active: "default".to_owned(),
                buf: String::new(),
                error: None,
            },
            "2",
            &ctx,
        );
        let sw = step(prof, Key::Enter, &ctx);
        assert!(matches!(
            sw.effect,
            ModalEffect::SwitchProfile { ref target } if target == "cold"
        ));

        let prof_new = type_str(
            ActiveModal::Profiles {
                profiles: vec!["default".to_owned()],
                active: "default".to_owned(),
                buf: String::new(),
                error: None,
            },
            "@newname.xcr",
            &ctx,
        );
        let create = step(prof_new, Key::Enter, &ctx);
        assert!(matches!(create.effect, ModalEffect::None));
        assert!(matches!(
            create.next_modal,
            Some(ActiveModal::NewPinFirst {
                desired_handle: Some(ref h),
                ..
            }) if h == "newname"
        ));
    }

    #[test]
    fn usability_guardrails_shield_vault_large_send_duress_and_pay_this_wallet() {
        let pin = ZeroizingPassphrase::new("real-passphrase-1".to_owned());
        let seed = ZeroizingSeed::new([7u8; 32]);
        let ctx = ModalContext {
            session_pin: Some(&pin),
            session_seed: Some(&seed),
            available_bits: Some(100 * 1_000_000_000_000), // 100 XCR
            network: "mainnet",
            ..default_ctx()
        };

        // 1. Human-readable Vault lock duration helper:
        assert_eq!(format_lock_duration_hours(1), "1 hour");
        assert_eq!(format_lock_duration_hours(24), "24 hours (1 day)");
        assert_eq!(format_lock_duration_hours(36), "36 hours (1 day 12 hours)");
        assert_eq!(format_lock_duration_hours(240), "240 hours (10 days)");
        assert_eq!(format_lock_duration_hours(8760), "8760 hours (365 days)");

        // 2. Safety Vault long lock (>48h) routes to ShieldVaultConfirm and requires "LOCK":
        let v = type_str(
            ActiveModal::VaultDepositHours {
                amount: "25".to_owned(),
                buf: String::new(),
                error: None,
            },
            "240",
            &ctx,
        );
        let tr = step(v, Key::Enter, &ctx);
        assert!(matches!(tr.effect, ModalEffect::None));
        let confirm = tr.next_modal.expect("ShieldVaultConfirm for VaultDeposit");
        // Casual "yes" is rejected for >48h lock:
        let confirm = type_str(confirm, "yes", &ctx);
        let bad = step(confirm, Key::Enter, &ctx);
        assert!(matches!(bad.effect, ModalEffect::None));
        let confirm = bad.next_modal.expect("remains on ShieldVaultConfirm");
        assert!(matches!(
            confirm,
            ActiveModal::ShieldVaultConfirm { error: Some(_), .. }
        ));
        // Explicit "LOCK" dispatches VaultDeposit:
        let confirm = type_str(confirm, "LOCK", &ctx);
        let ok = step(confirm, Key::Enter, &ctx);
        assert!(matches!(
            ok.effect,
            ModalEffect::DispatchJob {
                spec: ModalJobSpec::VaultDeposit {
                    delay_hours: 240,
                    ..
                },
                ..
            }
        ));

        // 3. Shielded Private Spend memo routes to ShieldVaultConfirm instead of immediate broadcast:
        let sm = step(
            ActiveModal::ShieldedSendMemo {
                to: "address/shielded:test".to_owned(),
                amount: "5".to_owned(),
                buf: String::new(),
            },
            Key::Enter,
            &ctx,
        );
        assert!(matches!(sm.effect, ModalEffect::None));
        let sm_confirm = sm.next_modal.expect("ShieldVaultConfirm for ShieldPrivateSpend");
        let sm_confirm = type_str(sm_confirm, "yes", &ctx);
        let sm_ok = step(sm_confirm, Key::Enter, &ctx);
        assert!(matches!(
            sm_ok.effect,
            ModalEffect::DispatchJob {
                spec: ModalJobSpec::ShieldPrivateSpend { .. },
                ..
            }
        ));

        // 4. Large send (>=25% of 100 XCR) rejects "yes" and requires typing exact amount "50":
        let large = ActiveModal::SendConfirm {
            to: "@bob.xcr".to_owned(),
            amount: "50".to_owned(),
            memo: String::new(),
            cancel_window_secs: None,
            available_bits: ctx.available_bits,
            network: "mainnet".to_owned(),
            self_send_warning: false,
            lookalike_warning: None,
            buf: String::new(),
            error: None,
        };
        let large = type_str(large, "yes", &ctx);
        let rejected = step(large, Key::Enter, &ctx);
        assert!(matches!(rejected.effect, ModalEffect::None));
        let large = rejected.next_modal.expect("large send stays open on 'yes'");
        assert!(matches!(
            large,
            ActiveModal::SendConfirm { error: Some(_), .. }
        ));
        let large = type_str(large, "50", &ctx);
        let sent = step(large, Key::Enter, &ctx);
        assert!(matches!(
            sent.effect,
            ModalEffect::DispatchJob {
                spec: ModalJobSpec::SendPayment { .. },
                ..
            }
        ));

        // 5. Duress PIN requires 2-step confirmation (mismatch returns to DuressSetPin):
        let dp = type_str(
            ActiveModal::DuressSetPin {
                real_pin: pin.clone(),
                buf: SecretInputBuf::passphrase(),
                error: None,
            },
            "decoy-secret-99",
            &ctx,
        );
        let tr = step(dp, Key::Enter, &ctx);
        assert!(matches!(tr.effect, ModalEffect::None));
        let dp2 = tr.next_modal.expect("DuressConfirmPin");
        let dp2 = type_str(dp2, "decoy-typo-99", &ctx);
        let mismatch = step(dp2, Key::Enter, &ctx);
        assert!(matches!(mismatch.effect, ModalEffect::None));
        let retry = mismatch.next_modal.expect("back to DuressSetPin");
        assert!(matches!(
            retry,
            ActiveModal::DuressSetPin { error: Some(_), .. }
        ));
        let retry = type_str(retry, "decoy-secret-99", &ctx);
        let dp2 = step(retry, Key::Enter, &ctx).next_modal.expect("DuressConfirmPin");
        let dp2 = type_str(dp2, "decoy-secret-99", &ctx);
        let dp_ok = step(dp2, Key::Enter, &ctx);
        assert!(matches!(
            dp_ok.effect,
            ModalEffect::DispatchJob {
                spec: ModalJobSpec::SetDuressPin { .. },
                ..
            }
        ));

        // 6. ConfirmPayThisWallet requires "yes" before dispatching PayThisWallet:
        let pay = ActiveModal::ConfirmPayThisWallet {
            current_target: Some("profile 'treasury' (address:abcd)".to_owned()),
            new_profile: "default".to_owned(),
            new_address: "address:1234".to_owned(),
            pin: pin.clone(),
            buf: String::new(),
            error: None,
        };
        let pay = type_str(pay, "no", &ctx);
        let pay_bad = step(pay, Key::Enter, &ctx);
        assert!(matches!(pay_bad.effect, ModalEffect::None));
        let pay = pay_bad.next_modal.expect("ConfirmPayThisWallet stays open");
        let pay = type_str(pay, "yes", &ctx);
        let pay_ok = step(pay, Key::Enter, &ctx);
        assert!(matches!(
            pay_ok.effect,
            ModalEffect::DispatchJob {
                spec: ModalJobSpec::PayThisWallet { .. },
                ..
            }
        ));
    }
}
