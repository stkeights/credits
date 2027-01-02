// SPDX-License-Identifier: AGPL-3.0-only
//! Modal view projection and non-blocking modal keystroke state machine (`[S5-H2]`, `[S5-E5]`,
//! `[S5-C4]`). All heavy Argon2id, post-quantum signing, and RPC operations dispatch asynchronously
//! to the dedicated 16 MiB background action worker.

use xcr_console_node::{Layout, LiveSnapshot, MAINNET_GENESIS_ISO8601};
use xcr_console_render::Tone;
use xcr_console_sys::Key;
use xcr_console_ui::{
    DialogLine, Identity, ModalSpec, WalletSecurityStatus, build_approve_handle_pin_modal,
    build_escape_key_recovery_modal, build_pair_approve_result_modal,
    build_pair_device_choose_modal, build_pq_key_rotation_modal, build_stateless_guardian_modal,
};
use xcr_console_wallet as wallet_ops;
use xcr_sdk::ZeroizingPassphrase;

use crate::actions::{
    enqueue_working_job, execute_wallet_action, receive_lines, trigger_action_code,
};
use crate::modal_machine::{
    ModalContext, ModalEffect, ModalJobSpec, ModalMachine, NetworkChoice,
    filtered_palette_commands, format_lock_duration_hours, format_pct_tenths, is_large_send,
    is_mainnet_network, palette_selected_line_index, send_balance_pct_tenths,
};
use crate::state::{
    ActiveModal, AppState, PendingWalletAction, SecretInputBuf, SecurityConfirmOp,
    ShieldVaultConfirmOp, TrackedWallet, derive_identity_from_seed, open_identity_label,
    sanitize_untrusted_multiline, sanitize_untrusted_text, wipe_string,
};
use crate::worker::{
    ActionJobKind, ActionTx, TelemetrySender, WorkerCmd, map_signature_scheme,
    refresh_local_wallet_security,
};

pub(crate) struct OwnedInput {
    pub(crate) label: String,
    pub(crate) value: String,
    pub(crate) secret: bool,
    pub(crate) placeholder: String,
    pub(crate) cursor: Option<usize>,
}

impl Drop for OwnedInput {
    fn drop(&mut self) {
        wipe_string(&mut self.value);
    }
}

pub(crate) struct OwnedModal {
    pub(crate) title: String,
    pub(crate) tone: Tone,
    pub(crate) lines: Vec<DialogLine>,
    pub(crate) input: Option<OwnedInput>,
    pub(crate) footer_hint: String,
}

impl Drop for OwnedModal {
    fn drop(&mut self) {
        for line in &mut self.lines {
            match line {
                DialogLine::Blank => {}
                DialogLine::Text(s)
                | DialogLine::Muted(s)
                | DialogLine::Chip(_, s)
                | DialogLine::Address(s)
                | DialogLine::Code(s) => wipe_string(s),
                DialogLine::KeyVal(k, v) => {
                    wipe_string(k);
                    wipe_string(v);
                }
                _ => {}
            }
        }
    }
}

impl From<ModalSpec> for OwnedModal {
    fn from(spec: ModalSpec) -> Self {
        let input = spec.input_label.map(|label| OwnedInput {
            label,
            value: spec.input_value,
            secret: spec.input_secret,
            placeholder: spec.input_placeholder,
            cursor: None,
        });
        Self {
            title: spec.title,
            tone: spec.tone,
            lines: spec.lines,
            input,
            footer_hint: spec.footer_hint,
        }
    }
}

/// Returns a non-secret placeholder string with the same character count as a secret input buffer
/// (bounded by [`xcr_console_sys::MAX_TUI_COLS`] so pasting a 182–256 KiB `SLH-DSA-256s`
/// `xcrpaired2:` bundle does not allocate/zeroize hundreds of KiB at 40 FPS while modal inputs can
/// display at most `MAX_TUI_COLS` bullets) without ever cloning raw secrets onto the heap.
fn masked_length_proxy_count(char_count: usize) -> String {
    "*".repeat(char_count.min(usize::from(xcr_console_sys::MAX_TUI_COLS)))
}

fn secret_input(label: &str, buf: &SecretInputBuf, placeholder: &str, reveal: bool) -> OwnedInput {
    if reveal {
        OwnedInput {
            label: label.to_owned(),
            value: buf.as_str().to_owned(),
            secret: false,
            placeholder: placeholder.to_owned(),
            cursor: Some(buf.cursor_char()),
        }
    } else {
        OwnedInput {
            label: label.to_owned(),
            value: masked_length_proxy_count(buf.char_count()),
            secret: true,
            placeholder: placeholder.to_owned(),
            cursor: Some(
                buf.cursor_char()
                    .min(usize::from(xcr_console_sys::MAX_TUI_COLS)),
            ),
        }
    }
}

fn text_input(label: &str, buf: &str, placeholder: &str, cursor: Option<usize>) -> OwnedInput {
    OwnedInput {
        label: label.to_owned(),
        value: buf.to_owned(),
        secret: false,
        placeholder: placeholder.to_owned(),
        cursor,
    }
}

/// Builds the sanitized post-broadcast payment result modal (`H6`), stripping any ANSI/C1 escapes,
/// BiDi overrides, or control characters from untrusted node receipts and error messages.
pub(crate) fn payment_result_modal(res: Result<String, String>) -> ActiveModal {
    match res {
        Ok(receipt) => {
            let clean_receipt = sanitize_untrusted_text(&receipt);
            let tone = if clean_receipt.starts_with("Sent ") {
                Tone::Success
            } else {
                Tone::Warning
            };
            ActiveModal::Message {
                title: "Payment Result".to_owned(),
                tone,
                lines: vec![DialogLine::Chip(tone, clean_receipt)],
            }
        }
        Err(err) => ActiveModal::Message {
            title: "Payment Failed".to_owned(),
            tone: Tone::Danger,
            lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
        },
    }
}

pub(crate) fn build_modal_view(
    modal: &ActiveModal,
    reveal_secret: bool,
    text_cursor: Option<usize>,
) -> OwnedModal {
    let reveal_hint = if reveal_secret {
        "[Ctrl+R] Hide"
    } else {
        "[Ctrl+R] Reveal"
    };
    match modal {
        ActiveModal::Message { title, tone, lines } => OwnedModal {
            title: sanitize_untrusted_text(title),
            tone: *tone,
            lines: lines.clone(),
            input: None,
            footer_hint: "[↑/↓ PgUp/PgDn] Scroll  ·  [Enter / Esc] Close".to_owned(),
        },
        ActiveModal::ConfirmQuit { in_flight } => OwnedModal {
            title: "Quit Credits Console?".to_owned(),
            tone: Tone::Warning,
            lines: vec![
                DialogLine::Chip(
                    Tone::Warning,
                    if *in_flight {
                        "A background action is currently running — quitting will cancel it and lock your wallet."
                            .to_owned()
                    } else {
                        "Your wallet is currently unlocked in memory. Quitting locks & wipes session keys."
                            .to_owned()
                    },
                ),
                DialogLine::Blank,
                DialogLine::Muted(
                    "Note: Any running background miner/node continues earning after closing this console."
                        .to_owned(),
                ),
            ],
            input: None,
            footer_hint: "[y / Enter] Lock & Quit  ·  [n / Esc] Stay".to_owned(),
        },
        ActiveModal::CommandPalette { selected, filter } => {
            let items = filtered_palette_commands(filter);
            let mut lines = Vec::new();
            let filter_chip = if filter.is_empty() {
                "Filter: type to search commands (e.g. send, backup, logs, guardian)".to_owned()
            } else {
                format!(
                    "Filter: \"{}\" ({} match{}) — [Backspace] edit · [Esc] clear",
                    sanitize_untrusted_text(filter),
                    items.len(),
                    if items.len() == 1 { "" } else { "es" }
                )
            };
            lines.push(DialogLine::Chip(
                if filter.is_empty() {
                    Tone::Neutral
                } else {
                    Tone::Primary
                },
                filter_chip,
            ));
            lines.push(DialogLine::Blank);
            if items.is_empty() {
                lines.push(DialogLine::Muted(
                    "No commands match this filter. Press [Backspace] or [Esc] to clear."
                        .to_owned(),
                ));
            } else {
                let mut last_cat: Option<&str> = None;
                for (idx, (cat, _code, label)) in items.iter().enumerate() {
                    if last_cat != Some(*cat) {
                        if last_cat.is_some() {
                            lines.push(DialogLine::Blank);
                        }
                        lines.push(DialogLine::Chip(Tone::Primary, (*cat).to_owned()));
                        last_cat = Some(*cat);
                    }
                    if idx == *selected {
                        lines.push(DialogLine::Code(format!("▸ {label}")));
                    } else {
                        lines.push(DialogLine::Text(format!("  {label}")));
                    }
                }
            }
            OwnedModal {
                title: "Command Palette (Type to Search · All Wallet, Privacy & Node Actions)"
                    .to_owned(),
                tone: Tone::Primary,
                lines,
                input: None,
                footer_hint: "[Type] Filter  ·  [↑/↓] Select  ·  [Enter] Run  ·  [Esc] Clear/Close"
                    .to_owned(),
            }
        }
        ActiveModal::ReceiveModal { info, copied_msg } => {
            let mut lines = receive_lines(info);
            if let Some(msg) = copied_msg {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(
                    Tone::Success,
                    sanitize_untrusted_text(msg),
                ));
            }
            OwnedModal {
                title: "Receive Credits".to_owned(),
                tone: Tone::Primary,
                lines,
                input: None,
                footer_hint: "[c] Primary · [1] @Handle · [2] Short · [3] Addr · [4] Stealth · [Esc] Close"
                    .to_owned(),
            }
        }
        ActiveModal::NodeLogs { lines, filter } => {
            let filtered: Vec<&String> = lines.iter().filter(|l| filter.matches(l)).collect();
            let mut body = vec![
                DialogLine::Chip(
                    Tone::Primary,
                    format!(
                        "Filter: {} ({} of {} lines) — [a] All · [w] Warn+Err · [e] Errors",
                        filter.label(),
                        filtered.len(),
                        lines.len()
                    ),
                ),
                DialogLine::Blank,
            ];
            if filtered.is_empty() {
                body.push(DialogLine::Muted(if lines.is_empty() {
                    "No node.log lines recorded yet. Start the node with [1] Start.".to_owned()
                } else {
                    "No log lines match the active filter. Press [a] to show all lines.".to_owned()
                }));
            } else {
                for l in &filtered {
                    body.push(DialogLine::Code(sanitize_untrusted_text(l)));
                }
            }
            OwnedModal {
                title: format!(
                    "Node Log Viewer ({} · {} lines)",
                    filter.label(),
                    filtered.len()
                ),
                tone: Tone::Primary,
                lines: body,
                input: None,
                footer_hint: "[a] All · [w] Warn/Err · [e] Errors · [r] Refresh · [↑/↓] Scroll · [Esc] Close"
                    .to_owned(),
            }
        }
        ActiveModal::NodeReadiness { report } => {
            let summary_tone = if report.all_ready {
                Tone::Success
            } else {
                Tone::Warning
            };
            let mut lines = vec![
                DialogLine::Chip(
                    summary_tone,
                    format!(
                        "Network: {} — {}",
                        sanitize_untrusted_text(&report.network),
                        if report.all_ready {
                            "READY FOR LAUNCH"
                        } else {
                            "ACTION NEEDED"
                        }
                    ),
                ),
                DialogLine::Blank,
            ];
            for check in &report.checks {
                let tag = if check.ok { "OK" } else { "WARN" };
                lines.push(DialogLine::Chip(
                    if check.ok { Tone::Success } else { Tone::Warning },
                    format!("[{tag}] {}", check.label),
                ));
                lines.push(DialogLine::Muted(sanitize_untrusted_text(&check.detail)));
            }
            OwnedModal {
                title: "Launch-Night Pre-Flight Readiness".to_owned(),
                tone: summary_tone,
                lines,
                input: None,
                footer_hint: "[↑/↓ PgUp/PgDn] Scroll  ·  [Enter / Esc] Close".to_owned(),
            }
        }
        ActiveModal::Working { title, detail } => OwnedModal {
            title: sanitize_untrusted_text(title),
            tone: Tone::Primary,
            lines: vec![
                DialogLine::Chip(Tone::Primary, sanitize_untrusted_text(detail)),
                DialogLine::Blank,
                DialogLine::Muted(
                    "Running on 16 MiB background worker — UI remains live ([Ctrl+C] exits cleanly)."
                        .to_owned(),
                ),
            ],
            input: None,
            footer_hint: "Please wait…  ·  [Ctrl+C] Quit cleanly".to_owned(),
        },
        ActiveModal::Unlock { buf, error, .. } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter your passphrase (8+ characters) or legacy 6-digit PIN to unlock this session."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Unlock Wallet".to_owned(),
                tone: if error.is_some() {
                    Tone::Warning
                } else {
                    Tone::Primary
                },
                lines,
                input: Some(secret_input(
                    "Passphrase / PIN",
                    buf,
                    "type passphrase, or press Esc to stay locked",
                    reveal_secret,
                )),
                footer_hint: format!("[Enter] Unlock  ·  {reveal_hint}  ·  [Esc] Leave locked"),
            }
        }
        ActiveModal::ChooseHandle { buf, error } => {
            let mut lines = vec![
                DialogLine::Muted(
                    "Claim a memorable @handle.xcr (auto-registers once balance reaches 0.10 XCR), or leave blank for a standard wallet."
                        .to_owned(),
                ),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(
                    Tone::Warning,
                    sanitize_untrusted_text(err),
                ));
            }
            OwnedModal {
                title: "New Wallet · Optional @handle.xcr".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input(
                    "@handle.xcr",
                    buf,
                    "e.g. @sam.xcr (or press Enter to skip)",
                    text_cursor,
                )),
                footer_hint: "[Enter] Continue  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::ConfirmReplace {
            buf,
            desired_handle,
            for_restore_words,
            active_profile,
            active_handle,
            balance_bits,
            error,
        } => {
            let title = if for_restore_words.is_some() {
                "⚠ Overwrite Existing Wallet with Restore?"
            } else {
                "⚠ Overwrite Existing Wallet?"
            };
            let target_desc = match desired_handle {
                Some(h) => format!("profile '@{}.xcr'", sanitize_untrusted_text(h)),
                None => format!(
                    "profile '{}'",
                    sanitize_untrusted_text(if active_profile.is_empty() {
                        "default"
                    } else {
                        active_profile
                    })
                ),
            };
            let handle_suffix = active_handle
                .as_deref()
                .filter(|h| !h.is_empty())
                .map(|h| format!(" ({})", sanitize_untrusted_text(h)))
                .unwrap_or_default();
            let risk_banner = match *balance_bits {
                Some(bits) if bits > 0 => format!(
                    "AT RISK: {target_desc}{handle_suffix} currently holds {}!",
                    wallet_ops::format_bits_exact(bits)
                ),
                _ => format!("A sealed wallet file already exists for {target_desc}{handle_suffix}."),
            };
            let mut lines = vec![
                DialogLine::Chip(Tone::Danger, risk_banner),
                DialogLine::Blank,
                DialogLine::Text(
                    "Replacing this wallet overwrites its active keystore file. Without its 24 recovery words, any funds in it will be inaccessible."
                        .to_owned(),
                ),
                DialogLine::Muted(
                    "Tip: Want a second wallet WITHOUT replacing this one? Press [Esc], then press [p] Profiles."
                        .to_owned(),
                ),
                DialogLine::Muted(
                    "Safety net: a timestamped `.bak` copy of the old encrypted file is automatically saved on disk."
                        .to_owned(),
                ),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: title.to_owned(),
                tone: Tone::Danger,
                lines,
                input: Some(text_input(
                    "Type REPLACE",
                    buf,
                    "type REPLACE to overwrite, or press Esc to cancel",
                    text_cursor,
                )),
                footer_hint: "Type 'REPLACE' + [Enter] to overwrite  ·  [Esc] Keep existing wallet"
                    .to_owned(),
            }
        }
        ActiveModal::NewPinFirst {
            buf,
            error,
            desired_handle,
            ..
        } => {
            let mut lines = Vec::new();
            if let Some(h) = desired_handle {
                lines.push(DialogLine::Chip(
                    Tone::Primary,
                    format!(
                        "Profile: @{}.xcr (pending auto-claim)",
                        sanitize_untrusted_text(h)
                    ),
                ));
                lines.push(DialogLine::Blank);
            }
            lines.push(DialogLine::Muted(format!(
                "Choose a strong passphrase (at least {} characters) to seal your wallet on disk.",
                wallet_ops::MIN_PASSPHRASE_CHARS
            )));
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(
                    Tone::Warning,
                    sanitize_untrusted_text(err),
                ));
            }
            OwnedModal {
                title: "Protect Wallet with Passphrase".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(secret_input(
                    "New passphrase",
                    buf,
                    "at least 8 characters",
                    reveal_secret,
                )),
                footer_hint: format!("[Enter] Next  ·  {reveal_hint}  ·  [Esc] Cancel"),
            }
        }
        ActiveModal::NewPinConfirm { buf, .. } => OwnedModal {
            title: "Confirm Wallet Passphrase".to_owned(),
            tone: Tone::Primary,
            lines: vec![DialogLine::Muted(
                "Type the exact same passphrase again to confirm.".to_owned(),
            )],
            input: Some(secret_input(
                "Confirm",
                buf,
                "re-enter passphrase",
                reveal_secret,
            )),
            footer_hint: format!("[Enter] Seal wallet  ·  {reveal_hint}  ·  [Esc] Cancel"),
        },
        ActiveModal::BackupWords {
            created,
            buf,
            reminded,
        } => {
            let banner = if *reminded {
                "Please write all 24 words down on paper first, then type yes below for the 2-word check."
            } else {
                "Write these 24 words on paper in order. Anyone with them controls your funds."
            };
            let mut lines = vec![
                DialogLine::Chip(Tone::Warning, banner.to_owned()),
                DialogLine::Code(sanitize_untrusted_multiline(&created.card)),
                DialogLine::Blank,
            ];
            if let Some(handle) = &created.handle {
                lines.push(DialogLine::Chip(
                    Tone::Primary,
                    format!("Handle: {}", sanitize_untrusted_text(handle)),
                ));
            }
            if let Some(short_code) = &created.short_code {
                lines.push(DialogLine::Code(sanitize_untrusted_text(short_code)));
            }
            lines.push(DialogLine::Address(sanitize_untrusted_text(
                &created.address,
            )));
            lines.push(DialogLine::Muted(sanitize_untrusted_text(&created.note)));
            OwnedModal {
                title: "Backup Your 24 Recovery Words (Step 1 of 2)".to_owned(),
                tone: Tone::Warning,
                lines,
                input: Some(text_input(
                    "Written down?",
                    buf,
                    "type yes once written on paper",
                    text_cursor,
                )),
                footer_hint: "Type 'yes' + [Enter] for 2-word backup spot-check".to_owned(),
            }
        }
        ActiveModal::BackupSpotCheck {
            idx1,
            idx2,
            buf,
            error,
            ..
        } => {
            let mut lines = vec![
                DialogLine::Chip(
                    Tone::Primary,
                    format!("Verify your written backup: enter Word #{idx1} and Word #{idx2}."),
                ),
                DialogLine::Blank,
                DialogLine::Muted(
                    "Type both words separated by a space (e.g. 'alpha sierra'). Press [Esc] to view your 24 words again."
                        .to_owned(),
                ),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Backup Spot-Check (Step 2 of 2)".to_owned(),
                tone: if error.is_some() {
                    Tone::Danger
                } else {
                    Tone::Primary
                },
                lines,
                input: Some(secret_input(
                    &format!("Words #{idx1} & #{idx2}"),
                    buf,
                    "wordA wordB",
                    reveal_secret,
                )),
                footer_hint: format!("[Enter] Verify  ·  {reveal_hint}  ·  [Esc] Back to 24 words"),
            }
        }
        ActiveModal::RestoreWords { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter or paste (bracketed paste supported) your 24 recovery words separated by spaces."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Restore Wallet from 24 Words".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(secret_input(
                    "24 words",
                    buf,
                    "word1 word2 ... word24 (Ctrl+R to reveal)",
                    reveal_secret,
                )),
                footer_hint: format!("[Enter] Continue  ·  {reveal_hint}  ·  [Esc] Cancel"),
            }
        }
        ActiveModal::Profiles {
            profiles,
            active,
            buf,
            error,
        } => {
            let mut lines = vec![
                DialogLine::KeyVal("Active".to_owned(), sanitize_untrusted_text(active)),
                DialogLine::Blank,
            ];
            if profiles.is_empty() {
                lines.push(DialogLine::Muted(
                    "No profiles created yet. Type a new @handle.xcr below to create one."
                        .to_owned(),
                ));
            } else {
                lines.push(DialogLine::Muted(
                    "Type a profile number/name to switch, or a new @handle.xcr to create:"
                        .to_owned(),
                ));
                for (i, p) in profiles.iter().enumerate() {
                    let marker = if p == active { " (active)" } else { "" };
                    lines.push(DialogLine::Text(format!(
                        "[{}] {}{}",
                        i + 1,
                        sanitize_untrusted_text(p),
                        marker
                    )));
                }
            }
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(
                    Tone::Warning,
                    sanitize_untrusted_text(err),
                ));
            }
            OwnedModal {
                title: "Wallet Profiles & @handle.xcr".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input(
                    "Profile / @handle",
                    buf,
                    "number, profile slug, or new @handle.xcr",
                    text_cursor,
                )),
                footer_hint: "[↑/↓] Scroll  ·  [Enter] Switch or Create  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::VerifyBackup { buf, error } => {
            let mut lines = vec![
                DialogLine::Muted(
                    "Dry-run backup check: derives keys strictly in RAM (zero disk writes) and checks if your 24 words or RS(44,36) plate match this wallet."
                        .to_owned(),
                ),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Verify Paper / Century Backup (Dry-Run)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(secret_input(
                    "Backup phrase / plate",
                    buf,
                    "24 words or xcrcentury1_... / RS(44,36) groups",
                    reveal_secret,
                )),
                footer_hint: format!("[Enter] Verify in RAM  ·  {reveal_hint}  ·  [Esc] Cancel"),
            }
        }
        ActiveModal::SendRecipient { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter address/shielded:..., @handle.xcr, xcrsid1_..., address/private:..., or address:... (prefix stealth: for 1-RTT direct stealth IFR-10, or public: for public transfer)."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(
                    Tone::Warning,
                    sanitize_untrusted_text(err),
                ));
            }
            OwnedModal {
                title: "Send Credits · Step 1 of 4".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input(
                    "Recipient",
                    buf,
                    "address/shielded:..., @handle.xcr, stealth:<to>, or address:...",
                    text_cursor,
                )),
                footer_hint: "[Enter] Next  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::SendAmount { to, buf, error } => {
            let mut lines = vec![
                DialogLine::Muted("Recipient:".to_owned()),
                DialogLine::Address(sanitize_untrusted_text(to)),
                DialogLine::Blank,
                DialogLine::Muted("Enter the amount in XCR (for example 25.00).".to_owned()),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Chip(
                    Tone::Warning,
                    sanitize_untrusted_text(err),
                ));
            }
            OwnedModal {
                title: "Send Credits · Step 2 of 4".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input("Amount (XCR)", buf, "e.g. 25.00", text_cursor)),
                footer_hint: "[Enter] Next  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::SendMemo { to, amount, buf } => OwnedModal {
            title: "Send Credits · Step 3 of 4".to_owned(),
            tone: Tone::Primary,
            lines: vec![
                DialogLine::KeyVal(
                    "Amount".to_owned(),
                    format!("{} XCR", sanitize_untrusted_text(amount)),
                ),
                DialogLine::Address(sanitize_untrusted_text(to)),
                DialogLine::Blank,
                DialogLine::Muted("Optional memo (leave blank for none).".to_owned()),
            ],
            input: Some(text_input(
                "Memo",
                buf,
                "optional note (press Enter for none)",
                text_cursor,
            )),
            footer_hint: "[Enter] Next (optional cancel window)  ·  [Esc] Cancel".to_owned(),
        },
        ActiveModal::SendCancelWindow {
            to,
            amount,
            buf,
            error,
            ..
        } => {
            let mut lines = vec![
                DialogLine::KeyVal(
                    "Amount".to_owned(),
                    format!("{} XCR", sanitize_untrusted_text(amount)),
                ),
                DialogLine::Address(sanitize_untrusted_text(to)),
                DialogLine::Blank,
                DialogLine::Chip(
                    Tone::Primary,
                    "Recommended for new recipients or large sends: enter `10m` so you have 10 minutes to cancel a mistake."
                        .to_owned(),
                ),
                DialogLine::Muted(
                    "Cancel Window (`10m`, `1h`, `24h`) makes the send reversible before settlement (public address or @handle). Leave blank for instant (~1s, irreversible) finality."
                        .to_owned(),
                ),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Send Credits · Step 4 of 4 (Cancel Window)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input(
                    "Cancel window",
                    buf,
                    "blank = instant ~1s, or 10m / 1h / 24h",
                    text_cursor,
                )),
                footer_hint: "[Enter] Review payment  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::SendConfirm {
            to,
            amount,
            memo,
            cancel_window_secs,
            available_bits,
            network,
            self_send_warning,
            lookalike_warning,
            buf,
            error,
        } => {
            let parsed_amt = xcr_sdk::parse_decimal_xcr(amount);
            let amt_bits = parsed_amt.map_or(0u128, |a| a.bits());
            let fee_bits = if cancel_window_secs.is_some() {
                wallet_ops::cancellable_send_fee_bits()
            } else {
                wallet_ops::DEFAULT_TX_FEE.bits()
            };
            let total_debit_bits = amt_bits.saturating_add(fee_bits);
            let exact_display = parsed_amt
                .map(wallet_ops::format_exact_xcr)
                .unwrap_or_else(|| format!("{} XCR", sanitize_untrusted_text(amount)));
            let pct_tenths = send_balance_pct_tenths(amount, *available_bits);
            let send_display = match pct_tenths {
                Some(pct) => format!("{exact_display} ({} of your balance)", format_pct_tenths(pct)),
                None => exact_display,
            };
            let large_send = is_large_send(amount, *available_bits);
            let expected_amt = sanitize_untrusted_text(amount.trim());
            let fee_display = wallet_ops::format_bits_exact(fee_bits);
            let total_display = wallet_ops::format_bits_exact(total_debit_bits);

            let mut lines = Vec::new();
            let net_clean = sanitize_untrusted_text(network);
            if is_mainnet_network(network) {
                lines.push(DialogLine::Chip(
                    Tone::Danger,
                    "MAINNET — REAL XCR (permanent value)".to_owned(),
                ));
            } else if !net_clean.is_empty() {
                lines.push(DialogLine::Chip(
                    Tone::Primary,
                    format!("PRACTICE NETWORK ({net_clean}) — test coins only"),
                ));
            }
            if let Some(similar) = lookalike_warning {
                lines.push(DialogLine::Chip(
                    Tone::Danger,
                    format!(
                        "⚠ LOOK-ALIKE ADDRESS WARNING: closely resembles {} — check EVERY character!",
                        sanitize_untrusted_text(similar)
                    ),
                ));
            }
            if large_send {
                let pct_note = pct_tenths
                    .map(format_pct_tenths)
                    .unwrap_or_else(|| ">=25%".to_owned());
                lines.push(DialogLine::Chip(
                    Tone::Danger,
                    format!(
                        "⚠ LARGE SEND ({pct_note} of your balance) — verify recipient & decimal point!"
                    ),
                ));
            }
            if *self_send_warning {
                lines.push(DialogLine::Chip(
                    Tone::Warning,
                    "⚠ SELF-SEND: recipient matches your own wallet address.".to_owned(),
                ));
            }
            if let Some(window_secs) = cancel_window_secs {
                lines.push(DialogLine::Chip(
                    Tone::Primary,
                    format!(
                        "Cancellable send: reversible for {} before final settlement.",
                        wallet_ops::format_cancel_window(*window_secs)
                    ),
                ));
            } else {
                lines.push(DialogLine::Chip(
                    Tone::Warning,
                    "Payments are final in ~1 second and cannot be reversed. Check the address:"
                        .to_owned(),
                ));
                if large_send {
                    lines.push(DialogLine::Muted(
                        "Tip: Press [Esc] and set a 10m cancel window if you want an undo safety net."
                            .to_owned(),
                    ));
                }
            }
            lines.push(DialogLine::Blank);
            lines.push(DialogLine::KeyVal("Send".to_owned(), send_display));
            lines.push(DialogLine::KeyVal("Est. fee".to_owned(), fee_display));
            lines.push(DialogLine::KeyVal("Total debit".to_owned(), total_display));
            if let Some(avail) = *available_bits {
                if total_debit_bits > avail {
                    lines.push(DialogLine::Chip(
                        Tone::Danger,
                        format!(
                            "Insufficient balance: available {} < total debit!",
                            wallet_ops::format_bits_exact(avail)
                        ),
                    ));
                } else {
                    lines.push(DialogLine::KeyVal(
                        "After send".to_owned(),
                        wallet_ops::format_bits_exact(avail - total_debit_bits),
                    ));
                }
            }
            lines.push(DialogLine::Muted("Recipient:".to_owned()));
            lines.push(DialogLine::Address(sanitize_untrusted_text(to)));
            let trimmed_to = to.trim();
            let is_direct_stealth_prefixed = trimmed_to.starts_with("stealth:");
            let is_public_addr = trimmed_to.starts_with("address:")
                && !trimmed_to.starts_with("address/shielded:")
                && !trimmed_to.starts_with("address/private:");
            let route_desc = if let Some(window_secs) = cancel_window_secs {
                if large_send {
                    format!(
                        "Cancellable ({} cancel window; type '{expected_amt}' to submit)",
                        wallet_ops::format_cancel_window(*window_secs)
                    )
                } else {
                    format!(
                        "Cancellable ({} cancel window; type 'yes' to submit)",
                        wallet_ops::format_cancel_window(*window_secs)
                    )
                }
            } else if is_direct_stealth_prefixed {
                "Direct Stealth 1-RTT (IFR-10 · StealthUtxo -> StealthUtxo)".to_owned()
            } else if is_public_addr {
                if large_send {
                    format!(
                        "Public Account — type 'public {expected_amt}' (transparent) or 'stealth {expected_amt}' (private)"
                    )
                } else {
                    "Public Account — type 'public' (transparent) or 'stealth' (1-RTT private)"
                        .to_owned()
                }
            } else if large_send {
                format!(
                    "Private default — type '{expected_amt}' (private default) or 'stealth {expected_amt}' (1-RTT stealth)"
                )
            } else {
                "Private default — type 'yes' (private default) or 'stealth' (1-RTT direct stealth)"
                    .to_owned()
            };
            lines.push(DialogLine::KeyVal("Route".to_owned(), route_desc));
            if !memo.is_empty() {
                lines.push(DialogLine::KeyVal(
                    "Memo".to_owned(),
                    sanitize_untrusted_text(memo),
                ));
            }
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            let (label, placeholder, footer) = if cancel_window_secs.is_some() {
                if large_send {
                    (
                        format!("Type {expected_amt}"),
                        format!("{expected_amt} (confirm large cancellable send)"),
                        format!("Type '{expected_amt}' + [Enter] to send  ·  [Esc] Cancel"),
                    )
                } else {
                    (
                        "Type yes".to_owned(),
                        "yes (submit cancellable send)".to_owned(),
                        "Type 'yes' + [Enter] to send  ·  [Esc] Cancel".to_owned(),
                    )
                }
            } else if is_public_addr {
                if large_send {
                    (
                        format!("Type public/stealth {expected_amt}"),
                        format!("public {expected_amt} or stealth {expected_amt}"),
                        format!(
                            "Type 'public {expected_amt}' or 'stealth {expected_amt}' + [Enter]  ·  [Esc] Cancel"
                        ),
                    )
                } else {
                    (
                        "Type public or stealth".to_owned(),
                        "public (transparent) or stealth (1-RTT private)".to_owned(),
                        "Type 'public' or 'stealth' + [Enter] to send  ·  [Esc] Cancel".to_owned(),
                    )
                }
            } else if large_send {
                (
                    format!("Type {expected_amt}"),
                    format!("{expected_amt} or stealth {expected_amt}"),
                    format!(
                        "Type '{expected_amt}' (or 'stealth {expected_amt}') + [Enter]  ·  [Esc] Cancel"
                    ),
                )
            } else {
                (
                    "Type yes or stealth".to_owned(),
                    "yes (private default) or stealth (1-RTT direct stealth)".to_owned(),
                    "Type 'yes' or 'stealth' + [Enter] to send  ·  [Esc] Cancel".to_owned(),
                )
            };
            let tone = if error.is_some() || lookalike_warning.is_some() || large_send {
                Tone::Danger
            } else {
                Tone::Warning
            };
            OwnedModal {
                title: if large_send {
                    "⚠ Review & Confirm Large Payment".to_owned()
                } else {
                    "Review & Confirm Payment".to_owned()
                },
                tone,
                lines,
                input: Some(text_input(&label, buf, &placeholder, text_cursor)),
                footer_hint: footer,
            }
        }
        ActiveModal::SelectNetwork {
            current,
            auto_cutover_armed,
            testnet_pinned,
            ..
        } => {
            let mode_note = if *testnet_pinned {
                "testnet-pinned (opted out of automatic Mainnet cutover)"
            } else if *auto_cutover_armed {
                "auto-cutover armed (Testnet → Mainnet at genesis)"
            } else {
                "explicit network selection"
            };
            OwnedModal {
                title: "Switch Network".to_owned(),
                tone: Tone::Primary,
                lines: vec![
                    DialogLine::Chip(
                        Tone::Warning,
                        "Mainnet uses REAL XCR with real value. Testnet / Devnet coins are for practice only and have zero value."
                            .to_owned(),
                    ),
                    DialogLine::Blank,
                    DialogLine::KeyVal("Current".to_owned(), sanitize_untrusted_text(current)),
                    DialogLine::KeyVal("Mode".to_owned(), mode_note.to_owned()),
                    DialogLine::Blank,
                    DialogLine::Text(
                        "[1] testnet        — Practice network (zero-value test coins)"
                            .to_owned(),
                    ),
                    DialogLine::Text(format!(
                        "[2] mainnet        — Credits Mainnet (REAL XCR · genesis {MAINNET_GENESIS_ISO8601})"
                    )),
                    DialogLine::Text(
                        "[3] devnet         — Single-machine local devnet (1s epochs)".to_owned(),
                    ),
                    DialogLine::Text(format!(
                        "[4] auto           — Testnet now, automatic Mainnet cutover at {MAINNET_GENESIS_ISO8601}"
                    )),
                    DialogLine::Text(
                        "[5] testnet-pinned — Stay on Testnet past launch (--stay-on-testnet)"
                            .to_owned(),
                    ),
                ],
                input: None,
                footer_hint: "Press [1]-[5]  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::PqKeyRotation {
            account_address,
            security,
            buf,
            error,
        } => {
            let mut m = OwnedModal::from(build_pq_key_rotation_modal(
                account_address,
                security,
                buf,
                error.as_deref(),
            ));
            if let Some(inp) = m.input.as_mut() {
                inp.cursor = text_cursor;
            }
            m
        }
        ActiveModal::EscapeKeyRecovery {
            account_address,
            security,
            buf,
            error,
        } => {
            let mut m = OwnedModal::from(build_escape_key_recovery_modal(
                account_address,
                security,
                buf,
                error.as_deref(),
            ));
            if let Some(inp) = m.input.as_mut() {
                inp.cursor = text_cursor;
            }
            m
        }
        ActiveModal::StatelessGuardian {
            account_address,
            guardian,
            buf,
            error,
        } => {
            let mut m = OwnedModal::from(build_stateless_guardian_modal(
                account_address,
                guardian,
                buf,
                error.as_deref(),
            ));
            if let Some(inp) = m.input.as_mut() {
                inp.cursor = text_cursor;
            }
            m
        }
        ActiveModal::SecurityConfirm {
            title,
            summary,
            buf,
            error,
            op,
        } => {
            let is_high_risk = matches!(
                op,
                SecurityConfirmOp::RegisterEscapeKey {
                    escape_signed_only: true
                } | SecurityConfirmOp::RemoveDuressPin
            );
            let mut lines = vec![
                DialogLine::Chip(
                    if is_high_risk {
                        Tone::Danger
                    } else {
                        Tone::Warning
                    },
                    sanitize_untrusted_text(summary),
                ),
                DialogLine::Blank,
                DialogLine::Muted(
                    "Re-enter your wallet passphrase to authorize this post-quantum security change (runs on 16 MiB background worker)."
                        .to_owned(),
                ),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: sanitize_untrusted_text(title),
                tone: if error.is_some() || is_high_risk {
                    Tone::Danger
                } else {
                    Tone::Warning
                },
                lines,
                input: Some(secret_input(
                    "Confirm passphrase",
                    buf,
                    "enter active wallet passphrase",
                    reveal_secret,
                )),
                footer_hint: format!("[Enter] Authorize & Execute  ·  {reveal_hint}  ·  [Esc] Cancel"),
            }
        }
        ActiveModal::ApproveHandlePin { pins, buf, error } => {
            let mut m = OwnedModal::from(build_approve_handle_pin_modal(pins, buf, error.as_deref()));
            if let Some(inp) = m.input.as_mut() {
                inp.cursor = text_cursor;
            }
            m
        }
        ActiveModal::PairChoose { has_unlocked } => {
            OwnedModal::from(build_pair_device_choose_modal(*has_unlocked))
        }
        ActiveModal::PairApproveRequest {
            full_seed,
            buf,
            error,
        } => {
            let mode_chip = if *full_seed {
                (
                    Tone::Warning,
                    "FULL MASTER SEED MIGRATION (explicit opt-in)",
                )
            } else {
                (
                    Tone::Success,
                    "Scoped Companion Grant Default (25 XCR / 30d · root seed NOT exposed)",
                )
            };
            let mut lines = vec![
                DialogLine::Chip(mode_chip.0, mode_chip.1.to_owned()),
                DialogLine::Blank,
                DialogLine::Muted(
                    "Paste the xcrpair2:... request URI displayed on the new device.".to_owned(),
                ),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Approve Device Pairing · Step 1 of 2".to_owned(),
                tone: mode_chip.0,
                lines,
                input: Some(text_input("xcrpair2 URI", buf, "xcrpair2:...", text_cursor)),
                footer_hint: "[Enter] Next (enter 6 verification words)  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::PairApproveWords {
            full_seed,
            buf,
            error,
            ..
        } => {
            let mut lines = vec![
                DialogLine::Chip(
                    if *full_seed {
                        Tone::Warning
                    } else {
                        Tone::Success
                    },
                    if *full_seed {
                        "Mode: FULL MASTER SEED MIGRATION".to_owned()
                    } else {
                        "Mode: Scoped Companion Grant (25 XCR / 30d default)".to_owned()
                    },
                ),
                DialogLine::Blank,
                DialogLine::Muted(
                    "Enter the 6 verification words shown on the new device to confirm its ML-KEM-768 key."
                        .to_owned(),
                ),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Approve Device Pairing · Step 2 of 2".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(secret_input(
                    "6 verification words",
                    buf,
                    "word1 word2 word3 word4 word5 word6",
                    reveal_secret,
                )),
                footer_hint: format!(
                    "[Enter] Approve & generate Mutual SAS  ·  {reveal_hint}  ·  [Esc] Cancel"
                ),
            }
        }
        ActiveModal::PairApproveResult {
            scoped_grant,
            confirmation_words,
            sender_address,
            account_address,
            bundle_uri,
        } => OwnedModal::from(build_pair_approve_result_modal(
            *scoped_grant,
            confirmation_words,
            sender_address,
            account_address.as_deref(),
            bundle_uri,
        )),
        ActiveModal::PairReceiveBundle {
            verification_words,
            request_uri,
            buf,
            error,
            ..
        } => {
            let mut lines = vec![
                DialogLine::Chip(
                    Tone::Primary,
                    format!(
                        "6 Verification Words: {}",
                        sanitize_untrusted_text(verification_words)
                    ),
                ),
                DialogLine::Blank,
                DialogLine::Muted(
                    "Run `xcr-console pair-approve` or [d] -> [2] on your existing device with this xcrpair2:... request:"
                        .to_owned(),
                ),
                DialogLine::Code(sanitize_untrusted_text(request_uri)),
                DialogLine::Blank,
                DialogLine::Muted("Then paste the returned xcrpaired2:... bundle below:".to_owned()),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Receive Device Pairing · Step 1 of 3".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(OwnedInput {
                    label: "xcrpaired2 bundle".to_owned(),
                    value: masked_length_proxy_count(buf.char_count()),
                    secret: true,
                    placeholder: "paste xcrpaired2:... bundle (hidden)".to_owned(),
                    cursor: Some(buf.cursor_char().min(usize::from(xcr_console_sys::MAX_TUI_COLS))),
                }),
                footer_hint: "[Enter] Next (Mutual 6-Word SAS)  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::PairReceiveConfirm { buf, error, .. } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter the 6 Mutual SAS confirmation words displayed on the approving device:"
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Receive Device Pairing · Step 2 of 3 (Mutual SAS)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(secret_input(
                    "6 Mutual SAS words",
                    buf,
                    "word1 word2 word3 word4 word5 word6",
                    reveal_secret,
                )),
                footer_hint: format!(
                    "[Enter] Next (local passphrase)  ·  {reveal_hint}  ·  [Esc] Cancel"
                ),
            }
        }
        ActiveModal::PairReceivePin { buf, error, .. } => {
            let mut lines = vec![DialogLine::Muted(
                "Choose a local passphrase (8+ characters) to seal the paired wallet on this device:"
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Receive Device Pairing · Step 3 of 3".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(secret_input(
                    "Local passphrase",
                    buf,
                    "at least 8 characters",
                    reveal_secret,
                )),
                footer_hint: format!(
                    "[Enter] Verify SAS & complete pairing  ·  {reveal_hint}  ·  [Esc] Cancel"
                ),
            }
        }
        // ====================================================================
        // Wave 5: PQ ZK Shielded Pool (`[z]`)
        // ====================================================================
        ActiveModal::ShieldedPoolHub {
            overview,
            copied_msg,
        } => {
            let tone = if overview.online {
                Tone::Success
            } else {
                Tone::Warning
            };
            let mut lines = vec![
                DialogLine::Chip(tone, sanitize_untrusted_text(&overview.status_note)),
                DialogLine::Blank,
                DialogLine::KeyVal(
                    "Shielded".to_owned(),
                    wallet_ops::format_bits_exact(overview.shielded_bits),
                ),
                DialogLine::KeyVal(
                    "Notes".to_owned(),
                    format!("{} unspent", overview.note_count),
                ),
                DialogLine::Muted("Shielded receive address (V2 diversified):".to_owned()),
                DialogLine::Address(sanitize_untrusted_text(&overview.shielded_address)),
                DialogLine::Blank,
                DialogLine::Text("[1] Shield (Deposit public XCR → PQ ZK Pool)".to_owned()),
                DialogLine::Text("[2] Unshield (Withdraw PQ ZK Pool → Public Account)".to_owned()),
                DialogLine::Text("[3] Private Spend (Pool → address/shielded:...)".to_owned()),
                DialogLine::Text("[4] Export / Inspect Viewing Keys (FVK / IVK)".to_owned()),
                DialogLine::Text("[5] Proof of Innocence (Build InnocentPayment)".to_owned()),
                DialogLine::Text("[c] Copy shielded receive address to clipboard".to_owned()),
            ];
            if let Some(msg) = copied_msg {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Success, sanitize_untrusted_text(msg)));
            }
            OwnedModal {
                title: "PQ ZK Shielded Pool (Epoch 0)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: None,
                footer_hint: "Press [1]-[5], [c] Copy  ·  [↑/↓] Scroll  ·  [Esc] Close".to_owned(),
            }
        }
        ActiveModal::ShieldedViewingKeys {
            shielded_address,
            ivk_uri,
            fvk_uri,
            copied_msg,
        } => {
            let mut lines = vec![
                DialogLine::Chip(
                    Tone::Primary,
                    "Watch-only viewing keys reveal pool activity WITHOUT granting spend authority."
                        .to_owned(),
                ),
                DialogLine::Blank,
                DialogLine::Muted("Incoming Viewing Key (IVK — incoming deposits only):".to_owned()),
                DialogLine::Code(sanitize_untrusted_text(ivk_uri)),
                DialogLine::Blank,
                DialogLine::Muted("Full Viewing Key (FVK — incoming + spent nullifiers):".to_owned()),
                DialogLine::Code(sanitize_untrusted_text(fvk_uri)),
                DialogLine::Blank,
                DialogLine::Muted("Shielded Address:".to_owned()),
                DialogLine::Address(sanitize_untrusted_text(shielded_address)),
            ];
            if let Some(msg) = copied_msg {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Success, sanitize_untrusted_text(msg)));
            }
            OwnedModal {
                title: "Shielded Pool Viewing Keys (FVK / IVK)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: None,
                footer_hint: "[1] Copy IVK  ·  [2] Copy FVK  ·  [c] Copy Addr  ·  [Esc] Close"
                    .to_owned(),
            }
        }
        ActiveModal::ShieldedDeposit { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter the amount in XCR to shield from your public Account into the PQ ZK Shielded Pool."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Shielded Pool · Deposit (Shield)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input("Amount (XCR)", buf, "e.g. 10.00", text_cursor)),
                footer_hint: "[Enter] Review & confirm  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::ShieldedUnshieldDest { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter destination public `address:...` to unshield to, or leave blank to unshield to your own Account."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Shielded Pool · Unshield (Step 1 of 2)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input(
                    "Destination",
                    buf,
                    "blank = your own Account, or address:...",
                    text_cursor,
                )),
                footer_hint: "[Enter] Next (amount)  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::ShieldedUnshieldAmount { dest, buf, error } => {
            let mut lines = vec![
                DialogLine::KeyVal(
                    "Target".to_owned(),
                    if dest.is_empty() {
                        "Own public Account".to_owned()
                    } else {
                        sanitize_untrusted_text(dest)
                    },
                ),
                DialogLine::Blank,
                DialogLine::Muted("Enter the amount in XCR to unshield.".to_owned()),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Shielded Pool · Unshield (Step 2 of 2)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input("Amount (XCR)", buf, "e.g. 5.00", text_cursor)),
                footer_hint: "[Enter] Review & confirm  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::ShieldedSendTo { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter recipient's `address/shielded:...` URI for a fully private Pool-to-Pool spend."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Shielded Pool · Private Spend (Step 1 of 3)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input("Recipient", buf, "address/shielded:...", text_cursor)),
                footer_hint: "[Enter] Next  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::ShieldedSendAmount { to, buf, error } => {
            let mut lines = vec![
                DialogLine::Address(sanitize_untrusted_text(to)),
                DialogLine::Blank,
                DialogLine::Muted("Enter amount in XCR to spend privately.".to_owned()),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Shielded Pool · Private Spend (Step 2 of 3)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input("Amount (XCR)", buf, "e.g. 2.50", text_cursor)),
                footer_hint: "[Enter] Next  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::ShieldedSendMemo { to, amount, buf } => OwnedModal {
            title: "Shielded Pool · Private Spend (Step 3 of 3)".to_owned(),
            tone: Tone::Primary,
            lines: vec![
                DialogLine::KeyVal("Amount".to_owned(), format!("{} XCR", sanitize_untrusted_text(amount))),
                DialogLine::Address(sanitize_untrusted_text(to)),
                DialogLine::Blank,
                DialogLine::Muted("Optional encrypted note memo (blank for none).".to_owned()),
            ],
            input: Some(text_input("Memo", buf, "optional note", text_cursor)),
            footer_hint: "[Enter] Review & confirm  ·  [Esc] Cancel".to_owned(),
        },
        ActiveModal::ShieldedInnocentTo { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Proof of Innocence (InnocentPayment) proves your shielded inputs belong to a clean-deposit set without revealing which note."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Proof of Innocence · Step 1 of 3".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input("Recipient", buf, "address/shielded:...", text_cursor)),
                footer_hint: "[Enter] Next  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::ShieldedInnocentAmount { to, buf, error } => {
            let mut lines = vec![
                DialogLine::Address(sanitize_untrusted_text(to)),
                DialogLine::Blank,
                DialogLine::Muted("Enter amount in XCR for the InnocentPayment.".to_owned()),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Proof of Innocence · Step 2 of 3".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input("Amount (XCR)", buf, "e.g. 5.00", text_cursor)),
                footer_hint: "[Enter] Next  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::ShieldedInnocentCleanSet {
            to,
            amount,
            buf,
            error,
        } => {
            let mut lines = vec![
                DialogLine::KeyVal("Amount".to_owned(), format!("{} XCR", sanitize_untrusted_text(amount))),
                DialogLine::Address(sanitize_untrusted_text(to)),
                DialogLine::Blank,
                DialogLine::Muted("Paste hex-encoded CleanSet bytes supplied by the verifier:".to_owned()),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Proof of Innocence · Step 3 of 3".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input("CleanSet hex", buf, "hex bytes...", text_cursor)),
                footer_hint: "[Enter] Review & confirm  ·  [Esc] Cancel".to_owned(),
            }
        }
        // ====================================================================
        // Wave 5: On-Chain Safety Vault (`[v]`)
        // ====================================================================
        ActiveModal::SafetyVaultHub { overview } => {
            let tone = if overview.online {
                Tone::Success
            } else {
                Tone::Warning
            };
            let delay_hours = overview.timelock_ms / 3_600_000;
            let mut lines = vec![
                DialogLine::Chip(tone, sanitize_untrusted_text(&overview.status_note)),
                DialogLine::Blank,
                DialogLine::KeyVal(
                    "Vault Bal".to_owned(),
                    wallet_ops::format_bits_exact(overview.balance_bits),
                ),
                DialogLine::KeyVal("Cooling".to_owned(), format!("{delay_hours}h delay")),
                DialogLine::KeyVal(
                    "Guardian".to_owned(),
                    if overview.has_active_guardian {
                        "Active (can emergency-cancel)".to_owned()
                    } else {
                        "None registered ([g] Guardian)".to_owned()
                    },
                ),
                DialogLine::KeyVal(
                    "Daily Cap".to_owned(),
                    sanitize_untrusted_text(&overview.daily_limit_line),
                ),
                DialogLine::Blank,
            ];
            if let Some(ref pending_dl) = overview.pending_daily_limit_line {
                lines.push(DialogLine::Chip(
                    Tone::Warning,
                    sanitize_untrusted_text(pending_dl),
                ));
                lines.push(DialogLine::Blank);
            }
            if overview.pending.is_empty() {
                lines.push(DialogLine::Muted("No pending vault withdrawals.".to_owned()));
            } else {
                lines.push(DialogLine::Chip(
                    Tone::Warning,
                    format!("{} pending withdrawal(s):", overview.pending.len()),
                ));
                for p in &overview.pending {
                    let rem_secs = p.unlock_at_ms.saturating_sub(overview.now_ms) / 1000;
                    lines.push(DialogLine::Code(format!(
                        "#{} · {} → {} (unlocks in {})",
                        p.id,
                        wallet_ops::format_bits_exact(p.amount_bits),
                        sanitize_untrusted_text(&p.destination),
                        xcr_console_render::format_countdown(rem_secs),
                    )));
                }
            }
            lines.extend([
                DialogLine::Blank,
                DialogLine::Text("[1] Deposit XCR into Safety Vault".to_owned()),
                DialogLine::Text("[2] Request Time-Locked Withdrawal".to_owned()),
                DialogLine::Text("[3] Emergency-Cancel Pending Withdrawal (Zero Fee)".to_owned()),
            ]);
            OwnedModal {
                title: "On-Chain Safety Vault (24h+ Cooling Delay)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: None,
                footer_hint: "Press [1] Deposit, [2] Withdraw, [3] Cancel  ·  [↑/↓] Scroll  ·  [Esc] Close"
                    .to_owned(),
            }
        }
        ActiveModal::VaultDepositAmount { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter amount in XCR to lock into your on-chain Safety Vault.".to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Safety Vault · Deposit (Step 1 of 2)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input("Amount (XCR)", buf, "e.g. 50.00", text_cursor)),
                footer_hint: "[Enter] Next (cooling delay)  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::VaultDepositHours { amount, buf, error } => {
            let mut lines = vec![
                DialogLine::KeyVal("Deposit".to_owned(), format!("{} XCR", sanitize_untrusted_text(amount))),
                DialogLine::Blank,
                DialogLine::Muted(
                    "Enter withdrawal cooling-off delay in hours (default 24h; 1–8760).".to_owned(),
                ),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Safety Vault · Deposit (Step 2 of 2)".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input("Delay (hours)", buf, "24 (default)", text_cursor)),
                footer_hint: "[Enter] Review & confirm lock  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::VaultWithdrawAmount { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter amount in XCR to queue for time-locked withdrawal from your Safety Vault."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Safety Vault · Request Withdrawal (Step 1 of 2)".to_owned(),
                tone: Tone::Warning,
                lines,
                input: Some(text_input("Amount (XCR)", buf, "e.g. 10.00", text_cursor)),
                footer_hint: "[Enter] Next (destination)  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::VaultWithdrawDest { amount, buf, error } => {
            let mut lines = vec![
                DialogLine::KeyVal("Withdraw".to_owned(), format!("{} XCR", sanitize_untrusted_text(amount))),
                DialogLine::Blank,
                DialogLine::Muted(
                    "Destination public `address:...` (leave blank to withdraw back to your own Account)."
                        .to_owned(),
                ),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Safety Vault · Request Withdrawal (Step 2 of 2)".to_owned(),
                tone: Tone::Warning,
                lines,
                input: Some(text_input(
                    "Destination",
                    buf,
                    "blank = own Account, or address:...",
                    text_cursor,
                )),
                footer_hint: "[Enter] Review & confirm withdrawal  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::VaultCancelId { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter the pending withdrawal ID (#1, #2, ...) to cancel immediately with zero fee."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Safety Vault · Emergency Cancel".to_owned(),
                tone: Tone::Warning,
                lines,
                input: Some(text_input("Withdrawal ID", buf, "e.g. 1", text_cursor)),
                footer_hint: "[Enter] Cancel Withdrawal Immediately  ·  [Esc] Back".to_owned(),
            }
        }
        ActiveModal::ShieldVaultConfirm {
            op,
            available_bits,
            network,
            buf,
            error,
        } => {
            let mut lines = Vec::new();
            let net_clean = sanitize_untrusted_text(network);
            if is_mainnet_network(network) {
                lines.push(DialogLine::Chip(
                    Tone::Danger,
                    "MAINNET — REAL XCR (permanent value)".to_owned(),
                ));
            } else if !net_clean.is_empty() {
                lines.push(DialogLine::Chip(
                    Tone::Primary,
                    format!("PRACTICE NETWORK ({net_clean}) — test coins only"),
                ));
            }
            let (title, tone, required_phrase, summary_chip, chip_tone) = match op {
                ShieldVaultConfirmOp::ShieldDeposit { amount } => {
                    let large = is_large_send(amount, *available_bits);
                    let pct_suffix = send_balance_pct_tenths(amount, *available_bits)
                        .map(|p| format!(" ({} of your balance)", format_pct_tenths(p)))
                        .unwrap_or_default();
                    let exact = xcr_sdk::parse_decimal_xcr(amount)
                        .map(wallet_ops::format_exact_xcr)
                        .unwrap_or_else(|| format!("{} XCR", sanitize_untrusted_text(amount)));
                    lines.push(DialogLine::KeyVal(
                        "Action".to_owned(),
                        "Shield public XCR into PQ ZK Pool".to_owned(),
                    ));
                    lines.push(DialogLine::KeyVal(
                        "Amount".to_owned(),
                        format!("{exact}{pct_suffix}"),
                    ));
                    let req = if large {
                        amount.trim().to_owned()
                    } else {
                        "yes".to_owned()
                    };
                    (
                        "Review & Confirm Shield Deposit",
                        if large { Tone::Danger } else { Tone::Warning },
                        req,
                        "Moves public balance into your private PQ ZK Shielded Pool.",
                        if large { Tone::Danger } else { Tone::Warning },
                    )
                }
                ShieldVaultConfirmOp::ShieldUnshield { dest, amount } => {
                    let exact = xcr_sdk::parse_decimal_xcr(amount)
                        .map(wallet_ops::format_exact_xcr)
                        .unwrap_or_else(|| format!("{} XCR", sanitize_untrusted_text(amount)));
                    lines.push(DialogLine::KeyVal(
                        "Action".to_owned(),
                        "Unshield from PQ ZK Pool to transparent Account".to_owned(),
                    ));
                    lines.push(DialogLine::KeyVal("Amount".to_owned(), exact));
                    lines.push(DialogLine::KeyVal(
                        "Destination".to_owned(),
                        if dest.is_empty() {
                            "Your own public Account".to_owned()
                        } else {
                            sanitize_untrusted_text(dest)
                        },
                    ));
                    (
                        "Review & Confirm Unshield",
                        Tone::Warning,
                        "yes".to_owned(),
                        "Unshielded credits become publicly visible on-chain and cannot be reversed.",
                        Tone::Warning,
                    )
                }
                ShieldVaultConfirmOp::ShieldPrivateSpend { to, amount, memo } => {
                    let large = is_large_send(amount, *available_bits);
                    let exact = xcr_sdk::parse_decimal_xcr(amount)
                        .map(wallet_ops::format_exact_xcr)
                        .unwrap_or_else(|| format!("{} XCR", sanitize_untrusted_text(amount)));
                    lines.push(DialogLine::KeyVal(
                        "Action".to_owned(),
                        "Private PQ ZK Pool-to-Pool Transfer".to_owned(),
                    ));
                    lines.push(DialogLine::KeyVal("Amount".to_owned(), exact));
                    lines.push(DialogLine::Muted("Recipient:".to_owned()));
                    lines.push(DialogLine::Address(sanitize_untrusted_text(to)));
                    if !memo.is_empty() {
                        lines.push(DialogLine::KeyVal(
                            "Memo".to_owned(),
                            sanitize_untrusted_text(memo),
                        ));
                    }
                    let req = if large {
                        amount.trim().to_owned()
                    } else {
                        "yes".to_owned()
                    };
                    (
                        "Review & Confirm Private Transfer",
                        if large { Tone::Danger } else { Tone::Warning },
                        req,
                        "Private ZK transfers are final and CANNOT be reversed. Verify the address!",
                        if large { Tone::Danger } else { Tone::Warning },
                    )
                }
                ShieldVaultConfirmOp::ShieldInnocentPayment { to, amount, .. } => {
                    let large = is_large_send(amount, *available_bits);
                    let exact = xcr_sdk::parse_decimal_xcr(amount)
                        .map(wallet_ops::format_exact_xcr)
                        .unwrap_or_else(|| format!("{} XCR", sanitize_untrusted_text(amount)));
                    lines.push(DialogLine::KeyVal(
                        "Action".to_owned(),
                        "Proof of Innocence (InnocentPayment)".to_owned(),
                    ));
                    lines.push(DialogLine::KeyVal("Amount".to_owned(), exact));
                    lines.push(DialogLine::Muted("Recipient:".to_owned()));
                    lines.push(DialogLine::Address(sanitize_untrusted_text(to)));
                    let req = if large {
                        amount.trim().to_owned()
                    } else {
                        "yes".to_owned()
                    };
                    (
                        "Review & Confirm InnocentPayment",
                        if large { Tone::Danger } else { Tone::Warning },
                        req,
                        "Irreversible private ZK payment with clean-set membership proof.",
                        if large { Tone::Danger } else { Tone::Warning },
                    )
                }
                ShieldVaultConfirmOp::VaultDeposit {
                    amount,
                    delay_hours,
                } => {
                    let long_lock = *delay_hours > 48;
                    let human_dur = format_lock_duration_hours(*delay_hours);
                    let pct_suffix = send_balance_pct_tenths(amount, *available_bits)
                        .map(|p| format!(" ({} of your balance)", format_pct_tenths(p)))
                        .unwrap_or_default();
                    let exact = xcr_sdk::parse_decimal_xcr(amount)
                        .map(wallet_ops::format_exact_xcr)
                        .unwrap_or_else(|| format!("{} XCR", sanitize_untrusted_text(amount)));
                    lines.push(DialogLine::KeyVal(
                        "Action".to_owned(),
                        "Lock XCR in On-Chain Safety Vault".to_owned(),
                    ));
                    lines.push(DialogLine::KeyVal(
                        "Lock amount".to_owned(),
                        format!("{exact}{pct_suffix}"),
                    ));
                    lines.push(DialogLine::KeyVal("Cooling delay".to_owned(), human_dur.clone()));
                    let req = if long_lock {
                        "LOCK".to_owned()
                    } else {
                        "yes".to_owned()
                    };
                    let msg = if long_lock {
                        "⚠ LONG LOCK (>48h): these credits CANNOT be spent early until the cooling delay elapses!"
                    } else {
                        "Vaulted credits require waiting out the cooling delay before any withdrawal settles."
                    };
                    (
                        if long_lock {
                            "⚠ Review & Confirm Long Safety Vault Lock"
                        } else {
                            "Review & Confirm Safety Vault Deposit"
                        },
                        if long_lock {
                            Tone::Danger
                        } else {
                            Tone::Warning
                        },
                        req,
                        msg,
                        if long_lock {
                            Tone::Danger
                        } else {
                            Tone::Warning
                        },
                    )
                }
                ShieldVaultConfirmOp::VaultWithdraw { amount, dest } => {
                    let exact = xcr_sdk::parse_decimal_xcr(amount)
                        .map(wallet_ops::format_exact_xcr)
                        .unwrap_or_else(|| format!("{} XCR", sanitize_untrusted_text(amount)));
                    lines.push(DialogLine::KeyVal(
                        "Action".to_owned(),
                        "Queue Time-Locked Safety Vault Withdrawal".to_owned(),
                    ));
                    lines.push(DialogLine::KeyVal("Amount".to_owned(), exact));
                    lines.push(DialogLine::KeyVal(
                        "Destination".to_owned(),
                        if dest.is_empty() {
                            "Your own public Account".to_owned()
                        } else {
                            sanitize_untrusted_text(dest)
                        },
                    ));
                    (
                        "Review & Confirm Vault Withdrawal",
                        Tone::Warning,
                        "yes".to_owned(),
                        "Starts the vault cooling countdown. You can emergency-cancel before it matures.",
                        Tone::Warning,
                    )
                }
            };
            lines.insert(1, DialogLine::Chip(chip_tone, summary_chip.to_owned()));
            lines.insert(2, DialogLine::Blank);
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            let req_clean = sanitize_untrusted_text(&required_phrase);
            OwnedModal {
                title: title.to_owned(),
                tone: if error.is_some() { Tone::Danger } else { tone },
                lines,
                input: Some(text_input(
                    &format!("Type {req_clean}"),
                    buf,
                    &format!("{req_clean} to confirm, or press Esc to cancel"),
                    text_cursor,
                )),
                footer_hint: format!("Type '{req_clean}' + [Enter] to submit  ·  [Esc] Cancel"),
            }
        }
        // ====================================================================
        // Wave 5: Century Metal Plate & Duress PIN / Silent SOS
        // ====================================================================
        ActiveModal::CenturyPlateView { uri, plate } => {
            let mut lines = vec![
                DialogLine::Chip(
                    Tone::Warning,
                    "SECRET MATERIAL — Stamp onto fireproof metal. Tolerates up to 4 corrupted groups (RS(44,36))."
                        .to_owned(),
                ),
                DialogLine::Blank,
                DialogLine::Code(sanitize_untrusted_multiline(plate)),
                DialogLine::Blank,
                DialogLine::Muted("Compact Century URI:".to_owned()),
                DialogLine::Code(sanitize_untrusted_text(uri)),
            ];
            lines.push(DialogLine::Blank);
            lines.push(DialogLine::Muted(
                "Screen & memory buffers are volatile-wiped immediately when you close this modal."
                    .to_owned(),
            ));
            OwnedModal {
                title: "Century Metal Plate Backup (RS(44,36))".to_owned(),
                tone: Tone::Warning,
                lines,
                input: None,
                footer_hint: "[↑/↓] Scroll  ·  [Enter / Esc] Close & Wipe".to_owned(),
            }
        }
        ActiveModal::DuressSetupHub => OwnedModal {
            title: "Duress PIN (XCRENC06 Decoy) & Silent SOS".to_owned(),
            tone: Tone::Warning,
            lines: vec![
                DialogLine::Chip(
                    Tone::Primary,
                    "Plausible-deniability XCRENC06 two-slot keystore + covert Silent SOS guardian."
                        .to_owned(),
                ),
                DialogLine::Blank,
                DialogLine::Text(
                    "[1] Set / Replace Duress PIN (seals an independent decoy wallet in slot 2)"
                        .to_owned(),
                ),
                DialogLine::Text(
                    "[2] Remove Duress PIN (overwrites decoy slot with random cover bytes)"
                        .to_owned(),
                ),
                DialogLine::Text(
                    "[3] Enrol Silent SOS Guardian (generates sealed cancellation pack for decoy vault)"
                        .to_owned(),
                ),
            ],
            input: None,
            footer_hint: "Press [1], [2], or [3]  ·  [Esc] Cancel".to_owned(),
        },
        ActiveModal::DuressSetPin { buf, error, .. } => {
            let mut lines = vec![DialogLine::Muted(
                "Choose a Duress PIN/passphrase (8+ chars, different from your real passphrase). Unlocking with it opens a clean decoy wallet."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Set Duress PIN · Step 1 of 2 (XCRENC06 Decoy)".to_owned(),
                tone: Tone::Warning,
                lines,
                input: Some(secret_input(
                    "New Duress PIN",
                    buf,
                    "8+ characters (must differ from real passphrase)",
                    reveal_secret,
                )),
                footer_hint: format!(
                    "[Enter] Next (confirm Duress PIN)  ·  {reveal_hint}  ·  [Esc] Cancel"
                ),
            }
        }
        ActiveModal::DuressConfirmPin { buf, error, .. } => {
            let mut lines = vec![DialogLine::Muted(
                "Type the exact same Duress PIN again to prevent a typo from locking out your decoy wallet or Silent SOS."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Confirm Duress PIN · Step 2 of 2 (XCRENC06 Decoy)".to_owned(),
                tone: Tone::Warning,
                lines,
                input: Some(secret_input(
                    "Confirm Duress PIN",
                    buf,
                    "re-enter Duress PIN",
                    reveal_secret,
                )),
                footer_hint: format!("[Enter] Seal Decoy Slot  ·  {reveal_hint}  ·  [Esc] Cancel"),
            }
        }
        ActiveModal::ConfirmPayThisWallet {
            current_target,
            new_profile,
            new_address,
            buf,
            error,
            ..
        } => {
            let replacing_existing = current_target.is_some();
            let current_desc = current_target
                .as_deref()
                .map(sanitize_untrusted_text)
                .unwrap_or_else(|| "Unclaimed (none)".to_owned());
            let mut lines = vec![
                DialogLine::Chip(
                    if replacing_existing {
                        Tone::Warning
                    } else {
                        Tone::Primary
                    },
                    if replacing_existing {
                        "This changes where your local node sends future mining & block rewards."
                            .to_owned()
                    } else {
                        "Links this wallet as the reward destination for your local node/miner."
                            .to_owned()
                    },
                ),
                DialogLine::Blank,
                DialogLine::KeyVal("Current target".to_owned(), current_desc),
                DialogLine::KeyVal(
                    "New profile".to_owned(),
                    sanitize_untrusted_text(new_profile),
                ),
                DialogLine::Muted("New reward address:".to_owned()),
                DialogLine::Address(sanitize_untrusted_text(new_address)),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Confirm Miner Reward Target".to_owned(),
                tone: if error.is_some() {
                    Tone::Danger
                } else if replacing_existing {
                    Tone::Warning
                } else {
                    Tone::Primary
                },
                lines,
                input: Some(text_input(
                    "Type yes",
                    buf,
                    "type yes to save reward target, or press Esc to cancel",
                    text_cursor,
                )),
                footer_hint: "Type 'yes' + [Enter] to update rewards  ·  [Esc] Keep unchanged"
                    .to_owned(),
            }
        }
        ActiveModal::SilentSosPin { buf, error, .. } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter your configured Duress PIN so Silent SOS can pre-sign decoy vault cancel tickets."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Enrol Silent SOS Guardian · Step 1 of 3".to_owned(),
                tone: Tone::Warning,
                lines,
                input: Some(secret_input("Duress PIN", buf, "enter Duress PIN", reveal_secret)),
                footer_hint: format!("[Enter] Next  ·  {reveal_hint}  ·  [Esc] Cancel"),
            }
        }
        ActiveModal::SilentSosGuardianUri { buf, error, .. } => {
            let mut lines = vec![DialogLine::Muted(
                "Paste your trusted guardian's private stealth URI (`address/private:...`)."
                    .to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, sanitize_untrusted_text(err)));
            }
            OwnedModal {
                title: "Enrol Silent SOS Guardian · Step 2 of 3".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(text_input(
                    "Guardian URI",
                    buf,
                    "address/private:...",
                    text_cursor,
                )),
                footer_hint: "[Enter] Next (label)  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::SilentSosLabel { buf, .. } => OwnedModal {
            title: "Enrol Silent SOS Guardian · Step 3 of 3".to_owned(),
            tone: Tone::Primary,
            lines: vec![DialogLine::Muted(
                "Optional short label for this Silent SOS guardian (e.g. 'Alice' or 'Home Safe')."
                    .to_owned(),
            )],
            input: Some(text_input("Label", buf, "Guardian", text_cursor)),
            footer_hint: "[Enter] Generate Sealed SOS Pack  ·  [Esc] Cancel".to_owned(),
        },
    }
}

fn modal_supports_scroll(modal: &ActiveModal) -> bool {
    matches!(
        modal,
        ActiveModal::Message { .. }
            | ActiveModal::ReceiveModal { .. }
            | ActiveModal::NodeLogs { .. }
            | ActiveModal::NodeReadiness { .. }
            | ActiveModal::Profiles { .. }
            | ActiveModal::ApproveHandlePin { .. }
            | ActiveModal::PairApproveResult { .. }
            | ActiveModal::ShieldedPoolHub { .. }
            | ActiveModal::ShieldedViewingKeys { .. }
            | ActiveModal::SafetyVaultHub { .. }
            | ActiveModal::CenturyPlateView { .. }
            | ActiveModal::BackupWords { .. }
    )
}

fn modal_has_text_input(modal: &ActiveModal) -> bool {
    !matches!(
        modal,
        ActiveModal::Message { .. }
            | ActiveModal::ConfirmQuit { .. }
            | ActiveModal::CommandPalette { .. }
            | ActiveModal::ReceiveModal { .. }
            | ActiveModal::NodeLogs { .. }
            | ActiveModal::NodeReadiness { .. }
            | ActiveModal::Working { .. }
            | ActiveModal::SelectNetwork { .. }
            | ActiveModal::PairChoose { .. }
            | ActiveModal::PairApproveResult { .. }
            | ActiveModal::ShieldedPoolHub { .. }
            | ActiveModal::ShieldedViewingKeys { .. }
            | ActiveModal::SafetyVaultHub { .. }
            | ActiveModal::CenturyPlateView { .. }
            | ActiveModal::DuressSetupHub
    )
}

fn modal_supports_reveal(modal: &ActiveModal) -> bool {
    matches!(
        modal,
        ActiveModal::Unlock { .. }
            | ActiveModal::NewPinFirst { .. }
            | ActiveModal::NewPinConfirm { .. }
            | ActiveModal::BackupSpotCheck { .. }
            | ActiveModal::RestoreWords { .. }
            | ActiveModal::VerifyBackup { .. }
            | ActiveModal::SecurityConfirm { .. }
            | ActiveModal::PairApproveWords { .. }
            | ActiveModal::PairReceiveConfirm { .. }
            | ActiveModal::PairReceivePin { .. }
            | ActiveModal::DuressSetPin { .. }
            | ActiveModal::DuressConfirmPin { .. }
            | ActiveModal::SilentSosPin { .. }
    )
}

/// Steps the active modal via the pure zero-I/O [`ModalMachine`] and interprets any resulting
/// [`ModalEffect`] (network switch, profile switch, watch-only open, or 16 MiB background job).
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_modal_key(
    key: Key,
    app: &mut AppState,
    layout: &Layout,
    snap: &LiveSnapshot,
    auto_cutover_armed: bool,
    cmd_tx: &TelemetrySender,
    action_tx: &ActionTx,
) {
    let Some(modal) = app.modal.take() else {
        return;
    };

    // `Ctrl+R` toggles secret visibility on passphrase / recovery-word / PIN modals:
    if key == Key::CtrlR && modal_supports_reveal(&modal) {
        app.input_reveal = !app.input_reveal;
        app.modal = Some(modal);
        return;
    }

    // Vertical modal scrolling (`↑`/`↓`/`PgUp`/`PgDn`, plus `Home`/`End` on read-only modals):
    if modal_supports_scroll(&modal) {
        let has_input = modal_has_text_input(&modal);
        match key {
            Key::Up => {
                app.modal_scroll = app.modal_scroll.saturating_sub(1);
                app.modal = Some(modal);
                return;
            }
            Key::Down => {
                app.modal_scroll = app.modal_scroll.saturating_add(1);
                app.modal = Some(modal);
                return;
            }
            Key::PageUp => {
                app.modal_scroll = app.modal_scroll.saturating_sub(10);
                app.modal = Some(modal);
                return;
            }
            Key::PageDown => {
                app.modal_scroll = app.modal_scroll.saturating_add(10);
                app.modal = Some(modal);
                return;
            }
            Key::Home if !has_input => {
                app.modal_scroll = 0;
                app.modal = Some(modal);
                return;
            }
            Key::End if !has_input => {
                app.modal_scroll = usize::MAX / 2;
                app.modal = Some(modal);
                return;
            }
            _ => {}
        }
    }

    let existing_profiles = if matches!(modal, ActiveModal::ChooseHandle { .. }) {
        wallet_ops::list_wallet_profiles(layout)
    } else {
        Vec::new()
    };
    let has_active_wallet = matches!(
        modal,
        ActiveModal::ChooseHandle { .. } | ActiveModal::RestoreWords { .. }
    ) && wallet_ops::has_active_wallet(layout);
    let is_watch_only = matches!(modal, ActiveModal::Unlock { .. })
        && wallet_ops::is_active_profile_watch_only(layout);

    let (own_addresses, known_contacts) = if matches!(modal, ActiveModal::SendCancelWindow { .. }) {
        let mut own = Vec::new();
        let active_addr = app.active_account_address_display();
        if !active_addr.is_empty() {
            own.push(active_addr);
        }
        if let Some(ref s) = app.session {
            let pay = xcr_sdk::format_payable_address(&s.address);
            if !own.contains(&pay) {
                own.push(pay);
            }
            if let Some(handle) = wallet_ops::active_handle_badge_for_role(layout, s.role) {
                let first_tok = handle.split_whitespace().next().unwrap_or("");
                if !first_tok.is_empty() {
                    own.push(first_tok.to_owned());
                }
            }
        }
        let mut contacts = Vec::new();
        if let Some(ref s) = app.session
            && let Ok(pins) = wallet_ops::list_handle_pins(layout, &s.pin)
        {
            for p in pins {
                contacts.push(format!("@{}.xcr", p.normalized_name));
                if !p.owner_hex.is_empty() {
                    contacts.push(format!("address:{}", p.owner_hex));
                }
            }
        }
        (own, contacts)
    } else {
        (Vec::new(), Vec::new())
    };

    let prev_disc = std::mem::discriminant(&modal);
    let session_pin_owned = app.session.as_ref().map(|s| s.pin.clone());
    let session_seed_owned = app.session.as_ref().map(|s| s.seed.clone());
    let session_role = app
        .session
        .as_ref()
        .map_or(wallet_ops::SlotRole::Alone, |s| s.role);
    let active_profile = wallet_ops::active_profile_name(layout);
    let active_handle = app
        .session
        .as_ref()
        .and_then(|s| wallet_ops::active_handle_badge_for_role(layout, s.role));
    let network_name = layout.network_name().to_owned();
    let ctx = ModalContext {
        has_active_wallet,
        is_watch_only,
        existing_profiles: &existing_profiles,
        active_profile: &active_profile,
        active_handle: active_handle.as_deref(),
        network: &network_name,
        session_pin: session_pin_owned.as_ref(),
        session_seed: session_seed_owned.as_ref(),
        session_role,
        available_bits: app.last_known_balance_bits,
        own_addresses: &own_addresses,
        known_contacts: &known_contacts,
    };

    let transition = ModalMachine::step(modal, key, &ctx, &mut app.input_cursor);
    let switched = transition
        .next_modal
        .as_ref()
        .is_none_or(|next| std::mem::discriminant(next) != prev_disc);
    if switched {
        app.reset_modal_ui();
    } else if let Some(ActiveModal::CommandPalette { selected, filter }) = &transition.next_modal {
        // Keep the exact rendered line of `selected` centered inside CommandPalette viewport:
        let exact_row = palette_selected_line_index(filter, *selected);
        app.modal_scroll = exact_row.saturating_sub(6);
    }
    app.modal = transition.next_modal;
    if transition.left_sensitive {
        app.mark_sensitive_wipe();
    }

    match transition.effect {
        ModalEffect::None => {}
        ModalEffect::ConfirmQuitNow => {
            app.clear_sensitive_state();
            app.should_quit = true;
        }
        ModalEffect::TriggerPaletteAction(code) => {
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
        ModalEffect::RefreshNodeLogs => {
            enqueue_working_job(
                app,
                action_tx,
                "Refreshing Node Logs",
                "Reading sanitized node.log tail…",
                ActionJobKind::NodeLogs {
                    layout: layout.clone(),
                },
            );
        }
        ModalEffect::SwitchNetwork {
            choice,
            was_running,
        } => {
            let (res, label) = match choice {
                NetworkChoice::Named(net) => (layout.set_network_name(net), net),
                NetworkChoice::Auto => (layout.set_network_auto(), "auto (cutover armed)"),
                NetworkChoice::PinnedTestnet => (layout.pin_testnet(), "testnet-pinned"),
            };
            app.modal = Some(match res {
                Ok(()) => {
                    app.last_network_name = layout.network_name();
                    let next_epoch = app.bump_session_epoch();
                    if app.watch_only {
                        let empty = ZeroizingPassphrase::new(String::new());
                        if let Ok((text, addr)) = open_identity_label(layout, &empty) {
                            app.who = Identity::Open { text };
                            app.watch_address = Some(addr);
                            app.wallet_security = WalletSecurityStatus {
                                signature_scheme: map_signature_scheme(
                                    wallet_ops::active_account_scheme(layout),
                                ),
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
                    } else if let Some(session) = app.session.as_mut() {
                        // C3 & H3: Derive new network address from cached seed with ZERO Argon2id.
                        let (text, addr) =
                            derive_identity_from_seed(layout, &session.seed, session.role);
                        session.address = addr;
                        session.stealth_cursor = None;
                        let role = session.role;
                        let seed_clone = session.seed.clone();
                        app.who = Identity::Open { text };
                        app.wallet_security = refresh_local_wallet_security(
                            layout,
                            role,
                            &WalletSecurityStatus::default(),
                        );
                        cmd_tx.send(WorkerCmd::ResetWallet {
                            session_epoch: next_epoch,
                            wallet: Some(TrackedWallet::Unlocked {
                                address: addr,
                                seed: seed_clone,
                                role,
                                stealth_cursor: None,
                            }),
                        });
                    } else {
                        app.wallet_security = WalletSecurityStatus::default();
                        cmd_tx.send(WorkerCmd::ResetWallet {
                            session_epoch: next_epoch,
                            wallet: None,
                        });
                    }
                    cmd_tx.send(WorkerCmd::Refresh);
                    let mut lines = vec![DialogLine::Chip(
                        Tone::Success,
                        format!("Network updated to {label}."),
                    )];
                    if was_running {
                        lines.push(DialogLine::Blank);
                        lines.push(DialogLine::Text(
                            "Stop [2] and Start [1] the running miner/node to switch its active mesh."
                                .to_owned(),
                        ));
                    }
                    ActiveModal::Message {
                        title: "Network Updated".to_owned(),
                        tone: Tone::Success,
                        lines,
                    }
                }
                Err(err) => ActiveModal::Message {
                    title: "Switch Network".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            });
        }
        ModalEffect::OpenWatchOnlyProfile { after } => {
            let empty = ZeroizingPassphrase::new(String::new());
            if let Ok((text, address)) = open_identity_label(layout, &empty) {
                let next_epoch = app.bump_session_epoch();
                app.who = Identity::Open { text };
                app.session = None;
                app.watch_only = true;
                app.watch_address = Some(address);
                app.wallet_security = WalletSecurityStatus {
                    signature_scheme: map_signature_scheme(wallet_ops::active_account_scheme(
                        layout,
                    )),
                    ..WalletSecurityStatus::default()
                };
                cmd_tx.send(WorkerCmd::ResetWallet {
                    session_epoch: next_epoch,
                    wallet: Some(TrackedWallet::WatchOnly { address }),
                });
                cmd_tx.send(WorkerCmd::Refresh);
                execute_wallet_action(after, app, layout, cmd_tx, action_tx);
            }
        }
        ModalEffect::SwitchProfile { target } => {
            match wallet_ops::switch_wallet_profile(layout, &target) {
                Ok(switched) => {
                    app.lock_wallet(layout, cmd_tx);
                    if wallet_ops::is_active_profile_watch_only(layout) {
                        let empty = ZeroizingPassphrase::new(String::new());
                        if let Ok((text, addr)) = open_identity_label(layout, &empty) {
                            let next_epoch = app.bump_session_epoch();
                            app.who = Identity::Open { text };
                            app.watch_only = true;
                            app.watch_address = Some(addr);
                            app.wallet_security = WalletSecurityStatus {
                                signature_scheme: map_signature_scheme(
                                    wallet_ops::active_account_scheme(layout),
                                ),
                                ..WalletSecurityStatus::default()
                            };
                            cmd_tx.send(WorkerCmd::ResetWallet {
                                session_epoch: next_epoch,
                                wallet: Some(TrackedWallet::WatchOnly { address: addr }),
                            });
                            cmd_tx.send(WorkerCmd::Refresh);
                            app.modal = Some(ActiveModal::Message {
                                title: "Watch-Only Profile Active".to_owned(),
                                tone: Tone::Success,
                                lines: vec![DialogLine::Chip(
                                    Tone::Success,
                                    format!(
                                        "Switched to watch-only profile '{}' (zero spending keys on disk).",
                                        sanitize_untrusted_text(&switched)
                                    ),
                                )],
                            });
                            return;
                        }
                    }
                    app.watch_only = false;
                    app.watch_address = None;
                    cmd_tx.send(WorkerCmd::Refresh);
                    app.modal = Some(ActiveModal::Unlock {
                        buf: SecretInputBuf::passphrase(),
                        error: Some(format!(
                            "Switched to profile '{}'. Unlock to continue.",
                            sanitize_untrusted_text(&switched)
                        )),
                        after: PendingWalletAction::None,
                    });
                }
                Err(err) => {
                    app.modal = Some(ActiveModal::Profiles {
                        profiles: wallet_ops::list_wallet_profiles(layout),
                        active: wallet_ops::active_profile_name(layout),
                        buf: String::new(),
                        error: Some(sanitize_untrusted_text(&err)),
                    });
                }
            }
        }
        ModalEffect::DispatchJob {
            title,
            detail,
            spec,
        } => {
            let job_kind = match spec {
                ModalJobSpec::Unlock { pin, after } => ActionJobKind::Unlock {
                    layout: layout.clone(),
                    pin,
                    after,
                },
                ModalJobSpec::VerifyBackup { pin, phrase } => ActionJobKind::VerifyBackup {
                    layout: layout.clone(),
                    pin,
                    phrase,
                },
                ModalJobSpec::RestoreWallet {
                    words,
                    pin,
                    replace,
                } => ActionJobKind::RestoreWallet {
                    layout: layout.clone(),
                    words,
                    pin,
                    replace,
                },
                ModalJobSpec::CreateWallet {
                    desired_handle,
                    pin,
                    replace,
                } => ActionJobKind::CreateWallet {
                    layout: layout.clone(),
                    desired_handle,
                    pin,
                    replace,
                },
                ModalJobSpec::SendPayment {
                    pin,
                    recipient,
                    amount,
                    memo,
                    allow_public,
                    direct_stealth,
                } => ActionJobKind::SendPayment {
                    layout: layout.clone(),
                    pin,
                    recipient,
                    amount,
                    memo,
                    allow_public,
                    direct_stealth,
                },
                ModalJobSpec::RotatePqKey { pin } => ActionJobKind::RotatePqKey {
                    layout: layout.clone(),
                    pin,
                },
                ModalJobSpec::RegisterEscapeKey {
                    pin,
                    escape_signed_only,
                } => ActionJobKind::RegisterEscapeKey {
                    layout: layout.clone(),
                    pin,
                    escape_signed_only,
                },
                ModalJobSpec::RotateWithEscapeKey { pin, scheme } => {
                    ActionJobKind::RotateWithEscapeKey {
                        layout: layout.clone(),
                        pin,
                        scheme,
                    }
                }
                ModalJobSpec::RegisterStatelessGuardian { pin } => {
                    ActionJobKind::RegisterStatelessGuardian {
                        layout: layout.clone(),
                        pin,
                    }
                }
                ModalJobSpec::ApproveHandlePin { pin, handle } => ActionJobKind::ApproveHandlePin {
                    layout: layout.clone(),
                    pin,
                    handle,
                },
                ModalJobSpec::PairApprove {
                    pin,
                    request_uri,
                    six_words,
                    full_seed,
                } => ActionJobKind::PairApprove {
                    layout: layout.clone(),
                    pin,
                    request_uri,
                    six_words,
                    full_seed,
                },
                ModalJobSpec::PairComplete {
                    receiver,
                    bundle_uri,
                    confirm_words,
                    pin,
                } => ActionJobKind::PairComplete {
                    layout: layout.clone(),
                    receiver,
                    bundle_uri,
                    confirm_words,
                    expected_sender: None,
                    desired_profile: None,
                    pin,
                },
                ModalJobSpec::SendCancellablePayment {
                    seed,
                    role,
                    recipient,
                    amount,
                    window_secs,
                } => ActionJobKind::SendCancellablePayment {
                    layout: layout.clone(),
                    seed,
                    role,
                    recipient,
                    amount,
                    window_secs,
                },
                ModalJobSpec::ShieldDeposit { seed, role, amount } => {
                    ActionJobKind::ShieldDeposit {
                        layout: layout.clone(),
                        seed,
                        role,
                        amount,
                    }
                }
                ModalJobSpec::ShieldUnshield {
                    seed,
                    role,
                    dest,
                    amount,
                } => ActionJobKind::ShieldUnshield {
                    layout: layout.clone(),
                    seed,
                    role,
                    dest,
                    amount,
                },
                ModalJobSpec::ShieldPrivateSpend {
                    seed,
                    role,
                    to,
                    amount,
                    memo,
                } => ActionJobKind::ShieldPrivateSpend {
                    layout: layout.clone(),
                    seed,
                    role,
                    to,
                    amount,
                    memo,
                },
                ModalJobSpec::ShieldInnocentPayment {
                    seed,
                    role,
                    to,
                    amount,
                    clean_set_hex,
                } => ActionJobKind::ShieldInnocentPayment {
                    layout: layout.clone(),
                    seed,
                    role,
                    to,
                    amount,
                    clean_set_hex,
                },
                ModalJobSpec::VaultDeposit {
                    seed,
                    role,
                    amount,
                    delay_hours,
                } => ActionJobKind::VaultDeposit {
                    layout: layout.clone(),
                    seed,
                    role,
                    amount,
                    delay_hours,
                },
                ModalJobSpec::VaultWithdraw {
                    seed,
                    role,
                    dest,
                    amount,
                } => ActionJobKind::VaultWithdraw {
                    layout: layout.clone(),
                    seed,
                    role,
                    dest,
                    amount,
                },
                ModalJobSpec::VaultCancel {
                    seed,
                    role,
                    withdrawal_id,
                } => ActionJobKind::VaultCancel {
                    layout: layout.clone(),
                    seed,
                    role,
                    withdrawal_id,
                },
                ModalJobSpec::ExportCenturyPlate { pin } => ActionJobKind::ExportCenturyPlate {
                    layout: layout.clone(),
                    pin,
                },
                ModalJobSpec::SetDuressPin {
                    real_pin,
                    duress_pin,
                } => ActionJobKind::SetDuressPin {
                    layout: layout.clone(),
                    real_pin,
                    duress_pin,
                },
                ModalJobSpec::RemoveDuressPin { real_pin } => ActionJobKind::RemoveDuressPin {
                    layout: layout.clone(),
                    real_pin,
                },
                ModalJobSpec::PayThisWallet { pin } => ActionJobKind::PayThisWallet {
                    layout: layout.clone(),
                    pin,
                },
                ModalJobSpec::EnrolSilentSos {
                    real_pin,
                    duress_pin,
                    guardian_uri,
                    label,
                } => ActionJobKind::EnrolSilentSos {
                    layout: layout.clone(),
                    real_pin,
                    duress_pin,
                    guardian_uri,
                    label,
                },
            };
            enqueue_working_job(app, action_tx, title, detail, job_kind);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::time::Duration;
    use xcr_console_node::TempLayout;
    use xcr_console_sys::is_unsafe_terminal_char;
    use xcr_console_ui::{AccountSignatureScheme, AppTab, GuardianDisplayStatus};
    use xcr_console_wallet::SlotRole;

    use crate::modal_machine::edit_text_buffer;
    use crate::state::SecurityConfirmOp;
    use crate::worker::{StopSignal, spawn_action_worker, telemetry_channel};

    #[test]
    fn text_buffer_handles_typing_and_backspace_cleanly() {
        let mut buf = String::new();
        assert!(edit_text_buffer(&mut buf, Key::Char('a'), 4));
        assert!(edit_text_buffer(&mut buf, Key::Char('b'), 4));
        assert!(edit_text_buffer(&mut buf, Key::Backspace, 4));
        assert_eq!(buf, "a");
        assert!(!edit_text_buffer(&mut buf, Key::Char('\x07'), 4));
        assert!(!edit_text_buffer(&mut buf, Key::Char('\u{202e}'), 4));
        assert!(!edit_text_buffer(&mut buf, Key::Char('\u{2066}'), 4));
        assert!(!edit_text_buffer(&mut buf, Key::Char('\u{061c}'), 4));
        assert!(!edit_text_buffer(&mut buf, Key::Char('\u{e0041}'), 4));
    }

    #[test]
    fn profiles_verify_backup_modals_and_open_identity_badge_work() {
        let tmp = TempLayout::new("modal-profiles");
        let created = wallet_ops::create_profile_wallet(
            &tmp.layout,
            Some("@sam.xcr"),
            "modal-passphrase1",
            false,
        )
        .unwrap();
        let pin = ZeroizingPassphrase::new("modal-passphrase1".to_owned());
        let (label, _) = open_identity_label(&tmp.layout, &pin).unwrap();
        assert!(label.starts_with("@sam.xcr (pending auto-claim) · profile: sam\n"));
        assert!(label.ends_with(&created.address));

        let prof_modal = ActiveModal::Profiles {
            profiles: wallet_ops::list_wallet_profiles(&tmp.layout),
            active: wallet_ops::active_profile_name(&tmp.layout),
            buf: String::new(),
            error: None,
        };
        let built_prof = build_modal_view(&prof_modal, false, None);
        assert!(built_prof.title.contains("Profiles"));
        assert!(built_prof.input.is_some());

        let verify_modal = ActiveModal::VerifyBackup {
            buf: SecretInputBuf::from_secret_str(&created.words, 1024),
            error: None,
        };
        let built_verify = build_modal_view(&verify_modal, false, None);
        assert!(built_verify.title.contains("Verify"));
        let verify_inp = built_verify.input.as_ref().expect("verify input");
        assert!(verify_inp.secret, "VerifyBackup input must be masked");
        assert_ne!(verify_inp.value, created.words);

        let restore_modal = ActiveModal::RestoreWords {
            buf: SecretInputBuf::from_secret_str(&created.words, 512),
            error: None,
        };
        let built_restore = build_modal_view(&restore_modal, false, None);
        assert!(built_restore.title.contains("Restore"));
        let restore_inp = built_restore.input.as_ref().expect("restore input");
        assert!(restore_inp.secret, "RestoreWords input must be masked");
        assert_ne!(restore_inp.value, created.words);

        // Ctrl+R reveal mode exposes text cleanly while keeping OwnedInput zeroized on Drop:
        let revealed_restore = build_modal_view(&restore_modal, true, None);
        let rev_inp = revealed_restore.input.as_ref().expect("revealed input");
        assert!(!rev_inp.secret);
        assert_eq!(rev_inp.value, created.words);
    }

    #[test]
    fn payment_result_modal_sanitizes_hostile_receipt_and_error_output() {
        let hostile_ok =
            "Sent \x1b]52;c;cHduZWQ=\x07\x1b[31mprivately\x1b[0m\u{202e}\u{2066}\u{e0041}.\nspoof";
        let modal_ok = payment_result_modal(Ok(hostile_ok.to_owned()));
        let ActiveModal::Message { tone, lines, .. } = &modal_ok else {
            panic!("expected Message modal");
        };
        assert_eq!(*tone, Tone::Success);
        let Some(DialogLine::Chip(chip_tone, text)) = lines.first() else {
            panic!("expected Chip line");
        };
        assert_eq!(*chip_tone, Tone::Success);
        assert_eq!(text, "Sent privately. spoof");
        assert!(!text.chars().any(is_unsafe_terminal_char));

        let hostile_refusal = "\x1b]8;;https://evil.example\x07The node refused: \u{202e}\x1bP+q\x1b\\insufficient\u{009b}31m";
        let modal_warn = payment_result_modal(Ok(hostile_refusal.to_owned()));
        let ActiveModal::Message { tone, lines, .. } = &modal_warn else {
            panic!("expected Message modal");
        };
        assert_eq!(*tone, Tone::Warning);
        let Some(DialogLine::Chip(_, warn_text)) = lines.first() else {
            panic!("expected Chip line");
        };
        assert_eq!(warn_text, "The node refused: insufficient");
        assert!(!warn_text.chars().any(is_unsafe_terminal_char));

        let hostile_err = "\x1b[2J\x1b[H\u{202e}rpc timeout\u{e007f}";
        let modal_err = payment_result_modal(Err(hostile_err.to_owned()));
        let ActiveModal::Message { tone, lines, .. } = &modal_err else {
            panic!("expected Message modal");
        };
        assert_eq!(*tone, Tone::Danger);
        let Some(DialogLine::Text(err_text)) = lines.first() else {
            panic!("expected Text line");
        };
        assert_eq!(err_text, "rpc timeout");
        assert!(!err_text.chars().any(is_unsafe_terminal_char));
    }

    #[test]
    fn pq_escape_and_guardian_modals_sanitize_untrusted_text_and_mask_security_confirm_secrets() {
        let hostile_addr = "\x1b]52;c;pwn\x07address:deadbeef\u{202e}\u{e0041}";
        let hostile_err = "\x1b[31mnode error\x1b[0m\u{202e}\u{2066}";
        let sec = WalletSecurityStatus {
            signature_scheme: AccountSignatureScheme::SlhDsa256s,
            key_rotated: true,
            rotated_account_address: Some("\x1b[32maddress:cafebabe\x1b[0m".to_owned()),
            escape_key_registered: true,
            escape_signed_only: false,
            guardian: GuardianDisplayStatus::StatelessSlhDsa256s {
                label: Some("\x1b]0;spoof\x07yubikey\u{202e}".to_owned()),
            },
        };

        let pq_view = build_modal_view(
            &ActiveModal::PqKeyRotation {
                account_address: hostile_addr.to_owned(),
                security: sec.clone(),
                buf: "\x1b[31mslh-dsa-256s".to_owned(),
                error: Some(hostile_err.to_owned()),
            },
            false,
            None,
        );
        assert!(pq_view.title.contains("SLH-DSA-256s"));
        let pq_inp = pq_view.input.as_ref().expect("pq input");
        assert!(!pq_inp.value.chars().any(is_unsafe_terminal_char));

        let esc_view = build_modal_view(
            &ActiveModal::EscapeKeyRecovery {
                account_address: hostile_addr.to_owned(),
                security: sec.clone(),
                buf: "rotate-slh-dsa-256s".to_owned(),
                error: Some(hostile_err.to_owned()),
            },
            false,
            None,
        );
        assert!(esc_view.title.contains("Escape-Key"));

        let guard_view = build_modal_view(
            &ActiveModal::StatelessGuardian {
                account_address: hostile_addr.to_owned(),
                guardian: sec.guardian.clone(),
                buf: "rotate-stateless".to_owned(),
                error: Some(hostile_err.to_owned()),
            },
            false,
            None,
        );
        assert!(guard_view.title.contains("Stateless Guardian"));

        let confirm_view = build_modal_view(
            &ActiveModal::SecurityConfirm {
                title: "\x1b[31mAuthorize\u{202e}".to_owned(),
                summary: "\x1b]52;c;evil\x07Rotate key".to_owned(),
                buf: SecretInputBuf::from_secret_str("ultra-secret-pass", 256),
                error: Some(hostile_err.to_owned()),
                op: SecurityConfirmOp::RotatePqKey,
            },
            false,
            None,
        );
        assert!(!confirm_view.title.chars().any(is_unsafe_terminal_char));
        let confirm_inp = confirm_view.input.as_ref().expect("confirm input");
        assert!(confirm_inp.secret);
        assert_ne!(confirm_inp.value, "ultra-secret-pass");
        assert_eq!(confirm_inp.value.len(), "ultra-secret-pass".len());
    }

    #[test]
    fn closing_sensitive_modals_triggers_needs_sensitive_wipe_and_clears_buffers() {
        let tmp = TempLayout::new("modal-sensitive-wipe");
        let stop = StopSignal::new();
        let (tx, _rx) = telemetry_channel(stop.clone());
        let (action_tx, _action_rx, mut action_guard) = spawn_action_worker(stop).unwrap();

        // 1. Escaping Unlock modal flags sensitive wipe:
        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);
        let mut unlock_buf = SecretInputBuf::passphrase();
        for ch in "my-secret-pw".chars() {
            assert!(unlock_buf.edit(Key::Char(ch)));
        }
        app.modal = Some(ActiveModal::Unlock {
            buf: unlock_buf,
            error: None,
            after: PendingWalletAction::None,
        });
        app.needs_sensitive_wipe = false;

        let snap = LiveSnapshot::empty("testnet".to_owned());

        // Typing inside Unlock stays on Unlock (no unnecessary wipe per keystroke):
        handle_modal_key(
            Key::Char('!'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(!app.needs_sensitive_wipe);
        assert!(matches!(app.modal, Some(ActiveModal::Unlock { .. })));

        // Closing Unlock via Esc triggers sensitive wipe:
        handle_modal_key(
            Key::Esc,
            &mut app,
            &tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(app.modal.is_none());
        assert!(
            app.needs_sensitive_wipe,
            "closing Unlock modal must trigger sensitive wipe"
        );

        // 2. Advancing BackupWords with "yes" + Enter transitions to 2-word BackupSpotCheck and flags sensitive wipe:
        let created = wallet_ops::create_wallet(&tmp.layout, "wipe-test-pass1", false).unwrap();
        app.needs_sensitive_wipe = false;
        app.modal = Some(ActiveModal::BackupWords {
            created,
            buf: "yes".to_owned(),
            reminded: false,
        });
        handle_modal_key(
            Key::Enter,
            &mut app,
            &tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(matches!(
            app.modal,
            Some(ActiveModal::BackupSpotCheck { .. })
        ));
        assert!(
            app.needs_sensitive_wipe,
            "leaving BackupWords modal must trigger sensitive wipe"
        );

        // 3. Closing VerifyBackup, RestoreWords, SendConfirm, PqKeyRotation, EscapeKeyRecovery,
        //    StatelessGuardian, and SecurityConfirm via Esc all flag sensitive wipe:
        let sensitive_modals: Vec<ActiveModal> = vec![
            ActiveModal::VerifyBackup {
                buf: SecretInputBuf::from_secret_str("word1 word2", 1024),
                error: None,
            },
            ActiveModal::RestoreWords {
                buf: SecretInputBuf::from_secret_str("word1 word2", 512),
                error: None,
            },
            ActiveModal::SendConfirm {
                to: "@bob.xcr".to_owned(),
                amount: "1.00".to_owned(),
                memo: "private payroll".to_owned(),
                cancel_window_secs: None,
                available_bits: Some(10 * 1_000_000_000_000),
                network: "testnet".to_owned(),
                self_send_warning: false,
                lookalike_warning: None,
                buf: String::new(),
                error: None,
            },
            ActiveModal::PqKeyRotation {
                account_address: "address:abcd".to_owned(),
                security: WalletSecurityStatus::default(),
                buf: "slh-dsa-256s".to_owned(),
                error: None,
            },
            ActiveModal::EscapeKeyRecovery {
                account_address: "address:abcd".to_owned(),
                security: WalletSecurityStatus::default(),
                buf: "register".to_owned(),
                error: None,
            },
            ActiveModal::StatelessGuardian {
                account_address: "address:abcd".to_owned(),
                guardian: GuardianDisplayStatus::None,
                buf: "register".to_owned(),
                error: None,
            },
            ActiveModal::SecurityConfirm {
                title: "Confirm".to_owned(),
                summary: "Authorize".to_owned(),
                buf: SecretInputBuf::from_secret_str("confirm-secret-pw", 256),
                error: None,
                op: SecurityConfirmOp::RotatePqKey,
            },
        ];
        for modal in sensitive_modals {
            app.needs_sensitive_wipe = false;
            app.modal = Some(modal);
            handle_modal_key(
                Key::Esc,
                &mut app,
                &tmp.layout,
                &snap,
                true,
                &tx,
                &action_tx,
            );
            assert!(app.modal.is_none());
            assert!(app.needs_sensitive_wipe);
        }

        action_tx.request_stop();
        assert!(action_guard.wait_and_join_bounded(Duration::from_millis(250)));
    }

    #[test]
    fn unlock_modal_caches_session_once_and_network_switch_preserves_decoy_isolation() {
        let tmp = TempLayout::new("modal-unlock-decoy");
        let real_pass = "real-modal-pass-12";
        let decoy_pin = "decoy-modal-pin-99";
        let _real = wallet_ops::create_profile_wallet(
            &tmp.layout,
            Some("@secretowner.xcr"),
            real_pass,
            false,
        )
        .unwrap();
        let wallet_path = wallet_ops::active_wallet_path(&tmp.layout);
        let sealed = xcr_secrets::read_owner_only_file(&wallet_path).unwrap();
        let mut decoy_raw = xcr_sdk::new_master_seed();
        let paired = xcr_sdk::set_decoy(&sealed, real_pass, &decoy_raw, decoy_pin).unwrap();
        xcr_secrets::zeroize_bytes(&mut decoy_raw);
        xcr_secrets::write_owner_only_file(&wallet_path, &paired).unwrap();

        let stop = StopSignal::new();
        let (tx, rx) = telemetry_channel(stop.clone());
        let (action_tx, action_rx, mut action_guard) = spawn_action_worker(stop).unwrap();
        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);
        app.needs_sensitive_wipe = false;

        let snap = LiveSnapshot::empty("testnet".to_owned());

        // Type decoy PIN into Unlock modal and hit Enter -> dispatches off main thread!
        for ch in decoy_pin.chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut app,
                &tmp.layout,
                &snap,
                true,
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(
            Key::Enter,
            &mut app,
            &tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(app.is_working(), "Argon2id unlock must run off UI thread");
        assert!(
            app.needs_sensitive_wipe,
            "leaving Unlock modal must flag wipe"
        );

        let unlock_res = action_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("unlock result from 16 MiB worker");
        app.apply_action_result(unlock_res, &tmp.layout, &tx, &action_tx);

        assert!(app.modal.is_none());
        let session = app.session.as_ref().expect("cached unlocked session");
        assert_eq!(session.role, SlotRole::Decoy);
        assert_eq!(session.stealth_cursor, None);
        let Identity::Open { ref text } = app.who else {
            panic!("expected Identity::Open");
        };
        assert!(
            !text.contains("@secretowner.xcr"),
            "decoy dashboard header must NEVER leak real handle: {text}"
        );
        assert!(matches!(
            rx.try_recv(),
            Some(WorkerCmd::ResetWallet {
                wallet: Some(TrackedWallet::Unlocked {
                    role: SlotRole::Decoy,
                    stealth_cursor: None,
                    ..
                }),
                ..
            })
        ));
        assert!(matches!(rx.try_recv(), Some(WorkerCmd::Refresh)));

        // Switch network to devnet using cached seed (zero Argon2id) and verify decoy isolation holds:
        app.modal = Some(ActiveModal::SelectNetwork {
            current: "testnet".to_owned(),
            was_running: false,
            auto_cutover_armed: true,
            testnet_pinned: false,
        });
        handle_modal_key(
            Key::Char('3'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        let Identity::Open { ref text } = app.who else {
            panic!("expected Identity::Open after network switch");
        };
        assert!(
            !text.contains("@secretowner.xcr"),
            "decoy header after network switch must NEVER leak real handle: {text}"
        );
        assert!(matches!(
            rx.try_recv(),
            Some(WorkerCmd::ResetWallet {
                wallet: Some(TrackedWallet::Unlocked {
                    role: SlotRole::Decoy,
                    stealth_cursor: None,
                    ..
                }),
                ..
            })
        ));

        action_tx.request_stop();
        assert!(action_guard.wait_and_join_bounded(Duration::from_millis(250)));
    }

    #[test]
    fn tui_tofu_handle_pin_v2_pairing_scoped_sas_and_direct_stealth_send_modal_work_end_to_end() {
        let src_tmp = TempLayout::new("modal-pair-src");
        let dst_tmp = TempLayout::new("modal-pair-dst");
        let src_pass = "source-pair-pass-99";
        let _w =
            wallet_ops::create_profile_wallet(&src_tmp.layout, Some("@alice.xcr"), src_pass, false)
                .unwrap();
        let src_pin = ZeroizingPassphrase::new(src_pass.to_owned());
        let (seed, role, payable, addr) =
            wallet_ops::unlock_active_wallet(&src_tmp.layout, &src_pin).unwrap();

        let stop = StopSignal::new();
        let (tx, _rx) = telemetry_channel(stop.clone());
        let (action_tx, action_rx, mut action_guard) = spawn_action_worker(stop).unwrap();

        let mut src_app = AppState::new(&src_tmp.layout, AppTab::Wallet);
        src_app.unlock_with_session(&src_tmp.layout, src_pin, seed, role, &payable, addr, &tx);
        src_app.modal = None;

        let snap = xcr_console_node::LiveSnapshot::empty("testnet".to_owned());

        // 1. Direct Stealth (IFR-10) option in SendConfirm modal (with fee/total/after-send display):
        src_app.modal = Some(ActiveModal::SendConfirm {
            to: "stealth:@bob.xcr".to_owned(),
            amount: "1.25".to_owned(),
            memo: "private coffee".to_owned(),
            cancel_window_secs: None,
            available_bits: Some(10 * 1_000_000_000_000),
            network: "testnet".to_owned(),
            self_send_warning: false,
            lookalike_warning: None,
            buf: String::new(),
            error: None,
        });
        let stealth_view = build_modal_view(src_app.modal.as_ref().unwrap(), false, None);
        assert!(
            stealth_view.lines.iter().any(|l| matches!(
                l,
                DialogLine::KeyVal(k, v) if k == "Route" && v.contains("IFR-10")
            )),
            "SendConfirm must show Direct Stealth IFR-10 route"
        );
        assert!(
            stealth_view
                .lines
                .iter()
                .any(|l| matches!(l, DialogLine::KeyVal(k, _) if k == "Est. fee")),
            "SendConfirm must show estimated fee"
        );
        assert!(
            stealth_view
                .lines
                .iter()
                .any(|l| matches!(l, DialogLine::KeyVal(k, _) if k == "Total debit")),
            "SendConfirm must show total debit"
        );
        assert!(
            stealth_view
                .lines
                .iter()
                .any(|l| matches!(l, DialogLine::KeyVal(k, _) if k == "After send")),
            "SendConfirm must show remaining balance after send"
        );
        for ch in "stealth".chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut src_app,
                &src_tmp.layout,
                &snap,
                true,
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(
            Key::Enter,
            &mut src_app,
            &src_tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(src_app.is_working());
        let send_res = action_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("direct stealth send result (node offline -> clean error modal)");
        src_app.apply_action_result(send_res, &src_tmp.layout, &tx, &action_tx);
        assert!(matches!(src_app.modal, Some(ActiveModal::Message { .. })));

        // 2. IFR-05 TOFU Handle Pin approval modal (`[t]`):
        src_app.modal = None;
        crate::actions::handle_dashboard_key(
            Key::Char('t'),
            &mut src_app,
            &src_tmp.layout,
            &snap,
            true,
            100,
            &tx,
            &action_tx,
        );
        assert!(src_app.is_working());
        let pins_res = action_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("load handle pins result");
        src_app.apply_action_result(pins_res, &src_tmp.layout, &tx, &action_tx);
        assert!(matches!(
            src_app.modal,
            Some(ActiveModal::ApproveHandlePin { .. })
        ));
        let tofu_view = build_modal_view(src_app.modal.as_ref().unwrap(), false, None);
        assert!(tofu_view.title.contains("TOFU"));
        handle_modal_key(
            Key::Esc,
            &mut src_app,
            &src_tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );

        // 3. IFR-21 V2 Device Pairing (`[d]` -> Receive on dst, Approve scoped default on src,
        //    verify 6-word Mutual SAS & complete into dst!):
        let mut dst_app = AppState::new(&dst_tmp.layout, AppTab::Wallet);
        crate::actions::handle_dashboard_key(
            Key::Char('d'),
            &mut dst_app,
            &dst_tmp.layout,
            &snap,
            true,
            100,
            &tx,
            &action_tx,
        );
        assert!(matches!(
            dst_app.modal,
            Some(ActiveModal::PairChoose {
                has_unlocked: false
            })
        ));
        handle_modal_key(
            Key::Char('1'),
            &mut dst_app,
            &dst_tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        let (req_uri, req_words) = match dst_app.modal.as_ref() {
            Some(ActiveModal::PairReceiveBundle {
                request_uri,
                verification_words,
                ..
            }) => (request_uri.clone(), verification_words.clone()),
            _ => panic!("expected PairReceiveBundle on dst"),
        };
        assert!(req_uri.starts_with("xcrpair2:"));
        assert_eq!(req_words.split_whitespace().count(), 6);

        // On src_app, press `[d]` -> `[2]` (scoped companion grant default!):
        crate::actions::handle_dashboard_key(
            Key::Char('d'),
            &mut src_app,
            &src_tmp.layout,
            &snap,
            true,
            100,
            &tx,
            &action_tx,
        );
        assert!(matches!(
            src_app.modal,
            Some(ActiveModal::PairChoose { has_unlocked: true })
        ));
        handle_modal_key(
            Key::Char('2'),
            &mut src_app,
            &src_tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(matches!(
            src_app.modal,
            Some(ActiveModal::PairApproveRequest {
                full_seed: false,
                ..
            })
        ));
        for ch in req_uri.chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut src_app,
                &src_tmp.layout,
                &snap,
                true,
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(
            Key::Enter,
            &mut src_app,
            &src_tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(matches!(
            src_app.modal,
            Some(ActiveModal::PairApproveWords {
                full_seed: false,
                ..
            })
        ));
        for ch in req_words.chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut src_app,
                &src_tmp.layout,
                &snap,
                true,
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(
            Key::Enter,
            &mut src_app,
            &src_tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(src_app.is_working());
        let approved_res = action_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("PairApprove result");
        src_app.apply_action_result(approved_res, &src_tmp.layout, &tx, &action_tx);
        let (bundle_uri, sas_words) = match src_app.modal.as_ref() {
            Some(ActiveModal::PairApproveResult {
                scoped_grant,
                confirmation_words,
                bundle_uri,
                ..
            }) => {
                assert!(*scoped_grant, "default TUI pairing must issue scoped grant");
                assert_eq!(confirmation_words.split_whitespace().count(), 6);
                (bundle_uri.clone(), confirmation_words.clone())
            }
            _ => panic!("expected PairApproveResult on src"),
        };

        // Complete pairing on dst_app using bundle + 6-word Mutual SAS + local passphrase:
        for ch in bundle_uri.chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut dst_app,
                &dst_tmp.layout,
                &snap,
                true,
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(
            Key::Enter,
            &mut dst_app,
            &dst_tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(matches!(
            dst_app.modal,
            Some(ActiveModal::PairReceiveConfirm { .. })
        ));
        for ch in sas_words.chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut dst_app,
                &dst_tmp.layout,
                &snap,
                true,
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(
            Key::Enter,
            &mut dst_app,
            &dst_tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(matches!(
            dst_app.modal,
            Some(ActiveModal::PairReceivePin { .. })
        ));
        for ch in "paired-local-pass-88".chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut dst_app,
                &dst_tmp.layout,
                &snap,
                true,
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(
            Key::Enter,
            &mut dst_app,
            &dst_tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(dst_app.is_working());
        let completed_res = action_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("PairComplete result");
        dst_app.apply_action_result(completed_res, &dst_tmp.layout, &tx, &action_tx);
        let modal_summary = match dst_app.modal.as_ref() {
            Some(ActiveModal::Message { title, tone, lines }) => {
                format!("Message({tone:?}, {title:?}, {lines:?})")
            }
            Some(_) => "OtherModal".to_owned(),
            None => "None".to_owned(),
        };
        assert!(
            dst_app.is_unlocked(),
            "dst device must unlock paired wallet (bundle_len={}, modal={modal_summary})",
            bundle_uri.len(),
        );
        assert!(matches!(
            dst_app.modal,
            Some(ActiveModal::Message {
                tone: Tone::Success,
                ..
            })
        ));

        action_tx.request_stop();
        assert!(action_guard.wait_and_join_bounded(Duration::from_millis(250)));
    }

    #[test]
    fn pair_receive_modal_accepts_186kib_slh_dsa_256s_bundle_with_bounded_masked_proxy() {
        let mut buf = SecretInputBuf::with_limits(
            xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
            xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
        );
        for ch in "xcrpaired2:".chars() {
            assert!(buf.edit(Key::Char(ch)));
        }
        let payload_len = 186 * 1024;
        for _ in 0..payload_len {
            assert!(buf.edit(Key::Char('a')));
        }
        assert_eq!(buf.char_count(), "xcrpaired2:".len() + payload_len);

        // Rendering the modal view MUST cap the masked length proxy to `MAX_TUI_COLS` instead of
        // allocating a 186 KiB `"*"` buffer on every 40-FPS frame:
        let modal = ActiveModal::PairReceiveBundle {
            receiver: None,
            verification_words: "alpha bravo charlie delta echo foxtrot".to_owned(),
            request_uri: "xcrpair2:test".to_owned(),
            buf,
            error: None,
        };
        let owned = build_modal_view(&modal, false, None);
        let inp = owned.input.as_ref().expect("bundle input present");
        assert!(inp.secret);
        assert_eq!(inp.value.len(), usize::from(xcr_console_sys::MAX_TUI_COLS));

        // Pressing Enter preserves the complete >186 KiB `xcrpaired2:` bundle cleanly into
        // `PairReceiveConfirm` without truncation:
        let ctx = ModalContext {
            has_active_wallet: false,
            is_watch_only: false,
            session_pin: None,
            session_seed: None,
            session_role: SlotRole::Alone,
            available_bits: None,
            own_addresses: &[],
            known_contacts: &[],
            existing_profiles: &[],
            active_profile: "default",
            active_handle: None,
            network: "testnet",
        };
        let mut cursor = None;
        let tr = ModalMachine::step(modal, Key::Enter, &ctx, &mut cursor);
        match tr.next_modal {
            Some(ActiveModal::PairReceiveConfirm { ref bundle_uri, .. }) => {
                assert_eq!(bundle_uri.char_count(), "xcrpaired2:".len() + payload_len);
                assert!(bundle_uri.as_str().starts_with("xcrpaired2:"));
            }
            _ => panic!("expected PairReceiveConfirm carrying full >186 KiB bundle"),
        }

        // Rejects input beyond `MAX_SECRET_BUNDLE_CAPACITY` (`256 KiB`):
        let mut cap_buf = SecretInputBuf::with_limits(
            xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
            xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
        );
        for _ in 0..xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY {
            assert!(cap_buf.edit(Key::Char('f')));
        }
        assert!(
            !cap_buf.edit(Key::Char('f')),
            "must reject 256 KiB + 1 character"
        );
    }
}
