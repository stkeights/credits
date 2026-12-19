// SPDX-License-Identifier: Apache-2.0
//! Modal view projection and non-blocking modal keystroke state machine.

use std::sync::mpsc::Sender;

use xcr_console_node::{Layout, LiveSnapshot, MAINNET_GENESIS_ISO8601};
use xcr_console_render::{BackdropCache, Mode, RainField, ScreenPainter, Tone};
use xcr_console_sys::{Key, is_unsafe_terminal_char};
use xcr_console_ui::{DialogLine, Identity};
use xcr_console_wallet as wallet_ops;
use xcr_sdk::ZeroizingPassphrase;

use crate::actions::{execute_wallet_action, paint_working_banner, receive_lines};
use crate::state::{
    ActiveModal, AppState, PendingWalletAction, SecretInputBuf, TrackedWallet, WorkerCmd,
    derive_identity_from_seed, open_identity_label, sanitize_untrusted_multiline,
    sanitize_untrusted_text, wipe_string,
};

pub(crate) struct OwnedInput {
    pub(crate) label: String,
    pub(crate) value: String,
    pub(crate) secret: bool,
    pub(crate) placeholder: String,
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
            }
        }
    }
}

/// Returns a non-secret placeholder string with the exact same character count as a secret input
/// buffer so modal frames render masked `•` bullets without ever cloning raw secrets onto the heap.
fn masked_length_proxy_count(char_count: usize) -> String {
    "*".repeat(char_count)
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

pub(crate) fn build_modal_view(modal: &ActiveModal) -> OwnedModal {
    match modal {
        ActiveModal::Message { title, tone, lines } => OwnedModal {
            title: sanitize_untrusted_text(title),
            tone: *tone,
            lines: lines.clone(),
            input: None,
            footer_hint: "[Enter / Esc] Close".to_owned(),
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
                input: Some(OwnedInput {
                    label: "Passphrase / PIN".to_owned(),
                    value: masked_length_proxy_count(buf.char_count()),
                    secret: true,
                    placeholder: "type passphrase, or press Esc to stay locked".to_owned(),
                }),
                footer_hint: "[Enter] Unlock  ·  [Esc] Leave locked".to_owned(),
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
                input: Some(OwnedInput {
                    label: "@handle.xcr".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "e.g. @sam.xcr (or press Enter to skip)".to_owned(),
                }),
                footer_hint: "[Enter] Continue  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::ConfirmReplace {
            buf,
            desired_handle,
            for_restore_words,
        } => {
            let title = if for_restore_words.is_some() {
                "Replace Existing Wallet with Restore?"
            } else {
                "Replace Existing Wallet?"
            };
            let target_desc = match desired_handle {
                Some(h) => format!("profile '@{}.xcr'", sanitize_untrusted_text(h)),
                None => "the active profile".to_owned(),
            };
            OwnedModal {
                title: title.to_owned(),
                tone: Tone::Warning,
                lines: vec![
                    DialogLine::Chip(
                        Tone::Warning,
                        format!("A sealed wallet file already exists for {target_desc}."),
                    ),
                    DialogLine::Blank,
                    DialogLine::Text(
                        "Replacing it overwrites that wallet file permanently. Make sure you have its 24 recovery words backed up."
                            .to_owned(),
                    ),
                ],
                input: Some(OwnedInput {
                    label: "Type yes".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "type yes to replace, or press Esc to cancel".to_owned(),
                }),
                footer_hint: "[Enter] Confirm  ·  [Esc] Cancel".to_owned(),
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
                input: Some(OwnedInput {
                    label: "New passphrase".to_owned(),
                    value: masked_length_proxy_count(buf.char_count()),
                    secret: true,
                    placeholder: "at least 8 characters".to_owned(),
                }),
                footer_hint: "[Enter] Next  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::NewPinConfirm { buf, .. } => OwnedModal {
            title: "Confirm Wallet Passphrase".to_owned(),
            tone: Tone::Primary,
            lines: vec![DialogLine::Muted(
                "Type the exact same passphrase again to confirm.".to_owned(),
            )],
            input: Some(OwnedInput {
                label: "Confirm".to_owned(),
                value: masked_length_proxy_count(buf.char_count()),
                secret: true,
                placeholder: "re-enter passphrase".to_owned(),
            }),
            footer_hint: "[Enter] Seal wallet  ·  [Esc] Cancel".to_owned(),
        },
        ActiveModal::BackupWords {
            created,
            buf,
            reminded,
        } => {
            let banner = if *reminded {
                "Please write all 24 words down on paper first, then type yes below."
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
                title: "Backup Your 24 Recovery Words".to_owned(),
                tone: Tone::Warning,
                lines,
                input: Some(OwnedInput {
                    label: "Written down?".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "type yes once written on paper".to_owned(),
                }),
                footer_hint: "Type 'yes' + [Enter] to finish".to_owned(),
            }
        }
        ActiveModal::RestoreWords { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter or paste your 24 recovery words separated by spaces (input is masked)."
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
                input: Some(OwnedInput {
                    label: "24 words".to_owned(),
                    value: masked_length_proxy_count(buf.char_count()),
                    secret: true,
                    placeholder: "word1 word2 ... word24 (hidden)".to_owned(),
                }),
                footer_hint: "[Enter] Continue  ·  [Esc] Cancel".to_owned(),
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
                input: Some(OwnedInput {
                    label: "Profile / @handle".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "number, profile slug, or new @handle.xcr".to_owned(),
                }),
                footer_hint: "[Enter] Switch or Create  ·  [Esc] Cancel".to_owned(),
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
                input: Some(OwnedInput {
                    label: "Backup phrase / plate".to_owned(),
                    value: masked_length_proxy_count(buf.char_count()),
                    secret: true,
                    placeholder: "24 words or xcrcentury1_... / RS(44,36) groups (hidden)"
                        .to_owned(),
                }),
                footer_hint: "[Enter] Verify in RAM  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::SendRecipient { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter or paste the recipient's @handle.xcr, xcrsid1_... short code, payable address, or stealth URI."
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
                title: "Send Credits · Step 1 of 3".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(OwnedInput {
                    label: "Recipient".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "@handle.xcr, xcrsid1_..., or address:...".to_owned(),
                }),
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
                title: "Send Credits · Step 2 of 3".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(OwnedInput {
                    label: "Amount (XCR)".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "e.g. 25.00".to_owned(),
                }),
                footer_hint: "[Enter] Next  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::SendMemo { to, amount, buf } => OwnedModal {
            title: "Send Credits · Step 3 of 3".to_owned(),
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
            input: Some(OwnedInput {
                label: "Memo".to_owned(),
                value: buf.clone(),
                secret: false,
                placeholder: "optional note (press Enter for none)".to_owned(),
            }),
            footer_hint: "[Enter] Review payment  ·  [Esc] Cancel".to_owned(),
        },
        ActiveModal::SendConfirm {
            to,
            amount,
            memo,
            buf,
        } => {
            let mut lines = vec![
                DialogLine::Chip(
                    Tone::Warning,
                    "Payments are final in ~1 second and cannot be reversed. Check the address:"
                        .to_owned(),
                ),
                DialogLine::Blank,
                DialogLine::KeyVal(
                    "Send".to_owned(),
                    format!("{} XCR", sanitize_untrusted_text(amount)),
                ),
                DialogLine::Muted("Recipient:".to_owned()),
                DialogLine::Address(sanitize_untrusted_text(to)),
            ];
            if !memo.is_empty() {
                lines.push(DialogLine::KeyVal(
                    "Memo".to_owned(),
                    sanitize_untrusted_text(memo),
                ));
            }
            OwnedModal {
                title: "Review & Confirm Payment".to_owned(),
                tone: Tone::Warning,
                lines,
                input: Some(OwnedInput {
                    label: "Type yes".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "type yes to broadcast payment".to_owned(),
                }),
                footer_hint: "Type 'yes' + [Enter] to send  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::SelectNetwork { current, .. } => OwnedModal {
            title: "Switch Network".to_owned(),
            tone: Tone::Primary,
            lines: vec![
                DialogLine::KeyVal("Current".to_owned(), sanitize_untrusted_text(current)),
                DialogLine::Blank,
                DialogLine::Text(
                    "[1] testnet  — Practice network (5 public seed droplets)".to_owned(),
                ),
                DialogLine::Text(format!(
                    "[2] mainnet  — Credits Mainnet (genesis {MAINNET_GENESIS_ISO8601})"
                )),
                DialogLine::Text(
                    "[3] devnet   — Single-machine local devnet (1s epochs)".to_owned(),
                ),
            ],
            input: None,
            footer_hint: "Press [1], [2], or [3]  ·  [Esc] Cancel".to_owned(),
        },
    }
}

pub(crate) fn edit_text_buffer(buf: &mut String, key: Key, max_chars: usize) -> bool {
    match key {
        Key::Backspace => {
            buf.pop();
            true
        }
        Key::Char(ch) if !is_unsafe_terminal_char(ch) && buf.chars().count() < max_chars => {
            buf.push(ch);
            true
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_modal_key(
    key: Key,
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
    let Some(modal) = app.modal.take() else {
        return;
    };
    let prev_disc = std::mem::discriminant(&modal);
    let was_sensitive = modal.is_sensitive();

    handle_modal_key_inner(
        modal,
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

    // H5: Whenever closing or leaving ANY sensitive modal, flag a full framebuffer + input wipe.
    let left_sensitive = was_sensitive
        && app
            .modal
            .as_ref()
            .is_none_or(|next| std::mem::discriminant(next) != prev_disc);
    if left_sensitive {
        app.mark_sensitive_wipe();
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_modal_key_inner(
    mut modal: ActiveModal,
    key: Key,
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
    match &mut modal {
        ActiveModal::Message { .. } => {
            if matches!(key, Key::Enter | Key::Esc | Key::Char('q' | ' ')) {
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::BackupWords { buf, reminded, .. } => {
            if edit_text_buffer(buf, key, 16) {
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                if buf.trim().eq_ignore_ascii_case("yes") {
                    wipe_string(buf);
                    return;
                }
                *reminded = true;
                wipe_string(buf);
            }
            app.modal = Some(modal);
        }
        ActiveModal::SelectNetwork { was_running, .. } => {
            let chosen = match key {
                Key::Esc => return,
                Key::Char('1') => Some("testnet"),
                Key::Char('2') => Some("mainnet"),
                Key::Char('3') => Some("devnet"),
                _ => None,
            };
            if let Some(net) = chosen {
                let running = *was_running;
                app.modal = Some(match layout.set_network_name(net) {
                    Ok(()) => {
                        if app.watch_only {
                            let empty = ZeroizingPassphrase::new(String::new());
                            if let Ok((text, addr)) = open_identity_label(layout, &empty) {
                                app.who = Identity::Open { text };
                                app.watch_address = Some(addr);
                                let _ = cmd_tx.send(WorkerCmd::ResetWallet(Some(
                                    TrackedWallet::WatchOnly { address: addr },
                                )));
                            } else {
                                let _ = cmd_tx.send(WorkerCmd::ResetWallet(None));
                            }
                        } else if let Some(session) = app.session.as_mut() {
                            // C3 & H3: Derive new network address from cached seed with ZERO Argon2id.
                            let (text, addr) =
                                derive_identity_from_seed(layout, &session.seed, session.role);
                            session.address = addr;
                            session.stealth_cursor = None;
                            app.who = Identity::Open { text };
                            let _ = cmd_tx.send(WorkerCmd::ResetWallet(Some(
                                TrackedWallet::Unlocked {
                                    address: addr,
                                    seed: session.seed.clone(),
                                    role: session.role,
                                    stealth_cursor: None,
                                },
                            )));
                        } else {
                            let _ = cmd_tx.send(WorkerCmd::ResetWallet(None));
                        }
                        let _ = cmd_tx.send(WorkerCmd::Refresh);
                        let mut lines = vec![DialogLine::Chip(
                            Tone::Success,
                            format!("Network switched to {net}."),
                        )];
                        if running {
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
            } else {
                app.modal = Some(modal);
            }
        }
        ActiveModal::Unlock { buf, error, after } => {
            if key == Key::Esc {
                buf.clear();
                return;
            }
            if buf.edit(key) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let next_action = *after;
                if wallet_ops::is_active_profile_watch_only(layout) {
                    buf.clear();
                    let empty = ZeroizingPassphrase::new(String::new());
                    if let Ok((text, address)) = open_identity_label(layout, &empty) {
                        app.who = Identity::Open { text };
                        app.session = None;
                        app.watch_only = true;
                        app.watch_address = Some(address);
                        let _ =
                            cmd_tx.send(WorkerCmd::ResetWallet(Some(TrackedWallet::WatchOnly {
                                address,
                            })));
                        let _ = cmd_tx.send(WorkerCmd::Refresh);
                        execute_wallet_action(
                            next_action,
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
                    return;
                }
                if buf.is_empty() {
                    return;
                }
                let trimmed = buf.as_str().trim_end_matches(&['\r', '\n'][..]);
                if let Err(msg) = wallet_ops::parse_unlock_secret(trimmed) {
                    buf.clear();
                    *error = Some(msg);
                    app.modal = Some(modal);
                    return;
                }
                let candidate = buf.take_passphrase();
                paint_working_banner(
                    "Unlocking Wallet",
                    "Decrypting Argon2id key bundle…",
                    app,
                    snap,
                    cols,
                    rows,
                    painter,
                    backdrop_cache,
                    rain,
                    mode,
                );
                // C3 & H3: Run Argon2id ONCE via `unlock_active_wallet` and cache
                // `(ZeroizingSeed, SlotRole, stealth_cursor)` for the rest of the session.
                match wallet_ops::unlock_active_wallet(layout, &candidate) {
                    Ok((seed, role, payable_addr, address)) => {
                        app.unlock_with_session(
                            layout,
                            candidate,
                            seed,
                            role,
                            &payable_addr,
                            address,
                            cmd_tx,
                        );
                        execute_wallet_action(
                            next_action,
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
                    Err(err) => {
                        *error = Some(sanitize_untrusted_text(&err));
                        app.modal = Some(modal);
                    }
                }
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::ChooseHandle { buf, error } => {
            if key == Key::Esc {
                return;
            }
            if edit_text_buffer(buf, key, 64) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let raw = buf.trim();
                if raw.is_empty() {
                    if wallet_ops::has_active_wallet(layout) {
                        app.modal = Some(ActiveModal::ConfirmReplace {
                            buf: String::new(),
                            desired_handle: None,
                            for_restore_words: None,
                        });
                    } else {
                        app.modal = Some(ActiveModal::NewPinFirst {
                            buf: SecretInputBuf::passphrase(),
                            error: None,
                            replace: false,
                            desired_handle: None,
                            restore_words: None,
                        });
                    }
                    return;
                }
                let Some(norm) = xcr_sdk::normalize_xcr_handle(raw) else {
                    *error = Some(
                        "Invalid @handle.xcr. Use lowercase letters, digits, hyphens, or underscores."
                            .to_owned(),
                    );
                    app.modal = Some(modal);
                    return;
                };
                let existing = wallet_ops::list_wallet_profiles(layout);
                if existing.iter().any(|p| p == &norm) {
                    app.modal = Some(ActiveModal::ConfirmReplace {
                        buf: String::new(),
                        desired_handle: Some(norm),
                        for_restore_words: None,
                    });
                } else {
                    app.modal = Some(ActiveModal::NewPinFirst {
                        buf: SecretInputBuf::passphrase(),
                        error: None,
                        replace: false,
                        desired_handle: Some(norm),
                        restore_words: None,
                    });
                }
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::Profiles {
            profiles,
            buf,
            error,
            ..
        } => {
            if key == Key::Esc {
                return;
            }
            if edit_text_buffer(buf, key, 64) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let entered = buf.trim().to_owned();
                if entered.is_empty() {
                    return;
                }
                let target = if let Ok(num) = entered.parse::<usize>()
                    && (1..=profiles.len()).contains(&num)
                {
                    profiles[num - 1].clone()
                } else {
                    entered
                };

                if let Ok(switched) = wallet_ops::switch_wallet_profile(layout, &target) {
                    app.lock_wallet(layout, cmd_tx);
                    if wallet_ops::is_active_profile_watch_only(layout) {
                        let empty = ZeroizingPassphrase::new(String::new());
                        if let Ok((text, addr)) = open_identity_label(layout, &empty) {
                            app.who = Identity::Open { text };
                            app.watch_only = true;
                            app.watch_address = Some(addr);
                            let _ = cmd_tx.send(WorkerCmd::ResetWallet(Some(
                                TrackedWallet::WatchOnly { address: addr },
                            )));
                            let _ = cmd_tx.send(WorkerCmd::Refresh);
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
                    let _ = cmd_tx.send(WorkerCmd::Refresh);
                    app.modal = Some(ActiveModal::Unlock {
                        buf: SecretInputBuf::passphrase(),
                        error: Some(format!(
                            "Switched to profile '{}'. Unlock to continue.",
                            sanitize_untrusted_text(&switched)
                        )),
                        after: PendingWalletAction::None,
                    });
                    return;
                }

                if let Some(norm) = xcr_sdk::normalize_xcr_handle(&target) {
                    app.modal = Some(ActiveModal::NewPinFirst {
                        buf: SecretInputBuf::passphrase(),
                        error: None,
                        replace: false,
                        desired_handle: Some(norm),
                        restore_words: None,
                    });
                    return;
                }

                *error = Some(
                    "Enter an existing profile number/name to switch, or a valid new @handle.xcr."
                        .to_owned(),
                );
                app.modal = Some(modal);
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::VerifyBackup { buf, error } => {
            if key == Key::Esc {
                buf.clear();
                return;
            }
            if buf.edit(key) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let phrase = buf.as_str().trim();
                if phrase.is_empty() {
                    *error = Some(
                        "Paste your 24 recovery words or RS(44,36) Century Backup plate."
                            .to_owned(),
                    );
                    app.modal = Some(modal);
                    return;
                }
                let pin_ref = app.session.as_ref().map(|s| &s.pin);
                let check = wallet_ops::verify_backup_dry_run(layout, pin_ref, phrase);
                match check {
                    Ok(report) => {
                        buf.clear();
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
                        app.modal = Some(ActiveModal::Message {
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
                        *error = Some(sanitize_untrusted_text(&err));
                        app.modal = Some(modal);
                    }
                }
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::ConfirmReplace {
            buf,
            desired_handle,
            for_restore_words,
        } => {
            if key == Key::Esc {
                if let Some(words) = for_restore_words.as_mut() {
                    words.clear();
                }
                return;
            }
            if edit_text_buffer(buf, key, 16) {
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                if buf.trim().eq_ignore_ascii_case("yes") {
                    let words = for_restore_words.take();
                    let handle = desired_handle.take();
                    app.modal = Some(ActiveModal::NewPinFirst {
                        buf: SecretInputBuf::passphrase(),
                        error: None,
                        replace: true,
                        desired_handle: handle,
                        restore_words: words,
                    });
                } else {
                    if let Some(words) = for_restore_words.as_mut() {
                        words.clear();
                    }
                    app.modal = Some(ActiveModal::Message {
                        title: "Wallet Unchanged".to_owned(),
                        tone: Tone::Neutral,
                        lines: vec![DialogLine::Text(
                            "Existing wallet was left untouched.".to_owned(),
                        )],
                    });
                }
                return;
            }
            app.modal = Some(modal);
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
                return;
            }
            if buf.edit(key) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let trimmed = buf.as_str().trim_end_matches(&['\r', '\n'][..]);
                if let Err(msg) = wallet_ops::parse_pin(trimmed) {
                    buf.clear();
                    *error = Some(msg);
                    app.modal = Some(modal);
                    return;
                }
                let first = buf.take_passphrase();
                let rep = *replace;
                let handle = desired_handle.take();
                let words = restore_words.take();
                app.modal = Some(ActiveModal::NewPinConfirm {
                    first,
                    buf: SecretInputBuf::passphrase(),
                    replace: rep,
                    desired_handle: handle,
                    restore_words: words,
                });
                return;
            }
            app.modal = Some(modal);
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
                return;
            }
            if buf.edit(key) {
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let matches_first =
                    first.as_str() == buf.as_str().trim_end_matches(&['\r', '\n'][..]);
                buf.clear();
                if !matches_first {
                    let rep = *replace;
                    let handle = desired_handle.take();
                    let words = restore_words.take();
                    app.modal = Some(ActiveModal::NewPinFirst {
                        buf: SecretInputBuf::passphrase(),
                        error: Some("Passphrases did not match. Try again.".to_owned()),
                        replace: rep,
                        desired_handle: handle,
                        restore_words: words,
                    });
                    return;
                }
                let rep = *replace;
                let handle_opt = desired_handle.take();
                let words_opt = restore_words.take();
                let chosen = first.clone();

                if let Some(mut words_phrase) = words_opt {
                    paint_working_banner(
                        "Restoring Wallet",
                        "Deriving post-quantum keys & sealing wallet…",
                        app,
                        snap,
                        cols,
                        rows,
                        painter,
                        backdrop_cache,
                        rain,
                        mode,
                    );
                    let res = wallet_ops::restore_wallet(
                        layout,
                        words_phrase.as_str(),
                        chosen.as_str(),
                        rep,
                    );
                    words_phrase.clear();
                    match res {
                        Ok(info) => {
                            if let Ok((seed, role, payable_addr, addr)) =
                                wallet_ops::unlock_active_wallet(layout, &chosen)
                            {
                                app.unlock_with_session(
                                    layout,
                                    chosen,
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
                            app.modal = Some(ActiveModal::Message {
                                title: "Wallet Restored".to_owned(),
                                tone: Tone::Success,
                                lines,
                            });
                        }
                        Err(err) => {
                            app.modal = Some(ActiveModal::Message {
                                title: "Restore Failed".to_owned(),
                                tone: Tone::Danger,
                                lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                            });
                        }
                    }
                } else {
                    paint_working_banner(
                        "Creating Wallet",
                        "Generating 24-word seed & sealing wallet…",
                        app,
                        snap,
                        cols,
                        rows,
                        painter,
                        backdrop_cache,
                        rain,
                        mode,
                    );
                    let created_res = if handle_opt.is_some() {
                        wallet_ops::create_profile_wallet(
                            layout,
                            handle_opt.as_deref(),
                            chosen.as_str(),
                            rep,
                        )
                    } else {
                        wallet_ops::create_wallet(layout, chosen.as_str(), rep)
                    };
                    match created_res {
                        Ok(created) => {
                            if let Ok((seed, role, payable_addr, addr)) =
                                wallet_ops::unlock_active_wallet(layout, &chosen)
                            {
                                app.unlock_with_session(
                                    layout,
                                    chosen,
                                    seed,
                                    role,
                                    &payable_addr,
                                    addr,
                                    cmd_tx,
                                );
                            }
                            app.modal = Some(ActiveModal::BackupWords {
                                created,
                                buf: String::new(),
                                reminded: false,
                            });
                        }
                        Err(err) => {
                            app.modal = Some(ActiveModal::Message {
                                title: "Create Wallet Failed".to_owned(),
                                tone: Tone::Danger,
                                lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                            });
                        }
                    }
                }
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::RestoreWords { buf, error } => {
            if key == Key::Esc {
                buf.clear();
                return;
            }
            if buf.edit(key) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let trimmed = buf.as_str().trim();
                if trimmed.split_whitespace().count() != 24 {
                    *error = Some("Please enter all 24 recovery words.".to_owned());
                    app.modal = Some(modal);
                    return;
                }
                match xcr_sdk::decode_mnemonic_24(trimmed) {
                    Ok(mut seed) => {
                        xcr_secrets::zeroize_bytes(&mut seed);
                    }
                    Err(e) => {
                        *error = Some(sanitize_untrusted_text(&e.to_string()));
                        app.modal = Some(modal);
                        return;
                    }
                }
                let words = buf.take_trimmed(512);
                if wallet_ops::has_active_wallet(layout) {
                    app.modal = Some(ActiveModal::ConfirmReplace {
                        buf: String::new(),
                        desired_handle: None,
                        for_restore_words: Some(words),
                    });
                } else {
                    app.modal = Some(ActiveModal::NewPinFirst {
                        buf: SecretInputBuf::passphrase(),
                        error: None,
                        replace: false,
                        desired_handle: None,
                        restore_words: Some(words),
                    });
                }
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::SendRecipient { buf, error } => {
            if key == Key::Esc {
                return;
            }
            if edit_text_buffer(buf, key, 4096) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let to = buf.trim().to_owned();
                if to.is_empty() {
                    *error = Some(
                        "Enter a recipient @handle.xcr, xcrsid1_... short code, or address."
                            .to_owned(),
                    );
                    app.modal = Some(modal);
                    return;
                }
                app.modal = Some(ActiveModal::SendAmount {
                    to,
                    buf: String::new(),
                    error: None,
                });
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::SendAmount { to, buf, error } => {
            if key == Key::Esc {
                return;
            }
            if edit_text_buffer(buf, key, 64) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let amt = buf.trim().to_owned();
                if xcr_sdk::parse_decimal_xcr(&amt).is_none() {
                    *error = Some("Enter a valid decimal XCR amount (e.g. 12.50).".to_owned());
                    app.modal = Some(modal);
                    return;
                }
                let recipient = to.clone();
                app.modal = Some(ActiveModal::SendMemo {
                    to: recipient,
                    amount: amt,
                    buf: String::new(),
                });
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::SendMemo { to, amount, buf } => {
            if key == Key::Esc {
                wipe_string(buf);
                return;
            }
            if edit_text_buffer(buf, key, 180) {
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let memo = buf.trim().to_owned();
                wipe_string(buf);
                app.modal = Some(ActiveModal::SendConfirm {
                    to: to.clone(),
                    amount: amount.clone(),
                    memo,
                    buf: String::new(),
                });
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::SendConfirm {
            to,
            amount,
            memo,
            buf,
        } => {
            if key == Key::Esc {
                wipe_string(memo);
                wipe_string(buf);
                return;
            }
            if edit_text_buffer(buf, key, 16) {
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                if !buf.trim().eq_ignore_ascii_case("yes") {
                    wipe_string(memo);
                    wipe_string(buf);
                    app.modal = Some(ActiveModal::Message {
                        title: "Payment Cancelled".to_owned(),
                        tone: Tone::Neutral,
                        lines: vec![DialogLine::Text("Payment was not sent.".to_owned())],
                    });
                    return;
                }
                let recipient = to.clone();
                let amt = amount.clone();
                let mut note = std::mem::take(memo);
                wipe_string(buf);
                paint_working_banner(
                    "Broadcasting Payment",
                    "Signing & submitting payment to your local node…",
                    app,
                    snap,
                    cols,
                    rows,
                    painter,
                    backdrop_cache,
                    rain,
                    mode,
                );
                let Some(session) = app.session.as_ref() else {
                    wipe_string(&mut note);
                    return;
                };
                let res = wallet_ops::send_payment(layout, &session.pin, &recipient, &amt, &note);
                wipe_string(&mut note);
                let _ = cmd_tx.send(WorkerCmd::Refresh);
                app.modal = Some(payment_result_modal(res));
                return;
            }
            app.modal = Some(modal);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use xcr_console_node::TempLayout;
    use xcr_console_ui::AppTab;
    use xcr_console_wallet::SlotRole;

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
        let built_prof = build_modal_view(&prof_modal);
        assert!(built_prof.title.contains("Profiles"));
        assert!(built_prof.input.is_some());

        let verify_modal = ActiveModal::VerifyBackup {
            buf: SecretInputBuf::from_secret_str(&created.words, 1024),
            error: None,
        };
        let built_verify = build_modal_view(&verify_modal);
        assert!(built_verify.title.contains("Verify"));
        let verify_inp = built_verify.input.as_ref().expect("verify input");
        assert!(verify_inp.secret, "VerifyBackup input must be masked");
        assert_ne!(verify_inp.value, created.words);

        let restore_modal = ActiveModal::RestoreWords {
            buf: SecretInputBuf::from_secret_str(&created.words, 512),
            error: None,
        };
        let built_restore = build_modal_view(&restore_modal);
        assert!(built_restore.title.contains("Restore"));
        let restore_inp = built_restore.input.as_ref().expect("restore input");
        assert!(restore_inp.secret, "RestoreWords input must be masked");
        assert_ne!(restore_inp.value, created.words);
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
    fn closing_sensitive_modals_triggers_needs_sensitive_wipe_and_clears_buffers() {
        let tmp = TempLayout::new("modal-sensitive-wipe");
        let snap = LiveSnapshot::empty("testnet".to_owned());
        let mut painter = ScreenPainter::new();
        let mut backdrop = BackdropCache::new();
        let (tx, _rx) = mpsc::channel();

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

        // Typing inside Unlock stays on Unlock (no unnecessary wipe per keystroke):
        handle_modal_key(
            Key::Char('!'),
            &mut app,
            &tmp.layout,
            &snap,
            80,
            24,
            &mut painter,
            &mut backdrop,
            None,
            Mode::Plain,
            &tx,
        );
        assert!(!app.needs_sensitive_wipe);
        assert!(matches!(app.modal, Some(ActiveModal::Unlock { .. })));

        // Closing Unlock via Esc triggers sensitive wipe:
        handle_modal_key(
            Key::Esc,
            &mut app,
            &tmp.layout,
            &snap,
            80,
            24,
            &mut painter,
            &mut backdrop,
            None,
            Mode::Plain,
            &tx,
        );
        assert!(app.modal.is_none());
        assert!(
            app.needs_sensitive_wipe,
            "closing Unlock modal must trigger sensitive wipe"
        );

        // 2. Completing BackupWords with "yes" + Enter flags sensitive wipe:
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
            80,
            24,
            &mut painter,
            &mut backdrop,
            None,
            Mode::Plain,
            &tx,
        );
        assert!(app.modal.is_none());
        assert!(
            app.needs_sensitive_wipe,
            "closing BackupWords modal must trigger sensitive wipe"
        );

        // 3. Closing VerifyBackup, RestoreWords, and SendConfirm via Esc all flag sensitive wipe:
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
                buf: String::new(),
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
                80,
                24,
                &mut painter,
                &mut backdrop,
                None,
                Mode::Plain,
                &tx,
            );
            assert!(app.modal.is_none());
            assert!(app.needs_sensitive_wipe);
        }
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

        let snap = LiveSnapshot::empty("testnet".to_owned());
        let mut painter = ScreenPainter::new();
        let mut backdrop = BackdropCache::new();
        let (tx, rx) = mpsc::channel();
        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);
        app.needs_sensitive_wipe = false;

        // Type decoy PIN into Unlock modal and hit Enter:
        for ch in decoy_pin.chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut app,
                &tmp.layout,
                &snap,
                80,
                24,
                &mut painter,
                &mut backdrop,
                None,
                Mode::Plain,
                &tx,
            );
        }
        handle_modal_key(
            Key::Enter,
            &mut app,
            &tmp.layout,
            &snap,
            80,
            24,
            &mut painter,
            &mut backdrop,
            None,
            Mode::Plain,
            &tx,
        );

        assert!(app.modal.is_none());
        assert!(
            app.needs_sensitive_wipe,
            "leaving Unlock modal must flag wipe"
        );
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
            Ok(WorkerCmd::ResetWallet(Some(TrackedWallet::Unlocked {
                role: SlotRole::Decoy,
                stealth_cursor: None,
                ..
            })))
        ));
        assert!(matches!(rx.try_recv(), Ok(WorkerCmd::Refresh)));

        // Switch network to devnet using cached seed (zero Argon2id) and verify decoy isolation holds:
        app.modal = Some(ActiveModal::SelectNetwork {
            current: "testnet".to_owned(),
            was_running: false,
        });
        handle_modal_key(
            Key::Char('3'),
            &mut app,
            &tmp.layout,
            &snap,
            80,
            24,
            &mut painter,
            &mut backdrop,
            None,
            Mode::Plain,
            &tx,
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
            Ok(WorkerCmd::ResetWallet(Some(TrackedWallet::Unlocked {
                role: SlotRole::Decoy,
                stealth_cursor: None,
                ..
            })))
        ));
    }
}
