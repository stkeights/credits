//! Modal view projection and non-blocking modal keystroke state machine.

use std::sync::mpsc::Sender;

use xcr_console_node::{Layout, LiveSnapshot};
use xcr_console_render::{BackdropCache, Mode, RainField, ScreenPainter, Tone};
use xcr_console_sys::Key;
use xcr_console_ui::{DialogLine, Identity};
use xcr_console_wallet as wallet_ops;
use xcr_sdk::ZeroizingPassphrase;

use crate::actions::{execute_wallet_action, paint_working_banner, receive_lines};
use crate::state::{ActiveModal, AppState, WorkerCmd, wipe_string};

pub(crate) struct OwnedInput {
    pub(crate) label: String,
    pub(crate) value: String,
    pub(crate) secret: bool,
    pub(crate) placeholder: String,
}

pub(crate) struct OwnedModal {
    pub(crate) title: String,
    pub(crate) tone: Tone,
    pub(crate) lines: Vec<DialogLine>,
    pub(crate) input: Option<OwnedInput>,
    pub(crate) footer_hint: String,
}

pub(crate) fn build_modal_view(modal: &ActiveModal) -> OwnedModal {
    match modal {
        ActiveModal::Message { title, tone, lines } => OwnedModal {
            title: title.clone(),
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
                lines.push(DialogLine::Chip(Tone::Danger, err.clone()));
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
                    value: buf.clone(),
                    secret: true,
                    placeholder: "type passphrase, or press Esc to stay locked".to_owned(),
                }),
                footer_hint: "[Enter] Unlock  ·  [Esc] Leave locked".to_owned(),
            }
        }
        ActiveModal::ConfirmReplace {
            buf,
            for_restore_words,
        } => {
            let title = if for_restore_words.is_some() {
                "Replace Existing Wallet with Restore?"
            } else {
                "Replace Existing Wallet?"
            };
            OwnedModal {
                title: title.to_owned(),
                tone: Tone::Warning,
                lines: vec![
                    DialogLine::Chip(
                        Tone::Warning,
                        "A sealed wallet file already exists on this computer.".to_owned(),
                    ),
                    DialogLine::Blank,
                    DialogLine::Text(
                        "Replacing it overwrites wallet.xcr permanently. Make sure you have its 24 recovery words backed up."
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
        ActiveModal::NewPinFirst { buf, error, .. } => {
            let mut lines = vec![DialogLine::Muted(format!(
                "Choose a strong passphrase (at least {} characters) to seal your wallet on disk.",
                wallet_ops::MIN_PASSPHRASE_CHARS
            ))];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Warning, err.clone()));
            }
            OwnedModal {
                title: "Protect Wallet with Passphrase".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(OwnedInput {
                    label: "New passphrase".to_owned(),
                    value: buf.clone(),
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
                value: buf.clone(),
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
            let mut lines = vec![
                DialogLine::Chip(
                    Tone::Warning,
                    "Write these 24 words on paper in order. Anyone with them controls your funds."
                        .to_owned(),
                ),
                DialogLine::Code(created.card.clone()),
                DialogLine::Text(created.words.clone()),
                DialogLine::Blank,
                DialogLine::Address(created.address.clone()),
            ];
            if let Some(stealth) = &created.stealth {
                lines.push(DialogLine::Address(stealth.clone()));
            }
            lines.push(DialogLine::Muted(created.note.clone()));
            if *reminded {
                lines.push(DialogLine::Chip(
                    Tone::Warning,
                    "Please write all 24 words down first, then type yes below.".to_owned(),
                ));
            }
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
                "Enter or paste your 24 recovery words separated by spaces.".to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Danger, err.clone()));
            }
            OwnedModal {
                title: "Restore Wallet from 24 Words".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(OwnedInput {
                    label: "24 words".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "word1 word2 ... word24".to_owned(),
                }),
                footer_hint: "[Enter] Continue  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::SendRecipient { buf, error } => {
            let mut lines = vec![DialogLine::Muted(
                "Enter or paste the recipient's payable address or private stealth URI.".to_owned(),
            )];
            if let Some(err) = error {
                lines.push(DialogLine::Blank);
                lines.push(DialogLine::Chip(Tone::Warning, err.clone()));
            }
            OwnedModal {
                title: "Send Credits · Step 1 of 3".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(OwnedInput {
                    label: "Recipient".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "address:... or stealth URI".to_owned(),
                }),
                footer_hint: "[Enter] Next  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::SendAmount { to, buf, error } => {
            let mut lines = vec![
                DialogLine::Muted("Recipient:".to_owned()),
                DialogLine::Address(to.clone()),
                DialogLine::Blank,
                DialogLine::Muted("Enter the amount in XCR (for example 25.00).".to_owned()),
            ];
            if let Some(err) = error {
                lines.push(DialogLine::Chip(Tone::Warning, err.clone()));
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
                DialogLine::KeyVal("Amount".to_owned(), format!("{amount} XCR")),
                DialogLine::Address(to.clone()),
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
                DialogLine::KeyVal("Send".to_owned(), format!("{amount} XCR")),
                DialogLine::Muted("Recipient:".to_owned()),
                DialogLine::Address(to.clone()),
            ];
            if !memo.is_empty() {
                lines.push(DialogLine::KeyVal("Memo".to_owned(), memo.clone()));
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
                DialogLine::KeyVal("Current".to_owned(), current.clone()),
                DialogLine::Blank,
                DialogLine::Text(
                    "[1] testnet  — Practice network (5 public seed droplets)".to_owned(),
                ),
                DialogLine::Text("[2] mainnet  — Credits Mainnet (opens 1 Jan 2027)".to_owned()),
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
        Key::Char(ch) if !ch.is_control() && buf.chars().count() < max_chars => {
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
    rain: &RainField,
    mode: Mode,
    cmd_tx: &Sender<WorkerCmd>,
) {
    let Some(mut modal) = app.modal.take() else {
        return;
    };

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
                    return;
                }
                *reminded = true;
                buf.clear();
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
                        if let Some(pin) = app.pin.as_ref()
                            && let Ok((text, addr)) = wallet_ops::account_identity(layout, pin)
                        {
                            app.who = Identity::Open { text };
                            let _ = cmd_tx.send(WorkerCmd::ResetWallet(Some(addr)));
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
                        lines: vec![DialogLine::Text(wallet_ops::sanitize_terminal_text(&err))],
                    },
                });
            } else {
                app.modal = Some(modal);
            }
        }
        ActiveModal::Unlock { buf, error, after } => {
            if key == Key::Esc {
                return;
            }
            if edit_text_buffer(buf, key, 256) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                if buf.trim().is_empty() {
                    return;
                }
                let next_action = *after;
                let secret_str = buf.trim().to_owned();
                wipe_string(buf);
                if let Err(msg) = wallet_ops::parse_unlock_secret(&secret_str) {
                    let mut tmp = secret_str;
                    wipe_string(&mut tmp);
                    *error = Some(msg);
                    app.modal = Some(modal);
                    return;
                }
                let candidate = ZeroizingPassphrase::new(secret_str);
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
                match wallet_ops::account_identity(layout, &candidate) {
                    Ok((text, address)) => {
                        app.who = Identity::Open { text };
                        app.pin = Some(candidate);
                        let _ = cmd_tx.send(WorkerCmd::ResetWallet(Some(address)));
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
                    Err(err) => {
                        *error = Some(wallet_ops::sanitize_terminal_text(&err));
                        app.modal = Some(modal);
                    }
                }
                return;
            }
            app.modal = Some(modal);
        }
        ActiveModal::ConfirmReplace {
            buf,
            for_restore_words,
        } => {
            if key == Key::Esc {
                return;
            }
            if edit_text_buffer(buf, key, 16) {
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                if buf.trim().eq_ignore_ascii_case("yes") {
                    let words = for_restore_words.take();
                    app.modal = Some(ActiveModal::NewPinFirst {
                        buf: String::new(),
                        error: None,
                        replace: true,
                        restore_words: words,
                    });
                } else {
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
            restore_words,
        } => {
            if key == Key::Esc {
                return;
            }
            if edit_text_buffer(buf, key, 256) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let candidate = buf.trim().to_owned();
                wipe_string(buf);
                if let Err(msg) = wallet_ops::parse_pin(&candidate) {
                    let mut tmp = candidate;
                    wipe_string(&mut tmp);
                    *error = Some(msg);
                    app.modal = Some(modal);
                    return;
                }
                let rep = *replace;
                let words = restore_words.take();
                app.modal = Some(ActiveModal::NewPinConfirm {
                    first: ZeroizingPassphrase::new(candidate),
                    buf: String::new(),
                    replace: rep,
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
            restore_words,
        } => {
            if key == Key::Esc {
                return;
            }
            if edit_text_buffer(buf, key, 256) {
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let second = ZeroizingPassphrase::new(buf.trim().to_owned());
                wipe_string(buf);
                if first.as_str() != second.as_str() {
                    let rep = *replace;
                    let words = restore_words.take();
                    app.modal = Some(ActiveModal::NewPinFirst {
                        buf: String::new(),
                        error: Some("Passphrases did not match. Try again.".to_owned()),
                        replace: rep,
                        restore_words: words,
                    });
                    return;
                }
                let rep = *replace;
                let words_opt = restore_words.take();
                let chosen = ZeroizingPassphrase::new(first.as_str().to_owned());

                if let Some(mut words_phrase) = words_opt {
                    paint_working_banner(
                        "Restoring Wallet",
                        "Deriving post-quantum keys & sealing wallet.xcr…",
                        app,
                        snap,
                        cols,
                        rows,
                        painter,
                        backdrop_cache,
                        rain,
                        mode,
                    );
                    let res =
                        wallet_ops::restore_wallet(layout, &words_phrase, chosen.as_str(), rep);
                    wipe_string(&mut words_phrase);
                    match res {
                        Ok(info) => {
                            if let Ok((text, addr)) = wallet_ops::account_identity(layout, &chosen)
                            {
                                app.who = Identity::Open { text };
                                let _ = cmd_tx.send(WorkerCmd::ResetWallet(Some(addr)));
                            }
                            app.pin = Some(chosen);
                            let _ = cmd_tx.send(WorkerCmd::Refresh);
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
                                lines: vec![DialogLine::Text(wallet_ops::sanitize_terminal_text(
                                    &err,
                                ))],
                            });
                        }
                    }
                } else {
                    paint_working_banner(
                        "Creating Wallet",
                        "Generating 24-word seed & sealing wallet.xcr…",
                        app,
                        snap,
                        cols,
                        rows,
                        painter,
                        backdrop_cache,
                        rain,
                        mode,
                    );
                    match wallet_ops::create_wallet(layout, chosen.as_str(), rep) {
                        Ok(created) => {
                            if let Ok((text, addr)) = wallet_ops::account_identity(layout, &chosen)
                            {
                                app.who = Identity::Open { text };
                                let _ = cmd_tx.send(WorkerCmd::ResetWallet(Some(addr)));
                            }
                            app.pin = Some(chosen);
                            let _ = cmd_tx.send(WorkerCmd::Refresh);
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
                                lines: vec![DialogLine::Text(wallet_ops::sanitize_terminal_text(
                                    &err,
                                ))],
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
                return;
            }
            if edit_text_buffer(buf, key, 512) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let words = buf.trim().to_owned();
                if words.split_whitespace().count() != 24 {
                    let mut tmp = words;
                    wipe_string(&mut tmp);
                    *error = Some("Please enter all 24 recovery words.".to_owned());
                    app.modal = Some(modal);
                    return;
                }
                if let Err(e) = xcr_sdk::decode_mnemonic_24(&words) {
                    let mut tmp = words;
                    wipe_string(&mut tmp);
                    *error = Some(wallet_ops::sanitize_terminal_text(&e.to_string()));
                    app.modal = Some(modal);
                    return;
                }
                wipe_string(buf);
                if layout.wallet_file().exists() {
                    app.modal = Some(ActiveModal::ConfirmReplace {
                        buf: String::new(),
                        for_restore_words: Some(words),
                    });
                } else {
                    app.modal = Some(ActiveModal::NewPinFirst {
                        buf: String::new(),
                        error: None,
                        replace: false,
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
            if edit_text_buffer(buf, key, 512) {
                *error = None;
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                let to = buf.trim().to_owned();
                if to.is_empty() {
                    *error = Some("Enter a recipient address or stealth URI.".to_owned());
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
                return;
            }
            if edit_text_buffer(buf, key, 180) {
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                app.modal = Some(ActiveModal::SendConfirm {
                    to: to.clone(),
                    amount: amount.clone(),
                    memo: buf.trim().to_owned(),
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
                return;
            }
            if edit_text_buffer(buf, key, 16) {
                app.modal = Some(modal);
                return;
            }
            if key == Key::Enter {
                if !buf.trim().eq_ignore_ascii_case("yes") {
                    app.modal = Some(ActiveModal::Message {
                        title: "Payment Cancelled".to_owned(),
                        tone: Tone::Neutral,
                        lines: vec![DialogLine::Text("Payment was not sent.".to_owned())],
                    });
                    return;
                }
                let recipient = to.clone();
                let amt = amount.clone();
                let note = memo.clone();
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
                let Some(pin) = app.pin.as_ref() else {
                    return;
                };
                let res = wallet_ops::send_payment(layout, pin, &recipient, &amt, &note);
                let _ = cmd_tx.send(WorkerCmd::Refresh);
                app.modal = Some(match res {
                    Ok(receipt) => ActiveModal::Message {
                        title: "Payment Result".to_owned(),
                        tone: if receipt.starts_with("Sent ") {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                        lines: vec![DialogLine::Chip(
                            if receipt.starts_with("Sent ") {
                                Tone::Success
                            } else {
                                Tone::Warning
                            },
                            receipt,
                        )],
                    },
                    Err(err) => ActiveModal::Message {
                        title: "Payment Failed".to_owned(),
                        tone: Tone::Danger,
                        lines: vec![DialogLine::Text(wallet_ops::sanitize_terminal_text(&err))],
                    },
                });
                return;
            }
            app.modal = Some(modal);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_buffer_handles_typing_and_backspace_cleanly() {
        let mut buf = String::new();
        assert!(edit_text_buffer(&mut buf, Key::Char('a'), 4));
        assert!(edit_text_buffer(&mut buf, Key::Char('b'), 4));
        assert!(edit_text_buffer(&mut buf, Key::Backspace, 4));
        assert_eq!(buf, "a");
        assert!(!edit_text_buffer(&mut buf, Key::Char('\x07'), 4));
    }
}
