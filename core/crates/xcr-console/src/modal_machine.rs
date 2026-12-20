// SPDX-License-Identifier: Apache-2.0
//! Pure zero-I/O modal keystroke state machine (`ModalMachine`).
//!
//! Separates deterministic modal input editing, validation, secret clearing, and state
//! transitions from filesystem, network, and background-worker side effects (`ModalEffect`).
//! Zero disk, socket, channel, or `Layout` dependencies live in this module.

use xcr_console_render::Tone;
use xcr_console_sys::{Key, is_unsafe_terminal_char};
use xcr_console_ui::DialogLine;
use xcr_console_wallet::{self as wallet_ops, DevicePairingReceiver, SignatureScheme};
use xcr_sdk::ZeroizingPassphrase;

use crate::state::{
    ActiveModal, PendingWalletAction, SecretInputBuf, SecurityConfirmOp, sanitize_untrusted_text,
    wipe_string,
};

/// Read-only snapshot of external facts needed by [`ModalMachine::step`] without performing I/O.
pub(crate) struct ModalContext<'a> {
    pub(crate) has_active_wallet: bool,
    pub(crate) is_watch_only: bool,
    pub(crate) existing_profiles: &'a [String],
    pub(crate) session_pin: Option<&'a ZeroizingPassphrase>,
}

/// Network selection chosen inside [`ActiveModal::SelectNetwork`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetworkChoice {
    Named(&'static str),
    Auto,
    PinnedTestnet,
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
}

/// Side effect requested by [`ModalMachine::step`] for the outer shell (`modals.rs`) to execute.
pub(crate) enum ModalEffect {
    None,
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

/// Pure single-line non-secret text editor rejecting unsafe terminal control / BiDi / tag chars.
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
    pub(crate) fn step(modal: ActiveModal, key: Key, ctx: &ModalContext<'_>) -> ModalTransition {
        let prev_disc = std::mem::discriminant(&modal);
        let was_sensitive = modal.is_sensitive();
        let (next_modal, effect) = step_inner(modal, key, ctx);
        let left_sensitive = was_sensitive
            && next_modal
                .as_ref()
                .is_none_or(|next| std::mem::discriminant(next) != prev_disc);
        ModalTransition {
            next_modal,
            effect,
            left_sensitive,
        }
    }
}

fn step_inner(
    mut modal: ActiveModal,
    key: Key,
    ctx: &ModalContext<'_>,
) -> (Option<ActiveModal>, ModalEffect) {
    match &mut modal {
        ActiveModal::Message { .. } => {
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
        ActiveModal::BackupWords { buf, reminded, .. } => {
            if edit_text_buffer(buf, key, 16) {
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if buf.trim().eq_ignore_ascii_case("yes") {
                    wipe_string(buf);
                    return (None, ModalEffect::None);
                }
                *reminded = true;
                wipe_string(buf);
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
            if edit_text_buffer(buf, key, 64) {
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
            if edit_text_buffer(buf, key, 64) {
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
        } => {
            if key == Key::Esc {
                if let Some(words) = for_restore_words.as_mut() {
                    words.clear();
                }
                return (None, ModalEffect::None);
            }
            if edit_text_buffer(buf, key, 16) {
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                if buf.trim().eq_ignore_ascii_case("yes") {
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
                if let Some(words) = for_restore_words.as_mut() {
                    words.clear();
                }
                return (
                    Some(ActiveModal::Message {
                        title: "Wallet Unchanged".to_owned(),
                        tone: Tone::Neutral,
                        lines: vec![DialogLine::Text(
                            "Existing wallet was left untouched.".to_owned(),
                        )],
                    }),
                    ModalEffect::None,
                );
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
            if edit_text_buffer(buf, key, 4096) {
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
            if edit_text_buffer(buf, key, 64) {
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
            if edit_text_buffer(buf, key, 180) {
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let memo = buf.trim().to_owned();
                wipe_string(buf);
                return (
                    Some(ActiveModal::SendConfirm {
                        to: to.clone(),
                        amount: amount.clone(),
                        memo,
                        buf: String::new(),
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
            buf,
        } => {
            if key == Key::Esc {
                wipe_string(memo);
                wipe_string(buf);
                return (None, ModalEffect::None);
            }
            if edit_text_buffer(buf, key, 16) {
                return (Some(modal), ModalEffect::None);
            }
            if key == Key::Enter {
                let confirm = buf.trim();
                let direct_stealth =
                    confirm.eq_ignore_ascii_case("stealth") || to.trim().starts_with("stealth:");
                let allow_public = !direct_stealth
                    && (confirm.eq_ignore_ascii_case("public") || to.trim().starts_with("public:"));
                if !confirm.eq_ignore_ascii_case("yes")
                    && !confirm.eq_ignore_ascii_case("public")
                    && !confirm.eq_ignore_ascii_case("stealth")
                {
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
                let recipient = to
                    .trim()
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
            if edit_text_buffer(buf, key, 48) {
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
            if edit_text_buffer(buf, key, 64) {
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
                        "Register FORS-SHAKE256 escape key with --escape-only (only escape key may rotate account).",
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
            if edit_text_buffer(buf, key, 48) {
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
                    && entered.as_str() != session_pin.as_str()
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
            if edit_text_buffer(buf, key, 64) {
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
            if edit_text_buffer(buf, key, 16_384) {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_console_ui::{GuardianDisplayStatus, WalletSecurityStatus};

    fn default_ctx<'a>() -> ModalContext<'a> {
        ModalContext {
            has_active_wallet: false,
            is_watch_only: false,
            existing_profiles: &[],
            session_pin: None,
        }
    }

    fn type_str(mut modal: ActiveModal, text: &str, ctx: &ModalContext<'_>) -> ActiveModal {
        for ch in text.chars() {
            let tr = ModalMachine::step(modal, Key::Char(ch), ctx);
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
        let bad = ModalMachine::step(modal, Key::Enter, &ctx);
        assert!(!bad.left_sensitive);
        assert!(matches!(bad.effect, ModalEffect::None));
        let retry = bad.next_modal.expect("retry Unlock modal");
        assert!(matches!(retry, ActiveModal::Unlock { error: Some(_), .. }));

        // Valid passphrase emits DispatchJob::Unlock and marks left_sensitive = true:
        let retry = type_str(retry, "strong-passphrase-99", &ctx);
        let ok = ModalMachine::step(retry, Key::Enter, &ctx);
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
        let watch_tr = ModalMachine::step(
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
            is_watch_only: false,
            existing_profiles: &existing,
            session_pin: None,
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
        let tr = ModalMachine::step(m, Key::Enter, &ctx);
        let m = tr.next_modal.expect("ConfirmReplace");
        assert!(matches!(
            m,
            ActiveModal::ConfirmReplace {
                desired_handle: Some(ref h),
                ..
            } if h == "alice"
        ));

        // Typing "yes" transitions to NewPinFirst(replace = true):
        let m = type_str(m, "yes", &ctx);
        let tr = ModalMachine::step(m, Key::Enter, &ctx);
        assert!(tr.left_sensitive);
        let m = tr.next_modal.expect("NewPinFirst");

        // Enter first passphrase -> NewPinConfirm:
        let m = type_str(m, "vault-secret-2027", &ctx);
        let tr = ModalMachine::step(m, Key::Enter, &ctx);
        let m = tr.next_modal.expect("NewPinConfirm");

        // Mismatch returns to NewPinFirst with error:
        let m = type_str(m, "wrong-confirmation", &ctx);
        let tr = ModalMachine::step(m, Key::Enter, &ctx);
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
        let m = ModalMachine::step(m, Key::Enter, &ctx).next_modal.unwrap();
        let m = type_str(m, "vault-secret-2027", &ctx);
        let done = ModalMachine::step(m, Key::Enter, &ctx);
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
    fn send_wizard_routes_private_public_stealth_and_cancel_purely() {
        let pin = ZeroizingPassphrase::new("send-pass-1".to_owned());
        let ctx = ModalContext {
            session_pin: Some(&pin),
            ..default_ctx()
        };

        // Step 1 -> Step 2 -> Step 3 -> Confirm:
        let m = type_str(
            ActiveModal::SendRecipient {
                buf: String::new(),
                error: None,
            },
            "stealth:@bob.xcr",
            &ctx,
        );
        let m = ModalMachine::step(m, Key::Enter, &ctx).next_modal.unwrap();
        let m = type_str(m, "12.50", &ctx);
        let m = ModalMachine::step(m, Key::Enter, &ctx).next_modal.unwrap();
        let m = type_str(m, "lunch", &ctx);
        let confirm = ModalMachine::step(m, Key::Enter, &ctx).next_modal.unwrap();

        let confirm = type_str(confirm, "stealth", &ctx);
        let sent = ModalMachine::step(confirm, Key::Enter, &ctx);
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

        // Non-yes confirmation cancels cleanly without dispatching:
        let cancel_modal = type_str(
            ActiveModal::SendConfirm {
                to: "address:abcd".to_owned(),
                amount: "1.0".to_owned(),
                memo: String::new(),
                buf: String::new(),
            },
            "no",
            &ctx,
        );
        let cancelled = ModalMachine::step(cancel_modal, Key::Enter, &ctx);
        assert!(matches!(cancelled.effect, ModalEffect::None));
        assert!(matches!(
            cancelled.next_modal,
            Some(ActiveModal::Message { ref title, .. }) if title == "Payment Cancelled"
        ));
    }

    #[test]
    fn pq_rotation_enforces_escape_only_guard_and_security_confirm_checks_session_pin() {
        let pin = ZeroizingPassphrase::new("active-session-pw".to_owned());
        let ctx = ModalContext {
            session_pin: Some(&pin),
            ..default_ctx()
        };

        // escape_signed_only blocks standard [k] rotation:
        let blocked = ModalMachine::step(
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
        let tr = ModalMachine::step(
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
        let wrong = ModalMachine::step(confirm, Key::Enter, &ctx);
        let confirm = wrong.next_modal.expect("SecurityConfirm error");
        assert!(matches!(
            confirm,
            ActiveModal::SecurityConfirm {
                error: Some(ref e),
                ..
            } if e.contains("did not match")
        ));

        let confirm = type_str(confirm, "active-session-pw", &ctx);
        let ok = ModalMachine::step(confirm, Key::Enter, &ctx);
        assert!(ok.left_sensitive);
        assert!(matches!(
            ok.effect,
            ModalEffect::DispatchJob {
                spec: ModalJobSpec::RotatePqKey { .. },
                ..
            }
        ));

        // Stateless guardian default -> SecurityConfirm -> RegisterStatelessGuardian:
        let g = ModalMachine::step(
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
        let g_ok = ModalMachine::step(g, Key::Enter, &ctx);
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
        let net_tr = ModalMachine::step(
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
        let sw = ModalMachine::step(prof, Key::Enter, &ctx);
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
        let create = ModalMachine::step(prof_new, Key::Enter, &ctx);
        assert!(matches!(create.effect, ModalEffect::None));
        assert!(matches!(
            create.next_modal,
            Some(ActiveModal::NewPinFirst {
                desired_handle: Some(ref h),
                ..
            }) if h == "newname"
        ));
    }
}
