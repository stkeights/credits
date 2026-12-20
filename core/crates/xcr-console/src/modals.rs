// SPDX-License-Identifier: Apache-2.0
//! Modal view projection and non-blocking modal keystroke state machine (`[S5-H2]`, `[S5-E5]`,
//! `[S5-C4]`). All heavy Argon2id, post-quantum signing, and RPC operations dispatch asynchronously
//! to the dedicated 16 MiB background action worker.

use xcr_console_node::{Layout, MAINNET_GENESIS_ISO8601};
use xcr_console_render::Tone;
use xcr_console_sys::Key;
use xcr_console_ui::{
    DialogLine, Identity, ModalSpec, WalletSecurityStatus, build_approve_handle_pin_modal,
    build_escape_key_recovery_modal, build_pair_approve_result_modal,
    build_pair_device_choose_modal, build_pq_key_rotation_modal, build_stateless_guardian_modal,
};
use xcr_console_wallet as wallet_ops;
use xcr_sdk::ZeroizingPassphrase;

use crate::actions::{enqueue_working_job, execute_wallet_action};
use crate::modal_machine::{ModalContext, ModalEffect, ModalJobSpec, ModalMachine, NetworkChoice};
use crate::state::{
    ActiveModal, AppState, PendingWalletAction, SecretInputBuf, TrackedWallet,
    derive_identity_from_seed, open_identity_label, sanitize_untrusted_multiline,
    sanitize_untrusted_text, wipe_string,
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

impl From<ModalSpec> for OwnedModal {
    fn from(spec: ModalSpec) -> Self {
        let input = spec.input_label.map(|label| OwnedInput {
            label,
            value: spec.input_value,
            secret: spec.input_secret,
            placeholder: spec.input_placeholder,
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
                title: "Send Credits · Step 1 of 3".to_owned(),
                tone: Tone::Primary,
                lines,
                input: Some(OwnedInput {
                    label: "Recipient".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "address/shielded:..., @handle.xcr, stealth:<to>, or address:..."
                        .to_owned(),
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
            let exact_display = xcr_sdk::parse_decimal_xcr(amount)
                .map(wallet_ops::format_exact_xcr)
                .unwrap_or_else(|| format!("{} XCR", sanitize_untrusted_text(amount)));
            let mut lines = vec![
                DialogLine::Chip(
                    Tone::Warning,
                    "Payments are final in ~1 second and cannot be reversed. Check the address:"
                        .to_owned(),
                ),
                DialogLine::Blank,
                DialogLine::KeyVal("Send".to_owned(), exact_display),
                DialogLine::Muted("Recipient:".to_owned()),
                DialogLine::Address(sanitize_untrusted_text(to)),
            ];
            let trimmed_to = to.trim();
            let is_direct_stealth_prefixed = trimmed_to.starts_with("stealth:");
            let is_public_addr = trimmed_to.starts_with("address:")
                && !trimmed_to.starts_with("address/shielded:")
                && !trimmed_to.starts_with("address/private:");
            let route_desc = if is_direct_stealth_prefixed {
                "Direct Stealth 1-RTT (IFR-10 · StealthUtxo -> StealthUtxo, no public Account link)"
            } else if is_public_addr {
                "Public Account (type 'public' to authorize, or 'stealth' for IFR-10 direct stealth)"
            } else {
                "Private default (type 'yes' for private default, or 'stealth' for 1-RTT direct stealth)"
            };
            lines.push(DialogLine::KeyVal("Route".to_owned(), route_desc.to_owned()));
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
                    label: if is_public_addr {
                        "Type yes/public/stealth".to_owned()
                    } else {
                        "Type yes/stealth".to_owned()
                    },
                    value: buf.clone(),
                    secret: false,
                    placeholder: if is_public_addr {
                        "public (explicit public), stealth (IFR-10), or yes".to_owned()
                    } else {
                        "yes (private default) or stealth (1-RTT direct stealth)".to_owned()
                    },
                }),
                footer_hint: if is_public_addr {
                    "Type 'public', 'stealth', or 'yes' + [Enter]  ·  [Esc] Cancel".to_owned()
                } else {
                    "Type 'yes' or 'stealth' + [Enter] to send  ·  [Esc] Cancel".to_owned()
                },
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
                    DialogLine::KeyVal("Current".to_owned(), sanitize_untrusted_text(current)),
                    DialogLine::KeyVal("Mode".to_owned(), mode_note.to_owned()),
                    DialogLine::Blank,
                    DialogLine::Text(
                        "[1] testnet        — Practice network (auto-cutover pre-launch)"
                            .to_owned(),
                    ),
                    DialogLine::Text(format!(
                        "[2] mainnet        — Credits Mainnet (genesis {MAINNET_GENESIS_ISO8601})"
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
        } => OwnedModal::from(build_pq_key_rotation_modal(
            account_address,
            security,
            buf,
            error.as_deref(),
        )),
        ActiveModal::EscapeKeyRecovery {
            account_address,
            security,
            buf,
            error,
        } => OwnedModal::from(build_escape_key_recovery_modal(
            account_address,
            security,
            buf,
            error.as_deref(),
        )),
        ActiveModal::StatelessGuardian {
            account_address,
            guardian,
            buf,
            error,
        } => OwnedModal::from(build_stateless_guardian_modal(
            account_address,
            guardian,
            buf,
            error.as_deref(),
        )),
        ActiveModal::SecurityConfirm {
            title,
            summary,
            buf,
            error,
            ..
        } => {
            let mut lines = vec![
                DialogLine::Chip(Tone::Warning, sanitize_untrusted_text(summary)),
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
                tone: if error.is_some() {
                    Tone::Danger
                } else {
                    Tone::Warning
                },
                lines,
                input: Some(OwnedInput {
                    label: "Confirm passphrase".to_owned(),
                    value: masked_length_proxy_count(buf.char_count()),
                    secret: true,
                    placeholder: "enter active wallet passphrase (hidden)".to_owned(),
                }),
                footer_hint: "[Enter] Authorize & Execute  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::ApproveHandlePin { pins, buf, error } => OwnedModal::from(
            build_approve_handle_pin_modal(pins, buf, error.as_deref()),
        ),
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
                input: Some(OwnedInput {
                    label: "xcrpair2 URI".to_owned(),
                    value: buf.clone(),
                    secret: false,
                    placeholder: "xcrpair2:...".to_owned(),
                }),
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
                input: Some(OwnedInput {
                    label: "6 verification words".to_owned(),
                    value: masked_length_proxy_count(buf.char_count()),
                    secret: true,
                    placeholder: "word1 word2 word3 word4 word5 word6 (hidden)".to_owned(),
                }),
                footer_hint: "[Enter] Approve & generate Mutual SAS  ·  [Esc] Cancel".to_owned(),
            }
        }
        ActiveModal::PairApproveResult {
            scoped_grant,
            confirmation_words,
            sender_address,
            bundle_uri,
        } => OwnedModal::from(build_pair_approve_result_modal(
            *scoped_grant,
            confirmation_words,
            sender_address,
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
                input: Some(OwnedInput {
                    label: "6 Mutual SAS words".to_owned(),
                    value: masked_length_proxy_count(buf.char_count()),
                    secret: true,
                    placeholder: "word1 word2 word3 word4 word5 word6 (hidden)".to_owned(),
                }),
                footer_hint: "[Enter] Next (local passphrase)  ·  [Esc] Cancel".to_owned(),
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
                input: Some(OwnedInput {
                    label: "Local passphrase".to_owned(),
                    value: masked_length_proxy_count(buf.char_count()),
                    secret: true,
                    placeholder: "at least 8 characters (hidden)".to_owned(),
                }),
                footer_hint: "[Enter] Verify SAS & complete pairing  ·  [Esc] Cancel".to_owned(),
            }
        }
    }
}

/// Steps the active modal via the pure zero-I/O [`ModalMachine`] and interprets any resulting
/// [`ModalEffect`] (network switch, profile switch, watch-only open, or 16 MiB background job).
pub(crate) fn handle_modal_key(
    key: Key,
    app: &mut AppState,
    layout: &Layout,
    cmd_tx: &TelemetrySender,
    action_tx: &ActionTx,
) {
    let Some(modal) = app.modal.take() else {
        return;
    };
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
    let ctx = ModalContext {
        has_active_wallet,
        is_watch_only,
        existing_profiles: &existing_profiles,
        session_pin: app.session.as_ref().map(|s| &s.pin),
    };

    let transition = ModalMachine::step(modal, key, &ctx);
    app.modal = transition.next_modal;
    if transition.left_sensitive {
        app.mark_sensitive_wipe();
    }

    match transition.effect {
        ModalEffect::None => {}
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
            };
            enqueue_working_job(app, action_tx, title, detail, job_kind);
        }
    }
}

#[cfg(test)]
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

        let pq_view = build_modal_view(&ActiveModal::PqKeyRotation {
            account_address: hostile_addr.to_owned(),
            security: sec.clone(),
            buf: "\x1b[31mslh-dsa-256s".to_owned(),
            error: Some(hostile_err.to_owned()),
        });
        assert!(pq_view.title.contains("SLH-DSA-256s"));
        let pq_inp = pq_view.input.as_ref().expect("pq input");
        assert!(!pq_inp.value.chars().any(is_unsafe_terminal_char));

        let esc_view = build_modal_view(&ActiveModal::EscapeKeyRecovery {
            account_address: hostile_addr.to_owned(),
            security: sec.clone(),
            buf: "rotate-slh-dsa-256s".to_owned(),
            error: Some(hostile_err.to_owned()),
        });
        assert!(esc_view.title.contains("Escape-Key"));

        let guard_view = build_modal_view(&ActiveModal::StatelessGuardian {
            account_address: hostile_addr.to_owned(),
            guardian: sec.guardian.clone(),
            buf: "rotate-stateless".to_owned(),
            error: Some(hostile_err.to_owned()),
        });
        assert!(guard_view.title.contains("Stateless Guardian"));

        let confirm_view = build_modal_view(&ActiveModal::SecurityConfirm {
            title: "\x1b[31mAuthorize\u{202e}".to_owned(),
            summary: "\x1b]52;c;evil\x07Rotate key".to_owned(),
            buf: SecretInputBuf::from_secret_str("ultra-secret-pass", 256),
            error: Some(hostile_err.to_owned()),
            op: SecurityConfirmOp::RotatePqKey,
        });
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

        // Typing inside Unlock stays on Unlock (no unnecessary wipe per keystroke):
        handle_modal_key(Key::Char('!'), &mut app, &tmp.layout, &tx, &action_tx);
        assert!(!app.needs_sensitive_wipe);
        assert!(matches!(app.modal, Some(ActiveModal::Unlock { .. })));

        // Closing Unlock via Esc triggers sensitive wipe:
        handle_modal_key(Key::Esc, &mut app, &tmp.layout, &tx, &action_tx);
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
        handle_modal_key(Key::Enter, &mut app, &tmp.layout, &tx, &action_tx);
        assert!(app.modal.is_none());
        assert!(
            app.needs_sensitive_wipe,
            "closing BackupWords modal must trigger sensitive wipe"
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
                buf: String::new(),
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
            handle_modal_key(Key::Esc, &mut app, &tmp.layout, &tx, &action_tx);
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

        // Type decoy PIN into Unlock modal and hit Enter -> dispatches off main thread!
        for ch in decoy_pin.chars() {
            handle_modal_key(Key::Char(ch), &mut app, &tmp.layout, &tx, &action_tx);
        }
        handle_modal_key(Key::Enter, &mut app, &tmp.layout, &tx, &action_tx);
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
        handle_modal_key(Key::Char('3'), &mut app, &tmp.layout, &tx, &action_tx);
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

        // 1. Direct Stealth (IFR-10) option in SendConfirm modal:
        src_app.modal = Some(ActiveModal::SendConfirm {
            to: "stealth:@bob.xcr".to_owned(),
            amount: "1.25".to_owned(),
            memo: "private coffee".to_owned(),
            buf: String::new(),
        });
        let stealth_view = build_modal_view(src_app.modal.as_ref().unwrap());
        assert!(
            stealth_view.lines.iter().any(|l| matches!(
                l,
                DialogLine::KeyVal(k, v) if k == "Route" && v.contains("IFR-10")
            )),
            "SendConfirm must show Direct Stealth IFR-10 route"
        );
        for ch in "stealth".chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut src_app,
                &src_tmp.layout,
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(Key::Enter, &mut src_app, &src_tmp.layout, &tx, &action_tx);
        assert!(src_app.is_working());
        let send_res = action_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("direct stealth send result (node offline -> clean error modal)");
        src_app.apply_action_result(send_res, &src_tmp.layout, &tx, &action_tx);
        assert!(matches!(src_app.modal, Some(ActiveModal::Message { .. })));

        // 2. IFR-05 TOFU Handle Pin approval modal (`[t]`):
        src_app.modal = None;
        let snap = xcr_console_node::LiveSnapshot::empty("testnet".to_owned());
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
        let tofu_view = build_modal_view(src_app.modal.as_ref().unwrap());
        assert!(tofu_view.title.contains("TOFU"));
        handle_modal_key(Key::Esc, &mut src_app, &src_tmp.layout, &tx, &action_tx);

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
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(Key::Enter, &mut src_app, &src_tmp.layout, &tx, &action_tx);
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
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(Key::Enter, &mut src_app, &src_tmp.layout, &tx, &action_tx);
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
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(Key::Enter, &mut dst_app, &dst_tmp.layout, &tx, &action_tx);
        assert!(matches!(
            dst_app.modal,
            Some(ActiveModal::PairReceiveConfirm { .. })
        ));
        for ch in sas_words.chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut dst_app,
                &dst_tmp.layout,
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(Key::Enter, &mut dst_app, &dst_tmp.layout, &tx, &action_tx);
        assert!(matches!(
            dst_app.modal,
            Some(ActiveModal::PairReceivePin { .. })
        ));
        for ch in "paired-local-pass-88".chars() {
            handle_modal_key(
                Key::Char(ch),
                &mut dst_app,
                &dst_tmp.layout,
                &tx,
                &action_tx,
            );
        }
        handle_modal_key(Key::Enter, &mut dst_app, &dst_tmp.layout, &tx, &action_tx);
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
}
