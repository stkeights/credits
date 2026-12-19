// SPDX-License-Identifier: Apache-2.0
//! Dashboard shortcut dispatch, cursor navigation, and wallet/node action execution.

use std::sync::mpsc::Sender;

use xcr_console_node::{Layout, LiveSnapshot};
use xcr_console_render::{BackdropCache, Mode, RainField, ScreenPainter, Tone};
use xcr_console_sys::Key;
use xcr_console_ui::{
    AppTab, DialogLine, ModalView, action_cols_per_row, actions_for_tab, build_dashboard_canvas,
    container_bounds, overlay_modal,
};
use xcr_console_wallet::{self as wallet_ops, ReceiveInfo};
use xcr_sdk::ZeroizingPassphrase;

use crate::state::{
    ActiveModal, AppState, PendingWalletAction, SecretInputBuf, WorkerCmd, sanitize_untrusted_text,
};

fn watch_only_blocked_modal(action_label: &str) -> ActiveModal {
    ActiveModal::Message {
        title: format!("{action_label} Unavailable (Watch-Only)"),
        tone: Tone::Warning,
        lines: vec![
            DialogLine::Chip(
                Tone::Warning,
                "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
                    .to_owned(),
            ),
            DialogLine::Blank,
            DialogLine::Text(
                "Press [p] to switch to a full spending wallet profile, or use [1] Receive, [5] Pay this wallet, and [h] History (Cold Treasury Audit)."
                    .to_owned(),
            ),
        ],
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn paint_working_banner(
    title: &str,
    detail: &str,
    app: &AppState,
    snap: &LiveSnapshot,
    cols: usize,
    rows: usize,
    painter: &mut ScreenPainter,
    backdrop_cache: &mut BackdropCache,
    rain: Option<&RainField>,
    mode: Mode,
) {
    let mut canvas = build_dashboard_canvas(
        app.tab,
        &snap.network_name,
        &app.who,
        snap,
        app.selected_action,
        cols,
        rows,
        backdrop_cache,
        rain,
    );
    let lines = [DialogLine::Chip(
        Tone::Primary,
        sanitize_untrusted_text(detail),
    )];
    let _ = overlay_modal(
        &mut canvas,
        &ModalView {
            title,
            tone: Tone::Primary,
            lines: &lines,
            input: None,
            footer_hint: "Please wait…",
        },
    );
    painter.present(&canvas, mode, None);
    canvas.wipe_sensitive();
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_dashboard_key(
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
    let actions = actions_for_tab(app.tab);
    let count = actions.len();
    let (_, cw) = container_bounds(cols);
    let cols_per_row = action_cols_per_row(cw.saturating_sub(4), count);

    match key {
        Key::Tab | Key::Char('[' | ']') => {
            app.set_tab(app.tab.toggle());
        }
        Key::Left => {
            app.selected_action = if app.selected_action == 0 {
                count.saturating_sub(1)
            } else {
                app.selected_action - 1
            };
        }
        Key::Right => {
            app.selected_action = (app.selected_action + 1) % count;
        }
        Key::Up => {
            if app.selected_action >= cols_per_row {
                app.selected_action -= cols_per_row;
            }
        }
        Key::Down => {
            if app.selected_action + cols_per_row < count {
                app.selected_action += cols_per_row;
            }
        }
        Key::Enter => {
            if let Some((code, _)) = actions.get(app.selected_action) {
                trigger_action_code(
                    code,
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
        Key::Esc | Key::CtrlC | Key::Char('q' | 'Q') => {
            app.should_quit = true;
        }
        Key::Char('w' | 'W') => app.set_tab(AppTab::Wallet),
        Key::Char('m' | 'M' | 'n' | 'N') => app.set_tab(AppTab::Node),
        Key::Char(ch) => {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf).to_ascii_lowercase();
            trigger_action_code(
                &s,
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
        Key::Backspace => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn trigger_action_code(
    code: &str,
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
    match (app.tab, code) {
        (_, "r") => {
            let _ = cmd_tx.send(WorkerCmd::Refresh);
        }
        (_, "q") => {
            app.should_quit = true;
        }
        (AppTab::Wallet, "1") => {
            require_unlocked_or_prompt(
                PendingWalletAction::Receive,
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
        (AppTab::Wallet, "2") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Send"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::Send,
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
        (AppTab::Wallet, "3") => {
            app.modal = Some(ActiveModal::ChooseHandle {
                buf: String::new(),
                error: None,
            });
        }
        (AppTab::Wallet, "4") => {
            app.modal = Some(ActiveModal::RestoreWords {
                buf: SecretInputBuf::recovery_phrase(),
                error: None,
            });
        }
        (AppTab::Wallet, "5") => {
            require_unlocked_or_prompt(
                PendingWalletAction::PayThisWallet,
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
        (AppTab::Wallet, "h") => {
            require_unlocked_or_prompt(
                PendingWalletAction::History,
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
        (AppTab::Wallet, "p") => {
            app.modal = Some(ActiveModal::Profiles {
                profiles: wallet_ops::list_wallet_profiles(layout),
                active: wallet_ops::active_profile_name(layout),
                buf: String::new(),
                error: None,
            });
        }
        (AppTab::Wallet, "v") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Verify Backup"));
                return;
            }
            if wallet_ops::has_active_wallet(layout) && !app.is_unlocked() {
                require_unlocked_or_prompt(
                    PendingWalletAction::VerifyBackup,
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
                app.modal = Some(ActiveModal::VerifyBackup {
                    buf: SecretInputBuf::backup_plate(),
                    error: None,
                });
            }
        }
        (AppTab::Wallet, "s") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Sweep Node"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::SweepNodeWallet,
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
        (AppTab::Wallet, "u") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(ActiveModal::Message {
                    title: "Watch-Only Profile".to_owned(),
                    tone: Tone::Primary,
                    lines: vec![DialogLine::Text(
                        "Watch-only profiles store zero spending keys on disk and stay open for auditing without a passphrase."
                            .to_owned(),
                    )],
                });
                return;
            }
            if app.is_unlocked() {
                app.lock_wallet(layout, cmd_tx);
            } else if wallet_ops::has_active_wallet(layout) {
                app.modal = Some(ActiveModal::Unlock {
                    buf: SecretInputBuf::passphrase(),
                    error: None,
                    after: PendingWalletAction::None,
                });
            } else {
                app.modal = Some(ActiveModal::Message {
                    title: "No Wallet Yet".to_owned(),
                    tone: Tone::Neutral,
                    lines: vec![DialogLine::Text(
                        "No wallet file exists for this profile yet. Press [3] New wallet, [4] Restore, or [p] Profiles."
                            .to_owned(),
                    )],
                });
            }
        }
        (AppTab::Node, "1") => {
            paint_working_banner(
                "Starting Miner & Node",
                "Launching detached background mesh peer…",
                app,
                snap,
                cols,
                rows,
                painter,
                backdrop_cache,
                rain,
                mode,
            );
            let msg = match std::env::current_exe() {
                Ok(exe) => xcr_console_node::start_detached(&exe).map(|pid| {
                    format!(
                        "Miner & node running in background (pid {pid}). Closing this window leaves it earning."
                    )
                }),
                Err(e) => Err(format!("Could not locate xcr-console executable: {e}")),
            };
            let _ = cmd_tx.send(WorkerCmd::Refresh);
            app.modal = Some(match msg {
                Ok(text) => ActiveModal::Message {
                    title: "Miner & Node Started".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&text),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Start Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            });
        }
        (AppTab::Node, "2") => {
            paint_working_banner(
                "Stopping Miner & Node",
                "Sending clean shutdown to local background node…",
                app,
                snap,
                cols,
                rows,
                painter,
                backdrop_cache,
                rain,
                mode,
            );
            let res = xcr_console_node::stop();
            let _ = cmd_tx.send(WorkerCmd::Refresh);
            app.modal = Some(match res {
                Ok(text) => ActiveModal::Message {
                    title: "Miner & Node Stopped".to_owned(),
                    tone: Tone::Primary,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&text))],
                },
                Err(err) => ActiveModal::Message {
                    title: "Stop Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            });
        }
        (AppTab::Node, "3") => {
            app.modal = Some(ActiveModal::SelectNetwork {
                current: sanitize_untrusted_text(&snap.network_name),
                was_running: snap.node_status.running,
            });
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn require_unlocked_or_prompt(
    action: PendingWalletAction,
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
    if !wallet_ops::has_active_wallet(layout) {
        app.modal = Some(ActiveModal::Message {
            title: "No Wallet Yet".to_owned(),
            tone: Tone::Neutral,
            lines: vec![DialogLine::Text(
                "Create a wallet with [3] New wallet, restore one with [4] Restore, or switch with [p] Profiles."
                    .to_owned(),
            )],
        });
        return;
    }
    if !app.is_unlocked() && !wallet_ops::is_active_profile_watch_only(layout) {
        app.modal = Some(ActiveModal::Unlock {
            buf: SecretInputBuf::passphrase(),
            error: None,
            after: action,
        });
        return;
    }
    execute_wallet_action(
        action,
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_wallet_action(
    action: PendingWalletAction,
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
    let is_watch_only = wallet_ops::is_active_profile_watch_only(layout);
    if !is_watch_only && !app.is_unlocked() {
        return;
    }
    let empty_watch_pin = ZeroizingPassphrase::new(String::new());

    match action {
        PendingWalletAction::None => {}
        PendingWalletAction::Receive => {
            paint_working_banner(
                "Receive Credits",
                "Deriving @handle, compact stealth ID & payable address…",
                app,
                snap,
                cols,
                rows,
                painter,
                backdrop_cache,
                rain,
                mode,
            );
            let res = if is_watch_only {
                wallet_ops::receive_address(layout, &empty_watch_pin)
            } else if let Some(session) = app.session.as_ref() {
                // C3 & H3: Zero-Argon2id cached-seed derivation with strict SlotRole isolation.
                wallet_ops::receive_address_with_seed(layout, &session.seed, session.role)
            } else {
                return;
            };
            app.modal = Some(match res {
                Ok(info) => ActiveModal::Message {
                    title: "Receive Credits".to_owned(),
                    tone: Tone::Primary,
                    lines: receive_lines(&info),
                },
                Err(err) => ActiveModal::Message {
                    title: "Receive Credits".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            });
        }
        PendingWalletAction::Send => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("Send"));
                return;
            }
            app.modal = Some(ActiveModal::SendRecipient {
                buf: String::new(),
                error: None,
            });
        }
        PendingWalletAction::PayThisWallet => {
            paint_working_banner(
                "Miner Rewards Target",
                "Saving reward public key for your local miner/node…",
                app,
                snap,
                cols,
                rows,
                painter,
                backdrop_cache,
                rain,
                mode,
            );
            let pin = if is_watch_only {
                &empty_watch_pin
            } else {
                let Some(session) = app.session.as_ref() else {
                    return;
                };
                &session.pin
            };
            let res = wallet_ops::pay_this_wallet(layout, pin);
            let _ = cmd_tx.send(WorkerCmd::Refresh);
            app.modal = Some(match res {
                Ok(line) => ActiveModal::Message {
                    title: "Miner Rewards Target".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        sanitize_untrusted_text(&line),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Miner Rewards Target".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            });
        }
        PendingWalletAction::History => {
            if is_watch_only {
                paint_working_banner(
                    "Cold Treasury Audit",
                    "Scanning watched Account & Stealth outputs via local node…",
                    app,
                    snap,
                    cols,
                    rows,
                    painter,
                    backdrop_cache,
                    rain,
                    mode,
                );
                app.modal = Some(match xcr_console_node::local_rpc(layout) {
                    Ok(node_addr) => match wallet_ops::watch_only_audit_lines(layout, node_addr) {
                        Ok(audit_lines) => ActiveModal::Message {
                            title: "Cold Treasury Audit (Watch-Only)".to_owned(),
                            tone: Tone::Primary,
                            lines: audit_lines
                                .into_iter()
                                .map(|line| DialogLine::Code(sanitize_untrusted_text(&line)))
                                .collect(),
                        },
                        Err(err) => ActiveModal::Message {
                            title: "Cold Treasury Audit (Watch-Only)".to_owned(),
                            tone: Tone::Danger,
                            lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                        },
                    },
                    Err(err) => ActiveModal::Message {
                        title: "Cold Treasury Audit (Watch-Only)".to_owned(),
                        tone: Tone::Warning,
                        lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                    },
                });
                return;
            }
            paint_working_banner(
                "Wallet Activity",
                "Decrypting local activity log & stealth memos…",
                app,
                snap,
                cols,
                rows,
                painter,
                backdrop_cache,
                rain,
                mode,
            );
            let res = if let Some(session) = app.session.as_ref() {
                // C3 & H3: Zero-Argon2id cached-seed activity lookup with SlotRole::Decoy isolation.
                wallet_ops::recent_activity_lines_with_seed(layout, &session.seed, session.role, 16)
            } else {
                return;
            };
            app.modal = Some(match res {
                Ok(entries) => {
                    let mut lines = Vec::new();
                    if entries.is_empty() {
                        lines.push(DialogLine::Muted(
                            "No payments or stealth memos recorded yet for this wallet.".to_owned(),
                        ));
                    } else {
                        for item in entries {
                            lines.push(DialogLine::Code(sanitize_untrusted_text(&item)));
                        }
                    }
                    ActiveModal::Message {
                        title: "Recent Wallet Activity".to_owned(),
                        tone: Tone::Primary,
                        lines,
                    }
                }
                Err(err) => ActiveModal::Message {
                    title: "Recent Wallet Activity".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            });
        }
        PendingWalletAction::VerifyBackup => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("Verify Backup"));
                return;
            }
            app.modal = Some(ActiveModal::VerifyBackup {
                buf: SecretInputBuf::backup_plate(),
                error: None,
            });
        }
        PendingWalletAction::SweepNodeWallet => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("Sweep Node"));
                return;
            }
            paint_working_banner(
                "Sweep Node Wallet",
                "Checking node.wallet balance & transferring available funds…",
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
                return;
            };
            let res = wallet_ops::sweep_node_wallet(layout, &session.pin);
            let _ = cmd_tx.send(WorkerCmd::Refresh);
            app.modal = Some(match res {
                Ok(msg) => {
                    let clean = sanitize_untrusted_text(&msg);
                    let tone = if clean.starts_with("Swept ") {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    };
                    ActiveModal::Message {
                        title: "Sweep Node Wallet".to_owned(),
                        tone,
                        lines: vec![DialogLine::Chip(tone, clean)],
                    }
                }
                Err(err) => ActiveModal::Message {
                    title: "Sweep Node Wallet".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(sanitize_untrusted_text(&err))],
                },
            });
        }
    }
}

pub(crate) fn receive_lines(info: &ReceiveInfo) -> Vec<DialogLine> {
    let mut lines = Vec::new();
    if let Some(handle) = &info.handle {
        let clean = sanitize_untrusted_text(handle);
        let tone = if clean.contains("pending") {
            Tone::Warning
        } else {
            Tone::Success
        };
        lines.push(DialogLine::Chip(tone, format!("Handle: {clean}")));
        lines.push(DialogLine::Blank);
    }
    if let Some(short_code) = &info.short_code {
        lines.push(DialogLine::Muted(
            "Private stealth short code (compact SSH-friendly receive ID):".to_owned(),
        ));
        lines.push(DialogLine::Code(sanitize_untrusted_text(short_code)));
        lines.push(DialogLine::Blank);
    }
    lines.push(DialogLine::Muted(
        "Payable address (first & last 4-char groups highlighted):".to_owned(),
    ));
    lines.push(DialogLine::Address(sanitize_untrusted_text(&info.address)));
    if info.short_code.is_none()
        && let Some(stealth) = &info.stealth
    {
        lines.push(DialogLine::Blank);
        lines.push(DialogLine::Muted(
            "Private stealth URI (unlinked one-time destination per payment):".to_owned(),
        ));
        lines.push(DialogLine::Address(sanitize_untrusted_text(stealth)));
    } else if info.stealth.is_some() {
        lines.push(DialogLine::Blank);
        lines.push(DialogLine::Muted(
            "Run `xcr-console address` in your shell if an offline peer needs the full ML-KEM-768 URI."
                .to_owned(),
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use xcr_console_node::TempLayout;

    #[test]
    fn receive_lines_surfaces_handle_and_compact_short_code_without_dumping_huge_uri() {
        let huge_uri = format!("address/private:{}", "ab".repeat(1200));
        let info = ReceiveInfo {
            address: "address:1234abcd5678ef90".to_owned(),
            stealth: Some(huge_uri.clone()),
            short_code: Some("xcrsid1_ssh_compact_code".to_owned()),
            handle: Some("@sam.xcr (pending auto-claim)".to_owned()),
        };
        let lines = receive_lines(&info);
        assert!(lines.iter().any(|l| matches!(
            l,
            DialogLine::Chip(Tone::Warning, s) if s == "Handle: @sam.xcr (pending auto-claim)"
        )));
        assert!(lines.iter().any(|l| matches!(
            l,
            DialogLine::Code(s) if s == "xcrsid1_ssh_compact_code"
        )));
        assert!(!lines.iter().any(|l| matches!(
            l,
            DialogLine::Address(s) if s == &huge_uri
        )));
    }

    #[test]
    fn manual_lock_key_drops_cached_session_and_flags_sensitive_wipe() {
        let tmp = TempLayout::new("actions-lock");
        let _w = wallet_ops::create_wallet(&tmp.layout, "lock-passphrase-1", false).unwrap();
        let pin = ZeroizingPassphrase::new("lock-passphrase-1".to_owned());
        let (seed, role, payable, addr) =
            wallet_ops::unlock_active_wallet(&tmp.layout, &pin).unwrap();

        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);
        let (tx, rx) = mpsc::channel();
        app.unlock_with_session(&tmp.layout, pin, seed, role, &payable, addr, &tx);
        let _ = rx.try_recv();
        let _ = rx.try_recv();
        app.modal = None;
        app.needs_sensitive_wipe = false;

        let snap = LiveSnapshot::empty("testnet".to_owned());
        let mut painter = ScreenPainter::new();
        let mut backdrop = BackdropCache::new();
        handle_dashboard_key(
            Key::Char('u'),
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

        assert!(!app.is_unlocked());
        assert!(app.needs_sensitive_wipe);
        assert!(matches!(rx.try_recv(), Ok(WorkerCmd::ResetWallet(None))));
    }

    #[test]
    fn decoy_receive_and_history_actions_use_cached_seed_and_hide_real_sidecars() {
        let tmp = TempLayout::new("actions-decoy-isolation");
        let real_pass = "real-actions-pass-1";
        let decoy_pin = "decoy-actions-pin-9";
        let _real = wallet_ops::create_profile_wallet(
            &tmp.layout,
            Some("@hiddenreal.xcr"),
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

        let decoy_pw = ZeroizingPassphrase::new(decoy_pin.to_owned());
        let (seed, role, payable, addr) =
            wallet_ops::unlock_active_wallet(&tmp.layout, &decoy_pw).unwrap();
        assert!(role.is_decoy());

        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);
        let (tx, _rx) = mpsc::channel();
        app.unlock_with_session(&tmp.layout, decoy_pw, seed, role, &payable, addr, &tx);
        app.modal = None;

        let snap = LiveSnapshot::empty("testnet".to_owned());
        let mut painter = ScreenPainter::new();
        let mut backdrop = BackdropCache::new();

        // Receive action under decoy session must show decoy address and NEVER leak `@hiddenreal.xcr`:
        execute_wallet_action(
            PendingWalletAction::Receive,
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
        let Some(ActiveModal::Message { ref lines, .. }) = app.modal else {
            panic!("expected Receive modal");
        };
        assert!(
            lines
                .iter()
                .any(|l| matches!(l, DialogLine::Address(a) if a == &payable))
        );
        assert!(!lines.iter().any(|l| match l {
            DialogLine::Chip(_, s)
            | DialogLine::Text(s)
            | DialogLine::Code(s)
            | DialogLine::Muted(s)
            | DialogLine::Address(s) => s.contains("hiddenreal"),
            DialogLine::KeyVal(k, v) => k.contains("hiddenreal") || v.contains("hiddenreal"),
            DialogLine::Blank => false,
        }));

        // History action under decoy session uses `recent_activity_lines_with_seed` and stays empty:
        execute_wallet_action(
            PendingWalletAction::History,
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
        let Some(ActiveModal::Message { ref lines, .. }) = app.modal else {
            panic!("expected History modal");
        };
        assert!(lines.iter().any(|l| matches!(
            l,
            DialogLine::Muted(s) if s.contains("No payments or stealth memos")
        )));
    }
}
