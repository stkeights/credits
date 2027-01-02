// SPDX-License-Identifier: AGPL-3.0-only
//! Non-blocking dashboard shortcut dispatch, cursor navigation, and async 16 MiB worker
//! action queueing (`[S5-H2]`, `[S5-H5]`, `[S5-E5]`, `[S5-C4]`).

use xcr_console_node::{Layout, LiveSnapshot};
use xcr_console_render::Tone;
use xcr_console_sys::Key;
use xcr_console_ui::{
    AppTab, DialogLine, action_cols_per_row, actions_for_tab, actions_for_wallet, container_bounds,
};
use xcr_console_wallet::{self as wallet_ops, ReceiveInfo, SlotRole};
use xcr_sdk::ZeroizingPassphrase;

use crate::state::{
    ActiveModal, AppState, PendingWalletAction, SecretInputBuf, sanitize_untrusted_text,
};
use crate::worker::{ActionJob, ActionJobKind, ActionTx, TelemetrySender, WorkerCmd};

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

/// Dispatches an async [`ActionJobKind`] (tagged with `app.session_epoch`) onto the dedicated
/// 16 MiB background worker thread and opens a non-blocking [`ActiveModal::Working`] card so the
/// TUI render loop never stalls.
pub(crate) fn enqueue_working_job(
    app: &mut AppState,
    action_tx: &ActionTx,
    title: &str,
    detail: &str,
    kind: ActionJobKind,
) {
    let job = ActionJob {
        session_epoch: app.session_epoch,
        kind,
    };
    if action_tx.submit(job) {
        app.modal = Some(ActiveModal::Working {
            title: title.to_owned(),
            detail: detail.to_owned(),
        });
    } else {
        app.modal = Some(ActiveModal::Message {
            title: sanitize_untrusted_text(title),
            tone: Tone::Warning,
            lines: vec![DialogLine::Text(
                "Background worker is shutting down; action was not submitted.".to_owned(),
            )],
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_dashboard_key(
    key: Key,
    app: &mut AppState,
    layout: &Layout,
    snap: &LiveSnapshot,
    auto_cutover_armed: bool,
    cols: usize,
    cmd_tx: &TelemetrySender,
    action_tx: &ActionTx,
) {
    let actions = match app.tab {
        AppTab::Wallet => actions_for_wallet(&app.who),
        _ => actions_for_tab(app.tab),
    };
    let count = actions.len();
    if count > 0 && app.selected_action >= count {
        app.selected_action = count - 1;
    }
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
                    auto_cutover_armed,
                    cmd_tx,
                    action_tx,
                );
            }
        }
        // `Esc` NEVER quits the unlocked dashboard (only closes modals or resets selection).
        Key::Esc => {
            app.selected_action = 0;
            app.in_paste = false;
        }
        Key::CtrlC => {
            app.clear_sensitive_state();
            app.should_quit = true;
        }
        Key::CtrlQ | Key::Char('q') => {
            request_dashboard_quit(app);
        }
        Key::Char('Q') => {
            if app.desktop_container {
                app.clear_sensitive_state();
                app.stop_miner_on_exit = true;
                app.should_quit = true;
            } else {
                request_dashboard_quit(app);
            }
        }
        Key::Char('?') => {
            app.reset_modal_ui();
            app.modal = Some(ActiveModal::CommandPalette {
                selected: 0,
                filter: String::new(),
            });
        }
        Key::Char('b' | 'B' | '*') => {
            app.hide_balance = !app.hide_balance;
        }
        Key::Char('a' | 'A') => {
            app.toggle_rain(layout);
        }
        Key::Char('w' | 'W') => app.set_tab(AppTab::Wallet),
        Key::Char('m' | 'M' | 'n' | 'N') => app.set_tab(AppTab::Node),
        Key::Char('R') => {
            cmd_tx.send(WorkerCmd::Refresh);
        }
        Key::Char('U') if snap.outdated_notice.is_some() => {
            trigger_action_code(
                "node-update",
                app,
                layout,
                snap,
                auto_cutover_armed,
                cmd_tx,
                action_tx,
            );
        }
        Key::Char(ch) => {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf).to_ascii_lowercase();
            trigger_action_code(&s, app, layout, snap, auto_cutover_armed, cmd_tx, action_tx);
        }
        Key::Backspace
        | Key::Delete
        | Key::Home
        | Key::End
        | Key::PageUp
        | Key::PageDown
        | Key::CtrlR
        | Key::CtrlU
        | Key::CtrlV
        | Key::CtrlW
        | Key::PasteStart
        | Key::PasteEnd => {}
        _ => {}
    }
}

fn request_dashboard_quit(app: &mut AppState) {
    if app.desktop_container {
        app.pending_hide_to_tray = true;
        return;
    }
    if app.is_unlocked() || app.is_working() {
        app.reset_modal_ui();
        app.modal = Some(ActiveModal::ConfirmQuit {
            in_flight: app.is_working(),
        });
    } else {
        app.should_quit = true;
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn trigger_action_code(
    code: &str,
    app: &mut AppState,
    layout: &Layout,
    snap: &LiveSnapshot,
    auto_cutover_armed: bool,
    cmd_tx: &TelemetrySender,
    action_tx: &ActionTx,
) {
    match (app.tab, code) {
        (_, "refresh") | (AppTab::Node, "r") => {
            cmd_tx.send(WorkerCmd::Refresh);
        }
        (_, "q") => {
            request_dashboard_quit(app);
        }
        (_, "quit-stop-miner") => {
            app.clear_sensitive_state();
            app.stop_miner_on_exit = true;
            app.should_quit = true;
        }
        (_, "?") => {
            app.reset_modal_ui();
            app.modal = Some(ActiveModal::CommandPalette {
                selected: 0,
                filter: String::new(),
            });
        }
        (_, "b") => {
            app.hide_balance = !app.hide_balance;
        }
        (_, "a" | "toggle-rain") => {
            app.toggle_rain(layout);
        }
        (AppTab::Wallet, "1" | "r") | (_, "receive") => {
            require_unlocked_or_prompt(
                PendingWalletAction::Receive,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "2" | "s") | (_, "send") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Send"));
                return;
            }
            require_unlocked_or_prompt(PendingWalletAction::Send, app, layout, cmd_tx, action_tx);
        }
        (AppTab::Wallet, "z") | (_, "shielded") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("PQ ZK Shielded Pool"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::ShieldedPool,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "v") | (_, "vault") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Safety Vault"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::SafetyVault,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "3") | (_, "new-wallet") => {
            app.modal = Some(ActiveModal::ChooseHandle {
                buf: String::new(),
                error: None,
            });
        }
        (AppTab::Wallet, "4") | (_, "restore") => {
            app.modal = Some(ActiveModal::RestoreWords {
                buf: SecretInputBuf::recovery_phrase(),
                error: None,
            });
        }
        (AppTab::Wallet, "5") | (_, "pay-this-wallet") => {
            require_unlocked_or_prompt(
                PendingWalletAction::PayThisWallet,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "h") | (_, "history") => {
            require_unlocked_or_prompt(
                PendingWalletAction::History,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "p") | (_, "profiles") => {
            app.modal = Some(ActiveModal::Profiles {
                profiles: wallet_ops::list_wallet_profiles(layout),
                active: wallet_ops::active_profile_name(layout),
                buf: String::new(),
                error: None,
            });
        }
        (_, "verify-backup") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Verify Backup"));
                return;
            }
            if wallet_ops::has_active_wallet(layout) && !app.is_unlocked() {
                require_unlocked_or_prompt(
                    PendingWalletAction::VerifyBackup,
                    app,
                    layout,
                    cmd_tx,
                    action_tx,
                );
            } else {
                app.modal = Some(ActiveModal::VerifyBackup {
                    buf: SecretInputBuf::backup_plate(),
                    error: None,
                });
            }
        }
        (_, "sweep-node") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Sweep Node"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::SweepNodeWallet,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (_, "century-plate") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Century Metal Plate"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::CenturyPlate,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (_, "duress-sos") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Duress PIN / Silent SOS"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::DuressSetup,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "k") | (_, "rotate-pq") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Rotate PQ Key"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::RotatePqKey,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "e") | (_, "escape-key") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Escape Key"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::EscapeKey,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "g") | (_, "guardian") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Stateless Guardian"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::Guardian,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "t") | (_, "handle-pins") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("TOFU Handle Pins"));
                return;
            }
            require_unlocked_or_prompt(
                PendingWalletAction::ApproveHandlePin,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "d") | (_, "pair-device") => {
            app.modal = Some(ActiveModal::PairChoose {
                has_unlocked: app.is_unlocked()
                    && !wallet_ops::is_active_profile_watch_only(layout),
            });
        }
        (_, "U") | (_, "node-update") if snap.outdated_notice.is_some() => {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Could not locate xcr-console executable: {e}"));
            enqueue_working_job(
                app,
                action_tx,
                "Checking & Triggering Update",
                "Querying local node release status and triggering verified self-update…",
                ActionJobKind::TriggerNodeUpdate {
                    layout: layout.clone(),
                    exe,
                },
            );
        }
        (AppTab::Wallet, "u") | (_, "unlock-lock") => {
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
        (AppTab::Node, "1") | (_, "node-start") => {
            let exe = std::env::current_exe()
                .map_err(|e| format!("Could not locate xcr-console executable: {e}"));
            enqueue_working_job(
                app,
                action_tx,
                "Starting Miner & Node",
                "Launching detached background mesh peer…",
                ActionJobKind::StartNode {
                    layout: layout.clone(),
                    exe,
                },
            );
        }
        (AppTab::Node, "2") | (_, "node-stop") => {
            enqueue_working_job(
                app,
                action_tx,
                "Stopping Miner & Node",
                "Sending graceful WAL-flush shutdown to local background node…",
                ActionJobKind::StopNode {
                    layout: layout.clone(),
                },
            );
        }
        (AppTab::Node, "3") | (_, "node-network") => {
            app.modal = Some(ActiveModal::SelectNetwork {
                current: sanitize_untrusted_text(&snap.network_name),
                was_running: snap.node_status.running,
                auto_cutover_armed,
                testnet_pinned: layout.is_testnet_pinned(),
            });
        }
        (AppTab::Node, "l") | (_, "node-logs") => {
            enqueue_working_job(
                app,
                action_tx,
                "Loading Node Logs",
                "Reading sanitized node.log tail…",
                ActionJobKind::NodeLogs {
                    layout: layout.clone(),
                },
            );
        }
        (AppTab::Node, "i") | (_, "node-readiness") => {
            enqueue_working_job(
                app,
                action_tx,
                "Running Launch-Night Readiness Check",
                "Inspecting permissions, reward routing, UDP/RPC, UTC clock, and WAL health…",
                ActionJobKind::NodeReadiness {
                    layout: layout.clone(),
                },
            );
        }
        _ => {}
    }
}

fn require_unlocked_or_prompt(
    action: PendingWalletAction,
    app: &mut AppState,
    layout: &Layout,
    cmd_tx: &TelemetrySender,
    action_tx: &ActionTx,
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
    execute_wallet_action(action, app, layout, cmd_tx, action_tx);
}

pub(crate) fn execute_wallet_action(
    action: PendingWalletAction,
    app: &mut AppState,
    layout: &Layout,
    cmd_tx: &TelemetrySender,
    action_tx: &ActionTx,
) {
    let is_watch_only = wallet_ops::is_active_profile_watch_only(layout);
    if !is_watch_only && !app.is_unlocked() {
        return;
    }

    match action {
        PendingWalletAction::None => {}
        PendingWalletAction::Receive => {
            let (seed, role) = if is_watch_only {
                (None, SlotRole::Alone)
            } else if let Some(session) = app.session.as_ref() {
                (Some(session.seed.clone()), session.role)
            } else {
                return;
            };
            enqueue_working_job(
                app,
                action_tx,
                "Receive Credits",
                "Deriving @handle, compact stealth ID & payable address…",
                ActionJobKind::Receive {
                    layout: layout.clone(),
                    is_watch_only,
                    seed,
                    role,
                },
            );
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
            let (pin, new_address) = if is_watch_only {
                (
                    ZeroizingPassphrase::new(String::new()),
                    app.active_account_address_display(),
                )
            } else {
                let Some(session) = app.session.as_ref() else {
                    return;
                };
                let addr = xcr_sdk::format_payable_address(&session.address);
                (session.pin.clone(), addr)
            };
            let current_target = wallet_ops::current_pay_to_summary(layout);
            let new_profile = wallet_ops::active_profile_name(layout);
            app.modal = Some(ActiveModal::ConfirmPayThisWallet {
                current_target,
                new_profile,
                new_address,
                pin,
                buf: String::new(),
                error: None,
            });
        }
        PendingWalletAction::History => {
            let (seed, role, title, detail) = if is_watch_only {
                (
                    None,
                    SlotRole::Alone,
                    "Cold Treasury Audit",
                    "Scanning watched Account & Stealth outputs via local node…",
                )
            } else if let Some(session) = app.session.as_ref() {
                (
                    Some(session.seed.clone()),
                    session.role,
                    "Wallet Activity",
                    "Decrypting segmented activity log & stealth memos…",
                )
            } else {
                return;
            };
            enqueue_working_job(
                app,
                action_tx,
                title,
                detail,
                ActionJobKind::History {
                    layout: layout.clone(),
                    is_watch_only,
                    seed,
                    role,
                },
            );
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
            let Some(session) = app.session.as_ref() else {
                return;
            };
            enqueue_working_job(
                app,
                action_tx,
                "Sweep Node Wallet",
                "Checking node.wallet balance & transferring available funds…",
                ActionJobKind::SweepNodeWallet {
                    layout: layout.clone(),
                    pin: session.pin.clone(),
                },
            );
        }
        PendingWalletAction::RotatePqKey => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("Rotate PQ Key"));
                return;
            }
            let account_address = app.active_account_address_display();
            app.modal = Some(ActiveModal::PqKeyRotation {
                account_address,
                security: app.wallet_security.clone(),
                buf: String::new(),
                error: None,
            });
        }
        PendingWalletAction::EscapeKey => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("Escape Key"));
                return;
            }
            let account_address = app.active_account_address_display();
            app.modal = Some(ActiveModal::EscapeKeyRecovery {
                account_address,
                security: app.wallet_security.clone(),
                buf: String::new(),
                error: None,
            });
        }
        PendingWalletAction::Guardian => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("Stateless Guardian"));
                return;
            }
            cmd_tx.send(WorkerCmd::RefreshSecurity);
            let account_address = app.active_account_address_display();
            app.modal = Some(ActiveModal::StatelessGuardian {
                account_address,
                guardian: app.wallet_security.guardian.clone(),
                buf: String::new(),
                error: None,
            });
        }
        PendingWalletAction::ApproveHandlePin => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("TOFU Handle Pins"));
                return;
            }
            let Some(session) = app.session.as_ref() else {
                return;
            };
            enqueue_working_job(
                app,
                action_tx,
                "Loading TOFU Handle Pins",
                "Reading recorded @handle.xcr pins on 16 MiB worker…",
                ActionJobKind::LoadHandlePins {
                    layout: layout.clone(),
                    pin: session.pin.clone(),
                },
            );
        }
        PendingWalletAction::ShieldedPool => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("PQ ZK Shielded Pool"));
                return;
            }
            let Some(session) = app.session.as_ref() else {
                return;
            };
            enqueue_working_job(
                app,
                action_tx,
                "PQ ZK Shielded Pool",
                "Scanning shielded notes & deriving viewing keys on 16 MiB worker…",
                ActionJobKind::LoadShieldedPool {
                    layout: layout.clone(),
                    seed: session.seed.clone(),
                    role: session.role,
                },
            );
        }
        PendingWalletAction::SafetyVault => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("Safety Vault"));
                return;
            }
            let Some(session) = app.session.as_ref() else {
                return;
            };
            enqueue_working_job(
                app,
                action_tx,
                "On-Chain Safety Vault",
                "Querying live vault balance, cooling delay & pending withdrawals…",
                ActionJobKind::LoadSafetyVault {
                    layout: layout.clone(),
                    seed: session.seed.clone(),
                    role: session.role,
                },
            );
        }
        PendingWalletAction::CenturyPlate => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("Century Metal Plate"));
                return;
            }
            app.modal = Some(ActiveModal::SecurityConfirm {
                title: "Export Century Metal Plate (RS(44,36))".to_owned(),
                summary: "Re-enter your wallet passphrase to reveal the language-neutral RS(44,36) metal plate backup."
                    .to_owned(),
                buf: SecretInputBuf::passphrase(),
                error: None,
                op: crate::state::SecurityConfirmOp::ExportCenturyPlate,
            });
        }
        PendingWalletAction::DuressSetup => {
            if is_watch_only {
                app.modal = Some(watch_only_blocked_modal("Duress PIN / Silent SOS"));
                return;
            }
            app.modal = Some(ActiveModal::DuressSetupHub);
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
    if let Some(shielded) = &info.shielded {
        lines.push(DialogLine::Muted(
            "Shielded pool address (Mainnet private-by-default receive ID):".to_owned(),
        ));
        lines.push(DialogLine::Address(sanitize_untrusted_text(shielded)));
        lines.push(DialogLine::Blank);
    }
    lines.push(DialogLine::Muted(
        "Public Account address (first & last 4-char groups highlighted):".to_owned(),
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
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::time::Duration;
    use xcr_console_node::TempLayout;

    use crate::modals::{build_modal_view, handle_modal_key};
    use crate::worker::{StopSignal, spawn_action_worker, telemetry_channel};

    #[test]
    fn receive_lines_surfaces_handle_and_compact_short_code_without_dumping_huge_uri() {
        let huge_uri = format!("address/private:{}", "ab".repeat(1200));
        let info = ReceiveInfo {
            address: "address:1234abcd5678ef90".to_owned(),
            shielded: Some("address/shielded:deadbeef1234".to_owned()),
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
        assert!(lines.iter().any(|l| matches!(
            l,
            DialogLine::Address(s) if s == "address/shielded:deadbeef1234"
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
        let stop = StopSignal::new();
        let (tx, rx) = telemetry_channel(stop.clone());
        let (action_tx, _action_rx, mut action_guard) = spawn_action_worker(stop).unwrap();
        app.unlock_with_session(&tmp.layout, pin, seed, role, &payable, addr, &tx);
        let _ = rx.try_recv();
        let _ = rx.try_recv();
        app.modal = None;
        app.needs_sensitive_wipe = false;

        let snap = LiveSnapshot::empty("testnet".to_owned());
        handle_dashboard_key(
            Key::Char('u'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            80,
            &tx,
            &action_tx,
        );

        assert!(!app.is_unlocked());
        assert!(app.needs_sensitive_wipe);
        assert!(matches!(
            rx.try_recv(),
            Some(WorkerCmd::ResetWallet { wallet: None, .. })
        ));

        action_tx.request_stop();
        assert!(action_guard.wait_and_join_bounded(Duration::from_millis(250)));
    }

    #[test]
    fn key_shift_u_triggers_update_without_shadowing_wallet_unlock_key() {
        let tmp = TempLayout::new("actions-outdated-update-key");
        for tab in [AppTab::Wallet, AppTab::Node] {
            let mut app = AppState::new(&tmp.layout, tab);
            let stop = StopSignal::new();
            let (tx, _rx) = telemetry_channel(stop.clone());
            let (action_tx, _action_rx, mut action_guard) = spawn_action_worker(stop).unwrap();

            let mut snap = LiveSnapshot::empty("mainnet".to_owned());
            snap.outdated_notice = Some(
                "OUT OF DATE: this build is 210 (8 of 13 peers on a newer build). Press [U] to update."
                    .to_owned(),
            );
            // Lowercase 'u' must NOT hijack the Wallet Unlock/Lock key even when outdated.
            handle_dashboard_key(
                Key::Char('u'),
                &mut app,
                &tmp.layout,
                &snap,
                true,
                100,
                &tx,
                &action_tx,
            );
            assert!(
                !app.is_working(),
                "lowercase 'u' must not dispatch TriggerNodeUpdate on {tab:?}"
            );

            // Uppercase 'U' dispatches TriggerNodeUpdate off-thread on both tabs.
            app.modal = None;
            handle_dashboard_key(
                Key::Char('U'),
                &mut app,
                &tmp.layout,
                &snap,
                true,
                100,
                &tx,
                &action_tx,
            );
            assert!(
                app.is_working(),
                "pressing 'U' while outdated_notice is active on {tab:?} must dispatch TriggerNodeUpdate off-thread"
            );

            action_tx.request_stop();
            assert!(action_guard.wait_and_join_bounded(Duration::from_millis(500)));
        }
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
        let stop = StopSignal::new();
        let (tx, _rx) = telemetry_channel(stop.clone());
        let (action_tx, action_rx, mut action_guard) = spawn_action_worker(stop).unwrap();
        app.unlock_with_session(&tmp.layout, decoy_pw, seed, role, &payable, addr, &tx);
        app.modal = None;

        // Receive action under decoy session dispatches to 16 MiB worker without blocking UI thread,
        // shows decoy address, and NEVER leaks `@hiddenreal.xcr`:
        execute_wallet_action(
            PendingWalletAction::Receive,
            &mut app,
            &tmp.layout,
            &tx,
            &action_tx,
        );
        assert!(app.is_working(), "Receive must run off main TUI thread");
        let recv_res = action_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("receive action result");
        app.apply_action_result(recv_res, &tmp.layout, &tx, &action_tx);

        let Some(ActiveModal::ReceiveModal { ref info, .. }) = app.modal else {
            panic!("expected ReceiveModal");
        };
        let lines = receive_lines(info);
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
            _ => false,
        }));

        // History action under decoy session runs off main thread via `recent_activity_lines_with_seed`:
        execute_wallet_action(
            PendingWalletAction::History,
            &mut app,
            &tmp.layout,
            &tx,
            &action_tx,
        );
        assert!(app.is_working(), "History must run off main TUI thread");
        let hist_res = action_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("history action result");
        app.apply_action_result(hist_res, &tmp.layout, &tx, &action_tx);

        let Some(ActiveModal::Message { ref lines, .. }) = app.modal else {
            panic!("expected History modal");
        };
        assert!(lines.iter().any(|l| matches!(
            l,
            DialogLine::Muted(s) if s.contains("No payments or stealth memos")
        )));

        action_tx.request_stop();
        assert!(action_guard.wait_and_join_bounded(Duration::from_millis(250)));
    }

    #[test]
    fn k_e_g_hotkeys_open_pq_escape_and_guardian_modals_wipe_secrets_and_dispatch_off_thread() {
        let tmp = TempLayout::new("actions-keg-modals");
        let pass = "pq-security-pass-1";
        let _w = wallet_ops::create_wallet(&tmp.layout, pass, false).unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let (seed, role, payable, addr) =
            wallet_ops::unlock_active_wallet(&tmp.layout, &pin).unwrap();

        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);
        let stop = StopSignal::new();
        let (tx, _rx) = telemetry_channel(stop.clone());
        let (action_tx, action_rx, mut action_guard) = spawn_action_worker(stop).unwrap();
        app.unlock_with_session(&tmp.layout, pin, seed, role, &payable, addr, &tx);
        app.modal = None;

        let snap = LiveSnapshot::empty("testnet".to_owned());

        // 1. `[k]` opens PQ Key Rotation modal -> SecurityConfirm (`SecretInputBuf`) -> 16 MiB worker:
        handle_dashboard_key(
            Key::Char('k'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            100,
            &tx,
            &action_tx,
        );
        assert!(matches!(app.modal, Some(ActiveModal::PqKeyRotation { .. })));
        let built_k = build_modal_view(app.modal.as_ref().unwrap(), false, None);
        assert!(built_k.title.contains("SLH-DSA-256s"));

        // Enter default (`slh-dsa-256s`) -> transitions to SecurityConfirm with SecretInputBuf:
        app.needs_sensitive_wipe = false;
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
            Some(ActiveModal::SecurityConfirm { .. })
        ));
        assert!(app.needs_sensitive_wipe);

        // Type passphrase into SecurityConfirm and press Enter -> dispatches off main thread!
        for ch in pass.chars() {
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
        app.needs_sensitive_wipe = false;
        handle_modal_key(
            Key::Enter,
            &mut app,
            &tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );
        assert!(
            app.is_working(),
            "PQ rotation must dispatch to 16 MiB background worker without blocking main thread"
        );
        assert!(app.needs_sensitive_wipe);
        let k_res = action_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("PQ rotation worker result");
        app.apply_action_result(k_res, &tmp.layout, &tx, &action_tx);
        // Without a running local node, worker returns sanitized failure modal (zero panics/ANSI):
        let Some(ActiveModal::Message {
            ref title,
            ref lines,
            ..
        }) = app.modal
        else {
            panic!("expected PQ rotation result modal");
        };
        assert!(title.contains("PQ Key Rotation"));
        assert!(!lines.is_empty());
        app.close_modal();

        // 2. `[e]` opens Escape Key Recovery modal and wipes on Esc:
        app.needs_sensitive_wipe = false;
        handle_dashboard_key(
            Key::Char('e'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            100,
            &tx,
            &action_tx,
        );
        assert!(matches!(
            app.modal,
            Some(ActiveModal::EscapeKeyRecovery { .. })
        ));
        let built_e = build_modal_view(app.modal.as_ref().unwrap(), false, None);
        assert!(built_e.title.contains("Escape-Key"));

        // Type "register" -> SecurityConfirm -> Esc wipes secrets & triggers needs_sensitive_wipe:
        for ch in "register".chars() {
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
        assert!(matches!(
            app.modal,
            Some(ActiveModal::SecurityConfirm { .. })
        ));
        app.needs_sensitive_wipe = false;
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

        // 3. `[g]` opens Stateless Guardian modal -> SecurityConfirm -> dispatches off main thread:
        handle_dashboard_key(
            Key::Char('g'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            100,
            &tx,
            &action_tx,
        );
        assert!(matches!(
            app.modal,
            Some(ActiveModal::StatelessGuardian { .. })
        ));
        let built_g = build_modal_view(app.modal.as_ref().unwrap(), false, None);
        assert!(built_g.title.contains("Stateless Guardian"));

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
            Some(ActiveModal::SecurityConfirm { .. })
        ));
        for ch in pass.chars() {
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
        assert!(app.is_working());
        let g_res = action_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("Guardian worker result");
        app.apply_action_result(g_res, &tmp.layout, &tx, &action_tx);
        assert!(matches!(app.modal, Some(ActiveModal::Message { .. })));

        action_tx.request_stop();
        assert!(action_guard.wait_and_join_bounded(Duration::from_millis(250)));
    }

    #[test]
    fn esc_never_quits_unlocked_dashboard_and_b_question_z_v_l_i_hotkeys_work() {
        let tmp = TempLayout::new("actions-esc-safety-and-wave5");
        let pass = "safety-test-pass-1";
        let _w = wallet_ops::create_wallet(&tmp.layout, pass, false).unwrap();
        let pin = ZeroizingPassphrase::new(pass.to_owned());
        let (seed, role, payable, addr) =
            wallet_ops::unlock_active_wallet(&tmp.layout, &pin).unwrap();

        let mut app = AppState::new(&tmp.layout, AppTab::Wallet);
        let stop = StopSignal::new();
        let (tx, _rx) = telemetry_channel(stop.clone());
        let (action_tx, action_rx, mut action_guard) = spawn_action_worker(stop).unwrap();
        app.unlock_with_session(&tmp.layout, pin, seed, role, &payable, addr, &tx);
        app.modal = None;

        let snap = LiveSnapshot::empty("testnet".to_owned());

        // Esc on unlocked dashboard MUST NOT quit or lock the wallet:
        handle_dashboard_key(
            Key::Esc,
            &mut app,
            &tmp.layout,
            &snap,
            true,
            80,
            &tx,
            &action_tx,
        );
        assert!(!app.should_quit, "Esc must NEVER quit the dashboard");
        assert!(app.is_unlocked(), "Esc must NEVER wipe an unlocked session");

        // `b` / `*` toggles hide_balance:
        assert!(!app.hide_balance);
        handle_dashboard_key(
            Key::Char('b'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            80,
            &tx,
            &action_tx,
        );
        assert!(app.hide_balance);
        handle_dashboard_key(
            Key::Char('*'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            80,
            &tx,
            &action_tx,
        );
        assert!(!app.hide_balance);

        // `q` on unlocked dashboard prompts ConfirmQuit instead of wiping without warning:
        handle_dashboard_key(
            Key::Char('q'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            80,
            &tx,
            &action_tx,
        );
        assert!(!app.should_quit);
        assert!(matches!(app.modal, Some(ActiveModal::ConfirmQuit { .. })));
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
        assert!(!app.should_quit);

        // `?` opens categorized CommandPalette:
        handle_dashboard_key(
            Key::Char('?'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            80,
            &tx,
            &action_tx,
        );
        assert!(matches!(
            app.modal,
            Some(ActiveModal::CommandPalette { .. })
        ));
        handle_modal_key(
            Key::Esc,
            &mut app,
            &tmp.layout,
            &snap,
            true,
            &tx,
            &action_tx,
        );

        // `[z]` dispatches ShieldedPoolHub off-thread:
        handle_dashboard_key(
            Key::Char('z'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            80,
            &tx,
            &action_tx,
        );
        assert!(app.is_working());
        let z_res = action_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("shielded pool overview");
        app.apply_action_result(z_res, &tmp.layout, &tx, &action_tx);
        assert!(matches!(
            app.modal,
            Some(ActiveModal::ShieldedPoolHub { .. })
        ));
        app.close_modal();

        // `[v]` dispatches SafetyVaultHub off-thread:
        handle_dashboard_key(
            Key::Char('v'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            80,
            &tx,
            &action_tx,
        );
        assert!(app.is_working());
        let v_res = action_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("safety vault overview");
        app.apply_action_result(v_res, &tmp.layout, &tx, &action_tx);
        assert!(matches!(
            app.modal,
            Some(ActiveModal::SafetyVaultHub { .. })
        ));
        app.close_modal();

        // Node tab `[l]` opens NodeLogs and `[i]` opens NodeReadiness:
        app.set_tab(AppTab::Node);
        handle_dashboard_key(
            Key::Char('l'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            80,
            &tx,
            &action_tx,
        );
        let l_res = action_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("node logs");
        app.apply_action_result(l_res, &tmp.layout, &tx, &action_tx);
        assert!(matches!(app.modal, Some(ActiveModal::NodeLogs { .. })));
        app.close_modal();

        handle_dashboard_key(
            Key::Char('i'),
            &mut app,
            &tmp.layout,
            &snap,
            true,
            80,
            &tx,
            &action_tx,
        );
        let i_res = action_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("node readiness");
        app.apply_action_result(i_res, &tmp.layout, &tx, &action_tx);
        assert!(matches!(app.modal, Some(ActiveModal::NodeReadiness { .. })));

        action_tx.request_stop();
        assert!(action_guard.wait_and_join_bounded(Duration::from_millis(250)));
    }
}
