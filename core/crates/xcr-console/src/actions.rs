// SPDX-License-Identifier: Apache-2.0
//! Non-blocking dashboard shortcut dispatch, cursor navigation, and async 16 MiB worker
//! action queueing (`[S5-H2]`, `[S5-H5]`, `[S5-E5]`, `[S5-C4]`).

use xcr_console_node::{Layout, LiveSnapshot};
use xcr_console_render::Tone;
use xcr_console_sys::Key;
use xcr_console_ui::{AppTab, DialogLine, action_cols_per_row, actions_for_tab, container_bounds};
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
                    auto_cutover_armed,
                    cmd_tx,
                    action_tx,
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
            trigger_action_code(&s, app, layout, snap, auto_cutover_armed, cmd_tx, action_tx);
        }
        Key::Backspace => {}
    }
}

fn trigger_action_code(
    code: &str,
    app: &mut AppState,
    layout: &Layout,
    snap: &LiveSnapshot,
    auto_cutover_armed: bool,
    cmd_tx: &TelemetrySender,
    action_tx: &ActionTx,
) {
    match (app.tab, code) {
        (_, "r") => {
            cmd_tx.send(WorkerCmd::Refresh);
        }
        (_, "q") => {
            app.should_quit = true;
        }
        (AppTab::Wallet, "1") => {
            require_unlocked_or_prompt(
                PendingWalletAction::Receive,
                app,
                layout,
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "2") => {
            if wallet_ops::is_active_profile_watch_only(layout) {
                app.modal = Some(watch_only_blocked_modal("Send"));
                return;
            }
            require_unlocked_or_prompt(PendingWalletAction::Send, app, layout, cmd_tx, action_tx);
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
                cmd_tx,
                action_tx,
            );
        }
        (AppTab::Wallet, "h") => {
            require_unlocked_or_prompt(
                PendingWalletAction::History,
                app,
                layout,
                cmd_tx,
                action_tx,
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
        (AppTab::Wallet, "s") => {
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
        (AppTab::Wallet, "k") => {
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
        (AppTab::Wallet, "e") => {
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
        (AppTab::Wallet, "g") => {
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
        (AppTab::Wallet, "t") => {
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
        (AppTab::Wallet, "d") => {
            app.modal = Some(ActiveModal::PairChoose {
                has_unlocked: app.is_unlocked()
                    && !wallet_ops::is_active_profile_watch_only(layout),
            });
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
        (AppTab::Node, "2") => {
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
        (AppTab::Node, "3") => {
            app.modal = Some(ActiveModal::SelectNetwork {
                current: sanitize_untrusted_text(&snap.network_name),
                was_running: snap.node_status.running,
                auto_cutover_armed,
                testnet_pinned: layout.is_testnet_pinned(),
            });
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
            let pin = if is_watch_only {
                ZeroizingPassphrase::new(String::new())
            } else {
                let Some(session) = app.session.as_ref() else {
                    return;
                };
                session.pin.clone()
            };
            enqueue_working_job(
                app,
                action_tx,
                "Miner Rewards Target",
                "Saving reward public key for your local miner/node…",
                ActionJobKind::PayThisWallet {
                    layout: layout.clone(),
                    pin,
                },
            );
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
        let built_k = build_modal_view(app.modal.as_ref().unwrap());
        assert!(built_k.title.contains("SLH-DSA-256s"));

        // Enter default (`slh-dsa-256s`) -> transitions to SecurityConfirm with SecretInputBuf:
        app.needs_sensitive_wipe = false;
        handle_modal_key(Key::Enter, &mut app, &tmp.layout, &tx, &action_tx);
        assert!(matches!(
            app.modal,
            Some(ActiveModal::SecurityConfirm { .. })
        ));
        assert!(app.needs_sensitive_wipe);

        // Type passphrase into SecurityConfirm and press Enter -> dispatches off main thread!
        for ch in pass.chars() {
            handle_modal_key(Key::Char(ch), &mut app, &tmp.layout, &tx, &action_tx);
        }
        app.needs_sensitive_wipe = false;
        handle_modal_key(Key::Enter, &mut app, &tmp.layout, &tx, &action_tx);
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
        let built_e = build_modal_view(app.modal.as_ref().unwrap());
        assert!(built_e.title.contains("Escape-Key"));

        // Type "register" -> SecurityConfirm -> Esc wipes secrets & triggers needs_sensitive_wipe:
        for ch in "register".chars() {
            handle_modal_key(Key::Char(ch), &mut app, &tmp.layout, &tx, &action_tx);
        }
        handle_modal_key(Key::Enter, &mut app, &tmp.layout, &tx, &action_tx);
        assert!(matches!(
            app.modal,
            Some(ActiveModal::SecurityConfirm { .. })
        ));
        app.needs_sensitive_wipe = false;
        handle_modal_key(Key::Esc, &mut app, &tmp.layout, &tx, &action_tx);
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
        let built_g = build_modal_view(app.modal.as_ref().unwrap());
        assert!(built_g.title.contains("Stateless Guardian"));

        handle_modal_key(Key::Enter, &mut app, &tmp.layout, &tx, &action_tx);
        assert!(matches!(
            app.modal,
            Some(ActiveModal::SecurityConfirm { .. })
        ));
        for ch in pass.chars() {
            handle_modal_key(Key::Char(ch), &mut app, &tmp.layout, &tx, &action_tx);
        }
        handle_modal_key(Key::Enter, &mut app, &tmp.layout, &tx, &action_tx);
        assert!(app.is_working());
        let g_res = action_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("Guardian worker result");
        app.apply_action_result(g_res, &tmp.layout, &tx, &action_tx);
        assert!(matches!(app.modal, Some(ActiveModal::Message { .. })));

        action_tx.request_stop();
        assert!(action_guard.wait_and_join_bounded(Duration::from_millis(250)));
    }
}
