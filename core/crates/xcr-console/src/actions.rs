//! Dashboard shortcut dispatch, cursor navigation, and wallet/node action execution.

use std::sync::mpsc::Sender;

use xcr_console_node::{Layout, LiveSnapshot};
use xcr_console_render::{BackdropCache, Mode, RainField, ScreenPainter, Tone};
use xcr_console_sys::Key;
use xcr_console_ui::{
    AppTab, DialogLine, Identity, ModalView, action_cols_per_row, actions_for_tab,
    build_dashboard_canvas, container_bounds, overlay_modal,
};
use xcr_console_wallet::{self as wallet_ops, ReceiveInfo};

use crate::state::{ActiveModal, AppState, PendingWalletAction, WorkerCmd};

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
    rain: &RainField,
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
        Some(rain),
    );
    let lines = [DialogLine::Chip(Tone::Primary, detail.to_owned())];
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
    rain: &RainField,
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
    rain: &RainField,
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
            if layout.wallet_file().exists() {
                app.modal = Some(ActiveModal::ConfirmReplace {
                    buf: String::new(),
                    for_restore_words: None,
                });
            } else {
                app.modal = Some(ActiveModal::NewPinFirst {
                    buf: String::new(),
                    error: None,
                    replace: false,
                    restore_words: None,
                });
            }
        }
        (AppTab::Wallet, "4") => {
            app.modal = Some(ActiveModal::RestoreWords {
                buf: String::new(),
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
        (AppTab::Wallet, "u") => {
            if app.pin.is_some() {
                app.pin = None;
                app.who = if layout.wallet_file().exists() {
                    Identity::Locked
                } else {
                    Identity::Missing
                };
                let _ = cmd_tx.send(WorkerCmd::ResetWallet(None));
            } else if layout.wallet_file().exists() {
                app.modal = Some(ActiveModal::Unlock {
                    buf: String::new(),
                    error: None,
                    after: PendingWalletAction::None,
                });
            } else {
                app.modal = Some(ActiveModal::Message {
                    title: "No Wallet Yet".to_owned(),
                    tone: Tone::Neutral,
                    lines: vec![DialogLine::Text(
                        "No wallet file exists yet. Press [3] New wallet or [4] Restore."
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
                    lines: vec![DialogLine::Chip(Tone::Success, text)],
                },
                Err(err) => ActiveModal::Message {
                    title: "Start Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(wallet_ops::sanitize_terminal_text(&err))],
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
                    lines: vec![DialogLine::Text(wallet_ops::sanitize_terminal_text(&text))],
                },
                Err(err) => ActiveModal::Message {
                    title: "Stop Failed".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(wallet_ops::sanitize_terminal_text(&err))],
                },
            });
        }
        (AppTab::Node, "3") => {
            app.modal = Some(ActiveModal::SelectNetwork {
                current: snap.network_name.clone(),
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
    rain: &RainField,
    mode: Mode,
    cmd_tx: &Sender<WorkerCmd>,
) {
    if !layout.wallet_file().exists() {
        app.modal = Some(ActiveModal::Message {
            title: "No Wallet Yet".to_owned(),
            tone: Tone::Neutral,
            lines: vec![DialogLine::Text(
                "Create a wallet with [3] New wallet or restore one with [4] Restore.".to_owned(),
            )],
        });
        return;
    }
    if app.pin.is_none() {
        app.modal = Some(ActiveModal::Unlock {
            buf: String::new(),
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
    rain: &RainField,
    mode: Mode,
    cmd_tx: &Sender<WorkerCmd>,
) {
    let Some(pin) = app.pin.as_ref() else {
        return;
    };
    match action {
        PendingWalletAction::None => {}
        PendingWalletAction::Receive => {
            paint_working_banner(
                "Receive Credits",
                "Deriving payable & private stealth addresses…",
                app,
                snap,
                cols,
                rows,
                painter,
                backdrop_cache,
                rain,
                mode,
            );
            app.modal = Some(match wallet_ops::receive_address(layout, pin) {
                Ok(info) => ActiveModal::Message {
                    title: "Receive Credits".to_owned(),
                    tone: Tone::Primary,
                    lines: receive_lines(&info),
                },
                Err(err) => ActiveModal::Message {
                    title: "Receive Credits".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(wallet_ops::sanitize_terminal_text(&err))],
                },
            });
        }
        PendingWalletAction::Send => {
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
            let res = wallet_ops::pay_this_wallet(layout, pin);
            let _ = cmd_tx.send(WorkerCmd::Refresh);
            app.modal = Some(match res {
                Ok(line) => ActiveModal::Message {
                    title: "Miner Rewards Target".to_owned(),
                    tone: Tone::Success,
                    lines: vec![DialogLine::Chip(
                        Tone::Success,
                        wallet_ops::sanitize_terminal_text(&line),
                    )],
                },
                Err(err) => ActiveModal::Message {
                    title: "Miner Rewards Target".to_owned(),
                    tone: Tone::Danger,
                    lines: vec![DialogLine::Text(wallet_ops::sanitize_terminal_text(&err))],
                },
            });
        }
    }
}

pub(crate) fn receive_lines(info: &ReceiveInfo) -> Vec<DialogLine> {
    let mut lines = vec![
        DialogLine::Muted("Payable address (first & last 4-char groups highlighted):".to_owned()),
        DialogLine::Address(wallet_ops::sanitize_terminal_text(&info.address)),
    ];
    if let Some(stealth) = &info.stealth {
        lines.push(DialogLine::Blank);
        lines.push(DialogLine::Muted(
            "Private stealth URI (unlinked one-time destination per payment):".to_owned(),
        ));
        lines.push(DialogLine::Address(wallet_ops::sanitize_terminal_text(
            stealth,
        )));
    }
    lines
}
