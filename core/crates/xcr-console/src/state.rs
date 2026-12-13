// SPDX-License-Identifier: Apache-2.0
//! Application state, scoped background telemetry worker, and always-live 40-FPS render/event loop.

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use xcr_console_node::{Layout, LiveSnapshot, fetch_snapshot};
use xcr_console_render::{BackdropCache, Mode, RainField, ScreenPainter, Tone};
use xcr_console_sys::{Event, Key, RawSession};
use xcr_console_ui::{
    AppTab, DialogLine, Identity, ModalInput, ModalView, build_dashboard_canvas, overlay_modal,
};
use xcr_console_wallet::{self as wallet_ops, NewWallet};
use xcr_sdk::ZeroizingPassphrase;
use xcr_types::Address;

use crate::actions::handle_dashboard_key;
use crate::modals::{build_modal_view, handle_modal_key};

const FRAME_BUDGET: Duration = Duration::from_millis(25);
const TELEMETRY_INTERVAL: Duration = Duration::from_secs(2);
const IDLE_LOCK_TIMEOUT: Duration = Duration::from_secs(15 * 60);

pub(crate) enum WorkerCmd {
    Refresh,
    ResetWallet(Option<(Address, Option<ZeroizingPassphrase>)>),
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingWalletAction {
    None,
    Receive,
    Send,
    PayThisWallet,
    History,
    VerifyBackup,
    SweepNodeWallet,
}

pub(crate) enum ActiveModal {
    Message {
        title: String,
        tone: Tone,
        lines: Vec<DialogLine>,
    },
    Unlock {
        buf: String,
        error: Option<String>,
        after: PendingWalletAction,
    },
    ChooseHandle {
        buf: String,
        error: Option<String>,
    },
    ConfirmReplace {
        buf: String,
        desired_handle: Option<String>,
        for_restore_words: Option<String>,
    },
    NewPinFirst {
        buf: String,
        error: Option<String>,
        replace: bool,
        desired_handle: Option<String>,
        restore_words: Option<String>,
    },
    NewPinConfirm {
        first: ZeroizingPassphrase,
        buf: String,
        replace: bool,
        desired_handle: Option<String>,
        restore_words: Option<String>,
    },
    BackupWords {
        created: NewWallet,
        buf: String,
        reminded: bool,
    },
    RestoreWords {
        buf: String,
        error: Option<String>,
    },
    Profiles {
        profiles: Vec<String>,
        active: String,
        buf: String,
        error: Option<String>,
    },
    VerifyBackup {
        buf: String,
        error: Option<String>,
    },
    SendRecipient {
        buf: String,
        error: Option<String>,
    },
    SendAmount {
        to: String,
        buf: String,
        error: Option<String>,
    },
    SendMemo {
        to: String,
        amount: String,
        buf: String,
    },
    SendConfirm {
        to: String,
        amount: String,
        memo: String,
        buf: String,
    },
    SelectNetwork {
        current: String,
        was_running: bool,
    },
}

impl ActiveModal {
    fn zeroize_secrets(&mut self) {
        match self {
            Self::Unlock { buf, .. }
            | Self::NewPinFirst { buf, .. }
            | Self::NewPinConfirm { buf, .. }
            | Self::RestoreWords { buf, .. }
            | Self::VerifyBackup { buf, .. }
            | Self::BackupWords { buf, .. } => wipe_string(buf),
            _ => {}
        }
        if let Self::NewPinFirst {
            restore_words: Some(w),
            ..
        }
        | Self::NewPinConfirm {
            restore_words: Some(w),
            ..
        }
        | Self::ConfirmReplace {
            for_restore_words: Some(w),
            ..
        } = self
        {
            wipe_string(w);
        }
    }
}

impl Drop for ActiveModal {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

pub(crate) fn wipe_string(s: &mut String) {
    let mut bytes = std::mem::take(s).into_bytes();
    xcr_secrets::wipe_vec(&mut bytes);
}

/// Formats the unlocked dashboard `Identity::Open { text }` string, attaching any owned/pending
/// `@handle.xcr` or non-default profile badge on the header line above `address:...`.
pub(crate) fn open_identity_label(
    layout: &Layout,
    pin: &ZeroizingPassphrase,
) -> Result<(String, Address), String> {
    let (payable_addr, address) = wallet_ops::account_identity(layout, pin)?;
    let profile = wallet_ops::active_profile_name(layout);
    let watch_tag = if wallet_ops::is_active_profile_watch_only(layout) {
        " [watch-only]"
    } else {
        ""
    };
    let label = if let Some(handle) = wallet_ops::active_handle_badge(layout) {
        format!(
            "{} · profile: {}{}\n{}",
            wallet_ops::sanitize_terminal_text(&handle),
            wallet_ops::sanitize_terminal_text(&profile),
            watch_tag,
            payable_addr
        )
    } else if profile != wallet_ops::DEFAULT_PROFILE || !watch_tag.is_empty() {
        format!(
            "Profile: {}{}\n{}",
            wallet_ops::sanitize_terminal_text(&profile),
            watch_tag,
            payable_addr
        )
    } else {
        payable_addr
    };
    Ok((label, address))
}

pub(crate) struct AppState {
    pub(crate) tab: AppTab,
    pub(crate) selected_action: usize,
    pub(crate) pin: Option<ZeroizingPassphrase>,
    pub(crate) watch_only: bool,
    pub(crate) watch_address: Option<Address>,
    pub(crate) who: Identity,
    pub(crate) modal: Option<ActiveModal>,
    pub(crate) last_activity: Instant,
    pub(crate) should_quit: bool,
}

impl AppState {
    pub(crate) fn new(layout: &Layout, initial_tab: AppTab) -> Self {
        let now = Instant::now();
        if wallet_ops::is_active_profile_watch_only(layout) {
            let empty_pin = ZeroizingPassphrase::new(String::new());
            if let Ok((text, addr)) = open_identity_label(layout, &empty_pin) {
                return Self {
                    tab: initial_tab,
                    selected_action: 0,
                    pin: None,
                    watch_only: true,
                    watch_address: Some(addr),
                    who: Identity::Open { text },
                    modal: None,
                    last_activity: now,
                    should_quit: false,
                };
            }
        }
        let has_wallet = wallet_ops::has_active_wallet(layout);
        let who = if has_wallet {
            Identity::Locked
        } else {
            Identity::Missing
        };
        let modal = if initial_tab == AppTab::Wallet && has_wallet {
            Some(ActiveModal::Unlock {
                buf: String::new(),
                error: None,
                after: PendingWalletAction::None,
            })
        } else {
            None
        };
        Self {
            tab: initial_tab,
            selected_action: 0,
            pin: None,
            watch_only: false,
            watch_address: None,
            who,
            modal,
            last_activity: now,
            should_quit: false,
        }
    }

    pub(crate) fn set_tab(&mut self, next: AppTab) {
        if self.tab != next {
            self.tab = next;
            self.selected_action = 0;
        }
    }

    pub(crate) fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    /// Automatically wipes the unlocked passphrase from RAM after `IDLE_LOCK_TIMEOUT` of user
    /// inactivity (skipped while viewing a one-time `BackupWords` card or on watch-only profiles).
    pub(crate) fn maybe_auto_lock(
        &mut self,
        layout: &Layout,
        now: Instant,
        cmd_tx: &Sender<WorkerCmd>,
    ) -> bool {
        if self.watch_only || self.pin.is_none() {
            return false;
        }
        if matches!(self.modal, Some(ActiveModal::BackupWords { .. })) {
            return false;
        }
        if now.saturating_duration_since(self.last_activity) < IDLE_LOCK_TIMEOUT {
            return false;
        }
        self.pin = None;
        self.who = if wallet_ops::has_active_wallet(layout) {
            Identity::Locked
        } else {
            Identity::Missing
        };
        let _ = cmd_tx.send(WorkerCmd::ResetWallet(None));
        self.modal = Some(ActiveModal::Message {
            title: "Session Auto-Locked".to_owned(),
            tone: Tone::Warning,
            lines: vec![DialogLine::Text(
                "Wallet automatically locked after 15 minutes of inactivity and passphrase was wiped from memory. Press [u] to unlock."
                    .to_owned(),
            )],
        });
        true
    }
}

/// Runs the always-live 40-FPS interactive TUI (or emits a plain snapshot when stdout is piped).
pub fn run_tui(initial_tab: AppTab) -> ExitCode {
    let layout = Layout::from_env();
    let mode = xcr_console_render::mode();

    if !xcr_console_sys::is_interactive_tty() || mode == Mode::Plain {
        return run_plain_snapshot(&layout, initial_tab);
    }

    {
        let mut raw = RawSession::enter(true);
        let mut painter = ScreenPainter::new();
        let mut backdrop_cache = BackdropCache::new();
        let (mut cols, mut rows) = xcr_console_sys::size();
        let mut rain = RainField::new(cols, rows);
        let mut app = AppState::new(&layout, initial_tab);

        let shared = Mutex::new(LiveSnapshot::empty(layout.network_name()));
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>();
        let initial_watch_addr = app.watch_address;

        std::thread::scope(|scope| {
            let shared_ref = &shared;
            let layout_ref = &layout;
            scope.spawn(move || {
                let mut tracked_wallet: Option<(Address, Option<ZeroizingPassphrase>)> =
                    initial_watch_addr.map(|addr| (addr, None));
                let mut claim_tick = 0usize;
                loop {
                    if let Some((_, Some(ref pin))) = tracked_wallet {
                        if claim_tick == 0 && xcr_console_node::local_rpc(layout_ref).is_ok() {
                            // Passive scan only: claim incoming stealth UTXOs without silently
                            // spending XCR on handle registrations during background polling.
                            let _ = wallet_ops::balance_line_passive(layout_ref, pin);
                        }
                        claim_tick = (claim_tick + 1) % 15;
                    }
                    let tracked_addr = tracked_wallet.as_ref().map(|(a, _)| a);
                    let data = fetch_snapshot(layout_ref, tracked_addr);
                    {
                        let mut guard = shared_ref.lock().unwrap_or_else(|p| p.into_inner());
                        guard.apply(data);
                    }
                    match cmd_rx.recv_timeout(TELEMETRY_INTERVAL) {
                        Ok(WorkerCmd::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                        Ok(WorkerCmd::Refresh) => {
                            claim_tick = 0;
                        }
                        Ok(WorkerCmd::ResetWallet(wallet_pair)) => {
                            tracked_wallet = wallet_pair;
                            claim_tick = 0;
                            let mut guard = shared_ref.lock().unwrap_or_else(|p| p.into_inner());
                            guard.reset_wallet_tracking();
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                    while let Ok(extra) = cmd_rx.try_recv() {
                        match extra {
                            WorkerCmd::Stop => return,
                            WorkerCmd::Refresh => {
                                claim_tick = 0;
                            }
                            WorkerCmd::ResetWallet(wallet_pair) => {
                                tracked_wallet = wallet_pair;
                                claim_tick = 0;
                                let mut guard =
                                    shared_ref.lock().unwrap_or_else(|p| p.into_inner());
                                guard.reset_wallet_tracking();
                            }
                        }
                    }
                }
            });

            let mut last_tick = Instant::now();
            while !app.should_quit {
                let now = Instant::now();
                let dt = (now - last_tick).as_secs_f32().clamp(0.001, 0.08);
                last_tick = now;
                app.maybe_auto_lock(&layout, now, &cmd_tx);

                let (cur_c, cur_r) = xcr_console_sys::size();
                if (cur_c, cur_r) != (cols, rows) {
                    cols = cur_c;
                    rows = cur_r;
                    rain.resize(cols, rows);
                    painter.invalidate();
                }
                rain.step(dt);

                let snap = {
                    let guard = shared.lock().unwrap_or_else(|p| p.into_inner());
                    guard.clone_snapshot()
                };

                let mut canvas = build_dashboard_canvas(
                    app.tab,
                    &snap.network_name,
                    &app.who,
                    &snap,
                    app.selected_action,
                    cols,
                    rows,
                    &mut backdrop_cache,
                    Some(&rain),
                );

                let cursor = if let Some(modal_state) = &app.modal {
                    let built = build_modal_view(modal_state);
                    let view = ModalView {
                        title: &built.title,
                        tone: built.tone,
                        lines: &built.lines,
                        input: built.input.as_ref().map(|inp| ModalInput {
                            label: &inp.label,
                            value: &inp.value,
                            secret: inp.secret,
                            placeholder: &inp.placeholder,
                        }),
                        footer_hint: &built.footer_hint,
                    };
                    overlay_modal(&mut canvas, &view)
                } else {
                    None
                };

                painter.present(&canvas, mode, cursor);

                let elapsed = last_tick.elapsed();
                let wait = FRAME_BUDGET.saturating_sub(elapsed);
                if let Some(first_ev) = raw.poll_event(wait) {
                    handle_event(
                        first_ev,
                        &mut app,
                        &layout,
                        &snap,
                        cols,
                        rows,
                        &mut painter,
                        &mut backdrop_cache,
                        &rain,
                        mode,
                        &cmd_tx,
                    );
                    for _ in 0..32 {
                        let Some(ev) = raw.poll_event(Duration::ZERO) else {
                            break;
                        };
                        handle_event(
                            ev,
                            &mut app,
                            &layout,
                            &snap,
                            cols,
                            rows,
                            &mut painter,
                            &mut backdrop_cache,
                            &rain,
                            mode,
                            &cmd_tx,
                        );
                        if app.should_quit {
                            break;
                        }
                    }
                }
            }

            let _ = cmd_tx.send(WorkerCmd::Stop);
        });
    }

    println!("Credits console closed. The background miner/node keeps running if started.");
    ExitCode::SUCCESS
}

fn run_plain_snapshot(layout: &Layout, tab: AppTab) -> ExitCode {
    let (who, watch_addr) = if wallet_ops::is_active_profile_watch_only(layout) {
        let empty = ZeroizingPassphrase::new(String::new());
        match open_identity_label(layout, &empty) {
            Ok((text, addr)) => (Identity::Open { text }, Some(addr)),
            Err(_) => (Identity::Locked, None),
        }
    } else if wallet_ops::has_active_wallet(layout) {
        (Identity::Locked, None)
    } else {
        (Identity::Missing, None)
    };
    let data = fetch_snapshot(layout, watch_addr.as_ref());
    let mut snap = LiveSnapshot::empty(layout.network_name());
    snap.apply(data);
    let mut cache = BackdropCache::new();
    let canvas = build_dashboard_canvas(
        tab,
        &snap.network_name,
        &who,
        &snap,
        0,
        100,
        30,
        &mut cache,
        None,
    );
    print!("{}", canvas.render_full(Mode::Plain, None));
    let _ = io::stdout().flush();
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments)]
fn handle_event(
    ev: Event,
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
    match ev {
        Event::Resize(_, _) => {
            painter.invalidate();
        }
        Event::Key(Key::CtrlC) => {
            app.modal = None;
            app.should_quit = true;
        }
        Event::Key(key) => {
            app.touch_activity();
            if app.modal.is_some() {
                handle_modal_key(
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
            } else {
                handle_dashboard_key(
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
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_console_node::TempLayout;

    #[test]
    fn initial_state_reflects_wallet_presence_and_tab_switching_resets_cursor() {
        let tmp = TempLayout::new("app-state");
        let mut st = AppState::new(&tmp.layout, AppTab::Wallet);
        assert!(matches!(st.who, Identity::Missing));
        assert!(st.modal.is_none());

        st.selected_action = 4;
        st.set_tab(AppTab::Node);
        assert_eq!(st.tab, AppTab::Node);
        assert_eq!(st.selected_action, 0);
    }

    #[test]
    fn watch_only_auto_opens_without_unlock_prompt_and_idle_auto_lock_wipes_pin() {
        let src_tmp = TempLayout::new("state-watch-src");
        let dst_tmp = TempLayout::new("state-watch-dst");
        let _w = wallet_ops::create_profile_wallet(
            &src_tmp.layout,
            Some("@cold.xcr"),
            "cold-secret-pass1",
            false,
        )
        .unwrap();
        let uri = wallet_ops::export_active_watch_descriptor(&src_tmp.layout, "cold-secret-pass1")
            .unwrap();
        wallet_ops::import_watch_only_profile(&dst_tmp.layout, "cold", &uri).unwrap();

        let watch_state = AppState::new(&dst_tmp.layout, AppTab::Wallet);
        assert!(watch_state.watch_only);
        assert!(watch_state.pin.is_none());
        assert!(watch_state.modal.is_none());
        assert!(matches!(watch_state.who, Identity::Open { .. }));

        // Full spending wallet auto-locks after IDLE_LOCK_TIMEOUT:
        let mut full_state = AppState::new(&src_tmp.layout, AppTab::Wallet);
        full_state.pin = Some(ZeroizingPassphrase::new("cold-secret-pass1".to_owned()));
        full_state.who = Identity::Open {
            text: "address:test".to_owned(),
        };
        full_state.modal = None;
        let (tx, rx) = mpsc::channel();
        let future = full_state.last_activity + IDLE_LOCK_TIMEOUT + Duration::from_secs(1);
        assert!(full_state.maybe_auto_lock(&src_tmp.layout, future, &tx));
        assert!(full_state.pin.is_none());
        assert!(matches!(full_state.who, Identity::Locked));
        assert!(matches!(rx.try_recv(), Ok(WorkerCmd::ResetWallet(None))));
    }
}
