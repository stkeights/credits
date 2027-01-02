// SPDX-License-Identifier: AGPL-3.0-only
//! Native `xcr-mia-ui` / `xcr-mia-gpu` presentation layer, `DesktopApp` (`WindowHostCallbacks`),
//! system tray synchronization, and deterministic headless preview PNG renderer.

pub mod chrome;
pub mod contacts_view;
pub mod miner_view;
pub mod modals;
pub mod network_flow_view;
pub mod theme;
pub mod transparency_view;
pub mod vaults_view;
pub mod wallet_view;

use std::fs;
use std::path::{Path, PathBuf};

use xcr_mia_gpu::{
    Color, KeyCode, SoftwareFramebuffer, TrayAction, TrayMenuState, WindowConfig, WindowEvent,
    WindowHandle, WindowHostCallbacks, run_headless_window,
};
use xcr_mia_ui::{Align, Edges, SizeSpec, Style, UiContext};

use crate::backend::controller::DesktopController;
use crate::domain::state::{
    AppSection, DesktopCommand, DesktopSnapshot, NodeRunMode, ThemeMode, WalletTab,
};
use crate::ui::theme::{Palette, format_hashrate};

/// Top-level 6 navigation views in the left rail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NavPage {
    Vaults,
    #[default]
    Wallet,
    Contacts,
    Miner,
    NetworkSlice,
    StatusPrivacy,
}

impl NavPage {
    pub const ALL: [Self; 6] = [
        Self::Vaults,
        Self::Wallet,
        Self::Contacts,
        Self::Miner,
        Self::NetworkSlice,
        Self::StatusPrivacy,
    ];

    #[must_use]
    pub const fn nav_id(self) -> &'static str {
        match self {
            Self::Vaults => "nav_vaults",
            Self::Wallet => "nav_wallet",
            Self::Contacts => "nav_contacts",
            Self::Miner => "nav_miner",
            Self::NetworkSlice => "nav_network_slice",
            Self::StatusPrivacy => "nav_status_privacy",
        }
    }

    #[must_use]
    pub const fn icon(self) -> &'static str {
        match self {
            Self::Vaults => "◈",
            Self::Wallet => "∀",
            Self::Contacts => "●",
            Self::Miner => "▲",
            Self::NetworkSlice => "↔",
            Self::StatusPrivacy => "✓",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Vaults => "Vaults",
            Self::Wallet => "Wallet",
            Self::Contacts => "Contacts",
            Self::Miner => "Miner & Node",
            Self::NetworkSlice => "My Network Slice",
            Self::StatusPrivacy => "Status & Privacy",
        }
    }

    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Vaults => "Multi-Wallet Vaults",
            Self::Wallet => "Wallet",
            Self::Contacts => "Local Encrypted Contacts",
            Self::Miner => "Miner & Local Node",
            Self::NetworkSlice => "My Slice of the Network",
            Self::StatusPrivacy => "Status & Privacy",
        }
    }

    #[must_use]
    pub const fn subtitle(self) -> &'static str {
        match self {
            Self::Vaults => "Discover, unlock, create, and switch vaults without interrupting mining",
            Self::Wallet => "Shielded-first post-quantum balance, transfers, and local activity",
            Self::Contacts => "Strictly local XCRWFL02 address book with 4-word Check-Words",
            Self::Miner => "Local PoNC validation, mining schedule, readiness checks, and node.log",
            Self::NetworkSlice => "Live local P2P mesh topology, throughput sparklines, and peer metrics",
            Self::StatusPrivacy => "Live public network advisories and honest network-exposure transparency",
        }
    }

    #[must_use]
    pub const fn to_domain_section(self) -> AppSection {
        match self {
            Self::Vaults | Self::Wallet => AppSection::Wallet,
            Self::Contacts => AppSection::AddressBook,
            Self::Miner => AppSection::MinerNode,
            Self::NetworkSlice => AppSection::LocalMesh,
            Self::StatusPrivacy => AppSection::NetworkStatus,
        }
    }
}

/// Sub-tabs inside the Wallet view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WalletSubTab {
    #[default]
    Overview,
    Send,
    Receive,
    Activity,
    SecurityBackup,
}

impl WalletSubTab {
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Send => 1,
            Self::Receive => 2,
            Self::Activity => 3,
            Self::SecurityBackup => 4,
        }
    }

    #[must_use]
    pub const fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::Send,
            2 => Self::Receive,
            3 => Self::Activity,
            4 => Self::SecurityBackup,
            _ => Self::Overview,
        }
    }

    #[must_use]
    pub const fn to_domain_tab(self) -> Option<WalletTab> {
        match self {
            Self::Overview => Some(WalletTab::Overview),
            Self::Send => Some(WalletTab::Send),
            Self::Receive => Some(WalletTab::Receive),
            Self::Activity => Some(WalletTab::Activity),
            Self::SecurityBackup => None,
        }
    }
}

/// Sub-tabs inside the Status & Privacy view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TransparencyTab {
    #[default]
    LiveNetworkStatus,
    WhatNetworkSees,
    UpdatesProtocol,
}

impl TransparencyTab {
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::LiveNetworkStatus => 0,
            Self::WhatNetworkSees => 1,
            Self::UpdatesProtocol => 2,
        }
    }

    #[must_use]
    pub const fn from_index(idx: usize) -> Self {
        match idx {
            1 => Self::WhatNetworkSees,
            2 => Self::UpdatesProtocol,
            _ => Self::LiveNetworkStatus,
        }
    }
}

/// Log tail filter options inside the Miner & Node view.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LogFilter {
    #[default]
    All,
    WarnErr,
    Consensus,
    Peers,
}

impl LogFilter {
    pub const ALL: [Self; 4] = [Self::All, Self::WarnErr, Self::Consensus, Self::Peers];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::All => "log_filter_all",
            Self::WarnErr => "log_filter_warn",
            Self::Consensus => "log_filter_consensus",
            Self::Peers => "log_filter_peers",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::WarnErr => "Warn/Err",
            Self::Consensus => "Consensus",
            Self::Peers => "Peers",
        }
    }
}

/// Active modal dialog overlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveModal {
    CreateWallet,
    RecoverWallet,
    ImportWatchOnly,
    ExportImportContacts { is_import: bool },
}

/// Immediate UI-local actions collected during a frame and applied immediately after layout.
#[derive(Debug)]
pub enum UiAction {
    Navigate(NavPage),
    NavigateStatusTab(TransparencyTab),
    OpenModal(ActiveModal),
    CloseModal,
    Command(DesktopCommand),
}

/// Ephemeral UI-side view & form buffer state (kept cleanly off the backend thread).
#[derive(Debug)]
pub struct UiLocalState {
    pub page: NavPage,
    pub wallet_sub_tab: WalletSubTab,
    pub transparency_tab: TransparencyTab,
    pub log_filter: LogFilter,
    pub modal: Option<ActiveModal>,
    pub anim_time: f32,

    // Vaults view buffers
    pub selected_vault_path: Option<PathBuf>,
    pub vault_passphrase: String,

    // Wallet Send / Receive / Security buffers
    pub send_recipient: String,
    pub send_amount: String,
    pub send_memo: String,
    pub send_passphrase: String,
    pub send_shielded: bool,
    pub send_lookalike_override: bool,
    pub last_copied_id: Option<String>,
    pub show_backup_slots_preview: bool,

    // Contacts view buffers
    pub contacts_search: String,
    pub contact_editor_id: Option<String>,
    pub contact_ed_name: String,
    pub contact_ed_handle: String,
    pub contact_ed_address: String,
    pub contact_ed_tags: String,
    pub contact_ed_notes: String,
    pub contact_editor_dirty: bool,

    // Mesh view state
    pub selected_peer_hex: Option<String>,

    // Modal form buffers
    pub modal_name: String,
    pub modal_handle: String,
    pub modal_pass: String,
    pub modal_pass_confirm: String,
    pub modal_recovery_input: String,
    pub modal_watch_uri: String,
    pub modal_contacts_path: String,
    pub modal_error: Option<String>,
}

impl Default for UiLocalState {
    fn default() -> Self {
        Self {
            page: NavPage::Wallet,
            wallet_sub_tab: WalletSubTab::Overview,
            transparency_tab: TransparencyTab::LiveNetworkStatus,
            log_filter: LogFilter::All,
            modal: None,
            anim_time: 0.0,
            selected_vault_path: None,
            vault_passphrase: String::new(),
            send_recipient: String::new(),
            send_amount: String::new(),
            send_memo: String::new(),
            send_passphrase: String::new(),
            send_shielded: true,
            send_lookalike_override: false,
            last_copied_id: None,
            show_backup_slots_preview: false,
            contacts_search: String::new(),
            contact_editor_id: None,
            contact_ed_name: String::new(),
            contact_ed_handle: String::new(),
            contact_ed_address: String::new(),
            contact_ed_tags: String::new(),
            contact_ed_notes: String::new(),
            contact_editor_dirty: false,
            selected_peer_hex: None,
            modal_name: String::new(),
            modal_handle: String::new(),
            modal_pass: String::new(),
            modal_pass_confirm: String::new(),
            modal_recovery_input: String::new(),
            modal_watch_uri: String::new(),
            modal_contacts_path: String::new(),
            modal_error: None,
        }
    }
}

impl UiLocalState {
    fn reset_modal_buffers(&mut self) {
        self.modal_name.clear();
        self.modal_handle.clear();
        wipe_secret_buffer(&mut self.modal_pass);
        wipe_secret_buffer(&mut self.modal_pass_confirm);
        wipe_secret_buffer(&mut self.modal_recovery_input);
        self.modal_watch_uri.clear();
        self.modal_contacts_path.clear();
        self.modal_error = None;
    }
}

/// Converts a mutable UI secret buffer into a [`xcr_secrets::ZeroizingPassphrase`] and wipes
/// the original `String`'s heap bytes immediately.
pub fn take_secret_passphrase(buf: &mut String) -> xcr_secrets::ZeroizingPassphrase {
    let pass = xcr_secrets::ZeroizingPassphrase::from(buf.as_str());
    wipe_secret_buffer(buf);
    pass
}

/// Wipes the heap bytes of a sensitive UI `String` buffer.
pub fn wipe_secret_buffer(buf: &mut String) {
    let mut bytes = std::mem::take(buf).into_bytes();
    xcr_secrets::wipe_vec(&mut bytes);
}

/// Top-level native Credits Desktop UI host implementing [`WindowHostCallbacks`].
pub struct DesktopApp {
    controller: DesktopController,
    ui_ctx: UiContext,
    modal_ctx: Option<UiContext>,
    state: UiLocalState,
    theme_override: Option<ThemeMode>,
    last_tray_state: Option<TrayMenuState>,
    last_window_title: Option<String>,
}

impl DesktopApp {
    /// Creates a new [`DesktopApp`] backed by `controller`.
    #[must_use]
    pub fn new(controller: DesktopController) -> Self {
        let initial_snap = controller.snapshot();
        let initial_page = if initial_snap.wallet_unlocked {
            NavPage::Wallet
        } else {
            NavPage::Vaults
        };
        let state = UiLocalState {
            page: initial_page,
            ..UiLocalState::default()
        };
        Self {
            controller,
            ui_ctx: UiContext::new(),
            modal_ctx: None,
            state,
            theme_override: None,
            last_tray_state: None,
            last_window_title: None,
        }
    }

    /// Creates an isolated preview [`DesktopApp`] configured to render a specific page, theme,
    /// and status/privacy sub-tab deterministically.
    #[must_use]
    pub fn new_preview_at(
        page: NavPage,
        theme: ThemeMode,
        transparency_tab: TransparencyTab,
    ) -> Self {
        let controller = DesktopController::new_preview();
        let state = UiLocalState {
            page,
            transparency_tab,
            anim_time: 1.35,
            ..UiLocalState::default()
        };
        Self {
            controller,
            ui_ctx: UiContext::new(),
            modal_ctx: None,
            state,
            theme_override: Some(theme),
            last_tray_state: None,
            last_window_title: None,
        }
    }

    fn sync_tray_and_title(&mut self, snap: &DesktopSnapshot, handle: &mut WindowHandle) {
        let peers = snap
            .local_telemetry
            .as_ref()
            .map(|t| t.peers.len())
            .or_else(|| snap.rpc_summary.as_ref().map(|r| r.connected_peers as usize))
            .unwrap_or(0);
        let miner_running = snap.node_run_mode == NodeRunMode::MineAndValidate;
        let status_line = match snap.node_run_mode {
            NodeRunMode::MineAndValidate if snap.mining_active_now => {
                format!("Miner: Running ({})", format_hashrate(snap.hashrate_hps))
            }
            NodeRunMode::MineAndValidate => "Miner: Scheduled Pause".to_owned(),
            NodeRunMode::ValidateOnly => format!("Node: Validating ({peers} peers)"),
            NodeRunMode::Off => "Miner: Idle".to_owned(),
        };
        let miner_label = if miner_running {
            "Stop Miner".to_owned()
        } else {
            "Start Miner".to_owned()
        };
        let tooltip = match snap.node_run_mode {
            NodeRunMode::MineAndValidate => format!("Credits — Mining ({peers} peers)"),
            NodeRunMode::ValidateOnly => format!("Credits — Validating ({peers} peers)"),
            NodeRunMode::Off => "Credits Desktop".to_owned(),
        };

        let next_tray = TrayMenuState {
            status_line,
            miner_running,
            miner_label,
            tooltip,
        };
        if self.last_tray_state.as_ref() != Some(&next_tray) {
            handle.set_tray_state(next_tray.clone());
            self.last_tray_state = Some(next_tray);
        }

        let title = format!("Credits — {}", self.state.page.title());
        if self.last_window_title.as_deref() != Some(title.as_str()) {
            handle.set_title(&title);
            self.last_window_title = Some(title);
        }
    }

    fn apply_actions(&mut self, actions: Vec<UiAction>) {
        for action in actions {
            match action {
                UiAction::Navigate(page) => {
                    self.state.page = page;
                    let _ = self
                        .controller
                        .send(DesktopCommand::SetSection(page.to_domain_section()));
                    if page == NavPage::Vaults {
                        let _ = self
                            .controller
                            .send(DesktopCommand::SetWalletTab(WalletTab::Wallets));
                    }
                }
                UiAction::NavigateStatusTab(tab) => {
                    self.state.page = NavPage::StatusPrivacy;
                    self.state.transparency_tab = tab;
                    let _ = self
                        .controller
                        .send(DesktopCommand::SetSection(NavPage::StatusPrivacy.to_domain_section()));
                }
                UiAction::OpenModal(modal) => {
                    self.state.reset_modal_buffers();
                    self.state.modal = Some(modal);
                    if self.modal_ctx.is_none() {
                        self.modal_ctx = Some(UiContext::new());
                    }
                }
                UiAction::CloseModal => {
                    self.state.modal = None;
                    self.state.reset_modal_buffers();
                }
                UiAction::Command(cmd) => {
                    if let DesktopCommand::SetTheme(theme) = cmd {
                        self.theme_override = Some(theme);
                    }
                    let _ = self.controller.send(cmd);
                }
            }
        }
    }
}

impl WindowHostCallbacks for DesktopApp {
    fn on_event(&mut self, event: WindowEvent, handle: &mut WindowHandle) {
        match event {
            WindowEvent::CloseRequested => {
                // Closing the window hides to tray so local mining/validation continues uninterrupted.
                handle.hide_to_tray();
                return;
            }
            WindowEvent::Tray(TrayAction::OpenWindow) | WindowEvent::ShowRequested => {
                handle.show_window();
                return;
            }
            WindowEvent::Tray(TrayAction::ToggleMiner) => {
                let _ = self.controller.send(DesktopCommand::ToggleMiningOnly);
                handle.request_redraw();
                return;
            }
            WindowEvent::Tray(TrayAction::QuitApp) | WindowEvent::SystemShutdown => {
                self.controller.shutdown();
                handle.request_quit();
                return;
            }
            WindowEvent::KeyDown {
                key: KeyCode::Escape,
                ..
            } if self.state.modal.is_some() => {
                self.state.modal = None;
                self.state.reset_modal_buffers();
                handle.request_redraw();
                return;
            }
            _ => {}
        }

        if self.state.modal.is_some() {
            if let Some(ref mut mctx) = self.modal_ctx {
                mctx.feed_event(&event);
            }
        } else {
            self.ui_ctx.feed_event(&event);
        }
    }

    fn on_frame(&mut self, fb: &mut SoftwareFramebuffer, dt_secs: f32, handle: &mut WindowHandle) {
        let dt = if dt_secs.is_finite() && dt_secs >= 0.0 {
            dt_secs.min(0.1)
        } else {
            1.0 / 60.0
        };
        self.state.anim_time += dt;

        let mut snap = self.controller.snapshot();
        if let Some(theme) = self.theme_override {
            snap.theme = theme;
        }
        let palette = Palette::for_mode(snap.theme);

        self.sync_tray_and_title(&snap, handle);

        fb.clear(palette.bg);

        let mut actions = Vec::new();
        let modal_open = self.state.modal.is_some();

        if modal_open {
            // Render main workspace passively behind the modal backdrop without consuming input.
            let mut passive_actions = Vec::new();
            self.ui_ctx.build_and_layout(fb.width as f32, fb.height as f32, |ui| {
                build_main_workspace(ui, palette, &snap, &mut self.state, &mut passive_actions);
            });
            self.ui_ctx.render(fb);

            // Dimmed full-window backdrop
            fb.fill_rect(fb.full_rect(), Color::rgba(6, 9, 14, 172));

            // Render interactive modal dialog on top
            let modal_ctx = self.modal_ctx.get_or_insert_with(UiContext::new);
            modal_ctx.run_frame(fb, dt, |ui| {
                modals::draw_modal(ui, palette, &mut self.state, &mut actions);
            });
            handle.set_pointer_cursor(modal_ctx.input.want_pointer_cursor);
        } else {
            self.ui_ctx.run_frame(fb, dt, |ui| {
                build_main_workspace(ui, palette, &snap, &mut self.state, &mut actions);
            });
            handle.set_pointer_cursor(self.ui_ctx.input.want_pointer_cursor);
        }

        self.apply_actions(actions);
    }
}

fn build_main_workspace(
    ui: &mut xcr_mia_ui::Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    ui.row(
        Style::row()
            .with_fill()
            .with_bg(p.bg)
            .with_align(Align::Stretch),
        |ui| {
            // Left navigation rail (`236px`) + 1px border divider
            chrome::draw_sidebar(ui, p, snap, state, actions);
            ui.divider(p.border);

            // Main column: 56px top header + optional banner + scrollable workspace body
            ui.col(
                Style::col()
                    .with_width(SizeSpec::Fill)
                    .with_height(SizeSpec::Fill)
                    .with_align(Align::Stretch),
                |ui| {
                    chrome::draw_header(ui, p, snap, state, actions);

                    let scroll_id = format!("workspace_scroll_{}", state.page.nav_id());
                    ui.scroll_area(
                        &scroll_id,
                        Style::col()
                            .with_width(SizeSpec::Fill)
                            .with_height(SizeSpec::Fill)
                            .with_padding(Edges::all(24.0))
                            .with_gap(16.0)
                            .with_align(Align::Stretch),
                        |ui| match state.page {
                            NavPage::Vaults => vaults_view::draw(ui, p, snap, state, actions),
                            NavPage::Wallet => wallet_view::draw(ui, p, snap, state, actions),
                            NavPage::Contacts => contacts_view::draw(ui, p, snap, state, actions),
                            NavPage::Miner => miner_view::draw(ui, p, snap, state, actions),
                            NavPage::NetworkSlice => {
                                network_flow_view::draw(ui, p, snap, state, actions)
                            }
                            NavPage::StatusPrivacy => {
                                transparency_view::draw(ui, p, snap, state, actions)
                            }
                        },
                    );
                },
            );
        },
    );
}

/// Renders one view headlessly into a [`SoftwareFramebuffer`] at `(width, height)`.
#[must_use]
pub fn render_headless_view(
    width: u32,
    height: u32,
    page: NavPage,
    theme: ThemeMode,
    transparency_tab: TransparencyTab,
) -> SoftwareFramebuffer {
    let mut app = DesktopApp::new_preview_at(page, theme, transparency_tab);
    let cfg = WindowConfig {
        width,
        height,
        ..WindowConfig::default()
    };
    // Run 3 frames so retained layout rects and vector canvas coordinates settle cleanly.
    run_headless_window(cfg, &[], 3, &mut app)
}

/// Renders deterministic `1440x900` PNG previews of all key Credits Desktop views into
/// `output_dir` using `DesktopController::new_preview()` and `run_headless_window`.
pub fn render_preview_pngs(output_dir: &Path) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(output_dir)
        .map_err(|e| format!("Failed creating preview directory {}: {e}", output_dir.display()))?;

    let specs = [
        ("01_vaults.png", NavPage::Vaults, ThemeMode::Dark, TransparencyTab::LiveNetworkStatus),
        ("02_wallet.png", NavPage::Wallet, ThemeMode::Dark, TransparencyTab::LiveNetworkStatus),
        ("02_wallet_light.png", NavPage::Wallet, ThemeMode::Light, TransparencyTab::LiveNetworkStatus),
        ("03_contacts.png", NavPage::Contacts, ThemeMode::Dark, TransparencyTab::LiveNetworkStatus),
        ("04_miner.png", NavPage::Miner, ThemeMode::Dark, TransparencyTab::LiveNetworkStatus),
        ("05_network_flow.png", NavPage::NetworkSlice, ThemeMode::Dark, TransparencyTab::LiveNetworkStatus),
        ("06_status.png", NavPage::StatusPrivacy, ThemeMode::Dark, TransparencyTab::LiveNetworkStatus),
        (
            "07_what_network_sees.png",
            NavPage::StatusPrivacy,
            ThemeMode::Dark,
            TransparencyTab::WhatNetworkSees,
        ),
        (
            "08_updates.png",
            NavPage::StatusPrivacy,
            ThemeMode::Dark,
            TransparencyTab::UpdatesProtocol,
        ),
    ];

    let mut written = Vec::with_capacity(specs.len());
    for (filename, page, theme, tab) in specs {
        let fb = render_headless_view(1440, 900, page, theme, tab);
        let path = output_dir.join(filename);
        fb.write_png(&path)
            .map_err(|e| format!("Failed writing preview PNG {}: {e}", path.display()))?;
        written.push(path);
    }
    Ok(written)
}
