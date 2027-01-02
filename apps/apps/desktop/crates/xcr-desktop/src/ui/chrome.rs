// SPDX-License-Identifier: AGPL-3.0-only
//! Application chrome: left navigation rail (`236px`), top header bar (`56px`),
//! active wallet pill, local node status pill, and dismissible notification toast strip.

use xcr_mia_gpu::Color;
use xcr_mia_ui::{Align, Edges, FontFamily, Justify, SizeSpec, Style, Ui};

use crate::APP_FULL_VERSION;
use crate::domain::state::{
    AppUpdateUiStatus, BannerLevel, DesktopCommand, DesktopSnapshot, NodeRunMode, ThemeMode,
};
use crate::ui::theme::{Palette, primary_button, secondary_button};
use crate::ui::{NavPage, TransparencyTab, UiAction, UiLocalState};

/// Draws the fixed `236px` left navigation rail.
pub fn draw_sidebar(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    ui.col(
        Style::col()
            .with_width(SizeSpec::Px(236.0))
            .with_height(SizeSpec::Fill)
            .with_bg(p.surface)
            .with_padding(Edges::new(18.0, 14.0, 14.0, 14.0))
            .with_gap(12.0)
            .with_align(Align::Stretch),
        |ui| {
            // 1. Brand mark
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(10.0)
                    .with_align(Align::Center),
                |ui| {
                    ui.row(
                        Style::row()
                            .with_size(32.0, 32.0)
                            .with_bg(p.hero_top)
                            .with_radius(8.0)
                            .with_align(Align::Center)
                            .with_justify(Justify::Center),
                        |ui| {
                            ui.styled_label("∀", FontFamily::UiSemiBold, 17.0, Color::WHITE, false);
                        },
                    );
                    ui.col(Style::col().with_gap(1.0), |ui| {
                        ui.heading("Credits", 16.5, p.text);
                        ui.styled_label("Everyday Edition", FontFamily::UiRegular, 11.0, p.text_dim, false);
                    });
                },
            );

            // 2. Active Wallet Pill (clicking navigates to Vaults)
            let (dot_col, status_word) = if snap.duress_active {
                (p.warning, "Duress")
            } else if snap.wallet_watch_only && snap.wallet_unlocked {
                (p.primary, "Watch-Only")
            } else if snap.wallet_unlocked {
                (p.success, "Unlocked")
            } else {
                (p.text_dim, "Locked")
            };

            let pill_label = format!("●  {}", snap.active_wallet_label);
            let wallet_pill_resp = ui.button(
                "sidebar_active_wallet_pill",
                &pill_label,
                p.surface_raised,
                p.secondary_btn_hover(),
                p.text,
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_border(p.border, 1.0)
                    .with_radius(10.0)
                    .with_padding(Edges::xy(12.0, 8.0))
                    .with_min_size(0.0, 38.0),
            );
            if wallet_pill_resp.clicked {
                actions.push(UiAction::Navigate(NavPage::Vaults));
            }
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_padding(Edges::xy(4.0, 0.0))
                    .with_gap(6.0)
                    .with_align(Align::Center),
                |ui| {
                    ui.styled_label("●", FontFamily::UiMedium, 9.5, dot_col, false);
                    ui.styled_label(status_word, FontFamily::UiMedium, 11.5, p.text_muted, false);
                    ui.spacer(1.0);
                    if let Some(ref handle) = snap.handle_badge {
                        ui.styled_label(handle, FontFamily::Mono, 10.5, p.primary, false);
                    }
                },
            );

            ui.divider(p.border);

            // 3. Six primary navigation items
            ui.col(
                Style::col()
                    .with_width(SizeSpec::Fill)
                    .with_gap(4.0)
                    .with_align(Align::Stretch),
                |ui| {
                    for page in NavPage::ALL {
                        let active = state.page == page;
                        let resp = ui.nav_item(
                            page.nav_id(),
                            page.icon(),
                            page.label(),
                            active,
                            p.primary,
                            p.text_muted,
                            p.nav_active_bg(),
                            p.nav_hover_bg(),
                        );
                        if resp.clicked {
                            actions.push(UiAction::Navigate(page));
                        }
                    }
                },
            );

            ui.spacer(1.0);

            // 4. Pinned bottom Local Node Status Pill
            let pulse_alpha = if snap.node_running {
                let wave = (state.anim_time * 2.6).sin() * 0.5 + 0.5;
                (150.0 + wave * 105.0).round() as u8
            } else {
                255
            };
            let node_dot_col = match snap.node_run_mode {
                NodeRunMode::MineAndValidate if snap.mining_active_now => {
                    p.success.with_alpha(pulse_alpha)
                }
                NodeRunMode::MineAndValidate | NodeRunMode::ValidateOnly => {
                    p.warning.with_alpha(pulse_alpha)
                }
                NodeRunMode::Off => p.text_dim,
            };
            let peers = snap
                .local_telemetry
                .as_ref()
                .map(|t| t.peers.len() as u64)
                .or_else(|| snap.rpc_summary.as_ref().map(|r| r.connected_peers))
                .unwrap_or(0);

            ui.col(
                Style::col()
                    .with_width(SizeSpec::Fill)
                    .with_bg(p.surface_raised)
                    .with_border(p.border, 1.0)
                    .with_radius(10.0)
                    .with_padding(Edges::all(12.0))
                    .with_gap(8.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.row(
                        Style::row()
                            .with_width(SizeSpec::Fill)
                            .with_gap(6.0)
                            .with_align(Align::Center),
                        |ui| {
                            ui.styled_label("●", FontFamily::UiMedium, 11.0, node_dot_col, false);
                            ui.styled_label(
                                snap.node_run_mode.label(),
                                FontFamily::UiSemiBold,
                                12.0,
                                p.text,
                                true,
                            );
                        },
                    );
                    ui.row(
                        Style::row()
                            .with_width(SizeSpec::Fill)
                            .with_gap(6.0)
                            .with_align(Align::Center),
                        |ui| {
                            let peer_text = format!("{peers} peers");
                            ui.mono_label(&peer_text, 11.0, p.text_muted);
                            ui.spacer(1.0);
                            if let Some(ref rpc) = snap.rpc_summary {
                                let ep = format!("Ep {}", rpc.epoch);
                                ui.mono_label(&ep, 11.0, p.text_dim);
                            }
                        },
                    );
                    let miner_btn_label = if snap.node_run_mode == NodeRunMode::MineAndValidate {
                        "Pause Miner"
                    } else {
                        "Start Miner"
                    };
                    let (mbg, mhover, mfg) = if snap.node_run_mode == NodeRunMode::MineAndValidate {
                        (p.pill_bg(p.warning), p.warning.with_alpha(52), p.warning)
                    } else {
                        (p.primary, p.primary_hover, Color::WHITE)
                    };
                    let resp = ui.button(
                        "sidebar_toggle_miner",
                        miner_btn_label,
                        mbg,
                        mhover,
                        mfg,
                        Style::row()
                            .with_width(SizeSpec::Fill)
                            .with_radius(7.0)
                            .with_padding(Edges::xy(10.0, 6.0))
                            .with_min_size(0.0, 30.0),
                    );
                    if resp.clicked {
                        actions.push(UiAction::Command(DesktopCommand::ToggleMiningOnly));
                    }
                },
            );

            // 5. Theme toggle + build tag footer
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(8.0)
                    .with_align(Align::Center),
                |ui| {
                    let next_theme = match snap.theme {
                        ThemeMode::Dark => ThemeMode::Light,
                        ThemeMode::Light => ThemeMode::Dark,
                    };
                    let theme_label = match snap.theme {
                        ThemeMode::Dark => "Light",
                        ThemeMode::Light => "Dark",
                    };
                    let resp = ui.button(
                        "sidebar_theme_toggle",
                        theme_label,
                        p.secondary_btn_bg(),
                        p.secondary_btn_hover(),
                        p.text_muted,
                        Style::row()
                            .with_border(p.border, 1.0)
                            .with_radius(7.0)
                            .with_padding(Edges::xy(10.0, 4.0))
                            .with_min_size(0.0, 26.0),
                    );
                    if resp.clicked {
                        actions.push(UiAction::Command(DesktopCommand::SetTheme(next_theme)));
                    }
                    ui.styled_label(
                        APP_FULL_VERSION,
                        FontFamily::Mono,
                        10.0,
                        p.text_dim,
                        true,
                    );
                },
            );
        },
    );
}

/// Draws the `56px` top header bar and optional dismissible `BannerNotice` toast strip.
pub fn draw_header(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_height(SizeSpec::Px(56.0))
            .with_bg(p.surface)
            .with_padding(Edges::xy(24.0, 10.0))
            .with_gap(12.0)
            .with_align(Align::Center),
        |ui| {
            // Left: Section title + subtitle
            ui.col(Style::col().with_gap(1.0), |ui| {
                ui.heading(state.page.title(), 16.5, p.text);
                ui.styled_label(state.page.subtitle(), FontFamily::UiRegular, 11.5, p.text_muted, false);
            });

            ui.spacer(1.0);

            // Right: Optional Desktop Self-Update Ready pill
            match &snap.app_update_status {
                AppUpdateUiStatus::StagedReady { version, .. } => {
                    let lbl = format!("Update v{version} Ready →");
                    let resp = ui.button(
                        "header_update_ready_pill",
                        &lbl,
                        p.pill_bg(p.success),
                        p.success.with_alpha(52),
                        p.success,
                        Style::row()
                            .with_border(p.success.with_alpha(140), 1.0)
                            .with_radius(999.0)
                            .with_padding(Edges::xy(12.0, 5.0))
                            .with_min_size(0.0, 28.0),
                    );
                    if resp.clicked {
                        actions.push(UiAction::NavigateStatusTab(
                            TransparencyTab::UpdatesProtocol,
                        ));
                    }
                }
                AppUpdateUiStatus::Available { version, .. } => {
                    let lbl = format!("Update v{version} Ready →");
                    let resp = ui.button(
                        "header_update_avail_pill",
                        &lbl,
                        p.pill_bg(p.primary),
                        p.primary.with_alpha(52),
                        p.primary,
                        Style::row()
                            .with_border(p.primary.with_alpha(140), 1.0)
                            .with_radius(999.0)
                            .with_padding(Edges::xy(12.0, 5.0))
                            .with_min_size(0.0, 28.0),
                    );
                    if resp.clicked {
                        actions.push(UiAction::NavigateStatusTab(
                            TransparencyTab::UpdatesProtocol,
                        ));
                    }
                }
                _ => {}
            }

            // Network badge
            let net_label = capitalize_network(&snap.network_name);
            ui.badge(&net_label, p.primary, p.pill_bg(p.primary));

            // Operational status dot + Epoch + Peer count / Mainnet Peer pill
            let peers = snap
                .local_telemetry
                .as_ref()
                .map(|t| t.peers.len() as u64)
                .or_else(|| snap.rpc_summary.as_ref().map(|r| r.connected_peers))
                .unwrap_or(0);
            let epoch = snap
                .rpc_summary
                .as_ref()
                .map(|r| r.epoch)
                .or_else(|| snap.explorer_summary.data().and_then(|e| e.epoch))
                .unwrap_or(0);
            let via_local = snap
                .rpc_summary
                .as_ref()
                .is_none_or(|r| r.via_label == "Local Node");
            let (status_col, pill_text) = if snap.node_running && via_local {
                (p.success, format!("●  Ep {epoch} · {peers} peers"))
            } else if let Some(ref rpc) = snap.rpc_summary
                && rpc.epoch > 0
            {
                (p.primary, format!("●  Ep {} · {}", rpc.epoch, rpc.via_label))
            } else {
                (p.text_dim, format!("○  Ep {epoch} · Offline"))
            };
            ui.badge(&pill_text, status_col, p.surface_raised);

            // Refresh button
            if secondary_button(ui, p, "header_refresh_btn", "Refresh").clicked {
                actions.push(UiAction::Command(DesktopCommand::RefreshWalletData));
                actions.push(UiAction::Command(DesktopCommand::RefreshStatusFeed));
                actions.push(UiAction::Command(DesktopCommand::RefreshWallets));
            }

            // Lock button when wallet unlocked
            if snap.wallet_unlocked
                && secondary_button(ui, p, "header_lock_btn", "Lock").clicked
            {
                actions.push(UiAction::Command(DesktopCommand::LockWallet));
            }
        },
    );

    ui.divider(p.border);

    // Optional calm signed-update prompt bar (never auto-installs; 24h snooze via "Later")
    if !snap.update_prompt_dismissed_today {
        let prompt_info = match &snap.app_update_status {
            AppUpdateUiStatus::StagedReady {
                version,
                required_notice,
                ..
            } => Some((version.as_str(), required_notice.as_deref(), true)),
            AppUpdateUiStatus::Available {
                version,
                required_notice,
                ..
            } => Some((version.as_str(), required_notice.as_deref(), false)),
            _ => None,
        };
        if let Some((version, req_notice, is_staged)) = prompt_info {
            let accent = if is_staged { p.success } else { p.primary };
            let detail = if is_staged {
                format!(
                    "Signed Credits Desktop v{version} is verified and ready to install."
                )
            } else {
                format!(
                    "Signed Credits Desktop v{version} is available (dual-signed + SHA-256 verified)."
                )
            };
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_bg(p.pill_bg(accent))
                    .with_border(accent.with_alpha(130), 1.0)
                    .with_padding(Edges::xy(20.0, 8.0))
                    .with_gap(10.0)
                    .with_align(Align::Center),
                |ui| {
                    ui.styled_label("●", FontFamily::UiMedium, 11.0, accent, false);
                    ui.styled_label(
                        "Desktop Update Available",
                        FontFamily::UiSemiBold,
                        12.5,
                        p.text,
                        false,
                    );
                    if let Some(notice) = req_notice {
                        ui.badge(notice, p.warning, p.pill_bg(p.warning));
                    }
                    ui.styled_label(&detail, FontFamily::UiRegular, 12.0, p.text_muted, true);
                    if primary_button(
                        ui,
                        p,
                        "update_banner_install_btn",
                        "Update & Restart Now",
                    )
                    .clicked
                    {
                        actions.push(UiAction::Command(
                            DesktopCommand::ApplyAppUpdateAndRestart,
                        ));
                    }
                    if secondary_button(ui, p, "update_banner_later_btn", "Later").clicked {
                        actions.push(UiAction::Command(DesktopCommand::SnoozeAppUpdateLater));
                    }
                },
            );
        }
    }

    // Optional dismissible BannerNotice toast strip
    if let Some(ref banner) = snap.banner {
        let accent = match banner.level {
            BannerLevel::Info => p.primary,
            BannerLevel::Success => p.success,
            BannerLevel::Warning => p.warning,
            BannerLevel::Error => p.danger,
        };
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_bg(p.pill_bg(accent))
                .with_border(accent.with_alpha(120), 1.0)
                .with_padding(Edges::xy(20.0, 8.0))
                .with_gap(10.0)
                .with_align(Align::Center),
            |ui| {
                ui.styled_label("●", FontFamily::UiMedium, 11.0, accent, false);
                ui.styled_label(&banner.title, FontFamily::UiSemiBold, 12.5, p.text, false);
                ui.styled_label(&banner.detail, FontFamily::UiRegular, 12.5, p.text_muted, true);
                let dismiss = ui.icon_button(
                    "banner_dismiss_btn",
                    "✕",
                    Color::TRANSPARENT,
                    p.nav_hover_bg(),
                    p.text_muted,
                    24.0,
                );
                if dismiss.clicked {
                    actions.push(UiAction::Command(DesktopCommand::DismissBanner));
                }
            },
        );
    }
}

fn capitalize_network(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "Mainnet".to_owned();
    }
    let mut chars = trimmed.chars();
    match chars.next() {
        Some(first) => {
            let mut out = first.to_uppercase().to_string();
            out.push_str(chars.as_str());
            out
        }
        None => "Mainnet".to_owned(),
    }
}
