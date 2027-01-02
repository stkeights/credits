// SPDX-License-Identifier: AGPL-3.0-only
//! "Status & Privacy" workspace combining:
//! 1. Live Network Status (`xcr-credits.net/status/summary.json`, 90-day uptime bar strip,
//!    component health, active incidents, ongoing work, scheduled protocol changes, remediations,
//!    and live `live.xcr-credits.net/api/explorer` metrics)
//! 2. What the Network Sees (truthful two-column privacy & exposure audit)
//! 3. Updates & Protocol (P2P `GetNodeUpdateStatus` canary rollout, build metadata, scope note).

use xcr_mia_gpu::Color;
use xcr_mia_ui::{Align, Edges, FontFamily, SizeSpec, Style, Ui};

use crate::{APP_BUILD_NUMBER, APP_FULL_VERSION, APP_GIT_SHA};
use crate::domain::state::{AppUpdateUiStatus, DesktopCommand, DesktopSnapshot};
use crate::domain::status_feed::{DailyUptimePoint, LoadState, NetworkStatusFeed};
use crate::domain::transparency::{AuditItem, AuditSeverity};
use crate::ui::theme::{Palette, card_style, kv_row, metric_card, primary_button, secondary_button};
use crate::ui::{TransparencyTab, UiAction, UiLocalState};

/// Draws the Status & Privacy workspace.
pub fn draw(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    let tabs = [
        "Live Network Status",
        "What the Network Sees",
        "Updates & Protocol",
    ];
    if let Some(next_idx) = ui.tab_bar(
        "transparency_sub_tabs",
        &tabs,
        state.transparency_tab.index(),
        p.primary,
        p.text_muted,
        p.surface,
    ) {
        state.transparency_tab = TransparencyTab::from_index(next_idx);
    }

    match state.transparency_tab {
        TransparencyTab::LiveNetworkStatus => draw_live_status(ui, p, snap, actions),
        TransparencyTab::WhatNetworkSees => draw_what_network_sees(ui, p, snap),
        TransparencyTab::UpdatesProtocol => draw_updates_protocol(ui, p, snap, actions),
    }
}

fn draw_live_status(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    actions: &mut Vec<UiAction>,
) {
    // 1. Live Operational Banner from xcr-credits.net/status/summary.json
    match &snap.status_feed {
        LoadState::Loading => {
            ui.card(card_style(p), |ui| {
                ui.row(
                    Style::row()
                        .with_width(SizeSpec::Fill)
                        .with_align(Align::Center),
                    |ui| {
                        ui.heading("Fetching Live Credits Network Status…", 15.0, p.text);
                        ui.spacer(1.0);
                        if secondary_button(ui, p, "status_refresh_loading", "Refresh").clicked {
                            actions.push(UiAction::Command(DesktopCommand::RefreshStatusFeed));
                        }
                    },
                );
                ui.wrapped_label(
                    "Polling read-only public feed https://xcr-credits.net/status/summary.json (zero wallet data sent).",
                    FontFamily::UiRegular,
                    12.5,
                    p.text_muted,
                );
            });
        }
        LoadState::Ready(feed) => {
            draw_status_feed_content(ui, p, feed, None, snap, actions);
        }
        LoadState::Error { message, cached } => {
            if let Some(feed) = cached {
                draw_status_feed_content(ui, p, feed, Some(message.as_str()), snap, actions);
            } else {
                ui.card(card_style(p), |ui| {
                    ui.row(
                        Style::row()
                            .with_width(SizeSpec::Fill)
                            .with_align(Align::Center),
                        |ui| {
                            ui.heading("Public Status Feed Unavailable", 15.0, p.warning);
                            ui.spacer(1.0);
                            if secondary_button(ui, p, "status_retry_btn", "Retry").clicked {
                                actions.push(UiAction::Command(DesktopCommand::RefreshStatusFeed));
                            }
                        },
                    );
                    ui.wrapped_label(message, FontFamily::UiRegular, 12.5, p.text_muted);
                });
            }
        }
    }
}

fn draw_status_feed_content(
    ui: &mut Ui<'_>,
    p: Palette,
    feed: &NetworkStatusFeed,
    stale_err: Option<&str>,
    snap: &DesktopSnapshot,
    actions: &mut Vec<UiAction>,
) {
    let status_col = indicator_color(p, &feed.overall_status.indicator);

    // Operational header card
    ui.col(
        Style::col()
            .with_width(SizeSpec::Fill)
            .with_bg(p.surface)
            .with_border(status_col.with_alpha(150), 1.0)
            .with_radius(12.0)
            .with_padding(Edges::all(16.0))
            .with_gap(10.0)
            .with_align(Align::Stretch),
        |ui| {
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(10.0)
                    .with_align(Align::Center),
                |ui| {
                    ui.styled_label("●", FontFamily::UiMedium, 13.0, status_col, false);
                    ui.heading(&feed.overall_status.label, 15.5, p.text);
                    if feed.overall_status.funds_safe {
                        ui.badge("✓ Funds 100% Safe", p.success, p.pill_bg(p.success));
                    }
                    ui.spacer(1.0);
                    if secondary_button(ui, p, "status_refresh_btn", "Refresh").clicked {
                        actions.push(UiAction::Command(DesktopCommand::RefreshStatusFeed));
                    }
                },
            );
            ui.wrapped_label(
                &feed.overall_status.description,
                FontFamily::UiRegular,
                12.5,
                p.text_muted,
            );
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(12.0)
                    .with_align(Align::Center),
                |ui| {
                    let src_line = format!("Source: {} · Updated {}", feed.page_url, feed.generated_at);
                    ui.styled_label(&src_line, FontFamily::Mono, 11.0, p.text_dim, true);
                    if let Some(err) = stale_err {
                        ui.badge("Cached", p.warning, p.pill_bg(p.warning));
                        ui.styled_label(err, FontFamily::UiRegular, 11.0, p.warning, true);
                    }
                },
            );
        },
    );

    // 2. 90-Day Uptime History Bar Strip drawn via CanvasDrawList
    ui.card(card_style(p), |ui| {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(10.0)
                .with_align(Align::Center),
            |ui| {
                ui.heading("90-Day Uptime History", 14.5, p.text);
                ui.spacer(1.0);
                ui.styled_label("● Operational", FontFamily::UiRegular, 11.0, p.success, false);
                ui.styled_label("● Degraded", FontFamily::UiRegular, 11.0, p.warning, false);
                ui.styled_label("● Outage", FontFamily::UiRegular, 11.0, p.danger, false);
            },
        );

        let history: Vec<DailyUptimePoint> = feed.daily_history.clone();
        let _ = ui.canvas(
            "status_uptime_90d_canvas",
            SizeSpec::Fill,
            SizeSpec::Px(60.0),
            |rect, _ptr, dl| {
                dl.rounded_rect(
                    rect.x,
                    rect.y,
                    rect.w,
                    rect.h,
                    8.0,
                    Some(p.surface_sunken),
                    Some((p.border, 1.0)),
                );
                let total_bars = 90usize;
                let pad_x = 12.0f32;
                let pad_top = 10.0f32;
                let bar_h = (rect.h - 32.0).max(12.0);
                let inner_w = (rect.w - pad_x * 2.0).max(90.0);
                let gap = 2.0f32;
                let bar_w = ((inner_w - gap * ((total_bars - 1) as f32)) / (total_bars as f32))
                    .max(2.0);

                let hist_len = history.len().min(total_bars);
                let offset = total_bars.saturating_sub(hist_len);

                for i in 0..total_bars {
                    let bx = rect.x + pad_x + (i as f32) * (bar_w + gap);
                    let col = if i < offset {
                        // Prior days before recorded history window (clean subtle baseline bar)
                        p.border_strong.with_alpha(150)
                    } else {
                        let pt = &history[i - offset];
                        uptime_bar_color(p, &pt.status)
                    };
                    dl.rounded_rect(bx, rect.y + pad_top, bar_w, bar_h, 2.0, Some(col), None);
                }

                let caption_y = rect.y + pad_top + bar_h + 6.0;
                dl.text(
                    rect.x + pad_x,
                    caption_y,
                    FontFamily::Mono,
                    10.0,
                    p.text_dim,
                    "90 days ago",
                    false,
                );
                let latest_note = history
                    .last()
                    .map_or("Today".to_owned(), |d| format!("Today ({})", d.date));
                dl.text(
                    rect.center_x(),
                    caption_y + 5.0,
                    FontFamily::Mono,
                    10.0,
                    p.text_muted,
                    latest_note,
                    true,
                );
            },
        );
    });

    // 3. Live Explorer Network Metrics (`live.xcr-credits.net/api/explorer`)
    if let Some(ex) = snap.explorer_summary.data() {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(12.0)
                .with_align(Align::Stretch),
            |ui| {
                let ep_txt = ex
                    .epoch
                    .or(ex.block_height)
                    .map_or_else(|| "—".to_owned(), |v| format!("Epoch {v}"));
                let net_sub = ex
                    .network_label
                    .as_deref()
                    .unwrap_or("live.xcr-credits.net");
                metric_card(ui, p, "PUBLIC EXPLORER TIP", &ep_txt, net_sub, p.primary, true);

                let peers_txt = ex
                    .active_peers
                    .map_or_else(|| "—".to_owned(), |v| format!("{v} peers"));
                let vals_sub = ex
                    .validators_online
                    .map_or_else(|| "Active mesh".to_owned(), |v| format!("{v} validators online"));
                metric_card(ui, p, "GLOBAL MESH", &peers_txt, &vals_sub, p.success, true);

                let tx_txt = ex
                    .tx_24h
                    .map_or_else(|| "—".to_owned(), |v| format!("{v} TX"));
                let rate_sub = ex
                    .work_credit_rate
                    .as_deref()
                    .unwrap_or("Finalized payments");
                metric_card(ui, p, "24H SETTLEMENT", &tx_txt, rate_sub, p.text, true);

                let sup_txt = ex
                    .circulating_xcr
                    .clone()
                    .unwrap_or_else(|| "—".to_owned());
                let burn_sub = ex.total_staked_xcr.as_deref().unwrap_or("Public supply");
                metric_card(ui, p, "CIRCULATING SUPPLY", &sup_txt, burn_sub, p.text, true);
            },
        );
    }

    // 4. Component Health + Active Incidents side-by-side
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(16.0)
            .with_align(Align::Start),
        |ui| {
            // Left: Component Health Cards
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.0))
                    .with_gap(12.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.heading("Component Health", 14.5, p.text);
                        ui.divider(p.border);
                        for comp in &feed.components {
                            let col = component_status_color(p, &comp.status);
                            ui.row(
                                Style::row()
                                    .with_width(SizeSpec::Fill)
                                    .with_gap(10.0)
                                    .with_align(Align::Center),
                                |ui| {
                                    ui.styled_label("●", FontFamily::UiMedium, 10.5, col, false);
                                    ui.col(
                                        Style::col().with_width(SizeSpec::Fill).with_gap(2.0),
                                        |ui| {
                                            ui.styled_label(
                                                &comp.name,
                                                FontFamily::UiMedium,
                                                12.5,
                                                p.text,
                                                true,
                                            );
                                            ui.styled_label(
                                                &comp.description,
                                                FontFamily::UiRegular,
                                                11.5,
                                                p.text_muted,
                                                true,
                                            );
                                        },
                                    );
                                    ui.badge(humanize_status(&comp.status), col, p.pill_bg(col));
                                },
                            );
                        }
                    });

                    // Ongoing Network Work
                    if !feed.ongoing_work.is_empty() {
                        ui.card(card_style(p), |ui| {
                            ui.heading("Ongoing Network Work", 14.5, p.text);
                            ui.divider(p.border);
                            for item in &feed.ongoing_work {
                                ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(4.0), |ui| {
                                    ui.row(
                                        Style::row()
                                            .with_width(SizeSpec::Fill)
                                            .with_gap(8.0)
                                            .with_align(Align::Center),
                                        |ui| {
                                            ui.styled_label(
                                                &item.title,
                                                FontFamily::UiSemiBold,
                                                12.5,
                                                p.text,
                                                true,
                                            );
                                            ui.badge(&item.target, p.primary, p.pill_bg(p.primary));
                                        },
                                    );
                                    ui.wrapped_label(
                                        &item.summary,
                                        FontFamily::UiRegular,
                                        12.0,
                                        p.text_muted,
                                    );
                                });
                            }
                        });
                    }
                },
            );

            // Right: Active Incidents, Scheduled Protocol Changes & Completed Remediations
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.15))
                    .with_gap(16.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.heading("Active Incidents & Advisories", 14.5, p.text);
                        ui.divider(p.border);
                        if feed.incidents.is_empty() {
                            ui.wrapped_label(
                                "✓ No active network incidents reported.",
                                FontFamily::UiMedium,
                                12.5,
                                p.success,
                            );
                        } else {
                            for inc in &feed.incidents {
                                let sev_col = if inc.severity.contains('1') {
                                    p.danger
                                } else {
                                    p.warning
                                };
                                ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(5.0), |ui| {
                                    ui.row(
                                        Style::row()
                                            .with_width(SizeSpec::Fill)
                                            .with_gap(6.0)
                                            .with_align(Align::Center),
                                        |ui| {
                                            ui.badge(&inc.severity, sev_col, p.pill_bg(sev_col));
                                            ui.badge(&inc.state, p.primary, p.pill_bg(p.primary));
                                            if inc.funds_safe {
                                                ui.badge("Funds Safe", p.success, p.pill_bg(p.success));
                                            }
                                        },
                                    );
                                    ui.wrapped_label(&inc.title, FontFamily::UiSemiBold, 13.0, p.text);
                                    ui.wrapped_label(
                                        &inc.user_impact,
                                        FontFamily::UiRegular,
                                        12.0,
                                        p.text_muted,
                                    );
                                    if let Some(latest) = inc.updates.first() {
                                        let uline = format!("[{}] {}", latest.timestamp, latest.body);
                                        ui.wrapped_label(&uline, FontFamily::Mono, 11.0, p.text_dim);
                                    }
                                });
                            }
                        }
                    });

                    // Scheduled Protocol Changes
                    if !feed.protocol_changes.is_empty() {
                        ui.card(card_style(p), |ui| {
                            ui.heading("Scheduled Protocol Changes", 14.5, p.text);
                            ui.divider(p.border);
                            for pc in &feed.protocol_changes {
                                ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(4.0), |ui| {
                                    ui.row(
                                        Style::row()
                                            .with_width(SizeSpec::Fill)
                                            .with_gap(8.0)
                                            .with_align(Align::Center),
                                        |ui| {
                                            ui.styled_label(&pc.name, FontFamily::UiSemiBold, 13.0, p.text, true);
                                            ui.badge(&pc.phase, p.primary, p.pill_bg(p.primary));
                                        },
                                    );
                                    ui.wrapped_label(&pc.summary, FontFamily::UiRegular, 12.0, p.text_muted);
                                    ui.wrapped_label(
                                        &pc.funds_guarantee,
                                        FontFamily::UiMedium,
                                        11.5,
                                        p.success,
                                    );
                                });
                            }
                        });
                    }

                    // Completed Remediations
                    if !feed.remediations.is_empty() {
                        ui.card(card_style(p), |ui| {
                            ui.heading("Completed Remediations", 14.5, p.text);
                            ui.divider(p.border);
                            for rem in &feed.remediations {
                                ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(3.0), |ui| {
                                    ui.row(
                                        Style::row()
                                            .with_width(SizeSpec::Fill)
                                            .with_gap(8.0)
                                            .with_align(Align::Center),
                                        |ui| {
                                            ui.styled_label(&rem.title, FontFamily::UiMedium, 12.5, p.text, true);
                                            ui.badge(&rem.release, p.success, p.pill_bg(p.success));
                                        },
                                    );
                                    ui.wrapped_label(
                                        &rem.verification,
                                        FontFamily::UiRegular,
                                        11.5,
                                        p.text_muted,
                                    );
                                });
                            }
                        });
                    }
                },
            );
        },
    );
}

fn draw_what_network_sees(ui: &mut Ui<'_>, p: Palette, snap: &DesktopSnapshot) {
    let audit = &snap.transparency;

    // Truthful live summary bar
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_bg(p.surface)
            .with_border(p.border, 1.0)
            .with_radius(10.0)
            .with_padding(Edges::xy(16.0, 11.0))
            .with_gap(10.0)
            .with_align(Align::Center),
        |ui| {
            ui.badge("Live Audit", p.primary, p.pill_bg(p.primary));
            ui.styled_label(&audit.summary_line, FontFamily::UiMedium, 12.5, p.text, true);
        },
    );

    // Honest two-column comparison (explicit min_height prevents overlap with Active Protections
    // when multi-line wrapped paragraphs expand inside the Row columns)
    let max_items = audit
        .visible_to_network
        .len()
        .max(audit.strictly_local_private.len())
        .max(1);
    let cols_min_h = 92.0 + (max_items as f32) * 136.0;

    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_min_size(0.0, cols_min_h)
            .with_gap(16.0)
            .with_align(Align::Start),
        |ui| {
            // Left: Visible to the Network
            ui.col(
                Style::col()
                    .with_width(SizeSpec::Fill)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_align(Align::Center),
                            |ui| {
                                ui.heading("Visible to the Network", 15.0, p.text);
                                ui.spacer(1.0);
                                ui.badge("Observable", p.warning, p.pill_bg(p.warning));
                            },
                        );
                        ui.divider(p.border);
                        for item in &audit.visible_to_network {
                            draw_audit_item(ui, p, item);
                        }
                    });
                },
            );

            // Right: Strictly Local & Encrypted — Never Shared
            ui.col(
                Style::col()
                    .with_width(SizeSpec::Fill)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_align(Align::Center),
                            |ui| {
                                ui.heading("Strictly Local & Encrypted — Never Shared", 15.0, p.text);
                                ui.spacer(1.0);
                                ui.badge("✓ Private", p.success, p.pill_bg(p.success));
                            },
                        );
                        ui.divider(p.border);
                        for item in &audit.strictly_local_private {
                            draw_audit_item(ui, p, item);
                        }
                    });
                },
            );
        },
    );

    // Active Protections strip
    ui.card(card_style(p), |ui| {
        ui.heading("Active Cryptographic & Architectural Protections", 14.5, p.text);
        ui.divider(p.border);
        for prot in &audit.active_protections {
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(8.0)
                    .with_align(Align::Center),
                |ui| {
                    ui.styled_label("✓", FontFamily::UiSemiBold, 12.5, p.success, false);
                    ui.styled_label(prot, FontFamily::UiRegular, 12.5, p.text, true);
                },
            );
        }
    });
}

fn draw_audit_item(ui: &mut Ui<'_>, p: Palette, item: &AuditItem) {
    let badge_col = match item.severity {
        AuditSeverity::Protected => p.success,
        AuditSeverity::Notice => p.warning,
        AuditSeverity::Info => p.primary,
    };
    ui.col(
        Style::col()
            .with_width(SizeSpec::Fill)
            .with_bg(p.surface_raised)
            .with_border(p.border, 1.0)
            .with_radius(9.0)
            .with_padding(Edges::all(12.0))
            .with_gap(6.0)
            .with_align(Align::Stretch),
        |ui| {
            ui.styled_label(&item.title, FontFamily::UiSemiBold, 13.0, p.text, true);
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_align(Align::Center),
                |ui| {
                    ui.badge(&item.value, badge_col, p.pill_bg(badge_col));
                },
            );
            ui.wrapped_label(&item.detail, FontFamily::UiRegular, 12.0, p.text_muted);
        },
    );
}

fn draw_updates_protocol(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    actions: &mut Vec<UiAction>,
) {
    // 1. Prominent Credits Desktop Self-Updater Card ABOVE the local node P2P update card
    ui.card(card_style(p), |ui| {
        let (status_label, status_col, status_desc) = match &snap.app_update_status {
            AppUpdateUiStatus::UpToDate => (
                "✓ Up to Date".to_owned(),
                p.success,
                format!(
                    "Running verified Credits Desktop {APP_FULL_VERSION} (build {APP_BUILD_NUMBER}). Background checks run every 30 minutes and never install without your click."
                ),
            ),
            AppUpdateUiStatus::Checking => (
                "● Checking...".to_owned(),
                p.primary,
                "Fetching signed desktop-update.manifest and verifying dual classical + post-quantum release signatures...".to_owned(),
            ),
            AppUpdateUiStatus::Available {
                version,
                build,
                required_notice,
            } => {
                let extra = required_notice
                    .as_deref()
                    .map_or(String::new(), |n| format!(" ({n})"));
                (
                    format!("Update v{version} Available"),
                    p.primary,
                    format!(
                        "Signed build {build} is verified for this platform{extra}. Download & verify it or update and restart now."
                    ),
                )
            }
            AppUpdateUiStatus::Downloading { version } => (
                format!("● Downloading v{version}..."),
                p.primary,
                "Downloading release binary into owner-only staging directory and verifying SHA-256 against the signed manifest...".to_owned(),
            ),
            AppUpdateUiStatus::StagedReady {
                version,
                build,
                required_notice,
            } => {
                let extra = required_notice
                    .as_deref()
                    .map_or(String::new(), |n| format!(" ({n})"));
                (
                    format!("✓ v{version} Verified & Ready"),
                    p.success,
                    format!(
                        "Signed build {build} is downloaded and SHA-256 verified on disk{extra}. Click 'Update & Restart Now' to stop the local node cleanly and apply."
                    ),
                )
            }
            AppUpdateUiStatus::Installing { version } => (
                format!("● Installing v{version}..."),
                p.warning,
                "Stopping local node cleanly, swapping verified binary, and relaunching Credits Desktop...".to_owned(),
            ),
            AppUpdateUiStatus::Error(err) => (
                "▲ Check Attention Needed".to_owned(),
                p.warning,
                err.clone(),
            ),
        };

        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(10.0)
                .with_align(Align::Center),
            |ui| {
                ui.heading("Credits Desktop Self-Updater", 15.5, p.text);
                ui.badge(&status_label, status_col, p.pill_bg(status_col));
                ui.spacer(1.0);
                if secondary_button(ui, p, "desktop_check_updates_btn", "Check for Updates").clicked
                {
                    actions.push(UiAction::Command(DesktopCommand::CheckForAppUpdate));
                }
                if matches!(snap.app_update_status, AppUpdateUiStatus::Available { .. })
                    && secondary_button(ui, p, "desktop_download_update_btn", "Download & Verify")
                        .clicked
                {
                    actions.push(UiAction::Command(DesktopCommand::DownloadAndStageAppUpdate));
                }
                if matches!(
                    snap.app_update_status,
                    AppUpdateUiStatus::Available { .. } | AppUpdateUiStatus::StagedReady { .. }
                ) && primary_button(
                    ui,
                    p,
                    "desktop_install_update_btn",
                    "Update & Restart Now",
                )
                .clicked
                {
                    actions.push(UiAction::Command(DesktopCommand::ApplyAppUpdateAndRestart));
                }
            },
        );

        ui.wrapped_label(&status_desc, FontFamily::UiRegular, 12.5, p.text_muted);

        ui.divider(p.border);

        kv_row(
            ui,
            p,
            "Current Desktop Version",
            &format!("{APP_FULL_VERSION} (build {APP_BUILD_NUMBER})"),
            true,
        );
        kv_row(
            ui,
            p,
            "Pinned Release Authority",
            "ReleaseAuthority::official() · Classical + Post-Quantum Dual Signature + SHA-256",
            false,
        );

        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(10.0)
                .with_align(Align::Center),
            |ui| {
                let mut auto_stage = snap.auto_stage_updates;
                if ui
                    .toggle_switch(
                        "desktop_auto_stage_updates_toggle",
                        &mut auto_stage,
                        p.primary,
                        p.surface_sunken,
                        Color::WHITE,
                    )
                    .clicked
                {
                    actions.push(UiAction::Command(DesktopCommand::SetAutoStageUpdates(
                        auto_stage,
                    )));
                }
                ui.styled_label(
                    "Auto-stage signed updates in background (installs only when you click Update & Restart Now)",
                    FontFamily::UiMedium,
                    12.5,
                    p.text,
                    true,
                );
            },
        );
    });

    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(16.0)
            .with_align(Align::Start),
        |ui| {
            // Left: Local P2P Tier 2 Signed Node Update Status
            ui.col(Style::col().with_width(SizeSpec::Fill), |ui| {
                ui.card(card_style(p), |ui| {
                    ui.row(
                        Style::row()
                            .with_width(SizeSpec::Fill)
                            .with_align(Align::Center),
                        |ui| {
                            ui.heading("Signed P2P Node Updates", 15.0, p.text);
                            ui.spacer(1.0);
                            if primary_button(ui, p, "check_updates_btn", "Check Updates").clicked {
                                actions.push(UiAction::Command(
                                    DesktopCommand::TriggerNodeUpdateCheck,
                                ));
                            }
                        },
                    );
                    ui.divider(p.border);

                    if let Some(ref upd) = snap.update_status {
                        kv_row(ui, p, "Current Node Version", &upd.current_version, true);
                        kv_row(ui, p, "Current Build", &format!("b{}", upd.current_build), true);
                        kv_row(ui, p, "Latest Seen Build", &format!("b{}", upd.latest_seen_build), true);
                        kv_row(ui, p, "Staged Ready Build", &format!("b{}", upd.staged_ready_build), true);
                        kv_row(ui, p, "Auto-Update Mode", &upd.auto_update_mode, false);
                        kv_row(ui, p, "Canary Rollout Wave", &upd.canary_wave, false);
                        kv_row(
                            ui,
                            p,
                            "Peers Ahead",
                            &format!("{} / {}", upd.peers_ahead_count, upd.total_peers),
                            true,
                        );
                    } else {
                        ui.wrapped_label(
                            "Start the local node to query signed P2P GetNodeUpdateStatus canary wave signals from peers.",
                            FontFamily::UiRegular,
                            12.5,
                            p.text_muted,
                        );
                    }
                });
            });

            // Right: Desktop Build Metadata & Everyday-User Scope Note
            ui.col(
                Style::col()
                    .with_width(SizeSpec::Fill)
                    .with_gap(16.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.heading("Credits Desktop Build Metadata", 15.0, p.text);
                        ui.divider(p.border);
                        kv_row(ui, p, "Full Version", APP_FULL_VERSION, true);
                        kv_row(ui, p, "Build Number", &APP_BUILD_NUMBER.to_string(), true);
                        kv_row(ui, p, "Git Commit", APP_GIT_SHA, true);
                        kv_row(ui, p, "Active Network", &snap.network_name, true);
                        kv_row(
                            ui,
                            p,
                            "Architecture",
                            "Zero-Dependency Rust · xcr-mia-ui",
                            false,
                        );
                    });

                    ui.card(card_style(p), |ui| {
                        ui.heading("Everyday Edition Scope", 14.5, p.text);
                        ui.wrapped_label(
                            "Credits Desktop Everyday Edition is built for sovereign daily custody, private local contacts, home PoNC mining/validation, live mesh visibility, and honest privacy transparency. Infrastructure operator & governance admin suites remain cleanly separated.",
                            FontFamily::UiRegular,
                            12.5,
                            p.text_muted,
                        );
                    });
                },
            );
        },
    );
}

fn indicator_color(p: Palette, indicator: &str) -> Color {
    match indicator.to_ascii_lowercase().as_str() {
        "none" | "operational" => p.success,
        "minor" | "degraded" | "warning" => p.warning,
        "major" | "critical" | "outage" => p.danger,
        _ => p.primary,
    }
}

fn uptime_bar_color(p: Palette, status: &str) -> Color {
    match status.to_ascii_lowercase().as_str() {
        "operational" | "none" | "ok" => p.success,
        "degraded" | "minor" | "degraded_performance" | "partial_outage" => p.warning,
        "major" | "critical" | "major_outage" | "outage" => p.danger,
        _ => p.primary,
    }
}

fn component_status_color(p: Palette, status: &str) -> Color {
    uptime_bar_color(p, status)
}

fn humanize_status(raw: &str) -> &'static str {
    match raw.to_ascii_lowercase().as_str() {
        "operational" => "Operational",
        "degraded_performance" | "degraded" => "Degraded",
        "partial_outage" => "Partial Outage",
        "major_outage" | "outage" => "Outage",
        "under_maintenance" | "maintenance" => "Maintenance",
        _ => "Active",
    }
}
