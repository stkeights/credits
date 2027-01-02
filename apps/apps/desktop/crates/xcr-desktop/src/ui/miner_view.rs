// SPDX-License-Identifier: AGPL-3.0-only
//! Miner & Local Node view: 3-state mode switcher (`Off` / `Validate Only` / `Mine & Validate`),
//! CPU presets, daily local-time MiningSchedule, 6-point readiness diagnostics, and filterable
//! `node.log` tail viewer.

use xcr_mia_gpu::Color;
use xcr_mia_ui::{Align, Edges, FontFamily, SizeSpec, Style, Ui};
use xcr_node::MiningSchedule;

use crate::domain::state::{
    CpuPreset, DesktopCommand, DesktopSnapshot, MiningScheduleUi, NodeRunMode,
};
use crate::ui::theme::{
    Palette, card_style, chip_button, format_hashrate, metric_card, secondary_button,
};
use crate::ui::{LogFilter, UiAction, UiLocalState};

/// Draws the Miner & Local Node workspace.
pub fn draw(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    // 1. 3-State Operating Mode Switcher + Tray Reassurance
    ui.card(card_style(p), |ui| {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(12.0)
                .with_align(Align::Center),
            |ui| {
                ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(2.0), |ui| {
                    ui.heading("Local Node & PoNC Miner Mode", 15.5, p.text);
                    let pid_line = match (snap.node_pid, snap.node_rpc_addr.as_deref()) {
                        (Some(pid), Some(rpc)) => format!("Active PID {pid} · Local RPC {rpc}"),
                        (Some(pid), None) => format!("Active PID {pid}"),
                        _ => "Node stopped — start Validate Only or Mine & Validate below."
                            .to_owned(),
                    };
                    ui.styled_label(&pid_line, FontFamily::Mono, 11.5, p.text_muted, true);
                });

                draw_mode_button(ui, p, "mode_off", "Off", NodeRunMode::Off, snap.node_run_mode, actions);
                draw_mode_button(
                    ui,
                    p,
                    "mode_validate",
                    "Validate Only",
                    NodeRunMode::ValidateOnly,
                    snap.node_run_mode,
                    actions,
                );
                draw_mode_button(
                    ui,
                    p,
                    "mode_mine",
                    "Mine & Validate",
                    NodeRunMode::MineAndValidate,
                    snap.node_run_mode,
                    actions,
                );
            },
        );

        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_bg(p.surface_sunken)
                .with_border(p.border, 1.0)
                .with_radius(8.0)
                .with_padding(Edges::xy(12.0, 8.0))
                .with_gap(8.0)
                .with_align(Align::Center),
            |ui| {
                ui.styled_label("●", FontFamily::UiMedium, 10.0, p.primary, false);
                ui.styled_label(
                    "Closing the window keeps your miner running in Hidden Icons. Use Tray → Quit to stop and exit.",
                    FontFamily::UiRegular,
                    12.0,
                    p.text_muted,
                    true,
                );
            },
        );
    });

    // 2. Live Performance Metrics Row (4 equal tiles)
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(12.0)
            .with_align(Align::Stretch),
        |ui| {
            let hr_val = format_hashrate(snap.hashrate_hps);
            let hr_sub = if snap.mining_active_now {
                "Active PoNC hashing"
            } else if snap.node_run_mode == NodeRunMode::MineAndValidate {
                "Paused by schedule"
            } else {
                "Miner idle"
            };
            metric_card(
                ui,
                p,
                "LOCAL HASHRATE",
                &hr_val,
                hr_sub,
                if snap.mining_active_now {
                    p.success
                } else {
                    p.text
                },
                true,
            );

            let thr_val = format!("{} threads", snap.miner_threads);
            metric_card(
                ui,
                p,
                "CPU ALLOCATION",
                &thr_val,
                snap.cpu_preset.label(),
                p.primary,
                true,
            );

            let wt_val = format!("{}", snap.epoch_weight);
            metric_card(
                ui,
                p,
                "EPOCH WEIGHT",
                &wt_val,
                "Current PoNC contribution",
                p.text,
                true,
            );

            let zk_val = if snap.node_running {
                "STARK Prover Ready"
            } else {
                "Standby"
            };
            metric_card(
                ui,
                p,
                "ZK PROVER",
                zk_val,
                "Clean-origin & shielded proofs",
                if snap.node_running { p.success } else { p.text_muted },
                false,
            );
        },
    );

    // 3. Middle Row: Compute & Schedule (left) + 6-Point Readiness Diagnostics (right)
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(16.0)
            .with_align(Align::Start),
        |ui| {
            // Left: CPU Presets, MiningSchedule, and Reward Routing
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.0))
                    .with_gap(16.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.heading("Compute Preset & Daily Schedule", 15.0, p.text);
                        ui.styled_label("CPU Thread Budget", FontFamily::UiMedium, 12.0, p.text_muted, false);

                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_gap(8.0)
                                .with_align(Align::Center),
                            |ui| {
                                for preset in [CpuPreset::Eco, CpuPreset::Balanced, CpuPreset::Max] {
                                    let active = snap.cpu_preset == preset;
                                    let id = format!("cpu_preset_{}", preset.code());
                                    if chip_button(ui, p, &id, preset.label(), active).clicked {
                                        actions.push(UiAction::Command(
                                            DesktopCommand::SetCpuPreset(preset),
                                        ));
                                    }
                                }
                            },
                        );

                        ui.divider(p.border);

                        let mut sched = snap.mining_schedule;
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_gap(10.0)
                                .with_align(Align::Center),
                            |ui| {
                                let resp = ui.toggle_switch(
                                    "mining_schedule_toggle",
                                    &mut sched.enabled,
                                    p.primary,
                                    p.surface_sunken,
                                    Color::WHITE,
                                );
                                if resp.changed {
                                    actions.push(UiAction::Command(
                                        DesktopCommand::SetMiningSchedule(sched),
                                    ));
                                }
                                ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(2.0), |ui| {
                                    ui.styled_label(
                                        "Daily Local-Time Mining Schedule",
                                        FontFamily::UiMedium,
                                        13.0,
                                        p.text,
                                        true,
                                    );
                                    let window_txt = if sched.enabled {
                                        format!("Active window: {} (local time)", sched.format_window())
                                    } else {
                                        "Always-on while in Mine & Validate mode".to_owned()
                                    };
                                    ui.styled_label(
                                        &window_txt,
                                        FontFamily::Mono,
                                        11.5,
                                        p.text_muted,
                                        true,
                                    );
                                });
                            },
                        );

                        // Quick schedule window presets
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_gap(8.0)
                                .with_align(Align::Center),
                            |ui| {
                                let overnight = MiningScheduleUi {
                                    enabled: true,
                                    start_minute: MiningSchedule::OVERNIGHT.start_minute,
                                    end_minute: MiningSchedule::OVERNIGHT.end_minute,
                                };
                                let workday = MiningScheduleUi {
                                    enabled: true,
                                    start_minute: 9 * 60,
                                    end_minute: 17 * 60,
                                };
                                if chip_button(
                                    ui,
                                    p,
                                    "sched_overnight",
                                    "Overnight 22:00-07:00",
                                    sched.enabled && sched.start_minute == overnight.start_minute,
                                )
                                .clicked
                                {
                                    actions.push(UiAction::Command(
                                        DesktopCommand::SetMiningSchedule(overnight),
                                    ));
                                }
                                if chip_button(
                                    ui,
                                    p,
                                    "sched_workday",
                                    "Daytime 09:00-17:00",
                                    sched.enabled && sched.start_minute == workday.start_minute,
                                )
                                .clicked
                                {
                                    actions.push(UiAction::Command(
                                        DesktopCommand::SetMiningSchedule(workday),
                                    ));
                                }
                            },
                        );

                        ui.divider(p.border);

                        ui.styled_label("Reward Routing", FontFamily::UiMedium, 12.0, p.text_muted, false);
                        ui.wrapped_label(&snap.reward_routing, FontFamily::UiRegular, 12.5, p.text);
                    });
                },
            );

            // Right: 6-Point Readiness Diagnostics
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.15))
                    .with_gap(12.0)
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_gap(8.0)
                                .with_align(Align::Center),
                            |ui| {
                                ui.heading("6-Point Readiness Diagnostics", 15.0, p.text);
                                let (badge_txt, badge_col) = if snap.all_ready {
                                    ("✓ All Ready", p.success)
                                } else {
                                    ("Needs Check", p.warning)
                                };
                                ui.badge(badge_txt, badge_col, p.pill_bg(badge_col));
                                ui.spacer(1.0);
                                if secondary_button(ui, p, "readiness_recheck_btn", "Re-check")
                                    .clicked
                                {
                                    actions
                                        .push(UiAction::Command(DesktopCommand::RefreshReadiness));
                                }
                            },
                        );
                        ui.divider(p.border);

                        if snap.readiness_checks.is_empty() {
                            ui.wrapped_label(
                                "Running pre-flight environment checks…",
                                FontFamily::UiRegular,
                                12.5,
                                p.text_muted,
                            );
                        } else {
                            for check in &snap.readiness_checks {
                                ui.row(
                                    Style::row()
                                        .with_width(SizeSpec::Fill)
                                        .with_gap(10.0)
                                        .with_align(Align::Center),
                                    |ui| {
                                        let (sym, col) = if check.ok {
                                            ("✓", p.success)
                                        } else {
                                            ("✕", p.danger)
                                        };
                                        ui.styled_label(sym, FontFamily::UiSemiBold, 13.0, col, false);
                                        ui.col(
                                            Style::col().with_width(SizeSpec::Fill).with_gap(1.0),
                                            |ui| {
                                                ui.styled_label(
                                                    &check.label,
                                                    FontFamily::UiMedium,
                                                    12.5,
                                                    p.text,
                                                    true,
                                                );
                                                ui.styled_label(
                                                    &check.detail,
                                                    FontFamily::UiRegular,
                                                    11.5,
                                                    p.text_muted,
                                                    true,
                                                );
                                            },
                                        );
                                    },
                                );
                            }
                        }
                    });
                },
            );
        },
    );

    // 4. Filterable node.log Tail Viewer
    ui.card(card_style(p), |ui| {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(8.0)
                .with_align(Align::Center),
            |ui| {
                ui.heading("Local node.log Tail", 15.0, p.text);
                ui.spacer(1.0);
                for filter in LogFilter::ALL {
                    let active = state.log_filter == filter;
                    if chip_button(ui, p, filter.id(), filter.label(), active).clicked {
                        state.log_filter = filter;
                    }
                }
            },
        );

        ui.col(
            Style::col()
                .with_width(SizeSpec::Fill)
                .with_bg(p.surface_sunken)
                .with_border(p.border, 1.0)
                .with_radius(9.0)
                .with_padding(Edges::all(12.0))
                .with_gap(5.0)
                .with_align(Align::Stretch),
            |ui| {
                let filtered: Vec<_> = snap
                    .logs
                    .iter()
                    .filter(|row| matches_log_filter(row.line.as_str(), row.level.as_str(), state.log_filter))
                    .collect();
                if filtered.is_empty() {
                    ui.mono_label("No matching log lines yet.", 11.5, p.text_dim);
                } else {
                    for row in filtered.iter().rev().take(18).rev() {
                        let col = match row.level.as_str() {
                            "ERROR" => p.danger,
                            "WARN" => p.warning,
                            _ => p.text_muted,
                        };
                        ui.styled_label(&row.line, FontFamily::Mono, 11.5, col, true);
                    }
                }
            },
        );
    });
}

fn draw_mode_button(
    ui: &mut Ui<'_>,
    p: Palette,
    id: &str,
    label: &str,
    mode: NodeRunMode,
    current: NodeRunMode,
    actions: &mut Vec<UiAction>,
) {
    let active = mode == current;
    let (bg, hover, fg, border) = if active {
        let accent = match mode {
            NodeRunMode::Off => p.text_muted,
            NodeRunMode::ValidateOnly => p.primary,
            NodeRunMode::MineAndValidate => p.success,
        };
        if mode == NodeRunMode::Off {
            (p.surface_raised, p.secondary_btn_hover(), p.text, p.border_strong)
        } else {
            (accent, accent, Color::WHITE, accent)
        }
    } else {
        (
            p.secondary_btn_bg(),
            p.secondary_btn_hover(),
            p.text_muted,
            p.border,
        )
    };
    if ui
        .button(
            id,
            label,
            bg,
            hover,
            fg,
            Style::row()
                .with_border(border, 1.0)
                .with_radius(8.0)
                .with_padding(Edges::xy(14.0, 8.0))
                .with_min_size(0.0, 34.0),
        )
        .clicked
    {
        actions.push(UiAction::Command(DesktopCommand::SetNodeRunMode(mode)));
    }
}

fn matches_log_filter(line: &str, level: &str, filter: LogFilter) -> bool {
    match filter {
        LogFilter::All => true,
        LogFilter::WarnErr => matches!(level, "WARN" | "ERROR"),
        LogFilter::Consensus => {
            let lower = line.to_ascii_lowercase();
            lower.contains("seal")
                || lower.contains("epoch")
                || lower.contains("ponc")
                || lower.contains("consensus")
                || lower.contains("committee")
        }
        LogFilter::Peers => {
            let lower = line.to_ascii_lowercase();
            lower.contains("peer")
                || lower.contains("mesh")
                || lower.contains("nat")
                || lower.contains("relay")
                || lower.contains("dht")
        }
    }
}
