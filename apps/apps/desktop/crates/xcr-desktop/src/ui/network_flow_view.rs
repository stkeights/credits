// SPDX-License-Identifier: AGPL-3.0-only
//! "My Slice of the Network" view:
//! - Interactive `xcr-mia-ui` Vector Mesh Topology Canvas (center machine, role-colored spokes,
//!   animated flow pulses, RTT labels, hover & click selection + Peer Inspector)
//! - Dual anti-aliased throughput sparklines (`TX B/s` cerulean + `RX B/s` emerald)
//! - Traffic category breakdown bars (`Gossip`, `Consensus`, `Sync`)
//! - Live Economic & Consensus telemetry cards
//! - Scrollable Live Peer Table.

use std::f32::consts::TAU;

use xcr_mia_gpu::Color;
use xcr_mia_ui::{Align, Edges, FontFamily, RectF, SizeSpec, Style, Ui};
use xcr_node::PeerTelemetryEntry;

use crate::domain::state::{
    DesktopCommand, DesktopSnapshot, NodeRunMode, format_bytes, format_rate_bps,
};
use crate::ui::theme::{
    Palette, abbreviate_middle, card_style, format_uptime, kv_row, metric_card, primary_button,
};
use crate::ui::{UiAction, UiLocalState};

const ROLE_VALIDATOR: Color = Color::hex(0x4aa8de);
const ROLE_RELAY: Color = Color::hex(0x34d399);
const ROLE_BOOTSTRAP: Color = Color::hex(0xfbbf24);
const ROLE_PEER: Color = Color::hex(0x9da5b4);

/// Draws "My Slice of the Network" (Local Mesh Topology Canvas + Flow Telemetry + Peer Table).
pub fn draw(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    // 1. Interactive Vector Mesh Topology Canvas + Selected Peer Inspector
    draw_topology_section(ui, p, snap, state, actions);

    // 2. Flow & Telemetry Strip: Dual Sparklines (left) + Traffic Category Bars (right)
    draw_flow_strip(ui, p, snap);

    // 3. Economic & Consensus Telemetry Grid (6 crisp metric cards in 2 rows of 3)
    draw_telemetry_grid(ui, p, snap);

    // 4. Live Peer Table
    draw_peer_table(ui, p, snap, state);
}

fn draw_topology_section(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
    actions: &mut Vec<UiAction>,
) {
    let tel = snap.local_telemetry.as_ref();
    let peers: &[PeerTelemetryEntry] = tel.map_or(&[], |t| t.peers.as_slice());

    // Default selection to first connected peer so inspector is immediately informative.
    if state
        .selected_peer_hex
        .as_deref()
        .is_none_or(|sel| !peers.iter().any(|peer| peer.peer_id_hex == sel))
    {
        state.selected_peer_hex = peers.first().map(|peer| peer.peer_id_hex.clone());
    }

    ui.card(card_style(p), |ui| {
        // Header + role legend
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_gap(10.0)
                .with_align(Align::Center),
            |ui| {
                ui.heading("Live Local Mesh Topology", 15.5, p.text);
                ui.spacer(1.0);
                legend_dot(ui, p, ROLE_VALIDATOR, "Validator");
                legend_dot(ui, p, ROLE_RELAY, "Relay");
                legend_dot(ui, p, ROLE_BOOTSTRAP, "Bootstrap");
                legend_dot(ui, p, ROLE_PEER, "Peer");
                if let Some(t) = tel {
                    let nat_badge = format!("{} · {}", t.nat.kind_label, t.listen_addr);
                    ui.badge(&nat_badge, p.primary, p.pill_bg(p.primary));
                }
            },
        );

        let mouse_clicked = ui.input().mouse_just_pressed;
        let anim_time = state.anim_time;
        let mut clicked_peer_hex: Option<String> = None;
        let mut hovered_peer_hex: Option<String> = None;
        let current_selected = state.selected_peer_hex.clone();

        // Main interactive vector topology canvas (`372px` tall)
        let _canvas_resp = ui.canvas(
            "mesh_topology_canvas",
            SizeSpec::Fill,
            SizeSpec::Px(372.0),
            |rect, pointer, dl| {
                // Recessed dark obsidian canvas backdrop
                dl.rounded_rect(
                    rect.x,
                    rect.y,
                    rect.w,
                    rect.h,
                    12.0,
                    Some(p.canvas_bg),
                    Some((p.canvas_border, 1.0)),
                );

                let cx = rect.center_x();
                let cy = rect.center_y();
                let max_r = (rect.w.min(rect.h) * 0.44).max(40.0);

                // Subtle concentric radar guide rings
                for frac in [0.34f32, 0.66, 0.96] {
                    dl.circle_stroke(cx, cy, max_r * frac, 1.0, p.canvas_grid);
                }
                // Subtle crosshairs
                dl.dashed_line(
                    rect.x + 18.0,
                    cy,
                    rect.right() - 18.0,
                    cy,
                    1.0,
                    4.0,
                    8.0,
                    Color::hex_alpha(0x4aa8de, 22),
                );
                dl.dashed_line(
                    cx,
                    rect.y + 18.0,
                    cx,
                    rect.bottom() - 18.0,
                    1.0,
                    4.0,
                    8.0,
                    Color::hex_alpha(0x4aa8de, 22),
                );

                if !snap.node_running || peers.is_empty() {
                    // Clean offline / discovering center node
                    dl.circle_stroke(cx, cy - 12.0, 34.0, 1.5, Color::hex_alpha(0x4aa8de, 90));
                    dl.circle_fill(cx, cy - 12.0, 22.0, Color::hex(0x1b2230));
                    dl.text(
                        cx,
                        cy - 12.0,
                        FontFamily::UiSemiBold,
                        16.0,
                        Color::hex(0x9da5b4),
                        "∀",
                        true,
                    );
                    let empty_title = if snap.node_running {
                        "Local Node Running · Discovering Mesh Peers…"
                    } else {
                        "Local Node Offline — Start Validate Only to Inspect Your Mesh Slice"
                    };
                    dl.text(
                        cx,
                        cy + 36.0,
                        FontFamily::UiMedium,
                        13.5,
                        Color::hex(0xedf0f5),
                        empty_title,
                        true,
                    );
                    dl.text(
                        cx,
                        cy + 58.0,
                        FontFamily::UiRegular,
                        11.5,
                        Color::hex(0x9da5b4),
                        "Zero wallet keys or contacts are ever shared with peers.",
                        true,
                    );
                    return;
                }

                // Compute radial peer positions (elliptical orbit with breathing room for top/bottom labels)
                let rx = (rect.w * 0.34).clamp(90.0, 290.0);
                let ry = (rect.h * 0.29).clamp(62.0, 108.0);
                let n = peers.len();

                let mut positions: Vec<(f32, f32, Color)> = Vec::with_capacity(n);
                for (i, peer) in peers.iter().enumerate() {
                    let angle = -std::f32::consts::FRAC_PI_2 + (i as f32) * TAU / (n as f32);
                    let px = cx + rx * angle.cos();
                    let py = cy + ry * angle.sin();
                    let role_col = role_color(&peer.role_label);
                    positions.push((px, py, role_col));
                }

                // Hit-test pointer against peer nodes
                for (i, peer) in peers.iter().enumerate() {
                    let (px, py, _) = positions[i];
                    let dx = pointer.0 - px;
                    let dy = pointer.1 - py;
                    if dx * dx + dy * dy <= 22.0 * 22.0 {
                        hovered_peer_hex = Some(peer.peer_id_hex.clone());
                        if mouse_clicked {
                            clicked_peer_hex = Some(peer.peer_id_hex.clone());
                        }
                    }
                }

                // Pass 1: Spokes + Animated bidirectional flow pulse dots
                for (i, peer) in peers.iter().enumerate() {
                    let (px, py, col) = positions[i];
                    let is_selected = current_selected.as_deref() == Some(peer.peer_id_hex.as_str());
                    let is_hovered = hovered_peer_hex.as_deref() == Some(peer.peer_id_hex.as_str());

                    let spoke_alpha = if is_selected || is_hovered { 220 } else { 118 };
                    let spoke_w = if is_selected { 2.4 } else { 1.6 };
                    if peer.inbound {
                        dl.dashed_line(
                            cx,
                            cy,
                            px,
                            py,
                            spoke_w,
                            7.0,
                            4.0,
                            col.with_alpha(spoke_alpha),
                        );
                    } else {
                        dl.line(cx, cy, px, py, spoke_w, col.with_alpha(spoke_alpha));
                    }

                    // Outbound pulse dot (center -> peer)
                    let phase = (i as f32) * 0.19;
                    let t_out = (anim_time * 0.42 + phase).fract();
                    let ox = cx + (px - cx) * t_out;
                    let oy = cy + (py - cy) * t_out;
                    dl.circle_fill(ox, oy, 3.2, col.with_alpha(235));

                    // Inbound pulse dot (peer -> center)
                    let t_in = (anim_time * 0.36 + phase + 0.5).fract();
                    let ix = px + (cx - px) * t_in;
                    let iy = py + (cy - py) * t_in;
                    dl.circle_fill(ix, iy, 2.5, Color::hex_alpha(0xedf0f5, 200));
                }

                // Pass 2: Peer nodes + clamped RTT / tag labels
                for (i, peer) in peers.iter().enumerate() {
                    let (px, py, col) = positions[i];
                    let is_selected = current_selected.as_deref() == Some(peer.peer_id_hex.as_str());
                    let is_hovered = hovered_peer_hex.as_deref() == Some(peer.peer_id_hex.as_str());

                    if is_selected {
                        dl.circle_stroke(px, py, 16.5, 2.0, Color::WHITE);
                        dl.circle_stroke(px, py, 21.0, 1.2, col.with_alpha(150));
                    } else if is_hovered {
                        dl.circle_stroke(px, py, 15.0, 1.5, col.with_alpha(200));
                    }

                    let node_r = if is_selected || is_hovered { 11.5 } else { 9.5 };
                    dl.circle_fill(px, py, node_r, col);
                    dl.circle_fill(px, py, 3.5, Color::hex(0x090b0e));

                    // Position label cleanly outside the peer node circle with zero overlap
                    let angle = -std::f32::consts::FRAC_PI_2 + (i as f32) * TAU / (n as f32);
                    let cos_a = angle.cos();
                    let sin_a = angle.sin();
                    let (lx, ly) = if cos_a.abs() < 0.25 {
                        // Top or bottom peer: place directly above or below the ring
                        let dir_y = if sin_a < 0.0 { -1.0 } else { 1.0 };
                        (px, py + dir_y * 34.0)
                    } else {
                        // Side peers: place cleanly to the left or right of the node circle
                        let dir_x = if cos_a < 0.0 { -1.0 } else { 1.0 };
                        (px + dir_x * 64.0, py + sin_a * 8.0)
                    };
                    let lx = lx.clamp(rect.x + 62.0, rect.right() - 62.0);
                    let ly = ly.clamp(rect.y + 20.0, rect.bottom() - 22.0);
                    let short_id = &peer.peer_id_hex[..peer.peer_id_hex.len().min(6)];
                    let rtt_txt = peer
                        .rtt_ms
                        .map_or_else(|| "—".to_owned(), |ms| format!("{ms}ms"));
                    let top_lbl = format!("{} · {}", short_role(&peer.role_label), short_id);

                    dl.text(
                        lx,
                        ly - 6.0,
                        FontFamily::UiMedium,
                        11.0,
                        Color::hex(0xedf0f5),
                        top_lbl,
                        true,
                    );
                    dl.text(
                        lx,
                        ly + 8.0,
                        FontFamily::Mono,
                        10.5,
                        col,
                        rtt_txt,
                        true,
                    );
                }

                // Pass 3: Center Local Machine node (`∀ This Machine`) with glowing halo
                let pulse = (anim_time * 2.2).sin() * 0.5 + 0.5;
                let halo_r = 30.0 + pulse * 5.0;
                dl.circle_stroke(cx, cy, halo_r, 1.5, Color::hex_alpha(0x4aa8de, 110));
                dl.circle_stroke(cx, cy, 24.0, 2.0, Color::hex_alpha(0x4aa8de, 195));
                dl.circle_fill(cx, cy, 20.0, Color::hex(0x1888b8));
                dl.text(cx, cy, FontFamily::UiSemiBold, 16.0, Color::WHITE, "∀", true);

                // Clean caption pill beneath center node
                dl.rounded_rect(
                    cx - 64.0,
                    cy + 27.0,
                    128.0,
                    22.0,
                    11.0,
                    Some(Color::hex_alpha(0x13161b, 230)),
                    Some((Color::hex_alpha(0x4aa8de, 120), 1.0)),
                );
                dl.text(
                    cx,
                    cy + 38.0,
                    FontFamily::UiSemiBold,
                    11.0,
                    Color::hex(0xedf0f5),
                    "This Machine",
                    true,
                );
            },
        );

        if let Some(hex) = clicked_peer_hex {
            state.selected_peer_hex = Some(hex);
        }

        // Offline 1-click Start Validate Only action OR Selected Peer Inspector bar
        if !snap.node_running {
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(10.0)
                    .with_align(Align::Center),
                |ui| {
                    ui.styled_label(
                        "Your local node is currently stopped.",
                        FontFamily::UiRegular,
                        12.5,
                        p.text_muted,
                        true,
                    );
                    if primary_button(ui, p, "mesh_start_validate_btn", "Start Validate Only")
                        .clicked
                    {
                        actions.push(UiAction::Command(DesktopCommand::SetNodeRunMode(
                            NodeRunMode::ValidateOnly,
                        )));
                    }
                },
            );
        } else if let Some(peer) = state
            .selected_peer_hex
            .as_deref()
            .and_then(|sel| peers.iter().find(|item| item.peer_id_hex == sel))
        {
            draw_selected_peer_inspector(ui, p, peer);
        }
    });
}

fn draw_selected_peer_inspector(ui: &mut Ui<'_>, p: Palette, peer: &PeerTelemetryEntry) {
    let role_col = role_color(&peer.role_label);
    let dir_txt = if peer.inbound { "Inbound" } else { "Outbound" };
    let rtt_txt = peer
        .rtt_ms
        .map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms"));
    let traffic_txt = format!(
        "TX {} ({} pkts) · RX {} ({} pkts)",
        format_bytes(peer.tx_bytes),
        peer.tx_packets,
        format_bytes(peer.rx_bytes),
        peer.rx_packets
    );

    ui.col(
        Style::col()
            .with_width(SizeSpec::Fill)
            .with_bg(p.surface_raised)
            .with_border(p.border_strong, 1.0)
            .with_radius(10.0)
            .with_padding(Edges::all(12.0))
            .with_gap(8.0)
            .with_align(Align::Stretch),
        |ui| {
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(8.0)
                    .with_align(Align::Center),
                |ui| {
                    ui.heading("Selected Peer Inspector", 13.5, p.text);
                    ui.badge(&peer.role_label, role_col, p.pill_bg(role_col));
                    ui.badge(dir_txt, p.text_muted, p.surface_sunken);
                    if peer.verified {
                        ui.badge("✓ Verified XQ02", p.success, p.pill_bg(p.success));
                    }
                    ui.spacer(1.0);
                    ui.mono_label(&rtt_txt, 12.5, role_col);
                },
            );
            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_gap(18.0)
                    .with_align(Align::Center),
                |ui| {
                    let pid = abbreviate_middle(&peer.peer_id_hex, 10, 8);
                    ui.mono_label(&format!("ID {pid}"), 11.5, p.text_muted);
                    ui.mono_label(&peer.addr, 11.5, p.text);
                    ui.mono_label(&peer.build_label, 11.5, p.text_muted);
                    ui.mono_label(&format!("Up {}", format_uptime(peer.uptime_secs)), 11.5, p.text_dim);
                    ui.spacer(1.0);
                    ui.styled_label(&traffic_txt, FontFamily::Mono, 11.0, p.text_muted, true);
                },
            );
        },
    );
}

fn draw_flow_strip(ui: &mut Ui<'_>, p: Palette, snap: &DesktopSnapshot) {
    let tel = snap.local_telemetry.as_ref();
    let tx_rate = tel.map_or(0, |t| t.flow.tx_bytes_per_sec);
    let rx_rate = tel.map_or(0, |t| t.flow.rx_bytes_per_sec);

    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(16.0)
            .with_align(Align::Start),
        |ui| {
            // Left: Dual anti-aliased TX/RX Sparklines
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.2))
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.row(
                            Style::row()
                                .with_width(SizeSpec::Fill)
                                .with_gap(10.0)
                                .with_align(Align::Center),
                            |ui| {
                                ui.heading("Live Throughput", 14.5, p.text);
                                ui.spacer(1.0);
                                let tx_lbl = format!("TX {}", format_rate_bps(tx_rate));
                                let rx_lbl = format!("RX {}", format_rate_bps(rx_rate));
                                ui.badge(&tx_lbl, ROLE_VALIDATOR, p.pill_bg(ROLE_VALIDATOR));
                                ui.badge(&rx_lbl, ROLE_RELAY, p.pill_bg(ROLE_RELAY));
                            },
                        );

                        let tx_vals: Vec<f32> = snap
                            .tx_bps_history
                            .iter()
                            .map(|&v| v as f32)
                            .collect();
                        let rx_vals: Vec<f32> = snap
                            .rx_bps_history
                            .iter()
                            .map(|&v| v as f32)
                            .collect();

                        let _ = ui.canvas(
                            "mesh_sparklines_canvas",
                            SizeSpec::Fill,
                            SizeSpec::Px(112.0),
                            |rect, _ptr, dl| {
                                dl.rounded_rect(
                                    rect.x,
                                    rect.y,
                                    rect.w,
                                    rect.h,
                                    9.0,
                                    Some(p.canvas_bg),
                                    Some((p.canvas_border, 1.0)),
                                );
                                let half_w = (rect.w - 28.0) * 0.5;
                                let left_r = RectF::new(rect.x + 10.0, rect.y + 24.0, half_w.max(20.0), rect.h - 32.0);
                                let right_r = RectF::new(
                                    rect.x + 18.0 + half_w,
                                    rect.y + 24.0,
                                    half_w.max(20.0),
                                    rect.h - 32.0,
                                );

                                dl.text(
                                    left_r.x,
                                    rect.y + 7.0,
                                    FontFamily::Mono,
                                    10.5,
                                    ROLE_VALIDATOR,
                                    "TX B/s (48s)",
                                    false,
                                );
                                dl.text(
                                    right_r.x,
                                    rect.y + 7.0,
                                    FontFamily::Mono,
                                    10.5,
                                    ROLE_RELAY,
                                    "RX B/s (48s)",
                                    false,
                                );

                                if tx_vals.len() >= 2 {
                                    dl.sparkline(
                                        left_r,
                                        tx_vals,
                                        ROLE_VALIDATOR,
                                        Some(ROLE_VALIDATOR.with_alpha(58)),
                                    );
                                }
                                if rx_vals.len() >= 2 {
                                    dl.sparkline(
                                        right_r,
                                        rx_vals,
                                        ROLE_RELAY,
                                        Some(ROLE_RELAY.with_alpha(58)),
                                    );
                                }
                            },
                        );
                    });
                },
            );

            // Right: TX/RX Category Flow Bars (Gossip, Consensus, Sync)
            ui.col(
                Style::col()
                    .with_width(SizeSpec::FillWeight(1.0))
                    .with_align(Align::Stretch),
                |ui| {
                    ui.card(card_style(p), |ui| {
                        ui.heading("Protocol Traffic Mix", 14.5, p.text);
                        let (gossip, consensus, sync) = match tel {
                            Some(t) => (
                                t.flow.gossip_tx_packets + t.flow.gossip_rx_packets,
                                t.flow.consensus_tx_packets + t.flow.consensus_rx_packets,
                                t.flow.sync_tx_packets + t.flow.sync_rx_packets,
                            ),
                            None => (0, 0, 0),
                        };
                        let total = (gossip + consensus + sync).max(1) as f32;

                        flow_category_bar(ui, p, "Gossip Mesh", gossip, gossip as f32 / total, ROLE_VALIDATOR);
                        flow_category_bar(ui, p, "BFT Consensus", consensus, consensus as f32 / total, ROLE_RELAY);
                        flow_category_bar(ui, p, "State Sync", sync, sync as f32 / total, ROLE_BOOTSTRAP);
                    });
                },
            );
        },
    );
}

fn flow_category_bar(
    ui: &mut Ui<'_>,
    p: Palette,
    label: &str,
    packets: u64,
    fraction: f32,
    color: Color,
) {
    ui.col(Style::col().with_width(SizeSpec::Fill).with_gap(4.0), |ui| {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_align(Align::Center),
            |ui| {
                ui.styled_label(label, FontFamily::UiMedium, 12.0, p.text_muted, false);
                ui.spacer(1.0);
                let pct = (fraction * 100.0).round() as u32;
                let rhs = format!("{packets} pkts ({pct}%)");
                ui.mono_label(&rhs, 11.5, p.text);
            },
        );
        ui.progress_bar(fraction, 6.0, p.surface_sunken, color);
    });
}

fn draw_telemetry_grid(ui: &mut Ui<'_>, p: Palette, snap: &DesktopSnapshot) {
    let tel = snap.local_telemetry.as_ref();
    let rpc = snap.rpc_summary.as_ref();
    let fm = snap.fee_market.as_ref();

    // Row 1: 3-Lane Fee Market | Work-Credit Rate | State Commitment
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(12.0)
            .with_align(Align::Stretch),
        |ui| {
            let fee_val = fm.map_or_else(|| "—".to_owned(), |f| f.fast_pay_min_xcr.clone());
            let fee_sub = fm.map_or_else(
                || "Awaiting local RPC".to_owned(),
                |f| format!("Contract {} · Pool {}", f.contract_min_xcr, f.pool_min_xcr),
            );
            metric_card(ui, p, "3-LANE FEE MARKET", &fee_val, &fee_sub, p.primary, true);

            let wcr_val = rpc
                .and_then(|r| r.work_credit_rate.clone())
                .unwrap_or_else(|| "—".to_owned());
            let wcr_sub = rpc.map_or_else(
                || "PoNC emission equilibrium".to_owned(),
                |r| format!("{} active miners · {}", r.active_miners, r.via_label),
            );
            metric_card(ui, p, "WORK-CREDIT RATE", &wcr_val, &wcr_sub, p.success, true);

            let sc_val = rpc
                .and_then(|r| r.state_commitment_epoch)
                .map_or_else(|| "—".to_owned(), |ep| format!("Epoch {ep}"));
            let sc_sub = rpc.map_or_else(
                || "Verified root commitment".to_owned(),
                |r| format!("{} finalized TXs", r.finalized_tx_count),
            );
            metric_card(ui, p, "STATE COMMITMENT", &sc_val, &sc_sub, p.text, true);
        },
    );

    // Row 2: NAT & Edge Relay | Dandelion++ Stem Hops | DHT Est. Nodes
    ui.row(
        Style::row()
            .with_width(SizeSpec::Fill)
            .with_gap(12.0)
            .with_align(Align::Stretch),
        |ui| {
            let nat_val = tel.map_or_else(|| "Offline".to_owned(), |t| t.nat.kind_label.clone());
            let nat_sub = tel.map_or_else(
                || "No UDP socket open".to_owned(),
                |t| {
                    format!(
                        "{} relays · {}",
                        t.relay_count,
                        t.nat
                            .observed_external_addr
                            .as_deref()
                            .unwrap_or("local only")
                    )
                },
            );
            metric_card(ui, p, "NAT & EDGE RELAY", &nat_val, &nat_sub, p.text, false);

            let stem_val = tel.map_or_else(
                || "0 hops".to_owned(),
                |t| format!("{} stem hop", t.dandelion_stem_hops),
            );
            let stem_sub = tel.map_or_else(
                || "TX privacy stem routing".to_owned(),
                |t| {
                    format!(
                        "Queue {} · Dropped {}",
                        t.receive_queue_depth, t.receive_queue_dropped
                    )
                },
            );
            metric_card(ui, p, "DANDELION++ STEM HOPS", &stem_val, &stem_sub, p.success, true);

            let dht_val = tel.map_or_else(
                || "—".to_owned(),
                |t| format!("~{} nodes", t.dht_estimated_nodes),
            );
            let dht_sub = tel.map_or_else(
                || "Estimated reachable mesh".to_owned(),
                |t| {
                    format!(
                        "In {} / Out {} · Med {}ms",
                        t.inbound_count,
                        t.outbound_count,
                        t.median_rtt_ms.unwrap_or(0)
                    )
                },
            );
            metric_card(ui, p, "DHT EST. NODES", &dht_val, &dht_sub, p.primary, true);
        },
    );
}

fn draw_peer_table(
    ui: &mut Ui<'_>,
    p: Palette,
    snap: &DesktopSnapshot,
    state: &mut UiLocalState,
) {
    let peers: &[PeerTelemetryEntry] = snap
        .local_telemetry
        .as_ref()
        .map_or(&[], |t| t.peers.as_slice());

    ui.card(card_style(p), |ui| {
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_align(Align::Center),
            |ui| {
                ui.heading("Connected Peers", 15.0, p.text);
                ui.spacer(1.0);
                let count = format!("{} connected", peers.len());
                ui.badge(&count, p.primary, p.pill_bg(p.primary));
            },
        );

        // Table header
        ui.row(
            Style::row()
                .with_width(SizeSpec::Fill)
                .with_padding(Edges::xy(10.0, 4.0))
                .with_gap(10.0)
                .with_align(Align::Center),
            |ui| {
                table_hdr(ui, p, "Peer ID", SizeSpec::FillWeight(1.2));
                table_hdr(ui, p, "Role", SizeSpec::Px(96.0));
                table_hdr(ui, p, "Direction", SizeSpec::Px(82.0));
                table_hdr(ui, p, "Build", SizeSpec::Px(90.0));
                table_hdr(ui, p, "RTT", SizeSpec::Px(64.0));
                table_hdr(ui, p, "TX / RX", SizeSpec::FillWeight(1.1));
                table_hdr(ui, p, "Uptime", SizeSpec::Px(74.0));
            },
        );
        ui.divider(p.border);

        if peers.is_empty() {
            ui.wrapped_label(
                "No live peer connections yet. Start your local node to join the Credits mesh.",
                FontFamily::UiRegular,
                12.5,
                p.text_muted,
            );
            return;
        }

        for (idx, peer) in peers.iter().enumerate() {
            let selected = state.selected_peer_hex.as_deref() == Some(peer.peer_id_hex.as_str());
            let role_col = role_color(&peer.role_label);
            let row_bg = if selected {
                p.surface_raised
            } else {
                p.surface
            };
            let row_border = if selected { p.primary } else { p.border };

            ui.row(
                Style::row()
                    .with_width(SizeSpec::Fill)
                    .with_bg(row_bg)
                    .with_border(row_border, 1.0)
                    .with_radius(8.0)
                    .with_padding(Edges::xy(10.0, 7.0))
                    .with_gap(10.0)
                    .with_align(Align::Center),
                |ui| {
                    let short_id = abbreviate_middle(&peer.peer_id_hex, 8, 6);
                    let sel_id = format!("peer_table_row_{idx}");
                    if ui
                        .button(
                            &sel_id,
                            &short_id,
                            Color::TRANSPARENT,
                            p.nav_hover_bg(),
                            if selected { p.primary } else { p.text },
                            Style::row()
                                .with_width(SizeSpec::FillWeight(1.2))
                                .with_padding(Edges::xy(4.0, 2.0))
                                .with_min_size(0.0, 24.0),
                        )
                        .clicked
                    {
                        state.selected_peer_hex = Some(peer.peer_id_hex.clone());
                    }

                    ui.row(Style::row().with_width(SizeSpec::Px(96.0)), |ui| {
                        ui.badge(&peer.role_label, role_col, p.pill_bg(role_col));
                    });

                    let dir = if peer.inbound { "Inbound" } else { "Outbound" };
                    ui.row(Style::row().with_width(SizeSpec::Px(82.0)), |ui| {
                        ui.styled_label(dir, FontFamily::UiRegular, 12.0, p.text_muted, true);
                    });

                    ui.row(Style::row().with_width(SizeSpec::Px(90.0)), |ui| {
                        ui.styled_label(&peer.build_label, FontFamily::Mono, 11.5, p.text_muted, true);
                    });

                    let rtt = peer
                        .rtt_ms
                        .map_or_else(|| "—".to_owned(), |ms| format!("{ms}ms"));
                    ui.row(Style::row().with_width(SizeSpec::Px(64.0)), |ui| {
                        ui.mono_label(&rtt, 12.0, role_col);
                    });

                    let txrx = format!(
                        "{} / {}",
                        format_bytes(peer.tx_bytes),
                        format_bytes(peer.rx_bytes)
                    );
                    ui.row(Style::row().with_width(SizeSpec::FillWeight(1.1)), |ui| {
                        ui.styled_label(&txrx, FontFamily::Mono, 11.5, p.text, true);
                    });

                    let up = format_uptime(peer.uptime_secs);
                    ui.row(Style::row().with_width(SizeSpec::Px(74.0)), |ui| {
                        ui.mono_label(&up, 11.5, p.text_dim);
                    });
                },
            );
        }

        // Concise summary line
        if let Some(ref t) = snap.local_telemetry {
            kv_row(
                ui,
                p,
                "Total Session Traffic",
                &format!(
                    "TX {} · RX {}",
                    format_bytes(t.flow.tx_bytes_total),
                    format_bytes(t.flow.rx_bytes_total)
                ),
                true,
            );
        }
    });
}

fn legend_dot(ui: &mut Ui<'_>, p: Palette, col: Color, label: &str) {
    ui.row(
        Style::row().with_gap(4.0).with_align(Align::Center),
        |ui| {
            ui.styled_label("●", FontFamily::UiMedium, 10.0, col, false);
            ui.styled_label(label, FontFamily::UiRegular, 11.5, p.text_muted, false);
        },
    );
}

fn table_hdr(ui: &mut Ui<'_>, p: Palette, title: &str, width: SizeSpec) {
    ui.row(Style::row().with_width(width), |ui| {
        ui.styled_label(title, FontFamily::UiMedium, 11.5, p.text_dim, true);
    });
}

fn role_color(role: &str) -> Color {
    match role.to_ascii_lowercase().as_str() {
        "validator" => ROLE_VALIDATOR,
        "relay" => ROLE_RELAY,
        "bootstrap" | "seed" => ROLE_BOOTSTRAP,
        _ => ROLE_PEER,
    }
}

fn short_role(role: &str) -> &'static str {
    match role.to_ascii_lowercase().as_str() {
        "validator" => "Val",
        "relay" => "Rly",
        "bootstrap" | "seed" => "Boot",
        _ => "Peer",
    }
}
