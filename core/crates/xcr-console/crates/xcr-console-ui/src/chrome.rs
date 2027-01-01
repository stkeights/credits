// SPDX-License-Identifier: Apache-2.0
//! Shared dashboard chrome: segmented top navigation bar, bottom `LIVE` bar, action bar,
//! and shared `Network` card / stat tiles.

use xcr_console_render::{
    BLUE, BORDER, Canvas, MUTED, PRIMARY, PRIMARY_SOFT, Rect, Rgb, SURFACE, SURFACE_RAISED,
    SURFACE_SUNKEN, Span, TEAL, TEXT, Tile, Tone, WHITE, amount_compact, group,
    sanitize_terminal_text as sanitize_display_text, str_display_width, whole_credits_compact,
    wrap_words,
};

use crate::model::{
    AppTab, ConnectionVia, NetworkMetricsView, START_NODE_HINT, action_cols_per_row,
};

pub(crate) fn count(v: Option<u64>) -> String {
    v.map_or_else(|| "—".to_owned(), group)
}

pub(crate) fn kv_spans(label: &str, value: &str, val_fg: Rgb) -> [Span; 2] {
    let mut padded = sanitize_display_text(label);
    let clean_val = sanitize_display_text(value);
    let width = str_display_width(&padded);
    if width < 11 {
        for _ in width..11 {
            padded.push(' ');
        }
    } else if !padded.is_empty() {
        padded.push(' ');
    }
    [Span::plain(padded, MUTED), Span::plain(clean_val, val_fg)]
}

/// Draws the website-inspired top header bar (`0..cols`, row `0`) with the segmented tab switcher.
pub(crate) fn draw_top_bar(
    canvas: &mut Canvas,
    tab: AppTab,
    network_name: &str,
    via: Option<ConnectionVia>,
    cx: usize,
    cw: usize,
) {
    canvas.fill_surface(Rect::new(0, 0, canvas.cols, 1), SURFACE_RAISED, 0.92);

    let conn = match via {
        Some(ConnectionVia::Local) => Span::chip(Tone::Success, "Local node"),
        Some(ConnectionVia::Seed) => Span::chip(Tone::Success, "Public seed"),
        None => Span::chip(Tone::Warning, "Offline"),
    };
    let clean_net = sanitize_display_text(network_name);
    let net_pill = Span::pill(format!(" {clean_net} "), PRIMARY, PRIMARY_SOFT, true);
    let right = [conn, Span::plain(" ", MUTED), net_pill];
    let right_w: usize = right.iter().map(|s| str_display_width(&s.text)).sum();
    canvas.put_spans_right(cx + cw, 0, &right);

    let (wallet_seg, node_seg) = match tab {
        AppTab::Wallet => (
            Span::pill(" ● Wallet ", WHITE, PRIMARY_SOFT, true),
            Span::pill(" Miner & Node ", MUTED, SURFACE_SUNKEN, false),
        ),
        AppTab::Node => (
            Span::pill(" Wallet ", MUTED, SURFACE_SUNKEN, false),
            Span::pill(" ● Miner & Node ", WHITE, PRIMARY_SOFT, true),
        ),
    };

    let mut left = vec![
        Span::pill(" [∀] ", WHITE, TEAL, true),
        Span::bold(" CREDITS  ", WHITE),
        wallet_seg,
        node_seg,
    ];
    if cw >= 64 {
        left.push(Span::plain("  Tab ⇄", MUTED));
    }
    let left_budget = cw.saturating_sub(right_w + 1);
    canvas.put_spans(cx, 0, left_budget, &left);
}

/// Draws the anchored bottom live status bar (`0..cols`, row `rows - 1`).
pub(crate) fn draw_bottom_status_bar(
    canvas: &mut Canvas,
    readings: usize,
    network_name: &str,
    cx: usize,
    cw: usize,
) {
    let y = canvas.rows.saturating_sub(1);
    canvas.fill_surface(Rect::new(0, y, canvas.cols, 1), SURFACE_SUNKEN, 0.96);

    let clean_net = sanitize_display_text(network_name);
    let right_text = if cw >= 72 {
        format!(
            " {}×{} · {} samples · {} ",
            canvas.cols, canvas.rows, readings, clean_net
        )
    } else {
        format!(" {}×{} · {} ", canvas.cols, canvas.rows, clean_net)
    };
    let right_w = str_display_width(&right_text);
    canvas.put_spans_right(cx + cw, y, &[Span::plain(right_text, MUTED)]);

    let left = [
        Span::chip(Tone::Success, "LIVE"),
        Span::plain(
            " ∀ · [Tab] Wallet/Node · [?] Commands · [a] Bg · [b] Hide · [q] Quit",
            TEXT,
        ),
    ];
    canvas.put_spans(cx, y, cw.saturating_sub(right_w + 1), &left);
}

pub(crate) fn network_tiles(net: Option<NetworkMetricsView>, tile_inner_w: usize) -> [Tile; 6] {
    let offline = if net.is_none() { "offline" } else { "" };
    let budget = tile_inner_w.max(6);
    [
        Tile::new(
            "Epoch",
            count(net.map(|n| n.epoch)),
            if net.is_some() {
                "every minute"
            } else {
                offline
            },
            if net.is_some() {
                Tone::Primary
            } else {
                Tone::Neutral
            },
        ),
        Tile::new(
            "Peers",
            count(net.map(|n| n.peers)),
            if net.is_some() { "connected" } else { offline },
            if net.is_some() {
                Tone::Success
            } else {
                Tone::Neutral
            },
        ),
        Tile::new(
            "Earning",
            count(net.map(|n| n.miners)),
            if net.is_some() { "computers" } else { offline },
            if net.is_some() {
                Tone::Warning
            } else {
                Tone::Neutral
            },
        ),
        Tile::new(
            "Circulating",
            net.map_or_else(
                || "—".to_owned(),
                |n| whole_credits_compact(n.supply_bits, budget),
            ),
            "XCR",
            Tone::Neutral,
        ),
        Tile::new(
            "Burned",
            net.map_or_else(|| "—".to_owned(), |n| amount_compact(n.burned_bits, budget)),
            "XCR",
            Tone::Neutral,
        ),
        Tile::new(
            "Payments",
            count(net.map(|n| n.payments)),
            if net.is_some() { "finalised" } else { offline },
            Tone::Neutral,
        ),
    ]
}

/// Draws the sleek 1–2 line contextual footer highlighting `selected_action` without eating
/// precious vertical rows on `80×24` terminals.
pub(crate) fn draw_actions_bar(
    canvas: &mut Canvas,
    rect: Rect,
    items: &[(&str, &str)],
    selected_action: usize,
) {
    if rect.h == 0 || rect.w < 16 || items.is_empty() {
        return;
    }
    canvas.fill_surface(rect, SURFACE_RAISED, 0.94);
    let inner_w = rect.w.saturating_sub(2);
    if inner_w == 0 {
        return;
    }
    let cols_per_row = action_cols_per_row(inner_w, items.len());
    let cell_w = (inner_w / cols_per_row).max(1);
    let active_idx = selected_action.min(items.len() - 1);

    for (row_idx, chunk) in items.chunks(cols_per_row).take(rect.h).enumerate() {
        let y = rect.y + row_idx;
        let mut cur_x = rect.x + 1;
        let row_end = rect.x + rect.w.saturating_sub(1);
        for (col_idx, (key, label)) in chunk.iter().enumerate() {
            let idx = row_idx * cols_per_row + col_idx;
            let x = if rect.h == 1 {
                cur_x
            } else {
                rect.x + 1 + col_idx * cell_w
            };
            if x >= row_end {
                break;
            }
            let budget = if rect.h == 1 {
                row_end.saturating_sub(x)
            } else {
                cell_w.saturating_sub(1).min(row_end.saturating_sub(x))
            };
            let next_x = if idx == active_idx {
                let pill = Span::pill(format!(" [{key}] {label} "), WHITE, BLUE, true);
                canvas.put_spans(x, y, budget, &[pill])
            } else {
                let spans = [
                    Span::pill(format!("[{key}]"), PRIMARY, PRIMARY_SOFT, true),
                    Span::plain(format!(" {label}"), TEXT),
                ];
                canvas.put_spans(x, y, budget, &spans)
            };
            cur_x = next_x.saturating_add(1);
        }
    }
}

pub(crate) fn draw_network_card(
    canvas: &mut Canvas,
    rect: Rect,
    network_name: &str,
    net: Option<NetworkMetricsView>,
    via: Option<ConnectionVia>,
    node_running: bool,
) {
    let conn_chip = match via {
        Some(ConnectionVia::Local) => Span::chip(Tone::Success, "Via your node"),
        Some(ConnectionVia::Seed) => Span::chip(Tone::Success, "Via public seed"),
        None => Span::chip(Tone::Warning, "Unreachable"),
    };
    canvas.draw_card(rect, "Network", Some(&conn_chip), BORDER, SURFACE, 0.88);
    let inner_w = rect.w.saturating_sub(4);
    let max_rows = rect.h.saturating_sub(2);
    if inner_w == 0 || max_rows == 0 {
        return;
    }

    let mut cy = rect.y + 1;
    let y_limit = rect.y + 1 + max_rows;
    let status_line = match via {
        Some(ConnectionVia::Local) => (Tone::Success, "Connected through your local node"),
        Some(ConnectionVia::Seed) => (Tone::Success, "Connected through a public seed"),
        None => (Tone::Warning, "Can't reach the network"),
    };
    canvas.put_spans(
        rect.x + 2,
        cy,
        inner_w,
        &[
            Span::bold(format!("{} ", status_line.0.dot()), status_line.0.fg()),
            Span::plain(status_line.1, TEXT),
        ],
    );
    cy += 1;

    if cy < y_limit {
        let clean_net = sanitize_display_text(network_name);
        canvas.put_spans(
            rect.x + 2,
            cy,
            inner_w,
            &kv_spans("Network", &clean_net, PRIMARY),
        );
        cy += 1;
    }
    if cy < y_limit
        && let Some(n) = net
    {
        canvas.put_spans(
            rect.x + 2,
            cy,
            inner_w,
            &kv_spans("Finality", "~1s · 60s epochs", TEXT),
        );
        cy += 1;
        if cy < y_limit {
            let supply_budget = inner_w.saturating_sub(15).max(7);
            canvas.put_spans(
                rect.x + 2,
                cy,
                inner_w,
                &kv_spans(
                    "Supply",
                    &format!(
                        "{} XCR",
                        whole_credits_compact(n.supply_bits, supply_budget)
                    ),
                    TEXT,
                ),
            );
            cy += 1;
        }
    }
    if cy < y_limit && (via.is_none() || !node_running) {
        let note = if node_running {
            "Waiting for the local node to discover mesh peers."
        } else {
            START_NODE_HINT
        };
        for line in wrap_words(note, inner_w).iter().take(y_limit - cy) {
            canvas.put_str(rect.x + 2, cy, inner_w, line, MUTED, false);
            cy += 1;
        }
    }
}
