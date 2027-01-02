// SPDX-License-Identifier: AGPL-3.0-only
//! Miner & Node tab dashboard layout: node status hero banner, stat tiles, computer & network
//! cards, sanitized `node.log` tail card, and peer/epoch pulse sparkline.

use xcr_console_render::{
    BLUE, BORDER, Canvas, HERO_MUTED, HERO_TEAL, MUTED, PRIMARY, Rect, SUCCESS, SUCCESS_SOFT,
    SURFACE, SURFACE_SUNKEN, Span, TEXT, Tile, Tone, WHITE, draw_tile_row, group,
    sanitize_terminal_text as sanitize_display_text, sparkline, str_display_width,
    tile_inner_width,
};

use crate::chrome::{draw_actions_bar, draw_network_card, kv_spans, network_tiles};
use crate::model::{
    CutoverStatus, DashboardSnapshotView, NODE_ACTIONS, NodeStatusView, action_rows_needed,
};

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_node_body(
    canvas: &mut Canvas,
    network_name: &str,
    snap: &DashboardSnapshotView,
    cutover: &CutoverStatus,
    selected_action: usize,
    cx: usize,
    cw: usize,
) {
    let rows = canvas.rows;
    let status = &snap.node_status;
    let mut y = if rows >= 34 { 2 } else { 1 };

    let hero_h = if rows >= 26 { 4 } else { 3 };
    canvas.fill_gradient(Rect::new(cx, y, cw, hero_h), HERO_TEAL, BLUE);

    let state_tile = if status.running {
        Tile::new(
            "Status",
            "Running",
            &status.pid.map_or_else(String::new, |p| format!("pid {p}")),
            Tone::Success,
        )
    } else {
        Tile::new("Status", "Stopped", "not running", Tone::Warning)
    };
    let clean_reward_line = sanitize_display_text(&status.reward_line);
    let own = clean_reward_line.contains("node's own wallet");
    let rewards_tile = Tile::new(
        "Rewards",
        if own { "Node wallet" } else { "Your wallet" },
        if own { "own wallet" } else { "set by you" },
        if own { Tone::Neutral } else { Tone::Success },
    );

    let hero_title = if status.running {
        match status.pid {
            Some(pid) => format!("● Running (pid {pid}) · Earning epoch rewards"),
            None => "● Running · Earning epoch rewards".to_owned(),
        }
    } else {
        "○ Stopped · Press [1] Start to run and earn".to_owned()
    };

    let hero_inner = cw.saturating_sub(6);
    let right_pair = (cw >= 72).then(|| {
        let epoch_txt = match snap.net {
            Some(n) => format!("Epoch {} ", group(n.epoch)),
            None => "Mesh offline ".to_owned(),
        };
        let rpc_txt = status
            .rpc
            .as_deref()
            .map(sanitize_display_text)
            .filter(|r| !r.is_empty())
            .map_or_else(|| "RPC inactive ".to_owned(), |r| format!("RPC {r} "));
        (epoch_txt, rpc_txt)
    });
    let right_reserve = right_pair.as_ref().map_or(0, |(epoch_txt, rpc_txt)| {
        str_display_width(epoch_txt).max(str_display_width(rpc_txt)) + 1
    });
    let left_max = hero_inner.saturating_sub(right_reserve);
    if hero_h >= 4 {
        canvas.put_str(cx + 3, y, left_max, "THIS COMPUTER", HERO_MUTED, false);
        canvas.put_str(cx + 3, y + 1, left_max, &hero_title, WHITE, true);
        canvas.put_str(
            cx + 3,
            y + 2,
            left_max,
            &clean_reward_line,
            HERO_MUTED,
            false,
        );
        if let Some((epoch_txt, rpc_txt)) = right_pair {
            canvas.put_spans_right(cx + cw - 2, y + 1, &[Span::bold(epoch_txt, WHITE)]);
            canvas.put_spans_right(cx + cw - 2, y + 2, &[Span::plain(rpc_txt, HERO_MUTED)]);
        }
    } else {
        canvas.put_str(cx + 2, y, left_max, &hero_title, WHITE, true);
        canvas.put_str(
            cx + 2,
            y + 1,
            left_max,
            &clean_reward_line,
            HERO_MUTED,
            false,
        );
        if let Some((epoch_txt, rpc_txt)) = right_pair {
            canvas.put_spans_right(cx + cw - 2, y, &[Span::bold(epoch_txt, WHITE)]);
            canvas.put_spans_right(cx + cw - 2, y + 1, &[Span::plain(rpc_txt, HERO_MUTED)]);
        }
    }
    y += hero_h + usize::from(rows >= 36);

    if let Some(notice) = snap.outdated_notice.as_deref()
        && y + 5 < rows
    {
        let clean = sanitize_display_text(notice);
        canvas.fill_surface(Rect::new(cx, y, cw, 1), Tone::Danger.pill_bg(), 0.94);
        canvas.put_spans(
            cx + 1,
            y,
            cw.saturating_sub(2),
            &[
                Span::chip(Tone::Danger, "Out of date [U]"),
                Span::plain(" ", TEXT),
                Span::bold(clean, WHITE),
            ],
        );
        y += 1;
    }

    if let Some((tone, chip_label, detail)) = cutover.banner_parts(cw < 72)
        && y + 5 < rows
    {
        canvas.fill_surface(Rect::new(cx, y, cw, 1), tone.pill_bg(), 0.94);
        canvas.put_spans(
            cx + 1,
            y,
            cw.saturating_sub(2),
            &[
                Span::chip(tone, chip_label),
                Span::plain(" ", TEXT),
                Span::bold(detail, WHITE),
            ],
        );
        y += 1;
    }

    let tile_cols = if cw >= 72 { 4 } else { 2 };
    let tile_inner = tile_inner_width(cw, tile_cols).max(6);
    let [epoch, peers, miners, supply, burned, payments] = network_tiles(snap.net, tile_inner);
    let tile_h = if rows >= 38 { 5 } else { 4 };
    if cw >= 72 && rows >= 30 {
        draw_tile_row(
            canvas,
            Rect::new(cx, y, cw, tile_h),
            &[state_tile, epoch, peers, miners],
        );
        y += tile_h;
        draw_tile_row(
            canvas,
            Rect::new(cx, y, cw, tile_h),
            &[supply, burned, payments, rewards_tile],
        );
        y += tile_h;
    } else if cw >= 72 {
        draw_tile_row(
            canvas,
            Rect::new(cx, y, cw, 4),
            &[peers, miners, supply, rewards_tile],
        );
        y += 4;
    } else {
        draw_tile_row(canvas, Rect::new(cx, y, cw, 4), &[state_tile, epoch]);
        y += 4;
    }
    if rows >= 38 {
        y += 1;
    }

    let actions_h = action_rows_needed(cw.saturating_sub(2), NODE_ACTIONS.len());
    let bottom_gap = usize::from(rows >= 38);
    let body_end = rows.saturating_sub(1 + actions_h + bottom_gap);

    let spark_h = if rows >= 28 && body_end.saturating_sub(y) >= 8 {
        4
    } else if rows >= 28 && body_end.saturating_sub(y) >= 6 {
        3
    } else {
        0
    };
    let cards_end = body_end.saturating_sub(spark_h);
    let avail_h = cards_end.saturating_sub(y);

    let log_h = if avail_h >= 10 {
        (avail_h - 6).min(8)
    } else {
        0
    };
    let main_h = avail_h.saturating_sub(log_h);

    if cw >= 92 && main_h >= 4 {
        let left_w = (cw - 2) * 58 / 100;
        let right_w = cw - 2 - left_w;
        draw_computer_card(canvas, Rect::new(cx, y, left_w, main_h), status, snap);
        draw_network_card(
            canvas,
            Rect::new(cx + left_w + 2, y, right_w, main_h),
            network_name,
            snap.net,
            snap.via,
            status.running,
        );
        y += main_h;
    } else if main_h >= 6 {
        let top_h = (main_h / 2).max(3);
        let bot_h = avail_h
            .saturating_sub(top_h)
            .min(main_h.saturating_sub(top_h));
        draw_computer_card(canvas, Rect::new(cx, y, cw, top_h), status, snap);
        y += top_h;
        if bot_h >= 3 {
            draw_network_card(
                canvas,
                Rect::new(cx, y, cw, bot_h),
                network_name,
                snap.net,
                snap.via,
                status.running,
            );
            y += bot_h;
        }
    } else if main_h >= 3 {
        draw_computer_card(canvas, Rect::new(cx, y, cw, main_h), status, snap);
        y += main_h;
    }

    if log_h >= 4 {
        let lrect = Rect::new(cx, y, cw, log_h);
        canvas.draw_card(lrect, "Recent node log", None, BORDER, SURFACE_SUNKEN, 0.94);
        let inner = cw.saturating_sub(4);
        let max_log_rows = log_h.saturating_sub(2);
        let tail_start = snap.log_lines.len().saturating_sub(max_log_rows);
        let slice = &snap.log_lines[tail_start..];
        if slice.is_empty() {
            canvas.put_str(
                cx + 2,
                y + 1,
                inner,
                "No log output yet — press [1] Start to record local consensus activity.",
                MUTED,
                false,
            );
        } else {
            for (i, line) in slice.iter().enumerate() {
                let clean_line = sanitize_display_text(line);
                canvas.put_str(cx + 2, y + 1 + i, inner, &clean_line, MUTED, false);
            }
        }
        y += log_h;
    }

    if spark_h >= 3 {
        draw_node_sparkline(canvas, Rect::new(cx, y, cw, spark_h), snap);
    }

    let ay = rows.saturating_sub(1 + actions_h);
    draw_actions_bar(
        canvas,
        Rect::new(cx, ay, cw, actions_h),
        NODE_ACTIONS,
        selected_action,
    );
}

fn draw_node_sparkline(canvas: &mut Canvas, rect: Rect, snap: &DashboardSnapshotView) {
    let samples = snap.readings.max(1);
    let badge = Span::pill(
        format!(" {samples} sample{} ", if samples == 1 { "" } else { "s" }),
        SUCCESS,
        SUCCESS_SOFT,
        false,
    );
    canvas.draw_card(
        rect,
        "Connected peers & epoch pulse",
        Some(&badge),
        BORDER,
        SURFACE,
        0.88,
    );
    let inner = rect.w.saturating_sub(4);
    if inner == 0 {
        return;
    }
    let fallback = [0.0];
    let series = if snap.peer_history.is_empty() {
        &fallback[..]
    } else {
        &snap.peer_history[..]
    };
    let bars = sparkline(series, inner);
    canvas.put_str(rect.x + 2, rect.y + 1, inner, &bars, SUCCESS, true);
    if rect.h >= 4 {
        let caption = match snap.net {
            Some(n) => format!(
                "Connected peers: {} · Epoch {} · {} finalised payments",
                group(n.peers),
                group(n.epoch),
                group(n.payments),
            ),
            None => "Mesh unreachable — press [1] Start to launch your local node.".to_owned(),
        };
        canvas.put_str(rect.x + 2, rect.y + 2, inner, &caption, MUTED, false);
    }
}

fn draw_computer_card(
    canvas: &mut Canvas,
    rect: Rect,
    status: &NodeStatusView,
    snap: &DashboardSnapshotView,
) {
    let badge = if status.running {
        Span::chip(Tone::Success, "Earning")
    } else {
        Span::chip(Tone::Warning, "Stopped")
    };
    canvas.draw_card(rect, "This computer", Some(&badge), BORDER, SURFACE, 0.88);
    let inner_w = rect.w.saturating_sub(4);
    let max_rows = rect.h.saturating_sub(2);
    if inner_w == 0 || max_rows == 0 {
        return;
    }

    let mut cy = rect.y + 1;
    let y_limit = rect.y + 1 + max_rows;
    let headline = if status.running {
        match snap.net {
            Some(n) if n.peers > 0 => (
                Tone::Success,
                "Earning epoch rewards · synced with live peer mesh",
            ),
            _ => (
                Tone::Primary,
                "Running · bootstrapping peers & waiting for initial sync",
            ),
        }
    } else {
        (Tone::Warning, "Stopped · press [1] Start to earn")
    };
    canvas.put_spans(
        rect.x + 2,
        cy,
        inner_w,
        &[
            Span::bold(format!("{} ", headline.0.dot()), headline.0.fg()),
            Span::plain(headline.1, TEXT),
        ],
    );
    cy += 1;

    if cy < y_limit {
        let clean_reward = sanitize_display_text(&status.reward_line);
        canvas.put_spans(
            rect.x + 2,
            cy,
            inner_w,
            &kv_spans("Rewards", &clean_reward, TEXT),
        );
        cy += 1;
    }
    if cy < y_limit {
        let clean_rpc = status
            .rpc
            .as_deref()
            .map(sanitize_display_text)
            .filter(|r| !r.is_empty());
        let (rpc_str, rpc_fg) = match clean_rpc {
            Some(r) => (r, PRIMARY),
            None => ("inactive".to_owned(), MUTED),
        };
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let summary = format!("{rpc_str} · {threads} CPU threads");
        canvas.put_spans(rect.x + 2, cy, inner_w, &kv_spans("Node", &summary, rpc_fg));
        cy += 1;
    }
    if cy < y_limit {
        let last_err = snap.log_lines.iter().rev().find(|l| {
            let up = l.to_ascii_uppercase();
            up.contains("ERROR") || up.contains("WARN") || up.contains("FAILED")
        });
        if let Some(err_line) = last_err
            && (!status.running || snap.net.is_none())
        {
            let clean_err = sanitize_display_text(err_line);
            canvas.put_spans(
                rect.x + 2,
                cy,
                inner_w,
                &kv_spans("Last issue", &clean_err, Tone::Warning.fg()),
            );
        } else {
            canvas.put_str(
                rect.x + 2,
                cy,
                inner_w,
                "Closing this console leaves the background node running · [l] filterable logs.",
                MUTED,
                false,
            );
        }
    }
}
