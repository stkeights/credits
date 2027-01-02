// SPDX-License-Identifier: AGPL-3.0-only
//! Wallet tab dashboard layout: balance hero gradient, stat tiles, Wallet & Network cards,
//! and live balance/pulse sparkline.

use xcr_console_render::{
    BLUE, BORDER, Canvas, HERO_MUTED, HERO_TEAL, MUTED, PRIMARY, PRIMARY_SOFT, Rect, SURFACE,
    SURFACE_SUNKEN, Span, TEAL, TEXT, Tile, Tone, WHITE, address_span_rows, amount, amount_compact,
    amount_xcr_compact, draw_tile_row, group,
    sanitize_terminal_multiline as sanitize_display_multiline,
    sanitize_terminal_text as sanitize_display_text, sparkline, str_display_width,
    tile_inner_width, wrap_words,
};

use crate::chrome::{draw_actions_bar, draw_network_card, network_tiles};
use crate::model::{
    DashboardSnapshotView, GuardianDisplayStatus, Identity, WalletSecurityStatus,
    action_rows_needed, actions_for_wallet,
};

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_wallet_body(
    canvas: &mut Canvas,
    network_name: &str,
    who: &Identity,
    snap: &DashboardSnapshotView,
    security: &WalletSecurityStatus,
    hide_balance: bool,
    selected_action: usize,
    cx: usize,
    cw: usize,
) {
    let rows = canvas.rows;
    let mut y = if rows >= 34 { 2 } else { 1 };

    let hero_h = if rows >= 26 { 4 } else { 3 };
    canvas.fill_gradient(Rect::new(cx, y, cw, hero_h), HERO_TEAL, BLUE);

    let tile_cols = if cw >= 72 { 4 } else { 2 };
    let tile_inner = tile_inner_width(cw, tile_cols).max(6);

    let hero_inner = cw.saturating_sub(6);
    let right_pair = (cw >= 72).then(|| {
        let epoch_txt = match snap.net {
            Some(n) => format!("Epoch {} ", group(n.epoch)),
            None => "Network offline ".to_owned(),
        };
        let peer_txt = match snap.net {
            Some(n) if cw >= 96 => format!(
                "{} peers · {} computers earning ",
                group(n.peers),
                group(n.miners)
            ),
            Some(n) => format!("{} peers · {} earning ", group(n.peers), group(n.miners)),
            None => "Switch to [Tab] Node to start ".to_owned(),
        };
        (epoch_txt, peer_txt)
    });
    let right_reserve = right_pair.as_ref().map_or(0, |(epoch_txt, peer_txt)| {
        str_display_width(epoch_txt).max(str_display_width(peer_txt)) + 1
    });
    let left_max = hero_inner.saturating_sub(right_reserve);

    let (hero_headline, hero_sub, bal_tile, earned_tile) = match (who, snap.account) {
        (Identity::Open { .. }, Some(_)) if hide_balance => {
            let sub = if security.guardian.needs_rotation_warning() {
                format!(
                    "Balance hidden ([b] show) · ⚠ {}",
                    security.guardian.compact_badge_label()
                )
            } else {
                "Balance hidden · press [b] or [*] to reveal".to_owned()
            };
            (
                "•••••• XCR".to_owned(),
                sub,
                Tile::new("Balance", "••••••", "hidden [b]", Tone::Primary),
                Tile::new("Earned", "••••••", "hidden [b]", Tone::Neutral),
            )
        }
        (Identity::Open { .. }, Some(acc)) => {
            let total_bits = acc.effective_total_bits();
            let earned = snap.earned_bits(total_bits);
            let sub = if acc.has_private_breakdown() {
                let mut breakdown = format!(
                    "Shielded {} XCR · Public {} XCR",
                    amount(acc.shielded_bits),
                    amount(acc.public_bits),
                );
                if acc.pending_stealth_bits > 0 {
                    breakdown.push_str(&format!(
                        " · +{} stealth pending",
                        amount(acc.pending_stealth_bits)
                    ));
                }
                if security.guardian.needs_rotation_warning() {
                    breakdown
                        .push_str(&format!(" · ⚠ {}", security.guardian.compact_badge_label()));
                } else if earned > 0 {
                    breakdown.push_str(&format!(" · +{} session", amount(earned)));
                }
                breakdown
            } else if security.guardian.needs_rotation_warning() {
                let warn = security.guardian.compact_badge_label();
                if acc.found {
                    format!("+{} XCR earned this session · ⚠ {warn}", amount(earned))
                } else {
                    format!("Ready to receive · ⚠ {warn}")
                }
            } else if hero_h < 4
                && matches!(
                    security.guardian,
                    GuardianDisplayStatus::StatelessSlhDsa256s { .. }
                )
            {
                if acc.found {
                    format!(
                        "+{} XCR earned this session · Stateless SLH-DSA-256s",
                        amount(earned)
                    )
                } else {
                    "Ready to receive · Stateless SLH-DSA-256s".to_owned()
                }
            } else if acc.found {
                format!(
                    "+{} XCR earned this session · Instant account ready",
                    amount(earned)
                )
            } else {
                "No account registered on-chain yet · ready to receive".to_owned()
            };
            let bal_sub = if acc.shielded_bits > 0 && acc.public_bits > 0 {
                "Shielded + Public"
            } else if acc.shielded_bits > 0 {
                "Shielded pool"
            } else if acc.pending_stealth_bits > 0 {
                "Stealth pending"
            } else if acc.found {
                "XCR · ready"
            } else {
                "no account yet"
            };
            (
                amount_xcr_compact(total_bits, left_max.max(12)),
                sub,
                Tile::new(
                    "Balance",
                    amount_compact(total_bits, tile_inner),
                    bal_sub,
                    Tone::Primary,
                ),
                Tile::new(
                    "Earned",
                    amount_compact(earned, tile_inner),
                    "this session",
                    if earned > 0 {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    },
                ),
            )
        }
        (Identity::Open { .. }, None) => (
            "— XCR".to_owned(),
            if security.guardian.needs_rotation_warning() {
                format!(
                    "Balance unavailable · ⚠ {}",
                    security.guardian.compact_badge_label()
                )
            } else {
                "Balance unavailable · start node on [Tab] Node or check connection".to_owned()
            },
            Tile::new("Balance", "—", "unavailable", Tone::Neutral),
            Tile::new("Earned", "—", "this session", Tone::Neutral),
        ),
        (Identity::Locked, _) => (
            "Wallet locked · press [u] or any action".to_owned(),
            "Sealed on disk · unlock with your passphrase or PIN".to_owned(),
            Tile::new("Balance", "locked", "press [u]", Tone::Warning),
            Tile::new("Earned", "—", "this session", Tone::Neutral),
        ),
        (Identity::Missing, _) => (
            "No wallet yet · press [3] or [4]".to_owned(),
            "Choose [3] New wallet or [4] Restore from 24 recovery words".to_owned(),
            Tile::new("Balance", "no wallet", "press [3]", Tone::Neutral),
            Tile::new("Earned", "—", "this session", Tone::Neutral),
        ),
    };

    if hero_h >= 4 {
        canvas.put_str(cx + 3, y, left_max, "TOTAL BALANCE", HERO_MUTED, false);
        canvas.put_str(cx + 3, y + 1, left_max, &hero_headline, WHITE, true);
        canvas.put_str(cx + 3, y + 2, left_max, &hero_sub, HERO_MUTED, false);
        if let Some((epoch_txt, peer_txt)) = right_pair {
            canvas.put_spans_right(cx + cw - 2, y + 1, &[Span::bold(epoch_txt, WHITE)]);
            canvas.put_spans_right(cx + cw - 2, y + 2, &[Span::plain(peer_txt, HERO_MUTED)]);
        }
    } else {
        canvas.put_str(cx + 2, y, left_max, &hero_headline, WHITE, true);
        canvas.put_str(cx + 2, y + 1, left_max, &hero_sub, HERO_MUTED, false);
        if let Some((epoch_txt, peer_txt)) = right_pair {
            canvas.put_spans_right(cx + cw - 2, y, &[Span::bold(epoch_txt, WHITE)]);
            canvas.put_spans_right(cx + cw - 2, y + 1, &[Span::plain(peer_txt, HERO_MUTED)]);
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

    let [epoch, peers, miners, supply, burned, payments] = network_tiles(snap.net, tile_inner);
    let tile_h = if rows >= 38 { 5 } else { 4 };
    if cw >= 72 && rows >= 30 {
        draw_tile_row(
            canvas,
            Rect::new(cx, y, cw, tile_h),
            &[bal_tile, earned_tile, epoch, peers],
        );
        y += tile_h;
        draw_tile_row(
            canvas,
            Rect::new(cx, y, cw, tile_h),
            &[miners, supply, burned, payments],
        );
        y += tile_h;
    } else if cw >= 72 {
        draw_tile_row(
            canvas,
            Rect::new(cx, y, cw, 4),
            &[miners, supply, burned, payments],
        );
        y += 4;
    } else {
        draw_tile_row(canvas, Rect::new(cx, y, cw, 4), &[bal_tile, epoch]);
        y += 4;
    }
    if rows >= 38 {
        y += 1;
    }

    let wallet_actions = actions_for_wallet(who);
    let actions_h = action_rows_needed(cw.saturating_sub(2), wallet_actions.len());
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

    let node_running = snap.node_status.running;
    if cw >= 92 && avail_h >= 4 {
        let left_w = (cw - 2) * 58 / 100;
        let right_w = cw - 2 - left_w;
        draw_wallet_card(canvas, Rect::new(cx, y, left_w, avail_h), who, security);
        draw_network_card(
            canvas,
            Rect::new(cx + left_w + 2, y, right_w, avail_h),
            network_name,
            snap.net,
            snap.via,
            node_running,
        );
        y += avail_h;
    } else if avail_h >= 10 {
        let top_h = (avail_h * 62 / 100).max(7).min(avail_h.saturating_sub(3));
        let bot_h = avail_h.saturating_sub(top_h);
        draw_wallet_card(canvas, Rect::new(cx, y, cw, top_h), who, security);
        y += top_h;
        if bot_h >= 3 {
            draw_network_card(
                canvas,
                Rect::new(cx, y, cw, bot_h),
                network_name,
                snap.net,
                snap.via,
                node_running,
            );
            y += bot_h;
        }
    } else if avail_h >= 6 {
        let top_h = (avail_h / 2).max(4).min(avail_h.saturating_sub(2));
        let bot_h = avail_h.saturating_sub(top_h);
        draw_wallet_card(canvas, Rect::new(cx, y, cw, top_h), who, security);
        y += top_h;
        if bot_h >= 3 {
            draw_network_card(
                canvas,
                Rect::new(cx, y, cw, bot_h),
                network_name,
                snap.net,
                snap.via,
                node_running,
            );
            y += bot_h;
        }
    } else if avail_h >= 3 {
        draw_wallet_card(canvas, Rect::new(cx, y, cw, avail_h), who, security);
        y += avail_h;
    }

    if spark_h >= 3 {
        draw_wallet_sparkline(
            canvas,
            Rect::new(cx, y, cw, spark_h),
            who,
            snap,
            hide_balance,
        );
    }

    let ay = rows.saturating_sub(1 + actions_h);
    draw_actions_bar(
        canvas,
        Rect::new(cx, ay, cw, actions_h),
        wallet_actions,
        selected_action.min(wallet_actions.len().saturating_sub(1)),
    );
}

fn draw_wallet_sparkline(
    canvas: &mut Canvas,
    rect: Rect,
    who: &Identity,
    snap: &DashboardSnapshotView,
    hide_balance: bool,
) {
    let samples = snap.readings.max(1);
    let badge = Span::pill(
        format!(" {samples} sample{} ", if samples == 1 { "" } else { "s" }),
        PRIMARY,
        PRIMARY_SOFT,
        false,
    );
    canvas.draw_card(
        rect,
        "Balance & network pulse",
        Some(&badge),
        BORDER,
        SURFACE,
        0.88,
    );
    let inner = rect.w.saturating_sub(4);
    if inner == 0 {
        return;
    }

    if matches!(who, Identity::Open { .. }) && hide_balance {
        canvas.put_str(
            rect.x + 2,
            rect.y + 1,
            inner,
            "••••••••••••••••••••••••  (balance curve hidden)",
            MUTED,
            false,
        );
        if rect.h >= 4 {
            let net_suffix = match snap.net {
                Some(n) => format!("{} peers · epoch {}", group(n.peers), group(n.epoch)),
                None => "offline".to_owned(),
            };
            canvas.put_str(
                rect.x + 2,
                rect.y + 2,
                inner,
                &format!("Press [b] or [*] to reveal amounts · {net_suffix}"),
                MUTED,
                false,
            );
        }
    } else if matches!(who, Identity::Open { .. }) && !snap.balance_history.is_empty() {
        let bars = sparkline(&snap.balance_history, inner);
        canvas.put_str(rect.x + 2, rect.y + 1, inner, &bars, PRIMARY, true);
        if rect.h >= 4
            && let (Some(&first), Some(&last)) =
                (snap.balance_history.first(), snap.balance_history.last())
        {
            let latest_txt = match snap.account {
                Some(acc) => amount(acc.effective_total_bits()),
                None if last.is_finite() => format!("{last:.2}"),
                None => "—".to_owned(),
            };
            let window_txt = if first.is_finite() && last.is_finite() {
                let raw_delta = last - first;
                let delta = if raw_delta == 0.0 { 0.0 } else { raw_delta };
                let sign = if delta >= 0.0 { "+" } else { "" };
                format!("({sign}{delta:.2} XCR window)")
            } else {
                "(— XCR window)".to_owned()
            };
            let net_suffix = match snap.net {
                Some(n) => format!(" · {} peers · epoch {}", group(n.peers), group(n.epoch)),
                None => " · offline".to_owned(),
            };
            canvas.put_str(
                rect.x + 2,
                rect.y + 2,
                inner,
                &format!("Latest {latest_txt} XCR  {window_txt}{net_suffix}"),
                MUTED,
                false,
            );
        }
    } else {
        let fallback = [0.0];
        let series = if snap.peer_history.is_empty() {
            &fallback[..]
        } else {
            &snap.peer_history[..]
        };
        let bars = sparkline(series, inner);
        canvas.put_str(rect.x + 2, rect.y + 1, inner, &bars, TEAL, true);
        if rect.h >= 4 {
            let caption = match snap.net {
                Some(n) => format!(
                    "Network pulse: {} peers · {} earning · epoch {} (unlock wallet for balance curve)",
                    group(n.peers),
                    group(n.miners),
                    group(n.epoch),
                ),
                None => "Waiting for live mesh telemetry — press [Tab] to start your local node."
                    .to_owned(),
            };
            canvas.put_str(rect.x + 2, rect.y + 2, inner, &caption, MUTED, false);
        }
    }
}

fn draw_wallet_card(
    canvas: &mut Canvas,
    rect: Rect,
    who: &Identity,
    security: &WalletSecurityStatus,
) {
    let badge = match who {
        Identity::Open { .. } => {
            if security.signature_scheme.is_post_lattice() {
                let label = if rect.w >= 46 {
                    security.signature_scheme.badge_label()
                } else {
                    security.signature_scheme.compact_badge_label()
                };
                Span::chip(Tone::Success, label)
            } else if rect.w >= 46 {
                Span::chip(Tone::Success, "Unlocked · Hybrid ML-DSA-65")
            } else {
                Span::chip(Tone::Success, "Unlocked")
            }
        }
        Identity::Locked => Span::chip(Tone::Warning, "Locked"),
        Identity::Missing => Span::chip(Tone::Neutral, "No wallet"),
    };
    canvas.draw_card(rect, "Wallet", Some(&badge), BORDER, SURFACE, 0.88);
    let inner_w = rect.w.saturating_sub(4);
    let max_rows = rect.h.saturating_sub(2);
    if inner_w == 0 || max_rows == 0 {
        return;
    }

    let mut row_y = rect.y + 1;
    let y_limit = rect.y + 1 + max_rows;
    match who {
        Identity::Open { text } => {
            let clean_text = sanitize_display_multiline(text);
            let (header_opt, addr_text) = match clean_text.split_once('\n') {
                Some((hdr, rest)) => {
                    let clean_hdr = sanitize_display_text(hdr);
                    if !clean_hdr.is_empty() {
                        (Some(clean_hdr), sanitize_display_text(rest))
                    } else {
                        (None, sanitize_display_text(&clean_text))
                    }
                }
                None => (None, sanitize_display_text(&clean_text)),
            };
            if let Some(hdr) = header_opt
                && row_y < y_limit
            {
                canvas.put_spans(
                    rect.x + 2,
                    row_y,
                    inner_w,
                    &[Span::chip(Tone::Primary, &hdr)],
                );
                row_y += 1;
            } else if max_rows >= 5 {
                canvas.put_str(
                    rect.x + 2,
                    row_y,
                    inner_w,
                    "Payable address (first & last groups highlighted):",
                    MUTED,
                    false,
                );
                row_y += 1;
            }

            // Post-Lattice PQ scheme, escape-only lockout, and Guardian status strip (`S5-E5`, `S5-C4`).
            let has_guardian = !matches!(security.guardian, GuardianDisplayStatus::None);
            let show_security_row = y_limit.saturating_sub(row_y) >= 2
                && (has_guardian
                    || security.key_rotated
                    || security.escape_signed_only
                    || security.signature_scheme.is_post_lattice()
                    || y_limit.saturating_sub(row_y) >= 3);
            if show_security_row {
                let mut spans = Vec::new();
                if has_guardian {
                    let g_full = security.guardian.badge_label();
                    let g_text = if str_display_width(&g_full) + 6 <= inner_w {
                        g_full
                    } else {
                        security.guardian.compact_badge_label()
                    };
                    spans.push(Span::chip(security.guardian.tone(), &g_text));
                } else {
                    let s_label = if inner_w >= 34 {
                        security.signature_scheme.badge_label()
                    } else {
                        security.signature_scheme.compact_badge_label()
                    };
                    spans.push(Span::chip(security.signature_scheme.tone(), s_label));
                }
                if security.escape_signed_only {
                    spans.push(Span::plain(" ", MUTED));
                    spans.push(Span::chip(Tone::Warning, "Escape-only"));
                } else if security.key_rotated {
                    spans.push(Span::plain(" ", MUTED));
                    spans.push(Span::chip(Tone::Success, "Rotated"));
                }
                canvas.put_spans(rect.x + 2, row_y, inner_w, &spans);
                row_y += 1;
            }

            if let Some(ref rot_addr) = security.rotated_account_address {
                let clean_rot = sanitize_display_text(rot_addr);
                if !clean_rot.is_empty() && y_limit.saturating_sub(row_y) >= 2 {
                    canvas.put_spans(
                        rect.x + 2,
                        row_y,
                        inner_w,
                        &[
                            Span::plain("Account ", MUTED),
                            Span::bold(clean_rot, PRIMARY),
                        ],
                    );
                    row_y += 1;
                }
            }

            let addr_rows = address_span_rows(&addr_text, inner_w.saturating_sub(2));
            let reserve_footer = usize::from(y_limit.saturating_sub(row_y) >= 2);
            let box_rows = addr_rows
                .len()
                .min(y_limit.saturating_sub(row_y + reserve_footer).max(1))
                .min(y_limit.saturating_sub(row_y));
            if box_rows > 0 {
                canvas.fill_surface(
                    Rect::new(rect.x + 2, row_y, inner_w, box_rows),
                    SURFACE_SUNKEN,
                    0.96,
                );
                for spans in addr_rows.iter().take(box_rows) {
                    canvas.put_spans(rect.x + 3, row_y, inner_w.saturating_sub(2), spans);
                    row_y += 1;
                }
            }
            if row_y < y_limit {
                canvas.put_str(
                    rect.x + 2,
                    y_limit - 1,
                    inner_w,
                    "[s] Send · [r] Receive · [z] Shielded · [v] Vault · [?] All commands · [u] Lock",
                    MUTED,
                    false,
                );
            }
        }
        Identity::Locked => {
            canvas.put_spans(
                rect.x + 2,
                row_y,
                inner_w,
                &[Span::chip(
                    Tone::Warning,
                    "Locked · press [u] or any wallet action",
                )],
            );
            if row_y + 2 <= y_limit {
                for (i, line) in wrap_words(
                    "Your keys stay encrypted on disk. Press [u] to unlock, [p] to switch @handle profiles, or [v] to verify a backup.",
                    inner_w,
                )
                .iter()
                .take(y_limit.saturating_sub(row_y + 2))
                .enumerate()
                {
                    canvas.put_str(rect.x + 2, row_y + 2 + i, inner_w, line, MUTED, false);
                }
            }
        }
        Identity::Missing => {
            canvas.put_spans(
                rect.x + 2,
                row_y,
                inner_w,
                &[Span::chip(
                    Tone::Neutral,
                    "No wallet yet · choose [3] or [4]",
                )],
            );
            if row_y + 2 <= y_limit {
                for (i, line) in wrap_words(
                    "Credits generates your 24-word key locally on this device — press [3] New wallet (optional @handle.xcr), [4] Restore, or [p] Profiles.",
                    inner_w,
                )
                .iter()
                .take(y_limit.saturating_sub(row_y + 2))
                .enumerate()
                {
                    canvas.put_str(rect.x + 2, row_y + 2 + i, inner_w, line, MUTED, false);
                }
            }
        }
    }
}
