// SPDX-License-Identifier: AGPL-3.0-only
//! Floating dimmed-backdrop modal overlay (`overlay_modal`) with secret `•` masking and cursor tracking.

use xcr_console_render::{
    BORDER_STRONG, Canvas, MUTED, PRIMARY, Rect, SUCCESS, SURFACE, SURFACE_SUNKEN, Span, TEXT,
    Tone, WHITE, address_span_rows, char_display_width, ellipsize,
    sanitize_terminal_multiline as sanitize_display_multiline,
    sanitize_terminal_preserve_spaces as sanitize_display_preserve_spaces,
    sanitize_terminal_text as sanitize_display_text, str_display_width, wrap_words,
};

use crate::chrome::kv_spans;
use crate::model::{
    DialogLine, GuardianDisplayStatus, ModalSpec, ModalView, WOTS_LOW_LEAVES_WARNING_THRESHOLD,
    WalletSecurityStatus, container_bounds,
};

/// Builds a pre-sanitized modal specification for Post-Lattice `SLH-DSA-256s` (`0x07`) account
/// key rotation (`S5-E5`).
pub fn build_pq_key_rotation_modal(
    account_address: &str,
    security: &WalletSecurityStatus,
    input_value: &str,
    error: Option<&str>,
) -> ModalSpec {
    let clean_addr = sanitize_display_text(account_address);
    let mut lines = vec![
        DialogLine::Chip(
            security.signature_scheme.tone(),
            format!("Active scheme: {}", security.signature_scheme.badge_label()),
        ),
        DialogLine::Blank,
        DialogLine::Text(
            "Rotate this account's signing key to FIPS 205 SLH-DSA-256s (hash-based Post-Lattice, tag 0x07) while preserving your persistent on-chain account address."
                .to_owned(),
        ),
        DialogLine::Muted(
            "Advanced: most newcomers do not need this — your default wallet is already post-quantum protected (ML-DSA-65). Press [Esc] if unsure."
                .to_owned(),
        ),
    ];
    if !clean_addr.is_empty() {
        lines.push(DialogLine::Address(clean_addr));
    }
    if let Some(ref rot) = security.rotated_account_address {
        let clean_rot = sanitize_display_text(rot);
        if !clean_rot.is_empty() {
            lines.push(DialogLine::KeyVal("Account ID".to_owned(), clean_rot));
        }
    }
    if security.escape_signed_only {
        lines.push(DialogLine::Blank);
        lines.push(DialogLine::Chip(
            Tone::Warning,
            "Escape-only policy active — standard rotation is locked; press [e] Escape key."
                .to_owned(),
        ));
    }
    if let Some(err) = error {
        let clean_err = sanitize_display_text(err);
        if !clean_err.is_empty() {
            lines.push(DialogLine::Blank);
            lines.push(DialogLine::Chip(Tone::Danger, clean_err));
        }
    }
    let tone = if error.is_some() {
        Tone::Danger
    } else if security.escape_signed_only {
        Tone::Warning
    } else {
        Tone::Primary
    };
    ModalSpec {
        title: "Post-Lattice PQ Key Rotation (SLH-DSA-256s)".to_owned(),
        tone,
        lines,
        input_label: Some("Target scheme".to_owned()),
        input_value: ModalSpec::sanitized_input_value(input_value),
        input_secret: false,
        input_placeholder: "slh-dsa-256s (or hybrid)".to_owned(),
        footer_hint: "[Enter] Rotate signing key  ·  [Esc] Cancel".to_owned(),
        scroll: 0,
    }
}

/// Builds a pre-sanitized modal specification for hash-based Escape-key registration and
/// emergency Escape-key rotation recovery (`S5-E5`).
pub fn build_escape_key_recovery_modal(
    account_address: &str,
    security: &WalletSecurityStatus,
    input_value: &str,
    error: Option<&str>,
) -> ModalSpec {
    let clean_addr = sanitize_display_text(account_address);
    let (status_tone, status_text) = if security.escape_signed_only {
        (
            Tone::Warning,
            "Escape-only mode active: only your hash-based escape key can authorize rotation.",
        )
    } else if security.escape_key_registered {
        (
            Tone::Success,
            "Hash-based Escape key registered on-chain for emergency account recovery.",
        )
    } else {
        (
            Tone::Neutral,
            "No Escape key registered yet — register one before enabling escape-only policy.",
        )
    };
    let mut lines = vec![
        DialogLine::Chip(status_tone, status_text.to_owned()),
        DialogLine::KeyVal(
            "Scheme".to_owned(),
            security.signature_scheme.badge_label().to_owned(),
        ),
        DialogLine::Blank,
        DialogLine::Text(
            "Use Escape-key recovery to rotate directly to Post-Lattice SLH-DSA-256s even if ML-DSA-65 is weakened or --escape-only is enabled."
                .to_owned(),
        ),
        DialogLine::Muted(
            "Advanced emergency tool: most users never need this. WARNING: 'escape-only' permanently locks out standard [k] rotation on-chain."
                .to_owned(),
        ),
    ];
    if !clean_addr.is_empty() {
        lines.push(DialogLine::Address(clean_addr));
    }
    if let Some(err) = error {
        let clean_err = sanitize_display_text(err);
        if !clean_err.is_empty() {
            lines.push(DialogLine::Blank);
            lines.push(DialogLine::Chip(Tone::Danger, clean_err));
        }
    }
    ModalSpec {
        title: "Escape-Key Registration & Recovery".to_owned(),
        tone: if error.is_some() {
            Tone::Danger
        } else {
            status_tone
        },
        lines,
        input_label: Some("Action".to_owned()),
        input_value: ModalSpec::sanitized_input_value(input_value),
        input_secret: false,
        input_placeholder: "rotate-slh-dsa-256s / register".to_owned(),
        footer_hint: "[Enter] Continue  ·  [Esc] Cancel".to_owned(),
        scroll: 0,
    }
}

/// Builds a pre-sanitized modal specification for Stateless `SLH-DSA-256s` Guardian registration
/// and proactive zero-gap rotation away from legacy WOTS+ (`S5-C4`).
pub fn build_stateless_guardian_modal(
    account_address: &str,
    guardian: &GuardianDisplayStatus,
    input_value: &str,
    error: Option<&str>,
) -> ModalSpec {
    let clean_addr = sanitize_display_text(account_address);
    let mut lines = vec![DialogLine::Chip(guardian.tone(), guardian.badge_label())];
    match guardian {
        GuardianDisplayStatus::StatelessSlhDsa256s { .. } => {
            lines.push(DialogLine::Blank);
            lines.push(DialogLine::Text(
                "Stateless SLH-DSA-256s Guardian provides unlimited 1,000-year vault & legacy signing with deterministic seed recovery (no WOTS+ leaf exhaustion)."
                    .to_owned(),
            ));
        }
        GuardianDisplayStatus::LegacyWots {
            remaining_leaves,
            total_leaves,
        } => {
            lines.push(DialogLine::Blank);
            if *remaining_leaves < WOTS_LOW_LEAVES_WARNING_THRESHOLD {
                lines.push(DialogLine::Text(format!(
                    "Only {remaining_leaves}/{total_leaves} one-time WOTS+ signatures remain (< {WOTS_LOW_LEAVES_WARNING_THRESHOLD}). Rotate atomically to Stateless SLH-DSA-256s now with zero 24-hour unprotected gap."
                )));
            } else {
                lines.push(DialogLine::Text(format!(
                    "Legacy WOTS+ guardian has {remaining_leaves}/{total_leaves} leaves remaining. You may upgrade atomically to Stateless SLH-DSA-256s at any time."
                )));
            }
        }
        GuardianDisplayStatus::None => {
            lines.push(DialogLine::Blank);
            lines.push(DialogLine::Text(
                "Register a Stateless SLH-DSA-256s Guardian key for unlimited vault veto/approval and inheritance protection without WOTS+ leaf exhaustion."
                    .to_owned(),
            ));
            lines.push(DialogLine::Muted(
                "Advanced & optional: you can safely skip this until you use a Safety Vault or inheritance setup."
                    .to_owned(),
            ));
        }
    }
    if !clean_addr.is_empty() {
        lines.push(DialogLine::Address(clean_addr));
    }
    if let Some(err) = error {
        let clean_err = sanitize_display_text(err);
        if !clean_err.is_empty() {
            lines.push(DialogLine::Blank);
            lines.push(DialogLine::Chip(Tone::Danger, clean_err));
        }
    }
    ModalSpec {
        title: "Stateless Guardian (SLH-DSA-256s)".to_owned(),
        tone: if error.is_some() {
            Tone::Danger
        } else if guardian.needs_rotation_warning() {
            Tone::Warning
        } else {
            Tone::Primary
        },
        lines,
        input_label: Some("Guardian action".to_owned()),
        input_value: ModalSpec::sanitized_input_value(input_value),
        input_secret: false,
        input_placeholder: "register / rotate-stateless".to_owned(),
        footer_hint: "[Enter] Apply guardian action  ·  [Esc] Cancel".to_owned(),
        scroll: 0,
    }
}

/// Builds a pre-sanitized modal specification for `IFR-05` Trust-On-First-Use (TOFU) handle
/// key-change inspection & explicit approval.
pub fn build_approve_handle_pin_modal(
    pins: &[String],
    input_value: &str,
    error: Option<&str>,
) -> ModalSpec {
    let mut lines = vec![DialogLine::Text(
        "Credits pins every @handle.xcr receiving stealth key on first use (TOFU). Only approve a key change after out-of-band confirmation."
            .to_owned(),
    )];
    lines.push(DialogLine::Blank);
    if pins.is_empty() {
        lines.push(DialogLine::Muted(
            "No @handle.xcr TOFU key pins recorded yet. Enter a @handle.xcr to fetch & pin its current key."
                .to_owned(),
        ));
    } else {
        lines.push(DialogLine::Muted(format!(
            "Recorded TOFU handle pins ({}):",
            pins.len()
        )));
        for pin in pins.iter().take(6) {
            lines.push(DialogLine::Code(sanitize_display_text(pin)));
        }
    }
    if let Some(err) = error {
        let clean_err = sanitize_display_text(err);
        if !clean_err.is_empty() {
            lines.push(DialogLine::Blank);
            lines.push(DialogLine::Chip(Tone::Danger, clean_err));
        }
    }
    ModalSpec {
        title: "TOFU Handle Key Pins (IFR-05)".to_owned(),
        tone: if error.is_some() {
            Tone::Danger
        } else {
            Tone::Primary
        },
        lines,
        input_label: Some("Approve @handle.xcr".to_owned()),
        input_value: ModalSpec::sanitized_input_value(input_value),
        input_secret: false,
        input_placeholder: "@alice.xcr (explicitly approve updated key)".to_owned(),
        footer_hint: "[Enter] Approve & update TOFU pin  ·  [Esc] Cancel".to_owned(),
        scroll: 0,
    }
}

/// Builds a pre-sanitized modal specification for choosing the `IFR-21` V2 post-quantum
/// `ML-KEM-768` device pairing role (defaulting strictly to scoped companion grants).
pub fn build_pair_device_choose_modal(has_unlocked_wallet: bool) -> ModalSpec {
    let mut lines = vec![
        DialogLine::Chip(
            Tone::Primary,
            "V2 ML-KEM-768 Mutual 6-Word SAS · Scoped Companion Grant Default (25 XCR / 30d)"
                .to_owned(),
        ),
        DialogLine::Blank,
        DialogLine::Text(
            "[1] Receive pairing on this device — generates xcrpair2:... & 6 verification words."
                .to_owned(),
        ),
    ];
    if has_unlocked_wallet {
        lines.push(DialogLine::Text(
            "[2] Approve another device (scoped 25 XCR / 30d grant — root seed NOT exposed)."
                .to_owned(),
        ));
        lines.push(DialogLine::Text(
            "[3] Approve full-seed migration (transfers root master seed — explicit opt-in)."
                .to_owned(),
        ));
    } else {
        lines.push(DialogLine::Muted(
            "[2]/[3] Unlock a full spending wallet first to approve pairing another device."
                .to_owned(),
        ));
    }
    ModalSpec {
        title: "Pair Device (IFR-21 · V2 ML-KEM-768)".to_owned(),
        tone: Tone::Primary,
        lines,
        input_label: None,
        input_value: String::new(),
        input_secret: false,
        input_placeholder: String::new(),
        footer_hint: if has_unlocked_wallet {
            "Press [1] Receive, [2] Approve Scoped, [3] Approve Full Seed  ·  [Esc] Cancel"
                .to_owned()
        } else {
            "Press [1] Receive Pairing  ·  [Esc] Cancel".to_owned()
        },
        scroll: 0,
    }
}

/// Builds a pre-sanitized result modal displaying the approving device's `IFR-21` V2 mutual
/// 6-word SAS confirmation words, sender signing-key address (plus on-chain account address when
/// rotated), scoped-grant badge, and `xcrpaired2:...` URI.
pub fn build_pair_approve_result_modal(
    scoped_grant: bool,
    confirmation_words: &str,
    sender_address: &str,
    account_address: Option<&str>,
    bundle_uri: &str,
) -> ModalSpec {
    let (tone, mode_badge) = if scoped_grant {
        (
            Tone::Success,
            "Scoped Companion Grant (25 XCR / 30d · root seed NOT exposed)",
        )
    } else {
        (
            Tone::Warning,
            "FULL MASTER SEED MIGRATION (explicit opt-in)",
        )
    };
    let mut lines = vec![
        DialogLine::Chip(tone, mode_badge.to_owned()),
        DialogLine::Blank,
        DialogLine::KeyVal(
            "Mutual SAS".to_owned(),
            sanitize_display_text(confirmation_words),
        ),
        DialogLine::KeyVal("Sender".to_owned(), sanitize_display_text(sender_address)),
    ];
    if let Some(acct) = account_address.filter(|a| !a.is_empty() && *a != sender_address) {
        lines.push(DialogLine::KeyVal(
            "Account".to_owned(),
            sanitize_display_text(acct),
        ));
    }
    lines.extend([
        DialogLine::Blank,
        DialogLine::Muted(
            "Read the 6 Mutual SAS words aloud to the new device and paste this xcrpaired2:... bundle:"
                .to_owned(),
        ),
        DialogLine::Code(sanitize_display_text(bundle_uri)),
    ]);
    ModalSpec {
        title: "Device Pairing Approved (Mutual SAS)".to_owned(),
        tone,
        lines,
        input_label: None,
        input_value: String::new(),
        input_secret: false,
        input_placeholder: String::new(),
        footer_hint: "[Enter / Esc] Close & wipe pairing bundle from screen".to_owned(),
        scroll: 0,
    }
}

/// Dims the entire live dashboard + `∀` rain behind an elevated centred modal card.
///
/// Returns `Some((cursor_x, cursor_y))` when `modal.input` is active so the terminal cursor tracks
/// typed characters (or secret `•` bullets) inside the sunken input well.
pub fn overlay_modal(canvas: &mut Canvas, modal: &ModalView<'_>) -> Option<(usize, usize)> {
    if canvas.cols < 16 || canvas.rows < 6 {
        return None;
    }

    canvas.dim_all(0.58);

    let (_, cw) = container_bounds(canvas.cols);
    let modal_w = cw.min(100).max(cw.min(48)).min(canvas.cols);
    let modal_x = (canvas.cols.saturating_sub(modal_w)) / 2;
    let inner_w = modal_w.saturating_sub(6).max(10);

    enum RenderedRow {
        Blank,
        Spans(Vec<Span>),
        Code(String),
    }

    let mut rendered: Vec<RenderedRow> = Vec::new();
    for item in modal.lines {
        match item {
            DialogLine::Blank => rendered.push(RenderedRow::Blank),
            DialogLine::Text(s) => {
                let clean = sanitize_display_multiline(s);
                for w in wrap_words(&clean, inner_w) {
                    rendered.push(RenderedRow::Spans(vec![Span::plain(w, TEXT)]));
                }
            }
            DialogLine::Muted(s) => {
                let clean = sanitize_display_multiline(s);
                for w in wrap_words(&clean, inner_w) {
                    rendered.push(RenderedRow::Spans(vec![Span::plain(w, MUTED)]));
                }
            }
            DialogLine::Chip(t, s) => {
                let clean = sanitize_display_text(s);
                rendered.push(RenderedRow::Spans(vec![Span::chip(*t, &clean)]));
            }
            DialogLine::KeyVal(k, v) => {
                let clean_k = sanitize_display_text(k);
                let clean_v = sanitize_display_text(v);
                let kw = str_display_width(&clean_k);
                let label_w = if kw < 11 { 11 } else { kw + 1 };
                let val_budget = inner_w.saturating_sub(label_w);
                rendered.push(RenderedRow::Spans(
                    kv_spans(&clean_k, &ellipsize(&clean_v, val_budget), TEXT).to_vec(),
                ));
            }
            DialogLine::Address(addr) => {
                let clean = sanitize_display_text(addr);
                for spans in address_span_rows(&clean, inner_w.saturating_sub(2)) {
                    rendered.push(RenderedRow::Spans(spans));
                }
            }
            DialogLine::Code(raw) => {
                let clean = sanitize_display_multiline(raw);
                let code_w = inner_w.saturating_sub(2).max(4);
                for line in clean.lines() {
                    if line.is_empty() {
                        rendered.push(RenderedRow::Code(String::new()));
                        continue;
                    }
                    let mut chunk = String::new();
                    let mut chunk_w = 0usize;
                    for ch in line.chars() {
                        let cw = char_display_width(ch);
                        if chunk_w > 0 && chunk_w.saturating_add(cw) > code_w {
                            rendered.push(RenderedRow::Code(core::mem::take(&mut chunk)));
                            chunk_w = 0;
                        }
                        chunk.push(ch);
                        chunk_w = chunk_w.saturating_add(cw);
                    }
                    if !chunk.is_empty() {
                        rendered.push(RenderedRow::Code(chunk));
                    }
                }
            }
        }
    }

    let input_extra = if modal.input.is_some() { 3 } else { 1 };
    let max_card_h = canvas.rows.saturating_sub(2).max(5);
    let desired_h = rendered.len() + input_extra + 4;
    let card_h = desired_h.clamp(6, max_card_h);
    let card_y = (canvas.rows.saturating_sub(card_h)) / 2;

    let badge = Span::chip(
        modal.tone,
        match modal.tone {
            Tone::Success => "Ready",
            Tone::Warning => "Attention",
            Tone::Danger => "Error",
            Tone::Primary => "Action",
            Tone::Neutral => "Info",
            _ => "Info",
        },
    );
    let border_c = match modal.tone {
        Tone::Warning | Tone::Danger => modal.tone.fg(),
        Tone::Success => SUCCESS,
        _ => BORDER_STRONG,
    };

    let clean_title = sanitize_display_text(modal.title);
    canvas.draw_card(
        Rect::new(modal_x, card_y, modal_w, card_h),
        &clean_title,
        Some(&badge),
        border_c,
        SURFACE,
        0.97,
    );

    let footer_y = card_y + card_h - 2;
    let body_top = card_y + 2;
    let body_bottom_excl = if modal.input.is_some() {
        footer_y.saturating_sub(2)
    } else {
        footer_y.saturating_sub(1)
    };
    let visible_rows = body_bottom_excl.saturating_sub(body_top);
    let total_rows = rendered.len();
    let max_scroll = total_rows.saturating_sub(visible_rows);
    let scroll_offset = modal.scroll.min(max_scroll);

    // Render the active scrolled window so long History / Audit / Receive / Profiles / Logs /
    // Readiness / CommandPalette modals can be navigated cleanly without clipping.
    for (i, row) in rendered
        .iter()
        .skip(scroll_offset)
        .take(visible_rows)
        .enumerate()
    {
        let ry = body_top + i;
        if ry >= body_bottom_excl {
            break;
        }
        match row {
            RenderedRow::Blank => {}
            RenderedRow::Spans(spans) => {
                canvas.put_spans(modal_x + 3, ry, inner_w, spans);
            }
            RenderedRow::Code(code) => {
                canvas.fill_surface(
                    Rect::new(modal_x + 2, ry, inner_w + 2, 1),
                    SURFACE_SUNKEN,
                    0.99,
                );
                canvas.put_str(modal_x + 3, ry, inner_w, code, WHITE, false);
            }
        }
    }

    let mut cursor = None;
    if let Some(inp) = &modal.input {
        let input_y = footer_y.saturating_sub(1);
        let label_y = input_y.saturating_sub(1);
        let clean_label = sanitize_display_text(inp.label);
        if label_y > card_y && label_y != input_y && !clean_label.is_empty() {
            canvas.put_str(modal_x + 3, label_y, inner_w, &clean_label, PRIMARY, true);
        }

        let well_x = modal_x + 3;
        let well_w = inner_w;
        canvas.fill_surface(Rect::new(well_x, input_y, well_w, 1), SURFACE_SUNKEN, 0.99);
        canvas.put_str(well_x + 1, input_y, 2, "▸ ", PRIMARY, true);

        let text_x = well_x + 3;
        let text_budget = well_w.saturating_sub(4).max(1);

        if inp.value.is_empty() {
            let clean_placeholder = sanitize_display_text(inp.placeholder);
            if !clean_placeholder.is_empty() {
                canvas.put_str(
                    text_x,
                    input_y,
                    text_budget,
                    &clean_placeholder,
                    MUTED,
                    false,
                );
            }
            cursor = Some((text_x.min(canvas.cols - 1), input_y.min(canvas.rows - 1)));
        } else if inp.secret {
            let total_chars = inp.value.chars().count();
            let cur_char = inp.cursor.unwrap_or(total_chars).min(total_chars);
            let visible_n = total_chars.min(text_budget);
            let shown = "•".repeat(visible_n);
            let _ = canvas.put_str(text_x, input_y, text_budget, &shown, WHITE, true);
            let offset_cols = if total_chars > text_budget {
                cur_char.saturating_sub(total_chars.saturating_sub(text_budget))
            } else {
                cur_char
            };
            let cx =
                (text_x + offset_cols.min(text_budget)).min((well_x + well_w).saturating_sub(1));
            cursor = Some((cx.min(canvas.cols - 1), input_y.min(canvas.rows - 1)));
        } else {
            let (shown, cursor_col_offset) =
                window_around_cursor(inp.value, inp.cursor, text_budget);
            let _ = canvas.put_str(text_x, input_y, text_budget, &shown, WHITE, true);
            let cx = (text_x + cursor_col_offset).min((well_x + well_w).saturating_sub(1));
            cursor = Some((cx.min(canvas.cols - 1), input_y.min(canvas.rows - 1)));
        }
    }

    let scroll_badge = (total_rows > visible_rows && visible_rows > 0).then(|| {
        let first = scroll_offset + 1;
        let last = (scroll_offset + visible_rows).min(total_rows);
        let up = if scroll_offset > 0 { "▲" } else { " " };
        let dn = if scroll_offset < max_scroll {
            "▼"
        } else {
            " "
        };
        format!(" {up}{first}–{last}/{total_rows}{dn} ")
    });
    let scroll_w = scroll_badge.as_deref().map_or(0, str_display_width);
    if let Some(ref badge_txt) = scroll_badge
        && footer_y > card_y
    {
        canvas.put_spans_right(
            modal_x + modal_w.saturating_sub(2),
            footer_y,
            &[Span::bold(badge_txt.as_str(), PRIMARY)],
        );
    }

    let clean_footer = sanitize_display_text(modal.footer_hint);
    let footer_budget = inner_w.saturating_sub(scroll_w + usize::from(scroll_w > 0));
    if !clean_footer.is_empty() && footer_y > card_y && footer_budget > 0 {
        canvas.put_str(
            modal_x + 3,
            footer_y,
            footer_budget,
            &clean_footer,
            MUTED,
            false,
        );
    }

    cursor
}

/// Computes a display-width-bounded slice of `s` that keeps `cursor_char` visible, returning
/// `(visible_slice, cursor_column_offset)` while preserving wide glyphs and combining marks.
fn window_around_cursor(s: &str, cursor_char: Option<usize>, max_cols: usize) -> (String, usize) {
    if max_cols == 0 {
        return (String::new(), 0);
    }
    let clean = sanitize_display_preserve_spaces(s);
    let chars: Vec<(usize, char, usize)> = clean
        .char_indices()
        .map(|(b, ch)| (b, ch, char_display_width(ch)))
        .collect();
    let total_chars = chars.len();
    let cur = cursor_char.unwrap_or(total_chars).min(total_chars);

    let total_w: usize = chars.iter().map(|c| c.2).sum();
    if total_w <= max_cols {
        let cur_w: usize = chars[..cur].iter().map(|c| c.2).sum();
        return (clean, cur_w);
    }

    // If cursor is at the end, prefer tail-scrolling so the trailing characters remain visible.
    if cur == total_chars {
        let tail = tail_display_width(&clean, max_cols);
        let w = str_display_width(&tail);
        return (tail, w);
    }

    // Center or anchor window so `cur` stays comfortably visible inside `max_cols`.
    let mut start_idx = cur;
    let mut left_w = 0usize;
    let target_left = (max_cols / 2).max(1);
    while start_idx > 0 {
        let w = chars[start_idx - 1].2;
        if left_w + w > target_left {
            break;
        }
        start_idx -= 1;
        left_w += w;
    }

    let mut end_idx = cur;
    let mut used_w = left_w;
    while end_idx < total_chars {
        let w = chars[end_idx].2;
        if used_w + w > max_cols {
            break;
        }
        used_w += w;
        end_idx += 1;
    }
    // Backfill left if space remains on the right:
    while start_idx > 0 {
        let w = chars[start_idx - 1].2;
        if used_w + w > max_cols {
            break;
        }
        start_idx -= 1;
        left_w += w;
        used_w += w;
    }

    let start_byte = chars.get(start_idx).map_or(clean.len(), |c| c.0);
    let end_byte = chars.get(end_idx).map_or(clean.len(), |c| c.0);
    (clean[start_byte..end_byte].to_owned(), left_w)
}

/// Returns the trailing suffix of `s` (after sanitizing unsafe terminal sequences while preserving
/// typed ASCII spaces) whose terminal display width is at most `max_cols`. Wide glyphs (CJK,
/// emoji) count as 2 columns and combining marks stay attached to their base glyph.
fn tail_display_width(s: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    let clean = sanitize_display_preserve_spaces(s);
    if str_display_width(&clean) <= max_cols {
        return clean;
    }
    let mut clusters: Vec<(usize, usize)> = Vec::new();
    for (idx, ch) in clean.char_indices() {
        let w = char_display_width(ch);
        if w > 0 {
            clusters.push((idx, w));
        }
    }
    let mut used = 0usize;
    let mut start_byte = clean.len();
    for &(b_start, w) in clusters.iter().rev() {
        if used + w > max_cols {
            break;
        }
        used += w;
        start_byte = b_start;
    }
    clean[start_byte..].to_owned()
}
