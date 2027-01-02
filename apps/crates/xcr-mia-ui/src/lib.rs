// SPDX-License-Identifier: AGPL-3.0-only
//! Zero-dependency AGPL-3.0-only immediate-over-retained SoA UI engine, pure-Rust embedded TrueType
//! typography (`CreditsInter` + `JetBrainsMono`), Flexbox layout solver, SDF anti-aliased
//! software rasterizer, and 2D vector telemetry canvas for Credits Desktop.

#![forbid(unsafe_code)]

pub mod builder;
pub mod canvas;
pub mod font_atlas;
pub mod input;
pub mod layout;
pub mod rasterizer;
pub mod ttf;

pub use builder::{Response, Ui, UiContext};
pub use canvas::{CanvasCmd, CanvasDrawList};
pub use font_atlas::{FontFamily, FontSystem};
pub use input::{UiInputState, WidgetId, hash_id, hash_scoped_id};
pub use layout::{
    Align, Direction, Edges, Justify, NodePayload, RectF, SizeSpec, Style, UiTree, solve_layout,
};
pub use rasterizer::rasterize_tree;
pub use ttf::{RasterizedGlyph, TtfFont};

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_mia_gpu::{Color, KeyCode, Modifiers, MouseButton, SoftwareFramebuffer, WindowEvent};

    #[test]
    fn all_four_embedded_ttf_fonts_parse_and_rasterize_ascii_and_credits_symbol() {
        let mut fonts = FontSystem::new();
        for family in [
            FontFamily::UiRegular,
            FontFamily::UiMedium,
            FontFamily::UiSemiBold,
            FontFamily::Mono,
        ] {
            assert!(
                fonts.is_loaded(family),
                "embedded TTF font failed to parse: {family:?}"
            );

            // Verify ASCII glyphs rasterize with non-zero coverage.
            for ch in ['A', 'g', '0', '9', 'X', 'C', 'R'] {
                let g = fonts.get_glyph(family, 18.0, ch);
                assert!(g.width > 0 && g.height > 0, "empty bbox for {ch} in {family:?}");
                assert!(
                    g.bitmap.iter().any(|&a| a > 0),
                    "zero coverage for {ch} in {family:?}"
                );
                assert!(g.advance_x > 0.0, "non-positive advance for {ch} in {family:?}");
            }

            // Verify Credits domain symbols (including `∀`) never produce empty tofu.
            for sym in ['∀', '●', '○', '✓', '✕', '→', '↔', '·', '—', '▲', '▼', '◈'] {
                let g = fonts.get_glyph(family, 18.0, sym);
                assert!(g.width > 0 && g.height > 0, "empty bbox for {sym} in {family:?}");
                assert!(
                    g.bitmap.iter().any(|&a| a > 0),
                    "zero coverage for {sym} in {family:?}"
                );
            }
        }
    }

    #[test]
    fn text_wrapping_and_ellipsizing_respect_width_bounds() {
        let mut fonts = FontSystem::new();
        let long_text = "Credits sovereign post-quantum node with zero external dependencies and local mesh telemetry.";
        let lines = fonts.wrap_text(FontFamily::UiRegular, 14.0, long_text, 180.0);
        assert!(lines.len() >= 3, "expected multiple wrapped lines, got {lines:?}");
        for line in &lines {
            let (w, _) = fonts.measure_text(FontFamily::UiRegular, 14.0, line);
            assert!(w <= 190.0, "line exceeded wrap budget: {w} for {line:?}");
        }

        let ell = fonts.ellipsize_text(
            FontFamily::Mono,
            13.0,
            "xcr1q8f7a9c2e4b6d8f0a1c3e5b7d9f1a3c5e7b9d",
            110.0,
        );
        assert!(ell.ends_with('…'), "expected trailing ellipsis: {ell:?}");
        let (ew, _) = fonts.measure_text(FontFamily::Mono, 13.0, &ell);
        assert!(ew <= 115.0, "ellipsized text too wide: {ew}");
    }

    #[test]
    fn multi_panel_frame_renders_with_hero_gradient_nav_input_canvas_and_scroll() {
        let mut ui_ctx = UiContext::new();
        let mut fb = SoftwareFramebuffer::new(960, 600);
        let bg = Color::hex(0x0B0F17);
        fb.clear(bg);

        let mut addr_buf = String::from("xcr1qtestaddress0001");
        let mut secret_buf = String::from("supersecret");
        let mut toggle_on = true;
        let mut active_tab = 0usize;

        let build_scene = |ui: &mut Ui<'_>,
                           addr: &mut String,
                           secret: &mut String,
                           toggle: &mut bool,
                           tab: &mut usize| {
            ui.row(
                Style::row()
                    .with_fill()
                    .with_bg(Color::hex(0x0B0F17))
                    .with_align(Align::Stretch),
                |ui| {
                    // Left sidebar navigation
                    ui.col(
                        Style::col()
                            .with_width(SizeSpec::Px(210.0))
                            .with_height(SizeSpec::Fill)
                            .with_bg(Color::hex(0x111722))
                            .with_border(Color::hex(0x1E293B), 1.0)
                            .with_padding(Edges::all(12.0))
                            .with_gap(6.0),
                        |ui| {
                            ui.heading("∀ Credits", 18.0, Color::hex(0xF8FAFC));
                            ui.divider(Color::hex(0x1E293B));
                            let _ = ui.nav_item(
                                "nav_wallet",
                                "◈",
                                "Wallet",
                                true,
                                Color::hex(0x38BDF8),
                                Color::hex(0xCBD5E1),
                                Color::hex_alpha(0x38BDF8, 28),
                                Color::hex_alpha(0x94A3B8, 20),
                            );
                            let _ = ui.nav_item(
                                "nav_mesh",
                                "↔",
                                "Local Mesh",
                                false,
                                Color::hex(0x38BDF8),
                                Color::hex(0xCBD5E1),
                                Color::hex_alpha(0x38BDF8, 28),
                                Color::hex_alpha(0x94A3B8, 20),
                            );
                            ui.spacer(1.0);
                            ui.badge("● Synced", Color::hex(0x34D399), Color::hex_alpha(0x10B981, 35));
                        },
                    );

                    // Main scrollable workspace
                    ui.scroll_area(
                        "main_scroll",
                        Style::col()
                            .with_width(SizeSpec::Fill)
                            .with_height(SizeSpec::Fill)
                            .with_padding(Edges::all(20.0))
                            .with_gap(16.0)
                            .with_align(Align::Stretch),
                        |ui| {
                            // Wallet Balance Hero gradient card
                            ui.hero_card(
                                Color::hex(0x13263E),
                                Color::hex(0x0E1726),
                                Color::hex(0x1E3A5F),
                                Style::col().with_width(SizeSpec::Fill).with_gap(8.0),
                                |ui| {
                                    ui.label("Available Balance", 12.5, Color::hex(0x94A3B8));
                                    ui.heading("∀ 42,819.5000 XCR", 28.0, Color::hex(0xF8FAFC));
                                    ui.progress_bar(
                                        0.72,
                                        6.0,
                                        Color::hex(0x1E293B),
                                        Color::hex(0x38BDF8),
                                    );
                                },
                            );

                            if let Some(next) = ui.tab_bar(
                                "overview_tabs",
                                &["Overview", "Send", "Mesh"],
                                *tab,
                                Color::hex(0x38BDF8),
                                Color::hex(0xCBD5E1),
                                Color::hex(0x111827),
                            ) {
                                *tab = next;
                            }

                            // Form card with text_input, secret_input, toggle, and buttons
                            ui.card(
                                Style::col()
                                    .with_width(SizeSpec::Fill)
                                    .with_bg(Color::hex(0x111827))
                                    .with_border(Color::hex(0x1F2937), 1.0)
                                    .with_gap(10.0),
                                |ui| {
                                    ui.mono_label("Recipient Address", 12.0, Color::hex(0x94A3B8));
                                    let _ = ui.text_input(
                                        "addr_input",
                                        addr,
                                        "xcr1...",
                                        Style::default(),
                                    );
                                    let _ = ui.secret_input(
                                        "pass_input",
                                        secret,
                                        "Wallet passphrase",
                                        Style::default(),
                                    );
                                    ui.row(
                                        Style::row()
                                            .with_width(SizeSpec::Fill)
                                            .with_gap(10.0)
                                            .with_align(Align::Center),
                                        |ui| {
                                            let _ = ui.toggle_switch(
                                                "auto_mine",
                                                toggle,
                                                Color::hex(0x10B981),
                                                Color::hex(0x334155),
                                                Color::WHITE,
                                            );
                                            ui.spacer(1.0);
                                            let _ = ui.icon_button(
                                                "refresh_btn",
                                                "↔",
                                                Color::hex(0x1E293B),
                                                Color::hex(0x334155),
                                                Color::hex(0xE2E8F0),
                                                34.0,
                                            );
                                            let _ = ui.button(
                                                "send_btn",
                                                "Send →",
                                                Color::hex(0x0284C7),
                                                Color::hex(0x0369A1),
                                                Color::WHITE,
                                                Style::default(),
                                            );
                                        },
                                    );
                                },
                            );

                            // Live Mesh Topology + Sparkline Canvas
                            ui.canvas(
                                "mesh_canvas",
                                SizeSpec::Fill,
                                SizeSpec::Px(180.0),
                                |rect, _ptr, dl| {
                                    dl.rounded_rect(
                                        rect.x,
                                        rect.y,
                                        rect.w,
                                        rect.h,
                                        12.0,
                                        Some(Color::hex(0x0F172A)),
                                        Some((Color::hex(0x1E293B), 1.0)),
                                    );
                                    let cx = rect.center_x();
                                    let cy = rect.center_y();
                                    dl.line(cx - 120.0, cy, cx + 120.0, cy, 2.0, Color::hex(0x38BDF8));
                                    dl.dashed_line(
                                        cx,
                                        cy - 50.0,
                                        cx + 120.0,
                                        cy,
                                        1.5,
                                        6.0,
                                        4.0,
                                        Color::hex(0x34D399),
                                    );
                                    dl.circle_fill(cx, cy, 16.0, Color::hex(0x0284C7));
                                    dl.circle_stroke(cx, cy, 22.0, 2.0, Color::hex_alpha(0x38BDF8, 160));
                                    dl.text(
                                        cx,
                                        cy,
                                        FontFamily::UiSemiBold,
                                        12.0,
                                        Color::WHITE,
                                        "∀",
                                        true,
                                    );
                                    dl.sparkline(
                                        RectF::new(rect.x + 16.0, rect.bottom() - 48.0, 160.0, 36.0),
                                        vec![10.0, 14.0, 12.0, 22.0, 19.0, 28.0, 25.0],
                                        Color::hex(0x34D399),
                                        Some(Color::hex_alpha(0x10B981, 64)),
                                    );
                                },
                            );

                            ui.wrapped_label(
                                "All mesh peers verified via ML-DSA-87 handshake with zero external dependencies.",
                                FontFamily::UiRegular,
                                12.5,
                                Color::hex(0x94A3B8),
                            );
                        },
                    );
                },
            );
        };

        // Run 2 frames so cached rects stabilize and exercise full layout + rasterization.
        ui_ctx.run_frame(&mut fb, 0.016, |ui| {
            build_scene(ui, &mut addr_buf, &mut secret_buf, &mut toggle_on, &mut active_tab);
        });
        ui_ctx.run_frame(&mut fb, 0.016, |ui| {
            build_scene(ui, &mut addr_buf, &mut secret_buf, &mut toggle_on, &mut active_tab);
        });

        let bg_word = bg.to_argb_u32();
        let non_bg_pixels = fb.pixels.iter().filter(|&&px| px != bg_word).count();
        assert!(
            non_bg_pixels > 50_000,
            "expected rich multi-panel rendered pixels, got only {non_bg_pixels}"
        );
    }

    #[test]
    fn text_input_and_button_handle_focus_editing_and_click_events() {
        let mut ui_ctx = UiContext::new();
        let mut fb = SoftwareFramebuffer::new(400, 200);
        let mut buf = String::from("abc");
        let mut clicked_count = 0u32;
        let mut submitted_count = 0u32;

        // Frame 1: establish layout rects.
        ui_ctx.run_frame(&mut fb, 0.016, |ui| {
            ui.col(Style::col().with_fill().with_padding(Edges::all(10.0)).with_gap(8.0), |ui| {
                let _ = ui.text_input("field", &mut buf, "", Style::default());
                let _ = ui.button(
                    "go",
                    "Go",
                    Color::hex(0x2563EB),
                    Color::hex(0x3B82F6),
                    Color::WHITE,
                    Style::default(),
                );
            });
        });

        let field_rect = ui_ctx.widget_rect("field").expect("field rect cached");
        let btn_rect = ui_ctx.widget_rect("go").expect("button rect cached");

        // Click inside text_input to focus, type "d", press Left, type "X", press Enter.
        ui_ctx.feed_event(&WindowEvent::MouseDown {
            button: MouseButton::Left,
            x: field_rect.center_x(),
            y: field_rect.center_y(),
            modifiers: Modifiers::default(),
        });
        ui_ctx.feed_event(&WindowEvent::MouseUp {
            button: MouseButton::Left,
            x: field_rect.center_x(),
            y: field_rect.center_y(),
            modifiers: Modifiers::default(),
        });
        ui_ctx.feed_event(&WindowEvent::TextInput("d".to_owned()));
        ui_ctx.feed_event(&WindowEvent::KeyDown {
            key: KeyCode::Left,
            modifiers: Modifiers::default(),
        });
        ui_ctx.run_frame(&mut fb, 0.016, |ui| {
            ui.col(Style::col().with_fill().with_padding(Edges::all(10.0)).with_gap(8.0), |ui| {
                let r = ui.text_input("field", &mut buf, "", Style::default());
                assert!(r.focused);
                assert!(r.changed);
                let _ = ui.button(
                    "go",
                    "Go",
                    Color::hex(0x2563EB),
                    Color::hex(0x3B82F6),
                    Color::WHITE,
                    Style::default(),
                );
            });
        });
        assert_eq!(buf, "abcd");

        // Insert "X" before 'd' and submit with Enter.
        ui_ctx.feed_event(&WindowEvent::TextInput("X".to_owned()));
        ui_ctx.feed_event(&WindowEvent::KeyDown {
            key: KeyCode::Enter,
            modifiers: Modifiers::default(),
        });
        ui_ctx.run_frame(&mut fb, 0.016, |ui| {
            ui.col(Style::col().with_fill().with_padding(Edges::all(10.0)).with_gap(8.0), |ui| {
                let r = ui.text_input("field", &mut buf, "", Style::default());
                if r.submitted {
                    submitted_count += 1;
                }
                let _ = ui.button(
                    "go",
                    "Go",
                    Color::hex(0x2563EB),
                    Color::hex(0x3B82F6),
                    Color::WHITE,
                    Style::default(),
                );
            });
        });
        assert_eq!(buf, "abcXd");
        assert_eq!(submitted_count, 1);

        // Click button.
        ui_ctx.feed_event(&WindowEvent::MouseDown {
            button: MouseButton::Left,
            x: btn_rect.center_x(),
            y: btn_rect.center_y(),
            modifiers: Modifiers::default(),
        });
        ui_ctx.feed_event(&WindowEvent::MouseUp {
            button: MouseButton::Left,
            x: btn_rect.center_x(),
            y: btn_rect.center_y(),
            modifiers: Modifiers::default(),
        });
        ui_ctx.run_frame(&mut fb, 0.016, |ui| {
            ui.col(Style::col().with_fill().with_padding(Edges::all(10.0)).with_gap(8.0), |ui| {
                let _ = ui.text_input("field", &mut buf, "", Style::default());
                let br = ui.button(
                    "go",
                    "Go",
                    Color::hex(0x2563EB),
                    Color::hex(0x3B82F6),
                    Color::WHITE,
                    Style::default(),
                );
                if br.clicked {
                    clicked_count += 1;
                }
            });
        });
        assert_eq!(clicked_count, 1);
    }
}
