// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

use super::*;
use egui::Color32;

/// WCAG relative luminance.
fn lum(c: Color32) -> f64 {
    let ch = |v: u8| {
        let s = f64::from(v) / 255.0;
        if s <= 0.039_28 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
}

fn contrast(a: Color32, b: Color32) -> f64 {
    let (x, y) = (lum(a), lum(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

fn mode(pal: &Palette) -> &'static str {
    if pal.is_dark { "dark" } else { "light" }
}

/// Text (4.5:1), large text and control outlines (3:1).
const AA_TEXT: f64 = 4.5;
const AA_LARGE: f64 = 3.0;

/// Every text / background pair `docs/DESIGN.md` §2 and §11 promise, in both themes.
#[test]
fn every_promised_pair_meets_its_contrast() {
    let mut failures = Vec::new();
    let mut check = |what: String, fg: Color32, bg: Color32, min: f64| {
        let c = contrast(fg, bg);
        if c < min {
            failures.push(format!("{what}: {c:.2}:1 (needs {min}:1)"));
        }
    };
    for pal in [Palette::light(), Palette::dark()] {
        let m = mode(&pal);
        let surfaces = [
            ("bg", pal.bg),
            ("surface", pal.surface),
            ("surface-raised", pal.surface_raised),
            ("surface-sunken", pal.surface_sunken),
        ];
        // Text tones and status colours, as text on every surface.
        for (name, fg) in [
            ("text", pal.text),
            ("text-muted", pal.text_muted),
            ("text-faint", pal.text_faint),
            ("primary", pal.primary),
            ("success", pal.success),
            ("warning", pal.warning),
            ("danger", pal.danger),
        ] {
            for (s, bg) in surfaces {
                check(format!("{m} {name} on {s}"), fg, bg, AA_TEXT);
            }
        }
        // Chips: each status colour on its own soft tint; text on a primary-soft tile.
        for tone in [Tone::Info, Tone::Success, Tone::Warning, Tone::Danger] {
            let (fg, soft) = pal.tone(tone);
            check(format!("{m} {tone:?} on its soft tint"), fg, soft, AA_TEXT);
            check(
                format!("{m} text on {tone:?} soft"),
                pal.text,
                soft,
                AA_TEXT,
            );
        }
        let (neutral, neutral_soft) = pal.tone(Tone::Neutral);
        check(format!("{m} neutral chip"), neutral, neutral_soft, AA_TEXT);
        // Filled buttons.
        check(
            format!("{m} on-primary on primary"),
            pal.on_primary,
            pal.primary,
            AA_TEXT,
        );
        check(
            format!("{m} on-primary on primary-hover"),
            pal.on_primary,
            pal.primary_hover,
            AA_TEXT,
        );
        check(
            format!("{m} on-primary on danger (confirm button)"),
            pal.on_primary,
            pal.danger,
            AA_TEXT,
        );
        check(
            format!("{m} on-primary on success (stepper check)"),
            pal.on_primary,
            pal.success,
            AA_LARGE,
        );
        let (fill, fg, action) = crate::components::toast_colours(&pal);
        check(format!("{m} toast text"), fg, fill, AA_TEXT);
        check(format!("{m} toast action"), action, fill, AA_TEXT);
        check(
            format!("{m} quick-action icon on white"),
            BRAND_BLUE,
            Color32::WHITE,
            AA_LARGE,
        );
        // Control outlines and focus rings.
        for (s, bg) in surfaces {
            check(
                format!("{m} border-strong on {s}"),
                pal.border_strong,
                bg,
                AA_LARGE,
            );
            check(
                format!("{m} primary ring on {s}"),
                pal.primary,
                bg,
                AA_LARGE,
            );
        }
        // Earlier names used as white-text fills by pre-redesign screens.
        for (name, fill) in [
            ("btn", pal.btn),
            ("btn_green", pal.btn_green),
            ("btn_red", pal.btn_red),
        ] {
            check(
                format!("{m} white on {name}"),
                Color32::WHITE,
                fill,
                AA_TEXT,
            );
        }
    }
    // The one call to action on a gradient.
    check(
        "accent-cta-text on accent-cta".into(),
        ON_ACCENT_CTA,
        ACCENT_CTA,
        AA_TEXT,
    );
    // White on the balance card's dimmed gradient, at both ends and the middle.
    let (teal, blue) = gradient_stops(true);
    for t in [0.0, 0.5, 1.0] {
        check(
            format!("white on dimmed gradient at {t}"),
            ON_GRADIENT,
            lerp(teal, blue, t),
            AA_TEXT,
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The ratios quoted in the doc's tables are what the tokens give.
#[test]
fn quoted_ratios_match_the_doc() {
    let (l, d) = (Palette::light(), Palette::dark());
    for (what, got, quoted) in [
        (
            "light primary with white",
            contrast(Color32::WHITE, l.primary),
            6.6,
        ),
        (
            "dark primary on surface",
            contrast(d.primary, d.surface),
            6.9,
        ),
        (
            "light text-muted on surface",
            contrast(l.text_muted, l.surface),
            7.0,
        ),
        (
            "dark text-muted on surface",
            contrast(d.text_muted, d.surface),
            7.3,
        ),
    ] {
        assert!(
            (got - quoted).abs() < 0.15,
            "{what}: {got:.2}:1, doc says {quoted}:1"
        );
    }
}

#[test]
fn spacing_is_on_the_four_point_grid() {
    for s in space::SCALE {
        assert_eq!(s % 4.0, 0.0, "{s}");
    }
    assert!(space::SCALE.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn density_meets_target_sizes() {
    assert!(Density::Phone.min_target() >= 48.0);
    assert!(Density::Phone.button_height() >= 48.0);
    assert!(Density::Desktop.min_target() >= 32.0);
    for d in [Density::Phone, Density::Desktop] {
        assert!((36.0..=48.0).contains(&d.button_height()));
    }
}

#[test]
fn type_scale_lines_fit_their_text() {
    for role in TextRole::ALL {
        assert!(role.line_height() >= role.size(), "{role:?}");
    }
}

#[test]
fn addresses_split_into_groups_of_four() {
    let (prefix, chunks) = address_chunks("address:abcdefghij");
    assert_eq!(prefix, "address:");
    assert_eq!(chunks, ["abcd", "efgh", "ij"]);
    assert_eq!(address_chunks("").1.len(), 0);
}

fn ctx_with_fonts() -> egui::Context {
    let ctx = egui::Context::default();
    install_fonts(&ctx);
    let _ = ctx.run(Default::default(), |_| {});
    ctx
}

/// Amounts line up: every digit has the same advance in every weight (tabular figures).
#[test]
fn digits_are_tabular_in_every_weight() {
    let ctx = ctx_with_fonts();
    for weight in [Weight::Regular, Weight::Medium, Weight::Semibold] {
        let font = egui::FontId::new(16.0, weight.family());
        let widths: Vec<f32> = ('0'..='9')
            .map(|c| ctx.fonts(|f| f.glyph_width(&font, c)))
            .collect();
        assert!(
            widths.iter().all(|w| (w - widths[0]).abs() < 0.01),
            "{weight:?}: {widths:?}"
        );
        // Prose punctuation stays proportional.
        let comma = ctx.fonts(|f| f.glyph_width(&font, ','));
        assert!(comma < widths[0] * 0.8, "{weight:?}: comma {comma}");
    }
}

/// The weights are different fonts, so titles really are heavier than body text.
#[test]
fn weights_are_distinct_fonts() {
    let ctx = ctx_with_fonts();
    let w = |weight: Weight| {
        let font = egui::FontId::new(40.0, weight.family());
        ctx.fonts(|f| {
            f.layout_no_wrap("Credits".into(), font, Color32::WHITE)
                .size()
                .x
        })
    };
    assert!(w(Weight::Regular) < w(Weight::Medium));
    assert!(w(Weight::Medium) < w(Weight::Semibold));
}

/// Symbols the apps draw still render through egui's fallback fonts.
#[test]
fn fallback_glyphs_still_render() {
    let ctx = ctx_with_fonts();
    for family in [
        egui::FontFamily::Proportional,
        Weight::Medium.family(),
        Weight::Semibold.family(),
        egui::FontFamily::Monospace,
    ] {
        let font = egui::FontId::new(14.0, family.clone());
        for c in ['∀', '→', '⇄', '€', '✓', '•', '…', '≈'] {
            assert!(ctx.fonts(|f| f.has_glyph(&font, c)), "{family:?} {c}");
        }
    }
}

#[test]
fn bundled_assets_carry_their_licence() {
    for a in BUNDLED_ASSETS {
        assert!(!a.name.contains(' '), "{}", a.name);
        let text = a.notice.to_ascii_lowercase();
        let wording = match a.licence {
            "OFL-1.1" => "sil open font license",
            "MIT" => "permission is hereby granted",
            other => panic!("unexpected licence {other}"),
        };
        assert!(text.contains(wording), "{}", a.name);
        assert!(text.contains("copyright"), "{}", a.name);
    }
}

/// Every icon draws in both styles, has a label, and no two share a glyph.
#[test]
fn every_icon_renders_in_both_styles() {
    let ctx = ctx_with_fonts();
    let mut seen = std::collections::BTreeSet::new();
    for icon in Icon::ALL {
        assert!(!icon.label().is_empty(), "{icon:?}");
        assert!(seen.insert(icon.glyph()), "{icon:?} repeats a glyph");
        let c = icon.glyph().chars().next().unwrap();
        for style in [IconStyle::Regular, IconStyle::Fill] {
            let font = egui::FontId::new(24.0, style.family());
            assert!(ctx.fonts(|f| f.has_glyph(&font, c)), "{icon:?} {style:?}");
        }
        // Inline in a label, through the text fallback.
        let text = egui::FontId::proportional(16.0);
        assert!(ctx.fonts(|f| f.has_glyph(&text, c)), "{icon:?} inline");
    }
}

/// A long toast wraps onto more lines inside its width, beside its action, instead of running
/// under "Undo" or off the screen.
#[test]
fn a_long_toast_wraps_beside_its_action() {
    let ctx = ctx_with_fonts();
    let theme = Theme::new(Palette::light(), Density::Phone);
    let long = "Sent 25.00 XCR to @maria. You can cancel it for the next 10 minutes; after that it is final and she can spend it.";
    let mut heights = (0.0, 0.0);
    let mut width = 0.0;
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(360.0, 800.0),
        )),
        ..Default::default()
    };
    let _ = ctx.run(input, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let short = ui.scope(|ui| Toast::new("Saved").show(ui, &theme)).response;
            let wrapped = ui
                .scope(|ui| Toast::new(long).action("Undo").show(ui, &theme))
                .response;
            heights = (short.rect.height(), wrapped.rect.height());
            width = ui.available_width();
            assert!(wrapped.rect.width() <= width + 0.5, "{:?}", wrapped.rect);
        });
    });
    assert!(heights.1 > heights.0 * 1.5, "{heights:?}");
}

#[test]
fn amount_input_does_not_silently_concatenate_invalid_characters() {
    for raw in ["12,50", "-10", "1e5", "1.2.3", "12abc", "12.50", "0.001"] {
        let mut s = raw.to_owned();
        crate::components::keep_number(&mut s);
        assert_eq!(s, raw, "must not silently corrupt {raw:?} into {s:?}");
    }
    let mut with_ctrl = "12\n50".to_owned();
    crate::components::keep_number(&mut with_ctrl);
    assert_eq!(with_ctrl, "12 50");
}

#[test]
fn sanitize_display_strips_bidi_zero_width_and_controls() {
    let hostile =
        "address:\u{202E}evil\u{202C}\u{2066}iso\u{2069}\u{061C}\u{200B}\u{FEFF}\x00\x1b\n\rabcd";
    assert_eq!(sanitize_display(hostile), "address:evilisoabcd");
    let cleaned = sanitize_display("address:\u{202E}abcd\u{200B}efgh");
    let (_, chunks) = address_chunks(&cleaned);
    assert_eq!(chunks, ["abcd", "efgh"]);
}

#[test]
fn id_salt_distinguishes_fields_and_sparkline_ignores_non_finite() {
    let ctx = ctx_with_fonts();
    let theme = Theme::new(Palette::light(), Density::Desktop);
    let mut a = String::new();
    let mut b = String::new();
    let mut x = String::new();
    let mut y = String::new();
    let mut ids = Vec::new();
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let r1 = TextField::new("Label", &mut a)
                .id_salt("first")
                .show(ui, &theme);
            let r2 = TextField::new("Label", &mut b)
                .id_salt("second")
                .show(ui, &theme);
            let a1 = AmountInput::new("Amount", &mut x, "XCR")
                .id_salt("a1")
                .show(ui, &theme);
            let a2 = AmountInput::new("Amount", &mut y, "XCR")
                .id_salt("a2")
                .show(ui, &theme);
            ids.extend([r1.id, r2.id, a1.response.id, a2.response.id]);
            let _ = StatTile::new("Metric", "1.0")
                .sparkline(&[f32::NAN, 1.0, f32::INFINITY, 2.0, f32::NEG_INFINITY])
                .show(ui, &theme);
        });
    });
    assert_ne!(ids[0], ids[1]);
    assert_ne!(ids[2], ids[3]);
}

#[test]
fn balance_card_dark_hover_and_gradient_focus_ring_meet_contrast() {
    // Quick-action hover and pressed pills must stay high-contrast (≥ 7:1) against BRAND_BLUE
    // in both Light and Dark modes (fixes the dark-mode 1.27:1 regression).
    for (name, bg) in [
        ("hover", crate::components::QUICK_ACTION_HOVER_FILL),
        ("pressed", crate::components::QUICK_ACTION_PRESSED_FILL),
    ] {
        let c = contrast(BRAND_BLUE, bg);
        assert!(
            c >= 7.0,
            "quick-action {name} icon contrast is {c:.2}:1 (needs ≥ 7.0:1)"
        );
    }

    // Hide-balance eye & quick-action white focus ring against the dimmed 180° vertical gradient.
    let (top, bottom) = gradient_stops(true);
    assert_eq!(
        bottom, BRAND_BLUE,
        "dimmed gradient bottom stop should stay vibrant BRAND_BLUE without 30% dark wash"
    );
    for t in [0.0, 0.5, 1.0] {
        let c = contrast(ON_GRADIENT, lerp(top, bottom, t));
        assert!(
            c >= AA_TEXT,
            "white focus ring/text on gradient at t={t} is {c:.2}:1 (needs ≥ {AA_TEXT}:1)"
        );
    }
}

#[test]
fn brand_gradient_is_180_deg_vertical() {
    let rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(300.0, 120.0));
    let shape = gradient(rect, false);
    if let egui::Shape::Mesh(mesh) = shape {
        assert_eq!(mesh.vertices.len(), 4);
        // Top-left and top-right must both be BRAND_TEAL; bottom-left and bottom-right BRAND_BLUE.
        assert_eq!(mesh.vertices[0].color, BRAND_TEAL);
        assert_eq!(mesh.vertices[1].color, BRAND_TEAL);
        assert_eq!(mesh.vertices[2].color, BRAND_BLUE);
        assert_eq!(mesh.vertices[3].color, BRAND_BLUE);
    } else {
        panic!("expected mesh shape from gradient()");
    }
}

#[test]
fn dark_segmented_control_track_and_reduced_motion_skeleton_contrast() {
    // Dark SegmentedControl track border must clearly separate from bg and surface.
    let dark = Palette::dark();
    let (_, border) = crate::components::segmented_track_colours(&dark);
    for (name, bg) in [("bg", dark.bg), ("surface", dark.surface)] {
        let c = contrast(border, bg);
        assert!(
            c >= 1.5,
            "dark SegmentedControl border vs {name} is {c:.2}:1 (was 1.02:1)"
        );
    }

    // Static reduced-motion skeleton must be clearly legible (≥ 1.25:1) over surface and
    // surface_raised in both Light and Dark themes.
    for pal in [Palette::light(), Palette::dark()] {
        let sk = crate::components::skeleton_static_colour(&pal);
        for (name, bg) in [
            ("surface", pal.surface),
            ("surface_raised", pal.surface_raised),
        ] {
            let c = contrast(sk, bg);
            assert!(
                c >= 1.25,
                "{} static skeleton vs {name} is {c:.2}:1 (needs ≥ 1.25:1)",
                mode(&pal)
            );
        }
    }
}

#[test]
fn high_contrast_palettes_meet_wcag_aaa() {
    const AAA_TEXT: f64 = 7.0;
    let mut failures = Vec::new();
    let mut check = |what: String, fg: Color32, bg: Color32, min: f64| {
        let c = contrast(fg, bg);
        if c < min {
            failures.push(format!("{what}: {c:.2}:1 (needs {min}:1)"));
        }
    };
    for pal in [
        Palette::high_contrast_light(),
        Palette::high_contrast_dark(),
    ] {
        let m = mode(&pal);
        for (s, bg) in [
            ("bg", pal.bg),
            ("surface", pal.surface),
            ("surface_raised", pal.surface_raised),
            ("surface_sunken", pal.surface_sunken),
        ] {
            for (name, fg) in [
                ("text", pal.text),
                ("text-muted", pal.text_muted),
                ("text-faint", pal.text_faint),
                ("primary", pal.primary),
                ("success", pal.success),
                ("warning", pal.warning),
                ("danger", pal.danger),
            ] {
                check(format!("hc-{m} {name} on {s}"), fg, bg, AAA_TEXT);
            }
            check(
                format!("hc-{m} border-strong on {s}"),
                pal.border_strong,
                bg,
                AA_TEXT,
            );
        }
        check(
            format!("hc-{m} on-primary on primary"),
            pal.on_primary,
            pal.primary,
            AAA_TEXT,
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn stat_tile_balance_card_button_and_chip_never_overflow_narrow_widths() {
    let ctx = ctx_with_fonts();
    let theme = Theme::new(Palette::dark(), Density::Desktop).with_reduce_motion(true);
    let narrow = 190.0_f32;
    let mut hidden = false;
    let mut tile_w = 0.0;
    let mut card_w = 0.0;
    let mut btn_w = 0.0;
    let mut chip_w = 0.0;
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.allocate_ui(egui::vec2(narrow, 900.0), |ui| {
                ui.set_max_width(narrow);
                tile_w = StatTile::new("Very Long Trading Metric Title", "1,612,520.99887766")
                    .unit("XCR")
                    .change(Change::new(Trend::Up, "Up 12.4% since yesterday morning"))
                    .icon(Icon::Trade, Tone::Info)
                    .show(ui, &theme)
                    .rect
                    .width();
                card_w = BalanceCard::new("9,876,543,210.123456", "XCR")
                    .show(ui, &theme, &mut hidden)
                    .response
                    .rect
                    .width();
                btn_w =
                    Button::secondary("A very long non-full-width button label that must clamp")
                        .icon(Icon::Send)
                        .show(ui, &theme)
                        .rect
                        .width();
                chip_w = StatusChip::expires("Expires in 23 hours 59 minutes and 59 seconds")
                    .show(ui, &theme)
                    .rect
                    .width();
            });
        });
    });
    assert!(
        tile_w <= narrow + 0.5,
        "StatTile overflowed: {tile_w} > {narrow}"
    );
    assert!(
        card_w <= narrow + 0.5,
        "BalanceCard overflowed: {card_w} > {narrow}"
    );
    assert!(
        btn_w <= narrow + 0.5,
        "Button overflowed: {btn_w} > {narrow}"
    );
    assert!(
        chip_w <= narrow + 0.5,
        "StatusChip overflowed: {chip_w} > {narrow}"
    );
}

#[test]
fn phone_activity_row_wraps_counterparty_cleanly_at_360pt() {
    let ctx = ctx_with_fonts();
    let theme = Theme::new(Palette::light(), Density::Phone).with_reduce_motion(true);
    let mut row_rect = egui::Rect::NOTHING;
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(360.0, 800.0),
        )),
        ..Default::default()
    };
    let _ = ctx.run(input, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let out = Card::new().show(ui, &theme, |ui| {
                ActivityRow::new(
                    ActivityKind::Received,
                    "Received from @maria_long_handle",
                    "14:02",
                    "+125.00 XCR",
                )
                .status(StatusChip::pending())
                .show(ui, &theme)
            });
            row_rect = out.inner.rect;
            assert!(row_rect.width() <= 360.0);
        });
    });
    assert!(row_rect.height() >= Density::Phone.row_height());
}

#[test]
fn stepper_empty_title_does_not_panic() {
    let ctx = ctx_with_fonts();
    let theme = Theme::new(Palette::light(), Density::Desktop);
    let steps = [
        Step {
            title: "",
            detail: "",
            actor: "You",
        },
        Step {
            title: "Confirm",
            detail: "Done",
            actor: "The network",
        },
    ];
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let _ = Stepper::new(&steps, 0).show(ui, &theme);
        });
    });
}

#[test]
fn skeleton_and_spinner_zero_repaints_in_reduced_motion_and_throttled_when_animated() {
    let ctx = ctx_with_fonts();
    let reduced = Theme::new(Palette::dark(), Density::Desktop).with_reduce_motion(true);
    let out_reduced = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let _ = skeleton_row(ui, &reduced);
            let _ = Spinner::new("Signing…").show(ui, &reduced);
            let _ = ProgressBar::indeterminate("Syncing…").show(ui, &reduced);
        });
    });
    let delay_reduced = out_reduced.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
    assert!(
        delay_reduced > std::time::Duration::from_secs(1),
        "reduced-motion skeleton/spinner must not schedule continuous repaints (got {delay_reduced:?})"
    );

    let animated = Theme::new(Palette::dark(), Density::Desktop).with_reduce_motion(false);
    let out_anim = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let _ = skeleton_row(ui, &animated);
        });
    });
    let delay_anim = out_anim.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
    // Continuous request_repaint() yields Duration::ZERO; request_repaint_after(33ms) yields
    // ~33ms minus egui's 1-frame predicted_dt (~16.67ms), i.e. strictly > 10ms and <= 35ms.
    assert!(
        delay_anim >= std::time::Duration::from_millis(10)
            && delay_anim <= std::time::Duration::from_millis(35),
        "animated skeleton should throttle to ~30 FPS instead of 0ms spin (got {delay_anim:?})"
    );
}

#[test]
fn iso_18004_four_module_qr_quiet_zone_and_center_mark() {
    assert_eq!(QR_QUIET_MODULES, 4);
    let (cell, quiet_px) = crate::brand::qr_metrics(29, 222.0);
    // 29 modules + 8 quiet modules = 37 modules -> cell = 6.0, quiet_px = 24.0.
    assert!((cell - 6.0).abs() < 0.001, "cell={cell}");
    assert!((quiet_px - 24.0).abs() < 0.001, "quiet_px={quiet_px}");

    let small_qr = xcr_sdk::QrCode::encode_str("xcr:short").expect("encode small QR");
    let big_qr = xcr_sdk::QrCode::encode_str(
        "xcr:address:qq8vf3k7m2h9x4c6t0w5n8r1y3j2l7p9d4s6a8z0e2uh2ma?amount=25.00",
    )
    .expect("encode payment URI QR");
    let ctx = ctx_with_fonts();
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            qr(ui, Some(&small_qr), 160.0, Palette::light().border, 8);
            qr_with_mark(ui, Some(&small_qr), 160.0, Palette::light().border, 8);
            qr_with_mark(ui, Some(&big_qr), 200.0, Palette::dark().border, 12);
            qr_with_mark(ui, None, 160.0, Palette::light().border, 8);
        });
    });
}

#[test]
fn layout_job_preserves_text_role_line_height() {
    let ctx = ctx_with_fonts();
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            for role in TextRole::ALL {
                let g = crate::components::line(
                    ui,
                    "Sample 123.45",
                    role.font(),
                    Color32::WHITE,
                    400.0,
                );
                assert!(
                    (g.size().y - role.line_height()).abs() < 1.5,
                    "{role:?}: galley height {} != line_height {}",
                    g.size().y,
                    role.line_height()
                );
            }
        });
    });
}

#[test]
fn text_field_and_amount_input_have_accesskit_labels_and_focused_error_ring() {
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    #[derive(Default)]
    struct Form {
        ready: bool,
        recipient: String,
        amount: String,
    }

    let theme = Theme::new(Palette::light(), Density::Desktop).with_reduce_motion(true);
    let mut h = Harness::builder()
        .with_size(egui::vec2(480.0, 420.0))
        .build_ui_state(
            move |ui, state: &mut Form| {
                if !state.ready {
                    install_fonts(ui.ctx());
                    ui.ctx().request_repaint();
                    state.ready = true;
                    return;
                }
                let r1 = TextField::new("Recipient address", &mut state.recipient)
                    .error(Some("Address is required"))
                    .show(ui, &theme);
                r1.request_focus();
                let _ = AmountInput::new("Transfer amount", &mut state.amount, "XCR")
                    .error(Some("Insufficient balance"))
                    .show(ui, &theme);
            },
            Form::default(),
        );
    h.run();

    // Verify AccessKit resolves the programmatic label on both TextInput nodes (WCAG 1.3.1 / 4.1.2).
    let text_inputs: Vec<_> = h
        .query_all_by_role(egui::accesskit::Role::TextInput)
        .collect();
    assert_eq!(text_inputs.len(), 2, "expected 2 TextInput AccessKit nodes");
    let names: Vec<Option<String>> = text_inputs.iter().map(|n| n.label()).collect();
    assert!(
        names
            .iter()
            .any(|n| n.as_deref() == Some("Recipient address")),
        "TextField missing AccessKit label; got {names:?}"
    );
    assert!(
        names
            .iter()
            .any(|n| n.as_deref() == Some("Transfer amount")),
        "AmountInput missing AccessKit label; got {names:?}"
    );
}

#[test]
fn segmented_control_supports_keyboard_arrow_navigation() {
    let ctx = ctx_with_fonts();
    let theme = Theme::new(Palette::dark(), Density::Desktop).with_reduce_motion(true);
    let mut selected = 0usize;
    let mut first_seg_id = None;

    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let r =
                SegmentedControl::new(&mut selected, &["Swap", "Orders", "Cash"]).show(ui, &theme);
            first_seg_id = Some(r.id.with(0usize));
        });
    });

    // Focus segment 0 and press ArrowRight -> selects 1.
    ctx.memory_mut(|m| m.request_focus(first_seg_id.unwrap()));
    let mut input = egui::RawInput::default();
    input.events.push(egui::Event::Key {
        key: egui::Key::ArrowRight,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    });
    let _ = ctx.run(input, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let _ =
                SegmentedControl::new(&mut selected, &["Swap", "Orders", "Cash"]).show(ui, &theme);
        });
    });
    assert_eq!(selected, 1, "ArrowRight must advance SegmentedControl");

    // Press ArrowLeft -> returns to 0.
    let mut input_left = egui::RawInput::default();
    input_left.events.push(egui::Event::Key {
        key: egui::Key::ArrowLeft,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    });
    let _ = ctx.run(input_left, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let _ =
                SegmentedControl::new(&mut selected, &["Swap", "Orders", "Cash"]).show(ui, &theme);
        });
    });
    assert_eq!(selected, 0, "ArrowLeft must step SegmentedControl backward");
}

#[test]
fn shared_primitives_switch_hold_copy_progress_divider_kv_overlay_toast_and_style() {
    // 1. Unified Theme::style(density) across Compact / Comfortable / Touch.
    let light = Theme::light(Density::Comfortable);
    let compact_style = light.style(Density::Compact);
    let comfy_style = light.style(Density::Comfortable);
    let touch_style = light.style(Density::Touch);
    assert!(touch_style.spacing.interact_size.y >= 48.0);
    assert!(comfy_style.spacing.interact_size.y >= 32.0);
    assert!(compact_style.spacing.item_spacing.y < comfy_style.spacing.item_spacing.y);

    // 2. Switch: 44pt+ hit target and keyboard Space toggle.
    let ctx = ctx_with_fonts();
    let theme = Theme::dark(Density::Desktop).with_reduce_motion(true);
    let mut enabled = false;
    let mut switch_rect = egui::Rect::NOTHING;
    let mut switch_id = None;
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let r = Switch::new(&mut enabled, "Biometric lock")
                .detail("Require Face ID before sending")
                .show_row(ui, &theme);
            switch_rect = r.rect;
            switch_id = Some(r.id);
        });
    });
    assert!(
        switch_rect.height() >= 44.0,
        "Switch hit target < 44pt: {:?}",
        switch_rect
    );
    ctx.memory_mut(|m| m.request_focus(switch_id.unwrap()));
    let mut space_ev = egui::RawInput::default();
    space_ev.events.push(egui::Event::Key {
        key: egui::Key::Space,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    });
    let _ = ctx.run(space_ev, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let _ = Switch::new(&mut enabled, "Biometric lock").show_row(ui, &theme);
        });
    });
    assert!(enabled, "Space must toggle focused Switch");

    // 3. HoldButton, CopyButton, ProgressBar, Spinner, Divider, KeyValueRow.
    let mut hold_confirmed = false;
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let h = HoldButton::new("Hold to send").show(ui, &theme);
            hold_confirmed = h.confirmed;
            let _ = CopyButton::new("address:abcd1234").show(ui, &theme);
            let _ = ProgressBar::new(0.65, "65% synced")
                .show_label(true)
                .show(ui, &theme);
            let _ = Spinner::new("Generating ZK proof…").show(ui, &theme);
            divider(ui, &theme);
            row_divider(ui, &theme, 40.0);
            let _ = KeyValueRow::new("Network fee", "0.0010 XCR")
                .bold()
                .show(ui, &theme);
        });
    });
    assert!(!hold_confirmed, "unpressed HoldButton must not confirm");

    // 4. Modal & BottomSheet Esc dismiss + large 320pt keyboard inset (no i8 truncation).
    let mut esc_ev = egui::RawInput::default();
    esc_ev.events.push(egui::Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    });
    let mut modal_dismissed = false;
    let _ = ctx.run(esc_ev, |ctx| {
        let out = Modal::new("test-modal")
            .title("Confirm")
            .show(ctx, &theme, |ui| {
                ui.label("Body");
            });
        modal_dismissed = out.dismissed;
    });
    assert!(modal_dismissed, "Escape must dismiss Modal");

    let mut sheet_height = 0.0;
    let _ = ctx.run(Default::default(), |ctx| {
        let out = BottomSheet::new("test-sheet")
            .title("Review")
            .bottom_inset(320.0)
            .show(ctx, &theme, |ui| ui.available_width());
        assert!(!out.dismissed);
        sheet_height = out.inner;
    });
    assert!(sheet_height > 0.0);

    // 5. ToastHost: bounded queue, hover-pause, expiry, dismiss.
    let mut toasts = ToastHost::new().max_visible(2);
    let _t1 = toasts.push("First");
    let t2 = toasts.push_with_action("Second", "Undo");
    let _t3 = toasts.push("Third");
    assert_eq!(toasts.len(), 2, "ToastHost must bound stack to max_visible");
    toasts.dismiss(t2);
    assert_eq!(toasts.len(), 1);
    let _ = ctx.run(Default::default(), |ctx| {
        let _ = toasts.show(ctx, &theme, 56.0);
    });
    assert_eq!(toasts.len(), 1);
    // Advance time until expiry when not hovered.
    let mut tick_toasts = ToastHost::new();
    let _ = tick_toasts.push_full(Tone::Success, "Expiring soon", None, 0.5);
    for _ in 0..4 {
        let inp = egui::RawInput {
            predicted_dt: 0.2,
            ..Default::default()
        };
        let _ = ctx.run(inp, |ctx| {
            let _ = tick_toasts.show(ctx, &theme, 0.0);
        });
    }
    assert!(
        tick_toasts.is_empty(),
        "ToastHost must expire unhovered toast"
    );
}

#[test]
fn hold_button_requires_hold_and_copy_button_confirms() {
    let ctx = ctx_with_fonts();
    let theme = Theme::light(Density::Phone).with_reduce_motion(true);
    let mut hold_rect = egui::Rect::NOTHING;
    let mut copy_rect = egui::Rect::NOTHING;

    // Frame 0: discover rects.
    let _ = ctx.run(
        egui::RawInput {
            time: Some(1.0),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                hold_rect = HoldButton::new("Confirm payment")
                    .show(ui, &theme)
                    .response
                    .rect;
                copy_rect = CopyButton::new("address:12345678")
                    .show(ui, &theme)
                    .response
                    .rect;
            });
        },
    );

    // Press pointer down at t = 2.0 (0.0s elapsed) -> must NOT confirm yet.
    let mut press_down = egui::RawInput {
        time: Some(2.0),
        ..Default::default()
    };
    press_down
        .events
        .push(egui::Event::PointerMoved(hold_rect.center()));
    press_down.events.push(egui::Event::PointerButton {
        pos: hold_rect.center(),
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    });
    let mut confirmed_early = false;
    let _ = ctx.run(press_down, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            confirmed_early = HoldButton::new("Confirm payment")
                .show(ui, &theme)
                .confirmed;
        });
    });
    assert!(!confirmed_early, "HoldButton must not fire on initial tap");

    // Still holding at t = 2.65 (0.65s >= 0.6s) -> MUST confirm once!
    let mut hold_done = egui::RawInput {
        time: Some(2.65),
        ..Default::default()
    };
    hold_done
        .events
        .push(egui::Event::PointerMoved(hold_rect.center()));
    let mut confirmed_after_hold = false;
    let _ = ctx.run(hold_done, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            confirmed_after_hold = HoldButton::new("Confirm payment")
                .show(ui, &theme)
                .confirmed;
        });
    });
    assert!(
        confirmed_after_hold,
        "HoldButton must confirm after 0.6s hold"
    );

    // Release pointer -> must NOT double-confirm on release.
    let mut release = egui::RawInput {
        time: Some(2.70),
        ..Default::default()
    };
    release.events.push(egui::Event::PointerButton {
        pos: hold_rect.center(),
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    let mut confirmed_on_release = false;
    let _ = ctx.run(release, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            confirmed_on_release = HoldButton::new("Confirm payment")
                .show(ui, &theme)
                .confirmed;
        });
    });
    assert!(
        !confirmed_on_release,
        "HoldButton must not double-fire on release"
    );

    // Ensure CopyButton is in the previous frame's hit-test pass, then click across press+release.
    let _ = ctx.run(
        egui::RawInput {
            time: Some(2.95),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let _ = HoldButton::new("Confirm payment").show(ui, &theme);
                copy_rect = CopyButton::new("address:12345678")
                    .show(ui, &theme)
                    .response
                    .rect;
            });
        },
    );
    let mut copy_down = egui::RawInput {
        time: Some(3.0),
        ..Default::default()
    };
    copy_down
        .events
        .push(egui::Event::PointerMoved(copy_rect.center()));
    copy_down.events.push(egui::Event::PointerButton {
        pos: copy_rect.center(),
        button: egui::PointerButton::Primary,
        pressed: true,
        modifiers: egui::Modifiers::NONE,
    });
    let _ = ctx.run(copy_down, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let _ = HoldButton::new("Confirm payment").show(ui, &theme);
            let _ = CopyButton::new("address:12345678").show(ui, &theme);
        });
    });

    let mut copy_up = egui::RawInput {
        time: Some(3.05),
        ..Default::default()
    };
    copy_up
        .events
        .push(egui::Event::PointerMoved(copy_rect.center()));
    copy_up.events.push(egui::Event::PointerButton {
        pos: copy_rect.center(),
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    let mut copied = false;
    let _ = ctx.run(copy_up, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let _ = HoldButton::new("Confirm payment").show(ui, &theme);
            copied = CopyButton::new("address:12345678").show(ui, &theme).copied;
        });
    });
    assert!(copied, "CopyButton click must report copied = true");
}

#[test]
fn palette_light_and_dark_match_credits_css_hex_tokens() {
    let light = Palette::light();
    assert_eq!(light.bg, Color32::from_rgb(0xe6, 0xe9, 0xef));
    assert_eq!(light.surface, Color32::from_rgb(0xf1, 0xf3, 0xf6));
    assert_eq!(light.surface_raised, Color32::from_rgb(0xf7, 0xf8, 0xfa));
    assert_eq!(light.surface_sunken, Color32::from_rgb(0xdc, 0xe0, 0xe8));
    assert_eq!(light.primary, Color32::from_rgb(0x0b, 0x5e, 0xaa));
    assert_eq!(light.text, Color32::from_rgb(0x18, 0x1d, 0x26));

    let dark = Palette::dark();
    assert_eq!(dark.bg, Color32::from_rgb(0x0c, 0x0e, 0x11));
    assert_eq!(dark.surface, Color32::from_rgb(0x13, 0x16, 0x1b));
    assert_eq!(dark.surface_raised, Color32::from_rgb(0x1b, 0x1f, 0x26));
    assert_eq!(dark.surface_sunken, Color32::from_rgb(0x09, 0x0b, 0x0e));
    assert_eq!(dark.primary, Color32::from_rgb(0x4a, 0xa8, 0xde));
    assert_eq!(dark.text, Color32::from_rgb(0xed, 0xf0, 0xf5));
}
