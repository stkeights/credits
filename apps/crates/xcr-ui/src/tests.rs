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
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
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
            6.6,
        ),
        (
            "light text-muted on surface",
            contrast(l.text_muted, l.surface),
            5.8,
        ),
        (
            "dark text-muted on surface",
            contrast(d.text_muted, d.surface),
            7.2,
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
