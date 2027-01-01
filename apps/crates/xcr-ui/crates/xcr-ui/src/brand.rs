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

//! Brand drawing: the gradient, the Credits mark, QR codes, token colours and address groups.

use egui::{
    Align2, Color32, CornerRadius, FontId, Mesh, Pos2, Rect, Response, RichText, Sense, Stroke,
    StrokeKind, Ui, Vec2,
};

use crate::tokens::{BRAND_BLUE, BRAND_TEAL, Palette, space};

/// Linear blend between two colours.
pub fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// How much of [`BRAND_TEAL`] remains when `dim` is set on [`gradient`]: matches
/// `credits.css`'s `--brand-hero-gradient` subtle 18% navy top scrim (`rgba(6, 22, 42, 0.18)`)
/// so small white text passes WCAG AA (≥ 4.5:1) without a muddy 30% dark wash.
pub const GRADIENT_DIM: f32 = 0.82;

/// The subtle navy scrim colour (`#06162a`) from `credits.css` `--brand-hero-gradient`.
const HERO_SCRIM: Color32 = Color32::from_rgb(0x06, 0x16, 0x2a);

/// The gradient's two stops (`#1888b8` top → `#094d8e` bottom). When `dim` is set for small
/// white text surfaces (such as the balance card), the top teal stop is gently tempered with
/// the `credits.css` hero scrim (`#15739e`, 5.28:1 with white) while the bottom stays vibrant
/// `#094d8e` (8.55:1 with white).
pub fn gradient_stops(dim: bool) -> (Color32, Color32) {
    if dim {
        (lerp(HERO_SCRIM, BRAND_TEAL, GRADIENT_DIM), BRAND_BLUE)
    } else {
        (BRAND_TEAL, BRAND_BLUE)
    }
}

/// `brand-gradient` filling `rect`: 180° vertical, teal (`#1888b8`) at the top to blue
/// (`#094d8e`) at the bottom, matching `credits.css` `--brand-gradient`. `dim` applies the
/// subtle top hero scrim for surfaces carrying small white text.
pub fn gradient(rect: Rect, dim: bool) -> egui::Shape {
    let (teal, blue) = gradient_stops(dim);
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), teal);
    mesh.colored_vertex(rect.right_top(), teal);
    mesh.colored_vertex(rect.right_bottom(), blue);
    mesh.colored_vertex(rect.left_bottom(), blue);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    egui::Shape::mesh(mesh)
}

/// [`gradient`] with rounded corners, for cards: a 180° vertical fan mesh over the rounded
/// outline.
pub fn gradient_rounded(rect: Rect, corner: u8, dim: bool) -> egui::Shape {
    let (teal, blue) = gradient_stops(dim);
    let r = f32::from(corner)
        .min(rect.width() / 2.0)
        .min(rect.height() / 2.0);
    // A fan of vertices around the rounded outline, each coloured by its 180° vertical position.
    let h = rect.height().max(1.0);
    let colour_at = |p: Pos2| lerp(teal, blue, ((p.y - rect.top()) / h).clamp(0.0, 1.0));
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.center(), colour_at(rect.center()));
    let corners = [
        (rect.right_bottom() - Vec2::splat(r), 0.0),
        (
            Pos2::new(rect.left() + r, rect.bottom() - r),
            std::f32::consts::FRAC_PI_2,
        ),
        (rect.left_top() + Vec2::splat(r), std::f32::consts::PI),
        (
            Pos2::new(rect.right() - r, rect.top() + r),
            std::f32::consts::PI * 1.5,
        ),
    ];
    let steps = 8;
    for (c, start) in corners {
        for i in 0..=steps {
            let a = start + i as f32 / steps as f32 * std::f32::consts::FRAC_PI_2;
            let p = c + Vec2::angled(a) * r;
            mesh.colored_vertex(p, colour_at(p));
        }
    }
    let n = mesh.vertices.len() as u32;
    for i in 1..n - 1 {
        mesh.add_triangle(0, i, i + 1);
    }
    mesh.add_triangle(0, n - 1, 1);
    egui::Shape::mesh(mesh)
}

/// A circle filled with the 180° vertical brand gradient, e.g. behind the logo in a list.
pub fn gradient_circle(rect: Rect) -> egui::Shape {
    let mut mesh = Mesh::default();
    let c = rect.center();
    let r = rect.width() / 2.0;
    let h = rect.height().max(1.0);
    mesh.colored_vertex(c, lerp(BRAND_TEAL, BRAND_BLUE, 0.5));
    let n = 32;
    for i in 0..=n {
        let a = i as f32 / n as f32 * std::f32::consts::TAU;
        let p = c + Vec2::angled(a) * r;
        let t = ((p.y - rect.top()) / h).clamp(0.0, 1.0);
        mesh.colored_vertex(p, lerp(BRAND_TEAL, BRAND_BLUE, t));
        if i > 0 {
            mesh.add_triangle(0, i, i + 1);
        }
    }
    egui::Shape::mesh(mesh)
}

/// The Credits symbol, the Double-Bar V, alone in one colour: the same geometry as in the
/// mark, filling `rect` (square) the way `assets/brand/credit-symbol.svg` fills its canvas.
pub fn paint_logo(p: &egui::Painter, rect: Rect, color: Color32) {
    // `credit-symbol.svg` frames the symbol in an 88-unit square centred on (160, 138).
    let u = rect.width().min(rect.height()) / 88.0;
    let c = rect.center();
    let at =
        |(x, y): (f32, f32)| Pos2::new(c.x + (x - 160.0) * u * MARK_STRETCH, c.y + (y - 138.0) * u);
    paint_symbol(p, at, u, color);
}

/// A point on a cubic Bézier curve.
fn cubic(p0: (f32, f32), p1: (f32, f32), p2: (f32, f32), p3: (f32, f32), t: f32) -> (f32, f32) {
    let u = 1.0 - t;
    let (a, b, c, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
    (
        a * p0.0 + b * p1.0 + c * p2.0 + d * p3.0,
        a * p0.1 + b * p1.1 + c * p2.1 + d * p3.1,
    )
}

/// A shield outline in the mark's 320 × 280 design space (`assets/brand/credits-mark.svg`):
/// top point, flat shoulders, straight sides, curved base.
fn shield_outline(top: f32, half_w: f32, shoulder: f32, side: f32, bottom: f32) -> Vec<(f32, f32)> {
    let (cx, l, r) = (160.0, 160.0 - half_w, 160.0 + half_w);
    let mut pts = vec![(cx, top), (r, top + shoulder), (r, top + shoulder + side)];
    let start_y = top + shoulder + side;
    let depth = bottom - start_y;
    // The SVG's `c0 52 -34 88 -78 102` scaled to this shield's size.
    let k = depth / 102.0;
    let kx = half_w / 78.0;
    const STEPS: usize = 12;
    for i in 1..=STEPS {
        let t = i as f32 / STEPS as f32;
        pts.push(cubic(
            (r, start_y),
            (r, start_y + 52.0 * k),
            (r - 34.0 * kx, start_y + 88.0 * k),
            (cx, bottom),
            t,
        ));
    }
    for i in 1..=STEPS {
        let t = i as f32 / STEPS as f32;
        pts.push(cubic(
            (cx, bottom),
            (l + 34.0 * kx, start_y + 88.0 * k),
            (l, start_y + 52.0 * k),
            (l, start_y),
            t,
        ));
    }
    pts.push((l, top + shoulder));
    pts
}

/// How much the mark is stretched sideways (190 / 158): enough to make the shield as wide as it
/// is tall, so it fills the same square as a circular coin icon. The SVGs in `assets/brand`
/// apply the same stretch.
pub const MARK_STRETCH: f32 = 190.0 / 158.0;

/// The mark's outer shield: `#1888b8` at the top to `#094d8e` at the bottom.
pub const MARK_OUTER: [Color32; 2] = [
    Color32::from_rgb(0x18, 0x88, 0xb8),
    Color32::from_rgb(0x09, 0x4d, 0x8e),
];
/// The mark's inner shield: `#0b5eaa` at the top to `#2090c1` at the bottom.
pub const MARK_INNER: [Color32; 2] = [
    Color32::from_rgb(0x0b, 0x5e, 0xaa),
    Color32::from_rgb(0x20, 0x90, 0xc1),
];

/// A filled outline (convex, as both shields are) with a vertical gradient from `top` at
/// `y_top` to `bottom` at `y_bottom`, as a fan mesh.
fn gradient_fan(
    p: &egui::Painter,
    outline: &[(f32, f32)],
    at: &impl Fn((f32, f32)) -> Pos2,
    (y_top, y_bottom): (f32, f32),
    [top, bottom]: [Color32; 2],
) {
    let colour = |(_, y): (f32, f32)| {
        lerp(
            top,
            bottom,
            ((y - y_top) / (y_bottom - y_top)).clamp(0.0, 1.0),
        )
    };
    let centre = (160.0, (y_top + y_bottom) / 2.0);
    let mut mesh = Mesh::default();
    mesh.colored_vertex(at(centre), colour(centre));
    for &pt in outline {
        mesh.colored_vertex(at(pt), colour(pt));
    }
    let n = outline.len() as u32;
    for i in 0..n {
        mesh.add_triangle(0, 1 + i, 1 + (i + 1) % n);
    }
    p.add(egui::Shape::mesh(mesh));
}

/// The Credits mark in full colour: the two-layer shield and the white currency symbol, with
/// nothing behind it. Drawn to match `assets/brand/credits-mark.svg`: full height (the shield
/// fills a 190-unit square), the outer shield light at the top, the inner shield light at the
/// bottom. `rect` should be square.
pub fn paint_mark(p: &egui::Painter, rect: Rect) {
    let u = rect.width().min(rect.height()) / 190.0;
    let c = rect.center();
    let at =
        |(x, y): (f32, f32)| Pos2::new(c.x + (x - 160.0) * u * MARK_STRETCH, c.y + (y - 140.0) * u);

    gradient_fan(
        p,
        &shield_outline(46.0, 78.0, 30.0, 56.0, 234.0),
        &at,
        (46.0, 234.0),
        MARK_OUTER,
    );
    gradient_fan(
        p,
        &shield_outline(70.0, 56.0, 22.0, 40.0, 206.0),
        &at,
        (70.0, 206.0),
        MARK_INNER,
    );

    // The symbol at 1.25× its own geometry, moved down so the gap above its arms to the inner
    // shield's top edge equals the gap below its point to the shield's point (10.95 units).
    const SCALE: f32 = 1.25;
    const DROP: f32 = 6.39;
    let placed = |(x, y): (f32, f32)| {
        at((
            160.0 + (x - 160.0) * SCALE,
            140.0 + DROP + (y - 140.0) * SCALE,
        ))
    };
    paint_symbol(p, placed, u * SCALE, Color32::WHITE);
}

/// The Double-Bar V in the mark's design space, `u` points per unit. Every version of the
/// symbol (the mark, the app icons, `credit-symbol.svg`, [`paint_logo`]) uses this one
/// geometry, so the line width, the bars and the gap above the V's point all scale together.
fn paint_symbol(p: &egui::Painter, at: impl Fn((f32, f32)) -> Pos2, u: f32, color: Color32) {
    // The V: square-capped strokes, 10 units wide. Its arms run from (134,104) and (186,104)
    // to (160,166); each end is extended by half a stroke along the arm for a square cap.
    // `at` stretches the mark sideways by MARK_STRETCH, which widens a diagonal stroke: an arm
    // 10 units wide becomes 10 · s · |d| / |(s · dx, dy)| wide across its new direction.
    let (adx, ady) = (26.0_f32 * MARK_STRETCH, 62.0_f32);
    let stroke = Stroke::new(
        10.0 * u * MARK_STRETCH * 26.0_f32.hypot(62.0) / adx.hypot(ady),
        color,
    );
    let cap = 5.0;
    let (dx, dy) = (26.0_f32, 62.0_f32);
    let len = (dx * dx + dy * dy).sqrt();
    let (ex, ey) = (cap * dx / len, cap * dy / len);
    p.add(egui::Shape::line(
        vec![
            at((134.0 - ex, 104.0 - ey)),
            at((160.0, 166.0)),
            at((186.0 + ex, 104.0 - ey)),
        ],
        stroke,
    ));
    // The bars cross the arms by the same short amount (9 units past their outer edges), cut
    // parallel to them, so the upper bar is longer.
    for bar in [
        [
            (125.869, 119.0),
            (194.131, 119.0),
            (189.937, 129.0),
            (130.063, 129.0),
        ],
        [
            (133.417, 137.0),
            (186.583, 137.0),
            (182.389, 147.0),
            (137.611, 147.0),
        ],
    ] {
        p.add(egui::Shape::convex_polygon(
            bar.into_iter().map(&at).collect(),
            color,
            Stroke::NONE,
        ));
    }
}

/// The full-colour mark as a widget, `size` points square.
pub fn mark(ui: &mut Ui, size: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_mark(ui.painter(), rect);
    resp
}

/// The logo as a widget.
pub fn logo(ui: &mut Ui, size: f32, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_logo(ui.painter(), rect, color);
    resp
}

/// ISO/IEC 18004 standard quiet zone around a QR symbol, in modules.
pub const QR_QUIET_MODULES: usize = 4;

/// A QR code on a white tile with an ISO/IEC 18004 4-module quiet zone, readable by any
/// phone camera.
pub fn qr(ui: &mut Ui, code: Option<&xcr_sdk::QrCode>, size: f32, border: Color32, radius: u8) {
    qr_inner(ui, code, size, border, radius, false);
}

/// [`qr`] with a subtle white-backed Credits shield mark in the centre, sized conservatively
/// (≤ 4% of module area, omitted automatically on compact Version 1–2 symbols) so even
/// Level-L error correction remains reliably scannable.
pub fn qr_with_mark(
    ui: &mut Ui,
    code: Option<&xcr_sdk::QrCode>,
    size: f32,
    border: Color32,
    radius: u8,
) {
    qr_inner(ui, code, size, border, radius, true);
}

/// Module cell size and total outer quiet-zone width in points for a QR code of `modules`
/// side length drawn in `size` points. Exposed for unit tests.
pub(crate) fn qr_metrics(modules: usize, size: f32) -> (f32, f32) {
    let cell = size / (modules + QR_QUIET_MODULES * 2) as f32;
    (cell, cell * QR_QUIET_MODULES as f32)
}

fn qr_inner(
    ui: &mut Ui,
    code: Option<&xcr_sdk::QrCode>,
    size: f32,
    border: Color32,
    radius: u8,
    center_mark: bool,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, CornerRadius::same(radius), Color32::WHITE);
    p.rect_stroke(
        rect,
        CornerRadius::same(radius),
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );
    let ink = Color32::from_rgb(0x0f, 0x17, 0x2a);
    let Some(code) = code else {
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "No QR",
            FontId::proportional(14.0),
            ink,
        );
        return;
    };
    let n = code.size();
    let quiet = QR_QUIET_MODULES;
    let (cell, _) = qr_metrics(n, size);
    // Keep the optional center mark well inside Level-L RS recovery (~7%): at most ~16% of
    // symbol width (≤ 3.6% of modules) and only on Version 3+ (≥ 29 modules) at legible sizes.
    let draw_mark = center_mark && n >= 29 && size >= 96.0;
    let mark_modules = if draw_mark {
        // Odd integer count of modules so the badge sits cleanly on the symbol center.
        let raw = ((n as f32) * 0.16).floor() as usize;
        let clamped = raw.clamp(3, 9);
        if clamped.is_multiple_of(2) {
            clamped.saturating_sub(1).max(3)
        } else {
            clamped
        }
    } else {
        0
    };
    let hole_lo = n / 2 - mark_modules / 2;
    let hole_hi = hole_lo + mark_modules;

    for y in 0..n {
        for x in 0..n {
            if draw_mark && x >= hole_lo && x < hole_hi && y >= hole_lo && y < hole_hi {
                continue;
            }
            if code.is_dark(y, x) {
                let min = Pos2::new(
                    rect.min.x + (x + quiet) as f32 * cell,
                    rect.min.y + (y + quiet) as f32 * cell,
                );
                p.rect_filled(
                    Rect::from_min_size(min, Vec2::splat(cell + 0.35)),
                    CornerRadius::ZERO,
                    ink,
                );
            }
        }
    }

    if draw_mark {
        let pad_side = mark_modules as f32 * cell;
        let badge = Rect::from_center_size(rect.center(), Vec2::splat(pad_side));
        p.rect_filled(badge, CornerRadius::same(4), Color32::WHITE);
        let mark_rect = badge.shrink((cell * 0.45).max(1.5));
        if mark_rect.width() > 4.0 && mark_rect.height() > 4.0 {
            paint_mark(&p, mark_rect);
        }
    }
}

/// A colour for a ticker or name, stable across runs, from a brand-friendly set. Each passes
/// 3:1 against white, so a white initial on it stays legible.
pub fn token_color(name: &str) -> Color32 {
    const SET: [Color32; 6] = [
        Color32::from_rgb(0x0b, 0x5e, 0xaa),
        Color32::from_rgb(0x0e, 0x7f, 0x8a),
        Color32::from_rgb(0x6d, 0x4b, 0xe0),
        Color32::from_rgb(0xb4, 0x53, 0x09),
        Color32::from_rgb(0x0f, 0x8a, 0x57),
        Color32::from_rgb(0xc0, 0x2a, 0x6b),
    ];
    let h = name
        .bytes()
        .fold(7u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32));
    SET[h as usize % SET.len()]
}

/// Whether `c` is a BiDi override/isolate/mark, zero-width formatting character, or
/// control character that must be stripped before displaying addresses or signing reviews.
fn is_unsafe_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Strips BiDi overrides (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+061C`, `U+200E..=U+200F`),
/// zero-width/invisible formatting characters, and control characters from UI text.
///
/// ```
/// assert_eq!(xcr_ui::sanitize_display("pay\u{202E}\u{200B}\x07now"), "paynow");
/// ```
pub fn sanitize_display(text: &str) -> String {
    text.chars()
        .filter(|&c| !is_unsafe_display_char(c))
        .collect()
}

/// Splits an address into its scheme prefix and groups of four characters.
pub fn address_chunks(text: &str) -> (&str, Vec<&str>) {
    let (prefix, body) = [
        "address/private:",
        "address/shielded:",
        "address:",
        "node:",
        "xcr:",
    ]
    .iter()
    .find_map(|p| text.strip_prefix(p).map(|rest| (*p, rest)))
    .unwrap_or(("", text));
    let mut chunks = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let cut = rest
            .char_indices()
            .nth(4)
            .map(|(i, _)| i)
            .unwrap_or(rest.len());
        chunks.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    (prefix, chunks)
}

/// A long address in groups of four, so people can compare it character by character.
/// The scheme prefix stays whole and the first and last groups are emphasised: that's what
/// people check, and what address-poisoning scams imitate, so the whole address is shown.
pub fn address_groups(ui: &mut Ui, pal: &Palette, text: &str, size: f32, radius: u8) {
    let clean = sanitize_display(text);
    let (prefix, chunks) = address_chunks(&clean);
    let n = chunks.len();
    pal.well_frame(space::SM as i8, radius).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(size * 0.5, 4.0);
            if !prefix.is_empty() {
                ui.label(
                    RichText::new(prefix)
                        .font(crate::mono(size))
                        .color(pal.text_muted),
                );
            }
            for (i, c) in chunks.iter().enumerate() {
                let edge = i == 0 || i + 1 == n;
                let t = RichText::new(*c).font(crate::mono(size));
                ui.label(if edge {
                    t.color(pal.primary)
                } else {
                    t.color(pal.text)
                });
            }
        });
    });
}
