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

//! Inputs and small controls: segmented control, amount input, text field, icon and link
//! buttons. Inputs have their label above and their helper or error below, never a
//! placeholder alone.

use egui::{
    Color32, CornerRadius, FontId, Key, Margin, Modifiers, Pos2, Rect, Response, RichText, Sense,
    Stroke, StrokeKind, TextEdit, Ui, Vec2, WidgetInfo, WidgetType,
};

use super::{Theme, focus_ring, focus_ring_on_gradient, interact_feedback, line};
use crate::{Icon, IconStyle, Palette, TextRole, Weight, lerp, motion, radius, space};

/// Track fill and border for [`SegmentedControl`]: crisp 1 px border so the recessed track
/// stays clearly legible in Smoked Gunmetal dark mode (and high-contrast themes).
pub(crate) fn segmented_track_colours(pal: &Palette) -> (Color32, Color32) {
    if pal.is_dark {
        let border = if pal.border.r() > 0x3d {
            pal.border
        } else {
            lerp(pal.border, pal.border_strong, 0.35)
        };
        (pal.surface_sunken, border)
    } else {
        (pal.surface_sunken, pal.border)
    }
}

// ---------------------------------------------------------------------------------------------
// Segmented control
// ---------------------------------------------------------------------------------------------

/// A pill track for 2–4 peer views: "Swap / Orders / Bitcoin / Cash", "Week / Month / Year".
#[must_use]
pub struct SegmentedControl<'a> {
    selected: &'a mut usize,
    options: &'a [&'a str],
    full_width: bool,
}

impl<'a> SegmentedControl<'a> {
    pub fn new(selected: &'a mut usize, options: &'a [&'a str]) -> Self {
        Self {
            selected,
            options,
            full_width: false,
        }
    }

    /// Stretch across the available width (phones).
    pub fn full_width(mut self) -> Self {
        self.full_width = true;
        self
    }

    /// The response is marked changed when the selection changes.
    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let d = theme.density;
        let n = self.options.len().max(1);
        let height = d.compact_height();
        let size = if theme.phone() { 15.0 } else { 14.0 };
        let sel_font = FontId::new(size, Weight::Semibold.family());
        let font = FontId::new(size, Weight::Medium.family());

        let widths: Vec<f32> = self
            .options
            .iter()
            .map(|o| {
                line(ui, *o, sel_font.clone(), pal.text, f32::INFINITY)
                    .size()
                    .x
            })
            .collect();
        let widest = widths.iter().copied().fold(0.0, f32::max);
        let avail = ui.available_width().max(1.0);
        let width = if self.full_width {
            avail
        } else {
            ((widest + 2.0 * space::MD) * n as f32 + 6.0).min(avail)
        };
        let hit_h = height.max(d.min_target());
        let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(width, hit_h), Sense::hover());
        let track = Rect::from_center_size(rect.center(), Vec2::new(width, height));
        // Equal segments when they fit; otherwise each as wide as its label plus an equal share.
        let inner_w = (track.width() - 6.0).max(1.0);
        let equal = inner_w / n as f32;
        let seg_widths: Vec<f32> = if equal >= widest + 2.0 * space::SM {
            vec![equal; n]
        } else {
            let extra = (inner_w - widths.iter().sum::<f32>()) / n as f32;
            widths
                .iter()
                .map(|w| (w + extra.max(0.0)).max(1.0))
                .collect()
        };
        let mut seg_rects = Vec::with_capacity(n);
        let mut seg_x = track.left() + 3.0;
        for i in 0..self.options.len() {
            let seg_w = seg_widths.get(i).copied().unwrap_or(equal);
            seg_rects.push(Rect::from_min_size(
                Pos2::new(seg_x, track.top() + 3.0),
                Vec2::new(seg_w, (height - 6.0).max(1.0)),
            ));
            seg_x += seg_w;
        }
        let id = resp.id;

        // Track fill + crisp 1 px border so the pill container never vanishes in dark mode.
        let (track_fill, track_border) = segmented_track_colours(pal);
        let painter = ui.painter();
        painter.rect_filled(track, CornerRadius::same(radius::PILL), track_fill);
        painter.rect_stroke(
            track,
            CornerRadius::same(radius::PILL),
            Stroke::new(1.0_f32, track_border),
            StrokeKind::Inside,
        );

        // Interact with each segment first so click and arrow-key focus changes update
        // selection before painting the active pill.
        let mut responses = Vec::with_capacity(self.options.len());
        let mut focused_index = None;
        for (i, seg) in seg_rects.iter().enumerate() {
            let hit = Rect::from_x_y_ranges(seg.x_range(), rect.y_range());
            let r = ui.interact(hit, id.with(i), Sense::click());
            if r.has_focus() {
                focused_index = Some(i);
            }
            if r.clicked() && *self.selected != i {
                *self.selected = i;
                resp.mark_changed();
            }
            responses.push(r);
        }

        // Keyboard arrow navigation (Left / Right / Home / End) when any segment has focus.
        if focused_index.is_some() && !self.options.is_empty() {
            let count = self.options.len();
            let cur = (*self.selected).min(count - 1);
            let next = ui.input_mut(|inp| {
                if inp.consume_key(Modifiers::NONE, Key::ArrowRight) {
                    Some((cur + 1) % count)
                } else if inp.consume_key(Modifiers::NONE, Key::ArrowLeft) {
                    Some((cur + count - 1) % count)
                } else if inp.consume_key(Modifiers::NONE, Key::Home) {
                    Some(0)
                } else if inp.consume_key(Modifiers::NONE, Key::End) {
                    Some(count - 1)
                } else {
                    None
                }
            });
            if let Some(target) = next {
                if *self.selected != target {
                    *self.selected = target;
                    resp.mark_changed();
                }
                ui.memory_mut(|m| m.request_focus(id.with(target)));
            }
        }

        // Paint the active pill, smoothly sliding across segments when motion is enabled.
        if let Some(&target_seg) = seg_rects.get(*self.selected) {
            let dur = motion::duration(motion::FAST, theme.reduce_motion);
            let pill_x =
                ui.ctx()
                    .animate_value_with_time(id.with("pill-x"), target_seg.left(), dur);
            let pill_w =
                ui.ctx()
                    .animate_value_with_time(id.with("pill-w"), target_seg.width(), dur);
            let pill = Rect::from_min_size(
                Pos2::new(pill_x, target_seg.top()),
                Vec2::new(pill_w.max(1.0), target_seg.height()),
            );
            let painter = ui.painter();
            painter.add(
                pal.card_shadow()
                    .as_shape(pill, CornerRadius::same(radius::PILL)),
            );
            painter.rect_filled(pill, CornerRadius::same(radius::PILL), pal.surface_raised);
            if pal.is_dark {
                painter.rect_stroke(
                    pill,
                    CornerRadius::same(radius::PILL),
                    Stroke::new(1.0_f32, track_border),
                    StrokeKind::Inside,
                );
            }
        }

        for (i, (option, (seg, r))) in self
            .options
            .iter()
            .zip(seg_rects.iter().zip(responses.iter()))
            .enumerate()
        {
            let on = *self.selected == i;
            if !on && r.hovered() {
                ui.painter().rect_filled(
                    *seg,
                    CornerRadius::same(radius::PILL),
                    lerp(pal.surface_sunken, pal.border, 0.6),
                );
            }
            let (f, c) = if on {
                (sel_font.clone(), pal.text)
            } else {
                (font.clone(), pal.text_muted)
            };
            let g = line(ui, *option, f, c, (seg.width() - 8.0).max(8.0));
            ui.painter().galley(seg.center() - g.size() / 2.0, g, c);
            interact_feedback(ui, r, pal, *seg, radius::PILL);
            let label = (*option).to_owned();
            r.widget_info(|| WidgetInfo::selected(WidgetType::SelectableLabel, true, on, &label));
        }
        resp
    }
}

// ---------------------------------------------------------------------------------------------
// Fields
// ---------------------------------------------------------------------------------------------

/// The outline of an input: `border-strong`, `primary` when focused, `danger` on error.
fn field_frame(pal: &Palette, focused: bool, error: bool) -> egui::Frame {
    let stroke = if error {
        Stroke::new(1.5_f32, pal.danger)
    } else if focused {
        Stroke::new(2.0_f32, pal.primary)
    } else {
        Stroke::new(1.0_f32, pal.border_strong)
    };
    egui::Frame::NONE
        .fill(pal.surface_sunken)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(radius::CONTROL))
}

fn field_label(ui: &mut Ui, pal: &Palette, label: &str) -> Response {
    ui.label(
        TextRole::Subhead
            .text(label)
            .font(TextRole::Subhead.font_weighted(Weight::Medium))
            .color(pal.text),
    )
}

/// The line under a field: the error (with an icon) if there is one, else the helper.
fn field_note(ui: &mut Ui, pal: &Palette, helper: Option<&str>, error: Option<&str>) {
    if let Some(e) = error {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = space::XXS;
            ui.label(Icon::Alert.text(16.0, IconStyle::Fill).color(pal.danger));
            ui.label(TextRole::Subhead.text(e).color(pal.danger));
        });
    } else if let Some(h) = helper {
        ui.label(TextRole::Subhead.text(h).color(pal.text_muted));
    }
}

/// A single-line text input with its label above and helper or error below.
#[must_use]
pub struct TextField<'a> {
    label: &'a str,
    value: &'a mut String,
    hint: Option<&'a str>,
    helper: Option<&'a str>,
    error: Option<&'a str>,
    password: bool,
    mono: bool,
    id_salt: Option<egui::Id>,
}

impl<'a> TextField<'a> {
    pub fn new(label: &'a str, value: &'a mut String) -> Self {
        Self {
            label,
            value,
            hint: None,
            helper: None,
            error: None,
            password: false,
            mono: false,
            id_salt: None,
        }
    }

    /// An example of what to type. It never replaces the label.
    pub fn hint(mut self, hint: &'a str) -> Self {
        self.hint = Some(hint);
        self
    }

    pub fn helper(mut self, helper: &'a str) -> Self {
        self.helper = Some(helper);
        self
    }

    /// Shown instead of the helper, in `danger`, with an icon.
    pub fn error(mut self, error: Option<&'a str>) -> Self {
        self.error = error;
        self
    }

    /// Hides the text. Paste stays allowed (WCAG 3.3.8).
    pub fn password(mut self) -> Self {
        self.password = true;
        self
    }

    /// JetBrains Mono: addresses, keys.
    pub fn mono(mut self) -> Self {
        self.mono = true;
        self
    }

    /// Disambiguates two fields with the same label in the same container.
    pub fn id_salt(mut self, salt: impl std::hash::Hash) -> Self {
        self.id_salt = Some(egui::Id::new(salt));
        self
    }

    /// The text edit's response.
    pub fn show(self, ui: &mut Ui, theme: &Theme) -> Response {
        let pal = &theme.pal;
        let id = match self.id_salt {
            Some(salt) => ui.make_persistent_id(("xcr-text-field", self.label, salt)),
            None => ui.make_persistent_id(("xcr-text-field", self.label)),
        };
        let focused = ui.memory(|m| m.has_focus(id));
        let font = if self.mono {
            crate::mono(15.0)
        } else {
            TextRole::Body.font()
        };
        let pad = if theme.phone() { 12.0 } else { 9.0 };
        let has_error = self.error.is_some();
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = space::XS - 2.0;
            let label_resp = field_label(ui, pal, self.label);
            let frame_inner = field_frame(pal, focused, has_error).show(ui, |ui| {
                let mut edit = TextEdit::singleline(self.value)
                    .id(id)
                    .frame(false)
                    .font(font)
                    .text_color(pal.text)
                    .margin(Margin::symmetric(space::SM as i8, pad as i8))
                    .desired_width(f32::INFINITY)
                    .password(self.password);
                if let Some(h) = self.hint {
                    edit = edit.hint_text(RichText::new(h).color(pal.text_faint));
                }
                ui.add(edit).labelled_by(label_resp.id)
            });
            let r = frame_inner.inner;
            // WCAG 2.4.7: a focused error field must show BOTH its error border and a visible
            // 2 px outer focus ring.
            let is_focused = focused || r.has_focus();
            if is_focused && has_error {
                focus_ring(
                    ui.painter(),
                    pal,
                    frame_inner.response.rect,
                    radius::CONTROL,
                );
            }
            field_note(ui, pal, self.helper, self.error);
            r
        })
        .inner
    }
}

/// What happened in an [`AmountInput`].
pub struct AmountInputResponse {
    /// The number's text edit.
    pub response: Response,
    /// "Max" was pressed: fill in the largest amount that can be sent.
    pub max_clicked: bool,
    /// The currency switch was pressed: swap XCR and the fiat currency.
    pub switch_clicked: bool,
}

/// The amount input: a big number, its unit, the converted estimate, a currency switch
/// (XCR ⇄ fiat), a "Max" chip, and the available balance (or the error) under it.
#[must_use]
pub struct AmountInput<'a> {
    label: &'a str,
    value: &'a mut String,
    unit: &'a str,
    converted: Option<&'a str>,
    switch_to: Option<&'a str>,
    max: bool,
    available: Option<&'a str>,
    error: Option<&'a str>,
    id_salt: Option<egui::Id>,
}

impl<'a> AmountInput<'a> {
    /// `value` is the typed number; `unit` is what it's in ("XCR" or "USD").
    pub fn new(label: &'a str, value: &'a mut String, unit: &'a str) -> Self {
        Self {
            label,
            value,
            unit,
            converted: None,
            switch_to: None,
            max: false,
            available: None,
            error: None,
            id_salt: None,
        }
    }

    /// The amount in the other currency, e.g. "≈ $25.40".
    pub fn converted(mut self, text: &'a str) -> Self {
        self.converted = Some(text);
        self
    }

    /// Shows the currency switch, labelled with the currency it switches to ("USD").
    pub fn switch_to(mut self, unit: &'a str) -> Self {
        self.switch_to = Some(unit);
        self
    }

    /// Shows the "Max" chip.
    pub fn max(mut self) -> Self {
        self.max = true;
        self
    }

    /// "Available: 1,034.52 XCR".
    pub fn available(mut self, text: &'a str) -> Self {
        self.available = Some(text);
        self
    }

    /// Replaces the available line, in `danger`: "That's more than you have".
    pub fn error(mut self, error: Option<&'a str>) -> Self {
        self.error = error;
        self
    }

    /// Disambiguates two amount inputs with the same label in the same container.
    pub fn id_salt(mut self, salt: impl std::hash::Hash) -> Self {
        self.id_salt = Some(egui::Id::new(salt));
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> AmountInputResponse {
        let pal = &theme.pal;
        let id = match self.id_salt {
            Some(salt) => ui.make_persistent_id(("xcr-amount", self.label, salt)),
            None => ui.make_persistent_id(("xcr-amount", self.label)),
        };
        let focused = ui.memory(|m| m.has_focus(id));
        let size = if theme.phone() { 34.0 } else { 28.0 };
        let font = FontId::new(size, Weight::Semibold.family());
        let has_error = self.error.is_some();
        let mut max_clicked = false;
        let mut switch_clicked = false;
        let response = ui
            .vertical(|ui| {
                ui.spacing_mut().item_spacing.y = space::XS - 2.0;
                let label_resp = field_label(ui, pal, self.label);
                let frame_inner = field_frame(pal, focused, has_error)
                    .inner_margin(Margin::symmetric(space::MD as i8, space::SM as i8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let r = ui
                            .horizontal(|ui| {
                                let unit = line(
                                    ui,
                                    self.unit,
                                    TextRole::Title2.font_weighted(Weight::Medium),
                                    pal.text_muted,
                                    f32::INFINITY,
                                );
                                let edit_w =
                                    (ui.available_width() - unit.size().x - space::SM).max(40.0);
                                let r = ui
                                    .add(
                                        TextEdit::singleline(self.value)
                                            .id(id)
                                            .frame(false)
                                            .font(font)
                                            .text_color(pal.text)
                                            .margin(Margin::ZERO)
                                            .desired_width(edit_w)
                                            .hint_text(RichText::new("0.00").color(pal.text_faint)),
                                    )
                                    .labelled_by(label_resp.id);
                                if r.changed() {
                                    keep_number(self.value);
                                }
                                let (ur, _) = ui.allocate_exact_size(unit.size(), Sense::hover());
                                ui.painter().galley(ur.min, unit, pal.text_muted);
                                r
                            })
                            .inner;
                        if self.converted.is_some() || self.switch_to.is_some() || self.max {
                            ui.horizontal(|ui| {
                                if let Some(c) = self.converted {
                                    ui.label(TextRole::Subhead.text(c).color(pal.text_muted));
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = space::XS;
                                        if self.max {
                                            max_clicked =
                                                chip_button(ui, theme, None, "Max").clicked();
                                        }
                                        if let Some(to) = self.switch_to {
                                            switch_clicked =
                                                chip_button(ui, theme, Some(Icon::Swap), to)
                                                    .clicked();
                                        }
                                    },
                                );
                            });
                        }
                        r
                    });
                let r = frame_inner.inner;
                // WCAG 2.4.7: a focused error field must show BOTH its error border and a visible
                // 2 px outer focus ring.
                let is_focused = focused || r.has_focus();
                if is_focused && has_error {
                    focus_ring(
                        ui.painter(),
                        pal,
                        frame_inner.response.rect,
                        radius::CONTROL,
                    );
                }
                field_note(ui, pal, self.available, self.error);
                r
            })
            .inner;
        AmountInputResponse {
            response,
            max_clicked,
            switch_clicked,
        }
    }
}

/// Normalizes control characters in an amount field without silently deleting punctuation,
/// signs, exponents, or letters. Leaving `"12,50"`, `"-10"`, `"1e5"`, and `"1.2.3"` intact
/// lets amount validation reject them instead of silently turning `"12,50"` into `"1250"`.
pub(crate) fn keep_number(value: &mut String) {
    if value.chars().any(char::is_control) {
        *value = value
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
    }
}

/// A small tinted pill button inside a control ("Max", "⇄ USD").
fn chip_button(ui: &mut Ui, theme: &Theme, icon: Option<Icon>, label: &str) -> Response {
    let pal = &theme.pal;
    let font = TextRole::Caption.font_weighted(Weight::Semibold);
    let g = line(ui, label, font, pal.primary, f32::INFINITY);
    let icon_w = if icon.is_some() {
        14.0 + space::XXS
    } else {
        0.0
    };
    let w = g.size().x + icon_w + 2.0 * space::SM;
    let h: f32 = 28.0;
    let hit_h = h.max(theme.density.min_target());
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, hit_h), Sense::click());
    let pill = Rect::from_center_size(rect.center(), Vec2::new(w, h));
    let fill = if resp.hovered() {
        crate::lerp(pal.primary_soft, pal.primary, 0.08)
    } else {
        pal.primary_soft
    };
    let painter = ui.painter();
    painter.rect_filled(pill, CornerRadius::same(radius::PILL), fill);
    let mut x = pill.left() + space::SM;
    if let Some(i) = icon {
        i.paint(
            painter,
            Pos2::new(x + 7.0, pill.center().y),
            14.0,
            pal.primary,
            IconStyle::Regular,
        );
        x += icon_w;
    }
    painter.galley(
        Pos2::new(x, pill.center().y - g.size().y / 2.0),
        g,
        pal.primary,
    );
    interact_feedback(ui, &resp, pal, pill, radius::PILL);
    let label = label.to_owned();
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &label));
    resp
}

// ---------------------------------------------------------------------------------------------
// Icon and link buttons
// ---------------------------------------------------------------------------------------------

/// An icon-only button: the density's minimum target, the icon's label as tooltip and
/// accessible name.
pub fn icon_button(ui: &mut Ui, theme: &Theme, icon: Icon) -> Response {
    icon_button_coloured(
        ui,
        theme,
        icon,
        theme.pal.text_muted,
        theme.pal.surface_sunken,
    )
}

/// [`icon_button`] in given colours, using the standard theme focus ring.
pub(crate) fn icon_button_coloured(
    ui: &mut Ui,
    theme: &Theme,
    icon: Icon,
    color: Color32,
    hover: Color32,
) -> Response {
    icon_button_inner(ui, theme, icon, color, hover, false)
}

/// [`icon_button`] drawn over the brand gradient: uses a high-contrast white focus ring with
/// a subtle dark outer halo so keyboard focus stays ≥ 4.5:1 on teal/blue surfaces.
pub(crate) fn icon_button_on_gradient(
    ui: &mut Ui,
    theme: &Theme,
    icon: Icon,
    color: Color32,
    hover: Color32,
) -> Response {
    icon_button_inner(ui, theme, icon, color, hover, true)
}

fn icon_button_inner(
    ui: &mut Ui,
    theme: &Theme,
    icon: Icon,
    color: Color32,
    hover: Color32,
    on_gradient: bool,
) -> Response {
    let d = theme.density;
    let side = d.min_target();
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(side), Sense::click());
    let painter = ui.painter();
    if resp.hovered() || resp.is_pointer_button_down_on() {
        painter.circle_filled(rect.center(), side / 2.0 - 2.0, hover);
    }
    icon.paint(painter, rect.center(), d.icon(), color, IconStyle::Regular);
    if on_gradient {
        if resp.hovered() && resp.sense.senses_click() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if resp.has_focus() {
            focus_ring_on_gradient(ui.painter(), rect.shrink(2.0), radius::PILL);
        }
    } else {
        interact_feedback(ui, &resp, &theme.pal, rect.shrink(2.0), radius::PILL);
    }
    let label = icon.label();
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, label));
    resp.on_hover_text(label)
}

/// A text-only action in `color`: card header links, banner actions.
pub fn link_button(ui: &mut Ui, theme: &Theme, label: &str, color: Color32) -> Response {
    let font = TextRole::Subhead.font_weighted(Weight::Semibold);
    let g = line(ui, label, font, color, f32::INFINITY);
    let hit_h = theme.density.min_target();
    // At least as wide as it is tall, so a short label ("Undo") is still a full-size target
    // (WCAG 2.5.8; DESIGN.md §4); the text sits in the middle of it.
    let hit_w = g.size().x.max(hit_h);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(hit_w, hit_h), Sense::click());
    let pos = Pos2::new(
        rect.center().x - g.size().x / 2.0,
        rect.center().y - g.size().y / 2.0,
    );
    let text_rect = Rect::from_min_size(pos, g.size());
    if resp.hovered() {
        let y = text_rect.bottom() - 1.0;
        ui.painter().line_segment(
            [
                Pos2::new(text_rect.left(), y),
                Pos2::new(text_rect.right(), y),
            ],
            Stroke::new(1.0_f32, color),
        );
    }
    ui.painter().galley(pos, g, color);
    interact_feedback(ui, &resp, &theme.pal, text_rect.expand(2.0), radius::CHIP);
    let label = label.to_owned();
    resp.widget_info(|| WidgetInfo::labeled(WidgetType::Link, true, &label));
    resp
}
