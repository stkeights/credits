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

//! Deliberate action primitives shared by Credits Desktop and Mobile:
//! - [`HoldButton`]: 0.6 s hold-to-confirm safety button preventing accidental single-tap signing.
//! - [`CopyButton`]: clipboard trigger with transient `"Copied"` confirmation.

use std::time::Duration;

use egui::{CornerRadius, Pos2, Rect, Response, Ui, Vec2, WidgetInfo, WidgetType};

use super::{Button, ButtonKind, Theme};
use crate::{Icon, TextRole, radius, space};

// ---------------------------------------------------------------------------------------------
// HoldButton
// ---------------------------------------------------------------------------------------------

/// What happened on a [`HoldButton`] this frame.
pub struct HoldButtonResponse {
    /// The underlying button response.
    pub response: Response,
    /// `true` once when the hold reaches 100% (or on deliberate keyboard/accessibility activation).
    pub confirmed: bool,
    /// Current hold progress in `0.0..=1.0`.
    pub progress: f32,
}

/// A safety button that confirms only after being held for [`Self::DEFAULT_DURATION`] (0.6 s),
/// painting a progress sweep across the button so a stray tap never signs a transaction.
///
/// Keyboard (`Enter`/`Space`) and screen-reader activations confirm immediately because they are
/// already deliberate (WCAG 2.1.1 / 2.5.1). Honours `theme.reduce_motion` by stepping the
/// progress indicator cleanly without distracting animation flicker.
#[must_use]
#[derive(Clone, Debug)]
pub struct HoldButton {
    label: String,
    icon: Option<Icon>,
    blocked: Option<String>,
    destructive: bool,
    full_width: bool,
    duration_secs: f64,
    hint: Option<String>,
    id_salt: Option<egui::Id>,
}

impl HoldButton {
    /// Default hold duration (0.6 seconds).
    pub const DEFAULT_DURATION: f64 = 0.6;

    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            icon: Some(Icon::Check),
            blocked: None,
            destructive: false,
            full_width: true,
            duration_secs: Self::DEFAULT_DURATION,
            hint: Some("Press and hold to confirm".to_owned()),
            id_salt: None,
        }
    }

    /// Sets the leading icon (`None` for text-only).
    pub fn icon(mut self, icon: Option<Icon>) -> Self {
        self.icon = icon;
        self
    }

    /// Uses [`ButtonKind::DestructiveConfirm`] styling for irreversible destructive actions.
    pub fn destructive(mut self) -> Self {
        self.destructive = true;
        self
    }

    /// `Some(reason)` disables the control and shows `reason` as the label.
    pub fn blocked(mut self, reason: Option<&str>) -> Self {
        self.blocked = reason.map(str::to_owned);
        self
    }

    /// Fits the button to its label instead of spanning the full available width.
    pub fn compact_width(mut self) -> Self {
        self.full_width = false;
        self
    }

    /// Overrides the hold duration in seconds (clamped to `0.15..=5.0`).
    pub fn duration(mut self, seconds: f64) -> Self {
        self.duration_secs = seconds.clamp(0.15, 5.0);
        self
    }

    /// Custom caption under the button (e.g. `"Hold or press Enter to confirm"`).
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Hides the caption underneath the button.
    pub fn without_hint(mut self) -> Self {
        self.hint = None;
        self
    }

    /// Disambiguates two hold buttons with the same label in the same container.
    pub fn id_salt(mut self, salt: impl std::hash::Hash) -> Self {
        self.id_salt = Some(egui::Id::new(salt));
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> HoldButtonResponse {
        let pal = &theme.pal;
        let enabled = self.blocked.is_none();
        let kind = if self.destructive {
            ButtonKind::DestructiveConfirm
        } else {
            ButtonKind::Primary
        };
        let mut btn = Button::new(kind, self.label.clone()).blocked(self.blocked.as_deref());
        if let Some(icon) = self.icon {
            btn = btn.icon(icon);
        }
        if self.full_width {
            btn = btn.full_width();
        }
        let resp = btn.show(ui, theme);
        let state_id = match self.id_salt {
            Some(salt) => resp.id.with(("xcr-hold", salt)),
            None => resp.id.with("xcr-hold"),
        };

        let mut confirmed = false;
        let mut progress = 0.0_f32;
        if enabled {
            let now = ui.input(|i| i.time);
            if resp.is_pointer_button_down_on() {
                let start = ui.data_mut(|d| *d.get_temp_mut_or_insert_with(state_id, || now));
                if start.is_finite() {
                    let raw = ((now - start) / self.duration_secs).clamp(0.0, 1.0) as f32;
                    progress = if theme.reduce_motion {
                        // In reduced motion, avoid continuous smooth sweep: snap in 25% steps.
                        (raw * 4.0).floor() / 4.0
                    } else {
                        raw
                    };
                    let h = theme.density.button_height();
                    let bar =
                        Rect::from_center_size(resp.rect.center(), Vec2::new(resp.rect.width(), h));
                    let fill_w =
                        bar.width() * progress.max(if theme.reduce_motion { 0.25 } else { 0.0 });
                    let fill =
                        Rect::from_min_max(bar.min, Pos2::new(bar.left() + fill_w, bar.max.y));
                    ui.painter().rect_filled(
                        fill,
                        CornerRadius::same(radius::CONTROL),
                        pal.on_primary.gamma_multiply(0.28),
                    );
                    if raw >= 1.0 {
                        ui.data_mut(|d| d.insert_temp(state_id, f64::INFINITY));
                        confirmed = true;
                        progress = 1.0;
                    } else {
                        let repaint = if theme.reduce_motion {
                            Duration::from_millis(80)
                        } else {
                            Duration::from_millis(16)
                        };
                        ui.ctx().request_repaint_after(repaint);
                    }
                } else {
                    progress = 1.0;
                }
            } else {
                let held = ui.data_mut(|d| d.remove_temp::<f64>(state_id));
                // Keyboard Enter/Space or screen-reader click arrives with `clicked() == true`
                // and no prior pointer-hold start timestamp.
                if resp.clicked() && held.is_none() {
                    confirmed = true;
                    progress = 1.0;
                }
            }

            if let Some(hint) = &self.hint {
                ui.add_space(space::XXS);
                ui.vertical_centered(|ui| {
                    ui.label(TextRole::Caption.text(hint).color(pal.text_muted));
                });
            }
        } else {
            ui.data_mut(|d| d.remove_temp::<f64>(state_id));
        }

        let accessible = match (&self.blocked, &self.hint) {
            (Some(reason), _) => reason.clone(),
            (None, Some(hint)) => format!("{}, {}", self.label, hint),
            (None, None) => self.label,
        };
        resp.widget_info(|| WidgetInfo::labeled(WidgetType::Button, enabled, &accessible));

        HoldButtonResponse {
            response: resp,
            confirmed,
            progress,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// CopyButton
// ---------------------------------------------------------------------------------------------

/// What happened on a [`CopyButton`] this frame.
pub struct CopyButtonResponse {
    pub response: Response,
    /// `true` on the frame the value was copied to the clipboard.
    pub copied: bool,
}

/// A compact clipboard button that copies `value` and transitions to a transient `"Copied"`
/// confirmation state (with check icon) for [`Self::DEFAULT_FEEDBACK_SECS`] seconds.
#[must_use]
pub struct CopyButton<'a> {
    value: &'a str,
    label: &'a str,
    copied_label: &'a str,
    tooltip: &'a str,
    feedback_secs: f64,
    kind: ButtonKind,
    compact: bool,
    full_width: bool,
    id_salt: Option<egui::Id>,
}

impl<'a> CopyButton<'a> {
    /// How long `"Copied"` stays shown before returning to `"Copy"`.
    pub const DEFAULT_FEEDBACK_SECS: f64 = 2.0;

    pub fn new(value: &'a str) -> Self {
        Self {
            value,
            label: "Copy",
            copied_label: "Copied",
            tooltip: "Copy to the clipboard",
            feedback_secs: Self::DEFAULT_FEEDBACK_SECS,
            kind: ButtonKind::Tertiary,
            compact: true,
            full_width: false,
            id_salt: None,
        }
    }

    pub fn label(mut self, label: &'a str) -> Self {
        self.label = label;
        self
    }

    pub fn copied_label(mut self, label: &'a str) -> Self {
        self.copied_label = label;
        self
    }

    pub fn tooltip(mut self, tooltip: &'a str) -> Self {
        self.tooltip = tooltip;
        self
    }

    pub fn kind(mut self, kind: ButtonKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn full_width(mut self) -> Self {
        self.full_width = true;
        self.compact = false;
        self
    }

    pub fn compact(mut self, compact: bool) -> Self {
        self.compact = compact;
        self
    }

    pub fn id_salt(mut self, salt: impl std::hash::Hash) -> Self {
        self.id_salt = Some(egui::Id::new(salt));
        self
    }

    pub fn show(self, ui: &mut Ui, theme: &Theme) -> CopyButtonResponse {
        let now = ui.input(|i| i.time);
        let state_id = match self.id_salt {
            Some(salt) => ui.make_persistent_id(("xcr-copy", self.label, salt)),
            None => ui.make_persistent_id(("xcr-copy", self.label, self.value)),
        };
        let last_copied = ui.data(|d| d.get_temp::<f64>(state_id));
        let showing_copied =
            last_copied.is_some_and(|t| now >= t && (now - t) < self.feedback_secs);

        let (text, icon) = if showing_copied {
            (self.copied_label, Icon::Check)
        } else {
            (self.label, Icon::Copy)
        };
        let mut btn = Button::new(self.kind, text).icon(icon);
        if self.compact {
            btn = btn.compact();
        }
        if self.full_width {
            btn = btn.full_width();
        }
        let resp = ui
            .push_id(state_id, |ui| btn.show(ui, theme))
            .inner
            .on_hover_text(if showing_copied {
                self.copied_label
            } else {
                self.tooltip
            });

        let mut copied = false;
        if resp.clicked() {
            ui.ctx().copy_text(self.value.to_owned());
            ui.data_mut(|d| d.insert_temp(state_id, now));
            copied = true;
            ui.ctx()
                .request_repaint_after(Duration::from_secs_f64(self.feedback_secs));
        } else if let Some(t) = last_copied {
            let remaining = self.feedback_secs - (now - t);
            if remaining > 0.0 {
                // Single timer wake-up when feedback expires: zero continuous repaints.
                ui.ctx()
                    .request_repaint_after(Duration::from_secs_f64(remaining));
            } else {
                ui.data_mut(|d| d.remove_temp::<f64>(state_id));
            }
        }

        CopyButtonResponse {
            response: resp,
            copied,
        }
    }
}
