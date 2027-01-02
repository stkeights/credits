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

//! Desktop density for the shared Credits look (`xcr-ui`): theme metrics, the window icon,
//! QR tiles and the kit-backed primary button.

use eframe::egui::{self, Color32};
use xcr_sdk::QrCode;

// The palette, brand colours, banner gradient, logo, QR tiles and font fallback live in
// `xcr-ui`, shared with Credits Mobile. This module keeps only desktop density and widgets.
pub use xcr_ui::install_fonts;

/// The shared light and dark colour tokens.
pub type ThemePalette = xcr_ui::Palette;

/// Applies the Credits light or dark tokens (`xcr-ui`) to `ctx` at desktop density using
/// [`xcr_ui::Theme::style`] (eliminating duplicated egui visuals/spacing setup).
#[cfg(test)]
pub fn apply_credits_theme(ctx: &egui::Context, dark_mode: bool) {
    apply_credits_theme_with(ctx, dark_mode, false, false);
}

/// Applies the Credits theme with explicit `dark_mode`, `high_contrast`, and `reduce_motion`
/// flags using `xcr-ui`'s canonical [`xcr_ui::Theme::apply`].
pub fn apply_credits_theme_with(
    ctx: &egui::Context,
    dark_mode: bool,
    high_contrast: bool,
    reduce_motion: bool,
) {
    let pal = if high_contrast {
        ThemePalette::high_contrast(dark_mode)
    } else {
        ThemePalette::for_mode(dark_mode)
    };
    let theme = crate::kit::theme(&pal).with_reduce_motion(reduce_motion);
    theme.apply(ctx);
}

/// The window and taskbar icon: the Credits mark (`xcr_ui::APP_ICON_256_PNG`) rendered at 256 px.
pub fn build_app_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(xcr_ui::APP_ICON_256_PNG)
        .expect("the bundled app icon is a valid PNG")
}

/// Paints a pre-encoded [`QrCode`] onto an `egui` canvas (always uses a crisp white pad for scanner contrast).
pub fn draw_qr_code(ui: &mut egui::Ui, qr: Option<&QrCode>, box_px: f32, border_col: Color32) {
    xcr_ui::qr(ui, qr, box_px, border_col, 8);
}

/// A full-width primary action from the kit. When `enabled` is false `label` must say what's
/// missing ("Enter an amount"): the button shows it instead of greying out (`docs/DESIGN.md`
/// §1.2).
pub fn primary_button(
    ui: &mut egui::Ui,
    pal: &ThemePalette,
    label: &str,
    enabled: bool,
) -> egui::Response {
    let th = crate::kit::theme(pal);
    xcr_ui::Button::primary(label)
        .blocked((!enabled).then_some(label))
        .full_width()
        .show(ui, &th)
}

/// [`primary_button`] as a secondary action: for the other actions on a screen whose one
/// primary is elsewhere (`docs/DESIGN.md` §6: one primary per screen). It says what's missing
/// in the same way.
pub fn secondary_button(
    ui: &mut egui::Ui,
    pal: &ThemePalette,
    label: &str,
    enabled: bool,
) -> egui::Response {
    let th = crate::kit::theme(pal);
    xcr_ui::Button::secondary(label)
        .blocked((!enabled).then_some(label))
        .full_width()
        .show(ui, &th)
}
