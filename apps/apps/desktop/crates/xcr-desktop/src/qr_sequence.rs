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

//! A code too long for one QR code, shown as a run of QR codes that change every half second
//! for a phone's camera, which reads the parts in any order (`xcr_sdk::multipart_qr`).

use std::time::Duration;

use eframe::egui;
use xcr_sdk::QrCode;
use xcr_ui::{TextRole, space};

use crate::theme_qr::{ThemePalette, draw_qr_code};

/// How long each QR code of a run stays up.
const FRAME_SECS: f64 = 0.5;

/// QR codes already encoded for the code now on screen.
pub type QrParts = Vec<(String, QrCode)>;

/// Draws `parts` (one QR code, or a run of them) at up to `max_px`, caching the encoding in
/// `cache`. Draws nothing for no parts.
pub fn animated_qr(
    ui: &mut egui::Ui,
    pal: &ThemePalette,
    cache: &mut QrParts,
    parts: &[String],
    max_px: f32,
) {
    if parts.is_empty() {
        return;
    }
    if cache.len() != parts.len() || cache.first().is_none_or(|(p, _)| *p != parts[0]) {
        *cache = parts
            .iter()
            .filter_map(|p| QrCode::encode_str(p).ok().map(|q| (p.clone(), q)))
            .collect();
    }
    let i = ((ui.input(|i| i.time) / FRAME_SECS) as usize) % cache.len().max(1);
    ui.vertical_centered(|ui| {
        let size = ui.available_width().min(max_px);
        draw_qr_code(ui, cache.get(i).map(|(_, q)| q), size, pal.border);
        if cache.len() > 1 {
            ui.add_space(space::XXS);
            ui.label(
                TextRole::Caption
                    .text(format!("Code {} of {}", i + 1, cache.len()))
                    .color(pal.text_muted),
            );
        }
    });
    if cache.len() > 1 {
        ui.ctx()
            .request_repaint_after(Duration::from_secs_f64(FRAME_SECS / 2.0));
    }
}
