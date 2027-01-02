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

//! Small pieces the newer "More ways to pay" screens share: a time in plain words and a long
//! code shown as a run of QR codes.

use std::time::Duration;

use egui::{RichText, Ui};
use xcr_sdk::QrCode;

use crate::ui::theme::{CAPTION, Palette};
use crate::ui::widgets;

/// Seconds each QR code of a long code stays up.
const FRAME_SECS: f64 = 0.5;

/// "in 3 days", "2 hours ago".
pub(super) fn when(unix: u64, now: u64) -> String {
    let (d, future) = if unix >= now {
        (unix - now, true)
    } else {
        (now - unix, false)
    };
    let span = match d {
        0..=89 => String::from("a minute"),
        90..=5_399 => format!("{} minutes", d.div_ceil(60)),
        5_400..=129_599 => format!("{} hours", d.div_ceil(3_600)),
        _ => format!("{} days", d.div_ceil(86_400)),
    };
    if future {
        format!("in {span}")
    } else {
        format!("{span} ago")
    }
}

/// QR codes already encoded for the code now on screen.
pub(super) type QrParts = Vec<(String, QrCode)>;

/// Shows a long code as QR codes that change every half second, for the other phone's camera.
pub(super) fn animated_qr(ui: &mut Ui, pal: &Palette, cache: &mut QrParts, parts: &[String]) {
    if parts.is_empty() {
        return;
    }
    if cache.len() != parts.len() || cache.first().is_none_or(|(p, _)| *p != parts[0]) {
        *cache = parts
            .iter()
            .filter_map(|p| QrCode::encode_str(p).ok().map(|q| (p.clone(), q)))
            .collect();
    }
    let t = ui.input(|i| i.time);
    let i = ((t / FRAME_SECS) as usize) % cache.len().max(1);
    ui.vertical_centered(|ui| {
        let size = ui.available_width().min(300.0);
        widgets::qr(ui, cache.get(i).map(|(_, q)| q), size, pal.border);
        if cache.len() > 1 {
            ui.label(
                RichText::new(format!("Code {} of {}", i + 1, cache.len()))
                    .size(CAPTION)
                    .color(pal.text_muted),
            );
        }
    });
    if cache.len() > 1 {
        ui.ctx()
            .request_repaint_after(Duration::from_secs_f64(FRAME_SECS / 2.0));
    }
}

#[cfg(test)]
mod tests {
    use super::when;

    #[test]
    fn when_reads_naturally() {
        assert_eq!(when(1_000 + 86_400 * 3, 1_000), "in 3 days");
        assert_eq!(when(1_000, 1_000 + 7_200), "2 hours ago");
        assert_eq!(when(1_000, 1_000), "in a minute");
    }
}
