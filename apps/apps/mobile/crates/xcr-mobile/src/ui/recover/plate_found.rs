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

//! A plate that was read: which wallet it is, which groups were filled in or put right, and
//! the advice to make a new plate when some of the spare room was used. The person checks
//! the address before the words go on to the restore.

use egui::{RichText, Ui};
use xcr_ui::Card;

use super::super::theme::Palette;
use super::super::widgets;
use super::plate_entry::State;
use crate::core::recovery::plate;
use crate::core::recovery::scrub;

pub(super) fn found(ui: &mut Ui, pal: &Palette, st: &mut State) -> Option<String> {
    let theme = widgets::th(ui, pal);
    let f = st.found.as_ref()?;
    let mut use_it = false;
    let mut again = false;
    let _ = Card::new().title("Your plate was read").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::ok_line(ui, pal, "The groups fit together as a Credits backup.");
        widgets::kv(
            ui,
            pal,
            f.network.label(),
            RichText::new(&f.address).font(xcr_ui::mono(15.0)),
        );
        widgets::note(ui, pal, "This is the wallet's address. If you know it, check it matches.");
        let places = |v: &[usize]| {
            v.iter()
                .map(|&i| {
                    let (r, c) = plate::place(i);
                    format!("row {r} group {c}")
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        if !f.filled_in.is_empty() {
            widgets::note(
                ui,
                pal,
                &format!("Filled in what couldn't be read: {}.", places(&f.filled_in)),
            );
        }
        if !f.corrected.is_empty() {
            widgets::note(
                ui,
                pal,
                &format!("Put right what was misread: {}.", places(&f.corrected)),
            );
        }
        if !f.filled_in.is_empty() || !f.corrected.is_empty() {
            widgets::callout(
                ui,
                pal,
                widgets::Tone::Info,
                "Once your wallet is open, make a new plate. This one has used some of its spare room.",
            );
        }
    });
    if widgets::primary(ui, pal, "Use this wallet", true).clicked() {
        use_it = true;
    }
    if widgets::tertiary(ui, pal, "Back to the groups").clicked() {
        again = true;
    }
    if use_it {
        let words = f.words.clone();
        st.scrub();
        return Some(words);
    }
    if again && let Some(mut f) = st.found.take() {
        scrub(&mut f.words);
    }
    None
}
