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

use eframe::egui;
use xcr_ui::{Banner, Theme, space};

use super::plate_entry::State;
use super::{network_name, ok_line, primary};
use crate::kit;
use crate::recovery::{plate, scrub};

/// Groups as "row 3 group 2, row 7 group 1".
fn places(v: &[usize]) -> String {
    v.iter()
        .map(|&i| {
            let (r, c) = plate::place(i);
            format!("row {r} group {c}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) fn found(ui: &mut egui::Ui, th: &Theme, st: &mut State) -> Option<String> {
    let f = st.found.as_ref()?;
    kit::subheading(ui, th, "Your plate was read");
    ok_line(ui, th, "The groups fit together as a Credits backup.");
    kit::kv(ui, th, network_name(f.network), &f.address);
    kit::note(
        ui,
        th,
        "This is the wallet's address. If you know it, check it matches.",
    );
    if !f.filled_in.is_empty() {
        kit::para(
            ui,
            th,
            &format!("Filled in what couldn't be read: {}.", places(&f.filled_in)),
        );
    }
    if !f.corrected.is_empty() {
        kit::para(
            ui,
            th,
            &format!("Put right what was misread: {}.", places(&f.corrected)),
        );
    }
    if !f.filled_in.is_empty() || !f.corrected.is_empty() {
        let _ = Banner::info("Make a new plate once your wallet is open.")
            .message("This one has used some of its spare room.")
            .show(ui, th);
    }
    ui.add_space(space::MD);
    if primary(ui, th, "Use this wallet", true).clicked() {
        let words = f.words.clone();
        st.scrub();
        return Some(words);
    }
    if kit::tertiary(ui, th, "Back to the groups").clicked()
        && let Some(mut f) = st.found.take()
    {
        scrub(&mut f.words);
    }
    None
}
