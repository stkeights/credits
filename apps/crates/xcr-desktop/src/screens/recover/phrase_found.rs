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

//! What the search for missing words shows: its progress with Stop while it runs, then the
//! phrases that fit, each with the words it filled in and the address it has, so the person
//! recognises their wallet rather than guessing.

use std::time::Duration;

use eframe::egui;
use xcr_ui::{Button, Card, Icon, Theme, Tone, space};

use super::phrase_fix::State;
use super::{error, network_name, ok_line};
use crate::kit;
use crate::recovery::search::{Candidate, Outcome, Progress};

pub(super) fn running(ui: &mut egui::Ui, th: &Theme, st: &mut State) {
    let Some(search) = &st.search else { return };
    let (fraction, words) = match search.progress() {
        Progress::Narrowing(d, t) => (
            d as f32 / t.max(1) as f32,
            format!(
                "Checking which phrases fit: {} of {}",
                kit::count(d),
                kit::count(t)
            ),
        ),
        Progress::Comparing(d, t) => (
            d as f32 / t.max(1) as f32,
            format!(
                "Comparing with your address: {} of {}",
                kit::count(d),
                kit::count(t)
            ),
        ),
    };
    kit::progress(ui, th, fraction, &words, Tone::Info);
    kit::note(
        ui,
        th,
        "This runs on this computer. You can stop at any time.",
    );
    ui.add_space(space::SM);
    let escape = ui.input(|i| i.key_pressed(egui::Key::Escape));
    if kit::secondary(ui, th, Icon::Close, "Stop").clicked() || escape {
        search.stop();
    }
    ui.ctx().request_repaint_after(Duration::from_millis(100));
}

fn candidate_card(ui: &mut egui::Ui, th: &Theme, c: &Candidate, n: usize, title: &str) -> bool {
    let mut used = false;
    ui.push_id(("candidate", n), |ui| {
        let _ = Card::new().title(title).show(ui, th, |ui| {
            for (place, w) in &c.filled {
                kit::kv(ui, th, &format!("Word {}", place + 1), w);
            }
            kit::kv(
                ui,
                th,
                &format!("Address on {}", network_name(c.network)),
                &c.address,
            );
            if c.recent {
                ok_line(
                    ui,
                    th,
                    "Made by a recent version of Credits, so most likely yours",
                );
            }
            used = Button::secondary("Use this phrase")
                .compact()
                .show(ui, th)
                .clicked();
        });
        ui.add_space(space::XS);
    });
    used
}

/// What the search found. Returns the words of the phrase the person picks.
pub(super) fn outcome(ui: &mut egui::Ui, th: &Theme, o: &Outcome) -> Option<String> {
    match o {
        Outcome::Fits(list, n) if list.len() == 1 && *n == 1 => {
            ok_line(ui, th, "One phrase fits. Check its address if you know it.");
            candidate_card(ui, th, &list[0], 0, "Your phrase").then(|| list[0].words.clone())
        }
        Outcome::Fits(list, n) => {
            kit::subheading(ui, th, &format!("{n} phrases fit. Which is yours?"));
            kit::para(
                ui,
                th,
                "If you know your address, pick the one that has it. Otherwise try the most likely one first: a wrong phrase opens an empty wallet, and you can restore again.",
            );
            if list.len() < *n {
                kit::note(
                    ui,
                    th,
                    &format!(
                        "Showing {} of {n}. Give your address to find yours.",
                        list.len()
                    ),
                );
            }
            ui.add_space(space::XS);
            let mut picked = None;
            for (k, c) in list.iter().enumerate() {
                if candidate_card(ui, th, c, k, &format!("Phrase {}", k + 1)) {
                    picked = Some(c.words.clone());
                }
            }
            picked
        }
        Outcome::Matched(c) => {
            ok_line(ui, th, "Found it: this phrase has your address.");
            candidate_card(ui, th, c, 0, "Your phrase").then(|| c.words.clone())
        }
        Outcome::NoneFit => {
            error(
                ui,
                th,
                "No phrase fits these words. One you filled in may be wrong: set the one you're least sure of to None and search again.",
            );
            None
        }
        Outcome::NoAddressMatch(n) => {
            error(
                ui,
                th,
                &format!(
                    "None of the {n} phrases that fit has that address. Check the address, and the words you filled in."
                ),
            );
            None
        }
        Outcome::Stopped => {
            // Stays until something changes or a new search starts, so it is seen.
            kit::note(ui, th, "Stopped. Nothing was kept.");
            None
        }
    }
}
