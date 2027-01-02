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

//! What the search for missing words shows: its progress with Stop while it runs, then the
//! phrases that fit, each with the words it filled in and the address it has, so the person
//! recognises their wallet rather than guessing.

use std::time::Duration;

use egui::{RichText, Ui};
use xcr_consensus::NetworkProfile;
use xcr_ui::Card;

use super::super::theme::Palette;
use super::super::widgets;
use super::phrase_fix::State;
use crate::core::recovery::search::{Candidate, Outcome, Progress};

pub(super) fn running(ui: &mut Ui, pal: &Palette, st: &mut State) {
    let Some(search) = &st.search else { return };
    let (fraction, words) = match search.progress() {
        Progress::Narrowing(d, t) => (
            d as f32 / t.max(1) as f32,
            format!(
                "Checking which phrases fit: {} of {}",
                xcr_primitives::group_thousands(u128::from(d)),
                xcr_primitives::group_thousands(u128::from(t))
            ),
        ),
        Progress::Comparing(d, t) => (
            d as f32 / t.max(1) as f32,
            format!(
                "Comparing with your address: {} of {}",
                xcr_primitives::group_thousands(u128::from(d)),
                xcr_primitives::group_thousands(u128::from(t))
            ),
        ),
    };
    widgets::meter(ui, fraction, pal.primary, &words);
    widgets::note(ui, pal, &words);
    widgets::note(
        ui,
        pal,
        "This runs on this phone. You can stop at any time.",
    );
    if widgets::secondary(ui, pal, "Stop").clicked() {
        search.stop();
    }
    ui.ctx().request_repaint_after(Duration::from_millis(100));
}

fn candidate_card(ui: &mut Ui, pal: &Palette, c: &Candidate, n: usize, title: &str) -> bool {
    let theme = widgets::th(ui, pal);
    let mut used = false;
    ui.push_id(("candidate", n), |ui| {
        let _ = Card::new().title(title).show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
            for (place, w) in &c.filled {
                widgets::kv(
                    ui,
                    pal,
                    &format!("Word {}", place + 1),
                    RichText::new(*w).font(xcr_ui::mono(15.0)),
                );
            }
            let net = if c.network == NetworkProfile::Mainnet {
                "Mainnet"
            } else {
                "Practice network"
            };
            widgets::kv(
                ui,
                pal,
                &format!("Address on {net}"),
                RichText::new(&c.address).font(xcr_ui::mono(15.0)),
            );
            if c.recent {
                widgets::ok_line(
                    ui,
                    pal,
                    "Made by a recent version of Credits, so most likely yours",
                );
            }
            used = widgets::secondary(ui, pal, "Use this phrase").clicked();
        });
    });
    used
}

/// What the search found. Returns the words of the phrase the person picks.
pub(super) fn outcome(ui: &mut Ui, pal: &Palette, o: &Outcome) -> Option<String> {
    match o {
        Outcome::Fits(list, n) if list.len() == 1 && *n == 1 => {
            widgets::ok_line(
                ui,
                pal,
                "One phrase fits. Check its address if you know it.",
            );
            candidate_card(ui, pal, &list[0], 0, "Your phrase").then(|| list[0].words.clone())
        }
        Outcome::Fits(list, n) => {
            widgets::label(ui, pal, &format!("{n} phrases fit. Which is yours?"));
            widgets::note(
                ui,
                pal,
                "If you know your address, pick the one that has it. Otherwise try the most likely one first: a wrong phrase opens an empty wallet, and you can restore again.",
            );
            if list.len() < *n {
                widgets::note(
                    ui,
                    pal,
                    &format!(
                        "Showing {} of {n}. Give your address to find yours.",
                        list.len()
                    ),
                );
            }
            let mut picked = None;
            for (k, c) in list.iter().enumerate() {
                if candidate_card(ui, pal, c, k, &format!("Phrase {}", k + 1)) {
                    picked = Some(c.words.clone());
                }
            }
            picked
        }
        Outcome::Matched(c) => {
            widgets::ok_line(ui, pal, "Found it: this phrase has your address.");
            candidate_card(ui, pal, c, 0, "Your phrase").then(|| c.words.clone())
        }
        Outcome::NoneFit => {
            widgets::error(
                ui,
                pal,
                "No phrase fits these words. One you filled in may be wrong: set the one you're least sure of to None and search again.",
            );
            None
        }
        Outcome::NoAddressMatch(n) => {
            widgets::error(
                ui,
                pal,
                &format!(
                    "None of the {n} phrases that fit has that address. Check the address, and the words you filled in."
                ),
            );
            None
        }
        Outcome::Stopped => {
            // Stays until something changes or a new search starts, so it is seen.
            widgets::note(ui, pal, "Stopped. Nothing was kept.");
            None
        }
    }
}
