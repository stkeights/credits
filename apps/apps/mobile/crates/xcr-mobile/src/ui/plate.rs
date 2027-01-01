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

//! A metal plate backup: the recovery phrase's secret as 44 three-digit groups to stamp or
//! engrave (`xcr_sdk::format_century_backup_plate`). It is the same secret as the 24 words in
//! another form, so it is held to the same rules: shown only on request, never saved, never
//! copyable, wiped on leaving and on lock. Checking it works like checking the words: choose
//! three groups, each from four (recognition over recall, WCAG 3.3.8).

use egui::Ui;
use xcr_ui::{Banner, Button, Card, EmptyState, Icon, Step, Stepper};

use super::backup::{quiz, scrub_string, seed};
use super::theme::Palette;
use super::widgets;
use crate::core::recovery::plate::{PER_ROW, SPARE, place};
use crate::core::{Command, Controller};

/// How many groups the check asks for.
const QUESTIONS: usize = 3;

#[derive(Default)]
pub struct State {
    checking: bool,
    reveal: bool,
    plate: Option<String>,
    /// For each question: the group's position (0-based) and four choices.
    quiz: Vec<(usize, Vec<String>)>,
    picked: Vec<Option<usize>>,
}

impl State {
    /// Forgets the plate and the check. Called on leaving the screen and on lock.
    pub(super) fn scrub_secrets(&mut self) {
        if let Some(mut p) = self.plate.take() {
            scrub_string(&mut p);
        }
        for (_, choices) in &mut self.quiz {
            for c in choices {
                scrub_string(c);
            }
        }
        self.quiz.clear();
        self.picked.clear();
        self.reveal = false;
        self.checking = false;
    }

    /// True while anything secret is held.
    pub(super) fn holds_secrets(&self) -> bool {
        self.plate.is_some() || !self.quiz.is_empty() || self.reveal
    }
}

/// The plate's 44 groups in order, space-separated (for the check).
fn groups(plate: &str) -> String {
    plate
        .lines()
        .flat_map(|row| row.split('-'))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Draws the plate backup. Returns true once the plate is checked.
pub fn show(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State) -> bool {
    let theme = widgets::th(ui, pal);
    if st.reveal && st.plate.is_none() {
        st.plate = ctrl.recovery_plate();
    }
    let _ = Stepper::new(
        &[
            Step {
                title: "Stamp the 11 rows",
                detail: "On steel or titanium, in order.",
                actor: "You",
            },
            Step {
                title: "Check three groups",
                detail: "Choose each from four.",
                actor: "You",
            },
        ],
        usize::from(st.checking),
    )
    .show(ui, &theme);
    let plate = st.plate.clone();
    match plate {
        Some(p) if st.checking => check(ui, pal, ctrl, st, &p),
        p => {
            stamp(ui, pal, st, p.as_deref());
            false
        }
    }
}

fn stamp(ui: &mut Ui, pal: &Palette, st: &mut State, plate: Option<&str>) {
    let theme = widgets::th(ui, pal);
    let _ = Card::new().title("What a plate is").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::note(
            ui,
            pal,
            "The same secret as your 24 words, written as numbers instead. Either one restores this wallet; you don't need both.",
        );
        widgets::note(
            ui,
            pal,
            &format!(
                "Stamp or engrave it on steel or titanium. Metal survives fire and water, and the wallet can still be rebuilt if up to {SPARE} groups are scratched or worn away."
            ),
        );
    });
    let _ = Banner::warning("Anyone with this plate can take your money.")
        .message("Keep it as safe as your words. The app never saves it, so it's only here while you look.")
        .show(ui, &theme);
    if st.reveal {
        match plate {
            Some(p) => {
                plate_grid(ui, pal, p);
                widgets::note(
                    ui,
                    pal,
                    "Keep the rows in this order, four groups to a row. Stamping the row numbers too makes it easier to read back.",
                );
            }
            None => widgets::error(
                ui,
                pal,
                "The plate can't be made right now. Lock and unlock, then try again.",
            ),
        }
    } else {
        let _ = Card::new().show(ui, &theme, |ui| {
            if EmptyState::new(
                Icon::Phrase,
                "Your plate is hidden",
                "Make sure nobody can see your screen.",
            )
            .action("Show my plate")
            .show(ui, &theme)
            {
                st.reveal = true;
            }
        });
    }
    let reason = (!st.reveal || plate.is_none()).then_some("Show your plate first");
    if Button::primary("I've stamped it")
        .blocked(reason)
        .full_width()
        .show(ui, &theme)
        .clicked()
        && let Some(p) = plate
    {
        st.checking = true;
        st.quiz = quiz(&groups(p), seed());
        st.quiz.truncate(QUESTIONS);
        st.picked = vec![None; st.quiz.len()];
    }
}

fn check(ui: &mut Ui, pal: &Palette, ctrl: &Controller, st: &mut State, plate: &str) -> bool {
    let theme = widgets::th(ui, pal);
    let all = groups(plate);
    let list: Vec<&str> = all.split_whitespace().collect();
    let mut all_right = true;
    for (q, (pos, choices)) in st.quiz.iter().enumerate() {
        let (row, col) = place(*pos);
        let title = format!("Row {row}, group {col}");
        let _ = Card::new().title(&title).show(ui, &theme, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (i, c) in choices.iter().enumerate() {
                    let on = st.picked[q] == Some(i);
                    if ui
                        .push_id((q, i), |ui| widgets::chip(ui, pal, c, on))
                        .inner
                        .clicked()
                    {
                        st.picked[q] = Some(i);
                    }
                }
            });
            match st.picked[q] {
                Some(i) if choices[i] == list[*pos] => widgets::ok_line(ui, pal, "That's right"),
                Some(_) => widgets::error(ui, pal, "That's not this group. Check your plate."),
                None => {}
            }
        });
        all_right &= st.picked[q].is_some_and(|i| choices[i] == list[*pos]);
    }
    let reason = (!all_right).then_some("Choose the right group for each");
    let mut done = false;
    if Button::primary("Finish")
        .blocked(reason)
        .full_width()
        .show(ui, &theme)
        .clicked()
    {
        // A checked plate is a backup of the wallet, as checked words are.
        ctrl.send(Command::ConfirmBackup);
        st.scrub_secrets();
        done = true;
    }
    if widgets::tertiary(ui, pal, "Show my plate again").clicked() {
        st.checking = false;
        st.reveal = true;
    }
    done
}

/// The plate as core formats it, one row per line, with the row number beside it.
pub fn plate_grid(ui: &mut Ui, pal: &Palette, plate: &str) {
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::Grid::new("plate")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                for (i, row) in plate.lines().enumerate() {
                    ui.label(
                        egui::RichText::new(format!("{:>2}", i + 1))
                            .font(xcr_ui::mono(13.0))
                            .color(pal.text_faint),
                    );
                    ui.label(
                        egui::RichText::new(row)
                            .font(xcr_ui::mono(17.0))
                            .color(pal.text),
                    );
                    ui.end_row();
                }
            });
    });
    debug_assert!(plate.lines().all(|r| r.split('-').count() == PER_ROW));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_asks_three_groups_of_the_plate() {
        let plate = xcr_sdk::format_century_backup_plate(&[9u8; 32]);
        let all = groups(&plate);
        let list: Vec<&str> = all.split_whitespace().collect();
        assert_eq!(list.len(), 44);
        let q = quiz(&all, 7);
        assert_eq!(q.len(), QUESTIONS);
        for (pos, choices) in &q {
            assert!(choices.iter().any(|c| c == list[*pos]));
        }
    }

    #[test]
    fn leaving_or_locking_forgets_the_plate() {
        let plate = xcr_sdk::format_century_backup_plate(&[9u8; 32]);
        let mut st = State {
            checking: true,
            reveal: true,
            quiz: quiz(&groups(&plate), 3),
            plate: Some(plate),
            picked: vec![Some(0); 3],
        };
        assert!(st.holds_secrets());
        st.scrub_secrets();
        assert!(!st.holds_secrets());
        assert!(st.plate.is_none() && st.quiz.is_empty() && st.picked.is_empty());
        assert!(!st.checking);
    }
}
