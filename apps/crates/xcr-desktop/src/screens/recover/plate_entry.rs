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

//! Restoring from a metal plate: the 44 groups in a grid laid out like the plate, 11 rows of
//! four, typed from the keyboard. Three digits move on to the next group, Tab and Shift+Tab
//! move too, and `?` (or right-click, Can't read) marks a group that can't be read. A running
//! count says how many more groups the plate can lose.

use eframe::egui::{self, Id, RichText};
use xcr_consensus::NetworkProfile;
use xcr_ui::{Banner, Icon, StatusChip, TextField, TextRole, Theme, Tone, space};

use super::{error, ok_line, primary};
use crate::kit;
use crate::recovery::plate::{
    self, Cell, CodeProblem, GROUPS, PER_ROW, PlateProblem, ROWS, SPARE, Tally,
};
use crate::recovery::scrub;

/// A plate that was read, as the screen shows it.
pub(super) struct Found {
    pub(super) words: String,
    pub(super) filled_in: Vec<usize>,
    pub(super) corrected: Vec<usize>,
    pub(super) address: String,
    pub(super) network: NetworkProfile,
}

#[derive(Default)]
pub(super) struct State {
    texts: Vec<String>,
    /// A group (0-based) to move the cursor to on the next frame.
    focus: Option<usize>,
    /// "I have it as a code" is open, and what was pasted there.
    code_open: bool,
    code: String,
    code_problem: Option<CodeProblem>,
    problem: Option<PlateProblem>,
    pub(super) found: Option<Found>,
}

/// What a group's box holds when it can't be read.
const UNREADABLE: &str = "???";

impl State {
    fn ensure(&mut self) {
        if self.texts.len() != GROUPS {
            self.texts = vec![String::new(); GROUPS];
        }
    }

    pub(super) fn scrub(&mut self) {
        for t in &mut self.texts {
            scrub(t);
        }
        scrub(&mut self.code);
        if let Some(mut f) = self.found.take() {
            scrub(&mut f.words);
        }
        *self = Self::default();
    }

    /// Fills the groups from a whole code, e.g. one pasted into the 24-word box.
    pub(super) fn take_code(&mut self, code: &str) {
        self.ensure();
        self.code_open = true;
        match plate::parse_code(code) {
            Ok(cells) => {
                for (i, c) in cells.iter().enumerate() {
                    scrub(&mut self.texts[i]);
                    self.texts[i] = match c {
                        Cell::Value(v) => format!("{v:03}"),
                        _ => UNREADABLE.to_owned(),
                    };
                }
                self.code_problem = None;
            }
            Err(p) => self.code_problem = Some(p),
        }
        self.problem = None;
    }

    fn cells(&self) -> Vec<Cell> {
        self.texts
            .iter()
            .map(|t| plate::read_cell(t, t.contains('?')))
            .collect()
    }

    pub(super) fn holds_input(&self) -> bool {
        self.texts.iter().any(|t| !t.is_empty()) || !self.code.is_empty() || self.found.is_some()
    }
}

/// Keeps a group's box to three digits, or `???` once a `?` is typed in it.
fn clean(text: &mut String) {
    if text.contains('?') {
        if text != UNREADABLE {
            scrub(text);
            *text = UNREADABLE.to_owned();
        }
        return;
    }
    plate::clean_group(text);
}

/// Draws the plate entry. Returns the 24 words once the person uses them.
pub(super) fn show(
    ui: &mut egui::Ui,
    th: &Theme,
    network: NetworkProfile,
    st: &mut State,
) -> Option<String> {
    st.ensure();
    if st.found.is_some() {
        return super::plate_found::found(ui, th, st);
    }
    kit::para(
        ui,
        th,
        "Type the 44 groups as they are on your plate, row by row. For a group that's worn or scratched, type ? or right-click it and choose Can't read.",
    );
    ui.add_space(space::SM);
    let cells = st.cells();
    let tally = Tally::of(&cells);
    spare_room(ui, th, &tally);
    ui.add_space(space::SM);
    grid(ui, th, st, &cells);
    if let Some(i) = tally.first_invalid {
        let (r, c) = plate::place(i);
        error(
            ui,
            th,
            &format!(
                "Row {r}, group {c}: groups go from 000 to 255. Check it, or mark it as can't read."
            ),
        );
    }
    ui.add_space(space::SM);
    code_box(ui, th, st);
    ui.add_space(space::MD);

    // Error prevention (Nielsen 5): the button says what is still missing instead of
    // greying out, and the plate is only read once every group is accounted for.
    let label = if let Some(i) = tally.first_invalid {
        let (r, c) = plate::place(i);
        format!("Check row {r}, group {c}")
    } else if tally.empty > 0 {
        format!("Enter all 44 groups ({} to go)", tally.empty)
    } else if tally.unreadable > SPARE {
        String::from("Too many groups can't be read")
    } else {
        String::from("Rebuild my wallet")
    };
    if primary(ui, th, &label, tally.ready()).clicked() {
        match plate::rebuild(&cells) {
            Ok(r) => {
                let keys = xcr_sdk::network_seed(r.seed.as_bytes(), network);
                let address = xcr_sdk::pocket_keypair(&keys).address().short_hex();
                st.found = Some(Found {
                    words: r.words.clone(),
                    filled_in: r.filled_in.clone(),
                    corrected: r.corrected.clone(),
                    address,
                    network,
                });
                st.problem = None;
            }
            Err(p) => st.problem = Some(p),
        }
    }
    if let Some(p) = st.problem {
        error(ui, th, problem_text(p));
    }
    None
}

fn problem_text(p: PlateProblem) -> &'static str {
    match p {
        PlateProblem::Unfinished => "Every group needs a number from 000 to 255, or Can't read.",
        PlateProblem::TooManyUnreadable(_) => {
            "More than 8 groups are marked can't read. Look again at those: it needs at least 36 of the 44."
        }
        PlateProblem::DoesNotFit => {
            "These groups don't fit together. Check each one against your plate. If you're unsure of a group, mark it as can't read rather than guessing."
        }
        PlateProblem::NotAPlate => {
            "These numbers read as a whole, but not as a Credits plate. Check the rows are in order, and that this is the right plate."
        }
    }
}

/// How many groups can't be read, and how many more the plate can lose: words and a bar,
/// never colour alone (WCAG 1.4.1).
fn spare_room(ui: &mut egui::Ui, th: &Theme, t: &Tally) {
    kit::button_row(ui, |ui| {
        let done = t.filled + t.unreadable;
        let tone = if done == GROUPS {
            Tone::Success
        } else {
            Tone::Neutral
        };
        StatusChip::new(tone, Icon::Phrase, format!("{done} of 44 groups")).show(ui, th);
        if t.unreadable > 0 {
            let tone = if t.unreadable > SPARE {
                Tone::Danger
            } else {
                Tone::Warning
            };
            StatusChip::new(tone, Icon::Hide, format!("{} can't be read", t.unreadable))
                .show(ui, th);
        }
    });
    let used = t.unreadable.min(SPARE);
    let tone = if t.unreadable > SPARE {
        Tone::Danger
    } else {
        Tone::Info
    };
    kit::meter(
        ui,
        th,
        used as f32 / SPARE as f32,
        &format!("{used} of {SPARE} spare groups used"),
        tone,
    );
    match t.spare_left() {
        Some(SPARE) => {
            kit::note(
                ui,
                th,
                "Up to 8 groups can be unreadable and the wallet still rebuilt.",
            );
        }
        Some(0) => {
            let _ = Banner::warning("8 can't be read: that's the most it can rebuild from.")
                .message("Every other group must be exactly right.")
                .show(ui, th);
        }
        Some(n) => ok_line(
            ui,
            th,
            &format!("It can still rebuild your wallet with up to {n} more groups unreadable."),
        ),
        None => error(
            ui,
            th,
            &format!(
                "{} groups can't be read, and the most is 8. Look again at the ones you marked: a careful reading of one or two is enough.",
                t.unreadable
            ),
        ),
    }
}

/// The 44 boxes, laid out like the plate.
fn grid(ui: &mut egui::Ui, th: &Theme, st: &mut State, cells: &[Cell]) {
    let pal = &th.pal;
    pal.well().show(ui, |ui| {
        egui::Grid::new("plate_entry")
            .num_columns(PER_ROW + 1)
            .spacing(egui::vec2(space::XS, space::XS))
            .show(ui, |ui| {
                for r in 0..ROWS {
                    ui.label(
                        RichText::new(format!("{:>2}", r + 1))
                            .font(xcr_ui::mono(12.0))
                            .color(pal.text_faint),
                    );
                    for c in 0..PER_ROW {
                        let i = r * PER_ROW + c;
                        group_box(ui, th, st, i, cells[i]);
                    }
                    ui.end_row();
                }
            });
    });
}

fn group_box(ui: &mut egui::Ui, th: &Theme, st: &mut State, i: usize, cell: Cell) {
    let pal = &th.pal;
    let (r, c) = plate::place(i);
    let id = Id::new(("plate-group", i));
    let color = match cell {
        Cell::Unreadable => pal.text_faint,
        Cell::Invalid => pal.danger,
        _ => pal.text,
    };
    let resp = ui.add(
        egui::TextEdit::singleline(&mut st.texts[i])
            .id(id)
            .font(xcr_ui::mono(16.0))
            .text_color(color)
            .desired_width(52.0)
            .char_limit(3)
            .hint_text("000"),
    );
    let name = format!("Row {r}, group {c}");
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::TextEdit, true, &name));
    let resp = resp.on_hover_text(format!("{name}. Type ? if you can't read it."));
    if st.focus == Some(i) {
        resp.request_focus();
        st.focus = None;
    }
    if resp.changed() {
        clean(&mut st.texts[i]);
        st.problem = None;
        // Three digits typed, or a group marked: on to the next, as on the plate.
        if st.texts[i].len() == 3 && i + 1 < GROUPS {
            st.focus = Some(i + 1);
        }
    }
    resp.context_menu(|ui| {
        if ui.button("Can't read").clicked() {
            scrub(&mut st.texts[i]);
            st.texts[i] = UNREADABLE.to_owned();
            st.problem = None;
            ui.close_menu();
        }
        if ui.button("Clear").clicked() {
            scrub(&mut st.texts[i]);
            st.problem = None;
            ui.close_menu();
        }
    });
}

/// Pasting a whole backup code, behind one click: most people have only the plate.
fn code_box(ui: &mut egui::Ui, th: &Theme, st: &mut State) {
    if !st.code_open {
        if kit::tertiary(ui, th, "I have it as a code (xcrcentury1_…)").clicked() {
            st.code_open = true;
        }
        return;
    }
    let r = TextField::new("Backup code", &mut st.code)
        .hint("xcrcentury1_…")
        .mono()
        .show(ui, th);
    if r.changed() && !st.code.trim().is_empty() {
        let mut code = std::mem::take(&mut st.code);
        st.take_code(&code);
        scrub(&mut code);
    }
    match &st.code_problem {
        Some(CodeProblem::Count(n)) => {
            error(
                ui,
                th,
                &format!("That code has {n} groups; a plate has 44."),
            );
        }
        Some(CodeProblem::Group(i)) => {
            let (r, c) = plate::place(*i);
            error(
                ui,
                th,
                &format!("Row {r}, group {c} of that code isn't a number from 000 to 255."),
            );
        }
        None => {
            ui.label(
                TextRole::Caption
                    .text("The groups fill in above, for you to check.")
                    .color(th.pal.text_faint),
            );
        }
    }
}
