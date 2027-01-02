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

//! Restoring from a metal plate: the 44 groups typed row by row, as they sit on the plate,
//! with "Can't read" on every group and a running count of how many more the plate can
//! lose. One row is open at a time and the others are one line each (progressive
//! disclosure), so the screen shows where every group stands without 44 boxes at once.

use egui::{Id, RichText, Ui};
use xcr_ui::{Card, StatusChip, TextRole, Tone};

use super::super::theme::Palette;
use super::super::widgets;
use crate::core::Network;
use crate::core::recovery::plate::{
    self, Cell, CodeProblem, GROUPS, PER_ROW, PlateProblem, ROWS, SPARE, Tally,
};
use crate::core::recovery::scrub;

/// A plate that was read, as the screen shows it.
pub(super) struct Found {
    pub(super) words: String,
    pub(super) filled_in: Vec<usize>,
    pub(super) corrected: Vec<usize>,
    pub(super) address: String,
    pub(super) network: Network,
}

#[derive(Default)]
pub(super) struct State {
    texts: Vec<String>,
    unreadable: Vec<bool>,
    /// The row open for typing (0-based).
    row: usize,
    /// A group (0-based) to move the cursor to on the next frame.
    focus: Option<usize>,
    /// "I have it as a code" is open, and what was pasted there.
    code_open: bool,
    code: String,
    code_problem: Option<CodeProblem>,
    pub(super) paste_code: bool,
    problem: Option<PlateProblem>,
    pub(super) found: Option<Found>,
}

impl State {
    fn ensure(&mut self) {
        if self.texts.len() != GROUPS {
            self.texts = vec![String::new(); GROUPS];
            self.unreadable = vec![false; GROUPS];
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
                    self.unreadable[i] = *c == Cell::Unreadable;
                    if let Cell::Value(v) = c {
                        self.texts[i] = format!("{v:03}");
                    }
                }
                self.code_problem = None;
                self.row = ROWS - 1;
            }
            Err(p) => self.code_problem = Some(p),
        }
        self.problem = None;
    }

    fn cells(&self) -> Vec<Cell> {
        self.texts
            .iter()
            .zip(&self.unreadable)
            .map(|(t, &u)| plate::read_cell(t, u))
            .collect()
    }

    /// True while anything typed is held (tests).
    pub(super) fn holds_input(&self) -> bool {
        self.texts.iter().any(|t| !t.is_empty())
            || self.unreadable.iter().any(|&u| u)
            || !self.code.is_empty()
            || self.found.is_some()
    }
}

/// Draws the plate entry. Returns the 24 words once the person uses them.
pub(super) fn show(ui: &mut Ui, pal: &Palette, network: Network, st: &mut State) -> Option<String> {
    st.ensure();
    if st.found.is_some() {
        return super::plate_found::found(ui, pal, st);
    }
    widgets::note(
        ui,
        pal,
        "Type the 44 groups row by row, as they are on your plate. If a group is worn or scratched, mark it as can't read.",
    );
    let cells = st.cells();
    let tally = Tally::of(&cells);
    spare_room(ui, pal, &tally);
    let theme = widgets::th(ui, pal);
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        for r in 0..ROWS {
            if r == st.row {
                row_editor(ui, pal, st, r, &cells);
            } else if row_line(ui, pal, r, &cells).clicked() {
                st.row = r;
            }
        }
    });
    code_box(ui, pal, st);

    // Error prevention (Nielsen 5): the button says what is still missing instead of
    // greying out, and the result is only tried once every group is accounted for.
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
    if widgets::primary(ui, pal, &label, tally.ready()).clicked() {
        match plate::rebuild(&cells) {
            Ok(r) => {
                let keys = xcr_sdk::network_seed(r.seed.as_bytes(), network.profile());
                let address = xcr_sdk::account_keypair(&keys).address().short_hex();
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
        widgets::error(ui, pal, problem_text(p));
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

/// How many groups can't be read, and how many more the plate can lose: shown as words and
/// a bar, never as colour alone (WCAG 1.4.1).
fn spare_room(ui: &mut Ui, pal: &Palette, t: &Tally) {
    let theme = widgets::th(ui, pal);
    ui.horizontal_wrapped(|ui| {
        let done = t.filled + t.unreadable;
        let tone = if done == GROUPS {
            Tone::Success
        } else {
            Tone::Neutral
        };
        StatusChip::new(tone, xcr_ui::Icon::Phrase, format!("{done} of 44 groups"))
            .show(ui, &theme);
        if t.unreadable > 0 {
            let tone = if t.unreadable > SPARE {
                Tone::Danger
            } else {
                Tone::Warning
            };
            StatusChip::new(
                tone,
                xcr_ui::Icon::Hide,
                format!("{} can't be read", t.unreadable),
            )
            .show(ui, &theme);
        }
    });
    let used = t.unreadable.min(SPARE) as f32 / SPARE as f32;
    let words = format!("{} of {SPARE} spare groups used", t.unreadable.min(SPARE));
    let fill = if t.unreadable > SPARE {
        pal.danger
    } else {
        pal.primary
    };
    widgets::meter(ui, used, fill, &words);
    match t.spare_left() {
        Some(SPARE) => widgets::note(
            ui,
            pal,
            "Up to 8 groups can be unreadable and the wallet still rebuilt.",
        ),
        Some(0) => widgets::callout(
            ui,
            pal,
            widgets::Tone::Warning,
            "8 can't be read: that's the most it can rebuild from. Every other group must be exactly right.",
        ),
        Some(n) => widgets::ok_line(
            ui,
            pal,
            &format!("It can still rebuild your wallet with up to {n} more groups unreadable."),
        ),
        None => widgets::error(
            ui,
            pal,
            &format!(
                "{} groups can't be read, and the most is 8. Look again at the ones you marked: a careful reading of one or two is enough.",
                t.unreadable
            ),
        ),
    }
}

/// A closed row: its number and its four groups as typed, tappable to open.
fn row_line(ui: &mut Ui, pal: &Palette, r: usize, cells: &[Cell]) -> egui::Response {
    let shown: Vec<String> = (0..PER_ROW)
        .map(|c| match cells[r * PER_ROW + c] {
            Cell::Empty => "···".to_owned(),
            Cell::Value(v) => format!("{v:03}"),
            Cell::Unreadable => "???".to_owned(),
            Cell::Invalid => "!!!".to_owned(),
        })
        .collect();
    let text = RichText::new(format!("{:>2}   {}", r + 1, shown.join("-")))
        .font(xcr_ui::mono(15.0))
        .color(pal.text_muted);
    let resp = ui.add(
        egui::Button::new(text)
            .frame(false)
            .min_size(egui::vec2(ui.available_width(), super::super::theme::TOUCH)),
    );
    let label = format!("Row {}: {}", r + 1, shown.join(" "));
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &label));
    resp
}

/// The open row: four boxes, each with "Can't read".
fn row_editor(ui: &mut Ui, pal: &Palette, st: &mut State, r: usize, cells: &[Cell]) {
    ui.label(
        TextRole::Headline
            .text(format!("Row {}", r + 1))
            .color(pal.text),
    );
    for c in 0..PER_ROW {
        let i = r * PER_ROW + c;
        ui.horizontal(|ui| {
            let label = ui.label(
                TextRole::Subhead
                    .text(format!("Group {}", c + 1))
                    .color(pal.text_muted),
            );
            let id = Id::new(("plate-group", i));
            if st.unreadable[i] {
                ui.label(
                    RichText::new("???")
                        .font(xcr_ui::mono(18.0))
                        .color(pal.text_faint),
                );
            } else {
                let resp = ui
                    .add(
                        egui::TextEdit::singleline(&mut st.texts[i])
                            .id(id)
                            .font(xcr_ui::mono(18.0))
                            .margin(egui::Margin::symmetric(12, 12))
                            .min_size(egui::vec2(84.0, super::super::theme::TOUCH))
                            .char_limit(3)
                            .hint_text("000"),
                    )
                    .labelled_by(label.id);
                if st.focus == Some(i) {
                    resp.request_focus();
                    st.focus = None;
                }
                if resp.changed() {
                    plate::clean_group(&mut st.texts[i]);
                    st.problem = None;
                    // Three digits typed: on to the next group, as on a plate.
                    if st.texts[i].len() == 3 && i + 1 < GROUPS {
                        st.focus = Some(i + 1);
                        st.row = (i + 1) / PER_ROW;
                    }
                }
            }
            let mut on = st.unreadable[i];
            if ui
                .push_id(("cant-read", i), |ui| {
                    widgets::chip(ui, pal, "Can't read", on)
                })
                .inner
                .clicked()
            {
                on = !on;
                st.unreadable[i] = on;
                scrub(&mut st.texts[i]);
                st.problem = None;
            }
        });
        if cells[i] == Cell::Invalid {
            widgets::error(
                ui,
                pal,
                "Groups go from 000 to 255. Check this one, or mark it as can't read.",
            );
        }
    }
    ui.horizontal(|ui| {
        if r > 0 && widgets::pill(ui, pal, "Previous row").clicked() {
            st.row = r - 1;
        }
        if r + 1 < ROWS && widgets::pill(ui, pal, "Next row").clicked() {
            st.row = r + 1;
            st.focus = Some((r + 1) * PER_ROW);
        }
    });
}

/// Pasting a whole backup code, behind one tap: most people have only the plate.
fn code_box(ui: &mut Ui, pal: &Palette, st: &mut State) {
    if !st.code_open {
        if widgets::tertiary(ui, pal, "I have it as a code (xcrcentury1_…)").clicked() {
            st.code_open = true;
        }
        return;
    }
    let theme = widgets::th(ui, pal);
    let _ = Card::new()
        .title("Paste the whole code")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            let (r, pasted) = widgets::field_with_action(
                ui,
                pal,
                "Backup code",
                &mut st.code,
                "xcrcentury1_…",
                Some("Paste"),
            );
            if pasted {
                st.paste_code = true;
            }
            if r.changed() && !st.code.trim().is_empty() {
                let code = std::mem::take(&mut st.code);
                st.take_code(&code);
                let mut c = code;
                scrub(&mut c);
            }
            match &st.code_problem {
                Some(CodeProblem::Count(n)) => widgets::error(
                    ui,
                    pal,
                    &format!("That code has {n} groups; a plate has 44."),
                ),
                Some(CodeProblem::Group(i)) => {
                    let (r, c) = plate::place(*i);
                    widgets::error(
                        ui,
                        pal,
                        &format!("Row {r}, group {c} of that code isn't a number from 000 to 255."),
                    );
                }
                None => widgets::note(ui, pal, "The groups fill in above, for you to check."),
            }
        });
}
