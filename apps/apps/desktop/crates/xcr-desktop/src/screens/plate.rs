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

//! A metal plate backup, on Security and recovery next to the recovery phrase: the phrase's
//! secret as 44 three-digit groups to stamp or engrave (`xcr_sdk::format_century_backup_plate`).
//!
//! Why it works this way:
//!
//! - It is the same secret as the 24 words in another form, so it follows the same rules:
//!   shown only on request, never saved, never copyable (a clipboard is readable by other
//!   apps), and forgotten on Hide, on leaving the screen and on lock.
//! - Checking it works like checking the words: three groups, each picked from four, by
//!   recognition rather than recall (WCAG 2.2, 3.3.8). A wrong pick names the group to look at
//!   again and costs nothing.

use eframe::egui::{self, RichText};
use xcr_ui::{Banner, Button, Icon, Tone, space};

use crate::backend::UserCommand;
use crate::kit;
use crate::recovery::plate::{PER_ROW, SPARE, place};
use crate::recovery::scrub;
use crate::shell::Cx;

/// Groups asked for in a check.
const ASKED: usize = 3;
/// Choices offered for each.
const CHOICES: usize = 4;

#[derive(Default)]
pub struct PlateUi {
    show: bool,
    ask_password: bool,
    password: String,
    password_wrong: bool,
    plate: Option<String>,
    /// A check in progress: `(group from 0, choices)`.
    asked: Vec<(usize, Vec<String>)>,
    step: usize,
    wrong: bool,
}

impl PlateUi {
    /// Forgets the plate and any check of it.
    pub fn scrub(&mut self) {
        scrub(&mut self.password);
        if let Some(mut p) = self.plate.take() {
            scrub(&mut p);
        }
        for (_, choices) in &mut self.asked {
            for c in choices {
                scrub(c);
            }
        }
        *self = Self::default();
    }

    /// True while the plate or a check of it is held.
    pub fn holds_secrets(&self) -> bool {
        self.plate.is_some()
            || !self.asked.is_empty()
            || self.show
            || self.ask_password
            || !self.password.is_empty()
    }

    /// Starts a check: [`ASKED`] groups, each with the right one and other groups of the
    /// plate as choices, in a random order.
    fn start(&mut self, groups: &[&str], mut rand: impl FnMut() -> usize) {
        self.asked.clear();
        self.step = 0;
        self.wrong = false;
        let n = groups.len();
        let mut positions: Vec<usize> = Vec::new();
        while positions.len() < ASKED.min(n) {
            let p = rand() % n;
            if !positions.contains(&p) {
                positions.push(p);
            }
        }
        positions.sort_unstable();
        for p in positions {
            let mut choices = vec![groups[p].to_owned()];
            let mut guard = 0;
            while choices.len() < CHOICES && guard < 1_000 {
                guard += 1;
                let g = groups[rand() % n];
                if !choices.iter().any(|c| c == g) {
                    choices.push(g.to_owned());
                }
            }
            for i in (1..choices.len()).rev() {
                choices.swap(i, rand() % (i + 1));
            }
            self.asked.push((p, choices));
        }
    }
}

fn random_index() -> usize {
    let r = xcr_crypto::os_random_32();
    usize::from_le_bytes(r[..8].try_into().unwrap_or([0; 8]))
}

/// The plate's 44 groups in order.
fn groups(plate: &str) -> Vec<&str> {
    plate.lines().flat_map(|row| row.split('-')).collect()
}

/// The card, under the recovery phrase.
pub fn card(ui: &mut egui::Ui, cx: &Cx, st: &mut PlateUi) {
    let th = cx.th;
    kit::card(ui, &th, "Metal plate backup", |ui| {
        kit::para(
            ui,
            &th,
            "The same secret as your 24 words, written as numbers to stamp or engrave on steel or titanium. Either one restores this wallet; you don't need both.",
        );
        kit::para(
            ui,
            &th,
            &format!(
                "Metal survives fire and water, and the wallet can still be rebuilt if up to {SPARE} of the 44 groups are scratched or worn away."
            ),
        );
        ui.add_space(space::SM);
        if (st.show || !st.asked.is_empty()) && st.plate.is_none() {
            st.plate = cx.host.secrets.recovery_plate();
        }
        let Some(plate) = st.plate.clone() else {
            if st.show || !st.asked.is_empty() {
                let _ = Banner::info("Unlock to see your plate")
                    .message("The plate is only available while the wallet is unlocked.")
                    .show(ui, &th);
                return;
            }
            buttons(ui, cx, st, None);
            return;
        };
        if !st.asked.is_empty() {
            check(ui, cx, st, &plate);
        } else if st.show {
            shown(ui, cx, st, &plate);
        } else {
            buttons(ui, cx, st, Some(&plate));
        }
    });
}

fn buttons(ui: &mut egui::Ui, cx: &Cx, st: &mut PlateUi, plate: Option<&str>) {
    let th = cx.th;
    if st.ask_password {
        let err = st
            .password_wrong
            .then_some("That password didn't match this wallet.");
        let resp = xcr_ui::TextField::new("Wallet password", &mut st.password)
            .id_salt("reveal_plate_password")
            .password()
            .error(err)
            .show(ui, &th);
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(space::XS);
        kit::button_row(ui, |ui| {
            let can = !st.password.is_empty();
            if Button::primary("Confirm")
                .compact()
                .blocked((!can).then_some("Enter your password"))
                .show(ui, &th)
                .clicked()
                || (enter && can)
            {
                if cx.host.secrets.verify_passphrase(&st.password) {
                    st.show = true;
                    st.ask_password = false;
                    st.password_wrong = false;
                } else {
                    st.password_wrong = true;
                }
                scrub(&mut st.password);
            }
            if Button::tertiary("Cancel").compact().show(ui, &th).clicked() {
                st.ask_password = false;
                st.password_wrong = false;
                scrub(&mut st.password);
            }
        });
        return;
    }
    kit::button_row(ui, |ui| {
        if Button::secondary("Show my plate")
            .icon(Icon::Show)
            .compact()
            .show(ui, &th)
            .on_hover_text("Make sure nobody can see your screen.")
            .clicked()
        {
            if cx.snap.encrypted_on_disk {
                st.ask_password = true;
                st.password_wrong = false;
            } else {
                st.show = true;
            }
        }
        if Button::secondary("Check my plate")
            .icon(Icon::Check)
            .compact()
            .show(ui, &th)
            .on_hover_text("Have your plate ready: you pick 3 of its groups from a few choices.")
            .clicked()
        {
            let fetched;
            let p = match plate {
                Some(p) => p,
                None => {
                    fetched = cx.host.secrets.recovery_plate();
                    match fetched.as_deref() {
                        Some(p) => p,
                        None => return,
                    }
                }
            };
            st.start(&groups(p), random_index);
        }
    });
}

fn shown(ui: &mut egui::Ui, cx: &Cx, st: &mut PlateUi, plate: &str) {
    let th = cx.th;
    let _ = Banner::warning("Anyone with this plate can take your money.")
        .message("Keep it as safe as your words. The app never saves it and it can't be copied.")
        .show(ui, &th);
    ui.add_space(space::SM);
    plate_grid(ui, &th, plate);
    ui.add_space(space::XS);
    kit::note(
        ui,
        &th,
        "Keep the rows in this order, four groups to a row. Stamping the row numbers too makes it easier to read back.",
    );
    ui.add_space(space::SM);
    // No Copy button, on purpose: unlike the words, there is no need to paste a plate into
    // anything, and a clipboard is readable by other programs.
    if kit::secondary(ui, &th, Icon::Hide, "Hide").clicked() {
        st.scrub();
    }
}

/// The plate as core formats it, one row per line, with the row number beside it.
pub fn plate_grid(ui: &mut egui::Ui, th: &xcr_ui::Theme, plate: &str) {
    let pal = &th.pal;
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::Grid::new("metal_plate")
            .num_columns(2)
            .spacing(egui::Vec2::new(space::MD, space::XS))
            .show(ui, |ui| {
                for (i, row) in plate.lines().enumerate() {
                    ui.label(
                        RichText::new(format!("{:>2}", i + 1))
                            .font(xcr_ui::mono(12.0))
                            .color(pal.text_faint),
                    );
                    ui.label(RichText::new(row).font(xcr_ui::mono(16.0)).color(pal.text));
                    ui.end_row();
                }
            });
    });
    debug_assert!(plate.lines().all(|r| r.split('-').count() == PER_ROW));
}

fn check(ui: &mut egui::Ui, cx: &Cx, st: &mut PlateUi, plate: &str) {
    let th = cx.th;
    let all = groups(plate);
    let Some((pos, choices)) = st.asked.get(st.step).cloned() else {
        st.scrub();
        return;
    };
    let (row, col) = place(pos);
    kit::subheading(
        ui,
        &th,
        &format!(
            "Group {} of {}: which is row {row}, group {col} on your plate?",
            st.step + 1,
            st.asked.len()
        ),
    );
    ui.add_space(space::XXS);
    let mut picked = None;
    kit::button_row(ui, |ui| {
        for c in &choices {
            if Button::secondary(c.as_str())
                .compact()
                .show(ui, &th)
                .clicked()
            {
                picked = Some(c.clone());
            }
        }
    });
    if st.wrong {
        kit::status_line(
            ui,
            &th,
            Tone::Warning,
            Icon::Info,
            &format!(
                "That's not row {row}, group {col}. Look at your plate again; nothing is lost."
            ),
        );
    }
    if let Some(g) = picked {
        if all.get(pos) == Some(&g.as_str()) {
            st.wrong = false;
            st.step += 1;
            if st.step == st.asked.len() {
                // A checked plate is a checked copy of the phrase's secret.
                st.scrub();
                cx.send(UserCommand::ConfirmPlateChecked);
            }
        } else {
            st.wrong = true;
        }
    }
    if kit::tertiary(ui, &th, "Stop checking").clicked() {
        st.scrub();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_asks_three_groups_with_the_right_one_among_four() {
        let plate = xcr_sdk::format_century_backup_plate(&[9u8; 32]);
        let all = groups(&plate);
        assert_eq!(all.len(), 44);
        let mut seq = (0..).map(|i: usize| i.wrapping_mul(7919));
        let mut st = PlateUi::default();
        st.start(&all, || seq.next().unwrap());
        assert_eq!(st.asked.len(), ASKED);
        for (pos, choices) in &st.asked {
            assert!(choices.len() >= 2);
            assert!(choices.iter().any(|c| c == all[*pos]));
        }
    }

    #[test]
    fn hiding_leaving_or_locking_forgets_the_plate() {
        let plate = xcr_sdk::format_century_backup_plate(&[9u8; 32]);
        let mut st = PlateUi {
            show: true,
            plate: Some(plate.clone()),
            ..Default::default()
        };
        let mut n = 0usize;
        st.start(&groups(&plate), || {
            n += 7;
            n
        });
        assert!(st.holds_secrets());
        st.scrub();
        assert!(!st.holds_secrets());
    }
}
