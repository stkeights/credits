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

//! Starting a pledge that pays out in stages: the stage editor inside Group pledges' "Start
//! one", and its review. The schedule is checked with the rule every node applies
//! (`milestones::schedule`), as the person types.

use eframe::egui;
use xcr_sdk::history::utc_date_string;
use xcr_sdk::milestone_pledges::{MAX_TRANCHES, MIN_TRANCHES};
use xcr_types::Amount;
use xcr_ui::{TextRole, space};

use crate::backend::UserCommand;
use crate::backend::milestones::{
    MAX_STAGE_DAYS, MilestoneCommand, Stage, parse_percent, percent, schedule,
};
use crate::kit;
use crate::review::Review;
use crate::together_tab::{when, who};

/// How long after the deadline a later stage may be paid: short picks, up to core's limit.
const STAGE_DAYS: [u32; 9] = [1, 7, 14, 30, 60, 90, 180, 365, MAX_STAGE_DAYS];

/// One stage as typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageRow {
    pub percent: String,
    /// Days after the deadline; unused for the first stage, which is paid at funding.
    pub days: u32,
}

/// A schedule to start from: half when the goal is reached, half a month after the deadline.
/// Nothing about it is risky to the person choosing it, and every value can be changed.
pub(crate) fn starting_rows() -> Vec<StageRow> {
    vec![
        StageRow {
            percent: String::from("50"),
            days: 0,
        },
        StageRow {
            percent: String::from("50"),
            days: 30,
        },
    ]
}

/// The stages as core reads them, or what is missing, in the button's words.
pub(crate) fn read_stages(
    rows: &[StageRow],
    deadline_days: u32,
    now: u64,
) -> Result<Vec<Stage>, String> {
    let mut stages = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let share_bps =
            parse_percent(&row.percent).ok_or_else(|| format!("Check stage {}'s share", i + 1))?;
        stages.push(Stage {
            share_bps,
            after_days: if i == 0 { 0 } else { row.days },
        });
    }
    let total: u32 = stages.iter().map(|s| u32::from(s.share_bps)).sum();
    if total != 10_000 {
        return Err(format!(
            "Stages add up to {}, not 100%",
            percent_total(total)
        ));
    }
    let deadline = now.saturating_add(u64::from(deadline_days) * 86_400);
    schedule(&stages, deadline, now)?;
    Ok(stages)
}

/// "1 day", "2 weeks", "1 year", "45 days".
pub(crate) fn span(days: u32) -> String {
    match days {
        1 => String::from("1 day"),
        7 => String::from("1 week"),
        14 => String::from("2 weeks"),
        365 => String::from("1 year"),
        MAX_STAGE_DAYS => String::from("2 years"),
        d => format!("{d} days"),
    }
}

fn percent_total(bps: u32) -> String {
    u16::try_from(bps).map_or_else(|_| String::from("over 100%"), percent)
}

/// The stage editor. Returns the stages once they make a schedule the network accepts.
pub fn editor(
    ui: &mut egui::Ui,
    th: &xcr_ui::Theme,
    rows: &mut Vec<StageRow>,
    deadline_days: u32,
    now: u64,
) -> Result<Vec<Stage>, String> {
    if rows.len() < MIN_TRANCHES {
        *rows = starting_rows();
    }
    let pal = &th.pal;
    let deadline = now.saturating_add(u64::from(deadline_days) * 86_400);
    let count = rows.len();
    for (i, row) in rows.iter_mut().enumerate() {
        ui.push_id(("stage", i), |ui| {
            pal.well_frame(8, 6).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    if i == 0 {
                        kit::subheading(ui, th, "Stage 1: paid when the goal is reached");
                    } else {
                        kit::subheading(ui, th, &format!("Stage {}:", i + 1));
                        egui::ComboBox::from_id_salt(("stage_days", i))
                            .selected_text(span(row.days))
                            .show_ui(ui, |ui| {
                                for d in STAGE_DAYS {
                                    ui.selectable_value(&mut row.days, d, span(d));
                                }
                            });
                        ui.label(TextRole::Subhead.text("after the deadline").color(pal.text));
                    }
                });
                if i > 0 {
                    let at = deadline.saturating_add(u64::from(row.days) * 86_400);
                    ui.label(
                        TextRole::Caption
                            .text(format!(
                                "Around {} ({})",
                                utc_date_string(at),
                                when(at, now)
                            ))
                            .color(pal.text_muted),
                    );
                }
                ui.horizontal(|ui| {
                    ui.label(
                        TextRole::Subhead
                            .text("Share of the pot")
                            .color(pal.text_muted),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut row.percent)
                            .hint_text("e.g. 25")
                            .margin(egui::Margin::symmetric(8, 6))
                            .desired_width(70.0),
                    );
                    ui.label("%");
                });
            });
        });
        ui.add_space(space::XXS);
    }
    kit::button_row(ui, |ui| {
        if count < MAX_TRANCHES && kit::tertiary(ui, th, "Add a stage").clicked() {
            let days = rows
                .last()
                .map_or(30, |r| r.days.saturating_mul(2).clamp(30, MAX_STAGE_DAYS));
            rows.push(StageRow {
                percent: String::new(),
                days,
            });
        }
        if count > MIN_TRANCHES && kit::tertiary(ui, th, "Remove the last stage").clicked() {
            rows.pop();
        }
    });
    read_stages(rows, deadline_days, now)
}

/// "25% when the goal is reached", "35% around 2027-02-01".
pub(crate) fn stage_line(stage: &Stage, index: usize, deadline: u64, goal: Amount) -> String {
    let share = u128::from(goal.bits()) * u128::from(stage.share_bps) / 10_000;
    let share = Amount::from_bits(u64::try_from(share).unwrap_or(u64::MAX));
    let what = format!(
        "{} (about {} of the goal)",
        percent(stage.share_bps),
        share.format_display()
    );
    if index == 0 {
        format!("{what} when the goal is reached")
    } else {
        let at = deadline.saturating_add(u64::from(stage.after_days) * 86_400);
        format!(
            "{what} around {}, {} after the deadline",
            utc_date_string(at),
            span(stage.after_days)
        )
    }
}

/// The review for opening a pledge paid in stages.
pub fn review(
    title: String,
    beneficiary: &str,
    goal: Amount,
    days: u32,
    stages: Vec<Stage>,
    now: u64,
) -> Review {
    let deadline = now.saturating_add(u64::from(days) * 86_400);
    let lines: Vec<(String, String)> = stages
        .iter()
        .enumerate()
        .map(|(i, s)| (format!("Stage {}", i + 1), stage_line(s, i, deadline, goal)))
        .collect();
    let cmd = UserCommand::Milestones(MilestoneCommand::Create {
        beneficiary: beneficiary.trim().to_owned(),
        title: title.clone(),
        goal,
        days,
        stages,
    });
    let r = Review::new(
        "You're opening a pledge paid in stages",
        "Open the pledge",
        cmd,
    )
    .hero(format!("Goal {}", goal.format_display()))
    .line("For", title);
    let r = who(r, "Pays", beneficiary).line(
        "Deadline",
        format!("in {days} days ({})", utc_date_string(deadline)),
    );
    lines
        .into_iter()
        .fold(r, |r, (k, v)| r.line(k, v))
        .line("Cost to open", "Free")
        .warn("If the goal isn't reached by the deadline, every backer gets their money back. If it is, the stages are paid on their dates unless backers who pledged more than half of the pot stop them; what isn't paid yet then goes back to every backer.")
        .warn("Once open, the stages can't be changed and the pledge can't be cancelled.")
}
