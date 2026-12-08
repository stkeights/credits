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

//! Starting a pledge that pays out in stages: the stage editor inside "Start a pledge", and
//! its review. The schedule is checked with the rule every node applies
//! (`milestones::schedule`), as the person types.

use egui::{RichText, Ui};
use xcr_primitives::Amount;
use xcr_sdk::history::utc_date_string;

use super::{when, who};
use crate::core::Command;
use crate::core::controller::milestones::{
    MAX_STAGE_DAYS, MilestoneCommand, Stage, parse_percent, percent, schedule,
};
use crate::ui::Review;
use crate::ui::theme::{CAPTION, Palette};
use crate::ui::widgets;
use xcr_sdk::milestone_pledges::{MAX_TRANCHES, MIN_TRANCHES};

/// How long after the deadline a later stage may be paid: short picks, up to core's limit.
const STAGE_DAYS: [u32; 9] = [1, 7, 14, 30, 60, 90, 180, 365, MAX_STAGE_DAYS];

/// One stage as typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StageRow {
    pub percent: String,
    /// Days after the deadline; unused for the first stage, which is paid at funding.
    pub days: u32,
}

/// A schedule to start from: half when the goal is reached, half a month after the deadline.
/// Nothing about it is risky to the person choosing it, and every value can be changed.
pub(super) fn starting_rows() -> Vec<StageRow> {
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
pub(super) fn read_stages(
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
fn span(days: u32) -> String {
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
pub(super) fn editor(
    ui: &mut Ui,
    pal: &Palette,
    rows: &mut Vec<StageRow>,
    deadline_days: u32,
    now: u64,
) -> Result<Vec<Stage>, String> {
    if rows.len() < MIN_TRANCHES {
        *rows = starting_rows();
    }
    let deadline = now.saturating_add(u64::from(deadline_days) * 86_400);
    let count = rows.len();
    for (i, row) in rows.iter_mut().enumerate() {
        ui.push_id(("stage", i), |ui| {
            ui.separator();
            if i == 0 {
                widgets::label(ui, pal, "Stage 1: paid when the goal is reached");
            } else {
                ui.horizontal_wrapped(|ui| {
                    widgets::label(ui, pal, &format!("Stage {}:", i + 1));
                    let labels: Vec<String> = STAGE_DAYS.iter().map(|d| span(*d)).collect();
                    let id = format!("stage_days_{i}");
                    if let Some(k) = widgets::chip_picker(ui, pal, &id, &span(row.days), &labels) {
                        row.days = STAGE_DAYS[k];
                    }
                    widgets::label(ui, pal, "after the deadline");
                });
                let at = deadline.saturating_add(u64::from(row.days) * 86_400);
                ui.label(
                    RichText::new(format!(
                        "Around {} ({})",
                        utc_date_string(at),
                        when(at, now)
                    ))
                    .size(CAPTION)
                    .color(pal.text_muted),
                );
            }
            widgets::field(ui, pal, "Share of the pot (%)", &mut row.percent, "e.g. 25");
        });
    }
    ui.horizontal(|ui| {
        if count < MAX_TRANCHES && widgets::pill(ui, pal, "Add a stage").clicked() {
            let days = rows
                .last()
                .map_or(30, |r| r.days.saturating_mul(2).clamp(30, MAX_STAGE_DAYS));
            rows.push(StageRow {
                percent: String::new(),
                days,
            });
        }
        if count > MIN_TRANCHES && widgets::pill(ui, pal, "Remove the last stage").clicked() {
            rows.pop();
        }
    });
    read_stages(rows, deadline_days, now)
}

/// "25% when the goal is reached", "35% around 2027-02-01".
fn stage_line(stage: &Stage, index: usize, deadline: u64, goal: Amount) -> String {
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
pub(super) fn review(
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
    let cmd = Command::Milestones(MilestoneCommand::Create {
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

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_900_000_000;

    fn row(p: &str, days: u32) -> StageRow {
        StageRow {
            percent: p.into(),
            days,
        }
    }

    #[test]
    fn the_editor_says_what_the_schedule_is_missing() {
        assert_eq!(read_stages(&starting_rows(), 30, NOW).unwrap().len(), 2);
        let short = read_stages(&[row("25", 0), row("50", 30)], 30, NOW).unwrap_err();
        assert_eq!(short, "Stages add up to 75%, not 100%");
        assert_eq!(
            read_stages(&[row("x", 0), row("50", 30)], 30, NOW).unwrap_err(),
            "Check stage 1's share"
        );
        let order = read_stages(&[row("20", 0), row("40", 60), row("40", 30)], 30, NOW);
        assert!(order.unwrap_err().contains("later than the one before"));
        let ok = read_stages(&[row("25", 0), row("35", 30), row("40", 90)], 30, NOW).unwrap();
        assert_eq!(ok[2].after_days, 90);
        assert_eq!(ok[0].after_days, 0, "the first stage is paid at funding");
    }

    #[test]
    fn stages_read_in_plain_words() {
        let s = Stage {
            share_bps: 2_500,
            after_days: 0,
        };
        let goal = xcr_sdk::parse_decimal_xcr("400").unwrap();
        let line = stage_line(&s, 0, NOW, goal);
        assert!(line.starts_with("25% (about 100") && line.ends_with("when the goal is reached"));
        let later = stage_line(
            &Stage {
                share_bps: 7_500,
                after_days: 30,
            },
            1,
            NOW,
            goal,
        );
        assert!(later.contains("30 days after the deadline"), "{later}");
        assert_eq!(span(1), "1 day");
        assert_eq!(span(MAX_STAGE_DAYS), "2 years");
    }
}
