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

//! Polls (only where the network's rules allow them).

use egui::{RichText, Ui};
use xcr_cli::community::{
    MAX_TITLE_BYTES, POLL_TOPICS, POLLS_CHANGE_NO_RULE, PollChoice, UPGRADES_DOC_URL,
    poll_topic_label,
};

use super::{PasteField, State, days_chip, paste_field, when, who};
use crate::core::controller::together::TogetherCommand;
use crate::core::{Command, Snapshot, fee};
use crate::ui::Review;
use crate::ui::theme::{CAPTION, Palette, SPACE_S, SUBHEAD};
use crate::ui::widgets::{self, Tone};

pub(super) fn polls(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    now: u64,
) -> Option<Review> {
    let mut review = None;
    let t = &snap.together;
    widgets::callout(ui, pal, Tone::Warning, POLLS_CHANGE_NO_RULE);
    ui.horizontal(|ui| {
        ui.hyperlink_to("How upgrades really happen", UPGRADES_DOC_URL);
        if widgets::pill(ui, pal, "Copy link").clicked() {
            ui.ctx().copy_text(UPGRADES_DOC_URL.to_owned());
        }
    });

    widgets::group_header(ui, pal, "Polls");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if t.polls.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                xcr_ui::Icon::Poll,
                "No polls yet",
                "Ask a question below.",
            );
        }
        for (i, p) in t.polls.iter().take(30).enumerate() {
            if i > 0 {
                ui.separator();
            }
            ui.label(RichText::new(&p.title).strong().color(pal.text));
            let about = if p.topic == "public_goods_signal" {
                poll_topic_label(&p.topic).to_owned()
            } else {
                format!("{}: {}", poll_topic_label(&p.topic), p.value)
            };
            let closes = if p.is_open(now) {
                format!("Closes {}", when(p.deadline_unix, now))
            } else {
                String::from("Closed")
            };
            ui.label(
                RichText::new(format!("{about} · {closes}"))
                    .size(SUBHEAD)
                    .color(pal.text_muted),
            );
            let total = p.yes.saturating_add(p.no).saturating_add(p.abstain).max(1);
            let pct = |v: u64| (v as f64 * 100.0 / total as f64).round() as u64;
            ui.label(
                RichText::new(format!(
                    "Yes {}% · No {}% · Abstain {}%",
                    pct(p.yes),
                    pct(p.no),
                    pct(p.abstain)
                ))
                .size(SUBHEAD)
                .color(pal.text),
            );
            if p.is_open(now) {
                ui.horizontal(|ui| {
                    for choice in [PollChoice::Yes, PollChoice::No, PollChoice::Abstain] {
                        if widgets::pill(ui, pal, choice.label()).clicked() {
                            let cmd = Command::Together(TogetherCommand::Vote { id: p.id, choice });
                            review = Some(
                                Review::new(
                                    "You're voting in a poll",
                                    format!("Vote {}", choice.label()),
                                    cmd,
                                )
                                .line("Poll", p.title.clone())
                                .line("Your vote", choice.label())
                                .line("Counts as", "your XCR balance")
                                .line("Network fee", "None")
                                .warn(POLLS_CHANGE_NO_RULE),
                            );
                        }
                    }
                });
            }
        }
    });

    widgets::group_header(ui, pal, "Ask a question");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::field(
            ui,
            pal,
            "Question",
            &mut st.poll_title,
            "e.g. Keep the hall open on Sundays?",
        );
        let labels: Vec<String> = POLL_TOPICS.iter().map(|(_, l)| (*l).to_owned()).collect();
        let topic = st.poll_topic.min(POLL_TOPICS.len() - 1);
        ui.horizontal(|ui| {
            ui.label(RichText::new("About").size(SUBHEAD).color(pal.text_muted));
            if let Some(i) =
                widgets::chip_picker(ui, pal, "poll_topic", POLL_TOPICS[topic].1, &labels)
            {
                st.poll_topic = i;
            }
        });
        if topic != 0 {
            widgets::field(
                ui,
                pal,
                "Suggested value",
                &mut st.poll_value,
                "a whole number",
            );
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Open for")
                    .size(SUBHEAD)
                    .color(pal.text_muted),
            );
            days_chip(ui, pal, "poll_days", &mut st.poll_days, &[1, 3, 7, 14, 30]);
        });
        let title = st.poll_title.trim().to_owned();
        let value = if topic == 0 {
            Some(0)
        } else {
            st.poll_value.trim().parse::<u64>().ok()
        };
        let key = POLL_TOPICS[topic].0;
        let missing = if title.is_empty() {
            Some(String::from("Write a question"))
        } else if title.len() > MAX_TITLE_BYTES {
            Some(String::from("Shorten the question"))
        } else {
            match value.map(|v| xcr_sdk::polls_and_deposit_filter::check_poll_parameter(key, v)) {
                None => Some(String::from("Enter a whole number")),
                Some(Err(e)) => Some(e.to_owned()),
                Some(Ok(())) => None,
            }
        };
        if let Some(m) = &missing
            && !title.is_empty()
        {
            widgets::error(ui, pal, m);
        }
        if widgets::primary(ui, pal, "Open the poll", missing.is_none()).clicked()
            && let Some(v) = value
        {
            let cmd = Command::Together(TogetherCommand::CreatePoll {
                title: title.clone(),
                topic: key.to_owned(),
                value: v,
                days: st.poll_days,
            });
            let mut r = Review::new("You're opening a poll", "Open the poll", cmd)
                .line("Question", title)
                .line("About", POLL_TOPICS[topic].1);
            if topic != 0 {
                r = r.line("Suggested value", v.to_string());
            }
            review = Some(
                r.line("Closes", format!("in {} days", st.poll_days))
                    .line("Network fee", fee().format_display())
                    .warn(POLLS_CHANGE_NO_RULE),
            );
        }
    });

    widgets::group_header(ui, pal, "Let someone vote for you");
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        paste_field(
            ui,
            pal,
            "Their @handle or address",
            &mut st.delegate,
            "@name",
            PasteField::Delegate,
            &mut st.paste,
        );
        let ok = !st.delegate.trim().is_empty();
        if widgets::primary(ui, pal, "Choose them", ok).clicked() {
            let d = st.delegate.trim().to_owned();
            let cmd = Command::Together(TogetherCommand::Delegate(d.clone()));
            review = Some(
                who(Review::new("You're choosing who votes for you", "Let them vote", cmd), "Votes for you", &d)
                    .line("Network fee", "None")
                    .warn("They can vote in polls for you until you choose someone else. They can't touch your money.")
                    .warn(POLLS_CHANGE_NO_RULE),
            );
        }
        ui.label(
            RichText::new(format!("{} wallets have chosen someone.", t.poll_delegates))
                .size(CAPTION)
                .color(pal.text_muted),
        );
    });
    ui.add_space(SPACE_S);
    review
}
