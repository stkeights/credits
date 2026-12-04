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

//! Mining and proving: earning on or off, how hard the processor works, the GPU's proving
//! boost, what this computer has earned and when the next payout lands.

use eframe::egui;
use xcr_ui::{Icon, StatTile, StatusChip, Tone, space};

use crate::backend::{
    ActiveNetworkMode, CpuPowerMode, UserCommand, mainnet_opens_in, mainnet_opens_text,
};
use crate::kit;
use crate::nav::Screen;
use crate::shell::Cx;

pub fn show(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::page_header(
        ui,
        &th,
        "Mining and proving",
        Screen::Mining.blurb(),
        |ui| {
            let chip = if snap.earning_enabled {
                StatusChip::new(Tone::Success, Icon::Earn, "Earning")
            } else {
                StatusChip::new(Tone::Neutral, Icon::Held, "Paused")
            };
            chip.show(ui, &th);
        },
    );

    // Figures across the top.
    let (earned, unit) = super::number_and_unit(snap, snap.session_earned);
    let hashrate = kit::count(snap.hashrate_hps);
    let threads = format!("{}", snap.active_threads);
    let gpu = kit::count(snap.gpu_evals_per_sec);
    let cols = kit::stat_columns(ui);
    let tiles: [(&str, &str, Option<&str>, Icon, Tone); 4] = [
        (
            "Earned this session",
            &earned,
            Some(unit),
            Icon::Coins,
            Tone::Success,
        ),
        ("Hash rate", &hashrate, Some("H/s"), Icon::Earn, Tone::Info),
        (
            "Processor threads",
            &threads,
            None,
            Icon::Node,
            Tone::Neutral,
        ),
        ("GPU proofs", &gpu, Some("per s"), Icon::Fast, Tone::Warning),
    ];
    for chunk in tiles.chunks(cols) {
        kit::columns(ui, cols, |c| {
            for (i, (label, value, unit, icon, tone)) in chunk.iter().enumerate() {
                let mut t = StatTile::new(label, value).icon(*icon, *tone);
                if let Some(u) = unit {
                    t = t.unit(u);
                }
                t.show(&mut c[i], &th);
            }
        });
        ui.add_space(space::CARD_GAP);
    }

    kit::split(
        ui,
        cx,
        |ui, cx| {
            kit::card(ui, &th, "Earning", |ui| {
                let mut on = snap.earning_enabled;
                if kit::toggle_row(
                    ui,
                    &th,
                    &mut on,
                    "Earn in the background",
                    "This computer helps run the network and earns XCR every 60 seconds.",
                )
                .changed()
                {
                    cx.send(UserCommand::SetEarningEnabled(on));
                }
                crate::phone_link_tab::mining_line(ui, &th, snap);
                kit::divider(ui, &th);
                kit::subheading(ui, &th, "Processor power");
                let modes = [CpuPowerMode::Eco, CpuPowerMode::Balanced, CpuPowerMode::Max];
                let mut sel = modes
                    .iter()
                    .position(|m| *m == snap.cpu_power_mode)
                    .unwrap_or(1);
                if kit::segments(ui, &th, &mut sel, &["Eco", "Balanced", "Max"]).changed() {
                    cx.send(UserCommand::SetCpuPowerMode(modes[sel]));
                }
                kit::note(
                    ui,
                    &th,
                    &format!(
                        "Eco keeps the computer quiet; Max earns most. Using {} of {} threads.",
                        snap.active_threads,
                        CpuPowerMode::total_system_cores()
                    ),
                );
                kit::divider(ui, &th);
                let mut gpu_on = snap.gpu_boost_enabled;
                if kit::toggle_row(
                    ui,
                    &th,
                    &mut gpu_on,
                    "Prove with the graphics card",
                    &format!(
                        "{} Speeds up the proofs that earn rewards; idles at 0 W when not needed.",
                        sentence(&snap.gpu_device_name)
                    ),
                )
                .changed()
                {
                    cx.send(UserCommand::SetGpuBoostEnabled(gpu_on));
                }
            });
        },
        |ui, _| {
            kit::card(ui, &th, "Next payout", |ui| {
                // Still words, no bar filling up: a payout every minute is a fact, not
                // something to watch or wait for (no countdown pressure, no variable-reward
                // pull; DESIGN.md §1.8 and §4 motion). Home says the same.
                if snap.earning_enabled {
                    kit::status_line(
                        ui,
                        &th,
                        Tone::Success,
                        Icon::Pending,
                        &format!(
                            "Within a minute, at the end of epoch {}",
                            kit::count(snap.epoch)
                        ),
                    );
                } else {
                    kit::status_line(ui, &th, Tone::Neutral, Icon::Pending, "Earning is paused");
                }
                ui.add_space(space::SM);
                kit::kv(
                    ui,
                    &th,
                    "Your weight this epoch",
                    &snap.local_epoch_weight.to_string(),
                );
                kit::kv(
                    ui,
                    &th,
                    "Computers earning",
                    &snap.active_miners.max(1).to_string(),
                );
            });
            kit::card(ui, &th, "Balance over time", |ui| {
                kit::area_chart(
                    ui,
                    &th,
                    &snap.balance_history,
                    140.0,
                    snap.hide_figures,
                    "XCR",
                    "Your balance appears here after the first few minutes.",
                );
            });
            kit::card(ui, &th, "Mainnet", |ui| {
                if snap.active_mode == ActiveNetworkMode::MainnetLiveOrStandby {
                    if snap.mainnet_open {
                        kit::status_line(
                            ui,
                            &th,
                            Tone::Success,
                            Icon::Confirmed,
                            "You're earning on mainnet.",
                        );
                    } else {
                        kit::status_line(
                            ui,
                            &th,
                            Tone::Info,
                            Icon::Timer,
                            "You're on mainnet. Earning starts when it opens.",
                        );
                    }
                } else if snap.auto_mainnet_armed {
                    // Coarse, with the exact date on hover: no ticking seconds.
                    kit::status_line(
                        ui,
                        &th,
                        Tone::Info,
                        Icon::Timer,
                        &if snap.seconds_to_mainnet > 0 {
                            format!(
                                "Moves to mainnet on its own when it opens: {}, or earlier if the network is ready.",
                                mainnet_opens_in(snap.seconds_to_mainnet)
                            )
                        } else {
                            String::from("Moves to mainnet on its own when it opens.")
                        },
                    )
                    .on_hover_text(mainnet_opens_text(snap.seconds_to_mainnet));
                } else if snap.mainnet_open {
                    kit::status_line(
                        ui,
                        &th,
                        Tone::Neutral,
                        Icon::Info,
                        "Mainnet is open. Switch networks in Node.",
                    );
                } else {
                    kit::status_line(
                        ui,
                        &th,
                        Tone::Neutral,
                        Icon::Info,
                        &if snap.seconds_to_mainnet > 0 {
                            format!(
                                "Mainnet opens {}, or earlier if the network is ready. Switch networks in Node.",
                                mainnet_opens_in(snap.seconds_to_mainnet)
                            )
                        } else {
                            String::from(
                                "Mainnet opens when the network is ready. Switch networks in Node.",
                            )
                        },
                    )
                    .on_hover_text(mainnet_opens_text(snap.seconds_to_mainnet));
                }
            });
        },
    );
}

/// `text` as a sentence: a full stop after it, unless it already ends in one or in "…"
/// (still looking), which a stop after would only double.
fn sentence(text: &str) -> String {
    if text.ends_with(['.', '\u{2026}']) {
        text.to_owned()
    } else {
        format!("{text}.")
    }
}
