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

//! Launching an asset, and the prompt shown when there is no market yet.

use eframe::egui;
use eframe::egui::RichText;

use crate::backend::{UiSnapshot, UserCommand};
use crate::review::Review;
use crate::theme_qr::ThemePalette;
use crate::{kit, review};

use super::view::ExchangeUiState;

pub(super) fn render_launch_asset(
    ui: &mut egui::Ui,
    _snap: &UiSnapshot,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    kit::card(ui, &kit::theme(pal), "List a new token", |ui| {
        ui.label(
            RichText::new(
                "Create a token with a fixed supply (no smart contract, no admin keys that could freeze it) and, if you like, open a pool so people can trade it straight away.",
            )
            .small()
            .color(pal.text_muted),
        );
        ui.add_space(10.0);

        if ui.available_width() >= 600.0 {
            ui.columns(2, |cols| {
                cols[0].label("Short name, like USDX or GOLD");
                cols[0].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_ticker)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
                cols[0].add_space(4.0);
                cols[0].label("How many there will ever be");
                cols[0].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_supply_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );

                cols[1].label("XCR for a starting pool (0 to skip)");
                cols[1].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_pool_xcr_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
                cols[1].add_space(4.0);
                cols[1].label("Tokens for the starting pool");
                cols[1].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_pool_units_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
            });
        } else {
            ui.label("Short name, like USDX or GOLD");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_ticker)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
            ui.label("How many there will ever be");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_supply_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
            ui.label("XCR for a starting pool (0 to skip)");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_pool_xcr_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
            ui.label("Tokens for the starting pool");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_pool_units_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
        }

        ui.add_space(12.0);
        if xcr_ui::Button::primary("Create the token")
            .show(ui, &kit::theme(pal))
            .clicked()
        {
            let supply = ex_ui.launch_supply_str.trim().parse::<u64>().unwrap_or(0);
            let pool_units = ex_ui
                .launch_pool_units_str
                .trim()
                .parse::<u64>()
                .unwrap_or(0);
            review::request(
                ui.ctx(),
                launch_review(
                    ex_ui.launch_ticker.trim().to_ascii_uppercase(),
                    supply,
                    ex_ui.launch_pool_xcr_str.clone(),
                    pool_units,
                ),
            );
        }
    });
}

pub(super) fn render_empty_market_prompt(ui: &mut egui::Ui, pal: &ThemePalette) {
    kit::card(ui, &kit::theme(pal), "No markets yet", |ui| {
        ui.label(
            RichText::new(
                "Nothing is listed on this network yet. Make a practice USDX token with a pool in one step, or list your own token below.",
            )
            .color(pal.text_muted),
        );
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if xcr_ui::Button::primary("Make a practice USDX market")
                .show(ui, &kit::theme(pal))
                .clicked()
            {
                review::request(
                    ui.ctx(),
                    launch_review(String::from("USDX"), 1_000_000, String::from("5.00"), 100),
                );
            }
        });
    });
}

/// The review for launching a token, with or without seeding a pool.
fn launch_review(
    ticker: String,
    total_supply: u64,
    pool_xcr_str: String,
    pool_units: u64,
) -> Review {
    let mut r = Review::new(
        "You're launching a token",
        format!("Launch {ticker}"),
        UserCommand::LaunchAssetAndOptionalPool {
            ticker: ticker.clone(),
            total_supply,
            pool_xcr_str: pool_xcr_str.clone(),
            pool_units,
        },
    )
    .hero(ticker.clone())
    .line(
        "Total supply",
        format!("{} {ticker}", xcr_types::group_thousands(total_supply)),
    );
    if pool_units > 0 {
        r = r
            .line("Pool: XCR", format!("{} XCR", pool_xcr_str.trim()))
            .line(
                format!("Pool: {ticker}"),
                format!("{} {ticker}", xcr_types::group_thousands(pool_units)),
            )
            .warn("The XCR you put in the pool is locked as liquidity until you withdraw it.");
    }
    r
}
