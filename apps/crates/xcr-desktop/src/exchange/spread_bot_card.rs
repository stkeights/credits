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

//! The Spread Bot card.

use eframe::egui;
use eframe::egui::RichText;

use crate::backend::{UiSnapshot, UserCommand};
use crate::review;
use crate::review::Review;
use crate::theme_qr::ThemePalette;

use super::launch_card::render_empty_market_prompt;
use super::view::ExchangeUiState;

pub(super) fn render_spread_bot(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    let ex = &snap.exchange;
    let Some(asset) = ex.active_asset() else {
        render_empty_market_prompt(ui, pal);
        return;
    };

    pal.card_frame(18, 8).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Spread bot: offers to buy and sell for you")
                    .size(17.0)
                    .strong(),
            );
            let badge = if ex.spread_bot.enabled {
                RichText::new("On").strong().color(pal.success)
            } else {
                RichText::new("Off").color(pal.text_muted)
            };
            ui.label(badge);
        });
        ui.label(
            RichText::new(
                "It keeps an order to buy a little below the price and one to sell a little above, so others can trade with you and you earn the gap. It uses a key that can trade but never withdraw, and it never touches your Safety Vault.",
            )
            .small()
            .color(pal.text_muted),
        );
        egui::CollapsingHeader::new("Details")
            .id_salt("spread-bot-details")
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "It trades with a restricted key the network lets trade but never send or \
                         withdraw. The gap is the same on both sides of the price: 0.50% means it \
                         buys 0.50% below and sells 0.50% above.",
                    )
                    .small()
                    .color(pal.text_muted),
                );
            });
        ui.add_space(10.0);

        if ui.available_width() >= 640.0 {
            ui.columns(3, |cols| {
                cols[0].label("Gap from the price, each side");
                cols[0].add(
                    gap_field(&mut ex_ui.bot_half_spread_bps),
                );
                cols[0].label(
                    RichText::new(format!(
                        "Both sides together: {:.2}%",
                        (ex_ui.bot_half_spread_bps * 2) as f64 / 100.0
                    ))
                    .small()
                    .color(pal.text_muted),
                );

                cols[1].label(format!("{} in each order", asset.ticker));
                cols[1].add(egui::DragValue::new(&mut ex_ui.bot_units_per_side).range(1..=10_000));

                cols[2].label("Most XCR it can use");
                cols[2].add(
                    egui::TextEdit::singleline(&mut ex_ui.bot_max_xcr_str).margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
            });
        } else {
            ui.horizontal(|ui| {
                ui.label("Gap from the price");
                ui.add(
                    gap_field(&mut ex_ui.bot_half_spread_bps),
                );
                ui.label(format!("{} in each order", asset.ticker));
                ui.add(egui::DragValue::new(&mut ex_ui.bot_units_per_side).range(1..=10_000));
            });
            ui.label("Most XCR it can use");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.bot_max_xcr_str).margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
        }

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if !ex.spread_bot.enabled {
                if xcr_ui::Button::primary(format!(
                    "Start the bot for {}",
                    asset.ticker
                ))
                    .show(ui, &crate::kit::theme(pal))
                    .clicked()
                {
                    review::request(
                            ui.ctx(),
                            Review::new(
                                "You're starting the spread bot",
                                "Start bot",
                                UserCommand::ConfigureSpreadBot {
                                    enable: true,
                                    asset_id: asset.asset_id,
                                    half_spread_bps: ex_ui.bot_half_spread_bps,
                                    units_per_side: ex_ui.bot_units_per_side,
                                    max_xcr_str: ex_ui.bot_max_xcr_str.clone(),
                                },
                            )
                            .hero(format!("XCR / {}", asset.ticker))
                            .line(
                                "Spread each side",
                                format!("{}.{:02}%", ex_ui.bot_half_spread_bps / 100, ex_ui.bot_half_spread_bps % 100),
                            )
                            .line("Order size", format!("{} {}", xcr_types::group_thousands(ex_ui.bot_units_per_side), asset.ticker))
                            .line("Most XCR it can use", crate::kit::typed_xcr(&ex_ui.bot_max_xcr_str))
                            .warn("The bot trades on its own with a key that can trade but never withdraw. Stop it any time."),
                        );
                }
            } else if xcr_ui::Button::destructive("Stop the bot")
                .show(ui, &crate::kit::theme(pal))
                .clicked()
            {
                review::request(
                    ui.ctx(),
                    Review::new(
                        "You're stopping the spread bot",
                        "Stop bot",
                        UserCommand::ConfigureSpreadBot {
                            enable: false,
                            asset_id: asset.asset_id,
                            half_spread_bps: ex_ui.bot_half_spread_bps,
                            units_per_side: ex_ui.bot_units_per_side,
                            max_xcr_str: ex_ui.bot_max_xcr_str.clone(),
                        },
                    )
                    .summary("You stop the bot and take away its trading key.")
                    .detail("Its open quotes are cancelled; anything they held comes back to you."),
                );
            }

            ui.label(
                RichText::new(format!(
                    "Orders placed: {} · Trading key: {}",
                    ex.spread_bot.quotes_placed,
                    if ex.spread_bot.proxy_address_short.is_empty() {
                        "none yet"
                    } else {
                        &ex.spread_bot.proxy_address_short
                    }
                ))
                .small()
                .color(pal.text_muted),
            );
        });

        ui.add_space(6.0);
        ui.label(
            RichText::new(&ex.spread_bot.last_status)
                .small()
                .color(pal.text_muted),
        );
    });
}

/// The gap from the price, shown and typed as a percentage ("0.50%") though it is kept in
/// hundredths of a percent: no "basis points" on the main path (DESIGN.md §1.5).
fn gap_field(bps: &mut u64) -> egui::DragValue<'_> {
    egui::DragValue::new(bps)
        .range(10..=1_000)
        .custom_formatter(|v, _| format!("{:.2}%", v / 100.0))
        .custom_parser(|t| {
            t.trim()
                .trim_end_matches('%')
                .trim()
                .parse::<f64>()
                .ok()
                .map(|p| (p * 100.0).round())
        })
}
