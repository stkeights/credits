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

//! Adding and withdrawing pool liquidity.

use eframe::egui;
use eframe::egui::RichText;

use crate::backend::{UiSnapshot, UserCommand};
use crate::review::Review;
use crate::theme_qr::ThemePalette;
use crate::{kit, review};

use super::model::MarketAssetInfo;
use super::view::{ExchangeUiState, format_units};

pub(super) fn render_pool_add_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    let ex = &snap.exchange;
    kit::card(
        ui,
        &kit::theme(pal),
        &format!("Add to the {} pool", asset.ticker),
        |ui| {
            ui.label(
                RichText::new(
                    "Each swap through the pool pays a 0.30% fee. It stays in the pool, so it adds to the share of everyone who put money in.",
                )
                .small()
                .color(pal.text_muted),
            );
            ui.add_space(8.0);
            if let Some(pool) = ex.pool_for(&asset.asset_id) {
                ui.label(
                    RichText::new(format!(
                        "In the pool: {} and {} · {} shares",
                        snap.display_amount(pool.reserve_xcr),
                        format_units(pool.reserve_asset, &asset.ticker, snap.hide_figures),
                        xcr_types::group_thousands(pool.total_lp_shares)
                    ))
                    .small(),
                );
            } else {
                ui.label(
                    RichText::new(
                        "No liquidity pool yet. Your first deposit sets the starting price.",
                    )
                    .small()
                    .color(pal.text_muted),
                );
            }
            ui.add_space(6.0);
            ui.columns(2, |cols| {
                cols[0].label("XCR to add");
                cols[0].add(
                    egui::TextEdit::singleline(&mut ex_ui.amm_xcr_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
                cols[1].label(format!("{} to add", asset.ticker));
                cols[1].add(
                    egui::TextEdit::singleline(&mut ex_ui.amm_units_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
            });
            ui.add_space(8.0);
            if xcr_ui::Button::primary("Add to the pool")
                .full_width()
                .show(ui, &kit::theme(pal))
                .clicked()
            {
                review::request(
                    ui.ctx(),
                    Review::new(
                        "You're adding to the pool",
                        "Add to pool",
                        UserCommand::ModifyPoolLiquidity {
                            asset_id: asset.asset_id,
                            ticker: asset.ticker.clone(),
                            is_remove: false,
                            xcr_amount_str: ex_ui.amm_xcr_str.clone(),
                            units_or_lp_str: ex_ui.amm_units_str.clone(),
                        },
                    )
                    .hero(format!("XCR / {}", asset.ticker))
                    .line("XCR", kit::typed_xcr(&ex_ui.amm_xcr_str))
                    .line(
                        asset.ticker.clone(),
                        kit::typed_units(&ex_ui.amm_units_str, &asset.ticker),
                    )
                    .warn("You can withdraw any time. You get back your share of the pool then, which can be less than you put in if the token's price moves."),
                );
            }
        },
    );
}

pub(super) fn render_pool_withdraw_card(
    ui: &mut egui::Ui,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    kit::card(ui, &kit::theme(pal), "Take money out of the pool", |ui| {
        ui.label(
            RichText::new(
                "Hand back your pool shares any time for your share of the XCR and tokens in the pool.",
            )
            .small()
            .color(pal.text_muted),
        );
        ui.add_space(12.0);
        ui.label("Pool shares to hand back");
        ui.add(
            egui::TextEdit::singleline(&mut ex_ui.amm_burn_lp_str)
                .margin(egui::Margin::symmetric(8, 7))
                .desired_width(ui.available_width() - 16.0),
        );
        ui.add_space(10.0);
        if xcr_ui::Button::primary("Take out of the pool")
            .full_width()
            .show(ui, &kit::theme(pal))
            .clicked()
        {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're taking money out of the pool",
                    "Withdraw",
                    UserCommand::ModifyPoolLiquidity {
                        asset_id: asset.asset_id,
                        ticker: asset.ticker.clone(),
                        is_remove: true,
                        xcr_amount_str: String::from("0"),
                        units_or_lp_str: ex_ui.amm_burn_lp_str.clone(),
                    },
                )
                .hero(kit::typed_units(&ex_ui.amm_burn_lp_str, "pool shares"))
                .line("Pool", format!("XCR / {}", asset.ticker))
                .line("You get back", "Your share of both sides of the pool"),
            );
        }
    });
}
