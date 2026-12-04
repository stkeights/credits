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

//! The order book and the order entry card.

use eframe::egui;
use eframe::egui::RichText;
use xcr_sdk::parse_decimal_xcr;
use xcr_types::Amount;

use crate::backend::{UiSnapshot, UserCommand};
use crate::review::Review;
use crate::theme_qr::ThemePalette;
use crate::{kit, review};

use super::model::{MarketAssetInfo, OrderbookRow};
use super::swap_cards::render_compact_depth_ladder;
use super::view::{ExchangeUiState, format_price_bits, format_units};

pub(super) fn render_orderbook_book_card(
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
        &format!("{} / XCR order book", asset.ticker),
        |ui| {
            render_compact_depth_ladder(
                ui,
                ex,
                &asset.asset_id,
                &asset.ticker,
                ex_ui,
                snap.hide_figures,
                pal,
            );

            ui.add_space(10.0);
            ui.separator();
            ui.label(RichText::new("Your open orders").strong());
            let my_orders: Vec<&OrderbookRow> = ex
                .orders
                .iter()
                .filter(|o| o.maker == snap.pocket_address && o.remaining_units > 0)
                .collect();
            if my_orders.is_empty() {
                ui.label(
                    RichText::new("You have no open orders.")
                        .small()
                        .color(pal.text_muted),
                );
            } else {
                for ord in my_orders {
                    let side_str = if ord.is_sell_asset { "Sell" } else { "Buy" };
                    let side_col = if ord.is_sell_asset {
                        pal.danger
                    } else {
                        pal.success
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(side_str).small().strong().color(side_col));
                        ui.label(
                            RichText::new(format!(
                                "{} at {} XCR each",
                                format_units(ord.remaining_units, &asset.ticker, snap.hide_figures),
                                format_price_bits(ord.price_bits_per_unit, snap.hide_figures)
                            ))
                            .small()
                            .monospace(),
                        );
                        if ui.button("Cancel order").clicked() {
                            review::request(
                                ui.ctx(),
                                Review::new(
                                    "You're cancelling an order",
                                    "Cancel order",
                                    UserCommand::CancelLimitOrder {
                                        order_id: ord.order_id,
                                    },
                                )
                                .summary(format!(
                                    "You cancel your order for {} at {} XCR.",
                                    format_units(ord.remaining_units, &asset.ticker, false),
                                    format_price_bits(ord.price_bits_per_unit, false)
                                ))
                                .detail("Whatever it was holding comes back to you."),
                            );
                        }
                    });
                }
            }
        },
    );
}

pub(super) fn render_orderbook_entry_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    kit::card(ui, &kit::theme(pal), "Place an order", |ui| {
        // Buy or sell, chosen with the kit's segmented control: the words say which, and the
        // selection shows in theme tokens rather than red and green (nothing by colour alone).
        let sides = [
            format!("Buy {}", asset.ticker),
            format!("Sell {}", asset.ticker),
        ];
        let sides: [&str; 2] = [&sides[0], &sides[1]];
        let mut side = usize::from(ex_ui.order_is_sell);
        if kit::segments(ui, &kit::theme(pal), &mut side, &sides).changed() {
            ex_ui.order_is_sell = side == 1;
        }

        ui.add_space(6.0);
        ui.label(format!("How many {}", asset.ticker));
        ui.add(
            egui::TextEdit::singleline(&mut ex_ui.order_units_str)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text("10")
                .desired_width(ui.available_width() - 16.0),
        );

        ui.add_space(4.0);
        ui.label("Price for each, in XCR");
        ui.add(
            egui::TextEdit::singleline(&mut ex_ui.order_price_xcr_str)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text("0.500000")
                .desired_width(ui.available_width() - 16.0),
        );

        ui.add_space(4.0);
        ui.checkbox(&mut ex_ui.order_ioc, "Only fill it now")
            .on_hover_text(
                "Whatever can't be matched straight away is cancelled instead of waiting. \
                 Also called immediate-or-cancel.",
            );

        let units = ex_ui.order_units_str.trim().parse::<u64>().unwrap_or(0);
        let price_bits = parse_decimal_xcr(&ex_ui.order_price_xcr_str)
            .map(|a| a.bits())
            .unwrap_or(0);
        let total_quote_bits = units.saturating_mul(price_bits);

        ui.add_space(6.0);
        ui.label(
            RichText::new(format!(
                "Total: {}",
                snap.display_amount(Amount::from_bits(total_quote_bits))
            ))
            .strong()
            .color(pal.warning),
        );

        ui.add_space(8.0);
        let btn_txt = if ex_ui.order_is_sell {
            format!(
                "Review order: sell {} {}",
                xcr_types::group_thousands(units),
                asset.ticker
            )
        } else {
            format!(
                "Review order: buy {} {}",
                xcr_types::group_thousands(units),
                asset.ticker
            )
        };
        if xcr_ui::Button::primary(btn_txt)
            .full_width()
            .show(ui, &kit::theme(pal))
            .clicked()
        {
            let sell = ex_ui.order_is_sell;
            let total = Amount::from_bits(units.saturating_mul(price_bits)).format_display();
            review::request(
                ui.ctx(),
                Review::new(
                    "You're placing an order",
                    "Place order",
                    UserCommand::PlaceLimitOrder {
                        asset_id: asset.asset_id,
                        ticker: asset.ticker.clone(),
                        is_sell_asset: sell,
                        units,
                        price_bits_per_unit: price_bits,
                        immediate_or_cancel: ex_ui.order_ioc,
                    },
                )
                .hero(format!(
                    "{} {} {}",
                    if sell { "Sell" } else { "Buy" },
                    xcr_types::group_thousands(units),
                    asset.ticker
                ))
                .line(
                    "Price",
                    format!("{} each", Amount::from_bits(price_bits).format_display()),
                )
                .line(if sell { "You receive" } else { "Total cost" }, total)
                .line(
                    "Order type",
                    if ex_ui.order_ioc {
                        "Fill now or cancel"
                    } else {
                        "Waits on the book until filled or cancelled"
                    },
                )
                .warn(if sell {
                    "These tokens are held until the order fills or you cancel it."
                } else {
                    "The XCR for this order is held until it fills or you cancel it."
                }),
            );
        }
    });
}
