// SPDX-License-Identifier: Apache-2.0

//! The order book and the order entry card.

use eframe::egui;
use eframe::egui::{Color32, RichText};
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
            ui.label(RichText::new("My Open Limit Orders:").strong());
            let my_orders: Vec<&OrderbookRow> = ex
                .orders
                .iter()
                .filter(|o| o.maker == snap.pocket_address && o.remaining_units > 0)
                .collect();
            if my_orders.is_empty() {
                ui.label(
                    RichText::new("You have no active open limit orders.")
                        .small()
                        .color(pal.muted),
                );
            } else {
                for ord in my_orders {
                    let side_str = if ord.is_sell_asset { "SELL" } else { "BUY" };
                    let side_col = if ord.is_sell_asset {
                        pal.red
                    } else {
                        pal.green
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(side_str).small().strong().color(side_col));
                        ui.label(
                            RichText::new(format!(
                                "{} @ {} XCR",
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
        let buy_txt_col = if !ex_ui.order_is_sell {
            Color32::WHITE
        } else {
            pal.green
        };
        let sell_txt_col = if ex_ui.order_is_sell {
            Color32::WHITE
        } else {
            pal.red
        };
        ui.horizontal(|ui| {
            ui.selectable_value(
                &mut ex_ui.order_is_sell,
                false,
                RichText::new(format!("Buy {}", asset.ticker))
                    .strong()
                    .color(buy_txt_col),
            );
            ui.selectable_value(
                &mut ex_ui.order_is_sell,
                true,
                RichText::new(format!("Sell {}", asset.ticker))
                    .strong()
                    .color(sell_txt_col),
            );
        });

        ui.add_space(6.0);
        ui.label(format!("Quantity ({} whole units):", asset.ticker));
        ui.add(
            egui::TextEdit::singleline(&mut ex_ui.order_units_str)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text("10")
                .desired_width(ui.available_width() - 16.0),
        );

        ui.add_space(4.0);
        ui.label("Limit Price per Unit (XCR):");
        ui.add(
            egui::TextEdit::singleline(&mut ex_ui.order_price_xcr_str)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text("0.500000")
                .desired_width(ui.available_width() - 16.0),
        );

        ui.add_space(4.0);
        ui.checkbox(
            &mut ex_ui.order_ioc,
            "Immediate-Or-Cancel (IOC — fill now or cancel remainder)",
        );

        let units = ex_ui.order_units_str.trim().parse::<u64>().unwrap_or(0);
        let price_bits = parse_decimal_xcr(&ex_ui.order_price_xcr_str)
            .map(|a| a.bits())
            .unwrap_or(0);
        let total_quote_bits = units.saturating_mul(price_bits);

        ui.add_space(6.0);
        ui.label(
            RichText::new(format!(
                "Order Value: {}",
                snap.display_amount(Amount::from_bits(total_quote_bits))
            ))
            .strong()
            .color(pal.gold),
        );

        ui.add_space(8.0);
        let action_color = if ex_ui.order_is_sell {
            pal.btn_red
        } else {
            pal.btn_green
        };
        let btn_txt = if ex_ui.order_is_sell {
            format!("Place Limit SELL ({} {})", units, asset.ticker)
        } else {
            format!("Place Limit BUY ({} {})", units, asset.ticker)
        };
        if ui
            .add_sized(
                [ui.available_width(), 40.0],
                egui::Button::new(RichText::new(btn_txt).strong().color(Color32::WHITE))
                    .fill(action_color),
            )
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
