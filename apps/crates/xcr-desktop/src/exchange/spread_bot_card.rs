// SPDX-License-Identifier: Apache-2.0

//! The Spread Bot card.

use eframe::egui;
use eframe::egui::{Color32, RichText};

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
                RichText::new("1-Click Automated Market-Maker (Zero-Withdrawal RestrictedKey)")
                    .size(17.0)
                    .strong(),
            );
            let badge = if ex.spread_bot.enabled {
                RichText::new("ACTIVE").strong().color(pal.green)
            } else {
                RichText::new("STOPPED").color(pal.muted)
            };
            ui.label(badge);
        });
        ui.label(
            RichText::new(
                "Two-sided spread quoting built into Credits Desktop. Binds an on-chain `TradeOnly` restricted key (`0` transfer/withdrawal power) and strictly excludes your 24-Hour Safety Vault.",
            )
            .small()
            .color(pal.muted),
        );
        ui.add_space(10.0);

        if ui.available_width() >= 640.0 {
            ui.columns(3, |cols| {
                cols[0].label("Half-Spread (bps):");
                cols[0].add(
                    egui::DragValue::new(&mut ex_ui.bot_half_spread_bps)
                        .range(10..=1_000)
                        .suffix(" bps"),
                );
                cols[0].label(
                    RichText::new(format!(
                        "Round-trip: {:.2}%",
                        (ex_ui.bot_half_spread_bps * 2) as f64 / 100.0
                    ))
                    .small()
                    .color(pal.gold),
                );

                cols[1].label(format!("Order Size ({} / side):", asset.ticker));
                cols[1].add(egui::DragValue::new(&mut ex_ui.bot_units_per_side).range(1..=10_000));

                cols[2].label("Max Pocket XCR Budget:");
                cols[2].add(
                    egui::TextEdit::singleline(&mut ex_ui.bot_max_xcr_str).margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
            });
        } else {
            ui.horizontal(|ui| {
                ui.label("Half-Spread:");
                ui.add(
                    egui::DragValue::new(&mut ex_ui.bot_half_spread_bps)
                        .range(10..=1_000)
                        .suffix(" bps"),
                );
                ui.label(format!("Size ({}):", asset.ticker));
                ui.add(egui::DragValue::new(&mut ex_ui.bot_units_per_side).range(1..=10_000));
            });
            ui.label("Max Pocket XCR Budget:");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.bot_max_xcr_str).margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
        }

        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            let cta_w = 260.0_f32.min(ui.available_width());
            if !ex.spread_bot.enabled {
                if ui
                    .add_sized(
                        [cta_w, 38.0],
                        egui::Button::new(
                            RichText::new(format!(
                                "Bind Trade Key & Start Quoting {}",
                                asset.ticker
                            ))
                            .strong()
                            .color(Color32::WHITE),
                        )
                        .fill(pal.btn_green),
                    )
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
                            .line("Order size", format!("{} {}", ex_ui.bot_units_per_side, asset.ticker))
                            .line("Most XCR it can use", format!("{} XCR", ex_ui.bot_max_xcr_str.trim()))
                            .warn("The bot trades on its own with a key that can trade but never withdraw. Stop it any time."),
                        );
                }
            } else if ui
                .add_sized(
                    [cta_w, 38.0],
                    egui::Button::new(
                        RichText::new("Stop Bot & Revoke Trade Key")
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(pal.btn_red),
                )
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
                    "Quotes Placed: {}   Delegate: {}",
                    ex.spread_bot.quotes_placed,
                    if ex.spread_bot.proxy_address_short.is_empty() {
                        "Not bound"
                    } else {
                        &ex.spread_bot.proxy_address_short
                    }
                ))
                .small()
                .monospace()
                .color(pal.blue),
            );
        });

        ui.add_space(6.0);
        ui.label(
            RichText::new(&ex.spread_bot.last_status)
                .small()
                .color(pal.muted),
        );
    });
}
