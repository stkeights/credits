// SPDX-License-Identifier: Apache-2.0

//! Launching an asset, and the prompt shown when there is no market yet.

use eframe::egui;
use eframe::egui::{Color32, RichText};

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
            .color(pal.muted),
        );
        ui.add_space(10.0);

        if ui.available_width() >= 600.0 {
            ui.columns(2, |cols| {
                cols[0].label("Ticker Symbol (e.g. USDX, BTCX, GOLD):");
                cols[0].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_ticker)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
                cols[0].add_space(4.0);
                cols[0].label("Fixed Total Supply (whole units):");
                cols[0].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_supply_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );

                cols[1].label("Optional starting pool XCR (0 to skip):");
                cols[1].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_pool_xcr_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
                cols[1].add_space(4.0);
                cols[1].label("Optional starting pool token units:");
                cols[1].add(
                    egui::TextEdit::singleline(&mut ex_ui.launch_pool_units_str)
                        .margin(egui::Margin::symmetric(8, 7))
                        .desired_width(f32::INFINITY),
                );
            });
        } else {
            ui.label("Ticker Symbol (e.g. USDX, BTCX, GOLD):");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_ticker)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
            ui.label("Fixed Total Supply (whole units):");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_supply_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
            ui.label("Optional starting pool XCR (0 to skip):");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_pool_xcr_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
            ui.label("Optional starting pool token units:");
            ui.add(
                egui::TextEdit::singleline(&mut ex_ui.launch_pool_units_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(ui.available_width() - 16.0),
            );
        }

        ui.add_space(12.0);
        let cta_w = 280.0_f32.min(ui.available_width());
        if ui
            .add_sized(
                [cta_w, 40.0],
                egui::Button::new(
                    RichText::new("Mint Asset & Open Trading")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(pal.btn),
            )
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
            .color(pal.muted),
        );
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(
                    egui::Button::new(
                        RichText::new("Seed Demo Market (USDX / XCR)")
                            .strong()
                            .color(Color32::WHITE),
                    )
                    .fill(pal.btn_green),
                )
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
