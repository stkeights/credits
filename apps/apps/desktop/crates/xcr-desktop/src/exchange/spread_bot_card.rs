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
// :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 //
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

//! The Spread Bot card: its settings, the limits its key is bound with, and starting,
//! changing and stopping it, each through the review.
//!
//! The limits are what the network requires of any trading key (GETTING_STARTED, "Trade-only
//! keys have limits you set"). They start from today's market price and the bot's own order
//! size, so most people only confirm them (recognition over recall, Nielsen 6), and the card
//! says, before anything is signed, the prices between which the bot can work (error
//! prevention, Nielsen 5).

use eframe::egui;
use eframe::egui::RichText;
use xcr_sdk::TradeKeyBand;
use xcr_ui::{Icon, Tone};

use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::payments_tab::{band_lines, price};
use crate::review;
use crate::review::Review;
use crate::theme_qr::{ThemePalette, secondary_button};

use super::launch_card::render_empty_market_prompt;
use super::model::MarketAssetInfo;
use super::view::ExchangeUiState;
use super::working_range;

pub(super) fn render_spread_bot(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    let ex = &snap.exchange;
    let bot = &ex.spread_bot;
    // A running bot keeps to its own token whichever market is open.
    let running = bot
        .band
        .filter(|_| bot.enabled)
        .and_then(|b| ex.assets.iter().find(|a| a.asset_id == b.asset_id));
    let Some(asset) = running.or_else(|| ex.active_asset()) else {
        render_empty_market_prompt(ui, pal);
        return;
    };
    let th = kit::theme(pal);
    let stopped = bot.enabled && bot.stopped_at_price.is_some();

    pal.card_frame(18, 8).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Spread bot: offers to buy and sell for you")
                    .size(17.0)
                    .strong(),
            );
            let badge = if stopped {
                RichText::new("Stopped").strong().color(pal.warning)
            } else if bot.enabled {
                RichText::new("On").strong().color(pal.success)
            } else {
                RichText::new("Off").color(pal.text_muted)
            };
            ui.label(badge);
        });
        ui.label(
            RichText::new(
                "It keeps an order to buy a little below the price and one to sell a little above, so others can trade with you and you earn the gap. Its key can trade only inside limits you set and can never withdraw, and it never touches your Safety Vault.",
            )
            .small()
            .color(pal.text_muted),
        );
        egui::CollapsingHeader::new("Details")
            .id_salt("spread-bot-details")
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "The gap is the same on both sides of the price: 0.50% means it buys \
                         0.50% below and sells 0.50% above. The network lets its key sell no \
                         lower and buy no higher than the limits you set, and a key may never \
                         buy higher than it sells. So the bot works while the price stays within \
                         about its gap of those limits. Nothing moves them for you: when the \
                         price leaves, the bot stops and tells you, and you change the limits or \
                         stop it.",
                    )
                    .small()
                    .color(pal.text_muted),
                );
            });
        ui.add_space(10.0);

        settings(ui, asset, ex_ui);
        ui.add_space(8.0);
        let mid = ex.mid_price_bits(&asset.asset_id);
        let band = limits(ui, &th, pal, asset, ex_ui, mid);

        if stopped {
            kit::status_line(ui, &th, Tone::Warning, Icon::Warning, &bot.last_status);
        }
        ui.add_space(10.0);
        let max_budget =
            xcr_sdk::parse_decimal_xcr(ex_ui.bot_max_xcr_str.trim()).filter(|a| !a.is_zero());
        ui.horizontal_wrapped(|ui| {
            let (label, can) = match (&band, max_budget) {
                (Err(why), _) => (why.clone(), false),
                (Ok(_), None) => (String::from("Enter a valid XCR budget"), false),
                (Ok(_), Some(_)) if !bot.enabled => {
                    (format!("Start the bot for {}", asset.ticker), true)
                }
                (Ok(_), Some(_)) => (String::from("Change limits"), true),
            };
            if secondary_button(ui, pal, &label, can).clicked()
                && let (Ok(band), Some(budget)) = (band, max_budget)
            {
                review::request(ui.ctx(), start_review(snap, ex_ui, asset, band, mid, budget));
            }
            if bot.enabled
                && xcr_ui::Button::destructive("Stop the bot")
                    .show(ui, &th)
                    .clicked()
            {
                review::request(
                    ui.ctx(),
                    Review::new("You're stopping the spread bot", "Stop bot", UserCommand::StopSpreadBot)
                        .summary("You stop the bot and take away its trading key.")
                        .line("Network fee", xcr_primitives::Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS).format_display())
                        .detail("Orders it already placed stay on the book until they fill or you cancel them."),
                );
            }

            ui.label(
                RichText::new(format!(
                    "Orders placed: {} · Trading key: {}",
                    bot.quotes_placed,
                    if bot.proxy_address_short.is_empty() {
                        "none yet"
                    } else {
                        &bot.proxy_address_short
                    }
                ))
                .small()
                .color(pal.text_muted),
            );
        });

        if !stopped {
            ui.add_space(6.0);
            ui.label(RichText::new(&bot.last_status).small().color(pal.text_muted));
        }
    });
}

fn settings(ui: &mut egui::Ui, asset: &MarketAssetInfo, ex_ui: &mut ExchangeUiState) {
    if ui.available_width() >= 640.0 {
        ui.columns(3, |cols| {
            cols[0].label("Gap from the price, each side");
            cols[0].add(gap_field(&mut ex_ui.bot_half_spread_bps));
            cols[0].label(
                RichText::new(format!(
                    "Both sides together: {:.2}%",
                    (ex_ui.bot_half_spread_bps * 2) as f64 / 100.0
                ))
                .small(),
            );
            cols[1].label(format!("{} in each order", asset.ticker));
            cols[1].add(egui::DragValue::new(&mut ex_ui.bot_units_per_side).range(1..=10_000));
            cols[2].label("Most XCR it can use");
            cols[2].add(kit::input(&mut ex_ui.bot_max_xcr_str).desired_width(f32::INFINITY));
        });
    } else {
        ui.horizontal(|ui| {
            ui.label("Gap from the price");
            ui.add(gap_field(&mut ex_ui.bot_half_spread_bps));
            ui.label(format!("{} in each order", asset.ticker));
            ui.add(egui::DragValue::new(&mut ex_ui.bot_units_per_side).range(1..=10_000));
        });
        ui.label("Most XCR it can use");
        ui.add(kit::input(&mut ex_ui.bot_max_xcr_str).desired_width(ui.available_width() - 16.0));
    }
}

/// The limits its key is bound with: the fields, the market price beside them and the range
/// of prices the bot can work in. Returns the band, or what is missing.
fn limits(
    ui: &mut egui::Ui,
    th: &xcr_ui::Theme,
    pal: &ThemePalette,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    mid: Option<u128>,
) -> Result<TradeKeyBand, String> {
    let per = &asset.ticker;
    let units = ex_ui.bot_units_per_side;
    let form = &mut ex_ui.bot_limits;
    form.follow_suggestion(asset.asset_id, mid, units);
    kit::subheading(ui, th, "Limits for its key");
    match mid {
        Some(mid) => kit::kv(ui, th, "Market price now", &price(mid)),
        None => {
            kit::note(
                ui,
                th,
                "There's no market price yet, so enter the limits yourself.",
            );
        }
    }
    let mut changed = false;
    ui.columns(3, |c| {
        c[0].label(format!("Sell no lower than, per {per} (XCR)"));
        changed |= c[0].add(kit::input(&mut form.sell)).changed();
        c[1].label(format!("Buy no higher than, per {per} (XCR)"));
        changed |= c[1].add(kit::input(&mut form.buy)).changed();
        c[2].label(format!("Most {per} a day, bought and sold"));
        changed |= c[2].add(kit::input(&mut form.units_day)).changed();
    });
    form.edited |= changed;
    if form.edited && mid.is_some() && kit::tertiary(ui, th, "Use suggested limits").clicked() {
        form.edited = false;
        form.follow_suggestion(asset.asset_id, mid, units);
    }
    let band = form.band(asset.asset_id, units);
    if let Ok(b) = &band {
        let words = match working_range(b, ex_ui.bot_half_spread_bps) {
            Some((low, high)) => format!(
                "With this gap, its orders fit these limits while the price is between {} and \
                 {}. If it leaves that range, the bot stops and tells you.",
                price(low),
                price(high)
            ),
            None => String::from(
                "With this gap, its orders never fit these limits. Bring the two prices closer \
                 or widen the gap.",
            ),
        };
        ui.label(RichText::new(words).small().color(pal.text_muted));
    }
    band.and_then(|b| {
        working_range(&b, ex_ui.bot_half_spread_bps)
            .map(|_| b)
            .ok_or_else(|| String::from("Its orders don't fit these limits"))
    })
}

/// The review before the bot's key is bound: the bot's settings, then its key's limits as any
/// trading key's review shows them, and where it works.
fn start_review(
    snap: &UiSnapshot,
    ex_ui: &ExchangeUiState,
    asset: &MarketAssetInfo,
    band: TradeKeyBand,
    mid: Option<u128>,
    max_budget: xcr_primitives::Amount,
) -> Review {
    let per = asset.ticker.as_str();
    let changing = snap.exchange.spread_bot.enabled;
    let bps = ex_ui.bot_half_spread_bps;
    let mut r = Review::new(
        if changing {
            "You're changing the spread bot's limits"
        } else {
            "You're starting the spread bot"
        },
        if changing { "Set limits" } else { "Start bot" },
        UserCommand::StartSpreadBot {
            half_spread_bps: bps,
            units_per_side: ex_ui.bot_units_per_side,
            max_xcr_str: max_budget.to_decimal_string(),
            band,
        },
    )
    .hero(format!("XCR / {per}"))
    .line("Gap each side", format!("{}.{:02}%", bps / 100, bps % 100))
    .line(
        "Order size",
        format!(
            "{} {per}",
            xcr_primitives::group_thousands(u128::from(ex_ui.bot_units_per_side))
        ),
    )
    .line("Most XCR it can use", max_budget.format_display());
    r = band_lines(r, snap, &band, per, mid);
    if let Some((low, high)) = working_range(&band, bps) {
        r = r.line(
            "Works while the price is",
            format!("{} to {}", price(low), price(high)),
        );
    }
    r.warn(
        "If the price leaves that range, the bot stops placing orders and tells you. Nothing \
         moves these limits for you: change them or stop the bot.",
    )
    .warn(
        "The bot trades on its own with a key that can trade but never withdraw. Stop it any time.",
    )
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
