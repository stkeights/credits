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

//! The Exchange tab's input state, the market bar and the three segments.

use eframe::egui;
use xcr_primitives::Amount;
use xcr_ui::TextRole;

use crate::atomic_swap::AtomicSwapUiState;
use crate::backend::UserCommand;
use crate::kit;
use crate::p2p_fiat::P2pFiatUiState;
use crate::shell::Cx;

use super::launch_card::{render_empty_market_prompt, render_launch_asset};
use super::model::LiquidityPoolView;
use super::orderbook_cards::{render_orderbook_book_card, render_orderbook_entry_card};
use super::pool_cards::{render_pool_add_card, render_pool_withdraw_card};
use super::spread_bot_card::render_spread_bot;
use super::swap_cards::{render_simple_swap_depth_card, render_simple_swap_ticket_card};

pub struct ExchangeUiState {
    pub swap_buy_asset: bool,
    pub swap_input_str: String,
    pub swap_slippage_bps: u64,
    pub order_is_sell: bool,
    pub order_units_str: String,
    pub order_price_xcr_str: String,
    pub order_ioc: bool,
    pub amm_xcr_str: String,
    pub amm_units_str: String,
    pub amm_burn_lp_str: String,
    pub bot_half_spread_bps: u64,
    pub bot_units_per_side: u64,
    pub bot_max_xcr_str: String,
    /// The limits the bot's key is bound with, as typed.
    pub bot_limits: super::BotLimitsForm,
    pub launch_ticker: String,
    pub launch_supply_str: String,
    pub launch_pool_xcr_str: String,
    pub launch_pool_units_str: String,
    pub atomic_ui: AtomicSwapUiState,
    pub fiat_ui: P2pFiatUiState,
    pub bundle_ui: crate::bundles::BundleUiState,
}

impl Default for ExchangeUiState {
    fn default() -> Self {
        Self {
            swap_buy_asset: true,
            swap_input_str: String::from("2.00"),
            swap_slippage_bps: 100, // 1.00%
            order_is_sell: false,
            order_units_str: String::from("10"),
            order_price_xcr_str: String::from("0.50"),
            order_ioc: false,
            amm_xcr_str: String::from("5.00"),
            amm_units_str: String::from("10"),
            amm_burn_lp_str: String::from("100"),
            bot_half_spread_bps: 75,
            bot_units_per_side: 5,
            bot_max_xcr_str: String::from("20.00"),
            bot_limits: Default::default(),
            launch_ticker: String::from("USDX"),
            launch_supply_str: String::from("1000000"),
            launch_pool_xcr_str: String::from("10.00"),
            launch_pool_units_str: String::from("20"),
            atomic_ui: AtomicSwapUiState::default(),
            fiat_ui: P2pFiatUiState::default(),
            bundle_ui: Default::default(),
        }
    }
}

/// A price as a number only (`10,012.00`); every caller adds the unit.
pub(super) fn format_price_bits(bits: u128, hide: bool) -> String {
    if hide {
        String::from("••••")
    } else {
        let (whole, frac) = Amount::from_bits(bits).display_parts();
        format!("{whole}{frac}")
    }
}

pub(super) fn format_units(units: u64, ticker: &str, hide: bool) -> String {
    if hide {
        format!("•••• {ticker}")
    } else {
        format!(
            "{} {ticker}",
            xcr_primitives::group_thousands(u128::from(units))
        )
    }
}

/// The market picker and its figures, above Swap, Orders and Pools.
pub fn market_bar(ui: &mut egui::Ui, cx: &Cx, _ex_ui: &mut ExchangeUiState) {
    let snap = cx.snap;
    let th = cx.th;
    let pal = th.pal;
    let ex = &snap.exchange;
    let Some(cur) = ex.active_asset() else {
        return;
    };
    kit::plain_card(ui, &th, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(xcr_ui::space::XL, xcr_ui::space::SM);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(TextRole::Caption.text("Market").color(pal.text_muted));
                egui::ComboBox::from_id_salt("dex_market_pair")
                    .width(180.0)
                    .selected_text(
                        TextRole::Headline
                            .text(format!("{} / XCR", cur.ticker))
                            .color(pal.text),
                    )
                    .show_ui(ui, |ui| {
                        for asset in &ex.assets {
                            let row_txt = format!(
                                "{} / XCR  \u{00b7}  you have {}",
                                asset.ticker,
                                format_units(asset.owner_balance, &asset.ticker, snap.hide_figures)
                            );
                            if ui
                                .selectable_label(cur.asset_id == asset.asset_id, row_txt)
                                .clicked()
                            {
                                cx.send(UserCommand::SelectExchangeAsset(asset.asset_id));
                            }
                        }
                    });
            });
            let price = ex.mid_price_bits(&cur.asset_id).map_or_else(
                || String::from("No price yet"),
                |mid| format!("{} XCR", format_price_bits(mid, snap.hide_figures)),
            );
            figure_block(ui, &th, "Price per token", &price);
            if let Some(pool) = ex.pool_for(&cur.asset_id) {
                figure_block(
                    ui,
                    &th,
                    "Pool",
                    &format!(
                        "{} + {}",
                        snap.display_amount(pool.reserve_xcr),
                        format_units(pool.reserve_asset, &cur.ticker, snap.hide_figures)
                    ),
                );
            }
            figure_block(
                ui,
                &th,
                &format!("Your {}", cur.ticker),
                &format_units(cur.owner_balance, &cur.ticker, snap.hide_figures),
            );
            figure_block(
                ui,
                &th,
                "Spendable XCR",
                &snap.display_amount(snap.available_wallet_balance()),
            );
        });
    });
}

/// A label over a figure, for the market bar.
/// Measured first, so a narrow window wraps whole blocks onto the next line.
fn figure_block(ui: &mut egui::Ui, th: &xcr_ui::Theme, label: &str, value: &str) {
    let pal = &th.pal;
    let value_font = TextRole::Body.font_weighted(xcr_ui::Weight::Semibold);
    let lg =
        ui.painter()
            .layout_no_wrap(label.to_owned(), TextRole::Caption.font(), pal.text_muted);
    let vg = ui
        .painter()
        .layout_no_wrap(value.to_owned(), value_font, pal.text);
    let size = egui::vec2(
        lg.size().x.max(vg.size().x),
        lg.size().y + 2.0 + vg.size().y,
    );
    let (r, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    let name = format!("{label}: {value}");
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, &name));
    ui.painter().galley(r.min, lg.clone(), pal.text_muted);
    ui.painter()
        .galley(r.min + egui::vec2(0.0, lg.size().y + 2.0), vg, pal.text);
}

/// Trade › Swap: the swap ticket, the depth beside it, and several trades at once.
pub fn swap_segment(ui: &mut egui::Ui, cx: &Cx, ex_ui: &mut ExchangeUiState) {
    let (snap, pal) = (cx.snap, &cx.th.pal);
    let ex = &snap.exchange;
    let Some(asset) = ex.active_asset() else {
        render_empty_market_prompt(ui, pal);
        render_launch_asset(ui, snap, ex_ui, pal);
        return;
    };
    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_simple_swap_ticket_card(&mut cols[0], snap, asset, ex_ui, pal);
            render_simple_swap_depth_card(&mut cols[1], snap, asset, ex_ui, pal);
        });
    } else {
        render_simple_swap_ticket_card(ui, snap, asset, ex_ui, pal);
        render_simple_swap_depth_card(ui, snap, asset, ex_ui, pal);
    }
    crate::bundles::render_bundle_subtab(ui, cx, &mut ex_ui.bundle_ui);
}

/// Trade › Orders: the order book and a new order, the spread bot, and listing a token.
pub fn orders_segment(ui: &mut egui::Ui, cx: &Cx, ex_ui: &mut ExchangeUiState) {
    let (snap, pal) = (cx.snap, &cx.th.pal);
    let ex = &snap.exchange;
    let Some(asset) = ex.active_asset() else {
        render_empty_market_prompt(ui, pal);
        render_launch_asset(ui, snap, ex_ui, pal);
        return;
    };
    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_orderbook_book_card(&mut cols[0], snap, asset, ex_ui, pal);
            render_orderbook_entry_card(&mut cols[1], snap, asset, ex_ui, pal);
        });
    } else {
        render_orderbook_book_card(ui, snap, asset, ex_ui, pal);
        render_orderbook_entry_card(ui, snap, asset, ex_ui, pal);
    }
    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_spread_bot(&mut cols[0], snap, ex_ui, pal);
            render_launch_asset(&mut cols[1], snap, ex_ui, pal);
        });
    } else {
        render_spread_bot(ui, snap, ex_ui, pal);
        render_launch_asset(ui, snap, ex_ui, pal);
    }
}

/// Grow › Pools: every pool in a sortable table, then adding to and taking from the chosen one.
pub fn pools_segment(ui: &mut egui::Ui, cx: &Cx, ex_ui: &mut ExchangeUiState) {
    let (snap, pal) = (cx.snap, &cx.th.pal);
    let th = cx.th;
    let ex = &snap.exchange;
    kit::card(ui, &th, "Pools", |ui| {
        kit::para(
            ui,
            &th,
            "A pool holds XCR and a token side by side. Anyone can swap against it, and the people who added to it share the trading fees.",
        );
        ui.add_space(xcr_ui::space::XS);
        if ex.pools.is_empty() {
            xcr_ui::EmptyState::new(
                xcr_ui::Icon::Invest,
                "No pools yet",
                "When someone lists a token with a pool, it shows up here.",
            )
            .show(ui, &th);
            return;
        }
        let cols = [
            kit::Col::text("Pool", 2.0),
            kit::Col::num("XCR in it", 2.0),
            kit::Col::num("Tokens in it", 2.0),
            kit::Col::num("Price per token", 2.0),
            kit::Col::actions("", 1.2),
        ];
        let price = |p: &LiquidityPoolView| {
            (p.reserve_asset > 0).then(|| p.reserve_xcr.bits() as f64 / p.reserve_asset as f64)
        };
        kit::table(
            ui,
            &th,
            "pools_table",
            &cols,
            ex.pools.len(),
            320.0,
            |r, c| {
                let p = &ex.pools[r];
                match c {
                    0 => p.ticker.as_str().into(),
                    1 => p.reserve_xcr.bits().into(),
                    2 => p.reserve_asset.into(),
                    3 => price(p).map_or(kit::SortKey::None, kit::SortKey::Num),
                    _ => kit::SortKey::None,
                }
            },
            |ui, r, c| {
                let p = &ex.pools[r];
                match c {
                    0 => kit::cell_text(ui, &th, &format!("{} / XCR", p.ticker)),
                    1 => kit::cell_amount(ui, &th, &snap.display_amount(p.reserve_xcr), None),
                    2 => kit::cell_amount(
                        ui,
                        &th,
                        &format_units(p.reserve_asset, &p.ticker, snap.hide_figures),
                        None,
                    ),
                    3 => kit::cell_amount(
                        ui,
                        &th,
                        &price(p).map_or_else(
                            || String::from("\u{2014}"),
                            |v| {
                                if snap.hide_figures {
                                    String::from("•••• XCR")
                                } else {
                                    Amount::from_bits(v.round() as u128).format_display()
                                }
                            },
                        ),
                        None,
                    ),
                    _ => {
                        let chosen = ex.selected_asset == Some(p.asset_id);
                        if chosen {
                            xcr_ui::StatusChip::new(
                                xcr_ui::Tone::Info,
                                xcr_ui::Icon::Check,
                                "Chosen",
                            )
                            .show(ui, &th);
                        } else if kit::tertiary(ui, &th, "Choose").clicked() {
                            cx.send(UserCommand::SelectExchangeAsset(p.asset_id));
                        }
                    }
                }
            },
        );
    });
    let Some(asset) = ex.active_asset() else {
        return;
    };
    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_pool_add_card(&mut cols[0], snap, asset, ex_ui, pal);
            render_pool_withdraw_card(&mut cols[1], asset, ex_ui, pal);
        });
    } else {
        render_pool_add_card(ui, snap, asset, ex_ui, pal);
        render_pool_withdraw_card(ui, asset, ex_ui, pal);
    }
}
