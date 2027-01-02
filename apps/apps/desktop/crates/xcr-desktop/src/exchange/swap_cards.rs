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

//! The swap ticket and the depth it trades against.

use eframe::egui;
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::parse_decimal_xcr;
use xcr_ui::TextRole;

use crate::backend::{UiSnapshot, UserCommand};
use crate::review::Review;
use crate::theme_qr::ThemePalette;
use crate::{kit, review};

use super::BestPriceVenue;
use super::model::{ExchangeSnapshot, MarketAssetInfo, OrderbookRow};
use super::view::{ExchangeUiState, format_price_bits, format_units};

pub(super) fn render_simple_swap_ticket_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    let ex = &snap.exchange;
    let th = kit::theme(pal);
    let pay_ticker = if ex_ui.swap_buy_asset {
        "XCR"
    } else {
        asset.ticker.as_str()
    };
    let get_ticker = if ex_ui.swap_buy_asset {
        asset.ticker.as_str()
    } else {
        "XCR"
    };
    let (_, flip) = kit::card_with_action(ui, &th, "Swap", "Flip direction", |ui| {
        kit::para(
            ui,
            &th,
            "Uses the pool or the order book, whichever pays you more.",
        );
        ui.add_space(xcr_ui::space::SM);

        let have = if ex_ui.swap_buy_asset {
            format!(
                "Spendable: {}",
                snap.display_amount(snap.available_wallet_balance())
            )
        } else {
            format!(
                "You have {}",
                format_units(asset.owner_balance, &asset.ticker, snap.hide_figures)
            )
        };
        let label = format!("You pay ({pay_ticker})");
        xcr_ui::AmountInput::new(&label, &mut ex_ui.swap_input_str, pay_ticker)
            .available(&have)
            .show(ui, &th);
        let amount_in_raw: u128 = if ex_ui.swap_buy_asset {
            parse_decimal_xcr(&ex_ui.swap_input_str)
                .map(|a| a.bits())
                .unwrap_or(0)
        } else {
            ex_ui
                .swap_input_str
                .trim()
                .parse::<u64>()
                .map(u128::from)
                .unwrap_or(0)
        };

        ui.add_space(xcr_ui::space::SM);
        ui.horizontal(|ui| {
            ui.label(TextRole::Subhead.text("Price room").color(pal.text_muted))
                .on_hover_text("How far the price may move before the swap is cancelled");
            let mut sel = super::PRICE_ROOM
                .iter()
                .position(|(b, _)| *b == ex_ui.swap_slippage_bps)
                .unwrap_or(1);
            let words = super::PRICE_ROOM.map(|(_, w)| w);
            if kit::segments(ui, &th, &mut sel, &words).changed() {
                ex_ui.swap_slippage_bps = super::PRICE_ROOM[sel].0;
            }
        });

        let quote = ex.quote_best_price_swap(
            &asset.asset_id,
            ex_ui.swap_buy_asset,
            amount_in_raw,
            ex_ui.swap_slippage_bps,
        );

        ui.add_space(xcr_ui::space::SM);
        pal.well().show(ui, |ui| {
            ui.set_width(ui.available_width());
            let out_display = if ex_ui.swap_buy_asset {
                format_units(
                    u64::try_from(quote.best_out).unwrap_or(u64::MAX),
                    &asset.ticker,
                    snap.hide_figures,
                )
            } else {
                snap.display_amount(Amount::from_bits(quote.best_out))
            };
            ui.label(
                TextRole::Caption
                    .text("You get about")
                    .color(pal.text_muted),
            );
            ui.label(TextRole::Title2.text(out_display).color(pal.text));
            let (tone, icon, route) = match quote.venue {
                BestPriceVenue::LiquidityPool => (
                    xcr_ui::Tone::Info,
                    xcr_ui::Icon::Invest,
                    format!(
                        "Best price: the pool \u{00b7} moves the price {:.2}%",
                        quote.price_impact_bps as f64 / 100.0
                    ),
                ),
                BestPriceVenue::LimitOrderbook => (
                    xcr_ui::Tone::Info,
                    xcr_ui::Icon::Trade,
                    String::from("Best price: the order book \u{00b7} no price impact"),
                ),
                BestPriceVenue::NoLiquidity => (
                    xcr_ui::Tone::Warning,
                    xcr_ui::Icon::Warning,
                    String::from("Not enough on offer for this amount"),
                ),
            };
            if amount_in_raw > 0 {
                kit::status_line(ui, &th, tone, icon, &route);
            }
        });

        ui.add_space(xcr_ui::space::MD);
        // The button says what's missing instead of just greying out.
        let over = if ex_ui.swap_buy_asset {
            amount_in_raw.saturating_add(MIN_BASE_FEE_BITS) > snap.available_wallet_balance().bits()
        } else {
            amount_in_raw > u128::from(asset.owner_balance)
        };
        let (btn_lbl, can_exec) = if amount_in_raw == 0 {
            (String::from("Enter an amount"), false)
        } else if over {
            (format!("Not enough {pay_ticker}"), false)
        } else if quote.best_out == 0 {
            (String::from("Not enough on offer"), false)
        } else {
            (format!("Review swap: {pay_ticker} to {get_ticker}"), true)
        };
        if crate::theme_qr::primary_button(ui, pal, &btn_lbl, can_exec).clicked() {
            let buy = ex_ui.swap_buy_asset;
            let xcr = |b: u128| Amount::from_bits(b).format_display();
            let units =
                |u: u128| format!("{} {}", xcr_primitives::group_thousands(u), asset.ticker);
            let (pay, get, min) = if buy {
                (
                    xcr(amount_in_raw),
                    units(quote.best_out),
                    units(quote.min_out_after_slippage),
                )
            } else {
                (
                    units(amount_in_raw),
                    xcr(quote.best_out),
                    xcr(quote.min_out_after_slippage),
                )
            };
            let route = match quote.venue {
                BestPriceVenue::LiquidityPool => "Pool",
                BestPriceVenue::LimitOrderbook => "Order book",
                BestPriceVenue::NoLiquidity => "None",
            };
            let mut r = Review::new(
                "You're swapping",
                format!("Swap {pay}"),
                UserCommand::ExecuteBestPriceSwap {
                    asset_id: asset.asset_id,
                    ticker: asset.ticker.clone(),
                    is_buy_asset: buy,
                    amount_in_bits_or_units: amount_in_raw,
                    min_out_units_or_bits: quote.min_out_after_slippage,
                },
            )
            .summary(format!("You swap {pay} for about {get}."))
            .detail(format!("You get at least {min}, or the swap is cancelled."))
            .hero(format!("{pay} \u{2192} {get}"))
            .line("You pay", pay)
            .line("You receive about", get)
            .line("Guaranteed at least", min)
            .line("Route", route);
            if quote.price_impact_bps > 300 {
                r = r.warn(format!(
                    "This trade moves the price by {}.{:02}%. A smaller trade gets a better rate.",
                    quote.price_impact_bps / 100,
                    quote.price_impact_bps % 100
                ));
            }
            review::request(ui.ctx(), r);
        }
    });
    if flip {
        ex_ui.swap_buy_asset = !ex_ui.swap_buy_asset;
        ex_ui.swap_input_str = if ex_ui.swap_buy_asset {
            String::from("2.00")
        } else {
            String::from("5")
        };
    }
}

pub(super) fn render_simple_swap_depth_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    asset: &MarketAssetInfo,
    ex_ui: &mut ExchangeUiState,
    pal: &ThemePalette,
) {
    let th = kit::theme(pal);
    kit::card(
        ui,
        &th,
        &format!("{} / XCR market depth", asset.ticker),
        |ui| {
            render_compact_depth_ladder(
                ui,
                &snap.exchange,
                &asset.asset_id,
                &asset.ticker,
                ex_ui,
                snap.hide_figures,
                pal,
            );
            kit::divider(ui, &th);
            kit::subheading(ui, &th, "Your money stays yours");
            for line in [
                "It stays in your wallet until the trade settles.",
                "Your Safety Vault can never be spent by a trade.",
                "You get at least the minimum you signed for, or the trade is cancelled.",
            ] {
                kit::status_line(ui, &th, xcr_ui::Tone::Neutral, xcr_ui::Icon::Check, line);
            }
        },
    );
}

/// The best five sell and buy orders around the middle price, each with a bar for its size.
/// Clicking a row puts its price into the order ticket.
pub(super) fn render_compact_depth_ladder(
    ui: &mut egui::Ui,
    ex: &ExchangeSnapshot,
    asset_id: &Hash32,
    ticker: &str,
    ex_ui: &mut ExchangeUiState,
    hide: bool,
    pal: &ThemePalette,
) {
    let asks = ex.sorted_asks(asset_id);
    let bids = ex.sorted_bids(asset_id);
    let max_units = asks
        .iter()
        .chain(bids.iter())
        .map(|o| o.remaining_units)
        .max()
        .unwrap_or(1)
        .max(1);
    let w = ui.available_width();
    let header = |ui: &mut egui::Ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(w, 24.0), egui::Sense::hover());
        let f = TextRole::Caption.font();
        let p = ui.painter();
        p.text(
            r.left_center() + egui::vec2(8.0, 0.0),
            egui::Align2::LEFT_CENTER,
            "Side",
            f.clone(),
            pal.text_muted,
        );
        p.text(
            egui::pos2(r.left() + w * 0.62, r.center().y),
            egui::Align2::RIGHT_CENTER,
            "Price (XCR)",
            f.clone(),
            pal.text_muted,
        );
        p.text(
            r.right_center() - egui::vec2(8.0, 0.0),
            egui::Align2::RIGHT_CENTER,
            format!("Amount ({ticker})"),
            f,
            pal.text_muted,
        );
    };
    let mut row = |ui: &mut egui::Ui, o: &OrderbookRow, sell: bool| {
        let (fg, soft) = if sell {
            (pal.danger, pal.danger_soft)
        } else {
            (pal.success, pal.success_soft)
        };
        let (r, resp) = ui.allocate_exact_size(egui::vec2(w, 30.0), egui::Sense::click());
        let p = ui.painter();
        let ratio = (o.remaining_units as f32 / max_units as f32).clamp(0.04, 1.0);
        let bar = egui::Rect::from_min_max(
            egui::pos2(r.right() - r.width() * ratio, r.top() + 2.0),
            egui::pos2(r.right(), r.bottom() - 2.0),
        );
        p.rect_filled(bar, egui::CornerRadius::same(4), soft);
        if resp.hovered() {
            p.rect_stroke(
                r.shrink(1.0),
                egui::CornerRadius::same(4),
                egui::Stroke::new(1.0_f32, pal.border_strong),
                egui::StrokeKind::Inside,
            );
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let f = TextRole::Subhead.font_weighted(xcr_ui::Weight::Medium);
        p.text(
            r.left_center() + egui::vec2(8.0, 0.0),
            egui::Align2::LEFT_CENTER,
            if sell { "Sell" } else { "Buy" },
            f.clone(),
            fg,
        );
        p.text(
            egui::pos2(r.left() + w * 0.62, r.center().y),
            egui::Align2::RIGHT_CENTER,
            format_price_bits(o.price_bits_per_unit, hide),
            f.clone(),
            pal.text,
        );
        p.text(
            r.right_center() - egui::vec2(8.0, 0.0),
            egui::Align2::RIGHT_CENTER,
            if hide {
                String::from("•••")
            } else {
                xcr_primitives::group_thousands(u128::from(o.remaining_units))
            },
            f,
            pal.text,
        );
        let label = format!(
            "{} {} at {} XCR",
            if sell { "Sell" } else { "Buy" },
            if hide {
                String::from("•••")
            } else {
                xcr_primitives::group_thousands(u128::from(o.remaining_units))
            },
            format_price_bits(o.price_bits_per_unit, hide)
        );
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &label));
        if resp
            .on_hover_text("Use this price in a new order")
            .clicked()
        {
            ex_ui.order_price_xcr_str = kit::input_amount(Amount::from_bits(o.price_bits_per_unit));
        }
    };

    header(ui);
    if asks.is_empty() {
        kit::note(ui, &kit::theme(pal), "Nobody is selling right now.");
    }
    for ask in asks.iter().take(5).rev() {
        row(ui, ask, true);
    }
    if let Some(mid) = ex.mid_price_bits(asset_id) {
        let (r, _) = ui.allocate_exact_size(egui::vec2(w, 28.0), egui::Sense::hover());
        let p = ui.painter();
        p.line_segment(
            [r.left_center(), r.right_center()],
            egui::Stroke::new(1.0_f32, pal.border),
        );
        let text = format!("Middle price {} XCR", format_price_bits(mid, hide));
        let g = p.layout_no_wrap(
            text,
            TextRole::Caption.font_weighted(xcr_ui::Weight::Semibold),
            pal.primary,
        );
        let tr = egui::Rect::from_center_size(r.center(), g.size() + egui::vec2(16.0, 6.0));
        p.rect_filled(
            tr,
            egui::CornerRadius::same(xcr_ui::radius::CHIP),
            pal.primary_soft,
        );
        p.galley(tr.center() - g.size() / 2.0, g, pal.primary);
    }
    for bid in bids.iter().take(5) {
        row(ui, bid, false);
    }
    if bids.is_empty() {
        kit::note(ui, &kit::theme(pal), "Nobody is buying right now.");
    }
}
