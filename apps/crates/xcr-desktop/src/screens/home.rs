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

//! Home (`docs/DESIGN.md` §9): stat tiles across the top (portfolio, available, in vault,
//! earned), then activity and holdings on the left and what needs you, the market and the
//! earnings chart on the right. One column under 1100 px.

use eframe::egui::{self, CornerRadius, Stroke, StrokeKind, WidgetInfo, WidgetType};
use xcr_primitives::Amount;
use xcr_ui::{
    ActivityRow, Avatar, Change, EmptyState, Icon, ListRow, StatTile, StatusChip, Tone, Trend,
    radius, space,
};

use crate::backend::{ActiveNetworkMode, format_vault_remaining};
use crate::kit;
use crate::nav::{self, Screen, Target};
use crate::shell::Cx;
use crate::wallet_tab::{estimated_total_portfolio_xcr, reserved_in_orders_and_escrows};

use super::{compact_number_and_unit, event_line};

#[derive(Default)]
pub struct HomeUi {
    /// "Needs you" shows every prompt, not just the first few.
    needs_all: bool,
    /// The wallet and network whose prompts were last read ([`super::needs_you::refresh_once`]).
    refreshed_for: Option<(xcr_primitives::Address, ActiveNetworkMode)>,
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut HomeUi) {
    let th = cx.th;
    let mut go = None;
    kit::page_header(ui, &th, "Home", Screen::Home.blurb(), |ui| {
        if xcr_ui::Button::primary("Send")
            .icon(Icon::Send)
            .compact()
            .show(ui, &th)
            .clicked()
        {
            go = Some(Target::segment(Screen::Pay, 0));
        }
        if kit::secondary(ui, &th, Icon::Receive, "Receive").clicked() {
            go = Some(Target::segment(Screen::Pay, 1));
        }
        if kit::secondary(ui, &th, Icon::Swap, "Swap").clicked() {
            go = Some(Target::segment(Screen::Trade, 0));
        }
    });
    super::needs_you::refresh_once(cx, &mut st.refreshed_for);
    // Someone this wallet guards sent an SOS: above everything else on Home.
    super::needs_you::urgent(ui, cx);
    stat_tiles(ui, cx);
    ui.add_space(space::CARD_GAP);
    kit::split(
        ui,
        cx,
        |ui, cx| {
            activity_card(ui, cx);
            holdings_card(ui, cx);
        },
        |ui, cx| {
            super::needs_you::card(ui, cx, &mut st.needs_all);
            market_card(ui, cx);
            earnings_card(ui, cx);
        },
    );
    if go.is_some() {
        cx.go = go;
    }
}

fn stat_tiles(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let portfolio = estimated_total_portfolio_xcr(snap);
    let available = snap.available_wallet_balance();
    let vault = snap.total_in_vault();
    let (p_n, unit, p_tip) = compact_number_and_unit(snap, portfolio);
    let (a_n, _, a_tip) = compact_number_and_unit(snap, available);
    let (v_n, _, v_tip) = compact_number_and_unit(snap, vault);
    let (e_n, _, e_tip) = compact_number_and_unit(snap, snap.session_earned);
    let spark: Vec<f32> = snap.balance_history.iter().map(|v| *v as f32).collect();
    let reserved = reserved_in_orders_and_escrows(snap);

    let vault_change = match snap.vault.pending.iter().min_by_key(|w| w.unlock_at_ms) {
        Some(w) => Change::new(Trend::Flat, format_vault_remaining(w.unlock_at_ms)),
        None => Change::new(Trend::Flat, "24-hour withdrawals"),
    };
    let avail_change = if reserved.is_zero() {
        Change::new(Trend::Flat, "Ready to spend")
    } else {
        Change::new(
            Trend::Flat,
            format!("{} in orders", snap.display_amount(reserved)),
        )
    };
    let earned_change = if snap.earning_enabled {
        Change::new(Trend::Up, "Since Credits opened")
    } else {
        Change::new(Trend::Flat, "Earning is paused")
    };
    let tiles = |ui: &mut egui::Ui, i: usize| -> egui::Response {
        match i {
            0 => {
                let mut t = StatTile::new("Portfolio", &p_n)
                    .unit(unit)
                    .icon(Icon::Wallet, Tone::Info);
                if spark.len() > 1 && !snap.hide_figures {
                    t = t.sparkline(&spark);
                }
                t.show(ui, &th)
            }
            1 => StatTile::new("Available", &a_n)
                .unit(unit)
                .change(avail_change.clone())
                .icon(Icon::Coins, Tone::Success)
                .show(ui, &th),
            2 => StatTile::new("In vault", &v_n)
                .unit(unit)
                .change(vault_change.clone())
                .icon(Icon::Vault, Tone::Warning)
                .show(ui, &th),
            _ => StatTile::new("Earned this session", &e_n)
                .unit(unit)
                .change(earned_change.clone())
                .icon(Icon::Earn, Tone::Success)
                .show(ui, &th),
        }
    };
    let mut clicked = None;
    let mut track = |r: egui::Response, i: usize, ui: &mut egui::Ui| {
        let exact_tip = match i {
            0 => p_tip.as_deref(),
            1 => a_tip.as_deref(),
            2 => v_tip.as_deref(),
            _ => e_tip.as_deref(),
        };
        // Portfolio (0) is an informational summary tile — no clickable sense or misleading hand cursor.
        if i == 0 {
            if let Some(tip) = exact_tip {
                let _ = r.on_hover_text(tip);
            }
            return;
        }
        let (acc_name, dest_tip) = match i {
            1 => (format!("Available, {a_n} {unit}. Open Pay"), "Open Pay"),
            2 => (
                format!("In vault, {v_n} {unit}. Open Safety Vault"),
                "Open Safety Vault",
            ),
            _ => (
                format!("Earned this session, {e_n} {unit}. Open Mining and proving"),
                "Open Mining and proving",
            ),
        };
        let r = ui.interact(
            r.rect,
            egui::Id::new(("home_tile", i)),
            egui::Sense::click(),
        );
        if r.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if r.has_focus() {
            ui.painter().rect_stroke(
                r.rect.expand(2.0),
                CornerRadius::same(radius::CARD),
                Stroke::new(2.0_f32, th.pal.primary),
                StrokeKind::Outside,
            );
        }
        r.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &acc_name));
        let hover = match exact_tip {
            Some(tip) => format!("{tip}\n{dest_tip}"),
            None => dest_tip.to_owned(),
        };
        if r.on_hover_text(hover).clicked() {
            clicked = Some(i);
        }
    };
    match kit::stat_columns(ui) {
        4 => {
            kit::columns(ui, 4, |c| {
                for (i, col) in c.iter_mut().enumerate() {
                    let r = tiles(col, i);
                    track(r, i, col);
                }
            });
        }
        2 => {
            for row in 0..2 {
                kit::columns(ui, 2, |c| {
                    for (j, col) in c.iter_mut().enumerate() {
                        let i = row * 2 + j;
                        let r = tiles(col, i);
                        track(r, i, col);
                    }
                });
                ui.add_space(space::CARD_GAP);
            }
        }
        _ => {
            for i in 0..4 {
                let r = tiles(ui, i);
                track(r, i, ui);
                ui.add_space(space::XS);
            }
        }
    }
    cx.go = match clicked {
        Some(1) => Some(Target::segment(Screen::Pay, nav::pay::SEND)),
        Some(2) => {
            Some(Target::segment(Screen::Security, nav::security::SAVINGS).card("Safety Vault"))
        }
        Some(3) => Some(Target::segment(Screen::Node, nav::node::MINING)),
        _ => cx.go,
    };
}

fn activity_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let (_, all) = kit::card_with_action(ui, &th, "Recent activity", "See all", |ui| {
        if snap.recent_events.is_empty() {
            EmptyState::new(
                Icon::Activity,
                "No activity yet",
                "Payments, trades and your 60-second earnings show up here.",
            )
            .show(ui, &th);
            return;
        }
        xcr_ui::day_header(ui, &th, "This session");
        for ev in snap.recent_events.iter().take(6) {
            let e = event_line(ev, snap.hide_figures);
            let mut row = ActivityRow::new(e.kind, &e.words, e.what, &e.amount);
            if let Some(c) = e.chip {
                row = row.status(c);
            }
            row.show(ui, &th);
        }
    });
    if all {
        cx.go = Some(Target::screen(Screen::Activity));
    }
}

fn holdings_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let mut go = None;
    kit::card(ui, &th, "Holdings", |ui| {
        let row = |ui: &mut egui::Ui, avatar: Avatar, title: &str, sub: &str, value: String| {
            ListRow::new(title)
                .avatar(avatar)
                .subtitle(sub)
                .value(&value)
                .chevron()
                .show(ui, &th)
        };
        if row(
            ui,
            Avatar::Token("XCR".into()),
            "Credits",
            "Available to spend",
            snap.display_amount(snap.available_wallet_balance()),
        )
        .clicked()
        {
            go = Some(Target::segment(Screen::Pay, 0));
        }
        let vault = snap.total_in_vault();
        let vault_sub = match snap.vault.pending.iter().min_by_key(|w| w.unlock_at_ms) {
            Some(w) => format_vault_remaining(w.unlock_at_ms),
            None => String::from("24-hour withdrawals"),
        };
        if row(
            ui,
            Avatar::Icon(Icon::Vault, Tone::Warning),
            "Safety Vault",
            &vault_sub,
            snap.display_amount(vault),
        )
        .clicked()
        {
            go = Some(
                Target::segment(Screen::Security, nav::security::SAVINGS).card("Safety Vault"),
            );
        }
        let reserved = reserved_in_orders_and_escrows(snap);
        if !reserved.is_zero()
            && row(
                ui,
                Avatar::Icon(Icon::Pending, Tone::Neutral),
                "In orders and trades",
                "Comes back if a trade doesn't happen",
                snap.display_amount(reserved),
            )
            .clicked()
        {
            go = Some(Target::segment(Screen::Trade, 1));
        }
        for a in snap.exchange.assets.iter().filter(|a| a.owner_balance > 0) {
            let value = if snap.hide_figures {
                format!("•••• {}", a.ticker)
            } else {
                format!(
                    "{} {}",
                    xcr_primitives::group_thousands(u128::from(a.owner_balance)),
                    a.ticker
                )
            };
            let sub = match snap.exchange.mid_price_bits(&a.asset_id) {
                Some(mid) => format!(
                    "\u{2248} {}",
                    snap.display_amount(Amount::from_bits(
                        u128::from(a.owner_balance).saturating_mul(mid)
                    ))
                ),
                None => String::from("No price yet"),
            };
            if row(ui, Avatar::Token(a.ticker.clone()), &a.ticker, &sub, value).clicked() {
                cx.send(crate::backend::UserCommand::SelectExchangeAsset(a.asset_id));
                go = Some(Target::segment(Screen::Trade, 0));
            }
        }
        if !snap.seed_outdated {
            let (sub, value) = super::external::home_summary(snap.hide_figures);
            if row(
                ui,
                Avatar::Icon(Icon::Coins, Tone::Neutral),
                "Other assets",
                &sub,
                value,
            )
            .clicked()
            {
                go = Some(Target::screen(Screen::OtherAssets));
            }
        }
    });
    if go.is_some() {
        cx.go = go;
    }
}

fn market_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let ex = &snap.exchange;
    let mut go = None;
    let (_, open) = kit::card_with_action(ui, &th, "Market", "Trade", |ui| {
        let listed: Vec<_> = ex.assets.iter().take(5).collect();
        if listed.is_empty() {
            kit::para(ui, &th, "No tokens are listed on this network yet.");
            return;
        }
        for a in listed {
            let price = ex
                .mid_price_bits(&a.asset_id)
                .map(|m| snap.display_amount(Amount::from_bits(m)));
            let pool = ex.pool_for(&a.asset_id);
            let sub = match pool {
                Some(p) => format!("Pool holds {}", snap.display_amount(p.reserve_xcr)),
                None => String::from("Order book only"),
            };
            let mut row = ListRow::new(&a.ticker)
                .avatar(Avatar::Token(a.ticker.clone()))
                .subtitle(&sub);
            let value = price.unwrap_or_default();
            let said = if value.is_empty() {
                row = row.chip(StatusChip::new(Tone::Neutral, Icon::Waiting, "No price"));
                String::from("No price")
            } else {
                row = row.value(&value).detail("per token");
                format!("{value} per token")
            };
            let r = row.chevron().show(ui, &th);
            kit::name_row(&r, true, &[&a.ticker, &said, &sub]);
            if r.clicked() {
                cx.send(crate::backend::UserCommand::SelectExchangeAsset(a.asset_id));
                go = Some(Target::segment(Screen::Trade, 0));
            }
        }
    });
    if open {
        go = Some(Target::segment(Screen::Trade, 0));
    }
    if go.is_some() {
        cx.go = go;
    }
}

fn earnings_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let (_, open) = kit::card_with_action(ui, &th, "Balance and earnings", "Mining", |ui| {
        kit::area_chart(
            ui,
            &th,
            &snap.balance_history,
            120.0,
            snap.hide_figures,
            "XCR",
            "Your balance appears here after the first few minutes.",
        );
        ui.add_space(space::XS);
        if snap.earning_enabled {
            // Coarse and steady, like the mainnet line: a seconds counter on Home would tick
            // for no reason to act, and a payout every minute is a fact, not an event to wait
            // for (no countdown pressure, no variable-reward pull).
            ui.scope(|ui| {
                kit::kv(ui, &th, "Next payout", "Within a minute");
            })
            .response
            .on_hover_text(
                "Payouts come about once a minute, when the network settles the minute's work.",
            );
        } else {
            kit::kv(ui, &th, "Next payout", "Earning is paused");
        }
        if snap.active_mode == ActiveNetworkMode::PracticeTestnet && !snap.mainnet_open {
            if snap.seconds_to_mainnet > 0 {
                // In days or hours, not a seconds counter: a ticking clock reads as pressure to
                // act when there is nothing to do. The exact date is on hover.
                ui.scope(|ui| {
                    kit::kv(
                        ui,
                        &th,
                        "Mainnet opens",
                        &crate::backend::mainnet_opens_in(snap.seconds_to_mainnet),
                    );
                })
                .response
                .on_hover_text(crate::backend::mainnet_opens_text(snap.seconds_to_mainnet));
            } else {
                kit::kv(ui, &th, "Mainnet", "Not open yet");
            }
        }
    });
    if open {
        cx.go = Some(Target::segment(Screen::Node, nav::node::MINING));
    }
}
