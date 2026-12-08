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

//! Trading keys, the second kind of limited key: a key another app holds that may place orders
//! for one token, only between a lowest sell price and a highest buy price the owner sets, with
//! daily caps. It can never send the owner's money anywhere.
//!
//! What the card says about the risk follows `xcr_contracts::restricted_keys`: the band is the
//! owner's own statement, no price feed is consulted, and a band the market has left behind is
//! as dangerous as no band, up to the daily caps.

use eframe::egui;
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{TradeKeyBand, TradeKeyBandError, format_utc_minute, parse_decimal_xcr};
use xcr_ui::{Icon, TextField, TextRole, Theme, Tone, space};
use xcr_wallet::fiat_escrow::decode_pubkey_hex66;

use crate::backend::trade_keys::{BoundTradeKey, TradeKeyCommand};
use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::theme_qr::primary_button;

use super::view::{PaymentsUi, fee};

/// The kinds of limited key, as `TradeKeyState::kind`.
pub(super) const SPENDING: usize = 0;
pub(super) const TRADING: usize = 1;

/// Network fees a new trading key may spend, as multiples of the smallest fee. Enough for an
/// order at a busy moment, and for a few dozen orders a day; the owner can change both under
/// "More limits".
const FEE_PER_ORDER_DEFAULT: u64 = 4;
const FEE_PER_DAY_DEFAULT: u64 = 100;

pub(super) struct TradeKeyState {
    pub(super) kind: usize,
    pub(super) name: String,
    pub(super) delegate: String,
    pub(super) asset: Option<Hash32>,
    pub(super) sell_floor: String,
    pub(super) buy_ceiling: String,
    pub(super) units_day: String,
    pub(super) units_order: String,
    /// The optional limits are shown (progressive disclosure: most people keep the defaults).
    pub(super) more: bool,
    pub(super) fee_order: String,
    pub(super) fee_day: String,
}

/// An amount of bits without its unit, as typed into a form ("0.000004").
pub(crate) fn plain(bits: u64) -> String {
    let (w, f) = Amount::from_bits(bits).display_parts();
    let f = f.trim_end_matches('0').trim_end_matches('.');
    format!("{}{f}", w.replace(',', ""))
}

/// A price per unit, in XCR.
pub(crate) fn price(bits: u64) -> String {
    Amount::from_bits(bits).format_display()
}

impl Default for TradeKeyState {
    fn default() -> Self {
        Self {
            kind: SPENDING,
            name: String::new(),
            delegate: String::new(),
            asset: None,
            sell_floor: String::new(),
            // Buying is off unless the owner allows it: the safer default (no pre-ticked risk).
            buy_ceiling: String::from("0"),
            units_day: String::new(),
            units_order: String::new(),
            more: false,
            fee_order: plain(MIN_BASE_FEE_BITS * FEE_PER_ORDER_DEFAULT),
            fee_day: plain(MIN_BASE_FEE_BITS * FEE_PER_DAY_DEFAULT),
        }
    }
}

/// The band the form describes, or what is missing, as the button's label.
pub(super) fn band_from(st: &TradeKeyState) -> Result<TradeKeyBand, String> {
    let price = |s: &str| parse_decimal_xcr(s.trim()).map(Amount::bits);
    let whole = |s: &str| s.trim().parse::<u64>().ok();
    let asset_id = st.asset.ok_or("Pick the token")?;
    let min_sell_price_bits = price(&st.sell_floor)
        .filter(|p| *p > 0)
        .ok_or("Enter the lowest sell price")?;
    let max_buy_price_bits = price(&st.buy_ceiling).ok_or("Enter the highest buy price")?;
    let max_units_per_day = whole(&st.units_day)
        .filter(|u| *u > 0)
        .ok_or("Enter the most a day")?;
    let max_units_per_order = if st.units_order.trim().is_empty() {
        None
    } else {
        Some(whole(&st.units_order).ok_or("Use whole units for one order")?)
    };
    let max_fee_bits_per_order = price(&st.fee_order).ok_or("Enter the highest fee per order")?;
    let max_fee_bits_per_day = price(&st.fee_day).ok_or("Enter the most fees a day")?;
    let band = TradeKeyBand {
        asset_id,
        min_sell_price_bits,
        max_buy_price_bits,
        max_units_per_order,
        max_units_per_day,
        max_fee_bits_per_order,
        max_fee_bits_per_day,
    };
    band.validate().map_err(|e| String::from(band_problem(e)))?;
    Ok(band)
}

/// What a band core refuses is missing, as a button's label. The spread bot's limits say the
/// same (one word per action, DESIGN.md §1.4).
pub(crate) fn band_problem(e: TradeKeyBandError) -> &'static str {
    match e {
        TradeKeyBandError::NoSellFloor => "Enter the lowest sell price",
        TradeKeyBandError::BuyAboveSell => "Buy price can't be above sell price",
        TradeKeyBandError::ZeroUnitsPerOrder => "One order needs at least 1 unit",
        TradeKeyBandError::ZeroUnitsPerDay => "Enter the most a day",
        TradeKeyBandError::OrderAboveDay => "One order can't be above the day's most",
        TradeKeyBandError::ZeroFeePerOrder => "The fee per order must be above 0",
        TradeKeyBandError::FeeDayBelowOrder => "Fees a day can't be below one order's",
    }
}

fn ticker(snap: &UiSnapshot, id: &Hash32) -> String {
    snap.exchange
        .assets
        .iter()
        .find(|a| a.asset_id == *id)
        .map_or_else(|| id.to_hex()[..8].to_owned(), |a| a.ticker.clone())
}

/// The trading-key half of the Limited keys card.
pub(super) fn trade_keys(ui: &mut egui::Ui, snap: &UiSnapshot, th: &Theme, st: &mut PaymentsUi) {
    kit::note(
        ui,
        th,
        "Let a trading app place orders for one token for you, only between prices you set. It \
         can never send your money anywhere: whatever it buys or sells stays in your wallet.",
    );
    let t = &mut st.trade;
    ui.columns(2, |c| {
        TextField::new("Name", &mut t.name)
            .hint("Trading bot")
            .show(&mut c[0], th);
        TextField::new("The trading app's key code", &mut t.delegate)
            .hint("66 characters from the app")
            .mono()
            .show(&mut c[1], th);
    });
    let delegate = t.delegate.trim().to_owned();
    let key_ok = decode_pubkey_hex66(&delegate).is_some();
    if !delegate.is_empty() && !key_ok {
        kit::status_line(
            ui,
            th,
            Tone::Danger,
            Icon::Failed,
            "That isn't a key code. Copy it from the app again.",
        );
    }

    ui.add_space(space::XS);
    if snap.exchange.assets.is_empty() {
        kit::note(ui, th, "There are no tokens on the market to trade yet.");
    } else {
        let current = t
            .asset
            .map_or_else(|| String::from("Pick the token"), |id| ticker(snap, &id));
        ui.horizontal(|ui| {
            ui.label(TextRole::Subhead.text("Token").color(th.pal.text_muted));
            egui::ComboBox::from_id_salt("trade_key_token")
                .selected_text(current)
                .show_ui(ui, |ui| {
                    for a in &snap.exchange.assets {
                        let on = t.asset == Some(a.asset_id);
                        if ui.selectable_label(on, &a.ticker).clicked() {
                            t.asset = Some(a.asset_id);
                        }
                    }
                });
        });
    }
    let unit = t.asset.map(|id| ticker(snap, &id));
    let per = unit.as_deref().unwrap_or("unit");
    // The market price beside the band, so the owner sets it against what they can see
    // (recognition over recall).
    let mid = t.asset.and_then(|id| snap.exchange.mid_price_bits(&id));
    if let Some(mid) = mid {
        kit::kv(ui, th, "Market price now", &price(mid));
    }
    ui.columns(2, |c| {
        TextField::new(
            &format!("Sell no lower than, per {per} (XCR)"),
            &mut t.sell_floor,
        )
        .hint("0.05")
        .show(&mut c[0], th);
        TextField::new(
            &format!("Buy no higher than, per {per} (XCR)"),
            &mut t.buy_ceiling,
        )
        .helper("0 means it can't buy. It can't be above the sell price.")
        .show(&mut c[1], th);
    });
    TextField::new(
        &format!("Most units a day, bought and sold ({per})"),
        &mut t.units_day,
    )
    .hint("100")
    .show(ui, th);
    kit::toggle_row(
        ui,
        th,
        &mut t.more,
        "More limits",
        "Units in one order and the fees it may spend",
    );
    if t.more {
        TextField::new(
            &format!("Most units in one order, optional ({per})"),
            &mut t.units_order,
        )
        .show(ui, th);
        ui.columns(2, |c| {
            TextField::new("Highest fee for one order (XCR)", &mut t.fee_order).show(&mut c[0], th);
            TextField::new("Most fees a day (XCR)", &mut t.fee_day).show(&mut c[1], th);
        });
    }

    let band = band_from(t);
    let (label, can) = match &band {
        _ if delegate.is_empty() => (String::from("Enter the app's key code"), false),
        _ if !key_ok => (String::from("Check the key code"), false),
        Err(why) => (why.clone(), false),
        Ok(_) if fee() > snap.available_wallet_balance() => {
            (String::from("Not enough XCR for the fee"), false)
        }
        Ok(_) => (String::from("Review key"), true),
    };
    ui.add_space(space::SM);
    if primary_button(ui, &th.pal, &label, can).clicked()
        && let Ok(band) = band
    {
        let name = Some(t.name.trim().to_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| String::from("Trading key"));
        review::request(ui.ctx(), bind_review(snap, name, delegate, band, per, mid));
    }

    if !snap.trade_keys.keys.is_empty() {
        kit::divider(ui, th);
        kit::subheading(ui, th, "Trading keys you've set up");
    }
    for k in &snap.trade_keys.keys {
        ui.push_id(&k.delegate, |ui| key_row(ui, snap, th, k));
    }
}

pub(super) fn bind_review(
    snap: &UiSnapshot,
    name: String,
    delegate: String,
    band: TradeKeyBand,
    per: &str,
    mid: Option<u64>,
) -> Review {
    let r = Review::new(
        "You're setting up a trading key",
        "Set up key",
        UserCommand::TradeKeys(TradeKeyCommand::Bind {
            name: name.clone(),
            delegate: delegate.clone(),
            band,
        }),
    )
    .hero(format!("Trades {per} only"))
    .line("Name", crate::untrusted::shown(&name, 40));
    band_lines(r, snap, &band, per, mid)
        .address("Key", delegate)
        .warn("It can't withdraw or send anything. Revoke it here any time.")
}

/// The limits of a trading key as its review shows them, with what they still let the key do
/// and the mistakes against today's market price. The spread bot's review shows its key's
/// limits with these same lines, so a band reads the same wherever it is signed.
pub(crate) fn band_lines(
    mut r: Review,
    snap: &UiSnapshot,
    band: &TradeKeyBand,
    per: &str,
    mid: Option<u64>,
) -> Review {
    let buys = if band.max_buy_price_bits == 0 {
        String::from("Never")
    } else {
        format!("Up to {} per {per}", price(band.max_buy_price_bits))
    };
    r = r
        .line(
            "Sells",
            format!("From {} per {per}", price(band.min_sell_price_bits)),
        )
        .line("Buys", buys)
        .line("Most a day", format!("{} {per}", band.max_units_per_day));
    if let Some(n) = band.max_units_per_order {
        r = r.line("Most in one order", format!("{n} {per}"));
    }
    r = r
        .line("Fees it may spend a day", price(band.max_fee_bits_per_day))
        .line("Network fee now", snap.display_amount(fee()))
        .warn(format!(
            "If {per} is worth more than {}, this key can still sell up to {} a day at that \
             price. Move the band or revoke the key when the market moves.",
            price(band.min_sell_price_bits),
            band.max_units_per_day
        ));
    // A band that already loses against today's price is the mistake to catch before signing
    // (Nielsen 5), with the exact numbers.
    if let Some(mid) = mid {
        if band.min_sell_price_bits < mid {
            r = r.warn(format!(
                "Your lowest sell price is below today's market price of {}: the key could sell \
                 at a loss straight away.",
                price(mid)
            ));
        }
        if band.max_buy_price_bits > mid {
            r = r.warn(format!(
                "Your highest buy price is above today's market price of {}: the key could buy at \
                 a loss straight away.",
                price(mid)
            ));
        }
    }
    r
}

fn key_row(ui: &mut egui::Ui, snap: &UiSnapshot, th: &Theme, k: &BoundTradeKey) {
    let per = ticker(snap, &k.band.asset_id);
    let name = crate::untrusted::shown(&k.name, 40);
    th.pal.well_frame(10, 8).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(TextRole::Headline.text(name.clone()).color(th.pal.text));
            if k.revoked {
                kit::status_line(ui, th, Tone::Neutral, Icon::Cancelled, "Revoked");
            } else {
                kit::status_line(ui, th, Tone::Success, Icon::Confirmed, "Active");
            }
        });
        let buys = if k.band.max_buy_price_bits == 0 {
            String::from("never buys")
        } else {
            format!("buys up to {}", price(k.band.max_buy_price_bits))
        };
        kit::note(
            ui,
            th,
            &format!(
                "{per} · sells from {} · {buys} · {} a day · since {}",
                price(k.band.min_sell_price_bits),
                k.band.max_units_per_day,
                format_utc_minute(k.bound_unix)
            ),
        );
        if !k.revoked && kit::secondary(ui, th, Icon::Close, "Revoke").clicked() {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're revoking a trading key",
                    "Revoke key",
                    UserCommand::TradeKeys(TradeKeyCommand::Revoke {
                        delegate: k.delegate.clone(),
                    }),
                )
                .hero(name.clone())
                .line("Token", per.clone())
                .line("Network fee", snap.display_amount(fee()))
                .address("Key", k.delegate.clone())
                .warn("That key can't place any more orders for you. Orders it already placed stay on the book until they fill or you cancel them.")
                .warn("This can't be undone. To trade with that app again, set up a new key."),
            );
        }
    });
    ui.add_space(space::XS);
}

#[cfg(test)]
impl TradeKeyState {
    /// Fills the band as a person would type it.
    pub(super) fn fill(&mut self, asset: Hash32, sell: &str, buy: &str, per_day: &str) {
        self.asset = Some(asset);
        self.sell_floor = sell.into();
        self.buy_ceiling = buy.into();
        self.units_day = per_day.into();
    }
}
