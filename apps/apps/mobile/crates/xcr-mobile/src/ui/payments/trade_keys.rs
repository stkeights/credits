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

//! Trading keys, the second kind of limited key: a key another app holds that may place orders
//! for one token, only between a lowest sell price and a highest buy price the owner sets, with
//! daily caps. It can never send the owner's money anywhere.
//!
//! What the screen says about the risk follows `xcr_contracts::restricted_keys`: the band is the
//! owner's own statement, no price feed is consulted, and a band the market has left behind is
//! as dangerous as no band, up to the daily caps.

use egui::{RichText, Ui};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{TradeKeyBand, TradeKeyBandError, format_utc_minute, parse_decimal_xcr};
use xcr_wallet::fiat_escrow::decode_pubkey_hex66;

use super::{PasteField, State};
use crate::core::controller::trade_keys::{BoundTradeKey, TradeKeyCommand};
use crate::core::{Command, Snapshot, fee, format_xcr_bits, plain_xcr};
use crate::ui::Review;
use crate::ui::theme::{BODY, Palette, SPACE_S, SUBHEAD};
use crate::ui::widgets;

/// Which kind of limited key is being set up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum KeyKind {
    #[default]
    Spending,
    Trading,
}

/// Network fees a new trading key may spend, as multiples of the smallest fee. Enough for an
/// order at a busy moment, and for a few dozen orders a day; the owner can change both under
/// "More limits".
const FEE_PER_ORDER_DEFAULT: u128 = 4;
const FEE_PER_DAY_DEFAULT: u128 = 100;

pub(super) struct TradeKeyState {
    pub(super) kind: KeyKind,
    name: String,
    pub(super) delegate: String,
    asset: Option<Hash32>,
    sell_floor: String,
    buy_ceiling: String,
    units_day: String,
    units_order: String,
    /// The optional limits are shown (progressive disclosure: most people keep the defaults).
    more: bool,
    fee_order: String,
    fee_day: String,
}

impl Default for TradeKeyState {
    fn default() -> Self {
        Self {
            kind: KeyKind::Spending,
            name: String::new(),
            delegate: String::new(),
            asset: None,
            sell_floor: String::new(),
            // Buying is off unless the owner allows it: the safer default (no pre-ticked risk).
            buy_ceiling: String::from("0"),
            units_day: String::new(),
            units_order: String::new(),
            more: false,
            fee_order: plain_xcr(MIN_BASE_FEE_BITS * FEE_PER_ORDER_DEFAULT),
            fee_day: plain_xcr(MIN_BASE_FEE_BITS * FEE_PER_DAY_DEFAULT),
        }
    }
}

/// The band the form describes, or what is missing, as the button's label.
fn band_from(st: &TradeKeyState) -> Result<TradeKeyBand, String> {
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
    band.validate().map_err(|e| {
        String::from(match e {
            TradeKeyBandError::NoSellFloor => "Enter the lowest sell price",
            TradeKeyBandError::BuyAboveSell => "Buy price can't be above sell price",
            TradeKeyBandError::ZeroUnitsPerOrder => "One order needs at least 1 unit",
            TradeKeyBandError::ZeroUnitsPerDay => "Enter the most a day",
            TradeKeyBandError::OrderAboveDay => "One order can't be above the day's most",
            TradeKeyBandError::ZeroFeePerOrder => "The fee per order must be above 0",
            TradeKeyBandError::FeeDayBelowOrder => "Fees a day can't be below one order's",
        })
    })?;
    Ok(band)
}

fn ticker(snap: &Snapshot, id: &Hash32) -> String {
    snap.market
        .assets
        .iter()
        .find(|a| a.asset_id == *id)
        .map_or_else(|| id.to_hex()[..8].to_owned(), |a| a.ticker.clone())
}

pub(super) fn trade_keys(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
) -> Option<Review> {
    let mut review = None;
    widgets::note(
        ui,
        pal,
        "Let a trading app place orders for one token for you, only between prices you set. It \
         can never send your money anywhere: whatever it buys or sells stays in your wallet.",
    );
    widgets::field(ui, pal, "Name", &mut st.trade.name, "Trading bot");
    let (_, paste) = widgets::field_with_action(
        ui,
        pal,
        "The trading app's key code",
        &mut st.trade.delegate,
        "66 characters from the app",
        Some("Paste"),
    );
    if paste {
        st.paste = Some(PasteField::TradeKey);
    }
    let t = &mut st.trade;
    let delegate = t.delegate.trim().to_owned();
    let key_ok = decode_pubkey_hex66(&delegate).is_some();
    if !delegate.is_empty() && !key_ok {
        widgets::error(
            ui,
            pal,
            "That isn't a key code. Copy it from the app again.",
        );
    }

    if snap.market.assets.is_empty() {
        widgets::note(ui, pal, "There are no tokens on the market to trade yet.");
    } else {
        let names: Vec<String> = snap
            .market
            .assets
            .iter()
            .map(|a| a.ticker.clone())
            .collect();
        let current = t
            .asset
            .map_or_else(|| String::from("Pick the token"), |id| ticker(snap, &id));
        ui.horizontal(|ui| {
            widgets::label(ui, pal, "Token");
            if let Some(i) = widgets::chip_picker(ui, pal, "trade_key_token", &current, &names) {
                t.asset = Some(snap.market.assets[i].asset_id);
            }
        });
    }
    let unit = t.asset.map(|id| ticker(snap, &id));
    let per = unit.as_deref().unwrap_or("unit");
    // The market price beside the band, so the owner sets it against what they can see
    // (recognition over recall).
    let mid = t.asset.and_then(|id| snap.market.mid_price_bits(&id));
    if let Some(mid) = mid {
        widgets::kv(ui, pal, "Market price now", format_xcr_bits(mid, false));
    }
    widgets::amount(
        ui,
        pal,
        &format!("Sell no lower than, per {per}"),
        &mut t.sell_floor,
        "XCR",
        None,
    );
    widgets::amount(
        ui,
        pal,
        &format!("Buy no higher than, per {per}"),
        &mut t.buy_ceiling,
        "XCR",
        None,
    );
    widgets::note(
        ui,
        pal,
        "0 means it can't buy. It can't be above the sell price.",
    );
    widgets::amount(
        ui,
        pal,
        "Most units a day, bought and sold",
        &mut t.units_day,
        per,
        None,
    );
    widgets::switch_row(
        ui,
        pal,
        "More limits",
        "Units in one order and the fees it may spend",
        &mut t.more,
    );
    if t.more {
        widgets::amount(
            ui,
            pal,
            "Most units in one order (optional)",
            &mut t.units_order,
            per,
            None,
        );
        widgets::amount(
            ui,
            pal,
            "Highest fee for one order",
            &mut t.fee_order,
            "XCR",
            None,
        );
        widgets::amount(ui, pal, "Most fees a day", &mut t.fee_day, "XCR", None);
    }

    let band = band_from(t);
    let (label, can) = match &band {
        _ if delegate.is_empty() => (String::from("Enter the app's key code"), false),
        _ if !key_ok => (String::from("Check the key code"), false),
        Err(why) => (why.clone(), false),
        Ok(_) if fee() > snap.available() => (String::from("Not enough XCR for the fee"), false),
        Ok(_) if snap.busy.is_some() => (String::from("Please wait…"), false),
        Ok(_) => (String::from("Review key"), true),
    };
    ui.add_space(SPACE_S);
    if widgets::primary(ui, pal, &label, can).clicked()
        && let Ok(band) = band
    {
        let name = Some(t.name.trim().to_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| String::from("Trading key"));
        review = Some(bind_review(snap, name, delegate, band, per, mid));
    }

    if !snap.trade_keys.keys.is_empty() {
        ui.add_space(SPACE_S);
        widgets::group_header(ui, pal, "Trading keys you've set up");
    }
    for k in &snap.trade_keys.keys {
        if let Some(r) = key_row(ui, pal, snap, k) {
            review = Some(r);
        }
    }
    review
}

fn bind_review(
    snap: &Snapshot,
    name: String,
    delegate: String,
    band: TradeKeyBand,
    per: &str,
    mid: Option<u128>,
) -> Review {
    let price = |bits: u128| format_xcr_bits(bits, false);
    let buys = if band.max_buy_price_bits == 0 {
        String::from("Never")
    } else {
        format!("Up to {} per {per}", price(band.max_buy_price_bits))
    };
    let mut r = Review::new(
        "You're setting up a trading key",
        "Set up key",
        Command::TradeKeys(TradeKeyCommand::Bind {
            name: name.clone(),
            delegate: delegate.clone(),
            band,
        }),
    )
    .hero(format!("Trades {per} only"))
    .line("Name", name)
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
        .line("Network fee now", snap.show(fee()))
        .address("Key", delegate)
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
    r.warn("It can't withdraw or send anything. Revoke it here any time.")
}

fn key_row(ui: &mut Ui, pal: &Palette, snap: &Snapshot, k: &BoundTradeKey) -> Option<Review> {
    let mut review = None;
    let per = ticker(snap, &k.band.asset_id);
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(&k.name).size(BODY).strong().color(pal.text));
            let (word, col) = if k.revoked {
                ("Revoked", pal.text_muted)
            } else {
                ("Active", pal.success)
            };
            ui.label(RichText::new(word).size(SUBHEAD).strong().color(col));
        });
        let buys = if k.band.max_buy_price_bits == 0 {
            String::from("never buys")
        } else {
            format!("buys up to {}", format_xcr_bits(k.band.max_buy_price_bits, false))
        };
        widgets::note(
            ui,
            pal,
            &format!(
                "{per} · sells from {} · {buys} · {} a day · since {}",
                format_xcr_bits(k.band.min_sell_price_bits, false),
                k.band.max_units_per_day,
                format_utc_minute(k.bound_unix)
            ),
        );
        if !k.revoked && widgets::pill(ui, pal, "Revoke").clicked() {
            review = Some(
                Review::new(
                    "You're revoking a trading key",
                    "Revoke key",
                    Command::TradeKeys(TradeKeyCommand::Revoke {
                        delegate: k.delegate.clone(),
                    }),
                )
                .hero(k.name.clone())
                .line("Token", per.clone())
                .line("Network fee", snap.show(fee()))
                .address("Key", k.delegate.clone())
                .warn("That key can't place any more orders for you. Orders it already placed stay on the book until they fill or you cancel them.")
                .warn("This can't be undone. To trade with that app again, set up a new key."),
            );
        }
    });
    review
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
