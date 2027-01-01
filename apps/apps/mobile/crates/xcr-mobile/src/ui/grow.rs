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

//! Grow (`docs/DESIGN.md` §7): earn swap fees by adding to a pool and park savings in the
//! 24-hour Safety Vault. (Network PoNC mining stays in Credits Desktop and `xcr-node`.)

use egui::Ui;
use xcr_primitives::Hash32;
use xcr_sdk::parse_decimal_xcr;
use xcr_ui::{Banner, Button, Card, Icon, ListRow, StatusChip, TextRole, Tone, Weight};

use super::home::hours_minutes;
use super::theme::Palette;
use super::widgets;
use super::{Go, Review};
use crate::core::{Command, Snapshot, format_units, format_xcr_bits};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Pools,
    Vault,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum PoolAction {
    #[default]
    Add,
    Withdraw,
}

#[derive(Default)]
pub struct State {
    mode: Mode,
    pool: Option<Hash32>,
    action: PoolAction,
    xcr: String,
    units: String,
    units_touched: bool,
    lp: String,
}

impl State {
    pub(super) fn open_vault(&mut self) {
        self.mode = Mode::Vault;
    }
}

pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    nav: &mut Option<Go>,
) -> Option<Review> {
    widgets::segmented(
        ui,
        pal,
        &mut st.mode,
        &[(Mode::Pools, "Pools"), (Mode::Vault, "Safety Vault")],
    );
    match st.mode {
        Mode::Pools => pools(ui, pal, snap, st),
        Mode::Vault => {
            vault(ui, pal, snap, nav);
            None
        }
    }
}

fn pools(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let _ = Banner::info("Earn a share of every swap")
        .icon(Icon::Invest)
        .message(
            "Add XCR and a token to a pool and earn part of the 0.30% fee on each swap through \
             it. Your share goes up and down with the token's price.",
        )
        .show(ui, &theme);
    let _ = Card::new().title("Pools").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        if snap.market.pools.is_empty() {
            if snap.last_sync.is_none() {
                let _ = xcr_ui::skeleton_row(ui, &theme);
                let _ = xcr_ui::skeleton_row(ui, &theme);
            } else {
                widgets::empty_state(
                    ui,
                    pal,
                    Icon::Grow,
                    "No pools yet",
                    "Pools appear here when someone creates one.",
                );
            }
        }
        for p in &snap.market.pools {
            let selected = st.pool == Some(p.asset_id);
            let price =
                (p.reserve_asset > 0).then(|| p.reserve_xcr.bits() / u128::from(p.reserve_asset));
            let sub = format!(
                "{} + {}",
                format_xcr_bits(p.reserve_xcr.bits(), false),
                format_units(p.reserve_asset, &p.ticker, false)
            );
            let value = price.map_or_else(String::new, |b| format_xcr_bits(b, false));
            let title = format!("XCR / {}", p.ticker);
            let mut row = ListRow::new(&title)
                .avatar(xcr_ui::Avatar::Token(p.ticker.clone()))
                .subtitle(&sub)
                .value(&value);
            row = if selected {
                row.chip(StatusChip::new(Tone::Info, Icon::Check, "Selected"))
            } else {
                row.detail("per token")
            };
            if row.show(ui, &theme).clicked() {
                st.pool = if selected { None } else { Some(p.asset_id) };
                st.units_touched = false;
            }
        }
    });

    let pool = st.pool.and_then(|id| snap.market.pool(&id)).cloned()?;
    let held = snap
        .market
        .asset(&pool.asset_id)
        .map_or(0, |a| a.owner_balance);
    let mut review = None;

    let title = format!("XCR / {}", pool.ticker);
    let _ = Card::new().title(&title).show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        widgets::segmented(
            ui,
            pal,
            &mut st.action,
            &[(PoolAction::Add, "Add"), (PoolAction::Withdraw, "Withdraw")],
        );
        match st.action {
            PoolAction::Add => {
                let before = st.xcr.clone();
                let available = format!("Available: {}", snap.show(snap.available()));
                let xcr = parse_decimal_xcr(st.xcr.trim()).filter(|a| !a.is_zero());
                let too_much = xcr.is_some_and(|a| a > snap.available());
                widgets::amount_full(
                    ui,
                    pal,
                    "XCR",
                    &mut st.xcr,
                    "XCR",
                    &available,
                    too_much.then_some("That's more XCR than you have"),
                    false,
                );
                let xcr = parse_decimal_xcr(st.xcr.trim()).filter(|a| !a.is_zero());
                // Keep the token side in proportion with the pool unless the user edits it.
                if st.xcr != before
                    && !st.units_touched
                    && let Some(u) =
                        xcr.and_then(|a| snap.market.pool_matching_units(&pool.asset_id, a.bits()))
                {
                    st.units = u.to_string();
                }
                let have = format!(
                    "You have {}. It follows the pool's ratio until you change it.",
                    format_units(held, &pool.ticker, snap.hide_figures)
                );
                let units = st.units.trim().parse::<u64>().ok().filter(|u| *u > 0);
                let over = units.is_some_and(|u| u > held);
                let over_text = format!("That's more {} than you have", pool.ticker);
                if widgets::amount_full(
                    ui,
                    pal,
                    &pool.ticker,
                    &mut st.units,
                    &pool.ticker,
                    &have,
                    over.then_some(over_text.as_str()),
                    false,
                )
                .0
                .changed()
                {
                    st.units_touched = true;
                }
                let (label, can) = if xcr.is_none() {
                    ("Enter an XCR amount".to_owned(), false)
                } else if units.is_none() {
                    (format!("Enter a {} amount", pool.ticker), false)
                } else if xcr.is_some_and(|a| a > snap.available()) {
                    ("Not enough XCR".to_owned(), false)
                } else if over {
                    (format!("Not enough {}", pool.ticker), false)
                } else if snap.busy.is_some() {
                    ("Please wait…".to_owned(), false)
                } else {
                    ("Review deposit".to_owned(), true)
                };
                if widgets::primary(ui, pal, &label, can).clicked()
                    && let (Some(x), Some(u)) = (xcr, units)
                {
                    st.xcr.clear();
                    st.units.clear();
                    st.units_touched = false;
                    let token = format_units(u, &pool.ticker, false);
                    review = Some(
                        Review::new(
                            "You're adding to a pool",
                            "Add to pool",
                            Command::AddLiquidity {
                                asset_id: pool.asset_id,
                                ticker: pool.ticker.clone(),
                                xcr: x,
                                units: u,
                            },
                        )
                        .summary(format!(
                            "You add {} and {token} to the XCR / {} pool.",
                            snap.show(x),
                            pool.ticker
                        ))
                        .detail(
                            "You can withdraw any time. You get back your share of the pool \
                             then, which can be less than you put in if the token's price moves.",
                        )
                        .line("XCR", snap.show(x))
                        .line(&pool.ticker, token),
                    );
                }
            }
            PoolAction::Withdraw => {
                let total = format!(
                    "The pool has {} shares in total.",
                    crate::core::group_thousands(u128::from(pool.total_lp_shares))
                );
                let lp = st.lp.trim().parse::<u64>().ok().filter(|v| *v > 0);
                let over = lp.is_some_and(|v| v > pool.total_lp_shares);
                widgets::amount_full(
                    ui,
                    pal,
                    "Pool shares",
                    &mut st.lp,
                    "shares",
                    &total,
                    over.then_some("More than the pool has"),
                    false,
                );
                let lp = st.lp.trim().parse::<u64>().ok().filter(|v| *v > 0);
                let share = |r: u128, v: u64| {
                    r.saturating_mul(u128::from(v)) / u128::from(pool.total_lp_shares.max(1))
                };
                let back = |v: u64| {
                    format!(
                        "{} + {}",
                        format_xcr_bits(share(pool.reserve_xcr.bits(), v), false),
                        format_units(
                            u64::try_from(share(u128::from(pool.reserve_asset), v))
                                .unwrap_or(u64::MAX),
                            &pool.ticker,
                            false
                        )
                    )
                };
                if let Some(v) = lp.filter(|v| *v <= pool.total_lp_shares) {
                    widgets::kv(
                        ui,
                        pal,
                        "You get about",
                        TextRole::Body.text(back(v)).color(pal.text),
                    );
                }
                let (label, can) = if lp.is_none() {
                    ("Enter how many shares", false)
                } else if lp.is_some_and(|v| v > pool.total_lp_shares) {
                    ("More than the pool has", false)
                } else if snap.busy.is_some() {
                    ("Please wait…", false)
                } else {
                    ("Review withdrawal", true)
                };
                if widgets::primary(ui, pal, label, can).clicked()
                    && let Some(v) = lp
                {
                    st.lp.clear();
                    review = Some(
                        Review::new(
                            "You're withdrawing from a pool",
                            "Withdraw",
                            Command::RemoveLiquidity {
                                asset_id: pool.asset_id,
                                ticker: pool.ticker.clone(),
                                lp_shares: v,
                            },
                        )
                        .summary(format!(
                            "You take {} shares out of the XCR / {} pool.",
                            crate::core::group_thousands(u128::from(v)),
                            pool.ticker
                        ))
                        .total("You get about", back(v)),
                    );
                }
            }
        }
    });
    review
}

/// Read-only Safety Vault summary and shortcut to `Security › Safety Vault`, where every
/// deposit, withdrawal, and cancel is signed after a review and hold-to-confirm.
fn vault(ui: &mut Ui, pal: &Palette, snap: &Snapshot, nav: &mut Option<Go>) {
    let theme = widgets::th(ui, pal);
    let tl_hours = (snap.vault.timelock_ms / 3_600_000).max(1);
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
        ui.horizontal(|ui| {
            ui.label(
                Icon::Vault
                    .text(20.0, xcr_ui::IconStyle::Regular)
                    .color(pal.primary),
            );
            widgets::label(ui, pal, "In the Safety Vault");
        });
        ui.label(
            TextRole::Display
                .text(snap.show(snap.total_in_vault()))
                .font(egui::FontId::new(32.0, Weight::Semibold.family()))
                .color(pal.text),
        );
        widgets::kv(
            ui,
            pal,
            "Available to withdraw",
            TextRole::Body
                .text(snap.show(snap.vault.balance))
                .color(pal.text),
        );
        widgets::kv(
            ui,
            pal,
            "Cooling window",
            TextRole::Body
                .text(format!("{tl_hours} hours"))
                .color(pal.text),
        );
        widgets::note(
            ui,
            pal,
            "Every node on the network enforces this cooling timelock. Withdrawals wait out the \
             window and can be cancelled with zero network fee. Deposits, withdrawals, and \
             cancellations open a review before signing.",
        );
        ui.add_space(xcr_ui::space::XS);
        if Button::primary("Open Safety Vault")
            .icon(Icon::Vault)
            .full_width()
            .show(ui, &theme)
            .clicked()
        {
            *nav = Some(Go::Safeguards(super::safety::Section::Vault));
        }
    });

    if !snap.vault.pending.is_empty() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let _ = Card::new()
            .title("Waiting to unlock")
            .show(ui, &theme, |ui| {
                for w in &snap.vault.pending {
                    let left = w.unlock_at_ms.saturating_sub(now) / 1000;
                    let done = 1.0
                        - (w.unlock_at_ms.saturating_sub(now) as f32
                            / snap.vault.timelock_ms.max(1) as f32)
                            .clamp(0.0, 1.0);
                    let amount = snap.show(w.amount);
                    let chip = if left == 0 {
                        StatusChip::new(Tone::Success, Icon::Confirmed, "Unlocked")
                    } else {
                        StatusChip::new(
                            Tone::Warning,
                            Icon::Pending,
                            format!("Unlocks in {}", hours_minutes(left)),
                        )
                    };
                    let _ = ListRow::new(&amount)
                        .avatar(xcr_ui::Avatar::Icon(Icon::Vault, Tone::Info))
                        .chip(chip)
                        .static_row()
                        .show(ui, &theme);
                    let bar_label = if left == 0 {
                        String::from("Unlocked")
                    } else {
                        format!("Unlocks in {}", hours_minutes(left))
                    };
                    let _ = xcr_ui::ProgressBar::new(done, &bar_label)
                        .height(6.0)
                        .show(ui, &theme);
                    ui.add_space(xcr_ui::space::XS);
                }
                let b = Banner::warning("Didn't start one of these?")
                    .message("Open Safety Vault to cancel it, then lock your wallet and change your passcode.")
                    .action("Manage in Safety Vault")
                    .show(ui, &theme);
                if b.action_clicked {
                    *nav = Some(Go::Safeguards(super::safety::Section::Vault));
                }
            });
    }
}
