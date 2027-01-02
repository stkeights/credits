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

//! Home (`docs/DESIGN.md` §7): the balance card and quick actions, the things that need you,
//! holdings, and recent activity grouped by day.

use egui::{Ui, Vec2};
use xcr_ui::{
    ActivityRow, BalanceCard, Card, Icon, QuickAction, StatusChip, day_header, skeleton_block,
};

use super::activity_words::describe;
use super::theme::Palette;
use super::widgets::{self, Leading};
use super::{Go, Review, Route, wallet_move};
use crate::core::{
    Command, Controller, Snapshot, format_units, format_xcr_bits, now_secs, xcr_parts,
};

/// Rows of activity on Home; "See all" opens the rest.
const HOME_ACTIVITY: usize = 5;

#[allow(clippy::too_many_arguments)]
pub fn show(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    wm: &mut wallet_move::State,
    can_scan: bool,
    nav: &mut Option<Go>,
) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    balance(ui, pal, snap, ctrl, can_scan, nav);
    // Someone this wallet guards sent an SOS: before anything else (`needs_you.rs`).
    super::needs_you::urgent(ui, pal, snap, ctrl, nav);
    // A veto being decided now, opening the confirmation sheet before signing (`safety`).
    let review = super::safety::live_veto_banner(ui, pal, snap);
    // Everything else that needs the person, in one order of urgency, a few at most.
    super::needs_you::show(ui, pal, snap, ctrl, nav);
    wallet_move::show(ui, pal, snap, ctrl, wm);

    // Holdings.
    let _ = Card::new().title("Holdings").show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let hide = snap.hide_figures;
        widgets::list_row(
            ui,
            pal,
            Leading::Brand,
            "Credits",
            "XCR",
            &snap.show(snap.balance),
            None,
        );
        let private_sub = if snap.private_pool.synced {
            format!("{} private note(s)", snap.private_pool.note_count)
        } else {
            String::from("Private notes & viewing keys")
        };
        if widgets::list_row(
            ui,
            pal,
            Leading::Icon(Icon::Security, xcr_ui::Tone::Info),
            "Private balance",
            &private_sub,
            &snap.show(snap.private_pool.balance),
            None,
        )
        .clicked()
        {
            *nav = Some(Go::Push(Route::PrivatePool));
        }
        for a in snap.market.assets.iter().filter(|a| a.owner_balance > 0) {
            let detail = match snap.market.mid_price_bits(&a.asset_id) {
                Some(p) => format!(
                    "≈ {}",
                    format_xcr_bits(p.saturating_mul(u128::from(a.owner_balance)), hide)
                ),
                None => String::from("Not traded yet"),
            };
            let units = format_units(a.owner_balance, &a.ticker, hide);
            if widgets::list_row(
                ui,
                pal,
                Leading::Token(&a.ticker),
                &a.ticker,
                "Token on Credits",
                &units,
                Some(&detail),
            )
            .clicked()
            {
                *nav = Some(Go::Swap);
            }
        }
    });

    // Assets on other chains, one tap away. Nothing is asked of any server until it is on.
    if !snap.seed_outdated {
        let view = ctrl.external().view();
        let (sub, value) = super::external::home_summary(snap, &view);
        let _ = Card::new().show(ui, &theme, |ui| {
            if widgets::list_row(
                ui,
                pal,
                Leading::Icon(Icon::Coins, xcr_ui::Tone::Info),
                "Other assets",
                &sub,
                &value,
                None,
            )
            .clicked()
            {
                *nav = Some(Go::Push(Route::OtherAssets));
            }
        });
    }

    activity(ui, pal, snap, HOME_ACTIVITY, nav);
    review
}

/// The balance card: total, available vs. in vault, the eye, and Send / Receive / Swap / Scan.
fn balance(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    can_scan: bool,
    nav: &mut Option<Go>,
) {
    let theme = widgets::th(ui, pal);
    if snap.last_sync.is_none() && snap.balance.is_zero() {
        // Still loading: a skeleton in the card's shape.
        let w = ui.available_width();
        let _ = skeleton_block(
            ui,
            &theme,
            Vec2::new(w, 220.0),
            xcr_ui::radius::BALANCE_CARD,
        );
        return;
    }
    let (whole, frac) = xcr_parts(snap.portfolio_value_bits());
    let amount = format!("{whole}{frac}");
    let available = snap.show(snap.available());
    let vault = snap.show(snap.total_in_vault());
    // Money a sender can still cancel is never in the balance; it's shown apart.
    let incoming = snap.cancellable.incoming_total();
    let on_the_way = snap.show(incoming);
    let mut breakdown: Vec<(&str, &str)> = vec![("Available", available.as_str())];
    if !snap.total_in_vault().is_zero() {
        breakdown.push(("In vault", vault.as_str()));
    }
    if !incoming.is_zero() {
        breakdown.push(("On the way", on_the_way.as_str()));
    }
    let actions: &[QuickAction] = if can_scan {
        &QuickAction::HOME
    } else {
        &QuickAction::HOME[..3]
    };
    let mut hidden = snap.hide_figures;
    let r = BalanceCard::new(&amount, "XCR")
        .label("Total balance")
        .breakdown(&breakdown)
        .actions(actions)
        .show(ui, &theme, &mut hidden);
    if r.hide_toggled {
        ctrl.send(Command::SetHideFigures(hidden));
    }
    if let Some(i) = r.action {
        *nav = Some(match actions[i].label {
            "Send" => Go::Send,
            "Receive" => Go::Receive,
            "Swap" => Go::Swap,
            _ => Go::Scan,
        });
    }
}

/// "3 h 20 min", "45 min".
pub fn hours_minutes(secs: u64) -> String {
    let (h, m) = (secs / 3600, (secs % 3600) / 60);
    match h {
        0 => format!("{} min", m.max(1)),
        _ if m == 0 => format!("{h} h"),
        _ => format!("{h} h {m} min"),
    }
}

/// Recent activity grouped by day, `limit` rows at most (all on the Activity screen).
pub fn activity(ui: &mut Ui, pal: &Palette, snap: &Snapshot, limit: usize, nav: &mut Option<Go>) {
    let theme = widgets::th(ui, pal);
    let more = limit < snap.activity.len();
    let card = if limit == usize::MAX {
        Card::new()
    } else if more {
        Card::new().title("Recent activity").action("See all")
    } else {
        Card::new().title("Recent activity")
    };
    let r = card.show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        if snap.activity.is_empty() {
            let receive = xcr_ui::EmptyState::new(
                Icon::Activity,
                "No activity yet",
                "Payments you send and receive show up here.",
            )
            .action("Receive XCR")
            .show(ui, &theme);
            if receive {
                *nav = Some(Go::Receive);
            }
            return;
        }
        let now = now_secs();
        let utc_offset = super::theme::utc_offset_secs(ui.ctx());
        let today = local_day(now, utc_offset);
        let mut day = None;
        for a in snap.activity.iter().take(limit) {
            let d = local_day(a.at_unix, utc_offset);
            if day != Some(d) {
                day = Some(d);
                let _ = day_header(ui, &theme, &day_label(d, today));
            }
            let (kind, words, amount) = describe(a, snap.hide_figures);
            let time = time_label(a.at_unix, now, utc_offset);
            let mut row = ActivityRow::new(kind, &words, &time, &amount);
            if !a.ok {
                row = row.status(StatusChip::failed());
            }
            let _ = row.show(ui, &theme);
        }
    });
    if r.action_clicked {
        *nav = Some(Go::Push(Route::Activity));
    }
    if limit == usize::MAX {
        let tz_note = if super::theme::utc_offset_secs(ui.ctx()).is_some() {
            "Days and times are in your phone's local time. The list keeps your last 40 events on this phone."
        } else {
            "Days and times are in UTC. The list keeps your last 40 events on this phone."
        };
        widgets::note(ui, pal, tz_note);
    }
}

/// Day number (days since 1970-01-01) in the local timezone when `utc_offset_secs` is known, or UTC.
fn local_day(unix_secs: u64, utc_offset_secs: Option<i32>) -> i64 {
    let shifted = (unix_secs as i64).saturating_add(i64::from(utc_offset_secs.unwrap_or(0)));
    shifted.div_euclid(86_400)
}

/// "Today", "Yesterday", or "Mon 30 Nov" for a day number (days since 1970-01-01).
fn day_label(day: i64, today: i64) -> String {
    match today.saturating_sub(day) {
        0 => String::from("Today"),
        1 => String::from("Yesterday"),
        _ => {
            const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
            const MONTHS: [&str; 12] = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ];
            let (_, m, d) = civil_from_days(day);
            format!(
                "{} {d} {}",
                WEEKDAYS[day.rem_euclid(7) as usize],
                MONTHS[(m - 1) as usize]
            )
        }
    }
}

/// "12 min ago" today, otherwise local `HH:MM` (or `HH:MM UTC` when no local offset is available).
fn time_label(at: u64, now: u64, utc_offset_secs: Option<i32>) -> String {
    let ago = now.saturating_sub(at);
    if ago < 60 {
        String::from("Just now")
    } else if ago < 3600 {
        format!("{} min ago", ago / 60)
    } else if local_day(at, utc_offset_secs) == local_day(now, utc_offset_secs) {
        format!("{} h ago", ago / 3600)
    } else {
        let shifted = (at as i64).saturating_add(i64::from(utc_offset_secs.unwrap_or(0)));
        let sec_of_day = shifted.rem_euclid(86_400) as u64;
        let (hh, mm) = (sec_of_day / 3600, (sec_of_day % 3600) / 60);
        if utc_offset_secs.is_some() {
            format!("{hh:02}:{mm:02}")
        } else {
            format!("{hh:02}:{mm:02} UTC")
        }
    }
}

/// Year, month (1–12) and day from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_read_naturally() {
        // 2026-11-30 is a Monday: day 20_787.
        assert_eq!(civil_from_days(20_787), (2026, 11, 30));
        assert_eq!(day_label(20_787, 20_787), "Today");
        assert_eq!(day_label(20_786, 20_787), "Yesterday");
        assert_eq!(day_label(20_787, 20_790), "Mon 30 Nov");
        assert_eq!(hours_minutes(3 * 3600 + 20 * 60), "3 h 20 min");
        assert_eq!(hours_minutes(45 * 60), "45 min");
        assert_eq!(time_label(1000, 1000 + 12 * 60, None), "12 min ago");
        // Local offset (+2 hours) formats local clock time without "UTC".
        assert_eq!(time_label(3600, 100_000, Some(7200)), "03:00");
        assert_eq!(time_label(3600, 100_000, None), "01:00 UTC");
    }
}
