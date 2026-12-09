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

//! "Things that need you" on Home (`docs/DESIGN.md` §7): everything that asks the person to
//! decide or act, in one list in one order of urgency. In that order:
//!
//! 1. a guardian's SOS (a banner at the very top of Home);
//! 2. being offline, which everything after it depends on;
//! 3. a window that closes: a co-pilot's request to cancel, a payment by someone this wallet
//!    looks after, a Safety Vault withdrawal not yet unlocked;
//! 4. someone waiting on the person: a cash trade at their step;
//! 5. a date: a vote to stop a pledge paid in stages, a metered cheque about to end;
//! 6. the backup of the recovery phrase, not done yet;
//! 7. whenever suits: a group cost to confirm or a share to settle, a cash link that expired
//!    unclaimed, a held payment to take back;
//! 8. news with nothing to decide: money on its way, a vault withdrawal that unlocked, practice
//!    coins for a new practice wallet.
//!
//! Why it looks the way it does:
//!
//! - One list, most urgent first, a few at most (Hick's law; information overload is the first
//!   complaint about banking apps, Markswebb). Before, Home stacked a banner per feature above
//!   the list in no order, so a reminder could push a closing window off the screen. Now a
//!   guardian's SOS is the only banner; three more show in a card; "See all" lists everything,
//!   so nothing is hidden or lost.
//! - Each prompt is specific (who, how much, until when) and says what doing nothing means, so
//!   it can be read once and trusted (DESIGN.md §1.8: warnings specific and rare). Deadlines are
//!   facts in words, never a ticking counter (no countdown pressure).
//! - Prompts only ask for a decision the person already has to make. None of them invites a
//!   new payment: settling a group share or taking back a link is the person's own money and
//!   says it can wait.
//! - Urgency is in words and an icon as well as colour ("Urgent"), never colour alone.
//!
//! In the wallet the duress PIN opens, every source is that wallet's own (its folder is a fresh
//! throwaway one, and its backup counts as done), so it shows nothing there that an ordinary
//! wallet would not.

use egui::Ui;
use xcr_primitives::{Address, Amount};
use xcr_sdk::format_utc_minute;
use xcr_ui::{Avatar, Banner, Card, Icon, ListRow, StatusChip, Tone};
use xcr_wallet::cancellable::time_left_label;
use xcr_wallet::fiat_escrow::FiatStep;
use xcr_wallet::milestone_pledges::MilestoneOutcome;
use xcr_wallet::recipient_shield::WatchedStatus;

use super::home::hours_minutes;
use super::theme::Palette;
use super::widgets;
use super::{FamilySection, Go, Route, SafeguardsSection, TogetherSection, TradeScreen, payments};
use crate::core::controller::cash_links::CashLinkCommand;
use crate::core::controller::group_tabs::GroupTabCommand;
use crate::core::controller::metered::{ChequeState, MeteredCommand};
use crate::core::controller::milestones::MilestoneCommand;
use crate::core::controller::safety::sos::alert_text;
use crate::core::{Command, Controller, Network, Snapshot, now_secs, untrusted};

/// Prompts shown on Home; "See all" opens the rest.
const ON_HOME: usize = 3;

/// A metered cheque counts as about to end within this many seconds.
const CHEQUE_ENDING: u64 = 3_600;

/// How soon something needs the person, most urgent first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Urgency {
    /// Someone may be in danger now.
    Now,
    /// Offline: balances are from the last update and nothing after this reaches the network,
    /// so it is said before any of it.
    Offline,
    /// A decision with a window that closes, after which it can't be undone.
    Window,
    /// Someone is waiting on the person to take their step.
    Waiting,
    /// A decision with a date.
    Dated,
    /// Not done yet, and costly if never done: the backup.
    Setup,
    /// Whenever suits the person.
    Whenever,
    /// Nothing to decide: worth knowing.
    News,
}

/// What tapping a prompt does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Opens where it is done.
    Open(Go),
    /// Asks for practice coins, there and then.
    GetPracticeCoins,
}

/// One thing that needs the person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prompt {
    pub urgency: Urgency,
    /// When it stops mattering, for ordering within the same urgency: the soonest first, and
    /// those without one (0) after those with one.
    pub by_unix: u64,
    pub title: String,
    pub detail: String,
    icon: Icon,
    tone: Tone,
    pub act: Act,
}

impl Prompt {
    /// Where it goes in the list: by urgency, then the soonest first, then the undated.
    fn rank(&self) -> (Urgency, u64) {
        let by = if self.by_unix == 0 {
            u64::MAX
        } else {
            self.by_unix
        };
        (self.urgency, by)
    }
}

/// Someone else's or a typed name, as one short plain line.
fn name(text: &str, fallback: &str) -> String {
    untrusted::shown_or(text, 32, fallback)
}

/// The first sentence of `text`.
fn first_sentence(text: &str) -> &str {
    match text.find(". ") {
        Some(i) => &text[..=i],
        None => text,
    }
}

/// Everything that needs the person now, most urgent first.
pub fn prompts(snap: &Snapshot, now: u64) -> Vec<Prompt> {
    let mut out = Vec::new();
    let me = (snap.address, snap.network);
    let here = Some(me);

    // A guardian's SOS: before anything else.
    for a in snap.sos.urgent() {
        let (head, what, _) = alert_text(a, |x| snap.show(x));
        out.push(Prompt {
            urgency: Urgency::Now,
            by_unix: a.sent_unix,
            title: head,
            detail: first_sentence(&what).to_owned(),
            icon: Icon::Alert,
            tone: Tone::Danger,
            act: Act::Open(Go::Family(FamilySection::LookAfter)),
        });
    }

    // Offline: say so before anything that needs the network, and point at what still works.
    if !snap.online {
        out.push(Prompt {
            urgency: Urgency::Offline,
            by_unix: 0,
            title: String::from("You're offline"),
            detail: String::from(
                "Balances are from the last update. You can still pay nearby from your offline allowance.",
            ),
            icon: Icon::Offline,
            tone: Tone::Warning,
            act: Act::Open(Go::Push(Route::Offline)),
        });
    }

    // My co-pilot asks me to cancel a payment the shield held.
    let co_pilot = snap.shield.co_pilot.as_ref().map_or_else(
        || String::from("Your co-pilot"),
        |(n, _)| name(n, "Your co-pilot"),
    );
    for s in snap.shield.open_requests(now) {
        out.push(Prompt {
            urgency: Urgency::Window,
            by_unix: s.cancel_until_unix,
            title: format!("{co_pilot} asks you to cancel a payment"),
            detail: format!(
                "{} to {}. You can cancel it for {}; after that it's final.",
                snap.show(s.amount),
                name(&s.to, "a new recipient"),
                time_left_label(s.cancel_until_unix.saturating_sub(now))
            ),
            icon: Icon::Security,
            tone: Tone::Warning,
            act: Act::Open(Go::Safeguards(SafeguardsSection::Shield)),
        });
    }

    // Someone I look after is paying someone new, and I haven't asked yet.
    for w in snap.shield.watched_open().filter(|w| !w.asked) {
        let WatchedStatus::CanBeUndone { secs_left } = w.status else {
            continue;
        };
        let who = name(w.from.as_deref().unwrap_or(""), "Someone you look after");
        out.push(Prompt {
            urgency: Urgency::Window,
            by_unix: now.saturating_add(secs_left),
            title: format!("{who} is paying {} to someone new", snap.show(w.amount)),
            detail: format!(
                "If it looks like a scam, ask them to cancel. They can for {}.",
                time_left_label(secs_left)
            ),
            icon: Icon::Held,
            tone: Tone::Warning,
            act: Act::Open(Go::Family(FamilySection::LookAfter)),
        });
    }

    // A Safety Vault withdrawal: while it is locked it can still be cancelled, which matters
    // if the person didn't start it; once unlocked it is news.
    let now_ms = now.saturating_mul(1000);
    let mut pending: Vec<_> = snap.vault.pending.iter().collect();
    pending.sort_by_key(|w| w.unlock_at_ms);
    for w in pending {
        let unlock_unix = w.unlock_at_ms / 1000;
        out.push(if w.unlock_at_ms > now_ms {
            Prompt {
                urgency: Urgency::Window,
                by_unix: unlock_unix,
                title: format!(
                    "Vault withdrawal of {} unlocks in {}",
                    snap.show(w.amount),
                    hours_minutes((w.unlock_at_ms - now_ms) / 1000)
                ),
                detail: String::from("Didn't start it? Cancel it in the Safety Vault before then."),
                icon: Icon::Vault,
                tone: Tone::Info,
                act: Act::Open(Go::Vault),
            }
        } else {
            Prompt {
                urgency: Urgency::News,
                by_unix: unlock_unix,
                title: format!("{} is out of the vault", snap.show(w.amount)),
                detail: String::from("Its wait in the Safety Vault is over."),
                icon: Icon::Vault,
                tone: Tone::Success,
                act: Act::Open(Go::Vault),
            }
        });
    }

    // Cash trades where the other side waits for my step.
    let me_addr = snap.address;
    let cash_waiting = snap
        .fiat
        .escrows
        .iter()
        .filter(|e| {
            matches!(
                e.step_for(&me_addr),
                FiatStep::BuyerPays | FiatStep::SellerReleases
            )
        })
        .count();
    if cash_waiting > 0 {
        out.push(Prompt {
            urgency: Urgency::Waiting,
            by_unix: 0,
            title: match cash_waiting {
                1 => String::from("A cash trade is waiting for you"),
                n => format!("{n} cash trades are waiting for you"),
            },
            detail: String::from(
                "Pay the seller, or release the XCR once their money has arrived.",
            ),
            icon: Icon::Bank,
            tone: Tone::Info,
            act: Act::Open(Go::Trade(TradeScreen::CashTrades)),
        });
    }

    // Backers of a pledge I back are voting to stop its later stages.
    // Each source counts only if it was read for this wallet and network.
    for p in &snap.milestones.of(me).pledges {
        let next = p
            .tranches
            .iter()
            .filter(|t| !t.released)
            .map(|t| t.unlock_unix)
            .min();
        let voting = p.outcome == MilestoneOutcome::Funded
            && !p.my_pledge.is_zero()
            && p.vetoes > 0
            && !p.my_veto;
        let (true, Some(next)) = (voting, next) else {
            continue;
        };
        let backers = match p.vetoes {
            1 => String::from("1 backer"),
            n => format!("{n} backers"),
        };
        out.push(Prompt {
            urgency: Urgency::Dated,
            by_unix: next,
            title: format!("Backers want to stop \u{201c}{}\u{201d}", name(&p.title, "a pledge")),
            detail: format!(
                "{backers} with {} of {} so far. Join them, or do nothing and the stages carry on. Next stage due {}.",
                snap.show(p.veto_weight),
                snap.show(p.pledged),
                format_utc_minute(next)
            ),
            icon: Icon::Pledge,
            tone: Tone::Info,
            act: Act::Open(Go::Together(TogetherSection::Pledges)),
        });
    }

    // A metered cheque I wrote ends soon.
    if snap.metered.owner == here {
        for c in &snap.metered.written {
            let open = c.state == ChequeState::Open && now < c.expiry_unix;
            if !open || c.expiry_unix - now > CHEQUE_ENDING {
                continue;
            }
            out.push(Prompt {
                urgency: Urgency::Dated,
                by_unix: c.expiry_unix,
                title: format!(
                    "Your metered cheque ends in {}",
                    time_left_label(c.expiry_unix - now)
                ),
                detail: format!(
                    "If the service is done, sign the final reading so {} can cash it. If not, nothing is paid.",
                    short(&c.payee)
                ),
                icon: Icon::Timer,
                tone: Tone::Info,
                act: Act::Open(Go::Metered(payments::MeterMode::Pay)),
            });
        }
    }

    // The recovery phrase, not backed up yet.
    if !snap.backup_confirmed {
        out.push(Prompt {
            urgency: Urgency::Setup,
            by_unix: 0,
            title: String::from("Back up your recovery phrase"),
            detail: String::from(
                "Without it, nobody can restore this wallet if you lose your phone.",
            ),
            icon: Icon::Phrase,
            tone: Tone::Warning,
            act: Act::Open(Go::Push(Route::Backup)),
        });
    }

    // Groups: a cost or payment to confirm, and a share I owe.
    for t in &snap.group_tabs.of(me).tabs {
        let group = name(&t.name, "A group");
        let confirm = t.pending.iter().filter(|p| p.waits_for_me).count();
        if confirm > 0 {
            out.push(Prompt {
                urgency: Urgency::Whenever,
                by_unix: 0,
                title: match confirm {
                    1 => format!("{group}: 1 entry to confirm"),
                    n => format!("{group}: {n} entries to confirm"),
                },
                detail: String::from("Check it and agree, so the group's totals count it."),
                icon: Icon::Together,
                tone: Tone::Info,
                act: Act::Open(Go::Together(TogetherSection::Split)),
            });
        }
        if t.my_net_bits < 0 {
            let owed = Amount::from_bits(u64::try_from(-t.my_net_bits).unwrap_or(u64::MAX));
            out.push(Prompt {
                urgency: Urgency::Whenever,
                by_unix: 0,
                title: format!("You owe {} in {group}", snap.show(owed)),
                detail: String::from("Settle up whenever suits you, in one step."),
                icon: Icon::Together,
                tone: Tone::Info,
                act: Act::Open(Go::Together(TogetherSection::Split)),
            });
        }
    }

    // Cash links that expired unclaimed. The network returns them by itself shortly, so this
    // is the calmest prompt of all.
    if snap.cash_links.owner == here {
        let expired: Vec<_> = snap
            .cash_links
            .mine
            .iter()
            .filter(|v| xcr_wallet::cash_links::cash_link_needs_take_back(v, now))
            .collect();
        if let Some(first) = expired.first() {
            let total = expired
                .iter()
                .fold(Amount::ZERO, |s, v| s.saturating_add(v.record.amount));
            out.push(Prompt {
                urgency: Urgency::Whenever,
                by_unix: first.record.expiry_unix,
                title: match expired.len() {
                    1 => String::from("A cash link expired unclaimed"),
                    n => format!("{n} cash links expired unclaimed"),
                },
                detail: format!(
                    "{} comes back to you by itself shortly. Take it back now if you'd rather not wait.",
                    snap.show(total)
                ),
                icon: Icon::Link,
                tone: Tone::Info,
                act: Act::Open(Go::CashLinks(payments::CashMode::Mine)),
            });
        }
    }

    // Held payments nobody claimed in time.
    let held: Vec<_> = snap
        .together
        .held
        .iter()
        .filter(|h| h.can_take_back(now))
        .collect();
    if let Some(first) = held.iter().map(|h| h.record.expiry_unix).min() {
        out.push(Prompt {
            urgency: Urgency::Whenever,
            by_unix: first,
            title: match held.len() {
                1 => String::from("A held payment to take back"),
                n => format!("{n} held payments to take back"),
            },
            detail: String::from("Nobody claimed it in time, so the money can come back to you."),
            icon: Icon::Held,
            tone: Tone::Info,
            act: Act::Open(Go::Push(Route::Together)),
        });
    }

    // Payments in the outbox this phone stopped trying to send by itself.
    let stuck = snap.outbox.gave_up();
    if stuck > 0 {
        out.push(Prompt {
            urgency: Urgency::Whenever,
            by_unix: 0,
            title: match stuck {
                1 => String::from("A payment in your outbox wasn't sent"),
                n => format!("{n} payments in your outbox weren't sent"),
            },
            detail: String::from(
                "This phone couldn't reach the network after several tries and stopped. Try again or remove it.",
            ),
            icon: Icon::Upload,
            tone: Tone::Warning,
            act: Act::Open(Go::Push(Route::Outbox)),
        });
    }

    // Money on its way that the sender can still cancel.
    let incoming = snap.cancellable.incoming_total();
    if !incoming.is_zero() {
        out.push(Prompt {
            urgency: Urgency::News,
            by_unix: 0,
            title: format!("{} on its way to you", snap.show(incoming)),
            detail: String::from("The sender can still cancel it, so it isn't yours yet."),
            icon: Icon::Pending,
            tone: Tone::Info,
            act: Act::Open(Go::Send),
        });
    }

    // A new practice wallet that never got its starter coins can ask again.
    if snap.network == Network::Testnet && snap.last_sync.is_some() && snap.balance.is_zero() {
        out.push(Prompt {
            urgency: Urgency::News,
            by_unix: 0,
            title: String::from("Get 25 practice XCR"),
            detail: String::from(
                "Free coins for the practice network, to try sending and swapping.",
            ),
            icon: Icon::Coins,
            tone: Tone::Info,
            act: Act::GetPracticeCoins,
        });
    }

    out.sort_by_key(Prompt::rank);
    out
}

fn short(a: &Address) -> String {
    a.short_hex()
}

/// Asks the features whose state is only read when their screen opens to read it once for
/// this wallet and network, so their prompts show on Home without visiting each screen first.
/// Only while online: a refresh that can't reach the network would hold up the person's own
/// next action on the command thread for nothing.
fn refresh_once(ui: &Ui, snap: &Snapshot, ctrl: &Controller) {
    if !snap.online || !snap.ready() {
        return;
    }
    let id = egui::Id::new("needs-you-refreshed");
    let here = (snap.address, snap.network);
    let done = ui
        .ctx()
        .data(|d| d.get_temp::<(Address, Network)>(id))
        .is_some_and(|w| w == here);
    if done {
        return;
    }
    ui.ctx().data_mut(|d| d.insert_temp(id, here));
    ctrl.send(Command::CashLinks(CashLinkCommand::Refresh));
    ctrl.send(Command::Metered(MeteredCommand::Refresh));
    ctrl.send(Command::GroupTabs(GroupTabCommand::Refresh));
    ctrl.send(Command::Milestones(MilestoneCommand::Refresh));
}

fn row(ui: &mut Ui, pal: &Palette, p: &Prompt) -> bool {
    let theme = widgets::th(ui, pal);
    let mut r = ListRow::new(&p.title)
        .avatar(Avatar::Icon(p.icon, p.tone))
        .subtitle(&p.detail);
    r = match p.act {
        // A chevron only where the row opens another screen.
        Act::Open(_) => r.chevron(),
        Act::GetPracticeCoins => r.value("Get").value_color(pal.primary),
    };
    if p.urgency == Urgency::Now {
        r = r.chip(StatusChip::new(Tone::Danger, Icon::Alert, "Urgent"));
    }
    r.show(ui, &theme).clicked()
}

/// Does what tapping `p` does.
fn act(p: &Prompt, ctrl: &Controller, nav: &mut Option<Go>) {
    match p.act {
        Act::Open(go) => *nav = Some(go),
        Act::GetPracticeCoins => ctrl.send(Command::GetPracticeCoins),
    }
}

/// The card on Home: the most urgent few, and "See all" when there are more.
pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, nav: &mut Option<Go>) {
    refresh_once(ui, snap, ctrl);
    let all = prompts(snap, now_secs());
    // An SOS is already at the top of Home ([`urgent`]); the card holds the rest.
    let rest: Vec<&Prompt> = all.iter().filter(|p| p.urgency != Urgency::Now).collect();
    if rest.is_empty() {
        return;
    }
    let theme = widgets::th(ui, pal);
    let mut card = Card::new().title("Things that need you");
    if rest.len() > ON_HOME {
        card = card.action("See all");
    }
    let r = card.show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for (i, p) in rest.iter().take(ON_HOME).enumerate() {
            if ui.push_id(("needs-you", i), |ui| row(ui, pal, p)).inner {
                act(p, ctrl, nav);
            }
        }
        if rest.len() > ON_HOME {
            widgets::note(
                ui,
                pal,
                &format!("{} more under See all.", rest.len() - ON_HOME),
            );
        }
    });
    if r.action_clicked {
        *nav = Some(Go::Push(Route::NeedsYou));
    }
}

/// A guardian's SOS, as a banner at the very top of Home, above everything else: the one
/// prompt that must not wait its turn in a list. Says what the app did and what to do.
pub fn urgent(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    nav: &mut Option<Go>,
) {
    let theme = widgets::th(ui, pal);
    let all = prompts(snap, now_secs());
    for (i, p) in all.iter().filter(|p| p.urgency == Urgency::Now).enumerate() {
        let b = ui
            .push_id(("needs-you-urgent", i), |ui| {
                Banner::danger(&p.title)
                    .icon(Icon::Alert)
                    .message(&p.detail)
                    .action("See what to do")
                    .show(ui, &theme)
            })
            .inner;
        if b.action_clicked {
            act(p, ctrl, nav);
        }
    }
}

/// Everything that needs the person ("See all").
pub fn all(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, nav: &mut Option<Go>) {
    let theme = widgets::th(ui, pal);
    let all = prompts(snap, now_secs());
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        if all.is_empty() {
            widgets::empty_state(
                ui,
                pal,
                Icon::Check,
                "Nothing needs you",
                "When something asks for a decision, it shows here, most urgent first.",
            );
        }
        for (i, p) in all.iter().enumerate() {
            if ui.push_id(("needs-you-all", i), |ui| row(ui, pal, p)).inner {
                act(p, ctrl, nav);
            }
        }
    });
    widgets::note(
        ui,
        pal,
        "Most urgent first: a window about to close before a date, a date before whatever can wait, and news last.",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_demo_wallet_has_prompts_and_an_sos_comes_first() {
        let snap = crate::core::demo::demo_snapshot(crate::core::Appearance::Light);
        let p = prompts(&snap, now_secs());
        assert!(p.len() > ON_HOME, "{p:?}");
        assert_eq!(p[0].urgency, Urgency::Now);
        assert!(p[0].title.starts_with("Mum"), "{}", p[0].title);
        assert!(p.windows(2).all(|w| w[0].urgency <= w[1].urgency));
        // The co-pilot's request and Dad's payment both have a window and say how long.
        assert!(p.iter().any(|x| x.title.contains("asks you to cancel")));
        assert!(p.iter().any(|x| x.title.starts_with("Dad is paying")));
        assert!(p.iter().all(|x| !x.detail.contains("—")));
    }

    #[test]
    fn a_wallet_online_and_backed_up_has_nothing_that_needs_it() {
        let snap = Snapshot {
            initialized: true,
            online: true,
            backup_confirmed: true,
            ..Snapshot::default()
        };
        assert!(prompts(&snap, now_secs()).is_empty());
    }

    #[test]
    fn a_new_wallet_offline_says_so_before_asking_for_its_backup() {
        let snap = Snapshot {
            initialized: true,
            ..Snapshot::default()
        };
        let p = prompts(&snap, now_secs());
        let titles: Vec<&str> = p.iter().map(|p| p.title.as_str()).collect();
        assert_eq!(titles, ["You're offline", "Back up your recovery phrase"]);
        assert_eq!(p[0].act, Act::Open(Go::Push(Route::Offline)));
        assert_eq!(p[1].act, Act::Open(Go::Push(Route::Backup)));
    }

    #[test]
    fn the_whole_of_home_follows_one_order_of_urgency() {
        let mut snap = crate::core::demo::demo_snapshot(crate::core::Appearance::Light);
        let now = now_secs();
        snap.online = false;
        snap.backup_confirmed = false;
        // One withdrawal still locked, one unlocked.
        let mut done = snap.vault.pending[0].clone();
        done.unlock_at_ms = (now - 60) * 1000;
        snap.vault.pending[0].unlock_at_ms = (now + 3 * 3_600) * 1000;
        snap.vault.pending.push(done);
        // A held payment nobody claimed.
        if let Some(h) = snap.together.held.first_mut() {
            h.record.expiry_unix = now - 60;
        }
        let p = prompts(&snap, now);
        let at = |start: &str| {
            p.iter()
                .position(|x| x.title.starts_with(start))
                .unwrap_or_else(|| panic!("no {start:?} in {p:#?}"))
        };
        let order = [
            at("Mum"),
            at("You're offline"),
            at("Maya asks you to cancel"),
            at("Vault withdrawal of"),
            at("A cash trade is waiting"),
            at("Backers want to stop"),
            at("Back up your recovery phrase"),
            at("A held payment to take back"),
            at("You owe"),
        ];
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?} in {p:#?}");
        // News last: nothing to decide.
        assert_eq!(p.last().unwrap().urgency, Urgency::News, "{p:#?}");
        assert!(p.iter().any(|x| x.title.ends_with("is out of the vault")));
        assert!(p.windows(2).all(|w| w[0].rank() <= w[1].rank()));
        // Only practice coins act without opening a screen, and only where they apply.
        assert!(p.iter().all(|x| matches!(x.act, Act::Open(_))));
    }

    #[test]
    fn a_new_practice_wallet_can_ask_for_coins_from_the_list() {
        let snap = Snapshot {
            initialized: true,
            online: true,
            backup_confirmed: true,
            last_sync: Some(std::time::Instant::now()),
            ..Snapshot::default()
        };
        let p = prompts(&snap, now_secs());
        assert_eq!(p.len(), 1, "{p:#?}");
        assert_eq!(p[0].act, Act::GetPracticeCoins);
        assert_eq!(p[0].urgency, Urgency::News);
    }

    #[test]
    fn cheques_and_links_of_another_wallet_or_network_never_prompt() {
        let mut snap = crate::core::demo::demo_snapshot(crate::core::Appearance::Light);
        let now = now_secs();
        if let Some(c) = snap.metered.written.first_mut() {
            c.state = ChequeState::Open;
            c.expiry_unix = now + 600;
        }
        assert!(
            prompts(&snap, now)
                .iter()
                .any(|p| p.title.contains("cheque ends"))
        );
        snap.network = Network::Mainnet;
        let p = prompts(&snap, now);
        assert!(!p.iter().any(|p| p.title.contains("cheque ends")));
        assert!(!p.iter().any(|p| p.title.contains("cash link")));
    }

    #[test]
    fn groups_and_pledges_of_another_wallet_or_network_never_prompt() {
        let mut snap = crate::core::demo::demo_snapshot(crate::core::Appearance::Light);
        let now = now_secs();
        let from = |snap: &Snapshot, s: TogetherSection| {
            prompts(snap, now)
                .into_iter()
                .filter(|p| p.act == Act::Open(Go::Together(s)))
                .count()
        };
        assert!(from(&snap, TogetherSection::Split) > 0);
        assert!(from(&snap, TogetherSection::Pledges) > 0);

        // Another network: what was read on the first one says nothing here.
        snap.network = Network::Mainnet;
        assert_eq!(from(&snap, TogetherSection::Split), 0);
        assert_eq!(from(&snap, TogetherSection::Pledges), 0);

        // Another wallet on the same network: nor here.
        snap.network = Network::Testnet;
        snap.address = Address::default();
        assert_eq!(from(&snap, TogetherSection::Split), 0);
        assert_eq!(from(&snap, TogetherSection::Pledges), 0);
    }
}
