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

//! "Needs you" on Home (`docs/DESIGN.md` §7 and §9): everything that asks the person to decide
//! or act, in one list, most urgent first. Says what Credits Mobile's "Things that need you"
//! says (`xcr-mobile`, `ui/needs_you.rs`), with Home's own prompts (the vault, held payments,
//! the wallet's keys, updates) in the same ranking.
//!
//! Why it looks the way it does:
//!
//! - One ranked list, a few rows at most, "See all" for the rest in place (Hick's law;
//!   information overload is the first complaint about banking apps, Markswebb). Nothing is
//!   hidden: the count of the rest is in the card's action.
//! - A guardian's SOS is a banner at the very top of Home as well: the one prompt that must not
//!   wait its turn in a list.
//! - Each prompt is specific (who, how much, until when) and says what doing nothing means, so
//!   it can be read once and trusted (DESIGN.md §1.8: warnings specific and rare). Deadlines are
//!   facts in words, never a ticking counter (no countdown pressure).
//! - Prompts only ask for a decision the person already has to make. None invites a new
//!   payment: settling a share or taking back a link is the person's own money and says it can
//!   wait.
//! - Urgency is in words and an icon as well as colour ("Urgent"), never colour alone.
//! - Each row opens the card where the thing is done (recognition over recall).
//!
//! Every source here is empty in the wallet the duress PIN opens (its books are in a fresh
//! throwaway folder), so it shows nothing there that an ordinary new wallet would not.

use eframe::egui;
use xcr_primitives::{Address, Amount};
use xcr_sdk::format_utc_minute;
use xcr_ui::{Avatar, Banner, Icon, ListRow, StatusChip, Tone, space};
use xcr_wallet::cancellable::time_left_label;
use xcr_wallet::milestone_pledges::MilestoneOutcome;
use xcr_wallet::recipient_shield::WatchedStatus;

use crate::backend::metered::{ChequeState, MeteredCommand};
use crate::backend::sos::alert_text;
use crate::backend::{
    ActiveNetworkMode, UiSnapshot, UserCommand, format_vault_remaining, mainnet_opens_text,
};
use crate::kit;
use crate::nav::{Screen, Target, security};
use crate::shell::Cx;
use crate::untrusted::shown_or;
use crate::updater::AutoUpdateStatus;

/// Rows shown before "See all".
pub const ON_HOME: usize = 4;

/// A metered cheque counts as about to end within this many seconds.
const CHEQUE_ENDING: u64 = 3_600;

/// How soon something needs the person, most urgent first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Urgency {
    /// Someone may be in danger now.
    Now,
    /// A decision with a window that closes, after which it can't be undone.
    Window,
    /// A decision with a date.
    Dated,
    /// Whenever suits the person.
    Whenever,
}

/// Where the update row leads. Clicking it opens the update dialog instead of moving away.
pub const UPDATE: Target = Target::screen(Screen::Settings).card("Updates");

/// One thing that needs the person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prompt {
    pub urgency: Urgency,
    /// When it stops mattering, to order prompts of the same urgency (0 keeps the order they
    /// were added in).
    pub by_unix: u64,
    pub title: String,
    pub detail: String,
    pub icon: Icon,
    pub tone: Tone,
    pub go: Target,
}

/// Someone else's or a typed name, as one short plain line.
fn name(text: &str, fallback: &str) -> String {
    shown_or(text, 32, fallback)
}

/// The first sentence of `text`.
fn first_sentence(text: &str) -> &str {
    match text.find(". ") {
        Some(i) => &text[..=i],
        None => text,
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Everything that needs the person now, most urgent first.
pub fn prompts(snap: &UiSnapshot, now: u64) -> Vec<Prompt> {
    let mut out = Vec::new();
    let here = Some((snap.account_address, snap.active_mode));
    let show = |a: Amount| snap.display_amount(a);
    let mut add = |urgency, by_unix, title: String, detail: String, icon, tone, go| {
        out.push(Prompt {
            urgency,
            by_unix,
            title,
            detail,
            icon,
            tone,
            go,
        });
    };
    let family = Target::segment(Screen::Security, security::FAMILY).card("People I look after");

    // A guardian's SOS: before anything else.
    for a in snap.sos.urgent() {
        let safe = crate::backend::sos::AlertRow {
            name: name(&a.name, "Someone you guard"),
            ..a.clone()
        };
        let (head, what, _) = alert_text(&safe, show);
        add(
            Urgency::Now,
            a.sent_unix,
            head,
            first_sentence(&what).to_owned(),
            Icon::Alert,
            Tone::Danger,
            family,
        );
    }

    // Someone started a claim on this wallet's Legacy plan.
    if snap.legacy.pending_claim_epoch().is_some() {
        add(
            Urgency::Window,
            0,
            String::from("Someone started a Legacy claim on your wallet"),
            String::from("If you're here, cancel it: it stops at once and has no fee."),
            Icon::Warning,
            Tone::Danger,
            Target::segment(Screen::Security, security::SAVINGS).card("Legacy plan"),
        );
    }

    // My co-pilot asks me to cancel a payment the shield held.
    let co_pilot = snap.shield.co_pilot.as_ref().map_or_else(
        || String::from("Your co-pilot"),
        |(n, _)| name(n, "Your co-pilot"),
    );
    for s in snap.shield.open_requests(now) {
        add(
            Urgency::Window,
            s.cancel_until_unix,
            format!("{co_pilot} asks you to cancel a payment"),
            format!(
                "{} to {}. You can cancel it for {}; after that it's final.",
                show(s.amount),
                name(&s.to, "a new recipient"),
                time_left_label(s.cancel_until_unix.saturating_sub(now))
            ),
            Icon::Security,
            Tone::Warning,
            Target::segment(Screen::Security, security::PAYMENTS).card("Payments the shield held"),
        );
    }

    // Someone I look after is paying someone new, and I haven't asked yet.
    for w in snap.shield.watched_open().filter(|w| !w.asked) {
        let WatchedStatus::CanBeUndone { secs_left } = w.status else {
            continue;
        };
        let who = name(w.from.as_deref().unwrap_or(""), "Someone you look after");
        add(
            Urgency::Window,
            now.saturating_add(secs_left),
            format!("{who} is paying {} to someone new", show(w.amount)),
            format!(
                "If it looks like a scam, ask them to cancel. They can for {}.",
                time_left_label(secs_left)
            ),
            Icon::Held,
            Tone::Warning,
            family,
        );
    }

    // A Safety Vault withdrawal is on its way: it can be cancelled until it unlocks.
    if let Some(w) = snap.vault.pending.iter().min_by_key(|w| w.unlock_at_ms) {
        add(
            Urgency::Window,
            w.unlock_at_ms / 1_000,
            String::from("Vault withdrawal on its way"),
            format!(
                "{}: {}. If you didn't start it, cancel it before then.",
                show(w.amount),
                format_vault_remaining(w.unlock_at_ms)
            ),
            Icon::Vault,
            Tone::Warning,
            Target::segment(Screen::Security, security::SAVINGS).card("Withdrawals on their way"),
        );
    }

    // The wallet's keys can be guessed: move to a new wallet.
    if snap.seed_outdated {
        add(
            Urgency::Dated,
            0,
            String::from("Move to a new wallet"),
            String::from(
                "This wallet was made by an older version and can be guessed. The steps take a few minutes.",
            ),
            Icon::Key,
            Tone::Danger,
            Target::segment(Screen::Security, security::CHECKUP).card("Move to a new wallet"),
        );
    }

    // Backers of a pledge I back are voting to stop its later stages.
    for p in &snap.milestones.pledges {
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
        add(
            Urgency::Dated,
            next,
            format!(
                "Backers want to stop \u{201c}{}\u{201d}",
                name(&p.title, "a pledge")
            ),
            format!(
                "{} with {} of {} so far. Join them, or do nothing and the stages carry on. Next stage due {}.",
                plural(usize::from(p.vetoes), "backer", "backers"),
                show(p.veto_weight),
                show(p.pledged),
                format_utc_minute(next)
            ),
            Icon::Pledge,
            Tone::Info,
            Target::segment(Screen::Together, 0).card("Pledges paid in stages"),
        );
    }

    // A metered cheque I wrote ends soon.
    if snap.metered.owner == here {
        for c in &snap.metered.written {
            let open = c.state == ChequeState::Open && now < c.expiry_unix;
            if !open || c.expiry_unix - now > CHEQUE_ENDING {
                continue;
            }
            add(
                Urgency::Dated,
                c.expiry_unix,
                format!(
                    "Your metered cheque ends in {}",
                    time_left_label(c.expiry_unix - now)
                ),
                format!(
                    "If the service is done, sign the final reading so {} can cash it. If not, nothing is paid.",
                    c.payee.short_hex()
                ),
                Icon::Timer,
                Tone::Info,
                Target::segment(Screen::Pay, 3).card("Metered cheques"),
            );
        }
    }

    // The recovery phrase hasn't been checked (DESIGN.md §8: asked for from Home until done,
    // never forced).
    if snap.initialized && !snap.phrase_checked {
        add(
            Urgency::Whenever,
            0,
            String::from("Check your recovery phrase"),
            String::from(
                "Pick 3 of your 24 words from a few choices, with your written copy beside you.",
            ),
            Icon::Phrase,
            Tone::Info,
            Target::segment(Screen::Security, security::CHECKUP).card("Recovery phrase"),
        );
    }

    // Groups: an entry to confirm, and a share I owe.
    for t in &snap.group_tabs.tabs {
        let group = name(&t.name, "A group");
        let confirm = t.pending.iter().filter(|p| p.waits_for_me).count();
        let split = Target::segment(Screen::Together, 1);
        if confirm > 0 {
            add(
                Urgency::Whenever,
                0,
                format!(
                    "{group}: {} to confirm",
                    plural(confirm, "entry", "entries")
                ),
                String::from("Check it and agree, so the group's totals count it."),
                Icon::Together,
                Tone::Info,
                split,
            );
        }
        if t.my_net_bits < 0 {
            let owed = Amount::from_bits(t.my_net_bits.unsigned_abs());
            add(
                Urgency::Whenever,
                0,
                format!("You owe {} in {group}", show(owed)),
                String::from("Settle up whenever suits you, in one step."),
                Icon::Together,
                Tone::Info,
                split,
            );
        }
    }

    // Held payments nobody claimed in time: the person's own money, back with one review.
    let take_back = snap
        .together
        .held
        .iter()
        .filter(|h| h.can_take_back(now))
        .count();
    if take_back > 0 {
        add(
            Urgency::Whenever,
            0,
            format!(
                "{} to take back",
                plural(take_back, "held payment", "held payments")
            ),
            String::from(
                "Nobody claimed it in time. It stays held for you until you take it back.",
            ),
            Icon::Held,
            Tone::Info,
            Target::segment(Screen::Together, 0).card("Held payments"),
        );
    }

    // Cash links that expired unclaimed. The network returns them by itself shortly, so this is
    // the calmest prompt of all.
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
            add(
                Urgency::Whenever,
                first.record.expiry_unix,
                if expired.len() == 1 {
                    String::from("A cash link expired unclaimed")
                } else {
                    format!("{} cash links expired unclaimed", expired.len())
                },
                format!(
                    "{} comes back to you by itself shortly. Take it back now if you'd rather not wait.",
                    show(total)
                ),
                Icon::Link,
                Tone::Info,
                Target::segment(Screen::Pay, 3).card("Cash links"),
            );
        }
    }

    // Money on its way in that the sender can still cancel: nothing to do, but worth knowing
    // it isn't spendable yet.
    let incoming = snap.cancellable.incoming_total();
    if !incoming.is_zero() {
        add(
            Urgency::Whenever,
            0,
            format!("{} on its way to you", show(incoming)),
            String::from("The sender can still cancel it, so it isn't yours yet. Nothing to do."),
            Icon::Pending,
            Tone::Info,
            Target::segment(Screen::Pay, 0).card("Pending payments"),
        );
    }

    // Payments in the outbox the app stopped trying to send by itself.
    let stuck = snap.outbox.gave_up();
    if stuck > 0 {
        add(
            Urgency::Whenever,
            0,
            match stuck {
                1 => String::from("A payment in your outbox wasn't sent"),
                n => format!("{n} payments in your outbox weren't sent"),
            },
            String::from(
                "The app couldn't reach the network after several tries and stopped. Try again or remove it.",
            ),
            Icon::Upload,
            Tone::Warning,
            Target::segment(Screen::Node, crate::nav::node::NODE).card(crate::outbox_tab::TITLE),
        );
    }

    // A newer signed release: the row opens the same "A new update is available." dialog as
    // the top bar's button (`updater/prompt.rs`), which always asks first. It stays here after
    // *Later* as a quiet place to pick it up again, never as a nag or a countdown.
    match &snap.update_status {
        AutoUpdateStatus::Available { manifest } => add(
            Urgency::Whenever,
            0,
            format!("Credits {} is available", manifest.display_version()),
            String::from("Signed and checked before it installs. Update now or later."),
            Icon::Download,
            Tone::Info,
            UPDATE,
        ),
        AutoUpdateStatus::StagedReady { manifest } => add(
            Urgency::Whenever,
            0,
            format!("Credits {} is ready to install", manifest.display_version()),
            String::from("Credits restarts to finish, whenever suits you."),
            Icon::Download,
            Tone::Info,
            UPDATE,
        ),
        _ => {}
    }

    if !snap.node_online {
        add(
            Urgency::Whenever,
            0,
            String::from("Not connected yet"),
            String::from("Credits is looking for other computers on the network."),
            Icon::Offline,
            Tone::Neutral,
            Target::segment(Screen::Node, crate::nav::node::NODE),
        );
    }

    // A stable sort: prompts of the same urgency and no date keep the order above.
    out.sort_by_key(|p| (p.urgency, p.by_unix));
    out
}

/// Asks the features whose state is only read when their screen opens to read it once for
/// this wallet and network, so their prompts show on Home without visiting each screen. Only
/// while connected: a read that can't reach the network would hold up the person's next action
/// on the command thread for nothing.
pub fn refresh_once(cx: &Cx, done_for: &mut Option<(Address, ActiveNetworkMode)>) {
    let snap = cx.snap;
    let here = (snap.account_address, snap.active_mode);
    if !snap.node_online || snap.locked || !snap.initialized || *done_for == Some(here) {
        return;
    }
    *done_for = Some(here);
    use crate::backend::cash_links::CashLinkCommand;
    use crate::backend::group_tabs::GroupTabCommand;
    use crate::backend::milestones::MilestoneCommand;
    use crate::backend::together::TogetherCommand;
    cx.send(UserCommand::CashLinks(CashLinkCommand::Refresh));
    cx.send(UserCommand::Metered(MeteredCommand::Refresh));
    cx.send(UserCommand::GroupTabs(GroupTabCommand::Refresh));
    cx.send(UserCommand::Milestones(MilestoneCommand::Refresh));
    cx.send(UserCommand::Together(TogetherCommand::Refresh));
    cx.send(UserCommand::Safety(
        crate::safety_tab::SafetyCommand::RefreshVaultAndLegacy,
    ));
}

fn row(ui: &mut egui::Ui, cx: &Cx, p: &Prompt) -> bool {
    let th = cx.th;
    let urgent = p.urgency == Urgency::Now;
    let mut r = ListRow::new(&p.title)
        .avatar(Avatar::Icon(p.icon, p.tone))
        .subtitle(&p.detail)
        .chevron();
    if urgent {
        r = r.chip(StatusChip::new(Tone::Danger, Icon::Alert, "Urgent"));
    }
    let resp = r.show(ui, &th);
    kit::name_row(
        &resp,
        true,
        &[&p.title, if urgent { "Urgent" } else { "" }, &p.detail],
    );
    resp.clicked()
}

/// A guardian's SOS, as a banner at the very top of Home: what happened, what the app did,
/// and where to see what to do.
pub fn urgent(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let mut go = None;
    for (i, p) in prompts(cx.snap, kit::now_unix())
        .iter()
        .filter(|p| p.urgency == Urgency::Now)
        .enumerate()
    {
        let b = ui
            .push_id(("needs-you-urgent", i), |ui| {
                Banner::danger(&format!("SOS: {}", p.title))
                    .icon(Icon::Alert)
                    .message(&p.detail)
                    .action("See what to do")
                    .show(ui, &th)
            })
            .inner;
        if b.action_clicked {
            go = Some(p.go);
        }
        ui.add_space(space::CARD_GAP);
    }
    if go.is_some() {
        cx.go = go;
    }
}

/// The card: the most urgent few, every one with "See all", and a calm line on when mainnet
/// opens while this app is on the practice network.
pub fn card(ui: &mut egui::Ui, cx: &mut Cx, all: &mut bool) {
    let th = cx.th;
    let snap = cx.snap;
    let items = prompts(snap, kit::now_unix());
    let more = items.len().saturating_sub(ON_HOME);
    let action = if more == 0 {
        None
    } else if *all {
        Some(String::from("Show fewer"))
    } else {
        Some(format!("See all {}", items.len()))
    };
    let mut go = None;
    let body = |ui: &mut egui::Ui| {
        if items.is_empty() {
            kit::status_line(
                ui,
                &th,
                Tone::Success,
                Icon::Confirmed,
                "Nothing needs you right now.",
            );
        }
        let shown = if *all { items.len() } else { ON_HOME };
        for (i, p) in items.iter().take(shown).enumerate() {
            if ui.push_id(("needs-you", i), |ui| row(ui, cx, p)).inner {
                if p.go == UPDATE {
                    cx.ask_update = true;
                } else {
                    go = Some(p.go);
                }
            }
        }
        if more > 0 && !*all {
            kit::note(ui, &th, &format!("{more} more under See all."));
        }
        // When mainnet opens, as a fact in words: no ticking counter, nothing to do.
        if snap.active_mode == ActiveNetworkMode::PracticeTestnet && !snap.mainnet_open {
            ui.add_space(space::XS);
            let then = if snap.auto_mainnet_armed {
                " This app moves there by itself."
            } else {
                ""
            };
            kit::status_line(
                ui,
                &th,
                Tone::Neutral,
                Icon::Calendar,
                &format!("{}{then}", mainnet_opens_text(snap.seconds_to_mainnet)),
            );
        }
    };
    let toggled = match &action {
        Some(a) => kit::card_with_action(ui, &th, "Needs you", a, body).1,
        None => {
            kit::card(ui, &th, "Needs you", body);
            false
        }
    };
    if toggled {
        *all = !*all;
    }
    if go.is_some() {
        cx.go = go;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::sos::AlertRow;
    use xcr_sdk::silent_sos::{AlertState, SosReason};

    #[test]
    fn an_sos_comes_first_and_the_rest_are_ranked() {
        let mut snap = crate::screenshots::sample(false);
        snap.sos.alerts = vec![AlertRow {
            name: String::from("Maya"),
            reason: SosReason::VaultWithdrawal,
            withdrawal_id: 1,
            sent_unix: 1_700_000_000,
            state: AlertState::Waiting,
            waiting: None,
        }];
        snap.seed_outdated = true;
        let p = prompts(&snap, kit::now_unix());
        assert_eq!(p[0].urgency, Urgency::Now);
        assert!(p[0].title.starts_with("Maya"), "{}", p[0].title);
        assert!(p.windows(2).all(|w| w[0].urgency <= w[1].urgency));
        // The vault withdrawal (a window) comes before moving wallets (no deadline), and the
        // phrase check comes after both.
        let at = |t: &str| p.iter().position(|x| x.title.starts_with(t)).unwrap();
        assert!(at("Vault withdrawal") < at("Move to a new wallet"));
        assert!(at("Move to a new wallet") < at("Check your recovery phrase"));
        for x in &p {
            assert!(!x.detail.contains('\u{2014}') && !x.title.contains('\u{2014}'));
        }
    }

    #[test]
    fn a_new_wallet_is_asked_only_to_check_its_phrase() {
        let snap = UiSnapshot {
            initialized: true,
            node_online: true,
            ..UiSnapshot::default()
        };
        let p = prompts(&snap, kit::now_unix());
        assert_eq!(p.len(), 1, "{p:?}");
        assert_eq!(p[0].title, "Check your recovery phrase");
    }

    #[test]
    fn cheques_and_links_of_another_wallet_or_network_never_prompt() {
        use crate::backend::metered::WrittenCheque;
        let mut snap = crate::screenshots::sample(false);
        let now = kit::now_unix();
        snap.metered.owner = Some((snap.account_address, snap.active_mode));
        snap.metered.written = vec![WrittenCheque {
            check_id: xcr_primitives::Hash32([9; 32]),
            payee: Address::from_bytes([4; 32]),
            max_amount: Amount::from_bits(5_000_000),
            expiry_unix: now + 600,
            last_reading: None,
            state: ChequeState::Open,
        }];
        assert!(
            prompts(&snap, now)
                .iter()
                .any(|p| p.title.contains("cheque ends"))
        );
        snap.active_mode = ActiveNetworkMode::MainnetLiveOrStandby;
        assert!(
            !prompts(&snap, now)
                .iter()
                .any(|p| p.title.contains("cheque ends"))
        );
    }
}
