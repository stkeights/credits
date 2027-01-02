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

//! Staged pledges on the command thread: a group pledge paid to its receiver in stages, which
//! backers holding more than half of the money pledged can stop
//! (`xcr_wallet::milestone_pledges`, rules in `xcr_sdk::milestone_pledges`).
//!
//! The network has no list of staged pledges and the wallet's Together book doesn't keep
//! them, so this module remembers the IDs of the ones this wallet started, backed or looked
//! up (one sealed file per wallet address and network) and reads each from the network by
//! its ID.

use std::path::{Path, PathBuf};

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::milestone_pledges::{
    MAX_TRANCHES, MIN_TRANCHES, MilestoneError, Tranche, validate_deadline, validate_schedule,
};
use xcr_sdk::{EncryptedActivityLog, random_salt16};
use xcr_wallet::community::{group_pledge_join_with_seed, parse_id, receipt_result};
use xcr_wallet::milestone_pledges::{
    MilestonePledgeView, milestone_pledge_create_with_seed, milestone_pledge_status,
    milestone_pledge_veto_with_seed, parse_tranche,
};

use super::together::MAX_DAYS;
use super::worker::{Worker, fee, network_error, now_secs};
use super::{mutate_state as mutate, read_state as read};
use crate::untrusted::shown_or;

#[cfg(test)]
mod tests;

/// Most staged pledges one wallet follows on one network.
pub const MAX_REMEMBERED: usize = 40;
/// The latest a stage may be paid, in days after the deadline (core allows two years).
pub const MAX_STAGE_DAYS: u32 = 730;

const KIND_FOLLOW: &str = "staged_pledge";
const KIND_FORGET: &str = "staged_pledge_forget";

/// One stage as the form has it: a share of the pot and, for every stage but the first, how
/// many days after the deadline it is paid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage {
    /// Hundredths of a percent: 2,500 is 25%.
    pub share_bps: u16,
    pub after_days: u32,
}

/// Reads a share typed as a percentage ("25", "12.5", "33.33") into hundredths of a percent.
/// `None` for anything else, for zero and for 100 or more.
pub fn parse_percent(text: &str) -> Option<u16> {
    let t = text.trim().trim_end_matches('%').trim_end();
    let (whole, frac) = t.split_once('.').unwrap_or((t, ""));
    if whole.is_empty() && frac.is_empty() || frac.len() > 2 {
        return None;
    }
    if !whole
        .bytes()
        .chain(frac.bytes())
        .all(|b| b.is_ascii_digit())
        || whole.len() > 3
    {
        return None;
    }
    let whole: u32 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let frac: u32 = match frac.len() {
        0 => 0,
        1 => frac.parse::<u32>().ok()? * 10,
        _ => frac.parse().ok()?,
    };
    let bps = whole * 100 + frac;
    (1..10_000).contains(&bps).then_some(bps as u16)
}

/// "25%" or "12.5%".
pub fn percent(bps: u16) -> String {
    let (whole, frac) = (bps / 100, bps % 100);
    match frac {
        0 => format!("{whole}%"),
        f if f % 10 == 0 => format!("{whole}.{}%", f / 10),
        f => format!("{whole}.{f:02}%"),
    }
}

/// Why core refuses a schedule, in the app's words.
fn schedule_refusal(e: MilestoneError) -> String {
    match e {
        MilestoneError::TrancheCount => {
            format!("A staged pledge has {MIN_TRANCHES} to {MAX_TRANCHES} stages.")
        }
        MilestoneError::ZeroShare => String::from("Every stage needs a share above 0%."),
        MilestoneError::ShareSum => String::from("The stages must add up to exactly 100%."),
        MilestoneError::FirstTrancheTimed => {
            String::from("The first stage is always paid when the goal is reached.")
        }
        MilestoneError::UnlockNotAfterDeadline => {
            String::from("Every later stage must come at least a day after the deadline.")
        }
        MilestoneError::UnlockOrder => {
            String::from("Each stage must come later than the one before it.")
        }
        MilestoneError::BeyondHorizon => {
            String::from("The last stage can be at most two years after the deadline.")
        }
        MilestoneError::DeadlinePassed | MilestoneError::DeadlineTooFar => {
            String::from("The deadline must be in the future and at most a year away.")
        }
        other => format!("That schedule isn't allowed: {other}."),
    }
}

/// Turns the form's stages into the schedule core signs, read by core's own
/// [`parse_tranche`] and checked by the rule every node applies ([`validate_schedule`]), so a
/// mistake is explained on this computer and not by a refusal from the network.
pub fn schedule(
    stages: &[Stage],
    deadline_unix: u64,
    now_unix: u64,
) -> Result<Vec<Tranche>, String> {
    validate_deadline(deadline_unix, now_unix).map_err(schedule_refusal)?;
    let tranches = stages
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let spec = if i == 0 {
                format!("{}@funded", s.share_bps)
            } else {
                format!("{}@+{}d", s.share_bps, s.after_days)
            };
            parse_tranche(&spec, deadline_unix)
                .map_err(|_| schedule_refusal(MilestoneError::BeyondHorizon))
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_schedule(&tranches, deadline_unix).map_err(schedule_refusal)?;
    Ok(tranches)
}

/// What the staged pledges part of Together asks for. Amounts are parsed by the UI.
#[derive(Debug)]
pub enum MilestoneCommand {
    Refresh,
    Create {
        beneficiary: String,
        title: String,
        goal: Amount,
        days: u32,
        stages: Vec<Stage>,
    },
    /// Backs a staged pledge. Backing is the ordinary group pledge join.
    Back {
        id: Hash32,
        amount: Amount,
    },
    /// Looks a pledge up by the ID someone shared, and follows it if it is a staged pledge.
    Lookup(String),
    /// Vetoes the stages not yet paid, or withdraws this wallet's veto.
    Veto {
        id: Hash32,
        withdraw: bool,
    },
    /// Stops following a pledge on this computer. Nothing is sent to the network.
    Forget(Hash32),
}

/// The staged pledges this wallet follows on this network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MilestonesView {
    pub loaded: bool,
    /// Newest first. Titles are already cleaned for display.
    pub pledges: Vec<MilestonePledgeView>,
    /// Followed IDs the network no longer holds: finished more than a month ago.
    pub gone: Vec<Hash32>,
    /// The pledge this wallet just opened, whose ID it should share.
    pub latest: Option<Hash32>,
    /// Why the last refresh or lookup fell short.
    pub error: Option<String>,
}

impl MilestonesView {
    pub fn pledge(&self, id: &Hash32) -> Option<&MilestonePledgeView> {
        self.pledges.iter().find(|p| p.id == *id)
    }
}

/// Where the followed IDs are kept: one sealed file per wallet address and network.
pub fn milestone_book_path(dir: &Path, wallet: &Address, net: &str) -> PathBuf {
    dir.join(format!("staged-pledges-{}-{net}.dat", wallet.short_hex()))
}

/// The IDs followed, newest first.
pub fn remembered(path: &Path, seed: &[u8; 32]) -> Vec<Hash32> {
    let mut ids: Vec<Hash32> = Vec::new();
    for e in EncryptedActivityLog::load(path, seed).entries() {
        let Ok(id) = parse_id(&e.reference, "id") else {
            continue;
        };
        ids.retain(|x| *x != id);
        if e.kind == KIND_FOLLOW {
            ids.push(id);
        }
    }
    ids.reverse();
    ids.truncate(MAX_REMEMBERED);
    ids
}

/// Follows `id`. Nothing is written if it is followed already.
pub fn remember(path: &Path, seed: &[u8; 32], id: &Hash32) {
    if !remembered(path, seed).contains(id) {
        EncryptedActivityLog::append_and_persist(
            path,
            seed,
            KIND_FOLLOW,
            Amount::ZERO,
            id.to_hex(),
            "",
        );
    }
}

/// Stops following `id`.
pub fn forget(path: &Path, seed: &[u8; 32], id: &Hash32) {
    if remembered(path, seed).contains(id) {
        EncryptedActivityLog::append_and_persist(
            path,
            seed,
            KIND_FORGET,
            Amount::ZERO,
            id.to_hex(),
            "",
        );
    }
}

/// A pledge's title is whatever its creator typed: one clean line before it is shown.
pub fn clean(mut view: MilestonePledgeView) -> MilestonePledgeView {
    view.title = shown_or(&view.title, 48, "Untitled pledge");
    view
}

impl Worker<'_> {
    fn milestone_book(&self) -> PathBuf {
        milestone_book_path(&self.data(), &self.address(), self.net_tag())
    }

    /// Reads every followed pledge from the network by its ID. Once the network fails to
    /// answer, the rest keep what was shown before rather than each waiting out a timeout.
    fn refresh_milestones(&self, seed: &[u8; 32]) {
        let st = read(self.state());
        let ep = self.endpoint();
        let mut fresh = MilestonesView {
            loaded: true,
            latest: st.milestones.latest,
            ..MilestonesView::default()
        };
        for id in remembered(&self.milestone_book(), seed) {
            let answer = if fresh.error.is_none() {
                milestone_pledge_status(&id, Some(st.account_address), ep)
            } else {
                Err(std::io::Error::other("skipped"))
            };
            match answer {
                Ok(Some(view)) => fresh.pledges.push(clean(view)),
                Ok(None) => fresh.gone.push(id),
                Err(e) => {
                    if fresh.error.is_none() {
                        fresh.error = Some(network_error(&e));
                    }
                    if let Some(old) = st.milestones.pledge(&id) {
                        fresh.pledges.push(old.clone());
                    } else if st.milestones.gone.contains(&id) {
                        fresh.gone.push(id);
                    }
                }
            }
        }
        mutate(self.state(), |s| s.milestones = fresh);
    }

    /// After a pledge was backed from the ordinary form: if it is a staged pledge, follows it,
    /// so it shows under "In stages" with its stages and the veto.
    pub(super) fn follow_if_staged(&self, seed: &[u8; 32], id: &Hash32) {
        let me = self.address();
        if let Ok(Some(_)) = milestone_pledge_status(id, Some(me), self.endpoint()) {
            remember(&self.milestone_book(), seed, id);
            self.refresh_milestones(seed);
        }
    }

    fn finish_milestone(&self, seed: &[u8; 32], res: Result<String, String>) {
        match res {
            Ok(m) => {
                self.ok(m);
                self.refresh_milestones(seed);
            }
            Err(e) => self.fail(e),
        }
    }

    pub(super) fn handle_milestones(&self, cmd: MilestoneCommand) {
        if let MilestoneCommand::Refresh = cmd {
            // A background refresh stays quiet while the wallet is locked.
            if let Some(seed) = self.seed_quiet() {
                self.refresh_milestones(&seed);
            }
            return;
        }
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        let book = self.milestone_book();
        match cmd {
            MilestoneCommand::Refresh => {}

            MilestoneCommand::Forget(id) => {
                forget(&book, &seed, &id);
                mutate(self.state(), |s| {
                    if s.milestones.latest == Some(id) {
                        s.milestones.latest = None;
                    }
                });
                self.refresh_milestones(&seed);
            }

            MilestoneCommand::Lookup(text) => {
                let id = match parse_id(&text, "id") {
                    Ok(id) => id,
                    Err(_) => return self.fail("A pledge ID is 64 letters and digits."),
                };
                let me = self.address();
                match milestone_pledge_status(&id, Some(me), ep) {
                    Ok(Some(_)) => {
                        let followed = remembered(&book, &seed);
                        if !followed.contains(&id) && followed.len() >= MAX_REMEMBERED {
                            return self.fail(format!(
                                "This computer follows {MAX_REMEMBERED} staged pledges, the most it keeps. Remove one first."
                            ));
                        }
                        remember(&book, &seed, &id);
                        self.finish_milestone(&seed, Ok(String::from("Found it. It's in your list of pledges paid in stages.")));
                    }
                    Ok(None) => self.fail(
                        "No staged pledge has that ID on this network. It may be an all-at-once pledge, or it finished more than a month ago.",
                    ),
                    Err(e) => self.fail(network_error(&e)),
                }
            }

            MilestoneCommand::Create {
                beneficiary,
                title,
                goal,
                days,
                stages,
            } => {
                if !(1..=MAX_DAYS).contains(&days) {
                    return self.fail(format!("Pick between 1 and {MAX_DAYS} days."));
                }
                let now = now_secs();
                let deadline = now.saturating_add(u64::from(days) * 86_400);
                let tranches = match schedule(&stages, deadline, now) {
                    Ok(t) => t,
                    Err(e) => return self.fail(e),
                };
                let salt = random_salt16("XCR.DESKTOP.MILESTONE_PLEDGE.V1");
                let res = milestone_pledge_create_with_seed(
                    &seed,
                    &beneficiary,
                    &title,
                    goal,
                    deadline,
                    &tranches,
                    salt,
                    ep,
                );
                match res {
                    Ok((id, resp)) => match receipt_result(Ok(resp)) {
                        Ok(_) => {
                            remember(&book, &seed, &id);
                            mutate(self.state(), |s| s.milestones.latest = Some(id));
                            self.finish_milestone(
                                &seed,
                                Ok(String::from("Pledge open. Share its ID with backers.")),
                            );
                        }
                        Err(e) if e.contains("beneficiary") => self.fail(
                            "The network didn't accept it. Check that the receiver's address has been used on this network.",
                        ),
                        Err(e) => self.fail(e),
                    },
                    Err(e) => self.fail(network_error(&e)),
                }
            }

            MilestoneCommand::Back { id, amount } => {
                if !self.spendable_check(amount.saturating_add(fee())) {
                    return;
                }
                let salt = random_salt16("XCR.DESKTOP.MILESTONE_PLEDGE_JOIN.V1");
                match receipt_result(group_pledge_join_with_seed(&seed, &id, amount, salt, ep)) {
                    Ok(_) => {
                        remember(&book, &seed, &id);
                        self.record(
                            &seed,
                            xcr_sdk::KIND_SENT,
                            amount,
                            &id.to_hex(),
                            "Staged pledge",
                        );
                        let st = read(self.state());
                        let shown = st.display_amount(amount);
                        // What happens next, and when.
                        let next = st.milestones.pledge(&id).map_or_else(String::new, |p| {
                            format!(
                                " If the goal isn't reached by {}, it comes back to you.",
                                xcr_sdk::history::utc_date_string(p.deadline_unix)
                            )
                        });
                        self.finish_milestone(&seed, Ok(format!("Pledged {shown}.{next}")));
                    }
                    Err(e) => self.fail(e),
                }
            }

            MilestoneCommand::Veto { id, withdraw } => {
                if !self.spendable_check(fee()) {
                    return;
                }
                let salt = random_salt16("XCR.DESKTOP.MILESTONE_PLEDGE_VETO.V1");
                let res = receipt_result(milestone_pledge_veto_with_seed(
                    &seed, &id, withdraw, salt, ep,
                ))
                .map(|_| {
                    String::from(if withdraw {
                        "Your veto is withdrawn. You can veto again while it's paying out."
                    } else {
                        "Your veto is in. You can withdraw it until enough backers have vetoed."
                    })
                });
                self.finish_milestone(&seed, res);
            }
        }
    }
}
