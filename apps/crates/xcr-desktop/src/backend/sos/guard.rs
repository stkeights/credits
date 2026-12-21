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

//! Silent SOS, the guardian's side: the people this wallet guards, the alerts it received, and
//! the background poller's pass that reads them and cancels a forced withdrawal
//! (`silent_sos::watch`). Also the snapshot's view of both sides.
//!
//! The pass runs for every wallet the same way. A wallet that guards nobody (every decoy among
//! them: its folder is a fresh throwaway one) has an empty book and asks the network nothing.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_primitives::{Address, Amount};
use xcr_sdk::silent_sos::{AlertState, SosAlert, SosReason};
use xcr_wallet::silent_sos::{self, add_ward, guardian_book, remove_ward};

use super::super::shield::{notes_log, notes_stub};
use super::super::snapshot::{
    ActiveNetworkMode, SharedUiState, mode_net_tag, mutate_state, read_state, set_toast,
};
use super::super::worker::{Worker, now_secs};

/// One guardian the owner enrolled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianRow {
    pub name: String,
    /// The decoy vault's withdrawal numbers they can cancel.
    pub first: u64,
    pub last: u64,
    /// The decoy vault is near the end of their numbers: enrol them again.
    pub running_out: bool,
}

/// Someone this wallet guards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WardRow {
    pub name: String,
    pub owner: Address,
    pub first: u64,
    pub last: u64,
}

/// One SOS this wallet received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertRow {
    pub name: String,
    pub reason: SosReason,
    pub withdrawal_id: u64,
    pub sent_unix: u64,
    pub state: AlertState,
    /// Why it is still waiting, from the last pass.
    pub waiting: Option<String>,
}

/// The snapshot's view of Silent SOS.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SosView {
    /// Owner: the settings are open (password and duress PIN were given).
    pub open: bool,
    /// The decoy wallet's account, whose vault the guardians watch.
    pub decoy: Option<Address>,
    pub guardians: Vec<GuardianRow>,
    pub min_transfer: Amount,
    /// What the courier holds, once asked.
    pub courier: Option<Amount>,
    /// What one alarm to every guardian costs the courier.
    pub alarm_cost: Amount,
    /// A guardian's pack, to hand over: `(their name, the pack)`.
    pub pack: Option<(String, String)>,
    /// Guardian: read from the book at least once.
    pub loaded: bool,
    pub wards: Vec<WardRow>,
    /// Newest first.
    pub alerts: Vec<AlertRow>,
    /// Guardian: how long a cancellation is held back after an SOS.
    pub delay_secs: u64,
}

impl std::fmt::Debug for SosView {
    // The decoy's account and the pack never reach a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SosView")
            .field("open", &self.open)
            .field("guardians", &self.guardians.len())
            .field("wards", &self.wards.len())
            .field("alerts", &self.alerts.len())
            .finish_non_exhaustive()
    }
}

impl SosView {
    /// Alerts that still need the guardian: anything but a drill or a finished cancellation.
    pub fn urgent(&self) -> impl Iterator<Item = &AlertRow> {
        self.alerts.iter().filter(|a| {
            a.reason != SosReason::Drill
                && !matches!(
                    a.state,
                    AlertState::Cancelled { .. } | AlertState::NotQueued
                )
        })
    }
}

/// What an alert means and what to do, in plain words: `(headline, what to do, urgent)`.
pub fn alert_text(a: &AlertRow, show: impl Fn(Amount) -> String) -> (String, String, bool) {
    let name = &a.name;
    let careful = "Someone may be with them: be careful how you reach them. If you think they are in danger, call the emergency number.";
    match (a.reason, &a.state) {
        (SosReason::Drill, _) => (
            format!("{name} sent a test"),
            String::from("Your app heard it. Nothing to do."),
            false,
        ),
        (SosReason::VaultWithdrawal, AlertState::Cancelled { restored }) => (
            format!("{name} was forced to take money out of their Safety Vault"),
            format!(
                "Your app cancelled it: {} is back in their vault. {careful}",
                show(*restored)
            ),
            true,
        ),
        (SosReason::VaultWithdrawal, AlertState::Waiting) => (
            format!("{name} is being forced to take money out of their Safety Vault"),
            format!(
                "Your app is cancelling it{}. Keep this computer on and online. {careful}",
                a.waiting
                    .as_deref()
                    .map_or(String::new(), |w| format!(" ({w})"))
            ),
            true,
        ),
        (SosReason::VaultWithdrawal, AlertState::NotQueued) => (
            format!("{name} was forced to take money out of their Safety Vault"),
            format!(
                "Nothing is waiting to be cancelled now: it was cancelled already, or paid out. {careful}"
            ),
            true,
        ),
        (SosReason::VaultWithdrawal, AlertState::NoTicket) => (
            format!("{name} is being forced to take money out of their Safety Vault"),
            format!(
                "Your app holds no cancellation for this withdrawal: ask them to enrol you again later. {careful}"
            ),
            true,
        ),
        _ => (
            format!("{name} was forced to make a payment"),
            format!("A payment can't be cancelled. {careful}"),
            true,
        ),
    }
}

/// Core's reason an alert is still waiting, with its seconds as a time.
fn plain_wait(why: &str) -> String {
    let secs = why
        .strip_prefix("cancelling in ")
        .and_then(|r| r.strip_suffix("s, as you asked"))
        .and_then(|n| n.parse::<u64>().ok());
    match secs {
        Some(s) => format!(
            "cancelling in {}, as you asked",
            xcr_wallet::cancellable::time_left_label(s)
        ),
        None => why.to_owned(),
    }
}

pub(super) fn book_path(dir: &Path, address: &Address, mode: ActiveNetworkMode) -> PathBuf {
    dir.join(format!(
        "sosguard-{}-{}.dat",
        address.short_hex(),
        mode_net_tag(mode)
    ))
}

fn delay_path(dir: &Path, address: &Address, mode: ActiveNetworkMode) -> PathBuf {
    dir.join(format!(
        "sosdelay-{}-{}.txt",
        address.short_hex(),
        mode_net_tag(mode)
    ))
}

fn load_delay(path: &Path) -> u64 {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Re-reads the guardian's book into the snapshot.
pub(super) fn refresh(state: &SharedUiState, dir: &Path, seed: &[u8; 32]) {
    refresh_with(state, dir, seed, &[]);
}

fn refresh_with(
    state: &SharedUiState,
    dir: &Path,
    seed: &[u8; 32],
    waiting: &[(Address, u64, String)],
) {
    let st = read_state(state);
    let pin_wallet = dir.join("wallet.dat");
    let me = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), seed).0;
    if st.account_address != me {
        return;
    }
    let book = match guardian_book(&book_path(dir, &me, st.active_mode), seed) {
        Ok(book) => book,
        Err(why) => {
            mutate_state(state, |s| {
                if s.account_address == me {
                    set_toast(s, format!("Could not read the guardian book: {why}"), false);
                }
            });
            return;
        }
    };
    let name = |owner: &Address| {
        book.ward(owner)
            .map_or_else(|| owner.short_hex(), |w| w.label.clone())
    };
    let wards = book
        .wards
        .iter()
        .map(|w| WardRow {
            name: w.label.clone(),
            owner: w.owner(),
            first: w.tickets.first().map_or(0, |t| t.withdrawal_id),
            last: w.tickets.last().map_or(0, |t| t.withdrawal_id),
        })
        .collect();
    let alerts = book
        .alerts
        .iter()
        .rev()
        .take(20)
        .map(|a: &SosAlert| AlertRow {
            name: name(&a.owner),
            reason: a.message.reason,
            withdrawal_id: a.message.withdrawal_id,
            sent_unix: a.message.time_unix,
            state: a.state.clone(),
            waiting: waiting
                .iter()
                .find(|(o, t, _)| *o == a.owner && *t == a.message.time_unix)
                .map(|(.., why)| plain_wait(why)),
        })
        .collect();
    let delay = load_delay(&delay_path(dir, &me, st.active_mode));
    mutate_state(state, |s| {
        if s.account_address == me {
            s.sos.loaded = true;
            s.sos.wards = wards;
            s.sos.alerts = alerts;
            s.sos.delay_secs = delay;
        }
    });
}

/// The poller's pass: reads new payment notes for an SOS from someone this wallet guards and
/// cancels the withdrawal it names. Says so once per new alert, in the danger tone.
pub(in crate::backend) fn poll(
    state: &SharedUiState,
    dir: &Path,
    seed: &[u8; 32],
    node: SocketAddr,
) {
    let st = read_state(state);
    let pin_wallet = dir.join("wallet.dat");
    let me = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), seed).0;
    if st.account_address != me {
        return;
    }
    let path = book_path(dir, &me, st.active_mode);
    match guardian_book(&path, seed) {
        Ok(book) if book.wards.is_empty() => {
            if !st.sos.loaded {
                refresh(state, dir, seed);
            }
            return;
        }
        Ok(_) => {}
        Err(_) => {
            // Surface via refresh; do not treat an unreadable book as "no wards".
            refresh(state, dir, seed);
            return;
        }
    }
    let history = notes_log(&notes_stub(dir, &me, st.active_mode));
    let delay = load_delay(&delay_path(dir, &me, st.active_mode));
    let Ok(report) = silent_sos::watch(&path, seed, Some(&history), delay, now_secs(), node) else {
        return;
    };
    let waiting: Vec<(Address, u64, String)> = report
        .waiting
        .iter()
        .map(|(_, a, why)| (a.owner, a.message.time_unix, why.clone()))
        .collect();
    refresh_with(state, dir, seed, &waiting);
    if let Some((name, a)) = report.new_alerts.first() {
        let row = AlertRow {
            name: crate::untrusted::shown_or(name, 40, "Someone you guard"),
            reason: a.message.reason,
            withdrawal_id: a.message.withdrawal_id,
            sent_unix: a.message.time_unix,
            state: a.state.clone(),
            waiting: None,
        };
        mutate_state(state, |s| {
            let (head, _, urgent) = alert_text(&row, |x| s.display_amount(x));
            let text = if urgent {
                format!("SOS: {head}. Open Security and recovery, People I look after.")
            } else {
                format!("{head}. Your app heard it.")
            };
            set_toast(s, text, !urgent);
        });
    }
}

pub(super) fn add(w: &Worker<'_>, seed: &[u8; 32], code: &str, name: &str) {
    let path = book_path(&w.data(), &w.address(), w.mode());
    let label = Some(name.trim()).filter(|n| !n.is_empty());
    match add_ward(&path, seed, code.trim(), label, now_secs()) {
        Ok(ward) => w.ok(format!(
            "You now guard {}. If their wallet is ever forced to give up money, your app is told and cancels a forced vault withdrawal. Keep this app installed and online.",
            crate::untrusted::shown_or(&ward.label, 40, "them")
        )),
        Err(e) => w.fail(format!("That pack couldn't be opened: {e}")),
    }
}

pub(super) fn remove(w: &Worker<'_>, seed: &[u8; 32], name: &str) {
    let path = book_path(&w.data(), &w.address(), w.mode());
    match remove_ward(&path, seed, name) {
        Ok(ward) => w.ok(format!(
            "You no longer guard {}.",
            crate::untrusted::shown_or(&ward.label, 40, "them")
        )),
        Err(e) => w.fail(e),
    }
}

pub(super) fn set_delay(w: &Worker<'_>, secs: u64) {
    let path = delay_path(&w.data(), &w.address(), w.mode());
    let tmp = path.with_extension("tmp");
    let saved = std::fs::write(&tmp, secs.to_string()).and_then(|()| std::fs::rename(&tmp, &path));
    if saved.is_err() {
        w.fail("Couldn't save that setting.");
    }
}
