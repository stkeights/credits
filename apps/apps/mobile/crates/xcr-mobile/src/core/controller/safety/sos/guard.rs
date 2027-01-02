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
use crate::core::controller::{Shared, Worker, mutate, now_secs, read, toast};
use crate::core::net::Network;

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
#[derive(Clone, PartialEq, Eq)]
pub struct SosView {
    /// Owner: the settings are open (passcode and duress PIN were given).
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

impl Default for SosView {
    fn default() -> Self {
        Self {
            open: false,
            decoy: None,
            guardians: Vec::new(),
            min_transfer: Amount::ZERO,
            courier: None,
            alarm_cost: Amount::ZERO,
            pack: None,
            loaded: false,
            wards: Vec::new(),
            alerts: Vec::new(),
            delay_secs: 0,
        }
    }
}

impl std::fmt::Debug for SosView {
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
                "Your app is cancelling it{}. Keep this phone online. {careful}",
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

fn book_path(dir: &Path, address: &Address, network: Network) -> PathBuf {
    dir.join(format!(
        "sosguard-{}-{}.dat",
        address.short_hex(),
        network.tag()
    ))
}

fn delay_path(dir: &Path, address: &Address, network: Network) -> PathBuf {
    dir.join(format!(
        "sosdelay-{}-{}.txt",
        address.short_hex(),
        network.tag()
    ))
}

fn load_delay(path: &Path) -> u64 {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Re-reads the guardian's book into the snapshot.
pub(super) fn refresh(state: &Shared, dir: &Path, seed: &[u8; 32]) {
    refresh_with(state, dir, seed, &[]);
}

fn refresh_with(state: &Shared, dir: &Path, seed: &[u8; 32], waiting: &[(Address, u64, String)]) {
    let st = read(state);
    let pin_wallet = dir.join("wallet.dat");
    let me = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), seed).0;
    if st.address != me {
        return;
    }
    let book = guardian_book(&book_path(dir, &me, st.network), seed).unwrap_or_default();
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
    let delay = load_delay(&delay_path(dir, &me, st.network));
    mutate(state, |s| {
        if s.address == me {
            s.sos.loaded = true;
            s.sos.wards = wards;
            s.sos.alerts = alerts;
            s.sos.delay_secs = delay;
        }
    });
}

/// The poller's pass: reads new payment notes for an SOS from someone this wallet guards and
/// cancels the withdrawal it names. Says so once per new alert.
pub(in crate::core::controller) fn poll(
    state: &Shared,
    dir: &Path,
    seed: &[u8; 32],
    node: SocketAddr,
) {
    let st = read(state);
    let pin_wallet = dir.join("wallet.dat");
    let me = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), seed).0;
    if st.address != me {
        return;
    }
    let path = book_path(dir, &me, st.network);
    if guardian_book(&path, seed).map_or(true, |b| b.wards.is_empty()) {
        if !st.sos.loaded {
            refresh(state, dir, seed);
        }
        return;
    }
    let history = notes_log(&notes_stub(dir, &me, st.network));
    let delay = load_delay(&delay_path(dir, &me, st.network));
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
            name: name.clone(),
            reason: a.message.reason,
            withdrawal_id: a.message.withdrawal_id,
            sent_unix: a.message.time_unix,
            state: a.state.clone(),
            waiting: None,
        };
        mutate(state, |s| {
            let (head, _, urgent) = alert_text(&row, |x| s.show(x));
            let text = if urgent {
                format!("SOS: {head}. Open Family and recovery, I look after.")
            } else {
                format!("{head}. Your app heard it.")
            };
            toast(s, text, !urgent);
        });
    }
}

pub(super) fn add(w: &Worker, seed: &[u8; 32], code: &str, name: &str) {
    let st = read(&w.state);
    let path = book_path(&w.paths.data(), &st.address, st.network);
    let label = Some(name.trim()).filter(|n| !n.is_empty());
    match add_ward(&path, seed, code.trim(), label, now_secs()) {
        Ok(ward) => w.ok(format!(
            "You now guard {}. If their wallet is ever forced to give up money, your app is told and cancels a forced vault withdrawal. Keep this app installed and online.",
            ward.label
        )),
        Err(e) => w.fail(format!("That pack couldn't be opened: {e}")),
    }
}

pub(super) fn remove(w: &Worker, seed: &[u8; 32], name: &str) {
    let st = read(&w.state);
    let path = book_path(&w.paths.data(), &st.address, st.network);
    match remove_ward(&path, seed, name) {
        Ok(ward) => w.ok(format!("You no longer guard {}.", ward.label)),
        Err(e) => w.fail(e),
    }
}

pub(super) fn set_delay(w: &Worker, _seed: &[u8; 32], secs: u64) {
    let st = read(&w.state);
    let path = delay_path(&w.paths.data(), &st.address, st.network);
    if crate::core::storage::write_atomic(&path, secs.to_string().as_bytes()).is_err() {
        w.fail("Couldn't save that setting.");
    }
}
