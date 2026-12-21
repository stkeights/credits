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

//! The outbox on the command thread: keeping a code someone gave this phone to pass on,
//! sending what waits once the phone reaches the network, "Try again" and "Remove"
//! (`core::outbox` holds the rules and the file).
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! This wallet's own payments signed to send later live in core's offline record
//! (`xcr_wallet::offline`): core sends them by itself on each refresh, counts their tries, and is
//! asked to send or remove one when the person does, so core's record and the outbox never
//! disagree. Codes from other people are checked and sent with core's relay functions.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use xcr_primitives::{Address, Hash32};
use xcr_wallet::offline::{
    OfflineAction, OfflineCtx, RelayStatus, load_on_chain, offline_book_path, read_relay_code, run,
    submit_relay,
};

use super::{Paths, Shared, Worker, mutate, now_secs, read, toast};
use crate::core::net::Network;
use crate::core::outbox::{
    self, ItemState, Kept, MAX_TRIES, OutboxItem, Outcome, Round, Whose, keep, track_own,
};
use crate::core::state::Snapshot;

/// How long one send waits for the node, as core's own calls do.
const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// The poller asks for a round at most this often, so a slow round is never queued twice.
const MIN_GAP: Duration = Duration::from_secs(30);

/// What the outbox screens and the poller ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxCommand {
    /// Reads the outbox (and core's record of this wallet's own payments) into the snapshot.
    Load,
    /// Keeps someone's signed code to pass on, and sends it at once if the network answers.
    Keep { code: String },
    /// Sends everything that is due. The poller asks for this when the phone is online.
    Forward,
    /// Sends one item now, whatever its wait.
    SendNow(Hash32),
    /// Starts an item over after this phone stopped trying, or after a refusal.
    TryAgain(Hash32),
    /// Takes an item out of the outbox.
    Remove(Hash32),
}

impl OutboxCommand {
    /// What the snackbar says while it runs. The background round says nothing.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Keep { .. } => Some("Passing it on…"),
            Self::SendNow(_) | Self::TryAgain(_) => Some("Sending…"),
            Self::Load | Self::Forward | Self::Remove(_) => None,
        }
    }
}

/// The open wallet's outbox file, where its data goes ([`Paths::data`]): a decoy session's
/// outbox stays in its throwaway folder, and the app's folder never gains its file.
pub(super) fn path(paths: &Paths, state: &Shared) -> PathBuf {
    let st = read(state);
    outbox::outbox_path(&paths.data(), &st.address, st.network.tag())
}

/// Decides, on each poller tick, whether the outbox needs loading or a round of sending.
#[derive(Default)]
pub(super) struct Trigger {
    scope: Option<(Address, Network)>,
    was_online: bool,
    last: Option<Instant>,
}

impl Trigger {
    /// A new wallet or network loads its outbox. Coming back online sends what waits, once;
    /// while online, what falls due (its wait after a failed try is over) is sent too.
    pub(super) fn tick(&mut self, st: &Snapshot, now: u64) -> Option<OutboxCommand> {
        let scope = Some((st.address, st.network));
        if self.scope != scope {
            *self = Self {
                scope,
                ..Self::default()
            };
            return Some(OutboxCommand::Load);
        }
        let back = st.online && !self.was_online;
        self.was_online = st.online;
        if !st.online {
            return None;
        }
        let due = st.outbox.next_due().is_some_and(|t| t <= now)
            || st.offline.outbox.iter().any(|r| {
                r.status == RelayStatus::Waiting
                    && !st.outbox.items.iter().any(|i| i.tx_id == r.tx_id)
            });
        let quiet = self.last.is_none_or(|t| t.elapsed() >= MIN_GAP);
        if back || (due && quiet) {
            self.last = Some(Instant::now());
            return Some(OutboxCommand::Forward);
        }
        None
    }
}

/// The amount and recipient of an item, for a message.
fn what(st: &Snapshot, i: &OutboxItem) -> String {
    format!("{} to {}", st.show(i.amount), i.to.short_hex())
}

/// One message after a round: what the person most needs to know first (stopped trying, then
/// refused, then sent). A failed try that will be tried again says nothing unless asked for.
fn round_message(
    st: &Snapshot,
    items: &[OutboxItem],
    r: &Round,
    asked: bool,
) -> Option<(String, bool)> {
    if let Some(&i) = r.gave_up.first() {
        return Some((
            format!(
                "{} couldn't be sent: this phone tried {MAX_TRIES} times without reaching the network, so it stopped. Open Outbox to try again or remove it.",
                what(st, &items[i])
            ),
            false,
        ));
    }
    if let Some(&i) = r.refused.first() {
        let why = match &items[i].state {
            ItemState::Refused(m) => m.clone(),
            _ => String::new(),
        };
        return Some((
            format!("The network refused {}. {why}", what(st, &items[i])),
            false,
        ));
    }
    if let Some(&i) = r.held.first() {
        return Some((
            format!(
                "The network has {}, but holds it until the payer's allowance closes: the payer spent the same money twice.",
                what(st, &items[i])
            ),
            false,
        ));
    }
    match r.accepted.as_slice() {
        [] => {}
        [i] => {
            let it = &items[*i];
            let text = if it.state == (ItemState::Accepted { already: true }) {
                format!(
                    "{}: the network already had it, so nothing was sent twice.",
                    what(st, it)
                )
            } else {
                format!(
                    "Sent {} from your outbox. The network accepted it.",
                    what(st, it)
                )
            };
            return Some((text, true));
        }
        many => {
            return Some((
                format!(
                    "Sent {} payments from your outbox. The network accepted them.",
                    many.len()
                ),
                true,
            ));
        }
    }
    if let Some(&i) = r.pending.first() {
        // What happens next, and when: the network settles it at its next seal.
        return Some((
            format!(
                "Sent {}. It settles at the network's next seal; your outbox shows when.",
                what(st, &items[i])
            ),
            true,
        ));
    }
    if asked && r.unreachable {
        return Some((
            "Couldn't reach the network. It stays in your outbox and goes out by itself later."
                .to_owned(),
            false,
        ));
    }
    (asked && r.no_answer).then(|| {
        (
            "The network didn't answer about it. It stays in your outbox and goes out by itself later."
                .to_owned(),
            false,
        )
    })
}

impl Worker {
    pub(super) fn handle_outbox(&self, cmd: OutboxCommand) {
        // Background work while locked says nothing; what the person asked for says why.
        let Some(seed) = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes()) else {
            if cmd.busy_label().is_some() {
                self.fail("Unlock your wallet first.");
            }
            return;
        };
        match cmd {
            OutboxCommand::Load => {
                self.core_offline_view(&seed, false);
                self.sync_outbox(&seed);
            }
            OutboxCommand::Keep { code } => self.keep_code(&seed, &code),
            OutboxCommand::Forward => self.forward_round(&seed),
            OutboxCommand::SendNow(tx) => self.send_one_now(&seed, tx),
            OutboxCommand::TryAgain(tx) => {
                let Ok(mut items) = self.outbox_items(&seed) else {
                    return self.fail(UNREADABLE);
                };
                outbox::try_again(&mut items, &tx, now_secs());
                if self.store_outbox(&seed, &items).is_err() {
                    return;
                }
                // Core's record starts its own payment over only by sending it (it then waits
                // and goes out by itself if the network can't be reached).
                let in_core = items.iter().any(|i| i.tx_id == tx && i.in_core_record());
                if in_core || read(&self.state).online {
                    self.send_one_now(&seed, tx);
                } else {
                    self.ok("It goes out by itself when this phone is back online.");
                }
            }
            OutboxCommand::Remove(tx) => {
                let Ok(mut items) = self.outbox_items(&seed) else {
                    return self.fail(UNREADABLE);
                };
                let in_core = items.iter().any(|i| i.tx_id == tx && i.in_core_record());
                let mine = in_core
                    && items
                        .iter()
                        .any(|i| i.tx_id == tx && i.whose == Whose::Mine);
                // Core sends what its record holds by itself, so it is taken out there too
                // (and core never gives its payment lane to a new payment).
                if in_core
                    && let Err(e) = self.run_core(&seed, OfflineAction::RemoveRelayed { tx_id: tx })
                {
                    return self.fail(e);
                }
                if !outbox::remove(&mut items, &tx) || self.store_outbox(&seed, &items).is_err() {
                    return;
                }
                // Loss aversion: say plainly what removing does and doesn't undo.
                self.ok(if mine {
                    "Removed. This phone won't send it. It's still signed, so anyone you gave the code to can still send it; to stop it for good, cancel it in Offline, Send later."
                } else {
                    "Removed. This phone won't pass it on. Nothing of yours moved."
                });
            }
        }
    }

    /// The outbox as saved, or `Err` (and the view says so) if its file can't be read.
    fn outbox_items(&self, seed: &[u8; 32]) -> Result<Vec<OutboxItem>, outbox::Unreadable> {
        let res = outbox::load(&path(&self.paths, &self.state), seed);
        if res.is_err() {
            mutate(&self.state, |st| st.outbox.unreadable = true);
        }
        res
    }

    /// Saves the outbox and shows it.
    fn store_outbox(&self, seed: &[u8; 32], items: &[OutboxItem]) -> Result<(), ()> {
        let saved = outbox::save(&path(&self.paths, &self.state), seed, items);
        mutate(&self.state, |st| {
            st.outbox.items = items.to_vec();
            st.outbox.unreadable = false;
        });
        saved.map_err(|e| self.fail(format!("Couldn't save your outbox ({e}).")))
    }

    /// Reads core's record of offline payments into the snapshot. With `refresh` it also talks
    /// to the network (hands in received payments, checks what settled), as the Offline
    /// screen does; without, it only reads the record. Nothing happens for a wallet that never
    /// used offline payments.
    fn core_offline_view(&self, seed: &[u8; 32], refresh: bool) {
        let pin_wallet = self.handle_pin_wallet_path();
        let me = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), seed).0;
        let network = read(&self.state).network.tag();
        let dir = self.paths.data();
        if !offline_book_path(&dir, &me, network).exists() {
            return;
        }
        let node = self.endpoint();
        let ctx = OfflineCtx {
            seed: Some(*seed),
            node,
            dir: &dir,
            network,
            now_unix: now_secs(),
        };
        let mut view = read(&self.state).offline.clone();
        // A refresh also sends what is due from core's record; a load only reads it.
        let action = if refresh {
            OfflineAction::Refresh
        } else {
            OfflineAction::Load
        };
        let _ = run(action, &ctx, &mut view);
        if refresh && view.online {
            load_on_chain(node, &mut view);
        }
        mutate(&self.state, |st| st.offline = view);
    }

    /// Brings this wallet's own payments from core's record (already in the snapshot) into
    /// the outbox. Called after every offline action and before each round.
    pub(super) fn sync_outbox(&self, seed: &[u8; 32]) {
        let Ok(mut items) = self.outbox_items(seed) else {
            return;
        };
        let st = read(&self.state);
        if track_own(&mut items, &st.offline.outbox, &st.address) {
            let _ = self.store_outbox(seed, &items);
        } else {
            mutate(&self.state, |s| {
                s.outbox.items = items;
                s.outbox.unreadable = false;
            });
        }
    }

    /// Runs one action on core's offline record of the open wallet and shows the view it
    /// leaves.
    fn run_core(&self, seed: &[u8; 32], action: OfflineAction) -> Result<String, String> {
        let dir = self.paths.data();
        let ctx = OfflineCtx {
            seed: Some(*seed),
            node: self.endpoint(),
            dir: &dir,
            network: read(&self.state).network.tag(),
            now_unix: now_secs(),
        };
        let mut view = read(&self.state).offline.clone();
        let res = run(action, &ctx, &mut view);
        mutate(&self.state, |st| st.offline = view);
        res
    }

    /// One try to send an item.
    fn send(&self, seed: &[u8; 32], item: &OutboxItem) -> Outcome {
        if item.in_core_record() {
            // This wallet's own payment: core sends it from its record and notes the answer
            // (its count of tries starts over, as the person asked).
            let res = self.run_core(seed, OfflineAction::SendNow { tx_id: item.tx_id });
            let st = read(&self.state);
            let Some(r) = st.offline.outbox.iter().find(|r| r.tx_id == item.tx_id) else {
                return Outcome::Refused(res.err().unwrap_or_default());
            };
            return match &r.status {
                RelayStatus::Settled if res.is_ok_and(|m| m.contains("already")) => {
                    Outcome::AlreadyThere
                }
                RelayStatus::Settled => Outcome::Accepted,
                RelayStatus::Held => Outcome::Held,
                RelayStatus::Refused(m) => Outcome::Refused(m.clone()),
                RelayStatus::Cancelled => Outcome::Refused("It was cancelled.".into()),
                // Core counts a try only when the network wasn't reached or didn't answer;
                // a payment the network runs at its next seal waits without one.
                RelayStatus::Waiting if r.tries == 0 => Outcome::Pending,
                RelayStatus::Waiting | RelayStatus::GaveUp => Outcome::Unreachable,
            };
        }
        let r = match read_relay_code(&item.code) {
            Ok(r) => r,
            Err(e) => return Outcome::Refused(e),
        };
        // Core asks the network first where the payment stands (by its transaction, or for an
        // offline payment by its claim on the allowance), so one the network already has is
        // never sent again.
        submit_relay(self.endpoint(), &r, RPC_TIMEOUT).into()
    }

    /// The round the poller asks for: core's record is brought up to date with the network
    /// first (received payments handed in, what is due from its record sent, settled ones
    /// noticed), then each other due item is sent once.
    fn forward_round(&self, seed: &[u8; 32]) {
        let Ok(before) = self.outbox_items(seed) else {
            return;
        };
        self.core_offline_view(seed, true);
        self.sync_outbox(seed);
        let Ok(mut items) = self.outbox_items(seed) else {
            return;
        };
        let mut round = outbox::forward(&mut items, now_secs(), |i| self.send(seed, i));
        outbox::note_core_round(&before, &items, &mut round);
        if round == Round::default() || self.store_outbox(seed, &items).is_err() {
            return;
        }
        let st = read(&self.state);
        if let Some((text, ok)) = round_message(&st, &items, &round, false) {
            mutate(&self.state, |s| toast(s, text, ok));
        }
    }

    /// Sends one item now, because the person asked.
    fn send_one_now(&self, seed: &[u8; 32], tx: Hash32) {
        let Ok(mut items) = self.outbox_items(seed) else {
            return self.fail(UNREADABLE);
        };
        let Some(i) = items.iter().position(|i| i.tx_id == tx) else {
            return self.fail("That payment isn't in your outbox any more.");
        };
        let mut round = Round::default();
        let outcome = self.send(seed, &items[i]);
        outbox::record(&mut items, i, outcome, now_secs(), &mut round);
        // Core's word on its own payment (tries, next try) wins over the count here.
        let st = read(&self.state);
        track_own(&mut items, &st.offline.outbox, &st.address);
        if self.store_outbox(seed, &items).is_err() {
            return;
        }
        let st = read(&self.state);
        if let Some((text, ok)) = round_message(&st, &items, &round, true) {
            mutate(&self.state, |s| toast(s, text, ok));
        }
    }

    /// Keeps a code someone gave this phone to pass on, then sends it if the phone is online.
    fn keep_code(&self, seed: &[u8; 32], code: &str) {
        self.core_offline_view(seed, false);
        self.sync_outbox(seed);
        let Ok(mut items) = self.outbox_items(seed) else {
            return self.fail(UNREADABLE);
        };
        let me = read(&self.state).address;
        let i = match keep(&mut items, code, &me, now_secs()) {
            Err(e) => return self.fail(e),
            Ok(Kept::AlreadyHere(i)) => {
                let it = &items[i];
                let state = match &it.state {
                    ItemState::Accepted { .. } => "The network has it already.",
                    ItemState::Waiting => "It goes out by itself when this phone is online.",
                    _ => "See where it stands there.",
                };
                return self.ok(format!(
                    "{} is already in your outbox. {state}",
                    what(&read(&self.state), it)
                ));
            }
            Ok(Kept::New(i)) => i,
        };
        if self.store_outbox(seed, &items).is_err() {
            return;
        }
        if read(&self.state).online {
            return self.send_one_now(seed, items[i].tx_id);
        }
        // What happens next, and when (feedback after each action).
        self.ok(format!(
            "Kept {} in your outbox. This phone sends it by itself when it can reach the network. None of your money moves.",
            what(&read(&self.state), &items[i])
        ));
    }
}

const UNREADABLE: &str =
    "This phone's outbox file can't be read, so nothing in it was changed. Your money is safe.";

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(online: bool) -> Snapshot {
        Snapshot {
            online,
            address: Address::from_bytes([7; 32]),
            ..Snapshot::default()
        }
    }

    #[test]
    fn coming_back_online_sends_once_and_a_due_item_waits_its_gap() {
        let mut t = Trigger::default();
        assert_eq!(t.tick(&snap(false), 100), Some(OutboxCommand::Load));
        assert_eq!(t.tick(&snap(false), 104), None);
        // Back online: one round.
        assert_eq!(t.tick(&snap(true), 108), Some(OutboxCommand::Forward));
        // Still online, nothing due: quiet.
        assert_eq!(t.tick(&snap(true), 112), None);
        // Something due, but a round just ran: it waits for the gap.
        let mut due = snap(true);
        due.outbox.items.push(OutboxItem {
            whose: Whose::Theirs,
            tx_id: Hash32([1; 32]),
            from: Address::from_bytes([1; 32]),
            to: Address::from_bytes([2; 32]),
            amount: xcr_primitives::Amount::from_bits(5),
            offline_payment: false,
            kept_unix: 0,
            tries: 1,
            next_try_unix: 110,
            state: ItemState::Waiting,
            via: String::new(),
            code: String::new(),
        });
        assert_eq!(t.tick(&due, 116), None);
        // Offline and back again: another round at once.
        assert_eq!(t.tick(&snap(false), 120), None);
        assert_eq!(t.tick(&due, 124), Some(OutboxCommand::Forward));
        // Another wallet (the decoy, say): its own outbox is loaded first.
        let mut other = due.clone();
        other.address = Address::from_bytes([8; 32]);
        assert_eq!(t.tick(&other, 128), Some(OutboxCommand::Load));
    }
}
