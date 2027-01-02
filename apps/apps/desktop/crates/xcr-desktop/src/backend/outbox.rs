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

//! The outbox on the command thread: keeping a code someone gave this computer to pass on,
//! sending what waits once the app reaches the network, "Try again" and "Remove"
//! (`crate::outbox` holds the rules and the file). Said and done the same way as Credits
//! Mobile's outbox.
//!
//! A child of `backend`, so it uses the backend's own helpers. This wallet's own payments signed
//! to send later live in core's offline record (`xcr_wallet::offline`) and are sent through it, so
//! core's record and the outbox never disagree; codes from other people are checked and sent
//! with core's relay functions. Everything that writes either file runs on the command thread:
//! the poller only asks for a round ([`tick`]).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use xcr_primitives::{Address, Hash32};
use xcr_wallet::offline::{
    OfflineAction, OfflineCtx, RelayOutcome, RelayStatus, is_settled, load_on_chain,
    offline_book_path, read_relay_code, run, submit_relay,
};

use super::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UnlockedSeed, UserCommand, mutate_state,
    read_state, set_toast,
};
use crate::outbox::{
    self, ItemState, Kept, MAX_TRIES, OutboxItem, Outcome, Round, Unreadable, Whose, keep,
    track_own,
};

/// How long one send waits for the node, as core's own calls do.
const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// The poller asks for a round at most this often, so a slow round is never queued twice.
const MIN_GAP: Duration = Duration::from_secs(30);

const UNREADABLE: &str =
    "This computer's outbox file can't be read, so nothing in it was changed. Your money is safe.";

/// What the outbox card and the poller ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxCommand {
    /// Reads the outbox (and core's record of this wallet's own payments) into the snapshot.
    Load,
    /// Keeps someone's signed code to pass on, and sends it at once if the network answers.
    Keep { code: String },
    /// Sends everything that is due. The poller asks for this when the app is online.
    Forward,
    /// Sends one item now, whatever its wait.
    SendNow(Hash32),
    /// Starts an item over after the app stopped trying, or after a refusal.
    TryAgain(Hash32),
    /// Takes an item out of the outbox.
    Remove(Hash32),
}

impl OutboxCommand {
    /// Whether the person asked for it (so a locked wallet says why nothing happened).
    fn asked(&self) -> bool {
        !matches!(self, Self::Load | Self::Forward)
    }
}

fn network_label(mode: ActiveNetworkMode) -> &'static str {
    super::snapshot::mode_net_tag(mode)
}

fn now_unix() -> u64 {
    crate::kit::now_unix()
}

/// Decides, on each poller tick, whether the outbox needs loading or a round of sending.
#[derive(Default)]
pub(crate) struct Trigger {
    scope: Option<(Address, ActiveNetworkMode)>,
    was_online: bool,
    last: Option<Instant>,
}

impl Trigger {
    /// A new wallet or network loads its outbox. Coming back online sends what waits, once;
    /// while online, what falls due (its wait after a failed try is over) is sent too.
    pub(crate) fn tick(&mut self, st: &UiSnapshot, now: u64) -> Option<OutboxCommand> {
        if !st.initialized || st.locked {
            return None;
        }
        let scope = Some((st.account_address, st.active_mode));
        if self.scope != scope {
            *self = Self {
                scope,
                ..Self::default()
            };
            return Some(OutboxCommand::Load);
        }
        let online = st.node_online;
        let back = online && !self.was_online;
        self.was_online = online;
        if !online {
            return None;
        }
        let untracked = st.offline.outbox.iter().any(|r| {
            r.status == RelayStatus::Waiting && !st.outbox.items.iter().any(|i| i.tx_id == r.tx_id)
        });
        let due = st.outbox.next_due().is_some_and(|t| t <= now) || untracked;
        let quiet = self.last.is_none_or(|t| t.elapsed() >= MIN_GAP);
        if back || (due && quiet) {
            self.last = Some(Instant::now());
            return Some(OutboxCommand::Forward);
        }
        None
    }
}

/// Called by the poller thread after each tick: asks the command thread for what the outbox
/// needs, so its files are only ever written there.
pub(crate) fn tick(state: &SharedUiState, cmd_tx: &Sender<UserCommand>) {
    static TRIGGER: Mutex<Option<Trigger>> = Mutex::new(None);
    let mut t = TRIGGER.lock().unwrap();
    if let Some(c) = t
        .get_or_insert_with(Trigger::default)
        .tick(&read_state(state), now_unix())
    {
        let _ = cmd_tx.send(UserCommand::Outbox(c));
    }
}

/// What a command needs: where the open wallet's data goes (the decoy's throwaway folder while
/// it is open), the shared view, the seed and the node.
struct Ctx<'a> {
    dir: &'a Path,
    state: &'a SharedUiState,
    seed: [u8; 32],
    node: SocketAddr,
}

impl Ctx<'_> {
    fn path(&self) -> PathBuf {
        let st = read_state(self.state);
        outbox::outbox_path(self.dir, &st.account_address, network_label(st.active_mode))
    }

    fn toast(&self, msg: impl Into<String>, ok: bool) {
        mutate_state(self.state, |st| set_toast(st, msg, ok));
    }

    /// The outbox as saved, or `Err` (and the view says so) if its file can't be read.
    fn items(&self) -> Result<Vec<OutboxItem>, Unreadable> {
        let res = outbox::load(&self.path(), &self.seed);
        if res.is_err() {
            mutate_state(self.state, |st| st.outbox.unreadable = true);
        }
        res
    }

    /// Saves the outbox and shows it.
    fn store(&self, items: &[OutboxItem]) -> Result<(), ()> {
        let saved = outbox::save(&self.path(), &self.seed, items);
        mutate_state(self.state, |st| {
            st.outbox.items = items.to_vec();
            st.outbox.unreadable = false;
        });
        saved.map_err(|e| self.toast(format!("Couldn't save your outbox ({e})."), false))
    }

    fn offline_ctx(&self) -> OfflineCtx<'_> {
        OfflineCtx {
            seed: Some(self.seed),
            node: self.node,
            dir: self.dir,
            network: network_label(read_state(self.state).active_mode),
            now_unix: now_unix(),
        }
    }

    /// Reads core's record of offline payments into the snapshot. With `refresh` it also talks
    /// to the network (hands in received payments, checks what settled), as the offline card
    /// does; without, it only reads the record. Nothing happens for a wallet that never used
    /// offline payments.
    fn core_view(&self, refresh: bool) {
        let pin_wallet = self.dir.join("wallet.dat");
        let me = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), &self.seed).0;
        let network = network_label(read_state(self.state).active_mode);
        if !offline_book_path(self.dir, &me, network).exists() {
            return;
        }
        let mut view = read_state(self.state).offline.clone();
        // Core has no read-only "load" action. An empty code to pass on is refused before
        // any network call and still brings the view up to date from the record.
        let action = if refresh {
            OfflineAction::Refresh
        } else {
            OfflineAction::PassOn {
                code: String::new(),
            }
        };
        let _ = run(action, &self.offline_ctx(), &mut view);
        if refresh && view.online {
            load_on_chain(self.node, &mut view);
        }
        mutate_state(self.state, |st| st.offline = view);
    }

    /// Brings this wallet's own payments from core's record (already in the snapshot) into
    /// the outbox.
    fn sync(&self) {
        let Ok(mut items) = self.items() else {
            return;
        };
        let st = read_state(self.state);
        if track_own(&mut items, &st.offline.outbox, &st.account_address) {
            let _ = self.store(&items);
        } else {
            mutate_state(self.state, |s| {
                s.outbox.items = items;
                s.outbox.unreadable = false;
            });
        }
    }

    /// One try to send an item.
    fn send(&self, item: &OutboxItem) -> Outcome {
        if item.code.is_empty() {
            // This wallet's own payment: core sends it from its record and notes the answer.
            let mut view = read_state(self.state).offline.clone();
            let res = run(
                OfflineAction::SendNow { tx_id: item.tx_id },
                &self.offline_ctx(),
                &mut view,
            );
            let status = view
                .outbox
                .iter()
                .find(|r| r.tx_id == item.tx_id)
                .map(|r| r.status.clone());
            mutate_state(self.state, |st| st.offline = view);
            return match status {
                Some(RelayStatus::Settled) if res.is_ok_and(|m| m.contains("already")) => {
                    Outcome::AlreadyThere
                }
                Some(RelayStatus::Settled) => Outcome::Accepted,
                Some(RelayStatus::Refused(m)) => Outcome::Refused(m),
                Some(RelayStatus::Cancelled) => Outcome::Refused("It was cancelled.".into()),
                _ => Outcome::Unreachable,
            };
        }
        let r = match read_relay_code(&item.code) {
            Ok(r) => r,
            Err(e) => return Outcome::Refused(e),
        };
        // Dedupe by transaction id: one the network already has is never sent again.
        match is_settled(self.node, &r.tx_id) {
            None => return Outcome::Unreachable,
            Some(true) => return Outcome::AlreadyThere,
            Some(false) => {}
        }
        match submit_relay(self.node, &r, RPC_TIMEOUT) {
            RelayOutcome::Accepted { .. } | RelayOutcome::Held { .. } => Outcome::Accepted,
            RelayOutcome::AlreadySettled { .. } => Outcome::AlreadyThere,
            RelayOutcome::Refused { message, .. } if message.contains("already settled") => {
                Outcome::AlreadyThere
            }
            RelayOutcome::Refused { message, .. } => Outcome::Refused(message),
            RelayOutcome::Pending { .. }
            | RelayOutcome::Unreachable { .. }
            | RelayOutcome::NoAnswer { .. } => Outcome::Unreachable,
        }
    }

    fn say(&self, items: &[OutboxItem], round: &Round, asked: bool) {
        let st = read_state(self.state);
        if let Some((text, ok)) = round_message(&st, items, round, asked) {
            self.toast(text, ok);
        }
    }

    /// The round the poller asks for: core's record is brought up to date with the network
    /// first (received payments handed in, settled ones noticed), then each due item is sent
    /// once.
    fn forward_round(&self) {
        self.core_view(true);
        self.sync();
        let Ok(mut items) = self.items() else {
            return;
        };
        let round = outbox::forward(&mut items, now_unix(), |i| self.send(i));
        if round == Round::default() || self.store(&items).is_err() {
            return;
        }
        self.say(&items, &round, false);
    }

    /// Sends one item now, because the person asked.
    fn send_one_now(&self, tx: Hash32) {
        let Ok(mut items) = self.items() else {
            return self.toast(UNREADABLE, false);
        };
        let Some(i) = items.iter().position(|i| i.tx_id == tx) else {
            return self.toast("That payment isn't in your outbox any more.", false);
        };
        let mut round = Round::default();
        let outcome = self.send(&items[i]);
        outbox::record(&mut items, i, outcome, now_unix(), &mut round);
        if self.store(&items).is_ok() {
            self.say(&items, &round, true);
        }
    }

    /// Keeps a code someone gave this computer to pass on, then sends it if the app is online.
    fn keep_code(&self, code: &str) {
        self.core_view(false);
        self.sync();
        let Ok(mut items) = self.items() else {
            return self.toast(UNREADABLE, false);
        };
        let me = read_state(self.state).account_address;
        let i = match keep(&mut items, code, &me, now_unix()) {
            Err(e) => return self.toast(e, false),
            Ok(Kept::AlreadyHere(i)) => {
                let it = &items[i];
                let state = match &it.state {
                    ItemState::Accepted { .. } => "The network has it already.",
                    ItemState::Waiting => "It goes out by itself when the app is online.",
                    _ => "See where it stands there.",
                };
                let text = format!(
                    "{} is already in your outbox. {state}",
                    what(&read_state(self.state), it)
                );
                return self.toast(text, true);
            }
            Ok(Kept::New(i)) => i,
        };
        if self.store(&items).is_err() {
            return;
        }
        if read_state(self.state).node_online {
            return self.send_one_now(items[i].tx_id);
        }
        // What happens next, and when (feedback after each action).
        let text = format!(
            "Kept {} in your outbox. The app sends it by itself when it can reach the network. None of your money moves.",
            what(&read_state(self.state), &items[i])
        );
        self.toast(text, true);
    }
}

/// The amount and recipient of an item, for a message.
fn what(st: &UiSnapshot, i: &OutboxItem) -> String {
    format!("{} to {}", st.display_amount(i.amount), i.to.short_hex())
}

/// One message after a round: what the person most needs to know first (stopped trying, then
/// refused, then sent). A failed try that will be tried again says nothing unless asked for.
fn round_message(
    st: &UiSnapshot,
    items: &[OutboxItem],
    r: &Round,
    asked: bool,
) -> Option<(String, bool)> {
    if let Some(&i) = r.gave_up.first() {
        return Some((
            format!(
                "{} couldn't be sent: the app tried {MAX_TRIES} times without reaching the network, so it stopped. Open the outbox on Node to try again or remove it.",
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
    (asked && r.unreachable).then(|| {
        (
            "Couldn't reach the network. It stays in your outbox and goes out by itself later."
                .to_owned(),
            false,
        )
    })
}

/// Runs an outbox command on the command thread. `dir` is where the open wallet's data goes.
pub(crate) fn handle(
    cmd: OutboxCommand,
    dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    node: SocketAddr,
) {
    let seed = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes());
    let Some(seed) = seed else {
        if cmd.asked() {
            mutate_state(state, |st| {
                set_toast(st, "Unlock your wallet first.", false)
            });
        }
        return;
    };
    let c = Ctx {
        dir,
        state,
        seed,
        node,
    };
    match cmd {
        OutboxCommand::Load => {
            c.core_view(false);
            c.sync();
        }
        OutboxCommand::Keep { code } => c.keep_code(&code),
        OutboxCommand::Forward => c.forward_round(),
        OutboxCommand::SendNow(tx) => c.send_one_now(tx),
        OutboxCommand::TryAgain(tx) => {
            let Ok(mut items) = c.items() else {
                return c.toast(UNREADABLE, false);
            };
            outbox::try_again(&mut items, &tx, now_unix());
            if c.store(&items).is_err() {
                return;
            }
            if read_state(state).node_online {
                c.send_one_now(tx);
            } else {
                c.toast("It goes out by itself when the app is back online.", true);
            }
        }
        OutboxCommand::Remove(tx) => {
            let Ok(mut items) = c.items() else {
                return c.toast(UNREADABLE, false);
            };
            let mine = items
                .iter()
                .any(|i| i.tx_id == tx && i.whose == Whose::Mine && i.code.is_empty());
            if !outbox::remove(&mut items, &tx) || c.store(&items).is_err() {
                return;
            }
            // Loss aversion: say plainly what removing does and doesn't undo.
            c.toast(
                if mine {
                    "Removed. The app won't send it. It's still signed, so anyone you gave the code to can still send it; to stop it for good, cancel it under Send later."
                } else {
                    "Removed. The app won't pass it on. Nothing of yours moved."
                },
                true,
            );
        }
    }
}

/// After an offline action: this wallet's payments to send later are listed in the outbox too.
pub(crate) fn sync_after_offline(
    dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    node: SocketAddr,
) {
    let seed = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes());
    if let Some(seed) = seed {
        Ctx {
            dir,
            state,
            seed,
            node,
        }
        .sync();
    }
}
