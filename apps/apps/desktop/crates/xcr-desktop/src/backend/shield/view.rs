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

//! The snapshot's view of the scam shield and the co-pilot, where the wallet keeps their book,
//! and the background poller's pass that collects notes and requests to cancel.
//!
//! Says and does what Credits Mobile's does (`xcr-mobile`, `safety/shield/view.rs`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::EncryptedActivityLog;
use xcr_sdk::cosigner_cancel::copilot_key_code;
use xcr_sdk::recipient_shield::{
    CoPilotBook, CoPilotMemo, KnownParty, ShieldDecision, ShieldPolicy, network_window_limits,
};
use xcr_wallet::cosigner_cancel;
use xcr_wallet::recipient_shield::{self, WatchedStatus};

use super::super::snapshot::{
    ActiveNetworkMode, SharedUiState, mode_net_tag, mutate_state, read_state, set_toast,
};
use super::super::worker::now_secs;

/// The co-pilot the network holds for this wallet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Registered {
    /// Not asked yet, or the network couldn't be reached.
    #[default]
    Unknown,
    Nobody,
    /// Their code (`xcrcopilot1_…`).
    Code(String),
}

/// One payment the shield sent with a cancel window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedRow {
    pub send_id: Hash32,
    pub to: String,
    pub amount: Amount,
    pub cancel_until_unix: u64,
    /// The co-pilot has the whole note.
    pub told: bool,
    /// The co-pilot asked for it to be cancelled.
    pub asked: bool,
    pub cancelled: bool,
}

/// Someone this wallet looks after as their co-pilot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WardRow {
    pub name: String,
    pub address: Address,
}

/// One payment a person this wallet looks after is making.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchedRow {
    pub send_id: Hash32,
    /// Their name, once a node confirmed they made the payment.
    pub from: Option<String>,
    pub to: Option<Address>,
    pub amount: Amount,
    pub status: WatchedStatus,
    /// This wallet already asked them to cancel it.
    pub asked: bool,
    /// Both halves of the note arrived, so a request to cancel can be sent.
    pub whole: bool,
}

/// The snapshot's view of the shield, the co-pilot and the people this wallet looks after.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldView {
    /// The wallet this is the view of.
    pub owner: Address,
    /// Read from the wallet's book at least once.
    pub loaded: bool,
    /// The book can't be read. Core refuses every payment until it can.
    pub unreadable: bool,
    /// The settings in force.
    pub policy: ShieldPolicy,
    /// A looser setting that is waiting, and when it takes effect.
    pub pending: Option<(ShieldPolicy, u64)>,
    /// `(name, their private address)`.
    pub co_pilot: Option<(String, String)>,
    /// A change of co-pilot that is waiting: who it will be (`None` for nobody) and from when.
    pub pending_co_pilot: Option<(Option<String>, u64)>,
    pub trusted: Vec<KnownParty>,
    /// Everyone the wallet has paid or trusts, for the send review.
    pub known: Arc<Vec<KnownParty>>,
    /// Newest first.
    pub sends: Vec<ShieldedRow>,
    pub registered: Registered,
    /// A change on the network that is waiting: the code there will be and from when.
    pub registered_pending: Option<(Option<String>, u64)>,
    /// How long the network waits before a co-pilot is replaced or removed.
    pub register_delay_secs: u64,
    /// This wallet's own code, to give to someone who wants it as their co-pilot.
    pub my_code: String,
    pub wards: Vec<WardRow>,
    /// Newest first.
    pub watched: Vec<WatchedRow>,
    pub undo_code: Option<(Hash32, String)>,
    /// The shortest and longest cancel window the network takes.
    pub window_limits: (u64, u64),
}

impl Default for ShieldView {
    fn default() -> Self {
        Self {
            owner: Address::default(),
            loaded: false,
            unreadable: false,
            policy: ShieldPolicy::default(),
            pending: None,
            co_pilot: None,
            pending_co_pilot: None,
            trusted: Vec::new(),
            known: Arc::new(Vec::new()),
            sends: Vec::new(),
            registered: Registered::Unknown,
            registered_pending: None,
            register_delay_secs: 0,
            my_code: String::new(),
            wards: Vec::new(),
            watched: Vec::new(),
            undo_code: None,
            window_limits: (600, 86_400),
        }
    }
}

impl ShieldView {
    /// The settings in force at `now`: a waiting change counts once its time has come.
    pub fn policy_at(&self, now: u64) -> ShieldPolicy {
        match self.pending {
            Some((p, at)) if now >= at => p,
            _ => self.policy,
        }
    }

    /// What the shield will do with a payment of `amount` to `to`, as far as this computer can
    /// tell before the recipient is looked up. Core decides again when the payment is sent.
    pub fn preview(&self, to: &str, amount: Amount, now: u64) -> ShieldDecision {
        xcr_sdk::recipient_shield::decide(&self.policy_at(now), &[to], amount, &self.known, now)
    }

    /// Payments the co-pilot asked to cancel that still can be.
    pub fn open_requests(&self, now: u64) -> impl Iterator<Item = &ShieldedRow> {
        self.sends
            .iter()
            .filter(move |s| s.asked && !s.cancelled && now < s.cancel_until_unix)
    }

    /// Payments by people this wallet looks after that can still be cancelled.
    pub fn watched_open(&self) -> impl Iterator<Item = &WatchedRow> {
        self.watched
            .iter()
            .filter(|w| matches!(w.status, WatchedStatus::CanBeUndone { .. }))
    }
}

/// Where the wallet `address` keeps its shield and co-pilot book on `mode`'s network.
pub fn shield_book_path(dir: &Path, address: &Address, mode: ActiveNetworkMode) -> PathBuf {
    dir.join(format!(
        "shield-{}-{}.dat",
        address.short_hex(),
        mode_net_tag(mode)
    ))
}

/// The name core is given as "the wallet file" of this wallet: the notes of payments it
/// collected are kept beside it, where `recipient_shield::sync` and the guardian's watch read them.
pub(in crate::backend) fn notes_stub(
    dir: &Path,
    address: &Address,
    mode: ActiveNetworkMode,
) -> PathBuf {
    dir.join(format!(
        "notes-{}-{}.wallet",
        address.short_hex(),
        mode_net_tag(mode)
    ))
}

/// The log beside [`notes_stub`].
pub(in crate::backend) fn notes_log(stub: &Path) -> PathBuf {
    xcr_wallet::cli_sidecar_path(stub, "history")
}

/// True for the note of a payment that is a co-pilot's or a guardian's message, not money
/// someone chose to send.
pub fn is_protocol_note(memo: &str) -> bool {
    CoPilotMemo::parse(memo).is_some() || xcr_sdk::silent_sos::looks_like_sos_memo(memo)
}

/// Keeps the note of a payment the poller collected, if it is a co-pilot's or a guardian's
/// message: once collected, the network no longer holds it.
pub(in crate::backend) fn keep_note(stub: &Path, seed: &[u8; 32], memo: &str) {
    if is_protocol_note(memo) {
        EncryptedActivityLog::append_and_persist(
            &notes_log(stub),
            seed,
            "received",
            Amount::ZERO,
            "",
            memo,
        );
    }
}

/// Core's refusal of a payment the shield wants cancellable names command-line tools. This
/// says the same in the app's words. `None` for any other message.
pub fn plain_refusal(msg: &str) -> Option<String> {
    let at = msg.find("Your new-recipient shield stopped this payment: ")?;
    let rest = &msg[at + "Your new-recipient shield stopped this payment: ".len()..];
    let reason = rest.split(". It ").next().unwrap_or(rest);
    Some(format!(
        "Your scam shield stopped this payment: {reason}. With the shield on, a payment like \
         this can only leave from Send, to their @handle or public address, with a cancel \
         window. If someone is telling you to get around the shield, stop and talk to someone \
         you trust."
    ))
}

fn rows_from_book(book: &CoPilotBook, view: &mut ShieldView, now: u64) {
    view.loaded = true;
    view.unreadable = false;
    view.policy = book.policy_at(now);
    view.pending = book
        .pending
        .filter(|p| now < p.effective_unix)
        .map(|p| (p.policy, p.effective_unix));
    view.co_pilot = book
        .co_pilot_at(now)
        .map(|c| (c.name.clone(), c.stealth_uri.clone()));
    view.pending_co_pilot = book
        .pending_co_pilot
        .as_ref()
        .filter(|p| now < p.effective_unix)
        .map(|p| (p.next.as_ref().map(|c| c.name.clone()), p.effective_unix));
    view.trusted = book.trusted.clone();
    let known = book.known();
    if *view.known != known {
        view.known = Arc::new(known);
    }
    view.sends = book
        .shielded
        .iter()
        .rev()
        .take(30)
        .map(|s| ShieldedRow {
            send_id: s.send_id,
            to: s.to_text.clone(),
            amount: s.amount,
            cancel_until_unix: s.cancel_until_unix,
            told: s.note_parts_sent >= 2,
            asked: s.undo_requested_unix.is_some(),
            cancelled: s.cancelled_unix.is_some(),
        })
        .collect();
    view.wards = book
        .wards
        .iter()
        .map(|w| WardRow {
            name: w.name.clone(),
            address: w.address,
        })
        .collect();
    if view.wards.is_empty() {
        view.watched.clear();
    }
}

/// Re-reads the wallet's book into the snapshot. With `node`, also asks the network who is
/// registered as co-pilot and where the payments of the people looked after stand.
pub(in crate::backend) fn refresh(
    state: &SharedUiState,
    dir: &Path,
    seed: &[u8; 32],
    node: Option<SocketAddr>,
) {
    let st = read_state(state);
    let pin_wallet = dir.join("wallet.dat");
    let me = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), seed).0;
    if st.account_address != me {
        return;
    }
    let path = shield_book_path(dir, &me, st.active_mode);
    let now = now_secs();
    let mut view = if st.shield.owner == me {
        st.shield.clone()
    } else {
        ShieldView::default()
    };
    view.owner = me;
    view.window_limits = network_window_limits(st.active_mode.network());
    view.my_code = cosigner_cancel::my_copilot_key_code(seed);
    match recipient_shield::load_book(&path, seed) {
        Ok(book) => rows_from_book(&book, &mut view, now),
        Err(_) => {
            view.loaded = true;
            view.unreadable = true;
        }
    }
    if let Some(node) = node {
        if let Ok(c) = cosigner_cancel::copilot_status(&me, node) {
            view.registered = match &c.in_force {
                Some(key) => Registered::Code(copilot_key_code(key)),
                None => Registered::Nobody,
            };
            view.registered_pending =
                c.pending
                    .filter(|(_, at)| *at > c.now_unix)
                    .map(|(next, at)| {
                        // The node's clock, carried over to this computer's.
                        let left = at.saturating_sub(c.now_unix);
                        (
                            next.as_ref().map(copilot_key_code),
                            now.saturating_add(left),
                        )
                    });
            view.register_delay_secs = c.change_delay_secs;
        }
        if !view.wards.is_empty()
            && let Ok(watched) = recipient_shield::watched_sends(&path, seed, node)
        {
            view.watched = watched
                .into_iter()
                .take(30)
                .map(|w| WatchedRow {
                    send_id: w.note.send_id,
                    from: w.from,
                    to: w.note.recipient,
                    amount: w.note.amount,
                    status: w.status,
                    asked: w.note.undo_requested_unix.is_some(),
                    whole: w.note.undo_token.is_some(),
                })
                .collect();
        }
    }
    mutate_state(state, |s| {
        if s.account_address == me {
            s.shield = view;
        }
    });
}

/// The poller's pass: collects what reached this wallet as a co-pilot (notes about payments)
/// and as an owner (requests to cancel), and says so once. Does nothing, and asks the network
/// nothing, for a wallet that has no co-pilot and looks after nobody.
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
    let path = shield_book_path(dir, &me, st.active_mode);
    let Ok(book) = recipient_shield::load_book(&path, seed) else {
        return refresh(state, dir, seed, None);
    };
    let now = now_secs();
    let waiting_on_co_pilot = book.co_pilot.is_some()
        && book
            .shielded
            .iter()
            .any(|s| s.cancelled_unix.is_none() && now < s.cancel_until_unix);
    if book.wards.is_empty() && !waiting_on_co_pilot {
        if !st.shield.loaded {
            refresh(state, dir, seed, None);
        }
        return;
    }
    let stub = notes_stub(dir, &me, st.active_mode);
    let report = match recipient_shield::sync(&path, seed, Some(&stub), node) {
        Ok(report) => report,
        Err(why) => {
            mutate_state(state, |s| {
                if s.account_address == me {
                    set_toast(s, format!("Could not sync the scam shield: {why}"), false);
                }
            });
            return;
        }
    };
    refresh(state, dir, seed, Some(node));
    mutate_state(state, |s| {
        if s.account_address != me {
            return;
        }
        if report.new_undo_requests > 0 {
            set_toast(
                s,
                "Your co-pilot asks you to cancel a payment. Look under Security and recovery, Scam shield.",
                false,
            );
        } else if report.new_note_memos > 0 && s.shield.watched_open().next().is_some() {
            set_toast(
                s,
                "Someone you look after is making a payment to a new recipient. Look under Security and recovery, People I look after.",
                false,
            );
        }
    });
}
