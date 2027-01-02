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

//! The outbox: signed payments waiting for a connection, sent by the computer itself once it
//! reaches the network.
//!
//! Two kinds of item:
//!
//! - **This wallet's own** payments signed to send later (core's relayed payments,
//!   `xcr_wallet::offline`). Core keeps their codes in the wallet's offline record; the outbox
//!   keeps how often this app tried to send each one, and whether the person removed it here.
//! - **Someone else's** signed code (`xcrrelay1_…` or `xcroffline1_…`) this computer was given to
//!   pass on. The code is kept here, in full, until the network has it.
//!
//! The file is per wallet and network, in the folder the open wallet's data goes to
//! (`safety_tab::data_dir`), so the wallet the duress PIN opens has its own outbox in its throwaway
//! folder. It is encrypted for the wallet's seed and written atomically.
//!
//! Sending is done once per item each time the app sees a working node, then with longer
//! and longer waits, and never more than [`MAX_TRIES`] times by itself: after that the item
//! says so and waits for the person ("Try again" or "Remove"). An item the network already has
//! is marked done, never sent twice.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use xcr_p2p::NodeRpcRequest;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::payment_receipts::{open_for_wallet, seal_for_wallet};
use xcr_sdk::{hex_decode_array, hex_encode};
use xcr_wallet::offline::{RelayStatus, RelayView, read_relay_code};

use crate::untrusted;

/// Tries the app makes by itself before it stops and asks the person.
pub const MAX_TRIES: u32 = 4;

/// How long to wait after the 1st, 2nd and 3rd failed try. Longer each time, so a computer on a
/// poor connection doesn't spend its battery and data on a node it can't reach.
const BACKOFF_SECS: [u64; 3] = [120, 600, 3_600];

/// What the file's key is for, so it can't be read as any other wallet file.
const PURPOSE: &str = "xcr-desktop outbox v1";

/// The first line of the file's plain text.
const HEADER: &str = "outbox1";

/// The longest reason from the network the app keeps and shows.
const REASON_CHARS: usize = 140;

/// Whose payment an item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// Signed by this wallet.
    Mine,
    /// Signed by someone else: this computer only passes it on.
    Theirs,
}

/// Where an item stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemState {
    /// Waiting to be sent: for a connection, or for its next try after a failed one.
    Waiting,
    /// The network has it. `already`: it was there before this app sent it (someone else
    /// passed it on first), so nothing was sent twice.
    Accepted { already: bool },
    /// The network refused it, with its reason in the app's words.
    Refused(String),
    /// This app tried [`MAX_TRIES`] times without reaching the network and stopped.
    GaveUp,
    /// This wallet cancelled it (its own payments only).
    Cancelled,
    /// The person removed this wallet's own payment from the outbox. Kept so it isn't listed
    /// again from core's record; never shown.
    Removed,
}

impl ItemState {
    fn tag(&self) -> String {
        match self {
            Self::Waiting => "waiting".into(),
            Self::Accepted { already: false } => "accepted".into(),
            Self::Accepted { already: true } => "already".into(),
            Self::Refused(_) => "refused".into(),
            Self::GaveUp => "gaveup".into(),
            Self::Cancelled => "cancelled".into(),
            Self::Removed => "removed".into(),
        }
    }

    fn from_tag(tag: &str, reason: &str) -> Option<Self> {
        Some(match tag {
            "waiting" => Self::Waiting,
            "accepted" => Self::Accepted { already: false },
            "already" => Self::Accepted { already: true },
            "refused" => Self::Refused(reason.to_owned()),
            "gaveup" => Self::GaveUp,
            "cancelled" => Self::Cancelled,
            "removed" => Self::Removed,
            _ => return None,
        })
    }

    /// Nothing more will happen to it.
    pub fn is_done(&self) -> bool {
        matches!(
            self,
            Self::Accepted { .. } | Self::Refused(_) | Self::Cancelled | Self::Removed
        )
    }
}

/// One payment in the outbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxItem {
    pub whose: Whose,
    pub tx_id: Hash32,
    pub from: Address,
    pub to: Address,
    pub amount: Amount,
    /// A payment made from an offline allowance (`xcroffline1_`), handed in rather than sent.
    pub offline_payment: bool,
    /// When it was put in the outbox.
    pub kept_unix: u64,
    /// Failed tries to reach the network since it was kept, or since "Try again".
    pub tries: u32,
    /// Not sent again before this time.
    pub next_try_unix: u64,
    pub state: ItemState,
    /// How it was also handed over by hand ("text message", "a nearby phone"), if the person
    /// said so (this wallet's own payments).
    pub via: String,
    /// The signed code. Empty for this wallet's own relayed payments, whose code core keeps.
    pub code: String,
}

impl OutboxItem {
    /// Due to be sent at `now`.
    pub fn is_due(&self, now: u64) -> bool {
        self.state == ItemState::Waiting && self.next_try_unix <= now
    }

    /// Listed for the person (removed ones are not).
    pub fn is_shown(&self) -> bool {
        self.state != ItemState::Removed
    }
}

/// What the outbox screens show. Plain data, cloned into each snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutboxView {
    /// Newest first.
    pub items: Vec<OutboxItem>,
    /// The outbox file exists but can't be read with this wallet's key: nothing new is kept
    /// in it, so nothing in it is overwritten.
    pub unreadable: bool,
}

impl OutboxView {
    /// The soonest time something is due, if anything is waiting.
    pub fn next_due(&self) -> Option<u64> {
        self.items
            .iter()
            .filter(|i| i.state == ItemState::Waiting)
            .map(|i| i.next_try_unix)
            .min()
    }

    pub fn shown(&self) -> impl Iterator<Item = &OutboxItem> {
        self.items.iter().filter(|i| i.is_shown())
    }

    /// Items waiting to be sent.
    pub fn waiting(&self) -> usize {
        self.shown()
            .filter(|i| i.state == ItemState::Waiting)
            .count()
    }

    /// Items this app stopped trying to send by itself.
    pub fn gave_up(&self) -> usize {
        self.shown()
            .filter(|i| i.state == ItemState::GaveUp)
            .count()
    }
}

/// The outbox file of one wallet on one network, under `dir` (the open wallet's data folder).
pub fn outbox_path(dir: &Path, wallet: &Address, network: &str) -> PathBuf {
    dir.join(format!("outbox-{}-{network}.dat", wallet.short_hex()))
}

/// The outbox file exists but isn't this wallet's, or was damaged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

/// Reads the outbox. A missing or empty file is an empty outbox.
pub fn load(path: &Path, seed: &[u8; 32]) -> Result<Vec<OutboxItem>, Unreadable> {
    let raw = match fs::read(path) {
        Ok(r) if r.is_empty() => return Ok(Vec::new()),
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(Unreadable),
    };
    let plain = open_for_wallet(seed, PURPOSE, &raw).ok_or(Unreadable)?;
    decode(&String::from_utf8(plain).map_err(|_| Unreadable)?).ok_or(Unreadable)
}

/// Writes the outbox to a temporary file and renames it over the old one, so a crash never
/// leaves half a file.
pub fn save(path: &Path, seed: &[u8; 32], items: &[OutboxItem]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        xcr_secrets::ensure_owner_only_dir(parent)?;
    }
    let sealed = seal_for_wallet(
        seed,
        PURPOSE,
        encode(items).as_bytes(),
        xcr_crypto::os_random_32(),
    );
    let tmp = path.with_extension("dat.tmp");
    fs::write(&tmp, sealed)?;
    fs::rename(&tmp, path)
}

/// One line per item, fields separated by tabs. Reasons are one plain line without tabs, and
/// codes are url-safe base64, so neither can break a line.
pub fn encode(items: &[OutboxItem]) -> String {
    let mut out = String::from(HEADER);
    for i in items {
        let reason = match &i.state {
            ItemState::Refused(r) => r.replace(['\t', '\n', '\r'], " "),
            _ => String::new(),
        };
        out.push('\n');
        out.push_str(
            &[
                match i.whose {
                    Whose::Mine => "mine".to_owned(),
                    Whose::Theirs => "theirs".to_owned(),
                },
                i.tx_id.to_hex(),
                hex_encode(i.from.as_bytes()),
                hex_encode(i.to.as_bytes()),
                i.amount.bits().to_string(),
                u8::from(i.offline_payment).to_string(),
                i.kept_unix.to_string(),
                i.tries.to_string(),
                i.next_try_unix.to_string(),
                i.state.tag(),
                reason,
                i.via.replace(['\t', '\n', '\r'], " "),
                i.code.clone(),
            ]
            .join("\t"),
        );
    }
    out
}

/// Reads what [`encode`] wrote. `None` if any line is damaged.
pub fn decode(text: &str) -> Option<Vec<OutboxItem>> {
    let mut lines = text.lines();
    if lines.next()? != HEADER {
        return None;
    }
    let mut items = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 13 {
            return None;
        }
        let whose = match f[0] {
            "mine" => Whose::Mine,
            "theirs" => Whose::Theirs,
            _ => return None,
        };
        items.push(OutboxItem {
            whose,
            tx_id: Hash32::from_bytes(hex_decode_array::<32>(f[1])?),
            from: Address::from_bytes(hex_decode_array::<32>(f[2])?),
            to: Address::from_bytes(hex_decode_array::<32>(f[3])?),
            amount: Amount::from_bits(f[4].parse().ok()?),
            offline_payment: f[5] == "1",
            kept_unix: f[6].parse().ok()?,
            tries: f[7].parse().ok()?,
            next_try_unix: f[8].parse().ok()?,
            state: ItemState::from_tag(f[9], f[10])?,
            via: f[11].to_owned(),
            code: f[12].to_owned(),
        });
    }
    Some(items)
}

/// What keeping a code did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kept {
    /// Added: the index of the new item.
    New(usize),
    /// The same payment is in the outbox already (by its transaction id).
    AlreadyHere(usize),
}

/// Keeps a signed code someone gave this computer to pass on. `me` is the open wallet. Checks the
/// code in full first (core's [`read_relay_code`]), so only complete, correctly signed payments
/// are kept, and one already here by its transaction id is not kept twice.
pub fn keep(
    items: &mut Vec<OutboxItem>,
    code: &str,
    me: &Address,
    now: u64,
) -> Result<Kept, String> {
    let code = code.trim();
    let r = read_relay_code(code)?;
    if let Some(i) = items.iter().position(|i| i.tx_id == r.tx_id) {
        return Ok(Kept::AlreadyHere(i));
    }
    items.insert(
        0,
        OutboxItem {
            whose: if r.from == *me {
                Whose::Mine
            } else {
                Whose::Theirs
            },
            tx_id: r.tx_id,
            from: r.from,
            to: r.to,
            amount: r.amount,
            offline_payment: matches!(r.request, NodeRpcRequest::ClaimOfflinePayment { .. }),
            kept_unix: now,
            tries: 0,
            next_try_unix: now,
            state: ItemState::Waiting,
            via: String::new(),
            code: code.to_owned(),
        },
    );
    Ok(Kept::New(0))
}

/// Brings this wallet's own relayed payments (core's record, `xcr_wallet::offline`) into the
/// outbox: new ones are listed as waiting, and what core learned (settled, refused, cancelled)
/// is copied over. Returns whether anything changed.
pub fn track_own(items: &mut Vec<OutboxItem>, own: &[RelayView], me: &Address) -> bool {
    let mut changed = false;
    // Core lists newest first; insert oldest first so the newest ends up on top.
    for r in own.iter().rev() {
        let from_core = match &r.status {
            RelayStatus::Waiting => None,
            RelayStatus::Settled | RelayStatus::Held => {
                Some(ItemState::Accepted { already: false })
            }
            RelayStatus::Refused(m) => Some(ItemState::Refused(plain_reason(m))),
            RelayStatus::Cancelled => Some(ItemState::Cancelled),
            RelayStatus::GaveUp => Some(ItemState::GaveUp),
        };
        match items.iter_mut().find(|i| i.tx_id == r.tx_id) {
            Some(i) => {
                if i.via != r.via {
                    i.via = r.via.clone();
                    changed = true;
                }
                // What the person removed stays removed; an answer this app already has
                // (e.g. "already on the network") is kept over core's plainer one.
                if let Some(s) = from_core
                    && i.state != ItemState::Removed
                    && !(i.state.is_done() && matches!(s, ItemState::Accepted { .. }))
                    && i.state != s
                {
                    i.state = s;
                    changed = true;
                }
            }
            None => {
                items.insert(
                    0,
                    OutboxItem {
                        whose: Whose::Mine,
                        tx_id: r.tx_id,
                        from: *me,
                        to: r.to,
                        amount: r.amount,
                        offline_payment: false,
                        kept_unix: r.made_unix,
                        tries: 0,
                        next_try_unix: r.made_unix,
                        state: from_core.unwrap_or(ItemState::Waiting),
                        via: r.via.clone(),
                        code: String::new(),
                    },
                );
                changed = true;
            }
        }
    }
    changed
}

/// What one try to send an item found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The network had it before this try: nothing was sent.
    AlreadyThere,
    Accepted,
    /// Refused, with the network's words.
    Refused(String),
    /// The network couldn't be reached.
    Unreachable,
}

/// What a round of sending did, for one short message afterwards.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Round {
    /// Items the network now has (including those it had already).
    pub accepted: Vec<usize>,
    pub refused: Vec<usize>,
    /// Items this app just stopped trying.
    pub gave_up: Vec<usize>,
    /// The network couldn't be reached; the rest waits for the next try.
    pub unreachable: bool,
}

/// Records the outcome of one try on item `i`.
pub fn record(items: &mut [OutboxItem], i: usize, outcome: Outcome, now: u64, round: &mut Round) {
    let it = &mut items[i];
    match outcome {
        Outcome::AlreadyThere => {
            it.state = ItemState::Accepted { already: true };
            round.accepted.push(i);
        }
        Outcome::Accepted => {
            it.state = ItemState::Accepted { already: false };
            round.accepted.push(i);
        }
        Outcome::Refused(m) => {
            it.state = ItemState::Refused(plain_reason(&m));
            round.refused.push(i);
        }
        Outcome::Unreachable => {
            it.tries += 1;
            round.unreachable = true;
            if it.tries >= MAX_TRIES {
                it.state = ItemState::GaveUp;
                round.gave_up.push(i);
            } else {
                let wait = BACKOFF_SECS[(it.tries as usize - 1).min(BACKOFF_SECS.len() - 1)];
                it.next_try_unix = now + wait;
            }
        }
    }
}

/// Sends every item due at `now`, once each, through `send`. Stops at the first try that
/// can't reach the network: the others weren't tried, so they don't count a failure.
pub fn forward(
    items: &mut [OutboxItem],
    now: u64,
    mut send: impl FnMut(&OutboxItem) -> Outcome,
) -> Round {
    let mut round = Round::default();
    for i in 0..items.len() {
        if !items[i].is_due(now) {
            continue;
        }
        let outcome = send(&items[i]);
        let stop = outcome == Outcome::Unreachable;
        record(items, i, outcome, now, &mut round);
        if stop {
            break;
        }
    }
    round
}

/// "Try again": the item waits to be sent at once, with a fresh count of tries.
pub fn try_again(items: &mut [OutboxItem], tx_id: &Hash32, now: u64) -> bool {
    match items.iter_mut().find(|i| i.tx_id == *tx_id) {
        Some(i) => {
            i.state = ItemState::Waiting;
            i.tries = 0;
            i.next_try_unix = now;
            true
        }
        None => false,
    }
}

/// "Remove": someone else's code is forgotten; this wallet's own payment stays in core's
/// record, so here it is only marked removed (never listed or sent from here again).
pub fn remove(items: &mut Vec<OutboxItem>, tx_id: &Hash32) -> bool {
    let Some(i) = items.iter().position(|i| i.tx_id == *tx_id) else {
        return false;
    };
    if items[i].whose == Whose::Mine && items[i].code.is_empty() {
        items[i].state = ItemState::Removed;
    } else {
        items.remove(i);
    }
    true
}

/// The network's reason for a refusal, in the app's words where it is a known one, otherwise
/// as one plain sentence (it comes from the network, so it is made safe to show first).
pub fn plain_reason(msg: &str) -> String {
    let m = msg.trim();
    let m = m.strip_prefix("rejected:").unwrap_or(m).trim();
    let low = m.to_ascii_lowercase();
    if low.contains("claim window has ended") {
        return "Too late: the time to hand in this offline payment has ended.".into();
    }
    if low.contains("lane") && (low.contains("used") || low.contains("sequence")) {
        return "It can never settle: another payment from the same wallet used its place.".into();
    }
    if low.contains("insufficient") || low.contains("not enough") {
        return "The payer's wallet doesn't hold enough for it.".into();
    }
    if low.contains("has no account yet") {
        return "The person paid has no account yet, so it must be handed in from their wallet."
            .into();
    }
    let shown = untrusted::shown(m, REASON_CHARS);
    let mut c = shown.chars();
    let mut s: String = match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => return "No reason given.".into(),
    };
    if !s.ends_with(['.', '!', '?', '…']) {
        s.push('.');
    }
    s
}
