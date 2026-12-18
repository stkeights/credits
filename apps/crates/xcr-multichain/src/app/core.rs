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

//! The engine's working half: everything that happens on its own thread. It is driven by
//! messages and a clock passed in, so tests run it step by step against scripted servers.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::Action;
use super::store::{self, Baseline, Pending, PendingState, Saved, Settings};
use super::view::{
    ChainView, Holding, Notice, PendingView, QuoteState, QuoteView, View, amount_text,
};
use crate::asset::{ChainId, ExternalAsset, Network};
use crate::fee_check::check_fee;
use crate::keys::{Branch, ExternalKeys};
use crate::ledger::Ledger;
use crate::net::transport::Body;
use crate::net::{NetError, Transport};
use crate::rates::{self, FIAT_CURRENCIES, Rate};
use crate::tax::TaxClock;
use crate::wallet::{
    self, ChainSnapshot, Ctx, Outcome, PollSchedule, Quote, ScanDepth, SendError, SendRequest,
    Sent, observe_received,
};

pub(crate) type Repaint = Arc<dyn Fn() + Send + Sync>;

/// What the engine's handle and its thread share.
pub(crate) struct Shared {
    pub view: Mutex<Arc<View>>,
    pub keys: Mutex<Option<Arc<ExternalKeys>>>,
    pub ledger: Mutex<Ledger>,
    /// Set to `true` on `Engine::lock()` to abort in-flight HTTP scans and prevent
    /// stale unlocked data from being published over the locked view.
    pub cancel: Mutex<Arc<AtomicBool>>,
    /// Monotonically incremented on `Engine::lock()` so queued unlocks from before
    /// a lock are ignored and stale worker sessions never republish.
    pub lock_epoch: AtomicU64,
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            view: Mutex::new(Arc::new(View::default())),
            keys: Mutex::new(None),
            ledger: Mutex::new(Ledger::default()),
            cancel: Mutex::new(Arc::new(AtomicBool::new(false))),
            lock_epoch: AtomicU64::new(0),
        }
    }
}

struct CancellableTransport<'a> {
    inner: &'a dyn Transport,
    cancel: &'a AtomicBool,
}

impl Transport for CancellableTransport<'_> {
    fn get(&self, url: &str) -> Result<Body, NetError> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(NetError::Unreachable("cancelled".into()));
        }
        self.inner.get(url)
    }

    fn post(&self, url: &str, content_type: &str, body: &[u8]) -> Result<Body, NetError> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(NetError::Unreachable("cancelled".into()));
        }
        self.inner.post(url, content_type, body)
    }

    fn pause(&self, seconds: u64) {
        if !self.cancel.load(Ordering::Acquire) {
            self.inner.pause(seconds);
        }
    }
}

pub(crate) enum Msg {
    Unlock {
        master_seed: Zeroizing<[u8; 32]>,
        network: Network,
        dir: PathBuf,
        lock_epoch: u64,
    },
    Lock,
    Foreground(bool),
    Act(Action),
}

/// Prices are fetched again after this long.
const RATE_REFRESH_SECS: u64 = 300;
/// A price older than this is not recorded as the value of a payment.
const RATE_FRESH_SECS: u64 = 600;
/// After a payment settles, the balances are not accounted for until a read made this long
/// after, so a server that has not caught up cannot make the old balance look like money
/// arriving.
const SETTLE_SECS: u64 = 60;
/// A balance last accounted for longer ago than this means the wallet was not watching, so
/// the moment something arrived (and its value then) is not known.
const WATCH_GAP_SECS: u64 = 900;
/// How long to look for a payment the network should have settled or dropped by then.
#[cfg(any(feature = "solana", feature = "xrpl"))]
const SHORT_LIVED_SECS: u64 = 180;
/// How long to look for a payment no server confirmed receiving.
const UNACKNOWLEDGED_SECS: u64 = 1800;

struct Session {
    keys: Arc<ExternalKeys>,
    master_seed: Zeroizing<[u8; 32]>,
    network: Network,
    dir: PathBuf,
    cancel: Arc<AtomicBool>,
    lock_epoch: u64,
    settings: Settings,
    saved: Saved,
    /// The history file could not be read or set aside, so it must not be overwritten.
    history_blocked: bool,
    chains: Vec<ChainId>,
    snapshots: BTreeMap<ChainId, ChainSnapshot>,
    errors: BTreeMap<ChainId, String>,
    /// Balances seen once below what was accounted for, waiting to be seen again.
    lower: BTreeMap<ChainId, Vec<(ExternalAsset, u128)>>,
    /// Chains whose addresses have had their full scan since unlock.
    scanned: BTreeSet<ChainId>,
    schedule: PollSchedule,
    rates: BTreeMap<&'static str, Rate>,
    rate_queue: VecDeque<ExternalAsset>,
    rates_due_unix: u64,
    quote: Option<(Quote, String)>,
    quote_state: QuoteState,
}

pub(crate) struct Core {
    transport: Arc<dyn Transport>,
    shared: Arc<Shared>,
    repaint: Repaint,
    foreground: bool,
    all_chains: bool,
    session: Option<Session>,
    notice: Option<Notice>,
    serial: u64,
}

/// What comparing fresh balances with those accounted for found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reconciled {
    /// Assets that rose, with the previous balance and the new one.
    pub received: Vec<(ExternalAsset, u128, u128)>,
    /// The balances to go by from now on.
    pub balances: Vec<(ExternalAsset, u128)>,
    /// Balances seen lower for the first time: not accepted until seen again.
    pub lower: Vec<(ExternalAsset, u128)>,
}

/// Compares `fresh` balances with the `expected` ones. A rise is money arriving, unless it is
/// within `tolerance` for that asset (a fee that came in under its estimate). A fall with no
/// payment of the wallet's own behind it is accepted only when the same lower balance was
/// seen on the previous read (`lower_seen`): public servers sit behind load balancers, and
/// one that is a block behind must not lower the balance only for the next read to count the
/// difference as a second arrival.
pub(crate) fn reconcile(
    expected: &[(ExternalAsset, u128)],
    fresh: &[(ExternalAsset, u128)],
    tolerance: &[(ExternalAsset, u128)],
    lower_seen: &[(ExternalAsset, u128)],
) -> Reconciled {
    let find = |list: &[(ExternalAsset, u128)], asset| {
        list.iter().find(|(a, _)| *a == asset).map(|(_, u)| *u)
    };
    let mut out = Reconciled::default();
    for &(asset, now) in fresh {
        let was = find(expected, asset).unwrap_or(0);
        if now > was {
            if now - was > find(tolerance, asset).unwrap_or(0) {
                out.received.push((asset, was, now));
            }
            out.balances.push((asset, now));
        } else if now < was && find(lower_seen, asset) != Some(now) {
            out.lower.push((asset, now));
            out.balances.push((asset, was));
        } else {
            out.balances.push((asset, now));
        }
    }
    out
}

impl Core {
    pub fn new(transport: Arc<dyn Transport>, shared: Arc<Shared>, repaint: Repaint) -> Self {
        Self {
            transport,
            shared,
            repaint,
            foreground: true,
            all_chains: false,
            session: None,
            notice: None,
            serial: 0,
        }
    }

    #[cfg(all(test, feature = "evm"))]
    pub(crate) fn new_prepared(
        transport: Arc<dyn Transport>,
        shared: Arc<Shared>,
        repaint: Repaint,
    ) -> Self {
        Self {
            all_chains: true,
            ..Self::new(transport, shared, repaint)
        }
    }

    pub fn handle(&mut self, msg: Msg, now: u64) {
        match msg {
            Msg::Unlock {
                master_seed,
                network,
                dir,
                lock_epoch,
            } => self.unlock(master_seed, network, dir, lock_epoch, now),
            Msg::Lock => self.lock(),
            Msg::Foreground(fg) => {
                self.foreground = fg;
                self.apply_pause(now);
            }
            Msg::Act(action) => self.act(action, now),
        }
        self.publish();
    }

    fn is_cancelled(&self) -> bool {
        self.session.as_ref().is_some_and(|s| {
            s.cancel.load(Ordering::Acquire)
                || s.lock_epoch != self.shared.lock_epoch.load(Ordering::Acquire)
        })
    }

    fn notify(&mut self, text: impl Into<String>, ok: bool) {
        self.serial += 1;
        self.notice = Some(Notice {
            text: text.into(),
            ok,
            serial: self.serial,
        });
    }

    fn lock(&mut self) {
        if let Some(s) = self.session.take() {
            s.cancel.store(true, Ordering::SeqCst);
        }
        *self.shared.keys.lock().unwrap() = None;
        *self.shared.ledger.lock().unwrap() = Ledger::default();
        *self.shared.view.lock().unwrap() = Arc::new(View::default());
    }

    fn unlock(
        &mut self,
        master_seed: Zeroizing<[u8; 32]>,
        network: Network,
        dir: PathBuf,
        lock_epoch: u64,
        now: u64,
    ) {
        self.lock();
        if lock_epoch != self.shared.lock_epoch.load(Ordering::SeqCst) {
            return;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        *self.shared.cancel.lock().unwrap() = Arc::clone(&cancel);
        if lock_epoch != self.shared.lock_epoch.load(Ordering::SeqCst) {
            cancel.store(true, Ordering::SeqCst);
            return;
        }
        let Ok(keys) = ExternalKeys::derive(&master_seed, network) else {
            self.notify(
                "The keys for other chains could not be made from this wallet.",
                false,
            );
            return;
        };
        let keys = Arc::new(keys);
        let settings = Settings::load(&dir);
        let history = store::history_path(&dir, network);
        let mut history_blocked = false;
        let ledger = match Ledger::load(&history, &master_seed) {
            Ok(ledger) => ledger,
            Err(_) => {
                // Never overwrite a history that will not open: it may be a tax record.
                let mut aside = history.clone().into_os_string();
                aside.push(format!(".unreadable-{now}"));
                history_blocked = fs::rename(&history, &aside).is_err();
                self.notify(
                    if history_blocked {
                        "The history of your Bitcoin and Litecoin could not be read. New payments \
                         will not be recorded until that file is moved away."
                    } else {
                        "The history of your Bitcoin and Litecoin could not be read. It was set \
                         aside and a new one started."
                    },
                    false,
                );
                Ledger::default()
            }
        };
        let saved = Saved::load(&store::state_path(&dir, network), &master_seed);
        let chains: Vec<ChainId> = ChainId::ALL
            .into_iter()
            .filter(|c| {
                (self.all_chains || c.offered_at_launch()) && c.native_asset().available_on(network)
            })
            .collect();
        if cancel.load(Ordering::Acquire)
            || lock_epoch != self.shared.lock_epoch.load(Ordering::SeqCst)
        {
            self.lock();
            return;
        }
        *self.shared.keys.lock().unwrap() = Some(Arc::clone(&keys));
        *self.shared.ledger.lock().unwrap() = ledger;
        self.session = Some(Session {
            keys,
            master_seed,
            network,
            dir,
            cancel,
            lock_epoch,
            settings,
            saved,
            history_blocked,
            schedule: PollSchedule::new(&chains, now),
            chains,
            snapshots: BTreeMap::new(),
            errors: BTreeMap::new(),
            lower: BTreeMap::new(),
            scanned: BTreeSet::new(),
            rates: BTreeMap::new(),
            rate_queue: VecDeque::new(),
            rates_due_unix: 0,
            quote: None,
            quote_state: QuoteState::None,
        });
        if self.is_cancelled() {
            self.lock();
            return;
        }
        self.apply_pause(now);
    }

    /// Polling runs only while other chains are turned on and the app is in front.
    fn apply_pause(&mut self, now: u64) {
        let foreground = self.foreground;
        if let Some(s) = &mut self.session {
            if foreground && s.settings.enabled {
                s.schedule.resume(now);
                s.rates_due_unix = 0;
            } else {
                s.schedule.pause();
            }
        }
    }

    fn save_settings(&mut self) {
        let failed = self
            .session
            .as_ref()
            .is_some_and(|s| s.settings.save(&s.dir).is_err());
        if failed {
            self.notify("That setting could not be saved on this device.", false);
        }
    }

    fn act(&mut self, action: Action, now: u64) {
        let Some(s) = &mut self.session else { return };
        match action {
            Action::SetEnabled(on) => {
                s.settings.enabled = on;
                self.save_settings();
                self.apply_pause(now);
            }
            Action::Refresh => {
                s.scanned.clear();
                for chain in s.chains.clone() {
                    s.schedule.poll_now(chain, now);
                }
                s.rates_due_unix = 0;
            }
            Action::Quote { request, memo } => self.quote(request, memo, now),
            Action::ConfirmSend => self.confirm_send(now),
            Action::DropQuote => {
                s.quote = None;
                s.quote_state = QuoteState::None;
            }
            Action::SetEndpoint { chain, url } => {
                let network = s.network;
                match s.settings.endpoints.set(chain, network, &url) {
                    Ok(()) => {
                        s.schedule.poll_now(chain, now);
                        s.scanned.remove(&chain);
                        self.save_settings();
                    }
                    Err(_) => self.notify(
                        "Use an address that starts with https:// (plain http:// only works \
                         for a server on this device or your own network).",
                        false,
                    ),
                }
            }
            Action::SetCurrency(code) => {
                if FIAT_CURRENCIES.contains(&code.as_str()) {
                    s.settings.currency = code;
                    s.rates.clear();
                    s.rates_due_unix = 0;
                    self.save_settings();
                }
            }
            Action::SetRateSource(source) => {
                if let rates::RateSource::Custom(url) = &source
                    && (!crate::net::transport::url_is_allowed(url)
                        || url.contains(['?', '#', '@']))
                {
                    self.notify(
                        "The price server's address must start with https:// and contain no query or fragment.",
                        false,
                    );
                    return;
                }
                s.settings.rate_source = source;
                s.rates.clear();
                s.rates_due_unix = 0;
                self.save_settings();
            }
            Action::SetTaxClock(clock) => {
                s.settings.tax_clock = clock;
                self.save_settings();
            }
            Action::ForgetPending { tx_id } => {
                let Some(i) = s.saved.pending.iter().position(|p| p.tx_id == tx_id) else {
                    return;
                };
                let p = s.saved.pending.remove(i);
                let chain = p.asset.chain();
                self.shared
                    .ledger
                    .lock()
                    .unwrap()
                    .remove_sent(chain.slug(), &p.tx_id);
                // Whatever the chain shows next is taken as it is, with nothing counted as
                // arriving: the payment may or may not have gone through.
                s.saved.baselines.remove(&chain);
                s.lower.remove(&chain);
                s.schedule.poll_now(chain, now);
                self.save_history();
                self.save_state();
            }
        }
    }

    fn save_state(&mut self) {
        let failed = self.session.as_ref().is_some_and(|s| {
            s.saved
                .save(&store::state_path(&s.dir, s.network), &s.master_seed)
                .is_err()
        });
        if failed {
            self.notify("The wallet could not save to this device's storage.", false);
        }
    }

    fn save_history(&mut self) {
        let Some(s) = &self.session else { return };
        if s.history_blocked {
            return;
        }
        let failed = self
            .shared
            .ledger
            .lock()
            .unwrap()
            .save(&store::history_path(&s.dir, s.network), &s.master_seed)
            .is_err();
        if failed {
            self.notify(
                "The history of your Bitcoin and Litecoin could not be saved to this device.",
                false,
            );
        }
    }

    /// One step of background work: at most one price and one chain, so messages from the
    /// app are never kept waiting behind a long round of requests.
    pub fn tick(&mut self, now: u64) {
        let foreground = self.foreground;
        let Some(s) = &mut self.session else { return };
        if !foreground || !s.settings.enabled {
            return;
        }
        let mut changed = false;
        // Test coins are worth nothing, so they are never priced: no value beside a balance
        // and none in the history.
        if s.network == Network::Mainnet && s.rates_due_unix <= now {
            s.rates_due_unix = now + RATE_REFRESH_SECS;
            let mut seen = BTreeSet::new();
            for snapshot in s.snapshots.values() {
                for &(asset, units) in &snapshot.balances {
                    if units > 0 && seen.insert(asset.ticker()) {
                        s.rate_queue.push_back(asset);
                    }
                }
            }
        }
        if let Some(asset) = s.rate_queue.pop_front() {
            self.fetch_rate(asset, now);
            changed = true;
        }
        let due = self
            .session
            .as_ref()
            .and_then(|s| s.schedule.due(now, 1).first().copied());
        if let Some(chain) = due {
            self.poll_chain(chain, now);
            changed = true;
        }
        if changed {
            self.publish();
        }
    }

    fn fetch_rate(&mut self, asset: ExternalAsset, now: u64) {
        if self.is_cancelled() {
            return;
        }
        let Some(s) = &mut self.session else { return };
        if s.network != Network::Mainnet {
            return;
        }
        let transport = CancellableTransport {
            inner: self.transport.as_ref(),
            cancel: &s.cancel,
        };
        let fetched = rates::fetch(
            &transport,
            &s.settings.rate_source,
            asset,
            &s.settings.currency,
            now,
        );
        if s.cancel.load(Ordering::Acquire) {
            return;
        }
        match fetched {
            Ok(Some(rate)) => {
                s.rates.insert(asset.ticker(), rate);
            }
            // A price that cannot be refreshed is dropped once stale rather than shown as
            // current.
            Ok(None) | Err(_) => {
                if s.rates
                    .get(asset.ticker())
                    .is_some_and(|r| r.is_stale(now, RATE_FRESH_SECS))
                {
                    s.rates.remove(asset.ticker());
                }
            }
        }
    }

    /// Checks the chain's payments in flight, reads its balances and accounts for what
    /// changed.
    pub(crate) fn poll_chain(&mut self, chain: ChainId, now: u64) {
        if self.is_cancelled() {
            return;
        }
        self.settle_pending(chain, now);
        if self.is_cancelled() {
            return;
        }
        let Some(s) = &mut self.session else { return };
        let transport = CancellableTransport {
            inner: self.transport.as_ref(),
            cancel: &s.cancel,
        };
        let ctx = Ctx {
            transport: &transport,
            endpoints: &s.settings.endpoints,
            network: s.network,
        };
        let deep = !s.scanned.contains(&chain);
        let depth = if deep {
            ScanDepth::Deep
        } else {
            ScanDepth::Light
        };
        let previous = s.snapshots.get(&chain).and_then(|x| x.account.as_ref());
        let fresh = match wallet::refresh_with_cancel(
            ctx,
            &s.keys,
            chain,
            depth,
            previous,
            now,
            Some(&s.cancel),
        ) {
            Ok(fresh) => fresh,
            Err(e) => {
                if s.cancel.load(Ordering::Acquire) {
                    return;
                }
                s.schedule.failed(chain, &e, now);
                s.errors.insert(chain, e.to_string());
                return;
            }
        };
        if s.cancel.load(Ordering::Acquire) {
            return;
        }
        s.schedule.succeeded(chain, now);
        s.errors.remove(&chain);
        s.scanned.insert(chain);
        s.snapshots.insert(chain, fresh.clone());
        self.account_for(chain, &fresh, now);
    }

    /// Looks up each waiting payment on `chain`.
    fn settle_pending(&mut self, chain: ChainId, now: u64) {
        if self.is_cancelled() {
            return;
        }
        let Some(s) = &mut self.session else { return };
        let transport = CancellableTransport {
            inner: self.transport.as_ref(),
            cancel: &s.cancel,
        };
        let ctx = Ctx {
            transport: &transport,
            endpoints: &s.settings.endpoints,
            network: s.network,
        };
        let mut notices = Vec::new();
        let mut changed = false;
        let mut i = 0;
        while i < s.saved.pending.len() {
            let p = &mut s.saved.pending[i];
            i += 1;
            if p.asset.chain() != chain || p.state != PendingState::Waiting {
                continue;
            }
            let what = amount_text(p.asset, p.amount);
            match wallet::outcome(ctx, chain, &p.tx_id) {
                Ok(Outcome::Confirmed) => {
                    p.state = PendingState::Settled {
                        confirmed: true,
                        at_unix: now,
                    };
                    notices.push((format!("Your payment of {what} is confirmed."), true));
                    changed = true;
                }
                Ok(Outcome::Failed(why)) => {
                    p.state = PendingState::Settled {
                        confirmed: false,
                        at_unix: now,
                    };
                    self.shared
                        .ledger
                        .lock()
                        .unwrap()
                        .mark_failed(chain.slug(), &p.tx_id);
                    notices.push((
                        format!(
                            "Your payment of {what} failed on the network ({why}). Nothing \
                             was sent, but the network kept its fee."
                        ),
                        false,
                    ));
                    changed = true;
                }
                Ok(Outcome::Pending) if p.give_up_unix != 0 && now > p.give_up_unix => {
                    self.shared
                        .ledger
                        .lock()
                        .unwrap()
                        .remove_sent(chain.slug(), &p.tx_id);
                    notices.push((
                        format!(
                            "Your payment of {what} did not reach the network. Nothing was \
                             sent and nothing was charged."
                        ),
                        false,
                    ));
                    i -= 1;
                    s.saved.pending.remove(i);
                    changed = true;
                }
                Ok(Outcome::Pending) | Err(_) => {}
            }
        }
        if changed {
            self.save_history();
            self.save_state();
        }
        for (text, ok) in notices {
            self.notify(text, ok);
        }
    }

    /// Brings the balances the wallet goes by up to `fresh`, recording what arrived.
    fn account_for(&mut self, chain: ChainId, fresh: &ChainSnapshot, now: u64) {
        let Some(s) = &mut self.session else { return };
        let on_chain = |p: &Pending| p.asset.chain() == chain;
        if s.saved
            .pending
            .iter()
            .any(|p| on_chain(p) && p.state == PendingState::Waiting)
        {
            return;
        }
        let last_settled = s
            .saved
            .pending
            .iter()
            .filter(|p| on_chain(p))
            .filter_map(|p| match p.state {
                PendingState::Settled { at_unix, .. } => Some(at_unix),
                PendingState::Waiting => None,
            })
            .max();
        if last_settled.is_some_and(|at| now < at + SETTLE_SECS) {
            return;
        }
        // Coins still waiting for their first confirmation are not counted yet: an
        // unconfirmed payment can still be withdrawn by its sender.
        let native = chain.native_asset();
        let balances: Vec<(ExternalAsset, u128)> = fresh
            .balances
            .iter()
            .map(|&(a, u)| {
                if a == native {
                    (a, u.saturating_sub(fresh.unconfirmed))
                } else {
                    (a, u)
                }
            })
            .collect();
        let (next_receive, next_change) = fresh
            .account
            .as_ref()
            .map_or((0, 0), |a| (a.next_receive, a.next_change));

        let Some(baseline) = s.saved.baselines.get(&chain).cloned() else {
            // The first sight of this chain: what is there was not received just now.
            s.saved.pending.retain(|p| !on_chain(p));
            s.saved.baselines.insert(
                chain,
                Baseline {
                    balances,
                    seen_unix: now,
                    next_receive,
                    next_change,
                },
            );
            self.save_state();
            return;
        };

        // What the wallet's own settled payments took out, and how far a fee may have come in
        // under its estimate.
        let mut expected = baseline.balances.clone();
        let mut tolerance: Vec<(ExternalAsset, u128)> = Vec::new();
        let take = |list: &mut Vec<(ExternalAsset, u128)>, asset, units: u128| {
            if let Some(slot) = list.iter_mut().find(|(a, _)| *a == asset) {
                slot.1 = slot.1.saturating_sub(units);
            }
        };
        for p in s.saved.pending.iter().filter(|p| on_chain(p)) {
            if matches!(
                p.state,
                PendingState::Settled {
                    confirmed: true,
                    ..
                }
            ) {
                take(&mut expected, p.asset, p.amount);
            }
            take(&mut expected, p.fee_asset, p.fee);
            match tolerance.iter_mut().find(|(a, _)| *a == p.fee_asset) {
                Some(slot) => slot.1 = slot.1.saturating_add(p.fee),
                None => tolerance.push((p.fee_asset, p.fee)),
            }
        }
        let lower_seen = s.lower.remove(&chain).unwrap_or_default();
        let result = reconcile(&expected, &balances, &tolerance, &lower_seen);
        if !result.lower.is_empty() {
            s.lower.insert(chain, result.lower.clone());
        }

        let watched = now.saturating_sub(baseline.seen_unix) <= WATCH_GAP_SECS;
        let mut entries = Vec::new();
        for &(asset, was, is) in &result.received {
            let mut before = fresh.clone();
            before.balances = vec![(asset, was)];
            let mut after = fresh.clone();
            after.balances = vec![(asset, is)];
            after.fetched_unix = now;
            let rates = &s.rates;
            let mut made = observe_received(&before, &after, |a| {
                rates
                    .get(a.ticker())
                    .filter(|r| watched && !r.is_stale(now, RATE_FRESH_SECS))
                    .cloned()
            });
            if !watched {
                let (y, mo, d, ..) = TaxClock::Utc.local(baseline.seen_unix);
                for e in &mut made {
                    e.memo = format!(
                        "{}. Arrived while the wallet was not open, some time after \
                         {y:04}-{mo:02}-{d:02} UTC, so its value on arrival was not recorded.",
                        e.memo
                    );
                }
            }
            entries.extend(made);
        }
        let received: Vec<String> = result
            .received
            .iter()
            .map(|&(asset, was, is)| amount_text(asset, is - was))
            .collect();

        s.saved.pending.retain(|p| !on_chain(p));
        s.saved.baselines.insert(
            chain,
            Baseline {
                balances: result.balances,
                seen_unix: now,
                next_receive,
                next_change,
            },
        );
        if !entries.is_empty() {
            let mut ledger = self.shared.ledger.lock().unwrap();
            for e in entries {
                let _ = ledger.push(e);
            }
        }
        if !received.is_empty() {
            self.save_history();
            self.notify(format!("Received {}", received.join(" and ")), true);
        }
        self.save_state();
    }

    fn fresh_rate(&self, asset: ExternalAsset, now: u64) -> Option<Rate> {
        self.session
            .as_ref()?
            .rates
            .get(asset.ticker())
            .filter(|r| !r.is_stale(now, RATE_FRESH_SECS))
            .cloned()
    }

    fn quote(&mut self, request: SendRequest, memo: String, now: u64) {
        let Some(s) = &mut self.session else { return };
        s.quote = None;
        if !s.settings.enabled {
            s.quote_state = QuoteState::Failed("Turn on Bitcoin and Litecoin first.".into());
            return;
        }
        let chain = request.asset.chain();
        if s.saved
            .pending
            .iter()
            .any(|p| p.asset.chain() == chain && p.state == PendingState::Waiting)
        {
            s.quote_state = QuoteState::Failed(format!(
                "Your last payment on {} is still confirming. Wait for it before sending \
                 again.",
                chain.display_name(s.network)
            ));
            return;
        }
        s.quote_state = QuoteState::Working;
        self.publish();

        // Fresh prices for the payment and its fee, so the review shows today's value.
        // Test coins are worth nothing, so they are never priced.
        if self
            .session
            .as_ref()
            .is_some_and(|s| s.network == Network::Mainnet)
        {
            for asset in [request.asset, chain.native_asset()] {
                if self.fresh_rate(asset, now).is_none() {
                    self.fetch_rate(asset, now);
                }
            }
        }
        if self.is_cancelled() {
            return;
        }
        // Bitcoin and Litecoin need the account's coins before a payment can be planned.
        let needs_coins = matches!(chain, ChainId::Bitcoin | ChainId::Litecoin);
        if needs_coins
            && self
                .session
                .as_ref()
                .is_some_and(|s| !s.snapshots.contains_key(&chain))
        {
            self.poll_chain(chain, now);
        }
        if self.is_cancelled() {
            return;
        }
        let Some(s) = &mut self.session else { return };
        if needs_coins && !s.snapshots.contains_key(&chain) {
            let why = s.errors.get(&chain).cloned().unwrap_or_default();
            s.quote_state = QuoteState::Failed(format!("Your balance could not be read: {why}."));
            return;
        }
        let transport = CancellableTransport {
            inner: self.transport.as_ref(),
            cancel: &s.cancel,
        };
        let ctx = Ctx {
            transport: &transport,
            endpoints: &s.settings.endpoints,
            network: s.network,
        };
        let account = s.snapshots.get(&chain).and_then(|x| x.account.as_ref());
        let quoted = if self.all_chains {
            wallet::quote_prepared(ctx, &s.keys, account, &request, now)
        } else {
            wallet::quote(ctx, &s.keys, account, &request, now)
        };
        match quoted {
            Err(e) => s.quote_state = QuoteState::Failed(e.to_string()),
            Ok(quote) => {
                let cents = |asset: ExternalAsset, units: u128| {
                    s.rates
                        .get(asset.ticker())
                        .filter(|r| !r.is_stale(now, RATE_FRESH_SECS))
                        .and_then(|r| r.value_cents(units, asset.decimals()))
                };
                let extra = quote.extra_cost.map_or(0, |(units, _)| units);
                let amount_cents = cents(quote.asset, quote.amount);
                let fee_cents = cents(quote.fee_asset, quote.fee.saturating_add(extra));
                let fee_warning = amount_cents
                    .zip(fee_cents)
                    .and_then(|(a, f)| check_fee(a, f).warning(&s.settings.currency));
                s.quote_state = QuoteState::Ready(Box::new(QuoteView {
                    quote: quote.clone(),
                    memo: memo.clone(),
                    amount_cents,
                    fee_cents,
                    fee_warning,
                }));
                s.quote = Some((quote, memo));
            }
        }
    }

    fn confirm_send(&mut self, now: u64) {
        let Some(s) = &mut self.session else { return };
        let Some((quote, memo)) = s.quote.take() else {
            return;
        };
        if now > quote.expires_unix {
            s.quote_state = QuoteState::Failed(
                "The fee check has run out. Check the payment again before sending.".into(),
            );
            return;
        }
        s.quote_state = QuoteState::Sending;
        self.publish();
        if self.is_cancelled() {
            return;
        }
        let Some(s) = &mut self.session else { return };
        let transport = CancellableTransport {
            inner: self.transport.as_ref(),
            cancel: &s.cancel,
        };
        let ctx = Ctx {
            transport: &transport,
            endpoints: &s.settings.endpoints,
            network: s.network,
        };
        let sent_res = if self.all_chains {
            wallet::send_prepared(ctx, &s.keys, &quote)
        } else {
            wallet::send(ctx, &s.keys, &quote)
        };
        let (sent, unacknowledged) = match sent_res {
            Ok(sent) => (sent, false),
            Err(SendError::Unconfirmed { sent, .. }) => (sent, true),
            Err(e) => {
                s.quote_state = QuoteState::Failed(e.to_string());
                return;
            }
        };
        // What left the fee asset: the fee and any one-off cost, such as opening the
        // recipient's token account.
        let extra = quote.extra_cost.map_or(0, |(units, _)| units);
        let sent = Sent {
            fee: sent.fee.saturating_add(extra),
            ..sent
        };
        let chain = quote.asset.chain();
        let give_up_unix = {
            #[cfg(feature = "solana")]
            if chain == ChainId::Solana {
                now + SHORT_LIVED_SECS
            } else {
                #[cfg(feature = "xrpl")]
                if chain == ChainId::Xrpl {
                    now + SHORT_LIVED_SECS
                } else if unacknowledged {
                    now + UNACKNOWLEDGED_SECS
                } else {
                    0
                }
                #[cfg(not(feature = "xrpl"))]
                if unacknowledged {
                    now + UNACKNOWLEDGED_SECS
                } else {
                    0
                }
            }
            #[cfg(all(not(feature = "solana"), feature = "xrpl"))]
            if chain == ChainId::Xrpl {
                now + SHORT_LIVED_SECS
            } else if unacknowledged {
                now + UNACKNOWLEDGED_SECS
            } else {
                0
            }
            #[cfg(not(any(feature = "solana", feature = "xrpl")))]
            if unacknowledged {
                now + UNACKNOWLEDGED_SECS
            } else {
                0
            }
        };
        s.saved.pending.push(Pending {
            asset: quote.asset,
            amount: quote.amount,
            fee_asset: quote.fee_asset,
            fee: sent.fee,
            recipient: quote.recipient.clone(),
            tx_id: sent.tx_id.clone(),
            sent_unix: now,
            unacknowledged,
            give_up_unix,
            state: PendingState::Waiting,
        });
        s.quote_state = QuoteState::None;
        s.schedule.poll_now(chain, now);
        let entry = wallet::sent_entry(
            &quote,
            &sent,
            now,
            self.fresh_rate(quote.asset, now).as_ref(),
            self.fresh_rate(quote.fee_asset, now).as_ref(),
            &memo,
        );
        let _ = self.shared.ledger.lock().unwrap().push(entry);
        // The payment is on record before anything else happens, so closing the app now
        // cannot lose it.
        self.save_history();
        self.save_state();
        let what = amount_text(quote.asset, quote.amount);
        if unacknowledged {
            self.notify(
                format!(
                    "The network did not confirm receiving your payment of {what}. It may \
                     still go through. The wallet is checking; do not send it again yet."
                ),
                false,
            );
        } else {
            self.notify(format!("Sent {what}. Waiting for it to confirm."), true);
        }
    }

    pub(crate) fn publish(&self) {
        if self.is_cancelled() {
            return;
        }
        let view = match &self.session {
            None => View {
                notice: self.notice.clone(),
                ..View::default()
            },
            Some(s) => {
                let holdings = ExternalAsset::ALL
                    .into_iter()
                    .filter(|a| {
                        (self.all_chains || a.offered_at_launch()) && a.available_on(s.network)
                    })
                    .map(|asset| {
                        let units = s.snapshots.get(&asset.chain()).map(|x| x.balance(asset));
                        let cents = units.and_then(|u| {
                            s.rates
                                .get(asset.ticker())
                                .and_then(|r| r.value_cents(u, asset.decimals()))
                        });
                        Holding {
                            asset,
                            units,
                            cents,
                        }
                    })
                    .collect();
                let chains = s
                    .chains
                    .iter()
                    .map(|&chain| {
                        let snapshot = s.snapshots.get(&chain);
                        let address = match snapshot {
                            Some(x) => x.receive_address.clone(),
                            None => s
                                .saved
                                .baselines
                                .get(&chain)
                                .and_then(|b| {
                                    s.keys.utxo_address(chain, Branch::Receive, b.next_receive)
                                })
                                .unwrap_or_else(|| s.keys.address(chain)),
                        };
                        ChainView {
                            chain,
                            address,
                            locked: snapshot.map_or(0, |x| x.locked),
                            unconfirmed: snapshot.map_or(0, |x| x.unconfirmed),
                            synced_unix: snapshot.map(|x| x.fetched_unix),
                            error: s.errors.get(&chain).cloned(),
                        }
                    })
                    .collect();
                let pending = s
                    .saved
                    .pending
                    .iter()
                    .filter(|p| p.state == PendingState::Waiting)
                    .map(|p| PendingView {
                        asset: p.asset,
                        amount: p.amount,
                        recipient: p.recipient.clone(),
                        tx_id: p.tx_id.clone(),
                        sent_unix: p.sent_unix,
                        unacknowledged: p.unacknowledged,
                    })
                    .collect();
                View {
                    unlocked: true,
                    enabled: s.settings.enabled,
                    network: s.network,
                    currency: s.settings.currency.clone(),
                    rate_source: s.settings.rate_source.clone(),
                    tax_clock: s.settings.tax_clock,
                    endpoints: s.settings.endpoints.clone(),
                    holdings,
                    chains,
                    quote: s.quote_state.clone(),
                    pending,
                    notice: self.notice.clone(),
                    history_len: self.shared.ledger.lock().unwrap().entries().len(),
                }
            }
        };
        {
            let mut slot = self.shared.view.lock().unwrap();
            if self.is_cancelled() {
                return;
            }
            *slot = Arc::new(view);
        }
        (self.repaint)();
    }
}
