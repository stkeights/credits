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

//! The other-chain wallet as the apps use it: one [`Engine`] that owns the keys while the
//! wallet is unlocked, talks to the chains on its own thread, keeps the history, and hands the
//! app a [`View`] to draw. The phone and desktop apps share it, so a payment behaves the same
//! on both.
//!
//! Nothing is asked of any server until the owner turns other chains on
//! ([`Action::SetEnabled`]): reading a balance tells the server which addresses belong
//! together, and that is the owner's choice to make.

mod core;
mod store;
mod view;

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use self::core::{Core, Msg, Shared, lock_unpoisoned};
use crate::asset::{ChainId, Network};
use crate::keys::KeyExport;
use crate::ledger::Ledger;
use crate::net::Transport;
use crate::rates::RateSource;
use crate::tax::{TaxClock, TaxPeriod, tax_csv};
use crate::wallet::SendRequest;

pub use view::{
    ChainView, Holding, Notice, PendingView, QuoteState, QuoteView, View, amount_text, asset_label,
};

/// What the app can ask the engine to do.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Turns other chains on or off. Off stops every request.
    SetEnabled(bool),
    /// Reads every chain again now, with a full search for Bitcoin and Litecoin addresses.
    Refresh,
    /// Prices a payment. The result arrives in [`View::quote`].
    Quote {
        request: SendRequest,
        memo: String,
    },
    /// Signs and sends the payment in [`View::quote`], exactly as shown.
    ConfirmSend,
    DropQuote,
    /// Sets the owner's own server for a chain; an empty address goes back to the defaults.
    SetEndpoint {
        chain: ChainId,
        url: String,
    },
    SetCurrency(String),
    SetRateSource(RateSource),
    SetTaxClock(TaxClock),
    /// Stops waiting for a payment that never confirmed and takes it out of the history.
    ForgetPending {
        tx_id: String,
    },
}

/// The running other-chain wallet. Dropping it stops its thread.
pub struct Engine {
    shared: Arc<Shared>,
    tx: mpsc::Sender<Msg>,
    repaint: Arc<dyn Fn() + Send + Sync>,
    /// True for [`Engine::showing`], which holds no keys or worker thread and only serves a
    /// fixed view for screenshots and demos.
    static_view: bool,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Engine {
    /// Starts the engine, locked. `repaint` is called whenever [`Self::view`] changes.
    pub fn start(transport: Arc<dyn Transport>, repaint: Arc<dyn Fn() + Send + Sync>) -> Self {
        let shared = Arc::new(Shared::default());
        let (tx, rx) = mpsc::channel::<Msg>();
        let mut core = Core::new(transport, Arc::clone(&shared), Arc::clone(&repaint));
        let spawned = thread::Builder::new()
            .name("xcr-other-chains".into())
            .spawn(move || {
                loop {
                    match rx.recv_timeout(Duration::from_millis(500)) {
                        Ok(msg) => core.handle(msg, now_unix()),
                        Err(mpsc::RecvTimeoutError::Timeout) => core.tick(now_unix()),
                        Err(mpsc::RecvTimeoutError::Disconnected) => return,
                    }
                }
            });
        // Without its thread the engine stays locked and empty; the rest of the app runs.
        drop(spawned);
        Self {
            shared,
            tx,
            repaint,
            static_view: false,
        }
    }

    /// An engine that only shows `view`: no thread, no network. For screenshots and demos.
    pub fn showing(view: View) -> Self {
        let shared = Arc::new(Shared::default());
        *lock_unpoisoned(&shared.view) = Arc::new(view);
        let (tx, _) = mpsc::channel();
        Self {
            shared,
            tx,
            repaint: Arc::new(|| {}),
            static_view: true,
        }
    }

    /// Hands over the unlocked wallet. `master_seed` is the wallet's master seed (the one its
    /// recovery words encode), `dir` the folder its data lives in.
    pub fn unlock(&self, master_seed: &[u8; 32], network: Network, dir: PathBuf) {
        let lock_epoch = self.shared.lock_epoch.load(Ordering::SeqCst);
        let _ = self.tx.send(Msg::Unlock {
            master_seed: Zeroizing::new(*master_seed),
            network,
            dir,
            lock_epoch,
        });
    }

    /// Forgets the keys and everything read with them.
    pub fn lock(&self) {
        if self.static_view {
            return;
        }
        // Cancel any in-flight worker scan and reset all shared state at once,
        // not when the worker thread gets around to processing `Msg::Lock`.
        self.shared.lock_epoch.fetch_add(1, Ordering::SeqCst);
        lock_unpoisoned(&self.shared.cancel).store(true, Ordering::SeqCst);
        *lock_unpoisoned(&self.shared.keys) = None;
        *lock_unpoisoned(&self.shared.ledger) = Ledger::default();
        *lock_unpoisoned(&self.shared.view) = Arc::new(View::default());
        (self.repaint)();
        let _ = self.tx.send(Msg::Lock);
    }

    /// Polling stops while the app is in the background.
    pub fn set_foreground(&self, foreground: bool) {
        let _ = self.tx.send(Msg::Foreground(foreground));
    }

    pub fn act(&self, action: Action) {
        let _ = self.tx.send(Msg::Act(action));
    }

    pub fn view(&self) -> Arc<View> {
        Arc::clone(&lock_unpoisoned(&self.shared.view))
    }

    /// `chain`'s secret in the form its own wallets import. `None` while locked. Show it only
    /// after the owner has confirmed with their passcode.
    pub fn export_keys(&self, chain: ChainId) -> Option<KeyExport> {
        let keys = lock_unpoisoned(&self.shared.keys).clone()?;
        Some(keys.export(chain))
    }

    /// The history as a tax CSV for `period`, on the clock chosen in settings, and how many
    /// rows it has. Built on the device; nothing is sent anywhere.
    pub fn tax_csv(&self, period: TaxPeriod) -> (String, usize) {
        let clock = self.view().tax_clock;
        let csv = tax_csv(
            lock_unpoisoned(&self.shared.ledger).entries(),
            period,
            clock,
        );
        let rows = csv.lines().count().saturating_sub(1);
        (csv, rows)
    }
}

#[cfg(test)]
mod tests;
