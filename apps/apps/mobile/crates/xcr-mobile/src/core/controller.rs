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

//! Background controller: owns the seed, runs commands, and polls the network.
//!
//! The UI thread never blocks. It reads an `Arc<Snapshot>` and sends [`Command`]s. Two worker
//! threads do the rest:
//!
//! - the **command thread** signs and submits transactions one at a time;
//! - the **poller** refreshes balance and market data, and sweeps incoming private payments.
//!   It sleeps while the app is in the background, so a backgrounded wallet uses no data.

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Instant;

use xcr_primitives::Amount;
use xcr_sdk::{
    UnlockedSeed, encode_mnemonic_24, is_encrypted_wallet_bytes, newer_wallet_format,
    open_wallet_bytes,
};

use super::AUTO_LOCK_AFTER_SECS;
use super::net::{Network, Nodes};
use super::secure::SecureStore;
use super::state::Snapshot;
use super::storage::{Paths, Settings, load_network_handle, load_vault_for_network};

/// Other chains (Bitcoin, Ethereum, stablecoins...): keeping `xcr_multichain`'s engine in step
/// with the wallet.
mod external;
/// Deeds, endorsements and the deposit filter.
mod family;
mod ownership;

// Converting payments and bundles: their command handlers (`controller/trade_plans.rs`).
/// Cancellable sends: the cancel window on the send review, and pending payments both ways.
pub mod cancellable;
/// Cash links: money sent as a link, with a PIN told another way.
pub mod cash_links;
/// Watch-only (`xcrwatch1:`) audit & air-gapped offline signing (`cold_sign`).
pub mod cold_sign;
/// Splitting shared costs with friends (Together, "Split").
pub mod group_tabs;
/// Your own computer as this phone's node: adding it from its code, and removing it.
pub mod home_node;
/// Account key upgrades (`ML-DSA-65` / `ML-DSA-87` / `SLH-DSA-256s`) and FORS escape keys.
pub mod key_upgrade;
/// Paying a Lightning invoice with XCR through someone who has Lightning.
pub mod lightning;
/// Metered cheques: a ceiling, cashed for what a signed meter reading says.
pub mod metered;
/// Pledges paid in stages that their backers can stop (Together, "Pledges").
pub mod milestones;
/// Shared accounts (`m`-of-`n` multisig).
pub mod multisig;
/// Paying with no internet and sending with poor internet (`xcr_wallet::offline`).
mod offline;
/// Payments waiting for a connection, sent once the phone reaches the network.
pub mod outbox;
/// Pre-signed sends with a date, and cancelling a lane's unsent ones up to a point.
pub mod presigned_later;
/// Private balance (`ShieldedPoolEngine`: deposits, private spends, viewing keys, clean-funds proofs).
pub mod private_pool;
/// Alerts, contacts, envelopes and the duress PIN (the Safeguards screen).
pub mod safety;
/// Recurring subscriptions & mandates (`XCRSUBS2` + network recurring mandates).
pub mod subscriptions;
/// The tax report: a year's payments with prices, cost and gains, worked out on the phone.
pub mod tax;
/// Tills: this device's name and number, and refunds from a till.
pub mod tills;
/// Held payments, group pledges, burn receipts and polls (the Together screen).
pub mod together;
/// Trading keys: orders for one token inside an owner-set price band.
pub mod trade_keys;
/// Warranty cards issued as deeds, kept, checked and voided.
pub mod warranty;
// Receipts, refunds and reserves checks (`controller/merchant.rs`).
mod merchant;
mod trade_plans;

/// The [`Command`] enum.
mod command;
/// The command thread's dispatcher: busy labels and the handler for each command.
mod dispatch;
/// More ways to pay (`xcr_wallet::payments`).
mod payments;
/// The poller thread: balance, market, swaps and incoming private payments.
mod poller;
/// Sending XCR.
mod send;
/// Creating, restoring, unlocking and locking the wallet.
mod session;
/// Appearance, the network in use, the backup reminder and the wallet's handle.
mod settings;
/// Helpers shared by the command thread, the poller and the modules here.
mod shared;
/// Cross-chain swaps and P2P fiat (`xcr_wallet::atomic_swaps`, `xcr_wallet::fiat_escrow`).
mod swaps;
/// Token swaps, limit orders and pool liquidity.
mod trade;
/// What the network says about a trade, in the app's words.
mod trade_words;
/// Moving to a new wallet.
mod wallet_move;

pub use command::Command;
pub use external::external_network;
use poller::Poller;
#[cfg(test)]
use shared::apply_identity;
use shared::{
    Books, apply_identity_for_wallet, fee, mutate, network_error, now_secs, read, receipt, toast,
};
pub use swaps::{MAX_CROSS_CHAIN_TIMELOCK_SECS, safe_taker_timelock_secs};

type Shared = Arc<Mutex<Arc<Snapshot>>>;
/// The unlocked wallet: its master seed and the seed for the network in use
/// ([`xcr_sdk::UnlockedSeed`]). Everything that signs or shows an address uses the network's seed.
type SeedSlot = Arc<Mutex<Option<UnlockedSeed>>>;
type Repaint = Arc<dyn Fn() + Send + Sync>;

pub struct Controller {
    state: Shared,
    books: Books,
    /// Where the app's files are; `None` for an offline (screenshot) controller. Wallet files
    /// are read through [`Paths::data`], so a decoy session never opens one in the app's folder.
    paths: Option<Arc<Paths>>,
    cmd_tx: mpsc::Sender<Command>,
    poke_tx: mpsc::Sender<()>,
    seed: SeedSlot,
    foreground: Arc<AtomicBool>,
    backgrounded_at: Arc<Mutex<Option<Instant>>>,
    /// The wallet's assets on other chains (`xcr_multichain::app`).
    external: Arc<xcr_multichain::app::Engine>,
}

impl Controller {
    /// Loads the wallet from `data_dir` and starts the worker threads. `repaint` is called
    /// whenever the snapshot changes so the UI can redraw. `store` is the platform's secure
    /// store (Keychain / Keystore), if it has one.
    pub fn start(
        data_dir: std::path::PathBuf,
        repaint: Repaint,
        store: Option<Arc<dyn SecureStore>>,
    ) -> Self {
        let paths = Arc::new(Paths::new(data_dir));
        let settings = Settings::load(&paths);
        settings::tell_core_network(settings.network);
        let biometric = store.as_ref().and_then(|s| s.biometric());

        let mut init = Snapshot {
            appearance: settings.appearance,
            hide_figures: settings.hide_figures,
            network: settings.network,
            handle: load_network_handle(&paths, settings.network, &settings),
            backup_confirmed: settings.backup_confirmed,
            device_bound: settings.device_bound,
            biometric,
            biometric_unlock: settings.biometric_unlock && biometric.is_some(),
            ..Snapshot::default()
        };
        // Never load swap secrets or fiat escrows before unlock: secrets stay off-heap while
        // locked and are scoped to `(account_address, network)` once unlocked.
        if let Ok(raw) = fs::read(paths.wallet()) {
            init.initialized = true;
            // Mobile always encrypts. A plain wallet copied over from the desktop still opens.
            // One saved by a newer version of Credits stays locked: unlocking says to update.
            init.locked = is_encrypted_wallet_bytes(&raw) || newer_wallet_format(&raw).is_some();
        }

        let seed: SeedSlot = Arc::new(Mutex::new(None));
        if init.initialized
            && !init.locked
            && let Ok(raw) = fs::read(paths.wallet())
            && let Ok(s) = open_wallet_bytes(&raw, None)
        {
            let _ = xcr_wallet::load_wallet_seed_with_role_zeroizing(&xcr_wallet::WalletFile::new(
                paths.wallet(),
            ));
            let s = UnlockedSeed::new(s, init.network.profile());
            apply_identity_for_wallet(&mut init, &s, Some(&paths.wallet()));
            // The vault's ledger is sealed for the wallet: it opens with the wallet.
            load_vault_for_network(&paths, init.network, s.as_bytes(), &mut init.vault);
            init.balance = init.total_in_vault();
            swaps::load_scoped_swaps_and_fiat(&paths, &mut init);
            *seed.lock().unwrap() = Some(s);
        }

        let state: Shared = Arc::new(Mutex::new(Arc::new(init)));
        let (cmd_tx, cmd_rx) = mpsc::channel::<Command>();
        let (poke_tx, poke_rx) = mpsc::channel::<()>();
        let foreground = Arc::new(AtomicBool::new(true));
        let backgrounded_at = Arc::new(Mutex::new(None));
        // The wallet's own lists of nodes, kept beside the wallet (never in a decoy's folder).
        let nodes = Nodes::open(Some(&paths.dir));
        let books = Books::default();
        let external = {
            let repaint = Arc::clone(&repaint);
            Arc::new(xcr_multichain::app::Engine::start(
                Arc::new(xcr_multichain::net::HttpsTransport::new()),
                repaint,
            ))
        };

        {
            let w = Worker {
                paths: Arc::clone(&paths),
                books: books.clone(),
                state: Arc::clone(&state),
                seed: Arc::clone(&seed),
                nodes: nodes.clone(),
                poke: poke_tx.clone(),
                repaint: Arc::clone(&repaint),
                store,
                external: external::Link::new(Arc::clone(&external)),
            };
            thread::Builder::new()
                .name("xcr-commands".into())
                .spawn(move || {
                    w.sync_external();
                    w.sync_guards();
                    while let Ok(cmd) = cmd_rx.recv() {
                        w.run(cmd);
                        // Unlocking, locking, switching network and the decoy wallet all
                        // change which keys the other-chain engine may hold.
                        w.sync_external();
                        // And which wallet core's scam shield checks payments for.
                        w.sync_guards();
                        w.repaint();
                    }
                })
                .expect("spawn command thread");
        }
        {
            let p = Poller {
                paths: Arc::clone(&paths),
                books: books.clone(),
                state: Arc::clone(&state),
                seed: Arc::clone(&seed),
                nodes,
                foreground: Arc::clone(&foreground),
                backgrounded_at: Arc::clone(&backgrounded_at),
                cmd_tx: cmd_tx.clone(),
                repaint,
            };
            thread::Builder::new()
                .name("xcr-poller".into())
                .spawn(move || p.run(poke_rx))
                .expect("spawn poller thread");
        }

        Self {
            state,
            books,
            paths: Some(Arc::clone(&paths)),
            cmd_tx,
            poke_tx,
            seed,
            foreground,
            backgrounded_at,
            external,
        }
    }

    /// A controller that only shows `snapshot`: no threads, no network, no wallet file.
    /// Commands are dropped. Used for UI screenshots and the demo mode of the preview, so it
    /// is not compiled for Android or iOS.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn offline(snapshot: Snapshot) -> Self {
        Self::offline_with_external(snapshot, xcr_multichain::app::View::default())
    }

    /// [`Self::offline`], also showing `external` as the wallet's assets on other chains.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn offline_with_external(snapshot: Snapshot, external: xcr_multichain::app::View) -> Self {
        let (cmd_tx, _) = mpsc::channel();
        let (poke_tx, _) = mpsc::channel();
        Self {
            state: Arc::new(Mutex::new(Arc::new(snapshot))),
            books: Books::default(),
            paths: None,
            cmd_tx,
            poke_tx,
            seed: Arc::new(Mutex::new(None)),
            foreground: Arc::new(AtomicBool::new(true)),
            backgrounded_at: Arc::new(Mutex::new(None)),
            external: Arc::new(xcr_multichain::app::Engine::showing(external)),
        }
    }

    /// The wallet's assets on other chains: what to draw, and where to send what the user
    /// asks for.
    pub fn external(&self) -> &xcr_multichain::app::Engine {
        &self.external
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.state.lock().unwrap())
    }

    pub fn send(&self, cmd: Command) {
        let _ = self.cmd_tx.send(cmd);
    }

    /// The 24 recovery words, only while unlocked.
    pub fn recovery_words(&self) -> Option<String> {
        self.seed
            .lock()
            .unwrap()
            .as_ref()
            // The master seed's words: they restore the wallet on every network.
            .map(|s| encode_mnemonic_24(s.master()))
    }

    /// The same secret as the recovery words, as the 11 rows of a metal plate
    /// (`xcr_sdk::format_century_backup_plate`), only while unlocked. Never saved.
    pub fn recovery_plate(&self) -> Option<String> {
        self.seed
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| xcr_sdk::format_century_backup_plate(s.master()))
    }

    /// Core's plain CSV of this wallet's history on the current network (`xcr_sdk::tax_csv`),
    /// every year, without prices, and how many payments it lists. A cash link's reference is
    /// replaced by the words "Cash link", since the link spends the money. Built on the phone;
    /// nothing is sent anywhere. `None` while locked.
    pub fn tax_csv(&self, year: Option<i64>) -> Option<(String, usize)> {
        let seed = *self.seed.lock().unwrap().as_ref()?.as_bytes();
        let dir = self.paths.as_ref()?.data();
        let mut entries = self.books.current(&dir, &self.state, |b| b.entries(&seed));
        for e in &mut entries {
            e.reference = tax::report::shown_reference(&e.reference);
        }
        let csv = xcr_sdk::tax_csv(&entries, year);
        let rows = csv.lines().count().saturating_sub(1);
        Some((csv, rows))
    }

    /// An `xcrown1_` proof that this wallet controls its address, for an exchange that asks
    /// before sending to it. `None` while locked.
    pub fn prove_ownership(
        &self,
        challenge: &str,
    ) -> Option<Result<String, xcr_sdk::OwnershipError>> {
        let seed = self.seed.lock().unwrap();
        let seed = seed.as_ref()?;
        Some(xcr_sdk::prove_account_ownership(
            &seed.chain_domain(),
            seed.as_bytes(),
            challenge,
        ))
    }

    /// Called by the runner on `Suspended` / `Resumed`. Polling stops in the background, and an
    /// encrypted wallet locks itself once away for [`AUTO_LOCK_AFTER_SECS`].
    pub fn set_foreground(&self, fg: bool) {
        self.foreground.store(fg, Ordering::Relaxed);
        self.external.set_foreground(fg);
        let mut at = self.backgrounded_at.lock().unwrap();
        if !fg {
            at.get_or_insert_with(Instant::now);
            return;
        }
        let away = at.take().map(|t| t.elapsed());
        if away.is_some_and(|d| d.as_secs() >= AUTO_LOCK_AFTER_SECS) && self.snapshot().ready() {
            self.send(Command::Lock);
        }
        let _ = self.poke_tx.send(());
    }
}

// ---------------------------------------------------------------------------------------------
// Command thread
// ---------------------------------------------------------------------------------------------

struct Worker {
    paths: Arc<Paths>,
    books: Books,
    state: Shared,
    seed: SeedSlot,
    nodes: Nodes,
    poke: mpsc::Sender<()>,
    repaint: Repaint,
    store: Option<Arc<dyn SecureStore>>,
    external: external::Link,
}

impl Worker {
    fn repaint(&self) {
        (self.repaint)();
    }

    fn fail(&self, msg: impl Into<String>) {
        let msg = msg.into();
        // Core's refusal by the scam shield, in the app's words.
        let msg = safety::shield::plain_refusal(&msg).unwrap_or(msg);
        mutate(&self.state, |st| toast(st, msg, false));
    }

    fn ok(&self, msg: impl Into<String>) {
        mutate(&self.state, |st| toast(st, msg, true));
        // Pull fresh balances right away instead of waiting for the next tick.
        let _ = self.poke.send(());
    }

    /// [`Self::ok`], with the snackbar offering to undo it at once. Loss aversion: the moment
    /// right after an action is when a mistake is noticed, so the way back is offered there
    /// (it also stays where the feature lists it).
    fn ok_with_undo(&self, msg: impl Into<String>, undo: crate::core::Undo) {
        self.ok(msg);
        mutate(&self.state, |st| {
            st.undo = st.toast.as_ref().map(|t| (t.2, undo));
        });
    }

    /// The unlocked wallet's master seed: what its wallet files hold. Keys come from
    /// [`Self::seed`].
    fn master_seed(&self) -> Option<[u8; 32]> {
        let s = self.seed.lock().unwrap().as_ref().map(|z| *z.master());
        if s.is_none() {
            self.fail("Unlock your wallet first.");
        }
        s
    }

    /// The unlocked wallet's seed on the network in use, which every key comes from.
    fn seed(&self) -> Option<[u8; 32]> {
        let s = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        if s.is_none() {
            self.fail("Unlock your wallet first.");
        }
        s
    }

    fn endpoint(&self) -> std::net::SocketAddr {
        self.nodes.get(read(&self.state).network)
    }

    /// What a signature made now commits to: the network of the node the app talks to
    /// ([`Self::endpoint`]), never a fixed one. A signature made for another network is refused.
    fn chain(&self) -> xcr_primitives::ChainDomain {
        read(&self.state).network.profile().chain_domain()
    }

    /// The wallet and network open now, which views read from this wallet's books record
    /// as their owner.
    fn here(&self) -> (xcr_primitives::Address, Network) {
        let st = read(&self.state);
        (st.address, st.network)
    }

    /// Scoped wallet anchor path for persistent `<wallet>.handlepins` TOFU verification and
    /// rotated-account lookup: points at `wallet.dat` during primary sessions and an isolated
    /// anchor inside the decoy's throwaway folder during duress sessions.
    pub(super) fn handle_pin_wallet_path(&self) -> std::path::PathBuf {
        self.paths.data().join("wallet.dat")
    }

    fn save_settings(&self) {
        let st = read(&self.state);
        Settings {
            appearance: st.appearance,
            hide_figures: st.hide_figures,
            network: st.network,
            handle: st.handle.clone(),
            backup_confirmed: st.backup_confirmed,
            device_bound: st.device_bound,
            biometric_unlock: st.biometric_unlock,
        }
        .save(&self.paths);
    }

    fn store(&self) -> Option<&dyn SecureStore> {
        self.store.as_deref()
    }

    /// Adds a node the user typed to the current network's list (port optional).
    fn add_node(&self, address: &str) {
        let network = read(&self.state).network;
        let port = match network {
            Network::Testnet => 9501,
            Network::Mainnet => 9500,
        };
        let text = address.trim();
        let parsed = text.parse::<std::net::SocketAddr>().ok().or_else(|| {
            text.parse::<std::net::IpAddr>()
                .ok()
                .map(|ip| std::net::SocketAddr::new(ip, port))
        });
        let Some(addr) = parsed else {
            return self.fail("That isn't a node address. Use an IP address, with :port if it isn't the usual one.");
        };
        self.nodes.book(network).lock().unwrap().add_by_hand(addr);
        self.ok(format!("Added {addr} to your nodes."));
        let _ = self.poke.send(());
    }

    fn spendable_check(&self, need: Amount) -> bool {
        let st = read(&self.state);
        if need > st.available() {
            self.fail(format!(
                "Not enough available XCR. You need {} and have {} (vault funds aren't spendable).",
                st.show(need),
                st.show(st.available())
            ));
            return false;
        }
        true
    }
}
