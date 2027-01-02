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

//! Silent SOS (`xcr_wallet::silent_sos`), the owner's side: guardians who are quietly told when
//! money leaves the decoy wallet the duress PIN opens, and who can cancel a forced Safety Vault
//! withdrawal with cancellations the owner signed in advance.
//!
//! **Nothing in the decoy may show that SOS exists.** So:
//!
//! - every wallet that opens is shown to core (`Worker::sync_sos` calls `silent_sos::arm`),
//!   real or decoy, by the same code at the same moment; only core knows which one has guardians,
//!   and it sends the alarm in the background, writing nothing and saying nothing;
//! - setup needs the passcode and the duress PIN: the decoy's seed it opens is held on this
//!   thread, never in the snapshot, and forgotten on lock; in the decoy, setup answers as in a
//!   real wallet whose only duress PIN is one set in that session, and never reaches the real
//!   kit (`Worker::session_decoy_seed` says why it does not just refuse);
//! - the kit file is beside the wallet file, always the same size, made for every network
//!   when the wallet file is made (or, for an older wallet, at its first opening, real or
//!   decoy alike), so neither its presence nor its date says anything
//!   (`Worker::ensure_sos_covers`).
//!
//! The guardian's side is in `sos/guard.rs`.

use std::path::PathBuf;
use std::sync::Mutex;

use xcr_primitives::{Address, Amount};
use xcr_sdk::ZeroizingSeed;
use xcr_wallet::silent_sos::{
    self, SOS_SETUP_REFUSED, courier_balance, decoy_seed_for_setup, enrol_guardian, fund_courier,
    next_withdrawal_number, remove_guardian, send_drill, set_transfer_threshold, sos_cost,
    sweep_courier,
};
use xcr_wallet::vault::fetch_vault_state;

use crate::core::controller::{Worker, mutate, now_secs, read};
use crate::core::net::Network;

/// The guardian's side, the poller's pass and the view.
mod guard;
pub(in crate::core::controller) use guard::poll;
pub use guard::{AlertRow, GuardianRow, SosView, WardRow, alert_text};

/// What the SOS screens ask for.
pub enum SosCommand {
    /// Owner: opens the SOS settings with the passcode and the duress PIN.
    Open {
        passcode: String,
        pin: String,
    },
    /// Owner: closes them, forgetting the decoy's key.
    Close,
    /// Owner: enrols a guardian (their private address or @handle) and makes their pack.
    Enrol {
        to: String,
        name: String,
        my_name: String,
        tickets: u16,
    },
    /// Owner: the pack was handed over.
    DismissPack,
    Remove(String),
    /// Owner: payments under the duress PIN of at least this much raise the alarm.
    Threshold(Amount),
    /// Owner: fills the courier that pays for alarms, from this wallet.
    Fund(Amount),
    /// Owner: brings what is left in the courier back to this wallet.
    Sweep,
    /// Owner: sends every guardian a test.
    Drill,
    /// Guardian: takes in a pack someone sent.
    AddWard {
        code: String,
        name: String,
    },
    RemoveWard(String),
    /// Guardian: how long to hold a cancellation back after an SOS.
    SetDelay(u64),
    /// Re-reads both sides; the owner's courier from the network.
    Refresh,
}

impl std::fmt::Debug for SosCommand {
    // Passcodes, PINs and packs never reach a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Open { .. } => "Open",
            Self::Close => "Close",
            Self::Enrol { .. } => "Enrol",
            Self::DismissPack => "DismissPack",
            Self::Remove(_) => "Remove",
            Self::Threshold(_) => "Threshold",
            Self::Fund(_) => "Fund",
            Self::Sweep => "Sweep",
            Self::Drill => "Drill",
            Self::AddWard { .. } => "AddWard",
            Self::RemoveWard(_) => "RemoveWard",
            Self::SetDelay(_) => "SetDelay",
            Self::Refresh => "Refresh",
        })
    }
}

impl SosCommand {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Open { .. } => Some("Checking…"),
            Self::Enrol { .. } => Some("Signing cancellations…"),
            Self::Fund(_) | Self::Sweep => Some("Sending…"),
            Self::Drill => Some("Sending a test…"),
            Self::AddWard { .. } => Some("Opening the pack…"),
            _ => None,
        }
    }
}

/// The decoy's seed while the owner has SOS settings open, and the real wallet it belongs to.
/// Held on the command thread only.
static DECOY: Mutex<Option<(Address, ZeroizingSeed)>> = Mutex::new(None);

/// What `silent_sos::arm` was last told: the wallet and the kit file.
static ARMED: Mutex<Option<(Address, PathBuf)>> = Mutex::new(None);

impl Worker {
    /// The kit file of this wallet file on the network in use: beside the wallet file, so the
    /// real wallet and the decoy find the same one. Core names it for the network the app told
    /// it (`settings::tell_core_network`).
    fn sos_kit(&self) -> PathBuf {
        silent_sos::sos_kit_path(&self.paths.wallet())
    }

    /// Makes sure this wallet file has a kit file for every network the app offers: random
    /// bytes of the kit's size where there is none, and nothing touched where there is one.
    ///
    /// Called when the wallet file is made (created or restored), and whenever a wallet opens,
    /// before core is told which one. So a new wallet has all its kit files from the start and
    /// no later opening, real or decoy, on any network, writes one; and a wallet made before
    /// Silent SOS gets them all at its first opening, the same files at the same moment whether
    /// that opening is the real wallet or the decoy. Switching network never creates one either.
    pub(in crate::core::controller) fn ensure_sos_covers(&self) {
        let wallet = self.paths.wallet();
        if !wallet.exists() {
            return;
        }
        for n in [Network::Mainnet, Network::Testnet] {
            silent_sos::ensure_cover(&xcr_wallet::sidecar_path_for_network(
                &wallet,
                n.profile(),
                "sos",
            ));
        }
    }

    /// Tells core which wallet is open, after every command: unlocking (real or decoy),
    /// switching network and locking all change it. Done the same way for every wallet.
    pub(in crate::core::controller) fn sync_sos(&self) {
        let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
        let mut armed = ARMED.lock().unwrap();
        match seed {
            Some(seed) => {
                let pin_wallet = self.handle_pin_wallet_path();
                let me =
                    xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), &seed).0;
                let kit = self.sos_kit();
                if armed.as_ref() != Some(&(me, kit.clone())) {
                    self.ensure_sos_covers();
                    silent_sos::arm(&kit, &seed);
                    *armed = Some((me, kit));
                    // A different wallet or network: the decoy key of another is no use.
                    let mut d = DECOY.lock().unwrap();
                    if d.as_ref().is_some_and(|(a, _)| *a != me) {
                        *d = None;
                    }
                    drop(d);
                    guard::refresh(&self.state, &self.paths.data(), &seed);
                }
            }
            None => {
                if armed.take().is_some() {
                    silent_sos::disarm();
                    *DECOY.lock().unwrap() = None;
                    mutate(&self.state, |st| st.sos = SosView::default());
                }
            }
        }
    }

    /// The decoy's seed on this network, if `passcode` opens this wallet and `pin` its decoy.
    /// Every failure is core's one refusal. Core checks the roles of both slots and makes the
    /// seed for the network the app told it, as the decoy's own session makes it.
    fn decoy_seed(&self, passcode: &str, pin: &str) -> Result<[u8; 32], String> {
        let refused = || SOS_SETUP_REFUSED.to_owned();
        let path = self.paths.wallet();
        let pass = self.sealing_pass(passcode).map_err(|_| refused())?;
        // A decoy added before the wallet was bound to this phone opens with the PIN alone.
        let pins = [
            self.sealing_pass(pin).ok(),
            Some(crate::core::secure::ZeroizingString::new(pin.to_owned())),
        ];
        pins.into_iter()
            .flatten()
            .find_map(|p| decoy_seed_for_setup(&path, Some(&pass), &p).ok())
            .ok_or_else(refused)
    }

    /// Inside a decoy session: what [`Self::decoy_seed`] is in a real wallet, for the duress
    /// PIN set in this session.
    ///
    /// Why not refuse everything here? Someone holding the phone can set a duress PIN inside
    /// the decoy (it lets them, as a real wallet does), then try it in Silent SOS. A real wallet
    /// with a new duress PIN opens an empty, working setup for it; a refusal would tell them
    /// this wallet is not the real one (Nielsen's "consistency": the same action gets the same
    /// answer in both). So the decoy answers as a real wallet whose only duress PIN is the one
    /// set in this session:
    ///
    /// - its passcode and that PIN open the setup, for the wallet that PIN would open; every
    ///   other pair, including the real passcode and the real duress PIN, gets core's one
    ///   refusal, as in a wallet whose passcode is the one that opened this session;
    /// - the setup is the real code with a real key (the session's decoy, made when its PIN was
    ///   set), so enrolling, the threshold, the courier and the test all work; its kit is kept
    ///   in the session's throwaway folder ([`Self::settings_kit`]) and goes at lock with the
    ///   PIN itself; the real kit beside the wallet file is never read or written by it;
    /// - each try opens the wallet file twice, as core's check does in a real wallet, so the
    ///   time it takes does not differ either.
    ///
    /// What this cannot hide: someone who compares the app's folder before and after sees no kit
    /// written. That holds for everything a decoy session saves (it writes nothing there), so it
    /// adds nothing new. Money sent to the courier here is real, and after the lock it is
    /// reachable only from the session decoy's recovery words, shown when its PIN was set.
    fn session_decoy_seed(&self, passcode: &str, pin: &str) -> Result<[u8; 32], String> {
        let refused = || SOS_SETUP_REFUSED.to_owned();
        let raw = std::fs::read(self.paths.wallet()).map_err(|_| refused())?;
        let session = self.master_seed().ok_or_else(refused)?;
        let pins = [
            self.sealing_pass(pin).ok(),
            Some(crate::core::secure::ZeroizingString::new(pin.to_owned())),
        ];
        for p in pins.into_iter().flatten() {
            // As core: the wallet's own slot with the passcode, then the decoy's with the PIN.
            let Ok(mine) = self.open_with_role(passcode) else {
                continue;
            };
            let _ = xcr_sdk::open_paired_wallet(&raw, &p);
            if xcr_crypto::ct_eq_slice(mine.seed.as_bytes(), &session)
                && let Some(decoy) = super::duress::session_decoy(pin)
            {
                return Ok(xcr_wallet::cli_keys_seed(&decoy));
            }
        }
        Err(refused())
    }

    /// The kit the SOS settings read and write: in the real wallet, the one beside the wallet
    /// file that core arms; in a decoy session, one in its throwaway folder for the duress PIN
    /// set in it ([`Self::session_decoy_seed`]).
    fn settings_kit(&self) -> PathBuf {
        if self.paths.decoy_open() {
            silent_sos::sos_kit_path(&self.paths.data().join("wallet.dat"))
        } else {
            self.sos_kit()
        }
    }

    fn open_decoy(&self) -> Option<[u8; 32]> {
        let me = read(&self.state).address;
        let d = DECOY.lock().unwrap();
        d.as_ref()
            .filter(|(a, _)| *a == me)
            .map(|(_, s)| *s.as_bytes())
    }

    pub(super) fn handle_sos(&self, cmd: SosCommand) {
        let Some(seed) = self.seed() else { return };
        match cmd {
            SosCommand::Open { passcode, pin } => {
                let opened = if self.paths.decoy_open() {
                    self.session_decoy_seed(&passcode, &pin)
                } else {
                    self.decoy_seed(&passcode, &pin)
                };
                match opened {
                    Ok(decoy) => {
                        let me = read(&self.state).address;
                        *DECOY.lock().unwrap() = Some((me, ZeroizingSeed::new(decoy)));
                        mutate(&self.state, |st| st.sos.open = true);
                    }
                    Err(e) => self.fail(e),
                }
            }
            SosCommand::Close => {
                *DECOY.lock().unwrap() = None;
                mutate(&self.state, |st| {
                    st.sos.open = false;
                    st.sos.decoy = None;
                    st.sos.guardians.clear();
                    st.sos.pack = None;
                });
            }
            SosCommand::AddWard { code, name } => guard::add(self, &seed, &code, &name),
            SosCommand::RemoveWard(name) => guard::remove(self, &seed, &name),
            SosCommand::SetDelay(secs) => guard::set_delay(self, &seed, secs),
            SosCommand::Refresh => {}
            owner => {
                let Some(decoy) = self.open_decoy() else {
                    return self.fail("Open the SOS settings with your duress PIN first.");
                };
                self.sos_owner(&seed, &decoy, owner);
            }
        }
        self.refresh_sos(&seed);
    }

    fn sos_owner(&self, seed: &[u8; 32], decoy: &[u8; 32], cmd: SosCommand) {
        let kit = self.settings_kit();
        let ep = self.endpoint();
        match cmd {
            SosCommand::Enrol {
                to,
                name,
                my_name,
                tickets,
            } => {
                let pin_wallet = self.handle_pin_wallet_path();
                let meta = match xcr_wallet::resolve_recipient_destination(
                    Some(&pin_wallet),
                    to.trim(),
                    ep,
                ) {
                    Ok((meta, ..)) => meta,
                    Err(e) => return self.fail(format!("Couldn't find {}: {e}", to.trim())),
                };
                let first = match next_withdrawal_number(decoy, ep) {
                    Ok(n) => n,
                    Err(e) => return self.fail(e),
                };
                match enrol_guardian(
                    &kit,
                    decoy,
                    &meta,
                    &name,
                    &my_name,
                    first,
                    tickets,
                    now_secs(),
                ) {
                    Ok(done) => {
                        let label = done.guardian.label.clone();
                        mutate(&self.state, |st| {
                            st.sos.pack = Some((label.clone(), done.pack_code));
                        });
                        self.ok(format!(
                            "{label} is your guardian. Send them their pack now: it is sealed so only their wallet can open it."
                        ));
                    }
                    Err(e) => self.fail(e),
                }
            }
            SosCommand::DismissPack => mutate(&self.state, |st| st.sos.pack = None),
            SosCommand::Remove(name) => match remove_guardian(&kit, decoy, &name) {
                Ok(g) => self.ok(format!(
                    "{} is no longer told. The cancellations they hold (withdrawals {} to {}) still work until the decoy's vault has passed those numbers.",
                    g.label,
                    g.first_ticket,
                    g.first_ticket + u64::from(g.tickets).saturating_sub(1)
                )),
                Err(e) => self.fail(e),
            },
            SosCommand::Threshold(amount) => match set_transfer_threshold(&kit, decoy, amount) {
                Ok(()) => {
                    let shown = read(&self.state).show(amount);
                    self.ok(if amount.is_zero() {
                        String::from("Any payment made with the duress PIN tells your guardians.")
                    } else {
                        format!(
                            "Payments of {shown} or more made with the duress PIN tell your guardians."
                        )
                    });
                }
                Err(e) => self.fail(e),
            },
            SosCommand::Fund(amount) => {
                if !self.spendable_check(amount.saturating_add(crate::core::fee())) {
                    return;
                }
                match fund_courier(seed, decoy, amount, ep) {
                    Ok(held) => {
                        self.books.current(&self.paths.data(), &self.state, |b| {
                            b.record(
                                seed,
                                xcr_sdk::KIND_SENT,
                                amount,
                                "Silent SOS courier",
                                "pays for alarms",
                            );
                        });
                        let shown = read(&self.state).show(held);
                        self.ok(format!("The courier holds {shown} to pay for alarms."));
                    }
                    Err(e) => self.fail(e),
                }
            }
            SosCommand::Sweep => match sweep_courier(decoy, seed, ep) {
                Ok(back) => {
                    let shown = read(&self.state).show(back);
                    self.ok(format!(
                        "{shown} is back in your wallet. Until you fill the courier again, an alarm would be paid from the decoy's own balance, where it shows."
                    ));
                }
                Err(e) => self.fail(e),
            },
            SosCommand::Drill => match send_drill(&kit, decoy, now_secs(), ep) {
                Ok(sent) => {
                    let failed: Vec<String> = sent
                        .iter()
                        .filter(|(_, r)| r.is_err())
                        .map(|(n, _)| n.clone())
                        .collect();
                    if failed.is_empty() {
                        self.ok("Test sent. Each guardian's app reports it within a minute or two and cancels nothing.");
                    } else {
                        self.fail(format!(
                            "The test couldn't reach {}. Try again.",
                            failed.join(", ")
                        ));
                    }
                }
                Err(e) => self.fail(e),
            },
            _ => {}
        }
    }

    /// Re-reads the owner's kit (while it is open) and the guardian's book into the snapshot.
    fn refresh_sos(&self, seed: &[u8; 32]) {
        guard::refresh(&self.state, &self.paths.data(), seed);
        let Some(decoy) = self.open_decoy() else {
            return;
        };
        let Ok(kit) = silent_sos::kit(&self.settings_kit(), &decoy) else {
            return;
        };
        let ep = self.endpoint();
        let courier = courier_balance(&decoy, ep).ok().map(|(_, held)| held);
        let owner = xcr_sdk::account_keypair(&decoy).address();
        let newest = fetch_vault_state(ep, &owner)
            .ok()
            .and_then(|v| v.pending.iter().map(|(id, ..)| *id).max());
        let guardians = kit
            .guardians
            .iter()
            .map(|g| GuardianRow {
                name: g.label.clone(),
                first: g.first_ticket,
                last: g.first_ticket + u64::from(g.tickets).saturating_sub(1),
                running_out: newest.is_some_and(|n| n + 2 >= g.first_ticket + u64::from(g.tickets)),
            })
            .collect();
        let cost = sos_cost(kit.guardians.len());
        mutate(&self.state, |st| {
            st.sos.open = true;
            st.sos.decoy = Some(owner);
            st.sos.guardians = guardians;
            st.sos.min_transfer = kit.min_transfer;
            st.sos.courier = courier;
            st.sos.alarm_cost = cost;
        });
    }
}
