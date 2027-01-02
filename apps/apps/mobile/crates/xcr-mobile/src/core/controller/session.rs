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

//! Opening the wallet: creating or restoring it, unlocking, biometric unlock and the practice
//! network's starter coins.

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::Amount;
use xcr_sdk::{UnlockedSeed, ZeroizingSeed, decode_mnemonic_24};

use super::Worker;
use super::shared::{
    apply_identity, apply_identity_for_wallet, mutate, network_error, read, toast,
};
use super::wallet_move::PENDING_MOVE;
use crate::core::MIN_PASSCODE_LEN;
use crate::core::net::Network;
use crate::core::secure::{BIOMETRIC_SEED, Protection, SecureError, device_key, wallet_passphrase};
use crate::core::state::WalletMove;

impl Worker {
    /// Opens the wallet file with the passcode (see [`Worker::open_with_role`]).
    pub(super) fn open_with_passcode(&self, passcode: &str) -> Result<ZeroizingSeed, String> {
        self.open_with_role(passcode).map(|o| o.seed)
    }

    pub(super) fn unlock(&self, passcode: &str) {
        match self.open_with_role(passcode) {
            Ok(o) => self.unlocked_as(o.seed, o.role),
            Err(e) => self.fail(e),
        }
    }

    /// Shows the system Face ID / fingerprint prompt and unlocks with the stored copy of the seed.
    pub(super) fn unlock_with_biometric(&self) {
        let Some(store) = self.store() else { return };
        match store.get(BIOMETRIC_SEED, "Unlock your Credits wallet") {
            Ok(Some(mut b)) if b.len() == 32 => {
                let mut s = [0u8; 32];
                s.copy_from_slice(&b);
                xcr_crypto::zeroize_vec(&mut b);
                let seed = ZeroizingSeed::new(s);
                xcr_crypto::zeroize_bytes(&mut s);
                self.unlocked(seed);
            }
            Ok(mut maybe_b) => {
                if let Some(ref mut b) = maybe_b {
                    xcr_crypto::zeroize_vec(b);
                }
                // The OS drops the item when enrolled biometrics change.
                self.set_biometric_unlock(false);
                let kind = read(&self.state)
                    .biometric
                    .map_or("Biometrics", |b| b.label());
                self.fail(format!(
                    "{kind} changed on this phone. Unlock with your passcode, then turn it back on in Settings."
                ));
            }
            Err(SecureError::Cancelled) => {}
            Err(e) => self.fail(format!("Couldn't unlock: {e}")),
        }
    }

    /// Checks the passcode, then keeps a copy of the seed behind biometrics.
    pub(super) fn enable_biometric(&self, passcode: &str) {
        let Some(store) = self.store() else { return };
        let seed = match self.open_with_passcode(passcode) {
            Ok(s) => s,
            Err(e) => return self.fail(e),
        };
        // Inside the decoy, leave the stored biometric copy (the real wallet's) alone.
        let put = if self.decoy_open() {
            Ok(())
        } else {
            store.put(BIOMETRIC_SEED, seed.as_bytes(), Protection::Biometric)
        };
        match put {
            Ok(()) => {
                self.set_biometric_unlock(true);
                let kind = read(&self.state)
                    .biometric
                    .map_or("Biometric", |b| b.label());
                mutate(&self.state, |st| {
                    toast(st, format!("{kind} unlock is on"), true)
                });
            }
            Err(e) => self.fail(format!("Couldn't turn it on: {e}")),
        }
    }

    pub(super) fn disable_biometric(&self) {
        if let Some(store) = self.store() {
            store.remove(BIOMETRIC_SEED);
        }
        self.set_biometric_unlock(false);
    }

    /// Forgets the seed and everything shown only while unlocked.
    pub(super) fn lock(&self) {
        *self.seed.lock().unwrap() = None;
        *PENDING_MOVE.lock().unwrap() = None;
        super::swaps::clear_expected_swap_claims();
        self.forget_decoy_home_node();
        self.end_session();
        mutate(&self.state, |st| {
            st.locked = true;
            st.busy = None;
            st.wallet_move = WalletMove::Idle;
            st.swaps = Default::default();
            st.fiat = Default::default();
            st.legacy = Default::default();
            st.shamir = Default::default();
            st.presigned_later = Default::default();
            // A new cash link's PIN and a cheque being shown go with the session.
            st.cash_links.latest = None;
            st.metered.shown = None;
            // The tax report holds the decrypted history.
            st.tax = Default::default();
            // Your computer is per wallet: the next wallet opened reads its own.
            st.home_node = Default::default();
            // Payments in come from the decrypted history; the next wallet reads its own.
            st.tills = Default::default();
            // Warranty cards are per wallet: the next wallet reads its own book.
            st.warranty = Default::default();
            // The Lightning payments are per wallet too.
            st.lightning = Default::default();
            // Silent SOS and scam-shield settings clear atomically with `locked = true`.
            st.shield = Default::default();
            st.sos = Default::default();
        });
    }

    /// The real wallet, or a biometric copy of it, is open.
    pub(super) fn unlocked(&self, s: ZeroizingSeed) {
        self.unlocked_as(s, xcr_sdk::SlotRole::Alone);
    }

    /// `role` says whether the duress PIN's decoy opened (see `controller/safety.rs`).
    pub(super) fn unlocked_as(&self, s: ZeroizingSeed, role: xcr_sdk::SlotRole) {
        // An older wallet's Silent SOS kit files, made by the command that opens it, real or
        // decoy alike, before it shows as open (`sos.rs`). Done again after the command, when
        // core is told which wallet opened, it finds them there and writes nothing.
        self.ensure_sos_covers();
        let network = read(&self.state).network.profile();
        let s = UnlockedSeed::new(s, network);
        self.begin_session(role);
        let wallet_path = (!role.is_decoy()).then(|| self.paths.wallet());
        if let Some(wp) = &wallet_path {
            xcr_wallet::key_change::register_active_account_wallet_for_network(
                s.as_bytes(),
                wp.clone(),
                network,
            );
        }
        mutate(&self.state, |st| {
            apply_identity_for_wallet(st, &s, wallet_path.as_deref());
        });
        self.load_notebook(s.as_bytes(), role);
        self.load_swaps_and_fiat();
        self.load_home_node();
        self.load_lightning(s.as_bytes());
        self.publish_stealth_address(ZeroizingSeed::new(*s.as_bytes()));
        *self.seed.lock().unwrap() = Some(s);
        let _ = self.poke.send(());
    }

    /// Publishes the wallet's stealth address to the node in the background, so the receive
    /// screen can show its short code (`xcrsid1_`): a small QR code any phone reads instantly.
    pub(super) fn publish_stealth_address(&self, seed: ZeroizingSeed) {
        let ep = self.endpoint();
        let state = Arc::clone(&self.state);
        let poke = self.poke.clone();
        thread::spawn(move || {
            match xcr_wallet::cli_publish_stealth_address_with_seed(seed.as_bytes(), ep) {
                Ok(code) => {
                    mutate(&state, |st| st.stealth_code = code);
                    let _ = poke.send(());
                }
                Err(e) => log::warn!("couldn't publish stealth address: {e}"),
            }
        });
    }

    pub(super) fn set_biometric_unlock(&self, on: bool) {
        mutate(&self.state, |st| st.biometric_unlock = on);
        self.save_settings();
    }

    pub(super) fn create_wallet(&self, passcode: &str, words: Option<&str>) {
        if passcode.chars().count() < MIN_PASSCODE_LEN {
            return self.fail(format!(
                "Use a passcode of at least {MIN_PASSCODE_LEN} characters."
            ));
        }
        if self.paths.wallet().exists() {
            return self.fail("A wallet already exists on this device.");
        }
        let restoring = words.is_some_and(|w| !w.trim().is_empty());
        let mut seed_raw = match words.filter(|w| !w.trim().is_empty()) {
            Some(w) => match decode_mnemonic_24(w) {
                Ok(s) => s,
                Err(e) => return self.fail(format!("Recovery phrase: {e}")),
            },
            None => xcr_sdk::new_master_seed(),
        };
        let seed = ZeroizingSeed::new(seed_raw);
        xcr_crypto::zeroize_bytes(&mut seed_raw);
        let key = match device_key(self.store()) {
            Ok(k) => k,
            Err(e) => return self.fail(format!("Couldn't use this phone's secure storage: {e}")),
        };
        let pass = wallet_passphrase(passcode, key.as_deref());
        let file = match xcr_sdk::seal_paired_wallet(seed.as_bytes(), &pass) {
            Ok(b) => b,
            Err(e) => return self.fail(format!("Couldn't encrypt wallet: {e}")),
        };
        if let Err(e) = xcr_sdk::owner_only::write_owner_only_file(&self.paths.wallet(), &file) {
            return self.fail(format!("Couldn't save wallet: {e}"));
        }
        // Silent SOS's kit files, for every network, from the moment the wallet file exists.
        self.ensure_sos_covers();
        // A biometric copy of an earlier wallet's seed must never unlock this one.
        if let Some(store) = self.store() {
            store.remove(BIOMETRIC_SEED);
        }

        let unlocked_network = read(&self.state).network.profile();
        let unlocked = UnlockedSeed::new(seed, unlocked_network);
        let keys = ZeroizingSeed::new(*unlocked.as_bytes());
        xcr_wallet::key_change::register_active_account_wallet_for_network(
            keys.as_bytes(),
            self.paths.wallet(),
            unlocked_network,
        );
        let network = mutate(&self.state, |st| {
            st.initialized = true;
            st.device_bound = key.is_some();
            st.biometric_unlock = false;
            // A restored phrase was backed up already; a fresh one must be shown first.
            st.backup_confirmed = restoring;
            apply_identity(st, &unlocked);
            st.network
        });
        self.load_notebook(keys.as_bytes(), xcr_sdk::SlotRole::Alone);
        self.load_lightning(keys.as_bytes());
        *self.seed.lock().unwrap() = Some(unlocked);
        self.save_settings();

        // On the practice network, register the account so new users get starter coins to try
        // sending and trading with, as the desktop onboarding does.
        if network == Network::Testnet {
            self.request_practice_coins(keys.as_bytes(), false);
        }
        let _ = self.poke.send(());
    }

    /// Asks the practice network for its starter XCR again; does nothing on mainnet.
    pub(super) fn get_practice_coins(&self) {
        let Some(seed) = self.seed() else { return };
        if read(&self.state).network == Network::Testnet {
            self.request_practice_coins(&seed, true);
        }
    }

    /// Registers the account on the practice network, which grants 25 test XCR, as the desktop
    /// onboarding does. Runs in the background; says so if the network refuses, so an empty
    /// wallet isn't a mystery. `asked` is true when the user tapped the button.
    pub(super) fn request_practice_coins(&self, seed: &[u8; 32], asked: bool) {
        let grant_from_miner = Amount::from_credits(25).unwrap_or(Amount::ZERO);
        let daily_limit = Amount::from_credits(250).unwrap_or(Amount::ZERO);
        // The node opens an Account only for its own key's signature, made for its network.
        let (address, public_key, signature) =
            xcr_sdk::sign_account_registration(&self.chain(), seed, daily_limit, grant_from_miner);
        let ep = self.endpoint();
        let state = Arc::clone(&self.state);
        let poke = self.poke.clone();
        let repaint = Arc::clone(&self.repaint);
        thread::spawn(move || {
            let res = xcr_p2p::rpc_call(
                ep,
                &NodeRpcRequest::RegisterAccount {
                    address,
                    public_key,
                    grant_from_miner,
                    daily_limit,
                    signature,
                },
                Duration::from_secs(4),
            );
            let failure = match res {
                Ok(NodeRpcResponse::AccountInfo { found: true, .. }) => None,
                Ok(NodeRpcResponse::Error(e)) => Some(e),
                Ok(other) => Some(format!("{other:?}")),
                Err(e) => Some(network_error(&e)),
            };
            match failure {
                None => {
                    if asked {
                        mutate(&state, |st| toast(st, "Practice XCR requested", true));
                    }
                    let _ = poke.send(());
                }
                Some(why) => {
                    log::warn!("practice coins refused: {why}");
                    mutate(&state, |st| {
                        toast(
                            st,
                            format!(
                                "The practice network didn't send starter XCR ({why}). Try again later from the Wallet screen."
                            ),
                            false,
                        );
                    });
                }
            }
            repaint();
        });
    }
}
