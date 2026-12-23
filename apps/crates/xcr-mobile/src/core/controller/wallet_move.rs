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

//! Moving to a new wallet: replaces a wallet an earlier build made guessable.

use std::fs;
use std::sync::Mutex;

use xcr_primitives::Amount;
use xcr_sdk::{ZeroizingSeed, encode_mnemonic_24, open_wallet_bytes};
use xcr_wallet::{SafeSendError, cli_move_to_new_wallet_with_seeds};

use super::Worker;
use super::shared::{mutate, network_error, read};
use crate::core::secure::{BIOMETRIC_SEED, device_key, wallet_passphrase};
use crate::core::state::WalletMove;

/// The replacement wallet file while a move to a new wallet is in progress.
const PENDING_MOVE_FILE: &str = "wallet-move-pending.dat";

/// The replacement wallet's seed and whether it was sealed with this device's Keystore/Keychain
/// key while a move is in progress.
pub(super) struct PendingMove {
    seed: ZeroizingSeed,
    device_bound: bool,
}

/// The replacement wallet's seed and binding metadata while a move is in progress.
pub(super) static PENDING_MOVE: Mutex<Option<PendingMove>> = Mutex::new(None);

impl Worker {
    /// The replacement wallet, saved before any money moves to it.
    fn pending_move_path(&self) -> std::path::PathBuf {
        self.paths.data().join(PENDING_MOVE_FILE)
    }

    /// Makes (or reloads) the wallet that replaces one an earlier build made guessable, and
    /// shows its words. Nothing moves until [`Self::confirm_wallet_move`].
    pub(super) fn prepare_wallet_move(&self, passcode: &str) {
        if self.decoy_open() {
            return self.fail("Couldn't prepare a wallet move for this session.");
        }
        let Some(old) = self.master_seed() else {
            return;
        };
        if !read(&self.state).total_in_vault().is_zero() {
            return self.fail(
                "Withdraw everything from your vault first. Withdrawals take 24 hours; then come back here.",
            );
        }
        match self.open_with_passcode(passcode) {
            Ok(s) if xcr_crypto::ct_eq_slice(s.as_bytes(), &old) => {}
            Ok(_) | Err(_) => return self.fail("Wrong passcode."),
        }
        let key = match device_key(self.store()) {
            Ok(k) => k,
            Err(e) => return self.fail(format!("Couldn't use this phone's secure storage: {e}")),
        };
        let device_bound = key.is_some();
        let pass = wallet_passphrase(passcode, key.as_deref());
        // A wallet prepared earlier is reused: its words were shown, and money may already be on
        // its way to it.
        let reused = fs::read(self.pending_move_path())
            .ok()
            .and_then(|raw| open_wallet_bytes(&raw, Some(&pass)).ok())
            .filter(|s| {
                xcr_sdk::is_current_seed(s.as_bytes())
                    && !xcr_crypto::ct_eq_slice(s.as_bytes(), &old)
            });
        let new_seed = if let Some(s) = reused {
            s
        } else {
            let mut raw = xcr_sdk::new_master_seed();
            let s = ZeroizingSeed::new(raw);
            xcr_crypto::zeroize_bytes(&mut raw);
            let file = match xcr_sdk::seal_paired_wallet(s.as_bytes(), &pass) {
                Ok(b) => b,
                Err(e) => return self.fail(format!("Couldn't encrypt the new wallet: {e}")),
            };
            if let Err(e) =
                xcr_sdk::owner_only::write_owner_only_file(&self.pending_move_path(), &file)
            {
                return self.fail(format!("Couldn't save the new wallet: {e}"));
            }
            s
        };
        let words = encode_mnemonic_24(new_seed.as_bytes());
        let network = read(&self.state).network.profile();
        let new_short =
            xcr_sdk::account_keypair(&xcr_sdk::network_seed(new_seed.as_bytes(), network))
                .address()
                .short_hex();
        *PENDING_MOVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(PendingMove {
            seed: new_seed,
            device_bound,
        });
        mutate(&self.state, |st| {
            st.wallet_move = WalletMove::Ready { words, new_short };
        });
    }

    /// Moves the money to the prepared wallet and switches to it. The old wallet file is kept
    /// beside it, so anything that later arrives at the old address can still be recovered.
    pub(super) fn confirm_wallet_move(&self) {
        if self.decoy_open() {
            *PENDING_MOVE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            mutate(&self.state, |st| st.wallet_move = WalletMove::Idle);
            return self.fail("Couldn't switch wallets in this session.");
        }
        let Some(old) = self.seed() else { return };
        let st = read(&self.state);
        let pending = PENDING_MOVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|p| (ZeroizingSeed::new(*p.seed.as_bytes()), p.device_bound));
        let (Some((new_seed, bound)), WalletMove::Ready { new_short, .. }) =
            (pending, &st.wallet_move)
        else {
            mutate(&self.state, |st| st.wallet_move = WalletMove::Idle);
            return;
        };
        let new_short = new_short.clone();
        let ready_backup = st.wallet_move.clone();
        mutate(&self.state, |st| st.wallet_move = WalletMove::Moving);
        self.repaint();
        let back_to_ready = |msg: String| {
            mutate(&self.state, |st| {
                st.wallet_move = ready_backup.clone();
            });
            self.fail(msg);
        };
        // Both wallets' keys on the network in use: `old` is already the unlocked wallet's.
        let moved = match cli_move_to_new_wallet_with_seeds(
            &old,
            &xcr_sdk::network_seed(new_seed.as_bytes(), st.network.profile()),
            st.available(),
            self.endpoint(),
        ) {
            Ok(m) => m,
            Err(SafeSendError::Network(e)) => {
                return back_to_ready(format!(
                    "{} Nothing was moved; try again.",
                    network_error(&e)
                ));
            }
            Err(SafeSendError::Rejected(m)) => {
                return back_to_ready(format!("{m}. Nothing was moved; try again."));
            }
            Err(other) => {
                return back_to_ready(format!("{other}. Nothing was moved; try again."));
            }
        };
        if !moved.is_zero() {
            self.books.current(&self.paths.data(), &self.state, |b| {
                b.record(
                    &old,
                    xcr_sdk::KIND_MOVED_OUT,
                    moved,
                    &new_short,
                    xcr_sdk::MOVE_TO_NEW_WALLET_MEMO,
                );
            });
        }
        let wallet = self.paths.wallet();
        let kept = self
            .paths
            .dir
            .join(format!("wallet-earlier-build-{}.dat", st.short_address));
        let switched = fs::rename(&wallet, &kept).and_then(|()| {
            fs::rename(self.pending_move_path(), &wallet).inspect_err(|_| {
                let _ = fs::rename(&kept, &wallet);
            })
        });
        if let Err(e) = switched {
            return back_to_ready(format!(
                "Your money was sent to the new wallet, but switching failed ({e}). Try again."
            ));
        }
        *PENDING_MOVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        // A biometric copy of the old seed must never unlock the new wallet.
        if let Some(store) = self.store() {
            store.remove(BIOMETRIC_SEED);
        }
        mutate(&self.state, |st| {
            st.biometric_unlock = false;
            st.device_bound = bound;
            st.backup_confirmed = true;
            st.balance = Amount::ZERO;
            st.last_sync = None;
            st.wallet_move = WalletMove::Done { moved };
        });
        self.save_settings();
        self.unlocked(new_seed);
        self.ok("You're now using your new wallet.");
    }

    pub(super) fn dismiss_wallet_move(&self) {
        mutate(&self.state, |st| st.wallet_move = WalletMove::Idle);
    }
}
