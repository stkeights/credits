// SPDX-License-Identifier: Apache-2.0

//! Opening the wallet: creating or restoring it, unlocking, biometric unlock and the practice
//! network's starter coins.

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use xcr_net::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{UnlockedSeed, ZeroizingSeed, decode_mnemonic_24};
use xcr_types::Amount;

use super::Worker;
use super::shared::{apply_identity, mutate, network_error, read, toast};
use crate::core::MIN_PASSCODE_LEN;
use crate::core::net::Network;
use crate::core::secure::{BIOMETRIC_SEED, device_key, wallet_passphrase};
use crate::core::storage::write_atomic;

impl Worker {
    /// Opens the wallet file with the passcode (see [`Worker::open_with_role`]).
    pub(super) fn open_with_passcode(&self, passcode: &str) -> Result<ZeroizingSeed, String> {
        self.open_with_role(passcode).map(|o| o.seed)
    }

    /// The real wallet, or a biometric copy of it, is open.
    pub(super) fn unlocked(&self, s: ZeroizingSeed) {
        self.unlocked_as(s, xcr_sdk::SlotRole::Alone);
    }

    /// `role` says whether the duress PIN's decoy opened (see `controller/safety.rs`).
    pub(super) fn unlocked_as(&self, s: ZeroizingSeed, role: xcr_sdk::SlotRole) {
        let s = UnlockedSeed::new(s, read(&self.state).network.profile());
        self.begin_session(role);
        mutate(&self.state, |st| apply_identity(st, &s));
        self.load_notebook(s.as_bytes(), role);
        self.publish_stealth_address(*s.as_bytes());
        *self.seed.lock().unwrap() = Some(s);
        let _ = self.poke.send(());
    }

    /// Publishes the wallet's stealth address to the node in the background, so the receive
    /// screen can show its short code (`xcrsid1_`): a small QR code any phone reads instantly.
    pub(super) fn publish_stealth_address(&self, seed: [u8; 32]) {
        let ep = self.endpoint();
        let state = Arc::clone(&self.state);
        let poke = self.poke.clone();
        thread::spawn(
            move || match xcr_cli::cli_publish_stealth_address_with_seed(&seed, ep) {
                Ok(code) => {
                    mutate(&state, |st| st.stealth_code = code);
                    let _ = poke.send(());
                }
                Err(e) => log::warn!("couldn't publish stealth address: {e}"),
            },
        );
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
        let seed = match words.filter(|w| !w.trim().is_empty()) {
            Some(w) => match decode_mnemonic_24(w) {
                Ok(s) => s,
                Err(e) => return self.fail(format!("Recovery phrase: {e}")),
            },
            None => xcr_sdk::new_master_seed(),
        };
        let key = match device_key(self.store()) {
            Ok(k) => k,
            Err(e) => return self.fail(format!("Couldn't use this phone's secure storage: {e}")),
        };
        let pass = wallet_passphrase(passcode, key.as_deref());
        let file = match xcr_sdk::seal_paired_wallet(&seed, &pass) {
            Ok(b) => b,
            Err(e) => return self.fail(format!("Couldn't encrypt wallet: {e}")),
        };
        if let Err(e) = write_atomic(&self.paths.wallet(), &file) {
            return self.fail(format!("Couldn't save wallet: {e}"));
        }
        // A biometric copy of an earlier wallet's seed must never unlock this one.
        if let Some(store) = self.store() {
            store.remove(BIOMETRIC_SEED);
        }

        let unlocked = UnlockedSeed::new(
            ZeroizingSeed::new(seed),
            read(&self.state).network.profile(),
        );
        let keys = *unlocked.as_bytes();
        let network = mutate(&self.state, |st| {
            st.initialized = true;
            st.device_bound = key.is_some();
            st.biometric_unlock = false;
            // A restored phrase was backed up already; a fresh one must be shown first.
            st.backup_confirmed = restoring;
            apply_identity(st, &unlocked);
            st.network
        });
        self.load_notebook(&keys, xcr_sdk::SlotRole::Alone);
        *self.seed.lock().unwrap() = Some(unlocked);
        self.save_settings();

        // On the practice network, register the pocket so new users get starter coins to try
        // sending and trading with, as the desktop onboarding does.
        if network == Network::Testnet {
            self.request_practice_coins(&keys, false);
        }
        let _ = self.poke.send(());
    }

    /// Registers the pocket on the practice network, which grants 25 test XCR, as the desktop
    /// onboarding does. Runs in the background; says so if the network refuses, so an empty
    /// wallet isn't a mystery. `asked` is true when the user tapped the button.
    pub(super) fn request_practice_coins(&self, seed: &[u8; 32], asked: bool) {
        let pk = xcr_sdk::pocket_keypair(seed).public_key();
        let ep = self.endpoint();
        let addr = read(&self.state).address;
        let state = Arc::clone(&self.state);
        let poke = self.poke.clone();
        let repaint = Arc::clone(&self.repaint);
        thread::spawn(move || {
            let res = xcr_net::rpc_call(
                ep,
                &NodeRpcRequest::RegisterPocket {
                    address: addr,
                    public_key: pk,
                    grant_from_miner: Amount::from_credits(25).unwrap_or(Amount::ZERO),
                    daily_limit: Amount::from_credits(250).unwrap_or(Amount::ZERO),
                },
                Duration::from_secs(4),
            );
            let failure = match res {
                Ok(NodeRpcResponse::PocketInfo { found: true, .. }) => None,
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
