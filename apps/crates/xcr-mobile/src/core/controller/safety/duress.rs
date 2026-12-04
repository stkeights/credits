// SPDX-License-Identifier: Apache-2.0

//! Opening the two-slot wallet file: which wallet a passcode opens, binding it to this
//! device, and setting the duress PIN.

use xcr_cli::duress_pin::{self, unlock_and_pair};
use xcr_sdk::{
    DuressError, MIN_DURESS_PIN_LEN, OpenedWallet, SlotRole, decode_mnemonic_24,
    is_paired_wallet_bytes, open_paired_wallet, reseal_slot, seal_paired_wallet,
};

use std::sync::Mutex;

use xcr_sdk::ZeroizingSeed;

use crate::core::controller::{Worker, mutate, read};
use crate::core::secure::{DEVICE_KEY, device_key, wallet_passphrase};
use crate::core::storage::write_atomic;

const ALREADY_SET: &str = "A duress PIN is already set. Turn it off first to change it.";

/// A duress PIN "set" inside a decoy session: the decoy can't hold a second decoy, so the PIN
/// and the wallet it would open live in memory until the session locks. Kept so that what a
/// real wallet does with its duress PIN (refuse a second one, open the Silent SOS setup) the
/// decoy does with this one. The PIN is kept only as a hash.
struct SessionDecoy {
    pin: [u8; 32],
    master: ZeroizingSeed,
}

static SESSION_DECOY: Mutex<Option<SessionDecoy>> = Mutex::new(None);

fn pin_hash(pin: &str) -> [u8; 32] {
    xcr_crypto::domain_hash("XCR.MOBILE.SESSION_DURESS_PIN.V1", &[pin.as_bytes()]).0
}

/// Forgets the duress PIN set inside a decoy session. On lock, and when any wallet opens.
pub(crate) fn forget_session_decoy() {
    *SESSION_DECOY.lock().unwrap() = None;
}

/// The master seed of the decoy that `pin` opens in this decoy session, if `pin` is the duress
/// PIN set in it.
pub(crate) fn session_decoy(pin: &str) -> Option<[u8; 32]> {
    let held = SESSION_DECOY.lock().unwrap();
    held.as_ref()
        .filter(|d| d.pin == pin_hash(pin))
        .map(|d| *d.master.as_bytes())
}

impl Worker {
    /// Opens the wallet file with the passcode, bound to this device's key if it is, and says
    /// which wallet opened. An older one-slot file becomes two-slot on the way, and an older
    /// wallet that isn't bound yet gets bound.
    pub(crate) fn open_with_role(&self, passcode: &str) -> Result<OpenedWallet, String> {
        let path = self.paths.wallet();
        if !path.exists() {
            return Err("No wallet on this device.".into());
        }
        if !read(&self.state).device_bound {
            let o = unlock_and_pair(&path, passcode).map_err(|_| "Wrong passcode.")?;
            if !o.role.is_decoy() {
                self.bind_to_device(&o, passcode);
            }
            return Ok(o);
        }
        let store = self.store().ok_or(
            "This wallet is tied to secure storage this app can't reach. \
             Restore it from your recovery phrase.",
        )?;
        let key = store
            .get(DEVICE_KEY, "")
            .map_err(|e| format!("Couldn't read this phone's secure storage: {e}"))?
            .ok_or(
                "This phone's secure storage no longer has the key for this wallet. \
                 Restore it from your recovery phrase.",
            )?;
        // A decoy added before the wallet was bound to this phone opens with the PIN alone.
        unlock_and_pair(&path, &wallet_passphrase(passcode, Some(&key)))
            .or_else(|_| unlock_and_pair(&path, passcode))
            .map_err(|_| "Wrong passcode.".into())
    }

    /// Re-encrypts the wallet's own slot so it only opens on this device, leaving the other slot
    /// (random bytes or the decoy) as it is. Best effort: without a store, or if it fails, the
    /// wallet stays passcode-only and still works.
    pub(crate) fn bind_to_device(&self, opened: &OpenedWallet, passcode: &str) {
        let Ok(Some(key)) = device_key(self.store()) else {
            return;
        };
        let pass = wallet_passphrase(passcode, Some(&key));
        let seed = opened.seed.as_bytes();
        let raw = std::fs::read(self.paths.wallet()).unwrap_or_default();
        let file = match opened.slot {
            Some(slot) if is_paired_wallet_bytes(&raw) => {
                reseal_slot(&raw, slot, seed, &pass, opened.role)
            }
            _ => seal_paired_wallet(seed, &pass),
        };
        let Ok(file) = file else { return };
        // Check the new file opens before replacing the old one.
        if open_paired_wallet(&file, &pass).is_ok_and(|o| o.seed.as_bytes() == seed)
            && write_atomic(&self.paths.wallet(), &file).is_ok()
        {
            mutate(&self.state, |st| st.device_bound = true);
            self.save_settings();
        }
    }

    /// Turns the duress PIN on and shows the decoy wallet it opens. Empty `decoy_words` makes
    /// a new decoy.
    pub(super) fn set_duress_pin(&self, passcode: &str, pin: &str, decoy_words: &str) {
        if self.seed().is_none() {
            return;
        }
        let words = Some(decoy_words).filter(|w| !w.trim().is_empty());
        let res = self.set_pin(passcode, pin, words);
        match res {
            Ok(decoy) => {
                mutate(&self.state, |st| {
                    st.safety.duress_on = true;
                    st.safety.show_new_decoy(&decoy, st.network.profile());
                });
                self.ok("Duress PIN is on.");
            }
            Err(e) => self.fail(e),
        }
    }

    pub(super) fn remove_duress_pin(&self, passcode: &str) {
        if self.seed().is_none() {
            return;
        }
        let res = if self.paths.decoy_open() {
            self.check_passcode(passcode)
        } else {
            self.sealing_pass(passcode)
                .and_then(|p| duress_pin::remove_duress_pin(&self.paths.wallet(), &p))
        };
        match res {
            Ok(()) => {
                forget_session_decoy();
                mutate(&self.state, |st| {
                    st.safety.duress_on = false;
                    st.safety.new_decoy = None;
                });
                self.ok("Duress PIN is off.");
            }
            Err(e) => self.fail(e),
        }
    }

    /// The passphrase this wallet's file is sealed with for `passcode`.
    pub(super) fn sealing_pass(&self, passcode: &str) -> Result<String, String> {
        if !read(&self.state).device_bound {
            return Ok(passcode.to_owned());
        }
        let key = device_key(self.store())
            .map_err(|e| format!("Couldn't use this phone's secure storage: {e}"))?;
        Ok(wallet_passphrase(passcode, key.as_deref()))
    }

    fn check_passcode(&self, passcode: &str) -> Result<(), String> {
        self.open_with_role(passcode)
            .map(|_| ())
            .map_err(|_| DuressError::WrongPassword.to_string())
    }

    fn set_pin(&self, passcode: &str, pin: &str, words: Option<&str>) -> Result<[u8; 32], String> {
        if pin.chars().count() < MIN_DURESS_PIN_LEN {
            return Err(DuressError::PinTooShort.to_string());
        }
        if pin == passcode {
            return Err(DuressError::PinIsPassword.to_string());
        }
        if self.paths.decoy_open() {
            // The decoy can't hold a second decoy: it looks the same, but lasts only until it
            // locks (docs/GETTING_STARTED.md, "Duress PIN"). Like a real wallet, it refuses a
            // second PIN while one is set.
            self.check_passcode(passcode)?;
            if SESSION_DECOY.lock().unwrap().is_some() {
                return Err(ALREADY_SET.into());
            }
            let master = match words {
                Some(w) => {
                    decode_mnemonic_24(w).map_err(|e| format!("Decoy recovery words: {e}"))?
                }
                None => xcr_sdk::new_master_seed(),
            };
            *SESSION_DECOY.lock().unwrap() = Some(SessionDecoy {
                pin: pin_hash(pin),
                master: ZeroizingSeed::new(master),
            });
            return Ok(master);
        }
        // After a biometric unlock the app can't tell a duress PIN is set; don't replace it.
        if self
            .open_with_role(passcode)
            .is_ok_and(|o| o.role == SlotRole::Guarded)
        {
            mutate(&self.state, |st| st.safety.duress_on = true);
            return Err(ALREADY_SET.into());
        }
        let pass = self.sealing_pass(passcode)?;
        let pin_pass = self.sealing_pass(pin)?;
        duress_pin::set_duress_pin(&self.paths.wallet(), &pass, &pin_pass, words)
    }

    /// Turning on biometric unlock inside the decoy: the same steps on screen, but the stored
    /// biometric copy (of the real wallet) is left alone.
    pub(crate) fn decoy_open(&self) -> bool {
        self.paths.decoy_open()
    }
}
