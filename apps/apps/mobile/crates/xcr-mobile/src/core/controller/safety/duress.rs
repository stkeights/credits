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

//! Opening the two-slot wallet file: which wallet a passcode opens, binding it to this
//! device, and setting the duress PIN.

use xcr_sdk::{
    DuressError, MIN_DURESS_PIN_LEN, OpenedWallet, SlotRole, decode_mnemonic_24,
    is_paired_wallet_bytes, open_paired_wallet, reseal_slot, seal_paired_wallet,
};
use xcr_wallet::duress_pin::{self, unlock_and_pair};

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use xcr_sdk::ZeroizingSeed;

use crate::core::controller::{Worker, mutate, read};
use crate::core::secure::{
    DEVICE_KEY, ZeroizingBytes, ZeroizingString, device_key, wallet_passphrase,
};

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

/// The decoy open now was sealed with its PIN alone (it was added before the wallet was bound
/// to this phone), so its own passcode is the PIN, not the PIN with this phone's key.
static DECOY_SEALED_ALONE: AtomicBool = AtomicBool::new(false);

fn pin_hash(pin: &str) -> [u8; 32] {
    xcr_crypto::domain_hash("XCR.MOBILE.SESSION_DURESS_PIN.V1", &[pin.as_bytes()]).0
}

/// Constant-time equality over variable-length secrets (PINs / passcodes) via fixed-32B
/// domain-separated hashes so neither contents nor length leak via timing.
pub(crate) fn ct_eq_secret_text(a: &str, b: &str) -> bool {
    let ha = pin_hash(a);
    let hb = pin_hash(b);
    xcr_crypto::ct_eq_slice(&ha, &hb)
}

/// Forgets the duress PIN set inside a decoy session. On lock, and when any wallet opens.
pub(crate) fn forget_session_decoy() {
    *SESSION_DECOY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

/// The master seed of the decoy that `pin` opens in this decoy session, if `pin` is the duress
/// PIN set in it.
pub(crate) fn session_decoy(pin: &str) -> Option<[u8; 32]> {
    let want = pin_hash(pin);
    let held = SESSION_DECOY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    held.as_ref()
        .filter(|d| xcr_crypto::ct_eq_slice(&d.pin, &want))
        .map(|d| *d.master.as_bytes())
}

/// Why the wallet file didn't open, in the app's words. A file saved by a newer version of
/// Credits is left as it is and said so; a passcode that opens no slot is a wrong passcode,
/// whichever wallet it might have been for.
fn unlock_problem(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::Unsupported => String::from(
            "This wallet was saved by a newer version of Credits. Update the app to open it. The wallet file was left as it is.",
        ),
        std::io::ErrorKind::PermissionDenied => String::from("Wrong passcode."),
        _ => format!("Couldn't read or update the wallet file: {e}"),
    }
}

impl Worker {
    /// Opens the wallet file with the passcode, bound to this device's key if it is, and says
    /// which wallet opened. An older one-slot file becomes two-slot on the way, and an older
    /// wallet that isn't bound yet gets bound.
    pub(crate) fn open_with_role(&self, passcode: &str) -> Result<OpenedWallet, String> {
        let (o, alone) = self.open_file(passcode)?;
        if o.role.is_decoy() {
            DECOY_SEALED_ALONE.store(alone, Ordering::Relaxed);
        } else if !read(&self.state).device_bound {
            self.bind_to_device(&o, passcode);
        }
        Ok(o)
    }

    /// Opens the wallet file with the passcode as [`Self::open_with_role`] does, trying both
    /// slots whatever the passcode, without binding anything to this device. Also says whether
    /// the passcode alone opened it although the wallet is bound to this phone.
    fn open_file(&self, passcode: &str) -> Result<(OpenedWallet, bool), String> {
        let path = self.paths.wallet();
        if !path.exists() {
            return Err("No wallet on this device.".into());
        }
        if !read(&self.state).device_bound {
            return unlock_and_pair(&path, passcode)
                .map(|o| (o, false))
                .map_err(|e| unlock_problem(&e));
        }
        let store = self.store().ok_or(
            "This wallet is tied to secure storage this app can't reach. \
             Restore it from your recovery phrase.",
        )?;
        let key = store
            .get(DEVICE_KEY, "")
            .map_err(|e| format!("Couldn't read this phone's secure storage: {e}"))?
            .map(ZeroizingBytes::new)
            .ok_or(
                "This phone's secure storage no longer has the key for this wallet. \
                 Restore it from your recovery phrase.",
            )?;
        // A decoy added before the wallet was bound to this phone opens with the PIN alone.
        unlock_and_pair(&path, &wallet_passphrase(passcode, Some(&key)))
            .map(|o| (o, false))
            .or_else(|_| unlock_and_pair(&path, passcode).map(|o| (o, true)))
            .map_err(|e| unlock_problem(&e))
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
        if open_paired_wallet(&file, &pass)
            .is_ok_and(|o| xcr_crypto::ct_eq_slice(o.seed.as_bytes(), seed))
            && xcr_sdk::owner_only::write_owner_only_file(&self.paths.wallet(), &file).is_ok()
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
            self.pretend_remove(passcode)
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
    pub(in crate::core::controller) fn sealing_pass(
        &self,
        passcode: &str,
    ) -> Result<ZeroizingString, String> {
        if !read(&self.state).device_bound {
            return Ok(ZeroizingString::new(passcode.to_owned()));
        }
        let key = device_key(self.store())
            .map_err(|e| format!("Couldn't use this phone's secure storage: {e}"))?;
        Ok(wallet_passphrase(passcode, key.as_deref()))
    }

    /// The master seed of the wallet open now.
    fn session_master(&self) -> Option<ZeroizingSeed> {
        self.seed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|s| ZeroizingSeed::new(*s.master()))
    }

    /// Inside a decoy: `opened` if it is the decoy's own slot. The decoy's passcode is the
    /// duress PIN that opened it. The real wallet's passcode is refused as a real wallet
    /// refuses its duress PIN ([`DuressError::WrongPassword`], in the words of a wrong
    /// passcode).
    fn own<E>(&self, opened: Result<OpenedWallet, E>) -> Result<OpenedWallet, String> {
        let opened = opened.map_err(|_| DuressError::WrongPassword.to_string())?;
        let Some(master) = self.session_master() else {
            return Err(DuressError::WrongPassword.to_string());
        };
        if !xcr_crypto::ct_eq_slice(opened.seed.as_bytes(), master.as_bytes()) {
            return Err(DuressError::WrongPassword.to_string());
        }
        Ok(opened)
    }

    /// Inside a decoy: what its file slot is sealed with for `passcode`, as
    /// [`Self::sealing_pass`] says for a real wallet. A decoy added before the wallet was bound
    /// to this phone is sealed with the PIN alone.
    fn decoy_sealing_pass(&self, passcode: &str) -> Result<ZeroizingString, String> {
        if DECOY_SEALED_ALONE.load(Ordering::Relaxed) {
            Ok(ZeroizingString::new(passcode.to_owned()))
        } else {
            self.sealing_pass(passcode)
        }
    }

    /// What setting a duress PIN does inside the decoy, after the PIN checks they share: a real
    /// wallet's checks (`set_pin` below, then core's `set_duress_pin` and `set_decoy`) in their
    /// order and with their words, against the decoy's own slot, and the same opening and
    /// sealing work, so a refusal takes as long as a real wallet's. Nothing is written, so the
    /// real wallet's slot is never touched.
    fn pretend_duress(
        &self,
        passcode: &str,
        pin: &str,
        words: Option<&str>,
    ) -> Result<[u8; 32], String> {
        // A real wallet first opens the file to see whether a duress PIN is set already.
        let first = self.own(self.open_file(passcode).map(|(o, _)| o));
        if first.is_ok()
            && SESSION_DECOY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some()
        {
            return Err(ALREADY_SET.into());
        }
        let pass = self.decoy_sealing_pass(passcode)?;
        let pin_pass = self.sealing_pass(pin)?;
        let raw = std::fs::read(self.paths.wallet())
            .map_err(|_| "No wallet on this device.".to_owned())?;
        let decoy = match words.map(str::trim).filter(|w| !w.is_empty()) {
            Some(w) => decode_mnemonic_24(w).map_err(|e| format!("Decoy recovery words: {e}"))?,
            None => xcr_sdk::new_master_seed(),
        };
        // Then core opens it once more with the sealing passphrase, and seals both slots.
        let opened = self.own(open_paired_wallet(&raw, &pass))?;
        if xcr_crypto::ct_eq_slice(opened.seed.as_bytes(), &decoy) {
            return Err(DuressError::SameWallet.to_string());
        }
        // Core seals both slots again in a new file whatever format the old one was in (an
        // older file with a decoy can't be resealed slot by slot), so the same two seals here.
        let _ = seal_paired_wallet(opened.seed.as_bytes(), &pass);
        let _ = seal_paired_wallet(&decoy, &pin_pass);
        Ok(decoy)
    }

    /// What removing the duress PIN does inside the decoy: core's `clear_decoy` check against
    /// the decoy's own slot, with one opening as core's, and its sealing work, writing nothing.
    fn pretend_remove(&self, passcode: &str) -> Result<(), String> {
        let pass = self.decoy_sealing_pass(passcode)?;
        let raw = std::fs::read(self.paths.wallet())
            .map_err(|_| "No wallet on this device.".to_owned())?;
        let opened = self.own(open_paired_wallet(&raw, &pass))?;
        // Core writes a new file with the wallet alone in it: one seal, as here.
        let _ = seal_paired_wallet(opened.seed.as_bytes(), &pass);
        Ok(())
    }

    fn set_pin(&self, passcode: &str, pin: &str, words: Option<&str>) -> Result<[u8; 32], String> {
        if pin.chars().count() < MIN_DURESS_PIN_LEN {
            return Err(DuressError::PinTooShort.to_string());
        }
        if ct_eq_secret_text(pin, passcode) {
            return Err(DuressError::PinIsPassword.to_string());
        }
        if self.paths.decoy_open() {
            // The decoy can't hold a second decoy: it looks the same, but lasts only until it
            // locks (docs/GETTING_STARTED.md, "Duress PIN"). Like a real wallet, it takes only
            // its own passcode, and refuses a second PIN while one is set.
            let master = self.pretend_duress(passcode, pin, words)?;
            *SESSION_DECOY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(SessionDecoy {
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
