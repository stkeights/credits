// SPDX-License-Identifier: Apache-2.0

//! Turning the duress PIN on and off. Inside the decoy wallet both look the same as in the real
//! one but write nothing.

use std::path::Path;
use std::sync::Mutex;

use xcr_cli::duress_pin::{remove_duress_pin, set_duress_pin};
use xcr_sdk::{MIN_DURESS_PIN_LEN, ZeroizingSeed, decode_mnemonic_24, open_paired_wallet};

use crate::backend::{mutate_state, set_toast};

use super::handler::SafetyCtx;
use super::session::decoy_open;

/// A duress PIN "set" inside a decoy session: the decoy can't hold a second decoy, so the PIN
/// and the wallet it would open live in memory until the session locks. Kept so that what a
/// real wallet does with its duress PIN (open the Silent SOS setup for it) the decoy does with
/// this one (`backend/sos.rs`, `session_decoy_seed`). The PIN is kept only as a hash.
struct SessionDecoy {
    pin: [u8; 32],
    master: ZeroizingSeed,
}

static SESSION_DECOY: Mutex<Option<SessionDecoy>> = Mutex::new(None);

fn pin_hash(pin: &str) -> [u8; 32] {
    xcr_crypto::domain_hash("XCR.DESKTOP.SESSION_DURESS_PIN.V1", &[pin.as_bytes()]).0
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

/// Sets the duress PIN. Blank `decoy_words` means a new decoy wallet is made.
pub(super) fn set_pin(password: &str, pin: &str, decoy_words: &str, ctx: &SafetyCtx<'_>) {
    if ctx.unlocked().is_none() {
        return;
    }
    let words = Some(decoy_words).filter(|w| !w.trim().is_empty());
    let res = if decoy_open() {
        // The decoy can't hold a second decoy: it looks the same, but lasts only until
        // it locks (see docs/GETTING_STARTED.md, "Duress PIN").
        // A real wallet replaces its duress PIN when a new one is set; so does this one.
        pretend_duress(ctx.wallet_file, password, pin, words).inspect(|master| {
            *SESSION_DECOY.lock().unwrap() = Some(SessionDecoy {
                pin: pin_hash(pin),
                master: ZeroizingSeed::new(*master),
            });
        })
    } else {
        set_duress_pin(ctx.wallet_file, password, pin, words)
    };
    mutate_state(ctx.state, |st| match res {
        Ok(decoy) => {
            st.safety.duress_on = true;
            st.safety.show_new_decoy(&decoy, st.active_mode.network());
            set_toast(st, "Duress PIN is on.", true);
        }
        Err(e) => set_toast(st, e, false),
    });
}

pub(super) fn remove_pin(password: &str, ctx: &SafetyCtx<'_>) {
    if ctx.unlocked().is_none() {
        return;
    }
    let res = if decoy_open() {
        check_password(ctx.wallet_file, password)
    } else {
        remove_duress_pin(ctx.wallet_file, password)
    };
    mutate_state(ctx.state, |st| match res {
        Ok(()) => {
            if decoy_open() {
                forget_session_decoy();
            }
            st.safety.duress_on = false;
            st.safety.new_decoy = None;
            set_toast(st, "Duress PIN is off.", true);
        }
        Err(e) => set_toast(st, e, false),
    });
}

fn check_password(wallet_file: &Path, password: &str) -> Result<(), String> {
    let raw = std::fs::read(wallet_file).map_err(|_| "No wallet on this device.".to_owned())?;
    open_paired_wallet(&raw, password)
        .map(|_| ())
        .map_err(|_| xcr_sdk::DuressError::WrongPassword.to_string())
}

/// What setting a duress PIN does inside the decoy: the same checks and the same result on
/// screen, but nothing is written, so the real wallet's slot is never touched.
fn pretend_duress(
    wallet_file: &Path,
    password: &str,
    pin: &str,
    words: Option<&str>,
) -> Result<[u8; 32], String> {
    check_password(wallet_file, password)?;
    if pin.chars().count() < MIN_DURESS_PIN_LEN {
        return Err(xcr_sdk::DuressError::PinTooShort.to_string());
    }
    if pin == password {
        return Err(xcr_sdk::DuressError::PinIsPassword.to_string());
    }
    match words {
        Some(w) => decode_mnemonic_24(w).map_err(|e| format!("Decoy recovery words: {e}")),
        None => Ok(xcr_sdk::new_master_seed()),
    }
}
