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

//! Turning the duress PIN on and off. Inside the decoy wallet both look the same as in the real
//! one but write nothing.

use std::path::Path;

use xcr_sdk::{
    DuressError, MIN_DURESS_PIN_LEN, OpenedWallet, SlotRole, ZeroizingSeed, decode_mnemonic_24,
    open_paired_wallet, reseal_slot,
};
use xcr_wallet::duress_pin::{remove_duress_pin, set_duress_pin};

use crate::backend::{mutate_state, set_toast};

use super::handler::SafetyCtx;
use super::session::{SessionPin, decoy_open, with_session_pin};

pub(super) fn pin_hash(pin: &str) -> [u8; 32] {
    xcr_crypto::domain_hash("XCR.DESKTOP.SESSION_DURESS_PIN.V1", &[pin.as_bytes()]).0
}

/// The master seed of the decoy that `pin` opens in `app_dir`'s decoy session, if `pin` is the
/// duress PIN set in it.
pub(crate) fn session_decoy(app_dir: &Path, pin: &str) -> Option<[u8; 32]> {
    let want = pin_hash(pin);
    with_session_pin(app_dir, |held| {
        held.as_ref()
            .filter(|d| xcr_crypto::ct_eq_slice(&d.pin, &want))
            .map(|d| *d.master.as_bytes())
    })
    .flatten()
}

/// Sets the duress PIN. Blank `decoy_words` means a new decoy wallet is made.
pub(super) fn set_pin(password: &str, pin: &str, decoy_words: &str, ctx: &SafetyCtx<'_>) {
    let Some(open) = ctx.unlocked() else {
        return;
    };
    let words = Some(decoy_words).filter(|w| !w.trim().is_empty());
    let res = if decoy_open(ctx.app_dir) {
        // The decoy can't hold a second decoy: it looks the same, but lasts only until
        // it locks (see docs/GETTING_STARTED.md, "Duress PIN").
        // It does what this app's real wallet does in the same place. Once a PIN is on, the
        // card offers only "Turn off" (both show "Duress PIN is on"); a set that arrives anyway
        // replaces the PIN, as core's `set_duress_pin` does for the real wallet. (Credits
        // Mobile's real wallet refuses a second PIN, so its decoy refuses too: each app's decoy
        // follows its own real wallet.)
        pretend_duress(ctx.wallet_file, &open.master_seed, password, pin, words).inspect(|master| {
            with_session_pin(ctx.app_dir, |held| {
                *held = Some(SessionPin {
                    pin: pin_hash(pin),
                    master: ZeroizingSeed::new(*master),
                });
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
    let Some(open) = ctx.unlocked() else {
        return;
    };
    let res = if decoy_open(ctx.app_dir) {
        pretend_remove(ctx.wallet_file, &open.master_seed, password)
    } else {
        remove_duress_pin(ctx.wallet_file, password)
    };
    mutate_state(ctx.state, |st| match res {
        Ok(()) => {
            with_session_pin(ctx.app_dir, |held| *held = None);
            st.safety.duress_on = false;
            st.safety.new_decoy = None;
            set_toast(st, "Duress PIN is off.", true);
        }
        Err(e) => set_toast(st, e, false),
    });
}

/// The open wallet's own slot, if `password` opens it. In the decoy, the wallet open is the
/// decoy: its password is the duress PIN that opened it, and the real wallet's password is
/// refused, as a real wallet refuses its duress PIN ([`DuressError::WrongPassword`] reads the
/// same as a wrong password). Opening tries both slots whatever the password, as core's does.
fn open_own(raw: &[u8], session: &[u8; 32], password: &str) -> Result<OpenedWallet, String> {
    let opened =
        open_paired_wallet(raw, password).map_err(|_| DuressError::WrongPassword.to_string())?;
    if !xcr_crypto::ct_eq_slice(opened.seed.as_bytes(), session) {
        return Err(DuressError::WrongPassword.to_string());
    }
    Ok(opened)
}

/// What setting a duress PIN does inside the decoy: the checks of core's `set_duress_pin` and
/// `set_decoy`, in their order and with their words, against the decoy's own slot; and the
/// same sealing work, so it takes as long. Nothing is written, so the real wallet's slot is
/// never touched.
fn pretend_duress(
    wallet_file: &Path,
    session: &[u8; 32],
    password: &str,
    pin: &str,
    words: Option<&str>,
) -> Result<[u8; 32], String> {
    let raw = std::fs::read(wallet_file).map_err(|_| "No wallet on this device.".to_owned())?;
    let decoy = match words.map(str::trim).filter(|w| !w.is_empty()) {
        Some(w) => decode_mnemonic_24(w).map_err(|e| format!("Decoy recovery words: {e}"))?,
        None => xcr_sdk::new_master_seed(),
    };
    if pin.chars().count() < MIN_DURESS_PIN_LEN {
        return Err(DuressError::PinTooShort.to_string());
    }
    if xcr_crypto::ct_eq_slice(&pin_hash(pin), &pin_hash(password)) {
        return Err(DuressError::PinIsPassword.to_string());
    }
    let opened = open_own(&raw, session, password)?;
    if xcr_crypto::ct_eq_slice(opened.seed.as_bytes(), &decoy) {
        return Err(DuressError::SameWallet.to_string());
    }
    // Core seals both slots here; this seals them too and keeps neither.
    let mine = opened.slot.unwrap_or(0);
    let _ = reseal_slot(&raw, mine, session, password, SlotRole::Guarded);
    let _ = reseal_slot(&raw, 1 - mine, &decoy, pin, SlotRole::Decoy);
    Ok(decoy)
}

/// What removing the duress PIN does inside the decoy: core's `clear_decoy` checks against the
/// decoy's own slot, and its sealing work, writing nothing.
fn pretend_remove(wallet_file: &Path, session: &[u8; 32], password: &str) -> Result<(), String> {
    let raw = std::fs::read(wallet_file).map_err(|_| "No wallet on this device.".to_owned())?;
    let opened = open_own(&raw, session, password)?;
    let _ = reseal_slot(
        &raw,
        opened.slot.unwrap_or(0),
        session,
        password,
        SlotRole::Alone,
    );
    Ok(())
}
