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

//! Adding a password to the wallet on this computer, or changing it, after setup.
//!
//! Everything goes through core's keystore (`xcr_sdk::keystore_v6`, `xcr_wallet::duress_pin`):
//! - a wallet without a password is sealed as a two-slot file ([`seal_paired_wallet`]), like
//!   every wallet set up with one;
//! - a change re-seals only the slot the open wallet came from ([`reseal_slot`]), keeping its
//!   role and leaving the other slot's bytes exactly as they were.
//!
//! **The duress PIN's decoy changes its own password the same way.** Its password is the PIN
//! that opened it, so a change there re-seals the decoy's slot under the new PIN, and the real
//! wallet's slot is never touched. Every check, its words and the sealing work are the same in
//! both: a password that opens the *other* slot is refused with the same neutral words whichever
//! side is open, and the current password must open the slot of the wallet that is open now (as
//! [`crate::safety_tab`]'s duress PIN does), so nothing here tells the two apart
//! (`backend/password_tests.rs`).

use std::fs;

use xcr_sdk::{
    PLAIN_WALLET_MAGIC, is_encrypted_wallet_bytes, is_paired_wallet_bytes, open_and_pair,
    open_paired_wallet, reseal_slot, seal_paired_wallet,
};
use xcr_wallet::duress_pin::write_wallet_file;

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::snapshot::{lock_unpoisoned, mutate_state, set_toast};

/// Shortest password the app accepts when one is added or changed. Length is what makes a
/// password hard to guess (NIST SP 800-63B): no rules about symbols or digits, and pasting from
/// a password manager is fine (WCAG 2.2, 3.3.8).
pub const MIN_PASSWORD_LEN: usize = 8;

/// Why a password couldn't be added or changed, in the words the person sees.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordRefusal {
    TooShort,
    WrongCurrent,
    SameAsNow,
    /// The new password opens the other slot of the file. Said neutrally, the same way in the
    /// real wallet and in the decoy.
    Taken,
    NoWallet,
    NotSaved,
}

impl PasswordRefusal {
    pub fn words(self) -> &'static str {
        match self {
            Self::TooShort => "Use at least 8 characters.",
            Self::WrongCurrent => "That isn't the wallet's current password.",
            Self::SameAsNow => "That's the password it has now.",
            Self::Taken => "Choose a different password.",
            Self::NoWallet => "No wallet on this computer.",
            Self::NotSaved => "Couldn't save the wallet file. Nothing was changed.",
        }
    }
}

/// The wallet file `raw`, sealed under `new` for the open wallet `session`, or why not.
/// `current` must open `session`'s own slot when the file has a password.
pub(super) fn resealed(
    raw: &[u8],
    session: &[u8; 32],
    current: Option<&str>,
    new: &str,
) -> Result<Vec<u8>, PasswordRefusal> {
    if new.chars().count() < MIN_PASSWORD_LEN {
        return Err(PasswordRefusal::TooShort);
    }
    // A wallet without a password: seal it, as setup does with one.
    if raw.len() == 40 && raw[..8] == PLAIN_WALLET_MAGIC {
        if !xcr_crypto::ct_eq_slice(&raw[8..], session) {
            return Err(PasswordRefusal::NoWallet);
        }
        return seal_paired_wallet(session, new)
            .map(|f| f.to_vec())
            .map_err(|_| PasswordRefusal::NotSaved);
    }
    let current = current
        .filter(|c| !c.is_empty())
        .ok_or(PasswordRefusal::WrongCurrent)?;
    // An older one-slot file becomes two-slot first, as unlocking does.
    let paired;
    let raw = if is_paired_wallet_bytes(raw) {
        raw
    } else if is_encrypted_wallet_bytes(raw) {
        let (_, converted) =
            open_and_pair(raw, current).map_err(|_| PasswordRefusal::WrongCurrent)?;
        paired = converted.ok_or(PasswordRefusal::WrongCurrent)?;
        &paired[..]
    } else {
        return Err(PasswordRefusal::NoWallet);
    };
    // The current password must open the wallet that is open now. In the decoy that is the
    // duress PIN, and the real wallet's password is refused, just as the real wallet refuses
    // its duress PIN.
    let opened = open_paired_wallet(raw, current).map_err(|_| PasswordRefusal::WrongCurrent)?;
    if !xcr_crypto::ct_eq_slice(opened.seed.as_bytes(), session) {
        return Err(PasswordRefusal::WrongCurrent);
    }
    let h_new = xcr_crypto::domain_hash("XCR.DESKTOP.PASSWORD_EQ.V1", &[new.as_bytes()]).0;
    let h_cur = xcr_crypto::domain_hash("XCR.DESKTOP.PASSWORD_EQ.V1", &[current.as_bytes()]).0;
    if xcr_crypto::ct_eq_slice(&h_new, &h_cur) {
        return Err(PasswordRefusal::SameAsNow);
    }
    let mine = opened.slot.unwrap_or(0);
    // A new password that opens the other slot would make one of the two wallets unreachable.
    // Trying it costs the same full key stretch whether or not the other slot holds anything.
    if open_paired_wallet(raw, new).is_ok_and(|o| o.slot != Some(mine)) {
        return Err(PasswordRefusal::Taken);
    }
    let file =
        reseal_slot(raw, mine, session, new, opened.role).map_err(|_| PasswordRefusal::NotSaved)?;
    // Only what opens with the new password is saved.
    match open_paired_wallet(&file, new) {
        Ok(o) if xcr_crypto::ct_eq_slice(o.seed.as_bytes(), session) && o.slot == Some(mine) => {
            Ok(file.to_vec())
        }
        _ => Err(PasswordRefusal::NotSaved),
    }
}

/// Adds a password to the open wallet, or changes it: the file is rewritten through a temp
/// file and a rename, so a crash leaves the old one.
pub(super) fn handle_change_password(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let UserCommand::ChangeWalletPassword { current, new } = cmd else {
        unreachable!("dispatched by command")
    };
    let Some(session) = lock_unpoisoned(ctx.unlocked_seed)
        .as_ref()
        .map(|s| xcr_sdk::ZeroizingSeed::new(*s.master()))
    else {
        return;
    };
    let had_one = mutate_state(ctx.state, |st| st.encrypted_on_disk);
    let res = fs::read(ctx.wallet_file)
        .map_err(|_| PasswordRefusal::NoWallet)
        .and_then(|raw| resealed(&raw, session.as_bytes(), current.as_deref(), &new))
        .and_then(|file| {
            write_wallet_file(ctx.wallet_file, &file).map_err(|_| PasswordRefusal::NotSaved)
        });
    mutate_state(ctx.state, |st| match res {
        Ok(()) => {
            st.encrypted_on_disk = true;
            set_toast(
                st,
                if had_one {
                    "Password changed. Use the new one next time you unlock."
                } else {
                    "Password added. The wallet asks for it when it opens, and Lock now is at the top of Security and recovery."
                },
                true,
            );
        }
        Err(why) => set_toast(st, why.words(), false),
    });
}
