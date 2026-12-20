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

//! **Duress PIN policy, decoy slot management, and transparent migration to `XCRENC06`.**
//!
//! Every wallet file the apps save holds two sealed slots ([`crate::keystore_v6`]). One holds the
//! wallet; the other holds either random bytes or a second, real wallet — the *decoy* — sealed
//! under a duress PIN.

use core::fmt;

use crate::keystore_legacy::is_legacy_paired;
use crate::keystore_v6::{
    KEYSTORE_HEADER_LEN, KeystoreError, OpenedWallet, PAIRED_WALLET_LEN, SlotRole, current_header,
    is_current_paired, keystore_needs_upgrade, new_header, open_any_wallet, open_paired_wallet,
    random_slot_index, seal_alone_in_slot, seal_slot, slot_range,
};

/// Shortest duress PIN the apps accept.
pub const MIN_DURESS_PIN_LEN: usize = 8;

/// Why a duress PIN couldn't be set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DuressError {
    /// The file isn't a two-slot wallet, or the passphrase doesn't open the slot named.
    WrongPassword,
    /// The PIN is too short.
    PinTooShort,
    /// The PIN is the same as the wallet's own passphrase.
    PinIsPassword,
    /// The decoy's recovery words are this wallet's own.
    SameWallet,
    /// Deprecated legacy variant; `set_decoy` and `clear_decoy` now return [`Self::WrongPassword`]
    /// uniformly when invoked with a duress PIN so no caller can distinguish a duress PIN from a
    /// wrong passphrase (`16 H-04`).
    #[deprecated(
        note = "no longer returned by set_decoy/clear_decoy; DuressError::WrongPassword is returned uniformly"
    )]
    NotTheWallet,
    Keystore(KeystoreError),
}

impl fmt::Display for DuressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPassword => f.write_str("That isn't this wallet's password."),
            Self::PinTooShort => write!(
                f,
                "Use a duress PIN of at least {MIN_DURESS_PIN_LEN} characters."
            ),
            Self::PinIsPassword => {
                f.write_str("The duress PIN must be different from your wallet password.")
            }
            Self::SameWallet => {
                f.write_str("Those are this wallet's own recovery words. Use a different wallet.")
            }
            #[allow(deprecated)]
            Self::NotTheWallet => f.write_str("That isn't this wallet's password."),
            Self::Keystore(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl From<KeystoreError> for DuressError {
    fn from(e: KeystoreError) -> Self {
        Self::Keystore(e)
    }
}

/// Opens an encrypted wallet file and, when it is not yet a current `XCRENC06` file
/// ([`keystore_needs_upgrade`]), returns the bytes to write in its place: the same wallet sealed
/// as `XCRENC06` at [`crate::keystore_v6::KEYSTORE_KDF`], in the same slot, random bytes in the
/// other. The caller writes them (atomically) before going on.
///
/// A legacy two-slot file with a decoy cannot be moved without the other slot's PIN, so it is
/// returned with `None` and stays as it is until [`set_decoy`] or [`clear_decoy`] rewrites it.
/// A plain `XCRSEED1` file is returned with `None`: encrypting it is the user's choice.
pub fn open_and_pair(
    raw: &[u8],
    passphrase: &str,
) -> Result<(OpenedWallet, Option<[u8; PAIRED_WALLET_LEN]>), KeystoreError> {
    let opened = open_any_wallet(raw, Some(passphrase))?;
    if !keystore_needs_upgrade(raw) || opened.role != SlotRole::Alone {
        return Ok((opened, None));
    }
    let file = seal_alone_in_slot(
        opened.seed.as_bytes(),
        passphrase,
        opened.slot.unwrap_or_else(random_slot_index),
    )?;
    let reopened = open_paired_wallet(&file, passphrase)?;
    Ok((reopened, Some(file)))
}

/// Re-seals the slot `opened` came from under `new_passphrase`, keeping its role and leaving the
/// other slot intact so any decoy in it keeps opening. On a current `XCRENC06` file the header
/// (and so the cost) is kept. A legacy two-slot file holding the wallet [`SlotRole::Alone`]
/// comes back as a new `XCRENC06` file; one with a decoy is refused with
/// [`KeystoreError::LegacyDecoyNeedsPin`], since writing the new password under the old KDF
/// would weaken it.
pub fn reseal_slot(
    raw: &[u8],
    slot: usize,
    seed: &[u8; 32],
    new_passphrase: &str,
    role: SlotRole,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    if slot > 1 {
        return Err(KeystoreError::MalformedHeader);
    }
    if is_legacy_paired(raw) {
        if role != SlotRole::Alone {
            return Err(KeystoreError::LegacyDecoyNeedsPin);
        }
        return seal_alone_in_slot(seed, new_passphrase, slot);
    }
    if !is_current_paired(raw) {
        return Err(KeystoreError::MalformedHeader);
    }
    let header = current_header(raw)?;
    let mut out = [0u8; PAIRED_WALLET_LEN];
    out.copy_from_slice(raw);
    out[slot_range(slot)].copy_from_slice(&seal_slot(&header, seed, new_passphrase, role)?);
    Ok(out)
}

/// Puts `decoy_seed`, sealed under `pin`, in the other slot, replacing whatever was there.
/// `password` must open the wallet's own slot. Both slots are sealed again, so the result is
/// always a current `XCRENC06` file at [`crate::keystore_v6::KEYSTORE_KDF`], whatever format
/// `raw` was in.
pub fn set_decoy(
    raw: &[u8],
    password: &str,
    decoy_seed: &[u8; 32],
    pin: &str,
) -> Result<[u8; PAIRED_WALLET_LEN], DuressError> {
    if pin.chars().count() < MIN_DURESS_PIN_LEN {
        return Err(DuressError::PinTooShort);
    }
    if pin == password {
        return Err(DuressError::PinIsPassword);
    }
    let opened = open_paired_wallet(raw, password).map_err(|e| match e {
        KeystoreError::NewerFormat { .. } => DuressError::Keystore(e),
        _ => DuressError::WrongPassword,
    })?;
    if opened.role.is_decoy() {
        // Uniform error indistinguishable from a wrong password: never leak whether `password`
        // matched a decoy slot (`16 H-04`).
        return Err(DuressError::WrongPassword);
    }
    if opened.seed.as_bytes() == decoy_seed {
        return Err(DuressError::SameWallet);
    }
    let mine = opened.slot.expect("two-slot file");
    let header = new_header();
    let mut out = [0u8; PAIRED_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[slot_range(mine)].copy_from_slice(&seal_slot(
        &header,
        opened.seed.as_bytes(),
        password,
        SlotRole::Guarded,
    )?);
    out[slot_range(1 - mine)].copy_from_slice(&seal_slot(
        &header,
        decoy_seed,
        pin,
        SlotRole::Decoy,
    )?);
    Ok(out)
}

/// Removes the decoy: random bytes in its slot, and the wallet re-sealed as [`SlotRole::Alone`]
/// in a current `XCRENC06` file.
pub fn clear_decoy(raw: &[u8], password: &str) -> Result<[u8; PAIRED_WALLET_LEN], DuressError> {
    let opened = open_paired_wallet(raw, password).map_err(|e| match e {
        KeystoreError::NewerFormat { .. } => DuressError::Keystore(e),
        _ => DuressError::WrongPassword,
    })?;
    if opened.role.is_decoy() {
        // Uniform error indistinguishable from a wrong password: never leak whether `password`
        // matched a decoy slot (`16 H-04`).
        return Err(DuressError::WrongPassword);
    }
    let mine = opened.slot.expect("two-slot file");
    Ok(seal_alone_in_slot(opened.seed.as_bytes(), password, mine)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::os_random_fill;

    use crate::keystore_legacy::{
        LEGACY_PAIRED_WALLET_LEN, PAIRED_HARDENED_WALLET_MAGIC, PAIRED_WALLET_MAGIC,
        legacy_slot_range, seal_legacy_slot, seal_legacy_xcrenc03,
    };
    use crate::keystore_v6::{
        ONE_SLOT_WALLET_LEN, is_argon2_one_slot_wallet_bytes, is_encrypted_wallet_bytes,
        is_paired_wallet_bytes, open_wallet_bytes, seal_keystore, seal_paired_wallet,
    };

    fn legacy_pair(
        magic: &[u8; 8],
        main: (&[u8; 32], &str),
        decoy: Option<(&[u8; 32], &str)>,
    ) -> Vec<u8> {
        let mut f = vec![0u8; LEGACY_PAIRED_WALLET_LEN];
        f[..8].copy_from_slice(magic);
        let role = if decoy.is_some() {
            SlotRole::Guarded
        } else {
            SlotRole::Alone
        };
        f[legacy_slot_range(0)]
            .copy_from_slice(&seal_legacy_slot(magic, main.0, main.1, role).unwrap());
        match decoy {
            Some((seed, pin)) => f[legacy_slot_range(1)]
                .copy_from_slice(&seal_legacy_slot(magic, seed, pin, SlotRole::Decoy).unwrap()),
            None => os_random_fill(&mut f[legacy_slot_range(1)]),
        }
        f
    }

    const MAIN: [u8; 32] = [0x11; 32];
    const DECOY: [u8; 32] = [0x22; 32];

    #[test]
    fn the_duress_pin_opens_the_decoy_and_the_password_the_wallet() {
        let f = seal_paired_wallet(&MAIN, "correct horse").unwrap();
        let f = set_decoy(&f, "correct horse", &DECOY, "25802580").unwrap();
        let real = open_paired_wallet(&f, "correct horse").unwrap();
        assert_eq!(real.seed.as_bytes(), &MAIN);
        assert_eq!(real.role, SlotRole::Guarded);
        let decoy = open_paired_wallet(&f, "25802580").unwrap();
        assert_eq!(decoy.seed.as_bytes(), &DECOY);
        assert_eq!(decoy.role, SlotRole::Decoy);
        assert_ne!(real.slot, decoy.slot);
        assert_eq!(
            open_wallet_bytes(&f, Some("25802580")).unwrap().as_bytes(),
            &DECOY
        );
    }

    #[test]
    fn files_with_and_without_a_decoy_have_the_same_shape() {
        let alone = seal_paired_wallet(&MAIN, "pw-one").unwrap();
        let guarded = set_decoy(&alone, "pw-one", &DECOY, "99991111").unwrap();
        assert_eq!(alone.len(), guarded.len());
        assert_eq!(alone[..KEYSTORE_HEADER_LEN], guarded[..KEYSTORE_HEADER_LEN]);
        assert_eq!(&alone[..8], b"XCRENC06");
        assert_ne!(alone[slot_range(0)], guarded[slot_range(0)]);
        assert_ne!(alone[slot_range(1)], guarded[slot_range(1)]);
        let mut seen = [false; 2];
        for _ in 0..16 {
            let f = seal_alone_in_slot(&MAIN, "pw", random_slot_index()).unwrap();
            seen[open_paired_wallet(&f, "pw").unwrap().slot.unwrap()] = true;
            if seen == [true, true] {
                break;
            }
        }
        assert_eq!(seen, [true, true]);
    }

    #[test]
    fn the_one_slot_argon2id_file_opens_and_is_upgraded_to_two_slots() {
        let one = seal_keystore(&MAIN, "pw-one").unwrap();
        assert_eq!(one.len(), ONE_SLOT_WALLET_LEN);
        assert!(is_argon2_one_slot_wallet_bytes(&one));
        assert!(is_encrypted_wallet_bytes(&one));
        assert_eq!(
            open_wallet_bytes(&one, Some("pw-one")).unwrap().as_bytes(),
            &MAIN
        );
        assert_eq!(
            open_wallet_bytes(&one, Some("nope")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        assert!(keystore_needs_upgrade(&one));
        let (o, new) = open_and_pair(&one, "pw-one").unwrap();
        assert_eq!(o.seed.as_bytes(), &MAIN);
        assert!(is_current_paired(&new.unwrap()));
    }

    #[test]
    fn legacy_two_slot_files_open_and_move_to_the_current_format() {
        for magic in [PAIRED_WALLET_MAGIC, PAIRED_HARDENED_WALLET_MAGIC] {
            let old = legacy_pair(&magic, (&MAIN, "pw-one"), None);
            assert!(is_paired_wallet_bytes(&old));
            assert!(keystore_needs_upgrade(&old));
            let (o, new) = open_and_pair(&old, "pw-one").unwrap();
            assert_eq!(o.seed.as_bytes(), &MAIN);
            let new = new.expect("upgraded");
            assert!(is_current_paired(&new));
            assert_eq!(open_paired_wallet(&new, "pw-one").unwrap().slot, Some(0));
            assert!(open_and_pair(&new, "pw-one").unwrap().1.is_none());

            let old = legacy_pair(&magic, (&MAIN, "pw-one"), Some((&DECOY, "2580")));
            let (real, none) = open_and_pair(&old, "pw-one").unwrap();
            assert_eq!(real.role, SlotRole::Guarded);
            assert!(none.is_none());
            assert_eq!(
                open_paired_wallet(&old, "2580").unwrap().seed.as_bytes(),
                &DECOY
            );
            assert_eq!(
                reseal_slot(&old, 0, &MAIN, "pw-two", SlotRole::Guarded).err(),
                Some(KeystoreError::LegacyDecoyNeedsPin)
            );
            let moved = set_decoy(&old, "pw-one", &DECOY, "25802580").unwrap();
            assert!(is_current_paired(&moved));
            assert_eq!(
                open_paired_wallet(&moved, "25802580").unwrap().role,
                SlotRole::Decoy
            );
            let cleared = clear_decoy(&old, "pw-one").unwrap();
            assert!(is_current_paired(&cleared));
            assert!(open_paired_wallet(&cleared, "2580").is_err());
        }
    }

    #[test]
    fn the_decoy_can_never_replace_the_wallet_and_leaks_no_oracle() {
        let f = seal_paired_wallet(&MAIN, "pw-one").unwrap();
        let f = set_decoy(&f, "pw-one", &DECOY, "13572468").unwrap();
        // Both a duress PIN and a wrong password MUST produce the exact same generic error
        // variant and message (eliminating the `NotTheWallet` duress-PIN oracle).
        let decoy_set_err = set_decoy(&f, "13572468", &[0x33; 32], "24681357").unwrap_err();
        let wrong_set_err = set_decoy(&f, "wrong-pw", &[0x33; 32], "24681357").unwrap_err();
        assert_eq!(decoy_set_err, DuressError::WrongPassword);
        assert_eq!(decoy_set_err, wrong_set_err);
        assert_eq!(decoy_set_err.to_string(), wrong_set_err.to_string());

        let decoy_clear_err = clear_decoy(&f, "13572468").unwrap_err();
        let wrong_clear_err = clear_decoy(&f, "wrong-pw").unwrap_err();
        assert_eq!(decoy_clear_err, DuressError::WrongPassword);
        assert_eq!(decoy_clear_err, wrong_clear_err);
        assert_eq!(decoy_clear_err.to_string(), wrong_clear_err.to_string());

        assert_eq!(
            open_paired_wallet(&f, "pw-one").unwrap().seed.as_bytes(),
            &MAIN
        );
    }

    #[test]
    fn setting_a_pin_refuses_mistakes() {
        let f = seal_paired_wallet(&MAIN, "pw-one-long").unwrap();
        assert_eq!(
            set_decoy(&f, "pw-one-long", &DECOY, "1234567").err(),
            Some(DuressError::PinTooShort)
        );
        assert_eq!(
            set_decoy(&f, "pw-one-long", &DECOY, "pw-one-long").err(),
            Some(DuressError::PinIsPassword)
        );
        assert_eq!(
            set_decoy(&f, "nope", &DECOY, "43218765").err(),
            Some(DuressError::WrongPassword)
        );
        assert_eq!(
            set_decoy(&f, "pw-one-long", &MAIN, "43218765").err(),
            Some(DuressError::SameWallet)
        );
    }

    #[test]
    fn clearing_the_decoy_leaves_noise_and_the_wallet() {
        let f = seal_paired_wallet(&MAIN, "pw-one").unwrap();
        let f = set_decoy(&f, "pw-one", &DECOY, "13572468").unwrap();
        let f = clear_decoy(&f, "pw-one").unwrap();
        assert!(open_paired_wallet(&f, "13572468").is_err());
        let o = open_paired_wallet(&f, "pw-one").unwrap();
        assert_eq!(o.role, SlotRole::Alone);
        assert_eq!(o.seed.as_bytes(), &MAIN);
    }

    #[test]
    fn a_one_slot_file_is_paired_on_open_and_reseal_keeps_the_other_slot() {
        let old = seal_legacy_xcrenc03(&MAIN, "pw-one", [7; 16], 1).unwrap();
        assert!(keystore_needs_upgrade(&old));
        let (o, new) = open_and_pair(&old, "pw-one").unwrap();
        let new = new.expect("converted");
        assert_eq!(o.seed.as_bytes(), &MAIN);
        assert!(open_and_pair(&new, "pw-one").unwrap().1.is_none());

        let guarded = set_decoy(&new, "pw-one", &DECOY, "86428642").unwrap();
        let mine = open_paired_wallet(&guarded, "pw-one").unwrap();
        let moved = reseal_slot(&guarded, mine.slot.unwrap(), &MAIN, "pw-two", mine.role).unwrap();
        assert_eq!(
            open_paired_wallet(&moved, "pw-two").unwrap().role,
            SlotRole::Guarded
        );
        assert_eq!(
            open_paired_wallet(&moved, "86428642")
                .unwrap()
                .seed
                .as_bytes(),
            &DECOY
        );
        assert!(open_paired_wallet(&moved, "pw-one").is_err());
    }

    #[test]
    fn newer_format_is_propagated_not_misreported_as_wrong_password() {
        let mut future = seal_paired_wallet(&MAIN, "pw-one").unwrap();
        future[..8].copy_from_slice(b"XCRENC09");
        assert!(matches!(
            set_decoy(&future, "pw-one", &DECOY, "25802580"),
            Err(DuressError::Keystore(KeystoreError::NewerFormat { .. }))
        ));
        assert!(matches!(
            clear_decoy(&future, "pw-one"),
            Err(DuressError::Keystore(KeystoreError::NewerFormat { .. }))
        ));
    }
}
