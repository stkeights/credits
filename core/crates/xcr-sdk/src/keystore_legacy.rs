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

//! **Legacy wallet file formats (`XCRSEED1`, `XCRENC01`–`XCRENC04`)** kept read-only so every
//! wallet file written by earlier builds continues to open and migrate to [`crate::keystore_v6`].
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure read-only KDFs and decoders for `XCRSEED1` and
//!   `XCRENC01`–`XCRENC04` now delegate to `xcr-protocol` (`xcr_crypto::keystore_codec`); local
//!   compatibility aliases and test-only OS-randomness helpers remain here.

#[cfg(test)]
use xcr_crypto::keystore_codec::seal_legacy_slot_with_entropy;
#[cfg(test)]
use xcr_crypto::os_random_fill;

pub(crate) use xcr_crypto::keystore_codec::is_legacy_paired_wallet_bytes as is_legacy_paired;
#[cfg(test)]
pub(crate) use xcr_crypto::keystore_codec::legacy_slot_range;
pub use xcr_crypto::keystore_codec::{
    ENCRYPTED_WALLET_LEN, ENCRYPTED_WALLET_MAGIC, HARDENED_KDF_HASH_ROUNDS, HARDENED_KDF_MIX_STEPS,
    HARDENED_KDF_WORDS, HARDENED_WALLET_MAGIC, LEGACY_PAIRED_WALLET_LEN, LEGACY_SLOT_LEN,
    PAIRED_HARDENED_WALLET_MAGIC, PAIRED_WALLET_MAGIC, PLAIN_WALLET_MAGIC, derive_passphrase_kek,
    derive_passphrase_kek_v3, is_hardened_wallet_bytes, is_one_slot_wallet_bytes,
    seal_legacy_xcrenc01, seal_legacy_xcrenc03,
};

use crate::keystore_v6::KeystoreError;
#[cfg(test)]
use crate::keystore_v6::SlotRole;

/// Transitional name for [`seal_legacy_xcrenc03`].
#[doc(hidden)]
#[inline]
pub fn encrypt_wallet_seed(
    seed: &[u8; 32],
    passphrase: &str,
    salt: [u8; 16],
    nonce: u64,
) -> Result<[u8; ENCRYPTED_WALLET_LEN], KeystoreError> {
    seal_legacy_xcrenc03(seed, passphrase, salt, nonce)
}

/// Seals `seed` as one 72-byte legacy slot (`XCRENC04` / `XCRENC02`). Tests only: nothing writes
/// the legacy formats any more.
#[cfg(test)]
pub(crate) fn seal_legacy_slot(
    magic: &[u8; 8],
    seed: &[u8; 32],
    passphrase: &str,
    role: SlotRole,
) -> Result<[u8; LEGACY_SLOT_LEN], KeystoreError> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 8];
    os_random_fill(&mut salt);
    os_random_fill(&mut nonce);
    let out = seal_legacy_slot_with_entropy(magic, seed, passphrase, role, salt, nonce);
    xcr_secrets::wipe_bytes(&mut salt);
    xcr_secrets::wipe_bytes(&mut nonce);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore_v6::{
        is_encrypted_wallet_bytes, is_paired_wallet_bytes, keystore_needs_upgrade,
        open_wallet_bytes, seal_paired_wallet,
    };

    #[test]
    fn legacy_xcrenc03_files_still_open_and_ask_to_be_upgraded() {
        let orig = [0x4D; 32];
        let salt = [0x91; 16];
        let sealed = seal_legacy_xcrenc03(&orig, "correct-horse-battery", salt, 1).unwrap();
        assert_eq!(&sealed[..8], &HARDENED_WALLET_MAGIC);
        assert!(is_hardened_wallet_bytes(&sealed));
        assert!(is_encrypted_wallet_bytes(&sealed));
        assert!(keystore_needs_upgrade(&sealed));
        assert_eq!(
            open_wallet_bytes(&sealed, None).err(),
            Some(KeystoreError::PasswordRequired)
        );
        assert_eq!(
            open_wallet_bytes(&sealed, Some("wrong-pass")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        let mut tampered = sealed;
        tampered[40] ^= 0x80;
        assert_eq!(
            open_wallet_bytes(&tampered, Some("correct-horse-battery")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        let unlocked = open_wallet_bytes(&sealed, Some("correct-horse-battery")).unwrap();
        assert_eq!(unlocked.as_bytes(), &orig);
    }

    #[test]
    fn every_older_format_still_opens() {
        let orig = [0x7A; 32];
        let salt = [0x33; 16];

        let v1 = seal_legacy_xcrenc01(&orig, "legacy-passphrase", salt, 7).unwrap();
        assert_eq!(&v1[..8], &ENCRYPTED_WALLET_MAGIC);
        assert!(is_one_slot_wallet_bytes(&v1));
        assert!(is_encrypted_wallet_bytes(&v1));
        assert!(keystore_needs_upgrade(&v1));
        assert_eq!(
            open_wallet_bytes(&v1, Some("wrong")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        assert_eq!(
            open_wallet_bytes(&v1, Some("legacy-passphrase"))
                .unwrap()
                .as_bytes(),
            &orig
        );

        let v6 = seal_paired_wallet(&orig, "paired-passphrase").unwrap();
        assert!(is_paired_wallet_bytes(&v6));
        assert!(is_encrypted_wallet_bytes(&v6));
        assert!(!keystore_needs_upgrade(&v6));
        assert_eq!(
            open_wallet_bytes(&v6, Some("paired-passphrase"))
                .unwrap()
                .as_bytes(),
            &orig
        );

        let mut plain = [0u8; 40];
        plain[..8].copy_from_slice(&PLAIN_WALLET_MAGIC);
        plain[8..].copy_from_slice(&orig);
        assert!(!is_encrypted_wallet_bytes(&plain));
        assert!(!keystore_needs_upgrade(&plain));
        assert_eq!(open_wallet_bytes(&plain, None).unwrap().as_bytes(), &orig);
    }
}
