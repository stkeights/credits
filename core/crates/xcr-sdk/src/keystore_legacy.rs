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

#[cfg(test)]
use xcr_crypto::os_random_fill;
use xcr_crypto::{ct_eq_slice, domain_hash};

use crate::keystore_v6::{KeystoreError, PAIRED_WALLET_LEN, SlotRole, ZeroizingSeed};

/// Plaintext unencrypted wallet file header (`40` bytes: `XCRSEED1` + `32B` seed).
pub const PLAIN_WALLET_MAGIC: [u8; 8] = *b"XCRSEED1";

/// Legacy v1 one-slot header (`80` bytes, `64 KiB` home-made KDF). Read-only.
pub const ENCRYPTED_WALLET_MAGIC: [u8; 8] = *b"XCRENC01";

/// Legacy v3 one-slot header (`80` bytes, `16 MiB` home-made KDF). Read-only.
pub const HARDENED_WALLET_MAGIC: [u8; 8] = *b"XCRENC03";

/// Length of a legacy one-slot `XCRENC01` / `XCRENC03` file.
pub const ENCRYPTED_WALLET_LEN: usize = 80;

/// Legacy v2 header of a two-slot wallet file (`64 KiB` home-made KDF). Read-only.
pub const PAIRED_WALLET_MAGIC: [u8; 8] = *b"XCRENC02";

/// Legacy v4 header of a two-slot wallet file (`16 MiB` home-made KDF). Read-only.
pub const PAIRED_HARDENED_WALLET_MAGIC: [u8; 8] = *b"XCRENC04";

/// One legacy `XCRENC02` / `XCRENC04` slot: salt, nonce, sealed seed and check.
pub const LEGACY_SLOT_LEN: usize = 16 + 8 + 32 + 16;

/// A whole legacy two-slot wallet file.
pub const LEGACY_PAIRED_WALLET_LEN: usize = 8 + 2 * LEGACY_SLOT_LEN;

/// Number of `u64` words in the legacy `XCRENC03` buffer (`2,097,152 * 8 = 16 MiB`).
pub const HARDENED_KDF_WORDS: usize = 2 * 1_024 * 1_024;
/// Legacy `XCRENC03` mixing steps.
pub const HARDENED_KDF_MIX_STEPS: u64 = 4_096;
/// Legacy `XCRENC03` SHA-256 stretching steps.
pub const HARDENED_KDF_HASH_ROUNDS: u32 = 4_096;

/// Returns `true` if `raw` is a legacy v1 one-slot `XCRENC01` keystore.
#[inline]
pub fn is_one_slot_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ENCRYPTED_WALLET_LEN && raw[..8] == ENCRYPTED_WALLET_MAGIC
}

/// Returns `true` if `raw` is a legacy v3 (`16 MiB` home-made KDF) `XCRENC03` keystore.
#[inline]
pub fn is_hardened_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ENCRYPTED_WALLET_LEN && raw[..8] == HARDENED_WALLET_MAGIC
}

#[inline]
pub(crate) fn is_legacy_paired(raw: &[u8]) -> bool {
    raw.len() == LEGACY_PAIRED_WALLET_LEN
        && (raw[..8] == PAIRED_HARDENED_WALLET_MAGIC || raw[..8] == PAIRED_WALLET_MAGIC)
}

/// Byte range of slot `slot` in a legacy `XCRENC02` / `XCRENC04` file.
pub(crate) fn legacy_slot_range(slot: usize) -> core::ops::Range<usize> {
    let start = 8 + slot * LEGACY_SLOT_LEN;
    start..start + LEGACY_SLOT_LEN
}

/// Legacy v1/v2 KDF: derives a 256-bit Key Encryption Key (`KEK`) from `passphrase` and `salt`
/// using a `64 KiB` (`8,192 x u64`) scratchpad (`4,096` mixing rounds) + `1,024` iterated
/// domain-separated SHA-256 rounds. Kept byte-for-byte unchanged for `XCRENC01` and `XCRENC02`
/// backward compatibility.
pub fn derive_passphrase_kek(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    let seed0 = domain_hash(
        "XCR.KEYSTORE.KDF_INIT.V1",
        &[passphrase.as_bytes(), salt.as_slice()],
    )
    .0;

    const WORDS: usize = 8_192;
    const MASK: usize = WORDS - 1;
    let mut pad = vec![0u64; WORDS];
    let mut s0 = u64::from_le_bytes(seed0[0..8].try_into().unwrap());
    let mut s1 = u64::from_le_bytes(seed0[8..16].try_into().unwrap());
    let mut s2 = u64::from_le_bytes(seed0[16..24].try_into().unwrap());
    let mut s3 = u64::from_le_bytes(seed0[24..32].try_into().unwrap());

    for slot in &mut pad {
        s0 = s0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        s1 ^= s0.rotate_left(17);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(31);
        *slot = s0 ^ s3;
    }

    let mut acc = s0 ^ s1 ^ s2 ^ s3;
    for r in 0..4_096u64 {
        let idx = (acc as usize) & MASK;
        let val = pad[idx];
        acc = acc
            .wrapping_mul(0x517c_c1b7_2722_0a95)
            .wrapping_add(val ^ r)
            .rotate_left(23);
        pad[(idx.wrapping_add(r as usize)) & MASK] = val.wrapping_add(acc);
    }

    let mut cur = domain_hash(
        "XCR.KEYSTORE.KDF_FOLD.V1",
        &[&seed0, salt.as_slice(), &acc.to_le_bytes()],
    )
    .0;
    for round in 0..1_024u32 {
        cur = domain_hash(
            "XCR.KEYSTORE.KDF_ITER.V1",
            &[&cur, salt.as_slice(), &round.to_le_bytes()],
        )
        .0;
    }
    xcr_crypto::zeroize_slice(&mut pad);
    cur
}

/// Legacy v3 KDF (`XCRENC03` / `XCRENC04`), kept only to open files earlier builds wrote: derives a
/// 256-bit Key Encryption Key (`KEK`) from `passphrase` and `salt` across a **`16 MiB`
/// (`2,097,152 x u64`)** memory-hard scratchpad (`4,096` data-dependent random-access mixing steps
/// across the full buffer + `4,096` iterated domain-separated SHA-256 rounds).
pub fn derive_passphrase_kek_v3(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    const MASK: usize = HARDENED_KDF_WORDS - 1;
    let seed0 = domain_hash(
        "XCR.KEYSTORE.KDF_INIT.V3",
        &[passphrase.as_bytes(), salt.as_slice()],
    )
    .0;

    let mut pad = vec![0u64; HARDENED_KDF_WORDS];
    let mut s0 = u64::from_le_bytes(seed0[0..8].try_into().unwrap());
    let mut s1 = u64::from_le_bytes(seed0[8..16].try_into().unwrap());
    let mut s2 = u64::from_le_bytes(seed0[16..24].try_into().unwrap());
    let mut s3 = u64::from_le_bytes(seed0[24..32].try_into().unwrap());

    for block in pad.as_chunks_mut::<8>().0 {
        s0 = s0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        s1 ^= s0.rotate_left(17);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(31);
        block[0] = s0 ^ s3;
        block[1] = s1.wrapping_add(s2);
        s0 = s0.wrapping_add(0xbf58_476d_1ce4_e5b9);
        s1 ^= s0.rotate_left(29);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(13);
        block[2] = s0 ^ s2;
        block[3] = s1 ^ s3;
        s0 = s0.wrapping_add(0x94d0_49bb_1331_11eb);
        s1 ^= s0.rotate_left(23);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(41);
        block[4] = s0.wrapping_add(s3);
        block[5] = s2 ^ s1;
        block[6] = s3.rotate_left(11) ^ s0;
        block[7] = s2.rotate_left(37) ^ s1;
    }

    let mut acc = s0 ^ s1 ^ s2 ^ s3;
    for r in 0..HARDENED_KDF_MIX_STEPS {
        let idx_a = (acc as usize) & MASK;
        let idx_b = ((acc >> 21) as usize ^ idx_a.wrapping_mul(13)) & MASK;
        let va = pad[idx_a];
        let vb = pad[idx_b];
        acc = acc
            .wrapping_mul(0x517c_c1b7_2722_0a95)
            .wrapping_add(va ^ vb.rotate_left(19) ^ r)
            .rotate_left(23);
        pad[(idx_a.wrapping_add(r as usize)) & MASK] = va.wrapping_add(acc);
        pad[idx_b] = vb ^ acc.rotate_left(11);
    }

    let mut fold_bytes = [0u8; 512];
    let stride = HARDENED_KDF_WORDS / 64;
    for (i, dst) in fold_bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let pick = (i * stride + ((acc as usize) & (stride - 1))) & MASK;
        *dst = pad[pick].to_le_bytes();
    }

    let mut cur = domain_hash(
        "XCR.KEYSTORE.KDF_FOLD.V3",
        &[&seed0, salt.as_slice(), &acc.to_le_bytes(), &fold_bytes],
    )
    .0;
    for round in 0..HARDENED_KDF_HASH_ROUNDS {
        cur = domain_hash(
            "XCR.KEYSTORE.KDF_ITER.V3",
            &[&cur, salt.as_slice(), &round.to_le_bytes()],
        )
        .0;
    }
    xcr_crypto::zeroize_slice(&mut pad);
    xcr_crypto::zeroize_bytes(&mut fold_bytes);
    cur
}

/// Writes a legacy 80-byte `XCRENC01` file. Nothing in Credits writes this format any more; this
/// exists so tests can build the files earlier builds left on disk and check they still open and
/// are upgraded.
pub fn seal_legacy_xcrenc01(
    seed: &[u8; 32],
    passphrase: &str,
    salt: [u8; 16],
    nonce: u64,
) -> Result<[u8; ENCRYPTED_WALLET_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let mut kek = derive_passphrase_kek(passphrase, &salt);
    let nonce_bytes = nonce.to_le_bytes();
    let ks = domain_hash("XCR.KEYSTORE.STREAM.V1", &[&kek, &salt, &nonce_bytes]).0;
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = seed[i] ^ ks[i];
    }
    let mac = domain_hash(
        "XCR.KEYSTORE.MAC.V1",
        &[&kek, &ENCRYPTED_WALLET_MAGIC, &salt, &nonce_bytes, &ct],
    )
    .0;
    xcr_crypto::zeroize_bytes(&mut kek);

    let mut out = [0u8; ENCRYPTED_WALLET_LEN];
    out[0..8].copy_from_slice(&ENCRYPTED_WALLET_MAGIC);
    out[8..24].copy_from_slice(&salt);
    out[24..32].copy_from_slice(&nonce_bytes);
    out[32..64].copy_from_slice(&ct);
    out[64..80].copy_from_slice(&mac[..16]);
    Ok(out)
}

/// Writes a legacy 80-byte `XCRENC03` file. Nothing in Credits writes this format any more; this
/// exists so tests can build the files earlier builds left on disk and check they still open and
/// are upgraded. New wallet files: [`crate::keystore_v6::seal_paired_wallet`].
pub fn seal_legacy_xcrenc03(
    seed: &[u8; 32],
    passphrase: &str,
    salt: [u8; 16],
    nonce: u64,
) -> Result<[u8; ENCRYPTED_WALLET_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let mut kek = derive_passphrase_kek_v3(passphrase, &salt);
    let nonce_bytes = nonce.to_le_bytes();
    let ks = domain_hash("XCR.KEYSTORE.STREAM.V3", &[&kek, &salt, &nonce_bytes]).0;
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = seed[i] ^ ks[i];
    }
    let mac = domain_hash(
        "XCR.KEYSTORE.MAC.V3",
        &[&kek, &HARDENED_WALLET_MAGIC, &salt, &nonce_bytes, &ct],
    )
    .0;
    xcr_crypto::zeroize_bytes(&mut kek);

    let mut out = [0u8; ENCRYPTED_WALLET_LEN];
    out[0..8].copy_from_slice(&HARDENED_WALLET_MAGIC);
    out[8..24].copy_from_slice(&salt);
    out[24..32].copy_from_slice(&nonce_bytes);
    out[32..64].copy_from_slice(&ct);
    out[64..80].copy_from_slice(&mac[..16]);
    Ok(out)
}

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

pub(crate) fn open_legacy_xcrenc03(raw: &[u8], pass: &str) -> Result<ZeroizingSeed, KeystoreError> {
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw[8..24]);
    let mut nonce_bytes = [0u8; 8];
    nonce_bytes.copy_from_slice(&raw[24..32]);
    let ct = &raw[32..64];
    let tag = &raw[64..80];

    let mut kek = derive_passphrase_kek_v3(pass, &salt);
    let expected_mac = domain_hash(
        "XCR.KEYSTORE.MAC.V3",
        &[&kek, &HARDENED_WALLET_MAGIC, &salt, &nonce_bytes, ct],
    )
    .0;
    if !ct_eq_slice(tag, &expected_mac[..16]) {
        xcr_crypto::zeroize_bytes(&mut kek);
        return Err(KeystoreError::InvalidPassword);
    }
    let ks = domain_hash("XCR.KEYSTORE.STREAM.V3", &[&kek, &salt, &nonce_bytes]).0;
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = ct[i] ^ ks[i];
    }
    xcr_crypto::zeroize_bytes(&mut kek);
    Ok(ZeroizingSeed::new(seed))
}

pub(crate) fn open_legacy_xcrenc01(raw: &[u8], pass: &str) -> Result<ZeroizingSeed, KeystoreError> {
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw[8..24]);
    let mut nonce_bytes = [0u8; 8];
    nonce_bytes.copy_from_slice(&raw[24..32]);
    let ct = &raw[32..64];
    let tag = &raw[64..80];

    let mut kek = derive_passphrase_kek(pass, &salt);
    let expected_mac = domain_hash(
        "XCR.KEYSTORE.MAC.V1",
        &[&kek, &ENCRYPTED_WALLET_MAGIC, &salt, &nonce_bytes, ct],
    )
    .0;
    if !ct_eq_slice(tag, &expected_mac[..16]) {
        xcr_crypto::zeroize_bytes(&mut kek);
        return Err(KeystoreError::InvalidPassword);
    }
    let ks = domain_hash("XCR.KEYSTORE.STREAM.V1", &[&kek, &salt, &nonce_bytes]).0;
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = ct[i] ^ ks[i];
    }
    xcr_crypto::zeroize_bytes(&mut kek);
    Ok(ZeroizingSeed::new(seed))
}

fn legacy_slot_keystream(kek: &[u8; 32], salt: &[u8], nonce: &[u8]) -> [u8; 32] {
    domain_hash("XCR.DURESS.SLOT_STREAM.V1", &[kek, salt, nonce]).0
}

fn legacy_slot_check_value(
    magic: &[u8; 8],
    role: SlotRole,
    kek: &[u8; 32],
    salt: &[u8],
    nonce: &[u8],
    ct: &[u8],
) -> [u8; 32] {
    domain_hash(role.check_domain(), &[kek, magic, salt, nonce, ct]).0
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
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let mut salt_nonce = [0u8; 24];
    os_random_fill(&mut salt_nonce);
    let (salt, nonce) = salt_nonce.split_at(16);
    let salt16: [u8; 16] = salt.try_into().expect("16 bytes");
    let mut kek = if *magic == PAIRED_HARDENED_WALLET_MAGIC {
        derive_passphrase_kek_v3(passphrase, &salt16)
    } else {
        derive_passphrase_kek(passphrase, &salt16)
    };
    let mut ks = legacy_slot_keystream(&kek, salt, nonce);
    let mut ct = [0u8; 32];
    for i in 0..32 {
        ct[i] = seed[i] ^ ks[i];
    }
    xcr_secrets::wipe_bytes(&mut ks);
    let check = legacy_slot_check_value(magic, role, &kek, salt, nonce, &ct);
    xcr_secrets::wipe_bytes(&mut kek);

    let mut out = [0u8; LEGACY_SLOT_LEN];
    out[..24].copy_from_slice(&salt_nonce);
    xcr_secrets::wipe_bytes(&mut salt_nonce);
    out[24..56].copy_from_slice(&ct);
    out[56..72].copy_from_slice(&check[..16]);
    Ok(out)
}

/// Tries `passphrase` on one legacy slot. Always does the full key stretch, so timing says nothing.
pub(crate) fn open_legacy_slot(
    magic: &[u8; 8],
    slot: &[u8],
    passphrase: &str,
) -> Option<(ZeroizingSeed, SlotRole)> {
    let salt16: [u8; 16] = slot[..16].try_into().ok()?;
    let nonce = &slot[16..24];
    let ct = &slot[24..56];
    let tag = &slot[56..72];
    let mut kek = if *magic == PAIRED_HARDENED_WALLET_MAGIC {
        derive_passphrase_kek_v3(passphrase, &salt16)
    } else {
        derive_passphrase_kek(passphrase, &salt16)
    };
    let mut found = None;
    for role in SlotRole::ALL {
        let expected = legacy_slot_check_value(magic, role, &kek, &salt16, nonce, ct);
        if ct_eq_slice(tag, &expected[..16]) && found.is_none() {
            found = Some(role);
        }
    }
    let out = found.map(|role| {
        let mut ks = legacy_slot_keystream(&kek, &salt16, nonce);
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = ct[i] ^ ks[i];
        }
        xcr_secrets::wipe_bytes(&mut ks);
        let z = ZeroizingSeed::new(seed);
        xcr_secrets::wipe_bytes(&mut seed);
        (z, role)
    });
    xcr_secrets::wipe_bytes(&mut kek);
    out
}

// The legacy headers stay readable for wallets made by earlier builds.
const _: () = assert!(ENCRYPTED_WALLET_MAGIC[7] == b'1' && PAIRED_WALLET_MAGIC[7] == b'2');
const _: () = assert!(PAIRED_WALLET_LEN != LEGACY_PAIRED_WALLET_LEN);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore_v6::{
        is_encrypted_wallet_bytes, is_paired_wallet_bytes, keystore_needs_upgrade,
        seal_paired_wallet, unseal_keystore,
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
            unseal_keystore(&sealed, None).err(),
            Some(KeystoreError::PasswordRequired)
        );
        assert_eq!(
            unseal_keystore(&sealed, Some("wrong-pass")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        let mut tampered = sealed;
        tampered[40] ^= 0x80;
        assert_eq!(
            unseal_keystore(&tampered, Some("correct-horse-battery")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        let unlocked = unseal_keystore(&sealed, Some("correct-horse-battery")).unwrap();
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
            unseal_keystore(&v1, Some("wrong")).err(),
            Some(KeystoreError::InvalidPassword)
        );
        assert_eq!(
            unseal_keystore(&v1, Some("legacy-passphrase"))
                .unwrap()
                .as_bytes(),
            &orig
        );

        let v6 = seal_paired_wallet(&orig, "paired-passphrase").unwrap();
        assert!(is_paired_wallet_bytes(&v6));
        assert!(is_encrypted_wallet_bytes(&v6));
        assert!(!keystore_needs_upgrade(&v6));
        assert_eq!(
            unseal_keystore(&v6, Some("paired-passphrase"))
                .unwrap()
                .as_bytes(),
            &orig
        );

        let mut plain = [0u8; 40];
        plain[..8].copy_from_slice(&PLAIN_WALLET_MAGIC);
        plain[8..].copy_from_slice(&orig);
        assert!(!is_encrypted_wallet_bytes(&plain));
        assert!(!keystore_needs_upgrade(&plain));
        assert_eq!(unseal_keystore(&plain, None).unwrap().as_bytes(), &orig);
    }
}
