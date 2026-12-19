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

//! **Argon2id + ChaCha20-Poly1305 wallet keystore (`XCRENC06` two-slot & `XCRENC05` one-slot).**
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `XCRENC05` / `XCRENC06` Argon2id + ChaCha20-Poly1305 byte
//!   codecs, headers, and openers now delegate to `xcr-protocol` (`xcr_crypto::keystore_codec`),
//!   while OS-randomness sealing wrappers remain here.
//!
//! Every wallet file written today is the two-slot `XCRENC06` file: a 20-byte header naming the
//! Argon2id key-derivation cost, followed by two 65-byte AEAD-sealed slots (one of which holds
//! either random noise or a duress decoy; see [`crate::duress_policy`]).
//!
//! ```text
//! header (20B): [magic (8B)][m_kib: u32 LE][t: u32 LE][p: u32 LE]
//! slot   (65B): [salt (16B)][ChaCha20-Poly1305(seed (32B) || role (1B)) (33B)][tag (16B)]
//! XCRENC05 = header + 1 slot = 85 bytes        XCRENC06 = header + 2 slots = 150 bytes
//! ```

use xcr_crypto::Argon2Params;
use xcr_crypto::keystore_codec::{
    self as proto, seal_one_slot_wallet_with_salt, seal_paired_wallet_with_entropy,
};
use xcr_crypto::os_random_fill;

pub use xcr_crypto::keystore_codec::{
    KEYSTORE_HEADER_LEN, KEYSTORE_KDF, KEYSTORE_KDF_MAX_LANES, KEYSTORE_KDF_MAX_PASSES,
    KEYSTORE_SLOT_LEN, KeystoreError, ONE_SLOT_WALLET_LEN, ONE_SLOT_WALLET_MAGIC, OpenedWallet,
    PAIRED_ARGON2_WALLET_MAGIC, PAIRED_WALLET_LEN, SlotRole, is_argon2_one_slot_wallet_bytes,
    is_encrypted_wallet_bytes, is_paired_wallet_bytes, is_wallet_file_bytes, keystore_header,
    newer_wallet_format,
};
pub(crate) use xcr_crypto::keystore_codec::{
    is_current_paired_wallet_bytes as is_current_paired, seal_keystore_slot_with_salt, slot_range,
};
pub use xcr_secrets::passphrase::ZeroizingPassphrase;
pub use xcr_secrets::zeroizing_seed::*;

/// Maximum Argon2id memory accepted from an untrusted keystore header (`256 MiB`).
pub const MAX_M_COST_KIB: u32 = 262_144;
/// Alias for [`MAX_M_COST_KIB`] capping untrusted keystore memory allocations (`256 MiB`).
pub const KEYSTORE_KDF_MAX_KIB: u32 = MAX_M_COST_KIB;
/// Maximum Argon2id total work factor (`m_kib * t <= 512 MiB-passes`) accepted from an untrusted
/// keystore header so a 150-byte file cannot trigger a 128 GiB-pass DoS.
pub const MAX_KDF_WORK_FACTOR: u64 = 524_288;

#[inline]
fn params_within_dos_cap(params: Argon2Params) -> bool {
    params.m_kib <= MAX_M_COST_KIB
        && u64::from(params.m_kib).saturating_mul(u64::from(params.t)) <= MAX_KDF_WORK_FACTOR
}

/// Parses and validates a 20-byte Argon2id keystore header against RFC 9106 limits and local DoS
/// caps (`m_kib <= 256 MiB`, `m_kib * t <= 512 MiB-passes`).
pub fn parse_keystore_header(raw: &[u8]) -> Option<([u8; KEYSTORE_HEADER_LEN], Argon2Params)> {
    let (h, params) = proto::parse_keystore_header(raw)?;
    if !params_within_dos_cap(params) {
        return None;
    }
    Some((h, params))
}

/// Returns `true` when an encrypted keystore should be upgraded to `XCRENC06` at [`KEYSTORE_KDF`].
pub fn keystore_needs_upgrade(raw: &[u8]) -> bool {
    if !is_encrypted_wallet_bytes(raw) {
        return false;
    }
    if !is_current_paired(raw) {
        return true;
    }
    match parse_keystore_header(raw) {
        Some((_, p)) => p.m_kib < KEYSTORE_KDF.m_kib || p.t < KEYSTORE_KDF.t,
        None => true,
    }
}

/// Derives the 32-byte ChaCha20-Poly1305 slot key via Argon2id, enforcing local DoS caps.
pub fn derive_keystore_key(
    passphrase: &str,
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<[u8; 32], KeystoreError> {
    if !params_within_dos_cap(params) {
        return Err(KeystoreError::MalformedHeader);
    }
    proto::derive_keystore_key(passphrase, salt, params)
}

/// Like [`derive_keystore_key`], wrapping the derived key in a [`ZeroizingSeed`] that wipes on
/// drop.
pub fn derive_keystore_key_zeroizing(
    passphrase: &str,
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<ZeroizingSeed, KeystoreError> {
    let mut raw = derive_keystore_key(passphrase, salt, params)?;
    let wrapped = ZeroizingSeed::new(raw);
    xcr_secrets::wipe_bytes(&mut raw);
    Ok(wrapped)
}

/// Attempts to open one 65-byte Argon2id keystore slot with `passphrase`, enforcing local DoS
/// caps before running Argon2id.
pub fn open_keystore_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    slot: &[u8],
    passphrase: &str,
) -> Result<Option<(ZeroizingSeed, u8)>, KeystoreError> {
    parse_keystore_header(header).ok_or(KeystoreError::MalformedHeader)?;
    proto::open_keystore_slot(header, slot, passphrase)
}

/// Opens a two-slot keystore (`XCRENC06`, `XCRENC04`, or `XCRENC02`), enforcing local Argon2id
/// DoS caps before running the KDF.
pub fn open_paired_wallet(raw: &[u8], passphrase: &str) -> Result<OpenedWallet, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if is_current_paired(raw) {
        parse_keystore_header(raw).ok_or(KeystoreError::MalformedHeader)?;
    }
    proto::open_paired_wallet(raw, passphrase)
}

/// Opens any recognized wallet byte slice (`XCRSEED1` or `XCRENC01`–`XCRENC06`) and returns its
/// seed, role, and optional slot index, enforcing local Argon2id DoS caps.
pub fn open_any_wallet(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<OpenedWallet, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if is_current_paired(raw) || is_argon2_one_slot_wallet_bytes(raw) {
        parse_keystore_header(raw).ok_or(KeystoreError::MalformedHeader)?;
    }
    proto::open_any_wallet(raw, passphrase)
}

/// Opens any recognized wallet byte slice (`XCRSEED1` or `XCRENC01`–`XCRENC06`) and returns its
/// zeroizing seed, enforcing local Argon2id DoS caps.
pub fn open_wallet_bytes(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if is_current_paired(raw) || is_argon2_one_slot_wallet_bytes(raw) {
        parse_keystore_header(raw).ok_or(KeystoreError::MalformedHeader)?;
    }
    proto::open_wallet_bytes(raw, passphrase)
}

/// Alias for [`open_wallet_bytes`].
#[inline]
pub fn unseal_keystore(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
    open_wallet_bytes(raw, passphrase)
}

/// Seals `seed` and its `role` byte under `passphrase` as one Argon2id slot of the file whose
/// header is `header`. A fresh random salt every time, so the key is never reused and the nonce
/// can be zero.
pub fn seal_keystore_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    seed: &[u8; 32],
    role: u8,
    passphrase: &str,
) -> Result<[u8; KEYSTORE_SLOT_LEN], KeystoreError> {
    parse_keystore_header(header).ok_or(KeystoreError::MalformedHeader)?;
    let mut salt = [0u8; 16];
    os_random_fill(&mut salt);
    let res = seal_keystore_slot_with_salt(header, seed, role, passphrase, salt);
    xcr_secrets::wipe_bytes(&mut salt);
    res
}

pub(crate) fn current_header(raw: &[u8]) -> Result<[u8; KEYSTORE_HEADER_LEN], KeystoreError> {
    parse_keystore_header(raw)
        .map(|(h, _)| h)
        .ok_or(KeystoreError::MalformedHeader)
}

pub(crate) fn new_header() -> [u8; KEYSTORE_HEADER_LEN] {
    keystore_header(&PAIRED_ARGON2_WALLET_MAGIC, KEYSTORE_KDF)
}

/// Seals `seed` in one `XCRENC06` slot of the file whose header is `header`.
#[inline]
pub(crate) fn seal_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    seed: &[u8; 32],
    passphrase: &str,
    role: SlotRole,
) -> Result<[u8; KEYSTORE_SLOT_LEN], KeystoreError> {
    seal_keystore_slot(header, seed, role.code(), passphrase)
}

fn noise_slot() -> [u8; KEYSTORE_SLOT_LEN] {
    let mut s = [0u8; KEYSTORE_SLOT_LEN];
    os_random_fill(&mut s);
    s
}

pub(crate) fn random_slot_index() -> usize {
    let mut b = [0u8; 1];
    os_random_fill(&mut b);
    usize::from(b[0] & 1)
}

pub(crate) fn seal_alone_in_slot(
    seed: &[u8; 32],
    passphrase: &str,
    mine: usize,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    let mut salt = [0u8; 16];
    os_random_fill(&mut salt);
    let res =
        seal_paired_wallet_with_entropy(seed, passphrase, KEYSTORE_KDF, mine, salt, noise_slot());
    xcr_secrets::wipe_bytes(&mut salt);
    res
}

/// Seals `seed` as a new `XCRENC06` two-slot wallet file at [`KEYSTORE_KDF`]: the wallet in a
/// random slot, random bytes in the other. Every wallet file should be written with this (or
/// [`crate::duress_policy::reseal_slot`] / [`crate::duress_policy::set_decoy`] /
/// [`crate::duress_policy::clear_decoy`]), so files with and without a decoy look alike.
pub fn seal_paired_wallet(
    seed: &[u8; 32],
    passphrase: &str,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    seal_alone_in_slot(seed, passphrase, random_slot_index())
}

/// Seals `seed` into a one-slot Argon2id `XCRENC05` file at [`KEYSTORE_KDF`].
///
/// Wallet files should use the two-slot [`seal_paired_wallet`] instead, so that a file with a
/// duress PIN looks like every other; this one-slot form is for keystores that never carry a
/// decoy (a server's hot wallet, an export).
pub fn seal_keystore(
    seed: &[u8; 32],
    passphrase: &str,
) -> Result<[u8; ONE_SLOT_WALLET_LEN], KeystoreError> {
    let mut salt = [0u8; 16];
    os_random_fill(&mut salt);
    let res = seal_one_slot_wallet_with_salt(seed, passphrase, KEYSTORE_KDF, salt);
    xcr_secrets::wipe_bytes(&mut salt);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore_legacy::PLAIN_WALLET_MAGIC;
    use xcr_crypto::Argon2Params;
    use xcr_secrets::key_file::{PLAIN_WALLET, SEALED_WALLET};

    const MAIN: [u8; 32] = [0x11; 32];

    /// The fixtures in `tests/vectors/wallet_files/`: one file of every version ever written.
    const FIXTURE_SEED: [u8; 32] = *b"credits wallet fixture seed 0001";
    const FIXTURE_DECOY: [u8; 32] = *b"credits wallet fixture decoy 001";
    const FIXTURE_PASS: &str = "correct horse battery staple";
    const FIXTURE_PIN: &str = "2580";

    const FROZEN: &str = "The current wallet file format (XCRENC06 / XCRENC05) no longer \
        serialises the fixed fixture to the same bytes. Wallet files in this format are on \
        users' disks: never change a format in place. Give the change the next version \
        (XCRENC07: raise xcr_secrets::key_file::SEALED_WALLET.newest), keep reading XCRENC06, \
        migrate it on open with a backup, and add a fixture for the new version \
        (docs/SECURITY.md, \"Wallet file versions\"). Never regenerate the existing fixtures.";

    fn reseal(
        header: &[u8; KEYSTORE_HEADER_LEN],
        slot: &[u8],
        seed: &[u8; 32],
        pass: &str,
        role: u8,
    ) -> [u8; KEYSTORE_SLOT_LEN] {
        let salt: [u8; 16] = slot[..16].try_into().unwrap();
        seal_keystore_slot_with_salt(header, seed, role, pass, salt).unwrap()
    }

    #[test]
    fn xcrenc05_seals_with_argon2id_and_refuses_tampering() {
        let orig = [0x5A; 32];
        assert_eq!(
            seal_keystore(&orig, "").err(),
            Some(KeystoreError::EmptyPassword)
        );
        let f = seal_keystore(&orig, "pw").unwrap();
        assert_eq!(&f[..8], &ONE_SLOT_WALLET_MAGIC);
        assert_eq!(parse_keystore_header(&f).unwrap().1, KEYSTORE_KDF);
        assert_ne!(f, seal_keystore(&orig, "pw").unwrap());
        for i in [10, 20, 40, 60, ONE_SLOT_WALLET_LEN - 1] {
            let mut t = f;
            t[i] ^= 1;
            assert!(open_wallet_bytes(&t, Some("pw")).is_err(), "byte {i}");
        }
        assert_eq!(open_wallet_bytes(&f, Some("pw")).unwrap().as_bytes(), &orig);
    }

    #[test]
    fn the_slot_key_is_argon2id_of_the_passphrase() {
        let p = Argon2Params {
            m_kib: 64,
            t: 1,
            p: 1,
        };
        let k = derive_keystore_key("pw", &[7; 16], p).unwrap();
        let plain: [u8; 32] = xcr_crypto::argon2id(p, b"pw", &[7; 16]).unwrap();
        assert_ne!(k, plain);
        let mut with_ad = [0u8; 32];
        xcr_crypto::argon2(
            xcr_crypto::Argon2Variant::Id,
            p,
            b"pw",
            &[7; 16],
            &[],
            b"XCR.KEYSTORE.ARGON2ID.V1",
            &mut with_ad,
        )
        .unwrap();
        assert_eq!(k, with_ad);
    }

    #[test]
    fn a_new_file_opens_with_its_password_only() {
        let f = seal_paired_wallet(&MAIN, "correct horse").unwrap();
        assert!(is_paired_wallet_bytes(&f));
        let o = open_paired_wallet(&f, "correct horse").unwrap();
        assert_eq!(o.seed.as_bytes(), &MAIN);
        assert_eq!(o.role, SlotRole::Alone);
        assert_eq!(
            open_paired_wallet(&f, "wrong").err(),
            Some(KeystoreError::InvalidPassword)
        );
        assert_eq!(
            open_wallet_bytes(&f, Some("correct horse"))
                .unwrap()
                .as_bytes(),
            &MAIN
        );
    }

    #[test]
    fn the_header_names_the_argon2id_cost_and_is_authenticated() {
        let f = seal_paired_wallet(&MAIN, "pw-one").unwrap();
        let (_, p) = parse_keystore_header(&f).unwrap();
        assert_eq!(p, KEYSTORE_KDF);
        assert!(!keystore_needs_upgrade(&f));
        let mut weak = f;
        weak[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            open_paired_wallet(&weak, "pw-one").err(),
            Some(KeystoreError::InvalidPassword)
        );
        let mut huge = f;
        huge[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            open_paired_wallet(&huge, "pw-one").err(),
            Some(KeystoreError::MalformedHeader)
        );
    }

    // CLAIM-WAL-01
    #[test]
    fn the_current_wallet_file_format_has_not_changed() {
        assert_eq!(
            SEALED_WALLET.magic(SEALED_WALLET.newest).as_bytes(),
            PAIRED_ARGON2_WALLET_MAGIC,
            "{FROZEN}"
        );
        assert_eq!(
            PLAIN_WALLET.magic(PLAIN_WALLET.newest).as_bytes(),
            PLAIN_WALLET_MAGIC,
            "{FROZEN}"
        );
        assert_eq!(
            (KEYSTORE_HEADER_LEN, KEYSTORE_SLOT_LEN, PAIRED_WALLET_LEN),
            (20, 65, 150),
            "{FROZEN}"
        );

        for (fixture, decoy) in [
            (
                &include_bytes!("../tests/vectors/wallet_files/xcrenc06.wallet")[..],
                false,
            ),
            (
                &include_bytes!("../tests/vectors/wallet_files/xcrenc06-decoy.wallet")[..],
                true,
            ),
        ] {
            let (header, params) = parse_keystore_header(fixture).unwrap();
            assert_eq!(
                header,
                keystore_header(&PAIRED_ARGON2_WALLET_MAGIC, params),
                "{FROZEN}"
            );
            let mut rebuilt = [0u8; PAIRED_WALLET_LEN];
            rebuilt[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
            if decoy {
                let s0 = &fixture[slot_range(0)];
                let s1 = &fixture[slot_range(1)];
                rebuilt[slot_range(0)].copy_from_slice(&reseal(
                    &header,
                    s0,
                    &FIXTURE_SEED,
                    FIXTURE_PASS,
                    SlotRole::Guarded.code(),
                ));
                rebuilt[slot_range(1)].copy_from_slice(&reseal(
                    &header,
                    s1,
                    &FIXTURE_DECOY,
                    FIXTURE_PIN,
                    SlotRole::Decoy.code(),
                ));
            } else {
                rebuilt[slot_range(0)].copy_from_slice(&fixture[slot_range(0)]);
                let s1 = &fixture[slot_range(1)];
                rebuilt[slot_range(1)].copy_from_slice(&reseal(
                    &header,
                    s1,
                    &FIXTURE_SEED,
                    FIXTURE_PASS,
                    SlotRole::Alone.code(),
                ));
            }
            assert!(rebuilt[..] == fixture[..], "{FROZEN}");
            let opened = open_paired_wallet(fixture, FIXTURE_PASS).expect(FROZEN);
            assert_eq!(opened.seed.as_bytes(), &FIXTURE_SEED, "{FROZEN}");
            assert!(!keystore_needs_upgrade(fixture), "{FROZEN}");
        }

        let one = include_bytes!("../tests/vectors/wallet_files/xcrenc05.wallet");
        let (header, params) = parse_keystore_header(one).unwrap();
        assert_eq!(
            header,
            keystore_header(&ONE_SLOT_WALLET_MAGIC, params),
            "{FROZEN}"
        );
        let mut rebuilt = header.to_vec();
        rebuilt.extend_from_slice(&reseal(
            &header,
            &one[KEYSTORE_HEADER_LEN..],
            &FIXTURE_SEED,
            FIXTURE_PASS,
            0,
        ));
        assert!(rebuilt[..] == one[..], "{FROZEN}");
        assert_eq!(
            open_wallet_bytes(one, Some(FIXTURE_PASS))
                .expect(FROZEN)
                .as_bytes(),
            &FIXTURE_SEED
        );
    }

    #[test]
    fn kdf_dos_caps_reject_excessive_memory_and_work_factor_immediately() {
        let base = seal_paired_wallet(&MAIN, "pw-dos").unwrap();

        // > 256 MiB memory rejected immediately without running Argon2id.
        let mut over_mem = base;
        over_mem[8..12].copy_from_slice(&(MAX_M_COST_KIB + 1).to_le_bytes());
        over_mem[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert!(parse_keystore_header(&over_mem).is_none());
        assert_eq!(
            open_paired_wallet(&over_mem, "pw-dos").err(),
            Some(KeystoreError::MalformedHeader)
        );
        assert_eq!(
            open_wallet_bytes(&over_mem, Some("pw-dos")).err(),
            Some(KeystoreError::MalformedHeader)
        );
        assert_eq!(
            open_any_wallet(&over_mem, Some("pw-dos")).err(),
            Some(KeystoreError::MalformedHeader)
        );

        // 256 MiB * 3 passes = 768 MiB-passes > 512 MiB-passes cap rejected immediately.
        let mut over_work = base;
        over_work[8..12].copy_from_slice(&MAX_M_COST_KIB.to_le_bytes());
        over_work[12..16].copy_from_slice(&3u32.to_le_bytes());
        assert!(parse_keystore_header(&over_work).is_none());
        assert_eq!(
            open_paired_wallet(&over_work, "pw-dos").err(),
            Some(KeystoreError::MalformedHeader)
        );

        // 1 GiB * 64 passes (former upstream cap = 64 GiB-passes/slot) rejected immediately.
        let mut extreme = base;
        extreme[8..12].copy_from_slice(&(1024u32 * 1024).to_le_bytes());
        extreme[12..16].copy_from_slice(&64u32.to_le_bytes());
        assert!(parse_keystore_header(&extreme).is_none());
        assert_eq!(
            derive_keystore_key(
                "pw-dos",
                &[1; 16],
                Argon2Params {
                    m_kib: MAX_M_COST_KIB,
                    t: 3,
                    p: 1,
                }
            )
            .err(),
            Some(KeystoreError::MalformedHeader)
        );

        // Exactly at cap (256 MiB * 2 passes == 512 MiB-passes) parses cleanly.
        let mut at_cap = base;
        at_cap[8..12].copy_from_slice(&MAX_M_COST_KIB.to_le_bytes());
        at_cap[12..16].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_keystore_header(&at_cap).is_some());
    }
}
