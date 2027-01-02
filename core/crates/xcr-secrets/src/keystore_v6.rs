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

//! Pre-KDF untrusted `XCRENC05` / `XCRENC06` keystore validation and bounded-cost opening.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: All `XCRENC05` / `XCRENC06` byte layouts, KDF associated data,
//!   and AEAD verification delegate 100% to `xcr_crypto::keystore_codec` without duplicating wire
//!   codecs.
//!
//! Before running Argon2id on untrusted or imported keystore bytes, this module strictly enforces:
//! 1. Exact magic + byte-length slot framing (`1` slot = `85` bytes for `XCRENC05`, `2` slots =
//!    `150` bytes for `XCRENC06`; strictly `<= MAX_KEYSTORE_SLOTS` = `2` slots, rejecting extra
//!    or truncated slots instantaneously).
//! 2. [`UNTRUSTED_MAX_KDF_WORK_FACTOR`] (`512 MiB-passes` = `524,288 KiB-passes`) across the
//!    combined worst-case slot count (`slot_count * m_kib * t <= UNTRUSTED_MAX_KDF_WORK_FACTOR`),
//!    along with [`UNTRUSTED_MAX_KDF_MEMORY_KIB`] (`256 MiB`), [`UNTRUSTED_MAX_KDF_ITERATIONS`]
//!    (`64`), and [`UNTRUSTED_MAX_KDF_LANES`] (`16`).
//!
//! Production `XCRENC06` keystores (`64 MiB, t = 3, p = 1`, `2` slots) consume
//! `2 * 192 = 384 MiB-passes <= 512 MiB-passes`, while adversarial keystore files claiming
//! multi-GiB RAM, huge iteration counts, or >2 slots are rejected in microseconds without
//! allocating Argon2id memory.

use xcr_crypto::Argon2Params;
use xcr_crypto::keystore_codec::{
    self as proto, KEYSTORE_HEADER_LEN, KEYSTORE_SLOT_LEN, KeystoreError, ONE_SLOT_WALLET_LEN,
    ONE_SLOT_WALLET_MAGIC, OpenedWallet, PAIRED_ARGON2_WALLET_MAGIC, PAIRED_WALLET_LEN, SlotRole,
    newer_wallet_format, slot_range,
};

use crate::kdf_policy::{
    MAX_KEYSTORE_SLOTS, UNTRUSTED_MAX_KDF_ITERATIONS, UNTRUSTED_MAX_KDF_LANES,
    UNTRUSTED_MAX_KDF_MEMORY_KIB, UNTRUSTED_MAX_KDF_WORK_FACTOR, validate_kdf_params_for_slots,
    validate_untrusted_kdf_params,
};
use crate::wipe::wipe_bytes;
use crate::zeroizing_seed::ZeroizingSeed;

/// Validated `XCRENC05` or `XCRENC06` keystore header whose KDF parameters and slot count have
/// already passed pre-KDF DoS bounds checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedKeystoreHeader {
    pub header: [u8; KEYSTORE_HEADER_LEN],
    pub params: Argon2Params,
    pub slot_count: usize,
}

fn parse_magic_and_slot_count(raw: &[u8]) -> Result<usize, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if raw.len() < KEYSTORE_HEADER_LEN {
        return Err(KeystoreError::MalformedHeader);
    }
    let magic = &raw[..8];
    let body_len = raw.len() - KEYSTORE_HEADER_LEN;
    if !body_len.is_multiple_of(KEYSTORE_SLOT_LEN) {
        return Err(KeystoreError::MalformedHeader);
    }
    let actual_slots = body_len / KEYSTORE_SLOT_LEN;
    if actual_slots == 0 || actual_slots > MAX_KEYSTORE_SLOTS {
        return Err(KeystoreError::MalformedHeader);
    }
    if magic == ONE_SLOT_WALLET_MAGIC {
        if raw.len() != ONE_SLOT_WALLET_LEN || actual_slots != 1 {
            return Err(KeystoreError::MalformedHeader);
        }
        Ok(1)
    } else if magic == PAIRED_ARGON2_WALLET_MAGIC {
        if raw.len() != PAIRED_WALLET_LEN || actual_slots != 2 {
            return Err(KeystoreError::MalformedHeader);
        }
        Ok(2)
    } else {
        Err(KeystoreError::MalformedHeader)
    }
}

/// Parses and validates an untrusted `XCRENC05` or `XCRENC06` keystore header strictly BEFORE
/// running Argon2id, enforcing both [`MAX_KEYSTORE_SLOTS`] (`<= 2`) and explicit per-call KDF
/// memory, iteration, lane, and combined multi-slot work-factor ceilings.
pub fn parse_keystore_header_with_slot_and_work_cap(
    raw: &[u8],
    max_memory_kib: u32,
    max_iterations: u32,
    max_lanes: u32,
    max_total_work_kib_passes: u64,
) -> Result<ValidatedKeystoreHeader, KeystoreError> {
    let slot_count = parse_magic_and_slot_count(raw)?;
    let header: [u8; KEYSTORE_HEADER_LEN] = raw[..KEYSTORE_HEADER_LEN]
        .try_into()
        .map_err(|_| KeystoreError::MalformedHeader)?;
    let word = |i: usize| -> Result<u32, KeystoreError> {
        let slice = header.get(i..i + 4).ok_or(KeystoreError::MalformedHeader)?;
        let bytes: [u8; 4] = slice
            .try_into()
            .map_err(|_| KeystoreError::MalformedHeader)?;
        Ok(u32::from_le_bytes(bytes))
    };
    let params = Argon2Params {
        m_kib: word(8)?,
        t: word(12)?,
        p: word(16)?,
    };
    validate_kdf_params_for_slots(
        params,
        slot_count,
        max_memory_kib,
        max_iterations,
        max_lanes,
        max_total_work_kib_passes,
    )
    .map_err(|_| KeystoreError::MalformedHeader)?;
    Ok(ValidatedKeystoreHeader {
        header,
        params,
        slot_count,
    })
}

/// Parses and validates an untrusted or imported `XCRENC05` / `XCRENC06` keystore header strictly
/// BEFORE running Argon2id, enforcing [`UNTRUSTED_MAX_KDF_WORK_FACTOR`] across all slots (`<= 2`)
/// plus [`UNTRUSTED_MAX_KDF_MEMORY_KIB`], [`UNTRUSTED_MAX_KDF_ITERATIONS`], and
/// [`UNTRUSTED_MAX_KDF_LANES`].
pub fn parse_untrusted_keystore_header(
    raw: &[u8],
) -> Result<ValidatedKeystoreHeader, KeystoreError> {
    parse_keystore_header_with_slot_and_work_cap(
        raw,
        UNTRUSTED_MAX_KDF_MEMORY_KIB,
        UNTRUSTED_MAX_KDF_ITERATIONS,
        UNTRUSTED_MAX_KDF_LANES,
        UNTRUSTED_MAX_KDF_WORK_FACTOR,
    )
}

/// Derives an untrusted keystore slot key via Argon2id only after verifying `params` and
/// `slot_count` against [`UNTRUSTED_MAX_KDF_WORK_FACTOR`] and [`MAX_KEYSTORE_SLOTS`].
pub fn derive_untrusted_keystore_key(
    passphrase: &str,
    salt: &[u8; 16],
    params: Argon2Params,
    slot_count: usize,
) -> Result<ZeroizingSeed, KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    validate_untrusted_kdf_params(params, slot_count)
        .map_err(|_| KeystoreError::MalformedHeader)?;
    let mut raw = proto::derive_keystore_key(passphrase, salt, params)?;
    let wrapped = ZeroizingSeed::new(raw);
    wipe_bytes(&mut raw);
    Ok(wrapped)
}

/// Opens an untrusted or imported `XCRENC05` (1-slot) or `XCRENC06` (2-slot) keystore under
/// [`UNTRUSTED_MAX_KDF_WORK_FACTOR`] and the strict dual-slot cap ([`MAX_KEYSTORE_SLOTS`] = `2`),
/// rejecting malicious headers and oversized slot layouts instantaneously BEFORE invoking Argon2id.
pub fn open_untrusted_keystore_v6(
    raw: &[u8],
    passphrase: &str,
) -> Result<OpenedWallet, KeystoreError> {
    let validated = parse_untrusted_keystore_header(raw)?;
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    if validated.slot_count == 1 {
        let slot = &raw[KEYSTORE_HEADER_LEN..ONE_SLOT_WALLET_LEN];
        return match proto::open_keystore_slot(&validated.header, slot, passphrase)? {
            Some((seed, _)) => Ok(OpenedWallet {
                seed,
                role: SlotRole::Alone,
                slot: None,
            }),
            None => Err(KeystoreError::InvalidPassword),
        };
    }
    for idx in 0..validated.slot_count.min(MAX_KEYSTORE_SLOTS) {
        if let Some((seed, role_byte)) =
            proto::open_keystore_slot(&validated.header, &raw[slot_range(idx)], passphrase)?
            && let Some(role) = SlotRole::from_code(role_byte)
        {
            return Ok(OpenedWallet {
                seed,
                role,
                slot: Some(idx),
            });
        }
    }
    Err(KeystoreError::InvalidPassword)
}

/// Opens any untrusted or imported wallet byte slice (`XCRSEED1` or `XCRENC01`–`XCRENC06`),
/// enforcing [`UNTRUSTED_MAX_KDF_WORK_FACTOR`] and the strict dual-slot cap
/// ([`MAX_KEYSTORE_SLOTS`] = `2`) on `XCRENC05`/`XCRENC06` BEFORE executing Argon2id, and failing
/// closed with [`KeystoreError::UnexpectedPlaintext`] if a passphrase is provided for plaintext
/// `XCRSEED1`.
pub fn open_untrusted_wallet_bytes(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<OpenedWallet, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if raw.len() >= 8
        && (&raw[..8] == PAIRED_ARGON2_WALLET_MAGIC.as_slice()
            || &raw[..8] == ONE_SLOT_WALLET_MAGIC.as_slice())
    {
        // Validate KDF parameters and slot count BEFORE prompting/requiring password or running KDF.
        let _ = parse_untrusted_keystore_header(raw)?;
        let pw = passphrase.ok_or(KeystoreError::PasswordRequired)?;
        return open_untrusted_keystore_v6(raw, pw);
    }
    proto::open_any_wallet(raw, passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use xcr_crypto::keystore_codec::{
        KEYSTORE_KDF, PLAIN_WALLET_MAGIC, keystore_header, seal_one_slot_wallet_with_salt,
        seal_paired_wallet_with_decoy_entropy, seal_paired_wallet_with_entropy, seal_plain_wallet,
    };

    const FAST_PARAMS: Argon2Params = Argon2Params {
        m_kib: 64,
        t: 1,
        p: 1,
    };

    #[test]
    fn untrusted_keystore_rejects_oversized_kdf_and_excessive_slots_before_kdf_execution() {
        let seed = [0x22u8; 32];
        let base = seal_paired_wallet_with_entropy(
            &seed,
            "passphrase",
            FAST_PARAMS,
            0,
            [0x11; 16],
            [0x99; KEYSTORE_SLOT_LEN],
        )
        .unwrap();

        let start = Instant::now();

        // 1. Multi-GiB memory DoS header rejected instantaneously.
        let mut huge_mem = base;
        huge_mem[8..12].copy_from_slice(&(2 * 1024 * 1024u32).to_le_bytes());
        huge_mem[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            open_untrusted_keystore_v6(&huge_mem, "passphrase").unwrap_err(),
            KeystoreError::MalformedHeader
        );
        assert_eq!(
            open_untrusted_wallet_bytes(&huge_mem, Some("passphrase")).unwrap_err(),
            KeystoreError::MalformedHeader
        );

        // 2. Dual-slot amplification attack: 256 MiB * 2 passes = 512 MiB-passes per slot,
        //    which across 2 slots is 1,024 MiB-passes > UNTRUSTED_MAX_KDF_WORK_FACTOR (512 MiB-passes)!
        let mut dual_slot_over_budget = base;
        dual_slot_over_budget[8..12].copy_from_slice(&UNTRUSTED_MAX_KDF_MEMORY_KIB.to_le_bytes());
        dual_slot_over_budget[12..16].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            parse_untrusted_keystore_header(&dual_slot_over_budget).unwrap_err(),
            KeystoreError::MalformedHeader
        );
        assert_eq!(
            open_untrusted_keystore_v6(&dual_slot_over_budget, "passphrase").unwrap_err(),
            KeystoreError::MalformedHeader
        );
        assert_eq!(
            derive_untrusted_keystore_key(
                "passphrase",
                &[0x11; 16],
                Argon2Params {
                    m_kib: UNTRUSTED_MAX_KDF_MEMORY_KIB,
                    t: 2,
                    p: 1,
                },
                2,
            )
            .err(),
            Some(KeystoreError::MalformedHeader)
        );

        // 3. Single-slot 256 MiB * 3 passes = 768 MiB-passes > 512 MiB-passes rejected immediately.
        let one_slot =
            seal_one_slot_wallet_with_salt(&seed, "passphrase", FAST_PARAMS, [0x33; 16]).unwrap();
        let mut one_over_work = one_slot;
        one_over_work[8..12].copy_from_slice(&UNTRUSTED_MAX_KDF_MEMORY_KIB.to_le_bytes());
        one_over_work[12..16].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            open_untrusted_keystore_v6(&one_over_work, "passphrase").unwrap_err(),
            KeystoreError::MalformedHeader
        );

        // 4. Excessive iterations (> 64) and excessive lanes (> 16) rejected immediately.
        let mut over_iter = base;
        over_iter[8..12].copy_from_slice(&64u32.to_le_bytes());
        over_iter[12..16].copy_from_slice(&(UNTRUSTED_MAX_KDF_ITERATIONS + 1).to_le_bytes());
        assert_eq!(
            open_untrusted_keystore_v6(&over_iter, "passphrase").unwrap_err(),
            KeystoreError::MalformedHeader
        );

        let mut over_lanes = base;
        over_lanes[8..12].copy_from_slice(&256u32.to_le_bytes());
        over_lanes[16..20].copy_from_slice(&(UNTRUSTED_MAX_KDF_LANES + 1).to_le_bytes());
        assert_eq!(
            open_untrusted_keystore_v6(&over_lanes, "passphrase").unwrap_err(),
            KeystoreError::MalformedHeader
        );

        // 5. Excessive slot counts: 3-slot XCRENC06 (20 + 3*65 = 215 B), 0-slot header-only (20 B),
        //    and 2-slot XCRENC05 (150 B) are ALL rejected instantaneously!
        let mut three_slots = Vec::with_capacity(KEYSTORE_HEADER_LEN + 3 * KEYSTORE_SLOT_LEN);
        three_slots.extend_from_slice(&base);
        three_slots.extend_from_slice(&[0xAB; KEYSTORE_SLOT_LEN]);
        assert_eq!(
            open_untrusted_keystore_v6(&three_slots, "passphrase").unwrap_err(),
            KeystoreError::MalformedHeader
        );
        assert_eq!(
            open_untrusted_wallet_bytes(&three_slots, Some("passphrase")).unwrap_err(),
            KeystoreError::MalformedHeader
        );

        let zero_slots = keystore_header(&PAIRED_ARGON2_WALLET_MAGIC, FAST_PARAMS);
        assert_eq!(
            open_untrusted_keystore_v6(&zero_slots, "passphrase").unwrap_err(),
            KeystoreError::MalformedHeader
        );

        let mut two_slot_v5 = base;
        two_slot_v5[..8].copy_from_slice(&ONE_SLOT_WALLET_MAGIC);
        assert_eq!(
            open_untrusted_keystore_v6(&two_slot_v5, "passphrase").unwrap_err(),
            KeystoreError::MalformedHeader
        );

        assert_eq!(
            derive_untrusted_keystore_key("passphrase", &[1; 16], FAST_PARAMS, 3).err(),
            Some(KeystoreError::MalformedHeader)
        );
        assert_eq!(
            derive_untrusted_keystore_key("passphrase", &[1; 16], FAST_PARAMS, 0).err(),
            Some(KeystoreError::MalformedHeader)
        );

        // Every single adversarial rejection above must complete instantaneously without running Argon2id.
        assert!(
            start.elapsed().as_millis() < 200,
            "oversized KDF / slot rejections must not execute Argon2id (took {:?})",
            start.elapsed()
        );
    }

    #[test]
    fn untrusted_keystore_accepts_valid_production_and_fast_v5_v6_and_guards_plaintext() {
        // Production KEYSTORE_KDF (64 MiB, t=3, p=1) on dual-slot XCRENC06 = 384 MiB-passes <= 512 MiB-passes.
        let mut prod_header = [0u8; PAIRED_WALLET_LEN];
        prod_header[..KEYSTORE_HEADER_LEN]
            .copy_from_slice(&keystore_header(&PAIRED_ARGON2_WALLET_MAGIC, KEYSTORE_KDF));
        let parsed = parse_untrusted_keystore_header(&prod_header).unwrap();
        assert_eq!(parsed.params, KEYSTORE_KDF);
        assert_eq!(parsed.slot_count, 2);

        // Live round-trip with dual-slot guarded + decoy XCRENC06.
        let main_seed = [0x44u8; 32];
        let decoy_seed = [0x77u8; 32];
        let paired = seal_paired_wallet_with_decoy_entropy(
            &main_seed,
            "real-pass",
            &decoy_seed,
            "decoy-pin",
            FAST_PARAMS,
            1,
            [0x12; 16],
            [0x34; 16],
        )
        .unwrap();
        let opened_main = open_untrusted_keystore_v6(&paired, "real-pass").unwrap();
        assert_eq!(opened_main.seed.as_bytes(), &main_seed);
        assert_eq!(opened_main.role, SlotRole::Guarded);
        assert_eq!(opened_main.slot, Some(1));

        let opened_decoy = open_untrusted_wallet_bytes(&paired, Some("decoy-pin")).unwrap();
        assert_eq!(opened_decoy.seed.as_bytes(), &decoy_seed);
        assert_eq!(opened_decoy.role, SlotRole::Decoy);
        assert_eq!(opened_decoy.slot, Some(0));

        // Live round-trip with one-slot XCRENC05.
        let one = seal_one_slot_wallet_with_salt(&main_seed, "one-pass", FAST_PARAMS, [0x56; 16])
            .unwrap();
        let opened_one = open_untrusted_wallet_bytes(&one, Some("one-pass")).unwrap();
        assert_eq!(opened_one.seed.as_bytes(), &main_seed);
        assert_eq!(opened_one.role, SlotRole::Alone);
        assert_eq!(opened_one.slot, None);

        // Newer format refused with NewerFormat, plaintext with passphrase refused with UnexpectedPlaintext.
        let mut v7 = paired;
        v7[..8].copy_from_slice(b"XCRENC07");
        assert_eq!(
            open_untrusted_wallet_bytes(&v7, Some("real-pass")).unwrap_err(),
            KeystoreError::NewerFormat(*b"XCRENC07")
        );

        let plain = seal_plain_wallet(&main_seed);
        assert_eq!(&plain[..8], &PLAIN_WALLET_MAGIC);
        assert_eq!(
            open_untrusted_wallet_bytes(&plain, None)
                .unwrap()
                .seed
                .as_bytes(),
            &main_seed
        );
        assert_eq!(
            open_untrusted_wallet_bytes(&plain, Some("unexpected")).unwrap_err(),
            KeystoreError::UnexpectedPlaintext
        );
    }
}
