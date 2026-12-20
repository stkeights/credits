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
use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::keystore_codec::{self as proto};
use xcr_crypto::os_random_fill;

pub use xcr_crypto::keystore_codec::{
    KEYSTORE_HEADER_LEN, KEYSTORE_KDF, KEYSTORE_SLOT_LEN, KeystoreError, ONE_SLOT_WALLET_LEN,
    ONE_SLOT_WALLET_MAGIC, OpenedWallet, PAIRED_ARGON2_WALLET_MAGIC, PAIRED_WALLET_LEN, SlotRole,
    is_argon2_one_slot_wallet_bytes, is_encrypted_wallet_bytes, is_paired_wallet_bytes,
    is_wallet_file_bytes, keystore_header, newer_wallet_format,
};
pub(crate) use xcr_crypto::keystore_codec::{
    is_current_paired_wallet_bytes as is_current_paired, slot_range,
};
pub use xcr_secrets::kdf_policy::{
    KdfPolicyError, KdfPreset, MAX_KDF_ITERATIONS, MAX_KDF_LANES, MAX_KDF_MEMORY_KIB,
    MAX_KDF_WORK_FACTOR, MAX_KDF_WORK_FACTOR_MIB_PASSES, MAX_KEYSTORE_SLOTS,
    UNTRUSTED_MAX_KDF_ITERATIONS, UNTRUSTED_MAX_KDF_LANES, UNTRUSTED_MAX_KDF_MEMORY_KIB,
    UNTRUSTED_MAX_KDF_WORK_FACTOR, kdf_total_work_factor_kib_passes, kdf_work_factor_kib_passes,
    validate_kdf_params, validate_kdf_params_for_slots, validate_kdf_params_with_caps,
    validate_untrusted_kdf_params,
};
pub use xcr_secrets::keystore_v6::{
    ValidatedKeystoreHeader, derive_untrusted_keystore_key, open_untrusted_keystore_v6,
    open_untrusted_wallet_bytes, parse_keystore_header_with_slot_and_work_cap,
    parse_untrusted_keystore_header,
};
pub use xcr_secrets::passphrase::ZeroizingPassphrase;
pub use xcr_secrets::zeroizing_seed::*;

/// Maximum Argon2id memory accepted from a keystore header (`2 GiB = 2,097,152 KiB`, `[S5-H1]`).
pub const MAX_M_COST_KIB: u32 = MAX_KDF_MEMORY_KIB;
/// Alias for [`MAX_M_COST_KIB`] (`2 GiB`).
pub const KEYSTORE_KDF_MAX_KIB: u32 = MAX_M_COST_KIB;
/// Alias for [`MAX_KDF_ITERATIONS`] (`256` passes).
pub const KEYSTORE_KDF_MAX_PASSES: u32 = MAX_KDF_ITERATIONS;
/// Alias for [`MAX_KDF_LANES`] (`64` lanes).
pub const KEYSTORE_KDF_MAX_LANES: u32 = MAX_KDF_LANES;

#[inline]
fn params_within_dos_cap(params: Argon2Params) -> bool {
    validate_kdf_params(params).is_ok()
}

/// Parses and validates a 20-byte Argon2id keystore header (or a full `XCRENC05`/`XCRENC06`
/// keystore buffer) against RFC 9106 limits, strict dual-slot framing (`<= MAX_KEYSTORE_SLOTS`),
/// and 1,000-year local DoS ceilings (`m_kib <= 2 GiB`, `t <= 256`, `p <= 64`,
/// `m_kib * t <= 64 GiB-passes`) strictly BEFORE Argon2id execution.
pub fn parse_keystore_header(raw: &[u8]) -> Option<([u8; KEYSTORE_HEADER_LEN], Argon2Params)> {
    if raw.len() == KEYSTORE_HEADER_LEN {
        let h: [u8; KEYSTORE_HEADER_LEN] = raw.try_into().ok()?;
        let word = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().expect("4 bytes"));
        let params = Argon2Params {
            m_kib: word(8),
            t: word(12),
            p: word(16),
        };
        if !params_within_dos_cap(params) {
            return None;
        }
        return Some((h, params));
    }
    let validated = parse_keystore_header_with_slot_and_work_cap(
        raw,
        MAX_KDF_MEMORY_KIB,
        MAX_KDF_ITERATIONS,
        MAX_KDF_LANES,
        MAX_KDF_WORK_FACTOR.saturating_mul(MAX_KEYSTORE_SLOTS as u64),
    )
    .ok()?;
    if !params_within_dos_cap(validated.params) {
        return None;
    }
    Some((validated.header, validated.params))
}

/// Like [`parse_keystore_header`], delegating to [`xcr_secrets::keystore_v6`] to enforce both
/// [`MAX_KEYSTORE_SLOTS`] (`<= 2`) and an explicit caller-supplied combined work-factor ceiling in
/// KiB-passes (for example [`UNTRUSTED_MAX_KDF_WORK_FACTOR`] in non-interactive remote contexts).
pub fn parse_keystore_header_with_work_cap(
    raw: &[u8],
    max_work_factor_kib_passes: u64,
) -> Option<([u8; KEYSTORE_HEADER_LEN], Argon2Params)> {
    if raw.len() == KEYSTORE_HEADER_LEN {
        let (h, params) = parse_keystore_header(raw)?;
        validate_kdf_params_with_caps(
            params,
            MAX_KDF_MEMORY_KIB,
            MAX_KDF_ITERATIONS,
            max_work_factor_kib_passes,
        )
        .ok()?;
        return Some((h, params));
    }
    let validated = if max_work_factor_kib_passes <= UNTRUSTED_MAX_KDF_WORK_FACTOR {
        parse_keystore_header_with_slot_and_work_cap(
            raw,
            UNTRUSTED_MAX_KDF_MEMORY_KIB,
            UNTRUSTED_MAX_KDF_ITERATIONS,
            UNTRUSTED_MAX_KDF_LANES,
            max_work_factor_kib_passes,
        )
    } else {
        parse_keystore_header_with_slot_and_work_cap(
            raw,
            MAX_KDF_MEMORY_KIB,
            MAX_KDF_ITERATIONS,
            MAX_KDF_LANES,
            max_work_factor_kib_passes,
        )
    }
    .ok()?;
    Some((validated.header, validated.params))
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

/// Derives the 32-byte ChaCha20-Poly1305 slot key via Argon2id, enforcing 1,000-year local DoS
/// ceilings (`m_kib <= 2 GiB`, `t <= 256`, `p <= 64`, `m_kib * t <= 64 GiB-passes`).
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

pub(crate) fn seal_keystore_slot_with_salt(
    header: &[u8; KEYSTORE_HEADER_LEN],
    seed: &[u8; 32],
    role: u8,
    passphrase: &str,
    salt: [u8; 16],
) -> Result<[u8; KEYSTORE_SLOT_LEN], KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let (_, params) = parse_keystore_header(header).ok_or(KeystoreError::MalformedHeader)?;
    let mut key = derive_keystore_key(passphrase, &salt, params)?;
    let mut body = [0u8; 33];
    body[..32].copy_from_slice(seed);
    body[32] = role;
    let tag = seal_in_place(&key, &[0u8; 12], header, &mut body);
    xcr_secrets::wipe_bytes(&mut key);
    let mut out = [0u8; KEYSTORE_SLOT_LEN];
    out[..16].copy_from_slice(&salt);
    out[16..49].copy_from_slice(&body);
    out[49..].copy_from_slice(&tag);
    xcr_secrets::wipe_bytes(&mut body);
    Ok(out)
}

/// Attempts to open one 65-byte Argon2id keystore slot with `passphrase`, enforcing local
/// 1,000-year DoS ceilings before running Argon2id.
pub fn open_keystore_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    slot: &[u8],
    passphrase: &str,
) -> Result<Option<(ZeroizingSeed, u8)>, KeystoreError> {
    let (_, params) = parse_keystore_header(header).ok_or(KeystoreError::MalformedHeader)?;
    if slot.len() != KEYSTORE_SLOT_LEN {
        return Err(KeystoreError::MalformedHeader);
    }
    let salt: [u8; 16] = slot[..16].try_into().expect("16 bytes");
    let tag: [u8; 16] = slot[49..].try_into().expect("16 bytes");
    let mut body = [0u8; 33];
    body.copy_from_slice(&slot[16..49]);
    let mut key = derive_keystore_key(passphrase, &salt, params)?;
    let ok = open_in_place(&key, &[0u8; 12], header, &mut body, &tag);
    xcr_secrets::wipe_bytes(&mut key);
    if !ok {
        xcr_secrets::wipe_bytes(&mut body);
        return Ok(None);
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&body[..32]);
    let role = body[32];
    xcr_secrets::wipe_bytes(&mut body);
    let wrapped = ZeroizingSeed::new(seed);
    xcr_secrets::wipe_bytes(&mut seed);
    Ok(Some((wrapped, role)))
}

fn open_current_paired_local(raw: &[u8], passphrase: &str) -> Result<OpenedWallet, KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let validated = parse_keystore_header_with_slot_and_work_cap(
        raw,
        MAX_KDF_MEMORY_KIB,
        MAX_KDF_ITERATIONS,
        MAX_KDF_LANES,
        MAX_KDF_WORK_FACTOR.saturating_mul(MAX_KEYSTORE_SLOTS as u64),
    )?;
    if validated.slot_count != MAX_KEYSTORE_SLOTS || !params_within_dos_cap(validated.params) {
        return Err(KeystoreError::MalformedHeader);
    }
    for idx in 0..validated.slot_count.min(MAX_KEYSTORE_SLOTS) {
        if let Some((seed, role_byte)) =
            open_keystore_slot(&validated.header, &raw[slot_range(idx)], passphrase)?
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

fn open_current_one_slot_local(
    raw: &[u8],
    passphrase: &str,
) -> Result<OpenedWallet, KeystoreError> {
    if passphrase.is_empty() {
        return Err(KeystoreError::EmptyPassword);
    }
    let validated = parse_keystore_header_with_slot_and_work_cap(
        raw,
        MAX_KDF_MEMORY_KIB,
        MAX_KDF_ITERATIONS,
        MAX_KDF_LANES,
        MAX_KDF_WORK_FACTOR,
    )?;
    if validated.slot_count != 1 {
        return Err(KeystoreError::MalformedHeader);
    }
    match open_keystore_slot(&validated.header, &raw[KEYSTORE_HEADER_LEN..], passphrase)? {
        Some((seed, _)) => Ok(OpenedWallet {
            seed,
            role: SlotRole::Alone,
            slot: None,
        }),
        None => Err(KeystoreError::InvalidPassword),
    }
}

/// Opens a two-slot keystore (`XCRENC06`, `XCRENC04`, or `XCRENC02`), enforcing strict dual-slot
/// framing ([`MAX_KEYSTORE_SLOTS`] = `2`) and 1,000-year Argon2id DoS ceilings BEFORE running the
/// KDF.
pub fn open_paired_wallet(raw: &[u8], passphrase: &str) -> Result<OpenedWallet, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if raw.len() >= 8 && &raw[..8] == PAIRED_ARGON2_WALLET_MAGIC.as_slice() {
        return open_current_paired_local(raw, passphrase);
    }
    proto::open_paired_wallet(raw, passphrase)
}

/// Like [`open_paired_wallet`], delegating pre-KDF slot-count and combined multi-slot work-factor
/// validation directly to [`xcr_secrets::keystore_v6`] BEFORE Argon2id execution.
///
/// When `max_work_factor_kib_passes <= UNTRUSTED_MAX_KDF_WORK_FACTOR`, also enforces the strict
/// untrusted memory (`256 MiB`), iteration (`64`), lane (`16`), and dual-slot (`<= 2`) ceilings
/// across both slots (`2 * m_kib * t <= max_work_factor_kib_passes`).
pub fn open_paired_wallet_with_work_cap(
    raw: &[u8],
    passphrase: &str,
    max_work_factor_kib_passes: u64,
) -> Result<OpenedWallet, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if raw.len() >= 8 && &raw[..8] == PAIRED_ARGON2_WALLET_MAGIC.as_slice() {
        parse_keystore_header_with_work_cap(raw, max_work_factor_kib_passes)
            .ok_or(KeystoreError::MalformedHeader)?;
        return open_current_paired_local(raw, passphrase);
    }
    proto::open_paired_wallet(raw, passphrase)
}

/// Opens any recognized wallet byte slice (`XCRSEED1` or `XCRENC01`–`XCRENC06`) and returns its
/// seed, role, and optional slot index, enforcing strict dual-slot framing
/// ([`MAX_KEYSTORE_SLOTS`] = `2`) and 1,000-year Argon2id DoS ceilings BEFORE Argon2id execution.
pub fn open_any_wallet(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<OpenedWallet, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if raw.len() >= 8 && &raw[..8] == PAIRED_ARGON2_WALLET_MAGIC.as_slice() {
        parse_keystore_header(raw).ok_or(KeystoreError::MalformedHeader)?;
        let pw = passphrase.ok_or(KeystoreError::PasswordRequired)?;
        return open_current_paired_local(raw, pw);
    }
    if raw.len() >= 8 && &raw[..8] == ONE_SLOT_WALLET_MAGIC.as_slice() {
        parse_keystore_header(raw).ok_or(KeystoreError::MalformedHeader)?;
        let pw = passphrase.ok_or(KeystoreError::PasswordRequired)?;
        return open_current_one_slot_local(raw, pw);
    }
    proto::open_any_wallet(raw, passphrase)
}

/// Opens any recognized wallet byte slice (`XCRSEED1` or `XCRENC01`–`XCRENC06`) and returns its
/// zeroizing seed, enforcing 1,000-year Argon2id DoS ceilings.
pub fn open_wallet_bytes(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
    open_any_wallet(raw, passphrase).map(|o| o.seed)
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

pub(crate) fn seal_alone_in_slot_with_params(
    seed: &[u8; 32],
    passphrase: &str,
    params: Argon2Params,
    mine: usize,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    if !params_within_dos_cap(params) {
        return Err(KeystoreError::MalformedHeader);
    }
    let header = keystore_header(&PAIRED_ARGON2_WALLET_MAGIC, params);
    let slot = seal_keystore_slot(&header, seed, SlotRole::Alone.code(), passphrase)?;
    let mine = mine & 1;
    let mut out = [0u8; PAIRED_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[slot_range(mine)].copy_from_slice(&slot);
    out[slot_range(1 - mine)].copy_from_slice(&noise_slot());
    Ok(out)
}

pub(crate) fn seal_alone_in_slot(
    seed: &[u8; 32],
    passphrase: &str,
    mine: usize,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    seal_alone_in_slot_with_params(seed, passphrase, KEYSTORE_KDF, mine)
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

/// Seals `seed` as a two-slot `XCRENC06` keystore with custom 1,000-year Argon2id `params`
/// (up to `2 GiB`, `256` passes, and `64 GiB-passes` total work factor, `[S5-H1]`).
pub fn seal_paired_wallet_with_params(
    seed: &[u8; 32],
    passphrase: &str,
    params: Argon2Params,
) -> Result<[u8; PAIRED_WALLET_LEN], KeystoreError> {
    seal_alone_in_slot_with_params(seed, passphrase, params, random_slot_index())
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
    seal_keystore_with_params(seed, passphrase, KEYSTORE_KDF)
}

/// Seals `seed` into a one-slot Argon2id `XCRENC05` file with custom 1,000-year Argon2id `params`
/// (up to `2 GiB`, `256` passes, and `64 GiB-passes`, `[S5-H1]`).
pub fn seal_keystore_with_params(
    seed: &[u8; 32],
    passphrase: &str,
    params: Argon2Params,
) -> Result<[u8; ONE_SLOT_WALLET_LEN], KeystoreError> {
    if !params_within_dos_cap(params) {
        return Err(KeystoreError::MalformedHeader);
    }
    let header = keystore_header(&ONE_SLOT_WALLET_MAGIC, params);
    let slot = seal_keystore_slot(&header, seed, 0, passphrase)?;
    let mut out = [0u8; ONE_SLOT_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[KEYSTORE_HEADER_LEN..].copy_from_slice(&slot);
    Ok(out)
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
    fn kdf_dos_caps_accept_1000_year_work_factors_and_reject_excessive_dos_immediately() {
        let base = seal_paired_wallet(&MAIN, "pw-dos").unwrap();

        // > 2 GiB memory rejected immediately without running Argon2id.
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

        // 2 GiB * 33 passes = 66 GiB-passes > 64 GiB-passes cap rejected immediately.
        let mut over_work = base;
        over_work[8..12].copy_from_slice(&MAX_M_COST_KIB.to_le_bytes());
        over_work[12..16].copy_from_slice(&33u32.to_le_bytes());
        assert!(parse_keystore_header(&over_work).is_none());
        assert_eq!(
            open_paired_wallet(&over_work, "pw-dos").err(),
            Some(KeystoreError::MalformedHeader)
        );
        assert_eq!(
            derive_keystore_key(
                "pw-dos",
                &[1; 16],
                Argon2Params {
                    m_kib: MAX_M_COST_KIB,
                    t: 33,
                    p: 1,
                }
            )
            .err(),
            Some(KeystoreError::MalformedHeader)
        );

        // > 256 passes rejected immediately without running Argon2id.
        let mut over_iter = base;
        over_iter[8..12].copy_from_slice(&64u32.to_le_bytes());
        over_iter[12..16].copy_from_slice(&(MAX_KDF_ITERATIONS + 1).to_le_bytes());
        assert!(parse_keystore_header(&over_iter).is_none());

        // 1,000-year hardened presets (> 512 MiB-passes up to 64 GiB-passes) parse cleanly!
        for preset in [
            KdfPreset::Hardened,
            KdfPreset::Century,
            KdfPreset::Millennium,
        ] {
            let p = preset.params();
            let mut hdr = base;
            hdr[8..12].copy_from_slice(&p.m_kib.to_le_bytes());
            hdr[12..16].copy_from_slice(&p.t.to_le_bytes());
            hdr[16..20].copy_from_slice(&p.p.to_le_bytes());
            assert_eq!(parse_keystore_header(&hdr).unwrap().1, p, "{preset:?}");
        }

        // Tighter untrusted remote cap still blocks headers > 512 MiB-passes when requested.
        let mut hardened_hdr = base;
        let hp = KdfPreset::Hardened.params();
        hardened_hdr[8..12].copy_from_slice(&hp.m_kib.to_le_bytes());
        hardened_hdr[12..16].copy_from_slice(&hp.t.to_le_bytes());
        assert_eq!(
            open_paired_wallet_with_work_cap(
                &hardened_hdr,
                "pw-dos",
                UNTRUSTED_MAX_KDF_WORK_FACTOR
            )
            .err(),
            Some(KeystoreError::MalformedHeader)
        );

        // Live end-to-end seal + open at 560 MiB-passes (8 MiB * 70 passes > legacy 512 MiB-passes
        // cap AND > legacy 64-pass cap!) succeeds cleanly!
        let high_work = Argon2Params {
            m_kib: 8 * 1_024,
            t: 70,
            p: 1,
        };
        assert!(kdf_work_factor_kib_passes(high_work) > UNTRUSTED_MAX_KDF_WORK_FACTOR);
        let sealed = seal_paired_wallet_with_params(&MAIN, "millennium-pass", high_work).unwrap();
        let opened = open_paired_wallet(&sealed, "millennium-pass").unwrap();
        assert_eq!(opened.seed.as_bytes(), &MAIN);
        assert_eq!(opened.role, SlotRole::Alone);
        assert_eq!(parse_keystore_header(&sealed).unwrap().1, high_work);
    }

    #[test]
    fn opening_plaintext_xcrseed1_with_a_passphrase_fails_closed() {
        let mut plain = [0u8; 40];
        plain[..8].copy_from_slice(&crate::keystore_legacy::PLAIN_WALLET_MAGIC);
        plain[8..].copy_from_slice(&MAIN);
        // Without a passphrase, plaintext opens cleanly.
        assert_eq!(open_wallet_bytes(&plain, None).unwrap().as_bytes(), &MAIN);
        // Supplying ANY passphrase MUST fail closed with UnexpectedPlaintext (never silently
        // ignore the passphrase).
        assert_eq!(
            open_wallet_bytes(&plain, Some("expected-passphrase")).err(),
            Some(KeystoreError::UnexpectedPlaintext)
        );
        assert_eq!(
            open_any_wallet(&plain, Some("")).err(),
            Some(KeystoreError::UnexpectedPlaintext)
        );
    }

    #[test]
    fn untrusted_keystore_delegates_kdf_and_dual_slot_caps_before_argon2id() {
        use std::time::Instant;

        assert_eq!(MAX_KEYSTORE_SLOTS, 2);
        let fast = Argon2Params {
            m_kib: 64,
            t: 1,
            p: 1,
        };
        let base = seal_paired_wallet_with_params(&MAIN, "untrusted-pw", fast).unwrap();
        let start = Instant::now();

        // 1. Dual-slot amplification attack: 256 MiB * 2 passes fits 1 slot (512 MiB-passes)
        //    but across 2 slots is 1,024 MiB-passes > UNTRUSTED_MAX_KDF_WORK_FACTOR (512 MiB-passes)!
        let mut dual_amp = base;
        dual_amp[8..12].copy_from_slice(&UNTRUSTED_MAX_KDF_MEMORY_KIB.to_le_bytes());
        dual_amp[12..16].copy_from_slice(&2u32.to_le_bytes());
        assert!(
            parse_keystore_header_with_work_cap(&dual_amp, UNTRUSTED_MAX_KDF_WORK_FACTOR).is_none()
        );
        assert_eq!(
            open_paired_wallet_with_work_cap(
                &dual_amp,
                "untrusted-pw",
                UNTRUSTED_MAX_KDF_WORK_FACTOR
            )
            .err(),
            Some(KeystoreError::MalformedHeader)
        );
        assert_eq!(
            open_untrusted_keystore_v6(&dual_amp, "untrusted-pw").err(),
            Some(KeystoreError::MalformedHeader)
        );
        assert_eq!(
            open_untrusted_wallet_bytes(&dual_amp, Some("untrusted-pw")).err(),
            Some(KeystoreError::MalformedHeader)
        );

        // 2. Excess slot counts (3-slot XCRENC06, 0-slot header-only, 2-slot XCRENC05) are all
        //    rejected instantaneously BEFORE Argon2id execution!
        let mut three_slots = base.to_vec();
        three_slots.extend_from_slice(&[0xEE; KEYSTORE_SLOT_LEN]);
        assert!(parse_keystore_header(&three_slots).is_none());
        assert_eq!(
            open_paired_wallet(&three_slots, "untrusted-pw").err(),
            Some(KeystoreError::MalformedHeader)
        );
        assert_eq!(
            open_any_wallet(&three_slots, Some("untrusted-pw")).err(),
            Some(KeystoreError::MalformedHeader)
        );
        assert_eq!(
            open_untrusted_keystore_v6(&three_slots, "untrusted-pw").err(),
            Some(KeystoreError::MalformedHeader)
        );
        let mut two_slot_v5 = base;
        two_slot_v5[..8].copy_from_slice(&ONE_SLOT_WALLET_MAGIC);
        assert_eq!(
            open_any_wallet(&two_slot_v5, Some("untrusted-pw")).err(),
            Some(KeystoreError::MalformedHeader)
        );
        assert_eq!(
            open_untrusted_wallet_bytes(&two_slot_v5, Some("untrusted-pw")).err(),
            Some(KeystoreError::MalformedHeader)
        );

        // 3. Untrusted iterations (> 64) and lanes (> 16) rejected instantaneously.
        let mut over_iter = base;
        over_iter[12..16].copy_from_slice(&(UNTRUSTED_MAX_KDF_ITERATIONS + 1).to_le_bytes());
        assert_eq!(
            open_paired_wallet_with_work_cap(
                &over_iter,
                "untrusted-pw",
                UNTRUSTED_MAX_KDF_WORK_FACTOR
            )
            .err(),
            Some(KeystoreError::MalformedHeader)
        );
        let mut over_lanes = base;
        over_lanes[8..12].copy_from_slice(&256u32.to_le_bytes());
        over_lanes[16..20].copy_from_slice(&(UNTRUSTED_MAX_KDF_LANES + 1).to_le_bytes());
        assert_eq!(
            open_paired_wallet_with_work_cap(
                &over_lanes,
                "untrusted-pw",
                UNTRUSTED_MAX_KDF_WORK_FACTOR
            )
            .err(),
            Some(KeystoreError::MalformedHeader)
        );

        assert!(
            start.elapsed().as_millis() < 200,
            "all untrusted KDF/slot rejections must return before Argon2id runs (took {:?})",
            start.elapsed()
        );

        // Valid fast XCRENC06 opens cleanly through untrusted entrypoints.
        let opened = open_untrusted_keystore_v6(&base, "untrusted-pw").unwrap();
        assert_eq!(opened.seed.as_bytes(), &MAIN);
        let opened2 = open_untrusted_wallet_bytes(&base, Some("untrusted-pw")).unwrap();
        assert_eq!(opened2.seed.as_bytes(), &MAIN);
    }
}
