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
//! Every wallet file written today is the two-slot `XCRENC06` file: a 20-byte header naming the
//! Argon2id key-derivation cost, followed by two 65-byte AEAD-sealed slots (one of which holds
//! either random noise or a duress decoy; see [`crate::duress_policy`]).
//!
//! ```text
//! header (20B): [magic (8B)][m_kib: u32 LE][t: u32 LE][p: u32 LE]
//! slot   (65B): [salt (16B)][ChaCha20-Poly1305(seed (32B) || role (1B)) (33B)][tag (16B)]
//! XCRENC05 = header + 1 slot = 85 bytes        XCRENC06 = header + 2 slots = 150 bytes
//! ```

use core::fmt;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{Argon2Params, os_random_fill};
use xcr_secrets::key_file::{PLAIN_WALLET, SEALED_WALLET};

pub use xcr_secrets::passphrase::ZeroizingPassphrase;
pub use xcr_secrets::zeroizing_seed::*;

use crate::keystore_legacy::{
    PLAIN_WALLET_MAGIC, is_hardened_wallet_bytes, is_legacy_paired, is_one_slot_wallet_bytes,
    legacy_slot_range, open_legacy_slot, open_legacy_xcrenc01, open_legacy_xcrenc03,
};

/// Header of the current two-slot wallet file (Argon2id per slot, cost in the header).
pub const PAIRED_ARGON2_WALLET_MAGIC: [u8; 8] = *b"XCRENC06";

/// One-slot Argon2id keystore header (`XCRENC05`, [`ONE_SLOT_WALLET_LEN`] bytes).
pub const ONE_SLOT_WALLET_MAGIC: [u8; 8] = *b"XCRENC05";

/// Header of an Argon2id keystore: magic, then `m_kib`, `t` and `p` as little-endian `u32`.
pub const KEYSTORE_HEADER_LEN: usize = 8 + 4 + 4 + 4;

/// One Argon2id-sealed slot: salt, sealed `seed || role`, tag.
pub const KEYSTORE_SLOT_LEN: usize = 16 + 33 + 16;

/// A whole one-slot `XCRENC05` file.
pub const ONE_SLOT_WALLET_LEN: usize = KEYSTORE_HEADER_LEN + KEYSTORE_SLOT_LEN;

/// A whole current two-slot `XCRENC06` wallet file.
pub const PAIRED_WALLET_LEN: usize = KEYSTORE_HEADER_LEN + 2 * KEYSTORE_SLOT_LEN;

/// The Argon2id cost every new keystore is sealed with: 64 MiB, 3 passes, 1 lane.
pub const KEYSTORE_KDF: Argon2Params = Argon2Params {
    m_kib: 64 * 1024,
    t: 3,
    p: 1,
};

/// Most memory a keystore header may ask for (1 GiB). Above this the file is refused unopened.
pub const KEYSTORE_KDF_MAX_KIB: u32 = 1024 * 1024;
/// Most passes a keystore header may ask for.
pub const KEYSTORE_KDF_MAX_PASSES: u32 = 64;
/// Most lanes a keystore header may ask for.
pub const KEYSTORE_KDF_MAX_LANES: u32 = 16;

/// Errors returned when unlocking or decoding a wallet keystore file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeystoreError {
    MalformedHeader,
    PasswordRequired,
    InvalidPassword,
    EmptyPassword,
    /// An older two-slot file whose other slot holds a decoy. It can only move to the current
    /// format when both slots are sealed again, which needs the duress PIN too: set the duress
    /// PIN again ([`crate::duress_policy::set_decoy`]) or remove it ([`crate::duress_policy::clear_decoy`]).
    LegacyDecoyNeedsPin,
    /// A wallet file written by a newer version of Credits (its magic, such as `XCRENC07`). This
    /// build cannot read it, and must not write over it: the user upgrades instead.
    NewerFormat([u8; 8]),
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedHeader => f.write_str("unrecognized wallet file header"),
            Self::PasswordRequired => f.write_str(
                "wallet is encrypted; give its passphrase (`--password-stdin`, or type it when asked)",
            ),
            Self::InvalidPassword => f.write_str("incorrect wallet passphrase (AEAD MAC mismatch)"),
            Self::EmptyPassword => f.write_str("passphrase must not be empty"),
            Self::LegacyDecoyNeedsPin => f.write_str(
                "this wallet file is in an older format and has a duress PIN; set the duress PIN again (or remove it) to move the file to the current format before changing the password",
            ),
            Self::NewerFormat(magic) => write!(
                f,
                "this wallet file was written by a newer version of Credits (format {}); upgrade Credits to open it. The file was left as it is",
                String::from_utf8_lossy(magic)
            ),
        }
    }
}

/// What an opened slot is for. Sealed into the slot's check value, so only its PIN learns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotRole {
    /// The wallet, with random bytes in the other slot.
    Alone,
    /// The wallet, with a decoy in the other slot.
    Guarded,
    /// The decoy that the duress PIN opens.
    Decoy,
}

impl SlotRole {
    pub(crate) const ALL: [Self; 3] = [Self::Alone, Self::Guarded, Self::Decoy];

    /// The role byte sealed inside an `XCRENC06` slot.
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Alone => 0,
            Self::Guarded => 1,
            Self::Decoy => 2,
        }
    }

    pub(crate) fn from_code(b: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == b)
    }

    pub(crate) fn check_domain(self) -> &'static str {
        match self {
            Self::Alone => "XCR.DURESS.SLOT_CHECK.ALONE.V1",
            Self::Guarded => "XCR.DURESS.SLOT_CHECK.GUARDED.V1",
            Self::Decoy => "XCR.DURESS.SLOT_CHECK.DECOY.V1",
        }
    }

    /// `true` for the decoy.
    pub const fn is_decoy(self) -> bool {
        matches!(self, Self::Decoy)
    }
}

/// A slot opened with its passphrase.
pub struct OpenedWallet {
    pub seed: ZeroizingSeed,
    pub role: SlotRole,
    /// Which slot opened. `None` for an older one-slot (`XCRENC01`) or plain file.
    pub slot: Option<usize>,
}

impl fmt::Debug for OpenedWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedWallet")
            .field("role", &self.role)
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

/// The magic of a wallet file written by a newer version of Credits than this one: `XCRSEED`
/// above 1 or `XCRENC` above 06 ([`xcr_secrets::key_file::PLAIN_WALLET`] and
/// [`xcr_secrets::key_file::SEALED_WALLET`]). `None` for every file this build reads, and for
/// anything that is not a wallet file.
pub fn newer_wallet_format(raw: &[u8]) -> Option<[u8; 8]> {
    let newer =
        PLAIN_WALLET.newer_version(raw).is_some() || SEALED_WALLET.newer_version(raw).is_some();
    newer.then(|| raw[..8].try_into().expect("an 8-byte magic"))
}

/// Returns `true` if `raw` is a one-slot Argon2id `XCRENC05` keystore.
#[inline]
pub fn is_argon2_one_slot_wallet_bytes(raw: &[u8]) -> bool {
    raw.len() == ONE_SLOT_WALLET_LEN && raw[..8] == ONE_SLOT_WALLET_MAGIC
}

#[inline]
pub(crate) fn is_current_paired(raw: &[u8]) -> bool {
    raw.len() == PAIRED_WALLET_LEN && raw[..8] == PAIRED_ARGON2_WALLET_MAGIC
}

/// `true` if `raw` is a two-slot wallet file: current `XCRENC06` or legacy `XCRENC04` / `XCRENC02`.
#[inline]
pub fn is_paired_wallet_bytes(raw: &[u8]) -> bool {
    is_current_paired(raw) || is_legacy_paired(raw)
}

/// Returns `true` if `raw` is a passphrase-encrypted wallet file of any version: one-slot
/// `XCRENC05` / `XCRENC03` / `XCRENC01` or two-slot `XCRENC06` / `XCRENC04` / `XCRENC02`.
#[inline]
pub fn is_encrypted_wallet_bytes(raw: &[u8]) -> bool {
    is_one_slot_wallet_bytes(raw)
        || is_hardened_wallet_bytes(raw)
        || is_argon2_one_slot_wallet_bytes(raw)
        || is_paired_wallet_bytes(raw)
}

/// `true` if `raw` is any wallet file the apps read: plain, one-slot or two-slot.
pub fn is_wallet_file_bytes(raw: &[u8]) -> bool {
    is_paired_wallet_bytes(raw)
        || is_encrypted_wallet_bytes(raw)
        || (raw.len() == 40 && raw[..8] == PLAIN_WALLET_MAGIC)
}

/// `true` when `raw` should be written again in the current format: any encrypted file that is not
/// a two-slot `XCRENC06` file sealed with at least [`KEYSTORE_KDF`]'s memory and passes. A plain
/// (`XCRSEED1`) file is not "encrypted" and returns `false`; encrypting it is the user's choice.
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

/// The 20-byte header of an Argon2id keystore with `magic` and cost `params`.
pub fn keystore_header(magic: &[u8; 8], params: Argon2Params) -> [u8; KEYSTORE_HEADER_LEN] {
    let mut h = [0u8; KEYSTORE_HEADER_LEN];
    h[..8].copy_from_slice(magic);
    h[8..12].copy_from_slice(&params.m_kib.to_le_bytes());
    h[12..16].copy_from_slice(&params.t.to_le_bytes());
    h[16..20].copy_from_slice(&params.p.to_le_bytes());
    h
}

/// Reads an Argon2id keystore header: its bytes and cost. `None` if `raw` is too short or the
/// cost is outside RFC 9106's limits or above [`KEYSTORE_KDF_MAX_KIB`] /
/// [`KEYSTORE_KDF_MAX_PASSES`] / [`KEYSTORE_KDF_MAX_LANES`].
pub fn parse_keystore_header(raw: &[u8]) -> Option<([u8; KEYSTORE_HEADER_LEN], Argon2Params)> {
    let h: [u8; KEYSTORE_HEADER_LEN] = raw.get(..KEYSTORE_HEADER_LEN)?.try_into().ok()?;
    let word = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().expect("4 bytes"));
    let params = Argon2Params {
        m_kib: word(8),
        t: word(12),
        p: word(16),
    };
    if params.validate().is_err()
        || params.m_kib > KEYSTORE_KDF_MAX_KIB
        || params.t > KEYSTORE_KDF_MAX_PASSES
        || params.p > KEYSTORE_KDF_MAX_LANES
    {
        return None;
    }
    Some((h, params))
}

/// The slot key: Argon2id of `passphrase` under `salt` at `params`, bound to the keystore purpose.
pub fn derive_keystore_key(
    passphrase: &str,
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<[u8; 32], KeystoreError> {
    let mut out = [0u8; 32];
    xcr_crypto::argon2(
        xcr_crypto::Argon2Variant::Id,
        params,
        passphrase.as_bytes(),
        salt,
        &[],
        b"XCR.KEYSTORE.ARGON2ID.V1",
        &mut out,
    )
    .map_err(|_| KeystoreError::MalformedHeader)?;
    Ok(out)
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
    let mut salt = [0u8; 16];
    os_random_fill(&mut salt);
    seal_keystore_slot_with_salt(header, seed, role, passphrase, salt)
}

/// [`seal_keystore_slot`] with the salt given. Only the frozen-format tests choose the salt: a
/// salt must be fresh for every seal.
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
    xcr_crypto::zeroize_bytes(&mut key);
    let mut out = [0u8; KEYSTORE_SLOT_LEN];
    out[..16].copy_from_slice(&salt);
    out[16..49].copy_from_slice(&body);
    out[49..].copy_from_slice(&tag);
    Ok(out)
}

/// Tries `passphrase` on one Argon2id slot. Returns the seed and role byte, or `None` if the
/// passphrase is wrong (or the slot is random bytes). Always runs the full key derivation.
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
    xcr_crypto::zeroize_bytes(&mut key);
    if !ok {
        return Ok(None);
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&body[..32]);
    let role = body[32];
    xcr_crypto::zeroize_bytes(&mut body);
    Ok(Some((ZeroizingSeed::new(seed), role)))
}

/// Byte range of slot `slot` in a current `XCRENC06` file.
pub(crate) fn slot_range(slot: usize) -> core::ops::Range<usize> {
    let start = KEYSTORE_HEADER_LEN + slot * KEYSTORE_SLOT_LEN;
    start..start + KEYSTORE_SLOT_LEN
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

/// Tries `passphrase` on one `XCRENC06` slot. Always does the full key derivation.
pub(crate) fn open_slot(
    header: &[u8; KEYSTORE_HEADER_LEN],
    slot: &[u8],
    passphrase: &str,
) -> Result<Option<(ZeroizingSeed, SlotRole)>, KeystoreError> {
    Ok(open_keystore_slot(header, slot, passphrase)?
        .and_then(|(seed, code)| SlotRole::from_code(code).map(|r| (seed, r))))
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
    let header = new_header();
    let mut out = [0u8; PAIRED_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[slot_range(mine)].copy_from_slice(&seal_slot(&header, seed, passphrase, SlotRole::Alone)?);
    out[slot_range(1 - mine)].copy_from_slice(&noise_slot());
    Ok(out)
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

/// Opens a two-slot wallet file (`XCRENC06`, or legacy `XCRENC04` / `XCRENC02`). Tries both slots
/// every time. If both somehow open, the wallet wins over the decoy.
pub fn open_paired_wallet(raw: &[u8], passphrase: &str) -> Result<OpenedWallet, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if !is_paired_wallet_bytes(raw) {
        return Err(KeystoreError::MalformedHeader);
    }
    if passphrase.is_empty() {
        return Err(KeystoreError::PasswordRequired);
    }
    let (a, b) = if is_current_paired(raw) {
        let header = current_header(raw)?;
        (
            open_slot(&header, &raw[slot_range(0)], passphrase)?,
            open_slot(&header, &raw[slot_range(1)], passphrase)?,
        )
    } else {
        let magic: &[u8; 8] = raw[..8].try_into().expect("8-byte magic");
        (
            open_legacy_slot(magic, &raw[legacy_slot_range(0)], passphrase),
            open_legacy_slot(magic, &raw[legacy_slot_range(1)], passphrase),
        )
    };
    let pick = match (a, b) {
        (Some((s, r)), _) if !r.is_decoy() => Some((s, r, 0)),
        (_, Some((s, r))) if !r.is_decoy() => Some((s, r, 1)),
        (Some((s, r)), _) => Some((s, r, 0)),
        (_, Some((s, r))) => Some((s, r, 1)),
        _ => None,
    };
    pick.map(|(seed, role, slot)| OpenedWallet {
        seed,
        role,
        slot: Some(slot),
    })
    .ok_or(KeystoreError::InvalidPassword)
}

/// Opens any wallet file the apps know: plain (`XCRSEED1`), one-slot (`XCRENC05` / `XCRENC03` /
/// `XCRENC01`) or two-slot (`XCRENC06` / `XCRENC04` / `XCRENC02`).
pub fn open_any_wallet(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<OpenedWallet, KeystoreError> {
    if is_paired_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        return open_paired_wallet(raw, pass);
    }
    let seed = open_wallet_bytes(raw, passphrase)?;
    Ok(OpenedWallet {
        seed,
        role: SlotRole::Alone,
        slot: None,
    })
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
    let header = keystore_header(&ONE_SLOT_WALLET_MAGIC, KEYSTORE_KDF);
    let slot = seal_keystore_slot(&header, seed, 0, passphrase)?;
    let mut out = [0u8; ONE_SLOT_WALLET_LEN];
    out[..KEYSTORE_HEADER_LEN].copy_from_slice(&header);
    out[KEYSTORE_HEADER_LEN..].copy_from_slice(&slot);
    Ok(out)
}

/// Unseals any wallet file: see [`open_wallet_bytes`].
#[inline]
pub fn unseal_keystore(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
    open_wallet_bytes(raw, passphrase)
}

/// Opens any wallet file with `passphrase`: two-slot `XCRENC06` / `XCRENC04` / `XCRENC02`, one-slot
/// `XCRENC05` / `XCRENC03` / `XCRENC01`, or plaintext `XCRSEED1`. For a two-slot file, returns
/// whichever wallet the passphrase opens. It never writes: see [`keystore_needs_upgrade`].
pub fn open_wallet_bytes(
    raw: &[u8],
    passphrase: Option<&str>,
) -> Result<ZeroizingSeed, KeystoreError> {
    if let Some(magic) = newer_wallet_format(raw) {
        return Err(KeystoreError::NewerFormat(magic));
    }
    if raw.len() == 40 && raw[..8] == PLAIN_WALLET_MAGIC {
        let mut s = [0u8; 32];
        s.copy_from_slice(&raw[8..40]);
        return Ok(ZeroizingSeed::new(s));
    }
    if is_paired_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        return open_paired_wallet(raw, pass).map(|o| o.seed);
    }
    if is_argon2_one_slot_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        let (header, _) = parse_keystore_header(raw).ok_or(KeystoreError::MalformedHeader)?;
        return open_keystore_slot(&header, &raw[KEYSTORE_HEADER_LEN..], pass)?
            .map(|(seed, _)| seed)
            .ok_or(KeystoreError::InvalidPassword);
    }
    if is_hardened_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        return open_legacy_xcrenc03(raw, pass);
    }
    if is_one_slot_wallet_bytes(raw) {
        let pass = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeystoreError::PasswordRequired)?;
        return open_legacy_xcrenc01(raw, pass);
    }
    Err(KeystoreError::MalformedHeader)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
