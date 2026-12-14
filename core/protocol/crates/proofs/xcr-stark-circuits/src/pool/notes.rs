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

//! Note commitments, nullifiers, and note encryption.

use xcr_crypto::{ML_KEM_768, Shake256, domain_hash};

use xcr_stark::field::Fp;
use xcr_stark::rpo::{self, Digest};

use super::keys::ShieldedAddress;
use super::note_tree::MAX_NOTE_ERA;
use super::{ct_eq_slice, fp4_from, zeroize_bytes};

pub const CM_DOMAIN: u64 = 4;

/// Nullifiers use `NF_DOMAIN + position`, where `position` is the note's global position
/// ([`global_position`]). Every other domain tag is below `2^32`, so none can equal a nullifier's.
pub const NF_DOMAIN: u64 = 1 << 32;

/// Note values must be below `2^VALUE_BITS` (checked in every output).
pub const VALUE_BITS: usize = 60;
pub const MAX_NOTE_VALUE: u64 = (1 << VALUE_BITS) - 1;
/// Longest memo carried in an encrypted note.
pub const MAX_MEMO_BYTES: usize = 512;

/// `cm = H(owner, [v, r0, r1, r2])`.
pub fn note_commitment(owner: &Digest, value: u64, r: &[Fp; 3]) -> Digest {
    rpo::merge_in_domain(
        owner,
        &[Fp::new(value), r[0], r[1], r[2]],
        Fp::new(CM_DOMAIN),
    )
}

/// A note's position across all note-tree eras: `era * 2^32 + index`. Each era holds exactly
/// `2^32` notes before the next begins, so this is also the note's index in the pool's
/// append-only note list. Era 0 positions equal their in-tree index, so nothing from before
/// eras existed changes (`docs/LONG_TERM_SUSTAINABILITY.md` #17).
pub const fn global_position(era: u32, index: u32) -> u64 {
    ((era as u64) << 32) | index as u64
}

/// The nullifier domain of the note at `global` position: `NF_DOMAIN + global`. Distinct for
/// every position up to era [`MAX_NOTE_ERA`]; `None` beyond it.
pub fn nullifier_domain(global: u64) -> Option<Fp> {
    let era = u32::try_from(global >> 32).ok()?;
    (era <= MAX_NOTE_ERA).then(|| Fp::new(NF_DOMAIN + global))
}

/// `nf = H(cm, nk)` in the domain of the note's tree position (in era 0), so equal commitments
/// at two positions are two separately spendable notes. See [`nullifier_in_era`].
pub fn nullifier(cm: &Digest, nk: &[Fp; 4], position: u32) -> Digest {
    nullifier_in_era(cm, nk, 0, position)
}

/// `nf = H(cm, nk; NF_DOMAIN + global_position(era, index))`: equal commitments at the same
/// index of two eras are two separately spendable notes with different nullifiers.
///
/// # Panics
/// If `era > MAX_NOTE_ERA` (the pool never creates such an era).
pub fn nullifier_in_era(cm: &Digest, nk: &[Fp; 4], era: u32, index: u32) -> Digest {
    let domain = nullifier_domain(global_position(era, index)).expect("note era out of range");
    rpo::merge_in_domain(cm, nk, domain)
}

/// A note's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub owner: Digest,
    pub value: u64,
    pub r: [Fp; 3],
    pub memo: Vec<u8>,
}

impl Note {
    pub fn commitment(&self) -> Digest {
        note_commitment(&self.owner, self.value, &self.r)
    }
}

/// A note as published on chain: its commitment and its contents encrypted to the recipient.
///
/// Legacy V1 notes (`ephemeral_x25519: None`) write `view_tag = 0`. Tagged V2 notes
/// (`ephemeral_x25519: Some(eph_pub)`) populate `view_tag` via [`cheap_kex_view_tag`] so
/// wallets can bypass ~255/256 ML-KEM-768 decapsulations while keeping note payload encryption
/// 100% ML-KEM-768 keyed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedNote {
    pub cm: Digest,
    /// 1-byte cheap-scan tag (`0` for legacy untagged V1 notes; [`cheap_kex_view_tag`] for V2).
    pub view_tag: u8,
    /// Ephemeral X25519 public key paired with `view_tag` (`None` for legacy V1 notes).
    pub ephemeral_x25519: Option<[u8; 32]>,
    pub kem_ciphertext: Vec<u8>,
    pub payload: Vec<u8>,
    pub mac: [u8; 32],
}

/// Derives a 1-byte cheap-KEX view tag from an ephemeral X25519 shared secret, the ephemeral
/// public key, and the note commitment under `"XCR.POOL.NOTE.CHEAPKEX.V1"`.
#[inline]
pub fn cheap_kex_view_tag(x25519_ss: &[u8; 32], eph_pub: &[u8; 32], cm: &Digest) -> u8 {
    domain_hash(
        "XCR.POOL.NOTE.CHEAPKEX.V1",
        &[b"view_tag", x25519_ss, eph_pub, &digest_bytes(cm)],
    )
    .0[0]
}

/// Creates a note of `value` for `to` and encrypts it. `entropy` must be fresh secret
/// randomness (it picks the note randomness, the ML-KEM encapsulation, and when `to.scan_pub` is
/// `Some`, the ephemeral X25519 key for the 1-byte view tag).
pub fn create_note(
    to: &ShieldedAddress,
    value: u64,
    memo: &[u8],
    entropy: &[u8; 32],
) -> Option<(Note, EncryptedNote)> {
    if value > MAX_NOTE_VALUE || memo.len() > MAX_MEMO_BYTES {
        return None;
    }
    let rs = fp4_from("XCR.POOL.NOTE.R.V1", entropy);
    let note = Note {
        owner: to.owner,
        value,
        r: [rs[0], rs[1], rs[2]],
        memo: memo.to_vec(),
    };
    let cm = note.commitment();
    let (view_tag, ephemeral_x25519) = match to.scan_pub {
        Some(scan_pub) => {
            let mut eph_hash = domain_hash("XCR.POOL.NOTE.CHEAPKEX.V1", &[b"eph_sk", entropy]);
            let mut eph_sk = eph_hash.0;
            zeroize_bytes(&mut eph_hash.0);
            let eph_pub = xcr_crypto::x25519_basepoint(&eph_sk);
            let mut x_ss = xcr_crypto::x25519(&eph_sk, &scan_pub);
            zeroize_bytes(&mut eph_sk);
            if ct_eq_slice(&x_ss, &[0u8; 32]) || ct_eq_slice(&eph_pub, &[0u8; 32]) {
                zeroize_bytes(&mut x_ss);
                return None;
            }
            let tag = cheap_kex_view_tag(&x_ss, &eph_pub, &cm);
            zeroize_bytes(&mut x_ss);
            (tag, Some(eph_pub))
        }
        None => (0, None),
    };
    encrypt_note_inner(to, note, cm, entropy, view_tag, ephemeral_x25519)
}

fn create_note_with_view_tag(
    to: &ShieldedAddress,
    value: u64,
    memo: &[u8],
    entropy: &[u8; 32],
    view_tag: u8,
) -> Option<(Note, EncryptedNote)> {
    if value > MAX_NOTE_VALUE || memo.len() > MAX_MEMO_BYTES {
        return None;
    }
    let rs = fp4_from("XCR.POOL.NOTE.R.V1", entropy);
    let note = Note {
        owner: to.owner,
        value,
        r: [rs[0], rs[1], rs[2]],
        memo: memo.to_vec(),
    };
    let cm = note.commitment();
    encrypt_note_inner(to, note, cm, entropy, view_tag, None)
}

fn encrypt_note_inner(
    to: &ShieldedAddress,
    note: Note,
    cm: Digest,
    entropy: &[u8; 32],
    view_tag: u8,
    ephemeral_x25519: Option<[u8; 32]>,
) -> Option<(Note, EncryptedNote)> {
    let mut m = domain_hash("XCR.POOL.NOTE.KEM.V1", &[entropy]).0;
    let res = ML_KEM_768.encapsulate_internal(&to.kem_ek, &m);
    zeroize_bytes(&mut m);
    let (mut ss, kem_ciphertext) = res.ok()?;
    let mut plain = Vec::with_capacity(32 + note.memo.len());
    plain.extend_from_slice(&note.value.to_le_bytes());
    for x in &note.r {
        plain.extend_from_slice(&x.value().to_le_bytes());
    }
    plain.extend_from_slice(&note.memo);
    let payload = xor_keystream(&ss, &plain);
    xcr_crypto::zeroize_vec(&mut plain);
    let mac = mac_for_note(&ss, &cm, view_tag, ephemeral_x25519.as_ref(), &payload);
    zeroize_bytes(&mut ss);
    Some((
        note,
        EncryptedNote {
            cm,
            view_tag,
            ephemeral_x25519,
            kem_ciphertext,
            payload,
            mac,
        },
    ))
}

/// Domain of the reserved cheap-scan tag. Hashes the recipient's public key bytes only.
/// Distinct from [`note_view_tag`], which hashes the ML-KEM shared secret.
pub const RECIPIENT_VIEW_TAG_DOMAIN: &str = "XCR.POOL.NOTE.CHEAPKEX.V1";

/// 1-byte scan tag from the recipient's public key bytes. Does not use the ML-KEM shared secret.
#[deprecated(
    note = "static per-recipient public-key tag leaks 8 bits of recipient linkability across notes; use create_note (view_tag = 0) until an ephemeral cheap-KEX view tag is activated"
)]
pub fn recipient_view_tag(recipient_public_key: &[u8]) -> u8 {
    domain_hash(RECIPIENT_VIEW_TAG_DOMAIN, &[recipient_public_key]).0[0]
}

/// Same note as [`create_note`], with [`recipient_view_tag`] written into the reserved byte and
/// authenticated under the note MAC. [`create_note`] itself still writes `0`.
#[deprecated(
    note = "static per-recipient public-key tag leaks 8 bits of recipient linkability across notes; use create_note (view_tag = 0) until an ephemeral cheap-KEX view tag is activated"
)]
pub fn create_note_with_recipient_view_tag(
    to: &ShieldedAddress,
    value: u64,
    memo: &[u8],
    entropy: &[u8; 32],
) -> Option<(Note, EncryptedNote)> {
    #[allow(deprecated)]
    let tag = recipient_view_tag(&to.kem_ek);
    create_note_with_view_tag(to, value, memo, entropy, tag)
}

/// `true` when `note`'s tag is not the recipient's public-key tag, so a scanner can skip it
/// before ML-KEM decapsulation.
#[deprecated(
    note = "static per-recipient public-key tag leaks 8 bits of recipient linkability across notes; use create_note (view_tag = 0) until an ephemeral cheap-KEX view tag is activated"
)]
pub fn scanner_rejects_recipient_view_tag(
    note: &EncryptedNote,
    recipient_public_key: &[u8],
) -> bool {
    #[allow(deprecated)]
    let expected = recipient_view_tag(recipient_public_key);
    note.view_tag != expected
}

pub(super) fn xor_keystream(ss: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut x = Shake256::new();
    x.update(b"XCR.POOL.NOTE.ENC.V1").update(ss);
    let mut ks = vec![0u8; data.len()];
    x.finalize_xof().squeeze(&mut ks);
    let out: Vec<u8> = data.iter().zip(&ks).map(|(&a, &b)| a ^ b).collect();
    xcr_crypto::zeroize_vec(&mut ks);
    out
}

pub(super) fn mac_for_note(
    ss: &[u8; 32],
    cm: &Digest,
    view_tag: u8,
    ephemeral_x25519: Option<&[u8; 32]>,
    payload: &[u8],
) -> [u8; 32] {
    let cm_bytes = digest_bytes(cm);
    let tag = [view_tag];
    match ephemeral_x25519 {
        Some(eph_pub) => {
            domain_hash(
                "XCR.POOL.NOTE.MAC.V1",
                &[ss, &cm_bytes, &tag, eph_pub, payload],
            )
            .0
        }
        None => domain_hash("XCR.POOL.NOTE.MAC.V1", &[ss, &cm_bytes, &tag, payload]).0,
    }
}

pub fn digest_bytes(d: &[Fp; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (c, x) in out.as_chunks_mut::<8>().0.iter_mut().zip(d) {
        c.copy_from_slice(&x.value().to_le_bytes());
    }
    out
}

pub fn digest_from_bytes(b: &[u8]) -> Option<[Fp; 4]> {
    if b.len() != 32 {
        return None;
    }
    let mut out = [Fp::ZERO; 4];
    for (o, c) in out.iter_mut().zip(b.as_chunks::<8>().0) {
        *o = Fp::from_canonical(u64::from_le_bytes(*c))?;
    }
    Some(out)
}

/// Derives a 1-byte encrypted view tag (`0..=255`) from the `ML-KEM-768` shared secret `ss`
/// (`docs/LONG_TERM_SUSTAINABILITY.md` #17), letting scanning wallets skip `99.6%` (`255/256`) of
/// non-matching note AEAD decryptions and MAC checks across multi-decade histories.
#[inline]
pub fn note_view_tag(ss: &[u8; 32]) -> u8 {
    domain_hash("XCR.POOL.NOTE.VIEWTAG.V1", &[ss]).0[0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::keys::SpendingKey;

    #[test]
    #[allow(deprecated)]
    fn scanner_rejects_a_note_whose_view_tag_does_not_match_its_public_key_without_ml_kem() {
        let bob = SpendingKey::from_seed(&[0x17; 32]);
        let address = bob.address();
        let public_key = address.kem_ek.clone();
        // The encapsulation key is not a 32-byte ML-KEM shared secret.
        assert_ne!(public_key.len(), 32);
        let entropy = [0x44; 32];
        let (plain, genesis) = create_note(&address, 9, b"scan", &entropy).unwrap();
        let (plain_tagged, tagged) =
            create_note_with_recipient_view_tag(&address, 9, b"scan", &entropy).unwrap();
        assert_eq!(plain, plain_tagged);
        assert_eq!(genesis.view_tag, 0);
        assert_eq!(genesis.cm, tagged.cm);
        assert_eq!(genesis.payload, tagged.payload);
        assert_eq!(genesis.kem_ciphertext, tagged.kem_ciphertext);
        assert_eq!(tagged.view_tag, recipient_view_tag(&public_key));
        // MAC covers `view_tag`, so both decrypt cleanly and tampering with `view_tag` is rejected.
        let ivk = bob.incoming_viewing_key();
        assert_eq!(ivk.decrypt(&genesis), Some(plain));
        assert_eq!(ivk.decrypt(&tagged), Some(plain_tagged));
        assert!(!scanner_rejects_recipient_view_tag(&tagged, &public_key));

        let mut mismatched = tagged.clone();
        mismatched.view_tag = tagged.view_tag.wrapping_add(1);
        assert!(scanner_rejects_recipient_view_tag(&mismatched, &public_key));
        assert_eq!(ivk.decrypt(&mismatched), None);

        let mut genesis_tampered = genesis.clone();
        genesis_tampered.view_tag = 1;
        assert_eq!(ivk.decrypt(&genesis_tampered), None);

        let carol = SpendingKey::from_seed(&[0x18; 32]);
        let carol_key = carol.address().kem_ek;
        if recipient_view_tag(&carol_key) != tagged.view_tag {
            assert!(scanner_rejects_recipient_view_tag(&tagged, &carol_key));
        }
    }
}
