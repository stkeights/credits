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

//! Incoming and full viewing keys for shielded notes.

use xcr_crypto::{ML_KEM_768, MlKemDecapsulationKey, PreparedMlKemDecapsKey};

use xcr_stark::field::Fp;
use xcr_stark::rpo::Digest;

use super::keys::derive_scan_keypair;
use super::note_tree::MAX_NOTE_ERA;
use super::notes::{
    EncryptedNote, MAX_NOTE_VALUE, Note, cheap_kex_view_tag, digest_bytes, digest_from_bytes,
    mac_for_note, nullifier_in_era, xor_keystream,
};
use super::{ct_eq_slice, zeroize_bytes, zeroize_fp4};

/// Finds and decrypts incoming notes; cannot see spends or spend.
#[derive(Clone)]
pub struct IncomingViewingKey {
    pub owner: Digest,
    pub(super) kem_dk: MlKemDecapsulationKey,
    scan_sk: [u8; 32],
    prepared_kem_dk: PreparedMlKemDecapsKey,
}

impl Drop for IncomingViewingKey {
    fn drop(&mut self) {
        xcr_crypto::zeroize_bytes(&mut self.scan_sk);
    }
}

impl core::fmt::Debug for IncomingViewingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IncomingViewingKey")
            .field("owner", &self.owner)
            .field("kem_dk", &self.kem_dk)
            .field("scan_sk", &"<redacted>")
            .field("prepared_kem_dk", &self.prepared_kem_dk)
            .finish()
    }
}

impl PartialEq for IncomingViewingKey {
    fn eq(&self, other: &Self) -> bool {
        let owner_eq = ct_eq_slice(&digest_bytes(&self.owner), &digest_bytes(&other.owner));
        let dk_eq = ct_eq_slice(self.kem_dk.as_bytes(), other.kem_dk.as_bytes());
        let scan_eq = ct_eq_slice(&self.scan_sk, &other.scan_sk);
        owner_eq & dk_eq & scan_eq
    }
}

impl Eq for IncomingViewingKey {}

/// Incoming notes and the wallet's own spends; cannot spend.
pub struct FullViewingKey {
    pub incoming: IncomingViewingKey,
    pub nk: [Fp; 4],
}

impl Drop for FullViewingKey {
    fn drop(&mut self) {
        zeroize_fp4(&mut self.nk);
    }
}

impl IncomingViewingKey {
    pub(super) fn from_parts(owner: Digest, kem_dk: MlKemDecapsulationKey) -> Option<Self> {
        let prepared_kem_dk = ML_KEM_768.prepare_decapsulation_key(&kem_dk).ok()?;
        let (scan_sk, _) = derive_scan_keypair(&kem_dk);
        Some(Self {
            owner,
            kem_dk,
            scan_sk,
            prepared_kem_dk,
        })
    }

    /// Deterministic X25519 public key corresponding to this viewing key's view-tag scan secret.
    pub fn scan_pub(&self) -> [u8; 32] {
        xcr_crypto::x25519_basepoint(&self.scan_sk)
    }

    /// `xcrivk1_<hex: owner (32) ‖ ML-KEM decapsulation key>`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = digest_bytes(&self.owner).to_vec();
        out.extend_from_slice(self.kem_dk.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 + ML_KEM_768.decapsulation_key_bytes {
            return None;
        }
        let owner = digest_from_bytes(&bytes[..32])?;
        let dk = &bytes[32..];
        if !ML_KEM_768.check_decapsulation_key(dk) {
            return None;
        }
        Self::from_parts(owner, MlKemDecapsulationKey::from_bytes(dk))
    }

    /// Decrypts `out` if it was sent to this key (and its commitment matches the contents),
    /// returning `(note, ran_ml_kem)`.
    ///
    /// Tagged notes (`ephemeral_x25519: Some(_)`) check the 1-byte X25519 view tag first and
    /// return `(None, false)` on mismatch or low-order point, bypassing ~255/256 ML-KEM-768
    /// decapsulations. Legacy untagged notes (`ephemeral_x25519: None`) always run ML-KEM-768.
    pub fn decrypt_with_stats(&self, out: &EncryptedNote) -> (Option<Note>, bool) {
        if let Some(eph_pub) = &out.ephemeral_x25519 {
            let mut x_ss = xcr_crypto::x25519(&self.scan_sk, eph_pub);
            let is_zero = ct_eq_slice(&x_ss, &[0u8; 32]);
            let tag_matches = cheap_kex_view_tag(&x_ss, eph_pub, &out.cm) == out.view_tag;
            zeroize_bytes(&mut x_ss);
            if is_zero || !tag_matches {
                return (None, false);
            }
        }
        let Ok(mut ss) = self.prepared_kem_dk.decapsulate(&out.kem_ciphertext) else {
            return (None, true);
        };
        let expected_mac = mac_for_note(
            &ss,
            &out.cm,
            out.view_tag,
            out.ephemeral_x25519.as_ref(),
            &out.payload,
        );
        if !ct_eq_slice(&expected_mac, &out.mac) {
            zeroize_bytes(&mut ss);
            return (None, true);
        }
        let mut plain = xor_keystream(&ss, &out.payload);
        zeroize_bytes(&mut ss);
        let parsed = (|| -> Option<Note> {
            if plain.len() < 32 {
                return None;
            }
            let value = u64::from_le_bytes(plain[..8].try_into().ok()?);
            let r = [
                Fp::from_canonical(u64::from_le_bytes(plain[8..16].try_into().ok()?))?,
                Fp::from_canonical(u64::from_le_bytes(plain[16..24].try_into().ok()?))?,
                Fp::from_canonical(u64::from_le_bytes(plain[24..32].try_into().ok()?))?,
            ];
            let note = Note {
                owner: self.owner,
                value,
                r,
                memo: plain[32..].to_vec(),
            };
            let cm_ok = ct_eq_slice(&digest_bytes(&note.commitment()), &digest_bytes(&out.cm));
            (value <= MAX_NOTE_VALUE && cm_ok).then_some(note)
        })();
        xcr_crypto::zeroize_vec(&mut plain);
        (parsed, true)
    }

    /// Decrypts `out` if it was sent to this key (and its commitment matches the contents).
    pub fn decrypt(&self, out: &EncryptedNote) -> Option<Note> {
        self.decrypt_with_stats(out).0
    }
}

impl FullViewingKey {
    /// `true` if `nf` spends this wallet's note `note` at `position` (in era 0).
    pub fn is_own_spend(&self, note: &Note, position: u32, nf: &Digest) -> bool {
        self.is_own_spend_in_era(note, 0, position, nf)
    }

    /// `true` if `nf` spends this wallet's note `note` at `index` of note-tree era `era`.
    pub fn is_own_spend_in_era(&self, note: &Note, era: u32, index: u32, nf: &Digest) -> bool {
        if era > MAX_NOTE_ERA {
            return false;
        }
        let owner_ok = ct_eq_slice(
            &digest_bytes(&note.owner),
            &digest_bytes(&self.incoming.owner),
        );
        let expected_nf = nullifier_in_era(&note.commitment(), &self.nk, era, index);
        let nf_ok = ct_eq_slice(&digest_bytes(&expected_nf), &digest_bytes(nf));
        owner_ok && nf_ok
    }

    /// `xcrfvk1_`: the incoming viewing key followed by `nk` (32 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.incoming.to_bytes();
        out.extend_from_slice(&digest_bytes(&self.nk));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let split = bytes.len().checked_sub(32)?;
        let incoming = IncomingViewingKey::from_bytes(&bytes[..split])?;
        let nk = digest_from_bytes(&bytes[split..])?;
        Some(Self { incoming, nk })
    }
}
