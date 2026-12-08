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

//! Post-Quantum **`ML-KEM-768` Peer-to-Peer Device Pairing** (`IFR-21`).
//!
//! Pairs a user's existing logged-in device with a new device (phone or desktop) without typing a
//! 24-word recovery phrase and without trusting any relay server:
//! 1. The new device generates a fresh ephemeral `ML-KEM-768` keypair ([`DevicePairingReceiver`]),
//!    displays a **6-word human verification code** (`66 bits`) derived from
//!    `domain_hash("XCR.PAIRING.WORDS.V1", &[&encaps_key_bytes])`, and presents `xcrpair1:<hex>`.
//! 2. The existing device scans `xcrpair1:...`, prompts the owner to confirm or enter the 6 words
//!    shown on the new device, verifies them in **constant time** (blocking active MITM key
//!    substitution), encapsulates a post-quantum shared secret via `ML-KEM-768`, and seals
//!    `(master_seed, handle_hint)` with `ChaCha20-Poly1305` bound to the pairing transcript
//!    (`xcrpaired1:<hex>`).
//! 3. The new device decapsulates, verifies the AEAD tag, extracts `(master_seed, handle_hint)`,
//!    and immediately zeroizes its ephemeral `ML-KEM-768` secret key and intermediate buffers.

use std::sync::Mutex;

use xcr_crypto::chacha20poly1305::{open_in_place, seal_in_place};
use xcr_crypto::{
    ML_KEM_768, MlKemDecapsulationKey, ct_eq_slice, domain_hash, os_random_fill, zeroize_bytes,
};

use crate::hex::{hex_decode, hex_encode};
use crate::mnemonic::{lookup_word, word_at};

/// URI prefix for a new device's ephemeral `ML-KEM-768` pairing request.
pub const PAIRING_REQUEST_PREFIX: &str = "xcrpair1:";

/// URI prefix for an approved, transcript-bound `ML-KEM-768` + `ChaCha20-Poly1305` pairing bundle.
pub const PAIRING_BUNDLE_PREFIX: &str = "xcrpaired1:";

/// Number of 11-bit words in the human MITM-verification code (`6 * 11 = 66 bits`).
pub const PAIRING_WORD_COUNT: usize = 6;

/// Maximum UTF-8 byte length of an optional `@handle.xcr` hint carried in a pairing bundle.
pub const MAX_PAIRING_HANDLE_HINT_BYTES: usize = 64;

const MIN_PLAIN_LEN: usize = 32 + 1 + 2;

fn derive_pairing_word_indices(encaps_key_bytes: &[u8]) -> [u16; PAIRING_WORD_COUNT] {
    let digest = domain_hash("XCR.PAIRING.WORDS.V1", &[encaps_key_bytes]).0;
    let mut out = [0u16; PAIRING_WORD_COUNT];
    for (w_idx, slot) in out.iter_mut().enumerate() {
        let bit_pos = w_idx * 11;
        let mut val = 0u16;
        for b in 0..11usize {
            let cur = bit_pos + b;
            let bit = (digest[cur >> 3] >> (7 - (cur & 7))) & 1;
            val = (val << 1) | u16::from(bit);
        }
        *slot = val;
    }
    out
}

fn indices_to_le_bytes(indices: &[u16; PAIRING_WORD_COUNT]) -> [u8; PAIRING_WORD_COUNT * 2] {
    let mut buf = [0u8; PAIRING_WORD_COUNT * 2];
    for (i, &w) in indices.iter().enumerate() {
        buf[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
    }
    buf
}

/// Derives the deterministic 6-word human verification code from an `ML-KEM-768` encapsulation key.
pub fn derive_pairing_verification_words(encaps_key_bytes: &[u8]) -> String {
    derive_pairing_word_indices(encaps_key_bytes)
        .into_iter()
        .map(word_at)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parses `expected_six_words` and compares its 6 word indices in constant time against
/// `domain_hash("XCR.PAIRING.WORDS.V1", &[encaps_key_bytes])`.
pub fn verify_pairing_words_ct(encaps_key_bytes: &[u8], expected_six_words: &str) -> bool {
    let mut parsed = [0u16; PAIRING_WORD_COUNT];
    let mut count = 0usize;
    let mut all_valid = 1u8;
    for tok in expected_six_words
        .split(|c: char| c.is_whitespace() || c == ',' || c == '-')
        .filter(|t| !t.is_empty())
    {
        if count < PAIRING_WORD_COUNT {
            match lookup_word(tok) {
                Some(idx) => parsed[count] = idx,
                None => all_valid = 0,
            }
        }
        count += 1;
    }
    if count != PAIRING_WORD_COUNT || all_valid == 0 {
        return false;
    }
    let expected = derive_pairing_word_indices(encaps_key_bytes);
    let actual_bytes = indices_to_le_bytes(&parsed);
    let expected_bytes = indices_to_le_bytes(&expected);
    ct_eq_slice(&actual_bytes, &expected_bytes)
}

/// Ephemeral post-quantum `ML-KEM-768` pairing receiver held in memory on the new device.
pub struct DevicePairingReceiver {
    encaps_key: Vec<u8>,
    decaps_key: Mutex<Option<MlKemDecapsulationKey>>,
    six_words: String,
}

impl core::fmt::Debug for DevicePairingReceiver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevicePairingReceiver")
            .field("encaps_key_len", &self.encaps_key.len())
            .field("six_words", &self.six_words)
            .finish_non_exhaustive()
    }
}

impl Default for DevicePairingReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl DevicePairingReceiver {
    /// Generates a fresh ephemeral `ML-KEM-768` keypair from operating-system randomness and
    /// derives its 6-word human verification code.
    pub fn new() -> Self {
        let (encaps_key, decaps_key) = ML_KEM_768.keygen();
        let six_words = derive_pairing_verification_words(&encaps_key);
        Self {
            encaps_key,
            decaps_key: Mutex::new(Some(decaps_key)),
            six_words,
        }
    }

    /// Deterministic constructor from explicit 32-byte `(d, z)` `ML-KEM-768` keygen seeds.
    pub fn from_keygen_seeds(d: &[u8; 32], z: &[u8; 32]) -> Self {
        let (encaps_key, decaps_key) = ML_KEM_768.keygen_internal(d, z);
        let six_words = derive_pairing_verification_words(&encaps_key);
        Self {
            encaps_key,
            decaps_key: Mutex::new(Some(decaps_key)),
            six_words,
        }
    }

    /// Raw 1,184-byte `ML-KEM-768` encapsulation public key.
    pub fn encapsulation_key_bytes(&self) -> &[u8] {
        &self.encaps_key
    }

    /// Space-separated 6-word human verification code shown on the new device's screen.
    pub fn verification_words(&self) -> &str {
        &self.six_words
    }

    /// Serializes the compact pairing request URI (`xcrpair1:<hex>`).
    pub fn request_uri(&self) -> String {
        format!("{PAIRING_REQUEST_PREFIX}{}", hex_encode(&self.encaps_key))
    }

    /// Decapsulates and opens an `xcrpaired1:...` bundle from the existing device, zeroizing all
    /// ephemeral secrets (including this receiver's `ML-KEM-768` decapsulation key on success).
    pub fn complete(&self, bundle_uri: &str) -> Result<([u8; 32], Option<String>), &'static str> {
        let hex_body = bundle_uri
            .trim()
            .strip_prefix(PAIRING_BUNDLE_PREFIX)
            .ok_or("invalid pairing bundle prefix (expected `xcrpaired1:...`)")?;
        let wire = hex_decode(hex_body).ok_or("malformed hex in `xcrpaired1:...` bundle")?;
        let ct_len = ML_KEM_768.ciphertext_bytes;
        let min_wire_len = ct_len + 12 + MIN_PLAIN_LEN + 16;
        let max_wire_len = ct_len + 12 + MIN_PLAIN_LEN + MAX_PAIRING_HANDLE_HINT_BYTES + 16;
        if wire.len() < min_wire_len || wire.len() > max_wire_len {
            return Err("invalid `xcrpaired1:...` bundle length");
        }

        let kem_ct = &wire[..ct_len];
        let nonce: [u8; 12] = wire[ct_len..ct_len + 12].try_into().expect("12-byte nonce");
        let tag_offset = wire.len() - 16;
        let tag: [u8; 16] = wire[tag_offset..].try_into().expect("16-byte tag");
        let mut pt = wire[ct_len + 12..tag_offset].to_vec();

        let mut dk_guard = self
            .decaps_key
            .lock()
            .map_err(|_| "pairing receiver state lock poisoned")?;
        let dk = dk_guard
            .as_ref()
            .ok_or("pairing session already completed and ephemeral key zeroized")?;

        let mut shared_secret = match ML_KEM_768.decapsulate(dk, kem_ct) {
            Ok(s) => s,
            Err(_) => {
                zeroize_bytes(&mut pt);
                return Err("ML-KEM-768 decapsulation failed");
            }
        };

        let transcript = domain_hash("XCR.PAIRING.TRANSCRIPT.V1", &[&self.encaps_key, kem_ct]).0;
        let mut aead_key = domain_hash("XCR.PAIRING.AEAD_KEY.V1", &[&shared_secret, &transcript]).0;
        zeroize_bytes(&mut shared_secret);

        let opened = open_in_place(&aead_key, &nonce, &transcript, &mut pt, &tag);
        zeroize_bytes(&mut aead_key);
        if !opened {
            zeroize_bytes(&mut pt);
            return Err(
                "pairing bundle AEAD authentication failed (tampered ciphertext or wrong key)",
            );
        }

        let mut master_seed = [0u8; 32];
        master_seed.copy_from_slice(&pt[..32]);
        let has_hint = pt[32];
        let hint_len = u16::from_le_bytes([pt[33], pt[34]]) as usize;
        let parsed_hint = match has_hint {
            0 if hint_len == 0 && pt.len() == MIN_PLAIN_LEN => Ok(None),
            1 if hint_len > 0
                && hint_len <= MAX_PAIRING_HANDLE_HINT_BYTES
                && pt.len() == MIN_PLAIN_LEN + hint_len =>
            {
                core::str::from_utf8(&pt[MIN_PLAIN_LEN..])
                    .map(|s| Some(s.to_owned()))
                    .map_err(|_| "pairing bundle handle hint is not valid UTF-8")
            }
            _ => Err("malformed pairing bundle payload framing"),
        };
        zeroize_bytes(&mut pt);

        match parsed_hint {
            Ok(hint) => {
                // Dropping the `MlKemDecapsulationKey` wipes its secret key bytes via `Drop`.
                *dk_guard = None;
                Ok((master_seed, hint))
            }
            Err(e) => {
                zeroize_bytes(&mut master_seed);
                Err(e)
            }
        }
    }
}

/// Run on the existing logged-in device: parses `request_uri` (`xcrpair1:...`), recomputes and
/// verifies `expected_six_words` in constant time to prevent MITM key substitution, encapsulates a
/// post-quantum shared secret via `ML-KEM-768`, and AEAD-seals `(master_seed, handle_hint)` bound
/// to the pairing transcript (`xcrpaired1:...`).
pub fn approve_device_pairing(
    request_uri: &str,
    expected_six_words: &str,
    master_seed: &[u8; 32],
    handle_hint: Option<&str>,
) -> Result<String, &'static str> {
    let hex_body = request_uri
        .trim()
        .strip_prefix(PAIRING_REQUEST_PREFIX)
        .ok_or("invalid pairing request prefix (expected `xcrpair1:...`)")?;
    let ek = hex_decode(hex_body).ok_or("malformed hex in `xcrpair1:...` request")?;
    if ek.len() != ML_KEM_768.encapsulation_key_bytes || !ML_KEM_768.check_encapsulation_key(&ek) {
        return Err("invalid ML-KEM-768 encapsulation key in `xcrpair1:...` request");
    }

    if !verify_pairing_words_ct(&ek, expected_six_words) {
        return Err(
            "SECURITY ALERT: 6-word pairing verification code mismatch; refusing possible MITM key substitution",
        );
    }

    let clean_hint = match handle_hint.map(str::trim).filter(|h| !h.is_empty()) {
        Some(h) if h.len() > MAX_PAIRING_HANDLE_HINT_BYTES => {
            return Err("handle hint exceeds 64 bytes");
        }
        other => other,
    };

    let (mut shared_secret, kem_ct) = ML_KEM_768
        .encapsulate(&ek)
        .map_err(|_| "ML-KEM-768 encapsulation failed")?;
    let transcript = domain_hash("XCR.PAIRING.TRANSCRIPT.V1", &[&ek, &kem_ct]).0;
    let mut aead_key = domain_hash("XCR.PAIRING.AEAD_KEY.V1", &[&shared_secret, &transcript]).0;
    zeroize_bytes(&mut shared_secret);

    let hint_bytes = clean_hint.map_or(&[][..], str::as_bytes);
    let mut pt = Vec::with_capacity(MIN_PLAIN_LEN + hint_bytes.len());
    pt.extend_from_slice(master_seed);
    pt.push(u8::from(clean_hint.is_some()));
    pt.extend_from_slice(&(hint_bytes.len() as u16).to_le_bytes());
    pt.extend_from_slice(hint_bytes);

    let mut nonce = [0u8; 12];
    os_random_fill(&mut nonce);
    let tag = seal_in_place(&aead_key, &nonce, &transcript, &mut pt);
    zeroize_bytes(&mut aead_key);

    let mut wire = Vec::with_capacity(kem_ct.len() + 12 + pt.len() + 16);
    wire.extend_from_slice(&kem_ct);
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&pt);
    wire.extend_from_slice(&tag);
    zeroize_bytes(&mut pt);

    Ok(format!("{PAIRING_BUNDLE_PREFIX}{}", hex_encode(&wire)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_ml_kem_768_device_pairing_roundtrip_mitm_rejection_and_tamper_rejection() {
        let receiver = DevicePairingReceiver::new();
        let req_uri = receiver.request_uri();
        assert!(req_uri.starts_with(PAIRING_REQUEST_PREFIX));

        let words = receiver.verification_words().to_owned();
        assert_eq!(words.split_whitespace().count(), PAIRING_WORD_COUNT);
        assert!(verify_pairing_words_ct(
            receiver.encapsulation_key_bytes(),
            &words.to_ascii_uppercase()
        ));

        let master_seed = [0xA7u8; 32];

        // 1. MITM substitutes their own ML-KEM-768 key in `xcrpair1:...` while the owner checks
        // the new device's real 6 words -> rejected in constant time before encrypting the seed!
        let mitm_receiver = DevicePairingReceiver::from_keygen_seeds(&[0x11; 32], &[0x22; 32]);
        let mitm_err = approve_device_pairing(
            &mitm_receiver.request_uri(),
            &words,
            &master_seed,
            Some("@alice.xcr"),
        )
        .unwrap_err();
        assert!(mitm_err.contains("SECURITY ALERT"));

        // Wrong word count or unknown word also rejected cleanly:
        assert!(approve_device_pairing(&req_uri, "amber anchor apex", &master_seed, None).is_err());
        assert!(
            approve_device_pairing(
                &req_uri,
                "notaword amber anchor apex april arbor",
                &master_seed,
                None
            )
            .is_err()
        );

        // 2. Honest approval produces `xcrpaired1:...`:
        let bundle_uri =
            approve_device_pairing(&req_uri, &words, &master_seed, Some("@alice.xcr")).unwrap();
        assert!(bundle_uri.starts_with(PAIRING_BUNDLE_PREFIX));
        // Raw master seed hex must never appear in plaintext inside the bundle URI:
        assert!(!bundle_uri.contains(&hex_encode(&master_seed)));

        // 3. Ciphertext / KEM ciphertext / AEAD tag tampering is rejected:
        let hex_body = bundle_uri.strip_prefix(PAIRING_BUNDLE_PREFIX).unwrap();
        let mut raw_wire = hex_decode(hex_body).unwrap();
        // Flip a bit in the ML-KEM-768 ciphertext (implicit rejection derives a different AEAD key):
        raw_wire[10] ^= 0x01;
        let tampered_kem = format!("{PAIRING_BUNDLE_PREFIX}{}", hex_encode(&raw_wire));
        assert!(receiver.complete(&tampered_kem).is_err());

        // Flip a bit in the AEAD encrypted seed payload:
        raw_wire[10] ^= 0x01;
        let ct_pos = ML_KEM_768.ciphertext_bytes + 12 + 5;
        raw_wire[ct_pos] ^= 0x80;
        let tampered_aead = format!("{PAIRING_BUNDLE_PREFIX}{}", hex_encode(&raw_wire));
        assert!(receiver.complete(&tampered_aead).is_err());

        // 4. Valid bundle decapsulates, authenticates, returns exact `(master_seed, handle_hint)`,
        // and wipes the receiver's ephemeral decapsulation key so replay is impossible:
        let (recovered_seed, recovered_hint) = receiver.complete(&bundle_uri).unwrap();
        assert_eq!(recovered_seed, master_seed);
        assert_eq!(recovered_hint.as_deref(), Some("@alice.xcr"));
        assert!(receiver.complete(&bundle_uri).is_err());
    }
}
