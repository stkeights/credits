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

//! Mutually-Authenticated Post-Quantum **`ML-KEM-768` Device Pairing V2** (`xcrpair2:` /
//! `xcrpaired2:`, fixing `C-29a` active MITM seed injection).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[INTEROP-FROZEN]`: All cryptographic transcript hashing, `ML-KEM-768` encapsulation,
//!   66-bit mutual confirmation SAS derivation, sender PQ signature authentication, and AEAD
//!   framing delegate directly to `xcr-protocol` (`xcr_crypto::custody_codecs`).
//!
//! Protocol overview (3 mutual-authentication gates):
//! 1. The new device generates a fresh single-use ephemeral `ML-KEM-768` session
//!    ([`DevicePairingReceiver`]), displays its **6-word request verification code** (`66 bits`,
//!    `XCR.PAIRING.WORDS.V2`), and presents `xcrpair2:<hex>`.
//! 2. The existing logged-in device verifies the 6 request words in constant time (blocking MITM
//!    key substitution), encapsulates via `ML-KEM-768`, derives a **6-word mutual confirmation
//!    SAS** (`66 bits`, `XCR.PAIRING.CONFIRM_SAS.V2`) bound to `(ek, kem_ct, sender_pk, kind)`,
//!    signs the transcript + SAS with its PQ account key (`Hybrid65` / `Hybrid87` / `SLH-DSA-256s`),
//!    and AEAD-seals the payload into `xcrpaired2:<hex>`.
//!    - By default ([`approve_device_pairing`] / [`approve_device_pairing_with_grant`]), only a
//!      revocable scoped device sub-key (`PairingPayload::ScopedDeviceGrant`) is transferred.
//!    - Full root-seed migration requires explicit opt-in ([`approve_device_pairing_full_seed`]).
//! 3. The new device consumes [`DevicePairingReceiver`] by value on [`DevicePairingReceiver::complete`],
//!    verifying the 6-word mutual confirmation SAS shown on the approving device, the AEAD tag,
//!    the sender's self-contained PQ signature, and optional sender address pinning before
//!    returning [`CompletedPairingV2`]. Legacy unauthenticated `xcrpair1:` / `xcrpaired1:` URIs
//!    are explicitly rejected.

use xcr_crypto::custody_codecs as proto;
use xcr_crypto::{Keypair, ZeroizingSeed};
use xcr_primitives::Address;

pub use xcr_crypto::custody_codecs::{
    ApprovedPairingBundleV2, CompletedPairingV2, DevicePairingError, DevicePairingSessionV2,
    MAX_PAIRING_GRANT_BYTES, MAX_PAIRING_HANDLE_HINT_BYTES, PAIRING_BUNDLE_PREFIX_V1,
    PAIRING_BUNDLE_PREFIX_V2, PAIRING_REQUEST_PREFIX_V1, PAIRING_REQUEST_PREFIX_V2,
    PAIRING_WORD_COUNT, PairingPayload, approve_device_pairing_v2, ct_eq_pairing_indices,
    derive_pairing_word_indices_v2,
};

use crate::mnemonic::{lookup_word, word_at};
use crate::session_keys::LimitedKeyGrant;

/// Canonical V2 URI prefix for a new device's ephemeral `ML-KEM-768` pairing request (`xcrpair2:`).
pub const PAIRING_REQUEST_PREFIX: &str = PAIRING_REQUEST_PREFIX_V2;

/// Canonical V2 URI prefix for a mutually-authenticated pairing bundle (`xcrpaired2:`).
pub const PAIRING_BUNDLE_PREFIX: &str = PAIRING_BUNDLE_PREFIX_V2;

/// Formats six 11-bit BIP-39 wordlist indices as a space-separated 6-word pairing code.
#[must_use]
pub fn format_pairing_words(indices: &[u16; PAIRING_WORD_COUNT]) -> String {
    indices
        .iter()
        .copied()
        .map(word_at)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parses a space-, comma-, or hyphen-separated 6-word BIP-39 pairing code into its 11-bit
/// wordlist indices (constant-work scan across all tokens).
#[must_use]
pub fn parse_pairing_words(words: &str) -> Option<[u16; PAIRING_WORD_COUNT]> {
    let mut parsed = [0u16; PAIRING_WORD_COUNT];
    let mut count = 0usize;
    let mut all_valid = 1u8;
    for tok in words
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
        return None;
    }
    Some(parsed)
}

/// Derives the deterministic V2 6-word human verification code from an `ML-KEM-768` encapsulation
/// key (`XCR.PAIRING.WORDS.V2`).
#[must_use]
pub fn derive_pairing_verification_words(encaps_key_bytes: &[u8]) -> String {
    format_pairing_words(&derive_pairing_word_indices_v2(encaps_key_bytes))
}

/// Parses `expected_six_words` and compares its 6 word indices in constant time against
/// `XCR.PAIRING.WORDS.V2`.
#[must_use]
pub fn verify_pairing_words_ct(encaps_key_bytes: &[u8], expected_six_words: &str) -> bool {
    let Some(parsed) = parse_pairing_words(expected_six_words) else {
        return false;
    };
    let expected = derive_pairing_word_indices_v2(encaps_key_bytes);
    ct_eq_pairing_indices(&parsed, &expected)
}

/// Result returned on the approving device after sealing a mutually-authenticated V2 bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedPairingResult {
    /// Encoded `xcrpaired2:<hex>` URI to transfer to the new device.
    pub bundle_uri: String,
    /// Space-separated 6-word (`66-bit`) mutual confirmation SAS that MUST be displayed on the
    /// approving device and entered/confirmed on the receiving device before importing (`C-29a`).
    pub confirmation_words: String,
    /// Raw 11-bit indices corresponding to [`Self::confirmation_words`].
    pub confirmation_sas: [u16; PAIRING_WORD_COUNT],
}

impl From<ApprovedPairingBundleV2> for ApprovedPairingResult {
    fn from(bundle: ApprovedPairingBundleV2) -> Self {
        let confirmation_words = format_pairing_words(&bundle.confirmation_sas);
        Self {
            bundle_uri: bundle.bundle_uri,
            confirmation_words,
            confirmation_sas: bundle.confirmation_sas,
        }
    }
}

/// Single-use ephemeral post-quantum `ML-KEM-768` pairing receiver held on the new device.
///
/// Consumed by value on [`Self::complete`] so the ephemeral decapsulation key is erased at
/// compile time after a single completion attempt (and automatically zeroized on drop if abandoned).
pub struct DevicePairingReceiver {
    session: DevicePairingSessionV2,
    six_words: String,
}

impl core::fmt::Debug for DevicePairingReceiver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevicePairingReceiver")
            .field(
                "encaps_key_len",
                &self.session.encapsulation_key_bytes().len(),
            )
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
    /// Generates a fresh ephemeral `ML-KEM-768` V2 pairing session from OS CSPRNG.
    #[must_use]
    pub fn new() -> Self {
        let session = DevicePairingSessionV2::new();
        let six_words = format_pairing_words(session.request_word_indices());
        Self { session, six_words }
    }

    /// Deterministic constructor from explicit 32-byte `(d, z)` `ML-KEM-768` keygen seeds.
    #[must_use]
    pub fn from_keygen_seeds(d: &[u8; 32], z: &[u8; 32]) -> Self {
        let session = DevicePairingSessionV2::from_keygen_seeds(d, z);
        let six_words = format_pairing_words(session.request_word_indices());
        Self { session, six_words }
    }

    /// Raw 1,184-byte `ML-KEM-768` encapsulation public key.
    #[must_use]
    pub fn encapsulation_key_bytes(&self) -> &[u8] {
        self.session.encapsulation_key_bytes()
    }

    /// Raw 11-bit indices of the 6-word request verification code.
    #[must_use]
    pub const fn verification_word_indices(&self) -> &[u16; PAIRING_WORD_COUNT] {
        self.session.request_word_indices()
    }

    /// Space-separated 6-word human verification code shown on the new device's screen.
    #[must_use]
    pub fn verification_words(&self) -> &str {
        &self.six_words
    }

    /// Serializes the V2 pairing request URI (`xcrpair2:<hex>`).
    #[must_use]
    pub fn request_uri(&self) -> String {
        self.session.request_uri()
    }

    /// Completes mutually-authenticated V2 pairing on the new device, consuming `self` so the
    /// ephemeral `ML-KEM-768` secret key is immediately zeroized on return.
    ///
    /// Enforces:
    /// 1. Strict V2 prefix (`xcrpaired2:`), explicitly rejecting legacy unauthenticated `xcrpaired1:`.
    /// 2. Constant-time verification of the 6-word `expected_confirmation_words` (`66-bit` SAS)
    ///    shown on the approving device's screen (blocks rogue bundle injection even by an attacker
    ///    who intercepted `xcrpair2:`).
    /// 3. Transcript-bound ChaCha20-Poly1305 AEAD verification + sender PQ signature verification
    ///    (+ optional `expected_sender_address` pinning).
    pub fn complete(
        self,
        bundle_uri: &str,
        expected_confirmation_words: &str,
        expected_sender_address: Option<&Address>,
    ) -> Result<CompletedPairingV2, DevicePairingError> {
        if bundle_uri.trim().starts_with(PAIRING_BUNDLE_PREFIX_V1) {
            return Err(DevicePairingError::InvalidBundlePrefix);
        }
        let expected_sas = parse_pairing_words(expected_confirmation_words)
            .ok_or(DevicePairingError::ConfirmationSasMismatch)?;
        self.session
            .complete(bundle_uri, &expected_sas, expected_sender_address)
    }
}

/// **Recommended default (`C-29a`):** approves a V2 `xcrpair2:` request by issuing a revocable
/// scoped device sub-key payload (`PairingPayload::ScopedDeviceGrant`), never exposing the root
/// `master_seed`.
pub fn approve_device_pairing(
    request_uri: &str,
    expected_six_words: &str,
    sender_keypair: &mut Keypair,
    device_subkey_seed: ZeroizingSeed,
    grant_bytes: Vec<u8>,
    handle_hint: Option<&str>,
) -> Result<ApprovedPairingResult, DevicePairingError> {
    if request_uri.trim().starts_with(PAIRING_REQUEST_PREFIX_V1) {
        return Err(DevicePairingError::InvalidRequestPrefix);
    }
    let expected_indices =
        parse_pairing_words(expected_six_words).ok_or(DevicePairingError::RequestWordsMismatch)?;
    let payload = PairingPayload::ScopedDeviceGrant {
        device_subkey_seed,
        grant_bytes,
    };
    let bundle = proto::approve_device_pairing_v2(
        request_uri,
        &expected_indices,
        sender_keypair,
        &payload,
        handle_hint,
    )?;
    Ok(ApprovedPairingResult::from(bundle))
}

/// Convenience wrapper over [`approve_device_pairing`] that serializes an owner-signed
/// [`LimitedKeyGrant`] (`xcrlimitkey1_...`) as the scoped device-grant payload.
pub fn approve_device_pairing_with_grant(
    request_uri: &str,
    expected_six_words: &str,
    sender_keypair: &mut Keypair,
    device_subkey_seed: ZeroizingSeed,
    grant: &LimitedKeyGrant,
    handle_hint: Option<&str>,
) -> Result<ApprovedPairingResult, DevicePairingError> {
    let grant_bytes = grant.to_uri().into_bytes();
    approve_device_pairing(
        request_uri,
        expected_six_words,
        sender_keypair,
        device_subkey_seed,
        grant_bytes,
        handle_hint,
    )
}

/// **Explicit full-authority migration:** approves a V2 `xcrpair2:` request transferring the root
/// `master_seed` (`PairingPayload::FullMasterSeed`). Must only be invoked after explicit user
/// confirmation for full wallet replacement rather than companion-device pairing.
pub fn approve_device_pairing_full_seed(
    request_uri: &str,
    expected_six_words: &str,
    sender_keypair: &mut Keypair,
    master_seed: &[u8; 32],
    handle_hint: Option<&str>,
) -> Result<ApprovedPairingResult, DevicePairingError> {
    if request_uri.trim().starts_with(PAIRING_REQUEST_PREFIX_V1) {
        return Err(DevicePairingError::InvalidRequestPrefix);
    }
    let expected_indices =
        parse_pairing_words(expected_six_words).ok_or(DevicePairingError::RequestWordsMismatch)?;
    let payload = PairingPayload::FullMasterSeed(ZeroizingSeed::new(*master_seed));
    let bundle = proto::approve_device_pairing_v2(
        request_uri,
        &expected_indices,
        sender_keypair,
        &payload,
        handle_hint,
    )?;
    Ok(ApprovedPairingResult::from(bundle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::{hex_decode, hex_encode};
    use crate::wallet_keys::account_keypair;
    use xcr_crypto::ML_KEM_768;
    use xcr_primitives::Amount;

    #[test]
    fn pq_ml_kem_768_v2_scoped_grant_default_mutual_auth_and_mitm_rejection() {
        let sender_master = [0xA7u8; 32];
        let mut sender_kp = account_keypair(&sender_master);
        let sender_addr = sender_kp.address();
        let subkey_seed_raw = [0x5Cu8; 32];

        let grant = LimitedKeyGrant::issue(
            &crate::TEST_CHAIN,
            &sender_master,
            Amount::from_credits(25).unwrap(),
            None,
            1_900_000_000,
            [0x33; 32],
        )
        .unwrap();

        let receiver = DevicePairingReceiver::new();
        let req_uri = receiver.request_uri();
        assert!(req_uri.starts_with(PAIRING_REQUEST_PREFIX_V2));

        let words = receiver.verification_words().to_owned();
        assert_eq!(words.split_whitespace().count(), PAIRING_WORD_COUNT);
        assert!(verify_pairing_words_ct(
            receiver.encapsulation_key_bytes(),
            &words.to_ascii_uppercase()
        ));

        // 1. Legacy V1 `xcrpair1:` requests and `xcrpaired1:` bundles are strictly rejected.
        let v1_req = format!(
            "{PAIRING_REQUEST_PREFIX_V1}{}",
            hex_encode(receiver.encapsulation_key_bytes())
        );
        assert_eq!(
            approve_device_pairing_with_grant(
                &v1_req,
                &words,
                &mut sender_kp,
                ZeroizingSeed::new(subkey_seed_raw),
                &grant,
                Some("@alice.xcr"),
            ),
            Err(DevicePairingError::InvalidRequestPrefix)
        );

        // 2. MITM substitutes their own ML-KEM-768 key -> rejected in constant time!
        let mitm_receiver = DevicePairingReceiver::from_keygen_seeds(&[0x11; 32], &[0x22; 32]);
        assert_eq!(
            approve_device_pairing_with_grant(
                &mitm_receiver.request_uri(),
                &words,
                &mut sender_kp,
                ZeroizingSeed::new(subkey_seed_raw),
                &grant,
                Some("@alice.xcr"),
            ),
            Err(DevicePairingError::RequestWordsMismatch)
        );

        // 3. Honest approval produces `xcrpaired2:...` + 6-word mutual confirmation SAS.
        let approved = approve_device_pairing_with_grant(
            &req_uri,
            &words,
            &mut sender_kp,
            ZeroizingSeed::new(subkey_seed_raw),
            &grant,
            Some("@alice.xcr"),
        )
        .unwrap();
        assert!(approved.bundle_uri.starts_with(PAIRING_BUNDLE_PREFIX_V2));
        assert!(!approved.bundle_uri.contains(&hex_encode(&subkey_seed_raw)));
        assert_eq!(
            approved.confirmation_words.split_whitespace().count(),
            PAIRING_WORD_COUNT
        );

        // 4. Active MITM rogue bundle injection (C-29a): attacker sees public `xcrpair2:`,
        //    signs their OWN bundle with attacker's key, and injects it to receiver while the
        //    victim enters the honest approving device's 6-word confirmation SAS -> REJECTED!
        let mut attacker_kp = account_keypair(&[0xEE; 32]);
        let attacker_receiver = DevicePairingReceiver::from_keygen_seeds(&[0x41; 32], &[0x42; 32]);
        let attacker_req = attacker_receiver.request_uri();
        let attacker_words = attacker_receiver.verification_words().to_owned();
        let honest_bundle = approve_device_pairing_with_grant(
            &attacker_req,
            &attacker_words,
            &mut sender_kp,
            ZeroizingSeed::new(subkey_seed_raw),
            &grant,
            None,
        )
        .unwrap();
        let rogue_bundle = approve_device_pairing_full_seed(
            &attacker_req,
            &attacker_words,
            &mut attacker_kp,
            &[0xDE; 32],
            Some("@attacker.xcr"),
        )
        .unwrap();
        assert_ne!(
            honest_bundle.confirmation_words,
            rogue_bundle.confirmation_words
        );
        // Receiver entering the honest device's confirmation SAS rejects the rogue bundle!
        let err = attacker_receiver
            .complete(
                &rogue_bundle.bundle_uri,
                &honest_bundle.confirmation_words,
                Some(&sender_addr),
            )
            .err();
        assert!(matches!(
            err,
            Some(
                DevicePairingError::UnexpectedSender | DevicePairingError::ConfirmationSasMismatch
            )
        ));

        // Even WITHOUT expected_sender_address pinning, ConfirmationSasMismatch STILL blocks
        // rogue bundle injection!
        let r_unpinned = DevicePairingReceiver::from_keygen_seeds(&[0x41; 32], &[0x42; 32]);
        assert_eq!(
            r_unpinned
                .complete(
                    &rogue_bundle.bundle_uri,
                    &honest_bundle.confirmation_words,
                    None
                )
                .err(),
            Some(DevicePairingError::ConfirmationSasMismatch)
        );

        // Legacy V1 bundle URI is rejected cleanly before decapsulation.
        let r_v1 = DevicePairingReceiver::from_keygen_seeds(&[0x41; 32], &[0x42; 32]);
        assert_eq!(
            r_v1.complete(
                "xcrpaired1_deadbeef",
                &honest_bundle.confirmation_words,
                None
            )
            .err(),
            Some(DevicePairingError::InvalidBundlePrefix)
        );

        // 5. Honest receiver completes mutually-authenticated V2 pairing and receives the
        //    scoped device sub-key + LimitedKeyGrant (NOT the root master_seed).
        let completed = receiver
            .complete(
                &approved.bundle_uri,
                &approved.confirmation_words,
                Some(&sender_addr),
            )
            .unwrap();
        assert_eq!(completed.sender_address, sender_addr);
        assert_eq!(completed.handle_hint.as_deref(), Some("@alice.xcr"));
        match &completed.payload {
            PairingPayload::ScopedDeviceGrant {
                device_subkey_seed,
                grant_bytes,
            } => {
                assert_eq!(device_subkey_seed.as_bytes(), &subkey_seed_raw);
                let uri = std::str::from_utf8(grant_bytes).unwrap();
                let parsed_grant = LimitedKeyGrant::from_uri(&crate::TEST_CHAIN, uri).unwrap();
                assert_eq!(parsed_grant.session_id, grant.session_id);
            }
            PairingPayload::FullMasterSeed(_) => panic!("default pairing must be scoped grant"),
        }
    }

    #[test]
    fn pq_v2_full_seed_opt_in_and_ciphertext_tampering_rejection() {
        let master_seed = [0x91u8; 32];
        let mut sender_kp = account_keypair(&master_seed);
        let receiver_ok = DevicePairingReceiver::from_keygen_seeds(&[0x51; 32], &[0x52; 32]);
        let req_uri = receiver_ok.request_uri();
        let words = receiver_ok.verification_words().to_owned();

        let approved = approve_device_pairing_full_seed(
            &req_uri,
            &words,
            &mut sender_kp,
            &master_seed,
            Some("@bob.xcr"),
        )
        .unwrap();

        // Flip a bit in the ML-KEM-768 ciphertext -> rejected.
        let hex_body = approved
            .bundle_uri
            .strip_prefix(PAIRING_BUNDLE_PREFIX_V2)
            .unwrap();
        let mut raw_wire = hex_decode(hex_body).unwrap();
        raw_wire[10] ^= 0x01;
        let tampered_kem = format!("{PAIRING_BUNDLE_PREFIX_V2}{}", hex_encode(&raw_wire));
        let r_kem = DevicePairingReceiver::from_keygen_seeds(&[0x51; 32], &[0x52; 32]);
        assert!(
            r_kem
                .complete(&tampered_kem, &approved.confirmation_words, None)
                .is_err()
        );

        // Flip a bit in the AEAD ciphertext -> rejected.
        raw_wire[10] ^= 0x01;
        let ct_pos = ML_KEM_768.ciphertext_bytes + 1 + 32 + 1 + 12 + 5;
        raw_wire[ct_pos] ^= 0x80;
        let tampered_aead = format!("{PAIRING_BUNDLE_PREFIX_V2}{}", hex_encode(&raw_wire));
        let r_aead = DevicePairingReceiver::from_keygen_seeds(&[0x51; 32], &[0x52; 32]);
        assert_eq!(
            r_aead
                .complete(&tampered_aead, &approved.confirmation_words, None)
                .err(),
            Some(DevicePairingError::AuthenticationFailed)
        );

        // Untampered bundle succeeds.
        let completed = receiver_ok
            .complete(
                &approved.bundle_uri,
                &approved.confirmation_words,
                Some(&sender_kp.address()),
            )
            .unwrap();
        assert_eq!(completed.handle_hint.as_deref(), Some("@bob.xcr"));
        match &completed.payload {
            PairingPayload::FullMasterSeed(seed) => assert_eq!(seed.as_bytes(), &master_seed),
            PairingPayload::ScopedDeviceGrant { .. } => panic!("expected FullMasterSeed"),
        }
    }
}
