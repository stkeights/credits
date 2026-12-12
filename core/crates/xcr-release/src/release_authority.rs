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

//! The authentication key and the release key every app, node and installer trusts.
//!
//! An updated version is accepted only when **both** of these check out:
//!
//! 1. an authorisation key from the pinned authentication key, and
//! 2. authorisation keys from the keyholders who made the release key: a `k`-of-`n`
//!    [`MultisigPolicy`] of authentication keys, or one authentication key where a single key
//!    is still allowed.
//!
//! The release key is never optional and is never taken from the updated version being checked. An
//! updated version names the key it was made under, and the node compares that name with the release
//! key it already holds. Otherwise someone who can make an authorisation key from the
//! authentication key could drop the keyholders' authorisation keys, or swap in their own.
//!
//! The pinned values live here, in one place, so the desktop app, the node and the command line
//! can't drift apart.

use xcr_crypto::{
    EdwardsPoint, MAX_MULTISIG_SIGNATURE_BYTES, MultisigPolicy, PublicKey, Signature,
    SignatureScheme, schnorr_verify,
};
use xcr_primitives::Hash32;

use crate::desktop_update::{derive_hybrid_release_keypair, derive_release_signing_keypair};
use xcr_codec::hex::{hex_decode_array, hex_encode};

/// The Curve25519 half of the launch key from `xcr-operator-keys launch-key` (64 hex).
pub const OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX: &str =
    "595bf972fe2a4284ec08efe0715245a8d94ad00857c6e0cb352937ba4508cff9";

/// The quantum-safe half of the same `xcr-operator-keys launch-key` line (66 hex). Empty
/// until that half is copied here. A later `k`-of-`n` release key starts with `05`.
pub const OFFICIAL_RELEASE_AUTHORITY_KEY_HEX: &str = "";

/// Most signatures a `k`-of-`n` release policy may require. A manifest for an updated version of
/// the node travels between nodes in one packet together with a chunk of the binary, and six
/// member signatures are what fits.
pub const MAX_RELEASE_POLICY_THRESHOLD: usize = 6;

/// The pair of keys an updated version must be signed with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseAuthority {
    classical_pubkey: [u8; 32],
    quantum_safe_key: PublicKey,
}

impl ReleaseAuthority {
    /// `None` unless `classical_pubkey` is a valid curve point and `quantum_safe_key` is a hybrid
    /// key or a multisig of hybrid keys.
    pub fn new(classical_pubkey: [u8; 32], quantum_safe_key: PublicKey) -> Option<Self> {
        (EdwardsPoint::from_bytes(&classical_pubkey).is_some()
            && quantum_safe_key.scheme.is_quantum_safe_account())
        .then_some(Self {
            classical_pubkey,
            quantum_safe_key,
        })
    }

    /// The authority compiled into this build. An empty release-key field keeps the launch
    /// key and leaves the quantum-safe half absent.
    pub fn official() -> Self {
        if let Some(authority) = Self::from_hex(
            OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
            OFFICIAL_RELEASE_AUTHORITY_KEY_HEX,
        ) {
            return authority;
        }
        let classical_pubkey = hex_decode_array::<32>(OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX)
            .expect("the launch key is 64 hex");
        Self::new(
            classical_pubkey,
            PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32([0u8; 32]),
            },
        )
        .expect("the launch key is a curve point")
    }

    /// The authority of a single signer holding `master_seed`.
    pub fn single_signer(master_seed: &[u8; 32]) -> Self {
        let (_, classical_pubkey) = derive_release_signing_keypair(master_seed);
        let (keypair, _) = derive_hybrid_release_keypair(master_seed);
        Self {
            classical_pubkey,
            quantum_safe_key: keypair.public_key(),
        }
    }

    /// The authority of a `k`-of-`n` policy, with `classical_pubkey` for the classical signature.
    /// `None` if the policy asks for more than [`MAX_RELEASE_POLICY_THRESHOLD`] signatures.
    pub fn threshold(classical_pubkey: [u8; 32], policy: &MultisigPolicy) -> Option<Self> {
        if usize::from(policy.threshold()) > MAX_RELEASE_POLICY_THRESHOLD {
            return None;
        }
        Self::new(classical_pubkey, policy.account_public_key())
    }

    /// Parses the two pinned values: 64 hex for the classical key, 66 hex for the quantum-safe
    /// key (scheme byte, then commitment).
    pub fn from_hex(classical_pubkey_hex: &str, authority_key_hex: &str) -> Option<Self> {
        let classical_pubkey = hex_decode_array::<32>(classical_pubkey_hex.trim())?;
        let raw = hex_decode_array::<33>(authority_key_hex.trim())?;
        let quantum_safe_key = PublicKey {
            scheme: SignatureScheme::from_u8(raw[0])?,
            merkle_root: Hash32(raw[1..].try_into().ok()?),
        };
        Self::new(classical_pubkey, quantum_safe_key)
    }

    #[inline]
    pub const fn classical_pubkey(&self) -> &[u8; 32] {
        &self.classical_pubkey
    }

    #[inline]
    pub const fn quantum_safe_key(&self) -> &PublicKey {
        &self.quantum_safe_key
    }

    /// The 32-byte commitment of the quantum-safe key, which signed digests bind to.
    #[inline]
    pub const fn commitment(&self) -> &[u8; 32] {
        &self.quantum_safe_key.merkle_root.0
    }

    /// `true` when the quantum-safe key is a `k`-of-`n` policy.
    #[inline]
    pub fn is_threshold(&self) -> bool {
        self.quantum_safe_key.scheme == SignatureScheme::HybridMultisig
    }

    /// `true` once a real quantum-safe key is pinned: the all-zero commitment is the placeholder
    /// that stands in until the key ceremony (`docs/KEY_CEREMONY.md`).
    #[inline]
    pub fn is_pinned(&self) -> bool {
        self.commitment() != &[0u8; 32]
    }

    /// `true` when Mainnet may trust this authority.
    ///
    /// A single pinned launch key is enough to launch and to send updates. The all-zero
    /// placeholder is not. Once new keyholders are added, the compiled authority is a `k`-of-`n`
    /// policy: a signature from the old launch key alone no longer verifies, because the
    /// signature's scheme and commitment must be this policy's.
    #[inline]
    pub fn is_mainnet_ready(&self) -> bool {
        self.is_pinned()
    }

    pub fn classical_pubkey_hex(&self) -> String {
        hex_encode(&self.classical_pubkey)
    }

    /// The quantum-safe key as pinned in [`OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`]. Empty when
    /// that field is empty.
    pub fn authority_key_hex(&self) -> String {
        if self.commitment() == &[0u8; 32] {
            return String::new();
        }
        let mut raw = [0u8; 33];
        raw[0] = self.quantum_safe_key.scheme as u8;
        raw[1..].copy_from_slice(self.commitment());
        hex_encode(&raw)
    }

    /// Checks the classical signature over `message`.
    pub fn verify_classical(&self, message: &[u8], sig64: &[u8; 64]) -> bool {
        schnorr_verify(&self.classical_pubkey, message, sig64)
    }

    /// Checks an encoded quantum-safe signature over `message`. The signature must carry its own
    /// key material (a hybrid key bundle, or the policy and member bundles), and that material
    /// must hash to this authority's commitment.
    pub fn verify_quantum_safe(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() > MAX_MULTISIG_SIGNATURE_BYTES
            || signature.first() != Some(&(self.quantum_safe_key.scheme as u8))
        {
            return false;
        }
        let Some(sig) = Signature::from_bytes(signature) else {
            return false;
        };
        if let Signature::Multisig { policy, .. } = &sig
            && usize::from(policy.threshold()) > MAX_RELEASE_POLICY_THRESHOLD
        {
            return false;
        }
        self.quantum_safe_key.verify(message, &sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::Keypair;

    fn member(seed: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32])
    }

    #[test]
    fn a_classical_only_key_can_never_be_the_quantum_safe_half() {
        let (_, classical) = derive_release_signing_keypair(&[7; 32]);
        for scheme in [0u8, 1, 2, 3] {
            let Some(scheme) = SignatureScheme::from_u8(scheme) else {
                continue;
            };
            let key = PublicKey {
                scheme,
                merkle_root: Hash32(classical),
            };
            assert!(ReleaseAuthority::new(classical, key).is_none());
        }
    }

    #[test]
    fn hex_form_round_trips_for_single_and_threshold_authorities() {
        let single = ReleaseAuthority::single_signer(&[9; 32]);
        assert_eq!(
            ReleaseAuthority::from_hex(&single.classical_pubkey_hex(), &single.authority_key_hex()),
            Some(single)
        );
        assert!(single.authority_key_hex().starts_with("04"));
        assert!(!single.is_threshold());

        let policy = MultisigPolicy::new(
            2,
            vec![
                member(1).public_key(),
                member(2).public_key(),
                member(3).public_key(),
            ],
        )
        .unwrap();
        let threshold = ReleaseAuthority::threshold(*single.classical_pubkey(), &policy).unwrap();
        assert!(threshold.authority_key_hex().starts_with("05"));
        assert!(threshold.is_threshold());
        assert_eq!(
            ReleaseAuthority::from_hex(
                &threshold.classical_pubkey_hex(),
                &threshold.authority_key_hex()
            ),
            Some(threshold)
        );
    }

    #[test]
    fn a_threshold_authority_needs_k_distinct_members() {
        let (mut a, mut b, c) = (member(1), member(2), member(3));
        let policy =
            MultisigPolicy::new(2, vec![a.public_key(), b.public_key(), c.public_key()]).unwrap();
        let (_, classical) = derive_release_signing_keypair(&[7; 32]);
        let authority = ReleaseAuthority::threshold(classical, &policy).unwrap();
        let msg = b"release digest";

        let share_a = policy.sign_share(&mut a, msg).unwrap();
        let share_b = policy.sign_share(&mut b, msg).unwrap();
        assert!(
            policy
                .combine(std::slice::from_ref(&share_a), msg)
                .is_none()
        );
        assert!(
            policy
                .combine(&[share_a.clone(), share_a.clone()], msg)
                .is_none()
        );
        let full = policy.combine(&[share_a.clone(), share_b], msg).unwrap();
        assert!(authority.verify_quantum_safe(msg, &full.to_bytes()));
        assert!(!authority.verify_quantum_safe(b"another digest", &full.to_bytes()));

        // One member's own signature is not the policy's signature.
        assert!(!authority.verify_quantum_safe(msg, &share_a.1.to_bytes()));

        // A different policy over the same message is refused.
        let mut d = member(4);
        let other = MultisigPolicy::new(1, vec![d.public_key()]).unwrap();
        let other_share = other.sign_share(&mut d, msg).unwrap();
        let other_sig = other.combine(&[other_share], msg).unwrap();
        assert!(!authority.verify_quantum_safe(msg, &other_sig.to_bytes()));
    }

    /// Releases can't ship until the real key is pinned: with the all-zero placeholder no update
    /// would ever verify.
    ///
    /// A Mainnet readiness gate like `mainnet_bitcoin_genesis_checkpoint_is_pinned`: ordinary CI
    /// runs it as a warning; the release workflow runs it with `--ignored` and refuses to publish
    /// a Mainnet release while it fails.
    #[test]
    #[ignore = "mainnet readiness gate: run with --ignored (release.yml enforces it)"]
    fn official_release_authority_is_pinned() {
        let official = ReleaseAuthority::official();
        assert!(
            official.is_pinned(),
            "pin OFFICIAL_RELEASE_AUTHORITY_KEY_HEX to the value printed by `xcr-cli release-policy` at the key ceremony (docs/KEY_CEREMONY.md)"
        );
        assert!(
            official.is_mainnet_ready(),
            "a pinned launch key (one key, or a k-of-n policy) is what Mainnet trusts"
        );
    }

    /// Proves CLAIM-REL-05.
    #[test]
    fn mainnet_trusts_a_pinned_launch_key_until_new_keyholders_are_added() {
        // The placeholder compiled in until a launch key is pinned.
        let placeholder = ReleaseAuthority::from_hex(
            OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX,
            "040000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap();
        assert!(!placeholder.is_pinned());
        assert!(!placeholder.is_mainnet_ready());

        // One real launch key is enough to launch and to send updates.
        let single = ReleaseAuthority::single_signer(&[7u8; 32]);
        assert!(single.is_pinned());
        assert!(!single.is_threshold());
        assert!(single.is_mainnet_ready());

        // Adding keyholders replaces that key with a k-of-n policy. The policy is ready, and a
        // signature from one member is not the policy's signature.
        let (mut a, b, c) = (member(1), member(2), member(3));
        let policy =
            MultisigPolicy::new(2, vec![a.public_key(), b.public_key(), c.public_key()]).unwrap();
        let classical = *single.classical_pubkey();
        let authority = ReleaseAuthority::threshold(classical, &policy).unwrap();
        assert!(authority.is_threshold());
        assert!(authority.is_mainnet_ready());
        let msg = b"release digest";
        let share = policy.sign_share(&mut a, msg).unwrap();
        assert!(!authority.verify_quantum_safe(msg, &share.1.to_bytes()));
    }
}
