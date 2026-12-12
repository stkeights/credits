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

//! Decoupled in-place account key-rotation certificate (`KeyRotationCert`, `RotationAuth`)
//! verified by outgoing spend key or pre-committed `ForsFewTime` escape root plus new-key PoP.

use xcr_primitives::{Address, ChainDomain, EpochId, Hash32};

use crate::fors::{ForsFewTimePublicKey, ForsFewTimeSignature};
use crate::{PublicKey, Signature, chain_domain_hash, ct_eq_slice};

const KEY_ROTATION_DOMAIN: &str = "XCR.ACCOUNT.KEY_ROTATION.V2";

/// Authorisation mode of a [`KeyRotationCert`]: signed either by the account's outgoing spending
/// key (routine rotation) or by a pre-committed post-lattice [`ForsFewTimePublicKey`] escape root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationAuth {
    OutgoingSpendKey(Signature),
    PostLatticeEscape {
        escape_pubkey: ForsFewTimePublicKey,
        escape_sig: ForsFewTimeSignature,
    },
}

/// Decoupled in-place account key-rotation certificate (`docs/LONG_TERM_SUSTAINABILITY.md` #4):
/// rotates `account` (`address:...`) to `new_pubkey` at `generation` without changing `account`'s
/// address, requiring proof of possession from `new_pubkey` plus authorisation from either the
/// outgoing spend key or a pre-registered `ForsFewTime` post-lattice escape root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRotationCert {
    pub account: Address,
    pub generation: u32,
    pub previous_pubkey: PublicKey,
    pub new_pubkey: PublicKey,
    pub effective_epoch: EpochId,
    pub auth: RotationAuth,
    pub new_key_pop_sig: Signature,
}

impl KeyRotationCert {
    /// What both keys sign: this rotation on the network `chain`.
    pub fn signing_digest(
        chain: &ChainDomain,
        account: &Address,
        generation: u32,
        previous_pubkey: &PublicKey,
        new_pubkey: &PublicKey,
        effective_epoch: EpochId,
    ) -> Hash32 {
        chain_domain_hash(
            KEY_ROTATION_DOMAIN,
            chain,
            &[
                account.as_bytes(),
                &generation.to_le_bytes(),
                &[previous_pubkey.scheme as u8],
                previous_pubkey.merkle_root.as_bytes(),
                &[new_pubkey.scheme as u8],
                new_pubkey.merkle_root.as_bytes(),
                &effective_epoch.0.to_le_bytes(),
            ],
        )
    }

    /// Verifies monotonic `generation == expected_generation`, `previous_pubkey == current_pubkey`,
    /// distinct post-quantum-safe `new_pubkey`, proof-of-possession by `new_pubkey`, and
    /// authorisation by either `current_pubkey` or `registered_escape_root`.
    pub fn verify(
        &self,
        chain: &ChainDomain,
        expected_generation: u32,
        current_pubkey: &PublicKey,
        registered_escape_root: Option<&Hash32>,
    ) -> bool {
        if self.generation == 0
            || self.generation != expected_generation
            || &self.previous_pubkey != current_pubkey
            || self.new_pubkey == self.previous_pubkey
            || !self.new_pubkey.scheme().is_pq_safe()
        {
            return false;
        }
        let digest = Self::signing_digest(
            chain,
            &self.account,
            self.generation,
            &self.previous_pubkey,
            &self.new_pubkey,
            self.effective_epoch,
        );
        if !self
            .new_pubkey
            .verify(digest.as_bytes(), &self.new_key_pop_sig)
        {
            return false;
        }
        match &self.auth {
            RotationAuth::OutgoingSpendKey(sig) => current_pubkey.verify(digest.as_bytes(), sig),
            RotationAuth::PostLatticeEscape {
                escape_pubkey,
                escape_sig,
            } => {
                registered_escape_root
                    .is_some_and(|r| ct_eq_slice(r.as_bytes(), escape_pubkey.root.as_bytes()))
                    && escape_pubkey.verify(digest.as_bytes(), escape_sig)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fors::{FORS_SIGNATURE_BYTES, ForsFewTimeKeypair, MAX_FORS_ESCAPE_SIGNATURES};
    use crate::{Keypair, SignatureScheme};

    #[test]
    fn fors_pure_hash_stateless_signature_and_post_lattice_key_rotation_verify() {
        let escape_kp = ForsFewTimeKeypair::from_seed([0x42; 32]);
        let pk = escape_kp.public_key();
        let sig = escape_kp.sign(b"century-escape-payload");
        let encoded = sig.to_bytes();
        assert_eq!(encoded.len(), FORS_SIGNATURE_BYTES);
        let decoded = ForsFewTimeSignature::from_bytes(&encoded).unwrap();
        assert!(pk.verify(b"century-escape-payload", &decoded));
        assert!(!pk.verify(b"tampered-payload", &decoded));

        // Decoupled key rotation preserves `account` Address across key/algorithm generations:
        let mut old_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x11; 32]);
        let mut new_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x22; 32]);
        let permanent_addr = old_kp.address();

        let digest1 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &permanent_addr,
            1,
            &old_kp.public_key(),
            &new_kp.public_key(),
            EpochId(100),
        );
        let cert_routine = KeyRotationCert {
            account: permanent_addr,
            generation: 1,
            previous_pubkey: old_kp.public_key(),
            new_pubkey: new_kp.public_key(),
            effective_epoch: EpochId(100),
            auth: RotationAuth::OutgoingSpendKey(
                old_kp
                    .sign_publishing_key_bundle(digest1.as_bytes())
                    .unwrap(),
            ),
            new_key_pop_sig: new_kp
                .sign_publishing_key_bundle(digest1.as_bytes())
                .unwrap(),
        };
        assert!(cert_routine.verify(&crate::TEST_CHAIN, 1, &old_kp.public_key(), None));

        // Post-lattice escape rotation (`generation = 2`) using `ForsFewTime` root alone:
        let mut third_kp =
            Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x33; 32]);
        let digest2 = KeyRotationCert::signing_digest(
            &crate::TEST_CHAIN,
            &permanent_addr,
            2,
            &new_kp.public_key(),
            &third_kp.public_key(),
            EpochId(500_000),
        );
        let cert_escape = KeyRotationCert {
            account: permanent_addr,
            generation: 2,
            previous_pubkey: new_kp.public_key(),
            new_pubkey: third_kp.public_key(),
            effective_epoch: EpochId(500_000),
            auth: RotationAuth::PostLatticeEscape {
                escape_pubkey: pk,
                escape_sig: escape_kp.sign(digest2.as_bytes()),
            },
            new_key_pop_sig: third_kp
                .sign_publishing_key_bundle(digest2.as_bytes())
                .unwrap(),
        };
        assert!(cert_escape.verify(&crate::TEST_CHAIN, 2, &new_kp.public_key(), Some(&pk.root)));
        // Wrong escape root must fail:
        assert!(!cert_escape.verify(
            &crate::TEST_CHAIN,
            2,
            &new_kp.public_key(),
            Some(&Hash32::from_bytes([9; 32]))
        ));
    }

    #[test]
    fn key_rotation_cert_rejects_downgrade_to_classical_schemes() {
        assert_eq!(MAX_FORS_ESCAPE_SIGNATURES, 8);
        let escape_kp = ForsFewTimeKeypair::from_seed([0x77; 32]);
        let escape_pk = escape_kp.public_key();
        let mut old_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x81; 32]);
        let account = old_kp.address();

        for classical_scheme in [
            SignatureScheme::Ed25519,
            SignatureScheme::AccountSchnorr25519,
        ] {
            let mut classical_kp = Keypair::from_seed(classical_scheme, [0x82; 32]);
            let digest = KeyRotationCert::signing_digest(
                &crate::TEST_CHAIN,
                &account,
                1,
                &old_kp.public_key(),
                &classical_kp.public_key(),
                EpochId(10),
            );
            let routine_downgrade = KeyRotationCert {
                account,
                generation: 1,
                previous_pubkey: old_kp.public_key(),
                new_pubkey: classical_kp.public_key(),
                effective_epoch: EpochId(10),
                auth: RotationAuth::OutgoingSpendKey(
                    old_kp
                        .sign_publishing_key_bundle(digest.as_bytes())
                        .unwrap(),
                ),
                new_key_pop_sig: classical_kp.sign(digest.as_bytes()),
            };
            assert!(
                !routine_downgrade.verify(&crate::TEST_CHAIN, 1, &old_kp.public_key(), None),
                "routine rotation to {classical_scheme:?} must be rejected"
            );

            let escape_downgrade = KeyRotationCert {
                auth: RotationAuth::PostLatticeEscape {
                    escape_pubkey: escape_pk,
                    escape_sig: escape_kp.sign(digest.as_bytes()),
                },
                ..routine_downgrade
            };
            assert!(
                !escape_downgrade.verify(
                    &crate::TEST_CHAIN,
                    1,
                    &old_kp.public_key(),
                    Some(&escape_pk.root),
                ),
                "escape rotation to {classical_scheme:?} must be rejected"
            );
        }
    }
}
