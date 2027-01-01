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
//! Frozen pure logic lives in `xcr_wire_protocol::release_wire`; this module re-exports it for
//! `xcr-core` callers.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Pinned classical and post-quantum release authority keys and
//!   dual-signature rules are compiled into deployed binaries; breaking edits sever trust in future releases.

pub use xcr_wire_protocol::release_wire::{
    MAX_RELEASE_MULTISIG_SIG_BYTES, MAX_RELEASE_POLICY_SIGNERS, MAX_RELEASE_POLICY_THRESHOLD,
    MAX_RELEASE_SINGLE_SIG_BYTES, OFFICIAL_RELEASE_AUTHORITY_KEY_HEX,
    OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX, RELEASE_SLH_DSA_256S_KEY_DOMAIN, ReleaseAuthority,
    derive_agile_release_keypair, derive_slh_dsa_256s_release_keypair,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_update::derive_release_signing_keypair;
    use xcr_crypto::{Keypair, MultisigPolicy, PublicKey, SignatureScheme};
    use xcr_primitives::Hash32;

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
