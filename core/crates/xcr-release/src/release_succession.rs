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

//! Who approves updated versions next (`docs/UPGRADES.md` §11, Phase 1).
//!
//! Frozen pure logic lives in `xcr_wire_protocol::release_wire`; this module re-exports it for
//! `xcr-core` callers.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: `ReleasePolicyRotation` encoding, threshold rules, and authority
//!   chain validation are enforced by deployed binaries; incompatible edits break keyholder succession.

pub use xcr_wire_protocol::release_wire::{
    CHECKPOINT_SEAL_EXT_MAGIC, MAX_RELEASE_POLICY_CHAIN, MAX_RELEASE_POLICY_REPLAY_ROTATIONS,
    MAX_RELEASE_POLICY_ROTATION_BYTES, MAX_RELEASE_POLICY_ROTATION_REASON,
    MIN_RELEASE_POLICY_THRESHOLD, PRE_SUNSET_ROTATION_EXT_MAGIC, PreSunsetAnchor,
    RELEASE_AUTHORITY_CHECKPOINT_FORMAT, RELEASE_POLICY_ROTATION_FORMAT, ReleaseAuthorityChain,
    ReleaseAuthorityCheckpoint, ReleasePolicyRotation, RotationRefused, release_approval_threshold,
    release_group_change_threshold, verify_authority_chain_at_epoch,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_update::derive_release_signing_keypair;
    use crate::release_authority::ReleaseAuthority;
    use xcr_crypto::{Keypair, MultisigPolicy, SignatureScheme};

    fn member(seed: u8) -> Keypair {
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32])
    }

    fn classical(seed: u8) -> [u8; 32] {
        derive_release_signing_keypair(&[seed; 32]).1
    }

    fn policy(k: u8, seeds: &[u8]) -> MultisigPolicy {
        MultisigPolicy::new(k, seeds.iter().map(|s| member(*s).public_key()).collect()).unwrap()
    }

    fn signed_by(rotation: &mut ReleasePolicyRotation, by: &MultisigPolicy, seeds: &[u8]) {
        let digest = rotation.signing_digest();
        let shares: Vec<_> = seeds
            .iter()
            .map(|s| by.sign_share(&mut member(*s), digest.as_bytes()).unwrap())
            .collect();
        let need = release_group_change_threshold(by.members().len()).unwrap();
        let sig = by.combine_at(&shares, digest.as_bytes(), need).unwrap();
        assert!(rotation.attach_authority_signature(&sig));
    }

    #[test]
    fn a_rotation_needs_k_signers_of_the_current_policy_and_round_trips_as_text() {
        let current = policy(2, &[1, 2, 3]);
        let root = ReleaseAuthority::threshold(classical(9), &current).unwrap();
        let next = policy(2, &[1, 2, 4]);
        let mut rotation =
            ReleasePolicyRotation::draft(root, classical(8), next.clone(), "signer 3 lost")
                .unwrap();

        // One signer is not enough.
        let digest = rotation.signing_digest();
        let one = current
            .sign_share(&mut member(1), digest.as_bytes())
            .unwrap();
        assert!(
            current
                .combine(std::slice::from_ref(&one), digest.as_bytes())
                .is_none()
        );
        assert!(!rotation.attach_authority_signature(&one.1));

        // Two signers can approve an updated version. Changing the group takes the third.
        let two = current
            .combine_at(
                &[
                    current
                        .sign_share(&mut member(1), digest.as_bytes())
                        .unwrap(),
                    current
                        .sign_share(&mut member(2), digest.as_bytes())
                        .unwrap(),
                ],
                digest.as_bytes(),
                2,
            )
            .unwrap();
        assert!(!rotation.attach_authority_signature(&two));
        let mut two_seats =
            ReleasePolicyRotation::draft(root, classical(8), policy(2, &[1, 5, 6]), "two seats")
                .unwrap();
        let wide = two_seats.signing_digest();
        let wide_shares: Vec<_> = [1u8, 2, 3]
            .iter()
            .map(|s| {
                current
                    .sign_share(&mut member(*s), wide.as_bytes())
                    .unwrap()
            })
            .collect();
        let wide_sig = current
            .combine_at(&wide_shares, wide.as_bytes(), 3)
            .unwrap();
        assert!(!two_seats.attach_authority_signature(&wide_sig));
        signed_by(&mut rotation, &current, &[1, 2, 3]);
        let parsed = ReleasePolicyRotation::from_text(&rotation.to_text()).unwrap();
        assert_eq!(parsed, rotation);
        assert!(parsed.verify());

        let mut chain = ReleaseAuthorityChain::new(root);
        assert_eq!(chain.extend(parsed.clone(), 5), Ok(true));
        assert_eq!(chain.extend(parsed, 5), Ok(false));
        assert_eq!(
            *chain.head(),
            ReleaseAuthority::threshold(classical(8), &next).unwrap()
        );

        // A changed reason breaks the signature, and an unknown field is refused.
        let mut text = rotation.to_text().replace("signer 3 lost", "signer 2 lost");
        assert!(!ReleasePolicyRotation::from_text(&text).unwrap().verify());
        text = rotation.to_text() + "extra=1\n";
        assert!(ReleasePolicyRotation::from_text(&text).is_none());
    }

    #[test]
    fn a_rotation_never_names_a_single_key_or_a_one_of_n_policy() {
        let root = ReleaseAuthority::single_signer(&[7; 32]);
        assert!(ReleasePolicyRotation::draft(root, classical(8), policy(1, &[1, 2]), "").is_none());
        let rotation = ReleasePolicyRotation::draft(root, classical(8), policy(2, &[1, 2]), "");
        assert!(rotation.is_some());
        assert!(
            ReleasePolicyRotation::draft(root, classical(8), policy(2, &[1, 2, 3, 4, 5]), "")
                .is_none()
        );
        assert!(
            ReleasePolicyRotation::draft(root, classical(8), policy(3, &[1, 2, 3, 4, 5]), "")
                .is_some()
        );
    }

    #[test]
    fn the_group_size_sets_both_votes() {
        assert_eq!(release_approval_threshold(1), None);
        assert_eq!(release_approval_threshold(2), Some(2));
        assert_eq!(release_group_change_threshold(2), Some(2));
        assert_eq!(release_approval_threshold(3), Some(2));
        assert_eq!(release_group_change_threshold(3), Some(3));
        assert_eq!(release_approval_threshold(4), Some(3));
        assert_eq!(release_group_change_threshold(4), Some(4));
        assert_eq!(release_approval_threshold(5), Some(3));
        assert_eq!(release_group_change_threshold(5), Some(4));
        assert_eq!(release_approval_threshold(6), Some(4));
        assert_eq!(release_group_change_threshold(6), Some(5));
        assert_eq!(release_approval_threshold(7), Some(4));
        assert_eq!(release_group_change_threshold(7), Some(5));
        assert_eq!(release_approval_threshold(8), Some(5));
        assert_eq!(release_group_change_threshold(8), Some(6));
        assert_eq!(release_approval_threshold(9), None);
    }

    #[test]
    fn classical_key_only_rotation_with_same_members_is_allowed() {
        let current = policy(2, &[1, 2, 3]);
        let root = ReleaseAuthority::threshold(classical(7), &current).unwrap();
        // Same members, same classical key -> refused at draft time.
        assert!(
            ReleasePolicyRotation::draft(root, classical(7), current.clone(), "noop").is_none()
        );
        // Same members, rotated classical key -> accepted once group-change threshold signs.
        let mut rotation = ReleasePolicyRotation::draft(
            root,
            classical(8),
            current.clone(),
            "rotate classical key",
        )
        .unwrap();
        signed_by(&mut rotation, &current, &[1, 2, 3]);
        assert!(rotation.verify());
        let mut chain = ReleaseAuthorityChain::new(root);
        assert_eq!(chain.extend(rotation, 10), Ok(true));
        assert_eq!(chain.head().classical_pubkey(), &classical(8));
    }

    #[test]
    fn verified_checkpoint_preserves_revoked_authorities_and_rejects_tampering() {
        let p1 = policy(2, &[1, 2, 3]);
        let p2 = policy(2, &[1, 2, 4]);
        let root = ReleaseAuthority::threshold(classical(7), &p1).unwrap();
        let mut rot1 =
            ReleasePolicyRotation::draft_at_epoch(root, classical(8), p2.clone(), "rot1", 50)
                .unwrap();
        signed_by(&mut rot1, &p1, &[1, 2, 3]);
        let mut chain = ReleaseAuthorityChain::new(root);
        assert_eq!(chain.extend(rot1, 50), Ok(true));
        let head = *chain.head();

        let ck = chain.compact_and_anchor(xcr_primitives::Hash32([0x55; 32]));
        let digest = ck.checkpoint_digest();
        let mut header = xcr_wire_protocol::p2p::SealHeader {
            epoch: xcr_primitives::EpochId(50),
            ..Default::default()
        };
        assert!(ck.append_to_seal_header(&mut header));
        assert!(ReleaseAuthorityCheckpoint::header_commits_checkpoint(
            &header, &digest
        ));

        let chain_domain = xcr_primitives::ChainDomain::new(
            "xcr-release-test",
            xcr_primitives::Hash32([0x11; 32]),
        );
        let seal_id = PreSunsetAnchor::seal_header_id(&chain_domain, &header);
        let pruned = ck.pruned_for_seal_anchor(seal_id);
        // Unverified pruned checkpoint without seal/digest fails closed.
        assert!(
            ReleaseAuthorityChain::try_from_verified_checkpoint(
                pruned.clone(),
                &root,
                Some(xcr_primitives::EpochId(50)),
                None,
            )
            .is_err()
        );
        // Verified against trusted on-chain checkpoint digest succeeds and keeps revoked root.
        let mut restored = ReleaseAuthorityChain::try_from_trusted_checkpoint_digest(
            pruned.clone(),
            &root,
            &digest,
        )
        .expect("verified pruned checkpoint must restore");
        assert_eq!(restored.head(), &head);
        assert!(restored.has_seen_authority(&root));

        // Rotating back to revoked `root` fails closed with `Reused`.
        let mut replay_root =
            ReleasePolicyRotation::draft_at_epoch(head, classical(7), p1, "replay", 60).unwrap();
        signed_by(&mut replay_root, &p2, &[1, 2, 4]);
        assert_eq!(
            restored.extend(replay_root, 60),
            Err(RotationRefused::Reused)
        );

        // Tampering with `seen_authority_hashes` fails closed with `UnverifiedCheckpoint`.
        let mut tampered = pruned;
        tampered.seen_authority_hashes.remove(0);
        assert_eq!(
            ReleaseAuthorityChain::try_from_trusted_checkpoint_digest(tampered, &root, &digest),
            Err(RotationRefused::UnverifiedCheckpoint)
        );
    }
}
