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

//! Post-quantum signed **Multi-Platform Node Release Manifest (`XCR_NODE_RELEASE_V1`)**,
//! **`32 KiB` Binary Merkle Chunker** for BitTorrent-style P2P swarm distribution across
//! `100,000+` nodes, and **Deterministic Canary Rollout Wave Scheduling**.
//!
//! Frozen pure logic lives in `xcr_wire_protocol::release_wire`; this module re-exports it for
//! `xcr-core` callers.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: `XCR_NODE_RELEASE_V1` manifest syntax, `32 KiB` chunk Merkle
//!   roots, and signature transcripts are verified by deployed nodes; breaking edits halt fleet auto-updates.

pub use xcr_wire_protocol::release_wire::{
    BinaryChunkTree, CUSTODIAN_INACTIVITY_SUNSET_EPOCHS, CanaryWave, ComputeAttestedRelease,
    EMERGENCY_PATCH_GRACE_EPOCHS, FOUNDER_RELEASE_KEY_SUNSET_EPOCHS, MAX_CANARY_COHORT_NODES,
    MAX_NODE_RELEASE_BINARY_BYTES, MAX_NODE_RELEASE_MANIFEST_BYTES, NODE_RELEASE_CHUNK_BYTES,
    NODE_RELEASE_MANIFEST_FORMAT, NodeBinaryArtifact, NodeReleaseManifest, PlatformTarget,
    REPRODUCIBLE_BUILD_SUPERMAJORITY_BPS, ReleaseInstallContext, ReleaseInstallRefused,
    ReleaseInstallVerdict, ReproducibleBuildAttestation, check_frozen_mainnet_release,
    check_frozen_mainnet_rule_entries, chunk_leaf_hash, effective_release_phase,
    required_release_grace_epochs, rollout_schedule_for_node_at_scale, verify_binary_chunk,
    verify_release_authority_at_epoch, verify_release_authority_at_epoch_with_sunset,
    verify_release_installable,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop_update::{derive_hybrid_release_keypair, derive_release_signing_keypair};
    use crate::release_authority::ReleaseAuthority;
    use crate::release_handover::ReleaseAuthorityPhase;
    use std::collections::BTreeMap;
    use xcr_crypto::{SignatureScheme, domain_hash, schnorr_sign};
    use xcr_primitives::{Address, Hash32};

    #[test]
    fn chunk_merkle_tree_proves_every_32kib_chunk_and_rejects_bit_flips() {
        // 100 KiB synthetic binary -> 4 chunks (32 KiB, 32 KiB, 32 KiB, 4 KiB).
        let mut fake_bin = vec![0u8; 100 * 1024];
        for (i, b) in fake_bin.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) ^ (i >> 7)) as u8;
        }
        let tree = BinaryChunkTree::build(&fake_bin).unwrap();
        assert_eq!(tree.total_chunks(), 4);

        for idx in 0..4u32 {
            let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
            let end = ((idx as usize + 1) * NODE_RELEASE_CHUNK_BYTES).min(fake_bin.len());
            let slice = &fake_bin[start..end];
            let proof = tree.prove(idx).unwrap();
            assert!(verify_binary_chunk(
                idx,
                tree.total_chunks(),
                slice,
                &proof,
                &tree.root()
            ));

            // Flip 1 bit -> rejected in microseconds!
            let mut bad = slice.to_vec();
            bad[0] ^= 1;
            assert!(!verify_binary_chunk(
                idx,
                tree.total_chunks(),
                &bad,
                &proof,
                &tree.root()
            ));
        }
    }

    /// A manifest gives each field once. A second value for any field, signed or not, is
    /// refused outright, and lines that aren't fields change nothing.
    #[test]
    fn a_manifest_with_a_field_twice_is_refused() {
        let art =
            NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &[0xAA; 5_000], None)
                .unwrap();
        let (manifest, authority) = NodeReleaseManifest::sign(
            &[0x5B; 32],
            "0.5.300.cafebabe",
            300,
            1,
            5,
            None,
            60,
            "notes",
            vec![art],
        )
        .unwrap();
        let text = manifest.to_manifest_text();

        for (key, _) in text.lines().filter_map(|line| line.split_once('=')) {
            let again = match key {
                "artifact" => text
                    .lines()
                    .find(|l| l.starts_with("artifact="))
                    .unwrap()
                    .to_owned(),
                "build_number" => "build_number=299".to_owned(),
                "format" => format!("format={NODE_RELEASE_MANIFEST_FORMAT}"),
                other => text
                    .lines()
                    .find(|l| l.starts_with(&format!("{other}=")))
                    .unwrap()
                    .to_owned(),
            };
            for doubled in [format!("{again}\n{text}"), format!("{text}{again}\n")] {
                assert!(
                    NodeReleaseManifest::from_manifest_text(&doubled).is_none(),
                    "a second `{key}` line was accepted"
                );
            }
        }
        // An optional field the signer left out can't be given twice either.
        assert!(!text.contains("required_by_epoch="));
        assert!(
            NodeReleaseManifest::from_manifest_text(&format!(
                "{text}required_by_epoch=7\nrequired_by_epoch=8\n"
            ))
            .is_none()
        );

        // Comments, blank lines and fields this release doesn't know are skipped, and the
        // result is the signed manifest, value for value.
        let padded = format!("# a comment\n\n{text}future_field=1\n");
        let parsed = NodeReleaseManifest::from_manifest_text(&padded).unwrap();
        assert_eq!(parsed, manifest);
        assert!(parsed.verify_signatures(&authority));
        assert_eq!(parsed.to_manifest_text(), text);
    }

    /// Flips one bit in the Schnorr half (`schnorr = true`) or the ML-DSA-65 half of an encoded
    /// single-signer hybrid signature (`[scheme][Schnorr 64][ML-DSA-65 3,309][flag][bundle]`).
    fn break_half(sig: &mut [u8], schnorr: bool) {
        sig[if schnorr { 1 + 33 } else { 1 + 64 + 7 }] ^= 1;
    }

    /// A node release needs the classical signature AND both halves of the hybrid one: a valid
    /// classical signature with a broken ML-DSA-65 or Schnorr half is refused, and so is a
    /// valid hybrid signature with a broken classical one.
    #[test]
    fn a_node_release_needs_the_classical_signature_and_both_hybrid_halves() {
        let bin = vec![0xCC; 40_000];
        let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &bin, None).unwrap();
        let (manifest, authority) = NodeReleaseManifest::sign(
            &[0x6B; 32],
            "0.4.201.abc",
            201,
            2,
            3,
            None,
            60,
            "both halves",
            vec![art],
        )
        .unwrap();
        assert!(manifest.verify_signatures(&authority));
        for schnorr in [true, false] {
            let mut m = manifest.clone();
            break_half(&mut m.hybrid_sig, schnorr);
            assert!(
                !m.verify_signatures(&authority),
                "hybrid schnorr broken: {schnorr}"
            );
        }
        let mut m = manifest.clone();
        m.schnorr_sig[33] ^= 1;
        assert!(!m.verify_signatures(&authority), "classical broken");
    }

    #[test]
    fn manifest_round_trips_verifies_pq_hybrid_sig_and_staggers_100k_canary_waves() {
        let seed = [0x5A; 32];
        let linux_bin = vec![0xAA; 70_000];
        let win_bin = vec![0xBB; 85_000];
        let art_linux =
            NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &linux_bin, None).unwrap();
        let art_win = NodeBinaryArtifact::from_binary(
            PlatformTarget::WindowsX86_64,
            &win_bin,
            Some(
                "https://github.com/xcr-org/xcr-credits/releases/download/v0.4.1/xcr-headless-node-win.exe"
                    .to_owned(),
            ),
        )
        .unwrap();

        let (manifest, authority) = NodeReleaseManifest::sign(
            &seed,
            "0.4.200.cafebabe",
            200,
            2,
            3,
            Some(500),
            60,
            "Phase B compute signalling & P2P swarm updater",
            vec![art_linux, art_win],
        )
        .unwrap();

        let text = manifest.to_manifest_text();
        let parsed = NodeReleaseManifest::from_manifest_text(&text).unwrap();
        assert_eq!(parsed, manifest);
        assert!(parsed.verify_signatures(&authority));
        assert!(parsed.artifacts[&PlatformTarget::LinuxX86_64].verify_complete_binary(&linux_bin));
        assert!(!parsed.artifacts[&PlatformTarget::LinuxX86_64].verify_complete_binary(&win_bin));

        // Wrong classical or hybrid key is rejected:
        let other = ReleaseAuthority::single_signer(&[0x99; 32]);
        assert!(!parsed.verify_signatures(&other));
        assert!(
            !parsed.verify_signatures(
                &ReleaseAuthority::new(*other.classical_pubkey(), *authority.quantum_safe_key())
                    .unwrap()
            )
        );
        assert!(
            !parsed.verify_signatures(
                &ReleaseAuthority::new(*authority.classical_pubkey(), *other.quantum_safe_key())
                    .unwrap()
            )
        );

        // Someone who holds the classical key but not the quantum-safe one re-signs the manifest
        // with a hybrid key of their own. Both embedded signatures are valid, and it is refused.
        let (secret, classical_pk) = derive_release_signing_keypair(&seed);
        let (mut rogue_kp, rogue_commitment) = derive_hybrid_release_keypair(&[0x99; 32]);
        let mut forged = parsed.clone();
        forged.notes = "malicious".to_owned();
        forged.hybrid_commitment = rogue_commitment;
        forged.schnorr_sig =
            schnorr_sign(&secret, &classical_pk, forged.signing_digest().as_bytes());
        forged.hybrid_sig = rogue_kp
            .sign_publishing_key_bundle(forged.hybrid_signing_digest().as_bytes())
            .unwrap()
            .to_bytes();
        assert!(!forged.verify_signatures(&authority));
        assert!(forged.verify_signatures(
            &ReleaseAuthority::new(classical_pk, rogue_kp.public_key()).unwrap()
        ));

        // Simulate 2,000 distinct node IDs and check Canary (~1%), Early (~9%), Main (~90%) distribution:
        let mut canary = 0usize;
        let mut early = 0usize;
        let mut main_wave = 0usize;
        for i in 0..2_000u32 {
            let addr = Address(domain_hash("TEST.NODE", &[&i.to_le_bytes()]).0);
            let (wave, unlock) = parsed.rollout_schedule_for_node(&addr, 100);
            assert!((100..=160).contains(&unlock));
            match wave {
                CanaryWave::CanaryOnePercent => canary += 1,
                CanaryWave::EarlyNinePercent => early += 1,
                CanaryWave::MainRollingWave => main_wave += 1,
            }
        }
        assert!((5..=45).contains(&canary), "canary={canary}");
        assert!((120..=260).contains(&early), "early={early}");
        assert!(main_wave > 1_650, "main_wave={main_wave}");

        // Founder-key sunset (#3): a single founder key works before the sunset epoch and is
        // refused from it on. Compute signals count for nothing while the keys still hold.
        let keys = ReleaseAuthorityPhase::Keyholders;
        assert!(verify_release_authority_at_epoch(
            100, &parsed, &authority, keys, None
        ));
        assert!(!verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
            &parsed,
            &authority,
            keys,
            None,
        ));

        let src_root = Hash32::from_bytes([0x71; 32]);
        let tc_digest = Hash32::from_bytes([0x72; 32]);
        let mut v1 =
            xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x31; 32]);
        let mut v2 =
            xcr_crypto::Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x32; 32]);
        let eligible = BTreeMap::from([(v1.address(), 600u64), (v2.address(), 300u64)]);
        let attested = ComputeAttestedRelease {
            manifest: parsed.clone(),
            source_tree_root: src_root,
            toolchain_digest: tc_digest,
            attestations: vec![
                ComputeAttestedRelease::sign_attestation(&mut v1, &parsed, &src_root, &tc_digest)
                    .unwrap(),
                ComputeAttestedRelease::sign_attestation(&mut v2, &parsed, &src_root, &tc_digest)
                    .unwrap(),
            ],
        };
        let network = ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 1_000,
        };
        // In Phase 1 (Keyholders), compute signals never override an expired founder key.
        assert!(!verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
            &parsed,
            &authority,
            keys,
            Some((&attested, &eligible, 1_000)),
        ));
        // In Phase 2 (Network, `[S3-03]` keyholder-free), >= 85% reproducible-build compute
        // backing authorizes the release even centuries after founder key sunset, while zero
        // backing is still refused!
        assert!(verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS + 100_000_000,
            &parsed,
            &authority,
            network,
            Some((&attested, &eligible, 1_000)),
        ));
        assert!(!verify_release_authority_at_epoch(
            2_000, &parsed, &authority, network, None
        ));
        assert!(verify_release_authority_at_epoch(
            2_000,
            &parsed,
            &authority,
            network,
            Some((&attested, &eligible, 1_000)),
        ));
        // 600 / 1,000 = 60% is not enough.
        let short = ComputeAttestedRelease {
            attestations: attested.attestations[..1].to_vec(),
            ..attested.clone()
        };
        assert!(!verify_release_authority_at_epoch(
            2_000,
            &parsed,
            &authority,
            network,
            Some((&short, &eligible, 1_000)),
        ));
    }

    #[test]
    fn a_threshold_node_release_needs_k_members_and_outlives_the_founder_sunset() {
        use xcr_crypto::{Keypair, MultisigPolicy};
        let member =
            |seed: u8| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [seed; 32]);
        let (mut a, mut b, c) = (member(1), member(2), member(3));
        let policy =
            MultisigPolicy::new(2, vec![a.public_key(), b.public_key(), c.public_key()]).unwrap();

        let seed = [0x5A; 32];
        let bin = vec![0xAA; 70_000];
        let art = NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &bin, None).unwrap();
        let (manifest, single) =
            NodeReleaseManifest::sign(&seed, "0.6.0.1234567", 300, 2, 1, None, 60, "", vec![art])
                .unwrap();
        let authority = ReleaseAuthority::threshold(*single.classical_pubkey(), &policy).unwrap();

        // The classical signer's own hybrid signature is not the policy's.
        assert!(manifest.verify_signatures(&single));
        assert!(!manifest.verify_signatures(&authority));

        let digest = manifest.authority_signing_digest();
        let share_a = policy.sign_share(&mut a, digest.as_bytes()).unwrap();
        let share_b = policy.sign_share(&mut b, digest.as_bytes()).unwrap();
        let mut one = manifest.clone();
        assert!(!one.attach_authority_signature(&authority, &share_a.1));
        assert_eq!(one, manifest);

        let combined = policy
            .combine(&[share_a, share_b], digest.as_bytes())
            .unwrap();
        let mut signed = manifest.clone();
        assert!(signed.attach_authority_signature(&authority, &combined));
        let parsed = NodeReleaseManifest::from_manifest_text(&signed.to_manifest_text()).unwrap();
        assert_eq!(parsed, signed);
        assert!(parsed.verify_signatures(&authority));
        assert!(verify_release_authority_at_epoch(
            FOUNDER_RELEASE_KEY_SUNSET_EPOCHS,
            &parsed,
            &authority,
            ReleaseAuthorityPhase::Keyholders,
            None,
        ));

        // The policy signature is bound to the manifest body.
        let mut changed = parsed.clone();
        changed.rollout_window_epochs = 0;
        assert!(!changed.verify_signatures(&authority));

        // Stripping the multisig lines leaves a manifest the single signer alone produced.
        let mut stripped = parsed;
        stripped.multisig_policy_root = None;
        stripped.multisig_sig = None;
        assert!(!stripped.verify_signatures(&authority));
    }

    #[test]
    fn slh_dsa_256s_manifest_and_rotation_round_trip_and_verify() {
        use crate::{ReleaseAuthorityChain, ReleasePolicyRotation};
        use xcr_crypto::{Keypair, MultisigPolicy};

        let seed = [0x88; 32];
        let payload = vec![0xD5; 68_000];
        let art =
            NodeBinaryArtifact::from_binary(PlatformTarget::LinuxX86_64, &payload, None).unwrap();
        let (manifest, authority) = NodeReleaseManifest::sign_slh_dsa_256s(
            &seed,
            "1.0.500.slh256s",
            500,
            1,
            1,
            None,
            60,
            "NIST Level-5 SLH-DSA-256s release",
            vec![art],
        )
        .expect("SLH-DSA-256s manifest signing must succeed");

        assert_eq!(
            authority,
            ReleaseAuthority::single_signer_slh_dsa_256s(&seed)
        );
        assert_eq!(
            manifest.hybrid_sig.len(),
            xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES
        );
        assert!(manifest.verify_signatures(&authority));

        let text = manifest.to_manifest_text();
        let parsed = NodeReleaseManifest::from_manifest_text(&text)
            .expect("SLH-DSA-256s manifest text must parse cleanly");
        assert_eq!(parsed, manifest);
        assert!(parsed.verify_signatures(&authority));
        assert!(parsed.artifacts[&PlatformTarget::LinuxX86_64].verify_complete_binary(&payload));

        // Flip 1 byte in SLH-DSA-256s signature -> rejected.
        let mut tampered = parsed;
        tampered.hybrid_sig[128] ^= 0x01;
        assert!(!tampered.verify_signatures(&authority));

        // SLH-DSA-256s founder authority rotates cleanly to a 2-of-3 threshold policy at epoch 100.
        let member =
            |s: u8| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]);
        let next_policy = MultisigPolicy::new(
            2,
            vec![
                member(1).public_key(),
                member(2).public_key(),
                member(3).public_key(),
            ],
        )
        .unwrap();
        let (_, next_classical) = derive_release_signing_keypair(&[0x99; 32]);
        let mut rot = ReleasePolicyRotation::draft_at_epoch(
            authority,
            next_classical,
            next_policy,
            "SLH-DSA-256s founder -> M1",
            100,
        )
        .unwrap();
        assert!(rot.sign_as_single_signer_slh_dsa_256s(&seed));
        assert!(rot.verify());

        let parsed_rot = ReleasePolicyRotation::from_text(&rot.to_text()).unwrap();
        assert_eq!(parsed_rot, rot);

        // Pre-sunset restart reloads cleanly from checkpointed text.
        let mut chain = ReleaseAuthorityChain::new(authority);
        assert_eq!(chain.extend(parsed_rot.clone(), 100), Ok(true));
        let pre_sunset_reloaded = ReleaseAuthorityChain::from_stored_text_at_epoch(
            authority,
            &chain.to_checkpointed_text(),
            xcr_primitives::EpochId(FOUNDER_RELEASE_KEY_SUNSET_EPOCHS - 1),
        );
        assert_eq!(pre_sunset_reloaded.head(), chain.head());

        // P-C05: Unanchored Year-1,000 restart MUST fail closed back to `authority` so a
        // compromised single founder key cannot backdate a rotation after sunset without an
        // on-chain pre-sunset seal anchor.
        let year_1000 = 525_600_000u64;
        let unanchored_reloaded = ReleaseAuthorityChain::from_stored_text_at_epoch(
            authority,
            &chain.to_checkpointed_text(),
            xcr_primitives::EpochId(year_1000),
        );
        assert_eq!(unanchored_reloaded.head(), &authority);

        // With an on-chain finalized seal committing to the pre-sunset rotation / checkpoint
        // digest, Year-1,000 restart succeeds cleanly and preserves retired authority history!
        let chain_domain = xcr_primitives::ChainDomain::new("xcr-mainnet-2027", Hash32([0x55; 32]));
        let mut anchor_header = xcr_wire_protocol::p2p::SealHeader {
            epoch: xcr_primitives::EpochId(100),
            ..Default::default()
        };
        assert!(crate::PreSunsetAnchor::append_to_seal_header(
            &mut anchor_header,
            &parsed_rot,
        ));
        let ck = chain.compact_and_anchor(Hash32([0x44; 32]));
        assert!(ck.append_to_seal_header(&mut anchor_header));
        let seal_id = crate::PreSunsetAnchor::seal_header_id(&chain_domain, &anchor_header);
        assert!(crate::PreSunsetAnchor::header_commits_rotation(
            &anchor_header,
            &parsed_rot.signing_digest(),
        ));
        assert!(
            crate::ReleaseAuthorityCheckpoint::header_commits_checkpoint(
                &anchor_header,
                &ck.checkpoint_digest(),
            )
        );
        let pruned = ck.pruned_for_seal_anchor(seal_id);
        let anchored_reloaded = ReleaseAuthorityChain::try_from_trusted_checkpoint_digest(
            pruned,
            &authority,
            &ck.checkpoint_digest(),
        )
        .expect("seal-anchored checkpoint must survive Year-1,000 restart");
        assert_eq!(anchored_reloaded.head(), chain.head());
        assert!(anchored_reloaded.has_seen_authority(&authority));
    }
}
