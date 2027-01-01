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

//! Attacks on who may publish releases (`docs/UPGRADES.md` §11), driven through the node's own
//! self-updater: the calls the node makes when a peer announces a release document
//! (`ingest_release_document`), when it applies a seal (`on_epoch_sealed`), and before it
//! swaps its binary (`ready_to_apply`).

use super::*;
use xcr_crypto::MultisigPolicy;
use xcr_release::{
    FOUNDER_RELEASE_KEY_SUNSET_EPOCHS, ReleaseBuildSignal, ReleasePolicyRotation,
    derive_hybrid_release_keypair, derive_release_signing_keypair,
};

fn temp_dir(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("xcr_release_attack_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A release wallet's member key.
fn member(seed: u8) -> Keypair {
    derive_hybrid_release_keypair(&[seed; 32]).0
}

fn policy(k: u8, seeds: &[u8]) -> MultisigPolicy {
    MultisigPolicy::new(k, seeds.iter().map(|s| member(*s).public_key()).collect()).unwrap()
}

fn classical(seed: u8) -> [u8; 32] {
    derive_release_signing_keypair(&[seed; 32]).1
}

/// A target this machine isn't, so ingesting a manifest never starts a real download.
fn other_target() -> PlatformTarget {
    if PlatformTarget::current() == Some(PlatformTarget::MacosX86_64) {
        PlatformTarget::LinuxAarch64
    } else {
        PlatformTarget::MacosX86_64
    }
}

/// A manifest for `build` carrying `target` + `payload`, signed by the classical key alone.
fn unsigned_manifest_for_target(
    classical_seed: u8,
    build: u64,
    target: PlatformTarget,
    payload: &[u8],
) -> NodeReleaseManifest {
    let art = NodeBinaryArtifact::from_binary(target, payload, None).unwrap();
    NodeReleaseManifest::sign(
        &[classical_seed; 32],
        format!("0.9.{build}.0"),
        build,
        1,
        1,
        None,
        0,
        "",
        vec![art],
    )
    .unwrap()
    .0
}

/// A manifest for `build`, signed by the classical key `classical_seed` alone.
fn unsigned_manifest(classical_seed: u8, build: u64) -> NodeReleaseManifest {
    unsigned_manifest_for_target(classical_seed, build, other_target(), &[build as u8; 1_000])
}

/// `manifest` with the combined signature of `signers` under (`classical_seed`, `policy`).
fn policy_signed(
    mut manifest: NodeReleaseManifest,
    classical_seed: u8,
    policy: &MultisigPolicy,
    signers: &[u8],
) -> Option<NodeReleaseManifest> {
    let authority = ReleaseAuthority::threshold(classical(classical_seed), policy).unwrap();
    let digest = manifest.authority_signing_digest();
    let shares: Vec<_> = signers
        .iter()
        .map(|s| {
            policy
                .sign_share(&mut member(*s), digest.as_bytes())
                .unwrap()
        })
        .collect();
    let sig = policy.combine(&shares, digest.as_bytes())?;
    manifest
        .attach_authority_signature(&authority, &sig)
        .then_some(manifest)
}

fn rotation_signed_by(
    mut rotation: ReleasePolicyRotation,
    by: &MultisigPolicy,
    mut keys: Vec<Keypair>,
) -> String {
    let digest = rotation.signing_digest();
    let shares: Vec<_> = keys
        .iter_mut()
        .map(|kp| by.sign_share(kp, digest.as_bytes()).unwrap())
        .collect();
    let need = xcr_release::release_group_change_threshold(by.members().len()).unwrap();
    if let Some(sig) = by.combine_at(&shares, digest.as_bytes(), need) {
        assert!(rotation.attach_authority_signature(&sig));
    } else {
        let sig = by.combine(&shares, digest.as_bytes()).unwrap();
        rotation.authority_sig = sig.to_bytes();
    }
    rotation.to_text()
}

/// The next build after the one running.
fn build(n: u64) -> u64 {
    xcr_primitives::BUILD_NUMBER + n
}

/// Proves CLAIM-REL-01.
/// A release installs only with `k` keyholders' signatures: a manifest carrying fewer, or only
/// the classical signer's own signature, is refused, and the same manifest with `k` is taken.
#[test]
fn a_release_signed_by_too_few_keyholders_is_refused() {
    let dir = temp_dir("too_few");
    let p0 = policy(3, &[1, 2, 3, 4, 5]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);

    let manifest = unsigned_manifest(9, build(1));
    // Two of three: the members can't even combine their signatures.
    assert!(policy_signed(manifest.clone(), 9, &p0, &[1, 2]).is_none());
    // The classical holder alone, with his own hybrid key in place of the policy's.
    assert!(
        node.ingest_release_document(&manifest.to_manifest_text(), 10)
            .unwrap_err()
            .starts_with("SECURITY ALERT")
    );
    // Three members of another policy that happens to share two signers.
    let other = policy(3, &[1, 2, 6, 7, 8]);
    let forged = policy_signed(manifest.clone(), 9, &other, &[1, 2, 6]).unwrap();
    assert!(
        node.ingest_release_document(&forged.to_manifest_text(), 10)
            .is_err()
    );

    let signed = policy_signed(manifest, 9, &p0, &[1, 3, 5]).unwrap();
    assert_eq!(
        node.ingest_release_document(&signed.to_manifest_text(), 10),
        Ok(true)
    );
    assert_eq!(
        node.ingest_release_document(&signed.to_manifest_text(), 10),
        Ok(false)
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-SAFE-03.
/// A single founder key is taken until its ten-year sunset and refused from then on, for
/// releases and for handing over; a `k`-of-`n` policy that replaced it before the sunset keeps
/// publishing after it.
#[test]
fn a_single_founder_key_sunsets_and_the_policy_it_handed_to_outlives_it() {
    let dir = temp_dir("sunset");
    let founder = ReleaseAuthority::single_signer(&[0x40; 32]);
    let sunset = FOUNDER_RELEASE_KEY_SUNSET_EPOCHS;
    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([1; 32]),
        AutoUpdateMode::Eager,
        founder,
    );

    // Keep the founder periodically active during the first 10 years so the 5-year custodian
    // inactivity sunset does not trigger before the 10-year single-founder key sunset.
    for (idx, active_ep) in [(1u64, 2_000_000u64), (2u64, 4_000_000u64)] {
        let (keepalive, _) = NodeReleaseManifest::sign(
            &[0x40; 32],
            format!("0.9.{idx}.0"),
            build(idx),
            1,
            1,
            None,
            0,
            "",
            vec![NodeBinaryArtifact::from_binary(other_target(), &[idx as u8; 100], None).unwrap()],
        )
        .unwrap();
        assert_eq!(
            node.ingest_release_document(&keepalive.to_manifest_text(), active_ep),
            Ok(true)
        );
    }

    let (m1, _) = NodeReleaseManifest::sign(
        &[0x40; 32],
        "0.9.3.0",
        build(3),
        1,
        1,
        None,
        0,
        "",
        vec![NodeBinaryArtifact::from_binary(other_target(), &[3; 100], None).unwrap()],
    )
    .unwrap();
    let text = m1.to_manifest_text();
    assert!(node.ingest_release_document(&text, sunset).is_err());
    assert_eq!(node.ingest_release_document(&text, sunset - 1), Ok(true));

    // The founder hands over to a 2-of-3 policy before the sunset; after the sunset the
    // founder can no longer hand over to anyone.
    let p1 = policy(2, &[1, 2, 3]);
    let mut late =
        ReleasePolicyRotation::draft(founder, classical(8), policy(2, &[4, 5, 6]), "late").unwrap();
    assert!(late.sign_as_single_signer(&[0x40; 32]));
    assert!(
        node.ingest_release_document(&late.to_text(), sunset)
            .is_err()
    );
    let mut handover =
        ReleasePolicyRotation::draft(founder, classical(8), p1.clone(), "to a policy").unwrap();
    assert!(handover.sign_as_single_signer(&[0x40; 32]));
    assert_eq!(
        node.ingest_release_document(&handover.to_text(), sunset - 1),
        Ok(true)
    );

    let m2 = policy_signed(unsigned_manifest(8, build(4)), 8, &p1, &[1, 3]).unwrap();
    assert_eq!(
        node.ingest_release_document(&m2.to_manifest_text(), sunset + 1_000_000),
        Ok(true)
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-REL-01 and CLAIM-SAFE-03.
/// A lost signer is replaced by a policy that one more than half the group signs, one of them
/// through the Shamir shares of the lost signer's key. Every updater checks the chain from its pinned
/// authority: a rotation with too few signers, from another authority, or a second one from an
/// authority already replaced is refused, and the chain survives a restart.
#[test]
fn a_replacement_policy_chain_is_checked_from_the_pinned_root() {
    let dir = temp_dir("chain");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);

    // Signer 3 split their release wallet's seed into 2-of-3 Shamir shares, then died. Two
    // share holders rebuild the key to co-sign, with signer 1, the policy naming signer 4.
    let shares = xcr_sdk::split_secret_shamir(&[3; 32], 2, 3, &[0x33; 32]).unwrap();
    assert!(xcr_sdk::combine_secret_shamir(&shares[..1]).is_err());
    let rebuilt = xcr_sdk::combine_secret_shamir(&[shares[0].clone(), shares[2].clone()]).unwrap();
    let rebuilt_key = derive_hybrid_release_keypair(rebuilt.as_bytes()).0;
    assert_eq!(rebuilt_key.public_key(), member(3).public_key());

    let p1 = policy(2, &[1, 2, 4]);
    let draft =
        ReleasePolicyRotation::draft(root, classical(8), p1.clone(), "signer 3 died").unwrap();

    // Refused: one signer; a policy the node never trusted; a rotation to a 1-of-n policy.
    let digest = draft.signing_digest();
    let one = p0.sign_share(&mut member(1), digest.as_bytes()).unwrap();
    let mut lone = draft.clone();
    assert!(!lone.attach_authority_signature(&one.1));
    lone.authority_sig = one.1.to_bytes();
    assert!(node.ingest_release_document(&lone.to_text(), 10).is_err());
    let stranger_root = ReleaseAuthority::threshold(classical(7), &policy(2, &[5, 6, 7])).unwrap();
    let stranger =
        ReleasePolicyRotation::draft(stranger_root, classical(8), p1.clone(), "").unwrap();
    let stranger = rotation_signed_by(stranger, &policy(2, &[5, 6, 7]), vec![member(5), member(6)]);
    assert!(node.ingest_release_document(&stranger, 10).is_err());
    let one_of_n = draft.to_text().replace(
        &xcr_sdk::hex::hex_encode(&p1.to_bytes()),
        &xcr_sdk::hex::hex_encode(&policy(1, &[1, 2, 4]).to_bytes()),
    );
    assert!(node.ingest_release_document(&one_of_n, 10).is_err());

    // Accepted: both living signers and the rebuilt key of signer 3. The two who can approve
    // an updated version are not enough to change the group.
    let good = rotation_signed_by(draft, &p0, vec![member(1), member(2), rebuilt_key]);
    assert_eq!(node.ingest_release_document(&good, 10), Ok(true));
    assert_eq!(node.ingest_release_document(&good, 10), Ok(false));
    assert_eq!(
        *node.current_release_authority(),
        ReleaseAuthority::threshold(classical(8), &p1).unwrap()
    );

    // Refused: signers 1 and 2 of the old policy, later, naming a policy of their own.
    let fork = ReleasePolicyRotation::draft(root, classical(8), policy(2, &[1, 2, 5]), "").unwrap();
    let fork = rotation_signed_by(fork, &p0, vec![member(1), member(2)]);
    assert!(node.ingest_release_document(&fork, 11).is_err());

    // A release the old policy signs is refused now, one the new policy signs is taken.
    let old = policy_signed(unsigned_manifest(9, build(1)), 9, &p0, &[1, 2]).unwrap();
    assert!(
        node.ingest_release_document(&old.to_manifest_text(), 12)
            .is_err()
    );
    let new = policy_signed(unsigned_manifest(8, build(2)), 8, &p1, &[2, 4]).unwrap();
    assert_eq!(
        node.ingest_release_document(&new.to_manifest_text(), 12),
        Ok(true)
    );

    // A restarted node checks the stored chain again from the same pinned authority...
    drop(node);
    let again = NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);
    assert_eq!(
        *again.current_release_authority(),
        ReleaseAuthority::threshold(classical(8), &p1).unwrap()
    );
    assert_eq!(again.authority_chain_texts(), vec![good.clone()]);
    // ...and a node pinned to another authority does not follow it.
    let other = NodeSwarmUpdater::open(
        dir.clone(),
        Address([1; 32]),
        AutoUpdateMode::Eager,
        stranger_root,
    );
    assert_eq!(*other.current_release_authority(), stranger_root);
    let _ = fs::remove_dir_all(&dir);
}

/// Feeds the updater `epochs` seals in which each of `miners` authored one share of `weight`,
/// with the ledger not (yet) recording the handover.
fn seal(node: &mut NodeSwarmUpdater, epochs: std::ops::Range<u64>, miners: &[(Address, u64)]) {
    for epoch in epochs {
        node.on_epoch_sealed(epoch, miners, None);
    }
}

/// Proves CLAIM-REL-01, CLAIM-REL-02 and CLAIM-SAFE-03.
/// The keys decide when an update can be sent. On a concentrated window the compute vote does
/// not count, so a signed release installs once its shadow run has passed, and an unsigned one
/// is refused. The ledger's old threshold record does not take the keys off that decision.
#[test]
fn keys_send_the_update_and_a_concentrated_window_cannot_veto_it() {
    let dir = temp_dir("handover");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let rules = ReleaseHandoverRules {
        window_epochs: 10,
        grace_epochs: 20,
    };
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let miners: Vec<Keypair> = (0x51..0x55)
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]))
        .collect();
    let shares: Vec<(Address, u64)> = miners
        .iter()
        .zip([50, 30, 10, 10])
        .map(|(m, w)| (m.address(), w))
        .collect();

    // The keys allow the update to be sent. It is staged, and its shadow run has passed.
    let target = PlatformTarget::current().unwrap_or_else(other_target);
    let payload = [build(1) as u8; 1_000];
    let staged_bin = dir.join("staged-xcr-headless-node");
    fs::write(&staged_bin, payload).unwrap();
    let keyed = policy_signed(
        unsigned_manifest_for_target(9, build(1), target, &payload),
        9,
        &p0,
        &[1, 2],
    )
    .unwrap();
    assert_eq!(
        node.ingest_release_document(&keyed.to_manifest_text(), 5),
        Ok(true)
    );
    node.staged_verified_exes
        .insert(build(1), staged_bin.clone());
    node.pass_safeguards_for_test(build(1), 1_500);

    // One author holds half the window, so the compute vote does not count. The keys sent it
    // and the shadow run passed, so it installs. Compute cannot veto.
    seal(&mut node, 1..11, &shares);
    assert_eq!(node.release_phase(), ReleaseAuthorityPhase::Keyholders);
    assert!(!node.compute_window().requires_supermajority());
    let (path, applied) = node.ready_to_apply(1_500, &schedule, &[]).unwrap();
    assert_eq!((path, applied.build_number), (staged_bin.clone(), build(1)));

    // The ledger records the Phase 2 thresholds, permanently retiring keyholder-only override
    // (`DA-C2-01`). Neither keyholder-signed nor unsigned releases without >= 85% compute backing
    // are accepted in Phase 2.
    node.on_epoch_sealed(11, &shares, Some(11));
    assert_eq!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 11
        }
    );
    let keyed2 = policy_signed(unsigned_manifest(9, build(2)), 9, &p0, &[1, 3]).unwrap();
    assert!(
        node.ingest_release_document(&keyed2.to_manifest_text(), 11)
            .is_err()
    );
    let unsigned = unsigned_manifest(0x77, build(3));
    assert!(
        node.ingest_release_document(&unsigned.to_manifest_text(), 11)
            .is_err()
    );
    let rot = ReleasePolicyRotation::draft(root, classical(8), policy(2, &[1, 2, 4]), "").unwrap();
    let rot = rotation_signed_by(rot, &p0, vec![member(1), member(2), member(3)]);
    assert_eq!(node.ingest_release_document(&rot, 11), Ok(true));

    // The record stays after a restart. A later ledger that says nothing does not drop it,
    // and an unsigned release is still refused.
    drop(node);
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);
    assert!(matches!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network { .. }
    ));
    node.on_epoch_sealed(12, &shares[..1], None);
    assert!(matches!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network { .. }
    ));
    assert!(
        node.ingest_release_document(&unsigned.to_manifest_text(), 13)
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-REL-01: the install rule once the compute vote counts. Twenty equal authors, each at 5%,
/// take more than 7 to make half and none holds 15%. A signed release with a passed shadow
/// run does not install until 85% have signalled for one source and one toolchain, and the
/// grace period has passed. A signal that names no source is refused.
#[test]
fn a_broad_window_installs_only_after_a_real_rebuild_and_the_grace_period() {
    let dir = temp_dir("broad-window");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let rules = ReleaseHandoverRules {
        window_epochs: 10,
        grace_epochs: 20,
    };
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let mut miners: Vec<Keypair> = (1..21u8)
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]))
        .collect();
    let shares: Vec<(Address, u64)> = miners.iter().map(|m| (m.address(), 5)).collect();
    let target = PlatformTarget::current().unwrap_or_else(other_target);
    let payload = [build(1) as u8; 1_000];
    let staged_bin = dir.join("staged-xcr-headless-node");
    fs::write(&staged_bin, payload).unwrap();
    let keyed = policy_signed(
        unsigned_manifest_for_target(9, build(1), target, &payload),
        9,
        &p0,
        &[1, 2],
    )
    .unwrap();
    assert_eq!(
        node.ingest_release_document(&keyed.to_manifest_text(), 5),
        Ok(true)
    );
    node.staged_verified_exes
        .insert(build(1), staged_bin.clone());
    node.pass_safeguards_for_test(build(1), 1_500);
    seal(&mut node, 1_491..1_501, &shares);
    assert!(node.compute_window().requires_supermajority());
    assert!(node.ready_to_apply(1_500, &schedule, &[]).is_none());

    let build_hash = keyed.reproducible_build_hash();
    let source = Hash32([4; 32]);
    let toolchain = Hash32([5; 32]);
    let blank = ReleaseBuildSignal::sign(&mut miners[0], build_hash, Hash32::ZERO, toolchain)
        .unwrap()
        .to_text();
    assert!(node.ingest_release_document(&blank, 1_500).is_err());
    for miner in miners.iter_mut().take(17) {
        let signal = ReleaseBuildSignal::sign(miner, build_hash, source, toolchain)
            .unwrap()
            .to_text();
        assert_eq!(node.ingest_release_document(&signal, 1_500), Ok(true));
    }
    assert!(node.ready_to_apply(1_519, &schedule, &[]).is_none());
    let (path, applied) = node.ready_to_apply(1_520, &schedule, &[]).unwrap();
    assert_eq!((path, applied.build_number), (staged_bin, build(1)));
    let _ = fs::remove_dir_all(&dir);
}

/// Proves CLAIM-REL-02.
/// The updater never decides the Phase 2 record itself: a node whose own window is full of
/// compute stays in Phase 1 until the ledger records it. A node that joins from a snapshot
/// taken after that record, and has seen no seals at all, takes it from the ledger when it
/// starts. The keys can still send an update. It does not install with no compute behind it.
#[test]
fn the_handover_comes_from_the_ledger_even_for_a_node_that_joined_from_a_snapshot() {
    let dir = temp_dir("ledger-handover");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let miners: Vec<(Address, u64)> = (0..40u8).map(|i| (Address([i + 1; 32]), 5)).collect();
    let rules = ReleaseHandoverRules {
        window_epochs: 10,
        grace_epochs: 20,
    };
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    seal(&mut node, 1..50, &miners);
    assert_eq!(node.release_phase(), ReleaseAuthorityPhase::Keyholders);
    drop(node);
    let _ = fs::remove_dir_all(&dir);

    // A fresh node: no seals seen, no handover file. Its ledger, from a snapshot, says the keys
    // retired at epoch 5,000.
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    node.adopt_ledger_handover(Some(5_000));
    assert_eq!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 5_000
        }
    );
    // Once the ledger retired the keys into Phase 2, neither keyholder-signed nor unsigned
    // manifests without >=85% compute backing may be authorized (`DA-C2-01`).
    let keyed = policy_signed(unsigned_manifest(9, build(1)), 9, &p0, &[1, 2]).unwrap();
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    assert!(
        node.ingest_release_document(&keyed.to_manifest_text(), 5_001)
            .is_err()
    );
    assert!(node.ready_to_apply(5_001, &schedule, &[]).is_none());
    let unsigned = unsigned_manifest(0x77, build(2));
    assert!(
        node.ingest_release_document(&unsigned.to_manifest_text(), 5_001)
            .is_err()
    );
    // The record is kept across a restart, and a later `None` does not drop it.
    drop(node);
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);
    node.adopt_ledger_handover(None);
    assert!(matches!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: 5_000
        }
    ));
    let _ = fs::remove_dir_all(&dir);
}

/// Proves `[S3-03]` custodian-extinction dead-man sunset (`CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`):
/// - Before `last_custodian_activity_epoch + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS` (5 years),
///   keyholders still govern: even 85% compute backing cannot admit an unsigned manifest.
/// - Once `CUSTODIAN_INACTIVITY_SUNSET_EPOCHS` elapses with zero custodian activity AND a full
///   compute window reaches `>= 85%` backing, governance automatically transitions into
///   keyholder-free Phase 2 so `NodeReleaseManifest::unsigned(...)` is accepted and installable
///   after the grace period (never stranding the network if custodians disappear).
#[test]
fn custodian_inactivity_sunset_requires_five_years_and_supermajority() {
    let dir = temp_dir("silence-clock");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let rules = ReleaseHandoverRules {
        window_epochs: 10,
        grace_epochs: 20,
    };
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    let mut miners: Vec<Keypair> = (1..21u8)
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]))
        .collect();
    let shares: Vec<(Address, u64)> = miners.iter().map(|m| (m.address(), 5)).collect();
    seal(&mut node, 1..11, &shares);
    assert!(node.compute_window().requires_supermajority());

    let art = NodeBinaryArtifact::from_binary(other_target(), &[0x77; 1_000], None).unwrap();
    let unsigned = NodeReleaseManifest::unsigned(
        format!("0.9.{}.0", build(9)),
        build(9),
        1,
        1,
        None,
        0,
        "keyholder-free sunset release",
        vec![art],
    )
    .unwrap();
    let build_hash = unsigned.reproducible_build_hash();
    let source = Hash32([4; 32]);
    let toolchain = Hash32([5; 32]);
    for miner in miners.iter_mut().take(17) {
        let signal = ReleaseBuildSignal::sign(miner, build_hash, source, toolchain)
            .unwrap()
            .to_text();
        assert_eq!(node.ingest_release_document(&signal, 10), Ok(true));
    }
    let handover_txt =
        fs::read_to_string(dir.join("releases").join("handover.txt")).unwrap_or_default();
    assert!(
        handover_txt.contains("backed="),
        "miners did not back the unsigned build: {handover_txt}"
    );

    let sunset = xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS;
    assert_eq!(node.last_custodian_activity_epoch, 0);
    // One epoch before the 5-year silence sunset: unsigned manifest is STILL refused!
    assert!(!node.release_authorized(&unsigned, sunset - 1));
    assert!(
        node.ingest_release_document(&unsigned.to_manifest_text(), sunset - 1)
            .is_err()
    );

    // Record custodian activity at epoch 10 via a signed manifest; restarts preserve it.
    let keyed = policy_signed(unsigned_manifest(9, build(1)), 9, &p0, &[1, 2]).unwrap();
    assert_eq!(
        node.ingest_release_document(&keyed.to_manifest_text(), 10),
        Ok(true)
    );
    assert_eq!(node.last_custodian_activity_epoch(), 10);
    drop(node);

    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    assert_eq!(node.last_custodian_activity_epoch(), 10);
    assert!(node.compute_window().requires_supermajority());

    // Before `10 + sunset`: still Phase 1 -> unsigned release refused!
    let before_sunset = 10 + sunset - 1;
    assert!(!node.release_authorized(&unsigned, before_sunset));
    assert!(node.release_authorized(&keyed, before_sunset));

    // At `10 + sunset`: custodian inactivity sunset automatically transitions to Phase 2!
    let at_sunset = 10 + sunset;
    assert!(matches!(
        node.effective_release_phase(at_sunset),
        ReleaseAuthorityPhase::Network { .. }
    ));
    assert!(node.release_authorized(&unsigned, at_sunset));
    assert_eq!(
        node.ingest_release_document(&unsigned.to_manifest_text(), at_sunset),
        Ok(true)
    );
    let verdict = node
        .check_release_installable(&unsigned, at_sunset, &schedule)
        .expect("unsigned build backed by >=85% compute must be installable after sunset + grace");
    assert!(verdict.keyholder_free_phase2);
    assert!(verdict.custodian_inactivity_sunset_triggered);
    assert!(verdict.supermajority_required);

    // An UNBACKED unsigned manifest is STILL strictly refused even after custodian sunset!
    let unbacked = NodeReleaseManifest::unsigned(
        format!("0.9.{}.0", build(10)),
        build(10),
        1,
        1,
        None,
        0,
        "unbacked spam",
        vec![NodeBinaryArtifact::from_binary(other_target(), &[0x88; 1_000], None).unwrap()],
    )
    .unwrap();
    assert!(!node.release_authorized(&unbacked, at_sunset));
    assert!(
        node.ingest_release_document(&unbacked.to_manifest_text(), at_sunset)
            .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Regression test (`DA-C2-01` / `DA-C2 TG-1`): replaying old or previously seen keyholder
/// manifests (`!is_new`, `build <= current_build`, or `build <= highest_keyholder_build`) MUST
/// NEVER reset `last_custodian_activity_epoch` — both in memory and across restarts even if old
/// build directories were pruned on disk.
#[test]
fn da_c2_01_old_manifest_replay_cannot_reset_custodian_sunset_timer_across_restart() {
    let dir = temp_dir("da_c2_01_replay_sunset");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let sunset = xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS;

    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);

    // 1. Keyholder signs and publishes build(5) at epoch 100 -> sets both
    //    `last_custodian_activity_epoch = 100` and `highest_keyholder_build = build(5)`.
    let m5 = policy_signed(unsigned_manifest(9, build(5)), 9, &p0, &[1, 2]).unwrap();
    assert_eq!(
        node.ingest_release_document(&m5.to_manifest_text(), 100),
        Ok(true)
    );
    assert_eq!(node.last_custodian_activity_epoch(), 100);
    assert_eq!(node.highest_keyholder_build(), build(5));

    let handover_txt = fs::read_to_string(dir.join("releases").join("handover.txt")).unwrap();
    assert!(
        handover_txt.contains(&format!("highest_keyholder_build={}", build(5))),
        "handover.txt must persist highest_keyholder_build: {handover_txt}"
    );

    // 2. Just before sunset (`100 + sunset - 10`), an attacker attempts 3 replay attacks:
    //    (a) re-gossiping already-seen build(5) (`is_new == false`);
    //    (b) replaying a never-seen-before OLDER keyholder manifest build(3) < highest_keyholder_build;
    //    (c) replaying a manifest for `current_build` (`build <= current_build`).
    //    NONE of them may advance `last_custodian_activity_epoch`!
    let near_sunset = 100 + sunset - 10;
    assert_eq!(
        node.ingest_release_document(&m5.to_manifest_text(), near_sunset),
        Ok(false)
    );
    assert_eq!(node.last_custodian_activity_epoch(), 100);

    let m3 = policy_signed(unsigned_manifest(9, build(3)), 9, &p0, &[1, 2]).unwrap();
    assert_eq!(
        node.ingest_release_document(&m3.to_manifest_text(), near_sunset),
        Ok(true)
    );
    assert_eq!(
        node.last_custodian_activity_epoch(),
        100,
        "older build(3) < highest_keyholder_build must NOT reset custodian inactivity timer"
    );
    assert_eq!(node.highest_keyholder_build(), build(5));

    let m_cur = policy_signed(
        unsigned_manifest(9, xcr_primitives::BUILD_NUMBER),
        9,
        &p0,
        &[1, 2],
    )
    .unwrap();
    assert_eq!(
        node.ingest_release_document(&m_cur.to_manifest_text(), near_sunset),
        Ok(true)
    );
    assert_eq!(
        node.last_custodian_activity_epoch(),
        100,
        "manifest with build <= current_build must NOT reset custodian inactivity timer"
    );

    // 3. Restart node AND delete cached `releases/build-*` directories so replayed build(5) and
    //    build(4) look `is_new == true` on disk — persisted `highest_keyholder_build` in
    //    `handover.txt` MUST still block timer reset!
    drop(node);
    let _ = fs::remove_dir_all(dir.join("releases").join(format!("build-{}", build(5))));
    let _ = fs::remove_dir_all(dir.join("releases").join(format!("build-{}", build(3))));
    let mut reloaded =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root);
    assert_eq!(reloaded.last_custodian_activity_epoch(), 100);
    assert_eq!(reloaded.highest_keyholder_build(), build(5));

    let m4 = policy_signed(unsigned_manifest(9, build(4)), 9, &p0, &[1, 2]).unwrap();
    assert_eq!(
        reloaded.ingest_release_document(&m5.to_manifest_text(), near_sunset + 5),
        Ok(true)
    );
    assert_eq!(
        reloaded.ingest_release_document(&m4.to_manifest_text(), near_sunset + 5),
        Ok(true)
    );
    assert_eq!(
        reloaded.last_custodian_activity_epoch(),
        100,
        "persisted highest_keyholder_build must block timer reset after restart"
    );

    // 4. At `100 + sunset`, sunset fires right on schedule!
    assert!(matches!(
        reloaded.effective_release_phase(100 + sunset),
        ReleaseAuthorityPhase::Network { .. }
    ));

    let _ = fs::remove_dir_all(&dir);
}

/// Regression test (`DA-C2-01` / `DA-C2 TG-1`): once custodian inactivity sunset latches:
/// - `custodian_sunset_epoch` is irreversibly persisted in `handover.txt`;
/// - post-sunset custodians CANNOT authorize unbacked releases (`release_authorized` strictly
///   gates `keyholder_ok` on `Keyholders` phase);
/// - post-sunset rotations or regressed epochs NEVER revert phase back to `Keyholders`, including
///   across restarts (`handover.txt` reload);
/// - backward-compatible reader still loads legacy `handover.txt` files cleanly.
#[test]
fn da_c2_01_post_sunset_custodian_cannot_authorize_or_revert_phase_across_restart() {
    let dir = temp_dir("da_c2_01_post_sunset");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let sunset = xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS;

    // Backward-compatible legacy `handover.txt` (no `highest_keyholder_build=` or
    // `custodian_sunset_epoch=` keys) loads cleanly in `Keyholders` phase.
    fs::create_dir_all(dir.join("releases")).unwrap();
    fs::write(
        dir.join("releases").join("handover.txt"),
        "last_custodian_activity_epoch=50\n",
    )
    .unwrap();
    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([2; 32]), AutoUpdateMode::Eager, root);
    assert_eq!(node.release_phase(), ReleaseAuthorityPhase::Keyholders);
    assert_eq!(node.last_custodian_activity_epoch(), 50);
    assert_eq!(node.highest_keyholder_build(), 0);
    assert_eq!(node.custodian_sunset_epoch(), None);

    // Reach sunset at `50 + sunset` via epoch seal -> irreversibly latches `custodian_sunset_epoch`.
    let at_sunset = 50 + sunset;
    node.on_epoch_sealed(at_sunset, &[(Address([7; 32]), 10)], None);
    assert_eq!(node.custodian_sunset_epoch(), Some(at_sunset));
    assert_eq!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: at_sunset
        }
    );
    let handover_txt = fs::read_to_string(dir.join("releases").join("handover.txt")).unwrap();
    assert!(
        handover_txt.contains(&format!("custodian_sunset_epoch={at_sunset}")),
        "handover.txt must persist irreversible custodian_sunset_epoch: {handover_txt}"
    );

    // Post-sunset custodian signs a brand-new manifest `build(10)` (not backed by 85% compute):
    // MUST be strictly refused by BOTH `release_authorized` and `ingest_release_document`!
    let post_sunset_keyed =
        policy_signed(unsigned_manifest(9, build(10)), 9, &p0, &[1, 2]).unwrap();
    assert!(
        !node.release_authorized(&post_sunset_keyed, at_sunset),
        "post-sunset keyholder override MUST be refused"
    );
    assert!(
        node.ingest_release_document(&post_sunset_keyed.to_manifest_text(), at_sunset)
            .is_err(),
        "post-sunset unbacked keyholder manifest must fail ingestion"
    );
    assert_eq!(node.last_custodian_activity_epoch(), 50);

    // Even querying at a regressed/earlier epoch (`epoch = 60 < at_sunset`) MUST NEVER revert to
    // `Keyholders` or authorize the keyholder manifest!
    assert_eq!(
        node.effective_release_phase(60),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: at_sunset
        }
    );
    assert!(!node.release_authorized(&post_sunset_keyed, 60));

    // A valid post-sunset policy rotation MUST NOT advance `last_custodian_activity_epoch` or
    // revive `Keyholders` phase!
    let p1 = policy(2, &[1, 2, 4]);
    let rot = ReleasePolicyRotation::draft_at_epoch(
        root,
        classical(10),
        p1,
        "post-sunset rotation attempt",
        at_sunset + 10,
    )
    .unwrap();
    let rot_txt = rotation_signed_by(rot, &p0, vec![member(1), member(2), member(3)]);
    assert_eq!(
        node.ingest_policy_rotation(&rot_txt, at_sunset + 10),
        Ok(true)
    );
    assert_eq!(
        node.last_custodian_activity_epoch(),
        50,
        "post-sunset rotation must NOT advance last_custodian_activity_epoch"
    );
    assert_eq!(node.custodian_sunset_epoch(), Some(at_sunset));
    assert!(matches!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network { .. }
    ));

    // Restart node from disk: `custodian_sunset_epoch` reloads from `handover.txt` and remains
    // irreversibly retired even if queried at epoch 0 or epoch 60!
    drop(node);
    let mut reloaded =
        NodeSwarmUpdater::open(dir.clone(), Address([2; 32]), AutoUpdateMode::Eager, root);
    assert_eq!(reloaded.custodian_sunset_epoch(), Some(at_sunset));
    assert_eq!(
        reloaded.release_phase(),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: at_sunset
        }
    );
    assert_eq!(
        reloaded.effective_release_phase(0),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: at_sunset
        }
    );
    assert!(!reloaded.release_authorized(&post_sunset_keyed, 60));
    assert!(!reloaded.release_authorized(&post_sunset_keyed, at_sunset + 100));
    assert!(
        reloaded
            .ingest_release_document(&post_sunset_keyed.to_manifest_text(), at_sunset + 100)
            .is_err()
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Regression test (`DA-C2-01` / `DA-C2 TG-1`): syncing a historical Year-1 `ReleasePolicyRotation`
/// (`rotation_epoch = Some(year_1)`) on a node at Year 4 (`active_epoch = year_4`) MUST record
/// `accepted_epoch.min(active_epoch) == year_1` (NOT `year_4`), so the 5-year custodian inactivity
/// timer still expires on schedule at Year 6 instead of drifting to Year 9.
#[test]
fn da_c2_01_year1_policy_rotation_sync_bounds_custodian_activity_to_accepted_epoch() {
    let dir = temp_dir("da_c2_01_year1_rotation_sync");
    let founder_seed = [0x61; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let p1 = policy(2, &[1, 2, 3]);
    let sunset = xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS;
    let year_1: u64 = 525_600;
    let year_4: u64 = year_1 * 4;

    let mut rot_y1 = ReleasePolicyRotation::draft_at_epoch(
        founder,
        classical(12),
        p1.clone(),
        "Year-1 handover founder -> M1",
        year_1,
    )
    .unwrap();
    assert!(rot_y1.sign_as_single_signer(&founder_seed));

    // A fresh node syncing the Year-1 rotation at Year 4 (`year_4 < sunset`) MUST credit
    // `last_custodian_activity_epoch == year_1`, NOT `year_4`!
    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([3; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(
        node.ingest_policy_rotation(&rot_y1.to_text(), year_4),
        Ok(true)
    );
    assert_eq!(
        node.last_custodian_activity_epoch(),
        year_1,
        "Year-1 policy rotation synced at Year 4 must record accepted_epoch.min(active_epoch) == year_1"
    );

    // One epoch before Year 6 (`year_1 + sunset - 1`): still Keyholders.
    assert_eq!(
        node.effective_release_phase(year_1 + sunset - 1),
        ReleaseAuthorityPhase::Keyholders
    );
    // At Year 6 (`year_1 + sunset`): custodian sunsets on time (would have drifted to Year 9 if
    // `active_epoch = year_4` had been recorded!).
    assert_eq!(
        node.effective_release_phase(year_1 + sunset),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: year_1 + sunset
        }
    );

    // Post-sunset manifest from `p1` at Year 6 is strictly refused without 85% compute backing.
    let m_late = policy_signed(unsigned_manifest(12, build(7)), 12, &p1, &[1, 2]).unwrap();
    assert!(!node.release_authorized(&m_late, year_1 + sunset));

    let _ = fs::remove_dir_all(&dir);
}

/// Regression test (`RC-CORE-1-01`): presenting a backdated `ReleasePolicyRotation`
/// (`rotation_epoch = Some(sunset - 1_000)`) OR a backdated `ReleaseAuthorityCheckpoint`
/// (`last_compacted_epoch = Some(sunset - 1_000)`, via either `ingest_authority_checkpoint` or
/// `ingest_sealed_authority_checkpoint`) at `active_epoch = sunset + 500_000` (when
/// `custodian_sunset_epoch == None`) MUST irreversibly latch sunset at `sunset` and keep
/// `last_custodian_activity_epoch == 0` (never evaluating release phase at the backdated epoch!).
#[test]
fn rc_core_1_01_backdated_rotation_and_checkpoint_cannot_bypass_custodian_sunset() {
    let dir = temp_dir("rc_core_1_01_backdated_sunset_bypass");
    let p0 = policy(2, &[1, 2, 3]);
    let p1 = policy(2, &[1, 2, 4]);
    let root = ReleaseAuthority::threshold(classical(20), &p0).unwrap();
    let sunset = xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS;
    let backdated_epoch = sunset - 1_000;
    let active_epoch = sunset + 500_000;

    // Draft a valid rotation carrying a backdated `rotation_epoch = Some(sunset - 1_000)`.
    let backdated_rot = ReleasePolicyRotation::draft_at_epoch(
        root,
        classical(21),
        p1.clone(),
        "backdated pre-sunset rotation",
        backdated_epoch,
    )
    .unwrap();
    let backdated_rot_txt =
        rotation_signed_by(backdated_rot, &p0, vec![member(1), member(2), member(3)]);
    let parsed_rot = ReleasePolicyRotation::from_text(&backdated_rot_txt).unwrap();

    // Build an unpruned checkpoint carrying `last_compacted_epoch = Some(sunset - 1_000)`.
    let mut source_chain = ReleaseAuthorityChain::new(root);
    assert_eq!(source_chain.extend(parsed_rot, backdated_epoch), Ok(true));
    let backdated_ck = source_chain.compact_and_anchor(Hash32::ZERO);
    assert_eq!(backdated_ck.last_compacted_epoch, Some(backdated_epoch));
    let backdated_ck_txt = backdated_ck.to_text();

    // 1. Fresh node (`custodian_sunset_epoch == None`, `last_custodian_activity_epoch == 0`)
    //    receives the backdated `ReleasePolicyRotation` at `active_epoch = sunset + 500_000`.
    let dir_rot = dir.join("node_rot");
    let mut node_rot = NodeSwarmUpdater::open(
        dir_rot.clone(),
        Address([0x31; 32]),
        AutoUpdateMode::Eager,
        root,
    );
    assert_eq!(node_rot.custodian_sunset_epoch(), None);
    assert_eq!(node_rot.last_custodian_activity_epoch(), 0);
    assert_eq!(
        node_rot.ingest_policy_rotation(&backdated_rot_txt, active_epoch),
        Ok(true)
    );
    assert_eq!(
        node_rot.custodian_sunset_epoch(),
        Some(sunset),
        "backdated ReleasePolicyRotation must irreversibly latch custodian sunset at `sunset`"
    );
    assert_eq!(
        node_rot.last_custodian_activity_epoch(),
        0,
        "backdated ReleasePolicyRotation must NOT advance last_custodian_activity_epoch"
    );
    assert_eq!(
        node_rot.release_phase(),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: sunset,
        }
    );
    let post_sunset_manifest =
        policy_signed(unsigned_manifest(21, build(11)), 21, &p1, &[1, 2]).unwrap();
    assert!(!node_rot.release_authorized(&post_sunset_manifest, active_epoch));
    drop(node_rot);
    let reloaded_rot =
        NodeSwarmUpdater::open(dir_rot, Address([0x31; 32]), AutoUpdateMode::Eager, root);
    assert_eq!(reloaded_rot.custodian_sunset_epoch(), Some(sunset));
    assert_eq!(reloaded_rot.last_custodian_activity_epoch(), 0);

    // 2. Fresh node receives the backdated `ReleaseAuthorityCheckpoint` via
    //    `ingest_authority_checkpoint` at `active_epoch = sunset + 500_000`.
    let dir_ck = dir.join("node_ck");
    let mut node_ck = NodeSwarmUpdater::open(
        dir_ck.clone(),
        Address([0x32; 32]),
        AutoUpdateMode::Eager,
        root,
    );
    assert_eq!(node_ck.custodian_sunset_epoch(), None);
    assert_eq!(node_ck.last_custodian_activity_epoch(), 0);
    assert_eq!(
        node_ck.ingest_authority_checkpoint(&backdated_ck_txt, active_epoch),
        Ok(true)
    );
    assert_eq!(
        node_ck.custodian_sunset_epoch(),
        Some(sunset),
        "backdated ReleaseAuthorityCheckpoint must irreversibly latch custodian sunset at `sunset`"
    );
    assert_eq!(
        node_ck.last_custodian_activity_epoch(),
        0,
        "backdated ReleaseAuthorityCheckpoint must NOT advance last_custodian_activity_epoch"
    );
    assert_eq!(
        node_ck.release_phase(),
        ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: sunset,
        }
    );
    assert!(!node_ck.release_authorized(&post_sunset_manifest, active_epoch));
    drop(node_ck);
    let reloaded_ck =
        NodeSwarmUpdater::open(dir_ck, Address([0x32; 32]), AutoUpdateMode::Eager, root);
    assert_eq!(reloaded_ck.custodian_sunset_epoch(), Some(sunset));
    assert_eq!(reloaded_ck.last_custodian_activity_epoch(), 0);

    // 3. Fresh node receives the backdated `ReleaseAuthorityCheckpoint` via
    //    `ingest_sealed_authority_checkpoint` at `active_epoch = sunset + 500_000`.
    let chain_domain = xcr_consensus::NetworkProfile::Mainnet.chain_domain();
    let mut vals: Vec<Keypair> = (1..=3u8)
        .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x70 + i; 32]))
        .collect();
    let members: Vec<xcr_consensus::QuorumMember> = vals
        .iter()
        .map(|k| xcr_consensus::QuorumMember {
            address: k.address(),
            public_key: k.public_key(),
            weight: 100,
            wan_rtt_ms: 10,
        })
        .collect();
    let mut committee = xcr_consensus::QuorumCommittee::new(EpochId(backdated_epoch), members);
    for k in &vals {
        assert!(committee.attach_key_bundle(k.hybrid_key_bundle().unwrap()));
    }
    let seal_header = xcr_wire_protocol::p2p::SealHeader {
        epoch: EpochId(backdated_epoch),
        extensions: backdated_ck.seal_extension_commitment().to_vec(),
        ..xcr_wire_protocol::p2p::SealHeader::default()
    };
    let seal_id = PreSunsetAnchor::seal_header_id(&chain_domain, &seal_header);
    let mut precommits = Vec::new();
    for k in &mut vals {
        let msg = xcr_consensus::seal_vote_signing_bytes(
            &chain_domain,
            EpochId(backdated_epoch),
            0,
            xcr_consensus::SealVoteKind::Precommit,
            Some(seal_id),
            Hash32::ZERO,
            None,
            None,
        );
        precommits.push(xcr_consensus::SealPrecommit {
            validator: k.address(),
            state_root: Hash32::ZERO,
            signature: k.sign(&msg).to_bytes(),
            reported_unix: None,
            wide_state_commitment: None,
        });
    }
    let seal_cert = xcr_consensus::SealCertificate {
        epoch: EpochId(backdated_epoch),
        round: 0,
        seal_id,
        precommits,
    };
    let mut sealed_ck = backdated_ck.pruned_for_seal_anchor(seal_id);
    sealed_ck.seal_anchor_epoch = Some(backdated_epoch);
    assert_eq!(sealed_ck.last_compacted_epoch, Some(backdated_epoch));
    let sealed_ck_txt = sealed_ck.to_text();
    let dir_sealed = dir.join("node_sealed_ck");
    let mut node_sealed = NodeSwarmUpdater::open(
        dir_sealed.clone(),
        Address([0x33; 32]),
        AutoUpdateMode::Eager,
        root,
    );
    assert_eq!(node_sealed.custodian_sunset_epoch(), None);
    assert_eq!(node_sealed.last_custodian_activity_epoch(), 0);
    assert_eq!(
        node_sealed.ingest_sealed_authority_checkpoint(
            &sealed_ck_txt,
            &seal_header,
            &seal_cert,
            &chain_domain,
            &committee,
            active_epoch,
        ),
        Ok(true)
    );
    assert_eq!(
        node_sealed.custodian_sunset_epoch(),
        Some(sunset),
        "sealed backdated checkpoint must irreversibly latch custodian sunset at `sunset`"
    );
    assert_eq!(
        node_sealed.last_custodian_activity_epoch(),
        0,
        "sealed backdated checkpoint must NOT advance last_custodian_activity_epoch"
    );
    drop(node_sealed);
    let reloaded_sealed =
        NodeSwarmUpdater::open(dir_sealed, Address([0x33; 32]), AutoUpdateMode::Eager, root);
    assert_eq!(reloaded_sealed.custodian_sunset_epoch(), Some(sunset));
    assert_eq!(reloaded_sealed.last_custodian_activity_epoch(), 0);

    let _ = fs::remove_dir_all(&dir);
}
