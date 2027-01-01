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

#![forbid(unsafe_code)]

//! Manifests for updated versions of Credits nodes and apps (`xcr-release`).
//!
//! - [`release_authority`]: who may sign an updated version.
//! - [`release_succession`]: how a release policy hands over to a replacement it signed.
//! - [`release_handover`]: how updated versions pass from the keyholders to the network.
//! - [`build_hash`]: an updated version's file SHA-256 as built, before any Authenticode signature, which
//!   independent builders reproduce and sign (`docs/REPRODUCIBLE_BUILDS.md`).
//! - [`archive_manifest`]: the signed list of an updated version's download archives, which the install
//!   scripts check (through the `xcr-release-verify` program) before they unpack anything.
//! - [`desktop_update`]: the signed manifest an app checks before it installs an updated version.
//! - [`node_update`]: the manifest for an updated version of the node, its chunk tree and the staged roll-out.
//!
//! A node checks every updated version it downloads against these rules, and so does every app. The
//! rules are not consensus: two nodes that disagree about an updated version still agree about the ledger.
//! Nothing in the library touches the file system or the network; the `xcr-release-verify`
//! program reads its files and hands the bytes to [`archive_manifest`].

pub mod archive_manifest;
pub mod build_hash;
pub mod desktop_update;
pub mod node_update;
pub mod operational_pins;
pub mod release_authority;
pub mod release_handover;
pub mod release_succession;

mod release_probe;

pub use release_probe::release_probe;

pub use archive_manifest::{
    ARCHIVE_MANIFEST_FORMAT, ArchiveCheckError, ArchiveExpectation, MAX_RELEASE_ARCHIVES,
    ReleaseArchive, ReleaseArchiveManifest, is_valid_version_tag, release_tag_at_least,
};
pub use build_hash::{UnsignedFormError, build_sha256, unsigned_form};
pub use desktop_update::{
    DesktopUpdateManifest, ReleaseProtocol, UPDATE_MANIFEST_FORMAT, decode_hex_32, decode_hex_64,
    derive_hybrid_release_keypair, derive_release_signing_keypair,
};
pub use node_update::{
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
pub use operational_pins::{MainnetOperationalPins, OPERATIONAL_PRACTICE_NETWORK_RUN};
pub use release_authority::{
    MAX_RELEASE_MULTISIG_SIG_BYTES, MAX_RELEASE_POLICY_SIGNERS, MAX_RELEASE_POLICY_THRESHOLD,
    MAX_RELEASE_SINGLE_SIG_BYTES, OFFICIAL_RELEASE_AUTHORITY_KEY_HEX,
    OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX, RELEASE_SLH_DSA_256S_KEY_DOMAIN, ReleaseAuthority,
    derive_agile_release_keypair, derive_slh_dsa_256s_release_keypair,
};
pub use release_handover::{
    COMPACT_COMPUTE_WINDOW_AUTHOR_MAGIC, COMPACT_COMPUTE_WINDOW_MAGIC,
    COMPACT_COMPUTE_WINDOW_TEXT_FORMAT, COMPUTE_VOTE_MAX_AUTHOR_BPS,
    COMPUTE_VOTE_MIN_AUTHORS_FOR_HALF, CompactSealedComputeWindow, ComputeVote,
    EpochReleaseWorkTally, MAX_AUTHOR_BUCKET_ENTRIES, MAX_COMPACT_AUTHOR_BUCKETS,
    MAX_COMPACT_COMPUTE_WINDOW_BUCKETS, MAX_COMPACT_COMPUTE_WINDOW_BYTES, MAX_RELEASE_SIGNAL_BYTES,
    MAX_TRACKED_RELEASE_BUILDS, MAX_TRACKED_RELEASE_DIGESTS, MAX_WINDOW_AUTHORS,
    RELEASE_SIGNAL_FORMAT, ReleaseAuthorityPhase, ReleaseBuildSignal, ReleaseHandoverRules,
    ReleaseSignalTally, SealedComputeWindow, SignalRefused,
};
pub use release_succession::{
    CHECKPOINT_SEAL_EXT_MAGIC, MAX_RELEASE_POLICY_CHAIN, MAX_RELEASE_POLICY_REPLAY_ROTATIONS,
    MAX_RELEASE_POLICY_ROTATION_BYTES, MIN_RELEASE_POLICY_THRESHOLD, PRE_SUNSET_ROTATION_EXT_MAGIC,
    PreSunsetAnchor, RELEASE_AUTHORITY_CHECKPOINT_FORMAT, RELEASE_POLICY_ROTATION_FORMAT,
    ReleaseAuthorityChain, ReleaseAuthorityCheckpoint, ReleasePolicyRotation, RotationRefused,
    release_approval_threshold, release_group_change_threshold, verify_authority_chain_at_epoch,
};
