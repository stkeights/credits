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

#![no_main]
#![forbid(unsafe_code)]

//! Coverage-guided `libFuzzer` harness for PE Authenticode stripping (`pe_build_hash::unsigned_form`),
//! `NodeReleaseManifest`, `DesktopUpdateManifest`, `ReleaseArchiveManifest`,
//! `ReleasePolicyRotation`, and `ReleaseAuthorityCheckpoint` / `ReleaseAuthorityChain`.

use libfuzzer_sys::fuzz_target;
use xcr_primitives::EpochId;
use xcr_wire_protocol::release_wire::{
    DesktopUpdateManifest, NodeReleaseManifest, ReleaseArchiveManifest, ReleaseAuthority,
    ReleaseAuthorityChain, ReleaseAuthorityCheckpoint, ReleasePolicyRotation, build_hash,
    unsigned_form,
};

fuzz_target!(|data: &[u8]| {
    // 1. Windows PE Authenticode-stripping parser (`pe_build_hash`).
    if let Ok(stripped) = unsigned_form(data) {
        assert!(stripped.len() <= data.len());
    }
    let _ = build_hash(data);

    // 2. Signed text manifest & release authority parsers.
    let text = String::from_utf8_lossy(data);
    let authority = ReleaseAuthority::single_signer(&[0x42u8; 32]);

    if let Some(node_manifest) = NodeReleaseManifest::from_manifest_text(&text) {
        let _ = node_manifest.is_structurally_valid();
        let _ = node_manifest.verify_signatures(&authority);
        let reencoded = node_manifest.to_manifest_text();
        let _ = NodeReleaseManifest::from_manifest_text(&reencoded);
    }

    if let Some(desktop_manifest) = DesktopUpdateManifest::from_manifest_text(&text) {
        let _ = desktop_manifest.verify(&authority);
        let reencoded = desktop_manifest.to_manifest_text();
        let _ = DesktopUpdateManifest::from_manifest_text(&reencoded);
    }

    if let Some(archive_manifest) = ReleaseArchiveManifest::from_manifest_text(&text) {
        let _ = archive_manifest.verify(&authority);
        let reencoded = archive_manifest.to_manifest_text();
        let _ = ReleaseArchiveManifest::from_manifest_text(&reencoded);
    }

    if let Some(rotation) = ReleasePolicyRotation::from_text(&text) {
        let _ = rotation.verify();
        let _ = rotation.next_authority();
        let reencoded = rotation.to_text();
        let _ = ReleasePolicyRotation::from_text(&reencoded);
    }

    if let Some(checkpoint) = ReleaseAuthorityCheckpoint::from_text(&text) {
        let _ = checkpoint.checkpoint_digest();
        let _ = checkpoint.verify_checkpoint_against_root(&authority, Some(EpochId(0)), None);
        let reencoded = checkpoint.to_text();
        let _ = ReleaseAuthorityCheckpoint::from_text(&reencoded);
    }

    let _ = ReleaseAuthorityChain::parse_stored(&text);
    let _ = ReleaseAuthorityChain::from_stored_text_at_epoch(authority, &text, EpochId(0));
});
