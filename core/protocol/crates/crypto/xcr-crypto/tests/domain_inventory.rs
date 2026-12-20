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

//! Freeze pins: domain inventory uniqueness + reserved successors unused + V1 envelope wrap.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use xcr_crypto::domain_inventory::{ACTIVE, RESERVED_SUCCESSORS, all_listed};
use xcr_crypto::{HYBRID_ML_DSA_CONTEXT, domain_hash};
use xcr_primitives::{Hash32, StateCommitment};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name != "target" && name != "tests" {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn workspace_src_roots() -> Vec<PathBuf> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates = manifest
        .ancestors()
        .nth(2)
        .expect("xcr-crypto sits under crates/crypto")
        .to_path_buf();
    vec![crates]
}

#[test]
fn domain_inventory_entries_are_unique_and_successors_are_reserved() {
    let mut seen = BTreeSet::new();
    for d in all_listed() {
        assert!(seen.insert(d), "domain inventory lists {d} more than once");
    }
    for d in ACTIVE {
        assert!(
            !RESERVED_SUCCESSORS.contains(d),
            "active domain {d} must not also be listed as reserved"
        );
    }
    assert!(ACTIVE.contains(&"XCR.MESH.SEAL.V6"));
    assert!(ACTIVE.contains(&"XCR.STORAGE.STATE_ROOT.V3"));
    assert!(ACTIVE.contains(&"XCR.STORAGE.STATE_ROOT.V4"));
    assert!(ACTIVE.contains(&"XCR.STORAGE.STATE_ROOT.V5"));
    assert!(ACTIVE.contains(&"XCR.CONSENSUS.SEAL_VOTE.V2"));
    assert!(ACTIVE.contains(&"XCR.CONSENSUS.SEAL_VOTE.V3"));
    assert!(ACTIVE.contains(&"XCR.STATE.WORK_RATE.V1"));
    assert!(ACTIVE.contains(&"XCR.RELAY.RECEIPT.V1"));
    assert!(ACTIVE.contains(&"XCR.RELAY.RECEIPT_ROOT.V1"));
    assert!(ACTIVE.contains(&"XCR.BFTDAG.BATCH.V1"));
    assert!(ACTIVE.contains(&"XCR.BFTDAG.CERT.V1"));
    assert!(ACTIVE.contains(&"XCR.NET.ALT_LINK.V1"));
    assert!(ACTIVE.contains(&"XCR.HYBRID.ACCOUNT.V1"));
    assert_eq!(HYBRID_ML_DSA_CONTEXT, b"XCR.HYBRID.ACCOUNT.V1");
    assert!(RESERVED_SUCCESSORS.contains(&"XCR.MESH.SEAL.V7"));
    assert!(RESERVED_SUCCESSORS.contains(&"XCR.STORAGE.STATE_ROOT.V6"));
    assert!(RESERVED_SUCCESSORS.contains(&"XCR.CONSENSUS.SEAL_VOTE.V4"));
    assert!(RESERVED_SUCCESSORS.contains(&"XCR.HYBRID.ACCOUNT.V2"));
}

#[test]
fn reserved_successor_domains_are_not_used_for_hashing_in_production_src() {
    let mut files = Vec::new();
    for root in workspace_src_roots() {
        rust_files(&root, &mut files);
    }
    let inventory_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/domain_inventory.rs");
    let mut hits = Vec::new();
    for path in &files {
        if path == &inventory_path {
            continue;
        }
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        let is_freeze_pin = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with("_freeze.rs"));
        for reserved in RESERVED_SUCCESSORS {
            for line in text.lines() {
                if !line.contains(reserved) {
                    continue;
                }
                // Freeze-pin modules may name a reserved successor in a `pub const ..._NEXT`
                // declaration so freeze tests can assert membership in `RESERVED_SUCCESSORS`.
                let trimmed = line.trim();
                let is_reserved_const_decl = is_freeze_pin
                    && trimmed.starts_with("pub const ")
                    && trimmed.contains("_NEXT: &str =");
                if !is_reserved_const_decl {
                    hits.push(format!("{reserved} in {}", path.display()));
                    break;
                }
            }
        }
    }
    assert!(
        hits.is_empty(),
        "reserved successor domains must stay unused until signalled:\n{}",
        hits.join("\n")
    );
}

#[test]
fn long_lived_digests_wrap_as_v1_state_commitment_envelopes() {
    // Address-text domain digest (full 32-byte hash, not the 4-byte checksum).
    let addr_dig = domain_hash("XCR.ADDRESS.TEXT.V1", &[b"xcr1testpayload"]);
    let env = StateCommitment::v1(addr_dig);
    assert_eq!(env.as_v1_hash32(), Some(&addr_dig));
    assert_eq!(
        env.to_bytes().as_slice(),
        StateCommitment::v1_envelope_bytes(&addr_dig).as_slice()
    );

    // Hybrid account context and key-bundle tag are inventory-active; digest is V1 payload.
    let bundle = domain_hash(
        "XCR.HYBRID.KEY_BUNDLE.V1",
        &[&[4u8], &[0u8; 32], &[0u8; 32]],
    );
    assert_ne!(bundle, Hash32::ZERO);
    assert_eq!(
        StateCommitment::from(bundle).to_bytes()[0],
        StateCommitment::TAG_V1_256
    );

    // Seal / storage domain strings are inventoried; their V1 envelopes are reserved for
    // suite activation without rewriting today's naked Hash32 wire types.
    for domain in [
        "XCR.MESH.SEAL.V6",
        "XCR.STORAGE.STATE_ROOT.V3",
        "XCR.SHAREDAG.ID.V2",
        "XCR.TX.FAST_TRANSFER.V3",
        "XCR.LIGHT.CHAIN_SEAL.V2",
        "XCR.FORS.ESCAPE_ROTATION_NULLIFIER.V1",
        "XCR.XMSS.SHAKE256.MSG.CHAIN.V1",
        "XCR.XMSS.SHAKE256.ROLLOVER.CHAIN.V1",
        "XCR.WALLET.SLH_DSA_256S_KEY.V1",
        "XCR.WALLET.HYBRID87_KEY.V1",
        "XCR.WALLET.SLH_DSA_128S_KEY.V1",
        "XCR.WALLET.STEALTH_V4_KEY.V1",
        "XCR.GUARDIAN.STATELESS_SLH_DSA_256S.V1",
        "XCR.GUARDIAN.STATELESS_HYBRID87.V1",
        "XCR.GUARDIAN.STATELESS_SLH_DSA.V1",
        "XCR.RPO_XMSS.EPOCH_KEY.SHAKE256.V2",
        "XCR.STARK.M31.TRANSCRIPT.SHAKE256.V1",
        "XCR.POOL.EMERGENCY.BACKUP_CM.SHAKE256.V1",
    ] {
        assert!(ACTIVE.contains(&domain), "{domain}");
        let dig = domain_hash(domain, &[b"freeze-pin"]);
        let bytes = StateCommitment::v1_envelope_bytes(&dig);
        assert_eq!(bytes[0], 1);
        assert_eq!(&bytes[1..], dig.as_bytes());
    }
}
