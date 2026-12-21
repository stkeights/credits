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

// ============================================================================================== //
// Edge-case locks for WAL RAID-6 heal failure modes and PersistentLedger::open behaviour.
// Owned by the edge-case test stream; production heal policy may still be landing in
// silent-error hardening — tests below lock the invariants either way.
// ============================================================================================== //

use super::*;
use std::env;
use std::fs;
use std::io;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = env::temp_dir().join(format!("xcr_edge_heal_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Unrecoverable stripe damage (3+ bad sectors) must Err without rewriting the WAL.
#[test]
fn raid6_heal_refuses_three_bad_sectors_and_leaves_bytes_alone() {
    let dir = temp_dir("3bad");
    let wal = dir.join("credit.wal");

    let original: Vec<u8> = (0..SCRUB_SECTOR_BYTES * SCRUB_STRIPE_SECTORS)
        .map(|i| (i.wrapping_mul(91) ^ (i >> 3)) as u8)
        .collect();
    fs::write(&wal, &original).unwrap();
    write_wal_parity_sidecar(&wal).unwrap();

    let mut damaged = original.clone();
    for sector in 0..3 {
        let at = sector * SCRUB_SECTOR_BYTES;
        damaged[at] ^= 0xff;
    }
    fs::write(&wal, &damaged).unwrap();
    let err = verify_and_heal_wal_file(&wal).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("exceeds 2"),
        "expected unrecoverable stripe error, got {err}"
    );
    assert_eq!(
        fs::read(&wal).unwrap(),
        damaged,
        "must not rewrite on failure"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A junk parity sidecar must not be treated as a successful heal.
#[test]
fn raid6_heal_rejects_corrupt_parity_header() {
    let dir = temp_dir("badhdr");
    let wal = dir.join("credit.wal");
    fs::write(&wal, vec![1u8; 64]).unwrap();
    let sidecar = parity_sidecar_path(&wal);
    let mut bad = vec![0u8; 64];
    bad[..8].copy_from_slice(b"NOTMAGIC");
    fs::write(&sidecar, &bad).unwrap();
    let err = verify_and_heal_wal_file(&wal).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let _ = fs::remove_dir_all(&dir);
}

/// Missing parity is a no-op heal (nothing to scrub), not an error.
#[test]
fn raid6_heal_missing_parity_is_zero_healed() {
    let dir = temp_dir("noparity");
    let wal = dir.join("credit.wal");
    fs::write(&wal, vec![7u8; 128]).unwrap();
    assert_eq!(verify_and_heal_wal_file(&wal).unwrap(), 0);
    let _ = fs::remove_dir_all(&dir);
}

/// Lock: when heal reports unrecoverable stripe damage, `PersistentLedger::open` must fail
/// closed rather than discard the Result and continue (silent-error hardening).
#[test]
fn persistent_ledger_open_hard_fails_on_unrecoverable_heal() {
    let dir = temp_dir("open_hard");
    let wal = dir.join("credit.wal");

    // A minimal valid-looking WAL header so open reaches the heal step.
    let ledger = PersistentLedger::open(&wal).unwrap();
    drop(ledger);
    write_wal_parity_sidecar(&wal).unwrap();

    let original = fs::read(&wal).unwrap();
    // Need a file large enough for a full stripe of sectors to hit the 3-bad path.
    let mut padded = original.clone();
    while padded.len() < SCRUB_SECTOR_BYTES * SCRUB_STRIPE_SECTORS {
        padded.push(0x5a);
    }
    fs::write(&wal, &padded).unwrap();
    write_wal_parity_sidecar(&wal).unwrap();

    let mut damaged = padded.clone();
    for sector in 0..3 {
        damaged[sector * SCRUB_SECTOR_BYTES] ^= 0xff;
    }
    fs::write(&wal, &damaged).unwrap();

    match PersistentLedger::open(&wal) {
        Ok(_) => panic!("open must refuse unrecoverable heal"),
        Err(err) => {
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains("exceeds 2"));
        }
    }
    assert_eq!(fs::read(&wal).unwrap(), damaged);
    let _ = fs::remove_dir_all(&dir);
}
