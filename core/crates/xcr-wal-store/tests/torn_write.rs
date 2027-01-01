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

//! Torn-write recovery for one WAL record.
//!
//! A crash can cut the log short, flip a bit in its tail, or leave zeros where the
//! last sector was going to be written. Reopening recovers the state root of the last
//! intact prefix, or refuses the file. It does not panic, and a damaged tail does not
//! become a record with some other root. A file of only `0x00` bytes is refused.
//! A pre-zeroed sector (a `SCRUB_SECTOR_BYTES` run of `0x00`) is not a record.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::fs;
use std::io;
use std::path::PathBuf;

use xcr_wal_store::{PersistentLedger, SCRUB_SECTOR_BYTES, WAL_MAGIC, WalRecord};

struct RemoveDir(PathBuf);

impl Drop for RemoveDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xcr_wal_torn_write_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Each damaged copy is written to `case`. The good log at `wal` stays byte for byte.
#[test]
fn torn_tail_recovers_the_previous_root_and_a_zero_sector_is_not_a_record() {
    let dir = scratch_dir();
    let _cleanup = RemoveDir(dir.clone());
    let wal = dir.join("credit.wal");
    let case = dir.join("case.wal");

    let mut ledger = PersistentLedger::open(&wal).unwrap();
    let empty_root = ledger.state_merkle_root();
    let empty_count = ledger.record_count();
    ledger
        .append(WalRecord::SetTrailingFeeEms {
            trailing_fee_ems_bits: 1,
            unreplenished_archived_bits: 0,
        })
        .unwrap();
    let prefix_root = ledger.state_merkle_root();
    let prefix_count = ledger.record_count();
    let prefix_len = fs::metadata(&wal).unwrap().len() as usize;
    ledger
        .append(WalRecord::SetTrailingFeeEms {
            trailing_fee_ems_bits: 0x0102_0304_0506_0708,
            unreplenished_archived_bits: 9,
        })
        .unwrap();
    let full_root = ledger.state_merkle_root();
    let full_count = ledger.record_count();
    drop(ledger);

    let bytes = fs::read(&wal).unwrap();
    assert!(prefix_len > WAL_MAGIC.len() && prefix_len < bytes.len());
    assert_eq!(&bytes[..WAL_MAGIC.len()], WAL_MAGIC.as_slice());
    assert_ne!(empty_root, prefix_root, "the first record changes the root");
    assert_ne!(prefix_root, full_root, "the last record changes the root");
    assert_eq!(prefix_count, empty_count + 1);
    assert_eq!(full_count, prefix_count + 1);
    let record_len = bytes.len() - prefix_len;
    assert!(
        record_len > 16,
        "the last record is {record_len} bytes, too small to sweep"
    );

    // `full_intact`: the damaged copy still begins with the whole good log.
    // `prefix_intact`: it still begins with every record before the last one.
    let open_copy = |damaged: &[u8], label: &str| {
        fs::write(&case, damaged).unwrap();
        let full_intact = damaged.len() >= bytes.len() && damaged[..bytes.len()] == bytes[..];
        let prefix_intact =
            damaged.len() >= prefix_len && damaged[..prefix_len] == bytes[..prefix_len];
        match PersistentLedger::open(&case) {
            Ok(opened) => {
                let root = opened.state_merkle_root();
                let count = opened.record_count();
                drop(opened);
                let len = fs::metadata(&case).unwrap().len();
                if full_intact {
                    assert_eq!(root, full_root, "{label}: intact records changed state");
                    assert_eq!(count, full_count, "{label}");
                    assert_eq!(
                        len,
                        bytes.len() as u64,
                        "{label}: bytes after the good log were kept"
                    );
                } else if prefix_intact {
                    assert_eq!(
                        root, prefix_root,
                        "{label}: damaged tail produced a different state root"
                    );
                    assert_eq!(
                        count, prefix_count,
                        "{label}: damaged tail was accepted as a record"
                    );
                    assert_eq!(
                        len, prefix_len as u64,
                        "{label}: damaged tail was kept in the log"
                    );
                } else {
                    panic!(
                        "{label}: opened without an intact good prefix (count {count}, root {root:?})"
                    );
                }
            }
            Err(err) => {
                let valid_log = damaged == bytes.as_slice() || damaged == &bytes[..prefix_len];
                assert!(!valid_log, "{label}: a valid log was refused: {err}");
                assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{label}: {err}");
                assert_eq!(
                    fs::read(&case).unwrap(),
                    damaged,
                    "{label}: a refused file was modified"
                );
            }
        }
    };

    open_copy(&bytes, "intact log");

    let mut cases = 0usize;
    for off in prefix_len..bytes.len() {
        let label = format!("truncate at {off}");
        open_copy(&bytes[..off], &label);

        let mut flipped = bytes.clone();
        flipped[off] ^= 1;
        let label = format!("bit flipped at {off}");
        open_copy(&flipped, &label);

        let mut zeroed = bytes.clone();
        zeroed[off..].fill(0);
        let label = format!("zero-filled from {off}");
        open_copy(&zeroed, &label);
        cases += 3;
    }
    assert_eq!(
        cases,
        record_len * 3,
        "every tail byte was truncated, flipped, and zero-filled"
    );

    let mut sector_after = bytes.clone();
    sector_after.resize(bytes.len() + SCRUB_SECTOR_BYTES, 0);
    open_copy(&sector_after, "pre-zeroed sector appended after the log");

    let mut sector_instead = bytes[..prefix_len].to_vec();
    sector_instead.resize(prefix_len + SCRUB_SECTOR_BYTES, 0);
    open_copy(
        &sector_instead,
        "pre-zeroed sector in place of the last record",
    );

    let mid = prefix_len + record_len / 2;
    let mut torn_sector = bytes[..mid].to_vec();
    let padded = torn_sector.len().div_ceil(SCRUB_SECTOR_BYTES) * SCRUB_SECTOR_BYTES;
    torn_sector.resize(padded, 0);
    open_copy(
        &torn_sector,
        "tail cut mid-record and zero-filled through the sector",
    );

    // The header is valid and the rest of the sector is `0x00`. That sector is where
    // the first record would sit. It must not validate.
    let mut header_sector = WAL_MAGIC.to_vec();
    header_sector.resize(WAL_MAGIC.len() + SCRUB_SECTOR_BYTES, 0);
    fs::write(&case, &header_sector).unwrap();
    match PersistentLedger::open(&case) {
        Ok(opened) => {
            let root = opened.state_merkle_root();
            let count = opened.record_count();
            drop(opened);
            assert_eq!(
                root, empty_root,
                "a pre-zeroed sector after the header validated as a record"
            );
            assert_eq!(
                count, empty_count,
                "a pre-zeroed sector after the header validated as a record"
            );
            assert_eq!(fs::read(&case).unwrap(), WAL_MAGIC);
        }
        Err(err) => {
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
            assert_eq!(fs::read(&case).unwrap(), header_sector);
        }
    }

    for (label, damaged) in [
        ("all-zero sector", vec![0u8; SCRUB_SECTOR_BYTES]),
        (
            "all-zero file the length of the log",
            vec![0u8; bytes.len()],
        ),
        ("all-zero file shorter than the header", vec![0u8; 4]),
    ] {
        fs::write(&case, &damaged).unwrap();
        match PersistentLedger::open(&case) {
            Ok(opened) => panic!(
                "{label}: all-zero file opened, root {:?} count {}",
                opened.state_merkle_root(),
                opened.record_count()
            ),
            Err(err) => {
                assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{label}: {err}");
                assert!(err.to_string().contains("magic"), "{label}: {err}");
                assert_eq!(fs::read(&case).unwrap(), damaged, "{label}");
            }
        }
    }

    assert_eq!(
        fs::read(&wal).unwrap(),
        bytes,
        "damage was applied to the good log"
    );
}
