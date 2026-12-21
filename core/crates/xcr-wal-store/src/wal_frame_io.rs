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

//! The log file's frame around each record: writing a frame, reading one back, and telling a
//! torn write from damage. Frozen pure frame encoding/decoding lives in `xcr_state::disk_formats`
//! and record schemas live in `xcr_state`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: On-disk `credit.wal` frame header, checksum, and torn-write
//!   layout must stay backwards-readable so existing node logs replay cleanly across upgrades.

use std::convert::Infallible;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::wal_record::WalRecord;
use xcr_state::disk_formats::{DiskFormatError, encode_wal_record_frame_into};
use xcr_state::{WalFrameStreamVerifier, WalStreamError, WalStreamSummary};

pub use xcr_state::wal_header::*;

/// Fixed streaming read buffer size (`64 KiB`) used by [`verify_wal_file_streaming`] so
/// verifying multi-GB `XCRWAL02` files uses strictly `O(1)` RAM.
const WAL_STREAM_VERIFY_CHUNK_BYTES: usize = 64 * 1024;

/// Opens `path` read-only without following symbolic links or Windows reparse points, refusing
/// non-regular files and Unix TOCTOU symlink swaps.
fn open_wal_read_nofollow(path: &Path) -> io::Result<File> {
    let pre_meta = fs::symlink_metadata(path)?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to verify WAL through symbolic link or non-regular file {}",
                path.display()
            ),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = 0i32;
        if let Some(nofollow) = xcr_secrets::owner_only::unix_o_nofollow() {
            flags |= nofollow;
        }
        if let Some(nonblock) = xcr_secrets::owner_only::unix_o_nonblock() {
            flags |= nonblock;
        }
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000): refuse following symlinks/junctions.
        opts.custom_flags(0x0020_0000);
    }
    let file = opts.open(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("WAL path {} is not a regular file", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let seen = fs::symlink_metadata(path)?;
        if seen.file_type().is_symlink() || (opened.dev(), opened.ino()) != (seen.dev(), seen.ino())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "WAL path {} changed or became a symlink while opening",
                    path.display()
                ),
            ));
        }
    }
    Ok(file)
}

fn map_wal_stream_error(path: &Path, err: WalStreamError<Infallible>) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("WAL {}: {err}", path.display()),
    )
}

/// Streams and cryptographically verifies an `XCRWAL02` file from byte 0 to EOF in fixed
/// `64 KiB` chunks through [`xcr_state::WalFrameStreamVerifier`] (`O(1)` memory, zero full-file
/// RAM load), returning both the verified [`WalStreamSummary`] and the exact SHA-256 digest of
/// every verified byte on disk (`S3-03`).
///
/// Refuses symbolic links / non-regular files, invalid headers, torn trailing frames, sequence
/// gaps, retired or unknown tags, undecodable payloads, and mid-file MAC/length corruption.
pub fn verify_wal_file_streaming_with_digest(
    path: &Path,
) -> io::Result<(WalStreamSummary, [u8; 32])> {
    let mut file = open_wal_read_nofollow(path)?;
    let mut verifier = WalFrameStreamVerifier::new();
    let mut hasher = xcr_crypto::Sha256::new();
    let mut chunk = vec![0u8; WAL_STREAM_VERIFY_CHUNK_BYTES];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&chunk[..n]);
                verifier
                    .feed::<Infallible>(&chunk[..n], |_offset, _seq, _tag, _rec| Ok(()))
                    .map_err(|err| map_wal_stream_error(path, err))?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let summary = verifier
        .finish::<Infallible>()
        .map_err(|err| map_wal_stream_error(path, err))?;
    Ok((summary, hasher.finalize()))
}

/// Streams and cryptographically verifies an `XCRWAL02` file from byte 0 to EOF in fixed
/// `64 KiB` chunks through [`xcr_state::WalFrameStreamVerifier`] (`O(1)` memory, zero full-file
/// RAM load).
///
/// Refuses symbolic links / non-regular files, invalid headers, torn trailing frames, sequence
/// gaps, retired or unknown tags, undecodable payloads, and mid-file MAC/length corruption.
pub fn verify_wal_file_streaming(path: &Path) -> io::Result<WalStreamSummary> {
    verify_wal_file_streaming_with_digest(path).map(|(summary, _)| summary)
}

pub(crate) fn read_exact_or_torn(reader: &mut impl Read, mut dst: &mut [u8]) -> io::Result<bool> {
    while !dst.is_empty() {
        match reader.read(dst) {
            Ok(0) => return Ok(false),
            Ok(n) => dst = &mut dst[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// The error for a WAL frame whose checksum verifies but which this build cannot decode. Such a frame
/// was written whole, so it is never treated as a torn tail.
pub(crate) fn undecodable_wal_frame(wal_path: &Path, offset: u64, seq: u64, tag: u8) -> io::Error {
    let msg = if is_retired_wal_tag(tag) {
        format!(
            "WAL {} holds a record of a retired kind (seq {seq}, tag {tag}, byte offset {offset}): \
             the original RingCT shielded pool, which this version of Credits no longer has. The \
             practice network restarted without it, so this node's data folder must be reset: \
             validators run `XCR_RESET=1 scripts/redeploy-testnet-node.sh`; on other nodes, move \
             the data folder aside and start again. The file has been left untouched",
            wal_path.display()
        )
    } else if is_known_wal_tag(tag) {
        format!(
            "WAL {} holds an intact record (seq {seq}, tag {tag}, byte offset {offset}) whose \
             MAC verifies but whose payload does not decode; the file has been left untouched. \
             It may have been written by a newer version of Credits that changed this record, \
             in which case upgrade this node; otherwise the WAL is damaged",
            wal_path.display()
        )
    } else {
        format!(
            "WAL {} holds a record with unknown tag {tag} (seq {seq}, byte offset {offset}): it \
             was written by a newer version of Credits. Upgrade this node to that version or \
             later; the file has been left untouched",
            wal_path.display()
        )
    };
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub(crate) fn write_buffered_frame<W: Write>(
    writer: &mut W,
    buf: &mut Vec<u8>,
    seq: u64,
    rec: &WalRecord,
) -> io::Result<()> {
    buf.clear();
    rec.encode_frame_into(seq, buf)?;
    writer.write_all(buf)
}

/// Writing a record as a log frame.
pub trait WalFrame {
    /// Appends the record's WAL frame (sequence number, length, tag, payload, checksum) to `buf`.
    ///
    /// A frame is only ever written if this build can read it back: the payload must be within
    /// the size replay accepts and must decode to this same record. Otherwise nothing is
    /// appended and the error names the record. Without this check a record with, say, a text
    /// longer than its field allows would be written with a valid checksum and then stop the node at
    /// its next start as an intact record that does not decode, and a payload over the size
    /// limit would be taken for a torn tail and cut off together with everything after it.
    fn encode_frame_into(&self, seq: u64, buf: &mut Vec<u8>) -> io::Result<()>;
}

impl WalFrame for WalRecord {
    fn encode_frame_into(&self, seq: u64, buf: &mut Vec<u8>) -> io::Result<()> {
        encode_wal_record_frame_into(self, seq, buf).map_err(|err| match err {
            DiskFormatError::InvalidInput(why) => io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to write WAL record seq {seq}: {why}; nothing was written"),
            ),
            DiskFormatError::InvalidData(why) => io::Error::new(io::ErrorKind::InvalidData, why),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::PersistentLedger;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xcr_crypto::{Keypair, SignatureScheme};
    use xcr_primitives::{AccountState, Amount, EpochId};

    static DIR_COUNTER: AtomicUsize = AtomicUsize::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "xcr_wal_stream_verify_{tag}_{}_{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn verify_wal_file_streaming_accepts_clean_multi_chunk_wal_and_rejects_torn_and_mid_file_damage()
     {
        let dir = TempDir::new("stream");
        let wal = dir.0.join("credit.wal");

        // 1. Clean empty WAL (header only) verifies with 0 records and valid_end_offset == 8.
        {
            let _ledger = PersistentLedger::open(&wal).unwrap();
        }
        let empty = verify_wal_file_streaming(&wal).unwrap();
        assert_eq!(empty.verified_records, 0);
        assert_eq!(empty.valid_end_offset, 8);
        assert_eq!(empty.next_seq, 1);

        // 2. Write enough records to exceed 2× `WAL_STREAM_VERIFY_CHUNK_BYTES` (> 128 KiB) so
        //    frames straddle chunk boundaries!
        let expected_records = {
            let mut ledger = PersistentLedger::open(&wal).unwrap();
            for i in 0..800u32 {
                let mut seed = [0u8; 32];
                seed[..4].copy_from_slice(&i.to_le_bytes());
                let kp = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, seed);
                ledger
                    .append_nosync(WalRecord::UpsertAccount {
                        address: kp.address(),
                        public_key: kp.public_key(),
                        state: AccountState::new(
                            Amount::from_bits(u128::from(i) + 1),
                            Amount::ZERO,
                        ),
                    })
                    .unwrap();
            }
            ledger
                .append(WalRecord::OpenSeal {
                    epoch: EpochId(1),
                    time_unix: 1_798_761_660,
                })
                .unwrap();
            ledger.record_count() - 1
        };
        let clean_bytes = fs::read(&wal).unwrap();
        assert!(
            clean_bytes.len() > WAL_STREAM_VERIFY_CHUNK_BYTES,
            "expected multi-chunk WAL (> 64 KiB), got {} bytes",
            clean_bytes.len()
        );
        let summary = verify_wal_file_streaming(&wal).unwrap();
        assert_eq!(summary.verified_records, expected_records);
        assert_eq!(summary.valid_end_offset, clean_bytes.len() as u64);
        assert_eq!(summary.next_seq, expected_records + 1);

        // 3. Torn trailing frame (truncated last 5 bytes) MUST fail closed (`InvalidData`).
        let torn_path = dir.0.join("torn.wal");
        fs::write(&torn_path, &clean_bytes[..clean_bytes.len() - 5]).unwrap();
        let torn_err = verify_wal_file_streaming(&torn_path).unwrap_err();
        assert_eq!(torn_err.kind(), io::ErrorKind::InvalidData);
        assert!(
            torn_err.to_string().contains("torn trailing"),
            "unexpected torn error: {torn_err}"
        );

        // 4. Mid-file corruption (1-bit flip inside record #10) MUST fail closed (`InvalidData`).
        let mid_bad_path = dir.0.join("mid_bad.wal");
        let mut mid_bad = clean_bytes.clone();
        mid_bad[500] ^= 0x01;
        fs::write(&mid_bad_path, &mid_bad).unwrap();
        let mid_err = verify_wal_file_streaming(&mid_bad_path).unwrap_err();
        assert_eq!(mid_err.kind(), io::ErrorKind::InvalidData);
        assert!(
            mid_err.to_string().contains("checksum mismatch")
                || mid_err.to_string().contains("payload")
                || mid_err.to_string().contains("sequence"),
            "unexpected mid-file error: {mid_err}"
        );

        // 5. Invalid header magic MUST fail closed.
        let bad_magic_path = dir.0.join("bad_magic.wal");
        let mut bad_magic = clean_bytes;
        bad_magic[0] ^= 0xFF;
        fs::write(&bad_magic_path, &bad_magic).unwrap();
        let magic_err = verify_wal_file_streaming(&bad_magic_path).unwrap_err();
        assert_eq!(magic_err.kind(), io::ErrorKind::InvalidData);

        // 6. Directory (non-regular file) MUST be rejected with InvalidInput.
        let dir_err = verify_wal_file_streaming(&dir.0).unwrap_err();
        assert_eq!(dir_err.kind(), io::ErrorKind::InvalidInput);
    }
}
