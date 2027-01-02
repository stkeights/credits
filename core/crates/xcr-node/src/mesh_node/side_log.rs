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

//! A small file of checksummed records beside the WAL, for what a node keeps for itself and
//! not for consensus: the receipts of contract operations it ran (`contract_receipts.bin`) and
//! the certified payments it re-serves to peers (`certified_commits.bin`). Nothing here is
//! part of the state; losing a file costs a client a lookup or a peer a resend, never money.
//!
//! Each record is its length (4 bytes), its body and the first 16 bytes of a domain-separated
//! hash of the body. Opening the file reads records until the first torn or corrupt one, drops
//! the rest and rewrites the file. Records are written as they come; a rewrite (to drop records
//! no longer needed) goes to a temporary file that then replaces the old one.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - Pure frozen `SideLog` record framing and checksum validation delegate to
//!   `xcr_state::disk_formats`; local filesystem I/O and durable rewrite orchestration remain here.

use super::*;
use xcr_state::disk_formats::{
    SIDE_LOG_MAX_RECORD_BYTES, decode_side_log_bytes, encode_side_log_file,
    encode_side_log_frame_into,
};

/// An append-only file of records.
pub(super) struct SideLog {
    path: PathBuf,
    magic: [u8; 8],
    domain: &'static str,
    /// Records in the file now, live or not: the owner rewrites the file when too many of them
    /// are no longer needed.
    pub(super) records: usize,
}

impl SideLog {
    /// Opens the file at `path` and reads its records, in the order they were written.
    /// A missing file is an empty log. Any other read error is returned and the file is left
    /// alone — never rewritten as empty from a permission or I/O failure.
    pub(super) fn open(
        path: PathBuf,
        magic: [u8; 8],
        domain: &'static str,
    ) -> io::Result<(Self, Vec<Vec<u8>>)> {
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        let (raw_bodies, kept) = decode_side_log_bytes(&bytes, magic, domain);
        let bodies: Vec<Vec<u8>> = raw_bodies.into_iter().map(|b| b.to_vec()).collect();
        let mut log = Self {
            path,
            magic,
            domain,
            records: bodies.len(),
        };
        if kept != bytes.len() {
            // A torn or corrupt tail, or a file of another kind: keep what was read.
            log.rewrite(bodies.iter().map(Vec::as_slice));
        }
        Ok((log, bodies))
    }

    /// Adds a record. A write that fails is dropped: the record is only lost on restart.
    pub(super) fn append(&mut self, body: &[u8]) {
        if body.len() > SIDE_LOG_MAX_RECORD_BYTES {
            return;
        }
        let mut out = Vec::with_capacity(body.len() + 28);
        let written = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut file| {
                if file.metadata()?.len() == 0 {
                    out.extend_from_slice(&self.magic);
                }
                encode_side_log_frame_into(self.domain, body, &mut out)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.message()))?;
                file.write_all(&out)
            });
        if written.is_ok() {
            self.records += 1;
        }
    }

    /// Replaces the file with these records.
    pub(super) fn rewrite<'a>(&mut self, bodies: impl Iterator<Item = &'a [u8]>) {
        let kept: Vec<&'a [u8]> = bodies
            .filter(|b| b.len() <= SIDE_LOG_MAX_RECORD_BYTES)
            .collect();
        let out = encode_side_log_file(self.magic, self.domain, kept.iter().copied());
        if xcr_durable_fs::replace_file_durably(&self.path, &out).is_ok() {
            self.records = kept.len();
        }
    }
}
