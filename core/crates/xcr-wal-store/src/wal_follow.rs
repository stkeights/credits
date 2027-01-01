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

//! **Following a node's log read-only**, for the shadow run of a new release
//! (`docs/UPGRADES.md` §12 item 2).
//!
//! A [`WalFollower`] replays another process's write-ahead log into a ledger of its own, then
//! picks up each record the node appends, without ever writing to the file. It reads only whole
//! frames whose check value verifies, so a frame still being written is read on a later poll.
//! When the node rewrites its log as a checkpoint (`compact_checkpoint`) or imports a snapshot,
//! the file is replaced: the follower notices that the last frame it read is no longer where it
//! was, and replays the new file from the start.

use std::fs::File;
use std::io::{self, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::wal_frame_io::{MAX_WAL_PAYLOAD_LEN, read_exact_or_torn, record_checksum_16};
use crate::wal_record::{WAL_MAGIC, WalRecord};
use xcr_state::disk_formats::{WAL_FRAME_CHECKSUM_LEN, WAL_FRAME_HEADER_LEN, WAL_FRAME_OVERHEAD};
use xcr_state::ledger_state::LedgerState;

/// Maximum WAL records applied in one [`WalFollower::poll`] call so catch-up cannot starve
/// heartbeats or stall callers indefinitely (`WAL Audit H-2`).
pub const MAX_RECORDS_PER_POLL: usize = 10_000;
/// Backlog byte threshold above which [`WalFollower`] switches to bulk catch-up mode
/// (`update_tree = false` + single `recompute_state_tree()`).
const BULK_CATCHUP_BYTES: u64 = 4 * 1024;

/// What one [`WalFollower::poll`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FollowPoll {
    /// The log had been replaced, so the ledger was emptied and replayed from the start.
    pub restarted: bool,
    /// Records applied in this poll.
    pub applied: u64,
}

/// A read-only follower of the write-ahead log at a path (see the module docs).
pub struct WalFollower {
    path: PathBuf,
    state: LedgerState,
    legacy_supply_floor_bps: u16,
    legacy_supply_floor_from_epoch: u64,
    /// The end of the last whole frame read.
    offset: u64,
    next_seq: u64,
    /// The check value of the last frame read, which ends at `offset`.
    last_checksum: Option<[u8; WAL_FRAME_CHECKSUM_LEN]>,
}

impl WalFollower {
    /// A follower of the log at `path` that has read nothing yet.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self::with_legacy_supply_floor(path, 0, 0)
    }

    /// Like [`Self::new`], enforcing `legacy_supply_floor_bps` from
    /// `legacy_supply_floor_from_epoch` onward identically to
    /// [`crate::PersistentLedger::open_with_legacy_supply_floor`] (`13 M-04`).
    pub fn with_legacy_supply_floor(
        path: impl AsRef<Path>,
        legacy_supply_floor_bps: u16,
        legacy_supply_floor_from_epoch: u64,
    ) -> Self {
        let mut state = LedgerState::new();
        state.legacy_supply_floor_bps = legacy_supply_floor_bps;
        state.legacy_supply_floor_from_epoch = legacy_supply_floor_from_epoch;
        Self {
            path: path.as_ref().to_path_buf(),
            state,
            legacy_supply_floor_bps,
            legacy_supply_floor_from_epoch,
            offset: 0,
            next_seq: 1,
            last_checksum: None,
        }
    }

    /// The ledger as the records read so far leave it.
    pub fn state(&self) -> &LedgerState {
        &self.state
    }

    fn restart(&mut self) {
        self.state = LedgerState::new();
        self.state.legacy_supply_floor_bps = self.legacy_supply_floor_bps;
        self.state.legacy_supply_floor_from_epoch = self.legacy_supply_floor_from_epoch;
        self.offset = 0;
        self.next_seq = 1;
        self.last_checksum = None;
    }

    /// `true` when the frame read last is still where it was: the file was only appended to.
    fn same_file(&self, file: &mut File, len: u64) -> io::Result<bool> {
        let Some(checksum) = self.last_checksum else {
            return Ok(true);
        };
        let Some(check_start) = self.offset.checked_sub(WAL_FRAME_CHECKSUM_LEN as u64) else {
            return Ok(false);
        };
        if len < self.offset {
            return Ok(false);
        }
        let mut found = [0u8; WAL_FRAME_CHECKSUM_LEN];
        file.seek(SeekFrom::Start(check_start))?;
        Ok(read_exact_or_torn(file, &mut found)? && found == checksum)
    }

    /// Reads up to [`MAX_RECORDS_PER_POLL`] whole frames past what was read before, and applies
    /// each record to the ledger (`WAL Audit H-2`, `M-3`). `before_apply` sees each record and the
    /// ledger just before the record is applied; an error from it stops the poll and is returned.
    ///
    /// During bulk catch-up (restarted log or backlog > 4 KiB), records apply with
    /// `update_tree = false` and coalesce state-tree recomputation into a single
    /// `recompute_state_tree()` before any [`WalRecord::OpenSeal`] checkpoint and at poll exit.
    ///
    /// # Errors
    ///
    /// An I/O error, a bad header, a frame that verifies but that this build cannot decode
    /// ([`io::ErrorKind::InvalidData`]), or an error from `before_apply`.
    pub fn poll(
        &mut self,
        before_apply: impl FnMut(u64, &WalRecord, &LedgerState) -> io::Result<()>,
    ) -> io::Result<FollowPoll> {
        self.poll_bounded(MAX_RECORDS_PER_POLL, before_apply)
    }

    /// Like [`Self::poll`], applying at most `max_records` frames in this call (`WAL Audit H-2`).
    pub fn poll_bounded(
        &mut self,
        max_records: usize,
        mut before_apply: impl FnMut(u64, &WalRecord, &LedgerState) -> io::Result<()>,
    ) -> io::Result<FollowPoll> {
        let mut out = FollowPoll::default();
        if max_records == 0 {
            return Ok(out);
        }
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        let len = file.metadata()?.len();
        if !self.same_file(&mut file, len)? {
            self.restart();
            out.restarted = true;
        }
        if self.offset == 0 {
            if len < WAL_MAGIC.len() as u64 {
                return Ok(out);
            }
            let mut magic = [0u8; 8];
            file.seek(SeekFrom::Start(0))?;
            if !read_exact_or_torn(&mut file, &mut magic)? || magic != WAL_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid XCRWAL02 header magic",
                ));
            }
            self.offset = WAL_MAGIC.len() as u64;
        }
        let bulk_catchup = out.restarted || len.saturating_sub(self.offset) > BULK_CATCHUP_BYTES;
        let update_tree = !bulk_catchup;
        let mut tree_dirty = false;

        file.seek(SeekFrom::Start(self.offset))?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut hdr = [0u8; WAL_FRAME_HEADER_LEN];
        let mut checksum = [0u8; WAL_FRAME_CHECKSUM_LEN];
        let mut payload = Vec::with_capacity(512);
        let min_frame = WAL_FRAME_OVERHEAD as u64;
        let max_records_u64 = max_records as u64;

        let loop_res: io::Result<()> = (|| {
            while out.applied < max_records_u64
                && self
                    .offset
                    .checked_add(min_frame)
                    .is_some_and(|min_end| min_end <= len)
            {
                if !read_exact_or_torn(&mut reader, &mut hdr)? {
                    break;
                }
                let seq = u64::from_le_bytes(hdr[0..8].try_into().unwrap_or([0; 8]));
                let payload_len =
                    u32::from_le_bytes(hdr[8..12].try_into().unwrap_or([0; 4])) as usize;
                let tag = hdr[12];
                let Some(frame_end) = self
                    .offset
                    .checked_add(min_frame)
                    .and_then(|v| v.checked_add(payload_len as u64))
                else {
                    break;
                };
                if payload_len > MAX_WAL_PAYLOAD_LEN || frame_end > len {
                    break;
                }
                payload.resize(payload_len, 0);
                if !read_exact_or_torn(&mut reader, &mut payload)?
                    || !read_exact_or_torn(&mut reader, &mut checksum)?
                    || checksum != record_checksum_16(seq, tag, &payload)
                {
                    // Not whole yet, or being written: read again on the next poll.
                    break;
                }
                let Some(record) = WalRecord::decode(tag, &payload) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "WAL {} record seq {seq} (tag {tag}) cannot be read by this build",
                            self.path.display()
                        ),
                    ));
                };
                if seq != self.next_seq {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "WAL {} sequence gap: expected seq {}, found {seq}",
                            self.path.display(),
                            self.next_seq
                        ),
                    ));
                }
                let next_seq = seq.checked_add(1).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "WAL sequence number overflow")
                })?;
                if matches!(record, WalRecord::OpenSeal { .. }) && tree_dirty {
                    // Flush deferred Merkle tree updates before `before_apply` inspects the root
                    // at a seal checkpoint (e.g. shadow-replay).
                    self.state.recompute_state_tree();
                    tree_dirty = false;
                }
                if matches!(record, WalRecord::SnapshotPqPool { .. }) {
                    before_apply(seq, &record, &self.state)?;
                    if !self.state.apply_snapshot_record(record, update_tree) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "WAL {} record seq {seq}: snapshot pool record was rejected",
                                self.path.display()
                            ),
                        ));
                    }
                } else {
                    self.state.check_pq_pool_record(&record).map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("WAL {} record seq {seq}: {e}", self.path.display()),
                        )
                    })?;
                    self.state
                        .refuse_epoch_settlement(&record)
                        .and_then(|()| self.state.refuse_unburnable_record(&record))
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("WAL {} record seq {seq}: {e}", self.path.display()),
                            )
                        })?;
                    before_apply(seq, &record, &self.state)?;
                    self.state.apply_in_memory(record, update_tree);
                }
                if !update_tree {
                    tree_dirty = true;
                }
                self.offset = frame_end;
                self.next_seq = next_seq;
                self.last_checksum = Some(checksum);
                out.applied = out.applied.saturating_add(1);
            }
            Ok(())
        })();

        if tree_dirty {
            self.state.recompute_state_tree();
        }
        loop_res?;
        Ok(out)
    }

    /// The sequence number the next record is expected to carry.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::PersistentLedger;
    use xcr_primitives::{Amount, EpochId};

    fn settle(epoch: u64, minted: u64) -> WalRecord {
        WalRecord::RecordEpochSettlement {
            epoch: EpochId(epoch),
            minted_emission: Amount::from_bits(u128::from(minted)),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        }
    }

    #[test]
    fn a_follower_reaches_the_same_state_as_the_node_and_survives_a_compaction() {
        let dir = std::env::temp_dir().join(format!("xcr_wal_follow_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("credit.wal");
        let mut node = PersistentLedger::open(&path).unwrap();
        let mut follower = WalFollower::new(&path);

        node.append(settle(1, 100)).unwrap();
        node.append(WalRecord::OpenSeal {
            epoch: EpochId(1),
            time_unix: 60,
        })
        .unwrap();
        let mut seen = Vec::new();
        let first = follower
            .poll(|seq, r, _| {
                seen.push((seq, matches!(r, WalRecord::OpenSeal { .. })));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            first,
            FollowPoll {
                restarted: false,
                applied: 2
            }
        );
        assert_eq!(seen, vec![(1, false), (2, true)]);
        assert_eq!(
            follower.state().state_merkle_root(),
            node.state_merkle_root()
        );
        assert_eq!(follower.state().circulating_supply, node.circulating_supply);

        // Nothing new: nothing read.
        assert_eq!(follower.poll(|_, _, _| Ok(())).unwrap().applied, 0);

        // A record appended later is picked up.
        node.append(settle(2, 50)).unwrap();
        assert_eq!(follower.poll(|_, _, _| Ok(())).unwrap().applied, 1);
        assert_eq!(follower.state().circulating_supply.bits(), 150);

        // The node rewrites its log: the follower replays the new file from the start.
        node.compact_checkpoint().unwrap();
        node.append(settle(3, 25)).unwrap();
        let after = follower.poll(|_, _, _| Ok(())).unwrap();
        assert!(after.restarted);
        assert_eq!(follower.state().circulating_supply, node.circulating_supply);
        assert_eq!(
            follower.state().state_merkle_root(),
            node.state_merkle_root()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bulk_catchup_and_bounded_poll_preserve_exact_roots_across_seals_h2() {
        let dir = std::env::temp_dir().join(format!("xcr_wal_follow_bulk_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("credit.wal");
        let mut node = PersistentLedger::open(&path).unwrap();

        // Append > 4 KiB of WAL records interleaved with `OpenSeal` checkpoints so bulk catch-up
        // (`update_tree = false` + deferred `recompute_state_tree()`) activates.
        let mut expected_seal_roots = Vec::new();
        for e in 1..=90u64 {
            node.append_nosync(settle(e, 10)).unwrap();
            if e % 30 == 0 {
                expected_seal_roots.push((e, node.state_merkle_root()));
                node.append_nosync(WalRecord::OpenSeal {
                    epoch: EpochId(e),
                    time_unix: e * 60,
                })
                .unwrap();
            }
        }
        node.flush_wal().unwrap();

        let mut follower = WalFollower::new(&path);
        let mut observed_seal_roots = Vec::new();
        let mut polls = 0usize;
        let mut total_applied = 0u64;
        loop {
            let step = follower
                .poll_bounded(25, |_seq, rec, state| {
                    if let WalRecord::OpenSeal { epoch, .. } = rec {
                        observed_seal_roots.push((epoch.0, state.state_merkle_root()));
                    }
                    Ok(())
                })
                .unwrap();
            if step.applied == 0 {
                break;
            }
            assert!(step.applied <= 25, "bounded poll exceeded cap");
            total_applied += step.applied;
            polls += 1;
        }
        assert!(
            polls >= 4,
            "expected bounded multi-poll catch-up, got {polls}"
        );
        assert_eq!(total_applied, 93);
        assert_eq!(observed_seal_roots, expected_seal_roots);
        assert_eq!(
            follower.state().state_merkle_root(),
            node.state_merkle_root()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
