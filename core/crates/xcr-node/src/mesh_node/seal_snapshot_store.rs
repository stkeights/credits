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

//! The snapshots a node serves joiners, kept on disk so that a restarted node serves at once.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `XCRSSN01`/`XCRSSN02`/`XCRSSN03` envelope framing and
//!   trailing domain-hash verification delegate to `xcr_state::disk_formats`; this module retains
//!   background writer thread and snapshot directory retention orchestration.
//!
//! A joiner adopts only a snapshot of the state right after a seal whose root the next seal's
//! certificate attests, so a node can serve only a snapshot it took right after applying a
//! seal: its ledger moves on with every payment, and could not rebuild that state later. Kept
//! in memory only, the snapshots were lost on every restart, and a restarted node served
//! nothing until it had applied two more seals; a network whose nodes all restarted (an
//! upgrade, a power cut) served no joiner for that long.
//!
//! Each snapshot is written once, by a background thread, to `seal_snapshots/<epoch>.bin`:
//! `magic (8) ‖ epoch (8) ‖ root (32) ‖ item count (4) ‖ framed items ‖ check (32)`, the check
//! being a domain hash of everything before it. A file that is torn or does not check is
//! ignored. On restart the node loads the newest ones taken before the epoch it resumes in;
//! it serves one only once its chain of seals holds the certificate that attests its root, as
//! for a snapshot taken in this run.

use super::snapshot_server::{SEAL_SNAPSHOTS_KEPT, SealSnapshot};
use super::*;
use xcr_state::disk_formats::{
    SEAL_SNAPSHOT_DIR, decode_seal_snapshot_envelope, encode_seal_snapshot_header_into,
    finalize_seal_snapshot_envelope,
};

fn snapshot_path(dir: &Path, epoch: EpochId) -> PathBuf {
    dir.join(format!("{}.bin", epoch.0))
}

/// `snapshot` as its file's bytes. V1 (`Bits256`) keeps the exact `XCRSSN01` layout; wide
/// commitments (`V2_384`/`V3_512`) write self-identifying `XCRSSN02` frames (or `XCRSSN03`
/// with `u64` item count above `u32::MAX`). Streams directly from CoW `head`/`spent_nullifiers`/
/// `mid`/`finalized_txs` without materializing a duplicate `Vec<SyncItem>` (`C-3`).
pub(super) fn encode_snapshot(snapshot: &SealSnapshot) -> Vec<u8> {
    let total_count = snapshot.item_count();
    let mut out = Vec::with_capacity(8 + 8 + 66 + 8 + 4_096);
    encode_seal_snapshot_header_into(snapshot.epoch, snapshot.commitment, total_count, &mut out);
    for item in snapshot.head.iter() {
        item.encode_framed(&mut out);
    }
    for &nf in snapshot.spent_nullifiers.iter() {
        SyncItem::SpentNullifier(nf).encode_framed(&mut out);
    }
    for item in snapshot.mid.iter() {
        item.encode_framed(&mut out);
    }
    for &tx in snapshot.finalized_txs.iter() {
        SyncItem::FinalizedTx(tx).encode_framed(&mut out);
    }
    finalize_seal_snapshot_envelope(&mut out);
    out
}

/// The snapshot in a file's `bytes`, if they are whole and check.
pub(super) fn decode_snapshot(bytes: &[u8]) -> Option<SealSnapshot> {
    let env = decode_seal_snapshot_envelope(bytes)?;
    let count = usize::try_from(env.item_count).ok()?;
    let body = env.framed_items;
    let mut pos = 0usize;
    // Each framed item takes at least its frame header, which bounds the count.
    let mut items = Vec::with_capacity(count.min(body.len() / 5));
    for _ in 0..count {
        items.push(SyncItem::decode_framed(body, &mut pos)?);
    }
    (pos == body.len()).then(|| {
        SealSnapshot::from_materialized_commitment(env.epoch, env.commitment, Arc::new(items))
    })
}

/// The newest snapshots kept in `data_dir` that were taken before `active_epoch`, oldest
/// first, at most [`SEAL_SNAPSHOTS_KEPT`]. A snapshot taken at or after the epoch the node
/// resumes in belongs to a seal the ledger never recorded, and is not loaded.
pub(super) fn load_seal_snapshots(
    data_dir: &Path,
    active_epoch: EpochId,
) -> VecDeque<SealSnapshot> {
    let dir = data_dir.join(SEAL_SNAPSHOT_DIR);
    let mut epochs: Vec<EpochId> = fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let name = entry.ok()?.file_name();
            let epoch = name.to_str()?.strip_suffix(".bin")?.parse::<u64>().ok()?;
            Some(EpochId(epoch))
        })
        .filter(|epoch| *epoch < active_epoch)
        .collect();
    epochs.sort();
    let mut kept = VecDeque::new();
    for epoch in epochs.into_iter().rev() {
        if kept.len() >= SEAL_SNAPSHOTS_KEPT {
            break;
        }
        if let Some(snapshot) = fs::read(snapshot_path(&dir, epoch))
            .ok()
            .and_then(|bytes| decode_snapshot(&bytes))
            .filter(|snapshot| snapshot.epoch == epoch)
        {
            kept.push_front(snapshot);
        }
    }
    kept
}

/// What the writer thread is asked to do: write a new snapshot (if any), then keep only the
/// files of these epochs.
struct SnapshotWrite {
    write: Option<SealSnapshot>,
    keep: Vec<EpochId>,
}

/// Puts the snapshots a node pins on disk, off the node's main loop: a snapshot holds the whole
/// ledger.
pub(super) struct SealSnapshotWriter {
    tx: Option<mpsc::Sender<SnapshotWrite>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl SealSnapshotWriter {
    pub(super) fn spawn(data_dir: &Path) -> io::Result<Self> {
        let dir = data_dir.join(SEAL_SNAPSHOT_DIR);
        let (tx, rx) = mpsc::channel::<SnapshotWrite>();
        let handle = thread::Builder::new()
            .name("xcr-seal-snapshots".to_owned())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    if let Some(snapshot) = &job.write
                        && let Err(e) = write_snapshot(&dir, snapshot)
                    {
                        eprintln!(
                            "[node] could not save the snapshot of epoch {}: {e}",
                            snapshot.epoch.0
                        );
                    }
                    drop_snapshots_except(&dir, &job.keep);
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
        })
    }

    /// Hands `snapshot` (just pinned) off to the background writer thread in `O(1)` via shallow
    /// CoW cloning so the main consensus thread NEVER runs `O(|State|)` snapshot materialization
    /// or serialization per seal (`C-3`), and removes files for snapshots no longer in `kept`.
    pub(super) fn save(&self, snapshot: &SealSnapshot, kept: &VecDeque<SealSnapshot>) {
        self.send(SnapshotWrite {
            write: Some(snapshot.clone_shallow()),
            keep: kept.iter().map(|s| s.epoch).collect(),
        });
    }

    /// Removes every snapshot file (the node adopted another state).
    pub(super) fn clear(&self) {
        self.send(SnapshotWrite {
            write: None,
            keep: Vec::new(),
        });
    }

    fn send(&self, job: SnapshotWrite) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(job);
        }
    }

    /// Waits for every queued write to reach the disk.
    pub(super) fn finish(&mut self) {
        self.tx = None;
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SealSnapshotWriter {
    fn drop(&mut self) {
        self.finish();
    }
}

fn write_snapshot(dir: &Path, snapshot: &SealSnapshot) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let path = snapshot_path(dir, snapshot.epoch);
    xcr_durable_fs::replace_file_durably(&path, &encode_snapshot(snapshot))
}

fn drop_snapshots_except(dir: &Path, keep: &[EpochId]) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let epoch = name
            .strip_suffix(".bin")
            .and_then(|e| e.parse::<u64>().ok())
            .map(EpochId);
        if epoch.is_none_or(|epoch| !keep.contains(&epoch)) {
            let _ = fs::remove_file(entry.path());
        }
    }
}
