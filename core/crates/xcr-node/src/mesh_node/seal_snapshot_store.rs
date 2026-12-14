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

const SNAPSHOT_DIR: &str = "seal_snapshots";
const SNAPSHOT_MAGIC: [u8; 8] = *b"XCRSSN01";
const SNAPSHOT_MAGIC_V2: [u8; 8] = *b"XCRSSN02";
const SNAPSHOT_CHECK_TAG: &str = "XCR.NODE.SEAL_SNAPSHOT_FILE.V1";

fn snapshot_path(dir: &Path, epoch: EpochId) -> PathBuf {
    dir.join(format!("{}.bin", epoch.0))
}

/// `snapshot` as its file's bytes. V1 (`Bits256`) keeps the exact `XCRSSN01` layout; wide
/// commitments (`V2_384`/`V3_512`) write self-identifying `XCRSSN02` frames.
pub(super) fn encode_snapshot(snapshot: &SealSnapshot) -> Vec<u8> {
    let items_len: usize = snapshot.items().iter().map(SyncItem::framed_len).sum();
    let mut out = match snapshot.commitment {
        xcr_primitives::StateCommitment::V1_256(root) => {
            let mut out = Vec::with_capacity(8 + 8 + 32 + 4 + items_len + 32);
            out.extend_from_slice(&SNAPSHOT_MAGIC);
            out.extend_from_slice(&snapshot.epoch.0.to_le_bytes());
            out.extend_from_slice(root.as_bytes());
            out
        }
        wide => {
            let sc_bytes = wide.to_bytes();
            let mut out = Vec::with_capacity(8 + 8 + 1 + sc_bytes.len() + 4 + items_len + 32);
            out.extend_from_slice(&SNAPSHOT_MAGIC_V2);
            out.extend_from_slice(&snapshot.epoch.0.to_le_bytes());
            out.push(sc_bytes.len() as u8);
            out.extend_from_slice(&sc_bytes);
            out
        }
    };
    out.extend_from_slice(&(snapshot.items().len() as u32).to_le_bytes());
    for item in snapshot.items().iter() {
        item.encode_framed(&mut out);
    }
    let check = domain_hash(SNAPSHOT_CHECK_TAG, &[&out]);
    out.extend_from_slice(check.as_bytes());
    out
}

/// The snapshot in a file's `bytes`, if they are whole and check.
pub(super) fn decode_snapshot(bytes: &[u8]) -> Option<SealSnapshot> {
    let body_len = bytes.len().checked_sub(32)?;
    let (body, check) = bytes.split_at(body_len);
    let magic = body.get(..8)?;
    if (magic != SNAPSHOT_MAGIC && magic != SNAPSHOT_MAGIC_V2)
        || domain_hash(SNAPSHOT_CHECK_TAG, &[body]).as_bytes() != check
    {
        return None;
    }
    let epoch = EpochId(u64::from_le_bytes(body.get(8..16)?.try_into().ok()?));
    let (commitment, mut pos) = if magic == SNAPSHOT_MAGIC {
        let root = Hash32::from_bytes(body.get(16..48)?.try_into().ok()?);
        (xcr_primitives::StateCommitment::v1(root), 48usize)
    } else {
        let sc_len = usize::from(*body.get(16)?);
        let sc_end = 17usize.checked_add(sc_len)?;
        let sc = xcr_primitives::StateCommitment::from_bytes(body.get(17..sc_end)?)?;
        (sc, sc_end)
    };
    let count = u32::from_le_bytes(body.get(pos..pos.checked_add(4)?)?.try_into().ok()?) as usize;
    pos += 4;
    // Each framed item takes at least its frame header, which bounds the count.
    let mut items = Vec::with_capacity(count.min(body.len() / 5));
    for _ in 0..count {
        items.push(SyncItem::decode_framed(body, &mut pos)?);
    }
    (pos == body.len()).then(|| {
        SealSnapshot::from_materialized_commitment(epoch, commitment, Arc::new(items))
    })
}

/// The newest snapshots kept in `data_dir` that were taken before `active_epoch`, oldest
/// first, at most [`SEAL_SNAPSHOTS_KEPT`]. A snapshot taken at or after the epoch the node
/// resumes in belongs to a seal the ledger never recorded, and is not loaded.
pub(super) fn load_seal_snapshots(
    data_dir: &Path,
    active_epoch: EpochId,
) -> VecDeque<SealSnapshot> {
    let dir = data_dir.join(SNAPSHOT_DIR);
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
        let dir = data_dir.join(SNAPSHOT_DIR);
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

    /// Writes `snapshot` (just pinned) and removes the files of snapshots no longer in `kept`.
    pub(super) fn save(&self, snapshot: &SealSnapshot, kept: &VecDeque<SealSnapshot>) {
        // Materialize once on the node thread so the writer encodes a stable Vec; CoW sets stay
        // shared until that expansion.
        self.send(SnapshotWrite {
            write: Some(SealSnapshot::from_materialized_commitment(
                snapshot.epoch,
                snapshot.commitment,
                snapshot.items(),
            )),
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
