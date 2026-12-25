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

//! The epoch state snapshot file: what a node saves so a restart resumes the same epoch.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `XCREPST1` `epoch_state.bin` envelope header/MAC framing
//!   delegates to `xcr_state::disk_formats`; this module retains background writer thread and
//!   atomic file replacement orchestration.

use super::*;
pub(super) use xcr_state::disk_formats::EPOCH_STATE_FILE;
use xcr_state::disk_formats::{
    EpochStateHeader, decode_epoch_state_envelope, encode_epoch_state_header_into,
    finalize_epoch_state_envelope,
};

/// The node state that the write-ahead log doesn't hold: the active epoch's seed and
/// committee, the Security Endurance Pool and the fees waiting for the next payout.
///
/// Without it a restarted node lost the endurance pool and the waiting fees, and, having
/// no committee, sealed the current epoch at once, issuing its reward early (a single node
/// could mint an extra epoch's issuance on every restart).
#[derive(Clone, Debug, PartialEq)]
pub(super) struct EpochStateSnapshot {
    pub(super) active_epoch: EpochId,
    pub(super) active_epoch_seed: Hash32,
    pub(super) endurance_balance: Amount,
    pub(super) unsettled_fee_bits: i128,
    pub(super) members: Vec<QuorumMember>,
    pub(super) bundles: Vec<HybridKeyBundle>,
}

impl EpochStateSnapshot {
    pub(super) fn capture(
        active_epoch: EpochId,
        active_epoch_seed: Hash32,
        endurance_pool: &SecurityEndurancePool,
        unsettled_fee_bits: i128,
        committee: &Option<QuorumCommittee>,
        validator_bundles: &BTreeMap<Address, HybridKeyBundle>,
    ) -> Self {
        let members: Vec<QuorumMember> = committee
            .as_ref()
            .filter(|c| c.epoch == active_epoch)
            .map(|c| c.members().to_vec())
            .unwrap_or_default();
        let bundles = members
            .iter()
            .filter_map(|m| validator_bundles.get(&m.address).cloned())
            .collect();
        Self {
            active_epoch,
            active_epoch_seed,
            endurance_balance: endurance_pool.balance,
            unsettled_fee_bits,
            members,
            bundles,
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + self.bundles.len() * 2_048);
        encode_epoch_state_header_into(
            &EpochStateHeader {
                active_epoch: self.active_epoch,
                active_epoch_seed: self.active_epoch_seed,
                endurance_balance: self.endurance_balance,
                unsettled_fee_bits: self.unsettled_fee_bits,
            },
            &mut out,
        );
        out.extend_from_slice(&(self.members.len() as u32).to_le_bytes());
        for m in &self.members {
            SyncItem::CommitteeMember {
                address: m.address,
                public_key: m.public_key,
                weight: m.weight,
            }
            .encode_into(&mut out);
        }
        out.extend_from_slice(&(self.bundles.len() as u32).to_le_bytes());
        for b in &self.bundles {
            SyncItem::ValidatorKeyBundle(b.clone()).encode_into(&mut out);
        }
        finalize_epoch_state_envelope(&mut out);
        out
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let (hdr, tail) = decode_epoch_state_envelope(bytes)?;
        let mut pos = 0usize;
        let member_count = u32::from_le_bytes(tail.get(pos..pos + 4)?.try_into().ok()?) as usize;
        pos += 4;
        if member_count > COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut members = Vec::with_capacity(member_count);
        for _ in 0..member_count {
            let SyncItem::CommitteeMember {
                address,
                public_key,
                weight,
            } = SyncItem::decode_from(tail, &mut pos)?
            else {
                return None;
            };
            members.push(QuorumMember {
                address,
                public_key,
                weight,
                wan_rtt_ms: 165,
            });
        }
        let bundle_count = u32::from_le_bytes(tail.get(pos..pos + 4)?.try_into().ok()?) as usize;
        pos += 4;
        if bundle_count > COMMITTEE_DECODE_BOUND {
            return None;
        }
        let mut bundles = Vec::with_capacity(bundle_count);
        for _ in 0..bundle_count {
            let SyncItem::ValidatorKeyBundle(b) = SyncItem::decode_from(tail, &mut pos)? else {
                return None;
            };
            bundles.push(b);
        }
        (pos == tail.len()).then_some(Self {
            active_epoch: hdr.active_epoch,
            active_epoch_seed: hdr.active_epoch_seed,
            endurance_balance: hdr.endurance_balance,
            unsettled_fee_bits: hdr.unsettled_fee_bits,
            members,
            bundles,
        })
    }
}

enum EpochStateWriteCmd {
    Async(EpochStateSnapshot),
    FlushSync(EpochStateSnapshot, mpsc::Sender<io::Result<()>>),
}

/// Writes epoch-state snapshots on a single serialized background thread, so async periodic saves
/// and synchronous seal/cutover/update flushes never race on `epoch_state.bin` (`Item 11`).
pub(super) struct EpochStateWriter {
    tx: Option<mpsc::Sender<EpochStateWriteCmd>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl EpochStateWriter {
    pub(super) fn spawn(data_dir: PathBuf) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel::<EpochStateWriteCmd>();
        let handle = thread::Builder::new()
            .name("xcr-epoch-state".to_owned())
            .spawn(move || {
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        EpochStateWriteCmd::Async(mut latest) => {
                            let mut sync_ack: Option<mpsc::Sender<io::Result<()>>> = None;
                            while let Ok(next) = rx.try_recv() {
                                match next {
                                    EpochStateWriteCmd::Async(newer) => latest = newer,
                                    EpochStateWriteCmd::FlushSync(newer, ack) => {
                                        latest = newer;
                                        sync_ack = Some(ack);
                                        break;
                                    }
                                }
                            }
                            let res = save_epoch_state(&data_dir, &latest);
                            if let Some(ack) = sync_ack {
                                let _ = ack.send(res);
                            } else if let Err(e) = res {
                                crate::logging::log_event(
                                    crate::logging::LogLevel::Error,
                                    "node",
                                    &format!("could not save epoch state: {e}"),
                                );
                            }
                        }
                        EpochStateWriteCmd::FlushSync(state, ack) => {
                            let _ = ack.send(save_epoch_state(&data_dir, &state));
                        }
                    }
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
        })
    }

    pub(super) fn save(&self, state: EpochStateSnapshot) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(EpochStateWriteCmd::Async(state));
        }
    }

    /// Writes `state` durably through the single serialized writer thread and waits for the
    /// `fsync`ed atomic rename result before returning (`Item 11`).
    pub(super) fn flush_sync(&self, state: EpochStateSnapshot) -> io::Result<()> {
        let Some(tx) = &self.tx else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "epoch state writer stopped",
            ));
        };
        let (ack_tx, ack_rx) = mpsc::channel();
        tx.send(EpochStateWriteCmd::FlushSync(state, ack_tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "epoch state writer closed"))?;
        ack_rx
            .recv()
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "epoch state writer dropped"))?
    }

    /// Writes `last` after anything still queued, and waits for it to reach the disk.
    pub(super) fn finish(&mut self, last: EpochStateSnapshot) {
        self.save(last);
        self.tx = None;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for EpochStateWriter {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Saves the epoch state atomically (write and fsync unique temporary file, then rename over the old one).
pub(super) fn save_epoch_state(data_dir: &Path, state: &EpochStateSnapshot) -> io::Result<()> {
    let path = data_dir.join(EPOCH_STATE_FILE);
    xcr_durable_fs::replace_file_durably(&path, &state.encode())
}

pub(super) fn load_epoch_state(data_dir: &Path) -> Option<EpochStateSnapshot> {
    EpochStateSnapshot::decode(&fs::read(data_dir.join(EPOCH_STATE_FILE)).ok()?)
}
