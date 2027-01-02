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

//! Ledger operations that check a rule (`xcr_state`) and then log what it gives.

use std::io;

use xcr_crypto::HybridKeyBundle;
use xcr_primitives::{Address, EpochId, Hash32};
use xcr_state::SealClock;

use crate::inheritance::StoredLegacyState;
use crate::ledger::PersistentLedger;
use xcr_state::archival::{
    ArchiveInclusionProof, ArchivedAccountLeaf, ArchivedBatch, RevivalError,
};
use xcr_state::wal_record::WalRecord;

impl PersistentLedger {
    /// Runs `check` as if a seal of `epoch` at `time_unix` had been opened, without writing
    /// anything: how a node asks what an operation would do at the next seal. The seal clock
    /// is put back afterwards.
    pub fn with_seal_clock<T>(
        &mut self,
        epoch: EpochId,
        time_unix: u64,
        check: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let before = self
            .engine
            .state_mut()
            .seal_clock
            .replace(SealClock::at(epoch, time_unix));
        let out = check(self);
        self.engine.state_mut().seal_clock = before;
        out
    }

    /// Compacts the hot (or cold-evicted) accounts of `addresses` into one dormant archive tree,
    /// durably ([`xcr_state::LedgerState::archive_plan`]). Automatically promotes any cold-evicted
    /// target accounts before planning and tombstones archived accounts in [`crate::DiskStateStore`]
    /// on commit so compaction can never resurrect them (`C-C01`). `None` if none of them existed.
    pub fn archive_accounts(
        &mut self,
        addresses: &[Address],
        current_epoch: EpochId,
        evict_key_bundles: bool,
    ) -> io::Result<Option<ArchivedBatch>> {
        self.promote_cold_accounts_if_needed(addresses)?;
        let Some((record, batch)) = self
            .archive_plan(addresses, current_epoch, evict_key_bundles)
            .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?
        else {
            return Ok(None);
        };
        self.append(record)?;
        Ok(Some(batch))
    }

    /// Wakes an archived account, durably ([`xcr_state::LedgerState::revival_records`]),
    /// promoting any cold-evicted account at `leaf.address` first (`C-C01`), decrementing
    /// `unreplenished_archived_bits`, and publishing `key_bundle` atomically in a single WAL batch
    /// (`Boundary Audit P0.2`).
    pub fn revive_archived_account(
        &mut self,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<HybridKeyBundle>,
    ) -> Result<(), RevivalError> {
        self.promote_cold_account_if_needed(&leaf.address)
            .map_err(|e| RevivalError::StorageIo(e.to_string()))?;
        let records = self
            .engine
            .state()
            .revival_records(archive_root, leaf, proof, key_bundle)?;
        self.append_batch(records)
            .map_err(|e| RevivalError::StorageIo(e.to_string()))
    }

    /// Durably upserts `state` for `owner` via [`WalRecord::UpsertLegacyState`].
    pub fn upsert_legacy_state(
        &mut self,
        owner: Address,
        state: StoredLegacyState,
    ) -> io::Result<u64> {
        self.append(WalRecord::UpsertLegacyState { owner, state })
    }

    /// Durably records a standalone heartbeat for `owner` at `epoch`
    /// ([`xcr_state::LedgerState::legacy_heartbeat_record`]). Returns whether one was recorded.
    pub fn record_legacy_heartbeat(&mut self, owner: &Address, epoch: u64) -> io::Result<bool> {
        let Some(record) = self.legacy_heartbeat_record(owner, epoch) else {
            return Ok(false);
        };
        self.append(record)?;
        Ok(true)
    }
}
