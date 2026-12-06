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

//! Ledger operations that check a rule (`xcr_state`) and then log what it gives.

use std::io;

use xcr_crypto::HybridKeyBundle;
use xcr_state::SealClock;
use xcr_types::{Address, EpochId, Hash32};

use crate::ledger::PersistentLedger;
use xcr_state::archival::{
    ArchiveInclusionProof, ArchivedAccountLeaf, ArchivedBatch, RevivalError,
};
use xcr_state::legacy_splits::StoredLegacyState;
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
            .state
            .seal_clock
            .replace(SealClock::at(epoch, time_unix));
        let out = check(self);
        self.state.seal_clock = before;
        out
    }

    /// Compacts the hot accounts of `addresses` into one dormant archive tree, durably
    /// ([`xcr_state::LedgerState::archive_plan`]). `None` if none of them had a hot account.
    pub fn archive_accounts(
        &mut self,
        addresses: &[Address],
        current_epoch: EpochId,
        evict_key_bundles: bool,
    ) -> io::Result<Option<ArchivedBatch>> {
        let Some((record, batch)) = self
            .archive_plan(addresses, current_epoch, evict_key_bundles)
            .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?
        else {
            return Ok(None);
        };
        self.append(record)?;
        Ok(Some(batch))
    }

    /// Wakes an archived account, durably ([`xcr_state::LedgerState::revival_record`]), and
    /// publishes `key_bundle` with it when it fits the revived account's key.
    pub fn revive_archived_account(
        &mut self,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<HybridKeyBundle>,
    ) -> Result<(), RevivalError> {
        let record = self.revival_record(archive_root, leaf, proof, key_bundle.as_ref())?;
        let io_err = |e: io::Error| RevivalError::StorageIo(e.to_string());
        self.append(record).map_err(io_err)?;
        if self.unreplenished_archived_bits > 0 && !leaf.balance.is_zero() {
            let next_unrepl = self
                .unreplenished_archived_bits
                .saturating_sub(leaf.balance.bits());
            self.append(WalRecord::SetTrailingFeeEms {
                trailing_fee_ems_bits: self.trailing_fee_ems_bits,
                unreplenished_archived_bits: next_unrepl,
            })
            .map_err(io_err)?;
        }
        if let Some(bundle) = key_bundle
            && self.key_bundle_fits(&leaf.address, &bundle)
        {
            self.append(WalRecord::PublishKeyBundle {
                address: leaf.address,
                bundle,
            })
            .map_err(io_err)?;
        }
        Ok(())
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

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
impl PersistentLedger {
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `archive_accounts` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn archive_pockets(
        &mut self,
        addresses: &[Address],
        current_epoch: EpochId,
        evict_key_bundles: bool,
    ) -> io::Result<Option<ArchivedBatch>> {
        Self::archive_accounts(self, addresses, current_epoch, evict_key_bundles)
    }
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `revive_archived_account` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn revive_archived_pocket(
        &mut self,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<HybridKeyBundle>,
    ) -> Result<(), RevivalError> {
        Self::revive_archived_account(self, archive_root, leaf, proof, key_bundle)
    }
}
// xcr-rename: keep-end
