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

//! Importing state from peers, pruning closed contracts, snapshots and checkpoint
//! compaction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io;
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::Path;

use xcr_crypto::HybridKeyBundle;
use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_state::store::BatchOp;

use crate::disk_snapshot::{DiskSnapshotHandle, StreamingSnapshotWriter};
use crate::ledger::{
    COLD_ACCOUNT_END, COLD_ACCOUNT_PREFIX, NoopWalSink, PersistentLedger, wal_backup_path,
};
use crate::ledger_queries::key_bundle_matches;
use crate::records::StoredAccount;
use crate::wal_frame_io::write_buffered_frame;
use crate::wal_raid6_ecc;
use crate::wal_record::{MAX_NULLIFIERS_PER_RECORD, WAL_MAGIC, WalRecord};

/// Maximum miner balance payouts packed into one `RecordEpochSettlement` frame during compaction
/// so frames stay safely under `MAX_WAL_PAYLOAD_LEN` (`H-4`).
const MAX_PAYOUTS_PER_SETTLEMENT_FRAME: usize = 65_536;

/// Base path `<wal_path>.compact` passed to `open_unique_sibling_tmp` (`<wal_path>.compact.tmp.<random>`).
fn compact_staging_base(wal_path: &Path) -> std::path::PathBuf {
    let mut os = wal_path.as_os_str().to_os_string();
    os.push(".compact");
    std::path::PathBuf::from(os)
}

/// Emits canonical checkpoint `RecordEpochSettlement` frame(s) preserving `(latest_epoch,
/// circulating_supply, total_burned, miner_balances, settled_any)` under `legacy_supply_floor_bps`
/// (`C-26b` / `13 C-04`, `13 L-03`).
///
/// When a legacy supply floor is in force at `latest_epoch` (`floor_bps > 0 && floor_from_epoch > 0
/// && latest_epoch.0 >= floor_from_epoch`) and historical pre-floor burns exist (`!total_burned.is_zero()`),
/// emits a pre-floor baseline record at `EpochId(floor_from_epoch - 1)` carrying `(minted_emission,
/// burned_fees)` followed by `latest_epoch` record(s) with zero burn carrying the miner payouts, so
/// replay under `guard_epoch_settlement` never self-bricks `credit.wal`.
#[allow(clippy::too_many_arguments)]
fn emit_checkpoint_epoch_settlement(
    latest_epoch: EpochId,
    settled_any: bool,
    circulating_supply: Amount,
    total_burned: Amount,
    miner_balances: &BTreeMap<Address, Amount>,
    floor_bps: u16,
    floor_from_epoch: u64,
    emit: &mut impl FnMut(&WalRecord) -> io::Result<()>,
) -> io::Result<()> {
    if !(latest_epoch.0 > 0
        || settled_any
        || !circulating_supply.is_zero()
        || !total_burned.is_zero()
        || !miner_balances.is_empty())
    {
        return Ok(());
    }

    let minted_emission = circulating_supply
        .checked_add(total_burned)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "checkpoint circulating_supply + total_burned overflows Amount",
            )
        })?;

    let split_pre_floor = floor_bps != 0
        && floor_from_epoch > 0
        && latest_epoch.0 >= floor_from_epoch
        && !total_burned.is_zero();

    let (first_minted, first_burned) = if split_pre_floor {
        let pre_rec = WalRecord::RecordEpochSettlement {
            epoch: EpochId(floor_from_epoch - 1),
            minted_emission,
            worker_fees: Amount::ZERO,
            burned_fees: total_burned,
            payouts: Vec::new(),
        };
        emit(&pre_rec)?;
        (Amount::ZERO, Amount::ZERO)
    } else {
        (minted_emission, total_burned)
    };

    if miner_balances.is_empty() {
        let rec = WalRecord::RecordEpochSettlement {
            epoch: latest_epoch,
            minted_emission: first_minted,
            worker_fees: Amount::ZERO,
            burned_fees: first_burned,
            payouts: Vec::new(),
        };
        emit(&rec)?;
        return Ok(());
    }

    let mut payout_chunk: Vec<(Address, Amount)> =
        Vec::with_capacity(miner_balances.len().min(MAX_PAYOUTS_PER_SETTLEMENT_FRAME));
    let mut chunk_idx = 0usize;
    for (&addr, &amt) in miner_balances {
        payout_chunk.push((addr, amt));
        if payout_chunk.len() == MAX_PAYOUTS_PER_SETTLEMENT_FRAME {
            let rec = WalRecord::RecordEpochSettlement {
                epoch: latest_epoch,
                minted_emission: if chunk_idx == 0 {
                    first_minted
                } else {
                    Amount::ZERO
                },
                worker_fees: Amount::ZERO,
                burned_fees: if chunk_idx == 0 {
                    first_burned
                } else {
                    Amount::ZERO
                },
                payouts: std::mem::take(&mut payout_chunk),
            };
            emit(&rec)?;
            chunk_idx += 1;
        }
    }
    if !payout_chunk.is_empty() {
        let rec = WalRecord::RecordEpochSettlement {
            epoch: latest_epoch,
            minted_emission: if chunk_idx == 0 {
                first_minted
            } else {
                Amount::ZERO
            },
            worker_fees: Amount::ZERO,
            burned_fees: if chunk_idx == 0 {
                first_burned
            } else {
                Amount::ZERO
            },
            payouts: payout_chunk,
        };
        emit(&rec)?;
    }
    Ok(())
}

impl PersistentLedger {
    /// Closes `self.wal_file` BEFORE replacing `self.wal_path` with `replacement_path` so Windows
    /// never fails renaming over an open handle (`WAL Audit C-4`).
    ///
    /// If direct overwrite-rename fails on Windows, uses the deterministic recognized recovery
    /// sidecar `<wal_path>.bak` (automatically recovered by [`PersistentLedger::open`] if a crash
    /// occurs mid-swap, eliminating the Genesis-reboot hazard, `13 H-06`) rather than an
    /// unpredictable random filename.
    ///
    /// On error, reopens `self.wal_path` into `self.wal_file` so `self` NEVER enters a zombie
    /// `wal_file == None` state (`C-26b` / `13 C-04`).
    fn replace_wal_file_atomically(&mut self, replacement_path: &Path) -> io::Result<()> {
        // Close our open handle to `self.wal_path` before replacing the directory entry.
        drop(self.wal_file.take());

        let replaced = match xcr_durable_fs::rename_durably(replacement_path, &self.wal_path) {
            Ok(()) => Ok(()),
            Err(first_err) => {
                #[cfg(windows)]
                {
                    let backup_path = wal_backup_path(&self.wal_path);
                    let _ = std::fs::remove_file(&backup_path);
                    if xcr_durable_fs::rename_durably(&self.wal_path, &backup_path).is_ok() {
                        match xcr_durable_fs::rename_durably(replacement_path, &self.wal_path) {
                            Ok(()) => {
                                let _ = std::fs::remove_file(&backup_path);
                                let _ = xcr_durable_fs::sync_parent_dir(&self.wal_path);
                                Ok(())
                            }
                            Err(e) => {
                                let _ =
                                    xcr_durable_fs::rename_durably(&backup_path, &self.wal_path);
                                Err(e)
                            }
                        }
                    } else {
                        Err(first_err)
                    }
                }
                #[cfg(not(windows))]
                {
                    Err(first_err)
                }
            }
        };

        if let Err(e) = replaced {
            // Reopen the untouched original WAL so `self.wal_file` is never left `None`.
            if let Ok(mut restored) = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.wal_path)
            {
                let _ = restored.seek(SeekFrom::End(0));
                self.wal_file = Some(restored);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Atomically imports a verified catch-up snapshot streamed via `<1,200B` WAN sync chunks and
    /// persists it to `XCRWAL02` with a single `sync_all()`.
    #[allow(clippy::too_many_arguments)]
    pub fn import_synced_state(
        &mut self,
        latest_epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
        accounts: BTreeMap<Address, StoredAccount>,
        stealth_utxos: BTreeMap<Address, Amount>,
        spent_nullifiers: impl Into<BTreeSet<Hash32>>,
        finalized_txs: impl Into<BTreeSet<Hash32>>,
    ) -> io::Result<()> {
        self.import_synced_state_ordered(
            latest_epoch,
            circulating_supply,
            total_burned,
            accounts,
            &[],
            stealth_utxos,
            spent_nullifiers,
            finalized_txs,
            None,
        )
    }

    /// Like [`Self::import_synced_state`], additionally preserving `AccountIndexRegistry`
    /// registration order (`account_order`) and per-transaction `finalized_tx_order` epochs
    /// (`finalized_tx_epochs`, defaulting to `latest_epoch` rather than `EpochId(0)`).
    #[allow(clippy::too_many_arguments)]
    pub fn import_synced_state_ordered(
        &mut self,
        latest_epoch: EpochId,
        circulating_supply: Amount,
        total_burned: Amount,
        accounts: BTreeMap<Address, StoredAccount>,
        account_order: &[Address],
        stealth_utxos: BTreeMap<Address, Amount>,
        spent_nullifiers: impl Into<BTreeSet<Hash32>>,
        finalized_txs: impl Into<BTreeSet<Hash32>>,
        finalized_tx_epochs: Option<&BTreeSet<(EpochId, Hash32)>>,
    ) -> io::Result<()> {
        let spent_nullifiers = spent_nullifiers.into();
        let finalized_txs = finalized_txs.into();
        let floor_bps = self.engine.state().legacy_supply_floor_bps;
        let floor_from_epoch = self.engine.state().legacy_supply_floor_from_epoch;
        // Keep only key bundles that still match an imported account, and re-record them in the
        // rewritten WAL so they survive a restart.
        let retained_bundles: BTreeMap<Address, HybridKeyBundle> = self
            .key_bundles
            .iter()
            .filter(|(addr, bundle)| {
                accounts
                    .get(addr)
                    .is_some_and(|p| key_bundle_matches(&p.public_key, bundle))
            })
            .map(|(&addr, bundle)| (addr, bundle.clone()))
            .collect();
        let (tmp_file, tmp_path) = xcr_durable_fs::open_unique_sibling_tmp(&self.wal_path)?;
        let write_res: io::Result<u64> = (|| {
            let mut tmp = BufWriter::with_capacity(64 * 1024, tmp_file);
            tmp.write_all(&WAL_MAGIC)?;
            let mut seq = 1u64;
            let mut write_buf = Vec::with_capacity(512);

            let empty_miners = BTreeMap::new();
            emit_checkpoint_epoch_settlement(
                latest_epoch,
                true,
                circulating_supply,
                total_burned,
                &empty_miners,
                floor_bps,
                floor_from_epoch,
                &mut |rec| {
                    write_buffered_frame(&mut tmp, &mut write_buf, seq, rec)?;
                    seq = seq.saturating_add(1);
                    Ok(())
                },
            )?;

            let mut null_iter = spent_nullifiers.iter().copied();
            let mut utxo_iter = stealth_utxos.iter().map(|(&a, &amt)| (a, amt));

            // Emit finalized transactions preserving their real `EpochId` (or `latest_epoch`
            // when per-tx epochs are omitted, never hardcoding `EpochId(0)`).
            let mut emitted_txs: BTreeSet<Hash32> = BTreeSet::new();
            if let Some(ordered) = finalized_tx_epochs {
                for &(ep, tx_id) in ordered {
                    if !finalized_txs.contains(&tx_id) || !emitted_txs.insert(tx_id) {
                        continue;
                    }
                    let (recipient_stealth, stealth_amount) = utxo_iter
                        .next()
                        .unwrap_or((Address::from_bytes([0u8; 32]), Amount::ZERO));
                    let rec = WalRecord::RecordFastFinality {
                        tx_id,
                        sender: Address::from_bytes([0u8; 32]),
                        new_nonce: 0,
                        new_balance: Amount::ZERO,
                        new_daily_spent: Amount::ZERO,
                        day_index: 0,
                        recipient_stealth,
                        stealth_amount,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        nullifier: null_iter.next(),
                        epoch: ep,
                    };
                    write_buffered_frame(&mut tmp, &mut write_buf, seq, &rec)?;
                    seq = seq.saturating_add(1);
                }
            }
            for &tx_id in &finalized_txs {
                if !emitted_txs.is_empty() && emitted_txs.contains(&tx_id) {
                    continue;
                }
                let (recipient_stealth, stealth_amount) = utxo_iter
                    .next()
                    .unwrap_or((Address::from_bytes([0u8; 32]), Amount::ZERO));
                let rec = WalRecord::RecordFastFinality {
                    tx_id,
                    sender: Address::from_bytes([0u8; 32]),
                    new_nonce: 0,
                    new_balance: Amount::ZERO,
                    new_daily_spent: Amount::ZERO,
                    day_index: 0,
                    recipient_stealth,
                    stealth_amount,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: null_iter.next(),
                    epoch: latest_epoch,
                };
                write_buffered_frame(&mut tmp, &mut write_buf, seq, &rec)?;
                seq = seq.saturating_add(1);
            }
            // Any stealth UTXOs beyond `finalized_txs` use `KeepStealthRemainder` so synthetic
            // transaction IDs never pollute `finalized_txs` or `finalized_tx_order`.
            for (one_time_address, amount) in utxo_iter {
                let rec = WalRecord::KeepStealthRemainder {
                    one_time_address,
                    amount,
                };
                write_buffered_frame(&mut tmp, &mut write_buf, seq, &rec)?;
                seq = seq.saturating_add(1);
            }
            // Stream remaining spent nullifiers in `MAX_NULLIFIERS_PER_RECORD` chunks without
            // allocating one giant `Vec`.
            let mut nf_chunk: Vec<Hash32> = Vec::with_capacity(MAX_NULLIFIERS_PER_RECORD);
            for nf in null_iter {
                nf_chunk.push(nf);
                if nf_chunk.len() == MAX_NULLIFIERS_PER_RECORD {
                    let rec = WalRecord::RecordSpentNullifiers {
                        nullifiers: std::mem::take(&mut nf_chunk),
                    };
                    write_buffered_frame(&mut tmp, &mut write_buf, seq, &rec)?;
                    seq = seq.saturating_add(1);
                    nf_chunk.reserve(MAX_NULLIFIERS_PER_RECORD);
                }
            }
            if !nf_chunk.is_empty() {
                let rec = WalRecord::RecordSpentNullifiers {
                    nullifiers: nf_chunk,
                };
                write_buffered_frame(&mut tmp, &mut write_buf, seq, &rec)?;
                seq = seq.saturating_add(1);
            }

            // Emit accounts in `account_order` first to preserve `AccountIndexRegistry` IDs,
            // then any remaining accounts in canonical `BTreeMap` order.
            let mut emitted_accounts: BTreeSet<Address> = BTreeSet::new();
            for &address in account_order {
                if let Some(stored) = accounts.get(&address)
                    && emitted_accounts.insert(address)
                {
                    let rec = WalRecord::UpsertAccount {
                        address,
                        public_key: stored.public_key,
                        state: stored.state.clone(),
                    };
                    write_buffered_frame(&mut tmp, &mut write_buf, seq, &rec)?;
                    seq = seq.saturating_add(1);
                }
            }
            for (&address, stored) in &accounts {
                if !emitted_accounts.is_empty() && emitted_accounts.contains(&address) {
                    continue;
                }
                let rec = WalRecord::UpsertAccount {
                    address,
                    public_key: stored.public_key,
                    state: stored.state.clone(),
                };
                write_buffered_frame(&mut tmp, &mut write_buf, seq, &rec)?;
                seq = seq.saturating_add(1);
            }
            for (&address, bundle) in &retained_bundles {
                let rec = WalRecord::PublishKeyBundle {
                    address,
                    bundle: bundle.clone(),
                };
                write_buffered_frame(&mut tmp, &mut write_buf, seq, &rec)?;
                seq = seq.saturating_add(1);
            }

            tmp.flush()?;
            tmp.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            Ok(seq)
        })();
        let seq = match write_res {
            Ok(seq) => seq,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
        };
        // `C-26b` / `13 C-04`: Verify full streaming reload on the staging file BEFORE replacing
        // `self.wal_path`, so a failed reload NEVER destroys `credit.wal` or leaves `wal_file == None`.
        let mut reloaded = match Self::open_internal(&tmp_path, floor_bps, floor_from_epoch, false)
        {
            Ok(reloaded) => reloaded,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
        };
        // Close `reloaded`'s handle on `tmp_path` before atomically renaming `tmp_path` -> `self.wal_path`.
        drop(reloaded.wal_file.take());
        if let Err(e) = self.replace_wal_file_atomically(&tmp_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        // Remove stale `.parity` and `.pending` sidecars from the replaced WAL (`NODE-05`).
        let _ = std::fs::remove_file(wal_raid6_ecc::parity_sidecar_path(&self.wal_path));
        let _ = std::fs::remove_file(crate::ledger::group_pending_path(&self.wal_path));
        let _ = xcr_durable_fs::sync_parent_dir(&self.wal_path);
        let wal_path = self.wal_path.clone();
        let mut live_file = OpenOptions::new().read(true).write(true).open(&wal_path)?;
        live_file.seek(SeekFrom::End(0))?;
        reloaded.wal_path = wal_path.clone();
        reloaded.wal_file = Some(live_file);
        reloaded.wal_lock = self.wal_lock.take();
        reloaded.disk_state = self.disk_state.clone();
        reloaded.cold_eviction_enabled = self.cold_eviction_enabled;
        self.purge_stale_cold_accounts_in_disk_store()?;
        *self = reloaded;
        let _ = wal_raid6_ecc::write_wal_parity_sidecar(&wal_path);
        debug_assert_eq!(self.record_count(), seq);
        debug_assert_eq!(self.latest_epoch, latest_epoch);
        debug_assert_eq!(self.circulating_supply, circulating_supply);
        Ok(())
    }

    /// Deletes all stale `b"acct:"` cold-account keys from the attached [`crate::DiskStateStore`]
    /// when a full state replacement (`import_synced_state_ordered` / `adopt_staged_wal`) replaces
    /// the entire ledger, preventing pre-sync accounts from ever resurfacing (`C-C01`).
    ///
    /// Uses paginated [`crate::DiskStateStore::scan_range_stream`] so `try_put_batch` never
    /// acquires the store write lock while holding a range-scan read lock.
    fn purge_stale_cold_accounts_in_disk_store(&self) -> io::Result<()> {
        let Some(store) = self.disk_state.as_ref() else {
            return Ok(());
        };
        let mut cursor: Option<Vec<u8>> = Some(COLD_ACCOUNT_PREFIX.to_vec());
        const PAGE_LIMIT: usize = 2048;
        loop {
            let page =
                store.scan_range_stream(cursor.as_deref(), Some(COLD_ACCOUNT_END), PAGE_LIMIT)?;
            if !page.entries.is_empty() {
                let ops: Vec<BatchOp> = page
                    .entries
                    .into_iter()
                    .map(|(key, _)| BatchOp::Delete(key))
                    .collect();
                store.try_put_batch(&ops)?;
            }
            if !page.has_more {
                break;
            }
            cursor = page.next_start_key;
        }
        Ok(())
    }

    /// Atomically and durably replaces this ledger's WAL with a pre-verified staging WAL
    /// (`staged_path`) and reloads in-memory state from it. The staged file is verified and
    /// `fsync`ed **before** replacing `self.wal_path`, so invalid staged files never touch
    /// `credit.wal` or leave `self.wal_file == None` (`C-26b` / `13 C-04`).
    pub fn adopt_staged_wal(&mut self, staged_path: &Path) -> io::Result<()> {
        self.adopt_staged_wal_inner(staged_path, None, None)
    }

    /// Like [`Self::adopt_staged_wal`], additionally enforcing an unconditional pre-swap check
    /// that the reloaded staging WAL matches `expected_state_root` (and `expected_true_384` when
    /// provided) BEFORE touching `credit.wal` (`C-C01`).
    pub fn adopt_staged_wal_verified(
        &mut self,
        staged_path: &Path,
        expected_state_root: Hash32,
        expected_true_384: Option<[u8; 48]>,
    ) -> io::Result<()> {
        self.adopt_staged_wal_inner(staged_path, Some(expected_state_root), expected_true_384)
    }

    fn adopt_staged_wal_inner(
        &mut self,
        staged_path: &Path,
        expected_state_root: Option<Hash32>,
        expected_true_384: Option<[u8; 48]>,
    ) -> io::Result<()> {
        let floor_bps = self.engine.state().legacy_supply_floor_bps;
        let floor_from_epoch = self.engine.state().legacy_supply_floor_from_epoch;
        OpenOptions::new()
            .write(true)
            .open(staged_path)?
            .sync_all()?;
        // Verify full reload of `staged_path` BEFORE replacing `self.wal_path`.
        let mut reloaded = Self::open_internal(staged_path, floor_bps, floor_from_epoch, false)?;
        if let Some(expected_root) = expected_state_root
            && reloaded.state_merkle_root() != expected_root
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged WAL state_merkle_root mismatch on pre-swap verification",
            ));
        }
        if let Some(expected_384) = expected_true_384
            && !reloaded.verify_true_384_commitment(&expected_384)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged WAL 384-bit state commitment mismatch on pre-swap verification",
            ));
        }
        drop(reloaded.wal_file.take());
        self.replace_wal_file_atomically(staged_path)?;
        // Remove stale `.parity` and `.pending` sidecars belonging to the replaced WAL (`NODE-05`).
        let _ = std::fs::remove_file(wal_raid6_ecc::parity_sidecar_path(&self.wal_path));
        let _ = std::fs::remove_file(crate::ledger::group_pending_path(&self.wal_path));
        let _ = xcr_durable_fs::sync_parent_dir(&self.wal_path);
        let wal_path = self.wal_path.clone();
        let mut live_file = OpenOptions::new().read(true).write(true).open(&wal_path)?;
        live_file.seek(SeekFrom::End(0))?;
        reloaded.wal_path = wal_path.clone();
        reloaded.wal_file = Some(live_file);
        reloaded.wal_lock = self.wal_lock.take();
        reloaded.disk_state = self.disk_state.clone();
        reloaded.cold_eviction_enabled = self.cold_eviction_enabled;
        self.purge_stale_cold_accounts_in_disk_store()?;
        *self = reloaded;
        let _ = wal_raid6_ecc::write_wal_parity_sidecar(&wal_path);
        Ok(())
    }

    /// Evicts settled/expired contract records from hot RAM while preserving the exact 256-bit
    /// `state_merkle_root()` and keeping `open_order_index` synchronized, delegated to
    /// [`xcr_state::LedgerState::prune_closed_contracts`] (`Boundary Audit P0.2`, `WAL Audit M-5`).
    pub fn prune_closed_contracts(
        &mut self,
        now_unix: u64,
        htlc_preimage_grace_secs: u64,
    ) -> usize {
        self.pruned_at_unix = self.pruned_at_unix.max(now_unix);
        self.engine
            .state_mut()
            .prune_closed_contracts(now_unix, htlc_preimage_grace_secs)
    }

    /// Serializes every contract, archival, shielded-pool, and extension subsystem into canonical
    /// [`WalRecord`]s, delegated to [`xcr_state::LedgerState::contract_snapshot_records`]
    /// (`Boundary Audit P0.2`).
    pub fn contract_snapshot_records(&self, anchor: Option<Hash32>) -> Vec<WalRecord> {
        self.engine.state().contract_snapshot_records(anchor)
    }

    /// Streams every canonical checkpoint [`WalRecord`] in deterministic replay order,
    /// seamlessly merging any cold-evicted accounts from the attached [`crate::DiskStateStore`]
    /// and delegating 100% of contract, shielded-pool (FIFO `pq_pool_recent_roots`), difficulty,
    /// fee-market, finalized-tx-order, and era-nullifier serialization to
    /// [`xcr_state::LedgerState::contract_snapshot_records`] (`C-08`, `C-09`, `13 H-07`).
    fn stream_all_checkpoint_records(
        &self,
        mut emit: impl FnMut(&WalRecord) -> io::Result<()>,
    ) -> io::Result<()> {
        let state = self.engine.state();
        let anchor_tx = state.default_snapshot_anchor();

        emit_checkpoint_epoch_settlement(
            state.latest_epoch,
            state.settled_any,
            state.circulating_supply,
            state.total_burned,
            &state.miner_balances,
            state.legacy_supply_floor_bps,
            state.legacy_supply_floor_from_epoch,
            &mut emit,
        )?;

        // Open HTLC snapshot records re-insert their `htlc_opened_marker` when replayed, and
        // `apply_upsert_htlc` refuses an open HTLC whose marker is already in `spent_nullifiers`.
        let open_htlc_markers: BTreeSet<Hash32> = state
            .htlcs
            .values()
            .filter(|h| h.status == 0)
            .map(|h| xcr_state::htlc_opened_marker(h.escrow_id.as_bytes()))
            .collect();
        let mut utxo_iter = state.stealth_utxos.iter().map(|(&a, &amt)| (a, amt));
        let mut null_iter = state
            .spent_nullifiers
            .iter()
            .copied()
            .filter(|nf| !open_htlc_markers.contains(nf));

        // Emit finalized transactions in ascending `(EpochId, Hash32)` order from
        // `finalized_tx_order`, preserving the exact real `EpochId` of every transaction.
        let mut emitted_ordered_count = 0usize;
        for &(ep, tx_id) in state.finalized_tx_order.iter() {
            if !state.finalized_txs.contains(&tx_id) {
                continue;
            }
            emitted_ordered_count += 1;
            let (recipient_stealth, stealth_amount) = utxo_iter
                .next()
                .unwrap_or((Address::from_bytes([0u8; 32]), Amount::ZERO));
            let rec = WalRecord::RecordFastFinality {
                tx_id,
                sender: Address::from_bytes([0u8; 32]),
                new_nonce: 0,
                new_balance: Amount::ZERO,
                new_daily_spent: Amount::ZERO,
                day_index: 0,
                recipient_stealth,
                stealth_amount,
                fee_worker: Amount::ZERO,
                fee_burned: Amount::ZERO,
                nullifier: null_iter.next(),
                epoch: ep,
            };
            emit(&rec)?;
        }
        if emitted_ordered_count < state.finalized_txs.len() {
            let ordered_set: BTreeSet<Hash32> = state
                .finalized_tx_order
                .iter()
                .map(|&(_, tx_id)| tx_id)
                .collect();
            for &tx_id in state.finalized_txs.iter() {
                if ordered_set.contains(&tx_id) {
                    continue;
                }
                let (recipient_stealth, stealth_amount) = utxo_iter
                    .next()
                    .unwrap_or((Address::from_bytes([0u8; 32]), Amount::ZERO));
                let rec = WalRecord::RecordFastFinality {
                    tx_id,
                    sender: Address::from_bytes([0u8; 32]),
                    new_nonce: 0,
                    new_balance: Amount::ZERO,
                    new_daily_spent: Amount::ZERO,
                    day_index: 0,
                    recipient_stealth,
                    stealth_amount,
                    fee_worker: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    nullifier: null_iter.next(),
                    epoch: state.latest_epoch,
                };
                emit(&rec)?;
            }
        }
        for (one_time_address, amount) in utxo_iter {
            let rec = WalRecord::KeepStealthRemainder {
                one_time_address,
                amount,
            };
            emit(&rec)?;
        }
        let mut nf_chunk: Vec<Hash32> = Vec::with_capacity(MAX_NULLIFIERS_PER_RECORD);
        for nf in null_iter {
            nf_chunk.push(nf);
            if nf_chunk.len() == MAX_NULLIFIERS_PER_RECORD {
                let rec = WalRecord::RecordSpentNullifiers {
                    nullifiers: std::mem::take(&mut nf_chunk),
                };
                emit(&rec)?;
                nf_chunk.reserve(MAX_NULLIFIERS_PER_RECORD);
            }
        }
        if !nf_chunk.is_empty() {
            let rec = WalRecord::RecordSpentNullifiers {
                nullifiers: nf_chunk,
            };
            emit(&rec)?;
        }

        // Emit accounts in ascending `AccountIndexRegistry` ID order so dense account indices
        // (`[CONSENSUS-FROZEN]`) are never scrambled across compaction (`WAL Audit C-4`).
        // If cold accounts were evicted to `DiskStateStore`, transparently read them from disk.
        let mut emitted_indexed = 0usize;
        for &address in state.account_index.index_to_addr.values() {
            if let Some(stored) = state.accounts.get(&address) {
                emitted_indexed += 1;
                let rec = WalRecord::UpsertAccount {
                    address,
                    public_key: stored.public_key,
                    state: stored.state.clone(),
                };
                emit(&rec)?;
            } else if self.has_cold_evicted_accounts
                && let Some(stored) = self.load_account_cold_or_hot(&address)?
            {
                emitted_indexed += 1;
                let rec = WalRecord::UpsertAccount {
                    address,
                    public_key: stored.public_key,
                    state: stored.state,
                };
                emit(&rec)?;
            }
        }
        // Emit all remaining (non-indexed) accounts in canonical merged ascending `Address` order
        // across hot RAM and cold `DiskStateStore` (`C-C01`), guaranteeing bit-identical checkpoint
        // WALs and `XCRSNP01` snapshot digests between cold-evicted and full-RAM nodes.
        if self.has_cold_evicted_accounts || emitted_indexed < state.accounts.len() {
            self.for_each_account_hot_and_cold(|address, stored| {
                if state.account_index.addr_to_index.contains_key(&address) {
                    return Ok(());
                }
                let rec = WalRecord::UpsertAccount {
                    address,
                    public_key: stored.public_key,
                    state: stored.state.clone(),
                };
                emit(&rec)
            })?;
        }
        for (&address, bundle) in &state.key_bundles {
            let rec = WalRecord::PublishKeyBundle {
                address,
                bundle: bundle.clone(),
            };
            emit(&rec)?;
        }
        // Delegate 100% of contract, shielded-pool (FIFO `pq_pool_recent_roots`), difficulty,
        // fee-market, finalized-tx-order, and era-nullifier snapshot serialization to canonical
        // `xcr_state::LedgerState::contract_snapshot_records` (`C-08`, `C-09`, `13 H-07`).
        for rec in state.contract_snapshot_records(anchor_tx) {
            emit(&rec)?;
        }
        Ok(())
    }

    /// Atomically compacts the WAL into a minimal lossless checkpoint snapshot:
    /// 1. Writes the compacted WAL to a unique staging file (`<wal>.compact.tmp.<random>`),
    /// 2. Verifies full streaming reload of the staging file via
    ///    [`Self::open_internal`] (checking supply-floor replay compatibility, exact supply
    ///    counters, epoch, and `state_merkle_root()`) **BEFORE** touching `credit.wal` (`C-26b` /
    ///    `13 C-04`),
    /// 3. Atomically replaces `credit.wal`, reopens `self.wal_file` at EOF, and rebases
    ///    `seq_offset` in place so a failed compaction NEVER bricks `credit.wal` or leaves
    ///    `self.wal_file == None`.
    ///
    /// Returns the number of compacted WAL records written to the new checkpoint file.
    pub fn compact_checkpoint_streaming(&mut self) -> io::Result<u64> {
        debug_assert!(!self.engine.has_open_group(), "compaction inside a group");
        if self.engine.has_open_group() || self.engine.has_open_stage() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot compact WAL while a group or stage is open",
            ));
        }
        // Drain any buffered group-commit or unflushed records so the pre-compaction WAL stays
        // consistent if compaction aborts before the atomic swap.
        let _ = self.flush_pending_group_commit()?;

        // Closed contracts go at the time the node last pruned them, which is a seal's time:
        // the node's own clock must not decide what the ledger holds.
        let _ =
            self.prune_closed_contracts(self.pruned_at_unix, xcr_state::HTLC_PREIMAGE_GRACE_SECS);

        let floor_bps = self.engine.state().legacy_supply_floor_bps;
        let floor_from_epoch = self.engine.state().legacy_supply_floor_from_epoch;
        let expected_epoch = self.engine.state().latest_epoch;
        let expected_circulating = self.engine.state().circulating_supply;
        let expected_burned = self.engine.state().total_burned;
        let expected_root = self.engine.state().state_merkle_root();
        let expected_true_384 = self.state_commitment_true_384_hot_and_cold()?;

        let staging_base = compact_staging_base(&self.wal_path);
        let (tmp_file, tmp_path) = xcr_durable_fs::open_unique_sibling_tmp(&staging_base)?;
        let write_res: io::Result<u64> = (|| {
            let mut tmp = BufWriter::with_capacity(64 * 1024, tmp_file);
            tmp.write_all(&WAL_MAGIC)?;
            let mut seq = 1u64;
            let mut write_buf = Vec::with_capacity(512);
            self.stream_all_checkpoint_records(|rec| {
                write_buffered_frame(&mut tmp, &mut write_buf, seq, rec)?;
                seq = seq.saturating_add(1);
                Ok(())
            })?;
            tmp.flush()?;
            tmp.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            Ok(seq)
        })();
        let seq = match write_res {
            Ok(seq) => seq,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
        };

        // `C-26b` / `13 C-04`: Verify full reload on the staging file BEFORE replacing
        // `self.wal_path` (keeping `self.wal_file` open and untouched if verification fails!).
        let verify_res: io::Result<()> = (|| {
            let verified = Self::open_internal(&tmp_path, floor_bps, floor_from_epoch, false)?;
            if verified.latest_epoch != expected_epoch
                || verified.circulating_supply != expected_circulating
                || verified.total_burned != expected_burned
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "compacted staging WAL supply/epoch mismatch on pre-swap verification",
                ));
            }
            // `C-C01` / `RB1-MED-05`: Unconditionally verify `state_merkle_root()` and genuine
            // 384-bit (`SHAKE256-384`) commitment across hot + cold accounts so cold eviction can
            // NEVER mask a diverge.
            if verified.state_merkle_root() != expected_root
                || verified.state_commitment_true_384() != expected_true_384
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "compacted staging WAL state_merkle_root / true 384-bit commitment mismatch on pre-swap verification",
                ));
            }
            // Drop `verified` before atomic swap so Windows releases its handle on `tmp_path`.
            drop(verified);
            Ok(())
        })();
        if let Err(e) = verify_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }

        if let Err(e) = self.replace_wal_file_atomically(&tmp_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        // Remove stale `.parity` and `.pending` sidecars belonging to the replaced WAL (`NODE-05`).
        let _ = std::fs::remove_file(wal_raid6_ecc::parity_sidecar_path(&self.wal_path));
        let _ = std::fs::remove_file(crate::ledger::group_pending_path(&self.wal_path));
        let _ = xcr_durable_fs::sync_parent_dir(&self.wal_path);

        // Reopen the newly compacted WAL at EOF and rebase `seq_offset` in place.
        let mut reopened = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.wal_path)?;
        reopened.seek(SeekFrom::End(0))?;
        self.wal_file = Some(reopened);
        if self.engine.unflushed_count() > 0 {
            let _ = self.engine.flush(&mut NoopWalSink);
        }
        self.seq_offset = (seq as i128) - (self.engine.next_seq() as i128);
        debug_assert_eq!(self.record_count(), seq);
        let _ = wal_raid6_ecc::write_wal_parity_sidecar(&self.wal_path);
        Ok(seq.saturating_sub(1))
    }

    /// Atomically compacts the WAL into a minimal lossless checkpoint snapshot preserving the
    /// exact 256-bit `state_merkle_root()`, `AccountIndexRegistry` ID ordering, real
    /// `finalized_tx_order` epochs, stealth UTXO set, nullifier set, shielded pool, extensions,
    /// swap offers, archival waterlines/retired eras, and active open contracts while streaming
    /// records directly to disk without reloading a second `LedgerState` (`[S2-EXIST-4]`).
    pub fn compact_checkpoint(&mut self) -> io::Result<()> {
        self.compact_checkpoint_streaming().map(|_| ())
    }

    /// Streams the current live ledger state (+ any cold-evicted accounts in [`crate::DiskStateStore`])
    /// directly into an immutable, copy-on-write, disk-backed paged checkpoint (`XCRSNP01`,
    /// `[S2-EXIST-4]`) using strictly `O(page_size)` RAM.
    ///
    /// Each framed item inside a page encodes `tag (1 byte) || WalRecord payload` and can be
    /// served straight to syncing peers via [`DiskSnapshotHandle::read_page`] or decoded via
    /// [`DiskSnapshotHandle::decode_wal_record_page`].
    pub fn create_disk_snapshot(
        &self,
        snapshot_path: impl AsRef<Path>,
        state_commitment_bytes: Vec<u8>,
        page_size_bytes: usize,
    ) -> io::Result<DiskSnapshotHandle> {
        let state = self.engine.state();
        let mut writer = StreamingSnapshotWriter::create(
            snapshot_path,
            state.latest_epoch,
            state.state_merkle_root(),
            state_commitment_bytes,
            state.circulating_supply,
            state.total_burned,
            page_size_bytes,
        )?;
        let mut item_buf = Vec::with_capacity(512);
        self.stream_all_checkpoint_records(|rec| {
            item_buf.clear();
            item_buf.push(0);
            let tag = rec.encode_payload_into(&mut item_buf);
            item_buf[0] = tag;
            writer.push_item(&item_buf)
        })?;
        writer.finish()
    }
}
