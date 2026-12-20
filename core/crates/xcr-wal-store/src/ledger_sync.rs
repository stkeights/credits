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

use crate::disk_snapshot::{DiskSnapshotHandle, StreamingSnapshotWriter};
use crate::ledger::{
    COLD_ACCOUNT_END, COLD_ACCOUNT_PREFIX, NoopWalSink, PersistentLedger, decode_cold_account,
};
use crate::ledger_queries::key_bundle_matches;
use crate::records::{StoredAccount, StoredOrder};
use crate::wal_frame_io::write_buffered_frame;
use crate::wal_raid6_ecc;
use crate::wal_record::{MAX_NULLIFIERS_PER_RECORD, WAL_MAGIC, WalRecord};

/// Maximum miner balance payouts packed into one `RecordEpochSettlement` frame during compaction
/// so frames stay safely under `MAX_WAL_PAYLOAD_LEN` (`H-4`).
const MAX_PAYOUTS_PER_SETTLEMENT_FRAME: usize = 65_536;

/// Emits every record produced into `scratch` via `emit`, then clears `scratch`.
fn flush_snapshot_scratch(
    scratch: &mut Vec<WalRecord>,
    emit: &mut impl FnMut(&WalRecord) -> io::Result<()>,
) -> io::Result<()> {
    for rec in scratch.iter() {
        emit(rec)?;
    }
    scratch.clear();
    Ok(())
}

impl PersistentLedger {
    /// Closes `self.wal_file` BEFORE replacing `self.wal_path` with `replacement_path` so Windows
    /// never fails renaming over an open handle (`WAL Audit C-4`). If direct replacement fails on
    /// Windows (e.g. a filesystem rejecting overwrite-rename), moves the existing WAL aside to a
    /// unique backup path and restores it if moving `replacement_path` into place fails.
    ///
    /// On error, reopens `self.wal_path` into `self.wal_file` so `self` remains usable.
    fn replace_wal_file_atomically(&mut self, replacement_path: &Path) -> io::Result<()> {
        // Close our open handle to `self.wal_path` before replacing the directory entry.
        drop(self.wal_file.take());

        let replaced = match xcr_durable_fs::rename_durably(replacement_path, &self.wal_path) {
            Ok(()) => Ok(()),
            Err(first_err) => {
                #[cfg(windows)]
                {
                    let backup_path = xcr_durable_fs::unique_sibling_tmp_path(&self.wal_path);
                    if std::fs::rename(&self.wal_path, &backup_path).is_ok() {
                        match xcr_durable_fs::rename_durably(replacement_path, &self.wal_path) {
                            Ok(()) => {
                                let _ = std::fs::remove_file(&backup_path);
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
            // Best-effort reopen of the untouched original WAL so `self` remains valid.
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

    /// Streams every contract, archival, shielded-pool, and extension snapshot record directly
    /// into `emit` without materializing the entire ledger into one `Vec<WalRecord>` or cloning
    /// `pq_pool_frontier` per chunk (`WAL Audit C-4`).
    fn stream_contract_snapshot_records(
        &self,
        anchor: Option<Hash32>,
        mut emit: impl FnMut(&WalRecord) -> io::Result<()>,
    ) -> io::Result<()> {
        let state = self.engine.state();
        for (&owner, vault) in &state.vaults {
            if vault.pending.is_empty() && vault.next_withdrawal_id == 1 {
                emit(&WalRecord::UpsertVault {
                    owner,
                    timelock_ms: vault.timelock_ms,
                    balance: vault.balance,
                    guardian_threshold: vault.guardian_threshold,
                    pq_guardian_root: vault.pq_guardian_root,
                })?;
            } else {
                emit(&WalRecord::UpsertVaultState {
                    tx_id: None,
                    owner,
                    vault: vault.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
        }
        for htlc in state.htlcs.values() {
            emit(&WalRecord::UpsertHtlc {
                htlc: htlc.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
        }
        for ch in state.pay_channels.values().filter(|c| !c.closed) {
            emit(&WalRecord::UpsertPayChan {
                channel: ch.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
        }
        for sv in state.script_vaults.values().filter(|v| !v.spent) {
            emit(&WalRecord::UpsertScriptVault {
                vault: sv.clone(),
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })?;
        }
        if !state.pq_pool_fast.is_empty() {
            emit(&state.pq_pool_fast.to_record())?;
        }
        if !state.signal_tally.is_empty() {
            emit(&state.signal_tally.to_record())?;
        }
        if !state.holder_tally.is_empty() {
            emit(&state.holder_tally.to_record())?;
        }

        let mut scratch: Vec<WalRecord> = Vec::new();
        if let Some(anchor_tx) = anchor {
            for st in state.session_states.values() {
                emit(&WalRecord::UpsertSessionState {
                    tx_id: anchor_tx,
                    state: st.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for a in state.tokens.values() {
                emit(&WalRecord::UpsertToken {
                    tx_id: anchor_tx,
                    asset: Some(a.clone()),
                    balance_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            let mut bal_chunk: Vec<(Address, Hash32, u64)> = Vec::with_capacity(32);
            for (&(o, aid), &u) in &state.asset_balances {
                if u > 0 {
                    bal_chunk.push((o, aid, u));
                    if bal_chunk.len() == 32 {
                        emit(&WalRecord::UpsertToken {
                            tx_id: anchor_tx,
                            asset: None,
                            balance_updates: std::mem::take(&mut bal_chunk),
                            account_updates: Vec::new(),
                            fee_burned: Amount::ZERO,
                        })?;
                    }
                }
            }
            if !bal_chunk.is_empty() {
                emit(&WalRecord::UpsertToken {
                    tx_id: anchor_tx,
                    asset: None,
                    balance_updates: bal_chunk,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for c in state.group_pledges.values().filter(|c| c.status == 0) {
                emit(&WalRecord::UpsertGroupPledge {
                    tx_id: anchor_tx,
                    group_pledge: c.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            let mut order_chunk: Vec<StoredOrder> = Vec::with_capacity(32);
            for o in state
                .book_orders
                .values()
                .filter(|o| !o.closed && o.remaining_units > 0)
            {
                order_chunk.push(o.clone());
                if order_chunk.len() == 32 {
                    emit(&WalRecord::UpsertOrderBook {
                        tx_id: anchor_tx,
                        order_updates: std::mem::take(&mut order_chunk),
                        asset_updates: Vec::new(),
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    })?;
                }
            }
            if !order_chunk.is_empty() {
                emit(&WalRecord::UpsertOrderBook {
                    tx_id: anchor_tx,
                    order_updates: order_chunk,
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            if let Some(rec) = state.order_seq_snapshot_record(anchor_tx) {
                emit(&rec)?;
            }
            for h in state.handles.values() {
                emit(&WalRecord::UpsertHandle {
                    tx_id: anchor_tx,
                    handle: h.clone(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for (&(owner, lid), &lseq) in &state.lane_nonces {
                emit(&WalRecord::UpsertLaneOrBundle {
                    tx_id: anchor_tx,
                    lane_update: Some((owner, lid, lseq)),
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for art in state.deeds.values() {
                emit(&WalRecord::UpsertDeedOrEndorsement {
                    tx_id: anchor_tx,
                    deed: Some(art.clone()),
                    endorsement: None,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for att in state.endorsements.values() {
                emit(&WalRecord::UpsertDeedOrEndorsement {
                    tx_id: anchor_tx,
                    deed: None,
                    endorsement: Some(att.clone()),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for prop in state.polls.values() {
                emit(&WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: Some(prop.clone()),
                    delegate_update: None,
                    shield: None,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for (&del, &delegate) in &state.poll_delegations {
                emit(&WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: None,
                    delegate_update: Some((del, delegate)),
                    shield: None,
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for sh in state.deposit_filters.values() {
                emit(&WalRecord::UpsertGovOrShield {
                    tx_id: anchor_tx,
                    poll: None,
                    delegate_update: None,
                    shield: Some(sh.clone()),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
        }

        // Stream `SnapshotPqPool` even when `spent_nullifiers` is empty (`anchor == None`), and
        // attach `pq_pool_frontier` ONLY on chunk 0 (`apply_pq_pool_mutations` preserves the
        // frontier whenever subsequent chunks pass an empty slice), avoiding per-chunk clones.
        let mut rolling_roots_iter = state
            .pq_pool_roots
            .iter()
            .filter(|r| !state.pq_pool_frozen_era_roots.contains(*r))
            .copied()
            .peekable();
        let has_pq_pool = !state.pq_pool_notes.is_empty()
            || !state.pq_pool_balance.is_zero()
            || !state.pq_pool_frontier.is_empty()
            || rolling_roots_iter.peek().is_some();
        if has_pq_pool {
            let mut note_chunks = state.pq_pool_notes.chunks(16);
            let mut chunk_idx = 0usize;
            loop {
                let notes_chunk = note_chunks.next();
                let mut roots_chunk = Vec::new();
                for _ in 0..1024 {
                    match rolling_roots_iter.next() {
                        Some(r) => roots_chunk.push(r),
                        None => break,
                    }
                }
                if chunk_idx > 0 && notes_chunk.is_none() && roots_chunk.is_empty() {
                    break;
                }
                let rec = WalRecord::SnapshotPqPool {
                    nullifiers: Vec::new(),
                    notes: notes_chunk.map_or_else(Vec::new, <[Vec<u8>]>::to_vec),
                    roots: roots_chunk,
                    frontier: if chunk_idx == 0 {
                        state.pq_pool_frontier.clone()
                    } else {
                        Vec::new()
                    },
                    pool_balance: state.pq_pool_balance,
                };
                emit(&rec)?;
                chunk_idx += 1;
            }
        }
        // Emit decoupled shielded-pool metadata (`total_notes`, `active_era`, `note_acc`,
        // `backup_root_384`, retired era roots, revival nullifiers) AFTER `SnapshotPqPool` so
        // replay restores exact `pq_pool_total_notes` even when old notes were pruned from RAM.
        state.push_pq_pool_meta_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;

        if let Some(anchor_tx) = anchor {
            for pool in state.liquidity_pools.values() {
                if pool.total_lp_shares > 0 || !pool.reserve_xcr.is_zero() || pool.reserve_asset > 0
                {
                    match pool.curve {
                        xcr_contracts::amm_pools::PoolCurve::ConstantProduct => {
                            emit(&WalRecord::UpsertLiquidityPool {
                                tx_id: anchor_tx,
                                pool: Some(pool.clone()),
                                lp_updates: Vec::new(),
                                order_updates: Vec::new(),
                                asset_updates: Vec::new(),
                                account_updates: Vec::new(),
                                fee_burned: Amount::ZERO,
                            })?;
                        }
                        xcr_contracts::amm_pools::PoolCurve::StableSwap { .. } => {
                            emit(&WalRecord::UpsertLiquidityPoolV2 {
                                tx_id: anchor_tx,
                                pool: Some(pool.clone()),
                                lp_updates: Vec::new(),
                                order_updates: Vec::new(),
                                asset_updates: Vec::new(),
                                account_updates: Vec::new(),
                                fee_burned: Amount::ZERO,
                            })?;
                        }
                    }
                }
            }
            let mut lp_chunk: Vec<(Address, Hash32, u64)> = Vec::with_capacity(32);
            for (&(o, aid), &s) in &state.amm_lp_shares {
                if s > 0 {
                    lp_chunk.push((o, aid, s));
                    if lp_chunk.len() == 32 {
                        emit(&WalRecord::UpsertLiquidityPool {
                            tx_id: anchor_tx,
                            pool: None,
                            lp_updates: std::mem::take(&mut lp_chunk),
                            order_updates: Vec::new(),
                            asset_updates: Vec::new(),
                            account_updates: Vec::new(),
                            fee_burned: Amount::ZERO,
                        })?;
                    }
                }
            }
            if !lp_chunk.is_empty() {
                emit(&WalRecord::UpsertLiquidityPool {
                    tx_id: anchor_tx,
                    pool: None,
                    lp_updates: lp_chunk,
                    order_updates: Vec::new(),
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for (feed, reps) in &state.price_feeds {
                for (&rep, &(price, ts)) in reps {
                    emit(&WalRecord::UpsertPriceOrFreeTransfer {
                        tx_id: anchor_tx,
                        oracle_report: Some((feed.clone(), rep, price, ts)),
                        free_slot: None,
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    })?;
                }
            }
            for (&(snd, day), &used) in &state.free_transfers_used_today {
                emit(&WalRecord::UpsertPriceOrFreeTransfer {
                    tx_id: anchor_tx,
                    oracle_report: None,
                    free_slot: Some((snd, day, used)),
                    account_updates: Vec::new(),
                    fee_burned: Amount::ZERO,
                })?;
            }
            for cl in state.held_payments.values().filter(|c| !c.closed) {
                emit(&WalRecord::UpsertHeldFundsOrBurn {
                    tx_id: anchor_tx,
                    held_payment: Some(cl.clone()),
                    drop_entry: None,
                    auto_onboard_account: None,
                    asset_supply_update: None,
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    total_burned_delta: Amount::ZERO,
                })?;
            }
            state.offline_allowance_snapshot(anchor_tx, &mut scratch);
            flush_snapshot_scratch(&mut scratch, &mut emit)?;
            for rp in state.drops.values().filter(|r| r.remaining_claims > 0) {
                emit(&WalRecord::UpsertHeldFundsOrBurn {
                    tx_id: anchor_tx,
                    held_payment: None,
                    drop_entry: Some(rp.clone()),
                    auto_onboard_account: None,
                    asset_supply_update: None,
                    asset_updates: Vec::new(),
                    account_updates: Vec::new(),
                    total_burned_delta: Amount::ZERO,
                })?;
            }
            for (&(owner, _), &(pk, role, bind_id)) in &state.role_proxies {
                if role > 0 {
                    emit(&WalRecord::UpsertRestrictedKey {
                        tx_id: anchor_tx,
                        proxy_bind: Some((owner, pk, role, bind_id)),
                        poll: None,
                        order_updates: Vec::new(),
                        asset_updates: Vec::new(),
                        account_updates: Vec::new(),
                        fee_burned: Amount::ZERO,
                    })?;
                }
            }
            for rec in state.trade_key_snapshot(anchor_tx) {
                emit(&rec)?;
            }
            for rec in state.cancellable_send_snapshot(anchor_tx) {
                emit(&rec)?;
            }
            state.push_copilot_snapshot(anchor_tx, &mut scratch);
            flush_snapshot_scratch(&mut scratch, &mut emit)?;
            state.push_milestone_pledge_snapshot(anchor_tx, &mut scratch);
            flush_snapshot_scratch(&mut scratch, &mut emit)?;
            state.push_recurring_mandate_snapshot(anchor_tx, &mut scratch);
            flush_snapshot_scratch(&mut scratch, &mut emit)?;
        }

        // Unanchored consensus state subsystems: always emitted even if `spent_nullifiers` is empty.
        state.push_guardian_snapshot(anchor, &mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_family_snapshot(anchor, &mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_legacy_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_estate_escrow_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_key_record_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_archive_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_release_handover_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_fee_year_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_work_rate_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_forwarding_phi_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_extensions_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_extension_locked_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_swap_offers_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_state_bond_locks_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
        state.push_compacted_legacies_snapshot(&mut scratch);
        flush_snapshot_scratch(&mut scratch, &mut emit)?;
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

            let minted_total = circulating_supply
                .checked_add(total_burned)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "synced circulating_supply + total_burned overflows Amount",
                    )
                })?;
            let epoch_rec = WalRecord::RecordEpochSettlement {
                epoch: latest_epoch,
                minted_emission: minted_total,
                worker_fees: Amount::ZERO,
                burned_fees: total_burned,
                payouts: Vec::new(),
            };
            write_buffered_frame(&mut tmp, &mut write_buf, seq, &epoch_rec)?;
            seq = seq.saturating_add(1);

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
        if let Err(e) = self.replace_wal_file_atomically(&tmp_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        // Remove stale `.parity` and `.pending` sidecars from the replaced WAL BEFORE reopening
        // (`NODE-05`), then generate fresh RAID-6 parity syndromes for the newly imported WAL.
        let _ = std::fs::remove_file(wal_raid6_ecc::parity_sidecar_path(&self.wal_path));
        let _ = std::fs::remove_file(crate::ledger::group_pending_path(&self.wal_path));
        let wal_path = self.wal_path.clone();
        let disk_state = self.disk_state.clone();
        *self = Self::open_with_legacy_supply_floor(&wal_path, floor_bps, floor_from_epoch)?;
        self.disk_state = disk_state;
        let _ = wal_raid6_ecc::write_wal_parity_sidecar(&wal_path);
        debug_assert_eq!(self.record_count(), seq);
        debug_assert_eq!(self.latest_epoch, latest_epoch);
        debug_assert_eq!(self.circulating_supply, circulating_supply);
        Ok(())
    }

    /// Atomically and durably replaces this ledger's WAL with a pre-verified staging WAL
    /// (`staged_path`) and reloads in-memory state from it. The staged file is `fsync`ed before
    /// the rename and its folder after it, whatever the caller already synced.
    pub fn adopt_staged_wal(&mut self, staged_path: &Path) -> io::Result<()> {
        let floor_bps = self.engine.state().legacy_supply_floor_bps;
        let floor_from_epoch = self.engine.state().legacy_supply_floor_from_epoch;
        let disk_state = self.disk_state.clone();
        OpenOptions::new()
            .write(true)
            .open(staged_path)?
            .sync_all()?;
        self.replace_wal_file_atomically(staged_path)?;
        // Remove stale `.parity` and `.pending` sidecars belonging to the replaced WAL (`NODE-05`).
        let _ = std::fs::remove_file(wal_raid6_ecc::parity_sidecar_path(&self.wal_path));
        let _ = std::fs::remove_file(crate::ledger::group_pending_path(&self.wal_path));
        let wal_path = self.wal_path.clone();
        *self = Self::open_with_legacy_supply_floor(&wal_path, floor_bps, floor_from_epoch)?;
        self.disk_state = disk_state;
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

    /// Streams every canonical checkpoint [`WalRecord`] in deterministic replay order without
    /// duplicating `LedgerState` in RAM, seamlessly merging any cold-evicted accounts from the
    /// attached [`crate::DiskStateStore`].
    fn stream_all_checkpoint_records(
        &self,
        mut emit: impl FnMut(&WalRecord) -> io::Result<()>,
    ) -> io::Result<()> {
        let state = self.engine.state();
        let anchor_tx = state.default_snapshot_anchor();

        if state.latest_epoch.0 > 0
            || !state.circulating_supply.is_zero()
            || !state.total_burned.is_zero()
            || !state.miner_balances.is_empty()
        {
            // H-4: Stream `miner_balances` payouts in <= 65_536-entry slices without
            // materializing all lifetime miners into one `Vec`.
            let minted_emission = state.circulating_supply.saturating_add(state.total_burned);
            if state.miner_balances.is_empty() {
                let rec = WalRecord::RecordEpochSettlement {
                    epoch: state.latest_epoch,
                    minted_emission,
                    worker_fees: Amount::ZERO,
                    burned_fees: state.total_burned,
                    payouts: Vec::new(),
                };
                emit(&rec)?;
            } else {
                let mut payout_chunk: Vec<(Address, Amount)> = Vec::with_capacity(
                    state
                        .miner_balances
                        .len()
                        .min(MAX_PAYOUTS_PER_SETTLEMENT_FRAME),
                );
                let mut chunk_idx = 0usize;
                for (&addr, &amt) in &state.miner_balances {
                    payout_chunk.push((addr, amt));
                    if payout_chunk.len() == MAX_PAYOUTS_PER_SETTLEMENT_FRAME {
                        let rec = WalRecord::RecordEpochSettlement {
                            epoch: state.latest_epoch,
                            minted_emission: if chunk_idx == 0 {
                                minted_emission
                            } else {
                                Amount::ZERO
                            },
                            worker_fees: Amount::ZERO,
                            burned_fees: if chunk_idx == 0 {
                                state.total_burned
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
                        epoch: state.latest_epoch,
                        minted_emission: if chunk_idx == 0 {
                            minted_emission
                        } else {
                            Amount::ZERO
                        },
                        worker_fees: Amount::ZERO,
                        burned_fees: if chunk_idx == 0 {
                            state.total_burned
                        } else {
                            Amount::ZERO
                        },
                        payouts: payout_chunk,
                    };
                    emit(&rec)?;
                }
            }
        }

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
        let mut emitted_hot_indexed = 0usize;
        for &address in state.account_index.index_to_addr.values() {
            if let Some(stored) = state.accounts.get(&address) {
                emitted_hot_indexed += 1;
                let rec = WalRecord::UpsertAccount {
                    address,
                    public_key: stored.public_key,
                    state: stored.state.clone(),
                };
                emit(&rec)?;
            } else if self.has_cold_evicted_accounts
                && let Some(stored) = self.load_account_cold_or_hot(&address)?
            {
                let rec = WalRecord::UpsertAccount {
                    address,
                    public_key: stored.public_key,
                    state: stored.state,
                };
                emit(&rec)?;
            }
        }
        if emitted_hot_indexed < state.accounts.len() {
            for (&address, stored) in &state.accounts {
                if state.account_index.addr_to_index.contains_key(&address) {
                    continue;
                }
                let rec = WalRecord::UpsertAccount {
                    address,
                    public_key: stored.public_key,
                    state: stored.state.clone(),
                };
                emit(&rec)?;
            }
        }
        if self.has_cold_evicted_accounts
            && let Some(store) = self.disk_state.as_ref()
        {
            store.for_each_range(
                Some(COLD_ACCOUNT_PREFIX),
                Some(COLD_ACCOUNT_END),
                |_key, value| {
                    let (address, stored) = decode_cold_account(value)?;
                    if state.accounts.contains_key(&address)
                        || state.account_index.addr_to_index.contains_key(&address)
                    {
                        return Ok(true);
                    }
                    let rec = WalRecord::UpsertAccount {
                        address,
                        public_key: stored.public_key,
                        state: stored.state,
                    };
                    emit(&rec)?;
                    Ok(true)
                },
            )?;
        }
        for (&address, bundle) in &state.key_bundles {
            let rec = WalRecord::PublishKeyBundle {
                address,
                bundle: bundle.clone(),
            };
            emit(&rec)?;
        }
        self.stream_contract_snapshot_records(anchor_tx, emit)
    }

    /// Atomically compacts the WAL into a minimal lossless checkpoint snapshot in **zero-reload
    /// streaming mode** (`[S2-EXIST-4]`): streams directly from live state (+ any cold-evicted
    /// accounts in [`crate::DiskStateStore`]) through a 64 KiB `BufWriter`, atomically swaps
    /// `credit.wal`, and rebases subsequent WAL frame sequence numbers in place without ever
    /// allocating a second `LedgerState` or re-running `recompute_state_tree()`.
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

        let (tmp_file, tmp_path) = xcr_durable_fs::open_unique_sibling_tmp(&self.wal_path)?;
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
        if let Err(e) = self.replace_wal_file_atomically(&tmp_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        // Remove stale `.parity` and `.pending` sidecars belonging to the replaced WAL (`NODE-05`).
        let _ = std::fs::remove_file(wal_raid6_ecc::parity_sidecar_path(&self.wal_path));
        let _ = std::fs::remove_file(crate::ledger::group_pending_path(&self.wal_path));

        // Reopen the newly compacted WAL at EOF and rebase `seq_offset` in place — ZERO full-WAL
        // read-back, ZERO second `LedgerState` allocation, ZERO `recompute_state_tree()` spike!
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
