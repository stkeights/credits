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

//! The ledger store: opening and replaying the log, and appending records to it.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::{fs, io};

use xcr_primitives::Address;

use crate::wal_frame_io::{WalFrame, undecodable_wal_frame};
use crate::wal_record::{WAL_MAGIC, WalRecord};
use crate::{wal_damage, wal_raid6_ecc};
use xcr_state::LedgerState;
use xcr_state::account_spending::{DailyLimitExceeded, FreeTransferOffSealDay};

/// A record the ledger rules refused, as an input error.
fn refused_input(refusal: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, refusal)
}

/// A record the ledger rules refused because it could only come from damage or a faulty
/// build, as a data error.
fn refused_data(refusal: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, refusal)
}

/// The Account an append was refused for because it would have gone over its daily limit, if
/// `error` is such a refusal.
pub fn over_daily_limit(error: &io::Error) -> Option<Address> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<DailyLimitExceeded>())
        .map(|refused| refused.address)
}

/// The sender of a free transfer an append was refused for because it named another day than
/// the seal's, if `error` is such a refusal.
pub fn free_transfer_off_seal_day(error: &io::Error) -> Option<Address> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<FreeTransferOffSealDay>())
        .map(|refused| refused.sender)
}

impl std::ops::Deref for PersistentLedger {
    type Target = LedgerState;

    fn deref(&self) -> &LedgerState {
        &self.state
    }
}

impl std::ops::DerefMut for PersistentLedger {
    fn deref_mut(&mut self) -> &mut LedgerState {
        &mut self.state
    }
}

/// The error an append returns while [`PersistentLedger::preflight`] is running.
#[derive(Debug)]
pub(crate) struct PreflightStop;

impl std::fmt::Display for PreflightStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the ledger is only being checked: nothing may be appended")
    }
}

impl std::error::Error for PreflightStop {}

/// Whether `error` is an append refused because the ledger was only being checked
/// ([`PersistentLedger::preflight`]).
pub fn is_preflight_stop(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<PreflightStop>())
}

/// The error an append returns when it would lower the balance of an Account, or change how a
/// Account may spend, and the ledger was told that Account is not to be spent from
/// ([`PersistentLedger::restrict_debited_accounts`]).
#[derive(Debug)]
pub(crate) struct UndeclaredDebit(Address);

impl std::fmt::Display for UndeclaredDebit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Pocket {} is not among the Pockets this may spend from",
            self.0.short_hex()
        )
    }
}

impl std::error::Error for UndeclaredDebit {}

/// The Account an append was refused for because it was not among the Accounts the ledger was
/// allowed to spend from ([`PersistentLedger::restrict_debited_accounts`]), if `error` is such a refusal.
pub fn undeclared_debit(error: &io::Error) -> Option<Address> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<UndeclaredDebit>())
        .map(|refused| refused.0)
}

/// The error an append returns when the record would set the balance of an Account the ledger
/// does not hold. Applying such a record would change nothing for that address, so whatever
/// the record meant to pay there would be lost.
#[derive(Debug)]
pub(crate) struct UnknownAccount(Address);

impl std::fmt::Display for UnknownAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "there is no Pocket {} to set a balance for",
            self.0.short_hex()
        )
    }
}

impl std::error::Error for UnknownAccount {}

/// The address an append was refused for because the record set a balance for it and the
/// ledger holds no Account there, if `error` is such a refusal.
pub fn unknown_account(error: &io::Error) -> Option<Address> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<UnknownAccount>())
        .map(|refused| refused.0)
}

/// Which Accounts appended records may spend from, and which they did
/// ([`PersistentLedger::track_debited_accounts`], [`PersistentLedger::restrict_debited_accounts`]).
#[derive(Debug, Default)]
pub(crate) struct SpendGuard {
    /// The only Accounts that may be spent from; `None` lets any be.
    allowed: Option<BTreeSet<Address>>,
    /// The Accounts records spent from, or tried to, since the guard was set.
    spent: BTreeSet<Address>,
}

/// Crash-safe WAL-backed materialized state store for a Credits node: the ledger state
/// ([`LedgerState`], which it dereferences to) and the log it is kept in.
pub struct PersistentLedger {
    pub(crate) state: LedgerState,
    pub(crate) wal_path: PathBuf,
    pub(crate) wal_file: File,
    pub(crate) write_buf: Vec<u8>,
    pub(crate) next_seq: u64,
    pub(crate) unflushed_count: usize,
    /// Set while a caller only wants to know whether an operation would change the ledger
    /// ([`Self::preflight`]): appends are refused, and counted.
    pub(crate) preflight_records: Option<usize>,
    /// The frames of the group being built ([`Self::begin_group`]), not yet written.
    pub(crate) group: Option<Vec<u8>>,
    /// The time last given to [`Self::prune_closed_contracts`].
    pub(crate) pruned_at_unix: u64,
    /// Buffer used by [`Self::dry_run_operation`] and [`Self::execute_atomic_operation`] to
    /// evaluate multi-record operations sequentially on staged state without touching disk.
    pub(crate) staged_op: Option<(LedgerState, Vec<WalRecord>)>,
    /// Set while the Accounts that appended records spend from are watched or limited.
    pub(crate) spend_guard: Option<SpendGuard>,
}

impl PersistentLedger {
    /// Opens or creates a WAL file at `wal_path`, replaying all verified frames and automatically
    /// truncating any trailing torn write at EOF.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`], leaving the file untouched, when a frame in the
    /// middle of the log fails its check and an intact frame follows it: that is damage to data
    /// already on the disk, not a torn write, and cutting there would silently drop every record
    /// after it. [`crate::cut_wal_at_damage`] repairs such a log once an operator chooses to.
    ///
    /// Besides I/O errors and a bad header, this returns [`io::ErrorKind::InvalidData`] when a
    /// frame's checksum verifies but this build cannot decode it: either its tag is unknown (the WAL
    /// was written by a newer version of Credits) or its payload does not parse. Such a frame was
    /// written whole, so the file is left exactly as it is rather than truncated.
    pub fn open(wal_path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_with_legacy_supply_floor(wal_path, 0, 0)
    }

    /// Opens the log the way [`Self::open`] does, and checks each settlement against the supply
    /// floor `legacy_supply_floor_bps` from `legacy_supply_floor_from_epoch` onward. `0` is the
    /// networks that have no floor: their settlements replay exactly as before.
    pub fn open_with_legacy_supply_floor(
        wal_path: impl AsRef<Path>,
        legacy_supply_floor_bps: u16,
        legacy_supply_floor_from_epoch: u64,
    ) -> io::Result<Self> {
        let wal_path = wal_path.as_ref().to_path_buf();
        if let Some(parent) = wal_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        if wal_path.exists() {
            // Heal bit-rot when the parity sidecar can. Hard-fail only on unrecoverable
            // stripe damage (more than two bad sectors). Missing or junk sidecars stay soft
            // so a bad `.parity` file cannot brick an otherwise intact WAL.
            match wal_raid6_ecc::verify_and_heal_wal_file(&wal_path) {
                Ok(_) => {}
                Err(e)
                    if e.kind() == io::ErrorKind::InvalidData
                        && e.to_string().contains("exceeds 2") =>
                {
                    return Err(e);
                }
                Err(_) => {}
            }
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&wal_path)?;

        // A seal's records are one group. Finish or roll back a group a crash left half
        // written before any frame of it is replayed.
        recover_pending_group(&wal_path, &mut file)?;

        let file_len = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;

        let mut ledger = Self {
            wal_path,
            wal_file: file,
            write_buf: Vec::with_capacity(512),
            next_seq: 1,
            unflushed_count: 0,
            preflight_records: None,
            group: None,
            pruned_at_unix: 0,
            staged_op: None,
            spend_guard: None,
            state: {
                let mut state = LedgerState::new();
                state.legacy_supply_floor_bps = legacy_supply_floor_bps;
                state.legacy_supply_floor_from_epoch = legacy_supply_floor_from_epoch;
                state
            },
        };

        if file_len == 0 {
            ledger.wal_file.write_all(&WAL_MAGIC)?;
            ledger.wal_file.sync_data()?;
            // A new log's folder entry must reach the disk too, or a power cut can lose the
            // whole file along with every record later synced into it.
            xcr_durable_fs::sync_parent_dir(&ledger.wal_path)?;
            return Ok(ledger);
        }

        if file_len < WAL_MAGIC.len() as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid XCRWAL01 header magic",
            ));
        }

        // Replay every verified frame. A frame that fails its check ends the log if nothing
        // intact follows it (a torn tail, cut off below); if an intact frame does follow, the
        // log was damaged in the middle and the node stops rather than drop the records after
        // the damage (`wal_damage`).
        let replay_file = ledger.wal_file.try_clone()?;
        let wal_path = ledger.wal_path.clone();
        let walk = wal_damage::walk_wal(&replay_file, file_len, |frame| {
            let (offset, seq, tag) = (frame.offset, frame.seq, frame.tag);
            // The checksum verifies, so this frame was written whole: it is not a torn tail and
            // must never be cut off. A record this build cannot read stops the node instead.
            let Some(record) = WalRecord::decode(tag, frame.payload) else {
                return Err(undecodable_wal_frame(&wal_path, offset, seq, tag));
            };
            // A record that would create money in the shielded pool stops the node: the
            // WAL is damaged or was written by a faulty build (E18).
            ledger.check_pq_pool_record(&record).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "WAL {} record seq {seq} (byte offset {offset}): {e}; the file has been \
                         left untouched",
                        wal_path.display()
                    ),
                )
            })?;
            ledger.refuse_epoch_settlement(&record).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "WAL {} record seq {seq} (byte offset {offset}): {e}; the file has been \
                         left untouched",
                        wal_path.display()
                    ),
                )
            })?;
            ledger.apply_in_memory(record, false);
            ledger.next_seq = seq + 1;
            Ok(())
        })?;
        drop(replay_file);
        if let Some(damage) = walk.damage {
            return Err(damage.into_error(&ledger.wal_path));
        }
        let valid_offset = walk.valid_end;

        ledger.recompute_state_tree();

        if valid_offset < file_len {
            ledger.wal_file.set_len(valid_offset)?;
        }
        ledger.wal_file.seek(SeekFrom::End(0))?;
        ledger.wal_file.sync_data()?;
        Ok(ledger)
    }

    /// Runs `operation` against the ledger without letting it change anything. The first
    /// record the operation tries to append stops it: the append fails with an error that
    /// [`is_preflight_stop`] recognises, which the operation is expected to pass up. Returns
    /// what the operation returned and whether it tried to append.
    ///
    /// Stopping at the first append matters: an operation that carried on would read the
    /// ledger back expecting to find what it had just written.
    pub fn preflight<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> (T, bool) {
        let outer = self.preflight_records.replace(0);
        let out = operation(self);
        let stopped = self.preflight_records.take().unwrap_or(0);
        self.preflight_records = outer.map(|n| n + stopped);
        (out, stopped > 0)
    }

    /// Refuses an append while [`Self::preflight`] is running.
    pub(crate) fn stop_if_preflight(&mut self) -> io::Result<()> {
        match self.preflight_records.as_mut() {
            Some(stopped) => {
                *stopped += 1;
                Err(io::Error::other(PreflightStop))
            }
            None => Ok(()),
        }
    }

    /// From now until [`Self::end_spend_guard`], notes every Account an appended record spends
    /// from. Used with [`Self::preflight`] to learn which Accounts an operation would spend
    /// from without running it.
    pub fn track_debited_accounts(&mut self) {
        self.spend_guard = Some(SpendGuard::default());
    }

    /// From now until [`Self::end_spend_guard`], refuses any record that spends from an Account
    /// outside `allowed`, with an error [`undeclared_debit`] recognises. Nothing of a refused
    /// record is applied.
    ///
    /// A node sets this while it runs the operations of a seal, to the Accounts the seal
    /// reserves. Those Accounts stand exactly alike on every node when the seal runs; any other
    /// Account may have an instant payment on its way that some nodes have applied and others
    /// have not, so an operation that took money from it would succeed on one node and fail on
    /// another. Refusing it everywhere keeps every node the same.
    pub fn restrict_debited_accounts(&mut self, allowed: BTreeSet<Address>) {
        self.spend_guard = Some(SpendGuard {
            allowed: Some(allowed),
            spent: BTreeSet::new(),
        });
    }

    /// Stops watching or limiting spenders and returns the Accounts that were spent from, or
    /// that a refused record tried to spend from, since the guard was set.
    pub fn end_spend_guard(&mut self) -> BTreeSet<Address> {
        self.spend_guard
            .take()
            .map(|guard| guard.spent)
            .unwrap_or_default()
    }

    /// The number of records appended to this ledger since it was created.
    pub fn record_count(&self) -> u64 {
        self.next_seq
    }

    /// Evaluates `operation` across **all** WAL records it emits on a staged copy of
    /// [`LedgerState`], restoring `self.state` afterwards without writing anything to disk
    /// (`NODE-01`). Unlike [`Self::preflight`], multi-record operations run to completion so
    /// every intermediate spender and every subsequent record's guards are checked.
    pub fn dry_run_operation<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> (T, usize) {
        let outer = self.staged_op.take();
        self.staged_op = Some((self.state.clone(), Vec::new()));
        let out = operation(self);
        let (backup, staged) = self.staged_op.take().expect("staged_op initialized");
        let count = staged.len();
        self.state = backup;
        self.staged_op = outer;
        (out, count)
    }

    /// Runs `operation` on staged [`LedgerState`] and, only if `operation` succeeds (`Ok`),
    /// commits all emitted records atomically via [`Self::append_batch_nosync`] (`NODE-01`).
    /// On any error, `self.state` and `credit.wal` remain completely untouched.
    pub fn execute_atomic_operation<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<T> {
        let outer = self.staged_op.take();
        self.staged_op = Some((self.state.clone(), Vec::new()));
        let result = operation(self);
        let (backup, staged) = self.staged_op.take().expect("staged_op initialized");
        self.state = backup;
        self.staged_op = outer;
        match result {
            Ok(val) => {
                if !staged.is_empty() {
                    self.append_batch_internal(staged, false)?;
                }
                Ok(val)
            }
            Err(e) => Err(e),
        }
    }

    /// The Accounts `record` spends from relative to `state`: every Account whose balance decreases,
    /// whose `daily_spent` increases, whose spending key/nonce/limits change, or that pays an
    /// upfront XCR fee/slot/escrow inside a composite swap/bundle/order record (`NODE-01`).
    pub(crate) fn debited_accounts_of_state(
        state: &LedgerState,
        record: &WalRecord,
    ) -> Vec<Address> {
        let mut out: Vec<Address> = Vec::new();
        let mut push_unique = |addr: Address| {
            if !out.contains(&addr) {
                out.push(addr);
            }
        };

        for (address, new_balance) in record.account_updates() {
            if state
                .accounts
                .get(address)
                .is_some_and(|held| *new_balance < held.state.balance)
            {
                push_unique(*address);
            }
        }

        if let WalRecord::UpsertAccount {
            address,
            public_key,
            state: new_pstate,
        } = record
            && let Some(held) = state.accounts.get(address)
        {
            let only_credited = *public_key == held.public_key
                && new_pstate.balance >= held.state.balance
                && new_pstate.nonce == held.state.nonce
                && new_pstate.daily_spent == held.state.daily_spent
                && new_pstate.daily_limit == held.state.daily_limit
                && new_pstate.current_day == held.state.current_day
                && new_pstate.aux_commitment == held.state.aux_commitment;
            if !only_credited {
                push_unique(*address);
            }
        }

        if let WalRecord::RecordFastFinality {
            sender,
            new_balance,
            new_daily_spent,
            new_nonce,
            ..
        } = record
            && let Some(held) = state.accounts.get(sender)
            && (*new_balance < held.state.balance
                || *new_daily_spent > held.state.daily_spent
                || *new_nonce != held.state.nonce)
        {
            push_unique(*sender);
        }

        // A key change changes how the Account may spend: the seal that runs it must reserve
        // the Account (`docs/CONSENSUS_PONC.md` §4.2.2, `docs/KEY_ROTATION_PLAN.md` §4,
        // problem 3), so no payment signed by the old key is voted on across it.
        if let WalRecord::SetKeyRecord {
            address,
            tx_id: Some(_),
            ..
        } = record
            && state.accounts.contains_key(address)
        {
            push_unique(*address);
        }

        // Intra-record transient XCR debits (`NODE-01`): operations that debit fee or trade
        // budget from an account's Account before crediting swap/bundle/refund proceeds back.
        match record {
            WalRecord::UpsertLaneOrBundle {
                lane_update,
                asset_updates,
                account_updates,
                fee_burned,
                ..
            } => {
                if let Some((owner, _, _)) = lane_update
                    && state.accounts.contains_key(owner)
                {
                    push_unique(*owner);
                }
                for (owner, asset_id, new_units) in asset_updates {
                    let prev = state
                        .asset_balances
                        .get(&(*owner, *asset_id))
                        .copied()
                        .unwrap_or(0);
                    if *new_units < prev && state.accounts.contains_key(owner) {
                        push_unique(*owner);
                    }
                }
                if !fee_burned.is_zero()
                    && account_updates.len() == 1
                    && state.accounts.contains_key(&account_updates[0].0)
                {
                    push_unique(account_updates[0].0);
                }
            }
            WalRecord::UpsertLiquidityPool {
                lp_updates,
                asset_updates,
                ..
            } => {
                for (owner, asset_id, new_lp) in lp_updates {
                    let prev = state
                        .amm_lp_shares
                        .get(&(*owner, *asset_id))
                        .copied()
                        .unwrap_or(0);
                    if *new_lp < prev && state.accounts.contains_key(owner) {
                        push_unique(*owner);
                    }
                }
                for (owner, asset_id, new_units) in asset_updates {
                    let prev = state
                        .asset_balances
                        .get(&(*owner, *asset_id))
                        .copied()
                        .unwrap_or(0);
                    if *new_units < prev && state.accounts.contains_key(owner) {
                        push_unique(*owner);
                    }
                }
            }
            WalRecord::UpsertOrderBook {
                order_updates,
                asset_updates,
                ..
            } => {
                for (owner, asset_id, new_units) in asset_updates {
                    let prev = state
                        .asset_balances
                        .get(&(*owner, *asset_id))
                        .copied()
                        .unwrap_or(0);
                    if *new_units < prev && state.accounts.contains_key(owner) {
                        push_unique(*owner);
                    }
                }
                for ord in order_updates {
                    if ord.closed
                        && state
                            .book_orders
                            .get(&ord.order_id)
                            .is_some_and(|prev| !prev.closed)
                        && state.accounts.contains_key(&ord.maker)
                    {
                        push_unique(ord.maker);
                    }
                }
            }
            WalRecord::UpsertTradeKey { key, .. } => {
                if state.accounts.contains_key(&key.owner) {
                    push_unique(key.owner);
                }
            }
            WalRecord::UpsertRestrictedKey {
                proxy_bind: Some((owner, _, _, _)),
                ..
            } => {
                if state.accounts.contains_key(owner) {
                    push_unique(*owner);
                }
            }
            WalRecord::UpsertPriceOrFreeTransfer {
                oracle_report,
                free_slot,
                ..
            } => {
                if let Some((_, reporter, _, _)) = oracle_report
                    && state.accounts.contains_key(reporter)
                {
                    push_unique(*reporter);
                }
                if let Some((sender, _, _)) = free_slot
                    && state.accounts.contains_key(sender)
                {
                    push_unique(*sender);
                }
            }
            _ => {}
        }

        out
    }

    /// The Accounts `record` spends from: those whose balance it lowers, and one it replaces
    /// with anything but the same Account holding more.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn debited_accounts_of(&self, record: &WalRecord) -> Vec<Address> {
        Self::debited_accounts_of_state(&self.state, record)
    }

    /// Refuses `record` if it sets the balance of an Account `state` does not hold.
    fn refuse_unknown_accounts_in(state: &LedgerState, record: &WalRecord) -> io::Result<()> {
        match record
            .account_updates()
            .iter()
            .find(|(address, _)| !state.accounts.contains_key(address))
        {
            Some((address, _)) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                UnknownAccount(*address),
            )),
            None => Ok(()),
        }
    }

    /// Refuses `record` if it sets the balance of an Account this ledger does not hold. A record
    /// read back from the WAL is not checked: it was checked when it was appended.
    fn refuse_unknown_accounts(&self, record: &WalRecord) -> io::Result<()> {
        Self::refuse_unknown_accounts_in(&self.state, record)
    }

    /// Applies the spend guard against `state` for `record`.
    fn guard_spending_with_state(
        guard_opt: &mut Option<SpendGuard>,
        state: &LedgerState,
        record: &WalRecord,
    ) -> io::Result<()> {
        let Some(guard) = guard_opt.as_mut() else {
            return Ok(());
        };
        let spenders = Self::debited_accounts_of_state(state, record);
        let refused = spenders.iter().copied().find(|address| {
            guard
                .allowed
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(address))
        });
        guard.spent.extend(spenders);
        match refused {
            Some(address) => Err(io::Error::other(UndeclaredDebit(address))),
            None => Ok(()),
        }
    }

    /// Applies the spend guard to `record` before it is appended.
    fn guard_spending(&mut self, record: &WalRecord) -> io::Result<()> {
        Self::guard_spending_with_state(&mut self.spend_guard, &self.state, record)
    }

    /// Starts a group: until [`Self::commit_group`], appended records change the ledger in
    /// memory at once but are written to the WAL together, in one write and one `fsync`. A
    /// node applies a seal this way (the operations it runs, what falls due, the payouts), so
    /// a seal costs one `fsync` however much it does, and a node that stops part-way through
    /// has written none of it.
    pub fn begin_group(&mut self) {
        debug_assert!(self.group.is_none(), "a group is already open");
        self.group.get_or_insert_with(Vec::new);
    }

    /// Writes the open group's records to the WAL and waits for them to reach the disk.
    ///
    /// The whole group lands, or none of it does. The bytes are synced into a pending file
    /// first, naming the log's length before them. A crash while they are appended leaves
    /// that file, and the next open cuts the log back and writes the group again
    /// ([`recover_pending_group`]).
    pub fn commit_group(&mut self) -> io::Result<()> {
        let Some(frames) = self.group.take() else {
            return Ok(());
        };
        if frames.is_empty() {
            return Ok(());
        }
        // H-1: Flush any prior `append_nosync` frames before snapshotting `len_before` so
        // crash recovery cannot cut past unsynced records.
        self.flush_wal()?;
        let len_before = self.wal_file.metadata()?.len();
        let pending = group_pending_path(&self.wal_path);
        let mut staged = Vec::with_capacity(8 + frames.len());
        staged.extend_from_slice(&len_before.to_le_bytes());
        staged.extend_from_slice(&frames);
        xcr_durable_fs::replace_file_durably(&pending, &staged)?;
        if let Err(e) = self.wal_file.write_all(&frames) {
            // H-1: Roll back any partial write so subsequent appends don't corrupt the tail.
            let _ = self.wal_file.set_len(len_before);
            let _ = self.wal_file.seek(SeekFrom::End(0));
            return Err(e);
        }
        self.wal_file.sync_data()?;
        let _ = fs::remove_file(&pending);
        let _ = xcr_durable_fs::sync_parent_dir(&self.wal_path);
        self.unflushed_count = 0;
        Ok(())
    }

    /// Encodes `record`'s frame where it will be written from: the open group if there is one,
    /// otherwise the (cleared) write buffer. Returns its sequence number and whether it went to
    /// a group. A record that could not be read back is refused here, before it has changed
    /// anything (`WalRecord::encode_frame_into`).
    fn stage_frame(&mut self, record: &WalRecord) -> io::Result<(u64, bool)> {
        let seq = self.next_seq;
        match self.group.as_mut() {
            Some(frames) => record.encode_frame_into(seq, frames).map(|()| (seq, true)),
            None => {
                self.write_buf.clear();
                record
                    .encode_frame_into(seq, &mut self.write_buf)
                    .map(|()| (seq, false))
            }
        }
    }

    /// Appends `record` to the WAL, waits for it to reach the disk (`fsync`), and updates the
    /// materialized state.
    pub fn append(&mut self, record: WalRecord) -> io::Result<u64> {
        self.refuse_unknown_accounts(&record)?;
        self.check_pq_pool_record(&record).map_err(refused_data)?;
        self.refuse_epoch_settlement(&record)
            .map_err(refused_data)?;
        self.guard_spending(&record)?;
        self.refuse_over_daily_limit(&record)
            .map_err(refused_input)?;
        self.refuse_free_transfer_off_seal_day(&record)
            .map_err(refused_input)?;
        self.stop_if_preflight()?;
        if self.staged_op.is_some() {
            self.write_buf.clear();
            let seq = self.next_seq
                + self
                    .staged_op
                    .as_ref()
                    .map_or(0, |(_, recs)| recs.len() as u64);
            record.encode_frame_into(seq, &mut self.write_buf)?;
            if let Some((_, recs)) = self.staged_op.as_mut() {
                recs.push(record.clone());
            }
            self.apply_in_memory(record, false);
            return Ok(seq);
        }
        let (seq, grouped) = self.stage_frame(&record)?;
        if !grouped {
            let len_before = self.wal_file.metadata()?.len();
            if let Err(e) = self.wal_file.write_all(&self.write_buf) {
                let _ = self.wal_file.set_len(len_before);
                let _ = self.wal_file.seek(SeekFrom::End(0));
                return Err(e);
            }
            self.wal_file.sync_data()?;
            self.unflushed_count = 0;
        }
        self.apply_in_memory(record, true);
        self.next_seq += 1;
        Ok(seq)
    }

    /// Appends `record` to the OS kernel WAL buffer (`~5 us`) and updates materialized state
    /// immediately; pair with periodic `flush_wal()` for high-throughput group-commit `fsync`.
    pub fn append_nosync(&mut self, record: WalRecord) -> io::Result<u64> {
        self.refuse_unknown_accounts(&record)?;
        self.check_pq_pool_record(&record).map_err(refused_data)?;
        self.refuse_epoch_settlement(&record)
            .map_err(refused_data)?;
        self.guard_spending(&record)?;
        self.refuse_over_daily_limit(&record)
            .map_err(refused_input)?;
        self.refuse_free_transfer_off_seal_day(&record)
            .map_err(refused_input)?;
        self.stop_if_preflight()?;
        if self.staged_op.is_some() {
            self.write_buf.clear();
            let seq = self.next_seq
                + self
                    .staged_op
                    .as_ref()
                    .map_or(0, |(_, recs)| recs.len() as u64);
            record.encode_frame_into(seq, &mut self.write_buf)?;
            if let Some((_, recs)) = self.staged_op.as_mut() {
                recs.push(record.clone());
            }
            self.apply_in_memory(record, false);
            return Ok(seq);
        }
        let (seq, grouped) = self.stage_frame(&record)?;
        if !grouped {
            let len_before = self.wal_file.metadata()?.len();
            if let Err(e) = self.wal_file.write_all(&self.write_buf) {
                let _ = self.wal_file.set_len(len_before);
                let _ = self.wal_file.seek(SeekFrom::End(0));
                return Err(e);
            }
            self.unflushed_count += 1;
        }
        self.apply_in_memory(record, true);
        self.next_seq += 1;
        Ok(seq)
    }

    /// Issues a single hardware `sync_data()` (`fsync`) if any group-commit records are buffered.
    pub fn flush_wal(&mut self) -> io::Result<()> {
        if self.unflushed_count > 0 {
            self.wal_file.sync_data()?;
            self.unflushed_count = 0;
        }
        Ok(())
    }

    /// Appends a batch of WAL records in a single buffered write + single `sync_data()` (`fsync`).
    /// All of the batch is written or none of it: every frame is checked across cumulative staged
    /// state (`NODE-11`) and encoded before the first one is written or applied.
    pub fn append_batch(&mut self, records: Vec<WalRecord>) -> io::Result<()> {
        self.append_batch_internal(records, true)
    }

    fn append_batch_internal(&mut self, records: Vec<WalRecord>, sync_now: bool) -> io::Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut staged = self.state.clone();
        let mut staged_guard = self.spend_guard.as_ref().map(|g| SpendGuard {
            allowed: g.allowed.clone(),
            spent: g.spent.clone(),
        });
        for rec in &records {
            Self::refuse_unknown_accounts_in(&staged, rec)?;
            staged.check_pq_pool_record(rec).map_err(refused_data)?;
            staged.refuse_epoch_settlement(rec).map_err(refused_data)?;
            if let Err(e) = Self::guard_spending_with_state(&mut staged_guard, &staged, rec) {
                self.spend_guard = staged_guard;
                return Err(e);
            }
            staged.refuse_over_daily_limit(rec).map_err(refused_input)?;
            staged
                .refuse_free_transfer_off_seal_day(rec)
                .map_err(refused_input)?;
            staged.apply_in_memory(rec.clone(), false);
        }
        self.spend_guard = staged_guard;
        self.stop_if_preflight()?;
        if self.staged_op.is_some() {
            let base_seq = self.next_seq
                + self
                    .staged_op
                    .as_ref()
                    .map_or(0, |(_, recs)| recs.len() as u64);
            self.write_buf.clear();
            for (idx, rec) in records.iter().enumerate() {
                rec.encode_frame_into(base_seq + idx as u64, &mut self.write_buf)?;
            }
            for rec in records {
                if let Some((_, recs)) = self.staged_op.as_mut() {
                    recs.push(rec.clone());
                }
                self.apply_in_memory(rec, false);
            }
            return Ok(());
        }
        self.write_buf.clear();
        let total_hint: usize = records.iter().map(|r| 29 + r.payload_size_hint()).sum();
        self.write_buf.reserve(total_hint);
        let mut seq = self.next_seq;
        for rec in &records {
            rec.encode_frame_into(seq, &mut self.write_buf)?;
            seq += 1;
        }
        match self.group.as_mut() {
            Some(frames) => frames.extend_from_slice(&self.write_buf),
            None => {
                let len_before = self.wal_file.metadata()?.len();
                if let Err(e) = self.wal_file.write_all(&self.write_buf) {
                    let _ = self.wal_file.set_len(len_before);
                    let _ = self.wal_file.seek(SeekFrom::End(0));
                    return Err(e);
                }
                if sync_now {
                    self.wal_file.sync_data()?;
                    self.unflushed_count = 0;
                } else {
                    self.unflushed_count += records.len();
                }
            }
        }
        for rec in records {
            self.apply_in_memory(rec, true);
        }
        self.next_seq = seq;
        Ok(())
    }
}

/// `<wal>.pending`: the last group commit, kept until that group is synced into the log.
pub(crate) fn group_pending_path(wal_path: &Path) -> PathBuf {
    let mut name = wal_path.as_os_str().to_owned();
    name.push(".pending");
    PathBuf::from(name)
}

/// Finishes a group commit a crash interrupted. The pending file holds the log's length
/// before the group and the group's bytes. When the log already ends with those bytes, the
/// pending file is only removed. When the log holds a prefix of them, it is cut back and the
/// whole group is written. A pending file that does not match this log is removed and the
/// log is left as it is.
fn recover_pending_group(wal_path: &Path, file: &mut File) -> io::Result<()> {
    let pending = group_pending_path(wal_path);
    let raw = match fs::read(&pending) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if raw.len() < 8 {
        let _ = fs::remove_file(&pending);
        return Ok(());
    }
    let len_before = u64::from_le_bytes(raw[..8].try_into().expect("8 bytes"));
    let group = &raw[8..];
    let wal_len = file.metadata()?.len();
    if group.is_empty() || !pending_group_matches(file, wal_len, len_before, group)? {
        let _ = fs::remove_file(&pending);
        return Ok(());
    }
    let end = len_before.saturating_add(group.len() as u64);
    if wal_len < end {
        file.set_len(len_before)?;
        file.seek(SeekFrom::Start(len_before))?;
        file.write_all(group)?;
        file.sync_data()?;
    }
    let _ = fs::remove_file(&pending);
    let _ = xcr_durable_fs::sync_parent_dir(wal_path);
    Ok(())
}

/// `true` when every byte of the log past `len_before`, up to the group's length, is that
/// group's prefix. A log shorter than `len_before` does not match.
fn pending_group_matches(
    file: &mut File,
    wal_len: u64,
    len_before: u64,
    group: &[u8],
) -> io::Result<bool> {
    if wal_len < len_before {
        return Ok(false);
    }
    let have = ((wal_len - len_before) as usize).min(group.len());
    file.seek(SeekFrom::Start(len_before))?;
    let mut got = vec![0u8; have];
    file.read_exact(&mut got)?;
    Ok(got == group[..have])
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `PreflightStop` (docs/NAMING_MIGRATION.md)"
)]
pub(crate) type CheckOnlyStop = PreflightStop;
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `is_preflight_stop` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub fn is_check_only_stop(error: &io::Error) -> bool {
    is_preflight_stop(error)
}
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `UndeclaredDebit` (docs/NAMING_MIGRATION.md)"
)]
pub(crate) type UndeclaredSpender = UndeclaredDebit;
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `undeclared_debit` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub fn undeclared_spender(error: &io::Error) -> Option<Address> {
    undeclared_debit(error)
}
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `UnknownAccount` (docs/NAMING_MIGRATION.md)"
)]
pub(crate) type UnknownPocket = UnknownAccount;
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `unknown_account` (docs/NAMING_MIGRATION.md)"
)]
#[inline]
pub fn unknown_pocket(error: &io::Error) -> Option<Address> {
    unknown_account(error)
}
#[allow(dead_code, clippy::too_many_arguments)]
impl PersistentLedger {
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `preflight` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn check_only<T>(&mut self, operation: impl FnOnce(&mut Self) -> T) -> (T, bool) {
        Self::preflight(self, operation)
    }
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `stop_if_preflight` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub(crate) fn stop_if_check_only(&mut self) -> io::Result<()> {
        Self::stop_if_preflight(self)
    }
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `track_debited_accounts` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn watch_spenders(&mut self) {
        Self::track_debited_accounts(self)
    }
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `restrict_debited_accounts` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn allow_spenders(&mut self, allowed: BTreeSet<Address>) {
        Self::restrict_debited_accounts(self, allowed)
    }
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `debited_accounts_of_state` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub(crate) fn spenders_of_state(state: &LedgerState, record: &WalRecord) -> Vec<Address> {
        Self::debited_accounts_of_state(state, record)
    }
    #[cfg_attr(not(test), allow(dead_code))]
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `debited_accounts_of` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub(crate) fn spenders_of(&self, record: &WalRecord) -> Vec<Address> {
        Self::debited_accounts_of(self, record)
    }
}
// xcr-rename: keep-end
