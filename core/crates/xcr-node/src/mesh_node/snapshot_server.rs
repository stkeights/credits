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

//! Serving attested catch-up snapshots to joining peers: snapshot digests, pinned snapshot cache,
//! and building sync item streams from sealed ledger state.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure canonical snapshot item ordering, digests, and attested state-root
//!   commitments (`StateCommitment`) delegate to `xcr_epoch_kernel::snapshot_commitment`; this
//!   module retains local CoW snapshot caching and serving orchestration.

use super::*;
pub(super) use xcr_epoch_kernel::snapshot_commitment::{
    MultiWidthSnapshotDigest, SnapshotItemsDigest, attested_snapshot_commitment,
    commitment_root_prefix, snapshot_contract_anchor,
};
#[cfg(test)]
pub(super) use xcr_epoch_kernel::snapshot_commitment::{SnapshotDigest, attested_snapshot_root};
use xcr_primitives::{DigestWidth, StateCommitment};

/// The ledger as it stood right after one seal this node applied, kept to serve joiners once
/// the next seal's certificate attests its commitment.
///
/// Spent nullifiers and finalized txs are held as CoW [`xcr_state::SharedSet`]s frozen at pin
/// time (`O(1)` clone) so sealing does not materialize one [`SyncItem`] per historical entry
/// until a joiner is served or a snapshot file is written.
pub(super) struct SealSnapshot {
    /// The epoch of the seal it was taken right after.
    pub(super) epoch: EpochId,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) root: Hash32,
    pub(super) commitment: StateCommitment,
    /// Header through stealth UTXOs (before spent nullifiers in serve order).
    pub(super) head: Arc<Vec<SyncItem>>,
    pub(super) spent_nullifiers: xcr_state::SharedSet<Hash32>,
    /// Contract records and miner balances (between nullifiers and finalized txs).
    pub(super) mid: Arc<Vec<SyncItem>>,
    pub(super) finalized_txs: xcr_state::SharedSet<Hash32>,
    /// Lazily expanded full item list for serving / disk encode, shared across shallow clones
    /// so background persistence never materializes `O(|State|)` items on the consensus thread (`C-3`).
    materialized: Arc<std::sync::OnceLock<Arc<Vec<SyncItem>>>>,
}

impl SealSnapshot {
    /// `O(1)` shallow clone sharing `Arc` slices and CoW [`xcr_state::SharedSet`]s so the
    /// background snapshot writer can serialize off the main consensus loop (`C-3`).
    pub(super) fn clone_shallow(&self) -> Self {
        Self {
            epoch: self.epoch,
            root: self.root,
            commitment: self.commitment,
            head: Arc::clone(&self.head),
            spent_nullifiers: self.spent_nullifiers.clone(),
            mid: Arc::clone(&self.mid),
            finalized_txs: self.finalized_txs.clone(),
            materialized: Arc::clone(&self.materialized),
        }
    }

    /// Total number of [`SyncItem`]s carried by this snapshot (`u64`) without forcing
    /// materialization.
    pub(super) fn item_count(&self) -> u64 {
        if let Some(items) = self.materialized.get() {
            return items.len() as u64;
        }
        (self.head.len() as u64)
            .saturating_add(self.spent_nullifiers.len() as u64)
            .saturating_add(self.mid.len() as u64)
            .saturating_add(self.finalized_txs.len() as u64)
    }
    /// Full sync item list in attested order (builds once).
    pub(super) fn items(&self) -> Arc<Vec<SyncItem>> {
        Arc::clone(self.materialized.get_or_init(|| {
            let mut all = Vec::with_capacity(
                self.head.len()
                    + self.spent_nullifiers.len()
                    + self.mid.len()
                    + self.finalized_txs.len(),
            );
            all.extend(self.head.iter().cloned());
            all.extend(
                self.spent_nullifiers
                    .iter()
                    .copied()
                    .map(SyncItem::SpentNullifier),
            );
            all.extend(self.mid.iter().cloned());
            all.extend(
                self.finalized_txs
                    .iter()
                    .copied()
                    .map(SyncItem::FinalizedTx),
            );
            Arc::new(all)
        }))
    }

    /// Snapshot whose full item list is already known (disk load / tests, V1 256-bit root).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn from_materialized_items(
        epoch: EpochId,
        root: Hash32,
        items: Arc<Vec<SyncItem>>,
    ) -> Self {
        Self::from_materialized_commitment(epoch, StateCommitment::v1(root), items)
    }

    /// Snapshot whose full item list and versioned [`StateCommitment`] are already known.
    pub(super) fn from_materialized_commitment(
        epoch: EpochId,
        commitment: StateCommitment,
        items: Arc<Vec<SyncItem>>,
    ) -> Self {
        let snap = Self {
            epoch,
            root: commitment_root_prefix(&commitment),
            commitment,
            head: Arc::clone(&items),
            spent_nullifiers: xcr_state::SharedSet::new(),
            mid: Arc::new(Vec::new()),
            finalized_txs: xcr_state::SharedSet::new(),
            materialized: Arc::new(std::sync::OnceLock::new()),
        };
        let _ = snap.materialized.set(items);
        snap
    }
}

/// Snapshots kept: the one the latest certificate attests, and the one the next will.
pub(super) const SEAL_SNAPSHOTS_KEPT: usize = 2;

/// Digests a sealed catch-up snapshot at `width` without allocating SyncItems for every nullifier / tx.
/// Item order matches [`build_seal_snapshot`] / historical [`build_sync_items`].
#[allow(clippy::too_many_arguments)]
pub(super) fn digest_seal_snapshot_for_width(
    width: DigestWidth,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: &SyncItem,
) -> SnapshotItemsDigest {
    let anchor = snapshot_contract_anchor(ledger);
    let contract_records = ledger.contract_snapshot_records(anchor);
    xcr_epoch_kernel::snapshot_commitment::digest_seal_snapshot_for_width(
        width,
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        body,
        &contract_records,
    )
}

/// Digests a sealed catch-up snapshot at 256-bit V1 width (used by legacy/V1 tests).
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn digest_seal_snapshot(
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: &SyncItem,
) -> Hash32 {
    let anchor = snapshot_contract_anchor(ledger);
    let contract_records = ledger.contract_snapshot_records(anchor);
    xcr_epoch_kernel::snapshot_commitment::digest_seal_snapshot(
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        body,
        &contract_records,
    )
}

/// How long a catch-up snapshot stays pinned after its last page was requested.
pub(super) const SYNC_SNAPSHOT_IDLE: Duration = Duration::from_secs(30);
/// The most catch-up snapshots a node keeps at once.
pub(super) const MAX_PINNED_SYNC_SNAPSHOTS: usize = 4;

/// The catch-up snapshots this node is serving.
///
/// A joiner pages through one snapshot from start to finish. New transactions keep changing
/// the ledger meanwhile, so each snapshot stays pinned, under its own id, while joiners use it.
/// New joiners share the latest snapshot while the state it was built from is unchanged.
pub(super) struct SyncSnapshotCache<K, V> {
    pub(super) next_id: u64,
    pub(super) latest: Option<(K, u64)>,
    pub(super) pinned: BTreeMap<u64, (Arc<V>, Instant)>,
}

/// One page request's answer from [`SyncSnapshotCache::serve`].
pub(super) struct ServedSnapshot<V> {
    pub(super) id: u64,
    pub(super) items: Arc<V>,
    /// True when the joiner must start this snapshot from index 0.
    pub(super) restart: bool,
}

impl<K: PartialEq, V> SyncSnapshotCache<K, V> {
    pub(super) fn new(first_id: u64) -> Self {
        Self {
            next_id: first_id.max(1),
            latest: None,
            pinned: BTreeMap::new(),
        }
    }

    /// Serves a request for snapshot `requested` (0 asks for a new one). The joiner keeps
    /// its pinned snapshot if it still exists; otherwise it gets the latest snapshot, built
    /// with `build` only if the state, as described by `key`, has changed.
    pub(super) fn serve(
        &mut self,
        requested: u64,
        now: Instant,
        key: impl FnOnce() -> K,
        build: impl FnOnce() -> V,
    ) -> ServedSnapshot<V> {
        self.pinned
            .retain(|_, (_, used)| now.saturating_duration_since(*used) < SYNC_SNAPSHOT_IDLE);
        if requested != 0
            && let Some((items, used)) = self.pinned.get_mut(&requested)
        {
            *used = now;
            return ServedSnapshot {
                id: requested,
                items: Arc::clone(items),
                restart: false,
            };
        }
        let key = key();
        if let Some((latest_key, id)) = &self.latest
            && *latest_key == key
            && let Some((items, used)) = self.pinned.get_mut(id)
        {
            *used = now;
            return ServedSnapshot {
                id: *id,
                items: Arc::clone(items),
                restart: true,
            };
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let items = Arc::new(build());
        while self.pinned.len() >= MAX_PINNED_SYNC_SNAPSHOTS {
            let Some(oldest) = self
                .pinned
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(id, _)| *id)
            else {
                break;
            };
            self.pinned.remove(&oldest);
        }
        self.pinned.insert(id, (Arc::clone(&items), now));
        self.latest = Some((key, id));
        ServedSnapshot {
            id,
            items,
            restart: true,
        }
    }
}

/// Builds a catch-up [`SealSnapshot`] body using CoW-frozen nullifier / tx sets.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_seal_snapshot(
    epoch: EpochId,
    commitment: StateCommitment,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: SyncItem,
) -> SealSnapshot {
    let mut head = Vec::with_capacity(2 + ledger.accounts.len() + ledger.stealth_utxos.len() + 8);
    head.push(SyncItem::Header {
        active_epoch,
        settled_epoch: ledger.latest_epoch,
        active_epoch_seed,
        circulating_supply: ledger.circulating_supply,
        total_burned: ledger.total_burned,
        endurance_balance: endurance_pool.balance,
        unsettled_fee_bits,
        seal_time_unix,
    });
    head.push(body);
    for (&address, sp) in &ledger.accounts {
        head.push(SyncItem::Account {
            address,
            public_key: sp.public_key,
            state: sp.state.clone(),
        });
    }
    for (&address, bundle) in &ledger.key_bundles {
        head.push(SyncItem::KeyBundle {
            address,
            bundle: bundle.clone(),
        });
    }
    for (&address, &amount) in &ledger.stealth_utxos {
        head.push(SyncItem::StealthUtxo { address, amount });
    }

    let spent_nullifiers = ledger.spent_nullifiers.clone();
    let finalized_txs = ledger.finalized_txs.clone();

    let anchor = snapshot_contract_anchor(ledger);
    let mut mid = Vec::new();
    for rec in ledger.contract_snapshot_records(anchor) {
        mid.push(SyncItem::ContractRecord(rec.to_tagged_bytes()));
    }
    for (&address, &amount) in &ledger.miner_balances {
        mid.push(SyncItem::MinerBalance { address, amount });
    }

    SealSnapshot {
        epoch,
        root: commitment_root_prefix(&commitment),
        commitment,
        head: Arc::new(head),
        spent_nullifiers,
        mid: Arc::new(mid),
        finalized_txs,
        materialized: Arc::new(std::sync::OnceLock::new()),
    }
}

/// Compatibility: materialize the full item list (tests / callers that still want a Vec).
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn build_sync_items(
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i128,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: SyncItem,
) -> Vec<SyncItem> {
    let snap = build_seal_snapshot(
        EpochId(0),
        StateCommitment::v1(Hash32::ZERO),
        active_epoch,
        active_epoch_seed,
        endurance_pool,
        unsettled_fee_bits,
        seal_time_unix,
        ledger,
        body,
    );
    snap.items().as_ref().clone()
}
