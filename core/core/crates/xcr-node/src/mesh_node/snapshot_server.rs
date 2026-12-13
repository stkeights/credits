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

use super::*;
use xcr_crypto::Sha256;

/// The ledger as it stood right after one seal this node applied, kept to serve joiners once
/// the next seal's certificate attests its root.
///
/// Spent nullifiers and finalized txs are held as CoW [`xcr_state::SharedSet`]s frozen at pin
/// time (`O(1)` clone) so sealing does not materialize one [`SyncItem`] per historical entry
/// until a joiner is served or a snapshot file is written.
pub(super) struct SealSnapshot {
    /// The epoch of the seal it was taken right after.
    pub(super) epoch: EpochId,
    pub(super) root: Hash32,
    /// Header through stealth UTXOs (before spent nullifiers in serve order).
    pub(super) head: Arc<Vec<SyncItem>>,
    pub(super) spent_nullifiers: xcr_state::SharedSet<Hash32>,
    /// Contract records and miner balances (between nullifiers and finalized txs).
    pub(super) mid: Arc<Vec<SyncItem>>,
    pub(super) finalized_txs: xcr_state::SharedSet<Hash32>,
    /// Lazily expanded full item list for serving / disk encode.
    materialized: std::sync::OnceLock<Arc<Vec<SyncItem>>>,
}

impl SealSnapshot {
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

    /// Snapshot whose full item list is already known (disk load / tests).
    pub(super) fn from_materialized_items(
        epoch: EpochId,
        root: Hash32,
        items: Arc<Vec<SyncItem>>,
    ) -> Self {
        let snap = Self {
            epoch,
            root,
            head: Arc::clone(&items),
            spent_nullifiers: xcr_state::SharedSet::new(),
            mid: Arc::new(Vec::new()),
            finalized_txs: xcr_state::SharedSet::new(),
            materialized: std::sync::OnceLock::new(),
        };
        let _ = snap.materialized.set(items);
        snap
    }
}

/// Snapshots kept: the one the latest certificate attests, and the one the next will.
pub(super) const SEAL_SNAPSHOTS_KEPT: usize = 2;

/// The root a validator's precommit attests for the state it held right after a seal: the
/// ledger's state root together with the digest of every item of its catch-up snapshot
/// ([`SnapshotDigest`]). The state root alone leaves out what the ledger tree does not hold,
/// such as the fees waiting for the next seal, the finalized transaction ids and the reward
/// tallies; with the digest, nothing a joiner adopts from a snapshot is left unproven.
pub(super) fn attested_snapshot_root(ledger_root: &Hash32, items_digest: &Hash32) -> Hash32 {
    domain_hash(
        "XCR.NODE.SNAPSHOT_ROOT.V1",
        &[ledger_root.as_bytes(), items_digest.as_bytes()],
    )
}

/// A running digest of a snapshot's state items, in the order they are served. It leaves out
/// what is proven another way: the chain of seals and the validator key bundles its
/// certificates need (checked against the certificates), and hybrid account key bundles (each
/// must hash to its account's key commitment, `PersistentLedger::key_bundle_fits`).
pub(super) struct SnapshotDigest {
    hasher: Sha256,
    buf: Vec<u8>,
}

impl SnapshotDigest {
    pub(super) fn new() -> Self {
        let mut hasher = Sha256::new();
        let domain = "XCR.NODE.SNAPSHOT_ITEMS.V1";
        hasher.update(&(domain.len() as u32).to_le_bytes());
        hasher.update(domain.as_bytes());
        Self {
            hasher,
            buf: Vec::new(),
        }
    }

    /// Whether `item` is part of the digest.
    pub(super) fn covers(item: &SyncItem) -> bool {
        !matches!(
            item,
            SyncItem::KeyBundle { .. }
                | SyncItem::ValidatorKeyBundle(_)
                | SyncItem::GenesisSealLink { .. }
                | SyncItem::SealLink { .. }
                | SyncItem::HandoverSealLink { .. }
                | SyncItem::Unrecognized { .. }
        )
    }

    pub(super) fn add(&mut self, item: &SyncItem) {
        if !Self::covers(item) {
            return;
        }
        self.buf.clear();
        item.encode_into(&mut self.buf);
        self.hasher.update(&(self.buf.len() as u64).to_le_bytes());
        self.hasher.update(&self.buf);
    }

    pub(super) fn finish(self) -> Hash32 {
        Hash32(self.hasher.finalize())
    }
}

/// Digests a sealed catch-up snapshot without allocating SyncItems for every nullifier / tx.
/// Item order matches [`build_seal_snapshot`] / historical [`build_sync_items`].
#[allow(clippy::too_many_arguments)]
pub(super) fn digest_seal_snapshot(
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i64,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: &SyncItem,
) -> Hash32 {
    let mut digest = SnapshotDigest::new();
    let header = SyncItem::Header {
        active_epoch,
        settled_epoch: ledger.latest_epoch,
        active_epoch_seed,
        circulating_supply: ledger.circulating_supply,
        total_burned: ledger.total_burned,
        endurance_balance: endurance_pool.balance,
        unsettled_fee_bits,
        seal_time_unix,
    };
    digest.add(&header);
    digest.add(body);
    for (&address, sp) in &ledger.accounts {
        digest.add(&SyncItem::Account {
            address,
            public_key: sp.public_key,
            state: sp.state.clone(),
        });
    }
    // Key bundles are excluded from the digest (`SnapshotDigest::covers`).
    for (&address, &amount) in &ledger.stealth_utxos {
        digest.add(&SyncItem::StealthUtxo { address, amount });
    }
    for &nullifier in &ledger.spent_nullifiers {
        digest.add(&SyncItem::SpentNullifier(nullifier));
    }
    let anchor = ledger
        .spent_nullifiers
        .iter()
        .find(|h| ledger.finalized_txs.contains(h))
        .or_else(|| ledger.spent_nullifiers.iter().next())
        .copied();
    for rec in ledger.contract_snapshot_records(anchor) {
        digest.add(&SyncItem::ContractRecord(rec.to_tagged_bytes()));
    }
    for (&address, &amount) in &ledger.miner_balances {
        digest.add(&SyncItem::MinerBalance { address, amount });
    }
    for &tx_id in &ledger.finalized_txs {
        digest.add(&SyncItem::FinalizedTx(tx_id));
    }
    digest.finish()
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

/// Builds a catch-up [`SealSnapshot`] body (without root) using CoW-frozen nullifier / tx sets.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_seal_snapshot(
    epoch: EpochId,
    root: Hash32,
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i64,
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

    let anchor = spent_nullifiers
        .iter()
        .find(|h| finalized_txs.contains(h))
        .or_else(|| spent_nullifiers.iter().next())
        .copied();
    let mut mid = Vec::new();
    for rec in ledger.contract_snapshot_records(anchor) {
        mid.push(SyncItem::ContractRecord(rec.to_tagged_bytes()));
    }
    for (&address, &amount) in &ledger.miner_balances {
        mid.push(SyncItem::MinerBalance { address, amount });
    }

    SealSnapshot {
        epoch,
        root,
        head: Arc::new(head),
        spent_nullifiers,
        mid: Arc::new(mid),
        finalized_txs,
        materialized: std::sync::OnceLock::new(),
    }
}

/// Compatibility: materialize the full item list (tests / callers that still want a Vec).
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn build_sync_items(
    active_epoch: EpochId,
    active_epoch_seed: Hash32,
    endurance_pool: &SecurityEndurancePool,
    unsettled_fee_bits: i64,
    seal_time_unix: u64,
    ledger: &PersistentLedger,
    body: SyncItem,
) -> Vec<SyncItem> {
    let snap = build_seal_snapshot(
        EpochId(0),
        Hash32::ZERO,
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
