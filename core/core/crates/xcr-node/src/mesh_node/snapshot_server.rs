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
pub(super) struct SealSnapshot {
    /// The epoch of the seal it was taken right after.
    pub(super) epoch: EpochId,
    pub(super) root: Hash32,
    pub(super) items: Arc<Vec<SyncItem>>,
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

/// The state a catch-up snapshot carries, taken right after the seal of epoch
/// `active_epoch - 1` (`body`) was applied: the epoch the seal opened, the ledger, and the seal's
/// contents. The chain of seals that proves it is added when the snapshot is served.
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
    let mut items = Vec::with_capacity(2 + ledger.accounts.len() + ledger.stealth_utxos.len() + 8);
    items.push(SyncItem::Header {
        active_epoch,
        settled_epoch: ledger.latest_epoch,
        active_epoch_seed,
        circulating_supply: ledger.circulating_supply,
        total_burned: ledger.total_burned,
        endurance_balance: endurance_pool.balance,
        unsettled_fee_bits,
        seal_time_unix,
    });
    items.push(body);
    for (&address, sp) in &ledger.accounts {
        items.push(SyncItem::Account {
            address,
            public_key: sp.public_key,
            state: sp.state.clone(),
        });
    }
    for (&address, bundle) in &ledger.key_bundles {
        items.push(SyncItem::KeyBundle {
            address,
            bundle: bundle.clone(),
        });
    }
    for (&address, &amount) in &ledger.stealth_utxos {
        items.push(SyncItem::StealthUtxo { address, amount });
    }
    for &nullifier in &ledger.spent_nullifiers {
        items.push(SyncItem::SpentNullifier(nullifier));
    }
    // Every contract's state, as the same records WAL compaction writes. They are anchored to a
    // transaction id the joiner already gets as both spent and finalized, so applying them
    // changes nothing but the contract state.
    let anchor = ledger
        .spent_nullifiers
        .iter()
        .find(|h| ledger.finalized_txs.contains(h))
        .or_else(|| ledger.spent_nullifiers.iter().next())
        .copied();
    for rec in ledger.contract_snapshot_records(anchor) {
        items.push(SyncItem::ContractRecord(rec.to_tagged_bytes()));
    }
    for (&address, &amount) in &ledger.miner_balances {
        items.push(SyncItem::MinerBalance { address, amount });
    }
    for &tx_id in &ledger.finalized_txs {
        items.push(SyncItem::FinalizedTx(tx_id));
    }
    items
}
