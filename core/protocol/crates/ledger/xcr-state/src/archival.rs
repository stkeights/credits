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

//! **Sovereign Dormant Account Cold-Archival & `<1 KB` Stateless Revival** (`archival`).
//!
//! Keeps validator hot RAM flat on consumer laptops over decades without ever confiscating,
//! taxing, or freezing inactive user funds:
//! - Accounts untouched for `>= dormant_threshold_epochs` (default `1,051,200` = 2 years of
//!   1-minute epochs) are compacted out of hot `PersistentLedger.accounts` into an immutable
//!   32-byte `ArchiveRoot` (`DormantArchiveTree`).
//! - Whenever the owner returns—even 50 years later—presenting `(ArchivedAccountLeaf,
//!   ArchiveInclusionProof)` revives 100% of their `balance`, `nonce`, and `public_key` into hot
//!   state in 1 RTT while recording a one-time `revival_nullifier` so the snapshot cannot be
//!   replayed twice.
//!
//! # What stays in hot state
//!
//! Archiving is part of the ledger: [`LedgerState::archive_plan`] and
//! [`LedgerState::revival_record`] give the records that are logged ([`ArchiveRecord`]), replayed, kept by
//! compaction, sent in catch-up sync and covered by the state root.
//!
//! An archived address keeps a 20-byte [`ArchivedAccountStub`] in hot state until every one of
//! its archived accounts has been revived. The stub holds the address's **nonce floor**: the
//! highest nonce it had reached when archived. An account created for that address while the stub
//! exists (someone pays it before its owner returns) starts at the floor, never at `0`, so none
//! of the owner's earlier signed payments can be replayed against the new balance. Reviving
//! then **merges** the archived balance into whatever the address holds by now and keeps the
//! higher nonce.

use std::collections::{BTreeMap, BTreeSet};

use xcr_crypto::{HybridKeyBundle, PublicKey, SignatureScheme, domain_hash};
use xcr_primitives::{AccountState, Address, Amount, EpochId, Hash32};

use crate::radix_merkle::RadixMerkleSet;
use crate::{LedgerState, StoredAccount, WalRecord};

pub mod wire;

/// WAL tag of [`WalRecord::Archive`].
pub const TAG_ARCHIVE: u8 = 47;
/// Most accounts one [`ArchiveRecord::Archive`] may compact. Keeps the record (64 KiB) within
/// what catch-up sync carries in one contract record (96 KiB).
pub const MAX_ARCHIVE_BATCH: usize = 2_048;
/// Roots and stubs per [`ArchiveRecord::Snapshot`]: at most 70 KiB a record, for the same reason.
const SNAPSHOT_CHUNK: usize = 800;

/// Default inactivity horizon before cold-archiving (`2 years` = `1,051,200` 1-minute epochs).
pub const DEFAULT_DORMANT_THRESHOLD_EPOCHS: u64 = 1_051_200;
/// Maximum number of recent non-nullifier fast-payment transaction IDs retained in hot RAM
/// (`SR-15`). Older fast-payment replay remains prevented by `AccountState::nonce` and
/// `ArchivedAccountStub::nonce_floor`.
pub const MAX_RECENT_FAST_TX_IDS: usize = 65_536;

/// Full lossless snapshot of a cold-archived `Spending Account`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchivedAccountLeaf {
    pub address: Address,
    pub public_key: PublicKey,
    pub balance: Amount,
    pub nonce: u64,
    pub daily_limit: Amount,
    pub archived_at_epoch: EpochId,
    /// The Account's spare commitment (`AccountState::aux_commitment`), so that it comes back
    /// with the Account. [`Hash32::ZERO`] while unset.
    pub aux_commitment: Hash32,
}

/// How many bytes an archived Account takes: 97 for the Account and 32 for its spare commitment.
pub const ARCHIVED_ACCOUNT_LEAF_BYTES: usize = 129;

impl ArchivedAccountLeaf {
    /// A leaf whose spare commitment is unset hashes under V1 as it did before the slot
    /// existed; one whose slot is set hashes under V2 with the commitment.
    pub fn hash(&self) -> Hash32 {
        let epoch = self.archived_at_epoch.0.to_le_bytes();
        let balance = self.balance.bits().to_le_bytes();
        let nonce = self.nonce.to_le_bytes();
        let daily_limit = self.daily_limit.bits().to_le_bytes();
        let scheme = [self.public_key.scheme as u8];
        let mut parts: Vec<&[u8]> = vec![
            self.address.as_bytes(),
            &scheme,
            self.public_key.merkle_root.as_bytes(),
            &balance,
            &nonce,
            &daily_limit,
            &epoch,
        ];
        if self.aux_commitment == Hash32::ZERO {
            return domain_hash("XCR.ARCHIVE.POCKET_LEAF.V1", &parts);
        }
        parts.push(self.aux_commitment.as_bytes());
        domain_hash("XCR.ARCHIVE.POCKET_LEAF.V2", &parts)
    }

    /// The one-time mark that this exact archived account was revived from `archive_root`. It is
    /// keyed by the archive, the epoch it was made in and the whole leaf, so an address archived
    /// more than once has a distinct mark for each of its archived accounts.
    pub fn revival_nullifier(&self, archive_root: &Hash32) -> Hash32 {
        domain_hash(
            "XCR.ARCHIVE.REVIVE_NULLIFIER.V2",
            &[
                archive_root.as_bytes(),
                &self.archived_at_epoch.0.to_le_bytes(),
                self.hash().as_bytes(),
            ],
        )
    }

    /// The leaf in [`ARCHIVED_ACCOUNT_LEAF_BYTES`] bytes.
    pub fn to_bytes(&self) -> [u8; ARCHIVED_ACCOUNT_LEAF_BYTES] {
        let mut out = [0u8; ARCHIVED_ACCOUNT_LEAF_BYTES];
        out[0..32].copy_from_slice(self.address.as_bytes());
        out[32] = self.public_key.scheme as u8;
        out[33..65].copy_from_slice(self.public_key.merkle_root.as_bytes());
        out[65..73].copy_from_slice(&self.balance.bits().to_le_bytes());
        out[73..81].copy_from_slice(&self.nonce.to_le_bytes());
        out[81..89].copy_from_slice(&self.daily_limit.bits().to_le_bytes());
        out[89..97].copy_from_slice(&self.archived_at_epoch.0.to_le_bytes());
        out[97..129].copy_from_slice(self.aux_commitment.as_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != ARCHIVED_ACCOUNT_LEAF_BYTES {
            return None;
        }
        let scheme = SignatureScheme::from_u8(bytes[32])?;
        Some(Self {
            address: Address::from_bytes(bytes[0..32].try_into().ok()?),
            public_key: PublicKey {
                scheme,
                merkle_root: Hash32::from_bytes(bytes[33..65].try_into().ok()?),
            },
            balance: Amount::from_bits(u64::from_le_bytes(bytes[65..73].try_into().ok()?)),
            nonce: u64::from_le_bytes(bytes[73..81].try_into().ok()?),
            daily_limit: Amount::from_bits(u64::from_le_bytes(bytes[81..89].try_into().ok()?)),
            archived_at_epoch: EpochId(u64::from_le_bytes(bytes[89..97].try_into().ok()?)),
            aux_commitment: Hash32::from_bytes(bytes[97..129].try_into().ok()?),
        })
    }
}

/// Compact `O(log2 N)` Merkle inclusion proof inside a `DormantArchiveTree`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveInclusionProof {
    pub leaf_index: u32,
    pub siblings: Vec<Hash32>,
}

impl ArchiveInclusionProof {
    pub fn verify(&self, leaf: &ArchivedAccountLeaf, expected_archive_root: &Hash32) -> bool {
        let mut cur = leaf.hash();
        let mut idx = self.leaf_index as usize;
        for sibling in &self.siblings {
            cur = if idx & 1 == 0 {
                domain_hash(
                    "XCR.ARCHIVE.MERKLE_NODE.V1",
                    &[cur.as_bytes(), sibling.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.ARCHIVE.MERKLE_NODE.V1",
                    &[sibling.as_bytes(), cur.as_bytes()],
                )
            };
            idx >>= 1;
        }
        &cur == expected_archive_root
    }

    pub fn byte_len(&self) -> usize {
        4 + self.siblings.len() * 32
    }
}

/// Immutable cold-archive Merkle tree built over a batch of dormant accounts.
#[derive(Clone, Debug)]
pub struct DormantArchiveTree {
    leaves: Vec<ArchivedAccountLeaf>,
    levels: Vec<Vec<Hash32>>,
}

impl DormantArchiveTree {
    pub fn build(mut leaves: Vec<ArchivedAccountLeaf>) -> Self {
        leaves.sort_by_key(|l| l.address);
        leaves.dedup_by(|a, b| a.address == b.address);

        let empty = domain_hash("XCR.ARCHIVE.EMPTY.V1", &[]);
        let padded = leaves.len().max(2).next_power_of_two();
        let mut lvl0 = Vec::with_capacity(padded);
        for l in &leaves {
            lvl0.push(l.hash());
        }
        lvl0.resize(padded, empty);

        let mut levels = vec![lvl0];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.as_chunks::<2>().0 {
                next.push(domain_hash(
                    "XCR.ARCHIVE.MERKLE_NODE.V1",
                    &[pair[0].as_bytes(), pair[1].as_bytes()],
                ));
            }
            levels.push(next);
        }
        Self { leaves, levels }
    }

    #[inline]
    pub fn root(&self) -> Hash32 {
        self.levels.last().unwrap()[0]
    }

    pub fn prove(&self, address: &Address) -> Option<(ArchivedAccountLeaf, ArchiveInclusionProof)> {
        let pos = self
            .leaves
            .binary_search_by(|l| l.address.cmp(address))
            .ok()?;
        let leaf = self.leaves[pos];
        let mut siblings = Vec::with_capacity(self.levels.len() - 1);
        let mut idx = pos;
        for lvl_nodes in self.levels.iter().take(self.levels.len() - 1) {
            siblings.push(lvl_nodes[idx ^ 1]);
            idx >>= 1;
        }
        Some((
            leaf,
            ArchiveInclusionProof {
                leaf_index: pos as u32,
                siblings,
            },
        ))
    }
}

/// Errors returned when attempting to wake a cold-archived account back into hot validator RAM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevivalError {
    UnknownArchiveRoot(Hash32),
    InvalidMerkleProof,
    InvalidKeyBundleCommitment,
    AlreadyRevived(Hash32),
    /// The address has no archived account left to revive.
    NotArchived(Address),
    /// The archived balance added to what the address holds now doesn't fit an `Amount`.
    BalanceOverflow(Address),
    StorageIo(String),
}

/// What hot state keeps for an address while it has archived accounts not yet revived.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArchivedAccountStub {
    /// The lowest nonce the address may use next: the highest it had reached when archived.
    /// Any account created for the address while this stub exists starts here.
    pub nonce_floor: u64,
    /// Archived accounts of this address that haven't been revived.
    pub outstanding: u32,
    /// What those archived accounts hold in total, in bits.
    pub archived_bits: u64,
}

/// A logged change to the cold archive ([`WalRecord::Archive`], tag 47).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveRecord {
    /// Moves the hot accounts of `addresses` into the archive tree with root `archive_root`,
    /// leaving a stub for each. With `evict_key_bundles` their key bundles leave hot state too.
    Archive {
        archive_root: Hash32,
        evict_key_bundles: bool,
        addresses: Vec<Address>,
    },
    /// Brings `leaf`, proven to be in `archive_root`, back into hot state.
    Revive {
        archive_root: Hash32,
        leaf: ArchivedAccountLeaf,
    },
    /// The whole archive state, as compaction and catch-up sync carry it: every archive root
    /// with the number of its accounts not yet revived, and every stub.
    Snapshot {
        roots: Vec<(Hash32, u32)>,
        stubs: Vec<(Address, ArchivedAccountStub)>,
    },
}

fn stub_leaf_hash(addr: &Address, stub: &ArchivedAccountStub) -> Hash32 {
    domain_hash(
        "XCR.STATE.ARCHIVE_STUB.V1",
        &[
            addr.as_bytes(),
            &stub.nonce_floor.to_le_bytes(),
            &stub.outstanding.to_le_bytes(),
            &stub.archived_bits.to_le_bytes(),
        ],
    )
}

fn archive_root_leaf_hash(root: &Hash32, outstanding: u32) -> Hash32 {
    domain_hash(
        "XCR.STATE.ARCHIVE_ROOT.V1",
        &[root.as_bytes(), &outstanding.to_le_bytes()],
    )
}

/// What [`LedgerState::archive_plan`] hands back: the tree whose proofs the owners
/// need to revive, and the key bundles that left hot state with their accounts.
#[derive(Clone, Debug)]
pub struct ArchivedBatch {
    pub tree: DormantArchiveTree,
    pub evicted_key_bundles: BTreeMap<Address, HybridKeyBundle>,
    /// Commitment of each key bundle listed for eviction. Empty when bundles stay in hot state.
    pub evicted_key_commitments: BTreeMap<Address, Hash32>,
}

impl LedgerState {
    /// The stub kept for `address` while it has archived accounts not yet revived.
    #[inline]
    pub fn archived_stub(&self, address: &Address) -> Option<&ArchivedAccountStub> {
        self.archived_stubs.get(address)
    }

    /// `true` while `address` has an archived account that hasn't been revived.
    #[inline]
    pub fn is_archived(&self, address: &Address) -> bool {
        self.archived_stubs.contains_key(address)
    }

    /// The lowest nonce an account created for `address` now may start at: its archived nonce
    /// floor, or `0` if it has nothing archived.
    #[inline]
    pub fn archived_nonce_floor(&self, address: &Address) -> u64 {
        self.archived_stubs
            .get(address)
            .map_or(0, |s| s.nonce_floor)
    }

    /// Every archive root that still has accounts to revive, with how many.
    pub fn archive_roots(&self) -> impl Iterator<Item = (&Hash32, u32)> {
        self.archive_roots.iter().map(|(r, &n)| (r, n))
    }

    /// Stubs currently kept in hot state.
    #[inline]
    pub fn archived_stub_count(&self) -> usize {
        self.archived_stubs.len()
    }

    /// The record that compacts the hot accounts of `addresses` into one [`DormantArchiveTree`],
    /// leaving each address a stub carrying its nonce floor, with the tree whose proofs the
    /// owners need. With `evict_key_bundles` their hybrid key bundles leave hot state too and
    /// are returned for cold storage. Addresses with no hot account are skipped; `None` if none
    /// had one. Refused when there are more accounts than one batch may hold.
    pub fn archive_plan(
        &self,
        addresses: &[Address],
        current_epoch: EpochId,
        evict_key_bundles: bool,
    ) -> Result<Option<(WalRecord, ArchivedBatch)>, &'static str> {
        let distinct: BTreeSet<Address> = addresses.iter().copied().collect();
        let mut leaves = Vec::with_capacity(distinct.len());
        let mut evicted_key_bundles = BTreeMap::new();
        let mut evicted_key_commitments = BTreeMap::new();
        for addr in &distinct {
            let Some(StoredAccount { public_key, state }) = self.accounts.get(addr) else {
                continue;
            };
            leaves.push(ArchivedAccountLeaf {
                address: *addr,
                public_key: *public_key,
                balance: state.balance,
                nonce: state.nonce,
                daily_limit: state.daily_limit,
                archived_at_epoch: current_epoch,
                aux_commitment: state.aux_commitment,
            });
            if evict_key_bundles && let Some(bundle) = self.key_bundles.get(addr) {
                evicted_key_commitments.insert(*addr, bundle.commitment());
                evicted_key_bundles.insert(*addr, bundle.clone());
            }
        }
        if leaves.is_empty() {
            return Ok(None);
        }
        if leaves.len() > MAX_ARCHIVE_BATCH {
            return Err("too many pockets for one archive batch");
        }
        let archived: Vec<Address> = leaves.iter().map(|l| l.address).collect();
        let tree = DormantArchiveTree::build(leaves);
        let record = WalRecord::Archive(ArchiveRecord::Archive {
            archive_root: tree.root(),
            evict_key_bundles,
            addresses: archived,
        });
        Ok(Some((
            record,
            ArchivedBatch {
                tree,
                evicted_key_bundles,
                evicted_key_commitments,
            },
        )))
    }

    /// Puts an evicted key bundle back onto a revived account.
    ///
    /// The account must already be hot, and `bundle` must commit to that account's key.
    /// Planning and this restore do not run on the live genesis path.
    pub fn restore_evicted_key_bundle(
        &mut self,
        address: Address,
        bundle: HybridKeyBundle,
    ) -> Result<(), RevivalError> {
        let Some(hot) = self.accounts.get(&address) else {
            return Err(RevivalError::NotArchived(address));
        };
        if hot.public_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
            || bundle.commitment() != hot.public_key.merkle_root
        {
            return Err(RevivalError::InvalidKeyBundleCommitment);
        }
        self.key_bundles.insert(address, bundle);
        Ok(())
    }

    /// The record that wakes an archived account, after checking its `<1 KB` inclusion proof and
    /// that it was not revived before. Applied, it **adds** the account's balance to whatever the
    /// address holds by then, and the address keeps the higher of its current nonce and its
    /// archived nonce floor, so payments it received while archived are neither lost nor
    /// spendable with an old nonce. `key_bundle`, if given, must be the one the account's key
    /// commits to.
    ///
    /// An address with a key record (it changed its key) comes back under the record's active
    /// key, whatever key the archived leaf names: the leaf is proven by the archive root, and the
    /// record outlives the Account (`key_records`). Without a record the leaf's key must hash to
    /// the address, as before.
    pub fn revival_record(
        &self,
        archive_root: Hash32,
        leaf: &ArchivedAccountLeaf,
        proof: &ArchiveInclusionProof,
        key_bundle: Option<&HybridKeyBundle>,
    ) -> Result<WalRecord, RevivalError> {
        let record = self.key_records.get(&leaf.address);
        let revived_key = record.map_or(leaf.public_key, |r| r.active_pubkey);
        if let Some(b) = key_bundle
            && (revived_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
                || b.commitment() != revived_key.merkle_root)
        {
            return Err(RevivalError::InvalidKeyBundleCommitment);
        }
        if record.is_none() && leaf.public_key.to_address() != leaf.address {
            return Err(RevivalError::InvalidMerkleProof);
        }
        let nullifier = leaf.revival_nullifier(&archive_root);
        if self.spent_nullifiers.contains(&nullifier) {
            return Err(RevivalError::AlreadyRevived(nullifier));
        }
        if !self.archive_roots.contains_key(&archive_root) {
            return Err(RevivalError::UnknownArchiveRoot(archive_root));
        }
        if !proof.verify(leaf, &archive_root) {
            return Err(RevivalError::InvalidMerkleProof);
        }
        let Some(stub) = self.archived_stubs.get(&leaf.address) else {
            return Err(RevivalError::NotArchived(leaf.address));
        };
        if stub.archived_bits < leaf.balance.bits() {
            return Err(RevivalError::NotArchived(leaf.address));
        }
        if let Some(hot) = self.accounts.get(&leaf.address)
            && hot.state.balance.checked_add(leaf.balance).is_none()
        {
            return Err(RevivalError::BalanceOverflow(leaf.address));
        }
        Ok(WalRecord::Archive(ArchiveRecord::Revive {
            archive_root,
            leaf: *leaf,
        }))
    }

    fn set_stub_mem(
        &mut self,
        address: Address,
        new: Option<ArchivedAccountStub>,
        update_tree: bool,
    ) {
        let old = match new {
            Some(stub) => self.archived_stubs.insert(address, stub),
            None => self.archived_stubs.remove(&address),
        };
        self.archived_total_bits = self.archived_total_bits
            - old.map_or(0, |s| s.archived_bits as u128)
            + new.map_or(0, |s| s.archived_bits as u128);
        if update_tree {
            let old_leaf = old.as_ref().map(|s| stub_leaf_hash(&address, s));
            let new_leaf = new.as_ref().map(|s| stub_leaf_hash(&address, s));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    fn set_archive_root_mem(&mut self, root: Hash32, new: Option<u32>, update_tree: bool) {
        let old = match new {
            Some(n) => self.archive_roots.insert(root, n),
            None => self.archive_roots.remove(&root),
        };
        if update_tree {
            let old_leaf = old.map(|n| archive_root_leaf_hash(&root, n));
            let new_leaf = new.map(|n| archive_root_leaf_hash(&root, n));
            self.state_tree.replace(old_leaf.as_ref(), new_leaf);
        }
    }

    /// Applies a logged archive change to memory. Everything it needs was checked before the
    /// record was written, so replay only repeats it.
    pub fn apply_archive_mem(&mut self, record: ArchiveRecord, update_tree: bool) {
        match record {
            ArchiveRecord::Archive {
                archive_root,
                evict_key_bundles,
                addresses,
            } => {
                let mut archived = 0u32;
                for addr in addresses {
                    let Some(old) = self.remove_account_mem(&addr, update_tree) else {
                        continue;
                    };
                    if evict_key_bundles {
                        self.key_bundles.remove(&addr);
                    }
                    let prev = self.archived_stubs.get(&addr).copied().unwrap_or_default();
                    let stub = ArchivedAccountStub {
                        nonce_floor: prev.nonce_floor.max(old.state.nonce),
                        outstanding: prev.outstanding.saturating_add(1),
                        archived_bits: prev.archived_bits.saturating_add(old.state.balance.bits()),
                    };
                    self.set_stub_mem(addr, Some(stub), update_tree);
                    archived += 1;
                }
                if archived > 0 {
                    let had = self.archive_roots.get(&archive_root).copied().unwrap_or(0);
                    self.set_archive_root_mem(
                        archive_root,
                        Some(had.saturating_add(archived)),
                        update_tree,
                    );
                }
            }
            ArchiveRecord::Revive { archive_root, leaf } => {
                let Some(stub) = self.archived_stubs.get(&leaf.address).copied() else {
                    return;
                };
                let left_outstanding = stub.outstanding.saturating_sub(1);
                let extra_bits = if left_outstanding == 0 {
                    stub.archived_bits.saturating_sub(leaf.balance.bits())
                } else {
                    0
                };
                let revive_credit = leaf.balance.saturating_add(Amount::from_bits(extra_bits));
                let hot = self.accounts.get(&leaf.address);
                let state = match hot {
                    Some(sp) => AccountState {
                        balance: sp.state.balance.saturating_add(revive_credit),
                        nonce: sp.state.nonce.max(stub.nonce_floor),
                        daily_spent: sp.state.daily_spent,
                        daily_limit: sp.state.daily_limit,
                        current_day: sp.state.current_day,
                        // An Account opened again at this address since the archive starts
                        // with its slot unset, so the archived commitment is the one to keep
                        // unless the hot Account has set its own.
                        aux_commitment: if sp.state.aux_commitment == Hash32::ZERO {
                            leaf.aux_commitment
                        } else {
                            sp.state.aux_commitment
                        },
                    },
                    None => AccountState {
                        balance: revive_credit,
                        nonce: leaf.nonce.max(stub.nonce_floor),
                        daily_spent: Amount::ZERO,
                        daily_limit: leaf.daily_limit,
                        current_day: self.seal_clock.map_or(0, |clock| clock.day),
                        aux_commitment: leaf.aux_commitment,
                    },
                };
                let public_key = hot.map_or(leaf.public_key, |sp| sp.public_key);
                // The account goes in while the stub still stands, so it can't start below the
                // floor even if this leaf is not the address's most recent archive.
                self.upsert_account_mem(
                    leaf.address,
                    StoredAccount { public_key, state },
                    update_tree,
                );
                let left = ArchivedAccountStub {
                    nonce_floor: stub.nonce_floor,
                    outstanding: left_outstanding,
                    archived_bits: if left_outstanding == 0 {
                        0
                    } else {
                        stub.archived_bits.saturating_sub(leaf.balance.bits())
                    },
                };
                self.set_stub_mem(
                    leaf.address,
                    (left.outstanding > 0).then_some(left),
                    update_tree,
                );
                if let Some(&n) = self.archive_roots.get(&archive_root) {
                    self.set_archive_root_mem(archive_root, (n > 1).then(|| n - 1), update_tree);
                }
                self.insert_nullifier_mem(leaf.revival_nullifier(&archive_root), update_tree);
            }
            ArchiveRecord::Snapshot { roots, stubs } => {
                for (root, outstanding) in roots {
                    self.set_archive_root_mem(
                        root,
                        (outstanding > 0).then_some(outstanding),
                        update_tree,
                    );
                }
                for (addr, stub) in stubs {
                    self.set_stub_mem(addr, (stub.outstanding > 0).then_some(stub), update_tree);
                }
            }
        }
    }

    /// Adds the archive's leaves to a state tree being rebuilt, and returns what the archived
    /// accounts hold in total.
    pub fn add_archive_leaves(&self, tree: &mut RadixMerkleSet) -> u128 {
        for (root, &outstanding) in &self.archive_roots {
            tree.insert(archive_root_leaf_hash(root, outstanding));
        }
        let mut bits = 0u128;
        for (addr, stub) in &self.archived_stubs {
            tree.insert(stub_leaf_hash(addr, stub));
            bits += stub.archived_bits as u128;
        }
        bits
    }

    /// Deterministically selects up to `max_batch` (`<= MAX_ARCHIVE_BATCH`) hot Accounts that have
    /// had zero signed activity for `>= dormancy_epochs` (`25 years` on Mainnet) and hold no
    /// active Vault, Legacy Split plan, estate escrow, open DEX order, or `@name.xcr` handle
    /// (`docs/SELF_REGULATION.md` §3.2 `SR-09`).
    pub fn dormant_archivable_accounts(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        dormancy_epochs: u64,
        max_batch: usize,
        excluded: &BTreeSet<Address>,
    ) -> Vec<Address> {
        self.dormant_archivable_accounts_with_empty_window(
            epoch,
            seal_time_unix,
            dormancy_epochs,
            0,
            max_batch,
            excluded,
        )
    }

    /// Like [`Self::dormant_archivable_accounts`], with a shorter empty-account archival window
    /// (`empty_account_epochs`, `30 days = 43,200` on Mainnet) for zero-balance Accounts that hold
    /// no active Vault, Legacy Split plan, estate escrow, open DEX order, or `@name.xcr` handle
    /// (`docs/SELF_REGULATION.md` `SR-14`). Non-zero balance Accounts continue checking
    /// `dormancy_epochs` (`25 years` on Mainnet).
    pub fn dormant_archivable_accounts_with_empty_window(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        max_batch: usize,
        excluded: &BTreeSet<Address>,
    ) -> Vec<Address> {
        if self.accounts.is_empty() {
            return Vec::new();
        }
        let dormancy_secs = dormancy_epochs.saturating_mul(60);
        let empty_secs = empty_account_epochs.saturating_mul(60);
        let funded_ready =
            dormancy_epochs > 0 && epoch >= dormancy_epochs && seal_time_unix >= dormancy_secs;
        let empty_ready = empty_account_epochs > 0
            && epoch >= empty_account_epochs
            && seal_time_unix >= empty_secs;
        if !funded_ready && !empty_ready {
            return Vec::new();
        }
        let cap = max_batch.clamp(1, MAX_ARCHIVE_BATCH);
        let mut protected: BTreeSet<Address> = BTreeSet::new();
        for h in self.handles.values() {
            protected.insert(h.owner);
        }
        for o in self.book_orders.values() {
            if !o.closed && o.remaining_units > 0 {
                protected.insert(o.maker);
            }
        }
        for a in self.offline_allowances.values() {
            if !a.closed {
                protected.insert(a.owner);
                for c in &a.claims {
                    protected.insert(c.recipient);
                }
            }
        }
        for h in self.htlcs.values() {
            if h.status == 0 {
                protected.insert(h.sender);
                protected.insert(h.recipient);
            }
        }
        for ch in self.pay_channels.values() {
            if !ch.closed {
                protected.insert(ch.payer);
                protected.insert(ch.payee);
            }
        }
        for m in self.recurring_mandates.values() {
            if !m.closed {
                protected.insert(m.payer);
                protected.insert(m.payee);
            }
        }
        for s in self.cancellable_sends.values() {
            if s.is_pending() {
                protected.insert(s.sender);
                protected.insert(s.recipient);
            }
        }
        for hp in self.held_payments.values() {
            if !hp.closed {
                protected.insert(hp.sender);
                protected.insert(hp.recipient);
            }
        }
        for d in self.drops.values() {
            if d.remaining_claims > 0 {
                protected.insert(d.creator);
            }
        }
        for gp in self.group_pledges.values() {
            if gp.status == 0 {
                protected.insert(gp.creator);
                protected.insert(gp.beneficiary);
                for (backer, _) in &gp.pledges {
                    protected.insert(*backer);
                }
            }
        }
        for mp in self.milestone_pledges.values() {
            if mp.held_bits() > 0 || mp.status == 0 {
                protected.insert(mp.creator);
                protected.insert(mp.beneficiary);
                for (backer, _) in &mp.pledges {
                    protected.insert(*backer);
                }
                for (backer, _) in &mp.owed {
                    protected.insert(*backer);
                }
            }
        }
        for (&(owner, _), &units) in &self.asset_balances {
            if units > 0 {
                protected.insert(owner);
            }
        }
        for (&(provider, _), &shares) in &self.amm_lp_shares {
            if shares > 0 {
                protected.insert(provider);
            }
        }
        let mut out = Vec::new();
        for (&addr, sp) in &self.accounts {
            if out.len() >= cap {
                break;
            }
            if excluded.contains(&addr)
                || self.vaults.contains_key(&addr)
                || self.legacy_states.contains_key(&addr)
                || self.estate_escrows.contains_key(&addr)
                || protected.contains(&addr)
            {
                continue;
            }
            // Accounts with uninitialized `current_day == 0` lack an onboarding/activity day
            // and must never be treated as dormant since 1970-01-01.
            if sp.state.current_day == 0 {
                continue;
            }
            let last_spend_ends_unix = sp
                .state
                .current_day
                .saturating_add(1)
                .saturating_mul(86_400);
            let inactive_enough = if sp.state.balance.is_zero() && empty_account_epochs > 0 {
                empty_ready && seal_time_unix >= last_spend_ends_unix.saturating_add(empty_secs)
            } else {
                funded_ready && seal_time_unix >= last_spend_ends_unix.saturating_add(dormancy_secs)
            };
            if inactive_enough {
                out.push(addr);
            }
        }
        out
    }

    /// Evicts superseded non-nullifier transaction IDs from `finalized_txs` until at most
    /// `max_recent` non-nullifier entries remain, while retaining every `tx_id` present in
    /// `spent_nullifiers` so checkpoint compaction never loses its `anchor_tx` (`SR-15`).
    ///
    /// Returns the number of evicted entries. `finalized_txs` is not part of
    /// `state_merkle_root()`, and `AccountState::nonce` plus `ArchivedAccountStub::nonce_floor`
    /// prevent payment replay.
    pub fn prune_superseded_fast_tx_ids(&mut self, max_recent: usize) -> usize {
        if self.finalized_txs.len() <= max_recent {
            return 0;
        }
        let non_nullifier_count = self
            .finalized_txs
            .iter()
            .filter(|tx_id| !self.spent_nullifiers.contains(*tx_id))
            .count();
        if non_nullifier_count <= max_recent {
            return 0;
        }
        let to_evict = non_nullifier_count - max_recent;
        let evicted: Vec<Hash32> = self
            .finalized_txs
            .iter()
            .filter(|tx_id| !self.spent_nullifiers.contains(*tx_id))
            .take(to_evict)
            .copied()
            .collect();
        for tx_id in &evicted {
            self.finalized_txs.remove(tx_id);
        }
        evicted.len()
    }

    /// The archive state as one or more records, for compaction and catch-up sync.
    pub fn push_archive_snapshot(&self, out: &mut Vec<WalRecord>) {
        if self.archive_roots.is_empty() && self.archived_stubs.is_empty() {
            return;
        }
        let roots: Vec<(Hash32, u32)> = self.archive_roots.iter().map(|(r, &n)| (*r, n)).collect();
        let stubs: Vec<(Address, ArchivedAccountStub)> =
            self.archived_stubs.iter().map(|(a, s)| (*a, *s)).collect();
        let mut root_chunks = roots.chunks(SNAPSHOT_CHUNK);
        let mut stub_chunks = stubs.chunks(SNAPSHOT_CHUNK);
        loop {
            let (r, s) = (root_chunks.next(), stub_chunks.next());
            if r.is_none() && s.is_none() {
                break;
            }
            out.push(WalRecord::Archive(ArchiveRecord::Snapshot {
                roots: r.unwrap_or_default().to_vec(),
                stubs: s.unwrap_or_default().to_vec(),
            }));
        }
    }
}

/// Epoch-windowed spent-nullifier cold accumulator (`docs/LONG_TERM_SUSTAINABILITY.md` #2):
/// compacts historical nullifier batches out of hot `BTreeSet<Hash32>` RAM into immutable 32-byte
/// sorted Merkle roots (`O(log2 N)` membership proofs).
#[derive(Clone, Debug)]
pub struct EpochNullifierArchive {
    sorted_nullifiers: Vec<Hash32>,
    levels: Vec<Vec<Hash32>>,
}

impl EpochNullifierArchive {
    pub fn build(mut nullifiers: Vec<Hash32>) -> Option<Self> {
        if nullifiers.is_empty() {
            return None;
        }
        nullifiers.sort_unstable();
        nullifiers.dedup();
        let empty = domain_hash("XCR.NULLIFIER_ARCHIVE.EMPTY.V1", &[]);
        let padded = nullifiers.len().max(2).next_power_of_two();
        let mut lvl0 = Vec::with_capacity(padded);
        for nf in &nullifiers {
            lvl0.push(domain_hash(
                "XCR.NULLIFIER_ARCHIVE.LEAF.V1",
                &[nf.as_bytes()],
            ));
        }
        lvl0.resize(padded, empty);
        let mut levels = vec![lvl0];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.as_chunks::<2>().0 {
                next.push(domain_hash(
                    "XCR.NULLIFIER_ARCHIVE.NODE.V1",
                    &[pair[0].as_bytes(), pair[1].as_bytes()],
                ));
            }
            levels.push(next);
        }
        Some(Self {
            sorted_nullifiers: nullifiers,
            levels,
        })
    }

    #[inline]
    pub fn root(&self) -> Hash32 {
        self.levels.last().unwrap()[0]
    }

    pub fn prove_membership(&self, nullifier: &Hash32) -> Option<(u32, Vec<Hash32>)> {
        let pos = self.sorted_nullifiers.binary_search(nullifier).ok()?;
        let mut siblings = Vec::with_capacity(self.levels.len() - 1);
        let mut idx = pos;
        for lvl in self.levels.iter().take(self.levels.len() - 1) {
            siblings.push(lvl[idx ^ 1]);
            idx >>= 1;
        }
        Some((pos as u32, siblings))
    }

    pub fn verify_membership(
        nullifier: &Hash32,
        leaf_index: u32,
        siblings: &[Hash32],
        expected_root: &Hash32,
    ) -> bool {
        let mut cur = domain_hash("XCR.NULLIFIER_ARCHIVE.LEAF.V1", &[nullifier.as_bytes()]);
        let mut idx = leaf_index as usize;
        for sib in siblings {
            cur = if (idx & 1) == 0 {
                domain_hash(
                    "XCR.NULLIFIER_ARCHIVE.NODE.V1",
                    &[cur.as_bytes(), sib.as_bytes()],
                )
            } else {
                domain_hash(
                    "XCR.NULLIFIER_ARCHIVE.NODE.V1",
                    &[sib.as_bytes(), cur.as_bytes()],
                )
            };
            idx >>= 1;
        }
        &cur == expected_root
    }
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `ArchivedAccountLeaf` (docs/NAMING_MIGRATION.md)"
)]
pub type ArchivedPocketLeaf = ArchivedAccountLeaf;
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `ARCHIVED_ACCOUNT_LEAF_BYTES` (docs/NAMING_MIGRATION.md)"
)]
pub const ARCHIVED_POCKET_LEAF_BYTES: usize = ARCHIVED_ACCOUNT_LEAF_BYTES;
#[allow(dead_code, clippy::too_many_arguments)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `ArchivedAccountStub` (docs/NAMING_MIGRATION.md)"
)]
pub type ArchivedPocketStub = ArchivedAccountStub;
#[allow(dead_code, clippy::too_many_arguments)]
impl LedgerState {
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `dormant_archivable_accounts` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn dormant_archivable_pockets(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        dormancy_epochs: u64,
        max_batch: usize,
        excluded: &BTreeSet<Address>,
    ) -> Vec<Address> {
        Self::dormant_archivable_accounts(
            self,
            epoch,
            seal_time_unix,
            dormancy_epochs,
            max_batch,
            excluded,
        )
    }
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `dormant_archivable_accounts_with_empty_window` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn dormant_archivable_pockets_with_empty_window(
        &self,
        epoch: u64,
        seal_time_unix: u64,
        dormancy_epochs: u64,
        empty_account_epochs: u64,
        max_batch: usize,
        excluded: &BTreeSet<Address>,
    ) -> Vec<Address> {
        Self::dormant_archivable_accounts_with_empty_window(
            self,
            epoch,
            seal_time_unix,
            dormancy_epochs,
            empty_account_epochs,
            max_batch,
            excluded,
        )
    }
}
// xcr-rename: keep-end

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::VaultState;

    fn test_pubkey(tag: u8) -> (Address, PublicKey) {
        let pk = PublicKey {
            scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
            merkle_root: Hash32::from_bytes([tag; 32]),
        };
        (pk.to_address(), pk)
    }

    #[test]
    fn empty_account_archival_selects_30d_empty_and_spares_funded_until_25y() {
        let mut state = LedgerState::new();
        let limit = Amount::from_bits(1_000_000);

        let (empty_idle, pk1) = test_pubkey(1);
        let mut empty_idle_state = AccountState::new(Amount::ZERO, limit);
        empty_idle_state.current_day = 1;
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: empty_idle,
                public_key: pk1,
                state: empty_idle_state,
            },
            true,
        );

        let (empty_recent, pk2) = test_pubkey(2);
        let mut recent_pstate = AccountState::new(Amount::ZERO, limit);
        recent_pstate.current_day = 10;
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: empty_recent,
                public_key: pk2,
                state: recent_pstate,
            },
            true,
        );

        let (empty_with_vault, pk3) = test_pubkey(3);
        let mut empty_vault_state = AccountState::new(Amount::ZERO, limit);
        empty_vault_state.current_day = 1;
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: empty_with_vault,
                public_key: pk3,
                state: empty_vault_state,
            },
            true,
        );
        state.vaults.insert(
            empty_with_vault,
            VaultState::new(Amount::from_bits(5_000), 0, 0, Hash32::ZERO),
        );

        let (funded_idle, pk4) = test_pubkey(4);
        let mut funded_idle_state = AccountState::new(Amount::from_bits(1), limit);
        funded_idle_state.current_day = 1;
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: funded_idle,
                public_key: pk4,
                state: funded_idle_state,
            },
            true,
        );

        let dormancy_25y = 13_140_000u64;
        let empty_30d = 43_200u64;
        let excluded = BTreeSet::new();

        // At 32 days (past day 2 + 30 days): empty_idle is eligible, while empty_recent (active on day 10),
        // empty_with_vault, and funded_idle are spared.
        let epoch_32d = 46_080u64;
        let at_32d = state.dormant_archivable_accounts_with_empty_window(
            epoch_32d,
            epoch_32d * 60,
            dormancy_25y,
            empty_30d,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(at_32d, vec![empty_idle]);
        assert!(
            state
                .dormant_archivable_accounts(
                    epoch_32d,
                    epoch_32d * 60,
                    dormancy_25y,
                    MAX_ARCHIVE_BATCH,
                    &excluded
                )
                .is_empty()
        );

        // At 42 days (past day 11 + 30 days): both empty Accounts without contracts are selected,
        // while funded_idle remains hot.
        let epoch_42d = 60_480u64;
        let mut expected_42d = vec![empty_idle, empty_recent];
        expected_42d.sort();
        let at_42d = state.dormant_archivable_accounts_with_empty_window(
            epoch_42d,
            epoch_42d * 60,
            dormancy_25y,
            empty_30d,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(at_42d, expected_42d);

        // At 25 years + 2 days: funded_idle becomes eligible alongside the empty Accounts; Vault owner stays hot.
        let epoch_25y = dormancy_25y + 2_880;
        let mut expected_25y = vec![empty_idle, empty_recent, funded_idle];
        expected_25y.sort();
        let at_25y = state.dormant_archivable_accounts_with_empty_window(
            epoch_25y,
            epoch_25y * 60,
            dormancy_25y,
            empty_30d,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(at_25y, expected_25y);
    }

    #[test]
    fn prune_superseded_fast_tx_ids_preserves_state_root_and_nullifier_anchors() {
        let mut state = LedgerState::new();
        let (addr, pk) = test_pubkey(9);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: addr,
                public_key: pk,
                state: AccountState::new(Amount::from_bits(50_000), Amount::from_bits(50_000)),
            },
            true,
        );

        let anchors = [
            Hash32::from_bytes([0x10; 32]),
            Hash32::from_bytes([0x50; 32]),
            Hash32::from_bytes([0x90; 32]),
        ];
        for anchor in anchors {
            state.insert_nullifier_mem(anchor, true);
            state.finalized_txs.insert(anchor);
        }
        for i in 0..10u8 {
            state
                .finalized_txs
                .insert(Hash32::from_bytes([0xA0 + i; 32]));
        }

        let root_before = state.state_merkle_root();
        assert_eq!(state.finalized_txs.len(), 13);
        assert_eq!(state.prune_superseded_fast_tx_ids(20), 0);

        let evicted = state.prune_superseded_fast_tx_ids(4);
        assert_eq!(evicted, 6);
        assert_eq!(state.finalized_txs.len(), 7);
        for anchor in anchors {
            assert!(
                state.finalized_txs.contains(&anchor),
                "nullifier anchor tx must be retained"
            );
        }
        let remaining_fast = state
            .finalized_txs
            .iter()
            .filter(|tx| !state.spent_nullifiers.contains(*tx))
            .count();
        assert_eq!(remaining_fast, 4);
        assert_eq!(state.state_merkle_root(), root_before);
        assert_eq!(state.prune_superseded_fast_tx_ids(4), 0);
    }

    #[test]
    fn a_dormant_account_is_planned_a_recent_payment_is_not_and_balances_stay() {
        use xcr_crypto::Keypair;

        let mut state = LedgerState::new();
        let limit = Amount::from_bits(1_000_000);
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x5a; 32]);
        let dormant_pk = kp.public_key();
        let dormant = dormant_pk.to_address();
        let bundle = kp.hybrid_key_bundle().expect("hybrid bundle").clone();
        let dormant_balance = Amount::from_bits(42_000);
        let mut dormant_state = AccountState::new(dormant_balance, limit);
        dormant_state.current_day = 1;
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: dormant,
                public_key: dormant_pk,
                state: dormant_state,
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::PublishKeyBundle {
                address: dormant,
                bundle: bundle.clone(),
            },
            true,
        );

        let (recent, recent_pk) = test_pubkey(2);
        let mut recent_state = AccountState::new(Amount::from_bits(7_000), limit);
        recent_state.current_day = 3;
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: recent,
                public_key: recent_pk,
                state: recent_state,
            },
            true,
        );

        let dormancy = 1_000u64;
        let excluded = BTreeSet::new();
        // Seal is at day 2 + 1_000 epochs (= 232_800s): past dormant's day 1 end (172_800s) + 60_000s,
        // before recent's day 3 end (345_600s).
        let planned = state.dormant_archivable_accounts(
            dormancy,
            2 * 86_400 + dormancy * 60,
            dormancy,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(planned, vec![dormant]);
        assert!(!planned.contains(&recent));

        let dormant_before = state.accounts[&dormant].state.balance;
        let recent_before = state.accounts[&recent].state.balance;
        let (record, batch) = state
            .archive_plan(&planned, EpochId(dormancy), true)
            .unwrap()
            .unwrap();
        assert_eq!(state.accounts[&dormant].state.balance, dormant_before);
        assert_eq!(state.accounts[&recent].state.balance, recent_before);
        assert_eq!(
            batch.evicted_key_commitments.get(&dormant),
            Some(&bundle.commitment())
        );
        assert!(state.key_bundles.contains_key(&dormant));

        state.apply_in_memory(record, true);
        assert!(state.accounts.get(&dormant).is_none());
        assert!(!state.key_bundles.contains_key(&dormant));
        assert_eq!(state.accounts[&recent].state.balance, recent_before);
        assert_eq!(
            state.archived_stub(&dormant).unwrap().archived_bits,
            dormant_balance.bits()
        );

        let (leaf, proof) = batch.tree.prove(&dormant).unwrap();
        let revive = state
            .revival_record(batch.tree.root(), &leaf, &proof, Some(&bundle))
            .unwrap();
        state.apply_in_memory(revive, true);
        state
            .restore_evicted_key_bundle(dormant, bundle.clone())
            .unwrap();
        assert_eq!(state.accounts[&dormant].state.balance, dormant_balance);
        assert_eq!(
            state.key_bundles[&dormant].commitment(),
            bundle.commitment()
        );
        assert_eq!(state.accounts[&recent].state.balance, recent_before);
    }

    #[test]
    fn current_day_zero_and_active_contract_accounts_are_never_archived_h2() {
        let mut state = LedgerState::new();
        let limit = Amount::from_bits(1_000_000);
        let seal_unix = 1_900_000_000u64;
        let epoch = 100_000u64;
        let empty_30d = 43_200u64;
        let dormancy_25y = 13_140_000u64;
        let excluded = BTreeSet::new();

        // 1. Brand-new account with `current_day == 0` must NOT be treated as dormant since 1970.
        let (uninit, uninit_pk) = test_pubkey(50);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: uninit,
                public_key: uninit_pk,
                state: AccountState::new(Amount::ZERO, limit),
            },
            true,
        );
        assert!(
            state
                .dormant_archivable_accounts_with_empty_window(
                    epoch,
                    seal_unix,
                    dormancy_25y,
                    empty_30d,
                    MAX_ARCHIVE_BATCH,
                    &excluded,
                )
                .is_empty(),
            "current_day == 0 must not be immediately archived"
        );

        // 2. Old empty accounts (current_day = 1) that participate in any active contract or
        //    hold tokens/LP shares must all be spared from archival.
        fn add_old_empty(
            state: &mut LedgerState,
            limit: Amount,
            tag: u8,
        ) -> (Address, PublicKey) {
            let (addr, pk) = test_pubkey(tag);
            let mut st = AccountState::new(Amount::ZERO, limit);
            st.current_day = 1;
            state.apply_in_memory(
                WalRecord::UpsertAccount {
                    address: addr,
                    public_key: pk,
                    state: st,
                },
                true,
            );
            (addr, pk)
        }

        let (oa_owner, oa_pk) = add_old_empty(&mut state, limit, 60);
        let (oa_recip, _) = add_old_empty(&mut state, limit, 61);
        state.offline_allowances.insert(
            Hash32([60; 32]),
            crate::offline_allowances::StoredOfflineAllowance {
                allowance_id: Hash32([60; 32]),
                owner: oa_owner,
                owner_pubkey: oa_pk,
                amount: Amount::from_bits(1_000),
                pay_until_unix: seal_unix,
                claims_until_unix: seal_unix,
                paid_out: Amount::ZERO,
                double_spent: true,
                closed: false,
                claims: vec![crate::offline_allowances::StoredOfflineClaim {
                    payment_id: Hash32([61; 32]),
                    recipient: oa_recip,
                    counter: 1,
                    slice_start: Amount::ZERO,
                    amount: Amount::from_bits(500),
                    status: crate::offline_allowances::CLAIM_HELD,
                    paid: Amount::ZERO,
                }],
            },
        );

        let (htlc_s, _) = add_old_empty(&mut state, limit, 62);
        let (htlc_r, _) = add_old_empty(&mut state, limit, 63);
        state.htlcs.insert(
            Hash32([62; 32]),
            crate::StoredHtlc {
                escrow_id: Hash32([62; 32]),
                sender: htlc_s,
                recipient: htlc_r,
                amount: Amount::from_bits(100),
                hashlock: Hash32([1; 32]),
                expiry_unix: seal_unix,
                status: 0,
                revealed_preimage: None,
            },
        );

        let (pc_payer, pc_pk) = add_old_empty(&mut state, limit, 64);
        let (pc_payee, _) = add_old_empty(&mut state, limit, 65);
        state.pay_channels.insert(
            Hash32([64; 32]),
            crate::StoredPayChannel {
                channel_id: Hash32([64; 32]),
                payer: pc_payer,
                payer_pubkey: pc_pk,
                payee: pc_payee,
                deposit: Amount::from_bits(100),
                expiry_unix: seal_unix,
                closed: false,
                settled_amount: Amount::ZERO,
            },
        );

        let (rm_payer, rm_pk) = add_old_empty(&mut state, limit, 66);
        let (rm_payee, _) = add_old_empty(&mut state, limit, 67);
        state.recurring_mandates.insert(
            Hash32([66; 32]),
            crate::StoredRecurringMandate {
                mandate_id: Hash32([66; 32]),
                payer: rm_payer,
                payer_pubkey: rm_pk,
                payee: rm_payee,
                max_amount_per_period: Amount::from_bits(100),
                period_secs: 60,
                created_unix: 1,
                expires_unix: seal_unix,
                undo_window_secs: 0,
                deposit_bond: Amount::from_bits(100),
                last_pulled_period: None,
                escrowed_pull: None,
                closed: false,
            },
        );

        let (cs_s, _) = add_old_empty(&mut state, limit, 68);
        let (cs_r, _) = add_old_empty(&mut state, limit, 69);
        state.cancellable_sends.insert(
            Hash32([68; 32]),
            crate::StoredCancellableSend {
                send_id: Hash32([68; 32]),
                sender: cs_s,
                recipient: cs_r,
                amount: Amount::from_bits(100),
                cancel_until_unix: seal_unix,
                status: crate::CANCELLABLE_PENDING,
                copilot_at_creation: None,
            },
        );

        let (hp_s, _) = add_old_empty(&mut state, limit, 70);
        let (hp_r, _) = add_old_empty(&mut state, limit, 71);
        state.held_payments.insert(
            Hash32([70; 32]),
            crate::StoredHeldPayment {
                claim_id: Hash32([70; 32]),
                sender: hp_s,
                recipient: hp_r,
                amount: Amount::from_bits(100),
                expiry_unix: seal_unix,
                closed: false,
            },
        );

        let (drop_creator, _) = add_old_empty(&mut state, limit, 72);
        state.drops.insert(
            Hash32([72; 32]),
            crate::StoredDrop {
                drop_id: Hash32([72; 32]),
                creator: drop_creator,
                each_amount: Amount::from_bits(100),
                remaining_claims: 1,
                claim_key_root: Hash32([2; 32]),
                expiry_unix: seal_unix,
                claimants: Vec::new(),
            },
        );

        let (gp_creator, _) = add_old_empty(&mut state, limit, 73);
        let (gp_ben, _) = add_old_empty(&mut state, limit, 74);
        let (gp_backer, _) = add_old_empty(&mut state, limit, 75);
        state.group_pledges.insert(
            Hash32([73; 32]),
            crate::StoredGroupPledge {
                group_pledge_id: Hash32([73; 32]),
                creator: gp_creator,
                beneficiary: gp_ben,
                title: "gp".to_owned(),
                goal_amount: Amount::from_bits(1_000),
                deadline_unix: seal_unix,
                status: 0,
                pledges: vec![(gp_backer, Amount::from_bits(100))],
            },
        );

        let (mp_creator, _) = add_old_empty(&mut state, limit, 76);
        let (mp_ben, _) = add_old_empty(&mut state, limit, 77);
        let (mp_backer, _) = add_old_empty(&mut state, limit, 78);
        state.milestone_pledges.insert(
            Hash32([76; 32]),
            crate::StoredMilestonePledge {
                group_pledge_id: Hash32([76; 32]),
                creator: mp_creator,
                beneficiary: mp_ben,
                title: "mp".to_owned(),
                goal_amount: Amount::from_bits(1_000),
                deadline_unix: seal_unix,
                status: crate::MILESTONE_OPEN,
                tranches: Vec::new(),
                released_tranches: 0,
                pledges: vec![(mp_backer, Amount::from_bits(100))],
                vetoes: Vec::new(),
                owed: Vec::new(),
                closed_unix: 0,
            },
        );

        let (tok_holder, _) = add_old_empty(&mut state, limit, 79);
        state.asset_balances.insert((tok_holder, Hash32([79; 32])), 1);

        let (lp_holder, _) = add_old_empty(&mut state, limit, 80);
        state.amm_lp_shares.insert((lp_holder, Hash32([80; 32])), 1);

        let (truly_idle, _) = add_old_empty(&mut state, limit, 81);

        let candidates = state.dormant_archivable_accounts_with_empty_window(
            epoch,
            seal_unix,
            dormancy_25y,
            empty_30d,
            MAX_ARCHIVE_BATCH,
            &excluded,
        );
        assert_eq!(candidates, vec![truly_idle]);
    }
}
