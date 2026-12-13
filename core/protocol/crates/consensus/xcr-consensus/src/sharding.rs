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

//! Stage-2 **Horizontal Address-Prefix Quorum Sharding (`ShardedFastPathCluster`)**.
//!
//! Because single-owner `FastTransfer` payments only mutate the sender's `Spending Account`
//! (`tx.from`) and emit an unlinkable append-only `StealthOutput`, unrelated human payments
//! never contend on shared state:
//! - Partitioning the 256-bit `Address` space by its top `prefix_bits` (`S = 2^b` shards) routes
//!   every payment deterministically to `ShardId` with **zero cross-shard locks**.
//! - Validators are pseudo-randomly assigned across shards every epoch using `epoch_seed` so no
//!   miner cartel can target a specific shard.
//! - `execute_parallel_wave` processes all `S` shards concurrently across OS CPU threads via
//!   `std::thread::scope` and rolls per-shard roots into a single `global_shard_merkle_root`.

use std::thread;

use xcr_crypto::{Keypair, PublicKey, domain_hash};
use xcr_primitives::{
    AccountState, Address, Amount, ChainDomain, EpochId, Hash32, Transaction, TransactionKind,
};

use crate::{ConsensusError, FastPathEngine, FinalityCertificate, QuorumCommittee, QuorumMember};

/// Deterministic power-of-two address-prefix sharding layout (`1..=256` shards).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardConfig {
    pub prefix_bits: u8,
}

impl ShardConfig {
    pub const fn new(prefix_bits: u8) -> Option<Self> {
        if prefix_bits <= 8 {
            Some(Self { prefix_bits })
        } else {
            None
        }
    }

    #[inline]
    pub const fn shard_count(&self) -> usize {
        1usize << self.prefix_bits
    }

    /// Maps any 256-bit `Address` to its owning `shard_id` (`0..shard_count`) in `O(1)`.
    #[inline]
    pub const fn shard_for_address(&self, addr: &Address) -> u16 {
        if self.prefix_bits == 0 {
            0
        } else {
            (addr.0[0] >> (8 - self.prefix_bits)) as u16
        }
    }
}

/// Summary commitment emitted by a single shard after settling a parallel wave of payments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardSettlementRoot {
    pub shard_id: u16,
    pub settled_tx_count: u32,
    pub collected_fees: Amount,
    pub shard_tx_root: Hash32,
}

/// Result of executing a multi-shard wave of concurrent 1-RTT `FastTransfer`s across CPU cores.
#[derive(Clone, Debug)]
pub struct WaveExecutionSummary {
    pub certificates: Vec<(u16, Result<FinalityCertificate, ConsensusError>)>,
    pub shard_roots: Vec<ShardSettlementRoot>,
    pub global_shard_merkle_root: Hash32,
}

/// Minimum validator count per shard required for BFT-safe sub-committee partitioning (`CONS-07`).
pub const MIN_SAFE_VALIDATORS_PER_SHARD: usize = 64;

/// Shuffles and assigns `epoch` validators into `S` shard sub-committees using per-shard
/// `domain_hash("XCR.SHARD.ASSIGN.V1", ...)` tickets and per-shard single-entity `< 1/3` weight
/// capping (`CONS-07`) so shard membership cannot alias cyclically or let one heavy validator
/// dominate a shard.
pub fn assign_validators_to_shards(
    epoch: EpochId,
    epoch_seed: &Hash32,
    validators: &[QuorumMember],
    cfg: ShardConfig,
    min_validators_per_shard: usize,
) -> Vec<QuorumCommittee> {
    let shard_count = cfg.shard_count();
    if validators.is_empty() {
        return (0..shard_count)
            .map(|_| QuorumCommittee::new(epoch, Vec::new()))
            .collect();
    }

    let mut deduped: Vec<QuorumMember> = validators
        .iter()
        .filter(|m| m.weight > 0)
        .cloned()
        .collect();
    deduped.sort_by_key(|m| m.address);
    deduped.dedup_by(|b, a| {
        if a.address == b.address {
            a.weight = a.weight.saturating_add(b.weight);
            true
        } else {
            false
        }
    });
    if deduped.is_empty() {
        return (0..shard_count)
            .map(|_| QuorumCommittee::new(epoch, Vec::new()))
            .collect();
    }

    let per_shard = (deduped.len() / shard_count).max(min_validators_per_shard.min(deduped.len()));
    let epoch_le = epoch.0.to_le_bytes();

    let mut committees = Vec::with_capacity(shard_count);
    for shard_idx in 0..shard_count {
        let shard_le = (shard_idx as u16).to_le_bytes();
        let mut ranked: Vec<(Hash32, QuorumMember)> = deduped
            .iter()
            .cloned()
            .map(|m| {
                let ticket = domain_hash(
                    "XCR.SHARD.ASSIGN.V1",
                    &[
                        epoch_seed.as_bytes(),
                        &epoch_le,
                        &shard_le,
                        m.address.as_bytes(),
                    ],
                );
                (ticket, m)
            })
            .collect();
        ranked.sort_by_key(|a| a.0);
        let mut sub_members: Vec<QuorumMember> =
            ranked.into_iter().take(per_shard).map(|(_, m)| m).collect();
        crate::committee::cap_single_entity_weights(&mut sub_members);
        committees.push(QuorumCommittee::new(epoch, sub_members));
    }
    committees
}

/// BFT-safe shard partitioner (`CONS-07`): clamps `requested_cfg` downward so every disjoint shard
/// sub-committee contains at least [`MIN_SAFE_VALIDATORS_PER_SHARD`] (`64`) validators, falling
/// back to a single full-committee shard (`prefix_bits = 0`) whenever `validators.len() < 128`.
pub fn partition_safe(
    epoch: EpochId,
    epoch_seed: &Hash32,
    validators: &[QuorumMember],
    requested_cfg: ShardConfig,
) -> (ShardConfig, Vec<QuorumCommittee>) {
    let active_count = validators
        .iter()
        .filter(|m| m.weight > 0)
        .map(|m| m.address)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let mut safe_bits = requested_cfg.prefix_bits.min(8);
    while safe_bits > 0 && (active_count / (1usize << safe_bits)) < MIN_SAFE_VALIDATORS_PER_SHARD {
        safe_bits -= 1;
    }
    let safe_cfg = ShardConfig {
        prefix_bits: safe_bits,
    };
    let committees = assign_validators_to_shards(
        epoch,
        epoch_seed,
        validators,
        safe_cfg,
        MIN_SAFE_VALIDATORS_PER_SHARD,
    );
    (safe_cfg, committees)
}

/// Horizontally sharded 1-RTT Fast-Path execution cluster running `S` independent `FastPathEngine`s.
pub struct ShardedFastPathCluster {
    pub config: ShardConfig,
    shards: Vec<FastPathEngine>,
}

impl ShardedFastPathCluster {
    pub fn new(config: ShardConfig, committees: Vec<QuorumCommittee>, chain: ChainDomain) -> Self {
        assert_eq!(committees.len(), config.shard_count());
        let shards = committees
            .into_iter()
            .map(|committee| FastPathEngine::new(committee, chain))
            .collect();
        Self { config, shards }
    }

    /// Registers a `Spending Account` onto its deterministic home shard (`O(1)` prefix route).
    pub fn register_account(&mut self, pubkey: PublicKey, state: AccountState) -> (u16, Address) {
        let addr = pubkey.to_address();
        let shard_id = self.config.shard_for_address(&addr);
        self.shards[shard_id as usize].register_account(pubkey, state);
        (shard_id, addr)
    }

    pub fn account_state(&self, addr: &Address) -> Option<&AccountState> {
        let shard_id = self.config.shard_for_address(addr);
        self.shards[shard_id as usize].account_state(addr)
    }

    /// Routes an arbitrary batch of single-owner `FastTransfer` transactions to their home shards
    /// and settles all shards **in parallel across OS threads** without cross-shard locking.
    pub fn execute_parallel_wave(
        &mut self,
        transactions: &[Transaction],
        shard_signers: &mut [Vec<(Address, Keypair)>],
        day_index: u64,
    ) -> WaveExecutionSummary {
        let shard_count = self.config.shard_count();
        assert_eq!(shard_signers.len(), shard_count);

        let mut buckets: Vec<Vec<&Transaction>> = vec![Vec::new(); shard_count];
        for tx in transactions {
            let shard_id = match &tx.kind {
                TransactionKind::FastTransfer { from, .. }
                | TransactionKind::BatchFastTransfer { from, .. } => {
                    self.config.shard_for_address(from)
                }
                TransactionKind::DirectStealthTransfer {
                    input_one_time_address,
                    ..
                } => self.config.shard_for_address(input_one_time_address),
                TransactionKind::VaultQueueWithdrawal { vault_owner, .. }
                | TransactionKind::VaultEmergencyCancel { vault_owner, .. } => {
                    self.config.shard_for_address(vault_owner)
                }
            };
            buckets[shard_id as usize].push(tx);
        }

        type ShardWorkerOutput = (
            Vec<Result<FinalityCertificate, ConsensusError>>,
            ShardSettlementRoot,
        );
        let mut ordered_results: Vec<Option<ShardWorkerOutput>> =
            (0..shard_count).map(|_| None).collect();
        let mut active_shards = Vec::with_capacity(shard_count);

        for (shard_idx, ((engine, signers), shard_txs)) in self
            .shards
            .iter_mut()
            .zip(shard_signers.iter_mut())
            .zip(buckets)
            .enumerate()
        {
            if shard_txs.is_empty() {
                let shard_id = shard_idx as u16;
                let shard_tx_root = domain_hash(
                    "XCR.SHARD.TX_ROOT.V1",
                    &[&shard_id.to_le_bytes(), &0u32.to_le_bytes(), &[]],
                );
                ordered_results[shard_idx] = Some((
                    Vec::new(),
                    ShardSettlementRoot {
                        shard_id,
                        settled_tx_count: 0,
                        collected_fees: engine.collected_epoch_fees,
                        shard_tx_root,
                    },
                ));
            } else {
                active_shards.push((shard_idx, engine, signers, shard_txs));
            }
        }

        if active_shards.len() == 1 {
            let (shard_idx, engine, signers, shard_txs) = active_shards.pop().unwrap();
            ordered_results[shard_idx] = Some(settle_shard_batch(
                shard_idx as u16,
                engine,
                signers,
                shard_txs,
                day_index,
            ));
        } else if active_shards.len() > 1 {
            let spawned_outputs: Vec<(usize, ShardWorkerOutput)> = thread::scope(|s| {
                let (last_idx, last_engine, last_signers, last_txs) = active_shards.pop().unwrap();
                let mut handles = Vec::with_capacity(active_shards.len());
                for (shard_idx, engine, signers, shard_txs) in active_shards {
                    handles.push(s.spawn(move || {
                        (
                            shard_idx,
                            settle_shard_batch(
                                shard_idx as u16,
                                engine,
                                signers,
                                shard_txs,
                                day_index,
                            ),
                        )
                    }));
                }
                let local_out = settle_shard_batch(
                    last_idx as u16,
                    last_engine,
                    last_signers,
                    last_txs,
                    day_index,
                );
                let mut outs = Vec::with_capacity(handles.len() + 1);
                for h in handles {
                    outs.push(h.join().expect("shard worker thread succeeded"));
                }
                outs.push((last_idx, local_out));
                outs
            });
            for (shard_idx, out) in spawned_outputs {
                ordered_results[shard_idx] = Some(out);
            }
        }

        let mut certificates = Vec::with_capacity(transactions.len());
        let mut shard_roots = Vec::with_capacity(shard_count);
        for (shard_idx, slot) in ordered_results.into_iter().enumerate() {
            let (res_list, root) = slot.expect("every shard initialized");
            let shard_id = shard_idx as u16;
            for r in res_list {
                certificates.push((shard_id, r));
            }
            shard_roots.push(root);
        }

        let global_shard_merkle_root = compute_shard_merkle_root(&shard_roots);
        WaveExecutionSummary {
            certificates,
            shard_roots,
            global_shard_merkle_root,
        }
    }
}

fn settle_shard_batch(
    shard_id: u16,
    engine: &mut FastPathEngine,
    signers: &mut [(Address, Keypair)],
    shard_txs: Vec<&Transaction>,
    day_index: u64,
) -> (
    Vec<Result<FinalityCertificate, ConsensusError>>,
    ShardSettlementRoot,
) {
    let mut results = Vec::with_capacity(shard_txs.len());
    let mut settled_hashes = Vec::with_capacity(shard_txs.len() * 32);
    let mut settled_tx_count = 0u32;

    for tx in shard_txs {
        let res = engine.execute_1rtt_transfer(tx, signers, day_index);
        if let Ok(cert) = &res {
            settled_tx_count += 1;
            settled_hashes.extend_from_slice(cert.tx_id.as_bytes());
        }
        results.push(res);
    }

    let shard_tx_root = domain_hash(
        "XCR.SHARD.TX_ROOT.V1",
        &[
            &shard_id.to_le_bytes(),
            &settled_tx_count.to_le_bytes(),
            &settled_hashes,
        ],
    );
    let root = ShardSettlementRoot {
        shard_id,
        settled_tx_count,
        collected_fees: engine.collected_epoch_fees,
        shard_tx_root,
    };
    (results, root)
}

/// Computes the binary Merkle root over all `S = 2^b` `ShardSettlementRoot`s.
pub fn compute_shard_merkle_root(roots: &[ShardSettlementRoot]) -> Hash32 {
    if roots.is_empty() {
        return Hash32::ZERO;
    }
    let mut layer: Vec<Hash32> = roots
        .iter()
        .map(|r| {
            domain_hash(
                "XCR.SHARD.LEAF.V1",
                &[
                    &r.shard_id.to_le_bytes(),
                    &r.settled_tx_count.to_le_bytes(),
                    &r.collected_fees.bits().to_le_bytes(),
                    r.shard_tx_root.as_bytes(),
                ],
            )
        })
        .collect();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(domain_hash(
                "XCR.SHARD.NODE.V1",
                &[pair[0].as_bytes(), right.as_bytes()],
            ));
        }
        layer = next;
    }
    layer[0]
}

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, clippy::too_many_arguments)]
impl ShardedFastPathCluster {
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `register_account` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn register_pocket(&mut self, pubkey: PublicKey, state: AccountState) -> (u16, Address) {
        Self::register_account(self, pubkey, state)
    }
    #[deprecated(
        since = "0.5.8",
        note = "renamed to `account_state` (docs/NAMING_MIGRATION.md)"
    )]
    #[inline]
    pub fn pocket_state(&self, addr: &Address) -> Option<&AccountState> {
        Self::account_state(self, addr)
    }
}
// xcr-rename: keep-end

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx_signing_digest;

    const CHAIN: ChainDomain = ChainDomain::new("xcr-test-chain", Hash32([0x7e; 32]));
    use xcr_crypto::SignatureScheme;

    #[test]
    fn four_shard_parallel_wave_executes_concurrently_and_rolls_up_merkle_root() {
        let cfg = ShardConfig::new(2).unwrap(); // 2^2 = 4 parallel address-prefix shards
        assert_eq!(cfg.shard_count(), 4);

        let v_keys: Vec<Keypair> = (1u8..=8)
            .map(|seed| Keypair::from_seed(SignatureScheme::Ed25519, [seed; 32]))
            .collect();
        let members: Vec<QuorumMember> = v_keys
            .iter()
            .map(|kp| QuorumMember {
                address: kp.address(),
                public_key: kp.public_key(),
                weight: 100,
                wan_rtt_ms: 170,
            })
            .collect();

        let epoch_seed = domain_hash("TEST.SHARD.SEED", &[b"epoch-1"]);
        let committees = assign_validators_to_shards(EpochId(1), &epoch_seed, &members, cfg, 4);

        // Build per-shard signer sets matching assigned sub-committees:
        let mut shard_signers: Vec<Vec<(Address, Keypair)>> = committees
            .iter()
            .map(|comm| {
                comm.members()
                    .iter()
                    .map(|m| {
                        let kp = v_keys
                            .iter()
                            .find(|k| k.address() == m.address)
                            .unwrap()
                            .clone();
                        (m.address, kp)
                    })
                    .collect()
            })
            .collect();

        let mut cluster = ShardedFastPathCluster::new(cfg, committees, CHAIN);

        // Create 12 independent user wallets distributed naturally across the 4 shards:
        let mut txs = Vec::with_capacity(12);
        for i in 0u8..12 {
            let mut sender_kp =
                Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x40 + i; 32]);
            let (_, sender_addr) = cluster.register_account(
                sender_kp.public_key(),
                AccountState::new(
                    Amount::from_credits(50).unwrap(),
                    Amount::from_credits(25).unwrap(),
                ),
            );
            let kind = TransactionKind::FastTransfer {
                from: sender_addr,
                to_stealth: Address::from_bytes([0x90 + i; 32]),
                stealth_view_tag: i,
                amount: Amount::from_credits(3).unwrap(),
                fee: Amount::from_bits(500),
                nonce: 0,
                commitment: Hash32::from_bytes([0xaa; 32]),
                innocence_nullifier: None,
            };
            let id = tx_signing_digest(&CHAIN, &kind);
            let sig = sender_kp.sign(id.as_bytes()).to_bytes();
            txs.push(Transaction {
                id,
                kind,
                signature_bytes: sig,
            });
        }

        let summary = cluster.execute_parallel_wave(&txs, &mut shard_signers, 1);
        assert_eq!(summary.certificates.len(), 12);
        assert!(summary.certificates.iter().all(|(_, r)| r.is_ok()));

        let total_settled: u32 = summary.shard_roots.iter().map(|r| r.settled_tx_count).sum();
        assert_eq!(total_settled, 12);
        assert_ne!(summary.global_shard_merkle_root, Hash32::ZERO);
    }

    #[test]
    fn partition_safe_clamps_small_committees_and_caps_per_shard_whale_weights() {
        let epoch_seed = domain_hash("TEST.SHARD.SAFE", &[b"epoch-7"]);
        let requested_16 = ShardConfig::new(4).unwrap(); // 16 shards requested

        // 21 global validators (< 2 * MIN_SAFE_VALIDATORS_PER_SHARD): clamps to 1 global shard!
        let small: Vec<QuorumMember> = (0u8..21)
            .map(|i| {
                let kp = Keypair::from_seed(SignatureScheme::Ed25519, [0x10 + i; 32]);
                QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: if i == 0 { 10_000 } else { 10 },
                    wan_rtt_ms: 100,
                }
            })
            .collect();
        let (safe_small_cfg, safe_small_comms) =
            partition_safe(EpochId(7), &epoch_seed, &small, requested_16);
        assert_eq!(safe_small_cfg.shard_count(), 1);
        assert_eq!(safe_small_comms.len(), 1);
        assert_eq!(safe_small_comms[0].members().len(), 21);
        for m in safe_small_comms[0].members() {
            assert!(m.weight * 3 < safe_small_comms[0].total_weight());
        }

        // 256 validators (`256 / 4 == 64 == MIN_SAFE_VALIDATORS_PER_SHARD`): clamps 16 -> 4 shards!
        let large: Vec<QuorumMember> = (0u16..256)
            .map(|i| {
                let mut seed = [0u8; 32];
                seed[0..2].copy_from_slice(&i.to_le_bytes());
                let kp = Keypair::from_seed(SignatureScheme::Ed25519, seed);
                QuorumMember {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    weight: if i == 0 { 1_000_000 } else { 100 },
                    wan_rtt_ms: 100,
                }
            })
            .collect();
        let (safe_large_cfg, safe_large_comms) =
            partition_safe(EpochId(7), &epoch_seed, &large, requested_16);
        assert_eq!(safe_large_cfg.shard_count(), 4);
        assert_eq!(safe_large_comms.len(), 4);
        for comm in &safe_large_comms {
            assert_eq!(comm.members().len(), MIN_SAFE_VALIDATORS_PER_SHARD);
            for m in comm.members() {
                assert!(m.weight * 3 < comm.total_weight());
            }
        }

        // M-9: Duplicate entries of only 10 unique validators must NOT inflate `active_count`
        // past `2 * MIN_SAFE_VALIDATORS_PER_SHARD` and cause unsafe sharding.
        let mut duplicated = Vec::new();
        for _ in 0..20 {
            duplicated.extend(small.iter().take(10).cloned());
        }
        assert_eq!(duplicated.len(), 200);
        let (dup_cfg, dup_comms) =
            partition_safe(EpochId(7), &epoch_seed, &duplicated, requested_16);
        assert_eq!(dup_cfg.shard_count(), 1);
        assert_eq!(dup_comms.len(), 1);
        assert_eq!(dup_comms[0].members().len(), 10);
    }
}
