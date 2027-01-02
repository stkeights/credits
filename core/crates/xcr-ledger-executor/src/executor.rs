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

//! Unified Deep Module ledger executor ([`LedgerExecutor`], Phase-3 Deep Module 7).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Unified RPC execution, wire payload decoding, and indivisible WAL
//!   batch commits across ALL Layer-1 contracts, accounts, vaults, inheritance, key rotation,
//!   shielded-pool operations (`228`, `254`), constitutional holder consent (`219`, `220`), and
//!   Stage-2 protocol RPCs (`102..=119`) delegate 100% of pure consensus rules to
//!   `xcr-state-transition` and atomic WAL staging to `xcr_state::wal_engine::WalEngine`.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use xcr_consensus::{
    CommitRevealOrderPool, EncryptedOrderCommit, MultidimensionalFeeMarket, NetworkProfile,
    ProtocolRules,
};
use xcr_contracts::amm_pools::PoolCurve;
use xcr_contracts::bundles::AtomicOpBundle;
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::consensus_tx::ConsensusTx;
use xcr_contracts::cross_shard::{CrossShardReceipt, CrossShardReceiptProof};
use xcr_contracts::extension_rollup::{ExtensionDaCommitment, ExtensionRegistryEntry};
use xcr_contracts::htlc::BtcSpvClaimWitness;
use xcr_contracts::key_rotation::MultisigEscapePolicy;
pub use xcr_contracts::order_book::{
    batch_auction_commit_id, batch_auction_reveal_nullifier,
    decode_batch_auction_order_wire as decode_batch_auction_order,
    decode_signed_batch_auction_order, encode_signed_batch_auction_order,
};
pub use xcr_contracts::restricted_keys::{
    agent_quota_policy_epoch_salt, decode_salted_agent_quota_policy,
    encode_salted_agent_quota_policy,
};
use xcr_crypto::{HybridKeyBundle, Signature};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, ShardId, TransactionKind};
use xcr_state::archival::ArchivedAccountLeaf;
pub use xcr_state_transition::consensus_dispatch::{
    decode_archive_inclusion_proof, decode_da_2d_cell_samples, decode_multisig_escape_shares,
    encode_archive_inclusion_proof, encode_da_2d_cell_samples, encode_multisig_escape_shares,
};
use xcr_state_transition::htlc::BTC_SPV_MIN_POW_ZERO_BITS;
use xcr_wal_store::PersistentLedger;
use xcr_wire_protocol::rpc::{BATCH_AUCTION_ORDER_WIRE_BYTES, MAX_BATCH_AUCTION_ORDERS_PER_RPC};

use crate::StealthAnnouncement;

/// Maximum wrapper unwrap depth for `WithCookie` / `WithAdminToken` envelopes.
const MAX_ENVELOPE_DEPTH: usize = 4;
/// Maximum recursion depth for cold-account promotion across nested `SubmitConsensusTx` /
/// `SubmitAtomicOpBundle` envelopes (`RB4-LOW-01`).
const MAX_COLD_PROMOTE_RECURSION_DEPTH: u8 = 4;

/// Result returned by [`LedgerExecutor::execute_rpc_at`] and
/// [`LedgerExecutor::execute_rpc_at_with_env`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutedRpcOutcome {
    /// Wire-clamped RPC response ready to return to the caller.
    pub response: NodeRpcResponse,
    /// `true` iff ledger state was mutated and persisted to WAL.
    pub mutated: bool,
    /// Net delta added to unsettled fees by this execution (`>= 0` for fee-paying ops).
    pub unsettled_fee_delta_bits: i128,
    /// Any stealth announcements emitted during execution (e.g. Branch-B legacy sweeps).
    pub new_stealth_announcements: Vec<(Address, StealthAnnouncement)>,
}

/// Optional mutable execution sidecars threaded into [`LedgerExecutor::execute_rpc_at_with_env`]
/// by node callers (`xcr-node::mesh_node::contract_routing`).
pub struct RpcExecutionEnv<'a> {
    /// Accumulated unsettled fee bits for the active epoch.
    pub unsettled_fee_bits: &'a mut i128,
    /// Optional live stealth announcement map updated on stealth claims and legacy sweeps.
    pub stealth_announcements: Option<&'a mut BTreeMap<Address, StealthAnnouncement>>,
    /// Optional node data directory for durable stealth announcement log appends.
    pub data_dir: Option<&'a Path>,
    /// Optional seal-reserved stealth claim budgets (`AccountState` / `ClaimStealthUtxo`).
    pub reserved_stealth: Option<&'a mut BTreeMap<Address, Amount>>,
    /// Optional shard commit-reveal pool for `SubmitBatchAuctionCommit` (`105`) and
    /// `RevealBatchAuctionOrder` (`106`).
    pub commit_reveal_pool: Option<&'a mut CommitRevealOrderPool>,
    /// Optional consensus-certified source-shard outbound receipt Merkle roots keyed by
    /// `(source_shard, source_epoch)` (`RB1-CRIT-02`). `ClaimCrossShardReceipt` (`tag 115`) fails
    /// closed unless an authoritative certified root matches `expected_source_outbound_root`.
    pub certified_source_shard_roots: Option<&'a BTreeMap<(u32, u64), Hash32>>,
}

impl<'a> RpcExecutionEnv<'a> {
    /// Minimal environment tracking only `unsettled_fee_bits`.
    pub fn with_fees(unsettled_fee_bits: &'a mut i128) -> Self {
        Self {
            unsettled_fee_bits,
            stealth_announcements: None,
            data_dir: None,
            reserved_stealth: None,
            commit_reveal_pool: None,
            certified_source_shard_roots: None,
        }
    }
}

/// Unified Deep Module executor routing ALL Layer-1 contract, account, vault, inheritance,
/// key-rotation, shielded-pool (`228`, `254`), holder-consent (`219`, `220`), and Stage-2
/// (`102..=119`) [`NodeRpcRequest`]s atomically through `xcr-state-transition` and
/// [`PersistentLedger`]'s WAL engine under release-enforced monetary conservation.
#[derive(Clone, Debug)]
pub struct LedgerExecutor {
    pub chain: ChainDomain,
    pub network: NetworkProfile,
    pub shard_id: ShardId,
    /// 4D multidimensional fee-market snapshot answered by `GetFeeMarket4D` (`tag 118`).
    pub fee_market_4d: MultidimensionalFeeMarket,
    /// Minimum PoW leading zero bits enforced by `ClaimHtlcBtcSpv` (`tag 112`) on non-Mainnet
    /// networks (clamped to `>= BTC_SPV_MIN_POW_ZERO_BITS = 8`). On `NetworkProfile::Mainnet`,
    /// full Mainnet `claim_with_btc_spv_mainnet` (`>= 68` zero bits, `>= 6` confirmations) is
    /// ALWAYS enforced unconditionally.
    pub btc_spv_min_pow_zero_bits: u32,
}

impl LedgerExecutor {
    /// Creates a [`LedgerExecutor`] for `network` on shard `0` with canonical defaults.
    #[must_use]
    pub fn for_network(network: NetworkProfile) -> Self {
        Self {
            chain: network.chain_domain(),
            network,
            shard_id: 0,
            fee_market_4d: MultidimensionalFeeMarket::default(),
            btc_spv_min_pow_zero_bits: BTC_SPV_MIN_POW_ZERO_BITS,
        }
    }

    /// Creates a [`LedgerExecutor`] with explicit `(chain, network)` on shard `0`.
    #[must_use]
    pub fn new(chain: ChainDomain, network: NetworkProfile) -> Self {
        Self {
            chain,
            network,
            shard_id: 0,
            fee_market_4d: MultidimensionalFeeMarket::default(),
            btc_spv_min_pow_zero_bits: BTC_SPV_MIN_POW_ZERO_BITS,
        }
    }

    /// Binds this executor to an explicit `shard_id`.
    #[must_use]
    pub const fn with_shard(mut self, shard_id: ShardId) -> Self {
        self.shard_id = shard_id;
        self
    }

    /// Attaches the active epoch's [`MultidimensionalFeeMarket`] for `GetFeeMarket4D` (`tag 118`).
    #[must_use]
    pub const fn with_fee_market_4d(mut self, market: MultidimensionalFeeMarket) -> Self {
        self.fee_market_4d = market;
        self
    }

    /// Configures the non-Mainnet Bitcoin SPV PoW leading-zero-bit floor (`>= 8`).
    #[must_use]
    pub const fn with_btc_spv_min_pow_zero_bits(mut self, bits: u32) -> Self {
        self.btc_spv_min_pow_zero_bits = if bits < BTC_SPV_MIN_POW_ZERO_BITS {
            BTC_SPV_MIN_POW_ZERO_BITS
        } else {
            bits
        };
        self
    }

    /// Executes any supported [`NodeRpcRequest`] at deterministic seal `(now_epoch, now_unix)`
    /// under `rules`, persisting all mutations atomically to `ledger`'s WAL under release-enforced
    /// monetary conservation.
    pub fn execute_rpc_at(
        &self,
        ledger: &mut PersistentLedger,
        req: &NodeRpcRequest,
        now_epoch: EpochId,
        now_unix: u64,
        rules: &ProtocolRules,
    ) -> io::Result<ExecutedRpcOutcome> {
        let mut unsettled_fee_bits = 0i128;
        let mut env = RpcExecutionEnv::with_fees(&mut unsettled_fee_bits);
        self.execute_rpc_at_with_env(ledger, req, now_epoch, now_unix, rules, &mut env)
    }

    /// Full stateful entrypoint for [`LedgerExecutor::execute_rpc_at`], threading `env`
    /// (`unsettled_fee_bits`, `stealth_announcements`, `data_dir`, `reserved_stealth`, and
    /// `commit_reveal_pool`) for node runtime and multi-step commit-reveal execution.
    pub fn execute_rpc_at_with_env(
        &self,
        ledger: &mut PersistentLedger,
        req: &NodeRpcRequest,
        now_epoch: EpochId,
        now_unix: u64,
        rules: &ProtocolRules,
        env: &mut RpcExecutionEnv<'_>,
    ) -> io::Result<ExecutedRpcOutcome> {
        let unwrapped = match unwrap_rpc_envelope(req, MAX_ENVELOPE_DEPTH) {
            Some(inner) => inner,
            None => {
                return Ok(ExecutedRpcOutcome {
                    response: NodeRpcResponse::error_clamped("excessive RPC envelope nesting"),
                    mutated: false,
                    unsettled_fee_delta_bits: 0,
                    new_stealth_announcements: Vec::new(),
                });
            }
        };
        let fees_before = *env.unsettled_fee_bits;

        // `RB1-CRIT-04`: Promote any cold-evicted accounts referenced by `unwrapped` BEFORE
        // evaluating state transitions across Stage-2, account ops, vaults, inheritance, or
        // contracts so cold-evicted accounts are never mistaken for missing.
        let _ = promote_cold_accounts_for_rpc(&self.chain, ledger, unwrapped)?;

        // 1. Stage-2 additive protocol RPCs (`tags 102..=119`).
        if let Some((resp, mutated)) =
            self.try_execute_stage2_rpc(ledger, unwrapped, now_epoch, now_unix, rules, env)?
        {
            return Ok(ExecutedRpcOutcome {
                response: crate::contracts::clamp_wire_response(resp),
                mutated,
                unsettled_fee_delta_bits: env.unsettled_fee_bits.saturating_sub(fees_before),
                new_stealth_announcements: Vec::new(),
            });
        }

        // 2. Account creation / stealth claims (`RegisterAccount`, `SponsoredRegisterAccount`,
        //    `ClaimStealthUtxo`, `ClaimStealthUtxoV3`).
        {
            let mut local_anns = BTreeMap::new();
            let anns = match env.stealth_announcements.as_deref_mut() {
                Some(map) => map,
                None => &mut local_anns,
            };
            if let Some((resp, mutated, new_anns)) = crate::account_ops::execute_account_rpc(
                &self.chain,
                unwrapped,
                ledger,
                anns,
                env.unsettled_fee_bits,
                rules,
                self.network,
                env.reserved_stealth.as_deref_mut(),
                now_unix,
            )? {
                return Ok(ExecutedRpcOutcome {
                    response: crate::contracts::clamp_wire_response(resp),
                    mutated,
                    unsettled_fee_delta_bits: env.unsettled_fee_bits.saturating_sub(fees_before),
                    new_stealth_announcements: new_anns,
                });
            }
        }

        // 3. Safety Vaults.
        if let Some((resp, mutated, new_anns)) = crate::vault::execute_vault_rpc(
            &self.chain,
            unwrapped,
            ledger,
            env.unsettled_fee_bits,
            now_epoch,
            now_unix,
            rules,
        )? {
            return Ok(ExecutedRpcOutcome {
                response: crate::contracts::clamp_wire_response(resp),
                mutated,
                unsettled_fee_delta_bits: env.unsettled_fee_bits.saturating_sub(fees_before),
                new_stealth_announcements: new_anns,
            });
        }

        // 4. Inheritance plans & key rotation (`RotateAccountKey`, `RegisterEscapeKey`,
        //    `ReplaceEscapeKey`, `GetKeyRecord`, `GetFinalizedLegacyByOwner`, etc.).
        if let Some((resp, mutated, new_anns)) = crate::inheritance::execute_legacy_rpc(
            &self.chain,
            unwrapped,
            ledger,
            env.unsettled_fee_bits,
            now_epoch,
            now_unix,
            rules,
        )? {
            return Ok(ExecutedRpcOutcome {
                response: crate::contracts::clamp_wire_response(resp),
                mutated,
                unsettled_fee_delta_bits: env.unsettled_fee_bits.saturating_sub(fees_before),
                new_stealth_announcements: new_anns,
            });
        }

        // 5. Constitutional Holder Consent (`tags 219-220`: `SubmitHolderSignal`, `GetHolderTally`).
        if let Some((resp, mutated)) = crate::polls::execute_holder_consent_rpc(
            &self.chain,
            unwrapped,
            ledger,
            env.unsettled_fee_bits,
            rules,
            now_unix,
        )? {
            return Ok(ExecutedRpcOutcome {
                response: crate::contracts::clamp_wire_response(resp),
                mutated,
                unsettled_fee_delta_bits: env.unsettled_fee_bits.saturating_sub(fees_before),
                new_stealth_announcements: Vec::new(),
            });
        }

        // 6. Quantum-safe shielded pool (`PqPoolTransact`, `GetPqPoolNotes`, `CheckPqNullifiers`,
        //    `GetPoolWitnesses`, `SubmitEraMigrationRevival` `254`, `SubmitEmergencyPoolExit` `228`).
        {
            let mut local_anns = BTreeMap::new();
            let anns = match env.stealth_announcements.as_deref_mut() {
                Some(map) => map,
                None => &mut local_anns,
            };
            if let Some((resp, mutated, new_anns)) = crate::pq_pool::execute_pq_pool_rpc_full(
                &self.chain,
                unwrapped,
                ledger,
                anns,
                env.data_dir,
                env.unsettled_fee_bits,
                rules,
            )? {
                return Ok(ExecutedRpcOutcome {
                    response: crate::contracts::clamp_wire_response(resp),
                    mutated,
                    unsettled_fee_delta_bits: env.unsettled_fee_bits.saturating_sub(fees_before),
                    new_stealth_announcements: new_anns,
                });
            }
        }

        // 7. All remaining Layer-1 contract, exchange, AMM, oracle, poll, deposit-filter,
        //    onboarding, guardian, family, and cancellable-send RPCs routed directly through
        //    `xcr_state_transition::tx_driver::execute_contract_op_into_wal` under `conserving`.
        let mut dummy_swaps = BTreeMap::new();
        let (resp, mutated) = crate::contracts::execute_contract_rpc_at(
            &self.chain,
            unwrapped,
            ledger,
            &mut dummy_swaps,
            env.unsettled_fee_bits,
            rules,
            now_unix,
        )?;
        Ok(ExecutedRpcOutcome {
            response: crate::contracts::clamp_wire_response(resp),
            mutated,
            unsettled_fee_delta_bits: env.unsettled_fee_bits.saturating_sub(fees_before),
            new_stealth_announcements: Vec::new(),
        })
    }

    fn try_execute_stage2_rpc(
        &self,
        ledger: &mut PersistentLedger,
        req: &NodeRpcRequest,
        now_epoch: EpochId,
        now_unix: u64,
        rules: &ProtocolRules,
        env: &mut RpcExecutionEnv<'_>,
    ) -> io::Result<Option<(NodeRpcResponse, bool)>> {
        match req {
            // Tag 102: Canonical ConsensusTx envelope.
            NodeRpcRequest::SubmitConsensusTx { tx_bytes } => {
                let Some(tx) = ConsensusTx::decode(tx_bytes) else {
                    return Ok(Some((
                        rejected_receipt(ledger, Hash32::ZERO, "malformed ConsensusTx payload"),
                        false,
                    )));
                };
                crate::consensus_dispatch::execute_consensus_tx_on_shard(
                    &self.chain,
                    self.shard_id,
                    &tx,
                    ledger,
                    env.unsettled_fee_bits,
                    rules,
                    now_unix,
                )
                .map(Some)
            }

            // Tag 103: Curve-aware AMM liquidity (`ConstantProduct` or `StableSwap { amp }`),
            // authenticated unconditionally via `pool_liquidity_with_curve_digest_u128` with full
            // `u128` LP share counts (zero truncation to `u64` / `PoolLiquidity`).
            NodeRpcRequest::PoolLiquidityWithCurve {
                tx_id,
                curve_kind,
                stableswap_amp,
                ..
            } => {
                let curve = match *curve_kind {
                    0 => PoolCurve::ConstantProduct,
                    1 => PoolCurve::StableSwap {
                        amp: *stableswap_amp,
                    },
                    _ => {
                        return Ok(Some((
                            rejected_receipt(ledger, *tx_id, "unsupported PoolCurve kind"),
                            false,
                        )));
                    }
                };
                crate::amm_pools::execute_pool_liquidity_with_curve(
                    &self.chain,
                    req,
                    curve,
                    ledger,
                    env.unsettled_fee_bits,
                    rules,
                    now_unix,
                )
                .map(Some)
            }

            // Tag 104: Direct signed StableSwap swap.
            NodeRpcRequest::SwapStableSwap {
                tx_id,
                trader,
                trader_pubkey,
                pool_key,
                is_buy_asset,
                amount_in,
                min_out,
                fee,
                salt,
                signature_bytes,
            } => crate::amm_pools::execute_swap_stableswap(
                &self.chain,
                *tx_id,
                trader,
                trader_pubkey,
                pool_key,
                *is_buy_asset,
                *amount_in,
                *min_out,
                *fee,
                salt,
                signature_bytes,
                ledger,
                env.unsettled_fee_bits,
                rules,
                now_unix,
            )
            .map(Some),

            // Tag 105: Phase-1 encrypted commit-reveal batch-auction commit with locked bond.
            NodeRpcRequest::SubmitBatchAuctionCommit {
                commit_id,
                owner,
                owner_pubkey,
                asset_id,
                commit_wave,
                ciphertext_hash,
                bond_fee,
                signature_bytes,
            } => execute_batch_auction_commit(
                &self.chain,
                *commit_id,
                owner,
                owner_pubkey,
                asset_id,
                *commit_wave,
                now_epoch,
                *ciphertext_hash,
                *bond_fee,
                signature_bytes,
                env.commit_reveal_pool.as_deref_mut(),
                ledger,
                env.unsettled_fee_bits,
                rules,
                now_unix,
            )
            .map(Some),

            // Tag 106: Phase-2 commit-reveal batch-auction reveal & atomic bond release.
            NodeRpcRequest::RevealBatchAuctionOrder {
                commit_id,
                asset_id,
                auction_id,
                reveal_wave,
                order_bytes,
                salt,
            } => execute_reveal_batch_auction_order(
                &self.chain,
                *commit_id,
                asset_id,
                *auction_id,
                *reveal_wave,
                now_epoch,
                order_bytes,
                salt,
                env.commit_reveal_pool.as_deref_mut(),
                ledger,
                env.unsettled_fee_bits,
            )
            .map(Some),

            // Tag 107: Uniform-price epoch batch-auction clearing over cryptographically signed
            // `SignedBatchAuctionOrder` payloads (`RB1-CRIT-01`: raw unsigned 113-byte orders are
            // strictly rejected fail-closed).
            NodeRpcRequest::ClearBatchAuction {
                asset_id,
                auction_id,
                orders,
            } => {
                if orders.is_empty() || orders.len() > MAX_BATCH_AUCTION_ORDERS_PER_RPC {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            *auction_id,
                            "ClearBatchAuction order count out of bounds",
                        ),
                        false,
                    )));
                }
                let mut decoded = Vec::with_capacity(orders.len());
                for raw in orders {
                    if raw.len() == BATCH_AUCTION_ORDER_WIRE_BYTES {
                        return Ok(Some((
                            rejected_receipt(
                                ledger,
                                *auction_id,
                                "ClearBatchAuction refuses raw unsigned 113-byte BatchAuctionOrder; signed order required",
                            ),
                            false,
                        )));
                    }
                    let Some(signed_order) = decode_signed_batch_auction_order(raw) else {
                        return Ok(Some((
                            rejected_receipt(
                                ledger,
                                *auction_id,
                                "malformed SignedBatchAuctionOrder entry",
                            ),
                            false,
                        )));
                    };
                    if ledger.has_cold_evicted_accounts() {
                        let _ = ledger.promote_cold_account_if_needed(&signed_order.order.owner)?;
                    }
                    decoded.push(signed_order);
                }
                crate::exchange::execute_signed_batch_auction_clear(
                    &self.chain,
                    asset_id,
                    *auction_id,
                    &decoded,
                    ledger,
                    env.unsettled_fee_bits,
                    rules,
                    now_unix,
                )
                .map(Some)
            }

            // Tag 108: Signed bounded AtomicOpBundle (1..=8 ops, non-nested).
            NodeRpcRequest::SubmitAtomicOpBundle {
                bundle_bytes,
                sender_pubkey,
                signature_bytes,
            } => {
                let Ok(bundle) = AtomicOpBundle::decode(bundle_bytes) else {
                    return Ok(Some((
                        rejected_receipt(ledger, Hash32::ZERO, "malformed AtomicOpBundle payload"),
                        false,
                    )));
                };
                crate::exchange::execute_atomic_op_bundle(
                    &self.chain,
                    &bundle,
                    sender_pubkey,
                    signature_bytes,
                    ledger,
                    env.unsettled_fee_bits,
                    rules,
                    now_unix,
                )
                .map(Some)
            }

            // Tag 109: Persist or revoke an on-chain AgentQuotaPolicy.
            NodeRpcRequest::UpsertAgentQuotaPolicy {
                tx_id,
                owner,
                owner_pubkey,
                policy_bytes,
                fee,
                signature_bytes,
            } => execute_upsert_agent_quota_policy_at_epoch(
                &self.chain,
                *tx_id,
                owner,
                owner_pubkey,
                policy_bytes,
                *fee,
                now_epoch,
                signature_bytes,
                ledger,
                env.unsettled_fee_bits,
                rules,
                now_unix,
            )
            .map(Some),

            // Tag 110: Execute an autonomous agent spend against persisted AgentQuotaPolicy.
            NodeRpcRequest::ExecuteAgentQuotaSpend {
                tx_id,
                owner,
                agent_pubkey,
                recipient,
                amount,
                fee,
                epoch,
                salt,
                agent_signature_bytes,
            } => execute_persisted_agent_quota_spend_rpc(
                &self.chain,
                *tx_id,
                owner,
                agent_pubkey,
                recipient,
                *amount,
                *fee,
                *epoch,
                now_epoch,
                salt,
                agent_signature_bytes,
                ledger,
                env.unsettled_fee_bits,
                rules,
                now_unix,
            )
            .map(Some),

            // Tag 111: Claim a signed DTN offline voucher.
            NodeRpcRequest::ClaimDtnOfflineVoucher {
                voucher_bytes,
                hop_count,
            } => {
                let Some(voucher) = DtnOfflineVoucher::decode(voucher_bytes) else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            Hash32::ZERO,
                            "malformed DtnOfflineVoucher payload",
                        ),
                        false,
                    )));
                };
                crate::contracts::execute_dtn_offline_voucher(
                    &self.chain,
                    &voucher,
                    now_epoch.0,
                    *hop_count,
                    ledger,
                    env.unsettled_fee_bits,
                    rules,
                    now_unix,
                )
                .map(Some)
            }

            // Tag 112: Claim an open HTLC using a verified Bitcoin SPV header chain.
            NodeRpcRequest::ClaimHtlcBtcSpv {
                escrow_id,
                preimage,
                witness_bytes,
                expected_prev_block_hash_le,
                raw_btc_tx,
            } => execute_claim_htlc_btc_spv(
                self.network,
                self.btc_spv_min_pow_zero_bits,
                escrow_id,
                preimage,
                witness_bytes,
                expected_prev_block_hash_le.as_ref(),
                (!raw_btc_tx.is_empty()).then_some(raw_btc_tx.as_slice()),
                ledger,
                env.unsettled_fee_bits,
                rules,
                now_unix,
            )
            .map(Some),

            // Tag 113: Register an on-chain MultisigEscapePolicy commitment.
            NodeRpcRequest::RegisterMultisigEscapePolicy {
                account,
                presented_pubkey,
                policy_bytes,
                fee,
                multisig_sig_bytes,
            } => {
                let Some(policy) = MultisigEscapePolicy::decode(policy_bytes) else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            Hash32::ZERO,
                            "malformed MultisigEscapePolicy payload",
                        ),
                        false,
                    )));
                };
                crate::inheritance::execute_register_multisig_escape_policy(
                    &self.chain,
                    account,
                    presented_pubkey,
                    &policy,
                    *fee,
                    multisig_sig_bytes,
                    ledger,
                    env.unsettled_fee_bits,
                    now_epoch,
                    now_unix,
                    rules,
                )
                .map(Some)
            }

            // Tag 114: Rotate a HybridMultisig account via its MultisigEscapePolicy shares.
            NodeRpcRequest::RotateMultisigWithEscape {
                account,
                previous_pubkey,
                new_pubkey,
                generation,
                effective_epoch,
                policy_bytes,
                escape_shares_bytes,
                new_key_pop_sig,
            } => {
                let Some(policy) = MultisigEscapePolicy::decode(policy_bytes) else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            Hash32::ZERO,
                            "malformed MultisigEscapePolicy payload",
                        ),
                        false,
                    )));
                };
                let Some(shares) = decode_multisig_escape_shares(escape_shares_bytes) else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            Hash32::ZERO,
                            "malformed MultisigEscapeShare payload",
                        ),
                        false,
                    )));
                };
                let Some(pop_sig) = Signature::from_bytes(new_key_pop_sig) else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            Hash32::ZERO,
                            "malformed replacement key proof-of-possession signature",
                        ),
                        false,
                    )));
                };
                crate::inheritance::execute_rotate_multisig_with_escape(
                    &self.chain,
                    account,
                    previous_pubkey,
                    new_pubkey,
                    *generation,
                    *effective_epoch,
                    &policy,
                    &shares,
                    &pop_sig,
                    ledger,
                    env.unsettled_fee_bits,
                    now_epoch,
                    now_unix,
                    rules,
                )
                .map(Some)
            }

            // Tag 115: Claim a verified inbound CrossShardReceipt (`RB1-CRIT-02`: bind strictly to
            // `self.shard_id` and require an authoritative consensus-certified source-shard
            // outbound root in `env.certified_source_shard_roots`).
            NodeRpcRequest::ClaimCrossShardReceipt {
                dest_shard,
                receipt_bytes,
                proof_bytes,
                expected_source_outbound_root,
            } => {
                let Some(receipt) = CrossShardReceipt::decode(receipt_bytes) else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            Hash32::ZERO,
                            "malformed CrossShardReceipt payload",
                        ),
                        false,
                    )));
                };
                if *dest_shard != self.shard_id {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            receipt.receipt_id(),
                            "ClaimCrossShardReceipt dest_shard does not match local executor shard",
                        ),
                        false,
                    )));
                }
                let Some(proof) = CrossShardReceiptProof::decode(proof_bytes) else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            receipt.receipt_id(),
                            "malformed CrossShardReceiptProof payload",
                        ),
                        false,
                    )));
                };
                let root_key = (u32::from(receipt.source_shard), receipt.source_epoch);
                let Some(certified_root) = env
                    .certified_source_shard_roots
                    .and_then(|roots| roots.get(&root_key))
                else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            receipt.receipt_id(),
                            &format!(
                                "unverified source shard outbound root: no certified root for (source_shard, source_epoch) ({}, {})",
                                receipt.source_shard, receipt.source_epoch
                            ),
                        ),
                        false,
                    )));
                };
                if certified_root != expected_source_outbound_root {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            receipt.receipt_id(),
                            "ClaimCrossShardReceipt expected_source_outbound_root does not match certified source shard outbound root",
                        ),
                        false,
                    )));
                }
                if ledger.has_cold_evicted_accounts() {
                    let _ = ledger
                        .promote_cold_accounts_if_needed(&[receipt.sender, receipt.recipient])?;
                }
                crate::consensus_dispatch::execute_cross_shard_receipt_claim(
                    self.shard_id,
                    &receipt,
                    &proof,
                    certified_root,
                    ledger,
                    env.unsettled_fee_bits,
                )
                .map(Some)
            }

            // Tag 116: Register a hard-turnstile extension rollup.
            NodeRpcRequest::RegisterExtensionRollup {
                entry_bytes,
                owner_pubkey,
                fee,
                signature_bytes,
            } => {
                let Some(entry) = ExtensionRegistryEntry::decode(entry_bytes) else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            Hash32::ZERO,
                            "malformed ExtensionRegistryEntry payload",
                        ),
                        false,
                    )));
                };
                crate::extension_rollup::execute_register_extension(
                    &self.chain,
                    entry,
                    owner_pubkey,
                    signature_bytes,
                    *fee,
                    ledger,
                    env.unsettled_fee_bits,
                    rules,
                    now_unix,
                )
                .map(Some)
            }

            // Tag 117: Submit an extension-rollup batch proof with optional 2D Cauchy RS DA.
            NodeRpcRequest::SubmitExtensionBatchWithDa {
                submission_bytes,
                da_commitment_bytes,
                matrix_k,
                da_samples_bytes,
            } => {
                let Some((submission, embedded_da)) =
                    crate::extension_rollup::decode_extension_batch_payload(submission_bytes)
                else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            Hash32::ZERO,
                            "malformed ExtensionBatchSubmission payload",
                        ),
                        false,
                    )));
                };
                let explicit_da = if da_commitment_bytes.is_empty() {
                    None
                } else {
                    match ExtensionDaCommitment::decode(da_commitment_bytes) {
                        Some(da) => Some(da),
                        None => {
                            return Ok(Some((
                                rejected_receipt(
                                    ledger,
                                    submission.extension_id,
                                    "malformed ExtensionDaCommitment payload",
                                ),
                                false,
                            )));
                        }
                    }
                };
                if let (Some(emb), Some(exp)) = (embedded_da, explicit_da)
                    && emb != exp
                {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            submission.extension_id,
                            "conflicting embedded and explicit ExtensionDaCommitment",
                        ),
                        false,
                    )));
                }
                let effective_da = explicit_da.or(embedded_da);
                let da_samples = if da_samples_bytes.is_empty() {
                    Vec::new()
                } else {
                    match decode_da_2d_cell_samples(da_samples_bytes) {
                        Some(s) => s,
                        None => {
                            return Ok(Some((
                                rejected_receipt(
                                    ledger,
                                    submission.extension_id,
                                    "malformed Da2DCellSample list payload",
                                ),
                                false,
                            )));
                        }
                    }
                };
                // `RB1-LOW-02`: `SubmitExtensionBatchWithDa` MUST ALWAYS enforce explicit non-empty
                // DA verification and NEVER silently fall back to `execute_submit_extension_batch`
                // ignoring `da_samples` or `matrix_k`.
                let Some(da) = effective_da else {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            submission.extension_id,
                            "SubmitExtensionBatchWithDa requires an explicit ExtensionDaCommitment",
                        ),
                        false,
                    )));
                };
                if da.is_empty() {
                    return Ok(Some((
                        rejected_receipt(
                            ledger,
                            submission.extension_id,
                            "SubmitExtensionBatchWithDa requires a non-empty ExtensionDaCommitment",
                        ),
                        false,
                    )));
                }
                crate::extension_rollup::execute_submit_extension_batch_with_da(
                    &self.chain,
                    &submission,
                    &da,
                    matrix_k.map(usize::from),
                    &da_samples,
                    ledger,
                    env.unsettled_fee_bits,
                    rules,
                    now_unix,
                )
                .map(Some)
            }

            // Tag 118: Query 4D MultidimensionalFeeMarket prices and locked state-bond balance.
            NodeRpcRequest::GetFeeMarket4D { account, object_id } => {
                let locked_bond_bits = if let Some(obj_id) = object_id {
                    ledger.locked_state_bond(obj_id)
                } else if let Some(acct) = account {
                    ledger
                        .state_bond_lock_owners
                        .iter()
                        .filter(|(_, owner)| *owner == acct)
                        .fold(0u128, |acc, (obj_id, _)| {
                            acc.saturating_add(ledger.locked_state_bond(obj_id))
                        })
                } else {
                    ledger.state_bonds_total_bits
                };
                Ok(Some((
                    NodeRpcResponse::FeeMarket4DInfo {
                        epoch: now_epoch,
                        compute_price_bits: self.fee_market_4d.compute_unit_price_bits,
                        bandwidth_price_bits: self.fee_market_4d.wire_byte_price_bits,
                        state_growth_price_bits: self.fee_market_4d.state_bond_bits_per_entry,
                        verify_price_bits: self.fee_market_4d.compute_unit_price_bits,
                        state_bond_per_byte_bits: self.fee_market_4d.state_bond_bits_per_entry,
                        locked_bond_bits,
                    },
                    false,
                )))
            }

            // Tag 119: Revive a `RootOnly` cold-archived account via Merkle inclusion proof
            // (`HI-14`: delegates directly to `execute_revive_archived_account_request`, rejecting
            // any non-zero `fee`).
            NodeRpcRequest::ReviveArchivedAccount { .. } => {
                execute_revive_archived_account_request(
                    &self.chain,
                    req,
                    ledger,
                    env.unsettled_fee_bits,
                )
                .map(Some)
            }

            _ => Ok(None),
        }
    }
}

/// Returns `true` iff `req` is one of the 18 Stage-2 additive protocol RPCs (`tags 102..=119`),
/// delegating canonical contract-operation and contract-query classification to
/// [`xcr_state_transition::epoch_ordering`].
#[must_use]
pub fn is_stage2_rpc_request(req: &NodeRpcRequest) -> bool {
    let Some(inner) = unwrap_rpc_envelope(req, MAX_ENVELOPE_DEPTH) else {
        return false;
    };
    if !xcr_state_transition::epoch_ordering::is_contract_operation(inner)
        && !xcr_state_transition::epoch_ordering::is_contract_query(inner)
    {
        return false;
    }
    inner
        .try_encode()
        .ok()
        .and_then(|wire| wire.first().copied())
        .is_some_and(|tag| (102..=119).contains(&tag))
}

fn unwrap_rpc_envelope(mut req: &NodeRpcRequest, max_depth: usize) -> Option<&NodeRpcRequest> {
    for _ in 0..max_depth {
        match req {
            NodeRpcRequest::WithCookie { inner, .. }
            | NodeRpcRequest::WithAdminToken { inner, .. } => {
                req = inner;
            }
            other => return Some(other),
        }
    }
    match req {
        NodeRpcRequest::WithCookie { .. } | NodeRpcRequest::WithAdminToken { .. } => None,
        other => Some(other),
    }
}

fn rejected_receipt(ledger: &PersistentLedger, id: Hash32, msg: &str) -> NodeRpcResponse {
    crate::contracts::clamp_wire_response(NodeRpcResponse::ContractReceipt {
        accepted: false,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: ledger.state_merkle_root(),
        message: format!("rejected: {msg}"),
    })
}

/// Executes [`NodeRpcRequest::ReviveArchivedAccount`] (`tag 119`, `HI-14`) strictly via
/// [`xcr_state_transition::consensus_dispatch::execute_revive_archived_account_request`]
/// (rejecting any non-zero `fee` and verifying Merkle inclusion + owner authorization) under
/// release-enforced bit-for-bit monetary conservation.
pub fn execute_revive_archived_account_request(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
) -> io::Result<(NodeRpcResponse, bool)> {
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |staged, unsettled_fee_bits| {
            let outcome =
                xcr_state_transition::consensus_dispatch::execute_revive_archived_account_request(
                    chain, req, staged,
                );
            crate::contracts::commit_outcome_into_wal(staged, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Executes a zero-fee `RootOnly` archived-account revival via
/// [`xcr_state_transition::consensus_dispatch::execute_revive_root_only_with_fee`] under
/// release-enforced bit-for-bit monetary conservation.
///
/// Prefer [`execute_revive_archived_account_request`] when handling a full
/// [`NodeRpcRequest::ReviveArchivedAccount`] (`tag 119`) so non-zero wire `fee` values are
/// rejected fail-closed (`HI-14`).
#[allow(clippy::too_many_arguments)]
pub fn execute_revive_archived_account(
    chain: &ChainDomain,
    tx_id: Hash32,
    archive_root: Hash32,
    leaf_bytes: &[u8],
    inclusion_proof_bytes: &[u8],
    key_bundle_bytes: &[u8],
    auth_signature_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
) -> io::Result<(NodeRpcResponse, bool)> {
    let Some(leaf) = ArchivedAccountLeaf::from_bytes(leaf_bytes) else {
        return Ok((
            rejected_receipt(ledger, tx_id, "malformed ArchivedAccountLeaf payload"),
            false,
        ));
    };
    let Some(proof) = decode_archive_inclusion_proof(inclusion_proof_bytes) else {
        return Ok((
            rejected_receipt(ledger, tx_id, "malformed ArchiveInclusionProof payload"),
            false,
        ));
    };
    let key_bundle = if key_bundle_bytes.is_empty() {
        None
    } else {
        match HybridKeyBundle::from_bytes(key_bundle_bytes) {
            Some(kb) => Some(kb),
            None => {
                return Ok((
                    rejected_receipt(ledger, tx_id, "malformed HybridKeyBundle payload"),
                    false,
                ));
            }
        }
    };
    let expected_nullifier = leaf.revival_nullifier(&archive_root);
    if tx_id != Hash32::ZERO && tx_id != expected_nullifier {
        return Ok((
            rejected_receipt(
                ledger,
                tx_id,
                "ReviveArchivedAccount tx_id does not match leaf revival nullifier",
            ),
            false,
        ));
    }
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |staged, unsettled_fee_bits| {
            let outcome =
                xcr_state_transition::consensus_dispatch::execute_revive_root_only_with_fee(
                    chain,
                    archive_root,
                    &leaf,
                    &proof,
                    auth_signature_bytes,
                    key_bundle,
                    Amount::ZERO,
                    staged,
                );
            crate::contracts::commit_outcome_into_wal(staged, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Executes [`NodeRpcRequest::UpsertAgentQuotaPolicy`] (`tag 109`) at `EpochId(ledger.latest_epoch)`.
/// Prefer [`execute_upsert_agent_quota_policy_at_epoch`] when an explicit active seal `now_epoch` is
/// available.
#[allow(clippy::too_many_arguments)]
pub fn execute_upsert_agent_quota_policy(
    chain: &ChainDomain,
    tx_id: Hash32,
    owner: &Address,
    owner_pubkey: &xcr_crypto::PublicKey,
    policy_bytes: &[u8],
    fee: Amount,
    signature_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let now_epoch = ledger.latest_epoch;
    execute_upsert_agent_quota_policy_at_epoch(
        chain,
        tx_id,
        owner,
        owner_pubkey,
        policy_bytes,
        fee,
        now_epoch,
        signature_bytes,
        ledger,
        unsettled_fee_bits,
        rules,
        now_unix,
    )
}

/// Executes [`NodeRpcRequest::UpsertAgentQuotaPolicy`] (`tag 109`) strictly via
/// `xcr_state_transition::restricted_keys::register_agent_quota_policy` (or
/// `revoke_agent_quota_policy` when `policy.revoked_by_owner == true`), using either an explicit
/// non-zero 16-byte salt appended via [`encode_salted_agent_quota_policy`] or a deterministic
/// non-zero epoch-bound salt via [`agent_quota_policy_epoch_salt`] so repeated revocations at the
/// standard fee never collide with a prior burned nullifier (`RB1-MED-02`).
#[allow(clippy::too_many_arguments)]
pub fn execute_upsert_agent_quota_policy_at_epoch(
    chain: &ChainDomain,
    tx_id: Hash32,
    owner: &Address,
    owner_pubkey: &xcr_crypto::PublicKey,
    policy_bytes: &[u8],
    fee: Amount,
    now_epoch: EpochId,
    signature_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let Some((policy, explicit_salt)) = decode_salted_agent_quota_policy(policy_bytes) else {
        return Ok((
            rejected_receipt(ledger, tx_id, "malformed AgentQuotaPolicy payload"),
            false,
        ));
    };
    let agent = policy.agent_key.to_address();
    let salt = explicit_salt.unwrap_or_else(|| {
        agent_quota_policy_epoch_salt(now_epoch, owner, &agent, policy.revoked_by_owner)
    });
    let expected_id = if policy.revoked_by_owner {
        xcr_state_transition::restricted_keys::agent_quota_policy_revoke_digest(
            chain, owner, &agent, fee, &salt,
        )
    } else {
        xcr_state_transition::restricted_keys::agent_quota_policy_register_digest(
            chain, owner, &policy, fee, &salt,
        )
    };
    if tx_id != expected_id {
        return Ok((
            rejected_receipt(
                ledger,
                tx_id,
                "UpsertAgentQuotaPolicy tx_id does not match canonical policy digest",
            ),
            false,
        ));
    }
    if ledger.has_cold_evicted_accounts() {
        let _ = ledger.promote_cold_account_if_needed(owner)?;
    }
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |staged, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = if policy.revoked_by_owner {
                xcr_state_transition::restricted_keys::revoke_agent_quota_policy(
                    chain,
                    owner,
                    owner_pubkey,
                    &agent,
                    fee,
                    &salt,
                    signature_bytes,
                    staged,
                    &ctx,
                )
            } else {
                xcr_state_transition::restricted_keys::register_agent_quota_policy(
                    chain,
                    owner,
                    owner_pubkey,
                    policy,
                    fee,
                    &salt,
                    signature_bytes,
                    staged,
                    &ctx,
                )
            };
            crate::contracts::commit_outcome_into_wal(staged, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Executes [`NodeRpcRequest::ExecuteAgentQuotaSpend`] (`tag 110`) against the on-chain persisted
/// `AgentQuotaPolicy`, enforcing `epoch == now_epoch.0`, `tx_id` digest match, and exact
/// `agent_pubkey` binding under release-enforced bit-for-bit monetary conservation.
#[allow(clippy::too_many_arguments)]
pub fn execute_persisted_agent_quota_spend_rpc(
    chain: &ChainDomain,
    tx_id: Hash32,
    owner: &Address,
    agent_pubkey: &xcr_crypto::PublicKey,
    recipient: &Address,
    amount: Amount,
    fee: Amount,
    epoch: u64,
    now_epoch: EpochId,
    salt: &[u8; 16],
    agent_signature_bytes: &[u8],
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if epoch != now_epoch.0 {
        return Ok((
            rejected_receipt(
                ledger,
                tx_id,
                "ExecuteAgentQuotaSpend epoch does not match active seal epoch",
            ),
            false,
        ));
    }
    let expected_id = xcr_state_transition::restricted_keys::agent_quota_spend_digest(
        chain, owner, recipient, amount, fee, epoch, salt,
    );
    if tx_id != expected_id {
        return Ok((
            rejected_receipt(ledger, tx_id, "ExecuteAgentQuotaSpend tx_id mismatch"),
            false,
        ));
    }
    let agent = agent_pubkey.to_address();
    if let Some(policy) = ledger.agent_quota_policy(owner, &agent)
        && policy.agent_key != *agent_pubkey
    {
        return Ok((
            rejected_receipt(
                ledger,
                tx_id,
                "agent_pubkey mismatch against persisted policy",
            ),
            false,
        ));
    }
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |staged, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome =
                xcr_state_transition::restricted_keys::execute_persisted_agent_quota_spend(
                    chain,
                    owner,
                    &agent,
                    recipient,
                    amount,
                    fee,
                    epoch,
                    None,
                    salt,
                    agent_signature_bytes,
                    staged,
                    &ctx,
                );
            crate::contracts::commit_outcome_into_wal(staged, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Executes [`NodeRpcRequest::ClaimHtlcBtcSpv`] (`tag 112`) via
/// `xcr_state_transition::htlc::claim_with_btc_spv_mainnet` (on `Mainnet`) or
/// `claim_with_btc_spv_rules` (on non-Mainnet networks, enforcing `>= 8` zero bits + pinned anchor).
#[allow(clippy::too_many_arguments)]
pub fn execute_claim_htlc_btc_spv(
    network: NetworkProfile,
    min_pow_zero_bits: u32,
    escrow_id: &Hash32,
    preimage: &[u8; 32],
    witness_bytes: &[u8],
    expected_prev_block_hash_le: Option<&[u8; 32]>,
    raw_btc_tx: Option<&[u8]>,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    let Some(witness) = BtcSpvClaimWitness::decode(witness_bytes) else {
        return Ok((
            rejected_receipt(ledger, *escrow_id, "malformed BtcSpvClaimWitness payload"),
            false,
        ));
    };
    let (mut resp, mutated) =
        crate::conserving(ledger, unsettled_fee_bits, |staged, unsettled_fee_bits| {
            let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
            let outcome = if network == NetworkProfile::Mainnet {
                xcr_state_transition::htlc::claim_with_btc_spv_mainnet(
                    escrow_id,
                    preimage,
                    &witness,
                    expected_prev_block_hash_le,
                    raw_btc_tx,
                    staged,
                    &ctx,
                )
            } else {
                xcr_state_transition::htlc::claim_with_btc_spv_rules(
                    escrow_id,
                    preimage,
                    &witness,
                    min_pow_zero_bits.max(BTC_SPV_MIN_POW_ZERO_BITS),
                    None,
                    expected_prev_block_hash_le,
                    raw_btc_tx,
                    staged,
                    &ctx,
                )
            };
            crate::contracts::commit_outcome_into_wal(staged, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

#[allow(clippy::too_many_arguments)]
fn execute_batch_auction_commit(
    chain: &ChainDomain,
    commit_id: Hash32,
    owner: &Address,
    owner_pubkey: &xcr_crypto::PublicKey,
    asset_id: &Hash32,
    commit_wave: u64,
    now_epoch: EpochId,
    ciphertext_hash: Hash32,
    bond_fee: Amount,
    signature_bytes: &[u8],
    commit_reveal_pool: Option<&mut CommitRevealOrderPool>,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
    rules: &ProtocolRules,
    now_unix: u64,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.has_cold_evicted_accounts() {
        let _ = ledger.promote_cold_account_if_needed(owner)?;
    }
    let (mut resp, mutated) = crate::conserving(ledger, unsettled_fee_bits, |staged, fees| {
        let ctx = xcr_state_transition::Ctx::new(rules, now_unix);
        let outcome = xcr_state_transition::orders::execute_batch_auction_commit(
            chain,
            commit_id,
            owner,
            owner_pubkey,
            asset_id,
            commit_wave,
            now_epoch,
            ciphertext_hash,
            bond_fee,
            signature_bytes,
            staged,
            &ctx,
        );
        crate::contracts::commit_outcome_into_wal(staged, fees, outcome)
    })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    // Optional non-consensus local telemetry only (never consulted for consensus validation).
    if mutated && let Some(pool) = commit_reveal_pool {
        let _ = pool.submit_commit(EncryptedOrderCommit {
            commit_id,
            sender: *owner,
            ciphertext_hash,
            commit_wave,
            bond_bits: bond_fee.bits(),
        });
    }
    Ok((resp, mutated))
}

#[allow(clippy::too_many_arguments)]
fn execute_reveal_batch_auction_order(
    chain: &ChainDomain,
    commit_id: Hash32,
    asset_id: &Hash32,
    auction_id: Hash32,
    reveal_wave: u64,
    now_epoch: EpochId,
    order_bytes: &[u8],
    salt: &[u8; 32],
    commit_reveal_pool: Option<&mut CommitRevealOrderPool>,
    ledger: &mut PersistentLedger,
    unsettled_fee_bits: &mut i128,
) -> io::Result<(NodeRpcResponse, bool)> {
    if ledger.has_cold_evicted_accounts()
        && let Some((bond_owner, _)) = ledger.locked_state_bond_with_owner(&commit_id)
    {
        let _ = ledger.promote_cold_account_if_needed(&bond_owner)?;
    }
    let (mut resp, mutated) = crate::conserving(ledger, unsettled_fee_bits, |staged, fees| {
        let outcome = xcr_state_transition::orders::execute_reveal_batch_auction_order(
            chain,
            commit_id,
            asset_id,
            auction_id,
            reveal_wave,
            now_epoch,
            order_bytes,
            salt,
            staged,
        );
        crate::contracts::commit_outcome_into_wal(staged, fees, outcome)
    })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    // Optional non-consensus local telemetry only (never consulted for consensus validation).
    if mutated && let Some(pool) = commit_reveal_pool {
        let _ = pool.reveal_and_verify(&commit_id, order_bytes, salt, now_epoch.0);
    }
    Ok((resp, mutated))
}

/// Promotes any cold-evicted accounts referenced by `req` from [`xcr_wal_store::DiskStateStore`]
/// into hot `LedgerState::accounts` RAM BEFORE state-transition evaluation (`RB1-CRIT-04`),
/// returning the list of addresses promoted. Fast `O(1)` no-op when
/// `!ledger.has_cold_evicted_accounts()`.
pub(crate) fn promote_cold_accounts_for_rpc(
    chain: &ChainDomain,
    ledger: &mut PersistentLedger,
    req: &NodeRpcRequest,
) -> io::Result<Vec<Address>> {
    if !ledger.has_cold_evicted_accounts() {
        return Ok(Vec::new());
    }
    let mut addrs: Vec<Address> = Vec::new();
    collect_cold_accounts_for_rpc(chain, ledger, req, 0, &mut addrs);
    // Include canonical genesis owners whenever an active rotated pubkey address was collected.
    let base_len = addrs.len();
    for i in 0..base_len {
        let addr = addrs[i];
        if let Some(owners) = ledger.active_pubkey_to_account.get(&addr) {
            for &owner in owners {
                addrs.push(owner);
            }
        }
    }
    let mut promoted = Vec::new();
    for addr in addrs {
        if ledger.promote_cold_account_if_needed(&addr)? {
            promoted.push(addr);
        }
    }
    Ok(promoted)
}

#[inline]
fn collect_bond_owner(
    state: &xcr_state::LedgerState,
    object_id: &Hash32,
    addrs: &mut Vec<Address>,
) {
    if let Some((bond_owner, _)) = state.locked_state_bond_with_owner(object_id) {
        addrs.push(bond_owner);
    }
}

/// Collects all resting open-orderbook makers (and their locked state-bond owners) for `asset_id`
/// (and its base asset when `asset_id` names a derived fee-tier pool) using `open_order_index` in
/// `O(log N + K)` (`CR-17`, `DA-C1-1`).
fn collect_resting_order_makers(
    state: &xcr_state::LedgerState,
    asset_id: &Hash32,
    addrs: &mut Vec<Address>,
) {
    let mut targets = [*asset_id, *asset_id];
    let mut target_len = 1usize;
    if let Some(pool) = state.liquidity_pools.get(asset_id) {
        let base = pool.effective_base_asset_id();
        if base != *asset_id {
            targets[1] = base;
            target_len = 2;
        }
    }
    for &target in &targets[..target_len] {
        if !state.open_order_index.is_empty() {
            let lo = (target, false, 0u128, 0u64, Hash32::ZERO);
            let hi = (
                target,
                true,
                u128::MAX,
                u64::MAX,
                Hash32::from_bytes([0xFF; 32]),
            );
            for (&(_, _, _, _, order_id), ()) in state.open_order_index.range(lo..=hi) {
                if let Some(ord) = state.book_orders.get(&order_id)
                    && !ord.closed
                    && ord.remaining_units > 0
                {
                    addrs.push(ord.maker);
                    collect_bond_owner(state, &order_id, addrs);
                }
            }
        } else {
            for ord in state.book_orders.values() {
                if ord.asset_id == target && !ord.closed && ord.remaining_units > 0 {
                    addrs.push(ord.maker);
                    collect_bond_owner(state, &ord.order_id, addrs);
                }
            }
        }
    }
}

/// Collects oracle price-feed reporter accounts referenced by `feed_id` (or across all feeds when
/// `feed_id` is `None`) so cold-evicted bonded reporters are promoted before bond checks (`CR-17`).
fn collect_oracle_feed_reporters(
    state: &xcr_state::LedgerState,
    feed_id: Option<&str>,
    addrs: &mut Vec<Address>,
) {
    match feed_id {
        Some(fid) => {
            if let Some(reps) = state.price_feeds.get(fid) {
                addrs.extend(reps.keys().copied());
            }
        }
        None => {
            for reps in state.price_feeds.values() {
                addrs.extend(reps.keys().copied());
            }
        }
    }
}

/// Collects every account referenced by a `group_pledge_id` across both `group_pledges` and
/// `milestone_pledges` (`creator`, `beneficiary`, all `pledges`, and all `owed` refunds, `CR-17`).
fn collect_group_or_milestone_pledge_accounts(
    state: &xcr_state::LedgerState,
    group_pledge_id: &Hash32,
    addrs: &mut Vec<Address>,
) {
    if let Some(gp) = state.group_pledges.get(group_pledge_id) {
        addrs.push(gp.creator);
        addrs.push(gp.beneficiary);
        for (backer, _) in &gp.pledges {
            addrs.push(*backer);
        }
    }
    if let Some(mp) = state.milestone_pledges.get(group_pledge_id) {
        addrs.push(mp.creator);
        addrs.push(mp.beneficiary);
        for (backer, _) in &mp.pledges {
            addrs.push(*backer);
        }
        for (backer, _) in &mp.owed {
            addrs.push(*backer);
        }
    }
}

fn collect_cold_accounts_for_rpc(
    chain: &ChainDomain,
    state: &xcr_state::LedgerState,
    req: &NodeRpcRequest,
    depth: u8,
    addrs: &mut Vec<Address>,
) {
    if depth >= MAX_COLD_PROMOTE_RECURSION_DEPTH {
        return;
    }
    let Some(unwrapped) = unwrap_rpc_envelope(req, MAX_ENVELOPE_DEPTH) else {
        return;
    };
    match unwrapped {
        NodeRpcRequest::RegisterAccount { address, .. }
        | NodeRpcRequest::GetAccount { address }
        | NodeRpcRequest::GetLightAccountProof { address }
        | NodeRpcRequest::ListMilestonePledges { address }
        | NodeRpcRequest::GetCancellableSends { address }
        | NodeRpcRequest::GetRecurringMandates { address } => addrs.push(*address),
        NodeRpcRequest::GetTokenBalances { owner: Some(owner) }
        | NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(owner),
            ..
        }
        | NodeRpcRequest::GetFeeMarket4D {
            account: Some(owner),
            ..
        }
        | NodeRpcRequest::GetFinalizedLegacyByOwner { owner, .. } => addrs.push(*owner),
        NodeRpcRequest::GetMilestonePledge {
            group_pledge_id,
            backer,
        } => {
            if let Some(b) = backer {
                addrs.push(*b);
            }
            collect_group_or_milestone_pledge_accounts(state, group_pledge_id, addrs);
        }
        NodeRpcRequest::SubmitBulletproofFastPay { tx, .. } => match &tx.kind {
            TransactionKind::FastTransfer { from, .. }
            | TransactionKind::BatchFastTransfer { from, .. } => addrs.push(*from),
            TransactionKind::VaultQueueWithdrawal {
                vault_owner,
                destination,
                ..
            } => {
                addrs.push(*vault_owner);
                addrs.push(*destination);
            }
            TransactionKind::VaultEmergencyCancel { vault_owner, .. } => {
                addrs.push(*vault_owner);
            }
            TransactionKind::DirectStealthTransfer { .. } => {}
        },
        NodeRpcRequest::SponsoredRegisterAccount {
            address,
            sponsor_voucher_bytes,
            ..
        } => {
            addrs.push(*address);
            if let Some(v) = xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire::decode(
                sponsor_voucher_bytes,
            ) {
                addrs.push(v.sponsor);
                addrs.push(v.beneficiary);
            }
        }
        NodeRpcRequest::ClaimStealthUtxo {
            claimant_account, ..
        }
        | NodeRpcRequest::ClaimStealthUtxoV3 {
            claimant_account, ..
        } => addrs.push(*claimant_account),
        NodeRpcRequest::LockHtlc {
            sender, recipient, ..
        }
        | NodeRpcRequest::SendToken {
            sender, recipient, ..
        }
        | NodeRpcRequest::ParallelLanePay {
            sender, recipient, ..
        }
        | NodeRpcRequest::ParallelLanePayV2 {
            sender, recipient, ..
        }
        | NodeRpcRequest::FreeDailyTransfer {
            sender, recipient, ..
        }
        | NodeRpcRequest::CreateHeldPayment {
            sender, recipient, ..
        }
        | NodeRpcRequest::CreateCancellableSend {
            sender, recipient, ..
        } => {
            addrs.push(*sender);
            addrs.push(*recipient);
        }
        NodeRpcRequest::TokenFeeTransfer {
            asset_id,
            sender,
            recipient,
            ..
        } => {
            addrs.push(*sender);
            addrs.push(*recipient);
            collect_resting_order_makers(state, asset_id, addrs);
        }
        NodeRpcRequest::ClaimHtlc { escrow_id, .. }
        | NodeRpcRequest::RefundHtlc { escrow_id }
        | NodeRpcRequest::ClaimHtlcBtcSpv { escrow_id, .. } => {
            if let Some(h) = state.htlcs.get(escrow_id) {
                addrs.push(h.sender);
                addrs.push(h.recipient);
            }
            collect_bond_owner(state, escrow_id, addrs);
        }
        NodeRpcRequest::OpenPayChannel { payer, payee, .. }
        | NodeRpcRequest::CreateRecurringMandate { payer, payee, .. } => {
            addrs.push(*payer);
            addrs.push(*payee);
        }
        NodeRpcRequest::ClosePayChannel { channel_id, .. }
        | NodeRpcRequest::ClosePayChannelSubBit { channel_id, .. }
        | NodeRpcRequest::ReclaimPayChannel { channel_id, .. } => {
            if let Some(ch) = state.pay_channels.get(channel_id) {
                addrs.push(ch.payer);
                addrs.push(ch.payee);
            }
            collect_bond_owner(state, channel_id, addrs);
        }
        NodeRpcRequest::PullRecurringMandate {
            mandate_id, payee, ..
        } => {
            addrs.push(*payee);
            if let Some(m) = state.recurring_mandates.get(mandate_id) {
                addrs.push(m.payer);
                addrs.push(m.payee);
            }
            collect_bond_owner(state, mandate_id, addrs);
        }
        NodeRpcRequest::UndoOrCancelRecurringMandate {
            mandate_id, payer, ..
        } => {
            addrs.push(*payer);
            if let Some(m) = state.recurring_mandates.get(mandate_id) {
                addrs.push(m.payer);
                addrs.push(m.payee);
            }
            collect_bond_owner(state, mandate_id, addrs);
        }
        NodeRpcRequest::ConvertingPayment {
            payer,
            recipient,
            in_asset_id,
            out_asset_id,
            ..
        } => {
            addrs.push(*payer);
            addrs.push(*recipient);
            collect_resting_order_makers(state, in_asset_id, addrs);
            if let Some(out_id) = out_asset_id {
                collect_resting_order_makers(state, out_id, addrs);
            }
        }
        NodeRpcRequest::LocalCurrencyPayment {
            payer,
            recipient,
            feed_id,
            ..
        } => {
            addrs.push(*payer);
            addrs.push(*recipient);
            collect_oracle_feed_reporters(state, Some(feed_id), addrs);
        }
        NodeRpcRequest::LaneAdvance { sender, .. } => addrs.push(*sender),
        NodeRpcRequest::ExecuteBundle {
            sender, ops_bytes, ..
        } => {
            addrs.push(*sender);
            if let Some(ops) = xcr_contracts::bundles::decode_bundle_ops_v2(ops_bytes) {
                for op in ops {
                    match op {
                        xcr_contracts::bundles::BundleOpV2::TransferXcr { to, .. }
                        | xcr_contracts::bundles::BundleOpV2::TransferAsset { to, .. } => {
                            addrs.push(to);
                        }
                        xcr_contracts::bundles::BundleOpV2::BuyToken { asset_id, .. }
                        | xcr_contracts::bundles::BundleOpV2::SellToken { asset_id, .. } => {
                            collect_resting_order_makers(state, &asset_id, addrs);
                        }
                    }
                }
            }
        }
        NodeRpcRequest::CancelCancellableSend {
            send_id, sender, ..
        }
        | NodeRpcRequest::CopilotCancelSend {
            send_id, sender, ..
        } => {
            addrs.push(*sender);
            if let Some(s) = state.cancellable_sends.get(send_id) {
                addrs.push(s.sender);
                addrs.push(s.recipient);
            }
            collect_bond_owner(state, send_id, addrs);
        }
        NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id, actor, ..
        } => {
            addrs.push(*actor);
            if let Some(hp) = state.held_payments.get(claim_id) {
                addrs.push(hp.sender);
                addrs.push(hp.recipient);
            }
            collect_bond_owner(state, claim_id, addrs);
        }
        NodeRpcRequest::LockScriptVault { depositor, .. } => addrs.push(*depositor),
        NodeRpcRequest::SpendScriptVault {
            vault_id, payouts, ..
        } => {
            if let Some(v) = state.script_vaults.get(vault_id) {
                addrs.push(v.depositor);
            }
            collect_bond_owner(state, vault_id, addrs);
            for (addr, _) in payouts {
                addrs.push(*addr);
            }
            collect_oracle_feed_reporters(state, None, addrs);
        }
        NodeRpcRequest::ExecuteLimitedKey {
            grant_bytes,
            recipient,
            actor_pubkey,
            sponsor,
            ..
        } => {
            addrs.push(*recipient);
            addrs.push(actor_pubkey.to_address());
            if let Some(grant) = xcr_contracts::session_keys::LimitedKeyGrant::from_bytes_in(
                state,
                chain,
                grant_bytes,
            ) {
                addrs.push(grant.owner);
            }
            if let Some((sp_addr, _, _)) = sponsor {
                addrs.push(*sp_addr);
            }
        }
        NodeRpcRequest::AdjustLimitedKey(adj) => {
            if let Some(grant) = xcr_contracts::session_keys::LimitedKeyGrant::from_bytes_in(
                state,
                chain,
                &adj.grant_bytes,
            ) {
                addrs.push(grant.owner);
            }
        }
        NodeRpcRequest::IssueToken { issuer, .. } => addrs.push(*issuer),
        NodeRpcRequest::CreateGroupPledge {
            creator,
            beneficiary,
            ..
        }
        | NodeRpcRequest::CreateMilestonePledge {
            creator,
            beneficiary,
            ..
        } => {
            addrs.push(*creator);
            addrs.push(*beneficiary);
        }
        NodeRpcRequest::JoinGroupPledge {
            group_pledge_id,
            backer,
            ..
        }
        | NodeRpcRequest::VetoGroupPledge {
            group_pledge_id,
            backer,
            ..
        } => {
            addrs.push(*backer);
            collect_group_or_milestone_pledge_accounts(state, group_pledge_id, addrs);
            collect_bond_owner(state, group_pledge_id, addrs);
        }
        NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } => {
            collect_group_or_milestone_pledge_accounts(state, group_pledge_id, addrs);
            collect_bond_owner(state, group_pledge_id, addrs);
        }
        NodeRpcRequest::CreateDrop { creator, .. } => addrs.push(*creator),
        NodeRpcRequest::ReclaimDrop {
            drop_id, creator, ..
        } => {
            addrs.push(*creator);
            if let Some(d) = state.drops.get(drop_id) {
                addrs.push(d.creator);
            }
            collect_bond_owner(state, drop_id, addrs);
        }
        NodeRpcRequest::ClaimDrop {
            drop_id, claimant, ..
        } => {
            addrs.push(*claimant);
            if let Some(d) = state.drops.get(drop_id) {
                addrs.push(d.creator);
            }
            collect_bond_owner(state, drop_id, addrs);
        }
        NodeRpcRequest::PlaceOrder {
            maker, asset_id, ..
        } => {
            addrs.push(*maker);
            collect_resting_order_makers(state, asset_id, addrs);
        }
        NodeRpcRequest::CancelOrder {
            order_id, maker, ..
        } => {
            addrs.push(*maker);
            if let Some(o) = state.book_orders.get(order_id) {
                addrs.push(o.maker);
            }
            collect_bond_owner(state, order_id, addrs);
        }
        NodeRpcRequest::RegisterOrTransferHandle {
            normalized_name,
            actor,
            target_owner,
            ..
        } => {
            addrs.push(*actor);
            addrs.push(*target_owner);
            if let Some(h) = state.handles.get(normalized_name) {
                addrs.push(h.owner);
            }
        }
        NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            normalized_name,
            actor,
            target_owner,
            sponsor_voucher_bytes,
            ..
        } => {
            addrs.push(*actor);
            addrs.push(*target_owner);
            if let Some(h) = state.handles.get(normalized_name) {
                addrs.push(h.owner);
            }
            if let Some(v) = xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire::decode(
                sponsor_voucher_bytes,
            ) {
                addrs.push(v.sponsor);
                addrs.push(v.beneficiary);
            }
        }
        NodeRpcRequest::IssueOrTransferDeed {
            deed_id,
            actor,
            recipient,
            ..
        } => {
            addrs.push(*actor);
            addrs.push(*recipient);
            if let Some(d) = state.deeds.get(deed_id) {
                addrs.push(d.owner);
            }
        }
        NodeRpcRequest::IssueOrRevokeEndorsement {
            endorser, subject, ..
        } => {
            addrs.push(*endorser);
            addrs.push(*subject);
        }
        NodeRpcRequest::PollAction {
            kind,
            actor,
            target_id,
            ..
        } => {
            addrs.push(*actor);
            if *kind == 1 {
                addrs.push(Address::from_bytes(target_id.0));
            }
        }
        NodeRpcRequest::GetPollSummary => {
            for poll in state.polls.values().rev().take(16) {
                for &(voter, _) in &poll.votes {
                    addrs.push(voter);
                }
            }
            addrs.extend(
                state
                    .poll_delegations
                    .keys()
                    .take(xcr_state_transition::MAX_READ_PAGE_ITEMS * 16)
                    .copied(),
            );
        }
        NodeRpcRequest::ReleaseHandle {
            normalized_name,
            owner,
            ..
        } => {
            addrs.push(*owner);
            if let Some(h) = state.handles.get(normalized_name) {
                addrs.push(h.owner);
            }
        }
        NodeRpcRequest::SetDepositFilter { owner, .. }
        | NodeRpcRequest::BindTradeKey { owner, .. }
        | NodeRpcRequest::OpenOfflineAllowance { owner, .. }
        | NodeRpcRequest::RegisterCopilot { owner, .. }
        | NodeRpcRequest::GetVaultState { owner }
        | NodeRpcRequest::GetGuardianKey { owner }
        | NodeRpcRequest::GetCopilot { owner }
        | NodeRpcRequest::GetDepositFilter { owner }
        | NodeRpcRequest::ListOfflineAllowances { owner }
        | NodeRpcRequest::GetRestrictedKey { owner, .. }
        | NodeRpcRequest::SubmitBatchAuctionCommit { owner, .. }
        | NodeRpcRequest::UpsertAgentQuotaPolicy { owner, .. } => addrs.push(*owner),
        NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute,
            owner,
            actor_pubkey,
            target_id,
            ..
        } => {
            addrs.push(*owner);
            addrs.push(actor_pubkey.to_address());
            if *is_execute {
                collect_resting_order_makers(state, target_id, addrs);
                if let Some(o) = state.book_orders.get(target_id) {
                    addrs.push(o.maker);
                }
            }
        }
        NodeRpcRequest::ExecuteAgentQuotaSpend {
            owner, recipient, ..
        } => {
            addrs.push(*owner);
            addrs.push(*recipient);
        }
        NodeRpcRequest::CloseOfflineAllowance { allowance_id } => {
            if let Some(a) = state.offline_allowances.get(allowance_id) {
                addrs.push(a.owner);
                for c in &a.claims {
                    addrs.push(c.recipient);
                }
            }
            collect_bond_owner(state, allowance_id, addrs);
        }
        NodeRpcRequest::ClaimOfflinePayment {
            payment_bytes,
            recipient_pubkey,
        } => {
            if let Some(pk) = recipient_pubkey {
                addrs.push(pk.to_address());
            }
            if let Some(pay) =
                xcr_contracts::offline_allowance::OfflinePayment::decode(payment_bytes)
            {
                addrs.push(pay.recipient);
                if let Some(a) = state.offline_allowances.get(&pay.allowance_id(chain)) {
                    addrs.push(a.owner);
                }
            }
        }
        NodeRpcRequest::CashOrCancelCheck {
            check_bytes,
            actor_pubkey,
            ..
        } => {
            addrs.push(actor_pubkey.to_address());
            if let Some(chk) =
                xcr_contracts::cheques::DigitalCheque::from_bytes_in(state, chain, check_bytes)
            {
                addrs.push(chk.drawer);
                addrs.push(chk.payee);
            }
        }
        NodeRpcRequest::CashOrCancelMeteredCheck {
            check_bytes,
            actor_pubkey,
            ..
        } => {
            addrs.push(actor_pubkey.to_address());
            if let Some(chk) = xcr_contracts::metered_cheques::MeteredCheque::from_bytes_in(
                state,
                chain,
                check_bytes,
            ) {
                addrs.push(chk.drawer);
                addrs.push(chk.payee);
            }
        }
        NodeRpcRequest::PoolLiquidity { provider, .. }
        | NodeRpcRequest::PoolLiquidityWithCurve { provider, .. } => addrs.push(*provider),
        NodeRpcRequest::BestPriceSwap {
            trader, asset_id, ..
        } => {
            addrs.push(*trader);
            collect_resting_order_makers(state, asset_id, addrs);
        }
        NodeRpcRequest::SwapStableSwap { trader, .. } => addrs.push(*trader),
        NodeRpcRequest::GetPoolsAndPrices => {
            collect_oracle_feed_reporters(state, None, addrs);
        }
        NodeRpcRequest::SubmitPriceReport {
            reporter, feed_id, ..
        } => {
            addrs.push(*reporter);
            let scope = state
                .price_feeds
                .contains_key(feed_id)
                .then_some(feed_id.as_str());
            collect_oracle_feed_reporters(state, scope, addrs);
        }
        NodeRpcRequest::BurnWithReceipt { burner, .. } => addrs.push(*burner),
        NodeRpcRequest::PostSwapOffer { offer_bytes } => {
            if let Some(offer) = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::from_bytes_in(
                state,
                chain,
                offer_bytes,
            ) {
                addrs.push(offer.maker_address);
            }
        }
        NodeRpcRequest::AcceptSwapOffer {
            offer_id, taker, ..
        } => {
            addrs.push(*taker);
            if let Some(o) = state.swap_offers.get(offer_id) {
                addrs.push(o.maker_address);
            }
            collect_bond_owner(state, offer_id, addrs);
        }
        NodeRpcRequest::CancelSwapOffer {
            offer_id, maker, ..
        } => {
            addrs.push(*maker);
            if let Some(o) = state.swap_offers.get(offer_id) {
                addrs.push(o.maker_address);
            }
            collect_bond_owner(state, offer_id, addrs);
        }
        NodeRpcRequest::VaultDeposit(w) => addrs.push(w.owner),
        NodeRpcRequest::VaultQueueWithdrawal(w) => {
            addrs.push(w.owner);
            addrs.push(w.destination);
        }
        NodeRpcRequest::VaultEmergencyCancel(w) => addrs.push(w.owner),
        NodeRpcRequest::SetLegacySplitPolicy(w) => {
            addrs.push(w.owner);
            if let Some(pol) = &w.policy {
                addrs.push(pol.owner);
                for alloc in &pol.allocations {
                    addrs.push(alloc.destination);
                }
            }
        }
        NodeRpcRequest::ProofOfLife(w) => addrs.push(w.owner),
        NodeRpcRequest::CancelLegacyClaim(w) => addrs.push(w.owner),
        NodeRpcRequest::GetOwnLegacyStatus(w) => addrs.push(w.owner),
        NodeRpcRequest::RegisterGuardianKey(w) => addrs.push(w.owner),
        NodeRpcRequest::RotateAccountKey(w) => addrs.push(w.account),
        NodeRpcRequest::RegisterEscapeKey(w) => addrs.push(w.account),
        NodeRpcRequest::ReplaceEscapeKey(w) => addrs.push(w.account),
        NodeRpcRequest::GetKeyRecord { account }
        | NodeRpcRequest::RotateMultisigWithEscape { account, .. } => addrs.push(*account),
        NodeRpcRequest::RegisterMultisigEscapePolicy {
            account,
            presented_pubkey,
            ..
        } => {
            addrs.push(*account);
            addrs.push(presented_pubkey.to_address());
        }
        // Tag 219 (`SubmitHolderSignal`): anonymous shielded ZK holder-consent proof touches
        // `holder_tally` / `holder_proposal_snapshots` only and references no transparent
        // `LedgerState::accounts` entry (`RB4-LOW-01`).
        NodeRpcRequest::SubmitHolderSignal { .. } => {}
        NodeRpcRequest::SubmitEmergencyPoolExit { recipient, .. } => addrs.push(*recipient),
        NodeRpcRequest::SubmitEraMigrationRevival {
            revival_proof_bytes,
            ..
        } => {
            if let Some((deceased, _, _, _)) =
                xcr_state_transition::pq_pool::decode_legacy_sweep_era_revival_payload(
                    revival_proof_bytes,
                )
            {
                addrs.push(deceased);
                if let Some(policy) = state
                    .legacy_states
                    .get(&deceased)
                    .and_then(|st| st.policy.as_ref())
                {
                    for alloc in &policy.allocations {
                        addrs.push(alloc.destination);
                    }
                }
            }
        }
        NodeRpcRequest::PqPoolTransact { tx_bytes } => {
            if let Some(tx) = xcr_stark_circuits::pool_tx::PoolTx::from_bytes(tx_bytes) {
                if let Some(dep) = tx.deposit {
                    addrs.push(dep.from);
                }
                if let Some(wd) = tx.withdrawal {
                    addrs.push(wd.to);
                }
                if let Some(ls) = tx.legacy_sweep {
                    // `DA-C1-1`: Promote the deceased owner's canonical account address
                    // (`ls.account`, NOT the RPO spending-key digest `ls.owner`) AND every
                    // allocation destination in their finalized `LegacySplitPolicy` so direct
                    // heir credits never silently diverge into stealth outputs on cold nodes.
                    addrs.push(ls.account);
                    if let Some(policy) = state
                        .legacy_states
                        .get(&ls.account)
                        .and_then(|st| st.policy.as_ref())
                    {
                        addrs.push(policy.owner);
                        for alloc in &policy.allocations {
                            addrs.push(alloc.destination);
                        }
                    }
                }
            }
        }
        NodeRpcRequest::RevealBatchAuctionOrder {
            commit_id,
            order_bytes,
            ..
        } => {
            if let Some(ord) = decode_batch_auction_order(order_bytes) {
                addrs.push(ord.owner);
            }
            if let Some((bond_owner, _)) = state.locked_state_bond_with_owner(commit_id) {
                addrs.push(bond_owner);
            }
        }
        NodeRpcRequest::ClearBatchAuction { orders, .. } => {
            for raw in orders {
                if let Some(signed) = decode_signed_batch_auction_order(raw) {
                    addrs.push(signed.order.owner);
                }
            }
        }
        NodeRpcRequest::SubmitAtomicOpBundle {
            bundle_bytes,
            sender_pubkey,
            ..
        } => {
            addrs.push(sender_pubkey.to_address());
            if let Ok(bundle) = AtomicOpBundle::decode(bundle_bytes) {
                addrs.push(bundle.sender);
                for op in bundle
                    .ops
                    .iter()
                    .take(xcr_contracts::bundles::MAX_ATOMIC_BUNDLE_OPS)
                {
                    if let Some(inner_req) = NodeRpcRequest::decode(&op.payload) {
                        collect_cold_accounts_for_rpc(chain, state, &inner_req, depth + 1, addrs);
                    }
                }
            }
        }
        NodeRpcRequest::ClaimDtnOfflineVoucher { voucher_bytes, .. } => {
            if let Some(v) = DtnOfflineVoucher::decode(voucher_bytes) {
                addrs.push(v.issuer);
                addrs.push(v.recipient);
            }
        }
        NodeRpcRequest::ClaimCrossShardReceipt { receipt_bytes, .. } => {
            if let Some(r) = CrossShardReceipt::decode(receipt_bytes) {
                addrs.push(r.sender);
                addrs.push(r.recipient);
            }
        }
        NodeRpcRequest::RegisterExtensionRollup {
            entry_bytes,
            owner_pubkey,
            ..
        } => {
            addrs.push(owner_pubkey.to_address());
            if let Some(e) = ExtensionRegistryEntry::decode(entry_bytes) {
                addrs.push(e.owner);
            }
        }
        NodeRpcRequest::SubmitExtensionBatchWithDa {
            submission_bytes, ..
        } => {
            if let Some((sub, _)) =
                crate::extension_rollup::decode_extension_batch_payload(submission_bytes)
            {
                if let Some(ext) = state.extensions.get(&sub.extension_id) {
                    addrs.push(ext.owner);
                }
                for w in &sub.withdrawals {
                    addrs.push(w.0);
                }
            }
        }
        NodeRpcRequest::ReviveArchivedAccount { leaf_bytes, .. } => {
            if let Some(leaf) = ArchivedAccountLeaf::from_bytes(leaf_bytes) {
                addrs.push(leaf.address);
            }
        }
        NodeRpcRequest::SubmitConsensusTx { tx_bytes } => {
            if let Some(tx) = ConsensusTx::decode(tx_bytes) {
                if let Some(pv) = &tx.paymaster_voucher {
                    addrs.push(pv.sponsor);
                    addrs.push(pv.payer);
                }
                if let Some(tip) = &tx.builder_tip
                    && let Some(recipient) = state.resolve_account_ref(tip.recipient)
                {
                    addrs.push(recipient);
                }
                if let Some(al) = &tx.access_list {
                    for k in &al.read_keys {
                        addrs.push(Address::from_bytes(k.0));
                    }
                    for k in &al.write_keys {
                        addrs.push(Address::from_bytes(k.0));
                    }
                }
                if let Some(outer_payer) =
                    xcr_state_transition::consensus_dispatch::consensus_tx_outer_payer(
                        chain, &tx, state,
                    )
                {
                    addrs.push(outer_payer);
                }
                if tx.opcode == xcr_contracts::consensus_tx::opcodes::OP_VERIFY_EXTENSION_BATCH {
                    if let Some((sub, _)) =
                        crate::extension_rollup::decode_extension_batch_payload(&tx.payload)
                    {
                        if let Some(ext) = state.extensions.get(&sub.extension_id) {
                            addrs.push(ext.owner);
                        }
                        for w in &sub.withdrawals {
                            addrs.push(w.0);
                        }
                    }
                } else if tx.opcode == xcr_contracts::bundles::OP_ATOMIC_BUNDLE {
                    if let Some((bundle, sender_pubkey, _)) =
                        xcr_state_transition::bundles::decode_atomic_bundle_payload(&tx.payload)
                    {
                        addrs.push(sender_pubkey.to_address());
                        addrs.push(bundle.sender);
                        for op in bundle
                            .ops
                            .iter()
                            .take(xcr_contracts::bundles::MAX_ATOMIC_BUNDLE_OPS)
                        {
                            if let Some(inner_req) = NodeRpcRequest::decode(&op.payload) {
                                collect_cold_accounts_for_rpc(
                                    chain,
                                    state,
                                    &inner_req,
                                    depth + 1,
                                    addrs,
                                );
                            }
                        }
                    }
                } else if let Some(inner_req) = NodeRpcRequest::decode(&tx.payload) {
                    collect_cold_accounts_for_rpc(chain, state, &inner_req, depth + 1, addrs);
                }
            }
        }
        _ => {}
    }
}
