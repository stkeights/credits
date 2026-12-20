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
    CommitRevealOrderPool, EncryptedOrderCommit, MIN_COMMIT_REVEAL_BOND_BITS,
    MultidimensionalFeeMarket, NetworkProfile, ProtocolRules, compute_commit_ciphertext_hash,
};
use xcr_contracts::amm_pools::PoolCurve;
use xcr_contracts::bundles::AtomicOpBundle;
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::consensus_tx::ConsensusTx;
use xcr_contracts::cross_shard::{CrossShardReceipt, CrossShardReceiptProof};
use xcr_contracts::extension_rollup::{ExtensionDaCommitment, ExtensionRegistryEntry};
use xcr_contracts::htlc::BtcSpvClaimWitness;
use xcr_contracts::key_rotation::{MultisigEscapePolicy, MultisigEscapeShare, may_act};
use xcr_contracts::order_book::BatchAuctionOrder;
use xcr_contracts::restricted_keys::AgentQuotaPolicy;
use xcr_crypto::{
    ForsFewTimePublicKey, ForsFewTimeSignature, HybridKeyBundle, MAX_MULTISIG_MEMBERS, PublicKey,
    Signature, SignatureScheme, verify_agile_signature_bytes,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, ShardId};
use xcr_state::archival::{ArchiveInclusionProof, ArchivedAccountLeaf, MAX_ARCHIVE_PROOF_DEPTH};
use xcr_state_transition::htlc::BTC_SPV_MIN_POW_ZERO_BITS;
use xcr_state_transition::orders::SignedBatchAuctionOrder;
use xcr_wal_store::{PersistentLedger, WalRecord};
use xcr_wire_protocol::rpc::{BATCH_AUCTION_ORDER_WIRE_BYTES, MAX_BATCH_AUCTION_ORDERS_PER_RPC};
use xcr_wire_protocol::shred::{Da2DCellSample, MAX_SHRED_PAYLOAD_BYTES};

use crate::StealthAnnouncement;

/// Maximum wrapper unwrap depth for `WithCookie` / `WithAdminToken` envelopes.
const MAX_ENVELOPE_DEPTH: usize = 4;
/// Maximum recursion depth for cold-account promotion across nested `SubmitConsensusTx` /
/// `SubmitAtomicOpBundle` envelopes (`RB4-LOW-01`).
const MAX_COLD_PROMOTE_RECURSION_DEPTH: u8 = 4;
/// Maximum number of 2D Cauchy RS DA cell samples decoded from one `SubmitExtensionBatchWithDa`.
const MAX_DA_SAMPLES_PER_RPC: usize = 128;
/// Maximum Merkle proof depth for a 2D DA cell sample (`2^16` cells per axis).
const MAX_DA_SAMPLE_PROOF_DEPTH: usize = 16;
/// Maximum agile signature byte length inside an encoded [`SignedBatchAuctionOrder`] (`64 KiB`,
/// accommodating PQ schemes including `SLH-DSA-256s`).
const MAX_SIGNED_BATCH_ORDER_SIG_BYTES: usize = 64 * 1024;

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

            // Tag 103: Curve-aware AMM liquidity (`ConstantProduct` or `StableSwap { amp }`).
            NodeRpcRequest::PoolLiquidityWithCurve {
                is_remove,
                tx_id,
                provider,
                provider_pubkey,
                asset_id,
                xcr_amount,
                asset_units_or_lp_shares,
                curve_kind,
                stableswap_amp,
                fee,
                salt,
                signature_bytes,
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
                let inner = NodeRpcRequest::PoolLiquidity {
                    is_remove: *is_remove,
                    tx_id: *tx_id,
                    provider: *provider,
                    provider_pubkey: *provider_pubkey,
                    asset_id: *asset_id,
                    xcr_amount: *xcr_amount,
                    asset_units_or_lp_shares: *asset_units_or_lp_shares,
                    fee: *fee,
                    salt: *salt,
                    signature_bytes: signature_bytes.clone(),
                };
                crate::amm_pools::execute_pool_liquidity_with_curve(
                    &self.chain,
                    &inner,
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

            // Tag 119: Revive a `RootOnly` cold-archived account via Merkle inclusion proof.
            NodeRpcRequest::ReviveArchivedAccount {
                tx_id,
                archive_root,
                leaf_bytes,
                inclusion_proof_bytes,
                key_bundle_bytes,
                auth_signature_bytes,
                fee: _,
            } => execute_revive_archived_account(
                &self.chain,
                *tx_id,
                *archive_root,
                leaf_bytes,
                inclusion_proof_bytes,
                key_bundle_bytes,
                auth_signature_bytes,
                ledger,
                env.unsettled_fee_bits,
            )
            .map(Some),

            _ => Ok(None),
        }
    }
}

/// Returns `true` iff `req` is one of the 18 Stage-2 additive protocol RPCs (`tags 102..=119`).
#[must_use]
pub fn is_stage2_rpc_request(req: &NodeRpcRequest) -> bool {
    let Some(inner) = unwrap_rpc_envelope(req, MAX_ENVELOPE_DEPTH) else {
        return false;
    };
    matches!(
        inner,
        NodeRpcRequest::SubmitConsensusTx { .. }
            | NodeRpcRequest::PoolLiquidityWithCurve { .. }
            | NodeRpcRequest::SwapStableSwap { .. }
            | NodeRpcRequest::SubmitBatchAuctionCommit { .. }
            | NodeRpcRequest::RevealBatchAuctionOrder { .. }
            | NodeRpcRequest::ClearBatchAuction { .. }
            | NodeRpcRequest::SubmitAtomicOpBundle { .. }
            | NodeRpcRequest::UpsertAgentQuotaPolicy { .. }
            | NodeRpcRequest::ExecuteAgentQuotaSpend { .. }
            | NodeRpcRequest::ClaimDtnOfflineVoucher { .. }
            | NodeRpcRequest::ClaimHtlcBtcSpv { .. }
            | NodeRpcRequest::RegisterMultisigEscapePolicy { .. }
            | NodeRpcRequest::RotateMultisigWithEscape { .. }
            | NodeRpcRequest::ClaimCrossShardReceipt { .. }
            | NodeRpcRequest::RegisterExtensionRollup { .. }
            | NodeRpcRequest::SubmitExtensionBatchWithDa { .. }
            | NodeRpcRequest::GetFeeMarket4D { .. }
            | NodeRpcRequest::ReviveArchivedAccount { .. }
    )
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

/// Executes [`NodeRpcRequest::ReviveArchivedAccount`] (`tag 119`) via
/// [`xcr_state_transition::consensus_dispatch::execute_revive_root_only`] under release-enforced
/// bit-for-bit monetary conservation.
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
            let outcome = xcr_state_transition::consensus_dispatch::execute_revive_root_only(
                chain,
                archive_root,
                &leaf,
                &proof,
                auth_signature_bytes,
                key_bundle,
                staged,
            );
            crate::contracts::commit_outcome_into_wal(staged, unsettled_fee_bits, outcome)
        })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    Ok((resp, mutated))
}

/// Derives a deterministic non-zero 16-byte salt for [`NodeRpcRequest::UpsertAgentQuotaPolicy`]
/// from `(now_epoch, owner, agent, revoked_by_owner)` (`RB1-MED-02`).
#[must_use]
pub fn agent_quota_policy_epoch_salt(
    now_epoch: EpochId,
    owner: &Address,
    agent: &Address,
    revoked_by_owner: bool,
) -> [u8; 16] {
    let mut h = xcr_crypto::Sha256::new();
    h.update(b"XCR.AGENT_QUOTA.UPSERT_SALT.V1");
    h.update(&now_epoch.0.to_le_bytes());
    h.update(owner.as_bytes());
    h.update(agent.as_bytes());
    h.update(&[u8::from(revoked_by_owner)]);
    let digest = h.finalize();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&digest[..16]);
    if salt == [0u8; 16] {
        salt[0] = 1;
    }
    salt
}

/// Encodes an [`AgentQuotaPolicy`] with an explicit non-zero 16-byte `salt` (`encoded || salt[16]`)
/// for [`NodeRpcRequest::UpsertAgentQuotaPolicy`], allowing repeated register/revoke cycles at the
/// same standard fee even within the same epoch without nullifier collisions (`RB1-MED-02`).
#[must_use]
pub fn encode_salted_agent_quota_policy(
    policy: &AgentQuotaPolicy,
    salt: &[u8; 16],
) -> Option<Vec<u8>> {
    if *salt == [0u8; 16] {
        return None;
    }
    let mut out = policy.encode().ok()?;
    out.extend_from_slice(salt);
    Some(out)
}

/// Decodes either a plain [`AgentQuotaPolicy`] payload or a salted
/// (`policy.encode() || non_zero_salt[16]`) payload (`RB1-MED-02`).
#[must_use]
pub fn decode_salted_agent_quota_policy(
    bytes: &[u8],
) -> Option<(AgentQuotaPolicy, Option<[u8; 16]>)> {
    if let Some(policy) = AgentQuotaPolicy::decode(bytes) {
        return Some((policy, None));
    }
    if bytes.len() > 16 {
        let split = bytes.len() - 16;
        let salt: [u8; 16] = bytes.get(split..)?.try_into().ok()?;
        if salt == [0u8; 16] {
            return None;
        }
        let policy = AgentQuotaPolicy::decode(bytes.get(..split)?)?;
        return Some((policy, Some(salt)));
    }
    None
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

/// Computes the canonical chain-bound commit identifier for
/// [`NodeRpcRequest::SubmitBatchAuctionCommit`] (`tag 105`), domain-separated under
/// `"XCR.DEX.EPOCH_ORDER.V1"` with subtag `b"AUCTION_COMMIT_V1"` over
/// `(chain, owner, asset_id, commit_wave, ciphertext_hash, bond_fee)` (`RB1-CRIT-03`).
#[must_use]
pub fn batch_auction_commit_id(
    chain: &ChainDomain,
    owner: &Address,
    asset_id: &Hash32,
    commit_wave: u64,
    ciphertext_hash: &Hash32,
    bond_fee: Amount,
) -> Hash32 {
    xcr_crypto::chain_domain_hash(
        "XCR.DEX.EPOCH_ORDER.V1",
        chain,
        &[
            b"AUCTION_COMMIT_V1",
            owner.as_bytes(),
            asset_id.as_bytes(),
            &commit_wave.to_le_bytes(),
            ciphertext_hash.as_bytes(),
            &bond_fee.bits().to_le_bytes(),
        ],
    )
}

/// Canonical domain-separated reveal nullifier recorded when
/// [`NodeRpcRequest::RevealBatchAuctionOrder`] (`tag 106`) reveals `commit_id` and releases its
/// locked state bond (`RB4-CRIT-01`). Never records attacker-chosen `order.order_id` into global
/// `LedgerState::spent_nullifiers`.
#[must_use]
pub fn batch_auction_reveal_nullifier(chain: &ChainDomain, commit_id: &Hash32) -> Hash32 {
    xcr_crypto::chain_domain_hash(
        "XCR.DEX.EPOCH_ORDER.V1",
        chain,
        &[b"AUCTION_REVEAL_V1", commit_id.as_bytes()],
    )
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
) -> io::Result<(NodeRpcResponse, bool)> {
    if commit_id == Hash32::ZERO || ciphertext_hash == Hash32::ZERO {
        return Ok((
            rejected_receipt(
                ledger,
                commit_id,
                "batch auction commit_id and ciphertext_hash must be non-zero",
            ),
            false,
        ));
    }
    if commit_wave != now_epoch.0 {
        return Ok((
            rejected_receipt(
                ledger,
                commit_id,
                "batch auction commit_wave does not match active seal epoch",
            ),
            false,
        ));
    }
    let expected_commit_id = batch_auction_commit_id(
        chain,
        owner,
        asset_id,
        commit_wave,
        &ciphertext_hash,
        bond_fee,
    );
    if commit_id != expected_commit_id {
        return Ok((
            rejected_receipt(
                ledger,
                commit_id,
                "batch auction commit_id does not match canonical domain-separated commit digest",
            ),
            false,
        ));
    }
    // `RB4-HIGH-01` / `RB3-CRIT-03`: Consensus duplicate check is 100% WAL-state-driven via
    // persisted `spent_nullifiers` and `state_bond_locks`/`state_bond_lock_owners` — zero RAM
    // dependency on `commit_reveal_pool`.
    if ledger.spent_nullifiers.contains(&expected_commit_id)
        || ledger
            .locked_state_bond_with_owner(&expected_commit_id)
            .is_some()
    {
        return Ok((
            rejected_receipt(
                ledger,
                expected_commit_id,
                "duplicate or already recorded batch auction commit",
            ),
            false,
        ));
    }
    if !ledger.tokens.contains_key(asset_id) {
        return Ok((
            rejected_receipt(
                ledger,
                expected_commit_id,
                "unknown asset for batch auction commit",
            ),
            false,
        ));
    }
    let min_bond = MIN_COMMIT_REVEAL_BOND_BITS.max(rules.min_base_fee_bits);
    if bond_fee.bits() < min_bond {
        return Ok((
            rejected_receipt(
                ledger,
                expected_commit_id,
                "batch auction commit bond below minimum",
            ),
            false,
        ));
    }
    if ledger.has_cold_evicted_accounts() {
        let _ = ledger.promote_cold_account_if_needed(owner)?;
    }
    if !may_act(&**ledger, owner, owner_pubkey)
        || verify_agile_signature_bytes(
            owner_pubkey,
            expected_commit_id.as_bytes(),
            signature_bytes,
            None,
            None,
        )
        .is_err()
    {
        return Ok((
            rejected_receipt(
                ledger,
                expected_commit_id,
                "invalid owner signature for batch auction commit",
            ),
            false,
        ));
    }

    let (mut resp, mutated) = crate::conserving(ledger, unsettled_fee_bits, |staged, _fees| {
        let new_bal = match xcr_state_transition::debit_account_checked(staged, owner, bond_fee) {
            Ok(acc) => acc.balance,
            Err(why) => return Ok((rejected_receipt(staged, expected_commit_id, why), false)),
        };
        staged.append_batch(vec![
            WalRecord::UpsertOrderBook {
                tx_id: expected_commit_id,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: vec![(*owner, new_bal)],
                fee_burned: Amount::ZERO,
            },
            WalRecord::SetStateBondLockWithOwner {
                object_id: expected_commit_id,
                owner: *owner,
                locked_bond_bits: bond_fee.bits(),
            },
        ])?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: expected_commit_id,
                amount: bond_fee,
                new_state_root: staged.state_merkle_root(),
                message: format!("batch auction commit locked at wave {commit_wave}"),
            },
            true,
        ))
    })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    // Optional non-consensus local telemetry only (never consulted for consensus validation).
    if mutated && let Some(pool) = commit_reveal_pool {
        let _ = pool.submit_commit(EncryptedOrderCommit {
            commit_id: expected_commit_id,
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
    let Some(order) = decode_batch_auction_order(order_bytes) else {
        return Ok((
            rejected_receipt(ledger, commit_id, "malformed 113-byte BatchAuctionOrder"),
            false,
        ));
    };
    // `RB1-CRIT-03`: Bind `reveal_wave` strictly to `now_epoch` (never trust arbitrary caller
    // `reveal_wave`!).
    if reveal_wave != now_epoch.0 {
        return Ok((
            rejected_receipt(
                ledger,
                commit_id,
                "batch auction reveal_wave does not match active seal epoch",
            ),
            false,
        ));
    }
    // `RB4-HIGH-01` / `RB3-CRIT-03`: Require exact next-epoch reveal window (`commit_wave =
    // now_epoch - 1`), rejecting both same-epoch front-run reveals and expired late reveals strictly
    // from persisted WAL/snapshot `LedgerState` fields with zero RAM pool dependency.
    let Some(expected_commit_wave) = now_epoch.0.checked_sub(1).map(EpochId) else {
        return Ok((
            rejected_receipt(
                ledger,
                commit_id,
                "batch auction reveal requires seal epoch >= 1",
            ),
            false,
        ));
    };
    if !ledger.tokens.contains_key(asset_id) {
        return Ok((
            rejected_receipt(ledger, commit_id, "unknown asset for batch auction reveal"),
            false,
        ));
    }
    if !ledger.spent_nullifiers.contains(&commit_id) {
        return Ok((
            rejected_receipt(
                ledger,
                commit_id,
                "unknown or unrecorded batch auction commit_id",
            ),
            false,
        ));
    }
    let Some((bond_owner, bond_bits)) = ledger
        .locked_state_bond_with_owner(&commit_id)
        .filter(|&(_, bits)| bits > 0)
    else {
        return Ok((
            rejected_receipt(ledger, commit_id, "unknown or already revealed commit_id"),
            false,
        ));
    };
    if order.owner != bond_owner {
        return Ok((
            rejected_receipt(
                ledger,
                commit_id,
                "revealed order owner does not match commit bond owner",
            ),
            false,
        ));
    }
    let ciphertext_hash = compute_commit_ciphertext_hash(salt, order_bytes);
    let expected_commit_id = batch_auction_commit_id(
        chain,
        &bond_owner,
        asset_id,
        expected_commit_wave.0,
        &ciphertext_hash,
        Amount::from_bits(bond_bits),
    );
    if commit_id != expected_commit_id {
        return Ok((
            rejected_receipt(
                ledger,
                commit_id,
                "batch auction reveal does not match persisted commit digest or next-epoch wave window",
            ),
            false,
        ));
    }
    // `RB4-CRIT-01`: Domain-separated reveal nullifier bound strictly to `commit_id` (NEVER raw
    // attacker-chosen `order.order_id`!).
    let reveal_nullifier = batch_auction_reveal_nullifier(chain, &commit_id);
    if ledger.spent_nullifiers.contains(&reveal_nullifier) {
        return Ok((
            rejected_receipt(ledger, commit_id, "batch auction commit already revealed"),
            false,
        ));
    }

    if ledger.has_cold_evicted_accounts() {
        let _ = ledger.promote_cold_account_if_needed(&bond_owner)?;
    }
    let (mut resp, mutated) = crate::conserving(ledger, unsettled_fee_bits, |staged, _fees| {
        let Some((locked_owner, locked_bits)) = staged
            .locked_state_bond_with_owner(&commit_id)
            .filter(|&(_, bits)| bits > 0)
        else {
            return Ok((
                rejected_receipt(staged, commit_id, "unknown or already revealed commit_id"),
                false,
            ));
        };
        if locked_owner != bond_owner || locked_bits != bond_bits {
            return Ok((
                rejected_receipt(staged, commit_id, "locked commit bond mismatch"),
                false,
            ));
        }
        let Some(acc) = staged.accounts.get(&bond_owner) else {
            return Ok((
                rejected_receipt(staged, commit_id, "commit bond owner account not found"),
                false,
            ));
        };
        let Some(new_bal) = acc.state.balance.checked_add(Amount::from_bits(bond_bits)) else {
            return Ok((
                rejected_receipt(staged, commit_id, "commit bond refund overflow"),
                false,
            ));
        };
        staged.append_batch(vec![
            WalRecord::UpsertOrderBook {
                tx_id: reveal_nullifier,
                order_updates: Vec::new(),
                asset_updates: Vec::new(),
                account_updates: vec![(bond_owner, new_bal)],
                fee_burned: Amount::ZERO,
            },
            WalRecord::SetStateBondLockWithOwner {
                object_id: commit_id,
                owner: bond_owner,
                locked_bond_bits: 0,
            },
        ])?;
        Ok((
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: commit_id,
                amount: Amount::from_bits(bond_bits),
                new_state_root: staged.state_merkle_root(),
                message: format!(
                    "batch auction order revealed and bond refunded for auction {}",
                    auction_id.to_hex()
                ),
            },
            true,
        ))
    })?;
    crate::refresh_receipt_state_root(&mut resp, mutated, ledger);
    // Optional non-consensus local telemetry only (never consulted for consensus validation).
    if mutated && let Some(pool) = commit_reveal_pool {
        let _ = pool.reveal_and_verify(&commit_id, order_bytes, salt, now_epoch.0);
    }
    Ok((resp, mutated))
}

// ---------------------------------------------------------------------------------------------- //
// Canonical zero-panic wire helpers for Stage-2 RPC byte payloads (`106`, `107`, `114`, `117`, `119`)
// ---------------------------------------------------------------------------------------------- //

/// Encodes a cryptographically signed [`SignedBatchAuctionOrder`] for
/// [`NodeRpcRequest::ClearBatchAuction`] (`tag 107`, `RB1-CRIT-01`):
/// `order_bytes (113 B) || owner_pubkey.scheme (u8) || owner_pubkey.merkle_root (32 B) ||
/// sig_len (u32 LE, 1..=65536) || signature_bytes`.
#[must_use]
pub fn encode_signed_batch_auction_order(signed: &SignedBatchAuctionOrder) -> Option<Vec<u8>> {
    if signed.signature_bytes.is_empty()
        || signed.signature_bytes.len() > MAX_SIGNED_BATCH_ORDER_SIG_BYTES
    {
        return None;
    }
    let sig_len = u32::try_from(signed.signature_bytes.len()).ok()?;
    let order_bytes = xcr_state_transition::orders::encode_batch_auction_order(&signed.order);
    let mut out = Vec::with_capacity(
        BATCH_AUCTION_ORDER_WIRE_BYTES + 1 + 32 + 4 + signed.signature_bytes.len(),
    );
    out.extend_from_slice(&order_bytes);
    out.push(signed.owner_pubkey.scheme as u8);
    out.extend_from_slice(signed.owner_pubkey.merkle_root.as_bytes());
    out.extend_from_slice(&sig_len.to_le_bytes());
    out.extend_from_slice(&signed.signature_bytes);
    Some(out)
}

/// Decodes a canonical [`SignedBatchAuctionOrder`] produced by
/// [`encode_signed_batch_auction_order`], strictly rejecting raw unsigned 113-byte orders, empty
/// signatures, unknown signature schemes, oversized signatures, and trailing bytes (`RB1-CRIT-01`).
#[must_use]
pub fn decode_signed_batch_auction_order(bytes: &[u8]) -> Option<SignedBatchAuctionOrder> {
    let min_len = BATCH_AUCTION_ORDER_WIRE_BYTES + 1 + 32 + 4 + 1;
    if bytes.len() < min_len {
        return None;
    }
    let order = decode_batch_auction_order(bytes.get(..BATCH_AUCTION_ORDER_WIRE_BYTES)?)?;
    let scheme = SignatureScheme::from_u8(*bytes.get(BATCH_AUCTION_ORDER_WIRE_BYTES)?)?;
    let root_start = BATCH_AUCTION_ORDER_WIRE_BYTES + 1;
    let root_end = root_start + 32;
    let merkle_root = Hash32::from_bytes(bytes.get(root_start..root_end)?.try_into().ok()?);
    let sig_len = u32::from_le_bytes(bytes.get(root_end..root_end + 4)?.try_into().ok()?) as usize;
    if sig_len == 0 || sig_len > MAX_SIGNED_BATCH_ORDER_SIG_BYTES {
        return None;
    }
    let sig_start = root_end + 4;
    let sig_end = sig_start.checked_add(sig_len)?;
    if sig_end != bytes.len() {
        return None;
    }
    let signature_bytes = bytes.get(sig_start..sig_end)?.to_vec();
    Some(SignedBatchAuctionOrder {
        order,
        owner_pubkey: PublicKey {
            scheme,
            merkle_root,
        },
        signature_bytes,
    })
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
    let mut promoted = Vec::new();
    for addr in addrs {
        if ledger.promote_cold_account_if_needed(&addr)? {
            promoted.push(addr);
        }
    }
    Ok(promoted)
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
        | NodeRpcRequest::TokenFeeTransfer {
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
        NodeRpcRequest::ClaimHtlc { escrow_id, .. }
        | NodeRpcRequest::RefundHtlc { escrow_id }
        | NodeRpcRequest::ClaimHtlcBtcSpv { escrow_id, .. } => {
            if let Some(h) = state.htlcs.get(escrow_id) {
                addrs.push(h.sender);
                addrs.push(h.recipient);
            }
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
        }
        NodeRpcRequest::PullRecurringMandate {
            mandate_id, payee, ..
        } => {
            addrs.push(*payee);
            if let Some(m) = state.recurring_mandates.get(mandate_id) {
                addrs.push(m.payer);
                addrs.push(m.payee);
            }
        }
        NodeRpcRequest::UndoOrCancelRecurringMandate {
            mandate_id, payer, ..
        } => {
            addrs.push(*payer);
            if let Some(m) = state.recurring_mandates.get(mandate_id) {
                addrs.push(m.payer);
                addrs.push(m.payee);
            }
        }
        NodeRpcRequest::ConvertingPayment {
            payer, recipient, ..
        }
        | NodeRpcRequest::LocalCurrencyPayment {
            payer, recipient, ..
        } => {
            addrs.push(*payer);
            addrs.push(*recipient);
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
                        xcr_contracts::bundles::BundleOpV2::BuyToken { .. }
                        | xcr_contracts::bundles::BundleOpV2::SellToken { .. } => {}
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
        }
        NodeRpcRequest::ClaimOrReclaimHeldPayment {
            claim_id, actor, ..
        } => {
            addrs.push(*actor);
            if let Some(hp) = state.held_payments.get(claim_id) {
                addrs.push(hp.sender);
                addrs.push(hp.recipient);
            }
        }
        NodeRpcRequest::LockScriptVault { depositor, .. } => addrs.push(*depositor),
        NodeRpcRequest::SpendScriptVault {
            vault_id, payouts, ..
        } => {
            if let Some(v) = state.script_vaults.get(vault_id) {
                addrs.push(v.depositor);
            }
            for (addr, _) in payouts {
                addrs.push(*addr);
            }
        }
        NodeRpcRequest::ExecuteLimitedKey {
            grant_bytes,
            recipient,
            sponsor,
            ..
        } => {
            addrs.push(*recipient);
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
            if let Some(gp) = state.group_pledges.get(group_pledge_id) {
                addrs.push(gp.creator);
                addrs.push(gp.beneficiary);
            }
        }
        NodeRpcRequest::FinalizeGroupPledge { group_pledge_id } => {
            if let Some(gp) = state.group_pledges.get(group_pledge_id) {
                addrs.push(gp.creator);
                addrs.push(gp.beneficiary);
                for (backer, _) in &gp.pledges {
                    addrs.push(*backer);
                }
            }
        }
        NodeRpcRequest::CreateDrop { creator, .. }
        | NodeRpcRequest::ReclaimDrop { creator, .. } => addrs.push(*creator),
        NodeRpcRequest::ClaimDrop {
            drop_id, claimant, ..
        } => {
            addrs.push(*claimant);
            if let Some(d) = state.drops.get(drop_id) {
                addrs.push(d.creator);
            }
        }
        NodeRpcRequest::PlaceOrder { maker, .. } | NodeRpcRequest::CancelOrder { maker, .. } => {
            addrs.push(*maker);
        }
        NodeRpcRequest::RegisterOrTransferHandle {
            actor,
            target_owner,
            ..
        } => {
            addrs.push(*actor);
            addrs.push(*target_owner);
        }
        NodeRpcRequest::SponsoredRegisterOrTransferHandle {
            actor,
            target_owner,
            sponsor_voucher_bytes,
            ..
        } => {
            addrs.push(*actor);
            addrs.push(*target_owner);
            if let Some(v) = xcr_wire_protocol::cold_sign_wire::SponsoredFeeVoucherWire::decode(
                sponsor_voucher_bytes,
            ) {
                addrs.push(v.sponsor);
            }
        }
        NodeRpcRequest::IssueOrTransferDeed {
            actor, recipient, ..
        } => {
            addrs.push(*actor);
            addrs.push(*recipient);
        }
        NodeRpcRequest::IssueOrRevokeEndorsement {
            endorser, subject, ..
        } => {
            addrs.push(*endorser);
            addrs.push(*subject);
        }
        NodeRpcRequest::PollAction { actor, .. } => addrs.push(*actor),
        NodeRpcRequest::SetDepositFilter { owner, .. }
        | NodeRpcRequest::ReleaseHandle { owner, .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { owner, .. }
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
        NodeRpcRequest::BestPriceSwap { trader, .. }
        | NodeRpcRequest::SwapStableSwap { trader, .. } => addrs.push(*trader),
        NodeRpcRequest::SubmitPriceReport { reporter, .. } => addrs.push(*reporter),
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
        }
        NodeRpcRequest::CancelSwapOffer { maker, .. } => addrs.push(*maker),
        NodeRpcRequest::VaultDeposit(w) => addrs.push(w.owner),
        NodeRpcRequest::VaultQueueWithdrawal(w) => addrs.push(w.owner),
        NodeRpcRequest::VaultEmergencyCancel(w) => addrs.push(w.owner),
        NodeRpcRequest::SetLegacySplitPolicy(w) => {
            addrs.push(w.owner);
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
        NodeRpcRequest::PqPoolTransact { tx_bytes } => {
            if let Some(tx) = xcr_stark_circuits::pool_tx::PoolTx::from_bytes(tx_bytes) {
                if let Some(dep) = tx.deposit {
                    addrs.push(dep.from);
                }
                if let Some(wd) = tx.withdrawal {
                    addrs.push(wd.to);
                }
                if let Some(ls) = tx.legacy_sweep {
                    addrs.push(Address::from_bytes(xcr_stark_circuits::pool::digest_bytes(
                        &ls.owner,
                    )));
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
                if let Some(inner_req) = NodeRpcRequest::decode(&tx.payload) {
                    collect_cold_accounts_for_rpc(chain, state, &inner_req, depth + 1, addrs);
                } else if tx.opcode == xcr_contracts::bundles::OP_ATOMIC_BUNDLE
                    && let Some((bundle, sender_pubkey, _)) =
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
            }
        }
        _ => {}
    }
}

/// Decodes a canonical 113-byte [`BatchAuctionOrder`] produced by
/// [`xcr_state_transition::orders::encode_batch_auction_order`].
#[must_use]
pub fn decode_batch_auction_order(bytes: &[u8]) -> Option<BatchAuctionOrder> {
    if bytes.len() != BATCH_AUCTION_ORDER_WIRE_BYTES {
        return None;
    }
    let order_id = Hash32::from_bytes(bytes.get(0..32)?.try_into().ok()?);
    let owner = Address::from_bytes(bytes.get(32..64)?.try_into().ok()?);
    let is_bid = match *bytes.get(64)? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let limit_price_bits = u128::from_le_bytes(bytes.get(65..81)?.try_into().ok()?);
    let units = u128::from_le_bytes(bytes.get(81..97)?.try_into().ok()?);
    let fee_bits = u128::from_le_bytes(bytes.get(97..113)?.try_into().ok()?);
    Some(BatchAuctionOrder {
        order_id,
        owner,
        is_bid,
        limit_price_bits,
        units,
        fee_bits,
    })
}

/// Encodes a [`ArchiveInclusionProof`] canonically for
/// [`NodeRpcRequest::ReviveArchivedAccount`] (`tag 119`):
/// `leaf_index (u64 LE) || depth (u8, <= MAX_ARCHIVE_PROOF_DEPTH) || depth * Hash32`.
#[must_use]
pub fn encode_archive_inclusion_proof(proof: &ArchiveInclusionProof) -> Option<Vec<u8>> {
    if proof.siblings.len() > MAX_ARCHIVE_PROOF_DEPTH {
        return None;
    }
    let mut out = Vec::with_capacity(9 + proof.siblings.len() * 32);
    out.extend_from_slice(&proof.leaf_index.to_le_bytes());
    out.push(proof.siblings.len() as u8);
    for sib in &proof.siblings {
        out.extend_from_slice(sib.as_bytes());
    }
    Some(out)
}

/// Decodes a canonical [`ArchiveInclusionProof`] produced by [`encode_archive_inclusion_proof`],
/// enforcing [`MAX_ARCHIVE_PROOF_DEPTH`] and rejecting trailing bytes.
#[must_use]
pub fn decode_archive_inclusion_proof(bytes: &[u8]) -> Option<ArchiveInclusionProof> {
    if bytes.len() < 9 {
        return None;
    }
    let leaf_index = u64::from_le_bytes(bytes.get(0..8)?.try_into().ok()?);
    let depth = usize::from(*bytes.get(8)?);
    if depth > MAX_ARCHIVE_PROOF_DEPTH {
        return None;
    }
    let expected_len = 9usize.checked_add(depth.checked_mul(32)?)?;
    if bytes.len() != expected_len {
        return None;
    }
    let mut siblings = Vec::with_capacity(depth);
    for i in 0..depth {
        let start = 9 + i * 32;
        let h: [u8; 32] = bytes.get(start..start + 32)?.try_into().ok()?;
        siblings.push(Hash32::from_bytes(h));
    }
    Some(ArchiveInclusionProof {
        leaf_index,
        siblings,
    })
}

/// Encodes a non-empty slice of [`MultisigEscapeShare`]s canonically for
/// [`NodeRpcRequest::RotateMultisigWithEscape`] (`tag 114`).
#[must_use]
pub fn encode_multisig_escape_shares(shares: &[MultisigEscapeShare]) -> Option<Vec<u8>> {
    if shares.is_empty() || shares.len() > MAX_MULTISIG_MEMBERS {
        return None;
    }
    let mut out = Vec::new();
    out.push(shares.len() as u8);
    for share in shares {
        match share {
            MultisigEscapeShare::Fors {
                index,
                escape_pubkey,
                escape_sig,
            } => {
                let sig_bytes = escape_sig.to_bytes();
                let sig_len = u32::try_from(sig_bytes.len()).ok()?;
                out.push(1u8);
                out.push(*index);
                out.extend_from_slice(escape_pubkey.root.as_bytes());
                out.extend_from_slice(&sig_len.to_le_bytes());
                out.extend_from_slice(&sig_bytes);
            }
            MultisigEscapeShare::SlhDsa { index, signature } => {
                let sig_bytes = signature.to_bytes();
                let sig_len = u32::try_from(sig_bytes.len()).ok()?;
                out.push(2u8);
                out.push(*index);
                out.extend_from_slice(&sig_len.to_le_bytes());
                out.extend_from_slice(&sig_bytes);
            }
        }
    }
    Some(out)
}

/// Decodes a canonical [`MultisigEscapeShare`] list produced by [`encode_multisig_escape_shares`],
/// rejecting unknown tags, oversized lists, malformed signatures, and trailing bytes.
#[must_use]
pub fn decode_multisig_escape_shares(bytes: &[u8]) -> Option<Vec<MultisigEscapeShare>> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let slice = bytes.get(*pos..end)?;
        *pos = end;
        Some(slice)
    };
    let count = usize::from(*take(&mut pos, 1)?.first()?);
    if count == 0 || count > MAX_MULTISIG_MEMBERS {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tag = *take(&mut pos, 1)?.first()?;
        let index = *take(&mut pos, 1)?.first()?;
        match tag {
            1 => {
                let root = Hash32::from_bytes(take(&mut pos, 32)?.try_into().ok()?);
                let sig_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
                let sig_bytes = take(&mut pos, sig_len)?;
                let escape_sig = ForsFewTimeSignature::from_bytes(sig_bytes)?;
                out.push(MultisigEscapeShare::Fors {
                    index,
                    escape_pubkey: ForsFewTimePublicKey { root },
                    escape_sig,
                });
            }
            2 => {
                let sig_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
                let sig_bytes = take(&mut pos, sig_len)?;
                let signature = Signature::from_bytes(sig_bytes)?;
                out.push(MultisigEscapeShare::SlhDsa { index, signature });
            }
            _ => return None,
        }
    }
    (pos == bytes.len()).then_some(out)
}

/// Encodes a slice of 2D Cauchy RS [`Da2DCellSample`]s canonically for
/// [`NodeRpcRequest::SubmitExtensionBatchWithDa`] (`tag 117`).
#[must_use]
pub fn encode_da_2d_cell_samples(samples: &[Da2DCellSample]) -> Option<Vec<u8>> {
    if samples.len() > MAX_DA_SAMPLES_PER_RPC {
        return None;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(samples.len() as u16).to_le_bytes());
    let push_proof = |proof: &[[u8; 32]], out: &mut Vec<u8>| -> Option<()> {
        if proof.len() > MAX_DA_SAMPLE_PROOF_DEPTH {
            return None;
        }
        out.push(proof.len() as u8);
        for node in proof {
            out.extend_from_slice(node);
        }
        Some(())
    };
    for s in samples {
        if s.cell.is_empty() || s.cell.len() > MAX_SHRED_PAYLOAD_BYTES {
            return None;
        }
        out.extend_from_slice(&s.row.to_le_bytes());
        out.extend_from_slice(&s.col.to_le_bytes());
        out.extend_from_slice(&(u32::try_from(s.cell.len()).ok()?).to_le_bytes());
        out.extend_from_slice(&s.cell);
        push_proof(&s.row_proof, &mut out)?;
        push_proof(&s.col_proof, &mut out)?;
        out.extend_from_slice(&s.row_root);
        out.extend_from_slice(&s.col_root);
        push_proof(&s.row_roots_proof, &mut out)?;
        push_proof(&s.col_roots_proof, &mut out)?;
    }
    Some(out)
}

/// Decodes a canonical [`Da2DCellSample`] list produced by [`encode_da_2d_cell_samples`],
/// enforcing per-sample bounds and rejecting trailing bytes.
#[must_use]
pub fn decode_da_2d_cell_samples(bytes: &[u8]) -> Option<Vec<Da2DCellSample>> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Option<&[u8]> {
        let end = pos.checked_add(n)?;
        let slice = bytes.get(*pos..end)?;
        *pos = end;
        Some(slice)
    };
    let take_proof = |pos: &mut usize| -> Option<Vec<[u8; 32]>> {
        let depth = usize::from(*take(pos, 1)?.first()?);
        if depth > MAX_DA_SAMPLE_PROOF_DEPTH {
            return None;
        }
        let mut nodes = Vec::with_capacity(depth);
        for _ in 0..depth {
            let h: [u8; 32] = take(pos, 32)?.try_into().ok()?;
            nodes.push(h);
        }
        Some(nodes)
    };
    let count = usize::from(u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?));
    if count > MAX_DA_SAMPLES_PER_RPC {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let row = u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?);
        let col = u16::from_le_bytes(take(&mut pos, 2)?.try_into().ok()?);
        let cell_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().ok()?) as usize;
        if cell_len == 0 || cell_len > MAX_SHRED_PAYLOAD_BYTES {
            return None;
        }
        let cell = take(&mut pos, cell_len)?.to_vec();
        let row_proof = take_proof(&mut pos)?;
        let col_proof = take_proof(&mut pos)?;
        let row_root: [u8; 32] = take(&mut pos, 32)?.try_into().ok()?;
        let col_root: [u8; 32] = take(&mut pos, 32)?.try_into().ok()?;
        let row_roots_proof = take_proof(&mut pos)?;
        let col_roots_proof = take_proof(&mut pos)?;
        out.push(Da2DCellSample {
            row,
            col,
            cell,
            row_proof,
            col_proof,
            row_root,
            col_root,
            row_roots_proof,
            col_roots_proof,
        });
    }
    (pos == bytes.len()).then_some(out)
}
