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

//! Stage-2, extension-rollup, cross-shard receipt, & `RootOnly` archival revival wallet builders
//! (`tags 103..=117`, `tag 119`, plus bounded `CredScript` Stage-2 covenants).
//!
//! Every signing builder in this module:
//! - Accepts an explicit [`ChainDomain`] and active post-quantum [`ActiveAccount`] (honoring
//!   rotated `SLH-DSA-256s` `0x07`, `HybridMlDsa87`, `SlhDsa`, and Genesis `Hybrid65` accounts).
//! - Sizes fees with protocol-canonical `build_weight_fee_request` (`weight_scaled_fee`)
//!   so large ~30 KB `SLH-DSA-256s` signatures never underpay consensus weight fees.
//! - Isolates `SlotRole::Decoy` sessions so duress unlocks never read primary `.accountbinding`.

use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;

use xcr_consensus::{MIN_COMMIT_REVEAL_BOND_BITS, compute_commit_ciphertext_hash};
use xcr_contracts::amm_pools::{PoolCurve, pool_liquidity_with_curve_digest_u128};
use xcr_contracts::bundles::{AtomicBundleOp, AtomicOpBundle};
use xcr_contracts::cheques::DtnOfflineVoucher;
use xcr_contracts::credscript::{CredOp, CredScript, ScriptCost, analyze_script};
pub use xcr_contracts::cross_shard::{
    CrossShardReceipt, CrossShardReceiptProof, verify_cross_shard_receipt_proof,
};
use xcr_contracts::extension_rollup::{
    ExtensionBatchSubmission, ExtensionDaCommitment, ExtensionRegistryEntry,
    PROOF_SUITE_GOLDILOCKS_SHA3_384_V1, PROOF_SUITE_RECURSIVE_STARK,
    extension_batch_digest_with_da,
};
use xcr_contracts::htlc::BtcSpvClaimWitness;
pub use xcr_contracts::key_rotation::MultisigEscapeMemberPop;
use xcr_contracts::key_rotation::{
    MultisigEscapePolicy, MultisigEscapeShare, encode_multisig_escape_reg_sig_with_pops,
    escape_root_register_digest_for,
};
use xcr_contracts::order_book::BatchAuctionOrder;
pub use xcr_contracts::order_book::{
    MAX_SIGNED_BATCH_ORDER_SIG_BYTES, SignedBatchAuctionOrder, batch_auction_commit_id,
    batch_auction_reveal_nullifier, decode_batch_auction_order_wire,
    decode_signed_batch_auction_order,
    decode_signed_batch_auction_order as decode_signed_batch_auction_order_wire,
    encode_batch_auction_order_wire, encode_signed_batch_auction_order,
    encode_signed_batch_auction_order as encode_signed_batch_auction_order_wire,
};
use xcr_contracts::restricted_keys::AgentQuotaPolicy;
pub use xcr_contracts::restricted_keys::{
    agent_quota_policy_epoch_salt, decode_salted_agent_quota_policy,
    encode_salted_agent_quota_policy,
};
use xcr_crypto::{KeyRotationCert, Keypair, MAX_MULTISIG_MEMBERS, MultisigPolicy, PublicKey};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, ChainDomain, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_state::archival::{
    ArchiveInclusionProof, ArchivedAccountLeaf, MAX_ARCHIVE_PROOF_DEPTH,
    archival_revival_signing_digest,
};
use xcr_state_transition::amm_pools::stableswap_swap_digest;
use xcr_state_transition::consensus_dispatch::{
    decode_da_2d_cell_samples, decode_multisig_escape_shares, encode_da_2d_cell_samples,
    encode_multisig_escape_shares,
};
use xcr_state_transition::extension_rollup::{
    EXTENSION_AUTH_PROOF_MAGIC, decode_authenticated_extension_proof,
    encode_authenticated_extension_proof, encode_extension_batch_payload,
    register_extension_digest, verify_extension_da_samples,
};
pub use xcr_state_transition::orders::batch_auction_order_digest;
use xcr_state_transition::restricted_keys::{
    agent_quota_policy_register_digest, agent_quota_policy_revoke_digest, agent_quota_spend_digest,
};
use xcr_wire_protocol::rpc::{
    MAX_AGENT_QUOTA_POLICY_WIRE_BYTES, MAX_ARCHIVE_INCLUSION_PROOF_WIRE_BYTES,
    MAX_ATOMIC_BUNDLE_WIRE_BYTES, MAX_BATCH_AUCTION_ORDERS_PER_RPC, MAX_BTC_SPV_RAW_TX_BYTES,
    MAX_BTC_SPV_WITNESS_WIRE_BYTES, MAX_DTN_OFFLINE_VOUCHER_WIRE_BYTES,
    MAX_EXTENSION_BATCH_SUBMISSION_WIRE_BYTES, MAX_EXTENSION_DA_SAMPLES_WIRE_BYTES,
    MAX_EXTENSION_REGISTRY_ENTRY_WIRE_BYTES, MAX_MULTISIG_ESCAPE_POLICY_WIRE_BYTES,
    MAX_MULTISIG_ESCAPE_SHARES_WIRE_BYTES,
};
use xcr_wire_protocol::shred::{Da2DCellSample, MAX_DA_2D_K};

use crate::helpers::build_weight_fee_request;
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::vault_session::{ActiveAccount, WalletContext};
use crate::wallet_file::{WalletFile, load_wallet_seed_with_role_zeroizing};

fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn wallet_context_for_node(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<WalletContext> {
    WalletContext::unlock_endpoint(wallet_path, crate::cli_network(), node_addr)
}

fn active_account_from_wallet(wallet_path: &WalletFile) -> io::Result<ActiveAccount> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (address, keypair, binding_opt) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let binding = binding_opt
        .unwrap_or_else(|| xcr_sdk::RotatedAccountBinding::from_key_record(address, None));
    Ok(ActiveAccount {
        address,
        keypair,
        binding,
    })
}

// ============================================================================================== //
// 1. `RootOnly` Archival Revival (`NodeRpcRequest::ReviveArchivedAccount`, tag 119)              //
// ============================================================================================== //

/// Encodes an [`ArchiveInclusionProof`] in the canonical wire layout accepted by
/// `NodeRpcRequest::ReviveArchivedAccount` (`leaf_index: u64 LE || depth: u8 || depth * Hash32`).
pub fn encode_archive_inclusion_proof_wire(proof: &ArchiveInclusionProof) -> io::Result<Vec<u8>> {
    if proof.siblings.len() > MAX_ARCHIVE_PROOF_DEPTH {
        return Err(invalid_input(format!(
            "archive inclusion proof depth {} exceeds MAX_ARCHIVE_PROOF_DEPTH ({MAX_ARCHIVE_PROOF_DEPTH})",
            proof.siblings.len()
        )));
    }
    let mut out = Vec::with_capacity(9 + proof.siblings.len() * 32);
    out.extend_from_slice(&proof.leaf_index.to_le_bytes());
    out.push(proof.siblings.len() as u8);
    for sib in &proof.siblings {
        out.extend_from_slice(sib.as_bytes());
    }
    if out.len() > MAX_ARCHIVE_INCLUSION_PROOF_WIRE_BYTES {
        return Err(invalid_input("archive inclusion proof exceeds wire limit"));
    }
    Ok(out)
}

/// Decodes a canonical wire-encoded [`ArchiveInclusionProof`].
#[must_use]
pub fn decode_archive_inclusion_proof_wire(bytes: &[u8]) -> Option<ArchiveInclusionProof> {
    if bytes.len() < 9 || bytes.len() > MAX_ARCHIVE_INCLUSION_PROOF_WIRE_BYTES {
        return None;
    }
    let leaf_index = u64::from_le_bytes(bytes.get(0..8)?.try_into().ok()?);
    let depth = usize::from(*bytes.get(8)?);
    if depth > MAX_ARCHIVE_PROOF_DEPTH {
        return None;
    }
    let expected = 9usize.checked_add(depth.checked_mul(32)?)?;
    if bytes.len() != expected {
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

/// Builds and signs a `RootOnly` dormant account revival request
/// (`NodeRpcRequest::ReviveArchivedAccount`, tag `119`) using `account` (honoring rotated
/// `SLH-DSA-256s` / `HybridMlDsa87` / `Hybrid65` keys).
pub fn build_revive_archived_account_request(
    chain: &ChainDomain,
    account: &mut ActiveAccount,
    archive_root: Hash32,
    leaf: &ArchivedAccountLeaf,
    inclusion_proof: &ArchiveInclusionProof,
    fee: Amount,
) -> io::Result<NodeRpcRequest> {
    if leaf.address != account.address {
        return Err(invalid_input(
            "archived account leaf address does not match active wallet account",
        ));
    }
    let inclusion_proof_bytes = encode_archive_inclusion_proof_wire(inclusion_proof)?;
    let digest = archival_revival_signing_digest(chain, &archive_root, leaf);
    let auth_signature_bytes = account.sign_digest(&digest);
    let key_bundle_bytes = account
        .keypair
        .hybrid_key_bundle()
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let tx_id = leaf.revival_nullifier(&archive_root);
    Ok(NodeRpcRequest::ReviveArchivedAccount {
        tx_id,
        archive_root,
        leaf_bytes: leaf.to_bytes().to_vec(),
        inclusion_proof_bytes,
        key_bundle_bytes,
        auth_signature_bytes,
        fee,
    })
}

/// Builds, signs, and submits a `RootOnly` dormant account revival (`ReviveArchivedAccount`,
/// tag `119`) for `wallet_path` via [`WalletContext`] (`DA-C4-08`).
pub fn cli_revive_archived_account(
    wallet_path: &WalletFile,
    archive_root: Hash32,
    leaf: &ArchivedAccountLeaf,
    inclusion_proof: &ArchiveInclusionProof,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut ctx = wallet_context_for_node(wallet_path, node_addr)?;
    let chain = ctx.chain_domain();
    let req = build_revive_archived_account_request(
        &chain,
        &mut ctx.active_account,
        archive_root,
        leaf,
        inclusion_proof,
        fee,
    )?;
    ctx.rpc_call(&req)
}

// ============================================================================================== //
// 2. `PoolCurve::StableSwap` Liquidity & Swaps (`tags 103 & 104`)                                //
// ============================================================================================== //

/// Builds and signs a [`NodeRpcRequest::PoolLiquidityWithCurve`] (`tag 103`) supporting both
/// `PoolCurve::ConstantProduct` and `PoolCurve::StableSwap { amp }` with full `u128` LP share /
/// asset-unit precision, canonical [`pool_liquidity_with_curve_digest_u128`] curve-binding
/// signature (`RA2-CRIT-04`), and weight-scaled fees.
#[allow(clippy::too_many_arguments)]
pub fn build_pool_liquidity_with_curve_request(
    chain: &ChainDomain,
    account: &mut ActiveAccount,
    is_remove: bool,
    asset_id: Hash32,
    xcr_amount: Amount,
    asset_units_or_lp_shares: u128,
    curve: PoolCurve,
    base_fee_bits: u128,
    min_fee: Amount,
    salt: [u8; 16],
) -> io::Result<NodeRpcRequest> {
    if asset_units_or_lp_shares == 0 {
        return Err(invalid_input("asset_units_or_lp_shares must be > 0"));
    }
    let (curve_kind, stableswap_amp) = match curve {
        PoolCurve::ConstantProduct => (0u8, 0u64),
        PoolCurve::StableSwap { amp } => {
            if !(xcr_contracts::amm_pools::MIN_STABLESWAP_AMP
                ..=xcr_contracts::amm_pools::MAX_STABLESWAP_AMP)
                .contains(&amp)
            {
                return Err(invalid_input(format!(
                    "StableSwap amplification factor {amp} out of valid range {}..={}",
                    xcr_contracts::amm_pools::MIN_STABLESWAP_AMP,
                    xcr_contracts::amm_pools::MAX_STABLESWAP_AMP
                )));
            }
            (1u8, amp)
        }
    };
    let provider = account.address;
    let provider_pubkey = account.public_key();
    let (req, _) =
        build_weight_fee_request(base_fee_bits.max(MIN_BASE_FEE_BITS), min_fee, |fee| {
            let tx_id = pool_liquidity_with_curve_digest_u128(
                chain,
                is_remove,
                &provider,
                &asset_id,
                xcr_amount,
                asset_units_or_lp_shares,
                curve_kind,
                stableswap_amp,
                fee,
                &salt,
            );
            let signature_bytes = account.sign_digest(&tx_id);
            Ok::<_, io::Error>(NodeRpcRequest::PoolLiquidityWithCurve {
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
            })
        })?;
    Ok(req)
}

/// Submits a curve-aware AMM liquidity add/remove (`PoolLiquidityWithCurve`, tag `103`) with full
/// `u128` LP share / asset-unit precision (`RA2-CRIT-04`) via [`WalletContext`] (`DA-C4-08`).
#[allow(clippy::too_many_arguments)]
pub fn cli_pool_liquidity_with_curve(
    wallet_path: &WalletFile,
    is_remove: bool,
    asset_id: Hash32,
    xcr_amount: Amount,
    asset_units_or_lp_shares: u128,
    curve: PoolCurve,
    fee: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut ctx = wallet_context_for_node(wallet_path, node_addr)?;
    let chain = ctx.chain_domain();
    let req = build_pool_liquidity_with_curve_request(
        &chain,
        &mut ctx.active_account,
        is_remove,
        asset_id,
        xcr_amount,
        asset_units_or_lp_shares,
        curve,
        MIN_BASE_FEE_BITS,
        fee,
        salt,
    )?;
    ctx.rpc_call(&req)
}

/// Builds and signs a direct [`NodeRpcRequest::SwapStableSwap`] (`tag 104`) using `account` and
/// weight-scaled fees.
#[allow(clippy::too_many_arguments)]
pub fn build_swap_stableswap_request(
    chain: &ChainDomain,
    account: &mut ActiveAccount,
    pool_key: Hash32,
    is_buy_asset: bool,
    amount_in: u128,
    min_out: u128,
    base_fee_bits: u128,
    min_fee: Amount,
    salt: [u8; 16],
) -> io::Result<NodeRpcRequest> {
    if amount_in == 0 {
        return Err(invalid_input("StableSwap amount_in must be > 0"));
    }
    let trader = account.address;
    let trader_pubkey = account.public_key();
    let (req, _) =
        build_weight_fee_request(base_fee_bits.max(MIN_BASE_FEE_BITS), min_fee, |fee| {
            let tx_id = stableswap_swap_digest(
                chain,
                &trader,
                &pool_key,
                is_buy_asset,
                amount_in,
                min_out,
                fee,
                &salt,
            );
            let signature_bytes = account.sign_digest(&tx_id);
            Ok::<_, io::Error>(NodeRpcRequest::SwapStableSwap {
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
            })
        })?;
    Ok(req)
}

/// Submits a signed `SwapStableSwap` (`tag 104`) via [`WalletContext`] (`DA-C4-08`).
#[allow(clippy::too_many_arguments)]
pub fn cli_swap_stableswap(
    wallet_path: &WalletFile,
    pool_key: Hash32,
    is_buy_asset: bool,
    amount_in: u128,
    min_out: u128,
    fee: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut ctx = wallet_context_for_node(wallet_path, node_addr)?;
    let chain = ctx.chain_domain();
    let req = build_swap_stableswap_request(
        &chain,
        &mut ctx.active_account,
        pool_key,
        is_buy_asset,
        amount_in,
        min_out,
        MIN_BASE_FEE_BITS,
        fee,
        salt,
    )?;
    ctx.rpc_call(&req)
}

// ============================================================================================== //
// 3. MEV-Resistant Commit-Reveal Batch Auctions (`tags 105, 106, 107`)                           //
// ============================================================================================== //

/// Sealed commit package produced by [`build_batch_auction_commit_request`], containing both the
/// signed `SubmitBatchAuctionCommit` request and the reveal payload `(order_bytes, salt)` needed
/// for `RevealBatchAuctionOrder`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltBatchAuctionCommit {
    pub commit_id: Hash32,
    pub order_bytes: Vec<u8>,
    pub salt: [u8; 32],
    pub request: NodeRpcRequest,
}

/// Builds and signs a [`NodeRpcRequest::SubmitBatchAuctionCommit`] (`tag 105`), flooring the
/// refundable bond at `MIN_COMMIT_REVEAL_BOND_BITS` and weight-scaled fee and binding the
/// canonical chain-separated [`batch_auction_commit_id`] to the final settled `bond_fee`.
#[allow(clippy::too_many_arguments)]
pub fn build_batch_auction_commit_request(
    chain: &ChainDomain,
    account: &mut ActiveAccount,
    asset_id: Hash32,
    commit_wave: u64,
    order: &BatchAuctionOrder,
    salt: [u8; 32],
    base_fee_bits: u128,
    requested_bond_fee: Amount,
) -> io::Result<BuiltBatchAuctionCommit> {
    if order.owner != account.address {
        return Err(invalid_input(
            "BatchAuctionOrder owner must match active wallet account",
        ));
    }
    order.validate().map_err(invalid_input)?;
    let order_bytes = encode_batch_auction_order_wire(order).to_vec();
    let ciphertext_hash = compute_commit_ciphertext_hash(&salt, &order_bytes);
    let owner = account.address;
    let owner_pubkey = account.public_key();
    let min_bond = Amount::from_bits(
        requested_bond_fee
            .bits()
            .max(MIN_COMMIT_REVEAL_BOND_BITS)
            .max(base_fee_bits.max(MIN_BASE_FEE_BITS)),
    );
    let mut final_commit_id = Hash32::ZERO;
    let base_floor = base_fee_bits.max(MIN_BASE_FEE_BITS);
    let mut bond_fee = min_bond;
    let mut build_for = |bond_fee: Amount| -> NodeRpcRequest {
        let commit_id = batch_auction_commit_id(
            chain,
            &owner,
            &asset_id,
            commit_wave,
            &ciphertext_hash,
            bond_fee,
        );
        let signature_bytes = account.sign_digest(&commit_id);
        final_commit_id = commit_id;
        NodeRpcRequest::SubmitBatchAuctionCommit {
            commit_id,
            owner,
            owner_pubkey,
            asset_id,
            commit_wave,
            ciphertext_hash,
            bond_fee,
            signature_bytes,
        }
    };
    let mut request = build_for(bond_fee);
    for _ in 0..3 {
        let proto_fee = crate::helpers::weight_scaled_fee(base_floor, &request);
        let required_min =
            Amount::from_bits(MIN_COMMIT_REVEAL_BOND_BITS.max(proto_fee.bits().saturating_add(1)));
        if bond_fee >= required_min {
            break;
        }
        bond_fee = required_min;
        request = build_for(bond_fee);
    }
    Ok(BuiltBatchAuctionCommit {
        commit_id: final_commit_id,
        order_bytes,
        salt,
        request,
    })
}

/// Submits a sealed commit-reveal batch-auction order commit (`tag 105`) via [`WalletContext`]
/// (`DA-C4-08`).
pub fn cli_submit_batch_auction_commit(
    wallet_path: &WalletFile,
    asset_id: Hash32,
    commit_wave: u64,
    order: &BatchAuctionOrder,
    salt: [u8; 32],
    bond_fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<(BuiltBatchAuctionCommit, NodeRpcResponse)> {
    let mut ctx = wallet_context_for_node(wallet_path, node_addr)?;
    let chain = ctx.chain_domain();
    let built = build_batch_auction_commit_request(
        &chain,
        &mut ctx.active_account,
        asset_id,
        commit_wave,
        order,
        salt,
        MIN_BASE_FEE_BITS,
        bond_fee,
    )?;
    let resp = ctx.rpc_call(&built.request)?;
    Ok((built, resp))
}

/// Builds a validated [`NodeRpcRequest::RevealBatchAuctionOrder`] (`tag 106`) from a canonical
/// `commit_id` (matching [`batch_auction_commit_id`]) and 113-byte encoded [`BatchAuctionOrder`].
pub fn build_reveal_batch_auction_order_request(
    commit_id: Hash32,
    asset_id: Hash32,
    auction_id: Hash32,
    reveal_wave: u64,
    order_bytes: Vec<u8>,
    salt: [u8; 32],
) -> io::Result<NodeRpcRequest> {
    if commit_id == Hash32::ZERO {
        return Err(invalid_input(
            "RevealBatchAuctionOrder commit_id must be non-zero",
        ));
    }
    let order = decode_batch_auction_order_wire(&order_bytes).ok_or_else(|| {
        invalid_input("RevealBatchAuctionOrder requires a canonical 113-byte BatchAuctionOrder")
    })?;
    order.validate().map_err(invalid_input)?;
    Ok(NodeRpcRequest::RevealBatchAuctionOrder {
        commit_id,
        asset_id,
        auction_id,
        reveal_wave,
        order_bytes,
        salt,
    })
}

/// Submits a batch-auction reveal (`RevealBatchAuctionOrder`, tag `106`), refunding the commit
/// bond atomically on honest reveal.
pub fn cli_reveal_batch_auction_order(
    commit_id: Hash32,
    asset_id: Hash32,
    auction_id: Hash32,
    reveal_wave: u64,
    order_bytes: Vec<u8>,
    salt: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = build_reveal_batch_auction_order_request(
        commit_id,
        asset_id,
        auction_id,
        reveal_wave,
        order_bytes,
        salt,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Signs a [`BatchAuctionOrder`] over [`batch_auction_order_digest`] with `account`'s active
/// post-quantum key (honoring rotated `SLH-DSA-256s` accounts), producing a
/// [`SignedBatchAuctionOrder`] ready for [`build_clear_batch_auction_request`].
pub fn build_signed_batch_auction_order(
    chain: &ChainDomain,
    account: &mut ActiveAccount,
    asset_id: &Hash32,
    auction_id: &Hash32,
    order: &BatchAuctionOrder,
) -> io::Result<SignedBatchAuctionOrder> {
    if order.owner != account.address {
        return Err(invalid_input(
            "BatchAuctionOrder owner must match active wallet account",
        ));
    }
    order.validate().map_err(invalid_input)?;
    if order.fee_bits < MIN_BASE_FEE_BITS {
        return Err(invalid_input(format!(
            "BatchAuctionOrder fee_bits {} is below MIN_BASE_FEE_BITS ({MIN_BASE_FEE_BITS})",
            order.fee_bits
        )));
    }
    let digest = batch_auction_order_digest(chain, asset_id, auction_id, order);
    let signature_bytes = account.sign_digest(&digest);
    if signature_bytes.is_empty() || signature_bytes.len() > MAX_SIGNED_BATCH_ORDER_SIG_BYTES {
        return Err(invalid_input(
            "SignedBatchAuctionOrder signature length out of bounds",
        ));
    }
    Ok(SignedBatchAuctionOrder {
        order: *order,
        owner_pubkey: account.public_key(),
        signature_bytes,
    })
}

/// Signs a [`BatchAuctionOrder`] from `wallet_path`'s active account for `ClearBatchAuction`
/// (`tag 107`).
pub fn cli_sign_batch_auction_order(
    wallet_path: &WalletFile,
    asset_id: Hash32,
    auction_id: Hash32,
    order: &BatchAuctionOrder,
) -> io::Result<SignedBatchAuctionOrder> {
    let mut account = active_account_from_wallet(wallet_path)?;
    build_signed_batch_auction_order(
        &crate::cli_chain(),
        &mut account,
        &asset_id,
        &auction_id,
        order,
    )
}

/// Builds a [`NodeRpcRequest::ClearBatchAuction`] (`tag 107`) encoding every order in the
/// canonical signed [`SignedBatchAuctionOrder`] wire format.
pub fn build_clear_batch_auction_request(
    asset_id: Hash32,
    auction_id: Hash32,
    signed_orders: &[SignedBatchAuctionOrder],
) -> io::Result<NodeRpcRequest> {
    if signed_orders.is_empty() || signed_orders.len() > MAX_BATCH_AUCTION_ORDERS_PER_RPC {
        return Err(invalid_input(format!(
            "ClearBatchAuction requires 1..={MAX_BATCH_AUCTION_ORDERS_PER_RPC} signed orders"
        )));
    }
    let mut encoded = Vec::with_capacity(signed_orders.len());
    for signed in signed_orders {
        signed.order.validate().map_err(invalid_input)?;
        let bytes = encode_signed_batch_auction_order_wire(signed).ok_or_else(|| {
            invalid_input("SignedBatchAuctionOrder has empty or oversized signature")
        })?;
        encoded.push(bytes);
    }
    Ok(NodeRpcRequest::ClearBatchAuction {
        asset_id,
        auction_id,
        orders: encoded,
    })
}

/// Submits a batch-auction clearing call (`ClearBatchAuction`, tag `107`) over cryptographically
/// signed [`SignedBatchAuctionOrder`] entries.
pub fn cli_clear_batch_auction(
    asset_id: Hash32,
    auction_id: Hash32,
    signed_orders: &[SignedBatchAuctionOrder],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = build_clear_batch_auction_request(asset_id, auction_id, signed_orders)?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

// ============================================================================================== //
// 4. `AtomicOpBundle` (`SubmitAtomicOpBundle`, tag 108)                                          //
// ============================================================================================== //

/// Builds and signs a [`NodeRpcRequest::SubmitAtomicOpBundle`] (`tag 108`) using `account`
/// (all-or-nothing multi-op bundle with agile post-quantum signing).
pub fn build_atomic_op_bundle_request(
    chain: &ChainDomain,
    account: &mut ActiveAccount,
    nonce: u64,
    expiry_epoch: u64,
    max_fee_bits: u128,
    ops: Vec<AtomicBundleOp>,
) -> io::Result<NodeRpcRequest> {
    if ops.is_empty() {
        return Err(invalid_input("AtomicOpBundle requires at least one op"));
    }
    let bundle = AtomicOpBundle {
        sender: account.address,
        nonce,
        expiry_epoch,
        max_fee_bits: max_fee_bits.max(MIN_BASE_FEE_BITS),
        ops,
    };
    let bundle_bytes = bundle
        .encode()
        .map_err(|e| invalid_input(format!("AtomicOpBundle encode failed: {e}")))?;
    if bundle_bytes.len() > MAX_ATOMIC_BUNDLE_WIRE_BYTES {
        return Err(invalid_input("AtomicOpBundle exceeds wire byte limit"));
    }
    let signature_bytes = bundle
        .sign(chain, &mut account.keypair)
        .map_err(|e| invalid_input(format!("AtomicOpBundle signing failed: {e}")))?;
    Ok(NodeRpcRequest::SubmitAtomicOpBundle {
        bundle_bytes,
        sender_pubkey: account.public_key(),
        signature_bytes,
    })
}

/// Submits a signed [`AtomicOpBundle`] (`tag 108`) for `wallet_path` via [`WalletContext`]
/// (`DA-C4-08`).
pub fn cli_submit_atomic_op_bundle(
    wallet_path: &WalletFile,
    nonce: u64,
    expiry_epoch: u64,
    max_fee_bits: u128,
    ops: Vec<AtomicBundleOp>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut ctx = wallet_context_for_node(wallet_path, node_addr)?;
    let chain = ctx.chain_domain();
    let req = build_atomic_op_bundle_request(
        &chain,
        &mut ctx.active_account,
        nonce,
        expiry_epoch,
        max_fee_bits,
        ops,
    )?;
    ctx.rpc_call(&req)
}

// ============================================================================================== //
// 5. `AgentQuotaPolicy` (`UpsertAgentQuotaPolicy` tag 109, `ExecuteAgentQuotaSpend` tag 110)     //
// ============================================================================================== //

/// Draws a fresh non-zero 16-byte OS CSPRNG salt for [`NodeRpcRequest::UpsertAgentQuotaPolicy`]
/// (`tag 109`), ensuring repeated register/revoke cycles at the same standard fee never collide
/// with a prior burned nullifier.
#[must_use]
pub fn random_nonzero_agent_quota_salt() -> [u8; 16] {
    let raw = xcr_crypto::os_random_32();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&raw[..16]);
    if salt == [0u8; 16] {
        salt[0] = 1;
    }
    salt
}

/// Encodes an [`AgentQuotaPolicy`] with an explicit non-zero 16-byte `salt`
/// (`policy.encode() || salt[16]`) for [`NodeRpcRequest::UpsertAgentQuotaPolicy`] (`tag 109`),
/// delegating strictly to [`xcr_contracts::restricted_keys::encode_salted_agent_quota_policy`] (`S7`).
pub fn encode_salted_agent_quota_policy_wire(
    policy: &AgentQuotaPolicy,
    salt: &[u8; 16],
) -> io::Result<Vec<u8>> {
    let out = encode_salted_agent_quota_policy(policy, salt).ok_or_else(|| {
        invalid_input("AgentQuotaPolicy invalid or upsert/revoke salt is all-zero")
    })?;
    if out.len() > MAX_AGENT_QUOTA_POLICY_WIRE_BYTES {
        return Err(invalid_input(
            "salted AgentQuotaPolicy exceeds wire byte limit",
        ));
    }
    Ok(out)
}

/// Decodes either a plain [`AgentQuotaPolicy`] payload or a salted
/// (`policy.encode() || non_zero_salt[16]`) payload, delegating strictly to
/// [`xcr_contracts::restricted_keys::decode_salted_agent_quota_policy`] (`S7`).
#[must_use]
pub fn decode_salted_agent_quota_policy_wire(
    bytes: &[u8],
) -> Option<(AgentQuotaPolicy, Option<[u8; 16]>)> {
    decode_salted_agent_quota_policy(bytes)
}

/// Builds and signs an owner [`NodeRpcRequest::UpsertAgentQuotaPolicy`] (`tag 109`) registering,
/// updating, or revoking `policy` with weight-scaled fees and an explicit non-zero 16-byte `salt`.
pub fn build_upsert_agent_quota_policy_request(
    chain: &ChainDomain,
    owner: &mut ActiveAccount,
    policy: &AgentQuotaPolicy,
    base_fee_bits: u128,
    min_fee: Amount,
    salt: [u8; 16],
) -> io::Result<NodeRpcRequest> {
    let policy_bytes = encode_salted_agent_quota_policy_wire(policy, &salt)?;
    let owner_addr = owner.address;
    let owner_pubkey = owner.public_key();
    let agent_addr = policy.agent_key.to_address();
    let (req, _) =
        build_weight_fee_request(base_fee_bits.max(MIN_BASE_FEE_BITS), min_fee, |fee| {
            let tx_id = if policy.revoked_by_owner {
                agent_quota_policy_revoke_digest(chain, &owner_addr, &agent_addr, fee, &salt)
            } else {
                agent_quota_policy_register_digest(chain, &owner_addr, policy, fee, &salt)
            };
            let signature_bytes = owner.sign_digest(&tx_id);
            Ok::<_, io::Error>(NodeRpcRequest::UpsertAgentQuotaPolicy {
                tx_id,
                owner: owner_addr,
                owner_pubkey,
                policy_bytes: policy_bytes.clone(),
                fee,
                signature_bytes,
            })
        })?;
    Ok(req)
}

/// Builds and signs an owner [`NodeRpcRequest::UpsertAgentQuotaPolicy`] (`tag 109`) revoking
/// `agent_key` (`revoked_by_owner = true`) with an explicit non-zero 16-byte `salt`.
pub fn build_revoke_agent_quota_policy_request(
    chain: &ChainDomain,
    owner: &mut ActiveAccount,
    agent_key: PublicKey,
    base_fee_bits: u128,
    min_fee: Amount,
    salt: [u8; 16],
) -> io::Result<NodeRpcRequest> {
    // `AgentQuotaPolicy::encode` validates positive caps; revocation ignores caps on-chain and
    // marks the existing persisted policy as `revoked_by_owner = true`.
    let policy = AgentQuotaPolicy {
        agent_key,
        max_bits_per_epoch: 1,
        max_bits_per_tx: 1,
        allowed_recipients: Vec::new(),
        revoked_by_owner: true,
        expiry_epoch: None,
    };
    build_upsert_agent_quota_policy_request(chain, owner, &policy, base_fee_bits, min_fee, salt)
}

/// Registers or updates an [`AgentQuotaPolicy`] (`tag 109`) signed by `wallet_path`'s active key
/// using the caller-provided non-zero 16-byte `salt` (idempotent across failover retries).
pub fn cli_upsert_agent_quota_policy(
    wallet_path: &WalletFile,
    policy: &AgentQuotaPolicy,
    fee: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut owner = active_account_from_wallet(wallet_path)?;
    let req = build_upsert_agent_quota_policy_request(
        &crate::cli_chain(),
        &mut owner,
        policy,
        MIN_BASE_FEE_BITS,
        fee,
        salt,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Revokes an active [`AgentQuotaPolicy`] (`tag 109` with `revoked_by_owner = true`) using the
/// caller-provided non-zero 16-byte `salt` (idempotent across failover retries).
pub fn cli_revoke_agent_quota_policy(
    wallet_path: &WalletFile,
    agent_key: PublicKey,
    fee: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut owner = active_account_from_wallet(wallet_path)?;
    let req = build_revoke_agent_quota_policy_request(
        &crate::cli_chain(),
        &mut owner,
        agent_key,
        MIN_BASE_FEE_BITS,
        fee,
        salt,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Builds and signs a delegated [`NodeRpcRequest::ExecuteAgentQuotaSpend`] (`tag 110`) signed by
/// `agent_keypair` spending from `owner` under its active per-epoch quota.
#[allow(clippy::too_many_arguments)]
pub fn build_execute_agent_quota_spend_request(
    chain: &ChainDomain,
    owner: Address,
    agent_keypair: &mut Keypair,
    recipient: Address,
    amount: Amount,
    epoch: u64,
    base_fee_bits: u128,
    min_fee: Amount,
    salt: [u8; 16],
) -> io::Result<NodeRpcRequest> {
    if amount.is_zero() {
        return Err(invalid_input("agent quota spend amount must be > 0"));
    }
    let agent_pubkey = agent_keypair.public_key();
    let (req, _) =
        build_weight_fee_request(base_fee_bits.max(MIN_BASE_FEE_BITS), min_fee, |fee| {
            let tx_id =
                agent_quota_spend_digest(chain, &owner, &recipient, amount, fee, epoch, &salt);
            let agent_signature_bytes =
                xcr_sdk::sign_self_contained(agent_keypair, tx_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::ExecuteAgentQuotaSpend {
                tx_id,
                owner,
                agent_pubkey,
                recipient,
                amount,
                fee,
                epoch,
                salt,
                agent_signature_bytes,
            })
        })?;
    Ok(req)
}

/// Submits a delegated [`NodeRpcRequest::ExecuteAgentQuotaSpend`] (`tag 110`) signed by
/// `agent_wallet`'s active keypair.
#[allow(clippy::too_many_arguments)]
pub fn cli_execute_agent_quota_spend(
    agent_wallet: &WalletFile,
    owner: Address,
    recipient: Address,
    amount: Amount,
    epoch: u64,
    fee: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut agent = active_account_from_wallet(agent_wallet)?;
    let req = build_execute_agent_quota_spend_request(
        &crate::cli_chain(),
        owner,
        &mut agent.keypair,
        recipient,
        amount,
        epoch,
        MIN_BASE_FEE_BITS,
        fee,
        salt,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

// ============================================================================================== //
// 6. `DtnOfflineVoucher` (`ClaimDtnOfflineVoucher`, tag 111)                                     //
// ============================================================================================== //

/// Signs an offline delay-tolerant network (DTN) bearer voucher using `account` (honoring rotated
/// `SLH-DSA-256s` accounts!).
#[allow(clippy::too_many_arguments)]
pub fn build_signed_dtn_offline_voucher(
    chain: &ChainDomain,
    account: &mut ActiveAccount,
    recipient: Address,
    amount: Amount,
    valid_from_epoch: u64,
    valid_until_epoch: u64,
    max_hops: u8,
    nonce: Hash32,
) -> io::Result<DtnOfflineVoucher> {
    if amount.is_zero() {
        return Err(invalid_input("DTN offline voucher amount must be > 0"));
    }
    if valid_until_epoch < valid_from_epoch {
        return Err(invalid_input(
            "DTN offline voucher valid_until_epoch must be >= valid_from_epoch",
        ));
    }
    let voucher = DtnOfflineVoucher::sign(
        chain,
        &mut account.keypair,
        account.address,
        recipient,
        amount,
        valid_from_epoch,
        valid_until_epoch,
        max_hops,
        nonce,
    )
    .map_err(|e| invalid_input(format!("DtnOfflineVoucher signing failed: {e}")))?;
    if voucher.encode().len() > MAX_DTN_OFFLINE_VOUCHER_WIRE_BYTES {
        return Err(invalid_input("DtnOfflineVoucher exceeds wire byte limit"));
    }
    Ok(voucher)
}

/// Signs a [`DtnOfflineVoucher`] from `wallet_path`'s active account and returns its wire bytes.
#[allow(clippy::too_many_arguments)]
pub fn cli_sign_dtn_offline_voucher(
    wallet_path: &WalletFile,
    recipient: Address,
    amount: Amount,
    valid_from_epoch: u64,
    valid_until_epoch: u64,
    max_hops: u8,
    nonce: Hash32,
) -> io::Result<Vec<u8>> {
    let mut account = active_account_from_wallet(wallet_path)?;
    let voucher = build_signed_dtn_offline_voucher(
        &crate::cli_chain(),
        &mut account,
        recipient,
        amount,
        valid_from_epoch,
        valid_until_epoch,
        max_hops,
        nonce,
    )?;
    Ok(voucher.encode())
}

/// Submits a DTN offline voucher claim (`ClaimDtnOfflineVoucher`, tag `111`).
pub fn cli_claim_dtn_offline_voucher(
    voucher_bytes: Vec<u8>,
    hop_count: u8,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if voucher_bytes.is_empty() || voucher_bytes.len() > MAX_DTN_OFFLINE_VOUCHER_WIRE_BYTES {
        return Err(invalid_input(
            "DTN offline voucher payload empty or exceeds wire limit",
        ));
    }
    rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimDtnOfflineVoucher {
            voucher_bytes,
            hop_count,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

// ============================================================================================== //
// 7. `BtcSpvClaimWitness` (`ClaimHtlcBtcSpv`, tag 112)                                           //
// ============================================================================================== //

/// Builds a validated [`NodeRpcRequest::ClaimHtlcBtcSpv`] (`tag 112`) from a structured
/// [`BtcSpvClaimWitness`].
pub fn build_claim_htlc_btc_spv_request(
    escrow_id: Hash32,
    preimage: [u8; 32],
    witness: &BtcSpvClaimWitness,
    expected_prev_block_hash_le: Option<[u8; 32]>,
    raw_btc_tx: Vec<u8>,
) -> io::Result<NodeRpcRequest> {
    let witness_bytes = witness
        .encode()
        .ok_or_else(|| invalid_input("BtcSpvClaimWitness encode failed"))?;
    if witness_bytes.len() > MAX_BTC_SPV_WITNESS_WIRE_BYTES {
        return Err(invalid_input("BtcSpvClaimWitness exceeds wire byte limit"));
    }
    if raw_btc_tx.len() > MAX_BTC_SPV_RAW_TX_BYTES {
        return Err(invalid_input("raw_btc_tx exceeds wire byte limit"));
    }
    Ok(NodeRpcRequest::ClaimHtlcBtcSpv {
        escrow_id,
        preimage,
        witness_bytes,
        expected_prev_block_hash_le,
        raw_btc_tx,
    })
}

/// Submits a Bitcoin SPV-anchored HTLC claim (`ClaimHtlcBtcSpv`, tag `112`).
pub fn cli_claim_htlc_btc_spv(
    escrow_id: Hash32,
    preimage: [u8; 32],
    witness: &BtcSpvClaimWitness,
    expected_prev_block_hash_le: Option<[u8; 32]>,
    raw_btc_tx: Vec<u8>,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = build_claim_htlc_btc_spv_request(
        escrow_id,
        preimage,
        witness,
        expected_prev_block_hash_le,
        raw_btc_tx,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

// ============================================================================================== //
// 8. `MultisigEscapePolicy` (`tags 113 & 114`)                                                   //
// ============================================================================================== //

/// Encodes a non-empty slice of [`MultisigEscapeShare`]s in the canonical wire layout accepted by
/// `NodeRpcRequest::RotateMultisigWithEscape` (`tag 114`), sorting by signer `index`, rejecting
/// duplicates, and delegating canonical wire serialization 100% to `xcr-protocol`
/// (`xcr_state_transition::consensus_dispatch::encode_multisig_escape_shares`, `DA-C1-4`).
pub fn encode_multisig_escape_shares_wire(shares: &[MultisigEscapeShare]) -> io::Result<Vec<u8>> {
    if shares.is_empty() || shares.len() > MAX_MULTISIG_MEMBERS {
        return Err(invalid_input(format!(
            "multisig escape shares count must be in 1..={MAX_MULTISIG_MEMBERS}"
        )));
    }
    let mut sorted = shares.to_vec();
    sorted.sort_by_key(MultisigEscapeShare::index);
    let mut seen = BTreeSet::new();
    for share in &sorted {
        if !seen.insert(share.index()) {
            return Err(invalid_input(format!(
                "duplicate multisig escape share index {}",
                share.index()
            )));
        }
    }
    let out = encode_multisig_escape_shares(&sorted)
        .ok_or_else(|| invalid_input("failed to encode multisig escape shares"))?;
    if out.len() > MAX_MULTISIG_ESCAPE_SHARES_WIRE_BYTES {
        return Err(invalid_input(
            "multisig escape shares exceed wire byte limit",
        ));
    }
    Ok(out)
}

/// Decodes a canonical wire-encoded [`MultisigEscapeShare`] list via `xcr-protocol`
/// (`xcr_state_transition::consensus_dispatch::decode_multisig_escape_shares`, `DA-C1-4`).
#[must_use]
pub fn decode_multisig_escape_shares_wire(bytes: &[u8]) -> Option<Vec<MultisigEscapeShare>> {
    if bytes.is_empty() || bytes.len() > MAX_MULTISIG_ESCAPE_SHARES_WIRE_BYTES {
        return None;
    }
    decode_multisig_escape_shares(bytes)
}

/// Builds and signs a [`NodeRpcRequest::RegisterMultisigEscapePolicy`] (`tag 113`) authorized by
/// `signers` satisfying `multisig_policy` with weight-scaled fees and mandatory per-member FORS
/// Proof-of-Possession signatures (`XCRPOP01`, [`encode_multisig_escape_reg_sig_with_pops`],
/// `S1-01`).
///
/// - When `escape_policy` contains any FORS escape root (`ForsRoot` / `ForsShake256Root`),
///   `member_pops` MUST supply a valid [`MultisigEscapeMemberPop`] for every FORS member in
///   ascending index order, and the combined multisig signature is wrapped in the canonical
///   `XCRPOP01` PoP envelope with weight-scaled fees covering the full envelope.
/// - When `escape_policy` contains ONLY `SLH-DSA-256s` escape keys, `member_pops` must be empty.
#[allow(clippy::too_many_arguments)]
pub fn build_register_multisig_escape_policy_with_pops_request(
    chain: &ChainDomain,
    multisig_policy: &MultisigPolicy,
    signers: &mut [Keypair],
    escape_policy: &MultisigEscapePolicy,
    member_pops: &[MultisigEscapeMemberPop],
    base_fee_bits: u128,
    min_fee: Amount,
) -> io::Result<NodeRpcRequest> {
    let presented_pubkey = multisig_policy.account_public_key();
    let account = presented_pubkey.to_address();
    if escape_policy.account != account {
        return Err(invalid_input(
            "MultisigEscapePolicy account does not match MultisigPolicy address",
        ));
    }
    let fors_indices = escape_policy.fors_member_indices();
    if !escape_policy.verify_fors_member_pops(chain, member_pops) {
        return Err(invalid_input(
            if !fors_indices.is_empty() && member_pops.is_empty() {
                "MultisigEscapePolicy with FORS escape keys requires per-member FORS Proof-of-Possession signatures (S1-01)"
            } else {
                "invalid or mismatched FORS member Proof-of-Possession signatures for MultisigEscapePolicy"
            },
        ));
    }
    let policy_bytes = escape_policy.encode();
    if policy_bytes.len() > MAX_MULTISIG_ESCAPE_POLICY_WIRE_BYTES {
        return Err(invalid_input(
            "MultisigEscapePolicy exceeds wire byte limit",
        ));
    }
    let commitment = escape_policy.commitment();
    let (req, _) = build_weight_fee_request(
        base_fee_bits.max(MIN_BASE_FEE_BITS),
        min_fee,
        |fee| {
            let digest = escape_root_register_digest_for(
                chain,
                &account,
                &presented_pubkey,
                &commitment,
                fee,
                false,
            );
            let mut shares = Vec::with_capacity(signers.len());
            for signer in signers.iter_mut() {
                let share = multisig_policy
                    .sign_share(signer, digest.as_bytes())
                    .ok_or_else(|| invalid_input("multisig share signing failed"))?;
                shares.push(share);
            }
            let combined = multisig_policy
                .combine(&shares, digest.as_bytes())
                .ok_or_else(|| invalid_input("multisig combine failed"))?;
            let raw_sig = combined.to_bytes();
            let multisig_sig_bytes = if !fors_indices.is_empty() {
                encode_multisig_escape_reg_sig_with_pops(&raw_sig, member_pops).ok_or_else(
                    || {
                        invalid_input(
                            "XCRPOP01 multisig escape PoP envelope exceeds wire limit or is invalid",
                        )
                    },
                )?
            } else {
                raw_sig
            };
            Ok::<_, io::Error>(NodeRpcRequest::RegisterMultisigEscapePolicy {
                account,
                presented_pubkey,
                policy_bytes: policy_bytes.clone(),
                fee,
                multisig_sig_bytes,
            })
        },
    )?;
    Ok(req)
}

/// Builds and signs a [`NodeRpcRequest::RegisterMultisigEscapePolicy`] (`tag 113`) for a pure
/// `SLH-DSA-256s` [`MultisigEscapePolicy`] (no FORS members). Policies containing FORS escape
/// roots fail closed; use [`build_register_multisig_escape_policy_with_pops_request`] to attach
/// mandatory per-member FORS PoP signatures (`S1-01`).
#[allow(clippy::too_many_arguments)]
pub fn build_register_multisig_escape_policy_request(
    chain: &ChainDomain,
    multisig_policy: &MultisigPolicy,
    signers: &mut [Keypair],
    escape_policy: &MultisigEscapePolicy,
    base_fee_bits: u128,
    min_fee: Amount,
) -> io::Result<NodeRpcRequest> {
    build_register_multisig_escape_policy_with_pops_request(
        chain,
        multisig_policy,
        signers,
        escape_policy,
        &[],
        base_fee_bits,
        min_fee,
    )
}

/// Submits a [`NodeRpcRequest::RegisterMultisigEscapePolicy`] (`tag 113`) with optional
/// per-member FORS PoP signatures (`S1-01`).
pub fn cli_register_multisig_escape_policy_with_pops(
    multisig_policy: &MultisigPolicy,
    signers: &mut [Keypair],
    escape_policy: &MultisigEscapePolicy,
    member_pops: &[MultisigEscapeMemberPop],
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = build_register_multisig_escape_policy_with_pops_request(
        &crate::cli_chain(),
        multisig_policy,
        signers,
        escape_policy,
        member_pops,
        MIN_BASE_FEE_BITS,
        fee,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Submits a [`NodeRpcRequest::RegisterMultisigEscapePolicy`] (`tag 113`) for a pure
/// `SLH-DSA-256s` [`MultisigEscapePolicy`] (for policies with FORS members, use
/// [`cli_register_multisig_escape_policy_with_pops`]).
pub fn cli_register_multisig_escape_policy(
    multisig_policy: &MultisigPolicy,
    signers: &mut [Keypair],
    escape_policy: &MultisigEscapePolicy,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_register_multisig_escape_policy_with_pops(
        multisig_policy,
        signers,
        escape_policy,
        &[],
        fee,
        node_addr,
    )
}

/// Builds a [`NodeRpcRequest::RotateMultisigWithEscape`] (`tag 114`), enforcing threshold share
/// count, canonical share ordering, and mandatory Proof-of-Possession from `replacement_keypair`.
#[allow(clippy::too_many_arguments)]
pub fn build_rotate_multisig_with_escape_request(
    chain: &ChainDomain,
    account: Address,
    previous_pubkey: PublicKey,
    replacement_keypair: &mut Keypair,
    generation: u32,
    effective_epoch: EpochId,
    escape_policy: &MultisigEscapePolicy,
    escape_shares: &[MultisigEscapeShare],
) -> io::Result<NodeRpcRequest> {
    if escape_policy.account != account {
        return Err(invalid_input(
            "MultisigEscapePolicy account does not match rotation account",
        ));
    }
    if escape_shares.len() < usize::from(escape_policy.escape_threshold) {
        return Err(invalid_input(format!(
            "need at least {} escape shares, got {}",
            escape_policy.escape_threshold,
            escape_shares.len()
        )));
    }
    let policy_bytes = escape_policy.encode();
    if policy_bytes.len() > MAX_MULTISIG_ESCAPE_POLICY_WIRE_BYTES {
        return Err(invalid_input(
            "MultisigEscapePolicy exceeds wire byte limit",
        ));
    }
    let new_pubkey = replacement_keypair.public_key();
    let rot_digest = KeyRotationCert::signing_digest(
        chain,
        &account,
        generation,
        &previous_pubkey,
        &new_pubkey,
        effective_epoch,
    );
    let new_key_pop_sig = replacement_keypair.sign(rot_digest.as_bytes()).to_bytes();
    let escape_shares_bytes = encode_multisig_escape_shares_wire(escape_shares)?;
    Ok(NodeRpcRequest::RotateMultisigWithEscape {
        account,
        previous_pubkey,
        new_pubkey,
        generation,
        effective_epoch,
        policy_bytes,
        escape_shares_bytes,
        new_key_pop_sig,
    })
}

/// Submits a [`NodeRpcRequest::RotateMultisigWithEscape`] (`tag 114`).
#[allow(clippy::too_many_arguments)]
pub fn cli_rotate_multisig_with_escape(
    account: Address,
    previous_pubkey: PublicKey,
    replacement_keypair: &mut Keypair,
    generation: u32,
    effective_epoch: EpochId,
    escape_policy: &MultisigEscapePolicy,
    escape_shares: &[MultisigEscapeShare],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = build_rotate_multisig_with_escape_request(
        &crate::cli_chain(),
        account,
        previous_pubkey,
        replacement_keypair,
        generation,
        effective_epoch,
        escape_policy,
        escape_shares,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

// ============================================================================================== //
// 9. `CredScript` Stage-2 Bounded Covenant Builder (`OP_CHECK_RECIPIENT` / `MIN_AMOUNT` / ...)   //
// ============================================================================================== //

/// Declarative specification for a bounded Stage-2 `CredScript` covenant combining optional
/// recipient pinning, minimum payout amount, epoch timelock, oracle price band, and signer auth.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stage2CovenantSpec {
    /// If set, enforces `OP_CHECK_RECIPIENT(addr)`.
    pub recipient: Option<Address>,
    /// If set, enforces `OP_CHECK_MIN_AMOUNT(min_bits)`.
    pub min_amount_bits: Option<u128>,
    /// If set, enforces `OP_CHECK_LOCK_EPOCHS(unlock_epoch)`.
    pub unlock_epoch: Option<u64>,
    /// If set, enforces `OP_CHECK_ORACLE_PRICE { min_price_bits, max_price_bits }`.
    pub oracle_price_band_bits: Option<(u128, u128)>,
    /// Optional single post-quantum signer (`CheckSig`).
    pub signer: Option<PublicKey>,
    /// Optional `k`-of-`n` threshold signer predicate (`CheckThreshold`).
    pub threshold_signers: Option<(u8, Vec<PublicKey>)>,
}

/// Builds and statically validates a bounded Stage-2 `CredScript` covenant from `spec`, returning
/// `(script, script_hash, analyzed_cost)`.
///
/// Every enabled predicate is conjoined with [`CredOp::And`] so all constraints must hold
/// simultaneously on spend. Fails closed if no predicates are specified, if `oracle_price_band_bits`
/// has `min > max`, or if [`analyze_script`] rejects the script budget.
pub fn build_stage2_covenant_script(
    spec: &Stage2CovenantSpec,
) -> io::Result<(CredScript, Hash32, ScriptCost)> {
    let mut ops: Vec<CredOp> = Vec::new();
    let mut terms = 0usize;
    let push_term = |ops: &mut Vec<CredOp>, terms: &mut usize, op: CredOp| {
        ops.push(op);
        *terms += 1;
        if *terms > 1 {
            ops.push(CredOp::And);
        }
    };

    if let Some(recipient) = spec.recipient {
        push_term(&mut ops, &mut terms, CredOp::CheckRecipient(recipient));
    }
    if let Some(min_bits) = spec.min_amount_bits {
        push_term(&mut ops, &mut terms, CredOp::CheckMinAmount(min_bits));
    }
    if let Some(unlock_epoch) = spec.unlock_epoch {
        push_term(&mut ops, &mut terms, CredOp::CheckLockEpochs(unlock_epoch));
    }
    if let Some((min_price_bits, max_price_bits)) = spec.oracle_price_band_bits {
        if min_price_bits > max_price_bits {
            return Err(invalid_input(
                "oracle_price_band_bits requires min_price_bits <= max_price_bits",
            ));
        }
        push_term(
            &mut ops,
            &mut terms,
            CredOp::CheckOraclePrice {
                min_price_bits,
                max_price_bits,
            },
        );
    }
    if let Some(pk) = spec.signer {
        push_term(&mut ops, &mut terms, CredOp::CheckSig(pk));
    }
    if let Some((k, keys)) = &spec.threshold_signers {
        push_term(
            &mut ops,
            &mut terms,
            CredOp::CheckThreshold {
                k: *k,
                keys: keys.clone(),
            },
        );
    }
    if terms == 0 {
        return Err(invalid_input(
            "Stage2CovenantSpec must enable at least one covenant or signature predicate",
        ));
    }
    let script = CredScript { ops };
    let cost = analyze_script(&script)
        .map_err(|e| invalid_input(format!("invalid Stage-2 CredScript covenant: {e}")))?;
    let hash = script.script_hash();
    Ok((script, hash, cost))
}

// ============================================================================================== //
// 9. Hard-Turnstile Extension Rollups (`tags 116 & 117`, `LO-13`)                                //
// ============================================================================================== //

/// Maximum 2D Cauchy RS [`Da2DCellSample`]s carried in a single
/// [`NodeRpcRequest::SubmitExtensionBatchWithDa`] (`tag 117`), matching `xcr-ledger-executor`.
pub const MAX_EXTENSION_DA_SAMPLES_PER_RPC: usize = 128;

/// Maximum Merkle inclusion proof depth per [`Da2DCellSample`] axis (`2^16 = 65,536`).
pub const MAX_EXTENSION_DA_SAMPLE_PROOF_DEPTH: usize = 16;

/// Encodes a slice of 2D Cauchy RS [`Da2DCellSample`]s into the canonical wire layout expected by
/// `NodeRpcRequest::SubmitExtensionBatchWithDa` (`tag 117`), delegating 100% to `xcr-protocol`
/// (`xcr_state_transition::consensus_dispatch::encode_da_2d_cell_samples`, `DA-C1-4`).
pub fn encode_da_2d_cell_samples_wire(samples: &[Da2DCellSample]) -> io::Result<Vec<u8>> {
    if samples.len() > MAX_EXTENSION_DA_SAMPLES_PER_RPC {
        return Err(invalid_input(format!(
            "DA sample count {} exceeds MAX_EXTENSION_DA_SAMPLES_PER_RPC ({MAX_EXTENSION_DA_SAMPLES_PER_RPC})",
            samples.len()
        )));
    }
    let out = encode_da_2d_cell_samples(samples).ok_or_else(|| {
        invalid_input("DA cell sample payload or Merkle proof depth exceeds protocol limits")
    })?;
    if out.len() > MAX_EXTENSION_DA_SAMPLES_WIRE_BYTES {
        return Err(invalid_input(format!(
            "encoded DA samples ({} B) exceed MAX_EXTENSION_DA_SAMPLES_WIRE_BYTES ({MAX_EXTENSION_DA_SAMPLES_WIRE_BYTES})",
            out.len()
        )));
    }
    Ok(out)
}

/// Decodes a canonical [`Da2DCellSample`] list produced by [`encode_da_2d_cell_samples_wire`] via
/// `xcr-protocol` (`xcr_state_transition::consensus_dispatch::decode_da_2d_cell_samples`,
/// `DA-C1-4`).
#[must_use]
pub fn decode_da_2d_cell_samples_wire(bytes: &[u8]) -> Option<Vec<Da2DCellSample>> {
    if bytes.len() > MAX_EXTENSION_DA_SAMPLES_WIRE_BYTES {
        return None;
    }
    decode_da_2d_cell_samples(bytes)
}

// ============================================================================================== //
// 10. Cross-Shard Receipt Claims (`ClaimCrossShardReceipt`, tag 115; `DA-C4-09`)                 //
// ============================================================================================== //

/// Builds and locally verifies a [`NodeRpcRequest::ClaimCrossShardReceipt`] (`tag 115`,
/// `DA-C4-09`), checking non-zero `expected_source_outbound_root`, non-zero `receipt.sender`,
/// `receipt.dest_shard == dest_shard`, and Merkle inclusion via
/// [`verify_cross_shard_receipt_proof`] before encoding canonical bytes.
pub fn build_claim_cross_shard_receipt_request(
    dest_shard: u16,
    receipt: &CrossShardReceipt,
    proof: &CrossShardReceiptProof,
    expected_source_outbound_root: Hash32,
) -> io::Result<NodeRpcRequest> {
    if expected_source_outbound_root == Hash32::ZERO {
        return Err(invalid_input(
            "expected_source_outbound_root must be non-zero",
        ));
    }
    if receipt.sender == Address::default() {
        return Err(invalid_input("cross-shard receipt sender must be non-zero"));
    }
    if receipt.dest_shard != dest_shard {
        return Err(invalid_input(format!(
            "cross-shard receipt dest_shard ({}) does not match target dest_shard ({dest_shard})",
            receipt.dest_shard
        )));
    }
    if !verify_cross_shard_receipt_proof(receipt, proof, &expected_source_outbound_root) {
        return Err(invalid_input(
            "cross-shard receipt failed local Merkle inclusion proof against expected_source_outbound_root",
        ));
    }
    let proof_bytes = proof.encode().ok_or_else(|| {
        invalid_input("cross-shard receipt proof depth exceeds MAX_RECEIPT_PROOF_DEPTH")
    })?;
    Ok(NodeRpcRequest::ClaimCrossShardReceipt {
        dest_shard,
        receipt_bytes: receipt.encode(),
        proof_bytes,
        expected_source_outbound_root,
    })
}

/// Verifies and submits a [`NodeRpcRequest::ClaimCrossShardReceipt`] (`tag 115`, `DA-C4-09`) to
/// `node_addr`.
pub fn cli_claim_cross_shard_receipt(
    dest_shard: u16,
    receipt: &CrossShardReceipt,
    proof: &CrossShardReceiptProof,
    expected_source_outbound_root: Hash32,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = build_claim_cross_shard_receipt_request(
        dest_shard,
        receipt,
        proof,
        expected_source_outbound_root,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Decodes raw canonical `(receipt_bytes, proof_bytes)`, verifies Merkle inclusion against
/// `expected_source_outbound_root`, and submits [`NodeRpcRequest::ClaimCrossShardReceipt`]
/// (`tag 115`, `DA-C4-09`) to `node_addr`.
pub fn cli_claim_cross_shard_receipt_bytes(
    dest_shard: u16,
    receipt_bytes: &[u8],
    proof_bytes: &[u8],
    expected_source_outbound_root: Hash32,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let receipt = CrossShardReceipt::decode(receipt_bytes)
        .ok_or_else(|| invalid_input("malformed canonical CrossShardReceipt bytes"))?;
    let proof = CrossShardReceiptProof::decode(proof_bytes)
        .ok_or_else(|| invalid_input("malformed canonical CrossShardReceiptProof bytes"))?;
    cli_claim_cross_shard_receipt(
        dest_shard,
        &receipt,
        &proof,
        expected_source_outbound_root,
        node_addr,
    )
}

/// Builds and signs a [`NodeRpcRequest::RegisterExtensionRollup`] (`tag 116`, `LO-13`) with
/// weight-scaled fees for `account` (supporting rotated `SLH-DSA-256s` / `HybridMlDsa87` /
/// `Hybrid65` keys).
pub fn build_register_extension_rollup_request(
    chain: &ChainDomain,
    account: &mut ActiveAccount,
    entry: &ExtensionRegistryEntry,
    base_fee_bits: u128,
    min_fee: Amount,
) -> io::Result<NodeRpcRequest> {
    if entry.extension_id == Hash32::ZERO {
        return Err(invalid_input("extension_id must be non-zero"));
    }
    if entry.batch_nonce != 0 {
        return Err(invalid_input("initial extension batch_nonce must be 0"));
    }
    if entry.owner != account.address {
        return Err(invalid_input(
            "ExtensionRegistryEntry owner must match active wallet account",
        ));
    }
    if entry.verifier_suite_id != PROOF_SUITE_GOLDILOCKS_SHA3_384_V1
        && entry.verifier_suite_id != PROOF_SUITE_RECURSIVE_STARK
    {
        return Err(invalid_input(format!(
            "unsupported extension verifier_suite_id 0x{:02x}",
            entry.verifier_suite_id
        )));
    }
    let entry_bytes = entry.encode();
    if entry_bytes.len() > MAX_EXTENSION_REGISTRY_ENTRY_WIRE_BYTES {
        return Err(invalid_input(
            "ExtensionRegistryEntry exceeds MAX_EXTENSION_REGISTRY_ENTRY_WIRE_BYTES",
        ));
    }
    let owner_pubkey = account.public_key();
    let (req, _) =
        build_weight_fee_request(base_fee_bits.max(MIN_BASE_FEE_BITS), min_fee, |fee| {
            let digest = register_extension_digest(chain, entry, fee);
            let signature_bytes = account.sign_digest(&digest);
            Ok::<_, io::Error>(NodeRpcRequest::RegisterExtensionRollup {
                entry_bytes: entry_bytes.clone(),
                owner_pubkey,
                fee,
                signature_bytes,
            })
        })?;
    Ok(req)
}

/// Registers a hard-turnstile extension rollup (`NodeRpcRequest::RegisterExtensionRollup`,
/// tag `116`, `LO-13`) using `wallet_path`'s active account.
pub fn cli_register_extension_rollup(
    wallet_path: &WalletFile,
    entry: &ExtensionRegistryEntry,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut account = active_account_from_wallet(wallet_path)?;
    let req = build_register_extension_rollup_request(
        &crate::cli_chain(),
        &mut account,
        entry,
        MIN_BASE_FEE_BITS,
        fee,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Builds and operator-authenticates a [`NodeRpcRequest::SubmitExtensionBatchWithDa`] (`tag 117`,
/// `LO-13`).
///
/// Automatically wraps `submission.proof` inside the canonical `XCREXTA1` operator-authenticated
/// envelope (`encode_authenticated_extension_proof`) signed over
/// `extension_batch_digest_with_da(chain, submission, da)` using `operator`, unless
/// `submission.proof` is already a valid `XCREXTA1` envelope. Verifies `da` and `da_samples`
/// locally against `matrix_k` before encoding so invalid 2D Cauchy RS samples fail closed on the
/// client.
pub fn build_submit_extension_batch_with_da_request(
    chain: &ChainDomain,
    operator: &mut ActiveAccount,
    submission: &ExtensionBatchSubmission,
    da: &ExtensionDaCommitment,
    matrix_k: u16,
    da_samples: &[Da2DCellSample],
) -> io::Result<NodeRpcRequest> {
    if submission.extension_id == Hash32::ZERO {
        return Err(invalid_input("extension_id must be non-zero"));
    }
    if submission.proof.is_empty() {
        return Err(invalid_input(
            "ExtensionBatchSubmission proof must be non-empty",
        ));
    }
    if !da.is_valid() || da.is_empty() {
        return Err(invalid_input(
            "SubmitExtensionBatchWithDa requires a valid non-empty ExtensionDaCommitment",
        ));
    }
    let k = usize::from(matrix_k);
    if k == 0 || k > MAX_DA_2D_K {
        return Err(invalid_input(format!(
            "2D DA matrix_k ({matrix_k}) must be in 1..={MAX_DA_2D_K}"
        )));
    }
    if !verify_extension_da_samples(da, k, da_samples) {
        return Err(invalid_input(
            "2D Cauchy RS DA cell samples failed local verification against ExtensionDaCommitment",
        ));
    }
    let mut authed = submission.clone();
    if authed.proof.starts_with(&EXTENSION_AUTH_PROOF_MAGIC) {
        if decode_authenticated_extension_proof(&authed.proof).is_none() {
            return Err(invalid_input(
                "malformed pre-wrapped XCREXTA1 authenticated extension proof",
            ));
        }
    } else {
        let batch_digest = extension_batch_digest_with_da(chain, &authed, da);
        let op_sig = operator.sign_digest(&batch_digest);
        authed.proof =
            encode_authenticated_extension_proof(&operator.public_key(), &op_sig, &authed.proof)
                .map_err(invalid_input)?;
    }
    let submission_bytes =
        encode_extension_batch_payload(&authed, Some(da)).map_err(invalid_input)?;
    if submission_bytes.len() > MAX_EXTENSION_BATCH_SUBMISSION_WIRE_BYTES {
        return Err(invalid_input(format!(
            "encoded extension batch ({} B) exceeds MAX_EXTENSION_BATCH_SUBMISSION_WIRE_BYTES ({MAX_EXTENSION_BATCH_SUBMISSION_WIRE_BYTES})",
            submission_bytes.len()
        )));
    }
    let da_samples_bytes = encode_da_2d_cell_samples_wire(da_samples)?;
    Ok(NodeRpcRequest::SubmitExtensionBatchWithDa {
        submission_bytes,
        da_commitment_bytes: da.encode(),
        matrix_k: Some(matrix_k),
        da_samples_bytes,
    })
}

/// Submits an operator-authenticated extension-rollup batch with 2D Cauchy RS DA commitment and
/// cell samples (`NodeRpcRequest::SubmitExtensionBatchWithDa`, tag `117`, `LO-13`).
pub fn cli_submit_extension_batch_with_da(
    wallet_path: &WalletFile,
    submission: &ExtensionBatchSubmission,
    da: &ExtensionDaCommitment,
    matrix_k: u16,
    da_samples: &[Da2DCellSample],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut operator = active_account_from_wallet(wallet_path)?;
    let req = build_submit_extension_batch_with_da_request(
        &crate::cli_chain(),
        &mut operator,
        submission,
        da,
        matrix_k,
        da_samples,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::NetworkProfile;
    use xcr_contracts::credscript::{CovenantEvalCtx, CredEvalContext, CredWitnessItem};
    use xcr_contracts::key_rotation::{EscapeKeyKind, escape_keypair_shake256};
    use xcr_crypto::{SignatureScheme, verify_agile_signature_bytes};
    use xcr_sdk::RotatedAccountBinding;
    use xcr_state::archival::DormantArchiveTree;

    fn rotated_slh_account(seed: [u8; 32]) -> ActiveAccount {
        let genesis_addr = xcr_sdk::account_keypair(&seed).address();
        let kp = xcr_sdk::account_keypair_for_scheme(&seed, SignatureScheme::SlhDsa256s).unwrap();
        ActiveAccount {
            address: genesis_addr,
            keypair: kp,
            binding: RotatedAccountBinding {
                account_address: genesis_addr,
                active_scheme: SignatureScheme::SlhDsa256s,
                generation: 2,
            },
        }
    }

    #[test]
    fn stage2_builders_sign_canonically_with_rotated_slh_dsa_256s_and_round_trip() {
        let chain = NetworkProfile::Mainnet.chain_domain();
        let mut alice = rotated_slh_account([0x51; 32]);
        let bob = xcr_sdk::account_keypair(&[0x52; 32]);
        let mut agent_kp = xcr_sdk::account_keypair(&[0x53; 32]);
        let asset_id = Hash32([0xaa; 32]);

        // 1. RootOnly archival revival (`tag 119`) with rotated SLH-DSA-256s key!
        let leaf = ArchivedAccountLeaf {
            address: alice.address,
            public_key: alice.public_key(),
            balance: Amount::from_credits(10).unwrap(),
            nonce: 3,
            daily_limit: Amount::from_credits(100).unwrap(),
            archived_at_epoch: EpochId(120),
            archive_seq: 0,
            aux_commitment: Hash32::ZERO,
        };
        let tree = DormantArchiveTree::build(vec![leaf]);
        let (proved_leaf, proof) = tree.prove(&alice.address).unwrap();
        let rev_req = build_revive_archived_account_request(
            &chain,
            &mut alice,
            tree.root(),
            &proved_leaf,
            &proof,
            Amount::ZERO,
        )
        .unwrap();
        if let NodeRpcRequest::ReviveArchivedAccount {
            archive_root,
            inclusion_proof_bytes,
            auth_signature_bytes,
            ..
        } = rev_req
        {
            assert_eq!(archive_root, tree.root());
            assert_eq!(
                decode_archive_inclusion_proof_wire(&inclusion_proof_bytes),
                Some(proof)
            );
            let digest = archival_revival_signing_digest(&chain, &archive_root, &proved_leaf);
            assert!(
                verify_agile_signature_bytes(
                    &alice.public_key(),
                    digest.as_bytes(),
                    &auth_signature_bytes,
                    None,
                    None,
                )
                .is_ok()
            );
        } else {
            panic!("expected ReviveArchivedAccount");
        }

        // 2. StableSwap liquidity (`tag 103`) & swap (`tag 104`) with weight-scaled fee!
        let liq_req = build_pool_liquidity_with_curve_request(
            &chain,
            &mut alice,
            false,
            asset_id,
            Amount::from_bits(1_000_000),
            1_000_000,
            PoolCurve::StableSwap { amp: 100 },
            MIN_BASE_FEE_BITS,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            [0x11; 16],
        )
        .unwrap();
        if let NodeRpcRequest::PoolLiquidityWithCurve {
            curve_kind,
            stableswap_amp,
            fee,
            signature_bytes,
            tx_id,
            ..
        } = &liq_req
        {
            assert_eq!(*curve_kind, 1);
            assert_eq!(*stableswap_amp, 100);
            assert!(
                fee.bits() >= crate::helpers::weight_scaled_fee(MIN_BASE_FEE_BITS, &liq_req).bits()
            );
            assert!(
                verify_agile_signature_bytes(
                    &alice.public_key(),
                    tx_id.as_bytes(),
                    signature_bytes,
                    None,
                    None,
                )
                .is_ok()
            );
        } else {
            panic!("expected PoolLiquidityWithCurve");
        }

        let swap_req = build_swap_stableswap_request(
            &chain,
            &mut alice,
            asset_id,
            true,
            50_000,
            1,
            MIN_BASE_FEE_BITS,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            [0x12; 16],
        )
        .unwrap();
        if let NodeRpcRequest::SwapStableSwap {
            tx_id,
            fee,
            signature_bytes,
            ..
        } = &swap_req
        {
            assert!(
                fee.bits()
                    >= crate::helpers::weight_scaled_fee(MIN_BASE_FEE_BITS, &swap_req).bits()
            );
            assert!(
                verify_agile_signature_bytes(
                    &alice.public_key(),
                    tx_id.as_bytes(),
                    signature_bytes,
                    None,
                    None,
                )
                .is_ok()
            );
        } else {
            panic!("expected SwapStableSwap");
        }

        // 3. BatchAuction commit (`tag 105`), reveal (`tag 106`), and signed clear (`tag 107`)
        let order = BatchAuctionOrder {
            order_id: Hash32([0x33; 32]),
            owner: alice.address,
            is_bid: true,
            limit_price_bits: 10_000,
            units: 25,
            fee_bits: MIN_BASE_FEE_BITS,
        };
        let commit = build_batch_auction_commit_request(
            &chain,
            &mut alice,
            asset_id,
            7,
            &order,
            [0x77; 32],
            MIN_BASE_FEE_BITS,
            Amount::ZERO,
        )
        .unwrap();
        assert_eq!(
            commit.order_bytes,
            encode_batch_auction_order_wire(&order).to_vec()
        );
        if let NodeRpcRequest::SubmitBatchAuctionCommit {
            commit_id,
            owner,
            owner_pubkey,
            asset_id: req_asset,
            commit_wave,
            ciphertext_hash,
            bond_fee,
            signature_bytes,
        } = &commit.request
        {
            assert!(bond_fee.bits() >= MIN_COMMIT_REVEAL_BOND_BITS);
            let expected_id = batch_auction_commit_id(
                &chain,
                owner,
                req_asset,
                *commit_wave,
                ciphertext_hash,
                *bond_fee,
            );
            assert_eq!(*commit_id, expected_id);
            assert_eq!(commit.commit_id, expected_id);
            assert!(
                verify_agile_signature_bytes(
                    owner_pubkey,
                    commit_id.as_bytes(),
                    signature_bytes,
                    None,
                    None,
                )
                .is_ok()
            );
        } else {
            panic!("expected SubmitBatchAuctionCommit");
        }
        let auction_id = Hash32([0x44; 32]);
        let reveal_req = build_reveal_batch_auction_order_request(
            commit.commit_id,
            asset_id,
            auction_id,
            8,
            commit.order_bytes.clone(),
            commit.salt,
        )
        .unwrap();
        assert!(matches!(
            reveal_req,
            NodeRpcRequest::RevealBatchAuctionOrder { commit_id, reveal_wave: 8, .. }
            if commit_id == commit.commit_id
        ));
        let signed_order =
            build_signed_batch_auction_order(&chain, &mut alice, &asset_id, &auction_id, &order)
                .unwrap();
        let clear_req = build_clear_batch_auction_request(
            asset_id,
            auction_id,
            std::slice::from_ref(&signed_order),
        )
        .unwrap();
        if let NodeRpcRequest::ClearBatchAuction { orders, .. } = clear_req {
            assert_eq!(orders.len(), 1);
            assert_ne!(
                orders[0].len(),
                xcr_wire_protocol::rpc::BATCH_AUCTION_ORDER_WIRE_BYTES
            );
            assert_eq!(
                decode_signed_batch_auction_order(&orders[0]).as_ref(),
                Some(&signed_order)
            );
        } else {
            panic!("expected ClearBatchAuction");
        }

        // 4. AtomicOpBundle (`tag 108`)
        let bundle_req = build_atomic_op_bundle_request(
            &chain,
            &mut alice,
            1,
            500,
            100_000,
            vec![AtomicBundleOp {
                opcode: xcr_contracts::consensus_tx::opcodes::OP_TOKENS,
                payload: vec![1, 2, 3],
            }],
        )
        .unwrap();
        assert!(matches!(
            bundle_req,
            NodeRpcRequest::SubmitAtomicOpBundle {
                sender_pubkey,
                ref signature_bytes,
                ..
            } if sender_pubkey.scheme() == SignatureScheme::SlhDsa256s && signature_bytes.len() > 20_000
        ));

        // 5. AgentQuotaPolicy (`tag 109` + `tag 110`) with non-zero explicit salt (`RB1-MED-02`)
        let policy = AgentQuotaPolicy {
            agent_key: agent_kp.public_key(),
            max_bits_per_epoch: 500_000,
            max_bits_per_tx: 250_000,
            allowed_recipients: vec![bob.address()],
            revoked_by_owner: false,
            expiry_epoch: Some(1_000),
        };
        let reg_salt = [0x17u8; 16];
        let upsert_req = build_upsert_agent_quota_policy_request(
            &chain,
            &mut alice,
            &policy,
            MIN_BASE_FEE_BITS,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            reg_salt,
        )
        .unwrap();
        if let NodeRpcRequest::UpsertAgentQuotaPolicy {
            tx_id,
            owner,
            owner_pubkey,
            policy_bytes,
            fee,
            signature_bytes,
        } = &upsert_req
        {
            assert_eq!(*owner, alice.address);
            let (decoded_pol, decoded_salt) =
                decode_salted_agent_quota_policy_wire(policy_bytes).unwrap();
            assert_eq!(decoded_pol, policy);
            assert_eq!(decoded_salt, Some(reg_salt));
            assert_eq!(
                *tx_id,
                agent_quota_policy_register_digest(&chain, owner, &policy, *fee, &reg_salt)
            );
            assert!(
                verify_agile_signature_bytes(
                    owner_pubkey,
                    tx_id.as_bytes(),
                    signature_bytes,
                    None,
                    None,
                )
                .is_ok()
            );
        } else {
            panic!("expected UpsertAgentQuotaPolicy");
        }
        let spend_req = build_execute_agent_quota_spend_request(
            &chain,
            alice.address,
            &mut agent_kp,
            bob.address(),
            Amount::from_bits(100_000),
            42,
            MIN_BASE_FEE_BITS,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            [0x19; 16],
        )
        .unwrap();
        assert!(matches!(
            spend_req,
            NodeRpcRequest::ExecuteAgentQuotaSpend { epoch: 42, .. }
        ));

        // 6. DtnOfflineVoucher (`tag 111`) signed with rotated SLH-DSA-256s key!
        let voucher = build_signed_dtn_offline_voucher(
            &chain,
            &mut alice,
            bob.address(),
            Amount::from_credits(2).unwrap(),
            10,
            200,
            4,
            Hash32([0x88; 32]),
        )
        .unwrap();
        // Stateless `NotRotated` check rejects rotated SLH-DSA-256s key, while ledger-aware
        // `verify_in` with Alice's active rotated key record accepts it!
        assert!(!voucher.verify(&chain));
        struct OneRotated(Address, PublicKey);
        impl xcr_contracts::key_rotation::AccountKeys for OneRotated {
            fn key_record(
                &self,
                account: &Address,
            ) -> Option<xcr_contracts::key_rotation::KeyRecord> {
                (*account == self.0).then_some(xcr_contracts::key_rotation::KeyRecord {
                    generation: 1,
                    active_pubkey: self.1,
                    escape_root: None,
                    escape_signed_only: false,
                })
            }
        }
        assert!(voucher.verify_in(&OneRotated(alice.address, alice.public_key()), &chain));

        // 7. MultisigEscapePolicy (`tags 113 & 114`) with mandatory `S1-01` FORS `XCRPOP01` PoP!
        let m0 = xcr_sdk::account_keypair(&[0x61; 32]);
        let m1 = xcr_sdk::account_keypair(&[0x62; 32]);
        let msig = MultisigPolicy::new(2, vec![m0.public_key(), m1.public_key()]).unwrap();
        let msig_pk = msig.account_public_key();
        let msig_addr = msig_pk.to_address();
        let mut esc_fors = escape_keypair_shake256(&[0x63; 32]);
        let mut esc_slh = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x64; 32]);
        let esc_pol = MultisigEscapePolicy::new(
            msig_addr,
            2,
            vec![
                EscapeKeyKind::ForsShake256Root(esc_fors.public_key().root),
                EscapeKeyKind::SlhDsa256sKey(esc_slh.public_key().merkle_root),
            ],
            false,
        )
        .unwrap();
        // Missing FORS PoP MUST fail closed locally (`S1-01`).
        let mut signers = [m0, m1];
        assert!(
            build_register_multisig_escape_policy_request(
                &chain,
                &msig,
                &mut signers,
                &esc_pol,
                MIN_BASE_FEE_BITS,
                Amount::from_bits(MIN_BASE_FEE_BITS),
            )
            .is_err()
        );
        // Sign valid per-member FORS PoP and register with canonical `XCRPOP01` envelope!
        let fors_idx = esc_pol
            .escape_keys
            .iter()
            .position(|k| matches!(k, EscapeKeyKind::ForsShake256Root(_)))
            .unwrap() as u8;
        let slh_idx = esc_pol
            .escape_keys
            .iter()
            .position(|k| matches!(k, EscapeKeyKind::SlhDsa256sKey(_)))
            .unwrap() as u8;
        let pop_digest = xcr_contracts::key_rotation::escape_root_pop_digest(
            &chain,
            &msig_addr,
            &esc_fors.public_key().root,
        );
        let fors_pop_sig = esc_fors
            .sign(pop_digest.as_bytes())
            .unwrap()
            .to_versioned_bytes(xcr_crypto::ForsHashSuite::Shake256V2);
        let member_pops = vec![MultisigEscapeMemberPop {
            member_index: fors_idx,
            pop_sig_bytes: fors_pop_sig,
        }];
        let reg_msig_req = build_register_multisig_escape_policy_with_pops_request(
            &chain,
            &msig,
            &mut signers,
            &esc_pol,
            &member_pops,
            MIN_BASE_FEE_BITS,
            Amount::from_bits(MIN_BASE_FEE_BITS),
        )
        .unwrap();
        if let NodeRpcRequest::RegisterMultisigEscapePolicy {
            account,
            presented_pubkey,
            fee,
            ref multisig_sig_bytes,
            ..
        } = reg_msig_req
        {
            assert_eq!(account, msig_addr);
            assert!(
                xcr_contracts::key_rotation::check_multisig_escape_registration_with_pop_envelope(
                    &chain,
                    &account,
                    None,
                    &presented_pubkey,
                    &esc_pol,
                    fee,
                    multisig_sig_bytes,
                )
                .is_ok(),
                "S1-01 XCRPOP01 multisig escape registration must verify end-to-end"
            );
        } else {
            panic!("expected RegisterMultisigEscapePolicy");
        }

        let mut repl = Keypair::from_seed(SignatureScheme::SlhDsa256s, [0x65; 32]);
        let rot_digest = KeyRotationCert::signing_digest(
            &chain,
            &msig_addr,
            1,
            &msig_pk,
            &repl.public_key(),
            EpochId(50),
        );
        let shares = vec![
            MultisigEscapeShare::SlhDsa {
                index: slh_idx,
                signature: esc_slh.sign(rot_digest.as_bytes()),
            },
            MultisigEscapeShare::Fors {
                index: fors_idx,
                escape_pubkey: esc_fors.public_key(),
                escape_sig: esc_fors.sign(rot_digest.as_bytes()).unwrap(),
            },
        ];
        let rot_req = build_rotate_multisig_with_escape_request(
            &chain,
            msig_addr,
            msig_pk,
            &mut repl,
            1,
            EpochId(50),
            &esc_pol,
            &shares,
        )
        .unwrap();
        if let NodeRpcRequest::RotateMultisigWithEscape {
            escape_shares_bytes,
            ..
        } = rot_req
        {
            let decoded = decode_multisig_escape_shares_wire(&escape_shares_bytes).unwrap();
            assert_eq!(decoded.len(), 2);
            assert!(decoded[0].index() < decoded[1].index());
        } else {
            panic!("expected RotateMultisigWithEscape");
        }

        // 8. CredScript Stage-2 bounded covenant (`CheckRecipient + CheckMinAmount + CheckLockEpochs + CheckOraclePrice + CheckSig`)
        let (cov_script, _cov_hash, cov_cost) = build_stage2_covenant_script(&Stage2CovenantSpec {
            recipient: Some(bob.address()),
            min_amount_bits: Some(1_000),
            unlock_epoch: Some(100),
            oracle_price_band_bits: Some((900, 1_100)),
            signer: Some(alice.public_key()),
            threshold_signers: None,
        })
        .unwrap();
        assert!(cov_cost.cost > 0 && cov_cost.sigops == 1);
        let spend_digest = Hash32([0xdd; 32]);
        let witness = vec![CredWitnessItem::SignatureBytes(
            alice.sign_digest(&spend_digest),
        )];
        let good_ctx = CovenantEvalCtx {
            recipient: bob.address(),
            amount_bits: 2_500,
            current_epoch: 105,
            oracle_price_bits: Some(1_000),
        };
        let eval_ctx = CredEvalContext {
            spend_digest,
            now_unix: 0,
            primary_recipient: bob.address(),
        };
        assert!(cov_script.evaluate_with_covenant(&witness, &eval_ctx, &good_ctx));
        let bad_price_ctx = CovenantEvalCtx {
            oracle_price_bits: Some(1_500),
            ..good_ctx
        };
        assert!(!cov_script.evaluate_with_covenant(&witness, &eval_ctx, &bad_price_ctx));
    }

    #[test]
    fn stage2_wallet_executor_parity_commit_id_signed_clear_and_salted_agent_quota() {
        use xcr_consensus::RuleSchedule;
        use xcr_primitives::AccountState;
        use xcr_state::{LedgerState, StoredToken, WalRecord};
        use xcr_state_transition::orders::execute_signed_batch_auction_clear;
        use xcr_state_transition::restricted_keys::{
            register_agent_quota_policy, revoke_agent_quota_policy,
        };
        use xcr_state_transition::{Ctx, Outcome, Reply};

        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let rules = *RuleSchedule::for_network(NetworkProfile::LocalDevnet).rules_at(EpochId(0));
        let ctx = Ctx::new(&rules, 1_900_000_000);

        // Genesis Hybrid65 buyer & seller + rotated SLH-DSA-256s owner to verify both key paths.
        let alice_kp = xcr_sdk::account_keypair(&[0x91; 32]);
        let mut alice = ActiveAccount {
            address: alice_kp.address(),
            keypair: alice_kp,
            binding: RotatedAccountBinding::from_key_record(
                xcr_sdk::account_keypair(&[0x91; 32]).address(),
                None,
            ),
        };
        let bob_kp = xcr_sdk::account_keypair(&[0x92; 32]);
        let mut bob = ActiveAccount {
            address: bob_kp.address(),
            keypair: bob_kp,
            binding: RotatedAccountBinding::from_key_record(
                xcr_sdk::account_keypair(&[0x92; 32]).address(),
                None,
            ),
        };
        let mut rotated_owner = rotated_slh_account([0x93; 32]);
        let agent = xcr_sdk::account_keypair(&[0x94; 32]);
        let asset_id = Hash32([0xA1; 32]);
        let auction_id = Hash32([0xA2; 32]);

        // --- 1. RB1-CRIT-03: Canonical chain-bound `batch_auction_commit_id` & reveal parity ---
        let bid = BatchAuctionOrder {
            order_id: Hash32([0xB1; 32]),
            owner: alice.address,
            is_bid: true,
            limit_price_bits: 2_000,
            units: 50,
            fee_bits: MIN_BASE_FEE_BITS,
        };
        let ask = BatchAuctionOrder {
            order_id: Hash32([0xB2; 32]),
            owner: bob.address,
            is_bid: false,
            limit_price_bits: 1_500,
            units: 50,
            fee_bits: MIN_BASE_FEE_BITS,
        };
        let commit_salt = [0x5A; 32];
        let built = build_batch_auction_commit_request(
            &chain,
            &mut alice,
            asset_id,
            40,
            &bid,
            commit_salt,
            MIN_BASE_FEE_BITS,
            Amount::ZERO,
        )
        .unwrap();
        let (req_commit_id, req_bond_fee, req_ct_hash, req_sig) = match &built.request {
            NodeRpcRequest::SubmitBatchAuctionCommit {
                commit_id,
                bond_fee,
                ciphertext_hash,
                signature_bytes,
                ..
            } => (*commit_id, *bond_fee, *ciphertext_hash, signature_bytes),
            other => panic!("unexpected commit request: {other:?}"),
        };
        let canonical_id = xcr_crypto::chain_domain_hash(
            "XCR.DEX.AUCTION_COMMIT.V1",
            &chain,
            &[
                alice.address.as_bytes(),
                asset_id.as_bytes(),
                &40u64.to_le_bytes(),
                req_ct_hash.as_bytes(),
                &req_bond_fee.bits().to_le_bytes(),
            ],
        );
        assert_eq!(built.commit_id, canonical_id);
        assert_eq!(req_commit_id, canonical_id);
        assert_eq!(
            batch_auction_reveal_nullifier(&chain, &canonical_id),
            xcr_contracts::order_book::batch_auction_reveal_nullifier(&chain, &canonical_id)
        );
        // Changing `bond_fee` or `chain` MUST change `commit_id` (prevents MITM bond inflation).
        assert_ne!(
            batch_auction_commit_id(
                &chain,
                &alice.address,
                &asset_id,
                40,
                &req_ct_hash,
                Amount::from_bits(req_bond_fee.bits() + 1),
            ),
            canonical_id
        );
        assert_ne!(
            batch_auction_commit_id(
                &NetworkProfile::Mainnet.chain_domain(),
                &alice.address,
                &asset_id,
                40,
                &req_ct_hash,
                req_bond_fee,
            ),
            canonical_id
        );
        assert!(
            verify_agile_signature_bytes(
                &alice.public_key(),
                req_commit_id.as_bytes(),
                req_sig,
                None,
                None,
            )
            .is_ok()
        );
        assert_eq!(
            compute_commit_ciphertext_hash(&commit_salt, &built.order_bytes),
            req_ct_hash
        );
        assert_eq!(
            decode_batch_auction_order_wire(&built.order_bytes),
            Some(bid)
        );
        // Reveal builder rejects zero commit_id or truncated order_bytes.
        assert!(
            build_reveal_batch_auction_order_request(
                Hash32::ZERO,
                asset_id,
                auction_id,
                41,
                built.order_bytes.clone(),
                commit_salt,
            )
            .is_err()
        );
        assert!(
            build_reveal_batch_auction_order_request(
                built.commit_id,
                asset_id,
                auction_id,
                41,
                vec![0u8; 10],
                commit_salt,
            )
            .is_err()
        );

        // --- 2. RB1-CRIT-01: SignedBatchAuctionOrder wire parity & state-transition clear ---
        let signed_bid =
            build_signed_batch_auction_order(&chain, &mut alice, &asset_id, &auction_id, &bid)
                .unwrap();
        let signed_ask =
            build_signed_batch_auction_order(&chain, &mut bob, &asset_id, &auction_id, &ask)
                .unwrap();
        let clear_req = build_clear_batch_auction_request(
            asset_id,
            auction_id,
            &[signed_bid.clone(), signed_ask.clone()],
        )
        .unwrap();
        let raw_orders = match clear_req {
            NodeRpcRequest::ClearBatchAuction { orders, .. } => orders,
            other => panic!("unexpected clear request: {other:?}"),
        };
        assert_eq!(raw_orders.len(), 2);
        let decoded_orders: Vec<SignedBatchAuctionOrder> = raw_orders
            .iter()
            .map(|raw| {
                // Verify exact byte header layout matches protocol's `decode_signed_batch_auction_order`.
                assert!(
                    raw.len() > xcr_wire_protocol::rpc::BATCH_AUCTION_ORDER_WIRE_BYTES + 1 + 32 + 4
                );
                decode_signed_batch_auction_order(raw).unwrap()
            })
            .collect();
        assert_eq!(decoded_orders, vec![signed_bid.clone(), signed_ask.clone()]);

        // Raw 113-byte unsigned order, empty sig, bad scheme, trailing byte MUST fail closed!
        let unsigned_113 = encode_batch_auction_order_wire(&bid);
        assert!(decode_signed_batch_auction_order(&unsigned_113).is_none());
        let mut with_trailing = raw_orders[0].clone();
        with_trailing.push(0x00);
        assert!(decode_signed_batch_auction_order(&with_trailing).is_none());
        let mut zero_sig = signed_bid.clone();
        zero_sig.signature_bytes.clear();
        assert!(encode_signed_batch_auction_order(&zero_sig).is_none());
        assert!(build_clear_batch_auction_request(asset_id, auction_id, &[zero_sig]).is_err());

        // Execute decoded signed orders directly via `execute_signed_batch_auction_clear`!
        let mut state = LedgerState::new();
        let fund = Amount::from_credits(100).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: alice.address,
                public_key: alice.public_key(),
                state: AccountState::new(fund, fund),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: bob.address,
                public_key: bob.public_key(),
                state: AccountState::new(fund, fund),
            },
            true,
        );
        state.tokens.insert(
            asset_id,
            StoredToken {
                asset_id,
                issuer: bob.address,
                ticker: "CRX".to_owned(),
                total_supply: 1_000,
                decimals: 0,
            },
        );
        state.asset_balances.insert((bob.address, asset_id), 1_000);
        let clear_outcome = execute_signed_batch_auction_clear(
            &chain,
            &asset_id,
            auction_id,
            &decoded_orders,
            &state,
            &ctx,
        );
        match clear_outcome {
            Outcome::Write(ch) => {
                assert!(matches!(ch.reply, Reply::Receipt { .. }));
                for rec in ch.records {
                    state.apply_in_memory(rec, true);
                }
            }
            other => panic!("expected signed batch auction clear to succeed, got {other:?}"),
        }
        assert_eq!(
            state.asset_balances.get(&(alice.address, asset_id)),
            Some(&50)
        );
        assert_eq!(
            state.asset_balances.get(&(bob.address, asset_id)),
            Some(&950)
        );

        // --- 3. RB1-MED-02: Salted AgentQuotaPolicy register/revoke/re-register/re-revoke ---
        // Zero salt MUST fail closed on encode AND decode!
        let quota_pol = AgentQuotaPolicy {
            agent_key: agent.public_key(),
            max_bits_per_epoch: 1_000_000,
            max_bits_per_tx: 500_000,
            allowed_recipients: vec![bob.address],
            revoked_by_owner: false,
            expiry_epoch: None,
        };
        assert!(encode_salted_agent_quota_policy_wire(&quota_pol, &[0u8; 16]).is_err());
        let mut zero_salted = quota_pol.encode().unwrap();
        zero_salted.extend_from_slice(&[0u8; 16]);
        assert!(decode_salted_agent_quota_policy_wire(&zero_salted).is_none());
        // Plain unsalted payload decodes with `salt == None` (executor backward compatibility).
        assert_eq!(
            decode_salted_agent_quota_policy_wire(&quota_pol.encode().unwrap()),
            Some((quota_pol.clone(), None))
        );
        assert!(
            build_upsert_agent_quota_policy_request(
                &chain,
                &mut alice,
                &quota_pol,
                MIN_BASE_FEE_BITS,
                Amount::from_bits(MIN_BASE_FEE_BITS),
                [0u8; 16],
            )
            .is_err()
        );

        // Register rotated `SLH-DSA-256s` owner in `state` to prove rotated-key salted revoke too!
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: rotated_owner.address,
                public_key: rotated_owner.public_key(),
                state: AccountState::new(fund, fund),
            },
            true,
        );
        state.key_records.insert(
            rotated_owner.address,
            xcr_contracts::key_rotation::KeyRecord {
                generation: 2,
                active_pubkey: rotated_owner.public_key(),
                escape_root: None,
                escape_signed_only: false,
            },
        );

        let mut seen_tx_ids = BTreeSet::new();
        for salt_seed in [0x11u8, 0x22u8] {
            let reg_salt = [salt_seed; 16];
            let reg_req = build_upsert_agent_quota_policy_request(
                &chain,
                &mut rotated_owner,
                &quota_pol,
                MIN_BASE_FEE_BITS,
                Amount::from_bits(MIN_BASE_FEE_BITS),
                reg_salt,
            )
            .unwrap();
            let NodeRpcRequest::UpsertAgentQuotaPolicy {
                tx_id,
                owner,
                owner_pubkey,
                policy_bytes,
                fee,
                signature_bytes,
            } = reg_req
            else {
                panic!("expected UpsertAgentQuotaPolicy");
            };
            assert!(seen_tx_ids.insert(tx_id), "register tx_id must be unique");
            let (dec_pol, dec_salt) = decode_salted_agent_quota_policy_wire(&policy_bytes).unwrap();
            let used_salt = dec_salt.expect("wallet MUST emit explicit non-zero salt");
            assert_eq!(used_salt, reg_salt);
            assert_eq!(
                tx_id,
                agent_quota_policy_register_digest(&chain, &owner, &dec_pol, fee, &used_salt)
            );
            let reg_out = register_agent_quota_policy(
                &chain,
                &owner,
                &owner_pubkey,
                dec_pol,
                fee,
                &used_salt,
                &signature_bytes,
                &state,
                &ctx,
            );
            match reg_out {
                Outcome::Write(ch) => {
                    assert!(matches!(ch.reply, Reply::Receipt { .. }));
                    for rec in ch.records {
                        state.apply_in_memory(rec, true);
                    }
                }
                other => panic!("register round {salt_seed} failed: {other:?}"),
            }
            assert!(
                !state
                    .agent_quota_policy(&owner, &agent.address())
                    .unwrap()
                    .revoked_by_owner
            );

            // Revoke at the EXACT SAME standard fee using `build_revoke_agent_quota_policy_request`!
            let rev_salt = [salt_seed.wrapping_add(0x80); 16];
            let rev_req = build_revoke_agent_quota_policy_request(
                &chain,
                &mut rotated_owner,
                agent.public_key(),
                MIN_BASE_FEE_BITS,
                Amount::from_bits(MIN_BASE_FEE_BITS),
                rev_salt,
            )
            .unwrap();
            let NodeRpcRequest::UpsertAgentQuotaPolicy {
                tx_id: rev_tx_id,
                owner: rev_owner,
                owner_pubkey: rev_pk,
                policy_bytes: rev_bytes,
                fee: rev_fee,
                signature_bytes: rev_sig,
            } = rev_req
            else {
                panic!("expected revoke UpsertAgentQuotaPolicy");
            };
            assert!(
                seen_tx_ids.insert(rev_tx_id),
                "re-revoke tx_id at same standard fee MUST be unique (RB1-MED-02)"
            );
            let (dec_rev_pol, dec_rev_salt) =
                decode_salted_agent_quota_policy_wire(&rev_bytes).unwrap();
            assert!(dec_rev_pol.revoked_by_owner);
            let used_rev_salt =
                dec_rev_salt.expect("wallet revoke MUST emit explicit non-zero salt");
            assert_eq!(used_rev_salt, rev_salt);
            assert_eq!(
                rev_tx_id,
                agent_quota_policy_revoke_digest(
                    &chain,
                    &rev_owner,
                    &agent.address(),
                    rev_fee,
                    &used_rev_salt,
                )
            );
            let rev_out = revoke_agent_quota_policy(
                &chain,
                &rev_owner,
                &rev_pk,
                &agent.address(),
                rev_fee,
                &used_rev_salt,
                &rev_sig,
                &state,
                &ctx,
            );
            match rev_out {
                Outcome::Write(ch) => {
                    assert!(matches!(ch.reply, Reply::Receipt { .. }));
                    for rec in ch.records {
                        state.apply_in_memory(rec, true);
                    }
                }
                other => panic!("revoke round {salt_seed} failed: {other:?}"),
            }
            assert!(
                state
                    .agent_quota_policy(&rev_owner, &agent.address())
                    .unwrap()
                    .revoked_by_owner
            );
        }
        assert_eq!(seen_tx_ids.len(), 4);
    }

    #[test]
    fn ra2_crit04_pool_liquidity_with_curve_uses_u128_and_authenticates_curve_params() {
        let chain = NetworkProfile::Mainnet.chain_domain();
        let mut alice = rotated_slh_account([0x61; 32]);
        let asset_id = Hash32([0x62; 32]);
        let wide_shares: u128 = (u64::MAX as u128) + 987_654_321;

        let req_a = build_pool_liquidity_with_curve_request(
            &chain,
            &mut alice,
            true,
            asset_id,
            Amount::from_bits(5_000_000),
            wide_shares,
            PoolCurve::StableSwap { amp: 100 },
            MIN_BASE_FEE_BITS,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            [0x44; 16],
        )
        .unwrap();
        let req_b = build_pool_liquidity_with_curve_request(
            &chain,
            &mut alice,
            true,
            asset_id,
            Amount::from_bits(5_000_000),
            wide_shares,
            PoolCurve::StableSwap { amp: 200 },
            MIN_BASE_FEE_BITS,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            [0x44; 16],
        )
        .unwrap();

        let (
            NodeRpcRequest::PoolLiquidityWithCurve {
                tx_id: tx_a,
                asset_units_or_lp_shares: shares_a,
                curve_kind: ck_a,
                stableswap_amp: amp_a,
                fee: fee_a,
                signature_bytes: sig_a,
                ..
            },
            NodeRpcRequest::PoolLiquidityWithCurve {
                tx_id: tx_b,
                stableswap_amp: amp_b,
                ..
            },
        ) = (&req_a, &req_b)
        else {
            panic!("expected PoolLiquidityWithCurve");
        };
        assert_eq!(*shares_a, wide_shares);
        assert_eq!(*ck_a, 1);
        assert_eq!(*amp_a, 100);
        assert_eq!(*amp_b, 200);
        assert_ne!(
            tx_a, tx_b,
            "RA2-CRIT-04: changing StableSwap amp MUST change signed tx_id"
        );
        let expected_a = pool_liquidity_with_curve_digest_u128(
            &chain,
            true,
            &alice.address,
            &asset_id,
            Amount::from_bits(5_000_000),
            wide_shares,
            1,
            100,
            *fee_a,
            &[0x44; 16],
        );
        assert_eq!(*tx_a, expected_a);
        assert!(
            verify_agile_signature_bytes(&alice.public_key(), tx_a.as_bytes(), sig_a, None, None)
                .is_ok()
        );
    }

    #[test]
    fn lo13_register_extension_and_submit_batch_with_da_pass_state_transition_end_to_end() {
        use xcr_consensus::RuleSchedule;
        use xcr_contracts::key_rotation::KeyRecord;
        use xcr_primitives::AccountState;
        use xcr_state::{LedgerState, WalRecord};
        use xcr_state_transition::extension_rollup::{
            decode_extension_batch_payload, register_extension,
            submit_extension_batch_with_da_and_verifier,
        };
        use xcr_state_transition::{Ctx, Outcome, Reply};
        use xcr_wire_protocol::shred::Da2DMatrix;

        let chain = NetworkProfile::Mainnet.chain_domain();
        let mut op = rotated_slh_account([0x71; 32]);
        let recipient_kp = xcr_sdk::account_keypair(&[0x72; 32]);
        let recipient = recipient_kp.address();
        let mut state = LedgerState::default();
        let rich = Amount::from_credits(500).unwrap();
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: op.address,
                public_key: op.public_key(),
                state: AccountState::new(rich, rich),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: recipient,
                public_key: recipient_kp.public_key(),
                state: AccountState::new(Amount::ZERO, rich),
            },
            true,
        );
        state.apply_in_memory(
            WalRecord::SetKeyRecord {
                tx_id: None,
                address: op.address,
                record: KeyRecord {
                    generation: 2,
                    active_pubkey: op.public_key(),
                    escape_root: None,
                    escape_signed_only: false,
                },
                fee_burned: Amount::ZERO,
                account_updates: Vec::new(),
            },
            true,
        );
        let rules = *RuleSchedule::for_network(NetworkProfile::Mainnet).rules_at(EpochId(10));
        let ctx = Ctx::new(&rules, 1_850_000_000);

        // 1. Register extension rollup (tag 116) with rotated SLH-DSA-256s operator key!
        let ext_id = Hash32([0xE1; 32]);
        let genesis_root = Hash32([0x10; 32]);
        let entry = ExtensionRegistryEntry::new(
            ext_id,
            PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            genesis_root,
            op.address,
            Amount::from_credits(25).unwrap(),
        );
        let reg_req = build_register_extension_rollup_request(
            &chain,
            &mut op,
            &entry,
            MIN_BASE_FEE_BITS,
            Amount::from_bits(MIN_BASE_FEE_BITS),
        )
        .unwrap();
        let NodeRpcRequest::RegisterExtensionRollup {
            entry_bytes,
            owner_pubkey,
            fee,
            signature_bytes,
        } = reg_req
        else {
            panic!("expected RegisterExtensionRollup");
        };
        let dec_entry = ExtensionRegistryEntry::decode(&entry_bytes).unwrap();
        assert_eq!(dec_entry, entry);
        let Outcome::Write(reg_ch) = register_extension(
            &chain,
            dec_entry,
            &owner_pubkey,
            &signature_bytes,
            fee,
            &state,
            &ctx,
        ) else {
            panic!("register_extension with rotated SLH-DSA-256s key must succeed");
        };
        assert!(matches!(reg_ch.reply, Reply::Receipt { .. }));
        for rec in reg_ch.records {
            state.apply_in_memory(rec, true);
        }

        // Lock native XCR into the extension turnstile so withdrawal passes conservation.
        state.apply_in_memory(
            WalRecord::SetExtensionLocked {
                extension_id: ext_id,
                asset_id: Hash32::ZERO,
                amount: Amount::from_credits(10).unwrap(),
            },
            true,
        );

        // 2. Build real 2D Cauchy RS DA matrix + samples and submit batch (tag 117)!
        let k = 2usize;
        let matrix = Da2DMatrix::encode(b"credits-extension-rollup-batch-1-data", k, 16).unwrap();
        let da = ExtensionDaCommitment {
            blob_commitment: Hash32::from_bytes(matrix.commitment),
            shred_count: (4 * k * k) as u16,
        };
        let samples = vec![
            matrix.sample(0, 0).unwrap(),
            matrix.sample(1, 2).unwrap(),
            matrix.sample(3, 3).unwrap(),
        ];
        let raw_stark_bytes = vec![0xABu8; 64];
        let submission = ExtensionBatchSubmission {
            extension_id: ext_id,
            batch_nonce: 1,
            prev_state_root: genesis_root,
            new_state_root: Hash32([0x20; 32]),
            withdrawals: vec![(recipient, Hash32::ZERO, Amount::from_credits(3).unwrap())],
            proof_suite_id: PROOF_SUITE_GOLDILOCKS_SHA3_384_V1,
            proof: raw_stark_bytes.clone(),
        };

        // Tampered DA sample MUST be rejected locally by the wallet builder!
        let mut tampered_samples = samples.clone();
        tampered_samples[0].cell[0] ^= 0xff;
        assert!(
            build_submit_extension_batch_with_da_request(
                &chain,
                &mut op,
                &submission,
                &da,
                k as u16,
                &tampered_samples,
            )
            .is_err()
        );

        let batch_req = build_submit_extension_batch_with_da_request(
            &chain,
            &mut op,
            &submission,
            &da,
            k as u16,
            &samples,
        )
        .unwrap();
        let NodeRpcRequest::SubmitExtensionBatchWithDa {
            submission_bytes,
            da_commitment_bytes,
            matrix_k,
            da_samples_bytes,
        } = batch_req
        else {
            panic!("expected SubmitExtensionBatchWithDa");
        };
        assert_eq!(matrix_k, Some(k as u16));
        let (dec_sub, dec_emb_da) = decode_extension_batch_payload(&submission_bytes).unwrap();
        let dec_da = ExtensionDaCommitment::decode(&da_commitment_bytes).unwrap();
        assert_eq!(dec_emb_da, Some(da));
        assert_eq!(dec_da, da);
        let dec_samples = decode_da_2d_cell_samples_wire(&da_samples_bytes).unwrap();
        assert_eq!(dec_samples, samples);

        let Outcome::Write(batch_ch) = submit_extension_batch_with_da_and_verifier(
            &chain,
            &dec_sub,
            &dec_da,
            matrix_k.map(usize::from),
            &dec_samples,
            &state,
            &ctx,
            |suite, _digest, inner_proof| {
                suite == PROOF_SUITE_GOLDILOCKS_SHA3_384_V1 && inner_proof == raw_stark_bytes
            },
        ) else {
            panic!(
                "submit_extension_batch_with_da_and_verifier must accept wallet-built XCREXTA1 batch"
            );
        };
        assert!(matches!(batch_ch.reply, Reply::Receipt { .. }));
    }

    #[test]
    fn da_c4_09_claim_cross_shard_receipt_and_canonical_codec_parity() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use xcr_contracts::cross_shard::{
            build_cross_shard_receipt_proof, compute_outbound_receipts_root,
        };
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let r0 = CrossShardReceipt {
            source_shard: 1,
            dest_shard: 2,
            source_epoch: 55,
            sequence: 0,
            sender: Address::from_bytes([0x11; 32]),
            recipient: Address::from_bytes([0x22; 32]),
            asset_id: Hash32::ZERO,
            amount: Amount::from_credits(12).unwrap(),
            payload_hash: Hash32([0x33; 32]),
        };
        let r1 = CrossShardReceipt {
            sequence: 1,
            amount: Amount::from_credits(4).unwrap(),
            ..r0
        };
        let receipts = [r0, r1];
        let outbound_root = compute_outbound_receipts_root(&receipts).unwrap();
        let proof = build_cross_shard_receipt_proof(&receipts, 0).unwrap();

        // Fail-closed local checks before RPC submission:
        assert!(
            build_claim_cross_shard_receipt_request(2, &r0, &proof, Hash32::ZERO).is_err(),
            "zero outbound root must fail closed"
        );
        assert!(
            build_claim_cross_shard_receipt_request(3, &r0, &proof, outbound_root).is_err(),
            "mismatched dest_shard must fail closed"
        );
        let mut tampered_r = r0;
        tampered_r.amount = Amount::from_credits(999).unwrap();
        assert!(
            build_claim_cross_shard_receipt_request(2, &tampered_r, &proof, outbound_root).is_err(),
            "forged receipt failing Merkle proof must fail closed"
        );

        // Valid request + live RPC round-trip via `cli_claim_cross_shard_receipt_bytes` (`tag 115`):
        let req = build_claim_cross_shard_receipt_request(2, &r0, &proof, outbound_root).unwrap();
        assert!(matches!(
            req,
            NodeRpcRequest::ClaimCrossShardReceipt {
                dest_shard: 2,
                expected_source_outbound_root,
                ..
            } if expected_source_outbound_root == outbound_root
        ));

        let mut ep = DatagramEndpoint::bind_loopback(0xc596, Duration::from_millis(50)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let expected_id = r0.receipt_id();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::ClaimCrossShardReceipt {
                        dest_shard,
                        receipt_bytes,
                        proof_bytes,
                        expected_source_outbound_root,
                    } => {
                        assert_eq!(dest_shard, 2);
                        assert_eq!(expected_source_outbound_root, outbound_root);
                        let dec_r = CrossShardReceipt::decode(&receipt_bytes).unwrap();
                        let dec_p = CrossShardReceiptProof::decode(&proof_bytes).unwrap();
                        assert!(verify_cross_shard_receipt_proof(
                            &dec_r,
                            &dec_p,
                            &expected_source_outbound_root
                        ));
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: dec_r.receipt_id(),
                            amount: dec_r.amount,
                            new_state_root: Hash32::ZERO,
                            message: "claimed".into(),
                        }
                    }
                    other => panic!("unexpected RPC in da_c4_09 test: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let resp = cli_claim_cross_shard_receipt_bytes(
            2,
            &r0.encode(),
            &proof.encode().unwrap(),
            outbound_root,
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            resp,
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                ..
            } if contract_id == expected_id
        ));

        // `DA-C1-4`: verify canonical codec delegation matches `xcr-protocol` byte-for-byte:
        let matrix =
            xcr_wire_protocol::shred::Da2DMatrix::encode(b"da-c1-4-parity", 2, 16).unwrap();
        let samples = vec![matrix.sample(0, 0).unwrap(), matrix.sample(1, 1).unwrap()];
        assert_eq!(
            encode_da_2d_cell_samples_wire(&samples).unwrap(),
            encode_da_2d_cell_samples(&samples).unwrap()
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }
}
