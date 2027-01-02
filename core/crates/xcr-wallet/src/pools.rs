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

//! Liquidity pools and best-price swaps.

use crate::wallet_file::{WalletFile, load_wallet_seed_with_role_zeroizing};
use std::io;
use std::net::SocketAddr;
use std::path::Path;

use crate::node_rpc::rpc_call;
use xcr_p2p::{LiquidityPoolWireRecord, NodeRpcRequest, NodeRpcResponse, PriceFeedWireRecord};
use xcr_primitives::{Amount, ChainDomain, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{
    POOL_FEE_TIER_STANDARD_BPS, best_price_swap_digest, pool_key_for_tier, pool_liquidity_digest,
};

use crate::helpers::{HYBRID_CONTRACT_OP_FEE_BITS, build_weight_fee_request, decode_hex32_cli};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;

/// Weight-scaled fee (`12 * MIN_BASE_FEE_BITS`) covering `~5.5 KB` hybrid-signed
/// contract requests (`11` 512-byte weight units at Epoch 0).
const HYBRID_POOL_OP_FEE_BITS: u128 = MIN_BASE_FEE_BITS * 12;

fn resolve_tiered_pool_key(asset_id_hex: &str, fee_tier_bps: u16) -> io::Result<Hash32> {
    let base_asset_id = Hash32::from_bytes(decode_hex32_cli(asset_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    pool_key_for_tier(&base_asset_id, fee_tier_bps).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "fee tier must be 5, 30, or 100 bps",
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn build_pool_liquidity_tiered_request(
    chain: &ChainDomain,
    wallet_path: Option<&Path>,
    seed: &[u8; 32],
    is_remove: bool,
    asset_id_hex: &str,
    fee_tier_bps: u16,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
) -> io::Result<NodeRpcRequest> {
    let pool_key = resolve_tiered_pool_key(asset_id_hex, fee_tier_bps)?;
    if units_or_lp_shares == 0 || (!is_remove && xcr_amount.is_zero()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pool liquidity requires non-zero amounts",
        ));
    }
    let (provider, mut kp, _) = crate::key_change::active_account_for_wallet(wallet_path, seed);
    let provider_pubkey = kp.public_key();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_POOL_OP_FEE_BITS),
        |fee| {
            let tx_id = pool_liquidity_digest(
                chain,
                is_remove,
                &provider,
                &pool_key,
                xcr_amount,
                units_or_lp_shares,
                fee,
                &salt,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::PoolLiquidity {
                is_remove,
                tx_id,
                provider,
                provider_pubkey,
                asset_id: pool_key,
                xcr_amount,
                asset_units_or_lp_shares: units_or_lp_shares,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    Ok(req)
}

/// Adds or removes liquidity in a canonical multi-tier (`5`, `30`, or `100 bps`) constant-product
/// (`x * y = k`) liquidity pool (`IFR-17`).
#[allow(clippy::too_many_arguments)]
pub fn cli_pool_liquidity_tiered(
    wallet_path: &WalletFile,
    is_remove: bool,
    asset_id_hex: &str,
    fee_tier_bps: u16,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let _ = resolve_tiered_pool_key(asset_id_hex, fee_tier_bps)?;
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let binding_path = (!role.is_decoy()).then_some(wallet_path.path());
    let req = build_pool_liquidity_tiered_request(
        &crate::cli_chain(),
        binding_path,
        seed.as_bytes(),
        is_remove,
        asset_id_hex,
        fee_tier_bps,
        xcr_amount,
        units_or_lp_shares,
        salt,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Seed-direct variant of [`cli_pool_liquidity_tiered`].
#[allow(clippy::too_many_arguments)]
pub fn cli_pool_liquidity_tiered_with_seed(
    seed: &[u8; 32],
    is_remove: bool,
    asset_id_hex: &str,
    fee_tier_bps: u16,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = build_pool_liquidity_tiered_request(
        &crate::cli_chain(),
        None,
        seed,
        is_remove,
        asset_id_hex,
        fee_tier_bps,
        xcr_amount,
        units_or_lp_shares,
        salt,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Adds or removes liquidity in the standard `30 bps` constant-product (`x * y = k`) liquidity pool.
pub fn cli_pool_liquidity(
    wallet_path: &WalletFile,
    is_remove: bool,
    asset_id_hex: &str,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_pool_liquidity_tiered(
        wallet_path,
        is_remove,
        asset_id_hex,
        POOL_FEE_TIER_STANDARD_BPS,
        xcr_amount,
        units_or_lp_shares,
        salt,
        node_addr,
    )
}

pub fn cli_pool_liquidity_with_seed(
    seed: &[u8; 32],
    is_remove: bool,
    asset_id_hex: &str,
    xcr_amount: Amount,
    units_or_lp_shares: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_pool_liquidity_tiered_with_seed(
        seed,
        is_remove,
        asset_id_hex,
        POOL_FEE_TIER_STANDARD_BPS,
        xcr_amount,
        units_or_lp_shares,
        salt,
        node_addr,
    )
}

/// Executes a best-price swap, comparing the liquidity pools (`x * y = k`) with the order book.
pub fn cli_best_price_swap(
    wallet_path: &WalletFile,
    asset_id_hex: &str,
    is_buy_asset: bool,
    amount_in_bits_or_units: u128,
    min_out_units_or_bits: u128,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let binding_path = (!role.is_decoy()).then_some(wallet_path.path());
    cli_best_price_swap_inner(
        binding_path,
        seed.as_bytes(),
        asset_id_hex,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        salt,
        node_addr,
    )
}

pub fn cli_best_price_swap_with_seed(
    seed: &[u8; 32],
    asset_id_hex: &str,
    is_buy_asset: bool,
    amount_in_bits_or_units: u128,
    min_out_units_or_bits: u128,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_best_price_swap_inner(
        None,
        seed,
        asset_id_hex,
        is_buy_asset,
        amount_in_bits_or_units,
        min_out_units_or_bits,
        salt,
        node_addr,
    )
}

#[allow(clippy::too_many_arguments)]
fn cli_best_price_swap_inner(
    wallet_path: Option<&Path>,
    seed: &[u8; 32],
    asset_id_hex: &str,
    is_buy_asset: bool,
    amount_in_bits_or_units: u128,
    min_out_units_or_bits: u128,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if amount_in_bits_or_units == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "best-price swap requires positive input amount",
        ));
    }
    let asset_id = Hash32::from_bytes(decode_hex32_cli(asset_id_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "asset-id must be 64 hex chars")
    })?);
    let (trader, mut kp, _) = crate::key_change::active_account_for_wallet(wallet_path, seed);
    let trader_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let tx_id = best_price_swap_digest(
                &chain,
                &trader,
                &asset_id,
                is_buy_asset,
                amount_in_bits_or_units,
                min_out_units_or_bits,
                fee,
                &salt,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::BestPriceSwap {
                tx_id,
                trader,
                trader_pubkey,
                asset_id,
                is_buy_asset,
                amount_in_bits_or_units,
                min_out_units_or_bits,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Queries liquidity pools and reference prices (trimmed median of reports).
pub fn cli_get_pools_and_prices(
    node_addr: SocketAddr,
) -> io::Result<(Vec<LiquidityPoolWireRecord>, Vec<PriceFeedWireRecord>)> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPoolsAndPrices,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PoolsAndPricesSnapshot { pools, feeds } => Ok((pools, feeds)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_sdk::{
        POOL_FEE_TIER_STABLE_BPS, POOL_FEE_TIER_VOLATILE_BPS, pool_liquidity_digest,
        resolve_base_asset_and_tier, verify_pool_sig,
    };

    #[test]
    fn tiered_pool_liquidity_derives_canonical_keys_and_verifies_signatures() {
        let chain = ChainDomain::new("xcr-pool-tier-test", Hash32([0x7a; 32]));
        let seed = [0x21; 32];
        let base_asset = Hash32([0x55; 32]);
        let base_hex = base_asset.to_hex();
        let xcr_amt = Amount::from_credits(10).unwrap();
        let salt = [0x11; 16];

        let req_5 = build_pool_liquidity_tiered_request(
            &chain,
            None,
            &seed,
            false,
            &base_hex,
            POOL_FEE_TIER_STABLE_BPS,
            xcr_amt,
            10_000,
            salt,
        )
        .unwrap();
        let req_30 = build_pool_liquidity_tiered_request(
            &chain,
            None,
            &seed,
            false,
            &base_hex,
            POOL_FEE_TIER_STANDARD_BPS,
            xcr_amt,
            10_000,
            salt,
        )
        .unwrap();
        let req_100 = build_pool_liquidity_tiered_request(
            &chain,
            None,
            &seed,
            false,
            &base_hex,
            POOL_FEE_TIER_VOLATILE_BPS,
            xcr_amt,
            10_000,
            salt,
        )
        .unwrap();

        let extract = |req: &NodeRpcRequest| match req {
            NodeRpcRequest::PoolLiquidity {
                tx_id,
                provider,
                provider_pubkey,
                asset_id,
                fee,
                signature_bytes,
                ..
            } => (
                *tx_id,
                *provider,
                *provider_pubkey,
                *asset_id,
                *fee,
                signature_bytes.clone(),
            ),
            other => panic!("expected PoolLiquidity, got {other:?}"),
        };

        let (tx5, prov5, pk5, key5, fee5, sig5) = extract(&req_5);
        let (tx30, prov30, pk30, key30, fee30, sig30) = extract(&req_30);
        let (tx100, prov100, pk100, key100, fee100, sig100) = extract(&req_100);

        // Standard 30 bps maps identically to `base_asset`; 5 and 100 bps derive distinct keys.
        assert_eq!(key30, base_asset);
        assert_ne!(key5, base_asset);
        assert_ne!(key100, base_asset);
        assert_ne!(key5, key100);
        assert_ne!(tx5, tx30);
        assert_ne!(tx30, tx100);

        // Weight-scaled fee covers 11 hybrid signature weight units (`>= 110 bits`).
        assert!(fee5.bits() >= MIN_BASE_FEE_BITS * 11);
        assert_eq!(fee5, fee30);
        assert_eq!(fee30, fee100);

        for (tx_id, prov, pk, key, fee, sig, expected_bps) in [
            (tx5, prov5, pk5, key5, fee5, &sig5, POOL_FEE_TIER_STABLE_BPS),
            (
                tx30,
                prov30,
                pk30,
                key30,
                fee30,
                &sig30,
                POOL_FEE_TIER_STANDARD_BPS,
            ),
            (
                tx100,
                prov100,
                pk100,
                key100,
                fee100,
                &sig100,
                POOL_FEE_TIER_VOLATILE_BPS,
            ),
        ] {
            assert_eq!(
                resolve_base_asset_and_tier(&key, [&base_asset]),
                Some((base_asset, expected_bps))
            );
            assert_eq!(
                pool_liquidity_digest(&chain, false, &prov, &key, xcr_amt, 10_000, fee, &salt),
                tx_id
            );
            assert!(verify_pool_sig(&pk, &prov, &tx_id, sig));
        }
    }

    #[test]
    fn tiered_pool_liquidity_rejects_invalid_fee_tiers_and_malformed_hex() {
        let chain = ChainDomain::new("xcr-pool-tier-test", Hash32([0x7a; 32]));
        let seed = [0x22; 32];
        let base_hex = Hash32([0x66; 32]).to_hex();
        let amt = Amount::from_credits(5).unwrap();

        for bad_bps in [0u16, 1, 10, 25, 50, 300, 10_000] {
            let err = build_pool_liquidity_tiered_request(
                &chain, None, &seed, false, &base_hex, bad_bps, amt, 5_000, [1; 16],
            )
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(err.to_string(), "fee tier must be 5, 30, or 100 bps");
        }

        let missing_wallet = WalletFile::new(std::env::temp_dir().join("nonexistent_pool.wallet"));
        let fast_err = cli_pool_liquidity_tiered(
            &missing_wallet,
            false,
            &base_hex,
            25,
            amt,
            5_000,
            [1; 16],
            "127.0.0.1:9".parse().unwrap(),
        )
        .unwrap_err();
        assert_eq!(fast_err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fast_err.to_string(), "fee tier must be 5, 30, or 100 bps");

        let hex_err = build_pool_liquidity_tiered_request(
            &chain,
            None,
            &seed,
            false,
            "not-64-hex",
            30,
            amt,
            5_000,
            [1; 16],
        )
        .unwrap_err();
        assert_eq!(hex_err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn cli_pool_liquidity_tiered_and_legacy_wrapper_roundtrip_over_mock_rpc() {
        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7722_0001,
            Duration::from_secs(3),
        )
        .unwrap();
        let node_addr = ep.local_addr();
        let base_asset = Hash32([0x88; 32]);
        let expected_5 = pool_key_for_tier(&base_asset, 5).unwrap();

        let server = std::thread::spawn(move || {
            let mut seen_assets = Vec::new();
            for _ in 0..2 {
                let (src, pkt) = ep.recv_packet().unwrap();
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let NodeRpcRequest::PoolLiquidity {
                    tx_id,
                    asset_id,
                    xcr_amount,
                    ..
                } = req
                else {
                    panic!("expected PoolLiquidity, got {req:?}");
                };
                seen_assets.push(asset_id);
                let resp = NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id: tx_id,
                    amount: xcr_amount,
                    new_state_root: Hash32([0xab; 32]),
                    message: "ok".to_owned(),
                };
                ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
            seen_assets
        });

        let seed = [0x33; 32];
        let base_hex = base_asset.to_hex();
        let r5 = cli_pool_liquidity_tiered_with_seed(
            &seed,
            false,
            &base_hex,
            5,
            Amount::from_credits(2).unwrap(),
            2_000,
            [3; 16],
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            r5,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));

        let r30 = cli_pool_liquidity_with_seed(
            &seed,
            false,
            &base_hex,
            Amount::from_credits(2).unwrap(),
            2_000,
            [4; 16],
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            r30,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));

        let seen = server.join().unwrap();
        assert_eq!(seen, vec![expected_5, base_asset]);
    }
}
