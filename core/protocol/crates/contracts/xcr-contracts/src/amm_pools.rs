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

//! Constant-product (`x * y = k`) Automated Market Maker liquidity pool rules.

use xcr_crypto::{PublicKey, chain_domain_hash, domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Stable-pair liquidity pool fee tier: `0.05%` (`5 bps`).
pub const POOL_FEE_TIER_STABLE_BPS: u16 = 5;
/// Standard liquidity pool fee tier: `0.30%` (`30 bps`).
pub const POOL_FEE_TIER_STANDARD_BPS: u16 = 30;
/// Volatile-pair liquidity pool fee tier: `1.00%` (`100 bps`).
pub const POOL_FEE_TIER_VOLATILE_BPS: u16 = 100;
/// Canonical constant-product fee tiers in ascending order (`5`, `30`, `100 bps`).
pub const CANONICAL_POOL_FEE_TIERS_BPS: [u16; 3] = [
    POOL_FEE_TIER_STABLE_BPS,
    POOL_FEE_TIER_STANDARD_BPS,
    POOL_FEE_TIER_VOLATILE_BPS,
];

/// Returns `true` when `fee_bps` is one of the canonical constant-product fee tiers (`5`, `30`, `100 bps`).
pub const fn is_canonical_pool_fee_tier(fee_bps: u16) -> bool {
    matches!(
        fee_bps,
        POOL_FEE_TIER_STABLE_BPS | POOL_FEE_TIER_STANDARD_BPS | POOL_FEE_TIER_VOLATILE_BPS
    )
}

/// Derives the ledger storage key for `(asset_id, fee_tier_bps)`.
///
/// The `30 bps` standard tier maps directly to `*asset_id` so every existing standard pool keeps
/// its exact key; the `5 bps` and `100 bps` tiers derive a domain-separated key.
pub fn pool_key_for_tier(asset_id: &Hash32, fee_tier_bps: u16) -> Option<Hash32> {
    match fee_tier_bps {
        POOL_FEE_TIER_STANDARD_BPS => Some(*asset_id),
        POOL_FEE_TIER_STABLE_BPS | POOL_FEE_TIER_VOLATILE_BPS => Some(domain_hash(
            "XCR.POOL.TIER_KEY.V1",
            &[asset_id.as_bytes(), &fee_tier_bps.to_le_bytes()],
        )),
        _ => None,
    }
}

/// Resolves a `pool_or_asset_id` back to `(base_asset_id, fee_tier_bps)` against `known_assets`.
pub fn resolve_base_asset_and_tier<'a, I>(
    pool_or_asset_id: &Hash32,
    known_assets: I,
) -> Option<(Hash32, u16)>
where
    I: IntoIterator<Item = &'a Hash32>,
{
    for base in known_assets {
        if *pool_or_asset_id == *base {
            return Some((*base, POOL_FEE_TIER_STANDARD_BPS));
        }
        if pool_key_for_tier(base, POOL_FEE_TIER_STABLE_BPS) == Some(*pool_or_asset_id) {
            return Some((*base, POOL_FEE_TIER_STABLE_BPS));
        }
        if pool_key_for_tier(base, POOL_FEE_TIER_VOLATILE_BPS) == Some(*pool_or_asset_id) {
            return Some((*base, POOL_FEE_TIER_VOLATILE_BPS));
        }
    }
    None
}

/// Exact integer floor `sqrt(n)` over `u128` (`#![forbid(unsafe_code)]`, zero floating point).
pub fn isqrt_u128(n: u128) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let y = (x + n / x) >> 1;
        if y >= x {
            return x.min(u64::MAX as u128) as u64;
        }
        x = y;
    }
}

/// Constant-product swap quote for a canonical fee tier `fee_bps` (`5`, `30`, or `100 bps`):
/// `dy = (y * dx * (10_000 - fee_bps)) / (x * 10_000 + dx * (10_000 - fee_bps))`.
pub fn pool_swap_out_with_fee_bps(
    reserve_in: u64,
    reserve_out: u64,
    amount_in: u64,
    fee_bps: u16,
) -> Option<u64> {
    if !is_canonical_pool_fee_tier(fee_bps) || reserve_in == 0 || reserve_out == 0 || amount_in == 0
    {
        return None;
    }
    let keep_bps = 10_000u128.checked_sub(fee_bps as u128)?;
    let dx_with_fee = (amount_in as u128).checked_mul(keep_bps)?;
    let num = dx_with_fee.checked_mul(reserve_out as u128)?;
    let den = (reserve_in as u128)
        .checked_mul(10_000)?
        .checked_add(dx_with_fee)?;
    let dy = (num / den) as u64;
    (dy > 0 && dy < reserve_out).then_some(dy)
}

/// Constant-product swap quote with a `0.30%` pool fee: `dy = (y * dx * 997) / (x * 1000 + dx * 997)`.
pub fn pool_swap_out(reserve_in: u64, reserve_out: u64, amount_in: u64) -> Option<u64> {
    pool_swap_out_with_fee_bps(
        reserve_in,
        reserve_out,
        amount_in,
        POOL_FEE_TIER_STANDARD_BPS,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn pool_liquidity_digest(
    chain: &ChainDomain,
    is_remove: bool,
    provider: &Address,
    asset_id: &Hash32,
    xcr_amount: Amount,
    asset_units_or_lp_shares: u64,
    fee: Amount,
    salt: &[u8; 16],
) -> Hash32 {
    chain_domain_hash(
        "XCR.POOL.LIQUIDITY.V2",
        chain,
        &[
            &[is_remove as u8],
            provider.as_bytes(),
            asset_id.as_bytes(),
            &xcr_amount.bits().to_le_bytes(),
            &asset_units_or_lp_shares.to_le_bytes(),
            &fee.bits().to_le_bytes(),
            salt,
        ],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_pool_liquidity(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    is_remove: bool,
    asset_id: &Hash32,
    xcr_amount: Amount,
    asset_units_or_lp_shares: u64,
    fee: Amount,
    salt: [u8; 16],
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if asset_units_or_lp_shares == 0 || (!is_remove && xcr_amount.is_zero()) {
        return Err("pool liquidity amounts must be > 0");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let provider = kp.address();
    let tx_id = pool_liquidity_digest(
        chain,
        is_remove,
        &provider,
        asset_id,
        xcr_amount,
        asset_units_or_lp_shares,
        fee,
        &salt,
    );
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((provider, kp.public_key(), tx_id, signature_bytes))
}

#[allow(clippy::too_many_arguments)]
pub fn verify_pool_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_pool_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        signature_bytes,
    )
}

/// [`verify_pool_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `actor` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_pool_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, actor, pubkey, digest, signature_bytes)
}

pub fn pool_matching_units(pool: (u64, u64), xcr_bits: u64) -> Option<u64> {
    let (x, a) = pool;
    if x == 0 || a == 0 {
        return None;
    }
    u64::try_from((xcr_bits as u128 * a as u128) / x as u128).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniswap_constant_product_math_preserves_k_and_computes_isqrt() {
        assert_eq!(isqrt_u128(10_000_000 * 1_000), 100_000);
        // Pool: 10.00 XCR (10_000_000 bits) & 1,000 tokens -> buy with 1.00 XCR (1_000_000 bits):
        let dy = pool_swap_out(10_000_000, 1_000, 1_000_000).unwrap();
        assert_eq!(dy, 90); // (1000 * 997_000) / 10_997_000 = 90 units
        let k_before = 10_000_000u128 * 1_000u128;
        let k_after = 11_000_000u128 * (1_000 - dy as u128);
        assert!(k_after > k_before);
    }

    #[test]
    fn multi_tier_pool_keys_and_fee_quotes_are_canonical_and_backward_compatible() {
        let base_a = Hash32([0x41; 32]);
        let base_b = Hash32([0x42; 32]);
        assert_eq!(CANONICAL_POOL_FEE_TIERS_BPS, [5, 30, 100]);
        assert!(is_canonical_pool_fee_tier(5));
        assert!(is_canonical_pool_fee_tier(30));
        assert!(is_canonical_pool_fee_tier(100));
        assert!(!is_canonical_pool_fee_tier(0));
        assert!(!is_canonical_pool_fee_tier(25));
        assert!(!is_canonical_pool_fee_tier(10_000));

        // 30 bps maps identically to base asset_id; 5 and 100 bps derive distinct keys.
        let k5 = pool_key_for_tier(&base_a, 5).unwrap();
        let k30 = pool_key_for_tier(&base_a, 30).unwrap();
        let k100 = pool_key_for_tier(&base_a, 100).unwrap();
        assert_eq!(k30, base_a);
        assert_ne!(k5, base_a);
        assert_ne!(k100, base_a);
        assert_ne!(k5, k100);
        assert!(pool_key_for_tier(&base_a, 50).is_none());

        let known = [base_a, base_b];
        assert_eq!(
            resolve_base_asset_and_tier(&k5, known.iter()),
            Some((base_a, 5))
        );
        assert_eq!(
            resolve_base_asset_and_tier(&k30, known.iter()),
            Some((base_a, 30))
        );
        assert_eq!(
            resolve_base_asset_and_tier(&k100, known.iter()),
            Some((base_a, 100))
        );
        assert!(resolve_base_asset_and_tier(&Hash32([0x99; 32]), known.iter()).is_none());

        // 5 bps > 30 bps > 100 bps output for identical reserves, and 30 bps matches 997/1000.
        let out_5 = pool_swap_out_with_fee_bps(100_000_000, 100_000, 10_000_000, 5).unwrap();
        let out_30 = pool_swap_out_with_fee_bps(100_000_000, 100_000, 10_000_000, 30).unwrap();
        let out_100 = pool_swap_out_with_fee_bps(100_000_000, 100_000, 10_000_000, 100).unwrap();
        assert!(out_5 > out_30 && out_30 > out_100);
        assert_eq!(
            out_30,
            pool_swap_out(100_000_000, 100_000, 10_000_000).unwrap()
        );
        assert!(pool_swap_out_with_fee_bps(100_000_000, 100_000, 10_000_000, 25).is_none());
    }
}
