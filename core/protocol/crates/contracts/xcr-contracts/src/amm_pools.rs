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

use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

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

/// Constant-product swap quote with a `0.30%` pool fee: `dy = (y * dx * 997) / (x * 1000 + dx * 997)`.
pub fn pool_swap_out(reserve_in: u64, reserve_out: u64, amount_in: u64) -> Option<u64> {
    if reserve_in == 0 || reserve_out == 0 || amount_in == 0 {
        return None;
    }
    let dx_with_fee = (amount_in as u128).checked_mul(997)?;
    let num = dx_with_fee.checked_mul(reserve_out as u128)?;
    let den = (reserve_in as u128)
        .checked_mul(1_000)?
        .checked_add(dx_with_fee)?;
    let dy = (num / den) as u64;
    (dy > 0 && dy < reserve_out).then_some(dy)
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
    (x > 0 && a > 0).then(|| ((xcr_bits as u128 * a as u128) / x as u128) as u64)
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
}
