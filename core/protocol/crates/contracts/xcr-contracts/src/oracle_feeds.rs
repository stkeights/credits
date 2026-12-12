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

//! Trimmed-median oracle price feeds (`compute_trimmed_median_micros`, `price_report_digest`).

use xcr_crypto::{PublicKey, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Validates canonical feed tickers (`"USD/XCR"`, `"EUR/XCR"`, `"BTC/USD"`, `"CPI-BASKET"`).
pub fn is_valid_feed_id(feed_id: &str) -> bool {
    let b = feed_id.as_bytes();
    (3..=20).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'/' || *c == b'-')
}

/// Computes an outlier-resistant trimmed median over reporter observations (`price_micros`).
/// When `n >= 3`, drops both the minimum and maximum observation so a compromised reporter
/// submitting `0` or `u64::MAX` cannot skew the feed!
pub fn compute_trimmed_median_micros(observations: &[u64]) -> Option<u64> {
    if observations.is_empty() {
        return None;
    }
    let mut sorted = observations.to_vec();
    sorted.sort_unstable();
    let window = if sorted.len() >= 3 {
        &sorted[1..sorted.len() - 1]
    } else {
        &sorted[..]
    };
    let mid = window.len() / 2;
    if window.len() % 2 == 1 {
        Some(window[mid])
    } else {
        Some(((window[mid - 1] as u128 + window[mid] as u128) / 2) as u64)
    }
}

/// Converts `fiat_cents` (e.g. `1500` = `\$15.00`) into exact `XCR` given `fiat_micros_per_xcr`
/// (e.g. `2_500_000` = `\$2.50` per `1.000000 XCR` -> returns `6.000000 XCR`).
pub fn fiat_cents_to_xcr(fiat_cents: u64, fiat_micros_per_xcr: u64) -> Option<Amount> {
    if fiat_cents == 0 || fiat_micros_per_xcr == 0 {
        return None;
    }
    // fiat_micros = fiat_cents * 10_000; xcr_bits = (fiat_micros * 1_000_000) / fiat_micros_per_xcr
    let total_micros = (fiat_cents as u128).checked_mul(10_000)?;
    let xcr_bits = total_micros.checked_mul(1_000_000)? / (fiat_micros_per_xcr as u128);
    let bits_u64 = u64::try_from(xcr_bits).ok()?;
    (bits_u64 > 0).then_some(Amount::from_bits(bits_u64))
}

pub fn price_report_digest(
    chain: &ChainDomain,
    reporter: &Address,
    feed_id: &str,
    price_micros: u64,
    timestamp_unix: u64,
) -> Hash32 {
    chain_domain_hash(
        "XCR.PRICE.REPORT.V2",
        chain,
        &[
            reporter.as_bytes(),
            feed_id.as_bytes(),
            &price_micros.to_le_bytes(),
            &timestamp_unix.to_le_bytes(),
        ],
    )
}

pub fn sign_price_report(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    feed_id: &str,
    price_micros: u64,
    timestamp_unix: u64,
) -> Result<(Address, PublicKey, Hash32, Vec<u8>), &'static str> {
    if !is_valid_feed_id(feed_id) || price_micros == 0 {
        return Err("invalid feed_id or zero price_micros");
    }
    let mut kp = crate::keys::account_keypair(master_seed);
    let reporter = kp.address();
    let tx_id = price_report_digest(chain, &reporter, feed_id, price_micros, timestamp_unix);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    Ok((reporter, kp.public_key(), tx_id, signature_bytes))
}

#[allow(clippy::too_many_arguments)]
pub fn verify_price_sig(
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    verify_price_sig_in(
        &crate::key_rotation::NotRotated,
        pubkey,
        actor,
        digest,
        signature_bytes,
    )
}

/// [`verify_price_sig`] as the ledger `keys` says: `pubkey` must be the key that may act for
/// `actor` now ([`crate::key_rotation::authorised_spend_key`]).
pub fn verify_price_sig_in(
    keys: &dyn crate::key_rotation::AccountKeys,
    pubkey: &PublicKey,
    actor: &Address,
    digest: &Hash32,
    signature_bytes: &[u8],
) -> bool {
    crate::key_rotation::verify_account_sig_in(keys, actor, pubkey, digest, signature_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trimmed_median_ignores_byzantine_outliers_and_prices_usd_invoices() {
        // 5 reporters: [1, 2_490_000, 2_500_000, 2_510_000, 999_999_999_999] -> median = 2_500_000 ($2.50)
        let med =
            compute_trimmed_median_micros(&[999_999_999_999, 2_510_000, 1, 2_500_000, 2_490_000])
                .unwrap();
        assert_eq!(med, 2_500_000);
        // $15.00 USD (1500 cents) at $2.50/XCR = 6.000000 XCR:
        assert_eq!(
            fiat_cents_to_xcr(1_500, med),
            Some(Amount::from_credits(6).unwrap())
        );
    }
}
