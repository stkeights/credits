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

//! Liquidity-pool commands.

use xcr_cli::{cli_best_price_swap, cli_get_pools_and_prices, cli_pool_liquidity_tiered};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;
use xcr_sdk::is_canonical_pool_fee_tier;

use crate::{CliOpts, clean_term, fail};

/// Parses and validates `--fee-bps <5|30|100>` into one of the canonical constant-product fee tiers.
pub(crate) fn parse_pool_fee_bps(raw: &str) -> Result<u16, String> {
    let bps: u16 = raw
        .trim()
        .parse()
        .map_err(|_| format!("--fee-bps must be 5, 30, or 100 (got `{raw}`)"))?;
    if !is_canonical_pool_fee_tier(bps) {
        return Err(format!("--fee-bps must be 5, 30, or 100 (got `{bps}`)"));
    }
    Ok(bps)
}

/// `xcr-cli liquidity-add` / `xcr-cli liquidity-remove [--fee-bps <5|30|100>]`.
pub(crate) fn cmd_liquidity_add(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        contract_id_hex,
        asset_supply,
        pool_fee_bps,
        ..
    } = opts.clone();
    let cmd = opts.cmd.as_str();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let is_rem = cmd == "liquidity-remove";
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POOL_LIQUIDITY.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let xcr_arg = if is_rem {
            amount_override.unwrap_or(Amount::ZERO)
        } else {
            resolved_amount()
        };
        match cli_pool_liquidity_tiered(
            &wallet_path,
            is_rem,
            &contract_id_hex,
            pool_fee_bps,
            xcr_arg,
            asset_supply,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Pool liquidity : {accepted} ({})", clean_term(&message));
                println!("Fee tier       : {pool_fee_bps} bps");
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("{cmd} failed: {e}")),
        }
    }
}

/// `xcr-cli swap`.
pub(crate) fn cmd_swap(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        contract_id_hex,
        asset_supply,
        dex_sell,
        min_out_units,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.BEST_PRICE_SWAP.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let is_buy = !dex_sell;
        let amt_in = if is_buy {
            u64::try_from(resolved_amount().bits())
                .unwrap_or_else(|_| fail("amount exceeds u64 bit limit"))
        } else {
            asset_supply
        };
        match cli_best_price_swap(
            &wallet_path,
            &contract_id_hex,
            is_buy,
            amt_in,
            min_out_units,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Hybrid Router  : {accepted} ({})", clean_term(&message));
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("swap failed: {e}")),
        }
    }
}

/// `xcr-cli liquidity-list`.
pub(crate) fn cmd_liquidity_list(opts: &CliOpts) {
    let CliOpts { node_addr, .. } = opts.clone();
    let cmd = opts.cmd.as_str();
    match cli_get_pools_and_prices(node_addr) {
        Ok((pools, feeds)) => {
            println!("Liquidity pools ({}):", pools.len());
            for (aid, ticker, rxcr, rast, lp) in pools {
                println!(
                    "  [{}] reserve_xcr={} | reserve_asset={rast} | lp_shares={lp} | id={aid}",
                    clean_term(&ticker),
                    rxcr.format_symbolic()
                );
            }
            println!("Reference prices ({}):", feeds.len());
            for (fid, med, cnt, ts) in feeds {
                println!(
                    "  [{}] median={}.{:06} | reporters={cnt} | updated={ts}",
                    clean_term(&fid),
                    med / 1_000_000,
                    med % 1_000_000
                );
            }
        }
        Err(e) => fail(&format!("{cmd} failed: {e}")),
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::{
        POOL_FEE_TIER_STABLE_BPS, POOL_FEE_TIER_STANDARD_BPS, POOL_FEE_TIER_VOLATILE_BPS,
    };

    #[test]
    fn parse_pool_fee_bps_accepts_canonical_tiers_and_rejects_others() {
        assert_eq!(parse_pool_fee_bps("5"), Ok(POOL_FEE_TIER_STABLE_BPS));
        assert_eq!(parse_pool_fee_bps(" 30 "), Ok(POOL_FEE_TIER_STANDARD_BPS));
        assert_eq!(parse_pool_fee_bps("100"), Ok(POOL_FEE_TIER_VOLATILE_BPS));

        for invalid in ["0", "1", "25", "50", "250", "10000", "-5", "abc", ""] {
            assert!(
                parse_pool_fee_bps(invalid).is_err(),
                "expected `{invalid}` to be rejected"
            );
        }
    }
}
