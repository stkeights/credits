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

//! The liquidity pool operation as a pure function: a first deposit mints the geometric mean
//! of what it adds in LP shares, burning every share takes the reserves back out, and each
//! side pays the network's fee split by the supply rule.

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::keys::account_keypair;
use xcr_contracts::liquidity_pools::{isqrt_u128, sign_pool_liquidity};
use xcr_contracts::tokens::TokenIssue;
use xcr_net_protocol::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_state::{LedgerState, WalRecord};
use xcr_types::{AccountState, Amount, ChainDomain, EpochId, Hash32};

use crate::{Ctx, Outcome, charge_split};

const NOW: u64 = 1_900_000_000;
const ISSUER: [u8; 32] = [0x01; 32];

fn xcr(n: u64) -> Amount {
    Amount::from_credits(n).unwrap()
}

fn with_accounts(seeds: &[[u8; 32]], balance: Amount) -> LedgerState {
    let mut state = LedgerState::new();
    for seed in seeds {
        let kp = account_keypair(seed);
        state.apply_in_memory(
            WalRecord::UpsertAccount {
                address: kp.address(),
                public_key: kp.public_key(),
                state: AccountState::new(balance, balance),
            },
            true,
        );
    }
    state
}

fn ctx(legacy_supply_floor_bps: u16) -> Ctx {
    let schedule = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    Ctx {
        legacy_supply_floor_bps,
        ..Ctx::new(schedule.rules_at(EpochId(0)), NOW)
    }
}

fn run(chain: &ChainDomain, req: &NodeRpcRequest, state: &mut LedgerState, ctx: &Ctx) -> Outcome {
    let outcome = crate::execute(chain, req, state, ctx).expect("an operation");
    if let Outcome::Write(change) = &outcome {
        for record in change.records.clone() {
            state.apply_in_memory(record, true);
        }
    }
    outcome
}

fn accepted(outcome: &Outcome) -> bool {
    match outcome {
        Outcome::Write(_) => true,
        Outcome::Answer(NodeRpcResponse::ContractReceipt { accepted, .. }) => *accepted,
        Outcome::Answer(_) => false,
    }
}

fn liquidity(
    chain: &ChainDomain,
    is_remove: bool,
    asset_id: &Hash32,
    xcr_amount: Amount,
    units_or_shares: u64,
    fee: Amount,
) -> NodeRpcRequest {
    let salt = [u8::from(is_remove); 16];
    let (provider, provider_pubkey, tx_id, signature_bytes) = sign_pool_liquidity(
        chain,
        &ISSUER,
        is_remove,
        asset_id,
        xcr_amount,
        units_or_shares,
        fee,
        salt,
    )
    .unwrap();
    NodeRpcRequest::PoolLiquidity {
        is_remove,
        tx_id,
        provider,
        provider_pubkey,
        asset_id: *asset_id,
        xcr_amount,
        asset_units_or_lp_shares: units_or_shares,
        fee,
        salt,
        signature_bytes,
    }
}

#[test]
fn a_pool_mints_the_geometric_mean_and_gives_the_reserves_back() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(5_000);
    let fee = ctx.min_fee;
    let mut state = with_accounts(&[ISSUER], xcr(10));
    let m = TokenIssue::sign_new(&chain, &ISSUER, "TOK", 1_000, 0, fee, [3; 16]).unwrap();
    let issue = NodeRpcRequest::IssueToken {
        asset_id: m.asset_id,
        issuer: m.issuer,
        issuer_pubkey: m.issuer_pubkey,
        ticker: m.ticker,
        total_supply: m.total_supply,
        decimals: m.decimals,
        fee: m.fee,
        salt: m.salt,
        signature_bytes: m.signature_bytes,
    };
    assert!(accepted(&run(&chain, &issue, &mut state, &ctx)));
    let provider = account_keypair(&ISSUER).address();
    let before = state.accounts[&provider].state.balance;

    let add = liquidity(&chain, false, &m.asset_id, xcr(2), 400, fee);
    let Outcome::Write(change) = run(&chain, &add, &mut state, &ctx) else {
        panic!("a deposit writes");
    };
    assert_eq!(change.fees, vec![charge_split(5_000, fee)]);
    let gross = isqrt_u128(u128::from(xcr(2).bits()) * 400);
    let minted = gross - crate::liquidity_pools::MINIMUM_LIQUIDITY;
    assert_eq!(state.amm_lp_shares[&(provider, m.asset_id)], minted);
    assert_eq!(state.asset_balances[&(provider, m.asset_id)], 600);

    let out_units = ((400u128 * u128::from(minted)) / u128::from(gross)) as u64;
    let out_xcr_bits =
        ((u128::from(xcr(2).bits()) * u128::from(minted)) / u128::from(gross)) as u64;
    let locked_xcr = Amount::from_bits(xcr(2).bits() - out_xcr_bits);
    let remove = liquidity(&chain, true, &m.asset_id, Amount::ZERO, minted, fee);
    assert!(accepted(&run(&chain, &remove, &mut state, &ctx)));
    assert_eq!(
        state.asset_balances[&(provider, m.asset_id)],
        600 + out_units
    );
    let two_fees = fee.checked_add(fee).unwrap();
    assert_eq!(
        state.accounts[&provider].state.balance,
        before
            .checked_sub(two_fees)
            .unwrap()
            .checked_sub(locked_xcr)
            .unwrap()
    );
}

#[test]
fn amm_locks_minimum_liquidity_debits_proportionally_and_rejects_dust_drain_state_06() {
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let ctx = ctx(0);
    let fee = ctx.min_fee;
    let mut state = with_accounts(&[ISSUER], xcr(100));
    let m = TokenIssue::sign_new(&chain, &ISSUER, "AMM", 1_000_000, 0, fee, [4; 16]).unwrap();
    let issue = NodeRpcRequest::IssueToken {
        asset_id: m.asset_id,
        issuer: m.issuer,
        issuer_pubkey: m.issuer_pubkey,
        ticker: m.ticker,
        total_supply: m.total_supply,
        decimals: m.decimals,
        fee: m.fee,
        salt: m.salt,
        signature_bytes: m.signature_bytes,
    };
    assert!(accepted(&run(&chain, &issue, &mut state, &ctx)));
    let provider = account_keypair(&ISSUER).address();

    // 1. Initial deposit too small to cover MINIMUM_LIQUIDITY (1,000) is rejected.
    let tiny = liquidity(&chain, false, &m.asset_id, Amount::from_bits(10), 10, fee);
    assert!(!accepted(&run(&chain, &tiny, &mut state, &ctx)));

    // 2. Valid initial deposit locks 1,000 dead shares at zero address.
    let init = liquidity(&chain, false, &m.asset_id, xcr(10), 10_000, fee);
    assert!(accepted(&run(&chain, &init, &mut state, &ctx)));
    let zero_addr = xcr_types::Address::from_bytes([0u8; 32]);
    assert_eq!(state.amm_lp_shares[&(zero_addr, m.asset_id)], 1_000);

    // 3. Subsequent lopsided deposit (offering 50 XCR for 1,000 units when ratio is 10 XCR : 10,000)
    // debits ONLY proportional XCR (~1 XCR), NOT the excess 49 XCR!
    let bal_before_second = state.accounts[&provider].state.balance;
    let salt = [7u8; 16];
    let (_, provider_pubkey, tx_id, signature_bytes) = sign_pool_liquidity(
        &chain,
        &ISSUER,
        false,
        &m.asset_id,
        xcr(50),
        1_000,
        fee,
        salt,
    )
    .unwrap();
    let second = NodeRpcRequest::PoolLiquidity {
        is_remove: false,
        tx_id,
        provider,
        provider_pubkey,
        asset_id: m.asset_id,
        xcr_amount: xcr(50),
        asset_units_or_lp_shares: 1_000,
        fee,
        salt,
        signature_bytes,
    };
    assert!(accepted(&run(&chain, &second, &mut state, &ctx)));
    let bal_after_second = state.accounts[&provider].state.balance;
    let spent = bal_before_second.checked_sub(bal_after_second).unwrap();
    // Should spend 1 XCR + fee, nowhere near 50 XCR!
    assert!(
        spent
            <= xcr(1)
                .checked_add(fee)
                .unwrap()
                .checked_add(Amount::from_bits(10))
                .unwrap()
    );

    // 4. Dust withdrawal burning 1 LP share (yielding 0 token units) is rejected.
    let dust_withdraw = liquidity(&chain, true, &m.asset_id, Amount::ZERO, 1, fee);
    assert!(!accepted(&run(&chain, &dust_withdraw, &mut state, &ctx)));
}
