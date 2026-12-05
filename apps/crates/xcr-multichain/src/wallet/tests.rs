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

//! Each chain's payment from quote to broadcast, against scripted servers.

use std::sync::Mutex;

use super::*;
use crate::keys::Branch;
use crate::net::jsonrpc::testing::{Router, Script};
use crate::utxo::Utxo;
use crate::utxo::tx::txid_from_hex;

fn keys() -> ExternalKeys {
    let seed: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
    ExternalKeys::derive(&seed, Network::Mainnet).unwrap()
}

fn rpc(result: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#)
}

fn script(replies: &[String]) -> Script {
    Script::new(replies.iter().map(|s| Ok(s.as_str())).collect())
}

fn ctx<'a>(transport: &'a dyn Transport, endpoints: &'a Endpoints) -> Ctx<'a> {
    Ctx {
        transport,
        endpoints,
        network: Network::Mainnet,
    }
}

const EVM_TO: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const USDC_BASE: ExternalAsset = ExternalAsset::Usdc {
    chain: ChainId::Base,
};

fn word(n: u128) -> String {
    format!("\"0x{n:064x}\"")
}

#[test]
fn usdc_on_base_from_quote_to_broadcast() {
    let hash = "0x61d8c11defd63395feb2cfbf0f649a7d502577a447269942b11fd862d5fc28df";
    let t = script(&[
        rpc("\"0x2105\""),                      // chain id 8453
        rpc("\"0x38d7ea4c68000\""),             // 0.001 ETH
        rpc(r#"{"baseFeePerGas":"0x989680"}"#), // 0.01 gwei
        rpc("\"0xf4240\""),                     // tip 0.001 gwei
        rpc("\"0x7\""),                         // nonce
        rpc(&word(50_000_000)),                 // 50 USDC held
        rpc("\"0xfde8\""),                      // 65,000 gas
        rpc(&word(2_000_000_000)),              // L1 data fee
        rpc(&format!("\"{hash}\"")),            // broadcast
    ]);
    let e = Endpoints::default();
    let k = keys();
    let request = SendRequest::new(USDC_BASE, EVM_TO, Amount::Exact(12_500_000));
    let q = quote_prepared(ctx(&t, &e), &k, None, &request, 1000).unwrap();
    assert_eq!(q.amount, 12_500_000);
    assert_eq!(q.recipient, EVM_TO);
    assert_eq!(
        q.fee_asset,
        ExternalAsset::Eth {
            chain: ChainId::Base
        }
    );
    // 78,000 gas at (0.01 + 0.001) gwei, plus the data fee.
    assert_eq!(q.fee, 78_000 * 11_000_000 + 2_000_000_000);
    assert_eq!(q.max_fee, 78_000 * 21_000_000 + 2_500_000_000);
    assert_eq!(q.expires_unix, 1090);
    // The oracle was asked through the address pinned for Base.
    assert!(
        t.request(7)
            .1
            .contains("0x420000000000000000000000000000000000000F")
    );

    let sent = send_prepared(ctx(&t, &e), &k, &q).unwrap();
    assert_eq!(sent.fee, q.fee);
    // The broadcast transaction is exactly the reference one for these fields, except for
    // the fee fields quoted here; its recipient and amount are in the call data.
    let (_, body) = t.request(8);
    assert!(body.contains("a9059cbb0000000000000000000000005aaeb6053f3e94c9b9a09f33669435e7ef1beaed0000000000000000000000000000000000000000000000000000000000bebc20"));
    assert!(body.contains("833589fcd6edb6e08f4c7c32d4f71b54bda02913"));
    assert!(sent.tx_id.starts_with("0x") && sent.tx_id.len() == 66);
}

#[test]
fn stablecoins_without_gas_are_explained_not_failed() {
    let t = script(&[
        rpc("\"0x2105\""),
        rpc("\"0x0\""), // no ETH at all
        rpc(r#"{"baseFeePerGas":"0x989680"}"#),
        rpc("\"0xf4240\""),
        rpc("\"0x0\""),
        rpc(&word(50_000_000)),
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"insufficient funds for gas"}}"#.into(),
    ]);
    let e = Endpoints::default();
    let request = SendRequest::new(USDC_BASE, EVM_TO, Amount::Exact(1_000_000));
    let err = quote_prepared(ctx(&t, &e), &keys(), None, &request, 0).unwrap_err();
    assert!(matches!(err, SendError::NeedsFeeBalance { have: 0, .. }));
    assert!(err.to_string().contains("paid in ETH"));
}

#[test]
fn send_all_ether_leaves_exactly_the_fee_ceiling() {
    let eth = ExternalAsset::Eth {
        chain: ChainId::Ethereum,
    };
    let balance: u128 = 10u128.pow(18);
    let t = script(&[
        rpc("\"0x1\""),
        rpc(&format!("\"0x{balance:x}\"")),
        rpc(r#"{"baseFeePerGas":"0x2540be400"}"#), // 10 gwei
        rpc("\"0x3b9aca00\""),                     // 1 gwei
        rpc("\"0x0\""),
        rpc("\"0x4444\""), // 17,476 → 20,971 with headroom
    ]);
    let e = Endpoints::default();
    let request = SendRequest::new(eth, EVM_TO, Amount::All);
    let q = quote_prepared(ctx(&t, &e), &keys(), None, &request, 0).unwrap();
    let max_fee = 20_971u128 * 21_000_000_000;
    assert_eq!(q.max_fee, max_fee);
    assert_eq!(q.amount, balance - max_fee);

    // More than the balance is a shortfall, with the missing amount.
    let t = script(&[
        rpc("\"0x1\""),
        rpc("\"0x64\""),
        rpc(r#"{"baseFeePerGas":"0x1"}"#),
        rpc("\"0x1\""),
        rpc("\"0x0\""),
        rpc("\"0x5208\""),
    ]);
    let request = SendRequest::new(eth, EVM_TO, Amount::Exact(1000));
    assert!(matches!(
        quote_prepared(ctx(&t, &e), &keys(), None, &request, 0),
        Err(SendError::InsufficientFunds { .. })
    ));
}

#[test]
fn evm_refusals_before_any_request() {
    let t = script(&[rpc("\"0x1\"")]);
    let e = Endpoints::default();
    let k = keys();
    let eth = ExternalAsset::Eth {
        chain: ChainId::Ethereum,
    };
    let own = k.address(ChainId::Ethereum);
    for (asset, to, amount, want) in [
        (eth, "nonsense", Amount::Exact(1), SendError::BadRecipient),
        (eth, own.as_str(), Amount::Exact(1), SendError::SameAccount),
    ] {
        let t = script(&[rpc("\"0x1\"")]);
        assert_eq!(
            quote_prepared(
                ctx(&t, &e),
                &k,
                None,
                &SendRequest::new(asset, to, amount),
                0
            )
            .unwrap_err(),
            want
        );
    }
    let usdt_arb = ExternalAsset::Usdt {
        chain: ChainId::Arbitrum,
    };
    assert_eq!(
        quote_prepared(
            ctx(&t, &e),
            &k,
            None,
            &SendRequest::new(usdt_arb, EVM_TO, Amount::Exact(1)),
            0
        )
        .unwrap_err(),
        SendError::Unsupported
    );
    assert_eq!(
        quote_prepared(
            ctx(&t, &e),
            &k,
            None,
            &SendRequest::new(eth, EVM_TO, Amount::Exact(0)),
            0
        )
        .unwrap_err(),
        SendError::BadAmount
    );
    assert_eq!(t.request_count(), 0);
}

const XRP_TO: &str = "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf";

fn xrp_ledger() -> [String; 2] {
    [
        r#"{"result":{"state":{"validated_ledger":{"reserve_base":1000000,"reserve_inc":200000,"seq":90000000}},"status":"success"}}"#.into(),
        r#"{"result":{"drops":{"open_ledger_fee":"12"},"status":"success"}}"#.into(),
    ]
}

fn xrp_account(balance: u64, flags: u32) -> String {
    format!(
        r#"{{"result":{{"account_data":{{"Balance":"{balance}","Sequence":5,"OwnerCount":1,"Flags":{flags}}},"status":"success"}}}}"#
    )
}

const XRP_MISSING: &str = r#"{"result":{"error":"actNotFound","status":"error"}}"#;

#[test]
fn xrp_payment_with_tag() {
    let [state, fee] = xrp_ledger();
    let t = script(&[
        state,
        fee,
        xrp_account(25_000_000, 0),
        xrp_account(5_000_000, 0x0002_0000), // requires a tag
        r#"{"result":{"engine_result":"tesSUCCESS","status":"success"}}"#.into(),
    ]);
    let e = Endpoints::default();
    let k = keys();
    let mut request = SendRequest::new(ExternalAsset::Xrp, XRP_TO, Amount::Exact(2_500_000));
    request.destination_tag = Some(12345);
    let q = quote_prepared(ctx(&t, &e), &k, None, &request, 0).unwrap();
    assert_eq!(
        (q.amount, q.fee, q.destination_tag),
        (2_500_000, 12, Some(12345))
    );
    let sent = send_prepared(ctx(&t, &e), &k, &q).unwrap();
    assert_eq!(sent.tx_id.len(), 64);
    let entry = sent_entry(&q, &sent, 77, None, None, "rent");
    assert_eq!(entry.counterparty, format!("{XRP_TO} (tag 12345)"));
    assert_eq!((entry.raw_units, entry.fee_raw_units), (2_500_000, 12));
}

#[test]
fn xrp_guard_rails() {
    let e = Endpoints::default();
    let k = keys();
    let run = |mine: String, theirs: String, amount: Amount, tag: Option<u32>| {
        let [state, fee] = xrp_ledger();
        let t = script(&[state, fee, mine, theirs]);
        let mut request = SendRequest::new(ExternalAsset::Xrp, XRP_TO, amount);
        request.destination_tag = tag;
        quote_prepared(ctx(&t, &e), &k, None, &request, 0)
    };
    // No tag for an account that requires one.
    assert_eq!(
        run(
            xrp_account(25_000_000, 0),
            xrp_account(1, 0x0002_0000),
            Amount::Exact(1_000_000),
            None
        )
        .unwrap_err(),
        SendError::DestinationRequiresTag
    );
    // A new account must receive at least the base reserve.
    assert!(matches!(
        run(
            xrp_account(25_000_000, 0),
            XRP_MISSING.into(),
            Amount::Exact(999_999),
            None
        ),
        Err(SendError::BelowMinimumForNewAccount {
            minimum: 1_000_000,
            ..
        })
    ));
    assert!(
        run(
            xrp_account(25_000_000, 0),
            XRP_MISSING.into(),
            Amount::Exact(1_000_000),
            None
        )
        .is_ok()
    );
    // The reserve (1 XRP base + 0.2 for one owned object) cannot be spent.
    let all = run(
        xrp_account(25_000_000, 0),
        xrp_account(1, 0),
        Amount::All,
        None,
    )
    .unwrap();
    assert_eq!(all.amount, 25_000_000 - 1_200_000 - 12);
    assert!(matches!(
        run(
            xrp_account(25_000_000, 0),
            xrp_account(1, 0),
            Amount::Exact(23_800_000),
            None
        ),
        Err(SendError::InsufficientFunds { missing: 12 })
    ));
    // An unfunded wallet.
    assert!(matches!(
        run(
            XRP_MISSING.into(),
            xrp_account(1, 0),
            Amount::Exact(1),
            None
        ),
        Err(SendError::InsufficientFunds { .. })
    ));
}

#[test]
fn xrp_fee_from_a_dishonest_server_is_refused() {
    let t = script(&[
        xrp_ledger()[0].clone(),
        r#"{"result":{"drops":{"open_ledger_fee":"5000000"},"status":"success"}}"#.into(),
    ]);
    let e = Endpoints::default();
    let request = SendRequest::new(ExternalAsset::Xrp, XRP_TO, Amount::Exact(1_000_000));
    assert!(matches!(
        quote_prepared(ctx(&t, &e), &keys(), None, &request, 0),
        Err(SendError::Network(NetError::BadReply(_)))
    ));
}

const SOL_TO: &str = "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAedXXXX";
const SOL_GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const USDC_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";

fn sol_value(value: &str) -> String {
    rpc(&format!(r#"{{"context":{{"slot":1}},"value":{value}}}"#))
}

fn sol_recipient() -> String {
    // Any valid 32-byte key that is not the wallet's own.
    crate::solana::address::to_string(&[9u8; 32])
}

#[test]
fn usdc_on_solana_to_someone_new_discloses_the_account_cost() {
    let _ = SOL_TO;
    let me = keys().address(ChainId::Solana);
    let token_account = format!(
        r#"{{"owner":"{TOKEN_PROGRAM}","data":{{"parsed":{{"info":{{"mint":"{USDC_MINT}","owner":"{me}","tokenAmount":{{"amount":"40000000"}}}}}}}}}}"#
    );
    let signature = crate::base58::encode(crate::base58::BITCOIN, &[7u8; 64]);
    let t = script(&[
        rpc(&format!("\"{SOL_GENESIS}\"")),
        sol_value("10000000"), // 0.01 SOL
        sol_value("null"),     // recipient has no USDC account yet
        rpc(r#"[{"prioritizationFee":1000},{"prioritizationFee":3000}]"#),
        sol_value(&token_account),
        rpc("2039280"),
        sol_value(&format!(
            r#"{{"blockhash":"{USDC_MINT}","lastValidBlockHeight":9}}"#
        )),
        rpc(&format!("\"{signature}\"")),
    ]);
    let e = Endpoints::default();
    let k = keys();
    let asset = ExternalAsset::Usdc {
        chain: ChainId::Solana,
    };
    let mut request = SendRequest::new(asset, &sol_recipient(), Amount::Exact(12_500_000));
    request.memo = Some("Order 42".into());
    request.references = vec![[3u8; 32]];
    let q = quote_prepared(ctx(&t, &e), &k, None, &request, 500).unwrap();
    assert_eq!(q.amount, 12_500_000);
    assert_eq!(q.fee_asset, ExternalAsset::Sol);
    // One signature plus the priority fee on 65,000 units at 1,000 micro-lamports.
    assert_eq!(q.fee, 5000 + 65);
    assert_eq!(q.extra_cost.map(|c| c.0), Some(2_039_280));
    assert_eq!(q.expires_unix, 540);
    let sent = send_prepared(ctx(&t, &e), &k, &q).unwrap();
    assert_eq!(
        crate::base58::decode(crate::base58::BITCOIN, &sent.tx_id)
            .unwrap()
            .len(),
        64
    );
    assert!(t.request(7).1.contains("sendTransaction"));
}

#[test]
fn solana_needs_sol_for_fees_and_respects_rent() {
    let me = keys().address(ChainId::Solana);
    let e = Endpoints::default();
    let k = keys();
    let asset = ExternalAsset::Usdc {
        chain: ChainId::Solana,
    };
    let token_account = format!(
        r#"{{"owner":"{TOKEN_PROGRAM}","data":{{"parsed":{{"info":{{"mint":"{USDC_MINT}","owner":"{me}","tokenAmount":{{"amount":"40000000"}}}}}}}}}}"#
    );
    // USDC but no SOL, and the recipient needs an account opened.
    let t = script(&[
        rpc(&format!("\"{SOL_GENESIS}\"")),
        sol_value("1000"),
        sol_value("null"),
        rpc("[]"),
        sol_value(&token_account),
        rpc("2039280"),
    ]);
    let request = SendRequest::new(asset, &sol_recipient(), Amount::Exact(1_000_000));
    assert_eq!(
        quote_prepared(ctx(&t, &e), &k, None, &request, 0).unwrap_err(),
        SendError::NeedsFeeBalance {
            fee_asset: ExternalAsset::Sol,
            needed: 5000 + 2_039_280,
            have: 1000,
        }
    );

    // SOL: a first payment below the rent minimum to a new address is refused.
    let t = script(&[
        rpc(&format!("\"{SOL_GENESIS}\"")),
        sol_value("1000000000"),
        rpc("[]"),
        rpc("890880"),
        sol_value("null"),
    ]);
    let request = SendRequest::new(ExternalAsset::Sol, &sol_recipient(), Amount::Exact(500_000));
    assert!(matches!(
        quote_prepared(ctx(&t, &e), &k, None, &request, 0),
        Err(SendError::BelowMinimumForNewAccount {
            minimum: 890_880,
            ..
        })
    ));

    // SOL: leaving dust below the rent minimum behind would make the payment fail.
    let t = script(&[
        rpc(&format!("\"{SOL_GENESIS}\"")),
        sol_value("1000000000"),
        rpc("[]"),
        rpc("890880"),
    ]);
    let request = SendRequest::new(
        ExternalAsset::Sol,
        &sol_recipient(),
        Amount::Exact(999_900_000),
    );
    assert!(matches!(
        quote_prepared(ctx(&t, &e), &k, None, &request, 0),
        Err(SendError::InsufficientFunds { .. })
    ));

    // A server on another cluster is refused before anything else is asked.
    let t = script(&[rpc("\"EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG\"")]);
    let request = SendRequest::new(ExternalAsset::Sol, &sol_recipient(), Amount::All);
    assert!(matches!(
        quote_prepared(ctx(&t, &e), &k, None, &request, 0),
        Err(SendError::Network(_))
    ));
    assert_eq!(t.request_count(), 1);
}

fn btc_account() -> UtxoAccount {
    UtxoAccount {
        utxos: vec![
            Utxo {
                txid: txid_from_hex(
                    "9caddcb50b760d61a1ce33a7b8484134cb634227f8537c706ff000c8a9f9285c",
                )
                .unwrap(),
                vout: 1,
                value: 150_000,
                branch: Branch::Receive,
                index: 0,
                confirmed: true,
            },
            // Someone else's unconfirmed payment: not spendable yet.
            Utxo {
                txid: txid_from_hex(
                    "61d8c11defd63395feb2cfbf0f649a7d502577a447269942b11fd862d5fc28df",
                )
                .unwrap(),
                vout: 0,
                value: 900_000,
                branch: Branch::Receive,
                index: 1,
                confirmed: false,
            },
        ],
        next_receive: 2,
        next_change: 3,
    }
}

#[test]
fn bitcoin_payment_uses_confirmed_coins_and_the_next_change_address() {
    let posted = Mutex::new(String::new());
    let router = Router(|url: &str, body: &str| {
        if url.ends_with("/fee-estimates") {
            Ok(r#"{"2":12.0,"6":5.0,"144":1.0}"#.to_owned())
        } else if url.ends_with("/tx") {
            *posted.lock().unwrap() = body.to_owned();
            Ok("00".repeat(32))
        } else {
            Err(NetError::Status(404))
        }
    });
    let e = Endpoints::default();
    let k = keys();
    let to = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
    let request = SendRequest::new(ExternalAsset::Btc, to, Amount::Exact(50_000));
    let account = btc_account();
    let q = quote_prepared(ctx(&router, &e), &k, Some(&account), &request, 0).unwrap();
    assert_eq!(q.amount, 50_000);
    // One input, a Taproot output and change, at 5 units per virtual byte.
    assert!((700..=800).contains(&q.fee), "{}", q.fee);
    let Plan::Utxo(plan) = &q.plan else { panic!() };
    assert_eq!(plan.selection.inputs.len(), 1);
    assert!(plan.selection.inputs[0].confirmed);
    assert_eq!(plan.change.as_ref().unwrap().index, 3);
    assert_eq!(plan.selection.change, 150_000 - 50_000 - q.fee as u64);

    let sent = send_prepared(ctx(&router, &e), &k, &q).unwrap();
    assert_eq!(sent.fee, q.fee);
    let raw = posted.lock().unwrap().clone();
    assert!(raw.starts_with("02000000000101"));
    // The spent coin, byte-reversed, and the replace-by-fee sequence number.
    assert!(
        raw.contains("5c28f9a9c800f06f707c53f8274263cb344148b8a733cea1610d760bb5dcad9c01000000")
    );
    assert!(raw.contains("fdffffff"));

    // The unconfirmed coin from someone else does not count toward what can be sent.
    let request = SendRequest::new(ExternalAsset::Btc, to, Amount::Exact(500_000));
    assert!(matches!(
        quote_prepared(ctx(&router, &e), &k, Some(&account), &request, 0),
        Err(SendError::InsufficientFunds { .. })
    ));
    // A Litecoin address is not a Bitcoin recipient.
    let request = SendRequest::new(
        ExternalAsset::Btc,
        "ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25",
        Amount::Exact(50_000),
    );
    assert_eq!(
        quote_prepared(ctx(&router, &e), &k, Some(&account), &request, 0).unwrap_err(),
        SendError::BadRecipient
    );
}

#[test]
fn bitcoin_scan_finds_coins_and_next_addresses() {
    let k = keys();
    let used_receive = k
        .utxo_address(ChainId::Bitcoin, Branch::Receive, 1)
        .unwrap();
    let used_change = k.utxo_address(ChainId::Bitcoin, Branch::Change, 0).unwrap();
    let requests = Mutex::new(0u32);
    let router = Router(|url: &str, _: &str| {
        *requests.lock().unwrap() += 1;
        let stats = |funded: u64, txs: u64| {
            format!(
                r#"{{"chain_stats":{{"funded_txo_sum":{funded},"spent_txo_sum":0,"tx_count":{txs}}},"mempool_stats":{{"funded_txo_sum":0,"spent_txo_sum":0,"tx_count":0}}}}"#
            )
        };
        let utxo = |value: u64| {
            format!(
                r#"[{{"txid":"9caddcb50b760d61a1ce33a7b8484134cb634227f8537c706ff000c8a9f9285c","vout":0,"value":{value},"status":{{"confirmed":true}}}}]"#
            )
        };
        Ok(if url.ends_with(&format!("{used_receive}/utxo")) {
            utxo(70_000)
        } else if url.ends_with(&format!("{used_change}/utxo")) {
            utxo(30_000)
        } else if url.ends_with(&used_receive) {
            stats(70_000, 1)
        } else if url.ends_with(&used_change) {
            stats(30_000, 2)
        } else {
            stats(0, 0)
        })
    });
    let e = Endpoints::default();
    let deep = refresh(
        ctx(&router, &e),
        &k,
        ChainId::Bitcoin,
        ScanDepth::Deep,
        None,
        9,
    )
    .unwrap();
    assert_eq!(deep.balance(ExternalAsset::Btc), 100_000);
    let account = deep.account.clone().unwrap();
    assert_eq!((account.next_receive, account.next_change), (2, 1));
    assert_eq!(account.utxos.len(), 2);
    // The address shown for receiving is the first unused one.
    assert_eq!(
        deep.receive_address,
        k.utxo_address(ChainId::Bitcoin, Branch::Receive, 2)
            .unwrap()
    );
    // 22 receive and 21 change addresses checked, plus two coin lists.
    assert_eq!(*requests.lock().unwrap(), 22 + 21 + 2);

    *requests.lock().unwrap() = 0;
    let light = refresh(
        ctx(&router, &e),
        &k,
        ChainId::Bitcoin,
        ScanDepth::Light,
        Some(&account),
        10,
    )
    .unwrap();
    assert_eq!(light.account.unwrap(), account);
    // Known addresses plus one new one on each branch.
    assert_eq!(*requests.lock().unwrap(), 3 + 2 + 2);
}

#[test]
fn snapshots_of_account_chains_and_arrivals() {
    let e = Endpoints::default();
    let k = keys();
    // Base: ETH and USDC.
    let t = script(&[rpc("\"0x2105\""), rpc("\"0x5\""), rpc(&word(7_000_000))]);
    let base = refresh(ctx(&t, &e), &k, ChainId::Base, ScanDepth::Light, None, 100).unwrap();
    assert_eq!(
        base.balance(ExternalAsset::Eth {
            chain: ChainId::Base
        }),
        5
    );
    assert_eq!(base.balance(USDC_BASE), 7_000_000);
    // XRP: the reserve is reported as locked.
    let [state, fee] = xrp_ledger();
    let t = script(&[xrp_account(25_000_000, 0), state, fee]);
    let xrp = refresh(ctx(&t, &e), &k, ChainId::Xrpl, ScanDepth::Light, None, 100).unwrap();
    assert_eq!(
        (xrp.balance(ExternalAsset::Xrp), xrp.locked),
        (25_000_000, 1_200_000)
    );
    let t = script(&[XRP_MISSING.into()]);
    let empty = refresh(ctx(&t, &e), &k, ChainId::Xrpl, ScanDepth::Light, None, 50).unwrap();
    assert_eq!(empty.balance(ExternalAsset::Xrp), 0);

    // A balance that rose becomes a "received" entry, valued when a rate is at hand.
    let entries = observe_received(&empty, &xrp, |_| {
        Some(Rate {
            currency: "AUD".into(),
            unit_rate_micros: 4_000_000,
            source: "Coinbase".into(),
            fetched_unix: 100,
        })
    });
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].raw_units, 25_000_000);
    assert_eq!(entries[0].valuation.as_ref().unwrap().total_cents, 10_000);
    assert!(observe_received(&xrp, &empty, |_| None).is_empty());
    assert!(observe_received(&xrp, &xrp, |_| None).is_empty());
}

#[test]
fn practice_keys_cannot_be_used_on_mainnet() {
    let seed = [1u8; 32];
    let practice = ExternalKeys::derive(&seed, Network::Practice).unwrap();
    let t = script(&[]);
    let e = Endpoints::default();
    let request = SendRequest::new(ExternalAsset::Xrp, XRP_TO, Amount::Exact(1));
    assert_eq!(
        quote_prepared(ctx(&t, &e), &practice, None, &request, 0).unwrap_err(),
        SendError::Unsupported
    );
}

#[test]
fn the_apps_can_price_bitcoin_and_refuse_every_other_coin() {
    let t = script(&[]);
    let e = Endpoints::default();
    let keys = keys();
    for asset in [
        ExternalAsset::Ltc,
        ExternalAsset::Eth {
            chain: ChainId::Ethereum,
        },
        ExternalAsset::Sol,
        ExternalAsset::Xrp,
    ] {
        let request = SendRequest::new(asset, "recipient", Amount::Exact(1));
        assert_eq!(
            quote(ctx(&t, &e), &keys, None, &request, 0).unwrap_err(),
            SendError::Unsupported,
            "{asset:?}"
        );
    }
}
