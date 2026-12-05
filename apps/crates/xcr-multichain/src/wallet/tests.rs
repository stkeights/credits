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
    let Plan::Utxo(plan) = &q.plan;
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

fn snapshot(units: u128, at: u64) -> ChainSnapshot {
    ChainSnapshot {
        chain: ChainId::Bitcoin,
        balances: vec![(ExternalAsset::Btc, units)],
        locked: 0,
        unconfirmed: 0,
        receive_address: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into(),
        account: None,
        fetched_unix: at,
    }
}

#[test]
fn a_rise_in_the_balance_is_recorded_as_received() {
    let empty = snapshot(0, 50);
    let later = snapshot(25_000_000, 100);
    let entries = observe_received(&empty, &later, |_| {
        Some(Rate {
            currency: "AUD".into(),
            unit_rate_micros: 4_000_000,
            source: "Coinbase".into(),
            fetched_unix: 100,
        })
    });
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].raw_units, 25_000_000);
    // 0.25 BTC at 4 AUD per coin is 1.00 AUD.
    assert_eq!(entries[0].valuation.as_ref().unwrap().total_cents, 100);
    assert!(observe_received(&later, &empty, |_| None).is_empty());
    assert!(observe_received(&later, &later, |_| None).is_empty());
}

#[test]
fn practice_keys_cannot_be_used_on_mainnet() {
    let seed = [1u8; 32];
    let practice = ExternalKeys::derive(&seed, Network::Practice).unwrap();
    let t = script(&[]);
    let e = Endpoints::default();
    let request = SendRequest::new(
        ExternalAsset::Ltc,
        "ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25",
        Amount::Exact(1),
    );
    assert_eq!(
        quote_prepared(ctx(&t, &e), &practice, None, &request, 0).unwrap_err(),
        SendError::Unsupported
    );
}

#[test]
fn the_apps_price_bitcoin_and_litecoin() {
    let t = script(&[]);
    let e = Endpoints::default();
    let keys = keys();
    for asset in [ExternalAsset::Btc, ExternalAsset::Ltc] {
        assert!(asset.offered_at_launch());
        let request = SendRequest::new(asset, "recipient", Amount::Exact(1));
        assert_ne!(
            quote(ctx(&t, &e), &keys, None, &request, 0).unwrap_err(),
            SendError::Unsupported,
            "{asset:?}"
        );
    }
}
