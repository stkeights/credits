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

//! The engine step by step against a scripted Bitcoin server: turning on, money arriving,
//! sending, a payment still waiting for a block, a payment no server acknowledged, and a
//! server that lags.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::core::{Core, Msg, Shared, reconcile};
use super::view::QuoteState;
use super::{Action, store};
use crate::asset::{ChainId, ExternalAsset, Network};
use crate::ledger::EntryKind;
use crate::net::NetError;
use crate::net::jsonrpc::testing::Router;
use crate::wallet::{Amount, SendRequest};

const COIN: ExternalAsset = ExternalAsset::Btc;
const TO: &str = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
const SEED: [u8; 32] = [9; 32];
const START: u64 = 50_000_000;
const FUNDING_TX: &str = "9caddcb50b760d61a1ce33a7b8484134cb634227f8537c706ff000c8a9f9285c";

/// What the pretend Bitcoin server holds.
struct Chain {
    sats: u64,
    /// The payment the wallet broadcast is in a block.
    payment_confirmed: bool,
    broadcast: Result<(), NetError>,
    requests: u32,
    prices: u32,
    funded_address: String,
}

fn address_in(url: &str) -> Option<&str> {
    let rest = url.split("/address/").nth(1)?;
    Some(rest.split(['/', '?']).next().unwrap_or(rest))
}

fn stats(funded: u64, txs: u64) -> String {
    format!(
        r#"{{"chain_stats":{{"funded_txo_sum":{funded},"spent_txo_sum":0,"tx_count":{txs}}},"mempool_stats":{{"funded_txo_sum":0,"spent_txo_sum":0,"tx_count":0}}}}"#
    )
}

fn server(chain: Arc<Mutex<Chain>>) -> Router<impl Fn(&str, &str) -> Result<String, NetError>> {
    Router(move |url: &str, _: &str| {
        let mut c = chain.lock().unwrap();
        c.requests += 1;
        if url.contains("coinbase") || url.contains("coingecko") {
            c.prices += 1;
            return Ok(r#"{"data":{"rates":{"AUD":"5000"}}}"#.into());
        }
        if url.contains("/fee-estimates") {
            return Ok(r#"{"2":12.0,"6":5.0,"144":1.0}"#.into());
        }
        if url.contains("/tx/") && url.contains("/status") {
            return if c.payment_confirmed {
                Ok(r#"{"confirmed":true}"#.into())
            } else {
                Err(NetError::Status(404))
            };
        }
        if url.ends_with("/tx") {
            c.broadcast.clone()?;
            return Ok("ab".repeat(32));
        }
        let Some(addr) = address_in(url) else {
            return Err(NetError::Unreachable("not scripted".into()));
        };
        let bitcoin = url.contains("mempool.space") || url.contains("blockstream.info");
        if bitcoin && c.funded_address.is_empty() {
            c.funded_address = addr.to_owned();
        }
        let funded = bitcoin && c.funded_address == addr && c.sats > 0;
        if url.contains("/utxo") {
            return Ok(if funded {
                format!(
                    r#"[{{"txid":"{FUNDING_TX}","vout":0,"value":{},"status":{{"confirmed":true}}}}]"#,
                    c.sats
                )
            } else {
                "[]".into()
            });
        }
        Ok(if funded {
            stats(c.sats, 1)
        } else {
            stats(0, 0)
        })
    })
}

struct Rig {
    core: Core,
    shared: Arc<Shared>,
    chain: Arc<Mutex<Chain>>,
    dir: PathBuf,
}

impl Rig {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("xcr-mc-app-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        fs::write(store::settings_path(&dir), "rates=off\n").unwrap();
        let chain = Arc::new(Mutex::new(Chain {
            sats: START,
            payment_confirmed: false,
            broadcast: Ok(()),
            requests: 0,
            prices: 0,
            funded_address: String::new(),
        }));
        let shared = Arc::new(Shared::default());
        let core = Core::new(
            Arc::new(server(Arc::clone(&chain))),
            Arc::clone(&shared),
            Arc::new(|| {}),
        );
        let mut rig = Self {
            core,
            shared,
            chain,
            dir,
        };
        rig.unlock(0);
        rig
    }

    fn unlock(&mut self, now: u64) {
        let lock_epoch = self
            .shared
            .lock_epoch
            .load(std::sync::atomic::Ordering::SeqCst);
        self.core.handle(
            Msg::Unlock {
                master_seed: Zeroizing::new(SEED),
                network: Network::Mainnet,
                dir: self.dir.clone(),
                lock_epoch,
            },
            now,
        );
    }

    fn act(&mut self, action: Action, now: u64) {
        self.core.handle(Msg::Act(action), now);
    }

    fn poll(&mut self, now: u64) {
        self.core.poll_chain(ChainId::Bitcoin, now);
        self.core.publish();
    }

    fn view(&self) -> Arc<super::View> {
        Arc::clone(&self.shared.view.lock().unwrap())
    }

    fn kinds(&self) -> Vec<(EntryKind, u128)> {
        let ledger = self.shared.ledger.lock().unwrap();
        ledger
            .entries()
            .iter()
            .map(|e| (e.kind, e.raw_units))
            .collect()
    }

    fn pay(&mut self, units: u128, now: u64) -> u128 {
        let request = SendRequest::new(COIN, TO, Amount::Exact(units));
        self.act(
            Action::Quote {
                request,
                memo: "Invoice 7".into(),
            },
            now,
        );
        let fee = match &self.view().quote {
            QuoteState::Ready(ready) => ready.quote.fee,
            other => panic!("{other:?}"),
        };
        self.act(Action::ConfirmSend, now + 1);
        fee
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn nothing_is_asked_of_any_server_until_turned_on() {
    let mut rig = Rig::new("off");
    for now in 0..120 {
        rig.core.tick(now);
    }
    assert_eq!(rig.chain.lock().unwrap().requests, 0);
    assert!(rig.view().unlocked && !rig.view().enabled);
    // The address to receive at needs no server.
    assert!(
        rig.view()
            .chain(ChainId::Bitcoin)
            .unwrap()
            .address
            .starts_with("bc1")
    );

    rig.act(Action::SetEnabled(true), 120);
    rig.core.tick(121);
    assert!(rig.chain.lock().unwrap().requests > 0);
    // The choice is kept for next time.
    assert!(store::Settings::load(&rig.dir).enabled);
}

#[test]
fn what_is_already_there_is_not_received_but_what_arrives_later_is() {
    let mut rig = Rig::new("receive");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    assert_eq!(rig.view().holding(COIN).unwrap().units, Some(START as u128));
    assert!(rig.kinds().is_empty());

    rig.chain.lock().unwrap().sats += 2_500_000;
    rig.poll(40);
    assert_eq!(rig.kinds(), vec![(EntryKind::Received, 2_500_000)]);
    assert_eq!(
        rig.view().notice.as_ref().unwrap().text,
        "Received 0.025 BTC"
    );
    // The same balance again records nothing more, and the history survives a lock.
    rig.poll(70);
    rig.core.handle(Msg::Lock, 80);
    assert!(rig.shared.keys.lock().unwrap().is_none());
    assert!(rig.kinds().is_empty());
    rig.unlock(90);
    assert_eq!(rig.kinds(), vec![(EntryKind::Received, 2_500_000)]);
}

#[test]
fn money_that_arrived_while_the_wallet_was_closed_is_recorded_without_a_guessed_value() {
    let mut rig = Rig::new("closed");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    rig.core.handle(Msg::Lock, 20);
    rig.chain.lock().unwrap().sats += 1_000_000;
    rig.unlock(500_000);
    rig.poll(500_000);
    let ledger = rig.shared.ledger.lock().unwrap();
    let entry = &ledger.entries()[0];
    assert_eq!(entry.valuation, None);
    assert!(
        entry.memo.contains("while the wallet was not open"),
        "{}",
        entry.memo
    );
    assert!(entry.memo.contains("1970-01-01"));
}

#[test]
fn a_payment_is_recorded_once_and_its_own_cost_is_never_counted_as_arriving() {
    let mut rig = Rig::new("send");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    let fee = rig.pay(12_500_000, 20);
    assert_eq!(rig.kinds(), vec![(EntryKind::Sent, 12_500_000)]);
    assert_eq!(rig.view().pending.len(), 1);
    assert!(rig.view().notice.as_ref().unwrap().ok);

    // A second payment on the chain waits for the first.
    let again = SendRequest::new(COIN, TO, Amount::Exact(1));
    rig.act(
        Action::Quote {
            request: again,
            memo: String::new(),
        },
        25,
    );
    assert!(
        matches!(&rig.view().quote, QuoteState::Failed(why) if why.contains("still confirming"))
    );

    // Not included yet: still waiting, and a balance that has not moved is left alone.
    rig.poll(30);
    assert_eq!(rig.view().pending.len(), 1);

    // In a block. The fee is the one quoted, and 0.03 BTC arrived meanwhile.
    {
        let mut c = rig.chain.lock().unwrap();
        c.payment_confirmed = true;
        c.sats = START - 12_500_000 - fee as u64 + 3_000_000;
    }
    rig.poll(60);
    assert!(rig.view().pending.is_empty());
    assert!(
        rig.view()
            .notice
            .as_ref()
            .unwrap()
            .text
            .contains("is confirmed")
    );
    // Too soon after settling to trust the balances.
    assert_eq!(rig.kinds().len(), 1);
    rig.poll(130);
    assert_eq!(
        rig.kinds(),
        vec![
            (EntryKind::Sent, 12_500_000),
            (EntryKind::Received, 3_000_000)
        ]
    );
    // The payment's record carries who was paid and what for.
    let ledger = rig.shared.ledger.lock().unwrap();
    assert_eq!(ledger.entries()[0].counterparty, TO);
    assert_eq!(ledger.entries()[0].memo, "Invoice 7");
}

#[test]
fn an_unconfirmed_payment_is_not_recorded_as_failed() {
    let mut rig = Rig::new("pending");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    rig.pay(5_000_000, 20);
    rig.poll(60);
    assert_eq!(rig.kinds(), vec![(EntryKind::Sent, 5_000_000)]);
    assert_eq!(rig.view().pending.len(), 1);
    assert!(
        !rig.view()
            .notice
            .as_ref()
            .unwrap()
            .text
            .contains("failed on the network")
    );
}

#[test]
fn a_payment_no_server_acknowledged_is_followed_then_taken_back() {
    let mut rig = Rig::new("unack");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    rig.chain.lock().unwrap().broadcast = Err(NetError::Unreachable("timed out".into()));
    rig.pay(5_000_000, 20);
    // Treated as sent: recorded, followed, and the owner is told not to send it again.
    assert_eq!(rig.kinds(), vec![(EntryKind::Sent, 5_000_000)]);
    assert!(rig.view().pending[0].unacknowledged);
    let notice = rig.view().notice.clone().unwrap();
    assert!(!notice.ok && notice.text.contains("do not send it again"));
    // It survives the app closing.
    rig.core.handle(Msg::Lock, 30);
    rig.unlock(40);
    assert_eq!(rig.view().pending.len(), 1);

    // Never seen within half an hour: it did not leave.
    rig.poll(1000);
    assert_eq!(rig.view().pending.len(), 1);
    rig.poll(21 + 1800 + 1);
    assert!(rig.view().pending.is_empty());
    assert!(rig.kinds().is_empty());
    assert!(
        rig.view()
            .notice
            .as_ref()
            .unwrap()
            .text
            .contains("did not reach the network")
    );
}

#[test]
fn a_refused_payment_is_not_recorded() {
    let mut rig = Rig::new("refused");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    rig.chain.lock().unwrap().broadcast = Err(NetError::Status(400));
    rig.pay(5_000_000, 20);
    assert!(rig.kinds().is_empty());
    assert!(rig.view().pending.is_empty());
    assert!(matches!(&rig.view().quote, QuoteState::Failed(why) if why.contains("HTTP 400")));
}

#[test]
fn an_expired_quote_is_not_signed() {
    let mut rig = Rig::new("expired");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    let request = SendRequest::new(COIN, TO, Amount::Exact(1_000_000));
    rig.act(
        Action::Quote {
            request,
            memo: String::new(),
        },
        20,
    );
    rig.act(Action::ConfirmSend, 20 + 3600);
    assert!(matches!(&rig.view().quote, QuoteState::Failed(why) if why.contains("run out")));
    assert!(rig.kinds().is_empty());
}

#[test]
fn a_server_that_lags_cannot_make_money_arrive_twice() {
    let mut rig = Rig::new("lag");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    rig.chain.lock().unwrap().sats = 60_000_000;
    rig.poll(40);
    assert_eq!(rig.kinds(), vec![(EntryKind::Received, 10_000_000)]);
    // One read from a server a block behind, then a current one again.
    rig.chain.lock().unwrap().sats = 50_000_000;
    rig.poll(70);
    rig.chain.lock().unwrap().sats = 60_000_000;
    rig.poll(100);
    assert_eq!(rig.kinds().len(), 1);
    // A lower balance seen twice running is real (spent from another wallet with the same
    // keys); money arriving after that counts from the lower balance.
    rig.chain.lock().unwrap().sats = 40_000_000;
    rig.poll(130);
    rig.poll(160);
    rig.chain.lock().unwrap().sats = 41_000_000;
    rig.poll(190);
    assert_eq!(
        rig.kinds(),
        vec![
            (EntryKind::Received, 10_000_000),
            (EntryKind::Received, 1_000_000)
        ]
    );
}

#[test]
fn reconcile_rules() {
    let r = reconcile(
        &[(ExternalAsset::Btc, 100), (ExternalAsset::Ltc, 50)],
        &[(ExternalAsset::Btc, 104), (ExternalAsset::Ltc, 50)],
        &[(ExternalAsset::Btc, 5)],
        &[],
    );
    assert!(
        r.received.is_empty(),
        "a fee under its estimate is not income"
    );
    assert_eq!(
        r.balances,
        vec![(ExternalAsset::Btc, 104), (ExternalAsset::Ltc, 50)]
    );

    let r = reconcile(
        &[(ExternalAsset::Btc, 100)],
        &[(ExternalAsset::Btc, 106)],
        &[(ExternalAsset::Btc, 5)],
        &[],
    );
    assert_eq!(r.received, vec![(ExternalAsset::Btc, 100, 106)]);

    let r = reconcile(
        &[(ExternalAsset::Btc, 100)],
        &[(ExternalAsset::Btc, 90)],
        &[],
        &[],
    );
    assert_eq!(
        (r.balances, r.lower),
        (
            vec![(ExternalAsset::Btc, 100)],
            vec![(ExternalAsset::Btc, 90)]
        )
    );
    let r = reconcile(
        &[(ExternalAsset::Btc, 100)],
        &[(ExternalAsset::Btc, 90)],
        &[],
        &[(ExternalAsset::Btc, 90)],
    );
    assert_eq!(
        (r.balances, r.lower),
        (vec![(ExternalAsset::Btc, 90)], vec![])
    );
    // A different lower balance starts the wait again.
    let r = reconcile(
        &[(ExternalAsset::Btc, 100)],
        &[(ExternalAsset::Btc, 80)],
        &[],
        &[(ExternalAsset::Btc, 90)],
    );
    assert_eq!(r.balances, vec![(ExternalAsset::Btc, 100)]);

    // An asset never seen before counts from zero.
    let r = reconcile(&[], &[(ExternalAsset::Ltc, 7)], &[], &[]);
    assert_eq!(r.received, vec![(ExternalAsset::Ltc, 0, 7)]);
}

#[test]
fn a_history_that_will_not_open_is_set_aside_not_overwritten() {
    let mut rig = Rig::new("aside");
    let path = store::history_path(&rig.dir, Network::Mainnet);
    fs::write(&path, b"not a history file at all, but maybe a tax record").unwrap();
    rig.unlock(77);
    assert!(
        rig.view()
            .notice
            .as_ref()
            .unwrap()
            .text
            .contains("set aside")
    );
    let mut aside = path.clone().into_os_string();
    aside.push(".unreadable-77");
    assert_eq!(
        fs::read(PathBuf::from(aside)).unwrap(),
        b"not a history file at all, but maybe a tax record"
    );
}

#[test]
fn test_coins_are_never_priced() {
    let dir = std::env::temp_dir().join(format!("xcr-mc-app-practice-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
    let chain = Arc::new(Mutex::new(Chain {
        sats: 100_000_000,
        payment_confirmed: false,
        broadcast: Ok(()),
        requests: 0,
        prices: 0,
        funded_address: String::new(),
    }));
    let shared = Arc::new(Shared::default());
    let mut core = Core::new(
        Arc::new(server(Arc::clone(&chain))),
        Arc::clone(&shared),
        Arc::new(|| {}),
    );
    core.handle(
        Msg::Unlock {
            master_seed: Zeroizing::new(SEED),
            network: Network::Practice,
            dir: dir.clone(),
            lock_epoch: shared.lock_epoch.load(std::sync::atomic::Ordering::SeqCst),
        },
        0,
    );
    core.handle(Msg::Act(Action::SetEnabled(true)), 0);
    for now in 1..600 {
        core.tick(now);
    }
    let view = shared.view.lock().unwrap().clone();
    let btc = view
        .holding(ExternalAsset::Btc)
        .expect("Bitcoin Signet is listed");
    assert_eq!(btc.units, Some(100_000_000));
    assert_eq!(btc.cents, None);
    assert_eq!(view.total_cents(), None);
    {
        let guard = chain.lock().unwrap();
        assert!(guard.requests > 0);
        assert_eq!(guard.prices, 0);
    }

    // Quoting a payment on Practice must not fetch fiat prices either.
    core.handle(
        Msg::Act(Action::Quote {
            request: SendRequest::new(
                ExternalAsset::Btc,
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
                Amount::Exact(100_000),
            ),
            memo: String::new(),
        }),
        601,
    );
    core.handle(
        Msg::Act(Action::SetRateSource(crate::rates::RateSource::Custom(
            "https://rates.example/v1?foo=1".into(),
        ))),
        602,
    );
    assert_ne!(
        shared.view.lock().unwrap().rate_source,
        crate::rates::RateSource::Custom("https://rates.example/v1?foo=1".into())
    );
    assert_eq!(chain.lock().unwrap().prices, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lock_immediately_cancels_publish_and_clears_view_and_ledger() {
    let mut rig = Rig::new("lock-cancel");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    rig.chain.lock().unwrap().sats += 500_000;
    rig.poll(40);
    assert!(rig.view().unlocked);
    assert!(!rig.kinds().is_empty());

    // Simulate synchronous Engine::lock() while Core still holds its session.
    rig.shared
        .lock_epoch
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    rig.shared
        .cancel
        .lock()
        .unwrap()
        .store(true, std::sync::atomic::Ordering::SeqCst);
    *rig.shared.keys.lock().unwrap() = None;
    *rig.shared.ledger.lock().unwrap() = crate::ledger::Ledger::default();
    *rig.shared.view.lock().unwrap() = Arc::new(super::View::default());

    // Any in-flight publish from the worker must NOT overwrite the locked view.
    rig.core.publish();
    assert!(!rig.view().unlocked);
    assert!(rig.view().holdings.is_empty());
    assert!(rig.kinds().is_empty());
}

#[cfg(feature = "evm")]
mod evm_engine_tests {
    use super::*;

    const USDC: ExternalAsset = ExternalAsset::Usdc {
        chain: ChainId::Base,
    };
    const EVM_TO: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";

    struct EvmChain {
        eth: u128,
        usdc: u128,
        receipt: Option<bool>,
        broadcast: Result<(), NetError>,
    }

    fn evm_server(
        chain: Arc<Mutex<EvmChain>>,
    ) -> Router<impl Fn(&str, &str) -> Result<String, NetError>> {
        Router(move |url: &str, body: &str| {
            let c = chain.lock().unwrap();
            if !url.contains("base.org") {
                return Err(NetError::Unreachable("not scripted".into()));
            }
            let ok =
                |result: String| Ok(format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#));
            let has = |method: &str| body.contains(&format!("\"{method}\""));
            if has("eth_chainId") {
                ok("\"0x2105\"".into())
            } else if has("eth_getBalance") {
                ok(format!("\"0x{:x}\"", c.eth))
            } else if has("eth_call") && body.contains("70a08231") {
                ok(format!("\"0x{:064x}\"", c.usdc))
            } else if has("eth_call") {
                ok(format!("\"0x{:064x}\"", 1_000_000_000u64))
            } else if has("eth_getBlockByNumber") {
                ok(r#"{"baseFeePerGas":"0x989680"}"#.into())
            } else if has("eth_maxPriorityFeePerGas") {
                ok("\"0xf4240\"".into())
            } else if has("eth_getTransactionCount") {
                ok("\"0x1\"".into())
            } else if has("eth_estimateGas") {
                ok("\"0xfde8\"".into())
            } else if has("eth_sendRawTransaction") {
                c.broadcast.clone()?;
                let raw_hex = body
                    .split("\"params\":[\"0x")
                    .nth(1)
                    .and_then(|s| s.split('"').next())
                    .expect("raw tx param");
                let raw = crate::hex::decode(raw_hex).expect("hex raw tx");
                ok(format!(
                    "\"0x{}\"",
                    crate::hex::encode(&crate::hash::keccak256(&raw))
                ))
            } else if has("eth_getTransactionReceipt") {
                ok(match c.receipt {
                    None => "null".into(),
                    Some(good) => format!(r#"{{"status":"0x{}"}}"#, u8::from(good)),
                })
            } else {
                Err(NetError::BadReply("unscripted".into()))
            }
        })
    }

    #[test]
    fn a_reverted_payment_becomes_a_fee_only_record() {
        let dir = std::env::temp_dir().join(format!("xcr-mc-app-evm-rev-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        fs::write(store::settings_path(&dir), "rates=off\n").unwrap();
        let chain = Arc::new(Mutex::new(EvmChain {
            eth: 1_000_000_000_000_000,
            usdc: 50_000_000,
            receipt: None,
            broadcast: Ok(()),
        }));
        let shared = Arc::new(Shared::default());
        let mut core = Core::new_prepared(
            Arc::new(evm_server(Arc::clone(&chain))),
            Arc::clone(&shared),
            Arc::new(|| {}),
        );
        core.handle(
            Msg::Unlock {
                master_seed: Zeroizing::new(SEED),
                network: Network::Mainnet,
                dir: dir.clone(),
                lock_epoch: shared.lock_epoch.load(std::sync::atomic::Ordering::SeqCst),
            },
            0,
        );
        core.handle(Msg::Act(Action::SetEnabled(true)), 10);
        core.poll_chain(ChainId::Base, 10);
        core.publish();
        core.handle(
            Msg::Act(Action::Quote {
                request: SendRequest::new(USDC, EVM_TO, Amount::Exact(5_000_000)),
                memo: "invoice 7".into(),
            }),
            20,
        );
        assert!(matches!(
            shared.view.lock().unwrap().quote,
            QuoteState::Ready(_)
        ));
        core.handle(Msg::Act(Action::ConfirmSend), 21);
        {
            let mut c = chain.lock().unwrap();
            c.receipt = Some(false);
            c.eth -= 2_000_000_000;
        }
        core.poll_chain(ChainId::Base, 60);
        core.publish();
        let kinds: Vec<(EntryKind, u128)> = shared
            .ledger
            .lock()
            .unwrap()
            .entries()
            .iter()
            .map(|e| (e.kind, e.raw_units))
            .collect();
        assert_eq!(kinds, vec![(EntryKind::FeeOnly, 0)]);
        assert!(
            shared
                .view
                .lock()
                .unwrap()
                .notice
                .as_ref()
                .unwrap()
                .text
                .contains("failed on the network")
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
