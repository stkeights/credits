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

//! The engine step by step against a scripted Base server: turning on, money arriving,
//! sending, a failed payment, a payment no server acknowledged, and a server that lags.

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

const USDC: ExternalAsset = ExternalAsset::Usdc {
    chain: ChainId::Base,
};
const ETH: ExternalAsset = ExternalAsset::Eth {
    chain: ChainId::Base,
};
const TO: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const SEED: [u8; 32] = [9; 32];

/// What the pretend Base server holds.
struct Chain {
    eth: u128,
    usdc: u128,
    /// `None`: not included yet. `Some(ok)`: included, succeeded or reverted.
    receipt: Option<bool>,
    broadcast: Result<(), NetError>,
    requests: u32,
}

fn server(chain: Arc<Mutex<Chain>>) -> Router<impl Fn(&str, &str) -> Result<String, NetError>> {
    Router(move |url: &str, body: &str| {
        let mut c = chain.lock().unwrap();
        c.requests += 1;
        if !url.contains("base.org") {
            return Err(NetError::Unreachable("not scripted".into()));
        }
        let ok = |result: String| Ok(format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#));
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
            ok(format!("\"0x{}\"", "ab".repeat(32)))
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
        fs::create_dir_all(&dir).unwrap();
        fs::write(store::settings_path(&dir), "rates=off\n").unwrap();
        let chain = Arc::new(Mutex::new(Chain {
            eth: 1_000_000_000_000_000,
            usdc: 50_000_000,
            receipt: None,
            broadcast: Ok(()),
            requests: 0,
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
        self.core.handle(
            Msg::Unlock {
                master_seed: Zeroizing::new(SEED),
                network: Network::Mainnet,
                dir: self.dir.clone(),
            },
            now,
        );
    }

    fn act(&mut self, action: Action, now: u64) {
        self.core.handle(Msg::Act(action), now);
    }

    fn poll(&mut self, now: u64) {
        self.core.poll_chain(ChainId::Base, now);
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

    fn pay(&mut self, units: u128, now: u64) {
        let request = SendRequest::new(USDC, TO, Amount::Exact(units));
        self.act(
            Action::Quote {
                request,
                memo: "Invoice 7".into(),
            },
            now,
        );
        assert!(
            matches!(self.view().quote, QuoteState::Ready(_)),
            "{:?}",
            self.view().quote
        );
        self.act(Action::ConfirmSend, now + 1);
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
            .chain(ChainId::Base)
            .unwrap()
            .address
            .starts_with("0x")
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
    assert_eq!(rig.view().holding(USDC).unwrap().units, Some(50_000_000));
    assert!(rig.kinds().is_empty());

    rig.chain.lock().unwrap().usdc += 2_500_000;
    rig.poll(40);
    assert_eq!(rig.kinds(), vec![(EntryKind::Received, 2_500_000)]);
    assert_eq!(
        rig.view().notice.as_ref().unwrap().text,
        "Received 2.50 USDC"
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
    rig.chain.lock().unwrap().usdc += 1_000_000;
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
    rig.pay(12_500_000, 20);
    assert_eq!(rig.kinds(), vec![(EntryKind::Sent, 12_500_000)]);
    assert_eq!(rig.view().pending.len(), 1);
    assert!(rig.view().notice.as_ref().unwrap().ok);

    // A second payment on the chain waits for the first.
    let again = SendRequest::new(USDC, TO, Amount::Exact(1));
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

    // Included. The fee came in a little under the estimate, and 3 USDC arrived meanwhile.
    {
        let mut c = rig.chain.lock().unwrap();
        c.receipt = Some(true);
        c.usdc = 50_000_000 - 12_500_000 + 3_000_000;
        c.eth -= 1_000_000_000;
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
fn a_reverted_payment_becomes_a_fee_only_record() {
    let mut rig = Rig::new("revert");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    rig.pay(5_000_000, 20);
    {
        let mut c = rig.chain.lock().unwrap();
        c.receipt = Some(false);
        c.eth -= 2_000_000_000;
    }
    rig.poll(60);
    assert_eq!(rig.kinds(), vec![(EntryKind::FeeOnly, 0)]);
    assert!(
        rig.view()
            .notice
            .as_ref()
            .unwrap()
            .text
            .contains("failed on the network")
    );
    rig.poll(130);
    assert_eq!(rig.kinds().len(), 1);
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
    rig.chain.lock().unwrap().broadcast = Err(NetError::Rpc {
        code: -32000,
        message: "nonce too low".into(),
    });
    rig.pay(5_000_000, 20);
    assert!(rig.kinds().is_empty());
    assert!(rig.view().pending.is_empty());
    assert!(matches!(&rig.view().quote, QuoteState::Failed(why) if why.contains("nonce too low")));
}

#[test]
fn an_expired_quote_is_not_signed() {
    let mut rig = Rig::new("expired");
    rig.act(Action::SetEnabled(true), 10);
    rig.poll(10);
    let request = SendRequest::new(USDC, TO, Amount::Exact(1_000_000));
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
    rig.chain.lock().unwrap().usdc = 60_000_000;
    rig.poll(40);
    assert_eq!(rig.kinds(), vec![(EntryKind::Received, 10_000_000)]);
    // One read from a server a block behind, then a current one again.
    rig.chain.lock().unwrap().usdc = 50_000_000;
    rig.poll(70);
    rig.chain.lock().unwrap().usdc = 60_000_000;
    rig.poll(100);
    assert_eq!(rig.kinds().len(), 1);
    // A lower balance seen twice running is real (spent from another wallet with the same
    // keys); money arriving after that counts from the lower balance.
    rig.chain.lock().unwrap().usdc = 40_000_000;
    rig.poll(130);
    rig.poll(160);
    rig.chain.lock().unwrap().usdc = 41_000_000;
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
        &[(ETH, 100), (USDC, 50)],
        &[(ETH, 104), (USDC, 50)],
        &[(ETH, 5)],
        &[],
    );
    assert!(
        r.received.is_empty(),
        "a fee under its estimate is not income"
    );
    assert_eq!(r.balances, vec![(ETH, 104), (USDC, 50)]);

    let r = reconcile(&[(ETH, 100)], &[(ETH, 106)], &[(ETH, 5)], &[]);
    assert_eq!(r.received, vec![(ETH, 100, 106)]);

    let r = reconcile(&[(ETH, 100)], &[(ETH, 90)], &[], &[]);
    assert_eq!((r.balances, r.lower), (vec![(ETH, 100)], vec![(ETH, 90)]));
    let r = reconcile(&[(ETH, 100)], &[(ETH, 90)], &[], &[(ETH, 90)]);
    assert_eq!((r.balances, r.lower), (vec![(ETH, 90)], vec![]));
    // A different lower balance starts the wait again.
    let r = reconcile(&[(ETH, 100)], &[(ETH, 80)], &[], &[(ETH, 90)]);
    assert_eq!(r.balances, vec![(ETH, 100)]);

    // An asset never seen before counts from zero.
    let r = reconcile(&[], &[(USDC, 7)], &[], &[]);
    assert_eq!(r.received, vec![(USDC, 0, 7)]);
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
    fs::create_dir_all(&dir).unwrap();
    // Chain requests, price requests.
    let asked = Arc::new(Mutex::new((0u32, 0u32)));
    let seen = Arc::clone(&asked);
    let transport = Router(move |url: &str, body: &str| {
        let mut n = seen.lock().unwrap();
        if url.contains("coinbase") || url.contains("coingecko") {
            n.1 += 1;
            return Ok(r#"{"data":{"rates":{"AUD":"5000"}}}"#.into());
        }
        n.0 += 1;
        if url.contains("sepolia.base.org") && body.contains("\"eth_getBalance\"") {
            Ok(r#"{"jsonrpc":"2.0","id":1,"result":"0xde0b6b3a7640000"}"#.into())
        } else if url.contains("sepolia.base.org") && body.contains("\"eth_chainId\"") {
            Ok(r#"{"jsonrpc":"2.0","id":1,"result":"0x14a34"}"#.into())
        } else if url.contains("sepolia.base.org") {
            Ok(format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":"0x{:064x}"}}"#,
                0
            ))
        } else {
            Err(NetError::Unreachable("not scripted".into()))
        }
    });
    let shared = Arc::new(Shared::default());
    let mut core = Core::new(Arc::new(transport), Arc::clone(&shared), Arc::new(|| {}));
    core.handle(
        Msg::Unlock {
            master_seed: Zeroizing::new(SEED),
            network: Network::Practice,
            dir: dir.clone(),
        },
        0,
    );
    core.handle(Msg::Act(Action::SetEnabled(true)), 0);
    for now in 1..600 {
        core.tick(now);
    }
    let view = shared.view.lock().unwrap().clone();
    let eth = view.holding(ETH).expect("Base Sepolia ETH is listed");
    assert_eq!(eth.units, Some(1_000_000_000_000_000_000));
    assert_eq!(eth.cents, None);
    assert_eq!(view.total_cents(), None);
    let (chain_requests, price_requests) = *asked.lock().unwrap();
    assert!(chain_requests > 0);
    assert_eq!(price_requests, 0);
    let _ = fs::remove_dir_all(&dir);
}
