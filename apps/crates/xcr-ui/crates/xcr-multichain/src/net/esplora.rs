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

//! What the wallet asks a Bitcoin or Litecoin Esplora server (mempool.space, Blockstream,
//! litecoinspace.org, or the user's own Electrs).

use serde_json::Value;

use super::jsonrpc::with_fallback;
use super::transport::{NetError, Transport};
use crate::hex;

/// Activity on one address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AddressStats {
    /// Smallest units in confirmed, unspent outputs.
    pub confirmed_balance: u64,
    /// Net change from transactions still in the mempool; negative while a spend is pending.
    pub pending_delta: i64,
    /// Transactions that touch the address, confirmed or not. Zero means never used.
    pub tx_count: u64,
}

/// One unspent output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnspentOutput {
    /// The transaction id as explorers show it (byte-reversed hash).
    pub txid: [u8; 32],
    pub vout: u32,
    pub value: u64,
    pub confirmed: bool,
}

/// Fee rates in smallest units per 1000 virtual bytes, for three urgencies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeRates {
    /// Aims for the next block or two.
    pub fast: u64,
    /// Aims for about an hour.
    pub normal: u64,
    /// Aims for about a day.
    pub slow: u64,
}

/// How many times a read waits for busy servers before reporting them busy.
const BUSY_RETRIES: u64 = 3;
/// The longest single wait, whatever the server asks for.
const BUSY_WAIT_MAX_SECS: u64 = 10;

pub struct EsploraClient<'a> {
    pub transport: &'a dyn Transport,
    pub urls: Vec<String>,
}

impl EsploraClient<'_> {
    /// A read. Looking through a wallet's addresses is many requests in a row, and public
    /// servers answer "slow down" part-way through, so every server being busy means waiting
    /// as long as asked (a few seconds at most) and going on, not giving up on the whole read.
    fn get_json(&self, path: &str) -> Result<Value, NetError> {
        let mut waits = 0;
        loop {
            let result = with_fallback(&self.urls, |base| {
                let body = self.transport.get(&format!("{base}{path}"))?;
                serde_json::from_slice(&body).map_err(|_| NetError::BadReply("not JSON".into()))
            });
            match result {
                Err(NetError::RateLimited { retry_after }) if waits < BUSY_RETRIES => {
                    waits += 1;
                    self.transport.pause(
                        retry_after
                            .unwrap_or(2 * waits)
                            .clamp(1, BUSY_WAIT_MAX_SECS),
                    );
                }
                other => return other,
            }
        }
    }

    pub fn address_stats(&self, address: &str) -> Result<AddressStats, NetError> {
        let v = self.get_json(&format!("/address/{address}"))?;
        let sums = |section: &str| -> Result<(u64, u64, u64), NetError> {
            let s = v
                .get(section)
                .ok_or_else(|| NetError::BadReply(format!("no {section}")))?;
            Ok((
                whole(s.get("funded_txo_sum"))?,
                whole(s.get("spent_txo_sum"))?,
                whole(s.get("tx_count"))?,
            ))
        };
        let (funded, spent, chain_txs) = sums("chain_stats")?;
        let (pending_in, pending_out, pending_txs) = sums("mempool_stats")?;
        Ok(AddressStats {
            confirmed_balance: funded
                .checked_sub(spent)
                .ok_or_else(|| NetError::BadReply("spent more than received".into()))?,
            pending_delta: i64::try_from(pending_in as i128 - pending_out as i128)
                .map_err(|_| NetError::BadReply("pending amount out of range".into()))?,
            tx_count: chain_txs.saturating_add(pending_txs),
        })
    }

    pub fn unspent(&self, address: &str) -> Result<Vec<UnspentOutput>, NetError> {
        let v = self.get_json(&format!("/address/{address}/utxo"))?;
        parse_unspent_value(&v)
    }

    /// Fee rates for confirmation in about 2, 6 and 144 blocks. Never below one unit per
    /// virtual byte, the least that nodes relay.
    pub fn fee_rates(&self) -> Result<FeeRates, NetError> {
        let v = self.get_json("/fee-estimates")?;
        let rate = |targets: &[&str]| -> Result<u64, NetError> {
            targets
                .iter()
                .find_map(|t| v.get(*t))
                .map(per_kvb)
                .unwrap_or(Ok(MIN_RATE_PER_KVB))
        };
        let slow = rate(&["144", "504", "1008"])?;
        let normal = rate(&["6", "10", "12"])?.max(slow);
        let fast = rate(&["2", "1", "3"])?.max(normal);
        Ok(FeeRates { fast, normal, slow })
    }

    /// Broadcasts a signed transaction and returns the id the server reports.
    pub fn broadcast(&self, raw_hex: &str) -> Result<[u8; 32], NetError> {
        with_fallback(&self.urls, |base| {
            let body =
                self.transport
                    .post(&format!("{base}/tx"), "text/plain", raw_hex.as_bytes())?;
            std::str::from_utf8(&body)
                .ok()
                .and_then(|s| hex::decode_array::<32>(s.trim()))
                .ok_or_else(|| NetError::BadReply("expected a transaction id".into()))
        })
    }

    /// Whether a transaction is in a block yet. `Err(Status(404))` means the server has never
    /// seen it.
    pub fn is_confirmed(&self, txid: &[u8; 32]) -> Result<bool, NetError> {
        let v = self.get_json(&format!("/tx/{}/status", hex::encode(txid)))?;
        v.get("confirmed")
            .and_then(Value::as_bool)
            .ok_or_else(|| NetError::BadReply("no confirmation status".into()))
    }
}

const MIN_RATE_PER_KVB: u64 = 1000;
/// A sanity ceiling: no honest estimate comes near 10,000 units per virtual byte, and a server
/// must not be able to make the wallet burn a balance in fees.
const MAX_RATE_PER_KVB: u64 = 10_000_000;

/// Parses an Esplora `/address/{address}/utxo` JSON array body into [`UnspentOutput`] items.
pub fn parse_unspent_json(body: &[u8]) -> Result<Vec<UnspentOutput>, NetError> {
    let v: Value =
        serde_json::from_slice(body).map_err(|_| NetError::BadReply("not JSON".into()))?;
    parse_unspent_value(&v)
}

fn parse_unspent_value(v: &Value) -> Result<Vec<UnspentOutput>, NetError> {
    let list = v
        .as_array()
        .ok_or_else(|| NetError::BadReply("expected a list".into()))?;
    list.iter()
        .map(|u| {
            Ok(UnspentOutput {
                txid: u
                    .get("txid")
                    .and_then(Value::as_str)
                    .and_then(hex::decode_array::<32>)
                    .ok_or_else(|| NetError::BadReply("bad txid".into()))?,
                vout: u32::try_from(whole(u.get("vout"))?)
                    .map_err(|_| NetError::BadReply("bad output index".into()))?,
                value: whole(u.get("value"))?,
                confirmed: u
                    .get("status")
                    .and_then(|s| s.get("confirmed"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        })
        .collect()
}

fn whole(value: Option<&Value>) -> Result<u64, NetError> {
    value
        .and_then(Value::as_u64)
        .ok_or_else(|| NetError::BadReply("expected a whole number".into()))
}

/// Converts a rate in units per virtual byte, which Esplora writes as a decimal such as
/// `12.345`, to whole units per 1000 virtual bytes, rounding up. Works on the number's text so
/// no floating point touches a fee.
fn per_kvb(value: &Value) -> Result<u64, NetError> {
    let bad = || NetError::BadReply("bad fee rate".into());
    let text = match value {
        Value::Number(n) => n.to_string(),
        _ => return Err(bad()),
    };
    if text.contains(['e', 'E', '-']) {
        return Err(bad());
    }
    let (int, frac) = text.split_once('.').unwrap_or((&text, ""));
    let mut digits: String = frac.chars().take(3).collect();
    let round_up = frac.chars().skip(3).any(|c| c != '0');
    while digits.len() < 3 {
        digits.push('0');
    }
    let rate = int
        .parse::<u64>()
        .ok()
        .and_then(|i| i.checked_mul(1000))
        .and_then(|i| i.checked_add(digits.parse::<u64>().ok()?))
        .and_then(|r| r.checked_add(round_up as u64))
        .ok_or_else(bad)?;
    if rate > MAX_RATE_PER_KVB {
        return Err(bad());
    }
    Ok(rate.max(MIN_RATE_PER_KVB))
}

#[cfg(test)]
mod tests {
    use super::super::jsonrpc::testing::Script;
    use super::*;

    fn client(script: &Script) -> EsploraClient<'_> {
        EsploraClient {
            transport: script,
            urls: vec![
                "https://a.example/api".into(),
                "https://b.example/api".into(),
            ],
        }
    }

    #[test]
    fn a_busy_server_is_waited_for_then_reported() {
        let busy = |retry_after| Err(NetError::RateLimited { retry_after });
        let stats = r#"{"chain_stats":{"funded_txo_sum":7,"spent_txo_sum":0,"tx_count":1},"mempool_stats":{"funded_txo_sum":0,"spent_txo_sum":0,"tx_count":0}}"#;
        // Both servers busy twice, then the first answers.
        let t = Script::new(vec![
            busy(None),
            busy(None),
            busy(Some(1)),
            busy(Some(600)),
            Ok(stats),
        ]);
        let c = client(&t);
        assert_eq!(c.address_stats("bc1qtest").unwrap().confirmed_balance, 7);
        assert_eq!(*t.pauses.lock().unwrap(), vec![2, 10]);
        // Still busy after three waits: the read says so and stops asking.
        let t = Script::new((0..8).map(|_| busy(None)).collect());
        assert_eq!(
            client(&t).address_stats("bc1qtest"),
            Err(NetError::RateLimited { retry_after: None })
        );
        assert_eq!(*t.pauses.lock().unwrap(), vec![2, 4, 6]);
    }

    #[test]
    fn address_stats_and_unspent() {
        let t = Script::new(vec![
            Ok(
                r#"{"address":"bc1q","chain_stats":{"funded_txo_count":2,"funded_txo_sum":150000,"spent_txo_count":1,"spent_txo_sum":50000,"tx_count":3},"mempool_stats":{"funded_txo_sum":0,"spent_txo_sum":20000,"tx_count":1}}"#,
            ),
            Ok(
                r#"[{"txid":"9caddcb50b760d61a1ce33a7b8484134cb634227f8537c706ff000c8a9f9285c","vout":1,"status":{"confirmed":true,"block_height":800000},"value":100000},{"txid":"61d8c11defd63395feb2cfbf0f649a7d502577a447269942b11fd862d5fc28df","vout":0,"status":{"confirmed":false},"value":546}]"#,
            ),
        ]);
        let c = client(&t);
        assert_eq!(
            c.address_stats("bc1qtest").unwrap(),
            AddressStats {
                confirmed_balance: 100_000,
                pending_delta: -20_000,
                tx_count: 4,
            }
        );
        assert_eq!(t.request(0).0, "https://a.example/api/address/bc1qtest");
        let utxos = c.unspent("bc1qtest").unwrap();
        assert_eq!(utxos.len(), 2);
        assert_eq!(
            (utxos[0].vout, utxos[0].value, utxos[0].confirmed),
            (1, 100_000, true)
        );
        assert!(!utxos[1].confirmed);
    }

    #[test]
    fn fee_rates_are_exact_ordered_and_bounded() {
        let t = Script::new(vec![
            Ok(r#"{"1":25.5,"2":20.0004,"6":8.2,"144":1.001,"1008":1.0}"#),
            Ok(r#"{"2":0.2,"6":3,"144":5}"#),
            Ok(r#"{"2":1e9}"#),
            Ok(r#"{"2":99999999}"#),
            Ok(r#"{}"#),
        ]);
        let c = client(&t);
        assert_eq!(
            c.fee_rates().unwrap(),
            FeeRates {
                fast: 20_001,
                normal: 8200,
                slow: 1001
            }
        );
        // Never below the relay minimum, and a faster target never costs less than a slower.
        assert_eq!(
            c.fee_rates().unwrap(),
            FeeRates {
                fast: 5000,
                normal: 5000,
                slow: 5000
            }
        );
        assert!(c.fee_rates().is_err());
        assert!(c.fee_rates().is_err());
        assert_eq!(
            c.fee_rates().unwrap(),
            FeeRates {
                fast: 1000,
                normal: 1000,
                slow: 1000
            }
        );
    }

    #[test]
    fn broadcast_falls_back_and_reports_refusals() {
        let id = "9caddcb50b760d61a1ce33a7b8484134cb634227f8537c706ff000c8a9f9285c";
        let t = Script::new(vec![
            Err(NetError::Unreachable("down".into())),
            Ok(id),
            Err(NetError::Rpc {
                code: 400,
                message: "sendrawtransaction RPC error: dust".into(),
            }),
            Ok(r#"{"confirmed":true,"block_height":1}"#),
        ]);
        let c = client(&t);
        assert_eq!(hex::encode(&c.broadcast("0200").unwrap()), id);
        assert_eq!(
            t.request(1),
            ("https://b.example/api/tx".into(), "0200".into())
        );
        assert!(matches!(
            c.broadcast("0200"),
            Err(NetError::Rpc { code: 400, .. })
        ));
        assert!(c.is_confirmed(&[0xab; 32]).unwrap());
    }
}
