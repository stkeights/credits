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

//! What the wallet asks an Ethereum, Base or Arbitrum node.

use serde_json::{Value, json};

use super::jsonrpc::{call, hex_quantity};
use super::transport::{NetError, Transport};
use crate::evm::address::{Address, to_checksum};
use crate::evm::tx::{Eip1559Tx, pad_address};
use crate::hex;

/// `balanceOf(address)`.
const BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
/// `DOMAIN_SEPARATOR()`.
const DOMAIN_SEPARATOR: [u8; 4] = [0x36, 0x44, 0xe5, 0x15];

/// Sanity ceiling on `baseFeePerGas` (`1,000 gwei` in wei) so a dishonest RPC cannot quote an
/// unbounded base fee.
pub const MAX_BASE_FEE_PER_GAS: u128 = 1_000_000_000_000;
/// Sanity ceiling on `maxPriorityFeePerGas` (`50 gwei` in wei) so a dishonest RPC cannot drain an
/// account's native balance through an inflated priority tip.
pub const MAX_PRIORITY_FEE_PER_GAS: u128 = 50_000_000_000;
/// Sanity ceiling on estimated gas (after headroom) for native and ERC-20 transfers.
pub const MAX_GAS_LIMIT: u64 = 500_000;

/// The fee fields for a transaction sent now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeQuote {
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    /// The fee per gas the next block is expected to charge: base fee plus tip. Use this to
    /// show an estimate; `max_fee_per_gas` is only the ceiling.
    pub expected_fee_per_gas: u128,
}

pub struct EvmClient<'a> {
    pub transport: &'a dyn Transport,
    pub urls: Vec<String>,
    /// The chain this client must be talking to.
    pub chain_id: u64,
}

impl EvmClient<'_> {
    fn rpc(&self, method: &str, params: Value) -> Result<Value, NetError> {
        call(self.transport, &self.urls, method, params)
    }

    /// Confirms the server is on the expected chain. Call before trusting anything else from a
    /// server: a node for another chain would report balances and nonces that mean nothing
    /// here.
    pub fn check_chain(&self) -> Result<(), NetError> {
        let got = hex_quantity(&self.rpc("eth_chainId", json!([]))?)?;
        if got == self.chain_id as u128 {
            Ok(())
        } else {
            Err(NetError::BadReply(format!(
                "server is on chain {got}, expected {}",
                self.chain_id
            )))
        }
    }

    /// The balance in wei.
    pub fn balance(&self, account: &Address) -> Result<u128, NetError> {
        hex_quantity(&self.rpc("eth_getBalance", json!([to_checksum(account), "latest"]))?)
    }

    /// The ERC-20 balance of `account` in the token's smallest units.
    pub fn token_balance(&self, token: &Address, account: &Address) -> Result<u128, NetError> {
        let mut data = BALANCE_OF.to_vec();
        data.extend_from_slice(&pad_address(account));
        let word = self.eth_call(token, &data)?;
        // Balances above 128 bits cannot occur for tokens with real supplies; refuse them
        // rather than show a truncated number.
        if word[..16].iter().any(|&b| b != 0) {
            return Err(NetError::BadReply("balance out of range".into()));
        }
        let mut lo = [0u8; 16];
        lo.copy_from_slice(&word[16..]);
        Ok(u128::from_be_bytes(lo))
    }

    /// The token contract's own EIP-712 domain separator, to compare before signing a gasless
    /// authorisation.
    pub fn domain_separator(&self, token: &Address) -> Result<[u8; 32], NetError> {
        self.eth_call(token, &DOMAIN_SEPARATOR)
    }

    /// A read-only contract call that returns one 32-byte word.
    pub fn eth_call(&self, to: &Address, data: &[u8]) -> Result<[u8; 32], NetError> {
        let reply = self.rpc(
            "eth_call",
            json!([{ "to": to_checksum(to), "data": format!("0x{}", hex::encode(data)) }, "latest"]),
        )?;
        reply
            .as_str()
            .and_then(hex::decode_array::<32>)
            .ok_or_else(|| NetError::BadReply("expected one 32-byte word".into()))
    }

    /// The next nonce, counting transactions still waiting to be mined.
    pub fn nonce(&self, account: &Address) -> Result<u64, NetError> {
        let n = hex_quantity(&self.rpc(
            "eth_getTransactionCount",
            json!([to_checksum(account), "pending"]),
        )?)?;
        u64::try_from(n).map_err(|_| NetError::BadReply("nonce out of range".into()))
    }

    /// Fees for a transaction sent now: the node's suggested tip, and a ceiling of twice the
    /// current base fee plus the tip, which stays valid through several full blocks.
    pub fn fees(&self) -> Result<FeeQuote, NetError> {
        let block = self.rpc("eth_getBlockByNumber", json!(["latest", false]))?;
        let base = hex_quantity(
            block
                .get("baseFeePerGas")
                .ok_or_else(|| NetError::BadReply("no base fee".into()))?,
        )?;
        let tip = hex_quantity(&self.rpc("eth_maxPriorityFeePerGas", json!([]))?)?;
        if base > MAX_BASE_FEE_PER_GAS || tip > MAX_PRIORITY_FEE_PER_GAS {
            return Err(NetError::BadReply("fee out of range".into()));
        }
        let max = base
            .checked_mul(2)
            .and_then(|b| b.checked_add(tip))
            .ok_or_else(|| NetError::BadReply("fee out of range".into()))?;
        Ok(FeeQuote {
            max_priority_fee_per_gas: tip,
            max_fee_per_gas: max,
            expected_fee_per_gas: base + tip,
        })
    }

    /// The gas `tx` needs from `from`, with a fifth added as headroom. A plain ether transfer
    /// still goes through the node: sending to a contract costs more than 21,000.
    pub fn estimate_gas(&self, from: &Address, tx: &Eip1559Tx) -> Result<u64, NetError> {
        let gas = hex_quantity(&self.rpc(
            "eth_estimateGas",
            json!([{
                "from": to_checksum(from),
                "to": to_checksum(&tx.to),
                "value": format!("0x{:x}", tx.value),
                "data": format!("0x{}", hex::encode(&tx.data)),
            }]),
        )?)?;
        let padded = gas
            .checked_mul(120)
            .map(|g| g / 100)
            .and_then(|g| u64::try_from(g).ok())
            .filter(|&g| (1..=MAX_GAS_LIMIT).contains(&g))
            .ok_or_else(|| NetError::BadReply("gas out of range".into()))?;
        Ok(padded)
    }

    /// Broadcasts a signed transaction and verifies that the node's returned transaction hash
    /// equals `expected` (`keccak256(raw)`), failing over across servers if a dishonest node
    /// returns a mismatched hash.
    pub fn send_raw_checked(&self, raw: &[u8], expected: &[u8; 32]) -> Result<[u8; 32], NetError> {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_sendRawTransaction",
            "params": [format!("0x{}", hex::encode(raw))],
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| NetError::BadReply(format!("encode request: {e}")))?;
        super::jsonrpc::with_fallback(&self.urls, |url| {
            let reply_bytes = self.transport.post(url, "application/json", &body)?;
            let mut value: Value = serde_json::from_slice(&reply_bytes)
                .map_err(|_| NetError::BadReply("not JSON".into()))?;
            if let Some(error) = value.get("error").filter(|e| !e.is_null()) {
                return Err(NetError::Rpc {
                    code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
                    message: error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown error")
                        .chars()
                        .take(300)
                        .collect(),
                });
            }
            let got = value
                .get_mut("result")
                .and_then(|r| r.take().as_str().and_then(hex::decode_array::<32>))
                .ok_or_else(|| NetError::BadReply("expected a transaction hash".into()))?;
            if &got != expected {
                return Err(NetError::BadReply(
                    "returned transaction hash does not match signed transaction".into(),
                ));
            }
            Ok(got)
        })
    }

    /// Broadcasts a signed transaction and returns its hash as the node reports it.
    pub fn send_raw(&self, raw: &[u8]) -> Result<[u8; 32], NetError> {
        let reply = self.rpc(
            "eth_sendRawTransaction",
            json!([format!("0x{}", hex::encode(raw))]),
        )?;
        reply
            .as_str()
            .and_then(hex::decode_array::<32>)
            .ok_or_else(|| NetError::BadReply("expected a transaction hash".into()))
    }

    /// Whether a transaction has been mined: `None` while pending, then `Some(true)` for
    /// success or `Some(false)` when it was mined and reverted.
    pub fn receipt_status(&self, hash: &[u8; 32]) -> Result<Option<bool>, NetError> {
        let reply = self.rpc(
            "eth_getTransactionReceipt",
            json!([format!("0x{}", hex::encode(hash))]),
        )?;
        if reply.is_null() {
            return Ok(None);
        }
        let status = reply
            .get("status")
            .ok_or_else(|| NetError::BadReply("receipt without a status".into()))?;
        Ok(Some(hex_quantity(status)? == 1))
    }
}

#[cfg(test)]
mod tests {
    use super::super::jsonrpc::testing::Script;
    use super::*;
    use crate::evm::address;

    fn ok(result: &str) -> String {
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#)
    }

    fn client(script: &Script) -> EvmClient<'_> {
        EvmClient {
            transport: script,
            urls: vec!["https://rpc.example".into()],
            chain_id: 8453,
        }
    }

    fn me() -> Address {
        address::parse("0x250Cd076687dbDB7b6B88E83aF5a5d8Eba850f6e").unwrap()
    }

    #[test]
    fn refuses_a_server_on_another_chain() {
        let replies = [ok(r#""0x2105""#), ok(r#""0x1""#)];
        let t = Script::new(replies.iter().map(|s| Ok(s.as_str())).collect());
        let c = client(&t);
        assert_eq!(c.check_chain(), Ok(()));
        assert!(matches!(c.check_chain(), Err(NetError::BadReply(_))));
    }

    #[test]
    fn balances_nonce_and_fees() {
        let replies = [
            ok(r#""0xde0b6b3a7640000""#),
            ok(r#""0x0000000000000000000000000000000000000000000000000000000000bebc20""#),
            ok(r#""0x1f""#),
            ok(r#"{"baseFeePerGas":"0x3b9aca00","number":"0x10"}"#),
            ok(r#""0x5f5e100""#),
        ];
        let t = Script::new(replies.iter().map(|s| Ok(s.as_str())).collect());
        let c = client(&t);
        assert_eq!(c.balance(&me()).unwrap(), 10u128.pow(18));
        let usdc = address::parse("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap();
        assert_eq!(c.token_balance(&usdc, &me()).unwrap(), 12_500_000);
        let (_, body) = t.request(1);
        assert!(body.contains(
            "0x70a08231000000000000000000000000250cd076687dbdb7b6b88e83af5a5d8eba850f6e"
        ));
        assert_eq!(c.nonce(&me()).unwrap(), 31);
        assert_eq!(
            c.fees().unwrap(),
            FeeQuote {
                max_priority_fee_per_gas: 100_000_000,
                max_fee_per_gas: 2_100_000_000,
                expected_fee_per_gas: 1_100_000_000,
            }
        );
    }

    #[test]
    fn oversized_token_balance_is_refused() {
        let reply = ok(r#""0x0000000000000000000000000000000100000000000000000000000000000000""#);
        let t = Script::new(vec![Ok(reply.as_str())]);
        let usdc = address::parse("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913").unwrap();
        assert!(client(&t).token_balance(&usdc, &me()).is_err());
    }

    #[test]
    fn gas_estimate_gets_headroom_and_send_returns_hash() {
        let hash = "0x61d8c11defd63395feb2cfbf0f649a7d502577a447269942b11fd862d5fc28df";
        let replies = [
            ok(r#""0xfde8""#),
            ok(&format!("\"{hash}\"")),
            ok("null"),
            ok(r#"{"status":"0x1"}"#),
            ok(r#"{"status":"0x0"}"#),
        ];
        let t = Script::new(replies.iter().map(|s| Ok(s.as_str())).collect());
        let c = client(&t);
        let tx = Eip1559Tx::erc20_transfer(8453, 0, [1; 20], [2; 20], 5);
        assert_eq!(c.estimate_gas(&me(), &tx).unwrap(), 78_000);
        let h = c.send_raw(&[0x02, 0xc0]).unwrap();
        assert_eq!(format!("0x{}", hex::encode(&h)), hash);
        assert!(t.request(1).1.contains(r#"["0x02c0"]"#));
        assert_eq!(c.receipt_status(&h).unwrap(), None);
        assert_eq!(c.receipt_status(&h).unwrap(), Some(true));
        assert_eq!(c.receipt_status(&h).unwrap(), Some(false));
    }

    #[test]
    fn excessive_rpc_fees_and_gas_limits_are_refused() {
        let over_base = format!(r#"{{"baseFeePerGas":"0x{:x}"}}"#, MAX_BASE_FEE_PER_GAS + 1);
        let over_tip = format!(r#""0x{:x}""#, MAX_PRIORITY_FEE_PER_GAS + 1);
        let replies = [
            ok(&over_base),
            ok(r#""0x3b9aca00""#),
            ok(r#"{"baseFeePerGas":"0x3b9aca00"}"#),
            ok(&over_tip),
            ok(r#""0x7a120""#), // 500,000 * 1.2 = 600,000 > MAX_GAS_LIMIT
        ];
        let t = Script::new(replies.iter().map(|s| Ok(s.as_str())).collect());
        let c = client(&t);
        assert!(matches!(c.fees(), Err(NetError::BadReply(_))));
        assert!(matches!(c.fees(), Err(NetError::BadReply(_))));
        let tx = Eip1559Tx::transfer(8453, 0, [2; 20], 1);
        assert!(matches!(
            c.estimate_gas(&me(), &tx),
            Err(NetError::BadReply(_))
        ));
    }
}
