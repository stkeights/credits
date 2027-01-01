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

//! What the wallet asks a Solana node.

use serde_json::{Value, json};

use super::jsonrpc::call;
use super::transport::{NetError, Transport};
use crate::asset::Network;
use crate::base58;
use crate::solana::address::{self, Pubkey};

/// Size of an SPL token account, which decides the rent a new one must hold.
pub const TOKEN_ACCOUNT_BYTES: u64 = 165;

const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const MAINNET_GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const DEVNET_GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

/// What became of a submitted transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxOutcome {
    /// Not seen, or seen but not yet confirmed by a supermajority.
    Pending,
    Succeeded,
    /// Landed and failed; the fee was still charged.
    Failed(String),
}

pub struct SolanaClient<'a> {
    pub transport: &'a dyn Transport,
    pub urls: Vec<String>,
}

impl SolanaClient<'_> {
    fn rpc(&self, method: &str, params: Value) -> Result<Value, NetError> {
        call(self.transport, &self.urls, method, params)
    }

    /// Confirms the server is on the cluster the wallet expects, by its genesis hash.
    pub fn check_cluster(&self, network: Network) -> Result<(), NetError> {
        let want = match network {
            Network::Mainnet => MAINNET_GENESIS,
            Network::Practice => DEVNET_GENESIS,
        };
        let got = self.rpc("getGenesisHash", json!([]))?;
        if got.as_str() == Some(want) {
            Ok(())
        } else {
            Err(NetError::BadReply(
                "server is on another Solana cluster".into(),
            ))
        }
    }

    /// The balance in lamports.
    pub fn balance(&self, account: &Pubkey) -> Result<u64, NetError> {
        let v = self.rpc(
            "getBalance",
            json!([address::to_string(account), { "commitment": "confirmed" }]),
        )?;
        whole(v.get("value"))
    }

    /// Whether any account exists at `account`.
    pub fn account_exists(&self, account: &Pubkey) -> Result<bool, NetError> {
        let v = self.account_info(account)?;
        Ok(!v.is_null())
    }

    fn account_info(&self, account: &Pubkey) -> Result<Value, NetError> {
        let mut v = self.rpc(
            "getAccountInfo",
            json!([
                address::to_string(account),
                { "commitment": "confirmed", "encoding": "jsonParsed" }
            ]),
        )?;
        v.get_mut("value")
            .map(Value::take)
            .ok_or_else(|| NetError::BadReply("no value".into()))
    }

    /// The balance of a token account in the token's smallest units: zero when the account
    /// does not exist yet. The account must be an SPL token account for `mint`; anything else
    /// at that address is refused rather than read as a balance.
    pub fn token_balance(&self, token_account: &Pubkey, mint: &Pubkey) -> Result<u64, NetError> {
        let v = self.account_info(token_account)?;
        if v.is_null() {
            return Ok(0);
        }
        let bad = || NetError::BadReply("not a token account for this mint".into());
        if v.get("owner").and_then(Value::as_str) != Some(TOKEN_PROGRAM) {
            return Err(bad());
        }
        let info = v
            .get("data")
            .and_then(|d| d.get("parsed"))
            .and_then(|p| p.get("info"))
            .ok_or_else(bad)?;
        if info.get("mint").and_then(Value::as_str) != Some(address::to_string(mint).as_str()) {
            return Err(bad());
        }
        info.get("tokenAmount")
            .and_then(|a| a.get("amount"))
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .ok_or_else(bad)
    }

    /// A recent blockhash to sign against. A transaction signed with it is valid for about a
    /// minute.
    pub fn latest_blockhash(&self) -> Result<[u8; 32], NetError> {
        let v = self.rpc("getLatestBlockhash", json!([{ "commitment": "confirmed" }]))?;
        v.get("value")
            .and_then(|v| v.get("blockhash"))
            .and_then(Value::as_str)
            .and_then(address::parse)
            .ok_or_else(|| NetError::BadReply("no blockhash".into()))
    }

    /// Lamports a new token account must hold to exist: the one-off cost of paying someone
    /// who has never held the token.
    pub fn token_account_rent(&self) -> Result<u64, NetError> {
        self.rent(TOKEN_ACCOUNT_BYTES)
    }

    /// Lamports an account holding `bytes` of data must keep to exist. With zero bytes this is
    /// the least a plain wallet address can hold.
    pub fn rent(&self, bytes: u64) -> Result<u64, NetError> {
        whole(Some(
            &self.rpc("getMinimumBalanceForRentExemption", json!([bytes]))?,
        ))
    }

    /// A priority fee, in micro-lamports per compute unit, that recent transactions touching
    /// `accounts` paid: the 75th percentile of what the node saw, capped so a congested or
    /// dishonest server cannot make a payment expensive.
    pub fn priority_fee(&self, accounts: &[Pubkey]) -> Result<u64, NetError> {
        const CAP: u64 = 5_000_000;
        let keys: Vec<String> = accounts.iter().map(address::to_string).collect();
        let v = self.rpc("getRecentPrioritizationFees", json!([keys]))?;
        let mut fees: Vec<u64> = v
            .as_array()
            .ok_or_else(|| NetError::BadReply("expected a list".into()))?
            .iter()
            .filter_map(|f| f.get("prioritizationFee").and_then(Value::as_u64))
            .collect();
        if fees.is_empty() {
            return Ok(0);
        }
        fees.sort_unstable();
        Ok(fees[(fees.len() - 1) * 3 / 4].min(CAP))
    }

    /// Broadcasts a signed transaction (Base64) and returns its signature, the transaction id.
    /// The node simulates it first and refuses one that would fail.
    pub fn send(&self, transaction_base64: &str) -> Result<String, NetError> {
        let v = self.rpc(
            "sendTransaction",
            json!([
                transaction_base64,
                { "encoding": "base64", "preflightCommitment": "confirmed" }
            ]),
        )?;
        let signature = v
            .as_str()
            .ok_or_else(|| NetError::BadReply("expected a signature".into()))?;
        match base58::decode(base58::BITCOIN, signature) {
            Some(bytes) if bytes.len() == 64 => Ok(signature.to_owned()),
            _ => Err(NetError::BadReply("expected a signature".into())),
        }
    }

    pub fn outcome(&self, signature: &str) -> Result<TxOutcome, NetError> {
        let v = self.rpc(
            "getSignatureStatuses",
            json!([[signature], { "searchTransactionHistory": true }]),
        )?;
        let status = v
            .get("value")
            .and_then(|l| l.get(0))
            .ok_or_else(|| NetError::BadReply("no status".into()))?;
        if status.is_null() {
            return Ok(TxOutcome::Pending);
        }
        if let Some(err) = status.get("err").filter(|e| !e.is_null()) {
            return Ok(TxOutcome::Failed(
                err.to_string().chars().take(120).collect(),
            ));
        }
        Ok(
            match status.get("confirmationStatus").and_then(Value::as_str) {
                Some("confirmed" | "finalized") => TxOutcome::Succeeded,
                _ => TxOutcome::Pending,
            },
        )
    }
}

fn whole(value: Option<&Value>) -> Result<u64, NetError> {
    value
        .and_then(Value::as_u64)
        .ok_or_else(|| NetError::BadReply("expected a whole number".into()))
}

#[cfg(test)]
mod tests {
    use super::super::jsonrpc::testing::Script;
    use super::*;

    fn ok(result: &str) -> String {
        format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#)
    }

    fn script(replies: &[String]) -> Script {
        Script::new(replies.iter().map(|s| Ok(s.as_str())).collect())
    }

    fn client(script: &Script) -> SolanaClient<'_> {
        SolanaClient {
            transport: script,
            urls: vec!["https://sol.example".into()],
        }
    }

    fn key(text: &str) -> Pubkey {
        address::parse(text).unwrap()
    }

    const USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
    const ME: &str = "DVEqKrqiNPB8XLN9UmgLuEjEbdEovS9qKiLfcENTo23F";

    #[test]
    fn cluster_check() {
        let t = script(&[
            ok(&format!("\"{MAINNET_GENESIS}\"")),
            ok(&format!("\"{DEVNET_GENESIS}\"")),
        ]);
        let c = client(&t);
        assert_eq!(c.check_cluster(Network::Mainnet), Ok(()));
        assert!(c.check_cluster(Network::Mainnet).is_err());
        // The pinned hashes are well-formed 32-byte values.
        assert!(address::parse(MAINNET_GENESIS).is_some());
        assert!(address::parse(DEVNET_GENESIS).is_some());
        assert!(address::parse(TOKEN_PROGRAM).is_some());
    }

    #[test]
    fn balances() {
        let token = |owner: &str, mint: &str| {
            ok(&format!(
                r#"{{"context":{{"slot":1}},"value":{{"owner":"{owner}","lamports":2039280,"data":{{"program":"spl-token","parsed":{{"type":"account","info":{{"mint":"{mint}","owner":"{ME}","tokenAmount":{{"amount":"12500000","decimals":6}}}}}}}}}}}}"#
            ))
        };
        let t = script(&[
            ok(r#"{"context":{"slot":1},"value":1500000000}"#),
            token(TOKEN_PROGRAM, USDC),
            ok(r#"{"context":{"slot":1},"value":null}"#),
            token("11111111111111111111111111111111", USDC),
            token(
                TOKEN_PROGRAM,
                "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
            ),
        ]);
        let c = client(&t);
        assert_eq!(c.balance(&key(ME)).unwrap(), 1_500_000_000);
        assert_eq!(c.token_balance(&key(ME), &key(USDC)).unwrap(), 12_500_000);
        assert_eq!(c.token_balance(&key(ME), &key(USDC)).unwrap(), 0);
        // Wrong owning program, then wrong mint: neither may be read as a USDC balance.
        assert!(c.token_balance(&key(ME), &key(USDC)).is_err());
        assert!(c.token_balance(&key(ME), &key(USDC)).is_err());
    }

    #[test]
    fn blockhash_rent_and_priority_fee() {
        let t = script(&[
            ok(&format!(
                r#"{{"context":{{"slot":1}},"value":{{"blockhash":"{USDC}","lastValidBlockHeight":100}}}}"#
            )),
            ok("2039280"),
            ok(
                r#"[{"prioritizationFee":0,"slot":1},{"prioritizationFee":100,"slot":2},{"prioritizationFee":2000,"slot":3},{"prioritizationFee":900000000,"slot":4}]"#,
            ),
            ok("[]"),
        ]);
        let c = client(&t);
        assert_eq!(c.latest_blockhash().unwrap(), key(USDC));
        assert_eq!(c.token_account_rent().unwrap(), 2_039_280);
        assert_eq!(c.priority_fee(&[key(ME)]).unwrap(), 2000);
        assert_eq!(c.priority_fee(&[]).unwrap(), 0);
    }

    #[test]
    fn send_and_outcome() {
        let sig = base58::encode(base58::BITCOIN, &[7u8; 64]);
        let t = script(&[
            ok(&format!("\"{sig}\"")),
            ok("\"short\""),
            ok(r#"{"context":{"slot":1},"value":[null]}"#),
            ok(r#"{"context":{"slot":1},"value":[{"confirmationStatus":"processed","err":null}]}"#),
            ok(r#"{"context":{"slot":1},"value":[{"confirmationStatus":"finalized","err":null}]}"#),
            ok(
                r#"{"context":{"slot":1},"value":[{"confirmationStatus":"confirmed","err":{"InstructionError":[0,"Custom"]}}]}"#,
            ),
        ]);
        let c = client(&t);
        assert_eq!(c.send("AQID").unwrap(), sig);
        assert!(t.request(0).1.contains(r#""encoding":"base64""#));
        assert!(c.send("AQID").is_err());
        assert_eq!(c.outcome(&sig).unwrap(), TxOutcome::Pending);
        assert_eq!(c.outcome(&sig).unwrap(), TxOutcome::Pending);
        assert_eq!(c.outcome(&sig).unwrap(), TxOutcome::Succeeded);
        assert!(matches!(c.outcome(&sig).unwrap(), TxOutcome::Failed(_)));
    }
}
