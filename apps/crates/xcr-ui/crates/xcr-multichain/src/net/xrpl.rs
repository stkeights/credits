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

//! What the wallet asks an XRP Ledger server (rippled's JSON-RPC).

use serde_json::{Value, json};

use super::jsonrpc::with_fallback;
use super::transport::{NetError, Transport};
use crate::xrpl::address::{AccountId, classic_address};

/// An account as the validated ledger has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountInfo {
    pub balance_drops: u64,
    /// The sequence number the account's next transaction must carry.
    pub sequence: u32,
    /// How many ledger objects the account owns; each one raises its reserve.
    pub owner_count: u32,
    pub flags: u32,
}

/// The network's current reserves and fee, and the ledger it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerState {
    /// Drops an account must always keep.
    pub reserve_base_drops: u64,
    /// Further drops kept for each object the account owns.
    pub reserve_inc_drops: u64,
    /// The fee, in drops, that gets a transaction into the open ledger now.
    pub open_ledger_fee_drops: u64,
    pub validated_ledger: u32,
}

/// What became of a submitted payment.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxOutcome {
    /// Not in a validated ledger yet.
    Pending,
    /// Validated and applied.
    Succeeded,
    /// Validated but failed with this result code; the fee was still charged.
    Failed(String),
}

pub struct XrplClient<'a> {
    pub transport: &'a dyn Transport,
    pub urls: Vec<String>,
}

impl XrplClient<'_> {
    /// One rippled call. rippled reports its own errors inside `result`, so a reply with
    /// `"status": "error"` becomes [`NetError::Rpc`] carrying rippled's error name.
    fn rpc(&self, method: &str, params: Value) -> Result<Value, NetError> {
        let body = serde_json::to_vec(&json!({ "method": method, "params": [params] }))
            .map_err(|e| NetError::BadReply(format!("encode request: {e}")))?;
        with_fallback(&self.urls, |url| {
            let reply = self.transport.post(url, "application/json", &body)?;
            let mut value: Value = serde_json::from_slice(&reply)
                .map_err(|_| NetError::BadReply("not JSON".into()))?;
            let result = value
                .get_mut("result")
                .map(Value::take)
                .ok_or_else(|| NetError::BadReply("no result".into()))?;
            if result.get("status").and_then(Value::as_str) == Some("error") {
                let name = result
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("error");
                return Err(NetError::Rpc {
                    code: result
                        .get("error_code")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    message: name.chars().take(100).collect(),
                });
            }
            Ok(result)
        })
    }

    /// The account in the latest validated ledger, or `None` when it does not exist (it has
    /// never been funded with the base reserve).
    pub fn account_info(&self, account: &AccountId) -> Result<Option<AccountInfo>, NetError> {
        let result = match self.rpc(
            "account_info",
            json!({ "account": classic_address(account), "ledger_index": "validated" }),
        ) {
            Ok(result) => result,
            Err(NetError::Rpc { message, .. }) if message == "actNotFound" => return Ok(None),
            Err(e) => return Err(e),
        };
        let data = result
            .get("account_data")
            .ok_or_else(|| NetError::BadReply("no account data".into()))?;
        Ok(Some(AccountInfo {
            balance_drops: drops(data.get("Balance"))?,
            sequence: number(data.get("Sequence"))?,
            owner_count: number(data.get("OwnerCount"))?,
            flags: number(data.get("Flags"))?,
        }))
    }

    /// Reserves, fee and ledger number. Reserves change by validator vote, so they are read
    /// from the network every time rather than assumed.
    pub fn ledger_state(&self) -> Result<LedgerState, NetError> {
        let state = self.rpc("server_state", json!({}))?;
        let ledger = state
            .get("state")
            .and_then(|s| s.get("validated_ledger"))
            .ok_or_else(|| NetError::BadReply("no validated ledger".into()))?;
        let fee = self.rpc("fee", json!({}))?;
        let open_fee = fee.get("drops").and_then(|d| d.get("open_ledger_fee"));
        Ok(LedgerState {
            reserve_base_drops: number::<u64>(ledger.get("reserve_base"))?,
            reserve_inc_drops: number::<u64>(ledger.get("reserve_inc"))?,
            open_ledger_fee_drops: drops(open_fee)?,
            validated_ledger: number(ledger.get("seq"))?,
        })
    }

    /// Submits a signed transaction. `Ok` means the server took it provisionally; the payment is
    /// final only once [`Self::outcome`] says so. A refusal carries the ledger's result code,
    /// such as `tecNO_DST_INSUF_XRP`.
    pub fn submit(&self, tx_blob_hex: &str) -> Result<(), NetError> {
        let result = self.rpc("submit", json!({ "tx_blob": tx_blob_hex }))?;
        let code = result
            .get("engine_result")
            .and_then(Value::as_str)
            .ok_or_else(|| NetError::BadReply("no engine result".into()))?;
        // tes: applied. terQUEUED: held for a later ledger. tefALREADY: this exact transaction
        // was already submitted, which a retry after a lost reply runs into.
        if code == "tesSUCCESS" || code == "terQUEUED" || code == "tefALREADY" {
            return Ok(());
        }
        Err(NetError::Rpc {
            code: result
                .get("engine_result_code")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            message: code.chars().take(60).collect(),
        })
    }

    /// Looks a transaction up by its id.
    pub fn outcome(&self, id: &str) -> Result<TxOutcome, NetError> {
        let result = match self.rpc("tx", json!({ "transaction": id, "binary": false })) {
            Ok(result) => result,
            Err(NetError::Rpc { message, .. }) if message == "txnNotFound" => {
                return Ok(TxOutcome::Pending);
            }
            Err(e) => return Err(e),
        };
        if result.get("validated").and_then(Value::as_bool) != Some(true) {
            return Ok(TxOutcome::Pending);
        }
        let code = result
            .get("meta")
            .and_then(|m| m.get("TransactionResult"))
            .and_then(Value::as_str)
            .ok_or_else(|| NetError::BadReply("no transaction result".into()))?;
        Ok(if code == "tesSUCCESS" {
            TxOutcome::Succeeded
        } else {
            TxOutcome::Failed(code.chars().take(60).collect())
        })
    }
}

/// An amount of drops, which rippled writes as a decimal string.
fn drops(value: Option<&Value>) -> Result<u64, NetError> {
    value
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| NetError::BadReply("expected an amount in drops".into()))
}

fn number<T: TryFrom<u64>>(value: Option<&Value>) -> Result<T, NetError> {
    value
        .and_then(Value::as_u64)
        .and_then(|n| T::try_from(n).ok())
        .ok_or_else(|| NetError::BadReply("expected a whole number".into()))
}

#[cfg(test)]
mod tests {
    use super::super::jsonrpc::testing::Script;
    use super::*;
    use crate::xrpl::address::parse_classic;

    fn client(script: &Script) -> XrplClient<'_> {
        XrplClient {
            transport: script,
            urls: vec!["https://xrpl.example".into()],
        }
    }

    fn account() -> AccountId {
        parse_classic("raH4GCtncpFBZHtxTsZAU5ieinSp9yCchk").unwrap()
    }

    #[test]
    fn account_found_and_not_found() {
        let t = Script::new(vec![
            Ok(
                r#"{"result":{"account_data":{"Balance":"25000000","Sequence":7,"OwnerCount":2,"Flags":131072},"status":"success","validated":true}}"#,
            ),
            Ok(r#"{"result":{"error":"actNotFound","error_code":19,"status":"error"}}"#),
            Ok(r#"{"result":{"error":"noNetwork","error_code":17,"status":"error"}}"#),
        ]);
        let c = client(&t);
        assert_eq!(
            c.account_info(&account()).unwrap(),
            Some(AccountInfo {
                balance_drops: 25_000_000,
                sequence: 7,
                owner_count: 2,
                flags: 0x0002_0000,
            })
        );
        assert!(
            t.request(0)
                .1
                .contains("raH4GCtncpFBZHtxTsZAU5ieinSp9yCchk")
        );
        assert!(t.request(0).1.contains(r#""ledger_index":"validated""#));
        assert_eq!(c.account_info(&account()).unwrap(), None);
        assert!(matches!(
            c.account_info(&account()),
            Err(NetError::Rpc { code: 17, .. })
        ));
    }

    #[test]
    fn reserves_and_fee_come_from_the_network() {
        let t = Script::new(vec![
            Ok(
                r#"{"result":{"state":{"validated_ledger":{"base_fee":10,"reserve_base":1000000,"reserve_inc":200000,"seq":91234567}},"status":"success"}}"#,
            ),
            Ok(
                r#"{"result":{"drops":{"base_fee":"10","open_ledger_fee":"12"},"status":"success"}}"#,
            ),
        ]);
        assert_eq!(
            client(&t).ledger_state().unwrap(),
            LedgerState {
                reserve_base_drops: 1_000_000,
                reserve_inc_drops: 200_000,
                open_ledger_fee_drops: 12,
                validated_ledger: 91_234_567,
            }
        );
    }

    #[test]
    fn submit_and_outcome() {
        let t = Script::new(vec![
            Ok(
                r#"{"result":{"engine_result":"tesSUCCESS","engine_result_code":0,"status":"success"}}"#,
            ),
            Ok(
                r#"{"result":{"engine_result":"tecNO_DST_INSUF_XRP","engine_result_code":125,"status":"success"}}"#,
            ),
            Ok(r#"{"result":{"error":"txnNotFound","status":"error"}}"#),
            Ok(r#"{"result":{"validated":false,"status":"success"}}"#),
            Ok(
                r#"{"result":{"validated":true,"meta":{"TransactionResult":"tesSUCCESS"},"status":"success"}}"#,
            ),
            Ok(
                r#"{"result":{"validated":true,"meta":{"TransactionResult":"tecUNFUNDED_PAYMENT"},"status":"success"}}"#,
            ),
        ]);
        let c = client(&t);
        assert_eq!(c.submit("1200"), Ok(()));
        assert_eq!(
            c.submit("1200"),
            Err(NetError::Rpc {
                code: 125,
                message: "tecNO_DST_INSUF_XRP".into()
            })
        );
        assert_eq!(c.outcome("AB").unwrap(), TxOutcome::Pending);
        assert_eq!(c.outcome("AB").unwrap(), TxOutcome::Pending);
        assert_eq!(c.outcome("AB").unwrap(), TxOutcome::Succeeded);
        assert_eq!(
            c.outcome("AB").unwrap(),
            TxOutcome::Failed("tecUNFUNDED_PAYMENT".into())
        );
    }
}
