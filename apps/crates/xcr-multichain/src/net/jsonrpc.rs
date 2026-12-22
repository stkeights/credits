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

//! HTTPS requests with fallback servers, and the scripted transport the tests use.

use serde_json::{Value, json};

use super::transport::{NetError, Transport};

/// Calls `method` on the first of `urls` that answers. A server that is unreachable, busy or
/// broken is skipped; an answer from the node itself (an RPC error) is final, because another
/// server would say the same.
pub fn call(
    transport: &dyn Transport,
    urls: &[String],
    method: &str,
    params: Value,
) -> Result<Value, NetError> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let body = serde_json::to_vec(&body)
        .map_err(|e| NetError::BadReply(format!("encode request: {e}")))?;
    with_fallback(urls, |url| {
        let reply = transport.post(url, "application/json", &body)?;
        parse_reply(&reply)
    })
}

/// Runs `request` against each server in turn until one gives a final answer.
pub fn with_fallback<T>(
    urls: &[String],
    mut request: impl FnMut(&str) -> Result<T, NetError>,
) -> Result<T, NetError> {
    let mut last = NetError::Unreachable("no server is configured".into());
    for url in urls {
        match request(url) {
            Ok(value) => return Ok(value),
            Err(e @ (NetError::Rpc { .. } | NetError::InsecureUrl)) => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn parse_reply(reply: &[u8]) -> Result<Value, NetError> {
    let mut value: Value =
        serde_json::from_slice(reply).map_err(|_| NetError::BadReply("not JSON".into()))?;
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
    match value.get_mut("result") {
        Some(result) => Ok(result.take()),
        None => Err(NetError::BadReply("no result".into())),
    }
}

/// Reads a `0x` hex quantity, as Ethereum nodes write numbers.
pub fn hex_quantity(value: &Value) -> Result<u128, NetError> {
    let text = value
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .ok_or_else(|| NetError::BadReply("expected a hex number".into()))?;
    if text.is_empty() || text.len() > 32 {
        return Err(NetError::BadReply("hex number out of range".into()));
    }
    u128::from_str_radix(text, 16).map_err(|_| NetError::BadReply("bad hex number".into()))
}

#[cfg(test)]
pub(crate) mod testing {
    //! A transport that replays canned replies and records what was asked.

    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::super::transport::{Body, NetError, Transport};

    #[derive(Default)]
    pub struct Script {
        replies: Mutex<VecDeque<Result<Body, NetError>>>,
        pub requests: Mutex<Vec<(String, String)>>,
        /// How long each pause would have been.
        pub pauses: Mutex<Vec<u64>>,
    }

    impl Script {
        pub fn new(replies: Vec<Result<&str, NetError>>) -> Self {
            Self {
                replies: Mutex::new(
                    replies
                        .into_iter()
                        .map(|r| r.map(|s| s.as_bytes().to_vec()))
                        .collect(),
                ),
                requests: Mutex::default(),
                pauses: Mutex::default(),
            }
        }

        fn next(&self, url: &str, body: &[u8]) -> Result<Body, NetError> {
            self.requests
                .lock()
                .unwrap()
                .push((url.to_owned(), String::from_utf8_lossy(body).into_owned()));
            self.replies
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(NetError::Unreachable("script ran out".into())))
        }

        pub fn request(&self, i: usize) -> (String, String) {
            self.requests.lock().unwrap()[i].clone()
        }

        pub fn request_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    /// A transport that answers each request from a function of its URL and body.
    pub struct Router<F>(pub F);

    impl<F: Fn(&str, &str) -> Result<String, NetError> + Send + Sync> Transport for Router<F> {
        fn get(&self, url: &str) -> Result<Body, NetError> {
            (self.0)(url, "").map(String::into_bytes)
        }

        fn post(&self, url: &str, _content_type: &str, body: &[u8]) -> Result<Body, NetError> {
            (self.0)(url, &String::from_utf8_lossy(body)).map(String::into_bytes)
        }
    }

    impl Transport for Script {
        fn get(&self, url: &str) -> Result<Body, NetError> {
            self.next(url, b"")
        }

        fn post(&self, url: &str, _content_type: &str, body: &[u8]) -> Result<Body, NetError> {
            self.next(url, body)
        }

        fn pause(&self, seconds: u64) {
            self.pauses.lock().unwrap().push(seconds);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Script;
    use super::*;

    fn urls() -> Vec<String> {
        vec!["https://a.example".into(), "https://b.example".into()]
    }

    #[test]
    fn falls_back_past_broken_servers() {
        let t = Script::new(vec![
            Err(NetError::RateLimited {
                retry_after: Some(3),
            }),
            Ok(r#"{"jsonrpc":"2.0","id":1,"result":"0x10"}"#),
        ]);
        let v = call(&t, &urls(), "eth_chainId", json!([])).unwrap();
        assert_eq!(hex_quantity(&v).unwrap(), 16);
        assert_eq!(t.request(1).0, "https://b.example");
        assert!(t.request(0).1.contains(r#""method":"eth_chainId""#));
    }

    #[test]
    fn a_node_error_is_final() {
        let t = Script::new(vec![
            Ok(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"nonce too low"}}"#),
            Ok(r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#),
        ]);
        assert_eq!(
            call(&t, &urls(), "eth_sendRawTransaction", json!(["0x00"])),
            Err(NetError::Rpc {
                code: -32000,
                message: "nonce too low".into()
            })
        );
        assert_eq!(t.request_count(), 1);
    }

    #[test]
    fn bad_replies_and_exhaustion() {
        let t = Script::new(vec![Ok("<html>"), Ok(r#"{"id":1}"#)]);
        assert_eq!(
            call(&t, &urls(), "x", json!([])),
            Err(NetError::BadReply("no result".into()))
        );
        assert!(matches!(
            call(&t, &[], "x", json!([])),
            Err(NetError::Unreachable(_))
        ));
        assert!(hex_quantity(&json!("10")).is_err());
        assert!(hex_quantity(&json!("0x")).is_err());
        assert_eq!(
            hex_quantity(&json!("0xde0b6b3a7640000")).unwrap(),
            10u128.pow(18)
        );
    }
}
