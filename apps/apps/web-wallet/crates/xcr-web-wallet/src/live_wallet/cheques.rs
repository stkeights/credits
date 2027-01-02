// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Negotiable digital cheques (`DigitalCheque`): issuing, cashing, and cancelling cheques from the
//! live browser wallet.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_crypto::domain_hash;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::Amount;
use xcr_sdk::{DigitalCheque, sign_check_cancel, sign_check_cash};

use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::json_escape;

impl LiveWalletGateway {
    pub(super) fn handle_cheque_issue(&self, payee_str: &str, max_amount: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let payee = match self.resolve_account_target(payee_str) {
            Ok(addr) => addr,
            Err(e) => {
                return format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e));
            }
        };
        let mut os_ent = xcr_crypto::os_random_32();
        let mut ent = domain_hash("XCR.GW.CHK.V1", &[&os_ent]).0;
        xcr_crypto::zeroize_bytes(&mut os_ent);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&ent[..16]);
        xcr_crypto::zeroize_bytes(&mut ent);
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_add(86_400);
        match DigitalCheque::issue(
            &seed.chain_domain(),
            seed.as_bytes(),
            payee,
            max_amount,
            exp,
            salt,
        ) {
            Ok(chk) => format!(
                r#"{{"ok":true,"check_id":"{}","uri":"{}"}}"#,
                chk.check_id,
                chk.to_uri()
            ),
            Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
        }
    }

    pub(super) fn handle_cheque_cash_or_cancel(
        &self,
        uri: &str,
        actual: Amount,
        cancel: bool,
    ) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(chk) = DigitalCheque::from_uri(&seed.chain_domain(), uri) else {
            return r#"{"ok":false,"error":"Invalid xcrcheck1_ URI"}"#.to_owned();
        };
        let (actor_pubkey, actor_signature_bytes, send_amt) = if cancel {
            let (_, pk, sig) =
                sign_check_cancel(&seed.chain_domain(), seed.as_bytes(), &chk.check_id);
            (pk, sig, Amount::ZERO)
        } else {
            match sign_check_cash(&seed.chain_domain(), seed.as_bytes(), &chk, actual) {
                Ok((pk, sig)) => (pk, sig, actual),
                Err(e) => return format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
            }
        };
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::CashOrCancelCheck {
                is_cancel: cancel,
                check_bytes: chk.to_bytes().to_vec(),
                check_id: chk.check_id,
                actor_pubkey,
                actual_amount: send_amt,
                actor_signature_bytes,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted, message, ..
            }) => format!(
                r#"{{"ok":{accepted},"message":"{}"}}"#,
                json_escape(&message)
            ),
            _ => r#"{"ok":false,"error":"Check RPC failed"}"#.to_owned(),
        }
    }
}
