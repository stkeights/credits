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

//! What the wallet page reads and keeps beside the wallet file: the state summary, the encrypted
//! activity history, the contacts book, and the light-client balance check.

use std::path::PathBuf;

use xcr_consensus::NetworkProfile;
use xcr_crypto::{StealthMetaAddress, domain_hash};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Amount, EpochId, Hash32};
use xcr_sdk::{EncryptedActivityLog, LocalHandleBook};
use xcr_state::{StateInclusionProof, StateLeaf};

use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::json_escape;

impl LiveWalletGateway {
    pub(super) fn state_json(&self) -> String {
        let locked = self.unlocked_seed.is_none();
        let (epoch, supply, burned, root) =
            match rpc_call(self.node_addr, &NodeRpcRequest::GetStatus, LIVE_RPC_TIMEOUT) {
                Ok(NodeRpcResponse::Status {
                    epoch,
                    circulating_supply,
                    total_burned,
                    state_root,
                    ..
                }) => (epoch, circulating_supply, total_burned, state_root),
                _ => (EpochId(0), Amount::ZERO, Amount::ZERO, Hash32::ZERO),
            };

        let (balance, nonce, daily_limit) = match (locked, self.account_addr) {
            (false, Some(address)) => match rpc_call(
                self.node_addr,
                &NodeRpcRequest::GetAccount { address },
                LIVE_RPC_TIMEOUT,
            ) {
                Ok(NodeRpcResponse::AccountInfo {
                    found: true,
                    balance,
                    nonce,
                    daily_limit,
                }) => (balance, nonce, daily_limit),
                _ => (Amount::ZERO, 0, xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT),
            },
            _ => (Amount::ZERO, 0, Amount::ZERO),
        };

        let mut pending_items = String::new();
        for (idx, w) in self.vault.pending.iter().enumerate() {
            if idx > 0 {
                pending_items.push(',');
            }
            pending_items.push_str(&format!(
                r#"{{"id":{},"amount":"{}"}}"#,
                w.id,
                w.amount.format_symbolic()
            ));
        }

        let network_key = match self.network {
            NetworkProfile::Mainnet => "mainnet",
            NetworkProfile::TestnetBeta => "testnet",
            NetworkProfile::LocalDevnet => "devnet",
        };
        format!(
            r#"{{"locked":{},"encrypted_on_disk":{},"live_mode":true,"network":"{}","epoch":{},"phase":"{}","circulating_supply":"{}","total_burned":"{}","state_root":"{}","pocket_address":"{}","stealth_uri":"{}","pocket_balance":"{}","pocket_daily_spent":"{}","pocket_daily_limit":"{}","pocket_nonce":{},"vault_balance":"{}","vault_pending":[{}]}}"#,
            locked,
            self.encrypted_on_disk,
            network_key,
            epoch.0,
            json_escape(&self.network_label),
            supply.format_symbolic(),
            burned.format_symbolic(),
            root,
            match self.account_addr {
                Some(addr) if !locked => addr.to_string(),
                _ => String::from("locked"),
            },
            match &self.stealth_meta {
                Some(meta) if !locked => meta.to_uri(),
                _ => String::from("unlock-wallet-to-view"),
            },
            balance.format_symbolic(),
            Amount::ZERO.format_symbolic(),
            daily_limit.format_symbolic(),
            nonce,
            self.vault.balance.format_symbolic(),
            pending_items
        )
    }

    pub(super) fn sidecar_path(&self, ext: &str) -> PathBuf {
        xcr_wallet::sidecar_path_for_network(&self.wallet_path, self.network, ext)
    }

    pub(super) fn history_json(&self) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"entries":[]}"#.to_owned();
        };
        let log = EncryptedActivityLog::load(&self.sidecar_path("history"), seed.as_bytes());
        let items: Vec<String> = log
            .entries()
            .iter()
            .map(|e| {
                // Never expose raw `xcr://claim#<secret>` bearer links in history API responses
                // (including legacy history files written by earlier builds).
                let safe_ref = if e.reference.starts_with("xcr://claim#") {
                    format!(
                        "voucher:{}",
                        &domain_hash("XCR.GW.VOUCHER_LEGACY_REF.V1", &[e.reference.as_bytes()])
                            .to_hex()[..16]
                    )
                } else {
                    e.reference.clone()
                };
                format!(
                    r#"{{"ts":{},"kind":"{}","amount":"{}","reference":"{}","memo":"{}"}}"#,
                    e.timestamp_unix,
                    json_escape(&e.kind),
                    e.amount.format_symbolic(),
                    json_escape(&safe_ref),
                    json_escape(&e.memo)
                )
            })
            .collect();
        format!(r#"{{"entries":[{}]}}"#, items.join(","))
    }

    pub(super) fn contacts_json(&self) -> String {
        let book = LocalHandleBook::load(&self.sidecar_path("aliases"));
        let items: Vec<String> = book
            .entries()
            .iter()
            .map(|(a, u)| {
                format!(
                    r#"{{"alias":"{}","uri":"{}"}}"#,
                    json_escape(a),
                    json_escape(u)
                )
            })
            .collect();
        format!(r#"{{"contacts":[{}]}}"#, items.join(","))
    }

    pub(super) fn handle_add_contact(&self, alias: &str, uri: &str) -> String {
        let clean_alias = alias.trim().trim_start_matches('@');
        if clean_alias.is_empty() {
            return r#"{"saved":false,"error":"enter a contact name"}"#.to_owned();
        }
        let book_path = self.sidecar_path("aliases");
        let mut book = LocalHandleBook::load(&book_path);
        let resolved_uri = if StealthMetaAddress::from_uri(uri.trim()).is_some() {
            uri.trim().to_owned()
        } else {
            // Never save a contact we can't resolve: it would point every later payment at
            // an address nobody can spend from.
            match self.resolve_target(uri, "") {
                Ok((meta, _, _)) => meta.to_uri(),
                Err(e) => {
                    return format!(r#"{{"saved":false,"error":"{}"}}"#, json_escape(&e));
                }
            }
        };
        if !book.upsert(clean_alias, &resolved_uri) {
            return r#"{"saved":false,"error":"invalid stealth destination"}"#.to_owned();
        }
        let _ = book.save(&book_path);
        format!(r#"{{"saved":true,"alias":"{}"}}"#, json_escape(clean_alias))
    }

    pub(super) fn handle_light_verify(&self) -> String {
        let Some(account_addr) = self.account_addr.filter(|_| self.unlocked_seed.is_some()) else {
            return r#"{"verified":false,"proof_bytes":0,"root":"locked"}"#.to_owned();
        };
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::GetLightAccountProof {
                address: account_addr,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::LightAccountProof {
                found: true,
                authenticated_root,
                public_key,
                balance,
                nonce,
                daily_limit,
                daily_spent,
                current_day,
                key_record_commitment,
                last_touched_epoch,
                inclusion_proof_bytes,
            }) => {
                let verified =
                    StateInclusionProof::from_bytes(&inclusion_proof_bytes).is_some_and(|branch| {
                        branch.verify(
                            &StateLeaf {
                                address: account_addr,
                                public_key,
                                balance,
                                nonce,
                                daily_limit,
                                daily_spent,
                                current_day,
                                key_record_commitment,
                                last_touched_epoch,
                            },
                            &authenticated_root,
                        )
                    });
                format!(
                    r#"{{"verified":{},"proof_bytes":{},"root":"{}"}}"#,
                    verified,
                    inclusion_proof_bytes.len(),
                    authenticated_root
                )
            }
            _ => r#"{"verified":false,"proof_bytes":0,"root":"unavailable"}"#.to_owned(),
        }
    }
}
