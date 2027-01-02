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

//! Watch-only audit (`xcrwatch1:…`) and air-gapped offline signing (`xcrunsigned2_` /
//! `xcrsigned2_`) backed by [`xcr_wallet::watch_only`] and [`xcr_wallet::cold_signing`].

use std::time::Duration;

use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::Amount;
use xcr_sdk::WatchOnlyDescriptor;
use xcr_wallet::cold_signing::{
    ColdTransferBundle, cli_cold_sign_offline_with_seed, cold_broadcast, cold_prepare,
};

const RPC_TIMEOUT: Duration = Duration::from_secs(12);

use super::Worker;
use super::shared::{fee, mutate, network_error, read, receipt};

/// Snapshot view for Watch-only & offline signing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ColdSignView {
    /// This wallet's non-spending `xcrwatch1:…` watch-only descriptor URI.
    pub watch_descriptor_uri: String,
    /// Last inspected watch-only wallet summary (`address`, balance, optional `@handle`).
    pub inspected_summary: Option<String>,
    /// Prepared unsigned transfer request (`xcrunsigned2_…`) for an offline signer.
    pub prepared_request_uri: Option<String>,
    /// Serialized public bundle paired with `prepared_request_uri` for broadcast after signing.
    pub prepared_bundle_text: Option<String>,
    /// Signed offline reply (`xcrsigned2_…`) produced by this wallet acting as offline signer.
    pub signed_reply_uri: Option<String>,
}

/// Commands for Security › Watch-only & offline signing.
#[derive(Clone, Debug)]
pub enum ColdSignCommand {
    InspectWatchCode {
        uri: String,
    },
    PrepareTransfer {
        watch_pubkey_hex: String,
        recipient: String,
        amount: Amount,
        memo: String,
    },
    SignOffline {
        request_uri: String,
    },
    BroadcastSigned {
        bundle_text: String,
        signed_uri: String,
    },
}

impl ColdSignCommand {
    pub(super) fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::InspectWatchCode { .. } => Some("Checking watch-only balance…"),
            Self::PrepareTransfer { .. } => Some("Preparing offline request…"),
            Self::SignOffline { .. } => Some("Signing offline…"),
            Self::BroadcastSigned { .. } => Some("Broadcasting signed transfer…"),
        }
    }
}

impl Worker {
    pub(super) fn handle_cold_sign(&self, cmd: ColdSignCommand) {
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        match cmd {
            ColdSignCommand::InspectWatchCode { uri } => {
                let desc = match WatchOnlyDescriptor::decode_uri(uri.trim()) {
                    Ok(d) => d,
                    Err(e) => return self.fail(format!("Invalid watch-only code: {e}")),
                };
                let bal_text = match rpc_call(
                    ep,
                    &NodeRpcRequest::GetAccount {
                        address: desc.account_address,
                    },
                    RPC_TIMEOUT,
                ) {
                    Ok(NodeRpcResponse::AccountInfo { balance, .. }) => {
                        read(&self.state).show(balance)
                    }
                    Ok(NodeRpcResponse::Error(e)) => format!("Node error: {e}"),
                    Ok(_) => String::from("Balance unavailable"),
                    Err(e) => format!("Offline ({})", network_error(&e)),
                };
                let handle = desc
                    .handle_hint
                    .as_deref()
                    .map(|h| format!(" ({h})"))
                    .unwrap_or_default();
                let summary = format!(
                    "{}{handle} · Account balance: {bal_text}",
                    desc.account_address.short_hex()
                );
                mutate(&self.state, |st| {
                    st.cold_sign.inspected_summary = Some(summary);
                });
                self.ok("Watch-only code checked.");
            }
            ColdSignCommand::PrepareTransfer {
                watch_pubkey_hex,
                recipient,
                amount,
                memo,
            } => {
                if amount.is_zero() {
                    return self.fail("Enter an amount to prepare.");
                }
                let entropy = xcr_crypto::os_random_32();
                match cold_prepare(
                    watch_pubkey_hex.trim(),
                    recipient.trim(),
                    amount,
                    fee(),
                    memo.trim(),
                    entropy,
                    ep,
                ) {
                    Ok(bundle) => {
                        let req_uri = bundle.request_uri();
                        let bundle_text = bundle.to_text();
                        mutate(&self.state, |st| {
                            st.cold_sign.prepared_request_uri = Some(req_uri);
                            st.cold_sign.prepared_bundle_text = Some(bundle_text);
                        });
                        self.ok("Unsigned request ready. Move it to your offline device to sign.");
                    }
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            ColdSignCommand::SignOffline { request_uri } => {
                match cli_cold_sign_offline_with_seed(&seed, request_uri.trim(), None) {
                    Ok(output) => {
                        mutate(&self.state, |st| {
                            st.cold_sign.signed_reply_uri = Some(output.reply);
                        });
                        self.ok(
                            "Signed offline. Copy the signed reply back to your online device.",
                        );
                    }
                    Err(e) => self.fail(format!("Offline signing failed: {e}")),
                }
            }
            ColdSignCommand::BroadcastSigned {
                bundle_text,
                signed_uri,
            } => {
                let bundle = match ColdTransferBundle::from_text(bundle_text.trim()) {
                    Ok(b) => b,
                    Err(e) => return self.fail(format!("Invalid prepared bundle: {e}")),
                };
                match receipt(cold_broadcast(&bundle, signed_uri.trim(), ep)) {
                    Ok(_) => {
                        mutate(&self.state, |st| {
                            st.cold_sign.prepared_request_uri = None;
                            st.cold_sign.prepared_bundle_text = None;
                        });
                        self.ok("Signed transfer broadcast to the network.");
                    }
                    Err(e) => self.fail(format!("Broadcast failed: {e}")),
                }
            }
        }
    }
}
