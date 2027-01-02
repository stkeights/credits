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

//! Air-gapped cold signing (`xcrunsigned2_` / `xcrsigned2_`) and watch-only descriptors
//! (`xcrwatch1:`) backed by `xcr_wallet::cold_signing` and `xcr_wallet::watch_only`.

use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::WatchOnlyDescriptor;
use xcr_wallet::cold_signing::{
    ColdTransferBundle, cli_cold_review_with_seed, cli_cold_sign_offline_with_seed,
    cli_export_watch_pubkey_hex_with_seed, cold_broadcast, cold_prepare,
};
use xcr_wallet::watch_only::cli_export_watch_descriptor_with_seed;

use super::snapshot::{mutate_state, read_state};
use super::worker::{Worker, network_error, sentence};

/// Commands sent by the Cold Signing & Watch-Only UI card.
#[derive(Debug)]
pub enum ColdSignCommand {
    /// Exports this wallet's `xcrwatch1:` watch-only descriptor and 66-hex public key.
    ExportWatchInfo,
    /// Decodes an `xcrwatch1:` descriptor and looks up its public balance on the node.
    InspectWatchDescriptor { uri: String },
    /// Online watch-only step 1: prepares an unsigned transfer (`xcrunsigned2_`) and bundle.
    PrepareTransfer {
        sender_pubkey_hex66: String,
        recipient: String,
        amount_str: String,
        memo: String,
    },
    /// Offline review step: inspects a cold request without signing.
    ReviewRequest { request_text: String },
    /// Offline step 2: signs a verified `xcrunsigned2_` request with this wallet (review-gated).
    SignOffline { request_text: String },
    /// Online step 3: checks and broadcasts the offline device's `xcrsigned2_` reply (review-gated).
    BroadcastReply {
        bundle_text: String,
        reply_uri: String,
    },
}

/// Decoded summary of an inspected `xcrwatch1:` descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectedWatchSummary {
    pub address: String,
    pub handle_hint: Option<String>,
    pub balance: Option<Amount>,
}

/// Snapshot of cold-signing and watch-only outputs shown in the UI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ColdSignView {
    pub watch_descriptor_uri: String,
    pub watch_pubkey_hex66: String,
    pub inspected_watch: Option<InspectedWatchSummary>,
    pub prepared_request_uri: Option<String>,
    pub prepared_bundle_text: Option<String>,
    pub reviewed_lines: Vec<String>,
    pub signed_reply_uri: Option<String>,
    pub last_error: Option<String>,
}

impl Worker<'_> {
    pub(super) fn handle_cold_sign(&self, cmd: ColdSignCommand) {
        let endpoint = self.endpoint();
        match cmd {
            ColdSignCommand::ExportWatchInfo => {
                let Some(seed) = self.seed_quiet() else {
                    return;
                };
                let snap = read_state(self.state());
                let hint =
                    (!snap.claimed_handle.is_empty()).then_some(snap.claimed_handle.as_str());
                let descriptor = cli_export_watch_descriptor_with_seed(&seed, hint);
                let (_, pubkey_hex) = cli_export_watch_pubkey_hex_with_seed(&seed);
                mutate_state(self.state(), |st| {
                    st.cold_sign.watch_descriptor_uri = descriptor;
                    st.cold_sign.watch_pubkey_hex66 = pubkey_hex;
                    st.cold_sign.last_error = None;
                });
            }
            ColdSignCommand::InspectWatchDescriptor { uri } => {
                match WatchOnlyDescriptor::decode_uri(uri.trim()) {
                    Ok(desc) => {
                        let balance = xcr_p2p::rpc_call(
                            endpoint,
                            &NodeRpcRequest::GetAccount {
                                address: desc.account_address,
                            },
                            std::time::Duration::from_secs(10),
                        )
                        .ok()
                        .and_then(|resp| match resp {
                            NodeRpcResponse::AccountInfo { found, balance, .. } => {
                                Some(if found { balance } else { Amount::ZERO })
                            }
                            _ => None,
                        });
                        mutate_state(self.state(), |st| {
                            st.cold_sign.inspected_watch = Some(InspectedWatchSummary {
                                address: format!(
                                    "address:{}",
                                    Hash32(desc.account_address.0).to_hex()
                                ),
                                handle_hint: desc.handle_hint,
                                balance,
                            });
                            st.cold_sign.last_error = None;
                        });
                        self.ok("Loaded watch-only wallet descriptor.");
                    }
                    Err(e) => {
                        let msg = sentence(e);
                        mutate_state(self.state(), |st| {
                            st.cold_sign.last_error = Some(msg.clone());
                        });
                        self.fail(msg);
                    }
                }
            }
            ColdSignCommand::PrepareTransfer {
                sender_pubkey_hex66,
                recipient,
                amount_str,
                memo,
            } => {
                let Some(amount) =
                    xcr_sdk::parse_decimal_xcr(amount_str.trim()).filter(|a| !a.is_zero())
                else {
                    self.fail("Enter an amount greater than zero.");
                    return;
                };
                let mut entropy = [0u8; 32];
                xcr_crypto::os_random_fill(&mut entropy);
                let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
                match cold_prepare(
                    sender_pubkey_hex66.trim(),
                    recipient.trim(),
                    amount,
                    fee,
                    memo.trim(),
                    entropy,
                    endpoint,
                ) {
                    Ok(bundle) => {
                        let req_uri = bundle.request_uri();
                        let text = bundle.to_text();
                        mutate_state(self.state(), |st| {
                            st.cold_sign.prepared_request_uri = Some(req_uri);
                            st.cold_sign.prepared_bundle_text = Some(text);
                            st.cold_sign.last_error = None;
                        });
                        self.ok(
                            "Prepared unsigned cold transfer. Move the request to the offline signer.",
                        );
                    }
                    Err(e) => {
                        let msg = network_error(&e);
                        mutate_state(self.state(), |st| {
                            st.cold_sign.last_error = Some(msg.clone());
                        });
                        self.fail(msg);
                    }
                }
            }
            ColdSignCommand::ReviewRequest { request_text } => {
                let Some(seed) = self.seed() else {
                    return;
                };
                match cli_cold_review_with_seed(&seed, request_text.trim(), None) {
                    Ok(review) => {
                        mutate_state(self.state(), |st| {
                            st.cold_sign.reviewed_lines = review.lines();
                            st.cold_sign.last_error = None;
                        });
                        self.ok("Checked cold transfer request.");
                    }
                    Err(e) => {
                        let msg = sentence(&e.to_string());
                        mutate_state(self.state(), |st| {
                            st.cold_sign.reviewed_lines.clear();
                            st.cold_sign.last_error = Some(msg.clone());
                        });
                        self.fail(msg);
                    }
                }
            }
            ColdSignCommand::SignOffline { request_text } => {
                let Some(seed) = self.seed() else {
                    return;
                };
                match cli_cold_sign_offline_with_seed(&seed, request_text.trim(), None) {
                    Ok(out) => {
                        mutate_state(self.state(), |st| {
                            st.cold_sign.reviewed_lines = out.review.lines();
                            st.cold_sign.signed_reply_uri = Some(out.reply);
                            st.cold_sign.last_error = None;
                        });
                        self.ok(
                            "Signed transfer offline. Move the signed reply back to the online computer.",
                        );
                    }
                    Err(e) => {
                        let msg = sentence(&e.to_string());
                        mutate_state(self.state(), |st| {
                            st.cold_sign.last_error = Some(msg.clone());
                        });
                        self.fail(msg);
                    }
                }
            }
            ColdSignCommand::BroadcastReply {
                bundle_text,
                reply_uri,
            } => {
                let bundle = match ColdTransferBundle::from_text(bundle_text.trim()) {
                    Ok(b) => b,
                    Err(e) => {
                        self.fail(sentence(&e.to_string()));
                        return;
                    }
                };
                match cold_broadcast(&bundle, reply_uri.trim(), endpoint) {
                    Ok(NodeRpcResponse::FastPayReceipt { accepted: true, .. }) => {
                        self.ok("Broadcasted the cold-signed payment to the network.");
                    }
                    Ok(NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        message,
                        ..
                    }) => self.fail(sentence(&message)),
                    Ok(NodeRpcResponse::Error(e)) => self.fail(sentence(&e)),
                    Ok(other) => self.fail(format!("Unexpected reply from the node: {other:?}")),
                    Err(e) => self.fail(network_error(&e)),
                }
            }
        }
    }
}
