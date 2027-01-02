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

//! Deeds: one-of-a-kind items a wallet issues, holds and sends.

use std::io;
use std::net::SocketAddr;

use crate::helpers::{
    active_account_for_role, active_account_for_seed, build_weight_fee_request, decode_hex32_cli,
};
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::transfers::cli_resolve_account_address_for_seed;
use crate::wallet_file::{
    WalletFile, load_wallet_seed_with_role_zeroizing, load_wallet_seed_zeroizing,
};
use xcr_p2p::{DeedWireRecord, EndorsementWireRecord, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::deeds::{deed_content_hash, deed_issue_digest, deed_transfer_digest};

/// A deed as the chain holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeedView {
    pub id: Hash32,
    pub issuer: Address,
    pub holder: Address,
    pub collection: String,
    pub title: String,
    pub content_hash: Hash32,
}

impl From<DeedWireRecord> for DeedView {
    fn from((id, issuer, holder, collection, title, content_hash): DeedWireRecord) -> Self {
        Self {
            id,
            issuer,
            holder,
            collection,
            title,
            content_hash,
        }
    }
}

impl DeedView {
    /// Whether `content` is the text this deed was issued for.
    pub fn content_matches(&self, content: &str) -> bool {
        deed_content_hash(content) == self.content_hash
    }
}

/// The weight-scaled network fee for a deed or endorsement.
pub fn deed_fee() -> Amount {
    Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS)
}

/// Checks a new deed's fields the way the node will, so the app can say what's wrong before
/// anything is signed.
pub fn check_deed_fields(collection: &str, title: &str, content: &str) -> Result<(), String> {
    if !(1..=24).contains(&collection.trim().len()) {
        return Err("Give the deed a collection of 1 to 24 characters (e.g. EXPO-2027).".into());
    }
    if !(1..=48).contains(&title.trim().len()) {
        return Err("Give the deed a title of 1 to 48 characters (e.g. Row A, Seat 12).".into());
    }
    if content.trim().is_empty() {
        return Err(
            "Describe what the deed stands for. Only its fingerprint goes on-chain.".into(),
        );
    }
    Ok(())
}

/// Reads a 64-hex deed or endorsement id.
pub fn parse_id(text: &str) -> Result<Hash32, String> {
    xcr_primitives::decode_hex_array::<32>(text.trim())
        .map(Hash32::from_bytes)
        .ok_or_else(|| String::from("An id is 64 characters of 0-9 and a-f."))
}

/// Issues a deed to `recipient` (an `@handle` or a 64-hex address; your own address to keep
/// it). `content` is the text the deed stands for; only its hash goes on-chain.
pub fn issue_deed_with_seed(
    seed: &[u8; 32],
    recipient: &str,
    collection: &str,
    title: &str,
    content: &str,
    salt: [u8; 16],
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let col = collection.trim();
    let ttl = title.trim();
    if !(1..=24).contains(&col.len()) || !(1..=48).contains(&ttl.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "collection must be 1..=24 bytes and title 1..=48 bytes",
        ));
    }
    let recipient = cli_resolve_account_address_for_seed(seed, None, recipient, node)?;
    let content_hash = deed_content_hash(content);
    let (actor, mut kp) = active_account_for_seed(seed);
    let actor_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(MIN_BASE_FEE_BITS, deed_fee(), |fee| {
        let deed_id = deed_issue_digest(
            &chain,
            &actor,
            &recipient,
            col,
            ttl,
            &content_hash,
            fee,
            &salt,
        );
        let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, deed_id.as_bytes());
        Ok::<_, io::Error>(NodeRpcRequest::IssueOrTransferDeed {
            is_transfer: false,
            tx_id: deed_id,
            deed_id,
            actor,
            actor_pubkey,
            recipient,
            collection: col.to_owned(),
            title: ttl.to_owned(),
            content_hash,
            fee,
            salt,
            signature_bytes,
        })
    })?;
    rpc_call(node, &req, DEFAULT_RPC_TIMEOUT)
}

/// Sends a deed this wallet holds to `recipient`.
pub fn send_deed_with_seed(
    seed: &[u8; 32],
    deed_id: Hash32,
    recipient: &str,
    salt: [u8; 16],
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let recipient = cli_resolve_account_address_for_seed(seed, None, recipient, node)?;
    let (actor, mut kp) = active_account_for_seed(seed);
    let actor_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = build_weight_fee_request(MIN_BASE_FEE_BITS, deed_fee(), |fee| {
        let tx_id = deed_transfer_digest(&chain, &deed_id, &actor, &recipient, fee, &salt);
        let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
        Ok::<_, io::Error>(NodeRpcRequest::IssueOrTransferDeed {
            is_transfer: true,
            tx_id,
            deed_id,
            actor,
            actor_pubkey,
            recipient,
            collection: String::new(),
            title: String::new(),
            content_hash: Hash32::ZERO,
            fee,
            salt,
            signature_bytes,
        })
    })?;
    rpc_call(node, &req, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_issue_deed(
    wallet_path: &WalletFile,
    recipient_str: &str,
    collection: &str,
    title: &str,
    raw_content_spec: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    issue_deed_with_seed(
        seed.as_bytes(),
        recipient_str,
        collection,
        title,
        raw_content_spec,
        salt,
        node_addr,
    )
}

pub fn cli_transfer_deed(
    wallet_path: &WalletFile,
    deed_hex: &str,
    recipient_str: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    let deed_id = Hash32::from_bytes(decode_hex32_cli(deed_hex).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "deed-id must be 64 hex chars")
    })?);
    send_deed_with_seed(seed.as_bytes(), deed_id, recipient_str, salt, node_addr)
}

pub fn cli_list_deeds_and_endorsements(
    wallet_opt: Option<&WalletFile>,
    node_addr: SocketAddr,
) -> io::Result<(Vec<DeedWireRecord>, Vec<EndorsementWireRecord>)> {
    let owner = wallet_opt.and_then(|p| {
        load_wallet_seed_with_role_zeroizing(p)
            .ok()
            .map(|(s, role)| active_account_for_role(p.path(), s.as_bytes(), role).0)
    });
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: owner,
            lane_id: 1,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::LaneAndDeedSnapshot {
            deeds,
            endorsements,
            ..
        } => Ok((deeds, endorsements)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// A one-line description of a journal entry about a deed, for its history list.
pub fn describe_deed_event(e: &xcr_sdk::ActivityEntry) -> String {
    let what = match e.kind.as_str() {
        xcr_sdk::DEED_ISSUED => "You issued it",
        xcr_sdk::DEED_SENT => "You sent it",
        xcr_sdk::DEED_RECEIVED => "It came to you",
        _ => "Noted",
    };
    if e.memo.is_empty() {
        what.to_owned()
    } else {
        format!("{what}: {}", e.memo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_checked_like_the_node_does() {
        assert!(check_deed_fields("EXPO-2027", "Row A, Seat 12", "seat A12").is_ok());
        assert!(check_deed_fields("", "Row A", "x").is_err());
        assert!(check_deed_fields(&"C".repeat(25), "Row A", "x").is_err());
        assert!(check_deed_fields("EXPO", &"T".repeat(49), "x").is_err());
        assert!(check_deed_fields("EXPO", "Row A", "  ").is_err());
        assert!(parse_id(&"ab".repeat(32)).is_ok());
        assert!(parse_id("abc").is_err());
    }

    #[test]
    fn deed_content_matches_its_text() {
        let d = DeedView {
            id: Hash32::ZERO,
            issuer: Address::default(),
            holder: Address::default(),
            collection: "C".into(),
            title: "T".into(),
            content_hash: deed_content_hash("seat A12"),
        };
        assert!(d.content_matches("seat A12"));
        assert!(!d.content_matches("seat A13"));
    }
}
