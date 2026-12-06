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

//! On-chain @name.xcr handles: registering, transferring, releasing and resolving.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_crypto::StealthMetaAddress;
use xcr_net_link::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    format_xcr_handle, normalize_xcr_handle, sign_handle_register, sign_handle_release,
    sign_handle_transfer,
};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_register_handle(
    wallet_path: &WalletFile,
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let seed = load_wallet_seed(wallet_path)?;
    cli_register_handle_with_seed(&seed, raw_handle, node_addr)
}

pub fn cli_register_handle_with_seed(
    seed: &[u8; 32],
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, NodeRpcResponse)> {
    let stealth_uri = xcr_sdk::stealth_keypair(seed).meta_address().to_uri();
    let (norm, owner, pk, fee, tx_id, signature_bytes) =
        sign_handle_register(&crate::cli_chain(), seed, raw_handle, &stealth_uri)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterOrTransferHandle {
            is_transfer: false,
            tx_id,
            normalized_name: norm.clone(),
            actor: owner,
            actor_pubkey: pk,
            target_owner: owner,
            stealth_uri,
            fee,
            salt: [0u8; 16],
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((format_xcr_handle(&norm), resp))
}

pub fn cli_transfer_handle(
    wallet_path: &WalletFile,
    raw_handle: &str,
    new_owner_str: &str,
    new_stealth_uri: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let trimmed_uri = new_stealth_uri.trim();
    if StealthMetaAddress::from_uri(trimmed_uri).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "new stealth URI is not a valid address/private:... stealth meta-address",
        ));
    }
    let seed = load_wallet_seed(wallet_path)?;
    let new_owner = cli_resolve_account_address(new_owner_str, node_addr)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (norm, actor, pk, tx_id, signature_bytes) = sign_handle_transfer(
        &crate::cli_chain(),
        &seed,
        raw_handle,
        &new_owner,
        trimmed_uri,
        fee,
        salt,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterOrTransferHandle {
            is_transfer: true,
            tx_id,
            normalized_name: norm,
            actor,
            actor_pubkey: pk,
            target_owner: new_owner,
            stealth_uri: trimmed_uri.to_owned(),
            fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Gives `raw_handle` back to the open namespace, paying the base fee. Only its owner can.
pub fn cli_release_handle(
    wallet_path: &WalletFile,
    raw_handle: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (normalized_name, owner, owner_pubkey, tx_id, signature_bytes) =
        sign_handle_release(&crate::cli_chain(), &seed, raw_handle, fee, salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::ReleaseHandle {
            tx_id,
            normalized_name,
            owner,
            owner_pubkey,
            fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_resolve_onchain_handle(
    raw_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let canon = normalize_xcr_handle(raw_handle).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid @handle `{}`", raw_handle.trim()),
        )
    })?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::ResolveHandle {
            name: raw_handle.to_owned(),
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    validate_handle_resolution_response(&canon, resp)
}

pub(crate) fn validate_handle_resolution_response(
    expected_canon: &str,
    resp: NodeRpcResponse,
) -> io::Result<NodeRpcResponse> {
    if let NodeRpcResponse::HandleResolution {
        found: true,
        ref normalized_name,
        ref owner,
        ref stealth_uri,
        ..
    } = resp
    {
        if !normalized_name.eq_ignore_ascii_case(expected_canon) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "RPC returned mismatched handle `{normalized_name}` for `{expected_canon}`"
                ),
            ));
        }
        if *owner == Address([0u8; 32]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("RPC returned all-zero owner for handle `@{expected_canon}.xcr`"),
            ));
        }
        if StealthMetaAddress::from_uri(stealth_uri).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("RPC returned invalid stealth URI for handle `@{expected_canon}.xcr`"),
            ));
        }
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_resolution_rejects_mismatched_name_zero_owner_and_bad_stealth_uri() {
        let valid_uri = xcr_sdk::stealth_keypair(&[0x55; 32])
            .meta_address()
            .to_uri();
        let owner = Address([0x11; 32]);

        let ok = NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: "alice".to_owned(),
            owner,
            stealth_uri: valid_uri.clone(),
            owner_since_epoch: 1,
        };
        assert!(validate_handle_resolution_response("alice", ok).is_ok());

        let wrong_name = NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: "mallory".to_owned(),
            owner,
            stealth_uri: valid_uri.clone(),
            owner_since_epoch: 1,
        };
        assert!(validate_handle_resolution_response("alice", wrong_name).is_err());

        let zero_owner = NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: "alice".to_owned(),
            owner: Address([0u8; 32]),
            stealth_uri: valid_uri,
            owner_since_epoch: 1,
        };
        assert!(validate_handle_resolution_response("alice", zero_owner).is_err());

        let bad_uri = NodeRpcResponse::HandleResolution {
            found: true,
            normalized_name: "alice".to_owned(),
            owner,
            stealth_uri: "address/private:not_valid_hex".to_owned(),
            owner_since_epoch: 1,
        };
        assert!(validate_handle_resolution_response("alice", bad_uri).is_err());
    }
}
