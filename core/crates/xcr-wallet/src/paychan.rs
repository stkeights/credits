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

//! Unidirectional streaming payment channels (whole-bit and sub-bit pico-XCR vouchers).

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, PayChanWireRecord};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::{
    ChannelCloseProof, PayChanVoucher, SubBitPayChanVoucher, sign_paychan_open,
    sign_paychan_reclaim,
};

use crate::helpers::decode_hex32_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address;
use crate::wallet_file::load_wallet_seed;

pub fn cli_paychan_open(
    wallet_path: &WalletFile,
    payee_str: &str,
    deposit: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let payee = cli_resolve_account_address(payee_str, node_addr)?;
    crate::recipient_shield::gate(
        &seed,
        &crate::recipient_shield::ShieldTo::both(payee_str, payee),
        deposit,
    )?;
    let fee = Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS);
    let (payer, payer_pubkey, channel_id, signature_bytes) = sign_paychan_open(
        &crate::cli_chain(),
        &seed,
        &payee,
        deposit,
        fee,
        expiry_unix,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::OpenPayChannel {
            channel_id,
            payer,
            payer_pubkey,
            payee,
            deposit,
            fee,
            expiry_unix,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

pub fn cli_paychan_tick_offline(
    wallet_path: &WalletFile,
    channel_hex: &str,
    cumulative_amount: Amount,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let channel_id = Hash32::from_bytes(decode_hex32_cli(channel_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "channel-id must be 64 hex chars",
        )
    })?);
    Ok(
        PayChanVoucher::sign_tick(&crate::cli_chain(), &seed, channel_id, cumulative_amount)
            .to_uri(),
    )
}

/// Signs a sub-bit streaming voucher (`xcrchanp1_…`) for `cumulative_pico_xcr` in all over the
/// channel's life, in pico-XCR (1,000,000 to the bit). Offline: nothing is sent.
pub fn cli_paychan_tick_subbit_offline(
    wallet_path: &WalletFile,
    channel_hex: &str,
    cumulative_pico_xcr: u128,
) -> io::Result<String> {
    let seed = load_wallet_seed(wallet_path)?;
    let channel_id = Hash32::from_bytes(decode_hex32_cli(channel_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "channel-id must be 64 hex chars",
        )
    })?);
    Ok(SubBitPayChanVoucher::sign_subbit_tick(
        &crate::cli_chain(),
        &seed,
        channel_id,
        cumulative_pico_xcr,
    )
    .to_uri())
}

/// The payer takes back what a channel still holds. The network accepts it only
/// `PAYCHAN_RECLAIM_GRACE_SECS` after the channel's expiry; until then the payee may close it.
pub fn cli_paychan_reclaim(
    wallet_path: &WalletFile,
    channel_id_hex: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let seed = load_wallet_seed(wallet_path)?;
    let channel_id = Hash32::from_bytes(decode_hex32_cli(channel_id_hex).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "channel id must be 64 hex chars",
        )
    })?);
    let signature_bytes = sign_paychan_reclaim(&crate::cli_chain(), &seed, &channel_id);
    rpc_call(
        node_addr,
        &NodeRpcRequest::ReclaimPayChannel {
            channel_id,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Closes a channel with the payer's latest voucher of either kind: a whole-bit one
/// (`xcrchan1_…`) or a sub-bit one (`xcrchanp1_…`). A sub-bit voucher pays the payee its total
/// rounded down to whole bits, and never more than the channel holds.
pub fn cli_paychan_close(voucher_uri: &str, node_addr: SocketAddr) -> io::Result<NodeRpcResponse> {
    let proof = ChannelCloseProof::from_uri(voucher_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid voucher: expected an xcrchan1_ or xcrchanp1_ voucher URI",
        )
    })?;
    let request = match proof {
        ChannelCloseProof::WholeBit(v) => NodeRpcRequest::ClosePayChannel {
            channel_id: v.channel_id,
            cumulative_amount: v.cumulative_amount,
            voucher_signature_bytes: v.signature_bytes,
        },
        ChannelCloseProof::SubBit(v) => NodeRpcRequest::ClosePayChannelSubBit {
            channel_id: v.channel_id,
            cumulative_pico_xcr_le: v.cumulative_pico_xcr.to_le_bytes(),
            voucher_sig: v.signature,
        },
    };
    rpc_call(node_addr, &request, DEFAULT_RPC_TIMEOUT)
}

pub fn cli_paychan_list(node_addr: SocketAddr) -> io::Result<Vec<PayChanWireRecord>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetPayChannels,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::PayChannelList { channels } => Ok(channels),
        other => Err(io::Error::other(format!(
            "unexpected PayChan reply: {other:?}"
        ))),
    }
}
