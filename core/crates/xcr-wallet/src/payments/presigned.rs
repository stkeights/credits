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

//! Pre-signed transfers on payment lanes: preparing, cancelling and broadcasting one.

use super::*;

/// Lanes run from 1 to this; each pre-signed transfer gets a fresh one so it stays valid while
/// the wallet keeps paying on others.
pub(super) const MAX_LANE_ID: u32 = 10_000;

/// Reads a prepared (unsigned) transfer, for the signing screen.
pub fn read_presigned_unsigned(code: &str) -> Result<PresignedTransfer, String> {
    let t = code.trim();
    if t.contains(':') {
        return Err("This transfer is already signed. Send it instead.".into());
    }
    PresignedTransfer::from_uri(t)
        .ok_or_else(|| String::from("That isn't a prepared transfer (xcrpresigned1_…)."))
}

/// Reads a signed transfer and checks its signature, for the send screen (unrotated senders).
pub fn read_presigned_signed(code: &str) -> Result<SignedPresignedTransfer, String> {
    read_presigned_signed_in(code, &xcr_sdk::key_rotation::NotRotated)
}

/// [`read_presigned_signed`] verifying the sender's signature against ledger `keys` (`DA-C4-05`).
pub fn read_presigned_signed_in(
    code: &str,
    keys: &dyn xcr_sdk::key_rotation::AccountKeys,
) -> Result<SignedPresignedTransfer, String> {
    let t = code.trim();
    if PresignedTransfer::from_uri(t).is_some() {
        return Err(
            "This transfer isn't signed yet. Sign it on the wallet it's from first.".into(),
        );
    }
    SignedPresignedTransfer::parse_in(keys, &crate::cli_chain(), t).ok_or_else(|| {
        String::from("That isn't a signed transfer, or its signature doesn't match.")
    })
}

/// Reads and verifies a signed pre-signed transfer against `node`, fetching `GetKeyRecord` when
/// the sender has rotated their account key (`DA-C4-05`).
pub fn read_presigned_signed_for_node(
    code: &str,
    node: SocketAddr,
) -> Result<SignedPresignedTransfer, String> {
    let t = code.trim();
    if PresignedTransfer::from_uri(t).is_some() {
        return Err(
            "This transfer isn't signed yet. Sign it on the wallet it's from first.".into(),
        );
    }
    let chain = crate::cli_chain();
    if let Some(signed) = SignedPresignedTransfer::parse(&chain, t) {
        return Ok(signed);
    }
    if let Some((uri, _)) = t
        .split_once(':')
        .filter(|(u, _)| !u.contains(char::is_whitespace))
        .or_else(|| t.split_once(char::is_whitespace))
        && let Some(transfer) = PresignedTransfer::from_uri(uri)
    {
        let keys = crate::key_change::rpc_account_keys_for(node, transfer.sender)
            .map_err(|e| format!("Couldn't check the sender's active key ({e})."))?;
        if let Some(signed) = SignedPresignedTransfer::parse_in(&keys, &chain, t) {
            return Ok(signed);
        }
    }
    Err(String::from(
        "That isn't a signed transfer, or its signature doesn't match.",
    ))
}

fn resolve_presigned_addr(ctx: &PaymentsCtx<'_>, addr_str: &str) -> io::Result<Address> {
    if let Some(seed) = ctx.seed {
        crate::transfers::cli_resolve_account_address_for_seed(&seed, None, addr_str, ctx.node)
    } else {
        let anchor = ctx.dir.join("presigned-watch");
        crate::transfers::cli_resolve_account_address_for_wallet(
            Some(anchor.as_path()),
            addr_str,
            ctx.node,
        )
    }
}

pub(super) fn prepare_presigned(
    ctx: &PaymentsCtx<'_>,
    from: &str,
    to: &str,
    amount: Amount,
) -> Result<PresignedTransfer, String> {
    if amount.is_zero() {
        return Err("Enter an amount.".into());
    }
    let sender = resolve_presigned_addr(ctx, from)
        .map_err(|_| format!("Couldn't find `{}` on the network.", from.trim()))?;
    let recipient = resolve_presigned_addr(ctx, to).map_err(|_| {
        format!(
            "Couldn't find `{}` on the network. A pre-signed transfer goes to a public address (address:…) or an @handle.",
            to.trim()
        )
    })?;
    // A fresh lane, so the transfer stays valid however the wallet pays in the meantime.
    let r = xcr_crypto::os_random_32();
    let lane_id = 1 + u32::from_le_bytes([r[0], r[1], r[2], r[3]]) % MAX_LANE_ID;
    let lane_seq = match rpc_call(
        ctx.node,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        RPC_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. }) => next_lane_seq,
        Ok(other) => return Err(format!("Unexpected reply from the network: {other:?}")),
        Err(e) => return Err(net_err(&e)),
    };
    let sender_pubkey = ctx
        .seed
        .as_ref()
        .map(crate::helpers::active_account_for_seed)
        .filter(|(addr, _)| *addr == sender)
        .map(|(_, kp)| kp.public_key())
        .or_else(|| {
            crate::key_change::cli_key_record(&sender, ctx.node)
                .ok()
                .flatten()
                .map(|r| r.active_pubkey)
        })
        .unwrap_or(xcr_crypto::PublicKey {
            scheme: xcr_sdk::ACCOUNT_SCHEME,
            merkle_root: Hash32::ZERO,
        });
    let fee = crate::presigned::presigned_weight_fee(
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq,
        amount,
        None,
    );
    Ok(PresignedTransfer {
        sender,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
    })
}

/// The transfer inside a prepared or signed code (unrotated senders).
pub fn read_presigned_any(code: &str) -> Result<PresignedTransfer, String> {
    read_presigned_unsigned(code).or_else(|_| read_presigned_signed(code).map(|s| s.transfer))
}

/// The transfer inside a prepared or signed code, supporting rotated PQ senders (`DA-C4-05`).
pub fn read_presigned_any_for_node(
    code: &str,
    node: SocketAddr,
) -> Result<PresignedTransfer, String> {
    read_presigned_unsigned(code)
        .or_else(|_| read_presigned_signed_for_node(code, node).map(|s| s.transfer))
}

pub(super) fn cancel_presigned(ctx: &PaymentsCtx<'_>, code: &str) -> Result<String, String> {
    let seed = need_seed(ctx)?;
    let (me, mut kp) = crate::helpers::active_account_for_seed(seed.as_bytes());
    let local_keys = crate::key_change::local_account_keys_for(me, kp.public_key());
    let t = read_presigned_unsigned(code)
        .or_else(|_| read_presigned_signed_in(code, &local_keys).map(|s| s.transfer))
        .or_else(|_| read_presigned_any_for_node(code, ctx.node))?;
    if me != t.sender {
        return Err("Only the wallet a transfer is from can cancel it.".into());
    }
    let pk = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = crate::helpers::build_weight_fee_request(
        xcr_primitives::MIN_BASE_FEE_BITS,
        t.fee,
        |eff_fee| {
            let tx_id = xcr_sdk::lanes::parallel_lane_pay_digest(
                &chain,
                &me,
                &me,
                t.lane_id,
                t.lane_seq,
                Amount::from_bits(1),
                eff_fee,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
            Ok::<_, String>(NodeRpcRequest::ParallelLanePay {
                tx_id,
                sender: me,
                sender_pubkey: pk,
                recipient: me,
                lane_id: t.lane_id,
                lane_seq: t.lane_seq,
                amount: Amount::from_bits(1),
                fee: eff_fee,
                signature_bytes,
            })
        },
    )?;
    let res = rpc_call(ctx.node, &req, RPC_TIMEOUT);
    match receipt(res) {
        Ok(_) => Ok(format!(
            "Cancelled: the {} transfer to {} can no longer be sent.",
            t.amount.format_display(),
            t.recipient.short_hex()
        )),
        Err(e) if e.contains("lane sequence") => Err(
            "Too late to cancel: that transfer (or another on its lane) was already sent.".into(),
        ),
        Err(e) => Err(e),
    }
}

pub(super) fn broadcast_presigned(ctx: &PaymentsCtx<'_>, code: &str) -> Result<String, String> {
    let s = read_presigned_signed_for_node(code, ctx.node)?;
    let t = &s.transfer;
    let res = rpc_call(
        ctx.node,
        &NodeRpcRequest::ParallelLanePay {
            tx_id: t.signing_digest(&crate::cli_chain()),
            sender: t.sender,
            sender_pubkey: s.pubkey,
            recipient: t.recipient,
            lane_id: t.lane_id,
            lane_seq: t.lane_seq,
            amount: t.amount,
            fee: t.fee,
            signature_bytes: s.sig.clone(),
        },
        RPC_TIMEOUT,
    );
    match receipt(res) {
        Ok(_) => Ok(format!(
            "Sent {} to {}.",
            t.amount.format_display(),
            t.recipient.short_hex()
        )),
        Err(e) if e.contains("already settled") => Err("This transfer was already sent.".into()),
        Err(e) if e.contains("lane sequence") => Err(
            "The network refused it: it was already sent, or its lane was used by another transfer."
                .into(),
        ),
        Err(e) => Err(e),
    }
}
