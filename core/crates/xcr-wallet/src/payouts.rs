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

//! Multi-recipient payouts and split-bill invoices.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use crate::node_rpc::PersistentRpcChannel;
use crate::node_rpc::rpc_call;
use xcr_bulletproofs::BulletproofRange64;
use xcr_crypto::{
    Scalar, derive_stealth_output_with_memo_key, domain_hash, os_random_32, seal_stealth_memo,
    zeroize_bytes,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS, Transaction, TransactionKind};
use xcr_sdk::{EncryptedActivityLog, PaymentRequestUri, parse_decimal_xcr};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::stealth::cli_stealth_address;
use crate::transfers::resolve_recipient_destination;
use crate::wallet_file::{cli_sidecar_path, load_wallet_seed_with_role_zeroizing};

/// Splits a single multi-payout leg `dest:amount_xcr[:memo]` without breaking on the scheme colon
/// inside `address:...`, `address/private:...`, `address/shielded:...`, or `xcr:...` destinations.
fn split_payout_leg(item: &str) -> (&str, &str, &str) {
    let prefix_skip = ["address/private:", "address/shielded:", "address:", "xcr:"]
        .iter()
        .find_map(|prefix| item.starts_with(prefix).then_some(prefix.len()))
        .unwrap_or(0);
    let Some(rel_sep) = item[prefix_skip..].find(':') else {
        return (item.trim(), "", "");
    };
    let sep = prefix_skip + rel_sep;
    let dest = item[..sep].trim();
    let rest = &item[sep + 1..];
    match rest.split_once(':') {
        Some((amt_s, note)) => (dest, amt_s.trim(), note.trim()),
        None => (dest, rest.trim(), ""),
    }
}

/// Multi-recipient batch payout (`"dest1:4.50:Coffee,dest2:0.50:Tip"`), pre-validating total balance
/// and proving all `672B` Bulletproofs in parallel across CPU cores before pipelining over 1 socket!
pub fn cli_send_multi_payout(
    wallet_path: &WalletFile,
    batch_spec: &str,
    node_addr: SocketAddr,
) -> io::Result<Vec<(String, Amount, Hash32, u16)>> {
    let mut legs: Vec<(String, Amount, String)> = Vec::new();
    for item in batch_spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (dest, amt_s, note) = split_payout_leg(item);
        let amt = parse_decimal_xcr(amt_s)
            .filter(|a| !a.is_zero())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid leg `{item}` (expected `dest:amount_xcr[:memo]`)"),
                )
            })?;
        if dest.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty recipient in batch",
            ));
        }
        legs.push((dest.to_owned(), amt, note.to_owned()));
    }
    if legs.is_empty() || legs.len() > 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "batch must contain 1..=16 recipients",
        ));
    }

    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let mut kp = xcr_sdk::account_keypair(master.as_bytes());
    let from = kp.address();

    let NodeRpcResponse::AccountInfo {
        found: true,
        balance,
        nonce: base_nonce,
        ..
    } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount { address: from },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Pocket not registered on node",
        ));
    };

    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let mut total_needed = Amount::ZERO;
    for (_, amt, _) in &legs {
        total_needed = total_needed
            .checked_add(*amt)
            .and_then(|s| s.checked_add(fee))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "batch amount overflow"))?;
    }
    if balance < total_needed {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "insufficient Pocket balance ({}) for total batch ({})",
                balance.format_symbolic(),
                total_needed.format_symbolic()
            ),
        ));
    }

    // Resolve every leg before proving anything, so one bad recipient fails the whole batch.
    let sidecar_wallet = (!role.is_decoy()).then_some(wallet_path.path());
    let targets = legs
        .iter()
        .map(|(dest, amt, note)| {
            let (meta, _, _) = resolve_recipient_destination(sidecar_wallet, dest, node_addr)?;
            Ok((dest.clone(), meta, *amt, note.clone()))
        })
        .collect::<io::Result<Vec<_>>>()?;

    // The new-recipient shield judges every leg before anything is signed: one leg it would
    // stop fails the whole batch, and nothing is sent.
    let private_addresses: Vec<String> =
        targets.iter().map(|(_, meta, ..)| meta.to_uri()).collect();
    for ((dest, _, amt, _), private) in targets.iter().zip(&private_addresses) {
        crate::recipient_shield::gate(
            master.as_bytes(),
            &crate::recipient_shield::ShieldTo {
                text: Some(dest),
                private: Some(private),
                address: None,
            },
            *amt,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("batch leg `{dest}`: {e}")))?;
    }

    // Prove all N `672B` Bulletproofs in parallel across CPU cores!
    let proved: Vec<_> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(targets.len());
        for (idx, (dest, meta, amt, note)) in targets.into_iter().enumerate() {
            let seq_nonce = base_nonce + idx as u64;
            let m_copy = xcr_sdk::ZeroizingSeed::new(*master.as_bytes());
            handles.push(s.spawn(move || {
                // Same domain as a batch output. Fresh OS entropy so a replacement at this
                // account nonce is not the same ephemeral. The recipient scans `ephemeral_pub`.
                let mut os_ent = os_random_32();
                let mut eph_seed = domain_hash(
                    "XCR.CLI.BATCH_EPH.V1",
                    &[
                        m_copy.as_bytes(),
                        &seq_nonce.to_le_bytes(),
                        dest.as_bytes(),
                        &os_ent,
                    ],
                )
                .0;
                zeroize_bytes(&mut os_ent);
                // Recipients were parsed (and their ML-KEM keys checked) above.
                let derived = derive_stealth_output_with_memo_key(&meta, &eph_seed);
                zeroize_bytes(&mut eph_seed);
                let (stealth_out, mut stealth_tweak, mut memo_key) =
                    derived.expect("validated recipient meta-address");
                zeroize_bytes(&mut stealth_tweak);
                // From the per-output memo key, never from the published `stealth_tweak` (XCR-07).
                let gamma = Scalar::hash_from_parts(
                    "XCR.CLI.BP_GAMMA.V2",
                    &[&memo_key, &seq_nonce.to_le_bytes()],
                );
                let mut bp_seed =
                    domain_hash("XCR.CLI.BP_SEED.V2", &[&memo_key, &seq_nonce.to_le_bytes()]).0;
                let (vc, bp) = BulletproofRange64::prove(amt, gamma, 64, &bp_seed).unwrap();
                zeroize_bytes(&mut bp_seed);
                let enc_memo = seal_stealth_memo(&memo_key, &note);
                zeroize_bytes(&mut memo_key);
                (
                    dest,
                    amt,
                    note,
                    seq_nonce,
                    stealth_out,
                    vc.to_bytes(),
                    bp.to_bytes(),
                    enc_memo,
                )
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut ch = PersistentRpcChannel::connect(node_addr)?;
    let mut receipts = Vec::with_capacity(proved.len());
    for (dest, amt, note, seq_nonce, stealth_out, vc_bytes, bp_bytes, enc_memo) in proved {
        let commitment_hash = xcr_sdk::fast_transfer_commit_tag(&vc_bytes);
        let kind = TransactionKind::FastTransfer {
            from,
            to_stealth: stealth_out.one_time_address,
            stealth_view_tag: stealth_out.view_tag,
            amount: amt,
            fee,
            nonce: seq_nonce,
            commitment: commitment_hash,
            innocence_nullifier: None,
        };
        let (tx_id, sig_bytes) = xcr_sdk::sign_fast_transfer(&crate::cli_chain(), &mut kp, &kind);
        let resp = ch.call(
            &NodeRpcRequest::SubmitBulletproofFastPay {
                tx: Transaction::new(tx_id, kind, sig_bytes),
                value_commitment: vc_bytes,
                bulletproof_672: bp_bytes,
            },
            DEFAULT_RPC_TIMEOUT,
        )?;
        match resp {
            NodeRpcResponse::FastPayReceipt {
                accepted: true,
                tx_id,
                finality_latency_ms,
                ..
            } => {
                let _ = ch.call(
                    &NodeRpcRequest::AnnounceStealthOutputV3 {
                        output_bytes: stealth_out.to_bytes(),
                        encrypted_memo: enc_memo,
                    },
                    Duration::from_millis(2_500),
                );
                if !role.is_decoy() {
                    EncryptedActivityLog::append_and_persist(
                        &cli_sidecar_path(wallet_path, "history"),
                        master.as_bytes(),
                        "sent",
                        amt,
                        tx_id.to_hex(),
                        format!("{dest}: {note}"),
                    );
                }
                crate::recipient_shield::remember_paid(
                    master.as_bytes(),
                    &crate::recipient_shield::ShieldTo::text(&dest),
                );
                receipts.push((dest, amt, tx_id, finality_latency_ms));
            }
            NodeRpcResponse::FastPayReceipt { message, .. } => {
                return Err(io::Error::other(format!(
                    "batch leg `{dest}` rejected: {message}"
                )));
            }
            other => {
                return Err(io::Error::other(format!("unexpected reply: {other:?}")));
            }
        }
    }
    Ok(receipts)
}

/// Generates `ways` equal-share `xcr:` invoice URIs + terminal QR codes for splitting a group tab.
pub fn cli_split_bill_invoices(
    wallet_path: &WalletFile,
    total_amount: Amount,
    ways: u64,
    memo: &str,
) -> io::Result<Vec<(u64, Amount, String)>> {
    if ways == 0 || ways > 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ways must be 1..=32",
        ));
    }
    let (_, stealth_uri) = cli_stealth_address(wallet_path)?;
    let each_bits = total_amount.bits() / u128::from(ways);
    let rem_bits = total_amount.bits() % u128::from(ways);
    let mut out = Vec::with_capacity(ways as usize);
    for idx in 1..=ways {
        let share_bits = if idx == 1 {
            each_bits + rem_bits
        } else {
            each_bits
        };
        let amt = Amount::from_bits(share_bits);
        let inv = format!("SPLIT-{idx}of{ways}");
        let uri = PaymentRequestUri::new(&stealth_uri)
            .with_amount(amt)
            .with_invoice(inv)
            .with_memo(memo)
            .to_uri();
        out.push((idx, amt, uri));
    }
    Ok(out)
}
