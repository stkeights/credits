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

//! Multi-recipient payouts and split-bill invoices.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::PersistentRpcChannel;
use crate::node_rpc::rpc_call;
use xcr_bulletproofs::BulletproofRange64;
use xcr_crypto::{
    Scalar, derive_stealth_output_with_memo_key, domain_hash, os_random_32, seal_stealth_memo_v2,
    zeroize_bytes,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS, TransactionKind};
use xcr_sdk::{EncryptedActivityLog, PaymentRequestUri, parse_decimal_xcr};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::stealth::cli_stealth_address;
use crate::transfers::resolve_recipient_destination_for_seed;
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
    let (from, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        master.as_bytes(),
    );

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
            let (meta, _, _) = resolve_recipient_destination_for_seed(
                master.as_bytes(),
                sidecar_wallet,
                dest,
                node_addr,
            )?;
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
    let proved: Vec<_> = std::thread::scope(|s| -> io::Result<Vec<_>> {
        let mut handles = Vec::with_capacity(targets.len());
        for (idx, (dest, meta, amt, note)) in targets.into_iter().enumerate() {
            let seq_nonce = base_nonce + idx as u64;
            let m_copy = xcr_sdk::ZeroizingSeed::new(*master.as_bytes());
            handles.push(s.spawn(move || -> io::Result<_> {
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
                let (stealth_out, mut stealth_tweak, mut memo_key) = derived.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "recipient stealth address has an invalid key",
                    )
                })?;
                zeroize_bytes(&mut stealth_tweak);
                // From the per-output memo key, never from the published `stealth_tweak` (XCR-07).
                let gamma = Scalar::hash_from_parts(
                    "XCR.CLI.BP_GAMMA.V2",
                    &[&memo_key, &seq_nonce.to_le_bytes()],
                );
                let mut bp_seed =
                    domain_hash("XCR.CLI.BP_SEED.V2", &[&memo_key, &seq_nonce.to_le_bytes()]).0;
                let bp_res = BulletproofRange64::prove(amt, gamma, 64, &bp_seed);
                zeroize_bytes(&mut bp_seed);
                let (vc, bp) = bp_res.ok_or_else(|| {
                    zeroize_bytes(&mut memo_key);
                    io::Error::other("Bulletproof prove failed")
                })?;
                let enc_memo = seal_stealth_memo_v2(&memo_key, &note);
                zeroize_bytes(&mut memo_key);
                Ok((
                    dest,
                    amt,
                    note,
                    seq_nonce,
                    stealth_out,
                    vc.to_bytes(),
                    bp.to_bytes(),
                    enc_memo,
                ))
            }));
        }
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            let item = h
                .join()
                .map_err(|_| io::Error::other("parallel Bulletproof worker panicked"))??;
            out.push(item);
        }
        Ok(out)
    })?;

    let outbox_path = crate::wallet_file::cli_sidecar_path_for_role(
        wallet_path.path(),
        master.as_bytes(),
        role,
        "stealthoutbox",
    );
    let expires_epoch = crate::cli_fast_transfer_expiry(node_addr)?;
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
        let signed_tx = xcr_sdk::sign_fast_transaction_agile(
            &crate::cli_chain(),
            &mut kp,
            kind,
            Some(expires_epoch),
        )
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("agile FastTransfer signing failed: {e:?}"),
            )
        })?;
        let tx_id = signed_tx.id;
        let output_bytes = stealth_out.to_bytes();

        // Durably journal the pending `AnnounceStealthOutputV3` BEFORE submitting
        // `SubmitBulletproofFastPay` so no payout leg can ever strand stealth funds on crash!
        crate::stealth_sync_engine::record_pending_stealth_announcement(
            &outbox_path,
            master.as_bytes(),
            crate::stealth_sync_engine::PendingStealthAnnouncement {
                tx_id,
                one_time_address: stealth_out.one_time_address,
                output_bytes: output_bytes.clone(),
                encrypted_memo: enc_memo.clone(),
            },
        )?;

        let resp = ch.call(
            &NodeRpcRequest::SubmitBulletproofFastPay {
                tx: signed_tx,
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
                )?;
                // NEVER drop `AnnounceStealthOutputV3` failures silently: retry with explicit
                // `AckStealthAnnounce` confirmation and leave journaled on disk if retries fail!
                crate::transfers::announce_stealth_output_with_retry(
                    node_addr,
                    output_bytes,
                    enc_memo,
                    tx_id,
                    stealth_out.one_time_address,
                )?;
                let _ = crate::stealth_sync_engine::remove_pending_stealth_announcement(
                    &outbox_path,
                    master.as_bytes(),
                    &stealth_out.one_time_address,
                );
                receipts.push((dest, amt, tx_id, finality_latency_ms));
            }
            NodeRpcResponse::FastPayReceipt { message, .. } => {
                let _ = crate::stealth_sync_engine::remove_pending_stealth_announcement(
                    &outbox_path,
                    master.as_bytes(),
                    &stealth_out.one_time_address,
                );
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};

    #[test]
    fn multi_payout_journals_stealth_announcement_before_submit_and_never_drops_announce_error() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_payout_journal_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("sender.wallet"));
        crate::save_wallet_seed(&wallet, &xcr_sdk::new_master_seed()).unwrap();
        let recipient_uri = xcr_sdk::stealth_keypair(&[0x55; 32])
            .meta_address()
            .to_uri();

        let mut ep = DatagramEndpoint::bind_loopback(0xc781, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let allow_announce = Arc::new(AtomicBool::new(false));
        let allow_bg = Arc::clone(&allow_announce);
        let saw_announce = Arc::new(AtomicUsize::new(0));
        let saw_bg = Arc::clone(&saw_announce);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(100).unwrap(),
                        nonce: 0,
                        daily_limit: Amount::from_credits(1_000).unwrap(),
                    },
                    NodeRpcRequest::SubmitBulletproofFastPay { tx, .. } => {
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: tx.id,
                            finality_latency_ms: 25,
                            fee_worker: Amount::ZERO,
                            fee_burned: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "accepted".into(),
                        }
                    }
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: xcr_primitives::EpochId(0),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 0,
                        state_root: Hash32::ZERO,
                        validator_address: xcr_primitives::Address::ZERO,
                    },
                    NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
                        if allow_bg.load(Ordering::Relaxed) {
                            saw_bg.fetch_add(1, Ordering::Relaxed);
                            NodeRpcResponse::AckStealthAnnounce
                        } else {
                            NodeRpcResponse::Error("transient relay overload".into())
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. Payout with failing `AnnounceStealthOutputV3` MUST return Err (NOT silently drop!)
        //    AND leave the pending announcement durably journaled on disk in `.stealthoutbox`!
        let spec = format!("{recipient_uri}:1.50:Payroll");
        let err = cli_send_multi_payout(&wallet, &spec, node_addr).unwrap_err();
        assert!(
            err.to_string().contains("AnnounceStealthOutputV3 failed"),
            "expected explicit announce error, got: {err}"
        );
        let outbox = cli_sidecar_path(&wallet, "stealthoutbox");
        let seed = crate::load_wallet_seed_zeroizing(&wallet).unwrap();
        let pending = crate::stealth_sync_engine::load_pending_stealth_announcements(
            &outbox,
            seed.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            pending.len(),
            1,
            "failed announcement MUST remain durably journaled for replay"
        );

        // 2. Once node recovers, `cli_replay_pending_stealth_announcements` confirms and prunes it!
        allow_announce.store(true, Ordering::Relaxed);
        let replayed =
            crate::transfers::cli_replay_pending_stealth_announcements(&wallet, node_addr).unwrap();
        assert_eq!(replayed, 1);
        assert_eq!(saw_announce.load(Ordering::Relaxed), 1);
        assert!(
            crate::stealth_sync_engine::load_pending_stealth_announcements(
                &outbox,
                seed.as_bytes()
            )
            .unwrap()
            .is_empty(),
            "confirmed announcement must be pruned from outbox"
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
