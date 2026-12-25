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

//! Presigned transfers prepared, signed offline and broadcast later.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{PresignedTransfer, PresignedTransferV2, hex_decode, hex_encode};

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::decode_hex33_cli;
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::cli_resolve_account_address_for_wallet;
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;

pub(crate) fn expected_self_contained_sig_len(scheme: SignatureScheme) -> usize {
    match scheme {
        SignatureScheme::HybridSchnorr25519MlDsa65 => xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES,
        SignatureScheme::HybridMlDsa87 => xcr_crypto::HYBRID87_SIGNATURE_WITH_KEY_BYTES,
        SignatureScheme::SlhDsa => 1 + xcr_crypto::SLH_DSA_SHAKE_128F_SIG_BYTES,
        SignatureScheme::SlhDsa256s => xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES,
        _ => xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES,
    }
}

pub(crate) fn presigned_weight_fee(
    sender: Address,
    sender_pubkey: PublicKey,
    recipient: Address,
    lane_id: u32,
    lane_seq: u64,
    amount: Amount,
    not_before_unix: Option<u64>,
) -> Amount {
    let dummy_sig = vec![0u8; expected_self_contained_sig_len(sender_pubkey.scheme)];
    let dummy_req = match not_before_unix {
        Some(not_before) => NodeRpcRequest::ParallelLanePayV2 {
            tx_id: Hash32::ZERO,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            not_before_unix: not_before,
            signature_bytes: dummy_sig,
        },
        None => NodeRpcRequest::ParallelLanePay {
            tx_id: Hash32::ZERO,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            signature_bytes: dummy_sig,
        },
    };
    crate::helpers::weight_scaled_fee(MIN_BASE_FEE_BITS, &dummy_req).max(Amount::from_bits(
        crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS,
    ))
}

/// Prepares a pre-signed transfer (`xcrpresigned1_...`) on its own payment lane.
pub fn cli_presigned_prepare(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (sender, active_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let recipient = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let fee = presigned_weight_fee(
        sender,
        active_kp.public_key(),
        recipient,
        lane_id,
        next_lane_seq,
        amount,
        None,
    );
    let req = PresignedTransfer {
        sender,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee,
    };
    Ok(req.to_uri())
}

/// Prepares a pre-signed transfer that no node accepts before `not_before_unix`
/// (`xcrpresigned2_...`), on its own payment lane. The time is compared with the time of the
/// seal that would run the payment, never with a device's clock.
pub fn cli_presigned_prepare_not_before(
    wallet_path: &WalletFile,
    recipient_str: &str,
    lane_id: u32,
    amount: Amount,
    not_before_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (sender, active_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let recipient = cli_resolve_account_address_for_wallet(
        Some(pin_anchor.as_path()),
        recipient_str,
        node_addr,
    )?;
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(sender),
            lane_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::other("failed to query lane sequence"));
    };
    let fee = presigned_weight_fee(
        sender,
        active_kp.public_key(),
        recipient,
        lane_id,
        next_lane_seq,
        amount,
        Some(not_before_unix),
    );
    let req = PresignedTransferV2 {
        sender,
        recipient,
        lane_id,
        lane_seq: next_lane_seq,
        amount,
        fee,
        not_before_unix,
    };
    Ok(req.to_uri())
}

/// Signs an `xcrpresigned1_...` or `xcrpresigned2_...` transfer offline on an air-gapped
/// machine (`0` network I/O).
pub fn cli_presigned_sign_offline(
    wallet_path: &WalletFile,
    presigned_uri: &str,
) -> io::Result<String> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (active_sender, mut active_kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    if let Some(req) = PresignedTransferV2::from_uri(presigned_uri) {
        // Signing is what authorises the payment; anyone can broadcast it afterwards.
        crate::recipient_shield::gate(
            seed.as_bytes(),
            &crate::recipient_shield::ShieldTo::address(req.recipient),
            req.amount,
        )?;
        let (pk, signature_bytes) = if active_sender == req.sender {
            let sig = xcr_sdk::sign_self_contained(
                &mut active_kp,
                req.signing_digest(&crate::cli_chain()).as_bytes(),
            );
            (active_kp.public_key(), sig)
        } else {
            req.sign_offline(&crate::cli_chain(), seed.as_bytes())
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?
        };
        return Ok(format!(
            "{:02x}{}:{}",
            pk.scheme as u8,
            pk.merkle_root,
            hex_encode(&signature_bytes)
        ));
    }
    let req = PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid `xcrpresigned1_...` or `xcrpresigned2_...` URI",
        )
    })?;
    // Signing is what authorises the payment; anyone can broadcast it afterwards.
    crate::recipient_shield::gate(
        seed.as_bytes(),
        &crate::recipient_shield::ShieldTo::address(req.recipient),
        req.amount,
    )?;
    let (pk, signature_bytes) = if active_sender == req.sender {
        let sig = xcr_sdk::sign_self_contained(
            &mut active_kp,
            req.signing_digest(&crate::cli_chain()).as_bytes(),
        );
        (active_kp.public_key(), sig)
    } else {
        req.sign_offline(&crate::cli_chain(), seed.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?
    };
    let sig_hex = hex_encode(&signature_bytes);
    Ok(format!(
        "{:02x}{}:{}",
        pk.scheme as u8, pk.merkle_root, sig_hex
    ))
}

/// Broadcasts an offline-signed transfer: an `xcrpresigned1_...` one over `ParallelLanePay`,
/// an `xcrpresigned2_...` one over `ParallelLanePayV2`. A node refuses the second kind until
/// its time has come; it can then be broadcast again.
pub fn cli_presigned_broadcast(
    presigned_uri: &str,
    signed_bundle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let v2 = PresignedTransferV2::from_uri(presigned_uri);
    let v1 = if v2.is_some() {
        None
    } else {
        Some(PresignedTransfer::from_uri(presigned_uri).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid `xcrpresigned1_...` or `xcrpresigned2_...` URI",
            )
        })?)
    };
    let (pk_hex, sig_hex) = signed_bundle.trim().split_once(':').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected `<pubkey66>:<sig130>`",
        )
    })?;
    let pk_raw = decode_hex33_cli(pk_hex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid 66-hex public key"))?;
    let scheme = SignatureScheme::from_u8(pk_raw[0])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid key scheme"))?;
    let root: [u8; 32] = pk_raw[1..33]
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid 66-hex public key"))?;
    let sender_pubkey = PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    };
    let signature_bytes = hex_decode(sig_hex)
        .filter(|b| !b.is_empty() && b.len() <= xcr_crypto::MAX_AGILE_SIG_BYTES)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "sig must be valid hex"))?;
    let request = match (v1, v2) {
        (_, Some(req)) => NodeRpcRequest::ParallelLanePayV2 {
            tx_id: req.signing_digest(&crate::cli_chain()),
            sender: req.sender,
            sender_pubkey,
            recipient: req.recipient,
            lane_id: req.lane_id,
            lane_seq: req.lane_seq,
            amount: req.amount,
            fee: req.fee,
            not_before_unix: req.not_before_unix,
            signature_bytes,
        },
        (Some(req), None) => NodeRpcRequest::ParallelLanePay {
            tx_id: req.signing_digest(&crate::cli_chain()),
            sender: req.sender,
            sender_pubkey,
            recipient: req.recipient,
            lane_id: req.lane_id,
            lane_seq: req.lane_seq,
            amount: req.amount,
            fee: req.fee,
            signature_bytes,
        },
        (None, None) => unreachable!("one of the two forms was read above"),
    };
    rpc_call(node_addr, &request, DEFAULT_RPC_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use xcr_contracts::key_rotation::{AccountKeys, KeyRecord};
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_sdk::{RotatedAccountBinding, SignedPresignedTransfer, SignedPresignedTransferV2};

    #[test]
    fn hi31_presigned_v1_and_v2_size_weight_fee_and_sign_for_rotated_slh_dsa_256s() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_hi31_presigned_slh_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let wf = WalletFile::new(dir.join("slh_payer.wallet"));
        crate::save_wallet_seed(&wf, &[0xE4; 32]).unwrap();
        let net_seed = crate::wallet_file::cli_keys_seed(&[0xE4; 32]);
        let canonical = xcr_sdk::account_keypair(&net_seed).address();
        crate::key_change::save_rotated_account_binding(
            wf.path(),
            &RotatedAccountBinding {
                account_address: canonical,
                active_scheme: SignatureScheme::SlhDsa256s,
                generation: 1,
            },
        )
        .unwrap();
        let recipient = Address::from_bytes([0xE5; 32]);

        let mut ep = DatagramEndpoint::bind_loopback(0xc893, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetDeedsAndEndorsements { .. } => {
                        NodeRpcResponse::LaneAndDeedSnapshot {
                            next_lane_seq: 4,
                            deeds: Vec::new(),
                            endorsements: Vec::new(),
                        }
                    }
                    NodeRpcRequest::ParallelLanePay {
                        tx_id,
                        sender,
                        sender_pubkey,
                        fee,
                        ref signature_bytes,
                        ..
                    }
                    | NodeRpcRequest::ParallelLanePayV2 {
                        tx_id,
                        sender,
                        sender_pubkey,
                        fee,
                        ref signature_bytes,
                        ..
                    } => {
                        assert_eq!(sender, canonical);
                        assert_eq!(sender_pubkey.scheme, SignatureScheme::SlhDsa256s);
                        assert_eq!(
                            signature_bytes.len(),
                            xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES
                        );
                        let min_w = crate::helpers::weight_scaled_fee(MIN_BASE_FEE_BITS, &req);
                        assert!(
                            fee >= min_w
                                && fee
                                    > Amount::from_bits(
                                        crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS
                                    ),
                            "HI-31: presigned SLH-DSA-256s fee ({fee:?}) must cover weight floor ({min_w:?})"
                        );
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: tx_id,
                            amount: Amount::from_credits(2).unwrap(),
                            new_state_root: Hash32::ZERO,
                            message: "accepted".into(),
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let recipient_str = xcr_sdk::format_payable_address(&recipient);
        let uri1 = cli_presigned_prepare(
            &wf,
            &recipient_str,
            42,
            Amount::from_credits(2).unwrap(),
            node_addr,
        )
        .unwrap();
        let sig1 = cli_presigned_sign_offline(&wf, &uri1).unwrap();
        let resp1 = cli_presigned_broadcast(&uri1, &sig1, node_addr).unwrap();
        assert!(matches!(
            resp1,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));

        let uri2 = cli_presigned_prepare_not_before(
            &wf,
            &recipient_str,
            43,
            Amount::from_credits(2).unwrap(),
            1_900_000_000,
            node_addr,
        )
        .unwrap();
        let sig2 = cli_presigned_sign_offline(&wf, &uri2).unwrap();
        let resp2 = cli_presigned_broadcast(&uri2, &sig2, node_addr).unwrap();
        assert!(matches!(
            resp2,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));

        // Also prove `SignedPresignedTransfer::parse_in` & `SignedPresignedTransferV2::parse_in`
        // verify the rotated SLH-DSA-256s pre-signed codes against ledger `AccountKeys`.
        let slh_pk = xcr_sdk::slh_dsa_256s_account_keypair(&net_seed).public_key();
        struct RotatedKeys(Address, PublicKey);
        impl AccountKeys for RotatedKeys {
            fn key_record(&self, account: &Address) -> Option<KeyRecord> {
                (*account == self.0).then_some(KeyRecord {
                    generation: 1,
                    active_pubkey: self.1,
                    escape_root: None,
                    escape_signed_only: false,
                })
            }
        }
        let keys = RotatedKeys(canonical, slh_pk);
        assert!(
            SignedPresignedTransfer::parse_in(
                &keys,
                &crate::cli_chain(),
                &format!("{uri1}:{sig1}")
            )
            .is_some()
        );
        assert!(
            SignedPresignedTransferV2::parse_in(
                &keys,
                &crate::cli_chain(),
                &format!("{uri2}:{sig2}")
            )
            .is_some()
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
