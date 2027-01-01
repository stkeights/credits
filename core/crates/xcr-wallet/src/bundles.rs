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

//! All-or-nothing bundles.

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::bundles::{BundleOpV2, sign_bundle_v2_with_keypair};
use xcr_sdk::{
    BundleOp, RotatedAccountBinding, bundle_digest, encode_bundle_ops, parse_decimal_xcr,
};

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::{decode_hex32_cli, invalid_input};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::{
    cli_resolve_account_address_for_seed, cli_resolve_account_address_for_wallet,
};
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;

/// Parses `--batch "xcr:<to>:<dec>;asset:<aid>:<to>:<units>;buy:<aid>:<units>:<max_price>;sell:<aid>:<units>:<min_price>"`.
///
/// Supports full `u128` token prices (`BundleOpV2`, removing the `u64::MAX` 18.44M XCR cap;
/// `[S5-M1]`) and honors `<wallet>.accountbinding` for rotated accounts (`SLH-DSA-256s` `0x07`,
/// `[S5-E5]`).
pub fn cli_execute_bundle(
    wallet_path: &WalletFile,
    spec: &str,
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let pin_anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let mut ops = Vec::new();
    for part in spec.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let segs: Vec<&str> = part.split(':').collect();
        match segs.first().copied() {
            Some("xcr") if segs.len() == 3 => {
                let to = cli_resolve_account_address_for_wallet(
                    Some(pin_anchor.as_path()),
                    segs[1],
                    node_addr,
                )?;
                let amt = parse_decimal_xcr(segs[2]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid xcr batch amount")
                })?;
                ops.push(BundleOpV2::TransferXcr { to, amount: amt });
            }
            Some("asset") if segs.len() == 4 => {
                let aid = Hash32::from_bytes(decode_hex32_cli(segs[1]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch asset-id")
                })?);
                let to = cli_resolve_account_address_for_wallet(
                    Some(pin_anchor.as_path()),
                    segs[2],
                    node_addr,
                )?;
                let units: u64 = segs[3].parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch units")
                })?;
                ops.push(BundleOpV2::TransferAsset {
                    asset_id: aid,
                    to,
                    units,
                });
            }
            Some("buy") if segs.len() == 4 => {
                let aid = Hash32::from_bytes(decode_hex32_cli(segs[1]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch asset-id")
                })?);
                let units: u64 = segs[2]
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid units"))?;
                let max_p: u128 = segs[3].parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid max_price_bits")
                })?;
                ops.push(BundleOpV2::BuyToken {
                    asset_id: aid,
                    units,
                    max_price_bits: max_p,
                });
            }
            Some("sell") if segs.len() == 4 => {
                let aid = Hash32::from_bytes(decode_hex32_cli(segs[1]).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid batch asset-id")
                })?);
                let units: u64 = segs[2]
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid units"))?;
                let min_p: u128 = segs[3].parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "invalid min_price_bits")
                })?;
                ops.push(BundleOpV2::SellToken {
                    asset_id: aid,
                    units,
                    min_price_bits: min_p,
                });
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unrecognized Bundle op `{part}`"),
                ));
            }
        }
    }
    let genesis_addr = xcr_sdk::account_keypair(seed.as_bytes()).address();
    let binding = (!role.is_decoy())
        .then(|| crate::key_change::load_any_rotated_account_binding(wallet_path.path()))
        .flatten()
        .unwrap_or_else(|| RotatedAccountBinding::from_key_record(genesis_addr, None));
    cli_execute_bundle_v2_ops_with_binding(
        seed.as_bytes(),
        &binding,
        &ops,
        max_xcr_debit,
        salt,
        node_addr,
    )
}

/// Signs and submits a bundle built in an app: resolves each step's recipient (`@handle`
/// or `address:…`) to its Account, then signs the steps in order with `max_xcr_debit`, which the
/// apps take from `xcr_sdk::check_bundle`.
pub fn cli_run_bundle_steps_with_seed(
    seed: &[u8; 32],
    steps: &[xcr_sdk::BundleStep],
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let mut ops = Vec::with_capacity(steps.len());
    for (i, s) in steps.iter().enumerate() {
        let to = match s.recipient() {
            Some(r) => Some(
                cli_resolve_account_address_for_seed(seed, None, r, node_addr)
                    .map_err(|e| io::Error::new(e.kind(), format!("step {}: {e}", i + 1)))?,
            ),
            None => None,
        };
        ops.push(
            s.to_op_v2(to)
                .ok_or_else(|| invalid_input("step is missing its recipient"))?,
        );
    }
    cli_execute_bundle_v2_ops_with_seed(seed, &ops, max_xcr_debit, salt, node_addr)
}

/// Signs `ops` as one all-or-nothing bundle (honoring any rotated active account keypair) and
/// submits it with consensus weight-scaled fees.
pub fn cli_execute_bundle_ops_with_seed(
    seed: &[u8; 32],
    ops: &[BundleOp],
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    for op in ops {
        if let BundleOp::TransferXcr { to, amount } = op {
            crate::recipient_shield::gate(
                seed,
                &crate::recipient_shield::ShieldTo::address(*to),
                *amount,
            )?;
        }
    }
    if ops.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bundle must contain at least one operation",
        ));
    }
    let ops_bytes = encode_bundle_ops(ops);
    let (sender, mut kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    let sender_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = crate::helpers::build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let batch_id = bundle_digest(&chain, &sender, &ops_bytes, max_xcr_debit, fee, &salt);
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, batch_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::ExecuteBundle {
                batch_id,
                sender,
                sender_pubkey,
                ops_bytes: ops_bytes.clone(),
                max_xcr_debit,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Signs wide-price [`BundleOpV2`] operations (`u128` token prices, `[S5-M1]`) using `seed`'s
/// default account key and submits them.
pub fn cli_execute_bundle_v2_ops_with_seed(
    seed: &[u8; 32],
    ops: &[BundleOpV2],
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (from, _, binding_opt) = crate::key_change::resolve_active_account_for_seed(seed);
    let binding = binding_opt.unwrap_or_else(|| RotatedAccountBinding::from_key_record(from, None));
    cli_execute_bundle_v2_ops_with_binding(seed, &binding, ops, max_xcr_debit, salt, node_addr)
}

/// Signs wide-price [`BundleOpV2`] operations (`u128` token prices, `[S5-M1]`) under an explicit
/// [`RotatedAccountBinding`] (supporting `SLH-DSA-256s` `0x07` rotated accounts, `[S5-E5]`) and
/// submits them.
pub fn cli_execute_bundle_v2_ops_with_binding(
    seed: &[u8; 32],
    binding: &RotatedAccountBinding,
    ops: &[BundleOpV2],
    max_xcr_debit: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    for op in ops {
        if let BundleOpV2::TransferXcr { to, amount } = op {
            crate::recipient_shield::gate(
                seed,
                &crate::recipient_shield::ShieldTo::address(*to),
                *amount,
            )?;
        }
    }
    let mut kp = binding.signing_keypair(seed).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported bundle signing scheme {:?}",
                binding.active_scheme
            ),
        )
    })?;
    let (req, _) = crate::helpers::build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let (sender, sender_pubkey, ops_bytes, batch_id, signature_bytes) =
                sign_bundle_v2_with_keypair(
                    &crate::cli_chain(),
                    binding.account_address,
                    &mut kp,
                    ops,
                    max_xcr_debit,
                    fee,
                    salt,
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            Ok::<_, io::Error>(NodeRpcRequest::ExecuteBundle {
                batch_id,
                sender,
                sender_pubkey,
                ops_bytes,
                max_xcr_debit,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_sdk::bundles::decode_bundle_ops_v2;

    #[test]
    fn bundle_v2_accepts_u128_prices_above_u64_max() {
        let mut ep = DatagramEndpoint::bind_loopback(0xc601, Duration::from_secs(3)).unwrap();
        let node_addr = ep.local_addr();
        let huge_price = u128::from(u64::MAX) + 5_000_000_000_000u128;
        let aid = Hash32::from_bytes([0xab; 32]);
        let srv = std::thread::spawn(move || {
            let (src, pkt) = ep.recv_packet().unwrap();
            let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
            let NodeRpcRequest::ExecuteBundle {
                batch_id,
                ops_bytes,
                ..
            } = req
            else {
                panic!("expected ExecuteBundle");
            };
            let decoded = decode_bundle_ops_v2(&ops_bytes).expect("valid BundleOpV2 wire");
            assert_eq!(
                decoded,
                vec![BundleOpV2::BuyToken {
                    asset_id: aid,
                    units: 10,
                    max_price_bits: huge_price,
                }]
            );
            let resp = NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: batch_id,
                amount: Amount::ZERO,
                new_state_root: Hash32::ZERO,
                message: "ok".into(),
            };
            let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
        });

        let dir = std::env::temp_dir().join(format!(
            "xcr_bundle_v2_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("trader.wallet"));
        crate::save_wallet_seed(&wallet, &[0x66; 32]).unwrap();
        let spec = format!("buy:{}:10:{huge_price}", aid.to_hex());
        let resp = cli_execute_bundle(
            &wallet,
            &spec,
            Amount::from_credits(50_000_000).unwrap(),
            [0x12; 16],
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
