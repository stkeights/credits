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

//! Bearer cash vouchers (`xcr://claim#...`).

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_bulletproofs::BulletproofRange64;
use xcr_crypto::{Scalar, domain_hash, seal_stealth_memo_v2, zeroize_bytes};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, TransactionKind};
use xcr_sdk::{BearerVoucher, EncryptedActivityLog, ZeroizingSeed};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::wallet_file::{
    cli_keys_seed, cli_sidecar_path, load_wallet_seed_with_role_zeroizing, save_wallet_seed,
};

/// Locks `amount` from `wallet_path` into a shareable `xcr://claim#<64-hex>` Bearer Cash Voucher
/// and returns `(voucher_uri, terminal_qr_string, FastPayReceipt)`.
pub fn cli_create_bearer_voucher(
    wallet_path: &WalletFile,
    mut voucher_entropy: [u8; 32],
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<(String, String, NodeRpcResponse)> {
    let (master, role) = match load_wallet_seed_with_role_zeroizing(wallet_path) {
        Ok(pair) => pair,
        Err(e) => {
            zeroize_bytes(&mut voucher_entropy);
            return Err(e);
        }
    };
    // A voucher pays whoever holds its link.
    if let Err(e) = crate::recipient_shield::gate(
        master.as_bytes(),
        &crate::recipient_shield::ShieldTo::nobody(),
        amount,
    ) {
        zeroize_bytes(&mut voucher_entropy);
        return Err(e);
    }
    let (from, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        master.as_bytes(),
    );

    let NodeRpcResponse::AccountInfo {
        found: true, nonce, ..
    } = (match rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount { address: from },
        DEFAULT_RPC_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => {
            zeroize_bytes(&mut voucher_entropy);
            return Err(e);
        }
    })
    else {
        zeroize_bytes(&mut voucher_entropy);
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wallet Pocket is not registered on target node",
        ));
    };

    let mut voucher_secret = domain_hash(
        "XCR.CLI.VOUCHER_SK.V1",
        &[master.as_bytes(), &nonce.to_le_bytes(), &voucher_entropy],
    )
    .0;
    zeroize_bytes(&mut voucher_entropy);
    let memo_opt = if memo.trim().is_empty() {
        None
    } else {
        Some(memo.trim().to_owned())
    };
    let voucher = BearerVoucher::new(voucher_secret, Some(amount), memo_opt);
    zeroize_bytes(&mut voucher_secret);
    let (stealth_out, mut stealth_tweak, _, _) = voucher.derive_claim_material();
    zeroize_bytes(&mut stealth_tweak);
    // Not from `stealth_tweak`: the claim publishes it (XCR-07).
    let mut memo_key = voucher.claim_memo_key();

    let gamma = Scalar::hash_from_parts(
        "XCR.CLI.VOUCHER_GAMMA.V2",
        &[&memo_key, &nonce.to_le_bytes()],
    );
    let mut bp_seed = domain_hash("XCR.CLI.VOUCHER_BP.V2", &[&memo_key, &nonce.to_le_bytes()]).0;
    let bp_res = BulletproofRange64::prove(amount, gamma, 64, &bp_seed);
    zeroize_bytes(&mut bp_seed);
    let (v_commit, bp_proof) = match bp_res {
        Some(pair) => pair,
        None => {
            zeroize_bytes(&mut memo_key);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Bulletproof prove failed",
            ));
        }
    };
    let bp_bytes = bp_proof.to_bytes();

    let commitment_hash = xcr_sdk::fast_transfer_commit_tag(&v_commit.to_bytes());
    let kind = TransactionKind::FastTransfer {
        from,
        to_stealth: stealth_out.one_time_address,
        stealth_view_tag: stealth_out.view_tag,
        amount,
        fee,
        nonce,
        commitment: commitment_hash,
        innocence_nullifier: None,
    };
    let expires_epoch = match crate::cli_fast_transfer_expiry(node_addr) {
        Ok(e) => e,
        Err(e) => {
            zeroize_bytes(&mut memo_key);
            return Err(e);
        }
    };
    let signed_tx = xcr_sdk::sign_fast_transaction_agile(
        &crate::cli_chain(),
        &mut kp,
        kind,
        Some(expires_epoch),
    )
    .map_err(|e| {
        zeroize_bytes(&mut memo_key);
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("agile FastTransfer voucher signing failed: {e:?}"),
        )
    })?;

    let resp = match rpc_call(
        node_addr,
        &NodeRpcRequest::SubmitBulletproofFastPay {
            tx: signed_tx,
            value_commitment: v_commit.to_bytes(),
            bulletproof_672: bp_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    ) {
        Ok(r) => r,
        Err(e) => {
            zeroize_bytes(&mut memo_key);
            return Err(e);
        }
    };
    let uri = voucher.to_uri();
    if let NodeRpcResponse::FastPayReceipt {
        accepted: true,
        tx_id,
        ..
    } = &resp
    {
        let encrypted_memo = seal_stealth_memo_v2(&memo_key, memo);
        let announce_res = crate::transfers::announce_stealth_output_with_retry(
            node_addr,
            stealth_out.to_bytes(),
            encrypted_memo,
            *tx_id,
            stealth_out.one_time_address,
        );
        if !role.is_decoy() {
            // `M-01`: Never write raw secret bearer voucher URI into activity history.
            EncryptedActivityLog::append_and_persist(
                &cli_sidecar_path(wallet_path, "history"),
                master.as_bytes(),
                "voucher_out",
                amount,
                stealth_out.one_time_address.short_hex(),
                memo,
            );
        }
        zeroize_bytes(&mut memo_key);
        announce_res?;
    } else {
        zeroize_bytes(&mut memo_key);
    }
    let qr_str = xcr_sdk::qr::QrCode::encode_str(&uri)
        .map(|q| q.to_terminal_unicode())
        .unwrap_or_default();
    Ok((uri, qr_str, resp))
}

/// Redeems a shareable `xcr://claim#<64-hex>` Bearer Cash Voucher into `wallet_path` (auto-creating
/// `wallet_path` if the recipient doesn't even have a wallet yet!).
pub fn cli_claim_bearer_voucher(
    wallet_path: &WalletFile,
    voucher_uri: &str,
    mut fallback_new_wallet_seed: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Address, Option<String>, NodeRpcResponse)> {
    let voucher = match BearerVoucher::parse(voucher_uri) {
        Some(v) => v,
        None => {
            zeroize_bytes(&mut fallback_new_wallet_seed);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid `xcr://claim#<64-hex>` voucher URI",
            ));
        }
    };
    let (master, is_decoy) = if wallet_path.exists() {
        zeroize_bytes(&mut fallback_new_wallet_seed);
        let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
        (seed, role.is_decoy())
    } else {
        let save_res = save_wallet_seed(wallet_path, &fallback_new_wallet_seed);
        let derived = ZeroizingSeed::new(cli_keys_seed(&fallback_new_wallet_seed));
        zeroize_bytes(&mut fallback_new_wallet_seed);
        save_res?;
        (derived, false)
    };
    let (account_addr, account_kp, _) = crate::key_change::active_account_for_wallet(
        (!is_decoy).then_some(wallet_path.path()),
        master.as_bytes(),
    );

    let (one_time_address, _spend_pub, mut stealth_tweak, claim_bytes) =
        voucher.sign_claim_for(&crate::cli_chain(), &account_addr);
    zeroize_bytes(&mut stealth_tweak);
    // `C-11`: Submit unlinkable `ClaimStealthUtxoV3` (tag 242) without leaking `spend_pub` or raw
    // `stealth_tweak` on chain.
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::ClaimStealthUtxoV3 {
            one_time_address,
            claimant_account: account_addr,
            claimant_pubkey: account_kp.public_key(),
            claim_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if !is_decoy
        && let NodeRpcResponse::StealthClaimReceipt {
            accepted: true,
            claimed_amount,
            ..
        } = &resp
    {
        EncryptedActivityLog::append_and_persist(
            &cli_sidecar_path(wallet_path, "history"),
            master.as_bytes(),
            "voucher_in",
            *claimed_amount,
            one_time_address.short_hex(),
            voucher.memo.as_deref().unwrap_or(""),
        );
    }
    Ok((account_addr, voucher.memo.clone(), resp))
}
