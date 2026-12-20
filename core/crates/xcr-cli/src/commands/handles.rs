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

//! Local aliases and on-chain @name.xcr handles.

use std::time::Duration;

use xcr_cli::{
    cli_approve_handle_key_change, cli_issue_fee_sponsorship, cli_load_handle_pins,
    cli_register_handle, cli_release_handle, cli_resolve_account_address_for_wallet,
    cli_resolve_onchain_handle, cli_sponsored_register_account, cli_sponsored_register_handle,
    cli_transfer_handle,
};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_sdk::{LocalHandleBook, resolve_remote_handle_for_network};

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli alias-set`.
pub(crate) fn cmd_alias_set(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        recipient,
        handle_arg,
        ..
    } = opts.clone();
    {
        if handle_arg.trim().is_empty() || recipient == "merchant-default" {
            fail("pass `--handle @name --to address/private:...`");
        }
        let book_path = xcr_cli::cli_sidecar_path(&wallet_path, "aliases");
        let mut book = LocalHandleBook::load(&book_path);
        if !book.upsert(&handle_arg, &recipient) {
            fail("`--to` must be a valid `address/private:<hex>` Stealth URI");
        }
        if let Err(e) = book.save(&book_path) {
            fail(&format!("failed saving alias book: {e}"));
        }
        println!(
            "Saved local handle {} -> {}",
            clean_term(&handle_arg),
            book_path.display()
        );
    }
}

/// `xcr-cli resolve`.
pub(crate) fn cmd_resolve(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        handle_arg,
        ..
    } = opts.clone();
    {
        if handle_arg.trim().is_empty() {
            fail("pass `--handle user@domain[:port]` or `--handle @local_alias`");
        }
        let book = LocalHandleBook::load(&xcr_cli::cli_sidecar_path(&wallet_path, "aliases"));
        if let Some(meta) = book.resolve(&handle_arg) {
            println!(
                "Resolved Local Alias `{}` -> {}",
                clean_term(&handle_arg),
                meta.to_uri()
            );
        } else {
            match resolve_remote_handle_for_network(
                &handle_arg,
                Some(xcr_cli::cli_chain().chain_id),
                Duration::from_secs(3),
            ) {
                Ok(meta) => {
                    println!(
                        "Resolved Remote Handle `{}` -> {}",
                        clean_term(&handle_arg),
                        meta.to_uri()
                    )
                }
                Err(e) => fail(&format!(
                    "resolve failed for `{}`: {e}",
                    clean_term(&handle_arg)
                )),
            }
        }
    }
}

/// `xcr-cli handle-register`.
pub(crate) fn cmd_handle_register(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        handle_arg,
        ..
    } = opts.clone();
    match cli_register_handle(&wallet_path, &handle_arg, node_addr) {
        Ok((
            disp,
            NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            },
        )) => {
            println!("Handle Bound   : {accepted} ({})", clean_term(&message));
            println!("On-Chain Name  : {}", clean_term(&disp));
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok((_, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("handle-register failed: {e}")),
    };
}

/// `xcr-cli handle-transfer`.
pub(crate) fn cmd_handle_transfer(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        memo,
        handle_arg,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.HND_XFER.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_transfer_handle(
            &wallet_path,
            &handle_arg,
            &recipient,
            &memo,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Handle Moved   : {accepted} ({})", clean_term(&message));
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("handle-transfer failed: {e}")),
        }
    }
}

/// `xcr-cli handle-release`.
pub(crate) fn cmd_handle_release(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        handle_arg,
        ..
    } = opts.clone();
    let h = domain_hash("XCR.CLI.HND_RELEASE.V1", &[&xcr_crypto::os_random_32()]).0;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&h[..16]);
    match cli_release_handle(&wallet_path, &handle_arg, salt, node_addr) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Released       : {accepted} ({})", clean_term(&message));
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("handle-release failed: {e}")),
    }
}

/// `xcr-cli handle-resolve`.
pub(crate) fn cmd_handle_resolve(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        handle_arg,
        ..
    } = opts.clone();
    match cli_resolve_onchain_handle(&handle_arg, node_addr) {
        Ok(NodeRpcResponse::HandleResolution {
            found,
            normalized_name,
            owner,
            stealth_uri,
            owner_since_epoch,
        }) => {
            println!("Found          : {found}");
            println!("Handle         : @{}.xcr", clean_term(&normalized_name));
            println!("Owner Pocket   : {}", owner.short_hex());
            println!("Stealth URI    : {}", clean_term(&stealth_uri));
            // Apps warn when this is recent: the handle may have been released or freed and
            // taken by someone else.
            println!("Owner Since    : epoch {owner_since_epoch}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("handle-resolve failed: {e}")),
    };
}

/// `xcr-cli handle-pins` (`IFR-05`): lists TOFU-pinned `@handle.xcr` receiving keys stored for
/// this wallet.
pub(crate) fn cmd_handle_pins(opts: &CliOpts) {
    match cli_load_handle_pins(&opts.wallet_path) {
        Ok(pins) => {
            if pins.is_empty() {
                println!(
                    "No pinned @handle.xcr records for {}.",
                    opts.wallet_path.display()
                );
                return;
            }
            println!("Pinned @handle.xcr Keys ({} entry/entries):", pins.len());
            for pin in pins {
                println!(
                    "  [{}] @{}.xcr | owner={} (since epoch {}) | stealth_meta={}",
                    clean_term(&pin.network),
                    clean_term(&pin.normalized_name),
                    clean_term(&pin.owner_hex),
                    pin.owner_since_epoch,
                    clean_term(&pin.stealth_meta_id_hex)
                );
            }
        }
        Err(e) => fail(&format!("handle-pins failed: {e}")),
    }
}

/// `xcr-cli approve-handle-pin --handle <@name.xcr>` (`IFR-05`): explicitly approves a handle's
/// newly rotated receiving stealth key after out-of-band verification.
pub(crate) fn cmd_approve_handle_pin(opts: &CliOpts) {
    let raw = opts.handle_arg.trim();
    if raw.is_empty() {
        fail("approve-handle-pin requires `--handle <@name.xcr>`");
    }
    match opts.call_rpc(|peer| cli_approve_handle_key_change(&opts.wallet_path, raw, peer)) {
        Ok(stealth_uri) => {
            println!("Approved Handle Pin : {}", clean_term(raw));
            println!("Pinned Stealth URI  : {}", clean_term(&stealth_uri));
        }
        Err(e) => fail(&format!("approve-handle-pin failed: {e}")),
    }
}

/// `xcr-cli sponsor-voucher --to <beneficiary_address> --amount <max_fee_xcr>
/// [--timelock-secs <N>]` (`IFR-06`): signs a portable `xcrsponsor1:...` onboarding fee voucher
/// (`SponsoredFeeVoucherWire`) that lets `beneficiary` register an account or `@handle.xcr` with
/// zero initial balance.
pub(crate) fn cmd_sponsor_voucher(opts: &CliOpts) {
    let target = opts.require_recipient();
    let beneficiary = if let Some(addr) = xcr_crypto::parse_payable_address(target.trim()) {
        addr
    } else {
        opts.call_rpc(|peer| {
            cli_resolve_account_address_for_wallet(Some(opts.wallet_path.path()), target, peer)
        })
        .unwrap_or_else(|e| fail(&format!("sponsor-voucher invalid --to beneficiary: {e}")))
    };
    let max_fee = opts
        .amount_override
        .unwrap_or_else(|| xcr_primitives::Amount::from_credits(1).expect("1 XCR"));
    let expires_unix = opts.now_unix.saturating_add(opts.timelock_secs.max(60));
    match cli_issue_fee_sponsorship(&opts.wallet_path, beneficiary, max_fee, expires_unix) {
        Ok(voucher) => {
            println!("Sponsor Account  : {}", voucher.sponsor.short_hex());
            println!("Beneficiary      : {}", voucher.beneficiary.short_hex());
            println!(
                "Max Sponsored Fee: {}",
                xcr_primitives::Amount::from_bits(voucher.max_fee_bits).format_symbolic()
            );
            println!("Expires (unix)   : {}", voucher.expires_unix);
            println!("Voucher URI      : {}", voucher.to_uri());
        }
        Err(e) => fail(&format!("sponsor-voucher failed: {e}")),
    }
}

/// `xcr-cli sponsor-register-account --voucher <xcrsponsor1:...> [--amount <daily_limit_xcr>]`
/// (`IFR-06`, RPC 221): registers this wallet's account on-chain with its fee paid by the sponsor's
/// `xcrsponsor1:...` voucher.
pub(crate) fn cmd_sponsor_register_account(opts: &CliOpts) {
    let uri = opts.voucher_uri.as_str().trim();
    if uri.is_empty() {
        fail("sponsor-register-account requires `--voucher <xcrsponsor1:...>`");
    }
    match opts.call_rpc(|peer| {
        cli_sponsored_register_account(&opts.wallet_path, uri, opts.amount_override, peer)
    }) {
        Ok((
            addr,
            NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            },
        )) => {
            println!("Registered       : {accepted} ({})", clean_term(&message));
            println!("Account Address  : {addr}");
            println!("Tx ID            : {contract_id}");
            println!("WAL State Root   : {new_state_root}");
            if !accepted {
                std::process::exit(1);
            }
        }
        Ok((_, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("sponsor-register-account failed: {e}")),
    }
}

/// `xcr-cli sponsor-register-handle --handle <@name.xcr> --voucher <xcrsponsor1:...>
/// [--amount <fee_override>]` (`IFR-06`, RPC 222): registers an on-chain `@handle.xcr` for this
/// wallet with the fee paid by the sponsor's `xcrsponsor1:...` voucher.
pub(crate) fn cmd_sponsor_register_handle(opts: &CliOpts) {
    let raw_handle = opts.handle_arg.trim();
    if raw_handle.is_empty() {
        fail("sponsor-register-handle requires `--handle <@name.xcr>`");
    }
    let uri = opts.voucher_uri.as_str().trim();
    if uri.is_empty() {
        fail("sponsor-register-handle requires `--voucher <xcrsponsor1:...>`");
    }
    match opts.call_rpc(|peer| {
        cli_sponsored_register_handle(
            &opts.wallet_path,
            raw_handle,
            uri,
            opts.amount_override,
            peer,
        )
    }) {
        Ok((
            disp,
            NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            },
        )) => {
            println!("Handle Sponsored : {accepted} ({})", clean_term(&message));
            println!("On-Chain Name    : {}", clean_term(&disp));
            println!("Tx ID            : {contract_id}");
            println!("WAL State Root   : {new_state_root}");
            if !accepted {
                std::process::exit(1);
            }
        }
        Ok((_, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("sponsor-register-handle failed: {e}")),
    }
}
