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

//! Balance, paying, invoices and bearer vouchers.

use std::io;
use std::process;
use std::time::Duration;

use xcr_cli::key_change::load_any_rotated_account_binding;
use xcr_cli::pq_wallet::consolidate_notes_batched;
use xcr_cli::private_default::{AutoShield, PayChoice, PayRoute, cli_auto_shield, cli_pay};
use xcr_cli::{
    cli_cancel_pending_nonce, cli_claim_bearer_voucher, cli_create_bearer_voucher,
    cli_create_invoice_qr, cli_send_compact_fast_payment_for_account,
    cli_send_stealth_payment_u128, pay_http402_resource,
};
use xcr_crypto::{SignatureScheme, domain_hash};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::ZeroizingSeed;

use crate::session::scheme_display_name;
use crate::{CliOpts, clean_term, fail};

const BALANCE_RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Strictly read-only balance query using the single-unlock cached session and multi-peer
/// failover (`[S5-C7]`, `[S5-H5]`). Never triggers pool scans or on-chain auto-shield spends.
pub(crate) fn fetch_balance_read_only(
    opts: &CliOpts,
) -> io::Result<(Address, Option<SignatureScheme>, NodeRpcResponse)> {
    let unlocked = opts.unlock_wallet()?;
    let binding = (!unlocked.role().is_decoy())
        .then(|| load_any_rotated_account_binding(opts.wallet_path.path()))
        .flatten();
    let addr = binding
        .as_ref()
        .map(|b| b.account_address)
        .unwrap_or_else(|| xcr_sdk::account_keypair(unlocked.network_seed()).address());
    let rotated_scheme = binding.map(|b| b.active_scheme);
    let (_peer, resp) = opts.call_with_failover(|peer| {
        xcr_p2p::rpc_call(
            peer,
            &NodeRpcRequest::GetAccount { address: addr },
            BALANCE_RPC_TIMEOUT,
        )
    })?;
    Ok((addr, rotated_scheme, resp))
}

/// `xcr-cli balance [--auto-shield | --shield] [--consolidate]`.
///
/// Strictly read-only by default (`[S5-C7]`): never scans the shielded pool or submits an
/// auto-shield spend unless `--auto-shield` / `--shield` is explicitly passed.
pub(crate) fn cmd_balance(opts: &CliOpts) {
    if opts.auto_shield {
        match opts.call_with_failover(|peer| {
            cli_auto_shield(
                &opts.wallet_path,
                Amount::from_bits(MIN_BASE_FEE_BITS),
                peer,
            )
        }) {
            Ok((_peer, done)) => {
                if let Some(line) = done.line() {
                    println!("{}", clean_term(&line));
                }
            }
            Err(e) => println!("Auto-shield skipped: {}", clean_term(&e.to_string())),
        }
    }
    if opts.consolidate {
        match opts.call_with_failover(|peer| {
            consolidate_notes_batched(
                &opts.wallet_path,
                Amount::from_bits(MIN_BASE_FEE_BITS),
                opts.target_notes,
                opts.batch_size,
                peer,
            )
        }) {
            Ok((_peer, (view, report))) => {
                println!(
                    "Consolidated   : {} wave(s), {} merge tx(s) -> {} unspent note(s) ({})",
                    report.waves,
                    report.transactions_submitted,
                    report.remaining_unspent_notes,
                    Amount::from_bits(view.unspent_value()).format_symbolic()
                );
            }
            Err(e) => println!("Consolidation skipped: {}", clean_term(&e.to_string())),
        }
    }
    match fetch_balance_read_only(opts) {
        Ok((
            addr,
            rotated_scheme,
            NodeRpcResponse::AccountInfo {
                found,
                balance,
                nonce,
                daily_limit,
            },
        )) => {
            println!("Pocket Address : {addr} (registered={found})");
            if let Some(scheme) = rotated_scheme {
                println!("Active Scheme  : {}", scheme_display_name(scheme));
            }
            println!("Balance        : {}", balance.format_symbolic());
            println!("Daily Tap Cap  : {}", daily_limit.format_symbolic());
            println!("Current Nonce  : {nonce}");
        }
        Ok((_, _, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("balance query failed: {e}")),
    };
}

/// `xcr-cli pay`.
pub(crate) fn cmd_pay(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        amount_override,
        chips,
        chips_given,
        recipient,
        memo,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        if let Some(amt) = amount_override {
            return amt;
        }
        if chips_given {
            return Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow"));
        }
        if xcr_sdk::PaymentRequestUri::parse(&recipient)
            .and_then(|req| req.amount)
            .is_some_and(|a| !a.is_zero())
        {
            return Amount::ZERO;
        }
        fail(
            "pay requires `--amount <XCR>` (or `--chips <N>`, or a payment request URI with an embedded amount)",
        )
    };
    {
        let amount = resolved_amount();
        // Unlock once into the cached session so recipient-shield routing does not re-run Argon2id
        // (`[S5-H5]`).
        let unlocked = opts.unlock_wallet().ok();
        // With the new-recipient shield on, a payment it wants cancellable leaves as one.
        if let Some(ref handle) = unlocked {
            if crate::copilot_cmds::rerouted_by_shield_with_seed(
                opts,
                handle.network_seed(),
                handle.role(),
                &recipient,
                amount,
                0,
            ) {
                return;
            }
        } else if crate::copilot_cmds::rerouted_by_shield(opts, &recipient, amount) {
            return;
        }
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        // Multi-billion XCR (`> u64::MAX` bits) public stealth transfers exceed BulletproofRange64
        // and route via `cli_send_stealth_payment_u128` / `cli_send_compact_fast_payment_for_account`
        // (`[S5-M1]`, `[S5-E5]`).
        let is_direct_payable = xcr_crypto::parse_payable_address(recipient.trim()).is_some();
        let is_private_addr = xcr_cli::private_default::is_private_address(&recipient);
        if opts.public_payment
            && !is_private_addr
            && !is_direct_payable
            && amount.bits() > u128::from(u64::MAX)
        {
            let rotated = unlocked
                .as_ref()
                .filter(|h| !h.role().is_decoy())
                .and_then(|_| load_any_rotated_account_binding(wallet_path.path()));
            let resp = match opts.call_with_failover(|peer| {
                if let Some(ref binding) = rotated {
                    cli_send_compact_fast_payment_for_account(
                        &wallet_path,
                        binding,
                        recipient.as_bytes(),
                        amount,
                        fee,
                        &memo,
                        peer,
                    )
                } else {
                    cli_send_stealth_payment_u128(
                        &wallet_path,
                        recipient.as_bytes(),
                        amount,
                        fee,
                        &memo,
                        peer,
                    )
                }
            }) {
                Ok((_peer, r)) => r,
                Err(e) => fail(&format!("pay: {e}")),
            };
            match resp {
                NodeRpcResponse::FastPayReceipt {
                    accepted,
                    tx_id,
                    finality_latency_ms,
                    fee_worker,
                    fee_burned,
                    new_state_root,
                    message,
                } => {
                    println!("Accepted          : {accepted} ({})", clean_term(&message));
                    println!("Tx ID             : {tx_id}");
                    println!("1-RTT WAN Latency : {finality_latency_ms} ms (compact u128)");
                    println!("Fee Split         : worker={fee_worker} | burned={fee_burned}");
                    println!("New WAL State Root: {new_state_root}");
                    println!("Public   : the sender and amount are visible");
                    if !accepted {
                        process::exit(1);
                    }
                }
                other => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            }
            return;
        }
        // Private by default where the pool takes deposits; public only by `--public`, or, with
        // a line saying why, while it does not (`docs/ZK_COMPLIANCE.md` §2).
        let choice = if opts.public_payment {
            PayChoice::Public
        } else {
            PayChoice::Default
        };
        let sent = match opts.call_with_failover(|peer| {
            cli_pay(&wallet_path, &recipient, amount, &memo, fee, peer, choice)
        }) {
            Ok((_peer, sent)) => sent,
            Err(e) => fail(&format!("pay: {e}")),
        };
        if let Some(line) = sent.shield.as_ref().and_then(AutoShield::line) {
            println!("{line}");
        }
        if let PayRoute::Public { why: Some(why) } = sent.route {
            println!("{why}");
        }
        match sent.answer {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                message,
                ..
            } => {
                println!("Accepted : true ({})", clean_term(&message));
                println!("Tx ID    : {contract_id}");
                println!("Final in : {} ms", sent.confirmed_in.as_millis());
                if matches!(sent.route, PayRoute::Private) {
                    println!("Private  : sender, recipient and amount are hidden");
                    println!(
                        "The recipient checks it with `xcr-cli pool-status --to {contract_id}`."
                    );
                } else {
                    println!("Public   : the sender and amount are visible");
                }
            }
            NodeRpcResponse::ContractReceipt { message, .. } => fail(&format!(
                "{} payment refused: {}",
                if matches!(sent.route, PayRoute::Private) {
                    "private"
                } else {
                    "public"
                },
                clean_term(&message)
            )),
            NodeRpcResponse::FastPayReceipt {
                accepted,
                tx_id,
                finality_latency_ms,
                fee_worker,
                fee_burned,
                new_state_root,
                message,
            } => {
                println!("Accepted          : {accepted} ({})", clean_term(&message));
                println!("Tx ID             : {tx_id}");
                println!("1-RTT WAN Latency : {finality_latency_ms} ms (672B Bulletproof)");
                println!("Fee Split         : worker={fee_worker} | burned={fee_burned}");
                println!("New WAL State Root: {new_state_root}");
                println!("Public   : the sender and amount are visible");
                if !accepted {
                    process::exit(1);
                }
            }
            other => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        }
    }
}

/// `xcr-cli invoice`.
pub(crate) fn cmd_invoice(opts: &CliOpts) {
    let amount = opts.require_amount();
    let CliOpts {
        wallet_path,
        memo,
        invoice_id,
        ..
    } = opts.clone();
    {
        match opts.call_with_failover(|peer| {
            cli_create_invoice_qr(&wallet_path, amount, &invoice_id, &memo, peer)
        }) {
            Ok((_peer, (uri, qr))) => {
                println!("Payment Request URI: {uri}");
                println!("Amount             : {}", amount.format_symbolic());
                if !invoice_id.is_empty() {
                    println!("Invoice ID         : {}", clean_term(&invoice_id));
                }
                if !memo.is_empty() {
                    println!("Memo               : {}", clean_term(&memo));
                }
                println!("\n{qr}");
            }
            Err(e) => fail(&format!("invoice QR generation failed: {e}")),
        }
    }
}

/// `xcr-cli voucher-create`.
pub(crate) fn cmd_voucher_create(opts: &CliOpts) {
    let amount = opts.require_amount();
    let CliOpts {
        wallet_path, memo, ..
    } = opts.clone();
    {
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.VOUCHER_ENT.V1", &[&os_ent]).0;
        match opts.call_with_failover(|peer| {
            cli_create_bearer_voucher(&wallet_path, ent, amount, fee, &memo, peer)
        }) {
            Ok((
                _peer,
                (
                    uri,
                    qr,
                    NodeRpcResponse::FastPayReceipt {
                        accepted: true,
                        tx_id,
                        finality_latency_ms,
                        ..
                    },
                ),
            )) => {
                println!("Bearer Cash Voucher Locked ({finality_latency_ms} ms):");
                println!("Tx ID       : {tx_id}");
                println!("Amount      : {}", amount.format_symbolic());
                println!("Claim Link  : {uri}\n");
                println!("{qr}");
            }
            Ok((_, (_, _, other))) => fail(&format!(
                "voucher lock rejected: {}",
                clean_term(&format!("{other:?}"))
            )),
            Err(e) => fail(&format!("voucher-create failed: {e}")),
        }
    }
}

/// `xcr-cli voucher-claim`.
pub(crate) fn cmd_voucher_claim(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        voucher_uri,
        ..
    } = opts.clone();
    {
        if voucher_uri.trim().is_empty() {
            fail("pass `--voucher \"xcr://claim#<64-hex>...\"`");
        }
        let mut raw_fallback = xcr_sdk::new_master_seed();
        let fallback_seed = ZeroizingSeed::new(raw_fallback);
        xcr_sdk::wipe_bytes(&mut raw_fallback);
        let claim_res = opts.call_with_failover(|peer| {
            cli_claim_bearer_voucher(&wallet_path, &voucher_uri, *fallback_seed.as_bytes(), peer)
        });
        drop(fallback_seed);
        match claim_res {
            Ok((
                _peer,
                (
                    account_addr,
                    v_memo,
                    NodeRpcResponse::StealthClaimReceipt {
                        accepted: true,
                        claimed_amount,
                        new_account_balance,
                        ..
                    },
                ),
            )) => {
                println!("Redeemed Bearer Cash Voucher!");
                println!("Credited Pocket : {account_addr}");
                println!("Swept Amount    : +{}", claimed_amount.format_symbolic());
                println!(
                    "New Balance     : {}",
                    new_account_balance.format_symbolic()
                );
                if let Some(m) = v_memo {
                    println!("Voucher Note    : {}", clean_term(&m));
                }
            }
            Ok((_, (_, _, NodeRpcResponse::StealthClaimReceipt { message, .. }))) => {
                fail(&format!("voucher claim rejected: {}", clean_term(&message)))
            }
            Ok((_, (_, _, other))) => fail(&format!(
                "unexpected reply: {}",
                clean_term(&format!("{other:?}"))
            )),
            Err(e) => fail(&format!("voucher-claim failed: {e}")),
        }
    }
}

/// `xcr-cli cancel-pending-nonce` (`IFR-14`): submits a 0-output priority self-cancel
/// (`>= 2x MIN_BASE_FEE_BITS`) to clear a stalled/uncertified pending `(from, nonce)`.
pub(crate) fn cmd_cancel_pending_nonce(opts: &CliOpts) {
    let fee_override = opts.amount_override;
    match opts.call_rpc(|peer| cli_cancel_pending_nonce(&opts.wallet_path, fee_override, peer)) {
        Ok(NodeRpcResponse::FastPayReceipt {
            accepted,
            tx_id,
            finality_latency_ms,
            fee_worker,
            fee_burned,
            new_state_root,
            message,
        }) => {
            println!("Nonce Cancelled : {accepted} ({})", clean_term(&message));
            println!("Tx ID           : {tx_id}");
            println!("Finality        : {finality_latency_ms} ms");
            println!("Fee Split       : worker={fee_worker} | burned={fee_burned}");
            println!("WAL State Root  : {new_state_root}");
            if !accepted {
                process::exit(1);
            }
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("cancel-pending-nonce failed: {e}")),
    }
}

/// `xcr-cli http402-pay --url <HTTPS_URL> [--amount <MAX_XCR>]`: fetches an HTTP 402
/// `Payment Required` challenge, enforces the optional `--amount` max cap, pays on-chain via
/// `xcr-wallet`, and retries the resource with `Authorization: Credits ...`.
pub(crate) fn cmd_http402_pay(opts: &CliOpts) {
    let url = if !opts.url_arg.trim().is_empty() {
        opts.url_arg.trim()
    } else if opts.recipient_given && !opts.recipient.trim().is_empty() {
        opts.recipient.trim()
    } else {
        fail("http402-pay requires `--url <https://...>` (with optional `--amount <MAX_XCR>` cap)")
    };
    let timeout = Duration::from_secs(15);
    match opts.call_rpc(|peer| {
        pay_http402_resource(&opts.wallet_path, url, opts.amount_override, peer, timeout)
    }) {
        Ok(paid) => {
            println!("HTTP Status      : {}", paid.status);
            println!(
                "Challenge Amount : {}",
                paid.challenge.amount.format_symbolic()
            );
            println!("Challenge ID     : {}", paid.challenge.challenge_id);
            println!(
                "Resource         : {}",
                clean_term(&paid.challenge.resource)
            );
            println!("Payment Tx ID    : {}", paid.tx_id);
            if !paid.body.trim().is_empty() {
                println!(
                    "Response Body    :\n{}",
                    crate::clean_term_multiline(&paid.body)
                );
            }
        }
        Err(e) => fail(&format!("http402-pay failed: {e}")),
    }
}
