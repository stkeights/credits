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

//! Sending with every safety check applied, and moving funds to a new wallet.

use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};

use crate::deposit_filter;
use crate::free_transfers::cli_free_transfer_with_seed;
use crate::free_transfers::{
    free_transfer_ineligible_before_signing, send_single_free_transfer_to_address,
};
use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::transfers::{
    cli_send_bulletproof_payment_with_memo_with_seed, lookup_onchain_handle_for_seed,
};

/// How [`cli_send_to_recipient_with_seed`] delivered a payment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafeSendOutcome {
    /// A private Bulletproof payment to the recipient's stealth address.
    Private { latency_ms: u16 },
    /// A public, fee-free daily transfer to a registered account.
    FreeTransfer { message: String },
}

/// Why [`cli_send_to_recipient_with_seed`] didn't send. Nothing was spent in either case.
#[derive(Debug)]
#[non_exhaustive]
pub enum SafeSendError {
    /// The node or a handle's host couldn't be reached.
    Network(io::Error),
    /// The recipient couldn't be resolved, or the network refused the payment.
    Rejected(String),
}

impl std::fmt::Display for SafeSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(e) => write!(f, "couldn't reach the network ({e})"),
            Self::Rejected(m) => f.write_str(m),
        }
    }
}

/// Sends XCR to an already-parsed [`xcr_sdk::Recipient`] and never falls back to a hashed
/// address.
///
/// Wallets should use this instead of passing user input to
/// [`cli_send_bulletproof_payment_with_memo_with_seed`], whose recipient resolution turns any
/// unrecognised text (a typo) into a stealth address nobody can spend from:
///
/// - stealth URIs are paid privately as-is;
/// - `@handles` get the fee-free daily transfer when one is left, otherwise they're looked up
///   on chain and paid privately at their stealth address; an unregistered handle is an error;
/// - domain handles are resolved over `.well-known/xcr-pay.json` and paid privately;
/// - public accounts get the fee-free daily transfer, which the node only accepts for a
///   registered account. When that's refused, the error says so instead of guessing.
pub fn cli_send_to_recipient_with_seed(
    seed: &[u8; 32],
    recipient: &xcr_sdk::Recipient,
    amount: Amount,
    fee: Amount,
    memo: &str,
    now_unix: u64,
    node_addr: SocketAddr,
) -> Result<SafeSendOutcome, SafeSendError> {
    use xcr_sdk::Recipient;
    if amount.is_zero() {
        return Err(SafeSendError::Rejected("Enter an amount to send.".into()));
    }

    // A handle or public address may have a deposit filter. The network enforces it on public
    // transfers but can't see the recipient of a private payment, so check it here and stop,
    // rather than route around the recipient's own choice.
    if matches!(recipient, Recipient::Handle(_) | Recipient::Account(_)) {
        let (me, _) = crate::helpers::active_account_for_seed(seed);
        if let Some(why) = deposit_filter::check_before_paying_for_seed(
            seed,
            &me,
            recipient.as_str(),
            amount,
            node_addr,
        ) {
            return Err(SafeSendError::Rejected(why));
        }
    }

    // For `@handle` recipients: resolve + enforce TOFU key pinning ONCE up front before signing
    // anything, then check free-transfer eligibility BEFORE signing. If a `FreeDailyTransfer` IS
    // signed & submitted, NEVER silently fall through to a paid stealth payment on rejection or
    // timeout (that would allow a hostile RPC to trigger a 2×–4× double-spend!).
    let stealth_uri = match recipient {
        Recipient::Account(_) => None,
        Recipient::Handle(h) => {
            let canon = xcr_sdk::normalize_xcr_handle(h).ok_or_else(|| {
                SafeSendError::Rejected(format!("invalid @handle `{}`", h.trim()))
            })?;
            let resp = crate::handles::cli_resolve_onchain_handle(h, node_addr)
                .map_err(SafeSendError::Network)?;
            let NodeRpcResponse::HandleResolution {
                found: true,
                owner,
                stealth_uri,
                owner_since_epoch,
                ..
            } = resp
            else {
                return Err(SafeSendError::Rejected(format!("{h} isn't registered")));
            };
            crate::handles::check_or_record_seed_handle_tofu_pin(
                seed,
                &canon,
                &owner,
                &stealth_uri,
                owner_since_epoch,
            )
            .map_err(|e| SafeSendError::Rejected(e.to_string()))?;

            let free_ineligible =
                free_transfer_ineligible_before_signing(seed, amount, now_unix, node_addr)
                    .map_err(SafeSendError::Network)?;
            if free_ineligible.is_none() {
                match send_single_free_transfer_to_address(
                    seed, h, owner, amount, now_unix, node_addr,
                )
                .map_err(SafeSendError::Network)?
                {
                    NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        message,
                        ..
                    } => return Ok(SafeSendOutcome::FreeTransfer { message }),
                    NodeRpcResponse::ContractReceipt { message, .. } => {
                        return Err(SafeSendError::Rejected(format!(
                            "Free transfer was submitted but not confirmed by the node ({message}); not retrying as a paid transfer to prevent double-spend."
                        )));
                    }
                    other => {
                        return Err(SafeSendError::Rejected(format!(
                            "Free transfer returned an unexpected reply ({other:?}); not retrying as a paid transfer to prevent double-spend."
                        )));
                    }
                }
            }
            Some(stealth_uri)
        }
        _ => {
            let mut lookup =
                |name: &str| lookup_onchain_handle_for_seed(seed, None, name, node_addr);
            match xcr_sdk::resolve_stealth_target_for_network(
                recipient.as_str(),
                None,
                Some(crate::cli_chain().chain_id),
                &mut lookup,
            ) {
                Ok(t) => Some(t.meta.to_uri()),
                Err(xcr_sdk::ResolveError::Lookup(_, e)) => return Err(SafeSendError::Network(e)),
                Err(e) => return Err(SafeSendError::Rejected(e.to_string())),
            }
        }
    };

    if let Some(uri) = stealth_uri {
        return match cli_send_bulletproof_payment_with_memo_with_seed(
            seed,
            uri.as_bytes(),
            amount,
            fee,
            memo,
            node_addr,
        )
        .map_err(SafeSendError::Network)?
        {
            NodeRpcResponse::FastPayReceipt {
                accepted: true,
                finality_latency_ms,
                ..
            } => Ok(SafeSendOutcome::Private {
                latency_ms: finality_latency_ms,
            }),
            NodeRpcResponse::FastPayReceipt { message, .. } => Err(SafeSendError::Rejected(
                format!("The network rejected the payment: {message}"),
            )),
            other => Err(SafeSendError::Rejected(format!("Send rejected: {other:?}"))),
        };
    }

    match cli_free_transfer_with_seed(seed, recipient.as_str(), amount, now_unix, node_addr)
        .map_err(|e| match e.kind() {
            // The node couldn't find a registered account for this address.
            io::ErrorKind::InvalidInput => SafeSendError::Rejected(format!(
                "{} isn't a registered address.",
                recipient.as_str()
            )),
            _ => SafeSendError::Network(e),
        })? {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => Ok(SafeSendOutcome::FreeTransfer { message }),
        NodeRpcResponse::ContractReceipt { message, .. } => Err(SafeSendError::Rejected(
            deposit_filter::explain_refusal(&message, recipient.as_str(), None).unwrap_or_else(
                || format!(
                    "{message}. Public addresses can only receive fee-free daily transfers; for more, ask the recipient for their @handle or private address/private: address."
                ),
            ),
        )),
        other => Err(SafeSendError::Rejected(format!("Send rejected: {other:?}"))),
    }
}

pub use xcr_sdk::MOVE_TO_NEW_WALLET_MEMO;

/// Moves `spendable` XCR (less the network fee) from the wallet with `old_seed` to a new wallet
/// with `new_seed`, for replacing a seed made by an earlier, guessable build
/// (`xcr_sdk::is_current_seed`). Returns the amount moved; zero means there was nothing to move.
///
/// The money goes to the new wallet's own private address, which the new wallet collects like any
/// incoming private payment: public accounts only accept the small fee-free daily transfer. The new
/// account is registered first (with no starter grant), so it can collect straight away.
///
/// Only the spendable account balance moves. Money in the Safety Vault or the private pool has to
/// be withdrawn to the account first, and then moved again.
pub fn cli_move_to_new_wallet_with_seeds(
    old_seed: &[u8; 32],
    new_seed: &[u8; 32],
    spendable: Amount,
    node_addr: SocketAddr,
) -> Result<Amount, SafeSendError> {
    if old_seed == new_seed {
        return Err(SafeSendError::Rejected(
            "The new wallet must have a different seed.".into(),
        ));
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let Some(amount) = spendable.checked_sub(fee).filter(|a| !a.is_zero()) else {
        return Ok(Amount::ZERO);
    };
    let daily_limit = Amount::from_credits(250).unwrap_or(Amount::ZERO);
    let (address, public_key, signature) = xcr_sdk::sign_account_registration(
        &crate::cli_chain(),
        new_seed,
        daily_limit,
        Amount::ZERO,
    );
    // Registering an existing account changes nothing, so a retried move is safe.
    let _ = rpc_call(
        node_addr,
        &NodeRpcRequest::RegisterAccount {
            address,
            public_key,
            grant_from_miner: Amount::ZERO,
            daily_limit,
            signature,
        },
        DEFAULT_RPC_TIMEOUT,
    );
    let uri = xcr_sdk::stealth_keypair(new_seed).meta_address().to_uri();
    match cli_send_bulletproof_payment_with_memo_with_seed(
        old_seed,
        uri.as_bytes(),
        amount,
        fee,
        MOVE_TO_NEW_WALLET_MEMO,
        node_addr,
    )
    .map_err(SafeSendError::Network)?
    {
        NodeRpcResponse::FastPayReceipt { accepted: true, .. } => Ok(amount),
        NodeRpcResponse::FastPayReceipt { message, .. } => Err(SafeSendError::Rejected(format!(
            "The network rejected the move: {message}"
        ))),
        other => Err(SafeSendError::Rejected(format!("Move rejected: {other:?}"))),
    }
}
