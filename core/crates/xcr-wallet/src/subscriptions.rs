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

//! Recurring subscription mandates: local pull-free schedules (`<wallet>.subs`) and bounded
//! on-chain pull mandates (`RecurringMandate`, `IFR-18`).

use crate::wallet_file::WalletFile;
use std::io;
use std::net::SocketAddr;
use std::path::Path;

use crate::handles::handle_pins_anchor_for_role;
use crate::helpers::{active_account_for_seed, build_weight_fee_request, decode_hex32_cli};
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::recurring_mandates::{
    MANDATE_DEPOSIT_BOND_BITS, MAX_MANDATE_PERIOD_SECS, MAX_MANDATE_UNDO_WINDOW_SECS,
    MIN_MANDATE_PERIOD_SECS, RecurringMandateTerms, create_mandate_digest, pull_mandate_digest,
    undo_or_cancel_mandate_digest,
};
use xcr_sdk::{SubscriptionBook, SubscriptionMandate};

use crate::transfers::{
    cli_resolve_account_address, cli_resolve_account_address_for_seed,
    cli_send_compact_fast_payment_with_memo,
};
use crate::wallet_file::{
    cli_sidecar_path_for_role, load_wallet_seed_with_role_zeroizing, load_wallet_seed_zeroizing,
};

/// Default `undo_window_secs` when opening a recurring mandate (`24 hours` = `86,400 seconds`).
pub const DEFAULT_MANDATE_UNDO_WINDOW_SECS: u64 = 86_400;

/// Weight-scaled fee (`12 * MIN_BASE_FEE_BITS`) covering `~5.5 KB` hybrid-signed
/// recurring mandate requests (`11` 512-byte weight units at Epoch 0).
const HYBRID_MANDATE_OP_FEE_BITS: u128 = MIN_BASE_FEE_BITS * 12;

fn parse_mandate_id_hex(mandate_id_hex: &str) -> io::Result<Hash32> {
    decode_hex32_cli(mandate_id_hex)
        .map(Hash32::from_bytes)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "mandate-id must be 64 hex chars",
            )
        })
}

fn resolve_mandate_account_address(
    seed: Option<&[u8; 32]>,
    handle_pins_anchor: Option<&Path>,
    address_or_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<Address> {
    let trimmed = address_or_handle.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Account address or @handle.xcr cannot be empty",
        ));
    }
    if trimmed.starts_with("address/private:") || trimmed.starts_with("xcrsid") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "recurring mandates require a public Account address (address:...) or @handle.xcr, not a private stealth address",
        ));
    }
    match (seed, handle_pins_anchor) {
        (Some(seed_bytes), anchor) => {
            cli_resolve_account_address_for_seed(seed_bytes, anchor, trimmed, node_addr)
        }
        (None, Some(anchor)) => crate::transfers::cli_resolve_account_address_for_wallet(
            Some(anchor),
            trimmed,
            node_addr,
        ),
        (None, None) => cli_resolve_account_address(trimmed, node_addr),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_create_recurring_mandate_request(
    chain: &ChainDomain,
    seed: &[u8; 32],
    payee: &Address,
    max_amount_per_period: Amount,
    period_secs: u64,
    expires_unix: u64,
    undo_window_secs: u64,
    salt: [u8; 16],
) -> io::Result<NodeRpcRequest> {
    if max_amount_per_period.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "max_amount_per_period must be > 0",
        ));
    }
    if !(MIN_MANDATE_PERIOD_SECS..=MAX_MANDATE_PERIOD_SECS).contains(&period_secs) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mandate period_secs out of bounds",
        ));
    }
    if undo_window_secs > MAX_MANDATE_UNDO_WINDOW_SECS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mandate undo_window_secs exceeds maximum (7 days)",
        ));
    }
    let (payer, mut kp) = active_account_for_seed(seed);
    if payer == *payee {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mandate payer and payee must differ",
        ));
    }
    let payer_pubkey = kp.public_key();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_MANDATE_OP_FEE_BITS),
        |fee| {
            let terms = RecurringMandateTerms {
                payer,
                payer_pubkey,
                payee: *payee,
                max_amount_per_period,
                period_secs,
                expires_unix,
                undo_window_secs,
                deposit_bond: Amount::from_bits(MANDATE_DEPOSIT_BOND_BITS),
                fee,
                salt,
            };
            let mandate_id = create_mandate_digest(chain, &terms);
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, mandate_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::CreateRecurringMandate {
                mandate_id,
                payer: terms.payer,
                payer_pubkey: terms.payer_pubkey,
                payee: terms.payee,
                max_amount_per_period: terms.max_amount_per_period,
                period_secs: terms.period_secs,
                expires_unix: terms.expires_unix,
                undo_window_secs: terms.undo_window_secs,
                fee: terms.fee,
                salt: terms.salt,
                signature_bytes,
            })
        },
    )?;
    Ok(req)
}

fn build_pull_recurring_mandate_request(
    chain: &ChainDomain,
    seed: &[u8; 32],
    mandate_id_hex: &str,
    amount: Amount,
    salt: [u8; 16],
) -> io::Result<NodeRpcRequest> {
    let mandate_id = parse_mandate_id_hex(mandate_id_hex)?;
    let (payee, mut kp) = active_account_for_seed(seed);
    let payee_pubkey = kp.public_key();
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_MANDATE_OP_FEE_BITS),
        |fee| {
            let pull_id = pull_mandate_digest(chain, &mandate_id, &payee, amount, fee, &salt);
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, pull_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::PullRecurringMandate {
                pull_id,
                mandate_id,
                payee,
                payee_pubkey,
                amount,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    Ok(req)
}

fn build_undo_or_cancel_recurring_mandate_request(
    chain: &ChainDomain,
    seed: &[u8; 32],
    mandate_id_hex: &str,
    is_cancel: bool,
    salt: [u8; 16],
) -> io::Result<NodeRpcRequest> {
    let mandate_id = parse_mandate_id_hex(mandate_id_hex)?;
    let (payer, mut kp) = active_account_for_seed(seed);
    let payer_pubkey = kp.public_key();
    if is_cancel {
        // Full cancellation (`is_cancel = true`) weighs 1 state-freeing unit (`SR-19`), so
        // `MIN_BASE_FEE_BITS` (`10 bits`) satisfies `minimum_fee_for_weight` while returning 99.99%
        // of the `0.10 XCR` bond.
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let tx_id = undo_or_cancel_mandate_digest(chain, &mandate_id, true, &payer, fee, &salt);
        let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
        return Ok(NodeRpcRequest::UndoOrCancelRecurringMandate {
            tx_id,
            mandate_id,
            is_cancel: true,
            payer,
            payer_pubkey,
            fee,
            salt,
            signature_bytes,
        });
    }
    let (req, _) = build_weight_fee_request(
        MIN_BASE_FEE_BITS,
        Amount::from_bits(HYBRID_MANDATE_OP_FEE_BITS),
        |fee| {
            let tx_id =
                undo_or_cancel_mandate_digest(chain, &mandate_id, false, &payer, fee, &salt);
            let signature_bytes = xcr_sdk::sign_self_contained(&mut kp, tx_id.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::UndoOrCancelRecurringMandate {
                tx_id,
                mandate_id,
                is_cancel: false,
                payer,
                payer_pubkey,
                fee,
                salt,
                signature_bytes,
            })
        },
    )?;
    Ok(req)
}

/// Opens a bounded on-chain `RecurringMandate` (`IFR-18`), locking the refundable `0.10 XCR`
/// storage bond and authorizing `payee_str` (`address:...`, raw 64-hex, or `@handle.xcr`) to pull
/// up to `max_amount_per_period` once every `period_secs` until `expires_unix`.
///
/// Routes `@handle.xcr` TOFU pinning through [`crate::handles::handle_pins_anchor_for_role`] so
/// `SlotRole::Decoy` unlocks never touch the primary wallet's or ambient `default.wallet`'s
/// `.handlepins` sidecar (`LO-10`).
#[allow(clippy::too_many_arguments)]
pub fn cli_create_recurring_mandate(
    wallet_path: &WalletFile,
    payee_str: &str,
    max_amount_per_period: Amount,
    period_secs: u64,
    expires_unix: u64,
    undo_window_secs: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let pin_anchor = crate::handles::handle_pins_anchor_for_role(wallet_path.path(), role);
    cli_create_recurring_mandate_with_seed_and_pins(
        seed.as_bytes(),
        Some(pin_anchor.as_path()),
        payee_str,
        max_amount_per_period,
        period_secs,
        expires_unix,
        undo_window_secs,
        salt,
        node_addr,
    )
}

/// Seed-direct variant of [`cli_create_recurring_mandate`] using in-memory seed-bound handle TOFU
/// pinning (never touching ambient `default.wallet.handlepins`).
#[allow(clippy::too_many_arguments)]
pub fn cli_create_recurring_mandate_with_seed(
    seed: &[u8; 32],
    payee_str: &str,
    max_amount_per_period: Amount,
    period_secs: u64,
    expires_unix: u64,
    undo_window_secs: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    cli_create_recurring_mandate_with_seed_and_pins(
        seed,
        None,
        payee_str,
        max_amount_per_period,
        period_secs,
        expires_unix,
        undo_window_secs,
        salt,
        node_addr,
    )
}

/// Seed-direct variant of [`cli_create_recurring_mandate`] with an explicit `handle_pins_anchor`
/// (`Some(anchor)` persists handle TOFU pins at `<anchor>.handlepins`; `None` pins strictly in
/// memory for `seed`, `LO-10`).
#[allow(clippy::too_many_arguments)]
pub fn cli_create_recurring_mandate_with_seed_and_pins(
    seed: &[u8; 32],
    handle_pins_anchor: Option<&Path>,
    payee_str: &str,
    max_amount_per_period: Amount,
    period_secs: u64,
    expires_unix: u64,
    undo_window_secs: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let payee =
        resolve_mandate_account_address(Some(seed), handle_pins_anchor, payee_str, node_addr)?;
    if let Some(min_window) =
        crate::recipient_shield::shield_requirement(seed, &payee, max_amount_per_period)?
        && undo_window_secs < min_window
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Your new-recipient shield requires an undo window of at least {} for this mandate.",
                crate::cancellable::window_label(min_window)
            ),
        ));
    }
    let req = build_create_recurring_mandate_request(
        &crate::cli_chain(),
        seed,
        &payee,
        max_amount_per_period,
        period_secs,
        expires_unix,
        undo_window_secs,
        salt,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Pulls `amount` under `mandate_id_hex` as the authorized payee (or settles a matured escrowed
/// pull when `amount == Amount::ZERO`, `IFR-18`).
pub fn cli_pull_recurring_mandate(
    wallet_path: &WalletFile,
    mandate_id_hex: &str,
    amount: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let _ = parse_mandate_id_hex(mandate_id_hex)?;
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_pull_recurring_mandate_with_seed(seed.as_bytes(), mandate_id_hex, amount, salt, node_addr)
}

/// Seed-direct variant of [`cli_pull_recurring_mandate`].
pub fn cli_pull_recurring_mandate_with_seed(
    seed: &[u8; 32],
    mandate_id_hex: &str,
    amount: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = build_pull_recurring_mandate_request(
        &crate::cli_chain(),
        seed,
        mandate_id_hex,
        amount,
        salt,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Undoes an escrowed pull on `mandate_id_hex` within its `undo_window_secs` as the payer
/// (`is_cancel = false`, `IFR-18`), keeping the mandate open for future periods.
pub fn cli_undo_recurring_mandate_pull(
    wallet_path: &WalletFile,
    mandate_id_hex: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let _ = parse_mandate_id_hex(mandate_id_hex)?;
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_undo_recurring_mandate_pull_with_seed(seed.as_bytes(), mandate_id_hex, salt, node_addr)
}

/// Seed-direct variant of [`cli_undo_recurring_mandate_pull`].
pub fn cli_undo_recurring_mandate_pull_with_seed(
    seed: &[u8; 32],
    mandate_id_hex: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = build_undo_or_cancel_recurring_mandate_request(
        &crate::cli_chain(),
        seed,
        mandate_id_hex,
        false,
        salt,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Cancels `mandate_id_hex` outright as the payer (`is_cancel = true`, `IFR-18`), reclaiming the
/// `0.10 XCR` storage bond (and any unmatured escrowed pull).
pub fn cli_cancel_recurring_mandate(
    wallet_path: &WalletFile,
    mandate_id_hex: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let _ = parse_mandate_id_hex(mandate_id_hex)?;
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_cancel_recurring_mandate_with_seed(seed.as_bytes(), mandate_id_hex, salt, node_addr)
}

/// Seed-direct variant of [`cli_cancel_recurring_mandate`].
pub fn cli_cancel_recurring_mandate_with_seed(
    seed: &[u8; 32],
    mandate_id_hex: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let req = build_undo_or_cancel_recurring_mandate_request(
        &crate::cli_chain(),
        seed,
        mandate_id_hex,
        true,
        salt,
    )?;
    rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)
}

/// Lists recurring mandates where `address_or_handle` (`address:...` or `@handle.xcr`)
/// is either the payer or the payee (`IFR-18`).
pub fn cli_list_recurring_mandates(
    address_or_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let address = resolve_mandate_account_address(None, None, address_or_handle, node_addr)?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::GetRecurringMandates { address },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Wallet-scoped variant of [`cli_list_recurring_mandates`] enforcing role-isolated
/// `<wallet>.handlepins` TOFU storage for duress decoy sessions (`DA-C4-04`).
pub fn cli_list_recurring_mandates_for_wallet(
    wallet_path: &WalletFile,
    address_or_handle: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let anchor = handle_pins_anchor_for_role(wallet_path.path(), role);
    let address = resolve_mandate_account_address(
        Some(seed.as_bytes()),
        Some(anchor.as_path()),
        address_or_handle,
        node_addr,
    )?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::GetRecurringMandates { address },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Manages pull-free recurring subscriptions stored AEAD-encrypted in `<wallet>.subs`
/// (failing closed on corrupt/unauthenticated files via [`SubscriptionBook::load_checked`] and
/// isolating decoy sessions from real subscriptions; `16 H-11`, `H-04`).
pub fn cli_list_subscriptions(wallet_path: &WalletFile) -> io::Result<Vec<SubscriptionMandate>> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let sub_path = cli_sidecar_path_for_role(wallet_path.path(), seed.as_bytes(), role, "subs");
    let book = SubscriptionBook::load_checked(&sub_path, seed.as_bytes())?;
    Ok(book.mandates().to_vec())
}

pub fn cli_add_subscription(
    wallet_path: &WalletFile,
    label: &str,
    recipient: &str,
    amount: Amount,
    interval_secs: u64,
    now_unix: u64,
) -> io::Result<u64> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let sub_path = cli_sidecar_path_for_role(wallet_path.path(), seed.as_bytes(), role, "subs");
    let mut book = SubscriptionBook::load_checked(&sub_path, seed.as_bytes())?;
    let id = book.add_mandate(label, recipient, amount, interval_secs, now_unix);
    book.save(&sub_path, seed.as_bytes())?;
    Ok(id)
}

pub fn cli_cancel_subscription(wallet_path: &WalletFile, id: u64) -> io::Result<bool> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let sub_path = cli_sidecar_path_for_role(wallet_path.path(), seed.as_bytes(), role, "subs");
    let mut book = SubscriptionBook::load_checked(&sub_path, seed.as_bytes())?;
    let ok = book.cancel(id);
    if ok {
        book.save(&sub_path, seed.as_bytes())?;
    }
    Ok(ok)
}

pub fn cli_run_due_subscriptions(
    wallet_path: &WalletFile,
    now_unix: u64,
    node_addr: SocketAddr,
) -> io::Result<Vec<(u64, String, Amount, Hash32)>> {
    let (seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let sub_path = cli_sidecar_path_for_role(wallet_path.path(), seed.as_bytes(), role, "subs");
    let mut book = SubscriptionBook::load_checked(&sub_path, seed.as_bytes())?;
    let due = book.due_mandates(now_unix);
    let base_fee_bits = crate::node_rpc::cli_get_fee_market(node_addr)
        .map(|fm| fm.base_fee.bits().max(MIN_BASE_FEE_BITS))
        .unwrap_or(MIN_BASE_FEE_BITS);
    let payment_fee = Amount::from_bits(
        xcr_state_transition::consensus_dispatch::required_min_fee_bits(1, base_fee_bits),
    );
    let mut paid = Vec::new();
    for m in due {
        let cycle_memo = format!(
            "SUB#{}: {} (Cycle #{})",
            m.id,
            m.label,
            m.completed_cycles + 1
        );
        if let Ok(NodeRpcResponse::FastPayReceipt {
            accepted: true,
            tx_id,
            ..
        }) = cli_send_compact_fast_payment_with_memo(
            wallet_path,
            m.recipient.as_bytes(),
            m.amount,
            payment_fee,
            &cycle_memo,
            node_addr,
        ) {
            book.mark_cycle_paid(m.id, now_unix);
            paid.push((m.id, m.label, m.amount, tx_id));
        }
    }
    if !paid.is_empty() {
        book.save(&sub_path, seed.as_bytes())?;
    }
    Ok(paid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_sdk::{
        MANDATE_DEPOSIT_BOND_BITS, MAX_MANDATE_UNDO_WINDOW_SECS, MIN_MANDATE_PERIOD_SECS,
        RecurringMandateTerms, account_keypair, create_mandate_digest, format_payable_address,
        pull_mandate_digest, stealth_keypair, undo_or_cancel_mandate_digest, verify_mandate_sig,
    };

    #[test]
    fn mandate_request_builders_sign_valid_digests_and_scale_fees_by_weight() {
        let chain = ChainDomain::new("xcr-mandate-wallet-test", Hash32([0x6b; 32]));
        let payer_seed = [0x41; 32];
        let payee_seed = [0x42; 32];
        let payer_addr = account_keypair(&payer_seed).address();
        let payee_addr = account_keypair(&payee_seed).address();
        let cap = Amount::from_credits(25).unwrap();

        let create_req = build_create_recurring_mandate_request(
            &chain,
            &payer_seed,
            &payee_addr,
            cap,
            30 * 86_400,
            1_960_000_000,
            DEFAULT_MANDATE_UNDO_WINDOW_SECS,
            [0x10; 16],
        )
        .unwrap();

        let mandate_id = match &create_req {
            NodeRpcRequest::CreateRecurringMandate {
                mandate_id,
                payer,
                payer_pubkey,
                payee,
                max_amount_per_period,
                period_secs,
                expires_unix,
                undo_window_secs,
                fee,
                salt,
                signature_bytes,
            } => {
                assert_eq!(*payer, payer_addr);
                assert_eq!(*payee, payee_addr);
                assert!(fee.bits() >= MIN_BASE_FEE_BITS * 11);
                let terms = RecurringMandateTerms {
                    payer: *payer,
                    payer_pubkey: *payer_pubkey,
                    payee: *payee,
                    max_amount_per_period: *max_amount_per_period,
                    period_secs: *period_secs,
                    expires_unix: *expires_unix,
                    undo_window_secs: *undo_window_secs,
                    deposit_bond: Amount::from_bits(MANDATE_DEPOSIT_BOND_BITS),
                    fee: *fee,
                    salt: *salt,
                };
                assert_eq!(create_mandate_digest(&chain, &terms), *mandate_id);
                assert!(verify_mandate_sig(
                    payer_pubkey,
                    payer,
                    mandate_id,
                    signature_bytes
                ));
                *mandate_id
            }
            other => panic!("expected CreateRecurringMandate, got {other:?}"),
        };
        let mandate_hex = mandate_id.to_hex();

        // Pull both an installment (`cap`) and a matured-escrow settlement (`Amount::ZERO`):
        for (pull_amt, salt_byte) in [(cap, 0x20u8), (Amount::ZERO, 0x21u8)] {
            let pull_req = build_pull_recurring_mandate_request(
                &chain,
                &payee_seed,
                &mandate_hex,
                pull_amt,
                [salt_byte; 16],
            )
            .unwrap();
            match &pull_req {
                NodeRpcRequest::PullRecurringMandate {
                    pull_id,
                    mandate_id: req_mid,
                    payee,
                    payee_pubkey,
                    amount,
                    fee,
                    salt,
                    signature_bytes,
                } => {
                    assert_eq!(*req_mid, mandate_id);
                    assert_eq!(*payee, payee_addr);
                    assert_eq!(*amount, pull_amt);
                    assert!(fee.bits() >= MIN_BASE_FEE_BITS * 11);
                    assert_eq!(
                        pull_mandate_digest(&chain, &mandate_id, payee, *amount, *fee, salt),
                        *pull_id
                    );
                    assert!(verify_mandate_sig(
                        payee_pubkey,
                        payee,
                        pull_id,
                        signature_bytes
                    ));
                }
                other => panic!("expected PullRecurringMandate, got {other:?}"),
            }
        }

        // Undo (`is_cancel = false`) uses weight-scaled fee; cancel (`is_cancel = true`) uses 1-unit fee.
        let undo_req = build_undo_or_cancel_recurring_mandate_request(
            &chain,
            &payer_seed,
            &mandate_hex,
            false,
            [0x30; 16],
        )
        .unwrap();
        let cancel_req = build_undo_or_cancel_recurring_mandate_request(
            &chain,
            &payer_seed,
            &mandate_hex,
            true,
            [0x31; 16],
        )
        .unwrap();

        for (req, expected_cancel, expected_fee_bits) in [
            (&undo_req, false, HYBRID_MANDATE_OP_FEE_BITS),
            (&cancel_req, true, MIN_BASE_FEE_BITS),
        ] {
            match req {
                NodeRpcRequest::UndoOrCancelRecurringMandate {
                    tx_id,
                    mandate_id: req_mid,
                    is_cancel,
                    payer,
                    payer_pubkey,
                    fee,
                    salt,
                    signature_bytes,
                } => {
                    assert_eq!(*req_mid, mandate_id);
                    assert_eq!(*is_cancel, expected_cancel);
                    assert_eq!(*payer, payer_addr);
                    assert_eq!(fee.bits(), expected_fee_bits);
                    assert_eq!(
                        undo_or_cancel_mandate_digest(
                            &chain,
                            &mandate_id,
                            *is_cancel,
                            payer,
                            *fee,
                            salt
                        ),
                        *tx_id
                    );
                    assert!(verify_mandate_sig(
                        payer_pubkey,
                        payer,
                        tx_id,
                        signature_bytes
                    ));
                }
                other => panic!("expected UndoOrCancelRecurringMandate, got {other:?}"),
            }
        }
    }

    #[test]
    fn mandate_builders_reject_bad_bounds_self_mandate_private_uri_and_bad_hex() {
        let chain = ChainDomain::new("xcr-mandate-wallet-test", Hash32([0x6b; 32]));
        let seed = [0x51; 32];
        let self_addr = account_keypair(&seed).address();
        let other = Address::from_bytes([0x52; 32]);
        let cap = Amount::from_credits(1).unwrap();

        assert!(
            build_create_recurring_mandate_request(
                &chain,
                &seed,
                &other,
                Amount::ZERO,
                MIN_MANDATE_PERIOD_SECS,
                1_950_000_000,
                0,
                [1; 16],
            )
            .is_err()
        );
        assert!(
            build_create_recurring_mandate_request(
                &chain,
                &seed,
                &other,
                cap,
                MIN_MANDATE_PERIOD_SECS - 1,
                1_950_000_000,
                0,
                [1; 16],
            )
            .is_err()
        );
        assert!(
            build_create_recurring_mandate_request(
                &chain,
                &seed,
                &other,
                cap,
                MIN_MANDATE_PERIOD_SECS,
                1_950_000_000,
                MAX_MANDATE_UNDO_WINDOW_SECS + 1,
                [1; 16],
            )
            .is_err()
        );
        assert!(
            build_create_recurring_mandate_request(
                &chain,
                &seed,
                &self_addr,
                cap,
                MIN_MANDATE_PERIOD_SECS,
                1_950_000_000,
                0,
                [1; 16],
            )
            .is_err()
        );
        assert!(
            build_pull_recurring_mandate_request(&chain, &seed, "bad-hex", cap, [1; 16]).is_err()
        );
        assert!(
            build_undo_or_cancel_recurring_mandate_request(&chain, &seed, "bad-hex", true, [1; 16])
                .is_err()
        );

        let private_uri = stealth_keypair(&[0x53; 32]).meta_address().to_uri();
        let err = resolve_mandate_account_address(
            None,
            None,
            &private_uri,
            "127.0.0.1:9".parse().unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn cli_recurring_mandate_wrappers_resolve_handles_and_roundtrip_over_mock_rpc() {
        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7733_0001,
            Duration::from_secs(3),
        )
        .unwrap();
        let node_addr = ep.local_addr();

        let payer_seed = [0x71; 32];
        let payee_seed = [0x72; 32];
        let payer_addr = account_keypair(&payer_seed).address();
        let payee_addr = account_keypair(&payee_seed).address();
        let payee_stealth_uri = stealth_keypair(&payee_seed).meta_address().to_uri();

        let server = std::thread::spawn(move || {
            let mut captured_mandate_id = Hash32::ZERO;
            let mut pull_amounts = Vec::new();
            let mut cancel_flags = Vec::new();
            let mut listed_addr = Address::from_bytes([0; 32]);

            for _ in 0..7 {
                let (src, pkt) = ep.recv_packet().unwrap();
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = match req {
                    NodeRpcRequest::ResolveHandle { .. } => NodeRpcResponse::HandleResolution {
                        found: true,
                        normalized_name: "merchant".to_owned(),
                        owner: payee_addr,
                        stealth_uri: payee_stealth_uri.clone(),
                        owner_since_epoch: 1,
                    },
                    NodeRpcRequest::CreateRecurringMandate {
                        mandate_id,
                        max_amount_per_period,
                        ..
                    } => {
                        captured_mandate_id = mandate_id;
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: mandate_id,
                            amount: max_amount_per_period,
                            new_state_root: Hash32([0x11; 32]),
                            message: "created".to_owned(),
                        }
                    }
                    NodeRpcRequest::PullRecurringMandate {
                        pull_id, amount, ..
                    } => {
                        pull_amounts.push(amount);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: pull_id,
                            amount,
                            new_state_root: Hash32([0x22; 32]),
                            message: "pulled".to_owned(),
                        }
                    }
                    NodeRpcRequest::UndoOrCancelRecurringMandate {
                        tx_id, is_cancel, ..
                    } => {
                        cancel_flags.push(is_cancel);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: tx_id,
                            amount: Amount::from_bits(MANDATE_DEPOSIT_BOND_BITS),
                            new_state_root: Hash32([0x33; 32]),
                            message: "updated".to_owned(),
                        }
                    }
                    NodeRpcRequest::GetRecurringMandates { address } => {
                        listed_addr = address;
                        NodeRpcResponse::RecurringMandateList {
                            now_unix: 1_900_000_100,
                            mandates: vec![(
                                captured_mandate_id,
                                payer_addr,
                                payee_addr,
                                Amount::from_credits(12).unwrap(),
                                86_400,
                                1_950_000_000,
                                DEFAULT_MANDATE_UNDO_WINDOW_SECS,
                                Amount::from_bits(MANDATE_DEPOSIT_BOND_BITS),
                                Some(0),
                                None,
                                true,
                            )],
                        }
                    }
                    other => panic!("unexpected RPC request: {other:?}"),
                };
                ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
            (captured_mandate_id, pull_amounts, cancel_flags, listed_addr)
        });

        let dir = std::env::temp_dir().join(format!(
            "xcr_mandate_rpc_test_{}_{}",
            std::process::id(),
            xcr_sdk::hex_encode(&xcr_crypto::os_random_16()[..6])
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payer_wallet = WalletFile::new(dir.join("payer.wallet"));
        let payee_wallet = WalletFile::new(dir.join("payee.wallet"));
        crate::save_wallet_seed(&payer_wallet, &payer_seed).unwrap();
        crate::save_wallet_seed(&payee_wallet, &payee_seed).unwrap();

        let create_resp = cli_create_recurring_mandate(
            &payer_wallet,
            "@merchant.xcr",
            Amount::from_credits(12).unwrap(),
            86_400,
            1_950_000_000,
            DEFAULT_MANDATE_UNDO_WINDOW_SECS,
            [0x01; 16],
            node_addr,
        )
        .unwrap();
        let NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id: mandate_id,
            ..
        } = create_resp
        else {
            panic!("expected accepted create receipt, got {create_resp:?}");
        };
        let mid_hex = mandate_id.to_hex();

        let _ = cli_pull_recurring_mandate(
            &payee_wallet,
            &mid_hex,
            Amount::from_credits(12).unwrap(),
            [0x02; 16],
            node_addr,
        )
        .unwrap();
        let _ = cli_pull_recurring_mandate(
            &payee_wallet,
            &mid_hex,
            Amount::ZERO,
            [0x03; 16],
            node_addr,
        )
        .unwrap();
        let _ = cli_undo_recurring_mandate_pull(&payer_wallet, &mid_hex, [0x04; 16], node_addr)
            .unwrap();
        let _ =
            cli_cancel_recurring_mandate(&payer_wallet, &mid_hex, [0x05; 16], node_addr).unwrap();

        let payer_payable = format_payable_address(&payer_addr);
        let list_resp = cli_list_recurring_mandates(&payer_payable, node_addr).unwrap();
        let NodeRpcResponse::RecurringMandateList { mandates, .. } = list_resp else {
            panic!("expected RecurringMandateList, got {list_resp:?}");
        };
        assert_eq!(mandates.len(), 1);
        assert_eq!(mandates[0].0, mandate_id);

        let (seen_id, pull_amounts, cancel_flags, listed_addr) = server.join().unwrap();
        assert_eq!(seen_id, mandate_id);
        assert_eq!(
            pull_amounts,
            vec![Amount::from_credits(12).unwrap(), Amount::ZERO]
        );
        assert_eq!(cancel_flags, vec![false, true]);
        assert_eq!(listed_addr, payer_addr);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lo10_decoy_recurring_mandate_isolates_handle_pins_from_primary_wallet() {
        use std::thread;
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!(
            "xcr_lo10_decoy_mandate_{}_{}",
            std::process::id(),
            xcr_sdk::hex_encode(&xcr_crypto::os_random_16()[..6])
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet_path = dir.join("duress.wallet");
        let real_seed = [0x41; 32];
        let real_wf = WalletFile::with_passphrase(
            &wallet_path,
            xcr_secrets::ZeroizingPassphrase::new("real-pass-1234".to_owned()),
        );
        crate::save_wallet_seed(&real_wf, &real_seed).unwrap();
        let _decoy_seed = crate::duress_pin::set_duress_pin(
            &wallet_path,
            "real-pass-1234",
            "decoy-pass-1234",
            None,
        )
        .unwrap();
        let decoy_wf = WalletFile::with_passphrase(
            &wallet_path,
            xcr_secrets::ZeroizingPassphrase::new("decoy-pass-1234".to_owned()),
        );

        let payee_seed = [0x43; 32];
        let payee_net =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&payee_seed, crate::cli_network());
        let payee_addr = xcr_sdk::account_keypair(payee_net.as_bytes()).address();
        let payee_stealth = xcr_sdk::stealth_keypair(payee_net.as_bytes())
            .meta_address()
            .to_uri();

        let mut node = DatagramEndpoint::bind_loopback(0xb712, Duration::from_secs(10)).unwrap();
        let node_addr = node.local_addr();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (src, pkt) = node.recv_packet().unwrap();
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = match req {
                    NodeRpcRequest::ResolveHandle { name } => NodeRpcResponse::HandleResolution {
                        found: true,
                        normalized_name: xcr_sdk::normalize_xcr_handle(&name).unwrap_or_default(),
                        owner: payee_addr,
                        stealth_uri: payee_stealth.clone(),
                        owner_since_epoch: 10,
                    },
                    NodeRpcRequest::CreateRecurringMandate { mandate_id, .. } => {
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: mandate_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "ok".into(),
                        }
                    }
                    other => panic!("unexpected rpc {other:?}"),
                };
                node.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
        });

        let resp = cli_create_recurring_mandate(
            &decoy_wf,
            "@lo10shop.xcr",
            Amount::from_credits(5).unwrap(),
            86_400,
            1_950_000_000,
            DEFAULT_MANDATE_UNDO_WINDOW_SECS,
            [0x55; 16],
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        server.join().unwrap();

        let primary_pins = crate::handles::handle_pins_path(&wallet_path);
        let decoy_anchor = crate::handles::decoy_handle_pins_anchor(&wallet_path);
        let decoy_pins = crate::handles::handle_pins_path(&decoy_anchor);
        assert!(
            !primary_pins.exists(),
            "LO-10: decoy recurring mandate MUST NOT create primary wallet .handlepins"
        );
        assert!(
            !decoy_anchor.starts_with(&dir),
            "RB2-H5: decoy handlepins anchor MUST reside in temp_dir(), never inside wallet_dir"
        );
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !fname.contains(".decoy"),
                "RB2-H5: forensic `.decoy.*` file `{fname}` must NEVER appear in wallet_dir"
            );
        }
        assert!(
            decoy_pins.exists()
                || Path::new(&format!("{}.seg.000000", decoy_pins.display())).exists(),
            "LO-10: decoy recurring mandate must write handle pins under decoy anchor"
        );

        if let Some(decoy_dir) = decoy_anchor.parent() {
            let _ = std::fs::remove_dir_all(decoy_dir);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
