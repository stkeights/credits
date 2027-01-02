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

//! **Private by default** (`docs/ZK_COMPLIANCE.md` §2): where the shielded pool takes deposits,
//! an ordinary payment is a pool spend, final in one round trip and settled at the next seal,
//! and a public payment is an explicit choice (`--public`), never a silent fallback. Where the
//! pool does not take deposits yet (Mainnet until the external audit of `xcr-stark`), payments
//! stay public and the wallet says why in one line.
//!
//! **Auto-shield.** Money reaches the pool from the wallet's Account. Each time the wallet checks
//! its balance or makes a private payment, and only while deposits are open at the node's
//! epoch, it tops its private balance up to a target the user sets, by default the Account's
//! daily limit, with one deposit of at most what the Account holds and its daily limit allows.
//! Money above the target stays in the Account, under its daily limit and Safety Vault rescue.
//! A target of 0 turns auto-shield off. The target is kept beside the wallet
//! (`<wallet>.pooltarget`).

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_sdk::{EncryptedActivityLog, PaymentRequestUri};
use xcr_stark_circuits::pool_tx::SHIELDED_ADDRESS_PREFIX;

use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::pq_wallet::{
    build_pool_tx_with_weight_fee, build_spend_tx, cli_pool_base_fee_bits,
    cli_pool_min_fee_bits_for_len, cli_pool_scan, cli_pool_shield, consolidate_until_covered,
    submit,
};
use crate::wallet_file::load_wallet_seed_with_role_zeroizing;
use crate::{
    WalletFile, cli_free_transfer_with_seed, cli_get_balance, cli_get_status, cli_network,
    cli_sidecar_path,
};

/// Said once, before a payment that goes public because the pool does not take deposits yet.
pub const PUBLIC_UNTIL_POOL_OPENS: &str = "Public: the shielded pool does not take deposits on \
     this network yet, so payments are public until it does (docs/ZK_COMPLIANCE.md §2).";
/// Why a payment to a public address is refused by default once the pool is open.
pub const ASK_FOR_PRIVATE_ADDRESS: &str = "payments are private by default: ask the payee for \
     their private address (address/shielded:..., shown by `xcr-cli pool-keys`), or pass --public to \
     pay this address publicly";
/// Why `--public` is refused for a private address.
pub const PRIVATE_ADDRESS_ONLY_PRIVATE: &str =
    "a private address (address/shielded:...) can only be paid privately: leave out --public";

/// What the payer asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayChoice {
    /// Private where the pool is open, public (with a one-line reason) where it is not.
    Default,
    /// An explicit public payment (`--public`).
    Public,
}

/// How a payment goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayRoute {
    /// A pool spend: sender, recipient and amount are hidden.
    Private,
    /// A public Account payment; `why` is the line to show when the payer did not choose it.
    Public { why: Option<&'static str> },
}

/// Whether `to` is a private (shielded-pool) address.
pub fn is_private_address(to: &str) -> bool {
    to.trim().starts_with(SHIELDED_ADDRESS_PREFIX)
}

/// Whether `network` takes shielded-pool deposits at `epoch`: the rule that makes payments
/// private by default.
pub fn pool_deposits_open(network: NetworkProfile, epoch: EpochId) -> bool {
    RuleSchedule::for_network(network)
        .rules_at(epoch)
        .shielded_pool_deposits
}

/// How a payment to `to` goes, or why it is refused. Nothing falls back silently: a payment
/// that cannot go the way the payer asked is refused with the reason.
pub fn route_payment(
    to: &str,
    choice: PayChoice,
    deposits_open: bool,
) -> Result<PayRoute, &'static str> {
    match (is_private_address(to), choice, deposits_open) {
        (true, PayChoice::Public, _) => Err(PRIVATE_ADDRESS_ONLY_PRIVATE),
        (true, PayChoice::Default, _) => Ok(PayRoute::Private),
        (false, PayChoice::Public, _) => Ok(PayRoute::Public { why: None }),
        (false, PayChoice::Default, true) => Err(ASK_FOR_PRIVATE_ADDRESS),
        (false, PayChoice::Default, false) => Ok(PayRoute::Public {
            why: Some(PUBLIC_UNTIL_POOL_OPENS),
        }),
    }
}

/// The epoch the node at `node_addr` is in.
pub fn cli_node_epoch(node_addr: SocketAddr) -> io::Result<EpochId> {
    match cli_get_status(node_addr)? {
        NodeRpcResponse::Status { epoch, .. } => Ok(epoch),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected status reply: {other:?}"),
        )),
    }
}

/// Whether this run's network takes pool deposits at the epoch the node is in.
pub fn cli_pool_deposits_open(node_addr: SocketAddr) -> io::Result<bool> {
    Ok(pool_deposits_open(
        cli_network(),
        cli_node_epoch(node_addr)?,
    ))
}

/// Where the wallet at `wallet_path` keeps its private-balance target.
pub fn pool_target_path(wallet_path: &Path) -> PathBuf {
    let mut name = wallet_path.as_os_str().to_owned();
    name.push(".pooltarget");
    PathBuf::from(name)
}

/// The private-balance target the user set, in bits; `None` for the default (the Account's
/// daily limit).
pub fn load_pool_target(wallet_path: &Path) -> io::Result<Option<Amount>> {
    match xcr_sdk::owner_only::read_owner_only_file(&pool_target_path(wallet_path)) {
        Ok(raw) => {
            let text = String::from_utf8(raw).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "unreadable pool target")
            })?;
            text.trim()
                .parse::<u128>()
                .map(|bits| Some(Amount::from_bits(bits)))
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "unreadable pool target"))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Sets the private-balance target; 0 turns auto-shield off.
pub fn save_pool_target(wallet_path: &Path, target: Amount) -> io::Result<()> {
    xcr_sdk::owner_only::write_owner_only_file(
        &pool_target_path(wallet_path),
        format!("{}\n", target.bits()).as_bytes(),
    )
}

/// Loads the private-balance target for an unlocked `WalletFile`.
/// Under a duress decoy PIN (`SlotRole::Decoy`), returns `Ok(None)` without reading the real
/// wallet's `<wallet>.pooltarget` sidecar.
pub fn cli_load_pool_target(wallet_path: &WalletFile) -> io::Result<Option<Amount>> {
    let (_seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    if role.is_decoy() {
        return Ok(None);
    }
    load_pool_target(wallet_path.path())
}

/// Sets the private-balance target for an unlocked `WalletFile`.
/// Under a duress decoy PIN (`SlotRole::Decoy`), succeeds without modifying the real wallet's
/// `<wallet>.pooltarget` sidecar.
pub fn cli_save_pool_target(wallet_path: &WalletFile, target: Amount) -> io::Result<()> {
    let (_seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    if role.is_decoy() {
        return Ok(());
    }
    save_pool_target(wallet_path.path(), target)
}

/// How much one auto-shield deposit moves (fee included), or `None` when there is nothing
/// worth moving: the gap up to `target`, no more than the Account holds or its daily limit
/// allows, and more than the fee.
pub fn auto_shield_amount(
    target: Amount,
    private: Amount,
    account_balance: Amount,
    daily_limit: Amount,
    fee: Amount,
) -> Option<Amount> {
    let gap = target.bits().saturating_sub(private.bits());
    let bits = gap.min(account_balance.bits()).min(daily_limit.bits());
    (bits > fee.bits()).then_some(Amount::from_bits(bits))
}

/// What an auto-shield did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoShield {
    /// The pool does not take deposits at the node's epoch.
    PoolClosed,
    /// The user's target is 0.
    Off,
    /// The private balance is at its target, or the Account has nothing to move.
    UpToTarget,
    /// A deposit of `amount` (fee included) was confirmed at the seal.
    Shielded { amount: Amount, tx_id: Hash32 },
    /// The node refused the deposit (for example, the Account's daily limit is spent).
    Refused(String),
}

impl AutoShield {
    /// One line for people, when there is something to say.
    pub fn line(&self) -> Option<String> {
        match self {
            Self::Shielded { amount, .. } => Some(format!(
                "Shielded {} from your Pocket into your private balance.",
                amount.format_symbolic()
            )),
            Self::Refused(why) => Some(format!("Auto-shield refused: {why}")),
            _ => None,
        }
    }
}

/// Tops the wallet's private balance up to its target from its Account, if the pool takes
/// deposits at the node's epoch (see the module notes). Returns once the deposit is sealed.
pub fn cli_auto_shield(
    wallet_path: &WalletFile,
    fee: Amount,
    node_addr: SocketAddr,
) -> io::Result<AutoShield> {
    if !cli_pool_deposits_open(node_addr)? {
        return Ok(AutoShield::PoolClosed);
    }
    let (_seed, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let target = if role.is_decoy() {
        None
    } else {
        load_pool_target(wallet_path)?
    };
    if target.is_some_and(|t| t.is_zero()) {
        return Ok(AutoShield::Off);
    }
    let NodeRpcResponse::AccountInfo {
        found: true,
        balance,
        daily_limit,
        ..
    } = cli_get_balance(wallet_path, node_addr)?.1
    else {
        return Ok(AutoShield::UpToTarget);
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let default_target = if role.is_decoy() {
        daily_limit
    } else {
        crate::daily_limit::load_effective_daily_limit(wallet_path.path(), now_unix)
            .unwrap_or(xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT)
            .max(daily_limit)
    };
    let private = Amount::from_bits(cli_pool_scan(wallet_path, node_addr)?.unspent_value());
    let Some(amount) = auto_shield_amount(
        target.unwrap_or(default_target),
        private,
        balance,
        daily_limit,
        fee,
    ) else {
        return Ok(AutoShield::UpToTarget);
    };
    Ok(
        match cli_pool_shield(wallet_path, amount, fee, node_addr)? {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                ..
            } => AutoShield::Shielded {
                amount,
                tx_id: contract_id,
            },
            NodeRpcResponse::ContractReceipt { message, .. } => AutoShield::Refused(message),
            other => AutoShield::Refused(format!("{other:?}")),
        },
    )
}

/// A payment the wallet sent.
#[derive(Clone, Debug)]
pub struct PaySent {
    pub route: PayRoute,
    /// What auto-shield did first (private payments only).
    pub shield: Option<AutoShield>,
    /// The node's answer: a `ContractReceipt` for a private payment (its `contract_id` is the
    /// spend's id), a `FastPayReceipt` for a public one.
    pub answer: NodeRpcResponse,
    /// From sending the payment to its final answer: the round trip, after the proof was made.
    pub confirmed_in: Duration,
}

/// Parses a direct payable `Account` destination (`address:...`, raw 64-hex, or an `xcr:` payment
/// request wrapping one), returning `(target_addr, canonical_text, final_amount, final_memo)`.
/// Refuses with `InvalidInput` if an `xcr:` URI carries a non-zero `amount=` that disagrees with
/// a non-zero explicit `fallback_amount`.
fn parse_public_account_target<'a>(
    to: &'a str,
    fallback_amount: Amount,
    explicit_memo: &'a str,
) -> io::Result<Option<(Address, String, Amount, String)>> {
    let trimmed = to.trim();
    if let Some(addr) = xcr_crypto::parse_payable_address(trimmed) {
        return Ok(Some((
            addr,
            trimmed.to_owned(),
            fallback_amount,
            explicit_memo.trim().to_owned(),
        )));
    }
    let Some(req) = PaymentRequestUri::parse(trimmed) else {
        return Ok(None);
    };
    let rcpt = req.recipient.trim();
    let Some(addr) = xcr_crypto::parse_payable_address(rcpt) else {
        return Ok(None);
    };
    let final_amount = crate::transfers::reconcile_uri_amount(req.amount, fallback_amount)?;
    let final_memo = if !explicit_memo.trim().is_empty() {
        explicit_memo.trim().to_owned()
    } else {
        match (req.invoice, req.memo) {
            (Some(i), Some(m)) => format!("{i}: {m}"),
            (i, m) => i.or(m).unwrap_or_default(),
        }
    };
    Ok(Some((addr, rcpt.to_owned(), final_amount, final_memo)))
}

fn enforce_wallet_lowered_daily_limit(
    wallet_path: &Path,
    enforce: bool,
    amount: Amount,
    now_unix: u64,
) -> io::Result<Amount> {
    if !enforce {
        return Ok(xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT);
    }
    let active_limit = crate::daily_limit::load_effective_daily_limit(wallet_path, now_unix)?;
    if active_limit < xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT && amount > active_limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "payment of {} exceeds your wallet's active daily spending limit ({}); raise it \
                 with `xcr-cli daily-limit set <XCR|unlimited>` (24h cooling-down period) or \
                 route explicitly via `xcr-cli vault-deposit` + `xcr-cli vault-withdraw`",
                amount.format_symbolic(),
                crate::daily_limit::format_daily_limit(active_limit),
            ),
        ));
    }
    Ok(active_limit)
}

fn min_vault_op_fee_bits(scheme: xcr_crypto::SignatureScheme, requested_fee: Amount) -> u128 {
    let min_units: u128 = match scheme {
        xcr_crypto::SignatureScheme::SlhDsa | xcr_crypto::SignatureScheme::SlhDsa256s => 60,
        xcr_crypto::SignatureScheme::HybridMlDsa87 => 12,
        _ => 12,
    };
    requested_fee
        .bits()
        .max(xcr_primitives::MIN_BASE_FEE_BITS.saturating_mul(min_units))
}

#[allow(clippy::too_many_arguments)]
fn pay_public_account_direct(
    wallet_path: &WalletFile,
    seed: &[u8; 32],
    record_history: bool,
    recipient_text: &str,
    target_addr: Address,
    shield_to: &crate::recipient_shield::ShieldTo<'_>,
    amount: Amount,
    fee: Amount,
    memo: &str,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let active_wallet_daily_limit =
        enforce_wallet_lowered_daily_limit(wallet_path.path(), record_history, amount, now_unix)?;

    let (owner, mut kp, _) = crate::key_change::active_account_for_wallet(
        record_history.then_some(wallet_path.path()),
        seed,
    );
    let acct_reply = rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount { address: owner },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let (acct_found, acct_balance, acct_daily_limit) = match acct_reply {
        NodeRpcResponse::AccountInfo {
            found,
            balance,
            daily_limit,
            ..
        } => (found, balance, daily_limit),
        NodeRpcResponse::Error(e) => return Err(io::Error::other(e)),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected GetAccount reply: {other:?}"),
            ));
        }
    };

    // Seamless 24-hour Safety Vault routing for large public Pocket transfers that exceed the
    // on-chain Pocket's daily instant-tap cap (`amount > acct_daily_limit`) while allowed by the
    // user's wallet policy (`amount <= active_wallet_daily_limit` or unlowered v1 250 XCR cap).
    let min_vault_fee = min_vault_op_fee_bits(kp.public_key().scheme, fee);
    let vault_total_needed = amount
        .bits()
        .saturating_add(min_vault_fee.saturating_mul(2));
    if acct_found
        && amount > acct_daily_limit
        && (amount <= active_wallet_daily_limit
            || active_wallet_daily_limit >= xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT)
        && acct_balance.bits() >= vault_total_needed
    {
        if fee.is_zero() {
            return Ok(NodeRpcResponse::ContractReceipt {
                accepted: false,
                contract_id: Hash32::ZERO,
                amount,
                new_state_root: Hash32::ZERO,
                message: format!(
                    "transfer of {} exceeds Pocket instant-tap cap ({}) — pass a non-zero fee to queue via the 24-hour Safety Vault",
                    amount.format_symbolic(),
                    acct_daily_limit.format_symbolic()
                ),
            });
        }
        let dep_resp = crate::vault::vault_deposit_with_keypair(
            owner, &mut kp, amount, 86_400_000, fee, node_addr,
        )?;
        let NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id: dep_id,
            ..
        } = &dep_resp
        else {
            return Ok(dep_resp);
        };
        let dep_tx_hex = dep_id.to_hex();
        let queue_resp = crate::vault::vault_queue_withdrawal_with_keypair(
            owner,
            &mut kp,
            target_addr,
            amount,
            fee,
            node_addr,
        )?;
        return match queue_resp {
            NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                new_state_root,
                message,
                ..
            } => {
                crate::recipient_shield::remember_paid(seed, shield_to)?;
                if record_history {
                    EncryptedActivityLog::append_and_persist(
                        &cli_sidecar_path(wallet_path, "history"),
                        seed,
                        "sent",
                        amount,
                        contract_id.to_hex(),
                        memo,
                    );
                }
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    contract_id,
                    amount,
                    new_state_root,
                    message: format!(
                        "{message} — exceeds Pocket instant-tap cap ({}), queued via 24-hour Safety Vault cooling window and settles automatically in 24 hours (cancellable anytime with `vault-cancel`)",
                        acct_daily_limit.format_symbolic()
                    ),
                })
            }
            NodeRpcResponse::ContractReceipt {
                accepted: false,
                contract_id,
                new_state_root,
                message,
                ..
            } => {
                if record_history {
                    EncryptedActivityLog::append_and_persist(
                        &cli_sidecar_path(wallet_path, "history"),
                        seed,
                        "moved_out",
                        amount,
                        dep_tx_hex,
                        "24h Safety Vault deposit",
                    );
                }
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id,
                    amount: Amount::ZERO,
                    new_state_root,
                    message: format!(
                        "deposited {} into your 24-hour Safety Vault, but queuing withdrawal to {} was refused: {message} (funds remain safely in your Safety Vault; inspect with `vault-status`)",
                        amount.format_symbolic(),
                        target_addr.short_hex()
                    ),
                })
            }
            other => Ok(other),
        };
    }

    let free_ineligible =
        if crate::free_transfers::free_transfer_slots_remaining(&owner, now_unix) == 0 {
            Some("all daily free transfers already used today")
        } else if !acct_found {
            Some("sender account is not registered")
        } else if acct_balance.bits()
            < amount
                .bits()
                .saturating_add(xcr_sdk::FREE_TRANSFER_MIN_BALANCE_BITS)
        {
            Some("remaining balance would fall below the 1 XCR free-transfer minimum")
        } else {
            None
        };
    if free_ineligible.is_none() {
        let free_resp =
            cli_free_transfer_with_seed(seed, recipient_text, amount, now_unix, node_addr)?;
        if let NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            ..
        } = &free_resp
        {
            crate::recipient_shield::remember_paid(seed, shield_to)?;
            if record_history {
                EncryptedActivityLog::append_and_persist(
                    &cli_sidecar_path(wallet_path, "history"),
                    seed,
                    "sent",
                    amount,
                    contract_id.to_hex(),
                    memo,
                );
            }
        }
        // NEVER fall through to ParallelLanePay after signing & submitting a FreeDailyTransfer,
        // because an untrusted RPC could broadcast the free transfer while returning rejected.
        return Ok(free_resp);
    }

    if fee.is_zero() {
        return Ok(NodeRpcResponse::ContractReceipt {
            accepted: false,
            contract_id: Hash32::ZERO,
            amount,
            new_state_root: Hash32::ZERO,
            message: format!(
                "{} — pay the normal fee",
                free_ineligible.unwrap_or("free transfer unavailable")
            ),
        });
    }

    // All daily free transfers are used (or the transfer dips into the last 1.000000 XCR):
    // settle directly between Accounts on lane 1 paying the fee (honoring rotated account binding,
    // `C-30b`).
    let NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. } = rpc_call(
        node_addr,
        &NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: Some(owner),
            lane_id: 1,
        },
        DEFAULT_RPC_TIMEOUT,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected GetDeedsAndEndorsements reply",
        ));
    };
    let lane_fee = Amount::from_bits(fee.bits().max(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS));
    let tx_id = xcr_contracts::lanes::parallel_lane_pay_digest(
        &crate::cli_chain(),
        &owner,
        &target_addr,
        1,
        next_lane_seq,
        amount,
        lane_fee,
    );
    let signature_bytes = xcr_contracts::keys::sign_self_contained(&mut kp, tx_id.as_bytes());
    let sender = owner;
    let sender_pubkey = kp.public_key();
    let lane_resp = rpc_call(
        node_addr,
        &NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient: target_addr,
            lane_id: 1,
            lane_seq: next_lane_seq,
            amount,
            fee: lane_fee,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    if let NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id,
        ..
    } = &lane_resp
    {
        crate::recipient_shield::remember_paid(seed, shield_to)?;
        if record_history {
            EncryptedActivityLog::append_and_persist(
                &cli_sidecar_path(wallet_path, "history"),
                seed,
                "sent",
                amount,
                contract_id.to_hex(),
                memo,
            );
        }
    }
    Ok(lane_resp)
}

/// Pays `amount` to `to` the way `choice` and the network's rules say (see [`route_payment`]):
/// privately through the pool, after an auto-shield, or publicly from the Account.
pub fn cli_pay(
    wallet_path: &WalletFile,
    to: &str,
    amount: Amount,
    memo: &str,
    fee: Amount,
    node_addr: SocketAddr,
    choice: PayChoice,
) -> io::Result<PaySent> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let direct_target = if matches!(choice, PayChoice::Public) || !is_private_address(to) {
        parse_public_account_target(to, amount, memo)?
    } else {
        None
    };
    let effective_amount = direct_target
        .as_ref()
        .map_or(amount, |(_, _, final_amt, _)| *final_amt);
    let (seed_early, role_early) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    enforce_wallet_lowered_daily_limit(
        wallet_path.path(),
        !role_early.is_decoy(),
        effective_amount,
        now_unix,
    )?;

    let route = route_payment(to, choice, cli_pool_deposits_open(node_addr)?)
        .map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?;
    if let PayRoute::Public { .. } = route {
        if let Some((target_addr, rcpt_text, final_amount, final_memo)) = direct_target {
            let shield_to = crate::recipient_shield::ShieldTo {
                text: Some(to.trim()),
                private: None,
                address: Some(target_addr),
            };
            crate::recipient_shield::gate(seed_early.as_bytes(), &shield_to, final_amount)?;
            let started = Instant::now();
            let answer = pay_public_account_direct(
                wallet_path,
                seed_early.as_bytes(),
                !role_early.is_decoy(),
                &rcpt_text,
                target_addr,
                &shield_to,
                final_amount,
                fee,
                &final_memo,
                node_addr,
            )?;
            return Ok(PaySent {
                route,
                shield: None,
                answer,
                confirmed_in: started.elapsed(),
            });
        }
        let started = Instant::now();
        // Default public stealth payments to compact 0-range-proof fast-pay (`IFR-11`), saving
        // 672 B per packet, skipping client Bulletproof CPU, and supporting arbitrary `u128` sums.
        let answer = crate::cli_send_compact_fast_payment_with_memo(
            wallet_path,
            to.as_bytes(),
            amount,
            fee,
            memo,
            node_addr,
        )?;
        return Ok(PaySent {
            route,
            shield: None,
            answer,
            confirmed_in: started.elapsed(),
        });
    }
    let (seed, role) = (seed_early, role_early);
    let shield_to = crate::recipient_shield::ShieldTo::text(to);
    crate::recipient_shield::gate(seed.as_bytes(), &shield_to, amount)?;
    let shield = cli_auto_shield(wallet_path, fee, node_addr)?;
    if !role.is_decoy()
        && let AutoShield::Shielded {
            amount: shielded_amt,
            tx_id,
        } = &shield
    {
        EncryptedActivityLog::append_and_persist(
            &cli_sidecar_path(wallet_path, "history"),
            seed.as_bytes(),
            xcr_sdk::KIND_TO_PRIVATE,
            *shielded_amt,
            tx_id.to_hex(),
            "auto-shield",
        );
    }
    let base_fee_bits = cli_pool_base_fee_bits(node_addr);
    let est_fee_bits = fee
        .bits()
        .max(cli_pool_min_fee_bits_for_len(96 * 1024, base_fee_bits));
    let est_fee = Amount::from_bits(est_fee_bits);
    let need = amount.bits().saturating_add(est_fee_bits);
    let have = cli_pool_scan(wallet_path, node_addr)?.unspent_value();
    if have < need {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "your private balance ({}) cannot cover this payment and its fee ({}): shield \
                 more first (`xcr-cli pool-shield --amount <XCR>`, or raise `xcr-cli pool-target`), \
                 or pay a public address with --public",
                Amount::from_bits(have).format_symbolic(),
                Amount::from_bits(need).format_symbolic(),
            ),
        ));
    }
    let view = consolidate_until_covered(wallet_path, need, est_fee, node_addr)?;
    let tx = build_pool_tx_with_weight_fee(base_fee_bits, fee, |eff_fee| {
        build_spend_tx(
            wallet_path,
            &view,
            Some((to, amount, memo.as_bytes())),
            None,
            eff_fee,
        )
    })?;
    let started = Instant::now();
    let answer = submit(node_addr, &tx)?;
    if let NodeRpcResponse::ContractReceipt {
        accepted: true,
        contract_id,
        ..
    } = &answer
    {
        crate::recipient_shield::remember_paid(seed.as_bytes(), &shield_to)?;
        if !role.is_decoy() {
            EncryptedActivityLog::append_and_persist(
                &cli_sidecar_path(wallet_path, "history"),
                seed.as_bytes(),
                xcr_sdk::KIND_SENT,
                amount,
                contract_id.to_hex(),
                memo,
            );
        }
    }
    Ok(PaySent {
        route,
        shield: Some(shield),
        answer,
        confirmed_in: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const SHIELDED: &str = "address/shielded:00";
    const PUBLIC: &str = "xcr:stealth:00";

    /// Proves CLAIM-PRIV-01: once the pool takes deposits a payment is private unless the payer
    /// chooses public; a public address is refused by default rather than paid publicly in
    /// silence; while deposits are closed payments stay public and say why.
    #[test]
    fn payments_are_private_by_default_once_the_pool_opens() {
        assert_eq!(
            route_payment(SHIELDED, PayChoice::Default, true),
            Ok(PayRoute::Private)
        );
        assert_eq!(
            route_payment(PUBLIC, PayChoice::Default, true),
            Err(ASK_FOR_PRIVATE_ADDRESS)
        );
        assert_eq!(
            route_payment(PUBLIC, PayChoice::Public, true),
            Ok(PayRoute::Public { why: None })
        );
        assert_eq!(
            route_payment(SHIELDED, PayChoice::Public, true),
            Err(PRIVATE_ADDRESS_ONLY_PRIVATE)
        );
        assert_eq!(
            route_payment(PUBLIC, PayChoice::Default, false),
            Ok(PayRoute::Public {
                why: Some(PUBLIC_UNTIL_POOL_OPENS)
            })
        );
        // Both Mainnet and devnets take shielded-pool deposits from genesis.
        assert!(pool_deposits_open(NetworkProfile::Mainnet, EpochId(0)));
        assert!(pool_deposits_open(NetworkProfile::LocalDevnet, EpochId(0)));
    }

    /// Auto-shield moves the gap up to the target, never more than the Account holds or its
    /// daily limit allows, and nothing not worth the fee.
    #[test]
    fn auto_shield_tops_up_to_the_target_and_no_further() {
        let a = Amount::from_bits;
        let fee = a(500);
        assert_eq!(
            auto_shield_amount(a(10_000), a(4_000), a(50_000), a(100_000), fee),
            Some(a(6_000))
        );
        assert_eq!(
            auto_shield_amount(a(10_000), a(0), a(3_000), a(100_000), fee),
            Some(a(3_000))
        );
        assert_eq!(
            auto_shield_amount(a(10_000), a(0), a(50_000), a(2_000), fee),
            Some(a(2_000))
        );
        assert_eq!(
            auto_shield_amount(a(10_000), a(9_800), a(50_000), a(100_000), fee),
            None
        );
        assert_eq!(
            auto_shield_amount(a(10_000), a(12_000), a(50_000), a(100_000), fee),
            None
        );
        assert_eq!(
            auto_shield_amount(a(0), a(0), a(50_000), a(100_000), fee),
            None
        );
    }

    #[test]
    fn the_target_is_kept_beside_the_wallet() {
        let dir = std::env::temp_dir().join(format!("xcr-pooltarget-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let wallet = dir.join("w.wallet");
        assert_eq!(load_pool_target(&wallet).unwrap(), None);
        save_pool_target(&wallet, Amount::from_bits(0)).unwrap();
        assert_eq!(load_pool_target(&wallet).unwrap(), Some(Amount::ZERO));
        assert_eq!(pool_target_path(&wallet), dir.join("w.wallet.pooltarget"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cli_pay_public_routes_payable_address_directly_and_stealth_via_bulletproof() {
        use std::thread;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!("xcr-cli-pay-route-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let wallet = WalletFile::new(dir.join("payer.wallet"));
        crate::save_wallet_seed(&wallet, &[0x21; 32]).unwrap();

        let target_account = Address::from_bytes([0x7b; 32]);
        let payable_text = xcr_crypto::format_payable_address(&target_account);
        let stealth_uri = xcr_sdk::stealth_keypair(&[0x39; 32])
            .meta_address()
            .to_uri();

        let mut server =
            DatagramEndpoint::bind_loopback(0xa101, Duration::from_millis(400)).unwrap();
        let server_addr = server.local_addr();

        let expected_account = target_account;
        let server_thread = thread::spawn(move || {
            let mut saw_free_transfer = false;
            let mut saw_bulletproof = false;
            while !(saw_free_transfer && saw_bulletproof) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: EpochId(0),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 1,
                        state_root: Hash32::from_bytes([0x11; 32]),
                        validator_address: Address::from_bytes([0x01; 32]),
                    },
                    NodeRpcRequest::FreeDailyTransfer {
                        tx_id,
                        recipient,
                        amount,
                        ..
                    } => {
                        assert_eq!(recipient, expected_account);
                        saw_free_transfer = true;
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: tx_id,
                            amount,
                            new_state_root: Hash32::from_bytes([0x12; 32]),
                            message: "settled free transfer".to_owned(),
                        }
                    }
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(100).unwrap(),
                        nonce: 0,
                        daily_limit: Amount::from_credits(250).unwrap(),
                    },
                    NodeRpcRequest::SubmitBulletproofFastPay { tx, .. } => {
                        saw_bulletproof = true;
                        NodeRpcResponse::FastPayReceipt {
                            accepted: true,
                            tx_id: tx.id,
                            finality_latency_ms: 12,
                            fee_worker: Amount::from_bits(425),
                            fee_burned: Amount::from_bits(75),
                            new_state_root: Hash32::from_bytes([0x13; 32]),
                            message: "accepted".to_owned(),
                        }
                    }
                    NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
                        NodeRpcResponse::AckStealthAnnounce
                    }
                    other => panic!("unexpected RPC in cli_pay routing test: {other:?}"),
                };
                server
                    .send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
            // Drain optional stealth memo announcement if it arrives after FastPayReceipt:
            if let Ok((src, pkt)) = server.recv_packet()
                && matches!(
                    NodeRpcRequest::decode(&pkt.frame.payload),
                    Some(NodeRpcRequest::AnnounceStealthOutputV3 { .. })
                )
            {
                let _ = server.send_1rtt_raw(
                    src,
                    ChannelTag::ClientRpcResponse,
                    &NodeRpcResponse::AckStealthAnnounce.encode(),
                );
            }
        });

        // 1. Public route (`--public` works on every network profile) to `address:...` dispatches
        // directly to the Account (`FreeDailyTransfer` -> `ContractReceipt`):
        let sent_public = cli_pay(
            &wallet,
            &payable_text,
            Amount::from_credits(5).unwrap(),
            "invoice-1",
            Amount::from_bits(500),
            server_addr,
            PayChoice::Public,
        )
        .unwrap();
        assert_eq!(sent_public.route, PayRoute::Public { why: None });
        assert!(sent_public.shield.is_none());
        assert!(matches!(
            sent_public.answer,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));

        // 2. Public route (`--public`) to a stealth URI (`address/private:...`) continues using
        // `cli_send_bulletproof_payment_with_memo` (`FastPayReceipt`):
        let sent_stealth = cli_pay(
            &wallet,
            &stealth_uri,
            Amount::from_credits(3).unwrap(),
            "coffee",
            Amount::from_bits(500),
            server_addr,
            PayChoice::Public,
        )
        .unwrap();
        assert_eq!(sent_stealth.route, PayRoute::Public { why: None });
        assert!(sent_stealth.shield.is_none());
        assert!(matches!(
            sent_stealth.answer,
            NodeRpcResponse::FastPayReceipt { accepted: true, .. }
        ));

        server_thread.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
