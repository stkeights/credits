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

//! The Safety Vault: deposits, queued withdrawals and the emergency undo.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, VaultDepositWire, VaultInfoWire, VaultQueueWire};
use xcr_primitives::{Address, Amount, ChainDomain, MIN_BASE_FEE_BITS, PendingWithdrawal};
use xcr_sdk::{
    AccountBook, parse_decimal_xcr, sign_vault_owner, vault_deposit_digest,
    vault_queue_withdrawal_digest,
};

use super::command::UserCommand;
use super::dispatch::CommandCtx;
use super::display::now_unix_secs;
use super::history::with_book;
use super::persist::{format_vault_state_body, write_vault_state_for_mode};
use super::snapshot::{
    ActiveNetworkMode, SharedUiState, mode_net_tag, mutate_state, read_state, set_toast,
};
use super::{UnlockedSeed, fallback_rpc_endpoint};

/// What the history calls the Safety Vault.
pub(crate) const VAULT_REFERENCE: &str = "Safety Vault";

/// The session feed's words for a withdrawal home landing in the Account.
pub(crate) const VAULT_RETURN_WORDS: &str = "Came back from the Safety Vault";

/// Writes down the network fee of a Safety Vault transaction, and nothing else. The poller
/// counts Account plus Safety Vault (queued withdrawals included), so moving XCR between them
/// changes that total only by the fee. Writing the amount moved would leave the next reading to
/// explain it as an incoming payment.
pub(crate) fn record_vault_fee(book: &mut AccountBook, seed: &[u8; 32], fee: Amount, memo: &str) {
    if !fee.is_zero() {
        book.record(seed, xcr_sdk::KIND_FEE_OR_OTHER, fee, VAULT_REFERENCE, memo);
    }
}

/// Queued withdrawals to another address that the node has paid out: in `before`, gone from
/// `after`, with their cooling window over by the node's clock. A cancel can only come inside
/// the window, so it is never taken for a payout. A withdrawal home leaves Account plus Safety
/// Vault as it was, so it is not one either.
pub(crate) fn paid_out<'a>(
    before: &'a [PendingWithdrawal],
    after: &'a VaultInfoWire,
    owner: Address,
) -> impl Iterator<Item = &'a PendingWithdrawal> {
    before.iter().filter(move |w| {
        w.destination != owner
            && w.unlock_at_ms <= after.now_ms
            && !after.pending.iter().any(|p| p.0 == w.id)
    })
}

/// XCR the Safety Vault paid back home since `before`: queued withdrawals to `owner` itself,
/// gone from `after` with their cooling window over by the node's clock (as [`paid_out`]).
pub(crate) fn returned_home(
    before: &[PendingWithdrawal],
    after: &VaultInfoWire,
    owner: Address,
) -> Amount {
    before
        .iter()
        .filter(|w| {
            w.destination == owner
                && w.unlock_at_ms <= after.now_ms
                && !after.pending.iter().any(|p| p.0 == w.id)
        })
        .fold(Amount::ZERO, |s, w| s.saturating_add(w.amount))
}

/// The queued withdrawals the session feed last saw, kept apart from the history's memory
/// ([`VAULT_SEEN`]) because the feed reads the Safety Vault while locked too.
static FEED_VAULT_SEEN: Mutex<SeenPending> = Mutex::new(None);

/// How much of an Account increase read now came back from the Safety Vault, for the session
/// feed, which then says so instead of "Received or earned". `vault` is read in the same tick as
/// the Account. Before the first reading this run, the withdrawals the screen shows stand in.
pub(crate) fn feed_returned_home(
    owner: Address,
    mode: ActiveNetworkMode,
    vault: &VaultInfoWire,
    state: &SharedUiState,
) -> Amount {
    if vault.owner != owner {
        return Amount::ZERO;
    }
    let mut seen = FEED_VAULT_SEEN.lock().unwrap();
    let before = match seen.take() {
        Some((a, m, pending)) if a == owner && m == mode => pending,
        _ => {
            let st = read_state(state);
            if st.active_mode == mode && st.account_address == owner {
                st.vault.pending.clone()
            } else {
                Vec::new()
            }
        }
    };
    let home = returned_home(&before, vault, owner);
    *seen = Some((
        owner,
        mode,
        crate::state::vault_state_from_wire(vault).pending,
    ));
    home
}

/// Writes down XCR the Safety Vault paid out to another address: money out, like a payment.
pub(crate) fn record_paid_out(book: &mut AccountBook, seed: &[u8; 32], w: &PendingWithdrawal) {
    book.record(
        seed,
        xcr_sdk::KIND_SENT,
        w.amount,
        w.destination.to_string(),
        "Paid out from the Safety Vault",
    );
}

/// The queued withdrawals the last balance reading saw, for the wallet and network it was of.
type SeenPending = Option<(Address, ActiveNetworkMode, Vec<PendingWithdrawal>)>;
static VAULT_SEEN: Mutex<SeenPending> = Mutex::new(None);

/// One balance reading into the wallet's history: XCR the Safety Vault paid out to others since
/// the last reading, then Account plus Safety Vault (queued withdrawals included), so moving XCR
/// into the Safety Vault and back home is never taken for income. `vault` is read from the node
/// in the same tick as `account`: a total with a Safety Vault not yet read would be too small, and
/// the next one would look like income. Returns what the history wrote, for the alert.
pub(crate) fn observe_with_vault(
    app_dir: &Path,
    owner: Address,
    mode: ActiveNetworkMode,
    seed: &[u8; 32],
    account: Amount,
    vault: &VaultInfoWire,
    state: &SharedUiState,
) -> Option<(&'static str, Amount)> {
    if vault.owner != owner {
        return None;
    }
    with_book(app_dir, owner, mode, |b| {
        let mut seen = VAULT_SEEN.lock().unwrap();
        let shown_pending = || {
            let st = read_state(state);
            if st.active_mode == mode && st.account_address == owner {
                st.vault.pending.clone()
            } else {
                Vec::new()
            }
        };
        observe_in(
            b,
            &mut seen,
            shown_pending,
            (owner, mode),
            seed,
            account,
            vault,
        )
    })
}

/// [`observe_with_vault`] on a given history and memory of the last reading. Before the first
/// reading this run, the withdrawals the screen shows (the last ones read, kept on disk) stand in.
fn observe_in(
    book: &mut AccountBook,
    seen: &mut SeenPending,
    shown_pending: impl FnOnce() -> Vec<PendingWithdrawal>,
    (owner, mode): (Address, ActiveNetworkMode),
    seed: &[u8; 32],
    account: Amount,
    vault: &VaultInfoWire,
) -> Option<(&'static str, Amount)> {
    let before = match seen.take() {
        Some((a, m, pending)) if a == owner && m == mode => pending,
        _ => shown_pending(),
    };
    for w in paid_out(&before, vault, owner) {
        record_paid_out(book, seed, w);
    }
    *seen = Some((
        owner,
        mode,
        crate::state::vault_state_from_wire(vault).pending,
    ));
    let in_vault = vault
        .pending
        .iter()
        .fold(vault.balance, |s, w| s.saturating_add(w.2));
    book.observe(seed, account.saturating_add(in_vault))
}

/// Syncs live on-chain `VaultState` and metadata-only owner `LegacyOwnerStatusWire` for `(owner, mode)`,
/// guarding against stale cross-network poll replies.
pub(crate) fn refresh_vault_and_legacy_from_node(
    app_dir: &Path,
    mode: ActiveNetworkMode,
    owner: Address,
    seed: &[u8; 32],
    primary: SocketAddr,
    fallback: SocketAddr,
    state: &SharedUiState,
) {
    if let Ok(info) = xcr_wallet::vault::fetch_vault_state(primary, &owner)
        .or_else(|_| xcr_wallet::vault::fetch_vault_state(fallback, &owner))
    {
        let synced_vault = crate::state::vault_state_from_wire(&info);
        let body = format_vault_state_body(&synced_vault);
        let accepted = mutate_state(state, |st| {
            if st.active_mode == mode && st.account_address == owner {
                st.vault = synced_vault;
                st.vault_onchain = true;
                true
            } else {
                false
            }
        });
        if accepted {
            write_vault_state_for_mode(app_dir, mode, &body);
        }
    }

    if let Ok(leg_st) = xcr_wallet::inheritance::fetch_legacy_owner_status_with_seed(seed, primary)
        .or_else(|_| xcr_wallet::inheritance::fetch_legacy_owner_status_with_seed(seed, fallback))
    {
        mutate_state(state, |st| {
            if st.active_mode == mode && st.account_address == owner {
                st.legacy.owner_status = Some(leg_st);
            }
        });
    }
}

/// Checks whether this device holds an active WOTS+ Guardian key for `seed` on `mode`, updating
/// `st.guardian` in place and returning `(PaymentsCtx, has_ready_wots_guardian)`.
pub(crate) fn probe_device_wots_guardian<'a>(
    app_dir: &'a Path,
    mode: ActiveNetworkMode,
    seed: [u8; 32],
    node: SocketAddr,
    state: &SharedUiState,
) -> (xcr_wallet::payments::PaymentsCtx<'a>, bool) {
    let ctx = xcr_wallet::payments::PaymentsCtx {
        seed: Some(seed),
        node,
        dir: app_dir,
        network: mode_net_tag(mode),
        now_unix: now_unix_secs(),
    };
    let mut g_view = read_state(state).guardian.clone();
    let _ = xcr_wallet::guardian::run(
        xcr_wallet::guardian::GuardianAction::Refresh,
        &ctx,
        &mut g_view,
    );
    let ready = matches!(
        g_view.status,
        xcr_wallet::guardian::GuardianStatus::Ready { .. }
    );
    mutate_state(state, |st| {
        if st.active_mode == mode {
            st.guardian = g_view;
        }
    });
    (ctx, ready)
}

/// Builds and signs a contract [`NodeRpcRequest`] whose fee is guaranteed to satisfy
/// `xcr_state_transition::consensus_dispatch::weight_scaled_fee` at `base_fee_bits` (including
/// post-lattice `SLH-DSA-256s` `0x07` ~30 KB signatures).
fn build_weighted_vault_request(
    base_fee_bits: u128,
    mut build: impl FnMut(Amount) -> NodeRpcRequest,
) -> (NodeRpcRequest, Amount) {
    let mut fee = Amount::from_bits(base_fee_bits);
    for _ in 0..3 {
        let req = build(fee);
        let needed =
            xcr_state_transition::consensus_dispatch::weight_scaled_fee(&req, base_fee_bits);
        if fee >= needed {
            return (req, fee);
        }
        fee = needed;
    }
    let req = build(fee);
    (req, fee)
}

fn build_vault_deposit_request(
    chain: &ChainDomain,
    owner: Address,
    kp: &mut xcr_crypto::Keypair,
    amount: Amount,
    timelock_ms: u64,
    salt: [u8; 16],
) -> (NodeRpcRequest, Amount) {
    let owner_pubkey = kp.public_key();
    build_weighted_vault_request(MIN_BASE_FEE_BITS, |fee| {
        let tx_id = vault_deposit_digest(chain, &owner, amount, timelock_ms, fee, &salt);
        let sig = sign_vault_owner(kp, &tx_id);
        NodeRpcRequest::VaultDeposit(VaultDepositWire {
            tx_id,
            owner,
            owner_pubkey,
            amount,
            timelock_ms,
            fee,
            salt,
            sig,
        })
    })
}

fn build_vault_queue_request(
    chain: &ChainDomain,
    owner: Address,
    kp: &mut xcr_crypto::Keypair,
    destination: Address,
    amount: Amount,
    salt: [u8; 16],
) -> (NodeRpcRequest, Amount) {
    let owner_pubkey = kp.public_key();
    build_weighted_vault_request(MIN_BASE_FEE_BITS, |fee| {
        let tx_id = vault_queue_withdrawal_digest(chain, &owner, &destination, amount, fee, &salt);
        let sig = sign_vault_owner(kp, &tx_id);
        NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
            tx_id,
            owner,
            owner_pubkey,
            destination,
            amount,
            fee,
            salt,
            sig,
        })
    })
}

pub(super) fn handle_vault_deposit(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::VaultDeposit { amount_str } = cmd else {
        unreachable!("dispatched by command")
    };
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };
    let Some(amt) = parse_decimal_xcr(&amount_str).filter(|a| !a.is_zero()) else {
        mutate_state(state, |st| {
            set_toast(st, "Enter a valid amount (e.g. 10.00).", false);
        });
        return;
    };
    let snap = read_state(state);
    let mode = snap.active_mode;
    let owner = snap.account_address;
    let primary = ctx.wallet_rpc_endpoint(mode);
    let fallback = fallback_rpc_endpoint(mode);
    // Build and sign ONCE with a single salt so a UDP timeout fallback never double-deposits.
    let pin_wallet = app_dir.join("wallet.dat");
    let (_, mut kp, _) =
        xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), &seed);
    let timelock_ms = xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS;
    let salt = xcr_crypto::os_random_16();
    let (req, fee) =
        build_vault_deposit_request(&mode.chain_domain(), owner, &mut kp, amt, timelock_ms, salt);
    if amt.saturating_add(fee) > snap.available_wallet_balance() {
        mutate_state(state, |st| {
            set_toast(
                st,
                "Enter an amount up to your available balance, less the network fee.",
                false,
            );
        });
        return;
    }
    let timeout = std::time::Duration::from_secs(5);
    let res = xcr_p2p::rpc_call(primary, &req, timeout)
        .or_else(|_| xcr_p2p::rpc_call(fallback, &req, timeout));
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => {
            with_book(app_dir, owner, mode, |b| {
                record_vault_fee(b, &seed, fee, "Fee for moving XCR into the Safety Vault");
            });
            refresh_vault_and_legacy_from_node(
                app_dir, mode, owner, &seed, primary, fallback, state,
            );
            mutate_state(state, |st| {
                if st.active_mode == mode && st.vault_onchain {
                    st.balance = st
                        .balance
                        .checked_sub(amt.saturating_add(fee))
                        .unwrap_or(st.balance);
                }
                set_toast(
                    st,
                    format!(
                        "Moved {} into your 24-Hour Safety Vault ({message}).",
                        amt.format_display()
                    ),
                    true,
                );
            });
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault deposit: {message}"), false);
            });
        }
        Ok(other) => {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!("Unexpected Safety Vault reply: {other:?}"),
                    false,
                );
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault deposit failed: {e}"), false);
            });
        }
    }
}

pub(crate) fn submit_vault_queue_withdraw(
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    destination_opt: Option<&str>,
    amount_str: &str,
    primary: SocketAddr,
    fallback: SocketAddr,
) {
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };
    let Some(amt) = parse_decimal_xcr(amount_str).filter(|a| !a.is_zero()) else {
        mutate_state(state, |st| {
            set_toast(st, "Enter a valid withdrawal amount.", false);
        });
        return;
    };
    let snap = read_state(state);
    if amt > snap.vault.balance {
        mutate_state(state, |st| {
            set_toast(st, "Amount exceeds parked Safety Vault balance.", false);
        });
        return;
    }
    let mode = snap.active_mode;
    let owner = snap.account_address;
    let pin_wallet = app_dir.join("wallet.dat");
    let dest = match destination_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_dest) => match xcr_wallet::cli_resolve_account_address_for_wallet(
            Some(&pin_wallet),
            raw_dest,
            primary,
        )
        .or_else(|_| {
            xcr_wallet::cli_resolve_account_address_for_wallet(
                Some(&pin_wallet),
                raw_dest,
                fallback,
            )
        }) {
            Ok(a) => a,
            Err(e) => {
                mutate_state(state, |st| {
                    set_toast(st, format!("Invalid withdrawal destination: {e}"), false);
                });
                return;
            }
        },
        None => owner,
    };
    // Build and sign ONCE with a single salt so a UDP timeout fallback never double-queues.
    let (_, mut kp, _) =
        xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), &seed);
    let salt = xcr_crypto::os_random_16();
    let (req, fee) =
        build_vault_queue_request(&mode.chain_domain(), owner, &mut kp, dest, amt, salt);
    let timeout = std::time::Duration::from_secs(5);
    let res = xcr_p2p::rpc_call(primary, &req, timeout)
        .or_else(|_| xcr_p2p::rpc_call(fallback, &req, timeout));
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => {
            // Only the fee leaves now. A withdrawal home changes nothing more; one to another
            // address is written down when the node pays it out (see `paid_out`).
            with_book(app_dir, owner, mode, |b| {
                record_vault_fee(b, &seed, fee, "Fee for a Safety Vault withdrawal");
            });
            refresh_vault_and_legacy_from_node(
                app_dir, mode, owner, &seed, primary, fallback, state,
            );
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "Queued Safety Vault withdrawal of {} ({message}).",
                        amt.format_display()
                    ),
                    true,
                );
            });
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault withdrawal: {message}"), false);
            });
        }
        Ok(other) => {
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!("Unexpected Safety Vault reply: {other:?}"),
                    false,
                );
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Safety Vault withdrawal failed: {e}"), false);
            });
        }
    }
}

pub(super) fn handle_vault_queue_withdraw(cmd: UserCommand, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let UserCommand::VaultQueueWithdraw { amount_str } = cmd else {
        unreachable!("dispatched by command")
    };
    let mode = read_state(state).active_mode;
    let primary = ctx.wallet_rpc_endpoint(mode);
    let fallback = fallback_rpc_endpoint(mode);
    submit_vault_queue_withdraw(
        app_dir,
        state,
        unlocked_seed,
        None,
        &amount_str,
        primary,
        fallback,
    );
}

pub(super) fn handle_vault_emergency_undo(id: u64, ctx: &CommandCtx<'_>) {
    let CommandCtx {
        state,
        unlocked_seed,
        ..
    } = *ctx;
    let app_dir = &ctx.data_dir();
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };
    let snap = read_state(state);
    let mode = snap.active_mode;
    let owner = snap.account_address;
    let primary = ctx.wallet_rpc_endpoint(mode);
    let fallback = fallback_rpc_endpoint(mode);

    let (g_ctx, wots_ready) = probe_device_wots_guardian(app_dir, mode, seed, primary, state);
    let mut used_wots = false;
    let res = if wots_ready {
        match xcr_wallet::vault::vault_emergency_cancel_with_seed(&seed, id, Some(&g_ctx), primary)
        {
            Ok(resp @ NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                used_wots = true;
                Ok(resp)
            }
            _ => xcr_wallet::vault::vault_emergency_cancel_with_seed(&seed, id, None, primary)
                .or_else(|_| {
                    xcr_wallet::vault::vault_emergency_cancel_with_seed(&seed, id, None, fallback)
                }),
        }
    } else {
        xcr_wallet::vault::vault_emergency_cancel_with_seed(&seed, id, None, primary).or_else(
            |_| xcr_wallet::vault::vault_emergency_cancel_with_seed(&seed, id, None, fallback),
        )
    };

    if used_wots {
        let _ = probe_device_wots_guardian(app_dir, mode, seed, primary, state);
    }

    // An emergency cancel costs no fee and keeps the XCR in the Safety Vault, so Account plus
    // Safety Vault stays as it was and there is nothing to write down.
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            amount,
            message,
            ..
        }) => {
            refresh_vault_and_legacy_from_node(
                app_dir, mode, owner, &seed, primary, fallback, state,
            );
            mutate_state(state, |st| {
                set_toast(
                    st,
                    format!(
                        "Emergency cancel complete: restored {} to Safety Vault ({message}).",
                        amount.format_display()
                    ),
                    true,
                );
            });
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Cancel error: {message}"), false);
            });
        }
        Ok(other) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Unexpected cancel reply: {other:?}"), false);
            });
        }
        Err(e) => {
            mutate_state(state, |st| {
                set_toast(st, format!("Emergency cancel failed: {e}"), false);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use xcr_p2p::VaultInfoWire;
    use xcr_primitives::{Address, Amount, BITS_PER_CREDIT, PendingWithdrawal};
    use xcr_sdk::{AccountBook, KIND_RECEIVED};

    use super::{SeenPending, observe_in, record_vault_fee, returned_home};
    use crate::backend::ActiveNetworkMode;
    use crate::backend::history::count_the_safety_vault_from_now;
    use crate::backend::tax::prices::PriceBook;
    use crate::backend::tax::report::{Flow, Method, build, utc_year};
    use crate::backend::worker::now_secs;

    const SEED: [u8; 32] = [7; 32];
    const MODE: ActiveNetworkMode = ActiveNetworkMode::PracticeTestnet;

    fn xcr(n: u64) -> Amount {
        Amount::from_bits(u128::from(n) * BITS_PER_CREDIT)
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("xcr-desktop-vault-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn wire(
        owner: Address,
        balance: Amount,
        pending: &[&PendingWithdrawal],
        now_ms: u64,
    ) -> VaultInfoWire {
        VaultInfoWire {
            owner,
            balance,
            timelock_ms: 0,
            now_ms,
            has_active_guardian: false,
            pending: pending
                .iter()
                .map(|w| (w.id, w.destination, w.amount, w.unlock_at_ms))
                .collect(),
            next_withdrawal_id: 9,
        }
    }

    /// One poller reading, given a few readings for a recorded change to show.
    fn reading(
        book: &mut AccountBook,
        seen: &mut SeenPending,
        vault: &VaultInfoWire,
        account: Amount,
    ) -> Option<(&'static str, Amount)> {
        (0..4).find_map(|_| {
            observe_in(
                book,
                seen,
                Vec::new,
                (vault.owner, MODE),
                &SEED,
                account,
                vault,
            )
        })
    }

    #[test]
    fn a_deposit_and_a_withdrawal_home_are_no_income() {
        let dir = temp_dir("home");
        let mut book = AccountBook::open(dir.join("history-me-practice.dat"));
        let mut seen: SeenPending = None;
        let me = Address::from_bytes([1; 32]);
        let shop = Address::from_bytes([2; 32]);
        let fee = Amount::from_bits(1_000);
        let now_ms = now_secs() * 1_000;
        let less = |a: Amount, n: u64| {
            a.checked_sub(Amount::from_bits(1_000 * u128::from(n)))
                .unwrap()
        };

        // 100 XCR in the Account, nothing in the Safety Vault.
        let empty = wire(me, Amount::ZERO, &[], now_ms);
        assert_eq!(reading(&mut book, &mut seen, &empty, xcr(100)), None);

        // Move 40 in: the total drops by the fee only.
        record_vault_fee(
            &mut book,
            &SEED,
            fee,
            "Fee for moving XCR into the Safety Vault",
        );
        let parked = wire(me, xcr(40), &[], now_ms);
        assert_eq!(
            reading(&mut book, &mut seen, &parked, less(xcr(60), 1)),
            None
        );

        // Queue all 40 home; the node pays it into the Account after the cooling window.
        record_vault_fee(&mut book, &SEED, fee, "Fee for a Safety Vault withdrawal");
        let home = PendingWithdrawal {
            id: 1,
            destination: me,
            amount: xcr(40),
            unlock_at_ms: now_ms + 10,
        };
        let queued = wire(me, Amount::ZERO, &[&home], now_ms);
        assert_eq!(
            reading(&mut book, &mut seen, &queued, less(xcr(60), 2)),
            None
        );
        let released = wire(me, Amount::ZERO, &[], now_ms + 20);
        assert_eq!(
            reading(&mut book, &mut seen, &released, less(xcr(100), 2)),
            None
        );

        // 30 more in and queued to a shop; cancelled once inside the window, then paid out.
        record_vault_fee(
            &mut book,
            &SEED,
            fee,
            "Fee for moving XCR into the Safety Vault",
        );
        record_vault_fee(&mut book, &SEED, fee, "Fee for a Safety Vault withdrawal");
        let to_shop = PendingWithdrawal {
            id: 2,
            destination: shop,
            amount: xcr(30),
            unlock_at_ms: now_ms + 50,
        };
        let queued = wire(me, Amount::ZERO, &[&to_shop], now_ms + 30);
        assert_eq!(
            reading(&mut book, &mut seen, &queued, less(xcr(70), 4)),
            None
        );
        let cancelled = wire(me, xcr(30), &[], now_ms + 40);
        assert_eq!(
            reading(&mut book, &mut seen, &cancelled, less(xcr(70), 4)),
            None
        );
        let again = PendingWithdrawal {
            id: 3,
            unlock_at_ms: now_ms + 70,
            ..to_shop.clone()
        };
        record_vault_fee(&mut book, &SEED, fee, "Fee for a Safety Vault withdrawal");
        let queued = wire(me, Amount::ZERO, &[&again], now_ms + 60);
        assert_eq!(
            reading(&mut book, &mut seen, &queued, less(xcr(70), 5)),
            None
        );
        let paid = wire(me, Amount::ZERO, &[], now_ms + 80);
        assert_eq!(reading(&mut book, &mut seen, &paid, less(xcr(70), 5)), None);

        let history = book.entries(&SEED);
        assert!(
            history.iter().all(|e| e.kind != KIND_RECEIVED),
            "{history:?}"
        );
        let sent: Vec<_> = history
            .iter()
            .filter(|e| e.kind == xcr_sdk::KIND_SENT)
            .collect();
        assert_eq!(sent.len(), 1, "only the payout to the shop is money out");
        assert_eq!(sent[0].amount, xcr(30));
        assert_eq!(sent[0].reference, shop.to_string());

        let year = utc_year(now_secs());
        let report = build(&history, &PriceBook::default(), year, "USD", Method::Fifo);
        assert_eq!(report.totals.received, 0);
        assert!(report.rows.iter().all(|r| r.flow != Flow::In));
        assert_eq!(
            report.rows.iter().filter(|r| r.flow == Flow::Fee).count(),
            5
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn xcr_already_in_the_safety_vault_is_not_income_after_the_update() {
        let dir = temp_dir("update");
        let history = dir.join("history-me-practice.dat");
        let me = Address::from_bytes([3; 32]);
        // The last reading from before counted the Account alone: 60 XCR, with 40 in the vault.
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        std::fs::write(
            history.with_extension("balance"),
            xcr(60).bits().to_string(),
        )
        .unwrap();
        count_the_safety_vault_from_now(&history);
        let mut book = AccountBook::open(&history);
        let mut seen: SeenPending = None;
        let parked = wire(me, xcr(40), &[], now_secs() * 1_000);
        assert_eq!(reading(&mut book, &mut seen, &parked, xcr(60)), None);
        assert!(book.entries(&SEED).is_empty());
        // Once only: a later open keeps the new reading.
        count_the_safety_vault_from_now(&history);
        assert!(history.with_extension("balance").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only a withdrawal home that the node paid out counts as money back from the Safety
    /// Vault: not one still cooling, not a cancelled one, not one paid to someone else.
    #[test]
    fn money_back_home_is_only_a_withdrawal_home_that_was_paid() {
        let me = Address::from_bytes([1; 32]);
        let shop = Address::from_bytes([2; 32]);
        let now_ms = now_secs() * 1_000;
        let w = |id, destination, n, unlock_at_ms| PendingWithdrawal {
            id,
            destination,
            amount: xcr(n),
            unlock_at_ms,
        };
        let home = w(1, me, 40, now_ms - 10);
        let cooling = w(2, me, 5, now_ms + 60_000);
        let to_shop = w(3, shop, 7, now_ms - 10);
        let before = [home.clone(), cooling.clone(), to_shop.clone()];
        // Nothing paid yet: all three still queued.
        let queued = wire(me, Amount::ZERO, &[&home, &cooling, &to_shop], now_ms);
        assert_eq!(returned_home(&before, &queued, me), Amount::ZERO);
        // The node paid out the one home and the shop's; the cooling one was cancelled.
        let after = wire(me, xcr(5), &[], now_ms);
        assert_eq!(returned_home(&before, &after, me), xcr(40));
    }

    #[test]
    fn slh_dsa_256s_vault_ops_cover_canonical_weight_scaled_fee_floor() {
        use super::{
            MIN_BASE_FEE_BITS, NodeRpcRequest, build_vault_deposit_request,
            build_vault_queue_request,
        };
        let chain = xcr_consensus::NetworkProfile::TestnetBeta.chain_domain();
        let owner = Address::from_bytes([0x51u8; 32]);
        let dest = Address::from_bytes([0x52u8; 32]);
        let mut kp =
            xcr_sdk::account_keypair_for_scheme(&SEED, xcr_crypto::SignatureScheme::SlhDsa256s)
                .expect("SLH-DSA-256s keypair");
        let salt = [0x99u8; 16];

        let (dep_req, dep_fee) = build_vault_deposit_request(
            &chain,
            owner,
            &mut kp,
            xcr(10),
            xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            salt,
        );
        let dep_min = xcr_state_transition::consensus_dispatch::weight_scaled_fee(
            &dep_req,
            MIN_BASE_FEE_BITS,
        );
        assert!(dep_fee >= dep_min);
        assert!(
            dep_fee.bits() > MIN_BASE_FEE_BITS * 12,
            "SLH-DSA-256s (~30 KB sig) must exceed baseline hybrid fee"
        );
        let NodeRpcRequest::VaultDeposit(ref wire_dep) = dep_req else {
            panic!("expected VaultDeposit");
        };
        assert_eq!(wire_dep.fee, dep_fee);
        assert!(
            xcr_crypto::verify_agile_signature_bytes(
                &wire_dep.owner_pubkey,
                wire_dep.tx_id.as_bytes(),
                &wire_dep.sig,
                None,
                None,
            )
            .is_ok()
        );

        let (q_req, q_fee) = build_vault_queue_request(&chain, owner, &mut kp, dest, xcr(5), salt);
        let q_min =
            xcr_state_transition::consensus_dispatch::weight_scaled_fee(&q_req, MIN_BASE_FEE_BITS);
        assert!(q_fee >= q_min);
        assert!(q_fee.bits() > MIN_BASE_FEE_BITS * 12);
        let NodeRpcRequest::VaultQueueWithdrawal(ref wire_q) = q_req else {
            panic!("expected VaultQueueWithdrawal");
        };
        assert_eq!(wire_q.fee, q_fee);
        assert!(
            xcr_crypto::verify_agile_signature_bytes(
                &wire_q.owner_pubkey,
                wire_q.tx_id.as_bytes(),
                &wire_q.sig,
                None,
                None,
            )
            .is_ok()
        );
    }
}
