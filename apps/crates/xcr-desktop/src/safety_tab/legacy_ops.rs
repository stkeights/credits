// SPDX-License-Identifier: Apache-2.0

//! Heartbeat Legacy Split: saving and clearing the plan, checking in, vetoing a claim, the
//! executor card, and collecting gifts from finalized estates.

use std::fmt::Display;

use xcr_cli::vault_and_legacy_cli::{
    build_legacy_policy_from_specs, cancel_legacy_claim_with_seed, export_executor_card,
    heartbeat_ping_with_seed, scan_and_optionally_claim_finalized_legacies_with_seed,
    set_legacy_policy_with_seed,
};
use xcr_net::NodeRpcResponse;
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

use crate::backend::{
    ActiveNetworkMode, UiSnapshot, mutate_state, probe_device_wots_guardian, read_state,
    record_in_book, set_toast,
};
use crate::state::{compile_legacy_recipient_specs, days_to_epochs};

use super::command::SafetyCommand;
use super::handler::{SafetyCtx, Unlocked};
use super::session::{after_balance_change, decoy_open};

/// How a failed Legacy request is worded. Each is followed by `: ` and the detail.
struct FailureWords {
    /// The node answered and said no.
    refused: &'static str,
    /// The node answered with something that isn't a receipt.
    unexpected: &'static str,
    /// No node could be reached, or the request couldn't be made.
    failed: &'static str,
}

/// Finishes a Legacy request made for `owner` on `mode`. An accepted one reloads the vault and
/// Legacy state from the network and then runs `accepted` with the node's message; anything
/// else is toasted in `words`.
fn finish_request<E: Display>(
    res: Result<NodeRpcResponse, E>,
    (mode, owner): (ActiveNetworkMode, Address),
    wallet: &Unlocked,
    ctx: &SafetyCtx<'_>,
    words: &FailureWords,
    accepted: impl FnOnce(&mut UiSnapshot, String),
) {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => {
            ctx.refresh_vault_and_legacy(wallet, mode, owner);
            mutate_state(ctx.state, |st| accepted(st, message));
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. })
        | Ok(NodeRpcResponse::Error(message)) => {
            ctx.toast(format!("{}: {message}", words.refused), false);
        }
        Ok(other) => ctx.toast(format!("{}: {other:?}", words.unexpected), false),
        Err(e) => ctx.toast(format!("{}: {e}", words.failed), false),
    }
}

pub(super) fn save_plan(cmd: SafetyCommand, ctx: &SafetyCtx<'_>) {
    let SafetyCommand::SaveLegacyPlan {
        rows,
        raw_batch_spec,
        inactivity_days,
        grace_days,
        deeds_recipient_index,
    } = cmd
    else {
        unreachable!("dispatched by command")
    };
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let seed = &wallet.seed;
    let specs = match compile_legacy_recipient_specs(&rows, &raw_batch_spec) {
        Ok(s) => s,
        Err(e) => return ctx.toast(e, false),
    };
    let inactivity_epochs = days_to_epochs(inactivity_days.max(1));
    let grace_epochs = days_to_epochs(grace_days.max(1));
    let snap = read_state(ctx.state);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    if fee > snap.available_wallet_balance() {
        return ctx.toast(
            "Insufficient available XCR to pay the network fee for saving your Legacy plan.",
            false,
        );
    }
    let target = (snap.active_mode, snap.pocket_address);
    let wallet_opt =
        (!decoy_open(ctx.app_dir) && ctx.wallet_file.exists()).then_some(ctx.wallet_file);
    let policy = match ctx.ask_either_node(|node| {
        build_legacy_policy_from_specs(
            seed,
            wallet_opt,
            &specs,
            inactivity_epochs,
            grace_epochs,
            deeds_recipient_index,
            node,
        )
    }) {
        Ok(p) => p,
        Err(e) => return ctx.toast(format!("Legacy plan error: {e}"), false),
    };
    let count = policy.allocations.len();
    let res = ctx
        .ask_either_node(|node| set_legacy_policy_with_seed(seed, Some(policy.clone()), fee, node));
    let words = FailureWords {
        refused: "Legacy plan refused",
        unexpected: "Unexpected Legacy reply",
        failed: "Couldn't save Legacy plan",
    };
    finish_request(res, target, &wallet, ctx, &words, |st, message| {
        set_toast(
            st,
            format!(
                "Saved Heartbeat Legacy Split plan ({count} recipient(s), private until finalized: {message})."
            ),
            true,
        );
    });
}

pub(super) fn clear_plan(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let snap = read_state(ctx.state);
    let target = (snap.active_mode, snap.pocket_address);
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let res =
        ctx.ask_either_node(|node| set_legacy_policy_with_seed(&wallet.seed, None, fee, node));
    let words = FailureWords {
        refused: "Clear plan refused",
        unexpected: "Unexpected Legacy reply",
        failed: "Couldn't clear Legacy plan",
    };
    finish_request(res, target, &wallet, ctx, &words, |st, message| {
        st.legacy.executor_card = None;
        set_toast(
            st,
            format!("Cleared Heartbeat Legacy Split plan ({message})."),
            true,
        );
    });
}

pub(super) fn heartbeat_ping(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let snap = read_state(ctx.state);
    let target = (snap.active_mode, snap.pocket_address);
    let res = ctx.ask_either_node(|node| heartbeat_ping_with_seed(&wallet.seed, node));
    let words = FailureWords {
        refused: "Heartbeat check-in",
        unexpected: "Unexpected Heartbeat reply",
        failed: "Heartbeat check-in failed",
    };
    finish_request(res, target, &wallet, ctx, &words, |st, message| {
        set_toast(st, format!("Check-in complete ({message})."), true);
    });
}

/// The owner's veto of a claim on their estate. The device's WOTS+ guardian key signs it when
/// it is ready; otherwise, or if the node refuses that, the wallet key does.
pub(super) fn cancel_claim(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let seed = wallet.seed;
    let snap = read_state(ctx.state);
    let mode = snap.active_mode;
    let owner = snap.pocket_address;
    let (g_ctx, wots_ready) =
        probe_device_wots_guardian(&wallet.data_dir, mode, seed, ctx.primary, ctx.state);
    let with_wallet_key =
        || ctx.ask_either_node(|node| cancel_legacy_claim_with_seed(&seed, None, node));
    let mut used_wots = false;
    let res = if wots_ready {
        match cancel_legacy_claim_with_seed(&seed, Some(&g_ctx), ctx.primary) {
            Ok(resp @ NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                used_wots = true;
                Ok(resp)
            }
            _ => with_wallet_key(),
        }
    } else {
        with_wallet_key()
    };
    if used_wots {
        let _ = probe_device_wots_guardian(&wallet.data_dir, mode, seed, ctx.primary, ctx.state);
    }
    let words = FailureWords {
        refused: "Cancel Legacy claim",
        unexpected: "Unexpected veto reply",
        failed: "Cancel Legacy claim failed",
    };
    finish_request(res, (mode, owner), &wallet, ctx, &words, |st, message| {
        if let Some(os) = st.legacy.owner_status.as_mut() {
            os.claim_started_epoch = None;
        }
        set_toast(
            st,
            format!("Legacy claim cancelled immediately ({message})."),
            true,
        );
    });
}

pub(super) fn show_executor_card(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let (owner_addr, card_uri) = export_executor_card(&wallet.seed);
    mutate_state(ctx.state, |st| {
        st.legacy.executor_card = Some((owner_addr, card_uri));
        set_toast(
            st,
            "Exported Shielded Pool Executor Card (sweeps private pool notes into your Legacy Split without spend authority).",
            true,
        );
    });
}

/// Takes the executor card off the screen. Works while locked.
pub(super) fn dismiss_executor_card(ctx: &SafetyCtx<'_>) {
    mutate_state(ctx.state, |st| {
        st.legacy.executor_card = None;
    });
}

/// Looks for gifts left to this wallet by finalized estates and claims them.
///
/// Strict "Never Inform While Alive" invariant: queries ONLY finalized distributions
/// (`finalized_epoch.is_some()`) via `owner: None`.
pub(super) fn scan_finalized(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let seed = &wallet.seed;
    let snap = read_state(ctx.state);
    let mode = snap.active_mode;
    let owner = snap.pocket_address;
    let res = ctx.ask_either_node(|node| {
        scan_and_optionally_claim_finalized_legacies_with_seed(seed, None, true, node)
    });
    let found = match res {
        Ok(found) => found,
        Err(e) => {
            return ctx.toast(format!("Couldn't check finalized Legacy gifts: {e}"), false);
        }
    };
    let mut total_claimed = Amount::ZERO;
    for item in found
        .iter()
        .filter(|g| g.claimed && !g.claimed_amount.is_zero())
    {
        total_claimed = total_claimed.saturating_add(item.claimed_amount);
        let share = format!("{}.{:02}%", item.share_bps / 100, item.share_bps % 100);
        let memo = if item.personal_note.is_empty() {
            format!("Finalized Legacy gift ({share})")
        } else {
            format!("Finalized Legacy gift ({share}): {}", item.personal_note)
        };
        record_in_book(
            &wallet.data_dir,
            ctx.state,
            seed,
            "received",
            item.claimed_amount,
            &item.one_time_address.short_hex(),
            &memo,
        );
        after_balance_change(ctx.state, "received", item.claimed_amount);
    }
    let count = found.len();
    mutate_state(ctx.state, |st| {
        if st.active_mode == mode && st.pocket_address == owner {
            st.legacy.finalized_gifts = found;
            st.legacy.last_gift_scan_count = Some(count);
        }
        if count == 0 {
            set_toast(
                st,
                "Checked finalized estates: no finalized Legacy gifts found for this wallet.",
                true,
            );
        } else if !total_claimed.is_zero() {
            set_toast(
                st,
                format!(
                    "Claimed {} from {count} finalized Legacy gift(s).",
                    total_claimed.format_display()
                ),
                true,
            );
        } else {
            set_toast(
                st,
                format!("Found {count} finalized Legacy gift(s) addressed to this wallet."),
                true,
            );
        }
    });
}
