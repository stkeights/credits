// SPDX-License-Identifier: Apache-2.0

//! The Safety Vault's Safeguards commands: refreshing it and queueing a withdrawal.

use crate::backend::{read_state, submit_vault_queue_withdraw};

use super::handler::SafetyCtx;

pub(super) fn refresh(ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let snap = read_state(ctx.state);
    ctx.refresh_vault_and_legacy(&wallet, snap.active_mode, snap.pocket_address);
}

/// Queues a withdrawal to `destination`, or to the wallet itself when it is blank.
pub(super) fn queue_withdraw_to(destination: &str, amount_str: &str, ctx: &SafetyCtx<'_>) {
    let Some(wallet) = ctx.unlocked() else {
        return;
    };
    let dest_opt = Some(destination).filter(|s| !s.trim().is_empty());
    submit_vault_queue_withdraw(
        &wallet.data_dir,
        ctx.state,
        ctx.unlocked_seed,
        dest_opt,
        amount_str,
        ctx.primary,
        ctx.fallback,
    );
}
