// SPDX-License-Identifier: Apache-2.0

//! On-Chain Safety Vault transactions (deposit, queued withdrawal, Guardian Cancel) and keeping
//! the snapshot's `VaultState` and Legacy status in step with the node.

use std::net::SocketAddr;

use xcr_cli::guardian::{GuardianAction, GuardianStatus};
use xcr_cli::payments::PaymentsCtx;
use xcr_cli::vault_and_legacy_cli::{
    fetch_legacy_owner_status, fetch_vault_state, vault_deposit_with_seed,
    vault_emergency_cancel_with_seed, vault_queue_withdrawal_with_seed,
};
use xcr_net::VaultInfoWire;
use xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS;
use xcr_types::{Address, Amount, Hash32, PendingWithdrawal, VaultState};

use crate::core::controller::{Shared, Worker, fee, mutate, now_secs, read, receipt};
use crate::core::storage::save_vault_for_network;

/// Converts an on-chain [`VaultInfoWire`] RPC snapshot into a [`VaultState`].
pub fn vault_state_from_wire(info: &VaultInfoWire) -> VaultState {
    let pending: Vec<PendingWithdrawal> = info
        .pending
        .iter()
        .map(
            |&(id, destination, amount, unlock_at_ms)| PendingWithdrawal {
                id,
                destination,
                amount,
                unlock_at_ms,
            },
        )
        .collect();
    let next_id = pending
        .iter()
        .map(|w| w.id)
        .max()
        .map_or(1, |m| m.saturating_add(1));
    let tl = if info.timelock_ms == 0 {
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS
    } else {
        info.timelock_ms
    };
    let mut v = VaultState::new(
        info.balance,
        tl,
        u8::from(info.has_active_guardian),
        Hash32::ZERO,
    );
    v.next_withdrawal_id = next_id;
    v.pending = pending;
    v
}

/// Background poller hook: queries metadata-only `LegacyOwnerStatusWire` for `owner`.
pub(crate) fn poll_legacy_status(state: &Shared, owner: Address, node: SocketAddr) {
    if let Ok(status) = fetch_legacy_owner_status(&owner, node) {
        mutate(state, |st| {
            if st.address == owner {
                st.legacy.status = status;
                st.legacy.synced = true;
            }
        });
    }
}

impl Worker {
    /// Refreshes on-chain `VaultState` and `LegacyOwnerStatusWire` right after a Vault or Legacy
    /// transaction is accepted.
    pub(crate) fn sync_vault_and_legacy(&self, seed: &[u8; 32], node: SocketAddr) {
        let owner = xcr_sdk::pocket_keypair(seed).address();
        let vault_opt = fetch_vault_state(node, &owner)
            .ok()
            .map(|w| vault_state_from_wire(&w));
        let legacy_opt = fetch_legacy_owner_status(&owner, node).ok();
        mutate(&self.state, |st| {
            if st.address != owner {
                return;
            }
            if let Some(new_vault) = vault_opt {
                let prev_spendable = st.available();
                st.vault = new_vault;
                st.balance = prev_spendable.saturating_add(st.total_in_vault());
                save_vault_for_network(&self.paths, st.network, &st.vault);
            }
            if let Some(status) = legacy_opt {
                st.legacy.status = status;
                st.legacy.synced = true;
            }
        });
    }

    pub(super) fn refresh_vault_and_legacy(&self) {
        let Some(seed) = self.seed() else { return };
        self.sync_vault_and_legacy(&seed, self.endpoint());
    }

    pub(super) fn guardian_ready_on_device(&self, ctx: &PaymentsCtx<'_>) -> bool {
        let mut g_view = read(&self.state).guardian.clone();
        if xcr_cli::guardian::run(GuardianAction::Refresh, ctx, &mut g_view).is_ok() {
            let ready = matches!(g_view.status, GuardianStatus::Ready { .. });
            mutate(&self.state, |st| st.guardian = g_view);
            ready
        } else {
            matches!(g_view.status, GuardianStatus::Ready { .. })
        }
    }

    pub(crate) fn vault_deposit(&self, amount: Amount, timelock_ms: u64) {
        let Some(seed) = self.seed() else { return };
        let tx_fee = fee();
        if amount.is_zero() || !self.spendable_check(amount.saturating_add(tx_fee)) {
            return;
        }
        let ep = self.endpoint();
        let tl = if timelock_ms == 0 {
            DEFAULT_SAFETY_VAULT_TIMELOCK_MS
        } else {
            timelock_ms
        };
        match receipt(vault_deposit_with_seed(&seed, amount, tl, tx_fee, ep)) {
            Ok(_) => {
                self.books.current(&self.paths.data(), &self.state, |b| {
                    b.record(
                        &seed,
                        xcr_sdk::KIND_MOVED_OUT,
                        amount,
                        "Safety Vault",
                        "Safety Vault deposit",
                    );
                });
                self.sync_vault_and_legacy(&seed, ep);
                let shown = read(&self.state).show(amount);
                self.ok(format!("Moved {shown} into the Safety Vault"));
            }
            Err(e) => self.fail(format!("Safety Vault deposit failed: {e}")),
        }
    }

    pub(crate) fn vault_queue_withdrawal(&self, amount: Amount, destination: &str) {
        let Some(seed) = self.seed() else { return };
        let st = read(&self.state);
        if amount.is_zero() {
            return self.fail("Enter a withdrawal amount.");
        }
        if amount > st.vault.balance {
            return self.fail(format!(
                "More than is in the Safety Vault ({} available).",
                st.show(st.vault.balance)
            ));
        }
        let ep = self.endpoint();
        let dest_trimmed = destination.trim();
        let dest_addr = if dest_trimmed.is_empty() {
            st.address
        } else {
            match xcr_cli::cli_resolve_pocket_address(dest_trimmed, ep) {
                Ok(a) => a,
                Err(e) => return self.fail(format!("Invalid destination address: {e}")),
            }
        };
        match receipt(vault_queue_withdrawal_with_seed(
            &seed,
            dest_addr,
            amount,
            fee(),
            ep,
        )) {
            Ok(_) => {
                self.sync_vault_and_legacy(&seed, ep);
                let shown = read(&self.state).show(amount);
                self.ok(format!(
                    "Queued {shown} withdrawal from the Safety Vault (24-hour cooling window)"
                ));
            }
            Err(e) => self.fail(format!("Safety Vault withdrawal failed: {e}")),
        }
    }

    pub(crate) fn vault_emergency_cancel(&self, withdrawal_id: u64) {
        let Some(seed) = self.seed() else { return };
        let snap = read(&self.state);
        let data_dir = self.paths.data();
        let ep = self.endpoint();
        let net_tag = snap.network.tag();
        let ctx = PaymentsCtx {
            seed: Some(seed),
            node: ep,
            dir: &data_dir,
            network: net_tag,
            now_unix: now_secs(),
        };
        let use_guardian = self.guardian_ready_on_device(&ctx);
        let res = if use_guardian {
            match vault_emergency_cancel_with_seed(&seed, withdrawal_id, Some(&ctx), ep) {
                Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
                    vault_emergency_cancel_with_seed(&seed, withdrawal_id, None, ep)
                }
                other => other,
            }
        } else {
            vault_emergency_cancel_with_seed(&seed, withdrawal_id, None, ep)
        };
        match receipt(res) {
            Ok(_) => {
                if use_guardian {
                    let _ = self.guardian_ready_on_device(&ctx);
                }
                self.sync_vault_and_legacy(&seed, ep);
                self.ok(format!(
                    "Emergency cancel complete for withdrawal #{withdrawal_id}. Funds remain locked in the Safety Vault."
                ));
            }
            Err(e) => self.fail(format!("Couldn't cancel withdrawal #{withdrawal_id}: {e}")),
        }
    }
}
