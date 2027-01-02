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

//! On-Chain Safety Vault transactions (deposit, queued withdrawal, Guardian Cancel) and keeping
//! the snapshot's `VaultState` and Legacy status in step with the node.

use std::net::SocketAddr;

use xcr_p2p::VaultInfoWire;
use xcr_primitives::{Address, Amount, Hash32, PendingWithdrawal, VaultState};
use xcr_sdk::{AccountBook, DEFAULT_SAFETY_VAULT_TIMELOCK_MS};
use xcr_wallet::guardian::{GuardianAction, GuardianStatus};
use xcr_wallet::inheritance::fetch_legacy_owner_status_with_seed;
use xcr_wallet::payments::PaymentsCtx;
use xcr_wallet::vault::{
    fetch_vault_state, vault_deposit_with_seed, vault_emergency_cancel_with_seed,
    vault_queue_withdrawal_with_seed,
};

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

/// What the history calls the Safety Vault.
pub(crate) const VAULT_REFERENCE: &str = "Safety Vault";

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

/// Background poller hook: queries the metadata-only `LegacyOwnerStatusWire` of the wallet of
/// `seed`, with a query the owner signs (a node tells nobody else whether a plan exists).
pub(crate) fn poll_legacy_status(state: &Shared, seed: &[u8; 32], node: SocketAddr) {
    let owner = xcr_wallet::key_change::resolve_active_account_for_seed(seed).0;
    if let Ok(status) = fetch_legacy_owner_status_with_seed(seed, node) {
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
        let pin_wallet = self.handle_pin_wallet_path();
        let owner = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), seed).0;
        let vault_opt = fetch_vault_state(node, &owner)
            .ok()
            .map(|w| vault_state_from_wire(&w));
        let legacy_opt = fetch_legacy_owner_status_with_seed(seed, node).ok();
        mutate(&self.state, |st| {
            if st.address != owner {
                return;
            }
            if let Some(new_vault) = vault_opt {
                let prev_spendable = st.available();
                st.vault = new_vault;
                st.balance = prev_spendable.saturating_add(st.total_in_vault());
                // After the person acted on the vault (or asked for a refresh): what the node
                // says is written over the ledger, whatever was there.
                let _ = save_vault_for_network(&self.paths, st.network, seed, &st.vault);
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
        if xcr_wallet::guardian::run(GuardianAction::Refresh, ctx, &mut g_view).is_ok() {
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
                    record_vault_fee(b, &seed, tx_fee, "Fee for moving XCR into the Safety Vault");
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
            let pin_wallet = self.handle_pin_wallet_path();
            match xcr_wallet::cli_resolve_account_address_for_wallet(
                Some(&pin_wallet),
                dest_trimmed,
                ep,
            ) {
                Ok(a) => a,
                Err(e) => return self.fail(format!("Invalid destination address: {e}")),
            }
        };
        let tx_fee = fee();
        match receipt(vault_queue_withdrawal_with_seed(
            &seed, dest_addr, amount, tx_fee, ep,
        )) {
            Ok(_) => {
                // Only the fee leaves now. A withdrawal home changes nothing more; one to another
                // address is written down when the node pays it out (see `paid_out`).
                self.books.current(&self.paths.data(), &self.state, |b| {
                    record_vault_fee(b, &seed, tx_fee, "Fee for a Safety Vault withdrawal");
                });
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
        // An emergency cancel costs no fee and keeps the XCR in the Safety Vault, so Account plus
        // Safety Vault stays as it was and there is nothing to write down.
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

#[cfg(test)]
mod tests {
    use xcr_p2p::VaultInfoWire;
    use xcr_primitives::{Address, Amount, BITS_PER_CREDIT, PendingWithdrawal};
    use xcr_sdk::{AccountBook, KIND_RECEIVED};

    use super::{paid_out, record_paid_out, record_vault_fee};
    use crate::core::controller::now_secs;
    use crate::core::controller::tax::prices::PriceBook;
    use crate::core::controller::tax::report::{Flow, Method, build, utc_year};

    const SEED: [u8; 32] = [7; 32];

    fn xcr(n: u64) -> Amount {
        Amount::from_bits(u128::from(n) * BITS_PER_CREDIT)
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

    /// What the poller sees after a node reading: payouts first, then Account plus Safety Vault.
    fn reading(
        book: &mut AccountBook,
        before: &[PendingWithdrawal],
        after: &VaultInfoWire,
        account: Amount,
    ) -> Option<(&'static str, Amount)> {
        for w in paid_out(before, after, after.owner) {
            record_paid_out(book, &SEED, w);
        }
        let in_vault = after
            .pending
            .iter()
            .fold(after.balance, |s, w| s.saturating_add(w.2));
        // A recorded change that doesn't show yet waits a few readings; give it those readings.
        (0..4).find_map(|_| book.observe(&SEED, account.saturating_add(in_vault)))
    }

    #[test]
    fn a_deposit_and_a_withdrawal_home_are_no_income() {
        let dir = std::env::temp_dir().join(format!("xcr-mobile-vault-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut book = AccountBook::open(dir.join("history-me-practice.dat"));
        let me = Address([1; 32]);
        let shop = Address([2; 32]);
        let fee = Amount::from_bits(1_000);
        let now_ms = now_secs() * 1_000;
        let less = |a: Amount, n: u64| {
            a.checked_sub(Amount::from_bits(1_000 * u128::from(n)))
                .unwrap()
        };

        // 100 XCR in the Account, nothing in the Safety Vault.
        assert_eq!(
            reading(
                &mut book,
                &[],
                &wire(me, Amount::ZERO, &[], now_ms),
                xcr(100)
            ),
            None
        );

        // Move 40 in: the total drops by the fee only.
        record_vault_fee(
            &mut book,
            &SEED,
            fee,
            "Fee for moving XCR into the Safety Vault",
        );
        let parked = wire(me, xcr(40), &[], now_ms);
        assert_eq!(reading(&mut book, &[], &parked, less(xcr(60), 1)), None);

        // Queue all 40 home, then the node pays it out after the cooling window.
        record_vault_fee(&mut book, &SEED, fee, "Fee for a Safety Vault withdrawal");
        let home = PendingWithdrawal {
            id: 1,
            destination: me,
            amount: xcr(40),
            unlock_at_ms: now_ms + 10,
        };
        let queued = wire(me, Amount::ZERO, &[&home], now_ms);
        assert_eq!(reading(&mut book, &[], &queued, less(xcr(60), 2)), None);
        let released = wire(me, Amount::ZERO, &[], now_ms + 20);
        assert_eq!(
            reading(
                &mut book,
                std::slice::from_ref(&home),
                &released,
                less(xcr(100), 2)
            ),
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
        assert_eq!(reading(&mut book, &[], &queued, less(xcr(70), 4)), None);
        let cancelled = wire(me, xcr(30), &[], now_ms + 40);
        assert_eq!(
            reading(
                &mut book,
                std::slice::from_ref(&to_shop),
                &cancelled,
                less(xcr(70), 4)
            ),
            None
        );
        let again = PendingWithdrawal {
            id: 3,
            unlock_at_ms: now_ms + 70,
            ..to_shop.clone()
        };
        record_vault_fee(&mut book, &SEED, fee, "Fee for a Safety Vault withdrawal");
        let queued = wire(me, Amount::ZERO, &[&again], now_ms + 60);
        assert_eq!(reading(&mut book, &[], &queued, less(xcr(70), 5)), None);
        let paid = wire(me, Amount::ZERO, &[], now_ms + 80);
        assert_eq!(
            reading(
                &mut book,
                std::slice::from_ref(&again),
                &paid,
                less(xcr(70), 5)
            ),
            None
        );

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
}
