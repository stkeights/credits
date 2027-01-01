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

//! Private balance backed by [`xcr_wallet::shielded_pool_engine::ShieldedPoolEngine`]: scanning,
//! deposits, private spends, withdrawals to a public account, note consolidation, viewing keys
//! (`FVK` / `IVK`), and Proof of Innocence (`InnocentPayment`).

use xcr_primitives::Amount;
use xcr_sdk::{hex_decode, hex_decode_array, hex_encode};
use xcr_wallet::shielded_pool_engine::ShieldedPoolEngine;

use super::Worker;
use super::shared::{fee, mutate, network_error, read, receipt};

/// Snapshot view of the wallet's private pool balance, viewing keys, and clean-funds proofs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PrivatePoolView {
    pub synced: bool,
    pub balance: Amount,
    pub note_count: usize,
    /// Diversified private pool address (`address/shielded:…`).
    pub private_address: String,
    /// Full viewing key (`xcrfvk1_…`): sees incoming and outgoing private notes, cannot spend.
    pub fvk_uri: String,
    /// Incoming viewing key (`xcrivk1_…`): sees incoming private notes only, cannot spend.
    pub ivk_uri: String,
    /// Most recently built clean-funds payment proof (hex), ready to copy to a recipient.
    pub last_proof_hex: String,
    /// Summary of the most recently verified & accepted incoming clean-funds payment.
    pub last_accepted_summary: Option<String>,
}

impl std::fmt::Debug for PrivatePoolView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivatePoolView")
            .field("synced", &self.synced)
            .field("balance", &self.balance)
            .field("note_count", &self.note_count)
            .field("private_address", &self.private_address)
            .field("fvk_uri", &"<redacted>")
            .field("ivk_uri", &"<redacted>")
            .field("last_proof_hex", &"<redacted>")
            .field("last_accepted_summary", &self.last_accepted_summary)
            .finish()
    }
}

impl Drop for PrivatePoolView {
    fn drop(&mut self) {
        let mut fvk = std::mem::take(&mut self.fvk_uri).into_bytes();
        xcr_crypto::zeroize_vec(&mut fvk);
        let mut ivk = std::mem::take(&mut self.ivk_uri).into_bytes();
        xcr_crypto::zeroize_vec(&mut ivk);
    }
}

/// Commands for the private balance screen. Every value-moving command is opened through the
/// confirmation review sheet before reaching the controller.
#[derive(Clone, Debug)]
pub enum PrivatePoolCommand {
    Refresh,
    Deposit {
        amount: Amount,
    },
    PrivateSpend {
        to: String,
        amount: Amount,
        memo: String,
    },
    Unshield {
        to: String,
        amount: Amount,
    },
    Consolidate,
    BuildInnocentPayment {
        to: String,
        amount: Amount,
        memo: String,
        clean_set_hex: String,
    },
    AcceptInnocentPayment {
        payment_hex: String,
        accepted_roots_csv: String,
    },
}

impl PrivatePoolCommand {
    pub(super) fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh => Some("Scanning private balance…"),
            Self::Deposit { .. } => Some("Moving into private balance…"),
            Self::PrivateSpend { .. } => Some("Proving private payment…"),
            Self::Unshield { .. } => Some("Moving to public account…"),
            Self::Consolidate => Some("Consolidating private notes…"),
            Self::BuildInnocentPayment { .. } => Some("Building proof of clean funds…"),
            Self::AcceptInnocentPayment { .. } => Some("Verifying proof of clean funds…"),
        }
    }
}

/// Derives the local private pool address and viewing keys (`FVK` / `IVK`) immediately on unlock.
pub(super) fn populate_local_keys(
    view: &mut PrivatePoolView,
    net_seed: &[u8; 32],
    network: crate::core::net::Network,
) {
    let engine = ShieldedPoolEngine::from_network_seed(net_seed, network.profile(), None, None);
    view.private_address = engine.shielded_address_uri();
    view.fvk_uri = engine.fvk_uri();
    view.ivk_uri = engine.ivk_uri();
}

fn pool_view_stats(view: &xcr_wallet::pq_wallet::PoolView) -> (Amount, usize) {
    let balance = Amount::from_bits(view.unspent_value());
    let note_count = view
        .notes
        .iter()
        .filter(|(_, _, spent)| *spent == Some(false))
        .count();
    (balance, note_count)
}

impl Worker {
    fn pool_engine(&self, seed: &[u8; 32]) -> ShieldedPoolEngine {
        let snap = read(&self.state);
        let pin_wallet = self.handle_pin_wallet_path();
        let (_, _, binding) = xcr_wallet::key_change::active_account_for_wallet_on_network(
            Some(&pin_wallet),
            seed,
            snap.network.profile(),
        );
        let cache = self.paths.data().join(format!(
            "poolcache-{}-{}.dat",
            snap.address.short_hex(),
            snap.network.tag()
        ));
        ShieldedPoolEngine::from_network_seed(seed, snap.network.profile(), Some(cache), binding)
    }

    pub(super) fn handle_private_pool(&self, cmd: PrivatePoolCommand) {
        let Some(seed) = self.seed() else { return };
        let engine = self.pool_engine(&seed);
        let ep = self.endpoint();
        match cmd {
            PrivatePoolCommand::Refresh => match engine.scan(ep) {
                Ok(view) => {
                    let (balance, note_count) = pool_view_stats(&view);
                    mutate(&self.state, |st| {
                        st.private_pool.synced = true;
                        st.private_pool.balance = balance;
                        st.private_pool.note_count = note_count;
                        st.private_pool.private_address = engine.shielded_address_uri();
                        st.private_pool.fvk_uri = engine.fvk_uri();
                        st.private_pool.ivk_uri = engine.ivk_uri();
                    });
                }
                Err(e) => self.fail(network_error(&e)),
            },
            PrivatePoolCommand::Deposit { amount } => {
                if amount.is_zero() || !self.spendable_check(amount.saturating_add(fee())) {
                    return;
                }
                match receipt(engine.shield(amount, fee(), ep)) {
                    Ok(_) => {
                        let shown = read(&self.state).show(amount);
                        if let Ok(view) = engine.scan(ep) {
                            let (balance, note_count) = pool_view_stats(&view);
                            mutate(&self.state, |st| {
                                st.private_pool.synced = true;
                                st.private_pool.balance = balance;
                                st.private_pool.note_count = note_count;
                            });
                        }
                        self.ok(format!("Moved {shown} into your private balance."));
                    }
                    Err(e) => self.fail(format!("Private deposit failed: {e}")),
                }
            }
            PrivatePoolCommand::PrivateSpend { to, amount, memo } => {
                let target = to.trim();
                if target.is_empty() || amount.is_zero() {
                    return self.fail("Enter a private recipient address and amount.");
                }
                match receipt(engine.send(target, amount, memo.trim(), fee(), ep)) {
                    Ok(_) => {
                        let shown = read(&self.state).show(amount);
                        if let Ok(view) = engine.scan(ep) {
                            let (balance, note_count) = pool_view_stats(&view);
                            mutate(&self.state, |st| {
                                st.private_pool.synced = true;
                                st.private_pool.balance = balance;
                                st.private_pool.note_count = note_count;
                            });
                        }
                        self.ok(format!("Sent {shown} privately."));
                    }
                    Err(e) => self.fail(format!("Private spend failed: {e}")),
                }
            }
            PrivatePoolCommand::Unshield { to, amount } => {
                if amount.is_zero() {
                    return self.fail("Enter an amount to withdraw.");
                }
                let st = read(&self.state);
                let dest = to.trim();
                let dest_addr = if dest.is_empty() {
                    st.address
                } else {
                    let pin_wallet = self.handle_pin_wallet_path();
                    match xcr_wallet::cli_resolve_account_address_for_wallet(
                        Some(&pin_wallet),
                        dest,
                        ep,
                    ) {
                        Ok(a) => a,
                        Err(e) => return self.fail(format!("Invalid destination address: {e}")),
                    }
                };
                match receipt(engine.unshield(dest_addr, amount, fee(), ep)) {
                    Ok(_) => {
                        let shown = read(&self.state).show(amount);
                        if let Ok(view) = engine.scan(ep) {
                            let (balance, note_count) = pool_view_stats(&view);
                            mutate(&self.state, |st| {
                                st.private_pool.synced = true;
                                st.private_pool.balance = balance;
                                st.private_pool.note_count = note_count;
                            });
                        }
                        self.ok(format!("Moved {shown} to public account."));
                    }
                    Err(e) => self.fail(format!("Public withdrawal failed: {e}")),
                }
            }
            PrivatePoolCommand::Consolidate => match engine.consolidate_batched(fee(), 4, 4, ep) {
                Ok((view, report)) => {
                    let (balance, note_count) = pool_view_stats(&view);
                    mutate(&self.state, |st| {
                        st.private_pool.synced = true;
                        st.private_pool.balance = balance;
                        st.private_pool.note_count = note_count;
                    });
                    self.ok(format!(
                        "Consolidated private notes ({} merge step(s); {} note(s) left).",
                        report.transactions_submitted, note_count
                    ));
                }
                Err(e) => self.fail(network_error(&e)),
            },
            PrivatePoolCommand::BuildInnocentPayment {
                to,
                amount,
                memo,
                clean_set_hex,
            } => {
                let Some(clean_bytes) = hex_decode(clean_set_hex.trim()) else {
                    return self.fail("Clean-deposit set must be valid hex.");
                };
                match engine.pay_innocent(to.trim(), amount, memo.trim(), fee(), &clean_bytes, ep) {
                    Ok(payment) => {
                        let encoded = hex_encode(&payment.to_bytes());
                        mutate(&self.state, |st| {
                            st.private_pool.last_proof_hex = encoded;
                        });
                        self.ok("Proof of clean funds built. Share it with the recipient.");
                    }
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            PrivatePoolCommand::AcceptInnocentPayment {
                payment_hex,
                accepted_roots_csv,
            } => {
                let Some(pay_bytes) = hex_decode(payment_hex.trim()) else {
                    return self.fail("Payment proof must be valid hex.");
                };
                let mut roots = Vec::new();
                for token in accepted_roots_csv.split([',', '\n', ' ']) {
                    let t = token.trim();
                    if t.is_empty() {
                        continue;
                    }
                    match hex_decode_array::<32>(t) {
                        Some(r) => roots.push(r),
                        None => {
                            return self
                                .fail("Each accepted clean-set root must be 64 hex characters.");
                        }
                    }
                }
                if roots.is_empty() {
                    return self.fail("Enter at least one 64-hex accepted clean-set root.");
                }
                match engine.accept_innocent(&pay_bytes, &roots, ep) {
                    Ok(notes) => {
                        let total_bits: u128 = notes.iter().map(|n| u128::from(n.value)).sum();
                        let shown = read(&self.state).show(Amount::from_bits(total_bits));
                        let summary = format!(
                            "Verified & accepted {} across {} private note(s).",
                            shown,
                            notes.len()
                        );
                        mutate(&self.state, |st| {
                            st.private_pool.last_accepted_summary = Some(summary.clone());
                        });
                        self.ok(summary);
                    }
                    Err(e) => self.fail(network_error(&e)),
                }
            }
        }
    }
}

#[cfg(test)]
mod debug_redaction_tests {
    use super::*;

    #[test]
    fn private_pool_view_debug_redacts_viewing_keys() {
        let view = PrivatePoolView {
            synced: true,
            balance: Amount::from_bits(100),
            note_count: 2,
            private_address: String::from("address/shielded:pubaddr"),
            fvk_uri: String::from("xcrfvk1_secretmobilefvk"),
            ivk_uri: String::from("xcrivk1_secretmobileivk"),
            last_proof_hex: String::from("deadbeefsecretproof"),
            last_accepted_summary: None,
        };
        let dbg = format!("{view:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("secretmobilefvk"), "{dbg}");
        assert!(!dbg.contains("secretmobileivk"), "{dbg}");
        assert!(!dbg.contains("deadbeefsecretproof"), "{dbg}");
    }
}
