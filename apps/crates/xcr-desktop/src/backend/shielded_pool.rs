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

//! Post-quantum shielded pool backend: balance scans, shielding, private spends, unshielding,
//! note consolidation, viewing keys (`FVK` / `IVK`), and Proof of Innocence (`InnocentPayment`).

use std::path::PathBuf;

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_wallet::shielded_pool_engine::ShieldedPoolEngine;

use super::snapshot::{ActiveNetworkMode, mutate_state};
use super::worker::{Worker, network_error, sentence};

/// Commands sent by the Private pool UI.
#[derive(Debug)]
pub enum ShieldedPoolCommand {
    /// Scans the shielded pool and updates balance, notes, and viewing keys.
    Refresh,
    /// Moves XCR from the regular balance into the shielded pool (review-gated).
    Shield { amount_str: String },
    /// Sends XCR privately inside the shielded pool to an `address/shielded:...` recipient.
    PrivateSend {
        to: String,
        amount_str: String,
        memo: String,
    },
    /// Moves XCR out of the shielded pool to a public address, handle, or this wallet.
    Unshield { to: String, amount_str: String },
    /// Consolidates fragmented shielded notes into fewer notes.
    Consolidate,
    /// Builds a Proof of Innocence payment against a clean-deposit set (hex bytes).
    BuildInnocentPayment {
        to: String,
        amount_str: String,
        memo: String,
        clean_set_hex: String,
    },
    /// Verifies and submits an incoming Proof of Innocence payment against accepted root hashes.
    AcceptInnocentPayment {
        payment_hex: String,
        accepted_roots_csv: String,
    },
}

/// Snapshot of the wallet's shielded pool state shown in the UI.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ShieldedPoolView {
    pub loaded: bool,
    pub shielded_balance: Amount,
    pub note_count: usize,
    pub shielded_address_uri: String,
    pub ivk_uri: String,
    pub fvk_uri: String,
    pub last_innocent_payment_hex: Option<String>,
    pub last_innocent_status: Option<String>,
    pub last_error: Option<String>,
}

impl std::fmt::Debug for ShieldedPoolView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShieldedPoolView")
            .field("loaded", &self.loaded)
            .field("shielded_balance", &self.shielded_balance)
            .field("note_count", &self.note_count)
            .field("shielded_address_uri", &self.shielded_address_uri)
            .field("ivk_uri", &"<redacted>")
            .field("fvk_uri", &"<redacted>")
            .field(
                "last_innocent_payment_hex",
                &self
                    .last_innocent_payment_hex
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field("last_innocent_status", &self.last_innocent_status)
            .field("last_error", &self.last_error)
            .finish()
    }
}

impl Drop for ShieldedPoolView {
    fn drop(&mut self) {
        let mut ivk = std::mem::take(&mut self.ivk_uri).into_bytes();
        xcr_crypto::zeroize_vec(&mut ivk);
        let mut fvk = std::mem::take(&mut self.fvk_uri).into_bytes();
        xcr_crypto::zeroize_vec(&mut fvk);
    }
}

fn cache_path_for(worker: &Worker<'_>) -> PathBuf {
    let net = match worker.mode() {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    };
    worker.data().join(format!(
        "poolcache-{}-{net}.dat",
        worker.address().short_hex()
    ))
}

fn build_engine(worker: &Worker<'_>, seed: &[u8; 32]) -> ShieldedPoolEngine {
    let wallet_path = worker.handle_pin_wallet_path();
    let (_, _, binding) = xcr_wallet::key_change::active_account_for_wallet_on_network(
        Some(&wallet_path),
        seed,
        worker.mode().network(),
    );
    ShieldedPoolEngine::from_network_seed(
        seed,
        worker.mode().network(),
        Some(cache_path_for(worker)),
        binding,
    )
}

fn format_receipt(resp: NodeRpcResponse, ok_msg: String) -> Result<String, String> {
    match resp {
        NodeRpcResponse::ContractReceipt { accepted: true, .. }
        | NodeRpcResponse::FastPayReceipt { accepted: true, .. } => Ok(ok_msg),
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        }
        | NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        } => Err(sentence(&message)),
        NodeRpcResponse::Error(e) => Err(sentence(&e)),
        other => Err(format!("Unexpected reply from the node: {other:?}")),
    }
}

impl Worker<'_> {
    pub(super) fn handle_shielded_pool(&self, cmd: ShieldedPoolCommand) {
        let Some(seed) = self.seed() else {
            return;
        };
        let engine = build_engine(self, &seed);
        let addr_uri = engine.shielded_address_uri();
        let ivk = engine.ivk_uri();
        let fvk = engine.fvk_uri();
        let endpoint = self.endpoint();
        let base_fee = Amount::from_bits(MIN_BASE_FEE_BITS);

        match cmd {
            ShieldedPoolCommand::Refresh => match engine.scan(endpoint) {
                Ok(view) => {
                    let bal = Amount::from_bits(view.unspent_value());
                    let unspent = view
                        .notes
                        .iter()
                        .filter(|(_, _, spent)| !matches!(spent, Some(true)))
                        .count();
                    mutate_state(self.state(), |st| {
                        st.shielded_pool.loaded = true;
                        st.shielded_pool.shielded_balance = bal;
                        st.shielded_pool.note_count = unspent;
                        st.shielded_pool.shielded_address_uri = addr_uri;
                        st.shielded_pool.ivk_uri = ivk;
                        st.shielded_pool.fvk_uri = fvk;
                        st.shielded_pool.last_error = None;
                    });
                }
                Err(e) => {
                    let msg = network_error(&e);
                    mutate_state(self.state(), |st| {
                        st.shielded_pool.loaded = true;
                        st.shielded_pool.shielded_address_uri = addr_uri;
                        st.shielded_pool.ivk_uri = ivk;
                        st.shielded_pool.fvk_uri = fvk;
                        st.shielded_pool.last_error = Some(msg.clone());
                    });
                }
            },
            ShieldedPoolCommand::Shield { amount_str } => {
                let Some(amount) =
                    xcr_sdk::parse_decimal_xcr(amount_str.trim()).filter(|a| !a.is_zero())
                else {
                    self.fail("Enter an amount greater than zero.");
                    return;
                };
                if !self.spendable_check(amount.saturating_add(base_fee)) {
                    return;
                }
                match engine.shield(amount, base_fee, endpoint) {
                    Ok(resp) => match format_receipt(
                        resp,
                        format!("Shielded {} into your private pool.", self.show(amount)),
                    ) {
                        Ok(msg) => {
                            self.record(
                                &seed,
                                "shield",
                                amount,
                                "Private pool",
                                "Shielded deposit",
                            );
                            self.ok(msg);
                            self.handle_shielded_pool(ShieldedPoolCommand::Refresh);
                        }
                        Err(e) => self.fail(e),
                    },
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            ShieldedPoolCommand::PrivateSend {
                to,
                amount_str,
                memo,
            } => {
                let to = to.trim().to_owned();
                if !to.starts_with("address/shielded:") {
                    self.fail("Enter a private pool address starting with address/shielded:.");
                    return;
                }
                let Some(amount) =
                    xcr_sdk::parse_decimal_xcr(amount_str.trim()).filter(|a| !a.is_zero())
                else {
                    self.fail("Enter an amount greater than zero.");
                    return;
                };
                match engine.send(&to, amount, memo.trim(), base_fee, endpoint) {
                    Ok(resp) => match format_receipt(
                        resp,
                        format!(
                            "Sent {} privately from your shielded pool.",
                            self.show(amount)
                        ),
                    ) {
                        Ok(msg) => {
                            self.record(&seed, "sent", amount, &to, memo.trim());
                            self.ok(msg);
                            self.handle_shielded_pool(ShieldedPoolCommand::Refresh);
                        }
                        Err(e) => self.fail(e),
                    },
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            ShieldedPoolCommand::Unshield { to, amount_str } => {
                let Some(amount) =
                    xcr_sdk::parse_decimal_xcr(amount_str.trim()).filter(|a| !a.is_zero())
                else {
                    self.fail("Enter an amount greater than zero.");
                    return;
                };
                let dest = if to.trim().is_empty() {
                    engine.active_account().address
                } else {
                    match xcr_wallet::transfers::cli_resolve_account_address(to.trim(), endpoint) {
                        Ok(addr) => addr,
                        Err(e) => {
                            self.fail(network_error(&e));
                            return;
                        }
                    }
                };
                match engine.unshield(dest, amount, base_fee, endpoint) {
                    Ok(resp) => match format_receipt(
                        resp,
                        format!("Unshielded {} from your private pool.", self.show(amount)),
                    ) {
                        Ok(msg) => {
                            self.record(
                                &seed,
                                "unshield",
                                amount,
                                &dest.short_hex(),
                                "Unshielded withdrawal",
                            );
                            self.ok(msg);
                            self.handle_shielded_pool(ShieldedPoolCommand::Refresh);
                        }
                        Err(e) => self.fail(e),
                    },
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            ShieldedPoolCommand::Consolidate => {
                match engine.consolidate_batched(base_fee, 2, 4, endpoint) {
                    Ok((view, report)) => {
                        let bal = Amount::from_bits(view.unspent_value());
                        let unspent = view
                            .notes
                            .iter()
                            .filter(|(_, _, spent)| !matches!(spent, Some(true)))
                            .count();
                        mutate_state(self.state(), |st| {
                            st.shielded_pool.loaded = true;
                            st.shielded_pool.shielded_balance = bal;
                            st.shielded_pool.note_count = unspent;
                            st.shielded_pool.last_error = None;
                        });
                        self.ok(format!(
                            "Consolidated shielded notes ({} merged).",
                            report.notes_merged
                        ));
                    }
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            ShieldedPoolCommand::BuildInnocentPayment {
                to,
                amount_str,
                memo,
                clean_set_hex,
            } => {
                let to = to.trim().to_owned();
                let Some(amount) =
                    xcr_sdk::parse_decimal_xcr(amount_str.trim()).filter(|a| !a.is_zero())
                else {
                    self.fail("Enter an amount greater than zero.");
                    return;
                };
                let Some(clean_bytes) = xcr_sdk::hex_decode(clean_set_hex.trim()) else {
                    self.fail("The clean-deposit set must be valid hexadecimal bytes.");
                    return;
                };
                match engine.pay_innocent(
                    &to,
                    amount,
                    memo.trim(),
                    base_fee,
                    &clean_bytes,
                    endpoint,
                ) {
                    Ok(payment) => {
                        let mut hex_out = String::new();
                        xcr_sdk::hex_encode_into(&mut hex_out, &payment.to_bytes());
                        mutate_state(self.state(), |st| {
                            st.shielded_pool.last_innocent_payment_hex = Some(hex_out);
                            st.shielded_pool.last_innocent_status = Some(format!(
                                "Prepared Proof of Innocence payment for {}.",
                                st.display_amount(amount)
                            ));
                            st.shielded_pool.last_error = None;
                        });
                        self.ok("Prepared Proof of Innocence payment. Share the code with the recipient.");
                    }
                    Err(e) => self.fail(network_error(&e)),
                }
            }
            ShieldedPoolCommand::AcceptInnocentPayment {
                payment_hex,
                accepted_roots_csv,
            } => {
                let Some(payment_bytes) = xcr_sdk::hex_decode(payment_hex.trim()) else {
                    self.fail("The payment proof must be valid hexadecimal bytes.");
                    return;
                };
                let mut roots: Vec<[u8; 32]> = Vec::new();
                for item in accepted_roots_csv
                    .split([',', '\n', ' '])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match xcr_sdk::hex_decode_array::<32>(item) {
                        Some(r) => roots.push(r),
                        None => {
                            self.fail(
                                "Each accepted clean-set root must be 64 hexadecimal characters.",
                            );
                            return;
                        }
                    }
                }
                if roots.is_empty() {
                    self.fail("Enter at least one accepted clean-set root hash.");
                    return;
                }
                match engine.accept_innocent(&payment_bytes, &roots, endpoint) {
                    Ok(notes) => {
                        let total = notes
                            .iter()
                            .fold(0u128, |acc, n| acc.saturating_add(u128::from(n.value)));
                        let amt = Amount::from_bits(total);
                        mutate_state(self.state(), |st| {
                            st.shielded_pool.last_innocent_status = Some(format!(
                                "Verified and accepted {} ({} note{}).",
                                st.display_amount(amt),
                                notes.len(),
                                if notes.len() == 1 { "" } else { "s" }
                            ));
                            st.shielded_pool.last_error = None;
                        });
                        self.ok(format!(
                            "Verified Proof of Innocence and accepted {}.",
                            self.show(amt)
                        ));
                        self.handle_shielded_pool(ShieldedPoolCommand::Refresh);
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
    fn shielded_pool_view_debug_redacts_viewing_keys() {
        let view = ShieldedPoolView {
            loaded: true,
            shielded_balance: Amount::from_bits(42),
            note_count: 1,
            shielded_address_uri: String::from("address/shielded:publicaddr"),
            ivk_uri: String::from("xcrivk1_secretincomingviewkey"),
            fvk_uri: String::from("xcrfvk1_secretfullviewkey"),
            last_innocent_payment_hex: Some(String::from("deadbeefsecretproof")),
            last_innocent_status: None,
            last_error: None,
        };
        let dbg = format!("{view:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("secretincomingviewkey"), "{dbg}");
        assert!(!dbg.contains("secretfullviewkey"), "{dbg}");
        assert!(!dbg.contains("deadbeefsecretproof"), "{dbg}");
    }
}
