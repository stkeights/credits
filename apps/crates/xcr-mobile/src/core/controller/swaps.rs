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

//! Cross-chain swaps and P2P fiat. The logic is in `xcr_wallet::atomic_swaps` and
//! `xcr_wallet::fiat_escrow`, shared with the desktop; this only checks balances, keeps the
//! snapshot current and saves to disk.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{hex_decode_array, hex_encode};
use xcr_wallet::atomic_swaps::{
    self, HtlcView, MIN_TIMELOCK_SECS, load_swap_secrets, post_cross_chain_offer,
};
use xcr_wallet::fiat_escrow::{
    self, LocalFiatEscrow, buyer_sign_fiat_sent, decode_fiat_escrow_ticket, decode_pubkey_hex66,
    fiat_lock_total, load_fiat_escrows, save_fiat_escrows, seller_bond, seller_release_fiat_escrow,
};
use xcr_wallet::swap_schedule::{CounterLock, SwapChain, refuse_unsafe_counter_lock};

use super::Worker;
use super::shared::{fee, mutate, network_error, read, receipt, toast};
use crate::core::net::Network;
use crate::core::state::Snapshot;
use crate::core::storage::{Paths, write_atomic};

/// Upper bound on cross-chain HTLC timelocks (48 hours) to prevent griefing locks.
pub const MAX_CROSS_CHAIN_TIMELOCK_SECS: u64 = 48 * 3_600;

const SWAP_EXPECTATIONS_FILE: &str = "swap_expectations.txt";

type ExpectedSwapClaimsMap = HashMap<(Address, Network, Hash32), u64>;

/// Per-session expected minimum XCR bits for every swap offer hashlock owned by the unlocked
/// wallet on a given network. Cleared on lock and network switch.
static EXPECTED_SWAP_CLAIMS: LazyLock<Mutex<ExpectedSwapClaimsMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Maps an external counter-asset label to its consensus `SwapChain` timelock rules.
pub fn swap_chain_for_asset(counter_asset: &str) -> SwapChain {
    match counter_asset.trim().to_ascii_uppercase().as_str() {
        "LTC" | "TLTC" | "LITECOIN" => SwapChain::Litecoin,
        "LN" | "BTC_LN" | "BTC-LN" | "LIGHTNING" => SwapChain::Lightning,
        // Bitcoin (and any other external UTXO chain) uses the safest, widest inclusion gap.
        _ => SwapChain::Bitcoin,
    }
}

/// Validates an offered cross-chain timelock and derives a safe counter-lock duration with
/// mandatory stagger gap and 48-hour upper bound.
pub fn safe_taker_timelock_secs(
    counter_asset: &str,
    offered_timelock_secs: u64,
) -> Result<u64, String> {
    if offered_timelock_secs == 0 || offered_timelock_secs > MAX_CROSS_CHAIN_TIMELOCK_SECS {
        return Err(format!(
            "Offer timelock must be at most {} hours.",
            MAX_CROSS_CHAIN_TIMELOCK_SECS / 3_600
        ));
    }
    let chain = swap_chain_for_asset(counter_asset);
    let gap = chain.min_timeout_gap_secs();
    let Some(counter_secs) = offered_timelock_secs.checked_sub(gap) else {
        return Err(format!(
            "Offer timelock ({} min) is too short for a safe {} min stagger gap.",
            offered_timelock_secs / 60,
            gap / 60
        ));
    };
    if counter_secs < MIN_TIMELOCK_SECS {
        return Err(format!(
            "Safe counter-lock ({} min) is below the {} min minimum.",
            counter_secs / 60,
            MIN_TIMELOCK_SECS / 60
        ));
    }
    refuse_unsafe_counter_lock(
        chain,
        CounterLock {
            our_expiry_unix: counter_secs,
            their_expiry_unix: offered_timelock_secs,
            their_confirmations: chain.min_funding_confirmations(),
        },
    )
    .map_err(|e| format!("Unsafe swap timelock: {e}"))?;
    Ok(counter_secs)
}

/// Per-(account, network) directory holding swap secrets, expectations, and fiat escrows.
pub(super) fn swap_scope_dir(base: &Path, owner: &Address, network: Network) -> PathBuf {
    base.join("swaps")
        .join(format!("{}-{}", network.code(), hex_encode(&owner.0)))
}

fn load_expectations_file(dir: &Path) -> HashMap<Hash32, u64> {
    let mut map = HashMap::new();
    let Ok(text) = fs::read_to_string(dir.join(SWAP_EXPECTATIONS_FILE)) else {
        return map;
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hex), Some(bits_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let (Some(bytes), Ok(bits)) = (hex_decode_array::<32>(hex), bits_str.parse::<u64>())
            && bits > 0
        {
            map.insert(Hash32(bytes), bits);
        }
    }
    map
}

fn save_expectations_file(dir: &Path, owner: Address, network: Network) {
    let mut lines: Vec<String> = {
        let guard = EXPECTED_SWAP_CLAIMS.lock().unwrap();
        guard
            .iter()
            .filter(|((a, n, _), bits)| *a == owner && *n == network && **bits > 0)
            .map(|((_, _, h), bits)| format!("{} {bits}", h.to_hex()))
            .collect()
    };
    lines.sort();
    let body = lines.join("\n");
    let _ = fs::create_dir_all(dir);
    let _ = write_atomic(&dir.join(SWAP_EXPECTATIONS_FILE), body.as_bytes());
}

/// Drops all cached swap auto-claim expectations (on lock or network switch).
pub(super) fn clear_expected_swap_claims() {
    EXPECTED_SWAP_CLAIMS.lock().unwrap().clear();
}

/// Records the expected minimum XCR bits for `hashlock` under `(owner, network)`.
pub(super) fn record_expected_swap_claim(
    scope_dir: &Path,
    owner: Address,
    network: Network,
    hashlock: Hash32,
    min_xcr_bits: u64,
) {
    if min_xcr_bits == 0 {
        return;
    }
    EXPECTED_SWAP_CLAIMS
        .lock()
        .unwrap()
        .insert((owner, network, hashlock), min_xcr_bits);
    save_expectations_file(scope_dir, owner, network);
}

/// Returns the recorded expected minimum XCR bits for `(owner, network, hashlock)`.
pub(super) fn expected_min_swap_bits(
    owner: Address,
    network: Network,
    hashlock: Hash32,
) -> Option<u64> {
    EXPECTED_SWAP_CLAIMS
        .lock()
        .unwrap()
        .get(&(owner, network, hashlock))
        .copied()
}

/// Loads swap secrets, swap auto-claim expectations, and fiat escrows for an **unlocked**
/// `(st.address, st.network)` session. Never call while locked.
pub(super) fn load_scoped_swaps_and_fiat(paths: &Paths, st: &mut Snapshot) {
    clear_expected_swap_claims();
    if st.locked || !st.initialized || st.address == Address::default() {
        st.swaps = Default::default();
        st.fiat = Default::default();
        return;
    }
    let scope = swap_scope_dir(&paths.data(), &st.address, st.network);
    st.swaps.local_secrets = load_swap_secrets(&scope);
    let expected = load_expectations_file(&scope);
    {
        let mut guard = EXPECTED_SWAP_CLAIMS.lock().unwrap();
        for (hashlock, bits) in expected {
            guard.insert((st.address, st.network, hashlock), bits);
        }
    }
    st.fiat.escrows = load_fiat_escrows(&scope);
}

/// Fail-closed gate for background HTLC auto-claiming.
///
/// Refuses to reveal a swap preimage unless:
/// - the wallet is actively unlocked for `active_owner` on `active_network`,
/// - `htlc` is open and payable to `active_owner`,
/// - an expected minimum XCR amount (`> 0`) was recorded for `(active_owner, active_network, htlc.hashlock)`,
/// - and `htlc.amount.bits() >= expected_min_bits` (defeating 1-bit dust bait preimage theft).
pub(super) fn should_auto_claim_htlc(
    unlocked: bool,
    active_owner: &Address,
    htlc: &HtlcView,
    expected_min_bits: Option<u64>,
) -> bool {
    if !unlocked || htlc.status != HtlcView::OPEN || htlc.recipient != *active_owner {
        return false;
    }
    matches!(expected_min_bits, Some(min) if min > 0 && htlc.amount.bits() >= min)
}

impl Worker {
    /// Loads swap secrets, expectations, and fiat escrows for the currently unlocked session.
    pub(super) fn load_swaps_and_fiat(&self) {
        mutate(&self.state, |st| {
            load_scoped_swaps_and_fiat(&self.paths, st);
        });
    }

    /// Offers `xcr` for `counter_amount` of another chain's coin. Makes and saves the secret.
    pub(super) fn post_swap_offer(
        &self,
        counter_asset: &str,
        counter_amount: &str,
        xcr: Amount,
        timelock_secs: u64,
    ) {
        let Some(seed) = self.seed() else { return };
        if xcr.is_zero() {
            return self.fail("Enter an XCR amount above zero.");
        }
        if !(MIN_TIMELOCK_SECS..=MAX_CROSS_CHAIN_TIMELOCK_SECS).contains(&timelock_secs) {
            return self.fail(format!(
                "Swap timelock must be between {} min and {} hours.",
                MIN_TIMELOCK_SECS / 60,
                MAX_CROSS_CHAIN_TIMELOCK_SECS / 3_600
            ));
        }
        let snap = read(&self.state);
        let owner = snap.address;
        let network = snap.network;
        let scope_dir = swap_scope_dir(&self.paths.data(), &owner, network);
        let _ = fs::create_dir_all(&scope_dir);
        let (secret, res) = post_cross_chain_offer(
            &scope_dir,
            &seed,
            xcr,
            counter_asset,
            counter_amount,
            timelock_secs,
            self.endpoint(),
        );
        // Saved to disk before posting; keep it and its expected XCR floor whatever the outcome.
        record_expected_swap_claim(&scope_dir, owner, network, secret.hashlock, xcr.bits());
        mutate(&self.state, |st| st.swaps.local_secrets.push(secret));
        match receipt(res) {
            Ok(_) => self.ok(format!(
                "Offer posted: {} for {counter_amount} {counter_asset}",
                read(&self.state).show(xcr)
            )),
            Err(e) => self.fail(format!("Couldn't post the offer: {e}")),
        }
    }

    /// Takes an offer: locks `xcr` to its maker under the offer's hashlock.
    pub(super) fn lock_htlc(
        &self,
        recipient: &str,
        xcr: Amount,
        hashlock: Hash32,
        timelock_secs: u64,
    ) {
        let Some(seed) = self.seed() else { return };
        if !(MIN_TIMELOCK_SECS..=MAX_CROSS_CHAIN_TIMELOCK_SECS).contains(&timelock_secs) {
            return self.fail(format!(
                "Swap timelock must be between {} min and {} hours.",
                MIN_TIMELOCK_SECS / 60,
                MAX_CROSS_CHAIN_TIMELOCK_SECS / 3_600
            ));
        }
        if !self.spendable_check(xcr.saturating_add(fee())) {
            return;
        }
        let res = atomic_swaps::lock_htlc(
            &seed,
            recipient,
            xcr,
            hashlock,
            timelock_secs,
            self.endpoint(),
        );
        match receipt(res) {
            Ok(_) => self.ok(format!(
                "Locked {}. Send your side now; you can take it back if they don't.",
                read(&self.state).show(xcr)
            )),
            Err(e) => self.fail(format!("Couldn't lock the swap: {e}")),
        }
    }

    pub(super) fn refund_htlc(&self, id: Hash32) {
        match receipt(atomic_swaps::refund_htlc(id, self.endpoint())) {
            Ok(_) => self.ok("Refunded. The XCR is back in your wallet."),
            Err(e) => self.fail(format!("Couldn't refund: {e}")),
        }
    }

    pub(super) fn post_fiat_offer(&self, rail: &str, fiat_amount: &str, xcr: Amount) {
        let Some(seed) = self.seed() else { return };
        let cap = read(&self.state).fiat.max_trade_limit_xcr();
        if xcr > Amount::from_credits(cap).unwrap_or(Amount::ZERO) {
            return self.fail(format!(
                "New traders can sell up to {} XCR at a time. Finish a smaller trade first.",
                xcr_primitives::group_thousands(cap)
            ));
        }
        match receipt(fiat_escrow::post_fiat_offer(
            &seed,
            xcr,
            rail,
            fiat_amount,
            self.endpoint(),
        )) {
            Ok(_) => self.ok(format!(
                "Offer posted: {} for {fiat_amount}",
                read(&self.state).show(xcr)
            )),
            Err(e) => self.fail(format!("Couldn't post the offer: {e}")),
        }
    }

    /// Seller: locks the trade and bond with the buyer whose key is `buyer_key_hex`.
    pub(super) fn lock_fiat_escrow(
        &self,
        buyer_key_hex: &str,
        trade: Amount,
        bond_pct: u64,
        label: &str,
    ) {
        let Some(seed) = self.seed() else { return };
        let Some(buyer) = decode_pubkey_hex66(buyer_key_hex) else {
            return self.fail("That buyer key isn't valid. Ask them to copy it again.");
        };
        let bond = seller_bond(trade, bond_pct);
        if !self.spendable_check(fiat_lock_total(trade, bond)) {
            return;
        }
        match fiat_escrow::lock_fiat_escrow(&seed, buyer, trade, bond, label, self.endpoint()) {
            Ok((esc, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
                self.update_escrows(|v| v.push(esc));
                self.ok("Locked. Send the buyer the trade ticket.");
            }
            Ok((_, other)) => self.fail(format!(
                "Couldn't lock the trade: {}",
                receipt(Ok(other)).err().unwrap_or_default()
            )),
            Err(e) => self.fail(network_error(&e)),
        }
    }

    /// Buyer: adds the ticket the seller sent.
    pub(super) fn import_fiat_ticket(&self, ticket: &str) {
        let Some(esc) = decode_fiat_escrow_ticket(ticket) else {
            return self.fail("That isn't a valid trade ticket.");
        };
        let me = read(&self.state).address;
        if esc.buyer_address != me && esc.seller_address != me {
            return self.fail("That ticket is for a different wallet.");
        }
        let mut added = false;
        self.update_escrows(|v| {
            if !v.iter().any(|e| e.vault_id == esc.vault_id) {
                v.push(esc);
                added = true;
            }
        });
        if added {
            self.ok("Trade added. Pay the seller, then tap I've paid.");
        } else {
            self.fail("You already have this trade.");
        }
    }

    /// Buyer: "I've paid". Signs the release for the seller.
    pub(super) fn fiat_paid(&self, vault_id: Hash32) {
        let Some(seed) = self.seed() else { return };
        let Some(esc) = self.escrow(vault_id) else {
            return;
        };
        match buyer_sign_fiat_sent(&seed, &esc) {
            Ok(sig) => {
                self.update_escrows(|v| {
                    if let Some(e) = v.iter_mut().find(|e| e.vault_id == vault_id) {
                        e.buyer_cosig_hex = sig;
                    }
                });
                mutate(&self.state, |st| {
                    toast(
                        st,
                        "Confirmed. Copy your release code and send it to the seller.",
                        true,
                    );
                });
            }
            Err(e) => self.fail(e),
        }
    }

    /// Seller: the money arrived. Adds our signature and releases the XCR.
    pub(super) fn fiat_release(&self, vault_id: Hash32, buyer_cosig_hex: &str) {
        let Some(seed) = self.seed() else { return };
        let Some(esc) = self.escrow(vault_id) else {
            return;
        };
        match receipt(seller_release_fiat_escrow(
            &seed,
            &esc,
            buyer_cosig_hex,
            self.endpoint(),
        )) {
            Ok(_) => {
                self.update_escrows(|v| {
                    if let Some(e) = v.iter_mut().find(|e| e.vault_id == vault_id) {
                        e.buyer_cosig_hex = buyer_cosig_hex.trim().to_owned();
                        e.settled = true;
                    }
                });
                self.ok(format!(
                    "Released {} to the buyer and your bond to you.",
                    read(&self.state).show(esc.trade_xcr)
                ));
            }
            Err(e) => self.fail(format!("Couldn't release: {e}")),
        }
    }

    pub(super) fn escrow(&self, vault_id: Hash32) -> Option<LocalFiatEscrow> {
        let found = read(&self.state)
            .fiat
            .escrows
            .iter()
            .find(|e| e.vault_id == vault_id)
            .cloned();
        if found.is_none() {
            self.fail("That trade isn't on this device any more.");
        }
        found
    }

    /// Changes the escrow list and saves it scoped to `(account, network)`.
    fn update_escrows(&self, f: impl FnOnce(&mut Vec<LocalFiatEscrow>)) {
        let (owner, network, all) = mutate(&self.state, |st| {
            f(&mut st.fiat.escrows);
            (st.address, st.network, st.fiat.escrows.clone())
        });
        let scope = swap_scope_dir(&self.paths.data(), &owner, network);
        let _ = fs::create_dir_all(&scope);
        save_fiat_escrows(&scope, &all);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_htlc(recipient: Address, amount_bits: u64) -> HtlcView {
        HtlcView {
            escrow_id: Hash32([1; 32]),
            sender: Address::from_bytes([2; 32]),
            recipient,
            amount: Amount::from_bits(amount_bits),
            hashlock: Hash32([3; 32]),
            expiry_unix: 2_000_000_000,
            status: HtlcView::OPEN,
            revealed_preimage: None,
        }
    }

    #[test]
    fn auto_claim_refuses_dust_locked_and_unrecorded_hashlocks() {
        let me = Address::from_bytes([0xaa; 32]);
        let other = Address::from_bytes([0xbb; 32]);
        let expected = Amount::from_credits(10).unwrap().bits();
        let full = sample_htlc(me, expected);
        let dust = sample_htlc(me, 1);

        // 1-bit dust bait is refused even when unlocked and hashlock is known.
        assert!(!should_auto_claim_htlc(true, &me, &dust, Some(expected)));
        // Locked wallet never auto-claims even for full amount.
        assert!(!should_auto_claim_htlc(false, &me, &full, Some(expected)));
        // Unrecorded or zero expectation fails closed.
        assert!(!should_auto_claim_htlc(true, &me, &full, None));
        assert!(!should_auto_claim_htlc(true, &me, &full, Some(0)));
        // Wrong recipient is refused.
        assert!(!should_auto_claim_htlc(true, &other, &full, Some(expected)));
        // Exact or higher amount while unlocked is permitted.
        assert!(should_auto_claim_htlc(true, &me, &full, Some(expected)));
    }

    #[test]
    fn cross_chain_taker_timelock_enforces_stagger_and_cap() {
        // 48h cap rejects excessive griefing offers.
        assert!(safe_taker_timelock_secs("BTC", MAX_CROSS_CHAIN_TIMELOCK_SECS + 1).is_err());
        assert!(safe_taker_timelock_secs("BTC", 0).is_err());
        // Too-short BTC offer without room for the Bitcoin gap is refused.
        assert!(safe_taker_timelock_secs("BTC", 3_600).is_err());
        // Valid 24h BTC offer staggers down by Bitcoin's minimum timeout gap.
        let btc_gap = SwapChain::Bitcoin.min_timeout_gap_secs();
        let counter = safe_taker_timelock_secs("BTC", 24 * 3_600).expect("valid 24h BTC offer");
        assert_eq!(counter, 24 * 3_600 - btc_gap);
        assert!(
            refuse_unsafe_counter_lock(
                SwapChain::Bitcoin,
                CounterLock {
                    our_expiry_unix: counter,
                    their_expiry_unix: 24 * 3_600,
                    their_confirmations: SwapChain::Bitcoin.min_funding_confirmations(),
                }
            )
            .is_ok()
        );
    }
}
