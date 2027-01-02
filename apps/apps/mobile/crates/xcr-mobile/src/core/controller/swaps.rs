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

//! Cross-chain swaps and P2P fiat. The logic is in `xcr_wallet::atomic_swaps` and
//! `xcr_wallet::fiat_escrow`, shared with the desktop; this only checks balances, keeps the
//! snapshot current and saves to disk.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use xcr_crypto::PublicKey;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{hex_decode_array, hex_encode};
use xcr_wallet::atomic_swaps::{
    self, HtlcView, MIN_TIMELOCK_SECS, load_swap_secrets, post_cross_chain_offer,
};
use xcr_wallet::fiat_escrow::{
    self, LocalFiatEscrow, buyer_sign_fiat_sent, decode_fiat_escrow_ticket_for_network,
    decode_pubkey_hex66, default_community_mediator_pubkey, fiat_lock_total, load_fiat_escrows,
    save_fiat_escrows, seller_bond, seller_release_fiat_escrow,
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

type ExpectedSwapClaimsMap = HashMap<(Address, Network, Hash32), u128>;

/// Per-session expected minimum XCR bits for every swap offer hashlock owned by the unlocked
/// wallet on a given network. Cleared on lock and network switch.
static EXPECTED_SWAP_CLAIMS: LazyLock<Mutex<ExpectedSwapClaimsMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Resolves and validates the P2P fiat escrow mediator key for `network` (`C-29b`).
///
/// On Mainnet (`Network::Mainnet`), the Testnet demo mediator is disabled so an explicit,
/// verified, quantum-safe Hybrid mediator key distinct from both buyer and seller is mandatory —
/// preventing sellers from locking funds into an unspendable Mainnet P2SH.
pub(crate) fn resolve_fiat_escrow_mediator(
    network: Network,
    buyer_pk: &PublicKey,
    seller_pk: &PublicKey,
    mediator_hex: &str,
) -> Result<Option<PublicKey>, String> {
    let demo_med = default_community_mediator_pubkey();
    let trimmed = mediator_hex.trim();
    let custom_med = if trimmed.is_empty() {
        if network == Network::Mainnet {
            return Err(String::from(
                "Mainnet cash trade protection needs a verified quantum-safe mediator key (the practice demo mediator is turned off on Mainnet).",
            ));
        }
        None
    } else {
        let Some(pk) = decode_pubkey_hex66(trimmed) else {
            return Err(String::from("That mediator key isn't valid."));
        };
        Some(pk)
    };
    let effective_med = custom_med.unwrap_or(demo_med);
    if buyer_pk == seller_pk || *buyer_pk == effective_med || *seller_pk == effective_med {
        return Err(String::from(
            "Cash trade protection needs three different keys (buyer, seller, mediator).",
        ));
    }
    if network == Network::Mainnet {
        if effective_med == demo_med {
            return Err(String::from(
                "The practice demo mediator key is turned off on Mainnet; enter a verified quantum-safe mediator key.",
            ));
        }
        if !buyer_pk.scheme.is_quantum_safe_account()
            || !seller_pk.scheme.is_quantum_safe_account()
            || !effective_med.scheme.is_quantum_safe_account()
        {
            return Err(String::from(
                "Mainnet cash trade protection needs quantum-safe keys for buyer, seller, and mediator.",
            ));
        }
    }
    Ok(custom_med)
}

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

fn load_expectations_file(dir: &Path) -> HashMap<Hash32, u128> {
    let mut map = HashMap::new();
    let Ok(text) = fs::read_to_string(dir.join(SWAP_EXPECTATIONS_FILE)) else {
        return map;
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hex), Some(bits_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let (Some(bytes), Ok(bits)) = (hex_decode_array::<32>(hex), bits_str.parse::<u128>())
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
    let _ = xcr_secrets::ensure_owner_only_dir(dir);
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
    min_xcr_bits: u128,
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
) -> Option<u128> {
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
    expected_min_bits: Option<u128>,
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
        let _ = xcr_secrets::ensure_owner_only_dir(&scope_dir);
        let (secret, res) = match post_cross_chain_offer(
            &scope_dir,
            &seed,
            xcr,
            counter_asset,
            counter_amount,
            timelock_secs,
            self.endpoint(),
        ) {
            Ok(pair) => pair,
            Err(e) => {
                return self.fail(format!("Couldn't save swap secret: {e}"));
            }
        };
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

    pub(super) fn accept_swap_offer(&self, offer_id: Hash32) {
        let Some(seed) = self.seed() else { return };
        let pin_wallet = self.handle_pin_wallet_path();
        let (taker, mut taker_kp, _) =
            xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), &seed);
        match receipt(atomic_swaps::cli_accept_swap_offer_with_keypair(
            taker,
            &mut taker_kp,
            offer_id,
            self.endpoint(),
        )) {
            Ok(_) => self.ok("Swap offer accepted."),
            Err(e) => self.fail(format!("Couldn't accept the offer: {e}")),
        }
    }

    pub(super) fn cancel_swap_offer(&self, offer_id: Hash32) {
        let Some(seed) = self.seed() else { return };
        let pin_wallet = self.handle_pin_wallet_path();
        let (maker, mut maker_kp, _) =
            xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), &seed);
        match receipt(atomic_swaps::cli_cancel_swap_offer_with_keypair(
            maker,
            &mut maker_kp,
            offer_id,
            self.endpoint(),
        )) {
            Ok(_) => self.ok("Swap offer cancelled. Your XCR is back in your wallet."),
            Err(e) => self.fail(format!("Couldn't cancel the offer: {e}")),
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
        if xcr > Amount::from_credits(u128::from(cap)).unwrap_or(Amount::ZERO) {
            return self.fail(format!(
                "New traders can sell up to {} XCR at a time. Finish a smaller trade first.",
                xcr_primitives::group_thousands(u128::from(cap))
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

    /// Seller: locks the trade and bond with the buyer whose key is `buyer_key_hex` and
    /// `mediator_key_hex` (required verified PQ Hybrid key on Mainnet; optional on practice).
    pub(super) fn lock_fiat_escrow(
        &self,
        buyer_key_hex: &str,
        mediator_key_hex: &str,
        trade: Amount,
        bond_pct: u64,
        label: &str,
    ) {
        let Some(seed) = self.seed() else { return };
        let Some(buyer) = decode_pubkey_hex66(buyer_key_hex) else {
            return self.fail("That buyer key isn't valid. Ask them to copy it again.");
        };
        let pin_wallet = self.handle_pin_wallet_path();
        let seller = xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), &seed)
            .1
            .public_key();
        let network = read(&self.state).network;
        let custom_mediator =
            match resolve_fiat_escrow_mediator(network, &buyer, &seller, mediator_key_hex) {
                Ok(m) => m,
                Err(msg) => return self.fail(msg),
            };
        let bond = seller_bond(trade, bond_pct);
        if !self.spendable_check(fiat_lock_total(trade, bond)) {
            return;
        }
        xcr_wallet::set_cli_network(network.profile());
        match fiat_escrow::lock_fiat_escrow_with_mediator(
            &seed,
            buyer,
            custom_mediator,
            trade,
            bond,
            label,
            self.endpoint(),
        ) {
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
        let (network, me) = {
            let snap = read(&self.state);
            (snap.network.profile(), snap.address)
        };
        let Some(esc) = decode_fiat_escrow_ticket_for_network(ticket, network) else {
            return self.fail("That isn't a valid trade ticket.");
        };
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
        if let Err(e) = xcr_secrets::ensure_owner_only_dir(&scope)
            .and_then(|()| save_fiat_escrows(&scope, &all))
        {
            self.fail(format!("Couldn't save your cash trades: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_htlc(recipient: Address, amount_bits: u128) -> HtlcView {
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

    #[test]
    fn mainnet_fiat_escrow_requires_explicit_verified_pq_mediator() {
        use xcr_crypto::{Keypair, SignatureScheme};
        use xcr_wallet::fiat_escrow::encode_pubkey_hex66;

        let seller = xcr_sdk::account_keypair(&[0x11; 32]).public_key();
        let buyer = xcr_sdk::account_keypair(&[0x22; 32]).public_key();
        let pq_med = xcr_sdk::account_keypair(&[0x33; 32]).public_key();
        let demo_med = default_community_mediator_pubkey();
        let classical_med = Keypair::from_seed(SignatureScheme::Ed25519, [0x44; 32]).public_key();

        // Mainnet MUST reject empty/None mediator (C-29b fund-freeze guard).
        assert!(resolve_fiat_escrow_mediator(Network::Mainnet, &buyer, &seller, "").is_err());
        // Mainnet MUST reject explicit demo mediator pubkey.
        assert!(
            resolve_fiat_escrow_mediator(
                Network::Mainnet,
                &buyer,
                &seller,
                &encode_pubkey_hex66(&demo_med),
            )
            .is_err()
        );
        // Mainnet MUST reject classical (non-PQ) mediator pubkey.
        assert!(
            resolve_fiat_escrow_mediator(
                Network::Mainnet,
                &buyer,
                &seller,
                &encode_pubkey_hex66(&classical_med),
            )
            .is_err()
        );
        // Mainnet MUST reject duplicate buyer/mediator key.
        assert!(
            resolve_fiat_escrow_mediator(
                Network::Mainnet,
                &buyer,
                &seller,
                &encode_pubkey_hex66(&buyer),
            )
            .is_err()
        );
        // Mainnet ACCEPTS an explicit distinct verified PQ Hybrid mediator key.
        assert_eq!(
            resolve_fiat_escrow_mediator(
                Network::Mainnet,
                &buyer,
                &seller,
                &encode_pubkey_hex66(&pq_med),
            ),
            Ok(Some(pq_med))
        );
        // Testnet still permits blank (demo mediator) or explicit PQ key.
        assert_eq!(
            resolve_fiat_escrow_mediator(Network::Testnet, &buyer, &seller, ""),
            Ok(None)
        );
        assert_eq!(
            resolve_fiat_escrow_mediator(
                Network::Testnet,
                &buyer,
                &seller,
                &encode_pubkey_hex66(&pq_med),
            ),
            Ok(Some(pq_med))
        );
    }

    #[test]
    fn fiat_ticket_decode_uses_explicit_network_not_global_cli_network() {
        use xcr_sdk::CredScript;
        use xcr_wallet::fiat_escrow::encode_fiat_escrow_ticket;

        let seller = xcr_sdk::account_keypair(&[0x11; 32]).public_key();
        let buyer = xcr_sdk::account_keypair(&[0x22; 32]).public_key();
        let demo_med = default_community_mediator_pubkey();
        let pq_med = xcr_sdk::account_keypair(&[0x33; 32]).public_key();

        let make_ticket = |med: PublicKey| {
            let script = CredScript::two_of_three_escrow(buyer, seller, med);
            encode_fiat_escrow_ticket(&LocalFiatEscrow {
                vault_id: Hash32([0x55; 32]),
                script_uri: script.to_uri(),
                seller_address: seller.to_address(),
                buyer_address: buyer.to_address(),
                buyer_pubkey: buyer,
                seller_pubkey: seller,
                mediator_pubkey: med,
                trade_xcr: Amount::from_credits(10).unwrap(),
                seller_bond_xcr: Amount::from_credits(2).unwrap(),
                fiat_label: "USD:Zelle".into(),
                buyer_cosig_hex: String::new(),
                settled: false,
            })
        };

        let demo_ticket = make_ticket(demo_med);
        let pq_ticket = make_ticket(pq_med);

        // Even if global cli_network() is Testnet, explicit Mainnet decode MUST reject demo tickets.
        xcr_wallet::set_cli_network(Network::Testnet.profile());
        assert!(
            decode_fiat_escrow_ticket_for_network(&demo_ticket, Network::Mainnet.profile())
                .is_none()
        );
        assert!(
            decode_fiat_escrow_ticket_for_network(&demo_ticket, Network::Testnet.profile())
                .is_some()
        );
        assert!(
            decode_fiat_escrow_ticket_for_network(&pq_ticket, Network::Mainnet.profile()).is_some()
        );
    }

    #[test]
    fn accept_and_cancel_swap_offer_roundtrip_via_worker_mock_rpc() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint, NodeRpcRequest};
        use xcr_sdk::{UnlockedSeed, ZeroizingSeed};

        let mut ep = DatagramEndpoint::bind_loopback(0xc761, Duration::from_millis(80)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let saw_accept = Arc::new(AtomicUsize::new(0));
        let saw_cancel = Arc::new(AtomicUsize::new(0));
        let sa = Arc::clone(&saw_accept);
        let sc = Arc::clone(&saw_cancel);
        let offer_id = Hash32::from_bytes([0x6c; 32]);

        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::AcceptSwapOffer {
                        offer_id: oid,
                        signature_bytes,
                        ..
                    } => {
                        assert_eq!(oid, offer_id);
                        assert!(!signature_bytes.is_empty());
                        sa.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: oid,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "offer accepted".into(),
                        }
                    }
                    NodeRpcRequest::CancelSwapOffer {
                        offer_id: oid,
                        signature_bytes,
                        ..
                    } => {
                        assert_eq!(oid, offer_id);
                        assert!(!signature_bytes.is_empty());
                        sc.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: oid,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "offer cancelled".into(),
                        }
                    }
                    _ => NodeRpcResponse::Error("unexpected".into()),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "xcr_mob_c18_swap_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        let net = Network::Testnet;
        xcr_wallet::set_cli_network(net.profile());
        let paths = Arc::new(Paths::new(dir.clone()));
        let nodes = crate::core::net::Nodes::open(Some(&paths.dir));
        nodes.book(net).lock().unwrap().add_by_hand(node_addr);
        // Set node_addr as the preferred node for Testnet.
        let unlocked = UnlockedSeed::new(ZeroizingSeed::new([0x73u8; 32]), net.profile());
        let st = Snapshot {
            network: net,
            locked: false,
            address: xcr_sdk::account_keypair(unlocked.as_bytes()).address(),
            ..Snapshot::default()
        };
        let state = Arc::new(Mutex::new(Arc::new(st)));
        let (poke_tx, _poke_rx) = std::sync::mpsc::channel();
        let worker = Worker {
            paths: Arc::clone(&paths),
            books: super::super::shared::Books::default(),
            state: Arc::clone(&state),
            seed: Arc::new(Mutex::new(Some(unlocked))),
            nodes,
            poke: poke_tx,
            repaint: Arc::new(|| {}),
            store: None,
            external: super::super::external::Link::new(Arc::new(
                xcr_multichain::app::Engine::showing(Default::default()),
            )),
        };
        // Call atomic_swaps directly via worker's accept/cancel methods against node_addr.
        let seed_bytes = *worker.seed.lock().unwrap().as_ref().unwrap().as_bytes();
        let pin_wallet = worker.handle_pin_wallet_path();
        let (actor, mut kp, _) =
            xcr_wallet::key_change::active_account_for_wallet(Some(&pin_wallet), &seed_bytes);
        let acc =
            atomic_swaps::cli_accept_swap_offer_with_keypair(actor, &mut kp, offer_id, node_addr);
        assert!(receipt(acc).is_ok());
        let can =
            atomic_swaps::cli_cancel_swap_offer_with_keypair(actor, &mut kp, offer_id, node_addr);
        assert!(receipt(can).is_ok());

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert_eq!(saw_accept.load(Ordering::Relaxed), 1);
        assert_eq!(saw_cancel.load(Ordering::Relaxed), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
