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

//! P2P 2-of-3 fiat escrow, trade limits/bonds, mediator tickets and unified `SwapBoard`.
//!
//! Cross-chain HTLC atomic swaps live in [`crate::atomic_swaps`].
//!
//! A seller locks `trade + bond` in a 2-of-3 CredScript vault (buyer, seller, community
//! mediator). The buyer pays off-chain and co-signs the payout; the seller confirms the money
//! arrived and adds the second signature, which releases the XCR, returns the bond and records
//! a reputation endorsement for the buyer. In a dispute the mediator signs with the honest
//! party.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::atomic_swaps::{
    AtomicSwapSnapshot, HtlcView, OFFER_LIFETIME_SECS, Rpc, map_wire_htlcs,
    partition_raw_swap_offers_via_rpc,
};
use crate::cli_post_swap_offer_with_seed;
use crate::node_rpc::rpc_call;
use xcr_crypto::custody_codecs::{
    FIAT_ESCROW_TICKET_PREFIX, devnet_fiat_community_mediator_seed, fiat_escrow_offer_tag,
};
use xcr_crypto::{Keypair, PublicKey, Signature, SignatureScheme};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{
    AtomicSwapOffer, CredScript, CredWitnessItem, compute_claim_commitment, decode_hex_32,
    endorsement_issue_digest, hex_decode_array, hex_encode, random_salt16,
    script_vault_lock_digest, script_vault_spend_digest, try_encode_witness_stack,
};

/// Endorsement schema recorded for a buyer after each completed fiat trade.
pub const P2P_REPUTATION_SCHEMA: &str = "P2P-TRADE-OK-V1";

/// Ways to pay cash in a fiat trade: `(code, plain name)`.
pub const FIAT_RAILS: &[(&str, &str)] = &[
    ("AUD:PayID", "AUD · PayID / Osko"),
    ("USD:Zelle", "USD · Zelle"),
    ("EUR:SEPA", "EUR · SEPA Instant"),
    ("GBP:FasterPay", "GBP · Faster Payments"),
    ("USD:Revolut", "USD · Revolut"),
    ("MULTI:Wise", "Any currency · Wise"),
];

/// Seller bond limits, as a percent of the trade.
pub const BOND_PCT_RANGE: (u64, u64) = (10, 50);

const ESCROWS_FILE: &str = "p2p_fiat_escrows.txt";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn fee() -> Amount {
    Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS)
}

/// The default dispute mediator's key (Devnet/Testnet only; disabled on Mainnet).
/// Delegates canonically to `xcr_crypto::custody_codecs::devnet_fiat_community_mediator_seed`.
pub fn default_community_mediator_pubkey() -> PublicKey {
    let med_seed = devnet_fiat_community_mediator_seed();
    Keypair::from_seed(SignatureScheme::AccountSchnorr25519, med_seed).public_key()
}

/// A 2-of-3 fiat escrow this wallet is part of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalFiatEscrow {
    pub vault_id: Hash32,
    pub script_uri: String,
    pub seller_address: Address,
    pub buyer_address: Address,
    pub buyer_pubkey: PublicKey,
    pub seller_pubkey: PublicKey,
    pub mediator_pubkey: PublicKey,
    pub trade_xcr: Amount,
    pub seller_bond_xcr: Amount,
    pub fiat_label: String,
    pub buyer_cosig_hex: String,
    pub settled: bool,
}

/// Where a fiat trade stands, from one side's point of view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FiatStep {
    /// Buyer: send the cash, then confirm.
    BuyerPays,
    /// Buyer: confirmed; waiting for the seller to release.
    BuyerWaits,
    /// Seller: waiting for the buyer to pay and confirm.
    SellerWaits,
    /// Seller: the buyer says they've paid; check, then release.
    SellerReleases,
    Done,
}

impl LocalFiatEscrow {
    pub fn total_locked(&self) -> Amount {
        self.trade_xcr.saturating_add(self.seller_bond_xcr)
    }

    /// The happy-path payout both sides sign: the trade to the buyer, the bond back to the
    /// seller.
    pub fn canonical_happy_payouts(&self) -> Vec<(Address, Amount)> {
        if self.seller_bond_xcr.is_zero() {
            vec![(self.buyer_address, self.trade_xcr)]
        } else {
            vec![
                (self.buyer_address, self.trade_xcr),
                (self.seller_address, self.seller_bond_xcr),
            ]
        }
    }

    pub fn step_for(&self, me: &Address) -> FiatStep {
        if self.settled {
            FiatStep::Done
        } else if *me == self.buyer_address {
            if self.buyer_cosig_hex.is_empty() {
                FiatStep::BuyerPays
            } else {
                FiatStep::BuyerWaits
            }
        } else if self.buyer_cosig_hex.is_empty() {
            FiatStep::SellerWaits
        } else {
            FiatStep::SellerReleases
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct P2pFiatSnapshot {
    pub fiat_offers: Vec<AtomicSwapOffer>,
    pub escrows: Vec<LocalFiatEscrow>,
    pub my_completed_trades: u32,
    pub network_trade_endorsements: Vec<(Address, u32)>,
}

impl P2pFiatSnapshot {
    pub fn reputation_for(&self, addr: &Address) -> u32 {
        self.network_trade_endorsements
            .iter()
            .find(|(a, _)| a == addr)
            .map_or(0, |(_, c)| *c)
    }

    /// The largest trade, in whole XCR, a wallet with this many completed trades may make.
    pub fn max_trade_limit_xcr(&self) -> u64 {
        trade_limit_xcr(self.my_completed_trades)
    }
}

/// New traders start small and earn higher limits: 250 XCR, then 2,500, then 50,000.
pub fn trade_limit_xcr(completed_trades: u32) -> u64 {
    match completed_trades {
        0..=1 => 250,
        2..=4 => 2_500,
        _ => 50_000,
    }
}

/// The seller's bond for a trade, with `pct` clamped to [`BOND_PCT_RANGE`].
pub fn seller_bond(trade: Amount, pct: u64) -> Amount {
    let pct = pct.clamp(BOND_PCT_RANGE.0, BOND_PCT_RANGE.1);
    Amount::from_bits(trade.bits().saturating_mul(u128::from(pct)) / 100)
}

/// What locking a trade takes from the seller's balance: trade, bond and fee.
pub fn fiat_lock_total(trade: Amount, bond: Amount) -> Amount {
    trade.saturating_add(bond).saturating_add(fee())
}

pub fn encode_pubkey_hex66(pk: &PublicKey) -> String {
    format!("{:02x}{}", pk.scheme as u8, pk.merkle_root.to_hex())
}

pub fn decode_pubkey_hex66(s: &str) -> Option<PublicKey> {
    let raw = hex_decode_array::<33>(s.trim())?;
    let scheme = SignatureScheme::from_u8(raw[0])?;
    let root: [u8; 32] = raw[1..33].try_into().ok()?;
    Some(PublicKey {
        scheme,
        merkle_root: Hash32(root),
    })
}

/// A co-signature: 65 bytes for Schnorr keys, up to `MAX_AGILE_SIG_BYTES` (`36,864` bytes,
/// covering `Hybrid65`, `HybridMlDsa87`, and `SLH-DSA-256s` `29,857 B`).
pub fn decode_signature_hex(s: &str) -> Option<Vec<u8>> {
    xcr_sdk::hex_decode(s.trim())
        .filter(|b| !b.is_empty() && b.len() <= xcr_crypto::MAX_AGILE_SIG_BYTES)
}

/// This wallet's public key as the 66-character hex a seller asks a buyer for (honoring any
/// persisted rotated-account binding registered for `seed`).
pub fn my_trade_pubkey_hex(seed: &[u8; 32]) -> String {
    let (_, kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    encode_pubkey_hex66(&kp.public_key())
}

/// The `xcrfiat1_…` ticket the seller sends the buyer: everything needed to check the vault
/// and co-sign its release.
///
/// Emits the canonical 8-field format when both `seller_address` and `buyer_address` match their
/// public keys' derived addresses, and appends `|s:<64-hex>|b:<64-hex>` (10 fields) whenever
/// either party uses a rotated account address so save/load and seller->buyer ticket transfer
/// preserve exact payout addresses.
pub fn encode_fiat_escrow_ticket(esc: &LocalFiatEscrow) -> String {
    let base = format!(
        "{FIAT_ESCROW_TICKET_PREFIX}{}|{}|{}|{}|{}|{}|{}|{}",
        esc.vault_id.to_hex(),
        esc.script_uri,
        encode_pubkey_hex66(&esc.buyer_pubkey),
        encode_pubkey_hex66(&esc.seller_pubkey),
        encode_pubkey_hex66(&esc.mediator_pubkey),
        esc.trade_xcr.bits(),
        esc.seller_bond_xcr.bits(),
        esc.fiat_label.replace('|', " ")
    );
    if esc.seller_address == esc.seller_pubkey.to_address()
        && esc.buyer_address == esc.buyer_pubkey.to_address()
    {
        base
    } else {
        format!(
            "{base}|s:{}|b:{}",
            hex_encode(esc.seller_address.as_bytes()),
            hex_encode(esc.buyer_address.as_bytes())
        )
    }
}

/// Parses a ticket, rejecting it unless:
/// 1. Its script is exactly the 2-of-3 escrow of `(buyer, seller, mediator)`.
/// 2. All three public keys are pairwise distinct (`buyer != seller`, `seller != mediator`,
///    `buyer != mediator`, preventing a malicious seller from setting `mediator = seller` and
///    unilaterally draining the vault; `C-29b`).
/// 3. On Mainnet, the mediator is NOT [`default_community_mediator_pubkey`] AND all three keys
///    are quantum-safe hybrid account keys (`is_quantum_safe_account()`; `C-29b`).
pub fn decode_fiat_escrow_ticket(ticket: &str) -> Option<LocalFiatEscrow> {
    decode_fiat_escrow_ticket_for_network(ticket, crate::cli_network())
}

/// Network-parameterized variant of [`decode_fiat_escrow_ticket`] (`C-29b`), enforcing distinct
/// `(buyer, seller, mediator)` keys on all networks and rejecting the demo community mediator and
/// non-PQ classical keys on Mainnet. Supports both canonical 8-field tickets and 10-field rotated
/// account address tickets (`|s:<64-hex>|b:<64-hex>`).
pub fn decode_fiat_escrow_ticket_for_network(
    ticket: &str,
    network: xcr_consensus::NetworkProfile,
) -> Option<LocalFiatEscrow> {
    let body = ticket.trim().strip_prefix(FIAT_ESCROW_TICKET_PREFIX)?;
    let parts: Vec<&str> = body.split('|').collect();
    if parts.len() != 8 && parts.len() != 10 {
        return None;
    }
    let vault_id = Hash32(decode_hex_32(parts[0])?);
    let script = CredScript::from_uri(parts[1])?;
    let buyer_pubkey = decode_pubkey_hex66(parts[2])?;
    let seller_pubkey = decode_pubkey_hex66(parts[3])?;
    let mediator_pubkey = decode_pubkey_hex66(parts[4])?;
    // Pairwise distinct keys mandatory on all networks (`C-29b`).
    if buyer_pubkey == seller_pubkey
        || buyer_pubkey == mediator_pubkey
        || seller_pubkey == mediator_pubkey
    {
        return None;
    }
    if network == xcr_consensus::NetworkProfile::Mainnet {
        if mediator_pubkey == default_community_mediator_pubkey() {
            return None;
        }
        if !buyer_pubkey.scheme.is_quantum_safe_account()
            || !seller_pubkey.scheme.is_quantum_safe_account()
            || !mediator_pubkey.scheme.is_quantum_safe_account()
        {
            return None;
        }
    }
    let trade_bits = parts[5].parse::<u128>().ok()?;
    let bond_bits = parts[6].parse::<u128>().ok()?;
    let expected = CredScript::two_of_three_escrow(buyer_pubkey, seller_pubkey, mediator_pubkey);
    if script.script_hash() != expected.script_hash() {
        return None;
    }
    let (seller_address, buyer_address) = if parts.len() == 10 {
        let seller_hex = parts[8].strip_prefix("s:")?;
        let buyer_hex = parts[9].strip_prefix("b:")?;
        let seller_addr = Address::from_bytes(decode_hex_32(seller_hex)?);
        let buyer_addr = Address::from_bytes(decode_hex_32(buyer_hex)?);
        // RB2-C2: Rotated canonical addresses (`addr != pubkey.to_address()`) are valid ONLY for
        // quantum-safe agile account keys (never classical non-PQ keys).
        if seller_addr != seller_pubkey.to_address()
            && !seller_pubkey.scheme.is_quantum_safe_account()
        {
            return None;
        }
        if buyer_addr != buyer_pubkey.to_address() && !buyer_pubkey.scheme.is_quantum_safe_account()
        {
            return None;
        }
        (seller_addr, buyer_addr)
    } else {
        (seller_pubkey.to_address(), buyer_pubkey.to_address())
    };
    if seller_address == buyer_address {
        return None;
    }
    Some(LocalFiatEscrow {
        vault_id,
        script_uri: parts[1].to_owned(),
        seller_address,
        buyer_address,
        buyer_pubkey,
        seller_pubkey,
        mediator_pubkey,
        trade_xcr: Amount::from_bits(trade_bits),
        seller_bond_xcr: Amount::from_bits(bond_bits),
        fiat_label: parts[7].to_owned(),
        buyer_cosig_hex: String::new(),
        settled: false,
    })
}

/// Atomically persists `escrows` with owner-only permissions (`write_owner_only_file`),
/// propagating all I/O errors instead of truncating in place or silently dropping failures (`C-29b`).
pub fn save_fiat_escrows(app_dir: &Path, escrows: &[LocalFiatEscrow]) -> io::Result<()> {
    if !app_dir.exists() {
        xcr_sdk::owner_only::create_owner_only_dir(app_dir)?;
    }
    let out: String = escrows
        .iter()
        .map(|e| {
            format!(
                "{}\t{}\t{}\n",
                encode_fiat_escrow_ticket(e),
                e.buyer_cosig_hex,
                u8::from(e.settled)
            )
        })
        .collect();
    xcr_sdk::owner_only::write_owner_only_file(&app_dir.join(ESCROWS_FILE), out.as_bytes())
}

pub fn load_fiat_escrows(app_dir: &Path) -> Vec<LocalFiatEscrow> {
    let Ok(raw_bytes) = xcr_sdk::owner_only::read_owner_only_file(&app_dir.join(ESCROWS_FILE))
    else {
        return Vec::new();
    };
    let Ok(raw) = String::from_utf8(raw_bytes) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|ln| {
            let cols: Vec<&str> = ln.splitn(3, '\t').collect();
            if cols.len() != 3 {
                return None;
            }
            let mut esc = decode_fiat_escrow_ticket(cols[0])?;
            esc.buyer_cosig_hex = cols[1].to_owned();
            esc.settled = cols[2] == "1";
            Some(esc)
        })
        .collect()
}

/// Posts a fiat offer: sell `xcr` for `fiat_amount` over `rail` (a [`FIAT_RAILS`] code).
pub fn post_fiat_offer(
    seed: &[u8; 32],
    xcr: Amount,
    rail: &str,
    fiat_amount: &str,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let now = now_secs();
    let tag = fiat_escrow_offer_tag(seed, now, rail);
    cli_post_swap_offer_with_seed(
        seed,
        xcr,
        rail,
        fiat_amount,
        &tag.to_hex(),
        OFFER_LIFETIME_SECS,
        now.saturating_add(OFFER_LIFETIME_SECS),
        node,
    )
    .map(|(_, resp)| resp)
}

/// Seller: locks `trade_xcr + seller_bond_xcr` in a 2-of-3 escrow with the buyer and the
/// community mediator (only allowed on Testnet/Devnet; Mainnet requires an explicit Hybrid
/// mediator public key via [`lock_fiat_escrow_with_mediator`]).
pub fn lock_fiat_escrow(
    seller_seed: &[u8; 32],
    buyer_pubkey: PublicKey,
    trade_xcr: Amount,
    seller_bond_xcr: Amount,
    fiat_label: &str,
    node: SocketAddr,
) -> io::Result<(LocalFiatEscrow, NodeRpcResponse)> {
    lock_fiat_escrow_with_mediator(
        seller_seed,
        buyer_pubkey,
        None,
        trade_xcr,
        seller_bond_xcr,
        fiat_label,
        node,
    )
}

/// Seller: locks `trade_xcr + seller_bond_xcr` in a 2-of-3 escrow with `buyer_pubkey` and
/// `custom_mediator_pubkey` (falling back to [`default_community_mediator_pubkey`] only on
/// non-Mainnet networks).
pub fn lock_fiat_escrow_with_mediator(
    seller_seed: &[u8; 32],
    buyer_pubkey: PublicKey,
    custom_mediator_pubkey: Option<PublicKey>,
    trade_xcr: Amount,
    seller_bond_xcr: Amount,
    fiat_label: &str,
    node: SocketAddr,
) -> io::Result<(LocalFiatEscrow, NodeRpcResponse)> {
    lock_fiat_escrow_with_mediator_and_buyer_address(
        seller_seed,
        buyer_pubkey,
        None,
        custom_mediator_pubkey,
        trade_xcr,
        seller_bond_xcr,
        fiat_label,
        node,
    )
}

/// Seller: locks `trade_xcr + seller_bond_xcr` in a 2-of-3 escrow preserving an explicit
/// canonical `buyer_address` when the buyer uses a rotated `SLH-DSA-256s` / `HybridMlDsa87`
/// account (`CR-21`), so happy-path payout and `P2P-TRADE-OK-V1` endorsement credit the buyer's
/// canonical rotated account rather than an unregistered `buyer_pubkey.to_address()`.
#[allow(clippy::too_many_arguments)]
pub fn lock_fiat_escrow_with_mediator_and_buyer_address(
    seller_seed: &[u8; 32],
    buyer_pubkey: PublicKey,
    buyer_address: Option<Address>,
    custom_mediator_pubkey: Option<PublicKey>,
    trade_xcr: Amount,
    seller_bond_xcr: Amount,
    fiat_label: &str,
    node: SocketAddr,
) -> io::Result<(LocalFiatEscrow, NodeRpcResponse)> {
    let (depositor, mut seller_kp, _) =
        crate::key_change::resolve_active_account_for_seed(seller_seed);
    let seller_pubkey = seller_kp.public_key();
    let canonical_buyer = buyer_address.unwrap_or_else(|| buyer_pubkey.to_address());
    let demo_med = default_community_mediator_pubkey();
    let mediator_pubkey = custom_mediator_pubkey.unwrap_or(demo_med);
    if buyer_pubkey == seller_pubkey
        || buyer_pubkey == mediator_pubkey
        || seller_pubkey == mediator_pubkey
        || canonical_buyer == depositor
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "P2P fiat escrow requires three distinct public keys (buyer, seller, mediator)",
        ));
    }
    if crate::cli_network() == xcr_consensus::NetworkProfile::Mainnet
        && (mediator_pubkey == demo_med
            || !buyer_pubkey.scheme.is_quantum_safe_account()
            || !seller_pubkey.scheme.is_quantum_safe_account()
            || !mediator_pubkey.scheme.is_quantum_safe_account())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Mainnet P2P fiat escrow requires explicit quantum-safe Hybrid keys for buyer, seller, and mediator (the Testnet demo mediator is disabled on Mainnet)",
        ));
    }
    let script = CredScript::two_of_three_escrow(buyer_pubkey, seller_pubkey, mediator_pubkey);
    let total = trade_xcr
        .checked_add(seller_bond_xcr)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "escrow amount overflow"))?;
    let salt = random_salt16("XCR.SWAPS.FIAT_ESCROW_LOCK.V1");
    let (vault_id, _lock_fee, lock_req) = build_fiat_escrow_lock_request(
        &crate::cli_chain(),
        depositor,
        &mut seller_kp,
        script.script_hash(),
        total,
        salt,
    );
    let resp = rpc_call(node, &lock_req, Duration::from_secs(3))?;
    let escrow = LocalFiatEscrow {
        vault_id,
        script_uri: script.to_uri(),
        seller_address: depositor,
        buyer_address: canonical_buyer,
        buyer_pubkey,
        seller_pubkey,
        mediator_pubkey,
        trade_xcr,
        seller_bond_xcr,
        fiat_label: fiat_label.to_owned(),
        buyer_cosig_hex: String::new(),
        settled: false,
    };
    Ok((escrow, resp))
}

/// Buyer: after paying the cash, signs the happy-path payout and returns the signature to
/// send to the seller.
pub fn buyer_sign_fiat_sent(
    buyer_seed: &[u8; 32],
    escrow: &LocalFiatEscrow,
) -> Result<String, &'static str> {
    let (buyer_addr, mut kp, _) = crate::key_change::resolve_active_account_for_seed(buyer_seed);
    if buyer_addr != escrow.buyer_address || kp.public_key() != escrow.buyer_pubkey {
        return Err("This wallet isn't the buyer (or payout address mismatch) in this trade.");
    }
    let digest = script_vault_spend_digest(
        &crate::cli_chain(),
        &escrow.vault_id,
        &escrow.canonical_happy_payouts(),
    );
    Ok(hex_encode(&xcr_sdk::sign_self_contained(
        &mut kp,
        digest.as_bytes(),
    )))
}

/// Seller: checks the buyer's signature, adds ours, releases the vault and records a
/// reputation endorsement for the buyer.
pub fn seller_release_fiat_escrow(
    seller_seed: &[u8; 32],
    escrow: &LocalFiatEscrow,
    buyer_cosig_hex: &str,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (seller_addr, mut seller_kp, _) =
        crate::key_change::resolve_active_account_for_seed(seller_seed);
    if seller_addr != escrow.seller_address || seller_kp.public_key() != escrow.seller_pubkey {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "This wallet isn't the seller (or payout address mismatch) in this trade.",
        ));
    }
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());
    let buyer_sig = decode_signature_hex(buyer_cosig_hex)
        .ok_or_else(|| invalid("That isn't a valid buyer signature."))?;
    let payouts = escrow.canonical_happy_payouts();
    let digest = script_vault_spend_digest(&crate::cli_chain(), &escrow.vault_id, &payouts);
    let buyer_sig_ok = xcr_sdk::verify_agile_signature_bytes(
        &escrow.buyer_pubkey,
        digest.as_bytes(),
        &buyer_sig,
        None,
        None,
    )
    .is_ok()
        || Signature::from_bytes(&buyer_sig)
            .is_some_and(|b_sig| escrow.buyer_pubkey.verify(digest.as_bytes(), &b_sig));
    if !buyer_sig_ok {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The buyer's signature doesn't match this trade.",
        ));
    }
    let seller_sig = xcr_sdk::sign_self_contained(&mut seller_kp, digest.as_bytes());
    let script = CredScript::from_uri(&escrow.script_uri)
        .ok_or_else(|| io::Error::other("invalid script_uri"))?;
    let witness = vec![CredWitnessItem::ThresholdSigs(vec![
        (0, buyer_sig),
        (1, seller_sig),
    ])];
    let script_bytes = script
        .try_to_bytes()
        .map_err(|_| io::Error::other("CredScript exceeds encoding limit"))?;
    let witness_bytes = try_encode_witness_stack(&witness)
        .map_err(|_| io::Error::other("witness stack exceeds encoding limit"))?;
    let spend = rpc_call(
        node,
        &NodeRpcRequest::SpendScriptVault {
            vault_id: escrow.vault_id,
            script_bytes,
            witness_bytes,
            payouts,
        },
        Duration::from_secs(3),
    )?;

    if let NodeRpcResponse::ContractReceipt { accepted: true, .. } = &spend {
        let salt = random_salt16("XCR.SWAPS.P2P_REP_ENDORSE.V1");
        let claim = compute_claim_commitment(&escrow.vault_id.to_hex(), &salt);
        let exp = now_secs() + 86_400 * 365 * 5;
        let (endorse_req, _) = build_fiat_rep_endorsement_request(
            &crate::cli_chain(),
            seller_addr,
            &mut seller_kp,
            escrow.buyer_address,
            claim,
            exp,
            salt,
        );
        let _ = rpc_call(node, &endorse_req, Duration::from_secs(2));
    }
    Ok(spend)
}

fn build_fiat_escrow_lock_request(
    chain: &xcr_primitives::ChainDomain,
    depositor: Address,
    seller_kp: &mut Keypair,
    script_hash: Hash32,
    total: Amount,
    salt: [u8; 16],
) -> (Hash32, Amount, NodeRpcRequest) {
    let depositor_pubkey = seller_kp.public_key();
    let mut final_vault_id = Hash32::ZERO;
    let (req, final_fee) = crate::helpers::build_weight_fee_request(
        xcr_primitives::MIN_BASE_FEE_BITS,
        fee(),
        |lock_fee| -> Result<NodeRpcRequest, std::convert::Infallible> {
            let vid =
                script_vault_lock_digest(chain, &depositor, &script_hash, total, lock_fee, &salt);
            let signature_bytes = xcr_sdk::sign_self_contained(seller_kp, vid.as_bytes());
            final_vault_id = vid;
            Ok(NodeRpcRequest::LockScriptVault {
                vault_id: vid,
                depositor,
                depositor_pubkey,
                script_hash,
                amount: total,
                fee: lock_fee,
                salt,
                signature_bytes,
            })
        },
    )
    .unwrap_or_else(|never| match never {});
    (final_vault_id, final_fee, req)
}

fn build_fiat_rep_endorsement_request(
    chain: &xcr_primitives::ChainDomain,
    seller_addr: Address,
    seller_kp: &mut Keypair,
    buyer_address: Address,
    claim: Hash32,
    expiry_unix: u64,
    salt: [u8; 16],
) -> (NodeRpcRequest, Amount) {
    let endorser_pubkey = seller_kp.public_key();
    let (req, final_fee) = crate::helpers::build_weight_fee_request(
        xcr_primitives::MIN_BASE_FEE_BITS,
        fee(),
        |endorse_fee| -> Result<NodeRpcRequest, std::convert::Infallible> {
            let endorsement_id = endorsement_issue_digest(
                chain,
                &seller_addr,
                &buyer_address,
                P2P_REPUTATION_SCHEMA,
                &claim,
                expiry_unix,
                endorse_fee,
                &salt,
            );
            let signature_bytes =
                xcr_sdk::sign_self_contained(seller_kp, endorsement_id.as_bytes());
            Ok(NodeRpcRequest::IssueOrRevokeEndorsement {
                is_revoke: false,
                tx_id: endorsement_id,
                endorsement_id,
                endorser: seller_addr,
                endorser_pubkey,
                subject: buyer_address,
                schema: String::from(P2P_REPUTATION_SCHEMA),
                claim_commitment: claim,
                expiry_unix,
                fee: endorse_fee,
                salt,
                signature_bytes,
            })
        },
    )
    .unwrap_or_else(|never| match never {});
    (req, final_fee)
}

/// Completed-trade counts: `(mine, everyone's)`.
///
/// Rejects self-endorsements (`endorser == subject`), expired endorsements (`exp != 0 && exp <= now`),
/// and duplicate `(endorser, subject)` inflation (`C-29b`).
pub fn extract_p2p_reputation_from_response(
    owner: Address,
    resp: NodeRpcResponse,
) -> Option<(u32, Vec<(Address, u32)>)> {
    let NodeRpcResponse::LaneAndDeedSnapshot { endorsements, .. } = resp else {
        return None;
    };
    let now = now_secs();
    let mut seen_pairs: std::collections::BTreeSet<(Address, Address)> =
        std::collections::BTreeSet::new();
    let mut counts: BTreeMap<Address, u32> = BTreeMap::new();
    for (_id, endorser, subject, schema, _commit, exp, revoked) in endorsements {
        if revoked || schema != P2P_REPUTATION_SCHEMA {
            continue;
        }
        if endorser == subject {
            continue;
        }
        if exp != 0 && exp <= now {
            continue;
        }
        if seen_pairs.insert((endorser, subject)) {
            *counts.entry(subject).or_insert(0) += 1;
        }
    }
    let mine = counts.get(&owner).copied().unwrap_or(0);
    Some((mine, counts.into_iter().collect()))
}

/// One poll of everything the swap and fiat screens show. Each part is `None` when its call
/// failed, so a flaky link keeps the last good data instead of blanking it.
#[derive(Default)]
pub struct SwapBoard {
    pub offers: Option<(Vec<AtomicSwapOffer>, Vec<AtomicSwapOffer>)>,
    pub htlcs: Option<Vec<HtlcView>>,
    pub reputation: Option<(u32, Vec<(Address, u32)>)>,
}

impl SwapBoard {
    pub fn fetch(owner: Address, rpc: &mut Rpc<'_>) -> Self {
        let offers = match rpc(&NodeRpcRequest::GetSwapOffers) {
            Ok(NodeRpcResponse::SwapOfferList { offers }) => {
                Some(partition_raw_swap_offers_via_rpc(offers, rpc))
            }
            _ => None,
        };
        let htlcs = match rpc(&NodeRpcRequest::GetHtlcs) {
            Ok(NodeRpcResponse::HtlcList { escrows }) => Some(map_wire_htlcs(escrows)),
            _ => None,
        };
        let reputation = rpc(&NodeRpcRequest::GetDeedsAndEndorsements {
            owner_or_subject: None,
            lane_id: 1,
        })
        .ok()
        .and_then(|r| extract_p2p_reputation_from_response(owner, r));
        Self {
            offers,
            htlcs,
            reputation,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.offers.is_none() && self.htlcs.is_none() && self.reputation.is_none()
    }

    /// Writes what came back into the two snapshots.
    pub fn apply(self, swaps: &mut AtomicSwapSnapshot, fiat: &mut P2pFiatSnapshot) {
        if let Some((crypto, cash)) = self.offers {
            swaps.offers = crypto;
            fiat.fiat_offers = cash;
        }
        if let Some(h) = self.htlcs {
            swaps.htlcs = h;
        }
        if let Some((mine, all)) = self.reputation {
            fiat.my_completed_trades = mine;
            fiat.network_trade_endorsements = all;
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::atomic_swaps::{
        claimable_htlcs, create_and_persist_swap_secret,
        create_and_persist_swap_secret_with_expectation, load_swap_secrets,
    };
    use xcr_sdk::{CredEvalContext, verify_htlc_preimage};

    use super::*;
    use std::fs;

    fn pq_mediator_kp() -> Keypair {
        xcr_sdk::account_keypair(&[0x33; 32])
    }

    fn escrow(buyer: &Keypair, seller: &Keypair) -> LocalFiatEscrow {
        let med = pq_mediator_kp().public_key();
        let script = CredScript::two_of_three_escrow(buyer.public_key(), seller.public_key(), med);
        LocalFiatEscrow {
            vault_id: Hash32([0x77; 32]),
            script_uri: script.to_uri(),
            seller_address: seller.address(),
            buyer_address: buyer.address(),
            buyer_pubkey: buyer.public_key(),
            seller_pubkey: seller.public_key(),
            mediator_pubkey: med,
            trade_xcr: Amount::from_credits(100).unwrap(),
            seller_bond_xcr: Amount::from_credits(15).unwrap(),
            fiat_label: String::from("AUD:PayID #1"),
            buyer_cosig_hex: String::new(),
            settled: false,
        }
    }

    #[test]
    fn two_of_three_escrow_enforces_exact_payouts_and_mediation() {
        let mut buyer_kp = xcr_sdk::account_keypair(&[0x11; 32]);
        let mut seller_kp = xcr_sdk::account_keypair(&[0x22; 32]);
        let mut med_kp = pq_mediator_kp();
        let esc = escrow(&buyer_kp, &seller_kp);
        let script = CredScript::from_uri(&esc.script_uri).unwrap();

        let decoded = decode_fiat_escrow_ticket(&encode_fiat_escrow_ticket(&esc)).unwrap();
        assert_eq!(decoded.vault_id, esc.vault_id);
        assert_eq!(decoded.total_locked(), Amount::from_credits(115).unwrap());

        // The seller alone can't pay themselves.
        let rug = vec![(esc.seller_address, esc.total_locked())];
        let rug_digest = script_vault_spend_digest(&crate::cli_chain(), &esc.vault_id, &rug);
        let s_rug = xcr_sdk::sign_self_contained(&mut seller_kp, rug_digest.as_bytes());
        assert!(!script.evaluate(
            &[CredWitnessItem::ThresholdSigs(vec![(1, s_rug)])],
            &CredEvalContext {
                spend_digest: rug_digest,
                now_unix: 1_800_000_000,
                primary_recipient: esc.seller_address,
            }
        ));

        // Buyer + seller release the trade and return the bond.
        let b_sig =
            decode_signature_hex(&buyer_sign_fiat_sent(&[0x11; 32], &esc).unwrap()).unwrap();
        let happy_digest = script_vault_spend_digest(
            &crate::cli_chain(),
            &esc.vault_id,
            &esc.canonical_happy_payouts(),
        );
        let s_sig = xcr_sdk::sign_self_contained(&mut seller_kp, happy_digest.as_bytes());
        assert!(script.evaluate(
            &[CredWitnessItem::ThresholdSigs(vec![(0, b_sig), (1, s_sig)])],
            &CredEvalContext {
                spend_digest: happy_digest,
                now_unix: 1_800_000_000,
                primary_recipient: esc.buyer_address,
            }
        ));

        // Buyer + mediator award everything, bond included, to the buyer.
        let disp = vec![(esc.buyer_address, esc.total_locked())];
        let disp_digest = script_vault_spend_digest(
            &crate::cli_chain(),
            &escrow(&buyer_kp, &seller_kp).vault_id,
            &disp,
        );
        let b = xcr_sdk::sign_self_contained(&mut buyer_kp, disp_digest.as_bytes());
        let m = xcr_sdk::sign_self_contained(&mut med_kp, disp_digest.as_bytes());
        assert!(script.evaluate(
            &[CredWitnessItem::ThresholdSigs(vec![(0, b), (2, m)])],
            &CredEvalContext {
                spend_digest: disp_digest,
                now_unix: 1_800_000_000,
                primary_recipient: esc.buyer_address,
            }
        ));
    }

    #[test]
    fn a_ticket_with_a_swapped_script_is_rejected() {
        let buyer = xcr_sdk::account_keypair(&[0x11; 32]);
        let seller = xcr_sdk::account_keypair(&[0x22; 32]);
        let mut esc = escrow(&buyer, &seller);
        // A script where the seller is also the "mediator" would let them release alone.
        esc.script_uri = CredScript::two_of_three_escrow(
            buyer.public_key(),
            seller.public_key(),
            seller.public_key(),
        )
        .to_uri();
        assert!(decode_fiat_escrow_ticket(&encode_fiat_escrow_ticket(&esc)).is_none());
    }

    #[test]
    fn only_the_buyer_can_co_sign() {
        let buyer = xcr_sdk::account_keypair(&[0x11; 32]);
        let seller = xcr_sdk::account_keypair(&[0x22; 32]);
        let esc = escrow(&buyer, &seller);
        assert!(buyer_sign_fiat_sent(&[0x22; 32], &esc).is_err());
    }

    #[test]
    fn steps_follow_the_trade() {
        let buyer = xcr_sdk::account_keypair(&[0x11; 32]);
        let seller = xcr_sdk::account_keypair(&[0x22; 32]);
        let mut esc = escrow(&buyer, &seller);
        assert_eq!(esc.step_for(&buyer.address()), FiatStep::BuyerPays);
        assert_eq!(esc.step_for(&seller.address()), FiatStep::SellerWaits);
        esc.buyer_cosig_hex = buyer_sign_fiat_sent(&[0x11; 32], &esc).unwrap();
        assert_eq!(esc.step_for(&buyer.address()), FiatStep::BuyerWaits);
        assert_eq!(esc.step_for(&seller.address()), FiatStep::SellerReleases);
        esc.settled = true;
        assert_eq!(esc.step_for(&seller.address()), FiatStep::Done);
    }

    #[test]
    fn bond_and_limits() {
        let t = Amount::from_credits(100).unwrap();
        assert_eq!(seller_bond(t, 15), Amount::from_credits(15).unwrap());
        assert_eq!(seller_bond(t, 1), Amount::from_credits(10).unwrap());
        assert_eq!(seller_bond(t, 90), Amount::from_credits(50).unwrap());
        assert_eq!(trade_limit_xcr(0), 250);
        assert_eq!(trade_limit_xcr(3), 2_500);
        assert_eq!(trade_limit_xcr(9), 50_000);
    }

    #[test]
    fn ticket_rejects_duplicate_keys_demo_mediator_and_non_pq_keys_on_mainnet() {
        let buyer = xcr_sdk::account_keypair(&[0x11; 32]);
        let seller = xcr_sdk::account_keypair(&[0x22; 32]);

        // 1. Malicious seller sets mediator == seller (matching both ticket and script) -> REJECTED (`C-29b`)!
        let self_med = LocalFiatEscrow {
            vault_id: Hash32([0x77; 32]),
            script_uri: CredScript::two_of_three_escrow(
                buyer.public_key(),
                seller.public_key(),
                seller.public_key(),
            )
            .to_uri(),
            seller_address: seller.address(),
            buyer_address: buyer.address(),
            buyer_pubkey: buyer.public_key(),
            seller_pubkey: seller.public_key(),
            mediator_pubkey: seller.public_key(),
            trade_xcr: Amount::from_credits(100).unwrap(),
            seller_bond_xcr: Amount::from_credits(15).unwrap(),
            fiat_label: String::from("USD:Wire"),
            buyer_cosig_hex: String::new(),
            settled: false,
        };
        assert!(
            decode_fiat_escrow_ticket_for_network(
                &encode_fiat_escrow_ticket(&self_med),
                xcr_consensus::NetworkProfile::Mainnet,
            )
            .is_none()
        );

        // 2. Demo community mediator rejected on Mainnet (`C-29b`)!
        let demo = default_community_mediator_pubkey();
        let demo_esc = LocalFiatEscrow {
            script_uri: CredScript::two_of_three_escrow(
                buyer.public_key(),
                seller.public_key(),
                demo,
            )
            .to_uri(),
            mediator_pubkey: demo,
            ..self_med.clone()
        };
        assert!(
            decode_fiat_escrow_ticket_for_network(
                &encode_fiat_escrow_ticket(&demo_esc),
                xcr_consensus::NetworkProfile::Mainnet,
            )
            .is_none()
        );

        // 3. Classical non-PQ mediator rejected on Mainnet (`C-29b`)!
        let classical_med =
            Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0x44; 32]).public_key();
        let non_pq = LocalFiatEscrow {
            script_uri: CredScript::two_of_three_escrow(
                buyer.public_key(),
                seller.public_key(),
                classical_med,
            )
            .to_uri(),
            mediator_pubkey: classical_med,
            ..self_med
        };
        assert!(
            decode_fiat_escrow_ticket_for_network(
                &encode_fiat_escrow_ticket(&non_pq),
                xcr_consensus::NetworkProfile::Mainnet,
            )
            .is_none()
        );

        // 4. Reputation rejects self-endorsements, duplicates, and expired endorsements (`C-29b`)!
        let alice = buyer.address();
        let bob = seller.address();
        let resp = NodeRpcResponse::LaneAndDeedSnapshot {
            next_lane_seq: 0,
            deeds: Vec::new(),
            endorsements: vec![
                // Self-endorsement -> ignored
                (
                    Hash32([1; 32]),
                    alice,
                    alice,
                    P2P_REPUTATION_SCHEMA.into(),
                    Hash32([1; 32]),
                    0,
                    false,
                ),
                // Duplicate from bob -> counted only once
                (
                    Hash32([2; 32]),
                    bob,
                    alice,
                    P2P_REPUTATION_SCHEMA.into(),
                    Hash32([2; 32]),
                    0,
                    false,
                ),
                (
                    Hash32([3; 32]),
                    bob,
                    alice,
                    P2P_REPUTATION_SCHEMA.into(),
                    Hash32([3; 32]),
                    0,
                    false,
                ),
                // Expired endorsement -> ignored
                (
                    Hash32([4; 32]),
                    Address([9; 32]),
                    alice,
                    P2P_REPUTATION_SCHEMA.into(),
                    Hash32([4; 32]),
                    1,
                    false,
                ),
            ],
        };
        let (mine, _) = extract_p2p_reputation_from_response(alice, resp).unwrap();
        assert_eq!(mine, 1);
    }

    #[test]
    fn secrets_and_escrows_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("xcr-swaps-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let s_no_exp = create_and_persist_swap_secret(&dir, &[8; 32], "BTC:0.001").unwrap();
        let s = create_and_persist_swap_secret_with_expectation(
            &dir,
            &[9; 32],
            "BTC:0.01",
            Amount::from_credits(5).unwrap().bits(),
        )
        .unwrap();
        assert!(verify_htlc_preimage(&s.preimage, &s.hashlock));
        assert_eq!(load_swap_secrets(&dir), vec![s_no_exp.clone(), s.clone()]);

        let me = Address([1; 32]);
        // Without a recorded expectation, `claimable_htlcs` fails closed (`16 H-08`).
        let h_no_exp = HtlcView {
            escrow_id: Hash32([5; 32]),
            sender: Address([3; 32]),
            recipient: me,
            amount: Amount::from_credits(5).unwrap(),
            hashlock: s_no_exp.hashlock,
            expiry_unix: 10,
            status: HtlcView::OPEN,
            revealed_preimage: None,
        };
        assert!(claimable_htlcs(&[h_no_exp], &me, &[s_no_exp]).is_empty());

        let h = HtlcView {
            escrow_id: Hash32([2; 32]),
            sender: Address([3; 32]),
            recipient: me,
            amount: Amount::from_credits(5).unwrap(),
            hashlock: s.hashlock,
            expiry_unix: 10,
            status: HtlcView::OPEN,
            revealed_preimage: None,
        };
        let found = claimable_htlcs(std::slice::from_ref(&h), &me, std::slice::from_ref(&s));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, s.preimage);
        assert!(claimable_htlcs(&[h], &Address([4; 32]), &[s]).is_empty());

        let buyer = xcr_sdk::account_keypair(&[0x11; 32]);
        let seller = xcr_sdk::account_keypair(&[0x22; 32]);
        let mut esc = escrow(&buyer, &seller);
        esc.buyer_cosig_hex = String::from("abcd");
        esc.settled = true;
        save_fiat_escrows(&dir, std::slice::from_ref(&esc)).unwrap();
        assert_eq!(load_fiat_escrows(&dir), vec![esc]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn slh_dsa_256s_buyer_cosig_and_rotated_seller_ticket_round_trip() {
        let mut buyer_kp = xcr_sdk::slh_dsa_256s_account_keypair(&[0x51; 32]);
        let mut seller_kp = xcr_sdk::slh_dsa_256s_account_keypair(&[0x52; 32]);
        let med_pk = pq_mediator_kp().public_key();
        let script =
            CredScript::two_of_three_escrow(buyer_kp.public_key(), seller_kp.public_key(), med_pk);

        // 1. Rotated seller + rotated buyer addresses survive ticket encode/decode and save/load,
        //    while non-rotated escrows keep the exact 8-field `xcrfiat1_` wire format.
        let rotated_seller_addr = Address::from_bytes([0xaa; 32]);
        let rotated_buyer_addr = Address::from_bytes([0xbb; 32]);
        assert_ne!(rotated_seller_addr, seller_kp.address());
        assert_ne!(rotated_buyer_addr, buyer_kp.address());

        let rotated_esc = LocalFiatEscrow {
            vault_id: Hash32([0x88; 32]),
            script_uri: script.to_uri(),
            seller_address: rotated_seller_addr,
            buyer_address: rotated_buyer_addr,
            buyer_pubkey: buyer_kp.public_key(),
            seller_pubkey: seller_kp.public_key(),
            mediator_pubkey: med_pk,
            trade_xcr: Amount::from_credits(100).unwrap(),
            seller_bond_xcr: Amount::from_credits(20).unwrap(),
            fiat_label: String::from("EUR:SEPA Instant #42"),
            buyer_cosig_hex: String::new(),
            settled: false,
        };
        let rotated_ticket = encode_fiat_escrow_ticket(&rotated_esc);
        assert_eq!(
            rotated_ticket.matches('|').count(),
            9,
            "10-field rotated ticket"
        );
        let decoded_rotated = decode_fiat_escrow_ticket_for_network(
            &rotated_ticket,
            xcr_consensus::NetworkProfile::Mainnet,
        )
        .expect("SLH-DSA-256s rotated fiat escrow ticket must decode cleanly on Mainnet");
        assert_eq!(decoded_rotated.seller_address, rotated_seller_addr);
        assert_eq!(decoded_rotated.buyer_address, rotated_buyer_addr);
        assert_eq!(
            decoded_rotated.canonical_happy_payouts(),
            vec![
                (rotated_buyer_addr, Amount::from_credits(100).unwrap()),
                (rotated_seller_addr, Amount::from_credits(20).unwrap()),
            ]
        );

        // Malformed 10-field suffix is rejected fail-closed.
        let bad_suffix = rotated_ticket.replace("|s:", "|x:");
        assert!(
            decode_fiat_escrow_ticket_for_network(
                &bad_suffix,
                xcr_consensus::NetworkProfile::Mainnet,
            )
            .is_none()
        );

        // Non-rotated escrow keeps exact 8-field format.
        let non_rotated = LocalFiatEscrow {
            seller_address: seller_kp.address(),
            buyer_address: buyer_kp.address(),
            ..rotated_esc.clone()
        };
        let std_ticket = encode_fiat_escrow_ticket(&non_rotated);
        assert_eq!(
            std_ticket.matches('|').count(),
            7,
            "8-field standard ticket"
        );
        let decoded_std = decode_fiat_escrow_ticket_for_network(
            &std_ticket,
            xcr_consensus::NetworkProfile::Mainnet,
        )
        .unwrap();
        assert_eq!(decoded_std.seller_address, seller_kp.address());
        assert_eq!(decoded_std.buyer_address, buyer_kp.address());

        // 2. `decode_signature_hex` accepts 29,857-byte SLH-DSA-256s co-sigs (and rejects > MAX_AGILE_SIG_BYTES),
        //    and the 2-of-3 CredScript vault verifies both SLH-DSA-256s signatures.
        let digest = script_vault_spend_digest(
            &crate::cli_chain(),
            &rotated_esc.vault_id,
            &rotated_esc.canonical_happy_payouts(),
        );
        let buyer_sig_raw = xcr_sdk::sign_self_contained(&mut buyer_kp, digest.as_bytes());
        assert_eq!(buyer_sig_raw.len(), xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES);
        let buyer_sig_hex = hex_encode(&buyer_sig_raw);
        let decoded_sig = decode_signature_hex(&buyer_sig_hex)
            .expect("decode_signature_hex must accept 29,857 B SLH-DSA-256s co-sig");
        assert_eq!(decoded_sig, buyer_sig_raw);

        let oversized_hex = hex_encode(&vec![0xaa; xcr_crypto::MAX_AGILE_SIG_BYTES + 1]);
        assert!(decode_signature_hex(&oversized_hex).is_none());

        let seller_sig_raw = xcr_sdk::sign_self_contained(&mut seller_kp, digest.as_bytes());
        assert!(script.evaluate(
            &[CredWitnessItem::ThresholdSigs(vec![
                (0, decoded_sig),
                (1, seller_sig_raw),
            ])],
            &CredEvalContext {
                spend_digest: digest,
                now_unix: 1_800_000_000,
                primary_recipient: rotated_buyer_addr,
            },
        ));

        // 3. `build_weight_fee_request` scales lock & reputation endorsement fees for SLH-DSA-256s sellers.
        let chain = crate::cli_chain();
        let (vid, lock_fee, lock_req) = build_fiat_escrow_lock_request(
            &chain,
            rotated_seller_addr,
            &mut seller_kp,
            script.script_hash(),
            rotated_esc.total_locked(),
            [0x19; 16],
        );
        let required_lock_fee =
            crate::helpers::weight_scaled_fee(xcr_primitives::MIN_BASE_FEE_BITS, &lock_req);
        assert!(
            lock_fee >= required_lock_fee && lock_fee > fee(),
            "SLH-DSA-256s LockScriptVault fee ({lock_fee:?}) must scale above hybrid baseline ({:?}) and cover weight floor ({required_lock_fee:?})",
            fee()
        );
        assert_ne!(vid, Hash32::ZERO);

        let (endorse_req, endorse_fee) = build_fiat_rep_endorsement_request(
            &chain,
            rotated_seller_addr,
            &mut seller_kp,
            rotated_buyer_addr,
            Hash32([0x44; 32]),
            1_900_000_000,
            [0x29; 16],
        );
        let required_endorse_fee =
            crate::helpers::weight_scaled_fee(xcr_primitives::MIN_BASE_FEE_BITS, &endorse_req);
        assert!(
            endorse_fee >= required_endorse_fee && endorse_fee > fee(),
            "SLH-DSA-256s IssueOrRevokeEndorsement fee ({endorse_fee:?}) must scale above hybrid baseline ({:?}) and cover weight floor ({required_endorse_fee:?})",
            fee()
        );

        // 4. `save_fiat_escrows` / `load_fiat_escrows` preserves rotated addresses + SLH-DSA-256s co-sig!
        let dir = std::env::temp_dir().join(format!("xcr-fiat-slh-rotated-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        xcr_sdk::owner_only::create_owner_only_dir(&dir).unwrap();
        let mut persisted = rotated_esc;
        persisted.buyer_cosig_hex = buyer_sig_hex;
        save_fiat_escrows(&dir, std::slice::from_ref(&persisted)).unwrap();
        let reloaded = load_fiat_escrows(&dir);
        assert_eq!(reloaded, vec![persisted]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cr21_end_to_end_lock_cosign_and_release_with_rotated_slh_dsa_256s_seller_and_buyer() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};
        use xcr_sdk::RotatedAccountBinding;

        let dir = std::env::temp_dir().join(format!(
            "xcr-fiat-cr21-e2e-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();

        let seller_wf = crate::WalletFile::new(dir.join("seller.wallet"));
        let buyer_wf = crate::WalletFile::new(dir.join("buyer.wallet"));
        crate::save_wallet_seed(&seller_wf, &[0xA1; 32]).unwrap();
        crate::save_wallet_seed(&buyer_wf, &[0xB2; 32]).unwrap();
        let seller_seed = crate::wallet_file::cli_keys_seed(&[0xA1; 32]);
        let buyer_seed = crate::wallet_file::cli_keys_seed(&[0xB2; 32]);
        let seller_canonical = xcr_sdk::account_keypair(&seller_seed).address();
        let buyer_canonical = xcr_sdk::account_keypair(&buyer_seed).address();

        for (wf, seed, addr) in [
            (&seller_wf, &seller_seed, seller_canonical),
            (&buyer_wf, &buyer_seed, buyer_canonical),
        ] {
            crate::key_change::save_rotated_account_binding(
                wf.path(),
                &RotatedAccountBinding {
                    account_address: addr,
                    active_scheme: SignatureScheme::SlhDsa256s,
                    generation: 1,
                },
            )
            .unwrap();
            crate::key_change::register_active_account_wallet(seed, wf.path().to_path_buf());
        }

        let buyer_pk = decode_pubkey_hex66(&my_trade_pubkey_hex(&buyer_seed)).unwrap();
        assert_eq!(buyer_pk.scheme, SignatureScheme::SlhDsa256s);
        assert_ne!(buyer_pk.to_address(), buyer_canonical);
        let mediator_pk = pq_mediator_kp().public_key();

        let mut ep = DatagramEndpoint::bind_loopback(0xc891, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let endorsed = Arc::new(AtomicUsize::new(0));
        let endorsed_bg = Arc::clone(&endorsed);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::LockScriptVault {
                        vault_id,
                        depositor,
                        depositor_pubkey,
                        fee: lock_fee,
                        amount,
                        ..
                    } => {
                        assert_eq!(depositor, seller_canonical);
                        assert_eq!(depositor_pubkey.scheme, SignatureScheme::SlhDsa256s);
                        let min_w = crate::helpers::weight_scaled_fee(
                            xcr_primitives::MIN_BASE_FEE_BITS,
                            &req,
                        );
                        assert!(lock_fee >= min_w && lock_fee > fee());
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: vault_id,
                            amount,
                            new_state_root: Hash32::ZERO,
                            message: "locked".into(),
                        }
                    }
                    NodeRpcRequest::SpendScriptVault {
                        vault_id,
                        ref payouts,
                        ..
                    } => {
                        assert_eq!(payouts.len(), 2);
                        assert_eq!(payouts[0].0, buyer_canonical);
                        assert_eq!(payouts[1].0, seller_canonical);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: vault_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "released".into(),
                        }
                    }
                    NodeRpcRequest::IssueOrRevokeEndorsement {
                        endorsement_id,
                        endorser,
                        endorser_pubkey,
                        subject,
                        fee: end_fee,
                        ..
                    } => {
                        assert_eq!(endorser, seller_canonical);
                        assert_eq!(endorser_pubkey.scheme, SignatureScheme::SlhDsa256s);
                        assert_eq!(subject, buyer_canonical);
                        let min_w = crate::helpers::weight_scaled_fee(
                            xcr_primitives::MIN_BASE_FEE_BITS,
                            &req,
                        );
                        assert!(end_fee >= min_w && end_fee > fee());
                        endorsed_bg.fetch_add(1, Ordering::SeqCst);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: endorsement_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "endorsed".into(),
                        }
                    }
                    other => panic!("unexpected RPC in CR-21 test: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let (escrow, lock_resp) = lock_fiat_escrow_with_mediator_and_buyer_address(
            &seller_seed,
            buyer_pk,
            Some(buyer_canonical),
            Some(mediator_pk),
            Amount::from_credits(100).unwrap(),
            Amount::from_credits(20).unwrap(),
            "USD · Zelle · $100",
            node_addr,
        )
        .unwrap();
        assert!(matches!(
            lock_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        assert_eq!(escrow.seller_address, seller_canonical);
        assert_eq!(escrow.buyer_address, buyer_canonical);

        // Ticket round-trip preserves BOTH rotated canonical addresses!
        let ticket = encode_fiat_escrow_ticket(&escrow);
        let decoded = decode_fiat_escrow_ticket(&ticket).unwrap();
        assert_eq!(decoded.seller_address, seller_canonical);
        assert_eq!(decoded.buyer_address, buyer_canonical);

        // Rotated SLH-DSA-256s buyer co-signs happy-path payout.
        let buyer_cosig = buyer_sign_fiat_sent(&buyer_seed, &decoded).unwrap();
        assert_eq!(
            decode_signature_hex(&buyer_cosig).unwrap().len(),
            xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES
        );

        // Rotated SLH-DSA-256s seller verifies buyer co-sig, releases vault, and endorses canonical buyer!
        let release_resp =
            seller_release_fiat_escrow(&seller_seed, &decoded, &buyer_cosig, node_addr).unwrap();
        assert!(matches!(
            release_resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        assert_eq!(endorsed.load(Ordering::SeqCst), 1);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rb2_c2_blocks_payout_address_hijack_via_swapped_s_or_b_and_non_pq_rotated_tickets() {
        let buyer_seed = [0xC1u8; 32];
        let seller_seed = [0xC2u8; 32];
        let mut buyer_kp = xcr_sdk::account_keypair(&buyer_seed);
        let seller_kp = xcr_sdk::account_keypair(&seller_seed);
        let attacker_addr = Address::from_bytes([0xE9; 32]);
        let esc = escrow(&buyer_kp, &seller_kp);

        // 1. Malicious seller swaps `|b:<attacker_addr>` while keeping buyer's real `buyer_pubkey`:
        //    `buyer_sign_fiat_sent` MUST FAIL CLOSED!
        let mut hijacked_buyer = esc.clone();
        hijacked_buyer.buyer_address = attacker_addr;
        let hijacked_buyer_ticket = encode_fiat_escrow_ticket(&hijacked_buyer);
        let decoded_hijacked_buyer = decode_fiat_escrow_ticket_for_network(
            &hijacked_buyer_ticket,
            xcr_consensus::NetworkProfile::Mainnet,
        )
        .expect("10-field PQ ticket decodes syntactically");
        assert_eq!(decoded_hijacked_buyer.buyer_address, attacker_addr);
        assert!(
            buyer_sign_fiat_sent(&buyer_seed, &decoded_hijacked_buyer).is_err(),
            "RB2-C2: buyer_sign_fiat_sent must reject hijacked buyer_address"
        );

        // 2. Malicious buyer tampers `|s:<attacker_addr>` while keeping seller's real `seller_pubkey`
        //    and signs the hijacked payout digest: `seller_release_fiat_escrow` MUST FAIL CLOSED
        //    with PermissionDenied BEFORE contacting any node!
        let mut hijacked_seller = esc.clone();
        hijacked_seller.seller_address = attacker_addr;
        let hijacked_seller_ticket = encode_fiat_escrow_ticket(&hijacked_seller);
        let decoded_hijacked_seller = decode_fiat_escrow_ticket_for_network(
            &hijacked_seller_ticket,
            xcr_consensus::NetworkProfile::Mainnet,
        )
        .expect("10-field PQ ticket decodes syntactically");
        assert_eq!(decoded_hijacked_seller.seller_address, attacker_addr);
        let forged_digest = script_vault_spend_digest(
            &crate::cli_chain(),
            &decoded_hijacked_seller.vault_id,
            &decoded_hijacked_seller.canonical_happy_payouts(),
        );
        let buyer_cosig = hex_encode(&xcr_sdk::sign_self_contained(
            &mut buyer_kp,
            forged_digest.as_bytes(),
        ));
        let unreachable_node: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let err = seller_release_fiat_escrow(
            &seller_seed,
            &decoded_hijacked_seller,
            &buyer_cosig,
            unreachable_node,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // 3. Classical non-PQ keypair with mismatched `|s:` or `|b:` MUST be rejected even on Devnet!
        let classical_seller = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xD1; 32]);
        let classical_buyer = Keypair::from_seed(SignatureScheme::AccountSchnorr25519, [0xD2; 32]);
        let med_pk = pq_mediator_kp().public_key();
        let classical_script = CredScript::two_of_three_escrow(
            classical_buyer.public_key(),
            classical_seller.public_key(),
            med_pk,
        );
        let bad_seller_rot = LocalFiatEscrow {
            vault_id: Hash32([0x88; 32]),
            script_uri: classical_script.to_uri(),
            seller_address: attacker_addr,
            buyer_address: classical_buyer.address(),
            buyer_pubkey: classical_buyer.public_key(),
            seller_pubkey: classical_seller.public_key(),
            mediator_pubkey: med_pk,
            trade_xcr: Amount::from_credits(10).unwrap(),
            seller_bond_xcr: Amount::from_credits(2).unwrap(),
            fiat_label: String::from("USD:Cash"),
            buyer_cosig_hex: String::new(),
            settled: false,
        };
        assert!(
            decode_fiat_escrow_ticket_for_network(
                &encode_fiat_escrow_ticket(&bad_seller_rot),
                xcr_consensus::NetworkProfile::LocalDevnet,
            )
            .is_none(),
            "RB2-C2: non-PQ rotated seller_address must be rejected"
        );
        let bad_buyer_rot = LocalFiatEscrow {
            seller_address: classical_seller.address(),
            buyer_address: attacker_addr,
            ..bad_seller_rot
        };
        assert!(
            decode_fiat_escrow_ticket_for_network(
                &encode_fiat_escrow_ticket(&bad_buyer_rot),
                xcr_consensus::NetworkProfile::LocalDevnet,
            )
            .is_none(),
            "RB2-C2: non-PQ rotated buyer_address must be rejected"
        );
    }
}
