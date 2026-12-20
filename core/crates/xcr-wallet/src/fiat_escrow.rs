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
    partition_raw_swap_offers,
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
    encode_witness_stack, endorsement_issue_digest, hex_decode_array, hex_encode, random_salt16,
    script_vault_lock_digest, script_vault_spend_digest,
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

/// A co-signature: 65 bytes for Schnorr keys, up to 5,359 for hybrid keys.
pub fn decode_signature_hex(s: &str) -> Option<Vec<u8>> {
    xcr_sdk::hex_decode(s.trim())
        .filter(|b| !b.is_empty() && b.len() <= xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES)
}

/// This wallet's public key as the 66-character hex a seller asks a buyer for (honoring any
/// persisted rotated-account binding registered for `seed`).
pub fn my_trade_pubkey_hex(seed: &[u8; 32]) -> String {
    let (_, kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    encode_pubkey_hex66(&kp.public_key())
}

/// The `xcrfiat1_…` ticket the seller sends the buyer: everything needed to check the vault
/// and co-sign its release.
pub fn encode_fiat_escrow_ticket(esc: &LocalFiatEscrow) -> String {
    format!(
        "{FIAT_ESCROW_TICKET_PREFIX}{}|{}|{}|{}|{}|{}|{}|{}",
        esc.vault_id.to_hex(),
        esc.script_uri,
        encode_pubkey_hex66(&esc.buyer_pubkey),
        encode_pubkey_hex66(&esc.seller_pubkey),
        encode_pubkey_hex66(&esc.mediator_pubkey),
        esc.trade_xcr.bits(),
        esc.seller_bond_xcr.bits(),
        esc.fiat_label.replace('|', " ")
    )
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
/// non-PQ classical keys on Mainnet.
pub fn decode_fiat_escrow_ticket_for_network(
    ticket: &str,
    network: xcr_consensus::NetworkProfile,
) -> Option<LocalFiatEscrow> {
    let body = ticket.trim().strip_prefix(FIAT_ESCROW_TICKET_PREFIX)?;
    let parts: Vec<&str> = body.splitn(8, '|').collect();
    if parts.len() != 8 {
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
    Some(LocalFiatEscrow {
        vault_id,
        script_uri: parts[1].to_owned(),
        seller_address: seller_pubkey.to_address(),
        buyer_address: buyer_pubkey.to_address(),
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
    let (depositor, mut seller_kp, _) =
        crate::key_change::resolve_active_account_for_seed(seller_seed);
    let seller_pubkey = seller_kp.public_key();
    let demo_med = default_community_mediator_pubkey();
    let mediator_pubkey = custom_mediator_pubkey.unwrap_or(demo_med);
    if buyer_pubkey == seller_pubkey
        || buyer_pubkey == mediator_pubkey
        || seller_pubkey == mediator_pubkey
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
    let lock_fee = fee();
    let vault_id = script_vault_lock_digest(
        &crate::cli_chain(),
        &depositor,
        &script.script_hash(),
        total,
        lock_fee,
        &salt,
    );
    let signature_bytes = xcr_sdk::sign_self_contained(&mut seller_kp, vault_id.as_bytes());
    let depositor_pubkey = seller_pubkey;
    let resp = rpc_call(
        node,
        &NodeRpcRequest::LockScriptVault {
            vault_id,
            depositor,
            depositor_pubkey,
            script_hash: script.script_hash(),
            amount: total,
            fee: lock_fee,
            salt,
            signature_bytes,
        },
        Duration::from_secs(3),
    )?;
    let escrow = LocalFiatEscrow {
        vault_id,
        script_uri: script.to_uri(),
        seller_address: depositor,
        buyer_address: buyer_pubkey.to_address(),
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
    let (_, mut kp, _) = crate::key_change::resolve_active_account_for_seed(buyer_seed);
    if kp.public_key() != escrow.buyer_pubkey {
        return Err("This wallet isn't the buyer in this trade.");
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
    let invalid = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m.to_owned());
    let buyer_sig = decode_signature_hex(buyer_cosig_hex)
        .ok_or_else(|| invalid("That isn't a valid buyer signature."))?;
    let payouts = escrow.canonical_happy_payouts();
    let digest = script_vault_spend_digest(&crate::cli_chain(), &escrow.vault_id, &payouts);
    let b_sig = Signature::from_bytes(&buyer_sig)
        .ok_or_else(|| invalid("That isn't a valid buyer signature."))?;
    if !escrow.buyer_pubkey.verify(digest.as_bytes(), &b_sig) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "The buyer's signature doesn't match this trade.",
        ));
    }
    let (seller_addr, mut seller_kp, _) =
        crate::key_change::resolve_active_account_for_seed(seller_seed);
    if seller_kp.public_key() != escrow.seller_pubkey {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "This wallet isn't the seller in this trade.",
        ));
    }
    let seller_sig = xcr_sdk::sign_self_contained(&mut seller_kp, digest.as_bytes());
    let script = CredScript::from_uri(&escrow.script_uri)
        .ok_or_else(|| io::Error::other("invalid script_uri"))?;
    let witness = vec![CredWitnessItem::ThresholdSigs(vec![
        (0, buyer_sig),
        (1, seller_sig),
    ])];
    let spend = rpc_call(
        node,
        &NodeRpcRequest::SpendScriptVault {
            vault_id: escrow.vault_id,
            script_bytes: script.to_bytes(),
            witness_bytes: encode_witness_stack(&witness),
            payouts,
        },
        Duration::from_secs(3),
    )?;

    if let NodeRpcResponse::ContractReceipt { accepted: true, .. } = &spend {
        let salt = random_salt16("XCR.SWAPS.P2P_REP_ENDORSE.V1");
        let claim = compute_claim_commitment(&escrow.vault_id.to_hex(), &salt);
        let exp = now_secs() + 86_400 * 365 * 5;
        let endorse_fee = fee();
        let endorsement_id = endorsement_issue_digest(
            &crate::cli_chain(),
            &seller_addr,
            &escrow.buyer_address,
            P2P_REPUTATION_SCHEMA,
            &claim,
            exp,
            endorse_fee,
            &salt,
        );
        let signature_bytes =
            xcr_sdk::sign_self_contained(&mut seller_kp, endorsement_id.as_bytes());
        let _ = rpc_call(
            node,
            &NodeRpcRequest::IssueOrRevokeEndorsement {
                is_revoke: false,
                tx_id: endorsement_id,
                endorsement_id,
                endorser: seller_addr,
                endorser_pubkey: seller_kp.public_key(),
                subject: escrow.buyer_address,
                schema: String::from(P2P_REPUTATION_SCHEMA),
                claim_commitment: claim,
                expiry_unix: exp,
                fee: endorse_fee,
                salt,
                signature_bytes,
            },
            Duration::from_secs(2),
        );
    }
    Ok(spend)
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
                Some(partition_raw_swap_offers(offers))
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
}
