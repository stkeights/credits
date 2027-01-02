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

//! Payment instruments beyond a plain transfer: atomic swaps (HTLC), payment channels, limited
//! session keys and token issues (digital cheques live in [`super::cheques`]).
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]`
//!
//! Changing the local sealed `XCRHTLC1` HTLC preimage store format, key derivation, or magic AAD
//! strands users' open atomic swaps and unrevealed preimages.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_contracts::sealed_blobs::{PersistedHtlcRecord, open_htlc_records, seal_htlc_records};
use xcr_crypto::{domain_hash, max_signature_bytes_for_scheme, os_random_fill, zeroize_bytes};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Amount, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::owner_only::write_owner_only_file;
use xcr_sdk::{
    LimitedKeyGrant, PayChanVoucher, TokenIssue, generate_htlc_secret, hex_decode_array,
    htlc_lock_signing_digest, paychan_open_signing_digest, paychan_tick_digest,
    sign_self_contained,
};

use super::{LIVE_RPC_TIMEOUT, LiveWalletGateway};
use crate::json_escape;

/// The gateway makes the secret in a swap it starts (`POST /api/htlc/lock`), so its owner is
/// the one side that could take both legs: let their own lock run out, take the XCR back, and
/// still claim the other side's asset with the secret. Only the order of the two deadlines
/// prevents that. The other side's lock must run out *first*, and by enough for them to see the
/// secret and claim the XCR afterwards. So the side that made the secret, which is refunded
/// second, always has the longer lock. The rule is written in xcr-core
/// `docs/BITCOIN_ETHEREUM_XRP.md` (section 5.2) and in `swaps/CreditAtomicSwap.sol`.
///
/// How long the offer may be taken, from the moment the gateway locks its XCR.
pub(super) const SWAP_OFFER_WINDOW_SECS: u64 = 2 * 3_600;
/// The least time the other side has to claim the XCR after the last moment the secret can be
/// revealed on their chain (the end of their own lock), before any rollup window is added.
pub(super) const SWAP_CLAIM_MARGIN_SECS: u64 = 3_600;
/// How long the other side locks for on Bitcoin, Lightning or Litecoin.
pub(super) const SWAP_TAKER_LOCK_SECS: u64 = 3_600;
/// The base of the other side's lock on an EVM chain: long enough for the gateway's owner to
/// wait until that lock is finalized before claiming it (which reveals the secret), and still
/// claim in good time. A rollup adds its late-inclusion window to this (see
/// [`CounterChain::taker_lock_secs`]).
pub(super) const SWAP_TAKER_LOCK_EVM_SECS: u64 = 2 * 3_600;
/// Arbitrum One: a transaction can be forced in through Ethereum up to 24 hours after it was
/// sent, carrying the time it was sent (the force-inclusion delay, 7,200 Ethereum blocks).
pub(super) const ARBITRUM_ONE_WINDOW_SECS: u64 = 24 * 3_600;
/// OP Stack chains (Optimism, Base): the sequencing window, 3,600 Ethereum blocks. Up to 12
/// hours of the chain's history can be filled in after the fact.
pub(super) const OP_STACK_WINDOW_SECS: u64 = 12 * 3_600;

/// Where the other side of a swap locks its asset, as far as the deadlines care.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CounterChain {
    /// Bitcoin, Lightning or Litecoin.
    Utxo,
    /// Ethereum itself (`ETH`, or a token code ending `-ERC20`).
    Ethereum,
    /// Optimism or Base (`-OP`, `-OPTIMISM`, `-BASE`).
    OpStack,
    /// Arbitrum One (`-ARB`, `-ARBITRUM`).
    Arbitrum,
    /// Anything else. Treated like the slowest rollup we know of.
    Unknown,
}

impl CounterChain {
    /// Reads the chain from an asset code such as `BTC-LN`, `ETH`, `USDT-ERC20` or `USDC-BASE`.
    pub(super) fn of_asset(asset: &str) -> Self {
        let code = asset.trim().to_ascii_uppercase();
        let parts: Vec<&str> = code
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|p| !p.is_empty())
            .collect();
        let any = |names: &[&str]| parts.iter().any(|p| names.contains(p));
        if parts.is_empty() {
            Self::Unknown
        } else if any(&["ARB", "ARB1", "ARBITRUM"]) {
            Self::Arbitrum
        } else if any(&["OP", "OPTIMISM", "BASE"]) {
            Self::OpStack
        } else if code == "ETH" || any(&["ERC20", "ETHEREUM"]) {
            Self::Ethereum
        } else if parts
            .iter()
            .all(|p| ["BTC", "LN", "LTC", "BITCOIN", "LIGHTNING"].contains(p))
        {
            Self::Utxo
        } else {
            Self::Unknown
        }
    }

    /// How long after the time its blocks carry the chain can still add a transaction to its
    /// history (and so reveal a secret).
    pub(super) fn late_inclusion_secs(self) -> u64 {
        match self {
            Self::Utxo | Self::Ethereum => 0,
            Self::OpStack => OP_STACK_WINDOW_SECS,
            Self::Arbitrum | Self::Unknown => ARBITRUM_ONE_WINDOW_SECS,
        }
    }

    /// How long the other side's lock runs, from the moment they take the offer.
    ///
    /// On a rollup the lock must outlast the window in which the gateway's owner can be made to
    /// wait. A sequencer that is up but holds the owner's claim back can still include the
    /// depositor's `refund` and carry the chain's clock past the lock's expiry. The owner can
    /// force the claim in through Ethereum only once the window has passed, and the forced
    /// transaction then carries that later time and reverts as expired. So the lock lasts the
    /// window plus the base time, and the owner's forced claim still lands before it ends.
    pub(super) fn taker_lock_secs(self) -> u64 {
        match self {
            Self::Utxo => SWAP_TAKER_LOCK_SECS,
            _ => SWAP_TAKER_LOCK_EVM_SECS + self.late_inclusion_secs(),
        }
    }

    /// The gap between the two deadlines: the claim margin plus the chain's late-inclusion
    /// window.
    pub(super) fn claim_margin_secs(self) -> u64 {
        SWAP_CLAIM_MARGIN_SECS + self.late_inclusion_secs()
    }
}

/// Whether `swaps/CreditAtomicSwap.sol` has had its independent audit. It has not, so the
/// project deploys it nowhere. Launch does not open other coins when this becomes true: Mainnet
/// lists Bitcoin, Litecoin and Lightning, the same rule as xcr-core's `swap_offer_open_on_mainnet`
/// (`docs/BITCOIN_ETHEREUM_XRP.md` section 5).
#[cfg(test)]
pub(super) const EVM_SWAP_CONTRACT_AUDITED: bool = false;

/// Why a Mainnet gateway refuses to start a swap that is not Bitcoin, Litecoin or Lightning.
pub(super) const EVM_SWAPS_CLOSED_ON_MAINNET: &str = "At launch, Mainnet lists swaps with Bitcoin, Litecoin and Lightning. Other coins stay closed until they have been reviewed.";

/// Whether `asset` is Bitcoin, Litecoin or Lightning.
fn launch_bitcoin_swap(asset: &str) -> bool {
    let code = asset.trim().to_ascii_uppercase();
    let mut parts = code
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|p| !p.is_empty())
        .peekable();
    parts.peek().is_some()
        && parts.all(|p| ["BTC", "LN", "LTC", "BITCOIN", "LITECOIN", "LIGHTNING"].contains(&p))
}

/// Whether the gateway may start a swap against `asset` on `network`. Practice networks allow
/// every chain so the other coins keep being exercised. Mainnet lists Bitcoin, Litecoin and
/// Lightning.
pub(super) fn swap_open_on(network: NetworkProfile, asset: &str) -> bool {
    network != NetworkProfile::Mainnet || launch_bitcoin_swap(asset)
}

/// The deadlines of a swap the gateway starts at `now_unix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SwapSchedule {
    /// When the gateway's own XCR lock runs out and can be refunded.
    pub own_lock_expiry_unix: u64,
    /// How long the other side locks for, from the moment they take the offer.
    pub taker_lock_secs: u64,
    /// The last moment the offer may be taken. A lock made after it could outlast the gateway's
    /// own, or leave less than the claim margin.
    pub offer_expiry_unix: u64,
    /// The gap the schedule keeps between the two deadlines.
    pub claim_margin_secs: u64,
}

impl SwapSchedule {
    pub(super) fn starting_at(now_unix: u64, counter: CounterChain) -> Self {
        let taker_lock_secs = counter.taker_lock_secs();
        let claim_margin_secs = counter.claim_margin_secs();
        let offer_expiry_unix = now_unix.saturating_add(SWAP_OFFER_WINDOW_SECS);
        Self {
            own_lock_expiry_unix: offer_expiry_unix
                .saturating_add(taker_lock_secs)
                .saturating_add(claim_margin_secs),
            taker_lock_secs,
            offer_expiry_unix,
            claim_margin_secs,
        }
    }

    /// The latest the other side's lock can run out, if they take the offer at the last moment.
    pub(super) fn latest_taker_lock_expiry_unix(&self) -> u64 {
        self.offer_expiry_unix.saturating_add(self.taker_lock_secs)
    }
}

/// Loads and authenticates locally persisted `XCRHTLC1` records using `xcr-protocol`'s
/// canonical [`xcr_contracts::sealed_blobs::open_htlc_records`] codec.
pub(super) fn load_persisted_htlc_records(
    path: &Path,
    seed: &[u8; 32],
) -> Vec<PersistedHtlcRecord> {
    let Ok(raw) = std::fs::read(path) else {
        return Vec::new();
    };
    open_htlc_records(seed, &raw).unwrap_or_default()
}

/// Durably appends/upserts an HTLC recovery record into the owner-only `XCRHTLC1` sidecar using
/// `xcr-protocol`'s canonical [`xcr_contracts::sealed_blobs::seal_htlc_records`] codec.
pub(super) fn append_persisted_htlc_record(
    path: &Path,
    seed: &[u8; 32],
    rec: &PersistedHtlcRecord,
) -> std::io::Result<()> {
    let mut records = load_persisted_htlc_records(path, seed);
    records.retain(|r| r.escrow_id != rec.escrow_id);
    records.push(rec.clone());

    let mut nonce = [0u8; 12];
    os_random_fill(&mut nonce);
    let sealed = seal_htlc_records(seed, &nonce, &records);

    let res = write_owner_only_file(path, &sealed);
    for r in &mut records {
        zeroize_bytes(&mut r.preimage);
    }
    res
}

impl LiveWalletGateway {
    /// Resolves a full payable account address (`address:…`, raw 64-hex, or `@handle.xcr`) via
    /// `xcr-wallet`'s persistent `<wallet>.handlepins` TOFU resolver (`IFR-05`), never falling
    /// back to unpinned remote `InspectQuery` lookups.
    pub(super) fn resolve_account_target(&self, s: &str) -> Result<Address, String> {
        let t = s.trim();
        if t.len() == 64
            && let Some(raw) = decode_hex32_gw(t)
        {
            return Ok(Address::from_bytes(raw));
        }
        xcr_wallet::cli_resolve_account_address_for_wallet(
            Some(&self.wallet_path),
            t,
            self.node_addr,
        )
        .map_err(|e| e.to_string())
    }

    pub(super) fn handle_htlc_lock_and_offer(
        &self,
        to_str: &str,
        amount: Amount,
        asset: &str,
        _counter_amt: &str,
    ) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some((sender, mut sender_kp)) = self.active_account() else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        if !swap_open_on(self.network, asset) {
            return format!(r#"{{"ok":false,"error":"{EVM_SWAPS_CLOSED_ON_MAINNET}"}}"#);
        }
        let recipient = match self.resolve_account_target(to_str) {
            Ok(addr) => addr,
            Err(e) => {
                return format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e));
            }
        };
        let mut os_ent = xcr_crypto::os_random_32();
        let mut ent = domain_hash("XCR.GW.HTLC.V1", &[&os_ent]).0;
        zeroize_bytes(&mut os_ent);
        let (mut preimage, hashlock) = generate_htlc_secret(&ent);
        zeroize_bytes(&mut ent);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let schedule = SwapSchedule::starting_at(now, CounterChain::of_asset(asset));
        let exp = schedule.own_lock_expiry_unix;
        // Public salt must not reveal bytes of the HTLC preimage entropy.
        let salt = xcr_crypto::os_random_16();
        let chain = seed.chain_domain();
        let sender_pubkey = sender_kp.public_key();
        let probe_req = NodeRpcRequest::LockHtlc {
            escrow_id: Hash32::ZERO,
            sender,
            sender_pubkey,
            recipient,
            amount,
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            hashlock,
            expiry_unix: exp,
            salt,
            signature_bytes: vec![0u8; max_signature_bytes_for_scheme(sender_pubkey.scheme)],
        };
        let initial_fee = xcr_state_transition::weight_scaled_fee(&probe_req, MIN_BASE_FEE_BITS);
        let Ok((req, _fee)) =
            super::pay::build_weight_fee_request(MIN_BASE_FEE_BITS, initial_fee, |fee| {
                let escrow_id = htlc_lock_signing_digest(
                    &chain, &sender, &recipient, amount, fee, &hashlock, exp, &salt,
                );
                let signature_bytes = sign_self_contained(&mut sender_kp, escrow_id.as_bytes());
                Ok::<_, ()>(NodeRpcRequest::LockHtlc {
                    escrow_id,
                    sender,
                    sender_pubkey,
                    recipient,
                    amount,
                    fee,
                    hashlock,
                    expiry_unix: exp,
                    salt,
                    signature_bytes,
                })
            })
        else {
            zeroize_bytes(&mut preimage);
            return r#"{"ok":false,"error":"failed to sign HTLC lock"}"#.to_owned();
        };
        let NodeRpcRequest::LockHtlc { escrow_id, .. } = req else {
            unreachable!("built LockHtlc request");
        };
        // GW-07: Persist HTLC preimage, salt, recipient, and refund/claim deadlines durably
        // (AEAD-encrypted, owner-only, fsynced) BEFORE broadcasting LockHtlc so a dropped HTTP
        // connection or crash never strands locked XCR or reveals an unrecoverable offer.
        let mut rec = PersistedHtlcRecord {
            escrow_id,
            preimage,
            hashlock,
            recipient,
            amount_bits: amount.bits(),
            salt,
            own_lock_expiry_unix: exp,
            counter_lock_must_expire_by_unix: schedule.latest_taker_lock_expiry_unix(),
            asset: asset.to_owned(),
            created_unix: now,
        };
        if let Err(e) =
            append_persisted_htlc_record(&self.sidecar_path("htlc-swaps"), seed.as_bytes(), &rec)
        {
            zeroize_bytes(&mut rec.preimage);
            zeroize_bytes(&mut preimage);
            return format!(
                r#"{{"ok":false,"error":"failed to persist HTLC recovery secret before locking: {}"}}"#,
                json_escape(&e.to_string())
            );
        }
        zeroize_bytes(&mut rec.preimage);

        // LockHtlc already debits and escrows `amount` on-chain for `recipient`. Do NOT also
        // broadcast `PostSwapOffer` (which escrows `amount` a second time on-chain and previously
        // swallowed RPC errors with `let _ =`). Board offers are accepted/cancelled via
        // `POST /api/swap/accept` and `POST /api/swap/cancel`.
        let out = match rpc_call(self.node_addr, &req, LIVE_RPC_TIMEOUT) {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => format!(
                r#"{{"ok":true,"escrow_id":"{}","preimage":"{}","hashlock":"{}","expiry_unix":{},"counter_lock_secs":{},"counter_lock_must_expire_by_unix":{},"claim_margin_secs":{}}}"#,
                escrow_id,
                Hash32(preimage),
                hashlock,
                exp,
                schedule.taker_lock_secs,
                schedule.latest_taker_lock_expiry_unix(),
                schedule.claim_margin_secs
            ),
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            Ok(NodeRpcResponse::Error(msg)) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&msg))
            }
            Ok(other) => format!(
                r#"{{"ok":false,"error":"unexpected HTLC lock reply: {}"}}"#,
                json_escape(&format!("{other:?}"))
            ),
            Err(e) => format!(
                r#"{{"ok":false,"error":"HTLC RPC failed: {}"}}"#,
                json_escape(&e.to_string())
            ),
        };
        zeroize_bytes(&mut preimage);
        out
    }

    /// Accepts an active on-chain `AtomicSwapOffer` (`POST /api/swap/accept`, `C-18`), delegating
    /// to `xcr_wallet::atomic_swaps::cli_accept_swap_offer_with_keypair` with the wallet's active
    /// (potentially rotated) account keypair.
    pub(super) fn handle_accept_swap_offer(&self, offer_id_hex: &str) -> String {
        let Some((taker, mut taker_kp)) = self.active_account() else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(raw) = decode_hex32_gw(offer_id_hex.trim()) else {
            return r#"{"ok":false,"error":"offer_id must be 64 hex chars"}"#.to_owned();
        };
        let offer_id = Hash32::from_bytes(raw);
        match xcr_wallet::atomic_swaps::cli_accept_swap_offer_with_keypair(
            taker,
            &mut taker_kp,
            offer_id,
            self.node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                message,
                ..
            }) => format!(
                r#"{{"ok":true,"offer_id":"{}","escrow_id":"{}","message":"{}"}}"#,
                offer_id,
                contract_id,
                json_escape(&message)
            ),
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            Ok(NodeRpcResponse::Error(msg)) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&msg))
            }
            Ok(other) => format!(
                r#"{{"ok":false,"error":"unexpected swap accept reply: {}"}}"#,
                json_escape(&format!("{other:?}"))
            ),
            Err(e) => format!(
                r#"{{"ok":false,"error":"swap accept RPC failed: {}"}}"#,
                json_escape(&e.to_string())
            ),
        }
    }

    /// Cancels an active on-chain `AtomicSwapOffer` as its maker (`POST /api/swap/cancel`, `C-18`),
    /// delegating to `xcr_wallet::atomic_swaps::cli_cancel_swap_offer_with_keypair` with the
    /// wallet's active (potentially rotated) account keypair.
    pub(super) fn handle_cancel_swap_offer(&self, offer_id_hex: &str) -> String {
        let Some((maker, mut maker_kp)) = self.active_account() else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(raw) = decode_hex32_gw(offer_id_hex.trim()) else {
            return r#"{"ok":false,"error":"offer_id must be 64 hex chars"}"#.to_owned();
        };
        let offer_id = Hash32::from_bytes(raw);
        match xcr_wallet::atomic_swaps::cli_cancel_swap_offer_with_keypair(
            maker,
            &mut maker_kp,
            offer_id,
            self.node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id,
                message,
                ..
            }) => format!(
                r#"{{"ok":true,"offer_id":"{}","contract_id":"{}","message":"{}"}}"#,
                offer_id,
                contract_id,
                json_escape(&message)
            ),
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            Ok(NodeRpcResponse::Error(msg)) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&msg))
            }
            Ok(other) => format!(
                r#"{{"ok":false,"error":"unexpected swap cancel reply: {}"}}"#,
                json_escape(&format!("{other:?}"))
            ),
            Err(e) => format!(
                r#"{{"ok":false,"error":"swap cancel RPC failed: {}"}}"#,
                json_escape(&e.to_string())
            ),
        }
    }

    pub(super) fn handle_paychan_open(&self, payee_str: &str, deposit: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some((payer, mut payer_kp)) = self.active_account() else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let payee = match self.resolve_account_target(payee_str) {
            Ok(addr) => addr,
            Err(e) => {
                return format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e));
            }
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.CHAN.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&ent[..16]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let expiry_unix = now.saturating_add(3_600);
        let chain = seed.chain_domain();
        let payer_pubkey = payer_kp.public_key();
        let probe_req = NodeRpcRequest::OpenPayChannel {
            channel_id: Hash32::ZERO,
            payer,
            payer_pubkey,
            payee,
            deposit,
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            expiry_unix,
            salt,
            signature_bytes: vec![0u8; max_signature_bytes_for_scheme(payer_pubkey.scheme)],
        };
        let initial_fee = xcr_state_transition::weight_scaled_fee(&probe_req, MIN_BASE_FEE_BITS);
        let Ok((req, _fee)) =
            super::pay::build_weight_fee_request(MIN_BASE_FEE_BITS, initial_fee, |fee| {
                let channel_id = paychan_open_signing_digest(
                    &chain,
                    &payer,
                    &payee,
                    deposit,
                    fee,
                    expiry_unix,
                    &salt,
                );
                let signature_bytes = sign_self_contained(&mut payer_kp, channel_id.as_bytes());
                Ok::<_, ()>(NodeRpcRequest::OpenPayChannel {
                    channel_id,
                    payer,
                    payer_pubkey,
                    payee,
                    deposit,
                    fee,
                    expiry_unix,
                    salt,
                    signature_bytes,
                })
            })
        else {
            return r#"{"ok":false,"error":"failed to sign PayChan open"}"#.to_owned();
        };
        let NodeRpcRequest::OpenPayChannel { channel_id, .. } = req else {
            unreachable!("built OpenPayChannel request");
        };
        match rpc_call(self.node_addr, &req, LIVE_RPC_TIMEOUT) {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                format!(r#"{{"ok":true,"channel_id":"{}"}}"#, channel_id)
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            _ => r#"{"ok":false,"error":"PayChan open RPC failed"}"#.to_owned(),
        }
    }

    pub(super) fn handle_paychan_tick(&self, cid_hex: &str, cumulative: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some((_, mut payer_kp)) = self.active_account() else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some(raw) = decode_hex32_gw(cid_hex.trim()) else {
            return r#"{"ok":false,"error":"Invalid 64-hex channel_id"}"#.to_owned();
        };
        let channel_id = Hash32::from_bytes(raw);
        let msg = paychan_tick_digest(&seed.chain_domain(), &channel_id, cumulative);
        let signature_bytes = sign_self_contained(&mut payer_kp, msg.as_bytes());
        let v = PayChanVoucher {
            channel_id,
            cumulative_amount: cumulative,
            signature_bytes,
        };
        format!(r#"{{"ok":true,"voucher":"{}"}}"#, v.to_uri())
    }

    pub(super) fn handle_paychan_close(&self, voucher_uri: &str) -> String {
        let Some(v) = PayChanVoucher::from_uri(voucher_uri) else {
            return r#"{"ok":false,"error":"Invalid xcrchan1_ voucher"}"#.to_owned();
        };
        match rpc_call(
            self.node_addr,
            &NodeRpcRequest::ClosePayChannel {
                channel_id: v.channel_id,
                cumulative_amount: v.cumulative_amount,
                voucher_signature_bytes: v.signature_bytes,
            },
            LIVE_RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted, message, ..
            }) => format!(
                r#"{{"ok":{accepted},"message":"{}"}}"#,
                json_escape(&message)
            ),
            _ => r#"{"ok":false,"message":"PayChan close failed"}"#.to_owned(),
        }
    }

    pub(super) fn handle_session_issue(&self, max_spend: Amount) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.SESS.V1", &[&os_ent]).0;
        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .saturating_add(7_200);
        match LimitedKeyGrant::issue(
            &seed.chain_domain(),
            seed.as_bytes(),
            max_spend,
            None,
            exp,
            ent,
        ) {
            Ok(g) => format!(
                r#"{{"ok":true,"session_id":"{}","uri":"{}"}}"#,
                g.session_id,
                g.to_uri()
            ),
            Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(e)),
        }
    }

    pub(super) fn handle_asset_mint(&self, ticker: &str, supply: u64) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let Some((issuer, mut issuer_kp)) = self.active_account() else {
            return r#"{"ok":false,"error":"Unlock wallet first"}"#.to_owned();
        };
        let t = ticker.trim().to_ascii_uppercase();
        if !TokenIssue::is_valid_ticker(&t) || supply == 0 {
            return r#"{"ok":false,"error":"Invalid ticker or supply"}"#.to_owned();
        }
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.GW.TOKEN.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&ent[..16]);
        let chain = seed.chain_domain();
        let issuer_pubkey = issuer_kp.public_key();
        let token_bond = Amount::from_bits(
            RuleSchedule::for_network(self.network)
                .rules_at(EpochId(0))
                .state_hygiene
                .token_issue_bond_bits,
        );
        let probe_req = NodeRpcRequest::IssueToken {
            asset_id: Hash32::ZERO,
            issuer,
            issuer_pubkey,
            ticker: t.clone(),
            total_supply: supply,
            decimals: 0,
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            salt,
            signature_bytes: vec![0u8; max_signature_bytes_for_scheme(issuer_pubkey.scheme)],
        };
        let initial_fee =
            xcr_state_transition::weight_scaled_fee(&probe_req, MIN_BASE_FEE_BITS).max(token_bond);
        let Ok((req, _fee)) =
            super::pay::build_weight_fee_request(MIN_BASE_FEE_BITS, initial_fee, |fee| {
                let effective_fee = fee.max(token_bond);
                let asset_id = TokenIssue::compute_asset_id(
                    &chain,
                    &issuer,
                    &t,
                    u128::from(supply),
                    0,
                    effective_fee,
                    &salt,
                );
                let signature_bytes = sign_self_contained(&mut issuer_kp, asset_id.as_bytes());
                Ok::<_, ()>(NodeRpcRequest::IssueToken {
                    asset_id,
                    issuer,
                    issuer_pubkey,
                    ticker: t.clone(),
                    total_supply: supply,
                    decimals: 0,
                    fee: effective_fee,
                    salt,
                    signature_bytes,
                })
            })
        else {
            return r#"{"ok":false,"error":"failed to sign token mint"}"#.to_owned();
        };
        let NodeRpcRequest::IssueToken { asset_id, .. } = req else {
            unreachable!("built IssueToken request");
        };
        match rpc_call(self.node_addr, &req, LIVE_RPC_TIMEOUT) {
            Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {
                format!(r#"{{"ok":true,"asset_id":"{}"}}"#, asset_id)
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&message))
            }
            _ => r#"{"ok":false,"error":"Mint RPC failed"}"#.to_owned(),
        }
    }
}

pub(super) fn decode_hex32_gw(s: &str) -> Option<[u8; 32]> {
    hex_decode_array::<32>(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [CounterChain; 5] = [
        CounterChain::Utxo,
        CounterChain::Ethereum,
        CounterChain::OpStack,
        CounterChain::Arbitrum,
        CounterChain::Unknown,
    ];

    #[test]
    fn the_side_that_made_the_secret_is_refunded_second_with_time_to_spare() {
        for counter in ALL {
            for now in [0u64, 1_800_000_000, u64::MAX / 2] {
                let s = SwapSchedule::starting_at(now, counter);
                // The gateway's lock outlasts the other side's, however late the offer is
                // taken, by at least the time they need to claim once the secret is out plus
                // the time their chain can take to show it.
                assert!(s.offer_expiry_unix > now);
                assert!(s.latest_taker_lock_expiry_unix() < s.own_lock_expiry_unix);
                assert_eq!(
                    s.own_lock_expiry_unix - s.latest_taker_lock_expiry_unix(),
                    SWAP_CLAIM_MARGIN_SECS + counter.late_inclusion_secs()
                );
                assert!(s.taker_lock_secs < s.own_lock_expiry_unix - now);
                // The other side's lock is long enough for the EVM contract to accept it
                // (`MIN_SWAP_DURATION` in swaps/CreditAtomicSwap.sol is 1 hour), and on a
                // rollup it outlasts the window in which a claim can be held back.
                assert!(s.taker_lock_secs >= 3_600);
                assert!(s.taker_lock_secs >= counter.late_inclusion_secs());
            }
        }
        // Bitcoin and Lightning keep the deadlines they had: 4 hours and 1 hour.
        let btc = SwapSchedule::starting_at(0, CounterChain::of_asset("BTC-LN"));
        assert_eq!(
            (btc.own_lock_expiry_unix, btc.taker_lock_secs),
            (4 * 3_600, 3_600)
        );
    }

    /// A rollup's sequencer can be down, and a claim (and so the secret) can then reach its
    /// history up to a day after the time its block carries. The other side still has an hour
    /// after that.
    #[test]
    fn rollup_swaps_leave_room_for_the_sequencing_window() {
        let gap = |asset: &str| {
            SwapSchedule::starting_at(0, CounterChain::of_asset(asset)).claim_margin_secs
        };
        assert_eq!(gap("BTC-LN"), 3_600);
        assert_eq!(gap("LN-BTC"), 3_600);
        assert_eq!(gap("BTC"), 3_600);
        assert_eq!(gap("ETH"), 3_600);
        assert_eq!(gap("usdt-erc20"), 3_600);
        assert_eq!(gap("USDC-BASE"), 13 * 3_600);
        assert_eq!(gap("ETH-OP"), 13 * 3_600);
        assert_eq!(gap("USDC-ARB"), 25 * 3_600);
        assert_eq!(gap("USDC-ARBITRUM"), 25 * 3_600);
        // A chain we cannot name gets the longest window we know of, not the shortest.
        assert_eq!(gap("USDC"), 25 * 3_600);
        assert_eq!(gap("WBTC-POLYGON"), 25 * 3_600);
        assert_eq!(gap(""), 25 * 3_600);
        assert_eq!(gap("BTC-ARB"), 25 * 3_600);
        // An Arbitrum swap: the XCR stays locked 2 h (offer) + 26 h (their lock) + 25 h.
        let arb = SwapSchedule::starting_at(0, CounterChain::Arbitrum);
        assert_eq!(arb.own_lock_expiry_unix, 53 * 3_600);
    }

    /// A live sequencer that censors the owner's claim can still include the depositor's
    /// refund. The owner can force the claim in only after the force-inclusion window, so the
    /// other side's lock must outlast that window by a margin. Otherwise the forced claim
    /// reverts as expired, the depositor keeps the asset, and the other side can still claim
    /// the XCR once the secret is out.
    #[test]
    fn a_rollup_lock_outlasts_the_window_in_which_a_claim_can_be_held_back() {
        let lock = |asset: &str| CounterChain::of_asset(asset).taker_lock_secs();
        assert_eq!(lock("BTC-LN"), 3_600);
        assert_eq!(lock("ETH"), 2 * 3_600);
        assert_eq!(lock("USDT-ERC20"), 2 * 3_600);
        assert_eq!(lock("USDC-BASE"), 14 * 3_600);
        assert_eq!(lock("ETH-OP"), 14 * 3_600);
        assert_eq!(lock("USDC-ARB"), 26 * 3_600);
        assert_eq!(lock("WBTC-POLYGON"), 26 * 3_600);
        assert_eq!(lock(""), 26 * 3_600);
        for counter in [
            CounterChain::OpStack,
            CounterChain::Arbitrum,
            CounterChain::Unknown,
        ] {
            assert_eq!(
                counter.taker_lock_secs() - counter.late_inclusion_secs(),
                SWAP_TAKER_LOCK_EVM_SECS,
                "the window plus the base time"
            );
        }
        // The XCR lock: 2 h (offer) + their lock + the claim margin plus the window.
        let at = |counter| SwapSchedule::starting_at(0, counter).own_lock_expiry_unix;
        assert_eq!(at(CounterChain::Utxo), 4 * 3_600);
        assert_eq!(at(CounterChain::Ethereum), 5 * 3_600);
        assert_eq!(at(CounterChain::OpStack), 29 * 3_600);
        assert_eq!(at(CounterChain::Arbitrum), 53 * 3_600);
        assert_eq!(at(CounterChain::Unknown), 53 * 3_600);
    }

    /// Launch lists Bitcoin, Litecoin and Lightning on Mainnet. The other coins stay open on a practice network.
    #[test]
    fn mainnet_lists_bitcoin_litecoin_and_lightning() {
        for asset in ["BTC", "BTC-LN", "LIGHTNING", "LTC", "LITECOIN"] {
            assert!(swap_open_on(NetworkProfile::Mainnet, asset), "{asset}");
        }
        for asset in ["ETH", "USDC-ERC20", "USDC-BASE", "ETH-ARB", "XRP"] {
            assert!(!swap_open_on(NetworkProfile::Mainnet, asset), "{asset}");
            assert!(swap_open_on(NetworkProfile::TestnetBeta, asset), "{asset}");
        }
        const { assert!(!EVM_SWAP_CONTRACT_AUDITED) };
    }

    #[test]
    fn the_swap_contract_documents_the_same_order_of_deadlines() {
        let sol_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../../xcr-services/contracts/evm-swaps/CreditAtomicSwap.sol");
        let Ok(sol) = std::fs::read_to_string(&sol_path) else {
            return;
        };
        assert!(sol.contains("refunded second"), "the rule is stated");
        assert!(sol.contains("MIN_SWAP_DURATION = 1 hours"));
        assert!(sol.contains("26 hours on Arbitrum One"));
        assert!(sol.contains("(`counter_lock_secs`)"));
        // The windows quoted there are the ones used above.
        assert!(sol.contains("up to 24 hours on Arbitrum One"));
        assert!(sol.contains("up to 12 hours of its history late"));
        assert!(sol.contains("13 hours on Optimism or Base, 25 hours on Arbitrum One"));
        // solc refuses a second `SPDX-License-Identifier:`, so the banner spells it without
        // the colon and the one machine-readable line follows it.
        assert_eq!(sol.matches("SPDX-License-Identifier:").count(), 1);
        // Comment lines only use the NatSpec tags the compiler knows.
        for line in sol.lines().filter(|l| l.trim_start().starts_with("///")) {
            for word in line.split_whitespace().filter(|w| w.starts_with('@')) {
                assert!(
                    matches!(word, "@title" | "@notice" | "@dev" | "@param" | "@return"),
                    "{word} in {line:?}"
                );
            }
        }
    }

    #[test]
    fn htlc_preimage_and_escrow_metadata_are_encrypted_durably_before_rpc() {
        let dir = std::env::temp_dir().join(format!(
            "xcr-gw-htlc-persist-{}-{}",
            std::process::id(),
            &Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        xcr_sdk::owner_only::ensure_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("htlc.wallet");
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        blackhole.set_nonblocking(true).unwrap();
        let gw = LiveWalletGateway::open(
            &wallet_path,
            None,
            "127.0.0.1:1".parse().unwrap(),
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();
        let rcpt_hex = "ab".repeat(32);
        let resp = gw.handle_htlc_lock_and_offer(
            &rcpt_hex,
            Amount::from_credits(2).unwrap(),
            "BTC-LN",
            "0.001",
        );
        // Node at 127.0.0.1:1 fails RPC, yet the HTLC secret record WAS persisted beforehand!
        assert!(resp.contains(r#""ok":false"#), "{resp}");
        let sidecar = gw.sidecar_path("htlc-swaps");
        let raw = std::fs::read(&sidecar).unwrap();
        assert!(raw.starts_with(b"XCRHTLC1"));
        // Wrong seed cannot decrypt it:
        assert!(load_persisted_htlc_records(&sidecar, &[0x99; 32]).is_empty());
        // Wallet seed decrypts preimage, hashlock, salt, and escrow_id cleanly:
        let seed_bytes = gw.unlocked_seed.as_ref().unwrap().as_bytes();
        let records = load_persisted_htlc_records(&sidecar, seed_bytes);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].amount_bits, 2 * xcr_primitives::BITS_PER_CREDIT);
        assert_eq!(
            xcr_crypto::sha256(&records[0].preimage),
            records[0].hashlock.0
        );
        assert!(
            !String::from_utf8_lossy(&raw).contains(&xcr_sdk::hex_encode(&records[0].preimage))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_account_target_enforces_handle_tofu_pin_and_never_uses_inspect_query() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!(
            "xcr-ww-tofu-{}-{}",
            std::process::id(),
            &Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        xcr_sdk::owner_only::ensure_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("tofu.wallet");

        let mut ep = DatagramEndpoint::bind_loopback(0x9a41, Duration::from_millis(80)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let saw_inspect = Arc::new(AtomicUsize::new(0));
        let saw_inspect_bg = Arc::clone(&saw_inspect);
        let call_count = Arc::new(AtomicUsize::new(0));
        let call_count_bg = Arc::clone(&call_count);

        let owner_a = Address::from_bytes([0x31; 32]);
        let owner_b = Address::from_bytes([0x32; 32]);
        let stealth_a = xcr_sdk::stealth_keypair(&[0x31; 32])
            .meta_address()
            .to_uri();
        let stealth_b = xcr_sdk::stealth_keypair(&[0x32; 32])
            .meta_address()
            .to_uri();

        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::ResolveHandle { .. } => {
                        let n = call_count_bg.fetch_add(1, Ordering::Relaxed);
                        if n == 0 {
                            NodeRpcResponse::HandleResolution {
                                found: true,
                                normalized_name: "alice".into(),
                                owner: owner_a,
                                stealth_uri: stealth_a.clone(),
                                owner_since_epoch: 10,
                            }
                        } else {
                            NodeRpcResponse::HandleResolution {
                                found: true,
                                normalized_name: "alice".into(),
                                owner: owner_b,
                                stealth_uri: stealth_b.clone(),
                                owner_since_epoch: 11,
                            }
                        }
                    }
                    NodeRpcRequest::InspectQuery { .. } => {
                        saw_inspect_bg.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::Error("InspectQuery forbidden".into())
                    }
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(100).unwrap(),
                        nonce: 0,
                        daily_limit: Amount::from_credits(250).unwrap(),
                    },
                    _ => NodeRpcResponse::Error("unexpected".into()),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let gw = LiveWalletGateway::open(
            &wallet_path,
            None,
            node_addr,
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();

        // First resolution pins `@alice.xcr` to `owner_a` in `<wallet>.handlepins`.
        assert_eq!(gw.resolve_account_target("@alice.xcr").unwrap(), owner_a);
        // Second resolution sees spoofed/reassigned `owner_b` and MUST fail closed!
        let err = gw
            .resolve_account_target("@alice.xcr")
            .expect_err("TOFU pin change must be refused");
        assert!(
            err.to_lowercase().contains("changed")
                || err.to_lowercase().contains("pin")
                || err.to_lowercase().contains("tofu"),
            "unexpected TOFU refusal message: {err}"
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert_eq!(saw_inspect.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn htlc_lock_avoids_post_swap_offer_double_lock_and_accept_cancel_roundtrip() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!(
            "xcr-ww-swap-ops-{}-{}",
            std::process::id(),
            &Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        xcr_sdk::owner_only::ensure_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("swap.wallet");

        let mut ep = DatagramEndpoint::bind_loopback(0x9a42, Duration::from_millis(80)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let saw_lock = Arc::new(AtomicUsize::new(0));
        let saw_post = Arc::new(AtomicUsize::new(0));
        let saw_accept = Arc::new(AtomicUsize::new(0));
        let saw_cancel = Arc::new(AtomicUsize::new(0));
        let sl = Arc::clone(&saw_lock);
        let sp = Arc::clone(&saw_post);
        let sa = Arc::clone(&saw_accept);
        let sc = Arc::clone(&saw_cancel);
        let offer_id = Hash32::from_bytes([0x5a; 32]);

        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(100).unwrap(),
                        nonce: 0,
                        daily_limit: Amount::from_credits(250).unwrap(),
                    },
                    NodeRpcRequest::LockHtlc { escrow_id, .. } => {
                        sl.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: escrow_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "htlc locked".into(),
                        }
                    }
                    NodeRpcRequest::PostSwapOffer { .. } => {
                        sp.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::Error("must not double-lock via PostSwapOffer".into())
                    }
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

        let gw = LiveWalletGateway::open(
            &wallet_path,
            None,
            node_addr,
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();

        let rcpt_hex = "ab".repeat(32);
        let lock_resp = gw.handle_htlc_lock_and_offer(
            &rcpt_hex,
            Amount::from_credits(2).unwrap(),
            "BTC-LN",
            "0.001",
        );
        assert!(lock_resp.contains(r#""ok":true"#), "{lock_resp}");

        let acc_resp = gw.handle_accept_swap_offer(&offer_id.to_hex());
        assert!(acc_resp.contains(r#""ok":true"#), "{acc_resp}");

        let can_resp = gw.handle_cancel_swap_offer(&offer_id.to_hex());
        assert!(can_resp.contains(r#""ok":true"#), "{can_resp}");

        let bad_resp = gw.handle_accept_swap_offer("not-hex");
        assert!(bad_resp.contains(r#""ok":false"#), "{bad_resp}");

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert_eq!(saw_lock.load(Ordering::Relaxed), 1);
        assert_eq!(
            saw_post.load(Ordering::Relaxed),
            0,
            "LockHtlc must NOT also PostSwapOffer and double-lock XCR"
        );
        assert_eq!(saw_accept.load(Ordering::Relaxed), 1);
        assert_eq!(saw_cancel.load(Ordering::Relaxed), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotated_slh_dsa_256s_account_signs_htlc_paychan_and_token_mint_with_weight_scaled_fees() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;
        use xcr_crypto::SignatureScheme;
        use xcr_crypto::custody_codecs::sidecars::{AccountBindingRecord, encode_account_binding};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!(
            "xcr_ww_rot_slh_inst_{}_{}",
            std::process::id(),
            &Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        xcr_sdk::owner_only::ensure_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("rotated.wallet");
        let master_seed = xcr_sdk::new_master_seed();
        crate::live_wallet::session::write_plain_seed_file(&wallet_path, &master_seed).unwrap();

        let net = NetworkProfile::LocalDevnet;
        let net_seed = xcr_sdk::network_seed(&master_seed, net);
        let original_account = xcr_sdk::account_keypair(&net_seed).address();
        let rotated_slh_pk = xcr_sdk::slh_dsa_256s_account_keypair(&net_seed).public_key();
        let binding_path =
            xcr_wallet::sidecar_path_for_network(&wallet_path, net, "accountbinding");
        let binding_bytes = encode_account_binding(&AccountBindingRecord {
            account_address: original_account,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 1,
        })
        .unwrap();
        xcr_sdk::owner_only::write_owner_only_file(&binding_path, &binding_bytes).unwrap();

        let mut ep = DatagramEndpoint::bind_loopback(0xe702, Duration::from_millis(50)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let saw_htlc = Arc::new(AtomicUsize::new(0));
        let saw_paychan = Arc::new(AtomicUsize::new(0));
        let saw_token = Arc::new(AtomicUsize::new(0));
        let sh = Arc::clone(&saw_htlc);
        let sp = Arc::clone(&saw_paychan);
        let st = Arc::clone(&saw_token);

        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match &req {
                    NodeRpcRequest::LockHtlc {
                        escrow_id,
                        sender,
                        sender_pubkey,
                        fee,
                        signature_bytes,
                        ..
                    } => {
                        assert_eq!(*sender, original_account);
                        assert_eq!(*sender_pubkey, rotated_slh_pk);
                        assert_eq!(signature_bytes.len(), xcr_sdk::SLH_DSA_256S_WIRE_SIG_BYTES);
                        let min_fee =
                            xcr_state_transition::weight_scaled_fee(&req, MIN_BASE_FEE_BITS);
                        assert!(*fee >= min_fee, "HTLC fee {fee} < {min_fee}");
                        assert!(
                            xcr_sdk::verify_agile_account_message(
                                sender_pubkey,
                                escrow_id.as_bytes(),
                                signature_bytes,
                            )
                            .is_ok()
                        );
                        sh.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: *escrow_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "htlc ok".into(),
                        }
                    }
                    NodeRpcRequest::OpenPayChannel {
                        channel_id,
                        payer,
                        payer_pubkey,
                        fee,
                        signature_bytes,
                        ..
                    } => {
                        assert_eq!(*payer, original_account);
                        assert_eq!(*payer_pubkey, rotated_slh_pk);
                        assert_eq!(signature_bytes.len(), xcr_sdk::SLH_DSA_256S_WIRE_SIG_BYTES);
                        let min_fee =
                            xcr_state_transition::weight_scaled_fee(&req, MIN_BASE_FEE_BITS);
                        assert!(*fee >= min_fee, "PayChan fee {fee} < {min_fee}");
                        assert!(
                            xcr_sdk::verify_agile_account_message(
                                payer_pubkey,
                                channel_id.as_bytes(),
                                signature_bytes,
                            )
                            .is_ok()
                        );
                        sp.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: *channel_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "paychan ok".into(),
                        }
                    }
                    NodeRpcRequest::IssueToken {
                        asset_id,
                        issuer,
                        issuer_pubkey,
                        fee,
                        signature_bytes,
                        ..
                    } => {
                        assert_eq!(*issuer, original_account);
                        assert_eq!(*issuer_pubkey, rotated_slh_pk);
                        assert_eq!(signature_bytes.len(), xcr_sdk::SLH_DSA_256S_WIRE_SIG_BYTES);
                        let min_fee =
                            xcr_state_transition::weight_scaled_fee(&req, MIN_BASE_FEE_BITS);
                        assert!(*fee >= min_fee, "IssueToken fee {fee} < {min_fee}");
                        assert!(
                            xcr_sdk::verify_agile_account_message(
                                issuer_pubkey,
                                asset_id.as_bytes(),
                                signature_bytes,
                            )
                            .is_ok()
                        );
                        st.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: *asset_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "token ok".into(),
                        }
                    }
                    NodeRpcRequest::GetAccount { .. } => NodeRpcResponse::AccountInfo {
                        found: true,
                        balance: Amount::from_credits(100).unwrap(),
                        nonce: 0,
                        daily_limit: Amount::from_credits(1_000).unwrap(),
                    },
                    _ => NodeRpcResponse::Error("unexpected".into()),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let gw =
            LiveWalletGateway::open(&wallet_path, None, node_addr, "devnet".into(), net).unwrap();
        let rcpt_hex = "cd".repeat(32);

        let htlc_resp = gw.handle_htlc_lock_and_offer(
            &rcpt_hex,
            Amount::from_credits(1).unwrap(),
            "BTC-LN",
            "",
        );
        assert!(htlc_resp.contains(r#""ok":true"#), "{htlc_resp}");

        let chan_resp = gw.handle_paychan_open(&rcpt_hex, Amount::from_credits(1).unwrap());
        assert!(chan_resp.contains(r#""ok":true"#), "{chan_resp}");

        let tok_resp = gw.handle_asset_mint("ROTATED", 1_000);
        assert!(tok_resp.contains(r#""ok":true"#), "{tok_resp}");

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert_eq!(saw_htlc.load(Ordering::Relaxed), 1);
        assert_eq!(saw_paychan.load(Ordering::Relaxed), 1);
        assert_eq!(saw_token.load(Ordering::Relaxed), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
