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

//! Cross-chain HTLC atomic swaps: secret journaling, offer partitioning and HTLC claims/refunds.
//!
//! P2P fiat escrow and `SwapBoard` live in [`crate::fiat_escrow`].
//!
//! A maker picks a secret, posts an offer locked to its hash, and each side locks funds in an
//! HTLC on its own chain. Revealing the secret to claim one side lets the other side claim
//! theirs. Secrets are written to disk (`sync_all`) *before* anything is broadcast, so a crash
//! mid-swap never strands funds, and the poller claims any incoming HTLC whose hash matches a
//! secret we hold.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::node_rpc::rpc_call;
use xcr_crypto::domain_hash;
use xcr_p2p::{HtlcWireRecord, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{
    AtomicSwapOffer, decode_hex_32, generate_htlc_secret, hex_encode, random_salt16,
    verify_htlc_preimage,
};

use crate::{cli_htlc_lock_with_seed, cli_post_swap_offer_with_seed};

/// One RPC call against whichever node the app prefers. Reads take this so each app keeps its
/// own failover (the desktop prefers its local node, mobile rotates through public seeds).
pub type Rpc<'a> = dyn FnMut(&NodeRpcRequest) -> io::Result<NodeRpcResponse> + 'a;

/// Offers whose counter asset starts with this are P2P fiat offers, not cross-chain ones.
pub const FIAT_OFFER_PREFIX: &str = "FIAT:";

/// Coins you can swap XCR with at launch: `(code, plain name)`. Bitcoin, Litecoin and Lightning.
pub const EXTERNAL_RAILS: &[(&str, &str)] = &[
    ("BTC", "Bitcoin"),
    ("LN-BTC", "Bitcoin Lightning"),
    ("LTC", "Litecoin"),
];

/// The shortest time an HTLC or swap offer may lock funds for.
pub const MIN_TIMELOCK_SECS: u64 = 900;
/// How long a posted offer stays on the board.
pub const OFFER_LIFETIME_SECS: u64 = 86_400;

const SECRETS_FILE: &str = "atomic_swap_secrets.txt";
const EXPECTATIONS_FILE: &str = "atomic_swap_expectations.txt";

/// Expected minimum XCR payout and chain ID bound to a swap `hashlock` so an automated poller
/// can NEVER be tricked into revealing its preimage for a 1-bit dust or cross-network HTLC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapExpectation {
    pub hashlock: Hash32,
    pub expected_min_xcr_bits: u128,
    pub network: String,
}

static SWAP_EXPECTATIONS: OnceLock<Mutex<BTreeMap<Hash32, SwapExpectation>>> = OnceLock::new();

fn swap_expectations_cache() -> &'static Mutex<BTreeMap<Hash32, SwapExpectation>> {
    SWAP_EXPECTATIONS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn cache_expectation(exp: &SwapExpectation) {
    if let Ok(mut map) = swap_expectations_cache().lock() {
        map.insert(exp.hashlock, exp.clone());
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A swap secret we generated, saved before it was ever used.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredSwapSecret {
    pub hashlock: Hash32,
    pub preimage: [u8; 32],
    pub created_unix: u64,
    pub label: String,
}

impl std::fmt::Debug for StoredSwapSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSwapSecret")
            .field("hashlock", &self.hashlock)
            .field("preimage", &"<redacted>")
            .field("created_unix", &self.created_unix)
            .field("label", &self.label)
            .finish()
    }
}

impl Drop for StoredSwapSecret {
    fn drop(&mut self) {
        xcr_sdk::wipe_bytes(&mut self.preimage);
    }
}

/// An HTLC on the Credits chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtlcView {
    pub escrow_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    pub hashlock: Hash32,
    pub expiry_unix: u64,
    /// `0 = open`, `1 = claimed (secret revealed)`, `2 = refunded`.
    pub status: u8,
    pub revealed_preimage: Option<[u8; 32]>,
}

impl HtlcView {
    pub const OPEN: u8 = 0;
    pub const CLAIMED: u8 = 1;
    pub const REFUNDED: u8 = 2;

    pub fn is_open(&self) -> bool {
        self.status == Self::OPEN
    }

    /// Open, ours, and past its expiry, so we can take the money back.
    pub fn refundable_by(&self, me: &Address, now_unix: u64) -> bool {
        self.is_open() && self.sender == *me && now_unix >= self.expiry_unix
    }
}

#[derive(Clone, Debug, Default)]
pub struct AtomicSwapSnapshot {
    pub offers: Vec<AtomicSwapOffer>,
    pub htlcs: Vec<HtlcView>,
    pub local_secrets: Vec<StoredSwapSecret>,
    pub btc_address_probe_status: String,
}

/// Appends `secret` to the owner-only secrets journal under an OS exclusive file lock and flushes
/// it atomically to disk, propagating all I/O errors (`16 H-08`).
///
/// Only `ErrorKind::NotFound` is treated as an empty journal; any other read failure aborts so
/// transient I/O errors can NEVER wipe existing HTLC preimages!
pub fn persist_swap_secret(app_dir: &Path, secret: &StoredSwapSecret) -> io::Result<()> {
    if !app_dir.exists() {
        xcr_sdk::owner_only::create_owner_only_dir(app_dir)?;
    }
    let lock_path = app_dir.join("swap_secrets.lock");
    let lock = xcr_sdk::owner_only::open_or_create_lock_file(&lock_path)?;
    lock.lock()?;
    let path = app_dir.join(SECRETS_FILE);
    let safe_label = secret.label.replace(['\n', '\r', '|'], " ");
    let mut existing = match xcr_sdk::owner_only::read_owner_only_file(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let mut line = format!(
        "{}|{}|{}|{}\n",
        secret.hashlock.to_hex(),
        hex_encode(&secret.preimage),
        secret.created_unix,
        safe_label
    )
    .into_bytes();
    existing.extend_from_slice(&line);
    xcr_sdk::wipe_vec(&mut line);
    let write_res = xcr_sdk::owner_only::write_owner_only_file(&path, &existing);
    xcr_sdk::wipe_vec(&mut existing);
    write_res
}

/// Persists a [`SwapExpectation`] in the owner-only expectations file and caches it in memory so
/// neither [`claimable_htlcs`] nor [`claimable_htlcs_checked`] will reveal a preimage for a
/// 1-bit dust or wrong-network HTLC.
pub fn record_swap_expectation(app_dir: &Path, expectation: &SwapExpectation) -> io::Result<()> {
    if expectation.expected_min_xcr_bits == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected_min_xcr_bits must be strictly greater than zero",
        ));
    }
    let net = expectation.network.trim();
    if net.is_empty() || net.contains(['\n', '\r', '|']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid swap expectation network",
        ));
    }
    xcr_sdk::owner_only::ensure_owner_only_dir(app_dir)?;
    let path = app_dir.join(EXPECTATIONS_FILE);
    let mut all = load_swap_expectations(app_dir);
    all.retain(|e| e.hashlock != expectation.hashlock);
    let clean = SwapExpectation {
        hashlock: expectation.hashlock,
        expected_min_xcr_bits: expectation.expected_min_xcr_bits,
        network: net.to_owned(),
    };
    all.push(clean.clone());
    let mut out = String::with_capacity(all.len() * 96);
    for e in &all {
        out.push_str(&format!(
            "{}|{}|{}\n",
            e.hashlock.to_hex(),
            e.expected_min_xcr_bits,
            e.network
        ));
    }
    xcr_sdk::owner_only::write_owner_only_file(&path, out.as_bytes())?;
    cache_expectation(&clean);
    Ok(())
}

/// Loads all recorded [`SwapExpectation`] records from `app_dir` (and refreshes the in-memory
/// safety cache).
pub fn load_swap_expectations(app_dir: &Path) -> Vec<SwapExpectation> {
    let Ok(bytes) = xcr_sdk::owner_only::read_owner_only_file(&app_dir.join(EXPECTATIONS_FILE))
    else {
        return Vec::new();
    };
    let Ok(raw) = String::from_utf8(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ln in raw.lines() {
        let parts: Vec<&str> = ln.splitn(3, '|').collect();
        if parts.len() != 3 {
            continue;
        }
        let Some(hl) = decode_hex_32(parts[0]).map(Hash32) else {
            continue;
        };
        let Ok(min_bits) = parts[1].parse::<u128>() else {
            continue;
        };
        if min_bits == 0 || parts[2].trim().is_empty() {
            continue;
        }
        let exp = SwapExpectation {
            hashlock: hl,
            expected_min_xcr_bits: min_bits,
            network: parts[2].trim().to_owned(),
        };
        cache_expectation(&exp);
        out.push(exp);
    }
    out
}

/// Every saved secret whose preimage still matches its hash. Also loads any saved swap
/// expectations into the in-memory guard cache.
pub fn load_swap_secrets(app_dir: &Path) -> Vec<StoredSwapSecret> {
    let _ = load_swap_expectations(app_dir);
    let Ok(mut bytes) = xcr_sdk::owner_only::read_owner_only_file(&app_dir.join(SECRETS_FILE))
    else {
        return Vec::new();
    };
    let out = std::str::from_utf8(&bytes)
        .map(|raw| {
            raw.lines()
                .filter_map(|ln| {
                    let parts: Vec<&str> = ln.splitn(4, '|').collect();
                    if parts.len() != 4 {
                        return None;
                    }
                    let hl = Hash32(decode_hex_32(parts[0])?);
                    let mut pre = decode_hex_32(parts[1])?;
                    let ts = parts[2].parse::<u64>().ok()?;
                    if verify_htlc_preimage(&pre, &hl) {
                        Some(StoredSwapSecret {
                            hashlock: hl,
                            preimage: pre,
                            created_unix: ts,
                            label: parts[3].to_owned(),
                        })
                    } else {
                        xcr_sdk::wipe_bytes(&mut pre);
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    xcr_sdk::wipe_vec(&mut bytes);
    out
}

/// Makes a new swap secret and durably saves it before returning (`16 H-08`).
pub fn create_and_persist_swap_secret(
    app_dir: &Path,
    master_seed: &[u8; 32],
    label: &str,
) -> io::Result<StoredSwapSecret> {
    let mut os_ent = xcr_crypto::os_random_32();
    let mut ent = domain_hash(
        "XCR.SWAPS.SECRET.V1",
        &[
            master_seed,
            &os_ent,
            &std::process::id().to_le_bytes(),
            label.as_bytes(),
        ],
    )
    .0;
    xcr_sdk::wipe_bytes(&mut os_ent);
    let (preimage, hashlock) = generate_htlc_secret(&ent);
    xcr_sdk::wipe_bytes(&mut ent);
    let rec = StoredSwapSecret {
        hashlock,
        preimage,
        created_unix: now_secs(),
        label: label.to_owned(),
    };
    persist_swap_secret(app_dir, &rec)?;
    Ok(rec)
}

/// Makes a new swap secret, saves it atomically owner-only, and binds it to an expected minimum
/// XCR payout (`expected_min_xcr_bits > 0`) on the active chain.
pub fn create_and_persist_swap_secret_with_expectation(
    app_dir: &Path,
    master_seed: &[u8; 32],
    label: &str,
    expected_min_xcr_bits: u128,
) -> io::Result<StoredSwapSecret> {
    if expected_min_xcr_bits == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected_min_xcr_bits must be strictly greater than zero",
        ));
    }
    let rec = create_and_persist_swap_secret(app_dir, master_seed, label)?;
    record_swap_expectation(
        app_dir,
        &SwapExpectation {
            hashlock: rec.hashlock,
            expected_min_xcr_bits,
            network: crate::cli_chain().chain_id.to_owned(),
        },
    )?;
    Ok(rec)
}

/// Verifies raw offers and splits them into `(cross_chain, fiat)` (unrotated makers).
pub fn partition_raw_swap_offers(
    offers: Vec<Vec<u8>>,
) -> (Vec<AtomicSwapOffer>, Vec<AtomicSwapOffer>) {
    partition_raw_swap_offers_in(&xcr_sdk::key_rotation::NotRotated, offers)
}

/// Verifies raw offers against ledger `keys` and splits them into `(cross_chain, fiat)`
/// (`DA-C4-05`).
pub fn partition_raw_swap_offers_in(
    keys: &dyn xcr_sdk::key_rotation::AccountKeys,
    offers: Vec<Vec<u8>>,
) -> (Vec<AtomicSwapOffer>, Vec<AtomicSwapOffer>) {
    let chain = crate::cli_chain();
    offers
        .iter()
        .filter_map(|raw| AtomicSwapOffer::from_bytes_in(keys, &chain, raw))
        .partition(|off| !off.counter_asset.starts_with(FIAT_OFFER_PREFIX))
}

/// Verifies raw swap offers over `rpc`, transparently fetching `GetKeyRecord` once per rotated
/// maker account so rotated `SLH-DSA-256s` / `HybridMlDsa87` / `HybridMultisig` offers never
/// disappear from swap boards or `cli_list_swap_offers` (`DA-C4-05`).
pub fn partition_raw_swap_offers_via_rpc(
    offers: Vec<Vec<u8>>,
    rpc: &mut Rpc<'_>,
) -> (Vec<AtomicSwapOffer>, Vec<AtomicSwapOffer>) {
    let chain = crate::cli_chain();
    let mut fetched = std::collections::BTreeSet::new();
    let mut keys = crate::key_change::MapAccountKeys::default();
    let mut verified = Vec::with_capacity(offers.len());
    for raw in &offers {
        if let Some(offer) = AtomicSwapOffer::from_bytes(&chain, raw) {
            verified.push(offer);
            continue;
        }
        if let Some((maker, maker_pk)) = crate::key_change::peek_account_and_pubkey(raw)
            && maker_pk.to_address() != maker
        {
            if fetched.insert(maker)
                && let Ok(NodeRpcResponse::KeyRecordInfo {
                    record: Some(rec), ..
                }) = rpc(&NodeRpcRequest::GetKeyRecord { account: maker })
            {
                keys.records.insert(maker, rec);
            }
            if let Some(offer) = AtomicSwapOffer::from_bytes_in(&keys, &chain, raw) {
                verified.push(offer);
            }
        }
    }
    verified
        .into_iter()
        .partition(|off| !off.counter_asset.starts_with(FIAT_OFFER_PREFIX))
}

pub fn map_wire_htlcs(escrows: Vec<HtlcWireRecord>) -> Vec<HtlcView> {
    escrows
        .into_iter()
        .map(
            |(
                escrow_id,
                sender,
                recipient,
                amount,
                hashlock,
                expiry_unix,
                status,
                revealed_preimage,
            )| HtlcView {
                escrow_id,
                sender,
                recipient,
                amount,
                hashlock,
                expiry_unix,
                status,
                revealed_preimage,
            },
        )
        .collect()
}

/// Makes and durably saves a secret + expected minimum XCR payout, then posts an offer to swap
/// `xcr` for `counter_amount` of `counter_asset` (`16 H-08`).
#[allow(clippy::too_many_arguments)]
pub fn post_cross_chain_offer(
    app_dir: &Path,
    seed: &[u8; 32],
    xcr: Amount,
    counter_asset: &str,
    counter_amount: &str,
    timelock_secs: u64,
    node: SocketAddr,
) -> io::Result<(StoredSwapSecret, io::Result<NodeRpcResponse>)> {
    if xcr.bits() <= xcr_primitives::MIN_BASE_FEE_BITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "swap offer XCR amount must exceed base fee",
        ));
    }
    let secret = create_and_persist_swap_secret_with_expectation(
        app_dir,
        seed,
        &format!("{counter_asset}:{counter_amount}"),
        xcr.bits(),
    )?;
    let res = cli_post_swap_offer_with_seed(
        seed,
        xcr,
        counter_asset,
        counter_amount,
        &secret.hashlock.to_hex(),
        timelock_secs.max(MIN_TIMELOCK_SECS),
        now_secs().saturating_add(OFFER_LIFETIME_SECS),
        node,
    )
    .map(|(_, resp)| resp);
    Ok((secret, res))
}

/// Accepts an active on-chain [`AtomicSwapOffer`] via `NodeRpcRequest::AcceptSwapOffer` (tag 217),
/// transitioning the maker's escrowed XCR into an on-chain HTLC bound to `offer.hashlock` (`C-18`).
pub fn cli_accept_swap_offer_with_keypair(
    taker: Address,
    taker_kp: &mut xcr_crypto::Keypair,
    offer_id: Hash32,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let chain = crate::cli_chain();
    let taker_pubkey = taker_kp.public_key();
    let (req, _) = crate::helpers::build_weight_fee_request(
        xcr_primitives::MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let digest = xcr_state_transition::atomic_swap_offers::swap_accept_digest(
                &chain, &offer_id, &taker, fee,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(taker_kp, digest.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::AcceptSwapOffer {
                offer_id,
                taker,
                taker_pubkey,
                fee,
                signature_bytes,
            })
        },
    )?;
    crate::node_rpc::rpc_call(node, &req, crate::node_rpc::DEFAULT_RPC_TIMEOUT)
}

/// Seed-direct variant of [`cli_accept_swap_offer`] (`C-18`).
pub fn cli_accept_swap_offer_with_seed(
    seed: &[u8; 32],
    offer_id: Hash32,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (taker, mut kp) = crate::helpers::active_account_for_seed(seed);
    cli_accept_swap_offer_with_keypair(taker, &mut kp, offer_id, node)
}

/// Accepts on-chain swap offer `offer_id_hex` from `wallet_path` (`C-18`, `NodeRpcRequest::AcceptSwapOffer`).
pub fn cli_accept_swap_offer(
    wallet_path: &crate::wallet_file::WalletFile,
    offer_id_hex: &str,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let offer_id = Hash32::from_bytes(crate::helpers::decode_hex32_cli(offer_id_hex).ok_or_else(
        || io::Error::new(io::ErrorKind::InvalidInput, "offer_id must be 64 hex chars"),
    )?);
    let (seed, role) = crate::wallet_file::load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (taker, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    cli_accept_swap_offer_with_keypair(taker, &mut kp, offer_id, node)
}

/// Cancels an active on-chain [`AtomicSwapOffer`] as its maker via `NodeRpcRequest::CancelSwapOffer`
/// (tag 218), refunding the escrowed XCR (`C-18`).
pub fn cli_cancel_swap_offer_with_keypair(
    maker: Address,
    maker_kp: &mut xcr_crypto::Keypair,
    offer_id: Hash32,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let chain = crate::cli_chain();
    let maker_pubkey = maker_kp.public_key();
    let (req, _) = crate::helpers::build_weight_fee_request(
        xcr_primitives::MIN_BASE_FEE_BITS,
        Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS),
        |fee| {
            let digest = xcr_state_transition::atomic_swap_offers::swap_cancel_digest(
                &chain, &offer_id, &maker, fee,
            );
            let signature_bytes = xcr_sdk::sign_self_contained(maker_kp, digest.as_bytes());
            Ok::<_, io::Error>(NodeRpcRequest::CancelSwapOffer {
                offer_id,
                maker,
                maker_pubkey,
                fee,
                signature_bytes,
            })
        },
    )?;
    crate::node_rpc::rpc_call(node, &req, crate::node_rpc::DEFAULT_RPC_TIMEOUT)
}

/// Seed-direct variant of [`cli_cancel_swap_offer`] (`C-18`).
pub fn cli_cancel_swap_offer_with_seed(
    seed: &[u8; 32],
    offer_id: Hash32,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (maker, mut kp) = crate::helpers::active_account_for_seed(seed);
    cli_cancel_swap_offer_with_keypair(maker, &mut kp, offer_id, node)
}

/// Cancels on-chain swap offer `offer_id_hex` as its maker from `wallet_path` (`C-18`,
/// `NodeRpcRequest::CancelSwapOffer`).
pub fn cli_cancel_swap_offer(
    wallet_path: &crate::wallet_file::WalletFile,
    offer_id_hex: &str,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let offer_id = Hash32::from_bytes(crate::helpers::decode_hex32_cli(offer_id_hex).ok_or_else(
        || io::Error::new(io::ErrorKind::InvalidInput, "offer_id must be 64 hex chars"),
    )?);
    let (seed, role) = crate::wallet_file::load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (maker, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );
    cli_cancel_swap_offer_with_keypair(maker, &mut kp, offer_id, node)
}

/// Locks `xcr` in an HTLC to `recipient` that they can claim with the secret behind
/// `hashlock`, or that we can refund after `timelock_secs`.
pub fn lock_htlc(
    seed: &[u8; 32],
    recipient: &str,
    xcr: Amount,
    hashlock: Hash32,
    timelock_secs: u64,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let expiry = now_secs().saturating_add(timelock_secs.max(MIN_TIMELOCK_SECS));
    cli_htlc_lock_with_seed(
        seed,
        recipient.trim(),
        xcr,
        &hashlock.to_hex(),
        expiry,
        random_salt16("XCR.SWAPS.HTLC_LOCK.V1"),
        node,
    )
}

/// Claims an HTLC with a secret.
pub fn claim_htlc(
    escrow_id: Hash32,
    preimage: [u8; 32],
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node,
        &NodeRpcRequest::ClaimHtlc {
            escrow_id,
            preimage,
        },
        Duration::from_secs(3),
    )
}

/// Takes back an expired HTLC we locked.
pub fn refund_htlc(escrow_id: Hash32, node: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node,
        &NodeRpcRequest::RefundHtlc { escrow_id },
        Duration::from_secs(3),
    )
}

/// Strict HTLC claim selector: only returns `(htlc, preimage)` when:
/// 1. `htlc` is open, addressed to `me`, and carries non-zero XCR (`> 0` bits),
/// 2. a saved secret verifies against `htlc.hashlock`, AND
/// 3. a [`SwapExpectation`] for `htlc.hashlock` matches `active_network` with
///    `expected_min_xcr_bits > 0` and `htlc.amount.bits() >= expected_min_xcr_bits`.
///
/// Prevents a counterparty from locking a 1-bit dust HTLC under our hashlock to steal the
/// preimage and sweep the external chain (BTC/LTC/Lightning) without paying the agreed XCR.
pub fn claimable_htlcs_checked<'a>(
    htlcs: &'a [HtlcView],
    me: &Address,
    secrets: &[StoredSwapSecret],
    expectations: &[SwapExpectation],
    active_network: &str,
) -> Vec<(&'a HtlcView, [u8; 32])> {
    htlcs
        .iter()
        .filter(|h| {
            h.is_open() && h.recipient == *me && h.amount.bits() > xcr_primitives::MIN_BASE_FEE_BITS
        })
        .filter_map(|h| {
            let exp = expectations.iter().find(|e| e.hashlock == h.hashlock)?;
            if exp.expected_min_xcr_bits <= xcr_primitives::MIN_BASE_FEE_BITS
                || exp.network != active_network
                || h.amount.bits() < exp.expected_min_xcr_bits
            {
                return None;
            }
            secrets
                .iter()
                .find(|s| {
                    s.hashlock == h.hashlock && verify_htlc_preimage(&s.preimage, &h.hashlock)
                })
                .map(|s| (h, s.preimage))
        })
        .collect()
}

/// Open HTLCs paying `me` that one of our saved secrets unlocks, with that secret.
///
/// **Fail-closed (`16 H-08`):** Refuses ANY HTLC unless:
/// 1. `h.amount > MIN_BASE_FEE_BITS` (blocks dust HTLC preimage harvesting), AND
/// 2. A matching [`SwapExpectation`] exists in the cache for `h.hashlock` on `active_net` with
///    `h.amount.bits() >= exp.expected_min_xcr_bits`.
pub fn claimable_htlcs<'a>(
    htlcs: &'a [HtlcView],
    me: &Address,
    secrets: &[StoredSwapSecret],
) -> Vec<(&'a HtlcView, [u8; 32])> {
    let active_net = crate::cli_chain().chain_id;
    let Ok(guard) = swap_expectations_cache().lock() else {
        return Vec::new();
    };
    htlcs
        .iter()
        .filter(|h| {
            h.is_open() && h.recipient == *me && h.amount.bits() > xcr_primitives::MIN_BASE_FEE_BITS
        })
        .filter_map(|h| {
            let exp = guard.get(&h.hashlock)?;
            if exp.expected_min_xcr_bits <= xcr_primitives::MIN_BASE_FEE_BITS
                || exp.network != active_net
                || h.amount.bits() < exp.expected_min_xcr_bits
            {
                return None;
            }
            secrets
                .iter()
                .find(|s| {
                    s.hashlock == h.hashlock && verify_htlc_preimage(&s.preimage, &h.hashlock)
                })
                .map(|s| (h, s.preimage))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_swap_refuses_1_bit_dust_and_wrong_network_preimage_theft() {
        let dir = std::env::temp_dir().join(format!("xcr_swap_dust_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let seed = [0x66; 32];
        let me = xcr_sdk::account_keypair(&seed).address();
        let expected_bits = Amount::from_credits(100).unwrap().bits();
        let active_net = crate::cli_chain().chain_id;

        let secret =
            create_and_persist_swap_secret_with_expectation(&dir, &seed, "BTC:0.01", expected_bits)
                .unwrap();
        let loaded_secrets = load_swap_secrets(&dir);
        let loaded_expectations = load_swap_expectations(&dir);
        assert_eq!(loaded_secrets.len(), 1);
        assert_eq!(loaded_expectations.len(), 1);

        let dust_htlc = HtlcView {
            escrow_id: Hash32([0x11; 32]),
            sender: Address::from_bytes([0xaa; 32]),
            recipient: me,
            amount: Amount::from_bits(1),
            hashlock: secret.hashlock,
            expiry_unix: u64::MAX,
            status: HtlcView::OPEN,
            revealed_preimage: None,
        };
        let full_htlc = HtlcView {
            escrow_id: Hash32([0x22; 32]),
            amount: Amount::from_bits(expected_bits),
            ..dust_htlc.clone()
        };

        // 1-bit dust HTLC must NEVER reveal the preimage in either checked or compat helper!
        assert!(
            claimable_htlcs_checked(
                std::slice::from_ref(&dust_htlc),
                &me,
                &loaded_secrets,
                &loaded_expectations,
                active_net
            )
            .is_empty()
        );
        assert!(claimable_htlcs(std::slice::from_ref(&dust_htlc), &me, &loaded_secrets).is_empty());

        // Wrong network must also be refused even with full amount!
        assert!(
            claimable_htlcs_checked(
                std::slice::from_ref(&full_htlc),
                &me,
                &loaded_secrets,
                &loaded_expectations,
                "xcr-wrong-network"
            )
            .is_empty()
        );

        // Matching network + >= expected_min_xcr_bits succeeds!
        let both = [dust_htlc, full_htlc.clone()];
        let ok = claimable_htlcs_checked(
            &both,
            &me,
            &loaded_secrets,
            &loaded_expectations,
            active_net,
        );
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].0.escrow_id, full_htlc.escrow_id);
        assert_eq!(ok[0].1, secret.preimage);

        let compat_ok = claimable_htlcs(&both, &me, &loaded_secrets);
        assert_eq!(compat_ok.len(), 1);
        assert_eq!(compat_ok[0].0.escrow_id, full_htlc.escrow_id);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn accept_and_cancel_swap_offer_roundtrip_over_mock_rpc() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let mut ep = DatagramEndpoint::bind_loopback(0xc731, Duration::from_millis(100)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let saw_accept = Arc::new(AtomicUsize::new(0));
        let saw_cancel = Arc::new(AtomicUsize::new(0));
        let sa_bg = Arc::clone(&saw_accept);
        let sc_bg = Arc::clone(&saw_cancel);
        let offer_id = Hash32::from_bytes([0x88; 32]);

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
                        sa_bg.fetch_add(1, Ordering::Relaxed);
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
                        sc_bg.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: oid,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "offer cancelled".into(),
                        }
                    }
                    other => panic!("unexpected swap RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let seed = [0x51; 32];
        let acc = cli_accept_swap_offer_with_seed(&seed, offer_id, node_addr).unwrap();
        assert!(matches!(
            acc,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        let can = cli_cancel_swap_offer_with_seed(&seed, offer_id, node_addr).unwrap();
        assert!(matches!(
            can,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert_eq!(saw_accept.load(Ordering::Relaxed), 1);
        assert_eq!(saw_cancel.load(Ordering::Relaxed), 1);
    }
}
