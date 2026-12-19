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

/// Appends `secret` to the owner-only secrets journal and flushes it atomically to disk.
pub fn persist_swap_secret(app_dir: &Path, secret: &StoredSwapSecret) {
    let _ = xcr_sdk::owner_only::ensure_owner_only_dir(app_dir);
    let path = app_dir.join(SECRETS_FILE);
    let safe_label = secret.label.replace(['\n', '\r', '|'], " ");
    let mut existing = xcr_sdk::owner_only::read_owner_only_file(&path).unwrap_or_default();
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
    let _ = xcr_sdk::owner_only::write_owner_only_file(&path, &existing);
    xcr_sdk::wipe_vec(&mut existing);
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

/// Makes a new swap secret and saves it before returning.
pub fn create_and_persist_swap_secret(
    app_dir: &Path,
    master_seed: &[u8; 32],
    label: &str,
) -> StoredSwapSecret {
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
    persist_swap_secret(app_dir, &rec);
    rec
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
    let rec = create_and_persist_swap_secret(app_dir, master_seed, label);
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

/// Verifies raw offers and splits them into `(cross_chain, fiat)`.
pub fn partition_raw_swap_offers(
    offers: Vec<Vec<u8>>,
) -> (Vec<AtomicSwapOffer>, Vec<AtomicSwapOffer>) {
    offers
        .iter()
        .filter_map(|raw| AtomicSwapOffer::from_bytes(&crate::cli_chain(), raw))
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

/// Makes and saves a secret, then posts an offer to swap `xcr` for `counter_amount` of
/// `counter_asset`. Returns the secret even when the post fails, since it's already on disk.
#[allow(clippy::too_many_arguments)]
pub fn post_cross_chain_offer(
    app_dir: &Path,
    seed: &[u8; 32],
    xcr: Amount,
    counter_asset: &str,
    counter_amount: &str,
    timelock_secs: u64,
    node: SocketAddr,
) -> (StoredSwapSecret, io::Result<NodeRpcResponse>) {
    let secret =
        create_and_persist_swap_secret(app_dir, seed, &format!("{counter_asset}:{counter_amount}"));
    if xcr.bits() > 0 {
        let _ = record_swap_expectation(
            app_dir,
            &SwapExpectation {
                hashlock: secret.hashlock,
                expected_min_xcr_bits: xcr.bits(),
                network: crate::cli_chain().chain_id.to_owned(),
            },
        );
    }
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
    (secret, res)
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
        .filter(|h| h.is_open() && h.recipient == *me && h.amount.bits() > 0)
        .filter_map(|h| {
            let exp = expectations.iter().find(|e| e.hashlock == h.hashlock)?;
            if exp.expected_min_xcr_bits == 0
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
/// Whenever a [`SwapExpectation`] has been recorded for a hashlock (e.g. via
/// [`post_cross_chain_offer`], [`create_and_persist_swap_secret_with_expectation`], or
/// [`record_swap_expectation`]), strictly refuses HTLCs below `expected_min_xcr_bits` or on a
/// different network so dust HTLCs cannot harvest preimages.
pub fn claimable_htlcs<'a>(
    htlcs: &'a [HtlcView],
    me: &Address,
    secrets: &[StoredSwapSecret],
) -> Vec<(&'a HtlcView, [u8; 32])> {
    let active_net = crate::cli_chain().chain_id;
    let guard = swap_expectations_cache().lock().ok();
    htlcs
        .iter()
        .filter(|h| h.is_open() && h.recipient == *me && h.amount.bits() > 0)
        .filter_map(|h| {
            if let Some(exp) = guard.as_ref().and_then(|m| m.get(&h.hashlock))
                && (exp.expected_min_xcr_bits == 0
                    || exp.network != active_net
                    || h.amount.bits() < exp.expected_min_xcr_bits)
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
}
