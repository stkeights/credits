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

//! Private receiving: the wallet's stealth address, publishing it, and scanning for and
//! claiming payments sent to it.

use crate::wallet_file::WalletFile;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::node_rpc::{PersistentRpcChannel, rpc_call};
use xcr_crypto::{StealthKeypair, StealthOutput, open_legacy_stealth_memo_v1, open_stealth_memo};
use xcr_p2p::rpc::{
    CompactStealthHeaderWire, MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ, MAX_STEALTH_HEADERS_PER_PAGE,
    MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE, NodeRpcRequest, NodeRpcResponse, StealthOutputRecordV3,
};
use xcr_primitives::{Address, Amount};
use xcr_sdk::{
    EncryptedActivityLog, StealthKeypairV4, StealthMetaAddressV4, StealthOutputV4,
    StealthViewKeyV4, ZeroizingSeed,
};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
pub use crate::stealth_sync_engine::{
    MAX_STEALTH_SCAN_PAGES, PendingStealthAnnouncement, StealthSyncEngine,
    load_pending_stealth_announcements, record_pending_stealth_announcement,
    remove_pending_stealth_announcement, replay_pending_stealth_announcements_at,
};
use crate::wallet_file::{
    cli_sidecar_path, load_wallet_seed_with_role_zeroizing, load_wallet_seed_zeroizing,
};

/// Maximum entries retained in the stealth non-mine negative cache before FIFO eviction (`C3`).
pub const MAX_STEALTH_SEEN_CACHE: usize = 100_000;

/// Maximum multi-window `has_more` continuations allowed in a single stealth scan (`MD-17`).
///
/// Each window covers up to [`MAX_STEALTH_SCAN_PAGES`] (`4,096`) pages (`16,777,216` headers at
/// full page size), so `64` windows scan over `1.07 billion` outputs per call while failing closed
/// with an explicit error if a malicious peer advertises `has_more = true` indefinitely.
pub const MAX_STEALTH_SCAN_WINDOWS: usize = 64;

use xcr_crypto::custody_codecs::sidecars::{
    decode_stealth_pending_seqs, encode_stealth_pending_seqs,
};

/// Options controlling streaming compact stealth header scanning (`GetStealthHeadersSince` ->
/// `GetStealthAnnouncementsBySeq`, `[S5-E3]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthScanOptions {
    /// Wallet birthday epoch: skips pre-creation announcements server-side and client-side.
    pub birthday_epoch: Option<u64>,
    /// Optional classical `view_tag` filter applied locally to 16-byte compact headers before
    /// fetching full announcements via `GetStealthAnnouncementsBySeq`.
    pub view_tag_filter: Option<u8>,
    /// Optional post-quantum `pq_view_tag` filter applied locally to 16-byte compact headers.
    pub pq_view_tag_filter: Option<u8>,
    /// Maximum 16-byte headers requested per RPC page (`1..=MAX_STEALTH_HEADERS_PER_PAGE`).
    pub max_headers_per_page: u32,
}

impl Default for StealthScanOptions {
    fn default() -> Self {
        Self {
            birthday_epoch: None,
            view_tag_filter: None,
            pq_view_tag_filter: None,
            max_headers_per_page: MAX_STEALTH_HEADERS_PER_PAGE as u32,
        }
    }
}

/// Summary returned by [`stream_stealth_outputs_since`] after streaming through the stealth log
/// without unbounded in-RAM buffering (`[S5-E3]`, `S4-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StealthStreamSummary {
    /// Total compact headers (or legacy records) examined across all streamed pages.
    pub headers_examined: u64,
    /// Full announcements fetched (via `GetStealthAnnouncementsBySeq` or legacy fallback).
    pub announcements_fetched: usize,
    /// Next sequence cursor to resume from (`None` only on legacy non-sequenced fallback).
    pub next_seq: Option<u64>,
    /// Peer's reported latest sequence count.
    pub total_seq: u64,
    /// `true` when this call reached `max_pages` while more pages still remain on the peer;
    /// callers persist `next_seq` and invoke another scan window to finish catching up (`S4-10`).
    pub has_more: bool,
}

/// Bounded FIFO/ring negative cache for stealth output addresses, avoiding cyclic full-set
/// `clear()` spikes (`C3`).
#[derive(Clone, Debug)]
pub struct BoundedStealthSeenCache {
    set: HashSet<Address>,
    order: VecDeque<Address>,
    capacity: usize,
}

impl Default for BoundedStealthSeenCache {
    fn default() -> Self {
        Self::with_capacity(MAX_STEALTH_SEEN_CACHE)
    }
}

impl BoundedStealthSeenCache {
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            capacity: cap,
        }
    }

    pub fn contains(&self, addr: &Address) -> bool {
        self.set.contains(addr)
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    pub fn insert(&mut self, addr: Address) -> bool {
        if !self.set.insert(addr) {
            return false;
        }
        self.order.push_back(addr);
        while self.set.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                break;
            }
        }
        true
    }
}

/// Network-scoped persisted stealth scan cursor sidecar (`<wallet>.stealthcursor`, owner-only).
pub fn stealth_cursor_path(wallet_path: &Path) -> PathBuf {
    cli_sidecar_path(wallet_path, "stealthcursor")
}

/// Network-scoped owner-only sidecar tracking matched-but-not-yet-claimed stealth sequence
/// numbers so scan-only runs (`claim_matches == false`) advance the scan cursor without losing
/// track of unclaimed payments (`[S5-H6]`).
pub fn stealth_pending_path(wallet_path: &Path) -> PathBuf {
    cli_sidecar_path(wallet_path, "stealthpending")
}

/// Explicitly resets the persisted stealth cursor (and pending unclaimed seqs) for `wallet_path`
/// so operators can force a deliberate genesis rescan without automatic lagging-peer resets
/// (`[S5-H6]`).
pub fn reset_stealth_cursor(wallet_path: &Path) -> io::Result<()> {
    for p in [
        stealth_cursor_path(wallet_path),
        stealth_pending_path(wallet_path),
    ] {
        match fs::remove_file(p) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn load_stealth_cursor(wallet_path: &Path, account_addr: &Address) -> u64 {
    let Ok(bytes) = xcr_sdk::owner_only::read_owner_only_file(&stealth_cursor_path(wallet_path))
    else {
        return 0;
    };
    xcr_crypto::custody_codecs::decode_stealth_cursor(&bytes, account_addr).unwrap_or(0)
}

fn save_stealth_cursor(
    wallet_path: &Path,
    account_addr: &Address,
    next_seq: u64,
) -> io::Result<()> {
    let buf = xcr_crypto::custody_codecs::encode_stealth_cursor(account_addr, next_seq);
    xcr_sdk::owner_only::write_owner_only_file(&stealth_cursor_path(wallet_path), &buf)
}

fn load_pending_unclaimed_seqs(wallet_path: &Path, account_addr: &Address) -> Vec<u64> {
    let Ok(bytes) = xcr_sdk::owner_only::read_owner_only_file(&stealth_pending_path(wallet_path))
    else {
        return Vec::new();
    };
    decode_stealth_pending_seqs(&bytes, account_addr).unwrap_or_default()
}

fn save_pending_unclaimed_seqs(
    wallet_path: &Path,
    account_addr: &Address,
    seqs: &BTreeSet<u64>,
) -> io::Result<()> {
    let path = stealth_pending_path(wallet_path);
    if seqs.is_empty() {
        return match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
    }
    let seq_vec: Vec<u64> = seqs.iter().copied().collect();
    let buf = encode_stealth_pending_seqs(account_addr, &seq_vec);
    xcr_sdk::owner_only::write_owner_only_file(&path, &buf)
}

/// Exports the wallet's active `Account` address (honoring any persisted `.accountbinding`
/// rotation and isolating decoy sessions) and shareable `address/private:...` Stealth Meta-Address
/// URI.
pub fn cli_stealth_address(wallet_path: &WalletFile) -> io::Result<(Address, String)> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (account_addr, _, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        master.as_bytes(),
    );
    let stealth_kp = xcr_sdk::stealth_keypair(master.as_bytes());
    Ok((account_addr, stealth_kp.meta_address().to_uri()))
}

/// Parses a canonical `address/private:…` V4 [`StealthMetaAddressV4`] URI strictly by delegating
/// to `xcr-crypto`'s canonical [`StealthMetaAddressV4::from_uri`] (`xcr_crypto::address_text` with
/// `MAX_ADDRESS_TEXT_REST_LEN = 4_096`, `[S5-E3]`, `[S5-E5]`).
pub fn parse_stealth_v4_uri(uri: &str) -> Option<StealthMetaAddressV4> {
    StealthMetaAddressV4::from_uri(uri)
}

/// Derives the wallet's Year-80 / Year-150 hardened V4 Stealth Meta-Address (`ML-KEM-1024 +
/// SHAKE256 + SLH-DSA-256s` spend root) and its canonical URI via
/// [`StealthMetaAddressV4::to_uri`] (`[S5-E3]`, `[S5-E5]`).
pub fn cli_stealth_address_v4(
    wallet_path: &WalletFile,
) -> io::Result<(StealthMetaAddressV4, String)> {
    let master = load_wallet_seed_zeroizing(wallet_path)?;
    let kp = xcr_sdk::stealth_keypair_v4(master.as_bytes());
    let meta = kp.meta_address();
    let uri = meta.to_uri();
    Ok((meta, uri))
}

/// Derives the wallet's watch-only V4 [`StealthViewKeyV4`] (zero spend secrets; `[S5-E3]`).
pub fn cli_stealth_view_key_v4(wallet_path: &WalletFile) -> io::Result<StealthViewKeyV4> {
    let master = load_wallet_seed_zeroizing(wallet_path)?;
    Ok(xcr_sdk::stealth_view_key_v4(master.as_bytes()))
}

/// Derives a fresh Year-80 / Year-150 hardened [`StealthOutputV4`] for a parsed V4 stealth URI
/// (`[S5-E3]`, `[S5-E5]`), returning `(output, kem_shared_secret, memo_key)`.
pub fn derive_stealth_payment_v4_for_uri(
    recipient_v4_uri: &str,
    ovk_receipt: Option<(&[u8; 32], &[u8])>,
) -> io::Result<(StealthOutputV4, ZeroizingSeed, ZeroizingSeed)> {
    let meta = parse_stealth_v4_uri(recipient_v4_uri).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid V4 stealth meta-address URI",
        )
    })?;
    xcr_sdk::derive_stealth_payment_v4(&meta, ovk_receipt).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "recipient V4 stealth meta-address has invalid KEM or spend key",
        )
    })
}

/// Scans a V4 [`StealthOutputV4`] with `kp`, returning `(spend_tweak, memo_key)` wrapped in
/// zeroizing seeds when the output belongs to `kp` (`[S5-E3]`).
pub fn scan_stealth_output_v4(
    kp: &StealthKeypairV4,
    output: &StealthOutputV4,
) -> Option<(ZeroizingSeed, ZeroizingSeed)> {
    let (mut tweak, mut memo_key) = kp.scan_and_open_v4(output)?;
    let tweak_z = ZeroizingSeed::new(tweak);
    let memo_z = ZeroizingSeed::new(memo_key);
    xcr_sdk::zeroize_bytes(&mut tweak);
    xcr_sdk::zeroize_bytes(&mut memo_key);
    Some((tweak_z, memo_z))
}

/// Tuple `(one_time_address, amount, was_claimed, updated_account_balance, decrypted_memo)` returned by `cli_scan_and_claim_stealth_v2`.
pub type StealthScanMatchV2 = (Address, Amount, bool, Amount, Option<String>);

///Tuple `(one_time_address, amount, was_claimed, updated_account_balance)` returned by `cli_scan_and_claim_stealth`.
pub type StealthScanMatch = (Address, Amount, bool, Amount);

/// Scans unspent network stealth outputs using streaming 16-byte compact headers
/// (`GetStealthHeadersSince` -> `GetStealthAnnouncementsBySeq`, `[S5-E3]`) with explicit
/// [`StealthScanOptions`] (birthday epoch, optional view-tag / PQ view-tag filtering), decrypts
/// any attached X25519 memo, and optionally sweeps matching outputs into `Account`.
pub fn cli_scan_and_claim_stealth_v2_with_options(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    claim_matches: bool,
    options: &StealthScanOptions,
) -> io::Result<(usize, Vec<StealthScanMatchV2>)> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let sidecar_path = (!role.is_decoy()).then_some(wallet_path.path());
    scan_and_claim_stealth_v2_inner(
        master.as_bytes(),
        sidecar_path,
        node_addr,
        None,
        claim_matches,
        None,
        options,
    )
    .map(|(scanned, _cursor, matched)| (scanned, matched))
}

/// Scans unspent network stealth outputs using streaming 16-byte compact headers
/// (`GetStealthHeadersSince` -> `GetStealthAnnouncementsBySeq`, `[S5-E3]`) with a persisted
/// monotonic cursor, decrypts any attached X25519 memo, and optionally sweeps matching outputs
/// into `Account`. When opened under a duress PIN (`SlotRole::Decoy`), never writes to real
/// wallet sidecars (`.history`, `.stealthcursor`, `.stealthpending`) (`H3`).
pub fn cli_scan_and_claim_stealth_v2(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    claim_matches: bool,
) -> io::Result<(usize, Vec<StealthScanMatchV2>)> {
    cli_scan_and_claim_stealth_v2_with_options(
        wallet_path,
        node_addr,
        claim_matches,
        &StealthScanOptions::default(),
    )
}

/// In-memory seed variant of [`cli_scan_and_claim_stealth_v2`] using streaming compact stealth
/// headers (`[S5-E3]`), bounded negative-cache eviction, and multi-core `std::thread::scope`
/// parallel ECDH scanning.
pub fn cli_scan_and_claim_stealth_v2_with_seed(
    seed: &[u8; 32],
    node_addr: SocketAddr,
    claim_matches: bool,
    skip_non_mine: Option<&mut HashSet<Address>>,
) -> io::Result<(usize, Vec<StealthScanMatchV2>)> {
    scan_and_claim_stealth_v2_inner(
        seed,
        None,
        node_addr,
        None,
        claim_matches,
        skip_non_mine,
        &StealthScanOptions::default(),
    )
    .map(|(scanned, _cursor, matched)| (scanned, matched))
}

/// Explicit cursor variant of [`cli_scan_and_claim_stealth_v2_with_seed`]: starts from `from_seq`
/// and returns `(scanned_count, next_seq, matches)` so callers can persist `next_seq` themselves.
pub fn cli_scan_and_claim_stealth_v2_since(
    seed: &[u8; 32],
    node_addr: SocketAddr,
    from_seq: u64,
    claim_matches: bool,
) -> io::Result<(usize, u64, Vec<StealthScanMatchV2>)> {
    scan_and_claim_stealth_v2_inner(
        seed,
        None,
        node_addr,
        Some(from_seq),
        claim_matches,
        None,
        &StealthScanOptions::default(),
    )
}

pub(crate) type MatchedStealthCandidate = (Address, Amount, [u8; 32], Option<String>);

pub(crate) fn scan_stealth_slice(
    stealth_kp: &StealthKeypair,
    slice: &[StealthOutputRecordV3],
    record_non_mine: bool,
) -> (Vec<MatchedStealthCandidate>, Vec<Address>) {
    let mut hits = Vec::new();
    let mut rejected = if record_non_mine {
        Vec::with_capacity(slice.len())
    } else {
        Vec::new()
    };
    for (
        one_time_address,
        utxo_amt,
        ephemeral_pub,
        view_tag,
        enc_memo,
        kem_ct,
        janus_tag,
        out_ct,
    ) in slice
    {
        let candidate = StealthOutput {
            ephemeral_pub: *ephemeral_pub,
            kem_ciphertext: kem_ct.clone(),
            view_tag: *view_tag,
            janus_tag: *janus_tag,
            out_ciphertext: out_ct.clone(),
            one_time_address: *one_time_address,
        };
        if let Some((stealth_tweak, mut memo_key)) =
            stealth_kp.scan_and_open_with_memo_key(&candidate)
        {
            // Current senders seal under the memo key. Outputs announced before XCR-07 used the
            // retired cipher, under the memo key or (oldest) under `stealth_tweak`: read-only fallback.
            let dec_memo = open_stealth_memo(&memo_key, enc_memo)
                .or_else(|| open_legacy_stealth_memo_v1(&memo_key, enc_memo))
                .or_else(|| open_legacy_stealth_memo_v1(&stealth_tweak, enc_memo));
            xcr_sdk::zeroize_bytes(&mut memo_key);
            hits.push((*one_time_address, *utxo_amt, stealth_tweak, dec_memo));
        } else if record_non_mine && *janus_tag != [0u8; 16] {
            // `C-10`: Never cache outputs with zeroed/stripped `janus_tag == [0u8; 16]` as
            // permanently non-mine; a degraded/legacy peer may have stripped the tag.
            rejected.push(*one_time_address);
        }
    }
    (hits, rejected)
}

/// Local compact header predicate applying `birthday_epoch`, `view_tag_filter`, and
/// `pq_view_tag_filter` to a 16-byte [`CompactStealthHeaderWire`] (`[S5-E3]`).
#[inline]
pub fn compact_stealth_header_matches(
    hdr: &CompactStealthHeaderWire,
    options: &StealthScanOptions,
) -> bool {
    if let Some(birthday) = options.birthday_epoch
        && hdr.epoch_hint != 0
        && u64::from(hdr.epoch_hint) < birthday
    {
        return false;
    }
    match (options.view_tag_filter, options.pq_view_tag_filter) {
        (None, None) => true,
        (Some(vt), None) => hdr.view_tag == vt,
        (None, Some(pvt)) => hdr.pq_view_tag == pvt,
        (Some(vt), Some(pvt)) => hdr.view_tag == vt || hdr.pq_view_tag == pvt,
    }
}

/// Returns `true` ONLY when `GetStealthHeadersSince` (tag `248`) failed because a legacy peer
/// explicitly rejected the tag. NEVER returns `true` on timeouts or network errors (`[S5-E3]`).
fn is_explicit_unsupported_stealth_headers(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Unsupported
        || (e.kind() == io::ErrorKind::InvalidData
            && e.to_string()
                .contains("unexpected GetStealthHeadersSince reply"))
}

/// Returns `true` ONLY when `GetStealthOutputsSince` (tag `246`) failed because a legacy peer
/// explicitly rejected the tag. NEVER returns `true` on timeouts or network errors (`C3`).
fn is_explicit_unsupported_stealth_since(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Unsupported
        || (e.kind() == io::ErrorKind::InvalidData
            && e.to_string()
                .contains("unexpected GetStealthOutputsSince reply"))
}

/// Returns `true` ONLY when a legacy V3/V2 stealth listing RPC was explicitly rejected as
/// unsupported by an older server. NEVER returns `true` on timeouts or network errors (`C3`).
fn is_explicit_unsupported_legacy_stealth(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Unsupported
        || (e.kind() == io::ErrorKind::InvalidData
            && e.to_string()
                .contains("unexpected stealth output listing reply"))
}

fn fetch_stealth_outputs_legacy_fallback(
    node_addr: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<StealthOutputRecordV3>> {
    match xcr_p2p::fetch_all_stealth_outputs_v3(node_addr, timeout) {
        Ok(outputs) => Ok(outputs),
        Err(e) if is_explicit_unsupported_legacy_stealth(&e) => {
            match xcr_p2p::fetch_all_stealth_outputs(node_addr, timeout) {
                Ok(outputs) => Ok(outputs
                    .into_iter()
                    .map(|(a, amt, eph, vt, memo, ct)| {
                        (a, amt, eph, vt, memo, ct, [0u8; 16], Vec::new())
                    })
                    .collect()),
                Err(e2) if is_explicit_unsupported_legacy_stealth(&e2) => {
                    let NodeRpcResponse::StealthOutputs { outputs } =
                        rpc_call(node_addr, &NodeRpcRequest::GetStealthOutputs, timeout)?
                    else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected GetStealthOutputs reply",
                        ));
                    };
                    Ok(outputs
                        .into_iter()
                        .map(|(a, amt, eph, vt, ct)| {
                            (a, amt, eph, vt, Vec::new(), ct, [0u8; 16], Vec::new())
                        })
                        .collect())
                }
                Err(e2) => Err(e2),
            }
        }
        Err(e) => Err(e),
    }
}

fn fetch_stealth_announcements_by_seq_on_channel(
    ch: &mut PersistentRpcChannel,
    seqs: &[u64],
    timeout: Duration,
) -> io::Result<Vec<(u64, StealthOutputRecordV3)>> {
    let mut out = Vec::with_capacity(seqs.len());
    for chunk in seqs.chunks(MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ) {
        let req = NodeRpcRequest::GetStealthAnnouncementsBySeq {
            seqs: chunk.to_vec(),
        };
        match ch.call(&req, timeout)? {
            NodeRpcResponse::StealthAnnouncementsBySeq { records } => {
                if records.len() > chunk.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "StealthAnnouncementsBySeq returned more records than requested",
                    ));
                }
                let requested: BTreeSet<u64> = chunk.iter().copied().collect();
                for (seq, rec) in records {
                    if !requested.contains(&seq) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "StealthAnnouncementsBySeq returned unrequested sequence number",
                        ));
                    }
                    out.push((seq, rec));
                }
            }
            NodeRpcResponse::Error(msg) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("GetStealthAnnouncementsBySeq error: {msg}"),
                ));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected GetStealthAnnouncementsBySeq reply",
                ));
            }
        }
    }
    Ok(out)
}

/// Fetches full stealth announcements ONLY for the requested sequence numbers via
/// `NodeRpcRequest::GetStealthAnnouncementsBySeq` (tag `249`, chunked to `<= 64`/call; `[S5-E3]`).
pub fn fetch_stealth_announcements_by_seq(
    node_addr: SocketAddr,
    seqs: &[u64],
    timeout: Duration,
) -> io::Result<Vec<(u64, StealthOutputRecordV3)>> {
    if seqs.is_empty() {
        return Ok(Vec::new());
    }
    let mut ch = PersistentRpcChannel::connect(node_addr)?;
    fetch_stealth_announcements_by_seq_on_channel(&mut ch, seqs, timeout)
}

/// Streams stealth announcements starting at `from_seq` using paginated **16-byte**
/// `GetStealthHeadersSince` (`<= 4,096` headers/page, ZERO multi-GB in-RAM buffering, ZERO 16.77M
/// silent truncation; `[S5-E3]`), filtering locally by `birthday_epoch`/`view_tag`/`pq_view_tag`
/// and fetching full announcements ONLY for matched sequence numbers via
/// `GetStealthAnnouncementsBySeq` (`<= 64`/chunk).
///
/// - Falls back to streaming page-by-page `GetStealthOutputsSince` ONLY if the peer explicitly
///   rejects tag `248` (NEVER on timeouts).
/// - NEVER silently resets `cursor = 0` when a lagging peer reports `total_seq < from_seq`
///   (`[S5-H6]`); returns an explicit `InvalidData` error so callers switch peers or invoke
///   [`reset_stealth_cursor`] intentionally.
pub fn stream_stealth_outputs_since(
    node_addr: SocketAddr,
    from_seq: u64,
    options: &StealthScanOptions,
    timeout: Duration,
    on_batch: impl FnMut(&[(Option<u64>, StealthOutputRecordV3)]) -> io::Result<()>,
) -> io::Result<StealthStreamSummary> {
    stream_stealth_outputs_since_with_page_cap(
        node_addr,
        from_seq,
        options,
        MAX_STEALTH_SCAN_PAGES,
        timeout,
        on_batch,
    )
}

/// Like [`stream_stealth_outputs_since`] with an explicit `max_pages` ceiling (always clamped to
/// [`MAX_STEALTH_SCAN_PAGES`]).
///
/// Enforces strict cursor forward progress on every page (failing closed on stalled peers), and
/// when `max_pages` pages have been fetched with `has_more = true`, returns `Ok(summary)` with
/// `summary.has_more == true` and `summary.next_seq == Some(cursor)` so callers persist partial
/// progress and catch up seamlessly across `> 16,777,216` outputs (`S4-10`).
pub fn stream_stealth_outputs_since_with_page_cap(
    node_addr: SocketAddr,
    from_seq: u64,
    options: &StealthScanOptions,
    max_pages: usize,
    timeout: Duration,
    mut on_batch: impl FnMut(&[(Option<u64>, StealthOutputRecordV3)]) -> io::Result<()>,
) -> io::Result<StealthStreamSummary> {
    let mut ch = PersistentRpcChannel::connect(node_addr)?;
    let page_limit = if options.max_headers_per_page == 0 {
        MAX_STEALTH_HEADERS_PER_PAGE as u32
    } else {
        options
            .max_headers_per_page
            .min(MAX_STEALTH_HEADERS_PER_PAGE as u32)
    };
    let page_cap = max_pages.clamp(1, MAX_STEALTH_SCAN_PAGES);
    let mut cursor = from_seq;
    let mut headers_examined = 0u64;
    let mut announcements_fetched = 0usize;
    let mut pages_fetched = 0usize;
    let mut first_page = true;

    loop {
        pages_fetched += 1;
        let req = NodeRpcRequest::GetStealthHeadersSince {
            since_seq: cursor,
            limit: page_limit,
            birthday_epoch: options.birthday_epoch,
        };
        let (headers, next_seq, total_seq, has_more) = match ch.call(&req, timeout) {
            Ok(NodeRpcResponse::StealthHeadersSince {
                headers,
                next_seq,
                total_seq,
                has_more,
            }) => (headers, next_seq, total_seq, has_more),
            Ok(NodeRpcResponse::Error(msg)) if first_page => {
                let err = io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("GetStealthHeadersSince unsupported: {msg}"),
                );
                if is_explicit_unsupported_stealth_headers(&err) {
                    return stream_stealth_outputs_since_legacy_paged(
                        &mut ch, node_addr, from_seq, page_cap, timeout, on_batch,
                    );
                }
                return Err(err);
            }
            Ok(_) if first_page => {
                return stream_stealth_outputs_since_legacy_paged(
                    &mut ch, node_addr, from_seq, page_cap, timeout, on_batch,
                );
            }
            Ok(other) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected GetStealthHeadersSince reply: {other:?}"),
                ));
            }
            Err(e) if first_page && is_explicit_unsupported_stealth_headers(&e) => {
                return stream_stealth_outputs_since_legacy_paged(
                    &mut ch, node_addr, from_seq, page_cap, timeout, on_batch,
                );
            }
            Err(e) => return Err(e),
        };
        first_page = false;

        if cursor > 0 && total_seq < cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "peer stealth log (total_seq={total_seq}) lags behind local cursor ({cursor}); switch to a synced peer or call reset_stealth_cursor explicitly"
                ),
            ));
        }
        if headers.len() > page_limit as usize || headers.len() > MAX_STEALTH_HEADERS_PER_PAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "StealthHeadersSince page exceeded requested limit",
            ));
        }
        headers_examined = headers_examined.saturating_add(headers.len() as u64);

        let matched_seqs: Vec<u64> = headers
            .iter()
            .filter(|h| compact_stealth_header_matches(h, options))
            .map(|h| h.seq)
            .collect();
        for seq_chunk in matched_seqs.chunks(MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ) {
            let fetched =
                fetch_stealth_announcements_by_seq_on_channel(&mut ch, seq_chunk, timeout)?;
            announcements_fetched = announcements_fetched.saturating_add(fetched.len());
            if !fetched.is_empty() {
                let tagged: Vec<(Option<u64>, StealthOutputRecordV3)> =
                    fetched.into_iter().map(|(s, r)| (Some(s), r)).collect();
                on_batch(&tagged)?;
            }
        }

        if !has_more {
            return Ok(StealthStreamSummary {
                headers_examined,
                announcements_fetched,
                next_seq: Some(next_seq),
                total_seq,
                has_more: false,
            });
        }
        if next_seq <= cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "StealthHeadersSince cursor did not advance across pages",
            ));
        }
        cursor = next_seq;
        if pages_fetched >= page_cap {
            return Ok(StealthStreamSummary {
                headers_examined,
                announcements_fetched,
                next_seq: Some(cursor),
                total_seq,
                has_more: true,
            });
        }
    }
}

/// Streaming page-by-page `GetStealthOutputsSince` (`tag 246`) fallback for older peers that do
/// not yet implement `GetStealthHeadersSince` (`tag 248`), enforcing `page_cap` (`<=
/// MAX_STEALTH_SCAN_PAGES`), ZERO multi-GB in-RAM buffering (`[S5-E3]`), and clean multi-window
/// progress persistence (`S4-10`).
fn stream_stealth_outputs_since_legacy_paged(
    ch: &mut PersistentRpcChannel,
    node_addr: SocketAddr,
    from_seq: u64,
    page_cap: usize,
    timeout: Duration,
    mut on_batch: impl FnMut(&[(Option<u64>, StealthOutputRecordV3)]) -> io::Result<()>,
) -> io::Result<StealthStreamSummary> {
    let mut cursor = from_seq;
    let mut total_examined = 0u64;
    let mut total_fetched = 0usize;
    let mut pages_fetched = 0usize;
    let mut first_page = true;

    loop {
        pages_fetched += 1;
        let req = NodeRpcRequest::GetStealthOutputsSince {
            from_seq: cursor,
            view_tag_filter: None,
            max_items: MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE as u16,
        };
        let (outputs, next_seq, total_seq, has_more) = match ch.call(&req, timeout) {
            Ok(NodeRpcResponse::StealthOutputsSince {
                outputs,
                next_seq,
                total_seq,
                has_more,
            }) => (outputs, next_seq, total_seq, has_more),
            Ok(NodeRpcResponse::Error(msg)) if first_page => {
                let err = io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("GetStealthOutputsSince unsupported: {msg}"),
                );
                if is_explicit_unsupported_stealth_since(&err) {
                    let legacy = fetch_stealth_outputs_legacy_fallback(node_addr, timeout)?;
                    let count = legacy.len();
                    let tagged: Vec<(Option<u64>, StealthOutputRecordV3)> =
                        legacy.into_iter().map(|r| (None, r)).collect();
                    if !tagged.is_empty() {
                        on_batch(&tagged)?;
                    }
                    return Ok(StealthStreamSummary {
                        headers_examined: count as u64,
                        announcements_fetched: count,
                        next_seq: None,
                        total_seq: count as u64,
                        has_more: false,
                    });
                }
                return Err(err);
            }
            Ok(_) if first_page => {
                let legacy = fetch_stealth_outputs_legacy_fallback(node_addr, timeout)?;
                let count = legacy.len();
                let tagged: Vec<(Option<u64>, StealthOutputRecordV3)> =
                    legacy.into_iter().map(|r| (None, r)).collect();
                if !tagged.is_empty() {
                    on_batch(&tagged)?;
                }
                return Ok(StealthStreamSummary {
                    headers_examined: count as u64,
                    announcements_fetched: count,
                    next_seq: None,
                    total_seq: count as u64,
                    has_more: false,
                });
            }
            Ok(other) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected GetStealthOutputsSince reply: {other:?}"),
                ));
            }
            Err(e) if first_page && is_explicit_unsupported_stealth_since(&e) => {
                let legacy = fetch_stealth_outputs_legacy_fallback(node_addr, timeout)?;
                let count = legacy.len();
                let tagged: Vec<(Option<u64>, StealthOutputRecordV3)> =
                    legacy.into_iter().map(|r| (None, r)).collect();
                if !tagged.is_empty() {
                    on_batch(&tagged)?;
                }
                return Ok(StealthStreamSummary {
                    headers_examined: count as u64,
                    announcements_fetched: count,
                    next_seq: None,
                    total_seq: count as u64,
                    has_more: false,
                });
            }
            Err(e) => return Err(e),
        };
        first_page = false;

        if cursor > 0 && total_seq < cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "peer stealth log (total_seq={total_seq}) lags behind local cursor ({cursor}); switch to a synced peer or call reset_stealth_cursor explicitly"
                ),
            ));
        }
        if outputs.len() > MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "StealthOutputsSince page exceeded MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE",
            ));
        }
        let batch_len = outputs.len();
        total_examined = total_examined.saturating_add(batch_len as u64);
        total_fetched = total_fetched.saturating_add(batch_len);
        if !outputs.is_empty() {
            let base_seq = cursor;
            let tagged: Vec<(Option<u64>, StealthOutputRecordV3)> = outputs
                .into_iter()
                .enumerate()
                .map(|(i, r)| (Some(base_seq.saturating_add(i as u64)), r))
                .collect();
            on_batch(&tagged)?;
        }
        if !has_more {
            return Ok(StealthStreamSummary {
                headers_examined: total_examined,
                announcements_fetched: total_fetched,
                next_seq: Some(next_seq),
                total_seq,
                has_more: false,
            });
        }
        if next_seq <= cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "StealthOutputsSince cursor did not advance across batches",
            ));
        }
        cursor = next_seq;
        if pages_fetched >= page_cap {
            return Ok(StealthStreamSummary {
                headers_examined: total_examined,
                announcements_fetched: total_fetched,
                next_seq: Some(cursor),
                total_seq,
                has_more: true,
            });
        }
    }
}

/// Streams ALL stealth announcements starting at `from_seq`, automatically continuing across
/// multiple `has_more` windows (up to `max_windows`, each capped at `max_pages_per_window`) so
/// scans never silently truncate at `16,777,216` outputs (`MD-17`).
///
/// Fails closed with `InvalidData` if the peer fails to advance `next_seq` or still reports
/// `has_more = true` after `max_windows` windows.
pub(crate) fn stream_stealth_outputs_since_all_windows_with_caps(
    node_addr: SocketAddr,
    from_seq: u64,
    options: &StealthScanOptions,
    max_pages_per_window: usize,
    max_windows: usize,
    timeout: Duration,
    mut on_batch: impl FnMut(&[(Option<u64>, StealthOutputRecordV3)]) -> io::Result<()>,
) -> io::Result<StealthStreamSummary> {
    let window_cap = max_windows.clamp(1, MAX_STEALTH_SCAN_WINDOWS);
    let mut cursor = from_seq;
    let mut total_examined = 0u64;
    let mut total_fetched = 0usize;
    let mut last_total_seq = 0u64;

    for _window in 0..window_cap {
        let summary = stream_stealth_outputs_since_with_page_cap(
            node_addr,
            cursor,
            options,
            max_pages_per_window,
            timeout,
            &mut on_batch,
        )?;
        total_examined = total_examined.saturating_add(summary.headers_examined);
        total_fetched = total_fetched.saturating_add(summary.announcements_fetched);
        last_total_seq = summary.total_seq;
        if !summary.has_more {
            return Ok(StealthStreamSummary {
                headers_examined: total_examined,
                announcements_fetched: total_fetched,
                next_seq: summary.next_seq,
                total_seq: last_total_seq,
                has_more: false,
            });
        }
        let Some(next) = summary.next_seq else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stealth scan reported has_more=true without a next_seq cursor",
            ));
        };
        if next <= cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "stealth scan cursor stalled across windows (cursor={cursor}, next_seq={next})"
                ),
            ));
        }
        cursor = next;
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "stealth scan reached MAX_STEALTH_SCAN_WINDOWS ({window_cap}) with has_more still true at seq {cursor} (total_seq={last_total_seq}); refusing silent truncation"
        ),
    ))
}

/// Convenience wrapper around [`stream_stealth_outputs_since_all_windows_with_caps`] using
/// [`MAX_STEALTH_SCAN_PAGES`] per window and [`MAX_STEALTH_SCAN_WINDOWS`] windows (`MD-17`).
pub(crate) fn stream_stealth_outputs_since_all_windows(
    node_addr: SocketAddr,
    from_seq: u64,
    options: &StealthScanOptions,
    timeout: Duration,
    on_batch: impl FnMut(&[(Option<u64>, StealthOutputRecordV3)]) -> io::Result<()>,
) -> io::Result<StealthStreamSummary> {
    stream_stealth_outputs_since_all_windows_with_caps(
        node_addr,
        from_seq,
        options,
        MAX_STEALTH_SCAN_PAGES,
        MAX_STEALTH_SCAN_WINDOWS,
        timeout,
        on_batch,
    )
}

/// Fetches unclaimed stealth outputs chronologically starting from `from_seq` via
/// [`stream_stealth_outputs_since_all_windows`] (`GetStealthHeadersSince` ->
/// `GetStealthAnnouncementsBySeq`, continuing across `has_more` windows up to
/// [`MAX_STEALTH_SCAN_WINDOWS`], falling back cleanly on explicit unsupported tags, NEVER on
/// timeouts; `[S5-E3]`, `MD-17`).
pub(crate) fn fetch_stealth_outputs_from_seq(
    node_addr: SocketAddr,
    from_seq: u64,
    timeout: Duration,
) -> io::Result<(Vec<StealthOutputRecordV3>, Option<u64>)> {
    let mut all = Vec::new();
    let summary = stream_stealth_outputs_since_all_windows(
        node_addr,
        from_seq,
        &StealthScanOptions::default(),
        timeout,
        |batch| {
            all.extend(batch.iter().map(|(_, rec)| rec.clone()));
            Ok(())
        },
    )?;
    Ok((all, summary.next_seq))
}

/// Every unclaimed stealth output `node_addr` knows via streaming compact stealth headers
/// (or explicit-unsupported legacy fallback, NEVER falling back on timeout).
pub(crate) fn fetch_stealth_outputs(
    node_addr: SocketAddr,
) -> io::Result<Vec<StealthOutputRecordV3>> {
    fetch_stealth_outputs_from_seq(node_addr, 0, Duration::from_millis(2_500)).map(|(outs, _)| outs)
}

pub(crate) fn scan_stealth_records(
    stealth_kp: &StealthKeypair,
    unscanned: &[StealthOutputRecordV3],
    record_non_mine: bool,
) -> (Vec<MatchedStealthCandidate>, Vec<Address>) {
    if unscanned.len() >= 128 {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 16);
        let chunk_len = unscanned.len().div_ceil(threads);
        std::thread::scope(|s| {
            let kp_ref = stealth_kp;
            let mut handles = Vec::with_capacity(threads);
            for chunk in unscanned.chunks(chunk_len) {
                handles.push(s.spawn(move || scan_stealth_slice(kp_ref, chunk, record_non_mine)));
            }
            let mut all_hits = Vec::new();
            let mut all_rej = if record_non_mine {
                Vec::with_capacity(unscanned.len())
            } else {
                Vec::new()
            };
            for h in handles {
                if let Ok((part_hits, part_rej)) = h.join() {
                    all_hits.extend(part_hits);
                    all_rej.extend(part_rej);
                }
            }
            (all_hits, all_rej)
        })
    } else {
        scan_stealth_slice(stealth_kp, unscanned, record_non_mine)
    }
}

pub(crate) fn scan_unspent_stealth_candidates(
    stealth_kp: &StealthKeypair,
    node_addr: SocketAddr,
) -> io::Result<Vec<MatchedStealthCandidate>> {
    let mut hits = Vec::new();
    stream_stealth_outputs_since_all_windows(
        node_addr,
        0,
        &StealthScanOptions::default(),
        Duration::from_millis(2_500),
        |batch| {
            let recs: Vec<StealthOutputRecordV3> = batch.iter().map(|(_, r)| r.clone()).collect();
            let (batch_hits, _) = scan_stealth_records(stealth_kp, &recs, false);
            hits.extend(batch_hits);
            Ok(())
        },
    )?;
    Ok(hits)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_and_claim_stealth_v2_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    node_addr: SocketAddr,
    explicit_from_seq: Option<u64>,
    claim_matches: bool,
    skip_non_mine: Option<&mut HashSet<Address>>,
    options: &StealthScanOptions,
) -> io::Result<(usize, u64, Vec<StealthScanMatchV2>)> {
    scan_and_claim_stealth_v2_inner_with_caps(
        master,
        wallet_path_opt,
        node_addr,
        explicit_from_seq,
        claim_matches,
        skip_non_mine,
        options,
        MAX_STEALTH_SCAN_PAGES,
        MAX_STEALTH_SCAN_WINDOWS,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_and_claim_stealth_v2_inner_with_caps(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    node_addr: SocketAddr,
    explicit_from_seq: Option<u64>,
    claim_matches: bool,
    mut skip_non_mine: Option<&mut HashSet<Address>>,
    options: &StealthScanOptions,
    max_pages_per_window: usize,
    max_windows: usize,
) -> io::Result<(usize, u64, Vec<StealthScanMatchV2>)> {
    let (account_addr, account_kp, _) =
        crate::key_change::active_account_for_wallet(wallet_path_opt, master);
    let stealth_kp = xcr_sdk::stealth_keypair(master);

    let start_seq = match explicit_from_seq {
        Some(seq) => seq,
        None => match wallet_path_opt {
            Some(wp) => load_stealth_cursor(wp, &account_addr),
            None => 0,
        },
    };

    let mut pending_seqs: BTreeSet<u64> = match wallet_path_opt {
        Some(wp) if explicit_from_seq.is_none() => load_pending_unclaimed_seqs(wp, &account_addr)
            .into_iter()
            .collect(),
        _ => BTreeSet::new(),
    };

    let record_non_mine = skip_non_mine.is_some();
    let mut matched_hits: Vec<(Option<u64>, MatchedStealthCandidate)> = Vec::new();
    let mut seen_matched_addrs: HashSet<Address> = HashSet::new();

    // 1. Re-fetch any previously discovered unclaimed sequence numbers first (`[S5-H6]`) so
    //    advancing the scan cursor on scan-only runs never loses track of pending claims.
    if !pending_seqs.is_empty() {
        let to_recheck: Vec<u64> = pending_seqs.iter().copied().collect();
        if let Ok(rechecked) =
            fetch_stealth_announcements_by_seq(node_addr, &to_recheck, Duration::from_millis(2_500))
        {
            // `RB2-L05`: Only prune a pending sequence when the node explicitly returns its
            // announcement with `Amount::ZERO` (proving it was spent/claimed). NEVER permanently
            // drop sequences merely omitted by an empty or incomplete `StealthAnnouncementsBySeq`
            // reply from a lagging or pruned node!
            for (seq, rec) in rechecked {
                if rec.1.is_zero() {
                    pending_seqs.remove(&seq);
                    continue;
                }
                let (hits, _) = scan_stealth_slice(&stealth_kp, std::slice::from_ref(&rec), false);
                for hit in hits {
                    if !hit.1.is_zero() && seen_matched_addrs.insert(hit.0) {
                        matched_hits.push((Some(seq), hit));
                    }
                }
            }
        }
    }

    // 2. Stream new announcements page-by-page across ALL `has_more` windows up to `max_windows`
    //    in bounded RAM (`[S5-E3]`, `MD-17`), persisting cursor & pending sequences after each
    //    window so large logs (`> 16,777,216` outputs) never silently truncate.
    //    `C-10`: Track any output whose `janus_tag == [0u8; 16]` (unverified / stripped legacy
    //    fallback record) so `stealth_cursor` NEVER advances past it and silently skips funds.
    let window_cap = max_windows.clamp(1, MAX_STEALTH_SCAN_WINDOWS);
    let mut total_scanned = 0usize;
    let mut earliest_unverified_janus_seq: Option<u64> = None;
    let mut saw_unsequenced_zero_janus = false;
    let mut matched = Vec::new();
    let mut earliest_untracked_unclaimed_seq: Option<u64> = None;
    let mut has_untracked_unclaimed_hit = false;
    let mut window_cursor = start_seq;
    let mut effective_cursor = start_seq;
    let mut completed_without_truncation = false;

    for _window in 0..window_cap {
        let stream_summary = stream_stealth_outputs_since_with_page_cap(
            node_addr,
            window_cursor,
            options,
            max_pages_per_window,
            Duration::from_millis(2_500),
            |batch| {
                total_scanned = total_scanned.saturating_add(batch.len());
                let mut unscanned_seqs = Vec::with_capacity(batch.len());
                let mut unscanned_recs = Vec::with_capacity(batch.len());
                for (seq_opt, rec) in batch {
                    if rec.6 == [0u8; 16] {
                        match seq_opt {
                            Some(seq) => {
                                earliest_unverified_janus_seq = Some(
                                    earliest_unverified_janus_seq
                                        .map_or(*seq, |prev| prev.min(*seq)),
                                );
                            }
                            None => saw_unsequenced_zero_janus = true,
                        }
                    }
                    if skip_non_mine
                        .as_deref()
                        .is_some_and(|seen| seen.contains(&rec.0))
                    {
                        continue;
                    }
                    unscanned_seqs.push(*seq_opt);
                    unscanned_recs.push(rec.clone());
                }
                if unscanned_recs.is_empty() {
                    return Ok(());
                }
                let seq_by_addr: HashMap<Address, Option<u64>> = unscanned_recs
                    .iter()
                    .zip(unscanned_seqs.iter())
                    .map(|(rec, &seq)| (rec.0, seq))
                    .collect();
                let (hits, newly_rejected) =
                    scan_stealth_records(&stealth_kp, &unscanned_recs, record_non_mine);
                if let Some(ref mut seen) = skip_non_mine {
                    let projected = seen.len().saturating_add(newly_rejected.len());
                    if projected > MAX_STEALTH_SEEN_CACHE {
                        let evict_count = (projected - MAX_STEALTH_SEEN_CACHE).min(seen.len());
                        let victims: Vec<Address> =
                            seen.iter().take(evict_count).copied().collect();
                        for v in victims {
                            seen.remove(&v);
                        }
                    }
                    for addr in newly_rejected.into_iter().take(MAX_STEALTH_SEEN_CACHE) {
                        seen.insert(addr);
                    }
                }
                for hit in hits {
                    if seen_matched_addrs.insert(hit.0) {
                        let seq_opt = seq_by_addr.get(&hit.0).copied().flatten();
                        matched_hits.push((seq_opt, hit));
                    }
                }
                Ok(())
            },
        )?;

        for (seq_opt, (one_time_address, utxo_amt, mut stealth_tweak, dec_memo)) in
            std::mem::take(&mut matched_hits)
        {
            if utxo_amt.is_zero() {
                xcr_sdk::zeroize_bytes(&mut stealth_tweak);
                if let Some(seq) = seq_opt {
                    pending_seqs.remove(&seq);
                }
                continue;
            }
            if !claim_matches {
                xcr_sdk::zeroize_bytes(&mut stealth_tweak);
                if let Some(seq) = seq_opt {
                    if wallet_path_opt.is_some() && explicit_from_seq.is_none() {
                        pending_seqs.insert(seq);
                    } else {
                        // Console / seed-only / explicit-cursor scan without persisted `.stealthpending`:
                        // NEVER advance the cursor past an unclaimed hit!
                        earliest_untracked_unclaimed_seq = Some(
                            earliest_untracked_unclaimed_seq.map_or(seq, |prev| prev.min(seq)),
                        );
                    }
                } else {
                    has_untracked_unclaimed_hit = true;
                }
                matched.push((one_time_address, utxo_amt, false, Amount::ZERO, dec_memo));
                continue;
            }
            let claim_bytes = stealth_kp
                .sign_claim(
                    &crate::cli_chain(),
                    &one_time_address,
                    &account_addr,
                    &stealth_tweak,
                )
                .to_bytes();
            // `C-11`: Submit unlinkable PQ-bound `ClaimStealthUtxoV3` (tag 242) without leaking
            // static `spend_pub` or raw memo-decrypting `stealth_tweak` on chain.
            let req = NodeRpcRequest::ClaimStealthUtxoV3 {
                one_time_address,
                claimant_account: account_addr,
                claimant_pubkey: account_kp.public_key(),
                claim_bytes,
            };
            xcr_sdk::zeroize_bytes(&mut stealth_tweak);
            let claim_resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
            match claim_resp {
                NodeRpcResponse::StealthClaimReceipt {
                    accepted: true,
                    claimed_amount,
                    new_account_balance,
                    ..
                } => {
                    if let Some(seq) = seq_opt {
                        pending_seqs.remove(&seq);
                    }
                    if let Some(wp) = wallet_path_opt {
                        EncryptedActivityLog::append_and_persist(
                            &cli_sidecar_path(wp, "history"),
                            master,
                            "received",
                            claimed_amount,
                            one_time_address.short_hex(),
                            dec_memo.as_deref().unwrap_or(""),
                        );
                    }
                    matched.push((
                        one_time_address,
                        claimed_amount,
                        true,
                        new_account_balance,
                        dec_memo,
                    ));
                }
                _ => {
                    if let Some(seq) = seq_opt {
                        if wallet_path_opt.is_some() && explicit_from_seq.is_none() {
                            pending_seqs.insert(seq);
                        } else {
                            earliest_untracked_unclaimed_seq = Some(
                                earliest_untracked_unclaimed_seq.map_or(seq, |prev| prev.min(seq)),
                            );
                        }
                    } else {
                        has_untracked_unclaimed_hit = true;
                    }
                    matched.push((one_time_address, utxo_amt, false, Amount::ZERO, dec_memo));
                }
            }
        }

        if let Some(wp) = wallet_path_opt
            && explicit_from_seq.is_none()
        {
            save_pending_unclaimed_seqs(wp, &account_addr, &pending_seqs)?;
        }

        if let Some(next_seq) = stream_summary.next_seq
            && !has_untracked_unclaimed_hit
            && !saw_unsequenced_zero_janus
        {
            // `C-10` & unclaimed-hit defense: Clamp cursor so it NEVER advances past any
            // unverified `janus_tag == [0u8; 16]` record OR any untracked unclaimed hit!
            let mut safe_next = earliest_unverified_janus_seq.map_or(next_seq, |s| next_seq.min(s));
            if let Some(unclaimed_seq) = earliest_untracked_unclaimed_seq {
                safe_next = safe_next.min(unclaimed_seq);
            }
            if safe_next > effective_cursor {
                if explicit_from_seq.is_none()
                    && let Some(wp) = wallet_path_opt
                {
                    save_stealth_cursor(wp, &account_addr, safe_next)?;
                }
                effective_cursor = safe_next;
            }
        }

        if !stream_summary.has_more {
            completed_without_truncation = true;
            break;
        }
        let Some(next_seq) = stream_summary.next_seq else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stealth scan reported has_more=true without a next_seq cursor",
            ));
        };
        if next_seq <= window_cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "stealth scan cursor stalled across windows (cursor={window_cursor}, next_seq={next_seq})"
                ),
            ));
        }
        window_cursor = next_seq;
    }

    if !completed_without_truncation {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "stealth scan reached MAX_STEALTH_SCAN_WINDOWS ({window_cap}) with has_more still true at seq {window_cursor}; refusing silent truncation"
            ),
        ));
    }

    Ok((total_scanned, effective_cursor, matched))
}

/// Scans unspent network stealth outputs using the wallet's `1-byte` view tag (`99.6%` fast reject)
/// and optionally sweeps/claims matching outputs into the wallet's spendable `Account`.
pub fn cli_scan_and_claim_stealth(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    claim_matches: bool,
) -> io::Result<(usize, Vec<StealthScanMatch>)> {
    let (scanned, v2) = cli_scan_and_claim_stealth_v2(wallet_path, node_addr, claim_matches)?;
    let v1 = v2
        .into_iter()
        .map(|(a, amt, ok, bal, _)| (a, amt, ok, bal))
        .collect();
    Ok((scanned, v1))
}

/// Publishes the wallet's stealth address to `node_addr`'s directory and returns its short code
/// (`xcrsid1_...`), which payers resolve and check against the address's hash.
pub fn cli_publish_stealth_address_with_seed(
    master_seed: &[u8; 32],
    node_addr: SocketAddr,
) -> io::Result<String> {
    let meta = xcr_sdk::stealth_keypair(master_seed).meta_address();
    match rpc_call(
        node_addr,
        &NodeRpcRequest::PublishStealthAddress {
            meta_bytes: meta.to_bytes(),
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::StealthAddressPublished { id } if id == meta.id() => Ok(meta.short_code()),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

/// [`cli_publish_stealth_address_with_seed`] for the wallet at `wallet_path`.
pub fn cli_publish_stealth_address(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<String> {
    let seed = load_wallet_seed_zeroizing(wallet_path)?;
    cli_publish_stealth_address_with_seed(seed.as_bytes(), node_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use xcr_crypto::derive_stealth_output_with_memo_key;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};

    #[test]
    fn stealth_since_advances_persisted_cursor_and_never_falls_back_on_timeout() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_stealth_cursor_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("alice.wallet"));
        crate::save_wallet_seed(&wallet, &xcr_sdk::new_master_seed()).unwrap();
        let alice_seed = crate::load_wallet_seed_zeroizing(&wallet).unwrap();
        let bob_meta = xcr_sdk::stealth_keypair(&[0x77; 32]).meta_address();
        let (other_out_1, _, _) =
            derive_stealth_output_with_memo_key(&bob_meta, &[0x11; 32]).unwrap();
        let (other_out_2, _, _) =
            derive_stealth_output_with_memo_key(&bob_meta, &[0x22; 32]).unwrap();

        let records = [
            (
                other_out_1.one_time_address,
                Amount::from_credits(1).unwrap(),
                other_out_1.ephemeral_pub,
                other_out_1.view_tag,
                Vec::new(),
                other_out_1.kem_ciphertext.clone(),
                other_out_1.janus_tag,
                other_out_1.out_ciphertext.clone(),
            ),
            (
                other_out_2.one_time_address,
                Amount::from_credits(2).unwrap(),
                other_out_2.ephemeral_pub,
                other_out_2.view_tag,
                Vec::new(),
                other_out_2.kem_ciphertext.clone(),
                other_out_2.janus_tag,
                other_out_2.out_ciphertext.clone(),
            ),
        ];

        let mut ep = DatagramEndpoint::bind_loopback(0xc301, Duration::from_millis(100)).unwrap();
        let server_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let seen_from_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
        let st = Arc::clone(&stop);
        let sfs = Arc::clone(&seen_from_seqs);
        let srv = std::thread::spawn(move || {
            while !st.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } => {
                        sfs.lock().unwrap().push(since_seq);
                        let start = (since_seq as usize).min(records.len());
                        let headers: Vec<CompactStealthHeaderWire> = records[start..]
                            .iter()
                            .enumerate()
                            .map(|(off, rec)| CompactStealthHeaderWire {
                                seq: (start + off) as u64,
                                view_tag: rec.3,
                                pq_view_tag: rec.3,
                                epoch_hint: 10,
                                short_digest: [rec.0.0[0], rec.0.0[1]],
                            })
                            .collect();
                        NodeRpcResponse::StealthHeadersSince {
                            headers,
                            next_seq: records.len() as u64,
                            total_seq: records.len() as u64,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        let out = seqs
                            .into_iter()
                            .filter_map(|s| records.get(s as usize).cloned().map(|r| (s, r)))
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records: out }
                    }
                    other => panic!("unexpected fallback RPC on modern peer: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let (scanned1, matches1) =
            cli_scan_and_claim_stealth_v2(&wallet, server_addr, true).unwrap();
        assert_eq!(scanned1, 2);
        assert!(matches1.is_empty());
        assert!(xcr_sdk::owner_only::is_owner_only(&stealth_cursor_path(
            &wallet
        )));
        // Second scan resumes from persisted cursor `2`, scanning 0 already-seen outputs!
        let (scanned2, matches2) =
            cli_scan_and_claim_stealth_v2(&wallet, server_addr, true).unwrap();
        assert_eq!(scanned2, 0);
        assert!(matches2.is_empty());
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let mut distinct_from_seqs = seen_from_seqs.lock().unwrap().clone();
        distinct_from_seqs.dedup();
        assert_eq!(distinct_from_seqs, vec![0u64, 2u64]);

        // Timeout test: silent peer MUST NOT trigger GetStealthOutputsSince / V3 / V2 / V1 storm!
        let mut silent =
            DatagramEndpoint::bind_loopback(0xc302, Duration::from_millis(50)).unwrap();
        let silent_addr = silent.local_addr();
        let saw_legacy = Arc::new(AtomicUsize::new(0));
        let sl = Arc::clone(&saw_legacy);
        let stop2 = Arc::new(AtomicBool::new(false));
        let st2 = Arc::clone(&stop2);
        let silent_srv = std::thread::spawn(move || {
            while !st2.load(Ordering::Relaxed) {
                if let Ok((_, pkt)) = silent.recv_packet()
                    && let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload)
                    && !matches!(req, NodeRpcRequest::GetStealthHeadersSince { .. })
                {
                    sl.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        let err =
            fetch_stealth_outputs_from_seq(silent_addr, 0, Duration::from_millis(250)).unwrap_err();
        stop2.store(true, Ordering::Relaxed);
        silent_srv.join().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            saw_legacy.load(Ordering::Relaxed),
            0,
            "timeout must NEVER fall back to legacy stealth listing RPCs"
        );

        let _ = alice_seed;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_stealth_headers_stream_filters_view_tags_rejects_lagging_peer_and_tracks_unclaimed()
    {
        let dir = std::env::temp_dir().join(format!(
            "xcr_stealth_compact_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("alice.wallet"));
        let seed = xcr_sdk::new_master_seed();
        crate::save_wallet_seed(&wallet, &seed).unwrap();
        let net_seed = crate::wallet_file::load_wallet_seed_zeroizing(&wallet).unwrap();
        let alice_meta = xcr_sdk::stealth_keypair(net_seed.as_bytes()).meta_address();
        let bob_meta = xcr_sdk::stealth_keypair(&[0x66; 32]).meta_address();

        let (alice_out, _, _) =
            derive_stealth_output_with_memo_key(&alice_meta, &[0x44; 32]).unwrap();
        let (bob_out, _, _) = derive_stealth_output_with_memo_key(&bob_meta, &[0x55; 32]).unwrap();

        let target_vt = alice_out.view_tag;
        let other_vt = target_vt.wrapping_add(1);
        let mut records = Vec::new();
        let mut headers = Vec::new();
        for seq in 0..20u64 {
            if seq == 13 {
                headers.push(CompactStealthHeaderWire {
                    seq,
                    view_tag: target_vt,
                    pq_view_tag: target_vt,
                    epoch_hint: 500,
                    short_digest: [
                        alice_out.one_time_address.0[0],
                        alice_out.one_time_address.0[1],
                    ],
                });
                records.push((
                    alice_out.one_time_address,
                    Amount::from_credits(7).unwrap(),
                    alice_out.ephemeral_pub,
                    alice_out.view_tag,
                    Vec::new(),
                    alice_out.kem_ciphertext.clone(),
                    alice_out.janus_tag,
                    alice_out.out_ciphertext.clone(),
                ));
            } else {
                headers.push(CompactStealthHeaderWire {
                    seq,
                    view_tag: other_vt,
                    pq_view_tag: other_vt,
                    epoch_hint: if seq < 5 { 10 } else { 500 },
                    short_digest: [bob_out.one_time_address.0[0], bob_out.one_time_address.0[1]],
                });
                records.push((
                    bob_out.one_time_address,
                    Amount::from_credits(1).unwrap(),
                    bob_out.ephemeral_pub,
                    bob_out.view_tag,
                    Vec::new(),
                    bob_out.kem_ciphertext.clone(),
                    bob_out.janus_tag,
                    bob_out.out_ciphertext.clone(),
                ));
            }
        }

        let fetched_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
        let claimed = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let mut ep = DatagramEndpoint::bind_loopback(0xc303, Duration::from_millis(100)).unwrap();
        let server_addr = ep.local_addr();
        let fs_bg = Arc::clone(&fetched_seqs);
        let cl_bg = Arc::clone(&claimed);
        let st_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !st_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStealthHeadersSince {
                        since_seq, limit, ..
                    } => {
                        let start = (since_seq as usize).min(headers.len());
                        let end = (start + (limit as usize).min(4)).min(headers.len());
                        NodeRpcResponse::StealthHeadersSince {
                            headers: headers[start..end].to_vec(),
                            next_seq: end as u64,
                            total_seq: headers.len() as u64,
                            has_more: end < headers.len(),
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        fs_bg.lock().unwrap().extend_from_slice(&seqs);
                        let recs = seqs
                            .into_iter()
                            .filter_map(|s| {
                                if s == 13 && cl_bg.load(Ordering::Relaxed) {
                                    None
                                } else {
                                    records.get(s as usize).cloned().map(|r| (s, r))
                                }
                            })
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records: recs }
                    }
                    NodeRpcRequest::ClaimStealthUtxoV3 { .. } => {
                        cl_bg.store(true, Ordering::Relaxed);
                        NodeRpcResponse::StealthClaimReceipt {
                            accepted: true,
                            claimed_amount: Amount::from_credits(7).unwrap(),
                            new_account_balance: Amount::from_credits(7).unwrap(),
                            fee_burned: Amount::ZERO,
                            new_state_root: xcr_primitives::Hash32::ZERO,
                            message: "claimed".into(),
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let opts = StealthScanOptions {
            birthday_epoch: Some(100),
            view_tag_filter: Some(target_vt),
            pq_view_tag_filter: Some(target_vt),
            max_headers_per_page: 4,
        };
        // 1. Scan-only (`claim_matches == false`) fetches ONLY seq 13 (NOT all 20!) and advances
        //    cursor to 20 while recording seq 13 in `.stealthpending` (`[S5-E3]`, `[S5-H6]`).
        let (scanned, hits) =
            cli_scan_and_claim_stealth_v2_with_options(&wallet, server_addr, false, &opts).unwrap();
        assert_eq!(scanned, 1);
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].2);
        assert_eq!(*fetched_seqs.lock().unwrap(), vec![13u64]);

        // 2. Subsequent claim run (`claim_matches == true`) starts at cursor 20 (0 old pages
        //    re-fetched!), re-checks pending seq 13, claims it, and clears `.stealthpending`.
        let (scanned2, hits2) =
            cli_scan_and_claim_stealth_v2_with_options(&wallet, server_addr, true, &opts).unwrap();
        assert_eq!(scanned2, 0);
        assert_eq!(hits2.len(), 1);
        assert!(hits2[0].2);
        assert!(!stealth_pending_path(&wallet).exists());

        // 3. Lagging peer (`total_seq < cursor`) MUST fail closed instead of resetting cursor = 0!
        let lag_err = stream_stealth_outputs_since(
            server_addr,
            999,
            &opts,
            Duration::from_millis(500),
            |_| Ok(()),
        )
        .unwrap_err();
        assert_eq!(lag_err.kind(), io::ErrorKind::InvalidData);
        assert!(lag_err.to_string().contains("lags behind"));

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        // 4. Stealth V4 round-trip (`ML-KEM-1024 + SLH-DSA-256s` spend root).
        let (meta_v4, uri_v4) = cli_stealth_address_v4(&wallet).unwrap();
        assert_eq!(parse_stealth_v4_uri(&uri_v4), Some(meta_v4));
        let (out_v4, _, _) = derive_stealth_payment_v4_for_uri(&uri_v4, None).unwrap();
        let kp_v4 = xcr_sdk::stealth_keypair_v4(net_seed.as_bytes());
        assert!(scan_stealth_output_v4(&kp_v4, &out_v4).is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_stealth_seen_cache_evicts_fifo_instead_of_clearing_all() {
        let mut cache = BoundedStealthSeenCache::with_capacity(3);
        let a1 = Address::from_bytes([1; 32]);
        let a2 = Address::from_bytes([2; 32]);
        let a3 = Address::from_bytes([3; 32]);
        let a4 = Address::from_bytes([4; 32]);
        cache.insert(a1);
        cache.insert(a2);
        cache.insert(a3);
        assert_eq!(cache.len(), 3);
        cache.insert(a4);
        assert_eq!(cache.len(), 3);
        assert!(!cache.contains(&a1));
        assert!(cache.contains(&a2));
        assert!(cache.contains(&a3));
        assert!(cache.contains(&a4));
    }

    #[test]
    fn stealth_v3_claim_uses_tag_242_and_zero_janus_tag_never_advances_cursor() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use xcr_crypto::derive_stealth_output_with_memo_key;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let seed = [0x6c; 32];
        let skp = xcr_sdk::stealth_keypair(&seed);
        let (good_out, _tweak, _mk) =
            derive_stealth_output_with_memo_key(&skp.meta_address(), &[0x29; 32]).unwrap();
        assert_ne!(good_out.janus_tag, [0u8; 16]);

        let rec0 = (
            good_out.one_time_address,
            Amount::from_credits(3).unwrap(),
            good_out.ephemeral_pub,
            good_out.view_tag,
            Vec::new(),
            good_out.kem_ciphertext.clone(),
            good_out.janus_tag,
            good_out.out_ciphertext.clone(),
        );
        let rec1_zero_janus = (
            Address::from_bytes([0xee; 32]),
            Amount::from_credits(1).unwrap(),
            [0x11; 32],
            good_out.view_tag,
            Vec::new(),
            vec![0x22; xcr_crypto::STEALTH_KEM_CT_BYTES],
            [0u8; 16],
            Vec::new(),
        );
        let headers = [
            xcr_p2p::rpc::CompactStealthHeaderWire {
                seq: 0,
                view_tag: good_out.view_tag,
                pq_view_tag: good_out.view_tag,
                epoch_hint: 1,
                short_digest: [
                    good_out.one_time_address.0[0],
                    good_out.one_time_address.0[1],
                ],
            },
            xcr_p2p::rpc::CompactStealthHeaderWire {
                seq: 1,
                view_tag: good_out.view_tag,
                pq_view_tag: good_out.view_tag,
                epoch_hint: 1,
                short_digest: [0xee, 0xee],
            },
        ];
        let rec1_check = rec1_zero_janus.clone();
        let records = [rec0, rec1_zero_janus];

        let mut ep = DatagramEndpoint::bind_loopback(0xc711, Duration::from_millis(100)).unwrap();
        let server_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let saw_v3_claim = Arc::new(AtomicUsize::new(0));
        let saw_v3_bg = Arc::clone(&saw_v3_claim);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } => {
                        let start = (since_seq as usize).min(headers.len());
                        NodeRpcResponse::StealthHeadersSince {
                            headers: headers[start..].to_vec(),
                            next_seq: headers.len() as u64,
                            total_seq: headers.len() as u64,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        let recs = seqs
                            .into_iter()
                            .filter_map(|s| records.get(s as usize).cloned().map(|r| (s, r)))
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records: recs }
                    }
                    NodeRpcRequest::ClaimStealthUtxoV3 {
                        one_time_address,
                        claim_bytes,
                        ..
                    } => {
                        assert_eq!(one_time_address, good_out.one_time_address);
                        assert!(!claim_bytes.is_empty());
                        saw_v3_bg.fetch_add(1, Ordering::Relaxed);
                        NodeRpcResponse::StealthClaimReceipt {
                            accepted: true,
                            claimed_amount: Amount::from_credits(3).unwrap(),
                            new_account_balance: Amount::from_credits(3).unwrap(),
                            fee_burned: Amount::ZERO,
                            new_state_root: xcr_primitives::Hash32::ZERO,
                            message: "claimed v3".into(),
                        }
                    }
                    other => panic!("unexpected RPC (must use ClaimStealthUtxoV3): {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let mut session = crate::vault_session::WalletSession::from_network_seed(
            seed,
            crate::cli_network(),
            None,
            xcr_sdk::SlotRole::Alone,
        );
        let (scanned, next_seq, hits) = session
            .stealth_engine()
            .scan_and_claim(server_addr, true, &StealthScanOptions::default())
            .unwrap();
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        assert_eq!(scanned, 2);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].2, "V3 stealth claim must succeed");
        assert_eq!(saw_v3_claim.load(Ordering::Relaxed), 1);
        let acct = xcr_sdk::account_keypair(&seed).address();
        let zero_janus_addr = Address::from_bytes([0xee; 32]);
        assert_eq!(
            next_seq, 1,
            "stealth_cursor MUST NOT advance past seq 1 with janus_tag == [0; 16] (C-10)"
        );
        assert_eq!(
            session.load_stealth_cursor(server_addr),
            1,
            "per-session stealth cursor MUST NOT advance past zero-Janus seq 1 (C-10)"
        );
        // Verify seed-only scan also never caches zero-Janus record in negative skip cache.
        let mut seen = HashSet::new();
        let (_, rejected) = scan_stealth_slice(&skp, &[rec1_check], true);
        for a in rejected {
            seen.insert(a);
        }
        assert!(
            !seen.contains(&zero_janus_addr),
            "zero-Janus fallback record must NEVER enter negative skip cache (C-10)"
        );
        let encoded = xcr_crypto::custody_codecs::encode_stealth_cursor(&acct, 1);
        assert_eq!(
            xcr_crypto::custody_codecs::decode_stealth_cursor(&encoded, &acct),
            Some(1)
        );
        assert_eq!(
            xcr_crypto::custody_codecs::decode_stealth_cursor(
                &encoded,
                &Address::from_bytes([0xaa; 32])
            ),
            None
        );
    }

    #[test]
    fn console_stealth_scan_never_advances_past_unclaimed_hit_and_enforces_page_cap() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_crypto::derive_stealth_output_with_memo_key;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let seed = [0x8d; 32];
        let skp = xcr_sdk::stealth_keypair(&seed);
        let other_meta = xcr_sdk::stealth_keypair(&[0x9e; 32]).meta_address();
        let (other0, _, _) = derive_stealth_output_with_memo_key(&other_meta, &[0x11; 32]).unwrap();
        let (mine1, _, _) =
            derive_stealth_output_with_memo_key(&skp.meta_address(), &[0x22; 32]).unwrap();
        let (other2, _, _) = derive_stealth_output_with_memo_key(&other_meta, &[0x33; 32]).unwrap();

        let mk_rec = |o: &StealthOutput, amt: u128| {
            (
                o.one_time_address,
                Amount::from_credits(amt).unwrap(),
                o.ephemeral_pub,
                o.view_tag,
                Vec::new(),
                o.kem_ciphertext.clone(),
                o.janus_tag,
                o.out_ciphertext.clone(),
            )
        };
        let records = [mk_rec(&other0, 1), mk_rec(&mine1, 9), mk_rec(&other2, 1)];
        let headers: Vec<CompactStealthHeaderWire> = records
            .iter()
            .enumerate()
            .map(|(i, r)| CompactStealthHeaderWire {
                seq: i as u64,
                view_tag: r.3,
                pq_view_tag: r.3,
                epoch_hint: 5,
                short_digest: [r.0.0[0], r.0.0[1]],
            })
            .collect();

        // 1. Seed-only scan (`claim_matches == false`) finds hit at seq 1: cursor MUST clamp to 1,
        //    NEVER advancing past seq 1 to 3!
        let mut ep = DatagramEndpoint::bind_loopback(0xc721, Duration::from_millis(100)).unwrap();
        let server_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } => {
                        let start = (since_seq as usize).min(headers.len());
                        NodeRpcResponse::StealthHeadersSince {
                            headers: headers[start..].to_vec(),
                            next_seq: headers.len() as u64,
                            total_seq: headers.len() as u64,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        let recs = seqs
                            .into_iter()
                            .filter_map(|s| records.get(s as usize).cloned().map(|r| (s, r)))
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records: recs }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let (scanned, next_seq, hits) =
            cli_scan_and_claim_stealth_v2_since(&seed, server_addr, 0, false).unwrap();
        assert_eq!(scanned, 3);
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].2);
        assert_eq!(
            next_seq, 1,
            "claim_matches == false MUST NOT advance cursor past unclaimed hit at seq 1"
        );

        let mut session = crate::vault_session::WalletSession::from_network_seed(
            seed,
            crate::cli_network(),
            None,
            xcr_sdk::SlotRole::Alone,
        );
        let (_, sess_next, sess_hits) = session
            .stealth_engine()
            .scan_and_claim(server_addr, false, &StealthScanOptions::default())
            .unwrap();
        assert_eq!(sess_hits.len(), 1);
        assert_eq!(sess_next, 1);
        assert_eq!(session.load_stealth_cursor(server_addr), 1);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        // 2. Peer returning `has_more = true` past `max_pages` MUST stop strictly at `max_pages`
        //    (preventing infinite pagination DoS) AND return `Ok(summary)` with `has_more = true`
        //    and persisted progress `next_seq = Some(3)` (`S4-10`), while a stalled peer
        //    (`next_seq <= since_seq`) MUST fail closed immediately with `InvalidData`!
        let mut evil_ep =
            DatagramEndpoint::bind_loopback(0xc722, Duration::from_millis(100)).unwrap();
        let evil_addr = evil_ep.local_addr();
        let stop2 = Arc::new(AtomicBool::new(false));
        let stop2_bg = Arc::clone(&stop2);
        let evil_srv = std::thread::spawn(move || {
            while !stop2_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = evil_ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                if let NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } = req {
                    let resp = NodeRpcResponse::StealthHeadersSince {
                        headers: Vec::new(),
                        next_seq: since_seq.saturating_add(1),
                        total_seq: u64::MAX,
                        has_more: true,
                    };
                    let _ =
                        evil_ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                }
            }
        });
        let summary = stream_stealth_outputs_since_with_page_cap(
            evil_addr,
            0,
            &StealthScanOptions::default(),
            3,
            Duration::from_millis(500),
            |_| Ok(()),
        )
        .unwrap();
        stop2.store(true, Ordering::Relaxed);
        evil_srv.join().unwrap();
        assert!(summary.has_more);
        assert_eq!(summary.next_seq, Some(3));

        // Stalled peer returning `next_seq == since_seq` with `has_more = true` still fails closed.
        let mut stalled_ep =
            DatagramEndpoint::bind_loopback(0xc723, Duration::from_millis(100)).unwrap();
        let stalled_addr = stalled_ep.local_addr();
        let stop3 = Arc::new(AtomicBool::new(false));
        let stop3_bg = Arc::clone(&stop3);
        let stalled_srv = std::thread::spawn(move || {
            while !stop3_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = stalled_ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                if let NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } = req {
                    let resp = NodeRpcResponse::StealthHeadersSince {
                        headers: Vec::new(),
                        next_seq: since_seq,
                        total_seq: u64::MAX,
                        has_more: true,
                    };
                    let _ = stalled_ep.send_1rtt_raw(
                        src,
                        ChannelTag::ClientRpcResponse,
                        &resp.encode(),
                    );
                }
            }
        });
        let err = stream_stealth_outputs_since_with_page_cap(
            stalled_addr,
            0,
            &StealthScanOptions::default(),
            3,
            Duration::from_millis(500),
            |_| Ok(()),
        )
        .unwrap_err();
        stop3.store(true, Ordering::Relaxed);
        stalled_srv.join().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("did not advance"));
    }

    #[test]
    fn rb2_l05_empty_stealth_announcements_by_seq_never_prunes_stealthpending() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_rb2_l05_pending_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("stealth.wallet");
        let master = xcr_sdk::new_master_seed();
        let wf = WalletFile::new(&wallet_path);
        crate::save_wallet_seed(&wf, &master).unwrap();
        let net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(&master, crate::cli_network());
        let acct = xcr_sdk::account_keypair(net_seed.as_bytes()).address();

        // Seed cursor=20 and two pending unclaimed stealth sequences {5, 11}.
        save_stealth_cursor(&wallet_path, &acct, 20).unwrap();
        let mut initial_pending = BTreeSet::new();
        initial_pending.insert(5);
        initial_pending.insert(11);
        save_pending_unclaimed_seqs(&wallet_path, &acct, &initial_pending).unwrap();

        // Mock node returns EMPTY `StealthAnnouncementsBySeq { records: [] }` even though
        // `StealthHeadersSince` claims `next_seq = 20, total_seq = 20` (items exist!).
        let mut ep = DatagramEndpoint::bind_loopback(0xc725, Duration::from_millis(80)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { .. } => {
                        NodeRpcResponse::StealthAnnouncementsBySeq {
                            records: Vec::new(),
                        }
                    }
                    NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } => {
                        NodeRpcResponse::StealthHeadersSince {
                            headers: Vec::new(),
                            next_seq: since_seq.max(20),
                            total_seq: 20,
                            has_more: false,
                        }
                    }
                    _ => continue,
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. Legacy `scan_and_claim_stealth_v2_inner` MUST preserve {5, 11}!
        let _ = scan_and_claim_stealth_v2_inner(
            net_seed.as_bytes(),
            Some(&wallet_path),
            node_addr,
            None,
            false,
            None,
            &StealthScanOptions::default(),
        )
        .unwrap();
        assert_eq!(
            load_pending_unclaimed_seqs(&wallet_path, &acct),
            vec![5, 11],
            "RB2-L05: empty StealthAnnouncementsBySeq must NEVER prune .stealthpending"
        );

        // 2. `StealthSyncEngine::scan_and_claim` MUST also preserve {5, 11}!
        let vault = crate::vault_session::WalletVault::new(wf, crate::cli_network());
        let mut session = vault.unlock().unwrap();
        let _ = session
            .stealth_engine()
            .scan_and_claim(node_addr, false, &StealthScanOptions::default())
            .unwrap();
        assert_eq!(
            session.load_stealth_pending_seqs(),
            vec![5, 11],
            "RB2-L05: StealthSyncEngine must NEVER prune .stealthpending on empty recheck"
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn md17_multi_window_has_more_scan_reaches_late_outputs_and_fails_closed_at_window_cap() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_md17_multiwindow_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("alice.wallet");
        let wf = WalletFile::new(&wallet_path);
        let master = [0x6Bu8; 32];
        crate::save_wallet_seed(&wf, &master).unwrap();
        let net_seed = crate::load_wallet_seed_zeroizing(&wf).unwrap();
        let alice_stealth = xcr_sdk::stealth_keypair(net_seed.as_bytes());
        let alice_meta = alice_stealth.meta_address();

        // Construct 3 stealth outputs at seq 0, 1, 2 where ONLY seq 2 belongs to Alice!
        let decoy_meta = xcr_sdk::stealth_keypair(&[0x7Cu8; 32]).meta_address();
        let (out0, _, _) = derive_stealth_output_with_memo_key(&decoy_meta, &[0x11; 32]).unwrap();
        let (out1, _, _) = derive_stealth_output_with_memo_key(&decoy_meta, &[0x22; 32]).unwrap();
        let (out2, _, _) = derive_stealth_output_with_memo_key(&alice_meta, &[0x33; 32]).unwrap();
        let recs: Vec<(u64, StealthOutputRecordV3)> = vec![
            (
                0,
                (
                    out0.one_time_address,
                    Amount::from_credits(1).unwrap(),
                    out0.ephemeral_pub,
                    out0.view_tag,
                    Vec::new(),
                    out0.kem_ciphertext.clone(),
                    out0.janus_tag,
                    out0.out_ciphertext.clone(),
                ),
            ),
            (
                1,
                (
                    out1.one_time_address,
                    Amount::from_credits(2).unwrap(),
                    out1.ephemeral_pub,
                    out1.view_tag,
                    Vec::new(),
                    out1.kem_ciphertext.clone(),
                    out1.janus_tag,
                    out1.out_ciphertext.clone(),
                ),
            ),
            (
                2,
                (
                    out2.one_time_address,
                    Amount::from_credits(9).unwrap(),
                    out2.ephemeral_pub,
                    out2.view_tag,
                    Vec::new(),
                    out2.kem_ciphertext.clone(),
                    out2.janus_tag,
                    out2.out_ciphertext.clone(),
                ),
            ),
        ];

        // Mock node serves 1 header per page (`has_more = true` for seq 0 and seq 1, `false` at seq 2).
        let recs_srv = recs.clone();
        let mut ep = DatagramEndpoint::bind_loopback(0xc726, Duration::from_millis(80)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } => {
                        let idx = since_seq as usize;
                        if idx < recs_srv.len() {
                            let (seq, rec) = &recs_srv[idx];
                            let hdr = CompactStealthHeaderWire {
                                seq: *seq,
                                view_tag: rec.3,
                                pq_view_tag: rec.3,
                                epoch_hint: 1,
                                short_digest: [rec.0.0[0], rec.0.0[1]],
                            };
                            let next = seq + 1;
                            NodeRpcResponse::StealthHeadersSince {
                                headers: vec![hdr],
                                next_seq: next,
                                total_seq: recs_srv.len() as u64,
                                has_more: (next as usize) < recs_srv.len(),
                            }
                        } else {
                            NodeRpcResponse::StealthHeadersSince {
                                headers: Vec::new(),
                                next_seq: recs_srv.len() as u64,
                                total_seq: recs_srv.len() as u64,
                                has_more: false,
                            }
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        let found: Vec<(u64, StealthOutputRecordV3)> = seqs
                            .into_iter()
                            .filter_map(|s| recs_srv.iter().find(|(k, _)| *k == s).cloned())
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records: found }
                    }
                    _ => continue,
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. With `max_pages_per_window = 1` and `max_windows = 2`, hitting the cap MUST fail
        //    closed with `InvalidData` instead of silently truncating seq 2!
        let cap_err = stream_stealth_outputs_since_all_windows_with_caps(
            node_addr,
            0,
            &StealthScanOptions::default(),
            1,
            2,
            Duration::from_millis(800),
            |_| Ok(()),
        )
        .expect_err("hitting max_windows with has_more=true MUST fail closed (MD-17)");
        assert_eq!(cap_err.kind(), io::ErrorKind::InvalidData);
        assert!(cap_err.to_string().contains("MAX_STEALTH_SCAN_WINDOWS"));

        // 2. With `max_pages_per_window = 1` and `max_windows = 4`, `scan_and_claim_stealth_v2_inner_with_caps`
        //    automatically continues across 3 windows and discovers Alice's late output at seq 2!
        let (scanned, next_cursor, matches) = scan_and_claim_stealth_v2_inner_with_caps(
            net_seed.as_bytes(),
            Some(&wallet_path),
            node_addr,
            None,
            false,
            None,
            &StealthScanOptions::default(),
            1,
            4,
        )
        .unwrap();
        assert_eq!(scanned, 3);
        assert_eq!(next_cursor, 3);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].0, out2.one_time_address);
        assert_eq!(matches[0].1, Amount::from_credits(9).unwrap());

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
