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

//! Private receiving: the wallet's stealth address, publishing it, and scanning for and
//! claiming payments sent to it.

use crate::wallet_file::WalletFile;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::node_rpc::rpc_call;
use xcr_crypto::{
    Keypair, StealthKeypair, StealthOutput, open_legacy_stealth_memo_v1, open_stealth_memo,
};
use xcr_p2p::{
    MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE, NodeRpcRequest, NodeRpcResponse, StealthOutputRecordV3,
    fetch_stealth_outputs_since,
};
use xcr_primitives::{Address, Amount};
use xcr_sdk::EncryptedActivityLog;

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::wallet_file::{
    cli_network, cli_sidecar_path, load_wallet_seed_with_role_zeroizing,
    load_wallet_seed_zeroizing, network_file_name,
};

/// Maximum entries retained in the stealth non-mine negative cache before FIFO eviction (`C3`).
pub const MAX_STEALTH_SEEN_CACHE: usize = 100_000;

const STEALTH_CURSOR_MAGIC: [u8; 8] = *b"XCRSCUR1";
const STEALTH_CURSOR_BYTES: usize = 8 + 32 + 8;
const MAX_STEALTH_SINCE_BATCHES: usize = 64;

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

fn load_stealth_cursor(wallet_path: &Path, account_addr: &Address) -> u64 {
    let Ok(bytes) = xcr_sdk::owner_only::read_owner_only_file(&stealth_cursor_path(wallet_path))
    else {
        return 0;
    };
    if bytes.len() != STEALTH_CURSOR_BYTES || bytes[..8] != STEALTH_CURSOR_MAGIC {
        return 0;
    }
    if &bytes[8..40] != account_addr.as_bytes() {
        return 0;
    }
    u64::from_le_bytes(bytes[40..48].try_into().expect("8 bytes"))
}

fn save_stealth_cursor(wallet_path: &Path, account_addr: &Address, next_seq: u64) {
    let mut buf = [0u8; STEALTH_CURSOR_BYTES];
    buf[..8].copy_from_slice(&STEALTH_CURSOR_MAGIC);
    buf[8..40].copy_from_slice(account_addr.as_bytes());
    buf[40..48].copy_from_slice(&next_seq.to_le_bytes());
    let _ = xcr_sdk::owner_only::write_owner_only_file(&stealth_cursor_path(wallet_path), &buf);
}

type SeedCursorMap = BTreeMap<(String, Address, SocketAddr), u64>;

static SEED_STEALTH_CURSORS: OnceLock<Mutex<SeedCursorMap>> = OnceLock::new();

fn seed_stealth_cursors() -> &'static Mutex<SeedCursorMap> {
    SEED_STEALTH_CURSORS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn load_seed_cursor(account_addr: &Address, node_addr: SocketAddr) -> u64 {
    let key = (
        network_file_name(cli_network()).to_owned(),
        *account_addr,
        node_addr,
    );
    seed_stealth_cursors()
        .lock()
        .ok()
        .and_then(|m| m.get(&key).copied())
        .unwrap_or(0)
}

fn save_seed_cursor(account_addr: &Address, node_addr: SocketAddr, next_seq: u64) {
    let key = (
        network_file_name(cli_network()).to_owned(),
        *account_addr,
        node_addr,
    );
    if let Ok(mut m) = seed_stealth_cursors().lock() {
        if m.len() >= 4_096 && !m.contains_key(&key) {
            // Bounded eviction if many ephemeral peers were scanned in one process.
            if let Some(first_key) = m.keys().next().cloned() {
                m.remove(&first_key);
            }
        }
        m.insert(key, next_seq);
    }
}

/// Exports the wallet's `Account` address and shareable `address/private:...` Stealth Meta-Address URI.
pub fn cli_stealth_address(wallet_path: &WalletFile) -> io::Result<(Address, String)> {
    let master = load_wallet_seed_zeroizing(wallet_path)?;
    let mut account_seed = xcr_sdk::account_secret(master.as_bytes());
    let account_addr = Keypair::from_seed(xcr_sdk::ACCOUNT_SCHEME, account_seed).address();
    xcr_sdk::zeroize_bytes(&mut account_seed);
    let stealth_kp = xcr_sdk::stealth_keypair(master.as_bytes());
    Ok((account_addr, stealth_kp.meta_address().to_uri()))
}

/// Tuple `(one_time_address, amount, was_claimed, updated_account_balance, decrypted_memo)` returned by `cli_scan_and_claim_stealth_v2`.
pub type StealthScanMatchV2 = (Address, Amount, bool, Amount, Option<String>);

///Tuple `(one_time_address, amount, was_claimed, updated_account_balance)` returned by `cli_scan_and_claim_stealth`.
pub type StealthScanMatch = (Address, Amount, bool, Amount);

/// Scans unspent network stealth outputs using sequence-indexed `GetStealthOutputsSince` (`C3`)
/// with a persisted monotonic cursor, decrypts any attached X25519 memo, and optionally sweeps
/// matching outputs into `Account`. When opened under a duress PIN (`SlotRole::Decoy`), never
/// writes to real wallet sidecars (`.history`, `.stealthcursor`) (`H3`).
pub fn cli_scan_and_claim_stealth_v2(
    wallet_path: &WalletFile,
    node_addr: SocketAddr,
    claim_matches: bool,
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
    )
    .map(|(scanned, _cursor, matched)| (scanned, matched))
}

/// In-memory seed variant of [`cli_scan_and_claim_stealth_v2`] using sequence-indexed cursor
/// progression (`GetStealthOutputsSince`, `C3`), bounded negative-cache eviction, and multi-core
/// `std::thread::scope` parallel ECDH scanning for cold batches (`>= 128` unscanned outputs).
pub fn cli_scan_and_claim_stealth_v2_with_seed(
    seed: &[u8; 32],
    node_addr: SocketAddr,
    claim_matches: bool,
    skip_non_mine: Option<&mut HashSet<Address>>,
) -> io::Result<(usize, Vec<StealthScanMatchV2>)> {
    scan_and_claim_stealth_v2_inner(seed, None, node_addr, None, claim_matches, skip_non_mine)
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
    scan_and_claim_stealth_v2_inner(seed, None, node_addr, Some(from_seq), claim_matches, None)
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
        } else if record_non_mine {
            rejected.push(*one_time_address);
        }
    }
    (hits, rejected)
}

/// Returns `true` ONLY when `fetch_stealth_outputs_since` failed because a legacy peer explicitly
/// rejected tag `246` (`GetStealthOutputsSince`). Network timeouts (`TimedOut`/`WouldBlock`) and
/// cursor/filter violations return `false` so we never trigger timeout fallback storms (`C3`).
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

/// Fetches unclaimed stealth outputs chronologically starting from `from_seq` via
/// [`fetch_stealth_outputs_since`] (`tag 246/149`), returning `(outputs, Some(next_seq))`.
///
/// Falls back to legacy `fetch_all_stealth_outputs_v3` ONLY if the server returns an explicit
/// unsupported/unknown-request error (NEVER on network timeouts, eliminating 3× load
/// amplification, `C3`).
pub(crate) fn fetch_stealth_outputs_from_seq(
    node_addr: SocketAddr,
    from_seq: u64,
    timeout: Duration,
) -> io::Result<(Vec<StealthOutputRecordV3>, Option<u64>)> {
    let mut cursor = from_seq;
    let mut all = Vec::new();
    let mut reset_once = false;

    for batch in 0..MAX_STEALTH_SINCE_BATCHES {
        let res = match fetch_stealth_outputs_since(
            node_addr,
            cursor,
            None,
            MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE as u16,
            timeout,
        ) {
            Ok(r) => r,
            Err(e) if batch == 0 && !reset_once && is_explicit_unsupported_stealth_since(&e) => {
                let legacy = fetch_stealth_outputs_legacy_fallback(node_addr, timeout)?;
                return Ok((legacy, None));
            }
            Err(e) => return Err(e),
        };
        if batch == 0 && !reset_once && cursor > 0 && res.total_seq < cursor {
            // Peer sequence space is shorter than our cached cursor (e.g. peer switched or
            // local devnet restarted): rescan once from sequence 0.
            cursor = 0;
            reset_once = true;
            continue;
        }
        let next = res.next_seq;
        all.extend(res.outputs);
        if !res.has_more {
            return Ok((all, Some(next)));
        }
        if next <= cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "StealthOutputsSince cursor did not advance across batches",
            ));
        }
        cursor = next;
    }

    Ok((all, Some(cursor)))
}

/// Every unclaimed stealth output `node_addr` knows via chronological `GetStealthOutputsSince`
/// (or explicit-unsupported legacy fallback, NEVER falling back on timeout, `C3`).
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
                let (part_hits, part_rej) = h.join().unwrap();
                all_hits.extend(part_hits);
                all_rej.extend(part_rej);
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
    let outputs = fetch_stealth_outputs(node_addr)?;
    let (hits, _) = scan_stealth_records(stealth_kp, &outputs, false);
    Ok(hits)
}

pub(crate) fn scan_and_claim_stealth_v2_inner(
    master: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    node_addr: SocketAddr,
    explicit_from_seq: Option<u64>,
    claim_matches: bool,
    mut skip_non_mine: Option<&mut HashSet<Address>>,
) -> io::Result<(usize, u64, Vec<StealthScanMatchV2>)> {
    let account_kp = xcr_sdk::account_keypair(master);
    let account_addr = account_kp.address();

    let stealth_kp = xcr_sdk::stealth_keypair(master);

    let start_seq = match explicit_from_seq {
        Some(seq) => seq,
        None => match wallet_path_opt {
            Some(wp) => load_stealth_cursor(wp, &account_addr),
            None => load_seed_cursor(&account_addr, node_addr),
        },
    };

    let (outputs, next_seq_opt) =
        fetch_stealth_outputs_from_seq(node_addr, start_seq, Duration::from_millis(2_500))?;

    let total_scanned = outputs.len();
    let record_non_mine = skip_non_mine.is_some();
    let unscanned: Vec<StealthOutputRecordV3> = match skip_non_mine.as_deref() {
        Some(seen) => outputs
            .into_iter()
            .filter(|(addr, ..)| !seen.contains(addr))
            .collect(),
        None => outputs,
    };

    let (hits, newly_rejected) = scan_stealth_records(&stealth_kp, &unscanned, record_non_mine);

    if let Some(ref mut seen) = skip_non_mine {
        // Bounded incremental eviction instead of cyclic full-cache `seen.clear()` (`C3`).
        let projected = seen.len().saturating_add(newly_rejected.len());
        if projected > MAX_STEALTH_SEEN_CACHE {
            let evict_count = (projected - MAX_STEALTH_SEEN_CACHE).min(seen.len());
            let victims: Vec<Address> = seen.iter().take(evict_count).copied().collect();
            for v in victims {
                seen.remove(&v);
            }
        }
        for addr in newly_rejected.into_iter().take(MAX_STEALTH_SEEN_CACHE) {
            seen.insert(addr);
        }
    }

    let mut matched = Vec::with_capacity(hits.len());
    let mut has_unclaimed_own_hit = false;
    for (one_time_address, utxo_amt, mut stealth_tweak, dec_memo) in hits {
        if !claim_matches {
            xcr_sdk::zeroize_bytes(&mut stealth_tweak);
            has_unclaimed_own_hit = true;
            matched.push((one_time_address, utxo_amt, false, Amount::ZERO, dec_memo));
            continue;
        }
        let sig64 = stealth_kp
            .sign_claim(
                &crate::cli_chain(),
                &one_time_address,
                &account_addr,
                &stealth_tweak,
            )
            .to_bytes();
        let req = NodeRpcRequest::ClaimStealthUtxo {
            one_time_address,
            claimant_account: account_addr,
            claimant_pubkey: account_kp.public_key(),
            spend_pub: stealth_kp.meta_address().spend_pub,
            stealth_tweak,
            claim_signature: sig64,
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
                has_unclaimed_own_hit = true;
                matched.push((one_time_address, utxo_amt, false, Amount::ZERO, dec_memo));
            }
        }
    }

    let effective_cursor = match next_seq_opt {
        Some(next_seq) if !has_unclaimed_own_hit => {
            if explicit_from_seq.is_none() {
                if let Some(wp) = wallet_path_opt {
                    save_stealth_cursor(wp, &account_addr, next_seq);
                } else {
                    save_seed_cursor(&account_addr, node_addr, next_seq);
                }
            }
            next_seq
        }
        _ => start_seq,
    };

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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
        std::fs::create_dir_all(&dir).unwrap();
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
                match req {
                    NodeRpcRequest::GetStealthOutputsSince { from_seq, .. } => {
                        sfs.lock().unwrap().push(from_seq);
                        let start = (from_seq as usize).min(records.len());
                        let resp = NodeRpcResponse::StealthOutputsSince {
                            outputs: records[start..].to_vec(),
                            next_seq: records.len() as u64,
                            total_seq: records.len() as u64,
                            has_more: false,
                        };
                        let _ =
                            ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
                    }
                    other => panic!("unexpected fallback RPC on modern peer: {other:?}"),
                }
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
        assert_eq!(*seen_from_seqs.lock().unwrap(), vec![0u64, 2u64]);

        // Timeout test: silent peer MUST NOT trigger V3 -> V2 -> V1 fallback storm!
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
                    && !matches!(req, NodeRpcRequest::GetStealthOutputsSince { .. })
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
            "timeout must NEVER fall back to legacy GetStealthOutputsV3/V2/V1"
        );

        let _ = alice_seed;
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
}
