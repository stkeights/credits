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

//! Deep Module 4: [`SettlementCoordinator`] — owns unified [`xcr_ledger_executor::LedgerExecutor`],
//! [`xcr_consensus::CommitRevealOrderPool`], FastPay voting/commit tracking, shielded-pool spend
//! books, contract operation staging, and real RNS-BFV Oblivious Message Retrieval (`C-C10`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use xcr_consensus::{CommitRevealOrderPool, VerifiedVoteCache};
use xcr_crypto::omr::{
    BfvParams, CANONICAL_MODULI_50, DetectionKey, OMR_TAG_BYTES, OMR_TAG_EPHEMERAL_PK_BYTES,
    OMR_TAG_KEM_CT_BYTES, OmrClue, OmrItem, OmrParams, OmrPayloadTag, detect_and_compress,
};
use xcr_ledger_executor::LedgerExecutor;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_wal_store::PersistentLedger;

use super::MAX_OMR_HINTS;
use super::commits::CommitTracker;
use super::contract_ops::ContractOps;
use super::payment_guards::PaymentGuards;
use super::payment_verify::{BulletproofVerifierPool, PendingQuorumRequest};
use super::pool_spend_handlers::{PendingPoolSpend, PendingPoolVerify, PoolStarkVerifierPool};
use super::pool_spends::PoolSpendBook;
use super::vote_batch_signer::QueuedVote;

/// Compact wire-friendly RNS-BFV OMR parameter profile whose serialized [`DetectionKey`] (~30.8
/// KiB) fits inside UDP `SubmitOmrHint` (`MAX_OMR_CLUE_KEY_BYTES = 65_536`) while exercising full
/// RNS-BFV homomorphic PVW range detection and sparse bucket compression (`C-C10`).
pub(super) const NODE_WIRE_OMR_PARAMS: OmrParams = OmrParams {
    bfv: BfvParams {
        n: 16,
        t: 101,
        moduli: &[
            CANONICAL_MODULI_50[0],
            CANONICAL_MODULI_50[1],
            CANONICAL_MODULI_50[2],
            CANONICAL_MODULI_50[3],
        ],
        eta: 2,
    },
    pvw_n: 8,
    pvw_m: 8,
    pvw_ell: 4,
    r_max: 9,
    pvw_eta: 1,
    pvw_e2_eta: 1,
    pvw_r_weight: 0,
};

/// Embedded OMR item envelope magic carried inside shielded-pool note payloads (`b"XOMI"`).
pub(super) const POOL_NOTE_OMR_ITEM_MAGIC: [u8; 4] = *b"XOMI";
/// Maximum shielded-pool OMR items indexed in RAM for oblivious scanning.
const MAX_INDEXED_OMR_ITEMS: usize = 4_096;
/// Maximum `SubmitOmrHint` registrations accepted per non-loopback IP per 60 seconds (`RB3-HIGH-04`).
pub(super) const MAX_OMR_HINTS_PER_IP_PER_MIN: u32 = 4;
/// Maximum active OMR hints any single non-loopback IP may hold in `omr_hints`, preventing one
/// IP from evicting all `MAX_OMR_HINTS` (`1,024`) slots (`RB3-HIGH-04`).
pub(super) const MAX_OMR_HINTS_PER_IP: usize = 8;
/// Non-evictable minimum TTL (in epochs) protecting active OMR hints from unauthenticated
/// `fee = u128::MAX` eviction attacks (`RB3-HIGH-04`).
const OMR_HINT_MIN_TTL_EPOCHS: u64 = 60;
/// Maximum `FetchOmrDigest` executions per remote IP per 60 seconds (anti-spam rate limit).
const MAX_OMR_FETCHES_PER_MIN: u32 = 8;
/// Global non-loopback `FetchOmrDigest` rate limit per 60 seconds (`RB3-HIGH-04`).
const MAX_OMR_FETCHES_GLOBAL_PER_MIN: u32 = 64;
/// Maximum shielded-pool OMR clues scanned in a single `FetchOmrDigest` RPC call (`RB3-HIGH-04`).
const MAX_OMR_CLUES_PER_RPC: usize = 256;
/// Bounded background queue capacity for off-loop RNS-BFV `FetchOmrDigest` jobs (`RB3-HIGH-04`).
const MAX_OMR_BG_QUEUE: usize = 8;
/// Maximum distinct IP buckets tracked by the OMR submit/fetch rate limiters.
const MAX_OMR_RATE_BUCKETS: usize = 4_096;

/// Validated RNS-BFV OMR detection hint entry (`SubmitOmrHint` / `FetchOmrDigest`, `C-C10`).
#[derive(Clone, Debug)]
pub(super) struct OmrHintEntry {
    pub(super) detection_key: DetectionKey,
    /// SHA3-256 fingerprint of the canonical `DetectionKey` bytes enforcing write-once
    /// immutability per `hint_id` (`RB3-HIGH-04`).
    pub(super) detection_key_hash: Hash32,
    /// Originating IP address used to enforce `MAX_OMR_HINTS_PER_IP` isolation (`RB3-HIGH-04`).
    pub(super) owner_ip: IpAddr,
    pub(super) from_epoch: u64,
    pub(super) max_matches: u16,
    #[allow(dead_code)]
    pub(super) fee: Amount,
    pub(super) registered_at_epoch: u64,
}

/// Off-loop RNS-BFV OMR detection job dispatched onto [`BackgroundOmrWorker`] so heavy homomorphic
/// `detect_and_compress` work NEVER stalls the main consensus event loop (`RB3-HIGH-04`).
struct OmrDigestJob {
    client: SocketAddr,
    hint_id: Hash32,
    detection_key: DetectionKey,
    batch: Vec<OmrItem>,
    k_max: usize,
    covered_from: u64,
    covered_to: u64,
}

/// Executes one RNS-BFV `detect_and_compress` job and encodes its canonical `b"XOMR"` response.
fn run_omr_digest_job(job: &OmrDigestJob) -> NodeRpcResponse {
    let mut seed_input = Vec::with_capacity(64);
    seed_input.extend_from_slice(b"xcr-node-omr-digest-seed-v1:");
    seed_input.extend_from_slice(job.hint_id.as_bytes());
    seed_input.extend_from_slice(&job.covered_from.to_le_bytes());
    seed_input.extend_from_slice(&job.covered_to.to_le_bytes());
    let digest_seed = xcr_crypto::sha3_256(&seed_input);
    match detect_and_compress(&job.detection_key, &job.batch, job.k_max, digest_seed) {
        Ok(digest) => {
            let digest_bytes = digest.to_bytes();
            if !xcr_wire_protocol::rpc::is_valid_omr_digest_wire_bytes(&digest_bytes) {
                return NodeRpcResponse::OmrDigestResponse {
                    found: false,
                    hint_id: job.hint_id,
                    covered_from_epoch: job.covered_from,
                    covered_to_epoch: job.covered_to,
                    digest_bytes: Vec::new(),
                };
            }
            NodeRpcResponse::OmrDigestResponse {
                found: true,
                hint_id: job.hint_id,
                covered_from_epoch: job.covered_from,
                covered_to_epoch: job.covered_to,
                digest_bytes,
            }
        }
        Err(_) => NodeRpcResponse::OmrDigestResponse {
            found: false,
            hint_id: job.hint_id,
            covered_from_epoch: job.covered_from,
            covered_to_epoch: job.covered_to,
            digest_bytes: Vec::new(),
        },
    }
}

/// Bounded single-thread background worker executing RNS-BFV `FetchOmrDigest` jobs strictly off
/// the main consensus event loop (`RB3-HIGH-04`).
pub(super) struct BackgroundOmrWorker {
    job_tx: Option<mpsc::SyncSender<OmrDigestJob>>,
    done_rx: mpsc::Receiver<(SocketAddr, NodeRpcResponse)>,
    handle: Option<thread::JoinHandle<()>>,
}

impl BackgroundOmrWorker {
    pub(super) fn spawn() -> io::Result<Self> {
        let (job_tx, job_rx) = mpsc::sync_channel::<OmrDigestJob>(MAX_OMR_BG_QUEUE);
        let (done_tx, done_rx) = mpsc::channel::<(SocketAddr, NodeRpcResponse)>();
        let handle = thread::Builder::new()
            .name("xcr-omr-worker".to_owned())
            .spawn(move || {
                while let Ok(job) = job_rx.recv() {
                    let resp = run_omr_digest_job(&job);
                    if done_tx.send((job.client, resp)).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            job_tx: Some(job_tx),
            done_rx,
            handle: Some(handle),
        })
    }

    fn try_enqueue(&self, job: OmrDigestJob) -> Result<(), &'static str> {
        let Some(tx) = &self.job_tx else {
            return Err("OMR digest worker unavailable");
        };
        match tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(mpsc::TrySendError::Full(_)) => Err("OMR digest worker busy; retry shortly"),
            Err(mpsc::TrySendError::Disconnected(_)) => Err("OMR digest worker unavailable"),
        }
    }

    pub(super) fn drain_completed(&self) -> Vec<(SocketAddr, NodeRpcResponse)> {
        let mut out = Vec::new();
        while let Ok(item) = self.done_rx.try_recv() {
            out.push(item);
        }
        out
    }
}

impl Drop for BackgroundOmrWorker {
    fn drop(&mut self) {
        self.job_tx = None;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Encodes one [`OmrItem`] (and its [`OmrParams`]) into a self-delimiting `b"XOMI"` shielded-pool
/// note OMR envelope so pool notes can carry verifiable PVW clues + hybrid PQ tags (`C-C10`).
#[allow(dead_code)]
pub(super) fn encode_pool_note_omr_item(params: &OmrParams, item: &OmrItem) -> Vec<u8> {
    let clue_bytes = item.clue.to_bytes(params);
    let mut out = Vec::with_capacity(
        4 + 4
            + clue_bytes.len()
            + 4
            + item.payload.len()
            + OMR_TAG_EPHEMERAL_PK_BYTES
            + 4
            + item.tag.kem_ct.len()
            + OMR_TAG_BYTES,
    );
    out.extend_from_slice(&POOL_NOTE_OMR_ITEM_MAGIC);
    out.extend_from_slice(&(clue_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&clue_bytes);
    out.extend_from_slice(&(item.payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&item.payload);
    out.extend_from_slice(&item.tag.ephemeral_pk);
    out.extend_from_slice(&(item.tag.kem_ct.len() as u32).to_le_bytes());
    out.extend_from_slice(&item.tag.kem_ct);
    out.extend_from_slice(&item.tag.mac);
    out
}

/// Decodes a `b"XOMI"` shielded-pool note OMR item envelope under either production parameters,
/// [`NODE_WIRE_OMR_PARAMS`], or (in tests) [`OmrParams::TEST_FAST`].
pub(super) fn decode_pool_note_omr_item(bytes: &[u8]) -> Option<(OmrParams, OmrItem)> {
    let rest = bytes.strip_prefix(&POOL_NOTE_OMR_ITEM_MAGIC)?;
    let mut pos = 0usize;
    let clue_len = u32::from_le_bytes(rest.get(pos..pos + 4)?.try_into().ok()?) as usize;
    pos += 4;
    let clue_bytes = rest.get(pos..pos.checked_add(clue_len)?)?;
    pos += clue_len;

    let (params, clue) = OmrClue::from_bytes(clue_bytes)
        .or_else(|_| OmrClue::from_bytes_for_params(clue_bytes, &NODE_WIRE_OMR_PARAMS))
        .or_else(|_| OmrClue::from_bytes_for_params(clue_bytes, &OmrParams::TEST_FAST))
        .ok()?;

    let payload_len = u32::from_le_bytes(rest.get(pos..pos + 4)?.try_into().ok()?) as usize;
    pos += 4;
    if payload_len == 0 || payload_len > xcr_crypto::omr::MAX_PAYLOAD_BYTES {
        return None;
    }
    let payload = rest.get(pos..pos.checked_add(payload_len)?)?.to_vec();
    pos += payload_len;

    let ephemeral_pk: [u8; OMR_TAG_EPHEMERAL_PK_BYTES] = rest
        .get(pos..pos.checked_add(OMR_TAG_EPHEMERAL_PK_BYTES)?)?
        .try_into()
        .ok()?;
    pos += OMR_TAG_EPHEMERAL_PK_BYTES;

    let kem_len = u32::from_le_bytes(rest.get(pos..pos + 4)?.try_into().ok()?) as usize;
    pos += 4;
    if kem_len != OMR_TAG_KEM_CT_BYTES {
        return None;
    }
    let kem_ct = rest.get(pos..pos.checked_add(kem_len)?)?.to_vec();
    pos += kem_len;

    let mac: [u8; OMR_TAG_BYTES] = rest
        .get(pos..pos.checked_add(OMR_TAG_BYTES)?)?
        .try_into()
        .ok()?;
    pos += OMR_TAG_BYTES;
    if pos != rest.len() {
        return None;
    }
    Some((
        params,
        OmrItem {
            clue,
            payload,
            tag: OmrPayloadTag {
                ephemeral_pk,
                kem_ct,
                mac,
            },
        },
    ))
}

/// Parses a serialized [`DetectionKey`] sent via `SubmitOmrHint`: accepts canonical production
/// profiles (`DetectionKey::from_bytes`), compact wire profile [`NODE_WIRE_OMR_PARAMS`], and
/// (in unit tests) [`OmrParams::TEST_FAST`]. Strictly rejects plaintext tags, garbage bytes,
/// `PvwClueKey`s, or malformed encodings (`C-C10`).
pub(super) fn parse_omr_detection_key(bytes: &[u8]) -> Option<DetectionKey> {
    if bytes.is_empty() || bytes.len() > xcr_p2p::rpc::MAX_OMR_CLUE_KEY_BYTES {
        return None;
    }
    let parsed = DetectionKey::from_bytes(bytes)
        .or_else(|_| DetectionKey::from_bytes_for_params(bytes, &NODE_WIRE_OMR_PARAMS));
    #[cfg(test)]
    let parsed =
        parsed.or_else(|_| DetectionKey::from_bytes_for_params(bytes, &OmrParams::TEST_FAST));
    parsed.ok()
}

/// One epoch-indexed shielded-pool OMR item awaiting oblivious detection.
#[derive(Clone, Debug)]
pub(super) struct IndexedPoolOmrItem {
    pub(super) epoch: u64,
    pub(super) params: OmrParams,
    pub(super) item: OmrItem,
}

/// Deferred sidecar mutations collected during `run_seal_apply_order` while a WAL commit group
/// is open and flushed ONLY AFTER `seal_chain.append` and `ledger.commit_group()` succeed
/// (`RB3-MED-03`).
#[derive(Default)]
pub(super) struct PendingSealSidecars {
    pub(super) contract_receipts: Vec<(EpochId, Hash32, Vec<u8>, bool, NodeRpcResponse)>,
    pub(super) stealth_announcements: Vec<(Address, super::StealthAnnouncement)>,
    pub(super) pool_outcomes: Vec<(Hash32, u8, u64)>,
}

impl PendingSealSidecars {
    pub(super) fn clear(&mut self) {
        self.contract_receipts.clear();
        self.stealth_announcements.clear();
        self.pool_outcomes.clear();
    }
}

/// Deep Module owning contract execution (`LedgerExecutor`), FastPay state/votes/commits,
/// shielded-pool spend books, fee rooms, and off-loop RNS-BFV OMR indexing.
pub(super) struct SettlementCoordinator {
    pub(super) executor: LedgerExecutor,
    /// Local non-consensus telemetry mirror for batch-auction commit/reveal inspection only;
    /// canonical batch-auction consensus state lives 100% in WAL (`state_bond_locks` +
    /// `spent_nullifiers`) inside `xcr-ledger-executor` (`RB3-CRIT-03`).
    pub(super) commit_reveal_pool: CommitRevealOrderPool,
    pub(super) pending_seal_sidecars: PendingSealSidecars,
    pub(super) fee_rooms: xcr_primitives::LaneFeeMarket,
    pub(super) unsettled_fee_bits: i128,
    pub(super) contract_ops: ContractOps,
    pub(super) sealed_stealth: Option<BTreeMap<Address, Amount>>,
    pub(super) reserved_seal_accounts: Option<BTreeSet<Address>>,
    pub(super) last_reserve_request: Option<Instant>,
    pub(super) commit_tracker: CommitTracker,
    pub(super) payment_guards: PaymentGuards,
    pub(super) non_equivocation_locks: BTreeMap<(Address, u64), Hash32>,
    pub(super) bp_pool: BulletproofVerifierPool,
    pub(super) stark_pool: PoolStarkVerifierPool,
    pub(super) verified_cache: BTreeMap<Hash32, ([u8; 32], Hash32)>,
    pub(super) in_flight_client_txs: BTreeSet<Hash32>,
    pub(super) in_flight_peer_votes: BTreeMap<Hash32, Vec<(SocketAddr, u64)>>,
    pub(super) in_flight_pool_spends: BTreeMap<Hash32, PendingPoolVerify>,
    pub(super) in_flight_sender_nonces: BTreeSet<(Address, u64)>,
    pub(super) next_vote_req_id: u64,
    pub(super) pending_votes: BTreeMap<u64, PendingQuorumRequest>,
    pub(super) pending_pool_votes: BTreeMap<u64, PendingPoolSpend>,
    pub(super) pool_bad_proof_sources: BTreeMap<std::net::IpAddr, Instant>,
    pub(super) pool_book: PoolSpendBook,
    pub(super) vote_cache: VerifiedVoteCache,
    pub(super) vote_reissue_guard: BTreeMap<(SocketAddr, Hash32), Instant>,
    pub(super) vote_queue: Vec<QueuedVote>,
    pub(super) vote_queue_since: Option<Instant>,
    pub(super) reconcile_retry_cursor: usize,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) reconcile_sends_last_tick: usize,
    /// Validated RNS-BFV OMR detection hint registry (`C-C10`).
    pub(super) omr_hints: BTreeMap<Hash32, OmrHintEntry>,
    pub(super) omr_hint_order: VecDeque<Hash32>,
    /// Epoch-tagged shielded-pool OMR items scanned by `xcr_crypto::omr::detect_and_compress`.
    pub(super) omr_pool_items: Vec<IndexedPoolOmrItem>,
    /// Next global `ledger.pq_pool_notes` index not yet scanned into `omr_pool_items`.
    pub(super) omr_synced_pool_note_idx: u64,
    /// Per-source anti-spam rate limiter for `SubmitOmrHint` registrations (`RB3-HIGH-04`).
    pub(super) omr_submit_rate: BTreeMap<IpAddr, (Instant, u32)>,
    /// Per-source anti-spam rate limiter for RNS-BFV `FetchOmrDigest` evaluations (`C-C10`).
    pub(super) omr_fetch_rate: BTreeMap<IpAddr, (Instant, u32)>,
    /// Global non-loopback `FetchOmrDigest` rate-limit window (`RB3-HIGH-04`).
    pub(super) omr_fetch_global_rate: Option<(Instant, u32)>,
    /// Bounded off-loop worker executing RNS-BFV `FetchOmrDigest` jobs (`RB3-HIGH-04`).
    pub(super) omr_worker: BackgroundOmrWorker,
}

impl SettlementCoordinator {
    /// Absorbs any newly appended `b"XOMI"`-encoded OMR note clues from `ledger.pq_pool_notes`
    /// into `self.omr_pool_items` (`C-C10`).
    pub(super) fn sync_omr_items_from_pool_notes(
        &mut self,
        ledger: &PersistentLedger,
        active_epoch: EpochId,
    ) {
        let window_start = ledger.pq_pool_notes_window_start;
        let total_notes = window_start.saturating_add(ledger.pq_pool_notes.len() as u64);
        if self.omr_synced_pool_note_idx < window_start {
            self.omr_synced_pool_note_idx = window_start;
        }
        while self.omr_synced_pool_note_idx < total_notes {
            let rel = (self.omr_synced_pool_note_idx - window_start) as usize;
            if let Some(raw_note) = ledger.pq_pool_notes.get(rel)
                && let Some((params, item)) = decode_pool_note_omr_item(raw_note)
            {
                self.push_omr_pool_item(active_epoch.0, params, item);
            }
            self.omr_synced_pool_note_idx = self.omr_synced_pool_note_idx.saturating_add(1);
        }
    }

    /// Indexes one validated shielded-pool [`OmrItem`] for `epoch` under a strict RAM cap.
    pub(super) fn push_omr_pool_item(&mut self, epoch: u64, params: OmrParams, item: OmrItem) {
        if self.omr_pool_items.len() >= MAX_INDEXED_OMR_ITEMS {
            self.omr_pool_items.remove(0);
        }
        self.omr_pool_items.push(IndexedPoolOmrItem {
            epoch,
            params,
            item,
        });
    }

    /// Enforces per-IP AND global anti-spam rate limits on expensive RNS-BFV `FetchOmrDigest`
    /// evaluations (`C-C10`, `RB3-HIGH-04`). Loopback admin callers remain exempt for local
    /// wallet testing.
    pub(super) fn allow_omr_fetch(
        &mut self,
        ip: IpAddr,
        now: Instant,
        strict_loopback: bool,
    ) -> bool {
        if strict_loopback {
            return true;
        }
        // Global non-loopback rate cap (`MAX_OMR_FETCHES_GLOBAL_PER_MIN`).
        let global = match self.omr_fetch_global_rate {
            Some((since, count))
                if now.saturating_duration_since(since) < Duration::from_secs(60) =>
            {
                if count >= MAX_OMR_FETCHES_GLOBAL_PER_MIN {
                    return false;
                }
                (since, count + 1)
            }
            _ => (now, 1),
        };
        self.omr_fetch_rate.retain(|_, (since, _)| {
            now.saturating_duration_since(*since) < Duration::from_secs(60)
        });
        if !self.omr_fetch_rate.contains_key(&ip)
            && self.omr_fetch_rate.len() >= MAX_OMR_RATE_BUCKETS
            && let Some(oldest) = self
                .omr_fetch_rate
                .iter()
                .min_by_key(|(_, (since, _))| *since)
                .map(|(&k, _)| k)
        {
            self.omr_fetch_rate.remove(&oldest);
        }
        let entry = self.omr_fetch_rate.entry(ip).or_insert((now, 0));
        if entry.1 >= MAX_OMR_FETCHES_PER_MIN {
            return false;
        }
        entry.1 += 1;
        self.omr_fetch_global_rate = Some(global);
        true
    }

    fn allow_omr_submit(&mut self, ip: IpAddr, now: Instant, strict_loopback: bool) -> bool {
        if strict_loopback {
            return true;
        }
        self.omr_submit_rate.retain(|_, (since, _)| {
            now.saturating_duration_since(*since) < Duration::from_secs(60)
        });
        if !self.omr_submit_rate.contains_key(&ip)
            && self.omr_submit_rate.len() >= MAX_OMR_RATE_BUCKETS
            && let Some(oldest) = self
                .omr_submit_rate
                .iter()
                .min_by_key(|(_, (since, _))| *since)
                .map(|(&k, _)| k)
        {
            self.omr_submit_rate.remove(&oldest);
        }
        let entry = self.omr_submit_rate.entry(ip).or_insert((now, 0));
        if entry.1 >= MAX_OMR_HINTS_PER_IP_PER_MIN {
            return false;
        }
        entry.1 += 1;
        true
    }

    /// Registers a validated RNS-BFV [`DetectionKey`] hint (`SubmitOmrHint`, `C-C10`,
    /// `RB3-HIGH-04`), enforcing:
    /// 1. Write-once immutability per `hint_id` (rejects overwriting an existing `hint_id` with a
    ///    different `DetectionKey`, preventing free unauthenticated hijack).
    /// 2. Per-IP rate limit (`MAX_OMR_HINTS_PER_IP_PER_MIN = 4`) and per-IP table quota
    ///    (`MAX_OMR_HINTS_PER_IP = 8`) so a single IP can never evict other IPs' hints.
    /// 3. Minimum anti-spam fee floor and non-evictable TTL (`OMR_HINT_MIN_TTL_EPOCHS = 60`) so
    ///    unverified `fee = u128::MAX` can never evict active hints.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn register_omr_hint_from(
        &mut self,
        src_ip: IpAddr,
        now: Instant,
        strict_loopback: bool,
        hint_id: Hash32,
        clue_key_bytes: Vec<u8>,
        from_epoch: u64,
        max_matches: u16,
        fee: Amount,
        min_fee_bits: u128,
        active_epoch: EpochId,
    ) -> NodeRpcResponse {
        if max_matches == 0 || usize::from(max_matches) > xcr_crypto::omr::MAX_K_MAX {
            return NodeRpcResponse::OmrHintAck {
                accepted: false,
                hint_id,
                ready_at_epoch: active_epoch.0,
                message: "invalid OMR max_matches bound".to_owned(),
            };
        }
        if fee.bits() < min_fee_bits.max(1) {
            return NodeRpcResponse::OmrHintAck {
                accepted: false,
                hint_id,
                ready_at_epoch: active_epoch.0,
                message: "rejected: OMR hint fee below anti-spam floor".to_owned(),
            };
        }
        let incoming_key_hash = Hash32(xcr_crypto::sha3_256(&clue_key_bytes));
        // Write-once immutability per `hint_id` (`RB3-HIGH-04`): NEVER allow overwriting a
        // victim's registered `DetectionKey` with a different key!
        if let Some(existing) = self.omr_hints.get(&hint_id) {
            if existing.detection_key_hash != incoming_key_hash {
                return NodeRpcResponse::OmrHintAck {
                    accepted: false,
                    hint_id,
                    ready_at_epoch: active_epoch.0,
                    message:
                        "rejected: OMR hint_id is already registered to a different DetectionKey"
                            .to_owned(),
                };
            }
            return NodeRpcResponse::OmrHintAck {
                accepted: true,
                hint_id,
                ready_at_epoch: active_epoch.0,
                message: "RNS-BFV OMR detection hint already registered".to_owned(),
            };
        }
        if !self.allow_omr_submit(src_ip, now, strict_loopback) {
            return NodeRpcResponse::OmrHintAck {
                accepted: false,
                hint_id,
                ready_at_epoch: active_epoch.0,
                message: "rejected: OMR hint registration rate limit exceeded".to_owned(),
            };
        }
        let Some(detection_key) = parse_omr_detection_key(&clue_key_bytes) else {
            return NodeRpcResponse::OmrHintAck {
                accepted: false,
                hint_id,
                ready_at_epoch: active_epoch.0,
                message: "rejected: clue_key_bytes is not a valid RNS-BFV OMR DetectionKey"
                    .to_owned(),
            };
        };
        if !strict_loopback {
            let owned_by_ip = self
                .omr_hints
                .values()
                .filter(|e| e.owner_ip == src_ip)
                .count();
            if owned_by_ip >= MAX_OMR_HINTS_PER_IP {
                return NodeRpcResponse::OmrHintAck {
                    accepted: false,
                    hint_id,
                    ready_at_epoch: active_epoch.0,
                    message: "rejected: per-IP OMR hint quota exceeded".to_owned(),
                };
            }
        }
        if self.omr_hints.len() >= MAX_OMR_HINTS {
            // Reclaim only expired entries (`>= OMR_HINT_MIN_TTL_EPOCHS` old) in FIFO order so
            // unauthenticated callers can never evict live victim hints via bogus `fee = u128::MAX`.
            let expired_pos = self.omr_hint_order.iter().position(|id| {
                self.omr_hints.get(id).is_some_and(|e| {
                    active_epoch.0
                        >= e.registered_at_epoch
                            .saturating_add(OMR_HINT_MIN_TTL_EPOCHS)
                })
            });
            if let Some(pos) = expired_pos
                && let Some(evict) = self.omr_hint_order.remove(pos)
            {
                self.omr_hints.remove(&evict);
            } else {
                return NodeRpcResponse::OmrHintAck {
                    accepted: false,
                    hint_id,
                    ready_at_epoch: active_epoch.0,
                    message: "rejected: OMR hint registry is full of active hints".to_owned(),
                };
            }
        }
        self.omr_hint_order.push_back(hint_id);
        self.omr_hints.insert(
            hint_id,
            OmrHintEntry {
                detection_key,
                detection_key_hash: incoming_key_hash,
                owner_ip: src_ip,
                from_epoch,
                max_matches,
                fee,
                registered_at_epoch: active_epoch.0,
            },
        );
        NodeRpcResponse::OmrHintAck {
            accepted: true,
            hint_id,
            ready_at_epoch: active_epoch.0,
            message: "RNS-BFV OMR detection hint registered".to_owned(),
        }
    }

    fn build_omr_digest_job(
        &mut self,
        client: SocketAddr,
        ledger: &PersistentLedger,
        active_epoch: EpochId,
        hint_id: Hash32,
        from_epoch: u64,
        to_epoch: u64,
    ) -> Result<OmrDigestJob, Box<NodeRpcResponse>> {
        self.sync_omr_items_from_pool_notes(ledger, active_epoch);
        let Some(entry) = self.omr_hints.get(&hint_id).cloned() else {
            return Err(Box::new(NodeRpcResponse::OmrDigestResponse {
                found: false,
                hint_id,
                covered_from_epoch: 0,
                covered_to_epoch: 0,
                digest_bytes: Vec::new(),
            }));
        };
        let covered_from = from_epoch.max(entry.from_epoch);
        let covered_to = to_epoch.min(active_epoch.0).max(covered_from);
        let params = entry.detection_key.params;
        let max_batch = ((params.bfv.t * params.bfv.t).saturating_sub(1) as usize)
            .min(xcr_crypto::omr::MAX_BATCH_LEN)
            .min(MAX_OMR_CLUES_PER_RPC);
        let mut batch: Vec<OmrItem> = Vec::new();
        let mut expected_payload_len: Option<usize> = None;
        for indexed in &self.omr_pool_items {
            if indexed.epoch < covered_from || indexed.epoch > covered_to {
                continue;
            }
            if indexed.params != params {
                continue;
            }
            let plen = indexed.item.payload.len();
            if let Some(exp) = expected_payload_len {
                if plen != exp {
                    continue;
                }
            } else {
                expected_payload_len = Some(plen);
            }
            batch.push(indexed.item.clone());
            if batch.len() >= max_batch {
                break;
            }
        }
        if batch.is_empty() {
            return Err(Box::new(NodeRpcResponse::OmrDigestResponse {
                found: false,
                hint_id,
                covered_from_epoch: covered_from,
                covered_to_epoch: covered_to,
                digest_bytes: Vec::new(),
            }));
        }
        let k_max = usize::from(entry.max_matches).clamp(1, xcr_crypto::omr::MAX_K_MAX);
        Ok(OmrDigestJob {
            client,
            hint_id,
            detection_key: entry.detection_key,
            batch,
            k_max,
            covered_from,
            covered_to,
        })
    }

    /// Enqueues an off-loop RNS-BFV `FetchOmrDigest` job onto [`BackgroundOmrWorker`], returning
    /// `None` when dispatched asynchronously (reply arrives via [`Self::drain_ready_omr_digests`])
    /// or `Some(immediate_response)` on empty/unknown hint or full worker queue (`RB3-HIGH-04`).
    pub(super) fn enqueue_omr_digest_job(
        &mut self,
        client: SocketAddr,
        ledger: &PersistentLedger,
        active_epoch: EpochId,
        hint_id: Hash32,
        from_epoch: u64,
        to_epoch: u64,
    ) -> Option<NodeRpcResponse> {
        let job = match self.build_omr_digest_job(
            client,
            ledger,
            active_epoch,
            hint_id,
            from_epoch,
            to_epoch,
        ) {
            Ok(j) => j,
            Err(immediate) => return Some(*immediate),
        };
        match self.omr_worker.try_enqueue(job) {
            Ok(()) => None,
            Err(why) => Some(NodeRpcResponse::error_clamped(why)),
        }
    }

    /// Drains all completed background RNS-BFV OMR digest replies ready to send to clients.
    pub(super) fn drain_ready_omr_digests(&self) -> Vec<(SocketAddr, NodeRpcResponse)> {
        self.omr_worker.drain_completed()
    }

    /// Test-only direct synchronous evaluation of [`run_omr_digest_job`].
    #[cfg(test)]
    pub(super) fn compute_omr_digest(
        &mut self,
        ledger: &PersistentLedger,
        active_epoch: EpochId,
        hint_id: Hash32,
        from_epoch: u64,
        to_epoch: u64,
    ) -> NodeRpcResponse {
        let dummy: SocketAddr = "127.0.0.1:0".parse().expect("loopback");
        match self.build_omr_digest_job(dummy, ledger, active_epoch, hint_id, from_epoch, to_epoch)
        {
            Ok(job) => run_omr_digest_job(&job),
            Err(resp) => *resp,
        }
    }
}
