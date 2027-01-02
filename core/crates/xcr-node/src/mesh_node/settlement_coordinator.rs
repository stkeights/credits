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

//! Deep Module 4: [`SettlementCoordinator`] — owns unified [`xcr_ledger_executor::LedgerExecutor`],
//! [`xcr_consensus::CommitRevealOrderPool`], FastPay voting/commit tracking, shielded-pool spend
//! books, contract operation staging, and real RNS-BFV Oblivious Message Retrieval (`C-C10`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use xcr_consensus::{CommitRevealOrderPool, VerifiedVoteCache};
#[cfg(test)]
use xcr_crypto::omr::{
    BfvParams, CANONICAL_MODULI_50, OMR_TAG_BYTES, OMR_TAG_EPHEMERAL_PK_BYTES,
    OMR_TAG_KEM_CT_BYTES, OmrClue, OmrPayloadTag,
};
use xcr_crypto::omr::{DetectionKey, OmrItem, OmrParams, detect_and_compress};
use xcr_ledger_executor::LedgerExecutor;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_wal_store::PersistentLedger;
#[cfg(test)]
pub(super) use xcr_wire_protocol::rpc::POOL_NOTE_OMR_ITEM_MAGIC;
use xcr_wire_protocol::rpc::{
    MAX_OMR_COMPRESSED_DK_BYTES, MAX_OMR_DIGEST_CHUNKED_BYTES, MAX_OMR_DIGEST_CHUNKS,
    MAX_OMR_HINT_CHUNKS, OMR_WIRE_CHUNK_BYTES, omr_params_for_profile,
};

use super::MAX_OMR_HINTS;
use super::commits::CommitTracker;
use super::contract_ops::ContractOps;
use super::payment_guards::PaymentGuards;
use super::payment_verify::{CryptoVerifyPool, PendingQuorumRequest};
use super::pool_spend_handlers::{PendingPoolSpend, PendingPoolVerify, PoolStarkVerifierPool};
use super::pool_spends::PoolSpendBook;
use super::rate_limits::rate_limit_ip_key;
use super::vote_batch_signer::QueuedVote;

/// Test-only compact RNS-BFV OMR parameter profile exercising full RNS-BFV homomorphic PVW range
/// detection and sparse bucket compression in unit tests (`S4-09`: strictly `#[cfg(test)]` so
/// production nodes NEVER accept 0-bit toy OMR parameters).
#[cfg(test)]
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
/// Maximum concurrent in-flight chunked `SubmitOmrHintChunk` (`tag 223`) upload sessions (`CR-12`).
const MAX_OMR_HINT_UPLOAD_SESSIONS: usize = 16;
/// Maximum concurrent in-flight chunked `SubmitOmrHintChunk` upload sessions per remote IP (`CR-12`, `RB1-C1`).
const MAX_OMR_HINT_UPLOADS_PER_IP: usize = 1;
/// Maximum stored production compressed `XOMRK2` OMR detection keys per non-loopback IP (`RB1-C1`).
pub(super) const MAX_PRODUCTION_OMR_HINTS_PER_IP: usize = 1;
/// TTL after which an incomplete chunked OMR hint upload session is evicted (`CR-12`).
const OMR_HINT_UPLOAD_TTL: Duration = Duration::from_secs(120);
/// Aggregate RAM cap across all in-flight chunked OMR hint upload + validation buffers (`96 MiB`,
/// leaving headroom within the `256 MiB` aggregate RAM budget alongside the single-slot
/// decompressed LRU key inside `BackgroundOmrWorker`, `CR-12`, `RB1-C1`).
const MAX_OMR_UPLOAD_TOTAL_BYTES: usize = MAX_OMR_COMPRESSED_DK_BYTES;
/// Strict aggregate RAM budget (`256 MiB`) across `omr_hint_uploads`, in-flight validations,
/// inline hints, and the single-slot decompressed `DetectionKey` cache in `BackgroundOmrWorker`
/// (`RB1-C1`).
pub(super) const MAX_OMR_HINTS_RAM_BYTES: usize = 256 * 1024 * 1024;
/// Strict aggregate disk cap (`256 MiB`) across all validated compressed `XOMRK2` keys stored
/// under `<data_dir>/omr_hints/` (`RB1-C1`). Oldest entries are evicted past this cap.
pub(super) const MAX_OMR_HINTS_DISK_BYTES: u64 = 256 * 1024 * 1024;
/// Subdirectory under `<data_dir>` storing validated compressed `XOMRK2` OMR detection keys (`RB1-C1`).
pub(super) const OMR_HINTS_DIR_NAME: &str = "omr_hints";
/// Maximum cached compiled chunked `OmrDigest` buffers retained for `FetchOmrDigestChunk` (`CR-12`).
const MAX_OMR_CHUNKED_DIGEST_CACHE: usize = 32;
/// Aggregate RAM cap for cached compiled chunked `OmrDigest` buffers (`64 MiB`, `CR-12`).
const MAX_OMR_CHUNKED_DIGEST_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Retention TTL for cached compiled chunked `OmrDigest` buffers (`10 minutes`, `CR-12`).
const OMR_CHUNKED_DIGEST_TTL: Duration = Duration::from_secs(600);

/// Bounded in-flight chunked `XOMRK2` compressed `DetectionKey` reassembly session (`CR-12`).
pub(super) struct OmrHintUploadSession {
    owner_ip: IpAddr,
    total_bytes: u32,
    total_chunks: u16,
    k_max: u16,
    params_profile: u8,
    chunks: BTreeMap<u16, Vec<u8>>,
    received_bytes: usize,
    created_at: Instant,
}

/// Cached compiled `OmrDigest` byte buffer served in `<= OMR_WIRE_CHUNK_BYTES` slices (`CR-12`).
#[derive(Clone, Debug)]
pub(super) struct CachedChunkedOmrDigest {
    pub(super) digest_bytes: Vec<u8>,
    pub(super) payload_bytes: u32,
    pub(super) cached_at: Instant,
}

/// Storage backing for a registered RNS-BFV OMR detection hint (`RB1-C1`).
///
/// Production `XOMRK2` keys are NEVER stored decompressed in `self.omr_hints`; they are persisted
/// compressed on disk under `<data_dir>/omr_hints/` (capped at `256 MiB` aggregate disk) and
/// expanded lazily into a single-slot LRU cache inside [`BackgroundOmrWorker`].
#[derive(Clone, Debug)]
pub(super) enum OmrHintStorage {
    /// Small legacy/test inline key (`SubmitOmrHint`, `<= 64 KiB` serialized).
    Inline {
        detection_key: DetectionKey,
        ram_bytes: usize,
    },
    /// Validated compressed `XOMRK2` key persisted under `<data_dir>/omr_hints/`.
    DiskCompressed {
        path: PathBuf,
        compressed_bytes: u64,
        params: OmrParams,
    },
}

impl OmrHintStorage {
    fn params(&self) -> OmrParams {
        match self {
            Self::Inline { detection_key, .. } => detection_key.params,
            Self::DiskCompressed { params, .. } => *params,
        }
    }

    fn is_production_disk(&self) -> bool {
        matches!(self, Self::DiskCompressed { .. })
    }

    fn inline_ram_bytes(&self) -> usize {
        match self {
            Self::Inline { ram_bytes, .. } => *ram_bytes,
            Self::DiskCompressed { .. } => 0,
        }
    }
}

/// Validated RNS-BFV OMR detection hint entry (`SubmitOmrHint` / `SubmitOmrHintChunk` /
/// `FetchOmrDigest`, `C-C10`, `RB1-C1`).
#[derive(Clone, Debug)]
pub(super) struct OmrHintEntry {
    pub(super) storage: OmrHintStorage,
    /// SHA3-256 fingerprint of the canonical `DetectionKey` bytes enforcing write-once
    /// immutability per `hint_id` (`RB3-HIGH-04`).
    pub(super) detection_key_hash: Hash32,
    /// Originating IP address used to enforce per-IP quota isolation (`RB3-HIGH-04`, `RB1-C1`).
    pub(super) owner_ip: IpAddr,
    pub(super) from_epoch: u64,
    pub(super) max_matches: u16,
    #[allow(dead_code)]
    pub(super) fee: Amount,
    pub(super) registered_at_epoch: u64,
}

/// Key source carried to [`BackgroundOmrWorker`] for off-loop digest compilation (`RB1-C1`).
enum OmrJobKeySource {
    Inline(DetectionKey),
    DiskCompressed {
        path: PathBuf,
        params: OmrParams,
        expected_hash: Hash32,
    },
}

/// Off-loop RNS-BFV OMR detection job dispatched onto [`BackgroundOmrWorker`] so heavy homomorphic
/// `detect_and_compress` work NEVER stalls the main consensus event loop (`RB3-HIGH-04`, `CR-12`).
struct OmrDigestJob {
    client: SocketAddr,
    node_seed: [u8; 32],
    hint_id: Hash32,
    key_source: OmrJobKeySource,
    batch: Vec<OmrItem>,
    k_max: usize,
    covered_from: u64,
    covered_to: u64,
    /// When `Some((epoch, requested_chunk_index))`, formats the reply as `OmrDigestChunk` (`tag 160`)
    /// and returns the compiled `(digest_bytes, payload_bytes)` for chunk caching (`CR-12`).
    chunked_request: Option<(EpochId, u16)>,
}

/// Off-loop final-chunk `XOMRK2` reassembly, SHA3-256 hashing, BFV expansion validation, and
/// bounded compressed disk persistence job (`RB1-C1`).
struct OmrHintValidationJob {
    client: SocketAddr,
    hint_id: Hash32,
    owner_ip: IpAddr,
    strict_loopback: bool,
    active_epoch: EpochId,
    k_max: u16,
    params: OmrParams,
    total_bytes: u32,
    total_chunks: u16,
    chunks: BTreeMap<u16, Vec<u8>>,
    hints_dir: PathBuf,
}

/// Work item processed serially by [`BackgroundOmrWorker`].
enum OmrWorkerJob {
    CompileDigest(Box<OmrDigestJob>),
    ValidateAndPersistHint(Box<OmrHintValidationJob>),
}

/// Metadata for a production compressed `XOMRK2` hint validated and written to disk by
/// [`BackgroundOmrWorker`] (`RB1-C1`).
pub(super) struct RegisteredDiskOmrHint {
    pub(super) hint_id: Hash32,
    pub(super) owner_ip: IpAddr,
    pub(super) strict_loopback: bool,
    pub(super) active_epoch: EpochId,
    pub(super) k_max: u16,
    pub(super) params: OmrParams,
    pub(super) detection_key_hash: Hash32,
    pub(super) path: PathBuf,
    pub(super) compressed_bytes: u64,
}

/// Completed off-loop OMR worker result (`RB3-HIGH-04`, `CR-12`, `RB1-C1`).
pub(super) struct CompletedOmrWork {
    pub(super) client: SocketAddr,
    pub(super) response: NodeRpcResponse,
    pub(super) cache_chunked: Option<(EpochId, Hash32, Vec<u8>, u32)>,
    pub(super) validation_hint_id: Option<Hash32>,
    pub(super) registered_hint: Option<RegisteredDiskOmrHint>,
}

/// Slices a compiled `digest_bytes` buffer into a valid `NodeRpcResponse::OmrDigestChunk` (`tag 160`)
/// matching `response_table.rs` invariants (`CR-12`).
pub(super) fn slice_omr_digest_chunk(
    epoch: EpochId,
    hint_id: Hash32,
    digest_bytes: &[u8],
    payload_bytes: u32,
    chunk_index: u16,
) -> NodeRpcResponse {
    let empty = || NodeRpcResponse::OmrDigestChunk {
        epoch,
        hint_id,
        total_bytes: 0,
        chunk_index: 0,
        total_chunks: 0,
        payload_bytes: 0,
        chunk_data: Vec::new(),
    };
    if digest_bytes.is_empty() || digest_bytes.len() > MAX_OMR_DIGEST_CHUNKED_BYTES {
        return empty();
    }
    let total_chunks_usize = digest_bytes.len().div_ceil(OMR_WIRE_CHUNK_BYTES);
    let Ok(total_chunks) = u16::try_from(total_chunks_usize) else {
        return empty();
    };
    if total_chunks == 0 || total_chunks > MAX_OMR_DIGEST_CHUNKS || chunk_index >= total_chunks {
        return empty();
    }
    let start = usize::from(chunk_index).saturating_mul(OMR_WIRE_CHUNK_BYTES);
    let end = start
        .saturating_add(OMR_WIRE_CHUNK_BYTES)
        .min(digest_bytes.len());
    if start >= end {
        return empty();
    }
    let Ok(total_bytes) = u32::try_from(digest_bytes.len()) else {
        return empty();
    };
    NodeRpcResponse::OmrDigestChunk {
        epoch,
        hint_id,
        total_bytes,
        chunk_index,
        total_chunks,
        payload_bytes: payload_bytes.min(xcr_crypto::omr::MAX_PAYLOAD_BYTES as u32),
        chunk_data: digest_bytes[start..end].to_vec(),
    }
}

/// Executes one RNS-BFV `detect_and_compress` job using either an inline key or a lazily
/// disk-loaded compressed `XOMRK2` key cached in the worker's single-slot LRU (`CR-12`, `RB1-C1`).
fn run_omr_digest_job(
    job: &OmrDigestJob,
    lru_dk: &mut Option<(Hash32, DetectionKey)>,
) -> CompletedOmrWork {
    let empty_resp = || {
        if let Some((epoch, _)) = job.chunked_request {
            NodeRpcResponse::OmrDigestChunk {
                epoch,
                hint_id: job.hint_id,
                total_bytes: 0,
                chunk_index: 0,
                total_chunks: 0,
                payload_bytes: 0,
                chunk_data: Vec::new(),
            }
        } else {
            NodeRpcResponse::OmrDigestResponse {
                found: false,
                hint_id: job.hint_id,
                covered_from_epoch: job.covered_from,
                covered_to_epoch: job.covered_to,
                digest_bytes: Vec::new(),
            }
        }
    };
    let dk_ref: &DetectionKey = match &job.key_source {
        OmrJobKeySource::Inline(dk) => dk,
        OmrJobKeySource::DiskCompressed {
            path,
            params,
            expected_hash,
        } => {
            let cache_hit = lru_dk.as_ref().is_some_and(|(id, _)| *id == job.hint_id);
            if !cache_hit {
                // Drop any prior expanded production key BEFORE allocating the next one so
                // peak RAM NEVER holds more than 1 decompressed production DetectionKey!
                *lru_dk = None;
                let Ok(raw) = fs::read(path) else {
                    return CompletedOmrWork {
                        client: job.client,
                        response: empty_resp(),
                        cache_chunked: None,
                        validation_hint_id: None,
                        registered_hint: None,
                    };
                };
                if raw.is_empty()
                    || raw.len() > MAX_OMR_COMPRESSED_DK_BYTES
                    || Hash32(xcr_crypto::sha3_256(&raw)) != *expected_hash
                {
                    return CompletedOmrWork {
                        client: job.client,
                        response: empty_resp(),
                        cache_chunked: None,
                        validation_hint_id: None,
                        registered_hint: None,
                    };
                }
                let Ok(expanded) = DetectionKey::from_compressed_bytes_for_params(&raw, params)
                    .and_then(|dk| {
                        dk.params.validate_production_security()?;
                        Ok(dk)
                    })
                else {
                    return CompletedOmrWork {
                        client: job.client,
                        response: empty_resp(),
                        cache_chunked: None,
                        validation_hint_id: None,
                        registered_hint: None,
                    };
                };
                *lru_dk = Some((job.hint_id, expanded));
            }
            match lru_dk.as_ref() {
                Some((_, dk)) => dk,
                None => {
                    return CompletedOmrWork {
                        client: job.client,
                        response: empty_resp(),
                        cache_chunked: None,
                        validation_hint_id: None,
                        registered_hint: None,
                    };
                }
            }
        }
    };

    let digest_seed = xcr_crypto::derive_node_omr_digest_seed(
        &job.node_seed,
        job.covered_to,
        job.batch.len() as u64,
        &job.hint_id.0,
    );
    let payload_bytes = job
        .batch
        .first()
        .and_then(|item| u32::try_from(item.payload.len()).ok())
        .unwrap_or(0);
    if let Some((epoch, chunk_index)) = job.chunked_request {
        if let Ok(digest) = detect_and_compress(dk_ref, &job.batch, job.k_max, digest_seed) {
            let digest_bytes = digest.to_bytes();
            if !digest_bytes.is_empty() && digest_bytes.len() <= MAX_OMR_DIGEST_CHUNKED_BYTES {
                let response = slice_omr_digest_chunk(
                    epoch,
                    job.hint_id,
                    &digest_bytes,
                    payload_bytes,
                    chunk_index,
                );
                return CompletedOmrWork {
                    client: job.client,
                    response,
                    cache_chunked: Some((epoch, job.hint_id, digest_bytes, payload_bytes)),
                    validation_hint_id: None,
                    registered_hint: None,
                };
            }
        }
        return CompletedOmrWork {
            client: job.client,
            response: empty_resp(),
            cache_chunked: None,
            validation_hint_id: None,
            registered_hint: None,
        };
    }
    let response = match detect_and_compress(dk_ref, &job.batch, job.k_max, digest_seed) {
        Ok(digest) => {
            let digest_bytes = digest.to_bytes();
            if !xcr_wire_protocol::rpc::is_valid_omr_digest_wire_bytes(&digest_bytes) {
                empty_resp()
            } else {
                NodeRpcResponse::OmrDigestResponse {
                    found: true,
                    hint_id: job.hint_id,
                    covered_from_epoch: job.covered_from,
                    covered_to_epoch: job.covered_to,
                    digest_bytes,
                }
            }
        }
        Err(_) => empty_resp(),
    };
    CompletedOmrWork {
        client: job.client,
        response,
        cache_chunked: None,
        validation_hint_id: None,
        registered_hint: None,
    }
}

/// Off-loop final-chunk reassembly, SHA3-256 hashing, `XOMRK2` BFV expansion verification, and
/// bounded compressed disk persistence executed strictly on [`BackgroundOmrWorker`] (`RB1-C1`).
fn run_omr_hint_validation_job(
    mut job: OmrHintValidationJob,
    lru_dk: &mut Option<(Hash32, DetectionKey)>,
) -> CompletedOmrWork {
    let reject = |received_chunks: u16, msg: &str| CompletedOmrWork {
        client: job.client,
        response: NodeRpcResponse::OmrHintChunkAck {
            hint_id: job.hint_id,
            accepted: false,
            complete: false,
            received_chunks: received_chunks.min(job.total_chunks),
            total_chunks: job.total_chunks,
            message: msg.to_owned(),
        },
        cache_chunked: None,
        validation_hint_id: Some(job.hint_id),
        registered_hint: None,
    };
    // Free any previously expanded production key before reassembling up to 96 MiB on the worker.
    *lru_dk = None;

    let total_len = job.total_bytes as usize;
    if total_len == 0 || total_len > MAX_OMR_COMPRESSED_DK_BYTES {
        return reject(job.total_chunks, "rejected: invalid OMR hint byte length");
    }
    let mut combined = Vec::with_capacity(total_len);
    for idx in 0..job.total_chunks {
        // [RB3-L1]: Consume each chunk via `remove(&idx)` so the ~85.5-96 MiB chunk buffers are
        // freed progressively BEFORE `DetectionKey::from_compressed_bytes_for_params` allocates!
        let Some(part) = job.chunks.remove(&idx) else {
            return reject(idx, "rejected: missing chunk in OMR hint reassembly");
        };
        if combined.len().saturating_add(part.len()) > total_len {
            return reject(idx, "rejected: reassembled OMR hint exceeds total_bytes");
        }
        combined.extend_from_slice(&part);
    }
    job.chunks.clear();
    if combined.len() != total_len {
        return reject(
            job.total_chunks,
            "rejected: reassembled OMR hint byte length mismatch",
        );
    }
    let dk_hash = Hash32(xcr_crypto::sha3_256(&combined));
    let Some(detection_key) =
        DetectionKey::from_compressed_bytes_for_params(&combined, &job.params)
            .ok()
            .filter(|dk| dk.params.validate_production_security().is_ok())
    else {
        return reject(
            job.total_chunks,
            "rejected: invalid XOMRK2 compressed DetectionKey",
        );
    };
    if let Err(err) = xcr_secrets::create_owner_only_dir(&job.hints_dir) {
        return reject(
            job.total_chunks,
            &format!("rejected: could not create omr_hints directory: {err}"),
        );
    }
    let path = job
        .hints_dir
        .join(format!("{}.xomrk2", job.hint_id.to_hex()));
    if let Err(err) = xcr_durable_fs::replace_file_durably(&path, &combined) {
        let _ = fs::remove_file(&path);
        return reject(
            job.total_chunks,
            &format!("rejected: could not persist compressed OMR hint: {err}"),
        );
    }
    let compressed_bytes = combined.len() as u64;
    drop(combined);
    // Retain at most 1 decompressed production DetectionKey in the worker's single-slot LRU cache.
    *lru_dk = Some((job.hint_id, detection_key));
    CompletedOmrWork {
        client: job.client,
        response: NodeRpcResponse::OmrHintChunkAck {
            hint_id: job.hint_id,
            accepted: true,
            complete: true,
            received_chunks: job.total_chunks,
            total_chunks: job.total_chunks,
            message: "production XOMRK2 OMR detection hint registered".to_owned(),
        },
        cache_chunked: None,
        validation_hint_id: Some(job.hint_id),
        registered_hint: Some(RegisteredDiskOmrHint {
            hint_id: job.hint_id,
            owner_ip: job.owner_ip,
            strict_loopback: job.strict_loopback,
            active_epoch: job.active_epoch,
            k_max: job.k_max,
            params: job.params,
            detection_key_hash: dk_hash,
            path,
            compressed_bytes,
        }),
    }
}

/// Bounded single-thread background worker executing RNS-BFV `FetchOmrDigest`,
/// `FetchOmrDigestChunk`, and final-chunk `SubmitOmrHintChunk` reassembly/validation/persistence
/// strictly off the main consensus event loop, holding at most 1 expanded production
/// `DetectionKey` in an LRU cache slot (`RB3-HIGH-04`, `CR-12`, `RB1-C1`).
pub(super) struct BackgroundOmrWorker {
    job_tx: Option<mpsc::SyncSender<OmrWorkerJob>>,
    done_rx: mpsc::Receiver<CompletedOmrWork>,
    handle: Option<thread::JoinHandle<()>>,
}

impl BackgroundOmrWorker {
    pub(super) fn spawn() -> io::Result<Self> {
        let (job_tx, job_rx) = mpsc::sync_channel::<OmrWorkerJob>(MAX_OMR_BG_QUEUE);
        let (done_tx, done_rx) = mpsc::channel::<CompletedOmrWork>();
        let handle = thread::Builder::new()
            .name("xcr-omr-worker".to_owned())
            .spawn(move || {
                // Single-slot decompressed production `DetectionKey` LRU cache (`RB1-C1`).
                let mut lru_dk: Option<(Hash32, DetectionKey)> = None;
                while let Ok(job) = job_rx.recv() {
                    let completed = match job {
                        OmrWorkerJob::CompileDigest(djob) => run_omr_digest_job(&djob, &mut lru_dk),
                        OmrWorkerJob::ValidateAndPersistHint(vjob) => {
                            run_omr_hint_validation_job(*vjob, &mut lru_dk)
                        }
                    };
                    if done_tx.send(completed).is_err() {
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

    fn try_enqueue(&self, job: OmrWorkerJob) -> Result<(), &'static str> {
        let Some(tx) = &self.job_tx else {
            return Err("OMR digest worker unavailable");
        };
        match tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(mpsc::TrySendError::Full(_)) => Err("OMR digest worker busy; retry shortly"),
            Err(mpsc::TrySendError::Disconnected(_)) => Err("OMR digest worker unavailable"),
        }
    }

    pub(super) fn drain_completed(&self) -> Vec<CompletedOmrWork> {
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

/// Test helper encoding one [`OmrItem`] (and its [`OmrParams`]) into a self-delimiting `b"XOMI"`
/// shielded-pool note OMR envelope (`S7`: delegates production parameters to
/// `xcr_wire_protocol::rpc::encode_pool_note_omr_item`; test-only profiles supported strictly
/// under `#[cfg(test)]`).
#[cfg(test)]
pub(super) fn encode_pool_note_omr_item(params: &OmrParams, item: &OmrItem) -> Vec<u8> {
    if let Ok(encoded) = xcr_wire_protocol::rpc::encode_pool_note_omr_item(params, item) {
        return encoded;
    }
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

/// Strictly production-hardened `b"XOMI"` decoder delegating 100% to
/// [`xcr_wire_protocol::rpc::decode_pool_note_omr_item`], rejecting any parameters failing
/// [`OmrParams::validate_production_security`] (`S4-09`, `S7`).
pub(super) fn decode_pool_note_omr_item_production(bytes: &[u8]) -> Option<(OmrParams, OmrItem)> {
    xcr_wire_protocol::rpc::decode_pool_note_omr_item(bytes)
        .filter(|wire| wire.params.validate_production_security().is_ok())
        .map(|wire| (wire.params, wire.item))
}

/// Decodes a `b"XOMI"` shielded-pool note OMR item envelope (`S4-09`, `S7`).
///
/// In production builds (`#[cfg(not(test))]`), delegates strictly to
/// [`decode_pool_note_omr_item_production`] and rejects any toy/weak parameters. Test-only
/// [`NODE_WIRE_OMR_PARAMS`] / [`OmrParams::TEST_FAST`] profiles are accepted ONLY under
/// `#[cfg(test)]`.
pub(super) fn decode_pool_note_omr_item(bytes: &[u8]) -> Option<(OmrParams, OmrItem)> {
    if let Some(prod) = decode_pool_note_omr_item_production(bytes) {
        return Some(prod);
    }
    #[cfg(test)]
    {
        let rest = bytes.strip_prefix(&POOL_NOTE_OMR_ITEM_MAGIC)?;
        let mut pos = 0usize;
        let clue_len = u32::from_le_bytes(rest.get(pos..pos + 4)?.try_into().ok()?) as usize;
        pos += 4;
        let clue_bytes = rest.get(pos..pos.checked_add(clue_len)?)?;
        pos += clue_len;

        let (params, clue) = OmrClue::from_bytes_for_params(clue_bytes, &NODE_WIRE_OMR_PARAMS)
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
    #[cfg(not(test))]
    {
        None
    }
}

/// Strictly production-hardened [`DetectionKey`] parser (`S4-09`, `P4-CRIT-01`): pins accepted
/// wire keys to canonical `{PRODUCTION, PRODUCTION_LOW_FP}` parameters so untrusted `(bfv_t, r_max)`
/// payloads cannot trigger `O(d^2 * r_max)` CPU hangs in `xcr_crypto::omr`.
pub(super) fn parse_omr_detection_key_production(bytes: &[u8]) -> Option<DetectionKey> {
    if bytes.is_empty() || bytes.len() > xcr_p2p::rpc::MAX_OMR_CLUE_KEY_BYTES {
        return None;
    }
    let dk = DetectionKey::from_bytes_for_params(bytes, &OmrParams::PRODUCTION)
        .or_else(|_| DetectionKey::from_bytes_for_params(bytes, &OmrParams::PRODUCTION_LOW_FP))
        .ok()?;
    dk.params.validate_production_security().ok()?;
    Some(dk)
}

/// Parses a serialized [`DetectionKey`] sent via `SubmitOmrHint` (`C-C10`, `S4-09`).
///
/// In production builds (`#[cfg(not(test))]`), ONLY accepts parameters passing
/// [`OmrParams::validate_production_security`]. Test-only [`NODE_WIRE_OMR_PARAMS`] and
/// [`OmrParams::TEST_FAST`] keys are accepted strictly under `#[cfg(test)]`.
pub(super) fn parse_omr_detection_key(bytes: &[u8]) -> Option<DetectionKey> {
    if let Some(dk) = parse_omr_detection_key_production(bytes) {
        return Some(dk);
    }
    #[cfg(test)]
    {
        if bytes.is_empty() || bytes.len() > xcr_p2p::rpc::MAX_OMR_CLUE_KEY_BYTES {
            return None;
        }
        DetectionKey::from_bytes_for_params(bytes, &NODE_WIRE_OMR_PARAMS)
            .or_else(|_| DetectionKey::from_bytes_for_params(bytes, &OmrParams::TEST_FAST))
            .ok()
    }
    #[cfg(not(test))]
    {
        None
    }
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
/// (`RB3-MED-03`, `HI-23`, `DM-B2`).
#[derive(Default)]
pub(super) struct PendingSealSidecars {
    pub(super) contract_receipts: Vec<(EpochId, Hash32, Vec<u8>, bool, NodeRpcResponse)>,
    pub(super) stealth_announcements: Vec<(Address, super::StealthAnnouncement)>,
    pub(super) pool_outcomes: Vec<(Hash32, u8, u64)>,
    pub(super) stealth_undo: super::consensus_coordinator::StealthSealUndoLog,
}

impl PendingSealSidecars {
    pub(super) fn clear(&mut self) {
        self.contract_receipts.clear();
        self.stealth_announcements.clear();
        self.pool_outcomes.clear();
        self.stealth_undo.clear();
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
    pub(super) bp_pool: CryptoVerifyPool,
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
    /// Validated RNS-BFV OMR detection hint registry (`C-C10`, `RB1-C1`: production `XOMRK2` keys
    /// live compressed on disk under `omr_hints_dir`, NEVER decompressed in this map).
    pub(super) omr_hints: BTreeMap<Hash32, OmrHintEntry>,
    pub(super) omr_hint_order: VecDeque<Hash32>,
    /// Bounded on-disk directory `<data_dir>/omr_hints/` storing validated compressed `XOMRK2` keys.
    pub(super) omr_hints_dir: PathBuf,
    /// Aggregate compressed disk bytes currently stored in `omr_hints_dir` (`<= omr_hints_disk_cap_bytes`).
    pub(super) omr_hints_disk_bytes: u64,
    /// Configurable aggregate disk cap (defaults to [`MAX_OMR_HINTS_DISK_BYTES`] = 256 MiB).
    pub(super) omr_hints_disk_cap_bytes: u64,
    /// Estimated RAM bytes held by inline (`<= 64 KiB`) hints in `omr_hints`.
    pub(super) omr_hints_inline_ram_bytes: usize,
    /// Configurable aggregate RAM budget (defaults to [`MAX_OMR_HINTS_RAM_BYTES`] = 256 MiB).
    pub(super) omr_hints_ram_cap_bytes: usize,
    /// Completed uploads currently undergoing off-loop validation/persistence on `omr_worker`:
    /// `hint_id -> (owner_ip, compressed_bytes)`.
    pub(super) omr_in_flight_validations: BTreeMap<Hash32, (IpAddr, usize)>,
    /// Bounded in-flight chunked `SubmitOmrHintChunk` (`tag 223`) upload sessions (`CR-12`).
    pub(super) omr_hint_uploads: BTreeMap<Hash32, OmrHintUploadSession>,
    /// Bounded cache of compiled multi-MiB `OmrDigest` buffers for `FetchOmrDigestChunk` (`CR-12`).
    pub(super) omr_chunked_digests: BTreeMap<(EpochId, Hash32), CachedChunkedOmrDigest>,
    /// Per-node, per-boot private entropy seed for `OmrDigestJob.node_seed` (`LO-09`: NEVER
    /// derived from public `genesis_hash`!).
    pub(super) omr_node_seed: [u8; 32],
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
    /// into `self.omr_pool_items` (`C-C10`, `CR-12`), inspecting BOTH raw `b"XOMI"` note bytes
    /// AND `xcr_stark_circuits::pool::EncryptedNote::out_ciphertext` (matching W2C's
    /// `build_spend_tx_with_omr_clue`)!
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
            if let Some(raw_note) = ledger.pq_pool_notes.get(rel) {
                let decoded = decode_pool_note_omr_item(raw_note).or_else(|| {
                    xcr_stark_circuits::pool_tx::note_from_bytes(raw_note)
                        .and_then(|enc| decode_pool_note_omr_item(&enc.out_ciphertext))
                });
                if let Some((params, item)) = decoded {
                    self.push_omr_pool_item(active_epoch.0, params, item);
                }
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
        // S1-13: Normalize non-loopback IPv6 addresses to their `/64` prefix and unwrap
        // IPv4-mapped IPv6 so IID rotation inside a `/64` never bypasses per-IP limits.
        let ip = rate_limit_ip_key(ip);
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
        let ip = rate_limit_ip_key(ip);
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

    /// Current aggregate RAM bytes held across inline `omr_hints`, in-flight `omr_hint_uploads`,
    /// and off-loop `omr_in_flight_validations` (`RB1-C1`).
    pub(super) fn omr_tracked_ram_bytes(&self) -> usize {
        let upload_bytes: usize = self
            .omr_hint_uploads
            .values()
            .fold(0usize, |acc, s| acc.saturating_add(s.received_bytes));
        let validating_bytes: usize = self
            .omr_in_flight_validations
            .values()
            .fold(0usize, |acc, &(_, b)| acc.saturating_add(b));
        self.omr_hints_inline_ram_bytes
            .saturating_add(upload_bytes)
            .saturating_add(validating_bytes)
    }

    fn count_production_hints_for_ip(&self, owner_ip: IpAddr) -> usize {
        let stored = self
            .omr_hints
            .values()
            .filter(|e| e.owner_ip == owner_ip && e.storage.is_production_disk())
            .count();
        let uploading = self
            .omr_hint_uploads
            .values()
            .filter(|s| s.owner_ip == owner_ip)
            .count();
        let validating = self
            .omr_in_flight_validations
            .values()
            .filter(|&&(ip, _)| ip == owner_ip)
            .count();
        stored.saturating_add(uploading).saturating_add(validating)
    }

    fn remove_omr_hint_entry(&mut self, hint_id: &Hash32) {
        if let Some(removed) = self.omr_hints.remove(hint_id) {
            self.omr_hints_inline_ram_bytes = self
                .omr_hints_inline_ram_bytes
                .saturating_sub(removed.storage.inline_ram_bytes());
            if let OmrHintStorage::DiskCompressed {
                path,
                compressed_bytes,
                ..
            } = removed.storage
            {
                self.omr_hints_disk_bytes =
                    self.omr_hints_disk_bytes.saturating_sub(compressed_bytes);
                let _ = fs::remove_file(path);
            }
        }
        self.omr_hint_order.retain(|id| id != hint_id);
    }

    /// Evicts oldest persisted compressed disk OMR hints until `needed_bytes` fits under
    /// `omr_hints_disk_cap_bytes` (`RB1-C1`). Returns `false` if `needed_bytes` alone exceeds cap.
    pub(super) fn evict_oldest_disk_omr_hints_for(&mut self, needed_bytes: u64) -> bool {
        if needed_bytes > self.omr_hints_disk_cap_bytes {
            return false;
        }
        while self.omr_hints_disk_bytes.saturating_add(needed_bytes) > self.omr_hints_disk_cap_bytes
        {
            let oldest_disk = self
                .omr_hint_order
                .iter()
                .find(|id| {
                    self.omr_hints
                        .get(id)
                        .is_some_and(|e| e.storage.is_production_disk())
                })
                .copied();
            let Some(evict_id) = oldest_disk else {
                break;
            };
            self.remove_omr_hint_entry(&evict_id);
        }
        self.omr_hints_disk_bytes.saturating_add(needed_bytes) <= self.omr_hints_disk_cap_bytes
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
        let owner_ip = rate_limit_ip_key(src_ip);
        if !self.allow_omr_submit(owner_ip, now, strict_loopback) {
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
        let estimated_ram = clue_key_bytes.len().saturating_mul(2).max(1);
        if self.omr_tracked_ram_bytes().saturating_add(estimated_ram) > self.omr_hints_ram_cap_bytes
        {
            return NodeRpcResponse::OmrHintAck {
                accepted: false,
                hint_id,
                ready_at_epoch: active_epoch.0,
                message: "rejected: OMR hint aggregate RAM budget exceeded".to_owned(),
            };
        }
        if !strict_loopback {
            let owned_by_ip = self
                .omr_hints
                .values()
                .filter(|e| e.owner_ip == owner_ip)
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
                && let Some(evict) = self.omr_hint_order.get(pos).copied()
            {
                self.remove_omr_hint_entry(&evict);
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
        self.omr_hints_inline_ram_bytes = self
            .omr_hints_inline_ram_bytes
            .saturating_add(estimated_ram);
        self.omr_hints.insert(
            hint_id,
            OmrHintEntry {
                storage: OmrHintStorage::Inline {
                    detection_key,
                    ram_bytes: estimated_ram,
                },
                detection_key_hash: incoming_key_hash,
                owner_ip,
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
        let params = entry.storage.params();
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
        let key_source = match entry.storage {
            OmrHintStorage::Inline { detection_key, .. } => OmrJobKeySource::Inline(detection_key),
            OmrHintStorage::DiskCompressed { path, params, .. } => {
                OmrJobKeySource::DiskCompressed {
                    path,
                    params,
                    expected_hash: entry.detection_key_hash,
                }
            }
        };
        Ok(OmrDigestJob {
            client,
            node_seed: self.omr_node_seed,
            hint_id,
            key_source,
            batch,
            k_max,
            covered_from,
            covered_to,
            chunked_request: None,
        })
    }

    /// Reassembles one chunk of a PRG-compressed `XOMRK2` [`DetectionKey`] uploaded via
    /// `NodeRpcRequest::SubmitOmrHintChunk` (`tag 223` -> `OmrHintChunkAck` `tag 159`, `CR-12`,
    /// `RB1-C1`), enforcing:
    /// - `<= 1` production key per non-loopback IP (`MAX_PRODUCTION_OMR_HINTS_PER_IP`),
    /// - Strict aggregate RAM cap (`<= 256 MiB`) and bounded upload buffer (`<= 96 MiB`),
    /// - Off-loop final-chunk reassembly, SHA3-256 hashing, BFV expansion validation, and
    ///   bounded disk persistence (`<data_dir>/omr_hints/`, `<= 256 MiB` aggregate disk cap)
    ///   entirely on [`BackgroundOmrWorker`]!
    ///
    /// Returns `Some(immediate_ack)` on intermediate chunks or rejection, and `None` on the final
    /// chunk once dispatched off-loop to [`BackgroundOmrWorker`] (reply delivered via
    /// [`Self::drain_ready_omr_digests`]).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn register_omr_hint_chunk_from(
        &mut self,
        client: SocketAddr,
        now: Instant,
        strict_loopback: bool,
        hint_id: Hash32,
        total_bytes: u32,
        chunk_index: u16,
        total_chunks: u16,
        k_max: u16,
        params_profile: u8,
        chunk_data: Vec<u8>,
        active_epoch: EpochId,
    ) -> Option<NodeRpcResponse> {
        let reject = |received_chunks: u16, msg: &str| {
            Some(NodeRpcResponse::OmrHintChunkAck {
                hint_id,
                accepted: false,
                complete: false,
                received_chunks: received_chunks.min(total_chunks),
                total_chunks,
                message: msg.to_owned(),
            })
        };
        let Some(params) = omr_params_for_profile(params_profile) else {
            return reject(0, "rejected: unsupported OMR params_profile");
        };
        if params.validate_production_security().is_err() {
            return reject(0, "rejected: OMR params_profile failed security floor");
        }
        if total_bytes == 0
            || (total_bytes as usize) > MAX_OMR_COMPRESSED_DK_BYTES
            || u64::from(total_bytes) > self.omr_hints_disk_cap_bytes
            || total_chunks == 0
            || total_chunks > MAX_OMR_HINT_CHUNKS
            || chunk_index >= total_chunks
            || k_max == 0
            || usize::from(k_max) > xcr_crypto::omr::MAX_K_MAX
            || chunk_data.is_empty()
            || chunk_data.len() > OMR_WIRE_CHUNK_BYTES
        {
            return reject(0, "rejected: invalid OMR hint chunk bounds");
        }
        if self.omr_hints.contains_key(&hint_id) {
            return Some(NodeRpcResponse::OmrHintChunkAck {
                hint_id,
                accepted: true,
                complete: true,
                received_chunks: total_chunks,
                total_chunks,
                message: "OMR detection hint already registered".to_owned(),
            });
        }
        if self.omr_in_flight_validations.contains_key(&hint_id) {
            return reject(
                total_chunks,
                "rejected: OMR detection hint validation already in progress",
            );
        }
        // Evict stale incomplete upload sessions before enforcing caps.
        self.omr_hint_uploads
            .retain(|_, s| now.saturating_duration_since(s.created_at) < OMR_HINT_UPLOAD_TTL);
        let owner_ip = rate_limit_ip_key(client.ip());

        let in_flight_validation_bytes: usize = self
            .omr_in_flight_validations
            .values()
            .fold(0usize, |acc, &(_, b)| acc.saturating_add(b));
        let total_upload_bytes: usize = self
            .omr_hint_uploads
            .values()
            .fold(0usize, |acc, s| acc.saturating_add(s.received_bytes));

        if !self.omr_hint_uploads.contains_key(&hint_id) {
            if !strict_loopback {
                if self.count_production_hints_for_ip(owner_ip) >= MAX_PRODUCTION_OMR_HINTS_PER_IP {
                    return reject(
                        0,
                        "rejected: per-IP production OMR hint quota exceeded (max 1)",
                    );
                }
                let owned_uploads = self
                    .omr_hint_uploads
                    .values()
                    .filter(|s| s.owner_ip == owner_ip)
                    .count();
                if owned_uploads >= MAX_OMR_HINT_UPLOADS_PER_IP {
                    return reject(0, "rejected: per-IP in-flight OMR upload limit exceeded");
                }
                if !self.allow_omr_submit(owner_ip, now, strict_loopback) {
                    return reject(0, "rejected: OMR hint registration rate limit exceeded");
                }
            }
            if self.omr_hint_uploads.len() >= MAX_OMR_HINT_UPLOAD_SESSIONS {
                return reject(0, "rejected: server OMR upload session table full");
            }
            if total_upload_bytes
                .saturating_add(in_flight_validation_bytes)
                .saturating_add(chunk_data.len())
                > MAX_OMR_UPLOAD_TOTAL_BYTES
                || self
                    .omr_tracked_ram_bytes()
                    .saturating_add(chunk_data.len())
                    > self.omr_hints_ram_cap_bytes
            {
                return reject(0, "rejected: aggregate OMR upload buffer limit exceeded");
            }
            self.omr_hint_uploads.insert(
                hint_id,
                OmrHintUploadSession {
                    owner_ip,
                    total_bytes,
                    total_chunks,
                    k_max,
                    params_profile,
                    chunks: BTreeMap::new(),
                    received_bytes: 0,
                    created_at: now,
                },
            );
        }

        let total_upload_bytes: usize = self
            .omr_hint_uploads
            .values()
            .fold(0usize, |acc, s| acc.saturating_add(s.received_bytes));
        let tracked_ram = self.omr_tracked_ram_bytes();
        let ram_cap = self.omr_hints_ram_cap_bytes;
        let Some(sess) = self.omr_hint_uploads.get_mut(&hint_id) else {
            return reject(0, "rejected: missing OMR upload session");
        };
        if sess.owner_ip != owner_ip
            || sess.total_bytes != total_bytes
            || sess.total_chunks != total_chunks
            || sess.k_max != k_max
            || sess.params_profile != params_profile
        {
            let got = sess.chunks.len() as u16;
            return reject(got, "rejected: OMR hint upload header mismatch");
        }
        if !sess.chunks.contains_key(&chunk_index) {
            if sess.received_bytes.saturating_add(chunk_data.len()) > total_bytes as usize
                || total_upload_bytes
                    .saturating_add(in_flight_validation_bytes)
                    .saturating_add(chunk_data.len())
                    > MAX_OMR_UPLOAD_TOTAL_BYTES
                || tracked_ram.saturating_add(chunk_data.len()) > ram_cap
            {
                let got = sess.chunks.len() as u16;
                return reject(
                    got,
                    "rejected: OMR hint upload exceeds declared total_bytes or RAM cap",
                );
            }
            sess.received_bytes = sess.received_bytes.saturating_add(chunk_data.len());
            sess.chunks.insert(chunk_index, chunk_data);
        }
        let received_chunks = sess.chunks.len() as u16;
        if received_chunks < total_chunks {
            return Some(NodeRpcResponse::OmrHintChunkAck {
                hint_id,
                accepted: true,
                complete: false,
                received_chunks,
                total_chunks,
                message: "OMR hint chunk accepted".to_owned(),
            });
        }

        let Some(finished) = self.omr_hint_uploads.remove(&hint_id) else {
            return reject(0, "rejected: missing completed OMR upload session");
        };
        if finished.received_bytes != finished.total_bytes as usize
            || finished.chunks.len() != usize::from(finished.total_chunks)
        {
            return reject(
                received_chunks,
                "rejected: reassembled OMR hint byte length mismatch",
            );
        }

        // RB1-C1: Offload 96 MiB chunk concatenation, SHA3-256 hashing, XOMRK2 BFV expansion
        // verification, and compressed disk persistence completely onto `BackgroundOmrWorker`!
        let vjob = OmrHintValidationJob {
            client,
            hint_id,
            owner_ip,
            strict_loopback,
            active_epoch,
            k_max: finished.k_max,
            params,
            total_bytes: finished.total_bytes,
            total_chunks: finished.total_chunks,
            chunks: finished.chunks,
            hints_dir: self.omr_hints_dir.clone(),
        };
        match self
            .omr_worker
            .try_enqueue(OmrWorkerJob::ValidateAndPersistHint(Box::new(vjob)))
        {
            Ok(()) => {
                self.omr_in_flight_validations
                    .insert(hint_id, (owner_ip, finished.received_bytes));
                None
            }
            Err(why) => reject(received_chunks, why),
        }
    }

    /// Commits a worker-validated compressed `XOMRK2` disk hint into `self.omr_hints` under strict
    /// per-IP (`<= 1`) and aggregate disk (`<= 256 MiB`, evicting oldest) bounds (`RB1-C1`).
    pub(super) fn commit_validated_disk_omr_hint(
        &mut self,
        reg: RegisteredDiskOmrHint,
    ) -> Result<(), &'static str> {
        if self.omr_hints.contains_key(&reg.hint_id) {
            let _ = fs::remove_file(&reg.path);
            return Err("rejected: OMR hint_id already registered");
        }
        if !reg.strict_loopback
            && self.count_production_hints_for_ip(reg.owner_ip) >= MAX_PRODUCTION_OMR_HINTS_PER_IP
        {
            let _ = fs::remove_file(&reg.path);
            return Err("rejected: per-IP production OMR hint quota exceeded (max 1)");
        }
        if !self.evict_oldest_disk_omr_hints_for(reg.compressed_bytes) {
            let _ = fs::remove_file(&reg.path);
            return Err("rejected: OMR hint exceeds aggregate disk cap");
        }
        if self.omr_hints.len() >= MAX_OMR_HINTS {
            let oldest = self
                .omr_hint_order
                .iter()
                .find(|id| {
                    self.omr_hints
                        .get(id)
                        .is_some_and(|e| e.storage.is_production_disk())
                })
                .or_else(|| self.omr_hint_order.front())
                .copied();
            if let Some(evict_id) = oldest {
                self.remove_omr_hint_entry(&evict_id);
            } else {
                let _ = fs::remove_file(&reg.path);
                return Err("rejected: OMR hint registry is full");
            }
        }
        self.omr_hint_order.push_back(reg.hint_id);
        self.omr_hints_disk_bytes = self
            .omr_hints_disk_bytes
            .saturating_add(reg.compressed_bytes);
        self.omr_hints.insert(
            reg.hint_id,
            OmrHintEntry {
                storage: OmrHintStorage::DiskCompressed {
                    path: reg.path,
                    compressed_bytes: reg.compressed_bytes,
                    params: reg.params,
                },
                detection_key_hash: reg.detection_key_hash,
                owner_ip: reg.owner_ip,
                from_epoch: 0,
                max_matches: reg.k_max,
                fee: Amount::ZERO,
                registered_at_epoch: reg.active_epoch.0,
            },
        );
        Ok(())
    }

    /// Serves a cached chunk of a compiled `OmrDigest` (`FetchOmrDigestChunk`, `tag 224` ->
    /// `OmrDigestChunk` `tag 160`, `CR-12`), or enqueues an off-loop compilation job onto
    /// [`BackgroundOmrWorker`] on cache miss without stalling the main consensus event loop!
    #[allow(clippy::too_many_arguments)]
    pub(super) fn fetch_or_enqueue_omr_digest_chunk(
        &mut self,
        client: SocketAddr,
        ledger: &PersistentLedger,
        active_epoch: EpochId,
        epoch: EpochId,
        hint_id: Hash32,
        chunk_index: u16,
        now: Instant,
    ) -> Option<NodeRpcResponse> {
        self.omr_chunked_digests
            .retain(|_, c| now.saturating_duration_since(c.cached_at) < OMR_CHUNKED_DIGEST_TTL);
        if let Some(cached) = self.omr_chunked_digests.get(&(epoch, hint_id)) {
            return Some(slice_omr_digest_chunk(
                epoch,
                hint_id,
                &cached.digest_bytes,
                cached.payload_bytes,
                chunk_index,
            ));
        }
        let empty = NodeRpcResponse::OmrDigestChunk {
            epoch,
            hint_id,
            total_bytes: 0,
            chunk_index: 0,
            total_chunks: 0,
            payload_bytes: 0,
            chunk_data: Vec::new(),
        };
        let mut job = match self.build_omr_digest_job(
            client,
            ledger,
            active_epoch,
            hint_id,
            epoch.0,
            epoch.0,
        ) {
            Ok(j) => j,
            Err(_) => return Some(empty),
        };
        job.chunked_request = Some((epoch, chunk_index));
        match self
            .omr_worker
            .try_enqueue(OmrWorkerJob::CompileDigest(Box::new(job)))
        {
            Ok(()) => None,
            Err(_) => Some(empty),
        }
    }

    /// Caches a newly compiled chunked `OmrDigest` under bounded entry & RAM limits (`CR-12`).
    pub(super) fn cache_chunked_omr_digest(
        &mut self,
        epoch: EpochId,
        hint_id: Hash32,
        digest_bytes: Vec<u8>,
        payload_bytes: u32,
        now: Instant,
    ) {
        if digest_bytes.is_empty() || digest_bytes.len() > MAX_OMR_DIGEST_CHUNKED_BYTES {
            return;
        }
        self.omr_chunked_digests
            .retain(|_, c| now.saturating_duration_since(c.cached_at) < OMR_CHUNKED_DIGEST_TTL);
        loop {
            let total_bytes: usize = self
                .omr_chunked_digests
                .values()
                .map(|c| c.digest_bytes.len())
                .sum();
            if self.omr_chunked_digests.len() < MAX_OMR_CHUNKED_DIGEST_CACHE
                && total_bytes.saturating_add(digest_bytes.len())
                    <= MAX_OMR_CHUNKED_DIGEST_TOTAL_BYTES
            {
                break;
            }
            let Some(oldest) = self
                .omr_chunked_digests
                .iter()
                .min_by_key(|(_, c)| c.cached_at)
                .map(|(&k, _)| k)
            else {
                break;
            };
            self.omr_chunked_digests.remove(&oldest);
        }
        self.omr_chunked_digests.insert(
            (epoch, hint_id),
            CachedChunkedOmrDigest {
                digest_bytes,
                payload_bytes,
                cached_at: now,
            },
        );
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
        match self
            .omr_worker
            .try_enqueue(OmrWorkerJob::CompileDigest(Box::new(job)))
        {
            Ok(()) => None,
            Err(why) => Some(NodeRpcResponse::error_clamped(why)),
        }
    }

    /// Drains all completed background RNS-BFV OMR digest & hint-validation replies, caching any
    /// newly compiled chunked digests and committing validated disk-backed `XOMRK2` hints under
    /// strict per-IP and aggregate disk caps (`RB3-HIGH-04`, `CR-12`, `RB1-C1`).
    pub(super) fn drain_ready_omr_digests(&mut self) -> Vec<(SocketAddr, NodeRpcResponse)> {
        let now = Instant::now();
        let completed = self.omr_worker.drain_completed();
        let mut out = Vec::with_capacity(completed.len());
        for mut work in completed {
            if let Some(val_id) = work.validation_hint_id {
                self.omr_in_flight_validations.remove(&val_id);
            }
            if let Some(reg) = work.registered_hint {
                let reg_hint_id = reg.hint_id;
                if let Err(msg) = self.commit_validated_disk_omr_hint(reg) {
                    work.response = NodeRpcResponse::OmrHintChunkAck {
                        hint_id: reg_hint_id,
                        accepted: false,
                        complete: false,
                        received_chunks: 0,
                        total_chunks: 0,
                        message: msg.to_owned(),
                    };
                }
            }
            if let Some((epoch, hint_id, digest_bytes, payload_bytes)) = work.cache_chunked {
                self.cache_chunked_omr_digest(epoch, hint_id, digest_bytes, payload_bytes, now);
            }
            out.push((work.client, work.response));
        }
        out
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
        let mut lru = None;
        match self.build_omr_digest_job(dummy, ledger, active_epoch, hint_id, from_epoch, to_epoch)
        {
            Ok(job) => run_omr_digest_job(&job, &mut lru).response,
            Err(resp) => *resp,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_omr_validation_job(
        total_bytes: u32,
        total_chunks: u16,
        chunks: BTreeMap<u16, Vec<u8>>,
    ) -> OmrHintValidationJob {
        let client: SocketAddr = "127.0.0.1:41001".parse().expect("loopback");
        OmrHintValidationJob {
            client,
            hint_id: Hash32([0x5a; 32]),
            owner_ip: client.ip(),
            strict_loopback: true,
            active_epoch: EpochId(1),
            k_max: 4,
            params: omr_params_for_profile(xcr_wire_protocol::rpc::OMR_PARAMS_PROFILE_PRODUCTION)
                .expect("production params"),
            total_bytes,
            total_chunks,
            chunks,
            hints_dir: std::env::temp_dir().join(format!(
                "xcr_rb3_l1_omr_{}_{:?}",
                std::process::id(),
                std::thread::current().id()
            )),
        }
    }

    #[test]
    fn rb3_l1_omr_hint_validation_consumes_chunks_progressively_and_validates_bounds() {
        // 1. Multi-chunk reassembly consumes all 4 chunks progressively and reaches XOMRK2
        //    decoding (rejecting the synthetic payload as invalid XOMRK2, NOT missing chunk).
        let mut chunks = BTreeMap::new();
        chunks.insert(0, vec![0xAA; 128]);
        chunks.insert(1, vec![0xBB; 128]);
        chunks.insert(2, vec![0xCC; 128]);
        chunks.insert(3, vec![0xDD; 64]);
        let mut lru = None;
        let out = run_omr_hint_validation_job(mk_omr_validation_job(448, 4, chunks), &mut lru);
        assert!(lru.is_none());
        match out.response {
            NodeRpcResponse::OmrHintChunkAck {
                accepted: false,
                complete: false,
                received_chunks: 4,
                total_chunks: 4,
                message,
                ..
            } => assert!(
                message.contains("invalid XOMRK2"),
                "expected XOMRK2 decode error after progressive reassembly, got: {message}"
            ),
            other => panic!("unexpected response: {other:?}"),
        }

        // 2. Missing middle chunk fails closed at exact missing chunk index.
        let mut missing_chunks = BTreeMap::new();
        missing_chunks.insert(0, vec![1u8; 32]);
        missing_chunks.insert(1, vec![2u8; 32]);
        missing_chunks.insert(3, vec![4u8; 32]);
        let out_missing =
            run_omr_hint_validation_job(mk_omr_validation_job(128, 4, missing_chunks), &mut lru);
        match out_missing.response {
            NodeRpcResponse::OmrHintChunkAck {
                accepted: false,
                received_chunks: 2,
                message,
                ..
            } => assert!(message.contains("missing chunk"), "got: {message}"),
            other => panic!("unexpected response: {other:?}"),
        }

        // 3. Oversize chunk exceeding total_bytes fails closed before exceeding capacity.
        let mut over_chunks = BTreeMap::new();
        over_chunks.insert(0, vec![1u8; 64]);
        over_chunks.insert(1, vec![2u8; 64]);
        let out_over =
            run_omr_hint_validation_job(mk_omr_validation_job(100, 2, over_chunks), &mut lru);
        match out_over.response {
            NodeRpcResponse::OmrHintChunkAck {
                accepted: false,
                message,
                ..
            } => assert!(message.contains("exceeds total_bytes"), "got: {message}"),
            other => panic!("unexpected response: {other:?}"),
        }

        // 4. Undersize sum fails closed with byte length mismatch.
        let mut short_chunks = BTreeMap::new();
        short_chunks.insert(0, vec![1u8; 32]);
        short_chunks.insert(1, vec![2u8; 32]);
        let out_short =
            run_omr_hint_validation_job(mk_omr_validation_job(100, 2, short_chunks), &mut lru);
        match out_short.response {
            NodeRpcResponse::OmrHintChunkAck {
                accepted: false,
                message,
                ..
            } => assert!(message.contains("byte length mismatch"), "got: {message}"),
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
