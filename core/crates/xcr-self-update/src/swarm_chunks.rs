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

//! Release chunks: taking them from the operator and from peers, checking each against the
//! manifest, serving them on under per-peer and global rate limits, rotating away from stalled or
//! malicious peers, and offloading `--self-check` + `--constitution-report` verification onto a
//! background worker thread so the node's consensus event loop is never blocked (`WAL Audit C-10`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Pure `32 KiB` Merkle chunk verification, missing-chunk tracking,
//!   and final binary assembly delegate solely to
//!   `xcr_wire_protocol::update_machine::SwarmChunkAssembler`; this module retains only OS chunk
//!   disk staging, peer-rotation penalties, rate-limited serving, and background worker dispatch.

use std::sync::mpsc::{self, TryRecvError};
use std::thread;

use super::*;

/// Maximum stalled/bad chunk peer penalty entries tracked per active download.
const MAX_PENALIZED_CHUNK_PEERS: usize = 512;
/// Maximum peer `SwarmBitfieldWire` entries tracked per active download (`512 * 256 B = 128 KiB`).
const MAX_TRACKED_PEER_BITFIELDS: usize = 512;
/// Hard cap on tracked peers inside `PendingSeederBitfield::advertised_peers` and
/// `ActiveSwarmDownload::bitfield_advertised_peers` (`MD-13`), preventing unbounded growth under
/// continuous peer churn.
pub const MAX_PENDING_SEEDER_ADVERTISED_PEERS: usize = 4_096;
/// Maximum `SwarmBitfield` messages emitted per `poll_swarm_requests` pass to avoid bursty ticks.
const MAX_BITFIELD_BROADCAST_PEERS_PER_POLL: usize = 16;
/// Refresh our advertised `SwarmBitfield` after receiving this many new chunks (or every 2s).
const BITFIELD_REBROADCAST_MIN_CHUNKS: u32 = 4;
const BITFIELD_REBROADCAST_INTERVAL: Duration = Duration::from_secs(2);
/// Base backoff duration when a peer times out on a chunk request (doubles per strike up to 60s).
const TIMEOUT_BACKOFF_BASE_SECS: u64 = 2;
/// Maximum backoff duration for a stalled or corrupt chunk peer (60s).
const MAX_PEER_BACKOFF_SECS: u64 = 60;
/// Strikes added immediately when a peer delivers a chunk failing Merkle verification.
const CORRUPT_CHUNK_STRIKES: u32 = 3;

/// Wave-0 canary origin-seeder slot ceiling out of `10_000` (`0.01%` of nodes when
/// `estimated_network_nodes == 0`, `[S3-08]`).
pub const HTTPS_WAVE_CANARY_SLOT_LIMIT: u32 = 1;
/// Target total global Wave-0 HTTPS origin seeders across any network size (`S4-08`):
/// `P_wave0 = min(0.01, TARGET_ORIGIN_SEEDERS / max(1, N_est))`, keeping Wave-0 origin hits
/// around `~64` nodes total even at `1,000,000,000` nodes (eliminating `1.7–15.2 Tbps` origin
/// thundering herds).
pub const TARGET_ORIGIN_SEEDERS: u64 = 64;
/// Minimum zero-progress stall window for Wave-0 (`0.01%`) canary origin seeders (`15s`, strictly
/// `> 10s` so 0% of nodes ever fire HTTPS fallback at `t = 10s`).
pub const HTTPS_CANARY_STALL_MIN_SECS: u64 = 15;
/// Maximum zero-progress stall window for Wave-0 (`0.01%`) canary origin seeders (`45s`).
pub const HTTPS_CANARY_STALL_MAX_SECS: u64 = 45;
/// Minimum randomized P2P stall window for non-canary Waves `1..=6` (`120s`, `[S3-08]`).
pub const HTTPS_STALL_MIN_SECS: u64 = 120;
/// Maximum randomized P2P stall window for non-canary Waves `1..=6` (`900s`, `[S3-08]`).
pub const HTTPS_STALL_MAX_SECS: u64 = 900;
/// Maximum failed HTTPS fallback attempts per download before tripping the origin circuit breaker.
pub const MAX_HTTPS_FALLBACK_ATTEMPTS: u32 = 3;
/// Base exponential backoff (seconds) after a failed HTTPS fallback attempt (`300s -> 600s -> 1200s`).
const HTTPS_RETRY_BACKOFF_BASE_SECS: u64 = 300;
/// Deterministic jitter span (seconds) added to HTTPS retry backoff (`0..=180s`).
const HTTPS_RETRY_JITTER_SECS: u64 = 180;
/// Maximum exponential HTTPS retry backoff ceiling (`2,400s` = 40 min).
const HTTPS_RETRY_BACKOFF_MAX_SECS: u64 = 2_400;

/// Deterministic staggered canary-wave & randomized P2P stall-window policy governing HTTPS
/// fallback (`[S3-08]`, `S4-08`).
///
/// Defeats the 1B-node `1.7–15.2 Tbps` HTTPS origin thundering herd:
/// - **Wave 0 (scale-capped origin seeders):** when `estimated_network_nodes > 0`, probability is
///   `P_wave0 = min(0.01, TARGET_ORIGIN_SEEDERS / max(1, N_est))` (`~64` total nodes globally even
///   at `N_est = 1,000,000,000`!); when `estimated_network_nodes == 0`, defaults conservatively to
///   `0.01%` (`1 / 10_000`). Earliest HTTPS fallback runs after `15s..=45s` stall when no P2P
///   peer holds chunks, immediately seeding the P2P swarm with `SwarmBitfieldWire`.
/// - **Waves 1..=6 (`>= 99%` of nodes):** deterministic exponential wave delay (`2m..160m`)
///   derived from `H(node_id || build_number || release_digest)` PLUS a randomized zero-progress
///   P2P stall window (`120s..=900s`).
/// - **Swarm-first suppression:** HTTPS fallback is strictly suppressed whenever ANY healthy P2P
///   peer advertises a missing chunk via `SwarmBitfieldWire` or swarm progress is advancing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpsFallbackSchedule {
    /// Deterministic wave slot in `0..10_000` derived from `H(node_id || build || release_digest)`.
    pub wave_slot: u32,
    /// Staggered rollout tier (`0` = scale-capped origin seeder, `1..=6` = exponential P2P waves).
    pub wave_tier: u8,
    /// Minimum elapsed time since download start before this node's HTTPS wave opens.
    pub wave_delay: Duration,
    /// Minimum continuous zero-progress P2P stall window required before HTTPS fallback may run.
    pub stall_window: Duration,
}

impl HttpsFallbackSchedule {
    /// Computes this node's deterministic HTTPS fallback wave & stall window from
    /// `H(node_id || build_number || release_digest)` using the default conservative Wave-0 rate
    /// (`estimated_network_nodes = 0`, `[S3-08]`).
    #[must_use]
    pub fn for_node(node_id: &Address, build_number: u64, release_digest: &Hash32) -> Self {
        Self::for_node_at_scale(node_id, build_number, release_digest, 0)
    }

    /// Computes this node's scale-aware deterministic HTTPS fallback wave & stall window
    /// (`S4-08`): when `estimated_network_nodes > 0`, scales Wave-0 probability to
    /// `min(0.01, TARGET_ORIGIN_SEEDERS / max(1, N_est))` so at most `~64` origin seeders hit
    /// HTTPS globally even at `1,000,000,000` nodes!
    #[must_use]
    pub fn for_node_at_scale(
        node_id: &Address,
        build_number: u64,
        release_digest: &Hash32,
        estimated_network_nodes: u64,
    ) -> Self {
        let digest = xcr_crypto::domain_hash(
            "XCR.SWARM.HTTPS_WAVE.V1",
            &[
                node_id.as_bytes(),
                &build_number.to_le_bytes(),
                release_digest.as_bytes(),
            ],
        );
        let d = &digest.0;
        let wave_slot = u32::from_le_bytes([d[0], d[1], d[2], d[3]]) % 10_000;
        let wave_u64 = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
        let jitter_a = u64::from_le_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
        let jitter_b = u64::from_le_bytes([d[16], d[17], d[18], d[19], d[20], d[21], d[22], d[23]]);

        let is_wave0 = if estimated_network_nodes == 0 {
            wave_slot < HTTPS_WAVE_CANARY_SLOT_LIMIT
        } else {
            let n_est = u128::from(estimated_network_nodes.max(1));
            let within_one_percent = u128::from(wave_u64).saturating_mul(100) < (1u128 << 64);
            let within_target_seeders = u128::from(wave_u64).saturating_mul(n_est)
                < u128::from(TARGET_ORIGIN_SEEDERS).saturating_mul(1u128 << 64);
            within_one_percent && within_target_seeders
        };

        let (wave_tier, wave_delay_secs, stall_secs) = if is_wave0 {
            // Wave 0 (scale-capped ~64 global origin seeders): fetch first (after 15s..=45s) and seed P2P.
            let canary_span = HTTPS_CANARY_STALL_MAX_SECS - HTTPS_CANARY_STALL_MIN_SECS + 1;
            (
                0u8,
                jitter_a % 30,
                HTTPS_CANARY_STALL_MIN_SECS + (jitter_b % canary_span),
            )
        } else if wave_slot < 10 {
            // Wave 1 (`0.09%`): 2m..4m wave delay, 120s..=300s stall window.
            (
                1u8,
                120 + (jitter_a % 120),
                HTTPS_STALL_MIN_SECS + (jitter_b % 181),
            )
        } else if wave_slot < 100 {
            // Wave 2 (`0.90%`): 5m..10m wave delay, 180s..=420s stall window.
            (2u8, 300 + (jitter_a % 300), 180 + (jitter_b % 241))
        } else if wave_slot < 500 {
            // Wave 3 (`4.00%`): 10m..20m wave delay, 240s..=600s stall window.
            (3u8, 600 + (jitter_a % 600), 240 + (jitter_b % 361))
        } else if wave_slot < 2_000 {
            // Wave 4 (`15.00%`): 20m..40m wave delay, 300s..=780s stall window.
            (4u8, 1_200 + (jitter_a % 1_200), 300 + (jitter_b % 481))
        } else if wave_slot < 5_000 {
            // Wave 5 (`30.00%`): 40m..80m wave delay, 420s..=900s stall window.
            (
                5u8,
                2_400 + (jitter_a % 2_400),
                (420 + (jitter_b % 481)).min(HTTPS_STALL_MAX_SECS),
            )
        } else {
            // Wave 6 (`50.00%`): 80m..160m wave delay, 480s..=900s stall window.
            (
                6u8,
                4_800 + (jitter_a % 4_800),
                (480 + (jitter_b % 421)).min(HTTPS_STALL_MAX_SECS),
            )
        };

        Self {
            wave_slot,
            wave_tier,
            wave_delay: Duration::from_secs(wave_delay_secs),
            stall_window: Duration::from_secs(stall_secs),
        }
    }

    /// Returns `true` iff this node's staggered wave delay AND zero-progress stall window have
    /// BOTH elapsed AND no healthy P2P peer currently advertises any missing chunk (`[S3-08]`).
    #[must_use]
    pub fn is_eligible(
        &self,
        elapsed_since_start: Duration,
        elapsed_since_progress: Duration,
        any_healthy_peer_advertises_missing: bool,
    ) -> bool {
        if any_healthy_peer_advertises_missing {
            return false;
        }
        elapsed_since_start >= self.wave_delay && elapsed_since_progress >= self.stall_window
    }

    /// Computes hard jittered exponential backoff after `failure_count` consecutive HTTPS fallback
    /// failures (`300s -> 600s -> 1,200s -> 2,400s` + deterministic `0..=180s` jitter).
    #[must_use]
    pub fn retry_backoff(
        &self,
        failure_count: u32,
        node_id: &Address,
        release_digest: &Hash32,
    ) -> Duration {
        let shift = failure_count.saturating_sub(1).min(4);
        let base = HTTPS_RETRY_BACKOFF_BASE_SECS
            .saturating_mul(1u64 << shift)
            .min(HTTPS_RETRY_BACKOFF_MAX_SECS);
        let h = xcr_crypto::domain_hash(
            "XCR.SWARM.HTTPS_BACKOFF.V1",
            &[
                node_id.as_bytes(),
                release_digest.as_bytes(),
                &failure_count.to_le_bytes(),
            ],
        );
        let hb = &h.0;
        let jitter = u64::from_le_bytes([hb[0], hb[1], hb[2], hb[3], hb[4], hb[5], hb[6], hb[7]])
            % (HTTPS_RETRY_JITTER_SECS + 1);
        Duration::from_secs(base.saturating_add(jitter))
    }
}

pub(super) fn compute_chunk_tie_key(selection_seed: &Hash32, chunk_index: u32) -> u64 {
    let h = xcr_crypto::domain_hash(
        "XCR.SWARM.RAREST_TIE.V1",
        &[selection_seed.as_bytes(), &chunk_index.to_le_bytes()],
    );
    let hb = &h.0;
    u64::from_le_bytes([hb[0], hb[1], hb[2], hb[3], hb[4], hb[5], hb[6], hb[7]])
}

fn build_swarm_bitfield(
    build_number: u64,
    target: PlatformTarget,
    total_chunks: u32,
    chunks: impl IntoIterator<Item = u32>,
) -> Option<SwarmBitfieldWire> {
    let mut bf = SwarmBitfieldWire::new(build_number, target.as_str().to_owned(), total_chunks)?;
    for idx in chunks {
        let _ = bf.set_chunk(idx);
    }
    bf.is_canonical().then_some(bf)
}

fn clear_bitfield_chunk(bf: &mut SwarmBitfieldWire, index: u32) {
    if index >= bf.total_chunks {
        return;
    }
    let byte_idx = (index / 8) as usize;
    let bit = 1u8 << (index % 8);
    if let Some(slot) = bf.bitfield.get_mut(byte_idx) {
        *slot &= !bit;
    }
}

fn penalize_chunk_peer(
    penalties: &mut BTreeMap<SocketAddr, (u32, Instant)>,
    peer: SocketAddr,
    added_strikes: u32,
    now: Instant,
) {
    if !penalties.contains_key(&peer) && penalties.len() >= MAX_PENALIZED_CHUNK_PEERS {
        penalties.retain(|_, (_, until)| *until > now);
        if penalties.len() >= MAX_PENALIZED_CHUNK_PEERS
            && let Some(oldest) = penalties.keys().next().copied()
        {
            penalties.remove(&oldest);
        }
    }
    let entry = penalties.entry(peer).or_insert((0, now));
    entry.0 = entry.0.saturating_add(added_strikes);
    let backoff_secs = if added_strikes >= CORRUPT_CHUNK_STRIKES {
        MAX_PEER_BACKOFF_SECS
    } else {
        let shift = entry.0.saturating_sub(1).min(5);
        TIMEOUT_BACKOFF_BASE_SECS
            .saturating_mul(1u64 << shift)
            .min(MAX_PEER_BACKOFF_SECS)
    };
    entry.1 = now + Duration::from_secs(backoff_secs);
}

/// Populates an already-authorized [`SwarmChunkAssembler`] with all verified `32 KiB` chunks of
/// `bytes` (works for both keyholder-signed and keyholder-free Phase 2 manifests).
pub(super) fn populate_completed_assembler(
    mut assembler: SwarmChunkAssembler,
    bytes: &[u8],
    tree: &BinaryChunkTree,
) -> Option<SwarmChunkAssembler> {
    for idx in 0..tree.total_chunks() {
        let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
        let end = ((idx as usize + 1) * NODE_RELEASE_CHUNK_BYTES).min(bytes.len());
        let proof = tree.prove(idx)?;
        assembler
            .ingest_chunk(idx, bytes[start..end].to_vec(), &proof)
            .ok()?;
    }
    assembler.is_complete().then_some(assembler)
}

/// Builds a fully populated, verified [`SwarmChunkAssembler`] for an already-verified signed
/// binary image (used for tests and Gate 3 of [`authorize_binary_swap`]).
#[cfg(test)]
pub(super) fn build_completed_assembler(
    manifest: &NodeReleaseManifest,
    authority: &ReleaseAuthority,
    target: PlatformTarget,
    bytes: &[u8],
    tree: &BinaryChunkTree,
) -> Option<SwarmChunkAssembler> {
    let assembler = SwarmChunkAssembler::from_node_manifest(manifest, authority, target).ok()?;
    populate_completed_assembler(assembler, bytes, tree)
}

impl NodeSwarmUpdater {
    /// Handles an operator/CI `SeedNodeReleaseChunk` RPC, delegating `32 KiB` Merkle chunk
    /// verification, missing-chunk tracking, and final byte assembly to [`SwarmChunkAssembler`]
    /// while persisting staged part files under `<data_dir>/releases/build-<N>/<target>.parts`.
    pub fn ingest_rpc_seed_chunk(
        &mut self,
        wire: &SeedNodeReleaseChunkWire,
        active_epoch: u64,
    ) -> Result<(bool, bool, String), String> {
        let mut newly_announced = false;
        if !wire.manifest_text.trim().is_empty() {
            newly_announced = self.ingest_manifest(&wire.manifest_text, active_epoch)?;
        }
        let target = PlatformTarget::parse(&wire.target)
            .ok_or_else(|| format!("unsupported platform target `{}`", wire.target))?;
        let Some((build, manifest)) = self
            .manifests
            .iter()
            .rev()
            .find(|(_, m)| {
                (!wire.manifest_text.trim().is_empty()
                    && NodeReleaseManifest::from_manifest_text(&wire.manifest_text)
                        .is_some_and(|parsed| parsed.build_number == m.build_number))
                    || wire.manifest_text.trim().is_empty()
            })
            .map(|(&b, m)| (b, m.clone()))
        else {
            return Err("send manifest_text on chunk 0 before seeding binary chunks".to_owned());
        };
        let art = manifest.artifacts.get(&target).cloned().ok_or_else(|| {
            format!(
                "manifest build {build} has no `{}` artifact",
                target.as_str()
            )
        })?;
        if wire.total_chunks != art.total_chunks() {
            return Err("chunk count does not match signed manifest byte_len".to_owned());
        }

        let key = (build, target);
        if !self.rpc_seed_assemblers.contains_key(&key) {
            let asm = self
                .new_chunk_assembler_for(&manifest, target, active_epoch)
                .map_err(|err| format!("failed initializing chunk assembler: {err}"))?;
            self.rpc_seed_assemblers.insert(key, asm);
        }
        let is_complete = {
            let Some(assembler) = self.rpc_seed_assemblers.get_mut(&key) else {
                return Err("chunk assembler missing after insertion".to_owned());
            };
            let ingest_res = assembler.ingest_chunk(
                wire.chunk_index,
                wire.chunk_bytes.clone(),
                &wire.merkle_proof,
            );
            match ingest_res {
                Ok(_) | Err(ChunkAssemblyError::DuplicateChunk(_)) => {}
                Err(e) => {
                    return Err(format!(
                        "Merkle proof verification failed for chunk {}/{}: {e}",
                        wire.chunk_index, wire.total_chunks
                    ));
                }
            }
            assembler.is_complete()
        };

        // Persist the verified chunk on disk for crash-resilient staging.
        let part_dir = self
            .build_dir(build)
            .join(format!("{}.parts", target.as_str()));
        fs::create_dir_all(&part_dir).map_err(|e| e.to_string())?;
        let chunk_path = part_dir.join(format!("{:06}.chunk", wire.chunk_index));
        crate::binary_swap::ensure_not_symlink(&chunk_path).map_err(|e| e.to_string())?;
        fs::write(&chunk_path, &wire.chunk_bytes).map_err(|e| e.to_string())?;

        if is_complete {
            let Some(completed) = self.rpc_seed_assemblers.remove(&key) else {
                return Err("chunk assembler missing on completion".to_owned());
            };
            let assembled = completed
                .assemble_verified()
                .map_err(|e| format!("assembled binary verification failed: {e}"))?;
            let _ = fs::remove_dir_all(&part_dir);
            self.verified_assemblers.insert(key, completed);
            let msg = self.finalize_assembled_binary(build, target, &art, assembled)?;
            return Ok((newly_announced, true, msg));
        }

        // Cross-restart fallback: if earlier chunks were persisted on disk before a restart,
        // verify the complete image through `SwarmChunkAssembler` once all files exist.
        let all_on_disk =
            (0..wire.total_chunks).all(|idx| part_dir.join(format!("{idx:06}.chunk")).exists());
        if !all_on_disk {
            return Ok((
                newly_announced,
                false,
                format!(
                    "verified chunk {}/{} for build {build} ({})",
                    wire.chunk_index + 1,
                    wire.total_chunks,
                    target.as_str()
                ),
            ));
        }

        let mut disk_bytes = Vec::with_capacity(art.byte_len as usize);
        for idx in 0..wire.total_chunks {
            let part = fs::read(part_dir.join(format!("{idx:06}.chunk")))
                .map_err(|e| format!("read chunk {idx}: {e}"))?;
            disk_bytes.extend_from_slice(&part);
        }
        let tree = BinaryChunkTree::build(&disk_bytes)
            .ok_or_else(|| "failed building chunk Merkle tree from disk parts".to_owned())?;
        let base_asm = self
            .new_chunk_assembler_for(&manifest, target, active_epoch)
            .map_err(|err| format!("failed initializing chunk assembler: {err}"))?;
        let completed = populate_completed_assembler(base_asm, &disk_bytes, &tree).ok_or_else(|| {
            format!(
                "assembled binary for build {build} ({}) failed SwarmChunkAssembler verification",
                target.as_str()
            )
        })?;
        let assembled = completed
            .assemble_verified()
            .map_err(|e| format!("assembled binary verification failed: {e}"))?;
        self.rpc_seed_assemblers.remove(&key);
        let _ = fs::remove_dir_all(&part_dir);
        self.verified_assemblers.insert(key, completed);
        let msg = self.finalize_assembled_binary(build, target, &art, assembled)?;
        Ok((newly_announced, true, msg))
    }

    /// Processes an incoming `P2pMessage::ReleaseChunkData` from `from_peer`, delegating chunk
    /// verification, missing-chunk tracking, and final byte assembly to [`SwarmChunkAssembler`]
    /// while penalizing bad chunk peers so future requests rotate away from them (`WAL Audit C-10`).
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_p2p_chunk_from(
        &mut self,
        from_peer: Option<SocketAddr>,
        build_number: u64,
        target_str: &str,
        chunk_index: u32,
        total_chunks: u32,
        chunk_bytes: Vec<u8>,
        merkle_proof: Vec<Hash32>,
    ) -> Result<bool, String> {
        let Some(target) = PlatformTarget::parse(target_str) else {
            return Err("unknown platform target".to_owned());
        };
        let Some(dl) = self.active_download.as_mut() else {
            return Ok(false);
        };
        if dl.build_number != build_number
            || dl.target != target
            || dl.assembler.total_chunks() != total_chunks
        {
            return Ok(false);
        }
        let now = Instant::now();
        let tracked_peer = dl.in_flight.get(&chunk_index).map(|&(p, _)| p);
        let matches_in_flight = from_peer.is_none() || from_peer == tracked_peer;
        match dl
            .assembler
            .ingest_chunk(chunk_index, chunk_bytes.clone(), &merkle_proof)
        {
            Err(ChunkAssemblyError::DuplicateChunk(_)) => {
                if matches_in_flight {
                    dl.in_flight.remove(&chunk_index);
                }
                Ok(false)
            }
            Err(e) => {
                // Only clear the in-flight slot if the corrupted chunk came from the tracked peer
                // (or an unspecified peer) so unsolicited rogue packets cannot cancel honest
                // in-flight requests (`SC-HIGH-05`).
                if matches_in_flight {
                    dl.in_flight.remove(&chunk_index);
                }
                if let Some(bad_peer) = from_peer.or(tracked_peer) {
                    penalize_chunk_peer(
                        &mut dl.peer_penalties,
                        bad_peer,
                        CORRUPT_CHUNK_STRIKES,
                        now,
                    );
                }
                Err(format!(
                    "rejected corrupted P2P chunk {chunk_index}/{total_chunks} for build {build_number}: {e}"
                ))
            }
            Ok(ChunkIngestStatus::Accepted { .. }) => {
                dl.in_flight.remove(&chunk_index);
                dl.last_progress_at = now;
                dl.relay_chunks
                    .insert(chunk_index, (chunk_bytes, merkle_proof));
                dl.chunks_since_last_bitfield_broadcast =
                    dl.chunks_since_last_bitfield_broadcast.saturating_add(1);
                if let Some(peer) = from_peer.or(tracked_peer) {
                    if let Some(missing) = dl.peer_missing_chunks.get_mut(&peer) {
                        missing.remove(&chunk_index);
                    }
                    if let Some(bf) = dl.peer_bitfields.get_mut(&peer) {
                        let _ = bf.set_chunk(chunk_index);
                    }
                }
                Ok(false)
            }
            Ok(ChunkIngestStatus::Complete) => {
                dl.in_flight.remove(&chunk_index);
                dl.last_progress_at = now;
                let Some(finished) = self.active_download.take() else {
                    return Ok(false);
                };
                let assembled = finished
                    .assembler
                    .assemble_verified()
                    .map_err(|e| e.to_string())?;
                self.verified_assemblers
                    .insert((finished.build_number, finished.target), finished.assembler);
                self.finalize_assembled_binary(
                    finished.build_number,
                    finished.target,
                    &finished.artifact,
                    assembled,
                )?;
                Ok(true)
            }
        }
    }

    /// Processes an incoming `P2pMessage::ReleaseChunkData`, penalizing the in-flight peer if the
    /// Merkle proof fails. Prefer [`Self::ingest_p2p_chunk_from`] when the sender socket address
    /// is available.
    pub fn ingest_p2p_chunk(
        &mut self,
        build_number: u64,
        target_str: &str,
        chunk_index: u32,
        total_chunks: u32,
        chunk_bytes: Vec<u8>,
        merkle_proof: Vec<Hash32>,
    ) -> Result<bool, String> {
        self.ingest_p2p_chunk_from(
            None,
            build_number,
            target_str,
            chunk_index,
            total_chunks,
            chunk_bytes,
            merkle_proof,
        )
    }

    /// `true` while a background `--self-check` / `--constitution-report` verification job is in
    /// progress off the main consensus loop.
    pub fn has_pending_preflight(&self) -> bool {
        self.pending_preflight.is_some()
    }

    /// Non-blocking poll for completion of a background pre-flight verification job started by
    /// `finalize_assembled_binary`. Also invoked automatically by
    /// [`Self::poll_swarm_requests`] and [`Self::drive_safeguards`].
    ///
    /// Re-verifies the staged temp file's SHA-256 right before moving it to `final_path`
    /// (eliminating the up-to-65s TOCTOU window) and enforces [`MAX_CACHED_BUILDS`] (2-build cap).
    pub fn poll_pending_preflight(&mut self) -> Option<Result<String, String>> {
        let pending = self.pending_preflight.as_ref()?;
        let job = match pending.receiver.try_recv() {
            Ok(job) => {
                self.pending_preflight = None;
                job
            }
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => {
                let b = pending.build_number;
                self.pending_preflight = None;
                let why = "pre-flight verification worker thread stopped unexpectedly".to_owned();
                if let Err(io_err) = self.refuse_build(b, &why) {
                    return Some(Err(format!(
                        "build {b} rejected by pre-flight --self-check: {why} (and failed persisting rejection: {io_err})"
                    )));
                }
                return Some(Err(format!(
                    "build {b} rejected by pre-flight --self-check: {why}"
                )));
            }
        };
        Some(self.finish_preflight_job(job))
    }

    /// Blocks until the active background pre-flight worker finishes (tests only).
    #[cfg(test)]
    pub(crate) fn wait_pending_preflight(&mut self) -> Option<Result<String, String>> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.pending_preflight.is_some() {
            if let Some(res) = self.poll_pending_preflight() {
                return Some(res);
            }
            if Instant::now() >= deadline {
                return Some(Err("timed out waiting for background preflight".to_owned()));
            }
            thread::sleep(Duration::from_millis(10));
        }
        None
    }

    pub(super) fn finish_preflight_job(
        &mut self,
        job: PreflightJobResult,
    ) -> Result<String, String> {
        let PreflightJobResult {
            build_number,
            target,
            final_path,
            tmp_path,
            expected_sha256,
            assembled,
            tree,
            outcome,
        } = job;
        match outcome {
            Ok(PreflightSuccess {
                first_new_rule,
                self_check_stdout,
                constitution_challenge,
                own_constitution_report_lines,
                constitution_report_lines,
            }) => {
                // Re-verify `tmp_path` SHA-256 immediately before placing it at `final_path`
                // so a local attacker cannot tamper with it during the pre-flight window.
                if let Err(e) =
                    crate::binary_swap::verify_regular_file_sha256(&tmp_path, &expected_sha256)
                {
                    let _ = fs::remove_file(&tmp_path);
                    let why = format!("staged binary changed during pre-flight: {e}");
                    if let Err(io_err) = self.refuse_build(build_number, &why) {
                        return Err(format!(
                            "build {build_number} rejected by pre-flight --self-check: {why} (and failed persisting rejection: {io_err})"
                        ));
                    }
                    return Err(format!(
                        "build {build_number} rejected by pre-flight --self-check: {why}"
                    ));
                }
                if let Err(e) = crate::binary_swap::place_temp_over_dest(&final_path, &tmp_path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e.to_string());
                }
                if let Err(e) = self.record_first_new_rule_epoch(build_number, first_new_rule) {
                    let _ = fs::remove_file(&final_path);
                    return Err(format!(
                        "failed persisting first_new_rule_epoch for build {build_number}: {e}"
                    ));
                }
                if let Err(e) = self.record_preflight_evidence(
                    build_number,
                    self_check_stdout,
                    constitution_challenge,
                    own_constitution_report_lines,
                    constitution_report_lines,
                ) {
                    self.safeguards.first_new_rule.remove(&build_number);
                    let _ = fs::remove_file(&final_path);
                    return Err(format!(
                        "failed persisting pre-flight verification evidence for build {build_number}: {e}"
                    ));
                }
                if !self
                    .verified_assemblers
                    .contains_key(&(build_number, target))
                    && let Some(manifest) = self.manifests.get(&build_number).cloned()
                    && let Ok(base_asm) = self.new_chunk_assembler_for(
                        &manifest,
                        target,
                        self.current_authority_eval_epoch(),
                    )
                    && let Some(asm) = populate_completed_assembler(base_asm, &assembled, &tree)
                {
                    self.verified_assemblers.insert((build_number, target), asm);
                }
                let total_chunks = tree.total_chunks();
                self.staged_verified_exes.insert(build_number, final_path);
                self.seeded_binaries.insert(
                    (build_number, target),
                    SeededArtifact {
                        bytes: assembled,
                        tree,
                    },
                );
                self.enforce_cached_build_cap();
                self.enqueue_completed_seeder_bitfield(build_number, target, total_chunks);
                Ok(format!(
                    "verified & staged xcr-console build {build_number} ({}) for P2P swarm seeding",
                    target.as_str()
                ))
            }
            Err(why) => {
                let _ = fs::remove_file(&tmp_path);
                let _ = fs::remove_file(&final_path);
                if let Err(io_err) = self.refuse_build(build_number, &why) {
                    return Err(format!(
                        "build {build_number} rejected by pre-flight --self-check: {why} (and failed persisting rejection: {io_err})"
                    ));
                }
                Err(format!(
                    "build {build_number} rejected by pre-flight --self-check: {why}"
                ))
            }
        }
    }

    /// Verifies an assembled release binary's SHA-256 + chunk Merkle tree, writes an exclusive
    /// random staging file, and — when local pre-flight `--self-check` + `--constitution-report`
    /// is required — offloads the subprocess verification onto a background worker thread so the
    /// node's consensus event loop is never blocked for up to 65 seconds (`WAL Audit C-10`).
    ///
    /// Poll completion via [`Self::poll_pending_preflight`] (also driven automatically by
    /// [`Self::poll_swarm_requests`] and [`Self::drive_safeguards`]).
    pub(super) fn finalize_assembled_binary(
        &mut self,
        build_number: u64,
        target: PlatformTarget,
        art: &NodeBinaryArtifact,
        assembled: Vec<u8>,
    ) -> Result<String, String> {
        if !art.verify_complete_binary(&assembled) {
            return Err(format!(
                "assembled binary for build {build_number} ({}) failed SHA-256 check",
                target.as_str()
            ));
        }
        let tree = BinaryChunkTree::build(&assembled)
            .ok_or_else(|| "failed building chunk Merkle tree".to_owned())?;
        let dir = self.build_dir(build_number);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let binary_name = Self::binary_file_name(target);
        let final_path = dir.join(&binary_name);
        crate::binary_swap::ensure_not_symlink(&final_path).map_err(|e| e.to_string())?;

        let tmp_path =
            crate::binary_swap::create_unique_staging_exe(&dir, &binary_name, &assembled)
                .map_err(|e| e.to_string())?;

        let needs_preflight = self.mode != AutoUpdateMode::Off
            && Some(target) == PlatformTarget::current()
            && build_number > self.current_build;

        if needs_preflight {
            if self
                .pending_preflight
                .as_ref()
                .is_some_and(|p| p.build_number >= build_number)
            {
                let _ = fs::remove_file(&tmp_path);
                return Ok(format!(
                    "pre-flight verification already running for build {}",
                    self.pending_preflight
                        .as_ref()
                        .map_or(build_number, |p| p.build_number)
                ));
            }
            let network = self.safeguards.network;
            let first_seen = self
                .first_seen_epoch
                .get(&build_number)
                .copied()
                .unwrap_or_else(|| self.current_authority_eval_epoch());
            let expected_version = self.manifests.get(&build_number).map(|m| m.version.clone());
            let challenge = super::constitution::fresh_challenge();
            let expected_sha256 = art.sha256;
            let (tx, receiver) = mpsc::sync_channel(1);
            let worker_tmp_path = tmp_path.clone();
            thread::Builder::new()
                .name("xcr-update-preflight".to_owned())
                .spawn(move || {
                    let outcome = super::self_check::run_preflight_self_check_banner(
                        &worker_tmp_path,
                    )
                    .and_then(|(reported_ver, reported_build, self_check_stdout)| {
                        if reported_build != build_number {
                            return Err(format!(
                                "the binary reports build {reported_build}, its manifest says {build_number}"
                            ));
                        }
                        if let Some(want_ver) = expected_version.as_deref()
                            && reported_ver != want_ver
                        {
                            return Err(format!(
                                "the binary reports version {reported_ver}, its manifest says {want_ver}"
                            ));
                        }
                        Ok(self_check_stdout)
                    })
                    .and_then(|self_check_stdout| {
                        super::constitution::run_constitution_check_with_evidence(
                            &worker_tmp_path,
                            network,
                            first_seen,
                            challenge,
                        )
                        .map(|ev| PreflightSuccess {
                            first_new_rule: ev.first_new_rule,
                            self_check_stdout,
                            constitution_challenge: challenge,
                            own_constitution_report_lines: ev.own_lines,
                            constitution_report_lines: ev.candidate_lines,
                        })
                        .map_err(|why| format!("money-rule check: {why}"))
                    });
                    let _ = tx.send(PreflightJobResult {
                        build_number,
                        target,
                        final_path,
                        tmp_path: worker_tmp_path,
                        expected_sha256,
                        assembled,
                        tree,
                        outcome,
                    });
                })
                .map_err(|e| {
                    let _ = fs::remove_file(&tmp_path);
                    format!("failed spawning pre-flight verification thread: {e}")
                })?;

            self.pending_preflight = Some(PendingPreflight {
                build_number,
                receiver,
            });
            if self
                .active_download
                .as_ref()
                .is_some_and(|d| d.build_number == build_number && d.target == target)
            {
                self.active_download = None;
            }
            return Ok(format!(
                "verified binary for build {build_number} ({}); pre-flight verification running in background",
                target.as_str()
            ));
        }

        // Non-local target or `AutoUpdateMode::Off`: verify hash immediately before atomic place.
        if let Err(e) = crate::binary_swap::verify_regular_file_sha256(&tmp_path, &art.sha256) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.to_string());
        }
        if let Err(e) = crate::binary_swap::place_temp_over_dest(&final_path, &tmp_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.to_string());
        }

        if !self
            .verified_assemblers
            .contains_key(&(build_number, target))
            && let Some(manifest) = self.manifests.get(&build_number).cloned()
            && let Ok(base_asm) =
                self.new_chunk_assembler_for(&manifest, target, self.current_authority_eval_epoch())
            && let Some(asm) = populate_completed_assembler(base_asm, &assembled, &tree)
        {
            self.verified_assemblers.insert((build_number, target), asm);
        }
        let total_chunks = tree.total_chunks();
        self.seeded_binaries.insert(
            (build_number, target),
            SeededArtifact {
                bytes: assembled,
                tree,
            },
        );
        self.enforce_cached_build_cap();
        self.enqueue_completed_seeder_bitfield(build_number, target, total_chunks);
        if self
            .active_download
            .as_ref()
            .is_some_and(|d| d.build_number == build_number && d.target == target)
        {
            self.active_download = None;
        }
        Ok(format!(
            "verified & staged xcr-console build {build_number} ({}) for P2P swarm seeding",
            target.as_str()
        ))
    }

    /// Enqueues a 100%-complete [`SwarmBitfieldWire`] broadcast for `(build_number, target)` so
    /// every connected peer learns we are now a complete seeder (`S4-08`).
    fn enqueue_completed_seeder_bitfield(
        &mut self,
        build_number: u64,
        target: PlatformTarget,
        total_chunks: u32,
    ) {
        if self.refuses_releases {
            return;
        }
        let Some(bitfield) =
            build_swarm_bitfield(build_number, target, total_chunks, 0..total_chunks)
        else {
            return;
        };
        self.pending_seeder_bitfields
            .retain(|p| !(p.build_number == build_number && p.target == target));
        let max_queued = MAX_CACHED_BUILDS * PlatformTarget::ALL.len();
        while self.pending_seeder_bitfields.len() >= max_queued {
            self.pending_seeder_bitfields.remove(0);
        }
        self.pending_seeder_bitfields.push(PendingSeederBitfield {
            build_number,
            target,
            bitfield,
            advertised_peers: BTreeSet::new(),
            cursor: 0,
        });
    }

    /// Evicts per-peer swarm download and bitfield tracking state when `peer` disconnects
    /// (`MD-13`), preventing unbounded `advertised_peers` growth under peer churn.
    pub fn on_peer_disconnected(&mut self, peer: SocketAddr) {
        for pending in &mut self.pending_seeder_bitfields {
            pending.advertised_peers.remove(&peer);
        }
        if let Some(dl) = self.active_download.as_mut() {
            dl.bitfield_advertised_peers.remove(&peer);
            dl.peer_bitfields.remove(&peer);
            dl.peer_missing_chunks.remove(&peer);
            dl.in_flight.retain(|_, (p, _)| *p != peer);
        }
    }

    /// Emits queued complete-seeder `SwarmBitfield` broadcasts across `connected_peers` using a
    /// rotating round-robin cursor (up to `MAX_BITFIELD_BROADCAST_PEERS_PER_POLL` per call) until
    /// ALL connected peers have received the complete bitfield (`S4-08`, `MD-13`).
    ///
    /// Prunes disconnected peers on every pass and caps `advertised_peers` strictly at
    /// [`MAX_PENDING_SEEDER_ADVERTISED_PEERS`] so peer churn can never grow RAM unboundedly.
    fn drain_pending_seeder_bitfields(
        &mut self,
        connected_peers: &[(SocketAddr, u64)],
        out: &mut Vec<(SocketAddr, P2pMessage)>,
    ) {
        if self.pending_seeder_bitfields.is_empty() || connected_peers.is_empty() {
            return;
        }
        let connected_set: BTreeSet<SocketAddr> = connected_peers.iter().map(|&(p, _)| p).collect();
        let peer_count = connected_peers.len();
        let mut idx = 0usize;
        while idx < self.pending_seeder_bitfields.len() {
            let pending = &mut self.pending_seeder_bitfields[idx];
            pending
                .advertised_peers
                .retain(|p| connected_set.contains(p));
            let start = pending.cursor % peer_count;
            let mut sent = 0usize;
            let mut advanced = 0usize;
            for offset in 0..peer_count {
                if sent >= MAX_BITFIELD_BROADCAST_PEERS_PER_POLL {
                    break;
                }
                let (peer, _) = connected_peers[(start + offset) % peer_count];
                advanced = offset + 1;
                if pending.advertised_peers.contains(&peer) {
                    continue;
                }
                if pending.advertised_peers.len() >= MAX_PENDING_SEEDER_ADVERTISED_PEERS
                    && let Some(evict) = pending.advertised_peers.iter().next().copied()
                {
                    pending.advertised_peers.remove(&evict);
                }
                if pending.advertised_peers.insert(peer) {
                    out.push((
                        peer,
                        P2pMessage::SwarmBitfield {
                            bitfield: pending.bitfield.clone(),
                        },
                    ));
                    sent += 1;
                }
            }
            if sent > 0 {
                pending.cursor = (start + advanced) % peer_count;
            }
            let all_notified = connected_peers
                .iter()
                .all(|(p, _)| pending.advertised_peers.contains(p))
                || pending.advertised_peers.len() >= MAX_PENDING_SEEDER_ADVERTISED_PEERS;
            if all_notified {
                self.pending_seeder_bitfields.remove(idx);
            } else {
                idx += 1;
            }
        }
    }

    /// Builds a canonical [`SwarmBitfieldWire`] advertising every verified `32 KiB` chunk this
    /// node currently holds for `(build_number, target)` (either a complete seeded binary or
    /// partial chunks cached for relaying in the active download, `[S3-08]`).
    pub fn local_swarm_bitfield(
        &self,
        build_number: u64,
        target: PlatformTarget,
    ) -> Option<SwarmBitfieldWire> {
        if self.refuses_releases {
            return None;
        }
        if let Some(seeded) = self.seeded_binaries.get(&(build_number, target)) {
            let total = seeded.tree.total_chunks();
            return build_swarm_bitfield(build_number, target, total, 0..total);
        }
        if let Some(dl) = &self.active_download
            && dl.build_number == build_number
            && dl.target == target
            && !dl.relay_chunks.is_empty()
        {
            return build_swarm_bitfield(
                build_number,
                target,
                dl.assembler.total_chunks(),
                dl.relay_chunks.keys().copied(),
            );
        }
        None
    }

    /// Returns all canonical [`SwarmBitfieldWire`] advertisements this node can send to newly
    /// connected peers on session establishment (`[S3-08]`).
    pub fn local_swarm_bitfields(&self) -> Vec<SwarmBitfieldWire> {
        if self.refuses_releases {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (&(build_number, target), seeded) in &self.seeded_binaries {
            let total = seeded.tree.total_chunks();
            if let Some(bf) = build_swarm_bitfield(build_number, target, total, 0..total) {
                out.push(bf);
            }
        }
        if let Some(dl) = &self.active_download
            && !dl.relay_chunks.is_empty()
            && !self
                .seeded_binaries
                .contains_key(&(dl.build_number, dl.target))
            && let Some(bf) = build_swarm_bitfield(
                dl.build_number,
                dl.target,
                dl.assembler.total_chunks(),
                dl.relay_chunks.keys().copied(),
            )
        {
            out.push(bf);
        }
        out
    }

    /// Records a peer's advertised [`SwarmBitfieldWire`] (`P2pMessage::SwarmBitfield`) so
    /// [`Self::poll_swarm_requests`] selects the rarest missing chunks from verified holders
    /// (`[S3-08]`).
    pub fn ingest_peer_bitfield(
        &mut self,
        from_peer: SocketAddr,
        bitfield: SwarmBitfieldWire,
    ) -> bool {
        if self.refuses_releases || !bitfield.is_canonical() {
            return false;
        }
        let Some(target) = PlatformTarget::parse(&bitfield.target) else {
            return false;
        };
        let Some(dl) = self.active_download.as_mut() else {
            return false;
        };
        if dl.build_number != bitfield.build_number
            || dl.target != target
            || dl.assembler.total_chunks() != bitfield.total_chunks
        {
            return false;
        }
        if !dl.peer_bitfields.contains_key(&from_peer)
            && dl.peer_bitfields.len() >= MAX_TRACKED_PEER_BITFIELDS
            && let Some(oldest) = dl.peer_bitfields.keys().next().copied()
        {
            dl.peer_bitfields.remove(&oldest);
            dl.peer_missing_chunks.remove(&oldest);
        }
        if let Some(missing) = dl.peer_missing_chunks.get_mut(&from_peer) {
            missing.retain(|&idx| !bitfield.has_chunk(idx));
        }
        dl.peer_bitfields.insert(from_peer, bitfield);
        true
    }

    /// Processes an explicit `P2pMessage::ReleaseChunkNotHeld` from `from_peer`: immediately
    /// releases the in-flight slot without penalizing an honest peer with timeout backoff, marks
    /// that peer as lacking `chunk_index`, and allows immediate re-routing to another seeder
    /// (`[S3-08]`).
    pub fn ingest_chunk_not_held(
        &mut self,
        from_peer: SocketAddr,
        build_number: u64,
        target_str: &str,
        chunk_index: u32,
    ) -> bool {
        let Some(target) = PlatformTarget::parse(target_str) else {
            return false;
        };
        let Some(dl) = self.active_download.as_mut() else {
            return false;
        };
        if dl.build_number != build_number
            || dl.target != target
            || chunk_index >= dl.assembler.total_chunks()
        {
            return false;
        }
        if dl
            .in_flight
            .get(&chunk_index)
            .is_some_and(|&(p, _)| p == from_peer)
        {
            dl.in_flight.remove(&chunk_index);
        }
        if let Some(bf) = dl.peer_bitfields.get_mut(&from_peer) {
            clear_bitfield_chunk(bf, chunk_index);
        }
        if !dl.peer_missing_chunks.contains_key(&from_peer)
            && dl.peer_missing_chunks.len() >= MAX_TRACKED_PEER_BITFIELDS
            && let Some(oldest) = dl.peer_missing_chunks.keys().next().copied()
        {
            dl.peer_missing_chunks.remove(&oldest);
        }
        dl.peer_missing_chunks
            .entry(from_peer)
            .or_default()
            .insert(chunk_index);
        true
    }

    /// Serves a `32 KiB` chunk + Merkle proof to `peer` if held, OR returns an explicit
    /// `P2pMessage::ReleaseChunkNotHeld` so requesters immediately pivot without triggering a
    /// `600 ms` timeout + peer penalty backoff (`[S3-08]`). Still enforces both per-peer and
    /// global rate limits before replying.
    pub fn serve_chunk_or_not_held(
        &self,
        peer: SocketAddr,
        build_number: u64,
        target_str: &str,
        chunk_index: u32,
    ) -> Option<P2pMessage> {
        if self.refuses_releases {
            return None;
        }
        let target = PlatformTarget::parse(target_str)?;
        let allowed = self
            .chunk_serve_limiter
            .lock()
            .map(|mut lim| lim.allow(peer, Instant::now()))
            .unwrap_or(false);
        if !allowed {
            return None;
        }
        if let Some(msg) = self.serve_chunk_unlocked(build_number, target, chunk_index) {
            return Some(msg);
        }
        Some(P2pMessage::ReleaseChunkNotHeld {
            build_number,
            target: target.as_str().to_owned(),
            chunk_index,
        })
    }

    /// Serves a `32 KiB` chunk + Merkle proof to `peer`, subject to both per-peer
    /// ([`MAX_CHUNKS_SERVED_PER_PEER_PER_SEC`]) and global ([`MAX_CHUNKS_SERVED_GLOBAL_PER_SEC`])
    /// rate limits so chunk serving cannot be abused for 800x amplification (`WAL Audit C-10`).
    pub fn serve_chunk(
        &self,
        peer: SocketAddr,
        build_number: u64,
        target_str: &str,
        chunk_index: u32,
    ) -> Option<P2pMessage> {
        if self.refuses_releases {
            return None;
        }
        let target = PlatformTarget::parse(target_str)?;
        // Check rate limits BEFORE computing Merkle proofs or copying 32 KiB buffers.
        let allowed = self
            .chunk_serve_limiter
            .lock()
            .map(|mut lim| lim.allow(peer, Instant::now()))
            .unwrap_or(false);
        if !allowed {
            return None;
        }
        self.serve_chunk_unlocked(build_number, target, chunk_index)
    }

    fn serve_chunk_unlocked(
        &self,
        build_number: u64,
        target: PlatformTarget,
        chunk_index: u32,
    ) -> Option<P2pMessage> {
        if let Some(seeded) = self.seeded_binaries.get(&(build_number, target)) {
            let total_chunks = seeded.tree.total_chunks();
            if chunk_index >= total_chunks {
                return None;
            }
            let start = chunk_index as usize * NODE_RELEASE_CHUNK_BYTES;
            let end =
                ((chunk_index as usize + 1) * NODE_RELEASE_CHUNK_BYTES).min(seeded.bytes.len());
            let merkle_proof = seeded.tree.prove(chunk_index)?;
            return Some(P2pMessage::ReleaseChunkData {
                build_number,
                target: target.as_str().to_owned(),
                chunk_index,
                total_chunks,
                chunk_bytes: seeded.bytes[start..end].to_vec(),
                merkle_proof,
            });
        }
        if let Some(dl) = &self.active_download
            && dl.build_number == build_number
            && dl.target == target
            && let Some((bytes, proof)) = dl.relay_chunks.get(&chunk_index)
        {
            return Some(P2pMessage::ReleaseChunkData {
                build_number,
                target: target.as_str().to_owned(),
                chunk_index,
                total_chunks: dl.assembler.total_chunks(),
                chunk_bytes: bytes.clone(),
                merkle_proof: proof.clone(),
            });
        }
        None
    }

    /// Returns the deterministic staggered HTTPS fallback schedule for the currently active
    /// download, if any (`[S3-08]`).
    pub fn active_https_fallback_schedule(&self) -> Option<HttpsFallbackSchedule> {
        self.active_download.as_ref().map(|d| d.https_schedule)
    }

    /// Generates up to `MAX_IN_FLIGHT_SWARM_CHUNKS` parallel chunk requests using BitTorrent-style
    /// **rarest-first `SwarmBitfieldWire` selection** (with randomized tie-breaking) and emits
    /// local `SwarmBitfield` advertisements, while suppressing HTTPS fallback via staggered
    /// deterministic canary waves + swarm-first suppression + jittered exponential backoff +
    /// origin circuit-breaker (`[S3-08]`). Also harvests any finished background pre-flight job.
    pub fn poll_swarm_requests(
        &mut self,
        connected_peers: &[(SocketAddr, u64)],
    ) -> Vec<(SocketAddr, P2pMessage)> {
        self.poll_swarm_requests_at(connected_peers, Instant::now())
    }

    /// Deterministic-clock implementation of [`Self::poll_swarm_requests`] (`[S3-08]`, `S4-08`).
    pub fn poll_swarm_requests_at(
        &mut self,
        connected_peers: &[(SocketAddr, u64)],
        now: Instant,
    ) -> Vec<(SocketAddr, P2pMessage)> {
        let _ = self.poll_pending_preflight();

        let mut out = Vec::new();
        self.drain_pending_seeder_bitfields(connected_peers, &mut out);

        let Some(dl) = self.active_download.as_mut() else {
            return out;
        };

        // Penalize peers whose chunk requests timed out so we rotate away from stalled peers.
        let mut timed_out_chunks = Vec::new();
        for (&idx, &(peer, sent_at)) in &dl.in_flight {
            if now.saturating_duration_since(sent_at) >= CHUNK_REQUEST_TIMEOUT {
                timed_out_chunks.push((idx, peer));
            }
        }
        for (idx, peer) in timed_out_chunks {
            dl.in_flight.remove(&idx);
            penalize_chunk_peer(&mut dl.peer_penalties, peer, 1, now);
        }

        // Poll the worker-thread HTTPS fallback if running.
        if let Some(fetch) = &dl.https_fetch
            && let Some(result) = fetch.poll()
        {
            dl.https_fetch = None;
            let mut succeeded = false;
            if let Ok(bytes) = result {
                let (build, target, art) = (dl.build_number, dl.target, dl.artifact.clone());
                if self
                    .finalize_assembled_binary(build, target, &art, bytes)
                    .is_ok()
                {
                    succeeded = true;
                }
            }
            if succeeded {
                self.drain_pending_seeder_bitfields(connected_peers, &mut out);
                return out;
            }
            if let Some(dl) = self.active_download.as_mut() {
                dl.https_failures = dl.https_failures.saturating_add(1);
                if dl.https_failures >= MAX_HTTPS_FALLBACK_ATTEMPTS {
                    dl.https_circuit_open = true;
                } else {
                    let backoff = dl.https_schedule.retry_backoff(
                        dl.https_failures,
                        &self.local_address,
                        &dl.release_digest,
                    );
                    dl.https_next_retry_at = Some(now + backoff);
                }
            }
        }

        let Some(dl) = self.active_download.as_mut() else {
            return out;
        };
        let is_healthy = |penalties: &BTreeMap<SocketAddr, (u32, Instant)>, addr: &SocketAddr| {
            penalties.get(addr).is_none_or(|(_, until)| now >= *until)
        };
        let healthy_peers: Vec<(SocketAddr, u64)> = connected_peers
            .iter()
            .copied()
            .filter(|(a, _)| is_healthy(&dl.peer_penalties, a))
            .collect();

        let missing = dl.assembler.missing_chunks();

        // Swarm-first HTTPS suppression (`[S3-08]`): NEVER fire HTTPS fallback while ANY healthy
        // connected peer advertises a chunk we still need, OR before this node's deterministic
        // canary wave delay + randomized zero-progress stall window (`120s..=900s`) have BOTH
        // elapsed, OR while exponential retry backoff / origin circuit breaker is active.
        let any_healthy_peer_advertises_missing = healthy_peers.iter().any(|(peer, _)| {
            dl.peer_bitfields
                .get(peer)
                .is_some_and(|bf| missing.iter().any(|&idx| bf.has_chunk(idx)))
        });
        let retry_ready = dl.https_next_retry_at.is_none_or(|t| now >= t);
        if !dl.https_circuit_open
            && dl.https_fetch.is_none()
            && retry_ready
            && dl.https_schedule.is_eligible(
                now.saturating_duration_since(dl.started_at),
                now.saturating_duration_since(dl.last_progress_at),
                any_healthy_peer_advertises_missing,
            )
            && let Some(url) = dl.artifact.https_url.clone()
        {
            dl.https_attempted = true;
            if https_fallback::https_url_is_acceptable(&url) {
                match https_fallback::HttpsFetch::start(
                    self.curl_program.clone(),
                    url,
                    dl.artifact.byte_len,
                    self.https_pinned_ip_override,
                ) {
                    Ok(fetch) => dl.https_fetch = Some(fetch),
                    Err(_) => {
                        dl.https_failures = dl.https_failures.saturating_add(1);
                        if dl.https_failures >= MAX_HTTPS_FALLBACK_ATTEMPTS {
                            dl.https_circuit_open = true;
                        } else {
                            let backoff = dl.https_schedule.retry_backoff(
                                dl.https_failures,
                                &self.local_address,
                                &dl.release_digest,
                            );
                            dl.https_next_retry_at = Some(now + backoff);
                        }
                    }
                }
            } else {
                dl.https_circuit_open = true;
            }
        }

        let Some(dl) = self.active_download.as_mut() else {
            return out;
        };
        if connected_peers.is_empty() {
            return out;
        }

        // Advertise our verified chunks via compact `SwarmBitfieldWire` to connected peers
        // (skipping only actively penalized corrupt-chunk peers, never starving honest leechers
        // that timed out on uploads) using a rotating round-robin cursor
        // (`bitfield_broadcast_cursor`, `S4-08`) so ALL 2,048 peers learn our chunks instead of
        // resetting to index 0 and spamming peers #1..#16 forever.
        if !dl.relay_chunks.is_empty() && !connected_peers.is_empty() {
            if dl.chunks_since_last_bitfield_broadcast >= BITFIELD_REBROADCAST_MIN_CHUNKS
                || (dl.chunks_since_last_bitfield_broadcast > 0
                    && now.saturating_duration_since(dl.last_bitfield_broadcast_at)
                        >= BITFIELD_REBROADCAST_INTERVAL)
            {
                dl.bitfield_advertised_peers.clear();
                dl.chunks_since_last_bitfield_broadcast = 0;
                dl.last_bitfield_broadcast_at = now;
            }
            if let Some(local_bf) = build_swarm_bitfield(
                dl.build_number,
                dl.target,
                dl.assembler.total_chunks(),
                dl.relay_chunks.keys().copied(),
            ) {
                let connected_set: BTreeSet<SocketAddr> =
                    connected_peers.iter().map(|&(p, _)| p).collect();
                dl.bitfield_advertised_peers
                    .retain(|p| connected_set.contains(p));
                let peer_count = connected_peers.len();
                let start = dl.bitfield_broadcast_cursor % peer_count;
                let mut sent = 0usize;
                let mut advanced = 0usize;
                for offset in 0..peer_count {
                    if sent >= MAX_BITFIELD_BROADCAST_PEERS_PER_POLL {
                        break;
                    }
                    let (peer, _) = connected_peers[(start + offset) % peer_count];
                    advanced = offset + 1;
                    let is_corrupt_peer =
                        dl.peer_penalties
                            .get(&peer)
                            .is_some_and(|&(strikes, until)| {
                                strikes >= CORRUPT_CHUNK_STRIKES && now < until
                            });
                    if is_corrupt_peer {
                        continue;
                    }
                    if dl.bitfield_advertised_peers.contains(&peer) {
                        continue;
                    }
                    if dl.bitfield_advertised_peers.len() >= MAX_PENDING_SEEDER_ADVERTISED_PEERS
                        && let Some(evict) = dl.bitfield_advertised_peers.iter().next().copied()
                    {
                        dl.bitfield_advertised_peers.remove(&evict);
                    }
                    if dl.bitfield_advertised_peers.insert(peer) {
                        out.push((
                            peer,
                            P2pMessage::SwarmBitfield {
                                bitfield: local_bf.clone(),
                            },
                        ));
                        sent += 1;
                    }
                }
                if advanced > 0 {
                    dl.bitfield_broadcast_cursor = (start + advanced) % peer_count;
                }
            }
        }

        if dl.in_flight.len() >= MAX_IN_FLIGHT_SWARM_CHUNKS {
            return out;
        }

        // Build candidate peer list (prefer healthy peers, falling back to least-penalized peers
        // only when every connected peer is currently in backoff).
        let candidate_peers: Vec<(SocketAddr, u64)> = if !healthy_peers.is_empty() {
            healthy_peers
        } else {
            let mut fallback: Vec<(u32, SocketAddr, u64)> = connected_peers
                .iter()
                .map(|&(a, b)| {
                    let strikes = dl.peer_penalties.get(&a).map_or(0, |(s, _)| *s);
                    (strikes, a, b)
                })
                .collect();
            fallback.sort_by_key(|(s, _, _)| *s);
            fallback.into_iter().map(|(_, a, b)| (a, b)).collect()
        };

        // Pass 1 (`[S3-08]`): True rarest-first chunk selection guided by `SwarmBitfieldWire`
        // availability with randomized per-node tie-breaking so every peer seeds distinct pieces.
        let mut rarest_candidates: Vec<(usize, u64, u32, Vec<SocketAddr>)> = Vec::new();
        for &idx in &missing {
            if dl.in_flight.contains_key(&idx) {
                continue;
            }
            let holders: Vec<SocketAddr> = candidate_peers
                .iter()
                .filter(|(peer, _)| {
                    dl.peer_bitfields
                        .get(peer)
                        .is_some_and(|bf| bf.has_chunk(idx))
                        && dl
                            .peer_missing_chunks
                            .get(peer)
                            .is_none_or(|miss| !miss.contains(&idx))
                })
                .map(|(peer, _)| *peer)
                .collect();
            if !holders.is_empty() {
                rarest_candidates.push((holders.len(), dl.chunk_tie_key(idx), idx, holders));
            }
        }
        rarest_candidates.sort_unstable_by_key(|(rarity, tie, idx, _)| (*rarity, *tie, *idx));

        for (_, _, idx, holders) in rarest_candidates {
            if dl.in_flight.len() >= MAX_IN_FLIGHT_SWARM_CHUNKS {
                break;
            }
            if dl.in_flight.contains_key(&idx) {
                continue;
            }
            // Balance load across holders advertising this rare chunk (fewest in-flight first).
            let cursor = dl.peer_cursor;
            let best_pos = (0..holders.len())
                .min_by_key(|&offset| {
                    let p = holders[(cursor + offset) % holders.len()];
                    let load = dl.in_flight.values().filter(|(ip, _)| *ip == p).count();
                    (load, offset)
                })
                .unwrap_or(0);
            let peer = holders[(cursor + best_pos) % holders.len()];
            dl.peer_cursor = dl.peer_cursor.wrapping_add(1);
            dl.in_flight.insert(idx, (peer, now));
            out.push((
                peer,
                P2pMessage::RequestReleaseChunk {
                    build_number: dl.build_number,
                    target: dl.target.as_str().to_owned(),
                    chunk_index: idx,
                },
            ));
        }

        if dl.in_flight.len() >= MAX_IN_FLIGHT_SWARM_CHUNKS {
            return out;
        }

        // Pass 2 (`[S3-08]`): Optimistic randomized-order requests to peers that have not yet sent
        // a `SwarmBitfieldWire` (never requesting sequentially `0, 1, 2, ...`, and never re-asking
        // a peer that already replied `ReleaseChunkNotHeld` for a chunk).
        let preferred_unadvertised: Vec<SocketAddr> = candidate_peers
            .iter()
            .filter(|(a, b)| *b >= dl.build_number && !dl.peer_bitfields.contains_key(a))
            .map(|(a, _)| *a)
            .collect();
        let optimistic_pool: Vec<SocketAddr> = if !preferred_unadvertised.is_empty() {
            preferred_unadvertised
        } else {
            candidate_peers
                .iter()
                .filter(|(a, _)| !dl.peer_bitfields.contains_key(a))
                .map(|(a, _)| *a)
                .collect()
        };
        if optimistic_pool.is_empty() {
            return out;
        }

        let mut randomized_missing: Vec<(u64, u32)> = missing
            .into_iter()
            .filter(|idx| !dl.in_flight.contains_key(idx))
            .map(|idx| (dl.chunk_tie_key(idx), idx))
            .collect();
        randomized_missing.sort_unstable_by_key(|&(tie, idx)| (tie, idx));

        for (_, idx) in randomized_missing {
            if dl.in_flight.len() >= MAX_IN_FLIGHT_SWARM_CHUNKS {
                break;
            }
            let eligible: Vec<SocketAddr> = optimistic_pool
                .iter()
                .copied()
                .filter(|peer| {
                    dl.peer_missing_chunks
                        .get(peer)
                        .is_none_or(|miss| !miss.contains(&idx))
                })
                .collect();
            if eligible.is_empty() {
                continue;
            }
            let peer = eligible[dl.peer_cursor % eligible.len()];
            dl.peer_cursor = dl.peer_cursor.wrapping_add(1);
            dl.in_flight.insert(idx, (peer, now));
            out.push((
                peer,
                P2pMessage::RequestReleaseChunk {
                    build_number: dl.build_number,
                    target: dl.target.as_str().to_owned(),
                    chunk_index: idx,
                },
            ));
        }
        out
    }
}
