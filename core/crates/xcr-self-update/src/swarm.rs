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

//! The node's store of releases: the manifests it accepts and the downloads in progress.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Pure `32 KiB` Merkle chunk verification, missing-chunk tracking,
//!   and final binary assembly delegate to `xcr_wire_protocol::update_machine::SwarmChunkAssembler`;
//!   this module retains OS release-cache I/O, rate limiting, and peer-scheduling state.

use std::net::IpAddr;
use std::sync::mpsc::Receiver;

use super::*;

/// Hard upper bound on distinct build numbers whose binary artifacts remain cached in RAM and on
/// disk (`WAL Audit C-10`). Enforced both on write and on startup reload.
pub const MAX_CACHED_BUILDS: usize = 2;

/// Maximum `32 KiB` chunks served to any single peer per second (`256 KiB/s`), preventing 800x
/// amplification attacks (`WAL Audit C-10`).
pub const MAX_CHUNKS_SERVED_PER_PEER_PER_SEC: u32 = 8;

/// Maximum `32 KiB` chunks served globally across all peers per second (`2 MiB/s`, `WAL Audit C-10`).
pub const MAX_CHUNKS_SERVED_GLOBAL_PER_SEC: u32 = 64;

/// Maximum peer rate-limit buckets tracked concurrently so IP-spoofing floods cannot grow RAM.
const MAX_TRACKED_CHUNK_PEERS: usize = 1_024;

/// Sliding window duration for [`ChunkServeRateLimiter`].
const CHUNK_SERVE_WINDOW: Duration = Duration::from_secs(1);

/// Per-peer and global rate limiter for [`NodeSwarmUpdater::serve_chunk`] (`WAL Audit C-10`).
pub(super) struct ChunkServeRateLimiter {
    global_window_start: Instant,
    global_count: u32,
    per_peer: BTreeMap<SocketAddr, (Instant, u32)>,
}

impl ChunkServeRateLimiter {
    pub(super) fn new() -> Self {
        Self {
            global_window_start: Instant::now(),
            global_count: 0,
            per_peer: BTreeMap::new(),
        }
    }

    /// Returns `true` iff `peer` is allowed to fetch one chunk right now under both per-peer and
    /// global caps.
    pub(super) fn allow(&mut self, peer: SocketAddr, now: Instant) -> bool {
        if now.duration_since(self.global_window_start) >= CHUNK_SERVE_WINDOW {
            self.global_window_start = now;
            self.global_count = 0;
        }
        if self.global_count >= MAX_CHUNKS_SERVED_GLOBAL_PER_SEC {
            return false;
        }
        if !self.per_peer.contains_key(&peer) && self.per_peer.len() >= MAX_TRACKED_CHUNK_PEERS {
            self.per_peer
                .retain(|_, (started, _)| now.duration_since(*started) < CHUNK_SERVE_WINDOW);
            if self.per_peer.len() >= MAX_TRACKED_CHUNK_PEERS {
                return false;
            }
        }
        let entry = self.per_peer.entry(peer).or_insert((now, 0));
        if now.duration_since(entry.0) >= CHUNK_SERVE_WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= MAX_CHUNKS_SERVED_PER_PEER_PER_SEC {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        self.global_count = self.global_count.saturating_add(1);
        true
    }
}

/// Cached, verified release artifact ready to seed `RequestReleaseChunk` queries to peers.
pub(super) struct SeededArtifact {
    pub(super) bytes: Vec<u8>,
    pub(super) tree: BinaryChunkTree,
}

/// Verified pre-flight outputs captured off the main consensus loop for Gate 4 and Gate 5 of
/// [`authorize_binary_swap`].
pub(super) struct PreflightSuccess {
    pub(super) first_new_rule: Option<u64>,
    pub(super) self_check_stdout: String,
    pub(super) constitution_challenge: Hash32,
    pub(super) own_constitution_report_lines: Vec<String>,
    pub(super) constitution_report_lines: Vec<String>,
}

/// Result produced by the background pre-flight verification thread (`--self-check` +
/// `--constitution-report`, `WAL Audit C-10`).
pub(super) struct PreflightJobResult {
    pub(super) build_number: u64,
    pub(super) target: PlatformTarget,
    pub(super) final_path: PathBuf,
    pub(super) tmp_path: PathBuf,
    pub(super) expected_sha256: [u8; 32],
    pub(super) assembled: Vec<u8>,
    pub(super) tree: BinaryChunkTree,
    /// `Ok(PreflightSuccess)` if both `--self-check` and `--constitution-report` passed.
    pub(super) outcome: Result<PreflightSuccess, String>,
}

/// Background pre-flight verification job currently running off the main consensus loop.
pub(super) struct PendingPreflight {
    pub(super) build_number: u64,
    pub(super) receiver: Receiver<PreflightJobResult>,
}

/// Active multi-peer `32 KiB` chunk download for one target binary, delegating chunk Merkle
/// verification, missing-chunk tracking, and final byte assembly to [`SwarmChunkAssembler`] while
/// coordinating BitTorrent-style rarest-first bitfield selection and staggered canary-wave HTTPS
/// fallback (`[S3-08]`).
pub(super) struct ActiveSwarmDownload {
    pub(super) build_number: u64,
    pub(super) target: PlatformTarget,
    pub(super) artifact: NodeBinaryArtifact,
    /// Manifest reproducible build hash (used to seed deterministic HTTPS wave staggering).
    pub(super) release_digest: Hash32,
    /// Pure `xcr-protocol` `32 KiB` Merkle chunk verifier, missing-chunk tracker, and assembler.
    pub(super) assembler: SwarmChunkAssembler,
    /// Verified `(chunk_bytes, merkle_proof)` cached for immediate P2P relaying before completion.
    pub(super) relay_chunks: BTreeMap<u32, (Vec<u8>, Vec<Hash32>)>,
    pub(super) in_flight: BTreeMap<u32, (SocketAddr, Instant)>,
    /// Timestamp when this download began (governs staggered HTTPS canary wave delay, `[S3-08]`).
    pub(super) started_at: Instant,
    /// Timestamp of download start or most recent newly verified chunk (for stall-aware HTTPS
    /// fallback even after partial progress, `WAL Audit C-10`, `[S3-08]`).
    pub(super) last_progress_at: Instant,
    /// Bad/stalled peers mapped to `(strikes, backoff_until)` so we rotate away from them.
    pub(super) peer_penalties: BTreeMap<SocketAddr, (u32, Instant)>,
    /// Peer-advertised `SwarmBitfieldWire` availability maps for rarest-first piece selection (`[S3-08]`).
    pub(super) peer_bitfields: BTreeMap<SocketAddr, SwarmBitfieldWire>,
    /// Chunks explicitly reported unavailable via `ReleaseChunkNotHeld` by each peer (`[S3-08]`).
    pub(super) peer_missing_chunks: BTreeMap<SocketAddr, BTreeSet<u32>>,
    /// Connected peers that have already received our latest `SwarmBitfield` advertisement.
    pub(super) bitfield_advertised_peers: BTreeSet<SocketAddr>,
    /// Rotating round-robin cursor across `healthy_peers` so ALL connected peers learn our
    /// chunks instead of resetting to index `0` and spamming peers `#1..#16` forever (`S4-08`).
    pub(super) bitfield_broadcast_cursor: usize,
    /// Last timestamp we refreshed our `SwarmBitfield` advertisement across peers.
    pub(super) last_bitfield_broadcast_at: Instant,
    /// Number of newly verified chunks received since the last `SwarmBitfield` refresh.
    pub(super) chunks_since_last_bitfield_broadcast: u32,
    /// Per-download randomized tie-breaking seed so nodes select distinct pieces first.
    pub(super) selection_seed: Hash32,
    /// Precomputed per-chunk tie-breaking keys (`XCR.SWARM.RAREST_TIE.V1`) cached once per
    /// download so hot `poll_swarm_requests_at` ticks never recompute SHAKE256 hashes per chunk.
    pub(super) chunk_tie_keys: Vec<u64>,
    /// Deterministic staggered canary-wave & randomized stall-window HTTPS fallback schedule (`[S3-08]`).
    pub(super) https_schedule: super::swarm_chunks::HttpsFallbackSchedule,
    pub(super) https_attempted: bool,
    /// Count of failed HTTPS fallback attempts (drives jittered exponential backoff & circuit breaker).
    pub(super) https_failures: u32,
    /// Earliest time another HTTPS fallback retry is permitted after a failed attempt.
    pub(super) https_next_retry_at: Option<Instant>,
    /// Tripped after `MAX_HTTPS_FALLBACK_ATTEMPTS` consecutive failures to protect origin servers.
    pub(super) https_circuit_open: bool,
    /// The HTTPS fallback download, while it runs on its worker thread.
    pub(super) https_fetch: Option<https_fallback::HttpsFetch>,
    pub(super) peer_cursor: usize,
}

impl ActiveSwarmDownload {
    /// Initializes an active swarm download from an already-authorized [`SwarmChunkAssembler`]
    /// (works for both keyholder-signed manifests and keyholder-free Phase 2 unsigned manifests,
    /// `[S3-03]`, `[S3-08]`).
    pub(super) fn from_assembler(
        manifest: &NodeReleaseManifest,
        target: PlatformTarget,
        assembler: SwarmChunkAssembler,
        local_address: &Address,
        estimated_network_nodes: u64,
        now: Instant,
    ) -> Option<Self> {
        let artifact = manifest.artifacts.get(&target)?.clone();
        let release_digest = manifest.reproducible_build_hash();
        let https_schedule = super::swarm_chunks::HttpsFallbackSchedule::for_node_at_scale(
            local_address,
            manifest.build_number,
            &release_digest,
            estimated_network_nodes,
        );
        let entropy = xcr_crypto::os_random_32();
        let selection_seed = xcr_crypto::domain_hash(
            "XCR.SWARM.SELECTION_SEED.V1",
            &[
                local_address.as_bytes(),
                &manifest.build_number.to_le_bytes(),
                release_digest.as_bytes(),
                &entropy,
            ],
        );
        let total_chunks = assembler.total_chunks();
        let chunk_tie_keys: Vec<u64> = (0..total_chunks)
            .map(|idx| super::swarm_chunks::compute_chunk_tie_key(&selection_seed, idx))
            .collect();
        Some(Self {
            build_number: manifest.build_number,
            target,
            artifact,
            release_digest,
            assembler,
            relay_chunks: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            started_at: now,
            last_progress_at: now,
            peer_penalties: BTreeMap::new(),
            peer_bitfields: BTreeMap::new(),
            peer_missing_chunks: BTreeMap::new(),
            bitfield_advertised_peers: BTreeSet::new(),
            bitfield_broadcast_cursor: 0,
            last_bitfield_broadcast_at: now,
            chunks_since_last_bitfield_broadcast: 0,
            selection_seed,
            chunk_tie_keys,
            https_schedule,
            https_attempted: false,
            https_failures: 0,
            https_next_retry_at: None,
            https_circuit_open: false,
            https_fetch: None,
            peer_cursor: 0,
        })
    }

    /// Returns the cached randomized tie-breaking key for `chunk_index` in `O(1)`.
    #[inline]
    pub(super) fn chunk_tie_key(&self, chunk_index: u32) -> u64 {
        self.chunk_tie_keys
            .get(chunk_index as usize)
            .copied()
            .unwrap_or_else(|| {
                super::swarm_chunks::compute_chunk_tie_key(&self.selection_seed, chunk_index)
            })
    }

    /// Initializes an active swarm download backed by `xcr-protocol`'s [`SwarmChunkAssembler`].
    #[cfg(test)]
    pub(super) fn from_manifest(
        manifest: &NodeReleaseManifest,
        authority: &ReleaseAuthority,
        target: PlatformTarget,
        now: Instant,
    ) -> Option<Self> {
        let assembler =
            SwarmChunkAssembler::from_node_manifest(manifest, authority, target).ok()?;
        Self::from_assembler(manifest, target, assembler, &Address([0u8; 32]), 0, now)
    }
}

/// Queued complete-seeder `SwarmBitfield` broadcast enqueued upon `finish_preflight_job` /
/// binary staging so ALL connected peers learn that this node is now a 100% seeder (`S4-08`).
pub(super) struct PendingSeederBitfield {
    pub(super) build_number: u64,
    pub(super) target: PlatformTarget,
    pub(super) bitfield: SwarmBitfieldWire,
    pub(super) advertised_peers: BTreeSet<SocketAddr>,
    pub(super) cursor: usize,
}

/// File storing the epoch when a build's manifest was first observed on this node (`SC-MED-01`).
const FIRST_SEEN_EPOCH_FILE: &str = "first_seen_epoch.txt";

/// Why an updater opened with [`NodeSwarmUpdater::open_refusing`] turned a release down.
pub(super) const REFUSING_RELEASES: &str = "refused release document: this Mainnet build has no \
     pinned release authority, so it installs no update (docs/KEY_CEREMONY.md)";

/// Node-side P2P release gossip, `32 KiB` Merkle-swarm downloader/seeder, and canary wave scheduler.
pub struct NodeSwarmUpdater {
    pub(super) data_dir: PathBuf,
    pub(super) local_address: Address,
    pub(super) current_build: u64,
    pub(super) mode: AutoUpdateMode,
    /// The release authorities from the one this node pinned to the one that signs now
    /// (`docs/UPGRADES.md` §11, Phase 1).
    pub(super) chain: ReleaseAuthorityChain,
    /// The compute window and the grace period before a node installs. Both phases use them.
    pub(super) handover_rules: ReleaseHandoverRules,
    /// Phase 1, or the ledger's record that the Phase 2 thresholds were met.
    pub(super) phase: ReleaseAuthorityPhase,
    /// Legacy sliding compute window kept for small-network off-chain `ReleaseBuildSignal`
    /// compatibility and automatic migration into [`CompactSealedComputeWindow`].
    pub(super) compute_window: SealedComputeWindow,
    /// Scalable per-epoch aggregated PoNC-work release window (`< 2 MiB` even at 1B miners,
    /// zero 16,384 signer cap, anti-0.16%-slot-censorship, `[S3-04]`).
    pub(super) compact_compute_window: CompactSealedComputeWindow,
    /// `true` once the caller feeds per-epoch [`EpochReleaseWorkTally`] records via
    /// [`Self::record_sealed_epoch_work_tally`] / [`Self::on_epoch_sealed_with_tally`].
    pub(super) prefer_work_tallies: bool,
    /// `true` once a tally carried explicit in-tally digests, addressless synthetic totals, or
    /// >128-author overflow so `ingest_build_signal` preserves those compact tallies verbatim.
    pub(super) has_external_compact_tallies: bool,
    /// Snapshot before the most recent legacy `on_epoch_sealed` observation so callers that invoke
    /// both `on_epoch_sealed` and `record_sealed_epoch_work_tally` for the same epoch upgrade
    /// cleanly without duplicate-epoch rejection.
    pub(super) compact_before_last_legacy: Option<(u64, CompactSealedComputeWindow)>,
    /// Who signalled for which reproducible build.
    pub(super) signals: ReleaseSignalTally,
    /// Active `(signed_digest, build_hash)` per verified off-chain signal author, kept in lockstep
    /// with `signals` so per-epoch tallies seamlessly credit off-chain miner signals (`C-C04`).
    pub(super) signer_active_signal: BTreeMap<Address, (Hash32, Hash32)>,
    /// Number of signals persisted per tracked digest log (bounded by `MAX_SIGNERS_PER_RELEASE_DIGEST`).
    pub(super) persisted_signal_counts: BTreeMap<Hash32, usize>,
    /// The epoch each build was first seen backed by 85% of compute, in both phases.
    pub(super) backed_since: BTreeMap<Hash32, u64>,
    /// Latest epoch at which a valid custodian-signed manifest or policy rotation was observed
    /// (`SR-13` 5-year custodian-extinction sunset).
    pub(super) last_custodian_activity_epoch: u64,
    /// Highest build number ever accepted with valid keyholder signatures (`DA-C2-01`),
    /// preventing replayed older manifests from resetting the inactivity sunset timer.
    pub(super) highest_keyholder_build: u64,
    /// Irreversible epoch at which custodian inactivity sunset permanently retired keyholder
    /// override (`DA-C2-01`). Once set, governance can NEVER revert back to `Keyholders`.
    pub(super) custodian_sunset_epoch: Option<u64>,
    /// Verified manifests keyed by `build_number`.
    pub(super) manifests: BTreeMap<u64, NodeReleaseManifest>,
    /// Epoch when each `build_number` was first observed by this node.
    pub(super) first_seen_epoch: BTreeMap<u64, u64>,
    /// Epoch count sealed since `first_seen_epoch` (proves consensus liveness before Waves 2/3!).
    pub(super) epochs_sealed_since_seen: BTreeMap<u64, u64>,
    /// Complete verified binaries keyed by `(build_number, PlatformTarget)` (capped at `MAX_CACHED_BUILDS`).
    pub(super) seeded_binaries: BTreeMap<(u64, PlatformTarget), SeededArtifact>,
    /// In-progress RPC seed assemblies delegated to [`SwarmChunkAssembler`].
    pub(super) rpc_seed_assemblers: BTreeMap<(u64, PlatformTarget), SwarmChunkAssembler>,
    /// Completed `SwarmChunkAssembler`s for cached binaries (supplied to Gate 3 of
    /// [`authorize_binary_swap`]).
    pub(super) verified_assemblers: BTreeMap<(u64, PlatformTarget), SwarmChunkAssembler>,
    /// Builds for `PlatformTarget::current()` that passed both SHA-256 AND `--self-check`,
    /// mapped to their staged executable path on disk.
    pub(super) staged_verified_exes: BTreeMap<u64, PathBuf>,
    /// Builds that failed `--self-check` on this machine (never retried).
    pub(super) rejected_builds: BTreeSet<u64>,
    pub(super) active_download: Option<ActiveSwarmDownload>,
    /// In-flight background pre-flight (`--self-check` + `--constitution-report`) worker job.
    pub(super) pending_preflight: Option<PendingPreflight>,
    /// Queued complete-seeder `SwarmBitfield` broadcasts waiting to reach ALL connected peers
    /// via a rotating round-robin cursor after `finish_preflight_job` / staging (`S4-08`).
    pub(super) pending_seeder_bitfields: Vec<PendingSeederBitfield>,
    /// Estimated total live network nodes used to scale HTTPS Wave-0 seeder probability
    /// (`P_wave0 = min(0.01, 64 / max(1, N_est))`, `S4-08`). `0` uses the conservative default.
    pub(super) estimated_network_nodes: u64,
    /// Verified on-chain finalized seal commitments (`checkpoint_digest -> (seal_id, seal_epoch)`)
    /// authorizing pruned P2P `ReleaseAuthorityCheckpoint` ingestion (`S4-07`).
    pub(super) trusted_checkpoint_digests: BTreeMap<Hash32, (Hash32, u64)>,
    /// Per-peer and global rate limiter for `serve_chunk` (`WAL Audit C-10`).
    pub(super) chunk_serve_limiter: Mutex<ChunkServeRateLimiter>,
    /// The program run for the HTTPS fallback: `curl` (a test puts a stand-in here).
    pub(super) curl_program: std::ffi::OsString,
    /// Test-only pinned IP override for mock `curl_program` against non-routable `.example` URLs.
    pub(super) https_pinned_ip_override: Option<IpAddr>,
    /// Set when this updater refuses every release: a Mainnet build with no pinned `k`-of-`n`
    /// release authority ([`Self::open_refusing`]).
    pub(super) refuses_releases: bool,
    /// The checks every release passes before it may install, and the health watch after
    /// (`docs/UPGRADES.md` §12).
    pub(super) safeguards: super::safeguards::Safeguards,
}

impl NodeSwarmUpdater {
    pub fn open(
        data_dir: PathBuf,
        local_address: Address,
        mode: AutoUpdateMode,
        authority: ReleaseAuthority,
    ) -> Self {
        Self::open_with_pre_sunset_anchor(data_dir, local_address, mode, authority, None)
    }

    /// Opens the updater while supplying an optional BFT-certified [`PreSunsetAnchor`] required to
    /// verify persisted founder-key rotations after `FOUNDER_RELEASE_KEY_SUNSET_EPOCHS` (`P-C05`).
    pub fn open_with_pre_sunset_anchor(
        data_dir: PathBuf,
        local_address: Address,
        mode: AutoUpdateMode,
        authority: ReleaseAuthority,
        pre_sunset_anchor: Option<(
            &PreSunsetAnchor,
            &xcr_primitives::ChainDomain,
            &xcr_consensus::QuorumCommittee,
        )>,
    ) -> Self {
        let mut updater = Self::unloaded(data_dir, local_address, mode, authority);
        updater.load_release_authority_state_with_anchor(pre_sunset_anchor);
        updater.reload_persisted_releases();
        updater.load_safeguard_state();
        updater
    }

    /// Opens the updater by verifying a persisted (possibly pruned) [`ReleaseAuthorityCheckpoint`]
    /// against an on-chain finalized [`xcr_wire_protocol::p2p::SealHeader`] +
    /// [`xcr_consensus::SealCertificate`] (`P-C05`).
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_sealed_checkpoint(
        data_dir: PathBuf,
        local_address: Address,
        mode: AutoUpdateMode,
        authority: ReleaseAuthority,
        seal_header: &xcr_wire_protocol::p2p::SealHeader,
        seal_cert: &xcr_consensus::SealCertificate,
        chain_domain: &xcr_primitives::ChainDomain,
        committee: &xcr_consensus::QuorumCommittee,
    ) -> Result<Self, xcr_release::RotationRefused> {
        let mut updater = Self::unloaded(data_dir, local_address, mode, authority);
        updater.load_release_authority_state_with_anchor(None);
        updater.reload_authority_chain_from_sealed_checkpoint(
            seal_header,
            seal_cert,
            chain_domain,
            committee,
        )?;
        updater.reload_persisted_releases();
        updater.load_safeguard_state();
        Ok(updater)
    }

    /// An updater holding nothing from `<data_dir>/releases` yet.
    fn unloaded(
        data_dir: PathBuf,
        local_address: Address,
        mode: AutoUpdateMode,
        authority: ReleaseAuthority,
    ) -> Self {
        Self {
            data_dir,
            local_address,
            current_build: xcr_primitives::BUILD_NUMBER,
            mode,
            chain: ReleaseAuthorityChain::new(authority),
            handover_rules: ReleaseHandoverRules::PHASE2,
            phase: ReleaseAuthorityPhase::Keyholders,
            compute_window: SealedComputeWindow::new(ReleaseHandoverRules::PHASE2.window_epochs),
            compact_compute_window: CompactSealedComputeWindow::new(
                ReleaseHandoverRules::PHASE2.window_epochs,
            ),
            prefer_work_tallies: false,
            has_external_compact_tallies: false,
            compact_before_last_legacy: None,
            signals: ReleaseSignalTally::default(),
            signer_active_signal: BTreeMap::new(),
            persisted_signal_counts: BTreeMap::new(),
            backed_since: BTreeMap::new(),
            last_custodian_activity_epoch: 0,
            highest_keyholder_build: 0,
            custodian_sunset_epoch: None,
            manifests: BTreeMap::new(),
            first_seen_epoch: BTreeMap::new(),
            epochs_sealed_since_seen: BTreeMap::new(),
            seeded_binaries: BTreeMap::new(),
            rpc_seed_assemblers: BTreeMap::new(),
            verified_assemblers: BTreeMap::new(),
            staged_verified_exes: BTreeMap::new(),
            rejected_builds: BTreeSet::new(),
            active_download: None,
            pending_preflight: None,
            pending_seeder_bitfields: Vec::new(),
            estimated_network_nodes: 0,
            trusted_checkpoint_digests: BTreeMap::new(),
            chunk_serve_limiter: Mutex::new(ChunkServeRateLimiter::new()),
            curl_program: crate::https_fallback::default_curl_program(),
            https_pinned_ip_override: None,
            refuses_releases: false,
            safeguards: super::safeguards::Safeguards::new(),
        }
    }

    /// An updater that refuses every release document and installs nothing: what a Mainnet node
    /// runs while its build has no pinned `k`-of-`n` release authority. It loads no stored
    /// release, never downloads or serves a binary, and [`Self::mode`] is `Off`.
    pub fn open_refusing(data_dir: PathBuf, local_address: Address) -> Self {
        let mut updater = Self::unloaded(
            data_dir,
            local_address,
            AutoUpdateMode::Off,
            ReleaseAuthority::official(),
        );
        updater.refuses_releases = true;
        updater
    }

    /// `true` when this updater refuses every release ([`Self::open_refusing`]).
    pub const fn refuses_releases(&self) -> bool {
        self.refuses_releases
    }

    pub const fn mode(&self) -> AutoUpdateMode {
        self.mode
    }

    /// Updates the estimated total live network node count used to scale HTTPS Wave-0 origin
    /// seeder probability (`P_wave0 = min(0.01, TARGET_ORIGIN_SEEDERS / max(1, N_est))`, `S4-08`).
    /// Immediately updates any active download's [`HttpsFallbackSchedule`].
    pub fn set_estimated_network_nodes(&mut self, estimated_nodes: u64) {
        self.estimated_network_nodes = estimated_nodes;
        if let Some(dl) = self.active_download.as_mut() {
            dl.https_schedule = super::swarm_chunks::HttpsFallbackSchedule::for_node_at_scale(
                &self.local_address,
                dl.build_number,
                &dl.release_digest,
                estimated_nodes,
            );
        }
    }

    /// Returns the currently configured estimated live network node count (`0` = default).
    #[inline]
    pub const fn estimated_network_nodes(&self) -> u64 {
        self.estimated_network_nodes
    }

    /// Returns `true` when one or more completed seeder `SwarmBitfield` broadcasts are still
    /// queued to reach connected peers (`S4-08`).
    #[inline]
    pub fn has_pending_seeder_bitfield_broadcast(&self) -> bool {
        !self.pending_seeder_bitfields.is_empty()
    }

    /// The compute this node has seen, which decides whether an 85% signal is required.
    #[cfg(test)]
    pub(crate) fn compute_window(&self) -> &SealedComputeWindow {
        &self.compute_window
    }

    pub(super) fn releases_dir(&self) -> PathBuf {
        self.data_dir.join("releases")
    }

    pub(super) fn build_dir(&self, build_number: u64) -> PathBuf {
        self.releases_dir().join(format!("build-{build_number}"))
    }

    pub(super) fn binary_file_name(target: PlatformTarget) -> String {
        if target == PlatformTarget::WindowsX86_64 {
            format!("xcr-console-{}.exe", target.as_str())
        } else {
            format!("xcr-console-{}", target.as_str())
        }
    }

    /// Enforces the hard [`MAX_CACHED_BUILDS`] (2-build) cap on cached release binaries in both
    /// RAM (`seeded_binaries`, `staged_verified_exes`) and disk (`releases/build-<N>/xcr-console-*`),
    /// while preserving `rejected.txt` markers so rejected builds are never re-accepted (`WAL Audit C-10`).
    pub(super) fn enforce_cached_build_cap(&mut self) {
        let mut cached_builds: BTreeSet<u64> =
            self.seeded_binaries.keys().map(|(b, _)| *b).collect();
        cached_builds.extend(self.staged_verified_exes.keys().copied());
        if let Ok(entries) = fs::read_dir(self.releases_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if let Some(rest) = name.to_string_lossy().strip_prefix("build-")
                    && let Ok(b) = rest.parse::<u64>()
                    && !self.rejected_builds.contains(&b)
                    && dir_contains_cached_binary(&entry.path())
                {
                    cached_builds.insert(b);
                }
            }
        }
        if cached_builds.len() <= MAX_CACHED_BUILDS {
            return;
        }
        let Some(&min_keep_build) = cached_builds.iter().rev().nth(MAX_CACHED_BUILDS - 1) else {
            return;
        };
        self.seeded_binaries
            .retain(|(b, _), _| *b >= min_keep_build);
        self.verified_assemblers
            .retain(|(b, _), _| *b >= min_keep_build);
        self.rpc_seed_assemblers
            .retain(|(b, _), _| *b >= min_keep_build);
        self.staged_verified_exes
            .retain(|b, _| *b >= min_keep_build);
        for &b in cached_builds.iter().filter(|&&b| b < min_keep_build) {
            prune_cached_binaries_in_dir(&self.build_dir(b));
        }
    }

    /// Reloads previously verified releases under `<data_dir>/releases/build-*`, strictly enforcing
    /// [`MAX_CACHED_BUILDS`] (2 builds) BEFORE reading binary bytes into RAM so startup memory
    /// stays bounded even if many historical builds exist on disk (`WAL Audit C-10`).
    pub(super) fn reload_persisted_releases(&mut self) {
        let Ok(entries) = fs::read_dir(self.releases_dir()) else {
            return;
        };
        let epoch = self.current_authority_eval_epoch();
        let rolled_back = self.rolled_back_builds();
        let mut valid_builds: BTreeMap<u64, (PathBuf, NodeReleaseManifest)> = BTreeMap::new();
        for entry in entries.flatten() {
            let dir = entry.path();
            let Ok(meta) = fs::symlink_metadata(&dir) else {
                continue;
            };
            if !meta.file_type().is_dir() {
                continue;
            }
            let manifest_path = dir.join("manifest.txt");
            if crate::binary_swap::ensure_not_symlink(&manifest_path).is_err() {
                continue;
            }
            let Ok(manifest_txt) = fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Some(manifest) = NodeReleaseManifest::from_manifest_text(&manifest_txt) else {
                continue;
            };
            if !self.release_authorized(&manifest, epoch) {
                continue;
            }
            let b = manifest.build_number;
            if dir.join("rejected.txt").exists() || rolled_back.contains(&b) {
                self.rejected_builds.insert(b);
                prune_cached_binaries_in_dir(&dir);
                continue;
            }
            // Remove any leftover staging temp files from an interrupted pre-flight run.
            if let Ok(files) = fs::read_dir(&dir) {
                for f in files.flatten() {
                    if f.file_name().to_string_lossy().starts_with(".staging.") {
                        let _ = fs::remove_file(f.path());
                    }
                }
            }
            valid_builds.insert(b, (dir, manifest));
        }

        // Only load binary bytes for the top `MAX_CACHED_BUILDS` (2) builds that actually have
        // verified binary files on disk, pruning older cached binaries immediately.
        // Do NOT admit binaries into `staged_verified_exes` here — `load_safeguard_state` admits
        // a binary only after verifying its persisted `--self-check` and `--constitution-report`
        // evidence (`SC-CRIT-01`).
        let mut loaded_binary_builds = 0usize;
        for (b, (dir, manifest)) in valid_builds.into_iter().rev() {
            let first_seen_path = dir.join(FIRST_SEEN_EPOCH_FILE);
            let persisted_seen = if crate::binary_swap::ensure_not_symlink(&first_seen_path).is_ok()
            {
                fs::read_to_string(&first_seen_path)
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
            } else {
                None
            };
            self.first_seen_epoch
                .insert(b, persisted_seen.unwrap_or(epoch));
            if loaded_binary_builds < MAX_CACHED_BUILDS {
                let mut loaded_any = false;
                for (&target, art) in &manifest.artifacts {
                    let bin_path = dir.join(Self::binary_file_name(target));
                    if let Ok(bytes) = crate::binary_swap::read_regular_bytes(&bin_path)
                        && art.verify_complete_binary(&bytes)
                        && let Some(tree) = BinaryChunkTree::build(&bytes)
                    {
                        if let Ok(asm) = self.new_chunk_assembler_for(&manifest, target, epoch)
                            && let Some(completed) =
                                super::swarm_chunks::populate_completed_assembler(
                                    asm, &bytes, &tree,
                                )
                        {
                            self.verified_assemblers.insert((b, target), completed);
                        }
                        self.seeded_binaries
                            .insert((b, target), SeededArtifact { bytes, tree });
                        loaded_any = true;
                    }
                }
                if loaded_any {
                    loaded_binary_builds += 1;
                }
            } else {
                prune_cached_binaries_in_dir(&dir);
            }
            if manifest.has_keyholder_signatures() {
                self.highest_keyholder_build = self.highest_keyholder_build.max(b);
            }
            self.manifests.insert(b, manifest);
        }
        self.enforce_cached_build_cap();
    }

    /// Returns the newest verified manifest text we hold (including our own build if seeded), so
    /// newly connected peers learn about it on `Hello`.
    pub fn latest_manifest_text(&self) -> Option<String> {
        self.manifests
            .values()
            .next_back()
            .map(NodeReleaseManifest::to_manifest_text)
    }

    /// Notifies the updater that consensus sealed `epoch`, with the author and verified weight
    /// of each share the seal paid, and the epoch the ledger recorded the release handover at,
    /// if it has: advances the live-health counters of pending canary rollouts, measures the
    /// compute release signals count at, and takes the handover.
    pub fn on_epoch_sealed(
        &mut self,
        epoch: u64,
        shares: &[(Address, u64)],
        ledger_retired_at: Option<u64>,
    ) {
        self.note_seal_for_health();
        for count in self.epochs_sealed_since_seen.values_mut() {
            *count = count.saturating_add(1);
        }
        if let Err(err) = self.latch_custodian_sunset(epoch) {
            eprintln!("[self-update] warning: failed persisting custodian sunset state: {err}");
        }
        self.observe_sealed_compute(epoch, shares, ledger_retired_at);
    }

    /// Scalable 1B-node equivalent of [`Self::on_epoch_sealed`]: advances rollout health,
    /// adopts ledger Phase-2 retirement if recorded, populates active miner eligibility in
    /// `compute_window` whenever `tally.author_works` is present, and records `tally` directly
    /// into [`CompactSealedComputeWindow`] (`[S3-04]`, `C-C04`).
    pub fn on_epoch_sealed_with_tally(
        &mut self,
        tally: EpochReleaseWorkTally,
        ledger_retired_at: Option<u64>,
    ) -> bool {
        self.note_seal_for_health();
        for count in self.epochs_sealed_since_seen.values_mut() {
            *count = count.saturating_add(1);
        }
        self.adopt_ledger_handover(ledger_retired_at);
        self.record_sealed_epoch_work_tally(tally)
    }

    /// Single-call seal notification for live consensus nodes (`xcr-node/src/mesh_node/tick.rs`):
    /// aggregates verified epoch seal shares via [`EpochReleaseWorkTally::with_author_works`],
    /// populates active miner eligibility for off-chain `ReleaseBuildSignal` ingestion, merges
    /// per-share `release_digest` + `extra_digest_work` + active off-chain miner signals without
    /// double-counting, advances rollout health, and adopts `ledger_retired_at` (`C-C04`).
    pub fn on_epoch_sealed_from_shares<I>(
        &mut self,
        epoch: u64,
        shares: I,
        extra_digest_work: &[(Hash32, u128)],
        ledger_retired_at: Option<u64>,
    ) -> bool
    where
        I: IntoIterator<Item = SealedShareWork>,
    {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum AuthorEpochDigest {
            Single(Hash32),
            Equivocated,
        }

        let mut total_work = 0u128;
        let mut by_author: BTreeMap<Address, u128> = BTreeMap::new();
        let mut author_explicit_work: BTreeMap<Address, u128> = BTreeMap::new();
        let mut author_unspecified_work: BTreeMap<Address, u128> = BTreeMap::new();
        let mut author_digest: BTreeMap<Address, AuthorEpochDigest> = BTreeMap::new();
        let mut by_digest: BTreeMap<Hash32, u128> = BTreeMap::new();
        let mut has_explicit_digests = false;

        for share in shares {
            if share.weight == 0 {
                continue;
            }
            let w = u128::from(share.weight);
            total_work = total_work.saturating_add(w);
            let author_entry = by_author.entry(share.author).or_default();
            *author_entry = author_entry.saturating_add(w);

            if let Some(digest) = share.release_digest
                && digest != Hash32::ZERO
            {
                has_explicit_digests = true;
                let explicit_entry = author_explicit_work.entry(share.author).or_default();
                *explicit_entry = explicit_entry.saturating_add(w);
                match author_digest.get(&share.author).copied() {
                    None => {
                        author_digest.insert(share.author, AuthorEpochDigest::Single(digest));
                    }
                    Some(AuthorEpochDigest::Single(prev)) if prev == digest => {}
                    Some(_) => {
                        // `RB2-L04`: Single miner signaled two distinct release digests in the
                        // same epoch — disqualify its digest vote for this epoch so one miner can
                        // NEVER count weight toward two distinct digests in the same epoch.
                        author_digest.insert(share.author, AuthorEpochDigest::Equivocated);
                    }
                }
            } else {
                let unspec_entry = author_unspecified_work.entry(share.author).or_default();
                *unspec_entry = unspec_entry.saturating_add(w);
            }
        }

        for (&author, &author_total_w) in &by_author {
            match author_digest.get(&author).copied() {
                Some(AuthorEpochDigest::Equivocated) => {
                    // Equivocating miner receives zero release-digest credit in this epoch.
                }
                Some(AuthorEpochDigest::Single(digest)) => {
                    let mut credited = author_explicit_work.get(&author).copied().unwrap_or(0);
                    // Only credit unspecified shares from the same author if their off-chain
                    // signal agrees with their explicit share digest (never toward a 2nd digest).
                    if let Some(&(_, offchain_hash)) = self.signer_active_signal.get(&author)
                        && offchain_hash == digest
                    {
                        credited = credited.saturating_add(
                            author_unspecified_work.get(&author).copied().unwrap_or(0),
                        );
                    }
                    let entry = by_digest.entry(digest).or_default();
                    *entry = entry.saturating_add(credited.min(author_total_w));
                }
                None => {
                    if let Some(&(_, build_hash)) = self.signer_active_signal.get(&author)
                        && build_hash != Hash32::ZERO
                    {
                        let entry = by_digest.entry(build_hash).or_default();
                        *entry = entry.saturating_add(author_total_w);
                    }
                }
            }
        }

        let mut allocated_total: u128 = by_digest
            .values()
            .copied()
            .fold(0u128, u128::saturating_add);
        for &(digest, work) in extra_digest_work {
            if digest == Hash32::ZERO || work == 0 {
                continue;
            }
            has_explicit_digests = true;
            let current = by_digest.get(&digest).copied().unwrap_or(0);
            let remaining = total_work.saturating_sub(allocated_total);
            let additional = work.min(total_work).saturating_sub(current).min(remaining);
            if additional > 0 {
                by_digest.insert(digest, current.saturating_add(additional));
                allocated_total = allocated_total.saturating_add(additional);
            }
        }

        let author_works: Vec<(Address, u128)> = by_author.into_iter().collect();
        let digests: Vec<(Hash32, u128)> = by_digest.into_iter().collect();
        let tally =
            EpochReleaseWorkTally::with_author_works(epoch, total_work, author_works, 0, digests);

        self.note_seal_for_health();
        for count in self.epochs_sealed_since_seen.values_mut() {
            *count = count.saturating_add(1);
        }
        self.adopt_ledger_handover(ledger_retired_at);
        self.record_sealed_epoch_work_tally_inner(tally, has_explicit_digests, false)
    }

    /// Verifies and records a signed `NodeReleaseManifest`. Returns `Ok(true)` the first time this
    /// `build_number` is accepted so the caller re-gossips `AnnounceNodeRelease` once.
    pub fn ingest_manifest(
        &mut self,
        manifest_text: &str,
        active_epoch: u64,
    ) -> Result<bool, String> {
        if self.refuses_releases {
            return Err(REFUSING_RELEASES.to_owned());
        }
        if let Err(err) = self.latch_custodian_sunset(active_epoch) {
            return Err(format!(
                "failed persisting custodian sunset state at epoch {active_epoch}: {err}"
            ));
        }
        let Some(manifest) = NodeReleaseManifest::from_manifest_text(manifest_text) else {
            return Err("malformed NodeReleaseManifest".to_owned());
        };
        let canonical_rules = RuleSchedule::for_network(self.safeguards.network);
        if let Err(refused) = xcr_wire_protocol::release_wire::check_frozen_mainnet_release(
            self.safeguards.network,
            &manifest,
            &canonical_rules,
            None,
        ) {
            return Err(format!(
                "SECURITY ALERT: rejected NodeReleaseManifest violating frozen Mainnet protocol: {refused}"
            ));
        }
        if !self.release_authorized(&manifest, active_epoch) {
            return Err(
                "SECURITY ALERT: rejected NodeReleaseManifest with invalid release signature"
                    .to_owned(),
            );
        }
        self.accept_manifest(manifest, active_epoch)
    }

    /// Records a manifest that [`Self::release_authorized`] accepted, and starts its download.
    pub(super) fn accept_manifest(
        &mut self,
        manifest: NodeReleaseManifest,
        active_epoch: u64,
    ) -> Result<bool, String> {
        if self.refuses_releases {
            return Err(REFUSING_RELEASES.to_owned());
        }
        if let Err(err) = self.latch_custodian_sunset(active_epoch) {
            return Err(format!(
                "failed persisting custodian sunset state at epoch {active_epoch}: {err}"
            ));
        }
        let build = manifest.build_number;
        let rolled_back = self.rolled_back_builds().contains(&build);
        if rolled_back {
            self.rejected_builds.insert(build);
        }
        let is_new = !self.manifests.contains_key(&build);
        if is_new {
            let dir = self.build_dir(build);
            fs::create_dir_all(&dir)
                .map_err(|err| format!("failed creating release dir for build {build}: {err}"))?;
            crate::binary_swap::write_regular_file_atomically(
                &dir.join("manifest.txt"),
                manifest.to_manifest_text().as_bytes(),
            )
            .map_err(|err| format!("failed persisting manifest for build {build}: {err}"))?;
            crate::binary_swap::write_regular_file_atomically(
                &dir.join(FIRST_SEEN_EPOCH_FILE),
                active_epoch.to_string().as_bytes(),
            )
            .map_err(|err| {
                format!("failed persisting first_seen_epoch for build {build}: {err}")
            })?;
        }
        if self.effective_release_phase(active_epoch) == ReleaseAuthorityPhase::Keyholders
            && is_new
            && build > self.current_build
            && build > self.highest_keyholder_build
            && manifest.has_keyholder_signatures()
            && xcr_release::verify_release_authority_at_epoch(
                active_epoch,
                &manifest,
                self.chain.head(),
                ReleaseAuthorityPhase::Keyholders,
                None,
            )
            && let Err(err) = self.note_keyholder_manifest_activity(build, active_epoch)
        {
            return Err(format!(
                "failed persisting custodian activity epoch for build {build}: {err}"
            ));
        }
        if is_new {
            self.first_seen_epoch.insert(build, active_epoch);
            self.epochs_sealed_since_seen.insert(build, 0);
        }
        self.manifests.insert(build, manifest.clone());

        // Start a swarm download if this build is newer than ours, newer than any staged build,
        // not already running background preflight, not rejected or rolled back, and carries an
        // artifact for our compile-time OS/CPU target!
        let preflight_active_for_build = self
            .pending_preflight
            .as_ref()
            .is_some_and(|p| p.build_number == build);
        if self.mode != AutoUpdateMode::Off
            && build > self.current_build
            && !self.staged_verified_exes.contains_key(&build)
            && !self.rejected_builds.contains(&build)
            && !rolled_back
            && !preflight_active_for_build
            && let Some(my_target) = PlatformTarget::current()
            && manifest.artifacts.contains_key(&my_target)
            && self
                .active_download
                .as_ref()
                .is_none_or(|d| build > d.build_number)
            && let Ok(assembler) = self.new_chunk_assembler_for(&manifest, my_target, active_epoch)
            && let Some(download) = ActiveSwarmDownload::from_assembler(
                &manifest,
                my_target,
                assembler,
                &self.local_address,
                self.estimated_network_nodes,
                Instant::now(),
            )
        {
            self.active_download = Some(download);
        }
        Ok(is_new)
    }
}

fn dir_contains_cached_binary(dir: &Path) -> bool {
    let Ok(files) = fs::read_dir(dir) else {
        return false;
    };
    files
        .flatten()
        .any(|f| f.file_name().to_string_lossy().starts_with("xcr-console-"))
}

fn prune_cached_binaries_in_dir(dir: &Path) {
    let Ok(files) = fs::read_dir(dir) else {
        return;
    };
    for f in files.flatten() {
        let name = f.file_name();
        let name_s = name.to_string_lossy();
        let path = f.path();
        if name_s.starts_with("xcr-console-") || name_s.starts_with(".staging.") {
            let _ = fs::remove_file(&path);
        } else if name_s.ends_with(".parts") {
            let _ = fs::remove_dir_all(&path);
        }
    }
}
