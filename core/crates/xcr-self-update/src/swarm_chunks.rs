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
/// Base backoff duration when a peer times out on a chunk request (doubles per strike up to 60s).
const TIMEOUT_BACKOFF_BASE_SECS: u64 = 2;
/// Maximum backoff duration for a stalled or corrupt chunk peer (60s).
const MAX_PEER_BACKOFF_SECS: u64 = 60;
/// Strikes added immediately when a peer delivers a chunk failing Merkle verification.
const CORRUPT_CHUNK_STRIKES: u32 = 3;
/// Stall window before triggering the HTTPS fallback even after partial swarm progress.
const SWARM_STALL_HTTPS_FALLBACK: Duration = Duration::from_secs(10);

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

/// Builds a fully populated, verified [`SwarmChunkAssembler`] for an already-verified binary image
/// (used for HTTPS fallback, disk reload, and Gate 3 of [`authorize_binary_swap`]).
pub(super) fn build_completed_assembler(
    manifest: &NodeReleaseManifest,
    authority: &ReleaseAuthority,
    target: PlatformTarget,
    bytes: &[u8],
    tree: &BinaryChunkTree,
) -> Option<SwarmChunkAssembler> {
    let mut assembler =
        SwarmChunkAssembler::from_node_manifest(manifest, authority, target).ok()?;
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

        let authority = *self.chain.head();
        let key = (build, target);
        if let std::collections::btree_map::Entry::Vacant(e) = self.rpc_seed_assemblers.entry(key) {
            let asm = SwarmChunkAssembler::from_node_manifest(&manifest, &authority, target)
                .map_err(|err| format!("failed initializing chunk assembler: {err}"))?;
            e.insert(asm);
        }
        let is_complete = {
            let assembler = self
                .rpc_seed_assemblers
                .get_mut(&key)
                .expect("inserted above");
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
            let completed = self
                .rpc_seed_assemblers
                .remove(&key)
                .expect("checked complete");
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
        let completed = build_completed_assembler(
            &manifest,
            &authority,
            target,
            &disk_bytes,
            &tree,
        )
        .ok_or_else(|| {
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
        let tracked_peer = dl.in_flight.remove(&chunk_index).map(|(p, _)| p);
        match dl
            .assembler
            .ingest_chunk(chunk_index, chunk_bytes.clone(), &merkle_proof)
        {
            Err(ChunkAssemblyError::DuplicateChunk(_)) => Ok(false),
            Err(e) => {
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
                dl.last_progress_at = now;
                dl.relay_chunks
                    .insert(chunk_index, (chunk_bytes, merkle_proof));
                Ok(false)
            }
            Ok(ChunkIngestStatus::Complete) => {
                dl.last_progress_at = now;
                let finished = self.active_download.take().unwrap();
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
    /// [`Self::finalize_assembled_binary`]. Also invoked automatically by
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
                self.refuse_build(b, &why);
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

    fn finish_preflight_job(&mut self, job: PreflightJobResult) -> Result<String, String> {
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
                constitution_report_lines,
            }) => {
                // Re-verify `tmp_path` SHA-256 immediately before placing it at `final_path`
                // so a local attacker cannot tamper with it during the pre-flight window.
                if let Err(e) =
                    crate::binary_swap::verify_regular_file_sha256(&tmp_path, &expected_sha256)
                {
                    let _ = fs::remove_file(&tmp_path);
                    let why = format!("staged binary changed during pre-flight: {e}");
                    self.refuse_build(build_number, &why);
                    return Err(format!(
                        "build {build_number} rejected by pre-flight --self-check: {why}"
                    ));
                }
                if let Err(e) = crate::binary_swap::place_temp_over_dest(&final_path, &tmp_path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e.to_string());
                }
                self.record_first_new_rule_epoch(build_number, first_new_rule);
                self.record_preflight_evidence(
                    build_number,
                    self_check_stdout,
                    constitution_report_lines,
                );
                if !self
                    .verified_assemblers
                    .contains_key(&(build_number, target))
                    && let Some(manifest) = self.manifests.get(&build_number)
                    && let Some(asm) = build_completed_assembler(
                        manifest,
                        self.chain.head(),
                        target,
                        &assembled,
                        &tree,
                    )
                {
                    self.verified_assemblers.insert((build_number, target), asm);
                }
                self.staged_verified_exes.insert(build_number, final_path);
                self.seeded_binaries.insert(
                    (build_number, target),
                    SeededArtifact {
                        bytes: assembled,
                        tree,
                    },
                );
                self.enforce_cached_build_cap();
                Ok(format!(
                    "verified & staged xcr-console build {build_number} ({}) for P2P swarm seeding",
                    target.as_str()
                ))
            }
            Err(why) => {
                let _ = fs::remove_file(&tmp_path);
                let _ = fs::remove_file(&final_path);
                self.refuse_build(build_number, &why);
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
                .unwrap_or(0);
            let challenge = super::constitution::fresh_challenge();
            let expected_sha256 = art.sha256;
            let (tx, receiver) = mpsc::sync_channel(1);
            let worker_tmp_path = tmp_path.clone();
            thread::Builder::new()
                .name("xcr-update-preflight".to_owned())
                .spawn(move || {
                    let outcome = super::self_check::run_preflight_self_check_banner(&worker_tmp_path)
                        .and_then(|(reported, self_check_stdout)| {
                            if reported == build_number {
                                Ok(self_check_stdout)
                            } else {
                                Err(format!(
                                    "the binary reports build {reported}, its manifest says {build_number}"
                                ))
                            }
                        })
                        .and_then(|self_check_stdout| {
                            super::constitution::run_constitution_check_with_evidence(
                                &worker_tmp_path,
                                network,
                                first_seen,
                                challenge,
                            )
                            .map(|(first_new_rule, constitution_report_lines)| PreflightSuccess {
                                first_new_rule,
                                self_check_stdout,
                                constitution_report_lines,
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
            && let Some(manifest) = self.manifests.get(&build_number)
            && let Some(asm) =
                build_completed_assembler(manifest, self.chain.head(), target, &assembled, &tree)
        {
            self.verified_assemblers.insert((build_number, target), asm);
        }
        self.seeded_binaries.insert(
            (build_number, target),
            SeededArtifact {
                bytes: assembled,
                tree,
            },
        );
        self.enforce_cached_build_cap();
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

    /// Generates up to `MAX_IN_FLIGHT_SWARM_CHUNKS` parallel chunk requests striped across
    /// healthy connected peers, rotating away from timed-out/corrupt peers and keeping the HTTPS
    /// fallback armed whenever the swarm stalls for [`SWARM_STALL_HTTPS_FALLBACK`] (even after
    /// partial progress, `WAL Audit C-10`). Also harvests any finished background pre-flight job.
    pub fn poll_swarm_requests(
        &mut self,
        connected_peers: &[(SocketAddr, u64)],
    ) -> Vec<(SocketAddr, P2pMessage)> {
        let _ = self.poll_pending_preflight();

        let Some(dl) = self.active_download.as_mut() else {
            return Vec::new();
        };
        let now = Instant::now();

        // Penalize peers whose chunk requests timed out so we rotate away from stalled peers.
        let mut timed_out_chunks = Vec::new();
        for (&idx, &(peer, sent_at)) in &dl.in_flight {
            if now.duration_since(sent_at) >= CHUNK_REQUEST_TIMEOUT {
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
            if let Ok(bytes) = result {
                let (build, target, art) = (dl.build_number, dl.target, dl.artifact.clone());
                if self
                    .finalize_assembled_binary(build, target, &art, bytes)
                    .is_ok()
                {
                    return Vec::new();
                }
            }
        }

        let Some(dl) = self.active_download.as_mut() else {
            return Vec::new();
        };
        // Trigger HTTPS fallback whenever no new verified chunk has arrived for 10s (even if some
        // earlier chunks succeeded, defeating 1-chunk trickle swarm eclipse attacks!).
        if !dl.https_attempted
            && dl.https_fetch.is_none()
            && now.duration_since(dl.last_progress_at) >= SWARM_STALL_HTTPS_FALLBACK
            && let Some(url) = dl.artifact.https_url.clone()
        {
            dl.https_attempted = true;
            if https_fallback::https_url_is_acceptable(&url) {
                dl.https_fetch = https_fallback::HttpsFetch::start(
                    self.curl_program.clone(),
                    url,
                    dl.artifact.byte_len,
                    self.https_pinned_ip_override,
                )
                .ok();
            }
        }

        let Some(dl) = self.active_download.as_mut() else {
            return Vec::new();
        };
        if connected_peers.is_empty() || dl.in_flight.len() >= MAX_IN_FLIGHT_SWARM_CHUNKS {
            return Vec::new();
        }

        let is_healthy = |addr: &SocketAddr| {
            dl.peer_penalties
                .get(addr)
                .is_none_or(|(_, until)| now >= *until)
        };
        // Prefer healthy peers already running `>= build_number`, then any healthy peer, and only
        // fall back to least-penalized peers if every connected peer is currently in backoff.
        let healthy_preferred: Vec<SocketAddr> = connected_peers
            .iter()
            .filter(|(a, b)| *b >= dl.build_number && is_healthy(a))
            .map(|(a, _)| *a)
            .collect();
        let pool: Vec<SocketAddr> = if !healthy_preferred.is_empty() {
            healthy_preferred
        } else {
            let healthy_any: Vec<SocketAddr> = connected_peers
                .iter()
                .filter(|(a, _)| is_healthy(a))
                .map(|(a, _)| *a)
                .collect();
            if !healthy_any.is_empty() {
                healthy_any
            } else {
                let mut fallback: Vec<(u32, SocketAddr)> = connected_peers
                    .iter()
                    .map(|(a, _)| {
                        let strikes = dl.peer_penalties.get(a).map_or(0, |(s, _)| *s);
                        (strikes, *a)
                    })
                    .collect();
                fallback.sort_by_key(|(s, _)| *s);
                fallback.into_iter().map(|(_, a)| a).collect()
            }
        };

        let mut out = Vec::new();
        for idx in dl.assembler.missing_chunks() {
            if dl.in_flight.len() >= MAX_IN_FLIGHT_SWARM_CHUNKS {
                break;
            }
            if dl.in_flight.contains_key(&idx) {
                continue;
            }
            let peer = pool[dl.peer_cursor % pool.len()];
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
