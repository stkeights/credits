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

//! When a downloaded release may replace the running binary, 5-gate swap authorization, and the
//! status shown to the operator.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Notice-period enforcement, deterministic per-node canary/early/main
//!   rollout slot scheduling, and indivisible 5-gate binary-swap authorization live solely in
//!   `xcr_wire_protocol::update_machine::{NoticePeriodAndRolloutGate, RolloutSchedule,
//!   RolloutGateRefused, authorize_binary_swap, MaySwapBinary}` and are delegated here.

use xcr_wire_protocol::release_wire::ReleaseInstallContext;

use super::*;

impl NodeSwarmUpdater {
    /// Runs all five `xcr-protocol` pre-swap gates atomically via
    /// [`authorize_binary_swap`] and returns the sealed [`MaySwapBinary`] capability token
    /// required by [`swap_authorized_binary`]:
    ///
    /// 1. Release authority & Frozen Mainnet / Phase-2 supermajority installability;
    /// 2. Notice period and deterministic staggered rollout slot ([`NoticePeriodAndRolloutGate`]);
    /// 3. 100% verified `32 KiB` chunk assembly ([`SwarmChunkAssembler`]);
    /// 4. Pre-flight `--self-check` banner matching `manifest.version` and `manifest.build_number`;
    /// 5. Complete `--constitution-report` + healthy [`TrialConductGate`] + strict consecutive
    ///    `--shadow-replay` agreement.
    ///
    /// Always fails closed whenever `build` is rejected/rolled back or any gate's evidence is
    /// absent (`SC-CRIT-01`, `SC-CRIT-02`).
    pub fn authorize_swap(
        &self,
        build: u64,
        active_epoch: u64,
        rules: &RuleSchedule,
    ) -> Result<MaySwapBinary, SwapAuthorizationError> {
        if self.rejected_builds.contains(&build) || self.rolled_back_builds().contains(&build) {
            return Err(SwapAuthorizationError::TrialConductNotHealthy(
                TrialVerdict::Rollback(TrialRollbackReason::CrashLoop { crashes: 2 }),
            ));
        }
        let manifest = self
            .manifests
            .get(&build)
            .ok_or(SwapAuthorizationError::ManifestBuildHashMismatch)?;
        let target = PlatformTarget::current().ok_or(
            SwapAuthorizationError::ChunkAssemblyFailed(ChunkAssemblyError::MissingTargetArtifact),
        )?;
        let assembler = self.verified_assemblers.get(&(build, target)).ok_or(
            SwapAuthorizationError::ChunkAssemblyFailed(ChunkAssemblyError::Incomplete {
                missing: manifest
                    .artifacts
                    .get(&target)
                    .map_or(1, NodeBinaryArtifact::total_chunks),
            }),
        )?;
        let preflight = self
            .safeguards
            .preflight_evidence
            .get(&build)
            .ok_or(SwapAuthorizationError::SelfCheckParseFailed)?;
        let transcript = self.safeguards.shadow_transcripts.get(&build).ok_or(
            SwapAuthorizationError::InsufficientShadowSeals {
                agreed: 0,
                required: super::shadow::required_shadow_seals(
                    manifest.required_by_epoch,
                    active_epoch,
                ),
            },
        )?;

        let build_hash = manifest.reproducible_build_hash();
        let install_ctx = ReleaseInstallContext {
            network: self.safeguards.network,
            current_epoch: EpochId(active_epoch),
            authority: self.chain.head(),
            phase: self.protocol_install_phase(active_epoch),
            handover_rules: self.handover_rules,
            compute_window: &self.compute_window,
            signals: &self.signals,
            backed_since_epoch: self.backed_since.get(&build_hash).copied().map(EpochId),
            current_rules: rules,
            candidate_rules: None,
            candidate_rule_entries: None,
            last_authority_activity_epoch: Some(EpochId(self.last_custodian_activity_epoch)),
            compact_compute_window: self.compact_window_for_install(&build_hash),
        };
        let rollout_gate = self.rollout_gate_for(manifest, active_epoch);
        let shadow_evidence = ShadowReplayEvidence {
            constitution_challenge: preflight.constitution_challenge,
            own_constitution_report_lines: &preflight.own_constitution_report_lines,
            constitution_report_lines: &preflight.constitution_report_lines,
            expected_checkpoints: &transcript.expected_checkpoints,
            observed_shadow_lines: &transcript.observed_shadow_lines,
            trial_conduct: &transcript.conduct,
        };
        authorize_binary_swap(
            manifest,
            &install_ctx,
            &rollout_gate,
            &self.local_address,
            active_epoch.saturating_mul(EPOCH_SECS),
            target,
            assembler,
            &preflight.self_check_stdout,
            &shadow_evidence,
        )
    }

    /// Evaluates Canary Wave timing, notice period, consensus liveness, `AutoUpdateMode`, and
    /// unconditionally enforces all 5 `xcr-protocol` pre-swap gates via [`Self::authorize_swap`]
    /// (failing closed if any gate or evidence is missing, `SC-CRIT-01`).
    pub fn ready_to_apply(
        &self,
        active_epoch: u64,
        rules: &RuleSchedule,
        peer_hellos: &[(u16, u16, u64)],
    ) -> Option<(PathBuf, NodeReleaseManifest)> {
        if matches!(self.mode, AutoUpdateMode::Off | AutoUpdateMode::StageOnly) {
            return None;
        }
        let (&build, staged_path) = self.staged_verified_exes.iter().next_back()?;
        if build <= self.current_build {
            return None;
        }
        if self.rejected_builds.contains(&build) || self.rolled_back_builds().contains(&build) {
            return None;
        }
        let manifest = self.manifests.get(&build)?;
        // Checked again now, not only when the manifest arrived: since then the policy may
        // have been replaced. Delegates to `verify_release_installable`, enforcing the Frozen
        // Mainnet Protocol Invariant, founder-key sunset, and full-window 85% compute
        // supermajority + grace period in Phase 2. No mode skips this.
        if !self.release_installable(manifest, active_epoch, rules) {
            return None;
        }
        // Notice-period and deterministic canary/early/main rollout wave evaluation delegated
        // solely to `xcr_wire_protocol::update_machine::NoticePeriodAndRolloutGate`.
        let schedule = self
            .evaluate_notice_and_rollout(manifest, active_epoch)
            .ok()?;
        let max_known_ver = rules.max_known_version();

        // WAL Audit C-9: Never allow unauthenticated peer `Hello` counts (`peers_ahead`) to
        // bypass `AutoUpdateMode::LockedIn`.
        if self.mode == AutoUpdateMode::LockedIn && manifest.protocol_version > max_known_ver {
            let has_locked = !rules.upcoming(EpochId(active_epoch)).is_empty();
            let emergency_required = manifest.required_by_epoch.is_some();
            if !has_locked && !emergency_required {
                return None;
            }
        }

        // Live consensus health gate for non-Canary waves (`99%` of the network): if peers are
        // already connected and `rollout_window_epochs > 0`, require at least 1 epoch seal since
        // the release appeared (unless `required_by_epoch` is imminent!).
        if self.mode != AutoUpdateMode::Eager
            && schedule.wave != CanaryWave::CanaryOnePercent
            && manifest.rollout_window_epochs > 0
            && !peer_hellos.is_empty()
            && manifest
                .required_by_epoch
                .is_none_or(|req| active_epoch.saturating_add(2) < req)
        {
            let sealed_since = self
                .epochs_sealed_since_seen
                .get(&build)
                .copied()
                .unwrap_or(0);
            if sealed_since == 0 {
                return None;
            }
        }

        // Unconditionally enforce all 5 `xcr-protocol` pre-swap gates atomically via
        // `authorize_binary_swap` — NEVER fail open when evidence is missing (`SC-CRIT-01`).
        self.authorize_swap(build, active_epoch, rules).ok()?;

        Some((staged_path.clone(), manifest.clone()))
    }

    /// Like [`Self::ready_to_apply`], additionally requiring and returning the sealed
    /// [`MaySwapBinary`] capability token minted by [`authorize_binary_swap`] across all 5
    /// `xcr-protocol` gates.
    pub fn ready_to_apply_authorized(
        &self,
        active_epoch: u64,
        rules: &RuleSchedule,
        peer_hellos: &[(u16, u16, u64)],
    ) -> Option<(PathBuf, NodeReleaseManifest, MaySwapBinary)> {
        let (staged_path, manifest) = self.ready_to_apply(active_epoch, rules, peer_hellos)?;
        let token = self
            .authorize_swap(manifest.build_number, active_epoch, rules)
            .ok()?;
        Some((staged_path, manifest, token))
    }

    /// Runs all 5 `xcr-protocol` pre-swap gates via [`Self::authorize_swap`] and atomically swaps
    /// the running executable using [`swap_authorized_binary`].
    pub fn apply_authorized_update(
        &self,
        build: u64,
        active_epoch: u64,
        rules: &RuleSchedule,
    ) -> io::Result<PathBuf> {
        self.apply_authorized_update_with_run(
            build,
            active_epoch,
            rules,
            crate::binary_swap::operational_network_run(self.safeguards.network),
        )
    }

    /// Like [`Self::apply_authorized_update`], passing an explicit `current_practice_run` pin
    /// (`HI-29`).
    pub fn apply_authorized_update_with_run(
        &self,
        build: u64,
        active_epoch: u64,
        rules: &RuleSchedule,
        current_practice_run: u32,
    ) -> io::Result<PathBuf> {
        let manifest = self.manifests.get(&build).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("manifest for build {build} not found"),
            )
        })?;
        let token = self
            .authorize_swap(build, active_epoch, rules)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        crate::binary_swap::swap_authorized_binary_with_run(
            &token,
            self.safeguards.network,
            &self.data_dir,
            manifest,
            current_practice_run,
        )
    }

    /// Builds the `NodeUpdateStatusWire` telemetry response for `GetNodeUpdateStatus`.
    pub fn status_snapshot(
        &self,
        active_epoch: EpochId,
        rules: &RuleSchedule,
        peer_hellos: &[(u16, u16, u64)],
    ) -> NodeUpdateStatusWire {
        let cur_proto = rules.rules_at(active_epoch).version;
        let max_proto = rules.max_known_version();
        let latest_seen_build = self
            .manifests
            .keys()
            .next_back()
            .copied()
            .unwrap_or(self.current_build);
        let staged_ready_build = self
            .staged_verified_exes
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0);
        let (canary_wave, rollout_unlock_epoch) = if let Some(m) =
            self.manifests.get(&latest_seen_build)
            && latest_seen_build > self.current_build
        {
            let gate = self.rollout_gate_for(m, active_epoch.0);
            let schedule = gate
                .schedule_for_node(&self.local_address, &m.reproducible_build_hash())
                .ok();
            let (w, unlock_epoch, notice_ready_epoch) = schedule.map_or(
                (CanaryWave::CanaryOnePercent, active_epoch.0, active_epoch.0),
                |s| {
                    (
                        s.wave,
                        s.unlock_unix.div_ceil(EPOCH_SECS),
                        s.notice_ready_unix.div_ceil(EPOCH_SECS),
                    )
                },
            );
            let label = match w {
                CanaryWave::CanaryOnePercent => "canary-1%",
                CanaryWave::EarlyNinePercent => "early-9%",
                CanaryWave::MainRollingWave => "main-90%",
            };
            // Before the release may install: where it stands in the safeguards (§12), and the
            // soonest it could install.
            match self.safeguard_status(latest_seen_build) {
                Some(stage) => {
                    let soonest = match &self.safeguards.shadow {
                        Some(s) if s.build == latest_seen_build => notice_ready_epoch,
                        _ => unlock_epoch,
                    };
                    (stage, soonest)
                }
                None => (label.to_owned(), unlock_epoch),
            }
        } else {
            ("current".to_owned(), active_epoch.0)
        };
        let peers_ahead_count = u32::try_from(
            peer_hellos
                .iter()
                .filter(|(_, max_v, b)| *max_v > max_proto || *b > self.current_build)
                .count(),
        )
        .unwrap_or(u32::MAX);
        let signalled = rules.signalled_statuses(active_epoch);
        // The public countdown (§12 item 5): every rule change scheduled at a fixed epoch, with
        // the epochs left. Signalled ones that locked in say so below.
        let mut sig_parts: Vec<String> = rules
            .upcoming(active_epoch)
            .into_iter()
            .filter(|(version, _)| {
                !signalled.iter().any(|st| match st {
                    SignalledDeploymentStatus::Pending { version: v, .. }
                    | SignalledDeploymentStatus::Signaling { version: v, .. }
                    | SignalledDeploymentStatus::LockedIn { version: v, .. }
                    | SignalledDeploymentStatus::Failed { version: v, .. } => v == version,
                })
            })
            .map(|(version, at)| {
                format!(
                    "v{version}: fixed -> active@{} (in {} epochs)",
                    at.0,
                    at.0.saturating_sub(active_epoch.0)
                )
            })
            .collect();
        sig_parts.extend(signalled.into_iter().map(|st| match st {
            SignalledDeploymentStatus::Pending {
                bit,
                version,
                start_epoch,
                ..
            } => format!("v{version}(bit {bit}): pending@{}", start_epoch.0),
            SignalledDeploymentStatus::Signaling {
                bit,
                version,
                yes_weight,
                total_weight,
                window_end_epoch,
            } => {
                let pct = yes_weight
                    .saturating_mul(100)
                    .checked_div(total_weight)
                    .unwrap_or(0);
                format!(
                    "v{version}(bit {bit}): signaling {pct}% until epoch {}",
                    window_end_epoch.0
                )
            }
            SignalledDeploymentStatus::LockedIn {
                bit,
                version,
                achieved_bps,
                activates_at,
            } => format!(
                "v{version}(bit {bit}): locked-in ({}.{:02}%) -> active@{} (in {} epochs)",
                achieved_bps / 100,
                achieved_bps % 100,
                activates_at.0,
                activates_at.0.saturating_sub(active_epoch.0)
            ),
            SignalledDeploymentStatus::Failed {
                bit,
                version,
                achieved_bps,
            } => format!(
                "v{version}(bit {bit}): failed ({}.{:02}%)",
                achieved_bps / 100,
                achieved_bps % 100
            ),
        }));

        NodeUpdateStatusWire {
            current_version: xcr_primitives::FULL_VERSION.to_owned(),
            current_build: self.current_build,
            protocol_version: cur_proto,
            max_known_version: max_proto,
            auto_update_mode: self.mode.as_str().to_owned(),
            latest_seen_build,
            staged_ready_build,
            canary_wave,
            rollout_unlock_epoch,
            active_epoch: active_epoch.0,
            peers_ahead_count,
            total_peers: u32::try_from(peer_hellos.len()).unwrap_or(u32::MAX),
            signalled_summary: if sig_parts.is_empty() {
                "none".to_owned()
            } else {
                sig_parts.join("; ")
            },
        }
    }
}
