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

//! **Upgrades that can't touch the money** (`docs/UPGRADES.md` §12): the steps every release
//! passes on this node, after its self-check and before it may install, and what the operator
//! sees of them.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Notice-period timing and deterministic per-node canary/early/main
//!   rollout slot scheduling delegate solely to
//!   `xcr_wire_protocol::update_machine::{NoticePeriodAndRolloutGate, RolloutSchedule,
//!   RolloutGateRefused}`; this module retains only OS evidence persistence and shadow-run
//!   orchestration.
//!
//! 1. The money-rule check ([`super::constitution`]), once, right after the self-check.
//! 2. The shadow run ([`super::shadow`]) on this node's live ledger, for a day of seals. It is
//!    also the notice period: nothing installs earlier than it ends.
//! 3. Then the rollout wave counts from the epoch the shadow passed (`ready_to_apply`), and after
//!    the switch the health watch ([`super::health`]) can send the node back.
//!
//! A refused release is never installed by this node: the reason is kept in
//! `releases/build-<N>/rejected.txt` across restarts.

use super::health::{HealthMeter, HealthWatch, RollbackCause};
use super::shadow::{ShadowRun, ShadowTranscript, ShadowVerdict, required_shadow_seals};
use super::*;

const REJECTED_FILE: &str = "rejected.txt";
const PASSED_FILE: &str = "shadow_passed.txt";
const NEW_RULE_FILE: &str = "first_new_rule_epoch.txt";
const PREFLIGHT_SELF_CHECK_FILE: &str = "preflight_self_check.txt";
const CONSTITUTION_CHALLENGE_FILE: &str = "constitution_challenge.txt";
const CONSTITUTION_REPORT_FILE: &str = "constitution_report.txt";
const EXPECTED_CHECKPOINTS_FILE: &str = "expected_checkpoints.txt";
const SHADOW_TRANSCRIPT_FILE: &str = "shadow_transcript.txt";

/// Verbatim pre-flight `--self-check` banner, challenge nonce, this node's own expected
/// `--constitution-report` lines, and candidate `--constitution-report` lines retained for
/// Gates 4 and 5 of [`authorize_binary_swap`].
#[derive(Clone, Debug)]
pub(super) struct PreflightEvidence {
    pub(super) self_check_stdout: String,
    pub(super) constitution_challenge: Hash32,
    pub(super) own_constitution_report_lines: Vec<String>,
    pub(super) constitution_report_lines: Vec<String>,
}

/// The safeguards' state in the updater.
pub struct Safeguards {
    pub(super) network: NetworkProfile,
    pub(super) shadow: Option<ShadowRun>,
    /// Builds whose shadow run passed, with the epoch it passed at.
    pub(super) passed: BTreeMap<u64, u64>,
    /// Verified `--self-check` and `--constitution-report` outputs keyed by build number.
    pub(super) preflight_evidence: BTreeMap<u64, PreflightEvidence>,
    /// Completed `--shadow-replay` transcripts keyed by build number.
    pub(super) shadow_transcripts: BTreeMap<u64, ShadowTranscript>,
    /// For each checked build, the earliest epoch a rule it adds could activate.
    pub(super) first_new_rule: BTreeMap<u64, Option<u64>>,
    /// Why each refused build was refused.
    pub(super) refused: BTreeMap<u64, String>,
    pub(super) health: HealthMeter,
    pub(super) watch: Option<HealthWatch>,
    pub(super) switched_at: Instant,
    pub(super) last_rollback_cause: Option<RollbackCause>,
}

impl Safeguards {
    pub(super) fn new() -> Self {
        Self {
            network: NetworkProfile::LocalDevnet,
            shadow: None,
            passed: BTreeMap::new(),
            preflight_evidence: BTreeMap::new(),
            shadow_transcripts: BTreeMap::new(),
            first_new_rule: BTreeMap::new(),
            refused: BTreeMap::new(),
            health: HealthMeter::default(),
            watch: None,
            switched_at: Instant::now(),
            last_rollback_cause: None,
        }
    }
}

/// Loads a persisted shadow transcript from `dir`, strictly separating this node's own trusted
/// checkpoints (`expected_checkpoints.txt`) from the candidate's stdout (`shadow_transcript.txt`).
/// Never parses `expected_checkpoints` from `shadow_transcript.txt` (`SC-CRIT-01`).
fn load_shadow_transcript(dir: &Path) -> Option<ShadowTranscript> {
    let expected_path = dir.join(EXPECTED_CHECKPOINTS_FILE);
    let observed_path = dir.join(SHADOW_TRANSCRIPT_FILE);
    if crate::binary_swap::ensure_not_symlink(&expected_path).is_err()
        || crate::binary_swap::ensure_not_symlink(&observed_path).is_err()
    {
        return None;
    }
    let expected_raw = fs::read_to_string(&expected_path).ok()?;
    let observed_raw = fs::read_to_string(&observed_path).ok()?;
    let mut expected_checkpoints = Vec::new();
    let mut last_epoch: Option<u64> = None;
    for line in expected_raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cp = xcr_wire_protocol::update_abi::parse_shadow_checkpoint(trimmed)?;
        if last_epoch.is_some_and(|prev| cp.epoch <= prev) {
            return None;
        }
        last_epoch = Some(cp.epoch);
        expected_checkpoints.push(cp);
    }
    let observed_shadow_lines: Vec<String> = observed_raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    if expected_checkpoints.is_empty() || observed_shadow_lines.is_empty() {
        return None;
    }
    Some(ShadowTranscript {
        expected_checkpoints,
        observed_shadow_lines,
        conduct: TrialConductGate::default(),
    })
}

/// The seals a shadow run needs on `network`. A local development network may set fewer with
/// `XCR_SHADOW_SEALS`, for multi-node tests; no public network can.
fn shadow_seals_for(network: NetworkProfile, by_rule: u64) -> u64 {
    if network == NetworkProfile::LocalDevnet
        && let Some(n) = env::var("XCR_SHADOW_SEALS")
            .ok()
            .and_then(|v| v.parse().ok())
    {
        return n;
    }
    by_rule
}

impl NodeSwarmUpdater {
    /// Sets the network this node runs, which the safeguards check releases for.
    /// Re-validates any previously reloaded manifests against the network's rules (enforcing
    /// the Frozen Mainnet Protocol Invariant when switching to [`NetworkProfile::Mainnet`]).
    #[must_use]
    pub fn with_network(mut self, network: NetworkProfile) -> Self {
        self.safeguards.network = network;
        if network == NetworkProfile::Mainnet {
            let epoch = self.current_authority_eval_epoch();
            let disallowed: Vec<u64> = self
                .manifests
                .iter()
                .filter(|(_, m)| !self.release_authorized(m, epoch))
                .map(|(&b, _)| b)
                .collect();
            for b in disallowed {
                self.manifests.remove(&b);
                self.staged_verified_exes.remove(&b);
                self.seeded_binaries.retain(|(sb, _), _| *sb != b);
                self.verified_assemblers.retain(|(sb, _), _| *sb != b);
                self.rpc_seed_assemblers.retain(|(sb, _), _| *sb != b);
                if self
                    .active_download
                    .as_ref()
                    .is_some_and(|d| d.build_number == b)
                {
                    self.active_download = None;
                }
            }
            let invalid_preflight: Vec<u64> = self
                .safeguards
                .preflight_evidence
                .iter()
                .filter(|(_, ev)| {
                    xcr_wire_protocol::update_abi::verify_constitution_report_evidence(
                        &ev.own_constitution_report_lines,
                        &ev.constitution_report_lines,
                        &ev.constitution_challenge,
                        NetworkProfile::Mainnet,
                    )
                    .is_err()
                })
                .map(|(&b, _)| b)
                .collect();
            for b in invalid_preflight {
                self.safeguards.preflight_evidence.remove(&b);
                self.staged_verified_exes.remove(&b);
            }
        }
        self
    }

    /// Loads what the safeguards decided before a restart: refused, rolled-back and passed
    /// builds, verified pre-flight evidence, separated shadow transcripts, and the health watch
    /// this build is under. Only builds with verified pre-flight evidence AND a completed chunk
    /// assembler are admitted into `staged_verified_exes` (`SC-CRIT-01`).
    pub(super) fn load_safeguard_state(&mut self) {
        let rolled_back = self.rolled_back_builds();
        let builds: Vec<u64> = self.manifests.keys().copied().collect();
        for build in builds {
            let dir = self.build_dir(build);
            if let Ok(why) = fs::read_to_string(dir.join(REJECTED_FILE)) {
                self.safeguards.refused.insert(build, why.trim().to_owned());
            } else if rolled_back.contains(&build) {
                self.safeguards
                    .refused
                    .insert(build, "rolled back after a switch".to_owned());
            }
            if self.safeguards.refused.contains_key(&build) {
                self.rejected_builds.insert(build);
                self.staged_verified_exes.remove(&build);
                continue;
            }
            let self_check_path = dir.join(PREFLIGHT_SELF_CHECK_FILE);
            let challenge_path = dir.join(CONSTITUTION_CHALLENGE_FILE);
            let report_path = dir.join(CONSTITUTION_REPORT_FILE);
            if crate::binary_swap::ensure_not_symlink(&self_check_path).is_ok()
                && crate::binary_swap::ensure_not_symlink(&challenge_path).is_ok()
                && crate::binary_swap::ensure_not_symlink(&report_path).is_ok()
                && let Ok(self_check_stdout) = fs::read_to_string(&self_check_path)
                && let Ok(challenge_raw) = fs::read_to_string(&challenge_path)
                && let Some(challenge_bytes) = xcr_release::decode_hex_32(challenge_raw.trim())
                && let Ok(const_raw) = fs::read_to_string(&report_path)
                && let Some(manifest) = self.manifests.get(&build)
            {
                let constitution_challenge = Hash32(challenge_bytes);
                let own_constitution_report_lines =
                    super::constitution::node_money_report(&constitution_challenge);
                let constitution_report_lines: Vec<String> =
                    const_raw.lines().map(str::to_owned).collect();
                let banner_ok =
                    xcr_wire_protocol::update_abi::parse_self_check_ok(&self_check_stdout)
                        .is_some_and(|(ver, b)| ver == manifest.version && b == build);
                let report_ok = xcr_wire_protocol::update_abi::verify_constitution_report_evidence(
                    &own_constitution_report_lines,
                    &constitution_report_lines,
                    &constitution_challenge,
                    self.safeguards.network,
                )
                .is_ok();
                if banner_ok && report_ok {
                    self.safeguards.preflight_evidence.insert(
                        build,
                        PreflightEvidence {
                            self_check_stdout,
                            constitution_challenge,
                            own_constitution_report_lines,
                            constitution_report_lines,
                        },
                    );
                    if self.mode != AutoUpdateMode::Off
                        && build > self.current_build
                        && let Some(target) = PlatformTarget::current()
                        && self.verified_assemblers.contains_key(&(build, target))
                    {
                        let bin_path = dir.join(Self::binary_file_name(target));
                        if crate::binary_swap::ensure_not_symlink(&bin_path).is_ok()
                            && bin_path.is_file()
                        {
                            self.staged_verified_exes.insert(build, bin_path);
                        }
                    }
                }
            }
            if let Some(transcript) = load_shadow_transcript(&dir) {
                self.safeguards.shadow_transcripts.insert(build, transcript);
                if let Some(epoch) = fs::read_to_string(dir.join(PASSED_FILE))
                    .ok()
                    .and_then(|t| t.trim().parse().ok())
                {
                    self.safeguards.passed.insert(build, epoch);
                }
            }
            if let Ok(t) = fs::read_to_string(dir.join(NEW_RULE_FILE)) {
                self.safeguards
                    .first_new_rule
                    .insert(build, t.trim().parse().ok());
            }
        }
        self.load_health_watch();
    }

    /// Refuses `build` for good on this node, for `why`, propagating persistence errors (`HI-29`).
    /// Keeps the in-memory refusal state fail-closed even if writing `rejected.txt` fails so a
    /// rejected build can NEVER be staged or installed on disk failure.
    pub(super) fn refuse_build(&mut self, build: u64, why: &str) -> io::Result<()> {
        eprintln!("[upgrade] RELEASE REJECTED: build {build}: {why}");
        self.rejected_builds.insert(build);
        self.safeguards.refused.insert(build, why.to_owned());
        if let Some(path) = self.staged_verified_exes.remove(&build) {
            let _ = fs::remove_file(path);
        }
        let dir = self.build_dir(build);
        fs::create_dir_all(&dir)?;
        crate::binary_swap::write_regular_file_atomically(
            &dir.join(REJECTED_FILE),
            format!("{why}\n").as_bytes(),
        )
    }

    /// Persists the `first_new_rule_epoch` found during pre-flight constitution verification,
    /// failing closed and leaving in-memory state untouched if disk persistence fails (`HI-29`).
    pub(super) fn record_first_new_rule_epoch(
        &mut self,
        build: u64,
        first_new_rule: Option<u64>,
    ) -> io::Result<()> {
        if let Some(epoch) = first_new_rule {
            let dir = self.build_dir(build);
            fs::create_dir_all(&dir)?;
            crate::binary_swap::write_regular_file_atomically(
                &dir.join(NEW_RULE_FILE),
                epoch.to_string().as_bytes(),
            )?;
        }
        self.safeguards.first_new_rule.insert(build, first_new_rule);
        Ok(())
    }

    /// Persists the verified `--self-check` banner, challenge nonce, and `--constitution-report`
    /// lines for `build` so [`Self::authorize_swap`] can verify Gates 4 and 5 even across restarts.
    /// Fails closed on any I/O error instead of silently dropping pre-flight evidence.
    pub(super) fn record_preflight_evidence(
        &mut self,
        build: u64,
        self_check_stdout: String,
        constitution_challenge: Hash32,
        own_constitution_report_lines: Vec<String>,
        constitution_report_lines: Vec<String>,
    ) -> io::Result<()> {
        let dir = self.build_dir(build);
        fs::create_dir_all(&dir)?;
        crate::binary_swap::write_regular_file_atomically(
            &dir.join(PREFLIGHT_SELF_CHECK_FILE),
            self_check_stdout.as_bytes(),
        )?;
        crate::binary_swap::write_regular_file_atomically(
            &dir.join(CONSTITUTION_CHALLENGE_FILE),
            format!("{}\n", constitution_challenge.to_hex()).as_bytes(),
        )?;
        let report_body = if constitution_report_lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", constitution_report_lines.join("\n"))
        };
        crate::binary_swap::write_regular_file_atomically(
            &dir.join(CONSTITUTION_REPORT_FILE),
            report_body.as_bytes(),
        )?;
        self.safeguards.preflight_evidence.insert(
            build,
            PreflightEvidence {
                self_check_stdout,
                constitution_challenge,
                own_constitution_report_lines,
                constitution_report_lines,
            },
        );
        Ok(())
    }

    /// Builds `xcr-protocol`'s sealed [`NoticePeriodAndRolloutGate`] for `manifest` at
    /// `active_epoch`, converting notice periods, announcement timestamps, `rollout_window_epochs`,
    /// and optional `required_by_epoch` deadlines consistently into seconds via [`EPOCH_SECS`]
    /// (`60` s/epoch) and [`NoticePeriodAndRolloutGate::for_manifest_at_epoch`] (`A3-HIGH-04`).
    #[must_use]
    pub fn rollout_gate_for(
        &self,
        manifest: &NodeReleaseManifest,
        active_epoch: u64,
    ) -> NoticePeriodAndRolloutGate {
        let min_notice_epochs = required_shadow_seals(manifest.required_by_epoch, active_epoch);
        let min_notice_secs = min_notice_epochs.saturating_mul(EPOCH_SECS);
        let seen_epoch = self
            .first_seen_epoch
            .get(&manifest.build_number)
            .copied()
            .unwrap_or(active_epoch);
        let seen_secs = seen_epoch.saturating_mul(EPOCH_SECS);
        if let Some(cleared_at_epoch) = self.shadow_passed_at(manifest.build_number) {
            // Guarantees `notice_ready_unix == max(cleared_at_secs, seen_secs + min_notice_secs)`
            // while always satisfying `NoticePeriodAndRolloutGate::check_manifest_invariants` in
            // true seconds (`EPOCH_SECS = 60`).
            let cleared_at_secs = cleared_at_epoch.saturating_mul(EPOCH_SECS);
            let announced_secs = seen_secs.max(cleared_at_secs.saturating_sub(min_notice_secs));
            let announced_epoch = (announced_secs / EPOCH_SECS).min(active_epoch);
            return NoticePeriodAndRolloutGate::for_manifest_at_epoch(
                announced_secs,
                announced_epoch,
                min_notice_secs,
                manifest,
            );
        }
        if let Some(shadow) = self
            .safeguards
            .shadow
            .as_ref()
            .filter(|s| s.build == manifest.build_number)
        {
            let (agreed, required) = shadow.progress();
            let remaining_epochs = required.saturating_sub(agreed).max(1);
            let remaining_secs = remaining_epochs.saturating_mul(EPOCH_SECS);
            let notice_secs = min_notice_secs.max(remaining_secs);
            let target_ready_secs = active_epoch
                .saturating_mul(EPOCH_SECS)
                .saturating_add(remaining_secs);
            let announced_secs = if target_ready_secs >= notice_secs {
                target_ready_secs - notice_secs
            } else {
                active_epoch.max(seen_epoch).saturating_mul(EPOCH_SECS)
            };
            let announced_epoch = (announced_secs / EPOCH_SECS).min(active_epoch);
            return NoticePeriodAndRolloutGate::for_manifest_at_epoch(
                announced_secs,
                announced_epoch,
                notice_secs,
                manifest,
            );
        }
        let announced_epoch = active_epoch.max(seen_epoch);
        let announced_secs = announced_epoch.saturating_mul(EPOCH_SECS);
        NoticePeriodAndRolloutGate::for_manifest_at_epoch(
            announced_secs,
            announced_epoch.min(active_epoch),
            min_notice_secs.max(EPOCH_SECS),
            manifest,
        )
    }

    /// Evaluates both the release notice period and this node's deterministic staggered rollout
    /// slot for `manifest` at `active_epoch` (in consistent [`EPOCH_SECS`] seconds) via
    /// [`NoticePeriodAndRolloutGate::evaluate`] (`A3-HIGH-04`).
    pub fn evaluate_notice_and_rollout(
        &self,
        manifest: &NodeReleaseManifest,
        active_epoch: u64,
    ) -> Result<RolloutSchedule, RolloutGateRefused> {
        let gate = self.rollout_gate_for(manifest, active_epoch);
        gate.evaluate(
            &self.local_address,
            &manifest.reproducible_build_hash(),
            active_epoch.saturating_mul(EPOCH_SECS),
        )
    }

    /// The earliest epoch a rule that `build` adds could activate, as its check found.
    pub fn first_new_rule_epoch(&self, build: u64) -> Option<u64> {
        self.safeguards
            .first_new_rule
            .get(&build)
            .copied()
            .flatten()
    }

    /// `true` while a shadow run wants this node's checkpoints.
    pub fn shadow_running(&self) -> bool {
        self.safeguards.shadow.is_some()
    }

    /// This node's checkpoint for the seal of `epoch`, taken just before the seal opens.
    pub fn expect_shadow_checkpoint(&mut self, epoch: u64, ledger: &xcr_wal_store::LedgerState) {
        if let Some(shadow) = self.safeguards.shadow.as_mut()
            && epoch >= shadow.from_epoch()
        {
            shadow.expect(epoch, super::shadow::shadow_checkpoint_line(epoch, ledger));
        }
    }

    /// The epoch the shadow run of `build` passed at, once it has.
    pub fn shadow_passed_at(&self, build: u64) -> Option<u64> {
        self.safeguards.passed.get(&build).copied()
    }

    fn mark_passed(&mut self, build: u64, epoch: u64, how: &str) -> io::Result<()> {
        let dir = self.build_dir(build);
        fs::create_dir_all(&dir)?;
        crate::binary_swap::write_regular_file_atomically(
            &dir.join(PASSED_FILE),
            epoch.to_string().as_bytes(),
        )?;
        self.safeguards.passed.insert(build, epoch);
        eprintln!("[upgrade] build {build} passed its shadow run ({how}) at epoch {epoch}");
        Ok(())
    }

    /// Drives the background pre-flight worker and shadow run (§12 item 2): harvests completed
    /// pre-flight verifications, starts pre-flight for cached local binaries when switching out of
    /// `AutoUpdateMode::Off`, reads what the shadow said, and starts one for the newest staged
    /// build that has not passed. `wal` is this node's log.
    pub fn drive_safeguards(&mut self, active_epoch: u64, wal: &Path) {
        if self.mode == AutoUpdateMode::Off {
            return;
        }
        let _ = self.poll_pending_preflight();
        // If a binary for this platform was previously cached under `AutoUpdateMode::Off` without
        // pre-flight verification, run full `--self-check` + `--constitution-report` before staging.
        if self.pending_preflight.is_none()
            && let Some(target) = PlatformTarget::current()
        {
            let rolled_back = self.rolled_back_builds();
            let candidate = self
                .seeded_binaries
                .keys()
                .rev()
                .find(|(b, t)| {
                    *t == target
                        && *b > self.current_build
                        && !self.staged_verified_exes.contains_key(b)
                        && !self.rejected_builds.contains(b)
                        && !rolled_back.contains(b)
                        && self.manifests.contains_key(b)
                })
                .map(|(b, _)| *b);
            if let Some(build) = candidate
                && let Some(art) = self
                    .manifests
                    .get(&build)
                    .and_then(|m| m.artifacts.get(&target))
                    .cloned()
                && let Some(bytes) = self
                    .seeded_binaries
                    .get(&(build, target))
                    .map(|s| s.bytes.clone())
            {
                let _ = self.finalize_assembled_binary(build, target, &art, bytes);
            }
        }
        if let Some(shadow) = self.safeguards.shadow.as_mut() {
            let build = shadow.build;
            match shadow.poll() {
                ShadowVerdict::Running { .. } => {}
                ShadowVerdict::Passed => {
                    let transcript = shadow.take_transcript();
                    self.safeguards.shadow = None;
                    let dir = self.build_dir(build);
                    let expected_body = if transcript.expected_checkpoints.is_empty() {
                        String::new()
                    } else {
                        let lines: Vec<String> = transcript
                            .expected_checkpoints
                            .iter()
                            .map(xcr_wire_protocol::update_abi::format_shadow_checkpoint)
                            .collect();
                        format!("{}\n", lines.join("\n"))
                    };
                    let observed_body = if transcript.observed_shadow_lines.is_empty() {
                        String::new()
                    } else {
                        format!("{}\n", transcript.observed_shadow_lines.join("\n"))
                    };
                    let persist_res = fs::create_dir_all(&dir)
                        .and_then(|()| {
                            crate::binary_swap::write_regular_file_atomically(
                                &dir.join(EXPECTED_CHECKPOINTS_FILE),
                                expected_body.as_bytes(),
                            )
                        })
                        .and_then(|()| {
                            crate::binary_swap::write_regular_file_atomically(
                                &dir.join(SHADOW_TRANSCRIPT_FILE),
                                observed_body.as_bytes(),
                            )
                        });
                    match persist_res {
                        Ok(()) => {
                            if let Err(e) =
                                self.mark_passed(build, active_epoch, "every seal agreed")
                            {
                                eprintln!(
                                    "[upgrade] failed persisting shadow pass marker for build {build}: {e}"
                                );
                            } else {
                                self.safeguards.shadow_transcripts.insert(build, transcript);
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "[upgrade] failed persisting shadow transcript for build {build}: {e}"
                            );
                        }
                    }
                }
                ShadowVerdict::Rejected(why) => {
                    self.safeguards.shadow = None;
                    eprintln!("[upgrade] SHADOW RUN REJECTED build {build}");
                    if let Err(io_err) = self.refuse_build(build, &format!("shadow run: {why}")) {
                        eprintln!(
                            "[upgrade] CRITICAL: failed persisting rejection marker for build {build}: {io_err}"
                        );
                    }
                }
            }
        }
        let rolled_back = self.rolled_back_builds();
        let Some((&build, path)) = self.staged_verified_exes.iter().rev().find(|(b, _)| {
            **b > self.current_build
                && !self.safeguards.passed.contains_key(b)
                && !self.rejected_builds.contains(b)
                && !rolled_back.contains(b)
        }) else {
            return;
        };
        let path = path.clone();
        if self
            .safeguards
            .shadow
            .as_ref()
            .is_some_and(|s| s.build >= build)
        {
            return;
        }
        // A newer build replaces a shadow of an older one.
        self.safeguards.shadow = None;
        let Some(manifest) = self.manifests.get(&build) else {
            return;
        };
        let required = shadow_seals_for(
            self.safeguards.network,
            required_shadow_seals(manifest.required_by_epoch, active_epoch),
        );
        match ShadowRun::start(
            build,
            &path,
            wal,
            self.safeguards.network,
            active_epoch.saturating_add(1),
            required,
        ) {
            Ok(run) => {
                eprintln!(
                    "[upgrade] shadow run of build {build} started: {required} seals must agree"
                );
                self.safeguards.shadow = Some(run);
            }
            Err(e) => {
                if let Err(io_err) =
                    self.refuse_build(build, &format!("its shadow run could not start: {e}"))
                {
                    eprintln!(
                        "[upgrade] CRITICAL: failed persisting rejection marker for build {build}: {io_err}"
                    );
                }
            }
        }
    }

    /// Where `build` stands in the safeguards, for `node-update-status`: a short label and the
    /// epoch from which it may install, if known.
    pub(super) fn safeguard_status(&self, build: u64) -> Option<String> {
        if let Some(why) = self.safeguards.refused.get(&build) {
            let short: String = why.chars().take(50).collect();
            return Some(format!("rejected: {short}"));
        }
        if self
            .pending_preflight
            .as_ref()
            .is_some_and(|p| p.build_number == build)
        {
            return Some("verifying (pre-flight)".to_owned());
        }
        if let Some(shadow) = self.safeguards.shadow.as_ref().filter(|s| s.build == build) {
            let (agreed, required) = shadow.progress();
            return Some(format!("shadow run {agreed}/{required} seals"));
        }
        if self.staged_verified_exes.contains_key(&build)
            && !self.safeguards.passed.contains_key(&build)
        {
            return Some("checked; shadow run waiting".to_owned());
        }
        None
    }

    /// Notes a seal this node applied, for the health watch.
    pub(super) fn note_seal_for_health(&mut self) {
        self.safeguards.health.on_seal(Instant::now());
    }

    /// Populates complete genuine 5-gate evidence (`SwarmChunkAssembler`, `--self-check` banner,
    /// `--constitution-report`, and `SHADOW_SEALS` consecutive shadow checkpoints) and marks
    /// `build` as having passed its shadow run at `epoch` for unit tests that stage a binary by
    /// hand without spawning a subprocess.
    #[cfg(test)]
    pub(super) fn pass_safeguards_for_test(&mut self, build: u64, epoch: u64) {
        if let Some(manifest) = self.manifests.get(&build).cloned() {
            if let Some(target) = PlatformTarget::current()
                && !self.verified_assemblers.contains_key(&(build, target))
            {
                let bytes_opt = self
                    .seeded_binaries
                    .get(&(build, target))
                    .map(|s| s.bytes.clone())
                    .or_else(|| {
                        self.staged_verified_exes
                            .get(&build)
                            .and_then(|p| fs::read(p).ok())
                    });
                if let Some(bytes) = bytes_opt
                    && let Some(tree) = BinaryChunkTree::build(&bytes)
                    && let Ok(base_asm) = self.new_chunk_assembler_for(&manifest, target, epoch)
                    && let Some(asm) =
                        super::swarm_chunks::populate_completed_assembler(base_asm, &bytes, &tree)
                {
                    self.verified_assemblers.insert((build, target), asm);
                }
            }
            self.safeguards
                .preflight_evidence
                .entry(build)
                .or_insert_with(|| {
                    let challenge = Hash32([0x42; 32]);
                    let own = super::constitution::node_money_report(&challenge);
                    let self_check_stdout = xcr_wire_protocol::update_abi::format_self_check_ok(
                        &manifest.version,
                        build,
                    );
                    PreflightEvidence {
                        self_check_stdout,
                        constitution_challenge: challenge,
                        own_constitution_report_lines: own.clone(),
                        constitution_report_lines: own,
                    }
                });
            self.safeguards
                .shadow_transcripts
                .entry(build)
                .or_insert_with(|| {
                    let count = super::shadow::SHADOW_SEALS;
                    let mut expected_checkpoints = Vec::with_capacity(count as usize);
                    let mut observed_shadow_lines = Vec::with_capacity(count as usize);
                    for i in 0..count {
                        let cp = xcr_wire_protocol::update_abi::ShadowCheckpointLine {
                            epoch: 1 + i,
                            state_root: Hash32([(i & 0xff) as u8; 32]),
                            circulating_bits: 1_000_000 + u128::from(i),
                            burned_bits: 100,
                            pool_bits: 50_000,
                            pockets_bits: 900_000,
                            stealth_bits: 50_000,
                            archived_bits: 0,
                        };
                        observed_shadow_lines
                            .push(xcr_wire_protocol::update_abi::format_shadow_checkpoint(&cp));
                        expected_checkpoints.push(cp);
                    }
                    ShadowTranscript {
                        expected_checkpoints,
                        observed_shadow_lines,
                        conduct: TrialConductGate::default(),
                    }
                });
        }
        self.safeguards.passed.insert(build, epoch);
    }
}
