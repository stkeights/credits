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
const CONSTITUTION_REPORT_FILE: &str = "constitution_report.txt";
const SHADOW_TRANSCRIPT_FILE: &str = "shadow_transcript.txt";

/// Verbatim pre-flight `--self-check` banner and `--constitution-report` lines retained for
/// Gates 4 and 5 of [`authorize_binary_swap`].
#[derive(Clone, Debug)]
pub(super) struct PreflightEvidence {
    pub(super) self_check_stdout: String,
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

fn load_shadow_transcript(path: &Path) -> Option<ShadowTranscript> {
    if crate::binary_swap::ensure_not_symlink(path).is_err() {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let mut expected_checkpoints = Vec::new();
    let mut observed_shadow_lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        observed_shadow_lines.push(trimmed.to_owned());
        if let Some(cp) = xcr_wire_protocol::update_abi::parse_shadow_checkpoint(trimmed) {
            expected_checkpoints.push(cp);
        }
    }
    if expected_checkpoints.is_empty() {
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
            let epoch = self.compute_window.last_epoch().unwrap_or(0);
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
        }
        self
    }

    /// Loads what the safeguards decided before a restart: refused, rolled-back and passed
    /// builds, and the health watch this build is under.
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
            if let Some(epoch) = fs::read_to_string(dir.join(PASSED_FILE))
                .ok()
                .and_then(|t| t.trim().parse().ok())
            {
                self.safeguards.passed.insert(build, epoch);
            }
            if let Ok(self_check_stdout) = fs::read_to_string(dir.join(PREFLIGHT_SELF_CHECK_FILE))
                && let Ok(const_raw) = fs::read_to_string(dir.join(CONSTITUTION_REPORT_FILE))
            {
                let constitution_report_lines: Vec<String> =
                    const_raw.lines().map(str::to_owned).collect();
                self.safeguards.preflight_evidence.insert(
                    build,
                    PreflightEvidence {
                        self_check_stdout,
                        constitution_report_lines,
                    },
                );
            }
            if let Some(transcript) = load_shadow_transcript(&dir.join(SHADOW_TRANSCRIPT_FILE)) {
                self.safeguards.shadow_transcripts.insert(build, transcript);
            }
            if let Ok(t) = fs::read_to_string(dir.join(NEW_RULE_FILE)) {
                self.safeguards
                    .first_new_rule
                    .insert(build, t.trim().parse().ok());
            }
        }
        self.load_health_watch();
    }

    /// Refuses `build` for good on this node, for `why`.
    pub(super) fn refuse_build(&mut self, build: u64, why: &str) {
        eprintln!("[upgrade] RELEASE REJECTED: build {build}: {why}");
        self.rejected_builds.insert(build);
        if let Some(path) = self.staged_verified_exes.remove(&build) {
            let _ = fs::remove_file(path);
        }
        let dir = self.build_dir(build);
        let _ = fs::create_dir_all(&dir);
        let _ = crate::binary_swap::write_regular_file_atomically(
            &dir.join(REJECTED_FILE),
            format!("{why}\n").as_bytes(),
        );
        self.safeguards.refused.insert(build, why.to_owned());
    }

    /// Persists the `first_new_rule_epoch` found during pre-flight constitution verification.
    pub(super) fn record_first_new_rule_epoch(&mut self, build: u64, first_new_rule: Option<u64>) {
        self.safeguards.first_new_rule.insert(build, first_new_rule);
        if let Some(epoch) = first_new_rule {
            let dir = self.build_dir(build);
            let _ = fs::create_dir_all(&dir);
            let _ = crate::binary_swap::write_regular_file_atomically(
                &dir.join(NEW_RULE_FILE),
                epoch.to_string().as_bytes(),
            );
        }
    }

    /// Persists the verified `--self-check` banner and `--constitution-report` lines for `build`
    /// so [`Self::authorize_swap`] can verify Gates 4 and 5 even across restarts.
    pub(super) fn record_preflight_evidence(
        &mut self,
        build: u64,
        self_check_stdout: String,
        constitution_report_lines: Vec<String>,
    ) {
        let dir = self.build_dir(build);
        let _ = fs::create_dir_all(&dir);
        let _ = crate::binary_swap::write_regular_file_atomically(
            &dir.join(PREFLIGHT_SELF_CHECK_FILE),
            self_check_stdout.as_bytes(),
        );
        let report_body = if constitution_report_lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", constitution_report_lines.join("\n"))
        };
        let _ = crate::binary_swap::write_regular_file_atomically(
            &dir.join(CONSTITUTION_REPORT_FILE),
            report_body.as_bytes(),
        );
        self.safeguards.preflight_evidence.insert(
            build,
            PreflightEvidence {
                self_check_stdout,
                constitution_report_lines,
            },
        );
    }

    /// Builds `xcr-protocol`'s [`NoticePeriodAndRolloutGate`] for `manifest` at `active_epoch`,
    /// combining the shadow-run notice period with this node's deterministic canary/early/main
    /// staggered rollout window.
    #[must_use]
    pub fn rollout_gate_for(
        &self,
        manifest: &NodeReleaseManifest,
        active_epoch: u64,
    ) -> NoticePeriodAndRolloutGate {
        let rollout_window = if self.mode == AutoUpdateMode::Eager {
            0
        } else {
            manifest.rollout_window_epochs
        };
        let deadline = manifest.required_by_epoch.map(|req| req.saturating_sub(1));
        if let Some(cleared_at) = self.shadow_passed_at(manifest.build_number) {
            return NoticePeriodAndRolloutGate::new(cleared_at, 0, rollout_window, deadline);
        }
        if let Some(shadow) = self
            .safeguards
            .shadow
            .as_ref()
            .filter(|s| s.build == manifest.build_number)
        {
            let (agreed, required) = shadow.progress();
            let remaining = required.saturating_sub(agreed).max(1);
            return NoticePeriodAndRolloutGate::new(
                active_epoch,
                remaining,
                rollout_window,
                deadline,
            );
        }
        let seen = self
            .first_seen_epoch
            .get(&manifest.build_number)
            .copied()
            .unwrap_or(active_epoch);
        let required_notice = required_shadow_seals(manifest.required_by_epoch, seen).max(1);
        NoticePeriodAndRolloutGate::new(
            active_epoch.max(seen),
            required_notice,
            rollout_window,
            deadline,
        )
    }

    /// Evaluates both the release notice period and this node's deterministic staggered rollout
    /// slot for `manifest` at `active_epoch` via [`NoticePeriodAndRolloutGate::evaluate`].
    pub fn evaluate_notice_and_rollout(
        &self,
        manifest: &NodeReleaseManifest,
        active_epoch: u64,
    ) -> Result<RolloutSchedule, RolloutGateRefused> {
        let gate = self.rollout_gate_for(manifest, active_epoch);
        gate.evaluate(
            &self.local_address,
            &manifest.reproducible_build_hash(),
            active_epoch,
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

    fn mark_passed(&mut self, build: u64, epoch: u64, how: &str) {
        eprintln!("[upgrade] build {build} passed its shadow run ({how}) at epoch {epoch}");
        self.safeguards.passed.insert(build, epoch);
        let dir = self.build_dir(build);
        let _ = fs::create_dir_all(&dir);
        let _ = crate::binary_swap::write_regular_file_atomically(
            &dir.join(PASSED_FILE),
            epoch.to_string().as_bytes(),
        );
    }

    /// Drives the background pre-flight worker and shadow run (§12 item 2): harvests completed
    /// pre-flight verifications, reads what the shadow said, and starts one for the newest staged
    /// build that has not passed. `wal` is this node's log.
    pub fn drive_safeguards(&mut self, active_epoch: u64, wal: &Path) {
        if self.mode == AutoUpdateMode::Off {
            return;
        }
        let _ = self.poll_pending_preflight();
        if let Some(shadow) = self.safeguards.shadow.as_mut() {
            let build = shadow.build;
            match shadow.poll() {
                ShadowVerdict::Running { .. } => {}
                ShadowVerdict::Passed => {
                    let transcript = shadow.take_transcript();
                    self.safeguards.shadow = None;
                    let dir = self.build_dir(build);
                    let _ = fs::create_dir_all(&dir);
                    if !transcript.observed_shadow_lines.is_empty() {
                        let body = format!("{}\n", transcript.observed_shadow_lines.join("\n"));
                        let _ = crate::binary_swap::write_regular_file_atomically(
                            &dir.join(SHADOW_TRANSCRIPT_FILE),
                            body.as_bytes(),
                        );
                    }
                    self.safeguards.shadow_transcripts.insert(build, transcript);
                    self.mark_passed(build, active_epoch, "every seal agreed");
                }
                ShadowVerdict::Rejected(why) => {
                    self.safeguards.shadow = None;
                    eprintln!("[upgrade] SHADOW RUN REJECTED build {build}");
                    self.refuse_build(build, &format!("shadow run: {why}"));
                }
            }
        }
        let Some((&build, path)) = self
            .staged_verified_exes
            .iter()
            .rev()
            .find(|(b, _)| **b > self.current_build && !self.safeguards.passed.contains_key(b))
        else {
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
        if self.safeguards.network == NetworkProfile::TestnetBeta
            && manifest.practice_network_run > self.safeguards.network.run()
        {
            // A new practice-network run is a new chain: there is no ledger to compare.
            self.mark_passed(build, active_epoch, "a new practice-network run");
            return;
        }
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
            Err(e) => self.refuse_build(build, &format!("its shadow run could not start: {e}")),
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

    /// Marks `build` as having passed its shadow run at `epoch`, for tests that stage a binary
    /// by hand.
    #[cfg(test)]
    pub(super) fn pass_safeguards_for_test(&mut self, build: u64, epoch: u64) {
        self.safeguards.passed.insert(build, epoch);
    }
}
