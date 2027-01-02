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

//! **Automatic rollback** (`docs/UPGRADES.md` §12 item 4): for a day after a node switches to a
//! new release it compares its own health with the day before, and goes back to the previous
//! release by itself if seals or confirmations got clearly slower, or seals stopped.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Watchdog silence cooldown/escalation and overflow-safe seal/payment
//!   latency degradation thresholds live solely in
//!   `xcr_wire_protocol::update_machine::TrialConductGate` and are delegated via `crate::trial`;
//!   this module retains only OS clock sampling and health-watch persistence.
//!
//! Distinguishes local binary degradation from transient P2P network silence / eclipse (WAL
//! Audit H-2): a `NO_SEAL_ROLLBACK` applies a bounded cooldown retry window before retrying the
//! release (escalating to a permanent blacklist only after [`MAX_NETWORK_SILENCE_ROLLBACKS`]
//! repeated failures), preventing a transient P2P eclipse from permanently blacklisting a valid
//! security update.

use super::*;
use std::collections::VecDeque;

use xcr_wire_protocol::update_machine::{
    DEFAULT_CONFIRM_SLOWDOWN_PERCENT, DEFAULT_CONFIRM_SLOWER_BY_MS, DEFAULT_MAX_WATCHDOG_MISSES,
    DEFAULT_SEAL_SLOWDOWN_PERCENT, DEFAULT_SEAL_SLOWER_BY_MS, DEFAULT_SILENCE_COOLDOWN_SECS,
};

/// Seals the watch lasts after a switch (one day).
pub const HEALTH_WATCH_SEALS: u64 = 1_440;
/// Seals (and confirmations) a median is taken over.
pub const HEALTH_SAMPLE: usize = 60;
/// Seals slower than this many times the baseline (and [`SEAL_SLOWER_BY`] slower) roll back.
pub const SEAL_SLOWDOWN_PERCENT: u64 = DEFAULT_SEAL_SLOWDOWN_PERCENT;
pub const SEAL_SLOWER_BY: Duration = Duration::from_millis(DEFAULT_SEAL_SLOWER_BY_MS);
/// Confirmations slower than this many times the baseline (and [`CONFIRM_SLOWER_BY`] slower)
/// roll back.
pub const CONFIRM_SLOWDOWN_PERCENT: u64 = DEFAULT_CONFIRM_SLOWDOWN_PERCENT;
pub const CONFIRM_SLOWER_BY: Duration = Duration::from_millis(DEFAULT_CONFIRM_SLOWER_BY_MS);
/// No seal for this long rolls back.
pub const NO_SEAL_ROLLBACK: Duration = Duration::from_secs(600);
/// Cooldown duration (seconds) before a build rolled back due to transient network silence may be
/// retried once P2P connectivity recovers (6 hours, WAL Audit H-2).
pub const NETWORK_SILENCE_RETRY_COOLDOWN_SECS: u64 = DEFAULT_SILENCE_COOLDOWN_SECS;
/// Repeated network-silence rollbacks of the same build before escalating to permanent blacklist.
pub const MAX_NETWORK_SILENCE_ROLLBACKS: u32 = DEFAULT_MAX_WATCHDOG_MISSES;
/// Confirmations needed before their median counts.
const MIN_CONFIRMATIONS: usize = 20;
const WATCH_FILE: &str = "health_watch.txt";
const ROLLED_BACK_FILE: &str = "rolled_back.txt";

/// Classification of a health-watch rollback trigger (WAL Audit H-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RollbackCause {
    /// No seals arrived for [`NO_SEAL_ROLLBACK`]: may be a transient P2P eclipse, so apply a
    /// bounded cooldown retry instead of permanent blacklisting.
    TransientNetworkSilence,
    /// Measured local seal or payment-confirmation slowdown relative to baseline: permanent.
    LocalDegradation,
}

/// Structured rollback verdict combining human-readable reason and fault classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackDecision {
    pub reason: String,
    pub cause: RollbackCause,
}

/// Times between seals and payment confirmations, newest last.
#[derive(Debug, Default)]
pub struct HealthMeter {
    last_seal: Option<Instant>,
    seal_ms: VecDeque<u64>,
}

static CONFIRMATIONS_MS: Mutex<VecDeque<u64>> = Mutex::new(VecDeque::new());

/// Notes how long one of this node's payments took to reach a quorum.
pub fn note_confirmation_ms(ms: u64) {
    if let Ok(mut c) = CONFIRMATIONS_MS.lock() {
        c.push_back(ms);
        let excess = c.len().saturating_sub(HEALTH_WATCH_SEALS as usize);
        c.drain(..excess);
    }
}

fn recent_confirmations(n: usize) -> Vec<u64> {
    CONFIRMATIONS_MS
        .lock()
        .map(|c| c.iter().rev().take(n).copied().collect())
        .unwrap_or_default()
}

fn median(mut v: Vec<u64>) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[v.len() / 2])
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl HealthMeter {
    /// Notes a seal applied at `now`.
    pub fn on_seal(&mut self, now: Instant) {
        if let Some(last) = self.last_seal {
            let elapsed_ms = now
                .saturating_duration_since(last)
                .as_millis()
                .min(u128::from(u64::MAX)) as u64;
            self.seal_ms.push_back(elapsed_ms);
            let excess = self
                .seal_ms
                .len()
                .saturating_sub(HEALTH_WATCH_SEALS as usize);
            self.seal_ms.drain(..excess);
        }
        self.last_seal = Some(now);
    }

    fn median_seal_ms(&self, n: usize) -> Option<u64> {
        median(self.seal_ms.iter().rev().take(n).copied().collect())
    }

    fn seals(&self) -> usize {
        self.seal_ms.len()
    }
}

/// What the release being replaced measured, and when the watch ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthWatch {
    /// The build that was replaced, and the build now watched.
    pub previous_build: u64,
    pub build: u64,
    /// Median time between seals, and median confirmation time, before the switch.
    pub seal_ms: Option<u64>,
    pub confirm_ms: Option<u64>,
    /// The watch ends at this epoch.
    pub until_epoch: u64,
}

impl HealthWatch {
    fn to_text(&self) -> String {
        let opt = |v: Option<u64>| v.map_or("none".to_owned(), |v| v.to_string());
        format!(
            "previous_build={}\nbuild={}\nseal_ms={}\nconfirm_ms={}\nuntil_epoch={}\n",
            self.previous_build,
            self.build,
            opt(self.seal_ms),
            opt(self.confirm_ms),
            self.until_epoch
        )
    }

    fn from_text(text: &str) -> Option<Self> {
        let get = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
                .map(str::trim)
        };
        let num = |key: &str| get(key)?.parse::<u64>().ok();
        Some(Self {
            previous_build: num("previous_build")?,
            build: num("build")?,
            seal_ms: num("seal_ms"),
            confirm_ms: num("confirm_ms"),
            until_epoch: num("until_epoch")?,
        })
    }
}

/// Why the watched release should be rolled back, if it should: seals or confirmations over the
/// last [`HEALTH_SAMPLE`] clearly slower than `watch`'s baseline, or no seal for
/// [`NO_SEAL_ROLLBACK`] (`since_last_seal`).
pub fn rollback_reason(
    watch: &HealthWatch,
    meter: &HealthMeter,
    confirmations_ms: &[u64],
    since_last_seal: Duration,
) -> Option<String> {
    rollback_reason_with_peers(watch, meter, confirmations_ms, since_last_seal, 1)
}

/// Peer-connectivity-aware rollback assessment delegating watchdog silence and overflow-free
/// `u128` latency degradation evaluation to `xcr-protocol`'s [`TrialConductGate`]
/// (WAL Audit H-2, M-1).
pub fn assess_rollback_with_peers(
    watch: &HealthWatch,
    meter: &HealthMeter,
    confirmations_ms: &[u64],
    since_last_seal: Duration,
    connected_peers: usize,
) -> Option<RollbackDecision> {
    let observed_seal_ms = (meter.seals() >= HEALTH_SAMPLE)
        .then(|| meter.median_seal_ms(HEALTH_SAMPLE))
        .flatten();
    let observed_confirm_ms = (confirmations_ms.len() >= MIN_CONFIRMATIONS)
        .then(|| median(confirmations_ms.to_vec()))
        .flatten();
    let silence_timed_out = since_last_seal >= NO_SEAL_ROLLBACK;
    match crate::trial::evaluate_health_conduct(
        watch.seal_ms,
        observed_seal_ms,
        watch.confirm_ms,
        observed_confirm_ms,
        silence_timed_out,
        connected_peers,
    ) {
        TrialVerdict::CooldownRetry { .. }
        | TrialVerdict::Rollback(TrialRollbackReason::WatchdogTimeout { .. }) => {
            Some(RollbackDecision {
                reason: format!(
                    "no seal for {} minutes after switching to build {}",
                    since_last_seal.as_secs() / 60,
                    watch.build
                ),
                cause: RollbackCause::TransientNetworkSilence,
            })
        }
        TrialVerdict::Rollback(TrialRollbackReason::SealSlowdown {
            baseline_ms,
            observed_ms,
        }) => Some(RollbackDecision {
            reason: format!(
                "seals take {observed_ms} ms apart on build {}, against {baseline_ms} ms before the switch",
                watch.build
            ),
            cause: RollbackCause::LocalDegradation,
        }),
        TrialVerdict::Rollback(TrialRollbackReason::ConfirmSlowdown {
            baseline_ms,
            observed_ms,
        }) => Some(RollbackDecision {
            reason: format!(
                "payments take {observed_ms} ms to confirm on build {}, against {baseline_ms} ms before the switch",
                watch.build
            ),
            cause: RollbackCause::LocalDegradation,
        }),
        TrialVerdict::Healthy | TrialVerdict::Warning { .. } | TrialVerdict::Rollback(_) => None,
    }
}

/// Peer-connectivity-aware rollback check (`docs/SELF_REGULATION.md` §4.1 `SR-13`): suppresses
/// `NO_SEAL_ROLLBACK` when `connected_peers == 0` because a local ISP/router outage disconnected
/// the node rather than the new build breaking consensus.
pub fn rollback_reason_with_peers(
    watch: &HealthWatch,
    meter: &HealthMeter,
    confirmations_ms: &[u64],
    since_last_seal: Duration,
    connected_peers: usize,
) -> Option<String> {
    assess_rollback_with_peers(
        watch,
        meter,
        confirmations_ms,
        since_last_seal,
        connected_peers,
    )
    .map(|d| d.reason)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RollbackRecord {
    Permanent,
    Cooldown {
        retry_after_unix: u64,
        attempts: u32,
    },
}

fn parse_rolled_back_entries(text: &str) -> BTreeMap<u64, RollbackRecord> {
    let mut entries = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(build) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        let record = match parts.next() {
            None => RollbackRecord::Permanent,
            Some("cooldown") => {
                let retry_after_unix = parts
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let attempts = parts
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(1);
                if attempts >= MAX_NETWORK_SILENCE_ROLLBACKS {
                    RollbackRecord::Permanent
                } else {
                    RollbackRecord::Cooldown {
                        retry_after_unix,
                        attempts,
                    }
                }
            }
            Some(_) => RollbackRecord::Permanent,
        };
        match (entries.get(&build).copied(), record) {
            (Some(RollbackRecord::Permanent), _) | (_, RollbackRecord::Permanent) => {
                entries.insert(build, RollbackRecord::Permanent);
            }
            (
                Some(RollbackRecord::Cooldown {
                    retry_after_unix: prev_until,
                    attempts: prev_attempts,
                }),
                RollbackRecord::Cooldown {
                    retry_after_unix,
                    attempts,
                },
            ) => {
                let merged_attempts = prev_attempts.max(attempts);
                if merged_attempts >= MAX_NETWORK_SILENCE_ROLLBACKS {
                    entries.insert(build, RollbackRecord::Permanent);
                } else {
                    entries.insert(
                        build,
                        RollbackRecord::Cooldown {
                            retry_after_unix: prev_until.max(retry_after_unix),
                            attempts: merged_attempts,
                        },
                    );
                }
            }
            (None, rec) => {
                entries.insert(build, rec);
            }
        }
    }
    entries
}

fn format_rolled_back_entries(entries: &BTreeMap<u64, RollbackRecord>) -> String {
    let mut out = String::new();
    for (&build, &rec) in entries {
        match rec {
            RollbackRecord::Permanent => out.push_str(&format!("{build}\n")),
            RollbackRecord::Cooldown {
                retry_after_unix,
                attempts,
            } => out.push_str(&format!("{build} cooldown {retry_after_unix} {attempts}\n")),
        }
    }
    out
}

/// Durably records `build` as permanently rolled back in `<data_dir>/releases/rolled_back.txt`
/// and writes `<data_dir>/releases/build-<build>/rejected.txt` so boot crash-loop rollback can
/// never enter an infinite crash-rollback-reinstall loop (`SC-CRIT-02`).
pub(crate) fn record_boot_crash_rollback(data_dir: &Path, build: u64) -> io::Result<()> {
    if build == 0 {
        return Ok(());
    }
    let releases_dir = data_dir.join("releases");
    fs::create_dir_all(&releases_dir)?;
    let rolled_back_path = releases_dir.join(ROLLED_BACK_FILE);
    crate::binary_swap::ensure_not_symlink(&rolled_back_path)?;
    let existing = fs::read_to_string(&rolled_back_path).unwrap_or_default();
    let mut entries = parse_rolled_back_entries(&existing);
    entries.insert(build, RollbackRecord::Permanent);
    let formatted = format_rolled_back_entries(&entries);
    crate::binary_swap::write_regular_file_atomically(&rolled_back_path, formatted.as_bytes())?;

    let build_dir = releases_dir.join(format!("build-{build}"));
    fs::create_dir_all(&build_dir)?;
    let rejected_path = build_dir.join("rejected.txt");
    crate::binary_swap::write_regular_file_atomically(
        &rejected_path,
        b"rolled back after boot crash loop\n",
    )
}

impl NodeSwarmUpdater {
    fn watch_path(&self) -> PathBuf {
        self.releases_dir().join(WATCH_FILE)
    }

    /// Builds currently blocked from auto-reinstall at wall-clock `now_unix`: permanent rollbacks
    /// are always blocked; transient P2P-silence rollbacks are blocked only until their cooldown
    /// expires (unless repeated [`MAX_NETWORK_SILENCE_ROLLBACKS`] times, WAL Audit H-2).
    pub fn rolled_back_builds_at(&self, now_unix: u64) -> BTreeSet<u64> {
        let text =
            fs::read_to_string(self.releases_dir().join(ROLLED_BACK_FILE)).unwrap_or_default();
        parse_rolled_back_entries(&text)
            .into_iter()
            .filter_map(|(build, rec)| match rec {
                RollbackRecord::Permanent => Some(build),
                RollbackRecord::Cooldown {
                    retry_after_unix,
                    attempts,
                } => (attempts >= MAX_NETWORK_SILENCE_ROLLBACKS || now_unix < retry_after_unix)
                    .then_some(build),
            })
            .collect()
    }

    /// Builds this node rolled back from that are currently ineligible for automatic reinstall.
    pub fn rolled_back_builds(&self) -> BTreeSet<u64> {
        self.rolled_back_builds_at(unix_now_secs())
    }

    /// Persists a rollback record for `build` at `now_unix`: local degradation permanently blocks
    /// `build`, whereas transient network silence applies a bounded retry cooldown and only
    /// escalates to permanent after [`MAX_NETWORK_SILENCE_ROLLBACKS`] occurrences (WAL Audit H-2).
    pub(crate) fn record_rollback_entry_at(
        &self,
        build: u64,
        cause: RollbackCause,
        now_unix: u64,
    ) -> io::Result<()> {
        fs::create_dir_all(self.releases_dir())?;
        let rolled_back_path = self.releases_dir().join(ROLLED_BACK_FILE);
        crate::binary_swap::ensure_not_symlink(&rolled_back_path)?;
        let existing = fs::read_to_string(&rolled_back_path).unwrap_or_default();
        let mut entries = parse_rolled_back_entries(&existing);
        let next = match (cause, entries.get(&build).copied()) {
            (RollbackCause::LocalDegradation, _) | (_, Some(RollbackRecord::Permanent)) => {
                RollbackRecord::Permanent
            }
            (RollbackCause::TransientNetworkSilence, prev) => {
                let prior_misses = match prev {
                    Some(RollbackRecord::Cooldown { attempts, .. }) => attempts,
                    _ => 0,
                };
                match crate::trial::evaluate_watchdog_escalation(
                    prior_misses,
                    TrialConductPolicy::default(),
                ) {
                    TrialVerdict::CooldownRetry {
                        retry_after_secs,
                        misses,
                    } => RollbackRecord::Cooldown {
                        retry_after_unix: now_unix.saturating_add(retry_after_secs),
                        attempts: misses,
                    },
                    _ => RollbackRecord::Permanent,
                }
            }
        };
        entries.insert(build, next);
        let formatted = format_rolled_back_entries(&entries);
        crate::binary_swap::write_regular_file_atomically(&rolled_back_path, formatted.as_bytes())
    }

    /// Writes the baseline for the switch to `build`, measured by this (the replaced) release,
    /// with the watch ending after [`HEALTH_WATCH_SEALS`] epochs or at `first_new_rule_epoch`.
    pub fn arm_health_watch(
        &self,
        build: u64,
        active_epoch: u64,
        first_new_rule_epoch: Option<u64>,
    ) -> io::Result<()> {
        let until_epoch = active_epoch
            .saturating_add(HEALTH_WATCH_SEALS)
            .min(first_new_rule_epoch.unwrap_or(u64::MAX));
        let watch = HealthWatch {
            previous_build: self.current_build,
            build,
            seal_ms: self
                .safeguards
                .health
                .median_seal_ms(HEALTH_WATCH_SEALS as usize),
            confirm_ms: median(recent_confirmations(HEALTH_WATCH_SEALS as usize)),
            until_epoch,
        };
        fs::create_dir_all(self.releases_dir())?;
        // Synced write. The caller must not swap the binary when this fails.
        write_regular_file_atomically(&self.watch_path(), watch.to_text().as_bytes())
    }

    /// Reads the watch the replaced release left for this build, if any.
    pub(super) fn load_health_watch(&mut self) {
        self.safeguards.watch = fs::read_to_string(self.watch_path())
            .ok()
            .and_then(|t| HealthWatch::from_text(&t))
            .filter(|w| w.build == self.current_build);
        self.safeguards.switched_at = Instant::now();
    }

    /// The watch this build is under, if any.
    pub fn health_watch(&self) -> Option<&HealthWatch> {
        self.safeguards.watch.as_ref()
    }

    /// Checks the watch at `active_epoch`: ends it once its epoch is reached, and says why the
    /// node must go back to its previous release if it must.
    pub fn health_rollback_due(&mut self, active_epoch: u64) -> Option<String> {
        self.health_rollback_due_with_peers(active_epoch, 1)
    }

    /// [`Self::health_rollback_due`] conditioned on active P2P connectivity (`SR-13`, WAL Audit H-2).
    pub fn health_rollback_due_with_peers(
        &mut self,
        active_epoch: u64,
        connected_peers: usize,
    ) -> Option<String> {
        let watch = self.safeguards.watch.as_ref()?;
        if active_epoch >= watch.until_epoch {
            eprintln!(
                "[upgrade] build {} kept: no slowdown in the day after the switch",
                watch.build
            );
            self.safeguards.watch = None;
            self.safeguards.last_rollback_cause = None;
            let _ = fs::remove_file(self.watch_path());
            return None;
        }
        let since_last_seal = self
            .safeguards
            .health
            .last_seal
            .unwrap_or(self.safeguards.switched_at)
            .elapsed();
        let decision = assess_rollback_with_peers(
            watch,
            &self.safeguards.health,
            &recent_confirmations(HEALTH_SAMPLE),
            since_last_seal,
            connected_peers,
        )?;
        self.safeguards.last_rollback_cause = Some(decision.cause);
        Some(decision.reason)
    }

    /// Goes back to the previous release: records this build as rolled back (permanent on local
    /// degradation, bounded cooldown retry on transient P2P silence), puts `<exe>.prev` back in
    /// place and returns the executable to start. Logs `[upgrade] ROLLED BACK`.
    ///
    /// The live image stays in place until an atomic write of the previous bytes finishes.
    /// Those bytes are restored only when they match the hash stored beside the boot guard at
    /// swap time. Symlinks and other non-regular files are refused.
    pub fn roll_back_to_previous(&mut self, why: &str) -> io::Result<PathBuf> {
        let cur_exe = canonical_node_exe(&env::current_exe()?);
        self.roll_back_executable_to_previous(&cur_exe, why)
    }

    /// Same as [`Self::roll_back_to_previous`] targeting an explicitly captured executable path
    /// `cur_exe` (already resolved BEFORE any unlink/rename step, AGENTS.md §5.6).
    pub(crate) fn roll_back_executable_to_previous(
        &mut self,
        cur_exe: &Path,
        why: &str,
    ) -> io::Result<PathBuf> {
        let cur_exe = canonical_node_exe(cur_exe);
        let restored = restore_previous_executable(&self.data_dir, &cur_exe).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                let prev_exe = prev_exe_for(&cur_exe);
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no previous release at {}", prev_exe.display()),
                )
            } else {
                e
            }
        })?;
        let cause = self
            .safeguards
            .last_rollback_cause
            .take()
            .unwrap_or_else(|| {
                if why.starts_with("no seal for ") {
                    RollbackCause::TransientNetworkSilence
                } else {
                    RollbackCause::LocalDegradation
                }
            });
        self.record_rollback_entry_at(self.current_build, cause, unix_now_secs())?;
        let _ = fs::remove_file(self.watch_path());
        self.safeguards.watch = None;
        eprintln!(
            "[upgrade] ROLLED BACK from build {} to the previous release ({cause:?}): {why}",
            self.current_build
        );
        Ok(restored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watch(seal_ms: u64, confirm_ms: u64) -> HealthWatch {
        HealthWatch {
            previous_build: 1,
            build: 2,
            seal_ms: Some(seal_ms),
            confirm_ms: Some(confirm_ms),
            until_epoch: 100,
        }
    }

    fn meter(intervals_ms: u64, n: usize) -> HealthMeter {
        let mut m = HealthMeter::default();
        let start = Instant::now();
        for i in 0..=n as u64 {
            m.on_seal(start + Duration::from_millis(i * intervals_ms));
        }
        m
    }

    /// Proves CLAIM-UPG-04.
    #[test]
    fn a_clear_slowdown_after_a_switch_rolls_back_and_noise_does_not() {
        let w = watch(60_000, 400);
        let quick = Duration::from_secs(1);
        // As before: stay.
        assert_eq!(
            rollback_reason(&w, &meter(60_000, 60), &[400; 30], quick),
            None
        );
        // A little slower is noise: stay.
        assert_eq!(
            rollback_reason(&w, &meter(80_000, 60), &[700; 30], quick),
            None
        );
        // Seals 1.5 times slower and 30 s slower: go back.
        assert!(rollback_reason(&w, &meter(95_000, 60), &[400; 30], quick).is_some());
        // Too few seals to judge yet: stay.
        assert_eq!(
            rollback_reason(&w, &meter(95_000, 10), &[400; 30], quick),
            None
        );
        // Confirmations twice as slow and half a second slower: go back.
        assert!(rollback_reason(&w, &meter(60_000, 60), &[1_000; 30], quick).is_some());
        // Seals stopped for ten minutes while connected: go back; if disconnected (`0` peers),
        // do NOT blacklist a healthy build during a local ISP outage (`SR-13`).
        assert!(rollback_reason(&w, &meter(60_000, 1), &[], NO_SEAL_ROLLBACK).is_some());
        assert_eq!(
            rollback_reason_with_peers(&w, &meter(60_000, 1), &[], NO_SEAL_ROLLBACK, 0),
            None
        );
        // The watch survives a restart as text.
        assert_eq!(HealthWatch::from_text(&w.to_text()), Some(w));
    }

    /// WAL Audit H-2 & M-1: Extreme `u64::MAX` timings never panic under `overflow-checks = true`,
    /// and transient P2P silence uses a bounded cooldown retry instead of permanent blacklisting.
    #[test]
    fn health_arithmetic_is_overflow_safe_and_network_silence_uses_bounded_cooldown() {
        let extreme = watch(u64::MAX, u64::MAX);
        assert_eq!(
            rollback_reason(
                &extreme,
                &meter(60_000, 60),
                &[u64::MAX; 30],
                Duration::ZERO
            ),
            None
        );
        let low = watch(1, 1);
        assert!(
            rollback_reason(&low, &meter(60_000, 60), &[u64::MAX; 30], Duration::ZERO).is_some()
        );

        let dir = env::temp_dir().join(format!(
            "xcr_health_cooldown_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let node = NodeSwarmUpdater::open(
            dir.clone(),
            Address([1; 32]),
            AutoUpdateMode::Canary,
            ReleaseAuthority::single_signer(&[0x55; 32]),
        );

        // 1st transient P2P silence rollback blocks during cooldown, then unblocks after cooldown.
        node.record_rollback_entry_at(700, RollbackCause::TransientNetworkSilence, 1_000)
            .unwrap();
        assert!(node.rolled_back_builds_at(1_000).contains(&700));
        assert!(
            !node
                .rolled_back_builds_at(1_000 + NETWORK_SILENCE_RETRY_COOLDOWN_SECS)
                .contains(&700),
            "transient P2P eclipse must not permanently blacklist a valid release"
        );

        // Repeated transient rollbacks escalate to permanent after MAX_NETWORK_SILENCE_ROLLBACKS.
        node.record_rollback_entry_at(700, RollbackCause::TransientNetworkSilence, 50_000)
            .unwrap();
        node.record_rollback_entry_at(700, RollbackCause::TransientNetworkSilence, 100_000)
            .unwrap();
        assert!(node.rolled_back_builds_at(u64::MAX).contains(&700));

        // Local degradation permanently blacklists immediately.
        node.record_rollback_entry_at(701, RollbackCause::LocalDegradation, 1_000)
            .unwrap();
        assert!(node.rolled_back_builds_at(u64::MAX).contains(&701));

        let _ = fs::remove_dir_all(&dir);
    }
}
