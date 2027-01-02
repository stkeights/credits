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

//! **The shadow run** (`docs/UPGRADES.md` §12 item 2): a release that passed its self-check and
//! the money-rule check runs beside the running node on the node's own live ledger before it may
//! install.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: The `--shadow-replay` CLI flags and `shadow_checkpoint_line`
//!   stdout format are parsed live by older parent nodes vetting staged binaries; breaking this ABI
//!   blocks upgrades. Pure frozen CLI flags, checkpoint formatting/parsing, heartbeat formatting,
//!   required-seal calculations, and trial conduct verdicts delegate to
//!   `xcr_wire_protocol::{update_abi, update_machine}` in `xcr-protocol`.
//!
//! The release runs as `<bin> --shadow-replay <wal> --network <name> --from-epoch <epoch>`, in
//! its own process. It replays the node's write-ahead log read-only, follows it as payments and
//! seals arrive, and just before each seal it prints a checkpoint: the ledger's state root and
//! its money totals ([`shadow_checkpoint_line`]). The running node takes the same checkpoint of
//! its own ledger as it opens each seal and compares. Until a release's new rules activate it
//! may change nothing that nodes compute (`docs/UPGRADES.md` §8), so they must be equal, every
//! time. A difference, a record the release cannot read, a money rule it says is broken, a crash
//! or ten minutes of silence rejects the release; enough agreeing seals in a row pass it.

use super::*;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};

use xcr_wal_store::{LedgerState, WalFollower, WalRecord};
use xcr_wire_protocol::update_abi::{
    SHADOW_FAILED_PREFIX, SHADOW_FROM_EPOCH_FLAG, SHADOW_MONEY_RULE_BROKEN_PREFIX,
    SHADOW_NETWORK_FLAG, SHADOW_REPLAY_FLAG, SHADOW_SILENCE_SECS, ShadowCheckpointLine,
    format_shadow_alive, format_shadow_checkpoint, parse_shadow_alive, parse_shadow_checkpoint,
};

pub use xcr_wire_protocol::update_abi::{MIN_SHADOW_SEALS, SHADOW_SEALS, required_shadow_seals};

/// A shadow that says nothing for this long is rejected.
pub const SHADOW_SILENCE: Duration = Duration::from_secs(SHADOW_SILENCE_SECS);
/// How often a shadow says it is still working while it has no checkpoint to report.
const ALIVE_EVERY: Duration = Duration::from_secs(30);
/// How often a shadow looks for new records.
const POLL_EVERY: Duration = Duration::from_millis(250);
/// Maximum stdout lines drained per [`ShadowRun::poll`] call so a flooding shadow child cannot
/// starve or hang the main consensus loop (`SC-HIGH-05`).
const MAX_SHADOW_LINES_PER_POLL: usize = 64;
/// Maximum stdout bytes drained per [`ShadowRun::poll`] call (`SC-HIGH-05`).
const MAX_SHADOW_BYTES_PER_POLL: usize = 64 * 1024;
/// Hard cap on retained observed checkpoint lines for Gate 5 (`SC-HIGH-05`).
const MAX_SHADOW_LINES: usize = (SHADOW_SEALS as usize) + 64;
/// Maximum consecutive `SHADOW_ALIVE` heartbeats accepted between two real checkpoints (`SC-HIGH-05`).
const MAX_ALIVE_BETWEEN_CHECKPOINTS: u32 = 120;
/// Maximum ignored pre-`from_epoch` or duplicate checkpoint lines tolerated before rejection.
const MAX_IGNORED_CHECKPOINTS: u32 = 4_096;
/// Minimum interval between Windows `netstat.exe -ano` polls so `ShadowRun::poll` stays lightweight.
#[cfg(windows)]
const WINDOWS_CONDUCT_CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// Reads at most one `\n`-terminated line from `reader`, capping memory to `max_bytes` so a
/// buggy or adversarial child process emitting gigabytes without newlines cannot OOM the node.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Option<String> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let avail = match reader.fill_buf() {
            Ok([]) => {
                if total == 0 {
                    return None;
                }
                break;
            }
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl.min(max_bytes.saturating_sub(buf.len()));
            buf.extend_from_slice(&avail[..take]);
            reader.consume(nl + 1);
            break;
        }
        let avail_len = avail.len();
        let take = avail_len.min(max_bytes.saturating_sub(buf.len()));
        buf.extend_from_slice(&avail[..take]);
        reader.consume(avail_len);
        total += avail_len;
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// The checkpoint of `state` just before the seal of `epoch` opens: its state root and money
/// totals. Contracts are covered by the root; their locked total is left out because pruning
/// closed contracts changes it outside the log.
pub fn shadow_checkpoint_line(epoch: u64, state: &LedgerState) -> String {
    format_shadow_checkpoint(&ShadowCheckpointLine {
        epoch,
        state_root: state.state_merkle_root(),
        circulating_bits: state.circulating_supply.bits(),
        burned_bits: state.total_burned.bits(),
        pool_bits: state.pq_pool_balance.bits(),
        pockets_bits: state.accounts_total_bits,
        stealth_bits: state.stealth_utxos_total_bits,
        archived_bits: state.archived_total_bits,
    })
}

/// Checks a record against the money rules as the shadow replays it.
fn money_rule_broken(
    network: NetworkProfile,
    record: &WalRecord,
    state: &LedgerState,
    settled_any: bool,
) -> Option<String> {
    match record {
        WalRecord::RecordEpochSettlement {
            epoch,
            minted_emission,
            ..
        } => {
            let before = xcr_epoch_kernel::money::IssuedBefore {
                issued_bits: state
                    .circulating_supply
                    .bits()
                    .saturating_add(state.total_burned.bits()),
                latest_epoch: state.latest_epoch,
                settled_any,
            };
            // On an empty ledger the first settlement restates a compacted or synced log.
            let checked = if before.is_empty() {
                xcr_epoch_kernel::money::check_restated_issuance(network, *epoch, *minted_emission)
            } else {
                xcr_epoch_kernel::money::check_settlement_mint(
                    network,
                    before,
                    *epoch,
                    *minted_emission,
                )
            };
            checked.err().map(|e| e.to_string())
        }
        WalRecord::UpsertPqPool { .. } => state
            .check_pq_pool_record(record)
            .err()
            .map(|e| e.to_string()),
        _ => None,
    }
}

/// Verifies that the shadow replay environment matches the current frozen Genesis protocol rules
/// for `network` (zero legacy supply-floor override; Mainnet ships with `recursive_zk_fold_enabled`,
/// `supply_line`, `shielded_pool_deposits`, `fast_pool_spends`, `edge_relay_rewards`,
/// `elastic_fee_rooms`, and `certified_bft_dag_ordering` all enabled at Epoch 0) and passes the
/// shielded-pool turnstile guards.
pub fn verify_shadow_network_rules(network: NetworkProfile) -> Result<(), String> {
    xcr_epoch_kernel::constitution::verify_pool_turnstile_guards()
        .map_err(|e| format!("pool turnstile guard failed: {e}"))?;
    let schedule = RuleSchedule::for_network(network);
    if network == NetworkProfile::Mainnet {
        let genesis = schedule.rules_at(EpochId(0));
        if !genesis.recursive_zk_fold_enabled
            || !genesis.supply_line
            || !genesis.shielded_pool_deposits
            || !genesis.fast_pool_spends
            || !genesis.edge_relay_rewards
            || !genesis.elastic_fee_rooms
            || !genesis.certified_bft_dag_ordering
        {
            return Err(
                "frozen Mainnet genesis rules drift detected during shadow replay".to_owned(),
            );
        }
    }
    Ok(())
}

/// Runs `xcr-headless-node --shadow-replay`: follows `wal` read-only (with supply-line-only
/// accounting, `legacy_supply_floor_bps == 0`, matching live frozen Mainnet/Testnet/Devnet nodes)
/// and prints a checkpoint before every seal of `from_epoch` or later, until the node that started
/// it stops reading. Returns the process exit status.
pub fn run_shadow_replay(wal: &Path, network: NetworkProfile, from_epoch: u64) -> i32 {
    let mut stdout = io::stdout();
    if let Err(why) = verify_shadow_network_rules(network) {
        let _ = writeln!(stdout, "{SHADOW_MONEY_RULE_BROKEN_PREFIX} {why}");
        let _ = stdout.flush();
        return 2;
    }
    let mut follower = WalFollower::new(wal);
    debug_assert_eq!(follower.state().legacy_supply_floor_bps, 0);
    let mut last_said = Instant::now();
    let mut settled_any = false;
    loop {
        let mut lines: Vec<String> = Vec::new();
        let polled = follower.poll(|seq, record, state| {
            if seq == 1 {
                settled_any = false;
            }
            if let Some(why) = money_rule_broken(network, record, state, settled_any) {
                return Err(io::Error::other(format!(
                    "{SHADOW_MONEY_RULE_BROKEN_PREFIX} {why}"
                )));
            }
            if matches!(record, WalRecord::RecordEpochSettlement { .. }) {
                settled_any = true;
            }
            if let WalRecord::OpenSeal { epoch, .. } = record
                && epoch.0 >= from_epoch
            {
                lines.push(shadow_checkpoint_line(epoch.0, state));
            }
            Ok(())
        });
        if let Err(e) = &polled {
            let msg = e.to_string();
            lines.push(if msg.starts_with(SHADOW_MONEY_RULE_BROKEN_PREFIX) {
                msg
            } else {
                format!("{SHADOW_FAILED_PREFIX} {msg}")
            });
        }
        if lines.is_empty() && last_said.elapsed() >= ALIVE_EVERY {
            lines.push(format_shadow_alive(follower.next_seq()));
        }
        for line in &lines {
            // The node stopped reading: nothing left to do.
            if writeln!(stdout, "{line}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                return 0;
            }
            last_said = Instant::now();
        }
        if polled.is_err() {
            return 2;
        }
        std::thread::sleep(POLL_EVERY);
    }
}

/// `xcr-headless-node shadow-replay <wal> --network <name> --from-epoch <n>`: parses the arguments and
/// runs [`run_shadow_replay`]. Returns the process exit status.
pub fn shadow_replay_command(args: &[String]) -> i32 {
    let mut wal = None;
    let mut network = None;
    let mut from_epoch = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            SHADOW_NETWORK_FLAG if i + 1 < args.len() => {
                network = network_from_name(&args[i + 1]);
                i += 1;
            }
            SHADOW_FROM_EPOCH_FLAG if i + 1 < args.len() => {
                from_epoch = args[i + 1].parse::<u64>().ok();
                i += 1;
            }
            other if wal.is_none() && !other.starts_with("--") => {
                wal = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("shadow-replay: unexpected argument {other}");
                return 2;
            }
        }
        i += 1;
    }
    match (wal, network, from_epoch) {
        (Some(wal), Some(network), Some(from_epoch)) => {
            run_shadow_replay(&wal, network, from_epoch)
        }
        _ => {
            eprintln!("shadow-replay: needs <wal> --network <name> --from-epoch <n>");
            2
        }
    }
}

/// The network named on the command line of a shadow run.
pub fn network_from_name(name: &str) -> Option<NetworkProfile> {
    xcr_epoch_kernel::constitution::NETWORKS
        .iter()
        .find(|(_, n)| *n == name)
        .map(|(network, _)| *network)
}

fn network_name(network: NetworkProfile) -> &'static str {
    xcr_epoch_kernel::constitution::NETWORKS
        .iter()
        .find(|(n, _)| *n == network)
        .map_or("devnet", |(_, name)| name)
}

/// What a shadow run came to.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShadowVerdict {
    /// Still running: this many seals agreed so far, of the number required.
    Running { agreed: u64, required: u64 },
    /// Enough seals agreed in a row.
    Passed,
    /// The release is refused, for this reason.
    Rejected(String),
}

/// Recorded evidence from a completed shadow run supplied to Gate 5 of [`authorize_binary_swap`].
#[derive(Clone, Debug)]
pub(super) struct ShadowTranscript {
    pub(super) expected_checkpoints: Vec<ShadowCheckpointLine>,
    pub(super) observed_shadow_lines: Vec<String>,
    pub(super) conduct: TrialConductGate,
}

/// A shadow run of one build, as the running node drives it.
pub struct ShadowRun {
    pub(super) build: u64,
    child: Option<Child>,
    lines: Receiver<String>,
    stderr_tail: std::sync::Arc<Mutex<Vec<String>>>,
    /// This node's own checkpoints, by epoch, not yet answered.
    expected: BTreeMap<u64, String>,
    /// Matched checkpoints in ascending epoch order for Gate 5 (`ShadowReplayEvidence`).
    recorded_expected: Vec<ShadowCheckpointLine>,
    /// Observed stdout lines emitted by the shadow subprocess for Gate 5 (`ShadowReplayEvidence`).
    recorded_observed: Vec<String>,
    /// Pure `xcr-protocol` trial conduct gate tracking sockets, secret-file access, stdout, and
    /// money-rule breaches.
    conduct: TrialConductGate,
    agreed: u64,
    required: u64,
    last_heard: Instant,
    /// Monotonic instant of the previous `SHADOW_ALIVE` heartbeat so legitimate 30-second
    /// heartbeats during a live chain stall never trigger the rapid-flood rejection limit and
    /// blacklist an emergency fix build.
    last_alive_at: Option<Instant>,
    from_epoch: u64,
    alive_since_checkpoint: u32,
    ignored_checkpoints: u32,
    #[cfg(windows)]
    last_conduct_check: Option<Instant>,
    verdict: Option<ShadowVerdict>,
}

impl ShadowRun {
    /// Starts `staged_bin` shadowing the log at `wal` on `network`, checking seals from
    /// `from_epoch`, needing `required` of them to agree.
    pub fn start(
        build: u64,
        staged_bin: &Path,
        wal: &Path,
        network: NetworkProfile,
        from_epoch: u64,
        required: u64,
    ) -> io::Result<Self> {
        let args = [
            SHADOW_REPLAY_FLAG.to_owned(),
            wal.display().to_string(),
            SHADOW_NETWORK_FLAG.to_owned(),
            network_name(network).to_owned(),
            SHADOW_FROM_EPOCH_FLAG.to_owned(),
            from_epoch.to_string(),
        ];
        // Below the node in priority where the system has `nice`.
        let mut command = if cfg!(unix) && Path::new("/usr/bin/nice").exists() {
            let mut c = Command::new("/usr/bin/nice");
            c.args(["-n", "10"]).arg(staged_bin);
            c
        } else {
            Command::new(staged_bin)
        };
        super::trial::isolate(&mut command);
        let mut child = command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (tx, rx) = mpsc::sync_channel(256);
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("no stdout"))?;
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            while let Some(line) = read_bounded_line(&mut reader, 8 * 1024) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr_tail = std::sync::Arc::new(Mutex::new(Vec::new()));
        if let Some(stderr) = child.stderr.take() {
            let tail = stderr_tail.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stderr);
                while let Some(line) = read_bounded_line(&mut reader, 8 * 1024) {
                    if let Ok(mut t) = tail.lock() {
                        t.push(line);
                        let excess = t.len().saturating_sub(8);
                        t.drain(..excess);
                    }
                }
            });
        }
        Ok(Self::with_parts(
            build,
            Some(child),
            rx,
            stderr_tail,
            from_epoch,
            required,
        ))
    }

    fn with_parts(
        build: u64,
        child: Option<Child>,
        lines: Receiver<String>,
        stderr_tail: std::sync::Arc<Mutex<Vec<String>>>,
        from_epoch: u64,
        required: u64,
    ) -> Self {
        Self {
            build,
            child,
            lines,
            stderr_tail,
            expected: BTreeMap::new(),
            recorded_expected: Vec::new(),
            recorded_observed: Vec::new(),
            conduct: TrialConductGate::default(),
            agreed: 0,
            required: required.max(1),
            last_heard: Instant::now(),
            last_alive_at: None,
            from_epoch,
            alive_since_checkpoint: 0,
            ignored_checkpoints: 0,
            #[cfg(windows)]
            last_conduct_check: None,
            verdict: None,
        }
    }

    /// Read-only view of this shadow run's `xcr-protocol` [`TrialConductGate`].
    pub const fn conduct_gate(&self) -> &TrialConductGate {
        &self.conduct
    }

    /// Extracts the verified shadow-replay transcript and conduct gate once the shadow run passes.
    pub(super) fn take_transcript(&mut self) -> ShadowTranscript {
        ShadowTranscript {
            expected_checkpoints: std::mem::take(&mut self.recorded_expected),
            observed_shadow_lines: std::mem::take(&mut self.recorded_observed),
            conduct: self.conduct,
        }
    }

    /// Seals agreed so far, and seals required.
    pub fn progress(&self) -> (u64, u64) {
        (self.agreed, self.required)
    }

    /// The first epoch whose seal this run checks.
    pub fn from_epoch(&self) -> u64 {
        self.from_epoch
    }

    /// Records this node's own checkpoint for the seal of `epoch` (see
    /// [`shadow_checkpoint_line`]).
    pub fn expect(&mut self, epoch: u64, line: String) {
        if epoch >= self.from_epoch && self.verdict.is_none() {
            self.expected.insert(epoch, line);
        }
    }

    fn reject(&mut self, why: String) -> ShadowVerdict {
        self.stop();
        let v = ShadowVerdict::Rejected(why);
        self.verdict = Some(v.clone());
        v
    }

    /// Reads what the shadow said since the last call (bounded per tick to prevent hangs/OOM,
    /// `SC-HIGH-05`) and compares it.
    pub fn poll(&mut self) -> ShadowVerdict {
        if let Some(v) = &self.verdict {
            return v.clone();
        }
        let mut lines_drained = 0usize;
        let mut bytes_drained = 0usize;
        while lines_drained < MAX_SHADOW_LINES_PER_POLL && bytes_drained < MAX_SHADOW_BYTES_PER_POLL
        {
            match self.lines.try_recv() {
                Ok(line) => {
                    lines_drained += 1;
                    bytes_drained = bytes_drained.saturating_add(line.len());
                    self.last_heard = Instant::now();
                    if let Some(v) = self.take_line(&line) {
                        return v;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    let tail = self
                        .stderr_tail
                        .lock()
                        .map(|t| t.join(" | "))
                        .unwrap_or_default();
                    return self.reject(format!("the shadow run stopped: {tail}"));
                }
            }
        }
        if self.last_heard.elapsed() >= SHADOW_SILENCE {
            return self.reject("the shadow run said nothing for ten minutes".to_owned());
        }
        if let Some(why) = self.conduct_breach() {
            return self.reject(why);
        }
        ShadowVerdict::Running {
            agreed: self.agreed,
            required: self.required,
        }
    }

    /// A socket, or an open identity file, means the trial is doing more than replaying the log.
    /// Delegates conduct-breach evaluation to `xcr-protocol`'s [`TrialConductGate`].
    fn conduct_breach(&mut self) -> Option<String> {
        let pid = self.child.as_ref()?.id();
        #[cfg(windows)]
        {
            let now = Instant::now();
            if self
                .last_conduct_check
                .is_some_and(|t| now.saturating_duration_since(t) < WINDOWS_CONDUCT_CHECK_INTERVAL)
            {
                return None;
            }
            self.last_conduct_check = Some(now);
        }
        match super::trial::inspect_trial_process(pid, &mut self.conduct) {
            TrialVerdict::Rollback(TrialRollbackReason::ConductBreach(
                ConductBreachKind::OpenedNetworkSocket,
            )) => Some("the shadow run opened a network connection".to_owned()),
            TrialVerdict::Rollback(TrialRollbackReason::ConductBreach(
                ConductBreachKind::OpenedSecretFile,
            )) => Some("the shadow run opened the node identity or the node wallet".to_owned()),
            _ => None,
        }
    }

    fn take_line(&mut self, line: &str) -> Option<ShadowVerdict> {
        if line.starts_with(SHADOW_MONEY_RULE_BROKEN_PREFIX) {
            self.conduct.record_money_rule_broken();
            return Some(self.reject(line.to_owned()));
        }
        if line.starts_with(SHADOW_FAILED_PREFIX) {
            return Some(self.reject(line.to_owned()));
        }
        if parse_shadow_alive(line).is_some() {
            let now = Instant::now();
            let is_fast_flood = self
                .last_alive_at
                .is_none_or(|prev| now.saturating_duration_since(prev) < ALIVE_EVERY / 2);
            self.last_alive_at = Some(now);
            if is_fast_flood {
                self.alive_since_checkpoint = self.alive_since_checkpoint.saturating_add(1);
                if self.alive_since_checkpoint > MAX_ALIVE_BETWEEN_CHECKPOINTS {
                    self.conduct
                        .record_conduct_breach(ConductBreachKind::UnexpectedStdout);
                    return Some(self.reject(
                        "the shadow run flooded heartbeat lines without checkpoint progress"
                            .to_owned(),
                    ));
                }
            }
            return None;
        }
        let Some(parsed) = parse_shadow_checkpoint(line) else {
            self.conduct
                .record_conduct_breach(ConductBreachKind::UnexpectedStdout);
            return Some(self.reject(format!(
                "the shadow run said something other than a checkpoint: {line}"
            )));
        };
        let epoch = parsed.epoch;
        // A later seal must not erase an earlier one that was never compared. The release
        // chooses what it prints, and 1,440 seals have to agree in a row (UPGRADES.md §12):
        // skipping a seal this node recorded, then matching a later one, would drop the
        // skipped comparison and could still pass.
        if let Some(&earlier) = self.expected.keys().next()
            && earlier < epoch
        {
            return Some(self.reject(format!(
                "the release skipped the seal of epoch {earlier} and reported epoch {epoch}"
            )));
        }
        // Seals before this node started recording, or replayed again after the log was
        // rewritten, have nothing to compare with (never retained in `recorded_observed`).
        let Some(expected) = self.expected.remove(&epoch) else {
            self.ignored_checkpoints = self.ignored_checkpoints.saturating_add(1);
            if self.ignored_checkpoints > MAX_IGNORED_CHECKPOINTS {
                self.conduct
                    .record_conduct_breach(ConductBreachKind::UnexpectedStdout);
                return Some(
                    self.reject("the shadow run flooded unrequested checkpoint lines".to_owned()),
                );
            }
            return None;
        };
        if expected != line {
            return Some(self.reject(format!(
                "the release computes a different ledger at the seal of epoch {epoch}: it \
                 says `{line}`, this node holds `{expected}`"
            )));
        }
        self.alive_since_checkpoint = 0;
        if self.recorded_observed.len() >= MAX_SHADOW_LINES {
            self.conduct
                .record_conduct_breach(ConductBreachKind::UnexpectedStdout);
            return Some(self.reject(
                "the shadow run exceeded the maximum retained transcript length".to_owned(),
            ));
        }
        self.recorded_observed.push(line.to_owned());
        self.recorded_expected.push(parsed);
        self.agreed += 1;
        if self.agreed >= self.required {
            self.stop();
            self.verdict = Some(ShadowVerdict::Passed);
            return Some(ShadowVerdict::Passed);
        }
        None
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ShadowRun {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(required: u64) -> (ShadowRun, mpsc::Sender<String>) {
        let (tx, rx) = mpsc::channel();
        let shadow = ShadowRun::with_parts(
            9,
            None,
            rx,
            std::sync::Arc::new(Mutex::new(Vec::new())),
            10,
            required,
        );
        (shadow, tx)
    }

    fn line(epoch: u64, circulating: u64) -> String {
        let mut state = LedgerState::new();
        state.circulating_supply = Amount::from_bits(u128::from(circulating));
        shadow_checkpoint_line(epoch, &state)
    }

    #[test]
    fn a_shadow_that_says_anything_but_a_checkpoint_is_rejected() {
        let (mut shadow, tx) = run(1);
        shadow.expect(10, line(10, 1));
        tx.send("dial 203.0.113.5:443".to_owned()).unwrap();
        assert!(matches!(
            shadow.poll(),
            ShadowVerdict::Rejected(why) if why.contains("other than a checkpoint")
        ));
    }

    /// Proves CLAIM-UPG-02.
    #[test]
    fn a_shadow_passes_on_agreeing_seals_and_is_rejected_on_one_difference() {
        let (mut agreeing, tx) = run(3);
        for epoch in 10..13 {
            agreeing.expect(epoch, line(epoch, 100 + epoch));
        }
        // Seals before the run began are not compared.
        tx.send(line(9, 1)).unwrap();
        tx.send(line(10, 110)).unwrap();
        tx.send(line(11, 111)).unwrap();
        assert_eq!(
            agreeing.poll(),
            ShadowVerdict::Running {
                agreed: 2,
                required: 3
            }
        );
        tx.send(line(12, 112)).unwrap();
        assert_eq!(agreeing.poll(), ShadowVerdict::Passed);

        // One bit of supply different at one seal rejects the release.
        let (mut differing, tx) = run(3);
        differing.expect(10, line(10, 110));
        differing.expect(11, line(11, 111));
        tx.send(line(10, 110)).unwrap();
        tx.send(line(11, 112)).unwrap();
        assert!(
            matches!(differing.poll(), ShadowVerdict::Rejected(why) if why.contains("epoch 11"))
        );

        // A money rule the release finds broken in the log rejects it too.
        let (mut broken, tx) = run(3);
        tx.send(format!(
            "{SHADOW_MONEY_RULE_BROKEN_PREFIX} money rule broken"
        ))
        .unwrap();
        assert!(matches!(broken.poll(), ShadowVerdict::Rejected(_)));

        // So does a shadow that stops.
        let (mut stopped, tx) = run(3);
        drop(tx);
        assert!(matches!(stopped.poll(), ShadowVerdict::Rejected(why) if why.contains("stopped")));
    }

    #[test]
    fn a_required_by_epoch_shortens_the_shadow_within_bounds() {
        assert_eq!(required_shadow_seals(None, 5), SHADOW_SEALS);
        assert_eq!(required_shadow_seals(Some(1_000), 0), 500);
        assert_eq!(required_shadow_seals(Some(10), 0), MIN_SHADOW_SEALS);
        assert_eq!(required_shadow_seals(Some(1_000_000), 0), SHADOW_SEALS);
    }

    /// A release that stays quiet on one seal and matches the next is rejected. Matching
    /// the later seal used to delete the earlier checkpoint before it was compared.
    #[test]
    fn a_shadow_that_skips_a_seal_is_rejected() {
        let (mut shadow, tx) = run(1);
        shadow.expect(10, line(10, 999));
        shadow.expect(11, line(11, 111));
        tx.send(line(11, 111)).unwrap();
        assert!(
            matches!(shadow.poll(), ShadowVerdict::Rejected(why) if why.contains("skipped") && why.contains("10"))
        );
    }

    /// The shadow replays a real log as the node writes it and checkpoints exactly what the node
    /// holds before each seal; a settlement that mints too much stops it.
    #[test]
    fn a_replayed_log_checkpoints_what_the_node_holds() {
        let dir = env::temp_dir().join(format!("xcr_shadow_replay_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let wal = dir.join("credit.wal");
        let mut node = xcr_wal_store::PersistentLedger::open(&wal).unwrap();
        let settle = |epoch: u64, minted: u128| WalRecord::RecordEpochSettlement {
            epoch: EpochId(epoch),
            minted_emission: Amount::from_bits(minted),
            worker_fees: Amount::ZERO,
            burned_fees: Amount::ZERO,
            payouts: Vec::new(),
        };
        let emission = xcr_epoch_kernel::money::epoch_emission(EpochId(1)).bits();
        node.append(settle(1, emission)).unwrap();
        let expected = shadow_checkpoint_line(2, &node);
        node.append(WalRecord::OpenSeal {
            epoch: EpochId(2),
            time_unix: 120,
        })
        .unwrap();

        let mut follower = WalFollower::new(&wal);
        let mut seen = Vec::new();
        let mut settled_any = false;
        follower
            .poll(|seq, record, state| {
                if seq == 1 {
                    settled_any = false;
                }
                assert!(
                    money_rule_broken(NetworkProfile::Mainnet, record, state, settled_any)
                        .is_none()
                );
                if matches!(record, WalRecord::RecordEpochSettlement { .. }) {
                    settled_any = true;
                }
                if let WalRecord::OpenSeal { epoch, .. } = record {
                    seen.push(shadow_checkpoint_line(epoch.0, state));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, vec![expected]);

        // Two epochs' emission in one settlement is a broken money rule on every network.
        let greedy = settle(2, 2 * emission);
        assert!(
            money_rule_broken(
                NetworkProfile::LocalDevnet,
                &greedy,
                follower.state(),
                settled_any
            )
            .is_some()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Regression test for `SC-HIGH-05`: `ShadowRun::poll` bounds lines/bytes drained per tick,
    /// does not retain `SHADOW_ALIVE` lines in `recorded_observed`, rejects spoofed `SHADOW_ALIVE`
    /// lines with trailing data, and rejects heartbeat floods without hanging or OOMing.
    #[test]
    fn shadow_poll_bounds_heartbeat_flood_and_rejects_spoofed_alive() {
        // 1. Spoofed `SHADOW_ALIVE` with trailing text is rejected as unexpected stdout.
        let (mut spoofed, tx) = run(1);
        tx.send("SHADOW_ALIVE 1 evil-extra".to_owned()).unwrap();
        assert!(matches!(
            spoofed.poll(),
            ShadowVerdict::Rejected(why) if why.contains("other than a checkpoint")
        ));

        // 2. Heartbeat flood (1,000 lines) is drained in bounded ticks (`<= MAX_SHADOW_LINES_PER_POLL`),
        //    never bloats `recorded_observed`, and rejects once `> MAX_ALIVE_BETWEEN_CHECKPOINTS`.
        let (mut flooded, tx) = run(1);
        for seq in 0..1_000u64 {
            tx.send(format_shadow_alive(seq)).unwrap();
        }
        // First poll drains only `MAX_SHADOW_LINES_PER_POLL` (64) lines and stays Running.
        assert_eq!(
            flooded.poll(),
            ShadowVerdict::Running {
                agreed: 0,
                required: 1
            }
        );
        assert!(
            flooded.recorded_observed.is_empty(),
            "SHADOW_ALIVE heartbeats must never accumulate in recorded_observed"
        );
        // Second poll crosses `MAX_ALIVE_BETWEEN_CHECKPOINTS` (120) and rejects promptly!
        assert!(matches!(
            flooded.poll(),
            ShadowVerdict::Rejected(why) if why.contains("heartbeat")
        ));

        // 3. Legitimate slow heartbeats (>= ALIVE_EVERY / 2 apart, e.g. during a live chain stall)
        //    must NEVER accumulate toward the rapid-flood rejection cap or blacklist the build.
        let (mut stalled, tx_stall) = run(1);
        for seq in 0..(MAX_ALIVE_BETWEEN_CHECKPOINTS + 10) as u64 {
            stalled.last_alive_at = Some(Instant::now() - ALIVE_EVERY);
            tx_stall.send(format_shadow_alive(seq)).unwrap();
            assert_eq!(
                stalled.poll(),
                ShadowVerdict::Running {
                    agreed: 0,
                    required: 1
                }
            );
        }
        assert_eq!(
            stalled.alive_since_checkpoint, 0,
            "legitimate 30s stall heartbeats must not increment rapid-flood counter"
        );
    }
}
