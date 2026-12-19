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

//! **Checking a release against the money rules before it installs** (`docs/UPGRADES.md` §12
//! item 1).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: The `--constitution-report <challenge>` CLI protocol, report line
//!   format, and `end` sentinel are verified cross-version by running nodes; breaking edits reject
//!   valid releases. Pure frozen CLI flags, sentinel checks, and pool-guard checks delegate to
//!   `xcr_wire_protocol::update_abi` and `xcr_epoch_kernel::constitution` in `xcr-protocol`.
//!
//! The running node asks the downloaded binary, in a separate process, for its money-rule
//! report on a fresh random challenge (`<bin> --constitution-report <challenge>`), computes its
//! own report for the same challenge, and refuses the release if they disagree
//! ([`xcr_epoch_kernel::constitution::check_successor_report`]). On [`NetworkProfile::Mainnet`],
//! the **Frozen Mainnet Protocol Invariant** also rejects any candidate report that adds or
//! mutates any Mainnet `RuleSchedule` entry or `PauseModule` activation.

use super::*;
use std::io::Read;
use std::process::{ExitStatus, Stdio};

use xcr_epoch_kernel::constitution::{
    check_successor_report, money_report, pool_turnstile_guard_lines, verify_pool_turnstile_guards,
};
use xcr_wire_protocol::update_abi::{
    CONSTITUTION_REPORT_END, CONSTITUTION_REPORT_FLAG, has_constitution_report_end,
};

/// How long a release may take to answer the challenge.
const REPORT_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum stdout bytes accepted from a child pre-flight / constitution check (1 MiB).
pub(super) const MAX_CHILD_STDOUT_BYTES: u64 = 1024 * 1024;
/// Maximum stderr bytes captured from a child pre-flight / constitution check (64 KiB).
pub(super) const MAX_CHILD_STDERR_BYTES: u64 = 64 * 1024;
/// Maximum total bytes drained-and-discarded from a chatty pipe so the child never deadlocks on a
/// full OS pipe buffer while still bounding CPU spent draining a malicious stream (16 MiB).
const MAX_CHILD_DRAIN_BYTES: u64 = 16 * 1024 * 1024;

/// This build's money-rule report for `challenge`: the rules layer's report, the canonical
/// shielded-pool turnstile guard lines (`xcr_epoch_kernel::constitution`), then `end`.
/// `xcr-headless-node --constitution-report <challenge>` prints it.
pub fn node_money_report(challenge: &Hash32) -> Vec<String> {
    let mut out = money_report(challenge);
    out.extend(pool_turnstile_guard_lines());
    out.push(CONSTITUTION_REPORT_END.to_owned());
    out
}

/// Answers `--constitution-report <hex>`: the report, one line each, or an error.
pub fn print_money_report(challenge_hex: &str) -> Result<(), String> {
    let challenge = xcr_primitives::decode_hex_array::<32>(challenge_hex.trim())
        .ok_or_else(|| "the challenge must be 32 bytes of hex".to_owned())?;
    verify_pool_turnstile_guards().map_err(|e| format!("pool turnstile guard failed: {e}"))?;
    for line in node_money_report(&Hash32(challenge)) {
        println!("{line}");
    }
    Ok(())
}

/// Captures up to `capture_cap` bytes from `reader` and drains any excess (up to
/// [`MAX_CHILD_DRAIN_BYTES`]) so a child writing more than the OS pipe buffer never deadlocks
/// before exiting (WAL Audit H-3). Returns `(captured_bytes, exceeded_capture_cap)`.
fn drain_bounded<R: Read>(mut reader: R, capture_cap: u64) -> (Vec<u8>, bool) {
    let mut captured = Vec::new();
    let mut exceeded = false;
    let mut total_read = 0u64;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let n_u64 = n as u64;
                if (captured.len() as u64) < capture_cap {
                    let room = (capture_cap - captured.len() as u64) as usize;
                    let take = n.min(room);
                    captured.extend_from_slice(&chunk[..take]);
                    if take < n {
                        exceeded = true;
                    }
                } else {
                    exceeded = true;
                }
                total_read = total_read.saturating_add(n_u64);
                if total_read >= MAX_CHILD_DRAIN_BYTES {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (captured, exceeded)
}

/// Output returned by [`run_bounded_raw`].
pub(super) struct BoundedProcessOutput {
    pub(super) status: ExitStatus,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
    pub(super) stdout_truncated: bool,
}

/// Spawns `program` with `args` under [`super::trial::isolate`], drains `stdout` and `stderr`
/// concurrently on background reader threads BEFORE waiting so large output can never deadlock on
/// the OS pipe buffer (WAL Audit H-3), enforces `timeout`, and returns the bounded output.
pub(super) fn run_bounded_raw(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    max_stdout: u64,
    max_stderr: u64,
) -> Result<BoundedProcessOutput, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(program, fs::Permissions::from_mode(0o755));
    }
    let mut command = Command::new(program);
    super::trial::isolate(&mut command);
    let mut child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to start {}: {e}", program.display()))?;

    let stdout = child.stdout.take().ok_or("no stdout")?;
    let stdout_reader = std::thread::spawn(move || drain_bounded(stdout, max_stdout));
    let stderr_reader = child
        .stderr
        .take()
        .map(|stderr| std::thread::spawn(move || drain_bounded(stderr, max_stderr)));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{} took longer than {timeout:?}",
                    program.display()
                ));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting for {}: {e}", program.display()));
            }
        }
    };
    let (stdout, stdout_truncated) = stdout_reader.join().unwrap_or_else(|_| (Vec::new(), false));
    let (stderr, _stderr_truncated) = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_else(|| (Vec::new(), false));

    Ok(BoundedProcessOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

/// Runs `program` with `args`, waiting at most `timeout`, and returns what it printed if it
/// exited with success.
pub(super) fn run_bounded(
    program: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<String, String> {
    let out = run_bounded_raw(
        program,
        args,
        timeout,
        MAX_CHILD_STDOUT_BYTES,
        MAX_CHILD_STDERR_BYTES,
    )?;
    if out.stdout_truncated {
        return Err(format!(
            "{} output exceeded {} bytes",
            program.display(),
            MAX_CHILD_STDOUT_BYTES
        ));
    }
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "{} failed ({}): {}",
            program.display(),
            out.status,
            err.trim()
        ));
    }
    String::from_utf8(out.stdout)
        .map_err(|_| format!("{} emitted non-UTF8 output", program.display()))
}

#[cfg(test)]
thread_local! {
    /// The challenge a test's stand-in release was given its report for, in place of a random one.
    pub(super) static TEST_CHALLENGE: std::cell::Cell<Option<Hash32>> =
        const { std::cell::Cell::new(None) };
}

/// A new random challenge, so a release can only answer by running the rules it carries.
pub(super) fn fresh_challenge() -> Hash32 {
    #[cfg(test)]
    if let Some(challenge) = TEST_CHALLENGE.with(std::cell::Cell::get) {
        return challenge;
    }
    Hash32(xcr_crypto::os_random_32())
}

/// Enforces the **Frozen Mainnet Protocol Invariant** on a candidate `--constitution-report`:
/// on [`NetworkProfile::Mainnet`], the candidate's `rules mainnet` / `rule mainnet ...` lines
/// MUST match the running node's canonical Mainnet report identically (no added or mutated rule
/// entries and no `PauseModule` entries).
pub fn check_frozen_mainnet_constitution_report(
    own: &[String],
    theirs: &[String],
    network: NetworkProfile,
) -> Result<(), String> {
    if network != NetworkProfile::Mainnet {
        return Ok(());
    }
    let is_mainnet_rule =
        |l: &&String| l.starts_with("rules mainnet") || l.starts_with("rule mainnet ");
    let own_rules: Vec<&str> = own
        .iter()
        .filter(is_mainnet_rule)
        .map(String::as_str)
        .collect();
    let their_rules: Vec<&str> = theirs
        .iter()
        .filter(is_mainnet_rule)
        .map(String::as_str)
        .collect();
    if their_rules != own_rules {
        return Err(
            "frozen mainnet protocol: candidate release adds or mutates Mainnet RuleSchedule or pause entries"
                .to_owned(),
        );
    }
    if theirs.iter().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("rule mainnet ") && lower.contains("pause")
    }) {
        return Err(
            "frozen mainnet protocol: candidate release contains a Mainnet PauseModule entry"
                .to_owned(),
        );
    }
    Ok(())
}

/// Checks the release at `staged_bin` against the money rules (see the module docs), on
/// `network`, for a release this node first saw at `first_seen_epoch`.
pub fn run_constitution_check(
    staged_bin: &Path,
    network: NetworkProfile,
    first_seen_epoch: u64,
) -> Result<Option<u64>, String> {
    let challenge = fresh_challenge();
    run_constitution_check_with_challenge(staged_bin, network, first_seen_epoch, challenge)
}

/// Runs [`run_constitution_check`] with an explicitly supplied `challenge` (used by background
/// pre-flight threads so test challenges captured on the caller thread apply deterministically).
pub(super) fn run_constitution_check_with_challenge(
    staged_bin: &Path,
    network: NetworkProfile,
    first_seen_epoch: u64,
    challenge: Hash32,
) -> Result<Option<u64>, String> {
    run_constitution_check_with_evidence(staged_bin, network, first_seen_epoch, challenge)
        .map(|(first_new_rule, _)| first_new_rule)
}

/// Runs the `--constitution-report` verification and returns `(first_new_rule_epoch, report_lines)`
/// so the verified report lines can be forwarded to `authorize_binary_swap` (Gate 5).
pub(super) fn run_constitution_check_with_evidence(
    staged_bin: &Path,
    network: NetworkProfile,
    first_seen_epoch: u64,
    challenge: Hash32,
) -> Result<(Option<u64>, Vec<String>), String> {
    verify_pool_turnstile_guards().map_err(|e| format!("money rules broken: {e}"))?;
    let hex = xcr_primitives::hex_encode(challenge.as_bytes());
    let printed = run_bounded(
        staged_bin,
        &[CONSTITUTION_REPORT_FLAG, &hex],
        REPORT_TIMEOUT,
    )?;
    let theirs: Vec<String> = printed.lines().map(str::to_owned).collect();
    if !has_constitution_report_end(&theirs) {
        return Err("the release gave no whole money-rule report".to_owned());
    }
    let own = node_money_report(&challenge);
    check_successor_report(&own, &theirs, network, first_seen_epoch)
        .map_err(|violation| format!("money rules broken: {violation}"))?;
    check_frozen_mainnet_constitution_report(&own, &theirs, network)?;
    let first_new_rule =
        xcr_epoch_kernel::constitution::first_new_rule_epoch(&own, &theirs, network);
    if network == NetworkProfile::Mainnet && first_new_rule.is_some() {
        return Err(
            "frozen mainnet protocol: candidate release introduces a new Mainnet rule activation"
                .to_owned(),
        );
    }
    Ok((first_new_rule, theirs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ledgers_pool_guard_is_in_the_report() {
        verify_pool_turnstile_guards().unwrap();
        let r = node_money_report(&Hash32([4; 32]));
        assert!(r.contains(
            &xcr_wire_protocol::update_abi::CONSTITUTION_POOL_GUARD_CREATES_ONE_BIT.to_owned()
        ));
        assert!(r.contains(
            &xcr_wire_protocol::update_abi::CONSTITUTION_POOL_GUARD_KEEPS_WITHIN_POOL.to_owned()
        ));
        assert_eq!(r.last().map(String::as_str), Some(CONSTITUTION_REPORT_END));
    }
}
