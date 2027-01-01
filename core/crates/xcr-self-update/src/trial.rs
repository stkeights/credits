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

//! How a node runs and monitors a release it has not installed yet.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: Watchdog timeout, crash-loop, latency degradation, money-rule
//!   violation, and trial conduct breach verdicts live solely in
//!   `xcr_wire_protocol::update_machine::{TrialConductGate, TrialConductPolicy, TrialVerdict,
//!   TrialRollbackReason, ConductBreachKind}` and are delegated here; this module retains only OS
//!   environment isolation and `/proc`/`netstat` inspection.
//!
//! The trial process gets a cleared environment, plus the few variables the operating system
//! needs to start a program. It is not given the node identity or the node wallet. The shadow
//! run then refuses the release if that process opens a socket, opens either of those files,
//! or prints anything other than a checkpoint.

use std::process::Command;

#[cfg(test)]
use xcr_wire_protocol::update_machine::TrialRollbackReason;
use xcr_wire_protocol::update_machine::{
    ConductBreachKind, TrialConductGate, TrialConductPolicy, TrialVerdict,
};

/// Variables a freshly started program needs from the operating system. Nothing else is passed
/// through, so a release on trial cannot see the parent's secrets by inheriting them.
const KEPT_ENV: &[&str] = &[
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
];

/// Clears `command`'s environment, then puts back [`KEPT_ENV`].
pub fn isolate(command: &mut Command) {
    command.env_clear();
    for key in KEPT_ENV {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
}

/// Inspects an active trial subprocess (`pid`) for prohibited network sockets or opened secret
/// files, feeding any breach directly into `xcr-protocol`'s [`TrialConductGate`].
pub(super) fn inspect_trial_process(pid: u32, gate: &mut TrialConductGate) -> TrialVerdict {
    if process_has_socket(pid) {
        return gate.record_conduct_breach(ConductBreachKind::OpenedNetworkSocket);
    }
    if process_opened_secret(pid) {
        return gate.record_conduct_breach(ConductBreachKind::OpenedSecretFile);
    }
    gate.verdict()
}

/// Evaluates `attempts` failed boot startups against [`TrialConductGate`] under `policy`.
pub(super) fn evaluate_boot_attempts(attempts: u32, policy: TrialConductPolicy) -> TrialVerdict {
    let mut gate = TrialConductGate::new(policy);
    for _ in 0..attempts {
        if matches!(gate.record_crash(), TrialVerdict::Rollback(_)) {
            break;
        }
    }
    gate.verdict()
}

/// Evaluates post-swap watchdog silence and seal/confirmation latency degradation through
/// `xcr-protocol`'s [`TrialConductGate`].
pub(super) fn evaluate_health_conduct(
    baseline_seal_ms: Option<u64>,
    observed_seal_ms: Option<u64>,
    baseline_confirm_ms: Option<u64>,
    observed_confirm_ms: Option<u64>,
    silence_timed_out: bool,
    connected_peers: usize,
) -> TrialVerdict {
    let mut gate = TrialConductGate::default();
    if silence_timed_out {
        let v = gate.record_watchdog_miss(connected_peers);
        if !matches!(v, TrialVerdict::Healthy) {
            return v;
        }
    }
    gate.evaluate_latency_degradation(
        baseline_seal_ms,
        observed_seal_ms,
        baseline_confirm_ms,
        observed_confirm_ms,
    )
}

/// Evaluates whether a build that has already experienced `prior_misses` transient network-silence
/// rollbacks should enter cooldown retry or escalate to a permanent rollback under `policy`.
pub(super) fn evaluate_watchdog_escalation(
    prior_misses: u32,
    policy: TrialConductPolicy,
) -> TrialVerdict {
    let mut gate = TrialConductGate::new(policy);
    let total = prior_misses.saturating_add(1);
    for _ in 0..total {
        if matches!(gate.record_watchdog_miss(1), TrialVerdict::Rollback(_)) {
            break;
        }
    }
    gate.verdict()
}

/// `true` when `text`, as `netstat -ano` prints it, lists a TCP or UDP row owned by `pid`.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(super) fn netstat_lists_pid(text: &str, pid: u32) -> bool {
    let want = pid.to_string();
    text.lines().any(|line| {
        let mut cols = line.split_whitespace();
        let proto = cols.next().unwrap_or("");
        if !proto.eq_ignore_ascii_case("TCP") && !proto.eq_ignore_ascii_case("UDP") {
            return false;
        }
        cols.next_back() == Some(want.as_str())
    })
}

/// `true` when this process has a TCP or UDP socket. A failure to look is `false`: the shadow
/// run still compares the ledger, and an unexpected line is still refused.
pub(super) fn process_has_socket(pid: u32) -> bool {
    #[cfg(unix)]
    {
        unix_has_socket(pid)
    }
    #[cfg(windows)]
    {
        windows_has_socket(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// `true` when this process has the node identity or the node wallet open.
/// An earlier build stored that wallet as `miner.wallet`, and opening that name counts too.
pub(super) fn process_opened_secret(pid: u32) -> bool {
    #[cfg(unix)]
    {
        unix_opened_secret(pid)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

#[cfg(unix)]
fn unix_has_socket(pid: u32) -> bool {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    dir.flatten().any(|entry| {
        std::fs::read_link(entry.path())
            .ok()
            .is_some_and(|target| target.to_string_lossy().starts_with("socket:"))
    })
}

#[cfg(unix)]
fn unix_opened_secret(pid: u32) -> bool {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    dir.flatten().any(|entry| {
        std::fs::read_link(entry.path()).ok().is_some_and(|target| {
            let name = target.to_string_lossy();
            name.ends_with("node_identity.bin")
                || name.ends_with("node.wallet")
                || name.ends_with("miner.wallet")
        })
    })
}

#[cfg(windows)]
fn windows_has_socket(pid: u32) -> bool {
    let netstat = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(|root| {
            let mut p = std::path::PathBuf::from(root);
            p.push("System32");
            p.push("netstat.exe");
            p
        })
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\netstat.exe"));
    let Ok(out) = Command::new(netstat).args(["-ano"]).output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    netstat_lists_pid(&text, pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netstat_rows_name_their_process() {
        let text = "\
Active Connections\n\
  Proto  Local Address          Foreign Address        State           PID\n\
  TCP    127.0.0.1:44000        127.0.0.1:9            ESTABLISHED     4242\n\
  UDP    0.0.0.0:9              *:*                                    7\n";
        assert!(netstat_lists_pid(text, 4242));
        assert!(netstat_lists_pid(text, 7));
        assert!(!netstat_lists_pid(text, 1));
    }

    #[test]
    fn trial_conduct_helpers_delegate_to_update_machine() {
        let policy = TrialConductPolicy::default();
        assert_eq!(evaluate_boot_attempts(0, policy), TrialVerdict::Healthy);
        assert_eq!(
            evaluate_boot_attempts(1, policy),
            TrialVerdict::Warning { crashes: 1 }
        );
        assert_eq!(
            evaluate_boot_attempts(2, policy),
            TrialVerdict::Rollback(TrialRollbackReason::CrashLoop { crashes: 2 })
        );
        assert_eq!(
            evaluate_watchdog_escalation(0, policy),
            TrialVerdict::CooldownRetry {
                retry_after_secs: policy.silence_cooldown_secs,
                misses: 1
            }
        );
        assert_eq!(
            evaluate_watchdog_escalation(2, policy),
            TrialVerdict::Rollback(TrialRollbackReason::WatchdogTimeout { misses: 3 })
        );
    }
}
