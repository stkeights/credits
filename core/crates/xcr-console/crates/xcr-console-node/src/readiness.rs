// SPDX-License-Identifier: AGPL-3.0-only
//! Launch-Night pre-flight readiness checks (`check_readiness`) for a local Credits node.

use std::fmt::Write as _;
use std::io::{self, BufReader, Read};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_consensus::{
    GenesisStandbyStatus, MAINNET_GENESIS_ISO8601, NetworkProfile, VerifiableGenesisBeacon,
};
use xcr_console_sys::sanitize_terminal_text;
use xcr_p2p::{DatagramEndpoint, NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_wal_store::WAL_MAGIC;

use crate::layout::{Layout, network_profile_for_name};
use crate::lifecycle::{describe_reward_routing, select_bind_addr, status_at};

/// `2026-01-01T00:00:00Z` Unix timestamp floor for local UTC clock sanity.
const MIN_SANE_UTC_UNIX_2026: u64 = 1_767_225_600;
/// Maximum allowed local clock skew (backward OR forward) relative to a reference UTC source (`18 H-03`).
pub const MAX_CLOCK_SKEW_SECS: u64 = 5;
/// Upper sanity cap (`9999-12-31T23:59:59Z`) accommodating Credits' 1,000-year+ operational
/// horizon (Year 2127 / Year 3027 `EpochId(525_600_000)` / Unix `33_355_766_400`) while catching
/// corrupted far-future `i64::MAX`/`u64::MAX` system clocks (`18 H-03`).
const MAX_SANE_UTC_UNIX_9999: u64 = 253_402_300_799;

/// Result of one pre-flight check in [`ReadinessReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessCheck {
    pub label: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// Complete Launch-Night readiness audit for a [`Layout`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessReport {
    pub network: String,
    pub all_ready: bool,
    pub checks: Vec<ReadinessCheck>,
}

impl ReadinessReport {
    /// Renders a sanitized multi-line plain-text report for CLI output and terminal panels.
    pub fn format_plain(&self) -> String {
        let mut out = String::new();
        let net = sanitize_terminal_text(&self.network);
        let net_label = if net.is_empty() { "testnet" } else { &net };
        let summary = if self.all_ready {
            "READY"
        } else {
            "ACTION NEEDED"
        };
        let _ = writeln!(out, "Credits Node Readiness ({net_label}) — {summary}");
        for check in &self.checks {
            let status_tag = if check.ok { "[OK]  " } else { "[WARN]" };
            let detail = sanitize_terminal_text(&check.detail);
            let _ = writeln!(out, "  {status_tag} {}: {detail}", check.label);
        }
        out
    }
}

/// Runs all 6 non-destructive Launch-Night readiness checks against `layout`.
pub fn check_readiness(layout: &Layout) -> ReadinessReport {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    check_readiness_at(layout, now_unix)
}

/// Checks whether `local_unix` is within [`MAX_CLOCK_SKEW_SECS`] (`5 s`) backward AND forward of
/// `reference_unix` (`18 H-03`), returning `Err(abs_diff_secs)` when out of tolerance.
pub fn check_clock_skew_secs(local_unix: u64, reference_unix: u64) -> Result<(), u64> {
    let diff = local_unix.abs_diff(reference_unix);
    if diff <= MAX_CLOCK_SKEW_SECS {
        Ok(())
    } else {
        Err(diff)
    }
}

fn check_readiness_at(layout: &Layout, now_unix: u64) -> ReadinessReport {
    let network_name = layout.network_name_at(now_unix);
    let network = network_profile_for_name(&network_name);
    let node_dir = layout.node_dir_at(now_unix);
    let node_status = status_at(layout);

    let checks = vec![
        check_directory_permissions(layout, &node_dir),
        check_reward_routing(&node_dir, network),
        check_release_authority(network),
        check_udp_and_rpc(&node_status, network),
        check_system_clock(now_unix, network, &node_dir),
        check_wal_health_with_rpc(
            &node_dir.join("credit.wal"),
            node_status.running,
            node_status.rpc,
        ),
    ];
    let all_ready = checks.iter().all(|c| c.ok);
    ReadinessReport {
        network: network_name,
        all_ready,
        checks,
    }
}

fn check_directory_permissions(layout: &Layout, node_dir: &Path) -> ReadinessCheck {
    const LABEL: &str = "Directory permissions";
    if !layout.root.exists() || !node_dir.exists() {
        return ReadinessCheck {
            label: LABEL,
            ok: false,
            detail:
                "Wallet or node data directory does not exist yet (initialized on first start)."
                    .to_owned(),
        };
    }
    if !xcr_secrets::is_owner_only(&layout.root) {
        return ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: format!(
                "{} is readable by other local users; run ensure_dirs to restrict permissions.",
                layout.root.display()
            ),
        };
    }
    if !xcr_secrets::is_owner_only(node_dir) {
        return ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: format!(
                "{} is readable by other local users; run ensure_dirs to restrict permissions.",
                node_dir.display()
            ),
        };
    }
    let wallets_dir = layout.wallets_dir();
    if wallets_dir.exists() {
        if !xcr_secrets::is_owner_only(&wallets_dir) {
            return ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: format!(
                    "{} is readable by other local users.",
                    wallets_dir.display()
                ),
            };
        }
        let entries = match std::fs::read_dir(&wallets_dir) {
            Ok(e) => e,
            Err(err) => {
                return ReadinessCheck {
                    label: LABEL,
                    ok: false,
                    detail: format!("Could not inspect {}: {err}", wallets_dir.display()),
                };
            }
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && !xcr_secrets::is_owner_only(&p) {
                return ReadinessCheck {
                    label: LABEL,
                    ok: false,
                    detail: format!("{} is readable by other local users.", p.display()),
                };
            }
        }
        let state_root = wallets_dir.join("state");
        if let Some(fail_detail) = check_owner_only_tree(&state_root, 4) {
            return ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: fail_detail,
            };
        }
    }
    let wallet_file = layout.wallet_file();
    if wallet_file.exists() && !xcr_secrets::is_owner_only(&wallet_file) {
        return ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: format!(
                "{} is readable by other local users.",
                wallet_file.display()
            ),
        };
    }
    for sensitive in [
        node_dir.join("node.wallet"),
        node_dir.join("admin.cookie"),
        node_dir.join(crate::lifecycle::NODE_IDENTITY_FILE),
    ] {
        if sensitive.exists() && !xcr_secrets::is_owner_only(&sensitive) {
            return ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: format!("{} is readable by other local users.", sensitive.display()),
            };
        }
    }
    ReadinessCheck {
        label: LABEL,
        ok: true,
        detail: "Owner-only permissions verified on wallet and node directories.".to_owned(),
    }
}

/// Hard bound on total directory entries visited by [`check_owner_only_tree`] so an adversarial
/// or bloated `wallets/state` tree cannot stall Launch-Night readiness checks (`RC1-L1`).
const MAX_OWNER_ONLY_TREE_ENTRIES: usize = 4_096;

fn check_owner_only_tree(root: &Path, max_depth: usize) -> Option<String> {
    let mut remaining_entries = MAX_OWNER_ONLY_TREE_ENTRIES;
    check_owner_only_tree_with_budget(root, max_depth, &mut remaining_entries)
}

fn check_owner_only_tree_with_budget(
    root: &Path,
    max_depth: usize,
    remaining_entries: &mut usize,
) -> Option<String> {
    let meta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
        Err(err) => {
            return Some(format!("Could not inspect {}: {err}", root.display()));
        }
    };
    if meta.file_type().is_symlink() {
        return Some(format!(
            "{} is a symlink (refusing non-regular wallet state path).",
            root.display()
        ));
    }
    if !xcr_secrets::is_owner_only(root) {
        return Some(format!(
            "{} is readable by other local users.",
            root.display()
        ));
    }
    if meta.is_dir() {
        if max_depth == 0 {
            return Some(format!(
                "{} exceeds wallet state directory depth bound.",
                root.display()
            ));
        }
        let entries = match std::fs::read_dir(root) {
            Ok(e) => e,
            Err(err) => {
                return Some(format!("Could not inspect {}: {err}", root.display()));
            }
        };
        for entry_res in entries {
            if *remaining_entries == 0 {
                return Some(format!(
                    "{} exceeds wallet state entry count bound (max {MAX_OWNER_ONLY_TREE_ENTRIES} entries).",
                    root.display()
                ));
            }
            *remaining_entries -= 1;
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    return Some(format!("Could not read entry in {}: {err}", root.display()));
                }
            };
            if let Some(detail) =
                check_owner_only_tree_with_budget(&entry.path(), max_depth - 1, remaining_entries)
            {
                return Some(detail);
            }
        }
    }
    None
}

fn check_reward_routing(node_dir: &Path, network: NetworkProfile) -> ReadinessCheck {
    const LABEL: &str = "Reward routing";
    let policy_path = node_dir.join(xcr_node::PAY_TO_POLICY_FILE);
    if policy_path.exists() {
        return match xcr_node::load_reward_policy_from_dir(node_dir) {
            Ok(Some(_)) => ReadinessCheck {
                label: LABEL,
                ok: true,
                detail: describe_reward_routing(node_dir),
            },
            Ok(None) => ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: "pay_to.policy could not be loaded.".to_owned(),
            },
            Err(err) => ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: format!("pay_to.policy failed signature verification: {err}"),
            },
        };
    }
    if xcr_node::read_pay_to_target(node_dir).is_some() {
        return ReadinessCheck {
            label: LABEL,
            ok: true,
            detail: describe_reward_routing(node_dir),
        };
    }
    if node_dir.join(xcr_node::PAY_TO_FILE).exists() {
        return ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: "pay_to.pub could not be parsed as a 33-byte public key or @handle.xcr."
                .to_owned(),
        };
    }
    if network == NetworkProfile::Mainnet {
        ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: "Warning: no pay_to.policy or pay_to target set; Mainnet rewards would route to unsealed node.wallet."
                .to_owned(),
        }
    } else {
        ReadinessCheck {
            label: LABEL,
            ok: true,
            detail:
                "Rewards go to the node's own wallet (set pay_to or pay_to.policy before Mainnet)."
                    .to_owned(),
        }
    }
}

fn check_release_authority(network: NetworkProfile) -> ReadinessCheck {
    const LABEL: &str = "Release authority";
    match xcr_node::release_authority_for_network(crate::lifecycle::to_node_network(network)) {
        Ok(Some(authority)) => {
            let fp = xcr_node::node_hex_encode(&authority.classical_pubkey()[..8]);
            ReadinessCheck {
                label: LABEL,
                ok: true,
                detail: format!("Pinned hybrid release authority active (fingerprint {fp}…)."),
            }
        }
        Ok(None) => ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: "Mainnet threshold release authority is not yet pinned in this build (automatic updates disabled)."
                .to_owned(),
        },
        Err(err) => ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: err,
        },
    }
}

fn check_udp_and_rpc(
    node_status: &crate::lifecycle::NodeStatus,
    network: NetworkProfile,
) -> ReadinessCheck {
    const LABEL: &str = "Node UDP / RPC";
    if let Some(rpc_addr) = node_status.rpc {
        return match rpc_call(
            rpc_addr,
            &NodeRpcRequest::GetNetworkTelemetry,
            Duration::from_millis(600),
        ) {
            Ok(NodeRpcResponse::NetworkTelemetry {
                epoch,
                connected_peers,
                active_miners,
                ..
            }) => {
                let peers_ok = network == NetworkProfile::LocalDevnet || connected_peers > 0;
                if peers_ok {
                    ReadinessCheck {
                        label: LABEL,
                        ok: true,
                        detail: format!(
                            "Live RPC at {rpc_addr} (epoch {}, {connected_peers} connected peers, {active_miners} active participants).",
                            epoch.0
                        ),
                    }
                } else {
                    ReadinessCheck {
                        label: LABEL,
                        ok: false,
                        detail: format!(
                            "Live RPC at {rpc_addr} (epoch {}), awaiting peer handshakes (0 connected peers).",
                            epoch.0
                        ),
                    }
                }
            }
            Ok(_) => ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: format!("Node RPC at {rpc_addr} returned an unexpected telemetry reply."),
            },
            Err(err) => ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: format!("Node RPC at {rpc_addr} did not answer GetNetworkTelemetry: {err}"),
            },
        };
    }

    let candidate = select_bind_addr(9501);
    match DatagramEndpoint::bind(candidate, 0, Duration::from_millis(1)) {
        Ok(ep) => {
            let bound = ep.local_addr();
            let stack = if bound.is_ipv6() {
                "dual-stack IPv6/IPv4"
            } else {
                "IPv4"
            };
            ReadinessCheck {
                label: LABEL,
                ok: true,
                detail: format!("Node stopped; {stack} UDP bind probe ready on {bound}."),
            }
        }
        Err(err) => ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: format!("Node stopped and UDP bind probe failed: {err}"),
        },
    }
}

fn check_system_clock(now_unix: u64, network: NetworkProfile, node_dir: &Path) -> ReadinessCheck {
    check_system_clock_with_reference(now_unix, None, network, node_dir)
}

fn check_system_clock_with_reference(
    now_unix: u64,
    reference_unix: Option<u64>,
    network: NetworkProfile,
    node_dir: &Path,
) -> ReadinessCheck {
    const LABEL: &str = "System UTC clock";
    if now_unix < MIN_SANE_UTC_UNIX_2026 {
        return ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: format!(
                "System UTC clock ({now_unix}s) is behind 2026-01-01; synchronize system time via NTP."
            ),
        };
    }
    if now_unix > MAX_SANE_UTC_UNIX_9999 {
        return ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: format!(
                "System UTC clock ({now_unix}s) is unrealistically far in the future; synchronize system time via NTP."
            ),
        };
    }
    if let Some(ref_unix) = reference_unix
        && let Err(skew) = check_clock_skew_secs(now_unix, ref_unix)
    {
        let dir = if now_unix > ref_unix {
            "ahead of"
        } else {
            "behind"
        };
        return ReadinessCheck {
            label: LABEL,
            ok: false,
            detail: format!(
                "System UTC clock is {skew}s {dir} reference UTC (exceeds ±{MAX_CLOCK_SKEW_SECS}s consensus tolerance); synchronize via NTP."
            ),
        };
    }
    match VerifiableGenesisBeacon::evaluate_genesis_standby(now_unix, None, None) {
        GenesisStandbyStatus::StandbyCountdown {
            seconds_remaining, ..
        } => {
            let days = seconds_remaining / 86_400;
            let hours = (seconds_remaining % 86_400) / 3_600;
            let mins = (seconds_remaining % 3_600) / 60;
            ReadinessCheck {
                label: LABEL,
                ok: true,
                detail: format!(
                    "UTC clock sane (Unix {now_unix}); Mainnet Genesis countdown {days}d {hours}h {mins}m until {MAINNET_GENESIS_ISO8601}."
                ),
            }
        }
        GenesisStandbyStatus::AwaitingPublicBeacon { .. }
        | GenesisStandbyStatus::ReadyToLaunch(_) => {
            let detail = if network == NetworkProfile::Mainnet {
                if node_dir.join("genesis_headers.bin").is_file() {
                    format!(
                        "UTC clock sane (Unix {now_unix}); Mainnet Genesis active (genesis_headers.bin present)."
                    )
                } else {
                    format!(
                        "UTC clock sane (Unix {now_unix}); Mainnet Genesis window open since {MAINNET_GENESIS_ISO8601} (awaiting Bitcoin header beacon)."
                    )
                }
            } else {
                format!(
                    "UTC clock sane (Unix {now_unix}); Genesis window active (target {MAINNET_GENESIS_ISO8601})."
                )
            };
            ReadinessCheck {
                label: LABEL,
                ok: true,
                detail,
            }
        }
    }
}

fn read_exact_or_eof(reader: &mut impl Read, mut dst: &mut [u8]) -> io::Result<usize> {
    let total = dst.len();
    while !dst.is_empty() {
        match reader.read(dst) {
            Ok(0) => return Ok(total - dst.len()),
            Ok(n) => dst = &mut dst[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

#[cfg(test)]
fn check_wal_health(wal_path: &Path, node_running: bool) -> ReadinessCheck {
    check_wal_health_with_rpc(wal_path, node_running, None)
}

/// Streams and cryptographically verifies an offline `XCRWAL02` file from byte 0 in O(1) RAM by
/// delegating strictly to [`xcr_wal_store::verify_wal_file_streaming`] (symlink refusal, header,
/// framing, MAC checksum, sequence monotonicity, and record decoding).
fn verify_wal_file_offline_streaming(wal_path: &Path) -> Result<(u64, u64), String> {
    xcr_wal_store::verify_wal_file_streaming(wal_path)
        .map(|summary| (summary.verified_records, summary.valid_end_offset))
        .map_err(|err| {
            format!(
                "credit.wal verification failed ({err}); run `xcr-console repair-wal` or restore from backup."
            )
        })
}

fn check_wal_health_with_rpc(
    wal_path: &Path,
    node_running: bool,
    live_rpc: Option<SocketAddr>,
) -> ReadinessCheck {
    const LABEL: &str = "Ledger WAL health";
    match std::fs::symlink_metadata(wal_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: "credit.wal is a symlink or non-regular file (refusing to read)."
                    .to_owned(),
            };
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return ReadinessCheck {
                label: LABEL,
                ok: true,
                detail: "No credit.wal yet (fresh data folder; created on first node start)."
                    .to_owned(),
            };
        }
        Err(err) => {
            return ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: format!("Could not inspect credit.wal: {err}"),
            };
        }
    }

    // While a node is live, avoid linearly decoding the entire growing `credit.wal` from byte 0
    // (which causes mid-write tail false alarms and multi-minute stalls at large WAL sizes):
    // verify the header + non-zero size in O(1) via no-follow open and query live RPC telemetry.
    if node_running {
        let file = match crate::lifecycle::open_log_read_nofollow(wal_path) {
            Ok(f) => f,
            Err(err) => {
                return ReadinessCheck {
                    label: LABEL,
                    ok: false,
                    detail: format!("Could not safely open credit.wal: {err}"),
                };
            }
        };
        let file_len = match file.metadata() {
            Ok(m) => m.len(),
            Err(err) => {
                return ReadinessCheck {
                    label: LABEL,
                    ok: false,
                    detail: format!("Could not stat credit.wal: {err}"),
                };
            }
        };
        if file_len < WAL_MAGIC.len() as u64 {
            return ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: format!(
                    "credit.wal is truncated ({file_len} bytes < 8-byte XCRWAL02 header)."
                ),
            };
        }
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut magic = [0u8; 8];
        if read_exact_or_eof(&mut reader, &mut magic).ok() != Some(8) || magic != WAL_MAGIC {
            return ReadinessCheck {
                label: LABEL,
                ok: false,
                detail: "credit.wal has an invalid XCRWAL02 header magic.".to_owned(),
            };
        }
        if let Some(rpc_addr) = live_rpc
            && let Ok(NodeRpcResponse::NetworkTelemetry {
                epoch,
                finalized_tx_count,
                ..
            }) = rpc_call(
                rpc_addr,
                &NodeRpcRequest::GetNetworkTelemetry,
                Duration::from_millis(600),
            )
        {
            return ReadinessCheck {
                label: LABEL,
                ok: true,
                detail: format!(
                    "Live node active (epoch {}, {finalized_tx_count} finalized txs); credit.wal header verified ({file_len} bytes; full scan skipped while running).",
                    epoch.0
                ),
            };
        }
        return ReadinessCheck {
            label: LABEL,
            ok: true,
            detail: format!(
                "Node is running; credit.wal header verified ({file_len} bytes; stop node for full frame-by-frame scan)."
            ),
        };
    }

    match verify_wal_file_offline_streaming(wal_path) {
        Ok((verified_records, file_len)) => ReadinessCheck {
            label: LABEL,
            ok: true,
            detail: format!("credit.wal verified ({verified_records} records, {file_len} bytes)."),
        },
        Err(detail) => ReadinessCheck {
            label: LABEL,
            ok: false,
            detail,
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::fs;

    use super::*;
    use crate::layout::TempLayout;
    use xcr_node::{NodeAmount, NodeEpochId};
    use xcr_wal_store::{PersistentLedger, WalRecord};

    #[test]
    fn check_readiness_passes_on_prepared_testnet_and_formats_plain_output() {
        let tmp = TempLayout::new("readiness-ok");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();
        layout.set_network_name("testnet").unwrap();

        let policy = xcr_node::SignedRewardPolicy::sign(
            &[0x33; 32],
            1,
            vec![xcr_node::RewardTargetSpec::handle("@alice.xcr", 1).unwrap()],
        )
        .unwrap();
        xcr_node::save_reward_policy_to_dir(&layout.node_dir(), &policy).unwrap();

        // Create a real verified WAL with 1 record:
        {
            let mut ledger = PersistentLedger::open(layout.node_dir().join("credit.wal")).unwrap();
            ledger
                .append(WalRecord::RecordEpochSettlement {
                    epoch: NodeEpochId(0),
                    minted_emission: NodeAmount::from_credits(100).unwrap(),
                    worker_fees: NodeAmount::ZERO,
                    burned_fees: NodeAmount::ZERO,
                    payouts: Vec::new(),
                })
                .unwrap();
        }

        let report = check_readiness(layout);
        assert_eq!(report.network, "testnet");
        assert_eq!(report.checks.len(), 6);
        assert!(
            report.all_ready,
            "expected all testnet checks ready, got:\n{}",
            report.format_plain()
        );
        let formatted = report.format_plain();
        assert!(formatted.contains("Credits Node Readiness (testnet) — READY"));
        assert!(formatted.contains("[OK]   Directory permissions:"));
        assert!(formatted.contains("[OK]   Reward routing: Rewards go to @alice.xcr"));
        assert!(formatted.contains("[OK]   Ledger WAL health: credit.wal verified (1 records"));
    }

    #[test]
    fn check_readiness_flags_mainnet_unrouted_rewards_bad_clock_and_damaged_wal() {
        let tmp = TempLayout::new("readiness-warn");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();
        layout.set_network_name("mainnet").unwrap();

        // Corrupt `credit.wal`:
        fs::write(layout.node_dir().join("credit.wal"), b"NOT_A_VALID_WAL!").unwrap();

        // Pre-2026 clock (`1_700_000_000` = Nov 2023):
        let report = check_readiness_at(layout, 1_700_000_000);
        assert!(!report.all_ready);
        assert_eq!(report.network, "mainnet");

        let by_label = |label: &str| {
            report
                .checks
                .iter()
                .find(|c| c.label == label)
                .expect("named check exists")
        };
        assert!(by_label("Directory permissions").ok);
        assert!(!by_label("Reward routing").ok);
        assert!(by_label("Reward routing").detail.contains("node.wallet"));
        assert!(!by_label("System UTC clock").ok);
        assert!(!by_label("Ledger WAL health").ok);

        let plain = report.format_plain();
        assert!(plain.contains("ACTION NEEDED"));
        assert!(plain.contains("[WARN] Reward routing:"));
        assert!(plain.contains("[WARN] System UTC clock:"));
        assert!(plain.contains("[WARN] Ledger WAL health:"));
    }

    #[test]
    fn check_wal_health_skips_full_scan_while_node_is_running_and_uses_live_rpc() {
        use std::io::Write as _;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use xcr_p2p::ChannelTag;
        use xcr_primitives::{Address, Amount, EpochId, Hash32};

        let tmp = TempLayout::new("readiness-live-wal");
        tmp.layout.ensure_dirs().unwrap();
        let wal_path = tmp.layout.node_dir().join("credit.wal");

        // Write a real WAL with 1 record, then append an incomplete mid-write trailing fragment:
        {
            let mut ledger = PersistentLedger::open(&wal_path).unwrap();
            ledger
                .append(WalRecord::RecordEpochSettlement {
                    epoch: NodeEpochId(0),
                    minted_emission: NodeAmount::from_credits(50).unwrap(),
                    worker_fees: NodeAmount::ZERO,
                    burned_fees: NodeAmount::ZERO,
                    payouts: Vec::new(),
                })
                .unwrap();
        }
        {
            let mut f = fs::OpenOptions::new().append(true).open(&wal_path).unwrap();
            // Simulate an in-flight mid-write tail that would trip a linear offline scan:
            f.write_all(b"\xFF\xEE\xDD\xCC\xBB\xAA\x99").unwrap();
        }

        // Offline scan catches the torn trailing frame:
        let offline = check_wal_health(&wal_path, false);
        assert!(
            !offline.ok,
            "offline scan must catch torn tail: {offline:?}"
        );

        // Live node scan verifies the 8-byte header in O(1) without failing on mid-write tail:
        let live_header_only = check_wal_health(&wal_path, true);
        assert!(
            live_header_only.ok,
            "live check must skip full scan and succeed: {live_header_only:?}"
        );
        assert!(live_header_only.detail.contains("header verified"));

        // Live node scan with responsive local RPC includes live telemetry epoch/txs:
        let mut server =
            DatagramEndpoint::bind_loopback(0x77a2_0001, Duration::from_millis(40)).unwrap();
        let rpc_addr = server.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = server.recv_packet() else {
                    continue;
                };
                if pkt.frame.channel != ChannelTag::ClientRpcRequest {
                    continue;
                }
                if let Some(NodeRpcRequest::GetNetworkTelemetry) =
                    NodeRpcRequest::decode(&pkt.frame.payload)
                {
                    let reply = NodeRpcResponse::NetworkTelemetry {
                        epoch: EpochId(7),
                        circulating_supply: Amount::ZERO,
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 123,
                        state_root: Hash32::ZERO,
                        validator_address: Address::from_bytes([0u8; 32]),
                        connected_peers: 3,
                        active_miners: 2,
                        peers_seen_24h: 3,
                    };
                    let _ =
                        server.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &reply.encode());
                }
            }
        });

        let live_rpc_check = check_wal_health_with_rpc(&wal_path, true, Some(rpc_addr));
        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();

        assert!(live_rpc_check.ok, "got {live_rpc_check:?}");
        assert!(
            live_rpc_check.detail.contains("epoch 7")
                && live_rpc_check.detail.contains("123 finalized txs"),
            "expected live RPC telemetry in detail, got: {}",
            live_rpc_check.detail
        );

        // Even while running, an invalid header magic is still flagged immediately:
        let bad_wal = tmp.layout.node_dir().join("bad.wal");
        fs::write(&bad_wal, b"NOTMAGIC12345678").unwrap();
        let bad_live = check_wal_health(&bad_wal, true);
        assert!(!bad_live.ok);
    }

    #[test]
    fn clock_skew_and_readiness_at_respect_both_directions_and_2027_cutover() {
        let ref_unix = xcr_consensus::MAINNET_GENESIS_UNIX - 3_600;
        assert_eq!(check_clock_skew_secs(ref_unix, ref_unix), Ok(()));
        assert_eq!(check_clock_skew_secs(ref_unix - 5, ref_unix), Ok(()));
        assert_eq!(check_clock_skew_secs(ref_unix + 5, ref_unix), Ok(()));
        assert_eq!(check_clock_skew_secs(ref_unix - 6, ref_unix), Err(6));
        assert_eq!(check_clock_skew_secs(ref_unix + 6, ref_unix), Err(6));

        let tmp = TempLayout::new("readiness-clock-skew");
        let node_dir = tmp.layout.node_dir();
        let ahead = check_system_clock_with_reference(
            ref_unix + 12,
            Some(ref_unix),
            NetworkProfile::TestnetBeta,
            &node_dir,
        );
        assert!(!ahead.ok);
        assert!(ahead.detail.contains("ahead of"));
        let behind = check_system_clock_with_reference(
            ref_unix - 12,
            Some(ref_unix),
            NetworkProfile::TestnetBeta,
            &node_dir,
        );
        assert!(!behind.ok);
        assert!(behind.detail.contains("behind"));

        // `check_readiness_at` MUST evaluate `network_name_at(now_unix)` deterministically across
        // 2027-01-01T00:00:00Z instead of reading wall clock:
        let pre = check_readiness_at(&tmp.layout, xcr_consensus::MAINNET_GENESIS_UNIX - 1);
        let at = check_readiness_at(&tmp.layout, xcr_consensus::MAINNET_GENESIS_UNIX);
        assert_eq!(pre.network, "testnet");
        assert_eq!(at.network, "mainnet");
    }

    #[test]
    fn system_clock_readiness_supports_year_2127_and_year_3027_and_rejects_corrupt_overflow() {
        let tmp = TempLayout::new("readiness-millennium-clock");
        let node_dir = tmp.layout.node_dir();

        // Year 2127 (100 years post-Genesis) & Year 3027 (1,000 years post-Genesis,
        // `EpochId(525_600_000)`, Unix `33_355_766_400`) MUST pass UTC clock sanity on Mainnet:
        let year_2127_unix: u64 = 4_954_435_200;
        let year_3027_unix: u64 = 33_355_766_400;

        for (label, ts) in [
            ("Year 2127", year_2127_unix),
            ("Year 3027", year_3027_unix),
            ("Year 9999 ceiling", MAX_SANE_UTC_UNIX_9999),
        ] {
            let ck =
                check_system_clock_with_reference(ts, Some(ts), NetworkProfile::Mainnet, &node_dir);
            assert!(ck.ok, "{label} ({ts}) must pass clock check: {ck:?}");
            assert!(
                ck.detail.contains(&ts.to_string()),
                "detail must format {ts}: {}",
                ck.detail
            );
        }

        let report_3027 = check_readiness_at(&tmp.layout, year_3027_unix);
        assert_eq!(report_3027.network, "mainnet");
        let clock_3027 = report_3027
            .checks
            .iter()
            .find(|c| c.label == "System UTC clock")
            .expect("clock check present");
        assert!(
            clock_3027.ok,
            "Year 3027 readiness clock failed: {clock_3027:?}"
        );

        // Corrupted far-future clocks beyond Year 9999 (`MAX_SANE_UTC_UNIX_9999 + 1`, `u64::MAX`)
        // MUST still fail closed:
        for bad_ts in [MAX_SANE_UTC_UNIX_9999 + 1, u64::MAX] {
            let bad =
                check_system_clock_with_reference(bad_ts, None, NetworkProfile::Mainnet, &node_dir);
            assert!(!bad.ok, "corrupt clock {bad_ts} must fail closed");
            assert!(bad.detail.contains("unrealistically far in the future"));
        }
    }

    #[test]
    fn check_wal_health_rejects_non_regular_files_and_symlinks() {
        let tmp = TempLayout::new("readiness-wal-symlink");
        tmp.layout.ensure_dirs().unwrap();
        let wal_path = tmp.layout.node_dir().join("credit.wal");

        fs::create_dir(&wal_path).unwrap();
        let dir_check = check_wal_health(&wal_path, false);
        assert!(!dir_check.ok);
        assert!(dir_check.detail.contains("symlink or non-regular"));
        fs::remove_dir(&wal_path).unwrap();

        let real_wal = tmp.layout.root.join("other.wal");
        {
            let mut ledger = PersistentLedger::open(&real_wal).unwrap();
            ledger
                .append(WalRecord::RecordEpochSettlement {
                    epoch: NodeEpochId(0),
                    minted_emission: NodeAmount::from_credits(10).unwrap(),
                    worker_fees: NodeAmount::ZERO,
                    burned_fees: NodeAmount::ZERO,
                    payouts: Vec::new(),
                })
                .unwrap();
        }
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&real_wal, &wal_path).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&real_wal, &wal_path).is_ok();
        #[cfg(not(any(unix, windows)))]
        let linked = false;

        if linked {
            let link_offline = check_wal_health(&wal_path, false);
            assert!(!link_offline.ok);
            let link_live = check_wal_health(&wal_path, true);
            assert!(!link_live.ok);
        }
    }

    #[test]
    fn check_directory_permissions_enforces_owner_only_on_wallets_state_tree() {
        let tmp = TempLayout::new("readiness-wallets-state-perms");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();
        let node_dir = layout.node_dir();

        // 1. Properly restricted owner-only `wallets/state/<slug>` and secret file pass:
        let state_root = layout.wallets_dir().join("state");
        let alice_state = state_root.join("alice");
        xcr_secrets::ensure_owner_only_dir(&state_root).unwrap();
        xcr_secrets::ensure_owner_only_dir(&alice_state).unwrap();
        let secret_file = alice_state.join("swap_secrets.dat");
        xcr_secrets::write_owner_only_file(&secret_file, b"secret").unwrap();
        let ok_check = check_directory_permissions(layout, &node_dir);
        assert!(
            ok_check.ok,
            "owner-only wallets/state must pass: {ok_check:?}"
        );

        // 2. A non-owner-only file inside `wallets/state/<slug>` MUST fail readiness (`HI-34`):
        let exposed = alice_state.join("exposed_offline.dat");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::write(&exposed, b"exposed").unwrap();
            fs::set_permissions(&exposed, fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(windows)]
        {
            // Create outside the protected `layout.root` tree and move in so the file retains its
            // default inherited multi-user temp DACL (not owner-only).
            let outside = std::env::temp_dir().join(format!(
                "xcr_readiness_exposed_{}_{:?}.dat",
                std::process::id(),
                std::thread::current().id()
            ));
            fs::write(&outside, b"exposed").unwrap();
            fs::rename(&outside, &exposed).unwrap();
        }
        if !xcr_secrets::is_owner_only(&exposed) {
            let fail_file = check_directory_permissions(layout, &node_dir);
            assert!(
                !fail_file.ok,
                "exposed file inside wallets/state/<slug> must fail readiness: {fail_file:?}"
            );
            assert!(fail_file.detail.contains("readable by other local users"));
        }
        let _ = fs::remove_file(&exposed);

        // 3. A non-owner-only `wallets/state/<slug>` directory itself MUST fail readiness (`HI-34`):
        let bad_slug_dir = state_root.join("bob");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::create_dir_all(&bad_slug_dir).unwrap();
            fs::set_permissions(&bad_slug_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(windows)]
        {
            let outside_dir = std::env::temp_dir().join(format!(
                "xcr_readiness_exposed_dir_{}_{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&outside_dir);
            fs::create_dir_all(&outside_dir).unwrap();
            fs::rename(&outside_dir, &bad_slug_dir).unwrap();
        }
        if !xcr_secrets::is_owner_only(&bad_slug_dir) {
            let fail_dir = check_directory_permissions(layout, &node_dir);
            assert!(
                !fail_dir.ok,
                "exposed wallets/state/<slug> dir must fail readiness: {fail_dir:?}"
            );
            assert!(fail_dir.detail.contains("readable by other local users"));
        }
    }

    #[test]
    fn rc1_l1_check_owner_only_tree_fails_closed_when_entry_budget_exceeded() {
        let tmp = TempLayout::new("readiness-rc1-l1-budget");
        let layout = &tmp.layout;
        layout.ensure_dirs().unwrap();

        let state_root = layout.wallets_dir().join("state");
        let alice_state = state_root.join("alice");
        xcr_secrets::ensure_owner_only_dir(&state_root).unwrap();
        xcr_secrets::ensure_owner_only_dir(&alice_state).unwrap();
        xcr_secrets::write_owner_only_file(&alice_state.join("a.dat"), b"1").unwrap();
        xcr_secrets::write_owner_only_file(&alice_state.join("b.dat"), b"2").unwrap();

        // 3 total entries (`alice`, `a.dat`, `b.dat`) fit within budget = 3:
        let mut exact_budget = 3;
        assert_eq!(
            check_owner_only_tree_with_budget(&state_root, 4, &mut exact_budget),
            None
        );
        assert_eq!(exact_budget, 0);

        // Adding a 4th entry exceeds budget = 3 and MUST fail closed cleanly:
        xcr_secrets::write_owner_only_file(&alice_state.join("c.dat"), b"3").unwrap();
        let mut tight_budget = 3;
        let err = check_owner_only_tree_with_budget(&state_root, 4, &mut tight_budget)
            .expect("exceeding entry budget must fail closed");
        assert!(err.contains("entry count bound"), "err={err}");

        // Default production budget (`MAX_OWNER_ONLY_TREE_ENTRIES = 4_096`) passes:
        assert_eq!(MAX_OWNER_ONLY_TREE_ENTRIES, 4_096);
        assert_eq!(check_owner_only_tree(&state_root, 4), None);
    }
}
