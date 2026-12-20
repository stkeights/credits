// SPDX-License-Identifier: Apache-2.0
//! Top-level CLI argument routing (`--wallet`, `--miner`, `--no-rain`, `start`, `stop`, `status`,
//! `run`, `network`, `address`, `balance`, `history`, `verify-backup`, `mine-to`, `reward-split`,
//! `sweep-node-wallet`, `profiles`, `profile`, `rotate-pq`, `escape-rotate`, `guardian-stateless`,
//! `light-sync`, `stealth-v4`, `reannounce-stealth`, `birthday`, and all
//! `xcr-headless-node`-compatible server/self-update hooks including `peer --stay-on-testnet`).

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use xcr_console_node::{Layout, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX};
use xcr_console_ui::{AppTab, CutoverStatus};
use xcr_console_wallet::{self as wallet_ops, MobileLightClient, ReceiveInfo, SignatureScheme};
use xcr_types::Hash32;

use crate::state::{
    TuiOptions, current_unix_secs, run_tui_with_options, sanitize_untrusted_multiline,
    sanitize_untrusted_text,
};

/// Upper bound (`64 KiB`) on raw hex-decoded payloads accepted by `reannounce-stealth`.
const MAX_REANNOUNCE_PAYLOAD_BYTES: usize = 64 * 1024;

fn usage_text() -> String {
    format!(
        "\
Usage: xcr-console [command | flag]

Interactive TUI (always-live, [Tab] switches Wallet <-> Miner & Node):
  (none), --wallet    Open on the Wallet tab
  --miner, --node     Open on the Miner & Node tab
  --no-rain           Disable ambient rain animation (also auto-enabled over SSH)

Desktop & CLI commands:
  start               Start the background miner/node and return
  stop                Stop the background miner/node
  status              Print \"running pid=N\" or \"stopped\"
  run                 Run the miner/node in the foreground (used by start)
  network [mode]      Show or switch network (auto | testnet-pinned | testnet | mainnet | devnet | --stay-on-testnet)
  address             Print @handle.xcr, compact xcrsid1_... stealth ID, and payable address
  balance             Scan/auto-claim incoming stealth outputs & print wallet balance
  history [limit]     Print recent encrypted wallet activity, segmented stats & stealth memos
  verify-backup [-]   Verify 24 recovery words or RS(44,36) plate in RAM (zero disk writes)
  mine-to <@handle>   Configure zero-secret watch-only mining to @handle.xcr
  reward-split <csv>  Owner-sign node reward split (e.g. @alice.xcr=50,@bob.xcr=50)
  sweep-node-wallet   Sweep available node.wallet mining balance into your active wallet
  profiles            List wallet profiles on this machine
  profile use <name>  Switch active wallet profile (e.g. default or @sam.xcr)
  profile new [@name] Create & switch to a new handle-first wallet profile
  export-watch-key    Export xcrwatch1:... watch-only descriptor for cold-treasury auditing
  import-watch-key <profile> [uri|-]  Import xcrwatch1:... into a zero-seed .wallet.watch profile
  watch-audit [--csv <path>]  Audit watched Account + Stealth treasury & decrypted memos
  pair-receive [@h]   Pair this computer from an existing wallet via ML-KEM-768 6-word code
  pair-approve <uri>  Approve a new computer's xcrpair1:... request after checking 6 words
  batch-pay <csv>     Pay 1..=8 recipients under 1 hybrid signature (@a.xcr=2.5,@b.xcr=1.0)
  stealth-pay <to> <amt>  Spend a StealthUtxo directly to stealth in 1 RTT (no public Account)
  cancel-nonce        Clear/advance a stuck fast-path nonce lock
  readiness           Run Launch-Night pre-flight check (UDP, clock, pay_to, WAL, authority)

Post-Lattice Security, Guardian & 1,000-Year Sync commands:
  rotate-pq [--target <profile>]      Rotate active account to FIPS 205 SLH-DSA-256s (0x07)
  escape-rotate [--register|--register-escape-only|--scheme <slh-dsa-256s|hybrid>|--target <profile>]
                                      Register FORS-SHAKE256 escape key or rotate via escape key
  guardian-stateless [status|register|rotate]
                                      Inspect or register/rotate Stateless SLH-DSA-256s Guardian
  light-sync [--from <ep>] [--to <ep>] [--committee-root <64-hex>]
                                      Verify O(1) Suite 0x04 recursive STARK light-client sync
  stealth-v4                          Print Year-80+ V4 stealth address (ML-KEM-1024+SLH-DSA-256s)
  reannounce-stealth <out_hex> [memo_hex]
                                      Re-announce a V3 stealth output and confirm AckStealthAnnounce
  birthday [show | set <ep> [note_idx]]
                                      Inspect or set wallet birthday epoch for fast recovery scans

Headless server, P2P Canary self-update & maintenance commands:
  peer [flags]        Join a network as a full server node (--testnet, --stay-on-testnet, --mainnet, --bind, --data-dir, ...)
  daemon [flags]      Run a single-node development network
  genesis-status      Show {MAINNET_GENESIS_ISO8601} Fair-Launch Genesis Gate status
  compact-wal         Rewrite a node's WAL as one verified checkpoint (--data-dir <dir>)
  repair-wal          Cut a mid-file damaged WAL at the damage (--data-dir <dir>)
  self-check          Verify this binary can execute & pass cryptographic self-checks
  release-suite       Recompute pinned wire messages, WAL records, fee splits & refusals
  version, --version  Print build version"
    )
}

/// Parses interactive TUI launch flags (`--wallet`, `--miner` / `--node`, `--no-rain`),
/// returning `Some((tab, no_rain))` or `None` if arguments belong to another command or conflict.
pub(crate) fn parse_tui_launch_args(args: &[&str]) -> Option<(AppTab, bool)> {
    let mut tab: Option<AppTab> = None;
    let mut no_rain = false;
    for &arg in args {
        match arg {
            "--wallet" => {
                if tab.is_some_and(|t| t != AppTab::Wallet) {
                    return None;
                }
                tab = Some(AppTab::Wallet);
            }
            "--miner" | "--node" => {
                if tab.is_some_and(|t| t != AppTab::Node) {
                    return None;
                }
                tab = Some(AppTab::Node);
            }
            "--no-rain" => {
                no_rain = true;
            }
            _ => return None,
        }
    }
    Some((tab.unwrap_or(AppTab::Wallet), no_rain))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetworkCliAction {
    Show,
    SetAuto,
    PinTestnet,
    SetExplicit(&'static str),
}

pub(crate) fn parse_network_args(args: &[&str]) -> Result<NetworkCliAction, ()> {
    match args {
        [] | ["status"] => Ok(NetworkCliAction::Show),
        ["auto"] => Ok(NetworkCliAction::SetAuto),
        ["testnet-pinned"]
        | ["testnet-only"]
        | ["--stay-on-testnet"]
        | ["testnet", "--stay-on-testnet"]
        | ["--stay-on-testnet", "testnet"] => Ok(NetworkCliAction::PinTestnet),
        ["testnet"] => Ok(NetworkCliAction::SetExplicit("testnet")),
        ["mainnet"] => Ok(NetworkCliAction::SetExplicit("mainnet")),
        ["devnet"] => Ok(NetworkCliAction::SetExplicit("devnet")),
        _ => Err(()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RotatePqCliOpts {
    pub(crate) target_profile: Option<String>,
}

pub(crate) fn parse_rotate_pq_args(args: &[&str]) -> Result<RotatePqCliOpts, ()> {
    match args {
        [] => Ok(RotatePqCliOpts {
            target_profile: None,
        }),
        ["--target", prof] if !prof.trim().is_empty() => Ok(RotatePqCliOpts {
            target_profile: Some((*prof).to_owned()),
        }),
        [single] => match single.strip_prefix("--target=") {
            Some(prof) if !prof.trim().is_empty() => Ok(RotatePqCliOpts {
                target_profile: Some(prof.to_owned()),
            }),
            _ => Err(()),
        },
        _ => Err(()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EscapeRotateCliAction {
    Register {
        escape_signed_only: bool,
    },
    Rotate {
        scheme: SignatureScheme,
        target_profile: Option<String>,
    },
}

fn parse_scheme_flag(raw: &str) -> Option<SignatureScheme> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "slh-dsa-256s" | "slh-dsa" | "slh" | "0x07" => Some(SignatureScheme::SlhDsa256s),
        "hybrid" | "hybrid65" | "ml-dsa-65" => Some(SignatureScheme::HybridSchnorr25519MlDsa65),
        _ => None,
    }
}

pub(crate) fn parse_escape_rotate_args(args: &[&str]) -> Result<EscapeRotateCliAction, ()> {
    let mut register = false;
    let mut escape_only = false;
    let mut scheme: Option<SignatureScheme> = None;
    let mut target_profile: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            "--register" | "register" => {
                register = true;
                i += 1;
            }
            "--register-escape-only" => {
                register = true;
                escape_only = true;
                i += 1;
            }
            "--escape-only" => {
                escape_only = true;
                i += 1;
            }
            "--scheme" if i + 1 < args.len() => {
                let parsed = parse_scheme_flag(args[i + 1]).ok_or(())?;
                scheme = Some(parsed);
                i += 2;
            }
            arg if arg.starts_with("--scheme=") => {
                let val = arg.trim_start_matches("--scheme=");
                let parsed = parse_scheme_flag(val).ok_or(())?;
                scheme = Some(parsed);
                i += 1;
            }
            "--target" if i + 1 < args.len() && !args[i + 1].trim().is_empty() => {
                target_profile = Some(args[i + 1].to_owned());
                i += 2;
            }
            arg if arg.starts_with("--target=") => {
                let val = arg.trim_start_matches("--target=");
                if val.trim().is_empty() {
                    return Err(());
                }
                target_profile = Some(val.to_owned());
                i += 1;
            }
            _ => return Err(()),
        }
    }

    if register {
        if scheme.is_some() || target_profile.is_some() {
            return Err(());
        }
        return Ok(EscapeRotateCliAction::Register {
            escape_signed_only: escape_only,
        });
    }
    if escape_only {
        return Err(());
    }
    Ok(EscapeRotateCliAction::Rotate {
        scheme: scheme.unwrap_or(SignatureScheme::SlhDsa256s),
        target_profile,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GuardianCliAction {
    Status,
    RegisterOrRotate,
}

pub(crate) fn parse_guardian_stateless_args(args: &[&str]) -> Result<GuardianCliAction, ()> {
    match args {
        [] | ["register"] | ["rotate"] | ["rotate-stateless"] => {
            Ok(GuardianCliAction::RegisterOrRotate)
        }
        ["status"] | ["--status"] => Ok(GuardianCliAction::Status),
        _ => Err(()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LightSyncCliOpts {
    pub(crate) from_epoch: u64,
    pub(crate) to_epoch: Option<u64>,
    pub(crate) committee_root_hex: Option<String>,
}

pub(crate) fn parse_light_sync_args(args: &[&str]) -> Result<LightSyncCliOpts, ()> {
    let mut from_epoch = 0u64;
    let mut to_epoch: Option<u64> = None;
    let mut committee_root_hex: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            "--from" if i + 1 < args.len() => {
                from_epoch = args[i + 1].parse::<u64>().map_err(|_| ())?;
                i += 2;
            }
            arg if arg.starts_with("--from=") => {
                from_epoch = arg
                    .trim_start_matches("--from=")
                    .parse::<u64>()
                    .map_err(|_| ())?;
                i += 1;
            }
            "--to" if i + 1 < args.len() => {
                to_epoch = Some(args[i + 1].parse::<u64>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--to=") => {
                to_epoch = Some(
                    arg.trim_start_matches("--to=")
                        .parse::<u64>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--committee-root" if i + 1 < args.len() => {
                let raw = args[i + 1].trim();
                let decoded = decode_hex_bytes(raw, 32).ok_or(())?;
                if decoded.len() != 32 || decoded.iter().all(|&b| b == 0) {
                    return Err(());
                }
                committee_root_hex = Some(raw.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--committee-root=") => {
                let raw = arg.trim_start_matches("--committee-root=").trim();
                let decoded = decode_hex_bytes(raw, 32).ok_or(())?;
                if decoded.len() != 32 || decoded.iter().all(|&b| b == 0) {
                    return Err(());
                }
                committee_root_hex = Some(raw.to_owned());
                i += 1;
            }
            _ => return Err(()),
        }
    }
    if let Some(to_ep) = to_epoch
        && to_ep < from_epoch
    {
        return Err(());
    }
    Ok(LightSyncCliOpts {
        from_epoch,
        to_epoch,
        committee_root_hex,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReannounceStealthCliArgs {
    pub(crate) output_bytes: Vec<u8>,
    pub(crate) encrypted_memo: Vec<u8>,
}

pub(crate) fn decode_hex_bytes(raw: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or_else(|| raw.trim());
    if !trimmed.len().is_multiple_of(2) {
        return None;
    }
    let byte_len = trimmed.len() / 2;
    if byte_len > max_bytes {
        return None;
    }
    let mut out = Vec::with_capacity(byte_len);
    let bytes = trimmed.as_bytes();
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn parse_reannounce_stealth_args(args: &[&str]) -> Result<ReannounceStealthCliArgs, ()> {
    let mut output_hex: Option<&str> = None;
    let mut memo_hex: Option<&str> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i] {
            "--output-hex" if i + 1 < args.len() => {
                output_hex = Some(args[i + 1]);
                i += 2;
            }
            arg if arg.starts_with("--output-hex=") => {
                output_hex = Some(arg.trim_start_matches("--output-hex="));
                i += 1;
            }
            "--memo-hex" if i + 1 < args.len() => {
                memo_hex = Some(args[i + 1]);
                i += 2;
            }
            arg if arg.starts_with("--memo-hex=") => {
                memo_hex = Some(arg.trim_start_matches("--memo-hex="));
                i += 1;
            }
            pos if !pos.starts_with('-') => {
                if output_hex.is_none() {
                    output_hex = Some(pos);
                } else if memo_hex.is_none() {
                    memo_hex = Some(pos);
                } else {
                    return Err(());
                }
                i += 1;
            }
            _ => return Err(()),
        }
    }

    let raw_out = output_hex.ok_or(())?;
    let output_bytes = decode_hex_bytes(raw_out, MAX_REANNOUNCE_PAYLOAD_BYTES).ok_or(())?;
    if output_bytes.is_empty() {
        return Err(());
    }
    let encrypted_memo = match memo_hex {
        Some(raw_memo) if !raw_memo.trim().is_empty() => {
            decode_hex_bytes(raw_memo, MAX_REANNOUNCE_PAYLOAD_BYTES).ok_or(())?
        }
        _ => Vec::new(),
    };
    Ok(ReannounceStealthCliArgs {
        output_bytes,
        encrypted_memo,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BirthdayCliAction {
    Show,
    Set {
        birthday_epoch: u64,
        start_note_index: u64,
    },
}

pub(crate) fn parse_birthday_args(args: &[&str]) -> Result<BirthdayCliAction, ()> {
    match args {
        [] | ["show"] => Ok(BirthdayCliAction::Show),
        ["set", ep] => Ok(BirthdayCliAction::Set {
            birthday_epoch: ep.parse::<u64>().map_err(|_| ())?,
            start_note_index: 0,
        }),
        ["set", ep, idx] => Ok(BirthdayCliAction::Set {
            birthday_epoch: ep.parse::<u64>().map_err(|_| ())?,
            start_note_index: idx.parse::<u64>().map_err(|_| ())?,
        }),
        _ => Err(()),
    }
}

/// Unified entrypoint for `xcr-console`.
pub fn console_main() -> ExitCode {
    let _ = xcr_console_sys::install_graceful_shutdown_handlers();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = raw_args.first()
        && let Some(code) = xcr_console_node::try_dispatch(first, &raw_args[1..])
    {
        return code;
    }

    let arg_refs: Vec<&str> = raw_args.iter().map(String::as_str).collect();
    if let Some((tab, no_rain)) = parse_tui_launch_args(&arg_refs) {
        return run_tui_with_options(tab, TuiOptions::from_env(no_rain));
    }

    let mut args = arg_refs.into_iter();
    match args.next() {
        Some("run") => {
            if args.next().is_some() {
                return print_usage();
            }
            let stop = Arc::new(AtomicBool::new(false));
            let _mirror = xcr_console_sys::mirror_shutdown_into_arc(
                Arc::clone(&stop),
                Duration::from_millis(25),
            );
            match xcr_console_node::run_at_with_stop_flag(&Layout::from_env(), stop) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    ExitCode::from(1)
                }
            }
        }
        Some("start") => {
            if args.next().is_some() {
                return print_usage();
            }
            let exe = match std::env::current_exe() {
                Ok(exe) => exe,
                Err(err) => {
                    eprintln!(
                        "could not start xcr-console: {}",
                        sanitize_untrusted_text(&err.to_string())
                    );
                    return ExitCode::from(1);
                }
            };
            match xcr_console_node::start_detached(&exe) {
                Ok(pid) => {
                    println!("running pid={pid}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    ExitCode::from(1)
                }
            }
        }
        Some("stop") => {
            if args.next().is_some() {
                return print_usage();
            }
            match xcr_console_node::stop() {
                Ok(msg) => {
                    println!("{}", sanitize_untrusted_text(&msg));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    ExitCode::from(1)
                }
            }
        }
        Some("status") => {
            if args.next().is_some() {
                return print_usage();
            }
            let layout = Layout::from_env().with_live_server_node_dir();
            let st = xcr_console_node::status_at(&layout);
            if st.running {
                match st.pid {
                    Some(pid) => println!("running pid={pid}"),
                    None => println!("running"),
                }
            } else if let Some(cutover) = xcr_console_node::detect_cutover_testnet_daemon(&layout) {
                match cutover.pid {
                    Some(pid) => println!(
                        "running pid={pid} (cutover testnet daemon in {})",
                        sanitize_untrusted_text(&cutover.data_dir.display().to_string())
                    ),
                    None => println!(
                        "running (cutover testnet daemon in {})",
                        sanitize_untrusted_text(&cutover.data_dir.display().to_string())
                    ),
                }
            } else {
                println!("stopped");
            }
            ExitCode::SUCCESS
        }
        Some("network") => {
            let rest: Vec<&str> = args.collect();
            let Ok(action) = parse_network_args(&rest) else {
                return print_usage();
            };
            cli_network(&Layout::from_env(), action)
        }
        Some("address") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_print_address()
        }
        Some("balance") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_print_balance()
        }
        Some("history") => {
            let limit = match args.next() {
                None => 20usize,
                Some("--limit") => match args.next().and_then(|v| v.parse::<usize>().ok()) {
                    Some(n) if args.next().is_none() => n,
                    _ => return print_usage(),
                },
                Some(raw) => match raw.parse::<usize>() {
                    Ok(n) if args.next().is_none() => n,
                    _ => return print_usage(),
                },
            };
            cli_print_history(limit)
        }
        Some("verify-backup") => {
            let rest: Vec<&str> = args.collect();
            cli_verify_backup(&rest)
        }
        Some("mine-to") => {
            let Some(handle) = args.next() else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_mine_to(handle)
        }
        Some("reward-split") => {
            let Some(spec) = args.next() else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_reward_split(spec)
        }
        Some("readiness" | "genesis-readiness") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_readiness()
        }
        Some("pair-receive") => {
            let desired_handle = args.next();
            if args.next().is_some() {
                return print_usage();
            }
            cli_pair_receive(desired_handle)
        }
        Some("pair-approve") => {
            let Some(req_uri) = args.next() else {
                return print_usage();
            };
            let words: Vec<&str> = args.collect();
            cli_pair_approve(req_uri, &words)
        }
        Some("batch-pay") => {
            let Some(csv) = args.next() else {
                return print_usage();
            };
            let memo = args.next().unwrap_or("");
            if args.next().is_some() {
                return print_usage();
            }
            cli_batch_pay(csv, memo)
        }
        Some("stealth-pay") => {
            let (Some(to), Some(amt)) = (args.next(), args.next()) else {
                return print_usage();
            };
            let memo = args.next().unwrap_or("");
            if args.next().is_some() {
                return print_usage();
            }
            cli_stealth_pay(to, amt, memo)
        }
        Some("cancel-nonce") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_cancel_nonce()
        }
        Some("sweep-node-wallet") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_sweep_node_wallet()
        }
        Some("profiles") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_list_profiles()
        }
        Some("profile") => match args.next() {
            None | Some("list") => {
                if args.next().is_some() {
                    return print_usage();
                }
                cli_list_profiles()
            }
            Some("use" | "switch") => {
                let Some(name) = args.next() else {
                    return print_usage();
                };
                if args.next().is_some() {
                    return print_usage();
                }
                cli_switch_profile(name)
            }
            Some("new" | "create") => {
                let handle = args.next();
                if args.next().is_some() {
                    return print_usage();
                }
                cli_create_profile(handle)
            }
            _ => print_usage(),
        },
        Some("new-wallet") => {
            let handle = args.next();
            if args.next().is_some() {
                return print_usage();
            }
            cli_create_profile(handle)
        }
        Some("export-watch-key") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_export_watch_key()
        }
        Some("import-watch-key") => {
            let Some(profile_name) = args.next() else {
                return print_usage();
            };
            let uri_arg = args.next();
            if args.next().is_some() {
                return print_usage();
            }
            cli_import_watch_key(profile_name, uri_arg)
        }
        Some("watch-audit") => {
            let rest: Vec<&str> = args.collect();
            let Ok(csv_path) = parse_watch_audit_args(&rest) else {
                return print_usage();
            };
            cli_watch_audit(csv_path)
        }
        Some("rotate-pq") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_rotate_pq_args(&rest) else {
                return print_usage();
            };
            cli_rotate_pq(&opts)
        }
        Some("escape-rotate") => {
            let rest: Vec<&str> = args.collect();
            let Ok(action) = parse_escape_rotate_args(&rest) else {
                return print_usage();
            };
            cli_escape_rotate(&action)
        }
        Some("guardian-stateless") => {
            let rest: Vec<&str> = args.collect();
            let Ok(action) = parse_guardian_stateless_args(&rest) else {
                return print_usage();
            };
            cli_guardian_stateless(action)
        }
        Some("light-sync") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_light_sync_args(&rest) else {
                return print_usage();
            };
            cli_light_sync(&opts)
        }
        Some("stealth-v4") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_stealth_v4()
        }
        Some("reannounce-stealth") => {
            let rest: Vec<&str> = args.collect();
            let Ok(parsed) = parse_reannounce_stealth_args(&rest) else {
                return print_usage();
            };
            cli_reannounce_stealth(parsed)
        }
        Some("birthday") => {
            let rest: Vec<&str> = args.collect();
            let Ok(action) = parse_birthday_args(&rest) else {
                return print_usage();
            };
            cli_birthday(action)
        }
        Some("-h" | "--help" | "help") => {
            println!("{}", usage_text());
            ExitCode::SUCCESS
        }
        _ => print_usage(),
    }
}

fn print_usage() -> ExitCode {
    eprintln!("{}", usage_text());
    ExitCode::from(2)
}

pub(crate) fn format_cli_address_lines(info: &ReceiveInfo) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(handle) = &info.handle {
        out.push(format!("Handle: {}", sanitize_untrusted_text(handle)));
    }
    if let Some(short_code) = &info.short_code {
        out.push(sanitize_untrusted_text(short_code));
    }
    out.push(sanitize_untrusted_text(&info.address));
    if let Some(stealth) = &info.stealth {
        out.push(sanitize_untrusted_text(stealth));
    }
    out
}

fn prompt_unlock_active(layout: &Layout) -> Result<xcr_sdk::ZeroizingPassphrase, ExitCode> {
    if !wallet_ops::has_active_wallet(layout) {
        eprintln!("No wallet yet.");
        return Err(ExitCode::from(1));
    }
    let Some(secret) = xcr_console_sys::read_secret_line_plain("Passphrase or PIN: ") else {
        return Err(ExitCode::from(1));
    };
    if let Err(err) = wallet_ops::parse_unlock_secret(secret.as_str()) {
        eprintln!("{}", sanitize_untrusted_text(&err));
        return Err(ExitCode::from(1));
    }
    Ok(secret)
}

pub(crate) fn cli_network(layout: &Layout, action: NetworkCliAction) -> ExitCode {
    match action {
        NetworkCliAction::Show => {
            let active = layout.network_name();
            let pinned = layout.is_testnet_pinned();
            let auto_armed = layout.auto_cutover_to_mainnet();
            println!("Network:         {}", sanitize_untrusted_text(&active));
            println!("Auto-cutover:    {auto_armed}");
            println!("Testnet-pinned:  {pinned}");
            let cutover = CutoverStatus::from_unix_clock(
                current_unix_secs(),
                MAINNET_GENESIS_UNIX,
                &active,
                auto_armed,
            );
            if let Some((_, chip, detail)) = cutover.banner_parts(false) {
                println!(
                    "Cutover status:  [{chip}] {}",
                    sanitize_untrusted_text(&detail)
                );
            }
            if let Some(cutover_daemon) = xcr_console_node::detect_cutover_testnet_daemon(layout) {
                println!(
                    "Cutover daemon:  active Testnet daemon in {} (pid={:?})",
                    sanitize_untrusted_text(&cutover_daemon.data_dir.display().to_string()),
                    cutover_daemon.pid
                );
            }
            ExitCode::SUCCESS
        }
        NetworkCliAction::SetAuto => match layout.set_network_auto() {
            Ok(()) => {
                println!(
                    "Network set to auto (Testnet before {MAINNET_GENESIS_ISO8601}, automatic Mainnet cutover at genesis)."
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                ExitCode::from(1)
            }
        },
        NetworkCliAction::PinTestnet => match layout.pin_testnet() {
            Ok(()) => {
                println!(
                    "Network pinned to testnet-pinned (opted out of automatic Mainnet cutover)."
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                ExitCode::from(1)
            }
        },
        NetworkCliAction::SetExplicit(name) => match layout.set_network_name(name) {
            Ok(()) => {
                println!("Network switched to {name}.");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                ExitCode::from(1)
            }
        },
    }
}

fn cli_print_address() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    if wallet_ops::is_active_profile_watch_only(&layout) {
        let empty = xcr_sdk::ZeroizingPassphrase::new(String::new());
        return match wallet_ops::receive_address(&layout, &empty) {
            Ok(info) => {
                for line in format_cli_address_lines(&info) {
                    println!("{line}");
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                ExitCode::from(1)
            }
        };
    }
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let (seed, role, _, _) = match wallet_ops::unlock_active_wallet(&layout, &secret) {
        Ok(unlocked) => unlocked,
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            return ExitCode::from(1);
        }
    };
    match wallet_ops::receive_address_with_seed(&layout, &seed, role) {
        Ok(info) => {
            for line in format_cli_address_lines(&info) {
                println!("{line}");
            }
            let badge = wallet_ops::active_account_scheme_badge(&layout, role);
            println!("Signing scheme: {}", sanitize_untrusted_text(&badge));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_print_balance() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = if wallet_ops::is_active_profile_watch_only(&layout) {
        xcr_sdk::ZeroizingPassphrase::new(String::new())
    } else {
        match prompt_unlock_active(&layout) {
            Ok(s) => s,
            Err(code) => return code,
        }
    };
    match wallet_ops::balance_line(&layout, &secret) {
        Ok(line) => {
            println!("{}", sanitize_untrusted_text(&line));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_print_history(limit: usize) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    if wallet_ops::is_active_profile_watch_only(&layout) {
        return cli_watch_audit(None);
    }
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let (seed, role, _, _) = match wallet_ops::unlock_active_wallet(&layout, &secret) {
        Ok(unlocked) => unlocked,
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            return ExitCode::from(1);
        }
    };
    let stats = wallet_ops::activity_history_stats_with_seed(&layout, &seed, role).ok();
    match wallet_ops::recent_activity_lines_with_seed(&layout, &seed, role, limit) {
        Ok(lines) => {
            if lines.is_empty() {
                println!("No recent activity recorded for this wallet.");
            } else {
                for line in lines {
                    println!("{}", sanitize_untrusted_text(&line));
                }
            }
            if let Some(st) = stats
                && st.total_entries > 0
            {
                println!(
                    "Segmented history: {} total entries across {} segment(s) ({} B).",
                    st.total_entries, st.segment_count, st.total_bytes
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_rotate_pq(opts: &RotatePqCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let target_pin = if let Some(ref target_name) = opts.target_profile {
        let prompt = format!(
            "Target profile '{}' passphrase or PIN: ",
            sanitize_untrusted_text(target_name)
        );
        let Some(pw) = xcr_console_sys::read_secret_line_plain(&prompt) else {
            return ExitCode::from(1);
        };
        Some(pw)
    } else {
        None
    };
    let target_arg = opts.target_profile.as_deref().zip(target_pin.as_ref());
    match wallet_ops::rotate_account_to_slh_dsa_256s(&layout, &secret, target_arg) {
        Ok(msg) => {
            println!("{}", sanitize_untrusted_text(&msg));
            let badge =
                wallet_ops::active_account_scheme_badge(&layout, wallet_ops::SlotRole::Alone);
            println!("Active scheme: {}", sanitize_untrusted_text(&badge));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_escape_rotate(action: &EscapeRotateCliAction) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match action {
        EscapeRotateCliAction::Register { escape_signed_only } => {
            match wallet_ops::register_escape_key_shake256(&layout, &secret, *escape_signed_only) {
                Ok(msg) => {
                    println!("{}", sanitize_untrusted_text(&msg));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    ExitCode::from(1)
                }
            }
        }
        EscapeRotateCliAction::Rotate {
            scheme,
            target_profile,
        } => {
            let target_pin = if let Some(target_name) = target_profile {
                let prompt = format!(
                    "Target profile '{}' passphrase or PIN: ",
                    sanitize_untrusted_text(target_name)
                );
                let Some(pw) = xcr_console_sys::read_secret_line_plain(&prompt) else {
                    return ExitCode::from(1);
                };
                Some(pw)
            } else {
                None
            };
            let target_arg = target_profile.as_deref().zip(target_pin.as_ref());
            match wallet_ops::rotate_account_with_escape_key(&layout, &secret, target_arg, *scheme)
            {
                Ok(msg) => {
                    println!("{}", sanitize_untrusted_text(&msg));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    ExitCode::from(1)
                }
            }
        }
    }
}

fn cli_guardian_stateless(action: GuardianCliAction) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match action {
        GuardianCliAction::Status => {
            let (seed, role, _, _) = match wallet_ops::unlock_active_wallet(&layout, &secret) {
                Ok(unlocked) => unlocked,
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    return ExitCode::from(1);
                }
            };
            match wallet_ops::guardian_status_summary_with_seed(&layout, &seed, role) {
                Ok(summary) => {
                    println!("{}", sanitize_untrusted_text(&summary.summary));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    ExitCode::from(1)
                }
            }
        }
        GuardianCliAction::RegisterOrRotate => {
            match wallet_ops::register_stateless_guardian(
                &layout,
                &secret,
                Some(SignatureScheme::SlhDsa256s),
            ) {
                Ok(msg) => {
                    println!("{}", sanitize_untrusted_text(&msg));
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    ExitCode::from(1)
                }
            }
        }
    }
}

fn cli_light_sync(opts: &LightSyncCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    if let Some(ref root_hex) = opts.committee_root_hex {
        let Some(raw) = decode_hex_bytes(root_hex, 32) else {
            eprintln!("Invalid --committee-root hex.");
            return ExitCode::from(2);
        };
        let Ok(arr): Result<[u8; 32], _> = raw.try_into() else {
            eprintln!("--committee-root must be exactly 32 bytes (64 hex chars).");
            return ExitCode::from(2);
        };
        let root = Hash32::from_bytes(arr);
        let mut client = match MobileLightClient::from_pinned_genesis(root) {
            Ok(lc) => lc,
            Err(err) => {
                eprintln!(
                    "Invalid pinned committee root: {}",
                    sanitize_untrusted_text(&err.to_string())
                );
                return ExitCode::from(1);
            }
        };
        return match wallet_ops::sync_light_client_checkpoint(&layout, &mut client, opts.to_epoch) {
            Ok(reply) => {
                println!(
                    "Verified Suite 0x{:02x} recursive STARK checkpoint: epoch {} -> {} ({} B)",
                    reply.proof_suite_id,
                    reply.from_epoch,
                    reply.to_epoch,
                    reply.checkpoint_bytes.len()
                );
                println!("State root:     {}", reply.state_root.to_hex());
                println!("Committee root: {}", reply.committee_root.to_hex());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                ExitCode::from(1)
            }
        };
    }

    if layout.network_name() == "devnet" {
        let mut client = MobileLightClient::new_unpinned_for_devnet();
        return match wallet_ops::sync_light_client_checkpoint(&layout, &mut client, opts.to_epoch) {
            Ok(reply) => {
                println!(
                    "Verified Suite 0x{:02x} devnet recursive STARK checkpoint: epoch {} -> {} ({} B)",
                    reply.proof_suite_id,
                    reply.from_epoch,
                    reply.to_epoch,
                    reply.checkpoint_bytes.len()
                );
                println!("State root:     {}", reply.state_root.to_hex());
                println!("Committee root: {}", reply.committee_root.to_hex());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                ExitCode::from(1)
            }
        };
    }

    match wallet_ops::fetch_light_client_checkpoint(&layout, opts.from_epoch, opts.to_epoch) {
        Ok(reply) => {
            if !reply.found {
                eprintln!(
                    "No recursive STARK checkpoint available on local node for requested epoch range."
                );
                return ExitCode::from(1);
            }
            if reply.proof_suite_id != xcr_sdk::PROOF_SUITE_RECURSIVE_STARK {
                eprintln!(
                    "SECURITY ALERT: rejected non-0x04 checkpoint proof suite 0x{:02x}.",
                    reply.proof_suite_id
                );
                return ExitCode::from(1);
            }
            println!(
                "Fetched Suite 0x{:02x} checkpoint metadata: epoch {} -> {} ({} B)",
                reply.proof_suite_id,
                reply.from_epoch,
                reply.to_epoch,
                reply.checkpoint_bytes.len()
            );
            println!("State root:     {}", reply.state_root.to_hex());
            println!("Committee root: {}", reply.committee_root.to_hex());
            println!(
                "Pass --committee-root <64-hex> to run pinned trust-minimized Suite 0x04 verification."
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_stealth_v4() -> ExitCode {
    let layout = Layout::from_env();
    if wallet_ops::is_active_profile_watch_only(&layout) {
        eprintln!(
            "Active profile is watch-only (cold treasury mode) and holds zero spending keys."
        );
        return ExitCode::from(1);
    }
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let (seed, _role, _, _) = match wallet_ops::unlock_active_wallet(&layout, &secret) {
        Ok(unlocked) => unlocked,
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            return ExitCode::from(1);
        }
    };
    let (_meta, uri) = wallet_ops::stealth_address_v4_with_seed(&layout, &seed);
    println!("{}", sanitize_untrusted_text(&uri));
    ExitCode::SUCCESS
}

fn cli_reannounce_stealth(args: ReannounceStealthCliArgs) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::reannounce_stealth_output(&layout, args.output_bytes, args.encrypted_memo) {
        Ok(()) => {
            println!("Stealth V3 output re-announced and acknowledged by local node.");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_birthday(action: BirthdayCliAction) -> ExitCode {
    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match action {
        BirthdayCliAction::Show => match wallet_ops::wallet_birthday_epoch(&layout, &secret) {
            Ok(Some((epoch, start_idx))) => {
                println!("Wallet birthday: epoch={epoch} start_note_index={start_idx}");
                ExitCode::SUCCESS
            }
            Ok(None) => {
                println!("Wallet birthday: unset (epoch=0)");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                ExitCode::from(1)
            }
        },
        BirthdayCliAction::Set {
            birthday_epoch,
            start_note_index,
        } => match wallet_ops::set_active_wallet_birthday_epoch(
            &layout,
            &secret,
            birthday_epoch,
            start_note_index,
        ) {
            Ok(()) => {
                println!(
                    "Saved wallet birthday: epoch={birthday_epoch} start_note_index={start_note_index}"
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                ExitCode::from(1)
            }
        },
    }
}

fn cli_verify_backup(trailing_args: &[&str]) -> ExitCode {
    let layout = Layout::from_env();
    let secret_opt = if wallet_ops::has_active_wallet(&layout)
        && !wallet_ops::is_active_profile_watch_only(&layout)
    {
        match prompt_unlock_active(&layout) {
            Ok(s) => Some(s),
            Err(code) => return code,
        }
    } else {
        None
    };

    let backup_phrase = if trailing_args.is_empty() || trailing_args == ["-"] {
        let Some(input) = xcr_console_sys::read_secret_line_plain(
            "24 recovery words or RS(44,36) Century Backup plate: ",
        ) else {
            return ExitCode::from(1);
        };
        input
    } else {
        eprintln!(
            "Warning: passing recovery words on the command line exposes them in shell history and process listings. Omit them or pass '-' to read via hidden prompt/stdin."
        );
        xcr_sdk::ZeroizingPassphrase::new(trailing_args.join(" "))
    };

    match wallet_ops::verify_backup_dry_run(&layout, secret_opt.as_ref(), backup_phrase.as_str()) {
        Ok(report) => {
            println!("{}", sanitize_untrusted_text(&report.summary));
            println!(
                "Short code: {}",
                sanitize_untrusted_text(&report.short_code)
            );
            println!(
                "Address:    {}",
                sanitize_untrusted_text(&report.derived_address)
            );
            if report.matches_active == Some(false) {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_mine_to(handle: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::watch_and_mine_handle(&layout, handle) {
        Ok(msg) => {
            println!("{}", sanitize_untrusted_text(&msg));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_reward_split(spec_csv: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::set_reward_split_policy(&layout, &secret, spec_csv) {
        Ok(msg) => {
            println!("{}", sanitize_untrusted_text(&msg));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_readiness() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let report = xcr_console_node::check_readiness(&layout);
    print!("{}", report.format_plain());
    if report.all_ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cli_pair_receive(desired_handle: Option<&str>) -> ExitCode {
    let layout = Layout::from_env();
    let receiver = xcr_sdk::DevicePairingReceiver::new();
    println!("1. Confirm these 6 verification words on your existing wallet device:");
    println!(
        "   {}",
        sanitize_untrusted_text(receiver.verification_words())
    );
    println!("2. Run `xcr-console pair-approve <request>` on your existing device with:");
    println!("   {}", sanitize_untrusted_text(&receiver.request_uri()));
    let Some(bundle) = xcr_console_sys::read_secret_line_plain("3. Paste xcrpaired1:... bundle: ")
    else {
        return ExitCode::from(1);
    };
    let Some(first) =
        xcr_console_sys::read_secret_line_plain("4. Choose local passphrase (8+ chars): ")
    else {
        return ExitCode::from(1);
    };
    if let Err(err) = wallet_ops::parse_pin(first.as_str()) {
        eprintln!("{}", sanitize_untrusted_text(&err));
        return ExitCode::from(1);
    }
    let Some(second) = xcr_console_sys::read_secret_line_plain("5. Confirm local passphrase: ")
    else {
        return ExitCode::from(1);
    };
    if first.as_str() != second.as_str() {
        eprintln!("Passphrases did not match.");
        return ExitCode::from(1);
    }
    match wallet_ops::complete_device_pairing_into_profile(
        &layout,
        &receiver,
        bundle.as_str(),
        desired_handle,
        first.as_str(),
        false,
    ) {
        Ok(msg) => {
            println!("{}", sanitize_untrusted_text(&msg));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_pair_approve(req_uri: &str, trailing_words: &[&str]) -> ExitCode {
    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let six_words = if trailing_words.is_empty() || trailing_words == ["-"] {
        let Some(input) =
            xcr_console_sys::read_secret_line_plain("Enter the 6 words shown on the new device: ")
        else {
            return ExitCode::from(1);
        };
        input
    } else {
        eprintln!(
            "Warning: passing pairing verification words on the command line exposes them in shell history and process listings. Omit them or pass '-' to read via hidden prompt/stdin."
        );
        xcr_sdk::ZeroizingPassphrase::new(trailing_words.join(" "))
    };
    match wallet_ops::approve_device_pairing_for_active_wallet(
        &layout,
        &secret,
        req_uri,
        six_words.as_str(),
    ) {
        Ok(bundle) => {
            println!("{}", sanitize_untrusted_text(&bundle));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_batch_pay(csv: &str, memo: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::send_batch_payment_csv(&layout, &secret, csv, memo) {
        Ok(msg) => {
            println!("{}", sanitize_untrusted_text(&msg));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_stealth_pay(to: &str, amt: &str, memo: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::send_direct_stealth_payment(&layout, &secret, to, amt, memo) {
        Ok(msg) => {
            println!("{}", sanitize_untrusted_text(&msg));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_cancel_nonce() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::cancel_stuck_nonce(&layout, &secret) {
        Ok(msg) => {
            println!("{}", sanitize_untrusted_text(&msg));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_sweep_node_wallet() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::sweep_node_wallet(&layout, &secret) {
        Ok(msg) => {
            println!("{}", sanitize_untrusted_text(&msg));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_list_profiles() -> ExitCode {
    let layout = Layout::from_env();
    let profiles = wallet_ops::list_wallet_profiles(&layout);
    let active = wallet_ops::active_profile_name(&layout);
    if profiles.is_empty() {
        println!("No wallet profiles yet.");
    } else {
        for p in profiles {
            let clean = sanitize_untrusted_text(&p);
            let watch_tag = if wallet_ops::is_profile_watch_only(&layout, &p) {
                " [watch-only]"
            } else {
                ""
            };
            if p == active {
                println!("* {clean}{watch_tag} (active)");
            } else {
                println!("  {clean}{watch_tag}");
            }
        }
    }
    ExitCode::SUCCESS
}

fn cli_switch_profile(name: &str) -> ExitCode {
    let layout = Layout::from_env();
    match wallet_ops::switch_wallet_profile(&layout, name) {
        Ok(slug) => {
            println!("Active wallet profile: {}", sanitize_untrusted_text(&slug));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_create_profile(desired_handle: Option<&str>) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let Some(first) = xcr_console_sys::read_secret_line_plain("New passphrase (8+ chars): ") else {
        return ExitCode::from(1);
    };
    if let Err(err) = wallet_ops::parse_pin(first.as_str()) {
        eprintln!("{}", sanitize_untrusted_text(&err));
        return ExitCode::from(1);
    }
    let Some(second) = xcr_console_sys::read_secret_line_plain("Confirm passphrase: ") else {
        return ExitCode::from(1);
    };
    if first.as_str() != second.as_str() {
        eprintln!("Passphrases did not match.");
        return ExitCode::from(1);
    }
    let res = if desired_handle.is_some() {
        wallet_ops::create_profile_wallet(&layout, desired_handle, first.as_str(), false)
    } else {
        wallet_ops::create_wallet(&layout, first.as_str(), false)
    };
    match res {
        Ok(created) => {
            println!("Write down all 24 recovery words in order:");
            println!("{}", sanitize_untrusted_multiline(&created.card));
            if let Some(handle) = &created.handle {
                println!("Handle: {}", sanitize_untrusted_text(handle));
            }
            if let Some(short_code) = &created.short_code {
                println!("Short code: {}", sanitize_untrusted_text(short_code));
            }
            println!("Address: {}", sanitize_untrusted_text(&created.address));
            println!("{}", sanitize_untrusted_text(&created.note));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn parse_watch_audit_args<'a>(args: &[&'a str]) -> Result<Option<&'a str>, ()> {
    match args {
        [] => Ok(None),
        ["--csv", path] if !path.trim().is_empty() => Ok(Some(*path)),
        [single] => match single.strip_prefix("--csv=") {
            Some(path) if !path.trim().is_empty() => Ok(Some(path)),
            _ => Err(()),
        },
        _ => Err(()),
    }
}

fn cli_export_watch_key() -> ExitCode {
    let layout = Layout::from_env();
    if wallet_ops::is_active_profile_watch_only(&layout) {
        eprintln!("Active profile is already watch-only and holds no spending seed to unlock.");
        return ExitCode::from(1);
    }
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::export_active_watch_descriptor(&layout, secret.as_str()) {
        Ok(uri) => {
            println!("{}", sanitize_untrusted_text(&uri));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_import_watch_key(profile_name: &str, uri_arg: Option<&str>) -> ExitCode {
    let layout = Layout::from_env();
    let uri = match uri_arg {
        None | Some("-") => {
            let Some(input) =
                xcr_console_sys::read_secret_line_plain("Watch-only descriptor (xcrwatch1:...): ")
            else {
                return ExitCode::from(1);
            };
            input
        }
        Some(raw) => {
            eprintln!(
                "Warning: passing xcrwatch1:... on the command line exposes your stealth view key in shell history and process listings. Omit it or pass '-' to read via hidden prompt/stdin."
            );
            xcr_sdk::ZeroizingPassphrase::new(raw.to_owned())
        }
    };
    match wallet_ops::import_watch_only_profile(&layout, profile_name, uri.as_str()) {
        Ok(summary) => {
            println!("{}", sanitize_untrusted_text(&summary));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_watch_audit(csv_path: Option<&str>) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let node_addr = match xcr_console_node::local_rpc(&layout) {
        Ok(addr) => addr,
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            return ExitCode::from(1);
        }
    };
    match wallet_ops::watch_only_audit_lines(&layout, node_addr) {
        Ok(lines) => {
            for line in lines {
                println!("{}", sanitize_untrusted_text(&line));
            }
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            return ExitCode::from(1);
        }
    }
    if let Some(out_path) = csv_path {
        match wallet_ops::export_watch_only_tax_csv(
            &layout,
            std::path::Path::new(out_path),
            node_addr,
        ) {
            Ok(rows) => {
                println!(
                    "Exported {rows} audit row(s) to {}",
                    sanitize_untrusted_text(out_path)
                );
            }
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_console_node::TempLayout;

    #[test]
    fn cli_address_lines_surface_handle_and_compact_short_code_prominently() {
        let info = ReceiveInfo {
            address: "address:abcd1234".to_owned(),
            stealth: Some("address/private:long_ml_kem_768_uri".to_owned()),
            short_code: Some("xcrsid1_compact_ssh_code".to_owned()),
            handle: Some("@sam.xcr (pending auto-claim)".to_owned()),
        };
        let lines = format_cli_address_lines(&info);
        assert_eq!(lines[0], "Handle: @sam.xcr (pending auto-claim)");
        assert_eq!(lines[1], "xcrsid1_compact_ssh_code");
        assert_eq!(lines[2], "address:abcd1234");
        assert_eq!(lines[3], "address/private:long_ml_kem_768_uri");
    }

    #[test]
    fn tui_launch_flag_parser_supports_no_rain_and_rejects_conflicts() {
        assert_eq!(parse_tui_launch_args(&[]), Some((AppTab::Wallet, false)));
        assert_eq!(
            parse_tui_launch_args(&["--wallet"]),
            Some((AppTab::Wallet, false))
        );
        assert_eq!(
            parse_tui_launch_args(&["--miner"]),
            Some((AppTab::Node, false))
        );
        assert_eq!(
            parse_tui_launch_args(&["--node", "--no-rain"]),
            Some((AppTab::Node, true))
        );
        assert_eq!(
            parse_tui_launch_args(&["--no-rain"]),
            Some((AppTab::Wallet, true))
        );
        assert_eq!(
            parse_tui_launch_args(&["--no-rain", "--wallet"]),
            Some((AppTab::Wallet, true))
        );
        assert_eq!(parse_tui_launch_args(&["--wallet", "--miner"]), None);
        assert_eq!(parse_tui_launch_args(&["balance"]), None);
        assert_eq!(parse_tui_launch_args(&["--unknown"]), None);
    }

    #[test]
    fn watch_audit_flag_parser_accepts_optional_csv_path_and_rejects_junk() {
        assert_eq!(parse_watch_audit_args(&[]), Ok(None));
        assert_eq!(
            parse_watch_audit_args(&["--csv", "treasury.csv"]),
            Ok(Some("treasury.csv"))
        );
        assert_eq!(
            parse_watch_audit_args(&["--csv=treasury.csv"]),
            Ok(Some("treasury.csv"))
        );
        assert!(parse_watch_audit_args(&["--csv"]).is_err());
        assert!(parse_watch_audit_args(&["--csv", ""]).is_err());
        assert!(parse_watch_audit_args(&["--unknown"]).is_err());
    }

    #[test]
    fn new_cli_subcommands_parse_and_persist_network_modes_cleanly() {
        // 1. `network auto` / `network testnet-pinned` / `--stay-on-testnet`:
        assert_eq!(parse_network_args(&[]), Ok(NetworkCliAction::Show));
        assert_eq!(parse_network_args(&["status"]), Ok(NetworkCliAction::Show));
        assert_eq!(parse_network_args(&["auto"]), Ok(NetworkCliAction::SetAuto));
        assert_eq!(
            parse_network_args(&["testnet-pinned"]),
            Ok(NetworkCliAction::PinTestnet)
        );
        assert_eq!(
            parse_network_args(&["--stay-on-testnet"]),
            Ok(NetworkCliAction::PinTestnet)
        );
        assert_eq!(
            parse_network_args(&["testnet", "--stay-on-testnet"]),
            Ok(NetworkCliAction::PinTestnet)
        );
        assert_eq!(
            parse_network_args(&["mainnet"]),
            Ok(NetworkCliAction::SetExplicit("mainnet"))
        );
        assert!(parse_network_args(&["bogus"]).is_err());

        // End-to-end persistence on TempLayout:
        let tmp = TempLayout::new("cli-network-modes");
        assert_eq!(
            cli_network(&tmp.layout, NetworkCliAction::PinTestnet),
            ExitCode::SUCCESS
        );
        assert!(tmp.layout.is_testnet_pinned());
        assert!(!tmp.layout.auto_cutover_to_mainnet());

        assert_eq!(
            cli_network(&tmp.layout, NetworkCliAction::SetAuto),
            ExitCode::SUCCESS
        );
        assert!(!tmp.layout.is_testnet_pinned());
        assert!(tmp.layout.auto_cutover_to_mainnet());

        // 2. `rotate-pq`:
        assert_eq!(
            parse_rotate_pq_args(&[]),
            Ok(RotatePqCliOpts {
                target_profile: None
            })
        );
        assert_eq!(
            parse_rotate_pq_args(&["--target", "@vault.xcr"]),
            Ok(RotatePqCliOpts {
                target_profile: Some("@vault.xcr".to_owned())
            })
        );
        assert_eq!(
            parse_rotate_pq_args(&["--target=cold"]),
            Ok(RotatePqCliOpts {
                target_profile: Some("cold".to_owned())
            })
        );
        assert!(parse_rotate_pq_args(&["--target"]).is_err());
        assert!(parse_rotate_pq_args(&["--bad"]).is_err());

        // 3. `escape-rotate`:
        assert_eq!(
            parse_escape_rotate_args(&[]),
            Ok(EscapeRotateCliAction::Rotate {
                scheme: SignatureScheme::SlhDsa256s,
                target_profile: None,
            })
        );
        assert_eq!(
            parse_escape_rotate_args(&["--register"]),
            Ok(EscapeRotateCliAction::Register {
                escape_signed_only: false
            })
        );
        assert_eq!(
            parse_escape_rotate_args(&["--register-escape-only"]),
            Ok(EscapeRotateCliAction::Register {
                escape_signed_only: true
            })
        );
        assert_eq!(
            parse_escape_rotate_args(&["--scheme", "slh-dsa-256s", "--target", "@vault.xcr"]),
            Ok(EscapeRotateCliAction::Rotate {
                scheme: SignatureScheme::SlhDsa256s,
                target_profile: Some("@vault.xcr".to_owned()),
            })
        );
        assert_eq!(
            parse_escape_rotate_args(&["--scheme=hybrid"]),
            Ok(EscapeRotateCliAction::Rotate {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                target_profile: None,
            })
        );
        assert!(parse_escape_rotate_args(&["--escape-only"]).is_err());
        assert!(parse_escape_rotate_args(&["--register", "--scheme", "slh-dsa-256s"]).is_err());
        assert!(parse_escape_rotate_args(&["--scheme", "unknown"]).is_err());

        // 4. `guardian-stateless`:
        assert_eq!(
            parse_guardian_stateless_args(&[]),
            Ok(GuardianCliAction::RegisterOrRotate)
        );
        assert_eq!(
            parse_guardian_stateless_args(&["rotate"]),
            Ok(GuardianCliAction::RegisterOrRotate)
        );
        assert_eq!(
            parse_guardian_stateless_args(&["status"]),
            Ok(GuardianCliAction::Status)
        );
        assert!(parse_guardian_stateless_args(&["unknown"]).is_err());

        // 5. `light-sync` (Suite `0x04`):
        assert_eq!(
            parse_light_sync_args(&[]),
            Ok(LightSyncCliOpts {
                from_epoch: 0,
                to_epoch: None,
                committee_root_hex: None,
            })
        );
        let root_hex = "ab".repeat(32);
        assert_eq!(
            parse_light_sync_args(&[
                "--from",
                "10",
                "--to",
                "55000",
                "--committee-root",
                &root_hex
            ]),
            Ok(LightSyncCliOpts {
                from_epoch: 10,
                to_epoch: Some(55_000),
                committee_root_hex: Some(root_hex),
            })
        );
        // Reject all-zero root, short root, and inverted range (`to < from`):
        let zero_root = "00".repeat(32);
        assert!(parse_light_sync_args(&["--committee-root", &zero_root]).is_err());
        assert!(parse_light_sync_args(&["--committee-root", "abcd"]).is_err());
        assert!(parse_light_sync_args(&["--from", "100", "--to", "50"]).is_err());

        // 6. `reannounce-stealth`:
        assert_eq!(
            parse_reannounce_stealth_args(&["deadbeef", "cafe"]),
            Ok(ReannounceStealthCliArgs {
                output_bytes: vec![0xde, 0xad, 0xbe, 0xef],
                encrypted_memo: vec![0xca, 0xfe],
            })
        );
        assert_eq!(
            parse_reannounce_stealth_args(&["--output-hex=0x0102", "--memo-hex=0x03"]),
            Ok(ReannounceStealthCliArgs {
                output_bytes: vec![0x01, 0x02],
                encrypted_memo: vec![0x03],
            })
        );
        assert!(parse_reannounce_stealth_args(&[]).is_err());
        assert!(parse_reannounce_stealth_args(&["abc"]).is_err()); // odd hex
        assert!(parse_reannounce_stealth_args(&["zzzz"]).is_err()); // non-hex

        // 7. `birthday`:
        assert_eq!(parse_birthday_args(&[]), Ok(BirthdayCliAction::Show));
        assert_eq!(
            parse_birthday_args(&["set", "55000", "987654"]),
            Ok(BirthdayCliAction::Set {
                birthday_epoch: 55_000,
                start_note_index: 987_654,
            })
        );
        assert!(parse_birthday_args(&["set", "not-a-num"]).is_err());

        // 8. Usage text documents `stealth-v4`, `light-sync`, `rotate-pq`, `escape-rotate`,
        //    `guardian-stateless`, `reannounce-stealth`, `network`, and `peer --stay-on-testnet`:
        let usage = usage_text();
        for needle in [
            "network [mode]",
            "rotate-pq",
            "escape-rotate",
            "guardian-stateless",
            "light-sync",
            "stealth-v4",
            "reannounce-stealth",
            "--stay-on-testnet",
        ] {
            assert!(usage.contains(needle), "usage missing `{needle}`:\n{usage}");
        }
    }
}
