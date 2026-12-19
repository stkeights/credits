// SPDX-License-Identifier: Apache-2.0
//! Top-level CLI argument routing (`--wallet`, `--miner`, `--no-rain`, `start`, `stop`, `status`,
//! `run`, `address`, `balance`, `history`, `verify-backup`, `mine-to`, `sweep-node-wallet`,
//! `profiles`, `profile`, and all `xcr-headless-node`-compatible server/self-update hooks).

use std::process::ExitCode;

use xcr_console_node::{Layout, MAINNET_GENESIS_ISO8601};
use xcr_console_ui::AppTab;
use xcr_console_wallet::{self as wallet_ops, ReceiveInfo};

use crate::state::{
    TuiOptions, run_tui_with_options, sanitize_untrusted_multiline, sanitize_untrusted_text,
};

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
  address             Print @handle.xcr, compact xcrsid1_... stealth ID, and payable address
  balance             Scan/auto-claim incoming stealth outputs & print wallet balance
  history [limit]     Print recent encrypted wallet activity & decrypted stealth memos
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

Headless server, P2P Canary self-update & maintenance commands:
  peer [flags]        Join a network as a full server node (--testnet, --mainnet, --bind, --data-dir, ...)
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

/// Unified entrypoint for `xcr-console`.
pub fn console_main() -> ExitCode {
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
            match xcr_console_node::run_blocking() {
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
            } else {
                println!("stopped");
            }
            ExitCode::SUCCESS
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

fn cli_print_address() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = if wallet_ops::is_active_profile_watch_only(&layout) {
        xcr_sdk::ZeroizingPassphrase::new(String::new())
    } else {
        match prompt_unlock_active(&layout) {
            Ok(s) => s,
            Err(code) => return code,
        }
    };
    match wallet_ops::receive_address(&layout, &secret) {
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
    match wallet_ops::recent_activity_lines(&layout, &secret, limit) {
        Ok(lines) => {
            if lines.is_empty() {
                println!("No recent activity recorded for this wallet.");
            } else {
                for line in lines {
                    println!("{}", sanitize_untrusted_text(&line));
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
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
}
