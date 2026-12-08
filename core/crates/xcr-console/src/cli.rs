//! Top-level CLI argument routing (`--wallet`, `--miner`, `start`, `stop`, `status`, `run`,
//! `address`, `balance`, and all `xcr-headless-node`-compatible server/self-update hooks).

use std::process::ExitCode;

use xcr_console_node::Layout;
use xcr_console_ui::AppTab;

use crate::state::run_tui;

const USAGE: &str = "\
Usage: xcr-console [command | flag]

Interactive TUI (always-live, [Tab] switches Wallet <-> Miner & Node):
  (none), --wallet    Open on the Wallet tab
  --miner, --node     Open on the Miner & Node tab

Desktop & CLI commands:
  start               Start the background miner/node and return
  stop                Stop the background miner/node
  status              Print \"running pid=N\" or \"stopped\"
  run                 Run the miner/node in the foreground (used by start)
  address             Print the wallet's receive address
  balance             Print the wallet's balance

Headless server, P2P Canary self-update & maintenance commands:
  peer [flags]        Join a network as a full server node (--testnet, --mainnet, --bind, --data-dir, ...)
  daemon [flags]      Run a single-node development network
  genesis-status      Show 1 January 2027 Fair-Launch Genesis Gate status
  compact-wal         Rewrite a node's WAL as one verified checkpoint (--data-dir <dir>)
  repair-wal          Cut a mid-file damaged WAL at the damage (--data-dir <dir>)
  self-check          Verify this binary can execute & pass cryptographic self-checks
  release-suite       Recompute pinned wire messages, WAL records, fee splits & refusals
  version, --version  Print build version";

/// Unified entrypoint for `xcr-console`.
pub fn console_main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = raw_args.first()
        && let Some(code) = xcr_console_node::try_dispatch(first, &raw_args[1..])
    {
        return code;
    }

    let mut args = raw_args.iter().map(String::as_str);
    match args.next() {
        None | Some("--wallet") => {
            if args.next().is_some() {
                return print_usage();
            }
            run_tui(AppTab::Wallet)
        }
        Some("--miner" | "--node") => {
            if args.next().is_some() {
                return print_usage();
            }
            run_tui(AppTab::Node)
        }
        Some("run") => {
            if args.next().is_some() {
                return print_usage();
            }
            match xcr_console_node::run_blocking() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("{err}");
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
                    eprintln!("could not start xcr-console: {err}");
                    return ExitCode::from(1);
                }
            };
            match xcr_console_node::start_detached(&exe) {
                Ok(pid) => {
                    println!("running pid={pid}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{err}");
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
                    println!("{msg}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::from(1)
                }
            }
        }
        Some("status") => {
            if args.next().is_some() {
                return print_usage();
            }
            let st = xcr_console_node::status();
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
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(_) => print_usage(),
    }
}

fn print_usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn cli_print_address() -> ExitCode {
    let layout = Layout::from_env();
    if !layout.wallet_file().exists() {
        eprintln!("No wallet yet.");
        return ExitCode::from(1);
    }
    let Some(secret) = xcr_console_sys::read_secret_line_plain("Passphrase or PIN: ") else {
        return ExitCode::from(1);
    };
    if let Err(err) = xcr_console_wallet::parse_unlock_secret(secret.as_str()) {
        eprintln!("{err}");
        return ExitCode::from(1);
    }
    match xcr_console_wallet::receive_address(&layout, &secret) {
        Ok(info) => {
            println!(
                "{}",
                xcr_console_wallet::sanitize_terminal_text(&info.address)
            );
            if let Some(stealth) = info.stealth {
                println!("{}", xcr_console_wallet::sanitize_terminal_text(&stealth));
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", xcr_console_wallet::sanitize_terminal_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_print_balance() -> ExitCode {
    let layout = Layout::from_env();
    if !layout.wallet_file().exists() {
        eprintln!("No wallet yet.");
        return ExitCode::from(1);
    }
    let Some(secret) = xcr_console_sys::read_secret_line_plain("Passphrase or PIN: ") else {
        return ExitCode::from(1);
    };
    if let Err(err) = xcr_console_wallet::parse_unlock_secret(secret.as_str()) {
        eprintln!("{err}");
        return ExitCode::from(1);
    }
    match xcr_console_wallet::balance_line(&layout, &secret) {
        Ok(line) => {
            println!("{}", xcr_console_wallet::sanitize_terminal_text(&line));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", xcr_console_wallet::sanitize_terminal_text(&err));
            ExitCode::from(1)
        }
    }
}
