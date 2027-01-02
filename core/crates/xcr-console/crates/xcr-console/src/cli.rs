// SPDX-License-Identifier: AGPL-3.0-only
//! Top-level CLI argument routing (`--wallet`, `--miner`, `--no-rain`, `start`, `stop`, `status`,
//! `run`, `network`, `address`, `balance`, `history`, `verify-backup`, `mine-to`, `reward-split`,
//! `sweep-node-wallet`, `profiles`, `profile`, `rotate-pq`, `escape-rotate`, `guardian-stateless`,
//! `light-sync`, `stealth-v4`, `reannounce-stealth`, `birthday`, and all
//! `xcr-headless-node`-compatible server/self-update hooks including `peer --stay-on-testnet`).

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use xcr_console_node::{Layout, MAINNET_GENESIS_ISO8601, MAINNET_GENESIS_UNIX};
use xcr_console_ui::{AppTab, CutoverStatus};
use xcr_console_wallet::{
    self as wallet_ops, MobileLightClient, PoolScanOptions, ReceiveInfo, SignatureScheme,
    StealthScanOptions,
};
use xcr_primitives::{Amount, Hash32};

use crate::state::{
    LaunchMode, TuiOptions, current_unix_secs, run_tui_with_options, sanitize_untrusted_multiline,
    sanitize_untrusted_text,
};

/// Upper bound (`64 KiB`) on raw hex-decoded payloads accepted by `reannounce-stealth`.
const MAX_REANNOUNCE_PAYLOAD_BYTES: usize = 64 * 1024;
/// Upper bound (`1 MiB`) on local manifest / nullifier list files read by CLI subcommands.
const MAX_CLI_MANIFEST_FILE_BYTES: u64 = 1024 * 1024;
/// Upper bound (`512 KiB`) on serialized PQ-128 holder-consent signal files or hex payloads.
const MAX_HOLDER_SIGNAL_BYTES: usize = 512 * 1024;

fn usage_text() -> String {
    format!(
        "\
Usage: xcr-console [command | flag]

Interactive Desktop Container & TUI (always-live, [Tab] switches Wallet <-> Miner & Node):
  (none), --wallet    Open on the Wallet tab (native desktop window + tray on desktop, TUI over SSH)
  --miner, --node     Open on the Miner & Node tab
  --app, --window     Force native desktop application container + system tray (\"Hidden Icons\")
  --tui, --terminal   Force classic in-terminal TUI (no desktop window)
  --no-rain           Disable ambient rain animation (also auto-enabled over SSH)

Desktop & CLI commands:
  start               Start the background miner/node and return
  stop                Stop the background miner/node
  status              Print \"running pid=N\" or \"stopped\"
  run                 Run the miner/node in the foreground (used by start)
  network [mode]      Show or switch network (auto | testnet-pinned | testnet | mainnet | devnet | --stay-on-testnet)
  address             Print @handle.xcr, xcrsid1_..., address/shielded:..., and public address:...
  balance             Scan shielded pool & stealth outputs & print wallet balance
  send [--public] <to> <amt> [memo]
                      Send privately (address/shielded:..., @handle.xcr, xcrsid1_...) or publicly (--public)
  send-compact <to> <amt> [memo]
                      Send compact u128 stealth transfer under active rotated account binding
  history [limit]     Print recent encrypted wallet activity, segmented stats & stealth memos
  daily-limit [status | set <XCR|unlimited> | cancel]
                      Inspect, lower (instant), raise/remove (24h cooldown), or cancel daily limit
  verify-backup [-]   Verify 24 recovery words or RS(44,36) plate in RAM (zero disk writes)
  mine-to <@handle>   Configure zero-secret watch-only mining to @handle.xcr
  pay-this-wallet [--force]
                      Point local miner rewards to the active wallet (--force overrides existing owner)
  reward-split <csv>  Owner-sign node reward split (e.g. @alice.xcr=50,@bob.xcr=50)
  sweep-node-wallet   Sweep available node.wallet mining balance into your active wallet
  profiles            List wallet profiles on this machine
  profile use <name>  Switch active wallet profile (e.g. default or @sam.xcr)
  profile new [@name] Create & switch to a new handle-first wallet profile
  export-watch-key    Export xcrwatch1:... watch-only descriptor for cold-treasury auditing
  import-watch-key <profile> [-]      Import xcrwatch1:... via hidden prompt or stdin ('-')
  watch-audit [--csv <path>]  Audit watched Account + Stealth treasury & proved balances
  pair-receive [@h] [--sender <address:...>]
                      Pair this device via mutually-authenticated V2 ML-KEM-768 6-word SAS
  pair-approve [--full-seed] <xcrpair2:...> [-]
                      Approve a V2 pairing request (default: scoped grant; --full-seed for root migration)
  handle-pins         List recorded @handle.xcr TOFU key pins for the active wallet
  approve-handle-pin <@handle.xcr>
                      Explicitly approve an out-of-band verified @handle.xcr key change (TOFU)
  corroborate-handle <@handle.xcr> <peer1> <peer2> [...]
                      Cross-check @handle.xcr across >=2 peers to detect equivocation
  sponsor-fee <beneficiary> <max_fee_xcr> [valid_secs]
                      Issue a canonical xcrsponsor1:... IFR-06 fee-sponsorship voucher
  verify-sponsor [xcrsponsor1:...| -]
                      Verify a signed fee-sponsorship voucher against active chain & clock (use '-' for stdin)
  sponsor-register-account <voucher|-> [--daily-limit <xcr>]
                      Open a zero-balance account using an IFR-06 sponsor voucher (RPC 221; '-' reads stdin)
  sponsor-register-handle <@handle.xcr> <voucher|-> [--fee <xcr>]
                      Register @handle.xcr with fees paid by an IFR-06 sponsor voucher (RPC 222; '-' reads stdin)
  heartbeat-schedule <first_epoch> <interval_epochs> <count> <out_path>
                      Export zero-secret XCRHBS01 watch-only pre-signed heartbeat schedule
  heartbeat-submit <schedule_path>
                      Submit due ProofOfLife from an XCRHBS01 schedule (watch-only, zero keys)
  batch-pay <csv>     Pay 1..=8 recipients under 1 hybrid signature (@a.xcr=2.5,@b.xcr=1.0)
  stealth-pay <to> <amt>  Spend a StealthUtxo directly to stealth in 1 RTT (no public Account)
  cancel-nonce        Clear/advance a stuck fast-path nonce lock
  readiness           Run Launch-Night pre-flight check (UDP, clock, pay_to, WAL, authority)

Shielded Pool Maintenance, Post-Lattice Security, Guardian & 1,000-Year Sync commands:
  scan-pool [--birthday-epoch <N>] [--start-index <N>] [--shard-hints <csv>]
                      Scan shielded pool notes with birthday-epoch and shard-hint options
  consolidate-pool [--target-max <N>] [--batch-size <N>]
                      Consolidate fragmented unspent shielded-pool notes in parallel waves
  revive-pool-note <manifest_file> [--position <N>] [--active-era <N>] [--to <uri>] [--memo <text>]
                      Prove & submit retired-era shielded note revival
  emergency-exit-pool <manifest_file> [--position <N>] [--amount <xcr>] [--to <address>]
                      Prove & submit Suite 0x03 emergency shielded-pool exit
  rotate-pq [--target <profile>]      Rotate active account to FIPS 205 SLH-DSA-256s (0x07)
  sync-account-binding                Sync on-chain rotated account binding & active signing scheme
  escape-rotate [--register|--register-escape-only|--scheme <slh-dsa-256s|hybrid>|--target <profile>]
                                      Register FORS-SHAKE256 escape key or rotate via escape key
  replace-escape-key <new_profile> [--sha256]
                                      Replace active account's FORS escape key (RPC 216, C-30)
  guardian-stateless [status|register|rotate]
                                      Inspect or register/rotate Stateless SLH-DSA-256s Guardian
  authorize-stateless-guardian [--hex] <message>
                                      Sign vault recovery/cancel authorization with stateless guardian
  light-sync [--from <ep>] [--to <ep>] [--committee-root <64-hex>]
                                      Verify O(1) Suite 0x04 recursive STARK light-client sync
  stealth-v4                          Print Year-80+ V4 stealth address (ML-KEM-1024+SLH-DSA-256s)
  stealth-view-key                    Inspect watch-only V4 stealth view key metadata (zero spend keys)
  scan-stealth-options [--birthday-epoch <N>] [--view-tag <u8>] [--pq-view-tag <u8>] [--page-size <N>] [--claim]
                                      Stream compact stealth headers with optional filters & claiming
  reset-stealth-cursor                Reset stealth scan cursor for the active profile
  reannounce-stealth <out_hex> [memo_hex]
                                      Re-announce a V3 stealth output and confirm AckStealthAnnounce
  birthday [show | set <ep> [note_idx]]
                                      Inspect or set wallet birthday epoch for fast recovery scans

Atomic Swaps, 2-of-3 Fiat Escrow (`IFR-15`), Offline Allowances (`OFFLINE.md`),
Constitutional Holder Consent (`UPGRADES.md §12`), & Stage-2 Node RPCs (`235–240`):
  post-swap-offer <xcr> <asset> <amt> [timelock_secs]
                                      Post cross-chain HTLC atomic swap offer (saves secret owner-only)
  accept-swap-offer <offer_id_64hex>  Accept an active on-chain atomic swap offer (RPC 217)
  cancel-swap-offer <offer_id_64hex>  Cancel your active on-chain atomic swap offer (RPC 218)
  fiat-escrow-lock <buyer_pk_66hex> <trade_xcr> [--buyer-address <addr>] [--bond <xcr>] [--mediator <66hex>] [--label <text>]
                                      Lock 2-of-3 CredScript fiat escrow vault (--mediator required on Mainnet)
  fiat-escrow-inspect <xcrfiat1_...>  Inspect & verify a 2-of-3 fiat escrow ticket for active network
  fiat-escrow-buyer-sign <xcrfiat1_...>
                                      Buyer: sign happy-path payout for a verified fiat escrow ticket
  fiat-escrow-release <xcrfiat1_...> [buyer_cosig_hex|-]
                                      Seller: verify buyer co-sig and release 2-of-3 fiat escrow ('-'/omitted reads stdin)
  offline-set-aside <xcr> [days]      Lock XCR into an offline allowance (1, 3, 7, or 30 days)
  offline-pay <to> <xcr>              Sign an xcroffline1_... payment offline (zero network)
  offline-accept <xcroffline1_...|->  Verify & accept an incoming offline payment
  offline-list                        List local offline allowances, receipts & relay outbox
  offline-refresh                     Sync offline allowances, claims & relay outbox with node
  offline-relay-sign <to> <xcr>       Sign an xcrrelay1_... payment offline for store-and-forward
  offline-relay-submit <code|->       Verify & submit an xcrrelay1_.../xcroffline1_... payment (no wallet)
  build-holder-signal <version> <yes|no> [--position <N>] [--out <path>] [--spent-nullifiers-file <path>]
                                      Prove PQ-128 constitutional holder-consent signal
  submit-holder-signal <--file <path> | --hex <hex> | <hex>>
                                      Submit a sealed holder-consent signal to local node (RPC 219)
  holder-tally <--version <N> | --proposal-id <64-hex> | <version_or_64hex>>
                                      Query constitutional holder-consent tally (RPC 220)
  fee-market                          Query elastic fee-market lane floors (RPC 237)
  work-credit-rate                    Query work-per-credit EMA rate & latest epoch totals (RPC 235)
  state-commitment                    Query active epoch versioned state commitment (RPC 236)
  transport-locators [node_address]   Query signed transport locator records (RPC 238)
  submit-locality-bridge --source-zone <u32> --target-zone <u32> --epoch <u64> --amount <xcr> [--claimable <xcr>] --state-root <64hex> [--locator-hex <hex>]
                                      Submit admin-authenticated cross-zone bridge commit (RPC 239)
  locality-bridge-status <nullifier_64hex>
                                      Query cross-zone locality bridge delivery status (RPC 240)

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

/// Parses interactive launch flags (`--wallet`, `--miner`/`--node`, `--no-rain`, `--snapshot`,
/// `--app`/`--window`/`--desktop`, `--tui`/`--terminal`), returning
/// `Some((tab, no_rain, snapshot, launch_mode))` or `None` on unknown/conflicting flags.
pub(crate) fn parse_tui_launch_args_with_mode(
    args: &[&str],
) -> Option<(AppTab, bool, bool, LaunchMode)> {
    let mut tab: Option<AppTab> = None;
    let mut no_rain = false;
    let mut snapshot = false;
    let mut mode: Option<LaunchMode> = None;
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
            "--app" | "--window" | "--desktop" => {
                if mode.is_some_and(|m| m != LaunchMode::DesktopApp) {
                    return None;
                }
                mode = Some(LaunchMode::DesktopApp);
            }
            "--tui" | "--terminal" => {
                if mode.is_some_and(|m| m != LaunchMode::TerminalTui) {
                    return None;
                }
                mode = Some(LaunchMode::TerminalTui);
            }
            "--no-rain" => {
                no_rain = true;
            }
            "--snapshot" => {
                snapshot = true;
            }
            _ => return None,
        }
    }
    Some((
        tab.unwrap_or(AppTab::Wallet),
        no_rain,
        snapshot,
        mode.unwrap_or(LaunchMode::Auto),
    ))
}

#[cfg(test)]
pub(crate) fn parse_tui_launch_args_full(args: &[&str]) -> Option<(AppTab, bool, bool)> {
    let (tab, no_rain, snapshot, _) = parse_tui_launch_args_with_mode(args)?;
    Some((tab, no_rain, snapshot))
}

#[cfg(test)]
pub(crate) fn parse_tui_launch_args(args: &[&str]) -> Option<(AppTab, bool)> {
    let (tab, no_rain, snapshot) = parse_tui_launch_args_full(args)?;
    (!snapshot).then_some((tab, no_rain))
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DailyLimitCliAction {
    Status,
    Set(String),
    Cancel,
}

pub(crate) fn parse_daily_limit_args(args: &[&str]) -> Result<DailyLimitCliAction, ()> {
    match args {
        [] | ["status" | "show"] => Ok(DailyLimitCliAction::Status),
        ["cancel" | "keep"] => Ok(DailyLimitCliAction::Cancel),
        ["set", "--unlimited" | "--no-limit" | "--none"] => {
            Ok(DailyLimitCliAction::Set("unlimited".to_owned()))
        }
        ["set", "--amount", val] if !val.trim().is_empty() => {
            Ok(DailyLimitCliAction::Set((*val).to_owned()))
        }
        ["set", val] if !val.trim().is_empty() => {
            if let Some(rest) = val.strip_prefix("--amount=") {
                if rest.trim().is_empty() {
                    return Err(());
                }
                Ok(DailyLimitCliAction::Set(rest.to_owned()))
            } else if !val.starts_with('-') {
                Ok(DailyLimitCliAction::Set((*val).to_owned()))
            } else {
                Err(())
            }
        }
        ["--unlimited" | "--no-limit" | "--none"] => {
            Ok(DailyLimitCliAction::Set("unlimited".to_owned()))
        }
        ["--amount", val] if !val.trim().is_empty() => {
            Ok(DailyLimitCliAction::Set((*val).to_owned()))
        }
        _ => Err(()),
    }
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
    if let Some((tab, no_rain, snapshot, launch_mode)) = parse_tui_launch_args_with_mode(&arg_refs) {
        let mut opts = TuiOptions::from_env(no_rain);
        opts.snapshot = snapshot;
        if launch_mode != LaunchMode::Auto {
            opts.launch_mode = launch_mode;
        }
        return run_tui_with_options(tab, opts);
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
            let layout = Layout::from_env().with_live_server_node_dir();
            match xcr_console_node::start_detached_at(&layout, &exe) {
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
            let json = match args.next() {
                None => false,
                Some("--json") if args.next().is_none() => true,
                Some(bad) => {
                    return print_cli_error(&format!("unexpected flag '{bad}' for 'status'"));
                }
            };
            let layout = Layout::from_env().with_live_server_node_dir();
            let st = xcr_console_node::status_at(&layout);
            let cutover = (!st.running)
                .then(|| xcr_console_node::detect_cutover_testnet_daemon(&layout))
                .flatten();
            if json {
                println!("{}", format_status_json(&st, cutover.as_ref()));
            } else if st.running {
                match st.pid {
                    Some(pid) => println!("running pid={pid}"),
                    None => println!("running"),
                }
            } else if let Some(cutover) = cutover {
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
            let json = match args.next() {
                None => false,
                Some("--json") if args.next().is_none() => true,
                Some(bad) => {
                    return print_cli_error(&format!("unexpected flag '{bad}' for 'address'"));
                }
            };
            cli_print_address(json)
        }
        Some("balance") => {
            let json = match args.next() {
                None => false,
                Some("--json") if args.next().is_none() => true,
                Some(bad) => {
                    return print_cli_error(&format!("unexpected flag '{bad}' for 'balance'"));
                }
            };
            cli_print_balance(json)
        }
        Some("send" | "pay") => {
            let rest: Vec<&str> = args.collect();
            let Ok(parsed) = parse_send_args(&rest) else {
                return print_usage();
            };
            cli_send(&parsed)
        }
        Some("send-compact") => {
            let (Some(to), Some(amt)) = (args.next(), args.next()) else {
                return print_usage();
            };
            let memo = args.next().unwrap_or("");
            if args.next().is_some() {
                return print_usage();
            }
            cli_send_compact(to, amt, memo)
        }
        Some("pay-this-wallet") => {
            let force = match args.next() {
                None => false,
                Some("--force") if args.next().is_none() => true,
                _ => return print_usage(),
            };
            cli_pay_this_wallet(force)
        }
        Some("handle-pins") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_handle_pins()
        }
        Some("approve-handle-pin" | "approve-handle") => {
            let Some(handle) = args.next() else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_approve_handle_pin(handle)
        }
        Some("corroborate-handle") => {
            let Some(handle) = args.next() else {
                return print_usage();
            };
            let peers: Vec<&str> = args.collect();
            if peers.len() < 2 {
                return print_usage();
            }
            cli_corroborate_handle(handle, &peers)
        }
        Some("sponsor-fee") => {
            let (Some(beneficiary), Some(max_fee)) = (args.next(), args.next()) else {
                return print_usage();
            };
            let valid_secs = match args.next() {
                None => 3_600u64,
                Some(raw) => match raw.parse::<u64>() {
                    Ok(s) if s > 0 && args.next().is_none() => s,
                    _ => return print_usage(),
                },
            };
            cli_sponsor_fee(beneficiary, max_fee, valid_secs)
        }
        Some("verify-sponsor") => {
            let voucher = args.next();
            if args.next().is_some() {
                return print_usage();
            }
            cli_verify_sponsor(voucher)
        }
        Some("sponsor-register-account") => {
            let rest: Vec<&str> = args.collect();
            let Ok(parsed) = parse_sponsor_register_account_args(&rest) else {
                return print_usage();
            };
            cli_sponsor_register_account(&parsed)
        }
        Some("sponsor-register-handle") => {
            let rest: Vec<&str> = args.collect();
            let Ok(parsed) = parse_sponsor_register_handle_args(&rest) else {
                return print_usage();
            };
            cli_sponsor_register_handle(&parsed)
        }
        Some("heartbeat-schedule") => {
            let rest: Vec<&str> = args.collect();
            let Ok(parsed) = parse_heartbeat_schedule_args(&rest) else {
                return print_usage();
            };
            cli_heartbeat_schedule(&parsed)
        }
        Some("heartbeat-submit") => {
            let Some(path) = args.next() else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_heartbeat_submit(path)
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
            let Some(target) = args.next() else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_mine_to(target)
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
            let json = match args.next() {
                None => false,
                Some("--json") if args.next().is_none() => true,
                Some(bad) => {
                    return print_cli_error(&format!("unexpected flag '{bad}' for 'readiness'"));
                }
            };
            cli_readiness(json)
        }
        Some("pair-receive") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_pair_receive_args(&rest) else {
                return print_usage();
            };
            cli_pair_receive(&opts)
        }
        Some("pair-approve") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_pair_approve_args(&rest) else {
                return print_usage();
            };
            cli_pair_approve(&opts)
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
        Some("scan-pool") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_scan_pool_args(&rest) else {
                return print_usage();
            };
            cli_scan_pool(&opts)
        }
        Some("consolidate-pool") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_consolidate_pool_args(&rest) else {
                return print_usage();
            };
            cli_consolidate_pool(&opts)
        }
        Some("revive-pool-note" | "revive-era") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_revive_pool_note_args(&rest) else {
                return print_usage();
            };
            cli_revive_pool_note(&opts)
        }
        Some("emergency-exit-pool" | "emergency-exit") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_emergency_exit_pool_args(&rest) else {
                return print_usage();
            };
            cli_emergency_exit_pool(&opts)
        }
        Some("rotate-pq" | "rotate-slh-dsa") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_rotate_pq_args(&rest) else {
                return print_usage();
            };
            cli_rotate_pq(&opts)
        }
        Some("sync-account-binding") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_sync_account_binding()
        }
        Some("escape-rotate") => {
            let rest: Vec<&str> = args.collect();
            let Ok(action) = parse_escape_rotate_args(&rest) else {
                return print_usage();
            };
            cli_escape_rotate(&action)
        }
        Some("replace-escape-key") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_replace_escape_key_args(&rest) else {
                return print_usage();
            };
            cli_replace_escape_key(&opts)
        }
        Some("guardian-stateless" | "stateless-guardian") => {
            let rest: Vec<&str> = args.collect();
            let Ok(action) = parse_guardian_stateless_args(&rest) else {
                return print_usage();
            };
            cli_guardian_stateless(action)
        }
        Some("authorize-stateless-guardian") => {
            let rest: Vec<&str> = args.collect();
            let Ok(msg_bytes) = parse_authorize_guardian_args(&rest) else {
                return print_usage();
            };
            cli_authorize_stateless_guardian(&msg_bytes)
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
        Some("stealth-view-key") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_stealth_view_key()
        }
        Some("scan-stealth-options") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_scan_stealth_options_args(&rest) else {
                return print_usage();
            };
            cli_scan_stealth_options(&opts)
        }
        Some("reset-stealth-cursor") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_reset_stealth_cursor()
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
        Some("daily-limit") => {
            let rest: Vec<&str> = args.collect();
            let Ok(action) = parse_daily_limit_args(&rest) else {
                return print_usage();
            };
            cli_daily_limit(action)
        }
        Some("post-swap-offer") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_post_swap_offer_args(&rest) else {
                return print_usage();
            };
            cli_post_swap_offer(&opts)
        }
        Some("accept-swap-offer") => {
            let Some(offer_id) = args.next() else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_accept_swap_offer(offer_id)
        }
        Some("cancel-swap-offer") => {
            let Some(offer_id) = args.next() else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_cancel_swap_offer(offer_id)
        }
        Some("fiat-escrow-lock") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_fiat_escrow_lock_args(&rest) else {
                return print_usage();
            };
            cli_fiat_escrow_lock(&opts)
        }
        Some("fiat-escrow-inspect") => {
            let Some(ticket) = args.next() else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_fiat_escrow_inspect(ticket)
        }
        Some("fiat-escrow-buyer-sign") => {
            let Some(ticket) = args.next() else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_fiat_escrow_buyer_sign(ticket)
        }
        Some("fiat-escrow-release") => {
            let Some(ticket) = args.next() else {
                return print_usage();
            };
            let cosig_arg = args.next();
            if args.next().is_some() {
                return print_usage();
            }
            cli_fiat_escrow_release(ticket, cosig_arg)
        }
        Some("offline-set-aside") => {
            let Some(amount) = args.next() else {
                return print_usage();
            };
            let days = match args.next() {
                None => 7u64,
                Some(raw) => match raw.parse::<u64>() {
                    Ok(d) if matches!(d, 1 | 3 | 7 | 30) && args.next().is_none() => d,
                    _ => return print_usage(),
                },
            };
            cli_offline_set_aside(amount, days)
        }
        Some("offline-pay") => {
            let (Some(to), Some(amount)) = (args.next(), args.next()) else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_offline_pay(to, amount)
        }
        Some("offline-accept") => {
            let code_arg = args.next();
            if args.next().is_some() {
                return print_usage();
            }
            cli_offline_accept(code_arg)
        }
        Some("offline-list") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_offline_list()
        }
        Some("offline-refresh") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_offline_refresh()
        }
        Some("offline-relay-sign") => {
            let (Some(to), Some(amount)) = (args.next(), args.next()) else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_offline_relay_sign(to, amount)
        }
        Some("offline-relay-submit") => {
            let code_arg = args.next();
            if args.next().is_some() {
                return print_usage();
            }
            cli_offline_relay_submit(code_arg)
        }
        Some("build-holder-signal" | "holder-signal") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_build_holder_signal_args(&rest) else {
                return print_usage();
            };
            cli_build_holder_signal(&opts)
        }
        Some("submit-holder-signal") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_submit_holder_signal_args(&rest) else {
                return print_usage();
            };
            cli_submit_holder_signal(&opts)
        }
        Some("holder-tally") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_holder_tally_args(&rest) else {
                return print_usage();
            };
            cli_holder_tally(&opts)
        }
        Some("fee-market") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_fee_market()
        }
        Some("work-credit-rate") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_work_credit_rate()
        }
        Some("state-commitment") => {
            if args.next().is_some() {
                return print_usage();
            }
            cli_state_commitment()
        }
        Some("transport-locators") => {
            let node_filter = args.next();
            if args.next().is_some() {
                return print_usage();
            }
            cli_transport_locators(node_filter)
        }
        Some("submit-locality-bridge") => {
            let rest: Vec<&str> = args.collect();
            let Ok(opts) = parse_submit_locality_bridge_args(&rest) else {
                return print_usage();
            };
            cli_submit_locality_bridge(&opts)
        }
        Some("locality-bridge-status") => {
            let Some(nf_hex) = args.next() else {
                return print_usage();
            };
            if args.next().is_some() {
                return print_usage();
            }
            cli_locality_bridge_status(nf_hex)
        }
        Some("-h" | "--help" | "help") => {
            println!("{}", usage_text());
            ExitCode::SUCCESS
        }
        Some(unknown) => print_cli_error(&format!("unknown command or flag '{unknown}'")),
        None => print_cli_error("invalid command arguments"),
    }
}

/// Prints a concise 2-line error + hint instead of dumping 140 lines of usage on typos/unknown flags.
pub(crate) fn format_cli_error_message(reason: &str) -> String {
    format!(
        "error: {}\nRun 'xcr-console --help' for usage.",
        sanitize_untrusted_text(reason)
    )
}

fn print_cli_error(reason: &str) -> ExitCode {
    eprintln!("{}", format_cli_error_message(reason));
    ExitCode::from(2)
}

fn print_usage() -> ExitCode {
    print_cli_error("invalid arguments")
}

/// Minimal zero-dependency JSON string escaper for `--json` read-only CLI inspection output.
pub(crate) fn json_escape(raw: &str) -> String {
    let clean = sanitize_untrusted_text(raw);
    let mut out = String::with_capacity(clean.len() + 2);
    out.push('"');
    for ch in clean.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(v: Option<&str>) -> String {
    match v {
        Some(s) => json_escape(s),
        None => "null".to_owned(),
    }
}

pub(crate) fn format_status_json(
    st: &xcr_console_node::NodeStatus,
    cutover: Option<&xcr_console_node::CutoverDaemonInfo>,
) -> String {
    let running = st.running || cutover.is_some();
    let pid_json = st
        .pid
        .or_else(|| cutover.and_then(|c| c.pid))
        .map_or_else(|| "null".to_owned(), |p| p.to_string());
    let rpc_str = st.rpc.map(|a| a.to_string());
    let cutover_dir = cutover.map(|c| c.data_dir.display().to_string());
    format!(
        "{{\"running\":{running},\"pid\":{pid_json},\"network\":{},\"rpc\":{},\"reward_routing\":{},\"cutover_testnet_dir\":{}}}",
        json_escape(&st.network),
        json_opt_str(rpc_str.as_deref()),
        json_escape(&st.reward_line),
        json_opt_str(cutover_dir.as_deref()),
    )
}

pub(crate) fn format_address_json(info: &ReceiveInfo, scheme_badge: Option<&str>) -> String {
    format!(
        "{{\"handle\":{},\"short_code\":{},\"shielded\":{},\"address\":{},\"stealth\":{},\"signing_scheme\":{}}}",
        json_opt_str(info.handle.as_deref()),
        json_opt_str(info.short_code.as_deref()),
        json_opt_str(info.shielded.as_deref()),
        json_escape(&info.address),
        json_opt_str(info.stealth.as_deref()),
        json_opt_str(scheme_badge),
    )
}

pub(crate) fn format_balance_json(network: &str, profile: &str, summary_line: &str) -> String {
    format!(
        "{{\"network\":{},\"profile\":{},\"summary\":{}}}",
        json_escape(network),
        json_escape(profile),
        json_escape(summary_line),
    )
}

pub(crate) fn format_readiness_json(report: &xcr_console_node::ReadinessReport) -> String {
    let checks: Vec<String> = report
        .checks
        .iter()
        .map(|c| {
            format!(
                "{{\"label\":{},\"ok\":{},\"detail\":{}}}",
                json_escape(c.label),
                c.ok,
                json_escape(&c.detail)
            )
        })
        .collect();
    format!(
        "{{\"network\":{},\"all_ready\":{},\"checks\":[{}]}}",
        json_escape(&report.network),
        report.all_ready,
        checks.join(","),
    )
}

pub(crate) fn format_cli_address_lines(info: &ReceiveInfo) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(handle) = &info.handle {
        out.push(format!("Handle: {}", sanitize_untrusted_text(handle)));
    }
    if let Some(short_code) = &info.short_code {
        out.push(sanitize_untrusted_text(short_code));
    }
    if let Some(shielded) = &info.shielded {
        out.push(sanitize_untrusted_text(shielded));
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

fn cli_print_address(json: bool) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    if wallet_ops::is_active_profile_watch_only(&layout) {
        let empty = xcr_sdk::ZeroizingPassphrase::new(String::new());
        return match wallet_ops::receive_address(&layout, &empty) {
            Ok(info) => {
                if json {
                    println!("{}", format_address_json(&info, Some("watch-only")));
                } else {
                    for line in format_cli_address_lines(&info) {
                        println!("{line}");
                    }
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
            let badge = wallet_ops::active_account_scheme_badge(&layout, role);
            if json {
                println!("{}", format_address_json(&info, Some(&badge)));
            } else {
                for line in format_cli_address_lines(&info) {
                    println!("{line}");
                }
                println!("Signing scheme: {}", sanitize_untrusted_text(&badge));
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_print_balance(json: bool) -> ExitCode {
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
            if json {
                let profile = wallet_ops::active_profile_name(&layout);
                println!(
                    "{}",
                    format_balance_json(&layout.network_name(), &profile, &line)
                );
            } else {
                println!("{}", sanitize_untrusted_text(&line));
            }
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
        GuardianCliAction::Status => match wallet_ops::guardian_status_summary(&layout, &secret) {
            Ok(summary) => {
                println!("{}", sanitize_untrusted_text(&summary.summary));
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                ExitCode::from(1)
            }
        },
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
    match wallet_ops::stealth_address_v4(&layout, &secret) {
        Ok((_meta, uri)) => {
            println!("{}", sanitize_untrusted_text(&uri));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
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

fn print_console_daily_limit_policy(policy: &wallet_ops::DailyLimitPolicy) {
    let now = current_unix_secs();
    println!(
        "Active Daily Limit : {}",
        sanitize_untrusted_text(&wallet_ops::format_daily_limit(policy.active_limit))
    );
    if let Some(p) = policy.pending {
        let rem = p.activates_at_unix.saturating_sub(now);
        println!(
            "Pending Increase   : {} (in {}, activates at {})",
            sanitize_untrusted_text(&wallet_ops::format_daily_limit(p.target_limit)),
            sanitize_untrusted_text(&wallet_ops::format_cooldown_remaining(rem)),
            sanitize_untrusted_text(&wallet_ops::format_utc_timestamp(p.activates_at_unix)),
        );
        println!(
            "Tip                : run `xcr-console daily-limit cancel` if this increase was not authorized."
        );
    } else {
        println!("Pending Increase   : none");
    }
}

fn cli_daily_limit(action: DailyLimitCliAction) -> ExitCode {
    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match action {
        DailyLimitCliAction::Status => {
            match wallet_ops::wallet_daily_limit_status(&layout, &secret) {
                Ok(policy) => {
                    print_console_daily_limit_policy(&policy);
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    ExitCode::from(1)
                }
            }
        }
        DailyLimitCliAction::Set(raw_spec) => {
            match wallet_ops::wallet_set_daily_limit(&layout, &secret, &raw_spec) {
                Ok(policy) => {
                    if let Some(p) = policy.pending {
                        println!(
                            "24-hour cooling-down period started: active daily limit remains {} until {}.",
                            sanitize_untrusted_text(&wallet_ops::format_daily_limit(
                                policy.active_limit
                            )),
                            sanitize_untrusted_text(&wallet_ops::format_utc_timestamp(
                                p.activates_at_unix
                            )),
                        );
                    } else {
                        println!(
                            "Daily spending limit updated immediately to {}.",
                            sanitize_untrusted_text(&wallet_ops::format_daily_limit(
                                policy.active_limit
                            )),
                        );
                    }
                    print_console_daily_limit_policy(&policy);
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    ExitCode::from(1)
                }
            }
        }
        DailyLimitCliAction::Cancel => {
            match wallet_ops::wallet_cancel_daily_limit(&layout, &secret) {
                Ok((policy, cancelled)) => {
                    if cancelled {
                        println!("Cancelled pending daily spending limit increase.");
                    } else {
                        println!("No pending daily spending limit increase was active.");
                    }
                    print_console_daily_limit_policy(&policy);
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
    // `[MEDIUM-4]` / `[LOW-1]`: Fail closed before prompting if secrets were passed via CLI argv.
    if !(trailing_args.is_empty() || trailing_args == ["-"]) {
        eprintln!(
            "Refused: passing recovery words or backup plates on the command line exposes secrets in shell history and process listings. Omit them for a hidden prompt or pass '-' to read from stdin."
        );
        return ExitCode::from(1);
    }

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

    let Some(backup_phrase) = xcr_console_sys::read_secret_line_with_cap(
        "24 recovery words or RS(44,36) Century Backup plate: ",
        xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
    ) else {
        return ExitCode::from(1);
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

fn cli_mine_to(target: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let result = if wallet_ops::any_wallet_exists(&layout) {
        let secret = match prompt_unlock_active(&layout) {
            Ok(s) => s,
            Err(code) => return code,
        };
        wallet_ops::set_reward_split_policy(&layout, &secret, target)
    } else {
        wallet_ops::watch_and_mine_target(&layout, target)
    };
    match result {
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

fn cli_readiness(json: bool) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let report = xcr_console_node::check_readiness(&layout);
    if json {
        println!("{}", format_readiness_json(&report));
    } else {
        print!("{}", report.format_plain());
    }
    if report.all_ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SendCliArgs {
    pub(crate) to: String,
    pub(crate) amount: String,
    pub(crate) memo: String,
    pub(crate) allow_public: bool,
    pub(crate) sponsor_voucher: Option<String>,
}

pub(crate) fn parse_send_args(args: &[&str]) -> Result<SendCliArgs, ()> {
    let mut allow_public = false;
    let mut sponsor_voucher: Option<String> = None;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--public" => {
                allow_public = true;
                i += 1;
            }
            "--sponsor" => {
                let Some(&v) = args.get(i + 1) else {
                    return Err(());
                };
                if v.trim().is_empty() || sponsor_voucher.is_some() {
                    return Err(());
                }
                sponsor_voucher = Some(v.trim().to_owned());
                i += 2;
            }
            arg if arg.starts_with("--sponsor=") => {
                let v = arg.trim_start_matches("--sponsor=").trim();
                if v.is_empty() || sponsor_voucher.is_some() {
                    return Err(());
                }
                sponsor_voucher = Some(v.to_owned());
                i += 1;
            }
            other if other.starts_with("--") => return Err(()),
            other => {
                pos.push(other);
                i += 1;
            }
        }
    }
    if !(2..=3).contains(&pos.len()) {
        return Err(());
    }
    Ok(SendCliArgs {
        to: pos[0].to_owned(),
        amount: pos[1].to_owned(),
        memo: pos.get(2).copied().unwrap_or("").to_owned(),
        allow_public,
        sponsor_voucher,
    })
}

fn cli_send(parsed: &SendCliArgs) -> ExitCode {
    // IFR-06: NEVER silently verify-and-discard a `--sponsor` voucher on `send`.
    // Sponsored vouchers fund zero-balance account / @handle onboarding via RPC 221 & 222.
    if parsed.sponsor_voucher.is_some() {
        eprintln!(
            "Refused: IFR-06 fee-sponsorship vouchers (`xcrsponsor1:...`) sponsor zero-balance account and @handle onboarding, not arbitrary `send` transfers.\n\
             Use `xcr-console sponsor-register-account <voucher>` (RPC 221) or `xcr-console sponsor-register-handle <@handle.xcr> <voucher>` (RPC 222), or omit `--sponsor` to send normally."
        );
        return ExitCode::from(2);
    }
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let res = if parsed.allow_public {
        wallet_ops::send_payment_with_choice(
            &layout,
            &secret,
            &parsed.to,
            &parsed.amount,
            &parsed.memo,
            true,
        )
    } else {
        wallet_ops::send_payment(&layout, &secret, &parsed.to, &parsed.amount, &parsed.memo)
    };
    match res {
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

fn cli_handle_pins() -> ExitCode {
    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::list_handle_pins(&layout, &secret) {
        Ok(pins) if pins.is_empty() => {
            println!("No @handle.xcr TOFU key pins recorded yet.");
            ExitCode::SUCCESS
        }
        Ok(pins) => {
            for p in pins {
                println!(
                    "{}\t@{}.xcr\towner={}\tmeta={}\tepoch={}",
                    sanitize_untrusted_text(&p.network),
                    sanitize_untrusted_text(&p.normalized_name),
                    sanitize_untrusted_text(&p.owner_hex),
                    sanitize_untrusted_text(&p.stealth_meta_id_hex),
                    p.owner_since_epoch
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

fn cli_approve_handle_pin(raw_handle: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::approve_handle_pin(&layout, &secret, raw_handle) {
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

fn cli_corroborate_handle(raw_handle: &str, peer_specs: &[&str]) -> ExitCode {
    let layout = Layout::from_env();
    let mut peers = Vec::with_capacity(peer_specs.len());
    for spec in peer_specs {
        match spec.trim().parse::<std::net::SocketAddr>() {
            Ok(addr) => peers.push(addr),
            Err(_) => {
                eprintln!(
                    "Invalid peer SocketAddr '{}' (expected host:port, e.g. 127.0.0.1:9501).",
                    sanitize_untrusted_text(spec)
                );
                return ExitCode::from(2);
            }
        }
    }
    match wallet_ops::corroborate_handle_peers(&layout, raw_handle, &peers) {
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

fn cli_sponsor_fee(beneficiary: &str, max_fee: &str, valid_secs: u64) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::issue_fee_sponsorship_voucher(
        &layout,
        &secret,
        beneficiary,
        max_fee,
        valid_secs,
    ) {
        Ok(voucher) => {
            println!("{}", sanitize_untrusted_text(&voucher));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

/// Resolves a large post-quantum CLI bundle argument (`xcrsponsor1:` ~40 KiB, `SLH-DSA-256s`
/// ~60 KiB hex co-signature, etc.) from either an explicit CLI string or stdin when `None`/`"-"`
/// is passed (preventing Windows' 32 KiB `CreateProcess` command-line truncation).
fn resolve_bundle_or_stdin(
    arg: Option<&str>,
    prompt: &str,
) -> Option<xcr_sdk::ZeroizingPassphrase> {
    match arg {
        None | Some("-") => xcr_console_sys::read_secret_line_with_cap(
            prompt,
            xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
        ),
        Some(raw) => Some(xcr_sdk::ZeroizingPassphrase::new(raw.to_owned())),
    }
}

fn cli_verify_sponsor(voucher_arg: Option<&str>) -> ExitCode {
    let layout = Layout::from_env();
    let Some(voucher_uri) =
        resolve_bundle_or_stdin(voucher_arg, "Sponsor voucher (xcrsponsor1:...): ")
    else {
        return ExitCode::from(1);
    };
    match wallet_ops::verify_fee_sponsorship_voucher(&layout, voucher_uri.as_str()) {
        Ok(v) => {
            println!(
                "VALID sponsor={} beneficiary={} max_fee={} expires={}",
                xcr_sdk::format_payable_address(&v.sponsor),
                xcr_sdk::format_payable_address(&v.beneficiary),
                wallet_ops::format_exact_xcr(Amount::from_bits(v.max_fee_bits)),
                v.expires_unix
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeartbeatScheduleCliArgs {
    pub(crate) first_epoch: u64,
    pub(crate) interval_epochs: u64,
    pub(crate) count: usize,
    pub(crate) out_path: String,
}

pub(crate) fn parse_heartbeat_schedule_args(args: &[&str]) -> Result<HeartbeatScheduleCliArgs, ()> {
    if args.len() != 4 {
        return Err(());
    }
    let first_epoch = args[0].parse::<u64>().map_err(|_| ())?;
    let interval_epochs = args[1].parse::<u64>().map_err(|_| ())?;
    let count = args[2].parse::<usize>().map_err(|_| ())?;
    let out_path = args[3].trim();
    if interval_epochs < 60 || !(1..=120).contains(&count) || out_path.is_empty() {
        return Err(());
    }
    Ok(HeartbeatScheduleCliArgs {
        first_epoch,
        interval_epochs,
        count,
        out_path: out_path.to_owned(),
    })
}

fn cli_heartbeat_schedule(parsed: &HeartbeatScheduleCliArgs) -> ExitCode {
    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::export_presigned_heartbeats(
        &layout,
        &secret,
        parsed.first_epoch,
        parsed.interval_epochs,
        parsed.count,
        std::path::Path::new(&parsed.out_path),
    ) {
        Ok(n) => {
            println!(
                "Exported {n} pre-signed watch-only XCRHBS01 heartbeat(s) to {} (0 secret keys in file).",
                sanitize_untrusted_text(&parsed.out_path)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_heartbeat_submit(schedule_path: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::submit_due_presigned_heartbeat(&layout, std::path::Path::new(schedule_path)) {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PairReceiveCliOpts {
    pub(crate) desired_handle: Option<String>,
    pub(crate) expected_sender: Option<String>,
}

pub(crate) fn parse_pair_receive_args(args: &[&str]) -> Result<PairReceiveCliOpts, ()> {
    let mut desired_handle: Option<String> = None;
    let mut expected_sender: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--sender" => {
                let Some(&s) = args.get(i + 1) else {
                    return Err(());
                };
                if s.trim().is_empty() || expected_sender.is_some() {
                    return Err(());
                }
                expected_sender = Some(s.trim().to_owned());
                i += 2;
            }
            arg if arg.starts_with("--sender=") => {
                let s = arg.trim_start_matches("--sender=").trim();
                if s.is_empty() || expected_sender.is_some() {
                    return Err(());
                }
                expected_sender = Some(s.to_owned());
                i += 1;
            }
            other if other.starts_with("--") => return Err(()),
            other => {
                if desired_handle.is_some() {
                    return Err(());
                }
                desired_handle = Some(other.to_owned());
                i += 1;
            }
        }
    }
    Ok(PairReceiveCliOpts {
        desired_handle,
        expected_sender,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PairApproveCliOpts {
    pub(crate) request_uri: String,
    pub(crate) full_seed: bool,
    pub(crate) trailing_words: Vec<String>,
}

pub(crate) fn parse_pair_approve_args(args: &[&str]) -> Result<PairApproveCliOpts, ()> {
    let mut full_seed = false;
    let mut rest: Vec<&str> = Vec::new();
    for &arg in args {
        if arg == "--full-seed" {
            full_seed = true;
        } else if arg.starts_with("--") {
            return Err(());
        } else {
            rest.push(arg);
        }
    }
    let Some(&req_uri) = rest.first() else {
        return Err(());
    };
    if req_uri.trim().is_empty() {
        return Err(());
    }
    Ok(PairApproveCliOpts {
        request_uri: req_uri.to_owned(),
        full_seed,
        trailing_words: rest[1..].iter().map(|s| (*s).to_owned()).collect(),
    })
}

fn cli_pair_receive(opts: &PairReceiveCliOpts) -> ExitCode {
    let layout = Layout::from_env();
    let receiver = wallet_ops::DevicePairingReceiver::new();
    println!("1. Confirm these 6 verification words on your existing wallet device:");
    println!(
        "   {}",
        sanitize_untrusted_text(receiver.verification_words())
    );
    println!("2. Run `xcr-console pair-approve <request>` on your existing device with:");
    println!("   {}", sanitize_untrusted_text(&receiver.request_uri()));
    let Some(bundle) = xcr_console_sys::read_secret_line_with_cap(
        "3. Paste xcrpaired2:... bundle: ",
        xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
    ) else {
        return ExitCode::from(1);
    };
    let Some(confirm_words) = xcr_console_sys::read_secret_line_plain(
        "4. Enter the 6 confirmation words (mutual SAS) shown on the approving device: ",
    ) else {
        return ExitCode::from(1);
    };
    let Some(first) =
        xcr_console_sys::read_secret_line_plain("5. Choose local passphrase (8+ chars): ")
    else {
        return ExitCode::from(1);
    };
    if let Err(err) = wallet_ops::parse_pin(first.as_str()) {
        eprintln!("{}", sanitize_untrusted_text(&err));
        return ExitCode::from(1);
    }
    let Some(second) = xcr_console_sys::read_secret_line_plain("6. Confirm local passphrase: ")
    else {
        return ExitCode::from(1);
    };
    if first.as_str() != second.as_str() {
        eprintln!("Passphrases did not match.");
        return ExitCode::from(1);
    }
    match wallet_ops::complete_device_pairing_into_profile(
        &layout,
        receiver,
        bundle.as_str(),
        confirm_words.as_str(),
        opts.expected_sender.as_deref(),
        opts.desired_handle.as_deref(),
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

fn cli_pair_approve(opts: &PairApproveCliOpts) -> ExitCode {
    // `[MEDIUM-4]` / `[LOW-1]`: Fail closed before prompting if 6-word SAS was passed via CLI argv.
    if !(opts.trailing_words.is_empty()
        || (opts.trailing_words.len() == 1 && opts.trailing_words[0] == "-"))
    {
        eprintln!(
            "Refused: passing pairing verification words on the command line exposes them in shell history and process listings. Omit them for a hidden prompt or pass '-' to read from stdin."
        );
        return ExitCode::from(1);
    }

    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let Some(six_words) =
        xcr_console_sys::read_secret_line_plain("Enter the 6 words shown on the new device: ")
    else {
        return ExitCode::from(1);
    };
    let res = if opts.full_seed {
        wallet_ops::approve_device_pairing_full_seed_for_active_wallet(
            &layout,
            &secret,
            &opts.request_uri,
            six_words.as_str(),
        )
    } else {
        wallet_ops::approve_device_pairing_for_active_wallet(
            &layout,
            &secret,
            &opts.request_uri,
            six_words.as_str(),
        )
    };
    match res {
        Ok(approved) => {
            let mode = if approved.scoped_grant {
                "scoped companion grant (25 XCR / 30d limit)"
            } else {
                "FULL MASTER SEED MIGRATION (--full-seed)"
            };
            println!("Mode:               {mode}");
            println!(
                "Sender address:     {}",
                sanitize_untrusted_text(&approved.sender_address)
            );
            if approved.account_address != approved.sender_address {
                println!(
                    "Account address:    {}",
                    sanitize_untrusted_text(&approved.account_address)
                );
            }
            println!(
                "Confirmation words: {}",
                sanitize_untrusted_text(&approved.confirmation_words)
            );
            println!("{}", sanitize_untrusted_text(&approved.bundle_uri));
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
    // `[MEDIUM-4]` / `[LOW-1]`: Fail closed if `xcrwatch1:...` view-key URI was passed via CLI argv.
    if !matches!(uri_arg, None | Some("-")) {
        eprintln!(
            "Refused: passing xcrwatch1:... on the command line exposes your stealth view key in shell history and process listings. Omit it for a hidden prompt or pass '-' to read from stdin."
        );
        return ExitCode::from(1);
    }

    let layout = Layout::from_env();
    let Some(uri) = xcr_console_sys::read_secret_line_with_cap(
        "Watch-only descriptor (xcrwatch1:...): ",
        xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
    ) else {
        return ExitCode::from(1);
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

/// Reads up to `max_bytes` from a local file without risking unbounded memory growth on hostile
/// files or FIFOs.
fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let f = File::open(path).map_err(|e| {
        format!(
            "Could not open '{}': {}",
            sanitize_untrusted_text(&path.display().to_string()),
            sanitize_untrusted_text(&e.to_string())
        )
    })?;
    let mut buf = Vec::new();
    let mut handle = f.take(max_bytes.saturating_add(1));
    handle
        .read_to_end(&mut buf)
        .map_err(|e| sanitize_untrusted_text(&e.to_string()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File '{}' exceeds the maximum allowed size of {} bytes.",
            sanitize_untrusted_text(&path.display().to_string()),
            max_bytes
        ));
    }
    Ok(buf)
}

fn read_bounded_utf8_file(path: &Path, max_bytes: u64) -> Result<String, String> {
    let bytes = read_bounded_file(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| {
        format!(
            "File '{}' is not valid UTF-8.",
            sanitize_untrusted_text(&path.display().to_string())
        )
    })
}

fn parse_spent_nullifiers_file(path: &Path) -> Result<Vec<[u8; 32]>, String> {
    let text = read_bounded_utf8_file(path, MAX_CLI_MANIFEST_FILE_BYTES)?;
    let mut out = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let arr = xcr_sdk::hex_decode_array::<32>(line).ok_or_else(|| {
            format!(
                "Invalid 64-hex pool nullifier at line {} of '{}'.",
                idx + 1,
                sanitize_untrusted_text(&path.display().to_string())
            )
        })?;
        out.push(arr);
    }
    Ok(out)
}

// ============================================================================================== //
// IFR-06 Sponsored Onboarding, Rotated Account & Escape Key Replacement (`C-30`)                 //
// ============================================================================================== //

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SponsorRegisterAccountCliOpts {
    pub(crate) voucher: String,
    pub(crate) daily_limit: Option<String>,
}

pub(crate) fn parse_sponsor_register_account_args(
    args: &[&str],
) -> Result<SponsorRegisterAccountCliOpts, ()> {
    let mut voucher: Option<String> = None;
    let mut daily_limit: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--daily-limit" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() || daily_limit.is_some() {
                    return Err(());
                }
                daily_limit = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--daily-limit=") => {
                let v = arg.trim_start_matches("--daily-limit=").trim();
                if v.is_empty() || daily_limit.is_some() {
                    return Err(());
                }
                daily_limit = Some(v.to_owned());
                i += 1;
            }
            other if other.starts_with("--") => return Err(()),
            pos => {
                if pos.trim().is_empty() || voucher.is_some() {
                    return Err(());
                }
                voucher = Some(pos.trim().to_owned());
                i += 1;
            }
        }
    }
    Ok(SponsorRegisterAccountCliOpts {
        voucher: voucher.ok_or(())?,
        daily_limit,
    })
}

fn cli_sponsor_register_account(opts: &SponsorRegisterAccountCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let Some(voucher) = resolve_bundle_or_stdin(
        Some(opts.voucher.as_str()),
        "Sponsor voucher (xcrsponsor1:...): ",
    ) else {
        return ExitCode::from(1);
    };
    match wallet_ops::sponsored_register_account(
        &layout,
        &secret,
        voucher.as_str(),
        opts.daily_limit.as_deref(),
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SponsorRegisterHandleCliOpts {
    pub(crate) handle: String,
    pub(crate) voucher: String,
    pub(crate) fee_override: Option<String>,
}

pub(crate) fn parse_sponsor_register_handle_args(
    args: &[&str],
) -> Result<SponsorRegisterHandleCliOpts, ()> {
    let mut pos: Vec<&str> = Vec::new();
    let mut fee_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--fee" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() || fee_override.is_some() {
                    return Err(());
                }
                fee_override = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--fee=") => {
                let v = arg.trim_start_matches("--fee=").trim();
                if v.is_empty() || fee_override.is_some() {
                    return Err(());
                }
                fee_override = Some(v.to_owned());
                i += 1;
            }
            other if other.starts_with("--") => return Err(()),
            val => {
                if val.trim().is_empty() {
                    return Err(());
                }
                pos.push(val.trim());
                i += 1;
            }
        }
    }
    if pos.len() != 2 {
        return Err(());
    }
    Ok(SponsorRegisterHandleCliOpts {
        handle: pos[0].to_owned(),
        voucher: pos[1].to_owned(),
        fee_override,
    })
}

fn cli_sponsor_register_handle(opts: &SponsorRegisterHandleCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let Some(voucher) = resolve_bundle_or_stdin(
        Some(opts.voucher.as_str()),
        "Sponsor voucher (xcrsponsor1:...): ",
    ) else {
        return ExitCode::from(1);
    };
    match wallet_ops::sponsored_register_handle(
        &layout,
        &secret,
        &opts.handle,
        voucher.as_str(),
        opts.fee_override.as_deref(),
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

fn cli_send_compact(to: &str, amt: &str, memo: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let binding = match wallet_ops::sync_account_binding(&layout, &secret) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            return ExitCode::from(1);
        }
    };
    match wallet_ops::send_compact_payment_for_account(&layout, &secret, &binding, to, amt, memo) {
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

fn cli_pay_this_wallet(force: bool) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = if wallet_ops::is_active_profile_watch_only(&layout) {
        xcr_sdk::ZeroizingPassphrase::new(String::new())
    } else {
        match prompt_unlock_active(&layout) {
            Ok(s) => s,
            Err(code) => return code,
        }
    };
    match wallet_ops::pay_this_wallet_with_override(&layout, &secret, force) {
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

fn cli_sync_account_binding() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::sync_account_binding(&layout, &secret) {
        Ok(binding) => {
            println!(
                "Account address: {}",
                xcr_sdk::format_payable_address(&binding.account_address)
            );
            println!(
                "Active scheme:   {}",
                sanitize_untrusted_text(wallet_ops::format_signature_scheme(binding.active_scheme))
            );
            println!("Rotated:         {}", binding.generation > 0);
            println!("Generation:      {}", binding.generation);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplaceEscapeKeyCliOpts {
    pub(crate) new_profile: String,
    pub(crate) use_shake256: bool,
}

pub(crate) fn parse_replace_escape_key_args(args: &[&str]) -> Result<ReplaceEscapeKeyCliOpts, ()> {
    let mut new_profile: Option<String> = None;
    let mut use_shake256 = true;
    for &arg in args {
        match arg {
            "--sha256" => use_shake256 = false,
            "--shake256" => use_shake256 = true,
            other if other.starts_with("--") => return Err(()),
            prof => {
                if prof.trim().is_empty() || new_profile.is_some() {
                    return Err(());
                }
                new_profile = Some(prof.trim().to_owned());
            }
        }
    }
    Ok(ReplaceEscapeKeyCliOpts {
        new_profile: new_profile.ok_or(())?,
        use_shake256,
    })
}

fn cli_replace_escape_key(opts: &ReplaceEscapeKeyCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let prompt = format!(
        "New escape-key profile '{}' passphrase or PIN: ",
        sanitize_untrusted_text(&opts.new_profile)
    );
    let Some(new_pin) = xcr_console_sys::read_secret_line_plain(&prompt) else {
        return ExitCode::from(1);
    };
    match wallet_ops::replace_escape_key(
        &layout,
        &secret,
        &opts.new_profile,
        &new_pin,
        opts.use_shake256,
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

// ============================================================================================== //
// Shielded Pool Maintenance, Stateless Guardian Auth & Stealth V4 CLI Commands                   //
// ============================================================================================== //

pub(crate) fn parse_scan_pool_args(args: &[&str]) -> Result<PoolScanOptions, ()> {
    let mut opts = PoolScanOptions::standard();
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--birthday-epoch" if i + 1 < args.len() => {
                opts.birthday_epoch = Some(args[i + 1].parse::<u64>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--birthday-epoch=") => {
                opts.birthday_epoch = Some(
                    arg.trim_start_matches("--birthday-epoch=")
                        .parse::<u64>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--start-index" if i + 1 < args.len() => {
                opts.birthday_start_index = Some(args[i + 1].parse::<u64>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--start-index=") => {
                opts.birthday_start_index = Some(
                    arg.trim_start_matches("--start-index=")
                        .parse::<u64>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--shard-hints" if i + 1 < args.len() => {
                let hints = parse_shard_hints_csv(args[i + 1])?;
                opts.shard_hints = Some(hints);
                i += 2;
            }
            arg if arg.starts_with("--shard-hints=") => {
                let hints = parse_shard_hints_csv(arg.trim_start_matches("--shard-hints="))?;
                opts.shard_hints = Some(hints);
                i += 1;
            }
            _ => return Err(()),
        }
    }
    Ok(opts)
}

fn parse_shard_hints_csv(csv: &str) -> Result<Vec<u16>, ()> {
    let mut hints = Vec::new();
    for raw in csv.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = trimmed.parse::<u16>().map_err(|_| ())?;
        hints.push(val);
    }
    if hints.is_empty() {
        return Err(());
    }
    Ok(hints)
}

fn cli_scan_pool(opts: &PoolScanOptions) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::scan_shielded_pool_with_options(&layout, &secret, opts) {
        Ok(view) => {
            let unspent_bits = view.unspent_value();
            let unspent_notes = view
                .notes
                .iter()
                .filter(|(_, _, s)| *s == Some(false))
                .count();
            println!(
                "Shielded Pool Balance: {} ({unspent_notes} unspent / {} total owned notes; global pool={})",
                wallet_ops::format_exact_xcr(Amount::from_bits(unspent_bits)),
                view.notes.len(),
                wallet_ops::format_exact_xcr(view.pool_balance)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConsolidatePoolCliOpts {
    pub(crate) target_max_notes: usize,
    pub(crate) batch_size: usize,
}

pub(crate) fn parse_consolidate_pool_args(args: &[&str]) -> Result<ConsolidatePoolCliOpts, ()> {
    let mut target_max_notes = 4usize;
    let mut batch_size = 16usize;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--target-max" if i + 1 < args.len() => {
                target_max_notes = args[i + 1].parse::<usize>().map_err(|_| ())?;
                i += 2;
            }
            arg if arg.starts_with("--target-max=") => {
                target_max_notes = arg
                    .trim_start_matches("--target-max=")
                    .parse::<usize>()
                    .map_err(|_| ())?;
                i += 1;
            }
            "--batch-size" if i + 1 < args.len() => {
                batch_size = args[i + 1].parse::<usize>().map_err(|_| ())?;
                i += 2;
            }
            arg if arg.starts_with("--batch-size=") => {
                batch_size = arg
                    .trim_start_matches("--batch-size=")
                    .parse::<usize>()
                    .map_err(|_| ())?;
                i += 1;
            }
            _ => return Err(()),
        }
    }
    if target_max_notes == 0 || batch_size == 0 || batch_size > 256 {
        return Err(());
    }
    Ok(ConsolidatePoolCliOpts {
        target_max_notes,
        batch_size,
    })
}

fn cli_consolidate_pool(opts: &ConsolidatePoolCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::consolidate_shielded_notes_batched(
        &layout,
        &secret,
        opts.target_max_notes,
        opts.batch_size,
    ) {
        Ok((view, report)) => {
            println!(
                "Shielded pool consolidated: waves={} txs={} notes_merged={} remaining_unspent={} balance={}",
                report.waves,
                report.transactions_submitted,
                report.notes_merged,
                report.remaining_unspent_notes,
                wallet_ops::format_exact_xcr(Amount::from_bits(view.unspent_value()))
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RevivePoolNoteCliOpts {
    pub(crate) manifest_path: String,
    pub(crate) position: Option<u64>,
    pub(crate) active_era: Option<u32>,
    pub(crate) recipient: Option<String>,
    pub(crate) memo: Option<String>,
}

pub(crate) fn parse_revive_pool_note_args(args: &[&str]) -> Result<RevivePoolNoteCliOpts, ()> {
    let mut manifest_path: Option<String> = None;
    let mut position: Option<u64> = None;
    let mut active_era: Option<u32> = None;
    let mut recipient: Option<String> = None;
    let mut memo: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--position" if i + 1 < args.len() => {
                position = Some(args[i + 1].parse::<u64>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--position=") => {
                position = Some(
                    arg.trim_start_matches("--position=")
                        .parse::<u64>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--active-era" if i + 1 < args.len() => {
                active_era = Some(args[i + 1].parse::<u32>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--active-era=") => {
                active_era = Some(
                    arg.trim_start_matches("--active-era=")
                        .parse::<u32>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--to" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() {
                    return Err(());
                }
                recipient = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--to=") => {
                let v = arg.trim_start_matches("--to=").trim();
                if v.is_empty() {
                    return Err(());
                }
                recipient = Some(v.to_owned());
                i += 1;
            }
            "--memo" if i + 1 < args.len() => {
                memo = Some(args[i + 1].to_owned());
                i += 2;
            }
            arg if arg.starts_with("--memo=") => {
                memo = Some(arg.trim_start_matches("--memo=").to_owned());
                i += 1;
            }
            other if other.starts_with("--") => return Err(()),
            pos => {
                if pos.trim().is_empty() || manifest_path.is_some() {
                    return Err(());
                }
                manifest_path = Some(pos.trim().to_owned());
                i += 1;
            }
        }
    }
    Ok(RevivePoolNoteCliOpts {
        manifest_path: manifest_path.ok_or(())?,
        position,
        active_era,
        recipient,
        memo,
    })
}

fn cli_revive_pool_note(opts: &RevivePoolNoteCliOpts) -> ExitCode {
    let text =
        match read_bounded_utf8_file(Path::new(&opts.manifest_path), MAX_CLI_MANIFEST_FILE_BYTES) {
            Ok(t) => t,
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                return ExitCode::from(1);
            }
        };
    let req = match wallet_ops::parse_revival_request_text(
        &text,
        opts.position,
        opts.active_era,
        opts.recipient.as_deref(),
        opts.memo.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            return ExitCode::from(2);
        }
    };
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::revive_retired_era_note(&layout, &secret, &req) {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmergencyExitPoolCliOpts {
    pub(crate) manifest_path: String,
    pub(crate) position: Option<u64>,
    pub(crate) amount_xcr: Option<String>,
    pub(crate) recipient: Option<String>,
}

pub(crate) fn parse_emergency_exit_pool_args(
    args: &[&str],
) -> Result<EmergencyExitPoolCliOpts, ()> {
    let mut manifest_path: Option<String> = None;
    let mut position: Option<u64> = None;
    let mut amount_xcr: Option<String> = None;
    let mut recipient: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--position" if i + 1 < args.len() => {
                position = Some(args[i + 1].parse::<u64>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--position=") => {
                position = Some(
                    arg.trim_start_matches("--position=")
                        .parse::<u64>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--amount" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() {
                    return Err(());
                }
                amount_xcr = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--amount=") => {
                let v = arg.trim_start_matches("--amount=").trim();
                if v.is_empty() {
                    return Err(());
                }
                amount_xcr = Some(v.to_owned());
                i += 1;
            }
            "--to" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() {
                    return Err(());
                }
                recipient = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--to=") => {
                let v = arg.trim_start_matches("--to=").trim();
                if v.is_empty() {
                    return Err(());
                }
                recipient = Some(v.to_owned());
                i += 1;
            }
            other if other.starts_with("--") => return Err(()),
            pos => {
                if pos.trim().is_empty() || manifest_path.is_some() {
                    return Err(());
                }
                manifest_path = Some(pos.trim().to_owned());
                i += 1;
            }
        }
    }
    Ok(EmergencyExitPoolCliOpts {
        manifest_path: manifest_path.ok_or(())?,
        position,
        amount_xcr,
        recipient,
    })
}

fn cli_emergency_exit_pool(opts: &EmergencyExitPoolCliOpts) -> ExitCode {
    let text =
        match read_bounded_utf8_file(Path::new(&opts.manifest_path), MAX_CLI_MANIFEST_FILE_BYTES) {
            Ok(t) => t,
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                return ExitCode::from(1);
            }
        };
    let req = match wallet_ops::parse_emergency_exit_request_text(
        &text,
        opts.position,
        opts.amount_xcr.as_deref(),
        opts.recipient.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            return ExitCode::from(2);
        }
    };
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::emergency_exit_pool_note(&layout, &secret, &req) {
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

pub(crate) fn parse_authorize_guardian_args(args: &[&str]) -> Result<Vec<u8>, ()> {
    match args {
        ["--hex", raw] => {
            let bytes = decode_hex_bytes(raw, MAX_REANNOUNCE_PAYLOAD_BYTES).ok_or(())?;
            if bytes.is_empty() {
                return Err(());
            }
            Ok(bytes)
        }
        [msg] if !msg.starts_with("--") && !msg.is_empty() => Ok(msg.as_bytes().to_vec()),
        _ => Err(()),
    }
}

fn cli_authorize_stateless_guardian(message: &[u8]) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::authorize_stateless_guardian(&layout, &secret, message) {
        Ok((pk, sig)) => {
            let mut tagged_pk = [0u8; 33];
            tagged_pk[0] = pk.scheme as u8;
            tagged_pk[1..].copy_from_slice(pk.merkle_root.as_bytes());
            let sig_bytes = sig.to_bytes();
            println!(
                "Guardian scheme: {}",
                sanitize_untrusted_text(wallet_ops::format_signature_scheme(pk.scheme))
            );
            println!("Guardian pubkey: {}", xcr_sdk::hex_encode(&tagged_pk));
            println!("Signature hex:   {}", xcr_sdk::hex_encode(&sig_bytes));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_stealth_view_key() -> ExitCode {
    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::stealth_view_key_v4(&layout, &secret) {
        Ok(vk) => {
            let meta = vk.meta_address();
            let uri = xcr_sdk::format_private_address(&meta.to_bytes());
            println!("V4 scan pubkey:   {}", xcr_sdk::hex_encode(&meta.scan_pub));
            println!("V4 spend pubkey:  {}", xcr_sdk::hex_encode(&meta.spend_pub));
            println!(
                "V4 pq spend root: {}",
                xcr_sdk::hex_encode(&meta.pq_spend_root)
            );
            println!("V4 stealth URI:   {}", sanitize_untrusted_text(&uri));
            println!("(Watch-only V4 view key derived in memory; zero spend secrets exposed.)");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScanStealthCliOpts {
    pub(crate) options: StealthScanOptions,
    pub(crate) claim_matches: bool,
}

pub(crate) fn parse_scan_stealth_options_args(args: &[&str]) -> Result<ScanStealthCliOpts, ()> {
    let mut options = StealthScanOptions::default();
    let mut claim_matches = false;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--claim" => {
                claim_matches = true;
                i += 1;
            }
            "--birthday-epoch" if i + 1 < args.len() => {
                options.birthday_epoch = Some(args[i + 1].parse::<u64>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--birthday-epoch=") => {
                options.birthday_epoch = Some(
                    arg.trim_start_matches("--birthday-epoch=")
                        .parse::<u64>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--view-tag" if i + 1 < args.len() => {
                options.view_tag_filter = Some(args[i + 1].parse::<u8>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--view-tag=") => {
                options.view_tag_filter = Some(
                    arg.trim_start_matches("--view-tag=")
                        .parse::<u8>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--pq-view-tag" if i + 1 < args.len() => {
                options.pq_view_tag_filter = Some(args[i + 1].parse::<u8>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--pq-view-tag=") => {
                options.pq_view_tag_filter = Some(
                    arg.trim_start_matches("--pq-view-tag=")
                        .parse::<u8>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--page-size" if i + 1 < args.len() => {
                let ps = args[i + 1].parse::<u32>().map_err(|_| ())?;
                if ps == 0 {
                    return Err(());
                }
                options.max_headers_per_page = ps;
                i += 2;
            }
            arg if arg.starts_with("--page-size=") => {
                let ps = arg
                    .trim_start_matches("--page-size=")
                    .parse::<u32>()
                    .map_err(|_| ())?;
                if ps == 0 {
                    return Err(());
                }
                options.max_headers_per_page = ps;
                i += 1;
            }
            _ => return Err(()),
        }
    }
    Ok(ScanStealthCliOpts {
        options,
        claim_matches,
    })
}

fn cli_scan_stealth_options(opts: &ScanStealthCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::scan_and_claim_stealth_with_options(
        &layout,
        &secret,
        opts.claim_matches,
        &opts.options,
    ) {
        Ok(scan) => {
            println!(
                "Scanned {} stealth header(s) (next_seq={}): settled={} pending={}",
                scan.scanned,
                scan.next_seq,
                wallet_ops::format_exact_xcr(Amount::from_bits(scan.settled_bits)),
                wallet_ops::format_exact_xcr(Amount::from_bits(scan.pending_bits))
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_reset_stealth_cursor() -> ExitCode {
    let layout = Layout::from_env();
    let role = if wallet_ops::is_active_profile_watch_only(&layout) {
        wallet_ops::SlotRole::Alone
    } else {
        let secret = match prompt_unlock_active(&layout) {
            Ok(s) => s,
            Err(code) => return code,
        };
        match wallet_ops::unlock_active_wallet(&layout, &secret) {
            Ok((_, role, _, _)) => role,
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                return ExitCode::from(1);
            }
        }
    };
    match wallet_ops::reset_active_stealth_cursor(&layout, role) {
        Ok(()) => {
            println!("Stealth scan cursor reset for the active wallet profile.");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

// ============================================================================================== //
// `IFR-15`: Cross-Chain Atomic Swaps & 2-of-3 Fiat Escrow                                        //
// ============================================================================================== //

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PostSwapOfferCliOpts {
    pub(crate) xcr_amount: String,
    pub(crate) counter_asset: String,
    pub(crate) counter_amount: String,
    pub(crate) timelock_secs: u64,
}

pub(crate) fn parse_post_swap_offer_args(args: &[&str]) -> Result<PostSwapOfferCliOpts, ()> {
    if !(3..=4).contains(&args.len()) {
        return Err(());
    }
    let timelock_secs = match args.get(3) {
        None => 21_600u64,
        Some(raw) => {
            let secs = raw.parse::<u64>().map_err(|_| ())?;
            if secs == 0 {
                return Err(());
            }
            secs
        }
    };
    if args[0].trim().is_empty() || args[1].trim().is_empty() || args[2].trim().is_empty() {
        return Err(());
    }
    Ok(PostSwapOfferCliOpts {
        xcr_amount: args[0].trim().to_owned(),
        counter_asset: args[1].trim().to_owned(),
        counter_amount: args[2].trim().to_owned(),
        timelock_secs,
    })
}

fn cli_post_swap_offer(opts: &PostSwapOfferCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::post_swap_offer(
        &layout,
        &secret,
        &opts.xcr_amount,
        &opts.counter_asset,
        &opts.counter_amount,
        opts.timelock_secs,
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

fn cli_accept_swap_offer(offer_id_hex: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::accept_swap_offer(&layout, &secret, offer_id_hex) {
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

fn cli_cancel_swap_offer(offer_id_hex: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::cancel_swap_offer(&layout, &secret, offer_id_hex) {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FiatEscrowLockCliOpts {
    pub(crate) buyer_pubkey_hex: String,
    pub(crate) buyer_address: Option<String>,
    pub(crate) trade_xcr: String,
    pub(crate) bond_xcr: Option<String>,
    pub(crate) mediator_pubkey_hex: Option<String>,
    pub(crate) fiat_label: String,
}

pub(crate) fn parse_fiat_escrow_lock_args(args: &[&str]) -> Result<FiatEscrowLockCliOpts, ()> {
    let mut pos: Vec<&str> = Vec::new();
    let mut buyer_address: Option<String> = None;
    let mut bond_xcr: Option<String> = None;
    let mut mediator_pubkey_hex: Option<String> = None;
    let mut fiat_label = "FIAT".to_owned();
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--buyer-address" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() {
                    return Err(());
                }
                buyer_address = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--buyer-address=") => {
                let v = arg.trim_start_matches("--buyer-address=").trim();
                if v.is_empty() {
                    return Err(());
                }
                buyer_address = Some(v.to_owned());
                i += 1;
            }
            "--bond" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() {
                    return Err(());
                }
                bond_xcr = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--bond=") => {
                let v = arg.trim_start_matches("--bond=").trim();
                if v.is_empty() {
                    return Err(());
                }
                bond_xcr = Some(v.to_owned());
                i += 1;
            }
            "--mediator" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() {
                    return Err(());
                }
                mediator_pubkey_hex = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--mediator=") => {
                let v = arg.trim_start_matches("--mediator=").trim();
                if v.is_empty() {
                    return Err(());
                }
                mediator_pubkey_hex = Some(v.to_owned());
                i += 1;
            }
            "--label" if i + 1 < args.len() => {
                fiat_label = args[i + 1].trim().to_owned();
                i += 2;
            }
            arg if arg.starts_with("--label=") => {
                fiat_label = arg.trim_start_matches("--label=").trim().to_owned();
                i += 1;
            }
            other if other.starts_with("--") => return Err(()),
            val => {
                pos.push(val.trim());
                i += 1;
            }
        }
    }
    if pos.len() != 2 || pos[0].is_empty() || pos[1].is_empty() {
        return Err(());
    }
    Ok(FiatEscrowLockCliOpts {
        buyer_pubkey_hex: pos[0].to_owned(),
        buyer_address,
        trade_xcr: pos[1].to_owned(),
        bond_xcr,
        mediator_pubkey_hex,
        fiat_label,
    })
}

fn cli_fiat_escrow_lock(opts: &FiatEscrowLockCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::fiat_escrow_lock_with_buyer_address(
        &layout,
        &secret,
        &opts.buyer_pubkey_hex,
        opts.buyer_address.as_deref(),
        &opts.trade_xcr,
        opts.bond_xcr.as_deref(),
        opts.mediator_pubkey_hex.as_deref(),
        &opts.fiat_label,
    ) {
        Ok((escrow, ticket, summary)) => {
            println!("{}", sanitize_untrusted_text(&summary));
            println!("Vault ID:     {}", escrow.vault_id.to_hex());
            println!(
                "Trade XCR:    {}",
                wallet_ops::format_exact_xcr(escrow.trade_xcr)
            );
            println!(
                "Seller Bond:  {}",
                wallet_ops::format_exact_xcr(escrow.seller_bond_xcr)
            );
            println!("Ticket:       {}", sanitize_untrusted_text(&ticket));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_fiat_escrow_inspect(ticket: &str) -> ExitCode {
    let layout = Layout::from_env();
    match wallet_ops::fiat_escrow_inspect(&layout, ticket) {
        Ok(escrow) => {
            println!("Vault ID:     {}", escrow.vault_id.to_hex());
            println!(
                "Seller:       {}",
                xcr_sdk::format_payable_address(&escrow.seller_address)
            );
            println!(
                "Buyer:        {}",
                xcr_sdk::format_payable_address(&escrow.buyer_address)
            );
            println!(
                "Mediator:     {} ({})",
                xcr_sdk::format_payable_address(&escrow.mediator_pubkey.to_address()),
                sanitize_untrusted_text(wallet_ops::format_signature_scheme(
                    escrow.mediator_pubkey.scheme
                ))
            );
            println!(
                "Trade XCR:    {}",
                wallet_ops::format_exact_xcr(escrow.trade_xcr)
            );
            println!(
                "Seller Bond:  {}",
                wallet_ops::format_exact_xcr(escrow.seller_bond_xcr)
            );
            println!(
                "Fiat label:   {}",
                sanitize_untrusted_text(&escrow.fiat_label)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_fiat_escrow_buyer_sign(ticket: &str) -> ExitCode {
    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::fiat_escrow_buyer_sign(&layout, &secret, ticket) {
        Ok((vault_id, sig_hex)) => {
            println!("Vault ID:     {}", vault_id.to_hex());
            println!("Buyer co-sig: {}", sanitize_untrusted_text(&sig_hex));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_fiat_escrow_release(ticket: &str, buyer_cosig_arg: Option<&str>) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let Some(buyer_cosig) = resolve_bundle_or_stdin(buyer_cosig_arg, "Buyer co-signature hex: ")
    else {
        return ExitCode::from(1);
    };
    match wallet_ops::fiat_escrow_release(&layout, &secret, ticket, buyer_cosig.as_str()) {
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

// ============================================================================================== //
// `OFFLINE.md`: Offline Allowances & Relayed Payments                                            //
// ============================================================================================== //

fn cli_offline_set_aside(amount: &str, days: u64) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::offline_set_aside(&layout, &secret, amount, days) {
        Ok((msg, view)) => {
            println!("{}", sanitize_untrusted_text(&msg));
            println!("Active allowances: {}", view.allowances.len());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_offline_pay(to: &str, amount: &str) -> ExitCode {
    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::offline_pay(&layout, &secret, to, amount) {
        Ok((msg, view)) => {
            println!("{}", sanitize_untrusted_text(&msg));
            if let Some(code) = view.outgoing {
                println!("Payment ID: {}", code.id.to_hex());
                println!("Code:       {}", sanitize_untrusted_text(&code.text));
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_offline_accept(code_arg: Option<&str>) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let code = match code_arg {
        None | Some("-") => {
            let Some(input) = xcr_console_sys::read_secret_line_with_cap(
                "Offline payment code (xcroffline1_...): ",
                xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
            ) else {
                return ExitCode::from(1);
            };
            input
        }
        Some(raw) => xcr_sdk::ZeroizingPassphrase::new(raw.to_owned()),
    };
    match wallet_ops::offline_accept(&layout, &secret, code.as_str()) {
        Ok((msg, _view)) => {
            println!("{}", sanitize_untrusted_text(&msg));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_offline_list() -> ExitCode {
    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::offline_list(&layout, &secret) {
        Ok(view) => {
            let now = current_unix_secs();
            println!(
                "Spendable offline now: {} (accept limit: {})",
                wallet_ops::format_exact_xcr(view.can_spend_offline(now)),
                wallet_ops::format_exact_xcr(view.accept_limit)
            );
            println!("Allowances ({}):", view.allowances.len());
            for a in &view.allowances {
                println!(
                    "  id={} amount={} spent={} left={} payments={}",
                    a.id.to_hex(),
                    wallet_ops::format_exact_xcr(a.amount),
                    wallet_ops::format_exact_xcr(a.spent),
                    wallet_ops::format_exact_xcr(a.left()),
                    a.payments
                );
            }
            println!("Received offline ({}):", view.received.len());
            for r in &view.received {
                println!(
                    "  id={} from={} amount={} status={}",
                    r.payment_id.to_hex(),
                    xcr_sdk::format_payable_address(&r.from),
                    wallet_ops::format_exact_xcr(r.amount),
                    sanitize_untrusted_text(&r.status.label())
                );
            }
            println!("Relay outbox ({}):", view.outbox.len());
            for o in &view.outbox {
                println!(
                    "  tx={} to={} amount={} status={}",
                    o.tx_id.to_hex(),
                    xcr_sdk::format_payable_address(&o.to),
                    wallet_ops::format_exact_xcr(o.amount),
                    sanitize_untrusted_text(&o.status.label())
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

fn cli_offline_refresh() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::offline_refresh(&layout, &secret) {
        Ok((msg, view)) => {
            println!("{}", sanitize_untrusted_text(&msg));
            println!(
                "Online={} allowances={} received={} outbox={}",
                view.online,
                view.allowances.len(),
                view.received.len(),
                view.outbox.len()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_offline_relay_sign(to: &str, amount: &str) -> ExitCode {
    let layout = Layout::from_env();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::offline_relay_sign(&layout, &secret, to, amount) {
        Ok((msg, view)) => {
            println!("{}", sanitize_untrusted_text(&msg));
            if let Some(code) = view.relay_code {
                println!("Tx ID: {}", code.id.to_hex());
                println!("Code:  {}", sanitize_untrusted_text(&code.text));
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_offline_relay_submit(code_arg: Option<&str>) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    let code = match code_arg {
        None | Some("-") => {
            let Some(input) = xcr_console_sys::read_secret_line_with_cap(
                "Relayed payment code (xcrrelay1_... or xcroffline1_...): ",
                xcr_console_sys::MAX_SECRET_BUNDLE_CAPACITY,
            ) else {
                return ExitCode::from(1);
            };
            input
        }
        Some(raw) => xcr_sdk::ZeroizingPassphrase::new(raw.to_owned()),
    };
    match wallet_ops::offline_relay_submit(&layout, code.as_str()) {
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

// ============================================================================================== //
// `UPGRADES.md §12`: Constitutional Holder Consent                                               //
// ============================================================================================== //

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BuildHolderSignalCliOpts {
    pub(crate) version: u16,
    pub(crate) choice: String,
    pub(crate) note_position: Option<u64>,
    pub(crate) out_path: Option<String>,
    pub(crate) spent_nullifiers_file: Option<String>,
}

pub(crate) fn parse_build_holder_signal_args(
    args: &[&str],
) -> Result<BuildHolderSignalCliOpts, ()> {
    let mut pos: Vec<&str> = Vec::new();
    let mut note_position: Option<u64> = None;
    let mut out_path: Option<String> = None;
    let mut spent_nullifiers_file: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--position" if i + 1 < args.len() => {
                note_position = Some(args[i + 1].parse::<u64>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--position=") => {
                note_position = Some(
                    arg.trim_start_matches("--position=")
                        .parse::<u64>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--out" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() {
                    return Err(());
                }
                out_path = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--out=") => {
                let v = arg.trim_start_matches("--out=").trim();
                if v.is_empty() {
                    return Err(());
                }
                out_path = Some(v.to_owned());
                i += 1;
            }
            "--spent-nullifiers-file" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() {
                    return Err(());
                }
                spent_nullifiers_file = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--spent-nullifiers-file=") => {
                let v = arg.trim_start_matches("--spent-nullifiers-file=").trim();
                if v.is_empty() {
                    return Err(());
                }
                spent_nullifiers_file = Some(v.to_owned());
                i += 1;
            }
            other if other.starts_with("--") => return Err(()),
            val => {
                pos.push(val.trim());
                i += 1;
            }
        }
    }
    if pos.len() != 2 {
        return Err(());
    }
    let version = pos[0].parse::<u16>().map_err(|_| ())?;
    if version == 0 {
        return Err(());
    }
    let choice_norm = pos[1].to_ascii_lowercase();
    if !matches!(
        choice_norm.as_str(),
        "yes" | "no" | "1" | "0" | "accept" | "refuse" | "veto"
    ) {
        return Err(());
    }
    Ok(BuildHolderSignalCliOpts {
        version,
        choice: choice_norm,
        note_position,
        out_path,
        spent_nullifiers_file,
    })
}

fn cli_build_holder_signal(opts: &BuildHolderSignalCliOpts) -> ExitCode {
    let spent_nullifiers = match opts.spent_nullifiers_file.as_deref() {
        Some(path) => match parse_spent_nullifiers_file(Path::new(path)) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("{}", sanitize_untrusted_text(&err));
                return ExitCode::from(2);
            }
        },
        None => Vec::new(),
    };
    let layout = Layout::from_env().with_live_server_node_dir();
    let secret = match prompt_unlock_active(&layout) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match wallet_ops::build_holder_signal(
        &layout,
        &secret,
        opts.version,
        &opts.choice,
        opts.note_position,
        &spent_nullifiers,
    ) {
        Ok(built) => {
            println!("Proposal ID:      {}", built.proposal_id.to_hex());
            println!("Version:          v{}", built.version);
            println!("Note position:    {}", built.note_position);
            println!(
                "Note weight:      {}",
                wallet_ops::format_exact_xcr(Amount::from_bits(built.note_value_bits))
            );
            println!("Signal nullifier: {}", built.signal_nullifier.to_hex());
            println!("Signal bytes:     {} B", built.signal_bytes.len());
            if let Some(ref out_path) = opts.out_path {
                if let Err(err) =
                    xcr_secrets::write_owner_only_file(Path::new(out_path), &built.signal_bytes)
                {
                    eprintln!("{}", sanitize_untrusted_text(&err.to_string()));
                    return ExitCode::from(1);
                }
                println!(
                    "Saved sealed signal to {}",
                    sanitize_untrusted_text(out_path)
                );
            } else {
                println!(
                    "Signal hex:       {}",
                    xcr_sdk::hex_encode(&built.signal_bytes)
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SubmitHolderSignalInput {
    File(String),
    HexBytes(Vec<u8>),
}

pub(crate) fn parse_submit_holder_signal_args(
    args: &[&str],
) -> Result<SubmitHolderSignalInput, ()> {
    match args {
        ["--file", path] if !path.trim().is_empty() => {
            Ok(SubmitHolderSignalInput::File(path.trim().to_owned()))
        }
        [single] if single.starts_with("--file=") => {
            let path = single.trim_start_matches("--file=").trim();
            if path.is_empty() {
                return Err(());
            }
            Ok(SubmitHolderSignalInput::File(path.to_owned()))
        }
        ["--hex", raw] => {
            let bytes = decode_hex_bytes(raw, MAX_HOLDER_SIGNAL_BYTES).ok_or(())?;
            if bytes.is_empty() {
                return Err(());
            }
            Ok(SubmitHolderSignalInput::HexBytes(bytes))
        }
        [single] if single.starts_with("--hex=") => {
            let raw = single.trim_start_matches("--hex=");
            let bytes = decode_hex_bytes(raw, MAX_HOLDER_SIGNAL_BYTES).ok_or(())?;
            if bytes.is_empty() {
                return Err(());
            }
            Ok(SubmitHolderSignalInput::HexBytes(bytes))
        }
        [raw] if !raw.starts_with("--") => {
            let bytes = decode_hex_bytes(raw, MAX_HOLDER_SIGNAL_BYTES).ok_or(())?;
            if bytes.is_empty() {
                return Err(());
            }
            Ok(SubmitHolderSignalInput::HexBytes(bytes))
        }
        _ => Err(()),
    }
}

fn cli_submit_holder_signal(input: &SubmitHolderSignalInput) -> ExitCode {
    let signal_bytes = match input {
        SubmitHolderSignalInput::HexBytes(bytes) => bytes.clone(),
        SubmitHolderSignalInput::File(path) => {
            match read_bounded_file(Path::new(path), MAX_HOLDER_SIGNAL_BYTES as u64) {
                Ok(raw) => {
                    if let Ok(text) = std::str::from_utf8(&raw)
                        && let Some(decoded) = decode_hex_bytes(text, MAX_HOLDER_SIGNAL_BYTES)
                        && !decoded.is_empty()
                    {
                        decoded
                    } else {
                        raw
                    }
                }
                Err(err) => {
                    eprintln!("{}", sanitize_untrusted_text(&err));
                    return ExitCode::from(1);
                }
            }
        }
    };
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::submit_holder_signal(&layout, signal_bytes) {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HolderTallyCliOpts {
    pub(crate) version: Option<u16>,
    pub(crate) proposal_id: Option<Hash32>,
}

pub(crate) fn parse_holder_tally_args(args: &[&str]) -> Result<HolderTallyCliOpts, ()> {
    match args {
        ["--version", v] => {
            let ver = v.parse::<u16>().map_err(|_| ())?;
            if ver == 0 {
                return Err(());
            }
            Ok(HolderTallyCliOpts {
                version: Some(ver),
                proposal_id: None,
            })
        }
        [single] if single.starts_with("--version=") => {
            let ver = single
                .trim_start_matches("--version=")
                .parse::<u16>()
                .map_err(|_| ())?;
            if ver == 0 {
                return Err(());
            }
            Ok(HolderTallyCliOpts {
                version: Some(ver),
                proposal_id: None,
            })
        }
        ["--proposal-id", hex] => {
            let arr = xcr_sdk::hex_decode_array::<32>(hex.trim()).ok_or(())?;
            Ok(HolderTallyCliOpts {
                version: None,
                proposal_id: Some(Hash32::from_bytes(arr)),
            })
        }
        [single] if single.starts_with("--proposal-id=") => {
            let arr =
                xcr_sdk::hex_decode_array::<32>(single.trim_start_matches("--proposal-id=").trim())
                    .ok_or(())?;
            Ok(HolderTallyCliOpts {
                version: None,
                proposal_id: Some(Hash32::from_bytes(arr)),
            })
        }
        [pos] if !pos.starts_with("--") => {
            if let Ok(ver) = pos.parse::<u16>()
                && ver > 0
            {
                return Ok(HolderTallyCliOpts {
                    version: Some(ver),
                    proposal_id: None,
                });
            }
            let arr = xcr_sdk::hex_decode_array::<32>(pos.trim()).ok_or(())?;
            Ok(HolderTallyCliOpts {
                version: None,
                proposal_id: Some(Hash32::from_bytes(arr)),
            })
        }
        _ => Err(()),
    }
}

fn cli_holder_tally(opts: &HolderTallyCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::holder_tally(&layout, opts.version, opts.proposal_id) {
        Ok(tally) => {
            if !tally.found {
                println!(
                    "No constitutional holder-consent tally found for proposal {}.",
                    tally.proposal_id.to_hex()
                );
                return ExitCode::SUCCESS;
            }
            println!("Proposal ID:       {}", tally.proposal_id.to_hex());
            println!("Version:           v{}", tally.version);
            println!("Signals:           {}", tally.signal_count);
            println!(
                "Shielded YES:      {}",
                wallet_ops::format_exact_xcr(Amount::from_bits(tally.yes_weight))
            );
            println!(
                "Shielded NO:       {}",
                wallet_ops::format_exact_xcr(Amount::from_bits(tally.no_weight))
            );
            println!(
                "Pool snapshot:     {}",
                wallet_ops::format_exact_xcr(Amount::from_bits(tally.pool_value_at_snapshot))
            );
            println!(
                "Transparent YES:   {}",
                wallet_ops::format_exact_xcr(Amount::from_bits(tally.transparent_yes_weight))
            );
            println!(
                "Transparent NO:    {}",
                wallet_ops::format_exact_xcr(Amount::from_bits(tally.transparent_no_weight))
            );
            if let Some(sup) = tally.snapshot_transparent_supply {
                println!(
                    "Transparent snap:  {}",
                    wallet_ops::format_exact_xcr(Amount::from_bits(sup))
                );
            }
            println!(
                "Refusal threshold: {}",
                if tally.refuses {
                    "REFUSED (constitutional veto active)"
                } else {
                    "NOT REFUSED"
                }
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

// ============================================================================================== //
// Stage-2 Node RPCs (`235–240`)                                                                  //
// ============================================================================================== //

fn cli_fee_market() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::get_fee_market(&layout) {
        Ok(fm) => {
            println!("Epoch:            {}", fm.epoch.0);
            println!("Elastic active:   {}", fm.elastic_active);
            println!(
                "Fast-pay floor:   {}",
                wallet_ops::format_exact_xcr(fm.fast_pay_min_fee)
            );
            println!(
                "Contract floor:   {}",
                wallet_ops::format_exact_xcr(fm.contract_min_fee)
            );
            println!(
                "Shielded floor:   {}",
                wallet_ops::format_exact_xcr(fm.pool_min_fee)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_work_credit_rate() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::get_work_credit_rate(&layout) {
        Ok(rate) => {
            println!("Epoch:              {}", rate.epoch.0);
            println!("Work/XCR EMA (u):   {}", rate.work_per_credit_micros_ema);
            println!("Last verified work: {}", rate.last_verified_work);
            println!(
                "Last distributed:   {}",
                wallet_ops::format_exact_xcr(rate.last_distributed)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_state_commitment() -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::get_state_commitment(&layout) {
        Ok(sc) => {
            println!("Epoch:            {}", sc.epoch.0);
            println!("Commitment bytes: {} B", sc.commitment_bytes.len());
            println!(
                "Commitment hex:   {}",
                xcr_sdk::hex_encode(&sc.commitment_bytes)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_transport_locators(node_filter: Option<&str>) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::get_transport_locators(&layout, node_filter) {
        Ok(records) if records.is_empty() => {
            println!("No signed transport locator records returned.");
            ExitCode::SUCCESS
        }
        Ok(records) => {
            println!("Signed transport locator records ({}):", records.len());
            for (idx, rec) in records.iter().enumerate() {
                println!("  [{}] {} B  {}", idx, rec.len(), xcr_sdk::hex_encode(rec));
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SubmitLocalityBridgeCliOpts {
    pub(crate) source_zone_id: u32,
    pub(crate) target_zone_id: u32,
    pub(crate) source_epoch: u64,
    pub(crate) burned_xcr: String,
    pub(crate) claimable_xcr: Option<String>,
    pub(crate) state_root_hex: String,
    pub(crate) locator_bytes: Vec<u8>,
}

pub(crate) fn parse_submit_locality_bridge_args(
    args: &[&str],
) -> Result<SubmitLocalityBridgeCliOpts, ()> {
    let mut source_zone_id: Option<u32> = None;
    let mut target_zone_id: Option<u32> = None;
    let mut source_epoch: Option<u64> = None;
    let mut burned_xcr: Option<String> = None;
    let mut claimable_xcr: Option<String> = None;
    let mut state_root_hex: Option<String> = None;
    let mut locator_bytes: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--source-zone" if i + 1 < args.len() => {
                source_zone_id = Some(args[i + 1].parse::<u32>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--source-zone=") => {
                source_zone_id = Some(
                    arg.trim_start_matches("--source-zone=")
                        .parse::<u32>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--target-zone" if i + 1 < args.len() => {
                target_zone_id = Some(args[i + 1].parse::<u32>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--target-zone=") => {
                target_zone_id = Some(
                    arg.trim_start_matches("--target-zone=")
                        .parse::<u32>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--epoch" if i + 1 < args.len() => {
                source_epoch = Some(args[i + 1].parse::<u64>().map_err(|_| ())?);
                i += 2;
            }
            arg if arg.starts_with("--epoch=") => {
                source_epoch = Some(
                    arg.trim_start_matches("--epoch=")
                        .parse::<u64>()
                        .map_err(|_| ())?,
                );
                i += 1;
            }
            "--amount" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() {
                    return Err(());
                }
                burned_xcr = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--amount=") => {
                let v = arg.trim_start_matches("--amount=").trim();
                if v.is_empty() {
                    return Err(());
                }
                burned_xcr = Some(v.to_owned());
                i += 1;
            }
            "--claimable" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if v.is_empty() {
                    return Err(());
                }
                claimable_xcr = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--claimable=") => {
                let v = arg.trim_start_matches("--claimable=").trim();
                if v.is_empty() {
                    return Err(());
                }
                claimable_xcr = Some(v.to_owned());
                i += 1;
            }
            "--state-root" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                if xcr_sdk::hex_decode_array::<32>(v).is_none() {
                    return Err(());
                }
                state_root_hex = Some(v.to_owned());
                i += 2;
            }
            arg if arg.starts_with("--state-root=") => {
                let v = arg.trim_start_matches("--state-root=").trim();
                if xcr_sdk::hex_decode_array::<32>(v).is_none() {
                    return Err(());
                }
                state_root_hex = Some(v.to_owned());
                i += 1;
            }
            "--locator-hex" if i + 1 < args.len() => {
                locator_bytes =
                    decode_hex_bytes(args[i + 1], MAX_REANNOUNCE_PAYLOAD_BYTES).ok_or(())?;
                i += 2;
            }
            arg if arg.starts_with("--locator-hex=") => {
                locator_bytes = decode_hex_bytes(
                    arg.trim_start_matches("--locator-hex="),
                    MAX_REANNOUNCE_PAYLOAD_BYTES,
                )
                .ok_or(())?;
                i += 1;
            }
            _ => return Err(()),
        }
    }
    Ok(SubmitLocalityBridgeCliOpts {
        source_zone_id: source_zone_id.ok_or(())?,
        target_zone_id: target_zone_id.ok_or(())?,
        source_epoch: source_epoch.ok_or(())?,
        burned_xcr: burned_xcr.ok_or(())?,
        claimable_xcr,
        state_root_hex: state_root_hex.ok_or(())?,
        locator_bytes,
    })
}

fn cli_submit_locality_bridge(opts: &SubmitLocalityBridgeCliOpts) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::submit_locality_bridge_commit(
        &layout,
        opts.source_zone_id,
        opts.target_zone_id,
        opts.source_epoch,
        &opts.burned_xcr,
        opts.claimable_xcr.as_deref(),
        &opts.state_root_hex,
        opts.locator_bytes.clone(),
    ) {
        Ok(st) => {
            println!("Accepted:        {}", st.accepted);
            println!("Nullifier:       {}", st.nullifier.to_hex());
            println!("Pending outbox:  {}", st.pending_outbox);
            println!("Delivered count: {}", st.delivered_count);
            println!("Message:         {}", sanitize_untrusted_text(&st.message));
            if st.accepted {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

fn cli_locality_bridge_status(nullifier_hex: &str) -> ExitCode {
    let layout = Layout::from_env().with_live_server_node_dir();
    match wallet_ops::get_locality_bridge_status(&layout, nullifier_hex) {
        Ok(st) => {
            println!("Accepted:        {}", st.accepted);
            println!("Nullifier:       {}", st.nullifier.to_hex());
            println!("Pending outbox:  {}", st.pending_outbox);
            println!("Delivered count: {}", st.delivered_count);
            println!("Message:         {}", sanitize_untrusted_text(&st.message));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", sanitize_untrusted_text(&err));
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use xcr_console_node::TempLayout;

    #[test]
    fn cli_address_lines_surface_handle_and_compact_short_code_prominently() {
        let info = ReceiveInfo {
            address: "address:abcd1234".to_owned(),
            shielded: Some("address/shielded:deadbeef".to_owned()),
            stealth: Some("address/private:long_ml_kem_768_uri".to_owned()),
            short_code: Some("xcrsid1_compact_ssh_code".to_owned()),
            handle: Some("@sam.xcr (pending auto-claim)".to_owned()),
        };
        let lines = format_cli_address_lines(&info);
        assert_eq!(lines[0], "Handle: @sam.xcr (pending auto-claim)");
        assert_eq!(lines[1], "xcrsid1_compact_ssh_code");
        assert_eq!(lines[2], "address/shielded:deadbeef");
        assert_eq!(lines[3], "address:abcd1234");
        assert_eq!(lines[4], "address/private:long_ml_kem_768_uri");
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

        // Desktop container vs terminal TUI launch modes:
        assert_eq!(
            parse_tui_launch_args_with_mode(&["--app"]),
            Some((AppTab::Wallet, false, false, LaunchMode::DesktopApp))
        );
        assert_eq!(
            parse_tui_launch_args_with_mode(&["--window", "--miner"]),
            Some((AppTab::Node, false, false, LaunchMode::DesktopApp))
        );
        assert_eq!(
            parse_tui_launch_args_with_mode(&["--tui", "--no-rain"]),
            Some((AppTab::Wallet, true, false, LaunchMode::TerminalTui))
        );
        assert_eq!(parse_tui_launch_args_with_mode(&["--app", "--tui"]), None);
        assert_eq!(
            parse_tui_launch_args_with_mode(&["--desktop", "--terminal"]),
            None
        );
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

        // 8. Wave D2b CLI parsers (`send`, `pair-approve`, `pair-receive`, `heartbeat-schedule`):
        assert_eq!(
            parse_send_args(&[
                "--public",
                "--sponsor",
                "xcrsponsor1:abc",
                "address:1234",
                "2.5",
                "memo"
            ]),
            Ok(SendCliArgs {
                to: "address:1234".to_owned(),
                amount: "2.5".to_owned(),
                memo: "memo".to_owned(),
                allow_public: true,
                sponsor_voucher: Some("xcrsponsor1:abc".to_owned()),
            })
        );
        assert!(parse_send_args(&["only-one-arg"]).is_err());
        assert_eq!(
            parse_pair_approve_args(&["--full-seed", "xcrpair2:abc", "-"]),
            Ok(PairApproveCliOpts {
                request_uri: "xcrpair2:abc".to_owned(),
                full_seed: true,
                trailing_words: vec!["-".to_owned()],
            })
        );
        assert_eq!(
            parse_pair_receive_args(&["@sam.xcr", "--sender=address:1234"]),
            Ok(PairReceiveCliOpts {
                desired_handle: Some("@sam.xcr".to_owned()),
                expected_sender: Some("address:1234".to_owned()),
            })
        );
        assert_eq!(
            parse_heartbeat_schedule_args(&["1000", "1440", "12", "schedule.hbs"]),
            Ok(HeartbeatScheduleCliArgs {
                first_epoch: 1000,
                interval_epochs: 1440,
                count: 12,
                out_path: "schedule.hbs".to_owned(),
            })
        );
        assert!(parse_heartbeat_schedule_args(&["1000", "59", "12", "schedule.hbs"]).is_err());

        // 9. Usage text documents all wired commands:
        let usage = usage_text();
        for needle in [
            "network [mode]",
            "send [--public] <to> <amt> [memo]",
            "send-compact <to> <amt> [memo]",
            "pay-this-wallet [--force]",
            "handle-pins",
            "approve-handle-pin",
            "corroborate-handle",
            "sponsor-fee",
            "verify-sponsor",
            "sponsor-register-account",
            "sponsor-register-handle",
            "heartbeat-schedule",
            "heartbeat-submit",
            "pair-approve [--full-seed]",
            "scan-pool",
            "consolidate-pool",
            "revive-pool-note",
            "emergency-exit-pool",
            "rotate-pq",
            "sync-account-binding",
            "escape-rotate",
            "replace-escape-key",
            "guardian-stateless",
            "authorize-stateless-guardian",
            "light-sync",
            "stealth-v4",
            "stealth-view-key",
            "scan-stealth-options",
            "reset-stealth-cursor",
            "reannounce-stealth",
            "post-swap-offer",
            "accept-swap-offer",
            "cancel-swap-offer",
            "fiat-escrow-lock",
            "fiat-escrow-inspect",
            "fiat-escrow-buyer-sign",
            "fiat-escrow-release",
            "offline-set-aside",
            "offline-pay",
            "offline-accept",
            "offline-list",
            "offline-refresh",
            "offline-relay-sign",
            "offline-relay-submit",
            "build-holder-signal",
            "submit-holder-signal",
            "holder-tally",
            "fee-market",
            "work-credit-rate",
            "state-commitment",
            "transport-locators",
            "submit-locality-bridge",
            "locality-bridge-status",
            "--stay-on-testnet",
        ] {
            assert!(usage.contains(needle), "usage missing `{needle}`:\n{usage}");
        }
    }

    #[test]
    fn send_with_sponsor_flag_fails_closed_instead_of_discarding_voucher() {
        let parsed = parse_send_args(&[
            "--sponsor",
            "xcrsponsor1:dummyvoucher",
            "address:1234",
            "1.0",
        ])
        .expect("parse send --sponsor");
        // Must immediately fail closed with usage/refusal code 2 without prompting or sending!
        assert_eq!(cli_send(&parsed), ExitCode::from(2));
    }

    #[test]
    fn cli_secret_bearing_commands_fail_closed_when_secrets_passed_via_argv() {
        // `[MEDIUM-4]` / `[LOW-1]`: All three secret-bearing CLI commands MUST fail closed
        // (`ExitCode::from(1)`) without prompting when secrets are supplied on CLI argv:
        assert_eq!(
            cli_verify_backup(&["alpha", "beta", "gamma"]),
            ExitCode::from(1)
        );
        assert_eq!(
            cli_import_watch_key("cold", Some("xcrwatch1:deadbeef")),
            ExitCode::from(1)
        );
        let pair_opts = parse_pair_approve_args(&[
            "xcrpair2:abc",
            "one",
            "two",
            "three",
            "four",
            "five",
            "six",
        ])
        .expect("parse pair-approve args");
        assert_eq!(cli_pair_approve(&pair_opts), ExitCode::from(1));

        // Stdin sentinel `"-"` remains accepted by the parser:
        let stdin_opts = parse_pair_approve_args(&["xcrpair2:abc", "-"]).unwrap();
        assert_eq!(stdin_opts.trailing_words, vec!["-".to_owned()]);
    }

    #[test]
    fn all_new_cli_command_parsers_validate_and_reject_malformed_inputs() {
        assert_eq!(
            parse_sponsor_register_account_args(&["xcrsponsor1:abc", "--daily-limit", "500"]),
            Ok(SponsorRegisterAccountCliOpts {
                voucher: "xcrsponsor1:abc".to_owned(),
                daily_limit: Some("500".to_owned()),
            })
        );
        // Stdin sentinel `"-"` accepted for large SLH-DSA-256s (~40 KiB) sponsor vouchers
        // (avoiding Windows' 32 KiB `CreateProcess` argv ceiling):
        assert_eq!(
            parse_sponsor_register_account_args(&["-", "--daily-limit=250"]),
            Ok(SponsorRegisterAccountCliOpts {
                voucher: "-".to_owned(),
                daily_limit: Some("250".to_owned()),
            })
        );
        assert!(parse_sponsor_register_account_args(&[]).is_err());

        assert_eq!(
            parse_sponsor_register_handle_args(&["@sam.xcr", "xcrsponsor1:abc", "--fee=0.05"]),
            Ok(SponsorRegisterHandleCliOpts {
                handle: "@sam.xcr".to_owned(),
                voucher: "xcrsponsor1:abc".to_owned(),
                fee_override: Some("0.05".to_owned()),
            })
        );
        assert_eq!(
            parse_sponsor_register_handle_args(&["@sam.xcr", "-"]),
            Ok(SponsorRegisterHandleCliOpts {
                handle: "@sam.xcr".to_owned(),
                voucher: "-".to_owned(),
                fee_override: None,
            })
        );
        assert!(parse_sponsor_register_handle_args(&["@sam.xcr"]).is_err());
        assert_eq!(
            resolve_bundle_or_stdin(Some("aabb"), "prompt: ")
                .expect("inline bundle")
                .as_str(),
            "aabb"
        );

        assert_eq!(
            parse_replace_escape_key_args(&["@backup.xcr", "--sha256"]),
            Ok(ReplaceEscapeKeyCliOpts {
                new_profile: "@backup.xcr".to_owned(),
                use_shake256: false,
            })
        );
        assert_eq!(
            parse_replace_escape_key_args(&["@backup.xcr"]),
            Ok(ReplaceEscapeKeyCliOpts {
                new_profile: "@backup.xcr".to_owned(),
                use_shake256: true,
            })
        );
        assert!(parse_replace_escape_key_args(&[]).is_err());

        assert_eq!(
            parse_scan_pool_args(&[
                "--birthday-epoch",
                "1200",
                "--start-index=42",
                "--shard-hints",
                "1,3,7"
            ]),
            Ok(PoolScanOptions {
                birthday_epoch: Some(1200),
                birthday_start_index: Some(42),
                shard_hints: Some(vec![1, 3, 7]),
                include_v3_pq_notes: true,
            })
        );
        assert!(parse_scan_pool_args(&["--shard-hints", ""]).is_err());

        assert_eq!(
            parse_consolidate_pool_args(&["--target-max", "2", "--batch-size=32"]),
            Ok(ConsolidatePoolCliOpts {
                target_max_notes: 2,
                batch_size: 32,
            })
        );
        assert!(parse_consolidate_pool_args(&["--batch-size", "0"]).is_err());

        assert_eq!(
            parse_revive_pool_note_args(&[
                "revive.txt",
                "--position=9",
                "--active-era",
                "2",
                "--memo",
                "era2"
            ]),
            Ok(RevivePoolNoteCliOpts {
                manifest_path: "revive.txt".to_owned(),
                position: Some(9),
                active_era: Some(2),
                recipient: None,
                memo: Some("era2".to_owned()),
            })
        );
        assert!(parse_revive_pool_note_args(&[]).is_err());

        assert_eq!(
            parse_emergency_exit_pool_args(&["exit.txt", "--position", "5", "--amount=10.5"]),
            Ok(EmergencyExitPoolCliOpts {
                manifest_path: "exit.txt".to_owned(),
                position: Some(5),
                amount_xcr: Some("10.5".to_owned()),
                recipient: None,
            })
        );
        assert!(parse_emergency_exit_pool_args(&[]).is_err());

        assert_eq!(
            parse_authorize_guardian_args(&["--hex", "deadbeef"]),
            Ok(vec![0xde, 0xad, 0xbe, 0xef])
        );
        assert_eq!(
            parse_authorize_guardian_args(&["recover-vault"]),
            Ok(b"recover-vault".to_vec())
        );
        assert!(parse_authorize_guardian_args(&["--hex", "zz"]).is_err());

        assert_eq!(
            parse_scan_stealth_options_args(&[
                "--birthday-epoch=100",
                "--view-tag",
                "7",
                "--pq-view-tag=9",
                "--page-size",
                "64",
                "--claim"
            ]),
            Ok(ScanStealthCliOpts {
                options: StealthScanOptions {
                    birthday_epoch: Some(100),
                    view_tag_filter: Some(7),
                    pq_view_tag_filter: Some(9),
                    max_headers_per_page: 64,
                },
                claim_matches: true,
            })
        );
        assert!(parse_scan_stealth_options_args(&["--page-size", "0"]).is_err());

        assert_eq!(
            parse_post_swap_offer_args(&["25.0", "BTC", "0.005", "3600"]),
            Ok(PostSwapOfferCliOpts {
                xcr_amount: "25.0".to_owned(),
                counter_asset: "BTC".to_owned(),
                counter_amount: "0.005".to_owned(),
                timelock_secs: 3600,
            })
        );
        assert!(parse_post_swap_offer_args(&["25.0", "BTC", "0.005", "0"]).is_err());

        let buyer_hex = format!("04{}", "11".repeat(32));
        let buyer_addr = "33".repeat(32);
        let med_hex = format!("04{}", "22".repeat(32));
        assert_eq!(
            parse_fiat_escrow_lock_args(&[
                &buyer_hex,
                "50.0",
                "--buyer-address",
                &buyer_addr,
                "--bond",
                "5.0",
                "--mediator",
                &med_hex,
                "--label=USD:Wise"
            ]),
            Ok(FiatEscrowLockCliOpts {
                buyer_pubkey_hex: buyer_hex.clone(),
                buyer_address: Some(buyer_addr),
                trade_xcr: "50.0".to_owned(),
                bond_xcr: Some("5.0".to_owned()),
                mediator_pubkey_hex: Some(med_hex),
                fiat_label: "USD:Wise".to_owned(),
            })
        );
        assert!(parse_fiat_escrow_lock_args(&[&buyer_hex, "50.0", "--buyer-address="]).is_err());
        assert!(parse_fiat_escrow_lock_args(&["only-one"]).is_err());

        assert_eq!(
            parse_build_holder_signal_args(&["2", "yes", "--position", "4", "--out=sig.bin"]),
            Ok(BuildHolderSignalCliOpts {
                version: 2,
                choice: "yes".to_owned(),
                note_position: Some(4),
                out_path: Some("sig.bin".to_owned()),
                spent_nullifiers_file: None,
            })
        );
        assert!(parse_build_holder_signal_args(&["0", "yes"]).is_err());
        assert!(parse_build_holder_signal_args(&["2", "maybe"]).is_err());

        assert_eq!(
            parse_submit_holder_signal_args(&["--file", "sig.bin"]),
            Ok(SubmitHolderSignalInput::File("sig.bin".to_owned()))
        );
        assert_eq!(
            parse_submit_holder_signal_args(&["--hex=aabb"]),
            Ok(SubmitHolderSignalInput::HexBytes(vec![0xaa, 0xbb]))
        );
        assert!(parse_submit_holder_signal_args(&["--hex", ""]).is_err());

        let pid_hex = "cd".repeat(32);
        assert_eq!(
            parse_holder_tally_args(&["--version", "3"]),
            Ok(HolderTallyCliOpts {
                version: Some(3),
                proposal_id: None,
            })
        );
        assert_eq!(
            parse_holder_tally_args(&["--proposal-id", &pid_hex]),
            Ok(HolderTallyCliOpts {
                version: None,
                proposal_id: Some(Hash32::from_bytes([0xcd; 32])),
            })
        );
        assert!(parse_holder_tally_args(&["0"]).is_err());

        let root_hex = "ab".repeat(32);
        assert_eq!(
            parse_submit_locality_bridge_args(&[
                "--source-zone",
                "1",
                "--target-zone=2",
                "--epoch",
                "500",
                "--amount",
                "10.0",
                "--claimable=9.5",
                "--state-root",
                &root_hex,
                "--locator-hex=cafe"
            ]),
            Ok(SubmitLocalityBridgeCliOpts {
                source_zone_id: 1,
                target_zone_id: 2,
                source_epoch: 500,
                burned_xcr: "10.0".to_owned(),
                claimable_xcr: Some("9.5".to_owned()),
                state_root_hex: root_hex,
                locator_bytes: vec![0xca, 0xfe],
            })
        );
        assert!(parse_submit_locality_bridge_args(&["--source-zone", "1"]).is_err());
    }

    #[test]
    fn cli_error_is_two_lines_and_json_formatters_escape_safely() {
        let err = format_cli_error_message("unknown flag '--bogus'");
        assert_eq!(err.lines().count(), 2);
        assert!(err.contains("--bogus"));
        assert!(err.contains("xcr-console --help"));

        let st = xcr_console_node::NodeStatus {
            running: true,
            pid: Some(4242),
            network: "mainnet".to_owned(),
            reward_line: "Rewards to \"alice\"".to_owned(),
            rpc: Some("127.0.0.1:9501".parse().unwrap()),
        };
        let st_json = format_status_json(&st, None);
        assert!(st_json.contains("\"running\":true"));
        assert!(st_json.contains("\"pid\":4242"));
        assert!(st_json.contains("\\\"alice\\\""));

        let addr_json = format_address_json(
            &ReceiveInfo {
                address: "address:abcd".to_owned(),
                shielded: Some("address/shielded:1234".to_owned()),
                stealth: None,
                short_code: Some("xcrsid1_test".to_owned()),
                handle: Some("@alice.xcr".to_owned()),
            },
            Some("SLH-DSA-256s"),
        );
        assert!(addr_json.contains("\"handle\":\"@alice.xcr\""));
        assert!(addr_json.contains("\"shielded\":\"address/shielded:1234\""));

        let bal_json = format_balance_json("mainnet", "default", "42.00 XCR");
        assert!(bal_json.contains("\"summary\":\"42.00 XCR\""));

        let report = xcr_console_node::ReadinessReport {
            network: "mainnet".to_owned(),
            all_ready: true,
            checks: vec![xcr_console_node::ReadinessCheck {
                label: "Clock",
                ok: true,
                detail: "synced".to_owned(),
            }],
        };
        let ready_json = format_readiness_json(&report);
        assert!(ready_json.contains("\"all_ready\":true"));
        assert!(ready_json.contains("\"label\":\"Clock\""));
    }

    #[test]
    fn parse_daily_limit_args_covers_status_set_unlimited_and_cancel() {
        assert_eq!(parse_daily_limit_args(&[]), Ok(DailyLimitCliAction::Status));
        assert_eq!(
            parse_daily_limit_args(&["status"]),
            Ok(DailyLimitCliAction::Status)
        );
        assert_eq!(
            parse_daily_limit_args(&["set", "50"]),
            Ok(DailyLimitCliAction::Set("50".to_owned()))
        );
        assert_eq!(
            parse_daily_limit_args(&["set", "unlimited"]),
            Ok(DailyLimitCliAction::Set("unlimited".to_owned()))
        );
        assert_eq!(
            parse_daily_limit_args(&["set", "--unlimited"]),
            Ok(DailyLimitCliAction::Set("unlimited".to_owned()))
        );
        assert_eq!(
            parse_daily_limit_args(&["set", "--amount", "10000"]),
            Ok(DailyLimitCliAction::Set("10000".to_owned()))
        );
        assert_eq!(
            parse_daily_limit_args(&["cancel"]),
            Ok(DailyLimitCliAction::Cancel)
        );
        assert!(parse_daily_limit_args(&["set"]).is_err());
        assert!(parse_daily_limit_args(&["unknown", "extra"]).is_err());
        assert!(usage_text().contains("daily-limit"));
    }
}
