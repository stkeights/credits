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

//! Lightning BOLT-11 swap, Bitcoin P2WSH HTLC script, and non-custodial `swap-maker` commands
//! (`ln-gen-invoice`, `ln-decode`, `ln-swap-lock`, `btc-htlc-script`, `swap-maker`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use xcr_cli::{
    LndRestBackend, LoopbackSelfCustodyLnBackend, MAX_SWAP_SPREAD_BPS, SwapMakerConfig,
    SwapMakerEngine, cli_build_btc_p2wsh_swap_address_u64, cli_decode_bolt11,
    cli_generate_bolt11_swap_invoice, cli_lock_xcr_to_bolt11, run_swap_maker_http_with_shutdown,
};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;
use xcr_sdk::{ZeroizingSeed, parse_decimal_xcr};

use crate::passphrase_input::{PassphraseInput, ZeroizingBytes, ZeroizingString};
use crate::session;
use crate::{CliOpts, clean_term, clean_term_multiline, fail};

/// Canonical BOLT-11 network HRP for the active Credits network (`17 M-02`).
pub(crate) fn bolt11_hrp_for_network(network: xcr_consensus::NetworkProfile) -> &'static str {
    match network {
        xcr_consensus::NetworkProfile::Mainnet => "lnbc",
        xcr_consensus::NetworkProfile::TestnetBeta => "lntb",
        xcr_consensus::NetworkProfile::LocalDevnet => "lnbcrt",
    }
}

/// `xcr-cli ln-gen-invoice`.
pub(crate) fn cmd_ln_gen_invoice(opts: &CliOpts) {
    let CliOpts {
        memo,
        timelock_secs,
        asset_supply,
        now_unix,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.LN_GEN.V1", &[&os_ent]).0;
        let desc = if memo.is_empty() {
            "Lightning <-> XCR Atomic Swap"
        } else {
            memo.as_str()
        };
        let hrp = bolt11_hrp_for_network(xcr_cli::cli_network());
        match cli_generate_bolt11_swap_invoice(
            hrp,
            asset_supply,
            desc,
            timelock_secs,
            now_unix,
            ent,
        ) {
            Ok((pre_hex, hl_hex, bolt11)) => {
                println!("Preimage (KEEP): {pre_hex}");
                println!("Payment Hash   : {hl_hex}");
                println!("BOLT-11 Invoice: {bolt11}");
            }
            Err(e) => fail(&format!("ln-gen-invoice failed: {e}")),
        }
    }
}

/// `xcr-cli ln-decode`.
pub(crate) fn cmd_ln_decode(opts: &CliOpts) {
    let CliOpts { invoice_id, .. } = opts.clone();
    match cli_decode_bolt11(&invoice_id) {
        Ok(inv) => {
            println!("Network HRP    : {}", clean_term(&inv.network));
            println!("Amount (msat)  : {:?}", inv.amount_msat);
            println!("Payment Hash   : {}", inv.payment_hash);
            println!("Description    : {}", clean_term(&inv.description));
            println!("Expiry (secs)  : {}", inv.expiry_secs);
        }
        Err(e) => fail(&format!("ln-decode failed: {e}")),
    };
}

/// `xcr-cli ln-swap-lock`.
pub(crate) fn cmd_ln_swap_lock(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        amount_override,
        chips,
        recipient,
        invoice_id,
        timelock_secs,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.LN_LOCK.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match opts.call_rpc(|peer| {
            cli_lock_xcr_to_bolt11(
                &wallet_path,
                &recipient,
                resolved_amount(),
                &invoice_id,
                timelock_secs,
                now_unix,
                salt,
                peer,
            )
        }) {
            Ok((
                inv,
                NodeRpcResponse::ContractReceipt {
                    accepted,
                    contract_id,
                    amount,
                    new_state_root,
                    message,
                },
            )) => {
                println!("LN Swap Locked : {accepted} ({})", clean_term(&message));
                println!("Escrow ID      : {contract_id}");
                println!("Payment Hash   : {}", inv.payment_hash);
                println!("Locked XCR     : {}", amount.format_symbolic());
                println!("WAL State Root : {new_state_root}");
            }
            Ok((_, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("ln-swap-lock failed: {e}")),
        }
    }
}

/// `xcr-cli btc-htlc-script` (supports full BIP-65 5-byte `u64` CLTV locktimes past Year 2106,
/// `[S5-M2]`, with checked timestamp arithmetic and `17 H-06` locktime validation).
pub(crate) fn cmd_btc_htlc_script(opts: &CliOpts) {
    let locktime: u64 = match opts.locktime_unix {
        Some(lt) => lt,
        None => opts
            .now_unix
            .checked_add(opts.timelock_secs)
            .unwrap_or_else(|| fail("btc-htlc-script failed: locktime overflow")),
    };
    if locktime < 500_000_000 {
        fail(
            "btc-htlc-script failed: Unix CLTV locktime must be >= 500000000 (smaller values are interpreted as Bitcoin block heights)",
        );
    }
    match cli_build_btc_p2wsh_swap_address_u64(
        xcr_cli::cli_network() == xcr_consensus::NetworkProfile::Mainnet,
        &opts.hashlock_hex,
        &opts.pubkey_hex,
        &opts.memo,
        locktime,
    ) {
        Ok((script_hex, btc_addr)) => {
            println!("BTC P2WSH Addr : {btc_addr}");
            println!("Witness Script : {script_hex}");
            println!("CLTV Locktime  : {locktime}");
        }
        Err(e) => fail(&format!("btc-htlc-script failed: {e}")),
    }
}

// ============================================================================================== //
// IFR-15: Automated Non-Custodial XCR <-> BTC (Lightning) Quote Responder (`swap-maker`)         //
// ============================================================================================== //

#[derive(Clone, Debug)]
pub(crate) struct SwapMakerCliArgs {
    pub bind_addr: SocketAddr,
    pub network: Option<xcr_consensus::NetworkProfile>,
    pub explicit_node: Option<SocketAddr>,
    pub node_list: Vec<SocketAddr>,
    pub wallet_path: PathBuf,
    pub password_stdin: bool,
    pub sats_per_xcr: u64,
    pub max_per_swap_xcr: Amount,
    pub max_total_inventory_xcr: Amount,
    pub min_spread_bps: u16,
    pub htlc_timelock_secs: u64,
    pub lnd_rest: Option<String>,
    pub simulate_ln: bool,
    pub macaroon_hex: Option<ZeroizingString>,
    pub macaroon_file: Option<PathBuf>,
    pub max_requests: Option<usize>,
    pub shutdown_file: Option<PathBuf>,
    pub shutdown_on_eof: bool,
}

impl SwapMakerCliArgs {
    pub(crate) fn parse(tail: &[String]) -> Result<Self, String> {
        let defaults = SwapMakerConfig::default();
        let mut bind_addr = SocketAddr::from(([127, 0, 0, 1], 9455));
        let mut network: Option<xcr_consensus::NetworkProfile> = None;
        let mut explicit_node: Option<SocketAddr> = None;
        let mut node_list: Vec<SocketAddr> = Vec::new();
        let mut wallet_path = PathBuf::from("./credit.wallet");
        let mut password_stdin = false;
        let mut sats_per_xcr = defaults.sats_per_xcr;
        let mut max_per_swap_xcr = defaults.max_per_swap_xcr;
        let mut max_total_inventory_xcr: Option<Amount> = None;
        let mut min_spread_bps = defaults.min_spread_bps;
        let mut htlc_timelock_secs = defaults.htlc_timelock_secs;
        let mut lnd_rest: Option<String> = None;
        let mut simulate_ln = false;
        let mut macaroon_hex: Option<ZeroizingString> = None;
        let mut macaroon_file: Option<PathBuf> = None;
        let mut max_requests: Option<usize> = None;
        let mut shutdown_file: Option<PathBuf> = None;
        let mut shutdown_on_eof = false;

        let mut i = 0usize;
        while i < tail.len() {
            match tail[i].as_str() {
                "--testnet" | "--practice" => {
                    network = Some(xcr_consensus::NetworkProfile::TestnetBeta);
                    i += 1;
                }
                "--devnet" => {
                    network = Some(xcr_consensus::NetworkProfile::LocalDevnet);
                    i += 1;
                }
                "--mainnet" => {
                    network = Some(xcr_consensus::NetworkProfile::Mainnet);
                    i += 1;
                }
                "--network" => {
                    let val = tail
                        .get(i + 1)
                        .ok_or_else(|| String::from("--network requires a value"))?;
                    network = Some(session::parse_network_name(val)?);
                    i += 2;
                }
                "--password-stdin" => {
                    password_stdin = true;
                    i += 1;
                }
                "--once" => {
                    max_requests = Some(1);
                    i += 1;
                }
                "--shutdown-on-eof" => {
                    shutdown_on_eof = true;
                    i += 1;
                }
                "--simulate-ln" | "--allow-simulated-ln" => {
                    simulate_ln = true;
                    i += 1;
                }
                flag @ ("--bind"
                | "--node"
                | "--nodes"
                | "--wallet"
                | "--sats-per-xcr"
                | "--max-per-swap-xcr"
                | "--max-total-inventory-xcr"
                | "--min-spread-bps"
                | "--htlc-timelock-secs"
                | "--timelock-secs"
                | "--lnd-rest"
                | "--macaroon-hex"
                | "--macaroon-file"
                | "--max-requests"
                | "--shutdown-file") => {
                    let val = tail
                        .get(i + 1)
                        .ok_or_else(|| format!("{flag} requires a value"))?;
                    match flag {
                        "--bind" => {
                            bind_addr = val
                                .parse()
                                .map_err(|e| format!("invalid --bind socket address: {e}"))?;
                        }
                        "--node" => {
                            let parsed_addr: SocketAddr = val
                                .parse()
                                .map_err(|e| format!("invalid --node socket address: {e}"))?;
                            explicit_node = Some(parsed_addr);
                        }
                        "--nodes" => {
                            for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                                let addr: SocketAddr = item.parse().map_err(|e| {
                                    format!("invalid --nodes address `{item}`: {e}")
                                })?;
                                node_list.push(addr);
                            }
                        }
                        "--wallet" => wallet_path = PathBuf::from(val),
                        "--sats-per-xcr" => {
                            sats_per_xcr =
                                val.parse::<u64>().ok().filter(|&v| v > 0).ok_or_else(|| {
                                    String::from("--sats-per-xcr requires a positive integer")
                                })?;
                        }
                        "--max-per-swap-xcr" => {
                            max_per_swap_xcr = parse_decimal_xcr(val)
                                .filter(|a| !a.is_zero())
                                .ok_or_else(|| {
                                    String::from(
                                        "--max-per-swap-xcr requires a positive XCR amount (e.g. 250)",
                                    )
                                })?;
                        }
                        "--max-total-inventory-xcr" => {
                            max_total_inventory_xcr = Some(
                                parse_decimal_xcr(val)
                                    .filter(|a| !a.is_zero())
                                    .ok_or_else(|| {
                                        String::from(
                                            "--max-total-inventory-xcr requires a positive XCR amount",
                                        )
                                    })?,
                            );
                        }
                        "--min-spread-bps" => {
                            min_spread_bps = val
                                .parse::<u16>()
                                .ok()
                                .filter(|&bps| bps <= MAX_SWAP_SPREAD_BPS)
                                .ok_or_else(|| {
                                    format!(
                                        "--min-spread-bps must be an integer in 0..={MAX_SWAP_SPREAD_BPS}"
                                    )
                                })?;
                        }
                        "--htlc-timelock-secs" | "--timelock-secs" => {
                            htlc_timelock_secs =
                                val.parse::<u64>().ok().filter(|&s| s >= 2_100).ok_or_else(
                                    || String::from("--htlc-timelock-secs must be >= 2100"),
                                )?;
                        }
                        "--lnd-rest" => lnd_rest = Some(val.clone()),
                        "--macaroon-hex" => {
                            if val != "-" && !val.starts_with('@') {
                                return Err(String::from(
                                    "refusing raw inline secret on --macaroon-hex: command-line arguments are visible in process listings. Pass `--macaroon-hex -` (stdin), `--macaroon-hex @<owner-only-file>`, or `--macaroon-file <owner-only-file>` instead.",
                                ));
                            }
                            macaroon_hex = Some(ZeroizingString::new(val.clone()));
                        }
                        "--macaroon-file" => macaroon_file = Some(PathBuf::from(val)),
                        "--max-requests" => {
                            max_requests = Some(
                                val.parse::<usize>()
                                    .map_err(|_| String::from("--max-requests takes a count"))?,
                            );
                        }
                        "--shutdown-file" => shutdown_file = Some(PathBuf::from(val)),
                        _ => unreachable!(),
                    }
                    i += 2;
                }
                other => return Err(format!("unknown swap-maker option `{other}`")),
            }
        }

        let resolved_inventory = max_total_inventory_xcr
            .unwrap_or_else(|| defaults.max_total_inventory_xcr.max(max_per_swap_xcr));
        if resolved_inventory < max_per_swap_xcr {
            return Err(String::from(
                "--max-total-inventory-xcr must be >= --max-per-swap-xcr",
            ));
        }
        if lnd_rest.is_some() && macaroon_hex.is_none() && macaroon_file.is_none() {
            return Err(String::from(
                "--lnd-rest requires --macaroon-hex <- | @owner-only-file> or --macaroon-file <PATH>",
            ));
        }

        Ok(Self {
            bind_addr,
            network,
            explicit_node,
            node_list,
            wallet_path,
            password_stdin,
            sats_per_xcr,
            max_per_swap_xcr,
            max_total_inventory_xcr: resolved_inventory,
            min_spread_bps,
            htlc_timelock_secs,
            lnd_rest,
            simulate_ln,
            macaroon_hex,
            macaroon_file,
            max_requests,
            shutdown_file,
            shutdown_on_eof,
        })
    }
}

/// Intercepts `xcr-cli swap-maker` and parses its dedicated RFQ / LND flags before running the
/// non-custodial quote & settlement responder.
#[allow(dead_code)]
pub(crate) fn main_command(args: &[String]) -> Option<i32> {
    if args.first()?.as_str() != "swap-maker" {
        return None;
    }
    let parsed = match SwapMakerCliArgs::parse(&args[1..]) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {}", clean_term_multiline(&e));
            return Some(2);
        }
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    Some(match run_swap_maker_cli_with_shutdown(parsed, shutdown) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: swap-maker failed: {}", clean_term_multiline(&e));
            1
        }
    })
}

/// Runs `swap-maker` wired onto `run_swap_maker_http_with_shutdown` so SIGINT/SIGTERM wrappers,
/// `--shutdown-file <PATH>`, `--shutdown-on-eof`, and tests can gracefully drain and exit
/// (`[S5-M2]`).
pub(crate) fn run_swap_maker_cli_with_shutdown(
    parsed: SwapMakerCliArgs,
    shutdown: Arc<AtomicBool>,
) -> Result<(), String> {
    let input = if parsed.password_stdin {
        PassphraseInput::from_stdin().map_err(|e| e.to_string())?
    } else {
        PassphraseInput::Terminal
    };
    let wallet = input
        .wallet(parsed.wallet_path.clone())
        .map_err(|e| e.to_string())?;
    session::enforce_mainnet_current_seed(&wallet)?;
    let (seed, role) = xcr_cli::load_wallet_seed_with_role_zeroizing(&wallet)
        .map_err(|e| format!("could not unlock {}: {e}", wallet.display()))?;
    let (maker_address, _, _) = xcr_cli::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet.path()),
        seed.as_bytes(),
    );

    let network = parsed.network.unwrap_or_else(xcr_cli::cli_network);
    let resolved_node = session::resolve_node_addr_for_network(
        network,
        &parsed.wallet_path,
        parsed.explicit_node,
        &parsed.node_list,
    );

    let config = SwapMakerConfig {
        max_per_swap_xcr: parsed.max_per_swap_xcr,
        max_total_inventory_xcr: parsed.max_total_inventory_xcr,
        min_spread_bps: parsed.min_spread_bps,
        sats_per_xcr: parsed.sats_per_xcr,
        htlc_timelock_secs: parsed.htlc_timelock_secs,
        node_addr: resolved_node,
    };
    config.validate().map_err(str::to_owned)?;
    let mut engine = SwapMakerEngine::new(config);

    // Optional graceful-shutdown watchers (safe Rust, zero `unsafe_code`):
    // 1. `--shutdown-file <PATH>`: flips `shutdown` to true as soon as the sentinel file appears.
    let done_flag = Arc::new(AtomicBool::new(false));
    let file_watcher = parsed.shutdown_file.clone().map(|sentinel| {
        let stop = Arc::clone(&shutdown);
        let done = Arc::clone(&done_flag);
        std::thread::Builder::new()
            .name("swap-maker-shutdown-watch".into())
            .spawn(move || {
                while !done.load(Ordering::Relaxed) && !stop.load(Ordering::Relaxed) {
                    if sentinel.exists() {
                        stop.store(true, Ordering::SeqCst);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            })
            .ok()
    });
    // 2. `--shutdown-on-eof`: flips `shutdown` to true when stdin closes (e.g. parent supervisor).
    if parsed.shutdown_on_eof {
        let stop = Arc::clone(&shutdown);
        let _ = std::thread::Builder::new()
            .name("swap-maker-stdin-eof".into())
            .spawn(move || {
                use std::io::Read;
                let mut buf = [0u8; 64];
                let mut stdin = std::io::stdin();
                while let Ok(n) = stdin.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                }
                stop.store(true, Ordering::SeqCst);
            });
    }

    println!("Swap-Maker Account : {maker_address}");
    println!("HTTP RFQ Bind      : {}", parsed.bind_addr);
    println!("Credits Node RPC   : {resolved_node}");
    println!(
        "Rate & Spread      : {} sats/XCR (+{} bps)",
        parsed.sats_per_xcr, parsed.min_spread_bps
    );
    println!(
        "Caps (Swap / Inv)  : {} / {}",
        parsed.max_per_swap_xcr.format_symbolic(),
        parsed.max_total_inventory_xcr.format_symbolic()
    );
    if let Some(ref sf) = parsed.shutdown_file {
        println!("Shutdown Sentinel  : {}", sf.display());
    }

    let serve_result = if let Some(host_port) = parsed.lnd_rest {
        let mac_hex = if let Some(ref mf) = parsed.macaroon_file {
            let raw = xcr_secrets::read_owner_only_file(mf)
                .map_err(|e| format!("could not read {}: {e}", mf.display()))?;
            ZeroizingBytes::from_vec(raw)
                .into_zeroizing_string()
                .map_err(|e| format!("could not read {}: {e}", mf.display()))?
                .trimmed_owned()
        } else {
            let raw_mac = parsed.macaroon_hex.unwrap_or_default();
            if raw_mac.as_str() != "-" && !raw_mac.as_str().starts_with('@') {
                return Err(String::from(
                    "refusing raw inline secret on --macaroon-hex: command-line arguments are visible in process listings. Pass `--macaroon-hex -` (stdin), `--macaroon-hex @<owner-only-file>`, or `--macaroon-file <owner-only-file>` instead.",
                ));
            }
            input
                .resolve_secret_arg("--macaroon-hex", raw_mac.as_str())
                .map_err(|e| e.to_string())?
        };
        // `RB2-H01`: Base timeout for fast LND REST calls; `pay_bolt11_invoice_bounded`
        // automatically extends HTTP deadlines to `>= timeout_seconds + 15s` and reconciles
        // via `GET /v2/router/track/{payment_hash}` on transport timeout or ambiguous responses.
        let mut backend = LndRestBackend::new(
            host_port.clone(),
            mac_hex.as_str().to_owned(),
            Duration::from_secs(15),
        )
        .map_err(|e| e.to_string())?;
        println!("Lightning Backend  : LND REST ({})", clean_term(&host_port));
        run_swap_maker_http_with_shutdown(
            parsed.bind_addr,
            &wallet,
            &mut engine,
            &mut backend,
            parsed.max_requests,
            Arc::clone(&shutdown),
        )
        .map_err(|e| e.to_string())
    } else {
        if network == xcr_consensus::NetworkProfile::Mainnet {
            done_flag.store(true, Ordering::SeqCst);
            return Err(String::from(
                "Mainnet swap-maker requires `--lnd-rest <HOST:PORT>` with a real LND backend (LoopbackSelfCustodyLnBackend is unconditionally disallowed on Mainnet)",
            ));
        }
        if !parsed.simulate_ln {
            done_flag.store(true, Ordering::SeqCst);
            return Err(String::from(
                "swap-maker requires `--lnd-rest <HOST:PORT>` (or explicit `--simulate-ln` on --devnet/--testnet to run the simulated LoopbackSelfCustodyLnBackend)",
            ));
        }
        let mut raw_loop_seed = domain_hash("XCR.CLI.SWAP_MAKER_LOOPBACK.V1", &[seed.as_bytes()]).0;
        let loop_seed = ZeroizingSeed::new(raw_loop_seed);
        xcr_sdk::wipe_bytes(&mut raw_loop_seed);
        let hrp = bolt11_hrp_for_network(network);
        let mut backend = LoopbackSelfCustodyLnBackend::with_network(*loop_seed.as_bytes(), hrp);
        println!("Lightning Backend  : LoopbackSelfCustodyLnBackend ({hrp}, --simulate-ln)");
        run_swap_maker_http_with_shutdown(
            parsed.bind_addr,
            &wallet,
            &mut engine,
            &mut backend,
            parsed.max_requests,
            Arc::clone(&shutdown),
        )
        .map_err(|e| e.to_string())
    };

    done_flag.store(true, Ordering::SeqCst);
    if let Some(Some(handle)) = file_watcher {
        let _ = handle.join();
    }

    let bound = serve_result?;
    println!("Swap-maker finished cleanly on {bound}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn swap_maker_cli_args_parse_flags_and_validate_bounds() {
        let parsed = SwapMakerCliArgs::parse(&vec_args(&[
            "--bind",
            "127.0.0.1:9455",
            "--sats-per-xcr",
            "1000",
            "--max-per-swap-xcr",
            "250",
            "--min-spread-bps",
            "50",
            "--lnd-rest",
            "127.0.0.1:8080",
            "--macaroon-hex",
            "-",
            "--once",
        ]))
        .unwrap();
        assert_eq!(parsed.bind_addr, "127.0.0.1:9455".parse().unwrap());
        assert_eq!(parsed.sats_per_xcr, 1_000);
        assert_eq!(parsed.max_per_swap_xcr, Amount::from_credits(250).unwrap());
        assert_eq!(parsed.min_spread_bps, 50);
        assert_eq!(parsed.lnd_rest.as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(parsed.macaroon_hex.as_deref(), Some("-"));
        assert_eq!(parsed.max_requests, Some(1));

        // MD-19: Raw inline `--macaroon-hex <literal>` on argv MUST fail closed!
        let mac_err = SwapMakerCliArgs::parse(&vec_args(&[
            "--lnd-rest",
            "127.0.0.1:8080",
            "--macaroon-hex",
            "0102abcdef",
        ]))
        .unwrap_err();
        assert!(mac_err.contains("--macaroon-hex"), "{mac_err}");

        // `@<owner-only-file>` and `--macaroon-file` parse cleanly:
        assert!(
            SwapMakerCliArgs::parse(&vec_args(&[
                "--lnd-rest",
                "127.0.0.1:8080",
                "--macaroon-hex",
                "@./lnd.macaroon.hex",
            ]))
            .is_ok()
        );
        assert!(
            SwapMakerCliArgs::parse(&vec_args(&[
                "--lnd-rest",
                "127.0.0.1:8080",
                "--macaroon-file",
                "./lnd.macaroon.hex",
            ]))
            .is_ok()
        );

        // Missing macaroon with --lnd-rest is rejected:
        assert!(SwapMakerCliArgs::parse(&vec_args(&["--lnd-rest", "127.0.0.1:8080"])).is_err());
        // Spread > 2500 bps is rejected:
        assert!(SwapMakerCliArgs::parse(&vec_args(&["--min-spread-bps", "3000"])).is_err());
        // `C-28`: HTLC timelock below SwapMakerConfig minimum (2100s) is rejected by CLI parser:
        assert!(SwapMakerCliArgs::parse(&vec_args(&["--htlc-timelock-secs", "120"])).is_err());
        assert!(SwapMakerCliArgs::parse(&vec_args(&["--htlc-timelock-secs", "2099"])).is_err());
        assert_eq!(
            SwapMakerCliArgs::parse(&vec_args(&["--htlc-timelock-secs", "2100"]))
                .unwrap()
                .htlc_timelock_secs,
            2_100
        );

        // Shutdown flags & legacy `--practice` alias parse cleanly:
        let with_shutdown = SwapMakerCliArgs::parse(&vec_args(&[
            "--practice",
            "--shutdown-file",
            "./stop.flag",
            "--shutdown-on-eof",
        ]))
        .unwrap();
        assert_eq!(
            with_shutdown.shutdown_file,
            Some(PathBuf::from("./stop.flag"))
        );
        assert!(with_shutdown.shutdown_on_eof);
    }

    #[test]
    fn btc_htlc_u64_cltv_supports_year_2106_and_swap_maker_shuts_down_cleanly() {
        let hashlock = "22".repeat(32);
        // Valid on-curve compressed secp256k1 points (`G` and `2G`).
        let claim_pub = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let refund_pub = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
        // Year 2128 (`5_000_000_000 > u32::MAX`) must succeed without u32 truncation:
        let (script_hex, addr) = cli_build_btc_p2wsh_swap_address_u64(
            true,
            &hashlock,
            claim_pub,
            refund_pub,
            5_000_000_000,
        )
        .unwrap();
        assert!(addr.starts_with("bc1q"));
        assert!(!script_hex.is_empty());

        // Graceful shutdown of swap-maker via `--shutdown-file` on LocalDevnet:
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_swap_shutdown_{}_{}",
            std::process::id(),
            xcr_crypto::os_random_32()[0]
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("maker.wallet");
        let wf = xcr_cli::WalletFile::new(wallet_path.clone());
        let seed = xcr_sdk::new_master_seed();
        xcr_wallet::save_wallet_seed(&wf, &seed).unwrap();
        let sentinel = dir.join("shutdown.flag");

        let parsed = SwapMakerCliArgs::parse(&vec_args(&[
            "--devnet",
            "--simulate-ln",
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--node",
            "127.0.0.1:9400",
            "--shutdown-file",
            sentinel.to_str().unwrap(),
        ]))
        .unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let sentinel_bg = sentinel.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            std::fs::write(&sentinel_bg, b"stop").unwrap();
        });
        run_swap_maker_cli_with_shutdown(parsed, shutdown).unwrap();
        stopper.join().unwrap();

        // 17 H-02 regression: devnet/testnet WITHOUT --simulate-ln refuses simulated LN backend,
        // and Mainnet refuses simulated LN backend EVEN WITH --simulate-ln!
        let devnet_no_sim = SwapMakerCliArgs::parse(&vec_args(&[
            "--devnet",
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--node",
            "127.0.0.1:9400",
        ]))
        .unwrap();
        assert!(
            run_swap_maker_cli_with_shutdown(devnet_no_sim, Arc::new(AtomicBool::new(false)))
                .unwrap_err()
                .contains("--simulate-ln")
        );

        let mainnet_with_sim = SwapMakerCliArgs::parse(&vec_args(&[
            "--mainnet",
            "--simulate-ln",
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--node",
            "127.0.0.1:9400",
        ]))
        .unwrap();
        assert!(
            run_swap_maker_cli_with_shutdown(mainnet_with_sim, Arc::new(AtomicBool::new(false)))
                .unwrap_err()
                .contains("Mainnet")
        );

        // 17 M-02 regression: BOLT-11 HRP tracks active network instead of hardcoding "lnbc".
        assert_eq!(
            bolt11_hrp_for_network(xcr_consensus::NetworkProfile::Mainnet),
            "lnbc"
        );
        assert_eq!(
            bolt11_hrp_for_network(xcr_consensus::NetworkProfile::TestnetBeta),
            "lntb"
        );
        assert_eq!(
            bolt11_hrp_for_network(xcr_consensus::NetworkProfile::LocalDevnet),
            "lnbcrt"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
