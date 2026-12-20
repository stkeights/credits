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

//! Wallet file commands: create, encrypt, check, move, prove an address, back up and recover.

use std::path::{Path, PathBuf};
use std::process;

use xcr_cli::{
    cli_combine_shamir_backup, cli_decrypt_wallet_file, cli_encrypt_wallet_file,
    cli_export_watch_descriptor, cli_import_watch_descriptor, cli_init_wallet,
    cli_recover_from_century_backup, cli_recover_from_words, cli_split_shamir_backup,
    cli_watch_audit_report, cli_watch_export_tax_csv,
};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_sdk::ZeroizingSeed;

use crate::passphrase_input::{PassphraseInput, ZeroizingString};
use crate::session;
use crate::{CliOpts, clean_term, clean_term_multiline, fail};

/// `xcr-cli init-wallet`.
pub(crate) fn cmd_init_wallet(opts: &CliOpts) {
    let mut raw_seed = xcr_sdk::new_master_seed();
    let seed = ZeroizingSeed::new(raw_seed);
    xcr_sdk::wipe_bytes(&mut raw_seed);
    let wallet_path = &opts.wallet_path;
    match opts.call_rpc(|peer| cli_init_wallet(wallet_path, *seed.as_bytes(), peer)) {
        Ok((addr, NodeRpcResponse::AccountInfo { balance, nonce, .. })) => {
            println!("Initialized wallet : {}", wallet_path.display());
            println!("Pocket Address     : {addr}");
            println!("Balance            : {}", balance.format_symbolic());
            println!("Nonce              : {nonce}");
            let card = xcr_sdk::format_backup_card_24(seed.as_bytes());
            println!("\n24-Word Paper Recovery Sheet (store offline):");
            print!("{card}");
            if wallet_path.new_file_passphrase().is_some() {
                println!(
                    "\nEncrypted wallet on disk: two-slot XCRENC06, Argon2id 64 MiB (plaintext seed never written)."
                );
            } else {
                println!(
                    "\nThe wallet file is not encrypted. Give it a passphrase with `xcr-cli encrypt-wallet --wallet {}`.",
                    wallet_path.display()
                );
            }
        }
        Ok((_, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("init-wallet failed: {e}")),
    }
}

/// `xcr-cli split-backup`.
pub(crate) fn cmd_split_backup(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        threshold,
        total_shares,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.SHAMIR_ENT.V1", &[&os_ent]).0;
        match cli_split_shamir_backup(&wallet_path, threshold, total_shares, ent) {
            Ok(shares) => {
                for sh in shares {
                    println!("{}\n", sh.format_guardian_card());
                }
            }
            Err(e) => fail(&format!("split-backup failed: {e}")),
        }
    }
}

/// `xcr-cli combine-backup`.
pub(crate) fn cmd_combine_backup(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        shares_list,
        ..
    } = opts.clone();
    {
        let uris: Vec<&str> = shares_list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if uris.is_empty() {
            fail("pass `--shares-list \"xcrshare1_...,xcrshare1_...\"`");
        }
        match cli_combine_shamir_backup(&wallet_path, &uris) {
            Ok((account_addr, stealth_uri)) => {
                println!(
                    "Reconstructed wallet from {} Guardian Shares -> {}",
                    uris.len(),
                    wallet_path.display()
                );
                println!("Pocket Address : {account_addr}");
                println!("Stealth URI    : {stealth_uri}");
            }
            Err(e) => fail(&format!("combine-backup failed: {e}")),
        }
    }
}

/// `xcr-cli encrypt-wallet [--password-stdin]`: gives the wallet a passphrase, or changes it.
/// A wallet with a duress decoy keeps it.
pub(crate) fn cmd_encrypt_wallet(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        passphrases,
        ..
    } = opts.clone();
    let mut raw = xcr_cli::duress_pin::read_wallet_file(wallet_path.path())
        .unwrap_or_else(|e| fail(&format!("encrypt-wallet failed: {e}")));
    let encrypted = xcr_sdk::is_encrypted_wallet_bytes(&raw);
    xcr_sdk::wipe_vec(&mut raw);
    // An unencrypted wallet's "own" passphrase is the one it is about to get.
    let new_pass = match (encrypted, wallet_path.new_file_passphrase()) {
        (false, Some(given)) => xcr_sdk::ZeroizingPassphrase::from(given),
        _ => passphrases
            .new_passphrase(&wallet_path.display().to_string())
            .unwrap_or_else(|e| fail(&format!("encrypt-wallet failed: {e}"))),
    };
    match cli_encrypt_wallet_file(&wallet_path, new_pass.as_str()) {
        Ok(()) => println!(
            "Encrypted wallet {} (two-slot XCRENC06, Argon2id 64 MiB).",
            wallet_path.display()
        ),
        Err(e) => fail(&format!("encrypt-wallet failed: {e}")),
    }
}

/// `xcr-cli decrypt-wallet --out <new file> [--password-stdin]`: writes an unencrypted copy of
/// the wallet to a new file. The encrypted wallet is left as it is.
pub(crate) fn cmd_decrypt_wallet(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        out_path,
        ..
    } = opts.clone();
    let Some(out) = out_path else {
        fail(
            "pass `--out <new file>`: the unencrypted copy goes to a new file and the encrypted wallet is kept",
        );
    };
    match cli_decrypt_wallet_file(&wallet_path, &out) {
        Ok(()) => println!(
            "Wrote an UNENCRYPTED copy of {} to {} (XCRSEED1). Anyone who can read it can spend; delete it when done.",
            wallet_path.display(),
            out.display()
        ),
        Err(e) => fail(&format!("decrypt-wallet failed: {e}")),
    }
}

/// `xcr-cli check-seed`.
pub(crate) fn cmd_check_seed(opts: &CliOpts) {
    match opts.wallet_session.seed_check() {
        Ok(check) => {
            println!("Wallet  : {}", opts.wallet_path.display());
            println!("Address : {}", check.address.short_hex());
            if check.current {
                println!("Seed    : made by this version (OS randomness). Safe to keep.");
            } else {
                println!(
                    "Seed    : made by an EARLIER BUILD whose seeds can be guessed. Don't use it on mainnet."
                );
                if check.file_leaks_seed {
                    println!(
                        "          This file also stores half the seed in clear text. Keep it private until it's empty."
                    );
                }
                println!(
                    "Fix     : xcr-cli move-wallet --wallet {} --new-wallet <new file>",
                    opts.wallet_path.display()
                );
                process::exit(3);
            }
        }
        Err(e) => fail(&format!("check-seed failed: {e}")),
    };
}

/// `xcr-cli move-wallet`.
pub(crate) fn cmd_move_wallet(opts: &CliOpts) {
    let wallet_path = &opts.wallet_path;
    let Some(ref new_path) = opts.new_wallet_path else {
        fail("pass `--new-wallet <file>` for the new wallet");
    };
    // An existing new file (an interrupted move) is opened with its passphrase. A new one is
    // sealed with a new passphrase when the old wallet has one (asked for, or the second
    // `--password-stdin` line), with the given one under `--password-stdin` otherwise, and
    // left unencrypted when no passphrase is involved at all.
    let new_wallet = if new_path.exists() {
        opts.passphrases.other_wallet(new_path.clone())
    } else if wallet_path.is_file()
        && xcr_cli::duress_pin::read_wallet_file(wallet_path.path()).is_ok_and(|mut raw| {
            let enc = xcr_sdk::is_encrypted_wallet_bytes(&raw);
            xcr_sdk::wipe_vec(&mut raw);
            enc
        })
    {
        // Open the old wallet first (cached in session), so its passphrase is asked first.
        let _ = opts
            .unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("move-wallet failed: {e}")));
        let pass = opts
            .passphrases
            .new_passphrase(&new_path.display().to_string())
            .unwrap_or_else(|e| fail(&format!("move-wallet failed: {e}")));
        xcr_cli::WalletFile::with_passphrase(new_path.clone(), pass)
    } else if let Some(given) = wallet_path.new_file_passphrase() {
        // `--password-stdin` with an unencrypted old wallet: its line seals the new one.
        xcr_cli::WalletFile::with_passphrase(new_path.clone(), given.into())
    } else {
        xcr_cli::WalletFile::new(new_path.clone())
    };
    match opts.call_rpc(|peer| xcr_cli::cli_move_wallet(wallet_path, &new_wallet, peer)) {
        Ok(report) => {
            println!("New wallet : {}", new_path.display());
            println!("Address    : {}", report.new_address.short_hex());
            if let Some(card) = &report.new_words_card {
                println!("\nNew 24-word recovery sheet. Write it down now and store it offline:");
                print!("{card}");
                println!();
            }
            if report.moved.is_zero() {
                println!("Nothing to move: the old wallet has no spendable balance.");
            } else {
                println!(
                    "Moved {} to the new wallet's private address. Run `claim-stealth --wallet {}` to collect it.",
                    report.moved.format_display(),
                    new_path.display()
                );
            }
            println!(
                "Use the new wallet from now on. Money in a Safety Vault or the private pool must be withdrawn and moved separately."
            );
        }
        Err(e) => fail(&format!(
            "move-wallet failed: {e}. Nothing was lost; run the same command again to retry."
        )),
    }
}

/// `xcr-cli prove-address`.
pub(crate) fn cmd_prove_address(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("prove-address failed: {e}")));
    let proof = xcr_sdk::prove_account_ownership(
        &xcr_wallet::cli_chain(),
        unlocked.network_seed(),
        &opts.challenge_arg,
    )
    .unwrap_or_else(|e| fail(&format!("prove-address failed: {e}")));
    let address = xcr_sdk::account_keypair(unlocked.network_seed()).address();
    println!(
        "Address  : {} ({})",
        address.short_hex(),
        xcr_sdk::hex_encode(address.as_bytes())
    );
    println!("Challenge: {}", clean_term(opts.challenge_arg.trim()));
    match &opts.out_path {
        Some(p) => match std::fs::write(p, format!("{proof}\n")) {
            Ok(()) => println!(
                "Proof saved to {}. Give that file to the exchange.",
                p.display()
            ),
            Err(e) => fail(&format!("couldn't write {}: {e}", p.display())),
        },
        None => println!("Proof (give this to the exchange):\n{proof}"),
    }
    println!("It shows you control this address. It reveals no balance or history.");
}

/// `xcr-cli verify-address-proof`.
pub(crate) fn cmd_verify_address_proof(opts: &CliOpts) {
    let CliOpts {
        challenge_arg,
        address_arg,
        proof_arg,
        ..
    } = opts.clone();
    {
        // `--proof` takes the proof itself or a file that holds it.
        let proof = if !proof_arg
            .trim()
            .starts_with(xcr_sdk::OWNERSHIP_PROOF_PREFIX)
            && std::path::Path::new(proof_arg.trim()).is_file()
        {
            std::fs::read_to_string(proof_arg.trim()).unwrap_or_default()
        } else {
            proof_arg.clone()
        };
        match xcr_sdk::verify_ownership(&xcr_wallet::cli_chain(), &proof, &challenge_arg) {
            Ok(address) => {
                let full = xcr_sdk::hex_encode(address.as_bytes());
                let want = address_arg.trim().to_ascii_lowercase();
                if !want.is_empty() && want != full && want != address.short_hex() {
                    fail(&format!(
                        "the proof is valid, but for {} ({full}), not {}",
                        address.short_hex(),
                        address_arg.trim()
                    ));
                }
                println!(
                    "Valid: the holder of this proof controls {} ({full}).",
                    address.short_hex()
                );
            }
            Err(e) => fail(&format!("not valid: {e}")),
        }
    }
}

/// `xcr-cli backup`.
pub(crate) fn cmd_backup(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("backup failed: {e}")));
    let phrase = xcr_sdk::encode_mnemonic_24(unlocked.master_seed());
    let card = xcr_sdk::format_backup_card_24(unlocked.master_seed());
    println!("Wallet File: {}", opts.wallet_path.display());
    println!("24-Word Checksummed Paper Recovery Card:\n");
    print!("{card}");
    println!("\nSingle-line phrase:\n{phrase}");
}

/// `xcr-cli recover`.
pub(crate) fn cmd_recover(opts: &CliOpts) {
    let words = opts
        .passphrases
        .recovery_words("The 24 recovery words: ")
        .unwrap_or_else(|e| fail(&format!("recover: {e}")));
    match cli_recover_from_words(&opts.wallet_path, words.as_str()) {
        Ok((account_addr, stealth_uri)) => {
            println!("Recovered wallet : {}", opts.wallet_path.display());
            println!("Pocket Address   : {account_addr}");
            println!("Stealth URI      : {stealth_uri}");
        }
        Err(e) => fail(&format!("recover failed: {e}")),
    }
}

/// `xcr-cli century-backup`.
pub(crate) fn cmd_century_backup(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("century-backup failed: {e}")));
    let uri = xcr_sdk::encode_century_backup_uri(unlocked.master_seed());
    let plate = xcr_sdk::format_century_backup_plate(unlocked.master_seed());
    println!("Wallet File: {}", opts.wallet_path.display());
    println!(
        "Language-Neutral RS(44, 36) Century Plate (heals up to 8 '???' erasures or 4 errors):\n"
    );
    println!("{plate}\n");
    println!("Single-line URI:\n{uri}");
}

/// `xcr-cli century-recover`.
pub(crate) fn cmd_century_recover(opts: &CliOpts) {
    let plate = opts
        .passphrases
        .recovery_words(
            "The century plate (44 three-digit groups, ??? for unreadable ones) or its xcrcentury1_ URI: ",
        )
        .unwrap_or_else(|e| fail(&format!("century-recover: {e}")));
    match cli_recover_from_century_backup(&opts.wallet_path, plate.as_str()) {
        Ok((account_addr, stealth_uri)) => {
            println!("Recovered wallet : {}", opts.wallet_path.display());
            println!("Pocket Address   : {account_addr}");
            println!("Stealth URI      : {stealth_uri}");
        }
        Err(e) => fail(&format!("century-recover failed: {e}")),
    }
}

/// `xcr-cli account-id`.
pub(crate) fn cmd_account_id(opts: &CliOpts) {
    if !opts.wallet_path.exists() {
        let mut raw = xcr_sdk::new_master_seed();
        let save_res = xcr_wallet::save_wallet_seed(&opts.wallet_path, &raw);
        xcr_sdk::wipe_bytes(&mut raw);
        if let Err(e) = save_res {
            fail(&format!("pocket-id failed: {e}"));
        }
    }
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("pocket-id failed: {e}")));
    let binding = xcr_cli::key_change::load_any_rotated_account_binding(opts.wallet_path.path());
    let scheme = binding
        .as_ref()
        .map_or(xcr_sdk::ACCOUNT_SCHEME, |b| b.active_scheme);
    let kp = xcr_sdk::account_keypair_for_scheme(unlocked.network_seed(), scheme)
        .unwrap_or_else(|| xcr_sdk::account_keypair(unlocked.network_seed()));
    let addr = binding
        .as_ref()
        .map_or_else(|| kp.address(), |b| b.account_address);
    let pk = kp.public_key();
    let pk_hex66 = format!("{:02x}{}", pk.scheme as u8, pk.merkle_root);
    println!("Pocket Address : {}", xcr_primitives::Hash32(addr.0));
    println!("Short Pocket   : {}", addr.short_hex());
    println!("PubKey (66-hex): {pk_hex66}");
    if let Some(b) = binding {
        println!(
            "Active Scheme  : {} (gen {}, rotated binding)",
            session::scheme_display_name(b.active_scheme),
            b.generation
        );
    }
}

// ============================================================================================== //
// IFR-19: Watch-Only & Treasury Audit Descriptor CLI Commands                                    //
// ============================================================================================== //

const WATCH_COMMANDS: [&str; 4] = [
    "export-watch-key",
    "import-watch-key",
    "watch-balance",
    "watch-tax-export",
];

/// Intercepts watch-only commands (`export-watch-key`, `import-watch-key`, `watch-balance`,
/// `watch-tax-export`) that accept positional `<watch_file>` / `<xcrwatch1:...>` / `<out.csv>`
/// arguments as well as standard `--wallet`, `--node`, `--handle`, `--out`, and `--password-stdin`
/// flags.
#[allow(dead_code)]
pub(crate) fn main_command(args: &[String]) -> Option<i32> {
    let cmd = args.first()?.as_str();
    if !WATCH_COMMANDS.contains(&cmd) {
        return None;
    }
    let res = match run_watch_cli(cmd, &args[1..]) {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("error: {}", clean_term_multiline(&msg));
            1
        }
    };
    Some(res)
}

fn run_watch_cli(cmd: &str, tail: &[String]) -> Result<(), String> {
    let mut explicit_node: Option<std::net::SocketAddr> = None;
    let mut node_list: Vec<std::net::SocketAddr> = Vec::new();
    let mut wallet_path = PathBuf::from("./credit.wallet");
    let mut handle_hint: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut viewing_uri: Option<String> = None;
    let mut password_stdin = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < tail.len() {
        match tail[i].as_str() {
            "--testnet" | "--practice" | "--devnet" | "--mainnet" => {
                i += 1;
            }
            "--network" => {
                let val = tail
                    .get(i + 1)
                    .ok_or_else(|| String::from("--network requires a value"))?;
                let _ = session::parse_network_name(val)?;
                i += 2;
            }
            "--password-stdin" => {
                password_stdin = true;
                i += 1;
            }
            flag @ ("--node" | "--nodes" | "--wallet" | "--handle" | "--out" | "--viewing-key"
            | "--code") => {
                let val = tail
                    .get(i + 1)
                    .ok_or_else(|| format!("{flag} requires a value"))?;
                match flag {
                    "--node" => {
                        explicit_node = Some(
                            val.parse()
                                .map_err(|e| format!("invalid --node socket address: {e}"))?,
                        );
                    }
                    "--nodes" => {
                        for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            let addr: std::net::SocketAddr = item
                                .parse()
                                .map_err(|e| format!("invalid --nodes address `{item}`: {e}"))?;
                            node_list.push(addr);
                        }
                    }
                    "--wallet" => wallet_path = PathBuf::from(val),
                    "--handle" => handle_hint = Some(val.clone()),
                    "--out" => out_path = Some(PathBuf::from(val)),
                    "--viewing-key" | "--code" => viewing_uri = Some(val.clone()),
                    _ => unreachable!(),
                }
                i += 2;
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option `{other}` for {cmd}"));
            }
            pos => {
                positionals.push(pos.to_owned());
                i += 1;
            }
        }
    }

    let input = if password_stdin {
        PassphraseInput::from_stdin().map_err(|e| e.to_string())?
    } else {
        PassphraseInput::Terminal
    };

    match cmd {
        "export-watch-key" => {
            let wallet = input.wallet(wallet_path).map_err(|e| e.to_string())?;
            let hint = handle_hint
                .as_deref()
                .or_else(|| positionals.first().map(String::as_str));
            let uri = cli_export_watch_descriptor(&wallet, hint)
                .map_err(|e| format!("export-watch-key failed: {e}"))?;
            let desc = xcr_sdk::WatchOnlyDescriptor::decode_uri(&uri)
                .map_err(|e| format!("export-watch-key internal check failed: {e}"))?;
            if let Some(ref save_to) = out_path {
                desc.save_watch_file(save_to)
                    .map_err(|e| format!("failed to write {}: {e}", save_to.display()))?;
                println!("Saved Watch File   : {}", save_to.display());
            }
            print_exported_watch_descriptor(&desc, &uri);
            Ok(())
        }
        "import-watch-key" => {
            let watch_file = positionals
                .first()
                .map(PathBuf::from)
                .or(out_path)
                .ok_or_else(|| {
                    String::from("usage: xcr-cli import-watch-key <watch_file> <xcrwatch1:...>")
                })?;
            let mut raw_uri = positionals
                .get(1)
                .cloned()
                .or(viewing_uri)
                .map(ZeroizingString::new)
                .ok_or_else(|| {
                    String::from("usage: xcr-cli import-watch-key <watch_file> <xcrwatch1:...>")
                })?;
            if raw_uri.as_str() == "-" || raw_uri.as_str().starts_with('@') {
                raw_uri = input
                    .resolve_secret_arg("xcrwatch1", raw_uri.as_str())
                    .map_err(|e| e.to_string())?;
            }
            let desc = cli_import_watch_descriptor(&watch_file, raw_uri.as_str())
                .map_err(|e| format!("import-watch-key failed: {e}"))?;
            print_imported_watch_descriptor(&watch_file, &desc);
            Ok(())
        }
        "watch-balance" => {
            let watch_file = positionals
                .first()
                .map(PathBuf::from)
                .or(out_path)
                .unwrap_or(wallet_path);
            let (_peer, report) = session::call_with_peer_failover(
                xcr_cli::cli_network(),
                &watch_file,
                explicit_node,
                &node_list,
                |peer| cli_watch_audit_report(&watch_file, peer),
            )
            .map_err(|e| format!("watch-balance failed: {e}"))?;
            print_watch_audit_report(&watch_file, &report);
            Ok(())
        }
        "watch-tax-export" => {
            let watch_file = positionals
                .first()
                .map(PathBuf::from)
                .unwrap_or(wallet_path);
            let csv_path = positionals
                .get(1)
                .map(PathBuf::from)
                .or(out_path)
                .ok_or_else(|| {
                    String::from("usage: xcr-cli watch-tax-export <watch_file> <out.csv>")
                })?;
            let (_peer, rows) = session::call_with_peer_failover(
                xcr_cli::cli_network(),
                &watch_file,
                explicit_node,
                &node_list,
                |peer| cli_watch_export_tax_csv(&watch_file, &csv_path, peer),
            )
            .map_err(|e| format!("watch-tax-export failed: {e}"))?;
            println!(
                "Exported {rows} watch-only treasury audit row(s) -> {}",
                csv_path.display()
            );
            Ok(())
        }
        _ => Err(format!("unknown watch command `{cmd}`")),
    }
}

fn print_exported_watch_descriptor(desc: &xcr_sdk::WatchOnlyDescriptor, uri: &str) {
    println!("Account Address    : {}", desc.account_address);
    println!("Stealth Short Code : {}", desc.stealth_short_code());
    println!(
        "Handle Hint        : {}",
        desc.handle_hint
            .as_deref()
            .map(clean_term)
            .unwrap_or_else(|| "(none)".to_owned())
    );
    println!("Watch-Only URI     : {uri}");
    println!(
        "Contains zero spending keys: auditors can verify Account and private stealth balances + memos, never spend or claim."
    );
}

fn print_imported_watch_descriptor(watch_file: &Path, desc: &xcr_sdk::WatchOnlyDescriptor) {
    println!("Saved Watch File   : {}", watch_file.display());
    println!("Account Address    : {}", desc.account_address);
    println!("Stealth Short Code : {}", desc.stealth_short_code());
    println!(
        "Handle Hint        : {}",
        desc.handle_hint
            .as_deref()
            .map(clean_term)
            .unwrap_or_else(|| "(none)".to_owned())
    );
}

fn print_watch_audit_report(watch_file: &Path, report: &xcr_cli::WatchAuditReport) {
    println!("Watch File         : {}", watch_file.display());
    println!("Account Address    : {}", report.account_address);
    println!("Stealth Short Code : {}", report.stealth_short_code);
    if let Some(ref h) = report.handle_hint {
        println!("Handle Hint        : {}", clean_term(h));
    }
    println!(
        "Account Balance    : {} (nonce {})",
        report.account_balance.format_symbolic(),
        report.account_nonce
    );
    println!(
        "Unspent Stealth    : {} ({} output(s))",
        report.unspent_stealth_balance.format_symbolic(),
        report.stealth_outputs.len()
    );
    println!(
        "Total Balance      : {}",
        report.total_balance.format_symbolic()
    );
    for out in &report.stealth_outputs {
        let memo_suffix = out
            .memo
            .as_deref()
            .filter(|m| !m.is_empty())
            .map(|m| format!(" | Memo: \"{}\"", clean_term(m)))
            .unwrap_or_default();
        println!(
            "  [STEALTH] {} : {}{memo_suffix}",
            out.one_time_address,
            out.amount.format_symbolic()
        );
    }
}

/// `xcr-cli export-watch-key [--handle @name.xcr]`.
#[allow(dead_code)]
pub(crate) fn cmd_export_watch_key(opts: &CliOpts) {
    let hint = (!opts.handle_arg.trim().is_empty()).then_some(opts.handle_arg.as_str());
    match cli_export_watch_descriptor(&opts.wallet_path, hint) {
        Ok(uri) => {
            let desc = xcr_sdk::WatchOnlyDescriptor::decode_uri(&uri)
                .unwrap_or_else(|e| fail(&format!("export-watch-key failed: {e}")));
            if let Some(ref save_to) = opts.out_path
                && let Err(e) = desc.save_watch_file(save_to)
            {
                fail(&format!("export-watch-key failed: {e}"));
            }
            print_exported_watch_descriptor(&desc, &uri);
        }
        Err(e) => fail(&format!("export-watch-key failed: {e}")),
    }
}

/// `xcr-cli import-watch-key <watch_file> <xcrwatch1:...>`.
#[allow(dead_code)]
pub(crate) fn cmd_import_watch_key(opts: &CliOpts) {
    let Some(ref watch_file) = opts.out_path else {
        fail(
            "usage: xcr-cli import-watch-key <watch_file> <xcrwatch1:...> (or --out <watch_file> --viewing-key <xcrwatch1:...>)",
        );
    };
    let uri = if !opts.viewing_key.trim().is_empty() {
        opts.viewing_key.as_str()
    } else if !opts.code_arg.trim().is_empty() {
        opts.code_arg.as_str()
    } else {
        fail("pass the `xcrwatch1:...` descriptor URI");
    };
    match cli_import_watch_descriptor(watch_file, uri) {
        Ok(desc) => print_imported_watch_descriptor(watch_file, &desc),
        Err(e) => fail(&format!("import-watch-key failed: {e}")),
    }
}

/// `xcr-cli watch-balance <watch_file>`.
#[allow(dead_code)]
pub(crate) fn cmd_watch_balance(opts: &CliOpts) {
    let watch_file = opts
        .out_path
        .as_deref()
        .unwrap_or_else(|| opts.wallet_path.path());
    match opts.call_rpc(|peer| cli_watch_audit_report(watch_file, peer)) {
        Ok(report) => print_watch_audit_report(watch_file, &report),
        Err(e) => fail(&format!("watch-balance failed: {e}")),
    }
}

/// `xcr-cli watch-tax-export <watch_file> <out.csv>`.
#[allow(dead_code)]
pub(crate) fn cmd_watch_tax_export(opts: &CliOpts) {
    let Some(ref csv_path) = opts.out_path else {
        fail(
            "usage: xcr-cli watch-tax-export <watch_file> <out.csv> (or --wallet <watch_file> --out <out.csv>)",
        );
    };
    match opts.call_rpc(|peer| cli_watch_export_tax_csv(opts.wallet_path.path(), csv_path, peer)) {
        Ok(rows) => println!(
            "Exported {rows} watch-only treasury audit row(s) -> {}",
            csv_path.display()
        ),
        Err(e) => fail(&format!("watch-tax-export failed: {e}")),
    }
}
