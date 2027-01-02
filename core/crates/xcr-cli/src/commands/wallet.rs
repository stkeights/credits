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

//! Wallet file commands: create, encrypt, check, move, prove an address, back up and recover.

use std::path::{Path, PathBuf};
use std::process;

use xcr_cli::stealth::StealthScanOptions;
use xcr_cli::{
    CompletedWalletPairingKind, cli_approve_device_pairing, cli_approve_device_pairing_full_seed,
    cli_combine_shamir_backup, cli_complete_device_pairing_into_wallet_verified,
    cli_decrypt_wallet_file, cli_encrypt_wallet_file, cli_export_watch_descriptor,
    cli_import_watch_descriptor, cli_init_wallet, cli_recover_from_century_backup,
    cli_recover_from_words, cli_send_compact_fast_payment_for_binding, cli_split_shamir_backup,
    cli_watch_audit_report_certified_for_account, cli_watch_audit_report_for_account_with_options,
    format_watch_audit_tax_csv, load_watch_descriptor_with_rotated_account,
    parse_watch_descriptor_uri, prove_address_for_active_account, watch_rotated_account_path,
};
use xcr_crypto::domain_hash;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{DevicePairingReceiver, ZeroizingSeed};

use crate::commands::node::{
    LightSyncAnchor, format_light_sync_anchor_text, parse_light_sync_anchor_text,
};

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
    // An unencrypted wallet's "own" passphrase is the one it is about to get; pass a
    // passphrase-less source handle when opening the plaintext `XCRSEED1` file so the
    // plaintext-downgrade guard is satisfied while sealing the new `XCRENC06` file.
    let (source_wallet, new_pass) = match (encrypted, wallet_path.new_file_passphrase()) {
        (false, Some(given)) => (
            xcr_cli::WalletFile::new(wallet_path.path().to_path_buf()),
            xcr_sdk::ZeroizingPassphrase::from(given),
        ),
        _ => (
            wallet_path.clone(),
            passphrases
                .new_passphrase(&wallet_path.display().to_string())
                .unwrap_or_else(|e| fail(&format!("encrypt-wallet failed: {e}"))),
        ),
    };
    match cli_encrypt_wallet_file(&source_wallet, new_pass.as_str()) {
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
    let old_encrypted = wallet_path.is_file()
        && xcr_cli::duress_pin::read_wallet_file(wallet_path.path()).is_ok_and(|mut raw| {
            let enc = xcr_sdk::is_encrypted_wallet_bytes(&raw);
            xcr_sdk::wipe_vec(&mut raw);
            enc
        });
    let (source_wallet, new_wallet) = if new_path.exists() {
        (
            wallet_path.clone(),
            opts.passphrases.other_wallet(new_path.clone()),
        )
    } else if old_encrypted {
        // Open the old wallet first (cached in session), so its passphrase is asked first.
        let _ = opts
            .unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("move-wallet failed: {e}")));
        let pass = opts
            .passphrases
            .new_passphrase(&new_path.display().to_string())
            .unwrap_or_else(|e| fail(&format!("move-wallet failed: {e}")));
        (
            wallet_path.clone(),
            xcr_cli::WalletFile::with_passphrase(new_path.clone(), pass),
        )
    } else if let Some(given) = wallet_path.new_file_passphrase() {
        // `--password-stdin` with an unencrypted old wallet: its line seals the new one.
        (
            xcr_cli::WalletFile::new(wallet_path.path().to_path_buf()),
            xcr_cli::WalletFile::with_passphrase(new_path.clone(), given.into()),
        )
    } else {
        (
            wallet_path.clone(),
            xcr_cli::WalletFile::new(new_path.clone()),
        )
    };
    match opts.call_rpc(|peer| xcr_cli::cli_move_wallet(&source_wallet, &new_wallet, peer)) {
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
    let (canonical_addr, mut kp, binding) = xcr_cli::key_change::active_account_for_wallet(
        (!unlocked.role().is_decoy()).then_some(opts.wallet_path.path()),
        unlocked.network_seed(),
    );
    let key_addr = kp.address();
    let (address, effective_challenge, proof) = prove_address_for_active_account(
        &xcr_wallet::cli_chain(),
        canonical_addr,
        &mut kp,
        &opts.challenge_arg,
    )
    .unwrap_or_else(|e| fail(&format!("prove-address failed: {e}")));
    println!(
        "Address  : {} ({})",
        address.short_hex(),
        xcr_sdk::hex_encode(address.as_bytes())
    );
    if let Some(ref b) = binding {
        println!(
            "ActiveKey: {} ({}, gen {})",
            key_addr.short_hex(),
            session::scheme_display_name(b.active_scheme),
            b.generation
        );
    }
    println!("Challenge: {}", clean_term(&effective_challenge));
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

/// Result of verifying an `xcrown1_` ownership proof (direct or rotated `SLH-DSA-256s`, `MD-18`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedAddressProof {
    /// Address of the cryptographic key that signed the proof (`kp.address()`).
    pub signing_key_address: xcr_primitives::Address,
    /// Canonical account address proven by this proof (`rotated_bound_account` when rotated,
    /// otherwise `signing_key_address`).
    pub canonical_account: xcr_primitives::Address,
    /// `Some(account)` when the proof binds a canonical rotated account via `[account:<64-hex>]`.
    pub rotated_bound_account: Option<xcr_primitives::Address>,
    /// Exact verified challenge string inside the proof.
    pub verified_challenge: String,
}

/// Extracts a trailing `[account:<64-hex>]` canonical account binding produced by
/// [`xcr_cli::canonical_rotated_ownership_challenge`] (`MD-18`).
pub(crate) fn extract_rotated_account_tag(
    signed_challenge: &str,
) -> Option<xcr_primitives::Address> {
    let trimmed = signed_challenge.trim();
    let inner = trimmed.strip_suffix(']')?;
    let (_, hex) = inner.rsplit_once("[account:")?;
    let bytes = xcr_sdk::hex_decode_array::<32>(hex)?;
    Some(xcr_primitives::Address::from_bytes(bytes))
}

fn address_matches_spec(addr: &xcr_primitives::Address, expected_spec: &str) -> bool {
    let want = expected_spec.trim();
    if want.is_empty() {
        return true;
    }
    if let Some(parsed) = xcr_crypto::parse_payable_address(want) {
        return parsed == *addr;
    }
    let lower = want.to_ascii_lowercase();
    let full = xcr_sdk::hex_encode(addr.as_bytes());
    lower == full || lower == addr.short_hex().to_ascii_lowercase()
}

/// Verifies an `xcrown1_` ownership proof against `challenge` and optional `expected_address`,
/// supporting both direct unrotated accounts and rotated `SLH-DSA-256s` accounts whose signed
/// challenge carries `[account:<64-hex>]` (`MD-18`).
pub(crate) fn verify_address_proof_detailed(
    chain: &xcr_primitives::ChainDomain,
    proof: &str,
    challenge: &str,
    expected_address: &str,
) -> Result<VerifiedAddressProof, String> {
    let read =
        xcr_sdk::read_ownership_proof(chain, proof).map_err(|e| format!("not valid: {e}"))?;
    let expected_trimmed = expected_address.trim();
    let expected_full = (!expected_trimmed.is_empty())
        .then(|| {
            xcr_crypto::parse_payable_address(expected_trimmed).or_else(|| {
                xcr_sdk::hex_decode_array::<32>(expected_trimmed)
                    .map(xcr_primitives::Address::from_bytes)
            })
        })
        .flatten();

    // 1. Direct challenge verification (`verify_ownership(chain, proof, challenge)`).
    if let Ok(signing_addr) = xcr_sdk::verify_ownership(chain, proof, challenge) {
        let bound = extract_rotated_account_tag(&read.challenge).filter(|a| *a != signing_addr);
        let canonical = bound.unwrap_or(signing_addr);
        if !address_matches_spec(&canonical, expected_trimmed) {
            return Err(format!(
                "the proof is valid, but for {} ({}), not {}",
                canonical.short_hex(),
                xcr_sdk::hex_encode(canonical.as_bytes()),
                clean_term(expected_trimmed)
            ));
        }
        return Ok(VerifiedAddressProof {
            signing_key_address: signing_addr,
            canonical_account: canonical,
            rotated_bound_account: bound,
            verified_challenge: read.challenge,
        });
    }

    // 2. Rotated `SLH-DSA-256s` / agile-key ownership proof: verifier passed the raw base
    //    `--challenge`, while `prove-address` signed `canonical_rotated_ownership_challenge(&acct, challenge)`.
    let candidate_account = expected_full.or_else(|| extract_rotated_account_tag(&read.challenge));
    if let Some(bound_acct) = candidate_account {
        let expected_rotated =
            xcr_cli::canonical_rotated_ownership_challenge(&bound_acct, challenge);
        if let Ok(signing_addr) = xcr_sdk::verify_ownership(chain, proof, &expected_rotated) {
            if !address_matches_spec(&bound_acct, expected_trimmed) {
                return Err(format!(
                    "the proof is valid for rotated account {} ({}), not {}",
                    bound_acct.short_hex(),
                    xcr_sdk::hex_encode(bound_acct.as_bytes()),
                    clean_term(expected_trimmed)
                ));
            }
            return Ok(VerifiedAddressProof {
                signing_key_address: signing_addr,
                canonical_account: bound_acct,
                rotated_bound_account: Some(bound_acct),
                verified_challenge: expected_rotated,
            });
        }
    }

    Err(format!(
        "not valid: {}",
        xcr_sdk::OwnershipError::WrongChallenge
    ))
}

/// Checks an on-chain [`xcr_sdk::key_rotation::KeyRecord`] against a cryptographically verified
/// ownership proof when `--node` is explicitly provided (`MD-18`).
pub(crate) fn verify_onchain_key_binding(
    verified: &VerifiedAddressProof,
    record: Option<&xcr_sdk::key_rotation::KeyRecord>,
) -> Result<String, String> {
    match (verified.rotated_bound_account, record) {
        (Some(acct), Some(rec)) => {
            let active_addr = rec.active_pubkey.to_address();
            if active_addr != verified.signing_key_address {
                return Err(format!(
                    "on-chain key binding MISMATCH for {}: proof was signed by {} but active on-chain key is {} ({}, gen {})",
                    acct.short_hex(),
                    verified.signing_key_address.short_hex(),
                    active_addr.short_hex(),
                    session::scheme_display_name(rec.active_pubkey.scheme),
                    rec.generation
                ));
            }
            Ok(format!(
                "VERIFIED (gen {}, active scheme {}, signing key {})",
                rec.generation,
                session::scheme_display_name(rec.active_pubkey.scheme),
                active_addr.short_hex()
            ))
        }
        (Some(acct), None) => Err(format!(
            "on-chain key binding FAILED: proof claims rotated account {} signed by {}, but {} has no rotation KeyRecord on-chain",
            acct.short_hex(),
            verified.signing_key_address.short_hex(),
            acct.short_hex()
        )),
        (None, Some(rec)) => {
            let active_addr = rec.active_pubkey.to_address();
            if active_addr != verified.signing_key_address {
                return Err(format!(
                    "on-chain key binding MISMATCH for {}: account rotated to {} ({}, gen {}), so unrotated proof from {} is stale",
                    verified.canonical_account.short_hex(),
                    active_addr.short_hex(),
                    session::scheme_display_name(rec.active_pubkey.scheme),
                    rec.generation,
                    verified.signing_key_address.short_hex()
                ));
            }
            Ok(format!(
                "VERIFIED (gen {}, active scheme {})",
                rec.generation,
                session::scheme_display_name(rec.active_pubkey.scheme)
            ))
        }
        (None, None) => Ok(String::from(
            "VERIFIED (unrotated account; genesis key active)",
        )),
    }
}

/// Finalizes `verify-address-proof` after cryptographic challenge verification (`MD-18`,
/// `RB2-H6`):
/// - When `--node`/`--nodes` was supplied (`has_node == true`), checks `verify_onchain_key_binding`
///   against `onchain_record`.
/// - When NO node was supplied (`has_node == false`) and `verified.rotated_bound_account.is_some()`,
///   FAILS CLOSED — rotated-key account bindings MUST NOT be accepted offline without verifying
///   the on-chain `KeyRecord`!
pub(crate) fn finalize_address_proof_verification(
    verified: &VerifiedAddressProof,
    has_node: bool,
    onchain_record: Option<&xcr_sdk::key_rotation::KeyRecord>,
) -> Result<Option<String>, String> {
    if has_node {
        verify_onchain_key_binding(verified, onchain_record).map(Some)
    } else if verified.rotated_bound_account.is_some() {
        Err(String::from(
            "Cannot verify rotated-key account binding offline; pass --node <IP:PORT> to verify against on-chain KeyRecord",
        ))
    } else {
        Ok(None)
    }
}

/// `xcr-cli verify-address-proof`.
pub(crate) fn cmd_verify_address_proof(opts: &CliOpts) {
    // `--proof` takes the proof itself or a file that holds it.
    let proof = if !opts
        .proof_arg
        .trim()
        .starts_with(xcr_sdk::OWNERSHIP_PROOF_PREFIX)
        && std::path::Path::new(opts.proof_arg.trim()).is_file()
    {
        std::fs::read_to_string(opts.proof_arg.trim()).unwrap_or_default()
    } else {
        opts.proof_arg.clone()
    };
    let verified = match verify_address_proof_detailed(
        &xcr_wallet::cli_chain(),
        &proof,
        &opts.challenge_arg,
        &opts.address_arg,
    ) {
        Ok(v) => v,
        Err(e) => fail(&e),
    };

    let acct_full = xcr_sdk::hex_encode(verified.canonical_account.as_bytes());
    let key_full = xcr_sdk::hex_encode(verified.signing_key_address.as_bytes());

    let has_node = opts.explicit_node().is_some() || !opts.explicit_nodes.is_empty();
    let rec = if has_node {
        opts.call_rpc(|peer| xcr_cli::key_change::cli_key_record(&verified.canonical_account, peer))
            .unwrap_or_else(|e| fail(&format!("verify-address-proof RPC failed: {e}")))
    } else {
        None
    };
    let onchain_status = finalize_address_proof_verification(&verified, has_node, rec.as_ref())
        .unwrap_or_else(|e| fail(&e));

    if verified.rotated_bound_account.is_some() {
        println!(
            "Valid (rotated key proof): cryptographically bound to canonical account {} ({acct_full}).",
            verified.canonical_account.short_hex()
        );
        println!(
            "Active Signing Key : {} ({key_full})",
            verified.signing_key_address.short_hex()
        );
        if let Some(ref st) = onchain_status {
            println!("On-Chain Binding   : {st}");
        }
    } else {
        println!(
            "Valid: the holder of this proof controls {} ({acct_full}).",
            verified.canonical_account.short_hex()
        );
        if let Some(ref st) = onchain_status {
            println!("On-Chain Binding   : {st}");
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

/// Resolves `(account_address, public_key, binding)` for `account-id` strictly inside
/// `SidecarScope::for_role` (`RB2-H03`): a duress decoy PIN NEVER reads or discloses the primary
/// wallet's `.accountbinding` sidecar.
pub(crate) fn resolve_account_id_for_role(
    wallet_path: &Path,
    net_seed: &[u8; 32],
    role: xcr_sdk::SlotRole,
    network: xcr_consensus::NetworkProfile,
) -> (
    xcr_primitives::Address,
    xcr_crypto::PublicKey,
    Option<xcr_sdk::RotatedAccountBinding>,
) {
    let scope = xcr_cli::SidecarScope::for_role(wallet_path, net_seed, role);
    let binding_path =
        scope.resolve_path(wallet_path, network, xcr_cli::SidecarKind::AccountBinding);
    let binding = xcr_secrets::read_owner_only_file(&binding_path)
        .ok()
        .and_then(|raw| xcr_crypto::custody_codecs::sidecars::decode_account_binding(&raw))
        .map(|rec| xcr_sdk::RotatedAccountBinding {
            account_address: rec.account_address,
            active_scheme: rec.active_scheme,
            generation: rec.generation,
        });
    let scheme = binding
        .as_ref()
        .map_or(xcr_sdk::ACCOUNT_SCHEME, |b| b.active_scheme);
    let kp = xcr_sdk::account_keypair_for_scheme(net_seed, scheme)
        .unwrap_or_else(|| xcr_sdk::account_keypair(net_seed));
    let addr = binding
        .as_ref()
        .map_or_else(|| kp.address(), |b| b.account_address);
    (addr, kp.public_key(), binding)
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
    let (addr, pk, binding) = resolve_account_id_for_role(
        opts.wallet_path.path(),
        unlocked.network_seed(),
        unlocked.role(),
        xcr_cli::cli_network(),
    );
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

struct WatchCertifiedOpts {
    enabled: bool,
    checkpoint_file: Option<PathBuf>,
    committee_root: Option<Hash32>,
    state_root: Option<Hash32>,
    from_epoch: Option<u64>,
    min_quorum: u128,
}

impl Default for WatchCertifiedOpts {
    fn default() -> Self {
        Self {
            enabled: false,
            checkpoint_file: None,
            committee_root: None,
            state_root: None,
            from_epoch: None,
            min_quorum: 1,
        }
    }
}

fn build_watch_light_client(
    cert: &WatchCertifiedOpts,
) -> Result<(xcr_sdk::MobileLightClient, u128), String> {
    let file_anchor = if let Some(ref cp_path) = cert.checkpoint_file
        && cp_path.exists()
    {
        let text = std::fs::read_to_string(cp_path)
            .map_err(|e| format!("failed reading checkpoint file {}: {e}", cp_path.display()))?;
        Some(parse_light_sync_anchor_text(&text)?)
    } else {
        None
    };

    let min_quorum = if cert.min_quorum > 1 {
        cert.min_quorum
    } else {
        file_anchor.map_or(cert.min_quorum, |a| a.min_quorum)
    }
    .max(1);

    let committee_override = cert
        .committee_root
        .or_else(|| file_anchor.map(|a| a.committee_root));
    let state_override = cert
        .state_root
        .or_else(|| file_anchor.map(|a| a.state_root));
    let from_epoch = cert
        .from_epoch
        .or_else(|| file_anchor.map(|a| a.epoch))
        .unwrap_or(0);

    let client = if let Some(committee_root) = committee_override {
        xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            EpochId(from_epoch),
            state_override.unwrap_or(Hash32::ZERO),
            committee_root,
            min_quorum,
        )
        .map_err(|e| format!("invalid certified watch anchor: {e:?}"))?
    } else {
        let mut client = xcr_sdk::MobileLightClient::for_network(xcr_cli::cli_network(), None)
            .map_err(|e| format!("failed to initialize MobileLightClient: {e:?}"))?;
        if from_epoch > 0 || state_override.is_some() {
            return Err(String::from(
                "--from-epoch / --state-root requires --committee-root <64-hex> or --checkpoint-file <PATH>",
            ));
        }
        client.latest_epoch = EpochId(from_epoch);
        client
    };
    Ok((client, min_quorum))
}

fn run_watch_cli(cmd: &str, tail: &[String]) -> Result<(), String> {
    let mut explicit_node: Option<std::net::SocketAddr> = None;
    let mut node_list: Vec<std::net::SocketAddr> = Vec::new();
    let mut wallet_path = PathBuf::from("./credit.wallet");
    let mut handle_hint: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut viewing_uri: Option<String> = None;
    let mut rotated_account: Option<Address> = None;
    let mut certified = WatchCertifiedOpts::default();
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
            "--certified" => {
                certified.enabled = true;
                i += 1;
            }
            flag @ ("--node" | "--nodes" | "--wallet" | "--handle" | "--out" | "--viewing-key"
            | "--code" | "--account" | "--address" | "--checkpoint-file"
            | "--committee-root" | "--state-root" | "--from-epoch" | "--min-quorum") => {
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
                    "--account" | "--address" => {
                        let parsed = xcr_crypto::parse_payable_address(val.trim()).ok_or_else(
                            || {
                                format!(
                                    "invalid {flag} address `{}` (expected checksummed `address:...`)",
                                    clean_term(val)
                                )
                            },
                        )?;
                        if parsed == Address::default() {
                            return Err(format!("{flag} address cannot be all-zero"));
                        }
                        rotated_account = Some(parsed);
                    }
                    "--checkpoint-file" => {
                        certified.enabled = true;
                        certified.checkpoint_file = Some(PathBuf::from(val));
                    }
                    "--committee-root" => {
                        certified.enabled = true;
                        let bytes = xcr_sdk::hex_decode_array::<32>(val.trim())
                            .ok_or_else(|| String::from("--committee-root must be 64 hex chars"))?;
                        certified.committee_root = Some(Hash32::from_bytes(bytes));
                    }
                    "--state-root" => {
                        certified.enabled = true;
                        let bytes = xcr_sdk::hex_decode_array::<32>(val.trim())
                            .ok_or_else(|| String::from("--state-root must be 64 hex chars"))?;
                        certified.state_root = Some(Hash32::from_bytes(bytes));
                    }
                    "--from-epoch" => {
                        certified.enabled = true;
                        certified.from_epoch =
                            Some(val.trim().parse::<u64>().map_err(|_| {
                                String::from("--from-epoch must be a whole number")
                            })?);
                    }
                    "--min-quorum" => {
                        certified.enabled = true;
                        certified.min_quorum = val
                            .trim()
                            .parse::<u128>()
                            .map_err(|_| String::from("--min-quorum must be a whole number"))?;
                    }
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
            session::enforce_mainnet_current_seed(&wallet)?;
            let hint = handle_hint
                .as_deref()
                .or_else(|| positionals.first().map(String::as_str));
            let uri = cli_export_watch_descriptor(&wallet, hint)
                .map_err(|e| format!("export-watch-key failed: {e}"))?;
            // `DA-C4-06`: Parse both unrotated `xcrwatch1:<hex>` and rotated
            // `xcrwatch1:<hex>?account=address:...` descriptors via `parse_watch_descriptor_uri`.
            let (desc, rotated_override) = parse_watch_descriptor_uri(&uri)
                .map_err(|e| format!("export-watch-key internal check failed: {e}"))?;
            if let Some(ref save_to) = out_path {
                let _ = cli_import_watch_descriptor(save_to, &uri)
                    .map_err(|e| format!("failed to write {}: {e}", save_to.display()))?;
                println!("Saved Watch File   : {}", save_to.display());
                if rotated_override.is_some() {
                    println!(
                        "Rotated Account    : {}",
                        watch_rotated_account_path(save_to).display()
                    );
                }
            }
            print_exported_watch_descriptor(&desc, &uri, rotated_override);
            Ok(())
        }
        "import-watch-key" => {
            let watch_file = positionals
                .first()
                .map(PathBuf::from)
                .or(out_path)
                .ok_or_else(|| {
                    String::from(
                        "usage: xcr-cli import-watch-key <watch_file> <- | @owner-only-file> (or omit to enter at hidden prompt)",
                    )
                })?;
            let raw_opt = positionals
                .get(1)
                .cloned()
                .or(viewing_uri)
                .map(ZeroizingString::new);
            let resolved_uri = resolve_watch_import_uri(raw_opt, &input)?;
            let _ = cli_import_watch_descriptor(&watch_file, resolved_uri.as_str())
                .map_err(|e| format!("import-watch-key failed: {e}"))?;
            let (desc, rotated_override) = load_watch_descriptor_with_rotated_account(&watch_file)
                .map_err(|e| format!("import-watch-key verification failed: {e}"))?;
            print_imported_watch_descriptor(&watch_file, &desc, rotated_override);
            Ok(())
        }
        "watch-balance" => {
            let watch_file = positionals
                .first()
                .map(PathBuf::from)
                .or(out_path)
                .unwrap_or(wallet_path);
            let (_desc, persisted_rotated) =
                load_watch_descriptor_with_rotated_account(&watch_file)
                    .map_err(|e| format!("watch-balance failed: {e}"))?;
            let effective_rotated = rotated_account.or(persisted_rotated);
            let scan_opts = StealthScanOptions::default();
            let report = if certified.enabled {
                let (mut client, min_quorum) = build_watch_light_client(&certified)?;
                let (_peer, report) = session::call_with_peer_failover(
                    xcr_cli::cli_network(),
                    &watch_file,
                    explicit_node,
                    &node_list,
                    |peer| {
                        cli_watch_audit_report_certified_for_account(
                            &watch_file,
                            effective_rotated,
                            peer,
                            &mut client,
                            &scan_opts,
                        )
                    },
                )
                .map_err(|e| format!("watch-balance --certified failed: {e}"))?;
                if let Some(ref cp_path) = certified.checkpoint_file
                    && client.latest_state_root != Hash32::ZERO
                    && let Some(committee_root) = client.expected_committee_root
                {
                    let updated = LightSyncAnchor {
                        epoch: client.latest_epoch.0,
                        state_root: client.latest_state_root,
                        committee_root,
                        min_quorum,
                    };
                    xcr_secrets::write_owner_only_file(
                        cp_path,
                        format_light_sync_anchor_text(&updated).as_bytes(),
                    )
                    .map_err(|e| {
                        format!(
                            "watch-balance --certified failed writing {}: {e}",
                            cp_path.display()
                        )
                    })?;
                }
                report
            } else {
                let (_peer, report) = session::call_with_peer_failover(
                    xcr_cli::cli_network(),
                    &watch_file,
                    explicit_node,
                    &node_list,
                    |peer| {
                        cli_watch_audit_report_for_account_with_options(
                            &watch_file,
                            effective_rotated,
                            peer,
                            &scan_opts,
                        )
                    },
                )
                .map_err(|e| format!("watch-balance failed: {e}"))?;
                report
            };
            print_watch_audit_report(&watch_file, &report, effective_rotated, certified.enabled);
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
            let (_desc, persisted_rotated) =
                load_watch_descriptor_with_rotated_account(&watch_file)
                    .map_err(|e| format!("watch-tax-export failed: {e}"))?;
            let effective_rotated = rotated_account.or(persisted_rotated);
            let scan_opts = StealthScanOptions::default();
            let report = if certified.enabled {
                let (mut client, _) = build_watch_light_client(&certified)?;
                let (_peer, report) = session::call_with_peer_failover(
                    xcr_cli::cli_network(),
                    &watch_file,
                    explicit_node,
                    &node_list,
                    |peer| {
                        cli_watch_audit_report_certified_for_account(
                            &watch_file,
                            effective_rotated,
                            peer,
                            &mut client,
                            &scan_opts,
                        )
                    },
                )
                .map_err(|e| format!("watch-tax-export --certified failed: {e}"))?;
                report
            } else {
                let (_peer, report) = session::call_with_peer_failover(
                    xcr_cli::cli_network(),
                    &watch_file,
                    explicit_node,
                    &node_list,
                    |peer| {
                        cli_watch_audit_report_for_account_with_options(
                            &watch_file,
                            effective_rotated,
                            peer,
                            &scan_opts,
                        )
                    },
                )
                .map_err(|e| format!("watch-tax-export failed: {e}"))?;
                report
            };
            let (csv, rows) = format_watch_audit_tax_csv(&report);
            xcr_secrets::write_owner_only_file(&csv_path, csv.as_bytes()).map_err(|e| {
                format!(
                    "watch-tax-export failed writing {}: {e}",
                    csv_path.display()
                )
            })?;
            println!(
                "Exported {rows} watch-only treasury audit row(s) -> {}",
                csv_path.display()
            );
            Ok(())
        }
        _ => Err(format!("unknown watch command `{cmd}`")),
    }
}

fn print_exported_watch_descriptor(
    desc: &xcr_sdk::WatchOnlyDescriptor,
    uri: &str,
    rotated_override: Option<Address>,
) {
    println!("Account Address    : {}", desc.account_address);
    if rotated_override.is_some() {
        println!(
            "Active Key Scheme  : {} (rotated account binding)",
            session::scheme_display_name(desc.account_pubkey.scheme)
        );
    }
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

fn print_imported_watch_descriptor(
    watch_file: &Path,
    desc: &xcr_sdk::WatchOnlyDescriptor,
    rotated_override: Option<Address>,
) {
    println!("Saved Watch File   : {}", watch_file.display());
    if rotated_override.is_some() {
        println!(
            "Rotated Binding    : {}",
            watch_rotated_account_path(watch_file).display()
        );
    }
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

fn print_watch_audit_report(
    watch_file: &Path,
    report: &xcr_cli::WatchAuditReport,
    rotated_override: Option<Address>,
    certified: bool,
) {
    println!("Watch File         : {}", watch_file.display());
    if rotated_override.is_some() {
        let sidecar = watch_rotated_account_path(watch_file);
        if sidecar.exists() {
            println!("Rotated Binding    : {}", sidecar.display());
        } else {
            println!("Rotated Binding    : explicit --account override");
        }
    }
    if certified {
        println!("Verification Mode  : Suite 0x04 certified recursive checkpoint");
    }
    println!("Account Address    : {}", report.account_address);
    println!("Stealth Short Code : {}", report.stealth_short_code);
    if let Some(ref h) = report.handle_hint {
        println!("Handle Hint        : {}", clean_term(h));
    }
    println!(
        "Account Balance    : {} (nonce {}, proved={})",
        report.account_balance.format_symbolic(),
        report.account_nonce,
        report.account_balance_proved
    );
    println!(
        "Unspent Stealth    : {} ({} output(s), proved={})",
        report.unspent_stealth_balance.format_symbolic(),
        report.stealth_outputs.len(),
        report.stealth_outputs_proved
    );
    println!(
        "Proved Total       : {}",
        report.proved_total_balance.format_symbolic()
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
            let (desc, rotated_override) = parse_watch_descriptor_uri(&uri)
                .unwrap_or_else(|e| fail(&format!("export-watch-key failed: {e}")));
            if let Some(ref save_to) = opts.out_path
                && let Err(e) = cli_import_watch_descriptor(save_to, &uri)
            {
                fail(&format!("export-watch-key failed: {e}"));
            }
            print_exported_watch_descriptor(&desc, &uri, rotated_override);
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
        Ok(_) => {
            let (desc, rotated) = load_watch_descriptor_with_rotated_account(watch_file)
                .unwrap_or_else(|e| fail(&format!("import-watch-key failed: {e}")));
            print_imported_watch_descriptor(watch_file, &desc, rotated);
        }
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
    let (_, persisted_rotated) = load_watch_descriptor_with_rotated_account(watch_file)
        .unwrap_or_else(|e| fail(&format!("watch-balance failed: {e}")));
    let scan_opts = StealthScanOptions::default();
    match opts.call_rpc(|peer| {
        cli_watch_audit_report_for_account_with_options(
            watch_file,
            persisted_rotated,
            peer,
            &scan_opts,
        )
    }) {
        Ok(report) => print_watch_audit_report(watch_file, &report, persisted_rotated, false),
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
    let (_, persisted_rotated) =
        load_watch_descriptor_with_rotated_account(opts.wallet_path.path())
            .unwrap_or_else(|e| fail(&format!("watch-tax-export failed: {e}")));
    let scan_opts = StealthScanOptions::default();
    match opts.call_rpc(|peer| {
        cli_watch_audit_report_for_account_with_options(
            opts.wallet_path.path(),
            persisted_rotated,
            peer,
            &scan_opts,
        )
    }) {
        Ok(report) => {
            let (csv, rows) = format_watch_audit_tax_csv(&report);
            if let Err(e) = xcr_secrets::write_owner_only_file(csv_path, csv.as_bytes()) {
                fail(&format!("watch-tax-export failed: {e}"));
            }
            println!(
                "Exported {rows} watch-only treasury audit row(s) -> {}",
                csv_path.display()
            );
        }
        Err(e) => fail(&format!("watch-tax-export failed: {e}")),
    }
}

/// Opens an untrusted or external wallet file (`node.wallet`, `miner.wallet`, or imported
/// keystore) through [`xcr_wallet::WalletVault::open_untrusted_file`], validating untrusted
/// `XCRENC05`/`XCRENC06` KDF cost and slot bounds strictly BEFORE prompting for a passphrase.
pub(crate) fn open_untrusted_wallet_for_cli(
    wallet_path: &Path,
    passphrases: &PassphraseInput,
    network: xcr_consensus::NetworkProfile,
) -> std::io::Result<xcr_cli::WalletSession> {
    let raw_bytes = crate::passphrase_input::ZeroizingBytes::from_vec(
        xcr_secrets::read_owner_only_file(wallet_path)?,
    );
    let passphrase = if xcr_sdk::is_encrypted_wallet_bytes(raw_bytes.as_slice()) {
        // Validate untrusted XCRENC05/XCRENC06 KDF work factor & slot ceiling BEFORE prompting.
        if raw_bytes.as_slice().len() >= 8
            && (&raw_bytes.as_slice()[..8]
                == xcr_crypto::keystore_codec::PAIRED_ARGON2_WALLET_MAGIC.as_slice()
                || &raw_bytes.as_slice()[..8]
                    == xcr_crypto::keystore_codec::ONE_SLOT_WALLET_MAGIC.as_slice())
        {
            xcr_secrets::parse_untrusted_keystore_header(raw_bytes.as_slice()).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("untrusted keystore header rejected ({e:?})"),
                )
            })?;
        }
        Some(passphrases.next(&format!("Passphrase for {}: ", wallet_path.display()))?)
    } else {
        None
    };
    drop(raw_bytes);
    xcr_cli::WalletVault::open_untrusted_file(
        wallet_path,
        passphrase.as_ref().map(|p| p.as_str()),
        network,
    )
}

/// Resolves the `xcrwatch1:...` viewing descriptor for `import-watch-key` fail-closed (`MD-19`):
/// - Rejects any raw inline descriptor literal passed directly on `argv` (whether positional or
///   via `--viewing-key` / `--code`) so viewing keys never leak into process listings.
/// - Accepts `"-"` (stdin), `"@<owner-only-file>"`, or `None` (hidden TTY prompt / stdin).
pub(crate) fn resolve_watch_import_uri(
    raw_opt: Option<ZeroizingString>,
    input: &PassphraseInput,
) -> Result<ZeroizingString, String> {
    match raw_opt {
        None => {
            let line = input
                .next("Watch-only descriptor (xcrwatch1:...): ")
                .map_err(|e| e.to_string())?;
            let trimmed = ZeroizingString::new(line.as_str().trim().to_owned());
            if trimmed.is_empty() {
                return Err(String::from("watch-only descriptor input is empty"));
            }
            Ok(trimmed)
        }
        Some(raw) => {
            let s = raw.as_str();
            if s == "-" || s.starts_with('@') {
                input
                    .resolve_secret_arg("xcrwatch1", s)
                    .map_err(|e| e.to_string())
            } else {
                Err(String::from(
                    "refusing raw inline watch descriptor on argv: viewing keys expose full transaction history in process listings. Pass `-` (stdin), `@<owner-only-file>`, or omit the second argument to enter it at a hidden TTY prompt.",
                ))
            }
        }
    }
}

/// Resolves the operator `node.wallet` / `miner.wallet` path for `sweep-node-wallet` (`HI-30`):
/// when the destination wallet was unlocked under a duress decoy PIN (`SlotRole::Decoy`), returns
/// `Ok(None)` IMMEDIATELY without reading or probing `--data-dir` so coercers cannot discover or
/// drain operator funds.
pub(crate) fn resolve_sweep_source_for_role(
    data_dir: &Path,
    dest_role: xcr_sdk::SlotRole,
) -> Result<Option<PathBuf>, String> {
    if dest_role.is_decoy() {
        return Ok(None);
    }
    if data_dir.is_file() {
        Ok(Some(data_dir.to_path_buf()))
    } else if data_dir.join("node.wallet").is_file() {
        Ok(Some(data_dir.join("node.wallet")))
    } else if data_dir.join("miner.wallet").is_file() {
        Ok(Some(data_dir.join("miner.wallet")))
    } else {
        Err(format!(
            "sweep-node-wallet: neither `node.wallet` nor `miner.wallet` found in {}",
            data_dir.display()
        ))
    }
}

/// `xcr-cli sweep-node-wallet --data-dir <node-dir> --wallet <destination-wallet> [--memo TEXT]`
/// (`IFR-02`, `HI-30`): reads a node/miner wallet file (`node.wallet` or `miner.wallet`) from
/// `--data-dir` with owner-only permissions via [`xcr_cli::WalletVault::open_untrusted_file`] and
/// sweeps its entire spendable balance to `--wallet`'s stealth receiving address. Under a duress
/// decoy PIN (`SlotRole::Decoy`), refuses touching `--data-dir/{node,miner}.wallet` and prints an
/// indistinguishable empty-balance message.
pub(crate) fn cmd_sweep_node_wallet(opts: &CliOpts) {
    let Some(ref data_dir) = opts.node_data_dir else {
        fail("sweep-node-wallet requires `--data-dir <NODE_DATA_DIR>`");
    };
    // `HI-30`: Unlock destination wallet FIRST so `SlotRole::Decoy` NEVER touches or discloses
    // `--data-dir/{node,miner}.wallet`!
    let dest_unlocked = opts.unlock_wallet().unwrap_or_else(|e| {
        fail(&format!(
            "sweep-node-wallet failed opening destination wallet: {e}"
        ))
    });
    let Some(node_wallet_path) =
        resolve_sweep_source_for_role(data_dir, dest_unlocked.role()).unwrap_or_else(|e| fail(&e))
    else {
        println!("No spendable node wallet balance found.");
        return;
    };
    let dest_account = dest_unlocked.account_address(opts.wallet_path.path());
    let dest_stealth_uri = xcr_sdk::stealth_keypair(dest_unlocked.network_seed())
        .meta_address()
        .to_uri();

    let node_session =
        open_untrusted_wallet_for_cli(&node_wallet_path, &opts.passphrases, xcr_cli::cli_network())
            .unwrap_or_else(|e| {
                fail(&format!(
                    "sweep-node-wallet failed opening node wallet {}: {e}",
                    node_wallet_path.display()
                ))
            });
    let node_net_seed = ZeroizingSeed::new(*node_session.network_seed());
    let node_active = node_session.active_account();
    let node_addr_acct = node_active.address;
    let node_binding = node_active.binding;
    if node_addr_acct == dest_account {
        fail(
            "sweep-node-wallet refused: source node wallet and destination --wallet have the same account address",
        );
    }

    let (peer, bal_resp) = opts
        .call_with_failover(|peer| {
            xcr_p2p::rpc_call(
                peer,
                &NodeRpcRequest::GetAccount {
                    address: node_addr_acct,
                },
                std::time::Duration::from_secs(8),
            )
        })
        .unwrap_or_else(|e| fail(&format!("sweep-node-wallet balance query failed: {e}")));
    let balance = match bal_resp {
        NodeRpcResponse::AccountInfo {
            found: true,
            balance,
            ..
        } => balance,
        NodeRpcResponse::AccountInfo { found: false, .. } => {
            println!(
                "Node wallet {} ({node_addr_acct}) has no registered on-chain balance.",
                node_wallet_path.display()
            );
            return;
        }
        other => fail(&format!(
            "sweep-node-wallet unexpected reply: {}",
            clean_term(&format!("{other:?}"))
        )),
    };

    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let Some(sweep_amount) = balance.checked_sub(fee) else {
        println!(
            "Node wallet {} balance ({}) does not exceed network fee ({}); nothing to sweep.",
            node_wallet_path.display(),
            balance.format_symbolic(),
            fee.format_symbolic()
        );
        return;
    };
    if sweep_amount.is_zero() {
        println!("Node wallet has 0 sweepable balance after fee.");
        return;
    }

    let memo = if opts.memo.trim().is_empty() {
        "node-wallet-sweep"
    } else {
        opts.memo.as_str()
    };
    match cli_send_compact_fast_payment_for_binding(
        node_net_seed.as_bytes(),
        node_session.primary_wallet_path(),
        &node_binding,
        dest_stealth_uri.as_bytes(),
        sweep_amount,
        fee,
        memo,
        peer,
    ) {
        Ok(NodeRpcResponse::FastPayReceipt {
            accepted: true,
            tx_id,
            finality_latency_ms,
            new_state_root,
            message,
            ..
        }) => {
            println!("Node Wallet Swept : true ({})", clean_term(&message));
            println!("From Node Pocket  : {node_addr_acct}");
            println!(
                "To Wallet         : {} ({dest_account})",
                opts.wallet_path.display()
            );
            println!("Swept Amount      : {}", sweep_amount.format_symbolic());
            println!("Tx ID             : {tx_id} ({finality_latency_ms} ms)");
            println!("WAL State Root    : {new_state_root}");
            println!(
                "Run `xcr-cli claim-stealth --wallet {}` to collect the swept stealth output.",
                opts.wallet_path.display()
            );
        }
        Ok(NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        }) => fail(&format!(
            "sweep-node-wallet refused: {}",
            clean_term(&message)
        )),
        Ok(other) => fail(&format!(
            "sweep-node-wallet unexpected reply: {}",
            clean_term(&format!("{other:?}"))
        )),
        Err(e) => fail(&format!("sweep-node-wallet failed: {e}")),
    }
}

/// `xcr-cli verify-backup [--wallet <file>] [--password-stdin]` (`IFR-04`):
/// verifies a 24-word paper backup or `RS(44,36)` Century Backup plate/URI strictly in memory
/// (never via CLI argv and never writing to disk), confirming it matches `--wallet` when present.
pub(crate) fn cmd_verify_backup(opts: &CliOpts) {
    let raw = opts
        .passphrases
        .recovery_words(
            "Enter 24 recovery words or RS(44,36) century backup (never written to disk): ",
        )
        .unwrap_or_else(|e| fail(&format!("verify-backup failed: {e}")));
    let trimmed = raw.as_str().trim();
    let (format_label, recovered_master) = if let Ok(mut seed) =
        xcr_sdk::decode_mnemonic_24(trimmed)
    {
        let zs = ZeroizingSeed::new(seed);
        xcr_sdk::wipe_bytes(&mut seed);
        ("24-word checksummed recovery phrase", zs)
    } else if let Ok(zs) = xcr_sdk::recover_century_backup(trimmed) {
        ("RS(44,36) Century Backup plate/URI", zs)
    } else {
        fail(
            "verify-backup failed: input is neither a valid 24-word recovery phrase nor a valid RS(44,36) Century Backup",
        );
    };

    let recovered_net = xcr_sdk::wallet_keys::network_seed_zeroizing(
        recovered_master.as_bytes(),
        xcr_cli::cli_network(),
    );
    let recovered_addr = xcr_sdk::account_keypair(recovered_net.as_bytes()).address();
    let recovered_stealth = xcr_sdk::stealth_keypair(recovered_net.as_bytes())
        .meta_address()
        .short_code();

    println!("Backup Format      : {format_label}");
    println!("Backup Checksum    : VALID");
    println!(
        "Derived Address    : {recovered_addr} ({})",
        recovered_addr.short_hex()
    );
    println!("Stealth Short Code : {recovered_stealth}");

    if opts.wallet_path.exists() {
        let unlocked = opts
            .unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("verify-backup failed opening wallet: {e}")));
        let expected_addr = xcr_sdk::account_keypair(unlocked.network_seed()).address();
        if recovered_addr == expected_addr {
            println!(
                "Wallet Match       : MATCH ({} matches this backup)",
                opts.wallet_path.display()
            );
        } else {
            fail(&format!(
                "verify-backup MISMATCH: backup derives {} but {} derives {}",
                recovered_addr.short_hex(),
                opts.wallet_path.display(),
                expected_addr.short_hex()
            ));
        }
    } else {
        println!(
            "Wallet Match       : skipped ({} not present; backup syntax and checksum verified)",
            opts.wallet_path.display()
        );
    }
}

/// `xcr-cli pair-approve --pair-request <xcrpair2:...> --words <6-words> [--handle @name.xcr]
/// [--full-seed] [--out <file>]` (`C-29a` mutually-authenticated V2 device pairing):
/// approves a new device's `xcrpair2:` request with a revocable scoped companion grant by default
/// (or full root master-seed migration ONLY when `--full-seed` is explicitly passed).
pub(crate) fn cmd_pair_approve(opts: &CliOpts) {
    let request_uri = opts.pair_request.trim();
    if request_uri.is_empty() {
        fail("pair-approve requires `--pair-request <xcrpair2:...>`");
    }
    let words = opts.words_sas.trim();
    if words.is_empty() {
        fail("pair-approve requires `--sas-words \"<6 verification words shown on new device>\"`");
    }
    let handle_hint = (!opts.handle_arg.trim().is_empty()).then_some(opts.handle_arg.as_str());
    let res = if opts.full_seed {
        cli_approve_device_pairing_full_seed(&opts.wallet_path, request_uri, words, handle_hint)
    } else {
        cli_approve_device_pairing(&opts.wallet_path, request_uri, words, handle_hint)
    };
    match res {
        Ok(approved) => {
            println!(
                "Pairing Mode        : {}",
                if opts.full_seed {
                    "FULL ROOT MASTER-SEED MIGRATION (--full-seed)"
                } else {
                    "Scoped revocable companion grant (25 XCR / 30d default; root seed NOT exposed)"
                }
            );
            println!("Confirmation 6-Word : {}", approved.confirmation_words);
            println!(
                "  (Show these 6 words on this device so the new device verifies mutual SAS!)"
            );
            if let Some(ref out) = opts.out_path {
                xcr_secrets::write_owner_only_file(out, approved.bundle_uri.as_bytes())
                    .unwrap_or_else(|e| {
                        fail(&format!("pair-approve writing {}: {e}", out.display()))
                    });
                println!("Paired Bundle Saved : {}", out.display());
            } else {
                println!("Paired Bundle URI   : {}", approved.bundle_uri);
            }
        }
        Err(e) => fail(&format!("pair-approve failed: {e}")),
    }
}

/// `xcr-cli pair-receive --wallet <new-wallet-path> [--sender-address <64-hex>]` (`C-29a` V2):
/// starts a fresh single-use `ML-KEM-768` pairing session on the new device, prints `xcrpair2:`
/// and its 6 request words, then reads the `xcrpaired2:` bundle and 6 confirmation words from
/// stdin to verify mutual SAS + sender PQ signature and save the paired wallet.
pub(crate) fn cmd_pair_receive(opts: &CliOpts) {
    let receiver = DevicePairingReceiver::new();
    println!("Pairing Request URI : {}", receiver.request_uri());
    println!("Request 6-Word SAS  : {}", receiver.verification_words());
    println!(
        "On your existing device, run:\n  xcr-cli pair-approve --pair-request <URI> --sas-words \"{}\"",
        receiver.verification_words()
    );

    let bundle_uri = if !opts.pair_bundle.trim().is_empty() {
        opts.pair_bundle.as_str().trim().to_owned()
    } else {
        opts.passphrases
            .recovery_words("Paste xcrpaired2:... bundle from approving device: ")
            .unwrap_or_else(|e| fail(&format!("pair-receive failed reading bundle: {e}")))
            .as_str()
            .trim()
            .to_owned()
    };
    let confirm_words = if !opts.words_sas.trim().is_empty() {
        opts.words_sas.trim().to_owned()
    } else {
        opts.passphrases
            .recovery_words("Enter 6 confirmation words shown on approving device: ")
            .unwrap_or_else(|e| {
                fail(&format!(
                    "pair-receive failed reading confirmation words: {e}"
                ))
            })
            .as_str()
            .trim()
            .to_owned()
    };
    let expected_sender = if opts.sender_address_hex.trim().is_empty() {
        None
    } else {
        let bytes = xcr_sdk::hex_decode_array::<32>(opts.sender_address_hex.trim())
            .unwrap_or_else(|| fail("pair-receive: `--sender-address` must be 64 hex characters"));
        Some(xcr_primitives::Address::from_bytes(bytes))
    };

    let verify_node = opts
        .explicit_node()
        .or_else(|| opts.explicit_nodes.first().copied());
    match cli_complete_device_pairing_into_wallet_verified(
        receiver,
        &bundle_uri,
        &confirm_words,
        expected_sender.as_ref(),
        None,
        verify_node,
        &opts.wallet_path,
    ) {
        Ok(done) => {
            println!("Device Pairing      : VERIFIED (mutual 6-word SAS + PQ sender signature)");
            println!("Saved Wallet        : {}", opts.wallet_path.display());
            println!("Approving Sender    : {}", done.sender_address);
            if let Some(ref h) = done.handle_hint {
                println!("Handle Hint         : {}", clean_term(h));
            }
            match done.kind {
                CompletedWalletPairingKind::FullMasterSeed => {
                    println!("Authority           : Full root master seed imported");
                }
                CompletedWalletPairingKind::ScopedDeviceGrant { grant_uri } => {
                    println!("Authority           : Scoped revocable companion device grant");
                    println!("Grant URI           : {grant_uri}");
                }
            }
        }
        Err(e) => fail(&format!("pair-receive failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::NetworkProfile;

    #[test]
    fn open_untrusted_wallet_opens_valid_files_and_rejects_kdf_dos_before_prompting() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_untrusted_wallet_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();

        let seed = xcr_sdk::new_master_seed();
        let plain_path = dir.join("plain.wallet");
        let plain_bytes = xcr_crypto::operator_keys::encode_wallet_seed_bytes(&seed);
        xcr_secrets::write_owner_only_file(&plain_path, &plain_bytes).unwrap();

        let plain_session = open_untrusted_wallet_for_cli(
            &plain_path,
            &PassphraseInput::Terminal,
            NetworkProfile::Mainnet,
        )
        .unwrap();
        assert_eq!(plain_session.master_seed(), &seed);

        let enc_path = dir.join("enc.wallet");
        let sealed = xcr_sdk::seal_paired_wallet(&seed, "good-pass-2027").unwrap();
        xcr_secrets::write_owner_only_file(&enc_path, &sealed).unwrap();
        let enc_input = PassphraseInput::from_lines_for_test(&["good-pass-2027"]);
        let enc_session =
            open_untrusted_wallet_for_cli(&enc_path, &enc_input, NetworkProfile::Mainnet).unwrap();
        assert_eq!(enc_session.master_seed(), &seed);

        // Adversarial 2 GiB Argon2id memory bomb MUST be rejected before prompting or KDF!
        let mut dos_bytes = sealed;
        dos_bytes[8..12].copy_from_slice(&(2 * 1024 * 1024u32).to_le_bytes());
        dos_bytes[12..16].copy_from_slice(&1u32.to_le_bytes());
        let dos_path = dir.join("dos.wallet");
        xcr_secrets::write_owner_only_file(&dos_path, &dos_bytes).unwrap();
        let empty_input = PassphraseInput::from_lines_for_test(&[]);
        let err = open_untrusted_wallet_for_cli(&dos_path, &empty_input, NetworkProfile::Mainnet)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rb2_h03_and_m05_decoy_account_id_never_leaks_primary_binding_and_node_wallet_loads_slh_dsa_256s()
     {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_rb2_h03_m05_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();

        let wallet_path = dir.join("owner.wallet");
        let real_seed = xcr_sdk::new_master_seed();
        let wf = xcr_cli::WalletFile::with_passphrase(
            &wallet_path,
            xcr_secrets::ZeroizingPassphrase::new("primary-pass-2027".to_owned()),
        );
        xcr_wallet::save_wallet_seed(&wf, &real_seed).unwrap();
        let decoy_master = xcr_cli::duress_pin::set_duress_pin(
            &wallet_path,
            "primary-pass-2027",
            "24681357",
            None,
        )
        .unwrap();

        let real_net =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&real_seed, NetworkProfile::Mainnet);
        let decoy_net =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&decoy_master, NetworkProfile::Mainnet);
        let real_genesis_addr = xcr_sdk::account_keypair(real_net.as_bytes()).address();
        let decoy_addr = xcr_sdk::account_keypair(decoy_net.as_bytes()).address();
        let decoy_pk = xcr_sdk::account_keypair(decoy_net.as_bytes()).public_key();

        // Persist a rotated `SLH-DSA-256s` `.accountbinding` beside the primary wallet.
        let binding = xcr_sdk::RotatedAccountBinding {
            account_address: real_genesis_addr,
            active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
            generation: 2,
        };
        let binding_bytes = xcr_crypto::custody_codecs::sidecars::encode_account_binding(
            &xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
                account_address: binding.account_address,
                active_scheme: binding.active_scheme,
                generation: binding.generation,
            },
        )
        .unwrap();
        xcr_secrets::write_owner_only_file(
            &xcr_cli::SidecarKind::AccountBinding.path_for(&wallet_path, NetworkProfile::Mainnet),
            &binding_bytes,
        )
        .unwrap();

        // 1. `RB2-H03`: Decoy PIN MUST return ONLY decoy address/pubkey and `None` binding —
        //    NEVER leaking primary rotated `.accountbinding`!
        let (got_decoy_addr, got_decoy_pk, got_decoy_binding) = resolve_account_id_for_role(
            &wallet_path,
            decoy_net.as_bytes(),
            xcr_sdk::SlotRole::Decoy,
            NetworkProfile::Mainnet,
        );
        assert_eq!(got_decoy_addr, decoy_addr);
        assert_eq!(got_decoy_pk, decoy_pk);
        assert!(
            got_decoy_binding.is_none(),
            "RB2-H03: decoy account-id MUST NEVER disclose primary .accountbinding"
        );
        assert_ne!(got_decoy_addr, real_genesis_addr);

        // 2. Primary PIN resolves canonical rotated `SLH-DSA-256s` binding cleanly!
        let (got_real_addr, got_real_pk, got_real_binding) = resolve_account_id_for_role(
            &wallet_path,
            real_net.as_bytes(),
            xcr_sdk::SlotRole::Guarded,
            NetworkProfile::Mainnet,
        );
        assert_eq!(got_real_addr, real_genesis_addr);
        assert_eq!(got_real_pk.scheme, xcr_crypto::SignatureScheme::SlhDsa256s);
        assert_eq!(got_real_binding, Some(binding));

        // 3. `RB2-M05`: `open_untrusted_wallet_for_cli` on a rotated `SLH-DSA-256s` node wallet
        //    loads the rotated `SLH-DSA-256s` `ActiveAccount` (while decoy PIN stays isolated)!
        let primary_input = PassphraseInput::from_lines_for_test(&["primary-pass-2027"]);
        let node_sess =
            open_untrusted_wallet_for_cli(&wallet_path, &primary_input, NetworkProfile::Mainnet)
                .unwrap();
        let active = node_sess.active_account();
        assert_eq!(active.address, real_genesis_addr);
        assert_eq!(active.scheme(), xcr_crypto::SignatureScheme::SlhDsa256s);

        let decoy_input = PassphraseInput::from_lines_for_test(&["24681357"]);
        let decoy_node_sess =
            open_untrusted_wallet_for_cli(&wallet_path, &decoy_input, NetworkProfile::Mainnet)
                .unwrap();
        assert!(decoy_node_sess.is_decoy());
        assert_eq!(decoy_node_sess.active_account().address, decoy_addr);
        assert_eq!(
            decoy_node_sess.active_account().scheme(),
            xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hi30_sweep_node_wallet_decoy_refuses_touching_operator_node_wallet() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_hi30_sweep_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let node_wallet = dir.join("node.wallet");
        xcr_secrets::write_owner_only_file(&node_wallet, b"dummy").unwrap();

        // Decoy MUST return `Ok(None)` without opening or acknowledging `node.wallet`!
        assert_eq!(
            resolve_sweep_source_for_role(&dir, xcr_sdk::SlotRole::Decoy).unwrap(),
            None
        );
        // Primary (`Guarded` / `Alone`) resolves `node.wallet` normally.
        assert_eq!(
            resolve_sweep_source_for_role(&dir, xcr_sdk::SlotRole::Guarded).unwrap(),
            Some(node_wallet)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn md18_verify_address_proof_supports_rotated_slh_dsa_256s_and_onchain_binding() {
        let chain = NetworkProfile::Mainnet.chain_domain();
        let seed = [0x61u8; 32];
        let canonical_acct = xcr_sdk::account_keypair(&seed).address();
        let mut slh_kp =
            xcr_sdk::account_keypair_for_scheme(&seed, xcr_crypto::SignatureScheme::SlhDsa256s)
                .unwrap();
        let slh_pk = slh_kp.public_key();
        let slh_addr = slh_kp.address();
        assert_ne!(canonical_acct, slh_addr);

        let challenge = "ExchangeX-KYC-2027-nonce-99";
        let (proved_acct, _eff_chal, proof) =
            prove_address_for_active_account(&chain, canonical_acct, &mut slh_kp, challenge)
                .unwrap();
        assert_eq!(proved_acct, canonical_acct);

        // 1. Verifies with explicit `--address <canonical_account>` + raw base `--challenge`!
        let acct_hex = xcr_sdk::hex_encode(canonical_acct.as_bytes());
        let v_with_addr =
            verify_address_proof_detailed(&chain, &proof, challenge, &acct_hex).unwrap();
        assert_eq!(v_with_addr.canonical_account, canonical_acct);
        assert_eq!(v_with_addr.signing_key_address, slh_addr);
        assert_eq!(v_with_addr.rotated_bound_account, Some(canonical_acct));

        // 2. Verifies even WITHOUT `--address`, extracting `[account:<64-hex>]` safely!
        let v_no_addr = verify_address_proof_detailed(&chain, &proof, challenge, "").unwrap();
        assert_eq!(v_no_addr.canonical_account, canonical_acct);
        assert_eq!(v_no_addr.signing_key_address, slh_addr);
        assert_eq!(v_no_addr.rotated_bound_account, Some(canonical_acct));

        // 3. Adversarial: wrong challenge or wrong `--address` MUST fail closed!
        assert!(verify_address_proof_detailed(&chain, &proof, "other-nonce", &acct_hex).is_err());
        let other_hex =
            xcr_sdk::hex_encode(xcr_primitives::Address::from_bytes([0x99; 32]).as_bytes());
        assert!(verify_address_proof_detailed(&chain, &proof, challenge, &other_hex).is_err());

        // 4. On-chain KeyRecord binding check accepts matching active SLH-DSA-256s key and
        //    rejects missing or mismatched KeyRecords!
        let matching_rec = xcr_sdk::key_rotation::KeyRecord {
            active_pubkey: slh_pk,
            generation: 2,
            escape_root: None,
            escape_signed_only: false,
        };
        assert!(verify_onchain_key_binding(&v_with_addr, Some(&matching_rec)).is_ok());
        assert!(verify_onchain_key_binding(&v_with_addr, None).is_err());

        let stale_rec = xcr_sdk::key_rotation::KeyRecord {
            active_pubkey: xcr_sdk::account_keypair(&[0x77u8; 32]).public_key(),
            ..matching_rec
        };
        assert!(verify_onchain_key_binding(&v_with_addr, Some(&stale_rec)).is_err());

        // 5. RB2-H6: Offline `verify-address-proof` (`has_node == false`) MUST FAIL CLOSED for
        //    rotated-key proofs (never returning Ok without on-chain KeyRecord verification!),
        //    while succeeding when `has_node == true` and `KeyRecord` matches.
        let offline_rot_err =
            finalize_address_proof_verification(&v_with_addr, false, None).unwrap_err();
        assert_eq!(
            offline_rot_err,
            "Cannot verify rotated-key account binding offline; pass --node <IP:PORT> to verify against on-chain KeyRecord"
        );
        assert!(
            finalize_address_proof_verification(&v_with_addr, true, Some(&matching_rec)).is_ok()
        );
        assert!(finalize_address_proof_verification(&v_with_addr, true, None).is_err());
        assert!(finalize_address_proof_verification(&v_with_addr, true, Some(&stale_rec)).is_err());

        // 6. Unrotated proof still verifies directly offline and fails if on-chain key rotated away.
        let mut unrot_kp = xcr_sdk::account_keypair(&seed);
        let (_, _, unrot_proof) =
            prove_address_for_active_account(&chain, canonical_acct, &mut unrot_kp, challenge)
                .unwrap();
        let v_unrot =
            verify_address_proof_detailed(&chain, &unrot_proof, challenge, &acct_hex).unwrap();
        assert_eq!(v_unrot.canonical_account, canonical_acct);
        assert_eq!(v_unrot.rotated_bound_account, None);
        assert_eq!(
            finalize_address_proof_verification(&v_unrot, false, None),
            Ok(None)
        );
        assert!(verify_onchain_key_binding(&v_unrot, None).is_ok());
        assert!(verify_onchain_key_binding(&v_unrot, Some(&matching_rec)).is_err());
    }

    #[test]
    fn md19_import_watch_key_rejects_raw_inline_argv_and_accepts_stdin_or_at_file() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_md19_watch_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let watch_file = dir.join("audit.watch");

        // Raw positional `xcrwatch1:...` MUST fail closed!
        let err = run_watch_cli(
            "import-watch-key",
            &[
                watch_file.to_string_lossy().into_owned(),
                "xcrwatch1:deadbeef".to_owned(),
            ],
        )
        .unwrap_err();
        assert!(
            err.contains("refusing raw inline watch descriptor"),
            "{err}"
        );

        // Raw `--viewing-key xcrwatch1:...` MUST also fail closed!
        let err_flag = run_watch_cli(
            "import-watch-key",
            &[
                watch_file.to_string_lossy().into_owned(),
                "--viewing-key".to_owned(),
                "xcrwatch1:deadbeef".to_owned(),
            ],
        )
        .unwrap_err();
        assert!(
            err_flag.contains("refusing raw inline watch descriptor"),
            "{err_flag}"
        );

        // `-` via stdin and `@<owner-only-file>` both succeed!
        let stdin_input = PassphraseInput::from_lines_for_test(&["xcrwatch1:sample"]);
        assert_eq!(
            resolve_watch_import_uri(Some(ZeroizingString::from("-")), &stdin_input)
                .unwrap()
                .as_str(),
            "xcrwatch1:sample"
        );
        let uri_file = dir.join("watch.uri");
        xcr_secrets::write_owner_only_file(&uri_file, b"xcrwatch1:fromfile\n").unwrap();
        let at_spec = format!("@{}", uri_file.display());
        assert_eq!(
            resolve_watch_import_uri(
                Some(ZeroizingString::from(at_spec)),
                &PassphraseInput::Terminal
            )
            .unwrap()
            .as_str(),
            "xcrwatch1:fromfile"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn da_c4_06_rotated_watch_export_import_roundtrip_and_certified_flags() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_da_c4_06_watch_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();

        let wallet_path = dir.join("rotated.wallet");
        let seed = xcr_sdk::new_master_seed();
        let wf = xcr_cli::WalletFile::new(&wallet_path);
        xcr_cli::save_wallet_seed(&wf, &seed).unwrap();

        // Persist a rotated `SLH-DSA-256s` `.accountbinding` for the active network.
        let rotated_acct = Address::from_bytes([0x7E; 32]);
        let rec = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
            account_address: rotated_acct,
            active_scheme: xcr_crypto::SignatureScheme::SlhDsa256s,
            generation: 3,
        };
        let encoded = xcr_crypto::custody_codecs::sidecars::encode_account_binding(&rec).unwrap();
        let binding_path =
            xcr_cli::SidecarKind::AccountBinding.path_for(&wallet_path, xcr_cli::cli_network());
        xcr_secrets::write_owner_only_file(&binding_path, &encoded).unwrap();

        // 1. `export-watch-key --out <watch_file>` succeeds for rotated accounts (`?account=address:...`)
        //    and persists BOTH `<watch_file>` and `<watch_file>.account`!
        let exported_watch = dir.join("exported.watch");
        run_watch_cli(
            "export-watch-key",
            &[
                "--wallet".to_owned(),
                wallet_path.to_string_lossy().into_owned(),
                "--out".to_owned(),
                exported_watch.to_string_lossy().into_owned(),
            ],
        )
        .expect("export-watch-key must handle rotated ?account=address:... URI");
        assert!(exported_watch.is_file());
        assert!(
            watch_rotated_account_path(&exported_watch).is_file(),
            "DA-C4-06: export-watch-key --out must persist .watch.account sidecar for rotated wallet"
        );
        let (loaded_desc, loaded_rotated) =
            load_watch_descriptor_with_rotated_account(&exported_watch).unwrap();
        assert_eq!(loaded_desc.account_address, rotated_acct);
        assert_eq!(loaded_rotated, Some(rotated_acct));
        assert_eq!(
            loaded_desc.account_pubkey.scheme,
            xcr_crypto::SignatureScheme::SlhDsa256s
        );

        // 2. Round-trip via `@<uri_file>` into `import-watch-key` preserves `.watch.account`!
        let uri = cli_export_watch_descriptor(&wf, None).unwrap();
        assert!(uri.contains("?account=address:"), "{uri}");
        let uri_file = dir.join("rotated.uri");
        xcr_secrets::write_owner_only_file(&uri_file, uri.as_bytes()).unwrap();
        let imported_watch = dir.join("imported.watch");
        run_watch_cli(
            "import-watch-key",
            &[
                imported_watch.to_string_lossy().into_owned(),
                format!("@{}", uri_file.display()),
            ],
        )
        .expect("import-watch-key must accept rotated ?account=address:... URI via @file");
        let (imp_desc, imp_rotated) =
            load_watch_descriptor_with_rotated_account(&imported_watch).unwrap();
        assert_eq!(imp_desc.account_address, rotated_acct);
        assert_eq!(imp_rotated, Some(rotated_acct));

        // 3. Invalid `--account` and `--committee-root` on `watch-balance --certified` fail closed!
        assert!(
            run_watch_cli(
                "watch-balance",
                &[
                    imported_watch.to_string_lossy().into_owned(),
                    "--certified".to_owned(),
                    "--account".to_owned(),
                    "not-an-address".to_owned(),
                ],
            )
            .is_err()
        );
        assert!(
            run_watch_cli(
                "watch-balance",
                &[
                    imported_watch.to_string_lossy().into_owned(),
                    "--certified".to_owned(),
                    "--committee-root".to_owned(),
                    "deadbeef".to_owned(),
                ],
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
