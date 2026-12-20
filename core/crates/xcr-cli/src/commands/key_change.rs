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

//! Changing an account's key (`docs/KEY_ROTATION_PLAN.md`). Nodes refuse these requests until a
//! signalled upgrade switches key rotation on, and say so; until then, `move-wallet` is how to
//! retire an exposed key.

use std::path::PathBuf;

use xcr_cli::key_change::{
    account_binding_path, cli_change_account_key, cli_change_account_key_with_scheme,
    cli_key_record, cli_plan_multisig_escape_policy_fors_shake256,
    cli_plan_multisig_escape_policy_slh_dsa_256s, cli_register_escape_key,
    cli_register_escape_key_shake256, cli_rotate_account_to_slh_dsa_256s,
    cli_rotate_account_with_escape_key, load_any_rotated_account_binding,
};
use xcr_crypto::SignatureScheme;
use xcr_p2p::NodeRpcResponse;
use xcr_sdk::hex_encode;

use crate::session;
use crate::{CliOpts, clean_term, fail};

/// Resolved key-rotation dispatch mode for `key-change` / `rotate-key` / `escape-rotate-key`
/// (`[S5-E5]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyChangeMode {
    /// Standard default rotation (`HybridSchnorr25519MlDsa65`).
    DefaultScheme,
    /// Post-lattice NIST Level-5 pure hash-based `SLH-DSA-256s` (`0x07`) rotation.
    SlhDsa256s,
    /// Explicit agile PQ scheme rotation (`HybridMlDsa87`, `SlhDsa`, etc.).
    AgileScheme(SignatureScheme),
    /// Escape-key-authorized rotation (including `--escape-only` accounts) to `target_scheme`.
    EscapeKey { target_scheme: SignatureScheme },
}

pub(crate) fn resolve_key_change_mode(
    cmd: &str,
    use_escape_flag: bool,
    scheme_arg: &str,
) -> Result<KeyChangeMode, String> {
    let use_escape = use_escape_flag || cmd == "escape-rotate-key";
    let trimmed = scheme_arg.trim();
    if use_escape {
        let target_scheme = if trimmed.is_empty() {
            SignatureScheme::SlhDsa256s
        } else {
            session::parse_pq_scheme(trimmed)?
        };
        return Ok(KeyChangeMode::EscapeKey { target_scheme });
    }
    if trimmed.is_empty() {
        return Ok(KeyChangeMode::DefaultScheme);
    }
    match session::parse_pq_scheme(trimmed)? {
        SignatureScheme::SlhDsa256s => Ok(KeyChangeMode::SlhDsa256s),
        other => Ok(KeyChangeMode::AgileScheme(other)),
    }
}

fn print_receipt(what: &str, resp: NodeRpcResponse) -> bool {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            new_state_root,
            message,
            ..
        } => {
            println!("{what} : {}", clean_term(&message));
            println!("Tx ID          : {contract_id}");
            println!("WAL State Root : {new_state_root}");
            true
        }
        NodeRpcResponse::ContractReceipt { message, .. } => {
            fail(&format!("{what} refused: {}", clean_term(&message)))
        }
        other => fail(&format!(
            "unexpected reply: {}",
            clean_term(&format!("{other:?}"))
        )),
    }
}

/// `xcr-cli key-change|rotate-key|escape-rotate-key --wallet <current> --new-wallet <new>
/// [--address <account>] [--scheme <hybrid65|hybrid87|slh-dsa|slh-dsa-256s>] [--use-escape]`:
/// hands the account to the new wallet's key (including NIST Level-5 post-lattice `SLH-DSA-256s`
/// `0x07` migration and `--escape-only` recovery via FORS-SHA256 / FORS-SHAKE256, `[S5-E5]`).
pub(crate) fn cmd_key_change(opts: &CliOpts) {
    let mode = resolve_key_change_mode(
        &opts.cmd,
        opts.use_escape,
        opts.scheme_arg.as_deref().unwrap_or(""),
    )
    .unwrap_or_else(|e| fail(&format!("{} failed: {e}", opts.cmd)));
    let Some(ref new_path) = opts.new_wallet_path else {
        fail("pass `--new-wallet <file>` for the wallet whose key takes over");
    };
    if !new_path.exists() {
        fail("the new wallet must exist: make it with `init-wallet --wallet <file>` first");
    }
    let account = if opts.address_arg.trim().is_empty() {
        None
    } else {
        Some(
            opts.call_rpc(|peer| xcr_cli::cli_resolve_account_address(&opts.address_arg, peer))
                .unwrap_or_else(|e| fail(&format!("key-change failed: {e}"))),
        )
    };
    let new_wallet = opts.passphrases.other_wallet(new_path.clone());
    let (label, target_scheme, result) = match mode {
        KeyChangeMode::DefaultScheme => (
            "Key change",
            xcr_sdk::ACCOUNT_SCHEME,
            opts.call_rpc(|peer| {
                cli_change_account_key(&opts.wallet_path, &new_wallet, account, peer)
            }),
        ),
        KeyChangeMode::SlhDsa256s => (
            "Key change (SLH-DSA-256s)",
            SignatureScheme::SlhDsa256s,
            opts.call_rpc(|peer| {
                cli_rotate_account_to_slh_dsa_256s(&opts.wallet_path, &new_wallet, account, peer)
            }),
        ),
        KeyChangeMode::AgileScheme(scheme) => (
            "Key change",
            scheme,
            opts.call_rpc(|peer| {
                cli_change_account_key_with_scheme(
                    &opts.wallet_path,
                    &new_wallet,
                    account,
                    scheme,
                    peer,
                )
            }),
        ),
        KeyChangeMode::EscapeKey { target_scheme } => (
            "Escape key change",
            target_scheme,
            opts.call_rpc(|peer| {
                cli_rotate_account_with_escape_key(
                    &opts.wallet_path,
                    &new_wallet,
                    account,
                    target_scheme,
                    peer,
                )
            }),
        ),
    };
    match result {
        Ok(resp) => {
            if print_receipt(label, resp) {
                println!(
                    "Active Scheme  : {}",
                    session::scheme_display_name(target_scheme)
                );
                if let Some(binding) = load_any_rotated_account_binding(new_wallet.path()) {
                    println!(
                        "Account Binding: {} (gen {}, saved to {})",
                        binding.account_address.short_hex(),
                        binding.generation,
                        account_binding_path(new_wallet.path()).display()
                    );
                }
            }
        }
        Err(e) => fail(&format!("key-change failed: {e}")),
    }
}

/// `xcr-cli escape-key-register|register-escape-key [--escape-only] [--shake256]`:
/// registers the hash-based FORS escape key made from this wallet's seed (`FORS-SHA256` by
/// default, or century-hardened `FORS-SHAKE256-32x8` with `--shake256`, `[S5-E5]`).
pub(crate) fn cmd_escape_key_register(opts: &CliOpts) {
    let scheme_str = opts.scheme_arg.as_deref().unwrap_or("").trim();
    let use_shake256 = opts.use_shake256
        || scheme_str.eq_ignore_ascii_case("shake256")
        || scheme_str.eq_ignore_ascii_case("fors-shake256");
    let result = if use_shake256 {
        opts.call_rpc(|peer| {
            cli_register_escape_key_shake256(&opts.wallet_path, opts.escape_only, peer)
        })
    } else {
        opts.call_rpc(|peer| cli_register_escape_key(&opts.wallet_path, opts.escape_only, peer))
    };
    match result {
        Ok(resp) => {
            let label = if use_shake256 {
                "Escape key (FORS-SHAKE256)"
            } else {
                "Escape key"
            };
            if print_receipt(label, resp) && opts.escape_only {
                println!(
                    "Escape-Only    : enabled (rotate later with `xcr-cli rotate-key --use-escape --wallet {} --new-wallet <new> --scheme slh-dsa-256s`)",
                    opts.wallet_path.display()
                );
            }
        }
        Err(e) => fail(&format!("escape-key-register failed: {e}")),
    }
}

/// `xcr-cli escape-policy-plan --threshold <k> --members <wallet1,wallet2,...>
/// [--address <account>] [--scheme slh-dsa-256s|fors-shake256] [--shake256] [--escape-only]`:
/// builds a threshold post-quantum multisig escape policy (`[S5-E5]`).
pub(crate) fn cmd_escape_policy_plan(opts: &CliOpts) {
    let member_paths: Vec<PathBuf> = opts
        .multisig_members_csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect();
    if member_paths.is_empty() {
        fail(
            "escape-policy-plan requires `--members <wallet1,wallet2,...>` (comma-separated wallet files)",
        );
    }
    let member_wallets: Vec<xcr_cli::WalletFile> = member_paths
        .iter()
        .map(|p| opts.passphrases.other_wallet(p.clone()))
        .collect();
    let member_refs: Vec<&xcr_cli::WalletFile> = member_wallets.iter().collect();

    let account = if !opts.address_arg.trim().is_empty() {
        opts.call_rpc(|peer| xcr_cli::cli_resolve_account_address(&opts.address_arg, peer))
            .unwrap_or_else(|e| fail(&format!("escape-policy-plan failed: {e}")))
    } else if opts.wallet_path.exists() {
        opts.unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("escape-policy-plan failed: {e}")))
            .account_address(opts.wallet_path.path())
    } else {
        let seed = xcr_cli::load_wallet_seed_zeroizing(&member_wallets[0])
            .unwrap_or_else(|e| fail(&format!("escape-policy-plan failed: {e}")));
        xcr_sdk::account_keypair(seed.as_bytes()).address()
    };

    let scheme_str = opts.scheme_arg.as_deref().unwrap_or("").trim();
    let use_fors_shake256 = opts.use_shake256
        || scheme_str.eq_ignore_ascii_case("shake256")
        || scheme_str.eq_ignore_ascii_case("fors-shake256");

    let policy = if use_fors_shake256 {
        cli_plan_multisig_escape_policy_fors_shake256(
            account,
            opts.threshold,
            &member_refs,
            opts.escape_only,
        )
    } else {
        cli_plan_multisig_escape_policy_slh_dsa_256s(
            account,
            opts.threshold,
            &member_refs,
            opts.escape_only,
        )
    }
    .unwrap_or_else(|e| fail(&format!("escape-policy-plan failed: {e}")));

    let kind_label = if use_fors_shake256 {
        "FORS-SHAKE256-32x8"
    } else {
        "SLH-DSA-256s (0x07)"
    };
    println!("Multisig Escape Policy ({kind_label})");
    println!("Account           : {} ({account})", account.short_hex());
    println!(
        "Threshold         : {}-of-{}",
        policy.escape_threshold,
        policy.escape_keys.len()
    );
    println!("Escape-Only       : {}", policy.escape_signed_only);
    println!("Policy Commitment : {}", policy.commitment());
    println!("Policy Bytes (hex): {}", hex_encode(&policy.encode()));
}

/// `xcr-cli key-record [--address <account>]`: the account's key as the network holds it.
pub(crate) fn cmd_key_record(opts: &CliOpts) {
    let account = if opts.address_arg.trim().is_empty() {
        opts.unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("key-record failed: {e}")))
            .account_address(opts.wallet_path.path())
    } else {
        opts.call_rpc(|peer| xcr_cli::cli_resolve_account_address(&opts.address_arg, peer))
            .unwrap_or_else(|e| fail(&format!("key-record failed: {e}")))
    };
    let local_binding = load_any_rotated_account_binding(opts.wallet_path.path());
    match opts.call_rpc(|peer| cli_key_record(&account, peer)) {
        Ok(None) => println!(
            "Account {}: its key never changed (the key its address was made from).",
            account.short_hex()
        ),
        Ok(Some(record)) => {
            println!("Account       : {}", account.short_hex());
            println!("Key changes   : {}", record.generation);
            println!(
                "Active Scheme : {}",
                session::scheme_display_name(record.active_pubkey.scheme)
            );
            println!(
                "Current key   : {}",
                record.active_pubkey.to_address().short_hex()
            );
            println!(
                "Escape key    : {}",
                match (record.escape_root, record.escape_signed_only) {
                    (None, _) => "none",
                    (Some(_), false) => "registered",
                    (Some(_), true) =>
                        "registered; only it may change the key (use `rotate-key --use-escape`)",
                }
            );
            if let Some(binding) = local_binding.filter(|b| b.account_address == account) {
                println!(
                    "Local Binding : {} (gen {}, {})",
                    session::scheme_display_name(binding.active_scheme),
                    binding.generation,
                    account_binding_path(opts.wallet_path.path()).display()
                );
            }
        }
        Err(e) => fail(&format!("key-record failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_change_mode_routes_slh_dsa_256s_and_escape_rotation_cleanly() {
        assert_eq!(
            resolve_key_change_mode("key-change", false, "").unwrap(),
            KeyChangeMode::DefaultScheme
        );
        assert_eq!(
            resolve_key_change_mode("rotate-key", false, "slh-dsa-256s").unwrap(),
            KeyChangeMode::SlhDsa256s
        );
        assert_eq!(
            resolve_key_change_mode("rotate-key", false, "0x07").unwrap(),
            KeyChangeMode::SlhDsa256s
        );
        assert_eq!(
            resolve_key_change_mode("rotate-key", false, "hybrid87").unwrap(),
            KeyChangeMode::AgileScheme(SignatureScheme::HybridMlDsa87)
        );
        assert_eq!(
            resolve_key_change_mode("rotate-key", true, "").unwrap(),
            KeyChangeMode::EscapeKey {
                target_scheme: SignatureScheme::SlhDsa256s
            }
        );
        assert_eq!(
            resolve_key_change_mode("escape-rotate-key", false, "slh-dsa-256s").unwrap(),
            KeyChangeMode::EscapeKey {
                target_scheme: SignatureScheme::SlhDsa256s
            }
        );
        assert!(resolve_key_change_mode("rotate-key", false, "rsa2048").is_err());
    }
}
