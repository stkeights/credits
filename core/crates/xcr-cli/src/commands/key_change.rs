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

//! Changing an account's key (`docs/KEY_ROTATION_PLAN.md`), managing FORS-SHA256 /
//! FORS-SHAKE256-32x8 escape keys, and planning threshold post-quantum multisig escape policies.

use std::path::PathBuf;

use xcr_cli::key_change::{
    account_binding_path, cli_change_account_key, cli_change_account_key_with_scheme,
    cli_key_record, cli_plan_multisig_escape_policy_fors_shake256,
    cli_plan_multisig_escape_policy_slh_dsa_256s, cli_register_escape_key,
    cli_register_escape_key_shake256, cli_replace_escape_key, cli_replace_escape_key_shake256,
    cli_rotate_account_to_slh_dsa_256s, cli_rotate_account_with_escape_key,
    load_any_rotated_account_binding,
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

/// Role-guarded loader for a wallet's local `.accountbinding` sidecar (`RB2-H03`):
/// duress decoy sessions NEVER read or disclose the primary wallet's `.accountbinding`.
pub(crate) fn load_local_binding_for_role(
    wallet_path: &std::path::Path,
    role: xcr_sdk::SlotRole,
) -> Option<xcr_sdk::RotatedAccountBinding> {
    if role.is_decoy() {
        return None;
    }
    load_any_rotated_account_binding(wallet_path)
}

/// Fail-closed dual-wallet role guard for `cmd_key_change`'s `.accountbinding` output
/// (`RB4-MED-02`):
/// - Returns `None` if EITHER wallet's unlocked [`xcr_sdk::SlotRole`] is unavailable (`None`) —
///   never fails open to `SlotRole::Alone`.
/// - Returns `None` if EITHER the current wallet OR `new_wallet` was unlocked with a duress decoy
///   PIN (`SlotRole::Decoy`), so `new_wallet`'s primary `.accountbinding` is NEVER disclosed under
///   duress.
pub(crate) fn load_local_binding_for_key_change_roles(
    new_wallet_path: &std::path::Path,
    current_role: Option<xcr_sdk::SlotRole>,
    new_role: Option<xcr_sdk::SlotRole>,
) -> Option<xcr_sdk::RotatedAccountBinding> {
    let (Some(cur), Some(new)) = (current_role, new_role) else {
        return None;
    };
    if cur.is_decoy() || new.is_decoy() {
        return None;
    }
    load_any_rotated_account_binding(new_wallet_path)
}

/// Captures the exact unlocked [`xcr_sdk::SlotRole`] of BOTH the current wallet session and
/// `new_wallet` BEFORE `cli_change_account_key*` runs (`RB4-MED-02`).
///
/// Unlocking `new_wallet` via [`xcr_cli::open_wallet_file`] caches its passphrase inside
/// `new_wallet`'s shared `OnceLock` (consuming at most one `--password-stdin` line in strict
/// `(current, new)` order) without modifying `new_wallet`'s global shield/SOS hooks, so the
/// subsequent `cli_change_account_key*` call reuses both cached passphrases without ever re-reading
/// an exhausted stdin queue.
pub(crate) fn unlock_key_change_roles(
    current_session: &session::CliWalletSession,
    new_wallet: &xcr_cli::WalletFile,
) -> (Option<xcr_sdk::SlotRole>, Option<xcr_sdk::SlotRole>) {
    let current_role = current_session.unlock().ok().map(|u| u.role());
    let new_role = xcr_cli::open_wallet_file(new_wallet).ok().map(|o| o.role);
    (current_role, new_role)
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

/// Role-scoped `<wallet>.handlepins` anchor for `key-change` / `replace-escape-key` /
/// `escape-policy-plan` / `key-record` (`HI-30`): fails closed to the decoy anchor whenever the
/// unlocked role is `Decoy` or unavailable (`None`).
pub(crate) fn key_change_handle_pins_anchor(
    wallet_path: &std::path::Path,
    role: Option<xcr_sdk::SlotRole>,
) -> PathBuf {
    let effective = role.unwrap_or(xcr_sdk::SlotRole::Decoy);
    xcr_cli::handle_pins_anchor_for_role(wallet_path, effective)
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
    let new_wallet = opts.passphrases.other_wallet(new_path.clone());
    // Capture BOTH wallets' exact unlocked `SlotRole` BEFORE resolving `--address` or draining
    // `--password-stdin` (caching both passphrases in memory so stdin is consumed once in strict
    // `(current, new)` order and failing closed on handle pins & `.accountbinding` if either role
    // is unavailable or `Decoy`; `RB4-MED-02`, `HI-30`).
    let (current_role, new_role) = unlock_key_change_roles(&opts.wallet_session, &new_wallet);
    let pin_anchor = key_change_handle_pins_anchor(opts.wallet_path.path(), current_role);
    let account = if opts.address_arg.trim().is_empty() {
        None
    } else {
        Some(
            opts.call_rpc(|peer| {
                xcr_cli::cli_resolve_account_address_for_wallet(
                    Some(pin_anchor.as_path()),
                    &opts.address_arg,
                    peer,
                )
            })
            .unwrap_or_else(|e| fail(&format!("key-change failed: {e}"))),
        )
    };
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
                if let Some(binding) = load_local_binding_for_key_change_roles(
                    new_wallet.path(),
                    current_role,
                    new_role,
                ) {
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

/// `xcr-cli replace-escape-key --wallet <old-escape-wallet> --new-wallet <new-escape-wallet>
/// [--address <account>] [--shake256]` (`C-30`): replaces an account's registered FORS escape key
/// with a new FORS-SHA256 or FORS-SHAKE256-32x8 escape key.
pub(crate) fn cmd_replace_escape_key(opts: &CliOpts) {
    let Some(ref new_path) = opts.new_wallet_path else {
        fail(
            "replace-escape-key requires `--new-wallet <file>` for the replacement escape key wallet",
        );
    };
    if !new_path.exists() {
        fail(
            "the new escape wallet must exist: create it with `init-wallet --wallet <file>` first",
        );
    }
    // `HI-30`: Unlock current wallet BEFORE resolving `--address` so `@handle.xcr` TOFU pinning
    // routes through `handle_pins_anchor_for_role` and never touches primary `.handlepins` under
    // duress.
    let current_role = opts.unlock_wallet().ok().map(|u| u.role());
    let pin_anchor = key_change_handle_pins_anchor(opts.wallet_path.path(), current_role);
    let account = if opts.address_arg.trim().is_empty() {
        None
    } else {
        Some(
            opts.call_rpc(|peer| {
                xcr_cli::cli_resolve_account_address_for_wallet(
                    Some(pin_anchor.as_path()),
                    &opts.address_arg,
                    peer,
                )
            })
            .unwrap_or_else(|e| fail(&format!("replace-escape-key failed: {e}"))),
        )
    };
    let new_wallet = opts.passphrases.other_wallet(new_path.clone());
    let scheme_str = opts.scheme_arg.as_deref().unwrap_or("").trim();
    let use_shake256 = opts.use_shake256
        || scheme_str.eq_ignore_ascii_case("shake256")
        || scheme_str.eq_ignore_ascii_case("fors-shake256");
    let res = if use_shake256 {
        opts.call_rpc(|peer| {
            cli_replace_escape_key_shake256(&opts.wallet_path, &new_wallet, account, peer)
        })
    } else {
        opts.call_rpc(|peer| cli_replace_escape_key(&opts.wallet_path, &new_wallet, account, peer))
    };
    match res {
        Ok(resp) => {
            let label = if use_shake256 {
                "Escape key replaced (FORS-SHAKE256)"
            } else {
                "Escape key replaced (FORS-SHA256)"
            };
            let _ = print_receipt(label, resp);
        }
        Err(e) => fail(&format!("replace-escape-key failed: {e}")),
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
        let role = opts
            .wallet_session
            .try_unlock_without_prompt()
            .map(|u| u.role());
        let pin_anchor = key_change_handle_pins_anchor(opts.wallet_path.path(), role);
        opts.call_rpc(|peer| {
            xcr_cli::cli_resolve_account_address_for_wallet(
                Some(pin_anchor.as_path()),
                &opts.address_arg,
                peer,
            )
        })
        .unwrap_or_else(|e| fail(&format!("escape-policy-plan failed: {e}")))
    } else if opts.wallet_path.exists() {
        opts.unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("escape-policy-plan failed: {e}")))
            .account_address(opts.wallet_path.path())
    } else {
        let (seed, role) = xcr_cli::load_wallet_seed_with_role_zeroizing(&member_wallets[0])
            .unwrap_or_else(|e| fail(&format!("escape-policy-plan failed: {e}")));
        xcr_cli::active_account_for_wallet(
            (!role.is_decoy()).then_some(member_wallets[0].path()),
            seed.as_bytes(),
        )
        .0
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
    let (account, role_opt) = if opts.address_arg.trim().is_empty() {
        let unlocked = opts
            .unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("key-record failed: {e}")));
        (
            unlocked.account_address(opts.wallet_path.path()),
            Some(unlocked.role()),
        )
    } else {
        // `HI-30`: Reuse any non-prompting/cached unlock role BEFORE resolving `--address` so
        // `@handle.xcr` resolution routes through `handle_pins_anchor_for_role` (failing closed
        // into isolated scratch storage for un-unlocked encrypted wallets or Decoy sessions, and
        // never interrupting read-only `key-record --address @handle` with a passphrase prompt).
        let role = opts
            .wallet_session
            .try_unlock_without_prompt()
            .map(|u| u.role());
        let pin_anchor = key_change_handle_pins_anchor(opts.wallet_path.path(), role);
        let acct = opts
            .call_rpc(|peer| {
                xcr_cli::cli_resolve_account_address_for_wallet(
                    Some(pin_anchor.as_path()),
                    &opts.address_arg,
                    peer,
                )
            })
            .unwrap_or_else(|e| fail(&format!("key-record failed: {e}")));
        (acct, role)
    };
    let local_binding =
        role_opt.and_then(|role| load_local_binding_for_role(opts.wallet_path.path(), role));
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

    #[test]
    fn rb2_h03_load_local_binding_for_role_hides_primary_binding_under_decoy() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_rb2_h03_kc_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let path = dir.join("kc.wallet");
        let binding = xcr_sdk::RotatedAccountBinding {
            account_address: xcr_primitives::Address::from_bytes([0x44; 32]),
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 1,
        };
        xcr_cli::key_change::save_rotated_account_binding(&path, &binding).unwrap();

        assert!(
            load_local_binding_for_role(&path, xcr_sdk::SlotRole::Decoy).is_none(),
            "RB2-H03: decoy role MUST NOT read primary .accountbinding"
        );
        assert_eq!(
            load_local_binding_for_role(&path, xcr_sdk::SlotRole::Guarded),
            Some(binding)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rb4_med_02_key_change_password_stdin_hides_binding_on_old_or_new_decoy_and_fails_closed() {
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};

        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_rb4_med_02_kc_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();

        let old_path = dir.join("old.wallet");
        let new_path = dir.join("new.wallet");

        // Create two real duress-paired `XCRENC06` wallets with distinct real & decoy PINs.
        let old_base = xcr_sdk::seal_paired_wallet(&[0x11u8; 32], "old-real-pin").unwrap();
        let old_bytes =
            xcr_sdk::set_decoy(&old_base, "old-real-pin", &[0x12u8; 32], "old-decoy-pin").unwrap();
        let new_base = xcr_sdk::seal_paired_wallet(&[0x21u8; 32], "new-real-pin").unwrap();
        let new_bytes =
            xcr_sdk::set_decoy(&new_base, "new-real-pin", &[0x22u8; 32], "new-decoy-pin").unwrap();
        xcr_secrets::owner_only::write_owner_only_file(&old_path, &old_bytes).unwrap();
        xcr_secrets::owner_only::write_owner_only_file(&new_path, &new_bytes).unwrap();

        // Persist primary `.accountbinding` beside `new.wallet` — MUST NEVER leak under duress!
        let primary_binding = xcr_sdk::RotatedAccountBinding {
            account_address: xcr_primitives::Address::from_bytes([0x77; 32]),
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        };
        xcr_cli::key_change::save_rotated_account_binding(&new_path, &primary_binding).unwrap();

        let mk_stdin = |lines: &[&str]| -> crate::passphrase_input::PassphraseInput {
            let q: VecDeque<xcr_sdk::ZeroizingPassphrase> = lines
                .iter()
                .map(|s| xcr_sdk::ZeroizingPassphrase::new((*s).to_owned()))
                .collect();
            crate::passphrase_input::PassphraseInput::Stdin(Arc::new(Mutex::new(q)))
        };

        // Case 1: `--password-stdin` with DECOY PIN on old wallet + real PIN on `new_wallet`.
        {
            let input = mk_stdin(&["old-decoy-pin", "new-real-pin"]);
            let old_wf = input.wallet(old_path.clone()).unwrap();
            let old_sess = session::CliWalletSession::new(old_wf.clone());
            let new_wf = input.other_wallet(new_path.clone());

            let (cur_role, new_role) = unlock_key_change_roles(&old_sess, &new_wf);
            assert_eq!(cur_role, Some(xcr_sdk::SlotRole::Decoy));
            assert_eq!(new_role, Some(xcr_sdk::SlotRole::Guarded));
            // Stdin queue is now exhausted, yet cached passphrases STILL unlock both wallets
            // cleanly during `cli_change_account_key*`!
            assert!(input.next("exhausted").is_err());
            assert_eq!(
                xcr_cli::load_wallet_seed_with_role_zeroizing(&old_wf)
                    .unwrap()
                    .1,
                xcr_sdk::SlotRole::Decoy
            );
            assert_eq!(
                xcr_cli::load_master_seed_with_role_zeroizing(&new_wf)
                    .unwrap()
                    .1,
                xcr_sdk::SlotRole::Guarded
            );
            assert!(
                load_local_binding_for_key_change_roles(&new_path, cur_role, new_role).is_none(),
                "RB4-MED-02: decoy PIN on old wallet under --password-stdin MUST hide new_wallet primary .accountbinding"
            );
        }

        // Case 2: `--password-stdin` with real PIN on old wallet + DECOY PIN on `new_wallet`.
        {
            let input = mk_stdin(&["old-real-pin", "new-decoy-pin"]);
            let old_wf = input.wallet(old_path.clone()).unwrap();
            let old_sess = session::CliWalletSession::new(old_wf.clone());
            let new_wf = input.other_wallet(new_path.clone());

            let (cur_role, new_role) = unlock_key_change_roles(&old_sess, &new_wf);
            assert_eq!(cur_role, Some(xcr_sdk::SlotRole::Guarded));
            assert_eq!(new_role, Some(xcr_sdk::SlotRole::Decoy));
            assert!(input.next("exhausted").is_err());
            assert_eq!(
                xcr_cli::load_master_seed_with_role_zeroizing(&new_wf)
                    .unwrap()
                    .1,
                xcr_sdk::SlotRole::Decoy
            );
            assert!(
                load_local_binding_for_key_change_roles(&new_path, cur_role, new_role).is_none(),
                "RB4-MED-02: decoy PIN on new_wallet under --password-stdin MUST hide new_wallet primary .accountbinding"
            );
        }

        // Case 3: Missing / failed role lookup (`None`) MUST fail CLOSED (never `SlotRole::Alone`).
        assert!(
            load_local_binding_for_key_change_roles(
                &new_path,
                None,
                Some(xcr_sdk::SlotRole::Guarded)
            )
            .is_none()
        );
        assert!(
            load_local_binding_for_key_change_roles(
                &new_path,
                Some(xcr_sdk::SlotRole::Guarded),
                None
            )
            .is_none()
        );

        // Case 4: Real PIN on BOTH wallets discloses `primary_binding` normally even after stdin
        // queue is drained.
        {
            let input = mk_stdin(&["old-real-pin", "new-real-pin"]);
            let old_wf = input.wallet(old_path.clone()).unwrap();
            let old_sess = session::CliWalletSession::new(old_wf.clone());
            let new_wf = input.other_wallet(new_path.clone());

            let (cur_role, new_role) = unlock_key_change_roles(&old_sess, &new_wf);
            assert_eq!(cur_role, Some(xcr_sdk::SlotRole::Guarded));
            assert_eq!(new_role, Some(xcr_sdk::SlotRole::Guarded));
            assert!(input.next("exhausted").is_err());
            assert_eq!(
                load_local_binding_for_key_change_roles(&new_path, cur_role, new_role),
                Some(primary_binding)
            );
        }

        // HI-30: `key_change_handle_pins_anchor` isolates `Decoy` AND fails closed on `None`.
        assert_eq!(
            key_change_handle_pins_anchor(&old_path, Some(xcr_sdk::SlotRole::Guarded)),
            old_path
        );
        assert_eq!(
            key_change_handle_pins_anchor(&old_path, Some(xcr_sdk::SlotRole::Decoy)),
            xcr_cli::decoy_handle_pins_anchor(&old_path)
        );
        assert_eq!(
            key_change_handle_pins_anchor(&old_path, None),
            xcr_cli::decoy_handle_pins_anchor(&old_path)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
