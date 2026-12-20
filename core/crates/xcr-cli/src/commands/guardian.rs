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

//! Vault guardian commands (`[S5-C4]`):
//! - `xcr-cli guardian register [--stateless] [--scheme slh-dsa-256s|hybrid65|hybrid87|slh-dsa] [--legacy-wots]`
//! - `xcr-cli guardian rotate` (zero-gap proactive rotation to stateless `SLH-DSA-256s`)
//! - `xcr-cli guardian status` (shows generation, remaining leaves, `< 100` low-leaf warning, and proactive rotation readiness)
//! - `xcr-cli guardian authorize --memo <MESSAGE> [--stateless]`

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::guardian::{
    GUARDIAN_LOW_SIGNATURES_WARNING, GuardianAction, GuardianStatus, GuardianView,
    STATELESS_GUARDIAN_UNLIMITED_SIGNATURES, cli_authorize_stateless_guardian,
    cli_register_stateless_guardian, run,
};
use xcr_cli::payments::PaymentsCtx;
use xcr_crypto::SignatureScheme;

use crate::passphrase_input::PassphraseInput;
use crate::session::{
    CliWalletSession, call_with_peer_failover, canonical_network_tag, parse_pq_scheme,
    scheme_display_name,
};
use crate::{clean_term, clean_term_multiline};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GuardianSubcommand {
    Status,
    Register {
        stateless: bool,
        scheme: SignatureScheme,
    },
    Rotate {
        scheme: SignatureScheme,
    },
    Authorize {
        stateless: bool,
        message: String,
    },
    Help,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuardianCliArgs {
    pub action: GuardianSubcommand,
    pub wallet_path: PathBuf,
    pub data_dir: Option<PathBuf>,
    pub explicit_node: Option<SocketAddr>,
    pub explicit_nodes: Vec<SocketAddr>,
    pub password_stdin: bool,
}

impl GuardianCliArgs {
    pub(crate) fn parse(args: &[String]) -> Option<Result<Self, String>> {
        let first = args.first()?.as_str();
        let (mode_str, tail) = match first {
            "guardian" => {
                let Some(sub) = args.get(1).map(String::as_str) else {
                    return Some(Ok(Self {
                        action: GuardianSubcommand::Help,
                        wallet_path: PathBuf::from("./credit.wallet"),
                        data_dir: None,
                        explicit_node: None,
                        explicit_nodes: Vec::new(),
                        password_stdin: false,
                    }));
                };
                (sub, &args[2..])
            }
            "guardian-status" => ("status", &args[1..]),
            "guardian-register" => ("register", &args[1..]),
            "guardian-rotate" => ("rotate", &args[1..]),
            "guardian-authorize" => ("authorize", &args[1..]),
            _ => return None,
        };

        if matches!(mode_str, "--help" | "-h" | "help") {
            return Some(Ok(Self {
                action: GuardianSubcommand::Help,
                wallet_path: PathBuf::from("./credit.wallet"),
                data_dir: None,
                explicit_node: None,
                explicit_nodes: Vec::new(),
                password_stdin: false,
            }));
        }

        let mut wallet_path = PathBuf::from("./credit.wallet");
        let mut data_dir: Option<PathBuf> = None;
        let mut explicit_node: Option<SocketAddr> = None;
        let mut explicit_nodes: Vec<SocketAddr> = Vec::new();
        let mut password_stdin = false;
        let mut stateless = true;
        let mut legacy_wots = false;
        let mut explicit_stateless = false;
        let mut scheme = SignatureScheme::SlhDsa256s;
        let mut message = String::new();

        let mut i = 0usize;
        while i < tail.len() {
            match tail[i].as_str() {
                "--help" | "-h" => {
                    return Some(Ok(Self {
                        action: GuardianSubcommand::Help,
                        wallet_path,
                        data_dir,
                        explicit_node,
                        explicit_nodes,
                        password_stdin,
                    }));
                }
                "--testnet" | "--practice" | "--devnet" | "--mainnet" => {
                    i += 1;
                }
                "--network" if i + 1 < tail.len() => {
                    i += 2;
                }
                "--password-stdin" => {
                    password_stdin = true;
                    i += 1;
                }
                "--stateless" => {
                    stateless = true;
                    explicit_stateless = true;
                    i += 1;
                }
                "--legacy-wots" | "--wots" => {
                    stateless = false;
                    legacy_wots = true;
                    i += 1;
                }
                flag @ ("--wallet" | "--data-dir" | "--node" | "--nodes" | "--scheme"
                | "--memo" | "--message") => {
                    let Some(val) = tail.get(i + 1) else {
                        return Some(Err(format!("{flag} requires a value")));
                    };
                    match flag {
                        "--wallet" => wallet_path = PathBuf::from(val),
                        "--data-dir" => data_dir = Some(PathBuf::from(val)),
                        "--node" => match val.parse() {
                            Ok(addr) => explicit_node = Some(addr),
                            Err(e) => {
                                return Some(Err(format!("invalid --node socket address: {e}")));
                            }
                        },
                        "--nodes" => {
                            for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                                match item.parse() {
                                    Ok(addr) => explicit_nodes.push(addr),
                                    Err(e) => {
                                        return Some(Err(format!(
                                            "invalid address '{item}' in --nodes: {e}"
                                        )));
                                    }
                                }
                            }
                        }
                        "--scheme" => match parse_pq_scheme(val) {
                            Ok(s) => scheme = s,
                            Err(e) => return Some(Err(e)),
                        },
                        "--memo" | "--message" => message = val.clone(),
                        _ => unreachable!(),
                    }
                    i += 2;
                }
                other => {
                    return Some(Err(format!("unknown guardian option `{other}`")));
                }
            }
        }

        if explicit_stateless && legacy_wots {
            return Some(Err(String::from(
                "choose either --stateless or --legacy-wots, not both",
            )));
        }

        let action = match mode_str {
            "status" => GuardianSubcommand::Status,
            "register" => GuardianSubcommand::Register { stateless, scheme },
            "rotate" => GuardianSubcommand::Rotate { scheme },
            "authorize" => {
                if message.trim().is_empty() {
                    return Some(Err(String::from(
                        "guardian authorize requires --memo <MESSAGE> (or --message <MESSAGE>)",
                    )));
                }
                GuardianSubcommand::Authorize { stateless, message }
            }
            other => {
                return Some(Err(format!(
                    "unknown guardian subcommand `{other}`; expected status, register, rotate, or authorize"
                )));
            }
        };

        Some(Ok(Self {
            action,
            wallet_path,
            data_dir,
            explicit_node,
            explicit_nodes,
            password_stdin,
        }))
    }
}

/// Formats human-readable status lines for a [`GuardianStatus`], surfacing `< 100` WOTS+ leaf
/// warnings and zero-gap proactive rotation guidance (`[S5-C4]`).
pub(crate) fn format_guardian_status_lines(
    status: &GuardianStatus,
    wallet_path: &Path,
) -> Vec<String> {
    let mut lines = Vec::new();
    match status {
        GuardianStatus::Unknown => lines.push("Guardian Status : unknown".to_owned()),
        GuardianStatus::NoneRegistered => {
            lines.push("Guardian Status : none registered".to_owned());
            lines.push(format!(
                "Recommended     : xcr-cli guardian register --stateless --wallet {}",
                wallet_path.display()
            ));
        }
        GuardianStatus::Ready {
            generation,
            signatures_left,
        } => {
            lines.push(format!("Guardian Status : Ready (generation {generation})"));
            if *signatures_left == STATELESS_GUARDIAN_UNLIMITED_SIGNATURES {
                lines.push(
                    "Guardian Mode   : Stateless PQ (unlimited 1,000-year signing; zero WOTS+ leaf counter)"
                        .to_owned(),
                );
            } else {
                lines.push(format!(
                    "Guardian Mode   : Legacy stateful WOTS+ ({signatures_left} one-time signature(s) remaining)"
                ));
            }
            if status.low_signatures_warning() {
                lines.push(format!(
                    "WARNING         : Legacy WOTS+ guardian has fewer than {GUARDIAN_LOW_SIGNATURES_WARNING} one-time signatures left ({signatures_left} remaining)!"
                ));
                lines.push(format!(
                    "Zero-Gap Upgrade: run `xcr-cli guardian rotate --wallet {}` now — your current guardian stays active during the 24h overlap window with ZERO unprotected gap.",
                    wallet_path.display()
                ));
            } else if status.can_rotate_proactively() {
                lines.push(format!(
                    "Proactive Rotate: available with zero gap (`xcr-cli guardian rotate --wallet {}`)",
                    wallet_path.display()
                ));
            }
        }
        GuardianStatus::WaitingForThisDevice {
            generation,
            active_from_unix,
        } => {
            lines.push(format!(
                "Guardian Status : Waiting for this device's generation {generation} (active from {}; previous guardian stays in force with zero gap)",
                xcr_sdk::format_utc_minute(*active_from_unix)
            ));
        }
        GuardianStatus::WaitingFromElsewhere {
            generation,
            active_from_unix,
        } => {
            lines.push(format!(
                "WARNING         : Generation {generation} was registered on ANOTHER device (active from {})!",
                xcr_sdk::format_utc_minute(*active_from_unix)
            ));
        }
        GuardianStatus::NotOnThisDevice { generation } => {
            lines.push(format!(
                "Guardian Status : Generation {generation} is not on this device"
            ));
            if status.can_rotate_proactively() {
                lines.push(format!(
                    "Action          : run `xcr-cli guardian register --stateless --wallet {}` to register a stateless SLH-DSA-256s guardian.",
                    wallet_path.display()
                ));
            }
        }
        GuardianStatus::UsedUp { generation } => {
            lines.push(format!(
                "WARNING         : Legacy WOTS+ guardian generation {generation} has exhausted all 1,024 one-time signatures!"
            ));
            lines.push(format!(
                "Action          : run `xcr-cli guardian register --stateless --wallet {}` to upgrade to unlimited stateless SLH-DSA-256s.",
                wallet_path.display()
            ));
        }
    }
    lines
}

fn guardian_dir_for(parsed: &GuardianCliArgs) -> PathBuf {
    parsed.data_dir.clone().unwrap_or_else(|| {
        parsed
            .wallet_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    })
}

/// Role-scoped guardian directory (`RB2-H03`): routes `SlotRole::Decoy` sessions through
/// `SidecarScope::for_role` so duress PINs NEVER read, mutate, or leak the primary wallet's
/// guardian key directory during `status` or legacy WOTS+ `register`.
pub(crate) fn guardian_dir_for_role(
    parsed: &GuardianCliArgs,
    wallet_path: &Path,
    net_seed: &[u8; 32],
    role: xcr_sdk::SlotRole,
    network: xcr_consensus::NetworkProfile,
) -> PathBuf {
    if role.is_decoy() {
        let dir = xcr_cli::SidecarScope::for_role(wallet_path, net_seed, role).resolve_path(
            wallet_path,
            network,
            xcr_cli::SidecarKind::GuardianDir,
        );
        let _ = xcr_secrets::create_owner_only_dir(&dir);
        dir
    } else {
        guardian_dir_for(parsed)
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn print_guardian_usage() {
    eprintln!(
        "Usage: xcr-cli guardian <status|register|rotate|authorize> [options]\n\
         \n\
         Subcommands:\n\
         \x20 status     Show guardian state, remaining WOTS+ leaves, and zero-gap rotation guidance\n\
         \x20 register   Register a stateless PQ guardian (default: --stateless --scheme slh-dsa-256s)\n\
         \x20            or a legacy stateful WOTS+ guardian (--legacy-wots)\n\
         \x20 rotate     Proactively rotate to a stateless SLH-DSA-256s guardian with zero unprotected gap\n\
         \x20 authorize  Sign a vault recovery/cancel authorization (--memo <MESSAGE> [--stateless])\n\
         \n\
         Options: --wallet <PATH> --data-dir <DIR> --node <ADDR> --nodes <CSV> --scheme <NAME> --password-stdin"
    );
}

/// Intercepts `xcr-cli guardian ...` and `guardian-*` subcommands via `commands::main_command`.
pub(crate) fn main_command(args: &[String]) -> Option<i32> {
    let parsed = match GuardianCliArgs::parse(args)? {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {}", clean_term_multiline(&e));
            print_guardian_usage();
            return Some(2);
        }
    };
    if matches!(parsed.action, GuardianSubcommand::Help) {
        print_guardian_usage();
        return Some(0);
    }
    Some(match execute_guardian_cli(parsed) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: guardian failed: {}", clean_term_multiline(&e));
            1
        }
    })
}

fn execute_guardian_cli(parsed: GuardianCliArgs) -> Result<(), String> {
    let input = if parsed.password_stdin {
        PassphraseInput::from_stdin().map_err(|e| e.to_string())?
    } else {
        PassphraseInput::Terminal
    };
    let wallet = input
        .wallet(parsed.wallet_path.clone())
        .map_err(|e| e.to_string())?;
    let session = CliWalletSession::new(wallet.clone());
    let network = xcr_cli::cli_network();
    if network == xcr_consensus::NetworkProfile::Mainnet && parsed.wallet_path.exists() {
        let chk = session.seed_check().map_err(|e| e.to_string())?;
        if !chk.current || chk.file_leaks_seed {
            return Err(format!(
                "{} was created by an earlier build whose seed or salt may be unsafe on Mainnet; migrate first with `xcr-cli move-wallet`",
                parsed.wallet_path.display()
            ));
        }
    }
    let net_tag = canonical_network_tag(network);
    let now = now_unix();

    match parsed.action {
        GuardianSubcommand::Help => Ok(()),
        GuardianSubcommand::Status => {
            let unlocked = session.unlock().map_err(|e| e.to_string())?;
            let scoped_dir = guardian_dir_for_role(
                &parsed,
                wallet.path(),
                unlocked.network_seed(),
                unlocked.role(),
                network,
            );
            let owner = unlocked.account_address(wallet.path());
            let mut view = GuardianView::default();
            let (_peer, _) = call_with_peer_failover(
                network,
                wallet.path(),
                parsed.explicit_node,
                &parsed.explicit_nodes,
                |peer| {
                    let mut ctx = PaymentsCtx {
                        seed: Some(*unlocked.network_seed()),
                        node: peer,
                        dir: &scoped_dir,
                        network: net_tag,
                        now_unix: now,
                    };
                    let res =
                        run(GuardianAction::Refresh, &ctx, &mut view).map_err(io::Error::other);
                    if let Some(ref mut s) = ctx.seed {
                        xcr_crypto::zeroize_bytes(s);
                    }
                    res
                },
            )
            .map_err(|e| e.to_string())?;
            println!("Owner Pocket    : {owner}");
            for line in format_guardian_status_lines(&view.status, wallet.path()) {
                println!("{}", clean_term(&line));
            }
            if let Some(rec) = view.record {
                println!("On-Chain Root   : {}", rec.root);
            }
            Ok(())
        }
        GuardianSubcommand::Register { stateless, scheme } => {
            if stateless {
                let unlocked = session.unlock().map_err(|e| e.to_string())?;
                let scoped_dir = guardian_dir_for_role(
                    &parsed,
                    wallet.path(),
                    unlocked.network_seed(),
                    unlocked.role(),
                    network,
                );
                let (_peer, msg) = call_with_peer_failover(
                    network,
                    wallet.path(),
                    parsed.explicit_node,
                    &parsed.explicit_nodes,
                    |peer| cli_register_stateless_guardian(&wallet, &scoped_dir, scheme, now, peer),
                )
                .map_err(|e| e.to_string())?;
                println!("Guardian Scheme : {}", scheme_display_name(scheme));
                println!("Result          : {}", clean_term(&msg));
            } else {
                let unlocked = session.unlock().map_err(|e| e.to_string())?;
                let scoped_dir = guardian_dir_for_role(
                    &parsed,
                    wallet.path(),
                    unlocked.network_seed(),
                    unlocked.role(),
                    network,
                );
                let mut view = GuardianView::default();
                let (_peer, msg) = call_with_peer_failover(
                    network,
                    wallet.path(),
                    parsed.explicit_node,
                    &parsed.explicit_nodes,
                    |peer| {
                        let mut ctx = PaymentsCtx {
                            seed: Some(*unlocked.network_seed()),
                            node: peer,
                            dir: &scoped_dir,
                            network: net_tag,
                            now_unix: now,
                        };
                        let res = run(GuardianAction::RegisterLegacyWots, &ctx, &mut view)
                            .map_err(io::Error::other);
                        if let Some(ref mut s) = ctx.seed {
                            xcr_crypto::zeroize_bytes(s);
                        }
                        res
                    },
                )
                .map_err(|e| e.to_string())?;
                println!("Guardian Mode   : Legacy stateful WOTS+ (1,024-leaf limit)");
                println!("Result          : {}", clean_term(&msg));
            }
            Ok(())
        }
        GuardianSubcommand::Rotate { scheme } => {
            let unlocked = session.unlock().map_err(|e| e.to_string())?;
            let scoped_dir = guardian_dir_for_role(
                &parsed,
                wallet.path(),
                unlocked.network_seed(),
                unlocked.role(),
                network,
            );
            let (_peer, msg) = call_with_peer_failover(
                network,
                wallet.path(),
                parsed.explicit_node,
                &parsed.explicit_nodes,
                |peer| cli_register_stateless_guardian(&wallet, &scoped_dir, scheme, now, peer),
            )
            .map_err(|e| e.to_string())?;
            println!("Guardian Scheme : {}", scheme_display_name(scheme));
            println!("Result          : {}", clean_term(&msg));
            Ok(())
        }
        GuardianSubcommand::Authorize {
            stateless,
            ref message,
        } => {
            let unlocked = session.unlock().map_err(|e| e.to_string())?;
            let scoped_dir = guardian_dir_for_role(
                &parsed,
                wallet.path(),
                unlocked.network_seed(),
                unlocked.role(),
                network,
            );
            let (_peer, (pk, sig)) = call_with_peer_failover(
                network,
                wallet.path(),
                parsed.explicit_node,
                &parsed.explicit_nodes,
                |peer| {
                    cli_authorize_stateless_guardian(
                        &wallet,
                        &scoped_dir,
                        message.as_bytes(),
                        now,
                        peer,
                    )
                },
            )
            .map_err(|e| e.to_string())?;
            if stateless && pk.scheme == SignatureScheme::WotsPlusMerkle {
                eprintln!(
                    "warning: active on-chain guardian is still legacy WOTS+; run `xcr-cli guardian rotate --wallet {}` for unlimited stateless SLH-DSA-256s.",
                    wallet.display()
                );
            }
            let sig_bytes = sig.to_bytes();
            println!("Guardian Scheme : {}", scheme_display_name(pk.scheme));
            println!("Guardian Root   : {}", pk.merkle_root);
            println!("Signature Bytes : {}", sig_bytes.len());
            println!("Signature Hex   : {}", xcr_sdk::hex_encode(&sig_bytes));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn guardian_cli_parses_stateless_register_rotate_status_and_authorize() {
        let reg = GuardianCliArgs::parse(&vec_args(&[
            "guardian",
            "register",
            "--stateless",
            "--scheme",
            "slh-dsa-256s",
            "--wallet",
            "vault.wallet",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(
            reg.action,
            GuardianSubcommand::Register {
                stateless: true,
                scheme: SignatureScheme::SlhDsa256s,
            }
        );
        assert_eq!(reg.wallet_path, PathBuf::from("vault.wallet"));

        let auth = GuardianCliArgs::parse(&vec_args(&[
            "guardian",
            "authorize",
            "--stateless",
            "--memo",
            "cancel-vault-42",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(
            auth.action,
            GuardianSubcommand::Authorize {
                stateless: true,
                message: "cancel-vault-42".to_owned(),
            }
        );

        let rot = GuardianCliArgs::parse(&vec_args(&["guardian-rotate"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            rot.action,
            GuardianSubcommand::Rotate {
                scheme: SignatureScheme::SlhDsa256s,
            }
        );

        // Mutually exclusive flags rejected cleanly:
        assert!(
            GuardianCliArgs::parse(&vec_args(&[
                "guardian",
                "register",
                "--stateless",
                "--legacy-wots",
            ]))
            .unwrap()
            .is_err()
        );
        // `--legacy-wots` explicitly selects legacy stateful WOTS+ registration (stateless == false):
        let legacy = GuardianCliArgs::parse(&vec_args(&["guardian", "register", "--legacy-wots"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            legacy.action,
            GuardianSubcommand::Register {
                stateless: false,
                scheme: SignatureScheme::SlhDsa256s,
            }
        );
        // Unrelated command passes through:
        assert!(GuardianCliArgs::parse(&vec_args(&["balance"])).is_none());
    }

    #[test]
    fn guardian_status_warns_below_100_wots_leaves_and_stays_quiet_for_stateless() {
        let wp = Path::new("./vault.wallet");
        let low = GuardianStatus::Ready {
            generation: 1,
            signatures_left: 42,
        };
        assert!(low.low_signatures_warning());
        assert!(low.can_rotate_proactively());
        let low_lines = format_guardian_status_lines(&low, wp).join("\n");
        assert!(low_lines.contains("WARNING"), "{low_lines}");
        assert!(low_lines.contains("42"), "{low_lines}");
        assert!(low_lines.contains("guardian rotate"), "{low_lines}");

        let stateless = GuardianStatus::Ready {
            generation: 2,
            signatures_left: STATELESS_GUARDIAN_UNLIMITED_SIGNATURES,
        };
        assert!(!stateless.low_signatures_warning());
        assert!(stateless.can_rotate_proactively());
        let ok_lines = format_guardian_status_lines(&stateless, wp).join("\n");
        assert!(!ok_lines.contains("WARNING"), "{ok_lines}");
        assert!(ok_lines.contains("unlimited 1,000-year"), "{ok_lines}");
    }

    #[test]
    fn rb2_h03_decoy_guardian_dir_uses_isolated_sidecar_scope_and_never_touches_primary() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_rb2_h03_guard_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("vault.wallet");
        let parsed = GuardianCliArgs::parse(&vec_args(&[
            "guardian",
            "status",
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--data-dir",
            dir.to_str().unwrap(),
        ]))
        .unwrap()
        .unwrap();

        let real_seed = [0x41u8; 32];
        let decoy_seed = [0x82u8; 32];
        let primary_dir = guardian_dir_for_role(
            &parsed,
            &wallet_path,
            &real_seed,
            xcr_sdk::SlotRole::Guarded,
            xcr_consensus::NetworkProfile::Mainnet,
        );
        let decoy_dir = guardian_dir_for_role(
            &parsed,
            &wallet_path,
            &decoy_seed,
            xcr_sdk::SlotRole::Decoy,
            xcr_consensus::NetworkProfile::Mainnet,
        );
        assert_eq!(primary_dir, dir);
        assert_ne!(
            decoy_dir, primary_dir,
            "RB2-H03: decoy guardian status/register MUST NOT touch primary guardian dir"
        );
        assert!(
            !decoy_dir.starts_with(&dir),
            "RB2-H03: decoy guardian dir must reside in isolated temp scratch, not inside primary dir"
        );
        let _ = std::fs::remove_dir_all(&decoy_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
