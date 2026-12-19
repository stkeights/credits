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

//! Subscription commands: local pull-free schedules (`sub-*`) and bounded on-chain
//! `RecurringMandate` commands (`mandate-*`, `IFR-18`).

use std::net::SocketAddr;
use std::path::PathBuf;

use xcr_cli::{
    DEFAULT_MANDATE_UNDO_WINDOW_SECS, cli_add_subscription, cli_cancel_recurring_mandate,
    cli_cancel_subscription, cli_create_recurring_mandate, cli_list_recurring_mandates,
    cli_list_subscriptions, cli_pull_recurring_mandate, cli_run_due_subscriptions,
    cli_undo_recurring_mandate_pull,
};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;
use xcr_sdk::{
    MAX_MANDATE_PERIOD_SECS, MAX_MANDATE_UNDO_WINDOW_SECS, MIN_MANDATE_PERIOD_SECS,
    format_payable_address, hex_decode_array, parse_decimal_xcr,
};

use crate::passphrase_input::PassphraseInput;
use crate::{CliOpts, clean_term, clean_term_multiline, fail};

/// `xcr-cli sub-add`.
pub(crate) fn cmd_sub_add(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        amount_override,
        chips,
        recipient,
        sub_label,
        sub_interval,
        now_unix,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    match cli_add_subscription(
        &wallet_path,
        &sub_label,
        &recipient,
        resolved_amount(),
        sub_interval,
        now_unix,
    ) {
        Ok(id) => println!(
            "Created pull-free subscription #{id}: `{}` ({} every {sub_interval}s -> `{}`). Cancel anytime with `sub-cancel --id {id}`.",
            clean_term(&sub_label),
            resolved_amount().format_symbolic(),
            clean_term(&recipient)
        ),
        Err(e) => fail(&format!("sub-add failed: {e}")),
    };
}

/// `xcr-cli sub-list`.
pub(crate) fn cmd_sub_list(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_list_subscriptions(&wallet_path) {
        Ok(list) => {
            println!("Pull-Free Subscriptions ({} mandates):", list.len());
            for m in list {
                let st = if m.active { "ACTIVE" } else { "CANCELLED" };
                println!(
                    "  #{:<2} [{:<9}] {:<18} | {} / {}s | paid={} cycles | to={}",
                    m.id,
                    st,
                    clean_term(&m.label),
                    m.amount.format_symbolic(),
                    m.interval_secs,
                    m.completed_cycles,
                    clean_term(&m.recipient)
                );
            }
        }
        Err(e) => fail(&format!("sub-list failed: {e}")),
    };
}

/// `xcr-cli sub-cancel`.
pub(crate) fn cmd_sub_cancel(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        sub_id,
        ..
    } = opts.clone();
    match cli_cancel_subscription(&wallet_path, sub_id) {
        Ok(true) => {
            println!("Cancelled subscription #{sub_id} locally — merchant has zero pull authority.")
        }
        Ok(false) => fail(&format!("subscription #{sub_id} not found")),
        Err(e) => fail(&format!("sub-cancel failed: {e}")),
    };
}

/// `xcr-cli sub-run`.
pub(crate) fn cmd_sub_run(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        now_unix,
        ..
    } = opts.clone();
    match cli_run_due_subscriptions(&wallet_path, now_unix, node_addr) {
        Ok(paid) => {
            println!("Executed {} due subscription payment(s):", paid.len());
            for (id, lbl, amt, tid) in paid {
                println!(
                    "  [PAID SUB #{id}] {} -> {} (tx={tid})",
                    clean_term(&lbl),
                    amt.format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("sub-run failed: {e}")),
    };
}

// ============================================================================================== //
// IFR-18: Bounded On-Chain RecurringMandate CLI Commands                                          //
// ============================================================================================== //

const MANDATE_COMMANDS: [&str; 5] = [
    "mandate-create",
    "mandate-pull",
    "mandate-undo",
    "mandate-cancel",
    "mandate-list",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MandateCliAction {
    Create {
        payee: String,
        max_amount_per_period: Amount,
        period_secs: u64,
        expires_unix: u64,
        undo_window_secs: u64,
    },
    Pull {
        mandate_id_hex: String,
        amount: Amount,
    },
    Undo {
        mandate_id_hex: String,
    },
    Cancel {
        mandate_id_hex: String,
    },
    List {
        address_or_handle: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MandateCliCommand {
    pub node_addr: SocketAddr,
    pub wallet_path: PathBuf,
    pub password_stdin: bool,
    pub action: MandateCliAction,
}

impl MandateCliCommand {
    pub(crate) fn parse(args: &[String]) -> Result<Option<Self>, String> {
        let Some(cmd) = args.first().map(String::as_str) else {
            return Ok(None);
        };
        if !MANDATE_COMMANDS.contains(&cmd) {
            return Ok(None);
        }

        let tail = &args[1..];
        let mut node_addr: SocketAddr = "127.0.0.1:9400".parse().unwrap();
        let mut use_testnet = false;
        let mut node_given = false;
        let mut wallet_path = PathBuf::from("./credit.wallet");
        let mut password_stdin = false;
        let mut undo_secs_opt: Option<u64> = None;
        let mut flag_payee: Option<String> = None;
        let mut flag_amount: Option<String> = None;
        let mut flag_period_secs: Option<String> = None;
        let mut flag_expires_unix: Option<String> = None;
        let mut flag_mandate_id: Option<String> = None;
        let mut flag_address: Option<String> = None;
        let mut positionals: Vec<String> = Vec::new();

        let mut i = 0usize;
        while i < tail.len() {
            match tail[i].as_str() {
                "--testnet" => {
                    use_testnet = true;
                    if !node_given {
                        node_addr = xcr_wallet::default_network_node(
                            xcr_consensus::NetworkProfile::TestnetBeta,
                        );
                    }
                    i += 1;
                }
                "--devnet" | "--mainnet" => {
                    use_testnet = false;
                    i += 1;
                }
                "--password-stdin" => {
                    password_stdin = true;
                    i += 1;
                }
                flag @ ("--node" | "--wallet" | "--undo-secs" | "--to" | "--amount"
                | "--period-secs" | "--expires-unix" | "--mandate-id" | "--address"
                | "--handle") => {
                    let val = tail
                        .get(i + 1)
                        .ok_or_else(|| format!("{flag} requires a value"))?;
                    match flag {
                        "--node" => {
                            node_given = true;
                            node_addr = val
                                .parse()
                                .map_err(|e| format!("invalid --node socket address: {e}"))?;
                        }
                        "--wallet" => wallet_path = PathBuf::from(val),
                        "--undo-secs" => {
                            if cmd != "mandate-create" {
                                return Err(
                                    "--undo-secs is only supported by mandate-create".to_string()
                                );
                            }
                            let secs: u64 = val
                                .parse()
                                .map_err(|_| format!("--undo-secs takes seconds, got `{val}`"))?;
                            if secs > MAX_MANDATE_UNDO_WINDOW_SECS {
                                return Err(format!(
                                    "--undo-secs exceeds maximum ({MAX_MANDATE_UNDO_WINDOW_SECS}s = 7 days)"
                                ));
                            }
                            undo_secs_opt = Some(secs);
                        }
                        "--to" => flag_payee = Some(val.clone()),
                        "--amount" => flag_amount = Some(val.clone()),
                        "--period-secs" => flag_period_secs = Some(val.clone()),
                        "--expires-unix" => flag_expires_unix = Some(val.clone()),
                        "--mandate-id" => flag_mandate_id = Some(val.clone()),
                        "--address" | "--handle" => flag_address = Some(val.clone()),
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

        if !node_given && (use_testnet || tail.iter().any(|a| a == "--mainnet")) {
            node_addr = xcr_cli::cli_wallet_node(&wallet_path);
        }

        let check_mandate_hex = |s: &str| -> Result<String, String> {
            let clean = s.trim().to_ascii_lowercase();
            if hex_decode_array::<32>(&clean).is_none() {
                return Err(String::from(
                    "mandate_id_hex must be 64 hexadecimal characters",
                ));
            }
            Ok(clean)
        };

        let action = match cmd {
            "mandate-create" => {
                let usage = "usage: xcr-cli mandate-create <payee> <max_xcr> <period_secs> <expires_unix> [--undo-secs <secs>]";
                let (payee, max_s, period_s, expires_s) = if positionals.len() == 4 {
                    (
                        positionals[0].clone(),
                        positionals[1].clone(),
                        positionals[2].clone(),
                        positionals[3].clone(),
                    )
                } else if positionals.is_empty()
                    && let (Some(p), Some(m), Some(per), Some(exp)) =
                        (flag_payee, flag_amount, flag_period_secs, flag_expires_unix)
                {
                    (p, m, per, exp)
                } else {
                    return Err(String::from(usage));
                };
                if payee.trim().is_empty() {
                    return Err(String::from("payee cannot be empty"));
                }
                let max_amount_per_period = parse_decimal_xcr(&max_s)
                    .filter(|a| !a.is_zero())
                    .ok_or_else(|| {
                        format!("max_xcr must be a positive XCR amount (got `{max_s}`)")
                    })?;
                let period_secs: u64 = period_s
                    .parse()
                    .map_err(|_| format!("period_secs must be an integer (got `{period_s}`)"))?;
                if !(MIN_MANDATE_PERIOD_SECS..=MAX_MANDATE_PERIOD_SECS).contains(&period_secs) {
                    return Err(format!(
                        "period_secs must be in {MIN_MANDATE_PERIOD_SECS}..={MAX_MANDATE_PERIOD_SECS}"
                    ));
                }
                let expires_unix: u64 =
                    expires_s.parse().ok().filter(|&ts| ts > 0).ok_or_else(|| {
                        format!(
                            "expires_unix must be a positive unix timestamp (got `{expires_s}`)"
                        )
                    })?;
                MandateCliAction::Create {
                    payee,
                    max_amount_per_period,
                    period_secs,
                    expires_unix,
                    undo_window_secs: undo_secs_opt.unwrap_or(DEFAULT_MANDATE_UNDO_WINDOW_SECS),
                }
            }
            "mandate-pull" => {
                let usage = "usage: xcr-cli mandate-pull <mandate_id_hex> <amount_xcr>";
                let (mid_raw, amt_raw) = if positionals.len() == 2 {
                    (positionals[0].clone(), positionals[1].clone())
                } else if positionals.is_empty()
                    && let (Some(mid), Some(amt)) = (flag_mandate_id, flag_amount)
                {
                    (mid, amt)
                } else {
                    return Err(String::from(usage));
                };
                let mandate_id_hex = check_mandate_hex(&mid_raw)?;
                // `amount_xcr` may be `0` to release a matured escrowed pull without pulling a new period!
                let amount = parse_decimal_xcr(&amt_raw).ok_or_else(|| {
                    format!("amount_xcr must be a valid decimal XCR amount >= 0 (got `{amt_raw}`)")
                })?;
                MandateCliAction::Pull {
                    mandate_id_hex,
                    amount,
                }
            }
            "mandate-undo" => {
                let usage = "usage: xcr-cli mandate-undo <mandate_id_hex>";
                let mid_raw = if positionals.len() == 1 {
                    positionals[0].clone()
                } else if positionals.is_empty()
                    && let Some(mid) = flag_mandate_id
                {
                    mid
                } else {
                    return Err(String::from(usage));
                };
                MandateCliAction::Undo {
                    mandate_id_hex: check_mandate_hex(&mid_raw)?,
                }
            }
            "mandate-cancel" => {
                let usage = "usage: xcr-cli mandate-cancel <mandate_id_hex>";
                let mid_raw = if positionals.len() == 1 {
                    positionals[0].clone()
                } else if positionals.is_empty()
                    && let Some(mid) = flag_mandate_id
                {
                    mid
                } else {
                    return Err(String::from(usage));
                };
                MandateCliAction::Cancel {
                    mandate_id_hex: check_mandate_hex(&mid_raw)?,
                }
            }
            "mandate-list" => {
                if positionals.len() > 1 {
                    return Err(String::from(
                        "usage: xcr-cli mandate-list [address_or_handle]",
                    ));
                }
                let target = positionals
                    .into_iter()
                    .next()
                    .or(flag_address)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                MandateCliAction::List {
                    address_or_handle: target,
                }
            }
            _ => unreachable!(),
        };

        Ok(Some(Self {
            node_addr,
            wallet_path,
            password_stdin,
            action,
        }))
    }
}

/// Early CLI dispatcher for `mandate-create`, `mandate-pull`, `mandate-undo`, `mandate-cancel`,
/// and `mandate-list`.
pub(crate) fn main_command(args: &[String]) -> Option<i32> {
    let parsed = match MandateCliCommand::parse(args) {
        Ok(Some(cmd)) => cmd,
        Ok(None) => return None,
        Err(e) => {
            eprintln!("error: {}", clean_term_multiline(&e));
            return Some(2);
        }
    };
    Some(match run_mandate_cli(parsed) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {}", clean_term_multiline(&e));
            1
        }
    })
}

fn random_mandate_salt(tag: &str) -> [u8; 16] {
    let os_ent = xcr_crypto::os_random_32();
    let h = domain_hash(tag, &[&os_ent]).0;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&h[..16]);
    salt
}

fn print_mandate_receipt(
    cmd: &str,
    label: &str,
    id_label: &str,
    resp: NodeRpcResponse,
) -> Result<(), String> {
    match resp {
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            amount,
            new_state_root,
            message,
        } => {
            println!("{label:<15}: true ({})", clean_term(&message));
            println!("{id_label:<15}: {contract_id}");
            println!("Amount         : {}", amount.format_symbolic());
            println!("WAL State Root : {new_state_root}");
            Ok(())
        }
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        } => Err(format!("{cmd} refused: {}", clean_term(&message))),
        NodeRpcResponse::Error(e) => Err(format!("{cmd} error: {}", clean_term(&e))),
        other => Err(format!(
            "{cmd} unexpected reply: {}",
            clean_term(&format!("{other:?}"))
        )),
    }
}

fn run_mandate_cli(parsed: MandateCliCommand) -> Result<(), String> {
    let input = if parsed.password_stdin {
        PassphraseInput::from_stdin().map_err(|e| e.to_string())?
    } else {
        PassphraseInput::Terminal
    };

    let open_checked_wallet =
        |require_fresh_mainnet_seed: bool| -> Result<xcr_cli::WalletFile, String> {
            let wallet = input
                .wallet(parsed.wallet_path.clone())
                .map_err(|e| e.to_string())?;
            if require_fresh_mainnet_seed
                && xcr_cli::cli_network() == xcr_consensus::NetworkProfile::Mainnet
                && parsed.wallet_path.exists()
                && let Ok(chk) = xcr_cli::cli_check_seed(&wallet)
                && (!chk.current || chk.file_leaks_seed)
            {
                return Err(format!(
                    "{} was created by an earlier build whose seed or salt may be unsafe on Mainnet; migrate first with `xcr-cli move-wallet --wallet {} --new-wallet <NEW_PATH>`",
                    parsed.wallet_path.display(),
                    parsed.wallet_path.display()
                ));
            }
            Ok(wallet)
        };

    match parsed.action {
        MandateCliAction::Create {
            payee,
            max_amount_per_period,
            period_secs,
            expires_unix,
            undo_window_secs,
        } => {
            let wallet = open_checked_wallet(true)?;
            let salt = random_mandate_salt("XCR.CLI.MANDATE_CREATE.V1");
            let resp = cli_create_recurring_mandate(
                &wallet,
                &payee,
                max_amount_per_period,
                period_secs,
                expires_unix,
                undo_window_secs,
                salt,
                parsed.node_addr,
            )
            .map_err(|e| format!("mandate-create failed: {e}"))?;
            print_mandate_receipt("mandate-create", "Mandate Create", "Mandate ID", resp)
        }
        MandateCliAction::Pull {
            mandate_id_hex,
            amount,
        } => {
            let wallet = open_checked_wallet(true)?;
            let salt = random_mandate_salt("XCR.CLI.MANDATE_PULL.V1");
            let resp = cli_pull_recurring_mandate(
                &wallet,
                &mandate_id_hex,
                amount,
                salt,
                parsed.node_addr,
            )
            .map_err(|e| format!("mandate-pull failed: {e}"))?;
            print_mandate_receipt("mandate-pull", "Mandate Pull", "Pull ID", resp)
        }
        MandateCliAction::Undo { mandate_id_hex } => {
            let wallet = open_checked_wallet(true)?;
            let salt = random_mandate_salt("XCR.CLI.MANDATE_UNDO.V1");
            let resp =
                cli_undo_recurring_mandate_pull(&wallet, &mandate_id_hex, salt, parsed.node_addr)
                    .map_err(|e| format!("mandate-undo failed: {e}"))?;
            print_mandate_receipt("mandate-undo", "Mandate Undo", "Tx ID", resp)
        }
        MandateCliAction::Cancel { mandate_id_hex } => {
            let wallet = open_checked_wallet(true)?;
            let salt = random_mandate_salt("XCR.CLI.MANDATE_CANCEL.V1");
            let resp =
                cli_cancel_recurring_mandate(&wallet, &mandate_id_hex, salt, parsed.node_addr)
                    .map_err(|e| format!("mandate-cancel failed: {e}"))?;
            print_mandate_receipt("mandate-cancel", "Mandate Cancel", "Tx ID", resp)
        }
        MandateCliAction::List { address_or_handle } => {
            let target = match address_or_handle {
                Some(t) => t,
                None => {
                    let wallet = open_checked_wallet(false)?;
                    let (addr, _) = xcr_cli::cli_export_account_identity(&wallet)
                        .map_err(|e| format!("mandate-list failed to read wallet Account: {e}"))?;
                    format_payable_address(&addr)
                }
            };
            let resp = cli_list_recurring_mandates(&target, parsed.node_addr)
                .map_err(|e| format!("mandate-list failed: {e}"))?;
            match resp {
                NodeRpcResponse::RecurringMandateList { now_unix, mandates } => {
                    println!(
                        "Recurring Mandates ({} found, node_unix={now_unix}):",
                        mandates.len()
                    );
                    for (
                        mandate_id,
                        payer,
                        payee,
                        max_per_period,
                        period_secs,
                        expires_unix,
                        undo_window_secs,
                        deposit_bond,
                        last_pulled_period,
                        escrowed_pull,
                        closed,
                    ) in mandates
                    {
                        let status = if closed {
                            "CLOSED"
                        } else if now_unix > expires_unix {
                            "EXPIRED"
                        } else {
                            "ACTIVE"
                        };
                        let last_period = last_pulled_period
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| String::from("none"));
                        let escrow_note = match escrowed_pull {
                            Some((pull_id, amt, pulled_at)) => format!(
                                " | escrow={} (pull={pull_id}, pulled_at={pulled_at})",
                                amt.format_symbolic()
                            ),
                            None => String::new(),
                        };
                        println!(
                            "  [{status}] id={mandate_id} | payer={payer} -> payee={payee} | max={} / {period_secs}s | undo={undo_window_secs}s | expires={expires_unix} | bond={} | last_period={last_period}{escrow_note}",
                            max_per_period.format_symbolic(),
                            deposit_bond.format_symbolic(),
                        );
                    }
                    Ok(())
                }
                NodeRpcResponse::Error(e) => Err(format!("mandate-list error: {e}")),
                other => Err(format!("mandate-list unexpected reply: {other:?}")),
            }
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
    fn mandate_create_parses_defaults_and_custom_undo_window() {
        let def = MandateCliCommand::parse(&vec_args(&[
            "mandate-create",
            "@merchant.xcr",
            "15.50",
            "2592000",
            "1950000000",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(
            def.action,
            MandateCliAction::Create {
                payee: "@merchant.xcr".to_owned(),
                max_amount_per_period: parse_decimal_xcr("15.50").unwrap(),
                period_secs: 2_592_000,
                expires_unix: 1_950_000_000,
                undo_window_secs: DEFAULT_MANDATE_UNDO_WINDOW_SECS,
            }
        );

        let custom = MandateCliCommand::parse(&vec_args(&[
            "mandate-create",
            "@merchant.xcr",
            "25",
            "86400",
            "1950000000",
            "--undo-secs",
            "3600",
            "--node",
            "127.0.0.1:9499",
            "--wallet",
            "./custom.wallet",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(custom.node_addr, "127.0.0.1:9499".parse().unwrap());
        assert_eq!(custom.wallet_path, PathBuf::from("./custom.wallet"));
        assert_eq!(
            custom.action,
            MandateCliAction::Create {
                payee: "@merchant.xcr".to_owned(),
                max_amount_per_period: Amount::from_credits(25).unwrap(),
                period_secs: 86_400,
                expires_unix: 1_950_000_000,
                undo_window_secs: 3_600,
            }
        );
    }

    #[test]
    fn mandate_pull_undo_cancel_and_list_parse_cleanly_including_zero_amount_settle() {
        let mid = "aa".repeat(32);

        // `amount_xcr` == 0 is explicitly valid to settle a matured escrowed pull.
        let settle = MandateCliCommand::parse(&vec_args(&["mandate-pull", &mid, "0"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            settle.action,
            MandateCliAction::Pull {
                mandate_id_hex: mid.clone(),
                amount: Amount::ZERO,
            }
        );

        let pull = MandateCliCommand::parse(&vec_args(&["mandate-pull", &mid, "9.99"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            pull.action,
            MandateCliAction::Pull {
                mandate_id_hex: mid.clone(),
                amount: parse_decimal_xcr("9.99").unwrap(),
            }
        );

        let undo = MandateCliCommand::parse(&vec_args(&["mandate-undo", &mid]))
            .unwrap()
            .unwrap();
        assert_eq!(
            undo.action,
            MandateCliAction::Undo {
                mandate_id_hex: mid.clone()
            }
        );

        let cancel = MandateCliCommand::parse(&vec_args(&["mandate-cancel", &mid]))
            .unwrap()
            .unwrap();
        assert_eq!(
            cancel.action,
            MandateCliAction::Cancel {
                mandate_id_hex: mid
            }
        );

        let list_self = MandateCliCommand::parse(&vec_args(&["mandate-list"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            list_self.action,
            MandateCliAction::List {
                address_or_handle: None
            }
        );

        let list_target = MandateCliCommand::parse(&vec_args(&["mandate-list", "@alice.xcr"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            list_target.action,
            MandateCliAction::List {
                address_or_handle: Some("@alice.xcr".to_owned())
            }
        );
    }

    #[test]
    fn mandate_cli_rejects_invalid_bounds_and_passes_through_unrelated_commands() {
        assert_eq!(
            MandateCliCommand::parse(&vec_args(&["status"])).unwrap(),
            None
        );
        // Zero cap on mandate-create is rejected:
        assert!(
            MandateCliCommand::parse(&vec_args(&[
                "mandate-create",
                "@m.xcr",
                "0",
                "86400",
                "1950000000"
            ]))
            .is_err()
        );
        // Period < 60s is rejected:
        assert!(
            MandateCliCommand::parse(&vec_args(&[
                "mandate-create",
                "@m.xcr",
                "5",
                "30",
                "1950000000"
            ]))
            .is_err()
        );
        // Undo window > 7 days is rejected:
        assert!(
            MandateCliCommand::parse(&vec_args(&[
                "mandate-create",
                "@m.xcr",
                "5",
                "86400",
                "1950000000",
                "--undo-secs",
                "999999"
            ]))
            .is_err()
        );
        // Non-64-hex mandate_id is rejected:
        assert!(MandateCliCommand::parse(&vec_args(&["mandate-undo", "1234"])).is_err());
    }
}
