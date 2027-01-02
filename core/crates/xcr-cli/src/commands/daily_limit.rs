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

//! Offline user-configurable daily spending limit commands (`xcr-cli daily-limit`):
//! - `xcr-cli daily-limit [status]`
//! - `xcr-cli daily-limit set --amount <XCR>` / `--unlimited` / `<XCR|unlimited|none>`
//! - `xcr-cli daily-limit cancel`

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::daily_limit::{
    DailyLimitPolicy, cli_cancel_daily_limit, cli_load_daily_limit_policy, cli_set_daily_limit,
    format_cooldown_remaining, format_daily_limit, format_utc_timestamp, parse_daily_limit_spec,
};
use xcr_primitives::Amount;

use crate::passphrase_input::PassphraseInput;
use crate::{clean_term, clean_term_multiline};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DailyLimitSubcommand {
    Status,
    Set { target: Amount },
    Cancel,
    Help,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DailyLimitCliArgs {
    pub action: DailyLimitSubcommand,
    pub wallet_path: PathBuf,
    pub password_stdin: bool,
}

impl DailyLimitCliArgs {
    pub(crate) fn parse(args: &[String]) -> Option<Result<Self, String>> {
        let first = args.first()?.as_str();
        if first != "daily-limit" {
            return None;
        }
        let tail = &args[1..];
        let mut wallet_path = PathBuf::from("./credit.wallet");
        let mut password_stdin = false;
        let mut amount_flag: Option<Amount> = None;
        let mut unlimited_flag = false;
        let mut positionals: Vec<String> = Vec::new();

        let mut i = 0usize;
        while i < tail.len() {
            match tail[i].as_str() {
                "--help" | "-h" | "help" => {
                    return Some(Ok(Self {
                        action: DailyLimitSubcommand::Help,
                        wallet_path,
                        password_stdin,
                    }));
                }
                "--testnet" | "--practice" | "--devnet" | "--mainnet" => {
                    i += 1;
                }
                "--network" | "--node" | "--nodes" => {
                    if i + 1 >= tail.len() {
                        return Some(Err(format!("{} requires a value", tail[i])));
                    }
                    i += 2;
                }
                "--password-stdin" => {
                    password_stdin = true;
                    i += 1;
                }
                "--wallet" => {
                    let Some(val) = tail.get(i + 1) else {
                        return Some(Err("--wallet requires a path".to_owned()));
                    };
                    wallet_path = PathBuf::from(val);
                    i += 2;
                }
                "--unlimited" | "--no-limit" | "--none" => {
                    unlimited_flag = true;
                    i += 1;
                }
                "--amount" => {
                    let Some(val) = tail.get(i + 1) else {
                        return Some(Err("--amount requires a decimal XCR value".to_owned()));
                    };
                    match parse_daily_limit_spec(val) {
                        Ok(amt) => amount_flag = Some(amt),
                        Err(e) => return Some(Err(e.to_string())),
                    }
                    i += 2;
                }
                other if other.starts_with("--") => {
                    return Some(Err(format!("unknown daily-limit option `{other}`")));
                }
                pos => {
                    positionals.push(pos.to_owned());
                    i += 1;
                }
            }
        }

        if unlimited_flag && amount_flag.is_some() {
            return Some(Err(
                "choose either --unlimited or --amount <XCR>, not both".to_owned()
            ));
        }

        let action = match positionals.first().map(String::as_str) {
            None => {
                if unlimited_flag {
                    DailyLimitSubcommand::Set {
                        target: Amount::MAX,
                    }
                } else if let Some(amt) = amount_flag {
                    DailyLimitSubcommand::Set { target: amt }
                } else {
                    DailyLimitSubcommand::Status
                }
            }
            Some("status" | "show") => {
                if positionals.len() > 1 || unlimited_flag || amount_flag.is_some() {
                    return Some(Err(
                        "`daily-limit status` takes no amount or extra positional arguments"
                            .to_owned(),
                    ));
                }
                DailyLimitSubcommand::Status
            }
            Some("cancel" | "keep") => {
                if positionals.len() > 1 || unlimited_flag || amount_flag.is_some() {
                    return Some(Err(
                        "`daily-limit cancel` takes no amount or extra positional arguments"
                            .to_owned(),
                    ));
                }
                DailyLimitSubcommand::Cancel
            }
            Some("set") => {
                if positionals.len() > 2 {
                    return Some(Err(
                        "usage: xcr-cli daily-limit set <--amount <XCR> | --unlimited | <XCR|unlimited|none>>"
                            .to_owned(),
                    ));
                }
                if let Some(pos_spec) = positionals.get(1) {
                    if unlimited_flag || amount_flag.is_some() {
                        return Some(Err(
                            "specify the new daily limit either positionally or with --amount/--unlimited, not both"
                                .to_owned(),
                        ));
                    }
                    match parse_daily_limit_spec(pos_spec) {
                        Ok(amt) => DailyLimitSubcommand::Set { target: amt },
                        Err(e) => return Some(Err(e.to_string())),
                    }
                } else if unlimited_flag {
                    DailyLimitSubcommand::Set {
                        target: Amount::MAX,
                    }
                } else if let Some(amt) = amount_flag {
                    DailyLimitSubcommand::Set { target: amt }
                } else {
                    return Some(Err(
                        "daily-limit set requires `--amount <XCR>`, `--unlimited`, or `<XCR|unlimited|none>`"
                            .to_owned(),
                    ));
                }
            }
            Some(other) => {
                if positionals.len() == 1 && !unlimited_flag && amount_flag.is_none() {
                    if let Ok(amt) = parse_daily_limit_spec(other) {
                        DailyLimitSubcommand::Set { target: amt }
                    } else {
                        return Some(Err(format!(
                            "unknown daily-limit subcommand `{other}`; expected `status`, `set <XCR|unlimited>`, or `cancel`"
                        )));
                    }
                } else {
                    return Some(Err(format!(
                        "unknown daily-limit subcommand `{other}`; expected `status`, `set <XCR|unlimited>`, or `cancel`"
                    )));
                }
            }
        };

        Some(Ok(Self {
            action,
            wallet_path,
            password_stdin,
        }))
    }
}

pub(crate) fn format_daily_limit_status_lines(
    policy: &DailyLimitPolicy,
    wallet_path: &Path,
    now_unix: u64,
) -> Vec<String> {
    let mut lines = vec![
        format!("Wallet             : {}", wallet_path.display()),
        format!(
            "Active Daily Limit : {}",
            format_daily_limit(policy.active_limit)
        ),
    ];
    if let Some(p) = policy.pending {
        let rem = p.activates_at_unix.saturating_sub(now_unix);
        lines.push(format!(
            "Pending Increase   : {} (in {}, activates at {})",
            format_daily_limit(p.target_limit),
            format_cooldown_remaining(rem),
            format_utc_timestamp(p.activates_at_unix),
        ));
        lines.push(format!(
            "Tip                : run `xcr-cli daily-limit cancel --wallet {}` if this increase was not authorized.",
            wallet_path.display()
        ));
    } else {
        lines.push("Pending Increase   : none".to_owned());
    }
    lines
}

fn print_daily_limit_help() {
    println!(
        "Usage:\n  \
         xcr-cli daily-limit [status] [--wallet <PATH>]\n  \
         xcr-cli daily-limit set <--amount <XCR> | --unlimited | <XCR|unlimited|none>> [--wallet <PATH>]\n  \
         xcr-cli daily-limit cancel [--wallet <PATH>]\n\n\
         Default daily spending limit is 250 XCR / day.\n\
         - Lowering your daily limit takes effect immediately.\n\
         - Raising your daily limit (or setting Unlimited) waits a 24-hour cooling-down period.\n\
         - Large public Pocket transfers automatically route via your 24-hour Safety Vault."
    );
}

pub(crate) fn main_command(args: &[String]) -> Option<i32> {
    let parsed = match DailyLimitCliArgs::parse(args)? {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("error: {}", clean_term_multiline(&msg));
            return Some(2);
        }
    };
    if parsed.action == DailyLimitSubcommand::Help {
        print_daily_limit_help();
        return Some(0);
    }

    let passphrases = if parsed.password_stdin {
        match PassphraseInput::from_stdin() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: {}", clean_term(&e.to_string()));
                return Some(1);
            }
        }
    } else {
        PassphraseInput::Terminal
    };
    let wallet = match passphrases.wallet(parsed.wallet_path.clone()) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("error: {}", clean_term(&e.to_string()));
            return Some(1);
        }
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    match parsed.action {
        DailyLimitSubcommand::Status => match cli_load_daily_limit_policy(&wallet, now_unix) {
            Ok(policy) => {
                for line in format_daily_limit_status_lines(&policy, wallet.path(), now_unix) {
                    println!("{}", clean_term(&line));
                }
                Some(0)
            }
            Err(e) => {
                eprintln!(
                    "error: daily-limit status failed: {}",
                    clean_term(&e.to_string())
                );
                Some(1)
            }
        },
        DailyLimitSubcommand::Set { target } => {
            match cli_set_daily_limit(&wallet, target, now_unix) {
                Ok(policy) => {
                    if let Some(p) = policy.pending {
                        println!(
                            "24-hour cooling-down period started: active daily limit remains {} until {}.",
                            clean_term(&format_daily_limit(policy.active_limit)),
                            clean_term(&format_utc_timestamp(p.activates_at_unix)),
                        );
                    } else {
                        println!(
                            "Daily spending limit updated immediately to {}.",
                            clean_term(&format_daily_limit(policy.active_limit)),
                        );
                    }
                    for line in format_daily_limit_status_lines(&policy, wallet.path(), now_unix) {
                        println!("{}", clean_term(&line));
                    }
                    Some(0)
                }
                Err(e) => {
                    eprintln!(
                        "error: daily-limit set failed: {}",
                        clean_term(&e.to_string())
                    );
                    Some(1)
                }
            }
        }
        DailyLimitSubcommand::Cancel => match cli_cancel_daily_limit(&wallet, now_unix) {
            Ok((policy, cancelled)) => {
                if cancelled {
                    println!("Cancelled pending daily spending limit increase.");
                } else {
                    println!("No pending daily spending limit increase was active.");
                }
                for line in format_daily_limit_status_lines(&policy, wallet.path(), now_unix) {
                    println!("{}", clean_term(&line));
                }
                Some(0)
            }
            Err(e) => {
                eprintln!(
                    "error: daily-limit cancel failed: {}",
                    clean_term(&e.to_string())
                );
                Some(1)
            }
        },
        DailyLimitSubcommand::Help => Some(0),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use xcr_cli::daily_limit::PendingDailyLimit;
    use xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn daily_limit_cli_parser_handles_status_set_and_cancel_variants() {
        assert_eq!(DailyLimitCliArgs::parse(&vec_args(&["status"])), None);

        let st_default = DailyLimitCliArgs::parse(&vec_args(&["daily-limit"]))
            .unwrap()
            .unwrap();
        assert_eq!(st_default.action, DailyLimitSubcommand::Status);

        let st_explicit = DailyLimitCliArgs::parse(&vec_args(&[
            "daily-limit",
            "status",
            "--wallet",
            "my.wallet",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(st_explicit.action, DailyLimitSubcommand::Status);
        assert_eq!(st_explicit.wallet_path, PathBuf::from("my.wallet"));

        let set_amt =
            DailyLimitCliArgs::parse(&vec_args(&["daily-limit", "set", "--amount", "50"]))
                .unwrap()
                .unwrap();
        assert_eq!(
            set_amt.action,
            DailyLimitSubcommand::Set {
                target: Amount::from_credits(50).unwrap()
            }
        );

        let set_unlim_flag =
            DailyLimitCliArgs::parse(&vec_args(&["daily-limit", "set", "--unlimited"]))
                .unwrap()
                .unwrap();
        assert_eq!(
            set_unlim_flag.action,
            DailyLimitSubcommand::Set {
                target: Amount::MAX
            }
        );

        let set_pos_unlim =
            DailyLimitCliArgs::parse(&vec_args(&["daily-limit", "set", "unlimited"]))
                .unwrap()
                .unwrap();
        assert_eq!(
            set_pos_unlim.action,
            DailyLimitSubcommand::Set {
                target: Amount::MAX
            }
        );

        let set_pos_none = DailyLimitCliArgs::parse(&vec_args(&["daily-limit", "set", "none"]))
            .unwrap()
            .unwrap();
        assert_eq!(
            set_pos_none.action,
            DailyLimitSubcommand::Set {
                target: Amount::MAX
            }
        );

        let cancel = DailyLimitCliArgs::parse(&vec_args(&["daily-limit", "cancel"]))
            .unwrap()
            .unwrap();
        assert_eq!(cancel.action, DailyLimitSubcommand::Cancel);

        // Conflicting flags reject cleanly.
        assert!(
            DailyLimitCliArgs::parse(&vec_args(&[
                "daily-limit",
                "set",
                "--unlimited",
                "--amount",
                "500"
            ]))
            .unwrap()
            .is_err()
        );
    }

    #[test]
    fn status_lines_include_active_limit_pending_countdown_utc_and_cancel_tip() {
        let now = 1_798_761_600u64;
        let policy = DailyLimitPolicy {
            active_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
            pending: Some(PendingDailyLimit {
                target_limit: Amount::MAX,
                activates_at_unix: now + 86_400,
            }),
        };
        let joined =
            format_daily_limit_status_lines(&policy, Path::new("credit.wallet"), now).join("\n");
        assert!(joined.contains("250."), "{joined}");
        assert!(joined.contains("Unlimited (no daily cap)"), "{joined}");
        assert!(joined.contains("24h 00m 00s"), "{joined}");
        assert!(joined.contains("2027-01-02 00:00:00 UTC"), "{joined}");
        assert!(joined.contains("daily-limit cancel"), "{joined}");
    }
}
