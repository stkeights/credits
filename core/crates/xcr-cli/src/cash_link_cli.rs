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

//! `xcr-cli` commands for PIN cash links: money sent as a link in a chat message, to someone
//! who may have no wallet yet. They read their own options, so `main` only hands them the
//! arguments.
//!
//! ```text
//! xcr-cli cash-link-create    --amount X [--pin PIN | --pin-file FILE] [--expires-in 7d]
//!                             [--host HOST] [--rounds N]
//! xcr-cli cash-link-show      --link LINK [--pin PIN | --pin-file FILE]
//! xcr-cli cash-link-claim     --link LINK [--pin PIN | --pin-file FILE]
//! xcr-cli cash-link-list
//! xcr-cli cash-link-take-back [--claim-id ID]
//! ```
//!
//! Every command also takes `--node IP:PORT` or `--testnet`, `--wallet PATH` and
//! `--password-stdin` (otherwise an encrypted wallet's passphrase is asked for without echo).
//! `LINK` is either form of a link (`https://…/claim#k=…` or `xcrcash1_…`) or a file holding
//! one. A PIN given with `--pin` ends up in the shell's history; `--pin-file` avoids that.
//!
//! What a PIN protects against, and what it does not, is in `xcr_sdk::cash_links`: a 4-digit
//! PIN stops preview bots and casual interception, not someone who has the link and tries all
//! 10,000.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::cash_links::{
    CASH_LINK_BOOK_EXT, CashLinkState, CashLinkTerms, cash_link_claim_with_seed,
    cash_link_create_with_seed, cash_link_needs_take_back, cash_link_state,
    cash_link_take_back_with_seed, read_cash_link,
};
use xcr_cli::community::{
    CommunityBook, HeldPaymentView, HeldStatus, held_payment_status, parse_id,
};
use xcr_cli::{WalletFile, cli_sidecar_path_for_role};

use crate::passphrase_input::{PassphraseInput, ZeroizingBytes, ZeroizingString};
use crate::session::UnlockedWalletHandle;
use crate::{clean_term, clean_term_multiline};
use xcr_primitives::{Amount, MIN_BASE_FEE_BITS};
use xcr_sdk::{
    CASH_LINK_DEFAULT_EXPIRY_SECS, CASH_LINK_DEFAULT_HOST, CASH_LINK_DEFAULT_KDF_ROUNDS,
    format_utc_minute, parse_decimal_xcr,
};

const COMMANDS: [&str; 5] = [
    "cash-link-create",
    "cash-link-show",
    "cash-link-claim",
    "cash-link-list",
    "cash-link-take-back",
];

/// Runs one of this file's commands and returns the exit code, or `None` for other commands.
pub fn main_command(args: &[String]) -> Option<i32> {
    let cmd = args.first()?.as_str();
    if !COMMANDS.contains(&cmd) {
        return None;
    }
    let opts = match Opts::parse(&args[1..]) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {}", clean_term_multiline(&e));
            eprintln!("Commands: {}", COMMANDS.join(", "));
            return Some(2);
        }
    };
    let res = match cmd {
        "cash-link-create" => create(&opts),
        "cash-link-show" => show(&opts),
        "cash-link-claim" => claim(&opts),
        "cash-link-list" => list(&opts),
        "cash-link-take-back" => take_back(&opts),
        _ => unreachable!("listed above"),
    };
    Some(match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {}", clean_term_multiline(&e));
            1
        }
    })
}

#[derive(Debug)]
struct Opts {
    node: SocketAddr,
    node_given: bool,
    wallet: PathBuf,
    /// `wallet`, with how to get its passphrase.
    wallet_file: Option<WalletFile>,
    password_stdin: bool,
    amount: Option<Amount>,
    pin: Option<ZeroizingString>,
    expires_in: u64,
    host: String,
    rounds: u8,
    link: ZeroizingString,
    claim_id: String,
}

impl Opts {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut o = Self {
            node: SocketAddr::from(([127, 0, 0, 1], 9400)),
            node_given: false,
            wallet: PathBuf::from("./credit.wallet"),
            wallet_file: None,
            password_stdin: false,
            amount: None,
            pin: None,
            expires_in: CASH_LINK_DEFAULT_EXPIRY_SECS,
            host: CASH_LINK_DEFAULT_HOST.to_owned(),
            rounds: CASH_LINK_DEFAULT_KDF_ROUNDS,
            link: ZeroizingString::default(),
            claim_id: String::new(),
        };
        let mut i = 0;
        let mut pin_file: Option<String> = None;
        while i < args.len() {
            let flag = args[i].as_str();
            match flag {
                "--testnet" | "--practice" => {
                    i += 1;
                    continue;
                }
                "--network" if i + 1 < args.len() => {
                    i += 2;
                    continue;
                }
                // The network itself is set from the arguments in `main`.
                "--devnet" | "--mainnet" => {
                    i += 1;
                    continue;
                }
                "--password-stdin" => {
                    o.password_stdin = true;
                    i += 1;
                    continue;
                }
                _ => {}
            }
            let v = args
                .get(i + 1)
                .ok_or_else(|| format!("{flag} needs a value"))?
                .clone();
            match flag {
                "--node" => {
                    o.node_given = true;
                    o.node = v.parse().map_err(|e| format!("--node: {e}"))?;
                }
                "--wallet" => o.wallet = PathBuf::from(v),
                "--amount" => {
                    o.amount = Some(parse_decimal_xcr(&v).ok_or("--amount takes XCR, e.g. 4.95")?)
                }
                "--pin" => o.pin = Some(ZeroizingString::new(v)),
                "--pin-file" => pin_file = Some(v),
                "--expires-in" => {
                    o.expires_in = parse_duration(&v)
                        .ok_or("--expires-in takes a time such as 30m, 24h or 7d")?
                }
                "--host" => o.host = v,
                "--rounds" => o.rounds = v.parse().map_err(|_| "--rounds takes a number")?,
                "--link" => o.link = ZeroizingString::new(v),
                "--claim-id" => o.claim_id = v,
                other => return Err(format!("unknown option {other}")),
            }
            i += 2;
        }
        let input = if o.password_stdin {
            PassphraseInput::from_stdin().map_err(|e| e.to_string())?
        } else {
            PassphraseInput::Terminal
        };
        o.wallet_file = Some(input.wallet(o.wallet.clone()).map_err(|e| e.to_string())?);
        if let Some(pf) = pin_file {
            if pf == "-" {
                o.pin = Some(
                    input
                        .resolve_secret_arg("--pin-file", "-")
                        .map_err(|e| e.to_string())?,
                );
            } else {
                let raw = xcr_secrets::read_owner_only_file(Path::new(&pf))
                    .map_err(|e| format!("{pf}: {e}"))?;
                let secret = ZeroizingBytes::from_vec(raw)
                    .into_zeroizing_string()
                    .map_err(|e| format!("{pf}: {e}"))?;
                o.pin = Some(secret.trimmed_owned());
            }
        } else if let Some(ref raw_pin) = o.pin {
            if raw_pin.as_str() == "-" || raw_pin.as_str().starts_with('@') {
                let resolved = input
                    .resolve_secret_arg("--pin", raw_pin.as_str())
                    .map_err(|e| e.to_string())?;
                o.pin = Some(resolved);
            } else if !raw_pin.is_empty() {
                return Err(String::from(
                    "refusing raw inline secret on --pin: command-line arguments are visible in process listings. Pass `--pin -` (stdin), `--pin @<owner-only-file>`, or `--pin-file <owner-only-file>` instead.",
                ));
            }
        }
        if !o.link.is_empty() {
            let raw_link = o.link.as_str().trim();
            if raw_link == "-" || raw_link.starts_with('@') {
                o.link = input
                    .resolve_secret_arg("--link", raw_link)
                    .map_err(|e| e.to_string())?;
            } else if Path::new(raw_link).is_file() {
                let raw = xcr_secrets::read_owner_only_file(Path::new(raw_link))
                    .map_err(|e| format!("{raw_link}: {e}"))?;
                let text = ZeroizingBytes::from_vec(raw)
                    .into_zeroizing_string()
                    .map_err(|e| format!("{raw_link}: {e}"))?;
                o.link = text.trimmed_owned();
            } else {
                return Err(String::from(
                    "refusing raw inline bearer secret on --link: command-line arguments are visible in process listings. Pass `--link -` (stdin), `--link @<owner-only-file>`, or `--link <existing-owner-only-file>` instead.",
                ));
            }
        }
        Ok(o)
    }

    fn resolved_node(&self) -> SocketAddr {
        crate::session::resolve_node_addr_for_network(
            xcr_cli::cli_network(),
            &self.wallet,
            self.node_given.then_some(self.node),
            &[],
        )
    }

    fn unlock(&self) -> Result<UnlockedWalletHandle, String> {
        let wallet = self
            .wallet_file
            .as_ref()
            .ok_or_else(|| "no wallet".to_owned())?;
        crate::session::unlock_checked_wallet(wallet)
    }

    /// Role-isolated `<wallet>.cashlinks` path (`HI-30`): routes `SlotRole::Decoy` into scratch
    /// storage so duress sessions never touch or corrupt primary cash links.
    fn book_path_for_role(&self, seed: &[u8; 32], role: xcr_sdk::SlotRole) -> PathBuf {
        cli_sidecar_path_for_role(&self.wallet, seed, role, CASH_LINK_BOOK_EXT)
    }

    /// The bearer cash link resolved from `-` (stdin), `@<owner-only-file>`, or an existing
    /// owner-only file path (`RB2-M1`, `MD-19`).
    fn link(&self) -> Result<xcr_sdk::CashLink, String> {
        let v = self.link.trim();
        if v.is_empty() {
            return Err(
                "--link - | @<owner-only-file> | <existing-owner-only-file> is required".into(),
            );
        }
        read_cash_link(v).map_err(|e| e.to_string())
    }
}

/// `45s`, `30m`, `24h`, `7d`, or a bare number of seconds. Zero is refused.
fn parse_duration(v: &str) -> Option<u64> {
    let v = v.trim();
    let (digits, unit) = match v.char_indices().last()? {
        (at, 's') => (&v[..at], 1),
        (at, 'm') => (&v[..at], 60),
        (at, 'h') => (&v[..at], 3_600),
        (at, 'd') => (&v[..at], 86_400),
        _ => (v, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits
        .parse::<u64>()
        .ok()?
        .checked_mul(unit)
        .filter(|s| *s > 0)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn fee() -> Amount {
    Amount::from_bits(MIN_BASE_FEE_BITS)
}

fn create(o: &Opts) -> Result<(), String> {
    let gift = o
        .amount
        .ok_or("--amount X (what the person who claims the link receives) is required")?;
    let unlocked = o.unlock()?;
    let seed = unlocked.network_seed();
    let expiry_unix = now()
        .checked_add(o.expires_in)
        .ok_or("--expires-in is too long")?;
    let node = o.resolved_node();
    let made = cash_link_create_with_seed(
        seed,
        gift,
        CashLinkTerms {
            pin: o.pin.as_deref(),
            expiry_unix,
            host: &o.host,
            kdf_rounds: o.rounds,
        },
        node,
    )
    .map_err(|e| e.to_string())?;
    CommunityBook::remember_held(
        &o.book_path_for_role(seed, unlocked.role()),
        seed,
        &made.record,
    );
    println!("Link        : {}", made.url);
    println!("As text     : {}", made.text);
    println!("They receive: {}", made.gift.format_display());
    println!(
        "You paid    : {} (the amount, their fee to move it to their wallet, and this payment's fee)",
        made.total_cost.format_display()
    );
    println!("Expires     : {}", format_utc_minute(expiry_unix));
    println!("Claim ID    : {}", made.record.claim_id);
    if made.link.pin_required {
        println!(
            "PIN         : tell them the PIN another way (a call, in person), never in the same chat as the link."
        );
        println!(
            "              A short PIN stops preview bots and passers-by. It does not stop someone who has the link and tries every PIN: for larger amounts use a long passphrase."
        );
    } else {
        println!(
            "PIN         : none. Anyone who gets this link can take the money: add --pin to protect it."
        );
    }
    println!(
        "Unclaimed   : it comes back to this wallet by itself when it expires (id {})",
        made.record.claim_id
    );
    Ok(())
}

fn show(o: &Opts) -> Result<(), String> {
    let link = o.link()?;
    println!(
        "From        : {} (as the link says)",
        link.sender.short_hex()
    );
    match link.net_amount(fee()) {
        Some(net) => println!("You receive : {} (as the link says)", net.format_display()),
        None => println!("You receive : nothing (the link names less than the network fee)"),
    }
    println!(
        "Expires     : {} (as the link says){}",
        format_utc_minute(link.expiry_unix),
        if now() >= link.expiry_unix {
            "; passed: it returns to the sender at the next seal"
        } else {
            ""
        }
    );
    println!(
        "PIN         : {}",
        if link.pin_required {
            "needed"
        } else {
            "not needed"
        }
    );
    println!("Claim ID    : {}", link.claim_id);
    // With a PIN (or a link that has none) the claim itself can be looked up too.
    let pin = match (link.pin_required, o.pin.as_deref()) {
        (true, None) => None,
        (_, pin) => Some(pin),
    };
    let state = cash_link_state(&link, pin, o.resolved_node()).map_err(|e| e.to_string())?;
    let note = match (state, pin) {
        (CashLinkState::Funded, None) => " (whether it was claimed shows only with the PIN)",
        (CashLinkState::Funded, Some(_)) if link.pin_required => {
            " (not claimed with this PIN; a wrong PIN looks the same)"
        }
        (CashLinkState::Funded, Some(_)) => " (not claimed yet)",
        _ => "",
    };
    println!("On chain    : {}{note}", state.label());
    Ok(())
}

fn claim(o: &Opts) -> Result<(), String> {
    let link = o.link()?;
    let unlocked = o.unlock()?;
    let got = cash_link_claim_with_seed(
        unlocked.network_seed(),
        &link,
        o.pin.as_deref(),
        o.resolved_node(),
    )
    .map_err(|e| e.to_string())?;
    println!("Received    : {}", got.amount.format_display());
    println!("Into        : {}", got.destination.short_hex());
    println!("Sweep ID    : {}", got.sweep_id);
    Ok(())
}

/// The cash links this wallet made, newest first, with where each stands.
fn views(o: &Opts, unlocked: &UnlockedWalletHandle) -> Vec<HeldPaymentView> {
    let seed = unlocked.network_seed();
    let me = unlocked.account_address(&o.wallet);
    let node = o.resolved_node();
    let mut views: Vec<_> = CommunityBook::load(&o.book_path_for_role(seed, unlocked.role()), seed)
        .held
        .into_iter()
        .map(|record| HeldPaymentView {
            status: held_payment_status(&record, &me, node),
            record,
        })
        .collect();
    views.reverse();
    views
}

fn list(o: &Opts) -> Result<(), String> {
    let unlocked = o.unlock()?;
    let views = views(o, &unlocked);
    if views.is_empty() {
        println!("This wallet has made no cash links.");
    }
    for v in &views {
        let note = if cash_link_needs_take_back(v, now()) {
            " (expired: it comes back by itself within about a minute)".to_owned()
        } else if v.status == HeldStatus::Waiting {
            format!(" until {}", format_utc_minute(v.record.expiry_unix))
        } else {
            String::new()
        };
        println!(
            "{}  {}  {}{note}",
            v.record.claim_id,
            v.record.amount.format_display(),
            v.status.label()
        );
    }
    Ok(())
}

fn take_back(o: &Opts) -> Result<(), String> {
    let unlocked = o.unlock()?;
    let seed = unlocked.network_seed();
    let node = o.resolved_node();
    if !o.claim_id.trim().is_empty() {
        let id = parse_id(&o.claim_id, "--claim-id").map_err(|e| e.to_string())?;
        let amount = cash_link_take_back_with_seed(seed, &id, node)?;
        println!("Taken back  : {}", amount.format_display());
        return Ok(());
    }
    // No id: every link of this wallet's that expired unclaimed.
    let due: Vec<_> = views(o, &unlocked)
        .into_iter()
        .filter(|v| cash_link_needs_take_back(v, now()))
        .collect();
    if due.is_empty() {
        println!(
            "Nothing to take back. An unclaimed cash link comes back by itself when it expires."
        );
        return Ok(());
    }
    let mut failed = 0;
    for v in &due {
        match cash_link_take_back_with_seed(seed, &v.record.claim_id, node) {
            Ok(amount) => println!(
                "Taken back  : {}  ({})",
                amount.format_display(),
                v.record.claim_id
            ),
            Err(why) => {
                failed += 1;
                eprintln!("{}: {}", v.record.claim_id, clean_term(&why));
            }
        }
    }
    if failed > 0 {
        return Err(format!("{failed} cash link(s) could not be taken back"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("7d"), Some(604_800));
        assert_eq!(parse_duration("24h"), Some(86_400));
        assert_eq!(parse_duration("30m"), Some(1_800));
        assert_eq!(parse_duration("45s"), Some(45));
        assert_eq!(parse_duration(" 90 "), Some(90));
        for bad in [
            "",
            "d",
            "0",
            "0d",
            "-1d",
            "1.5h",
            "7 d",
            "1w",
            "99999999999999999999d",
        ] {
            assert_eq!(parse_duration(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn options_and_defaults() {
        // MD-19: Raw inline `--pin <literal>` on argv MUST fail closed!
        let err = Opts::parse(&args(&["--amount", "2.5", "--pin", "4821"])).unwrap_err();
        assert!(err.contains("--pin"), "unexpected error: {err}");

        // RB2-M1 / MD-19: Raw inline bearer-secret `--link <literal>` on argv MUST fail closed!
        for raw_link in [
            "xcrcash1_deadbeef",
            "https://xcr-credits.com/claim#k=secret_token",
            "@",
        ] {
            let err = Opts::parse(&args(&["--link", raw_link])).unwrap_err();
            assert!(
                err.contains("--link"),
                "expected --link rejection for {raw_link}, got: {err}"
            );
        }

        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_cashlink_pin_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let pin_path = dir.join("cashlink.pin");
        xcr_secrets::write_owner_only_file(&pin_path, b"4821\n").unwrap();
        let at_pin = format!("@{}", pin_path.display());

        // RB2-M1: `--link @<owner-only-file>` and `--link <existing-owner-only-file>` both succeed!
        let link_path = dir.join("cashlink.txt");
        xcr_secrets::write_owner_only_file(&link_path, b"xcrcash1_from_owner_only_file\n").unwrap();
        let at_link = format!("@{}", link_path.display());
        let o_at_link = Opts::parse(&args(&["--link", &at_link])).unwrap();
        assert_eq!(o_at_link.link.as_str(), "xcrcash1_from_owner_only_file");
        let o_file_link = Opts::parse(&args(&["--link", link_path.to_str().unwrap()])).unwrap();
        assert_eq!(o_file_link.link.as_str(), "xcrcash1_from_owner_only_file");

        let o = Opts::parse(&args(&["--amount", "2.5", "--pin", &at_pin])).unwrap();
        assert_eq!(o.amount, parse_decimal_xcr("2.5"));
        assert_eq!(o.pin.as_deref(), Some("4821"));
        assert_eq!(o.expires_in, 7 * 86_400);
        assert_eq!(o.host, "xcr-credits.com");
        assert_eq!(o.rounds, CASH_LINK_DEFAULT_KDF_ROUNDS);

        let o_pf = Opts::parse(&args(&[
            "--amount",
            "2.5",
            "--pin-file",
            pin_path.to_str().unwrap(),
        ]))
        .unwrap();
        assert_eq!(o_pf.pin.as_deref(), Some("4821"));

        // HI-30: Decoy `.cashlinks` book path MUST be isolated from primary.
        let primary_book = o.book_path_for_role(&[0x41u8; 32], xcr_sdk::SlotRole::Guarded);
        let decoy_book = o.book_path_for_role(&[0x42u8; 32], xcr_sdk::SlotRole::Decoy);
        assert_ne!(primary_book, decoy_book);
        if let Some(p) = decoy_book.parent() {
            let _ = std::fs::remove_dir_all(p);
        }
        let _ = std::fs::remove_dir_all(&dir);

        let o = Opts::parse(&args(&[
            "--devnet",
            "--node",
            "127.0.0.1:9",
            "--expires-in",
            "2h",
            "--host",
            "pay.example.org",
            "--rounds",
            "4",
        ]))
        .unwrap();
        assert_eq!(o.node.port(), 9);
        assert_eq!((o.expires_in, o.rounds), (7_200, 4));
        assert_eq!(o.host, "pay.example.org");
        assert!(Opts::parse(&args(&["--amount"])).is_err());
        assert!(Opts::parse(&args(&["--amount", "lots"])).is_err());
        assert!(Opts::parse(&args(&["--expires-in", "soon"])).is_err());
        assert!(Opts::parse(&args(&["--frobnicate", "1"])).is_err());
    }

    #[test]
    fn only_this_files_commands_are_taken() {
        assert_eq!(main_command(&args(&["balance"])), None);
        assert_eq!(main_command(&[]), None);
        // A known command with a bad option is answered here, with a usage exit code.
        assert_eq!(
            main_command(&args(&["cash-link-claim", "--nope", "1"])),
            Some(2)
        );
        // No link given: refused before any wallet or node is touched.
        assert_eq!(main_command(&args(&["cash-link-claim"])), Some(1));
        assert_eq!(main_command(&args(&["cash-link-show"])), Some(1));
    }
}
