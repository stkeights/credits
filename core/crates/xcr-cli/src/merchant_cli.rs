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

//! `xcr-cli` commands for proof of reserves, payment receipts with travel-rule details, and
//! private refunds. They read their own options, so `main` only hands them the arguments.
//!
//! ```text
//! xcr-cli reserves-build  --label NAME --liabilities FILE.csv --wallet W [--wallet W2 …]
//!                         [--pad N] [--out REPORT] [--entries-out ENTRIES.csv]
//! xcr-cli reserves-verify --report FILE|http://…
//!                         [--entry CODE|FILE --customer-id ID --balance X]
//! xcr-cli pay-with-receipt --to LINK|ADDRESS [--amount X] [--memo TEXT]
//!                         [--travel-rule FILE] [--return-address]
//! xcr-cli receipt-accept  --receipt CODE|FILE
//! xcr-cli receipts        [--ivms101]
//! xcr-cli refund          --receipt ID --amount X
//! ```
//!
//! Every command also takes `--node IP:PORT` or `--testnet`, `--wallet PATH` and
//! `--password-stdin` (otherwise an encrypted wallet's passphrase is asked for without echo).

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_cli::WalletFile;
use xcr_cli::merchant::{
    PayWithReceipt, ReceiptBook, accept_receipt, accepted_message, build_reserves, check_reserves,
    parse_receipt_id, pay_with_receipt, refund_receipt,
};

use crate::passphrase_input::PassphraseInput;
use crate::session::UnlockedWalletHandle;
use crate::{clean_term, clean_term_multiline};
use xcr_primitives::Amount;
use xcr_sdk::parse_decimal_xcr;
use xcr_sdk::payment_receipts::{TravelRuleData, TravelRuleParty};
use xcr_secrets::write_owner_only_file;

const COMMANDS: [&str; 6] = [
    "reserves-build",
    "reserves-verify",
    "pay-with-receipt",
    "receipt-accept",
    "receipts",
    "refund",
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
        "reserves-build" => reserves_build(&opts),
        "reserves-verify" => reserves_verify(&opts),
        "pay-with-receipt" => pay(&opts),
        "receipt-accept" => receipt_accept(&opts),
        "receipts" => receipts(&opts),
        "refund" => refund(&opts),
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

struct Opts {
    node: SocketAddr,
    node_given: bool,
    wallets: Vec<PathBuf>,
    /// `wallets` (or the default wallet), each with how to get its passphrase.
    wallet_files: Vec<WalletFile>,
    password_stdin: bool,
    label: String,
    liabilities: Option<PathBuf>,
    pad: usize,
    out: Option<PathBuf>,
    entries_out: Option<PathBuf>,
    report: String,
    entry: String,
    customer_id: String,
    expected_balance: Option<Amount>,
    to: String,
    amount: Option<Amount>,
    memo: String,
    travel_rule: Option<PathBuf>,
    return_address: bool,
    receipt: String,
    ivms101: bool,
}

impl Opts {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut o = Self {
            node: SocketAddr::from(([127, 0, 0, 1], 9400)),
            node_given: false,
            wallets: Vec::new(),
            wallet_files: Vec::new(),
            password_stdin: false,
            label: String::new(),
            liabilities: None,
            pad: 0,
            out: None,
            entries_out: None,
            report: String::new(),
            entry: String::new(),
            customer_id: String::new(),
            expected_balance: None,
            to: String::new(),
            amount: None,
            memo: String::new(),
            travel_rule: None,
            return_address: false,
            receipt: String::new(),
            ivms101: false,
        };
        let mut i = 0;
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
                "--return-address" => {
                    o.return_address = true;
                    i += 1;
                    continue;
                }
                "--ivms101" => {
                    o.ivms101 = true;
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
                "--wallet" => o.wallets.push(PathBuf::from(v)),
                "--label" => o.label = v,
                "--liabilities" => o.liabilities = Some(PathBuf::from(v)),
                "--pad" => o.pad = v.parse().map_err(|_| "--pad takes a number")?,
                "--out" => o.out = Some(PathBuf::from(v)),
                "--entries-out" => o.entries_out = Some(PathBuf::from(v)),
                "--report" => o.report = v,
                "--entry" => o.entry = v,
                "--customer-id" => o.customer_id = v,
                "--balance" => {
                    o.expected_balance =
                        Some(parse_decimal_xcr(&v).ok_or("--balance takes XCR, e.g. 12.5")?)
                }
                "--to" => o.to = v,
                "--amount" => {
                    o.amount = Some(parse_decimal_xcr(&v).ok_or("--amount takes XCR, e.g. 4.95")?)
                }
                "--memo" => o.memo = v,
                "--travel-rule" => o.travel_rule = Some(PathBuf::from(v)),
                "--receipt" => o.receipt = v,
                other => return Err(format!("unknown option {other}")),
            }
            i += 2;
        }
        // The first wallet takes the first `--password-stdin` line; any others the next lines.
        let input = if o.password_stdin {
            PassphraseInput::from_stdin().map_err(|e| e.to_string())?
        } else {
            PassphraseInput::Terminal
        };
        let mut paths = if o.wallets.is_empty() {
            vec![o.wallet()]
        } else {
            o.wallets.clone()
        }
        .into_iter();
        if let Some(first) = paths.next() {
            o.wallet_files
                .push(input.wallet(first).map_err(|e| e.to_string())?);
        }
        o.wallet_files.extend(paths.map(|p| input.other_wallet(p)));
        Ok(o)
    }

    fn wallet(&self) -> PathBuf {
        self.wallets
            .first()
            .cloned()
            .unwrap_or_else(|| PathBuf::from("./credit.wallet"))
    }

    fn resolved_node(&self) -> SocketAddr {
        crate::session::resolve_node_addr_for_network(
            xcr_cli::cli_network(),
            &self.wallet(),
            self.node_given.then_some(self.node),
            &[],
        )
    }

    fn unlock(&self) -> Result<UnlockedWalletHandle, String> {
        let w = &self.wallet_files[0];
        crate::session::unlock_checked_wallet(w)
    }
}

/// Owns a contiguous slice of raw 32-byte seeds and scrubs every byte on `Drop` even across
/// early errors or stack unwinds (`17 M-01`).
struct ZeroizingSeedVec(Vec<[u8; 32]>);

impl ZeroizingSeedVec {
    fn as_slice(&self) -> &[[u8; 32]] {
        &self.0
    }
}

impl Drop for ZeroizingSeedVec {
    fn drop(&mut self) {
        for seed in &mut self.0 {
            xcr_sdk::wipe_bytes(seed);
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A value given inline, or the contents of the file it names.
fn inline_or_file(v: &str) -> Result<String, String> {
    let p = Path::new(v.trim());
    if !v.trim().is_empty() && p.is_file() {
        fs::read_to_string(p)
            .map(|s| s.trim().to_owned())
            .map_err(|e| format!("couldn't read {}: {e}", p.display()))
    } else {
        Ok(v.trim().to_owned())
    }
}

fn reserves_build(o: &Opts) -> Result<(), String> {
    let path = o
        .liabilities
        .as_ref()
        .ok_or("--liabilities FILE.csv (one `customer id,balance` per line) is required")?;
    if o.label.trim().is_empty() {
        return Err("--label NAME (your exchange or shop's name) is required".into());
    }
    let csv = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut raw_seeds = ZeroizingSeedVec(Vec::with_capacity(o.wallet_files.len()));
    for w in &o.wallet_files {
        let unlocked = crate::session::unlock_checked_wallet(w)?;
        raw_seeds.0.push(*unlocked.network_seed());
    }
    let built = build_reserves(
        &o.label,
        &csv,
        raw_seeds.as_slice(),
        o.pad,
        now(),
        o.resolved_node(),
    )?;
    drop(raw_seeds);
    let out = o
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from("reserves-report.txt"));
    write_owner_only_file(&out, built.report.to_text().as_bytes())
        .map_err(|e| format!("{}: {e}", out.display()))?;
    let entries_out = o
        .entries_out
        .clone()
        .unwrap_or_else(|| PathBuf::from("reserves-entries.csv"));
    let mut csv_out = String::from("customer,entry\n");
    for (id, code) in &built.entries {
        csv_out.push_str(&format!("{id},{code}\n"));
    }
    write_owner_only_file(&entries_out, csv_out.as_bytes())
        .map_err(|e| format!("{}: {e}", entries_out.display()))?;
    println!("Report     : {} (publish this)", out.display());
    println!(
        "Entries    : {} (send each customer their own line, privately)",
        entries_out.display()
    );
    println!(
        "Proved     : {} held across {} pocket(s) covers what {} customers are owed ({} entries in the report).",
        built.assets_total.format_display(),
        built.report.assets.len(),
        built.entries.len(),
        built.report.entry_count()
    );
    println!(
        "Kept private: the total owed ({}) and every customer's balance.",
        built.liabilities_total.format_display()
    );
    Ok(())
}

fn reserves_verify(o: &Opts) -> Result<(), String> {
    if o.report.trim().is_empty() {
        return Err("--report FILE or http://… is required".into());
    }
    let entry = inline_or_file(&o.entry)?;
    if !entry.trim().is_empty() && (o.customer_id.trim().is_empty() || o.expected_balance.is_none())
    {
        return Err(
            "--entry also needs --customer-id ID (how the exchange knows you) and --balance X (the least you are owed)"
                .into(),
        );
    }
    let check = check_reserves(
        &o.report,
        &entry,
        &o.customer_id,
        o.expected_balance,
        o.resolved_node(),
    )?;
    println!(
        "Report : {} (made {})",
        clean_term(&check.label),
        xcr_sdk::format_utc_minute(check.as_of_unix)
    );
    let safe_addrs: Vec<String> = check.addresses.iter().map(|a| clean_term(a)).collect();
    println!("Pockets: {}", safe_addrs.join(", "));
    println!(
        "Held   : {} when made, {} now",
        check.asset_total.format_display(),
        check.asset_total_now.format_display()
    );
    println!("Entries: {}", check.entries);
    if let Some(b) = check.your_balance {
        println!("Yours  : {}", b.format_display());
    }
    if check.ok {
        println!("OK: {}", clean_term(&check.message));
        Ok(())
    } else {
        Err(clean_term(&check.message))
    }
}

/// Reads travel-rule details from `section.field = value` lines, for example
/// `originator.primary_name = Citizen`. Sections: `originator`, `beneficiary`; plus
/// `originating_vasp` and `beneficiary_vasp`.
pub fn parse_travel_rule_file(text: &str) -> Result<TravelRuleData, String> {
    let mut t = TravelRuleData::default();
    for (n, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (k, v) = l
            .split_once('=')
            .ok_or_else(|| format!("line {}: expected `key = value`", n + 1))?;
        let (k, v) = (k.trim(), v.trim().to_owned());
        match k {
            "originating_vasp" => t.originating_vasp = v,
            "beneficiary_vasp" => t.beneficiary_vasp = v,
            _ => {
                let (who, field) = k
                    .split_once('.')
                    .ok_or_else(|| format!("line {}: unknown key {k}", n + 1))?;
                let p: &mut TravelRuleParty = match who {
                    "originator" => &mut t.originator,
                    "beneficiary" => &mut t.beneficiary,
                    _ => return Err(format!("line {}: unknown party {who}", n + 1)),
                };
                match field {
                    "legal_person" => p.legal_person = v == "true" || v == "yes" || v == "1",
                    "primary_name" | "family_name" | "legal_name" => p.primary_name = v,
                    "secondary_name" | "given_names" => p.secondary_name = v,
                    "account" => p.account = v,
                    "street" => p.street = v,
                    "town" => p.town = v,
                    "postcode" => p.postcode = v,
                    "country" => p.country = v,
                    "national_id_type" => p.national_id_type = v,
                    "national_id" => p.national_id = v,
                    "date_of_birth" => p.date_of_birth = v,
                    "place_of_birth" => p.place_of_birth = v,
                    "customer_id" => p.customer_id = v,
                    _ => return Err(format!("line {}: unknown field {field}", n + 1)),
                }
            }
        }
    }
    Ok(t)
}

fn pay(o: &Opts) -> Result<(), String> {
    if o.to.trim().is_empty() {
        return Err("--to LINK|ADDRESS is required".into());
    }
    let unlocked = o.unlock()?;
    let seed = unlocked.network_seed();
    let travel_rule = match &o.travel_rule {
        Some(p) => {
            let text = fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            let mut t = parse_travel_rule_file(&text)?;
            if t.originator.account.is_empty() {
                t.originator.account = unlocked.account_address(&o.wallet()).short_hex();
            }
            Some(t)
        }
        None => None,
    };
    let paid = pay_with_receipt(
        seed,
        &PayWithReceipt {
            to: &o.to,
            amount: o.amount.unwrap_or(Amount::ZERO),
            memo: &o.memo,
            travel_rule,
            return_address: o.return_address,
        },
        now(),
        o.resolved_node(),
    )?;
    println!("{}", clean_term(&paid.message));
    println!("Payment: {}", paid.tx_id.to_hex());
    if !paid.posted {
        match &o.out {
            Some(p) => {
                write_owner_only_file(p, paid.receipt_code.as_bytes())
                    .map_err(|e| format!("{}: {e}", p.display()))?;
                println!("Receipt saved to {}.", p.display());
            }
            None => println!("Receipt:\n{}", paid.receipt_code),
        }
    }
    Ok(())
}

/// Role-isolated `<wallet>.receipts` path (`HI-30`): routes `SlotRole::Decoy` into scratch
/// storage so duress sessions never hit AEAD decryption failures on or overwrite primary receipts.
fn book_path_for_role(wallet_path: &Path, seed: &[u8; 32], role: xcr_sdk::SlotRole) -> PathBuf {
    xcr_cli::cli_sidecar_path_for_role(wallet_path, seed, role, "receipts")
}

fn receipt_accept(o: &Opts) -> Result<(), String> {
    let code = inline_or_file(&o.receipt)?;
    if code.is_empty() {
        return Err("--receipt CODE|FILE is required".into());
    }
    let unlocked = o.unlock()?;
    let path = book_path_for_role(&o.wallet(), unlocked.network_seed(), unlocked.role());
    let row = accept_receipt(
        unlocked.network_seed(),
        &code,
        &path,
        now(),
        o.resolved_node(),
    )?;
    println!("{}", clean_term(&accepted_message(&row)));
    println!("Receipt id: {}", row.id.to_hex());
    if !row.travel_rule.is_empty() {
        println!("Travel rule: {}", clean_term(&row.travel_rule));
        println!("IVMS101: {}", clean_term(&row.ivms101_json));
    }
    Ok(())
}

fn receipts(o: &Opts) -> Result<(), String> {
    let unlocked = o.unlock()?;
    let path = book_path_for_role(&o.wallet(), unlocked.network_seed(), unlocked.role());
    let rows = ReceiptBook::load(&path, unlocked.network_seed())
        .map_err(|e| format!("couldn't read {}: {e}", path.display()))?
        .rows();
    if rows.is_empty() {
        println!("No receipts yet.");
    }
    for r in rows {
        let invoice_disp = if r.invoice.is_empty() {
            "-".to_owned()
        } else {
            clean_term(&r.invoice)
        };
        println!(
            "{}  {}  {:>14}  {}{}{}",
            r.id.to_hex(),
            xcr_sdk::format_utc_minute(r.received_unix),
            r.amount.format_display(),
            invoice_disp,
            if r.refunded.is_zero() {
                String::new()
            } else {
                format!("  refunded {}", r.refunded.format_display())
            },
            if r.can_refund { "  (refundable)" } else { "" }
        );
        if !r.travel_rule.is_empty() {
            println!("    travel rule: {}", clean_term(&r.travel_rule));
            if o.ivms101 {
                println!("    {}", clean_term(&r.ivms101_json));
            }
        }
    }
    Ok(())
}

fn refund(o: &Opts) -> Result<(), String> {
    let id = parse_receipt_id(&o.receipt)
        .ok_or("--receipt takes a receipt id (64 hex characters, from `xcr-cli receipts`)")?;
    let amount = o.amount.ok_or("--amount is required")?;
    let unlocked = o.unlock()?;
    let path = book_path_for_role(&o.wallet(), unlocked.network_seed(), unlocked.role());
    let msg = refund_receipt(
        unlocked.network_seed(),
        &path,
        &id,
        amount,
        now(),
        o.resolved_node(),
    )?;
    println!("{}", clean_term(&msg));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn travel_rule_file_is_read() {
        let t = parse_travel_rule_file(
            "# me\noriginator.family_name = Citizen\noriginator.given_names = Alice\noriginator.account = address:abc\noriginator.town = Hobart\noriginator.country = AU\nbeneficiary.primary_name = Citizen\nbeneficiary.account = EX-1\nbeneficiary_vasp = Example\n",
        )
        .unwrap();
        t.check().unwrap();
        assert_eq!(t.originator.display_name(), "Alice Citizen");
        assert!(parse_travel_rule_file("nobody.name = x").is_err());
    }

    #[test]
    fn hi30_receipts_book_path_isolates_decoy_from_primary() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_hi30_receipts_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let wallet = dir.join("shop.wallet");
        let real_seed = [0x31u8; 32];
        let decoy_seed = [0x32u8; 32];
        let primary = book_path_for_role(&wallet, &real_seed, xcr_sdk::SlotRole::Guarded);
        let decoy = book_path_for_role(&wallet, &decoy_seed, xcr_sdk::SlotRole::Decoy);
        assert_ne!(primary, decoy);
        assert!(primary.starts_with(&dir));
        assert!(!decoy.starts_with(&dir));
        // Decoy cleanly loads an empty book even when primary holds unrelated ciphertext.
        let _ = xcr_secrets::create_owner_only_dir(&dir);
        xcr_secrets::write_owner_only_file(&primary, b"primary-encrypted-receipts").unwrap();
        let decoy_book = ReceiptBook::load(&decoy, &decoy_seed).unwrap();
        assert!(decoy_book.rows().is_empty());
        if let Some(p) = decoy.parent() {
            let _ = fs::remove_dir_all(p);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
