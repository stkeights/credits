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

//! `xcr-cli group-tab-*`: splitting shared costs with friends, with no server.
//!
//! Codes are passed between the members by any means. A code may be given on the command line
//! or, as entry codes carry signatures of about 5 KB each, as `--code @file`; `--out <file>`
//! writes the codes a command produces to a file instead of the terminal.

use std::fs;
use std::path::{Path, PathBuf};

use xcr_cli::group_tabs::{
    Imported, SettleOutcome, TabView, add_expense, create_group, describe_entry, entry_summary,
    export_tab, import_codes, invite_code, join_group, list_tabs, read_code_argument, settle_tab,
    settlement_fee, view_tab,
};
use xcr_primitives::Amount;
use xcr_sdk::group_tabs::{Group, Recorded, SettlementMethod, SignedExpense};

use super::{CliOpts, clean_term, fail};
use crate::session::UnlockedWalletHandle;

/// Role-scoped group-tabs book path (`RB2-H03`): routes `SlotRole::Decoy` into its isolated
/// `SidecarScope::Decoy` scratch path so a duress PIN never hits an AEAD mismatch on the primary
/// wallet's `.grouptabs` sidecar.
pub(crate) fn scoped_group_tab_book_path(
    wallet_path: &Path,
    net_seed: &[u8; 32],
    role: xcr_sdk::SlotRole,
    network: xcr_consensus::NetworkProfile,
) -> PathBuf {
    xcr_cli::SidecarScope::for_role(wallet_path, net_seed, role).resolve_path(
        wallet_path,
        network,
        xcr_cli::SidecarKind::GroupTabs,
    )
}

fn open(opts: &CliOpts) -> (UnlockedWalletHandle, PathBuf) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("could not open the wallet: {e}")));
    let book = scoped_group_tab_book_path(
        opts.wallet_path.path(),
        unlocked.network_seed(),
        unlocked.role(),
        xcr_cli::cli_network(),
    );
    (unlocked, book)
}

/// The name this wallet goes by in a group: `--as`, or its active canonical short address
/// (honoring rotated `SLH-DSA-256s` `.accountbinding` for primary sessions and isolating decoys,
/// `RB2-M05`).
fn my_name(opts: &CliOpts, unlocked: &UnlockedWalletHandle) -> String {
    if opts.member_name.trim().is_empty() {
        unlocked
            .account_address(opts.wallet_path.path())
            .short_hex()
    } else {
        opts.member_name.clone()
    }
}

/// Prints codes to send on, or writes them to `--out`, one per line.
fn emit(opts: &CliOpts, what: &str, codes: &[String]) {
    if codes.is_empty() {
        return;
    }
    match &opts.out_path {
        Some(path) => {
            let mut text = codes.join("\n");
            text.push('\n');
            fs::write(path, text)
                .unwrap_or_else(|e| fail(&format!("could not write {}: {e}", path.display())));
            println!("{what:<15}: written to {}", path.display());
        }
        None => {
            for code in codes {
                println!("{what:<15}: {code}");
            }
        }
    }
}

/// An amount of bits with its sign, as "+12.00 XCR" or "-3.50 XCR".
fn signed_amount(net_bits: i128) -> String {
    let sign = match net_bits {
        0 => "",
        n if n > 0 => "+",
        _ => "-",
    };
    format!(
        "{sign}{}",
        Amount::from_bits(net_bits.unsigned_abs()).format_display()
    )
}

fn print_group(group: &Group) {
    println!("Group          : {}", clean_term(&group.name));
    println!("Group ID       : {}", group.id);
    for m in group.members() {
        println!(
            "Member         : {} ({})",
            clean_term(&m.name),
            xcr_sdk::hex_encode(m.address.as_bytes())
        );
    }
}

/// `xcr-cli group-tab-create --name <group name> [--as <your name>]`.
pub(crate) fn cmd_group_tab_create(opts: &CliOpts) {
    let (unlocked, book) = open(opts);
    let seed = unlocked.network_seed();
    let name = my_name(opts, &unlocked);
    match create_group(&book, seed, &opts.group_name, &name, opts.now_unix) {
        Ok(group) => {
            print_group(&group);
            emit(opts, "Invitation", &[group.to_invite()]);
            println!(
                "Send the invitation to your friends: xcr-cli group-tab-join --code <invitation>"
            );
        }
        Err(e) => fail(&format!("group-tab-create failed: {e}")),
    }
}

/// `xcr-cli group-tab-join --code <invitation|@file> [--as <your name>]`.
pub(crate) fn cmd_group_tab_join(opts: &CliOpts) {
    let (unlocked, book) = open(opts);
    let seed = unlocked.network_seed();
    let name = my_name(opts, &unlocked);
    let code = read_code_argument(&opts.code_arg)
        .unwrap_or_else(|e| fail(&format!("could not read --code: {e}")));
    match join_group(&book, seed, &code, &name) {
        Ok((group, _)) => {
            print_group(&group);
            emit(opts, "Invitation", &[group.to_invite()]);
            println!(
                "Send this invitation back, so the others learn of you: xcr-cli group-tab-import --code <invitation>"
            );
        }
        Err(e) => fail(&format!("group-tab-join failed: {e}")),
    }
}

/// `xcr-cli group-tab-invite [--group <name|id>]`.
pub(crate) fn cmd_group_tab_invite(opts: &CliOpts) {
    let (unlocked, book) = open(opts);
    match invite_code(&book, unlocked.network_seed(), &opts.group_arg) {
        Ok(code) => emit(opts, "Invitation", &[code]),
        Err(e) => fail(&format!("group-tab-invite failed: {e}")),
    }
}

/// `xcr-cli group-tab-list`.
pub(crate) fn cmd_group_tab_list(opts: &CliOpts) {
    let (unlocked, book) = open(opts);
    let tabs = list_tabs(&book, unlocked.network_seed())
        .unwrap_or_else(|e| fail(&format!("group-tab-list failed: {e}")));
    if tabs.is_empty() {
        println!("No groups yet. Start one with: xcr-cli group-tab-create --name <group name>");
    }
    for (group, net) in tabs {
        println!(
            "{}  {} ({} members): {}",
            &group.id.to_hex()[..12],
            clean_term(&group.name),
            group.members().len(),
            signed_amount(net)
        );
    }
}

/// `xcr-cli group-tab-add [--group <name|id>] --amount <XCR> [--split <who>] [--memo <text>]`.
///
/// `--split` is `all` (the default: equally among every member), `name,name` (equally among
/// those listed) or `name:amount,name:amount` (explicit shares that add up to the amount).
pub(crate) fn cmd_group_tab_add(opts: &CliOpts) {
    let (unlocked, book) = open(opts);
    let seed = unlocked.network_seed();
    let amount = opts
        .amount_override
        .unwrap_or_else(|| fail("group-tab-add needs --amount <XCR>"));
    match add_expense(
        &book,
        seed,
        &opts.group_arg,
        amount,
        &opts.split_arg,
        &opts.memo,
        opts.now_unix,
    ) {
        Ok(entry) => {
            println!("Entry ID       : {}", entry.id());
            println!("Paid           : {}", amount.format_display());
            print_waiting(&book, seed, &entry);
            emit(opts, "Entry", &[entry.to_code()]);
            println!(
                "Send the entry to everyone who shares it: xcr-cli group-tab-sign --code <entry>"
            );
        }
        Err(e) => fail(&format!("group-tab-add failed: {e}")),
    }
}

fn print_waiting(book: &Path, seed: &[u8; 32], entry: &SignedExpense) {
    let Ok(view) = view_tab(book, seed, &entry.expense.group_id.to_hex()) else {
        return;
    };
    let missing = entry.missing_signers().unwrap_or_default();
    if !missing.is_empty() {
        let names: Vec<String> = missing
            .iter()
            .map(|a| clean_term(&view.group.label(a)))
            .collect();
        println!("Waiting for    : {}", names.join(", "));
    }
}

fn print_imported(
    opts: &CliOpts,
    book: &Path,
    seed: &[u8; 32],
    results: &[Result<Imported, xcr_sdk::TabError>],
) {
    let mut to_send = Vec::new();
    let mut refused = 0usize;
    for result in results {
        match result {
            Ok(Imported::Roster {
                name, new_members, ..
            }) => println!(
                "Roster         : {}, {new_members} new member(s)",
                clean_term(name)
            ),
            Ok(Imported::Entry {
                group,
                entry,
                recorded,
                complete,
                countersignature,
                awaiting_payment,
            }) => {
                let summary = entry_summary(book, seed, group, entry).unwrap_or_default();
                let state = match (recorded, complete) {
                    (_, true) => "complete",
                    (Recorded::Unchanged, false) => "already here, still waiting for signatures",
                    (_, false) => "waiting for signatures",
                };
                println!(
                    "Entry          : {entry} ({state}) {}",
                    clean_term(&summary)
                );
                if let Some(c) = countersignature {
                    println!("Signed         : {entry}");
                    to_send.push(c.to_code());
                }
                if *awaiting_payment {
                    println!(
                        "Not signed     : the payment to you is not on chain yet; sign it again once it has arrived"
                    );
                }
            }
            Ok(Imported::Signature {
                entry, complete, ..
            }) => {
                let state = if *complete {
                    "complete"
                } else {
                    "waiting for more signatures"
                };
                println!("Signature      : for {entry} ({state})");
            }
            Err(e) => {
                refused += 1;
                println!("Refused        : {}", clean_term(&e.to_string()));
            }
        }
    }
    emit(opts, "Countersignature", &to_send);
    if !to_send.is_empty() {
        println!(
            "Send the countersignature back to the payer: xcr-cli group-tab-import --code <countersignature>"
        );
    }
    if refused > 0 && refused == results.len() {
        fail("nothing was imported");
    }
}

fn import(opts: &CliOpts, sign: bool, what: &str) {
    let (unlocked, book) = open(opts);
    let seed = unlocked.network_seed();
    let text = read_code_argument(&opts.code_arg)
        .unwrap_or_else(|e| fail(&format!("could not read --code: {e}")));
    // Signing a payment to this wallet looks its Bundle up on the node, and passing `--node`
    // explicitly lets `group-tab-import` verify rotated-account signatures against `GetKeyRecord`
    // (`RB2-C1`).
    let node = (sign || opts.node_given).then_some(opts.node_addr);
    match import_codes(&book, seed, &text, sign, node) {
        Ok(results) => print_imported(opts, &book, seed, &results),
        Err(e) => fail(&format!("{what} failed: {e}")),
    }
}

/// `xcr-cli group-tab-sign --code <entry|@file>`: checks an entry and countersigns your share.
pub(crate) fn cmd_group_tab_sign(opts: &CliOpts) {
    import(opts, true, "group-tab-sign");
}

/// `xcr-cli group-tab-import --code <codes|@file>`: takes in rosters, entries and
/// countersignatures without signing anything.
pub(crate) fn cmd_group_tab_import(opts: &CliOpts) {
    import(opts, false, "group-tab-import");
}

/// `xcr-cli group-tab-export [--group <name|id>] --out <file>`: the roster and every entry, for
/// another member to import.
pub(crate) fn cmd_group_tab_export(opts: &CliOpts) {
    let (unlocked, book) = open(opts);
    match export_tab(&book, unlocked.network_seed(), &opts.group_arg) {
        Ok(text) => {
            let codes: Vec<String> = text.lines().map(str::to_owned).collect();
            emit(opts, "Code", &codes);
        }
        Err(e) => fail(&format!("group-tab-export failed: {e}")),
    }
}

fn print_view(view: &TabView) {
    println!("Group          : {}", clean_term(&view.group.name));
    println!("Group ID       : {}", view.group.id);
    println!("Entries        : {}", view.entries);
    for b in &view.balances {
        let you = if b.member == view.me { " (you)" } else { "" };
        println!(
            "Balance        : {}{you} {}",
            clean_term(&view.group.label(&b.member)),
            signed_amount(b.net_bits)
        );
    }
    if view.plan.transfers.is_empty() {
        println!("Settled        : nobody owes anything");
    }
    for t in &view.plan.transfers {
        println!(
            "To settle      : {} pays {} {}",
            clean_term(&view.group.label(&t.from)),
            clean_term(&view.group.label(&t.to)),
            t.amount.format_display()
        );
    }
    if view.plan.method == SettlementMethod::Greedy {
        println!(
            "Note           : this group is too large to search for the fewest payments; these settle it, but fewer may be possible"
        );
    }
    for p in &view.pending {
        let names: Vec<String> = p
            .missing
            .iter()
            .map(|a| clean_term(&view.group.label(a)))
            .collect();
        println!(
            "Not counted yet: {} {} (waiting for {})",
            &p.entry.id().to_hex()[..12],
            clean_term(&p.summary),
            names.join(", ")
        );
    }
}

/// `xcr-cli group-tab-balances [--group <name|id>]`.
pub(crate) fn cmd_group_tab_balances(opts: &CliOpts) {
    let (unlocked, book) = open(opts);
    match view_tab(&book, unlocked.network_seed(), &opts.group_arg) {
        Ok(view) => print_view(&view),
        Err(e) => fail(&format!("group-tab-balances failed: {e}")),
    }
}

/// `xcr-cli group-tab-settle [--group <name|id>]`: pays what this wallet owes, all or nothing.
pub(crate) fn cmd_group_tab_settle(opts: &CliOpts) {
    let (unlocked, book) = open(opts);
    let seed = unlocked.network_seed();
    let view = view_tab(&book, seed, &opts.group_arg)
        .unwrap_or_else(|e| fail(&format!("group-tab-settle failed: {e}")));
    match settle_tab(&book, seed, &opts.group_arg, opts.node_addr, opts.now_unix) {
        Ok(SettleOutcome::NothingOwed) => {
            println!("Nothing to pay : you owe nothing in this group")
        }
        Ok(SettleOutcome::AwaitingConfirmation(records)) => {
            println!("Already paid   : waiting for the recipient to confirm; nothing was sent");
            let codes: Vec<String> = records.iter().map(SignedExpense::to_code).collect();
            for r in &records {
                println!(
                    "Payment        : {}",
                    clean_term(&describe_entry(&view.group, r))
                );
            }
            emit(opts, "Entry", &codes);
        }
        Ok(SettleOutcome::Paid(bundles)) => {
            let mut codes = Vec::new();
            for b in &bundles {
                println!("Bundle ID      : {}", b.bundle_id);
                for t in &b.transfers {
                    println!(
                        "Paid           : {} to {}",
                        t.amount.format_display(),
                        clean_term(&view.group.label(&t.to))
                    );
                }
                println!(
                    "Left wallet    : {} (fee {})",
                    b.debited.format_display(),
                    settlement_fee().format_display()
                );
                codes.extend(b.records.iter().map(SignedExpense::to_code));
            }
            emit(opts, "Entry", &codes);
            println!(
                "Send each entry to the member you paid, to confirm it: xcr-cli group-tab-sign --code <entry>"
            );
        }
        Err(e) => fail(&format!("group-tab-settle failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::NetworkProfile;

    #[test]
    fn rb2_h03_decoy_group_tabs_uses_isolated_book_and_never_fails_on_primary_aead() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_rb2_h03_gtab_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("tabs.wallet");

        let real_seed = [0x31u8; 32];
        let decoy_seed = [0x62u8; 32];

        let primary_book = scoped_group_tab_book_path(
            &wallet_path,
            &real_seed,
            xcr_sdk::SlotRole::Guarded,
            NetworkProfile::Mainnet,
        );
        let decoy_book = scoped_group_tab_book_path(
            &wallet_path,
            &decoy_seed,
            xcr_sdk::SlotRole::Decoy,
            NetworkProfile::Mainnet,
        );
        assert_ne!(
            primary_book, decoy_book,
            "RB2-H03: decoy .grouptabs path MUST NOT collide with primary"
        );

        // Primary wallet creates an AEAD-sealed group tab at `primary_book`.
        create_group(
            &primary_book,
            &real_seed,
            "Secret Trip",
            "Alice",
            1_800_000_000,
        )
        .unwrap();
        assert_eq!(list_tabs(&primary_book, &real_seed).unwrap().len(), 1);

        // Opening the primary book with the decoy seed WOULD fail with AEAD mismatch,
        // proving why un-scoped `group_tab_book_path` blew cover!
        assert!(list_tabs(&primary_book, &decoy_seed).is_err());

        // Under `scoped_group_tab_book_path`, decoy PIN sees an empty isolated book cleanly
        // and can create its own cover group without touching primary `.grouptabs`!
        let _ = fs::remove_file(&decoy_book);
        assert!(list_tabs(&decoy_book, &decoy_seed).unwrap().is_empty());
        create_group(&decoy_book, &decoy_seed, "Lunch", "Bob", 1_800_000_100).unwrap();
        assert_eq!(list_tabs(&decoy_book, &decoy_seed).unwrap().len(), 1);
        assert_eq!(list_tabs(&primary_book, &real_seed).unwrap().len(), 1);

        let _ = fs::remove_file(&decoy_book);
        let _ = fs::remove_dir_all(&dir);
    }
}
