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

//! What other members send and this wallet sends back: the report on each pasted code,
//! agreeing to one entry, and core's refusals in the app's words.

use xcr_primitives::Hash32;
use xcr_sdk::group_tabs::{ExpenseKind, GroupTabBook, Recorded, TabError};
use xcr_wallet::group_tabs::{Imported, import_codes};

use super::super::network_error;
use super::view::{ImportLine, ShareCode, describe, group_name, member_names};

/// A refusal from core in the app's words where core's own are written for the command line.
pub(super) fn plain_refusal(e: &std::io::Error) -> String {
    let text = e.to_string();
    if text.starts_with("no answer from the node") {
        return String::from(
            "No answer from the network, so the payment may or may not have gone through. Tap Settle again to check: it won't pay the same debt twice.",
        );
    }
    if let Some(rest) = text.strip_prefix("Your new-recipient shield stopped this payment: ") {
        let reason = rest.split(". It can only leave").next().unwrap_or(rest);
        return format!(
            "Your new-recipient shield stopped this payment: {reason}. Settling pays at once and can't be cancelled afterwards, so the shield holds it back."
        );
    }
    if text == TabError::NoSuchGroup.to_string() {
        return String::from("That group isn't on this phone.");
    }
    network_error(e)
}

pub(super) fn report(result: &Result<Imported, TabError>, book: &GroupTabBook) -> ImportLine {
    let summary = |group: &Hash32, entry: &Hash32| {
        book.tab(group)
            .and_then(|tab| Some(describe(&member_names(&tab.group), tab.entry(entry)?)))
            .unwrap_or_else(|| String::from("An entry"))
    };
    match result {
        Ok(Imported::Roster {
            group, new_members, ..
        }) => {
            let name = book
                .tab(group)
                .map_or_else(|| String::from("The group"), |t| group_name(&t.group));
            let text = match new_members {
                0 => format!("{name}: no new members"),
                1 => format!("{name}: 1 new member"),
                n => format!("{name}: {n} new members"),
            };
            ImportLine { ok: true, text }
        }
        Ok(Imported::Entry {
            group,
            entry,
            recorded,
            complete,
            ..
        }) => {
            let state = match (recorded, complete) {
                (_, true) => "everyone has agreed, so it counts",
                (Recorded::Unchanged, false) => "already here, still waiting for someone",
                (_, false) => "waiting for everyone to agree",
            };
            ImportLine {
                ok: true,
                text: format!("{} ({state})", summary(group, entry)),
            }
        }
        Ok(Imported::Signature {
            group,
            entry,
            complete,
            ..
        }) => {
            let state = if *complete {
                "everyone has agreed, so it counts"
            } else {
                "still waiting for someone else"
            };
            ImportLine {
                ok: true,
                text: format!("Agreement added: {} ({state})", summary(group, entry)),
            }
        }
        Err(TabError::NoSuchGroup) => ImportLine {
            ok: false,
            text: String::from(
                "That code is for a group this phone hasn't joined. Join it with its invitation first.",
            ),
        },
        Err(e) => ImportLine {
            ok: false,
            text: format!("{e}."),
        },
    }
}

/// The network payment a settlement entry records, if the entry is one.
pub(super) fn payment_of(
    book: &std::path::Path,
    seed: &[u8; 32],
    group: &Hash32,
    entry: &Hash32,
) -> Option<Hash32> {
    let loaded = GroupTabBook::load(book, seed).ok()?;
    match &loaded.tab(group)?.entry(entry)?.expense.kind {
        ExpenseKind::Settlement { bundle_id, .. } => Some(*bundle_id),
        ExpenseKind::Expense => None,
    }
}

/// Countersigns one entry that waits for this wallet, and returns the code to send back. A
/// payment to this wallet is signed only once `node` finds it on the network (core checks that
/// its Bundle pays this wallet what the entry says); without a node it is not signed.
pub fn agree_to(
    book: &std::path::Path,
    seed: &[u8; 32],
    group: &Hash32,
    entry: &Hash32,
    node: Option<std::net::SocketAddr>,
) -> Result<ShareCode, String> {
    let io = |e: std::io::Error| plain_refusal(&e);
    let loaded = GroupTabBook::load(book, seed).map_err(io)?;
    let tab = loaded.tab(group).ok_or("That group isn't on this phone.")?;
    let found = tab.entry(entry).ok_or("That entry isn't on this phone.")?;
    let me = xcr_wallet::key_change::resolve_active_account_for_seed(seed).0;
    if !found.missing_signers().is_ok_and(|m| m.contains(&me)) {
        return Err(String::from("That entry isn't waiting for you."));
    }
    let payer = member_names(&tab.group)
        .get(&found.expense.payer)
        .cloned()
        .unwrap_or_else(|| found.expense.payer.short_hex());
    // Core signs every entry in the text that waits for this wallet: this text holds one.
    let results = import_codes(book, seed, &found.to_code(), true, node).map_err(io)?;
    let mut awaiting_payment = false;
    let signed = results.into_iter().find_map(|r| match r {
        Ok(Imported::Entry {
            countersignature: Some(c),
            ..
        }) => Some(c),
        Ok(Imported::Entry {
            awaiting_payment: true,
            ..
        }) => {
            awaiting_payment = true;
            None
        }
        _ => None,
    });
    if awaiting_payment {
        return Err(String::from(
            "That payment hasn't reached the network yet, so there's nothing to confirm. Try again later.",
        ));
    }
    let c = signed.ok_or("This phone couldn't sign that entry.")?;
    Ok(ShareCode::new(
        format!("Send this back to {payer}"),
        "Better still, send it to the whole group: an entry counts on a phone once that phone has everyone's agreement.",
        &[c.to_code()],
    ))
}
