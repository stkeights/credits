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

//! Deeds and endorsements.

use std::process;

use xcr_cli::{
    cli_issue_deed, cli_issue_endorsement, cli_list_deeds_and_endorsements, cli_revoke_endorsement,
    cli_transfer_deed,
};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli deed-issue`.
pub(crate) fn cmd_deed_issue(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        memo,
        sub_label,
        collection_name,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.ART_MINT.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_issue_deed(
            &wallet_path,
            &recipient,
            &collection_name,
            &sub_label,
            &memo,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Deed Minted: {accepted} ({})", clean_term(&message));
                println!("Deed ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
                if accepted {
                    note_deed_in_journal(
                        &wallet_path,
                        xcr_sdk::DEED_ISSUED,
                        &contract_id,
                        &recipient,
                    );
                }
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("deed-issue failed: {e}")),
        }
    }
}

/// `xcr-cli deed-send`.
pub(crate) fn cmd_deed_send(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        contract_id_hex,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.ART_SEND.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_transfer_deed(&wallet_path, &contract_id_hex, &recipient, salt, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Deed Sent  : {accepted} ({})", clean_term(&message));
                println!("Deed ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
                if accepted {
                    note_deed_in_journal(
                        &wallet_path,
                        xcr_sdk::DEED_SENT,
                        &contract_id,
                        &recipient,
                    );
                }
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("deed-send failed: {e}")),
        }
    }
}

/// `xcr-cli endorse`.
pub(crate) fn cmd_endorse(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        recipient,
        memo,
        timelock_secs,
        schema_name,
        now_unix,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.ATT_ISSUE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let exp = now_unix.saturating_add(timelock_secs);
        match cli_issue_endorsement(
            &wallet_path,
            &recipient,
            &schema_name,
            &memo,
            exp,
            salt,
            node_addr,
        ) {
            Ok((
                proof,
                NodeRpcResponse::ContractReceipt {
                    accepted,
                    contract_id,
                    new_state_root,
                    message,
                    ..
                },
            )) => {
                println!("Endorsement OK : {accepted} ({})", clean_term(&message));
                println!("Endorsement ID : {contract_id}");
                println!("Zero-PII Commit: {}", proof.commitment());
                println!("WAL State Root : {new_state_root}");
                if accepted {
                    println!();
                    println!("Give this proof to the subject. It's the only copy of the claim;");
                    println!("anyone can check it with `xcr-cli endorse-verify --proof <proof>`:");
                    println!("{}", proof.to_text());
                }
            }
            Ok((_, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("endorse failed: {e}")),
        }
    }
}

/// `xcr-cli endorse-revoke`.
pub(crate) fn cmd_endorse_revoke(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        contract_id_hex,
        ..
    } = opts.clone();
    {
        match cli_revoke_endorsement(&wallet_path, &contract_id_hex, node_addr) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Endorsement revoked: {accepted} ({})", clean_term(&message));
                println!("Endorsement ID : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("endorse-revoke failed: {e}")),
        }
    }
}

/// Role-isolated `<wallet>.deeds` journal path (`HI-30`).
pub(crate) fn scoped_deeds_journal_path(
    wallet_path: &std::path::Path,
    seed: &[u8; 32],
    role: xcr_sdk::SlotRole,
) -> std::path::PathBuf {
    xcr_cli::cli_sidecar_path_for_role(wallet_path, seed, role, "deeds")
}

/// Adds a deed event to the wallet's encrypted deed journal (`<wallet>.deeds`, isolated per
/// [`xcr_sdk::SlotRole`] so duress unlocks never touch the primary wallet's deed journal, `HI-30`).
pub(crate) fn note_deed_in_journal(
    wallet_path: &xcr_cli::WalletFile,
    kind: &str,
    id: &xcr_primitives::Hash32,
    who: &str,
) {
    if let Ok((seed, role)) = xcr_cli::load_wallet_seed_with_role_zeroizing(wallet_path) {
        let note = format!("to {}", who.trim());
        xcr_sdk::journal_record(
            &scoped_deeds_journal_path(wallet_path.path(), seed.as_bytes(), role),
            seed.as_bytes(),
            kind,
            id,
            &note,
        );
    }
}

/// `xcr-cli deed-show --deed-id <64 hex> [--memo <content text>]`: a deed's details, whether
/// `--memo` is the content it was issued for, and this wallet's own record of it.
pub(crate) fn cmd_deed_show(opts: &CliOpts) {
    use xcr_cli::deeds::parse_id;
    use xcr_cli::endorsements::lookup_deed_or_endorsement;
    let id = parse_id(&opts.contract_id_hex).unwrap_or_else(|e| fail(&e));
    match lookup_deed_or_endorsement(id, opts.node_addr) {
        Ok((Some(d), _)) => {
            println!(
                "Deed       : {} [{}]",
                clean_term(&d.title),
                clean_term(&d.collection)
            );
            println!("Deed ID    : {}", d.id);
            println!(
                "Issued by  : {}",
                xcr_primitives::hex_encode(d.issuer.as_bytes())
            );
            println!(
                "Held by    : {}",
                xcr_primitives::hex_encode(d.holder.as_bytes())
            );
            println!("Content    : {}", d.content_hash);
            if !opts.memo.is_empty() {
                if d.content_matches(&opts.memo) {
                    println!("Content check: matches the text you gave.");
                } else {
                    println!("Content check: DOES NOT match the text you gave.");
                }
            }
            if let Ok(unlocked) = opts.unlock_wallet() {
                let journal = scoped_deeds_journal_path(
                    opts.wallet_path.path(),
                    unlocked.network_seed(),
                    unlocked.role(),
                );
                let entries =
                    xcr_sdk::journal_entries_for(&journal, unlocked.network_seed(), &d.id);
                if !entries.is_empty() {
                    println!("Your record:");
                    for e in entries {
                        println!(
                            "  {} {} {}",
                            e.timestamp_unix,
                            clean_term(&e.kind),
                            clean_term(&e.memo)
                        );
                    }
                }
            }
        }
        Ok((None, _)) => fail("no deed with that id on this network"),
        Err(e) => fail(&format!("deed-show failed: {e}")),
    }
}

/// `xcr-cli endorse-verify --proof <xcrclaim1_...>`: checks an endorsement proof someone shows
/// you against the chain.
pub(crate) fn cmd_endorse_verify(opts: &CliOpts) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    match xcr_cli::endorsements::check_endorsement_proof_text(&opts.proof_arg, now, opts.node_addr)
    {
        Ok(Ok(c)) => {
            println!(
                "Endorsement : [{}] {}",
                clean_term(&c.endorsement.schema),
                clean_term(&c.claim)
            );
            println!(
                "Endorser    : {}",
                xcr_primitives::hex_encode(c.endorsement.endorser.as_bytes())
            );
            println!(
                "About       : {}",
                xcr_primitives::hex_encode(c.endorsement.subject.as_bytes())
            );
            println!("Verdict     : {}", c.verdict.describe());
            if c.verdict != xcr_sdk::EndorsementVerdict::Valid {
                process::exit(1);
            }
        }
        Ok(Err(why)) => fail(&why),
        Err(e) => fail(&format!("endorse-verify failed: {e}")),
    }
}

/// `xcr-cli deed-list`.
pub(crate) fn cmd_deed_list(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        ..
    } = opts.clone();
    {
        let w_opt = wallet_path.exists().then_some(&wallet_path);
        match cli_list_deeds_and_endorsements(w_opt, node_addr) {
            Ok((arts, atts)) => {
                println!("1-of-1 Bearer Deeds ({}):", arts.len());
                for (aid, _iss, own, col, title, chash) in arts {
                    println!(
                        "  [{}] `{}` | owner={} | content={} | id={aid}",
                        clean_term(&col),
                        clean_term(&title),
                        own.short_hex(),
                        &chash.to_hex()[..16]
                    );
                }
                println!("Zero-PII Verifiable Endorsements ({}):", atts.len());
                for (id, att, sub, sch, comm, _exp, rev) in atts {
                    println!(
                        "  [{}] subject={} | endorser={} | revoked={rev} | commit={} | id={id}",
                        clean_term(&sch),
                        sub.short_hex(),
                        att.short_hex(),
                        &comm.to_hex()[..16]
                    );
                }
            }
            Err(e) => fail(&format!("deed-list failed: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hi30_deeds_journal_path_isolates_decoy_from_primary() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_hi30_deeds_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let wallet = dir.join("owner.wallet");
        let primary = scoped_deeds_journal_path(&wallet, &[0x61u8; 32], xcr_sdk::SlotRole::Guarded);
        let decoy = scoped_deeds_journal_path(&wallet, &[0x62u8; 32], xcr_sdk::SlotRole::Decoy);
        assert_ne!(primary, decoy);
        assert!(primary.starts_with(&dir));
        assert!(!decoy.starts_with(&dir));
        if let Some(p) = decoy.parent() {
            let _ = std::fs::remove_dir_all(p);
        }
    }
}
