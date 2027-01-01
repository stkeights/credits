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

//! Poll commands.

use std::fs;

use xcr_cli::{
    ShieldedPoolEngine, cli_create_poll, cli_get_holder_tally, cli_get_holder_tally_for_version,
    cli_list_polls, cli_poll_delegate, cli_poll_vote, cli_submit_holder_signal,
};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::{hex_decode, hex_decode_array};

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli poll-create`.
pub(crate) fn cmd_poll_create(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        sub_label,
        timelock_secs,
        param_key,
        param_value,
        now_unix,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POLL_CREATE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        let dl = now_unix.saturating_add(timelock_secs);
        match opts.call_rpc(|peer| {
            cli_create_poll(
                &wallet_path,
                &sub_label,
                &param_key,
                param_value,
                dl,
                salt,
                peer,
            )
        }) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Proposal Open  : {accepted} ({})", clean_term(&message));
                println!("Proposal ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("poll-create failed: {e}")),
        }
    }
}

/// `xcr-cli poll-delegate`.
pub(crate) fn cmd_poll_delegate(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        recipient,
        ..
    } = opts.clone();
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.POLL_DELEGATE.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match opts.call_rpc(|peer| cli_poll_delegate(&wallet_path, &recipient, salt, peer)) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("delegate Delegated : {accepted} ({})", clean_term(&message));
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("poll-delegate failed: {e}")),
        }
    }
}

/// `xcr-cli poll-vote`.
pub(crate) fn cmd_poll_vote(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        contract_id_hex,
        vote_choice,
        ..
    } = opts.clone();
    {
        match opts
            .call_rpc(|peer| cli_poll_vote(&wallet_path, &contract_id_hex, &vote_choice, peer))
        {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Vote Recorded  : {accepted} ({})", clean_term(&message));
                println!("Proposal ID    : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("poll-vote failed: {e}")),
        }
    }
}

/// `xcr-cli poll-list`.
pub(crate) fn cmd_poll_list(opts: &CliOpts) {
    match opts.call_rpc(cli_list_polls) {
        Ok((delegates, props)) => {
            println!(
                "Polls, advisory only ({delegates} active delegate(s), {} poll(s)):",
                props.len()
            );
            for (pid, title, pkey, pval, yes_b, no_b, abs_b, _dl) in props {
                println!(
                    "  `{}` [{}={pval}] | YES={} | NO={} | ABSTAIN={} | id={pid}",
                    clean_term(&title),
                    clean_term(&pkey),
                    Amount::from_bits(yes_b).format_symbolic(),
                    Amount::from_bits(no_b).format_symbolic(),
                    Amount::from_bits(abs_b).format_symbolic()
                );
            }
        }
        Err(e) => fail(&format!("poll-list failed: {e}")),
    };
}

/// `xcr-cli submit-holder-signal` / `xcr-cli holder-signal` (`UPGRADES.md §12`):
/// submits a sealed constitutional holder-consent signal via `NodeRpcRequest::SubmitHolderSignal`
/// (from `--signal-file <PATH>` or `--signal-hex <HEX>`), or builds + PQ-128 STARK-proves and
/// submits one directly through [`ShieldedPoolEngine::submit_holder_signal`] when
/// `--protocol-version <N>` is supplied.
pub(crate) fn cmd_submit_holder_signal(opts: &CliOpts) {
    if opts.signal_file.is_none()
        && opts.signal_hex.trim().is_empty()
        && opts.protocol_version_arg > 0
    {
        cmd_build_holder_signal(opts);
        return;
    }
    let bytes = if let Some(ref path) = opts.signal_file {
        fs::read(path).unwrap_or_else(|e| {
            fail(&format!(
                "submit-holder-signal reading {}: {e}",
                path.display()
            ))
        })
    } else if !opts.signal_hex.trim().is_empty() {
        let clean: String = opts
            .signal_hex
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        hex_decode(&clean)
            .unwrap_or_else(|| fail("submit-holder-signal: `--signal-hex` must be valid hex bytes"))
    } else {
        fail(
            "holder-signal requires `--protocol-version <N>` (to build & submit from wallet) or `--signal-file <PATH>` / `--signal-hex <HEX>`",
        )
    };
    match opts.call_rpc(|peer| cli_submit_holder_signal(bytes.clone(), peer)) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Holder Signal  : {accepted} ({})", clean_term(&message));
            println!("Signal ID      : {contract_id}");
            println!("WAL State Root : {new_state_root}");
            if !accepted {
                std::process::exit(1);
            }
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("submit-holder-signal failed: {e}")),
    }
}

/// Validates `--proposal-id` / `--protocol-version` inputs for `holder-tally` fail-closed.
pub(crate) fn parse_holder_tally_query(
    proposal_id_hex: &str,
    contract_id_hex: &str,
    protocol_version: u16,
) -> Result<HolderTallyQuery, String> {
    let pid_str = if !proposal_id_hex.trim().is_empty() {
        proposal_id_hex.trim()
    } else {
        contract_id_hex.trim()
    };
    if !pid_str.is_empty() {
        let bytes = hex_decode_array::<32>(pid_str).ok_or_else(|| {
            String::from("holder-tally: `--proposal-id` must be 64 hex characters")
        })?;
        Ok(HolderTallyQuery::ProposalId(Hash32::from_bytes(bytes)))
    } else if protocol_version > 0 {
        Ok(HolderTallyQuery::ProtocolVersion(protocol_version))
    } else {
        Err(String::from(
            "holder-tally requires `--proposal-id <64-hex>` or `--protocol-version <N>`",
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HolderTallyQuery {
    ProposalId(Hash32),
    ProtocolVersion(u16),
}

/// `xcr-cli holder-tally (--proposal-id <64-hex> | --protocol-version <N>)` (`UPGRADES.md §12`):
/// queries the live constitutional holder-consent tally via `NodeRpcRequest::GetHolderTally`.
pub(crate) fn cmd_holder_tally(opts: &CliOpts) {
    let query = parse_holder_tally_query(
        &opts.proposal_id_hex,
        &opts.contract_id_hex,
        opts.protocol_version_arg,
    )
    .unwrap_or_else(|e| fail(&e));
    let resp = match query {
        HolderTallyQuery::ProposalId(pid) => opts.call_rpc(|peer| cli_get_holder_tally(pid, peer)),
        HolderTallyQuery::ProtocolVersion(version) => {
            opts.call_rpc(|peer| cli_get_holder_tally_for_version(version, peer))
        }
    };
    match resp {
        Ok(NodeRpcResponse::HolderTally {
            found,
            proposal_id,
            version,
            yes_weight,
            no_weight,
            pool_value_at_snapshot,
            transparent_yes_weight,
            transparent_no_weight,
            snapshot_transparent_supply,
            signal_count,
            refuses,
        }) => {
            println!("Found                  : {found}");
            println!("Proposal ID            : {proposal_id}");
            println!("Protocol Version       : v{version}");
            println!("Signals Counted        : {signal_count}");
            println!(
                "Shielded YES / NO      : {} / {}",
                Amount::from_bits(yes_weight).format_symbolic(),
                Amount::from_bits(no_weight).format_symbolic()
            );
            println!(
                "Shielded Snapshot Pool : {}",
                Amount::from_bits(pool_value_at_snapshot).format_symbolic()
            );
            println!(
                "Transparent YES / NO   : {} / {}",
                Amount::from_bits(transparent_yes_weight).format_symbolic(),
                Amount::from_bits(transparent_no_weight).format_symbolic()
            );
            if let Some(ts) = snapshot_transparent_supply {
                println!(
                    "Transparent Snapshot   : {}",
                    Amount::from_bits(ts).format_symbolic()
                );
            }
            println!("Constitutional Refusal : {refuses}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("holder-tally failed: {e}")),
    }
}

fn load_spent_pool_nullifiers_file(path: &std::path::Path) -> Result<Vec<[u8; 32]>, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("reading spent nullifiers {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let nf = hex_decode_array::<32>(line).ok_or_else(|| {
            format!(
                "invalid 64-hex raw pool nullifier on line {} of {}",
                idx + 1,
                path.display()
            )
        })?;
        out.push(nf);
    }
    Ok(out)
}

/// `xcr-cli build-holder-signal --protocol-version <N> --choice <yes|no> [--position <N>]
/// [--spent-nullifiers-file <PATH>] [--out <PATH>]` (`UPGRADES.md §12`):
/// builds & PQ-128 STARK-proves a real `SealedHolderSignal` via [`ShieldedPoolEngine`] from an
/// unspent shielded pool note owned by `--wallet`. Writes the encoded signal to `--out <PATH>`
/// when provided, or submits it directly via [`ShieldedPoolEngine::submit_holder_signal`]
/// (`SubmitHolderSignal`, RPC 219) when `--out` is omitted.
pub(crate) fn cmd_build_holder_signal(opts: &CliOpts) {
    if opts.protocol_version_arg == 0 {
        fail("build-holder-signal requires `--protocol-version <N>` (N > 0)");
    }
    let spent_nfs = match &opts.spent_nullifiers_file {
        Some(path) => load_spent_pool_nullifiers_file(path)
            .unwrap_or_else(|e| fail(&format!("build-holder-signal failed: {e}"))),
        None => Vec::new(),
    };
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("build-holder-signal failed opening wallet: {e}")));
    let binding = (!unlocked.role().is_decoy())
        .then(|| xcr_cli::key_change::load_any_rotated_account_binding(opts.wallet_path.path()))
        .flatten();
    let engine = ShieldedPoolEngine::from_network_seed(
        unlocked.network_seed(),
        xcr_cli::cli_network(),
        None,
        binding,
    );
    if let Some(ref out_path) = opts.out_path {
        match opts.call_rpc(|peer| {
            engine.build_holder_signal(
                opts.protocol_version_arg,
                &opts.vote_choice,
                opts.note_position,
                &spent_nfs,
                peer,
            )
        }) {
            Ok(built) => {
                if let Err(e) = xcr_secrets::write_owner_only_file(out_path, &built.signal_bytes) {
                    fail(&format!(
                        "build-holder-signal failed writing {}: {e}",
                        out_path.display()
                    ));
                }
                println!(
                    "Holder Signal Built : v{} ({:?})",
                    built.version, built.choice
                );
                println!("Proposal ID         : {}", built.proposal_id);
                println!("Note Position       : {}", built.note_position);
                println!(
                    "Note Weight         : {}",
                    Amount::from_bits(built.note_value_bits).format_symbolic()
                );
                println!("Signal Nullifier    : {}", built.signal_nullifier);
                println!("Proof Bytes         : {} bytes", built.signal_bytes.len());
                println!("Saved Signal File   : {}", out_path.display());
            }
            Err(e) => fail(&format!("build-holder-signal failed: {e}")),
        }
    } else {
        match opts.call_rpc(|peer| {
            let built = engine.build_holder_signal(
                opts.protocol_version_arg,
                &opts.vote_choice,
                opts.note_position,
                &spent_nfs,
                peer,
            )?;
            let resp = engine.submit_holder_signal(&built, peer)?;
            Ok((built, resp))
        }) {
            Ok((
                built,
                NodeRpcResponse::ContractReceipt {
                    accepted,
                    contract_id,
                    new_state_root,
                    message,
                    ..
                },
            )) => {
                println!(
                    "Holder Signal       : {accepted} ({})",
                    clean_term(&message)
                );
                println!(
                    "Protocol Version    : v{} ({:?})",
                    built.version, built.choice
                );
                println!("Proposal ID         : {}", built.proposal_id);
                println!("Note Position       : {}", built.note_position);
                println!(
                    "Note Weight         : {}",
                    Amount::from_bits(built.note_value_bits).format_symbolic()
                );
                println!("Signal Nullifier    : {}", built.signal_nullifier);
                println!("Signal Op ID        : {contract_id}");
                println!("WAL State Root      : {new_state_root}");
                if !accepted {
                    std::process::exit(1);
                }
            }
            Ok((_, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("build-holder-signal failed: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holder_tally_query_validates_proposal_id_and_protocol_version() {
        let valid_hex = "ab".repeat(32);
        assert_eq!(
            parse_holder_tally_query(&valid_hex, "", 0),
            Ok(HolderTallyQuery::ProposalId(Hash32::from_bytes([0xab; 32])))
        );
        assert_eq!(
            parse_holder_tally_query("", "", 2),
            Ok(HolderTallyQuery::ProtocolVersion(2))
        );
        assert!(parse_holder_tally_query("not-hex", "", 0).is_err());
        assert!(parse_holder_tally_query("abcd", "", 0).is_err());
        assert!(parse_holder_tally_query("", "", 0).is_err());
    }
}
