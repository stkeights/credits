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

//! Commands about a node or the chain: status, light verification, supply, shutdown and the
//! Mainnet genesis unlock.

use std::fs;
use std::process;

use xcr_cli::{
    cli_get_fee_market, cli_get_locality_bridge_status, cli_get_state_commitment,
    cli_get_telemetry, cli_get_transport_locators, cli_get_work_credit_rate, cli_shutdown_daemon,
    cli_submit_locality_bridge_commit, cli_supply_check, cli_unlock_mainnet_genesis,
    cli_verify_light_balance_certified,
};
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{EpochId, Hash32};

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli status`.
pub(crate) fn cmd_status(opts: &CliOpts) {
    match opts.call_with_failover(cli_get_telemetry) {
        Ok((
            peer,
            NodeRpcResponse::NetworkTelemetry {
                epoch,
                circulating_supply,
                total_burned,
                finalized_tx_count,
                state_root,
                validator_address,
                connected_peers,
                active_miners,
                peers_seen_24h,
            },
        )) => {
            println!("Node              : {peer} ({validator_address})");
            println!("Epoch             : {}", epoch.0);
            println!(
                "Circulating Supply: {}",
                circulating_supply.format_symbolic()
            );
            println!("Total Burned (15%): {}", total_burned.format_symbolic());
            println!("Finalized Txs     : {finalized_tx_count}");
            println!("PoNC Miners       : {active_miners}");
            println!(
                "Peers             : {connected_peers} online now, {peers_seen_24h} seen in the last 24 h"
            );
            println!("WAL State Root    : {state_root}");
        }
        Ok((
            peer,
            NodeRpcResponse::Status {
                epoch,
                circulating_supply,
                total_burned,
                finalized_tx_count,
                state_root,
                validator_address,
            },
        )) => {
            println!("Node              : {peer} ({validator_address})");
            println!("Epoch             : {}", epoch.0);
            println!(
                "Circulating Supply: {}",
                circulating_supply.format_symbolic()
            );
            println!("Total Burned (15%): {}", total_burned.format_symbolic());
            println!("Finalized Txs     : {finalized_tx_count}");
            println!("WAL State Root    : {state_root}");
        }
        Ok((_, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("status RPC failed: {e}")),
    };
}

/// `xcr-cli light-verify [--checkpoint-file <PATH>] [--from-epoch N] [--committee-root <64-hex>]
/// [--state-root <64-hex>] [--min-quorum N]` (`IFR-05`): cryptographically verifies this wallet's
/// account balance & nonce via `cli_verify_light_balance_certified` against a quorum-certified
/// `MobileLightClient` before pinning `<wallet>.rootpin`.
pub(crate) fn cmd_light_verify(opts: &CliOpts) {
    let file_anchor = if let Some(ref cp_path) = opts.checkpoint_file
        && cp_path.exists()
    {
        let text = fs::read_to_string(cp_path).unwrap_or_else(|e| {
            fail(&format!(
                "light-verify failed reading {}: {e}",
                cp_path.display()
            ))
        });
        Some(
            parse_light_sync_anchor_text(&text)
                .unwrap_or_else(|e| fail(&format!("light-verify invalid anchor file: {e}"))),
        )
    } else {
        None
    };

    let (mut light_client, min_quorum) = build_light_sync_client(opts, file_anchor)
        .unwrap_or_else(|e| fail(&format!("light-verify failed: {e}")));

    match opts.call_rpc(|peer| {
        cli_verify_light_balance_certified(&opts.wallet_path, peer, &mut light_client)
    }) {
        Ok((addr, balance, nonce, proof_bytes, auth_root)) => {
            println!("Light-Verified Addr: {addr}");
            println!("Verified Balance   : {}", balance.format_symbolic());
            println!("Verified Nonce     : {nonce}");
            println!("Merkle Proof Size  : {proof_bytes} bytes (<1 KB mobile-ready)");
            println!("Authenticated Root : {auth_root}");
            println!("Certified Epoch    : {}", light_client.latest_epoch.0);
            if let Some(ref cp_path) = opts.checkpoint_file {
                let updated = LightSyncAnchor {
                    epoch: light_client.latest_epoch.0,
                    state_root: light_client.latest_state_root,
                    committee_root: light_client.expected_committee_root.unwrap_or(Hash32::ZERO),
                    min_quorum,
                };
                if let Err(e) = xcr_secrets::write_owner_only_file(
                    cp_path,
                    format_light_sync_anchor_text(&updated).as_bytes(),
                ) {
                    fail(&format!(
                        "light-verify succeeded, but failed saving {}: {e}",
                        cp_path.display()
                    ));
                }
                println!("Saved Checkpoint Anchor : {}", cp_path.display());
            }
        }
        Err(e) => fail(&format!("light-verify failed: {e}")),
    };
}

/// Persisted Suite `0x04` light-client checkpoint anchor (`--checkpoint-file`, `[S5-E6]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LightSyncAnchor {
    pub epoch: u64,
    pub state_root: Hash32,
    pub committee_root: Hash32,
    pub min_quorum: u128,
}

pub(crate) fn parse_light_sync_anchor_text(text: &str) -> Result<LightSyncAnchor, String> {
    let mut epoch: Option<u64> = None;
    let mut state_root: Option<Hash32> = None;
    let mut committee_root: Option<Hash32> = None;
    let mut min_quorum: u128 = 1;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("malformed anchor line `{line}`"));
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "epoch" => {
                epoch = Some(
                    val.parse::<u64>()
                        .map_err(|_| format!("invalid anchor epoch `{val}`"))?,
                );
            }
            "state_root" => {
                let bytes = xcr_sdk::hex_decode_array::<32>(val)
                    .ok_or_else(|| format!("invalid 64-hex state_root `{val}`"))?;
                state_root = Some(Hash32::from_bytes(bytes));
            }
            "committee_root" => {
                let bytes = xcr_sdk::hex_decode_array::<32>(val)
                    .ok_or_else(|| format!("invalid 64-hex committee_root `{val}`"))?;
                committee_root = Some(Hash32::from_bytes(bytes));
            }
            "min_quorum" => {
                min_quorum = val
                    .parse::<u128>()
                    .map_err(|_| format!("invalid anchor min_quorum `{val}`"))?;
            }
            other => return Err(format!("unknown anchor key `{other}`")),
        }
    }
    Ok(LightSyncAnchor {
        epoch: epoch.unwrap_or(0),
        state_root: state_root.unwrap_or(Hash32::ZERO),
        committee_root: committee_root
            .ok_or_else(|| String::from("checkpoint anchor missing `committee_root=<64-hex>`"))?,
        min_quorum: min_quorum.max(1),
    })
}

pub(crate) fn format_light_sync_anchor_text(anchor: &LightSyncAnchor) -> String {
    format!(
        "epoch={}\nstate_root={}\ncommittee_root={}\nmin_quorum={}\n",
        anchor.epoch, anchor.state_root, anchor.committee_root, anchor.min_quorum
    )
}

pub(crate) fn build_light_sync_client(
    opts: &CliOpts,
    file_anchor: Option<LightSyncAnchor>,
) -> Result<(xcr_sdk::MobileLightClient, u128), String> {
    let min_quorum = if opts.min_quorum > 1 {
        opts.min_quorum
    } else {
        file_anchor.map_or(opts.min_quorum, |a| a.min_quorum)
    }
    .max(1);

    let committee_override = if !opts.committee_root_hex.trim().is_empty() {
        let bytes = xcr_sdk::hex_decode_array::<32>(opts.committee_root_hex.trim())
            .ok_or_else(|| String::from("--committee-root must be 64 hex characters"))?;
        Some(Hash32::from_bytes(bytes))
    } else {
        file_anchor.map(|a| a.committee_root)
    };

    let state_override = if !opts.state_root_hex.trim().is_empty() {
        let bytes = xcr_sdk::hex_decode_array::<32>(opts.state_root_hex.trim())
            .ok_or_else(|| String::from("--state-root must be 64 hex characters"))?;
        Some(Hash32::from_bytes(bytes))
    } else {
        file_anchor.map(|a| a.state_root)
    };

    let from_epoch = opts
        .from_epoch
        .or_else(|| file_anchor.map(|a| a.epoch))
        .unwrap_or(0);

    let client = if let Some(committee_root) = committee_override {
        xcr_sdk::MobileLightClient::from_recursive_checkpoint_anchor(
            EpochId(from_epoch),
            state_override.unwrap_or(Hash32::ZERO),
            committee_root,
            min_quorum,
        )
        .map_err(|e| format!("invalid light-sync anchor: {e:?}"))?
    } else {
        let mut client = xcr_sdk::MobileLightClient::for_network(xcr_cli::cli_network(), None)
            .map_err(|e| format!("failed to initialize MobileLightClient: {e:?}"))?;
        if from_epoch > 0 || state_override.is_some() {
            return Err(String::from(
                "--from-epoch / --state-root requires --committee-root <64-hex> or --checkpoint-file <PATH>",
            ));
        }
        client.latest_epoch = EpochId(from_epoch);
        client
    };
    Ok((client, min_quorum))
}

/// `xcr-cli light-sync [--checkpoint-file <PATH>] [--from-epoch N] [--to-epoch N]
/// [--committee-root <64-hex>] [--state-root <64-hex>] [--min-quorum N]`:
/// verifies a Suite `0x04` recursive STARK epoch checkpoint (`GetRecursiveCheckpoint`, `[S5-E6]`)
/// in `O(1)` (`< 100 KiB`) across arbitrary epoch spans.
pub(crate) fn cmd_light_sync(opts: &CliOpts) {
    let file_anchor = if let Some(ref cp_path) = opts.checkpoint_file
        && cp_path.exists()
    {
        let text = fs::read_to_string(cp_path).unwrap_or_else(|e| {
            fail(&format!(
                "light-sync failed reading {}: {e}",
                cp_path.display()
            ))
        });
        Some(
            parse_light_sync_anchor_text(&text)
                .unwrap_or_else(|e| fail(&format!("light-sync invalid anchor file: {e}"))),
        )
    } else {
        None
    };

    let (mut client, min_quorum) = build_light_sync_client(opts, file_anchor)
        .unwrap_or_else(|e| fail(&format!("light-sync failed: {e}")));

    match opts.call_rpc(|peer| {
        xcr_cli::node_rpc::sync_light_client_via_recursive_checkpoint(
            &mut client,
            peer,
            opts.to_epoch,
        )
    }) {
        Ok(reply) => {
            println!(
                "Suite 0x{:02x} Recursive Sync : VERIFIED",
                reply.proof_suite_id
            );
            println!(
                "Verified Epoch Span     : {} -> {}",
                reply.from_epoch, reply.to_epoch
            );
            println!("Authenticated State Root: {}", reply.state_root);
            println!("Committee Root          : {}", reply.committee_root);
            println!(
                "Checkpoint Proof Size   : {} bytes (O(1) recursive STARK)",
                reply.checkpoint_bytes.len()
            );
            if let Some(ref cp_path) = opts.checkpoint_file {
                let updated = LightSyncAnchor {
                    epoch: reply.to_epoch,
                    state_root: reply.state_root,
                    committee_root: reply.committee_root,
                    min_quorum,
                };
                if let Err(e) = xcr_secrets::write_owner_only_file(
                    cp_path,
                    format_light_sync_anchor_text(&updated).as_bytes(),
                ) {
                    fail(&format!(
                        "light-sync verified checkpoint, but failed saving {}: {e}",
                        cp_path.display()
                    ));
                }
                println!("Saved Checkpoint Anchor : {}", cp_path.display());
            }
        }
        Err(e) => fail(&format!("light-sync failed: {e}")),
    }
}

/// `xcr-cli shutdown`.
pub(crate) fn cmd_shutdown(opts: &CliOpts) {
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let CliOpts { node_addr, .. } = opts.clone();
    match cli_shutdown_daemon(node_addr) {
        Ok(NodeRpcResponse::AckShutdown) => {
            println!("Daemon at {node_addr} acknowledged shutdown.")
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("shutdown failed: {e}")),
    };
}

/// `xcr-cli supply-check`.
pub(crate) fn cmd_supply_check(opts: &CliOpts) {
    match opts.call_rpc(cli_supply_check) {
        Ok(NodeRpcResponse::SupplyAndContractsSummary {
            accounts_total,
            stealth_utxos_total,
            locked_contracts_total,
            circulating_supply,
            total_burned,
            delta_conserved,
            open_script_vaults,
            group_pledges,
        }) => {
            println!("=== FORMAL CARDANO-STYLE SUPPLY & CONTRACT AUDIT ===");
            println!(
                "Pockets Balance Sum   : {}",
                accounts_total.format_symbolic()
            );
            println!(
                "Stealth UTXOs Sum     : {}",
                stealth_utxos_total.format_symbolic()
            );
            println!(
                "Locked Contracts Sum  : {}",
                locked_contracts_total.format_symbolic()
            );
            println!(
                "Circulating Supply    : {}",
                circulating_supply.format_symbolic()
            );
            println!("Total Burned (15%)    : {}", total_burned.format_symbolic());
            println!("Open Script Vaults    : {open_script_vaults}");
            println!("Active GroupPledges      : {}", group_pledges.len());
            println!("Delta Conservation OK : {delta_conserved}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("supply-check failed: {e}")),
    };
}

/// `xcr-cli unlock-genesis`.
pub(crate) fn cmd_unlock_genesis(opts: &CliOpts) {
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let CliOpts {
        node_addr,
        memo,
        hashlock_hex,
        ..
    } = opts.clone();
    match cli_unlock_mainnet_genesis(&hashlock_hex, &memo, node_addr) {
        Ok(NodeRpcResponse::GenesisUnlocked {
            unlocked,
            active_epoch,
            epoch0_seed,
            message,
        }) => {
            println!("Genesis Unlocked : {unlocked}");
            println!("Active Epoch     : {}", active_epoch.0);
            println!("Epoch 0 Seed     : {epoch0_seed}");
            println!("Status Message   : {}", clean_term(&message));
            if !unlocked {
                process::exit(3);
            }
        }
        Ok(other) => fail(&format!("unexpected reply: {other:?}")),
        Err(e) => fail(&format!("unlock-genesis failed: {e}")),
    };
}

/// `xcr-cli unlock-genesis-headers --headers <hex> | --headers-file <path>`.
pub(crate) fn cmd_unlock_genesis_headers(opts: &CliOpts) {
    use xcr_cli::vault::{
        parse_genesis_header_chain_hex, read_genesis_header_chain_file, unlock_genesis_with_headers,
    };
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let headers = match (
        &opts.genesis_headers_file,
        opts.genesis_headers_hex.is_empty(),
    ) {
        (Some(path), true) => read_genesis_header_chain_file(path),
        (None, false) => parse_genesis_header_chain_hex(&opts.genesis_headers_hex),
        _ => fail(
            "unlock-genesis-headers needs exactly one of --headers <hex> or --headers-file <path>",
        ),
    };
    let headers = match headers {
        Ok(headers) => headers,
        Err(e) => fail(&format!("unlock-genesis-headers failed: {e}")),
    };
    match unlock_genesis_with_headers(headers, opts.node_addr) {
        Ok(NodeRpcResponse::GenesisUnlocked {
            unlocked,
            active_epoch,
            epoch0_seed,
            message,
        }) => {
            println!(
                "Unlock Genesis With Bitcoin Headers : {unlocked} ({})",
                clean_term(&message)
            );
            println!("Active Epoch                        : {}", active_epoch.0);
            println!("Epoch 0 Seed                        : {epoch0_seed}");
            if !unlocked {
                process::exit(3);
            }
        }
        Ok(other) => fail(&format!(
            "unexpected reply: {}",
            clean_term(&format!("{other:?}"))
        )),
        Err(e) => fail(&format!("unlock-genesis-headers failed: {e}")),
    }
}

/// `xcr-cli fee-market`: queries the node's live elastic fee-market lane floors (`GetFeeMarket`).
pub(crate) fn cmd_fee_market(opts: &CliOpts) {
    match opts.call_rpc(cli_get_fee_market) {
        Ok(snap) => {
            println!("Active Epoch     : {}", snap.epoch.0);
            println!("Elastic Active   : {}", snap.elastic_active);
            println!(
                "Fast-Pay Floor   : {} ({} bits)",
                snap.fast_pay_min_fee.format_symbolic(),
                snap.fast_pay_min_fee.bits()
            );
            println!(
                "Contract Floor   : {} ({} bits)",
                snap.contract_min_fee.format_symbolic(),
                snap.contract_min_fee.bits()
            );
            println!(
                "Pool Base Floor  : {} ({} bits)",
                snap.pool_min_fee.format_symbolic(),
                snap.pool_min_fee.bits()
            );
        }
        Err(e) => fail(&format!("fee-market failed: {e}")),
    }
}

/// `xcr-cli work-credit-rate`: queries the node's sealed work-per-credit EMA rate
/// (`NodeRpcRequest::GetWorkCreditRate`, tag `235`).
pub(crate) fn cmd_work_credit_rate(opts: &CliOpts) {
    match opts.call_rpc(cli_get_work_credit_rate) {
        Ok(snap) => {
            println!("Active Epoch          : {}", snap.epoch.0);
            println!(
                "Work / Credit EMA     : {}.{:06} ({} micros)",
                snap.work_per_credit_micros_ema / 1_000_000,
                snap.work_per_credit_micros_ema % 1_000_000,
                snap.work_per_credit_micros_ema
            );
            println!("Last Verified Work    : {}", snap.last_verified_work);
            println!(
                "Last Distributed      : {} ({} bits)",
                snap.last_distributed.format_symbolic(),
                snap.last_distributed.bits()
            );
        }
        Err(e) => fail(&format!("work-credit-rate failed: {e}")),
    }
}

/// `xcr-cli state-commitment`: queries the node's versioned cryptographic state commitment
/// envelope (`NodeRpcRequest::GetStateCommitment`, tag `236`).
pub(crate) fn cmd_state_commitment(opts: &CliOpts) {
    match opts.call_rpc(cli_get_state_commitment) {
        Ok(snap) => {
            println!("Active Epoch          : {}", snap.epoch.0);
            println!(
                "Commitment Size       : {} bytes",
                snap.commitment_bytes.len()
            );
            println!(
                "Commitment Bytes (hex): {}",
                xcr_sdk::hex_encode(&snap.commitment_bytes)
            );
        }
        Err(e) => fail(&format!("state-commitment failed: {e}")),
    }
}

/// Resolves the optional `--address` filter for `transport-locators` via the role-scoped
/// query handle-pin anchor (`RB2-H5`, `RB3-M2`).
pub(crate) fn resolve_transport_locator_filter(
    opts: &CliOpts,
) -> std::io::Result<Option<xcr_primitives::Address>> {
    if opts.address_arg.trim().is_empty() {
        return Ok(None);
    }
    opts.call_rpc(|peer| {
        crate::session::resolve_scoped_query_account_address(opts, &opts.address_arg, peer)
    })
    .map(Some)
}

/// `xcr-cli transport-locators [--address <node-address>]`: queries signed transport locator
/// records (`NodeRpcRequest::GetTransportLocators`, tag `238`).
pub(crate) fn cmd_transport_locators(opts: &CliOpts) {
    let filter_node = resolve_transport_locator_filter(opts)
        .unwrap_or_else(|e| fail(&format!("transport-locators invalid --address: {e}")));
    match opts.call_rpc(|peer| cli_get_transport_locators(filter_node, peer)) {
        Ok(records) => {
            println!("Transport Locators    : {} record(s)", records.len());
            for (idx, rec) in records.iter().enumerate() {
                println!(
                    "  [{idx}] ({} bytes) {}",
                    rec.len(),
                    xcr_sdk::hex_encode(rec)
                );
            }
        }
        Err(e) => fail(&format!("transport-locators failed: {e}")),
    }
}

/// `xcr-cli submit-locality-bridge --source-zone <u32> --target-zone <u32> --from-epoch <u64>
/// --amount <burned_xcr> [--claimable <xcr>] --state-root <64-hex> [--locator-hex <hex>]`:
/// submits an admin-authenticated cross-zone locality bridge commitment
/// (`NodeRpcRequest::SubmitLocalityBridgeCommit`, tag `239`, requires `admin.cookie`).
pub(crate) fn cmd_submit_locality_bridge(opts: &CliOpts) {
    xcr_sdk::set_explicit_admin_cookie_path(opts.admin_cookie_path.clone());
    let Some(source_zone_id) = opts.source_zone_id else {
        fail("submit-locality-bridge requires `--source-zone <u32>`");
    };
    let Some(target_zone_id) = opts.target_zone_id else {
        fail("submit-locality-bridge requires `--target-zone <u32>`");
    };
    let source_epoch = EpochId(opts.from_epoch.or(opts.birthday_epoch).unwrap_or_else(|| {
        fail("submit-locality-bridge requires `--from-epoch <N>` (or `--epoch <N>`)")
    }));
    let burned_on_source = opts.require_amount();
    let claimable_on_target = opts.claimable_amount.unwrap_or(burned_on_source);
    let root_bytes = xcr_sdk::hex_decode_array::<32>(opts.state_root_hex.trim())
        .unwrap_or_else(|| fail("submit-locality-bridge requires `--state-root <64-hex>`"));
    let stark_state_root = Hash32::from_bytes(root_bytes);
    let locator_raw = if !opts.locator_hex.trim().is_empty() {
        let clean: String = opts
            .locator_hex
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        xcr_sdk::hex_decode(&clean)
            .unwrap_or_else(|| fail("submit-locality-bridge: `--locator-hex` must be valid hex"))
    } else {
        Vec::new()
    };
    match cli_submit_locality_bridge_commit(
        source_zone_id,
        target_zone_id,
        source_epoch,
        burned_on_source,
        claimable_on_target,
        stark_state_root,
        locator_raw,
        opts.node_addr,
    ) {
        Ok(snap) => {
            println!(
                "Bridge Commit Accepted: {} ({})",
                snap.accepted,
                clean_term(&snap.message)
            );
            println!("Bridge Nullifier      : {}", snap.nullifier);
            println!("Pending Outbox        : {}", snap.pending_outbox);
            println!("Delivered Count       : {}", snap.delivered_count);
            if !snap.accepted {
                process::exit(1);
            }
        }
        Err(e) => fail(&format!("submit-locality-bridge failed: {e}")),
    }
}

/// `xcr-cli locality-bridge-status --contract-id <64-hex>` (or `--hashlock <64-hex>`):
/// queries the settlement status of a cross-zone locality bridge nullifier
/// (`NodeRpcRequest::GetLocalityBridgeStatus`, tag `240`).
pub(crate) fn cmd_locality_bridge_status(opts: &CliOpts) {
    let raw_hex = if !opts.contract_id_hex.trim().is_empty() {
        opts.contract_id_hex.trim()
    } else if !opts.hashlock_hex.trim().is_empty() {
        opts.hashlock_hex.trim()
    } else if !opts.query_arg.trim().is_empty() {
        opts.query_arg.trim()
    } else {
        fail("locality-bridge-status requires `--contract-id <64-hex>` (or `--query <64-hex>`)")
    };
    let nf_bytes = xcr_sdk::hex_decode_array::<32>(raw_hex)
        .unwrap_or_else(|| fail("locality-bridge-status: nullifier must be 64 hex characters"));
    let nullifier = Hash32::from_bytes(nf_bytes);
    match opts.call_rpc(|peer| cli_get_locality_bridge_status(nullifier, peer)) {
        Ok(snap) => {
            println!(
                "Bridge Status Accepted: {} ({})",
                snap.accepted,
                clean_term(&snap.message)
            );
            println!("Bridge Nullifier      : {}", snap.nullifier);
            println!("Pending Outbox        : {}", snap.pending_outbox);
            println!("Delivered Count       : {}", snap.delivered_count);
        }
        Err(e) => fail(&format!("locality-bridge-status failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn light_sync_anchor_text_round_trips_and_validates_fields() {
        let anchor = LightSyncAnchor {
            epoch: 525_600,
            state_root: Hash32::from_bytes([0xab; 32]),
            committee_root: Hash32::from_bytes([0xcd; 32]),
            min_quorum: 7,
        };
        let encoded = format_light_sync_anchor_text(&anchor);
        let decoded = parse_light_sync_anchor_text(&encoded).unwrap();
        assert_eq!(decoded, anchor);

        assert!(parse_light_sync_anchor_text("epoch=10\nstate_root=00\n").is_err());
        assert!(parse_light_sync_anchor_text("epoch=abc\n").is_err());
    }
}
