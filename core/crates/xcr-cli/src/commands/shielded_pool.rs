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

//! Quantum-safe shielded pool commands.

use std::collections::BTreeMap;
use std::fs;

use xcr_cli::pq_wallet::{
    EmergencyPoolExitRequest, EraMigrationRevivalRequest, PoolScanOptions, WIRE_OMR_PARAMS,
    cli_fetch_omr_digest_chunked, cli_pool_audit, cli_pool_keys, cli_pool_received,
    cli_pool_scan_with_options, cli_pool_send, cli_pool_shield, cli_pool_unshield,
    cli_submit_omr_hint_chunked, consolidate_notes_batched, derive_omr_keys,
    emergency_exit_pool_note, fetch_omr_digest, load_wallet_birthday_epoch, recover_omr_digest,
    revive_retired_era_note, set_wallet_birthday_epoch, submit_omr_detection_key,
};
use xcr_p2p::rpc::{
    NodeRpcResponse, OMR_PARAMS_PROFILE_PRODUCTION, OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP,
};
use xcr_primitives::{Address, Amount, EpochId, Hash32, MIN_BASE_FEE_BITS};
use xcr_sdk::{hex_decode, hex_decode_array, parse_payable_address};
use xcr_stark_circuits::pool::{
    EmergencyExitOpening, Note, SunsetTrigger, TurnstileSunsetCondition, digest_from_bytes,
};
use xcr_stark_circuits::pool_air::NullifierGapWitness;
use xcr_stark_circuits::pool_tx::address_from_uri;

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli pool-keys`.
pub(crate) fn cmd_pool_keys(opts: &CliOpts) {
    match cli_pool_keys(&opts.wallet_path) {
        Ok((address, ivk, fvk)) => {
            println!("Shielded address (share to get paid privately):\n  {address}");
            println!("Incoming viewing key (sees payments received, cannot spend):\n  {ivk}");
            println!("Full viewing key (sees balance and history, cannot spend):\n  {fvk}");
        }
        Err(e) => fail(&format!("pool-keys failed: {e}")),
    };
}

/// `xcr-cli pool-balance` / `xcr-cli pool-audit`.
pub(crate) fn cmd_pool_balance(opts: &CliOpts) {
    let cmd = opts.cmd.as_str();
    let view = if cmd == "pool-audit" {
        opts.call_rpc(|peer| cli_pool_audit(&opts.viewing_key, peer))
    } else {
        let mut scan_opts = PoolScanOptions::standard();
        if let Some(ep) = opts.birthday_epoch {
            scan_opts.birthday_epoch = Some(ep);
            if opts.start_index > 0 {
                scan_opts.birthday_start_index = Some(opts.start_index);
            }
        } else if let Ok(Some((ep, start_idx))) = load_wallet_birthday_epoch(&opts.wallet_path) {
            scan_opts.birthday_epoch = Some(ep);
            if start_idx > 0 {
                scan_opts.birthday_start_index = Some(start_idx);
            }
        }
        opts.call_rpc(|peer| cli_pool_scan_with_options(&opts.wallet_path, peer, &scan_opts))
    };
    match view {
        Ok(v) => {
            for (note, pos, spent) in &v.notes {
                let state = match spent {
                    Some(true) => "spent",
                    Some(false) => "unspent",
                    None => "received",
                };
                println!(
                    "  note #{pos}: {} ({state}){}",
                    Amount::from_bits(u128::from(note.value)).format_symbolic(),
                    if note.memo.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " memo: {}",
                            clean_term(&String::from_utf8_lossy(&note.memo))
                        )
                    }
                );
            }
            if v.notes.iter().all(|(_, _, s)| s.is_some()) {
                println!(
                    "Unspent  : {}",
                    Amount::from_bits(v.unspent_value()).format_symbolic()
                );
            } else {
                println!(
                    "Received : {}",
                    Amount::from_bits(v.received_value()).format_symbolic()
                );
            }
            println!(
                "Pool total: {} in {} notes",
                v.pool_balance.format_symbolic(),
                v.tree.len()
            );
        }
        Err(e) => fail(&format!("{cmd} failed: {e}")),
    }
}

/// Why `pool-shield` can't work on `network` with this release, if it can't: returns
/// `SHIELDED_DEPOSITS_CLOSED` only if no entry in `network`'s rule schedule opens shielded-pool
/// deposits. On Mainnet, deposits ship open from Epoch 0 (`CLAIM-PRIV-04`).
fn shield_refusal(network: xcr_consensus::NetworkProfile) -> Option<&'static str> {
    (!xcr_consensus::RuleSchedule::for_network(network).shielded_pool_deposits_scheduled())
        .then_some(xcr_consensus::SHIELDED_DEPOSITS_CLOSED)
}

/// `xcr-cli pool-shield` / `pool-send` / `pool-unshield`.
pub(crate) fn cmd_pool_shield(opts: &CliOpts) {
    let cmd = opts.cmd.as_str();
    let Some(amount) = opts.amount_override else {
        fail("pass --amount <XCR>");
    };
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let result = match cmd {
        "pool-shield" => {
            if let Some(closed) = shield_refusal(xcr_cli::cli_network()) {
                fail(&format!("pool-shield: {closed}"));
            }
            opts.call_rpc(|peer| cli_pool_shield(&opts.wallet_path, amount, fee, peer))
        }
        "pool-send" => opts.call_rpc(|peer| {
            cli_pool_send(
                &opts.wallet_path,
                &opts.recipient,
                amount,
                &opts.memo,
                fee,
                peer,
            )
        }),
        _ => {
            // `HI-30`: Unlock BEFORE resolving handles so `SlotRole::Decoy` pins against
            // `<wallet>.decoy.handlepins` via `handle_pins_anchor_for_role` and never reads or
            // pollutes primary `<wallet>.handlepins`.
            let unlocked = opts
                .unlock_wallet()
                .unwrap_or_else(|e| fail(&format!("{cmd} failed opening wallet: {e}")));
            let pin_anchor =
                xcr_cli::handle_pins_anchor_for_role(opts.wallet_path.path(), unlocked.role());
            opts.call_rpc(|peer| {
                xcr_cli::cli_resolve_account_address_for_seed(
                    unlocked.network_seed(),
                    Some(pin_anchor.as_path()),
                    &opts.recipient,
                    peer,
                )
                .and_then(|to| cli_pool_unshield(&opts.wallet_path, to, amount, fee, peer))
            })
        }
    };
    match result {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            message,
            ..
        }) => {
            println!("{}", clean_term(&message));
            if cmd != "pool-shield" {
                println!("Tx ID: {contract_id}");
                println!("The recipient checks it with `xcr-cli pool-status --to {contract_id}`.");
            }
        }
        // The node's own reason, as it gave it (for a deposit before the pool opens on this
        // network: `SHIELDED_DEPOSITS_CLOSED`).
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
            fail(&format!("{cmd} refused: {}", clean_term(&message)))
        }
        Ok(other) => fail(&format!(
            "{cmd} refused: {}",
            clean_term(&format!("{other:?}"))
        )),
        Err(e) => fail(&format!("{cmd} failed: {e}")),
    }
}

/// `xcr-cli pool-status --to <TX_ID>`: where a private payment stands, and what it paid this
/// wallet (`docs/CONSENSUS_PONC.md` §4.3.1).
pub(crate) fn cmd_pool_status(opts: &CliOpts) {
    let Some(tx_id) = xcr_cli::pq_wallet::parse_pool_tx_id(&opts.recipient) else {
        fail("pass --to <TX_ID> (64 hex digits, as pool-send prints it)");
    };
    match opts.call_rpc(|peer| cli_pool_received(&opts.wallet_path, tx_id, peer)) {
        Ok((status, paid)) => {
            println!("State : {} (epoch {})", status.label(), status.epoch);
            match paid {
                Some(bits) if bits > 0 => println!(
                    "Paid to this wallet: {}{}",
                    Amount::from_bits(bits).format_symbolic(),
                    if status.state == xcr_p2p::POOL_SPEND_SETTLED {
                        ""
                    } else {
                        " (spendable after the next seal)"
                    }
                ),
                Some(_) => println!("Nothing in it is for this wallet."),
                None => {}
            }
        }
        Err(e) => fail(&format!("pool-status failed: {e}")),
    }
}

/// `xcr-cli pool-target [--amount <XCR>]`: the private balance auto-shield tops up to
/// (`docs/ZK_COMPLIANCE.md` §2, `HI-30`). Without `--amount` it shows the target; 0 turns
/// auto-shield off. Routes through decoy-safe `cli_load_pool_target` / `cli_save_pool_target`.
pub(crate) fn cmd_pool_target(opts: &CliOpts) {
    use xcr_cli::private_default::{cli_load_pool_target, cli_save_pool_target};
    let wallet_path = &opts.wallet_path;
    if let Some(target) = opts.amount_override
        && let Err(e) = cli_save_pool_target(wallet_path, target)
    {
        fail(&format!("pool-target failed: {e}"));
    }
    match cli_load_pool_target(wallet_path) {
        Ok(Some(t)) if t.is_zero() => println!("Auto-shield: off (target 0)"),
        Ok(Some(t)) => println!("Private balance target: {}", t.format_symbolic()),
        Ok(None) => println!("Private balance target: your Pocket's daily limit (the default)"),
        Err(e) => fail(&format!("pool-target failed: {e}")),
    }
}

/// `xcr-cli set-birthday-epoch [--birthday-epoch <E>] [--start-index <N>]`: sets or inspects the
/// wallet's persisted shielded-pool & stealth birthday epoch (`[S5-E2]`, `[S5-E3]`).
pub(crate) fn cmd_set_birthday_epoch(opts: &CliOpts) {
    if let Some(epoch) = opts.birthday_epoch {
        if let Err(e) = set_wallet_birthday_epoch(&opts.wallet_path, epoch, opts.start_index) {
            fail(&format!("set-birthday-epoch failed: {e}"));
        }
        println!("Wallet            : {}", opts.wallet_path.display());
        println!("Birthday Epoch    : {epoch}");
        println!("Start Note Cursor : {}", opts.start_index);
        println!(
            "Future `pool-balance`, `scan`, and `claim-stealth` runs will skip pre-birthday history."
        );
    } else {
        match load_wallet_birthday_epoch(&opts.wallet_path) {
            Ok(Some((epoch, start_idx))) => {
                println!("Wallet            : {}", opts.wallet_path.display());
                println!("Birthday Epoch    : {epoch}");
                println!("Start Note Cursor : {start_idx}");
            }
            Ok(None) => {
                println!("Wallet            : {}", opts.wallet_path.display());
                println!(
                    "Birthday Epoch    : not set (set with `xcr-cli set-birthday-epoch --wallet {} --birthday-epoch <EPOCH>`)",
                    opts.wallet_path.display()
                );
            }
            Err(e) => fail(&format!("set-birthday-epoch failed: {e}")),
        }
    }
}

/// `xcr-cli consolidate-pool [--target-notes N] [--batch-size N]`: consolidates fragmented
/// unspent shielded notes in parallel `O(log2(N))` epoch waves (`[S5-C2]`).
pub(crate) fn cmd_consolidate_pool(opts: &CliOpts) {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    match opts.call_rpc(|peer| {
        consolidate_notes_batched(
            &opts.wallet_path,
            fee,
            opts.target_notes,
            opts.batch_size,
            peer,
        )
    }) {
        Ok((view, report)) => {
            println!("Batched Shielded Pool Consolidation Complete");
            println!("Waves Executed      : {}", report.waves);
            println!("Merge Txs Submitted : {}", report.transactions_submitted);
            println!("Notes Merged        : {}", report.notes_merged);
            println!(
                "Remaining Unspent   : {} note(s)",
                report.remaining_unspent_notes
            );
            println!(
                "Unspent Pool Balance: {}",
                Amount::from_bits(view.unspent_value()).format_symbolic()
            );
        }
        Err(e) => fail(&format!("consolidate-pool failed: {e}")),
    }
}

fn parse_kv_file(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("malformed key=value line `{line}`"));
        };
        map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
    }
    Ok(map)
}

fn req_field<'a>(map: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, String> {
    map.get(key)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required field `{key}`"))
}

fn parse_u64_pair(text: &str, label: &str) -> Result<(u64, u64), String> {
    let (a, b) = text
        .split_once(':')
        .or_else(|| text.split_once(','))
        .ok_or_else(|| format!("{label} must be `<lo>:<hi>` (two decimal u64s)"))?;
    let lo = a
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{label} first u64 invalid: `{a}`"))?;
    let hi = b
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("{label} second u64 invalid: `{b}`"))?;
    Ok((lo, hi))
}

/// Parses an [`EraMigrationRevivalRequest`] from a key=value manifest file (`--request-file`)
/// with optional CLI overrides (`[S5-E1]`).
pub(crate) fn parse_revival_request_text(
    text: &str,
    position_override: Option<u64>,
    active_era_override: Option<u32>,
    recipient_override: &str,
    memo_override: &str,
) -> Result<EraMigrationRevivalRequest, String> {
    let map = parse_kv_file(text)?;

    let parse_rpo = |hex: &str, label: &str| {
        let bytes = hex_decode_array::<32>(hex.trim())
            .ok_or_else(|| format!("{label} must be 64 hex characters"))?;
        digest_from_bytes(&bytes)
            .ok_or_else(|| format!("{label} is not a canonical Goldilocks RPO digest"))
    };
    let parse_r3 = |hex: &str, label: &str| {
        let bytes = hex_decode_array::<24>(hex.trim())
            .ok_or_else(|| format!("{label} must be 48 hex characters (3 Goldilocks limbs)"))?;
        let mut padded = [0u8; 32];
        padded[..24].copy_from_slice(&bytes);
        let d = digest_from_bytes(&padded)
            .ok_or_else(|| format!("{label} is not a canonical 3-limb Goldilocks tuple"))?;
        Ok::<_, String>([d[0], d[1], d[2]])
    };
    let parse_rpo_list = |csv: &str, label: &str| {
        csv.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|h| parse_rpo(h, label))
            .collect::<Result<Vec<_>, String>>()
    };

    let retired_global_position = match position_override {
        Some(pos) => pos,
        None => req_field(&map, "retired_global_position")?
            .parse::<u64>()
            .map_err(|_| String::from("invalid `retired_global_position` u64"))?,
    };
    let active_era = match active_era_override {
        Some(era) => era,
        None => req_field(&map, "active_era")?
            .parse::<u32>()
            .map_err(|_| String::from("invalid `active_era` u32"))?,
    };
    let owner = parse_rpo(req_field(&map, "note_owner")?, "note_owner")?;
    let value = req_field(&map, "note_value")?
        .parse::<u64>()
        .map_err(|_| String::from("invalid `note_value` u64 (bits)"))?;
    let r = parse_r3(req_field(&map, "note_r")?, "note_r")?;
    let asset_id = match map.get("note_asset_id").map(String::as_str) {
        Some(h) if !h.is_empty() => hex_decode_array::<32>(h)
            .ok_or_else(|| String::from("`note_asset_id` must be 64 hex characters"))?,
        _ => [0u8; 32],
    };
    let script_root = match map.get("note_script_root").map(String::as_str) {
        Some(h) if !h.is_empty() => hex_decode_array::<32>(h)
            .ok_or_else(|| String::from("`note_script_root` must be 64 hex characters"))?,
        _ => [0u8; 32],
    };
    let note_memo = match map.get("note_memo_hex").map(String::as_str) {
        Some(h) if !h.is_empty() => {
            hex_decode(h).ok_or_else(|| String::from("`note_memo_hex` must be valid hex"))?
        }
        _ => map
            .get("note_memo")
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default(),
    };
    let diversifier = match map.get("note_diversifier").map(String::as_str) {
        Some(h) if !h.is_empty() => hex_decode_array::<16>(h)
            .ok_or_else(|| String::from("`note_diversifier` must be 32 hex characters"))?,
        _ => [0u8; 16],
    };
    let old_note = Note {
        owner,
        value,
        r,
        memo: note_memo,
        asset_id,
        script_root,
        diversifier,
    };

    let retired_era_note_root = parse_rpo(
        req_field(&map, "retired_era_note_root")?,
        "retired_era_note_root",
    )?;
    let note_merkle_path =
        parse_rpo_list(req_field(&map, "note_merkle_path")?, "note_merkle_path")?;
    let retired_nullifier_root = parse_rpo(
        req_field(&map, "retired_nullifier_root")?,
        "retired_nullifier_root",
    )?;
    let gap_low = parse_u64_pair(req_field(&map, "gap_low")?, "gap_low")?;
    let gap_next = parse_u64_pair(req_field(&map, "gap_next")?, "gap_next")?;
    let gap_position = req_field(&map, "gap_position")?
        .parse::<u64>()
        .map_err(|_| String::from("invalid `gap_position` u64"))?;
    let gap_siblings = parse_rpo_list(req_field(&map, "gap_siblings")?, "gap_siblings")?;

    let recipient_str = if !recipient_override.trim().is_empty() {
        Some(recipient_override.trim())
    } else {
        map.get("recipient")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    };
    let recipient = match recipient_str {
        Some(uri) => Some(
            address_from_uri(uri)
                .ok_or_else(|| format!("invalid shielded `recipient` URI `{uri}`"))?,
        ),
        None => None,
    };
    let memo = if !memo_override.is_empty() {
        memo_override.as_bytes().to_vec()
    } else {
        map.get("memo")
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default()
    };

    Ok(EraMigrationRevivalRequest {
        old_note,
        retired_global_position,
        active_era,
        retired_era_note_root,
        note_merkle_path,
        retired_nullifier_root,
        gap_witness: NullifierGapWitness {
            low: gap_low,
            next: gap_next,
            position: gap_position,
            siblings: gap_siblings,
        },
        recipient,
        memo,
    })
}

/// `xcr-cli revive-retired-note --request-file <PATH> [--position N] [--active-era N]
/// [--to <shielded_uri>] [--memo <text>]`: proves and submits an unspent retired-era note
/// revival (`SubmitEraMigrationRevival`, `[S5-E1]`).
pub(crate) fn cmd_revive_retired_note(opts: &CliOpts) {
    let Some(ref path) = opts.request_file else {
        fail("pass `--request-file <PATH>` describing the retired-era note and gap witness");
    };
    let text = fs::read_to_string(path).unwrap_or_else(|e| {
        fail(&format!(
            "revive-retired-note failed reading {}: {e}",
            path.display()
        ))
    });
    let req = parse_revival_request_text(
        &text,
        opts.note_position,
        opts.active_era,
        &opts.recipient,
        &opts.memo,
    )
    .unwrap_or_else(|e| fail(&format!("revive-retired-note invalid request: {e}")));

    match opts.call_rpc(|peer| revive_retired_era_note(&opts.wallet_path, &req, peer)) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!("Retired-Era Note Revived : {}", clean_term(&message));
            println!("Tx ID                    : {contract_id}");
            println!("Active Pool Era          : {}", req.active_era);
            println!("WAL State Root           : {new_state_root}");
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => fail(&format!(
            "revive-retired-note refused: {}",
            clean_term(&message)
        )),
        Ok(other) => fail(&format!(
            "revive-retired-note unexpected reply: {}",
            clean_term(&format!("{other:?}"))
        )),
        Err(e) => fail(&format!("revive-retired-note failed: {e}")),
    }
}

fn parse_sunset_trigger(raw: &str) -> Result<SunsetTrigger, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "cryptographic_sunset" | "cryptographic-sunset" => {
            Ok(SunsetTrigger::CryptographicSunset)
        }
        "2" | "user_suite03_exit" | "user-suite03-exit" | "suite03" => {
            Ok(SunsetTrigger::UserSuite03Exit)
        }
        "3" | "emergency_turnstile_freeze" | "emergency-turnstile-freeze" | "freeze" => {
            Ok(SunsetTrigger::EmergencyTurnstileFreeze)
        }
        other => Err(format!(
            "unknown sunset `trigger` `{other}`; expected 1/cryptographic_sunset, 2/user_suite03_exit, or 3/emergency_turnstile_freeze"
        )),
    }
}

fn parse_transparent_address(raw: &str) -> Result<Address, String> {
    if let Some(a) = parse_payable_address(raw.trim()) {
        return Ok(a);
    }
    if let Some(bytes) = hex_decode_array::<32>(raw.trim()) {
        return Ok(Address::from_bytes(bytes));
    }
    Err(format!(
        "invalid transparent recipient `{raw}` (expected `address:...` or 64-hex)"
    ))
}

/// Parses a Suite `0x03` [`EmergencyPoolExitRequest`] from a key=value manifest file
/// (`--request-file`) with optional CLI overrides (`[S5-E1]`).
pub(crate) fn parse_emergency_exit_request_text(
    text: &str,
    position_override: Option<u64>,
    amount_override: Option<Amount>,
    recipient_override: &str,
) -> Result<EmergencyPoolExitRequest, String> {
    let map = parse_kv_file(text)?;

    let parse_rpo = |hex: &str, label: &str| {
        let bytes = hex_decode_array::<32>(hex.trim())
            .ok_or_else(|| format!("{label} must be 64 hex characters"))?;
        digest_from_bytes(&bytes)
            .ok_or_else(|| format!("{label} is not a canonical Goldilocks RPO digest"))
    };
    let parse_r3 = |hex: &str, label: &str| {
        let bytes = hex_decode_array::<24>(hex.trim())
            .ok_or_else(|| format!("{label} must be 48 hex characters (3 Goldilocks limbs)"))?;
        let mut padded = [0u8; 32];
        padded[..24].copy_from_slice(&bytes);
        let d = digest_from_bytes(&padded)
            .ok_or_else(|| format!("{label} is not a canonical 3-limb Goldilocks tuple"))?;
        Ok::<_, String>([d[0], d[1], d[2]])
    };
    let parse_shake384 = |hex: &str, label: &str| {
        hex_decode_array::<48>(hex.trim())
            .ok_or_else(|| format!("{label} must be 96 hex characters (48-byte SHAKE256-384)"))
    };

    let trigger = parse_sunset_trigger(req_field(&map, "trigger")?)?;
    let sunset_epoch = req_field(&map, "sunset_epoch")?
        .parse::<u64>()
        .map_err(|_| String::from("invalid `sunset_epoch` u64"))?;
    let frozen_pool_balance = req_field(&map, "frozen_pool_balance")?
        .parse::<u128>()
        .map_err(|_| String::from("invalid `frozen_pool_balance` u128 (bits)"))?;
    let frozen_total_notes = req_field(&map, "frozen_total_notes")?
        .parse::<u64>()
        .map_err(|_| String::from("invalid `frozen_total_notes` u64"))?;
    let frozen_rpo_root = parse_rpo(req_field(&map, "frozen_rpo_root")?, "frozen_rpo_root")?;
    let frozen_backup_root =
        parse_shake384(req_field(&map, "frozen_backup_root")?, "frozen_backup_root")?;

    let global_position = match position_override {
        Some(pos) => pos,
        None => req_field(&map, "global_position")?
            .parse::<u64>()
            .map_err(|_| String::from("invalid `global_position` u64"))?,
    };
    let note_value = match amount_override {
        Some(amt) => u64::try_from(amt.bits())
            .map_err(|_| String::from("--amount exceeds shielded note u64 bit limit"))?,
        None => req_field(&map, "note_value")?
            .parse::<u64>()
            .map_err(|_| String::from("invalid `note_value` u64 (bits)"))?,
    };
    let asset_id = match map.get("asset_id").map(String::as_str) {
        Some(h) if !h.is_empty() => Hash32::from_bytes(
            hex_decode_array::<32>(h)
                .ok_or_else(|| String::from("`asset_id` must be 64 hex characters"))?,
        ),
        _ => Hash32::ZERO,
    };
    let recipient_raw = if !recipient_override.trim().is_empty() {
        recipient_override.trim()
    } else {
        req_field(&map, "recipient")?
    };
    let recipient = parse_transparent_address(recipient_raw)?;
    let fee_bits = match map.get("fee_bits").map(String::as_str) {
        Some(s) if !s.is_empty() => s
            .parse::<u128>()
            .map_err(|_| String::from("invalid `fee_bits` u128"))?,
        _ => MIN_BASE_FEE_BITS,
    };

    let opening_kind = map
        .get("opening_kind")
        .map(String::as_str)
        .unwrap_or("suite03_backup_root")
        .trim()
        .to_ascii_lowercase();
    let opening = match opening_kind.as_str() {
        "suite03_backup_root" | "backup_root" | "1" => {
            let backup_salt = hex_decode_array::<32>(req_field(&map, "backup_salt")?)
                .ok_or_else(|| String::from("`backup_salt` must be 64 hex characters"))?;
            let backup_merkle_path = req_field(&map, "backup_merkle_path")?
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|h| parse_shake384(h, "backup_merkle_path"))
                .collect::<Result<Vec<_>, String>>()?;
            EmergencyExitOpening::Suite03BackupRoot {
                backup_salt,
                backup_merkle_path,
            }
        }
        "transparent_rpo" | "transparent_rpo_sunset" | "2" => {
            let ak_rpo = parse_rpo(req_field(&map, "ak_rpo")?, "ak_rpo")?;
            let nkc_rpo = parse_rpo(req_field(&map, "nkc_rpo")?, "nkc_rpo")?;
            let nk_rpo = match map.get("nk_rpo") {
                Some(v) => parse_rpo(v, "nk_rpo")?,
                None => parse_rpo(&"00".repeat(32), "nk_rpo")?,
            };
            let r_rpo = parse_r3(req_field(&map, "r_rpo")?, "r_rpo")?;
            let diversifier = match map.get("diversifier") {
                Some(v) => xcr_sdk::hex_decode_array::<16>(v.trim())
                    .ok_or_else(|| String::from("`diversifier` must be 32 hex chars"))?,
                None => [0u8; 16],
            };
            let ask_auth_proof = match map.get("ask_auth_proof") {
                Some(v) if !v.trim().is_empty() => xcr_sdk::hex_decode(v.trim())
                    .ok_or_else(|| String::from("`ask_auth_proof` must be valid hex"))?,
                _ => Vec::new(),
            };
            let spend_nullifier_rpo = parse_rpo(
                req_field(&map, "spend_nullifier_rpo")?,
                "spend_nullifier_rpo",
            )?;
            let note_merkle_path = req_field(&map, "note_merkle_path")?
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|h| parse_rpo(h, "note_merkle_path"))
                .collect::<Result<Vec<_>, String>>()?;
            EmergencyExitOpening::TransparentRpoSunsetOpening {
                ak_rpo,
                nkc_rpo,
                nk_rpo,
                r_rpo,
                diversifier,
                note_merkle_path,
                spend_nullifier_rpo,
                ask_auth_proof,
            }
        }
        other => {
            return Err(format!(
                "unknown `opening_kind` `{other}`; expected `suite03_backup_root` or `transparent_rpo`"
            ));
        }
    };
    let frozen_rpo_era = match map.get("frozen_rpo_era") {
        Some(v) => v
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid `frozen_rpo_era` `{v}`"))?,
        None => 0,
    };

    Ok(EmergencyPoolExitRequest {
        sunset: TurnstileSunsetCondition {
            trigger,
            sunset_epoch,
            frozen_pool_balance,
            frozen_total_notes,
            frozen_rpo_era,
            frozen_rpo_root,
            frozen_backup_root,
        },
        global_position,
        note_value,
        asset_id,
        recipient,
        fee: Amount::from_bits(fee_bits),
        opening,
    })
}

/// `xcr-cli emergency-exit-pool --request-file <PATH> [--position N] [--amount <XCR>]
/// [--to <address>]`: proves and submits a Suite `0x03` (`M31/QM31` + `SHAKE256-384`) emergency
/// shielded-pool exit (`SubmitEmergencyPoolExit`, `[S5-E1]`).
pub(crate) fn cmd_emergency_exit_pool(opts: &CliOpts) {
    let Some(ref path) = opts.request_file else {
        fail("pass `--request-file <PATH>` describing the sunset condition and commitment opening");
    };
    let text = fs::read_to_string(path).unwrap_or_else(|e| {
        fail(&format!(
            "emergency-exit-pool failed reading {}: {e}",
            path.display()
        ))
    });
    let req = parse_emergency_exit_request_text(
        &text,
        opts.note_position,
        opts.amount_override,
        &opts.recipient,
    )
    .unwrap_or_else(|e| fail(&format!("emergency-exit-pool invalid request: {e}")));

    match opts.call_rpc(|peer| emergency_exit_pool_note(&opts.wallet_path, &req, peer)) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!("Suite 0x03 Emergency Exit : {}", clean_term(&message));
            println!("Tx ID                     : {contract_id}");
            println!("Recipient                 : {}", req.recipient);
            println!("Exited Amount             : {}", amount.format_symbolic());
            println!("WAL State Root            : {new_state_root}");
        }
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => fail(&format!(
            "emergency-exit-pool refused: {}",
            clean_term(&message)
        )),
        Ok(other) => fail(&format!(
            "emergency-exit-pool unexpected reply: {}",
            clean_term(&format!("{other:?}"))
        )),
        Err(e) => fail(&format!("emergency-exit-pool failed: {e}")),
    }
}

/// `xcr-cli pool-omr-hint [--from-epoch N] [--max-matches N]`: derives this wallet's PVW +
/// RNS-BFV Oblivious Message Retrieval [`xcr_crypto::omr::DetectionKey`] under [`WIRE_OMR_PARAMS`]
/// and submits it to a detector node (`SubmitOmrHint`, `[S5-E2]`, `C-C10`).
pub(crate) fn cmd_pool_omr_hint(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("pool-omr-hint failed: {e}")));
    let (_sk, _clue_key, detection_key) = derive_omr_keys(unlocked.network_seed(), WIRE_OMR_PARAMS)
        .unwrap_or_else(|e| fail(&format!("pool-omr-hint keygen failed: {e}")));
    let from_epoch = opts.from_epoch.or(opts.birthday_epoch).unwrap_or(0);
    let fee = opts
        .amount_override
        .unwrap_or_else(|| Amount::from_bits(MIN_BASE_FEE_BITS));
    match opts.call_rpc(|peer| {
        submit_omr_detection_key(peer, &detection_key, from_epoch, opts.omr_max_matches, fee)
    }) {
        Ok(sub) => {
            println!("OMR Hint Accepted : {}", sub.accepted);
            println!("Hint ID           : {}", sub.hint_id);
            println!("Ready At Epoch    : {}", sub.ready_at_epoch);
            println!("Message           : {}", clean_term(&sub.message));
        }
        Err(e) => fail(&format!("pool-omr-hint failed: {e}")),
    }
}

/// `xcr-cli pool-omr-digest --contract-id <64-hex-hint-id> [--from-epoch N] [--to-epoch N]`:
/// fetches a server-compressed RNS-BFV `b"XOMR"` oblivious message digest (`FetchOmrDigest`,
/// `[S5-E2]`, `C-C10`) and decrypts matching note indices locally with this wallet's OMR secret
/// key derived under [`WIRE_OMR_PARAMS`].
pub(crate) fn cmd_pool_omr_digest(opts: &CliOpts) {
    let hint_hex = opts.contract_id_hex.trim();
    let Some(bytes) = hex_decode_array::<32>(hint_hex) else {
        fail("pass `--contract-id <64-hex>` (the Hint ID printed by `pool-omr-hint`)");
    };
    let hint_id = Hash32::from_bytes(bytes);
    let from_epoch = opts.from_epoch.or(opts.birthday_epoch).unwrap_or(0);
    let to_epoch = opts.to_epoch.unwrap_or(from_epoch);
    let fetched = opts
        .call_rpc(|peer| fetch_omr_digest(peer, hint_id, from_epoch, to_epoch))
        .unwrap_or_else(|e| fail(&format!("pool-omr-digest failed: {e}")));
    println!("OMR Digest Found  : {}", fetched.found);
    println!("Hint ID           : {}", fetched.hint_id);
    println!(
        "Covered Epochs    : {} -> {}",
        fetched.covered_from_epoch, fetched.covered_to_epoch
    );
    println!("Digest Bytes      : {}", fetched.digest_bytes.len());
    if fetched.found && !fetched.digest_bytes.is_empty() && opts.wallet_path.exists() {
        let unlocked = opts
            .unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("pool-omr-digest failed unlocking wallet: {e}")));
        let (sk, _, _) = derive_omr_keys(unlocked.network_seed(), WIRE_OMR_PARAMS)
            .unwrap_or_else(|e| fail(&format!("pool-omr-digest keygen failed: {e}")));
        match recover_omr_digest(&sk, &fetched.digest_bytes) {
            Ok(msgs) => {
                println!("Recovered Matches : {}", msgs.len());
                for m in msgs {
                    println!("  index #{}: {} payload byte(s)", m.index, m.payload.len());
                }
            }
            Err(e) => fail(&format!("pool-omr-digest local recovery failed: {e}")),
        }
    }
}

/// Parses a production OMR parameter profile name (`production` / `production-low-fp`, `CR-12`),
/// failing closed on unknown profiles.
pub(crate) fn parse_omr_production_profile(
    raw: &str,
) -> Result<(u8, &'static str, xcr_crypto::omr::OmrParams), String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "production" | "prod" | "1" => Ok((
            OMR_PARAMS_PROFILE_PRODUCTION,
            "production",
            xcr_crypto::omr::OmrParams::PRODUCTION,
        )),
        "production-low-fp" | "low-fp" | "2" => Ok((
            OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP,
            "production-low-fp",
            xcr_crypto::omr::OmrParams::PRODUCTION_LOW_FP,
        )),
        other => Err(format!(
            "unknown OMR production profile `{}`; expected `production` or `production-low-fp`",
            clean_term(other)
        )),
    }
}

/// `xcr-cli omr-register-chunked [--profile production|production-low-fp] [--max-matches N]`:
/// derives this wallet's production RNS-BFV OMR [`xcr_crypto::omr::DetectionKey`] and uploads its
/// `XOMRK2` PRG-compressed representation in `<= 512 KiB` chunks via
/// [`cli_submit_omr_hint_chunked`] (`SubmitOmrHintChunk`, tag `223`, `CR-12`).
pub(crate) fn cmd_omr_register_chunked(opts: &CliOpts) {
    let profile_raw = opts
        .omr_profile
        .as_deref()
        .or(opts.scheme_arg.as_deref())
        .unwrap_or("production");
    let (profile_id, profile_label, params) = parse_omr_production_profile(profile_raw)
        .unwrap_or_else(|e| fail(&format!("omr-register-chunked failed: {e}")));
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("omr-register-chunked failed: {e}")));
    let (_sk, _clue_key, detection_key) = derive_omr_keys(unlocked.network_seed(), params)
        .unwrap_or_else(|e| fail(&format!("omr-register-chunked keygen failed: {e}")));
    match opts.call_rpc(|peer| {
        cli_submit_omr_hint_chunked(peer, &detection_key, opts.omr_max_matches, profile_id)
    }) {
        Ok(sub) => {
            println!(
                "OMR Chunked Hint  : accepted={} complete={}",
                sub.accepted, sub.complete
            );
            println!("Hint ID           : {}", sub.hint_id);
            println!("Profile           : {profile_label} (id={profile_id})");
            println!(
                "Chunks Uploaded   : {}/{} ({} bytes XOMRK2)",
                sub.received_chunks, sub.total_chunks, sub.total_bytes
            );
            println!("Message           : {}", clean_term(&sub.message));
        }
        Err(e) => fail(&format!("omr-register-chunked failed: {e}")),
    }
}

/// `xcr-cli omr-fetch-chunked --contract-id <64-hex-hint-id> [--epoch N] [--profile production|production-low-fp]`:
/// fetches and reassembles a chunked production `b"XOMR"` OMR digest via
/// [`cli_fetch_omr_digest_chunked`] (`FetchOmrDigestChunk`, tag `224`, `CR-12`), and decrypts
/// matching note indices locally when `--wallet` is present.
pub(crate) fn cmd_omr_fetch_chunked(opts: &CliOpts) {
    let hint_hex = opts.contract_id_hex.trim();
    let Some(bytes) = hex_decode_array::<32>(hint_hex) else {
        fail("pass `--contract-id <64-hex>` (the Hint ID printed by `omr-register-chunked`)");
    };
    let hint_id = Hash32::from_bytes(bytes);
    let epoch = EpochId(opts.birthday_epoch.or(opts.from_epoch).unwrap_or(0));
    let profile_raw = opts
        .omr_profile
        .as_deref()
        .or(opts.scheme_arg.as_deref())
        .unwrap_or("production");
    let (_profile_id, _profile_label, params) = parse_omr_production_profile(profile_raw)
        .unwrap_or_else(|e| fail(&format!("omr-fetch-chunked failed: {e}")));
    let fetched = opts
        .call_rpc(|peer| cli_fetch_omr_digest_chunked(peer, epoch, hint_id))
        .unwrap_or_else(|e| fail(&format!("omr-fetch-chunked failed: {e}")));
    println!("OMR Digest Found  : {}", fetched.found);
    println!("Epoch             : {}", fetched.epoch.0);
    println!("Hint ID           : {}", fetched.hint_id);
    println!(
        "Total Chunks      : {} ({} payload bytes, {} digest bytes)",
        fetched.total_chunks,
        fetched.payload_bytes,
        fetched.digest_bytes.len()
    );
    if fetched.found && !fetched.digest_bytes.is_empty() && opts.wallet_path.exists() {
        let unlocked = opts
            .unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("omr-fetch-chunked failed unlocking wallet: {e}")));
        let (sk, _, _) = derive_omr_keys(unlocked.network_seed(), params)
            .unwrap_or_else(|e| fail(&format!("omr-fetch-chunked keygen failed: {e}")));
        match recover_omr_digest(&sk, &fetched.digest_bytes) {
            Ok(msgs) => {
                println!("Recovered Matches : {}", msgs.len());
                for m in msgs {
                    println!("  index #{}: {} payload byte(s)", m.index, m.payload.len());
                }
            }
            Err(e) => fail(&format!("omr-fetch-chunked local recovery failed: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::NetworkProfile;

    /// Proves CLAIM-PRIV-04: on Mainnet the wallet allows shielded deposits from genesis; on the
    /// practice network and a local devnet it also goes ahead.
    #[test]
    fn pool_shield_allows_deposits_on_mainnet_from_genesis() {
        assert!(
            xcr_consensus::RuleSchedule::for_network(NetworkProfile::Mainnet)
                .rules_at(xcr_primitives::EpochId(0))
                .shielded_pool_deposits
        );
        assert_eq!(shield_refusal(NetworkProfile::Mainnet), None);
        assert_eq!(shield_refusal(NetworkProfile::TestnetBeta), None);
        assert_eq!(shield_refusal(NetworkProfile::LocalDevnet), None);
    }

    #[test]
    fn revival_and_emergency_exit_request_parsers_round_trip_valid_manifests() {
        let zero32 = "00".repeat(32);
        let zero24 = "00".repeat(24);
        let zero48 = "00".repeat(48);
        let rev_txt = format!(
            "retired_global_position=7\n\
             active_era=1\n\
             note_owner={zero32}\n\
             note_value=500000\n\
             note_r={zero24}\n\
             note_diversifier={div_hex}\n\
             retired_era_note_root={zero32}\n\
             note_merkle_path={zero32},{zero32}\n\
             retired_nullifier_root={zero32}\n\
             gap_low=1:2\n\
             gap_next=3:4\n\
             gap_position=9\n\
             gap_siblings={zero32}\n\
             memo=cold-storage\n",
            div_hex = "a5".repeat(16),
        );
        let rev = parse_revival_request_text(&rev_txt, None, None, "", "").unwrap();
        assert_eq!(rev.retired_global_position, 7);
        assert_eq!(rev.active_era, 1);
        assert_eq!(rev.old_note.value, 500_000);
        assert_eq!(rev.old_note.diversifier, [0xa5; 16]);
        assert_eq!(rev.note_merkle_path.len(), 2);
        assert_eq!(rev.gap_witness.low, (1, 2));
        assert_eq!(rev.gap_witness.next, (3, 4));
        assert_eq!(rev.memo, b"cold-storage");

        // Malformed note_diversifier and malformed numeric fields fail closed.
        let bad_div = rev_txt.replace(&"a5".repeat(16), "abcd");
        assert!(parse_revival_request_text(&bad_div, None, None, "", "").is_err());
        let bad_val = rev_txt.replace("note_value=500000", "note_value=500k");
        assert!(parse_revival_request_text(&bad_val, None, None, "", "").is_err());

        let recip_hex = "11".repeat(32);
        let exit_txt = format!(
            "trigger=user_suite03_exit\n\
             sunset_epoch=999999\n\
             frozen_pool_balance=1000000000000000\n\
             frozen_total_notes=42\n\
             frozen_rpo_root={zero32}\n\
             frozen_backup_root={zero48}\n\
             global_position=4294967300\n\
             note_value=123456\n\
             recipient={recip_hex}\n\
             opening_kind=suite03_backup_root\n\
             backup_salt={zero32}\n\
             backup_merkle_path={zero48},{zero48}\n"
        );
        let exit = parse_emergency_exit_request_text(&exit_txt, None, None, "").unwrap();
        assert_eq!(exit.sunset.trigger, SunsetTrigger::UserSuite03Exit);
        assert_eq!(exit.global_position, 4_294_967_300);
        assert_eq!(exit.note_value, 123_456);
        assert_eq!(exit.recipient, Address::from_bytes([0x11; 32]));
        assert!(matches!(
            exit.opening,
            EmergencyExitOpening::Suite03BackupRoot {
                ref backup_merkle_path,
                ..
            } if backup_merkle_path.len() == 2
        ));
    }

    #[test]
    fn wire_omr_detection_key_fits_wire_cap_and_recovers_xomr_digest() {
        let (sk, clue_key, detection_key) = derive_omr_keys(&[0x61; 32], WIRE_OMR_PARAMS).unwrap();
        let (_, decoy_clue_key, _) = derive_omr_keys(&[0x62; 32], WIRE_OMR_PARAMS).unwrap();
        let dk_bytes = detection_key.to_bytes();
        assert!(dk_bytes.starts_with(b"XOMR"));
        assert!(dk_bytes.len() <= xcr_p2p::rpc::MAX_OMR_CLUE_KEY_BYTES);

        let decoy = xcr_crypto::omr::build_item_from_seed(
            &decoy_clue_key,
            0,
            b"other-wallet".to_vec(),
            [0x22; 32],
        )
        .expect("build decoy OMR item");
        let mine = xcr_crypto::omr::build_item_from_seed(
            &clue_key,
            1,
            b"cli-omr-hit!".to_vec(),
            [0x11; 32],
        )
        .expect("build matching OMR item");
        let digest =
            xcr_crypto::omr::detect_and_compress(&detection_key, &[decoy, mine], 4, [0x33; 32])
                .expect("RNS-BFV OMR detect_and_compress");
        let digest_bytes = digest.to_bytes();
        assert!(digest_bytes.starts_with(b"XOMR"));
        let recovered = recover_omr_digest(&sk, &digest_bytes).expect("recover matching note");
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].index, 1);
        assert_eq!(recovered[0].payload, b"cli-omr-hit!");

        // Forged non-XOMR bytes fail closed.
        assert!(recover_omr_digest(&sk, b"NOT_XOMR_BYTES").is_err());
    }

    #[test]
    fn omr_production_profile_parser_accepts_canonical_and_rejects_unknown() {
        let (id1, lbl1, p1) = parse_omr_production_profile("production").unwrap();
        assert_eq!(id1, OMR_PARAMS_PROFILE_PRODUCTION);
        assert_eq!(lbl1, "production");
        assert_eq!(p1, xcr_crypto::omr::OmrParams::PRODUCTION);

        let (id2, lbl2, p2) = parse_omr_production_profile("production-low-fp").unwrap();
        assert_eq!(id2, OMR_PARAMS_PROFILE_PRODUCTION_LOW_FP);
        assert_eq!(lbl2, "production-low-fp");
        assert_eq!(p2, xcr_crypto::omr::OmrParams::PRODUCTION_LOW_FP);

        assert!(parse_omr_production_profile("wire").is_err());
        assert!(parse_omr_production_profile("bogus").is_err());
    }

    #[test]
    fn hi30_pool_target_decoy_never_reads_or_overwrites_primary_target() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_hi30_pooltarget_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("owner.wallet");
        let real_seed = xcr_sdk::new_master_seed();
        let real_wf = xcr_cli::WalletFile::with_passphrase(
            &wallet_path,
            xcr_secrets::ZeroizingPassphrase::from("real-pass-pool"),
        );
        xcr_wallet::save_wallet_seed(&real_wf, &real_seed).unwrap();
        let _ =
            xcr_cli::duress_pin::set_duress_pin(&wallet_path, "real-pass-pool", "87654321", None)
                .unwrap();

        let target = Amount::from_credits(75).unwrap();
        xcr_cli::private_default::cli_save_pool_target(&real_wf, target).unwrap();
        assert_eq!(
            xcr_cli::private_default::cli_load_pool_target(&real_wf).unwrap(),
            Some(target)
        );

        let decoy_wf = xcr_cli::WalletFile::with_passphrase(
            &wallet_path,
            xcr_secrets::ZeroizingPassphrase::from("87654321"),
        );
        assert_eq!(
            xcr_cli::private_default::cli_load_pool_target(&decoy_wf).unwrap(),
            None
        );
        xcr_cli::private_default::cli_save_pool_target(&decoy_wf, Amount::ZERO).unwrap();
        assert_eq!(
            xcr_cli::private_default::cli_load_pool_target(&real_wf).unwrap(),
            Some(target)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
