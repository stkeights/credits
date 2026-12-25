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

//! Multi-recipient heartbeat legacy splits. Living plans are never shown to beneficiaries.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use crate::guardian::authorize_vault_recovery_with_pubkey;
use crate::node_rpc::{PersistentRpcChannel, rpc_call};
use crate::payments::PaymentsCtx;
use crate::pq_wallet::{
    cli_pool_legacy_sweep, export_legacy_sweep_key_with_seed, pool_spending_key,
};
use crate::wallet_file::WalletFile;
use crate::{cli_sidecar_path, resolve_recipient_destination};
use xcr_crypto::{StealthMetaAddress, os_random_16, os_random_32};
use xcr_p2p::{
    FinalizedLegacyEntryWire, LegacyCancelClaimWire, LegacyOwnerStatusWire, LegacySetPolicyWire,
    LegacyStatusQueryWire, MAX_FINALIZED_LEGACY_PAGE, NodeRpcRequest, NodeRpcResponse,
    ProofOfLifeWire,
};
use xcr_primitives::{
    Address, Amount, EpochId, LEGACY_BPS_TOTAL, LEGACY_POLICY_VERSION_V1, LegacySplitPolicy,
    MAX_LEGACY_RECIPIENTS, MIN_BASE_FEE_BITS,
};
use xcr_sdk::{
    EncryptedActivityLog, HEARTBEAT_FUTURE_SLACK_EPOCHS, HEARTBEAT_PAST_WINDOW_EPOCHS,
    MAX_LEGACY_NOTE_TEXT_BYTES, PreSignedHeartbeat, build_direct_legacy_allocation,
    build_presigned_heartbeat_batch, build_stealth_legacy_allocation, heartbeat_ping_digest,
    heir_escrow_claim_id, hex_decode, legacy_cancel_claim_digest, legacy_set_policy_digest,
    legacy_status_query_digest, scan_finalized_legacy_allocation, sign_legacy_owner,
};

const RPC_TIMEOUT: Duration = Duration::from_secs(8);

/// Most waves of one estate share a scan claims (`heir_escrow_claim_id`): a payout tops up the
/// first wave not yet claimed, so there is one more wave only for each earlier claim.
const MAX_HEIR_ESCROW_WAVES: u32 = 256;

fn bad_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

// ============================================================================
// 2. Multi-Recipient Heartbeat Legacy Splits (`LegacySplitPolicy`)
// ============================================================================

/// Human-friendly specification of one Legacy beneficiary (spouse, child, friend, charity,
/// foundation, or organisation) before stealth blinding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyRecipientSpec {
    pub recipient: String,
    /// Exact basis points (`1..=10_000`, where `10_000 == 100.00%`).
    pub share_bps: u16,
    /// Optional personal message (up to `512` UTF-8 bytes), encrypted exclusively for stealth
    /// recipients using ML-KEM-768 + ChaCha20-Poly1305 (`540` constant bytes on-chain).
    pub personal_note: String,
}

/// Parses a percentage string such as `"50"`, `"33.33"`, `"12.5%"`, or `"100.00"` into basis
/// points (`1..=10_000`).
pub fn parse_percent_to_bps(pct_str: &str) -> Result<u16, String> {
    let clean = pct_str.trim().trim_end_matches('%').trim();
    if clean.is_empty() {
        return Err("missing recipient percentage".to_owned());
    }
    let (whole_s, frac_s) = match clean.split_once('.') {
        Some((w, f)) => (w, f),
        None => (clean, ""),
    };
    if frac_s.len() > 2 || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "percentage `{pct_str}` may have at most 2 decimal places (basis points, e.g. 33.33)"
        ));
    }
    if whole_s.is_empty() || !whole_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid percentage `{pct_str}`"));
    }
    let whole: u32 = whole_s
        .parse()
        .map_err(|_| format!("invalid percentage `{pct_str}`"))?;
    let frac: u32 = match frac_s.len() {
        0 => 0,
        1 => {
            frac_s
                .parse::<u32>()
                .map_err(|_| format!("invalid percentage `{pct_str}`"))?
                * 10
        }
        2 => frac_s
            .parse::<u32>()
            .map_err(|_| format!("invalid percentage `{pct_str}`"))?,
        _ => return Err(format!("invalid percentage `{pct_str}`")),
    };
    let bps = whole.saturating_mul(100).saturating_add(frac);
    if !(1..=LEGACY_BPS_TOTAL as u32).contains(&bps) {
        return Err(format!(
            "each recipient percentage must be between 0.01% and 100.00% (got `{pct_str}`)"
        ));
    }
    Ok(bps as u16)
}

/// Splits one `recipient:percent[:note]` entry from the right so `address/private:…` recipients
/// keep their colons.
fn split_legacy_recipient_entry(entry: &str) -> Option<(&str, &str, &str)> {
    let mut parts3 = entry.rsplitn(3, ':');
    let last = parts3.next()?.trim();
    let mid = parts3.next()?.trim();
    if let Some(rec) = parts3.next().map(str::trim).filter(|s| !s.is_empty())
        && parse_percent_to_bps(mid).is_ok()
    {
        return Some((rec, mid, last));
    }
    let mut parts2 = entry.rsplitn(2, ':');
    let pct = parts2.next()?.trim();
    let rec = parts2.next().map(str::trim).filter(|s| !s.is_empty())?;
    parse_percent_to_bps(pct).ok()?;
    Some((rec, pct, ""))
}

/// Parses semicolon- or newline-separated beneficiary entries of the form:
/// `<recipient>:<percent>[:<optional personal message>]`
///
/// Example:
/// `"address/private:...:50:All my love forever;address/private:...:30:Build the workshop;charity_hex:20"`
pub fn parse_legacy_recipient_specs(raw: &str) -> Result<Vec<LegacyRecipientSpec>, String> {
    let mut specs = Vec::new();
    for entry in raw
        .split([';', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        // Recipients may contain `:` (`address/private:…`), so percent and note are split from
        // the right and the percent token is checked before accepting a three-part split.
        let (rec, pct_s, note) = split_legacy_recipient_entry(entry).ok_or_else(|| {
            format!("entry `{entry}` must specify `<recipient>:<percent>[:<optional note>]`")
        })?;
        if note.len() > MAX_LEGACY_NOTE_TEXT_BYTES {
            return Err(format!(
                "personal message for `{rec}` is {} bytes (maximum is {MAX_LEGACY_NOTE_TEXT_BYTES} UTF-8 bytes)",
                note.len()
            ));
        }
        let share_bps = parse_percent_to_bps(pct_s)?;
        specs.push(LegacyRecipientSpec {
            recipient: rec.to_owned(),
            share_bps,
            personal_note: note.to_owned(),
        });
    }
    if specs.is_empty() {
        return Err("add at least one recipient".to_owned());
    }
    if specs.len() > MAX_LEGACY_RECIPIENTS {
        return Err(format!(
            "at most {MAX_LEGACY_RECIPIENTS} recipients are supported in one Legacy Split plan"
        ));
    }
    let total_bps: u32 = specs.iter().map(|s| u32::from(s.share_bps)).sum();
    if total_bps != u32::from(LEGACY_BPS_TOTAL) {
        return Err(format!(
            "recipient percentages must add up to exactly 100.00% (currently {}.{:02}%)",
            total_bps / 100,
            total_bps % 100
        ));
    }
    Ok(specs)
}

/// Blinds each recipient into a [`LegacySplitPolicy`] and binds `pool_owner_commitment` from
/// `seed`'s private STARK `pq_pool` key so shielded pool notes sweep into the exact same split.
pub fn build_legacy_policy_from_specs(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    specs: &[LegacyRecipientSpec],
    inactivity_epochs: u64,
    grace_epochs: u64,
    deeds_recipient_index: u8,
    node: SocketAddr,
) -> io::Result<LegacySplitPolicy> {
    if specs.is_empty() || specs.len() > MAX_LEGACY_RECIPIENTS {
        return Err(bad_input("invalid Legacy Split recipient count"));
    }
    let (owner, _, _) = crate::key_change::active_account_for_wallet(wallet_path_opt, seed);
    let pool_owner_commitment = pool_spending_key(seed).legacy_pool_commitment();
    let mut allocations = Vec::with_capacity(specs.len());
    for spec in specs {
        let trimmed = spec.recipient.trim();
        let maybe_stealth: Option<StealthMetaAddress> =
            if let Some(meta) = StealthMetaAddress::from_uri(trimmed) {
                Some(meta)
            } else if trimmed.starts_with('@')
                || trimmed.starts_with("xcrsid1_")
                || trimmed.contains('@')
            {
                let (meta, _, _) = resolve_recipient_destination(wallet_path_opt, trimmed, node)?;
                Some(meta)
            } else {
                None
            };
        if let Some(meta) = maybe_stealth {
            let alloc = build_stealth_legacy_allocation(
                &meta,
                spec.share_bps,
                &spec.personal_note,
                &os_random_32(),
            )
            .ok_or_else(|| bad_input("invalid stealth allocation parameters or personal note"))?;
            allocations.push(alloc);
        } else {
            if !spec.personal_note.is_empty() {
                return Err(bad_input(format!(
                    "recipient `{trimmed}` is a public Pocket address, not a stealth address (`address/private:...` or `@handle`): use their stealth address to attach an encrypted personal message"
                )));
            }
            let addr = match wallet_path_opt {
                Some(wp) => crate::transfers::cli_resolve_account_address_for_wallet(
                    Some(wp),
                    trimmed,
                    node,
                )?,
                None => crate::transfers::cli_resolve_account_address_for_seed(
                    seed, None, trimmed, node,
                )?,
            };
            let alloc = build_direct_legacy_allocation(addr, spec.share_bps)
                .ok_or_else(|| bad_input("invalid direct allocation share_bps"))?;
            allocations.push(alloc);
        }
    }
    let policy = LegacySplitPolicy {
        version: LEGACY_POLICY_VERSION_V1,
        owner,
        allocations,
        inactivity_epochs,
        grace_epochs,
        deeds_recipient_index: deeds_recipient_index.min((specs.len() - 1) as u8),
        pool_owner_commitment,
    };
    Ok(policy)
}

/// Saves or clears (`policy == None`) the owner's Heartbeat Legacy Split plan on-chain,
/// automatically sizing `fee` up to the protocol-canonical weight-scaled minimum so both hybrid
/// and rotated `SLH-DSA-256s` inheritance plans never fail with `fee below weight-scaled network
/// minimum`.
pub fn set_legacy_policy_with_seed(
    seed: &[u8; 32],
    policy: Option<LegacySplitPolicy>,
    fee: Amount,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (owner, mut kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    let clear = policy.is_none();
    let salt = os_random_16();
    let owner_pubkey = kp.public_key();
    let chain = crate::cli_chain();
    let (req, _) = crate::helpers::build_weight_fee_request(MIN_BASE_FEE_BITS, fee, |eff_fee| {
        let tx_id =
            legacy_set_policy_digest(&chain, &owner, clear, policy.as_ref(), eff_fee, &salt);
        let sig = sign_legacy_owner(&mut kp, &tx_id);
        Ok::<_, io::Error>(NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
            tx_id,
            owner,
            owner_pubkey,
            clear,
            policy: policy.clone(),
            fee: eff_fee,
            salt,
            sig,
        }))
    })?;
    rpc_call(node, &req, RPC_TIMEOUT)
}

/// The node's current epoch, which signed Legacy requests name.
fn node_epoch(node: SocketAddr) -> io::Result<EpochId> {
    match rpc_call(node, &NodeRpcRequest::GetStatus, RPC_TIMEOUT)? {
        NodeRpcResponse::Status { epoch, .. } => Ok(epoch),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetStatus response: {other:?}"),
        )),
    }
}

/// Fetches the metadata-only status of `seed`'s own Legacy Split plan (never recipient
/// ciphertexts), with a query signed by the owner for the node's current epoch: a node tells
/// nobody else whether a living account has a plan.
pub fn fetch_legacy_owner_status_with_seed(
    seed: &[u8; 32],
    node: SocketAddr,
) -> io::Result<LegacyOwnerStatusWire> {
    let (owner, mut kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    let epoch = node_epoch(node)?;
    let digest = legacy_status_query_digest(&crate::cli_chain(), &owner, epoch);
    let sig = sign_legacy_owner(&mut kp, &digest);
    match rpc_call(
        node,
        &NodeRpcRequest::GetOwnLegacyStatus(LegacyStatusQueryWire {
            owner,
            owner_pubkey: kp.public_key(),
            epoch,
            sig,
        }),
        RPC_TIMEOUT,
    )? {
        NodeRpcResponse::LegacyOwnerStatus(st) => Ok(st),
        NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetOwnLegacyStatus response: {other:?}"),
        )),
    }
}

/// Returns `true` ONLY when `GetFinalizedLegacyByOwner` (tag `250`) failed because a legacy
/// peer explicitly rejected the tag. Never returns `true` on timeouts.
fn is_legacy_by_owner_unsupported(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Unsupported
        || (e.kind() == io::ErrorKind::InvalidData
            && e.to_string()
                .contains("unexpected GetFinalizedLegacyByOwner response"))
}

/// Fetches finalized legacy estate entries indexed directly by `owner` (`O(1)` paginated lookup
/// via `NodeRpcRequest::GetFinalizedLegacyByOwner`, tag `250`, full `u64` cursor; `[S5-E4]`).
///
/// Kills the global 4,096-estate brick and 15 TB unfiltered scan. Falls back to streaming
/// `GetFinalizedLegacies` ONLY if talking to a legacy peer that explicitly rejects tag `250`.
pub fn fetch_finalized_legacy_by_owner(
    owner: &Address,
    node: SocketAddr,
) -> io::Result<Vec<FinalizedLegacyEntryWire>> {
    let mut ch = PersistentRpcChannel::connect(node)?;
    let mut cursor = 0u64;
    let mut matched = Vec::new();
    let mut first_page = true;
    let limit = MAX_FINALIZED_LEGACY_PAGE as u32;

    loop {
        let req = NodeRpcRequest::GetFinalizedLegacyByOwner {
            owner: *owner,
            cursor,
            limit,
        };
        let (resp_owner, next_cursor, has_more, entries) = match ch.call(&req, RPC_TIMEOUT) {
            Ok(NodeRpcResponse::FinalizedLegacyByOwner {
                owner: resp_owner,
                next_cursor,
                has_more,
                entries,
                ..
            }) => (resp_owner, next_cursor, has_more, entries),
            Ok(NodeRpcResponse::Error(msg)) if first_page => {
                let err = io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("GetFinalizedLegacyByOwner unsupported: {msg}"),
                );
                if is_legacy_by_owner_unsupported(&err) {
                    let mut fallback = Vec::new();
                    stream_finalized_legacies_since_on_channel(&mut ch, 0, |_, page| {
                        for e in page {
                            if e.deceased_owner == *owner {
                                fallback.push(e.clone());
                            }
                        }
                        Ok(())
                    })?;
                    return Ok(fallback);
                }
                return Err(err);
            }
            Ok(_) if first_page => {
                let mut fallback = Vec::new();
                stream_finalized_legacies_since_on_channel(&mut ch, 0, |_, page| {
                    for e in page {
                        if e.deceased_owner == *owner {
                            fallback.push(e.clone());
                        }
                    }
                    Ok(())
                })?;
                return Ok(fallback);
            }
            Ok(other) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected GetFinalizedLegacyByOwner response: {other:?}"),
                ));
            }
            Err(e) if first_page && is_legacy_by_owner_unsupported(&e) => {
                let mut fallback = Vec::new();
                stream_finalized_legacies_since_on_channel(&mut ch, 0, |_, page| {
                    for e in page {
                        if e.deceased_owner == *owner {
                            fallback.push(e.clone());
                        }
                    }
                    Ok(())
                })?;
                return Ok(fallback);
            }
            Err(e) => return Err(e),
        };
        first_page = false;
        if resp_owner != *owner {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "FinalizedLegacyByOwner response owner mismatch",
            ));
        }
        for e in entries {
            if e.deceased_owner != *owner {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "FinalizedLegacyByOwner entry owner mismatch",
                ));
            }
            matched.push(e);
        }
        if !has_more {
            break;
        }
        if next_cursor <= cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "FinalizedLegacyByOwner cursor did not advance",
            ));
        }
        cursor = next_cursor;
    }
    Ok(matched)
}

/// The epoch at which `owner`'s plan finalized, or `None` while it hasn't (or there is no
/// plan): resolved in `O(1)` via [`fetch_finalized_legacy_by_owner`] (`[S5-E4]`).
pub fn fetch_finalized_legacy_epoch(owner: &Address, node: SocketAddr) -> io::Result<Option<u64>> {
    Ok(fetch_finalized_legacy_by_owner(owner, node)?
        .into_iter()
        .next()
        .map(|e| e.finalized_epoch))
}

/// Streams finalized estates starting from `u64` `start_cursor` via `GetFinalizedLegacies`
/// without any global 4,096-entry brick or multi-GB full-list buffering (`[S5-E4]`), returning
/// the final `u64` cursor reached.
pub fn stream_finalized_legacies_since(
    node: SocketAddr,
    start_cursor: u64,
    on_page: impl FnMut(u64, &[FinalizedLegacyEntryWire]) -> io::Result<()>,
) -> io::Result<u64> {
    let mut ch = PersistentRpcChannel::connect(node)?;
    stream_finalized_legacies_since_on_channel(&mut ch, start_cursor, on_page)
}

fn stream_finalized_legacies_since_on_channel(
    ch: &mut PersistentRpcChannel,
    start_cursor: u64,
    mut on_page: impl FnMut(u64, &[FinalizedLegacyEntryWire]) -> io::Result<()>,
) -> io::Result<u64> {
    let mut cursor = start_cursor;
    let mut expected_total: Option<u64> = None;
    loop {
        match ch.call(
            &NodeRpcRequest::GetFinalizedLegacies {
                start_index: cursor,
            },
            RPC_TIMEOUT,
        )? {
            NodeRpcResponse::FinalizedLegacyPage {
                total_finalized,
                start_index,
                entries,
            } => {
                if start_index != cursor {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "FinalizedLegacyPage start_index mismatch",
                    ));
                }
                if let Some(prev_total) = expected_total
                    && total_finalized < prev_total
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "node shrank total_finalized mid-pagination",
                    ));
                }
                expected_total = Some(total_finalized);
                if entries.is_empty() {
                    if cursor < total_finalized {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "FinalizedLegacyPage returned empty page before total_finalized",
                        ));
                    }
                    break;
                }
                let page_len = entries.len() as u64;
                let next_cursor = cursor.checked_add(page_len).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "finalized legacy cursor overflow",
                    )
                })?;
                on_page(cursor, &entries)?;
                cursor = next_cursor;
                if cursor >= total_finalized {
                    break;
                }
            }
            NodeRpcResponse::Error(e) => return Err(io::Error::other(e)),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected FinalizedLegacyPage response: {other:?}"),
                ));
            }
        }
    }
    Ok(cursor)
}

/// Sends a zero-fee signed `ProofOfLife` resetting `last_active_epoch` (and cancelling any
/// pending claim).
pub fn heartbeat_ping_with_seed(seed: &[u8; 32], node: SocketAddr) -> io::Result<NodeRpcResponse> {
    let (owner, mut kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    let epoch = node_epoch(node)?;
    let salt = os_random_16();
    let tx_id = heartbeat_ping_digest(&crate::cli_chain(), &owner, epoch, &salt);
    let sig = sign_legacy_owner(&mut kp, &tx_id);
    rpc_call(
        node,
        &NodeRpcRequest::ProofOfLife(ProofOfLifeWire {
            tx_id,
            owner,
            owner_pubkey: kp.public_key(),
            epoch,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

/// 1-tap live owner (or WOTS+ Guardian) veto cancelling a pending Legacy claim during its grace
/// window with zero network fee.
pub fn cancel_legacy_claim_with_seed(
    seed: &[u8; 32],
    guardian_ctx: Option<&PaymentsCtx<'_>>,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let (owner, mut kp, _) = crate::key_change::resolve_active_account_for_seed(seed);
    let epoch = node_epoch(node)?;
    let salt = os_random_16();
    let is_guardian_wots = guardian_ctx.is_some();
    let tx_id =
        legacy_cancel_claim_digest(&crate::cli_chain(), &owner, is_guardian_wots, epoch, &salt);
    let (actor_pubkey, sig) = if let Some(ctx) = guardian_ctx {
        let (g_pk, g_sig) =
            authorize_vault_recovery_with_pubkey(ctx, tx_id.as_bytes()).map_err(bad_input)?;
        (g_pk, g_sig.to_bytes())
    } else {
        (kp.public_key(), sign_legacy_owner(&mut kp, &tx_id))
    };
    rpc_call(
        node,
        &NodeRpcRequest::CancelLegacyClaim(LegacyCancelClaimWire {
            tx_id,
            owner,
            actor_pubkey,
            is_guardian_wots,
            epoch,
            salt,
            sig,
        }),
        RPC_TIMEOUT,
    )
}

/// A finalized Legacy Split share addressed to this wallet, discovered *strictly after*
/// its plan finalized at an epoch seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredFinalizedLegacy {
    pub deceased_owner: Address,
    pub finalized_epoch: u64,
    pub one_time_address: Address,
    pub share_bps: u16,
    pub personal_note: String,
    pub claimed_amount: Amount,
    pub claimed: bool,
}

fn scan_and_claim_finalized_entries(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    entries: &[FinalizedLegacyEntryWire],
    claim_now: bool,
    node: SocketAddr,
    found: &mut Vec<DiscoveredFinalizedLegacy>,
) {
    let (account_addr, mut account_kp, _) =
        crate::key_change::active_account_for_wallet(wallet_path_opt, seed);
    let stealth_kp = xcr_sdk::stealth_keypair(seed);

    for entry in entries {
        for (idx, alloc) in entry.allocations.iter().enumerate() {
            if alloc.kem_ciphertext.is_empty() && alloc.destination == account_addr {
                let mut claimed_amount = Amount::ZERO;
                let mut claimed = false;
                for wave in 0..MAX_HEIR_ESCROW_WAVES {
                    if !claim_now {
                        break;
                    }
                    let claim_id = heir_escrow_claim_id(&entry.deceased_owner, idx, wave);
                    let claim_digest = xcr_sdk::held_payment_claim_digest(
                        &crate::cli_chain(),
                        &claim_id,
                        &account_addr,
                    );
                    let actor = account_addr;
                    let actor_pubkey = account_kp.public_key();
                    let signature_bytes =
                        xcr_sdk::sign_self_contained(&mut account_kp, claim_digest.as_bytes());
                    let Ok(NodeRpcResponse::ContractReceipt {
                        accepted: true,
                        amount,
                        ..
                    }) = rpc_call(
                        node,
                        &NodeRpcRequest::ClaimOrReclaimHeldPayment {
                            claim_id,
                            actor,
                            actor_pubkey,
                            signature_bytes,
                        },
                        RPC_TIMEOUT,
                    )
                    else {
                        break;
                    };
                    claimed_amount = claimed_amount.saturating_add(amount);
                    claimed = true;
                }
                found.push(DiscoveredFinalizedLegacy {
                    deceased_owner: entry.deceased_owner,
                    finalized_epoch: entry.finalized_epoch,
                    one_time_address: account_addr,
                    share_bps: alloc.share_bps,
                    personal_note: String::new(),
                    claimed_amount,
                    claimed,
                });
                continue;
            }
            if let Some((one_time_address, share_bps, stealth_tweak, personal_note)) =
                scan_finalized_legacy_allocation(&stealth_kp, alloc)
            {
                let mut claimed_amount = Amount::ZERO;
                let mut claimed = false;
                if claim_now {
                    let claim_bytes = stealth_kp
                        .sign_claim(
                            &crate::cli_chain(),
                            &one_time_address,
                            &account_addr,
                            &stealth_tweak,
                        )
                        .to_bytes();
                    // `C-11`: Submit unlinkable `ClaimStealthUtxoV3` (tag 242) without leaking
                    // static `spend_pub` or raw `stealth_tweak` on chain.
                    if let Ok(NodeRpcResponse::StealthClaimReceipt {
                        accepted: true,
                        claimed_amount: amt,
                        ..
                    }) = rpc_call(
                        node,
                        &NodeRpcRequest::ClaimStealthUtxoV3 {
                            one_time_address,
                            claimant_account: account_addr,
                            claimant_pubkey: account_kp.public_key(),
                            claim_bytes,
                        },
                        RPC_TIMEOUT,
                    ) {
                        claimed_amount = amt;
                        claimed = true;
                        if let Some(wp) = wallet_path_opt {
                            let memo = if personal_note.is_empty() {
                                format!("Legacy gift ({}.{:02}%)", share_bps / 100, share_bps % 100)
                            } else {
                                format!(
                                    "Legacy gift ({}.{:02}%): {}",
                                    share_bps / 100,
                                    share_bps % 100,
                                    personal_note
                                )
                            };
                            EncryptedActivityLog::append_and_persist(
                                &cli_sidecar_path(wp, "history"),
                                seed,
                                "received",
                                amt,
                                one_time_address.short_hex(),
                                &memo,
                            );
                        }
                    }
                }
                found.push(DiscoveredFinalizedLegacy {
                    deceased_owner: entry.deceased_owner,
                    finalized_epoch: entry.finalized_epoch,
                    one_time_address,
                    share_bps,
                    personal_note,
                    claimed_amount,
                    claimed,
                });
            }
        }
    }
}

/// `O(1)` targeted heir lookup & claim for a specific `deceased_owner` using
/// `GetFinalizedLegacyByOwner` (`[S5-E4]`), bypassing global pagination completely.
pub fn scan_and_optionally_claim_finalized_legacies_for_owner_with_seed(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    deceased_owner: &Address,
    claim_now: bool,
    node: SocketAddr,
) -> io::Result<Vec<DiscoveredFinalizedLegacy>> {
    let entries = fetch_finalized_legacy_by_owner(deceased_owner, node)?;
    let mut found = Vec::new();
    scan_and_claim_finalized_entries(seed, wallet_path_opt, &entries, claim_now, node, &mut found);
    Ok(found)
}

/// Streaming resumable `u64`-cursor variant of
/// [`scan_and_optionally_claim_finalized_legacies_with_seed`] (`[S5-E4]`): never caps at 4,096
/// global estates and processes one page at a time without multi-GB buffering, returning
/// `(next_cursor, discovered)`.
pub fn scan_and_optionally_claim_finalized_legacies_since_with_seed(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    start_cursor: u64,
    claim_now: bool,
    node: SocketAddr,
) -> io::Result<(u64, Vec<DiscoveredFinalizedLegacy>)> {
    let mut found = Vec::new();
    let next_cursor = stream_finalized_legacies_since(node, start_cursor, |_, page| {
        scan_and_claim_finalized_entries(seed, wallet_path_opt, page, claim_now, node, &mut found);
        Ok(())
    })?;
    Ok((next_cursor, found))
}

/// Pages through **finalized** estates (`GetFinalizedLegacies { start_index: u64 }`) without any
/// 4,096-entry brick (`[S5-E4]`), trial-decrypts stealth allocations addressed to `seed`'s
/// `StealthKeypair`, opens any 512-byte encrypted personal message, and (when `claim_now == true`)
/// claims any unclaimed stealth XCR directly into `seed`'s Account!
pub fn scan_and_optionally_claim_finalized_legacies_with_seed(
    seed: &[u8; 32],
    wallet_path_opt: Option<&Path>,
    claim_now: bool,
    node: SocketAddr,
) -> io::Result<Vec<DiscoveredFinalizedLegacy>> {
    scan_and_optionally_claim_finalized_legacies_since_with_seed(
        seed,
        wallet_path_opt,
        0,
        claim_now,
        node,
    )
    .map(|(_, found)| found)
}

/// Exports `(owner_account_address, xcrlegacy1_...)` so an estate executor or family lawyer can
/// sweep private STARK shielded pool notes into the finalized `LegacySplitPolicy` router without
/// ever holding spend authority (`ask`).
pub fn export_executor_card(seed: &[u8; 32]) -> (Address, String) {
    export_legacy_sweep_key_with_seed(seed)
}

/// Sweeps all unspent shielded pool notes covered by `legacy_key_uri` (`xcrlegacy1_...`) into
/// `deceased_account`'s finalized `LegacySplitPolicy` percentage router.
pub fn sweep_legacy_pool(
    legacy_key_uri: &str,
    deceased_account: Address,
    node: SocketAddr,
) -> io::Result<Vec<(Amount, NodeRpcResponse)>> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    cli_pool_legacy_sweep(legacy_key_uri, deceased_account, fee, node)
}

// ============================================================================
// 3. Portable Watch-Only Pre-Signed `HeartbeatPing` Schedule (`IFR-14`)
// ============================================================================

/// Magic header (`XCRHBS01`) for portable watch-only pre-signed `ProofOfLife` schedules (`IFR-14`),
/// delegated to `xcr-protocol`'s canonical [`xcr_crypto::custody_codecs::PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC`]
/// (`BI-H05`).
pub const PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC: [u8; 8] =
    xcr_crypto::custody_codecs::PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC;

/// Serializes a slice of public [`PreSignedHeartbeat`] envelopes into a portable binary schedule
/// prefixed with [`PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC`] (`XCRHBS01`) via `xcr-protocol`'s
/// canonical codec (`BI-H05`).
pub fn encode_presigned_heartbeat_schedule(batch: &[PreSignedHeartbeat]) -> Vec<u8> {
    let records: Vec<xcr_crypto::custody_codecs::PresignedHeartbeatRecord> = batch
        .iter()
        .map(|h| xcr_crypto::custody_codecs::PresignedHeartbeatRecord {
            owner: h.owner,
            owner_pubkey: h.owner_pubkey,
            target_epoch: h.target_epoch,
            salt: h.salt,
            tx_id: h.tx_id,
            sig: h.sig.clone(),
        })
        .collect();
    xcr_crypto::custody_codecs::encode_presigned_heartbeat_schedule(&records)
}

/// Decodes a portable watch-only [`PreSignedHeartbeat`] schedule (`XCRHBS01` binary or ASCII hex
/// encoding of it) via `xcr-protocol`'s canonical codec (`BI-H05`).
pub fn decode_presigned_heartbeat_schedule(bytes: &[u8]) -> io::Result<Vec<PreSignedHeartbeat>> {
    let hex_buf;
    let raw: &[u8] = if bytes.starts_with(&PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC) {
        bytes
    } else if let Ok(s) = std::str::from_utf8(bytes)
        && let trimmed = s.trim()
        && trimmed.len() >= 24
        && let Some(decoded) = hex_decode(trimmed)
    {
        hex_buf = decoded;
        &hex_buf
    } else {
        bytes
    };

    let records =
        xcr_crypto::custody_codecs::decode_presigned_heartbeat_schedule(raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid or corrupt XCRHBS01 pre-signed heartbeat schedule: {e}"),
            )
        })?;
    Ok(records
        .into_iter()
        .map(|r| PreSignedHeartbeat {
            owner: r.owner,
            owner_pubkey: r.owner_pubkey,
            target_epoch: r.target_epoch,
            salt: r.salt,
            tx_id: r.tx_id,
            sig: r.sig,
        })
        .collect())
}

/// Generates `count` (`1..=120`) epoch-gated [`PreSignedHeartbeat`] check-ins spaced
/// `interval_epochs` (`>= 60`) apart starting at `first_target_epoch`, and writes the portable
/// `XCRHBS01` schedule (owner-only permissions, **zero secret key material**) to `out_path` (`IFR-14`).
pub fn cli_export_presigned_heartbeats(
    wallet_path: &WalletFile,
    first_target_epoch: EpochId,
    interval_epochs: u64,
    count: usize,
    out_path: &Path,
) -> io::Result<usize> {
    let (seed, role) = crate::wallet_file::load_wallet_seed_with_role_zeroizing(wallet_path)?;
    let (owner, mut kp, _) = crate::key_change::active_account_for_wallet(
        (!role.is_decoy()).then_some(wallet_path.path()),
        seed.as_bytes(),
    );

    let mut salt_seed = os_random_32();
    let batch = if owner == kp.address() {
        build_presigned_heartbeat_batch(
            &crate::cli_chain(),
            &mut kp,
            first_target_epoch,
            interval_epochs,
            count,
            &salt_seed,
        )
        .map_err(bad_input)?
    } else {
        if count == 0 || count > xcr_sdk::MAX_PRESIGNED_HEARTBEAT_BATCH {
            xcr_sdk::wipe_bytes(&mut salt_seed);
            return Err(bad_input(
                "presigned heartbeat batch count must be between 1 and 120",
            ));
        }
        if interval_epochs < 60 {
            xcr_sdk::wipe_bytes(&mut salt_seed);
            return Err(bad_input(
                "presigned heartbeat interval must be >= 60 epochs",
            ));
        }
        let chain = crate::cli_chain();
        let owner_pubkey = kp.public_key();
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let offset = (i as u64)
                .checked_mul(interval_epochs)
                .ok_or_else(|| bad_input("presigned heartbeat epoch overflow"))?;
            let target_epoch = EpochId(
                first_target_epoch
                    .0
                    .checked_add(offset)
                    .ok_or_else(|| bad_input("presigned heartbeat epoch overflow"))?,
            );
            let salt = os_random_16();
            let tx_id = heartbeat_ping_digest(&chain, &owner, target_epoch, &salt);
            let sig = sign_legacy_owner(&mut kp, &tx_id);
            out.push(PreSignedHeartbeat {
                owner,
                owner_pubkey,
                target_epoch,
                salt,
                tx_id,
                sig,
            });
        }
        out
    };
    xcr_sdk::wipe_bytes(&mut salt_seed);

    let encoded = encode_presigned_heartbeat_schedule(&batch);
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    xcr_sdk::owner_only::write_owner_only_file(out_path, &encoded)?;
    Ok(batch.len())
}

/// Selects the latest due [`PreSignedHeartbeat`] from `batch` whose acceptance window
/// `[target_epoch - HEARTBEAT_FUTURE_SLACK_EPOCHS ..= target_epoch + HEARTBEAT_PAST_WINDOW_EPOCHS]`
/// contains `current_epoch`, or `None` when no entry is currently due (`IFR-14`).
pub fn select_due_presigned_heartbeat(
    batch: &[PreSignedHeartbeat],
    current_epoch: EpochId,
) -> Option<&PreSignedHeartbeat> {
    batch
        .iter()
        .filter(|item| {
            let min_ep = item
                .target_epoch
                .0
                .saturating_sub(HEARTBEAT_FUTURE_SLACK_EPOCHS);
            let max_ep = item
                .target_epoch
                .0
                .saturating_add(HEARTBEAT_PAST_WINDOW_EPOCHS);
            (min_ep..=max_ep).contains(&current_epoch.0)
        })
        .fold(None, |best: Option<&PreSignedHeartbeat>, item| match best {
            Some(prev) if prev.target_epoch.0 > item.target_epoch.0 => Some(prev),
            _ => Some(item),
        })
}

/// Loads a watch-only `XCRHBS01` schedule from `schedule_path` (requiring **no wallet file and
/// no secret seed**), queries `node_addr`'s live epoch, and submits the due `ProofOfLife` check-in
/// if `current_epoch` falls inside an entry's valid acceptance window (`IFR-14`).
pub fn cli_submit_due_presigned_heartbeat(
    schedule_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<Option<(EpochId, NodeRpcResponse)>> {
    let raw = std::fs::read(schedule_path)?;
    let batch = decode_presigned_heartbeat_schedule(&raw)?;
    let current_epoch = node_epoch(node_addr)?;
    let Some(due) = select_due_presigned_heartbeat(&batch, current_epoch) else {
        return Ok(None);
    };
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::ProofOfLife(ProofOfLifeWire {
            tx_id: due.tx_id,
            owner: due.owner,
            owner_pubkey: due.owner_pubkey,
            epoch: due.target_epoch,
            salt: due.salt,
            sig: due.sig.clone(),
        }),
        RPC_TIMEOUT,
    )?;
    Ok(Some((due.target_epoch, resp)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::Hash32;

    #[test]
    fn parses_multi_recipient_percentages_and_personal_messages() {
        let specs = parse_legacy_recipient_specs(
            "address/private:aaa:50:All my love forever; address/private:bbb:33.33:Build the workshop; 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef:16.67%",
        )
        .unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].share_bps, 5_000);
        assert_eq!(specs[0].personal_note, "All my love forever");
        assert_eq!(specs[1].share_bps, 3_333);
        assert_eq!(specs[1].personal_note, "Build the workshop");
        assert_eq!(specs[2].share_bps, 1_667);
        assert_eq!(specs[2].personal_note, "");

        // Rejects splits that don't sum to 100.00%:
        let err = parse_legacy_recipient_specs("address/private:aaa:60;address/private:bbb:30")
            .unwrap_err();
        assert!(err.contains("100.00%"), "{err}");
    }

    #[test]
    fn presigned_heartbeat_12_month_export_round_trip_window_selection_and_zero_secret_leak() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::{Arc, mpsc};
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let dir = std::env::temp_dir().join(format!(
            "xcr_presigned_hb_test_{}_{}",
            std::process::id(),
            xcr_sdk::hex_encode(&xcr_crypto::os_random_16()[..6])
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = WalletFile::new(dir.join("cold_owner.wallet"));
        let master_seed = xcr_sdk::new_master_seed();
        crate::save_wallet_seed(&wallet, &master_seed).unwrap();

        let net_seed = crate::cli_keys_seed(&master_seed);
        let account_sk = xcr_sdk::account_secret(&net_seed);
        let stealth_sk = xcr_crypto::domain_hash(xcr_sdk::STEALTH_KEY_TAG, &[&net_seed]).0;
        let owner_kp = xcr_sdk::account_keypair(&net_seed);

        let schedule_path = dir.join("watch_only_12m.hbs");
        let first_epoch = EpochId(100_000);
        let monthly_interval = 43_200u64; // 30 days of 1-minute epochs
        let exported_count = cli_export_presigned_heartbeats(
            &wallet,
            first_epoch,
            monthly_interval,
            12,
            &schedule_path,
        )
        .expect("export 12-month presigned heartbeat schedule");
        assert_eq!(exported_count, 12);

        let raw_file = std::fs::read(&schedule_path).expect("read exported schedule");
        assert!(raw_file.starts_with(&PRESIGNED_HEARTBEAT_SCHEDULE_MAGIC));

        // Verify ZERO secret seed material (even any 8-byte contiguous fragment of master_seed,
        // network_seed, account_secret, or stealth_secret) appears anywhere in the exported file!
        let hex_file = xcr_sdk::hex_encode(&raw_file);
        for secret in [&master_seed, &net_seed, &account_sk, &stealth_sk] {
            for window in secret.windows(8) {
                assert!(
                    !raw_file.windows(8).any(|w| w == window),
                    "exported watch-only schedule leaked binary secret window!"
                );
                let win_hex = xcr_sdk::hex_encode(window);
                assert!(
                    !hex_file.contains(&win_hex),
                    "exported watch-only schedule leaked hex secret window!"
                );
            }
        }

        // Round-trips cleanly from both binary `XCRHBS01` and hex-armored `XCRHBS01`:
        let batch = decode_presigned_heartbeat_schedule(&raw_file).expect("decode binary schedule");
        assert_eq!(batch.len(), 12);
        assert_eq!(encode_presigned_heartbeat_schedule(&batch), raw_file);
        let batch_from_hex = decode_presigned_heartbeat_schedule(hex_file.as_bytes())
            .expect("decode hex-armored schedule");
        assert_eq!(batch_from_hex, batch);

        // Rejects malformed headers, oversized counts, and trailing bytes:
        assert!(decode_presigned_heartbeat_schedule(b"BADMAGIC0000").is_err());
        let mut trailing = raw_file.clone();
        trailing.push(0);
        assert!(decode_presigned_heartbeat_schedule(&trailing).is_err());

        // Every exported envelope verifies under owner's public key and covers its monthly window:
        for (m, item) in batch.iter().enumerate() {
            let target = first_epoch.0 + (m as u64) * monthly_interval;
            assert_eq!(item.owner, owner_kp.address());
            assert_eq!(item.owner_pubkey, owner_kp.public_key());
            assert_eq!(item.target_epoch, EpochId(target));
            assert!(xcr_sdk::verify_owner_sig(
                &item.owner,
                &item.owner_pubkey,
                &item.tx_id,
                &item.sig
            ));

            // Before `-HEARTBEAT_FUTURE_SLACK_EPOCHS` -> not due yet:
            assert_eq!(
                select_due_presigned_heartbeat(
                    &batch,
                    EpochId(target - HEARTBEAT_FUTURE_SLACK_EPOCHS - 1)
                ),
                None
            );
            // Inside `[target - 4 ..= target + 10,080]` -> selects month `m`:
            assert_eq!(
                select_due_presigned_heartbeat(
                    &batch,
                    EpochId(target - HEARTBEAT_FUTURE_SLACK_EPOCHS)
                ),
                Some(item)
            );
            assert_eq!(
                select_due_presigned_heartbeat(&batch, EpochId(target)),
                Some(item)
            );
            assert_eq!(
                select_due_presigned_heartbeat(
                    &batch,
                    EpochId(target + HEARTBEAT_PAST_WINDOW_EPOCHS)
                ),
                Some(item)
            );
            // After `+HEARTBEAT_PAST_WINDOW_EPOCHS` (between months) -> None:
            assert_eq!(
                select_due_presigned_heartbeat(
                    &batch,
                    EpochId(target + HEARTBEAT_PAST_WINDOW_EPOCHS + 1)
                ),
                None
            );
        }

        // Delete the wallet file completely to prove watch-only submission needs zero secret keys:
        std::fs::remove_file(wallet.path()).unwrap();
        assert!(!wallet.path().exists());

        let mut node_ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7711_0003,
            Duration::from_secs(3),
        )
        .unwrap();
        let node_addr = node_ep.local_addr();
        let mock_epoch = Arc::new(AtomicU64::new(
            first_epoch.0 + 5 * monthly_interval + 1_500, // Month 5 + ~25 hours outage recovery
        ));
        let server_epoch = Arc::clone(&mock_epoch);
        let (submitted_tx, submitted_rx) = mpsc::channel();

        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (src, pkt) = node_ep.recv_packet().unwrap();
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                let resp = match req {
                    NodeRpcRequest::GetStatus => NodeRpcResponse::Status {
                        epoch: EpochId(server_epoch.load(Ordering::SeqCst)),
                        circulating_supply: Amount::from_credits(1_000).unwrap(),
                        total_burned: Amount::ZERO,
                        finalized_tx_count: 10,
                        state_root: Hash32::from_bytes([0x66; 32]),
                        validator_address: Address::ZERO,
                    },
                    NodeRpcRequest::ProofOfLife(wire) => {
                        let _ = submitted_tx.send(wire.clone());
                        NodeRpcResponse::ContractReceipt {
                            accepted: true,
                            contract_id: wire.tx_id,
                            amount: Amount::ZERO,
                            new_state_root: Hash32::from_bytes([0x66; 32]),
                            message: "heartbeat recorded".to_owned(),
                        }
                    }
                    other => panic!("unexpected RPC request: {other:?}"),
                };
                node_ep
                    .send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
        });

        // 1. At month 5 + 1,500 epochs -> submits month 5's pre-signed ProofOfLife:
        let submitted = cli_submit_due_presigned_heartbeat(&schedule_path, node_addr)
            .expect("watch-only submit succeeds")
            .expect("month 5 heartbeat is due");
        assert_eq!(submitted.0, batch[5].target_epoch);
        assert!(matches!(
            submitted.1,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        let wire = submitted_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(wire.tx_id, batch[5].tx_id);
        assert_eq!(wire.epoch, batch[5].target_epoch);
        assert_eq!(wire.owner, owner_kp.address());

        // 2. Between months (past +10,080 window) -> returns Ok(None) without submitting:
        mock_epoch.store(
            first_epoch.0 + 5 * monthly_interval + HEARTBEAT_PAST_WINDOW_EPOCHS + 50,
            Ordering::SeqCst,
        );
        let none_due = cli_submit_due_presigned_heartbeat(&schedule_path, node_addr)
            .expect("between-window check succeeds");
        assert!(none_due.is_none());

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finalized_legacy_by_owner_o1_lookup_and_u64_pagination_past_4096_brick() {
        use std::sync::Arc;
        use std::sync::atomic::Ordering;
        use xcr_p2p::{ChannelTag, DatagramEndpoint};

        let target_owner = Address::from_bytes([0xde; 32]);
        let other_owner = Address::from_bytes([0x11; 32]);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7711_0004,
            Duration::from_millis(100),
        )
        .unwrap();
        let node_addr = ep.local_addr();
        let srv = std::thread::spawn(move || {
            let total_global = 4_250u64;
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetFinalizedLegacyByOwner { owner, cursor, .. } => {
                        if owner == target_owner && cursor == 0 {
                            NodeRpcResponse::FinalizedLegacyByOwner {
                                owner,
                                total_matching: 1,
                                next_cursor: 1,
                                has_more: false,
                                entries: vec![FinalizedLegacyEntryWire {
                                    deceased_owner: target_owner,
                                    finalized_epoch: 987_654,
                                    pool_owner_commitment: Hash32::ZERO,
                                    allocations: vec![
                                        build_direct_legacy_allocation(
                                            target_owner,
                                            LEGACY_BPS_TOTAL,
                                        )
                                        .unwrap(),
                                    ],
                                }],
                            }
                        } else {
                            NodeRpcResponse::FinalizedLegacyByOwner {
                                owner,
                                total_matching: 0,
                                next_cursor: cursor,
                                has_more: false,
                                entries: Vec::new(),
                            }
                        }
                    }
                    NodeRpcRequest::GetFinalizedLegacies { start_index } => {
                        let remaining = total_global.saturating_sub(start_index);
                        let take = remaining.min(MAX_FINALIZED_LEGACY_PAGE as u64) as usize;
                        let entries = (0..take)
                            .map(|off| {
                                let idx = start_index + off as u64;
                                FinalizedLegacyEntryWire {
                                    deceased_owner: if idx == 4_200 {
                                        target_owner
                                    } else {
                                        other_owner
                                    },
                                    finalized_epoch: 10_000 + idx,
                                    pool_owner_commitment: Hash32::ZERO,
                                    allocations: vec![
                                        build_direct_legacy_allocation(
                                            other_owner,
                                            LEGACY_BPS_TOTAL,
                                        )
                                        .unwrap(),
                                    ],
                                }
                            })
                            .collect();
                        NodeRpcResponse::FinalizedLegacyPage {
                            total_finalized: total_global,
                            start_index,
                            entries,
                        }
                    }
                    other => panic!("unexpected RPC: {other:?}"),
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        // 1. O(1) owner lookup finds the finalized epoch directly without scanning 4,250 estates.
        assert_eq!(
            fetch_finalized_legacy_epoch(&target_owner, node_addr).unwrap(),
            Some(987_654)
        );
        assert_eq!(
            fetch_finalized_legacy_epoch(&other_owner, node_addr).unwrap(),
            None
        );

        // 2. Global streaming pagination proceeds past 4,096 cleanly (seeing index 4,200!).
        let mut count = 0u64;
        let mut saw_4200 = false;
        let end_cursor = stream_finalized_legacies_since(node_addr, 0, |base, page| {
            for (off, e) in page.iter().enumerate() {
                if base + off as u64 == 4_200 && e.deceased_owner == target_owner {
                    saw_4200 = true;
                }
            }
            count += page.len() as u64;
            Ok(())
        })
        .unwrap();
        assert_eq!(end_cursor, 4_250);
        assert_eq!(count, 4_250);
        assert!(
            saw_4200,
            "entry at index 4,200 (> 4,096) must not be bricked"
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }
}
