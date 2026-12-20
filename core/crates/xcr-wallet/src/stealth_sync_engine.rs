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

//! Cohesive Deep Module for stealth address synchronization, claiming, and crash-safe outbound
//! announcement journaling ([`StealthSyncEngine`], [`PendingStealthAnnouncement`]).
//!
//! - Replaces global mutable stealth cursor maps with per-[`WalletSession`] cursor and pending
//!   state bound to an explicit [`xcr_consensus::NetworkProfile`].
//! - Delegates `XCRSCUR1` / `XCRSPND1` / wallet-private AEAD framing strictly to
//!   `xcr_crypto::custody_codecs::sidecars`.
//! - Enforces [`MAX_STEALTH_SCAN_PAGES`] across every paginated RPC scan loop so a malicious node
//!   cannot trap a wallet in an infinite pagination loop.
//! - Journals outbound `AnnounceStealthOutputV3` payloads durably BEFORE submitting
//!   `SubmitBulletproofFastPay`, preventing stranded stealth funds on crash or transient RPC drop.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use xcr_crypto::custody_codecs::sidecars::{
    STEALTH_PENDING_MAGIC, open_wallet_file, try_seal_wallet_file,
};
use xcr_crypto::{StealthMetaAddress, StealthOutput};
use xcr_p2p::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{EncryptedActivityLog, StealthMetaAddressV4};
use xcr_secrets::owner_only::{read_owner_only_file, write_owner_only_file};

use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, rpc_call};
use crate::stealth::{
    BoundedStealthSeenCache, MatchedStealthCandidate, StealthScanMatchV2, StealthScanOptions,
    fetch_stealth_announcements_by_seq, scan_stealth_records, scan_stealth_slice,
    stream_stealth_outputs_since,
};
use crate::transfers::announce_stealth_output_with_retry;
use crate::vault_session::{SidecarKind, WalletSession};

/// Strict upper bound on pages fetched during a single stealth scan call (`4,096` pages × `4,096`
/// headers/page = `16,777,216` headers per call), defeating infinite `has_more = true` peer DoS.
pub const MAX_STEALTH_SCAN_PAGES: usize = 4_096;

/// AEAD purpose string binding `<wallet>.stealthoutbox` to `xcr_crypto::custody_codecs::sidecars`.
const STEALTH_OUTBOX_PURPOSE: &str = "XCR.WALLET.STEALTH_OUTBOX.V1";

/// Maximum pending outbound `AnnounceStealthOutputV3` entries stored in one outbox journal.
pub const MAX_PENDING_STEALTH_ANNOUNCEMENTS: usize = 1_024;

/// Maximum serialized byte size of one `output_bytes` or `encrypted_memo` field in the outbox.
const MAX_OUTBOX_FIELD_BYTES: usize = 8 * 1024;

/// One outbound `AnnounceStealthOutputV3` payload journaled durably BEFORE submitting
/// `SubmitBulletproofFastPay` so a crash or network drop never strands stealth funds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingStealthAnnouncement {
    pub tx_id: Hash32,
    pub one_time_address: Address,
    pub output_bytes: Vec<u8>,
    pub encrypted_memo: Vec<u8>,
}

fn encode_pending_announcements_plaintext(entries: &[PendingStealthAnnouncement]) -> Vec<u8> {
    let take_count = entries.len().min(MAX_PENDING_STEALTH_ANNOUNCEMENTS);
    let mut out = Vec::with_capacity(12 + take_count * 128);
    out.extend_from_slice(&STEALTH_PENDING_MAGIC);
    out.extend_from_slice(&(take_count as u32).to_le_bytes());
    for e in &entries[..take_count] {
        out.extend_from_slice(e.tx_id.as_bytes());
        out.extend_from_slice(e.one_time_address.as_bytes());
        out.extend_from_slice(&(e.output_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&e.output_bytes);
        out.extend_from_slice(&(e.encrypted_memo.len() as u32).to_le_bytes());
        out.extend_from_slice(&e.encrypted_memo);
    }
    out
}

fn decode_pending_announcements_plaintext(raw: &[u8]) -> Option<Vec<PendingStealthAnnouncement>> {
    if raw.len() < 12 || raw[..8] != STEALTH_PENDING_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes(raw[8..12].try_into().ok()?) as usize;
    if count > MAX_PENDING_STEALTH_ANNOUNCEMENTS {
        return None;
    }
    let mut pos = 12usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tx_id = Hash32::from_bytes(raw.get(pos..pos + 32)?.try_into().ok()?);
        pos += 32;
        let one_time_address = Address::from_bytes(raw.get(pos..pos + 32)?.try_into().ok()?);
        pos += 32;
        let out_len = u32::from_le_bytes(raw.get(pos..pos + 4)?.try_into().ok()?) as usize;
        pos += 4;
        if out_len == 0 || out_len > MAX_OUTBOX_FIELD_BYTES {
            return None;
        }
        let output_bytes = raw.get(pos..pos + out_len)?.to_vec();
        pos += out_len;
        let memo_len = u32::from_le_bytes(raw.get(pos..pos + 4)?.try_into().ok()?) as usize;
        pos += 4;
        if memo_len > MAX_OUTBOX_FIELD_BYTES {
            return None;
        }
        let encrypted_memo = raw.get(pos..pos + memo_len)?.to_vec();
        pos += memo_len;
        out.push(PendingStealthAnnouncement {
            tx_id,
            one_time_address,
            output_bytes,
            encrypted_memo,
        });
    }
    if pos != raw.len() {
        return None;
    }
    Some(out)
}

/// Loads all pending outbound stealth announcements sealed at `outbox_path` for `seed`.
pub fn load_pending_stealth_announcements(
    outbox_path: &Path,
    seed: &[u8; 32],
) -> io::Result<Vec<PendingStealthAnnouncement>> {
    let raw = match read_owner_only_file(outbox_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut plain = open_wallet_file(seed, STEALTH_OUTBOX_PURPOSE, &raw).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "failed to authenticate pending stealth announcement journal",
        )
    })?;
    let parsed = decode_pending_announcements_plaintext(&plain).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupted XCRSPND1 pending stealth announcement journal",
        )
    });
    xcr_secrets::wipe_vec(&mut plain);
    parsed
}

fn save_pending_stealth_announcements(
    outbox_path: &Path,
    seed: &[u8; 32],
    entries: &[PendingStealthAnnouncement],
) -> io::Result<()> {
    if entries.is_empty() {
        return match fs::remove_file(outbox_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
    }
    let mut plain = encode_pending_announcements_plaintext(entries);
    let mut nonce = [0u8; 12];
    loop {
        xcr_crypto::os_random_fill(&mut nonce);
        if nonce != [0u8; 12] {
            break;
        }
    }
    let sealed = try_seal_wallet_file(seed, STEALTH_OUTBOX_PURPOSE, &plain, nonce);
    xcr_secrets::wipe_bytes(&mut nonce);
    xcr_secrets::wipe_vec(&mut plain);
    let bytes = sealed.ok_or_else(|| {
        io::Error::other("failed to seal XCRSPND1 pending stealth announcement journal")
    })?;
    write_owner_only_file(outbox_path, &bytes)
}

/// Durably journals `entry` into `outbox_path` (atomic write-temp-fsync-rename via
/// `xcr_secrets::write_owner_only_file`) **BEFORE** submitting `SubmitBulletproofFastPay`.
pub fn record_pending_stealth_announcement(
    outbox_path: &Path,
    seed: &[u8; 32],
    entry: PendingStealthAnnouncement,
) -> io::Result<()> {
    if StealthOutput::from_bytes(&entry.output_bytes).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to journal malformed V3 stealth output bytes",
        ));
    }
    let mut entries = load_pending_stealth_announcements(outbox_path, seed)?;
    if let Some(existing) = entries
        .iter_mut()
        .find(|e| e.one_time_address == entry.one_time_address)
    {
        *existing = entry;
    } else {
        if entries.len() >= MAX_PENDING_STEALTH_ANNOUNCEMENTS {
            return Err(io::Error::other(
                "pending stealth announcement journal is full; replay pending announcements first",
            ));
        }
        entries.push(entry);
    }
    save_pending_stealth_announcements(outbox_path, seed, &entries)
}

/// Removes a settled & acknowledged (or explicitly rejected) stealth announcement from
/// `outbox_path`.
pub fn remove_pending_stealth_announcement(
    outbox_path: &Path,
    seed: &[u8; 32],
    one_time_address: &Address,
) -> io::Result<()> {
    let mut entries = load_pending_stealth_announcements(outbox_path, seed)?;
    let before = entries.len();
    entries.retain(|e| &e.one_time_address != one_time_address);
    if entries.len() != before {
        save_pending_stealth_announcements(outbox_path, seed, &entries)?;
    }
    Ok(())
}

/// Replays every durably journaled pending `AnnounceStealthOutputV3` payload at `outbox_path`
/// against `node_addr`, removing each entry ONLY after receiving explicit `AckStealthAnnounce`.
///
/// Returns the number of announcements confirmed and pruned. If any entry fails all retry
/// attempts, all remaining unconfirmed entries stay durably on disk and the error is returned.
pub fn replay_pending_stealth_announcements_at(
    outbox_path: &Path,
    seed: &[u8; 32],
    node_addr: SocketAddr,
) -> io::Result<usize> {
    let entries = load_pending_stealth_announcements(outbox_path, seed)?;
    if entries.is_empty() {
        return Ok(0);
    }
    let mut confirmed = 0usize;
    let mut remaining = Vec::new();
    let mut first_err: Option<io::Error> = None;
    for entry in entries {
        match announce_stealth_output_with_retry(
            node_addr,
            entry.output_bytes.clone(),
            entry.encrypted_memo.clone(),
            entry.tx_id,
            entry.one_time_address,
        ) {
            Ok(()) => confirmed += 1,
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
                remaining.push(entry);
            }
        }
    }
    save_pending_stealth_announcements(outbox_path, seed, &remaining)?;
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(confirmed)
}

/// Cohesive per-session stealth sync, claim, and outbound announcement engine borrowing a
/// [`WalletSession`] (zero global mutable state, explicit network, type-enforced duress scope).
pub struct StealthSyncEngine<'a> {
    session: &'a mut WalletSession,
    seen_non_mine: BoundedStealthSeenCache,
}

impl<'a> StealthSyncEngine<'a> {
    /// Creates a [`StealthSyncEngine`] attached to `session`.
    pub fn new(session: &'a mut WalletSession) -> Self {
        Self {
            session,
            seen_non_mine: BoundedStealthSeenCache::default(),
        }
    }

    /// Returns the V3 stealth meta-address for this session.
    pub fn stealth_meta_address(&self) -> StealthMetaAddress {
        xcr_sdk::stealth_keypair(self.session.network_seed()).meta_address()
    }

    /// Returns the canonical `address/private:...` V3 stealth URI for this session.
    pub fn stealth_uri(&self) -> String {
        self.stealth_meta_address().to_uri()
    }

    /// Returns the Year-80/150 V4 stealth meta-address (`ML-KEM-1024 + SLH-DSA-256s`).
    pub fn stealth_meta_address_v4(&self) -> StealthMetaAddressV4 {
        xcr_sdk::stealth_keypair_v4(self.session.network_seed()).meta_address()
    }

    /// Returns the canonical `address/private:...` V4 stealth URI via `StealthMetaAddressV4::to_uri`.
    pub fn stealth_uri_v4(&self) -> String {
        self.stealth_meta_address_v4().to_uri()
    }

    /// Parses a V4 stealth URI strictly via `xcr-crypto`'s canonical [`StealthMetaAddressV4::from_uri`].
    pub fn parse_v4_uri(uri: &str) -> Option<StealthMetaAddressV4> {
        StealthMetaAddressV4::from_uri(uri)
    }

    /// Publishes this session's V3 stealth meta-address to `node_addr` and returns its short code.
    pub fn publish_stealth_address(&self, node_addr: SocketAddr) -> io::Result<String> {
        let meta = self.stealth_meta_address();
        match rpc_call(
            node_addr,
            &NodeRpcRequest::PublishStealthAddress {
                meta_bytes: meta.to_bytes(),
            },
            DEFAULT_RPC_TIMEOUT,
        )? {
            NodeRpcResponse::StealthAddressPublished { id } if id == meta.id() => {
                Ok(meta.short_code())
            }
            NodeRpcResponse::Error(e) => Err(io::Error::other(e)),
            other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
        }
    }

    /// Resets this session's persisted and in-memory stealth cursor and pending unclaimed seqs.
    pub fn reset_cursor(&mut self, node_addr: SocketAddr) -> io::Result<()> {
        self.session.save_stealth_cursor(node_addr, 0)?;
        self.session.save_stealth_pending_seqs(&[])?;
        self.seen_non_mine = BoundedStealthSeenCache::default();
        Ok(())
    }

    /// Durably journals an outbound `AnnounceStealthOutputV3` payload BEFORE submitting
    /// `SubmitBulletproofFastPay` (scoped to `self.session.scope()`).
    pub fn record_pending_announcement(&self, entry: PendingStealthAnnouncement) -> io::Result<()> {
        let Some(path) = self.session.sidecar_path(SidecarKind::StealthOutbox) else {
            return Ok(());
        };
        record_pending_stealth_announcement(&path, self.session.network_seed(), entry)
    }

    /// Removes a confirmed or rejected outbound announcement from this session's journal.
    pub fn remove_pending_announcement(&self, one_time_address: &Address) -> io::Result<()> {
        let Some(path) = self.session.sidecar_path(SidecarKind::StealthOutbox) else {
            return Ok(());
        };
        remove_pending_stealth_announcement(&path, self.session.network_seed(), one_time_address)
    }

    /// Replays all pending outbound stealth announcements stored in this session's journal.
    pub fn replay_pending_announcements(&self, node_addr: SocketAddr) -> io::Result<usize> {
        let Some(path) = self.session.sidecar_path(SidecarKind::StealthOutbox) else {
            return Ok(0);
        };
        replay_pending_stealth_announcements_at(&path, self.session.network_seed(), node_addr)
    }

    /// Streams, scans, and optionally claims stealth outputs using this session's explicit
    /// `ChainDomain`, active rotated account, per-session cursor, and role-scoped sidecars.
    ///
    /// - Enforces [`MAX_STEALTH_SCAN_PAGES`] cap across paginated fetches.
    /// - NEVER advances the cursor past unclaimed hits when `claim_matches == false` without
    ///   tracking them (and tracks them durably when disk-backed or in-session when diskless).
    /// - NEVER advances the cursor past zero-Janus fallback records (`C-10`).
    pub fn scan_and_claim(
        &mut self,
        node_addr: SocketAddr,
        claim_matches: bool,
        options: &StealthScanOptions,
    ) -> io::Result<(usize, u64, Vec<StealthScanMatchV2>)> {
        let chain = self.session.chain_domain();
        let active = self.session.active_account();
        let account_addr = active.address;
        let account_pk = active.public_key();
        let stealth_kp = xcr_sdk::stealth_keypair(self.session.network_seed());
        let start_seq = self.session.load_stealth_cursor(node_addr);
        let mut pending_seqs: BTreeSet<u64> = self
            .session
            .load_stealth_pending_seqs()
            .into_iter()
            .collect();

        let mut matched_hits: Vec<(Option<u64>, MatchedStealthCandidate)> = Vec::new();
        let mut seen_matched_addrs: HashSet<Address> = HashSet::new();

        // 1. Re-fetch any previously tracked unclaimed sequences first.
        if !pending_seqs.is_empty() {
            let to_recheck: Vec<u64> = pending_seqs.iter().copied().collect();
            if let Ok(rechecked) = fetch_stealth_announcements_by_seq(
                node_addr,
                &to_recheck,
                Duration::from_millis(2_500),
            ) {
                // `RB2-L05`: Only prune a pending sequence when the node explicitly returns its
                // announcement with `Amount::ZERO` (spent/claimed). NEVER prune omitted sequences
                // on empty or incomplete `StealthAnnouncementsBySeq` replies!
                for (seq, rec) in rechecked {
                    if rec.1.is_zero() {
                        pending_seqs.remove(&seq);
                        continue;
                    }
                    let (hits, _) =
                        scan_stealth_slice(&stealth_kp, std::slice::from_ref(&rec), false);
                    for hit in hits {
                        if !hit.1.is_zero() && seen_matched_addrs.insert(hit.0) {
                            matched_hits.push((Some(seq), hit));
                        }
                    }
                }
            }
        }

        // 2. Stream new announcements with bounded page cap & per-session negative cache.
        let mut total_scanned = 0usize;
        let mut earliest_unverified_janus_seq: Option<u64> = None;
        let mut saw_unsequenced_zero_janus = false;
        let seen_cache = &mut self.seen_non_mine;
        let stream_summary = stream_stealth_outputs_since(
            node_addr,
            start_seq,
            options,
            Duration::from_millis(2_500),
            |batch| {
                total_scanned = total_scanned.saturating_add(batch.len());
                let mut unscanned_seqs = Vec::with_capacity(batch.len());
                let mut unscanned_recs = Vec::with_capacity(batch.len());
                for (seq_opt, rec) in batch {
                    if rec.6 == [0u8; 16] {
                        match seq_opt {
                            Some(seq) => {
                                earliest_unverified_janus_seq = Some(
                                    earliest_unverified_janus_seq
                                        .map_or(*seq, |prev| prev.min(*seq)),
                                );
                            }
                            None => saw_unsequenced_zero_janus = true,
                        }
                    }
                    if seen_cache.contains(&rec.0) {
                        continue;
                    }
                    unscanned_seqs.push(*seq_opt);
                    unscanned_recs.push(rec.clone());
                }
                if unscanned_recs.is_empty() {
                    return Ok(());
                }
                let seq_by_addr: HashMap<Address, Option<u64>> = unscanned_recs
                    .iter()
                    .zip(unscanned_seqs.iter())
                    .map(|(rec, &seq)| (rec.0, seq))
                    .collect();
                let (hits, newly_rejected) =
                    scan_stealth_records(&stealth_kp, &unscanned_recs, true);
                for addr in newly_rejected {
                    seen_cache.insert(addr);
                }
                for hit in hits {
                    if seen_matched_addrs.insert(hit.0) {
                        let seq_opt = seq_by_addr.get(&hit.0).copied().flatten();
                        matched_hits.push((seq_opt, hit));
                    }
                }
                Ok(())
            },
        )?;

        let mut matched = Vec::with_capacity(matched_hits.len());
        let mut earliest_untracked_unclaimed_seq: Option<u64> = None;
        let mut saw_unsequenced_unclaimed_hit = false;
        let has_disk_pending = self
            .session
            .sidecar_path(SidecarKind::StealthPending)
            .is_some();

        for (seq_opt, (one_time_address, utxo_amt, mut stealth_tweak, dec_memo)) in matched_hits {
            if utxo_amt.is_zero() {
                xcr_secrets::wipe_bytes(&mut stealth_tweak);
                if let Some(seq) = seq_opt {
                    pending_seqs.remove(&seq);
                }
                continue;
            }
            if !claim_matches {
                xcr_secrets::wipe_bytes(&mut stealth_tweak);
                match seq_opt {
                    Some(seq) if has_disk_pending => {
                        pending_seqs.insert(seq);
                    }
                    Some(seq) => {
                        // Diskless session: record in-memory AND refuse to advance cursor past seq!
                        pending_seqs.insert(seq);
                        earliest_untracked_unclaimed_seq = Some(
                            earliest_untracked_unclaimed_seq.map_or(seq, |prev| prev.min(seq)),
                        );
                    }
                    None => {
                        saw_unsequenced_unclaimed_hit = true;
                    }
                }
                matched.push((one_time_address, utxo_amt, false, Amount::ZERO, dec_memo));
                continue;
            }
            let claim_bytes = stealth_kp
                .sign_claim(&chain, &one_time_address, &account_addr, &stealth_tweak)
                .to_bytes();
            let req = NodeRpcRequest::ClaimStealthUtxoV3 {
                one_time_address,
                claimant_account: account_addr,
                claimant_pubkey: account_pk,
                claim_bytes,
            };
            xcr_secrets::wipe_bytes(&mut stealth_tweak);
            let claim_resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
            match claim_resp {
                NodeRpcResponse::StealthClaimReceipt {
                    accepted: true,
                    claimed_amount,
                    new_account_balance,
                    ..
                } => {
                    if let Some(seq) = seq_opt {
                        pending_seqs.remove(&seq);
                    }
                    if !self.session.is_decoy()
                        && let Some(hist_path) = self.session.sidecar_path(SidecarKind::History)
                    {
                        EncryptedActivityLog::append_and_persist(
                            &hist_path,
                            self.session.network_seed(),
                            "received",
                            claimed_amount,
                            one_time_address.short_hex(),
                            dec_memo.as_deref().unwrap_or(""),
                        );
                    }
                    matched.push((
                        one_time_address,
                        claimed_amount,
                        true,
                        new_account_balance,
                        dec_memo,
                    ));
                }
                _ => {
                    match seq_opt {
                        Some(seq) if has_disk_pending => {
                            pending_seqs.insert(seq);
                        }
                        Some(seq) => {
                            pending_seqs.insert(seq);
                            earliest_untracked_unclaimed_seq = Some(
                                earliest_untracked_unclaimed_seq.map_or(seq, |prev| prev.min(seq)),
                            );
                        }
                        None => {
                            saw_unsequenced_unclaimed_hit = true;
                        }
                    }
                    matched.push((one_time_address, utxo_amt, false, Amount::ZERO, dec_memo));
                }
            }
        }

        let pending_vec: Vec<u64> = pending_seqs.iter().copied().collect();
        self.session.save_stealth_pending_seqs(&pending_vec)?;

        let effective_cursor = match stream_summary.next_seq {
            Some(next_seq) if !saw_unsequenced_unclaimed_hit && !saw_unsequenced_zero_janus => {
                let mut safe_next = next_seq;
                if let Some(janus_seq) = earliest_unverified_janus_seq {
                    safe_next = safe_next.min(janus_seq);
                }
                if let Some(unclaimed_seq) = earliest_untracked_unclaimed_seq {
                    safe_next = safe_next.min(unclaimed_seq);
                }
                if safe_next > start_seq {
                    self.session.save_stealth_cursor(node_addr, safe_next)?;
                }
                safe_next
            }
            _ => start_seq,
        };

        Ok((total_scanned, effective_cursor, matched))
    }
}
