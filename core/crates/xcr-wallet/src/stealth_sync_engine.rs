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

//! Cohesive Deep Module for stealth address synchronization, claiming, and crash-safe outbound
//! announcement journaling ([`StealthSyncEngine`], [`PendingStealthAnnouncement`]).
//!
//! - Replaces global mutable stealth cursor maps with per-[`WalletSession`] cursor and pending
//!   state bound to an explicit [`xcr_consensus::NetworkProfile`].
//! - Delegates `XCRSCUR1` / `XCRSPND1` / `XCRSOUT1` / wallet-private AEAD framing strictly to
//!   `xcr_crypto::custody_codecs::sidecars`.
//! - Enforces [`MAX_STEALTH_SCAN_PAGES`] across every paginated RPC scan loop so a malicious node
//!   cannot trap a wallet in an infinite pagination loop while persisting cursor progress across
//!   multi-window catch-up (`S4-10`).
//! - Journals outbound `AnnounceStealthOutputV3` payloads durably BEFORE submitting
//!   `SubmitBulletproofFastPay`, preventing stranded stealth funds on crash or transient RPC drop.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

pub use xcr_crypto::custody_codecs::sidecars::{
    MAX_STEALTH_OUTBOX_RECORDS as MAX_PENDING_STEALTH_ANNOUNCEMENTS, STEALTH_OUTBOX_MAGIC,
    STEALTH_OUTBOX_PURPOSE, StealthOutboxRecord as PendingStealthAnnouncement,
    decode_stealth_outbox_records, encode_stealth_outbox_records,
};
use xcr_crypto::custody_codecs::sidecars::{open_wallet_file, try_seal_wallet_file_v2};
use xcr_crypto::{StealthMetaAddress, StealthOutput};
use xcr_p2p::rpc::{NodeRpcRequest, NodeRpcResponse};
use xcr_p2p::{ContractWaitPolicy, FnRpcObserver, RpcEvent, RpcTransport};
use xcr_primitives::{Address, Amount};
use xcr_sdk::{EncryptedActivityLog, StealthMetaAddressV4};
use xcr_secrets::owner_only::{read_owner_only_file, write_owner_only_file};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::stealth::{
    BoundedStealthSeenCache, MAX_STEALTH_SCAN_WINDOWS, MatchedStealthCandidate, StealthScanMatchV2,
    StealthScanOptions, fetch_stealth_announcements_by_seq, scan_stealth_records,
    scan_stealth_slice, stream_stealth_outputs_since_with_page_cap,
};
use crate::transfers::announce_stealth_output_with_retry;
use crate::vault_session::{SidecarKind, WalletSession};

fn stealth_transport_call(
    transport: &mut RpcTransport,
    req: &NodeRpcRequest,
) -> io::Result<NodeRpcResponse> {
    let mut responded = transport.endpoints().first().copied();
    let mut obs = FnRpcObserver(|ev: RpcEvent<'_>| {
        if let RpcEvent::Succeeded { endpoint, .. } = ev {
            responded = Some(endpoint);
        }
    });
    let policy = transport.policy();
    let resp = transport.call_with_policy_and_observer(req, policy, &mut obs)?;
    if let Some(ep) = responded {
        crate::silent_sos::observe(ep, req, &resp);
    }
    Ok(resp)
}

/// Strict upper bound on pages fetched during a single stealth scan call (`4,096` pages × `4,096`
/// headers/page = `16,777,216` headers per window), defeating infinite `has_more = true` peer DoS
/// while persisting cursor progress between windows (`S4-10`).
pub const MAX_STEALTH_SCAN_PAGES: usize = 4_096;

/// Loads all pending outbound stealth announcements sealed at `outbox_path` for `seed` via
/// `xcr-protocol`'s canonical `XCRSOUT1` codec (`S7`).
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
    let parsed = decode_stealth_outbox_records(&plain).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupted XCRSOUT1 pending stealth announcement journal: {e}"),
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
    let mut plain = encode_stealth_outbox_records(entries).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid XCRSOUT1 pending stealth announcement journal: {e}"),
        )
    })?;
    let mut nonce = [0u8; 24];
    loop {
        xcr_crypto::os_random_fill(&mut nonce);
        if nonce != [0u8; 24] {
            break;
        }
    }
    let sealed = try_seal_wallet_file_v2(seed, STEALTH_OUTBOX_PURPOSE, &plain, nonce);
    xcr_secrets::wipe_bytes(&mut nonce);
    xcr_secrets::wipe_vec(&mut plain);
    let bytes = sealed.ok_or_else(|| {
        io::Error::other("failed to seal XCRSOUT1 pending stealth announcement journal")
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
        let mut transport = RpcTransport::single(
            node_addr,
            ContractWaitPolicy::full_confirm(DEFAULT_RPC_TIMEOUT),
        );
        self.publish_stealth_address_with_transport(&mut transport)
    }

    /// Transport-injected variant of [`Self::publish_stealth_address`] (`DM-B1`).
    pub fn publish_stealth_address_with_transport(
        &self,
        transport: &mut RpcTransport,
    ) -> io::Result<String> {
        let meta = self.stealth_meta_address();
        match stealth_transport_call(
            transport,
            &NodeRpcRequest::PublishStealthAddress {
                meta_bytes: meta.to_bytes(),
            },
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
    /// - Loops across bounded windows (`MAX_STEALTH_SCAN_WINDOWS` × `MAX_STEALTH_SCAN_PAGES`) on
    ///   `has_more`, persisting cursor progress after each window so scans never silently truncate
    ///   at `16,777,216` outputs while failing closed with an explicit error if a malicious peer
    ///   exceeds the safety cap (`MD-17`).
    /// - NEVER advances the cursor past unclaimed hits when `claim_matches == false` without
    ///   tracking them (and tracks them durably when disk-backed or in-session when diskless).
    /// - NEVER advances the cursor past zero-Janus fallback records (`C-10`).
    pub fn scan_and_claim(
        &mut self,
        node_addr: SocketAddr,
        claim_matches: bool,
        options: &StealthScanOptions,
    ) -> io::Result<(usize, u64, Vec<StealthScanMatchV2>)> {
        let mut total_scanned = 0usize;
        let mut all_matched = Vec::new();
        let mut last_cursor = self.session.load_stealth_cursor(node_addr);
        for _window in 0..MAX_STEALTH_SCAN_WINDOWS {
            let (scanned, cursor, matched, has_more) = self.scan_and_claim_with_page_cap(
                node_addr,
                claim_matches,
                options,
                MAX_STEALTH_SCAN_PAGES,
            )?;
            total_scanned = total_scanned.saturating_add(scanned);
            all_matched.extend(matched);
            if !has_more {
                return Ok((total_scanned, cursor, all_matched));
            }
            if cursor <= last_cursor {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stealth scan window cursor failed to advance while has_more=true",
                ));
            }
            last_cursor = cursor;
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "stealth scan exceeded safety cap ({MAX_STEALTH_SCAN_WINDOWS} windows); progress saved at seq {last_cursor}"
            ),
        ))
    }

    /// Like [`Self::scan_and_claim`] with an explicit per-window `max_pages` ceiling (clamped to
    /// `1..=MAX_STEALTH_SCAN_PAGES`), returning `(total_scanned, effective_cursor, matched,
    /// has_more)` AFTER persisting `effective_cursor` and pending sequences (`S4-10`).
    pub fn scan_and_claim_with_page_cap(
        &mut self,
        node_addr: SocketAddr,
        claim_matches: bool,
        options: &StealthScanOptions,
        max_pages: usize,
    ) -> io::Result<(usize, u64, Vec<StealthScanMatchV2>, bool)> {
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
        let stream_summary = stream_stealth_outputs_since_with_page_cap(
            node_addr,
            start_seq,
            options,
            max_pages,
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
        let mut claim_transport = claim_matches.then(|| {
            RpcTransport::single(
                node_addr,
                ContractWaitPolicy::full_confirm(DEFAULT_RPC_TIMEOUT),
            )
        });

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
            let Some(transport) = claim_transport.as_mut() else {
                return Err(io::Error::other("claim transport not initialized"));
            };
            let claim_resp = stealth_transport_call(transport, &req)?;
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

        Ok((
            total_scanned,
            effective_cursor,
            matched,
            stream_summary.has_more,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use xcr_consensus::NetworkProfile;
    use xcr_crypto::custody_codecs::sidecars::STEALTH_PENDING_MAGIC;
    use xcr_crypto::derive_stealth_output_with_memo_key;
    use xcr_p2p::rpc::CompactStealthHeaderWire;
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_primitives::Hash32;

    #[test]
    fn s7_stealth_outbox_uses_canonical_xcrsout1_and_rejects_colliding_xcrspnd1() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_s7_outbox_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();
        let outbox_path = dir.join("wallet.stealthoutbox");
        let seed = [0x4Au8; 32];
        let recipient_meta = xcr_sdk::stealth_keypair(&[0x5Bu8; 32]).meta_address();
        let (out, _, _) =
            derive_stealth_output_with_memo_key(&recipient_meta, &[0x6Cu8; 32]).unwrap();
        let entry = PendingStealthAnnouncement {
            tx_id: Hash32([0x7Du8; 32]),
            one_time_address: out.one_time_address,
            output_bytes: out.to_bytes(),
            encrypted_memo: b"encrypted-memo-payload".to_vec(),
        };

        record_pending_stealth_announcement(&outbox_path, &seed, entry.clone()).unwrap();
        let loaded = load_pending_stealth_announcements(&outbox_path, &seed).unwrap();
        assert_eq!(loaded, vec![entry.clone()]);

        // Verify the AEAD plaintext uses canonical `XCRSOUT1` (NEVER colliding `XCRSPND1`).
        let raw_sealed = read_owner_only_file(&outbox_path).unwrap();
        let plain = open_wallet_file(&seed, STEALTH_OUTBOX_PURPOSE, &raw_sealed).unwrap();
        assert_eq!(&plain[..8], &STEALTH_OUTBOX_MAGIC);
        assert_ne!(&plain[..8], &STEALTH_PENDING_MAGIC);

        // Tampering magic to legacy colliding `XCRSPND1` MUST fail closed on decode/load.
        let mut legacy_plain = plain;
        legacy_plain[..8].copy_from_slice(&STEALTH_PENDING_MAGIC);
        let bad_sealed =
            try_seal_wallet_file_v2(&seed, STEALTH_OUTBOX_PURPOSE, &legacy_plain, [0x22; 24])
                .unwrap();
        write_owner_only_file(&outbox_path, &bad_sealed).unwrap();
        let err = load_pending_stealth_announcements(&outbox_path, &seed).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s4_10_stealth_sync_engine_persists_progress_across_multi_window_catchup() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_s4_10_multiwindow_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("multiwindow.wallet");
        let master = xcr_sdk::new_master_seed();
        let wf = crate::wallet_file::WalletFile::new(&wallet_path);
        crate::save_wallet_seed(&wf, &master).unwrap();

        let vault = crate::vault_session::WalletVault::new(wf, NetworkProfile::LocalDevnet);
        let mut session = vault.unlock().unwrap();
        let my_meta = xcr_sdk::stealth_keypair(session.network_seed()).meta_address();
        let other_meta = xcr_sdk::stealth_keypair(&[0x91; 32]).meta_address();
        let (mine_early, _, _) =
            derive_stealth_output_with_memo_key(&my_meta, &[0x11; 32]).unwrap();
        let (mine_late, _, _) = derive_stealth_output_with_memo_key(&my_meta, &[0x22; 32]).unwrap();
        let (other_out, _, _) =
            derive_stealth_output_with_memo_key(&other_meta, &[0x33; 32]).unwrap();

        let mk_rec = |o: &StealthOutput, amt: u128| {
            (
                o.one_time_address,
                Amount::from_credits(amt).unwrap(),
                o.ephemeral_pub,
                o.view_tag,
                Vec::new(),
                o.kem_ciphertext.clone(),
                o.janus_tag,
                o.out_ciphertext.clone(),
            )
        };
        // 10 total outputs served 2 per page => 5 pages total.
        // With `max_pages = 2`, catch-up requires 3 windows (pages 1-2 -> seq 4, pages 3-4 -> seq 8,
        // page 5 -> seq 10) instead of bricking at page 2!
        let mut records = Vec::new();
        let mut headers = Vec::new();
        for seq in 0..10u64 {
            let (out, amt) = match seq {
                1 => (&mine_early, 5u128),
                8 => (&mine_late, 9u128),
                _ => (&other_out, 1u128),
            };
            let rec = mk_rec(out, amt);
            headers.push(CompactStealthHeaderWire {
                seq,
                view_tag: rec.3,
                pq_view_tag: rec.3,
                epoch_hint: 50,
                short_digest: [rec.0.0[0], rec.0.0[1]],
            });
            records.push(rec);
        }

        let mut ep = DatagramEndpoint::bind_loopback(0xc841, Duration::from_millis(80)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStealthHeadersSince {
                        since_seq, limit, ..
                    } => {
                        let start = (since_seq as usize).min(headers.len());
                        let end = (start + (limit as usize).min(2)).min(headers.len());
                        NodeRpcResponse::StealthHeadersSince {
                            headers: headers[start..end].to_vec(),
                            next_seq: end as u64,
                            total_seq: headers.len() as u64,
                            has_more: end < headers.len(),
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        let recs = seqs
                            .into_iter()
                            .filter_map(|s| records.get(s as usize).cloned().map(|r| (s, r)))
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records: recs }
                    }
                    NodeRpcRequest::ClaimStealthUtxoV3 {
                        one_time_address, ..
                    } => {
                        let amt = if one_time_address == mine_early.one_time_address {
                            Amount::from_credits(5).unwrap()
                        } else {
                            Amount::from_credits(9).unwrap()
                        };
                        NodeRpcResponse::StealthClaimReceipt {
                            accepted: true,
                            claimed_amount: amt,
                            new_account_balance: amt,
                            fee_burned: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "claimed".into(),
                        }
                    }
                    _ => continue,
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let opts = StealthScanOptions {
            max_headers_per_page: 2,
            ..Default::default()
        };

        // Window 1 (2 pages = seqs 0..4): claims `mine_early` at seq 1, persists cursor = 4, has_more = true!
        let (s1, c1, m1, more1) = session
            .stealth_engine()
            .scan_and_claim_with_page_cap(node_addr, true, &opts, 2)
            .unwrap();
        assert_eq!(s1, 4);
        assert_eq!(c1, 4);
        assert!(more1, "window 1 must report has_more = true");
        assert_eq!(m1.len(), 1);
        assert!(m1[0].2);
        assert_eq!(session.load_stealth_cursor(node_addr), 4);

        // Window 2 (2 pages = seqs 4..8): resumes from persisted cursor 4, persists cursor = 8, has_more = true!
        let (s2, c2, m2, more2) = session
            .stealth_engine()
            .scan_and_claim_with_page_cap(node_addr, true, &opts, 2)
            .unwrap();
        assert_eq!(s2, 4);
        assert_eq!(c2, 8);
        assert!(more2, "window 2 must report has_more = true");
        assert!(m2.is_empty());
        assert_eq!(session.load_stealth_cursor(node_addr), 8);

        // Window 3 (final page = seqs 8..10): claims `mine_late` at seq 8, persists cursor = 10, has_more = false!
        let (s3, c3, m3, more3) = session
            .stealth_engine()
            .scan_and_claim_with_page_cap(node_addr, true, &opts, 2)
            .unwrap();
        assert_eq!(s3, 2);
        assert_eq!(c3, 10);
        assert!(!more3, "final window must report has_more = false");
        assert_eq!(m3.len(), 1);
        assert!(m3[0].2);
        assert_eq!(session.load_stealth_cursor(node_addr), 10);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s7_stealth_outbox_codec_roundtrip_uses_xcrsout1_and_rejects_xcrspnd1() {
        let seed = [0x4Bu8; 32];
        let recipient_meta = xcr_sdk::stealth_keypair(&[0x5Cu8; 32]).meta_address();
        let (out, _, _) =
            derive_stealth_output_with_memo_key(&recipient_meta, &[0x6Du8; 32]).unwrap();
        let entry = PendingStealthAnnouncement {
            tx_id: Hash32([0x7Eu8; 32]),
            one_time_address: out.one_time_address,
            output_bytes: out.to_bytes(),
            encrypted_memo: b"encrypted-memo-payload".to_vec(),
        };
        let encoded = encode_stealth_outbox_records(std::slice::from_ref(&entry)).unwrap();
        assert_eq!(&encoded[..8], &STEALTH_OUTBOX_MAGIC);
        assert_ne!(&encoded[..8], &STEALTH_PENDING_MAGIC);
        let sealed =
            try_seal_wallet_file_v2(&seed, STEALTH_OUTBOX_PURPOSE, &encoded, [0x19; 24]).unwrap();
        let opened = open_wallet_file(&seed, STEALTH_OUTBOX_PURPOSE, &sealed).unwrap();
        assert_eq!(decode_stealth_outbox_records(&opened).unwrap(), vec![entry]);

        // Legacy colliding `XCRSPND1` magic MUST fail closed!
        let mut legacy = encoded;
        legacy[..8].copy_from_slice(&STEALTH_PENDING_MAGIC);
        assert!(decode_stealth_outbox_records(&legacy).is_err());
    }

    #[test]
    fn s4_10_diskless_stealth_sync_engine_advances_across_multi_window_catchup() {
        let seed = [0x61u8; 32];
        let mut session = WalletSession::from_network_seed(
            seed,
            NetworkProfile::LocalDevnet,
            None,
            xcr_sdk::SlotRole::Alone,
        );
        let my_meta = xcr_sdk::stealth_keypair(session.network_seed()).meta_address();
        let other_meta = xcr_sdk::stealth_keypair(&[0x92; 32]).meta_address();
        let (mine_early, _, _) =
            derive_stealth_output_with_memo_key(&my_meta, &[0x12; 32]).unwrap();
        let (mine_late, _, _) = derive_stealth_output_with_memo_key(&my_meta, &[0x23; 32]).unwrap();
        let (other_out, _, _) =
            derive_stealth_output_with_memo_key(&other_meta, &[0x34; 32]).unwrap();

        let mk_rec = |o: &StealthOutput, amt: u128| {
            (
                o.one_time_address,
                Amount::from_credits(amt).unwrap(),
                o.ephemeral_pub,
                o.view_tag,
                Vec::new(),
                o.kem_ciphertext.clone(),
                o.janus_tag,
                o.out_ciphertext.clone(),
            )
        };
        let mut records = Vec::new();
        let mut headers = Vec::new();
        for seq in 0..10u64 {
            let (out, amt) = match seq {
                1 => (&mine_early, 5u128),
                8 => (&mine_late, 9u128),
                _ => (&other_out, 1u128),
            };
            let rec = mk_rec(out, amt);
            headers.push(CompactStealthHeaderWire {
                seq,
                view_tag: rec.3,
                pq_view_tag: rec.3,
                epoch_hint: 50,
                short_digest: [rec.0.0[0], rec.0.0[1]],
            });
            records.push(rec);
        }

        let mut ep = DatagramEndpoint::bind_loopback(0xc842, Duration::from_millis(80)).unwrap();
        let node_addr = ep.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetStealthHeadersSince {
                        since_seq, limit, ..
                    } => {
                        let start = (since_seq as usize).min(headers.len());
                        let end = (start + (limit as usize).min(2)).min(headers.len());
                        NodeRpcResponse::StealthHeadersSince {
                            headers: headers[start..end].to_vec(),
                            next_seq: end as u64,
                            total_seq: headers.len() as u64,
                            has_more: end < headers.len(),
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        let recs = seqs
                            .into_iter()
                            .filter_map(|s| records.get(s as usize).cloned().map(|r| (s, r)))
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records: recs }
                    }
                    NodeRpcRequest::ClaimStealthUtxoV3 {
                        one_time_address, ..
                    } => {
                        let amt = if one_time_address == mine_early.one_time_address {
                            Amount::from_credits(5).unwrap()
                        } else {
                            Amount::from_credits(9).unwrap()
                        };
                        NodeRpcResponse::StealthClaimReceipt {
                            accepted: true,
                            claimed_amount: amt,
                            new_account_balance: amt,
                            fee_burned: Amount::ZERO,
                            new_state_root: Hash32::ZERO,
                            message: "claimed".into(),
                        }
                    }
                    _ => continue,
                };
                let _ = ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let opts = StealthScanOptions {
            max_headers_per_page: 2,
            ..Default::default()
        };

        let (s1, c1, m1, more1) = session
            .stealth_engine()
            .scan_and_claim_with_page_cap(node_addr, true, &opts, 2)
            .unwrap();
        assert_eq!((s1, c1, more1, m1.len()), (4, 4, true, 1));
        assert!(m1[0].2);
        assert_eq!(session.load_stealth_cursor(node_addr), 4);

        let (s2, c2, m2, more2) = session
            .stealth_engine()
            .scan_and_claim_with_page_cap(node_addr, true, &opts, 2)
            .unwrap();
        assert_eq!((s2, c2, more2, m2.len()), (4, 8, true, 0));
        assert_eq!(session.load_stealth_cursor(node_addr), 8);

        let (s3, c3, m3, more3) = session
            .stealth_engine()
            .scan_and_claim_with_page_cap(node_addr, true, &opts, 2)
            .unwrap();
        assert_eq!((s3, c3, more3, m3.len()), (2, 10, false, 1));
        assert!(m3[0].2);
        assert_eq!(session.load_stealth_cursor(node_addr), 10);

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
    }
}
