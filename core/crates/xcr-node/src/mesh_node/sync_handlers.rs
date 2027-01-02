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

//! Serving and receiving ledger sync chunks.

use super::*;
use xcr_epoch_kernel::seal::seal_body_digest_v3;
use xcr_epoch_kernel::seal_chain::{ChainRejected, ChainTip, backs_rival_genesis};
use xcr_primitives::StateCommitment;

/// Decodes one staging SSTable KV record back into `finished` / `staged_contract_records` /
/// `staged_stealth_v3`, failing closed on malformed `StealthOutputV3`, `ContractRecord`,
/// `KeyBundle`, or `MinerBalance` values (`CR-14`, `RB1-H3`).
pub(super) fn rehydrate_staged_sync_record(
    k: &[u8],
    v: &[u8],
    finished: &mut InFlightWanSync,
    staged_contract_records: &mut Vec<WalRecord>,
    staged_stealth_v3: &mut Vec<SyncedStealthOutputV3>,
) -> io::Result<()> {
    if let Some(addr_bytes) = k.strip_prefix(xcr_wal_store::COLD_ACCOUNT_PREFIX)
        && addr_bytes.len() == 32
        && let Some(WalRecord::UpsertAccount {
            address,
            public_key,
            state,
        }) = WalRecord::decode(xcr_wal_store::TAG_UPSERT_ACCOUNT, v)
    {
        finished
            .accounts
            .entry(address)
            .or_insert(StoredAccount { public_key, state });
    } else if let Some(addr_bytes) = k.strip_prefix(STAGING_UTXO_PREFIX)
        && addr_bytes.len() == 32
        && v.len() == 16
        && let (Ok(addr_arr), Ok(bits_arr)) =
            (<[u8; 32]>::try_from(addr_bytes), <[u8; 16]>::try_from(v))
    {
        let addr = Address::from_bytes(addr_arr);
        let bits = u128::from_le_bytes(bits_arr);
        finished
            .stealth_utxos
            .entry(addr)
            .or_insert(Amount::from_bits(bits));
    } else if let Some(nf_bytes) = k.strip_prefix(STAGING_NULLIFIER_PREFIX)
        && nf_bytes.len() == 32
        && let Ok(nf_arr) = <[u8; 32]>::try_from(nf_bytes)
    {
        finished.spent_nullifiers.insert(Hash32::from_bytes(nf_arr));
    } else if let Some(tx_bytes) = k.strip_prefix(STAGING_TX_PREFIX)
        && tx_bytes.len() == 32
        && let Ok(tx_arr) = <[u8; 32]>::try_from(tx_bytes)
    {
        finished.finalized_txs.insert(Hash32::from_bytes(tx_arr));
    } else if k.starts_with(STAGING_STEALTH_V3_PREFIX) {
        let mut pos = 0usize;
        let Some(SyncItem::StealthOutputV3 {
            one_time_address,
            kem_ciphertext,
            ephemeral_x25519,
            view_tag,
            memo_encrypted,
            janus_tag,
            out_ciphertext,
            epoch,
        }) = SyncItem::decode_from(v, &mut pos)
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged StealthOutputV3 record could not be decoded",
            ));
        };
        if pos != v.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged StealthOutputV3 record has trailing bytes",
            ));
        }
        staged_stealth_v3.push(SyncedStealthOutputV3 {
            one_time_address,
            kem_ciphertext,
            ephemeral_x25519,
            view_tag,
            memo_encrypted,
            janus_tag,
            out_ciphertext,
            epoch,
        });
    } else if k.starts_with(STAGING_CONTRACT_PREFIX) {
        let Some(rec) = WalRecord::from_tagged_bytes(v) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged contract record could not be decoded",
            ));
        };
        staged_contract_records.push(rec);
    } else if let Some(addr_bytes) = k.strip_prefix(STAGING_KEY_BUNDLE_PREFIX) {
        let Ok(addr_arr) = <[u8; 32]>::try_from(addr_bytes) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged KeyBundle key has invalid address length",
            ));
        };
        let expected_addr = Address::from_bytes(addr_arr);
        let mut pos = 0usize;
        let Some(SyncItem::KeyBundle { address, bundle }) = SyncItem::decode_from(v, &mut pos)
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged KeyBundle record could not be decoded",
            ));
        };
        if pos != v.len() || address != expected_addr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged KeyBundle record trailing bytes or address mismatch",
            ));
        }
        finished.key_bundles.entry(address).or_insert(bundle);
    } else if let Some(addr_bytes) = k.strip_prefix(STAGING_MINER_BALANCE_PREFIX) {
        let (Ok(addr_arr), Ok(bits_arr)) =
            (<[u8; 32]>::try_from(addr_bytes), <[u8; 16]>::try_from(v))
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "staged MinerBalance record is malformed",
            ));
        };
        let addr = Address::from_bytes(addr_arr);
        let bits = u128::from_le_bytes(bits_arr);
        finished
            .miner_balances
            .entry(addr)
            .or_insert(Amount::from_bits(bits));
    }
    Ok(())
}

/// Idle retention window for `O(1)`-RAM on-disk served sync snapshots (`[S2-EXIST-3]`, `S4-04`).
const DISK_SYNC_SNAPSHOT_IDLE: Duration = Duration::from_secs(6 * 3_600);
/// Maximum concurrent `O(1)`-RAM on-disk served sync snapshots pinned without RAM blowup.
const MAX_PINNED_DISK_SYNC_SNAPSHOTS: usize = 64;
/// Maximum daily checkpoint snapshots pinned alongside the rolling recent seals (`S4-04`),
/// eliminating the 16-minute rolling snapshot eviction livelock during multi-hour WAN syncs.
pub(super) const MAX_PINNED_DAILY_SNAPSHOTS: usize = 7;

impl NodeState {
    pub(super) fn on_sync_chunk_request(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SyncChunkRequest { snapshot_id, page } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked || !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        // Only a snapshot whose root the next seal's certificate attests is served: a joiner
        // adopts nothing else. A node that has none yet says so with an empty answer, and the
        // joiner asks again a little later.
        let Some((at, commitment, snapshot_idx)) = self.attested_seal_snapshot_index() else {
            let not_ready = P2pMessage::SyncChunkResponse {
                snapshot_id: 0,
                page: 0,
                total_pages: 0,
                items: Vec::new(),
            };
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                src,
                &not_ready,
            );
            return Ok(Flow::Continue);
        };
        // O(1) cache key check — NEVER clones the entire seal chain per sync packet (`[S2-EXIST-5]`)!
        let Some((_, chain_key)) = self.durability.seal_chain.chain_shape_key(at) else {
            return Ok(Flow::Continue);
        };
        let next_served_id = self.durability.sync_snapshots.next_id;
        let data_dir = self.config.cfg.data_dir.clone();
        let seal_chain = &self.durability.seal_chain;
        let snapshot_ref = &self.durability.seal_snapshots[snapshot_idx];
        let ledger_stealth_utxos = &self.durability.ledger.stealth_utxos;
        let stealth_announcements = &self.durability.stealth_announcements;
        let stealth_v3_meta = &self.durability.stealth_v3_meta;
        let stealth_memos = &self.durability.stealth_memos;
        let stealth_extra_candidates = &self.durability.stealth_extra_candidates;
        let stealth_log = &self.durability.stealth_log;
        let circulating_supply = self.durability.ledger.circulating_supply;
        let total_burned = self.durability.ledger.total_burned;
        let served = self.durability.sync_snapshots.serve_with_limits(
            snapshot_id,
            now,
            DISK_SYNC_SNAPSHOT_IDLE,
            MAX_PINNED_DISK_SYNC_SNAPSHOTS,
            || (at, commitment, chain_key),
            || {
                // [HI-23] / [RB1-H4]: Build `live_stealth_v3_items` strictly inside the lazy
                // cache-miss closure and fall back to `stealth_log` on disk whenever a live
                // unspent V3 entry was FIFO-evicted from hot RAM!
                let mut live_stealth_v3_items: Vec<SyncItem> = Vec::new();
                for (&addr, (eph, vt, kem_ct)) in stealth_announcements {
                    if ledger_stealth_utxos.get(&addr).is_none_or(|a| a.is_zero()) {
                        continue;
                    }
                    let key = stealth_v3_meta_key(eph, *vt, kem_ct);
                    if let Some((janus_tag, out_ct)) = stealth_v3_meta
                        .get(&(addr, key))
                        .cloned()
                        .or_else(|| stealth_log.lookup_v3_meta_on_disk(&(addr, key)))
                    {
                        let memo_encrypted = stealth_memos
                            .get(&addr)
                            .cloned()
                            .or_else(|| stealth_log.lookup_memo_on_disk(&addr))
                            .unwrap_or_default();
                        live_stealth_v3_items.push(SyncItem::StealthOutputV3 {
                            one_time_address: addr,
                            kem_ciphertext: kem_ct.clone(),
                            ephemeral_x25519: *eph,
                            view_tag: *vt,
                            memo_encrypted,
                            janus_tag,
                            out_ciphertext: out_ct,
                            epoch: at,
                        });
                    }
                    if let Some(extras) = stealth_extra_candidates.get(&addr) {
                        for ((ex_eph, ex_vt, ex_ct), ex_memo) in extras {
                            let ex_key = stealth_v3_meta_key(ex_eph, *ex_vt, ex_ct);
                            if let Some((janus_tag, out_ct)) = stealth_v3_meta
                                .get(&(addr, ex_key))
                                .cloned()
                                .or_else(|| stealth_log.lookup_v3_meta_on_disk(&(addr, ex_key)))
                            {
                                live_stealth_v3_items.push(SyncItem::StealthOutputV3 {
                                    one_time_address: addr,
                                    kem_ciphertext: ex_ct.clone(),
                                    ephemeral_x25519: *ex_eph,
                                    view_tag: *ex_vt,
                                    memo_encrypted: ex_memo.clone(),
                                    janus_tag,
                                    out_ciphertext: out_ct,
                                    epoch: at,
                                });
                            }
                        }
                    }
                    if live_stealth_v3_items.len() >= MAX_SYNC_STEALTH_V3_ITEMS {
                        break;
                    }
                }
                // Stream ValidatorKeyBundles + SealLinks + snapshot state + live V3 stealth outputs
                // directly into an immutable `XCRSNP01` DiskSnapshotHandle in `O(48 KiB)` RAM
                // (`[S2-EXIST-4]`, `[C-10]`).
                let path =
                    seal_snapshot_store::served_disk_snapshot_path(&data_dir, next_served_id);
                if let Ok(mut writer) = SyncItemDiskPageWriter::create(
                    &path,
                    at,
                    commitment,
                    circulating_supply,
                    total_burned,
                ) {
                    let mut emitted = BTreeSet::new();
                    let chain_ok = seal_chain.stream_chain_for(at, |link| {
                        for (address, _, _) in &link.next_committee {
                            if emitted.insert(*address)
                                && let Some(bundle) = seal_chain.get_bundle(address)
                            {
                                writer.push(&SyncItem::ValidatorKeyBundle(bundle))?;
                            }
                        }
                        writer.push(&seal_chain_store::link_item(link))?;
                        if let Some(witness) =
                            seal_chain.convergence_witnesses().get(&link.header.epoch)
                        {
                            writer.push(&encode_work_witness_item(link.header.epoch, witness))?;
                        }
                        Ok(())
                    });
                    let state_ok = chain_ok.and_then(|ok| {
                        if !ok {
                            return Err(io::Error::new(
                                io::ErrorKind::NotFound,
                                "missing seal link while streaming snapshot",
                            ));
                        }
                        snapshot_ref.stream_items_into(|item| writer.push(&item))?;
                        for v3_item in &live_stealth_v3_items {
                            writer.push(v3_item)?;
                        }
                        Ok(())
                    });
                    if state_ok.is_ok()
                        && let Ok((handle, manifest)) = writer.finish_with_manifest_checked()
                    {
                        return SyncPages::from_disk_handle_with_manifest(
                            handle, true, manifest,
                        );
                    }
                    let _ = fs::remove_file(&path);
                }
                // Fallback if disk temp file cannot be created.
                let mut all = Vec::new();
                let mut emitted = BTreeSet::new();
                let _ = seal_chain.stream_chain_for(at, |link| {
                    for (address, _, _) in &link.next_committee {
                        if emitted.insert(*address)
                            && let Some(bundle) = seal_chain.get_bundle(address)
                        {
                            all.push(SyncItem::ValidatorKeyBundle(bundle));
                        }
                    }
                    all.push(seal_chain_store::link_item(link));
                    if let Some(witness) =
                        seal_chain.convergence_witnesses().get(&link.header.epoch)
                    {
                        all.push(encode_work_witness_item(link.header.epoch, witness));
                    }
                    Ok(())
                });
                let _ = snapshot_ref.stream_items_into(|item| {
                    all.push(item);
                    Ok(())
                });
                all.extend(live_stealth_v3_items);
                SyncPages::new(all)
            },
        );
        let page = if served.restart { 0 } else { page };
        let Some(items) = served.items.page(page) else {
            return Ok(Flow::Continue);
        };
        let mut out_items = items.into_owned();
        // C-25: Attach a non-critical per-page `SnapshotPageProof` (`SnapshotPageManifest`) so
        // joining peers verify every page immediately on arrival via `verify_page_with_proof`.
        let manifest_root = served.items.manifest_root();
        if manifest_root != Hash32::ZERO
            && let Some(proof) = served.items.page_proof(page)
            && let Some(proof_item) = encode_page_proof_item(&manifest_root, &proof)
        {
            let used_bytes = out_items
                .iter()
                .fold(0usize, |acc, item| acc.saturating_add(item.framed_len()));
            const SYNC_PAGE_HEADER_BUDGET: usize = 64;
            if out_items.len() < xcr_wire_protocol::p2p::MAX_SYNC_PAGE_ITEMS
                && SYNC_PAGE_HEADER_BUDGET
                    .saturating_add(used_bytes)
                    .saturating_add(proof_item.framed_len())
                    <= xcr_wire_protocol::p2p::MAX_SYNC_PAGE_BYTES
            {
                out_items.push(proof_item);
            }
        }
        let resp = P2pMessage::SyncChunkResponse {
            snapshot_id: served.id,
            page,
            total_pages: served.items.page_count(),
            items: out_items,
        };
        if !self.peers.p2p_request_budget.allow_response_bytes(
            src,
            resp.encoded_size_hint(),
            true,
            now,
        ) {
            return Ok(Flow::Continue);
        }
        let _ = send_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            src,
            &resp,
        );
        Ok(Flow::Continue)
    }

    /// Serves resumable Merkle-range snap-sync requests (`P2pMessage::SyncRangeRequest`, tag 79)
    /// directly from [`PersistentLedger::snapshot_range_stream`] + hot RAM accounts (`[S2-EXIST-2]`).
    pub(super) fn on_sync_range_request(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SyncRangeRequest {
            root,
            shard_id: _,
            start_key,
            end_key,
            max_items,
            max_bytes,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked || !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        let current_root = self.durability.ledger.state_merkle_root();
        if root != Hash32::ZERO
            && root != current_root
            && root != self.durability.seal_chain.last_root()
        {
            return Ok(Flow::Continue);
        }
        let item_cap = (max_items as usize).clamp(1, xcr_wire_protocol::p2p::MAX_SYNC_RANGE_ITEMS);
        let byte_cap =
            (max_bytes as usize).clamp(1024, xcr_wire_protocol::p2p::MAX_SYNC_RANGE_BYTES);

        let start_addr = Address::from_bytes(*start_key.as_bytes());
        let end_addr = Address::from_bytes(*end_key.as_bytes());
        let mut merged: BTreeMap<Address, StoredAccount> = BTreeMap::new();
        for (&addr, stored) in self.durability.ledger.accounts.range(start_addr..=end_addr) {
            merged.insert(addr, stored.clone());
            if merged.len() > item_cap {
                break;
            }
        }
        let mut disk_has_more = false;
        if self.durability.ledger.has_cold_evicted_accounts() {
            let mut k_start = Vec::with_capacity(37);
            k_start.extend_from_slice(xcr_wal_store::COLD_ACCOUNT_PREFIX);
            k_start.extend_from_slice(start_addr.as_bytes());
            let mut k_end = Vec::with_capacity(37);
            k_end.extend_from_slice(xcr_wal_store::COLD_ACCOUNT_PREFIX);
            k_end.extend_from_slice(end_addr.as_bytes());
            if let Ok(page) = self.durability.ledger.snapshot_range_stream(
                Some(&k_start),
                Some(&k_end),
                item_cap + 1,
            ) {
                disk_has_more = page.has_more;
                for (_k, v) in page.entries {
                    if let Some(WalRecord::UpsertAccount {
                        address,
                        public_key,
                        state,
                    }) = WalRecord::decode(xcr_wal_store::TAG_UPSERT_ACCOUNT, &v)
                    {
                        merged
                            .entry(address)
                            .or_insert(StoredAccount { public_key, state });
                    }
                }
            }
        }

        let mut items = Vec::new();
        let mut kv_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut used_bytes = 0usize;
        let mut has_more = disk_has_more;
        for (address, stored) in merged {
            let item = SyncItem::Account {
                address,
                public_key: stored.public_key,
                state: stored.state.clone(),
            };
            let item_len = item.framed_len();
            if items.len() >= item_cap
                || (!items.is_empty() && used_bytes.saturating_add(item_len) > byte_cap)
            {
                has_more = true;
                break;
            }
            let mut k = Vec::with_capacity(37);
            k.extend_from_slice(xcr_wal_store::COLD_ACCOUNT_PREFIX);
            k.extend_from_slice(address.as_bytes());
            let mut v = Vec::new();
            if item.try_encode_framed(&mut v).is_err() {
                continue;
            }
            kv_entries.push((k, v));
            used_bytes = used_bytes.saturating_add(item_len);
            items.push(item);
        }
        let range_root = xcr_wal_store::compute_kv_range_merkle_root(&kv_entries);
        let resp = P2pMessage::SyncRangeResponse {
            root: current_root,
            items,
            boundary_proof: range_root.as_bytes().to_vec(),
            has_more,
        };
        if !self.peers.p2p_request_budget.allow_response_bytes(
            src,
            resp.encoded_size_hint(),
            true,
            now,
        ) {
            return Ok(Flow::Continue);
        }
        let _ = send_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            src,
            &resp,
        );
        Ok(Flow::Continue)
    }

    /// Index into `self.seal_snapshots` of the newest attested snapshot to serve (`C1`).
    ///
    /// Always serves the newest attested snapshot so nodes past the first checkpoint interval
    /// (Epoch 8 on `LocalDevnet`, Epoch 1,440 on `Mainnet`) never reply with a stale daily
    /// checkpoint that triggers `SyncRefused::NotNewer` livelock. Daily checkpoints remain pinned
    /// alongside rolling recent seals (`S4-04`) and active `sync_snapshots` streams stay cached
    /// up to [`MAX_PINNED_DISK_SYNC_SNAPSHOTS`].
    fn attested_seal_snapshot_index(&self) -> Option<(EpochId, StateCommitment, usize)> {
        self.durability
            .seal_snapshots
            .iter()
            .enumerate()
            .rev()
            .find_map(|(idx, snapshot)| {
                let next = self
                    .durability
                    .seal_chain
                    .get(EpochId(snapshot.epoch.0 + 1))?;
                let at = self.durability.seal_chain.get(snapshot.epoch)?;
                let SealProof::Certified(certificate) = &next.proof else {
                    return None;
                };
                certificate
                    .attests_state_commitment(&at.elected_committee(), &snapshot.commitment)
                    .then_some((snapshot.epoch, snapshot.commitment, idx))
            })
    }

    /// The newest snapshot this node keeps whose commitment the certificate of the next seal
    /// attests: the epoch of the seal it was taken after, its commitment and its items.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn attested_seal_snapshot(
        &self,
    ) -> Option<(EpochId, StateCommitment, Arc<Vec<SyncItem>>)> {
        let (epoch, commitment, idx) = self.attested_seal_snapshot_index()?;
        Some((
            epoch,
            commitment,
            self.durability.seal_snapshots[idx].items(),
        ))
    }

    /// Keeps the ledger as it stands right after the seal of `epoch` (just applied, with these
    /// contents) as an immutable `O(1)`-RAM `XCRSNP01` disk snapshot (`[S2-EXIST-4]`, `[MED-2]`),
    /// and returns the commitment this node's precommits attest: `ledger_commitment` together with
    /// every other value the snapshot carries ([`attested_snapshot_commitment`]).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pin_seal_snapshot(
        &mut self,
        epoch: EpochId,
        ledger_commitment: StateCommitment,
        time_unix: u64,
        ops: &[Hash32],
        reserves: &SealReserves,
        settled_fees: Amount,
        shares: &[(ComputeShare, PublicKey, PublicKey)],
    ) -> io::Result<StateCommitment> {
        let body = SyncItem::SealBody {
            epoch,
            ops: ops.to_vec(),
            reserves: reserves.clone(),
            settled_fees,
            shares: shares.to_vec(),
        };
        // [DA-C3 F-01C]: Stream merged hot RAM + cold-evicted disk accounts when digesting so
        // `attested_snapshot_commitment` matches `stream_seal_snapshot_to_disk` and full-RAM nodes
        // bit-for-bit without materializing O(|nullifiers|+|txs|) SyncItems.
        let width = ledger_commitment.digest_width();
        let items_digest = digest_seal_snapshot_for_width(
            width,
            self.consensus.active_epoch,
            self.consensus.active_epoch_seed,
            &self.consensus.endurance_pool,
            self.settlement.unsettled_fee_bits,
            time_unix,
            &self.durability.ledger,
            &body,
        )?;
        let commitment = attested_snapshot_commitment(&ledger_commitment, &items_digest);

        // Stream directly to an immutable `XCRSNP01` disk snapshot in `O(48 KiB)` RAM (`[S2-EXIST-4]`,
        // `[MED-2]`), eliminating full-`LedgerState` cloning and async `SIGKILL` snapshot loss!
        let disk_path = seal_snapshot_store::disk_snapshot_path(&self.config.cfg.data_dir, epoch);
        let pinned_snap = match stream_seal_snapshot_to_disk(
            &disk_path,
            epoch,
            commitment,
            self.consensus.active_epoch,
            self.consensus.active_epoch_seed,
            &self.consensus.endurance_pool,
            self.settlement.unsettled_fee_bits,
            time_unix,
            &self.durability.ledger,
            &body,
        ) {
            Ok(handle) => SealSnapshot::from_disk_handle(epoch, commitment, handle),
            Err(e) => {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "node",
                    &format!(
                        "streaming disk snapshot for epoch {} failed ({e}); falling back to CoW snapshot",
                        epoch.0
                    ),
                );
                try_build_seal_snapshot(
                    epoch,
                    commitment,
                    self.consensus.active_epoch,
                    self.consensus.active_epoch_seed,
                    &self.consensus.endurance_pool,
                    self.settlement.unsettled_fee_bits,
                    time_unix,
                    &self.durability.ledger,
                    body,
                )?
            }
        };
        let wrote_disk_snp = pinned_snap.disk_handle.is_some();
        self.durability.seal_snapshots.push_back(pinned_snap);
        // S4-04: Retain the newest `SEAL_SNAPSHOTS_KEPT` rolling recent snapshots PLUS up to
        // `MAX_PINNED_DAILY_SNAPSHOTS` (`7`) daily checkpoint snapshots so multi-hour WAN syncs
        // never hit the 16-minute rolling snapshot eviction livelock.
        let total = self.durability.seal_snapshots.len();
        let rolling_start = total.saturating_sub(SEAL_SNAPSHOTS_KEPT);
        let mut pinned_daily_indices: Vec<usize> = self
            .durability
            .seal_snapshots
            .iter()
            .enumerate()
            .filter(|(idx, s)| {
                *idx < rolling_start
                    && s.epoch.0 > 0
                    && xcr_epoch_kernel::seal_chain::is_checkpoint(self.config.cfg.network, s.epoch)
            })
            .map(|(idx, _)| idx)
            .collect();
        if pinned_daily_indices.len() > MAX_PINNED_DAILY_SNAPSHOTS {
            let drop_count = pinned_daily_indices.len() - MAX_PINNED_DAILY_SNAPSHOTS;
            pinned_daily_indices.drain(..drop_count);
        }
        let keep_daily_set: BTreeSet<usize> = pinned_daily_indices.into_iter().collect();
        let mut idx = 0usize;
        self.durability.seal_snapshots.retain(|_| {
            let keep = idx >= rolling_start || keep_daily_set.contains(&idx);
            idx += 1;
            keep
        });
        let keep_epochs: Vec<EpochId> = self
            .durability
            .seal_snapshots
            .iter()
            .map(|s| s.epoch)
            .collect();
        seal_snapshot_store::prune_disk_snapshots_except(&self.config.cfg.data_dir, &keep_epochs);
        // Certified payments this sealed state has passed are dropped once every snapshot
        // served holds them.
        let ledger = &self.durability.ledger;
        self.settlement
            .commit_tracker
            .note_sealed_state(|sender| ledger.accounts.get(sender).map(|p| p.state.nonce));
        if !wrote_disk_snp && let Some(pinned) = self.durability.seal_snapshots.back() {
            self.durability
                .seal_snapshot_writer
                .save(pinned, &self.durability.seal_snapshots);
        }
        Ok(commitment)
    }

    pub(super) fn on_sync_chunk_response(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SyncChunkResponse {
            snapshot_id,
            page,
            total_pages,
            items,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if (self.consensus.standby_locked && !self.can_transitively_unlock_now())
                || !self.peers.wan_sync.accepts_peer(src)
            {
                return Ok(Flow::Continue);
            }
            // C-3 / HI-26: Handle mirror-peer probe response (page 0) separately without
            // disturbing primary, AND strictly verify `page_assignee.get(&page) == Some(&src)`
            // before absorbing any mirror page!
            let is_mirror_sender = self.peers.wan_sync.peer != Some(src);
            if is_mirror_sender {
                if self.peers.wan_sync.mirror_probes.remove(&src) {
                    if snapshot_id != 0
                        && page == 0
                        && total_pages == self.peers.wan_sync.total_pages
                        && self.peers.wan_sync.page0_digest
                            == Some(InFlightWanSync::page_items_digest(&items))
                    {
                        self.peers.wan_sync.mirror_peers.insert(src, snapshot_id);
                    }
                    return Ok(Flow::Continue);
                }
                if self.peers.wan_sync.mirror_peers.get(&src) != Some(&snapshot_id) {
                    self.peers.wan_sync.mirror_peers.remove(&src);
                    return Ok(Flow::Continue);
                }
                if self.peers.wan_sync.page_assignee.get(&page) != Some(&src) {
                    return Ok(Flow::Continue);
                }
            }
            if snapshot_id == 0 && total_pages == 0 {
                // The peer has no attested snapshot yet: ask again in a while. If we are still
                // on Epoch 0 and only held `proven_behind` from this peer's provisional Epoch 0
                // link, clear it so we are never permanently deadlocked waiting for a snapshot
                // that cannot be certified without Epoch 0 peers progressing.
                self.peers.wan_sync = InFlightWanSync::default();
                self.clear_provisional_epoch0_behind(src);
                let retry = self
                    .config
                    .cfg
                    .epoch_interval
                    .clamp(Duration::from_secs(1), Duration::from_secs(30));
                self.back_off_sync_peer(src, retry);
                return Ok(Flow::Continue);
            }
            let effective_snapshot_id = if !is_mirror_sender {
                snapshot_id
            } else {
                self.peers.wan_sync.snapshot_id
            };
            let now_page = Instant::now();
            let byte_cap = if self.peers.wan_sync.chain_verified {
                MAX_IN_FLIGHT_UNVERIFIED_RAM_BYTES
            } else {
                MAX_PRE_CERT_SYNC_BYTES
            };
            // Link-only, bundle-only, and unrecognized pages are not catch-up progress.
            // No duration cap for how long `wan_sync` may suppress sealing lives next to
            // this handler, so the stall timer stays put until a state page has a verified
            // seal-link chain. `drive_sync` then drops a peer that never sends one.
            let state_page = sync_page_carries_state(&items);
            let stall_before = self.peers.wan_sync.last_progress_at;
            let snapshot_before = self.peers.wan_sync.snapshot_id;
            let next_apply_before = self.peers.wan_sync.next_apply;
            let verified_links_before = self.peers.wan_sync.verified_links;
            let progress = self.peers.wan_sync.accept_bounded(
                effective_snapshot_id,
                page,
                total_pages,
                items,
                now_page,
                MAX_SYNC_PAGES,
                byte_cap,
            );
            match progress {
                SyncProgress::Ignored => return Ok(Flow::Continue),
                SyncProgress::OverLimit => {
                    if is_mirror_sender {
                        // [HI-26]: Quarantine ONLY the offending mirror peer and reassign `page`
                        // back to the honest primary peer without aborting primary `wan_sync`!
                        crate::logging::log_event(
                            crate::logging::LogLevel::Error,
                            "sync",
                            &format!(
                                "quarantining corrupted mirror peer {src} on page {page} without aborting primary sync"
                            ),
                        );
                        self.peers.wan_sync.mirror_peers.remove(&src);
                        self.peers.wan_sync.page_assignee.retain(|_, p| *p != src);
                        self.peers.wan_sync.requested.remove(&page);
                        self.record_peer_misbehavior(src, 2);
                        self.record_failed_sync_peer(src, now_page);
                        if let Some(primary) = self.peers.wan_sync.peer {
                            self.peers.wan_sync.requested.insert(page, now_page);
                            self.peers.wan_sync.page_assignee.insert(page, primary);
                            let _ = send_encrypted(
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                primary,
                                &P2pMessage::SyncChunkRequest {
                                    snapshot_id: self.peers.wan_sync.snapshot_id,
                                    page,
                                },
                            );
                        }
                        return Ok(Flow::Continue);
                    }
                    let primary_peer = self.peers.wan_sync.peer;
                    let mirror_contribs = self.peers.wan_sync.mirror_contributors();
                    if !mirror_contribs.is_empty() {
                        // [DA-C3 F-10]: When mirrors contributed pages before `OverLimit`
                        // (e.g. final-page manifest failure or mirror-filled buffer), quarantine
                        // ONLY the mirrors and immediately retry solo on primary without banning
                        // the honest primary peer!
                        crate::logging::log_event(
                            crate::logging::LogLevel::Warn,
                            "sync",
                            &format!(
                                "multi-peer sync hit OverLimit with {} mirror contributor(s); quarantining mirrors and retrying solo on primary",
                                mirror_contribs.len()
                            ),
                        );
                        self.peers.wan_sync.cleanup_staged_ssts();
                        for mirror in mirror_contribs {
                            self.record_peer_misbehavior(mirror, 2);
                            self.record_failed_sync_peer(mirror, now_page);
                        }
                        self.peers.wan_sync = InFlightWanSync::default();
                        if let Some(primary) = primary_peer
                            && self
                                .peers
                                .sessions
                                .get(&primary)
                                .is_some_and(|p| p.hello.is_some())
                        {
                            self.begin_wan_sync(primary, true);
                            let _ = send_encrypted(
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                primary,
                                &P2pMessage::SyncChunkRequest {
                                    snapshot_id: 0,
                                    page: 0,
                                },
                            );
                        }
                        return Ok(Flow::Continue);
                    }
                    crate::logging::log_event(
                        crate::logging::LogLevel::Warn,
                        "sync",
                        &format!(
                            "not adopting the state {src} sent: it is larger than this node will hold before a certificate proves it"
                        ),
                    );
                    self.peers.wan_sync.cleanup_staged_ssts();
                    self.record_failed_sync_peer(src, Instant::now());
                    self.peers.wan_sync = InFlightWanSync::default();
                    return Ok(Flow::Continue);
                }
                SyncProgress::Progress | SyncProgress::Complete => {
                    // [HI-26]: Record exact page contributor and deliverer attribution!
                    self.peers.wan_sync.contributors.insert(src);
                    self.peers.wan_sync.page_deliverer.insert(page, src);
                }
            }
            // C-1: Verify absorbed `SealLink`s incrementally against the running `ChainTip` as
            // pages arrive, deducting verified link/bundle bytes from the `MAX_PRE_CERT_SYNC_BYTES`
            // unverified budget so long Mainnet chains (>78 hybrid links) stream cleanly.
            if !self.peers.wan_sync.chain_verified
                && self.peers.wan_sync.verified_links < self.peers.wan_sync.links.len()
            {
                let trusted = if self.consensus.standby_locked && self.can_transitively_unlock_now()
                {
                    let seed = self
                        .peers
                        .wan_sync
                        .links
                        .first()
                        .filter(|l| l.header.epoch == EpochId(0))
                        .map_or(self.consensus.epoch0_seed, |l| l.header.epoch_seed);
                    vec![ChainTip::genesis(seed)]
                } else {
                    self.durability
                        .seal_chain
                        .trusted_tips(&self.config.chain, self.consensus.epoch0_seed)
                };
                let provisional_own =
                    self.provisional_committee(&self.peers.wan_sync.validator_bundles);
                let seal_chain = &self.durability.seal_chain;
                let expected_pin = self
                    .config
                    .operational_pins
                    .expected_genesis_seal_id(self.config.cfg.network);
                if let Err(reason) = self.peers.wan_sync.verify_pending_links_with_clock(
                    &self.config.chain,
                    &self.config.rules,
                    self.config.cfg.min_quorum_peers,
                    expected_pin,
                    self.consensus.btc_genesis_unlock_unix,
                    current_unix_secs(),
                    &trusted,
                    provisional_own.as_ref(),
                    |epoch| seal_chain.get(epoch),
                ) {
                    // During the Genesis Convergence Window (`[LB-1]`), incremental link checking
                    // against our local island tip will fail on a rival island's chain; defer
                    // final acceptance to `verify_sync_seal_chain_pre_stage` once state starts.
                    if !self.in_genesis_convergence_window() {
                        crate::logging::log_event(
                            crate::logging::LogLevel::Error,
                            "sync",
                            &format!(
                                "refusing uncertified sync stream from {src} during link verification: {reason}"
                            ),
                        );
                        self.record_failed_sync_peer(src, Instant::now());
                        self.peers.wan_sync = InFlightWanSync::default();
                        return Ok(Flow::Continue);
                    }
                }
            }
            // `NODE-06`: Verify the target `SealHeader` / `SealLink` quorum certificate chain as
            // soon as state items begin arriving, BEFORE buffering or staging multi-megabyte chunks!
            if !self.peers.wan_sync.chain_verified
                && (self.peers.wan_sync.saw_state_item
                    || matches!(progress, SyncProgress::Complete))
            {
                match self.verify_sync_seal_chain_pre_stage(&self.peers.wan_sync) {
                    Ok(()) => {
                        self.peers.wan_sync.chain_verified = true;
                        // Attach an RAII `TempStagingDiskStateStore` so verified state records
                        // stream directly to `XCRSST02` SSTables on disk (`[S2-EXIST-3]`, `C-C01`),
                        // bounded strictly by `MAX_STAGED_SYNC_DISK_BYTES` (`[C-25]`) and cleaned
                        // up automatically on drop / abort / panic!
                        if self.peers.wan_sync.staging_store.is_none() {
                            let stage_dir = self.config.cfg.data_dir.join("sync_stage_sst");
                            let _ = fs::remove_dir_all(&stage_dir);
                            if let Ok(temp_store) = xcr_wal_store::TempStagingDiskStateStore::open(
                                &stage_dir,
                                xcr_wal_store::DiskStateStoreConfig::default(),
                            ) {
                                self.peers.wan_sync.attach_temp_staging_store(
                                    temp_store,
                                    DEFAULT_STAGING_FLUSH_THRESHOLD_BYTES,
                                );
                                if self
                                    .peers
                                    .wan_sync
                                    .flush_verified_records_to_staging_sst()
                                    .is_err()
                                {
                                    self.peers.wan_sync.cleanup_staged_ssts();
                                    let _ = fs::remove_dir_all(&stage_dir);
                                    self.record_peer_misbehavior(src, 2);
                                    self.record_failed_sync_peer(src, Instant::now());
                                    self.peers.wan_sync = InFlightWanSync::default();
                                    return Ok(Flow::Continue);
                                }
                            }
                        }
                    }
                    Err(SyncRefused::NotNewer) => {
                        let backoff = if self.consensus.seal.state_diverged.is_some() {
                            Duration::from_secs(1)
                        } else {
                            Duration::from_secs(3)
                        };
                        self.back_off_sync_peer(src, backoff);
                        self.peers.wan_sync = InFlightWanSync::default();
                        if self.peers.awaiting_initial_sync {
                            self.note_initial_sync_peer_at_or_behind_tip(src);
                        }
                        return Ok(Flow::Continue);
                    }
                    Err(SyncRefused::Invalid(reason)) => {
                        crate::logging::log_event(
                            crate::logging::LogLevel::Error,
                            "sync",
                            &format!(
                                "refusing uncertified sync stream from {src} before staging: {reason}"
                            ),
                        );
                        self.record_failed_sync_peer(src, Instant::now());
                        self.peers.wan_sync = InFlightWanSync::default();
                        return Ok(Flow::Continue);
                    }
                }
            }
            let replaced_snapshot =
                snapshot_before != 0 && self.peers.wan_sync.snapshot_id != snapshot_before;
            // Advance stall tracking whenever a non-replacement page either:
            // 1. Verified at least one new sequential `SealLink` (including prefix links
            //    `<= local_next_epoch` while streaming Epoch 0..tip so a node at Epoch 284 syncing
            //    to Epoch 285 never stalls out over 284 prefix link pages!), OR
            // 2. Carried state items after the seal-link chain verified (`sync_page_advances_stall`).
            let verified_new_link = !replaced_snapshot
                && self.peers.wan_sync.verified_links > verified_links_before
                && self.peers.wan_sync.verified_matches_trusted;
            let verified_state_progress = !replaced_snapshot
                && self.peers.wan_sync.next_apply > next_apply_before
                && sync_page_advances_stall(state_page, self.peers.wan_sync.chain_verified);
            if !verified_new_link && !verified_state_progress {
                self.peers.wan_sync.last_progress_at = stall_before;
            } else {
                self.peers.wan_sync.last_progress_at = Some(now_page);
                self.peers
                    .wan_sync
                    .note_verified_large_page_progress(now_page);
            }
            if matches!(progress, SyncProgress::Progress) {
                let eligible = self.eligible_sync_peers();
                for (target_peer, request) in self
                    .peers
                    .wan_sync
                    .requests_due_multi_peer(now_page, &eligible)
                {
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        target_peer,
                        &request,
                    );
                }
                return Ok(Flow::Continue);
            }
            // Every page is in: check the snapshot and adopt it only if certified seals prove it.
            let finished = std::mem::take(&mut self.peers.wan_sync);
            let primary_peer = finished.peer;
            let mirror_contribs = finished.mirror_contributors();
            let r = self.adopt_certified_snapshot(finished);
            match r {
                Ok(()) => {
                    // `NODE-06`: Clear `awaiting_initial_sync` ONLY after certified snapshot check
                    // AND `import_synced_state` / `adopt_staged_wal` succeed!
                    self.peers.awaiting_initial_sync = false;
                    self.peers.initial_sync_not_newer_peers.clear();
                }
                Err(SyncRefused::NotNewer) => {
                    let backoff = if self.consensus.seal.state_diverged.is_some() {
                        Duration::from_secs(1)
                    } else {
                        Duration::from_secs(3)
                    };
                    self.back_off_sync_peer(src, backoff);
                    if self.peers.awaiting_initial_sync {
                        self.note_initial_sync_peer_at_or_behind_tip(src);
                    }
                }
                Err(SyncRefused::Invalid(reason)) => {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Warn,
                        "sync",
                        &format!("not adopting the state {src} sent: {reason}"),
                    );
                    let now = Instant::now();
                    if !mirror_contribs.is_empty() {
                        // C-25 / NODE-C3: Multi-peer mirror sync failed — quarantine ONLY the
                        // mirror peers that contributed pages (NEVER the honest primary peer that
                        // merely delivered the final page) and immediately retry solo on primary!
                        for mirror in mirror_contribs {
                            self.record_peer_misbehavior(mirror, 2);
                            self.record_failed_sync_peer(mirror, now);
                        }
                        if let Some(primary) = primary_peer
                            && self
                                .peers
                                .sessions
                                .get(&primary)
                                .is_some_and(|p| p.hello.is_some())
                        {
                            self.begin_wan_sync(primary, true);
                            let _ = send_encrypted(
                                &mut self.peers.endpoint,
                                &mut self.peers.sessions,
                                primary,
                                &P2pMessage::SyncChunkRequest {
                                    snapshot_id: 0,
                                    page: 0,
                                },
                            );
                        }
                    } else {
                        let guilty = primary_peer.unwrap_or(src);
                        self.record_peer_misbehavior(guilty, 3);
                        self.record_failed_sync_peer(guilty, now);
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    /// Stall timeout for WAN state sync: 10 s on WAN (`epoch_interval >= 5 s`, absorbing
    /// trans-oceanic RTT + multi-fragment reassembly), 2 s (`SYNC_STALL_TIMEOUT`) on fast devnet/tests.
    pub(super) fn wan_sync_stall_timeout(&self) -> Duration {
        if self.config.cfg.epoch_interval >= Duration::from_secs(5) {
            Duration::from_secs(10)
        } else {
            SYNC_STALL_TIMEOUT
        }
    }

    /// Starts WAN state sync from `peer` with the appropriate WAN or devnet stall timeout.
    pub(super) fn begin_wan_sync(&mut self, peer: SocketAddr, disable_mirrors: bool) {
        let timeout = self.wan_sync_stall_timeout();
        self.peers
            .wan_sync
            .begin_with_options(peer, disable_mirrors, timeout);
    }

    /// Records that `peer` reported `active_epoch <= self.consensus.active_epoch` (e.g., via
    /// `SyncRefused::NotNewer`) during startup. Immediately clears `awaiting_initial_sync` once
    /// `>= 3` distinct peers or `>= 2/3` of connected committee weight confirm we are at tip,
    /// without sidelining the validator from mining or voting for 2 minutes.
    pub(super) fn note_initial_sync_peer_at_or_behind_tip(&mut self, peer: SocketAddr) {
        if !self.peers.awaiting_initial_sync {
            return;
        }
        let canon = xcr_p2p::canonical_peer_addr(peer);
        self.peers.initial_sync_not_newer_peers.insert(canon);

        let three_distinct = self.peers.initial_sync_not_newer_peers.len() >= 3;
        let two_thirds_connected_committee = if let Some(comm) = &self.consensus.committee {
            let mut connected_members: BTreeSet<Address> = BTreeSet::new();
            let mut confirmed_members: BTreeSet<Address> = BTreeSet::new();
            for (&sock, p) in &self.peers.sessions {
                if p.hello.is_none() {
                    continue;
                }
                let sock_canon = xcr_p2p::canonical_peer_addr(sock);
                let val_addr = if comm.get_member(&p.address).is_some() {
                    Some(p.address)
                } else {
                    self.peers
                        .v4_validator_addrs
                        .get(&sock_canon)
                        .copied()
                        .filter(|a| comm.get_member(a).is_some())
                };
                if let Some(addr) = val_addr {
                    connected_members.insert(addr);
                    if self.peers.initial_sync_not_newer_peers.contains(&sock_canon) {
                        confirmed_members.insert(addr);
                    }
                }
            }
            let total_conn_w: u128 = connected_members
                .iter()
                .filter_map(|a| comm.get_member(a))
                .map(|m| u128::from(m.weight))
                .sum();
            let confirmed_w: u128 = confirmed_members
                .iter()
                .filter_map(|a| comm.get_member(a))
                .map(|m| u128::from(m.weight))
                .sum();
            total_conn_w > 0 && confirmed_w.saturating_mul(3) >= total_conn_w.saturating_mul(2)
        } else {
            false
        };

        if three_distinct || two_thirds_connected_committee {
            self.peers.awaiting_initial_sync = false;
            self.peers.initial_sync_not_newer_peers.clear();
            self.peers.failed_sync_peers.clear();
        }
    }

    /// Ready peer sockets not currently quarantined from sync (`C-3`).
    pub(super) fn eligible_sync_peers(&self) -> Vec<SocketAddr> {
        self.peers
            .sessions
            .iter()
            .filter_map(|(&addr, p)| {
                (p.hello.is_some()
                    && !self
                        .peers
                        .failed_sync_peers
                        .get(&addr)
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(120)))
                .then_some(addr)
            })
            .collect()
    }

    /// Keeps catch-up from `peer` from starting again for `wait`.
    pub(super) fn back_off_sync_peer(&mut self, peer: SocketAddr, wait: Duration) {
        let quarantine = Duration::from_secs(120);
        let since = Instant::now()
            .checked_sub(quarantine.saturating_sub(wait))
            .unwrap_or_else(Instant::now);
        self.record_failed_sync_peer(peer, since);
    }

    /// Inserts `peer` into `self.failed_sync_peers` under a strict `MAX_FAILED_SYNC_PEERS` cap (`H-4`).
    pub(super) fn record_failed_sync_peer(&mut self, peer: SocketAddr, since: Instant) {
        const MAX_FAILED_SYNC_PEERS: usize = 4_096;
        if !self.peers.failed_sync_peers.contains_key(&peer)
            && self.peers.failed_sync_peers.len() >= MAX_FAILED_SYNC_PEERS
        {
            self.peers
                .failed_sync_peers
                .retain(|_, t| t.elapsed() < Duration::from_secs(120));
            if self.peers.failed_sync_peers.len() >= MAX_FAILED_SYNC_PEERS
                && let Some(oldest) = self
                    .peers
                    .failed_sync_peers
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(&k, _)| k)
            {
                self.peers.failed_sync_peers.remove(&oldest);
            }
        }
        self.peers.failed_sync_peers.insert(peer, since);
    }

    /// Returns `true` when this node has detected proven same-epoch state divergence (`C1`) and
    /// `sync` carries a certified snapshot for `self.consensus.active_epoch` (`> 0`) to replace
    /// the diverged opening state without ever rolling back an epoch.
    fn is_same_epoch_divergence_heal(&self, sync: &InFlightWanSync) -> bool {
        self.consensus
            .seal
            .state_diverged
            .as_ref()
            .is_some_and(|div| {
                div.epoch == self.consensus.active_epoch
                    && sync.active_epoch == self.consensus.active_epoch
                    && sync.active_epoch > EpochId(0)
            })
    }

    /// Resolves trusted starting tips for verifying an incoming sync seal chain, handling:
    /// - `[CRIT-5]` Year 1–1000 transitive standby unlock from a certified `epoch > 0` chain,
    /// - `[LB-1]` Genesis Convergence Window disjoint-island convergence via physical PoNC work
    ///   (`SealChain::replace_chain_if_better`), and
    /// - `[LB-2]` Bitcoin 6th-confirmation `min_genesis_open_secs` window validation.
    ///
    /// Returns `(trusted_tips, is_convergence_reorg, transitive_epoch0_seed)`.
    pub(super) fn sync_trusted_tips_at(
        &self,
        sync: &InFlightWanSync,
        now_unix: u64,
    ) -> Result<(Vec<ChainTip>, bool, Option<Hash32>), SyncRefused> {
        if sync.links.is_empty() {
            return Err(SyncRefused::Invalid("missing certified seal chain"));
        }
        let expected_pin = self
            .config
            .operational_pins
            .expected_genesis_seal_id(self.config.cfg.network);
        // [CRIT-5]: Fresh Mainnet node in Year 1–1000 booting in standby without 2026 Bitcoin
        // headers can transitively unlock ONLY from a certified chain spanning Epoch 0 -> Epoch > 0
        // under the canonical `ChainDomain` (never before `MAINNET_GENESIS_UNIX`).
        if self.consensus.standby_locked {
            if !self.can_transitively_unlock_at(now_unix) {
                return Err(SyncRefused::Invalid(
                    "node is in pre-genesis standby and cannot transitively unlock yet",
                ));
            }
            let Some(first) = sync.links.first() else {
                return Err(SyncRefused::Invalid("missing certified seal chain"));
            };
            let has_certified_post_genesis = sync
                .links
                .iter()
                .any(|l| l.header.epoch > EpochId(0) && !matches!(l.proof, SealProof::Genesis(_)));
            if first.header.epoch != EpochId(0)
                || !matches!(first.proof, SealProof::Genesis(_))
                || !has_certified_post_genesis
            {
                return Err(SyncRefused::Invalid(
                    "transitive standby unlock requires a certified chain from Epoch 0 through Epoch 1+",
                ));
            }
            let e0_seed = first.header.epoch_seed;
            return Ok((vec![ChainTip::genesis(e0_seed)], false, Some(e0_seed)));
        }

        let divergence_heal = self.is_same_epoch_divergence_heal(sync);
        let mut trusted = if divergence_heal {
            self.durability.seal_chain.trusted_tips_before(
                &self.config.chain,
                self.consensus.epoch0_seed,
                EpochId(sync.active_epoch.0 - 1),
            )
        } else {
            self.durability
                .seal_chain
                .trusted_tips(&self.config.chain, self.consensus.epoch0_seed)
        };
        let rival_epoch0 = sync.links.first().is_some_and(|first| {
            first.header.epoch == EpochId(0)
                && Some(first.seal_id(&self.config.chain))
                    != self
                        .durability
                        .seal_chain
                        .get(EpochId(0))
                        .map(|l| l.seal_id(&self.config.chain))
        });

        // [LB-1] / [RB3-CRIT-05]: Inside the Genesis Convergence Window, disjoint zero-seed
        // islands converge deterministically onto the strictly heavier CRYPTOGRAPHICALLY WITNESSED
        // physical-PoNC-work chain using protocol `SealChain::replace_chain_if_better_with_witnesses_at`
        // with real local/incoming `EpochWorkWitness`es and real fork-point MESS `delay_secs`!
        if rival_epoch0 && self.in_genesis_convergence_window() {
            let mut local_links = Vec::new();
            let _ =
                self.durability
                    .seal_chain
                    .stream_chain_for(self.consensus.active_epoch, |link| {
                        local_links.push(link.clone());
                        Ok(())
                    });
            let mut proto_chain = xcr_epoch_kernel::seal_chain::SealChain::new(
                self.config.chain,
                self.config.rules.clone(),
                self.config.cfg.min_quorum_peers,
                self.consensus.epoch0_seed,
            )
            .with_expected_genesis_seal(expected_pin)
            .with_genesis_convergence_epochs(self.config.cfg.network.genesis_convergence_epochs());
            if let Some(unlock_unix) = self.consensus.btc_genesis_unlock_unix {
                proto_chain = proto_chain.with_btc_genesis_unlock_unix(unlock_unix);
            }
            let mut merged_bundles = self
                .durability
                .seal_chain
                .bundles_for_links(local_links.iter().chain(sync.links.iter()));
            for (addr, b) in &self.consensus.validator_bundles {
                merged_bundles.entry(*addr).or_insert_with(|| b.clone());
            }
            for (addr, b) in &sync.validator_bundles {
                merged_bundles.entry(*addr).or_insert_with(|| b.clone());
            }
            let local_witnesses = self.durability.seal_chain.convergence_witnesses();
            let incoming_witnesses = build_incoming_work_witnesses(sync, &self.config.rules);
            // Compute real conservative fork-point MESS delay (`now_unix - fork_seal_time_unix`),
            // never hardcoded `0` (`RB3-CRIT-05`, `RA2-MED-01`).
            let fork_delay_secs = compute_sync_fork_delay_secs(
                &self.config.chain,
                &local_links,
                &sync.links,
                now_unix,
            );
            if !local_links.is_empty()
                && proto_chain
                    .replace_chain_if_better_with_witnesses_at(
                        &local_links,
                        local_witnesses,
                        &merged_bundles,
                        0,
                        now_unix,
                    )
                    .is_ok()
            {
                match proto_chain.replace_chain_if_better_with_witnesses_at(
                    &sync.links,
                    &incoming_witnesses,
                    &merged_bundles,
                    fork_delay_secs,
                    now_unix,
                ) {
                    Ok(true) => {
                        return Ok((
                            vec![ChainTip::genesis(self.consensus.epoch0_seed)],
                            true,
                            None,
                        ));
                    }
                    Ok(false) => return Err(SyncRefused::NotNewer),
                    Err(rejected) => return Err(SyncRefused::Invalid(rejected.0)),
                }
            }
        }

        // Post-convergence (or LocalDevnet where convergence window is 0): preserve strict
        // `backs_rival_genesis` (`> 1/3` own-committee overlap) for unfinalized Epoch 0 only.
        if let Some(own) = self.provisional_committee(&sync.validator_bundles)
            && rival_epoch0
            && backs_rival_genesis(&self.config.chain, &own, &sync.links)
        {
            trusted = vec![ChainTip::genesis(self.consensus.epoch0_seed)];
        }
        Ok((trusted, false, None))
    }

    /// Verifies the peer's `SealLink` quorum certificate chain BEFORE staging multi-megabyte
    /// ledger chunks to RAM or disk (`NODE-06`, `[LB-1]`, `[LB-2]`, `[CRIT-5]`).
    pub(super) fn verify_sync_seal_chain_pre_stage(
        &self,
        sync: &InFlightWanSync,
    ) -> Result<(), SyncRefused> {
        self.verify_sync_seal_chain_pre_stage_at(sync, current_unix_secs())
    }

    pub(super) fn verify_sync_seal_chain_pre_stage_at(
        &self,
        sync: &InFlightWanSync,
        now_unix: u64,
    ) -> Result<(), SyncRefused> {
        let from = self
            .durability
            .seal_chain
            .tip(&self.config.chain, self.consensus.epoch0_seed);
        let divergence_heal = self.is_same_epoch_divergence_heal(sync);
        let (trusted, convergence_reorg, transitive_e0) =
            self.sync_trusted_tips_at(sync, now_unix)?;
        let expected_pin = self
            .config
            .operational_pins
            .expected_genesis_seal_id(self.config.cfg.network);
        let chain_end = if !convergence_reorg
            && !divergence_heal
            && transitive_e0.is_none()
            && self.consensus.btc_genesis_unlock_unix.is_none()
            && sync.verified_links == sync.links.len()
            && sync.verified_matches_trusted
            && let Some(tip) = sync.verified_tip.clone()
        {
            tip
        } else {
            let tips = xcr_epoch_kernel::seal_chain::check_seal_chain_with_clock(
                &self.config.chain,
                &self.config.rules,
                self.config.cfg.min_quorum_peers,
                expected_pin,
                self.consensus.btc_genesis_unlock_unix,
                now_unix,
                &trusted,
                &sync.links,
                &sync.validator_bundles,
            )
            .map_err(|rejected| SyncRefused::Invalid(rejected.0))?;
            let Some(end) = tips.into_iter().last() else {
                return Err(SyncRefused::NotNewer);
            };
            end
        };
        if !convergence_reorg && chain_end.next_epoch <= from.next_epoch {
            return Err(SyncRefused::NotNewer);
        }
        if sync.saw_state_item && sync.active_epoch > EpochId(0) {
            let newer = convergence_reorg
                || divergence_heal
                || sync.active_epoch > self.consensus.active_epoch
                || (self.consensus.committee.is_none()
                    && sync.active_epoch >= self.consensus.active_epoch);
            if !newer
                || (!convergence_reorg && !divergence_heal && sync.active_epoch <= from.next_epoch)
            {
                return Err(SyncRefused::NotNewer);
            }
            // A snapshot of `active_epoch` requires at least the certificate of `active_epoch`
            // (`chain_end.next_epoch > sync.active_epoch`) to attest its post-seal root.
            if chain_end.next_epoch <= sync.active_epoch {
                return Err(SyncRefused::Invalid(
                    "seal chain does not reach the certificate attesting the snapshot",
                ));
            }
        }
        Ok(())
    }

    /// Checks a complete snapshot and adopts it if, and only if, certified seals prove it
    /// (`xcr_epoch_kernel::seal_chain::check_certified_snapshot`).
    pub(super) fn adopt_certified_snapshot(
        &mut self,
        finished: InFlightWanSync,
    ) -> Result<(), SyncRefused> {
        self.adopt_certified_snapshot_at(finished, current_unix_secs())
    }

    /// Time-parameterized [`Self::adopt_certified_snapshot`] enabling deterministic verification
    /// of post-genesis transitive standby unlock (`[CRIT-5]`) and convergence-window reorgs (`[LB-1]`).
    pub(super) fn adopt_certified_snapshot_at(
        &mut self,
        mut finished: InFlightWanSync,
        now_unix: u64,
    ) -> Result<(), SyncRefused> {
        let stage_sst_dir = self.config.cfg.data_dir.join("sync_stage_sst");
        let cleanup_stage_sst = |sync: &mut InFlightWanSync, dir: &Path| {
            sync.cleanup_staged_ssts();
            let _ = fs::remove_dir_all(dir);
        };
        if let Some(tag) = finished.unrecognized_critical_tag {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "upgrade",
                &format!(
                    "UPGRADE REQUIRED: a peer sent catch-up state (sync item tag {tag}) that this release can't read, so none of it was imported. Update this node (docs/UPGRADES.md)."
                ),
            );
            return Err(SyncRefused::Invalid("state this release can't read"));
        }
        // `C-25`: Verify pinned `SnapshotPageManifest` completeness BEFORE touching disk or RAM.
        if !finished.verify_completed_page_manifest() {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(SyncRefused::Invalid("snapshot page manifest root mismatch"));
        }
        // `NODE-06`: Verify quorum certificates on `finished.links` FIRST, before parsing contract
        // state, rehydrating `sync_stage_sst`, touching `credit.sync_stage.wal`, or rebuilding roots!
        if let Err(err) = self.verify_sync_seal_chain_pre_stage_at(&finished, now_unix) {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(err);
        }
        // Nothing newer than what this node holds: no need to look further.
        let from = self
            .durability
            .seal_chain
            .tip(&self.config.chain, self.consensus.epoch0_seed);
        let divergence_heal = self.is_same_epoch_divergence_heal(&finished);
        let (trusted, convergence_reorg, transitive_e0_seed) =
            match self.sync_trusted_tips_at(&finished, now_unix) {
                Ok(v) => v,
                Err(err) => {
                    cleanup_stage_sst(&mut finished, &stage_sst_dir);
                    return Err(err);
                }
            };
        let newer = convergence_reorg
            || divergence_heal
            || finished.active_epoch > self.consensus.active_epoch
            || (self.consensus.committee.is_none()
                && finished.active_epoch >= self.consensus.active_epoch);
        if !newer
            || (!convergence_reorg && !divergence_heal && finished.active_epoch <= from.next_epoch)
        {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(SyncRefused::NotNewer);
        }

        // `C-25` PRE-REHYDRATION VERIFICATION: Verify the certified seal chain tip, header fields,
        // `contract_records`, `seal_body_digest_v3`, non-zero `items_digest`, header `state_root`
        // commitment (when non-zero), AND strict `MAX_STAGED_SYNC_DISK_BYTES` /
        // `MAX_STAGED_SYNC_RECORDS` caps BEFORE rehydrating ANY `sync_stage_sst` record into RAM!
        if finished.invalid_contract_record {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "upgrade",
                "UPGRADE REQUIRED: a peer sent contract state this release can't read, so none of its catch-up state was imported. Update this node (docs/UPGRADES.md).",
            );
            return Err(SyncRefused::Invalid(
                "contract state this release can't read",
            ));
        }
        let Some(mut contract_records) = parse_synced_contracts(&finished.contract_records) else {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "upgrade",
                "UPGRADE REQUIRED: a peer sent contract state this release can't read, so none of its catch-up state was imported. Update this node (docs/UPGRADES.md).",
            );
            return Err(SyncRefused::Invalid(
                "contract state this release can't read",
            ));
        };
        let Some((body_epoch, ops, reserves, settled_fees, body_shares)) =
            finished.seal_body.clone()
        else {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(SyncRefused::Invalid("no seal contents"));
        };
        if finished.digest == Hash32::ZERO {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(SyncRefused::Invalid("missing snapshot items digest"));
        }
        let attesting_epoch = finished
            .links
            .last()
            .map_or(finished.active_epoch, |l| l.header.epoch);
        let expected_width = self
            .config
            .rules
            .rules_at(attesting_epoch)
            .state_commitment_width;
        let items_digest = finished.items_digest_for_width(expected_width);
        let pre_fee_year_bits = finished
            .synced_trailing_fee_ems_bits
            .or_else(|| {
                contract_records.iter().rev().find_map(|rec| match rec {
                    WalRecord::SetTrailingFeeEms {
                        trailing_fee_ems_bits,
                        ..
                    } => Some(*trailing_fee_ems_bits),
                    _ => None,
                })
            })
            .unwrap_or(0);
        let expected_pin = self
            .config
            .operational_pins
            .expected_genesis_seal_id(self.config.cfg.network);
        let pre_tips = match xcr_epoch_kernel::seal_chain::check_seal_chain_with_clock(
            &self.config.chain,
            &self.config.rules,
            self.config.cfg.min_quorum_peers,
            expected_pin,
            self.consensus.btc_genesis_unlock_unix,
            now_unix,
            &trusted,
            &finished.links,
            &finished.validator_bundles,
        ) {
            Ok(tips) => tips,
            Err(rejected) => {
                cleanup_stage_sst(&mut finished, &stage_sst_dir);
                return Err(SyncRefused::Invalid(rejected.0));
            }
        };
        let (Some(cert_link), true) = (finished.links.last(), pre_tips.len() >= 2) else {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(SyncRefused::Invalid(
                "the chain does not reach past the seals this node has applied",
            ));
        };
        let pre_at = &pre_tips[pre_tips.len() - 2];
        let SealProof::Certified(certificate) = &cert_link.proof else {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(SyncRefused::Invalid("no certificate attests the snapshot"));
        };
        let Some(pre_committee) = pre_at.committee.as_ref() else {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(SyncRefused::Invalid("no committee attests the snapshot"));
        };
        if pre_at.next_epoch != finished.active_epoch
            || pre_at.next_epoch_seed != finished.active_epoch_seed
            || pre_at.endurance != finished.endurance_balance
            || pre_at.time_unix != finished.seal_time_unix
        {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(SyncRefused::Invalid(
                "snapshot header does not match certified seal chain tip",
            ));
        }
        let Some(snap_link) = finished
            .links
            .iter()
            .find(|link| link.header.epoch.0 + 1 == pre_at.next_epoch.0)
        else {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(SyncRefused::Invalid(
                "the snapshot's seal is not in its chain",
            ));
        };
        let expected_body_pre = seal_body_digest_v3(
            &ops,
            &reserves,
            settled_fees,
            &body_shares,
            self.config
                .rules
                .rules_at(body_epoch)
                .supply_line
                .then_some(pre_fee_year_bits),
            snap_link.header.relay_context_digest,
            snap_link.header.payout_root,
            snap_link.header.cumulative_ponc_work,
            snap_link.header.shard_id,
            snap_link.header.chain_domain_hash,
            snap_link.header.state_root,
        );
        if body_epoch.0 + 1 != pre_at.next_epoch.0
            || expected_body_pre != snap_link.header.body_digest
        {
            cleanup_stage_sst(&mut finished, &stage_sst_dir);
            return Err(SyncRefused::Invalid(
                "the seal the snapshot follows is not the one its header names",
            ));
        }
        // When the certified seal header commits to a non-zero `state_root`, verify the attested
        // snapshot commitment (`H(header.state_root || items_digest)`) against the quorum
        // certificate BEFORE touching `sync_stage_sst`!
        if snap_link.header.state_root != Hash32::ZERO
            && expected_width == xcr_primitives::DigestWidth::Bits256
        {
            let header_commitment = attested_snapshot_commitment(
                &StateCommitment::v1(snap_link.header.state_root),
                &items_digest,
            );
            if !certificate.attests_state_commitment(pre_committee, &header_commitment) {
                cleanup_stage_sst(&mut finished, &stage_sst_dir);
                return Err(SyncRefused::Invalid(
                    "snapshot items digest fails certified seal header commitment",
                ));
            }
        }

        // Enforce strict total disk-staging byte & record caps BEFORE ingesting or rehydrating
        // `sync_stage_sst` into RAM (`[C-25]`).
        let max_staged_disk_bytes = finished.effective_max_staged_disk_bytes();
        let max_staged_records = finished.effective_max_staged_records();
        let staged_sst_paths = std::mem::take(&mut finished.staged_sst_paths);
        let staging_store = finished.staging_store.take();
        if !staged_sst_paths.is_empty() {
            let mut actual_disk_bytes = 0u64;
            for p in &staged_sst_paths {
                let Ok(meta) = fs::metadata(p) else {
                    drop(staging_store);
                    let _ = fs::remove_dir_all(&stage_sst_dir);
                    return Err(SyncRefused::Invalid(
                        "missing staged state SSTable before rehydration",
                    ));
                };
                actual_disk_bytes = actual_disk_bytes.saturating_add(meta.len());
                if actual_disk_bytes > max_staged_disk_bytes {
                    drop(staging_store);
                    let _ = fs::remove_dir_all(&stage_sst_dir);
                    return Err(SyncRefused::Invalid(
                        "staged sync disk bytes exceed MAX_STAGED_SYNC_DISK_BYTES",
                    ));
                }
            }
            if finished.staged_records_count > max_staged_records {
                drop(staging_store);
                let _ = fs::remove_dir_all(&stage_sst_dir);
                return Err(SyncRefused::Invalid(
                    "staged sync record count exceeds MAX_STAGED_SYNC_RECORDS",
                ));
            }
        }
        // Rehydrate bounded verified records streamed to staging SSTs during download so full
        // validation & atomic adoption operate on the complete state (`[S2-EXIST-3]`, `[C-25]`).
        if !staged_sst_paths.is_empty()
            && let Some(store) = staging_store.as_ref()
        {
            if store.ingest_staging_ssts(&staged_sst_paths).is_err() {
                drop(staging_store);
                let _ = fs::remove_dir_all(&stage_sst_dir);
                return Err(SyncRefused::Invalid(
                    "could not ingest verified staging state SSTables",
                ));
            }
            let mut rehydrated_records = 0u64;
            let mut rehydrated_bytes = 0u64;
            let mut staged_contract_records: Vec<WalRecord> = Vec::new();
            let mut staged_stealth_v3: Vec<SyncedStealthOutputV3> = Vec::new();
            let rehydrate_res = store.for_each_range(None, None, |k, v| {
                rehydrated_records = rehydrated_records.saturating_add(1);
                rehydrated_bytes = rehydrated_bytes.saturating_add((k.len() + v.len()) as u64);
                if rehydrated_records > max_staged_records
                    || rehydrated_bytes > max_staged_disk_bytes
                {
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "rehydrated staged sync records exceed cap",
                    ));
                }
                rehydrate_staged_sync_record(
                    k,
                    v,
                    &mut finished,
                    &mut staged_contract_records,
                    &mut staged_stealth_v3,
                )?;
                Ok(true)
            });
            drop(staging_store);
            let _ = fs::remove_dir_all(&stage_sst_dir);
            if rehydrate_res.is_err() {
                return Err(SyncRefused::Invalid(
                    "could not stream verified staging state SSTables",
                ));
            }
            if !staged_contract_records.is_empty() {
                staged_contract_records.extend(contract_records);
                contract_records = staged_contract_records;
            }
            if !staged_stealth_v3.is_empty() {
                staged_stealth_v3.extend(finished.stealth_outputs_v3);
                finished.stealth_outputs_v3 = staged_stealth_v3;
            }
        } else {
            drop(staging_store);
            let _ = fs::remove_dir_all(&stage_sst_dir);
        }
        // Every synced Account's key must be the one that may act for its address (and meet
        // quantum-safe rules): the key that hashes to it, or, for an account that changed its
        // key, the active key of the key record synced with it. Its reserved slot must hold
        // that record's commitment (zero without one), so the root the certificate attests
        // commits to who may spend (`docs/KEY_ROTATION_PLAN.md` §4, problem 2).
        let target_rules = self.config.rules.rules_at(finished.active_epoch);
        xcr_epoch_kernel::snapshot_commitment::validate_synced_accounts_with_records(
            &finished.accounts,
            &contract_records,
            target_rules,
        )
        .map_err(|_| SyncRefused::Invalid("a Pocket whose key is not its own"))?;

        // Stage the peer's state into a temporary WAL and compute its root BEFORE touching
        // `self.ledger` (`credit.wal`).
        let stage_wal = self.config.cfg.data_dir.join("credit.sync_stage.wal");
        let _ = fs::remove_file(&stage_wal);
        let stage_result = (|| -> io::Result<PersistentLedger> {
            let mut staged = PersistentLedger::open(&stage_wal)?;
            for (&addr, bundle) in &self.durability.ledger.key_bundles {
                staged.key_bundles.insert(addr, bundle.clone());
            }
            // Open HTLC snapshot records re-insert their `htlc_opened_marker` when replayed by
            // `import_synced_contracts`, and `apply_upsert_htlc` refuses an open HTLC whose
            // marker is already in `spent_nullifiers`. Defer those markers until the HTLCs apply.
            // Also extract canonical `(EpochId, Hash32)` finalized tx epochs (`C-09`) from
            // `WalRecord::RestoreFinalizedTxOrder` so `import_synced_state_ordered` preserves
            // exact per-tx epochs for daily archival pruning and `state_merkle_root()`.
            let mut synced_nullifiers = finished.spent_nullifiers;
            let mut finalized_tx_epochs: BTreeSet<(EpochId, Hash32)> = BTreeSet::new();
            for rec in &contract_records {
                match rec {
                    WalRecord::UpsertHtlc { htlc, .. } if htlc.status == 0 => {
                        synced_nullifiers
                            .remove(&xcr_state::htlc_opened_marker(htlc.escrow_id.as_bytes()));
                    }
                    WalRecord::RestoreFinalizedTxOrder { entries } => {
                        finalized_tx_epochs.extend(entries.iter().copied());
                    }
                    _ => {}
                }
            }
            staged.import_synced_state_ordered(
                finished.settled_epoch,
                finished.circulating_supply,
                finished.total_burned,
                finished.accounts,
                &finished.account_order,
                finished.stealth_utxos,
                synced_nullifiers,
                finished.finalized_txs,
                (!finalized_tx_epochs.is_empty()).then_some(&finalized_tx_epochs),
            )?;
            for (address, bundle) in finished.key_bundles {
                if staged.key_bundle_fits(&address, &bundle) {
                    staged.append_nosync(WalRecord::PublishKeyBundle { address, bundle })?;
                }
            }
            import_synced_contracts(&mut staged, contract_records)?;
            let deltas = tally_deltas(&staged.miner_balances, &finished.miner_balances);
            // H-4: Chunk miner balance payouts into slices of <= 65_536 so sync adoption never
            // overflows `MAX_WAL_PAYLOAD_LEN` past ~419k lifetime miners.
            const MAX_PAYOUTS_PER_SETTLEMENT_FRAME: usize = 65_536;
            for chunk in deltas.chunks(MAX_PAYOUTS_PER_SETTLEMENT_FRAME) {
                staged.append_nosync(WalRecord::RecordEpochSettlement {
                    epoch: staged.latest_epoch,
                    minted_emission: Amount::ZERO,
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: chunk.to_vec(),
                })?;
            }
            staged.flush_wal()?;
            xcr_epoch_kernel::validate_synced_account_keys(&staged, target_rules)
                .map_err(|reason| io::Error::new(io::ErrorKind::InvalidData, reason))?;
            Ok(staged)
        })();
        let (staged_commitment, staged_fee_year_bits, staged_state_root, staged_true_384) =
            match stage_result {
                Ok(staged) => {
                    let ledger_sc = staged.state_commitment(expected_width);
                    // [RB3-CRIT-02]: ALWAYS bind `adopt_staged_wal_verified` to the native
                    // 384-bit `RadixMerkleSet384` root (`state_commitment_true_384()`) across
                    // BOTH `Bits256` and `Bits384` eras — NEVER pass `StateCommitment::V2_384`
                    // (which is `compute_wide_state_commitment_384()`), which mismatches and
                    // bricks 100% of `Bits384` syncs!
                    let true_384 = Some(staged.state_commitment_true_384());
                    (
                        attested_snapshot_commitment(&ledger_sc, &items_digest),
                        staged.trailing_fee_ems_bits,
                        staged.state_merkle_root(),
                        true_384,
                    )
                }
                Err(e) => {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Error,
                        "sync",
                        &format!("invalid synced state ({e})"),
                    );
                    let _ = fs::remove_file(&stage_wal);
                    return Err(SyncRefused::Invalid("state that does not import"));
                }
            };
        if divergence_heal && staged_commitment == self.durability.seal_chain.last_commitment() {
            let _ = fs::remove_file(&stage_wal);
            return Err(SyncRefused::NotNewer);
        }
        let checked = xcr_epoch_kernel::seal_chain::check_seal_chain_with_clock(
            &self.config.chain,
            &self.config.rules,
            self.config.cfg.min_quorum_peers,
            expected_pin,
            self.consensus.btc_genesis_unlock_unix,
            now_unix,
            &trusted,
            &finished.links,
            &finished.validator_bundles,
        )
        .and_then(|tips| {
            let (Some(last), true) = (finished.links.last(), tips.len() >= 2) else {
                return Err(ChainRejected(
                    "the chain does not reach past the seals this node has applied",
                ));
            };
            let at = &tips[tips.len() - 2];
            let SealProof::Certified(certificate) = &last.proof else {
                return Err(ChainRejected("no certificate attests the snapshot"));
            };
            let Some(committee) = at.committee.as_ref() else {
                return Err(ChainRejected("no committee attests the snapshot"));
            };
            let width_at = self
                .config
                .rules
                .rules_at(last.header.epoch)
                .state_commitment_width;
            if staged_commitment.digest_width() != width_at {
                return Err(ChainRejected(
                    "the snapshot's state commitment width does not match the rules in force",
                ));
            }
            if !certificate.attests_state_commitment(committee, &staged_commitment) {
                return Err(ChainRejected(
                    "the snapshot's state root is not the one the committee attests",
                ));
            }
            Ok((at.clone(), tips))
        })
        .and_then(|(at, _)| {
            let link = finished
                .links
                .iter()
                .find(|link| link.header.epoch.0 + 1 == at.next_epoch.0)
                .ok_or(ChainRejected("the snapshot's seal is not in its chain"))?;
            let expected_body = seal_body_digest_v3(
                &ops,
                &reserves,
                settled_fees,
                &body_shares,
                self.config
                    .rules
                    .rules_at(body_epoch)
                    .supply_line
                    .then_some(staged_fee_year_bits),
                link.header.relay_context_digest,
                link.header.payout_root,
                link.header.cumulative_ponc_work,
                link.header.shard_id,
                link.header.chain_domain_hash,
                link.header.state_root,
            );
            if body_epoch.0 + 1 != at.next_epoch.0 || expected_body != link.header.body_digest {
                return Err(ChainRejected(
                    "the seal the snapshot follows is not the one its header names",
                ));
            }
            if at.next_epoch != finished.active_epoch {
                return Err(ChainRejected(
                    "the snapshot is not of the epoch its chain leads to",
                ));
            }
            Ok(at)
        });
        let at = match checked {
            Ok(at) => at,
            Err(rejected) => {
                let _ = fs::remove_file(&stage_wal);
                return Err(SyncRefused::Invalid(rejected.0));
            }
        };

        // Proven: filter `validator_bundles` strictly to attested committee members elected by the
        // verified `SealLink` chain (`C-25`) before recording on disk or in RAM, preventing rogue
        // peers from injecting unattested bundles past `MAX_VALIDATOR_BUNDLES`.
        let mut links = finished.links;
        links.retain(|link| link.header.epoch < at.next_epoch);
        let mut attested_pks: BTreeMap<Address, PublicKey> = BTreeMap::new();
        for link in &links {
            for &(addr, pk, _) in &link.next_committee {
                attested_pks.insert(addr, pk);
            }
        }
        if let Some(comm) = &at.committee {
            for m in comm.members() {
                attested_pks.insert(m.address, m.public_key);
            }
        }
        let attested_bundles: BTreeMap<Address, HybridKeyBundle> = finished
            .validator_bundles
            .into_iter()
            .filter(|(addr, bundle)| {
                attested_pks
                    .get(addr)
                    .is_some_and(|pk| pk.merkle_root == bundle.commitment())
            })
            .take(MAX_VALIDATOR_BUNDLES)
            .collect();
        let adopted_work_witnesses = finished.work_witnesses;
        // [C-C01] / [RB3-CRIT-02]: Verify staged WAL's `state_merkle_root()` AND native 384-bit
        // `RadixMerkleSet384` root and swap `credit.wal` BEFORE mutating/persisting `seal_chain`
        // on disk, cleaning up `stage_wal` on every error path so a tampered/failing staged WAL
        // can NEVER leave `seal_chain` ahead of `credit.wal` or leave `stage_wal` behind!
        if self
            .durability
            .adopt_staged_wal_verified(&stage_wal, staged_state_root, staged_true_384)
            .is_err()
        {
            let _ = fs::remove_file(&stage_wal);
            return Err(SyncRefused::Invalid(
                "the staged state could not be adopted",
            ));
        }
        let _ = fs::remove_file(&stage_wal);
        if let Err(e) = self.durability.seal_chain.adopt(
            &self.config.cfg.data_dir,
            links,
            staged_commitment,
            &attested_bundles,
        ) {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "sync",
                &format!("could not record the chain of seals ({e})"),
            );
            return Err(SyncRefused::NotNewer);
        }
        // [CR-13]: Record the adopted true `state_merkle_root()` for `body_epoch` so
        // `GetRecursiveCheckpoint` restart fallback binds the real state root domain.
        self.durability
            .seal_chain
            .note_sealed_state_root(body_epoch, staged_state_root);
        // [DA-C3 F-05]: Register any consensus-committed `XCRR` RPO-256 committee roots carried
        // in newly adopted certified/handover links.
        for ep in self.durability.seal_chain.retained_epochs() {
            if let Some(adopted_link) = self.durability.seal_chain.get(EpochId(ep)) {
                self.durability
                    .register_trusted_rpo_root_from_seal_link(&adopted_link);
            }
        }
        for (ep, witness) in adopted_work_witnesses {
            if ep < at.next_epoch {
                self.durability
                    .seal_chain
                    .record_convergence_witness(ep, witness);
            }
        }
        install_persisted_signal_tally(&mut self.config.rules, &self.durability.ledger);
        // A snapshot taken after the handover says so: the release keys retire here too.
        self.updater
            .swarm_updater
            .adopt_ledger_handover(self.durability.ledger.release_keys_retired_at_epoch());
        // Repopulate stealth announcements for any finalized Legacy Splits so recipients on
        // catching-up nodes can scan and claim their stealth UTXOs too.
        for st in self.durability.ledger.finalized_legacies() {
            if let Some(pol) = &st.policy {
                for alloc in &pol.allocations {
                    if alloc.kem_ciphertext.len() == STEALTH_KEM_CT_BYTES
                        && self
                            .durability
                            .ledger
                            .stealth_utxos
                            .get(&alloc.destination)
                            .is_some_and(|a| !a.is_zero())
                    {
                        self.durability
                            .stealth_announcements
                            .entry(alloc.destination)
                            .or_insert((
                                alloc.ephemeral_pub,
                                alloc.view_tag,
                                alloc.kem_ciphertext.clone(),
                            ));
                    }
                }
            }
        }
        save_last_seal_shares(
            &self.config.cfg.data_dir,
            body_epoch,
            at.time_unix,
            &body_shares,
        );
        self.consensus.seal.reset_after_sync(at.time_unix);
        let (reconstructed_clock, reconstructed_prev_mtp) =
            self.durability.seal_chain.reconstruct_consensus_clock(
                at.time_unix,
                at.next_epoch,
                self.config.cfg.epoch_interval,
            );
        self.consensus.consensus_clock = reconstructed_clock;
        self.consensus.seal.prev_cert_mtp_unix = reconstructed_prev_mtp;
        self.durability.seal_snapshots.clear();
        self.durability.seal_snapshot_writer.clear();
        seal_snapshot_store::clear_disk_snapshots(&self.config.cfg.data_dir);
        self.prune_payment_guards();
        // Seed epoch opening times for the newest `EPOCH_TIMES_KEPT` retained seals so delayed
        // certified payments across recent epochs date identically without waiting on extra seals
        // (`C1`).
        let retained_epochs = self.durability.seal_chain.retained_epochs();
        let seed_start = retained_epochs.len().saturating_sub(EPOCH_TIMES_KEPT);
        for &ep in &retained_epochs[seed_start..] {
            if let Some(link) = self.durability.seal_chain.get(EpochId(ep)) {
                self.settlement
                    .commit_tracker
                    .note_epoch_opened(EpochId(ep.saturating_add(1)), link.header.time_unix);
            }
        }
        self.settlement
            .commit_tracker
            .note_epoch_opened(at.next_epoch, at.time_unix);
        self.consensus.last_seal_shares = body_shares;
        for (address, bundle) in &attested_bundles {
            if self.consensus.validator_bundles.len() < MAX_VALIDATOR_BUNDLES
                || self.consensus.validator_bundles.contains_key(address)
            {
                self.consensus
                    .validator_bundles
                    .entry(*address)
                    .or_insert_with(|| bundle.clone());
            }
        }
        self.consensus.active_epoch = at.next_epoch;
        self.peers.sync_kademlia_epoch(self.consensus.active_epoch);
        if let Some(e0_seed) = transitive_e0_seed {
            self.consensus.epoch0_seed = e0_seed;
            self.consensus.standby_locked = false;
            self.consensus.btc_poll_stop.store(true, Ordering::Relaxed);
            println!(
                "[GENESIS] Transitively unlocked standby via certified SealChain at epoch {} (seed {})",
                self.consensus.active_epoch.0, e0_seed
            );
        }
        seal_agreement::clear_proposed_seal(&self.config.cfg.data_dir);
        // C-24: Restore canonical persisted `LaneFeeMarket` from the adopted ledger rather than
        // resetting local fee rooms to genesis defaults.
        self.sync_fee_rooms_from_ledger();
        // C-02: Restore canonical persisted `last_epoch_difficulty_q8` from the adopted ledger.
        self.consensus.last_epoch_difficulty_q8 =
            self.durability.ledger.last_epoch_difficulty_q8_opt();
        self.consensus.epoch_start_tx_count = self.durability.ledger.finalized_txs.len();
        self.consensus.active_epoch_seed = at.next_epoch_seed;
        self.consensus.endurance_pool.balance = at.endurance;
        // The fees paid since the last seal that the next one may settle: part of the attested
        // root like everything else the snapshot carries.
        self.settlement.unsettled_fee_bits = finished.unsettled_fee_bits;
        let mut committee = at.committee.clone();
        if let Some(committee) = committee.as_mut() {
            for member in committee.members_missing_key_bundles() {
                if let Some(bundle) = self.consensus.validator_bundles.get(&member) {
                    committee.attach_key_bundle(bundle);
                }
            }
        }
        self.consensus.committee = committee;
        self.durability.stealth_announcements.retain(|addr, _| {
            self.durability
                .ledger
                .stealth_utxos
                .get(addr)
                .is_some_and(|a| !a.is_zero())
        });
        // NODE-M2: Prune stale extra stealth candidates alongside primary announcements & memos.
        self.durability.stealth_extra_candidates.retain(|addr, _| {
            self.durability
                .ledger
                .stealth_utxos
                .get(addr)
                .is_some_and(|a| !a.is_zero())
        });
        self.durability.stealth_memos.retain(|addr, _| {
            self.durability
                .ledger
                .stealth_utxos
                .get(addr)
                .is_some_and(|a| !a.is_zero())
        });
        self.durability.stealth_v3_meta.retain(|(addr, _), _| {
            self.durability
                .ledger
                .stealth_utxos
                .get(addr)
                .is_some_and(|a| !a.is_zero())
        });
        let live_anns = &self.durability.stealth_announcements;
        self.durability
            .stealth_hot_order
            .retain(|a| live_anns.contains_key(a));
        let live_memos = &self.durability.stealth_memos;
        self.durability
            .stealth_memos_order
            .retain(|a| live_memos.contains_key(a));
        let live_v3 = &self.durability.stealth_v3_meta;
        self.durability
            .stealth_v3_meta_order
            .retain(|k| live_v3.contains_key(k));
        let live_utxos = &self.durability.ledger.stealth_utxos;
        self.durability
            .stealth_log
            .retain_live_sidecar_indices(|addr| live_utxos.get(addr).is_some_and(|a| !a.is_zero()));
        // C-10: Absorb synced V3 stealth outputs (`janus_tag` + `out_ciphertext` + `memo_encrypted`)
        // for funded `stealth_utxos` so joining nodes immediately serve full V3 scan metadata!
        let mut imported_v3 = false;
        for v3 in finished.stealth_outputs_v3 {
            if self
                .durability
                .ledger
                .stealth_utxos
                .get(&v3.one_time_address)
                .is_some_and(|a| !a.is_zero())
                && self.record_funded_stealth_announcement_v3(
                    v3.one_time_address,
                    v3.ephemeral_x25519,
                    v3.view_tag,
                    &v3.memo_encrypted,
                    &v3.kem_ciphertext,
                    v3.janus_tag,
                    &v3.out_ciphertext,
                )
            {
                imported_v3 = true;
            }
        }
        if imported_v3 {
            // [RB3-HIGH-01]: Flush WAL strictly BEFORE syncing imported V3 stealth sidecars and
            // propagate any durability / `sync_data()` error fail-closed.
            let ready_receipts = self
                .durability
                .flush_wal_before_stealth(&self.config.cfg.data_dir, true)
                .map_err(|_| {
                    SyncRefused::Invalid("could not durably flush imported stealth outputs")
                })?;
            for (client_addr, reply) in ready_receipts {
                let _ = self.send_rpc_reply_budgeted(client_addr, &reply);
            }
        }
        let synced_rules = *self.config.rules.rules_at(self.consensus.active_epoch);
        let synced_prev_q8 = xcr_epoch_kernel::epoch::effective_prev_difficulty_q8(
            &synced_rules,
            self.consensus.active_epoch,
            self.canonical_prev_difficulty_q8(),
        );
        let synced_base_q8 = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
            &synced_rules,
            synced_prev_q8,
            &self.consensus.last_seal_shares,
        );
        self.consensus.share_dag = new_share_dag(
            &self.config.rules,
            self.consensus.active_epoch,
            self.consensus.active_epoch_seed,
        )
        .with_min_difficulty_q8(synced_base_q8)
        .with_weight_base_q8(synced_base_q8);
        self.consensus.share_meta.clear();
        self.clear_epoch_verify_caches();
        self.sync_committee_transport_priority();
        self.proactively_dial_missing_committee_members(Instant::now(), usize::MAX);
        self.prune_validator_bundles();
        self.consensus.has_mined_current_epoch = false;
        self.refresh_reward_pubkey();
        self.consensus
            .relay_book
            .reset_for_epoch(self.consensus.active_epoch);
        self.consensus
            .relay_book
            .seed_peer_reward_addrs(&self.consensus.last_seal_shares);
        self.consensus
            .bft_dag
            .reset_for_epoch(self.consensus.active_epoch);
        self.settlement
            .contract_ops
            .clear_certified_dag_op_log(self.consensus.active_epoch);
        self.reconcile_held_contract_ops_after_sync();
        self.consensus.epoch_started_at = Instant::now();
        Ok(())
    }
}

/// Assembles incoming convergence-window [`xcr_epoch_kernel::seal_chain::EpochWorkWitness`]es
/// from `sync.work_witnesses` plus any Epoch 1 witness derivable directly from `sync.seal_body`
/// + `sync.links[0]` (`Genesis` shares, `RB3-CRIT-05`).
fn build_incoming_work_witnesses(
    sync: &InFlightWanSync,
    rules: &RuleSchedule,
) -> BTreeMap<EpochId, xcr_epoch_kernel::seal_chain::EpochWorkWitness> {
    let mut out = sync.work_witnesses.clone();
    if let Some((body_epoch, ops, reserves, settled_fees, shares)) = &sync.seal_body
        && *body_epoch == EpochId(1)
        && !out.contains_key(body_epoch)
        && let Some(first) = sync.links.first()
        && first.header.epoch == EpochId(0)
        && let SealProof::Genesis(e0_shares) = &first.proof
    {
        let trailing_fee_ems_after_bits = rules.rules_at(*body_epoch).supply_line.then(|| {
            parse_synced_contracts(&sync.contract_records)
                .and_then(|recs| {
                    recs.into_iter().rev().find_map(|rec| match rec {
                        WalRecord::SetTrailingFeeEms {
                            trailing_fee_ems_bits,
                            ..
                        } => Some(trailing_fee_ems_bits),
                        _ => None,
                    })
                })
                .unwrap_or(0)
        });
        out.insert(
            *body_epoch,
            xcr_epoch_kernel::seal_chain::EpochWorkWitness {
                ops: ops.clone(),
                reserves: reserves.clone(),
                settled_fees: *settled_fees,
                shares: shares.clone(),
                trailing_fee_ems_after_bits,
                prev_difficulty_q8: None,
                prev_seal_shares: e0_shares.clone(),
                silent_intervals: 0,
            },
        );
    }
    out
}

/// Computes the conservative MESS fork-point surprise delay (`max(now - incoming_tip_time,
/// now - fork_seal_time_unix)`) between `local_links` and `incoming` (`RB3-CRIT-05`, `RA2-MED-01`).
pub(super) fn compute_sync_fork_delay_secs(
    chain: &ChainDomain,
    local_links: &[SealLink],
    incoming: &[SealLink],
    now_unix: u64,
) -> u64 {
    if local_links.is_empty() || incoming.is_empty() {
        return 0;
    }
    let local_tip_time = local_links.last().map_or(0, |l| l.header.time_unix);
    let reference_unix = now_unix.max(local_tip_time);
    let incoming_tip_time = incoming.last().map_or(0, |l| l.header.time_unix);
    let tip_delay = reference_unix.saturating_sub(incoming_tip_time);

    let mut common_ancestor_time: Option<u64> = None;
    let mut first_divergent_time: Option<u64> = None;
    for link in incoming {
        let matches_local = local_links
            .iter()
            .find(|l| l.header.epoch == link.header.epoch)
            .is_some_and(|local| local.seal_id(chain) == link.seal_id(chain));
        if matches_local {
            common_ancestor_time = Some(link.header.time_unix);
        } else {
            first_divergent_time = Some(link.header.time_unix);
            break;
        }
    }
    // [RB5-HIGH-01]: When there is no common ancestor (e.g. rival Epoch 0 forks inside the
    // Genesis Convergence Window), bound `fork_point_time` by `min(local[0].time, incoming[0].time)`
    // so an attacker cannot zero `fork_delay` with a forged recent `incoming[0].header.time_unix`.
    let fork_point_time = match common_ancestor_time {
        Some(t) => t,
        None => match (
            local_links.first().map(|l| l.header.time_unix),
            first_divergent_time,
        ) {
            (Some(local_t), Some(inc_t)) => local_t.min(inc_t),
            (Some(local_t), None) => local_t,
            (None, Some(inc_t)) => inc_t,
            (None, None) => incoming_tip_time,
        },
    };
    let fork_delay = reference_unix.saturating_sub(fork_point_time);
    tip_delay.max(fork_delay)
}

/// A page that carries ledger state, as opposed to seal links, key bundles, or
/// an item this release does not recognise.
fn sync_page_carries_state(items: &[SyncItem]) -> bool {
    items.iter().any(sync_item_is_state_progress)
}

fn sync_item_is_state_progress(item: &SyncItem) -> bool {
    xcr_wire_protocol::sync_machine::sync_item_covered_by_digest(item)
}

/// The stall timer moves only for a state page whose seal-link chain is already verified.
fn sync_page_advances_stall(state_page: bool, chain_verified: bool) -> bool {
    state_page && chain_verified
}

/// Why a complete snapshot was not adopted.
#[derive(Debug)]
pub(super) enum SyncRefused {
    /// It is not newer than the state this node holds.
    NotNewer,
    /// It is not proven by certified seals, or does not import.
    Invalid(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_bundle_and_unrecognized_pages_do_not_advance_the_stall_timer() {
        let state = SyncItem::FinalizedTx(Hash32::from_bytes([1; 32]));
        let unknown = SyncItem::Unrecognized {
            critical: true,
            body: vec![9],
        };
        assert!(!sync_page_carries_state(&[]));
        assert!(!sync_page_carries_state(std::slice::from_ref(&unknown)));
        assert!(sync_page_carries_state(std::slice::from_ref(&state)));
        assert!(sync_page_carries_state(&[unknown.clone(), state.clone()]));
        assert!(!sync_page_advances_stall(true, false));
        assert!(!sync_page_advances_stall(false, true));
        assert!(sync_page_advances_stall(true, true));

        let id = PeerIdentity::from_seed([9; 32]);
        let bundle = id.validator_key_bundle().clone();
        assert!(!sync_page_carries_state(&[SyncItem::ValidatorKeyBundle(
            bundle.clone()
        )]));
        assert!(!sync_page_carries_state(&[SyncItem::KeyBundle {
            address: id.address(),
            bundle,
        }]));
    }
}
