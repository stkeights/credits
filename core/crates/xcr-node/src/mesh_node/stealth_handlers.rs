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

//! Stealth outputs and addresses: gossip from peers and the client RPCs.

use super::*;

/// Maximum short-lived unverified P2P stealth announcements held in RAM when gossip arrives a
/// few milliseconds ahead of `FinalityCommit` (`NODE-03`). Zero disk I/O or rebroadcast occurs
/// until `one_time_address` holds a non-zero balance on-chain.
const MAX_PENDING_GOSSIP_STEALTH: usize = 128;
const PENDING_GOSSIP_STEALTH_TTL: Duration = Duration::from_secs(30);

impl NodeState {
    /// Whether `one_time_address` holds a non-zero stealth UTXO balance on-chain or matches a
    /// verified in-flight fast transfer being voted on (`NODE-03`).
    pub(super) fn is_funded_or_inflight_stealth(&self, one_time_address: &Address) -> bool {
        if self
            .ledger
            .stealth_utxos
            .get(one_time_address)
            .is_some_and(|a| !a.is_zero())
        {
            return true;
        }
        self.pending_votes
            .values()
            .any(|p| tx_funds_stealth_output(&p.tx, one_time_address))
    }

    /// Validates `(ephemeral_pub, kem_ciphertext)` and stores up to `4` distinct candidate
    /// announcements per funded `one_time_address` (`NODE-03`), buffering disk syncs.
    pub(super) fn record_funded_stealth_announcement(
        &mut self,
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        encrypted_memo: &[u8],
        kem_ciphertext: &[u8],
    ) -> bool {
        if !xcr_ledger_executor::is_valid_stealth_announcement(&ephemeral_pub, kem_ciphertext)
            || encrypted_memo.len() > xcr_crypto::MAX_SEALED_STEALTH_MEMO_BYTES
        {
            return false;
        }
        if let Some(first) = self.stealth_announcements.get(&one_time_address) {
            if first.0 == ephemeral_pub && first.1 == view_tag && first.2 == kem_ciphertext {
                if !encrypted_memo.is_empty() && !self.stealth_memos.contains_key(&one_time_address)
                {
                    append_stealth_memo(&self.cfg.data_dir, &one_time_address, encrypted_memo);
                    self.stealth_memos
                        .insert(one_time_address, encrypted_memo.to_vec());
                    self.stealth_disk_dirty = true;
                }
                return false;
            }
            let extras = self
                .stealth_extra_candidates
                .entry(one_time_address)
                .or_default();
            if extras.len() >= MAX_STEALTH_CANDIDATES_PER_UTXO - 1
                || extras.iter().any(|((e, v, c), _)| {
                    *e == ephemeral_pub && *v == view_tag && c.as_slice() == kem_ciphertext
                })
            {
                return false;
            }
            extras.push((
                (ephemeral_pub, view_tag, kem_ciphertext.to_vec()),
                encrypted_memo.to_vec(),
            ));
        } else {
            // [S2-CRIT-2]: NEVER drop announcements at 32,768! Evict the oldest entry from the
            // bounded hot RAM cache while preserving ALL records durably in `stealth_outputs_v2.bin`
            // + `stealth_headers.idx`.
            while self.stealth_announcements.len() >= MAX_HOT_STEALTH_CACHE {
                let victim = self
                    .stealth_hot_order
                    .pop_front()
                    .or_else(|| self.stealth_announcements.keys().next().copied());
                let Some(evict_addr) = victim else {
                    break;
                };
                self.stealth_announcements.remove(&evict_addr);
                self.stealth_extra_candidates.remove(&evict_addr);
            }
            self.stealth_announcements.insert(
                one_time_address,
                (ephemeral_pub, view_tag, kem_ciphertext.to_vec()),
            );
            self.stealth_hot_order.push_back(one_time_address);
            if !encrypted_memo.is_empty() {
                append_stealth_memo(&self.cfg.data_dir, &one_time_address, encrypted_memo);
                self.stealth_memos
                    .insert(one_time_address, encrypted_memo.to_vec());
            }
        }
        let epoch_hint = self.active_epoch.0.min(u64::from(u32::MAX)) as u32;
        if let Err(err) = self.stealth_log.append_record(
            &one_time_address,
            &ephemeral_pub,
            view_tag,
            kem_ciphertext,
            view_tag,
            epoch_hint,
        ) {
            eprintln!("[stealth] failed to append stealth announcement: {err}");
        } else {
            self.stealth_disk_dirty = true;
        }
        true
    }

    /// Stores a V3 stealth output announcement along with its PQ Carrot `janus_tag` and optional
    /// `out_ciphertext` so V3 queries round-trip them faithfully.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_funded_stealth_announcement_v3(
        &mut self,
        one_time_address: Address,
        ephemeral_pub: [u8; 32],
        view_tag: u8,
        encrypted_memo: &[u8],
        kem_ciphertext: &[u8],
        janus_tag: [u8; 16],
        out_ciphertext: &[u8],
    ) -> bool {
        if out_ciphertext.len() > xcr_crypto::MAX_STEALTH_OUT_CIPHERTEXT_BYTES {
            return false;
        }
        let newly_stored = self.record_funded_stealth_announcement(
            one_time_address,
            ephemeral_pub,
            view_tag,
            encrypted_memo,
            kem_ciphertext,
        );
        let candidate_present = self
            .stealth_announcements
            .get(&one_time_address)
            .is_some_and(|first| {
                first.0 == ephemeral_pub && first.1 == view_tag && first.2 == kem_ciphertext
            })
            || self
                .stealth_extra_candidates
                .get(&one_time_address)
                .is_some_and(|extras| {
                    extras.iter().any(|((e, v, c), _)| {
                        *e == ephemeral_pub && *v == view_tag && c.as_slice() == kem_ciphertext
                    })
                });
        if candidate_present {
            let key = stealth_v3_meta_key(&ephemeral_pub, view_tag, kem_ciphertext);
            let value = (janus_tag, out_ciphertext.to_vec());
            let entry_key = (one_time_address, key);
            if self.stealth_v3_meta.get(&entry_key) != Some(&value) {
                append_stealth_v3_meta(
                    &self.cfg.data_dir,
                    &one_time_address,
                    &key,
                    &janus_tag,
                    out_ciphertext,
                );
                self.stealth_v3_meta.insert(entry_key, value);
                self.stealth_disk_dirty = true;
            }
        }
        newly_stored
    }

    /// Promotes any short-TTL pending P2P gossip announcements whose `one_time_address` has now
    /// landed on-chain (`NODE-03`).
    pub(super) fn promote_pending_stealth_gossip(&mut self) {
        if self.pending_stealth_gossip.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut keep = VecDeque::with_capacity(self.pending_stealth_gossip.len());
        let drained: Vec<_> = self.pending_stealth_gossip.drain(..).collect();
        for (addr, (eph, vt, ct), memo, seen_at) in drained {
            if now.saturating_duration_since(seen_at) >= PENDING_GOSSIP_STEALTH_TTL {
                continue;
            }
            if self
                .ledger
                .stealth_utxos
                .get(&addr)
                .is_some_and(|a| !a.is_zero())
            {
                if self.record_funded_stealth_announcement(addr, eph, vt, &memo, &ct) {
                    broadcast_reliable(
                        &mut self.endpoint,
                        &mut self.sessions,
                        &mut self.gossip_outbox,
                        None,
                        &P2pMessage::GossipStealthOutputV2 {
                            one_time_address: addr,
                            ephemeral_pub: eph,
                            view_tag: vt,
                            encrypted_memo: memo,
                            kem_ciphertext: ct,
                        },
                    );
                }
            } else {
                keep.push_back((addr, (eph, vt, ct), memo, seen_at));
            }
        }
        self.pending_stealth_gossip = keep;
    }

    pub(super) fn on_gossip_stealth_output(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipStealthOutput {
            one_time_address,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if !xcr_ledger_executor::is_valid_stealth_announcement(&ephemeral_pub, &kem_ciphertext) {
            return Ok(Flow::Continue);
        }
        if self.is_funded_or_inflight_stealth(&one_time_address) {
            if self.record_funded_stealth_announcement(
                one_time_address,
                ephemeral_pub,
                view_tag,
                &[],
                &kem_ciphertext,
            ) {
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipStealthOutput {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        kem_ciphertext,
                    },
                );
            }
        } else {
            if self.pending_stealth_gossip.len() >= MAX_PENDING_GOSSIP_STEALTH {
                self.pending_stealth_gossip.pop_front();
            }
            self.pending_stealth_gossip.push_back((
                one_time_address,
                (ephemeral_pub, view_tag, kem_ciphertext),
                Vec::new(),
                Instant::now(),
            ));
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_gossip_stealth_output_v2(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipStealthOutputV2 {
            one_time_address,
            ephemeral_pub,
            view_tag,
            encrypted_memo,
            kem_ciphertext,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if !xcr_ledger_executor::is_valid_stealth_announcement(&ephemeral_pub, &kem_ciphertext)
            || encrypted_memo.len() > xcr_crypto::MAX_SEALED_STEALTH_MEMO_BYTES
        {
            return Ok(Flow::Continue);
        }
        if self.is_funded_or_inflight_stealth(&one_time_address) {
            if self.record_funded_stealth_announcement(
                one_time_address,
                ephemeral_pub,
                view_tag,
                &encrypted_memo,
                &kem_ciphertext,
            ) {
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    Some(src),
                    &P2pMessage::GossipStealthOutputV2 {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        encrypted_memo,
                        kem_ciphertext,
                    },
                );
            }
        } else {
            if self.pending_stealth_gossip.len() >= MAX_PENDING_GOSSIP_STEALTH {
                self.pending_stealth_gossip.pop_front();
            }
            self.pending_stealth_gossip.push_back((
                one_time_address,
                (ephemeral_pub, view_tag, kem_ciphertext),
                encrypted_memo,
                Instant::now(),
            ));
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_announce_stealth_output(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::AnnounceStealthOutput {
            one_time_address,
            ephemeral_pub,
            view_tag,
            kem_ciphertext,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        if self.is_funded_or_inflight_stealth(&one_time_address)
            && self.record_funded_stealth_announcement(
                one_time_address,
                ephemeral_pub,
                view_tag,
                &[],
                &kem_ciphertext,
            )
        {
            // [HIGH-3]: Flush stealth announcement durably before replying AckStealthAnnounce.
            sync_stealth_files(&self.cfg.data_dir);
            self.stealth_disk_dirty = false;
            self.last_stealth_flush = Instant::now();
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                None,
                &P2pMessage::GossipStealthOutput {
                    one_time_address,
                    ephemeral_pub,
                    view_tag,
                    kem_ciphertext,
                },
            );
        }
        let _ = self.send_rpc_reply_budgeted(src, &NodeRpcResponse::AckStealthAnnounce);
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_get_stealth_outputs(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetStealthOutputs = req else {
            unreachable!("dispatched by message type")
        };
        let mut outputs = Vec::new();
        for (&addr, &amt) in &self.ledger.stealth_utxos {
            if !amt.is_zero()
                && let Some((eph, vt, kem_ct)) = self.stealth_announcements.get(&addr)
            {
                outputs.push((addr, amt, *eph, *vt, kem_ct.clone()));
                if let Some(extras) = self.stealth_extra_candidates.get(&addr) {
                    for ((ex_eph, ex_vt, ex_ct), _) in extras {
                        if outputs.len() >= 32 {
                            break;
                        }
                        outputs.push((addr, amt, *ex_eph, *ex_vt, ex_ct.clone()));
                    }
                }
                if outputs.len() >= 32 {
                    break;
                }
            }
        }
        let _ = self.send_rpc_reply_budgeted(src, &NodeRpcResponse::StealthOutputs { outputs });
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_announce_stealth_output_v2(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::AnnounceStealthOutputV2 {
            one_time_address,
            ephemeral_pub,
            view_tag,
            encrypted_memo,
            kem_ciphertext,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        if self.is_funded_or_inflight_stealth(&one_time_address)
            && self.record_funded_stealth_announcement(
                one_time_address,
                ephemeral_pub,
                view_tag,
                &encrypted_memo,
                &kem_ciphertext,
            )
        {
            // [HIGH-3]: Flush stealth announcement + memo durably before replying.
            sync_stealth_files(&self.cfg.data_dir);
            self.stealth_disk_dirty = false;
            self.last_stealth_flush = Instant::now();
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                None,
                &P2pMessage::GossipStealthOutputV2 {
                    one_time_address,
                    ephemeral_pub,
                    view_tag,
                    encrypted_memo: encrypted_memo.clone(),
                    kem_ciphertext: kem_ciphertext.clone(),
                },
            );
            if encrypted_memo.is_empty() {
                broadcast_reliable(
                    &mut self.endpoint,
                    &mut self.sessions,
                    &mut self.gossip_outbox,
                    None,
                    &P2pMessage::GossipStealthOutput {
                        one_time_address,
                        ephemeral_pub,
                        view_tag,
                        kem_ciphertext,
                    },
                );
            }
        }
        let _ = self.send_rpc_reply_budgeted(src, &NodeRpcResponse::AckStealthAnnounce);
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_announce_stealth_output_v3(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::AnnounceStealthOutputV3 {
            output_bytes,
            encrypted_memo,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        let Some(out) = xcr_crypto::StealthOutput::from_bytes(&output_bytes) else {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::Error("invalid V3 stealth output".to_owned()),
            );
            return Ok(Flow::Continue);
        };
        if encrypted_memo.len() > xcr_crypto::MAX_SEALED_STEALTH_MEMO_BYTES {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::Error("stealth memo exceeds V3 limit".to_owned()),
            );
            return Ok(Flow::Continue);
        }
        if self.is_funded_or_inflight_stealth(&out.one_time_address)
            && self.record_funded_stealth_announcement_v3(
                out.one_time_address,
                out.ephemeral_pub,
                out.view_tag,
                &encrypted_memo,
                &out.kem_ciphertext,
                out.janus_tag,
                &out.out_ciphertext,
            )
        {
            // [HIGH-3]: Flush stealth announcement + memo + v3 meta durably before replying.
            sync_stealth_files(&self.cfg.data_dir);
            self.stealth_disk_dirty = false;
            self.last_stealth_flush = Instant::now();
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                None,
                &P2pMessage::GossipStealthOutputV2 {
                    one_time_address: out.one_time_address,
                    ephemeral_pub: out.ephemeral_pub,
                    view_tag: out.view_tag,
                    encrypted_memo,
                    kem_ciphertext: out.kem_ciphertext,
                },
            );
        }
        let _ = self.send_rpc_reply_budgeted(src, &NodeRpcResponse::AckStealthAnnounce);
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_publish_stealth_address(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::PublishStealthAddress { meta_bytes } = req else {
            unreachable!("dispatched by message type")
        };
        if !self.endpoint.admin_received_on_loopback(src)
            && !stealth_publish_allowed(src.ip(), Instant::now())
        {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::Error(
                    "too many stealth address publications from this IP; try again shortly"
                        .to_owned(),
                ),
            );
            return Ok(Flow::Continue);
        }
        let resp = match accept_stealth_address_ordered(
            &mut self.stealth_directory,
            &mut self.stealth_dir_order,
            &self.cfg.data_dir,
            &meta_bytes,
        ) {
            Some((id, newly_added)) => {
                if newly_added {
                    self.stealth_disk_dirty = true;
                }
                NodeRpcResponse::StealthAddressPublished { id }
            }
            None => NodeRpcResponse::Error("not a valid stealth address".to_owned()),
        };
        let _ = self.send_rpc_reply_budgeted(src, &resp);
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_lookup_stealth_address(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::LookupStealthAddress { id } = req else {
            unreachable!("dispatched by message type")
        };
        {
            let meta_bytes = self.stealth_directory.get(&id).cloned().unwrap_or_default();
            if meta_bytes.is_empty() {
                // Not here yet: ask peers (at most every 5 s per id); the wallet retries.
                self.stealth_id_requests
                    .retain(|_, t| t.elapsed() < Duration::from_secs(5));
                if !self.stealth_id_requests.contains_key(&id)
                    && self.stealth_id_requests.len() < 1_024
                {
                    self.stealth_id_requests.insert(id, Instant::now());
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        None,
                        &P2pMessage::RequestStealthAddress { id },
                    );
                }
            }
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::StealthAddressLookup { id, meta_bytes },
            );
        }
        Ok(Flow::Continue)
    }

    /// Absorbs a verified, content-addressed `StealthAddressLookup` reply received from an
    /// established peer over its encrypted Noise session (`M-3`).
    pub(super) fn ingest_peer_stealth_address_lookup(&mut self, id: Hash32, meta_bytes: Vec<u8>) {
        self.stealth_id_requests
            .retain(|_, t| t.elapsed() < Duration::from_secs(5));
        if meta_bytes.is_empty() || !self.stealth_id_requests.contains_key(&id) {
            return;
        }
        let Some(meta) = xcr_crypto::StealthMetaAddress::from_bytes(&meta_bytes) else {
            return;
        };
        if meta.id() != id {
            return;
        }
        if let Some((_, newly_added)) = accept_stealth_address_ordered(
            &mut self.stealth_directory,
            &mut self.stealth_dir_order,
            &self.cfg.data_dir,
            &meta_bytes,
        ) {
            if newly_added {
                self.stealth_disk_dirty = true;
            }
            self.stealth_id_requests.remove(&id);
        }
    }

    /// Rejects unencrypted external `ClientRpcResponse::StealthAddressLookup` replies (`M-3`):
    /// peers with an established Noise session MUST reply encrypted over `P2pEncryptedMesh`.
    pub(super) fn on_peer_rpc_response(
        &mut self,
        src: SocketAddr,
        frame: WireFrame,
    ) -> io::Result<Flow> {
        if !self.endpoint.admin_received_on_loopback(src) || self.sessions.contains_key(&src) {
            return Ok(Flow::Continue);
        }
        let Some(NodeRpcResponse::StealthAddressLookup { id, meta_bytes }) =
            NodeRpcResponse::decode(&frame.payload)
        else {
            return Ok(Flow::Continue);
        };
        self.ingest_peer_stealth_address_lookup(id, meta_bytes);
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_get_stealth_outputs_v2(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let req @ (NodeRpcRequest::GetStealthOutputsV2
        | NodeRpcRequest::GetStealthOutputsAfter { .. }) = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            let after = match req {
                NodeRpcRequest::GetStealthOutputsAfter { after } => Some(after),
                _ => None,
            };
            let outputs = stealth_output_page_with_candidates(
                &self.ledger,
                &self.stealth_announcements,
                &self.stealth_extra_candidates,
                &self.stealth_memos,
                after,
            );
            let _ =
                self.send_rpc_reply_budgeted(src, &NodeRpcResponse::StealthOutputsV2 { outputs });
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_get_stealth_outputs_v3(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let req @ (NodeRpcRequest::GetStealthOutputsV3
        | NodeRpcRequest::GetStealthOutputsV3After { .. }) = req
        else {
            unreachable!("dispatched by message type")
        };
        let after = match req {
            NodeRpcRequest::GetStealthOutputsV3After { after } => Some(after),
            _ => None,
        };
        let outputs = stealth_output_page_v3_with_candidates(
            &self.ledger,
            &self.stealth_announcements,
            &self.stealth_extra_candidates,
            &self.stealth_memos,
            &self.stealth_v3_meta,
            after,
        );
        let _ = self.send_rpc_reply_budgeted(src, &NodeRpcResponse::StealthOutputsV3 { outputs });
        Ok(Flow::Continue)
    }

    /// Chronologically paginated stealth-output query (`tag 246` -> `tag 149`) backed by
    /// `xcr_ledger_executor::stealth_outputs_since` with optional `view_tag_filter` and zero
    /// `32,768`-output truncation cap.
    pub(super) fn rpc_get_stealth_outputs_since(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetStealthOutputsSince {
            from_seq,
            view_tag_filter,
            max_items,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        let resp = self.build_stealth_outputs_since_response(from_seq, view_tag_filter, max_items);
        let _ = self.send_rpc_reply_budgeted(src, &resp);
        Ok(Flow::Continue)
    }

    pub(super) fn build_stealth_outputs_since_response(
        &self,
        from_seq: u64,
        view_tag_filter: Option<u8>,
        max_items: u16,
    ) -> NodeRpcResponse {
        stealth_outputs_since_response(
            &self.cfg.data_dir,
            &self.ledger,
            &self.stealth_extra_candidates,
            &self.stealth_memos,
            &self.stealth_v3_meta,
            from_seq,
            view_tag_filter,
            max_items,
        )
    }

    /// Serves compact 16-byte stealth headers directly from `stealth_headers.idx` (`tag 248` ->
    /// `tag 151`, `[S5-E3]`, `[S2-CRIT-2]`).
    pub(super) fn rpc_get_stealth_headers_since(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetStealthHeadersSince {
            since_seq,
            limit,
            birthday_epoch,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        let resp = self.build_stealth_headers_since_response(since_seq, limit, birthday_epoch);
        let _ = self.send_rpc_reply_budgeted(src, &resp);
        Ok(Flow::Continue)
    }

    pub(super) fn build_stealth_headers_since_response(
        &mut self,
        since_seq: u64,
        limit: u32,
        birthday_epoch: Option<u64>,
    ) -> NodeRpcResponse {
        match self
            .stealth_log
            .headers_since(since_seq, limit, birthday_epoch, self.active_epoch)
        {
            Ok((headers, next_seq, total_seq, has_more)) => NodeRpcResponse::StealthHeadersSince {
                headers,
                next_seq,
                total_seq,
                has_more,
            },
            Err(err) => {
                NodeRpcResponse::Error(format!("failed reading stealth header index: {err}"))
            }
        }
    }

    /// Serves full stealth announcements by exact sequence numbers via `O(1)` disk seeks into
    /// `stealth_outputs_v2.bin` (`tag 249` -> `tag 152`, `[S5-E3]`, `[S2-CRIT-2]`).
    pub(super) fn rpc_get_stealth_announcements_by_seq(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } = req else {
            unreachable!("dispatched by message type")
        };
        let resp = self.build_stealth_announcements_by_seq_response(&seqs);
        let _ = self.send_rpc_reply_budgeted(src, &resp);
        Ok(Flow::Continue)
    }

    pub(super) fn build_stealth_announcements_by_seq_response(
        &self,
        seqs: &[u64],
    ) -> NodeRpcResponse {
        let mut records = Vec::with_capacity(
            seqs.len()
                .min(xcr_p2p::rpc::MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ),
        );
        for &seq in seqs
            .iter()
            .take(xcr_p2p::rpc::MAX_STEALTH_ANNOUNCEMENTS_BY_SEQ)
        {
            let Ok(Some((addr, eph, vt, kem_ct))) = self.stealth_log.read_announcement_by_seq(seq)
            else {
                continue;
            };
            let amount = self
                .ledger
                .stealth_utxos
                .get(&addr)
                .copied()
                .unwrap_or(Amount::ZERO);
            let encrypted_memo = self
                .stealth_extra_candidates
                .get(&addr)
                .and_then(|extras| {
                    extras.iter().find_map(|((e, v, c), memo)| {
                        (*e == eph && *v == vt && c.as_slice() == kem_ct.as_slice())
                            .then(|| memo.clone())
                    })
                })
                .or_else(|| self.stealth_memos.get(&addr).cloned())
                .unwrap_or_default();
            let v3_key = stealth_v3_meta_key(&eph, vt, &kem_ct);
            let (janus_tag, out_ciphertext) = self
                .stealth_v3_meta
                .get(&(addr, v3_key))
                .cloned()
                .unwrap_or(([0u8; 16], Vec::new()));
            records.push((
                seq,
                (
                    addr,
                    amount,
                    eph,
                    vt,
                    encrypted_memo,
                    kem_ct,
                    janus_tag,
                    out_ciphertext,
                ),
            ));
        }
        NodeRpcResponse::StealthAnnouncementsBySeq { records }
    }

    /// A claim of a stealth output into an Account. It credits an Account, so it is a contract
    /// operation and takes effect at the next seal.
    pub(super) fn rpc_claim_stealth_utxo(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        if self.standby_locked {
            let resp = NodeRpcResponse::StealthClaimReceipt {
                accepted: false,
                claimed_amount: Amount::ZERO,
                fee_burned: Amount::ZERO,
                new_account_balance: Amount::ZERO,
                new_state_root: self.ledger.state_merkle_root(),
                message: format!(
                    "Mainnet locked in Genesis Standby until {MAINNET_GENESIS_ISO8601}"
                ),
            };
            let _ = self.send_rpc_reply_budgeted(src, &resp);
            return Ok(Flow::Continue);
        }
        self.submit_contract_op(src, &req)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn stealth_outputs_since_response(
    data_dir: &Path,
    ledger: &PersistentLedger,
    stealth_extra_candidates: &StealthExtraCandidates,
    stealth_memos: &BTreeMap<Address, Vec<u8>>,
    stealth_v3_meta: &StealthV3Meta,
    from_seq: u64,
    view_tag_filter: Option<u8>,
    max_items: u16,
) -> NodeRpcResponse {
    let page = match xcr_ledger_executor::stealth_outputs_since(
        data_dir,
        from_seq,
        view_tag_filter,
        max_items,
        |addr| {
            ledger
                .stealth_utxos
                .get(addr)
                .is_some_and(|amt| !amt.is_zero())
        },
    ) {
        Ok(p) => p,
        Err(err) => {
            return NodeRpcResponse::Error(format!("failed reading stealth outputs: {err}"));
        }
    };
    let mut outputs = Vec::with_capacity(page.items.len());
    for entry in page.items {
        let Some(&amount) = ledger
            .stealth_utxos
            .get(&entry.one_time_address)
            .filter(|amt| !amt.is_zero())
        else {
            continue;
        };
        let encrypted_memo = stealth_extra_candidates
            .get(&entry.one_time_address)
            .and_then(|extras| {
                extras.iter().find_map(|((e, v, c), memo)| {
                    (*e == entry.ephemeral_pub
                        && *v == entry.view_tag
                        && c.as_slice() == entry.kem_ciphertext.as_slice())
                    .then(|| memo.clone())
                })
            })
            .or_else(|| stealth_memos.get(&entry.one_time_address).cloned())
            .unwrap_or_default();
        let v3_key =
            stealth_v3_meta_key(&entry.ephemeral_pub, entry.view_tag, &entry.kem_ciphertext);
        let (janus_tag, out_ciphertext) = stealth_v3_meta
            .get(&(entry.one_time_address, v3_key))
            .cloned()
            .unwrap_or(([0u8; 16], Vec::new()));
        outputs.push((
            entry.one_time_address,
            amount,
            entry.ephemeral_pub,
            entry.view_tag,
            encrypted_memo,
            entry.kem_ciphertext,
            janus_tag,
            out_ciphertext,
        ));
    }
    NodeRpcResponse::StealthOutputsSince {
        outputs,
        next_seq: page.next_seq.max(from_seq),
        total_seq: page.total_seq,
        has_more: page.has_more,
    }
}
