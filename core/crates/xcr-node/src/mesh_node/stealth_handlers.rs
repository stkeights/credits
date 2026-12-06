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
const MAX_STEALTH_ANNOUNCEMENT_ADDRESSES: usize = 32_768;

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
        self.pending_votes.values().any(|p| {
            matches!(
                &p.tx.kind,
                TransactionKind::FastTransfer { to_stealth, amount, .. }
                    if to_stealth == one_time_address && !amount.is_zero()
            )
        })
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
            || encrypted_memo.len() > 80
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
            if self.stealth_announcements.len() >= MAX_STEALTH_ANNOUNCEMENT_ADDRESSES {
                return false;
            }
            self.stealth_announcements.insert(
                one_time_address,
                (ephemeral_pub, view_tag, kem_ciphertext.to_vec()),
            );
            if !encrypted_memo.is_empty() {
                append_stealth_memo(&self.cfg.data_dir, &one_time_address, encrypted_memo);
                self.stealth_memos
                    .insert(one_time_address, encrypted_memo.to_vec());
            }
        }
        xcr_ledger_executor::append_stealth_announcement_nosync(
            &self.cfg.data_dir,
            &one_time_address,
            &ephemeral_pub,
            view_tag,
            kem_ciphertext,
        );
        self.stealth_disk_dirty = true;
        true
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

    pub(super) fn on_gossip_stealth_address(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipStealthAddress { meta_bytes } = msg else {
            unreachable!("dispatched by message type")
        };
        if !src.ip().is_loopback() && !stealth_publish_allowed(src.ip(), Instant::now()) {
            return Ok(Flow::Continue);
        }
        if let Some((_, true)) = accept_stealth_address_ordered(
            &mut self.stealth_directory,
            &mut self.stealth_dir_order,
            &self.cfg.data_dir,
            &meta_bytes,
        ) {
            self.stealth_disk_dirty = true;
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                Some(src),
                &P2pMessage::GossipStealthAddress { meta_bytes },
            );
        }
        Ok(Flow::Continue)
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
            || encrypted_memo.len() > 80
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
        let _ = send_rpc_reply(
            &mut self.endpoint,
            src,
            &NodeRpcResponse::AckStealthAnnounce,
        );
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
        let _ = send_rpc_reply(
            &mut self.endpoint,
            src,
            &NodeRpcResponse::StealthOutputs { outputs },
        );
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
        let _ = send_rpc_reply(
            &mut self.endpoint,
            src,
            &NodeRpcResponse::AckStealthAnnounce,
        );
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
        if !src.ip().is_loopback() && !stealth_publish_allowed(src.ip(), Instant::now()) {
            let _ = send_rpc_reply(
                &mut self.endpoint,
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
                    broadcast_reliable(
                        &mut self.endpoint,
                        &mut self.sessions,
                        &mut self.gossip_outbox,
                        None,
                        &P2pMessage::GossipStealthAddress { meta_bytes },
                    );
                }
                NodeRpcResponse::StealthAddressPublished { id }
            }
            None => NodeRpcResponse::Error("not a valid stealth address".to_owned()),
        };
        let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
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
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::StealthAddressLookup { id, meta_bytes },
            );
        }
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
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::StealthOutputsV2 { outputs },
            );
        }
        Ok(Flow::Continue)
    }

    /// A claim of a stealth output into an Account. It credits an Account, so it is a contract
    /// operation and takes effect at the next seal.
    pub(super) fn rpc_claim_stealth_utxo(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        if self.standby_locked {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::StealthClaimReceipt {
                    accepted: false,
                    claimed_amount: Amount::ZERO,
                    fee_burned: Amount::ZERO,
                    new_account_balance: Amount::ZERO,
                    new_state_root: self.ledger.state_merkle_root(),
                    message: "Mainnet locked in Genesis Standby until 2027-01-01T00:00:00Z"
                        .to_owned(),
                },
            );
            return Ok(Flow::Continue);
        }
        self.submit_contract_op(src, &req)
    }
}
