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

//! Client RPC: routing a request to its handler, and the status, peers, Account and shutdown handlers.

use super::*;

pub(super) fn send_rpc_reply_limited(
    endpoint: &mut DatagramEndpoint,
    limiter: &mut RpcRateLimiter,
    peer: SocketAddr,
    response: &NodeRpcResponse,
) -> io::Result<u64> {
    let payload = response.encode();
    let strict_loopback = endpoint.admin_received_on_loopback(peer);
    if !limiter.allow_response_bytes(peer, payload.len(), Instant::now(), strict_loopback) {
        return Ok(0);
    }
    endpoint.send_1rtt_raw(peer, ChannelTag::ClientRpcResponse, &payload)
}

impl NodeState {
    pub(super) fn send_rpc_reply_budgeted(
        &mut self,
        peer: SocketAddr,
        response: &NodeRpcResponse,
    ) -> io::Result<u64> {
        send_rpc_reply_limited(
            &mut self.endpoint,
            &mut self.rpc_rate_limiter,
            peer,
            response,
        )
    }
    /// Runs a contract request against the ledger at `now_unix` and returns the answer and
    /// whether anything changed. For an operation, `now_unix` is the time of the seal that
    /// lists it.
    pub(super) fn execute_unified_contract_rpc(
        &mut self,
        req: &NodeRpcRequest,
        now_unix: u64,
    ) -> io::Result<(NodeRpcResponse, bool)> {
        let rules_now =
            xcr_state_transition::sealed_execution_rules(self.rules.rules_at(self.active_epoch));
        let (resp, mutated, new_anns) = run_contract_request(
            &self.chain,
            req,
            &mut self.ledger,
            &mut self.stealth_announcements,
            Some(&self.cfg.data_dir),
            &mut self.unsettled_fee_bits,
            &mut self.swap_offers,
            self.active_epoch,
            &rules_now,
            self.cfg.network,
            self.sealed_stealth.as_mut(),
            now_unix,
        )?;
        if mutated
            && let NodeRpcRequest::ClaimStealthUtxo {
                one_time_address, ..
            }
            | NodeRpcRequest::ClaimStealthUtxoV3 {
                one_time_address, ..
            } = req
            && !self.ledger.stealth_utxos.contains_key(one_time_address)
        {
            self.stealth_announcements.remove(one_time_address);
            self.stealth_extra_candidates.remove(one_time_address);
            self.stealth_memos.remove(one_time_address);
            self.stealth_v3_meta
                .retain(|(addr, _), _| addr != one_time_address);
        }
        for (addr, (eph, vt, kem_ct)) in new_anns {
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                None,
                &P2pMessage::GossipStealthOutput {
                    one_time_address: addr,
                    ephemeral_pub: eph,
                    view_tag: vt,
                    kem_ciphertext: kem_ct,
                },
            );
        }
        Ok((resp, mutated))
    }

    /// A request from a wallet or other client.
    pub(super) fn on_client_rpc(&mut self, src: SocketAddr, frame: WireFrame) -> io::Result<Flow> {
        {
            // C-5: Strictly require a loopback-bound socket AND loopback source for loopback
            // privilege, and enforce per-IP + per-subnet RPC request-rate limits on every
            // non-strict-loopback caller (even after return-routability cookie verification).
            let strict_loopback = self.endpoint.admin_received_on_loopback(src);
            if !self
                .rpc_rate_limiter
                .allow_request(src, Instant::now(), strict_loopback)
            {
                return Ok(Flow::Continue);
            }
            let Some(outer_req) = NodeRpcRequest::decode(&frame.payload) else {
                let _ = self.send_rpc_reply_budgeted(
                    src,
                    &NodeRpcResponse::Error("malformed RPC request".to_owned()),
                );
                return Ok(Flow::Continue);
            };
            let (admin_verified, cookie_verified, req) = match outer_req {
                NodeRpcRequest::WithAdminToken { token, inner } => (
                    // The token is compared only when this socket is bound to a loopback
                    // address and the packet came from loopback. A source in 127.0.0.0/8 on
                    // a wildcard bind is NOT proof of loopback arrival (`C-5`).
                    strict_loopback && xcr_crypto::ct_eq_slice(&token, self.admin_token.as_bytes()),
                    false,
                    *inner,
                ),
                NodeRpcRequest::WithCookie { cookie, inner } => {
                    let ok = self.endpoint.verify_cookie(src, &cookie);
                    if ok {
                        self.endpoint.note_rpc_cookie_verified(src);
                    }
                    (false, ok, *inner)
                }
                other => (false, false, other),
            };
            // C-4 / C-5: Every non-strict-loopback RPC (and `LookupStealthAddress` even on
            // loopback, because a miss fans out to peers) requires a verified return-routability
            // cookie. Wave-A `xcr-p2p` caps unverified pre-auth RPC responses to `<= 1x` wire
            // bytes (with slack only for `RetryWithCookie`), so even small status/account probes
            // must complete the 48-byte cookie challenge on public / wildcard binds.
            let needs_cookie =
                matches!(req, NodeRpcRequest::LookupStealthAddress { .. }) || !strict_loopback;
            if needs_cookie && !cookie_verified {
                let cookie = self.endpoint.cookie_for(src);
                let _ =
                    self.send_rpc_reply_budgeted(src, &NodeRpcResponse::RetryWithCookie { cookie });
                return Ok(Flow::Continue);
            }
            match req {
                NodeRpcRequest::GetStatus => {
                    let resp = NodeRpcResponse::Status {
                        epoch: self.active_epoch,
                        circulating_supply: self.ledger.circulating_supply,
                        total_burned: self.ledger.total_burned,
                        finalized_tx_count: self.ledger.finalized_txs.len() as u64,
                        state_root: self.ledger.state_merkle_root(),
                        validator_address: self.local_address,
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                req @ NodeRpcRequest::GetNetworkTelemetry => {
                    return self.rpc_get_network_telemetry(src, req);
                }
                NodeRpcRequest::GetPeers { limit } => return self.rpc_get_peers(src, limit),
                req @ NodeRpcRequest::RegisterAccount { .. } => {
                    return self.rpc_register_account(src, req);
                }
                req @ NodeRpcRequest::GetAccount { .. } => return self.rpc_get_account(src, req),
                NodeRpcRequest::PqPoolTransact { ref tx_bytes }
                    if self.takes_fast_pool_spend(tx_bytes) =>
                {
                    return self.rpc_pool_spend(src, tx_bytes);
                }
                NodeRpcRequest::GetPoolSpendStatus { tx_id } => {
                    self.rpc_pool_spend_status(src, tx_id);
                }
                req @ NodeRpcRequest::SubmitBulletproofFastPay { .. } => {
                    return self.rpc_submit_bulletproof_fast_pay(src, req);
                }
                NodeRpcRequest::GetLightAccountProof { address } => {
                    let resp = build_light_account_proof(&self.ledger, &address);
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                req @ NodeRpcRequest::ShutdownDaemon => {
                    return self.rpc_shutdown_daemon(src, admin_verified, req);
                }
                req @ NodeRpcRequest::UnlockGenesisWithHeaders { .. } => {
                    return self.rpc_unlock_genesis_with_headers(src, admin_verified, req);
                }
                NodeRpcRequest::SeedNodeReleaseChunk(wire) => {
                    if !strict_loopback || !admin_verified {
                        let _ = self.send_rpc_reply_budgeted(
                            src,
                            &NodeRpcResponse::ContractReceipt {
                                accepted: false,
                                contract_id: Hash32::ZERO,
                                amount: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message:
                                    "SeedNodeReleaseChunk requires loopback and valid admin.cookie"
                                        .to_owned(),
                            },
                        );
                        return Ok(Flow::Continue);
                    }
                    // A replacement release policy or a build signal comes alone, with no chunk.
                    if crate::self_update::is_release_side_document(&wire.manifest_text) {
                        let text = wire.manifest_text;
                        let (accepted, message) = match self
                            .swarm_updater
                            .ingest_release_document(&text, self.active_epoch.0)
                        {
                            Ok(added) => {
                                if added {
                                    broadcast_reliable(
                                        &mut self.endpoint,
                                        &mut self.sessions,
                                        &mut self.gossip_outbox,
                                        None,
                                        &P2pMessage::AnnounceNodeRelease {
                                            manifest_text: text,
                                        },
                                    );
                                }
                                (true, "release document accepted".to_owned())
                            }
                            Err(why) => (false, why),
                        };
                        let _ = self.send_rpc_reply_budgeted(
                            src,
                            &NodeRpcResponse::ContractReceipt {
                                accepted,
                                contract_id: Hash32::ZERO,
                                amount: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message,
                            },
                        );
                        return Ok(Flow::Continue);
                    }
                    let resp = match self
                        .swarm_updater
                        .ingest_rpc_seed_chunk(&wire, self.active_epoch.0)
                    {
                        Ok((newly_announced, completed, msg)) => {
                            if (newly_announced || completed)
                                && let Some(manifest_text) =
                                    self.swarm_updater.latest_manifest_text()
                            {
                                broadcast_reliable(
                                    &mut self.endpoint,
                                    &mut self.sessions,
                                    &mut self.gossip_outbox,
                                    None,
                                    &P2pMessage::AnnounceNodeRelease { manifest_text },
                                );
                            }
                            NodeRpcResponse::ContractReceipt {
                                accepted: true,
                                contract_id: Hash32::ZERO,
                                amount: Amount::ZERO,
                                new_state_root: self.ledger.state_merkle_root(),
                                message: msg,
                            }
                        }
                        Err(why) => NodeRpcResponse::ContractReceipt {
                            accepted: false,
                            contract_id: Hash32::ZERO,
                            amount: Amount::ZERO,
                            new_state_root: self.ledger.state_merkle_root(),
                            message: why,
                        },
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetNodeUpdateStatus => {
                    let peer_hellos: Vec<(u16, u16, u64)> =
                        self.sessions.values().filter_map(|p| p.hello).collect();
                    let status = self.swarm_updater.status_snapshot(
                        self.active_epoch,
                        &self.rules,
                        &peer_hellos,
                    );
                    let _ = self
                        .send_rpc_reply_budgeted(src, &NodeRpcResponse::NodeUpdateStatus(status));
                }
                req @ NodeRpcRequest::AnnounceStealthOutput { .. } => {
                    return self.rpc_announce_stealth_output(src, req);
                }
                req @ NodeRpcRequest::GetStealthOutputs => {
                    return self.rpc_get_stealth_outputs(src, req);
                }
                req @ NodeRpcRequest::AnnounceStealthOutputV2 { .. } => {
                    return self.rpc_announce_stealth_output_v2(src, req);
                }
                req @ NodeRpcRequest::AnnounceStealthOutputV3 { .. } => {
                    return self.rpc_announce_stealth_output_v3(src, req);
                }
                req @ NodeRpcRequest::PublishStealthAddress { .. } => {
                    return self.rpc_publish_stealth_address(src, req);
                }
                req @ NodeRpcRequest::LookupStealthAddress { .. } => {
                    return self.rpc_lookup_stealth_address(src, req);
                }
                req @ (NodeRpcRequest::GetStealthOutputsV2
                | NodeRpcRequest::GetStealthOutputsAfter { .. }) => {
                    return self.rpc_get_stealth_outputs_v2(src, req);
                }
                req @ (NodeRpcRequest::GetStealthOutputsV3
                | NodeRpcRequest::GetStealthOutputsV3After { .. }) => {
                    return self.rpc_get_stealth_outputs_v3(src, req);
                }
                req @ NodeRpcRequest::GetStealthOutputsSince { .. } => {
                    return self.rpc_get_stealth_outputs_since(src, req);
                }
                req @ NodeRpcRequest::GetStealthHeadersSince { .. } => {
                    return self.rpc_get_stealth_headers_since(src, req);
                }
                req @ NodeRpcRequest::GetStealthAnnouncementsBySeq { .. } => {
                    return self.rpc_get_stealth_announcements_by_seq(src, req);
                }
                NodeRpcRequest::GetPoolWitnesses { positions, era } => {
                    let resp = match crate::pq_pool::build_pool_witnesses_response(
                        &self.ledger,
                        &positions,
                        era,
                    ) {
                        Ok(r) => r,
                        Err(e) => NodeRpcResponse::Error(format!("pool witness error: {e}")),
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetFinalizedLegacyByOwner {
                    owner,
                    cursor,
                    limit,
                } => {
                    let resp = crate::inheritance::query_finalized_legacy_by_owner(
                        &self.ledger,
                        &owner,
                        cursor,
                        limit,
                    );
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                req @ NodeRpcRequest::SubmitOmrHint { .. } => {
                    return self.rpc_submit_omr_hint(src, req);
                }
                req @ NodeRpcRequest::FetchOmrDigest { .. } => {
                    return self.rpc_fetch_omr_digest(src, req);
                }
                NodeRpcRequest::GetRecursiveCheckpoint {
                    from_epoch,
                    to_epoch,
                } => {
                    let resp = self.build_recursive_checkpoint_response(from_epoch, to_epoch);
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                req @ (NodeRpcRequest::SubmitEraMigrationRevival { .. }
                | NodeRpcRequest::SubmitEmergencyPoolExit { .. }) => {
                    return self.rpc_pool_exit_or_revival(src, req);
                }
                req @ NodeRpcRequest::GetPqPoolCompactHeaders { .. } => {
                    return self.rpc_get_pq_pool_compact_headers(src, req);
                }
                NodeRpcRequest::InspectQuery { query } => {
                    let resp = crate::handle_inspect_query(&self.ledger, self.active_epoch, &query);
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::ListOfflineAllowances { owner } => {
                    let ids = xcr_state_transition::offline_allowance::allowances_of(
                        &self.ledger,
                        &owner,
                    );
                    let resp = xcr_state_transition::offline_allowance::states(&self.ledger, &ids);
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetOfflineAllowances { allowance_ids } => {
                    let resp = xcr_state_transition::offline_allowance::states(
                        &self.ledger,
                        &allowance_ids,
                    );
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetLimitedKeyStates { session_ids } => {
                    let resp = crate::contracts::limited_key_states(&self.ledger, &session_ids);
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetContractReceipt { op_id } => {
                    self.rpc_contract_receipt(src, op_id);
                }
                NodeRpcRequest::GetCancellableSends { address } => {
                    let resp = crate::cancellable_sends::cancellable_sends_reply(
                        &self.ledger,
                        &address,
                        self.rules.rules_at(self.active_epoch),
                        crate::cancellable_sends::unix_now_secs(),
                    );
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetCopilot { owner } => {
                    let resp = crate::cosigner_cancel::copilot_status_reply(
                        &self.ledger,
                        &owner,
                        self.rules.rules_at(self.active_epoch),
                        crate::cancellable_sends::unix_now_secs(),
                    );
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetWorkCreditRate => {
                    let resp = NodeRpcResponse::WorkCreditRate {
                        epoch: self.active_epoch,
                        work_per_credit_micros_ema: self.ledger.work_per_credit_micros_ema,
                        last_verified_work: self.ledger.last_epoch_verified_work,
                        last_distributed_bits: self.ledger.last_epoch_distributed_bits,
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetStateCommitment => {
                    let width = self
                        .rules
                        .rules_at(self.active_epoch)
                        .state_commitment_width;
                    let resp = NodeRpcResponse::StateCommitmentInfo {
                        epoch: self.active_epoch,
                        commitment_bytes: self.ledger.state_commitment(width).to_bytes(),
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetFeeMarket => {
                    let r = self.rules.rules_at(self.active_epoch);
                    let resp = NodeRpcResponse::FeeMarketInfo {
                        epoch: self.active_epoch,
                        elastic_active: r.elastic_fee_rooms,
                        fast_pay_min_fee_bits: self.fast_pay_min_fee_bits(),
                        contract_min_fee_bits: self.contract_min_fee_bits(),
                        pool_min_fee_bits: self.pool_room_min_fee_bits(),
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetTransportLocators { node } => {
                    let resp = NodeRpcResponse::TransportLocators {
                        records: self.alt_transports.get_locators_bytes(node),
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::SubmitLocalityBridgeCommit {
                    source_zone_id,
                    target_zone_id,
                    source_epoch,
                    burned_on_source,
                    claimable_on_target,
                    stark_state_root,
                    target_locator_bytes,
                } => {
                    if !strict_loopback || !admin_verified {
                        let resp = NodeRpcResponse::LocalityBridgeStatus {
                            accepted: false,
                            nullifier: Hash32::ZERO,
                            pending_outbox: self.alt_transports.pending_outbox_count(),
                            delivered_count: self.alt_transports.delivered_bridge_count(),
                            message: "SubmitLocalityBridgeCommit requires loopback and valid admin.cookie".to_owned(),
                        };
                        let _ = self.send_rpc_reply_budgeted(src, &resp);
                        return Ok(Flow::Continue);
                    }
                    let commit = xcr_p2p::LocalityBridgeCommit {
                        source_zone_id,
                        target_zone_id,
                        source_epoch,
                        burned_on_source,
                        claimable_on_target,
                        stark_state_root,
                    };
                    let (accepted, nullifier, pending_outbox, delivered_count, message) = self
                        .alt_transports
                        .submit_locality_bridge_commit(commit, &target_locator_bytes);
                    let resp = NodeRpcResponse::LocalityBridgeStatus {
                        accepted,
                        nullifier,
                        pending_outbox,
                        delivered_count,
                        message,
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetLocalityBridgeStatus { nullifier } => {
                    let (accepted, nullifier, pending_outbox, delivered_count, message) =
                        self.alt_transports.bridge_status(nullifier);
                    let resp = NodeRpcResponse::LocalityBridgeStatus {
                        accepted,
                        nullifier,
                        pending_outbox,
                        delivered_count,
                        message,
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                req @ (NodeRpcRequest::ClaimStealthUtxo { .. }
                | NodeRpcRequest::ClaimStealthUtxoV3 { .. }) => {
                    return self.rpc_claim_stealth_utxo(src, req);
                }
                NodeRpcRequest::WithCookie { .. } | NodeRpcRequest::WithAdminToken { .. } => {
                    let _ = self.send_rpc_reply_budgeted(
                        src,
                        &NodeRpcResponse::Error(
                            "nested WithCookie or WithAdminToken is not allowed".to_owned(),
                        ),
                    );
                }
                // Everything else is a contract request.
                req => return self.rpc_contract_request(src, req),
            }
        }
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_get_network_telemetry(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetNetworkTelemetry = req else {
            unreachable!("dispatched by message type")
        };
        {
            let active_miners = self
                .committee
                .as_ref()
                .map(|c| c.members().len())
                .unwrap_or(0)
                .max(self.share_dag.shares().len())
                .max(1) as u32;
            let resp = NodeRpcResponse::NetworkTelemetry {
                epoch: self.active_epoch,
                circulating_supply: self.ledger.circulating_supply,
                total_burned: self.ledger.total_burned,
                finalized_tx_count: self.ledger.finalized_txs.len() as u64,
                state_root: self.ledger.state_merkle_root(),
                validator_address: self.local_address,
                connected_peers: peers_heard_within(&self.sessions, PEER_ONLINE_WINDOW),
                active_miners,
                peers_seen_24h: self.peers_seen.len() as u32,
            };
            let _ = self.send_rpc_reply_budgeted(src, &resp);
        }
        Ok(Flow::Continue)
    }

    /// Peers on this network and run (they said `Hello`), most recently heard first: the ones in
    /// session now, then the rest of the routing table.
    pub(super) fn peers_worth_saving(&self) -> Vec<SocketAddr> {
        let mut live: Vec<(Instant, SocketAddr)> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_some())
            .map(|(a, p)| (p.last_heard, *a))
            .collect();
        live.sort_by_key(|(heard, _)| std::cmp::Reverse(*heard));
        let mut out: Vec<SocketAddr> = live.into_iter().map(|(_, a)| a).collect();
        for p in self.dht.all_peers() {
            if !out.contains(&p.socket_addr) {
                out.push(p.socket_addr);
            }
        }
        out.retain(|a| *a != self.actual_bind);
        out.truncate(SAVED_PEERS_MAX);
        out
    }

    /// A wallet asks for introductions: a varied sample of the peers this node knows on its
    /// network and run. Someone on the public internet gets public addresses only, at most
    /// [`PEERS_PER_RANGE`] from any network range; someone on this machine or network (a test
    /// network, a home node) gets any.
    pub(super) fn rpc_get_peers(&mut self, src: SocketAddr, limit: u16) -> io::Result<Flow> {
        let candidates = self.peers_worth_saving();
        let asker_public = xcr_p2p::is_public_ip(&src.ip());
        let candidates: Vec<SocketAddr> = candidates
            .into_iter()
            .filter(|a| *a != src && (!asker_public || xcr_p2p::is_public_ip(&a.ip())))
            .collect();
        let peers = xcr_p2p::varied_sample(
            &candidates,
            usize::from(limit).min(xcr_p2p::rpc::MAX_PEERS_IN_REPLY),
            asker_public.then_some(PEERS_PER_RANGE),
            &xcr_crypto::os_random_32(),
        );
        let _ = self.send_rpc_reply_budgeted(src, &NodeRpcResponse::Peers { peers });
        Ok(Flow::Continue)
    }

    /// A new account. Creating an Account is a contract operation: it takes effect at the next
    /// seal, on every node at once, so every node agrees which Accounts exist when it runs the
    /// operations that pay into them.
    pub(super) fn rpc_register_account(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        if self.standby_locked {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::Error(format!(
                    "Mainnet locked in Genesis Standby until {MAINNET_GENESIS_ISO8601}"
                )),
            );
            return Ok(Flow::Continue);
        }
        if !self.endpoint.admin_received_on_loopback(src)
            && !account_registration_allowed(src.ip(), Instant::now())
        {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::Error(
                    "too many Pocket registrations from this IP; try again in a minute".to_owned(),
                ),
            );
            return Ok(Flow::Continue);
        }
        self.submit_contract_op(src, &req)
    }

    pub(super) fn rpc_get_account(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetAccount { address } = req else {
            unreachable!("dispatched by message type")
        };
        {
            // [S2-EXIST-2]: Serve both hot RAM accounts and cold accounts spilled to `DiskStateStore`.
            let resp = match self
                .ledger
                .load_account_cold_or_hot(&address)
                .ok()
                .flatten()
            {
                Some(sp) => NodeRpcResponse::AccountInfo {
                    found: true,
                    balance: sp.state.balance,
                    nonce: sp.state.nonce,
                    daily_limit: sp.state.daily_limit,
                },
                None => NodeRpcResponse::AccountInfo {
                    found: false,
                    balance: Amount::ZERO,
                    nonce: 0,
                    daily_limit: Amount::ZERO,
                },
            };
            let _ = self.send_rpc_reply_budgeted(src, &resp);
        }
        Ok(Flow::Continue)
    }

    /// Registers a bounded OMR detection hint (`tag 251` -> `OmrHintAck`, `[S5-E2]`, `[E-07]`).
    pub(super) fn rpc_submit_omr_hint(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::SubmitOmrHint {
            hint_id,
            clue_key_bytes,
            from_epoch,
            max_matches,
            fee,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        let resp =
            self.handle_submit_omr_hint(hint_id, clue_key_bytes, from_epoch, max_matches, fee);
        let _ = self.send_rpc_reply_budgeted(src, &resp);
        Ok(Flow::Continue)
    }

    pub(super) fn handle_submit_omr_hint(
        &mut self,
        hint_id: Hash32,
        clue_key_bytes: Vec<u8>,
        from_epoch: u64,
        max_matches: u16,
        fee: Amount,
    ) -> NodeRpcResponse {
        if clue_key_bytes.is_empty()
            || clue_key_bytes.len() > xcr_p2p::rpc::MAX_OMR_CLUE_KEY_BYTES
            || max_matches == 0
        {
            return NodeRpcResponse::OmrHintAck {
                accepted: false,
                hint_id,
                ready_at_epoch: self.active_epoch.0,
                message: "invalid OMR hint parameters".to_owned(),
            };
        }
        if !self.omr_hints.contains_key(&hint_id) {
            while self.omr_hints.len() >= MAX_OMR_HINTS {
                let Some(evict) = self.omr_hint_order.pop_front() else {
                    break;
                };
                self.omr_hints.remove(&evict);
            }
            self.omr_hint_order.push_back(hint_id);
        }
        self.omr_hints.insert(
            hint_id,
            OmrHintEntry {
                clue_key_bytes,
                from_epoch,
                max_matches,
                fee,
                registered_at_epoch: self.active_epoch.0,
            },
        );
        NodeRpcResponse::OmrHintAck {
            accepted: true,
            hint_id,
            ready_at_epoch: self.active_epoch.0,
            message: "OMR detection hint registered".to_owned(),
        }
    }

    /// Computes a deterministic compressed OMR digest for a registered hint (`tag 252` ->
    /// `OmrDigestResponse`, `[S5-E2]`, `[E-07]`).
    pub(super) fn rpc_fetch_omr_digest(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::FetchOmrDigest {
            hint_id,
            from_epoch,
            to_epoch,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        let resp = self.handle_fetch_omr_digest(hint_id, from_epoch, to_epoch);
        let _ = self.send_rpc_reply_budgeted(src, &resp);
        Ok(Flow::Continue)
    }

    pub(super) fn handle_fetch_omr_digest(
        &mut self,
        hint_id: Hash32,
        from_epoch: u64,
        to_epoch: u64,
    ) -> NodeRpcResponse {
        let Some(entry) = self.omr_hints.get(&hint_id).cloned() else {
            return NodeRpcResponse::OmrDigestResponse {
                found: false,
                hint_id,
                covered_from_epoch: 0,
                covered_to_epoch: 0,
                digest_bytes: Vec::new(),
            };
        };
        let covered_from = from_epoch.max(entry.from_epoch);
        let covered_to = to_epoch.min(self.active_epoch.0).max(covered_from);
        let tag_filter = entry.clue_key_bytes[0];
        let mut matched_seqs: Vec<u64> = Vec::new();
        let max_matches = usize::from(entry.max_matches);
        if let Ok((headers, _, _, _)) = self.stealth_log.headers_since(
            0,
            xcr_p2p::rpc::MAX_STEALTH_HEADERS_PER_PAGE as u32,
            Some(covered_from),
            self.active_epoch,
        ) {
            for h in headers {
                if u64::from(h.epoch_hint) > covered_to {
                    break;
                }
                if h.view_tag == tag_filter || h.pq_view_tag == tag_filter {
                    matched_seqs.push(h.seq);
                    if matched_seqs.len() >= max_matches {
                        break;
                    }
                }
            }
        }
        // Compact deterministic OMR digest payload: `b"XCROMR01" || hint_id(32) || from(8) || to(8)
        // || match_count(4) || matched_seq(8)*` bounded by `MAX_OMR_DIGEST_BYTES`.
        let max_seqs_by_wire =
            xcr_p2p::rpc::MAX_OMR_DIGEST_BYTES.saturating_sub(8 + 32 + 8 + 8 + 4) / 8;
        matched_seqs.truncate(max_seqs_by_wire);
        let mut digest_bytes = Vec::with_capacity(60 + matched_seqs.len() * 8);
        digest_bytes.extend_from_slice(b"XCROMR01");
        digest_bytes.extend_from_slice(hint_id.as_bytes());
        digest_bytes.extend_from_slice(&covered_from.to_le_bytes());
        digest_bytes.extend_from_slice(&covered_to.to_le_bytes());
        digest_bytes.extend_from_slice(&(matched_seqs.len() as u32).to_le_bytes());
        for seq in matched_seqs {
            digest_bytes.extend_from_slice(&seq.to_le_bytes());
        }
        NodeRpcResponse::OmrDigestResponse {
            found: true,
            hint_id,
            covered_from_epoch: covered_from,
            covered_to_epoch: covered_to,
            digest_bytes,
        }
    }

    /// Resolves a Suite-`0x04` recursive `VerifiedEpochCheckpoint` from `SealChainStore` (`tag 253`
    /// -> `RecursiveCheckpoint`, `[S5-E6]`, `[S2-EXIST-5]`).
    pub(super) fn build_recursive_checkpoint_response(
        &self,
        from_epoch: u64,
        to_epoch: Option<u64>,
    ) -> NodeRpcResponse {
        let found = self
            .seal_chain
            .find_recursive_checkpoint_anchor(from_epoch, to_epoch)
            .or_else(|| {
                (from_epoch == 0 && to_epoch.is_none())
                    .then(|| self.seal_chain.latest_recursive_checkpoint_anchor())
                    .flatten()
            });
        match found {
            Some(anchor)
                if anchor.checkpoint_bytes.len()
                    <= xcr_p2p::rpc::MAX_RECURSIVE_CHECKPOINT_BYTES =>
            {
                NodeRpcResponse::RecursiveCheckpoint {
                    found: true,
                    proof_suite_id: anchor.proof_suite_id,
                    from_epoch: anchor.from_epoch,
                    to_epoch: anchor.to_epoch,
                    state_root: anchor.state_root,
                    committee_root: anchor.committee_root,
                    checkpoint_bytes: anchor.checkpoint_bytes,
                }
            }
            _ => NodeRpcResponse::RecursiveCheckpoint {
                found: false,
                proof_suite_id: 0,
                from_epoch: 0,
                to_epoch: 0,
                state_root: Hash32::ZERO,
                committee_root: Hash32::ZERO,
                checkpoint_bytes: Vec::new(),
            },
        }
    }

    /// Handles retired-era shielded revival (`tag 254`) and Year-200 Suite-`0x03` emergency pool
    /// exits (`tag 228`), delegating to `xcr_ledger_executor::pq_pool::execute_pq_pool_rpc_full`
    /// (`[E-05]`, `[E-06]`).
    pub(super) fn rpc_pool_exit_or_revival(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        if self.standby_locked {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: Hash32::ZERO,
                    amount: Amount::ZERO,
                    new_state_root: self.ledger.state_merkle_root(),
                    message: format!(
                        "Mainnet locked in Genesis Standby until {MAINNET_GENESIS_ISO8601}"
                    ),
                },
            );
            return Ok(Flow::Continue);
        }
        let now_unix = current_unix_secs().max(self.consensus_clock.current_mtp_unix);
        let (resp, _) = self.execute_unified_contract_rpc(&req, now_unix)?;
        let _ = self.send_rpc_reply_budgeted(src, &resp);
        Ok(Flow::Continue)
    }

    pub(super) fn rpc_shutdown_daemon(
        &mut self,
        src: SocketAddr,
        admin_verified: bool,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::ShutdownDaemon = req else {
            unreachable!("dispatched by message type")
        };
        {
            if !self.endpoint.admin_received_on_loopback(src) || !admin_verified {
                let _ = self.send_rpc_reply_budgeted(
                    src,
                    &NodeRpcResponse::Error(
                        "shutdown RPC requires loopback and valid admin.cookie".to_owned(),
                    ),
                );
                return Ok(Flow::Continue);
            }
            let _ = self.ledger.flush_pending_group_commit()?;
            self.ledger.flush_wal()?;
            if self.stealth_disk_dirty {
                self.stealth_disk_dirty = false;
                sync_stealth_files(&self.cfg.data_dir);
            }
            self.seal_snapshot_writer.finish();
            self.epoch_state_writer.finish(EpochStateSnapshot::capture(
                self.active_epoch,
                self.active_epoch_seed,
                &self.endurance_pool,
                self.unsettled_fee_bits,
                &self.committee,
                &self.validator_bundles,
            ));
            let _ = self.send_rpc_reply_budgeted(src, &NodeRpcResponse::AckShutdown);
            Ok(Flow::Stop)
        }
    }

    /// A contract request from a client. A query is answered from the ledger as it stands. An
    /// operation is never run here: it is held for the committee's next seal, which gives it
    /// its place in the one order every node runs (`contract_ops`).
    pub(super) fn rpc_contract_request(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        if !is_contract_request(&req) {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::Error("this node does not handle that request".to_owned()),
            );
            return Ok(Flow::Continue);
        }
        if is_contract_query(&req) {
            let query_unix = current_unix_secs().max(self.consensus_clock.current_mtp_unix);
            let (resp, _) = self.execute_unified_contract_rpc(&req, query_unix)?;
            let _ = self.send_rpc_reply_budgeted(src, &resp);
            return Ok(Flow::Continue);
        }
        if self.standby_locked {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: Hash32::ZERO,
                    amount: Amount::ZERO,
                    new_state_root: self.ledger.state_merkle_root(),
                    message: format!(
                        "Mainnet locked in Genesis Standby until {MAINNET_GENESIS_ISO8601}"
                    )
                    .to_owned(),
                },
            );
            return Ok(Flow::Continue);
        }
        self.submit_contract_op(src, &req)
    }
}

/// Whether `bind` is a loopback interface address (`127.0.0.0/8`, `::1`, or IPv4-mapped loopback).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn admin_bind_is_loopback(bind: SocketAddr) -> bool {
    match bind.ip() {
        std::net::IpAddr::V4(ip) => ip.is_loopback(),
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_bind_accepts_only_a_loopback_interface() {
        for bind in [
            "127.0.0.1:9400",
            "127.255.255.255:1",
            "[::1]:9400",
            "[::ffff:127.0.0.1]:9",
        ] {
            assert!(
                admin_bind_is_loopback(bind.parse().unwrap()),
                "{bind} is a loopback bind"
            );
        }
        for bind in [
            "0.0.0.0:9400",
            "[::]:9400",
            "10.0.0.1:9400",
            "203.0.113.5:9400",
            "[2001:db8::1]:9400",
        ] {
            assert!(
                !admin_bind_is_loopback(bind.parse().unwrap()),
                "{bind} does not prove the datagram arrived on loopback"
            );
        }
    }

    #[test]
    fn wildcard_bind_denies_loopback_privilege_and_enforces_rpc_rate_and_bandwidth_caps() {
        let wildcard_ep = DatagramEndpoint::bind(
            "0.0.0.0:0".parse().unwrap(),
            0x7270_0101,
            Duration::from_millis(2),
        )
        .expect("bind wildcard endpoint");
        let loopback_ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7270_0102,
            Duration::from_millis(2),
        )
        .expect("bind loopback endpoint");

        let lo_src: SocketAddr = "127.0.0.1:55555".parse().unwrap();
        let ext_src: SocketAddr = "203.0.113.9:55555".parse().unwrap();

        // C-5: A wildcard bind MUST NEVER treat a loopback source IP as strict loopback.
        assert!(!wildcard_ep.admin_received_on_loopback(lo_src));
        assert!(!wildcard_ep.admin_received_on_loopback(ext_src));
        assert!(loopback_ep.admin_received_on_loopback(lo_src));
        assert!(!loopback_ep.admin_received_on_loopback(ext_src));

        // C-5: Request-rate and response-bandwidth limits apply when `strict_loopback == false`
        // (even for a `127.0.0.1` source on a wildcard bind!), preventing verified-cookie
        // amplification floods.
        let now = Instant::now();
        let mut limiter = RpcRateLimiter::default();
        let strict_wildcard = wildcard_ep.admin_received_on_loopback(lo_src);
        assert!(!strict_wildcard);
        for _ in 0..RPC_IP_REQ_BURST {
            assert!(limiter.allow_request(lo_src, now, strict_wildcard));
        }
        assert!(
            !limiter.allow_request(lo_src, now, strict_wildcard),
            "request past RPC_IP_REQ_BURST must be rejected on wildcard bind"
        );

        assert!(limiter.allow_response_bytes(
            lo_src,
            RPC_IP_BYTES_BURST as usize,
            now,
            strict_wildcard
        ));
        assert!(
            !limiter.allow_response_bytes(lo_src, 1, now, strict_wildcard),
            "response bandwidth past RPC_IP_BYTES_BURST must be dropped on wildcard bind"
        );

        // Strict loopback (loopback socket + loopback source) remains exempt for local operators.
        let strict_lo = loopback_ep.admin_received_on_loopback(lo_src);
        assert!(strict_lo);
        assert!(limiter.allow_request(lo_src, now, strict_lo));
        assert!(limiter.allow_response_bytes(lo_src, 1_000_000, now, strict_lo));
    }
}
