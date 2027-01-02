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

//! Client RPC: routing a request to its handler, and the status, peers, Account and shutdown handlers.

use super::*;

/// Encodes a [`NodeRpcResponse`] without panicking on wire-length overflows (`C-17`), falling
/// back to a bounded [`NodeRpcResponse::error_clamped`] error payload if the response exceeded
/// its wire limit.
pub(super) fn encode_rpc_response_safe(response: &NodeRpcResponse) -> Vec<u8> {
    match response.try_encode() {
        Ok(bytes) => bytes,
        Err(_) => NodeRpcResponse::error_clamped("response exceeded wire size limit")
            .try_encode()
            .unwrap_or_default(),
    }
}

pub(super) fn send_rpc_reply_limited(
    endpoint: &mut DatagramEndpoint,
    limiter: &mut RpcRateLimiter,
    peer: SocketAddr,
    response: &NodeRpcResponse,
) -> io::Result<u64> {
    let payload = encode_rpc_response_safe(response);
    if payload.is_empty() {
        return Ok(0);
    }
    let strict_loopback = endpoint.admin_received_on_loopback(peer);
    if !limiter.allow_response_bytes(peer, payload.len(), Instant::now(), strict_loopback) {
        return Ok(0);
    }
    endpoint.send_1rtt_raw(peer, ChannelTag::ClientRpcResponse, &payload)
}

/// Additional RPC rate-limit token cost charged on expensive synchronous non-loopback requests
/// (`NODE-M6`, `RB3-CRIT-04`, `RB3-HIGH-03`, `RB3-HIGH-04`: Merkle proof assembly, disk scans,
/// recursive checkpoint queries, OMR registration/digests, contract dry-runs).
pub(super) fn extra_rpc_request_cost(req: &NodeRpcRequest) -> u64 {
    match req {
        // Lane 1 DoS guard (`P3-HIGH-02`): `BestPriceSwap` multi-tier StableSwap routing and
        // arbitrary `SubmitConsensusTx` atomic bundles carry high CPU cost on untrusted inputs.
        NodeRpcRequest::BestPriceSwap { .. } | NodeRpcRequest::SubmitConsensusTx { .. } => 24,
        NodeRpcRequest::GetRecursiveCheckpoint { .. }
        | NodeRpcRequest::FetchOmrDigest { .. }
        | NodeRpcRequest::FetchOmrDigestChunk { .. }
        | NodeRpcRequest::PqPoolTransact { .. }
        | NodeRpcRequest::SubmitEraMigrationRevival { .. }
        | NodeRpcRequest::SubmitEmergencyPoolExit { .. } => 16,
        NodeRpcRequest::SubmitOmrHint { .. }
        | NodeRpcRequest::SubmitOmrHintChunk { .. }
        | NodeRpcRequest::SubmitBulletproofFastPay { .. } => 8,
        NodeRpcRequest::GetLightAccountProof { .. }
        | NodeRpcRequest::InspectQuery { .. }
        | NodeRpcRequest::GetStateCommitment
        | NodeRpcRequest::AnnounceStealthOutput { .. }
        | NodeRpcRequest::AnnounceStealthOutputV2 { .. }
        | NodeRpcRequest::AnnounceStealthOutputV3 { .. }
        | NodeRpcRequest::GetStealthOutputs
        | NodeRpcRequest::GetStealthOutputsSince { .. }
        | NodeRpcRequest::GetStealthHeadersSince { .. }
        | NodeRpcRequest::GetStealthAnnouncementsBySeq { .. }
        | NodeRpcRequest::GetStealthOutputsV2
        | NodeRpcRequest::GetStealthOutputsAfter { .. }
        | NodeRpcRequest::GetStealthOutputsV3
        | NodeRpcRequest::GetStealthOutputsV3After { .. }
        | NodeRpcRequest::GetPoolsAndPrices
        | NodeRpcRequest::GetOrderBook { .. }
        | NodeRpcRequest::GetPoolWitnesses { .. } => 9,
        other if is_contract_request(other) && !is_contract_query(other) => 9,
        _ => 0,
    }
}

impl NodeState {
    pub(super) fn send_rpc_reply_budgeted(
        &mut self,
        peer: SocketAddr,
        response: &NodeRpcResponse,
    ) -> io::Result<u64> {
        self.peers.send_rpc_reply_budgeted(peer, response)
    }
    /// Runs a contract request against the ledger at `now_unix` and returns the answer and
    /// whether anything changed. For an operation, `now_unix` is the time of the seal that
    /// lists it.
    pub(super) fn execute_unified_contract_rpc(
        &mut self,
        req: &NodeRpcRequest,
        now_unix: u64,
    ) -> io::Result<(NodeRpcResponse, bool)> {
        let rules_now = xcr_state_transition::sealed_execution_rules(
            self.config.rules.rules_at(self.consensus.active_epoch),
        );
        let (resp, mutated, new_anns) = run_contract_request(
            &self.settlement.executor,
            Some(&mut self.settlement.commit_reveal_pool),
            req,
            &mut self.durability.ledger,
            &mut self.durability.stealth_announcements,
            Some(&self.config.cfg.data_dir),
            &mut self.settlement.unsettled_fee_bits,
            self.consensus.active_epoch,
            &rules_now,
            self.settlement.sealed_stealth.as_mut(),
            now_unix,
        )?;
        if mutated
            && let NodeRpcRequest::ClaimStealthUtxo {
                one_time_address, ..
            }
            | NodeRpcRequest::ClaimStealthUtxoV3 {
                one_time_address, ..
            } = req
            && !self
                .durability
                .ledger
                .stealth_utxos
                .contains_key(one_time_address)
        {
            self.durability
                .stealth_announcements
                .remove(one_time_address);
            self.durability
                .stealth_extra_candidates
                .remove(one_time_address);
            self.durability.stealth_memos.remove(one_time_address);
            self.durability
                .stealth_v3_meta
                .retain(|(addr, _), _| addr != one_time_address);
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
            self.durability
                .stealth_log
                .remove_spent_sidecar_indices(one_time_address);
        }
        for (addr, (eph, vt, kem_ct)) in new_anns {
            broadcast_reliable(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                &mut self.peers.gossip_outbox,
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
            // C-5 / NODE-H1: Strictly require a loopback-bound socket (either the primary loopback
            // socket or the dedicated loopback-only `admin_endpoint`) AND loopback source for
            // loopback privilege, and enforce per-IP + per-subnet RPC request-rate limits on every
            // non-strict-loopback caller (even after return-routability cookie verification).
            let now = Instant::now();
            self.peers.note_admin_client_if_active(src, now);
            let strict_loopback = self.admin_received_on_loopback(src);
            if !self
                .peers
                .rpc_rate_limiter
                .allow_request(src, now, strict_loopback)
            {
                return Ok(Flow::Continue);
            }
            let Some(outer_req) = NodeRpcRequest::decode(&frame.payload) else {
                let _ = self.send_rpc_reply_budgeted(
                    src,
                    &NodeRpcResponse::error_clamped("malformed RPC request"),
                );
                return Ok(Flow::Continue);
            };
            let (admin_verified, cookie_verified, req) = match outer_req {
                NodeRpcRequest::WithAdminToken { token, inner } => (
                    // The token is compared only when this socket is bound to a loopback
                    // address and the packet came from loopback. A source in 127.0.0.0/8 on
                    // a wildcard bind is NOT proof of loopback arrival (`C-5`, `NODE-H1`, `14 H-01`).
                    strict_loopback
                        && xcr_crypto::ct_eq_slice(
                            &token,
                            &self.peers.admin_cookie_guard.token_bytes(),
                        ),
                    false,
                    *inner,
                ),
                NodeRpcRequest::WithCookie { cookie, inner } => {
                    let ok = self.peers.verify_rpc_cookie(src, &cookie);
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
                let cookie = self.peers.rpc_cookie_for(src);
                let _ =
                    self.send_rpc_reply_budgeted(src, &NodeRpcResponse::RetryWithCookie { cookie });
                return Ok(Flow::Continue);
            }
            // NODE-M6: Charge weighted token cost on expensive synchronous RPCs for non-loopback
            // callers so heavy scans/proofs/dry-runs stay bounded at ~6 req/s per IP.
            let extra_cost = extra_rpc_request_cost(&req);
            if extra_cost > 0
                && !self.peers.rpc_rate_limiter.allow_request_with_cost(
                    src,
                    extra_cost,
                    now,
                    strict_loopback,
                )
            {
                return Ok(Flow::Continue);
            }
            match req {
                NodeRpcRequest::GetStatus => {
                    let resp = NodeRpcResponse::Status {
                        epoch: self.consensus.active_epoch,
                        circulating_supply: self.durability.ledger.circulating_supply,
                        total_burned: self.durability.ledger.total_burned,
                        finalized_tx_count: self.total_finalized_tx_count(),
                        state_root: self.durability.ledger.state_merkle_root(),
                        validator_address: self.identity.local_address,
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                req @ NodeRpcRequest::GetNetworkTelemetry => {
                    return self.rpc_get_network_telemetry(src, req);
                }
                NodeRpcRequest::GetPeers { limit } => return self.rpc_get_peers(src, limit),
                req @ (NodeRpcRequest::RegisterAccount { .. }
                | NodeRpcRequest::SponsoredRegisterAccount { .. }) => {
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
                    let resp = build_light_account_proof(&self.durability.ledger, &address);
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
                                new_state_root: self.durability.ledger.state_merkle_root(),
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
                            .updater
                            .swarm_updater
                            .ingest_release_document(&text, self.consensus.active_epoch.0)
                        {
                            Ok(added) => {
                                if added {
                                    broadcast_reliable(
                                        &mut self.peers.endpoint,
                                        &mut self.peers.sessions,
                                        &mut self.peers.gossip_outbox,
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
                                new_state_root: self.durability.ledger.state_merkle_root(),
                                message,
                            },
                        );
                        return Ok(Flow::Continue);
                    }
                    let resp = match self
                        .updater
                        .swarm_updater
                        .ingest_rpc_seed_chunk(&wire, self.consensus.active_epoch.0)
                    {
                        Ok((newly_announced, completed, msg)) => {
                            if (newly_announced || completed)
                                && let Some(manifest_text) =
                                    self.updater.swarm_updater.latest_manifest_text()
                            {
                                broadcast_reliable(
                                    &mut self.peers.endpoint,
                                    &mut self.peers.sessions,
                                    &mut self.peers.gossip_outbox,
                                    None,
                                    &P2pMessage::AnnounceNodeRelease { manifest_text },
                                );
                            }
                            NodeRpcResponse::ContractReceipt {
                                accepted: true,
                                contract_id: Hash32::ZERO,
                                amount: Amount::ZERO,
                                new_state_root: self.durability.ledger.state_merkle_root(),
                                message: msg,
                            }
                        }
                        Err(why) => NodeRpcResponse::ContractReceipt {
                            accepted: false,
                            contract_id: Hash32::ZERO,
                            amount: Amount::ZERO,
                            new_state_root: self.durability.ledger.state_merkle_root(),
                            message: why,
                        },
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetNodeUpdateStatus => {
                    let peer_hellos: Vec<(u16, u16, u64)> = self
                        .peers
                        .sessions
                        .values()
                        .filter_map(|p| p.hello)
                        .collect();
                    let status = self.updater.swarm_updater.status_snapshot(
                        self.consensus.active_epoch,
                        &self.config.rules,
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
                        &self.durability.ledger,
                        &positions,
                        era,
                    ) {
                        Ok(r) => r,
                        Err(e) => {
                            NodeRpcResponse::error_clamped(&format!("pool witness error: {e}"))
                        }
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetFinalizedLegacyByOwner {
                    owner,
                    cursor,
                    limit,
                } => {
                    let resp = crate::inheritance::query_finalized_legacy_by_owner(
                        &self.durability.ledger,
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
                req @ NodeRpcRequest::SubmitOmrHintChunk { .. } => {
                    return self.rpc_submit_omr_hint_chunk(src, req);
                }
                req @ NodeRpcRequest::FetchOmrDigestChunk { .. } => {
                    return self.rpc_fetch_omr_digest_chunk(src, req);
                }
                NodeRpcRequest::GetRecursiveCheckpoint {
                    from_epoch,
                    to_epoch,
                } => {
                    let resp = self.build_recursive_checkpoint_response_for(
                        src.ip(),
                        strict_loopback,
                        from_epoch,
                        to_epoch,
                    );
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                // [C-C06]: Retired-era shielded revivals (`tag 254`) and Year-200 Suite-0x03
                // emergency pool exits (`tag 228`) MUST flow through `rpc_contract_request` ->
                // `submit_contract_op` (gossip + BFT seal ordering, zero local state-root fork!).
                req @ (NodeRpcRequest::SubmitEraMigrationRevival { .. }
                | NodeRpcRequest::SubmitEmergencyPoolExit { .. }) => {
                    return self.rpc_contract_request(src, req);
                }
                req @ NodeRpcRequest::GetPqPoolCompactHeaders { .. } => {
                    return self.rpc_get_pq_pool_compact_headers(src, req);
                }
                NodeRpcRequest::InspectQuery { query } => {
                    let resp = crate::handle_inspect_query(
                        &self.durability.ledger,
                        self.consensus.active_epoch,
                        &query,
                    );
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::ListOfflineAllowances { owner } => {
                    let ids = xcr_state_transition::offline_allowance::allowances_of(
                        &self.durability.ledger,
                        &owner,
                    );
                    let resp = xcr_state_transition::offline_allowance::states(
                        &self.durability.ledger,
                        &ids,
                    );
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetOfflineAllowances { allowance_ids } => {
                    let resp = xcr_state_transition::offline_allowance::states(
                        &self.durability.ledger,
                        &allowance_ids,
                    );
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetLimitedKeyStates { session_ids } => {
                    let resp =
                        crate::contracts::limited_key_states(&self.durability.ledger, &session_ids);
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetContractReceipt { op_id } => {
                    self.rpc_contract_receipt(src, op_id);
                }
                NodeRpcRequest::GetCancellableSends { address } => {
                    let resp = crate::cancellable_sends::cancellable_sends_reply(
                        &self.durability.ledger,
                        &address,
                        self.config.rules.rules_at(self.consensus.active_epoch),
                        crate::cancellable_sends::unix_now_secs(),
                    );
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetCopilot { owner } => {
                    let resp = crate::cosigner_cancel::copilot_status_reply(
                        &self.durability.ledger,
                        &owner,
                        self.config.rules.rules_at(self.consensus.active_epoch),
                        crate::cancellable_sends::unix_now_secs(),
                    );
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetWorkCreditRate => {
                    let resp = NodeRpcResponse::WorkCreditRate {
                        epoch: self.consensus.active_epoch,
                        work_per_credit_micros_ema: u64::try_from(
                            self.durability.ledger.work_per_credit_micros_ema,
                        )
                        .unwrap_or(u64::MAX),
                        last_verified_work: u64::try_from(
                            self.durability.ledger.last_epoch_verified_work,
                        )
                        .unwrap_or(u64::MAX),
                        last_distributed_bits: self.durability.ledger.last_epoch_distributed_bits,
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetStateCommitment => {
                    let width = self
                        .config
                        .rules
                        .rules_at(self.consensus.active_epoch)
                        .state_commitment_width;
                    let resp = NodeRpcResponse::StateCommitmentInfo {
                        epoch: self.consensus.active_epoch,
                        commitment_bytes: self.durability.ledger.state_commitment(width).to_bytes(),
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetFeeMarket => {
                    let r = self.config.rules.rules_at(self.consensus.active_epoch);
                    let resp = NodeRpcResponse::FeeMarketInfo {
                        epoch: self.consensus.active_epoch,
                        elastic_active: r.elastic_fee_rooms,
                        fast_pay_min_fee_bits: self.fast_pay_min_fee_bits(),
                        contract_min_fee_bits: self.contract_min_fee_bits(),
                        pool_min_fee_bits: self.pool_room_min_fee_bits(),
                    };
                    let _ = self.send_rpc_reply_budgeted(src, &resp);
                }
                NodeRpcRequest::GetTransportLocators { node } => {
                    let resp = NodeRpcResponse::TransportLocators {
                        records: self.peers.alt_transports.get_locators_bytes(node),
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
                            pending_outbox: self.peers.alt_transports.pending_outbox_count(),
                            delivered_count: self.peers.alt_transports.delivered_bridge_count(),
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
                        .peers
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
                        self.peers.alt_transports.bridge_status(nullifier);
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
                        &NodeRpcResponse::error_clamped(
                            "nested WithCookie or WithAdminToken is not allowed",
                        ),
                    );
                }
                req @ NodeRpcRequest::SubmitHolderSignal { .. } => {
                    return self.rpc_submit_holder_signal(src, req);
                }
                NodeRpcRequest::SubmitConsensusTx { tx_bytes } => {
                    return self.submit_consensus_tx_op(src, tx_bytes);
                }
                // Everything else is a contract request (`AcceptSwapOffer`, `CancelSwapOffer`,
                // `ReplaceEscapeKey`, `GetHolderTally`, vaults, DEX, handles, etc.).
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
                .consensus
                .committee
                .as_ref()
                .map(|c| c.members().len())
                .unwrap_or(0)
                .max(self.consensus.share_dag.shares().len())
                .max(1) as u32;
            let resp = NodeRpcResponse::NetworkTelemetry {
                epoch: self.consensus.active_epoch,
                circulating_supply: self.durability.ledger.circulating_supply,
                total_burned: self.durability.ledger.total_burned,
                finalized_tx_count: self.total_finalized_tx_count(),
                state_root: self.durability.ledger.state_merkle_root(),
                validator_address: self.identity.local_address,
                connected_peers: peers_heard_within(&self.peers.sessions, PEER_ONLINE_WINDOW),
                active_miners,
                peers_seen_24h: self.peers.peers_seen.len() as u32,
            };
            let _ = self.send_rpc_reply_budgeted(src, &resp);
        }
        Ok(Flow::Continue)
    }

    /// Total finalized transactions reflected in canonical ledger state: fast-path payments in
    /// `finalized_txs` plus nullifier-tracked contract/vault/shielded transactions in
    /// `spent_nullifiers` (`DA-P3-3` keeps the two sets disjoint for standard payments & contracts).
    pub(super) fn total_finalized_tx_count(&self) -> u64 {
        (self.durability.ledger.finalized_txs.len() as u64)
            .saturating_add(self.durability.ledger.spent_nullifiers.len() as u64)
    }

    /// Peers on this network and run (they said `Hello`), most recently heard first: the ones in
    /// session now, then the rest of the routing table, deduplicated by peer identity and
    /// omitting suppressed alternate sockets (`C3`).
    pub(super) fn peers_worth_saving(&self) -> Vec<SocketAddr> {
        let now = Instant::now();
        let mut live: Vec<(Instant, Address, SocketAddr)> = self
            .peers
            .sessions
            .iter()
            .filter(|(a, p)| p.hello.is_some() && !self.is_suppressed_alt_socket(a, now))
            .map(|(a, p)| (p.last_heard, p.address, *a))
            .collect();
        live.sort_by_key(|(heard, _, _)| std::cmp::Reverse(*heard));
        let mut seen_ids: BTreeSet<Address> = BTreeSet::new();
        let mut out: Vec<SocketAddr> = Vec::with_capacity(live.len());
        for (_, peer_id, addr) in live {
            if addr != self.peers.actual_bind && seen_ids.insert(peer_id) && !out.contains(&addr) {
                out.push(addr);
            }
        }
        for p in self.peers.dht.all_peers() {
            let canon = xcr_p2p::canonical_peer_addr(p.socket_addr);
            if canon != self.peers.actual_bind
                && !self.is_suppressed_alt_socket(&canon, now)
                && seen_ids.insert(p.address)
                && !out.contains(&canon)
            {
                out.push(canon);
            }
        }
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
        if self.consensus.standby_locked {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::error_clamped(&format!(
                    "Mainnet locked in Genesis Standby until {MAINNET_GENESIS_ISO8601}"
                )),
            );
            return Ok(Flow::Continue);
        }
        let already_held = req
            .try_encode()
            .ok()
            .map(|enc| xcr_p2p::contract_op_id(&enc))
            .is_some_and(|id| self.settlement.contract_ops.is_held_eligible(&id));
        if !already_held
            && !self.admin_received_on_loopback(src)
            && !account_registration_allowed(src.ip(), Instant::now())
        {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::error_clamped(
                    "too many Pocket registrations from this IP; try again in a minute",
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
                .durability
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

    /// Registers a validated RNS-BFV OMR [`xcr_crypto::omr::DetectionKey`] hint (`tag 251` ->
    /// `OmrHintAck`, `C-C10`, `RB3-HIGH-04`).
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
        let strict_loopback = self.admin_received_on_loopback(src);
        let resp = self.handle_submit_omr_hint_from(
            src.ip(),
            Instant::now(),
            strict_loopback,
            hint_id,
            clue_key_bytes,
            from_epoch,
            max_matches,
            fee,
        );
        let _ = self.send_rpc_reply_budgeted(src, &resp);
        Ok(Flow::Continue)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_submit_omr_hint_from(
        &mut self,
        src_ip: std::net::IpAddr,
        now: Instant,
        strict_loopback: bool,
        hint_id: Hash32,
        clue_key_bytes: Vec<u8>,
        from_epoch: u64,
        max_matches: u16,
        fee: Amount,
    ) -> NodeRpcResponse {
        let min_fee_bits = self.pool_room_min_fee_bits().max(1);
        self.settlement.register_omr_hint_from(
            src_ip,
            now,
            strict_loopback,
            hint_id,
            clue_key_bytes,
            from_epoch,
            max_matches,
            fee,
            min_fee_bits,
            self.consensus.active_epoch,
        )
    }

    #[cfg(test)]
    pub(super) fn handle_submit_omr_hint(
        &mut self,
        hint_id: Hash32,
        clue_key_bytes: Vec<u8>,
        from_epoch: u64,
        max_matches: u16,
        fee: Amount,
    ) -> NodeRpcResponse {
        self.handle_submit_omr_hint_from(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            Instant::now(),
            true,
            hint_id,
            clue_key_bytes,
            from_epoch,
            max_matches,
            fee,
        )
    }

    /// Dispatches a genuine RNS-BFV compressed [`xcr_crypto::omr::OmrDigest`] (`b"XOMR"`) job onto
    /// the bounded off-loop [`super::settlement_coordinator::BackgroundOmrWorker`] (`tag 252` ->
    /// `OmrDigestResponse`, `C-C10`, `RB3-HIGH-04`), enforcing per-IP and global rate limits
    /// without ever stalling the main consensus event loop.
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
        let strict_loopback = self.admin_received_on_loopback(src);
        if !self
            .settlement
            .allow_omr_fetch(src.ip(), Instant::now(), strict_loopback)
        {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::error_clamped("OMR digest fetch rate limit exceeded"),
            );
            return Ok(Flow::Continue);
        }
        if let Some(immediate_resp) = self.settlement.enqueue_omr_digest_job(
            src,
            &self.durability.ledger,
            self.consensus.active_epoch,
            hint_id,
            from_epoch,
            to_epoch,
        ) {
            let _ = self.send_rpc_reply_budgeted(src, &immediate_resp);
        }
        Ok(Flow::Continue)
    }

    /// Reassembles a chunked production `XOMRK2` compressed RNS-BFV `DetectionKey` (`tag 223` ->
    /// `OmrHintChunkAck` `tag 159`, `CR-12`).
    pub(super) fn rpc_submit_omr_hint_chunk(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::SubmitOmrHintChunk {
            hint_id,
            total_bytes,
            chunk_index,
            total_chunks,
            k_max,
            params_profile,
            chunk_data,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        let strict_loopback = self.admin_received_on_loopback(src);
        if let Some(immediate_resp) = self.settlement.register_omr_hint_chunk_from(
            src,
            Instant::now(),
            strict_loopback,
            hint_id,
            total_bytes,
            chunk_index,
            total_chunks,
            k_max,
            params_profile,
            chunk_data,
            self.consensus.active_epoch,
        ) {
            let _ = self.send_rpc_reply_budgeted(src, &immediate_resp);
        }
        Ok(Flow::Continue)
    }

    /// Serves one `<= 524_288`-byte chunk of a production RNS-BFV `OmrDigest` (`tag 224` ->
    /// `OmrDigestChunk` `tag 160`, `CR-12`), compiling off-loop via `BackgroundOmrWorker` on
    /// cache miss and serving cached slices in `O(1)`.
    pub(super) fn rpc_fetch_omr_digest_chunk(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::FetchOmrDigestChunk {
            epoch,
            hint_id,
            chunk_index,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        let strict_loopback = self.admin_received_on_loopback(src);
        if !self
            .settlement
            .omr_chunked_digests
            .contains_key(&(epoch, hint_id))
            && !self
                .settlement
                .allow_omr_fetch(src.ip(), now, strict_loopback)
        {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::OmrDigestChunk {
                    epoch,
                    hint_id,
                    total_bytes: 0,
                    chunk_index: 0,
                    total_chunks: 0,
                    payload_bytes: 0,
                    chunk_data: Vec::new(),
                },
            );
            return Ok(Flow::Continue);
        }
        if let Some(immediate_resp) = self.settlement.fetch_or_enqueue_omr_digest_chunk(
            src,
            &self.durability.ledger,
            self.consensus.active_epoch,
            epoch,
            hint_id,
            chunk_index,
            now,
        ) {
            let _ = self.send_rpc_reply_budgeted(src, &immediate_resp);
        }
        Ok(Flow::Continue)
    }

    #[cfg(test)]
    pub(super) fn handle_fetch_omr_digest(
        &mut self,
        hint_id: Hash32,
        from_epoch: u64,
        to_epoch: u64,
    ) -> NodeRpcResponse {
        self.settlement.compute_omr_digest(
            &self.durability.ledger,
            self.consensus.active_epoch,
            hint_id,
            from_epoch,
            to_epoch,
        )
    }

    /// Serves an already-persisted/cached verified Suite-`0x04` recursive checkpoint from
    /// `seal_chain` (`XCRRCA01`, `tag 253` -> `RecursiveCheckpoint`, `Item 9`, `RB3-CRIT-04`),
    /// returning `found: false` immediately on miss (while optionally scheduling at most one
    /// rate-limited background worker job) so remote callers NEVER block the main event loop!
    pub(super) fn build_recursive_checkpoint_response_for(
        &mut self,
        src_ip: std::net::IpAddr,
        strict_loopback: bool,
        from_epoch: u64,
        to_epoch: Option<u64>,
    ) -> NodeRpcResponse {
        let found = self.durability.lookup_recursive_checkpoint_nonblocking(
            src_ip,
            from_epoch,
            to_epoch,
            self.consensus.active_epoch,
            Instant::now(),
            strict_loopback,
        );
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
            Some(anchor) => {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "checkpoint",
                    &format!(
                        "persisted Suite-0x04 anchor ({}..={}) is {} B, exceeding RPC wire cap {} B",
                        anchor.from_epoch,
                        anchor.to_epoch,
                        anchor.checkpoint_bytes.len(),
                        xcr_p2p::rpc::MAX_RECURSIVE_CHECKPOINT_BYTES,
                    ),
                );
                NodeRpcResponse::RecursiveCheckpoint {
                    found: false,
                    proof_suite_id: 0,
                    from_epoch: 0,
                    to_epoch: 0,
                    state_root: Hash32::ZERO,
                    committee_root: Hash32::ZERO,
                    checkpoint_bytes: Vec::new(),
                }
            }
            None => NodeRpcResponse::RecursiveCheckpoint {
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

    #[cfg(test)]
    pub(super) fn build_recursive_checkpoint_response(
        &mut self,
        from_epoch: u64,
        to_epoch: Option<u64>,
    ) -> NodeRpcResponse {
        self.build_recursive_checkpoint_response_for(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            true,
            from_epoch,
            to_epoch,
        )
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
            if !self.admin_received_on_loopback(src) || !admin_verified {
                let _ = self.send_rpc_reply_budgeted(
                    src,
                    &NodeRpcResponse::error_clamped(
                        "shutdown RPC requires loopback and valid admin.cookie",
                    ),
                );
                return Ok(Flow::Continue);
            }
            let _ = self.durability.ledger.flush_pending_group_commit()?;
            self.durability.ledger.flush_wal()?;
            if self.durability.stealth_disk_dirty {
                sync_stealth_files(&self.config.cfg.data_dir)?;
                self.durability.stealth_disk_dirty = false;
            }
            self.durability.seal_snapshot_writer.finish();
            self.durability
                .epoch_state_writer
                .finish(EpochStateSnapshot::capture(
                    self.consensus.active_epoch,
                    self.consensus.active_epoch_seed,
                    &self.consensus.endurance_pool,
                    self.settlement.unsettled_fee_bits,
                    &self.consensus.committee,
                    &self.consensus.validator_bundles,
                ));
            let _ = self.send_rpc_reply_budgeted(src, &NodeRpcResponse::AckShutdown);
            Ok(Flow::Stop)
        }
    }

    /// Validates and admits a constitutional Holder Consent signal (`tag 219`), submitting it into
    /// the epoch's sealed contract-op queue and gossiping [`P2pMessage::GossipHolderSignal`]
    /// (`tag 91`) across the mesh.
    pub(super) fn rpc_submit_holder_signal(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::SubmitHolderSignal { ref signal_bytes } = req else {
            unreachable!("dispatched by message type")
        };
        if self.consensus.standby_locked {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: Hash32::ZERO,
                    amount: Amount::ZERO,
                    new_state_root: self.durability.ledger.state_merkle_root(),
                    message: format!(
                        "Mainnet locked in Genesis Standby until {MAINNET_GENESIS_ISO8601}"
                    ),
                },
            );
            return Ok(Flow::Continue);
        }
        if xcr_consensus::holder_consent::decode_holder_signal_op(signal_bytes).is_none() {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: Hash32::ZERO,
                    amount: Amount::ZERO,
                    new_state_root: self.durability.ledger.state_merkle_root(),
                    message: "rejected: malformed constitutional holder consent signal".to_owned(),
                },
            );
            return Ok(Flow::Continue);
        }
        let signal_bytes = signal_bytes.clone();
        let encoded_opt = req.try_encode().ok();
        let flow = self.submit_contract_op(src, &req)?;
        if let Some(encoded) = encoded_opt {
            let op_id = xcr_p2p::rpc::contract_op_id(&encoded);
            if self.settlement.contract_ops.contains_held(&op_id) {
                broadcast_reliable(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    &mut self.peers.gossip_outbox,
                    None,
                    &P2pMessage::GossipHolderSignal { signal_bytes },
                );
            }
        }
        Ok(flow)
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
                &NodeRpcResponse::error_clamped("this node does not handle that request"),
            );
            return Ok(Flow::Continue);
        }
        if is_contract_query(&req) {
            let query_unix =
                current_unix_secs().max(self.consensus.consensus_clock.current_mtp_unix);
            let (resp, _) = self.execute_unified_contract_rpc(&req, query_unix)?;
            let _ = self.send_rpc_reply_budgeted(src, &resp);
            return Ok(Flow::Continue);
        }
        if self.consensus.standby_locked {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::ContractReceipt {
                    accepted: false,
                    contract_id: Hash32::ZERO,
                    amount: Amount::ZERO,
                    new_state_root: self.durability.ledger.state_merkle_root(),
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
