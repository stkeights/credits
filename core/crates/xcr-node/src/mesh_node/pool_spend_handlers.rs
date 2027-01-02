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

//! The node's side of private payments (`docs/CONSENSUS_PONC.md` §4.3.1): a wallet's pool
//! spend, the committee's votes and certificates, and the lists seals carry. The rules are in
//! `pool_spends.rs`.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Validator pool-spend vote admission and write-before-send persistence
//!   delegate to `xcr_state_transition::tx_driver::admit_and_persist_pool_spend_vote`; this module
//!   retains STARK verifier-pool orchestration, RPC/P2P ingress, and vote collection I/O.

use super::*;

use xcr_epoch_kernel::seal::Verdict as SealVerdict;
use xcr_p2p::{MAX_REQUESTED_POOL_SPENDS, SealPoolSpendList};
use xcr_stark_circuits::pool_tx::note_bytes;

/// A pool spend this node is collecting votes for.
pub(super) struct PendingPoolSpend {
    pub(super) spend_id: Hash32,
    pub(super) digest: Hash32,
    pub(super) epoch: EpochId,
    pub(super) client: Option<SocketAddr>,
    pub(super) votes: Vec<(BatchVote, u64)>,
    pub(super) signed_weight: u64,
    pub(super) started_at: Instant,
}

/// Most pool spends one node collects votes for at once.
const MAX_PENDING_POOL_SPENDS: usize = 4_096;

fn pool_receipt(
    ledger: &PersistentLedger,
    id: Hash32,
    accepted: bool,
    msg: &str,
) -> NodeRpcResponse {
    NodeRpcResponse::ContractReceipt {
        accepted,
        contract_id: id,
        amount: Amount::ZERO,
        new_state_root: ledger.state_merkle_root(),
        message: if accepted {
            msg.to_owned()
        } else {
            format!("rejected: {msg}")
        },
    }
}

/// Bounded background STARK proof verifier queue (`NODE-09`) so unauthenticated `PqPoolTransact`
/// or `PoolSpendVoteRequest` floods can never stall the single-threaded consensus loop.
pub(super) const MAX_PENDING_POOL_VERIFY_JOBS: usize = 32;
const MAX_POOL_VERIFY_PER_IP: usize = 4;
const BAD_POOL_PROOF_QUARANTINE: Duration = Duration::from_secs(60);

pub(super) struct PoolStarkJob {
    pub(super) chain: ChainDomain,
    pub(super) spend: PoolSpend,
}

pub(super) struct PoolStarkVerifierPool {
    pub(super) job_tx: mpsc::SyncSender<PoolStarkJob>,
    pub(super) done_rx: mpsc::Receiver<(Hash32, bool)>,
}

impl PoolStarkVerifierPool {
    pub(super) fn new() -> Self {
        let workers = if cfg!(debug_assertions) {
            1
        } else {
            thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(1)
                .clamp(1, 4)
        };
        let (job_tx, job_rx) = mpsc::sync_channel::<PoolStarkJob>(MAX_PENDING_POOL_VERIFY_JOBS);
        let (done_tx, done_rx) = mpsc::channel::<(Hash32, bool)>();
        let shared_rx = Arc::new(Mutex::new(job_rx));
        for _ in 0..workers {
            let rx = Arc::clone(&shared_rx);
            let tx_out = done_tx.clone();
            thread::spawn(move || {
                loop {
                    let job = {
                        let guard = lock_or_recover(&rx);
                        let Ok(j) = guard.recv() else {
                            break;
                        };
                        j
                    };
                    let ok = job.spend.tx.verify_proof(&job.chain).is_ok();
                    if tx_out.send((job.spend.id, ok)).is_err() {
                        break;
                    }
                }
            });
        }
        Self { job_tx, done_rx }
    }
}

pub(super) struct PendingPoolVerify {
    pub(super) spend: PoolSpend,
    pub(super) frozen_candidate: bool,
    pub(super) rpc_clients: Vec<SocketAddr>,
    pub(super) p2p_waiters: Vec<(SocketAddr, u64)>,
    pub(super) source_ips: Vec<std::net::IpAddr>,
}

impl NodeState {
    /// Whether pool spends go through the committee's vote in the active epoch.
    pub(super) fn fast_pool_spends(&self) -> bool {
        self.config
            .rules
            .rules_at(self.consensus.active_epoch)
            .fast_pool_spends
    }

    fn pool_min_fee(&self) -> u128 {
        self.pool_room_min_fee_bits()
    }

    /// Whether `tx_bytes` is a pool spend this node confirms by committee vote, rather than run
    /// as a contract operation.
    pub(super) fn takes_fast_pool_spend(&self, tx_bytes: &[u8]) -> bool {
        self.fast_pool_spends()
            && xcr_stark_circuits::pool_tx::PoolTx::from_bytes(tx_bytes)
                .is_some_and(|tx| is_fast_spend(&tx))
    }

    fn is_pool_source_quarantined(&mut self, src: SocketAddr) -> bool {
        if self.peers.endpoint.admin_received_on_loopback(src) {
            return false;
        }
        let key = rate_limit_ip_key(src.ip());
        self.settlement
            .pool_bad_proof_sources
            .retain(|_, since| since.elapsed() < BAD_POOL_PROOF_QUARANTINE);
        self.settlement.pool_bad_proof_sources.contains_key(&key)
    }

    fn count_inflight_pool_jobs_for_source(&self, src: SocketAddr) -> usize {
        if self.peers.endpoint.admin_received_on_loopback(src) {
            return 0;
        }
        let key = rate_limit_ip_key(src.ip());
        self.settlement
            .in_flight_pool_spends
            .values()
            .filter(|p| p.source_ips.contains(&key))
            .count()
    }

    fn finish_verified_rpc_pool_spend(
        &mut self,
        src: SocketAddr,
        spend: &PoolSpend,
    ) -> io::Result<()> {
        if self.settlement.pending_pool_votes.len() >= MAX_PENDING_POOL_SPENDS {
            let answer = pool_receipt(
                &self.durability.ledger,
                spend.id,
                false,
                "this node is busy: send again shortly",
            );
            let _ = self.send_rpc_reply_budgeted(src, &answer);
            return Ok(());
        }
        self.settlement.next_vote_req_id = self.settlement.next_vote_req_id.wrapping_add(1);
        let request_id = POOL_REQUEST_BIT | (self.settlement.next_vote_req_id & !POOL_REQUEST_BIT);
        self.settlement.pending_pool_votes.insert(
            request_id,
            PendingPoolSpend {
                spend_id: spend.id,
                digest: pool_spend_vote_digest(&self.config.chain, &spend.id),
                epoch: self.consensus.active_epoch,
                client: Some(src),
                votes: Vec::new(),
                signed_weight: 0,
                started_at: Instant::now(),
            },
        );
        self.broadcast_to_committee(
            None,
            &P2pMessage::PoolSpendVoteRequest {
                request_id,
                tx_bytes: spend.bytes.clone(),
            },
        );
        let _ = self.vote_pool_spend(None, request_id, spend)?;
        Ok(())
    }

    /// Drains completed background STARK proof verifications (`NODE-09`).
    pub(super) fn drain_verified_pool_spends(&mut self) -> io::Result<()> {
        while let Ok((spend_id, proof_ok)) = self.settlement.stark_pool.done_rx.try_recv() {
            let Some(pending) = self.settlement.in_flight_pool_spends.remove(&spend_id) else {
                continue;
            };
            if !proof_ok {
                let now = Instant::now();
                let local_lo_only = self.peers.endpoint.is_local_loopback_only();
                self.settlement
                    .pool_bad_proof_sources
                    .retain(|_, since| since.elapsed() < BAD_POOL_PROOF_QUARANTINE);
                for ip in pending.source_ips {
                    if !local_lo_only || !ip.is_loopback() {
                        let key = rate_limit_ip_key(ip);
                        if !self.settlement.pool_bad_proof_sources.contains_key(&key)
                            && self.settlement.pool_bad_proof_sources.len() >= 4_096
                            && let Some(oldest) = self
                                .settlement
                                .pool_bad_proof_sources
                                .iter()
                                .min_by_key(|(_, since)| **since)
                                .map(|(k, _)| *k)
                        {
                            self.settlement.pool_bad_proof_sources.remove(&oldest);
                        }
                        self.settlement.pool_bad_proof_sources.insert(key, now);
                    }
                }
                for client in pending.rpc_clients {
                    let answer = pool_receipt(
                        &self.durability.ledger,
                        spend_id,
                        false,
                        "invalid spend proof",
                    );
                    let _ = self.send_rpc_reply_budgeted(client, &answer);
                }
                continue;
            }
            let spend = pending.spend;
            let state_ok = if pending.frozen_candidate {
                Ok(())
            } else {
                pool_spends::promote_pool_spend_cold_accounts(&mut self.durability.ledger, &spend)?;
                check_spend(
                    &self.config.chain,
                    &spend,
                    &self.durability.ledger,
                    self.pool_min_fee(),
                    &self.durability.ledger.pq_pool_fast.anchors,
                    false,
                )
            };
            if let Err(why) = state_ok {
                for client in pending.rpc_clients {
                    let answer = pool_receipt(&self.durability.ledger, spend.id, false, why);
                    let _ = self.send_rpc_reply_budgeted(client, &answer);
                }
                continue;
            }
            let held_ok = self.settlement.pool_book.held.contains_key(&spend.id)
                || self
                    .settlement
                    .pool_book
                    .hold(spend.clone(), self.consensus.active_epoch);
            if !held_ok {
                for client in pending.rpc_clients {
                    let answer = pool_receipt(
                        &self.durability.ledger,
                        spend.id,
                        false,
                        "this node is busy: send again shortly",
                    );
                    let _ = self.send_rpc_reply_budgeted(client, &answer);
                }
                continue;
            }
            if !pending.p2p_waiters.is_empty() {
                let exclude = pending.p2p_waiters.first().map(|(peer, _)| *peer);
                self.broadcast_to_committee(
                    exclude,
                    &P2pMessage::PoolSpendVoteRequest {
                        request_id: 0,
                        tx_bytes: spend.bytes.clone(),
                    },
                );
            }
            for client in pending.rpc_clients {
                self.finish_verified_rpc_pool_spend(client, &spend)?;
            }
            for (peer, req_id) in pending.p2p_waiters {
                self.maybe_issue_relay_ack(
                    peer,
                    xcr_ponc::RelayTrafficKind::PoolSpend,
                    3,
                    &spend.id,
                );
                if req_id != 0 {
                    let _ = self.vote_pool_spend(Some(peer), req_id, &spend)?;
                }
            }
        }
        Ok(())
    }

    /// A wallet's pool spend: checks bounds cheaply on the main loop (`O(1)`), offloads heavy
    /// STARK verification to `PoolStarkVerifierPool` (`NODE-09`), and asks the committee to vote.
    pub(super) fn rpc_pool_spend(&mut self, src: SocketAddr, tx_bytes: &[u8]) -> io::Result<Flow> {
        let reply = |node: &mut Self, id: Hash32, ok: bool, msg: &str| {
            let answer = pool_receipt(&node.durability.ledger, id, ok, msg);
            let _ = node.send_rpc_reply_budgeted(src, &answer);
        };
        if self.is_pool_source_quarantined(src) {
            reply(
                self,
                Hash32::ZERO,
                false,
                "source temporarily quarantined after invalid spend proof",
            );
            return Ok(Flow::Continue);
        }
        if self.consensus.standby_locked || self.consensus.committee.is_none() {
            reply(
                self,
                Hash32::ZERO,
                false,
                "no committee yet: try again shortly",
            );
            return Ok(Flow::Continue);
        }
        let Some(spend) = PoolSpend::decode(&self.config.chain, tx_bytes) else {
            reply(self, Hash32::ZERO, false, "malformed pool spend");
            return Ok(Flow::Continue);
        };
        // Lane 1 guard (`P3-CRIT-03`): avoid crossing the one-time 4,096 hot-note sliding-window
        // boundary in a multi-record `UpsertPqPool` batch until Protocol v2 patches `undo.rs`.
        // Applied strictly at client RPC submission; certified seals always execute untouched.
        let hot_notes = self.durability.ledger.pq_pool_notes.len();
        if hot_notes < xcr_state::MAX_HOT_POOL_NOTE_CIPHERTEXTS {
            let held_notes: usize = self
                .settlement
                .pool_book
                .held
                .values()
                .map(|(s, _)| s.tx.outputs.len())
                .sum();
            let incoming_notes = spend.tx.outputs.len();
            if held_notes > 0
                && hot_notes
                    .saturating_add(held_notes)
                    .saturating_add(incoming_notes)
                    > xcr_state::MAX_HOT_POOL_NOTE_CIPHERTEXTS
            {
                reply(
                    self,
                    spend.id,
                    false,
                    "shielded pool window boundary busy: retry next epoch",
                );
                return Ok(Flow::Continue);
            }
        }
        if self.durability.ledger.spent_nullifiers.contains(&spend.id) {
            reply(self, spend.id, true, "pool spend already settled");
            return Ok(Flow::Continue);
        }
        if self.settlement.pool_book.certs.contains_key(&spend.id) {
            reply(
                self,
                spend.id,
                true,
                "pool spend final (certified by the committee)",
            );
            return Ok(Flow::Continue);
        }
        if self.settlement.pool_book.conflicts_with_final(&spend) {
            reply(
                self,
                spend.id,
                false,
                "double spend: another spend of this note is already final",
            );
            return Ok(Flow::Continue);
        }
        pool_spends::promote_pool_spend_cold_accounts(&mut self.durability.ledger, &spend)?;
        if let Err(why) = check_spend(
            &self.config.chain,
            &spend,
            &self.durability.ledger,
            self.pool_min_fee(),
            &self.durability.ledger.pq_pool_fast.anchors,
            false,
        ) {
            reply(self, spend.id, false, why);
            return Ok(Flow::Continue);
        }
        if self.settlement.pool_book.held.contains_key(&spend.id) {
            self.finish_verified_rpc_pool_spend(src, &spend)?;
            return Ok(Flow::Continue);
        }
        if let Some(inflight) = self.settlement.in_flight_pool_spends.get_mut(&spend.id) {
            if inflight.rpc_clients.len() < 8 && !inflight.rpc_clients.contains(&src) {
                inflight.rpc_clients.push(src);
            }
            return Ok(Flow::Continue);
        }
        if self.settlement.in_flight_pool_spends.len() >= MAX_PENDING_POOL_VERIFY_JOBS
            || self.count_inflight_pool_jobs_for_source(src) >= MAX_POOL_VERIFY_PER_IP
        {
            reply(
                self,
                spend.id,
                false,
                "this node is busy: send again shortly",
            );
            return Ok(Flow::Continue);
        }
        let spend_id = spend.id;
        match self.settlement.stark_pool.job_tx.try_send(PoolStarkJob {
            chain: self.config.chain,
            spend: spend.clone(),
        }) {
            Ok(()) => {
                self.settlement.in_flight_pool_spends.insert(
                    spend_id,
                    PendingPoolVerify {
                        spend,
                        frozen_candidate: false,
                        rpc_clients: vec![src],
                        p2p_waiters: Vec::new(),
                        source_ips: vec![rate_limit_ip_key(src.ip())],
                    },
                );
            }
            Err(_) => {
                reply(
                    self,
                    spend_id,
                    false,
                    "this node is busy: send again shortly",
                );
            }
        }
        Ok(Flow::Continue)
    }

    /// This member's vote for `spend`, if it may give one: served in `O(1)` from the per-epoch
    /// signed-vote cache on duplicates (`DA-C3 F-03`, zero STARK re-verify / zero `fsync` / zero
    /// ML-DSA-65 re-sign), otherwise recorded on disk, signed for the active epoch's committee,
    /// cached, and sent to `reply_to` (under response-byte budget) or counted here.
    pub(super) fn vote_pool_spend(
        &mut self,
        reply_to: Option<SocketAddr>,
        request_id: u64,
        spend: &PoolSpend,
    ) -> io::Result<Flow> {
        let epoch = self.consensus.active_epoch;
        let Some(committee) = self
            .consensus
            .committee
            .as_ref()
            .filter(|c| c.epoch == epoch)
        else {
            return Ok(Flow::Continue);
        };
        if committee.get_member(&self.identity.local_address).is_none() {
            return Ok(Flow::Continue);
        }
        // [DA-C3 F-03]: Fast `O(1)` reply from this validator's cached signed vote for
        // `(epoch, spend.id)` — ZERO `fsync`, ZERO ML-DSA-65 re-signing!
        if let Some((digest, proof, signature)) = self
            .settlement
            .pool_book
            .cached_signed_vote(epoch, &spend.id)
            .cloned()
        {
            match reply_to {
                Some(peer) => {
                    let reply = P2pMessage::QuorumVoteReply {
                        request_id,
                        tx_id: digest,
                        validator: self.identity.local_address,
                        epoch,
                        proof,
                        vote_signature: signature,
                    };
                    if self.peers.p2p_request_budget.allow_response_bytes(
                        peer,
                        reply.encoded_size_hint(),
                        false,
                        Instant::now(),
                    ) {
                        let _ = send_encrypted(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            peer,
                            &reply,
                        );
                    }
                }
                None => self.record_pool_vote(
                    request_id,
                    digest,
                    BatchVote {
                        validator: self.identity.local_address,
                        proof,
                        signature,
                    },
                    epoch,
                ),
            }
            return Ok(Flow::Continue);
        }
        pool_spends::promote_pool_spend_cold_accounts(&mut self.durability.ledger, spend)?;
        let min_fee_bits = self.pool_min_fee();
        let max_committee_members = self.config.rules.rules_at(epoch).max_committee_members;
        let ctx = PoolSpendAdmissionCtx {
            chain: &self.config.chain,
            state: &self.durability.ledger,
            min_fee_bits,
            active_epoch: epoch,
            max_committee_members,
        };
        let chain = self.config.chain;
        let validator_kp = self.identity.identity.validator_keypair_mut();
        // The vote binds this member's seal vote: `XCRPSV01` is on disk and `fsync`ed BEFORE signing.
        let persisted =
            match self
                .settlement
                .pool_book
                .admit_and_persist_vote(&ctx, spend, |digest| {
                    let batch = VoteBatch::new(vec![*digest])?;
                    let signature = batch.sign(validator_kp, &chain, epoch);
                    let proof = batch.proof(0)?;
                    Some((proof, signature))
                }) {
                Ok(v) => v,
                Err(PoolSpendVoteError::Sink(e)) => {
                    crate::logging::log_event(
                        crate::logging::LogLevel::Error,
                        "pool",
                        &format!("not voting: the vote could not be saved ({e})"),
                    );
                    return Ok(Flow::Continue);
                }
                Err(_) => return Ok(Flow::Continue),
            };
        let digest = persisted.vote_digest();
        let Some((proof, signature)) = persisted.into_signed_vote() else {
            return Ok(Flow::Continue);
        };
        self.settlement.pool_book.cache_signed_vote(
            epoch,
            spend.id,
            (digest, proof.clone(), signature.clone()),
        );
        match reply_to {
            Some(peer) => {
                let reply = P2pMessage::QuorumVoteReply {
                    request_id,
                    tx_id: digest,
                    validator: self.identity.local_address,
                    epoch,
                    proof,
                    vote_signature: signature,
                };
                if self.peers.p2p_request_budget.allow_response_bytes(
                    peer,
                    reply.encoded_size_hint(),
                    false,
                    Instant::now(),
                ) {
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        peer,
                        &reply,
                    );
                }
            }
            None => self.record_pool_vote(
                request_id,
                digest,
                BatchVote {
                    validator: self.identity.local_address,
                    proof,
                    signature,
                },
                epoch,
            ),
        }
        Ok(Flow::Continue)
    }

    /// Counts one member's vote for a pool spend this node collects; at a quorum the spend is
    /// certified, sent to every node and the wallet is told it is final.
    pub(super) fn record_pool_vote(
        &mut self,
        request_id: u64,
        digest: Hash32,
        vote: BatchVote,
        epoch: EpochId,
    ) {
        let (Some(committee), Some(pending)) = (
            self.consensus.committee.as_ref(),
            self.settlement.pending_pool_votes.get_mut(&request_id),
        ) else {
            return;
        };
        if committee.epoch != epoch || pending.epoch != epoch || pending.digest != digest {
            return;
        }
        if pending
            .votes
            .iter()
            .any(|(v, _)| v.validator == vote.validator)
        {
            return;
        }
        let Some(weight) = vote.verify(
            &self.config.chain,
            committee,
            &digest,
            Some(&mut self.settlement.vote_cache),
        ) else {
            return;
        };
        pending.votes.push((vote, weight));
        pending.signed_weight = pending.signed_weight.saturating_add(weight);
        if pending.signed_weight < committee.quorum_threshold() {
            return;
        }
        let threshold = committee.quorum_threshold();
        let Some(done) = self.settlement.pending_pool_votes.remove(&request_id) else {
            return;
        };
        let rtt_ms = (done.started_at.elapsed().as_millis() as u64).max(1);
        self.consensus.relay_book.record_confirm_ms(rtt_ms);
        let certificate = QuorumCertificate::minimal(epoch, done.votes, threshold);
        self.settlement
            .pool_book
            .certify(done.spend_id, certificate.clone());
        broadcast_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            None,
            &P2pMessage::PoolSpendCommit {
                tx_id: done.spend_id,
                certificate,
            },
        );
        if let Some(client) = done.client {
            let answer = pool_receipt(
                &self.durability.ledger,
                done.spend_id,
                true,
                "private payment final: certified by the committee; it settles at the next seal",
            );
            let _ = self.send_rpc_reply_budgeted(client, &answer);
        }
    }

    /// A peer asks this member to vote for a pool spend, or passes one on.
    pub(super) fn on_pool_spend_vote_request(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::PoolSpendVoteRequest {
            request_id,
            tx_bytes,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        // [DA-C3 F-03]: Enforce per-peer request budget BEFORE decoding or STARK/vote work.
        if self.consensus.standby_locked
            || !self.fast_pool_spends()
            || self.is_pool_source_quarantined(src)
            || !self.peers.p2p_request_budget.allow_request(src, now)
        {
            return Ok(Flow::Continue);
        }
        let Some(spend) = PoolSpend::decode(&self.config.chain, &tx_bytes) else {
            return Ok(Flow::Continue);
        };
        // [DA-C3 F-03]: If we already signed & cached a vote for `(active_epoch, spend.id)`, reply
        // directly in `O(1)` (respecting `allow_response_bytes`) with ZERO STARK re-verify, ZERO
        // `fsync`, and ZERO ML-DSA-65 re-sign!
        let epoch = self.consensus.active_epoch;
        if let Some((digest, proof, signature)) = self
            .settlement
            .pool_book
            .cached_signed_vote(epoch, &spend.id)
            .cloned()
        {
            if request_id != 0 {
                let reply = P2pMessage::QuorumVoteReply {
                    request_id,
                    tx_id: digest,
                    validator: self.identity.local_address,
                    epoch,
                    proof,
                    vote_signature: signature,
                };
                if self.peers.p2p_request_budget.allow_response_bytes(
                    src,
                    reply.encoded_size_hint(),
                    false,
                    now,
                ) {
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        src,
                        &reply,
                    );
                }
            }
            return Ok(Flow::Continue);
        }
        if !self.settlement.pool_book.held.contains_key(&spend.id) {
            if let Some(inflight) = self.settlement.in_flight_pool_spends.get_mut(&spend.id) {
                if inflight.p2p_waiters.len() < 16
                    && !inflight.p2p_waiters.contains(&(src, request_id))
                {
                    inflight.p2p_waiters.push((src, request_id));
                }
                let src_key = rate_limit_ip_key(src.ip());
                if !inflight.source_ips.contains(&src_key) {
                    inflight.source_ips.push(src_key);
                }
                return Ok(Flow::Continue);
            }
            let frozen_candidate = spend.nullifiers.iter().any(|nf| {
                self.durability
                    .ledger
                    .pq_pool_fast
                    .frozen_candidates(nf)
                    .is_some_and(|(_, c)| c.contains(&spend.id))
            });
            // Cheap `O(1)` pre-check BEFORE queuing STARK verification (`NODE-09`):
            if !frozen_candidate {
                pool_spends::promote_pool_spend_cold_accounts(&mut self.durability.ledger, &spend)?;
                if check_spend(
                    &self.config.chain,
                    &spend,
                    &self.durability.ledger,
                    self.pool_min_fee(),
                    &self.durability.ledger.pq_pool_fast.anchors,
                    false,
                )
                .is_err()
                {
                    return Ok(Flow::Continue);
                }
            }
            if self.settlement.in_flight_pool_spends.len() >= MAX_PENDING_POOL_VERIFY_JOBS
                || self.count_inflight_pool_jobs_for_source(src) >= MAX_POOL_VERIFY_PER_IP
            {
                return Ok(Flow::Continue);
            }
            let spend_id = spend.id;
            if self
                .settlement
                .stark_pool
                .job_tx
                .try_send(PoolStarkJob {
                    chain: self.config.chain,
                    spend: spend.clone(),
                })
                .is_ok()
            {
                self.settlement.in_flight_pool_spends.insert(
                    spend_id,
                    PendingPoolVerify {
                        spend,
                        frozen_candidate,
                        rpc_clients: Vec::new(),
                        p2p_waiters: vec![(src, request_id)],
                        source_ips: vec![rate_limit_ip_key(src.ip())],
                    },
                );
            }
            return Ok(Flow::Continue);
        }
        if request_id != 0 {
            return self.vote_pool_spend(Some(src), request_id, &spend);
        }
        Ok(Flow::Continue)
    }

    /// A pool spend's certificate from a peer: kept once it verifies against the committee of
    /// its epoch, and passed on.
    pub(super) fn on_pool_spend_commit(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::PoolSpendCommit { tx_id, certificate } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked
            || self.settlement.pool_book.certs.contains_key(&tx_id)
            || !self.peers.p2p_request_budget.allow_request(src, now)
        {
            return Ok(Flow::Continue);
        }
        let digest = pool_spend_vote_digest(&self.config.chain, &tx_id);
        let verified = resolve_committee_from_state(
            &self.consensus,
            &self.durability.seal_chain,
            certificate.epoch,
        )
        .is_some_and(|c| {
            certificate.verify(
                &self.config.chain,
                c.as_ref(),
                &digest,
                Some(&mut self.settlement.vote_cache),
            )
        });
        if !verified {
            self.record_peer_misbehavior(src, 2);
            return Ok(Flow::Continue);
        }
        if !self
            .settlement
            .pool_book
            .certify(tx_id, certificate.clone())
        {
            return Ok(Flow::Continue);
        }
        self.maybe_issue_relay_ack(src, xcr_ponc::RelayTrafficKind::PoolSpend, 4, &tx_id);
        broadcast_encrypted(
            &mut self.peers.endpoint,
            &mut self.peers.sessions,
            Some(src),
            &P2pMessage::PoolSpendCommit { tx_id, certificate },
        );
        if !self.settlement.pool_book.held.contains_key(&tx_id) {
            let _ = send_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                src,
                &P2pMessage::RequestPoolSpends { ids: vec![tx_id] },
            );
        }
        Ok(Flow::Continue)
    }

    /// Collects all pool-spend list digests referenced by active seal bodies (or deferred
    /// proposals) so FIFO eviction never drops a list required by a live seal (`DA-C3 F-04`).
    pub(super) fn active_seal_pool_list_digests(&self) -> BTreeSet<Hash32> {
        self.consensus
            .seal
            .round
            .as_ref()
            .map_or_else(BTreeSet::new, |state| state.active_pool_list_digests())
    }

    /// A seal's pool-spend list (`DA-C3 F-04`): rate-limited, restricted to active committee
    /// members or digests explicitly referenced by active seal bodies, and stored using FIFO
    /// eviction that protects all digests referenced by active `state.bodies`.
    pub(super) fn on_seal_pool_spends(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::SealPoolSpends { spends, releases } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked || !self.fast_pool_spends() {
            return Ok(Flow::Continue);
        }
        let list = SealPoolSpendList { spends, releases };
        if !list.is_well_formed() || list.is_empty() {
            return Ok(Flow::Continue);
        }
        let digest = list.digest();
        // Check deduplication BEFORE deducting from either request bucket.
        if self.settlement.pool_book.lists.contains_key(&digest) {
            return Ok(Flow::Continue);
        }
        let protected = self.active_seal_pool_list_digests();
        let referenced_by_seal = protected.contains(&digest);
        let from_committee = self
            .consensus
            .committee
            .as_ref()
            .filter(|c| c.epoch == self.consensus.active_epoch)
            .is_some_and(|c| {
                self.peers
                    .sessions
                    .get(&src)
                    .is_some_and(|p| self.session_matches_committee(&src, &p.address, c))
            });
        if !from_committee && !referenced_by_seal {
            return Ok(Flow::Continue);
        }
        let allowed = if referenced_by_seal || from_committee {
            self.peers.p2p_request_budget.allow_consensus_request(src, now)
        } else {
            self.peers.p2p_request_budget.allow_gossip_request(src, now)
        };
        if !allowed {
            return Ok(Flow::Continue);
        }
        if self
            .settlement
            .pool_book
            .keep_list_protecting(list.clone(), &protected)
        {
            let missing = self.settlement.pool_book.missing(&list);
            self.request_pool_spends(&missing, Some(src));
        }
        Ok(Flow::Continue)
    }

    /// Answers a request for a seal's pool-spend list.
    pub(super) fn on_request_seal_pool_spends(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestSealPoolSpends { digest } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        let is_seal_ref = self.active_seal_pool_list_digests().contains(&digest);
        let allowed = if is_seal_ref {
            self.peers.p2p_request_budget.allow_consensus_request(src, now)
        } else {
            self.peers.p2p_request_budget.allow_gossip_request(src, now)
        };
        if !allowed {
            return Ok(Flow::Continue);
        }
        if let Some(list) = self.settlement.pool_book.lists.get(&digest) {
            let reply = P2pMessage::SealPoolSpends {
                spends: list.spends.clone(),
                releases: list.releases.clone(),
            };
            if self.peers.p2p_request_budget.allow_response_bytes(
                src,
                reply.encoded_size_hint(),
                is_seal_ref,
                now,
            ) {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    src,
                    &reply,
                );
            }
        }
        Ok(Flow::Continue)
    }

    /// Answers a request for pool spends this node holds, with their certificates.
    pub(super) fn on_request_pool_spends(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestPoolSpends { ids } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if !self.peers.p2p_request_budget.allow_request(src, now) {
            return Ok(Flow::Continue);
        }
        for id in ids.into_iter().take(MAX_REQUESTED_POOL_SPENDS) {
            if let Some((spend, _)) = self.settlement.pool_book.held.get(&id) {
                let message = P2pMessage::PoolSpendVoteRequest {
                    request_id: 0,
                    tx_bytes: spend.bytes.clone(),
                };
                if !self.peers.p2p_request_budget.allow_response_bytes(
                    src,
                    message.encoded_size_hint(),
                    false,
                    now,
                ) {
                    break;
                }
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    src,
                    &message,
                );
            }
            if let Some(certificate) = self.settlement.pool_book.certs.get(&id) {
                let message = P2pMessage::PoolSpendCommit {
                    tx_id: id,
                    certificate: certificate.clone(),
                };
                if !self.peers.p2p_request_budget.allow_response_bytes(
                    src,
                    message.encoded_size_hint(),
                    false,
                    now,
                ) {
                    break;
                }
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    src,
                    &message,
                );
            }
        }
        Ok(Flow::Continue)
    }

    /// Asks `from` (or every peer) for pool spends this node lacks.
    pub(super) fn request_pool_spends(&mut self, ids: &[Hash32], from: Option<SocketAddr>) {
        for chunk in ids.chunks(MAX_REQUESTED_POOL_SPENDS) {
            let message = P2pMessage::RequestPoolSpends {
                ids: chunk.to_vec(),
            };
            match from {
                Some(peer) => {
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        peer,
                        &message,
                    );
                }
                None => broadcast_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    None,
                    &message,
                ),
            }
        }
    }

    /// Asks for the pool-spend list a seal's reserves name.
    pub(super) fn request_seal_pool_list(&mut self, digest: Hash32, from: Option<SocketAddr>) {
        let message = P2pMessage::RequestSealPoolSpends { digest };
        match from {
            Some(peer) => {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    peer,
                    &message,
                );
            }
            None => broadcast_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                None,
                &message,
            ),
        }
    }

    /// The pool-spend list a seal's reserves name, if this node holds it: `Some(empty)` for a
    /// seal with none.
    pub(super) fn seal_pool_list(&self, reserves: &SealReserves) -> Option<SealPoolSpendList> {
        match &reserves.pool {
            None => Some(SealPoolSpendList::default()),
            Some(named) => self.settlement.pool_book.lists.get(&named.digest).cloned(),
        }
    }

    /// What a member makes of a proposed seal's pool spends (`docs/CONSENSUS_PONC.md` §4.3.1).
    /// `None` when it may vote for the seal as far as they go; otherwise the verdict.
    pub(super) fn judge_seal_pool_spends(
        &mut self,
        reserves: &SealReserves,
        from: Option<SocketAddr>,
    ) -> Option<SealVerdict> {
        let epoch = self.consensus.active_epoch;
        let enabled = self.config.rules.rules_at(epoch).fast_pool_spends;
        let list = reserves
            .pool
            .and_then(|named| self.settlement.pool_book.lists.get(&named.digest));
        // `NODE-02`: Do NOT call `pool_book.begin_seal(epoch)` here before `judge_seal` and
        // canonical `SealReserves` succeed; `begin_seal` runs only once the proposal is proven valid!
        match xcr_state_transition::pool_spends::judge_seal_pool_spends(
            enabled,
            reserves,
            list,
            self.settlement.pool_book.vote_state.votes_epoch,
            &self.settlement.pool_book.vote_state.my_votes,
            epoch,
            &self.durability.ledger.pq_pool_fast,
            |id| {
                self.settlement
                    .pool_book
                    .held
                    .get(id)
                    .map(|(spend, _)| spend)
            },
            |id| self.settlement.pool_book.certs.get(id),
        ) {
            xcr_state_transition::pool_spends::SealPoolSpendVerdict::Fine => None,
            xcr_state_transition::pool_spends::SealPoolSpendVerdict::MissingList(digest) => {
                self.request_seal_pool_list(digest, from);
                Some(SealVerdict::AwaitingOps)
            }
            xcr_state_transition::pool_spends::SealPoolSpendVerdict::MissingSpends(ids) => {
                self.request_pool_spends(&ids, from);
                Some(SealVerdict::AwaitingOps)
            }
            xcr_state_transition::pool_spends::SealPoolSpendVerdict::Refused(why) => {
                crate::logging::log_event(
                    crate::logging::LogLevel::Error,
                    "pool",
                    &format!("refusing a seal for epoch {}: {why}", epoch.0),
                );
                // Pass on the spends this member voted for, so the next proposer lists them.
                let mine: Vec<Vec<u8>> = self
                    .settlement
                    .pool_book
                    .vote_state
                    .my_votes
                    .keys()
                    .filter_map(|id| self.settlement.pool_book.held.get(id))
                    .map(|(spend, _)| spend.bytes.clone())
                    .collect();
                for tx_bytes in mine {
                    broadcast_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        None,
                        &P2pMessage::PoolSpendVoteRequest {
                            request_id: 0,
                            tx_bytes,
                        },
                    );
                }
                Some(SealVerdict::Invalid)
            }
        }
    }

    /// Applies the pool spends a decided seal lists, before its contract operations.
    pub(super) fn apply_sealed_pool_spends(
        &mut self,
        epoch: EpochId,
        reserves: &SealReserves,
    ) -> io::Result<()> {
        let rules = xcr_state_transition::sealed_execution_rules(self.config.rules.rules_at(epoch));
        if !rules.fast_pool_spends {
            return Ok(());
        }
        // A decided seal is held back until its list and every listed spend are here, so a
        // missing list is never read as an empty one.
        let Some(list) = self.seal_pool_list(reserves) else {
            return Err(io::Error::other(
                "a decided seal's pool-spend list is not here",
            ));
        };
        if list.is_empty() {
            return Ok(());
        }
        let held = &self.settlement.pool_book.held;
        let lookup = |id: &Hash32| held.get(id).map(|(spend, _)| spend.clone());
        let outcomes = apply_seal_pool_spends(
            &self.config.chain,
            epoch,
            &list,
            &lookup,
            &mut self.durability.ledger,
            &mut self.durability.stealth_announcements,
            Some(&self.config.cfg.data_dir),
            &mut self.settlement.unsettled_fee_bits,
            &rules,
        )?;
        let in_open_group = self.durability.ledger.engine().has_open_group();
        for (id, state) in outcomes {
            if in_open_group {
                // [RB3-MED-03]: Defer mutating `pool_book.status` until AFTER `seal_chain.append`
                // and `ledger.commit_group()` succeed!
                self.settlement
                    .pending_seal_sidecars
                    .pool_outcomes
                    .push((id, state, epoch.0));
            } else {
                self.settlement
                    .pool_book
                    .note_status_now(id, state, epoch.0);
            }
        }
        Ok(())
    }

    /// Tidies up once a seal is applied: votes collected for the epoch it closed can no longer
    /// form a certificate, so their wallets are told to send again.
    pub(super) fn tidy_pool_spends(&mut self, sealed: EpochId) {
        self.settlement
            .pool_book
            .after_seal(&self.durability.ledger, sealed);
        let expired: Vec<u64> = self
            .settlement
            .pending_pool_votes
            .iter()
            .filter(|(_, p)| p.epoch <= sealed)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            let Some(pending) = self.settlement.pending_pool_votes.remove(&id) else {
                continue;
            };
            if let Some(client) = pending.client {
                let settled = self
                    .durability
                    .ledger
                    .spent_nullifiers
                    .contains(&pending.spend_id);
                let msg = if settled {
                    "private payment settled by the seal"
                } else {
                    "not certified before the seal: send the same transaction again"
                };
                let answer = pool_receipt(&self.durability.ledger, pending.spend_id, settled, msg);
                let _ = self.send_rpc_reply_budgeted(client, &answer);
            }
        }
    }

    /// Where a pool spend stands, for a wallet.
    pub(super) fn rpc_pool_spend_status(&mut self, src: SocketAddr, tx_id: Hash32) {
        let (mut state, epoch) = self
            .settlement
            .pool_book
            .status
            .get(&tx_id)
            .copied()
            .unwrap_or((xcr_p2p::POOL_SPEND_UNKNOWN, 0));
        if self.durability.ledger.spent_nullifiers.contains(&tx_id) {
            state = xcr_p2p::POOL_SPEND_SETTLED;
        } else if self.settlement.pool_book.certs.contains_key(&tx_id) {
            state = xcr_p2p::POOL_SPEND_FINAL;
        }
        let notes = match state {
            xcr_p2p::POOL_SPEND_FINAL | xcr_p2p::POOL_SPEND_SETTLED => self
                .settlement
                .pool_book
                .held
                .get(&tx_id)
                .map(|(spend, _)| spend.tx.outputs.iter().map(note_bytes).collect())
                .or_else(|| {
                    self.settlement
                        .pool_book
                        .settled_outputs
                        .get(&tx_id)
                        .cloned()
                })
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let answer = NodeRpcResponse::PoolSpendStatus {
            tx_id,
            state,
            epoch,
            notes,
        };
        let _ = self.send_rpc_reply_budgeted(src, &answer);
    }

    /// Compact 35-byte shielded scan headers query (`tag 245` -> `tag 148`), returning up to
    /// [`xcr_p2p::rpc::MAX_COMPACT_HEADERS_PER_REPLY`] (`4,096`) `(view_tag, eph_pk, shard_hint)`
    /// tuples starting at `start_index`, optionally filtered by `shard_hint`.
    pub(super) fn rpc_get_pq_pool_compact_headers(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::GetPqPoolCompactHeaders {
            start_index,
            shard_hint,
            limit,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        let resp = self.build_pq_pool_compact_headers_response(start_index, shard_hint, limit);
        let _ = self.send_rpc_reply_budgeted(src, &resp);
        Ok(Flow::Continue)
    }

    pub(super) fn build_pq_pool_compact_headers_response(
        &self,
        start_index: u64,
        shard_hint: Option<u16>,
        limit: u16,
    ) -> NodeRpcResponse {
        pq_pool_compact_headers_response(
            &self.durability.ledger.pq_pool_notes,
            start_index,
            shard_hint,
            limit,
        )
    }
}

pub(super) fn pq_pool_compact_headers_response(
    pq_pool_notes: &[Vec<u8>],
    start_index: u64,
    shard_hint: Option<u16>,
    limit: u16,
) -> NodeRpcResponse {
    let total_notes = pq_pool_notes.len() as u64;
    let max_page = xcr_p2p::rpc::MAX_COMPACT_HEADERS_PER_REPLY;
    let req_limit = if limit == 0 {
        max_page
    } else {
        usize::from(limit).min(max_page)
    };
    let start = usize::try_from(start_index)
        .unwrap_or(usize::MAX)
        .min(pq_pool_notes.len());
    let end = start.saturating_add(req_limit).min(pq_pool_notes.len());
    let mut headers = Vec::with_capacity(end.saturating_sub(start));
    /// High bit set on `shard_hint` in `PqPoolCompactHeaders` when the note uses an ML-KEM PQ
    /// view tag (`note.pq_view_tag == true`, `[S5-C1]`, coordinated with `xcr-wallet`).
    const PQ_VIEW_TAG_SHARD_FLAG: u16 = 0x8000;
    for raw in &pq_pool_notes[start..end] {
        let Some(note) = xcr_stark_circuits::pool_tx::note_from_bytes(raw) else {
            if shard_hint.is_none() {
                headers.push((0u8, [0u8; 32], 0u16));
            }
            continue;
        };
        let raw_shard =
            u16::from_le_bytes([note.scan_hint[0], note.scan_hint[1]]) & !PQ_VIEW_TAG_SHARD_FLAG;
        if let Some(expected_shard) = shard_hint
            && raw_shard != (expected_shard & !PQ_VIEW_TAG_SHARD_FLAG)
        {
            continue;
        }
        // [S5-C1]: Distinguish V3 PQ-view-tag notes from legacy X25519 notes so wallets never
        // discard 99.61% of V3 PQ notes as mismatched X25519 view tags!
        if note.pq_view_tag {
            headers.push((note.view_tag, [0u8; 32], raw_shard | PQ_VIEW_TAG_SHARD_FLAG));
        } else {
            let eph_pk = note.ephemeral_x25519.unwrap_or([0u8; 32]);
            headers.push((note.view_tag, eph_pk, raw_shard));
        }
    }
    NodeRpcResponse::PqPoolCompactHeaders {
        total_notes,
        start_index,
        headers,
    }
}
