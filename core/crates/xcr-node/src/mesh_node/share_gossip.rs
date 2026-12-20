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

//! Handlers for PoNC compute shares and validator key bundles from peers.

use super::*;

impl NodeState {
    pub(super) fn on_gossip_share(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::GossipShare {
            share,
            author_pubkey,
            reward_pubkey,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                return Ok(Flow::Continue);
            }
            if share.epoch > self.active_epoch {
                // Work for a later epoch: the network may have sealed epochs this node hasn't.
                // Its work can't be checked without that epoch's seed, so it proves nothing:
                // this only asks the peer for the missed seal. A whole-state sync starts only
                // once a peer proves with certified seals that this node is behind.
                if self.wan_sync.peer.is_none() && author_pubkey.to_address() == share.author {
                    self.catch_up_with(src, share.epoch);
                }
                return Ok(Flow::Continue);
            }
            if self.verified_shares_cache.contains_key(&share.id)
                || self.in_flight_ponc_shares.contains(&share.id)
            {
                // Already verified (or queued for verification) in this epoch: skip redundant
                // 2-MiB PoNC VM execution (`[S3-02]`).
                return Ok(Flow::Continue);
            }
            let tx_claim_plausible = match &share.work {
                WorkProof::RecursiveZkState {
                    verified_tx_count, ..
                } => (*verified_tx_count as usize) <= self.ledger.finalized_txs.len().max(1),
                _ => true,
            };
            if !tx_claim_plausible {
                return Ok(Flow::Continue);
            }
            // Fast pre-VM admission check: if the epoch DAG already holds `>= MAX_EPOCH_SEAL_SHARES`
            // shares, reject sub-cutoff CPU shares BEFORE running the 2-MiB PoNC VM (`[S3-02]`).
            if let WorkProof::CpuVm { .. } = &share.work
                && share.epoch == self.active_epoch
                && self.share_dag.cpu_share_count() >= xcr_p2p::MAX_EPOCH_SEAL_SHARES
            {
                let floor_weight = self
                    .share_dag
                    .shares()
                    .iter()
                    .filter(|s| matches!(s.work, WorkProof::CpuVm { .. }))
                    .map(|s| s.verified_weight)
                    .min()
                    .unwrap_or(0);
                if share.verified_weight <= floor_weight {
                    return Ok(Flow::Continue);
                }
            }
            // Offload heavy 2-MiB PoNC VM verification onto `CryptoVerifyPool`'s low-priority
            // `PoncShare` lane on normal nodes (`epoch_interval >= 5s`, `[S3-05]`, `[S3-02]`).
            if matches!(share.work, WorkProof::CpuVm { .. })
                && share.epoch == self.active_epoch
                && self.cfg.epoch_interval >= Duration::from_secs(5)
                && self.share_dag.precheck_share_header(&share).is_ok()
            {
                let share_id = share.id;
                let job = PoncShareVerifyJob {
                    src,
                    epoch: self.active_epoch,
                    epoch_seed: self.active_epoch_seed,
                    min_difficulty_q8: self.share_dag.min_difficulty_q8,
                    weight_base_q8: self.share_dag.weight_base_q8,
                    rules: *self.rules.rules_at(self.active_epoch),
                    share,
                    author_pubkey,
                    reward_pubkey,
                };
                if self.bp_pool.try_send_ponc_share(job) {
                    self.in_flight_ponc_shares.insert(share_id);
                }
                return Ok(Flow::Continue);
            }
            self.admit_peer_share_sync(src, share, author_pubkey, reward_pubkey);
        }
        Ok(Flow::Continue)
    }

    /// Admits a peer share synchronously into `share_dag`, caches it in `verified_shares_cache`,
    /// and relays it if it clears the top-K admission floor (`[S3-02]`).
    pub(super) fn admit_peer_share_sync(
        &mut self,
        src: SocketAddr,
        share: ComputeShare,
        author_pubkey: PublicKey,
        reward_pubkey: PublicKey,
    ) {
        if take_peer_share(
            &self.rules,
            self.active_epoch,
            &mut self.share_dag,
            &mut self.share_meta,
            &share,
            author_pubkey,
            reward_pubkey,
        ) {
            self.record_verified_share(
                self.active_epoch,
                self.active_epoch_seed,
                &share,
                author_pubkey,
                reward_pubkey,
                self.share_dag.min_difficulty_q8,
                self.share_dag.weight_base_q8,
            );
            let is_relay = matches!(share.work, WorkProof::EdgeRelay { .. });
            if is_relay {
                self.relay_book
                    .note_relay_share_key(share.author, author_pubkey);
            } else {
                self.relay_book
                    .note_peer_reward_addr(share.author, reward_pubkey);
            }
            self.relay_book
                .restore_relay_share_meta(&self.share_dag, &mut self.share_meta);
            let passes_floor = if is_relay {
                edge_relay_passes_top_k_gossip_floor(
                    &self.share_dag,
                    &share.author,
                    xcr_p2p::MAX_EPOCH_SEAL_SHARES,
                )
            } else {
                author_passes_top_k_gossip_floor(
                    &self.share_dag,
                    &share.author,
                    xcr_p2p::MAX_EPOCH_SEAL_SHARES,
                )
            };
            if passes_floor {
                self.broadcast_share_gossip(
                    Some(src),
                    &P2pMessage::GossipShare {
                        share,
                        author_pubkey,
                        reward_pubkey,
                    },
                );
            }
        }
    }

    /// Finishes an inbound PoNC share verified off-loop by `CryptoVerifyPool` (`[S3-05]`).
    pub(super) fn on_verified_ponc_share(&mut self, res: VerifiedPoncShareResult) {
        self.in_flight_ponc_shares.remove(&res.share.id);
        if !res.valid
            || res.epoch != self.active_epoch
            || res.epoch_seed != self.active_epoch_seed
            || self.verified_shares_cache.contains_key(&res.share.id)
        {
            return;
        }
        self.admit_peer_share_sync(res.src, res.share, res.author_pubkey, res.reward_pubkey);
    }

    /// Relays a PoNC compute share across all peers on small meshes (`<= 4` sessions), or pushes
    /// immediately to `EAGER_GOSSIP_FANOUT` (`3`) eager peers while marking `sketch_tracker`
    /// dirty so remaining lazy peers reconcile via `64-bit` short-ID sketches (`IFR-20`).
    pub(super) fn broadcast_share_gossip(&mut self, exclude: Option<SocketAddr>, msg: &P2pMessage) {
        self.sketch_tracker.mark_shares_dirty();
        if self.sessions.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT + 1 {
            broadcast_encrypted(&mut self.endpoint, &mut self.sessions, exclude, msg);
        } else {
            let ready_peers: Vec<SocketAddr> = self
                .sessions
                .iter()
                .filter(|(_, p)| p.hello.is_some())
                .map(|(&a, _)| a)
                .collect();
            let (eager_peers, _) = self.sketch_tracker.partition_peers(&ready_peers, exclude);
            for peer_addr in eager_peers {
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer_addr, msg);
            }
        }
    }

    /// Flushes due salted `64-bit` short-ID sketches (`GossipSketch`) for active-epoch PoNC shares
    /// and eligible held contract operations to at most `MAX_SKETCH_PEERS_PER_TICK` (`4`) lazy
    /// peers on the `250 ms` cadence (`IFR-20`, `C-2`), bounding per-tick sketch work to `O(1)`
    /// even with `2,048` established sessions.
    pub(super) fn flush_gossip_sketches(&mut self, now: Instant) {
        const MAX_SKETCH_PEERS_PER_TICK: usize = 4;
        if self.standby_locked
            || self.sessions.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT + 1
            || now.saturating_duration_since(self.last_sketch_flush)
                < xcr_p2p::GOSSIP_SKETCH_INTERVAL
        {
            return;
        }
        self.last_sketch_flush = now;
        let ready_peers: BTreeMap<SocketAddr, Address> = self
            .sessions
            .iter()
            .filter(|(_, p)| p.hello.is_some())
            .map(|(&sock, p)| (sock, p.address))
            .collect();
        self.sketch_peer_sent
            .retain(|sock, _| ready_peers.contains_key(sock));
        if ready_peers.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT {
            return;
        }
        let sorted_socks: Vec<SocketAddr> = ready_peers.keys().copied().collect();
        let (_eager, lazy_socks) = self.sketch_tracker.partition_peers(&sorted_socks, None);
        if lazy_socks.is_empty() {
            return;
        }
        let share_ids: Vec<Hash32> = self
            .share_dag
            .shares()
            .iter()
            .filter(|sh| self.share_meta.contains_key(&sh.author))
            .map(|sh| sh.id)
            .take(xcr_p2p::MAX_GOSSIP_SKETCH_IDS)
            .collect();
        let op_ids: Vec<Hash32> = self
            .contract_ops
            .eligible_ids()
            .into_iter()
            .take(xcr_p2p::MAX_GOSSIP_SKETCH_IDS)
            .collect();
        if share_ids.is_empty() && op_ids.is_empty() {
            return;
        }
        let shares_fp = sketch_ids_fingerprint(self.active_epoch, &share_ids);
        let ops_fp = sketch_ids_fingerprint(self.active_epoch, &op_ids);

        let n_lazy = lazy_socks.len();
        let sample_count = n_lazy.min(MAX_SKETCH_PEERS_PER_TICK);
        let start = self.sketch_peer_cursor % n_lazy;
        self.sketch_peer_cursor = start.wrapping_add(sample_count);

        for offset in 0..sample_count {
            let peer_sock = lazy_socks[(start + offset) % n_lazy];
            let Some(&remote_peer) = ready_peers.get(&peer_sock) else {
                continue;
            };
            let prev = self.sketch_peer_sent.get(&peer_sock).copied();
            let shares_changed = !share_ids.is_empty()
                && prev.is_none_or(|(ep, sc, _, sfp, _)| {
                    ep != self.active_epoch || sc != share_ids.len() || sfp != shares_fp
                });
            let ops_changed = !op_ids.is_empty()
                && prev.is_none_or(|(ep, _, oc, _, ofp)| {
                    ep != self.active_epoch || oc != op_ids.len() || ofp != ops_fp
                });
            if shares_changed {
                let salt_nonce = self.sketch_tracker.alloc_salt_nonce();
                let sketch = xcr_p2p::build_sketch(
                    &self.local_address,
                    &remote_peer,
                    xcr_p2p::GOSSIP_SKETCH_KIND_SHARES,
                    self.active_epoch,
                    salt_nonce,
                    &share_ids,
                );
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer_sock, &sketch);
            }
            if ops_changed {
                let salt_nonce = self.sketch_tracker.alloc_salt_nonce();
                let sketch = xcr_p2p::build_sketch(
                    &self.local_address,
                    &remote_peer,
                    xcr_p2p::GOSSIP_SKETCH_KIND_CONTRACT_OPS,
                    self.active_epoch,
                    salt_nonce,
                    &op_ids,
                );
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer_sock, &sketch);
            }
            self.sketch_peer_sent.insert(
                peer_sock,
                (
                    self.active_epoch,
                    share_ids.len(),
                    op_ids.len(),
                    shares_fp,
                    ops_fp,
                ),
            );
        }
    }

    fn allow_inbound_sketch(&mut self, src: SocketAddr, now: Instant) -> bool {
        const MAX_INBOUND_SKETCHES_PER_SEC: u32 = 8;
        let canon = xcr_p2p::canonical_peer_addr(src);
        self.inbound_sketch_limits
            .retain(|_, (since, _)| now.saturating_duration_since(*since) < Duration::from_secs(1));
        if !self.inbound_sketch_limits.contains_key(&canon)
            && self.inbound_sketch_limits.len() >= MAX_ESTABLISHED_SESSIONS
            && let Some(oldest) = self
                .inbound_sketch_limits
                .iter()
                .min_by_key(|(_, (since, _))| *since)
                .map(|(&k, _)| k)
        {
            self.inbound_sketch_limits.remove(&oldest);
        }
        let entry = self.inbound_sketch_limits.entry(canon).or_insert((now, 0));
        if entry.1 >= MAX_INBOUND_SKETCHES_PER_SEC {
            return false;
        }
        entry.1 += 1;
        true
    }

    /// Handles an incoming `GossipSketch` (`IFR-20`), requesting any missing `64-bit` short IDs
    /// via `RequestSketchMissing`.
    pub(super) fn on_gossip_sketch(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::GossipSketch {
            kind,
            epoch,
            salt_nonce,
            short_ids,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked
            || short_ids.is_empty()
            || short_ids.len() > xcr_p2p::MAX_GOSSIP_SKETCH_IDS
            || !self.allow_inbound_sketch(src, Instant::now())
        {
            return Ok(Flow::Continue);
        }
        let Some(remote_peer) = self.sessions.get(&src).map(|p| p.address) else {
            return Ok(Flow::Continue);
        };
        let local_ids: Vec<Hash32> = match kind {
            xcr_p2p::GOSSIP_SKETCH_KIND_SHARES => {
                if epoch != self.active_epoch {
                    return Ok(Flow::Continue);
                }
                self.share_dag
                    .shares()
                    .iter()
                    .filter(|sh| self.share_meta.contains_key(&sh.author))
                    .map(|sh| sh.id)
                    .collect()
            }
            xcr_p2p::GOSSIP_SKETCH_KIND_CONTRACT_OPS => self.contract_ops.known_ids(),
            _ => return Ok(Flow::Continue),
        };
        let missing_short_ids = xcr_p2p::diff_incoming_sketch(
            &self.local_address,
            &remote_peer,
            kind,
            epoch,
            salt_nonce,
            &short_ids,
            &local_ids,
        );
        if !missing_short_ids.is_empty() {
            let _ = send_encrypted(
                &mut self.endpoint,
                &mut self.sessions,
                src,
                &P2pMessage::RequestSketchMissing {
                    kind,
                    epoch,
                    salt_nonce,
                    missing_short_ids,
                },
            );
        }
        Ok(Flow::Continue)
    }

    /// Handles an incoming `RequestSketchMissing` (`IFR-20`), resolving requested `64-bit` short
    /// IDs and replying only with the matching `GossipShare` or `ContractOp` frames.
    pub(super) fn on_request_sketch_missing(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestSketchMissing {
            kind,
            epoch,
            salt_nonce,
            missing_short_ids,
        } = msg
        else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.standby_locked
            || missing_short_ids.is_empty()
            || missing_short_ids.len() > xcr_p2p::MAX_GOSSIP_SKETCH_IDS
            || !self.p2p_request_budget.allow_request(src, now)
        {
            return Ok(Flow::Continue);
        }
        let Some(remote_peer) = self.sessions.get(&src).map(|p| p.address) else {
            return Ok(Flow::Continue);
        };
        match kind {
            xcr_p2p::GOSSIP_SKETCH_KIND_SHARES => {
                if epoch != self.active_epoch {
                    return Ok(Flow::Continue);
                }
                let local_ids: Vec<Hash32> = self
                    .share_dag
                    .shares()
                    .iter()
                    .filter(|sh| self.share_meta.contains_key(&sh.author))
                    .map(|sh| sh.id)
                    .collect();
                let matched: BTreeSet<Hash32> = xcr_p2p::resolve_requested_short_ids(
                    &self.local_address,
                    &remote_peer,
                    epoch,
                    salt_nonce,
                    &missing_short_ids,
                    &local_ids,
                )
                .into_iter()
                .collect();
                if matched.is_empty() {
                    return Ok(Flow::Continue);
                }
                let replies: Vec<P2pMessage> = self
                    .share_dag
                    .shares()
                    .iter()
                    .filter(|sh| matched.contains(&sh.id))
                    .filter_map(|sh| {
                        self.share_meta
                            .get(&sh.author)
                            .map(|&(author_pubkey, reward_pubkey)| P2pMessage::GossipShare {
                                share: sh.clone(),
                                author_pubkey,
                                reward_pubkey,
                            })
                    })
                    .collect();
                for reply in replies {
                    if !self.p2p_request_budget.allow_response_bytes(
                        src,
                        reply.encoded_size_hint(),
                        false,
                        now,
                    ) {
                        break;
                    }
                    let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
                }
            }
            xcr_p2p::GOSSIP_SKETCH_KIND_CONTRACT_OPS => {
                let local_ids = self.contract_ops.known_ids();
                let matched = xcr_p2p::resolve_requested_short_ids(
                    &self.local_address,
                    &remote_peer,
                    epoch,
                    salt_nonce,
                    &missing_short_ids,
                    &local_ids,
                );
                for id in matched {
                    if let Some(encoded) = self.contract_ops.body(&id) {
                        if !self.p2p_request_budget.allow_response_bytes(
                            src,
                            encoded.len(),
                            false,
                            now,
                        ) {
                            break;
                        }
                        #[allow(deprecated)]
                        let reply = P2pMessage::ContractOp {
                            encoded_rpc: encoded.to_vec(),
                        };
                        let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
                    }
                }
            }
            _ => {}
        }
        Ok(Flow::Continue)
    }

    pub(super) fn on_validator_key_bundle(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::ValidatorKeyBundle { bundle } = msg else {
            unreachable!("dispatched by message type")
        };
        {
            // Answer the first bundle on a session with ours, so both sides have both.
            if self.bundle_sent_to.insert(src) {
                let _ = send_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    src,
                    &P2pMessage::ValidatorKeyBundle {
                        bundle: self.identity.validator_key_bundle().clone(),
                    },
                );
            }
            // A bundle determines its own address; keep it if that validator is known
            // (has a share, sits on a current/recent committee, or is the direct peer), or
            // while there's room. Relay (`broadcast_encrypted`) ONLY for known validators (`M-4`)
            // so unknown random key bundles are never amplified across the mesh.
            let pk = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: bundle.commitment(),
            };
            let addr = pk.to_address();
            let known = self.share_meta.get(&addr).is_some_and(|(v, _)| *v == pk)
                || self
                    .committee
                    .as_ref()
                    .is_some_and(|c| c.get_member(&addr).is_some())
                || self
                    .committee_history
                    .iter()
                    .any(|c| c.get_member(&addr).is_some());
            if !self.validator_bundles.contains_key(&addr)
                && (known || self.validator_bundles.len() < MAX_VALIDATOR_BUNDLES)
            {
                if let Some(c) = &mut self.committee {
                    c.attach_key_bundle(&bundle);
                }
                for h in &mut self.committee_history {
                    h.attach_key_bundle(&bundle);
                }
                self.seal_chain.learn_bundle(&bundle);
                self.bft_dag.attach_key_bundle(&bundle);
                self.validator_bundles.insert(addr, bundle.clone());
                self.retry_pending_relay_bundles();
                if known {
                    broadcast_encrypted(
                        &mut self.endpoint,
                        &mut self.sessions,
                        Some(src),
                        &P2pMessage::ValidatorKeyBundle { bundle },
                    );
                }
            }
        }
        Ok(Flow::Continue)
    }
}

/// Returns `true` when `author`'s cumulative work in `share_dag` makes the top-`cap` cutoff
/// (`MAX_EPOCH_SEAL_SHARES = 512`), or when the DAG holds at most `cap` active authors.
/// Used to drop sub-cutoff PoNC shares at hop 1 so large miner populations (10K–1M+) gossip in
/// `O(log N)` instead of flooding the mesh with shares that cannot enter the seal.
pub(super) fn author_passes_top_k_gossip_floor(
    share_dag: &EpochShareDag,
    author: &Address,
    cap: usize,
) -> bool {
    if cap == 0 {
        return false;
    }
    let author_weight = share_dag.worker_weight(author);
    if author_weight == 0 {
        return false;
    }
    let mut seen = BTreeSet::new();
    let mut weights = Vec::new();
    for sh in share_dag.shares() {
        if seen.insert(sh.author) {
            let w = share_dag.worker_weight(&sh.author);
            if w > 0 {
                weights.push(w);
            }
        }
    }
    if weights.len() <= cap {
        return true;
    }
    weights.sort_unstable_by(|a, b| b.cmp(a));
    author_weight >= weights[cap - 1]
}

/// Top-K gossip admission floor for `WorkProof::EdgeRelay` shares (`H-5`), respecting the
/// `~15%` dedicated `EdgeRelay` slot quota inside the top-`cap` (`MAX_EPOCH_SEAL_SHARES = 512`)
/// epoch seal budget so low-packet-count relay shares stop at hop 1 at scale.
pub(super) fn edge_relay_passes_top_k_gossip_floor(
    share_dag: &EpochShareDag,
    author: &Address,
    cap: usize,
) -> bool {
    if cap == 0 {
        return false;
    }
    let commitments = share_dag.edge_relay_commitments();
    let Some(author_packets) = commitments
        .iter()
        .filter(|(a, _, _)| a == author)
        .map(|(_, pkts, _)| *pkts)
        .max()
        .filter(|&p| p > 0)
    else {
        return false;
    };
    let relay_cap = (cap.saturating_mul(15) / 100).max(1);
    if commitments.len() <= relay_cap {
        return true;
    }
    let mut counts: Vec<u32> = commitments.iter().map(|(_, pkts, _)| *pkts).collect();
    counts.sort_unstable_by(|a, b| b.cmp(a));
    author_packets >= counts[relay_cap - 1]
}

fn sketch_ids_fingerprint(epoch: EpochId, ids: &[Hash32]) -> u64 {
    let mut bytes = Vec::with_capacity(8 + ids.len() * 32);
    bytes.extend_from_slice(&epoch.0.to_le_bytes());
    for id in ids {
        bytes.extend_from_slice(id.as_bytes());
    }
    let h = domain_hash("XCR.GOSSIP.SKETCH_FP.V1", &[&bytes]);
    u64::from_le_bytes(h.0[..8].try_into().unwrap())
}

#[cfg(test)]
mod top_k_gossip_tests {
    use super::*;

    #[test]
    fn top_k_gossip_floor_admits_under_cap_and_drops_sub_cutoff_above_cap() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.dynamic_ponc_difficulty = false;
                r.min_cpu_zero_bits = 1;
                r.ponc_vm = PoncVmConfig {
                    scratchpad_words: 64,
                    rounds: 64,
                };
            })
            .unwrap();
        let seed = Hash32::from_bytes([0x42; 32]);
        let mut dag = new_share_dag(&rules, EpochId(0), seed);
        let r0 = *rules.rules_at(EpochId(0));

        // Mine shares for 5 distinct authors; keep mining for authors 0..3 until their weights
        // are strictly above author 4's weight so we can test cap = 3 deterministically.
        let mut authors = Vec::new();
        for i in 0u8..5 {
            let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x10 + i; 32]);
            let addr = kp.address();
            let mut best = ComputeShare::mine_cpu_share_with_signals(
                EpochId(0),
                &seed,
                addr,
                own_share_reward(&r0, &kp.public_key()),
                Vec::new(),
                0,
                0,
                1,
                &r0.ponc_vm,
            );
            if i < 3 {
                // Mine a stronger share (>= 4 leading zero bits) for the top-3 authors.
                best = ComputeShare::mine_cpu_share_with_signals(
                    EpochId(0),
                    &seed,
                    addr,
                    own_share_reward(&r0, &kp.public_key()),
                    Vec::new(),
                    0,
                    0,
                    4,
                    &r0.ponc_vm,
                );
            }
            dag.upsert_best_cpu_share(best).unwrap();
            authors.push(addr);
        }

        // Below cap (cap = 5): every author passes.
        for addr in &authors {
            assert!(author_passes_top_k_gossip_floor(&dag, addr, 5));
        }

        // With cap = 3: the 3 heaviest authors pass, and any author strictly below the 3rd-best
        // cutoff is dropped at hop 1.
        let mut sorted: Vec<(u64, Address)> = authors
            .iter()
            .map(|&a| (dag.worker_weight(&a), a))
            .collect();
        sorted.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
        let cutoff = sorted[2].0;
        for &(w, addr) in &sorted {
            assert_eq!(
                author_passes_top_k_gossip_floor(&dag, &addr, 3),
                w >= cutoff,
                "author weight {w} vs cutoff {cutoff}"
            );
        }
        assert!(
            sorted.iter().any(|&(w, _)| w < cutoff),
            "at least one low-work author should sit strictly below the top-3 cutoff"
        );
    }

    #[test]
    fn edge_relay_gossip_floor_enforces_reserved_quota_inside_top_k_cap() {
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| {
                r.edge_relay_rewards = true;
                r.dynamic_ponc_difficulty = false;
                r.min_cpu_zero_bits = 1;
            })
            .unwrap();
        let seed = Hash32::from_bytes([0x43; 32]);
        let mut dag = new_share_dag(&rules, EpochId(0), seed);
        // With cap = 20, reserved EdgeRelay slots = (20 * 15) / 100 = 3.
        let mut relays = Vec::new();
        for i in 1u8..=5 {
            let addr = Address::from_bytes([0x80 + i; 32]);
            let sh = ComputeShare::new_edge_relay_share(
                EpochId(0),
                addr,
                Vec::new(),
                u32::from(i) * 10,
                Hash32([i; 32]),
            )
            .expect("valid edge relay share");
            dag.upsert_best_edge_relay_share(sh).unwrap();
            relays.push(addr);
        }
        // Top 3 relays (50, 40, 30 packets) pass; lower 2 relays (20, 10 packets) are dropped!
        assert!(edge_relay_passes_top_k_gossip_floor(&dag, &relays[4], 20));
        assert!(edge_relay_passes_top_k_gossip_floor(&dag, &relays[3], 20));
        assert!(edge_relay_passes_top_k_gossip_floor(&dag, &relays[2], 20));
        assert!(!edge_relay_passes_top_k_gossip_floor(&dag, &relays[1], 20));
        assert!(!edge_relay_passes_top_k_gossip_floor(&dag, &relays[0], 20));
    }
}
