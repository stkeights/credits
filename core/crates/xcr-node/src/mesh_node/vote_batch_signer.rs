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

//! Committee votes on payments: signing queued votes in batches, checking certificates and recording votes.

use super::*;

/// Longest a vote waits for others to share its signature while vote requests keep arriving.
/// When nothing else is waiting a vote is signed at once, so idle latency is unchanged.
pub(super) const VOTE_BATCH_WINDOW: Duration = Duration::from_millis(20);
/// Committees kept for checking certificates from recent epochs (commits re-sent to peers that
/// lag behind an epoch rotation).
pub(super) const COMMITTEE_HISTORY: usize =
    xcr_epoch_kernel::node_consensus_rules::COMMITTEE_HISTORY_EPOCHS;
/// Validator key bundles kept for validators we don't yet know of; known ones are always kept.
pub(super) const MAX_VALIDATOR_BUNDLES: usize =
    xcr_epoch_kernel::node_consensus_rules::MAX_VALIDATOR_BUNDLES_CACHE;

/// A vote this validator owes: to a peer coordinating `request_id`, or to itself
/// (`reply_to: None`) for transactions it coordinates.
pub(super) struct QueuedVote {
    pub(super) reply_to: Option<SocketAddr>,
    pub(super) request_id: u64,
    pub(super) tx_id: Hash32,
}

/// A queued vote after its batch was signed.
pub(super) struct SignedVote {
    pub(super) reply_to: Option<SocketAddr>,
    pub(super) request_id: u64,
    pub(super) tx_id: Hash32,
    pub(super) epoch: EpochId,
    pub(super) proof: InclusionProof,
    pub(super) signature: Vec<u8>,
}

/// Signs everything in `queue` with one signature per [`MAX_VOTE_BATCH`] distinct transactions,
/// delegating canonical batch planning & Merkle proofs to `xcr-protocol` (`11 HIGH-08`).
pub(super) fn sign_vote_queue(
    queue: &mut Vec<QueuedVote>,
    committee: &QuorumCommittee,
    validator_kp: &mut Keypair,
    chain: &ChainDomain,
) -> Vec<SignedVote> {
    let queued = std::mem::take(queue);
    let tx_ids: Vec<Hash32> = queued.iter().map(|q| q.tx_id).collect();
    let signed_for = xcr_epoch_kernel::node_consensus_rules::sign_vote_batches_with(
        &tx_ids,
        chain,
        committee.epoch,
        |msg| validator_kp.sign(msg.as_bytes()).to_bytes(),
    );
    queued
        .into_iter()
        .filter_map(|q| {
            let (proof, signature) = signed_for.get(&q.tx_id)?.clone();
            Some(SignedVote {
                reply_to: q.reply_to,
                request_id: q.request_id,
                tx_id: q.tx_id,
                epoch: committee.epoch,
                proof,
                signature,
            })
        })
        .collect()
}

/// The committee that a certificate for `epoch` must be checked against, if still known
/// (`11 HIGH-08`).
pub(super) fn committee_for_epoch<'a>(
    current: &'a Option<QuorumCommittee>,
    history: &'a VecDeque<QuorumCommittee>,
    epoch: EpochId,
) -> Option<&'a QuorumCommittee> {
    xcr_epoch_kernel::node_consensus_rules::committee_for_epoch_iter(
        current.as_ref(),
        history.iter().rev(),
        epoch,
    )
}

/// `true` if `commit` may be applied: its transaction content matches its id, its fee split is
/// the canonical one, and its certificate proves a quorum of that epoch's committee.
pub(super) fn verify_certified_commit(
    commit: &CertifiedCommit,
    chain: &ChainDomain,
    current: &Option<QuorumCommittee>,
    history: &VecDeque<QuorumCommittee>,
    cache: &mut VerifiedVoteCache,
    rules: &RuleSchedule,
) -> bool {
    if commit.tx.check_expiry_at(commit.certificate.epoch).is_err() {
        return false;
    }
    let fs = crate::charge_split(
        rules
            .rules_at(commit.certificate.epoch)
            .effective_legacy_floor_bps(),
        commit.tx.fee(),
    );
    commit.tx.id == tx_signing_digest(chain, &commit.tx.kind)
        && commit.fee_worker == fs.worker_reward
        && commit.fee_burned == fs.burned
        && committee_for_epoch(current, history, commit.certificate.epoch).is_some_and(|c| {
            commit
                .certificate
                .verify(chain, c, &commit.tx.id, Some(cache))
        })
}

/// Counts one verified vote towards `pending_votes[request_id]` and, once the quorum is reached,
/// applies the transaction, broadcasts it with its certificate, and answers the client. Returns
/// the measured confirmation latency in milliseconds when the quorum just completed.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_vote(
    request_id: u64,
    tx_id: Hash32,
    vote: BatchVote,
    epoch: EpochId,
    chain: &ChainDomain,
    committee: &Option<QuorumCommittee>,
    pending_votes: &mut BTreeMap<u64, PendingQuorumRequest>,
    vote_cache: &mut VerifiedVoteCache,
    commit_tracker: &mut CommitTracker,
    ledger: &mut PersistentLedger,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    unsettled_fee_bits: &mut i128,
    endpoint: &mut DatagramEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    pending_durable_receipts: &mut Vec<(SocketAddr, NodeRpcResponse)>,
    rules: &RuleSchedule,
) -> io::Result<Option<u16>> {
    let (Some(comm), Some(pending)) = (committee, pending_votes.get_mut(&request_id)) else {
        return Ok(None);
    };
    if comm.epoch != epoch || pending.tx.id != tx_id {
        return Ok(None);
    }
    pending.keep_votes_of(comm.epoch);
    if pending
        .votes
        .iter()
        .any(|(v, _)| v.validator == vote.validator)
    {
        return Ok(None);
    }
    let Some(weight) = vote.verify(chain, comm, &tx_id, Some(vote_cache)) else {
        return Ok(None);
    };
    pending.votes.push((vote, weight));
    pending.signed_weight = pending.signed_weight.saturating_add(weight);
    if pending.signed_weight < comm.quorum_threshold() {
        return Ok(None);
    }

    let completed = pending_votes
        .remove(&request_id)
        .expect("pending request present");
    let raw_ms = completed.started_at.elapsed().as_millis();
    let rtt_ms = u16::try_from(raw_ms).unwrap_or(u16::MAX).max(1);
    crate::self_update::health::note_confirmation_ms(u64::from(rtt_ms));
    let voters = completed.votes.len();
    // Split as the rules of the certificate's epoch charge it, which is what every node checks
    // ([`verify_certified_commit`]).
    let fee_split = crate::charge_split(
        rules.rules_at(comm.epoch).effective_legacy_floor_bps(),
        completed.tx.fee(),
    );
    // Keep heaviest votes first (`QuorumCertificate::minimal`) validated through `xcr-protocol`'s
    // canonical `assemble_batch_vote_certificate` (`11 HIGH-08`).
    let minimal = QuorumCertificate::minimal(comm.epoch, completed.votes, comm.quorum_threshold());
    let certificate = xcr_epoch_kernel::node_consensus_rules::assemble_batch_vote_certificate(
        comm.epoch,
        &completed.tx.id,
        chain,
        comm,
        &minimal.votes,
        Some(vote_cache),
    )
    .unwrap_or(minimal);
    let commit = CertifiedCommit {
        tx: completed.tx,
        fee_worker: fee_split.worker_reward,
        fee_burned: fee_split.burned,
        certificate,
    };
    let applied =
        commit_tracker.apply_or_defer(&commit, ledger, locks, unsettled_fee_bits, rules)?;
    // Broadcast the quorum-certified commit immediately across peers while holding the client
    // `FastPayReceipt` in `pending_durable_receipts` until `flush_pending_group_commit()` confirms
    // WAL durability (`fsync`, `[S3-05]`): zero un-fsynced receipts, 1 fsync per 25ms batch!
    broadcast_encrypted(endpoint, sessions, None, &commit.to_message());
    let status_msg = if applied {
        format!("1-RTT P2P quorum finalized ({voters} independent validators)")
    } else {
        format!("1-RTT P2P quorum certified; awaiting prior state ({voters} validators)")
    };
    let client_reply = NodeRpcResponse::FastPayReceipt {
        accepted: true,
        tx_id: commit.tx.id,
        finality_latency_ms: rtt_ms,
        fee_worker: commit.fee_worker,
        fee_burned: commit.fee_burned,
        new_state_root: ledger.state_merkle_root(),
        message: status_msg,
    };
    if NodeState::is_real_client(completed.client_addr) {
        pending_durable_receipts.push((completed.client_addr, client_reply));
    }
    Ok(Some(rtt_ms))
}
