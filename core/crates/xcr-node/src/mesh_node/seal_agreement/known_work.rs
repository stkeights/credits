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

//! The work a validator expects a seal to credit: each author's weight as this node has seen
//! it, and since when. Which shares a seal holds is decided by `xcr_epoch_kernel::seal_shares`.

use super::*;

pub(super) use xcr_epoch_kernel::seal_shares::*;

/// How long a validator must have known of an author's work before it insists a seal credits
/// it: long enough for gossip to have carried that work to an honest proposer.
pub(super) fn known_work_grace(epoch_interval: Duration) -> Duration {
    let max_ms = xcr_epoch_kernel::KNOWN_WORK_GRACE_MAX_SECS.saturating_mul(1_000);
    let interval_ms = u64::try_from(epoch_interval.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(xcr_epoch_kernel::known_work_grace_ms(interval_ms).min(max_ms))
}

/// Returns the `k`-th highest share weight when `dag` holds at least `k` shares, or `None`
/// while `dag` still has headroom below `k`.
pub(super) fn dag_top_k_cutoff_weight(dag: &EpochShareDag, k: usize) -> Option<u64> {
    if k == 0 || dag.shares().len() < k {
        return None;
    }
    let mut weights: Vec<u64> = dag.shares().iter().map(|s| s.verified_weight).collect();
    weights.sort_unstable_by(|a, b| b.cmp(a));
    weights.get(k - 1).copied()
}

/// Hard upper bound on authors tracked inside [`KnownWork`] (`H-4` / `H-5`, `11 HIGH-08`).
#[allow(dead_code)]
pub(super) const MAX_KNOWN_WORK_AUTHORS: usize =
    xcr_epoch_kernel::node_consensus_rules::MAX_KNOWN_WORK_AUTHORS;

/// The work of each author as this node has seen it during the active epoch, and since when,
/// delegating pure monotonic-millisecond settlement tracking to
/// [`xcr_epoch_kernel::node_consensus_rules::KnownWorkTracker`] (`11 HIGH-08`).
#[derive(Debug, Default)]
pub(crate) struct KnownWork {
    base: Option<Instant>,
    pub(super) tracker: xcr_epoch_kernel::node_consensus_rules::KnownWorkTracker,
}

impl KnownWork {
    fn elapsed_ms(&mut self, now: Instant) -> u64 {
        let base = *self.base.get_or_insert(now);
        u64::try_from(now.saturating_duration_since(base).as_millis()).unwrap_or(u64::MAX)
    }

    /// Each author's weight this node has known of for the grace period.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn settled(&self) -> Vec<(Address, u64)> {
        self.tracker.settled()
    }

    /// Each author's settled weight clamped to what currently exists in `dag` so a share
    /// eviction (such as cross-author beneficiary replacement under a shared `pay_to` wallet)
    /// can never demand more credit than any legal seal built from `dag` can provide.
    ///
    /// When `dag` already holds `>= MAX_EPOCH_SEAL_SHARES`, authors whose weight falls below
    /// the DAG's top-K cutoff weight are excluded so `covers_known_work` aligns with
    /// `share_gossip`'s pre-VM sub-cutoff admission filter.
    pub(super) fn settled_for_dag(&self, dag: &EpochShareDag) -> Vec<(Address, u64)> {
        let top_k_cutoff = dag_top_k_cutoff_weight(dag, xcr_p2p::MAX_EPOCH_SEAL_SHARES);
        self.tracker
            .settled()
            .into_iter()
            .filter_map(|(author, settled)| {
                let clamped = settled.min(dag.worker_weight(&author));
                if let Some(cutoff) = top_k_cutoff
                    && clamped < cutoff
                {
                    return None;
                }
                Some((author, clamped))
            })
            .collect()
    }

    /// Proposal-round-aware view of settled work for `covers_known_work`:
    /// - Rounds `0..2`: strict exact-weight matching and full anti-censorship (triggering
    ///   `reconcile_missing_known_work` on any mismatch).
    /// - Rounds `2..6`: keeps full anti-censorship against omitted settled authors
    ///   (`credited == 0` stays strictly enforced), while tolerating partial late-upgrade weight
    ///   skew for authors already credited (`credited > 0`) so WAN gossip lag cannot deadlock
    ///   finality past Round 1.
    /// - Rounds `>= 6`: drops the local gossip-view `known_work` veto as a partition-recovery
    ///   safety valve (all protocol rules, PoNC validity, reserves, fees, and DAG waves remain
    ///   strictly enforced).
    pub(super) fn settled_for_proposal(
        &self,
        dag: &EpochShareDag,
        round: u32,
        verified: &VerifiedSeal,
    ) -> Vec<(Address, u64)> {
        const PARTIAL_UPGRADE_RELAX_ROUND: u32 = 2;
        const PARTITION_RECOVERY_ROUND: u32 = 6;
        if round >= PARTITION_RECOVERY_ROUND {
            return Vec::new();
        }
        let base = self.settled_for_dag(dag);
        if round < PARTIAL_UPGRADE_RELAX_ROUND {
            return base;
        }
        base.into_iter()
            .map(|(author, settled)| {
                let credited = verified.author_weight(&author);
                let required = if credited > 0 {
                    settled.min(credited)
                } else {
                    settled
                };
                (author, required)
            })
            .collect()
    }

    /// Freezes upward `settled` promotions once seal voting has begun for `epoch`: drops authors
    /// removed from `share_meta` and clamps existing `settled` weights downward to live
    /// `dag.worker_weight(author)` (handling cross-author beneficiary evictions), while never
    /// raising `settled` or adding new settled authors mid-vote.
    pub(super) fn clamp_to_dag(
        &mut self,
        epoch: EpochId,
        dag: &EpochShareDag,
        share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
    ) {
        if self.tracker.epoch != epoch {
            self.tracker.epoch = epoch;
            self.tracker.authors.clear();
            self.tracker.quorum_reached_at_ms = None;
            return;
        }
        self.tracker
            .authors
            .retain(|author, _| share_meta.contains_key(author));
        for (author, record) in &mut self.tracker.authors {
            let live_weight = dag.worker_weight(author);
            if record.settled > live_weight {
                record.settled = live_weight;
            }
            record.latest = live_weight;
        }
    }

    /// Whether this node has known of every author for the grace period: no miner is new to
    /// it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn all_settled(&self) -> bool {
        self.tracker.all_settled()
    }

    /// Bounded settlement gate for Epoch 0 sealing (`H-5`).
    pub(super) fn all_settled_or_expired(
        &mut self,
        needed: usize,
        now: Instant,
        max_settle_wait: Duration,
    ) -> bool {
        let now_ms = self.elapsed_ms(now);
        let wait_ms = u64::try_from(max_settle_wait.as_millis()).unwrap_or(u64::MAX);
        self.tracker.all_settled_or_expired(needed, now_ms, wait_ms)
    }

    /// Records each author's weight in `dag` at `now`. A weight counts as settled once it has
    /// been known for `grace`.
    pub(super) fn refresh(
        &mut self,
        epoch: EpochId,
        dag: &EpochShareDag,
        share_meta: &BTreeMap<Address, (PublicKey, PublicKey)>,
        now: Instant,
        grace: Duration,
    ) {
        let now_ms = self.elapsed_ms(now);
        let grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
        self.tracker
            .refresh(epoch, dag, share_meta, now_ms, grace_ms);
        // Clamp `settled` down to each author's live `dag.worker_weight`: when multiple miners
        // pay the same reward beneficiary (`pay_to`), `EpochShareDag::upsert_best_cpu_share`
        // enforces the per-beneficiary slot cap by evicting an author's weaker share while
        // keeping its stronger share (`worker_weight > 0`). Without clamping, `KnownWorkTracker`'s
        // monotonic high-water mark stays permanently above what any valid seal can credit,
        // livelocking `covers_known_work` on `Verdict::Invalid`.
        for (author, record) in &mut self.tracker.authors {
            let live_weight = dag.worker_weight(author);
            if record.settled > live_weight {
                record.settled = live_weight;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_settled_or_expired_prevents_newcomer_livelock() {
        let mut kw = KnownWork::default();
        let t0 = Instant::now();
        let t0_ms = kw.elapsed_ms(t0);
        kw.tracker.authors.insert(
            Address::from_bytes([1u8; 32]),
            xcr_epoch_kernel::node_consensus_rules::AuthorWorkRecord {
                settled: 0,
                latest: 100,
                latest_since_ms: t0_ms,
            },
        );
        // Before `needed` (2) authors exist, anti-livelock timer must NOT arm or fire prematurely.
        assert!(!kw.all_settled());
        assert!(!kw.all_settled_or_expired(
            2,
            t0 + Duration::from_secs(30),
            Duration::from_secs(8)
        ));
        assert!(kw.tracker.quorum_reached_at_ms.is_none());

        // Once 2nd author arrives at `t1`, grace window arms and stays closed until `max_settle_wait`.
        let t1 = t0 + Duration::from_secs(31);
        let t1_ms = kw.elapsed_ms(t1);
        kw.tracker.authors.insert(
            Address::from_bytes([2u8; 32]),
            xcr_epoch_kernel::node_consensus_rules::AuthorWorkRecord {
                settled: 0,
                latest: 100,
                latest_since_ms: t1_ms,
            },
        );
        assert!(!kw.all_settled_or_expired(2, t1, Duration::from_secs(8)));
        assert!(!kw.all_settled_or_expired(2, t1 + Duration::from_secs(7), Duration::from_secs(8)));
        // Once `max_settle_wait` elapses after quorum arrival, Epoch 0 sealing proceeds cleanly (`H-5`).
        assert!(kw.all_settled_or_expired(2, t1 + Duration::from_secs(8), Duration::from_secs(8)));
    }
}
