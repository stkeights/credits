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

/// Hard upper bound on authors tracked inside [`KnownWork`] (`H-4` / `H-5`).
/// Keeps `4x` the epoch seal cap (`2,048`) of highest-weight authors so 1M-node peer churn
/// cannot grow `KnownWork::authors` without bound.
pub(super) const MAX_KNOWN_WORK_AUTHORS: usize = xcr_p2p::MAX_EPOCH_SEAL_SHARES * 4;

/// The work of each author as this node has seen it during the active epoch, and since when.
#[derive(Debug, Default)]
pub(crate) struct KnownWork {
    pub(super) epoch: EpochId,
    pub(super) authors: BTreeMap<Address, AuthorWork>,
    /// First instant this epoch reached at least `needed` authors (`H-5`), so the bounded
    /// anti-livelock settlement window starts once quorum work actually exists rather than
    /// expiring while a seed node waits alone before peers connect.
    pub(super) quorum_reached_at: Option<Instant>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct AuthorWork {
    /// The weight this node has known of for at least the grace period.
    pub(super) settled: u64,
    pub(super) latest: u64,
    pub(super) latest_since: Instant,
}

impl KnownWork {
    /// Each author's weight this node has known of for the grace period.
    pub(super) fn settled(&self) -> Vec<(Address, u64)> {
        self.authors
            .iter()
            .map(|(author, work)| (*author, work.settled))
            .collect()
    }

    /// Whether this node has known of every author for the grace period: no miner is new to
    /// it.
    pub(super) fn all_settled(&self) -> bool {
        self.authors
            .values()
            .all(|work| work.settled > 0 || work.latest == 0)
    }

    /// Bounded settlement gate for Epoch 0 sealing (`H-5`): returns `true` once every known
    /// author has settled OR once `max_settle_wait` has elapsed since `needed` distinct authors
    /// were first observed in this epoch, preventing continuous 1M-node peer arrival from
    /// livelocking Epoch 0 sealing without prematurely skipping `known_work_grace` for late-joining
    /// peers on startup.
    pub(super) fn all_settled_or_expired(
        &mut self,
        needed: usize,
        now: Instant,
        max_settle_wait: Duration,
    ) -> bool {
        if self.all_settled() {
            return true;
        }
        if self.authors.len() < needed {
            return false;
        }
        let reached = *self.quorum_reached_at.get_or_insert(now);
        now.saturating_duration_since(reached) >= max_settle_wait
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
        if self.epoch != epoch {
            self.epoch = epoch;
            self.authors.clear();
            self.quorum_reached_at = None;
        }
        self.authors
            .retain(|author, _| share_meta.contains_key(author));
        for author in share_meta.keys() {
            let weight = dag.worker_weight(author);
            let entry = self.authors.entry(*author).or_insert(AuthorWork {
                settled: 0,
                latest: weight,
                latest_since: now,
            });
            let aged = now.saturating_duration_since(entry.latest_since) >= grace;
            if aged {
                entry.settled = entry.settled.max(entry.latest);
            }
            if weight != entry.latest {
                entry.latest = weight;
                entry.latest_since = now;
            }
        }
        if self.authors.len() > MAX_KNOWN_WORK_AUTHORS {
            let mut ranked: Vec<(u64, Address)> = self
                .authors
                .iter()
                .map(|(&addr, work)| (work.latest.max(work.settled), addr))
                .collect();
            ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let keep: BTreeSet<Address> = ranked
                .into_iter()
                .take(MAX_KNOWN_WORK_AUTHORS)
                .map(|(_, addr)| addr)
                .collect();
            self.authors.retain(|addr, _| keep.contains(addr));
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
        kw.authors.insert(
            Address::from_bytes([1u8; 32]),
            AuthorWork {
                settled: 0,
                latest: 100,
                latest_since: t0,
            },
        );
        // Before `needed` (2) authors exist, anti-livelock timer must NOT arm or fire prematurely.
        assert!(!kw.all_settled());
        assert!(!kw.all_settled_or_expired(
            2,
            t0 + Duration::from_secs(30),
            Duration::from_secs(8)
        ));
        assert!(kw.quorum_reached_at.is_none());

        // Once 2nd author arrives at `t1`, grace window arms and stays closed until `max_settle_wait`.
        let t1 = t0 + Duration::from_secs(31);
        kw.authors.insert(
            Address::from_bytes([2u8; 32]),
            AuthorWork {
                settled: 0,
                latest: 100,
                latest_since: t1,
            },
        );
        assert!(!kw.all_settled_or_expired(2, t1, Duration::from_secs(8)));
        assert!(!kw.all_settled_or_expired(2, t1 + Duration::from_secs(7), Duration::from_secs(8)));
        // Once `max_settle_wait` elapses after quorum arrival, Epoch 0 sealing proceeds cleanly (`H-5`).
        assert!(kw.all_settled_or_expired(2, t1 + Duration::from_secs(8), Duration::from_secs(8)));
    }
}
