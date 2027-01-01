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
    pub(super) fn settled(&self) -> Vec<(Address, u64)> {
        self.tracker.settled()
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
