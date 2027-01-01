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

//! When to ask each chain for news. Public servers are shared and a phone has a battery, so
//! the wallet polls gently: every half minute while it is open and unlocked, chains spread out
//! rather than all at once, slower after errors, and not at all in the background.

use std::collections::BTreeMap;

use crate::asset::ChainId;
use crate::net::NetError;

/// Seconds between polls of one chain while the app is in front.
pub const FOREGROUND_INTERVAL_SECS: u64 = 30;
/// The longest a chain is left alone after repeated failures.
const MAX_BACKOFF_SECS: u64 = 15 * 60;

#[derive(Clone, Debug, Default)]
pub struct PollSchedule {
    next_due: BTreeMap<ChainId, u64>,
    failures: BTreeMap<ChainId, u32>,
    paused: bool,
}

impl PollSchedule {
    /// A schedule for `chains` starting at `now_unix`, with first polls a few seconds apart so
    /// a wallet that opens does not send seven requests in the same instant.
    pub fn new(chains: &[ChainId], now_unix: u64) -> Self {
        let step = (FOREGROUND_INTERVAL_SECS / chains.len().max(1) as u64).max(1);
        Self {
            next_due: chains
                .iter()
                .enumerate()
                .map(|(i, &c)| (c, now_unix + i as u64 * step))
                .collect(),
            ..Default::default()
        }
    }

    /// Stops all polling: the app went to the background or the wallet locked.
    pub fn pause(&mut self) {
        self.paused = true;
    }

    /// Resumes, with every chain due at once but still spread out.
    pub fn resume(&mut self, now_unix: u64) {
        self.paused = false;
        let chains: Vec<ChainId> = self.next_due.keys().copied().collect();
        let step = (FOREGROUND_INTERVAL_SECS / chains.len().max(1) as u64).max(1);
        for (i, chain) in chains.into_iter().enumerate() {
            let due = now_unix + i as u64 * step;
            self.next_due.insert(chain, due);
        }
    }

    /// The chains to poll now, at most `limit` of them, most overdue first.
    pub fn due(&self, now_unix: u64, limit: usize) -> Vec<ChainId> {
        if self.paused {
            return Vec::new();
        }
        let mut due: Vec<(u64, ChainId)> = self
            .next_due
            .iter()
            .filter(|&(_, &at)| at <= now_unix)
            .map(|(&c, &at)| (at, c))
            .collect();
        due.sort();
        due.into_iter().take(limit).map(|(_, c)| c).collect()
    }

    /// Asks for `chain` to be polled straight away: pull-to-refresh, or just after sending.
    pub fn poll_now(&mut self, chain: ChainId, now_unix: u64) {
        self.next_due.insert(chain, now_unix);
    }

    /// Records a successful poll.
    pub fn succeeded(&mut self, chain: ChainId, now_unix: u64) {
        self.failures.remove(&chain);
        self.next_due
            .insert(chain, now_unix + FOREGROUND_INTERVAL_SECS);
    }

    /// Records a failed poll and waits longer before the next: the server's own Retry-After
    /// when it gave one, otherwise doubling from the normal interval up to fifteen minutes.
    pub fn failed(&mut self, chain: ChainId, error: &NetError, now_unix: u64) {
        let failures = self.failures.entry(chain).or_insert(0);
        *failures = failures.saturating_add(1);
        let backoff = FOREGROUND_INTERVAL_SECS
            .saturating_mul(1u64 << (*failures).min(10))
            .min(MAX_BACKOFF_SECS);
        let wait = match error {
            NetError::RateLimited {
                retry_after: Some(secs),
            } => (*secs)
                .clamp(FOREGROUND_INTERVAL_SECS, MAX_BACKOFF_SECS)
                .max(backoff),
            _ => backoff,
        };
        self.next_due.insert(chain, now_unix + wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAINS: [ChainId; 2] = [ChainId::Bitcoin, ChainId::Litecoin];

    #[test]
    fn staggers_then_polls_every_half_minute() {
        let mut s = PollSchedule::new(&CHAINS, 1000);
        assert_eq!(s.due(1000, 9), [ChainId::Bitcoin]);
        assert_eq!(s.due(1014, 9), [ChainId::Bitcoin]);
        assert_eq!(s.due(1015, 9), [ChainId::Bitcoin, ChainId::Litecoin]);
        assert_eq!(s.due(1020, 1), [ChainId::Bitcoin]);
        s.succeeded(ChainId::Bitcoin, 1000);
        assert_eq!(s.due(1029, 9), [ChainId::Litecoin]);
        assert!(s.due(1030, 9).contains(&ChainId::Bitcoin));
    }

    #[test]
    fn pauses_in_the_background() {
        let mut s = PollSchedule::new(&CHAINS, 1000);
        s.pause();
        assert!(s.due(5000, 9).is_empty());
        s.resume(5000);
        assert_eq!(s.due(5000, 9), [ChainId::Bitcoin]);
        assert_eq!(s.due(5020, 9).len(), 2);
    }

    #[test]
    fn backs_off_and_honours_retry_after() {
        let mut s = PollSchedule::new(&CHAINS, 0);
        let down = NetError::Unreachable("x".into());
        s.failed(ChainId::Bitcoin, &down, 0);
        assert!(!s.due(59, 9).contains(&ChainId::Bitcoin));
        assert!(s.due(60, 9).contains(&ChainId::Bitcoin));
        s.failed(ChainId::Bitcoin, &down, 60);
        assert!(!s.due(60 + 119, 9).contains(&ChainId::Bitcoin));
        for _ in 0..20 {
            s.failed(ChainId::Bitcoin, &down, 0);
        }
        assert!(s.due(900, 9).contains(&ChainId::Bitcoin));
        assert!(!s.due(899, 9).contains(&ChainId::Bitcoin));
        s.succeeded(ChainId::Bitcoin, 0);
        let busy = NetError::RateLimited {
            retry_after: Some(300),
        };
        s.failed(ChainId::Bitcoin, &busy, 0);
        assert!(!s.due(299, 9).contains(&ChainId::Bitcoin));
        assert!(s.due(300, 9).contains(&ChainId::Bitcoin));
        // A server cannot park the wallet for a day.
        let silly = NetError::RateLimited {
            retry_after: Some(86_400),
        };
        s.failed(ChainId::Litecoin, &silly, 0);
        assert!(s.due(900, 9).contains(&ChainId::Litecoin));
        s.poll_now(ChainId::Litecoin, 5);
        assert!(s.due(5, 9).contains(&ChainId::Litecoin));
    }
}
