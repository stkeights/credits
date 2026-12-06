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

//! Rate limit on wallet unlock attempts, so a passphrase can't be brute-forced over HTTP.
//!
//! All loopback addresses (`127.0.0.0/8`, `::1`, and IPv4-mapped `::ffff:127.x.y.z`) share one
//! canonical bucket so rotating local source IPs cannot multiply passphrase attempts.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

pub(super) const MAX_UNLOCK_FAILURES_PER_WINDOW: u32 = 5;

pub(super) const UNLOCK_FAILURE_WINDOW: Duration = Duration::from_secs(60);

pub(super) const UNLOCK_LOCKOUT_DURATION: Duration = Duration::from_secs(30);

fn bucket_ip(ip: IpAddr) -> IpAddr {
    let canon = ip.to_canonical();
    if canon.is_loopback() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        canon
    }
}

#[derive(Default)]
pub(super) struct UnlockRateLimiter {
    attempts: HashMap<IpAddr, (u32, Instant)>,
}

impl UnlockRateLimiter {
    pub(super) fn check_allowed(&mut self, ip: IpAddr, now: Instant) -> bool {
        let key = bucket_ip(ip);
        if let Some(&(fails, until)) = self.attempts.get(&key) {
            if now < until {
                return fails < MAX_UNLOCK_FAILURES_PER_WINDOW;
            }
            self.attempts.remove(&key);
        }
        true
    }

    pub(super) fn record_failure(&mut self, ip: IpAddr, now: Instant) {
        let key = bucket_ip(ip);
        if self.attempts.len() >= 1_024 {
            self.attempts.retain(|_, &mut (_, until)| now < until);
        }
        let entry = self
            .attempts
            .entry(key)
            .or_insert((0, now + UNLOCK_FAILURE_WINDOW));
        if now >= entry.1 {
            *entry = (0, now + UNLOCK_FAILURE_WINDOW);
        }
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= MAX_UNLOCK_FAILURES_PER_WINDOW {
            entry.1 = now + UNLOCK_LOCKOUT_DURATION;
        }
    }

    pub(super) fn record_success(&mut self, ip: IpAddr) {
        self.attempts.remove(&bucket_ip(ip));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_ip_rotation_and_ipv6_share_single_unlock_bucket() {
        let mut limiter = UnlockRateLimiter::default();
        let t0 = Instant::now();
        let rotating_loopbacks: [IpAddr; 5] = [
            "127.0.0.1".parse().unwrap(),
            "127.0.0.2".parse().unwrap(),
            "127.42.99.254".parse().unwrap(),
            "::1".parse().unwrap(),
            "::ffff:127.8.8.8".parse().unwrap(),
        ];
        for ip in rotating_loopbacks {
            assert!(limiter.check_allowed(ip, t0), "{ip}");
            limiter.record_failure(ip, t0);
        }
        // Sixth attempt from yet another 127.0.0.0/8 or ::1 address must be locked out.
        for blocked in ["127.0.0.1", "127.255.255.254", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!limiter.check_allowed(ip, t0), "{blocked} bypassed lockout");
        }
        // Unlocks again after lockout duration elapses.
        let after = t0 + UNLOCK_LOCKOUT_DURATION + Duration::from_millis(1);
        assert!(limiter.check_allowed("127.9.9.9".parse().unwrap(), after));
    }
}
