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

//! Per-address limits on Account registrations.

use super::*;

thread_local! {
    /// Recent non-loopback Account registrations per IP: (window start, count).
    static ACCOUNT_REG_SENDERS: std::cell::RefCell<BTreeMap<std::net::IpAddr, (Instant, u32)>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
    /// Recent non-loopback stealth directory publications per IP (`NODE-17`).
    static STEALTH_DIR_SENDERS: std::cell::RefCell<BTreeMap<std::net::IpAddr, (Instant, u32)>> =
        const { std::cell::RefCell::new(BTreeMap::new()) };
}

pub(super) const ACCOUNT_REGISTRATIONS_PER_MINUTE: u32 = 12;
pub(super) const STEALTH_PUBLISHES_PER_MINUTE: u32 = 8;
/// Most distinct normalized source keys remembered in the one-minute window. When full, the
/// oldest entry is evicted instead of globally locking out honest newcomers (`H-3`).
pub(super) const MAX_ACCOUNT_REG_SENDERS: usize = 4_096;

/// Normalizes an IP address for rate-limiting and bad-proof quarantine keys (`H-3`):
/// - Unwraps IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4.
/// - Normalizes non-loopback IPv6 addresses to their `/64` prefix so one host with a `/64`
///   allocation cannot exhaust rate-limit maps or bypass per-IP caps.
pub(super) fn rate_limit_ip_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return std::net::IpAddr::V4(v4);
            }
            if v6.is_loopback() {
                return std::net::IpAddr::V6(v6);
            }
            let s = v6.segments();
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

pub(super) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(super) fn clear_account_registration_counts() {
    ACCOUNT_REG_SENDERS.with(|senders| senders.borrow_mut().clear());
}

fn evict_oldest_rate_limit_entry(
    senders: &mut BTreeMap<std::net::IpAddr, (Instant, u32)>,
    max_entries: usize,
) {
    while senders.len() >= max_entries {
        let Some(oldest) = senders
            .iter()
            .min_by_key(|(_, (start, _))| *start)
            .map(|(k, _)| *k)
        else {
            break;
        };
        senders.remove(&oldest);
    }
}

/// Counts a registration from `ip` and says whether it's within the per-minute allowance.
pub(super) fn account_registration_allowed(ip: std::net::IpAddr, now: Instant) -> bool {
    let key = rate_limit_ip_key(ip);
    ACCOUNT_REG_SENDERS.with(|senders| {
        let mut senders = senders.borrow_mut();
        // Forget senders whose window has passed, so the map stays small.
        senders.retain(|_, (start, _)| {
            now.saturating_duration_since(*start) < Duration::from_secs(60)
        });
        if !senders.contains_key(&key) && senders.len() >= MAX_ACCOUNT_REG_SENDERS {
            evict_oldest_rate_limit_entry(&mut senders, MAX_ACCOUNT_REG_SENDERS);
        }
        let entry = senders.entry(key).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= ACCOUNT_REGISTRATIONS_PER_MINUTE
    })
}

/// Rate-limits zero-fee stealth meta-address publications per source IP / IPv6 `/64` (`NODE-17`, `H-3`).
pub(super) fn stealth_publish_allowed(ip: std::net::IpAddr, now: Instant) -> bool {
    let key = rate_limit_ip_key(ip);
    STEALTH_DIR_SENDERS.with(|senders| {
        let mut senders = senders.borrow_mut();
        senders.retain(|_, (start, _)| {
            now.saturating_duration_since(*start) < Duration::from_secs(60)
        });
        if !senders.contains_key(&key) && senders.len() >= MAX_ACCOUNT_REG_SENDERS {
            evict_oldest_rate_limit_entry(&mut senders, MAX_ACCOUNT_REG_SENDERS);
        }
        let entry = senders.entry(key).or_insert((now, 0));
        entry.1 += 1;
        entry.1 <= STEALTH_PUBLISHES_PER_MINUTE
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn spoofed_senders_evict_oldest_without_global_lockout_and_group_ipv6_64() {
        ACCOUNT_REG_SENDERS.with(|senders| senders.borrow_mut().clear());
        let now = Instant::now();
        // Fill map to capacity across distinct IPv4 sources (slightly staggered timestamps):
        for i in 0..MAX_ACCOUNT_REG_SENDERS {
            let ip = std::net::IpAddr::V4(Ipv4Addr::from(i as u32));
            assert!(
                account_registration_allowed(ip, now + Duration::from_micros(i as u64)),
                "sender {i} was refused under the cap"
            );
        }
        // H-3: A new honest sender past the cap must evict the oldest entry instead of causing
        // a global lockout, while the map remains strictly capped at `MAX_ACCOUNT_REG_SENDERS`.
        let extra = std::net::IpAddr::V4(Ipv4Addr::new(255, 255, 255, 254));
        let later = now + Duration::from_millis(50);
        assert!(
            account_registration_allowed(extra, later),
            "H-3: full map must evict oldest instead of globally locking out honest callers"
        );
        ACCOUNT_REG_SENDERS.with(|senders| {
            assert_eq!(senders.borrow().len(), MAX_ACCOUNT_REG_SENDERS);
        });

        // H-3: Distinct IPv6 hosts within the same `/64` share a single rate-limit bucket!
        ACCOUNT_REG_SENDERS.with(|senders| senders.borrow_mut().clear());
        for host in 1u16..=ACCOUNT_REGISTRATIONS_PER_MINUTE as u16 {
            let v6 =
                std::net::IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xaaaa, 0xbbbb, 0, 0, 0, host));
            assert!(account_registration_allowed(v6, later));
        }
        let next_in_same_64 = std::net::IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xaaaa, 0xbbbb, 0xdead, 0xbeef, 0, 99,
        ));
        assert!(
            !account_registration_allowed(next_in_same_64, later),
            "H-3: rotating IIDs inside one IPv6 /64 must share the same per-minute limit"
        );
        ACCOUNT_REG_SENDERS.with(|senders| {
            assert_eq!(senders.borrow().len(), 1);
            senders.borrow_mut().clear();
        });
    }
}
