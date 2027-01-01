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

//! Recurring payments: the subscription book and running what is due.

use std::time::{SystemTime, UNIX_EPOCH};

use xcr_primitives::Amount;
use xcr_sdk::SubscriptionBook;

use super::LiveWalletGateway;
use crate::json_escape;

impl LiveWalletGateway {
    pub(super) fn subs_json(&self) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"mandates":[]}"#.to_owned();
        };
        let book = match SubscriptionBook::load(&self.sidecar_path("subs"), seed.as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                return format!(
                    r#"{{"mandates":[],"error":"{}"}}"#,
                    json_escape(&e.to_string())
                );
            }
        };
        let items: Vec<String> = book
            .mandates()
            .iter()
            .map(|m| {
                format!(
                    r#"{{"id":{},"label":"{}","recipient":"{}","amount":"{}","interval_secs":{},"cycles":{},"active":{}}}"#,
                    m.id,
                    json_escape(&m.label),
                    json_escape(&m.recipient),
                    m.amount.format_symbolic(),
                    m.interval_secs,
                    m.completed_cycles,
                    m.active
                )
            })
            .collect();
        format!(r#"{{"mandates":[{}]}}"#, items.join(","))
    }

    pub(super) fn handle_sub_add(
        &self,
        label: &str,
        to: &str,
        amount: Amount,
        interval_secs: u64,
    ) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false,"error":"wallet locked"}"#.to_owned();
        };
        if amount.is_zero() || label.trim().is_empty() || to.trim().is_empty() {
            return r#"{"ok":false,"error":"invalid subscription parameters"}"#.to_owned();
        }
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let sub_path = self.sidecar_path("subs");
        let mut book = match SubscriptionBook::load(&sub_path, seed.as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                return format!(
                    r#"{{"ok":false,"error":"{}"}}"#,
                    json_escape(&e.to_string())
                );
            }
        };
        let id = book.add_mandate(label.trim(), to.trim(), amount, interval_secs, now_unix);
        if let Err(e) = book.save(&sub_path, seed.as_bytes()) {
            return format!(
                r#"{{"ok":false,"error":"{}"}}"#,
                json_escape(&e.to_string())
            );
        }
        format!(r#"{{"ok":true,"id":{id}}}"#)
    }

    pub(super) fn handle_sub_cancel(&self, id: u64) -> String {
        let Some(ref seed) = self.unlocked_seed else {
            return r#"{"ok":false}"#.to_owned();
        };
        let sub_path = self.sidecar_path("subs");
        let mut book = match SubscriptionBook::load(&sub_path, seed.as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                return format!(
                    r#"{{"ok":false,"error":"{}"}}"#,
                    json_escape(&e.to_string())
                );
            }
        };
        let ok = book.cancel(id);
        if ok && let Err(e) = book.save(&sub_path, seed.as_bytes()) {
            return format!(
                r#"{{"ok":false,"error":"{}"}}"#,
                json_escape(&e.to_string())
            );
        }
        format!(r#"{{"ok":{ok}}}"#)
    }

    pub(super) fn handle_sub_run(&mut self) -> String {
        let Some(mut seed_bytes) = self.unlocked_seed.as_ref().map(|s| *s.as_bytes()) else {
            return r#"{"paid":0}"#.to_owned();
        };
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let sub_path = self.sidecar_path("subs");
        let mut book = match SubscriptionBook::load(&sub_path, &seed_bytes) {
            Ok(b) => b,
            Err(e) => {
                xcr_crypto::zeroize_bytes(&mut seed_bytes);
                return format!(r#"{{"paid":0,"error":"{}"}}"#, json_escape(&e.to_string()));
            }
        };
        let mut paid_count = 0usize;
        for m in book.due_mandates(now_unix) {
            let memo = format!("SUB#{}: {}", m.id, m.label);
            let res = self.handle_pay(Some(m.amount), &memo, &m.recipient);
            if res.contains(r#""accepted":true"#) {
                book.mark_cycle_paid(m.id, now_unix);
                paid_count += 1;
            }
        }
        let save_err = if paid_count > 0 {
            book.save(&sub_path, &seed_bytes).err()
        } else {
            None
        };
        xcr_crypto::zeroize_bytes(&mut seed_bytes);
        if let Some(e) = save_err {
            return format!(
                r#"{{"paid":{paid_count},"error":"{}"}}"#,
                json_escape(&e.to_string())
            );
        }
        format!(r#"{{"paid":{paid_count}}}"#)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use xcr_consensus::NetworkProfile;
    use xcr_primitives::Hash32;

    #[test]
    fn corrupt_subscription_sidecar_fails_closed_without_overwriting() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_ww_subs_corrupt_{}_{}",
            std::process::id(),
            &Hash32(xcr_crypto::os_random_32()).to_hex()[..8]
        ));
        xcr_sdk::owner_only::ensure_owner_only_dir(&dir).unwrap();
        let node: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let mut gw = LiveWalletGateway::open(
            &dir.join("w.wallet"),
            None,
            node,
            "devnet".into(),
            NetworkProfile::LocalDevnet,
        )
        .unwrap();

        let sub_path = gw.sidecar_path("subs");
        let corrupt = b"XCRSUBS2-corrupted-bytes-do-not-wipe";
        xcr_sdk::owner_only::write_owner_only_file(&sub_path, corrupt).unwrap();

        let list_json = gw.subs_json();
        assert!(list_json.contains(r#""error":"#), "{list_json}");

        let add_json = gw.handle_sub_add("Hosting", "@bob", Amount::from_chips(5).unwrap(), 3_600);
        assert!(add_json.contains(r#""ok":false"#), "{add_json}");
        assert!(add_json.contains(r#""error":"#), "{add_json}");

        let cancel_json = gw.handle_sub_cancel(1);
        assert!(cancel_json.contains(r#""ok":false"#), "{cancel_json}");
        assert!(cancel_json.contains(r#""error":"#), "{cancel_json}");

        let run_json = gw.handle_sub_run();
        assert!(run_json.contains(r#""paid":0"#), "{run_json}");
        assert!(run_json.contains(r#""error":"#), "{run_json}");

        assert_eq!(
            std::fs::read(&sub_path).unwrap(),
            corrupt,
            "corrupt subscription file must never be overwritten on fail-closed load"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
