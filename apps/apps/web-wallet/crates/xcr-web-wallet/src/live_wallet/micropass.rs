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

//! The visitor's side of the web micropass (`crate::micropass`) on the live wallet gateway: the
//! window a site's button opens, the request it passes on, the visitor's confirmation, and the
//! per-site budgets.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_crypto::{StealthMetaAddress, domain_hash, os_random_16, os_random_32};
use xcr_primitives::{Amount, Hash32};
use xcr_sdk::http_client::json_string_field;
use xcr_sdk::{WalletNotebook, hex_encode, parse_decimal_xcr};

use super::LiveWalletGateway;
use crate::agent_pay::Http402Credential;
use crate::json_escape;
use crate::micropass::{
    Decision, MAX_CHALLENGE_TTL_SECS, MAX_PENDING_CONFIRMS, MICROPASS_PAGE_HTML, MicropassBook,
    MicropassRequest, envelope_name, normalize_origin,
};

/// What the micropass keeps while the gateway runs: the token its window calls the gateway
/// with, and the requests waiting for the visitor's answer.
pub(super) struct MicropassSession {
    /// Sent by the micropass window with its two requests. It is not the wallet page's token:
    /// the window is opened by other sites, so what it can do is kept to those two requests.
    pub(super) token: String,
    pub(super) page: String,
    pending: VecDeque<(String, MicropassRequest)>,
}

impl std::fmt::Debug for MicropassSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MicropassSession")
            .field("token", &"<redacted>")
            .field("page", &"<redacted>")
            .field("pending_len", &self.pending.len())
            .finish()
    }
}

impl Drop for MicropassSession {
    fn drop(&mut self) {
        let mut token_bytes = std::mem::take(&mut self.token).into_bytes();
        xcr_crypto::zeroize_bytes(&mut token_bytes);
        let mut page_bytes = std::mem::take(&mut self.page).into_bytes();
        xcr_crypto::zeroize_bytes(&mut page_bytes);
        self.clear_pending();
    }
}

impl MicropassSession {
    pub(super) fn new() -> Self {
        let token = Hash32(domain_hash("XCR.GW.MICROPASS_TOKEN.V1", &[&os_random_32()]).0).to_hex()
            [..32]
            .to_owned();
        Self {
            page: MICROPASS_PAGE_HTML.replace("__XCR_MICROPASS_TOKEN__", &token),
            token,
            pending: VecDeque::new(),
        }
    }

    pub(super) fn clear_pending(&mut self) {
        for (id, _) in self.pending.drain(..) {
            let mut id_bytes = id.into_bytes();
            xcr_crypto::zeroize_bytes(&mut id_bytes);
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn refused(why: &str) -> String {
    format!(r#"{{"decision":"refused","error":"{}"}}"#, json_escape(why))
}

impl LiveWalletGateway {
    fn micropass_files(&self) -> Option<([u8; 32], MicropassBook, WalletNotebook)> {
        let seed = *self.unlocked_seed.as_ref()?.as_bytes();
        let book = MicropassBook::load(&self.sidecar_path("micropass"), &seed).ok()?;
        let notebook = WalletNotebook::load(&self.sidecar_path("notebook"), &seed);
        Some((seed, book, notebook))
    }

    fn micropass_mainnet(&self) -> bool {
        self.network == NetworkProfile::Mainnet
    }

    /// `POST /api/micropass/request`: a site's challenge, passed on by the micropass window.
    /// Pays it if it fits the site's budget ([`crate::micropass::decide`]); otherwise answers
    /// `"decision":"confirm"` with a one-time `confirm_id` and pays nothing.
    pub(super) fn handle_micropass_request(&mut self, body: &str) -> String {
        let req = match MicropassRequest::from_json(body) {
            Ok(r) => r,
            Err(why) => return refused(why),
        };
        let now = now_unix();
        if let Err(why) = self.micropass_check(&req, now) {
            return refused(&why);
        }
        let Some((mut seed, book, notebook)) = self.micropass_files() else {
            return refused("Unlock your wallet first, then try again.");
        };
        xcr_crypto::zeroize_bytes(&mut seed);
        if book.is_used(&req.recipient, &req.challenge_id) {
            return refused("This payment request was already paid.");
        }
        let allowance = book.allowance(&notebook, &req.origin, now, self.micropass_mainnet());
        match crate::micropass::decide(allowance, req.amount) {
            Decision::Auto => self.micropass_pay(&req, true, now),
            Decision::Confirm(reason) => {
                let budget = match allowance {
                    Some(a) => format!(
                        "This site's budget: {} at once, {} a month ({} spent this month).",
                        a.ceiling.format_symbolic(),
                        a.monthly_limit.format_symbolic(),
                        a.spent_this_month.format_symbolic()
                    ),
                    None => String::new(),
                };
                let confirm_id = hex_encode(&os_random_16());
                let pending = &mut self.micropass.pending;
                pending.retain(|(_, r)| r.expires_unix > now);
                if pending.len() >= MAX_PENDING_CONFIRMS {
                    pending.pop_front();
                }
                pending.push_back((confirm_id.clone(), req.clone()));
                format!(
                    r#"{{"decision":"confirm","confirm_id":"{confirm_id}","amount":"{}","site":"{}","resource":"{}","reason":"{}","budget":"{}"}}"#,
                    req.amount.format_symbolic(),
                    json_escape(&req.origin),
                    json_escape(&req.resource),
                    json_escape(reason),
                    json_escape(&budget),
                )
            }
            _ => refused("Unsupported micropass payment decision."),
        }
    }

    /// `POST /api/micropass/confirm`: the visitor pressed Pay on a request that needed asking.
    /// `confirm_id` works once. With `ceiling` and `monthly`, the site is given that budget
    /// first (the visitor ticked "from now on").
    pub(super) fn handle_micropass_confirm(&mut self, body: &str) -> String {
        let confirm_id = json_string_field(body, "confirm_id").unwrap_or_default();
        let pending = &mut self.micropass.pending;
        let Some(at) = pending.iter().position(|(id, _)| {
            !confirm_id.is_empty() && xcr_crypto::ct_eq_slice(id.as_bytes(), confirm_id.as_bytes())
        }) else {
            return refused("That request is no longer waiting. Ask the site again.");
        };
        let Some((_, req)) = pending.remove(at) else {
            return refused("That request is no longer waiting. Ask the site again.");
        };
        if let Some(confirmed_origin) = json_string_field(body, "origin").filter(|s| !s.is_empty())
            && normalize_origin(&confirmed_origin).as_deref() != Some(req.origin.as_str())
        {
            return refused("Opener origin changed before confirmation.");
        }
        let now = now_unix();
        if let Err(why) = self.micropass_check(&req, now) {
            return refused(&why);
        }
        let ceiling = json_string_field(body, "ceiling").filter(|s| !s.is_empty());
        let monthly = json_string_field(body, "monthly").filter(|s| !s.is_empty());
        if (ceiling.is_some() || monthly.is_some())
            && let Err(why) = self.micropass_set_site(
                &req.origin,
                monthly.as_deref().unwrap_or(""),
                ceiling.as_deref().unwrap_or(""),
            )
        {
            return refused(&why);
        }
        self.micropass_pay(&req, false, now)
    }

    /// What must hold of a request whoever approves it: it is for this network, still valid,
    /// and pays a plain private address (nothing that could carry an amount or name of its own).
    fn micropass_check(&self, req: &MicropassRequest, now: u64) -> Result<(), String> {
        if self.unlocked_seed.is_none() {
            return Err("Unlock your wallet first, then try again.".into());
        }
        if req.network != self.network.chain_id() {
            return Err(format!(
                "This site asks for payment on another network ({}).",
                req.network
            ));
        }
        if req.expires_unix <= now {
            return Err("This payment request has expired. Ask the site again.".into());
        }
        if req.expires_unix > now.saturating_add(MAX_CHALLENGE_TTL_SECS) {
            return Err("This payment request is valid for too long to be trusted.".into());
        }
        // The address must be exactly a stealth address: the wallet's resolver also accepts
        // payment links that carry their own amount, and contact names.
        let plain = StealthMetaAddress::from_uri(&req.recipient)
            .is_some_and(|m| m.to_uri() == req.recipient);
        match self.resolve_target(&req.recipient, "") {
            Ok((_, None, _)) if plain => Ok(()),
            _ => Err("This site's payment address isn't one the wallet can pay.".into()),
        }
    }

    /// Pays `req` once. The challenge is written down as paid *before* the payment is sent, so
    /// nothing that happens afterwards (a lost answer, a retry, a replay) can pay it twice.
    fn micropass_pay(&mut self, req: &MicropassRequest, auto: bool, now: u64) -> String {
        let Some((mut seed, mut book, mut notebook)) = self.micropass_files() else {
            return refused("Unlock your wallet first, then try again.");
        };
        if let Err(why) = book.mark_used(&req.recipient, &req.challenge_id, req.expires_unix, now) {
            xcr_crypto::zeroize_bytes(&mut seed);
            return refused(why);
        }
        if book.save(&self.sidecar_path("micropass"), &seed).is_err() {
            xcr_crypto::zeroize_bytes(&mut seed);
            return refused("The wallet couldn't record this payment, so it didn't pay.");
        }
        // So is the spend, in the site's envelope if it has one: the month's budget is counted
        // before the money moves, never after, and a payment that then fails is taken out again.
        let envelope = envelope_name(&req.origin);
        let to = StealthMetaAddress::from_uri(&req.recipient)
            .map(|m| m.short_code())
            .unwrap_or_default();
        let in_envelope = notebook.envelope(&envelope).is_some();
        notebook.record_spend(
            &to,
            req.amount,
            in_envelope.then_some(envelope.as_str()),
            now,
            self.micropass_mainnet(),
        );
        if notebook
            .save(&self.sidecar_path("notebook"), &seed)
            .is_err()
        {
            xcr_crypto::zeroize_bytes(&mut seed);
            return refused("The wallet couldn't record this payment, so it didn't pay.");
        }
        let receipt = self.handle_pay(Some(req.amount), &req.challenge_id, &req.recipient);
        if !receipt.contains(r#""accepted":true"#) {
            notebook.spends.pop();
            let _ = notebook.save(&self.sidecar_path("notebook"), &seed);
            xcr_crypto::zeroize_bytes(&mut seed);
            let why = json_string_field(&receipt, "error")
                .unwrap_or_else(|| "the network refused the payment".to_owned());
            return format!(
                r#"{{"decision":"failed","error":"Not paid: {}. Ask the site for a new request."}}"#,
                json_escape(&why)
            );
        }
        xcr_crypto::zeroize_bytes(&mut seed);
        // The proof names the site's challenge and a random id of this payment: nothing of the
        // wallet's, and nothing that is the same from one payment to the next.
        let cred = Http402Credential {
            challenge_id: req.challenge_id.clone(),
            tx_id: Hash32(domain_hash("XCR.GW.MICROPASS.RECEIPT.V1", &[&os_random_32()]).0)
                .to_hex(),
            paid_bits: req.amount.bits(),
            resource: req.resource.clone(),
            expires_unix: req.expires_unix,
            mac_hex: req.mac_hex.clone(),
        };
        format!(
            r#"{{"decision":"paid","auto":{auto},"amount":"{}","authorization":"{}"}}"#,
            req.amount.format_symbolic(),
            json_escape(&cred.to_authorization_header()),
        )
    }

    /// Gives `origin` a budget: `monthly` XCR a month, `ceiling` XCR at once. A monthly budget
    /// of zero takes the site's budget away.
    pub(super) fn micropass_set_site(
        &mut self,
        origin: &str,
        monthly: &str,
        ceiling: &str,
    ) -> Result<(), String> {
        let origin = normalize_origin(origin)
            .ok_or("Enter the site's address, like https://news.example")?;
        let amount = |s: &str, what: &str| {
            parse_decimal_xcr(s.trim()).ok_or_else(|| format!("Enter {what} as an amount of XCR."))
        };
        let monthly = amount(monthly, "the monthly budget")?;
        let Some((mut seed, mut book, mut notebook)) = self.micropass_files() else {
            return Err("Unlock your wallet first.".into());
        };
        let envelope = envelope_name(&origin);
        if monthly.is_zero() {
            book.remove_site(&origin);
            notebook.remove_envelope(&envelope);
        } else {
            let ceiling = match amount(ceiling, "the most to pay at once") {
                Ok(c) => c,
                Err(e) => {
                    xcr_crypto::zeroize_bytes(&mut seed);
                    return Err(e);
                }
            };
            if ceiling.is_zero() || ceiling > monthly {
                xcr_crypto::zeroize_bytes(&mut seed);
                return Err(
                    "The most to pay at once must be above zero and no more than the monthly budget."
                        .into(),
                );
            }
            if let Err(e) = notebook.add_envelope(&envelope, Some(monthly)) {
                xcr_crypto::zeroize_bytes(&mut seed);
                return Err(e);
            }
            if let Err(e) = book.set_site(&origin, ceiling) {
                xcr_crypto::zeroize_bytes(&mut seed);
                return Err(e);
            }
        }
        let res = notebook
            .save(&self.sidecar_path("notebook"), &seed)
            .and_then(|()| book.save(&self.sidecar_path("micropass"), &seed))
            .map_err(|e| format!("Couldn't save the budget: {e}"));
        xcr_crypto::zeroize_bytes(&mut seed);
        res
    }

    /// `POST /api/micropass/site?origin=…&monthly=…&ceiling=…` from the wallet page.
    pub(super) fn handle_micropass_site(
        &mut self,
        origin: &str,
        monthly: &str,
        ceiling: &str,
    ) -> String {
        match self.micropass_set_site(origin, monthly, ceiling) {
            Ok(()) => r#"{"ok":true}"#.to_owned(),
            Err(why) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&why)),
        }
    }

    /// `GET /api/micropass/sites`: each site's budget and what it has had this month.
    pub(super) fn micropass_sites_json(&self) -> String {
        let Some((mut seed, book, notebook)) = self.micropass_files() else {
            return r#"{"locked":true,"sites":[]}"#.to_owned();
        };
        xcr_crypto::zeroize_bytes(&mut seed);
        let now = now_unix();
        let items: Vec<String> = book
            .sites
            .iter()
            .filter_map(|s| {
                let a = book.allowance(&notebook, &s.origin, now, self.micropass_mainnet())?;
                Some(format!(
                    r#"{{"origin":"{}","monthly":"{}","ceiling":"{}","spent_this_month":"{}","left_this_month":"{}"}}"#,
                    json_escape(&s.origin),
                    a.monthly_limit.format_symbolic(),
                    a.ceiling.format_symbolic(),
                    a.spent_this_month.format_symbolic(),
                    Amount::from_bits(
                        a.monthly_limit
                            .bits()
                            .saturating_sub(a.spent_this_month.bits())
                    )
                    .format_symbolic(),
                ))
            })
            .collect();
        format!(r#"{{"locked":false,"sites":[{}]}}"#, items.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn micropass_session_debug_redacts_token_and_page_and_drop_zeroizes() {
        let mut session = MicropassSession::new();
        let token_copy = session.token.clone();
        assert_eq!(token_copy.len(), 32);
        assert!(session.page.contains(&token_copy));

        let dbg = format!("{session:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains(&token_copy), "Debug leaked token: {dbg}");
        assert!(!dbg.contains("<!doctype"), "Debug leaked page HTML: {dbg}");

        session.clear_pending();
        drop(session);
    }
}
