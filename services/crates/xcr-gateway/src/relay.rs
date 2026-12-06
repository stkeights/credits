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

//! **Relay desk**: passes signed payments on to the network for wallets that can't reach it
//! themselves (`docs/OFFLINE.md`).
//!
//! - `POST /api/relay` takes a relayed payment (`xcrrelay1_…`), a payment made offline
//!   (`xcroffline1_…`), or numbered parts of either (`xcrpart1_…`, one or more per request, in
//!   any order: for example one text message each). The body is the text itself, or a form
//!   with a `Body` field, which is what SMS gateways post. Each complete code is checked (only
//!   correctly signed payments are passed on) and sent to the node.
//! - When the node can't be reached, gives no answer, or holds the payment for its next seal,
//!   the code is queued, on disk, and sent again every 30 seconds until the network has it or
//!   refuses it: store and forward. What each reply means is worked out by xcr-core
//!   ([`RelayOutcome`]) from the kind of reply and where the payment stands on the network,
//!   never from the reply's words.
//! - `GET /api/relay-status?id=<64 hex>` says where a payment stands ([`relay_state`]): settled,
//!   held (an offline payment the network keeps until its allowance closes) or not there yet.
//!
//! The desk holds no keys and can't change anything it forwards: the payment is signed in full,
//! and a changed byte makes the network refuse it. Anyone may post to it, so it is exempt from
//! the gateway's cross-site checks; it spends nothing of the gateway's own.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_sdk::text_parts::{PartCollector, PartProgress, parse_part};
use xcr_types::Hash32;
use xcr_wallet::offline::{
    RelayOutcome, RelayRequest, RelayState, is_settled, read_relay_code, relay_state, submit_relay,
};

use crate::server::{Incoming, Intake};
use crate::{json_escape, percent_decode, query_param};

/// Maximum whitespace-separated relay items (codes or parts) accepted in one `POST /api/relay`.
pub const MAX_RELAY_BATCH_ITEMS: usize = 4;
/// Codes being joined from parts at once; the oldest is dropped beyond this.
const MAX_PARTIAL_CODES: usize = 512;
/// Parts of a code that haven't all arrived within this are dropped.
const PARTIAL_CODE_TTL_SECS: u64 = 86_400;
/// Most codes waiting for the node.
const MAX_QUEUED: usize = 4_096;
/// Payments passed on that the desk remembers, so their status can be looked up where the
/// network keeps it (an offline payment is a claim against its allowance, not a transaction).
const MAX_REMEMBERED: usize = 4_096;
/// How long a passed-on payment is remembered for status lookups.
const REMEMBER_SECS: u64 = 7 * 86_400;
const SUBMIT_TIMEOUT: Duration = Duration::from_millis(1_500);
const MAX_RELAY_POST_TIMEOUT: Duration = Duration::from_secs(4);
const RETRY_EVERY: Duration = Duration::from_secs(30);

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What happened to one code posted to the desk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeskResult {
    /// The network took it: settled, or an offline payment paid.
    Accepted {
        tx_id: Hash32,
        message: String,
    },
    /// An offline payment the network recorded but holds until its allowance closes, because
    /// the payer signed the same money twice.
    Held {
        tx_id: Hash32,
    },
    /// The network had it already: someone passed it on first.
    AlreadySettled {
        tx_id: Hash32,
    },
    /// The network holds it for its next seal; the desk sends it again until it settles.
    Pending {
        tx_id: Hash32,
    },
    Refused {
        tx_id: Hash32,
        message: String,
    },
    /// The network can't be reached; queued.
    Queued {
        tx_id: Hash32,
    },
    /// The node was reached but said nothing about the payment; queued.
    NoAnswer {
        tx_id: Hash32,
    },
    WaitingForParts {
        have: usize,
        of: usize,
    },
    Invalid(String),
}

impl DeskResult {
    fn to_json(&self) -> String {
        match self {
            Self::Accepted { tx_id, message } => format!(
                r#"{{"status":"accepted","tx_id":"{}","message":"{}"}}"#,
                tx_id.to_hex(),
                json_escape(message)
            ),
            Self::Held { tx_id } => format!(
                r#"{{"status":"held","tx_id":"{}","message":"the network holds this offline payment until its allowance closes, because the payer signed the same money twice"}}"#,
                tx_id.to_hex()
            ),
            Self::AlreadySettled { tx_id } => format!(
                r#"{{"status":"already_settled","tx_id":"{}","message":"the network already has this payment"}}"#,
                tx_id.to_hex()
            ),
            Self::Pending { tx_id } => format!(
                r#"{{"status":"pending","tx_id":"{}","message":"the network will run it at its next seal; it will be sent again until it settles"}}"#,
                tx_id.to_hex()
            ),
            Self::NoAnswer { tx_id } => format!(
                r#"{{"status":"queued","tx_id":"{}","message":"the network gave no answer about this payment; it will be sent again"}}"#,
                tx_id.to_hex()
            ),
            Self::Refused { tx_id, message } => format!(
                r#"{{"status":"refused","tx_id":"{}","message":"{}"}}"#,
                tx_id.to_hex(),
                json_escape(message)
            ),
            Self::Queued { tx_id } => format!(
                r#"{{"status":"queued","tx_id":"{}","message":"the network can't be reached; it will be sent as soon as it can"}}"#,
                tx_id.to_hex()
            ),
            Self::WaitingForParts { have, of } => {
                format!(r#"{{"status":"waiting_for_parts","have":{have},"of":{of}}}"#)
            }
            Self::Invalid(m) => format!(r#"{{"status":"invalid","message":"{}"}}"#, json_escape(m)),
        }
    }
}

/// Pre-validates a relay code's prefix, hex payload, wire frame, and cryptographic signature
/// locally before any node RPC is attempted.
fn prevalidate_relay_code(code: &str) -> Result<(String, RelayRequest), String> {
    let trimmed = code.trim();
    let payload = trimmed
        .strip_prefix("xcrrelay1_")
        .or_else(|| trimmed.strip_prefix("xcroffline1_"))
        .ok_or_else(|| "relay code must start with xcrrelay1_ or xcroffline1_".to_owned())?;
    if payload.is_empty()
        || !payload
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err("malformed payload encoding in relay code".to_owned());
    }
    let req = read_relay_code(trimmed)?;
    Ok((trimmed.to_owned(), req))
}

/// The desk's state: codes being joined and codes waiting for the node.
pub struct RelayDesk {
    node: SocketAddr,
    partial: BTreeMap<String, (PartCollector, u64)>,
    /// Pre-validated queued entries: `(raw_code, parsed_request)`.
    queue: Vec<(String, RelayRequest)>,
    queue_path: Option<PathBuf>,
    /// Payments passed on lately, by id, with when: for [`Self::status_json`].
    remembered: BTreeMap<Hash32, (RelayRequest, u64)>,
}

impl RelayDesk {
    /// A desk forwarding to `node`. With `queue_path`, codes waiting for the node survive a
    /// restart.
    pub fn new(node: SocketAddr, queue_path: Option<PathBuf>) -> Self {
        let queue = queue_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|s| {
                s.lines()
                    .filter(|l| !l.trim().is_empty())
                    .filter_map(|l| prevalidate_relay_code(l).ok())
                    .take(MAX_QUEUED)
                    .collect()
            })
            .unwrap_or_default();
        Self {
            node,
            partial: BTreeMap::new(),
            queue,
            queue_path,
            remembered: BTreeMap::new(),
        }
    }

    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    fn save_queue(&self) {
        if let Some(p) = &self.queue_path {
            let tmp = p.with_extension("tmp");
            let joined = self
                .queue
                .iter()
                .map(|(code, _)| code.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            if fs::write(&tmp, joined).is_ok() {
                let _ = fs::rename(&tmp, p);
            }
        }
    }

    /// Handles one posted body: at most [`MAX_RELAY_BATCH_ITEMS`] codes/parts, pre-validating
    /// all hex/wire frames before any `rpc_call`, and bounding total request time to `<= 5s`.
    pub fn post(&mut self, body: &str) -> Vec<DeskResult> {
        let text = form_body_text(body);
        let pieces: Vec<&str> = text.split_whitespace().collect();
        if pieces.is_empty() {
            return vec![DeskResult::Invalid("nothing to pass on".into())];
        }
        if pieces.len() > MAX_RELAY_BATCH_ITEMS {
            return vec![DeskResult::Invalid(format!(
                "relay batch exceeds maximum of {MAX_RELAY_BATCH_ITEMS} items per request"
            ))];
        }
        let now = now_unix();
        self.partial
            .retain(|_, (_, t)| now.saturating_sub(*t) < PARTIAL_CODE_TTL_SECS);

        enum Staged {
            Immediate(DeskResult),
            Forward(String, Box<RelayRequest>),
        }

        let mut staged: Vec<Staged> = Vec::with_capacity(pieces.len());
        let mut seen_tx_ids = BTreeSet::new();

        // Phase 1: Assemble parts and pre-validate every complete code BEFORE any network RPC.
        for piece in pieces {
            if let Some(part) = parse_part(piece) {
                if !self.partial.contains_key(&part.id) && self.partial.len() >= MAX_PARTIAL_CODES {
                    let oldest = self
                        .partial
                        .iter()
                        .min_by_key(|(_, (_, t))| *t)
                        .map(|(k, _)| k.clone());
                    if let Some(k) = oldest {
                        self.partial.remove(&k);
                    }
                }
                let entry = self
                    .partial
                    .entry(part.id.clone())
                    .or_insert_with(|| (PartCollector::new(), now));
                entry.1 = now;
                match entry.0.add(piece) {
                    PartProgress::Complete(code) => {
                        self.partial.remove(&part.id);
                        match prevalidate_relay_code(&code) {
                            Ok((clean, req)) => {
                                if seen_tx_ids.insert(req.tx_id) {
                                    staged.push(Staged::Forward(clean, Box::new(req)));
                                }
                            }
                            Err(e) => staged.push(Staged::Immediate(DeskResult::Invalid(e))),
                        }
                    }
                    PartProgress::Partial { have, count } => {
                        staged.push(Staged::Immediate(DeskResult::WaitingForParts {
                            have,
                            of: count,
                        }))
                    }
                    PartProgress::Whole(code) => match prevalidate_relay_code(&code) {
                        Ok((clean, req)) => {
                            if seen_tx_ids.insert(req.tx_id) {
                                staged.push(Staged::Forward(clean, Box::new(req)));
                            }
                        }
                        Err(e) => staged.push(Staged::Immediate(DeskResult::Invalid(e))),
                    },
                }
            } else {
                match prevalidate_relay_code(piece) {
                    Ok((clean, req)) => {
                        if seen_tx_ids.insert(req.tx_id) {
                            staged.push(Staged::Forward(clean, Box::new(req)));
                        }
                    }
                    Err(e) => staged.push(Staged::Immediate(DeskResult::Invalid(e))),
                }
            }
        }

        // If any item failed pre-validation and none succeeded as valid whole codes, return early
        // without issuing any node RPCs; even in mixed batches, reject invalid batches cleanly
        // before touching the node.
        if staged
            .iter()
            .any(|s| matches!(s, Staged::Immediate(DeskResult::Invalid(_))))
        {
            return staged
                .into_iter()
                .map(|s| match s {
                    Staged::Immediate(r) => r,
                    Staged::Forward(_, _) => {
                        DeskResult::Invalid("batch aborted due to invalid item in request".into())
                    }
                })
                .collect();
        }

        // Phase 2: Forward pre-validated requests within the strict total request deadline (<= 4s).
        let deadline = Instant::now() + MAX_RELAY_POST_TIMEOUT;
        let mut out = Vec::with_capacity(staged.len());
        for item in staged {
            match item {
                Staged::Immediate(r) => out.push(r),
                Staged::Forward(clean, req) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    out.push(self.forward_validated(clean, *req, remaining));
                }
            }
        }

        if out.is_empty() {
            out.push(DeskResult::Invalid("nothing to pass on".into()));
        }
        // Only the latest progress of each code matters to the sender.
        let mut compact: Vec<DeskResult> = Vec::new();
        for r in out {
            if matches!(r, DeskResult::WaitingForParts { .. })
                && matches!(compact.last(), Some(DeskResult::WaitingForParts { .. }))
            {
                compact.pop();
            }
            compact.push(r);
        }
        compact
    }

    fn forward_validated(
        &mut self,
        code: String,
        r: RelayRequest,
        remaining_budget: Duration,
    ) -> DeskResult {
        let call_timeout = remaining_budget.min(SUBMIT_TIMEOUT);
        let outcome = if call_timeout.is_zero() {
            RelayOutcome::Unreachable { tx_id: r.tx_id }
        } else {
            submit_relay(self.node, &r, call_timeout)
        };
        if outcome.try_again_later() {
            let already_queued = self.queue.iter().any(|(_, q)| q.tx_id == r.tx_id);
            if !already_queued && self.queue.len() < MAX_QUEUED {
                self.queue.push((code, r.clone()));
                self.save_queue();
            }
        }
        self.remember(r);
        match outcome {
            RelayOutcome::Accepted { tx_id, message } => DeskResult::Accepted { tx_id, message },
            RelayOutcome::Held { tx_id } => DeskResult::Held { tx_id },
            RelayOutcome::AlreadySettled { tx_id } => DeskResult::AlreadySettled { tx_id },
            RelayOutcome::Pending { tx_id } => DeskResult::Pending { tx_id },
            RelayOutcome::Refused { tx_id, message } => DeskResult::Refused { tx_id, message },
            RelayOutcome::Unreachable { tx_id } => DeskResult::Queued { tx_id },
            RelayOutcome::NoAnswer { tx_id } => DeskResult::NoAnswer { tx_id },
        }
    }

    /// Keeps `r` for status lookups, forgetting old entries and, past [`MAX_REMEMBERED`], the
    /// oldest.
    fn remember(&mut self, r: RelayRequest) {
        let now = now_unix();
        self.remembered
            .retain(|_, (_, t)| now.saturating_sub(*t) < REMEMBER_SECS);
        if !self.remembered.contains_key(&r.tx_id) && self.remembered.len() >= MAX_REMEMBERED {
            let oldest = self
                .remembered
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.remembered.remove(&k);
            }
        }
        self.remembered.insert(r.tx_id, (r, now));
    }

    /// Sends queued codes again, in order. A code stays queued while the network can't be
    /// reached, gives no answer, or holds it for its next seal ([`RelayOutcome::try_again_later`]);
    /// it leaves the queue once the network has it or refuses it. Stops at the first code that
    /// can't reach the node. Returns how many left the queue.
    pub fn retry_queue(&mut self) -> usize {
        let mut done = 0;
        let mut keep = Vec::with_capacity(self.queue.len());
        let mut waiting = std::mem::take(&mut self.queue).into_iter();
        for (code, r) in waiting.by_ref() {
            let outcome = submit_relay(self.node, &r, SUBMIT_TIMEOUT);
            self.remember(r.clone());
            if outcome.try_again_later() {
                keep.push((code, r));
                if matches!(outcome, RelayOutcome::Unreachable { .. }) {
                    break;
                }
            } else {
                done += 1;
            }
        }
        keep.extend(waiting);
        self.queue = keep;
        if done > 0 {
            self.save_queue();
        }
        done
    }

    /// `{"id":…,"settled":true|false|null,"held":true|false,"queued":…}`. A payment this desk
    /// passed on is looked for where the network keeps it ([`relay_state`]): a relayed payment
    /// on the ledger, an offline payment in its allowance's record, where it may be `held`. Any
    /// other id is looked up as a transaction. `settled` is `null` when the node can't be
    /// reached.
    pub fn status_json(&self, id_hex: &str) -> String {
        let Some(id) = xcr_sdk::hex_decode_array::<32>(id_hex.trim()).map(Hash32::from_bytes)
        else {
            return r#"{"error":"id must be 64 hex characters"}"#.to_owned();
        };
        let queued_request = self
            .queue
            .iter()
            .find(|(_, r)| r.tx_id == id)
            .map(|(_, r)| r.clone());
        let queued = queued_request.is_some();
        let known = queued_request.or_else(|| self.remembered.get(&id).map(|(r, _)| r.clone()));
        let state = match &known {
            Some(r) => relay_state(self.node, r),
            None => is_settled(self.node, &id).map(|settled| {
                if settled {
                    RelayState::Settled
                } else {
                    RelayState::NotThere
                }
            }),
        };
        let (settled, held) = match state {
            Some(RelayState::Settled) => ("true", false),
            Some(RelayState::Held) => ("false", true),
            Some(RelayState::NotThere) => ("false", false),
            None => ("null", false),
        };
        format!(
            r#"{{"id":"{}","settled":{settled},"held":{held},"queued":{queued}}}"#,
            id.to_hex()
        )
    }
}

/// The text of a posted body: a form's `Body` field (as SMS gateways post), or the raw body.
pub fn form_body_text(body: &str) -> String {
    let b = body.trim();
    let field = b.split('&').find_map(|kv| {
        kv.strip_prefix("Body=")
            .or_else(|| kv.strip_prefix("body="))
    });
    match field {
        Some(v) => percent_decode(&v.replace('+', " ")),
        None => b.to_owned(),
    }
}

/// Answers the relay routes; `None` for any other path.
pub fn handle(
    desk: &Mutex<RelayDesk>,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
) -> Option<(&'static str, String)> {
    let mut d = desk.lock().unwrap_or_else(|e| e.into_inner());
    match (method, path) {
        ("POST", "/api/relay") => {
            let results = d.post(body);
            let refused_all = results.iter().all(|r| matches!(r, DeskResult::Invalid(_)));
            let json = format!(
                r#"{{"results":[{}]}}"#,
                results
                    .iter()
                    .map(DeskResult::to_json)
                    .collect::<Vec<_>>()
                    .join(",")
            );
            Some((
                if refused_all {
                    "400 Bad Request"
                } else {
                    "200 OK"
                },
                json,
            ))
        }
        ("GET", "/api/relay-status") => {
            let id = query_param(query, "id")
                .map(percent_decode)
                .unwrap_or_default();
            Some(("200 OK", d.status_json(&id)))
        }
        _ => None,
    }
}

/// Starts the thread that sends queued codes again every 30 seconds.
pub fn spawn_retry_thread(desk: Arc<Mutex<RelayDesk>>) {
    let _ = thread::Builder::new()
        .name("xcr-relay-retry".into())
        .spawn(move || {
            loop {
                thread::sleep(RETRY_EVERY);
                let mut d = desk.lock().unwrap_or_else(|e| e.into_inner());
                if d.queued() > 0 {
                    d.retry_queue();
                }
            }
        });
}

/// Runs a relay-only gateway: just the relay routes, forwarding to `node`, with its queue in
/// `data_dir`. Needs no wallet.
pub fn serve_relay(
    listener: TcpListener,
    node: SocketAddr,
    data_dir: &std::path::Path,
) -> io::Result<()> {
    fs::create_dir_all(data_dir)?;
    let desk = Arc::new(Mutex::new(RelayDesk::new(
        node,
        Some(data_dir.join("relay-queue.txt")),
    )));
    spawn_retry_thread(Arc::clone(&desk));
    let intake = Intake::start(listener, 64 * 1024)?;
    loop {
        let Incoming {
            request: req_text,
            mut conn,
            ..
        } = intake.next();
        let first_line = req_text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let target = parts.next().unwrap_or("/");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let (status, json) = handle(&desk, method, path, query, body).unwrap_or((
            "404 Not Found",
            r#"{"error":"this gateway only relays payments: POST /api/relay, GET /api/relay-status?id="}"#.to_owned(),
        ));
        conn.respond(status, "application/json", "", json.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_bodies_from_sms_gateways_are_read() {
        assert_eq!(
            form_body_text("From=%2B4412&Body=xcrpart1_ab+cd&To=1"),
            "xcrpart1_ab cd"
        );
        assert_eq!(form_body_text("  xcrrelay1_abc \n"), "xcrrelay1_abc");
    }

    #[test]
    fn junk_is_refused_and_parts_wait_for_the_rest() {
        let mut d = RelayDesk::new("127.0.0.1:9".parse().unwrap(), None);
        assert!(matches!(d.post("hello")[0], DeskResult::Invalid(_)));
        let parts = xcr_sdk::text_parts::split_into_parts(&"A".repeat(1_000), 300).unwrap();
        assert_eq!(
            d.post(&parts[1]),
            vec![DeskResult::WaitingForParts { have: 1, of: 4 }]
        );
        // Complete, but not a payment: refused, not queued.
        let res = d.post(&format!("{} {} {}", parts[0], parts[2], parts[3]));
        assert!(
            matches!(res.last(), Some(DeskResult::Invalid(_))),
            "{res:?}"
        );
        assert_eq!(d.queued(), 0);
    }

    #[test]
    fn relay_caps_batch_size_at_four_and_bounds_blackhole_timeout_under_five_seconds() {
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();
        let mut d = RelayDesk::new(blackhole_addr, None);

        // 5 items (> MAX_RELAY_BATCH_ITEMS = 4) rejected immediately with zero RPC delay.
        let t0 = Instant::now();
        let res = d.post("xcrrelay1_00 xcrrelay1_01 xcrrelay1_02 xcrrelay1_03 xcrrelay1_04");
        assert!(t0.elapsed() < Duration::from_millis(200));
        assert!(
            matches!(res.as_slice(), [DeskResult::Invalid(m)] if m.contains("maximum of 4")),
            "{res:?}"
        );

        // Invalid hex/wire frames fail pre-validation immediately before any UDP packet is sent.
        let t1 = Instant::now();
        let bad = d.post("xcrrelay1_deadbeef xcrrelay1_zz");
        assert!(t1.elapsed() < Duration::from_millis(200));
        assert!(bad.iter().all(|r| matches!(r, DeskResult::Invalid(_))));
        let mut probe = [0u8; 16];
        blackhole.set_nonblocking(true).unwrap();
        assert!(
            blackhole.recv_from(&mut probe).is_err(),
            "no RPC should be sent when pre-validation fails"
        );

        // Even 4 distinct valid signed relay codes against a silent blackhole finish in <= 5s total.
        xcr_wallet::set_cli_network(xcr_consensus::NetworkProfile::LocalDevnet);
        let mut codes = Vec::new();
        for idx in 0..4u8 {
            let sender_seed = xcr_wallet::cli_keys_seed(&[0x30 + idx; 32]);
            let rcpt_addr =
                xcr_sdk::account_keypair(&xcr_wallet::cli_keys_seed(&[0x80 + idx; 32])).address();
            let ctx = xcr_wallet::offline::OfflineCtx {
                seed: Some(sender_seed),
                node: "127.0.0.1:9".parse().unwrap(),
                dir: &std::env::temp_dir(),
                network: "practice",
                now_unix: 1_800_000_000,
            };
            let mut view = xcr_wallet::offline::OfflineView::default();
            xcr_wallet::offline::run(
                xcr_wallet::offline::OfflineAction::SignForRelay {
                    to: xcr_wallet::offline::offline_receive_link(&rcpt_addr, None),
                    amount: xcr_types::Amount::from_credits(1).unwrap(),
                },
                &ctx,
                &mut view,
            )
            .unwrap();
            codes.push(view.relay_code.unwrap().text);
        }
        let batch4 = codes.join(" ");
        let t2 = Instant::now();
        let queued_res = d.post(&batch4);
        let elapsed = t2.elapsed();
        assert!(
            elapsed <= Duration::from_secs(5),
            "4-item relay batch took {elapsed:?} (> 5s)"
        );
        assert_eq!(queued_res.len(), 4);
        assert_eq!(d.queued(), 4);
    }
}
