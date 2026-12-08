// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! **Relay desk (`tx_broadcaster`)**: keyless public store-and-forward transaction broadcaster
//! (`POST /api/relay`, `GET /api/relay-status`) for wallets without direct network reachability.
//!
//! Security invariant: this crate holds **zero keys** and has **zero dependency on `xcr-wallet`**.
//! Every submitted `xcrrelay1_…` or `xcroffline1_…` payload is cryptographically verified locally
//! before any node RPC or disk persistence occurs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_contracts::offline_allowance::OfflinePayment;
use xcr_crypto::Signature;
use xcr_http_kit::{Incoming, Intake, json_escape, percent_decode, query_param};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::Hash32;
use xcr_sdk::multipart_qr::{PartCollector, PartProgress, parse_part};
use xcr_sdk::parallel_lane_pay_digest;

/// Maximum whitespace-separated relay items (codes or parts) accepted in one `POST /api/relay`.
pub const MAX_RELAY_BATCH_ITEMS: usize = 4;
/// Codes being joined from parts at once; the oldest is dropped beyond this.
const MAX_PARTIAL_CODES: usize = 512;
/// Parts of a code that haven't all arrived within this are dropped.
const PARTIAL_CODE_TTL_SECS: u64 = 86_400;
/// Most codes waiting for the node.
const MAX_QUEUED: usize = 4_096;
/// Payments passed on that the desk remembers for status lookups.
const MAX_REMEMBERED: usize = 4_096;
/// How long a passed-on payment is remembered for status lookups.
const REMEMBER_SECS: u64 = 7 * 86_400;
const SUBMIT_TIMEOUT: Duration = Duration::from_millis(1_500);
const MAX_RELAY_POST_TIMEOUT: Duration = Duration::from_secs(4);
const RETRY_EVERY: Duration = Duration::from_secs(30);

const ALL_NETWORKS: [NetworkProfile; 3] = [
    NetworkProfile::Mainnet,
    NetworkProfile::TestnetBeta,
    NetworkProfile::LocalDevnet,
];

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Decodes unpadded (or `=`-padded) URL-safe base64 (`A-Za-z0-9-_`).
pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let s = input.trim_end_matches('=');
    if s.is_empty() || s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

/// Encodes `bytes` as URL-safe base64 without padding (`A-Za-z0-9-_`).
pub fn base64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n =
            (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8) | u32::from(bytes[i + 2]);
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(ALPHABET[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = u32::from(bytes[i]) << 16;
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8);
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

#[derive(Clone, Debug)]
struct RelayRequest {
    tx_id: Hash32,
    allowance_id: Option<Hash32>,
    request: NodeRpcRequest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayState {
    Settled,
    Held,
    NotThere,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RelayOutcome {
    Accepted { tx_id: Hash32, message: String },
    Held { tx_id: Hash32 },
    AlreadySettled { tx_id: Hash32 },
    Pending { tx_id: Hash32 },
    Refused { tx_id: Hash32, message: String },
    Unreachable { tx_id: Hash32 },
    NoAnswer { tx_id: Hash32 },
}

impl RelayOutcome {
    fn try_again_later(&self) -> bool {
        matches!(
            self,
            Self::Pending { .. } | Self::Unreachable { .. } | Self::NoAnswer { .. }
        )
    }
}

fn verify_parallel_lane_request(req: NodeRpcRequest) -> Result<RelayRequest, String> {
    let NodeRpcRequest::ParallelLanePay {
        tx_id,
        sender,
        sender_pubkey,
        recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
        ref signature_bytes,
    } = req
    else {
        return Err("relay payload is not a ParallelLanePay request".to_owned());
    };
    if amount.is_zero() || !(1..=10_000).contains(&lane_id) {
        return Err("relayed payment requires lane_id in 1..=10000 and amount > 0".to_owned());
    }
    if sender_pubkey.to_address() != sender {
        return Err("sender public key does not match sender address".to_owned());
    }
    let sig = Signature::from_bytes(signature_bytes)
        .ok_or_else(|| "malformed hybrid signature in relayed payment".to_owned())?;
    let domain_matches = ALL_NETWORKS.iter().any(|net| {
        parallel_lane_pay_digest(
            &net.chain_domain(),
            &sender,
            &recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
        ) == tx_id
    });
    if !domain_matches || !sender_pubkey.verify(tx_id.as_bytes(), &sig) {
        return Err("invalid cryptographic signature on relayed payment".to_owned());
    }
    Ok(RelayRequest {
        tx_id,
        allowance_id: None,
        request: req,
    })
}

fn verify_offline_payment_bytes(
    payment_bytes: Vec<u8>,
    recipient_pubkey: Option<xcr_crypto::PublicKey>,
) -> Result<RelayRequest, String> {
    let payment = OfflinePayment::decode(&payment_bytes)
        .ok_or_else(|| "That offline payment is incomplete or damaged.".to_owned())?;
    if payment.amount.is_zero() {
        return Err("offline payment amount must be > 0".to_owned());
    }
    if payment.terms.owner_pubkey.to_address() != payment.terms.owner {
        return Err("offline allowance owner key mismatch".to_owned());
    }
    if let Some(pk) = &recipient_pubkey
        && pk.to_address() != payment.recipient
    {
        return Err("offline recipient public key mismatch".to_owned());
    }
    let matched_net = ALL_NETWORKS
        .iter()
        .copied()
        .find(|net| payment.verify_signature(&net.chain_domain()))
        .ok_or_else(|| "invalid cryptographic signature on offline payment".to_owned())?;
    let chain = matched_net.chain_domain();
    let tx_id = payment.payment_id(&chain);
    let allowance_id = payment.terms.id(&chain);
    Ok(RelayRequest {
        tx_id,
        allowance_id: Some(allowance_id),
        request: NodeRpcRequest::ClaimOfflinePayment {
            payment_bytes,
            recipient_pubkey,
        },
    })
}

fn read_relay_code(code: &str) -> Result<RelayRequest, String> {
    let trimmed = code.trim();
    if let Some(b64) = trimmed.strip_prefix("xcrrelay1_") {
        let raw = base64url_decode(b64)
            .ok_or_else(|| "malformed base64url payload in xcrrelay1_ code".to_owned())?;
        let req = NodeRpcRequest::decode(&raw)
            .ok_or_else(|| "That relayed payment is incomplete or damaged.".to_owned())?;
        return verify_parallel_lane_request(req);
    }
    if let Some(b64) = trimmed.strip_prefix("xcroffline1_") {
        let raw = base64url_decode(b64)
            .ok_or_else(|| "malformed base64url payload in xcroffline1_ code".to_owned())?;
        if let Some(NodeRpcRequest::ClaimOfflinePayment {
            payment_bytes,
            recipient_pubkey,
        }) = NodeRpcRequest::decode(&raw)
        {
            return verify_offline_payment_bytes(payment_bytes, recipient_pubkey);
        }
        return verify_offline_payment_bytes(raw, None);
    }
    Err("relay code must start with xcrrelay1_ or xcroffline1_".to_owned())
}

fn is_settled(node: SocketAddr, id: &Hash32) -> Option<bool> {
    match rpc_call(
        node,
        &NodeRpcRequest::InspectQuery { query: id.to_hex() },
        SUBMIT_TIMEOUT,
    ) {
        Ok(NodeRpcResponse::InspectResult { kind, .. }) => Some(kind == 2),
        Ok(_) => Some(false),
        Err(_) => None,
    }
}

fn relay_state(node: SocketAddr, r: &RelayRequest) -> Option<RelayState> {
    let Some(allowance_id) = r.allowance_id else {
        return is_settled(node, &r.tx_id).map(|settled| {
            if settled {
                RelayState::Settled
            } else {
                RelayState::NotThere
            }
        });
    };
    let Ok(NodeRpcResponse::OfflineAllowanceStates { states }) = rpc_call(
        node,
        &NodeRpcRequest::GetOfflineAllowances {
            allowance_ids: vec![allowance_id],
        },
        SUBMIT_TIMEOUT,
    ) else {
        return None;
    };
    let Some(allowance) = states
        .into_iter()
        .find(|s| s.allowance_id == allowance_id && s.found)
    else {
        return Some(RelayState::NotThere);
    };
    let Some(claim) = allowance
        .claims
        .into_iter()
        .find(|c| c.payment_id == r.tx_id)
    else {
        return Some(RelayState::NotThere);
    };
    if !claim.paid.is_zero() || claim.status == 1 || allowance.closed {
        Some(RelayState::Settled)
    } else if allowance.double_spent || claim.status == 2 {
        Some(RelayState::Held)
    } else {
        Some(RelayState::NotThere)
    }
}

fn submit_relay(node: SocketAddr, r: &RelayRequest, timeout: Duration) -> RelayOutcome {
    let tx_id = r.tx_id;
    let resp = match rpc_call(node, &r.request, timeout) {
        Ok(resp) => resp,
        Err(_) => return RelayOutcome::Unreachable { tx_id },
    };
    match resp {
        NodeRpcResponse::FastPayReceipt {
            accepted: true,
            message,
            ..
        } => {
            if message.contains("queued") || message.contains("next seal") {
                RelayOutcome::Pending { tx_id }
            } else {
                RelayOutcome::Accepted { tx_id, message }
            }
        }
        NodeRpcResponse::FastPayReceipt {
            accepted: false,
            message,
            ..
        } => {
            if is_settled(node, &tx_id) == Some(true) {
                RelayOutcome::AlreadySettled { tx_id }
            } else {
                RelayOutcome::Refused { tx_id, message }
            }
        }
        NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        } => match relay_state(node, r) {
            Some(RelayState::Held) => RelayOutcome::Held { tx_id },
            Some(RelayState::Settled) => {
                if message.contains("already") {
                    RelayOutcome::AlreadySettled { tx_id }
                } else {
                    RelayOutcome::Accepted { tx_id, message }
                }
            }
            Some(RelayState::NotThere) => RelayOutcome::Pending { tx_id },
            None => RelayOutcome::Accepted { tx_id, message },
        },
        NodeRpcResponse::ContractReceipt {
            accepted: false,
            message,
            ..
        } => match relay_state(node, r) {
            Some(RelayState::Settled) => RelayOutcome::AlreadySettled { tx_id },
            Some(RelayState::Held) => RelayOutcome::Held { tx_id },
            _ => RelayOutcome::Refused { tx_id, message },
        },
        _ => match relay_state(node, r) {
            Some(RelayState::Settled) => RelayOutcome::AlreadySettled { tx_id },
            Some(RelayState::Held) => RelayOutcome::Held { tx_id },
            _ => RelayOutcome::NoAnswer { tx_id },
        },
    }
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
    pub fn to_json(&self) -> String {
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

/// Pre-validates a relay code's prefix, payload encoding, wire frame, and cryptographic signature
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
    /// all frames before any `rpc_call`, and bounding total request time to `<= 5s`.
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

    /// Sends queued codes again, in order. Returns how many left the queue.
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

    /// `{"id":…,"settled":true|false|null,"held":true|false,"queued":…}`.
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
    use xcr_primitives::Amount;

    fn make_signed_relay_code(
        sender_seed: &[u8; 32],
        rcpt_seed: &[u8; 32],
        lane_id: u32,
    ) -> String {
        let recipient = xcr_sdk::account_keypair(rcpt_seed).address();
        let amount = Amount::from_credits(1).unwrap();
        let fee = Amount::from_bits(10);
        let chain = NetworkProfile::LocalDevnet.chain_domain();
        let (sender, sender_pubkey, tx_id, signature_bytes) = xcr_sdk::sign_parallel_lane_pay(
            &chain,
            sender_seed,
            &recipient,
            lane_id,
            0,
            amount,
            fee,
        )
        .unwrap();
        let req = NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            sender_pubkey,
            recipient,
            lane_id,
            lane_seq: 0,
            amount,
            fee,
            signature_bytes,
        };
        format!("xcrrelay1_{}", base64url_encode(&req.encode()))
    }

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
        let parts = xcr_sdk::multipart_qr::split_into_parts(&"A".repeat(1_000), 300).unwrap();
        assert_eq!(
            d.post(&parts[1]),
            vec![DeskResult::WaitingForParts { have: 1, of: 4 }]
        );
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

        let t0 = Instant::now();
        let res = d.post("xcrrelay1_00 xcrrelay1_01 xcrrelay1_02 xcrrelay1_03 xcrrelay1_04");
        assert!(t0.elapsed() < Duration::from_millis(200));
        assert!(
            matches!(res.as_slice(), [DeskResult::Invalid(m)] if m.contains("maximum of 4")),
            "{res:?}"
        );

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

        let mut codes = Vec::new();
        for idx in 0..4u8 {
            codes.push(make_signed_relay_code(
                &[0x30 + idx; 32],
                &[0x80 + idx; 32],
                u32::from(idx) + 1,
            ));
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
        assert_eq!(d.queued(), 4, "{queued_res:?}");
    }
}
