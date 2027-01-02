// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! **Relay desk (`tx_broadcaster`)**: keyless public store-and-forward transaction broadcaster
//! (`POST /api/relay`, `GET /api/relay-status`) for wallets without direct network reachability.
//!
//! Security invariant: this crate holds **zero keys** and has **zero dependency on `xcr-wallet`**.
//! Every submitted `xcrrelay1_…` or `xcroffline1_…` payload is cryptographically verified locally
//! before any node RPC or disk persistence occurs.
//!
//! # Post-Launch Change Impact: `[INTEROP-FROZEN]`
//!
//! Changing `xcrrelay1_` / `xcroffline1_` payload codecs, multipart QR framing, or the
//! `POST /api/relay` and `GET /api/relay-status` HTTP wire contract breaks offline/air-gapped
//! wallet relay interoperability. See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_consensus::NetworkProfile;
use xcr_contracts::gateway_interop::{
    MAX_RELAY_BATCH_ITEMS as PROTOCOL_MAX_RELAY_BATCH_ITEMS, RelayEnvelopeKind,
    decode_relay_envelope,
};
use xcr_contracts::offline_allowance::OfflinePayment;
use xcr_crypto::Signature;
use xcr_http_kit::{
    GatewayMetrics, Incoming, Intake, PROMETHEUS_CONTENT_TYPE, ShutdownSignal, healthz_json,
    json_escape, log_event, metrics_env_enabled, percent_decode, query_param,
};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::Hash32;
use xcr_sdk::multipart_qr::{PartCollector, PartProgress, parse_part};
use xcr_sdk::parallel_lane_pay_digest;

/// Maximum whitespace-separated relay items (codes or parts) accepted in one `POST /api/relay`.
pub const MAX_RELAY_BATCH_ITEMS: usize = PROTOCOL_MAX_RELAY_BATCH_ITEMS;
/// Maximum HTTP request size (`256 KiB`) accepted by [`serve_relay`] so batches of `>= 2`
/// `SLH-DSA-256s` relay codes or `~120 KiB` metered cheque / fee-cover payloads succeed cleanly.
pub const MAX_RELAY_HTTP_REQUEST_BYTES: usize = 256 * 1024;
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

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Decodes unpadded (or `=`-padded) URL-safe base64 (`A-Za-z0-9-_`), delegating to
/// [`xcr_codec::base64url::b64url_decode`].
pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let s = input.trim_end_matches('=');
    if s.is_empty() {
        return None;
    }
    xcr_codec::base64url::b64url_decode(s)
}

/// Encodes `bytes` as URL-safe base64 without padding (`A-Za-z0-9-_`), delegating to
/// [`xcr_codec::base64url::b64url_encode`].
pub fn base64url_encode(bytes: &[u8]) -> String {
    xcr_codec::base64url::b64url_encode(bytes)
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

fn verify_parallel_lane_request(
    req: NodeRpcRequest,
    network: NetworkProfile,
) -> Result<RelayRequest, String> {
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
    let expected = parallel_lane_pay_digest(
        &network.chain_domain(),
        &sender,
        &recipient,
        lane_id,
        lane_seq,
        amount,
        fee,
    );
    if expected != tx_id || !sender_pubkey.verify(tx_id.as_bytes(), &sig) {
        return Err(format!(
            "invalid cryptographic signature or wrong network (expected {}) on relayed payment",
            network.chain_id()
        ));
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
    network: NetworkProfile,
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
    let chain = network.chain_domain();
    if !payment.verify_signature(&chain) {
        return Err(format!(
            "invalid cryptographic signature or wrong network (expected {}) on offline payment",
            network.chain_id()
        ));
    }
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

fn read_relay_code(code: &str, network: NetworkProfile) -> Result<RelayRequest, String> {
    let env = decode_relay_envelope(code).map_err(|e| e.to_string())?;
    match env.kind {
        RelayEnvelopeKind::Relay => {
            let req = NodeRpcRequest::decode(&env.payload)
                .ok_or_else(|| "That relayed payment is incomplete or damaged.".to_owned())?;
            verify_parallel_lane_request(req, network)
        }
        RelayEnvelopeKind::Offline => {
            if let Some(NodeRpcRequest::ClaimOfflinePayment {
                payment_bytes,
                recipient_pubkey,
            }) = NodeRpcRequest::decode(&env.payload)
            {
                return verify_offline_payment_bytes(payment_bytes, recipient_pubkey, network);
            }
            verify_offline_payment_bytes(env.payload, None, network)
        }
    }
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

fn classify_allowance_claim(
    claim_paid_nonzero: bool,
    claim_status: u8,
    allowance_double_spent: bool,
) -> RelayState {
    if claim_paid_nonzero || claim_status == 1 {
        RelayState::Settled
    } else if allowance_double_spent || claim_status == 2 {
        RelayState::Held
    } else {
        RelayState::NotThere
    }
}

fn relay_state(node: SocketAddr, r: &RelayRequest) -> Option<RelayState> {
    let Some(allowance_id) = r.allowance_id else {
        if let NodeRpcRequest::ParallelLanePay {
            sender,
            lane_id,
            lane_seq,
            ..
        }
        | NodeRpcRequest::ParallelLanePayV2 {
            sender,
            lane_id,
            lane_seq,
            ..
        } = &r.request
            && let Ok(NodeRpcResponse::LaneAndDeedSnapshot { next_lane_seq, .. }) = rpc_call(
                node,
                &NodeRpcRequest::GetDeedsAndEndorsements {
                    owner_or_subject: Some(*sender),
                    lane_id: *lane_id,
                },
                SUBMIT_TIMEOUT,
            )
            && next_lane_seq > *lane_seq
        {
            return Some(RelayState::Settled);
        }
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
    Some(classify_allowance_claim(
        !claim.paid.is_zero(),
        claim.status,
        allowance.double_spent,
    ))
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
#[non_exhaustive]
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
/// locally against `network` before any node RPC is attempted.
fn prevalidate_relay_code(
    code: &str,
    network: NetworkProfile,
) -> Result<(String, RelayRequest), String> {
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
    let req = read_relay_code(trimmed, network)?;
    Ok((trimmed.to_owned(), req))
}

enum StagedItem {
    Immediate(DeskResult),
    Forward(String, Box<RelayRequest>),
}

/// The desk's state: codes being joined and codes waiting for the node.
pub struct RelayDesk {
    node: SocketAddr,
    network: NetworkProfile,
    partial: BTreeMap<String, (PartCollector, u64)>,
    /// Pre-validated queued entries: `(raw_code, parsed_request)`.
    queue: Vec<(String, RelayRequest)>,
    queue_path: Option<PathBuf>,
    /// Payments passed on lately, by id, with when: for [`Self::status_json`].
    remembered: BTreeMap<Hash32, (RelayRequest, u64)>,
}

impl RelayDesk {
    /// A desk forwarding to `node` on `network`. With `queue_path`, codes waiting for the node
    /// survive a restart.
    pub fn new(node: SocketAddr, queue_path: Option<PathBuf>, network: NetworkProfile) -> Self {
        let queue = queue_path
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|s| {
                s.lines()
                    .filter(|l| !l.trim().is_empty())
                    .filter_map(|l| prevalidate_relay_code(l, network).ok())
                    .take(MAX_QUEUED)
                    .collect()
            })
            .unwrap_or_default();
        Self {
            node,
            network,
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

    fn stage_post(&mut self, body: &str) -> Result<Vec<StagedItem>, Vec<DeskResult>> {
        let text = form_body_text(body);
        let pieces: Vec<&str> = text.split_whitespace().collect();
        if pieces.is_empty() {
            return Err(vec![DeskResult::Invalid("nothing to pass on".into())]);
        }
        if pieces.len() > MAX_RELAY_BATCH_ITEMS {
            return Err(vec![DeskResult::Invalid(format!(
                "relay batch exceeds maximum of {MAX_RELAY_BATCH_ITEMS} items per request"
            ))]);
        }
        let now = now_unix();
        self.partial
            .retain(|_, (_, t)| now.saturating_sub(*t) < PARTIAL_CODE_TTL_SECS);

        let mut staged: Vec<StagedItem> = Vec::with_capacity(pieces.len());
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
                        match prevalidate_relay_code(&code, self.network) {
                            Ok((clean, req)) => {
                                if seen_tx_ids.insert(req.tx_id) {
                                    staged.push(StagedItem::Forward(clean, Box::new(req)));
                                }
                            }
                            Err(e) => staged.push(StagedItem::Immediate(DeskResult::Invalid(e))),
                        }
                    }
                    PartProgress::Partial { have, count } => {
                        staged.push(StagedItem::Immediate(DeskResult::WaitingForParts {
                            have,
                            of: count,
                        }))
                    }
                    PartProgress::Whole(code) => {
                        match prevalidate_relay_code(&code, self.network) {
                            Ok((clean, req)) => {
                                if seen_tx_ids.insert(req.tx_id) {
                                    staged.push(StagedItem::Forward(clean, Box::new(req)));
                                }
                            }
                            Err(e) => staged.push(StagedItem::Immediate(DeskResult::Invalid(e))),
                        }
                    }
                }
            } else {
                match prevalidate_relay_code(piece, self.network) {
                    Ok((clean, req)) => {
                        if seen_tx_ids.insert(req.tx_id) {
                            staged.push(StagedItem::Forward(clean, Box::new(req)));
                        }
                    }
                    Err(e) => staged.push(StagedItem::Immediate(DeskResult::Invalid(e))),
                }
            }
        }

        if staged
            .iter()
            .any(|s| matches!(s, StagedItem::Immediate(DeskResult::Invalid(_))))
        {
            return Err(staged
                .into_iter()
                .map(|s| match s {
                    StagedItem::Immediate(r) => r,
                    StagedItem::Forward(_, _) => {
                        DeskResult::Invalid("batch aborted due to invalid item in request".into())
                    }
                })
                .collect());
        }

        Ok(staged)
    }

    fn record_outcome(
        &mut self,
        code: String,
        r: RelayRequest,
        outcome: RelayOutcome,
    ) -> DeskResult {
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

    fn compact_results(mut out: Vec<DeskResult>) -> Vec<DeskResult> {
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

    /// Handles one posted body: at most [`MAX_RELAY_BATCH_ITEMS`] codes/parts, pre-validating
    /// all frames before any `rpc_call`, and bounding total request time to `<= 5s`.
    pub fn post(&mut self, body: &str) -> Vec<DeskResult> {
        let staged = match self.stage_post(body) {
            Ok(s) => s,
            Err(res) => return res,
        };
        let deadline = Instant::now() + MAX_RELAY_POST_TIMEOUT;
        let mut out = Vec::with_capacity(staged.len());
        for item in staged {
            match item {
                StagedItem::Immediate(r) => out.push(r),
                StagedItem::Forward(clean, req) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let call_timeout = remaining.min(SUBMIT_TIMEOUT);
                    let outcome = if call_timeout.is_zero() {
                        RelayOutcome::Unreachable { tx_id: req.tx_id }
                    } else {
                        submit_relay(self.node, &req, call_timeout)
                    };
                    out.push(self.record_outcome(clean, *req, outcome));
                }
            }
        }
        Self::compact_results(out)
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

    fn lookup_status_target(&self, id: Hash32) -> (SocketAddr, bool, Option<RelayRequest>) {
        let queued_request = self
            .queue
            .iter()
            .find(|(_, r)| r.tx_id == id)
            .map(|(_, r)| r.clone());
        let queued = queued_request.is_some();
        let known = queued_request.or_else(|| self.remembered.get(&id).map(|(r, _)| r.clone()));
        (self.node, queued, known)
    }

    fn format_status(id: Hash32, queued: bool, state: Option<RelayState>) -> String {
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

    /// `{"id":…,"settled":true|false|null,"held":true|false,"queued":…}`.
    pub fn status_json(&self, id_hex: &str) -> String {
        let Some(id) = xcr_sdk::hex_decode_array::<32>(id_hex.trim()).map(Hash32::from_bytes)
        else {
            return r#"{"error":"id must be 64 hex characters"}"#.to_owned();
        };
        let (node, queued, known) = self.lookup_status_target(id);
        let state = query_relay_status(node, id, known.as_ref());
        Self::format_status(id, queued, state)
    }
}

fn query_relay_status(
    node: SocketAddr,
    id: Hash32,
    known: Option<&RelayRequest>,
) -> Option<RelayState> {
    match known {
        Some(r) => relay_state(node, r),
        None => is_settled(node, &id).map(|settled| {
            if settled {
                RelayState::Settled
            } else {
                RelayState::NotThere
            }
        }),
    }
}

/// Retries queued entries without holding `desk`'s mutex across UDP `submit_relay` calls.
fn retry_queue_unlocked(desk: &Mutex<RelayDesk>) -> usize {
    let ids: Vec<Hash32> = {
        let d = desk.lock().unwrap_or_else(|e| e.into_inner());
        if d.queue.is_empty() {
            return 0;
        }
        d.queue.iter().map(|(_, r)| r.tx_id).collect()
    };
    let mut done = 0usize;
    for tx_id in ids {
        let next = {
            let d = desk.lock().unwrap_or_else(|e| e.into_inner());
            d.queue
                .iter()
                .find(|(_, r)| r.tx_id == tx_id)
                .map(|(_, r)| (d.node, r.clone()))
        };
        let Some((node, req)) = next else {
            continue;
        };
        // Network call runs outside the mutex so concurrent HTTP handlers are never stalled.
        let outcome = submit_relay(node, &req, SUBMIT_TIMEOUT);
        let unreachable = matches!(outcome, RelayOutcome::Unreachable { .. });
        let finished = !outcome.try_again_later();
        {
            let mut d = desk.lock().unwrap_or_else(|e| e.into_inner());
            d.remember(req);
            if finished {
                let before = d.queue.len();
                d.queue.retain(|(_, r)| r.tx_id != tx_id);
                if d.queue.len() < before {
                    done += 1;
                    d.save_queue();
                }
            }
        }
        if unreachable {
            break;
        }
    }
    done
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

/// Answers the relay routes without holding `desk`'s mutex across network RPCs; `None` for any
/// other path.
pub fn handle(
    desk: &Mutex<RelayDesk>,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
) -> Option<(&'static str, String)> {
    match (method, path) {
        ("POST", "/api/relay") => {
            let (node, staged) = {
                let mut d = desk.lock().unwrap_or_else(|e| e.into_inner());
                match d.stage_post(body) {
                    Ok(s) => (d.node, s),
                    Err(results) => {
                        let refused_all =
                            results.iter().all(|r| matches!(r, DeskResult::Invalid(_)));
                        let json = format!(
                            r#"{{"results":[{}]}}"#,
                            results
                                .iter()
                                .map(DeskResult::to_json)
                                .collect::<Vec<_>>()
                                .join(",")
                        );
                        return Some((
                            if refused_all {
                                "400 Bad Request"
                            } else {
                                "200 OK"
                            },
                            json,
                        ));
                    }
                }
            };
            // Perform UDP RPCs outside `desk` mutex so concurrent requests and retry workers never
            // stall behind a slow validator.
            let deadline = Instant::now() + MAX_RELAY_POST_TIMEOUT;
            let mut completed: Vec<Result<DeskResult, (String, RelayRequest, RelayOutcome)>> =
                Vec::with_capacity(staged.len());
            for item in staged {
                match item {
                    StagedItem::Immediate(r) => completed.push(Ok(r)),
                    StagedItem::Forward(clean, req) => {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        let call_timeout = remaining.min(SUBMIT_TIMEOUT);
                        let outcome = if call_timeout.is_zero() {
                            RelayOutcome::Unreachable { tx_id: req.tx_id }
                        } else {
                            submit_relay(node, &req, call_timeout)
                        };
                        completed.push(Err((clean, *req, outcome)));
                    }
                }
            }
            let results = {
                let mut d = desk.lock().unwrap_or_else(|e| e.into_inner());
                let out = completed
                    .into_iter()
                    .map(|item| match item {
                        Ok(r) => r,
                        Err((clean, req, outcome)) => d.record_outcome(clean, req, outcome),
                    })
                    .collect();
                RelayDesk::compact_results(out)
            };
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
            let id_str = query_param(query, "id")
                .map(percent_decode)
                .unwrap_or_default();
            let Some(id) = xcr_sdk::hex_decode_array::<32>(id_str.trim()).map(Hash32::from_bytes)
            else {
                return Some((
                    "200 OK",
                    r#"{"error":"id must be 64 hex characters"}"#.to_owned(),
                ));
            };
            let (node, queued, known) = {
                let d = desk.lock().unwrap_or_else(|e| e.into_inner());
                d.lookup_status_target(id)
            };
            let state = query_relay_status(node, id, known.as_ref());
            Some(("200 OK", RelayDesk::format_status(id, queued, state)))
        }
        _ => None,
    }
}

/// Starts the thread that sends queued codes again every 30 seconds until `desk` is dropped.
pub fn spawn_retry_thread(desk: Arc<Mutex<RelayDesk>>) {
    spawn_retry_thread_with_shutdown(desk, ShutdownSignal::new());
}

/// Starts the retry thread and stops cleanly as soon as `shutdown` is triggered or all strong
/// references to `desk` are dropped.
pub fn spawn_retry_thread_with_shutdown(desk: Arc<Mutex<RelayDesk>>, shutdown: ShutdownSignal) {
    let weak: Weak<Mutex<RelayDesk>> = Arc::downgrade(&desk);
    let _ = thread::Builder::new()
        .name("xcr-relay-retry".into())
        .spawn(move || {
            const POLL_STEP: Duration = Duration::from_millis(250);
            let mut waited = Duration::ZERO;
            while !shutdown.is_triggered() {
                if weak.strong_count() == 0 {
                    return;
                }
                thread::sleep(POLL_STEP);
                waited += POLL_STEP;
                if waited >= RETRY_EVERY {
                    waited = Duration::ZERO;
                    let Some(desk) = weak.upgrade() else {
                        return;
                    };
                    if shutdown.is_triggered() {
                        return;
                    }
                    let _ = retry_queue_unlocked(&desk);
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
    network: NetworkProfile,
) -> io::Result<()> {
    serve_relay_with_shutdown(
        listener,
        node,
        data_dir,
        network,
        metrics_env_enabled(),
        ShutdownSignal::new(),
    )
}

/// Runs a relay-only gateway until `shutdown` is triggered, serving `POST /api/relay`,
/// `GET /api/relay-status`, unauthenticated `GET /healthz`, and optional `GET /metrics`, then
/// draining in-flight sockets and flushing the on-disk relay queue before returning `Ok(())`.
pub fn serve_relay_with_shutdown(
    listener: TcpListener,
    node: SocketAddr,
    data_dir: &std::path::Path,
    network: NetworkProfile,
    enable_metrics: bool,
    shutdown: ShutdownSignal,
) -> io::Result<()> {
    const SAFE_HDRS: &str = "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
    fs::create_dir_all(data_dir)?;
    let desk = Arc::new(Mutex::new(RelayDesk::new(
        node,
        Some(data_dir.join("relay-queue.txt")),
        network,
    )));
    spawn_retry_thread_with_shutdown(Arc::clone(&desk), shutdown.clone());
    let local_str = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| String::from("unknown"));
    let intake = Intake::start(listener, MAX_RELAY_HTTP_REQUEST_BYTES)?;
    let metrics = GatewayMetrics::default();
    log_event(
        "info",
        "relay.started",
        &[
            ("mode", "relay"),
            ("listen", &local_str),
            ("network", network.chain_id()),
        ],
    );

    while !shutdown.is_triggered() {
        let Some(Incoming {
            request: req_text,
            mut conn,
            ..
        }) = intake.next_timeout(Duration::from_millis(200))
        else {
            continue;
        };
        let first_line = req_text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let target = parts.next().unwrap_or("/");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if method == "GET" && path == "/healthz" {
            metrics.record_healthz_check();
            metrics.record_http_status("200 OK");
            let body = healthz_json("relay", None);
            conn.respond("200 OK", "application/json", SAFE_HDRS, body.as_bytes());
            continue;
        }
        if method == "GET" && path == "/metrics" && enable_metrics {
            metrics.record_http_status("200 OK");
            let body = metrics.render_prometheus("relay");
            conn.respond(
                "200 OK",
                PROMETHEUS_CONTENT_TYPE,
                SAFE_HDRS,
                body.as_bytes(),
            );
            continue;
        }
        let body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        if method == "POST" && path == "/api/relay" {
            metrics.record_relay_submission();
        }
        let (status, json) = handle(&desk, method, path, query, body).unwrap_or((
            "404 Not Found",
            r#"{"error":"this gateway only relays payments: POST /api/relay, GET /api/relay-status?id="}"#.to_owned(),
        ));
        metrics.record_http_status(status);
        conn.respond(status, "application/json", SAFE_HDRS, json.as_bytes());
    }

    // Drain in-flight connections before flushing the on-disk relay queue.
    drop(intake);
    {
        let d = desk.lock().unwrap_or_else(|e| e.into_inner());
        d.save_queue();
    }
    log_event("info", "relay.shutdown", &[("mode", "relay")]);
    Ok(())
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
        let mut d = RelayDesk::new(
            "127.0.0.1:9".parse().unwrap(),
            None,
            NetworkProfile::LocalDevnet,
        );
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
        let mut d = RelayDesk::new(blackhole_addr, None, NetworkProfile::LocalDevnet);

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

    #[test]
    fn relay_enforces_configured_network_drops_lock_during_rpc_and_does_not_mark_unpaid_closed_allowance_settled()
     {
        // Closed allowance with unpaid claim must NOT be classified as Settled.
        assert_eq!(
            classify_allowance_claim(false, 0, false),
            RelayState::NotThere
        );
        assert_eq!(classify_allowance_claim(false, 0, true), RelayState::Held);
        assert_eq!(
            classify_allowance_claim(true, 0, false),
            RelayState::Settled
        );
        assert_eq!(
            classify_allowance_claim(false, 1, false),
            RelayState::Settled
        );

        // Devnet-signed code must be rejected by a Mainnet relay desk.
        let devnet_code = make_signed_relay_code(&[0x11; 32], &[0x22; 32], 1);
        let mut mainnet_desk = RelayDesk::new(
            "127.0.0.1:9".parse().unwrap(),
            None,
            NetworkProfile::Mainnet,
        );
        assert!(matches!(
            mainnet_desk.post(&devnet_code).as_slice(),
            [DeskResult::Invalid(_)]
        ));

        // Mutex must be dropped while `submit_relay` waits on a blackhole UDP node.
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();
        let desk = Arc::new(Mutex::new(RelayDesk::new(
            blackhole_addr,
            None,
            NetworkProfile::LocalDevnet,
        )));
        let desk_bg = Arc::clone(&desk);
        let code_bg = devnet_code.clone();
        let bg = thread::spawn(move || {
            let _ = handle(&desk_bg, "POST", "/api/relay", "", &code_bg);
        });
        thread::sleep(Duration::from_millis(80));
        let lock_start = Instant::now();
        let _guard = desk.lock().unwrap();
        assert!(
            lock_start.elapsed() < Duration::from_millis(300),
            "RelayDesk mutex was held across network RPC: {:?}",
            lock_start.elapsed()
        );
        drop(_guard);
        bg.join().unwrap();
    }

    #[test]
    fn serve_relay_accepts_128_kib_body_and_rejects_over_256_kib() {
        assert_eq!(MAX_RELAY_HTTP_REQUEST_BYTES, 256 * 1024);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = blackhole.local_addr().unwrap();

        let dir = std::env::temp_dir().join(format!(
            "xcr_relay_body_cap_test_{}_{}",
            std::process::id(),
            now_unix()
        ));
        let _ = fs::remove_dir_all(&dir);
        let srv_dir = dir.clone();
        thread::spawn(move || {
            let _ = serve_relay(listener, node_addr, &srv_dir, NetworkProfile::LocalDevnet);
        });

        // ~128 KiB body with two valid signed relay codes must pass HTTP intake (200 OK, not 413).
        let code1 = make_signed_relay_code(&[0x41; 32], &[0x91; 32], 1);
        let code2 = make_signed_relay_code(&[0x42; 32], &[0x92; 32], 2);
        let pad_len = (128 * 1024usize).saturating_sub(code1.len() + code2.len());
        let body_128k = format!("{code1}{}{code2}", " ".repeat(pad_len));
        assert_eq!(body_128k.len(), 128 * 1024);

        let (ok_code, _, ok_body) = xcr_http_kit::http_exchange(
            addr,
            "POST",
            "/api/relay",
            "Content-Type: text/plain\r\n",
            body_128k.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            ok_code, 200,
            "128 KiB relay body must be accepted by serve_relay: {ok_body}"
        );
        assert!(ok_body.contains(r#""results":"#), "{ok_body}");

        // > 256 KiB body must be rejected with 413 Payload Too Large.
        let oversized = vec![b'a'; MAX_RELAY_HTTP_REQUEST_BYTES + 1];
        let (over_code, _, over_body) = xcr_http_kit::http_exchange(
            addr,
            "POST",
            "/api/relay",
            "Content-Type: text/plain\r\n",
            &oversized,
        )
        .unwrap();
        assert_eq!(
            over_code, 413,
            "> 256 KiB relay body must be rejected with 413: {over_body}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn serve_relay_exposes_healthz_optional_metrics_and_shuts_down_on_signal() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let node_addr = blackhole.local_addr().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "xcr_relay_shutdown_healthz_{}_{}",
            std::process::id(),
            now_unix()
        ));
        let _ = fs::remove_dir_all(&dir);
        let srv_dir = dir.clone();
        let stop = ShutdownSignal::new();
        let srv_stop = stop.clone();

        let handle = thread::spawn(move || {
            serve_relay_with_shutdown(
                listener,
                node_addr,
                &srv_dir,
                NetworkProfile::LocalDevnet,
                true,
                srv_stop,
            )
        });

        let (h_code, h_body) = xcr_http_kit::http_request(addr, "GET", "/healthz").unwrap();
        assert_eq!(h_code, 200, "{h_body}");
        assert_eq!(h_body, r#"{"ok":true,"mode":"relay"}"#);

        let (m_code, m_hdrs, m_body) =
            xcr_http_kit::http_exchange(addr, "GET", "/metrics", "", b"").unwrap();
        assert_eq!(m_code, 200, "{m_body}");
        assert!(m_hdrs.contains("text/plain; version=0.0.4"), "{m_hdrs}");
        assert!(
            m_body.contains(r#"xcr_gateway_healthz_checks_total{mode="relay"} 1"#),
            "{m_body}"
        );

        stop.trigger();
        let res = handle.join().unwrap();
        assert!(res.is_ok(), "{res:?}");

        let _ = fs::remove_dir_all(&dir);
    }
}
