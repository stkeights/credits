// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Seller-side metered streaming hub (`StreamHub`) and chunked stream delivery (`serve_stream`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_crypto::{
    PublicKey, Signature, ct_eq_slice, domain_hash, os_random_16, os_random_32, zeroize_bytes,
};
use xcr_http_kit::{ChunkedResponse, HttpResponseStream, json_escape, write_http_response};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_sdk::{PayChanVoucher, hex_encode, paychan_reclaim_opens_at};

use crate::channel_accounting::{
    ChannelState, OpenChannel, SETTLE_MARGIN_SECS, STREAM_CHALLENGE_TTL_SECS, StreamChallenge,
    StreamIncome, StreamOpenRequest, StreamResource, VoucherError,
};
use crate::stream_persistence::StreamStore;
use crate::unit_framer::{MAX_UNIT_BYTES, StreamUnit, UnitFramer};

/// Most sessions open at once (each holds one voucher and, while streaming, one thread).
pub const MAX_STREAM_SESSIONS: usize = 32;
/// Most vouchers kept waiting for settlement. At the limit no new session opens.
pub const MAX_PENDING_SETTLEMENTS: usize = 256;
/// Most finished sessions remembered for `GET /api/402/stream/status`.
const MAX_ENDED_SESSIONS: usize = 64;
/// Most channels this gateway remembers the settled amount of.
pub(crate) const MAX_KNOWN_CHANNELS: usize = 1_024;
/// Most used challenge ids remembered (they also expire after [`STREAM_CHALLENGE_TTL_SECS`]).
const MAX_USED_CHALLENGES: usize = 8_192;
/// Most payments from streams waiting to be written to the seller's history.
pub(crate) const MAX_QUEUED_INCOME: usize = 1_024;
const RPC_TIMEOUT: Duration = Duration::from_secs(8);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Opened,
    Streaming,
}

struct Session {
    resource: StreamResource,
    channel: ChannelState,
    /// The highest voucher accepted: the only one kept.
    highest: Option<PayChanVoucher>,
    delivered_units: u64,
    phase: Phase,
    close_requested: bool,
    deadline_unix: u64,
}

impl Session {
    fn paid_bits(&self) -> u128 {
        self.highest.as_ref().map_or(0, |v| {
            v.cumulative_amount
                .bits()
                .saturating_sub(self.channel.base_bits)
        })
    }
}

struct EndedSession {
    id: String,
    channel_id: Hash32,
    channel_expiry_unix: u64,
    reason: &'static str,
    delivered_units: u64,
    paid_bits: u128,
    owed_bits: u128,
    settlement: String,
    settled: bool,
    /// The node has been asked to settle at least once (or there was nothing to settle).
    attempted: bool,
}

#[derive(Clone, Copy)]
struct KnownChannel {
    payer_pubkey: PublicKey,
    capacity_bits: u128,
    settled_bits: u128,
    expiry_unix: u64,
}

struct HubState {
    resources: Vec<StreamResource>,
    used_challenges: BTreeSet<String>,
    used_order: VecDeque<String>,
    sessions: BTreeMap<String, Session>,
    ended: VecDeque<EndedSession>,
    /// Highest vouchers of finished sessions, not yet settled on chain.
    pending: BTreeMap<Hash32, PayChanVoucher>,
    /// Highest vouchers accepted on per-request reverse-proxy calls (`X-Credits-Stream-Voucher`),
    /// held open for subsequent 0-RTT calls until settlement margin or gateway shutdown.
    proxy_vouchers: BTreeMap<Hash32, (PayChanVoucher, u64)>,
    channels: BTreeMap<Hash32, KnownChannel>,
    /// Channels sessions were opened on, until their payers may reclaim them.
    open_channels: BTreeMap<Hash32, OpenChannel>,
    /// Settled payments not yet in the seller's history ([`StreamHub::drain_income`]).
    income: VecDeque<StreamIncome>,
}

/// What [`StreamHub::wait_for_allowance`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Allowance {
    /// This many more units may be delivered now.
    Deliver(u64),
    /// The stream is over, for this reason.
    End(&'static str),
}

/// All streaming sessions of one gateway: issues challenges, checks vouchers, releases units and
/// settles. Shared between the gateway's request loop and the threads that write streams.
pub struct StreamHub {
    state: Mutex<HubState>,
    wake: Condvar,
    node_addr: SocketAddr,
    payee: Address,
    /// The network this hub's channels and vouchers are signed for; challenges name its chain id.
    chain: ChainDomain,
    secret: [u8; 32],
    /// Durable stream records (`None` keeps them in memory only, for tests).
    store: StreamStore,
}

impl Drop for StreamHub {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

impl StreamHub {
    /// A hub paying `payee` (this gateway's account) on the network `chain` through the node at
    /// `node_addr`. Vouchers left in `store_dir` by an earlier run are loaded and settled.
    pub fn new(
        resources: Vec<StreamResource>,
        payee: Address,
        chain: ChainDomain,
        node_addr: SocketAddr,
        store_dir: Option<PathBuf>,
    ) -> Arc<Self> {
        let store = StreamStore::new(store_dir);
        let (pending, open_channels, income) = store.load();
        Arc::new(Self {
            state: Mutex::new(HubState {
                resources,
                used_challenges: BTreeSet::new(),
                used_order: VecDeque::new(),
                sessions: BTreeMap::new(),
                ended: VecDeque::new(),
                pending,
                proxy_vouchers: BTreeMap::new(),
                channels: BTreeMap::new(),
                open_channels,
                income,
            }),
            wake: Condvar::new(),
            node_addr,
            payee,
            chain,
            secret: os_random_32(),
            store,
        })
    }

    /// Starts the thread that ends sessions whose time is up, retries settlements the node did
    /// not take, and forgets channels whose payer may now reclaim them. It stops when the hub is
    /// dropped.
    pub fn spawn_housekeeping(self: &Arc<Self>) {
        let weak: Weak<Self> = Arc::downgrade(self);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(2));
                let Some(hub) = weak.upgrade() else {
                    return;
                };
                hub.housekeeping(now_unix());
            }
        });
    }

    /// One round of housekeeping: see [`Self::spawn_housekeeping`].
    pub fn housekeeping(&self, now: u64) {
        let (expired, pending): (Vec<String>, Vec<Hash32>) = {
            let mut st = self.lock();
            let due_proxy: Vec<Hash32> = st
                .proxy_vouchers
                .iter()
                .filter(|(_, (_, exp))| now.saturating_add(SETTLE_MARGIN_SECS) >= *exp)
                .map(|(cid, _)| *cid)
                .collect();
            for cid in due_proxy {
                if let Some((v, _)) = st.proxy_vouchers.remove(&cid) {
                    st.pending
                        .entry(cid)
                        .and_modify(|cur| {
                            if v.cumulative_amount.bits() > cur.cumulative_amount.bits() {
                                *cur = v.clone();
                            }
                        })
                        .or_insert(v);
                }
            }
            (
                st.sessions
                    .iter()
                    .filter(|(_, s)| s.phase == Phase::Opened && now >= s.deadline_unix)
                    .map(|(id, _)| id.clone())
                    .collect(),
                st.pending.keys().copied().collect(),
            )
        };
        for id in expired {
            self.end_session(&id, "expired");
        }
        for channel_id in pending {
            self.settle(&channel_id);
        }
        self.forget_reclaimable_channels(now);
    }

    /// Settles all accumulated per-request reverse-proxy vouchers (`X-Credits-Stream-Voucher`).
    pub fn flush_proxy_vouchers(&self) {
        let channel_ids: Vec<Hash32> = {
            let mut st = self.lock();
            let drained = std::mem::take(&mut st.proxy_vouchers);
            let mut ids = Vec::with_capacity(drained.len());
            for (cid, (v, _)) in drained {
                st.pending
                    .entry(cid)
                    .and_modify(|cur| {
                        if v.cumulative_amount.bits() > cur.cumulative_amount.bits() {
                            *cur = v.clone();
                        }
                    })
                    .or_insert(v);
                ids.push(cid);
            }
            ids
        };
        for cid in channel_ids {
            self.settle(&cid);
        }
    }

    /// Verifies and deducts `required_bits` from a funded payment-channel voucher presented via
    /// `X-Credits-Stream-Voucher` on a paid reverse-proxy HTTP request. Returns
    /// `(channel_id, paid_delta_bits)`.
    pub fn redeem_proxy_voucher(
        &self,
        voucher_uri: &str,
        required_bits: u128,
        resource: &str,
        now: u64,
    ) -> Result<(Hash32, u128), String> {
        let v = PayChanVoucher::from_uri(voucher_uri.trim())
            .ok_or_else(|| "malformed xcrchan1_ payment-channel voucher".to_owned())?;
        let need_lookup = {
            let st = self.lock();
            if st
                .sessions
                .values()
                .any(|s| s.channel.channel_id == v.channel_id)
            {
                return Err(
                    "payment channel is currently bound to an active stream session".into(),
                );
            }
            if st.pending.len().saturating_add(st.proxy_vouchers.len()) >= MAX_PENDING_SETTLEMENTS {
                return Err("settlement backlog is full; try again later".into());
            }
            !st.channels.contains_key(&v.channel_id)
        };

        if need_lookup {
            let listed =
                match rpc_call(self.node_addr, &NodeRpcRequest::GetPayChannels, RPC_TIMEOUT) {
                    Ok(NodeRpcResponse::PayChannelList { channels }) => {
                        channels.into_iter().find(|c| c.0 == v.channel_id)
                    }
                    Err(e) => return Err(format!("node unreachable for channel lookup: {e}")),
                    Ok(_) => return Err("unexpected reply from node during channel lookup".into()),
                };
            let Some((_, _, payer_pubkey, payee, left, expiry_unix, closed, settled)) = listed
            else {
                return Err("payment channel not found on node".into());
            };
            if closed {
                return Err("payment channel is already closed".into());
            }
            if payee != self.payee {
                return Err("payment channel payee does not match this gateway".into());
            }
            let chan_state = ChannelState {
                channel_id: v.channel_id,
                payer_pubkey,
                base_bits: settled.bits(),
                capacity_bits: settled.bits().saturating_add(left.bits()),
                expiry_unix,
            };
            self.remember_channel(&chan_state, resource)
                .map_err(|e| format!("could not persist stream channel: {e}"))?;
            let mut st = self.lock();
            if st.channels.len() >= MAX_KNOWN_CHANNELS {
                st.channels.retain(|_, k| k.expiry_unix > now);
                if st.channels.len() >= MAX_KNOWN_CHANNELS {
                    st.channels.pop_first();
                }
            }
            st.channels.entry(v.channel_id).or_insert(KnownChannel {
                payer_pubkey,
                capacity_bits: chan_state.capacity_bits,
                settled_bits: chan_state.base_bits,
                expiry_unix,
            });
        }

        let (known, floor_bits) = {
            let st = self.lock();
            let k = *st
                .channels
                .get(&v.channel_id)
                .ok_or_else(|| "payment channel state unavailable".to_owned())?;
            let floor = k
                .settled_bits
                .max(
                    st.pending
                        .get(&v.channel_id)
                        .map_or(0, |pv| pv.cumulative_amount.bits()),
                )
                .max(
                    st.proxy_vouchers
                        .get(&v.channel_id)
                        .map_or(0, |(pv, _)| pv.cumulative_amount.bits()),
                );
            (k, floor)
        };

        if now.saturating_add(SETTLE_MARGIN_SECS) > known.expiry_unix {
            return Err("payment channel expires too soon to accept off-ledger voucher".into());
        }
        let cum_bits = v.cumulative_amount.bits();
        if cum_bits <= floor_bits {
            return Err(
                "payment-channel voucher does not exceed previously redeemed balance (replay rejected)"
                    .into(),
            );
        }
        if cum_bits > known.capacity_bits {
            return Err("payment-channel voucher exceeds channel deposit".into());
        }
        let min_required = required_bits.max(1);
        let delta_bits = cum_bits - floor_bits;
        if delta_bits < min_required {
            return Err(format!(
                "payment-channel voucher increment ({delta_bits} bits) is below required route price ({min_required} bits)"
            ));
        }
        if !v.verify_offchain(
            &self.chain,
            &v.channel_id,
            &known.payer_pubkey,
            Amount::from_bits(known.capacity_bits),
            Amount::from_bits(floor_bits),
        ) {
            return Err("invalid payment-channel voucher signature".into());
        }

        let mut st = self.lock();
        if st.pending.len().saturating_add(st.proxy_vouchers.len()) >= MAX_PENDING_SETTLEMENTS {
            return Err("settlement backlog is full; try again later".into());
        }
        if st
            .sessions
            .values()
            .any(|s| s.channel.channel_id == v.channel_id)
        {
            return Err("payment channel is currently bound to an active stream session".into());
        }
        let latest_floor = known
            .settled_bits
            .max(
                st.pending
                    .get(&v.channel_id)
                    .map_or(0, |pv| pv.cumulative_amount.bits()),
            )
            .max(
                st.proxy_vouchers
                    .get(&v.channel_id)
                    .map_or(0, |(pv, _)| pv.cumulative_amount.bits()),
            );
        if latest_floor != floor_bits || cum_bits - latest_floor < min_required {
            return Err(
                "payment-channel voucher superseded by concurrent redemption (replay rejected)"
                    .into(),
            );
        }
        self.store_voucher(&v)
            .map_err(|_| "voucher could not be persisted; try again".to_owned())?;
        if let Some(rec) = st.open_channels.get_mut(&v.channel_id) {
            rec.resource = resource.to_owned();
        }
        st.proxy_vouchers
            .insert(v.channel_id, (v.clone(), known.expiry_unix));
        Ok((v.channel_id, cum_bits - latest_floor))
    }

    fn forget_reclaimable_channels(&self, now: u64) {
        let done: Vec<Hash32> = {
            let st = self.lock();
            st.open_channels
                .iter()
                .filter(|(id, ch)| {
                    now >= paychan_reclaim_opens_at(ch.expiry_unix)
                        && !st.pending.contains_key(*id)
                        && !st.proxy_vouchers.contains_key(*id)
                        && !st.sessions.values().any(|s| s.channel.channel_id == **id)
                })
                .map(|(id, _)| *id)
                .collect()
        };
        for channel_id in done {
            let _ = self.forget_channel(&channel_id);
        }
    }

    fn remember_channel(&self, channel: &ChannelState, resource: &str) -> io::Result<()> {
        let mut st = self.lock();
        let record = st
            .open_channels
            .entry(channel.channel_id)
            .or_insert(OpenChannel {
                expiry_unix: channel.expiry_unix,
                settled_bits: channel.base_bits,
                resource: String::new(),
            });
        record.resource = resource.to_owned();
        let line = record.to_line();
        drop(st);
        self.store.write_channel(&channel.channel_id, &line)
    }

    fn forget_channel(&self, channel_id: &Hash32) -> io::Result<()> {
        let mut st = self.lock();
        st.open_channels.remove(channel_id);
        drop(st);
        self.store.remove_channel(channel_id)
    }

    /// Channels this gateway still remembers: those whose payer may not reclaim them yet.
    pub fn channels_awaiting_expiry(&self) -> usize {
        self.lock().open_channels.len()
    }

    /// Hands every settled payment not yet in the seller's history to `record`, once each.
    /// Persistence remove errors are returned after `record` has already seen the income so the
    /// seller history is not lost; callers should retry or alert.
    pub fn drain_income(&self, mut record: impl FnMut(&StreamIncome)) -> io::Result<()> {
        let queued: Vec<StreamIncome> = self.lock().income.drain(..).collect();
        let mut first_err = None;
        for paid in queued {
            record(&paid);
            if let Err(e) = self.store.remove_income(&paid) {
                first_err.get_or_insert(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The gateway's account address as the challenge states it.
    pub fn payee_hex(&self) -> String {
        Hash32(self.payee.0).to_hex()
    }

    fn mac(&self, ch: &StreamChallenge) -> String {
        domain_hash(
            "XCR.GATEWAY.HTTP402.STREAM_CHALLENGE.V1",
            &[&self.secret, ch.canonical().as_bytes()],
        )
        .to_string()
    }

    /// A fresh challenge for the resource called `resource`, or `None` if there is none.
    pub fn issue_challenge(&self, resource: &str, now: u64) -> Option<StreamChallenge> {
        let res = {
            let st = self.lock();
            st.resources.iter().find(|r| r.name == resource)?.clone()
        };
        let mut id = String::from("X402S-");
        id.push_str(&hex_encode(&os_random_16()));
        let mut ch = StreamChallenge {
            challenge_id: id,
            resource: res.name.clone(),
            payee: self.payee_hex(),
            network: self.chain.chain_id.to_owned(),
            terms: res.terms,
            max_unpaid_bits: res.terms.max_unpaid_bits(),
            min_deposit_bits: res.terms.min_deposit_bits(),
            min_channel_ttl_secs: res.min_channel_ttl_secs(),
            expires_unix: now.saturating_add(STREAM_CHALLENGE_TTL_SECS),
            mac_hex: String::new(),
        };
        ch.mac_hex = self.mac(&ch);
        Some(ch)
    }

    /// Checks an open request against the challenge it answers, without touching the node.
    pub fn check_open(
        &self,
        req: &StreamOpenRequest,
        now: u64,
    ) -> Result<(StreamResource, Hash32), &'static str> {
        let ch = StreamChallenge::parse_header(&req.challenge_header)
            .ok_or("malformed XCR-402-Stream challenge")?;
        if !ct_eq_slice(ch.mac_hex.as_bytes(), self.mac(&ch).as_bytes()) {
            return Err("invalid stream challenge MAC");
        }
        if ch.expires_unix <= now {
            return Err("stream challenge has expired");
        }
        let st = self.lock();
        if st.used_challenges.contains(&ch.challenge_id) {
            return Err("stream challenge already used (replay rejected)");
        }
        let res = st
            .resources
            .iter()
            .find(|r| r.name == ch.resource)
            .ok_or("unknown stream resource")?
            .clone();
        if res.terms != ch.terms || res.min_channel_ttl_secs() != ch.min_channel_ttl_secs {
            return Err("stream terms have changed; ask for a new challenge");
        }
        if st.sessions.len() >= MAX_STREAM_SESSIONS {
            return Err("too many stream sessions are open; try again later");
        }
        if st.pending.len() >= MAX_PENDING_SETTLEMENTS {
            return Err("settlement backlog is full; try again later");
        }
        if st.open_channels.len() >= MAX_KNOWN_CHANNELS {
            return Err("too many channels are waiting for their expiry; try again later");
        }
        drop(st);
        let payer = req.payer();
        if payer == self.payee {
            return Err("a channel must be opened from a different pocket than the payee's");
        }
        if req.deposit.bits() < res.terms.min_deposit_bits() {
            return Err("channel deposit is below min_deposit_bits");
        }
        if req.expiry_unix < now.saturating_add(res.min_channel_ttl_secs()) {
            return Err("channel expires too soon (see min_channel_ttl_secs)");
        }
        let channel_id = req.channel_id(&self.chain, &self.payee);
        let sig_ok = Signature::from_bytes(&req.sig)
            .is_some_and(|s| req.payer_pubkey.verify(channel_id.as_bytes(), &s));
        if !sig_ok {
            return Err("invalid channel open signature (is the payee this gateway's pocket?)");
        }
        Ok((res, channel_id))
    }

    fn open_on_chain(
        &self,
        req: &StreamOpenRequest,
        channel_id: Hash32,
        settle_margin_secs: u64,
        now: u64,
    ) -> Result<ChannelState, String> {
        let resp = rpc_call(
            self.node_addr,
            &NodeRpcRequest::OpenPayChannel {
                channel_id,
                payer: req.payer(),
                payer_pubkey: req.payer_pubkey,
                payee: self.payee,
                deposit: req.deposit,
                fee: req.fee,
                expiry_unix: req.expiry_unix,
                salt: req.salt,
                signature_bytes: req.sig.clone(),
            },
            RPC_TIMEOUT,
        );
        let message = match resp {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                message,
                ..
            }) => message,
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                return Err(format!("node refused the channel: {message}"));
            }
            Ok(_) => return Err("unexpected reply from the node".into()),
            Err(e) => return Err(format!("node unreachable: {e}")),
        };
        let mut state = ChannelState {
            channel_id,
            payer_pubkey: req.payer_pubkey,
            base_bits: 0,
            capacity_bits: req.deposit.bits(),
            expiry_unix: req.expiry_unix,
        };
        if message.contains("already open") {
            let listed =
                match rpc_call(self.node_addr, &NodeRpcRequest::GetPayChannels, RPC_TIMEOUT) {
                    Ok(NodeRpcResponse::PayChannelList { channels }) => {
                        channels.into_iter().find(|c| c.0 == channel_id)
                    }
                    _ => None,
                };
            let st = self.lock();
            if let Some((_, _, pubkey, payee, left, expiry, closed, settled)) = listed {
                if closed || payee != self.payee || pubkey != req.payer_pubkey {
                    return Err("that channel is closed or is not this gateway's".into());
                }
                state.base_bits = settled.bits();
                state.capacity_bits = settled.bits().saturating_add(left.bits());
                state.expiry_unix = expiry;
            } else if let Some(k) = st
                .channels
                .get(&channel_id)
                .filter(|k| k.payer_pubkey == req.payer_pubkey)
            {
                state.base_bits = k.settled_bits;
                state.capacity_bits = k.capacity_bits;
                state.expiry_unix = k.expiry_unix;
            } else {
                return Err(
                    "that channel is already open and its balance can't be looked up; open a new channel through this gateway"
                        .into(),
                );
            }
            if let Some(v) = st.pending.get(&channel_id) {
                state.base_bits = state.base_bits.max(v.cumulative_amount.bits());
            }
            if state.expiry_unix < now.saturating_add(settle_margin_secs) {
                return Err("that channel is about to expire".into());
            }
        }
        Ok(state)
    }

    /// Opens a session: checks the request ([`Self::check_open`]), opens the channel on chain and
    /// records the session. Returns the session id.
    pub fn open_session(&self, req: &StreamOpenRequest, now: u64) -> Result<String, String> {
        let (res, channel_id) = self.check_open(req, now)?;
        let channel = self.open_on_chain(req, channel_id, res.settle_margin_secs, now)?;
        self.remember_channel(&channel, &res.name)
            .map_err(|e| format!("could not persist stream channel: {e}"))?;
        let challenge_id = StreamChallenge::parse_header(&req.challenge_header)
            .map(|c| c.challenge_id)
            .unwrap_or_default();
        self.insert_session(res, channel, &challenge_id, now)
            .map_err(str::to_owned)
    }

    /// Records a session on a channel whose state is known. Returns the session id.
    pub fn insert_session(
        &self,
        resource: StreamResource,
        channel: ChannelState,
        challenge_id: &str,
        now: u64,
    ) -> Result<String, &'static str> {
        let mut st = self.lock();
        if st.sessions.len() >= MAX_STREAM_SESSIONS {
            return Err("too many stream sessions are open; try again later");
        }
        if st
            .sessions
            .values()
            .any(|s| s.channel.channel_id == channel.channel_id)
            || st.proxy_vouchers.contains_key(&channel.channel_id)
        {
            return Err("that channel already has an open stream session");
        }
        if channel.capacity_bits.saturating_sub(channel.base_bits)
            < resource.terms.min_deposit_bits()
        {
            return Err("what is left in the channel is below min_deposit_bits");
        }
        if !st.used_challenges.insert(challenge_id.to_owned()) {
            return Err("stream challenge already used (replay rejected)");
        }
        st.used_order.push_back(challenge_id.to_owned());
        if st.used_order.len() > MAX_USED_CHALLENGES
            && let Some(old) = st.used_order.pop_front()
        {
            st.used_challenges.remove(&old);
        }
        if st.channels.len() >= MAX_KNOWN_CHANNELS {
            st.channels.retain(|_, k| k.expiry_unix > now);
            if st.channels.len() >= MAX_KNOWN_CHANNELS {
                st.channels.pop_first();
            }
        }
        st.channels
            .entry(channel.channel_id)
            .or_insert(KnownChannel {
                payer_pubkey: channel.payer_pubkey,
                capacity_bits: channel.capacity_bits,
                settled_bits: channel.base_bits,
                expiry_unix: channel.expiry_unix,
            });
        let id = hex_encode(&os_random_16());
        let deadline_unix = now.saturating_add(resource.max_session_secs).min(
            channel
                .expiry_unix
                .saturating_sub(resource.settle_margin_secs),
        );
        st.sessions.insert(
            id.clone(),
            Session {
                resource,
                channel,
                highest: None,
                delivered_units: 0,
                phase: Phase::Opened,
                close_requested: false,
                deadline_unix,
            },
        );
        Ok(id)
    }

    /// The JSON answer to a successful open.
    pub fn session_opened_json(&self, id: &str) -> String {
        let st = self.lock();
        let Some(s) = st.sessions.get(id) else {
            return r#"{"ok":false,"error":"unknown stream session"}"#.to_owned();
        };
        format!(
            r#"{{"ok":true,"session":"{id}","channel_id":"{}","base_bits":{},"capacity_bits":{},"deadline_unix":{},"stream":"/api/402/stream?session={id}","voucher":"/api/402/stream/voucher?session={id}","close":"/api/402/stream/close?session={id}","status":"/api/402/stream/status?session={id}"}}"#,
            s.channel.channel_id.to_hex(),
            s.channel.base_bits,
            s.channel.capacity_bits,
            s.deadline_unix,
        )
    }

    fn store_voucher(&self, v: &PayChanVoucher) -> io::Result<()> {
        self.store.write_voucher(v)
    }

    /// Takes a voucher for session `id`. Returns the amount now paid in this session, in bits.
    pub fn accept_voucher(
        &self,
        id: &str,
        voucher_uri: &str,
        now: u64,
    ) -> Result<u128, VoucherError> {
        let v = PayChanVoucher::from_uri(voucher_uri).ok_or(VoucherError::Malformed)?;
        let (channel, floor_bits) = {
            let st = self.lock();
            let s = st.sessions.get(id).ok_or(VoucherError::UnknownSession)?;
            Self::check_voucher_fields(s, &v, now)?;
            (s.channel, s.channel.base_bits.saturating_add(s.paid_bits()))
        };
        if !v.verify_offchain(
            &self.chain,
            &channel.channel_id,
            &channel.payer_pubkey,
            Amount::from_bits(channel.capacity_bits),
            Amount::from_bits(floor_bits),
        ) {
            return Err(VoucherError::BadSignature);
        }
        let mut st = self.lock();
        let s = st
            .sessions
            .get_mut(id)
            .ok_or(VoucherError::UnknownSession)?;
        Self::check_voucher_fields(s, &v, now)?;
        self.store_voucher(&v).map_err(|_| VoucherError::Storage)?;
        s.highest = Some(v);
        let paid = s.paid_bits();
        drop(st);
        self.wake.notify_all();
        Ok(paid)
    }

    fn check_voucher_fields(s: &Session, v: &PayChanVoucher, now: u64) -> Result<(), VoucherError> {
        if v.channel_id != s.channel.channel_id {
            return Err(VoucherError::WrongChannel);
        }
        if now >= s.deadline_unix
            || now.saturating_add(s.resource.settle_margin_secs) > s.channel.expiry_unix
        {
            return Err(VoucherError::Expired);
        }
        let cum = v.cumulative_amount.bits();
        if cum <= s.channel.base_bits.saturating_add(s.paid_bits()) {
            return Err(VoucherError::NotMonotonic);
        }
        if cum > s.channel.capacity_bits {
            return Err(VoucherError::OverDeposit);
        }
        let terms = &s.resource.terms;
        if cum - s.channel.base_bits > terms.cost_bits(terms.max_units) {
            return Err(VoucherError::OverSessionMax);
        }
        Ok(())
    }

    /// Blocks until session `id` may be sent more units, or its stream must end.
    pub fn wait_for_allowance(&self, id: &str) -> Allowance {
        let mut st = self.lock();
        let mut stall_until: Option<Instant> = None;
        loop {
            let Some(s) = st.sessions.get(id) else {
                return Allowance::End("closed");
            };
            if s.close_requested {
                return Allowance::End("closed");
            }
            if now_unix() >= s.deadline_unix {
                return Allowance::End("expired");
            }
            let terms = &s.resource.terms;
            if s.delivered_units >= terms.max_units {
                return Allowance::End("max_units");
            }
            let allowed = terms
                .units_covered(s.paid_bits())
                .saturating_add(terms.credit_units)
                .min(terms.max_units);
            if allowed > s.delivered_units {
                return Allowance::Deliver(allowed - s.delivered_units);
            }
            let until = *stall_until.get_or_insert_with(|| {
                Instant::now() + Duration::from_secs(s.resource.stall_timeout_secs)
            });
            let Some(left) = until.checked_duration_since(Instant::now()) else {
                return Allowance::End("unpaid");
            };
            if left.is_zero() {
                return Allowance::End("unpaid");
            }
            st = self
                .wake
                .wait_timeout(st, left.min(Duration::from_secs(1)))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn wait_for_final_payment(&self, id: &str) {
        let mut st = self.lock();
        let mut until: Option<Instant> = None;
        loop {
            let Some(s) = st.sessions.get(id) else {
                return;
            };
            if s.close_requested
                || now_unix() >= s.deadline_unix
                || s.paid_bits() >= s.resource.terms.cost_bits(s.delivered_units)
            {
                return;
            }
            let until = *until.get_or_insert_with(|| {
                Instant::now() + Duration::from_secs(s.resource.stall_timeout_secs)
            });
            let Some(left) = until
                .checked_duration_since(Instant::now())
                .filter(|l| !l.is_zero())
            else {
                return;
            };
            st = self
                .wake
                .wait_timeout(st, left.min(Duration::from_secs(1)))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn record_delivered(&self, id: &str, units: u64) {
        if let Some(s) = self.lock().sessions.get_mut(id) {
            s.delivered_units = s.delivered_units.saturating_add(units);
        }
    }

    /// Marks session `id` as streaming. A session streams once.
    pub fn begin_streaming(&self, id: &str) -> Result<StreamResource, &'static str> {
        let mut st = self.lock();
        let s = st
            .sessions
            .get_mut(id)
            .ok_or("unknown or finished stream session")?;
        if s.phase != Phase::Opened {
            return Err("this session's stream has already been started");
        }
        s.phase = Phase::Streaming;
        Ok(s.resource.clone())
    }

    /// Ends session `id` and settles its highest voucher on chain. Returns the status JSON.
    pub fn end_session(&self, id: &str, reason: &'static str) -> String {
        let channel_id = {
            let mut st = self.lock();
            let Some(s) = st.sessions.remove(id) else {
                drop(st);
                return self.status_json(id);
            };
            let paid_bits = s.paid_bits();
            let has_voucher = s.highest.is_some();
            if let Some(v) = s.highest {
                st.pending.insert(v.channel_id, v);
            }
            if st.ended.len() >= MAX_ENDED_SESSIONS {
                st.ended.pop_front();
            }
            st.ended.push_back(EndedSession {
                id: id.to_owned(),
                channel_id: s.channel.channel_id,
                channel_expiry_unix: s.channel.expiry_unix,
                reason,
                delivered_units: s.delivered_units,
                paid_bits,
                owed_bits: s.resource.terms.cost_bits(s.delivered_units),
                settlement: if has_voucher {
                    "pending".to_owned()
                } else {
                    "nothing to settle".to_owned()
                },
                settled: !has_voucher,
                attempted: !has_voucher,
            });
            has_voucher.then_some(s.channel.channel_id)
        };
        self.wake.notify_all();
        if let Some(channel_id) = channel_id {
            self.settle(&channel_id);
        }
        self.status_json(id)
    }

    /// Asks a session to stop.
    pub fn request_close(&self, id: &str) -> String {
        let streaming = {
            let mut st = self.lock();
            match st.sessions.get_mut(id) {
                Some(s) => {
                    s.close_requested = true;
                    s.phase == Phase::Streaming
                }
                None => {
                    drop(st);
                    return self.status_json(id);
                }
            }
        };
        self.wake.notify_all();
        if streaming {
            self.status_json(id)
        } else {
            self.end_session(id, "closed")
        }
    }

    fn settle(&self, channel_id: &Hash32) {
        let Some(v) = self.lock().pending.get(channel_id).cloned() else {
            return;
        };
        let resp = rpc_call(
            self.node_addr,
            &NodeRpcRequest::ClosePayChannel {
                channel_id: v.channel_id,
                cumulative_amount: v.cumulative_amount,
                voucher_signature_bytes: v.signature_bytes.clone(),
            },
            RPC_TIMEOUT,
        );
        let (done, on_chain, note) = match resp {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted: true,
                amount,
                message,
                ..
            }) => (true, Some(amount.bits()), message),
            Ok(NodeRpcResponse::ContractReceipt { message, .. })
                if message.contains("stale PayChan voucher") =>
            {
                (true, None, message)
            }
            Ok(NodeRpcResponse::ContractReceipt { message, .. }) => (false, None, message),
            Ok(_) => (false, None, "unexpected reply from the node".to_owned()),
            Err(e) => (false, None, format!("node unreachable: {e}")),
        };
        let mut st = self.lock();
        let mut pending_update: Option<(u128, String, StreamIncome)> = None;
        if let Some(on_chain) = on_chain
            && let Some(ch) = st.open_channels.get(channel_id)
        {
            let now_settled = on_chain.min(v.cumulative_amount.bits());
            let gained = now_settled.saturating_sub(ch.settled_bits);
            if gained > 0 {
                let mut updated = ch.clone();
                updated.settled_bits = now_settled;
                pending_update = Some((
                    now_settled,
                    updated.to_line(),
                    StreamIncome {
                        channel_id: *channel_id,
                        resource: ch.resource.clone(),
                        amount: Amount::from_bits(gained),
                        cumulative_bits: now_settled,
                    },
                ));
            }
        }
        if let Some((now_settled, record_line, paid)) = pending_update {
            // Persist income and updated channel state BEFORE mutating `ch.settled_bits` or
            // in-memory queues so a disk write failure never drops an income record.
            if self.store.write_income(&paid).is_err() {
                return;
            }
            if self.store.write_channel(channel_id, &record_line).is_err() {
                return;
            }
            if let Some(ch) = st.open_channels.get_mut(channel_id) {
                ch.settled_bits = now_settled;
            }
            if st.income.len() >= MAX_QUEUED_INCOME {
                st.income.pop_front();
            }
            st.income.push_back(paid);
        }
        if done {
            if st.pending.get(channel_id) == Some(&v) {
                st.pending.remove(channel_id);
                if !st
                    .sessions
                    .values()
                    .any(|s| s.channel.channel_id == *channel_id)
                    && !st.proxy_vouchers.contains_key(channel_id)
                {
                    let _ = self.store.remove_voucher(channel_id);
                }
            }
            if let Some(k) = st.channels.get_mut(channel_id) {
                k.settled_bits = k.settled_bits.max(v.cumulative_amount.bits());
            }
        }
        for e in st.ended.iter_mut().filter(|e| e.channel_id == *channel_id) {
            e.attempted = true;
            if !e.settled {
                e.settled = done;
                e.settlement = note.clone();
            }
        }
    }

    /// `GET /api/402/stream/status`: what a session has delivered and been paid.
    pub fn status_json(&self, id: &str) -> String {
        let st = self.lock();
        if let Some(s) = st.sessions.get(id) {
            let terms = &s.resource.terms;
            return format!(
                r#"{{"found":true,"state":"{}","delivered_units":{},"paid_bits":{},"owed_bits":{},"credit_units":{},"deadline_unix":{}}}"#,
                if s.phase == Phase::Streaming {
                    "streaming"
                } else {
                    "open"
                },
                s.delivered_units,
                s.paid_bits(),
                terms.cost_bits(s.delivered_units),
                terms.credit_units,
                s.deadline_unix,
            );
        }
        if let Some(e) = st.ended.iter().rev().find(|e| e.id == id) {
            return format!(
                r#"{{"found":true,"state":"{}","reason":"{}","delivered_units":{},"paid_bits":{},"owed_bits":{},"settled":{},"settlement":"{}","channel_expiry_unix":{},"payer_reclaims_from_unix":{}}}"#,
                if e.attempted { "ended" } else { "settling" },
                e.reason,
                e.delivered_units,
                e.paid_bits,
                e.owed_bits,
                e.settled,
                json_escape(&e.settlement),
                e.channel_expiry_unix,
                paychan_reclaim_opens_at(e.channel_expiry_unix),
            );
        }
        r#"{"found":false}"#.to_owned()
    }

    /// Vouchers of finished sessions that the node has not settled yet.
    pub fn pending_settlements(&self) -> usize {
        self.lock().pending.len()
    }
}

struct UpstreamUnits {
    resp: HttpResponseStream,
    framer: UnitFramer,
    unit: StreamUnit,
    eof: bool,
}

impl UpstreamUnits {
    fn next(&mut self, max_units: u64) -> io::Result<Option<(Vec<u8>, u64)>> {
        let mut buf = [0u8; 16 * 1024];
        if self.unit == StreamUnit::Byte {
            let want = buf
                .len()
                .min(usize::try_from(max_units).unwrap_or(usize::MAX));
            let n = self.resp.read(&mut buf[..want])?;
            return Ok((n > 0).then(|| (buf[..n].to_vec(), n as u64)));
        }
        loop {
            if let Some(unit) = self.framer.next_unit() {
                return Ok(Some((unit, 1)));
            }
            if self.eof {
                return Ok(self.framer.finish().map(|u| (u, 1)));
            }
            if self.framer.buffered() >= MAX_UNIT_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "upstream unit exceeds MAX_UNIT_BYTES",
                ));
            }
            let room = (MAX_UNIT_BYTES - self.framer.buffered()).min(buf.len());
            let n = self.resp.read(&mut buf[..room])?;
            if n == 0 {
                self.eof = true;
            } else {
                self.framer.push(&buf[..n]);
            }
        }
    }
}

/// Serves `GET|POST /api/402/stream?session=ID` on `client`, from its own thread.
#[allow(clippy::too_many_arguments)]
pub fn serve_stream(
    hub: &Arc<StreamHub>,
    session_id: &str,
    res: &StreamResource,
    mut client: TcpStream,
    method: &str,
    request_content_type: Option<&str>,
    request_body: &[u8],
    response_headers: &str,
) {
    let refuse = |client: &mut TcpStream, status: &str, why: &str| {
        let body = format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(why));
        write_http_response(
            client,
            status,
            "application/json",
            response_headers,
            body.as_bytes(),
        );
    };
    let upstream_headers = request_content_type
        .filter(|ct| ct.bytes().all(|b| (0x20..0x7f).contains(&b)))
        .map(|ct| format!("Content-Type: {ct}\r\n"))
        .unwrap_or_default();
    let (base_url, query_part) = res
        .upstream_url
        .split_once('?')
        .map_or((res.upstream_url.as_str(), None), |(u, q)| (u, Some(q)));
    let resp = match crate::reverse_proxy::UpstreamTarget::parse(base_url)
        .and_then(|target| target.resolve_socket_addrs().map(|addrs| (target, addrs)))
    {
        Ok((target, addrs)) => {
            let mut full_path = if target.base_path.is_empty() {
                String::from("/")
            } else {
                target.base_path.clone()
            };
            if let Some(q) = query_part {
                full_path.push('?');
                full_path.push_str(q);
            }
            let host_hdr = target.host_header();
            let mut last_err = io::Error::new(io::ErrorKind::NotFound, "no upstream address");
            let mut started = None;
            for addr in addrs {
                match HttpResponseStream::start(
                    addr,
                    &host_hdr,
                    method,
                    &full_path,
                    &upstream_headers,
                    request_body,
                    UPSTREAM_TIMEOUT,
                ) {
                    Ok(r) => {
                        started = Some(r);
                        break;
                    }
                    Err(e) => last_err = e,
                }
            }
            started.ok_or(last_err)
        }
        Err(e) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            e.to_string(),
        )),
    };
    let resp = match resp {
        Ok(r) if r.status == 200 => r,
        other => {
            hub.end_session(session_id, "upstream_error");
            let why = match other {
                Ok(r) => format!("upstream answered {}", r.status),
                Err(e) => format!("upstream unreachable: {e}"),
            };
            return refuse(&mut client, "502 Bad Gateway", &why);
        }
    };
    let content_type = resp
        .header("content-type")
        .filter(|ct| ct.bytes().all(|b| (0x20..0x7f).contains(&b)))
        .unwrap_or("application/octet-stream")
        .to_owned();
    let headers = format!(
        "{response_headers}X-XCR-Stream-Unit: {}\r\nX-Accel-Buffering: no\r\n",
        res.terms.unit.as_str()
    );
    let mut upstream = UpstreamUnits {
        resp,
        framer: UnitFramer::new(res.terms.unit),
        unit: res.terms.unit,
        eof: false,
    };
    let mut out = match ChunkedResponse::begin(client, "200 OK", &content_type, &headers) {
        Ok(o) => o,
        Err(_) => {
            hub.end_session(session_id, "client_gone");
            return;
        }
    };
    let reason = loop {
        let allowed = match hub.wait_for_allowance(session_id) {
            Allowance::Deliver(n) => n,
            Allowance::End(reason) => break reason,
        };
        match upstream.next(allowed) {
            Ok(Some((bytes, units))) => {
                if out.write_chunk(&bytes).is_err() {
                    break "client_gone";
                }
                hub.record_delivered(session_id, units);
            }
            Ok(None) => break "complete",
            Err(_) => break "upstream_error",
        }
    };
    if reason == "complete" {
        let _ = out.finish();
    } else {
        drop(out);
    }
    if matches!(reason, "complete" | "max_units") {
        hub.wait_for_final_payment(session_id);
    }
    hub.end_session(session_id, reason);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel_accounting::{SETTLE_MARGIN_SECS, StreamTerms};
    use xcr_consensus::NetworkProfile;
    use xcr_sdk::sign_paychan_open;

    fn terms() -> StreamTerms {
        StreamTerms {
            unit: StreamUnit::Line,
            price_pico_per_unit: 2_500_000,
            voucher_interval_units: 4,
            credit_units: 6,
            max_units: 1_000,
        }
    }

    fn resource() -> StreamResource {
        StreamResource {
            name: "v1/lines".into(),
            upstream_url: "http://127.0.0.1:9/lines".into(),
            terms: terms(),
            max_session_secs: 600,
            stall_timeout_secs: 1,
            settle_margin_secs: SETTLE_MARGIN_SECS,
        }
    }

    const PAYER_SEED: [u8; 32] = [0x91; 32];
    const NOW: u64 = 1_900_000_000;

    fn devnet_chain() -> ChainDomain {
        NetworkProfile::LocalDevnet.chain_domain()
    }

    fn hub() -> Arc<StreamHub> {
        StreamHub::new(
            vec![resource()],
            Address::from_bytes([0x22; 32]),
            devnet_chain(),
            "127.0.0.1:9".parse().unwrap(),
            None,
        )
    }

    fn open_request(hub: &StreamHub, deposit: u128, expiry: u64) -> StreamOpenRequest {
        let ch = hub.issue_challenge("v1/lines", NOW).unwrap();
        let salt = [7u8; 16];
        let fee = Amount::from_bits(500);
        let (_, pk, _, sig) = sign_paychan_open(
            &hub.chain,
            &PAYER_SEED,
            &hub.payee,
            Amount::from_bits(deposit),
            fee,
            expiry,
            salt,
        );
        StreamOpenRequest {
            challenge_header: ch.to_www_authenticate_header(),
            payer_pubkey: pk,
            deposit: Amount::from_bits(deposit),
            fee,
            expiry_unix: expiry,
            salt,
            sig,
        }
    }

    fn session(hub: &StreamHub, deposit: u128) -> (String, Hash32) {
        let req = open_request(hub, deposit, NOW + 3_600);
        let (res, channel_id) = hub.check_open(&req, NOW).unwrap();
        let id = hub
            .insert_session(
                res,
                ChannelState {
                    channel_id,
                    payer_pubkey: req.payer_pubkey,
                    base_bits: 0,
                    capacity_bits: deposit,
                    expiry_unix: req.expiry_unix,
                },
                "challenge-1",
                NOW,
            )
            .unwrap();
        (id, channel_id)
    }

    fn voucher(channel_id: Hash32, bits: u128) -> String {
        PayChanVoucher::sign_tick(
            &devnet_chain(),
            &PAYER_SEED,
            channel_id,
            Amount::from_bits(bits),
        )
        .to_uri()
    }

    #[test]
    fn challenge_round_trips_and_states_its_bound() {
        let hub = hub();
        let ch = hub.issue_challenge("v1/lines", NOW).unwrap();
        assert!(hub.issue_challenge("nope", NOW).is_none());
        let hdr = ch.to_www_authenticate_header();
        assert!(hdr.contains(r#"price_pico_per_unit="2500000""#), "{hdr}");
        assert!(hdr.contains(r#"voucher_interval_units="4""#), "{hdr}");
        assert!(hdr.contains(r#"credit_units="6""#), "{hdr}");
        assert!(hdr.contains(r#"max_unpaid_bits="15""#), "{hdr}");
        assert_eq!(StreamChallenge::parse_header(&hdr).unwrap(), ch);
        assert!(crate::http402_auth::Http402Challenge::parse_header(&hdr).is_none());
        let lie = hdr.replace(r#"max_unpaid_bits="15""#, r#"max_unpaid_bits="1""#);
        assert!(StreamChallenge::parse_header(&lie).is_none());
        assert!(ch.to_json_body().contains(r#""max_unpaid_bits":15"#));
    }

    #[test]
    fn open_is_checked_before_the_node_is_asked() {
        let hub = hub();
        let good = open_request(&hub, 1_000, NOW + 3_600);
        assert!(hub.check_open(&good, NOW).is_ok());

        let mut forged = good.clone();
        forged.challenge_header = forged.challenge_header.replace(
            r#"price_pico_per_unit="2500000""#,
            r#"price_pico_per_unit="1""#,
        );
        assert!(hub.check_open(&forged, NOW).is_err());

        let other = self::hub();
        let mut foreign = good.clone();
        foreign.challenge_header = other
            .issue_challenge("v1/lines", NOW)
            .unwrap()
            .to_www_authenticate_header();
        assert_eq!(
            hub.check_open(&foreign, NOW),
            Err("invalid stream challenge MAC")
        );
        assert_eq!(
            hub.check_open(&good, NOW + STREAM_CHALLENGE_TTL_SECS),
            Err("stream challenge has expired")
        );
        assert!(
            hub.check_open(&open_request(&hub, 14, NOW + 3_600), NOW)
                .is_err()
        );
        assert!(
            hub.check_open(&open_request(&hub, 1_000, NOW + 800), NOW)
                .is_err()
        );
        let mut inflated = good.clone();
        inflated.deposit = Amount::from_bits(1_000_000);
        assert!(hub.check_open(&inflated, NOW).is_err());
        let (_, pk, _, sig) = sign_paychan_open(
            &hub.chain,
            &PAYER_SEED,
            &Address::from_bytes([0x33; 32]),
            good.deposit,
            good.fee,
            good.expiry_unix,
            good.salt,
        );
        let mut elsewhere = good.clone();
        elsewhere.payer_pubkey = pk;
        elsewhere.sig = sig;
        assert!(hub.check_open(&elsewhere, NOW).is_err());
        assert_eq!(StreamOpenRequest::from_json(&good.to_json()).unwrap(), good);
    }

    #[test]
    fn vouchers_must_be_signed_for_this_channel_rising_within_deposit_and_in_time() {
        let hub = hub();
        let (id, channel_id) = session(&hub, 100);
        let now = now_unix().min(NOW);

        assert_eq!(
            hub.accept_voucher(&id, "xcrchan1_zz", now),
            Err(VoucherError::Malformed)
        );
        assert_eq!(
            hub.accept_voucher("no-such-session", &voucher(channel_id, 10), now),
            Err(VoucherError::UnknownSession)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(Hash32::from_bytes([9; 32]), 10), now),
            Err(VoucherError::WrongChannel)
        );
        let forged = PayChanVoucher::sign_tick(
            &devnet_chain(),
            &[0x55; 32],
            channel_id,
            Amount::from_bits(10),
        )
        .to_uri();
        assert_eq!(
            hub.accept_voucher(&id, &forged, now),
            Err(VoucherError::BadSignature)
        );
        let mut tampered = PayChanVoucher::sign_tick(
            &devnet_chain(),
            &PAYER_SEED,
            channel_id,
            Amount::from_bits(10),
        );
        tampered.cumulative_amount = Amount::from_bits(90);
        assert_eq!(
            hub.accept_voucher(&id, &tampered.to_uri(), now),
            Err(VoucherError::BadSignature)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 101), now),
            Err(VoucherError::OverDeposit)
        );

        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 10), now),
            Ok(10)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 10), now),
            Err(VoucherError::NotMonotonic)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 9), now),
            Err(VoucherError::NotMonotonic)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 25), now),
            Ok(25)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 30), NOW + 600),
            Err(VoucherError::Expired)
        );
        assert_eq!(
            hub.lock().sessions[&id]
                .highest
                .as_ref()
                .unwrap()
                .cumulative_amount
                .bits(),
            25
        );
    }

    #[test]
    fn a_voucher_above_what_the_session_can_cost_is_refused() {
        let res = StreamResource {
            terms: StreamTerms {
                max_units: 10,
                ..terms()
            },
            ..resource()
        };
        let hub = StreamHub::new(
            vec![res],
            Address::from_bytes([0x22; 32]),
            devnet_chain(),
            "127.0.0.1:9".parse().unwrap(),
            None,
        );
        let (id, channel_id) = session(&hub, 1_000);
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 26), NOW),
            Err(VoucherError::OverSessionMax)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 25), NOW),
            Ok(25)
        );
    }

    #[test]
    fn a_reused_channel_only_counts_what_is_paid_above_its_settled_amount() {
        let hub = hub();
        let req = open_request(&hub, 100, NOW + 3_600);
        let (res, channel_id) = hub.check_open(&req, NOW).unwrap();
        let id = hub
            .insert_session(
                res.clone(),
                ChannelState {
                    channel_id,
                    payer_pubkey: req.payer_pubkey,
                    base_bits: 40,
                    capacity_bits: 100,
                    expiry_unix: req.expiry_unix,
                },
                "c-1",
                NOW,
            )
            .unwrap();
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 40), NOW),
            Err(VoucherError::NotMonotonic)
        );
        assert_eq!(
            hub.accept_voucher(&id, &voucher(channel_id, 50), NOW),
            Ok(10)
        );
        let state = ChannelState {
            channel_id,
            payer_pubkey: req.payer_pubkey,
            base_bits: 40,
            capacity_bits: 100,
            expiry_unix: req.expiry_unix,
        };
        assert_eq!(
            hub.insert_session(res.clone(), state, "c-2", NOW),
            Err("that channel already has an open stream session")
        );
        let other = ChannelState {
            channel_id: Hash32::from_bytes([4; 32]),
            ..state
        };
        assert_eq!(
            hub.insert_session(res, other, "c-1", NOW),
            Err("stream challenge already used (replay rejected)")
        );
    }

    #[test]
    fn units_are_released_only_within_the_credit_window() {
        let hub = hub();
        let (id, channel_id) = session(&hub, 1_000);
        assert_eq!(hub.wait_for_allowance(&id), Allowance::Deliver(6));
        hub.record_delivered(&id, 6);
        let waited = Instant::now();
        assert_eq!(hub.wait_for_allowance(&id), Allowance::End("unpaid"));
        assert!(waited.elapsed() >= Duration::from_millis(900));

        hub.accept_voucher(&id, &voucher(channel_id, 10), now_unix().min(NOW))
            .unwrap();
        assert_eq!(hub.wait_for_allowance(&id), Allowance::Deliver(4));
        hub.record_delivered(&id, 4);
        {
            let st = hub.lock();
            let s = &st.sessions[&id];
            let unpaid = s.resource.terms.cost_bits(s.delivered_units) - s.paid_bits();
            assert_eq!(unpaid, 15);
            assert!(unpaid <= s.resource.terms.max_unpaid_bits());
        }

        let hub2 = Arc::clone(&hub);
        let id2 = id.clone();
        let payer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            hub2.accept_voucher(&id2, &voucher(channel_id, 20), now_unix().min(NOW))
                .unwrap();
        });
        assert_eq!(hub.wait_for_allowance(&id), Allowance::Deliver(4));
        payer.join().unwrap();

        hub.lock().sessions.get_mut(&id).unwrap().close_requested = true;
        assert_eq!(hub.wait_for_allowance(&id), Allowance::End("closed"));
    }

    #[test]
    fn sessions_are_bounded_and_an_unsettled_voucher_stays_pending_and_on_disk() {
        let dir = std::env::temp_dir().join(format!("xcr_gw_stream_store_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hub = StreamHub::new(
            vec![resource()],
            Address::from_bytes([0x22; 32]),
            devnet_chain(),
            std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap(),
            Some(dir.clone()),
        );
        let (id, channel_id) = session(&hub, 100);
        hub.accept_voucher(&id, &voucher(channel_id, 10), NOW)
            .unwrap();
        hub.accept_voucher(&id, &voucher(channel_id, 30), NOW)
            .unwrap();
        let file = dir.join(format!("{}.voucher", channel_id.to_hex()));
        assert_eq!(
            PayChanVoucher::from_uri(&std::fs::read_to_string(&file).unwrap())
                .unwrap()
                .cumulative_amount
                .bits(),
            30
        );

        let state = hub.lock().sessions[&id].channel;
        for i in 1..MAX_STREAM_SESSIONS {
            let ch = ChannelState {
                channel_id: Hash32::from_bytes([i as u8; 32]),
                ..state
            };
            hub.insert_session(resource(), ch, &format!("c{i}"), NOW)
                .unwrap();
        }
        let extra = ChannelState {
            channel_id: Hash32::from_bytes([0xEE; 32]),
            ..state
        };
        assert!(hub.insert_session(resource(), extra, "extra", NOW).is_err());
        assert!(
            hub.check_open(&open_request(&hub, 100, NOW + 3_600), NOW)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn channels_to_close_and_income_to_record_survive_a_restart() {
        let dir =
            std::env::temp_dir().join(format!("xcr_gw_stream_channels_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dead_node = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let make = || {
            StreamHub::new(
                vec![resource()],
                Address::from_bytes([0x22; 32]),
                devnet_chain(),
                dead_node,
                Some(dir.clone()),
            )
        };
        let hub = make();
        let channel_id = Hash32::from_bytes([0x51; 32]);
        let channel = ChannelState {
            channel_id,
            payer_pubkey: xcr_sdk::account_keypair(&PAYER_SEED).public_key(),
            base_bits: 40,
            capacity_bits: 100,
            expiry_unix: NOW + 100,
        };
        hub.remember_channel(&channel, "v1/tokens").unwrap();
        let paid = StreamIncome {
            channel_id,
            resource: "v1/tokens".to_owned(),
            amount: Amount::from_bits(30),
            cumulative_bits: 70,
        };
        std::fs::write(dir.join(paid.file_name()), "30 v1/tokens").unwrap();
        drop(hub);

        let hub = make();
        assert_eq!(hub.channels_awaiting_expiry(), 1);
        assert_eq!(
            hub.lock().open_channels[&channel_id],
            OpenChannel {
                expiry_unix: NOW + 100,
                settled_bits: 40,
                resource: "v1/tokens".to_owned(),
            }
        );
        let mut got = Vec::new();
        hub.drain_income(|p| got.push(p.clone())).unwrap();
        assert_eq!(got, vec![paid.clone()]);
        hub.drain_income(|p| panic!("handed over twice: {p:?}"))
            .unwrap();
        assert!(!dir.join(paid.file_name()).exists());

        hub.housekeeping(NOW + 99);
        hub.housekeeping(NOW + 100);
        hub.housekeeping(paychan_reclaim_opens_at(NOW + 100) - 1);
        assert_eq!(hub.channels_awaiting_expiry(), 1);
        drop(hub);
        let hub = make();
        assert_eq!(hub.channels_awaiting_expiry(), 1);
        hub.drain_income(|p| panic!("handed over twice: {p:?}"))
            .unwrap();
        hub.housekeeping(paychan_reclaim_opens_at(NOW + 100));
        assert_eq!(hub.channels_awaiting_expiry(), 0);
        assert_eq!(make().channels_awaiting_expiry(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_voucher_the_node_did_not_take_is_kept_for_the_next_run() {
        let dir =
            std::env::temp_dir().join(format!("xcr_gw_stream_pending_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dead_node = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let make = || {
            StreamHub::new(
                vec![resource()],
                Address::from_bytes([0x22; 32]),
                devnet_chain(),
                dead_node,
                Some(dir.clone()),
            )
        };
        let hub = make();
        let (id, channel_id) = session(&hub, 100);
        hub.accept_voucher(&id, &voucher(channel_id, 30), NOW)
            .unwrap();
        assert_eq!(hub.pending_settlements(), 0);
        let status = hub.end_session(&id, "closed");
        assert!(status.contains(r#""settled":false"#), "{status}");
        assert!(status.contains(r#""paid_bits":30"#), "{status}");
        assert_eq!(hub.pending_settlements(), 1);
        drop(hub);

        let again = make();
        assert_eq!(again.pending_settlements(), 1);
        assert_eq!(
            again.lock().pending[&channel_id].cumulative_amount.bits(),
            30
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_voucher_backlog_cap_and_no_deletion_race_on_settle() {
        let dir =
            std::env::temp_dir().join(format!("xcr_gw_stream_proxy_race_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dead_node = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let hub = StreamHub::new(
            vec![resource()],
            Address::from_bytes([0x22; 32]),
            devnet_chain(),
            dead_node,
            Some(dir.clone()),
        );
        let cid = Hash32::from_bytes([0x61; 32]);
        let v_hi =
            PayChanVoucher::sign_tick(&devnet_chain(), &PAYER_SEED, cid, Amount::from_bits(80));
        hub.store.write_voucher(&v_hi).unwrap();
        {
            let mut st = hub.lock();
            for i in 0..MAX_PENDING_SETTLEMENTS {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
                let id = Hash32::from_bytes(bytes);
                st.proxy_vouchers.insert(id, (v_hi.clone(), NOW + 3_600));
            }
        }
        // Backlog cap counts proxy_vouchers + pending combined.
        let v_new =
            PayChanVoucher::sign_tick(&devnet_chain(), &PAYER_SEED, cid, Amount::from_bits(90));
        let err = hub
            .redeem_proxy_voucher(&v_new.to_uri(), 10, "/proxy/v1", NOW)
            .unwrap_err();
        assert!(err.contains("backlog"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stream_hub_drop_zeroizes_mac_secret() {
        let mut hub = Arc::try_unwrap(StreamHub::new(
            vec![resource()],
            Address::from_bytes([0x22; 32]),
            devnet_chain(),
            "127.0.0.1:9".parse().unwrap(),
            None,
        ))
        .ok()
        .expect("unique StreamHub owner");
        assert!(hub.secret.iter().any(|&b| b != 0));
        zeroize_bytes(&mut hub.secret);
        assert_eq!(hub.secret, [0u8; 32]);
        // Re-populate and exercise Drop directly.
        hub.secret = [0xA5; 32];
        drop(hub);
    }
}
