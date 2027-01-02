// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Scoped AI-agent spending guardrails, owner approval queue, and payment-channel budget tracking
//! (`ScopedAgentPolicy`, `ScopedAgentAccount`, `PendingApproval`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use xcr_consensus::NetworkProfile;
use xcr_crypto::{PublicKey, SignatureScheme, domain_hash, os_random_16};
use xcr_http_kit::{json_escape, percent_decode, query_param};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{
    PayChanVoucher, ZeroizingSeed, hex_decode_array, paychan_open_signing_digest,
    paychan_reclaim_digest, paychan_reclaim_opens_at, paychan_tick_digest, sign_self_contained,
};

use crate::channel_accounting::{StreamChallenge, StreamOpenRequest, StreamTerms};
use crate::http402_auth::{Http402Challenge, Http402Credential};
use crate::stream_server::now_unix;
use crate::unit_framer::StreamUnit;

/// Most streaming channels a scoped agent keeps track of at once.
pub const MAX_AGENT_STREAM_CHANNELS: usize = 16;
/// How much longer than the seller's minimum an agent's channel runs, unless
/// [`ScopedAgentAccount::stream_channel_extra_secs`] says otherwise.
pub const AGENT_CHANNEL_EXTRA_SECS: u64 = 300;
/// Most payments waiting for the owner's answer at once.
pub const MAX_PENDING_APPROVALS: usize = 32;
/// How long a payment waits for the owner's answer before it is forgotten.
pub const APPROVAL_TTL_SECS: u64 = 15 * 60;

/// Hard spending guardrails for an autonomous AI agent's scoped Account/delegate key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedAgentPolicy {
    /// Maximum amount an agent may pay on any single `HTTP 402` or MCP tool call.
    pub max_per_call: Amount,
    /// Maximum cumulative amount an agent may spend within a UTC day (`86,400s`).
    pub max_per_day: Amount,
    /// A payment (or stream deposit) larger than this is not made until the owner approves it.
    pub confirm_above: Amount,
    /// Most payments and channel openings the agent may make in any 60 seconds.
    pub max_paid_calls_per_minute: u32,
    /// Optional recipient allowlist (empty = any valid `XCR` stealth/account recipient).
    pub allowed_recipients: BTreeSet<String>,
    /// Emergency kill-switch pausing all autonomous payments instantly.
    pub paused: bool,
}

impl Default for ScopedAgentPolicy {
    fn default() -> Self {
        Self {
            max_per_call: Amount::from_chips(50)
                .unwrap_or(Amount::from_bits(50 * xcr_primitives::BITS_PER_CHIP)),
            max_per_day: Amount::from_credits(5)
                .unwrap_or(Amount::from_bits(5 * xcr_primitives::BITS_PER_CREDIT)),
            confirm_above: Amount::from_chips(10)
                .unwrap_or(Amount::from_bits(10 * xcr_primitives::BITS_PER_CHIP)),
            max_paid_calls_per_minute: 30,
            allowed_recipients: BTreeSet::new(),
            paused: false,
        }
    }
}

/// Where a payment that needs the owner's approval stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApprovalState {
    Waiting,
    Approved,
    Declined,
}

impl ApprovalState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Approved => "approved",
            Self::Declined => "declined",
        }
    }
}

/// A payment the agent asked for that is over [`ScopedAgentPolicy::confirm_above`].
#[derive(Clone, Debug)]
pub struct PendingApproval {
    /// `apv_` and 16 hex digits: what the owner's answer names.
    pub id: String,
    /// Binds the approval to exactly this payment: its kind, challenge, recipient and amount.
    key: Hash32,
    /// `"402 payment"` or `"stream deposit"`.
    pub what: &'static str,
    pub recipient: String,
    pub resource: String,
    pub amount: Amount,
    pub asked_unix: u64,
    pub state: ApprovalState,
}

/// A payment channel a scoped agent opened to pay for a stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentStreamChannel {
    pub channel_id: Hash32,
    /// The seller's account address (64 hex digits).
    pub payee: String,
    pub deposit: Amount,
    /// When the agent signed the channel's opening: the day whose budget the deposit counts in.
    pub opened_unix: u64,
    pub expiry_unix: u64,
    /// The seller's terms when the channel was opened: every voucher is priced by these.
    pub terms: StreamTerms,
    /// The cumulative amount of the highest voucher signed so far, in bits.
    pub signed_bits: u128,
}

/// Scoped AI-Agent wallet engine exposed to local MCP clients (`POST /mcp`).
pub struct ScopedAgentAccount {
    agent_seed: Option<ZeroizingSeed>,
    pub policy: ScopedAgentPolicy,
    pub current_utc_day: u64,
    pub spent_today: Amount,
    pub calls_paid_today: u64,
    pub network: NetworkProfile,
    pub node_addr: SocketAddr,
    /// How much longer than the seller's minimum this agent's channels run.
    pub stream_channel_extra_secs: u64,
    stream_channels: Vec<AgentStreamChannel>,
    /// Highest signed voucher URI per open stream channel, persisted across restarts.
    stream_vouchers: BTreeMap<Hash32, String>,
    /// When the recent payments were made, for [`ScopedAgentPolicy::max_paid_calls_per_minute`].
    recent_payments: VecDeque<u64>,
    /// Payments waiting for, or answered by, the owner.
    approvals: VecDeque<PendingApproval>,
    /// Where the policy and the day's spending are kept, if anywhere ([`Self::with_state_file`]).
    state_file: Option<PathBuf>,
}

impl ScopedAgentAccount {
    pub fn new(
        agent_seed: Option<ZeroizingSeed>,
        policy: ScopedAgentPolicy,
        network: NetworkProfile,
        node_addr: SocketAddr,
    ) -> Self {
        Self {
            agent_seed,
            policy,
            current_utc_day: now_unix() / 86_400,
            spent_today: Amount::ZERO,
            calls_paid_today: 0,
            network,
            node_addr,
            stream_channel_extra_secs: AGENT_CHANNEL_EXTRA_SECS,
            stream_channels: Vec::new(),
            stream_vouchers: BTreeMap::new(),
            recent_payments: VecDeque::new(),
            approvals: VecDeque::new(),
            state_file: None,
        }
    }

    pub fn with_state_file(mut self, path: PathBuf) -> Self {
        if let Ok(text) = std::fs::read_to_string(&path) {
            self.load_state(&text);
        }
        self.state_file = Some(path);
        self
    }

    fn load_state(&mut self, text: &str) {
        let mut allowed = BTreeSet::new();
        let mut channels = Vec::new();
        let mut vouchers = BTreeMap::new();
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let bits = || v.parse::<u128>().ok().map(Amount::from_bits);
            match k {
                "max_per_call_bits" => {
                    if let Some(a) = bits() {
                        self.policy.max_per_call = a;
                    }
                }
                "max_per_day_bits" => {
                    if let Some(a) = bits() {
                        self.policy.max_per_day = a;
                    }
                }
                "confirm_above_bits" => {
                    if let Some(a) = bits() {
                        self.policy.confirm_above = a;
                    }
                }
                "max_paid_calls_per_minute" => {
                    if let Ok(n) = v.parse() {
                        self.policy.max_paid_calls_per_minute = n;
                    }
                }
                "paused" => self.policy.paused = v == "true",
                "allowed_recipient" if !v.is_empty() => {
                    allowed.insert(v.to_owned());
                }
                "day" => {
                    if let Ok(d) = v.parse() {
                        self.current_utc_day = d;
                    }
                }
                "spent_today_bits" => {
                    if let Some(a) = bits() {
                        self.spent_today = a;
                    }
                }
                "calls_paid_today" => {
                    if let Ok(n) = v.parse() {
                        self.calls_paid_today = n;
                    }
                }
                "stream_channel" if channels.len() < MAX_AGENT_STREAM_CHANNELS => {
                    if let Some((ch, voucher_opt)) = parse_persisted_stream_channel(v) {
                        if let Some(v_uri) = voucher_opt {
                            vouchers.insert(ch.channel_id, v_uri);
                        }
                        channels.push(ch);
                    }
                }
                _ => {}
            }
        }
        self.policy.allowed_recipients = allowed;
        self.stream_channels = channels;
        self.stream_vouchers = vouchers;
    }

    fn state_text(&self) -> String {
        let mut out = format!(
            "max_per_call_bits={}\nmax_per_day_bits={}\nconfirm_above_bits={}\nmax_paid_calls_per_minute={}\npaused={}\nday={}\nspent_today_bits={}\ncalls_paid_today={}\n",
            self.policy.max_per_call.bits(),
            self.policy.max_per_day.bits(),
            self.policy.confirm_above.bits(),
            self.policy.max_paid_calls_per_minute,
            self.policy.paused,
            self.current_utc_day,
            self.spent_today.bits(),
            self.calls_paid_today,
        );
        for r in &self.policy.allowed_recipients {
            out.push_str(&format!("allowed_recipient={r}\n"));
        }
        for ch in &self.stream_channels {
            let voucher = self
                .stream_vouchers
                .get(&ch.channel_id)
                .map(String::as_str)
                .unwrap_or("");
            out.push_str(&format!(
                "stream_channel={}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                ch.channel_id.to_hex(),
                ch.payee,
                ch.deposit.bits(),
                ch.opened_unix,
                ch.expiry_unix,
                ch.terms.unit.as_str(),
                ch.terms.price_pico_per_unit,
                ch.terms.voucher_interval_units,
                ch.terms.credit_units,
                ch.terms.max_units,
                ch.signed_bits,
                voucher,
            ));
        }
        out
    }

    /// Writes the policy and the day's spending to the state file, if there is one.
    pub fn save_state(&self) -> std::io::Result<()> {
        match &self.state_file {
            Some(path) => {
                xcr_sdk::owner_only::write_owner_only_file(path, self.state_text().as_bytes())
            }
            None => Ok(()),
        }
    }

    /// Replaces the policy (the owner's call, never the agent's) and saves it.
    pub fn set_policy(&mut self, policy: ScopedAgentPolicy) -> std::io::Result<()> {
        self.policy = policy;
        self.save_state()
    }

    /// The payments waiting for the owner, and those answered but not yet made.
    pub fn approvals(&mut self, now: u64) -> Vec<PendingApproval> {
        self.forget_old_approvals(now);
        self.approvals.iter().cloned().collect()
    }

    /// The owner's answer to approval `id`. `false` if there is no such request (any more).
    pub fn answer_approval(&mut self, id: &str, approve: bool, now: u64) -> bool {
        self.forget_old_approvals(now);
        match self
            .approvals
            .iter_mut()
            .find(|a| a.id == id && a.state == ApprovalState::Waiting)
        {
            Some(a) => {
                a.state = if approve {
                    ApprovalState::Approved
                } else {
                    ApprovalState::Declined
                };
                true
            }
            None => false,
        }
    }

    fn forget_old_approvals(&mut self, now: u64) {
        self.approvals
            .retain(|a| now.saturating_sub(a.asked_unix) < APPROVAL_TTL_SECS);
    }

    fn check_rate(&mut self, now: u64) -> Result<(), String> {
        while self
            .recent_payments
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= 60)
        {
            self.recent_payments.pop_front();
        }
        if self.recent_payments.len() >= self.policy.max_paid_calls_per_minute as usize {
            return Err(format!(
                "the agent may make at most {} payments a minute; try again shortly",
                self.policy.max_paid_calls_per_minute
            ));
        }
        Ok(())
    }

    fn owner_approval(
        &mut self,
        key: Hash32,
        what: &'static str,
        recipient: &str,
        resource: &str,
        amount: Amount,
        now: u64,
    ) -> Result<(), String> {
        if amount <= self.policy.confirm_above {
            return Ok(());
        }
        self.forget_old_approvals(now);
        if let Some(at) = self.approvals.iter().position(|a| a.key == key) {
            let a = &self.approvals[at];
            return match a.state {
                ApprovalState::Approved => {
                    self.approvals.remove(at);
                    Ok(())
                }
                ApprovalState::Declined => Err(format!(
                    "the owner declined this payment ({}); do not ask again",
                    a.id
                )),
                ApprovalState::Waiting => Err(awaiting_owner(&a.id, amount)),
            };
        }
        if self.approvals.len() >= MAX_PENDING_APPROVALS {
            return Err("too many payments are waiting for the owner's approval".to_owned());
        }
        let id = format!("apv_{}", &Hash32(os_random_16_padded()).to_hex()[..16]);
        self.approvals.push_back(PendingApproval {
            id: id.clone(),
            key,
            what,
            recipient: recipient.to_owned(),
            resource: resource.to_owned(),
            amount,
            asked_unix: now,
            state: ApprovalState::Waiting,
        });
        Err(awaiting_owner(&id, amount))
    }

    fn roll_day(&mut self, now: u64) {
        let day = now / 86_400;
        if day > self.current_utc_day {
            self.current_utc_day = day;
            self.spent_today = Amount::ZERO;
            self.calls_paid_today = 0;
        }
    }

    pub fn remaining_today(&mut self, now: u64) -> Amount {
        self.roll_day(now);
        Amount::from_bits(
            self.policy
                .max_per_day
                .bits()
                .saturating_sub(self.spent_today.bits()),
        )
    }

    /// Network fee added to every single-call `HTTP 402` payment made by this agent.
    pub fn pay_402_fee() -> Amount {
        Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS.max(100))
    }

    /// Scrubs the scoped agent signing seed from RAM (e.g. on wallet lock).
    pub fn clear_seed(&mut self) {
        self.agent_seed = None;
    }

    pub fn check_challenge(
        &mut self,
        challenge: &Http402Challenge,
        now: u64,
    ) -> Result<(), String> {
        if self.policy.paused {
            return Err("agent spending policy is paused".to_owned());
        }
        if challenge.expires_unix <= now {
            return Err("402 challenge has already expired".to_owned());
        }
        if challenge.network != self.network.chain_id() {
            return Err(format!(
                "402 challenge is for network {}, this agent is on {}",
                challenge.network,
                self.network.chain_id()
            ));
        }
        if challenge.amount.bits() == 0 {
            return Err("402 challenge amount must be non-zero".to_owned());
        }
        let total = challenge.amount.saturating_add(Self::pay_402_fee());
        if total > self.policy.max_per_call {
            return Err(format!(
                "402 amount {} (plus network fee {}) exceeds per-call cap {}",
                challenge.amount.format_symbolic(),
                Self::pay_402_fee().format_symbolic(),
                self.policy.max_per_call.format_symbolic()
            ));
        }
        let rem = self.remaining_today(now);
        if total > rem {
            return Err(format!(
                "402 amount {} (plus network fee {}) exceeds remaining daily agent budget {}",
                challenge.amount.format_symbolic(),
                Self::pay_402_fee().format_symbolic(),
                rem.format_symbolic()
            ));
        }
        if !self.policy.allowed_recipients.is_empty()
            && !self
                .policy
                .allowed_recipients
                .contains(&challenge.recipient)
        {
            return Err("recipient is not in agent's allowed_recipients list".to_owned());
        }
        Ok(())
    }

    /// Pays a verified `Http402Challenge` over 1-RTT Credits FastPay and returns the ready-to-send
    /// `Http402Credential` (`Authorization: XCR-402 ...`).
    pub fn pay_challenge(
        &mut self,
        challenge: &Http402Challenge,
        now: u64,
    ) -> Result<Http402Credential, String> {
        self.check_challenge(challenge, now)?;
        if self.agent_seed.is_none() {
            return Err("no scoped agent key loaded".to_owned());
        }
        self.check_rate(now)?;
        let fee = Self::pay_402_fee();
        let total = challenge.amount.saturating_add(fee);
        let key = Hash32(
            domain_hash(
                "XCR.GW.AGENT.APPROVAL.V1",
                &[
                    b"402",
                    challenge.challenge_id.as_bytes(),
                    challenge.recipient.as_bytes(),
                    &total.bits().to_le_bytes(),
                    challenge.mac_hex.as_bytes(),
                ],
            )
            .0,
        );
        self.owner_approval(
            key,
            "402 payment",
            &challenge.recipient,
            &challenge.resource,
            total,
            now,
        )?;
        let Some(ref seed) = self.agent_seed else {
            return Err("no scoped agent key loaded".to_owned());
        };
        xcr_wallet::set_cli_network(self.network);
        let parsed_recipient = xcr_sdk::parse_recipient(&challenge.recipient)
            .map_err(|e| e.to_string())?
            .recipient;
        let outcome = xcr_wallet::cli_send_to_recipient_with_seed(
            seed.as_bytes(),
            &parsed_recipient,
            challenge.amount,
            fee,
            &challenge.challenge_id,
            now,
            self.node_addr,
        )
        .map_err(|e| format!("1-RTT payment failed: {e}"))?;
        let receipt = match outcome {
            xcr_wallet::SafeSendOutcome::Private { latency_ms } => format!("private:{latency_ms}"),
            xcr_wallet::SafeSendOutcome::FreeTransfer { message } => message,
        };

        self.spent_today = self.spent_today.saturating_add(total);
        self.calls_paid_today = self.calls_paid_today.saturating_add(1);
        self.recent_payments.push_back(now);
        let _ = self.save_state();
        let tx_hash = Hash32(
            domain_hash(
                "XCR.AGENT.402.RECEIPT.V1",
                &[
                    challenge.challenge_id.as_bytes(),
                    receipt.as_bytes(),
                    &now.to_le_bytes(),
                ],
            )
            .0,
        );
        Ok(Http402Credential {
            challenge_id: challenge.challenge_id.clone(),
            tx_id: tx_hash.to_string(),
            paid_bits: challenge.amount.bits(),
            resource: challenge.resource.clone(),
            expires_unix: challenge.expires_unix,
            mac_hex: challenge.mac_hex.clone(),
        })
    }

    pub fn account_address(&self) -> Option<Address> {
        self.agent_seed
            .as_ref()
            .map(|s| xcr_wallet::key_change::resolve_active_account_for_seed(s.as_bytes()).0)
    }

    /// Weight-scaled contract fee for `OpenPayChannel` given `scheme`'s maximum canonical wire
    /// signature size (including `SLH-DSA-256s` `0x07` `29,857 B`), computed via `xcr-protocol`'s
    /// canonical `xcr_state_transition::weight_scaled_fee`.
    pub fn stream_open_fee_for_scheme(scheme: SignatureScheme) -> Amount {
        let probe_sig = vec![0u8; xcr_crypto::max_signature_bytes_for_scheme(scheme)];
        let probe = NodeRpcRequest::OpenPayChannel {
            channel_id: Hash32::ZERO,
            payer: Address::default(),
            payer_pubkey: PublicKey {
                scheme,
                merkle_root: Hash32::ZERO,
            },
            payee: Address::default(),
            deposit: Amount::from_bits(1),
            fee: Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS),
            expiry_unix: 1,
            salt: [0u8; 16],
            signature_bytes: probe_sig,
        };
        xcr_state_transition::weight_scaled_fee(&probe, xcr_primitives::MIN_BASE_FEE_BITS)
    }

    /// Weight-scaled contract fee for `OpenPayChannel` for this agent's active keypair signature
    /// suite (honoring rotated keys such as `SLH-DSA-256s`), falling back to `ACCOUNT_SCHEME`
    /// when no signing seed is loaded.
    pub fn stream_open_fee_for_account(&self) -> Amount {
        let scheme = self
            .agent_seed
            .as_ref()
            .map_or(xcr_sdk::ACCOUNT_SCHEME, |s| {
                xcr_wallet::key_change::resolve_active_account_for_seed(s.as_bytes())
                    .1
                    .public_key()
                    .scheme
            });
        Self::stream_open_fee_for_scheme(scheme)
    }

    /// Weight-scaled contract fee for `OpenPayChannel` using the genesis `ACCOUNT_SCHEME`
    /// hybrid post-quantum signature size.
    pub fn stream_open_fee() -> Amount {
        Self::stream_open_fee_for_scheme(xcr_sdk::ACCOUNT_SCHEME)
    }

    pub fn check_stream_challenge(
        &mut self,
        challenge: &StreamChallenge,
        deposit: Amount,
        now: u64,
    ) -> Result<(), String> {
        if self.policy.paused {
            return Err("agent spending policy is paused".to_owned());
        }
        if challenge.expires_unix <= now {
            return Err("stream challenge has already expired".to_owned());
        }
        if challenge.network != self.network.chain_id() {
            return Err(format!(
                "stream challenge is for network {}, this agent is on {}",
                challenge.network,
                self.network.chain_id()
            ));
        }
        challenge.terms.validate()?;
        if deposit.bits() < challenge.min_deposit_bits {
            return Err(format!(
                "deposit {} is below the seller's minimum {}",
                deposit.format_symbolic(),
                Amount::from_bits(challenge.min_deposit_bits).format_symbolic()
            ));
        }
        let total = deposit.saturating_add(self.stream_open_fee_for_account());
        if total > self.policy.max_per_call {
            return Err(format!(
                "channel deposit {} (plus fee) exceeds per-call cap {}",
                deposit.format_symbolic(),
                self.policy.max_per_call.format_symbolic()
            ));
        }
        let rem = self.remaining_today(now);
        if total > rem {
            return Err(format!(
                "channel deposit {} (plus fee) exceeds remaining daily agent budget {}",
                deposit.format_symbolic(),
                rem.format_symbolic()
            ));
        }
        if !self.policy.allowed_recipients.is_empty()
            && !self.policy.allowed_recipients.contains(&challenge.payee)
        {
            return Err("payee is not in agent's allowed_recipients list".to_owned());
        }
        Ok(())
    }

    pub fn open_stream_channel(
        &mut self,
        challenge: &StreamChallenge,
        deposit: Amount,
        now: u64,
    ) -> Result<StreamOpenRequest, String> {
        self.check_stream_challenge(challenge, deposit, now)?;
        if self.agent_seed.is_none() {
            return Err("no scoped agent key loaded".to_owned());
        }
        self.check_rate(now)?;
        let initial_fee = self.stream_open_fee_for_account();
        let total = deposit.saturating_add(initial_fee);
        let key = Hash32(
            domain_hash(
                "XCR.GW.AGENT.APPROVAL.V1",
                &[
                    b"stream",
                    challenge.to_www_authenticate_header().as_bytes(),
                    &deposit.bits().to_le_bytes(),
                ],
            )
            .0,
        );
        self.owner_approval(
            key,
            "stream deposit",
            &challenge.payee,
            &challenge.resource,
            total,
            now,
        )?;
        let Some(ref seed) = self.agent_seed else {
            return Err("no scoped agent key loaded".to_owned());
        };
        let payee = hex_decode_array::<32>(&challenge.payee)
            .map(Address::from_bytes)
            .ok_or("stream challenge payee is not a 64-hex pocket address")?;
        let (payer, mut payer_kp, _) =
            xcr_wallet::key_change::resolve_active_account_for_seed(seed.as_bytes());
        if payer == payee {
            return Err("refusing to open a channel to the agent's own pocket".to_owned());
        }
        // Retain every channel during its expiry + 3-day seller grace period AND any channel that
        // still has unspent deposit awaiting confirmed on-chain reclamation, so opening a new
        // stream never silently drops a channel and strands its deposit.
        self.stream_channels.retain(|c| {
            now < paychan_reclaim_opens_at(c.expiry_unix) || c.signed_bits < c.deposit.bits()
        });
        if self.stream_channels.len() >= MAX_AGENT_STREAM_CHANNELS {
            return Err(
                "too many streaming channels are open or awaiting reclaim; call xcr_stream_reclaim once their grace window passes"
                    .to_owned(),
            );
        }
        let expiry_unix = now
            .saturating_add(challenge.min_channel_ttl_secs)
            .saturating_add(self.stream_channel_extra_secs);
        let salt = os_random_16();
        let payer_pubkey = payer_kp.public_key();
        let chain = self.network.chain_domain();
        let mut fee = Self::stream_open_fee_for_scheme(payer_pubkey.scheme);
        let mut channel_id = Hash32::ZERO;
        let mut sig = Vec::new();
        for _ in 0..3 {
            channel_id = paychan_open_signing_digest(
                &chain,
                &payer,
                &payee,
                deposit,
                fee,
                expiry_unix,
                &salt,
            );
            sig = sign_self_contained(&mut payer_kp, channel_id.as_bytes());
            let wire_req = NodeRpcRequest::OpenPayChannel {
                channel_id,
                payer,
                payer_pubkey,
                payee,
                deposit,
                fee,
                expiry_unix,
                salt,
                signature_bytes: sig.clone(),
            };
            let needed = xcr_state_transition::weight_scaled_fee(
                &wire_req,
                xcr_primitives::MIN_BASE_FEE_BITS,
            );
            if fee >= needed {
                break;
            }
            fee = needed;
        }
        self.spent_today = self.spent_today.saturating_add(deposit).saturating_add(fee);
        self.calls_paid_today = self.calls_paid_today.saturating_add(1);
        self.recent_payments.push_back(now);
        self.stream_channels.push(AgentStreamChannel {
            channel_id,
            payee: challenge.payee.clone(),
            deposit,
            opened_unix: now,
            expiry_unix,
            terms: challenge.terms,
            signed_bits: 0,
        });
        let _ = self.save_state();
        Ok(StreamOpenRequest {
            challenge_header: challenge.to_www_authenticate_header(),
            payer_pubkey,
            deposit,
            fee,
            expiry_unix,
            salt,
            sig,
        })
    }

    pub fn latest_stream_voucher(&self, channel_id: &Hash32) -> Option<PayChanVoucher> {
        self.stream_vouchers
            .get(channel_id)
            .and_then(|uri| PayChanVoucher::from_uri(uri))
    }

    pub fn stream_channel(&self, channel_id: &Hash32) -> Option<&AgentStreamChannel> {
        self.stream_channels
            .iter()
            .find(|c| c.channel_id == *channel_id)
    }

    pub fn sign_stream_voucher(
        &mut self,
        channel_id: &Hash32,
        units_received: u64,
        now: u64,
    ) -> Result<PayChanVoucher, String> {
        if self.policy.paused {
            return Err("agent spending policy is paused".to_owned());
        }
        let Some(ref seed) = self.agent_seed else {
            return Err("no scoped agent key loaded".to_owned());
        };
        let ch = self
            .stream_channels
            .iter_mut()
            .find(|c| c.channel_id == *channel_id)
            .ok_or("this agent did not open that channel")?;
        if ch.expiry_unix <= now {
            return Err("that channel has expired".to_owned());
        }
        if units_received > ch.terms.max_units {
            return Err("more units than the stream's max_units".to_owned());
        }
        let cumulative = ch.terms.cost_bits(units_received);
        if cumulative <= ch.signed_bits {
            return Err("nothing new to pay for since the last voucher".to_owned());
        }
        if cumulative > ch.deposit.bits() {
            return Err(format!(
                "paying for {units_received} units would exceed the channel deposit {}",
                ch.deposit.format_symbolic()
            ));
        }
        ch.signed_bits = cumulative;
        let (_, mut active_kp, _) =
            xcr_wallet::key_change::resolve_active_account_for_seed(seed.as_bytes());
        let tick_msg = paychan_tick_digest(
            &self.network.chain_domain(),
            channel_id,
            Amount::from_bits(cumulative),
        );
        let voucher = PayChanVoucher {
            channel_id: *channel_id,
            cumulative_amount: Amount::from_bits(cumulative),
            signature_bytes: sign_self_contained(&mut active_kp, tick_msg.as_bytes()),
        };
        self.stream_vouchers.insert(*channel_id, voucher.to_uri());
        let _ = self.save_state();
        Ok(voucher)
    }

    fn reclaim_channel(&self, channel_id: &Hash32) -> Result<Option<Amount>, String> {
        let seed = self
            .agent_seed
            .as_ref()
            .ok_or_else(|| "no scoped agent key loaded".to_owned())?;
        let (_, mut active_kp, _) =
            xcr_wallet::key_change::resolve_active_account_for_seed(seed.as_bytes());
        let reclaim_msg = paychan_reclaim_digest(&self.network.chain_domain(), channel_id);
        let signature_bytes = sign_self_contained(&mut active_kp, reclaim_msg.as_bytes());
        for _ in 0..2 {
            let resp = rpc_call(
                self.node_addr,
                &NodeRpcRequest::ReclaimPayChannel {
                    channel_id: *channel_id,
                    signature_bytes: signature_bytes.clone(),
                },
                Duration::from_secs(8),
            );
            match resp {
                Ok(NodeRpcResponse::ContractReceipt {
                    accepted: true,
                    amount,
                    message,
                    ..
                }) if message.contains("already closed") => return Ok(Some(amount)),
                Ok(NodeRpcResponse::ContractReceipt { accepted: true, .. }) => {}
                Ok(NodeRpcResponse::ContractReceipt { message, .. })
                    if message.contains("PayChan not found") =>
                {
                    return Ok(None);
                }
                Ok(NodeRpcResponse::ContractReceipt { message, .. }) => {
                    return Err(format!("node refused to reclaim the channel: {message}"));
                }
                Ok(_) => return Err("unexpected reply from the node".to_owned()),
                Err(e) => return Err(format!("node unreachable: {e}")),
            }
        }
        Err("the node closed the channel but does not report it closed".to_owned())
    }

    pub fn reclaim_stream_deposits(&mut self, now: u64) -> Amount {
        self.roll_day(now);
        let today = now / 86_400;
        let mut returned = Amount::ZERO;
        let mut kept = Vec::with_capacity(self.stream_channels.len());
        for ch in std::mem::take(&mut self.stream_channels) {
            if now < paychan_reclaim_opens_at(ch.expiry_unix) {
                kept.push(ch);
                continue;
            }
            match self.reclaim_channel(&ch.channel_id) {
                Ok(Some(settled)) => {
                    self.stream_vouchers.remove(&ch.channel_id);
                    let unspent =
                        Amount::from_bits(ch.deposit.bits().saturating_sub(settled.bits()));
                    returned = returned.saturating_add(unspent);
                    if ch.opened_unix / 86_400 == today {
                        self.spent_today = Amount::from_bits(
                            self.spent_today.bits().saturating_sub(unspent.bits()),
                        );
                    }
                }
                Ok(None) | Err(_) => kept.push(ch),
            }
        }
        self.stream_channels = kept;
        let _ = self.save_state();
        returned
    }
}

/// The owner's view of the agent (`GET /api/agent`).
pub fn agent_overview_json(agent: &mut ScopedAgentAccount, now: u64) -> String {
    let remaining = agent.remaining_today(now);
    let account = agent
        .account_address()
        .map_or_else(|| String::from("null"), |a| format!("\"{}\"", Hash32(a.0)));
    let allowed: Vec<String> = agent
        .policy
        .allowed_recipients
        .iter()
        .map(|r| format!("\"{}\"", json_escape(r)))
        .collect();
    let approvals: Vec<String> = agent
        .approvals(now)
        .iter()
        .map(|a| {
            format!(
                r#"{{"id":"{}","what":"{}","recipient":"{}","resource":"{}","amount":"{}","asked_unix":{},"state":"{}"}}"#,
                a.id,
                a.what,
                json_escape(&a.recipient),
                json_escape(&a.resource),
                a.amount.format_symbolic(),
                a.asked_unix,
                a.state.as_str(),
            )
        })
        .collect();
    let p = &agent.policy;
    format!(
        r#"{{"pocket":{account},"paused":{},"max_per_call":"{}","max_per_day":"{}","confirm_above":"{}","max_paid_calls_per_minute":{},"allowed_recipients":[{}],"spent_today":"{}","remaining_today":"{}","calls_paid_today":{},"approvals":[{}]}}"#,
        p.paused,
        p.max_per_call.format_symbolic(),
        p.max_per_day.format_symbolic(),
        p.confirm_above.format_symbolic(),
        p.max_paid_calls_per_minute,
        allowed.join(","),
        agent.spent_today.format_symbolic(),
        remaining.format_symbolic(),
        agent.calls_paid_today,
        approvals.join(","),
    )
}

/// The policy `POST /api/agent/policy?...` asks for.
pub fn policy_from_query(
    current: &ScopedAgentPolicy,
    query: &str,
) -> Result<ScopedAgentPolicy, String> {
    let mut p = current.clone();
    let param = |k: &str| query_param(query, k).map(percent_decode);
    let amount = |k: &str, v: String| {
        xcr_sdk::parse_decimal_xcr(v.trim()).ok_or_else(|| format!("{k}: not an XCR amount"))
    };
    if let Some(v) = param("max_per_call") {
        p.max_per_call = amount("max_per_call", v)?;
    }
    if let Some(v) = param("max_per_day") {
        p.max_per_day = amount("max_per_day", v)?;
    }
    if let Some(v) = param("confirm_above") {
        p.confirm_above = amount("confirm_above", v)?;
    }
    if let Some(v) = param("max_paid_calls_per_minute") {
        p.max_paid_calls_per_minute = v
            .trim()
            .parse()
            .map_err(|_| "max_paid_calls_per_minute: not a number".to_owned())?;
    }
    if let Some(v) = param("paused") {
        p.paused = match v.trim() {
            "true" => true,
            "false" => false,
            _ => return Err("paused: true or false".to_owned()),
        };
    }
    if let Some(v) = param("allowed_recipients") {
        p.allowed_recipients = v
            .split(',')
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(str::to_owned)
            .collect();
        if let Some(bad) = p
            .allowed_recipients
            .iter()
            .find(|r| xcr_sdk::parse_recipient(r).is_err())
        {
            return Err(format!(
                "allowed_recipients: {bad} is not a Credits recipient"
            ));
        }
    }
    if p.max_per_call > p.max_per_day {
        return Err("max_per_call cannot be more than max_per_day".to_owned());
    }
    Ok(p)
}

fn awaiting_owner(id: &str, amount: Amount) -> String {
    format!(
        "awaiting_owner_approval: {} is more than this agent may pay without asking. The owner has been asked to approve it in the wallet page (approval {id}); call again with the same challenge once they have.",
        amount.format_symbolic()
    )
}

fn os_random_16_padded() -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&os_random_16());
    out
}

fn parse_persisted_stream_channel(line: &str) -> Option<(AgentStreamChannel, Option<String>)> {
    let mut parts = line.splitn(12, '|');
    let channel_id = Hash32::from_bytes(hex_decode_array::<32>(parts.next()?)?);
    let payee = parts.next()?.to_owned();
    if payee.len() != 64 || !payee.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let deposit = Amount::from_bits(parts.next()?.parse().ok()?);
    let opened_unix = parts.next()?.parse().ok()?;
    let expiry_unix = parts.next()?.parse().ok()?;
    let unit = StreamUnit::parse(parts.next()?)?;
    let price_pico_per_unit = parts.next()?.parse().ok()?;
    let voucher_interval_units = parts.next()?.parse().ok()?;
    let credit_units = parts.next()?.parse().ok()?;
    let max_units = parts.next()?.parse().ok()?;
    let signed_bits = parts.next()?.parse().ok()?;
    let voucher_uri = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some((
        AgentStreamChannel {
            channel_id,
            payee,
            deposit,
            opened_unix,
            expiry_unix,
            terms: StreamTerms {
                unit,
                price_pico_per_unit,
                voucher_interval_units,
                credit_units,
                max_units,
            },
            signed_bits,
        },
        voucher_uri,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http402_auth::Http402Gate;
    use crate::mcp_jsonrpc::handle_mcp_jsonrpc;
    use xcr_crypto::os_random_32;

    #[test]
    fn large_agent_payments_wait_for_the_owner() {
        let mut gate = Http402Gate::with_secret(
            [0x55; 32],
            "address/private:shop".to_owned(),
            NetworkProfile::LocalDevnet.chain_id(),
        );
        let mut agent = ScopedAgentAccount::new(
            Some(ZeroizingSeed::new([0x42; 32])),
            ScopedAgentPolicy::default(),
            NetworkProfile::LocalDevnet,
            "127.0.0.1:9".parse().unwrap(),
        );
        let now = now_unix();
        // Wrong network challenge must be rejected by check_challenge (H-7).
        let mut foreign_gate = Http402Gate::with_secret(
            [0x55; 32],
            "address/private:shop".to_owned(),
            "xcr-mainnet-2027",
        );
        let foreign =
            foreign_gate.issue_challenge("/v1/small", Amount::from_chips(1).unwrap(), now);
        assert!(agent.check_challenge(&foreign, now).is_err());

        // Network fee must be counted toward max_per_call / max_per_day / confirm_above (H-7).
        let fee = ScopedAgentAccount::pay_402_fee();
        let exact_cap = gate.issue_challenge("/v1/cap", agent.policy.max_per_call, now);
        assert!(
            agent.check_challenge(&exact_cap, now).is_err(),
            "amount == max_per_call must fail once network fee is included"
        );
        let fits_with_fee = gate.issue_challenge(
            "/v1/cap-ok",
            Amount::from_bits(agent.policy.max_per_call.bits() - fee.bits()),
            now,
        );
        assert!(agent.check_challenge(&fits_with_fee, now).is_ok());

        let big = gate.issue_challenge("/v1/big", Amount::from_chips(20).unwrap(), now);
        let err = agent.pay_challenge(&big, now).unwrap_err();
        assert!(err.starts_with("awaiting_owner_approval"), "{err}");
        let pending = agent.approvals(now);
        assert_eq!(pending.len(), 1);
        let id = pending[0].id.clone();
        assert!(err.contains(&id));
        assert!(agent.pay_challenge(&big, now).unwrap_err().contains(&id));
        assert_eq!(agent.approvals(now).len(), 1);
        assert_eq!(agent.spent_today, Amount::ZERO);
        let tools = handle_mcp_jsonrpc(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            &mut agent,
            &mut gate,
        );
        assert!(!tools.contains("approv"));

        assert!(agent.answer_approval(&id, false, now));
        assert!(
            agent
                .pay_challenge(&big, now)
                .unwrap_err()
                .contains("declined")
        );
        assert!(!agent.answer_approval(&id, true, now), "an answer is final");

        let other = gate.issue_challenge("/v1/other", Amount::from_chips(20).unwrap(), now);
        let key = |c: &Http402Challenge| {
            Hash32(
                domain_hash(
                    "XCR.GW.AGENT.APPROVAL.V1",
                    &[
                        b"402",
                        c.challenge_id.as_bytes(),
                        c.recipient.as_bytes(),
                        &c.amount.bits().to_le_bytes(),
                        c.mac_hex.as_bytes(),
                    ],
                )
                .0,
            )
        };
        let ask = |agent: &mut ScopedAgentAccount, c: &Http402Challenge| {
            agent.owner_approval(
                key(c),
                "402 payment",
                &c.recipient,
                &c.resource,
                c.amount,
                now,
            )
        };
        assert!(ask(&mut agent, &other).is_err());
        let id2 = agent
            .approvals(now)
            .into_iter()
            .find(|a| a.state == ApprovalState::Waiting)
            .unwrap()
            .id;
        assert!(agent.answer_approval(&id2, true, now));
        assert!(ask(&mut agent, &other).is_ok());
        assert!(ask(&mut agent, &other).is_err(), "an approval is used once");
        let small = gate.issue_challenge("/v1/small", Amount::from_chips(5).unwrap(), now);
        assert!(ask(&mut agent, &small).is_ok());
        assert!(agent.approvals(now + APPROVAL_TTL_SECS).is_empty());
    }

    #[test]
    fn agent_payments_are_rate_limited() {
        let mut agent = ScopedAgentAccount::new(
            None,
            ScopedAgentPolicy {
                max_paid_calls_per_minute: 2,
                ..ScopedAgentPolicy::default()
            },
            NetworkProfile::LocalDevnet,
            "127.0.0.1:9".parse().unwrap(),
        );
        assert!(agent.check_rate(1_000).is_ok());
        agent.recent_payments.extend([1_000, 1_010]);
        assert!(agent.check_rate(1_020).is_err());
        assert!(agent.check_rate(1_060).is_ok());
    }

    #[test]
    fn the_agent_policy_and_spending_are_kept_on_disk() {
        let path = std::env::temp_dir().join(format!("xcr-agent-policy-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let node: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let mut a = ScopedAgentAccount::new(
            None,
            ScopedAgentPolicy::default(),
            NetworkProfile::LocalDevnet,
            node,
        )
        .with_state_file(path.clone());
        let p = policy_from_query(
            &a.policy,
            "max_per_call=0.2&max_per_day=1.5&confirm_above=0&max_paid_calls_per_minute=5&paused=true&allowed_recipients=",
        )
        .unwrap();
        a.set_policy(p.clone()).unwrap();
        a.spent_today = Amount::from_chips(7).unwrap();
        a.save_state().unwrap();
        let b = ScopedAgentAccount::new(
            None,
            ScopedAgentPolicy::default(),
            NetworkProfile::LocalDevnet,
            node,
        )
        .with_state_file(path.clone());
        assert_eq!(b.policy, p);
        assert_eq!(b.spent_today, Amount::from_chips(7).unwrap());
        assert_eq!(b.current_utc_day, a.current_utc_day);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        }
        assert!(policy_from_query(&p, "max_per_call=2&max_per_day=1").is_err());
        assert!(policy_from_query(&p, "paused=maybe").is_err());
        assert!(policy_from_query(&p, "allowed_recipients=not-a-recipient").is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scoped_agent_stream_channels_and_vouchers_persist_across_restarts() {
        let path = std::env::temp_dir().join(format!(
            "xcr-agent-stream-persist-{}-{}",
            std::process::id(),
            &Hash32(os_random_32()).to_hex()[..8]
        ));
        let _ = std::fs::remove_file(&path);
        let node: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let seed = [0x44; 32];
        let mut a = ScopedAgentAccount::new(
            Some(ZeroizingSeed::new(seed)),
            ScopedAgentPolicy::default(),
            NetworkProfile::LocalDevnet,
            node,
        )
        .with_state_file(path.clone());

        let now = 1_800_000_000;
        let challenge = StreamChallenge {
            challenge_id: "STRM-1".to_owned(),
            resource: "v1/lines".to_owned(),
            payee: "aa".repeat(32),
            network: NetworkProfile::LocalDevnet.chain_id().to_owned(),
            terms: StreamTerms {
                unit: StreamUnit::Line,
                price_pico_per_unit: 2_500_000,
                voucher_interval_units: 4,
                credit_units: 6,
                max_units: 1_000,
            },
            min_deposit_bits: 100,
            min_channel_ttl_secs: 600,
            max_unpaid_bits: 15,
            expires_unix: now + 300,
            mac_hex: "cc".repeat(32),
        };
        let open_req = a
            .open_stream_channel(&challenge, Amount::from_bits(1_000), now)
            .unwrap();
        let payee_addr = Address::from_bytes([0xaa; 32]);
        let cid = open_req.channel_id(&NetworkProfile::LocalDevnet.chain_domain(), &payee_addr);
        let voucher = a.sign_stream_voucher(&cid, 12, now + 5).unwrap();
        assert_eq!(voucher.cumulative_amount.bits(), 30);

        let mut b = ScopedAgentAccount::new(
            Some(ZeroizingSeed::new(seed)),
            ScopedAgentPolicy::default(),
            NetworkProfile::LocalDevnet,
            node,
        )
        .with_state_file(path.clone());
        let restored = b.stream_channel(&cid).expect("stream channel persisted");
        assert_eq!(restored.deposit.bits(), 1_000);
        assert_eq!(restored.signed_bits, 30);
        assert_eq!(b.latest_stream_voucher(&cid), Some(voucher));
        assert!(b.sign_stream_voucher(&cid, 12, now + 6).is_err());
        let v2 = b.sign_stream_voucher(&cid, 20, now + 6).unwrap();
        assert_eq!(v2.cumulative_amount.bits(), 50);

        // Regression (H-3): Opening a second channel on the next UTC day (after the first channel
        // expired, while still inside its 3-day seller grace window) MUST retain the first channel
        // so its unspent deposit is never stranded!
        let next_day = now + 86_400 + 60;
        let ch2 = StreamChallenge {
            challenge_id: "STRM-2".to_owned(),
            expires_unix: next_day + 300,
            ..challenge
        };
        let _ = b
            .open_stream_channel(&ch2, Amount::from_bits(1_000), next_day)
            .unwrap();
        assert!(
            b.stream_channel(&cid).is_some(),
            "expired unreclaimed channel must be retained across UTC days during grace window"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn stream_open_fee_scales_with_active_signature_scheme_including_slh_dsa_256s() {
        let hybrid65_fee = ScopedAgentAccount::stream_open_fee_for_scheme(
            SignatureScheme::HybridSchnorr25519MlDsa65,
        );
        let slh256s_fee =
            ScopedAgentAccount::stream_open_fee_for_scheme(SignatureScheme::SlhDsa256s);
        assert_eq!(hybrid65_fee, ScopedAgentAccount::stream_open_fee());
        assert!(
            hybrid65_fee.bits() >= xcr_primitives::MIN_BASE_FEE_BITS * 11,
            "hybrid65 open fee must cover ~5.5 KB envelope: {hybrid65_fee}"
        );
        assert!(
            slh256s_fee.bits() >= xcr_primitives::MIN_BASE_FEE_BITS * 59,
            "SLH-DSA-256s open fee must cover ~30 KB envelope: {slh256s_fee}"
        );
        assert!(slh256s_fee > hybrid65_fee);
    }
}
