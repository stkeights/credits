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

//! The RPC client: one-shot calls, a persistent channel, and retrying contract operations
//! until they are sealed.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::{ChannelTag, DatagramEndpoint};

use xcr_primitives::Hash32;
#[allow(deprecated)]
use xcr_wire_protocol::rpc::contract_op_id;
use xcr_wire_protocol::rpc::{
    MAX_COMPACT_HEADERS_PER_REPLY, MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE, NodeRpcRequest,
    NodeRpcResponse, STEALTH_OUTPUTS_PER_PAGE, StealthOutputRecordV2, StealthOutputRecordV3,
    StealthOutputWire,
};

/// Minimum retry interval enforced for `NodeRpcResponse::ContractPending` (`250 ms`, `C-4`).
pub const MIN_CONTRACT_RETRY_MS: u64 = 250;
/// Maximum retry interval for exponential backoff on `ContractPending` (`5,000 ms`, `C-4`).
pub const MAX_CONTRACT_RETRY_MS: u64 = 5_000;
/// Maximum number of `ContractPending` polls accepted for a single mutating contract request.
const MAX_CONTRACT_PENDING_POLLS: u32 = 128;
/// Base and maximum exponential backoff for packet-loss / timeout UDP RPC retries.
const RPC_RETRY_BASE_MS: u64 = 50;
const RPC_RETRY_MAX_MS: u64 = 1_000;

/// Small xorshift64* PRNG seeded from OS randomness for retry backoff jitter.
struct JitterRng {
    state: u64,
}

impl JitterRng {
    fn new() -> Self {
        let seed = xcr_crypto::os_random_32();
        let mut state = u64::from_le_bytes(seed[..8].try_into().expect("8 bytes"))
            ^ u64::from_le_bytes(seed[8..16].try_into().expect("8 bytes"))
            ^ 0x9e37_79b9_7f4a_7c15;
        if state == 0 {
            state = 0x2545_f491_4f6c_dd1d;
        }
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut s = self.state;
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        self.state = s;
        s.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn next_below(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            0
        } else {
            self.next_u64() % bound
        }
    }
}

/// Returns `true` iff `req` (after unwrapping `WithCookie` / `WithAdminToken`) is a write /
/// contract-mutating operation (or explicit `GetContractReceipt` poll) that may legitimately
/// receive [`NodeRpcResponse::ContractPending`].
///
/// Read-only queries (`GetStatus`, `GetNetworkTelemetry`, `GetAccount`, `GetStealthOutputs*`,
/// `GetPqPool*`, etc.) and immediate non-contract operations ALWAYS return `false`, preventing a
/// malicious node from pinning a wallet/console caller for [`CONTRACT_SEAL_PATIENCE`] (`150s`)
/// with a spoofed `ContractPending` reply (`C-4`).
pub fn request_accepts_contract_pending(req: &NodeRpcRequest) -> bool {
    let inner = unwrap_envelope_request(req);
    match inner {
        // Explicit contract receipt poll & contract-mutating operations sealed on epoch boundaries:
        NodeRpcRequest::GetContractReceipt { .. }
        | NodeRpcRequest::RegisterAccount { .. }
        | NodeRpcRequest::ClaimStealthUtxo { .. }
        | NodeRpcRequest::ClaimStealthUtxoV3 { .. }
        | NodeRpcRequest::LockHtlc { .. }
        | NodeRpcRequest::ClaimHtlc { .. }
        | NodeRpcRequest::RefundHtlc { .. }
        | NodeRpcRequest::OpenPayChannel { .. }
        | NodeRpcRequest::ClosePayChannel { .. }
        | NodeRpcRequest::ClosePayChannelSubBit { .. }
        | NodeRpcRequest::ReclaimPayChannel { .. }
        | NodeRpcRequest::CashOrCancelCheck { .. }
        | NodeRpcRequest::CashOrCancelMeteredCheck { .. }
        | NodeRpcRequest::PostSwapOffer { .. }
        | NodeRpcRequest::LockScriptVault { .. }
        | NodeRpcRequest::SpendScriptVault { .. }
        | NodeRpcRequest::ExecuteLimitedKey { .. }
        | NodeRpcRequest::IssueToken { .. }
        | NodeRpcRequest::SendToken { .. }
        | NodeRpcRequest::CreateGroupPledge { .. }
        | NodeRpcRequest::JoinGroupPledge { .. }
        | NodeRpcRequest::FinalizeGroupPledge { .. }
        | NodeRpcRequest::CreateMilestonePledge { .. }
        | NodeRpcRequest::VetoGroupPledge { .. }
        | NodeRpcRequest::PlaceOrder { .. }
        | NodeRpcRequest::CancelOrder { .. }
        | NodeRpcRequest::ConvertingPayment { .. }
        | NodeRpcRequest::TokenFeeTransfer { .. }
        | NodeRpcRequest::RegisterOrTransferHandle { .. }
        | NodeRpcRequest::ReleaseHandle { .. }
        | NodeRpcRequest::ParallelLanePay { .. }
        | NodeRpcRequest::ParallelLanePayV2 { .. }
        | NodeRpcRequest::LaneAdvance { .. }
        | NodeRpcRequest::ExecuteBundle { .. }
        | NodeRpcRequest::IssueOrTransferDeed { .. }
        | NodeRpcRequest::IssueOrRevokeEndorsement { .. }
        | NodeRpcRequest::PollAction { .. }
        | NodeRpcRequest::SetDepositFilter { .. }
        | NodeRpcRequest::PqPoolTransact { .. }
        | NodeRpcRequest::PoolLiquidity { .. }
        | NodeRpcRequest::BestPriceSwap { .. }
        | NodeRpcRequest::SubmitPriceReport { .. }
        | NodeRpcRequest::LocalCurrencyPayment { .. }
        | NodeRpcRequest::FreeDailyTransfer { .. }
        | NodeRpcRequest::CreateHeldPayment { .. }
        | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
        | NodeRpcRequest::CreateDrop { .. }
        | NodeRpcRequest::ClaimDrop { .. }
        | NodeRpcRequest::ReclaimDrop { .. }
        | NodeRpcRequest::BurnWithReceipt { .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { .. }
        | NodeRpcRequest::BindTradeKey { .. }
        | NodeRpcRequest::OpenOfflineAllowance { .. }
        | NodeRpcRequest::ClaimOfflinePayment { .. }
        | NodeRpcRequest::CloseOfflineAllowance { .. }
        | NodeRpcRequest::RegisterGuardianKey(_)
        | NodeRpcRequest::AdjustLimitedKey(_)
        | NodeRpcRequest::CreateCancellableSend { .. }
        | NodeRpcRequest::CancelCancellableSend { .. }
        | NodeRpcRequest::RegisterCopilot { .. }
        | NodeRpcRequest::CopilotCancelSend { .. }
        | NodeRpcRequest::VaultDeposit(_)
        | NodeRpcRequest::VaultQueueWithdrawal(_)
        | NodeRpcRequest::VaultEmergencyCancel(_)
        | NodeRpcRequest::SetLegacySplitPolicy(_)
        | NodeRpcRequest::ProofOfLife(_)
        | NodeRpcRequest::CancelLegacyClaim(_)
        | NodeRpcRequest::RotateAccountKey(_)
        | NodeRpcRequest::RegisterEscapeKey(_)
        | NodeRpcRequest::ReplaceEscapeKey(_)
        | NodeRpcRequest::CreateRecurringMandate { .. }
        | NodeRpcRequest::PullRecurringMandate { .. }
        | NodeRpcRequest::UndoOrCancelRecurringMandate { .. }
        | NodeRpcRequest::SubmitEraMigrationRevival { .. }
        | NodeRpcRequest::SubmitEmergencyPoolExit { .. } => true,

        // Read-only queries and immediate non-contract RPCs (NEVER honor ContractPending):
        NodeRpcRequest::GetStatus
        | NodeRpcRequest::GetAccount { .. }
        | NodeRpcRequest::SubmitBulletproofFastPay { .. }
        | NodeRpcRequest::GetLightAccountProof { .. }
        | NodeRpcRequest::ShutdownDaemon
        | NodeRpcRequest::AnnounceStealthOutput { .. }
        | NodeRpcRequest::GetStealthOutputs
        | NodeRpcRequest::GetNetworkTelemetry
        | NodeRpcRequest::AnnounceStealthOutputV2 { .. }
        | NodeRpcRequest::GetStealthOutputsV2
        | NodeRpcRequest::GetStealthOutputsAfter { .. }
        | NodeRpcRequest::PublishStealthAddress { .. }
        | NodeRpcRequest::LookupStealthAddress { .. }
        | NodeRpcRequest::GetPqPoolNotes { .. }
        | NodeRpcRequest::CheckPqNullifiers { .. }
        | NodeRpcRequest::GetPoolSpendStatus { .. }
        | NodeRpcRequest::InspectQuery { .. }
        | NodeRpcRequest::GetHtlcs
        | NodeRpcRequest::GetHtlcById { .. }
        | NodeRpcRequest::GetPayChannels
        | NodeRpcRequest::GetSwapOffers
        | NodeRpcRequest::GetTokenBalances { .. }
        | NodeRpcRequest::GetSupplyAndContractsSummary
        | NodeRpcRequest::GetOrderBook { .. }
        | NodeRpcRequest::ResolveHandle { .. }
        | NodeRpcRequest::GetDeedsAndEndorsements { .. }
        | NodeRpcRequest::GetPollSummary
        | NodeRpcRequest::LookupDeedOrEndorsement { .. }
        | NodeRpcRequest::GetDepositFilter { .. }
        | NodeRpcRequest::GetPoolsAndPrices
        | NodeRpcRequest::GetLimitedKeyStates { .. }
        | NodeRpcRequest::GetOfflineAllowances { .. }
        | NodeRpcRequest::ListOfflineAllowances { .. }
        | NodeRpcRequest::GetGuardianKey { .. }
        | NodeRpcRequest::GetFamilyAccount { .. }
        | NodeRpcRequest::GetPeers { .. }
        | NodeRpcRequest::GetCancellableSends { .. }
        | NodeRpcRequest::GetVaultState { .. }
        | NodeRpcRequest::GetFinalizedLegacies { .. }
        | NodeRpcRequest::GetOwnLegacyStatus(_)
        | NodeRpcRequest::UnlockGenesisWithHeaders { .. }
        | NodeRpcRequest::SeedNodeReleaseChunk(_)
        | NodeRpcRequest::GetNodeUpdateStatus
        | NodeRpcRequest::GetRestrictedKey { .. }
        | NodeRpcRequest::ListMilestonePledges { .. }
        | NodeRpcRequest::GetCheckStatus { .. }
        | NodeRpcRequest::GetCopilot { .. }
        | NodeRpcRequest::GetMilestonePledge { .. }
        | NodeRpcRequest::GetKeyRecord { .. }
        | NodeRpcRequest::GetRecurringMandates { .. }
        | NodeRpcRequest::GetWorkCreditRate
        | NodeRpcRequest::GetStateCommitment
        | NodeRpcRequest::GetFeeMarket
        | NodeRpcRequest::GetTransportLocators { .. }
        | NodeRpcRequest::SubmitLocalityBridgeCommit { .. }
        | NodeRpcRequest::GetLocalityBridgeStatus { .. }
        | NodeRpcRequest::AnnounceStealthOutputV3 { .. }
        | NodeRpcRequest::GetStealthOutputsV3
        | NodeRpcRequest::GetStealthOutputsV3After { .. }
        | NodeRpcRequest::GetPqPoolCompactHeaders { .. }
        | NodeRpcRequest::GetStealthOutputsSince { .. }
        | NodeRpcRequest::GetPoolWitnesses { .. }
        | NodeRpcRequest::GetStealthHeadersSince { .. }
        | NodeRpcRequest::GetStealthAnnouncementsBySeq { .. }
        | NodeRpcRequest::GetFinalizedLegacyByOwner { .. }
        | NodeRpcRequest::SubmitOmrHint { .. }
        | NodeRpcRequest::FetchOmrDigest { .. }
        | NodeRpcRequest::GetRecursiveCheckpoint { .. }
        | NodeRpcRequest::WithCookie { .. }
        | NodeRpcRequest::WithAdminToken { .. } => false,
    }
}

fn expected_contract_op_id(req: &NodeRpcRequest) -> Hash32 {
    if let NodeRpcRequest::GetContractReceipt { op_id } = unwrap_envelope_request(req) {
        return *op_id;
    }
    let mut encoded = unwrap_cookie_request(req).encode();
    #[allow(deprecated)]
    let id = contract_op_id(&encoded);
    xcr_secrets::zeroize_vec(&mut encoded);
    id
}

fn encode_active_into(
    base: &NodeRpcRequest,
    cookie: Option<[u8; 8]>,
    pending_receipt_op_id: Option<Hash32>,
    out: &mut Vec<u8>,
) {
    out.clear();
    if let Some(op_id) = pending_receipt_op_id {
        let poll = NodeRpcRequest::GetContractReceipt { op_id };
        if let Some(c) = cookie {
            NodeRpcRequest::WithCookie {
                cookie: c,
                inner: Box::new(poll),
            }
            .encode_into(out);
        } else {
            poll.encode_into(out);
        }
    } else if let Some(c) = cookie {
        NodeRpcRequest::WithCookie {
            cookie: c,
            inner: Box::new(unwrap_cookie_request(base).clone()),
        }
        .encode_into(out);
    } else {
        base.encode_into(out);
    }
}

/// Persistent reusable UDP RPC channel avoiding per-request kernel socket `bind`/`close` syscalls
/// and matching transaction receipts by `tx.id` so late retry datagrams never cross streams.
pub struct PersistentRpcChannel {
    ep: DatagramEndpoint,
    node_addr: SocketAddr,
    payload_buf: Vec<u8>,
}

impl Drop for PersistentRpcChannel {
    fn drop(&mut self) {
        xcr_secrets::zeroize_vec(&mut self.payload_buf);
    }
}

impl PersistentRpcChannel {
    pub fn connect(node_addr: SocketAddr) -> io::Result<Self> {
        let local_bind: SocketAddr = match node_addr {
            SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0".parse().unwrap(),
            SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
            SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0".parse().unwrap(),
            SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let attempt_timeout = if node_addr.ip().is_loopback() {
            Duration::from_millis(600)
        } else {
            Duration::from_millis(1_800)
        };
        let ep = DatagramEndpoint::bind(local_bind, 0xc11e_0002, attempt_timeout)?;
        Ok(Self {
            ep,
            node_addr,
            payload_buf: Vec::with_capacity(512),
        })
    }

    pub fn call(
        &mut self,
        request: &NodeRpcRequest,
        timeout: Duration,
    ) -> io::Result<NodeRpcResponse> {
        let may_be_pending = request_accepts_contract_pending(request);
        let orig_op_id = if may_be_pending {
            Some(expected_contract_op_id(request))
        } else {
            None
        };
        let started = Instant::now();
        let mut deadline = started + timeout;
        let mut pending: Option<NodeRpcResponse> = None;
        let mut pending_receipt_op_id: Option<Hash32> = None;
        let mut active_cookie: Option<[u8; 8]> = None;
        let mut need_send = true;
        let mut cookie_retries = 0usize;
        let mut contract_pending_attempts = 0u32;
        let mut timeout_retries = 0u32;
        let mut rng = JitterRng::new();
        let mut first_attempt = true;
        loop {
            if !first_attempt && Instant::now() >= deadline {
                return pending.ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut));
            }
            first_attempt = false;
            if need_send {
                encode_active_into(
                    request,
                    active_cookie,
                    pending_receipt_op_id,
                    &mut self.payload_buf,
                );
                let send_res = self.ep.send_1rtt_raw(
                    self.node_addr,
                    ChannelTag::ClientRpcRequest,
                    &self.payload_buf,
                );
                // H5: Zeroize serialized request bytes immediately after transmit so `stealth_tweak`
                // and `WithAdminToken` secrets never linger in heap buffers.
                xcr_secrets::zeroize_bytes(&mut self.payload_buf);
                self.payload_buf.clear();
                send_res?;
            }
            match self.ep.recv_packet() {
                Ok((src, pkt)) => {
                    if src.port() != self.node_addr.port()
                        || (!self.node_addr.ip().is_unspecified()
                            && src.ip() != self.node_addr.ip())
                    {
                        need_send = false;
                        continue;
                    }
                    let resp_frame = pkt.frame;
                    if resp_frame.channel != ChannelTag::ClientRpcResponse {
                        need_send = false;
                        continue;
                    }
                    let Some(decoded) = NodeRpcResponse::decode(&resp_frame.payload) else {
                        need_send = false;
                        continue;
                    };
                    timeout_retries = 0;
                    if let NodeRpcResponse::RetryWithCookie { cookie } = decoded {
                        cookie_retries += 1;
                        if cookie_retries > MAX_COOKIE_RETRIES {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "RPC server rejected return-routability cookie repeatedly",
                            ));
                        }
                        active_cookie = Some(cookie);
                        need_send = true;
                        continue;
                    }
                    if let NodeRpcResponse::ContractPending {
                        op_id,
                        retry_after_ms,
                    } = decoded
                    {
                        if !may_be_pending {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected ContractPending reply for read-only or non-contract RPC",
                            ));
                        }
                        if Some(op_id) != orig_op_id {
                            // A late answer to an earlier request on this socket.
                            need_send = false;
                            continue;
                        }
                        contract_pending_attempts = contract_pending_attempts.saturating_add(1);
                        if contract_pending_attempts > MAX_CONTRACT_PENDING_POLLS {
                            return Ok(decoded);
                        }
                        // The operation waits for the next seal: cap patience cleanly at
                        // `started + CONTRACT_SEAL_PATIENCE` and back off exponentially.
                        deadline = deadline.max(started + CONTRACT_SEAL_PATIENCE);
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Ok(decoded);
                        }
                        pending = Some(decoded);
                        let delay = contract_retry_delay_with_backoff(
                            retry_after_ms,
                            contract_pending_attempts - 1,
                            &mut rng,
                        )
                        .min(remaining);
                        if !delay.is_zero() {
                            std::thread::sleep(delay);
                        }
                        pending_receipt_op_id = Some(op_id);
                        active_cookie = None;
                        cookie_retries = 0;
                        need_send = true;
                        continue;
                    }
                    // Discard any late duplicate receipt from an earlier transaction on this persistent socket:
                    if let (
                        NodeRpcRequest::SubmitBulletproofFastPay { tx, .. },
                        NodeRpcResponse::FastPayReceipt { tx_id, .. },
                    ) = (unwrap_cookie_request(request), &decoded)
                        && tx.id != *tx_id
                    {
                        need_send = false;
                        continue;
                    }
                    return Ok(decoded);
                }
                Err(e)
                    if (e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::WouldBlock)
                        && Instant::now() < deadline =>
                {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let backoff = rpc_retry_backoff(timeout_retries, &mut rng).min(remaining);
                    timeout_retries = timeout_retries.saturating_add(1);
                    if !backoff.is_zero() {
                        std::thread::sleep(backoff);
                    }
                    need_send = true;
                    continue;
                }
                Err(e) => return pending.ok_or(e),
            }
        }
    }
}

/// How long a client keeps asking for the receipt of a contract operation that is waiting for
/// a seal, however short the timeout it was called with: two Mainnet epochs and some slack.
pub const CONTRACT_SEAL_PATIENCE: Duration = Duration::from_secs(150);

/// Clamps a server-suggested `ContractPending::retry_after_ms` to `[250 ms, 5,000 ms]` (`C-4`).
pub(crate) fn contract_retry_delay(retry_after_ms: u32) -> Duration {
    Duration::from_millis(
        u64::from(retry_after_ms).clamp(MIN_CONTRACT_RETRY_MS, MAX_CONTRACT_RETRY_MS),
    )
}

fn contract_retry_delay_with_backoff(
    retry_after_ms: u32,
    attempt: u32,
    rng: &mut JitterRng,
) -> Duration {
    let hinted = contract_retry_delay(retry_after_ms).as_millis() as u64;
    let exp = MIN_CONTRACT_RETRY_MS
        .saturating_mul(1u64 << attempt.min(5))
        .min(MAX_CONTRACT_RETRY_MS);
    let base = hinted.max(exp).min(MAX_CONTRACT_RETRY_MS);
    let jitter_span = (base / 4).clamp(1, 250);
    let jitter = rng.next_below(jitter_span);
    Duration::from_millis(base.saturating_add(jitter).min(MAX_CONTRACT_RETRY_MS))
}

fn rpc_retry_backoff(attempt: u32, rng: &mut JitterRng) -> Duration {
    let exp = RPC_RETRY_BASE_MS
        .saturating_mul(1u64 << attempt.min(5))
        .min(RPC_RETRY_MAX_MS);
    let jitter = rng.next_below((exp / 2).max(1));
    Duration::from_millis(exp.saturating_add(jitter).min(RPC_RETRY_MAX_MS))
}

/// Maximum pages fetched by [`fetch_all_stealth_outputs`] (`1,024 * 32 = 32,768` global node cap, `NODE-16`).
pub const MAX_STEALTH_OUTPUT_PAGES: usize = 1_024;
const MAX_COOKIE_RETRIES: usize = 3;

fn unwrap_cookie_request(mut req: &NodeRpcRequest) -> &NodeRpcRequest {
    while let NodeRpcRequest::WithCookie { inner, .. } = req {
        req = inner;
    }
    req
}

fn unwrap_envelope_request(mut req: &NodeRpcRequest) -> &NodeRpcRequest {
    loop {
        match req {
            NodeRpcRequest::WithCookie { inner, .. }
            | NodeRpcRequest::WithAdminToken { inner, .. } => req = inner,
            other => return other,
        }
    }
}

/// Maximum distinct candidate announcements accepted per funded `one_time_address` (`NODE-03`).
pub const MAX_CANDIDATES_PER_STEALTH_ADDRESS: usize = 4;

/// Result of chronologically paginated stealth output sync (`GetStealthOutputsSince`, tag 246/149).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StealthOutputsSinceResult {
    pub outputs: Vec<StealthOutputWire>,
    pub next_seq: u64,
    pub total_seq: u64,
    pub has_more: bool,
}

/// Result of compact 35-byte shielded scan header sync (`GetPqPoolCompactHeaders`, tag 245/148).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqPoolCompactHeadersResult {
    pub total_notes: u64,
    pub start_index: u64,
    pub next_index: u64,
    pub headers: Vec<(u8, [u8; 32], u16)>,
}

/// Fetches unclaimed V3 stealth outputs chronologically from `from_seq` (optionally filtered by
/// `view_tag_filter`), paginating over a persistent channel while enforcing strict monotonic
/// `next_seq` cursor progression, per-page item caps, and view-tag filter fidelity (`C-3`).
pub fn fetch_stealth_outputs_since(
    node: SocketAddr,
    from_seq: u64,
    view_tag_filter: Option<u8>,
    page_size: u16,
    timeout: Duration,
) -> io::Result<StealthOutputsSinceResult> {
    let max_items = page_size.clamp(1, MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE as u16);
    let mut channel = PersistentRpcChannel::connect(node)?;
    let mut all = Vec::new();
    let mut cursor = from_seq;
    let mut last_total = from_seq;
    let mut last_has_more = false;

    for _ in 0..MAX_STEALTH_OUTPUT_PAGES {
        let req = NodeRpcRequest::GetStealthOutputsSince {
            from_seq: cursor,
            view_tag_filter,
            max_items,
        };
        let NodeRpcResponse::StealthOutputsSince {
            outputs,
            next_seq,
            total_seq,
            has_more,
        } = channel.call(&req, timeout)?
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected GetStealthOutputsSince reply",
            ));
        };
        if outputs.len() > usize::from(max_items)
            || outputs.len() > MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "StealthOutputsSince page exceeded requested max_items",
            ));
        }
        if next_seq < cursor || (has_more && next_seq <= cursor) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "StealthOutputsSince cursor did not advance monotonically",
            ));
        }
        if let Some(vt) = view_tag_filter
            && outputs.iter().any(|item| item.3 != vt)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "StealthOutputsSince returned an output violating view_tag_filter",
            ));
        }
        all.extend(outputs);
        cursor = next_seq;
        last_total = total_seq;
        last_has_more = has_more;
        if !has_more {
            break;
        }
    }

    Ok(StealthOutputsSinceResult {
        outputs: all,
        next_seq: cursor,
        total_seq: last_total,
        has_more: last_has_more,
    })
}

/// Fetches a page of compact 35-byte shielded scan headers `(view_tag, eph_pk, shard_hint)`
/// starting at `start_index`, optionally filtered by `shard_hint` (`C-3`).
pub fn fetch_pq_pool_compact_headers(
    node: SocketAddr,
    start_index: u64,
    shard_hint: Option<u16>,
    limit: u16,
    timeout: Duration,
) -> io::Result<PqPoolCompactHeadersResult> {
    let req_limit = if limit == 0 {
        MAX_COMPACT_HEADERS_PER_REPLY as u16
    } else {
        limit.min(MAX_COMPACT_HEADERS_PER_REPLY as u16)
    };
    let req = NodeRpcRequest::GetPqPoolCompactHeaders {
        start_index,
        shard_hint,
        limit: req_limit,
    };
    let NodeRpcResponse::PqPoolCompactHeaders {
        total_notes,
        start_index: resp_start,
        headers,
    } = rpc_call(node, &req, timeout)?
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected GetPqPoolCompactHeaders reply",
        ));
    };
    if resp_start != start_index {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PqPoolCompactHeaders start_index did not match request",
        ));
    }
    if headers.len() > usize::from(req_limit) || headers.len() > MAX_COMPACT_HEADERS_PER_REPLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PqPoolCompactHeaders exceeded requested limit",
        ));
    }
    if let Some(expected_shard) = shard_hint
        && headers.iter().any(|&(_, _, shard)| shard != expected_shard)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "PqPoolCompactHeaders returned header outside requested shard_hint",
        ));
    }
    let next_index = if shard_hint.is_none() {
        start_index
            .saturating_add(headers.len() as u64)
            .min(total_notes)
    } else {
        start_index
            .saturating_add(u64::from(req_limit))
            .min(total_notes)
    };
    Ok(PqPoolCompactHeadersResult {
        total_notes,
        start_index: resp_start,
        next_index,
        headers,
    })
}

/// Every unclaimed V2 stealth output `node` knows, fetched a page at a time with strict page count
/// (`<= 1,024`) and strictly ascending cross-page `Address` cursor enforcement (`NODE-16`) while
/// allowing up to [`MAX_CANDIDATES_PER_STEALTH_ADDRESS`] distinct candidate announcements per
/// `Address` (`NODE-03`) so front-run garbage never hides the genuine sender's announcement.
pub fn fetch_all_stealth_outputs(
    node: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<StealthOutputRecordV2>> {
    fetch_all_stealth_pages(
        node,
        timeout,
        NodeRpcRequest::GetStealthOutputsV2,
        |after| NodeRpcRequest::GetStealthOutputsAfter { after },
        |resp| match resp {
            NodeRpcResponse::StealthOutputsV2 { outputs } => Some(outputs),
            _ => None,
        },
        |item| (item.0, item.2, item.3, item.5.as_slice()),
    )
}

/// Every unclaimed V3 stealth output `node` knows (including `janus_tag` and optional
/// `out_ciphertext`), fetched a page at a time with the same cursor and per-address candidate
/// enforcement as [`fetch_all_stealth_outputs`].
pub fn fetch_all_stealth_outputs_v3(
    node: SocketAddr,
    timeout: Duration,
) -> io::Result<Vec<StealthOutputRecordV3>> {
    fetch_all_stealth_pages(
        node,
        timeout,
        NodeRpcRequest::GetStealthOutputsV3,
        |after| NodeRpcRequest::GetStealthOutputsV3After { after },
        |resp| match resp {
            NodeRpcResponse::StealthOutputsV3 { outputs } => Some(outputs),
            _ => None,
        },
        |item| (item.0, item.2, item.3, item.5.as_slice()),
    )
}

fn fetch_all_stealth_pages<T>(
    node: SocketAddr,
    timeout: Duration,
    first_req: NodeRpcRequest,
    next_req: impl Fn(xcr_primitives::Address) -> NodeRpcRequest,
    extract: impl Fn(NodeRpcResponse) -> Option<Vec<T>>,
    key: impl Fn(&T) -> (xcr_primitives::Address, [u8; 32], u8, &[u8]),
) -> io::Result<Vec<T>> {
    let mut channel = PersistentRpcChannel::connect(node)?;
    let mut all = Vec::new();
    let mut req = first_req;
    let mut prev_cursor: Option<xcr_primitives::Address> = None;
    for _ in 0..MAX_STEALTH_OUTPUT_PAGES {
        let Some(outputs) = extract(channel.call(&req, timeout)?) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected stealth output listing reply",
            ));
        };
        if outputs.len() > STEALTH_OUTPUTS_PER_PAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stealth output page exceeded STEALTH_OUTPUTS_PER_PAGE",
            ));
        }
        let page_len = outputs.len();
        let mut page_max = prev_cursor;
        let mut same_addr_run = 0usize;
        let mut run_seen: Vec<([u8; 32], u8, Vec<u8>)> = Vec::new();
        for item in outputs {
            let (addr, item_eph, item_vt, item_ct) = key(&item);
            if prev_cursor.is_some_and(|cur| addr.0 <= cur.0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stealth output page did not advance past previous cursor",
                ));
            }
            if let Some(last) = page_max {
                if addr.0 < last.0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stealth output listing is not in non-decreasing Address order",
                    ));
                }
                if addr == last {
                    same_addr_run += 1;
                    if same_addr_run > MAX_CANDIDATES_PER_STEALTH_ADDRESS
                        || run_seen.iter().any(|(eph, vt, ct)| {
                            *eph == item_eph && *vt == item_vt && ct.as_slice() == item_ct
                        })
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "stealth output page exceeded per-address candidate bound or duplicated entry",
                        ));
                    }
                    run_seen.push((item_eph, item_vt, item_ct.to_vec()));
                } else {
                    same_addr_run = 1;
                    run_seen.clear();
                    run_seen.push((item_eph, item_vt, item_ct.to_vec()));
                }
            } else {
                same_addr_run = 1;
                run_seen.push((item_eph, item_vt, item_ct.to_vec()));
            }
            page_max = Some(addr);
            all.push(item);
        }
        if all.len() >= MAX_STEALTH_OUTPUT_PAGES * STEALTH_OUTPUTS_PER_PAGE {
            return Ok(all);
        }
        // Honest nodes never split a single `Address`'s `<= 4` candidates across pages, so a page
        // may have `STEALTH_OUTPUTS_PER_PAGE - 3 ..= STEALTH_OUTPUTS_PER_PAGE` items when full.
        let min_full_page =
            STEALTH_OUTPUTS_PER_PAGE.saturating_sub(MAX_CANDIDATES_PER_STEALTH_ADDRESS - 1);
        let may_have_more = page_len >= min_full_page && page_max != prev_cursor;
        match page_max.filter(|_| may_have_more) {
            Some(after) => {
                prev_cursor = Some(after);
                req = next_req(after);
            }
            None => return Ok(all),
        }
    }
    Ok(all)
}

/// Sends a 1-RTT UDP RPC request to `node_addr` with automatic idempotent packet-loss retry,
/// exponential backoff + jitter, immediate payload zeroization (`H5`), and strict `ContractPending`
/// scoping (`C-4`).
pub fn rpc_call(
    node_addr: SocketAddr,
    request: &NodeRpcRequest,
    timeout: Duration,
) -> io::Result<NodeRpcResponse> {
    let local_bind: SocketAddr = match node_addr {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0".parse().unwrap(),
        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let attempt_timeout = if node_addr.ip().is_loopback() {
        timeout.min(Duration::from_millis(600))
    } else {
        timeout.min(Duration::from_millis(1_800))
    };
    let mut ep = DatagramEndpoint::bind(local_bind, 0xc11e_0001, attempt_timeout)?;
    let may_be_pending = request_accepts_contract_pending(request);
    let op_id = if may_be_pending {
        Some(expected_contract_op_id(request))
    } else {
        None
    };
    let mut payload = Vec::with_capacity(request.encoded_size_hint());
    let started = Instant::now();
    let mut deadline = started + timeout;
    let mut pending: Option<NodeRpcResponse> = None;
    let mut pending_receipt_op_id: Option<Hash32> = None;
    let mut active_cookie: Option<[u8; 8]> = None;
    let mut cookie_retries = 0usize;
    let mut contract_pending_attempts = 0u32;
    let mut timeout_retries = 0u32;
    let mut rng = JitterRng::new();
    let mut first_attempt = true;
    loop {
        if !first_attempt && Instant::now() >= deadline {
            return pending.ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut));
        }
        first_attempt = false;
        encode_active_into(request, active_cookie, pending_receipt_op_id, &mut payload);
        let send_res = ep.send_1rtt_raw(node_addr, ChannelTag::ClientRpcRequest, &payload);
        // H5: Zeroize serialized request payload immediately after send.
        xcr_secrets::zeroize_bytes(&mut payload);
        payload.clear();
        send_res?;
        match ep.recv_packet() {
            Ok((src, pkt)) => {
                if src.port() != node_addr.port()
                    || (!node_addr.ip().is_unspecified() && src.ip() != node_addr.ip())
                {
                    continue;
                }
                let resp_frame = pkt.frame;
                if resp_frame.channel != ChannelTag::ClientRpcResponse {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected channel tag on RPC reply",
                    ));
                }
                let decoded = NodeRpcResponse::decode(&resp_frame.payload).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "malformed RPC reply payload")
                })?;
                timeout_retries = 0;
                if let NodeRpcResponse::RetryWithCookie { cookie } = decoded {
                    cookie_retries += 1;
                    if cookie_retries > MAX_COOKIE_RETRIES {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "RPC server rejected return-routability cookie repeatedly",
                        ));
                    }
                    active_cookie = Some(cookie);
                    continue;
                }
                if let NodeRpcResponse::ContractPending {
                    op_id: pending_id,
                    retry_after_ms,
                } = decoded
                {
                    if !may_be_pending {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected ContractPending reply for read-only or non-contract RPC",
                        ));
                    }
                    if Some(pending_id) != op_id {
                        continue;
                    }
                    contract_pending_attempts = contract_pending_attempts.saturating_add(1);
                    if contract_pending_attempts > MAX_CONTRACT_PENDING_POLLS {
                        return Ok(decoded);
                    }
                    deadline = deadline.max(started + CONTRACT_SEAL_PATIENCE);
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Ok(decoded);
                    }
                    pending = Some(decoded);
                    let delay = contract_retry_delay_with_backoff(
                        retry_after_ms,
                        contract_pending_attempts - 1,
                        &mut rng,
                    )
                    .min(remaining);
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    pending_receipt_op_id = Some(pending_id);
                    active_cookie = None;
                    cookie_retries = 0;
                    continue;
                }
                return Ok(decoded);
            }
            Err(e)
                if (e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::WouldBlock)
                    && Instant::now() < deadline =>
            {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let backoff = rpc_retry_backoff(timeout_retries, &mut rng).min(remaining);
                timeout_retries = timeout_retries.saturating_add(1);
                if !backoff.is_zero() {
                    std::thread::sleep(backoff);
                }
                continue;
            }
            Err(e) => return pending.ok_or(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use xcr_crypto::STEALTH_KEM_CT_BYTES;
    use xcr_primitives::Address;

    #[test]
    fn contract_pending_is_rejected_on_read_only_rpcs_without_150s_stall() {
        for ro in [
            NodeRpcRequest::GetStatus,
            NodeRpcRequest::GetNetworkTelemetry,
            NodeRpcRequest::GetAccount {
                address: Address::from_bytes([1; 32]),
            },
            NodeRpcRequest::GetStealthOutputsV3,
            NodeRpcRequest::GetStealthOutputsSince {
                from_seq: 0,
                view_tag_filter: None,
                max_items: 64,
            },
            NodeRpcRequest::GetPqPoolNotes { start_index: 0 },
            NodeRpcRequest::GetPqPoolCompactHeaders {
                start_index: 0,
                shard_hint: None,
                limit: 128,
            },
            NodeRpcRequest::WithAdminToken {
                token: [0xaa; 32],
                inner: Box::new(NodeRpcRequest::ShutdownDaemon),
            },
        ] {
            assert!(
                !request_accepts_contract_pending(&ro),
                "read-only/non-contract RPC must not accept ContractPending: {ro:?}"
            );
        }
        assert!(request_accepts_contract_pending(
            &NodeRpcRequest::GetContractReceipt {
                op_id: Hash32::ZERO,
            }
        ));
        assert!(request_accepts_contract_pending(
            &NodeRpcRequest::RefundHtlc {
                escrow_id: Hash32::ZERO,
            }
        ));

        // Verify `contract_retry_delay` enforces >= 250 ms floor and <= 5,000 ms cap.
        assert_eq!(contract_retry_delay(0), Duration::from_millis(250));
        assert_eq!(contract_retry_delay(10), Duration::from_millis(250));
        assert_eq!(contract_retry_delay(1_000), Duration::from_millis(1_000));
        assert_eq!(contract_retry_delay(999_999), Duration::from_millis(5_000));

        // Live loopback test: malicious server sends `ContractPending` for `GetStatus` -> both
        // `rpc_call` and `PersistentRpcChannel::call` reject immediately with `InvalidData`!
        let mut server =
            DatagramEndpoint::bind_loopback(0x9911, Duration::from_millis(200)).unwrap();
        let server_addr = server.local_addr();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (src, pkt) = server.recv_packet().unwrap();
                let req = NodeRpcRequest::decode(&pkt.frame.payload).unwrap();
                assert!(matches!(req, NodeRpcRequest::GetStatus));
                #[allow(deprecated)]
                let forged_op_id = contract_op_id(&req.encode());
                let attack = NodeRpcResponse::ContractPending {
                    op_id: forged_op_id,
                    retry_after_ms: 1,
                };
                server
                    .send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &attack.encode())
                    .unwrap();
            }
        });

        let t0 = Instant::now();
        let err1 = rpc_call(
            server_addr,
            &NodeRpcRequest::GetStatus,
            Duration::from_secs(2),
        )
        .expect_err("GetStatus must reject ContractPending");
        assert_eq!(err1.kind(), io::ErrorKind::InvalidData);
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "rejected immediately without sleeping"
        );

        let mut ch = PersistentRpcChannel::connect(server_addr).unwrap();
        let err2 = ch
            .call(&NodeRpcRequest::GetStatus, Duration::from_secs(2))
            .expect_err("PersistentRpcChannel must reject ContractPending for GetStatus");
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        // H5: payload_buf was cleared and zeroized after transmit.
        assert!(ch.payload_buf.is_empty());
        handle.join().unwrap();
    }

    #[test]
    fn fetch_stealth_outputs_since_and_compact_headers_paginate_and_enforce_cursor() {
        let mut server =
            DatagramEndpoint::bind_loopback(0x9922, Duration::from_millis(200)).unwrap();
        let server_addr = server.local_addr();

        let item1: StealthOutputWire = (
            Address::from_bytes([1u8; 32]),
            xcr_primitives::Amount::from_bits(100),
            [0x11u8; 32],
            7u8,
            Vec::new(),
            vec![0xaa; STEALTH_KEM_CT_BYTES],
            [0x22u8; 16],
            Vec::new(),
        );
        let item2: StealthOutputWire = (
            Address::from_bytes([2u8; 32]),
            xcr_primitives::Amount::from_bits(200),
            [0x33u8; 32],
            7u8,
            Vec::new(),
            vec![0xbb; STEALTH_KEM_CT_BYTES],
            [0x44u8; 16],
            Vec::new(),
        );
        let item1_c = item1.clone();
        let item2_c = item2.clone();

        let handle = thread::spawn(move || {
            // Page 1: seq 0 -> next_seq 1, has_more = true
            let (src1, pkt1) = server.recv_packet().unwrap();
            assert_eq!(
                NodeRpcRequest::decode(&pkt1.frame.payload),
                Some(NodeRpcRequest::GetStealthOutputsSince {
                    from_seq: 0,
                    view_tag_filter: Some(7),
                    max_items: 1,
                })
            );
            let p1 = NodeRpcResponse::StealthOutputsSince {
                outputs: vec![item1_c],
                next_seq: 1,
                total_seq: 2,
                has_more: true,
            };
            server
                .send_1rtt_raw(src1, ChannelTag::ClientRpcResponse, &p1.encode())
                .unwrap();

            // Page 2: seq 1 -> next_seq 2, has_more = false
            let (src2, pkt2) = server.recv_packet().unwrap();
            assert_eq!(
                NodeRpcRequest::decode(&pkt2.frame.payload),
                Some(NodeRpcRequest::GetStealthOutputsSince {
                    from_seq: 1,
                    view_tag_filter: Some(7),
                    max_items: 1,
                })
            );
            let p2 = NodeRpcResponse::StealthOutputsSince {
                outputs: vec![item2_c],
                next_seq: 2,
                total_seq: 2,
                has_more: false,
            };
            server
                .send_1rtt_raw(src2, ChannelTag::ClientRpcResponse, &p2.encode())
                .unwrap();

            // Compact headers query
            let (src3, pkt3) = server.recv_packet().unwrap();
            assert_eq!(
                NodeRpcRequest::decode(&pkt3.frame.payload),
                Some(NodeRpcRequest::GetPqPoolCompactHeaders {
                    start_index: 10,
                    shard_hint: Some(3),
                    limit: 64,
                })
            );
            let hdr_reply = NodeRpcResponse::PqPoolCompactHeaders {
                total_notes: 12,
                start_index: 10,
                headers: vec![(0x55, [0x77; 32], 3)],
            };
            server
                .send_1rtt_raw(src3, ChannelTag::ClientRpcResponse, &hdr_reply.encode())
                .unwrap();
        });

        let res = fetch_stealth_outputs_since(server_addr, 0, Some(7), 1, Duration::from_secs(2))
            .expect("chronological stealth pagination succeeds");
        assert_eq!(res.outputs, vec![item1, item2]);
        assert_eq!(res.next_seq, 2);
        assert_eq!(res.total_seq, 2);
        assert!(!res.has_more);

        let hdrs =
            fetch_pq_pool_compact_headers(server_addr, 10, Some(3), 64, Duration::from_secs(2))
                .expect("compact headers fetch succeeds");
        assert_eq!(hdrs.total_notes, 12);
        assert_eq!(hdrs.start_index, 10);
        assert_eq!(hdrs.next_index, 12);
        assert_eq!(hdrs.headers, vec![(0x55, [0x77; 32], 3)]);
        handle.join().unwrap();
    }

    #[test]
    fn contract_pending_honored_on_write_op_with_250ms_floor_and_stagnant_since_cursor_rejected() {
        let mut server =
            DatagramEndpoint::bind_loopback(0x9933, Duration::from_millis(400)).unwrap();
        let server_addr = server.local_addr();

        let write_req = NodeRpcRequest::RefundHtlc {
            escrow_id: Hash32([0x99; 32]),
        };
        let expected_id = expected_contract_op_id(&write_req);

        let handle = thread::spawn(move || {
            // 1. Write op arrives -> return ContractPending with tiny retry_after_ms = 1ms.
            let (src1, pkt1) = server.recv_packet().unwrap();
            let req1 = NodeRpcRequest::decode(&pkt1.frame.payload).unwrap();
            assert!(matches!(req1, NodeRpcRequest::RefundHtlc { .. }));
            let pending = NodeRpcResponse::ContractPending {
                op_id: expected_id,
                retry_after_ms: 1,
            };
            server
                .send_1rtt_raw(src1, ChannelTag::ClientRpcResponse, &pending.encode())
                .unwrap();

            // 2. Client polls GetContractReceipt after >= 250ms floor -> return ContractReceipt.
            let (src2, pkt2) = server.recv_packet().unwrap();
            assert_eq!(
                NodeRpcRequest::decode(&pkt2.frame.payload),
                Some(NodeRpcRequest::GetContractReceipt { op_id: expected_id })
            );
            let receipt = NodeRpcResponse::ContractReceipt {
                accepted: true,
                contract_id: Hash32([0x99; 32]),
                amount: xcr_primitives::Amount::ZERO,
                new_state_root: Hash32::ZERO,
                message: "sealed".to_owned(),
            };
            server
                .send_1rtt_raw(src2, ChannelTag::ClientRpcResponse, &receipt.encode())
                .unwrap();

            // 3. Stagnant GetStealthOutputsSince cursor (`has_more = true`, `next_seq == 5`).
            let (src3, pkt3) = server.recv_packet().unwrap();
            assert!(matches!(
                NodeRpcRequest::decode(&pkt3.frame.payload),
                Some(NodeRpcRequest::GetStealthOutputsSince { from_seq: 5, .. })
            ));
            let trap = NodeRpcResponse::StealthOutputsSince {
                outputs: Vec::new(),
                next_seq: 5,
                total_seq: 100,
                has_more: true,
            };
            server
                .send_1rtt_raw(src3, ChannelTag::ClientRpcResponse, &trap.encode())
                .unwrap();
        });

        let t0 = Instant::now();
        let resp = rpc_call(server_addr, &write_req, Duration::from_secs(2))
            .expect("mutating write op should honor ContractPending and receive receipt");
        assert!(matches!(
            resp,
            NodeRpcResponse::ContractReceipt { accepted: true, .. }
        ));
        assert!(
            t0.elapsed() >= Duration::from_millis(240),
            "expected >= 250ms retry floor, elapsed {:?}",
            t0.elapsed()
        );

        let err = fetch_stealth_outputs_since(server_addr, 5, None, 16, Duration::from_secs(2))
            .expect_err("stagnant next_seq with has_more=true must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        handle.join().unwrap();
    }

    #[test]
    fn stealth_pagination_rejects_stagnant_cursor_and_retries_cookie_node_16() {
        let mut server =
            DatagramEndpoint::bind_loopback(0x9901, Duration::from_millis(150)).unwrap();
        let server_addr = server.local_addr();

        let handle = thread::spawn(move || {
            // 1. First call arrives without cookie -> challenge with `RetryWithCookie`:
            let (src1, pkt1) = server.recv_packet().unwrap();
            let req1 = NodeRpcRequest::decode(&pkt1.frame.payload).unwrap();
            assert!(matches!(req1, NodeRpcRequest::GetStealthOutputsV2));
            let expected_cookie = [0x42u8; 8];
            let challenge = NodeRpcResponse::RetryWithCookie {
                cookie: expected_cookie,
            };
            server
                .send_1rtt_raw(src1, ChannelTag::ClientRpcResponse, &challenge.encode())
                .unwrap();

            // 2. Client retries wrapped in `WithCookie` -> return a page whose items violate
            // strict ascending order (`[2; 32]` repeated twice) to simulate a malicious loop trap:
            let (src2, pkt2) = server.recv_packet().unwrap();
            let req2 = NodeRpcRequest::decode(&pkt2.frame.payload).unwrap();
            match req2 {
                NodeRpcRequest::WithCookie { cookie, inner } => {
                    assert_eq!(cookie, expected_cookie);
                    assert!(matches!(*inner, NodeRpcRequest::GetStealthOutputsV2));
                }
                other => panic!("expected WithCookie retry, got {other:?}"),
            }
            let poisoned_page = vec![
                (
                    Address::from_bytes([2u8; 32]),
                    xcr_primitives::Amount::from_bits(1_000),
                    [0x11u8; 32],
                    7u8,
                    Vec::new(),
                    vec![0xaa; STEALTH_KEM_CT_BYTES],
                ),
                (
                    Address::from_bytes([1u8; 32]),
                    xcr_primitives::Amount::from_bits(2_000),
                    [0x22u8; 32],
                    8u8,
                    Vec::new(),
                    vec![0xbb; STEALTH_KEM_CT_BYTES],
                ),
            ];
            let reply = NodeRpcResponse::StealthOutputsV2 {
                outputs: poisoned_page,
            };
            server
                .send_1rtt_raw(src2, ChannelTag::ClientRpcResponse, &reply.encode())
                .unwrap();
            // Process the client's `XQR1` cookie reply so `server` resends the fragmented page:
            let _ = server.recv_packet();
        });

        let err = fetch_all_stealth_outputs(server_addr, Duration::from_millis(800))
            .expect_err("duplicate/non-ascending stealth cursor must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        handle.join().unwrap();
    }
}
