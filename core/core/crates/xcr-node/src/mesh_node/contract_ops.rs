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

//! Contract operations: held until a seal lists them, then run in the seal's order
//! (`docs/CONSENSUS_PONC.md` §4.2).
//!
//! A contract operation is any request that changes contract state: an HTLC, a pool swap, an
//! order, a handle, a vault withdrawal and so on. Running one where and when it happens to
//! arrive gives every node its own result: two swaps on one pool reach two nodes in opposite
//! orders, or an expiry falls between two nodes' clocks. So a node never runs an operation on
//! arrival. It holds the operation and passes it on, the committee's seal for the epoch lists
//! the operations it runs by id, in order, and every node runs exactly that list at the time
//! the seal carries. The seal is certified by the committee, so there is one list and one time.
//!
//! A node asked for an operation first checks whether it would change anything as the ledger
//! stands ([`xcr_wal_store::PersistentLedger::preflight`]). One that would not (a bad signature,
//! an expired lock, a repeat of something already done) is answered at once and goes no
//! further, so it cannot take up room in a seal.
//!
//! Instant payments are not ordered by seals: a payment is final as soon as a quorum of the
//! committee has voted for it, and nodes apply it when they hear so. An operation that takes
//! money from an Account therefore has to run on the same balance everywhere, whichever of that
//! Account's payments a node has heard of. So a seal names the Accounts its operations spend
//! from, each with the number of payments it has made ([`xcr_p2p::SealReserves`]); a node runs
//! the seal's operations only once those Accounts stand at exactly those numbers, and an
//! operation may take money from no other Account. `payment_guards` holds the voting rules that
//! stop a payment and a seal from both taking the same money.

use super::*;

/// Most operations a node holds while they wait for a seal.
const MAX_HELD_OPS: usize = 4_096;
/// Most bytes of held operations.
const MAX_HELD_OP_BYTES: usize = 64 * 1024 * 1024;
/// How long an operation waits for a seal before the node forgets it. The sender can send it
/// again.
const HELD_OP_LIFETIME: Duration = Duration::from_secs(600);
/// How often a waiting operation is sent to peers again.
const HELD_OP_RESEND_EVERY: Duration = Duration::from_secs(20);
/// Receipts kept for clients that ask again.
const MAX_RECEIPTS: usize = 8_192;
/// The file beside the WAL that keeps the receipts across a restart (E3).
pub(super) const RECEIPTS_FILE: &str = "contract_receipts.bin";
const RECEIPTS_MAGIC: [u8; 8] = *b"XCRRCP01";
const RECEIPTS_DOMAIN: &str = "XCR.NODE.CONTRACT_RECEIPTS.V1";
/// A record that keeps a receipt, and one that drops it.
const RECEIPT_KEEP: u8 = 1;
const RECEIPT_DROP: u8 = 0;
/// Epochs for which the operations a seal ran are kept for peers that missed the seal.
const SEALED_OPS_EPOCHS: u64 = 8;
/// The least time between two requests for operations this node lacks.
const OP_REQUEST_EVERY: Duration = Duration::from_millis(200);

/// Reserved seal slots (`64` of `MAX_SEAL_OPS = 256`, 25% of seal capacity) for protective user
/// safety and pre-expiry settlement operations (`VaultEmergencyCancel`, `CancelCancellableSend`,
/// `CopilotCancelSend`, `ProofOfLife`, `CancelLegacyClaim`, `RotateAccountKey`,
/// `RegisterEscapeKey`, `VetoGroupPledge`, `CancelOrder`, `ReleaseHandle`, `ClaimHtlc`,
/// `RefundHtlc`, `ClosePayChannel`, `ClosePayChannelSubBit`, `ReclaimPayChannel`,
/// `ClaimOrReclaimHeldPayment`, `CloseOfflineAllowance`, `ReclaimDrop`, `SR-05`).
const SAFETY_SEAL_SLOTS: usize = 64;

/// Maximum primary commercial seal slots (`32` of `MAX_SEAL_OPS = 256`) one asset market may claim
/// while unrelated commercial operations wait (`SR-17`); excess trades on that asset spill into
/// spare seal capacity once waiting unrelated markets are placed.
const MAX_SINGLE_POOL_SEAL_SLOTS: usize = 32;

/// Whether `req` is a protective user-safety or time-bounded settlement operation that receives
/// reserved priority seal slots and immunity from commercial surge pricing (`docs/SELF_REGULATION.md` §2.3 `SR-05`).
pub(super) fn is_safety_contract_op(req: &NodeRpcRequest) -> bool {
    matches!(
        req,
        NodeRpcRequest::VaultEmergencyCancel(_)
            | NodeRpcRequest::CancelCancellableSend { .. }
            | NodeRpcRequest::CopilotCancelSend { .. }
            | NodeRpcRequest::ProofOfLife(_)
            | NodeRpcRequest::CancelLegacyClaim(_)
            | NodeRpcRequest::RotateAccountKey(_)
            | NodeRpcRequest::RegisterEscapeKey(_)
            | NodeRpcRequest::VetoGroupPledge { .. }
            | NodeRpcRequest::CancelOrder { .. }
            | NodeRpcRequest::ReleaseHandle { .. }
            | NodeRpcRequest::ClaimHtlc { .. }
            | NodeRpcRequest::RefundHtlc { .. }
            | NodeRpcRequest::ClosePayChannel { .. }
            | NodeRpcRequest::ClosePayChannelSubBit { .. }
            | NodeRpcRequest::ReclaimPayChannel { .. }
            | NodeRpcRequest::ClaimOrReclaimHeldPayment { .. }
            | NodeRpcRequest::CloseOfflineAllowance { .. }
            | NodeRpcRequest::ReclaimDrop { .. }
            | NodeRpcRequest::UndoOrCancelRecurringMandate { .. }
            | NodeRpcRequest::ExecuteLimitedKey {
                is_revoke: true,
                ..
            }
            | NodeRpcRequest::CashOrCancelCheck {
                is_cancel: true,
                ..
            }
            | NodeRpcRequest::CashOrCancelMeteredCheck {
                is_cancel: true,
                ..
            }
    )
}

/// Extracts the XCR fee (in bits) carried by a contract operation for fee-density sorting (`SR-05`).
pub(super) fn contract_op_fee_bits(req: &NodeRpcRequest) -> u64 {
    match req {
        NodeRpcRequest::LockHtlc { fee, .. }
        | NodeRpcRequest::OpenPayChannel { fee, .. }
        | NodeRpcRequest::LockScriptVault { fee, .. }
        | NodeRpcRequest::ExecuteLimitedKey { fee, .. }
        | NodeRpcRequest::IssueToken { fee, .. }
        | NodeRpcRequest::SendToken { fee, .. }
        | NodeRpcRequest::CreateGroupPledge { fee, .. }
        | NodeRpcRequest::JoinGroupPledge { fee, .. }
        | NodeRpcRequest::CreateMilestonePledge { fee, .. }
        | NodeRpcRequest::VetoGroupPledge { fee, .. }
        | NodeRpcRequest::PlaceOrder { fee, .. }
        | NodeRpcRequest::ConvertingPayment { fee, .. }
        | NodeRpcRequest::RegisterOrTransferHandle { fee, .. }
        | NodeRpcRequest::ReleaseHandle { fee, .. }
        | NodeRpcRequest::ParallelLanePay { fee, .. }
        | NodeRpcRequest::ParallelLanePayV2 { fee, .. }
        | NodeRpcRequest::LaneAdvance { fee, .. }
        | NodeRpcRequest::ExecuteBundle { fee, .. }
        | NodeRpcRequest::IssueOrTransferDeed { fee, .. }
        | NodeRpcRequest::IssueOrRevokeEndorsement { fee, .. }
        | NodeRpcRequest::PoolLiquidity { fee, .. }
        | NodeRpcRequest::BestPriceSwap { fee, .. }
        | NodeRpcRequest::LocalCurrencyPayment { fee, .. }
        | NodeRpcRequest::CreateHeldPayment { fee, .. }
        | NodeRpcRequest::CreateDrop { fee, .. }
        | NodeRpcRequest::BurnWithReceipt { fee, .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { fee, .. }
        | NodeRpcRequest::BindTradeKey { fee, .. }
        | NodeRpcRequest::OpenOfflineAllowance { fee, .. }
        | NodeRpcRequest::CreateCancellableSend { fee, .. }
        | NodeRpcRequest::RegisterCopilot { fee, .. }
        | NodeRpcRequest::CreateRecurringMandate { fee, .. }
        | NodeRpcRequest::PullRecurringMandate { fee, .. }
        | NodeRpcRequest::UndoOrCancelRecurringMandate { fee, .. } => fee.bits(),
        NodeRpcRequest::VaultDeposit(w) => w.fee.bits(),
        NodeRpcRequest::VaultQueueWithdrawal(w) => w.fee.bits(),
        NodeRpcRequest::SetLegacySplitPolicy(w) => w.fee.bits(),
        NodeRpcRequest::RegisterEscapeKey(w) => w.fee.bits(),
        NodeRpcRequest::PostSwapOffer { .. }
        | NodeRpcRequest::PollAction { kind: 0, .. }
        | NodeRpcRequest::RegisterGuardianKey(_)
        | NodeRpcRequest::AdjustLimitedKey(_)
        | NodeRpcRequest::RotateAccountKey(_) => xcr_primitives::MIN_BASE_FEE_BITS,
        _ => 0,
    }
}

/// Identifies the asset market targeted by `req` (if any) and whether `req` is an active
/// price-taking or order-matching trade (`SR-17`, `SR-18`).
pub(super) fn market_asset_and_is_trade(req: &NodeRpcRequest) -> (Option<Hash32>, bool) {
    match req {
        NodeRpcRequest::WithCookie { inner, .. } | NodeRpcRequest::WithAdminToken { inner, .. } => {
            market_asset_and_is_trade(inner)
        }
        NodeRpcRequest::PoolLiquidity { asset_id, .. } => (Some(*asset_id), false),
        NodeRpcRequest::BestPriceSwap { asset_id, .. }
        | NodeRpcRequest::PlaceOrder { asset_id, .. } => (Some(*asset_id), true),
        NodeRpcRequest::ConvertingPayment {
            in_asset_id,
            out_asset_id,
            ..
        } => (
            Some(
                out_asset_id
                    .filter(|a| *a != Hash32::ZERO)
                    .unwrap_or(*in_asset_id),
            ),
            true,
        ),
        _ => (None, false),
    }
}

fn classify_encoded_op(encoded: &[u8]) -> (bool, u64, Option<Hash32>, bool) {
    let Some(req) = decode_contract_op(encoded) else {
        return (false, 0, None, false);
    };
    let safety = is_safety_contract_op(&req);
    let fee_bits = contract_op_fee_bits(&req);
    let len = encoded.len().max(1) as u128;
    let density = ((fee_bits as u128).saturating_mul(1_024) / len).min(u64::MAX as u128) as u64;
    let (market_asset, is_market_trade) = market_asset_and_is_trade(&req);
    (safety, density, market_asset, is_market_trade)
}

struct HeldOp {
    encoded: Vec<u8>,
    /// Where this operation stands in the order this node received them.
    arrival: u64,
    since: Instant,
    /// Whether the operation would have changed the ledger when this node checked it. Only
    /// those are passed on and proposed; the others are kept in case a seal lists them.
    eligible: bool,
    is_safety: bool,
    fee_density_key: u64,
    market_asset: Option<Hash32>,
    is_market_trade: bool,
    last_sent: Instant,
}

/// The contract operations a node holds, and the receipts of those that have run.
#[derive(Default)]
pub(crate) struct ContractOps {
    held: BTreeMap<Hash32, HeldOp>,
    held_bytes: usize,
    next_arrival: u64,
    receipts: BTreeMap<Hash32, NodeRpcResponse>,
    receipt_order: VecDeque<Hash32>,
    /// Where the receipts are kept across a restart; none in tests that run no node.
    receipt_log: Option<side_log::SideLog>,
    /// The operations recent seals ran, for peers catching up.
    sealed: VecDeque<(EpochId, Hash32, Vec<u8>)>,
    last_request: Option<Instant>,
}

impl ContractOps {
    /// The operations of a node whose data directory is `data_dir`, with the receipts it kept
    /// before it last stopped: a client that sent an operation before a restart still gets
    /// its result.
    pub(crate) fn open(data_dir: &Path) -> io::Result<Self> {
        let (log, bodies) = side_log::SideLog::open(
            data_dir.join(RECEIPTS_FILE),
            RECEIPTS_MAGIC,
            RECEIPTS_DOMAIN,
        )?;
        let mut ops = Self::default();
        for body in &bodies {
            let (Some(&kind), Some(id)) = (
                body.first(),
                body.get(1..33)
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .map(Hash32::from_bytes),
            ) else {
                continue;
            };
            match kind {
                RECEIPT_KEEP => {
                    if let Some(receipt) = body.get(33..).and_then(NodeRpcResponse::decode) {
                        ops.keep_receipt(id, receipt);
                    }
                }
                _ => ops.drop_receipt_in_memory(&id),
            }
        }
        ops.receipt_log = Some(log);
        ops.compact_receipts();
        Ok(ops)
    }

    fn keep_receipt(&mut self, id: Hash32, receipt: NodeRpcResponse) {
        if self.receipts.insert(id, receipt).is_none() {
            self.receipt_order.push_back(id);
        }
        while self.receipt_order.len() > MAX_RECEIPTS {
            if let Some(oldest) = self.receipt_order.pop_front() {
                self.receipts.remove(&oldest);
            }
        }
    }

    fn drop_receipt_in_memory(&mut self, id: &Hash32) {
        if self.receipts.remove(id).is_some() {
            self.receipt_order.retain(|kept| kept != id);
        }
    }

    /// Forgets the receipt of `id`: the operation will run again, so its old result is out
    /// of date.
    pub(crate) fn drop_receipt(&mut self, id: &Hash32) {
        if !self.receipts.contains_key(id) {
            return;
        }
        self.drop_receipt_in_memory(id);
        if let Some(log) = &mut self.receipt_log {
            let mut body = vec![RECEIPT_DROP];
            body.extend_from_slice(id.as_bytes());
            log.append(&body);
        }
        self.compact_receipts();
    }

    /// Rewrites the receipts file once most of its records are no longer needed.
    fn compact_receipts(&mut self) {
        let Some(log) = &mut self.receipt_log else {
            return;
        };
        if log.records <= 2 * self.receipts.len().max(MAX_RECEIPTS / 4) {
            return;
        }
        let bodies: Vec<Vec<u8>> = self
            .receipt_order
            .iter()
            .filter_map(|id| self.receipts.get(id).map(|r| receipt_record(id, r)))
            .collect();
        log.rewrite(bodies.iter().map(Vec::as_slice));
    }

    pub(crate) fn body(&self, id: &Hash32) -> Option<&[u8]> {
        self.held
            .get(id)
            .map(|op| op.encoded.as_slice())
            .or_else(|| {
                self.sealed
                    .iter()
                    .find(|(_, sealed, _)| sealed == id)
                    .map(|(_, _, encoded)| encoded.as_slice())
            })
    }

    /// The ids among `ids` whose operations this node does not hold.
    pub(crate) fn missing(&self, ids: &[Hash32]) -> Vec<Hash32> {
        ids.iter()
            .filter(|id| self.body(id).is_none())
            .copied()
            .collect()
    }

    /// Takes in an operation. Returns whether it is new here, or newly eligible.
    fn admit(&mut self, id: Hash32, encoded: Vec<u8>, eligible: bool, now: Instant) -> bool {
        if let Some(op) = self.held.get_mut(&id) {
            let newly_eligible = eligible && !op.eligible;
            op.eligible |= eligible;
            return newly_eligible;
        }
        let (is_safety, fee_density_key, market_asset, is_market_trade) =
            classify_encoded_op(&encoded);
        let incoming_priority = (eligible, eligible && is_safety, fee_density_key);
        if encoded.len() > MAX_HELD_OP_BYTES {
            return false;
        }
        // Never allow lower-priority or ineligible (`eligible == false`) gossip to evict higher-priority
        // eligible commercial or protective safety operations (`SR-05`).
        if self.held.len() >= MAX_HELD_OPS
            || self.held_bytes.saturating_add(encoded.len()) > MAX_HELD_OP_BYTES
        {
            let mut candidates: Vec<((bool, bool, u64), u64, usize)> = self
                .held
                .values()
                .map(|op| {
                    (
                        (op.eligible, op.eligible && op.is_safety, op.fee_density_key),
                        op.arrival,
                        op.encoded.len(),
                    )
                })
                .collect();
            candidates.sort_unstable();
            let mut sim_len = self.held.len();
            let mut sim_bytes = self.held_bytes;
            for (prio, _, victim_bytes) in candidates {
                if sim_len < MAX_HELD_OPS
                    && sim_bytes.saturating_add(encoded.len()) <= MAX_HELD_OP_BYTES
                {
                    break;
                }
                if prio > incoming_priority {
                    return false;
                }
                sim_len -= 1;
                sim_bytes -= victim_bytes;
            }
        }
        while self.held.len() >= MAX_HELD_OPS
            || self.held_bytes.saturating_add(encoded.len()) > MAX_HELD_OP_BYTES
        {
            // Make room (`SR-05`): ineligible ops go first, then non-safety lowest fee-density ops,
            // and only last eligible safety ops, tie-broken by oldest arrival.
            let Some(evict) = self
                .held
                .iter()
                .min_by_key(|(_, op)| {
                    (
                        op.eligible,
                        op.eligible && op.is_safety,
                        op.fee_density_key,
                        op.arrival,
                    )
                })
                .map(|(held, _)| *held)
            else {
                return false;
            };
            self.forget(&evict);
        }
        self.held_bytes += encoded.len();
        self.held.insert(
            id,
            HeldOp {
                encoded,
                arrival: self.next_arrival,
                since: now,
                eligible,
                is_safety,
                fee_density_key,
                market_asset,
                is_market_trade,
                last_sent: now,
            },
        );
        self.next_arrival += 1;
        true
    }

    fn forget(&mut self, id: &Hash32) -> Option<Vec<u8>> {
        let op = self.held.remove(id)?;
        self.held_bytes -= op.encoded.len();
        Some(op.encoded)
    }

    /// The eligible operations in priority order (`SR-05`, `SR-17`): delegates to
    /// [`Self::eligible_in_order_for_epoch`] with [`Hash32::ZERO`] (no intra-pool seed permutation).
    pub(crate) fn wanted_in_order(&self) -> Vec<Hash32> {
        self.eligible_in_order_for_epoch(&Hash32::ZERO)
    }

    /// Eligible held operation IDs ordered for sketch advertisement (`IFR-20`).
    pub(crate) fn eligible_ids(&self) -> Vec<Hash32> {
        self.wanted_in_order()
    }

    /// All held and recently sealed operation IDs whose bodies this node already has (`IFR-20`).
    pub(crate) fn known_ids(&self) -> Vec<Hash32> {
        let mut ids: Vec<Hash32> = self.held.keys().copied().collect();
        for (_, id, _) in &self.sealed {
            if !self.held.contains_key(id) {
                ids.push(*id);
            }
        }
        ids
    }

    /// Eligible operations ordered for a seal under `epoch_seed` (`SR-05`, `SR-17`, `SR-18`):
    /// 1. Up to [`SAFETY_SEAL_SLOTS`] (`64`) protective safety operations first in arrival order.
    /// 2. Remaining eligible operations sorted by `(Reverse(fee_density_key), arrival, id)`.
    /// 3. Per-pool primary share (`SR-17`): at most [`MAX_SINGLE_POOL_SEAL_SLOTS`] (`32`) operations
    ///    per `asset_id` enter `primary` ahead of other waiting operations; excess operations for
    ///    that `asset_id` enter `deferred` and spill over work-conservingly after `primary`.
    /// 4. Epoch-seeded intra-pool trade order (`SR-18`): within the first `MAX_SEAL_OPS` (`256`)
    ///    slots after the safety prefix, when `*epoch_seed != Hash32::ZERO`, positions of
    ///    `is_market_trade` operations sharing an `asset_id` (`>= 2` trades) are ordered in-place
    ///    by `domain_hash("XCR.DEX.EPOCH_ORDER.V1", &[epoch_seed, id])` so fee bracketing cannot
    ///    dictate intra-pool execution order inside a seal.
    pub(crate) fn eligible_in_order_for_epoch(&self, epoch_seed: &Hash32) -> Vec<Hash32> {
        let mut safety: Vec<(u64, Hash32)> = self
            .held
            .iter()
            .filter(|(_, op)| op.eligible && op.is_safety)
            .map(|(id, op)| (op.arrival, *id))
            .collect();
        safety.sort_unstable();

        let mut rest: Vec<(std::cmp::Reverse<u64>, u64, Hash32)> = Vec::new();
        for (idx, (arrival, op_id)) in safety.iter().enumerate() {
            if idx >= SAFETY_SEAL_SLOTS
                && let Some(op) = self.held.get(op_id)
            {
                rest.push((std::cmp::Reverse(op.fee_density_key), *arrival, *op_id));
            }
        }
        for (id, op) in &self.held {
            if op.eligible && !op.is_safety {
                rest.push((std::cmp::Reverse(op.fee_density_key), op.arrival, *id));
            }
        }
        rest.sort_unstable();

        let mut per_asset_counts: BTreeMap<Hash32, usize> = BTreeMap::new();
        let mut primary: Vec<Hash32> = Vec::with_capacity(rest.len());
        let mut deferred: Vec<Hash32> = Vec::new();
        for (_, _, id) in rest {
            if let Some(asset_id) = self.held.get(&id).and_then(|op| op.market_asset) {
                let count = per_asset_counts.entry(asset_id).or_insert(0);
                if *count < MAX_SINGLE_POOL_SEAL_SLOTS {
                    *count += 1;
                    primary.push(id);
                } else {
                    deferred.push(id);
                }
            } else {
                primary.push(id);
            }
        }

        let mut out: Vec<Hash32> = safety
            .into_iter()
            .take(SAFETY_SEAL_SLOTS)
            .map(|(_, id)| id)
            .collect();
        let safety_prefix_len = out.len();
        out.extend(primary);
        out.extend(deferred);

        if *epoch_seed != Hash32::ZERO && out.len() > safety_prefix_len {
            let commercial_end = out
                .len()
                .min(safety_prefix_len.saturating_add(xcr_p2p::p2p::MAX_SEAL_OPS));
            let mut trades_by_asset: BTreeMap<Hash32, Vec<(usize, Hash32)>> = BTreeMap::new();
            for (offset, &op_id) in out[safety_prefix_len..commercial_end].iter().enumerate() {
                if let Some(op) = self.held.get(&op_id)
                    && op.is_market_trade
                    && let Some(asset_id) = op.market_asset
                {
                    trades_by_asset
                        .entry(asset_id)
                        .or_default()
                        .push((safety_prefix_len + offset, op_id));
                }
            }
            for entries in trades_by_asset.into_values() {
                if entries.len() < 2 {
                    continue;
                }
                let positions: Vec<usize> = entries.iter().map(|&(pos, _)| pos).collect();
                let mut ids: Vec<Hash32> = entries.into_iter().map(|(_, id)| id).collect();
                ids.sort_by_key(|id| {
                    (
                        domain_hash(
                            "XCR.DEX.EPOCH_ORDER.V1",
                            &[epoch_seed.as_bytes(), id.as_bytes()],
                        ),
                        *id,
                    )
                });
                for (pos, id) in positions.into_iter().zip(ids) {
                    out[pos] = id;
                }
            }
        }

        out
    }

    fn record(&mut self, epoch: EpochId, id: Hash32, encoded: Vec<u8>, receipt: NodeRpcResponse) {
        if let Some(log) = &mut self.receipt_log {
            log.append(&receipt_record(&id, &receipt));
        }
        self.keep_receipt(id, receipt);
        self.compact_receipts();
        self.sealed.push_back((epoch, id, encoded));
        while self
            .sealed
            .front()
            .is_some_and(|(sealed, _, _)| sealed.0.saturating_add(SEALED_OPS_EPOCHS) < epoch.0)
        {
            self.sealed.pop_front();
        }
    }

    pub(crate) fn receipt(&self, id: &Hash32) -> Option<&NodeRpcResponse> {
        self.receipts.get(id)
    }
}

fn receipt_record(id: &Hash32, receipt: &NodeRpcResponse) -> Vec<u8> {
    let mut body = vec![RECEIPT_KEEP];
    body.extend_from_slice(id.as_bytes());
    receipt.encode_into(&mut body);
    body
}

/// What an operation would do as the ledger stands.
pub(super) enum OpCheck {
    /// Nothing: this is the answer its client gets.
    Answer(NodeRpcResponse),
    /// It would change the ledger, and the first thing it writes takes money from these
    /// Accounts.
    WouldRun { spenders: BTreeSet<Address> },
}

/// The seal's reserves while a proposer is choosing its operations.
#[derive(Default)]
struct ReservesInProgress {
    accounts: BTreeMap<Address, u64>,
    stealth: BTreeMap<Address, Amount>,
}

impl ReservesInProgress {
    fn finish(self) -> xcr_p2p::SealReserves {
        xcr_p2p::SealReserves {
            account_nonce_pins: self.accounts.into_iter().collect(),
            stealth: self.stealth.into_iter().collect(),
            pool: None,
            relay: None,
            dag_batches: None,
        }
    }
}

/// The request inside `encoded`, if it is a contract operation: something a seal may list.
fn decode_contract_op(encoded: &[u8]) -> Option<NodeRpcRequest> {
    NodeRpcRequest::decode(encoded).filter(is_contract_operation)
}

/// Explicit Pocket actors whose spendable state or upfront XCR fee/budget is touched by `req`
/// even if a composite operation (`ExecuteBundle`, `BestPriceSwap`, `PoolLiquidity`, `CancelOrder`)
/// credits `>=` XCR back within the same record (`NODE-01`).
pub(super) fn explicit_operation_spenders(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &PersistentLedger,
) -> BTreeSet<Address> {
    let mut out = BTreeSet::new();
    let mut mark = |addr: &Address| {
        if ledger.accounts.contains_key(addr) {
            out.insert(*addr);
        }
    };
    match req {
        NodeRpcRequest::LockHtlc { sender, .. }
        | NodeRpcRequest::SendToken { sender, .. }
        | NodeRpcRequest::TokenFeeTransfer { sender, .. }
        | NodeRpcRequest::ParallelLanePay { sender, .. }
        | NodeRpcRequest::ParallelLanePayV2 { sender, .. }
        | NodeRpcRequest::LaneAdvance { sender, .. }
        | NodeRpcRequest::ExecuteBundle { sender, .. }
        | NodeRpcRequest::FreeDailyTransfer { sender, .. }
        | NodeRpcRequest::CreateHeldPayment { sender, .. }
        | NodeRpcRequest::CreateCancellableSend { sender, .. } => mark(sender),
        NodeRpcRequest::OpenPayChannel { payer, .. }
        | NodeRpcRequest::ConvertingPayment { payer, .. }
        | NodeRpcRequest::LocalCurrencyPayment { payer, .. }
        | NodeRpcRequest::CreateRecurringMandate { payer, .. } => mark(payer),
        NodeRpcRequest::PullRecurringMandate {
            mandate_id, payee, ..
        } => {
            mark(payee);
            if let Some(m) = ledger.recurring_mandates.get(mandate_id) {
                mark(&m.payer);
            }
        }
        NodeRpcRequest::UndoOrCancelRecurringMandate {
            mandate_id, payer, ..
        } => {
            mark(payer);
            if let Some(m) = ledger.recurring_mandates.get(mandate_id) {
                mark(&m.payee);
            }
        }
        NodeRpcRequest::LockScriptVault { depositor, .. } => mark(depositor),
        NodeRpcRequest::ExecuteLimitedKey {
            grant_bytes,
            sponsor,
            ..
        } => {
            if let Some(grant) = xcr_contracts::session_keys::LimitedKeyGrant::from_bytes_in(
                &**ledger,
                chain,
                grant_bytes,
            ) {
                mark(&grant.owner);
            }
            if let Some((sp_addr, _, _)) = sponsor {
                mark(sp_addr);
            }
        }
        NodeRpcRequest::IssueToken { issuer, .. } => mark(issuer),
        NodeRpcRequest::CreateGroupPledge { creator, .. }
        | NodeRpcRequest::CreateMilestonePledge { creator, .. }
        | NodeRpcRequest::CreateDrop { creator, .. } => mark(creator),
        NodeRpcRequest::JoinGroupPledge { backer, .. }
        | NodeRpcRequest::VetoGroupPledge { backer, .. } => mark(backer),
        NodeRpcRequest::PlaceOrder { maker, .. } | NodeRpcRequest::CancelOrder { maker, .. } => {
            mark(maker);
        }
        NodeRpcRequest::RegisterOrTransferHandle { actor, .. }
        | NodeRpcRequest::IssueOrTransferDeed { actor, .. }
        | NodeRpcRequest::PollAction { kind: 0, actor, .. } => mark(actor),
        NodeRpcRequest::ReleaseHandle { owner, .. }
        | NodeRpcRequest::SetDepositFilter { owner, .. }
        | NodeRpcRequest::BindOrUseRestrictedKey { owner, .. }
        | NodeRpcRequest::BindTradeKey { owner, .. }
        | NodeRpcRequest::OpenOfflineAllowance { owner, .. }
        | NodeRpcRequest::RegisterCopilot { owner, .. } => mark(owner),
        NodeRpcRequest::IssueOrRevokeEndorsement { endorser, .. } => mark(endorser),
        NodeRpcRequest::PoolLiquidity { provider, .. } => mark(provider),
        NodeRpcRequest::BestPriceSwap { trader, .. } => mark(trader),
        NodeRpcRequest::SubmitPriceReport { reporter, .. } => mark(reporter),
        NodeRpcRequest::BurnWithReceipt { burner, .. } => mark(burner),
        NodeRpcRequest::PostSwapOffer { offer_bytes } => {
            if let Some(offer) = xcr_contracts::atomic_swap_offers::AtomicSwapOffer::from_bytes_in(
                &**ledger,
                chain,
                offer_bytes,
            ) {
                mark(&offer.maker_address);
            }
        }
        NodeRpcRequest::VaultDeposit(w) => mark(&w.owner),
        NodeRpcRequest::VaultQueueWithdrawal(w) => mark(&w.owner),
        NodeRpcRequest::SetLegacySplitPolicy(w) => mark(&w.owner),
        NodeRpcRequest::RegisterEscapeKey(w) => mark(&w.account),
        NodeRpcRequest::RotateAccountKey(w) => mark(&w.account),
        NodeRpcRequest::RegisterGuardianKey(w) => mark(&w.owner),
        NodeRpcRequest::AdjustLimitedKey(w) => {
            if let Some(grant) = xcr_contracts::session_keys::LimitedKeyGrant::from_bytes_in(
                &**ledger,
                chain,
                &w.grant_bytes,
            ) {
                mark(&grant.owner);
            }
        }
        _ => {}
    }
    out
}

impl NodeState {
    /// The time a contract operation would run at if the next seal were made now.
    fn next_seal_time_estimate(&self) -> u64 {
        self.next_proposed_seal_time()
    }

    /// What `req` would do as the ledger stands, without doing it.
    fn check_contract_op(
        &mut self,
        req: &NodeRpcRequest,
        encoded_len: usize,
    ) -> io::Result<OpCheck> {
        let now_unix = self.next_seal_time_estimate();
        self.check_contract_op_at(req, encoded_len, now_unix)
    }

    /// Evaluates `req` across all emitted WAL records on staged `LedgerState` at `now_unix`
    /// (`NODE-01`), unioning every intermediate record spender with explicit actor spenders.
    pub(super) fn check_contract_op_at(
        &mut self,
        req: &NodeRpcRequest,
        encoded_len: usize,
        now_unix: u64,
    ) -> io::Result<OpCheck> {
        let mut rules_now = *self.rules.rules_at(self.active_epoch);
        if !is_safety_contract_op(req) {
            if rules_now.elastic_fee_rooms {
                let base_fee = Amount::from_bits(self.contract_min_fee_bits());
                rules_now.min_base_fee_bits =
                    xcr_state_transition::minimum_fee_for_weight(base_fee, req, encoded_len).bits();
            } else {
                rules_now.min_base_fee_bits = self.contract_min_fee_bits();
            }
        } else if rules_now.elastic_fee_rooms {
            rules_now.min_base_fee_bits = 1;
        }
        let active_epoch = self.active_epoch;
        let network = self.cfg.network;
        let explicit = explicit_operation_spenders(&self.chain, req, &self.ledger);
        // Whatever the operation touches besides the ledger is given a copy.
        let mut fee_bits = self.unsettled_fee_bits;
        let mut swap_offers = self.swap_offers.clone();
        let mut announcements = BTreeMap::new();
        self.ledger.track_debited_accounts();
        // Evaluate ALL emitted records sequentially on staged state (`NODE-01`):
        let (outcome, emitted_records) =
            self.ledger
                .with_seal_clock(active_epoch, now_unix, |ledger| {
                    ledger.dry_run_operation(|ledger| {
                        run_contract_request(
                            &self.chain,
                            req,
                            ledger,
                            &mut announcements,
                            None,
                            &mut fee_bits,
                            &mut swap_offers,
                            active_epoch,
                            &rules_now,
                            network,
                            None,
                            now_unix,
                        )
                    })
                });
        let mut spenders = self.ledger.end_spend_guard();
        spenders.extend(explicit);
        match outcome {
            Err(e) if xcr_wal_store::is_preflight_stop(&e) => Ok(OpCheck::WouldRun { spenders }),
            Err(e)
                if xcr_wal_store::over_daily_limit(&e).is_some()
                    || xcr_wal_store::free_transfer_off_seal_day(&e).is_some()
                    || xcr_wal_store::unknown_account(&e).is_some() =>
            {
                Ok(OpCheck::Answer(NodeRpcResponse::Error(format!(
                    "this operation cannot run: {e}"
                ))))
            }
            Err(e) => Err(e),
            Ok((_, mutated, _)) if mutated || emitted_records > 0 => {
                Ok(OpCheck::WouldRun { spenders })
            }
            Ok((resp, _, _)) => Ok(OpCheck::Answer(resp)),
        }
    }

    /// The operations this node would put in a seal now, with the Accounts and stealth outputs
    /// the seal reserves for them.
    #[allow(dead_code)]
    pub(super) fn choose_seal_ops(&mut self) -> (Vec<Hash32>, xcr_p2p::SealReserves) {
        let now_unix = self.next_seal_time_estimate();
        self.choose_seal_ops_at(now_unix)
    }

    /// Chooses eligible operations and their exact canonical `SealReserves` at `seal_time_unix` (`NODE-01`, `NODE-02`).
    ///
    /// When `certified_bft_dag_ordering` is active (`CLAIM-CONS-01`), quorum-certified BFT DAG
    /// wave operations are placed FIRST in exact `(wave asc, position asc)` DAG-certified order
    /// (without SR-18 re-shuffling), followed by any remaining unbatched eligible operations.
    pub(super) fn choose_seal_ops_at(
        &mut self,
        seal_time_unix: u64,
    ) -> (Vec<Hash32>, xcr_p2p::SealReserves) {
        let mut ops = Vec::new();
        let mut reserves = ReservesInProgress::default();
        let epoch_seed = self.active_epoch_seed;
        let mut candidate_order = Vec::new();
        let mut seen_candidates = BTreeSet::new();
        if self.bft_dag_active() {
            for id in bft_dag_ordering::flatten_certified_ops(&self.bft_dag.certified_waves) {
                if seen_candidates.insert(id) {
                    candidate_order.push(id);
                }
            }
        }
        for id in self.contract_ops.eligible_in_order_for_epoch(&epoch_seed) {
            if seen_candidates.insert(id) {
                candidate_order.push(id);
            }
        }
        for id in candidate_order {
            if ops.len() >= xcr_p2p::p2p::MAX_SEAL_OPS {
                break;
            }
            let Some((encoded_len, req)) = self
                .contract_ops
                .body(&id)
                .and_then(|enc| decode_contract_op(enc).map(|r| (enc.len(), r)))
            else {
                self.contract_ops.forget(&id);
                continue;
            };
            let spenders = match self.check_contract_op_at(&req, encoded_len, seal_time_unix) {
                Ok(OpCheck::WouldRun { spenders }) => spenders,
                Ok(OpCheck::Answer(_)) => {
                    // Something that ran since it arrived left it nothing to do.
                    if let Some(op) = self.contract_ops.held.get_mut(&id) {
                        op.eligible = false;
                    }
                    continue;
                }
                Err(_) => continue,
            };
            if self.reserve_for_op(&req, &spenders, &mut reserves) {
                ops.push(id);
            }
        }
        self.reserve_due_estates(&mut reserves);
        (ops, reserves.finish())
    }

    /// Verifies that a proposed seal's `reserves` contains **only** Pockets and stealth UTXOs
    /// genuinely spent by `ops` (or due estates at `active_epoch + 1`) and omits **none** of the
    /// required spenders of `ops` (`NODE-01`, `NODE-02`).
    pub(super) fn verify_canonical_seal_reserves(
        &mut self,
        ops: &[Hash32],
        reserves: &xcr_p2p::SealReserves,
        seal_time_unix: u64,
    ) -> bool {
        if ops.len() > xcr_p2p::p2p::MAX_SEAL_OPS
            || reserves.account_nonce_pins.len() > xcr_p2p::p2p::MAX_SEAL_RESERVED_ACCOUNTS
            || reserves.stealth.len() > xcr_p2p::p2p::MAX_SEAL_RESERVED_STEALTH
        {
            return false;
        }
        let mut pinned_accounts = BTreeMap::new();
        for &(addr, nonce) in &reserves.account_nonce_pins {
            if pinned_accounts.insert(addr, nonce).is_some() {
                return false;
            }
        }
        let mut pinned_stealth = BTreeMap::new();
        for &(addr, amt) in &reserves.stealth {
            if amt.is_zero() || pinned_stealth.insert(addr, amt).is_some() {
                return false;
            }
        }

        let mut required_accounts = BTreeSet::new();
        let mut allowed_accounts = BTreeSet::new();
        let mut required_stealth = BTreeMap::new();

        for id in ops {
            let Some((encoded_len, req)) = self
                .contract_ops
                .body(id)
                .and_then(|enc| decode_contract_op(enc).map(|r| (enc.len(), r)))
            else {
                return false;
            };
            let explicit = explicit_operation_spenders(&self.chain, &req, &self.ledger);
            allowed_accounts.extend(explicit.iter().copied());
            match self.check_contract_op_at(&req, encoded_len, seal_time_unix) {
                Ok(OpCheck::WouldRun { spenders }) => {
                    allowed_accounts.extend(spenders.iter().copied());
                    required_accounts.extend(spenders);
                }
                Ok(OpCheck::Answer(_)) => {
                    required_accounts.extend(explicit);
                }
                Err(_) => return false,
            }
            if let NodeRpcRequest::ClaimStealthUtxo {
                one_time_address, ..
            } = &req
            {
                let amt = self
                    .ledger
                    .stealth_utxos
                    .get(one_time_address)
                    .copied()
                    .unwrap_or(Amount::ZERO);
                if amt.is_zero() || required_stealth.insert(*one_time_address, amt).is_some() {
                    return false;
                }
            }
        }

        let next_epoch = EpochId(self.active_epoch.0.saturating_add(1));
        for estate_owner in crate::inheritance::estates_due_at(&self.ledger, next_epoch) {
            allowed_accounts.insert(estate_owner);
        }

        if !required_accounts
            .iter()
            .all(|req_acc| pinned_accounts.contains_key(req_acc))
        {
            return false;
        }
        if !pinned_accounts
            .keys()
            .all(|pinned_acc| allowed_accounts.contains(pinned_acc))
        {
            return false;
        }
        pinned_stealth == required_stealth
    }

    /// Reserves the Account of each owner whose estate the seal will pay out
    /// ([`crate::inheritance::advance_legacy_policies_at_epoch`] pays out only estates
    /// whose Account the seal reserves), as for an operation spending from it. An estate left
    /// out (a payment from it still unapplied here, or no room) is paid out by a later seal.
    fn reserve_due_estates(&mut self, reserves: &mut ReservesInProgress) {
        let next_epoch = EpochId(self.active_epoch.0.saturating_add(1));
        for owner in crate::inheritance::estates_due_at(&self.ledger, next_epoch) {
            if reserves.accounts.contains_key(&owner) {
                continue;
            }
            if reserves.accounts.len() >= xcr_p2p::p2p::MAX_SEAL_RESERVED_ACCOUNTS {
                break;
            }
            let Some(payments_made) = self.ledger.accounts.get(&owner).map(|p| p.state.nonce)
            else {
                continue;
            };
            if let Some((number, _)) = self.unapplied_payment_vote(owner, payments_made) {
                self.adopt_unfinished_payment(owner, number);
                continue;
            }
            reserves.accounts.insert(owner, payments_made);
        }
    }

    /// Adds to `reserves` what one operation needs. Returns whether the seal can take the
    /// operation; if not, `reserves` is unchanged.
    fn reserve_for_op(
        &mut self,
        req: &NodeRpcRequest,
        spenders: &BTreeSet<Address>,
        reserves: &mut ReservesInProgress,
    ) -> bool {
        let mut accounts = Vec::with_capacity(spenders.len());
        for account in spenders {
            let Some(payments_made) = self.ledger.accounts.get(account).map(|p| p.state.nonce)
            else {
                return false;
            };
            if let Some((number, _)) = self.unapplied_payment_vote(*account, payments_made) {
                self.adopt_unfinished_payment(*account, number);
                return false;
            }
            accounts.push((*account, payments_made));
        }
        let new_accounts = accounts
            .iter()
            .filter(|(account, _)| !reserves.accounts.contains_key(account))
            .count();
        if reserves.accounts.len() + new_accounts > xcr_p2p::p2p::MAX_SEAL_RESERVED_ACCOUNTS {
            return false;
        }
        if let NodeRpcRequest::ClaimStealthUtxo {
            one_time_address, ..
        } = req
        {
            if self
                .unapplied_stealth_payment_vote(*one_time_address)
                .is_some()
            {
                self.adopt_unfinished_payment(*one_time_address, 0);
                return false;
            }
            let amount = self
                .ledger
                .stealth_utxos
                .get(one_time_address)
                .copied()
                .unwrap_or(Amount::ZERO);
            // Each output is claimed once in a seal, for the amount it holds here.
            if amount.is_zero()
                || reserves.stealth.contains_key(one_time_address)
                || reserves.stealth.len() >= xcr_p2p::p2p::MAX_SEAL_RESERVED_STEALTH
            {
                return false;
            }
            reserves.stealth.insert(*one_time_address, amount);
        }
        reserves.accounts.extend(accounts);
        true
    }

    /// A contract operation from a client. One that would change nothing as the ledger stands
    /// is answered with the reason; any other is held for the next seal and passed on, and the
    /// client is told to ask for its result ([`Self::rpc_contract_receipt`]).
    pub(super) fn submit_contract_op(
        &mut self,
        src: SocketAddr,
        req: &NodeRpcRequest,
    ) -> io::Result<Flow> {
        let encoded = req.encode();
        let id = xcr_p2p::contract_op_id(&encoded);
        if !self
            .contract_ops
            .held
            .get(&id)
            .is_some_and(|op| op.eligible)
        {
            if let OpCheck::Answer(resp) = self.check_contract_op(req, encoded.len())? {
                let _ = send_rpc_reply(&mut self.endpoint, src, &resp);
                return Ok(Flow::Continue);
            }
            // Sent again after it ran, and it would run again: its old result is out of date.
            self.contract_ops.drop_receipt(&id);
            if self
                .contract_ops
                .admit(id, encoded.clone(), true, Instant::now())
            {
                self.relay_local_gossip(
                    id,
                    P2pMessage::ContractOp {
                        encoded_rpc: encoded,
                    },
                );
                self.drive_bft_dag();
            }
        }
        self.reply_contract_pending(src, id);
        Ok(Flow::Continue)
    }

    fn reply_contract_pending(&mut self, src: SocketAddr, op_id: Hash32) {
        let until_seal = self
            .cfg
            .epoch_interval
            .saturating_sub(self.epoch_started_at.elapsed());
        let _ = send_rpc_reply(
            &mut self.endpoint,
            src,
            &NodeRpcResponse::ContractPending {
                op_id,
                retry_after_ms: (until_seal.as_millis() as u32).clamp(50, 1_000),
            },
        );
    }

    /// A client asks for the result of an operation it sent: the result if the operation has
    /// run, and word that it is still pending if this node holds it.
    pub(super) fn rpc_contract_receipt(&mut self, src: SocketAddr, op_id: Hash32) {
        if let Some(receipt) = self.contract_ops.receipt(&op_id) {
            let _ = send_rpc_reply(&mut self.endpoint, src, receipt);
        } else if self.contract_ops.held.contains_key(&op_id) {
            self.reply_contract_pending(src, op_id);
        } else {
            let _ = send_rpc_reply(
                &mut self.endpoint,
                src,
                &NodeRpcResponse::Error(
                    "this node does not know that operation: it waited too long for a seal, or \
                     the node restarted. Check the result and send it again if it did not run"
                        .to_owned(),
                ),
            );
        }
    }

    /// A contract operation from a peer. It is kept, and passed on if it is new here and would
    /// change something as this node's ledger stands. It is not run.
    pub(super) fn on_contract_op(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::ContractOp { encoded_rpc } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked {
            return Ok(Flow::Continue);
        }
        let id = xcr_p2p::contract_op_id(&encoded_rpc);
        if let Some(existing) = self.contract_ops.held.get(&id) {
            if existing.eligible {
                self.maybe_issue_relay_ack(src, xcr_ponc::RelayTrafficKind::ContractOp, 5, &id);
            }
            return Ok(Flow::Continue);
        }
        let Some(req) = decode_contract_op(&encoded_rpc) else {
            return Ok(Flow::Continue);
        };
        if !src.ip().is_loopback()
            && matches!(req, NodeRpcRequest::RegisterAccount { .. })
            && !account_registration_allowed(src.ip(), Instant::now())
        {
            return Ok(Flow::Continue);
        }
        let eligible = matches!(
            self.check_contract_op(&req, encoded_rpc.len()),
            Ok(OpCheck::WouldRun { .. })
        );
        if eligible {
            // If it ran before, it would run again: its old result is out of date.
            self.contract_ops.drop_receipt(&id);
            self.maybe_issue_relay_ack(src, xcr_ponc::RelayTrafficKind::ContractOp, 5, &id);
        }
        if self
            .contract_ops
            .admit(id, encoded_rpc.clone(), eligible, Instant::now())
            && eligible
        {
            self.broadcast_contract_op_gossip(Some(src), &P2pMessage::ContractOp { encoded_rpc });
            self.drive_bft_dag();
        }
        Ok(Flow::Continue)
    }

    /// Relays a contract operation across all peers on small meshes (`<= 4` sessions), or pushes
    /// immediately to `EAGER_GOSSIP_FANOUT` (`3`) eager peers while marking `sketch_tracker`
    /// dirty so remaining lazy peers reconcile via `64-bit` short-ID sketches (`IFR-20`).
    pub(super) fn broadcast_contract_op_gossip(
        &mut self,
        exclude: Option<SocketAddr>,
        msg: &P2pMessage,
    ) {
        self.sketch_tracker.mark_ops_dirty();
        if self.sessions.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT + 1 {
            broadcast_reliable(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                exclude,
                msg,
            );
        } else {
            let ready_peers: Vec<SocketAddr> = self
                .sessions
                .iter()
                .filter(|(_, p)| p.hello.is_some())
                .map(|(&a, _)| a)
                .collect();
            let (eager_peers, _) = self.sketch_tracker.partition_peers(&ready_peers, exclude);
            send_reliable_to_peers(
                &mut self.endpoint,
                &mut self.sessions,
                &mut self.gossip_outbox,
                &eager_peers,
                msg,
            );
        }
    }

    /// A peer asks for operations a seal names: send the ones held here.
    pub(super) fn on_request_contract_ops(
        &mut self,
        src: SocketAddr,
        msg: P2pMessage,
    ) -> io::Result<Flow> {
        let P2pMessage::RequestContractOps { ids } = msg else {
            unreachable!("dispatched by message type")
        };
        if self.standby_locked {
            return Ok(Flow::Continue);
        }
        for id in ids {
            if let Some(encoded) = self.contract_ops.body(&id) {
                let reply = P2pMessage::ContractOp {
                    encoded_rpc: encoded.to_vec(),
                };
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, src, &reply);
            }
        }
        Ok(Flow::Continue)
    }

    /// Asks for the operations in `ids` this node lacks: `from` if it is known who has them,
    /// every peer otherwise. Returns whether any are lacking.
    pub(super) fn request_missing_ops(&mut self, ids: &[Hash32], from: Option<SocketAddr>) -> bool {
        let missing = self.contract_ops.missing(ids);
        if missing.is_empty() {
            return false;
        }
        let now = Instant::now();
        if self
            .contract_ops
            .last_request
            .is_some_and(|at| now.saturating_duration_since(at) < OP_REQUEST_EVERY)
        {
            return true;
        }
        self.contract_ops.last_request = Some(now);
        let request = P2pMessage::RequestContractOps { ids: missing };
        match from {
            Some(peer) => {
                let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer, &request);
            }
            None => broadcast_encrypted(&mut self.endpoint, &mut self.sessions, None, &request),
        }
        true
    }

    /// Runs the operations a seal lists, in its order and at its time, then pays out whatever
    /// fell due by that time. Every node that applies the seal does exactly this.
    ///
    /// The caller has made sure the Accounts and stealth outputs in `reserves` stand here as the
    /// seal says. An operation may take money from those Accounts only: any other Account may
    /// have a payment on its way that some nodes have applied and others have not. An
    /// operation that tries is refused whole, on every node alike, and its client is told to
    /// send it again.
    pub(super) fn run_sealed_contract_ops(
        &mut self,
        epoch: EpochId,
        time_unix: u64,
        ops: &[Hash32],
        reserves: &xcr_p2p::SealReserves,
    ) -> io::Result<()> {
        // A release in its shadow run replays this log and states the ledger at this same point,
        // just before the seal opens; the two must agree (docs/UPGRADES.md §12).
        if self.swarm_updater.shadow_running() {
            self.swarm_updater
                .expect_shadow_checkpoint(epoch.0, &self.ledger);
        }
        // Everything the seal does from here runs at its epoch and time (`account_spending`).
        self.ledger
            .append_nosync(WalRecord::OpenSeal { epoch, time_unix })?;
        let allowed_accounts: BTreeSet<Address> = reserves
            .account_nonce_pins
            .iter()
            .map(|(account, _)| *account)
            .collect();
        self.ledger
            .restrict_debited_accounts(allowed_accounts.clone());
        self.reserved_seal_accounts = Some(allowed_accounts);
        self.sealed_stealth = Some(reserves.stealth.iter().copied().collect());
        let ran = self.run_listed_ops(epoch, time_unix, ops);
        self.ledger.end_spend_guard();
        self.reserved_seal_accounts = None;
        self.sealed_stealth = None;
        ran?;
        self.settle_due_contracts(time_unix)?;
        self.ledger.flush_wal()
    }

    fn run_listed_ops(&mut self, epoch: EpochId, time_unix: u64, ops: &[Hash32]) -> io::Result<()> {
        for id in ops {
            let Some(encoded) = self
                .contract_ops
                .forget(id)
                .or_else(|| self.contract_ops.body(id).map(<[u8]>::to_vec))
            else {
                // The seal is applied only once every operation it lists is held.
                return Err(io::Error::other(format!(
                    "seal of epoch {} lists a contract operation this node does not hold",
                    epoch.0
                )));
            };
            let receipt = match decode_contract_op(&encoded) {
                Some(req) => self.run_one_sealed_op(&req, time_unix)?,
                // Not an operation at all: it does nothing, on every node alike.
                None => NodeRpcResponse::Error("not a contract operation".to_owned()),
            };
            self.private_relay.cancel(id);
            self.contract_ops.record(epoch, *id, encoded, receipt);
        }
        Ok(())
    }

    /// Runs one operation of a seal atomically (`NODE-01`). Multi-record contract operations run
    /// on staged `LedgerState` via [`PersistentLedger::execute_atomic_operation`] and commit via
    /// `append_batch` only when **all** records succeed, so a mid-operation failure never leaves
    /// partial records in `credit.wal`.
    fn run_one_sealed_op(
        &mut self,
        req: &NodeRpcRequest,
        time_unix: u64,
    ) -> io::Result<NodeRpcResponse> {
        if let Some(allowed) = &self.reserved_seal_accounts {
            let explicit = explicit_operation_spenders(&self.chain, req, &self.ledger);
            if !explicit.is_subset(allowed) {
                return Ok(NodeRpcResponse::Error(
                    "this operation was not run: it spends from a Pocket its seal had not set \
                     aside for it. Send it again"
                        .to_owned(),
                ));
            }
        }

        let mut rules_now = *self.rules.rules_at(self.active_epoch);
        if rules_now.elastic_fee_rooms {
            rules_now.min_base_fee_bits = 1;
        }
        let chain = self.chain;
        let active_epoch = self.active_epoch;
        let network = self.cfg.network;
        let mut staged_fee_bits = self.unsettled_fee_bits;
        let mut staged_swap_offers = self.swap_offers.clone();
        let mut staged_stealth = self.sealed_stealth.clone();
        let mut staged_announcements = self.stealth_announcements.clone();

        let atomic_res = self.ledger.execute_atomic_operation(|ledger| {
            run_contract_request(
                &chain,
                req,
                ledger,
                &mut staged_announcements,
                None,
                &mut staged_fee_bits,
                &mut staged_swap_offers,
                active_epoch,
                &rules_now,
                network,
                staged_stealth.as_mut(),
                time_unix,
            )
        });

        match atomic_res {
            Ok((receipt, mutated, new_anns)) => {
                self.unsettled_fee_bits = staged_fee_bits;
                self.swap_offers = staged_swap_offers;
                self.sealed_stealth = staged_stealth;
                self.stealth_announcements = staged_announcements;
                if mutated
                    && let NodeRpcRequest::ClaimStealthUtxo {
                        one_time_address, ..
                    } = req
                    && !self.ledger.stealth_utxos.contains_key(one_time_address)
                {
                    self.stealth_announcements.remove(one_time_address);
                    self.stealth_extra_candidates.remove(one_time_address);
                    self.stealth_memos.remove(one_time_address);
                }
                for (addr, (eph, vt, kem_ct)) in new_anns {
                    xcr_ledger_executor::append_stealth_announcement_nosync(
                        &self.cfg.data_dir,
                        &addr,
                        &eph,
                        vt,
                        &kem_ct,
                    );
                    self.stealth_disk_dirty = true;
                    broadcast_reliable(
                        &mut self.endpoint,
                        &mut self.sessions,
                        &mut self.gossip_outbox,
                        None,
                        &P2pMessage::GossipStealthOutput {
                            one_time_address: addr,
                            ephemeral_pub: eph,
                            view_tag: vt,
                            kem_ciphertext: kem_ct,
                        },
                    );
                }
                Ok(receipt)
            }
            Err(e) if xcr_wal_store::undeclared_debit(&e).is_some() => Ok(NodeRpcResponse::Error(
                "this operation was not run: it spends from a Pocket its seal had not set \
                 aside for it. Send it again"
                    .to_owned(),
            )),
            Err(e)
                if xcr_wal_store::unknown_account(&e).is_some()
                    || xcr_wal_store::over_daily_limit(&e).is_some()
                    || xcr_wal_store::free_transfer_off_seal_day(&e).is_some() =>
            {
                Ok(NodeRpcResponse::Error(format!(
                    "this operation was not run: {e}"
                )))
            }
            Err(e) => Err(e),
        }
    }

    /// Reconciles pending `contract_ops.held` after adopting a certified snapshot: any held op
    /// that now has nothing left to mutate (because it already ran inside a skipped seal) is
    /// removed from `held` and, if it had been admitted as eligible, its current answer is
    /// recorded as its receipt so clients polling `GetContractReceipt` do not stay stuck on
    /// `ContractPending`.
    pub(super) fn reconcile_held_contract_ops_after_sync(&mut self) {
        let ids: Vec<(Hash32, bool)> = self
            .contract_ops
            .held
            .iter()
            .map(|(id, op)| (*id, op.eligible))
            .collect();
        for (id, was_eligible) in ids {
            let Some((encoded_len, req)) = self
                .contract_ops
                .body(&id)
                .and_then(|enc| decode_contract_op(enc).map(|r| (enc.len(), r)))
            else {
                self.contract_ops.forget(&id);
                continue;
            };
            match self.check_contract_op(&req, encoded_len) {
                Ok(OpCheck::WouldRun { .. }) => {
                    if let Some(op) = self.contract_ops.held.get_mut(&id) {
                        op.eligible = true;
                    }
                }
                Ok(OpCheck::Answer(resp)) => {
                    if let Some(encoded) = self.contract_ops.forget(&id) {
                        self.private_relay.cancel(&id);
                        if was_eligible {
                            self.contract_ops
                                .record(self.active_epoch, id, encoded, resp);
                        }
                    }
                }
                Err(_) => {}
            }
        }
    }

    /// Forgets operations that waited too long, and sends the others to peers again now and
    /// then: a peer that was away, or whose ledger was a step behind when it first saw one,
    /// gets another chance to hold it.
    pub(super) fn tend_contract_ops(&mut self) {
        let now = Instant::now();
        let expired: Vec<Hash32> = self
            .contract_ops
            .held
            .iter()
            .filter(|(_, op)| now.saturating_duration_since(op.since) >= HELD_OP_LIFETIME)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.contract_ops.forget(&id);
        }
        let mut resend = Vec::new();
        for op in self.contract_ops.held.values_mut() {
            if op.eligible && now.saturating_duration_since(op.last_sent) >= HELD_OP_RESEND_EVERY {
                op.last_sent = now;
                resend.push(op.encoded.clone());
            }
        }
        if resend.is_empty() {
            return;
        }
        if self.sessions.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT + 1 {
            for encoded_rpc in resend {
                broadcast_encrypted(
                    &mut self.endpoint,
                    &mut self.sessions,
                    None,
                    &P2pMessage::ContractOp { encoded_rpc },
                );
            }
        } else {
            self.sketch_tracker.mark_ops_dirty();
            let ready_peers: Vec<SocketAddr> = self
                .sessions
                .iter()
                .filter(|(_, p)| p.hello.is_some())
                .map(|(&a, _)| a)
                .collect();
            let (eager_peers, _) = self.sketch_tracker.partition_peers(&ready_peers, None);
            for encoded_rpc in resend {
                let msg = P2pMessage::ContractOp { encoded_rpc };
                for &peer_addr in &eager_peers {
                    let _ = send_encrypted(&mut self.endpoint, &mut self.sessions, peer_addr, &msg);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Hash32 {
        Hash32([n; 32])
    }

    #[test]
    fn a_seal_takes_wanted_operations_in_the_order_they_came() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        assert!(ops.admit(id(9), vec![1], true, now));
        assert!(ops.admit(id(3), vec![2], false, now));
        assert!(ops.admit(id(1), vec![3], true, now));
        assert_eq!(ops.wanted_in_order(), vec![id(9), id(1)]);
        // An operation this node did not want is still there for a seal that lists it.
        assert!(ops.missing(&[id(3), id(9)]).is_empty());
        assert_eq!(ops.missing(&[id(7)]), vec![id(7)]);
        // Wanting it later puts it in line where it first arrived.
        assert!(ops.admit(id(3), vec![2], true, now));
        assert!(!ops.admit(id(3), vec![2], true, now));
        assert_eq!(ops.wanted_in_order(), vec![id(9), id(3), id(1)]);
    }

    #[test]
    fn an_operation_that_ran_stays_available_to_peers_and_answers_its_client() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        ops.admit(id(1), vec![7, 7], true, now);
        let encoded = ops.forget(&id(1)).unwrap();
        assert_eq!(ops.held_bytes, 0);
        ops.record(
            EpochId(4),
            id(1),
            encoded,
            NodeRpcResponse::Error("ran".to_owned()),
        );
        assert!(ops.receipt(&id(1)).is_some());
        assert_eq!(ops.body(&id(1)), Some(&[7u8, 7][..]));
        assert!(ops.wanted_in_order().is_empty());
        // Bodies go once the seal is too old to be asked for; the receipt stays.
        ops.record(
            EpochId(4 + SEALED_OPS_EPOCHS + 1),
            id(2),
            vec![1],
            NodeRpcResponse::Error("ran".to_owned()),
        );
        assert_eq!(ops.body(&id(1)), None);
        assert!(ops.receipt(&id(1)).is_some());
    }

    /// Receipts are kept on disk: a node opened again on the same directory answers a client
    /// that asks for the result of an operation it ran before it stopped, and forgets one it
    /// dropped (E3).
    #[test]
    fn receipts_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("xcr_receipts_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ran = NodeRpcResponse::ContractReceipt {
            accepted: true,
            contract_id: id(1),
            amount: Amount::from_bits(5),
            new_state_root: id(9),
            message: "ran".to_owned(),
        };
        {
            let mut ops = ContractOps::open(&dir).unwrap();
            ops.record(EpochId(1), id(1), vec![1], ran.clone());
            ops.record(EpochId(1), id(2), vec![2], ran.clone());
            ops.drop_receipt(&id(2));
        }
        let ops = ContractOps::open(&dir).unwrap();
        assert_eq!(ops.receipt(&id(1)), Some(&ran));
        assert_eq!(ops.receipt(&id(2)), None);
        // A torn last record is dropped, and what came before it is kept.
        let path = dir.join(RECEIPTS_FILE);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(&[200, 0, 0, 0, 1, 2]);
        fs::write(&path, &bytes).unwrap();
        let ops = ContractOps::open(&dir).unwrap();
        assert_eq!(ops.receipt(&id(1)), Some(&ran));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_full_store_drops_unwanted_operations_first() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        ops.admit(id(1), vec![0; 8], true, now);
        ops.admit(id(2), vec![0; 8], false, now);
        for n in 0..MAX_HELD_OPS as u32 {
            let op_id = domain_hash("test.op", &[&n.to_le_bytes()]);
            ops.admit(op_id, vec![0], true, now);
        }
        assert_eq!(ops.held.len(), MAX_HELD_OPS);
        assert!(!ops.held.contains_key(&id(2)));
    }

    #[test]
    fn safety_operations_and_high_fee_density_lead_commercial_flood() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        let low_spam = NodeRpcRequest::BurnWithReceipt {
            burn_id: id(10),
            burner: Address::from_bytes([1; 32]),
            burner_pubkey: PublicKey {
                scheme: SignatureScheme::Ed25519,
                merkle_root: Hash32([1; 32]),
            },
            asset_id: None,
            amount_bits_or_units: 1,
            memo: "spam".repeat(32),
            fee: Amount::from_bits(100),
            salt: [0; 16],
            signature_bytes: vec![0; 65],
        }
        .encode();
        let high_fee = NodeRpcRequest::BurnWithReceipt {
            burn_id: id(11),
            burner: Address::from_bytes([2; 32]),
            burner_pubkey: PublicKey {
                scheme: SignatureScheme::Ed25519,
                merkle_root: Hash32([2; 32]),
            },
            asset_id: None,
            amount_bits_or_units: 1,
            memo: String::new(),
            fee: Amount::from_bits(50_000),
            salt: [1; 16],
            signature_bytes: vec![0; 65],
        }
        .encode();
        let safety_cancel = NodeRpcRequest::CancelCancellableSend {
            send_id: id(12),
            sender: Address::from_bytes([3; 32]),
            sender_pubkey: PublicKey {
                scheme: SignatureScheme::Ed25519,
                merkle_root: Hash32([3; 32]),
            },
            sig: vec![0; 65],
        }
        .encode();

        ops.admit(id(10), low_spam, true, now);
        ops.admit(id(11), high_fee, true, now);
        ops.admit(id(12), safety_cancel, true, now);
        // Zero-fee protective cancel leads first (`SAFETY_SEAL_SLOTS`), then higher fee-density op,
        // then bloated low-fee spam last!
        assert_eq!(ops.wanted_in_order(), vec![id(12), id(11), id(10)]);
    }

    #[test]
    fn claim_htlc_and_emergency_safety_lane_preempt_swap_offer_flood() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        // Queue 80 commercial swap offers first:
        for i in 0..80u8 {
            let swap_req = NodeRpcRequest::PostSwapOffer {
                offer_bytes: vec![0x42; 220],
            }
            .encode();
            ops.admit(Hash32([100 + i; 32]), swap_req, true, now);
        }
        // Now submit 2 urgent pre-expiry/emergency safety ops (`ClaimHtlc` and `VaultEmergencyCancel`):
        let claim_htlc = NodeRpcRequest::ClaimHtlc {
            escrow_id: id(1),
            preimage: [0xaa; 32],
        }
        .encode();
        let vault_cancel = NodeRpcRequest::VaultEmergencyCancel(xcr_p2p::VaultCancelWire {
            tx_id: id(2),
            owner: Address::from_bytes([9; 32]),
            withdrawal_id: 7,
            actor_pubkey: PublicKey {
                scheme: SignatureScheme::Ed25519,
                merkle_root: Hash32([9; 32]),
            },
            is_guardian_wots: false,
            salt: [0; 16],
            sig: vec![0; 65],
        })
        .encode();
        ops.admit(id(1), claim_htlc, true, now);
        ops.admit(id(2), vault_cancel, true, now);

        let ordered = ops.wanted_in_order();
        assert_eq!(ordered[0], id(1));
        assert_eq!(ordered[1], id(2));
        assert_eq!(ordered.len(), 82);

        // Zero-cost ineligible (`eligible == false`) gossip cannot evict eligible safety or commercial ops:
        for n in 0..(MAX_HELD_OPS as u32 + 64) {
            let junk_id = domain_hash("test.unwanted.gossip", &[&n.to_le_bytes()]);
            ops.admit(junk_id, vec![0x99; 256], false, now);
        }
        assert!(ops.held.contains_key(&id(1)));
        assert!(ops.held.contains_key(&id(2)));
    }

    #[test]
    fn single_hot_asset_cannot_starve_unrelated_contracts_and_spills_into_spare_slots() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        let hot_asset = Hash32([0xAA; 32]);

        // Submit 90 high-fee swaps on one hot asset (`50,000 bits` each):
        let mut hot_ids = Vec::with_capacity(90);
        for i in 0..90u8 {
            let op_id = domain_hash("test.hot_asset.swap", &[&[i]]);
            let swap = NodeRpcRequest::BestPriceSwap {
                tx_id: op_id,
                trader: Address::from_bytes([0x10; 32]),
                trader_pubkey: PublicKey {
                    scheme: SignatureScheme::Ed25519,
                    merkle_root: Hash32([0x10; 32]),
                },
                asset_id: hot_asset,
                is_buy_asset: true,
                amount_in_bits_or_units: 1_000,
                min_out_units_or_bits: 1,
                fee: Amount::from_bits(50_000),
                salt: [i; 16],
                signature_bytes: vec![0; 65],
            }
            .encode();
            assert!(ops.admit(op_id, swap, true, now));
            hot_ids.push(op_id);
        }

        // Submit 12 modest-fee unrelated commercial operations (`500 bits` each):
        let mut unrelated_ids = Vec::with_capacity(12);
        for i in 0..12u8 {
            let op_id = domain_hash("test.unrelated.burn", &[&[i]]);
            let req = NodeRpcRequest::BurnWithReceipt {
                burn_id: op_id,
                burner: Address::from_bytes([0x20; 32]),
                burner_pubkey: PublicKey {
                    scheme: SignatureScheme::Ed25519,
                    merkle_root: Hash32([0x20; 32]),
                },
                asset_id: None,
                amount_bits_or_units: 10,
                memo: String::new(),
                fee: Amount::from_bits(500),
                salt: [i; 16],
                signature_bytes: vec![0; 65],
            }
            .encode();
            assert!(ops.admit(op_id, req, true, now));
            unrelated_ids.push(op_id);
        }

        let ordered = ops.eligible_in_order_for_epoch(&Hash32([0x77; 32]));
        assert_eq!(ordered.len(), 102);

        // Hot asset claims at most `MAX_SINGLE_POOL_SEAL_SLOTS` (`32`) primary slots ahead of
        // waiting unrelated operations:
        for slot in &ordered[..MAX_SINGLE_POOL_SEAL_SLOTS] {
            assert!(hot_ids.contains(slot));
        }
        // All 12 unrelated operations execute next (indices `32..44`), never starved behind the
        // remaining 58 hot-asset swaps:
        assert_eq!(
            &ordered[MAX_SINGLE_POOL_SEAL_SLOTS..MAX_SINGLE_POOL_SEAL_SLOTS + 12],
            unrelated_ids.as_slice()
        );
        // Work-conserving spillover: the 58 deferred hot-asset swaps fill spare seal slots `44..102`:
        assert_eq!(ordered[MAX_SINGLE_POOL_SEAL_SLOTS + 12..].len(), 58);
        for slot in &ordered[MAX_SINGLE_POOL_SEAL_SLOTS + 12..] {
            assert!(hot_ids.contains(slot));
        }
    }

    #[test]
    fn same_pool_trades_order_by_epoch_seed_instead_of_fee_bracketing() {
        let mut ops = ContractOps::default();
        let now = Instant::now();
        let target_asset = Hash32([0xCC; 32]);
        let pk = PublicKey {
            scheme: SignatureScheme::Ed25519,
            merkle_root: Hash32([0x31; 32]),
        };

        // Pool liquidity setup (`is_market_trade == false`) at highest fee (`200,000 bits`):
        let lp_id = id(0x41);
        let lp_req = NodeRpcRequest::PoolLiquidity {
            is_remove: false,
            tx_id: lp_id,
            provider: Address::from_bytes([0x31; 32]),
            provider_pubkey: pk,
            asset_id: target_asset,
            xcr_amount: Amount::from_bits(100_000),
            asset_units_or_lp_shares: 10_000,
            fee: Amount::from_bits(200_000),
            salt: [1; 16],
            signature_bytes: vec![0; 65],
        }
        .encode();

        // Three trades on `target_asset` attempting to bracket `user_trade_id` by fee density:
        let high_fee_trade_id = id(0x42);
        let user_trade_id = id(0x43);
        let low_fee_trade_id = id(0x44);
        for (op_id, fee_bits, salt_byte) in [
            (high_fee_trade_id, 100_000u64, 2u8),
            (user_trade_id, 1_000u64, 3u8),
            (low_fee_trade_id, 100u64, 4u8),
        ] {
            let trade = NodeRpcRequest::BestPriceSwap {
                tx_id: op_id,
                trader: Address::from_bytes([0x32; 32]),
                trader_pubkey: pk,
                asset_id: target_asset,
                is_buy_asset: true,
                amount_in_bits_or_units: 500,
                min_out_units_or_bits: 1,
                fee: Amount::from_bits(fee_bits),
                salt: [salt_byte; 16],
                signature_bytes: vec![0; 65],
            }
            .encode();
            assert!(ops.admit(op_id, trade, true, now));
        }

        // Unrelated operation (`500 bits`) sitting between `user_trade_id` and `low_fee_trade_id`:
        let unrelated_id = id(0x45);
        let unrelated = NodeRpcRequest::BurnWithReceipt {
            burn_id: unrelated_id,
            burner: Address::from_bytes([0x33; 32]),
            burner_pubkey: pk,
            asset_id: None,
            amount_bits_or_units: 10,
            memo: String::new(),
            fee: Amount::from_bits(500),
            salt: [5; 16],
            signature_bytes: vec![0; 65],
        }
        .encode();
        assert!(ops.admit(lp_id, lp_req, true, now));
        assert!(ops.admit(unrelated_id, unrelated, true, now));

        // Zero seed (`wanted_in_order`) preserves raw fee-density order:
        assert_eq!(
            ops.wanted_in_order(),
            vec![
                lp_id,
                high_fee_trade_id,
                user_trade_id,
                unrelated_id,
                low_fee_trade_id,
            ]
        );

        // Find a deterministic non-zero `epoch_seed` where the hash order differs from fee order:
        let mut saw_non_fee_order = false;
        for seed_byte in 1..=64u8 {
            let epoch_seed = Hash32([seed_byte; 32]);
            let ordered = ops.eligible_in_order_for_epoch(&epoch_seed);
            // Non-trade `PoolLiquidity` and `unrelated_id` stay fixed at slots `0` and `3`:
            assert_eq!(ordered[0], lp_id);
            assert_eq!(ordered[3], unrelated_id);

            let mut expected_trades = vec![high_fee_trade_id, user_trade_id, low_fee_trade_id];
            expected_trades.sort_by_key(|tid| {
                (
                    domain_hash(
                        "XCR.DEX.EPOCH_ORDER.V1",
                        &[epoch_seed.as_bytes(), tid.as_bytes()],
                    ),
                    *tid,
                )
            });
            assert_eq!(vec![ordered[1], ordered[2], ordered[4]], expected_trades);
            if expected_trades != vec![high_fee_trade_id, user_trade_id, low_fee_trade_id] {
                saw_non_fee_order = true;
            }
        }
        assert!(
            saw_non_fee_order,
            "epoch-seeded intra-pool hash ordering must defeat fee-density bracketing"
        );
    }

    #[test]
    fn recurring_mandates_route_track_seal_spenders_and_prioritize_undo_cancel_safety_lane() {
        let dir =
            std::env::temp_dir().join(format!("xcr_node_mandate_ifr18_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut ledger = PersistentLedger::open(dir.join("mandate.wal")).unwrap();
        let chain = NetworkProfile::LocalDevnet.chain_domain();

        let payer_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x51; 32]);
        let payee_kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x52; 32]);
        let payer = payer_kp.address();
        let payee = payee_kp.address();

        for kp in [&payer_kp, &payee_kp] {
            ledger
                .append(WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(
                        Amount::from_credits(50).unwrap(),
                        Amount::from_credits(50).unwrap(),
                    ),
                })
                .unwrap();
        }

        let mandate_id = id(0x71);
        ledger
            .append(WalRecord::UpsertRecurringMandate {
                tx_id: mandate_id,
                mandate: xcr_wal_store::StoredRecurringMandate {
                    mandate_id,
                    payer,
                    payer_pubkey: payer_kp.public_key(),
                    payee,
                    max_amount_per_period: Amount::from_credits(5).unwrap(),
                    period_secs: 30 * 86_400,
                    created_unix: 1_700_000_000,
                    expires_unix: 1_730_000_000,
                    undo_window_secs: 86_400,
                    deposit_bond: Amount::from_bits(100_000),
                    last_pulled_period: None,
                    escrowed_pull: None,
                    closed: false,
                },
                account_updates: Vec::new(),
                fee_burned: Amount::ZERO,
            })
            .unwrap();

        let create_req = NodeRpcRequest::CreateRecurringMandate {
            mandate_id,
            payer,
            payer_pubkey: payer_kp.public_key(),
            payee,
            max_amount_per_period: Amount::from_credits(5).unwrap(),
            period_secs: 30 * 86_400,
            expires_unix: 1_730_000_000,
            undo_window_secs: 86_400,
            fee: Amount::from_bits(350),
            salt: [1; 16],
            signature_bytes: vec![0; 65],
        };
        let pull_req = NodeRpcRequest::PullRecurringMandate {
            pull_id: id(0x72),
            mandate_id,
            payee,
            payee_pubkey: payee_kp.public_key(),
            amount: Amount::from_credits(3).unwrap(),
            fee: Amount::from_bits(450),
            salt: [2; 16],
            signature_bytes: vec![0; 65],
        };
        let undo_req = NodeRpcRequest::UndoOrCancelRecurringMandate {
            tx_id: id(0x73),
            mandate_id,
            is_cancel: false,
            payer,
            payer_pubkey: payer_kp.public_key(),
            fee: Amount::from_bits(100),
            salt: [3; 16],
            signature_bytes: vec![0; 65],
        };
        let query_req = NodeRpcRequest::GetRecurringMandates { address: payer };

        assert!(is_contract_request(&create_req) && is_contract_operation(&create_req));
        assert!(is_contract_request(&pull_req) && is_contract_operation(&pull_req));
        assert!(is_contract_request(&undo_req) && is_contract_operation(&undo_req));
        assert!(is_contract_request(&query_req) && is_contract_query(&query_req));
        assert!(!is_contract_operation(&query_req));

        assert!(!is_safety_contract_op(&create_req));
        assert!(!is_safety_contract_op(&pull_req));
        assert!(is_safety_contract_op(&undo_req));

        assert_eq!(contract_op_fee_bits(&create_req), 350);
        assert_eq!(contract_op_fee_bits(&pull_req), 450);
        assert_eq!(contract_op_fee_bits(&undo_req), 100);

        assert_eq!(
            explicit_operation_spenders(&chain, &create_req, &ledger),
            BTreeSet::from([payer])
        );
        assert_eq!(
            explicit_operation_spenders(&chain, &pull_req, &ledger),
            BTreeSet::from([payer, payee])
        );
        assert_eq!(
            explicit_operation_spenders(&chain, &undo_req, &ledger),
            BTreeSet::from([payer, payee])
        );

        // Safety lane priority: low-fee `UndoOrCancelRecurringMandate` leads high-fee commercial ops!
        let mut ops = ContractOps::default();
        let now = Instant::now();
        let high_commercial = NodeRpcRequest::CreateRecurringMandate {
            mandate_id,
            payer,
            payer_pubkey: payer_kp.public_key(),
            payee,
            max_amount_per_period: Amount::from_credits(5).unwrap(),
            period_secs: 30 * 86_400,
            expires_unix: 1_730_000_000,
            undo_window_secs: 86_400,
            fee: Amount::from_bits(99_000),
            salt: [1; 16],
            signature_bytes: vec![0; 65],
        }
        .encode();
        ops.admit(id(0x81), high_commercial, true, now);
        ops.admit(id(0x82), undo_req.encode(), true, now);
        assert_eq!(ops.eligible_ids(), vec![id(0x82), id(0x81)]);

        let _ = fs::remove_dir_all(&dir);
    }
}
