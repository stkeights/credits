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

//! Contract operations: held until a seal lists them, then run in the seal's order
//! (`docs/CONSENSUS_PONC.md` §4.2).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[CONSENSUS-FROZEN]`: Pure safety-lane classification, epoch-seeded op ordering (`SR-05`/
//!   `SR-17`/`SR-18`), explicit spender extraction, and canonical `SealReserves` verification
//!   delegate to `xcr_state_transition::epoch_ordering`; this module retains local held-op mempool,
//!   P2P gossip/reconciliation, and WAL execution orchestration.
//! - `[CUSTODY-STORAGE-FROZEN]`: Pure `contract_receipts.bin` (`XCRRCP01`) body encoding delegates
//!   to `xcr_state::disk_formats`.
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
pub(super) use xcr_state::disk_formats::RECEIPTS_FILE;
use xcr_state::disk_formats::{
    RECEIPT_KEEP, RECEIPTS_DOMAIN, RECEIPTS_MAGIC, encode_receipt_drop_body,
    encode_receipt_keep_body,
};
pub(super) use xcr_state_transition::epoch_ordering::is_safety_contract_op;
use xcr_state_transition::epoch_ordering::{
    EligibleOpMeta, SealOpReserveCaps, SealOpSpenderCheck, SelectedSealOps,
    classify_encoded_contract_op, select_runnable_seal_ops_with_ctx,
    verify_canonical_seal_reserves_with_ctx,
};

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
/// Epochs for which the operations a seal ran are kept for peers that missed the seal.
const SEALED_OPS_EPOCHS: u64 = 8;
/// The least time between two requests for operations this node lacks.
const OP_REQUEST_EVERY: Duration = Duration::from_millis(200);
/// Epoch-scoped write-through side-log storing certified BFT DAG op bodies across mid-epoch
/// restarts, deleted/truncated automatically on epoch seal or state sync.
const CERTIFIED_DAG_OPS_FILE: &str = "bft_dag_ops.bin";
const CERTIFIED_DAG_OPS_MAGIC: [u8; 8] = *b"DAGOPS01";
const CERTIFIED_DAG_OPS_DOMAIN: &str = "NODE.BFT_DAG.CERT_OPS.V1";

struct HeldOp {
    encoded: Vec<u8>,
    /// True when `encoded` is a canonical [`xcr_contracts::consensus_tx::ConsensusTx`] envelope
    /// (gossiped via `P2pMessage::ConsensusTxOp` and executed via
    /// `xcr_ledger_executor::consensus_dispatch::execute_consensus_tx_on_shard` with full
    /// `builder_tip`, `access_list`, and `paymaster_voucher` semantics).
    is_consensus_tx: bool,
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
    /// Epoch-scoped write-through side-log for certified BFT DAG op bodies so mid-epoch validator
    /// restarts preserve bodies alongside `dag_votes.bin`.
    dag_op_log_path: Option<PathBuf>,
    dag_op_log: Option<side_log::SideLog>,
    dag_op_log_epoch: EpochId,
    persisted_dag_ops: BTreeSet<Hash32>,
    /// The operations recent seals ran, for peers catching up (`(epoch, id, encoded, is_consensus_tx)`).
    sealed: VecDeque<(EpochId, Hash32, Vec<u8>, bool)>,
    last_request: Option<Instant>,
}

impl ContractOps {
    /// Whether `id` is already held and eligible for sealing in this node's mempool.
    pub(super) fn is_held_eligible(&self, id: &Hash32) -> bool {
        self.held.get(id).is_some_and(|op| op.eligible)
    }

    /// The operations of a node whose data directory is `data_dir`, with the receipts it kept
    /// before it last stopped: a client that sent an operation before a restart still gets
    /// its result.
    #[cfg(test)]
    pub(crate) fn open(data_dir: &Path) -> io::Result<Self> {
        Self::open_for_epoch(data_dir, EpochId(0))
    }

    /// Opens `contract_receipts.bin` AND reloads any epoch-scoped certified BFT DAG op bodies
    /// persisted in `bft_dag_ops.bin` for `active_epoch` (truncating/deleting stale epochs).
    pub(crate) fn open_for_epoch(data_dir: &Path, active_epoch: EpochId) -> io::Result<Self> {
        let (log, bodies) = side_log::SideLog::open(
            data_dir.join(RECEIPTS_FILE),
            RECEIPTS_MAGIC,
            RECEIPTS_DOMAIN,
        )?;
        let mut ops = Self {
            dag_op_log_epoch: active_epoch,
            ..Self::default()
        };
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

        let dag_path = data_dir.join(CERTIFIED_DAG_OPS_FILE);
        let (mut dag_log, dag_bodies) = side_log::SideLog::open(
            dag_path.clone(),
            CERTIFIED_DAG_OPS_MAGIC,
            CERTIFIED_DAG_OPS_DOMAIN,
        )?;
        let now = Instant::now();
        let mut saw_stale = false;
        let mut live_records: Vec<Vec<u8>> = Vec::new();
        for rec in dag_bodies {
            // Layout: [epoch_u64_le (8B) | id (32B) | is_ctx (1B) | encoded...]
            if rec.len() <= 41 {
                saw_stale = true;
                continue;
            }
            let Some(ep_bytes) = rec.get(0..8).and_then(|b| <[u8; 8]>::try_from(b).ok()) else {
                saw_stale = true;
                continue;
            };
            let rec_epoch = EpochId(u64::from_le_bytes(ep_bytes));
            if rec_epoch != active_epoch {
                saw_stale = true;
                continue;
            }
            let Some(id_bytes) = rec.get(8..40).and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
                saw_stale = true;
                continue;
            };
            let id = Hash32::from_bytes(id_bytes);
            let is_ctx = rec[40] != 0;
            let encoded = rec[41..].to_vec();
            if Self::decode_held_request(&encoded, is_ctx).is_none() {
                saw_stale = true;
                continue;
            }
            if is_ctx {
                if let Some(ctx) = xcr_contracts::consensus_tx::ConsensusTx::decode(&encoded) {
                    ops.admit_consensus_tx(id, encoded, &ctx.payload, true, now);
                } else {
                    saw_stale = true;
                    continue;
                }
            } else {
                ops.admit(id, encoded, true, now);
            }
            if ops.persisted_dag_ops.insert(id) {
                live_records.push(rec);
            }
        }
        if saw_stale {
            if live_records.is_empty() {
                let _ = fs::remove_file(&dag_path);
                dag_log.records = 0;
            } else {
                dag_log.rewrite(live_records.iter().map(Vec::as_slice));
            }
        }
        ops.dag_op_log_path = Some(dag_path);
        ops.dag_op_log = Some(dag_log);
        Ok(ops)
    }

    /// Write-through persists a certified BFT DAG op body held in memory into the epoch-scoped
    /// side-log `bft_dag_ops.bin` so a mid-epoch validator restart reloads it immediately.
    pub(super) fn persist_certified_dag_op(&mut self, epoch: EpochId, id: Hash32) {
        if self.dag_op_log_epoch != epoch {
            self.clear_certified_dag_op_log(epoch);
        }
        if self.persisted_dag_ops.contains(&id) {
            return;
        }
        let Some((encoded, is_ctx)) = self.body_with_kind(&id) else {
            return;
        };
        let mut rec = Vec::with_capacity(41 + encoded.len());
        rec.extend_from_slice(&epoch.0.to_le_bytes());
        rec.extend_from_slice(id.as_bytes());
        rec.push(u8::from(is_ctx));
        rec.extend_from_slice(encoded);
        if let Some(log) = &mut self.dag_op_log {
            log.append(&rec);
            self.persisted_dag_ops.insert(id);
        }
    }

    /// Truncates/deletes `bft_dag_ops.bin` when advancing to `new_epoch` after seal or sync.
    pub(super) fn clear_certified_dag_op_log(&mut self, new_epoch: EpochId) {
        self.dag_op_log_epoch = new_epoch;
        self.persisted_dag_ops.clear();
        if let Some(path) = &self.dag_op_log_path {
            let _ = fs::remove_file(path);
        }
        if let Some(log) = &mut self.dag_op_log {
            log.records = 0;
        }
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
            log.append(&encode_receipt_drop_body(id));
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

    pub(super) fn contains_held(&self, id: &Hash32) -> bool {
        self.held.contains_key(id)
    }

    pub(crate) fn body(&self, id: &Hash32) -> Option<&[u8]> {
        self.body_with_kind(id).map(|(encoded, _)| encoded)
    }

    pub(crate) fn body_with_kind(&self, id: &Hash32) -> Option<(&[u8], bool)> {
        self.held
            .get(id)
            .map(|op| (op.encoded.as_slice(), op.is_consensus_tx))
            .or_else(|| {
                self.sealed
                    .iter()
                    .find(|(_, sealed, _, _)| sealed == id)
                    .map(|(_, _, encoded, is_ctx)| (encoded.as_slice(), *is_ctx))
            })
    }

    /// Decodes a held/sealed operation into its executable [`NodeRpcRequest`], wrapping full
    /// `ConsensusTx` envelopes (including `OP_ATOMIC_BUNDLE` and `OP_VERIFY_EXTENSION_BATCH`,
    /// `Item 13`) into [`NodeRpcRequest::SubmitConsensusTx`] so `builder_tip`, `access_list`, and
    /// `paymaster_voucher` are preserved end-to-end.
    pub(super) fn decode_held_request(
        encoded: &[u8],
        is_consensus_tx: bool,
    ) -> Option<NodeRpcRequest> {
        if is_consensus_tx {
            let ctx = xcr_contracts::consensus_tx::ConsensusTx::decode(encoded)?;
            validate_consensus_tx_payload(&ctx)?;
            Some(NodeRpcRequest::SubmitConsensusTx {
                tx_bytes: encoded.to_vec(),
            })
        } else {
            decode_contract_op_with_stage2(encoded)
        }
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
        self.admit_with_kind(id, encoded, false, None, eligible, now)
    }

    #[cfg(test)]
    pub(super) fn admit_for_test(&mut self, id: Hash32, encoded: Vec<u8>, eligible: bool) -> bool {
        self.admit(id, encoded, eligible, Instant::now())
    }

    /// Takes in a full [`xcr_contracts::consensus_tx::ConsensusTx`] envelope, classifying its
    /// priority from `inner_payload` (and any `builder_tip`) while retaining the full outer
    /// envelope bytes untouched.
    pub(super) fn admit_consensus_tx(
        &mut self,
        id: Hash32,
        encoded_tx: Vec<u8>,
        inner_payload: &[u8],
        eligible: bool,
        now: Instant,
    ) -> bool {
        self.admit_with_kind(id, encoded_tx, true, Some(inner_payload), eligible, now)
    }

    fn admit_with_kind(
        &mut self,
        id: Hash32,
        encoded: Vec<u8>,
        is_consensus_tx: bool,
        classify_payload: Option<&[u8]>,
        eligible: bool,
        now: Instant,
    ) -> bool {
        if let Some(op) = self.held.get_mut(&id) {
            let newly_eligible = eligible && !op.eligible;
            op.eligible |= eligible;
            return newly_eligible;
        }
        let classified = classify_encoded_contract_op(classify_payload.unwrap_or(&encoded));
        let is_safety = classified.is_safety;
        let fee_density_key = classified.fee_density_key;
        let market_asset = classified.market_asset;
        let is_market_trade = classified.is_market_trade;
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
                is_consensus_tx,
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
        self.forget_with_kind(id).map(|(encoded, _)| encoded)
    }

    pub(super) fn forget_with_kind(&mut self, id: &Hash32) -> Option<(Vec<u8>, bool)> {
        let op = self.held.remove(id)?;
        self.held_bytes -= op.encoded.len();
        Some((op.encoded, op.is_consensus_tx))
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
        for (_, id, _, _) in &self.sealed {
            if !self.held.contains_key(id) {
                ids.push(*id);
            }
        }
        ids
    }

    /// Eligible operations ordered for a seal under `epoch_seed` (`SR-05`, `SR-17`, `SR-18`),
    /// delegating pure ordering rules to [`xcr_state_transition::epoch_ordering::eligible_in_order_for_epoch`].
    pub(crate) fn eligible_in_order_for_epoch(&self, epoch_seed: &Hash32) -> Vec<Hash32> {
        let eligible: Vec<EligibleOpMeta> = self
            .held
            .iter()
            .filter(|(_, op)| op.eligible)
            .map(|(&id, op)| EligibleOpMeta {
                id,
                arrival: op.arrival,
                is_safety: op.is_safety,
                fee_density_key: op.fee_density_key,
                market_asset: op.market_asset,
                is_market_trade: op.is_market_trade,
            })
            .collect();
        xcr_state_transition::epoch_ordering::eligible_in_order_for_epoch(&eligible, epoch_seed)
    }

    #[cfg(test)]
    fn record(&mut self, epoch: EpochId, id: Hash32, encoded: Vec<u8>, receipt: NodeRpcResponse) {
        self.record_with_kind(epoch, id, encoded, false, receipt);
    }

    pub(super) fn record_with_kind(
        &mut self,
        epoch: EpochId,
        id: Hash32,
        encoded: Vec<u8>,
        is_consensus_tx: bool,
        receipt: NodeRpcResponse,
    ) {
        if let Some(log) = &mut self.receipt_log {
            log.append(&receipt_record(&id, &receipt));
        }
        self.keep_receipt(id, receipt);
        self.compact_receipts();
        self.sealed.push_back((epoch, id, encoded, is_consensus_tx));
        while self
            .sealed
            .front()
            .is_some_and(|(sealed, _, _, _)| sealed.0.saturating_add(SEALED_OPS_EPOCHS) < epoch.0)
        {
            self.sealed.pop_front();
        }
    }

    pub(crate) fn receipt(&self, id: &Hash32) -> Option<&NodeRpcResponse> {
        self.receipts.get(id)
    }
}

fn receipt_record(id: &Hash32, receipt: &NodeRpcResponse) -> Vec<u8> {
    encode_receipt_keep_body(id, &client_rpc::encode_rpc_response_safe(receipt))
}

/// Validates a [`xcr_contracts::consensus_tx::ConsensusTx`] inner payload without dropping
/// specialized Stage-2 opcodes (`OP_ATOMIC_BUNDLE`, `OP_VERIFY_EXTENSION_BATCH`) whose payloads
/// are canonical structs rather than `NodeRpcRequest` frames (`Item 13`).
///
/// Returns `Some(Some(req))` for RPC-backed contract opcodes, `Some(None)` for valid non-RPC
/// Stage-2 opcodes (`OP_ATOMIC_BUNDLE` / `OP_VERIFY_EXTENSION_BATCH`), and `None` when malformed
/// or non-mutating.
pub(super) fn validate_consensus_tx_payload(
    ctx: &xcr_contracts::consensus_tx::ConsensusTx,
) -> Option<Option<NodeRpcRequest>> {
    if ctx.opcode == xcr_contracts::bundles::OP_ATOMIC_BUNDLE {
        return xcr_state_transition::bundles::decode_atomic_bundle_payload(&ctx.payload)
            .map(|_| None);
    }
    if ctx.opcode == xcr_contracts::consensus_tx::opcodes::OP_VERIFY_EXTENSION_BATCH {
        return xcr_state_transition::extension_rollup::decode_extension_batch_payload(
            &ctx.payload,
        )
        .map(|_| None);
    }
    let inner = NodeRpcRequest::decode(&ctx.payload)?;
    if !is_contract_operation(&inner) {
        return None;
    }
    Some(Some(inner))
}

/// What an operation would do as the ledger stands.
#[allow(clippy::large_enum_variant)]
pub(super) enum OpCheck {
    /// Nothing: this is the answer its client gets.
    Answer(NodeRpcResponse),
    /// It would change the ledger, and the first thing it writes takes money from these
    /// Accounts.
    WouldRun { spenders: BTreeSet<Address> },
}

/// Explicit Pocket actors whose spendable state or upfront XCR fee/budget is touched by `req`
/// even if a composite operation (`ExecuteBundle`, `BestPriceSwap`, `PoolLiquidity`, `CancelOrder`,
/// `SubmitConsensusTx`, or any Stage-2 mutating RPC) credits `>=` XCR back within the same record
/// (`NODE-01`, `S1-06`, `S7`), delegating 100% to `xcr_state_transition::epoch_ordering`.
pub(super) fn explicit_operation_spenders(
    chain: &ChainDomain,
    req: &NodeRpcRequest,
    ledger: &PersistentLedger,
) -> BTreeSet<Address> {
    xcr_state_transition::epoch_ordering::explicit_operation_spenders(chain, req, ledger)
}

impl NodeState {
    /// The time a contract operation would run at if the next seal were made now.
    fn next_seal_time_estimate(&self) -> u64 {
        self.next_proposed_seal_time()
    }

    /// What `req` would do as the ledger stands, without doing it.
    pub(super) fn check_contract_op(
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
        _encoded_len: usize,
        now_unix: u64,
    ) -> io::Result<OpCheck> {
        let mut rules_now = xcr_state_transition::sealed_execution_rules(
            self.config.rules.rules_at(self.consensus.active_epoch),
        );
        if !is_safety_contract_op(req) {
            rules_now.min_base_fee_bits = self.contract_min_fee_bits();
        }
        let active_epoch = self.consensus.active_epoch;
        let explicit =
            explicit_operation_spenders(&self.config.chain, req, &self.durability.ledger);
        // [RC-CORE-2-08]: Promote explicit cold-evicted spenders BEFORE `dry_run_operation` opens
        // its rollback stage so both dry-run and post-dry-run reserve checks see hot accounts.
        if self.durability.ledger.has_cold_evicted_accounts() && !explicit.is_empty() {
            let addrs: Vec<Address> = explicit.iter().copied().collect();
            let _ = self
                .durability
                .ledger
                .promote_cold_accounts_if_needed(&addrs)?;
        }
        // Whatever the operation touches besides the ledger is given a copy.
        let mut fee_bits = self.settlement.unsettled_fee_bits;
        let mut staged_crp = self.settlement.commit_reveal_pool.clone();
        let mut announcements = BTreeMap::new();
        let executor = &self.settlement.executor;
        self.durability.ledger.track_debited_accounts();
        // Evaluate ALL emitted records sequentially on staged state (`NODE-01`):
        let (outcome, emitted_records) =
            self.durability
                .ledger
                .with_seal_clock(active_epoch, now_unix, |ledger| {
                    ledger.try_dry_run_operation(|ledger| {
                        run_contract_request(
                            executor,
                            Some(&mut staged_crp),
                            req,
                            ledger,
                            &mut announcements,
                            None,
                            &mut fee_bits,
                            active_epoch,
                            &rules_now,
                            None,
                            now_unix,
                        )
                    })
                })?;
        let mut spenders = self.durability.ledger.end_spend_guard();
        spenders.extend(explicit);
        // [RC-CORE-2-08]: `dry_run_operation` rolls back any cold promotion performed inside its
        // stage; promote all discovered `spenders` now so `select_runnable_seal_ops_with_ctx` and
        // `contract_ops.rs:647` see hot accounts via `ledger.accounts.get(addr)`.
        if self.durability.ledger.has_cold_evicted_accounts() && !spenders.is_empty() {
            let addrs: Vec<Address> = spenders.iter().copied().collect();
            let _ = self
                .durability
                .ledger
                .promote_cold_accounts_if_needed(&addrs)?;
        }
        match outcome {
            Err(e) if xcr_wal_store::is_preflight_stop(&e) => Ok(OpCheck::WouldRun { spenders }),
            Err(e)
                if xcr_wal_store::over_daily_limit(&e).is_some()
                    || xcr_wal_store::free_transfer_off_seal_day(&e).is_some()
                    || xcr_wal_store::unknown_account(&e).is_some() =>
            {
                Ok(OpCheck::Answer(NodeRpcResponse::error_clamped(&format!(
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

    /// Canonical seal-op selector shared identically by BOTH proposal construction
    /// (`choose_seal_ops_at`) and BFT DAG certified-op verification (`runnable_certified_ops_for_seal`,
    /// `judge_seal_dag_order`) via `xcr_state_transition::epoch_ordering::select_runnable_seal_ops_with_ctx`
    /// (`C-05`).
    pub(super) fn select_runnable_seal_ops_canonical(
        &mut self,
        candidates: &[Hash32],
        seal_time_unix: u64,
        adopt_blocked: bool,
    ) -> SelectedSealOps {
        let chain = self.config.chain;
        let mut to_adopt_acct: Vec<(Address, u64)> = Vec::new();
        let mut to_adopt_stealth: Vec<Address> = Vec::new();
        let mut ineligible: Vec<Hash32> = Vec::new();
        let selected = select_runnable_seal_ops_with_ctx(
            self,
            &chain,
            candidates,
            SealOpReserveCaps::CANONICAL,
            |node| &node.durability.ledger,
            |node, id| {
                node.settlement
                    .contract_ops
                    .body_with_kind(id)
                    .and_then(|(enc, is_ctx)| {
                        ContractOps::decode_held_request(enc, is_ctx).map(|r| (enc.len(), r))
                    })
            },
            |node, req, encoded_len| match node.check_contract_op_at(
                req,
                encoded_len,
                seal_time_unix,
            ) {
                Ok(OpCheck::WouldRun { spenders }) => SealOpSpenderCheck::WouldRun(spenders),
                Ok(OpCheck::Answer(_)) => SealOpSpenderCheck::Answer,
                Err(_) => SealOpSpenderCheck::Error,
            },
            |node, addr| {
                let Some(payments_made) = node
                    .durability
                    .ledger
                    .accounts
                    .get(addr)
                    .map(|p| p.state.nonce)
                else {
                    return true;
                };
                if let Some((number, _)) = node.unapplied_payment_vote(*addr, payments_made) {
                    if adopt_blocked {
                        to_adopt_acct.push((*addr, number));
                    }
                    true
                } else {
                    false
                }
            },
            |node, stealth_addr| {
                if node.unapplied_stealth_payment_vote(*stealth_addr).is_some() {
                    if adopt_blocked {
                        to_adopt_stealth.push(*stealth_addr);
                    }
                    true
                } else {
                    false
                }
            },
        );
        if adopt_blocked {
            for (addr, num) in to_adopt_acct {
                self.adopt_unfinished_payment(addr, num);
            }
            for stealth_addr in to_adopt_stealth {
                self.adopt_unfinished_payment(stealth_addr, 0);
            }
            for &id in candidates {
                if !selected.ops.contains(&id)
                    && self.settlement.contract_ops.body_with_kind(&id).is_none_or(
                        |(enc, is_ctx)| ContractOps::decode_held_request(enc, is_ctx).is_none(),
                    )
                {
                    ineligible.push(id);
                }
            }
            for id in ineligible {
                self.settlement.contract_ops.forget(&id);
            }
        }
        selected
    }

    /// Chooses eligible operations and their exact canonical `SealReserves` at `seal_time_unix`
    /// (`NODE-01`, `NODE-02`, `C-05`) through `xcr_state_transition::epoch_ordering::select_runnable_seal_ops_with_ctx`.
    ///
    /// When `certified_bft_dag_ordering` is active (`CLAIM-CONS-01`), quorum-certified BFT DAG
    /// wave operations are placed FIRST in exact `(wave asc, position asc)` DAG-certified order
    /// (without SR-18 re-shuffling), followed by any remaining unbatched eligible operations.
    pub(super) fn choose_seal_ops_at(
        &mut self,
        seal_time_unix: u64,
    ) -> (Vec<Hash32>, xcr_p2p::SealReserves) {
        let epoch_seed = self.consensus.active_epoch_seed;
        let mut candidate_order = Vec::new();
        let mut seen_candidates = BTreeSet::new();
        if self.bft_dag_active() {
            for id in
                bft_dag_ordering::flatten_certified_ops(&self.consensus.bft_dag.certified_waves)
            {
                if seen_candidates.insert(id) {
                    candidate_order.push(id);
                }
            }
        }
        for id in self
            .settlement
            .contract_ops
            .eligible_in_order_for_epoch(&epoch_seed)
        {
            if seen_candidates.insert(id) {
                candidate_order.push(id);
            }
        }
        let selected =
            self.select_runnable_seal_ops_canonical(&candidate_order, seal_time_unix, true);
        let mut estate_adoptions: Vec<(Address, u64)> = Vec::new();
        let active_epoch = self.consensus.active_epoch;
        // [RC-CORE-2-08]: Promote cold-evicted legacy/estate owners BEFORE `into_seal_reserves`
        // inspects `ledger.accounts.get(owner)`.
        if self.durability.ledger.has_cold_evicted_accounts() {
            let estate_owners: Vec<Address> = self
                .durability
                .ledger
                .legacy_states
                .keys()
                .chain(self.durability.ledger.estate_escrows.keys())
                .copied()
                .collect();
            if !estate_owners.is_empty() {
                let _ = self
                    .durability
                    .ledger
                    .promote_cold_accounts_if_needed(&estate_owners);
            }
        }
        let (ops, reserves) = selected.into_seal_reserves(
            &self.durability.ledger,
            active_epoch,
            SealOpReserveCaps::CANONICAL,
            |owner| {
                let Some(payments_made) = self
                    .durability
                    .ledger
                    .accounts
                    .get(owner)
                    .map(|p| p.state.nonce)
                else {
                    return true;
                };
                if let Some((number, _)) = self.unapplied_payment_vote(*owner, payments_made) {
                    estate_adoptions.push((*owner, number));
                    true
                } else {
                    false
                }
            },
        );
        for (owner, number) in estate_adoptions {
            self.adopt_unfinished_payment(owner, number);
        }
        (ops, reserves)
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
        let chain = self.config.chain;
        let active_epoch = self.consensus.active_epoch;
        // [RC-CORE-2-08]: Promote cold-evicted reserved accounts and estate/legacy owners BEFORE
        // `verify_canonical_seal_reserves_with_ctx` inspects `ledger.accounts`.
        if self.durability.ledger.has_cold_evicted_accounts() {
            let mut to_promote: Vec<Address> = reserves
                .account_nonce_pins
                .iter()
                .map(|&(a, _)| a)
                .collect();
            to_promote.extend(self.durability.ledger.legacy_states.keys().copied());
            to_promote.extend(self.durability.ledger.estate_escrows.keys().copied());
            if !to_promote.is_empty() {
                let _ = self
                    .durability
                    .ledger
                    .promote_cold_accounts_if_needed(&to_promote);
            }
        }
        verify_canonical_seal_reserves_with_ctx(
            self,
            &chain,
            active_epoch,
            ops,
            reserves,
            |node| &node.durability.ledger,
            |node, id| {
                node.settlement
                    .contract_ops
                    .body_with_kind(id)
                    .and_then(|(enc, is_ctx)| {
                        ContractOps::decode_held_request(enc, is_ctx).map(|r| (enc.len(), r))
                    })
            },
            |node, req, encoded_len| match node.check_contract_op_at(
                req,
                encoded_len,
                seal_time_unix,
            ) {
                Ok(OpCheck::WouldRun { spenders }) => SealOpSpenderCheck::WouldRun(spenders),
                Ok(OpCheck::Answer(_)) => SealOpSpenderCheck::Answer,
                Err(_) => SealOpSpenderCheck::Error,
            },
        )
    }

    /// Lane 1 (runtime ingress only; NEVER applied during certified seal execution) guard for
    /// plain contract operations:
    /// - Blocks `ParallelLanePay`/`V2` on Mainnet until Protocol v2 preserves `lane_nonces`
    ///   across dormant account archival (`P3-CRIT-01`).
    pub(super) fn lane1_ingress_block_reason_for_req(
        &self,
        req: &NodeRpcRequest,
    ) -> Option<&'static str> {
        if self.config.cfg.network == NetworkProfile::Mainnet
            && matches!(
                req,
                NodeRpcRequest::ParallelLanePay { .. } | NodeRpcRequest::ParallelLanePayV2 { .. }
            )
        {
            return Some(
                "ParallelLanePay is paused at Mainnet ingress pending Protocol v2 archival-nonce protection",
            );
        }
        None
    }

    /// Lane 1 (runtime ingress only; NEVER applied during certified seal execution) guard for
    /// `ConsensusTx` envelopes:
    /// - Blocks sponsored `ConsensusTx` whose `pm.payer` is absent from pre-execution
    ///   `ledger.accounts` (`P3-HIGH-01` supply-destruction edge case).
    /// - Blocks wrapped `ParallelLanePay`/`V2` on Mainnet (`P3-CRIT-01`).
    pub(super) fn lane1_ingress_block_reason_for_consensus_tx(
        &self,
        ctx: &xcr_contracts::consensus_tx::ConsensusTx,
    ) -> Option<&'static str> {
        if let Some(pm) = &ctx.paymaster_voucher
            && !self.durability.ledger.accounts.contains_key(&pm.payer)
        {
            return Some(
                "sponsored ConsensusTx requires an existing pre-execution payer account (Lane 1 guard)",
            );
        }
        if self.config.cfg.network == NetworkProfile::Mainnet {
            if let Some(inner) = decode_contract_op_with_stage2(&ctx.payload)
                && let Some(reason) = self.lane1_ingress_block_reason_for_req(&inner)
            {
                return Some(reason);
            }
            if ctx.opcode == xcr_contracts::bundles::OP_ATOMIC_BUNDLE
                && let Some((bundle, _, _)) =
                    xcr_state_transition::bundles::decode_atomic_bundle_payload(&ctx.payload)
            {
                for op in &bundle.ops {
                    if let Some(inner) = decode_contract_op_with_stage2(&op.payload)
                        && let Some(reason) = self.lane1_ingress_block_reason_for_req(&inner)
                    {
                        return Some(reason);
                    }
                }
            }
        }
        None
    }

    /// Submits a canonical [`xcr_contracts::consensus_tx::ConsensusTx`] from a client RPC
    /// (`NodeRpcRequest::SubmitConsensusTx`), dry-running the full envelope via
    /// `execute_consensus_tx_on_shard`, admitting the full envelope into `self.contract_ops` keyed
    /// by `consensus_tx_op_id`, and broadcasting `P2pMessage::ConsensusTxOp` across the mesh.
    pub(super) fn submit_consensus_tx_op(
        &mut self,
        src: SocketAddr,
        tx_bytes: Vec<u8>,
    ) -> io::Result<Flow> {
        if self.consensus.standby_locked {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::error_clamped(&format!(
                    "Mainnet locked in Genesis Standby until {MAINNET_GENESIS_ISO8601}"
                )),
            );
            return Ok(Flow::Continue);
        }
        let Some(ctx) = xcr_contracts::consensus_tx::ConsensusTx::decode(&tx_bytes) else {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::error_clamped("malformed ConsensusTx envelope"),
            );
            return Ok(Flow::Continue);
        };
        let expected_chain =
            xcr_contracts::consensus_tx::consensus_chain_id_hash(&self.config.chain);
        if ctx.chain_id_hash != expected_chain
            || ctx.shard_id != self.consensus.active_shard_id
            || ctx.expiry_epoch < self.consensus.active_epoch
        {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::error_clamped(
                    "ConsensusTx chain, shard, or expiry is not valid for this node",
                ),
            );
            return Ok(Flow::Continue);
        }
        let Some(inner_opt) = validate_consensus_tx_payload(&ctx) else {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::error_clamped(
                    "ConsensusTx payload is not a valid mutating contract or Stage-2 payload",
                ),
            );
            return Ok(Flow::Continue);
        };
        if let Some(reason) = self.lane1_ingress_block_reason_for_consensus_tx(&ctx) {
            let _ = self.send_rpc_reply_budgeted(src, &NodeRpcResponse::error_clamped(reason));
            return Ok(Flow::Continue);
        }
        if !self.admin_received_on_loopback(src)
            && matches!(
                inner_opt,
                Some(
                    NodeRpcRequest::RegisterAccount { .. }
                        | NodeRpcRequest::SponsoredRegisterAccount { .. }
                )
            )
            && !account_registration_allowed(src.ip(), Instant::now())
        {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::error_clamped(
                    "too many Pocket registrations from this IP; try again in a minute",
                ),
            );
            return Ok(Flow::Continue);
        }
        let Some(id) = xcr_p2p::rpc::consensus_tx_op_id(&self.config.chain, &tx_bytes) else {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::error_clamped("malformed ConsensusTx envelope"),
            );
            return Ok(Flow::Continue);
        };
        if !self
            .settlement
            .contract_ops
            .held
            .get(&id)
            .is_some_and(|op| op.eligible)
        {
            let req = NodeRpcRequest::SubmitConsensusTx {
                tx_bytes: tx_bytes.clone(),
            };
            if let OpCheck::Answer(resp) = self.check_contract_op(&req, tx_bytes.len())? {
                let _ = self.send_rpc_reply_budgeted(src, &resp);
                return Ok(Flow::Continue);
            }
            self.settlement.contract_ops.drop_receipt(&id);
            if self.settlement.contract_ops.admit_consensus_tx(
                id,
                tx_bytes.clone(),
                &ctx.payload,
                true,
                Instant::now(),
            ) {
                self.relay_local_gossip(id, P2pMessage::ConsensusTxOp { tx: tx_bytes });
                if !self.peers.private_relay.is_pending(&id) {
                    self.drive_bft_dag();
                }
            }
        }
        self.reply_contract_pending(src, id);
        Ok(Flow::Continue)
    }

    /// A contract operation from a client. One that would change nothing as the ledger stands
    /// is answered with the reason; any other is held for the next seal and passed on, and the
    /// client is told to ask for its result ([`Self::rpc_contract_receipt`]).
    pub(super) fn submit_contract_op(
        &mut self,
        src: SocketAddr,
        req: &NodeRpcRequest,
    ) -> io::Result<Flow> {
        if let Some(reason) = self.lane1_ingress_block_reason_for_req(req) {
            let _ = self.send_rpc_reply_budgeted(src, &NodeRpcResponse::error_clamped(reason));
            return Ok(Flow::Continue);
        }
        let Ok(encoded) = req.try_encode() else {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::error_clamped("contract operation exceeded wire size limit"),
            );
            return Ok(Flow::Continue);
        };
        let id = xcr_p2p::contract_op_id(&encoded);
        if !self
            .settlement
            .contract_ops
            .held
            .get(&id)
            .is_some_and(|op| op.eligible)
        {
            if let OpCheck::Answer(resp) = self.check_contract_op(req, encoded.len())? {
                let _ = self.send_rpc_reply_budgeted(src, &resp);
                return Ok(Flow::Continue);
            }
            // Sent again after it ran, and it would run again: its old result is out of date.
            self.settlement.contract_ops.drop_receipt(&id);
            if self
                .settlement
                .contract_ops
                .admit(id, encoded.clone(), true, Instant::now())
            {
                self.relay_local_gossip(
                    id,
                    P2pMessage::ContractOp {
                        encoded_rpc: encoded,
                    },
                );
                // [NODE-H5]: Defer authoring this op into a signed local `DagVertex` while it is
                // still inside its single-hop Dandelion++ stem window so the origin validator does
                // not immediately link its identity to the freshly submitted op!
                if !self.peers.private_relay.is_pending(&id) {
                    self.drive_bft_dag();
                }
            }
        }
        self.reply_contract_pending(src, id);
        Ok(Flow::Continue)
    }

    fn reply_contract_pending(&mut self, src: SocketAddr, op_id: Hash32) {
        let until_seal = self
            .config
            .cfg
            .epoch_interval
            .saturating_sub(self.consensus.epoch_started_at.elapsed());
        let _ = self.send_rpc_reply_budgeted(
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
        if let Some(receipt) = self.settlement.contract_ops.receipt(&op_id).cloned() {
            let _ = self.send_rpc_reply_budgeted(src, &receipt);
        } else if self.settlement.contract_ops.held.contains_key(&op_id) {
            self.reply_contract_pending(src, op_id);
        } else {
            let _ = self.send_rpc_reply_budgeted(
                src,
                &NodeRpcResponse::Error(
                    "this node does not know that operation: it waited too long for a seal, or \
                     the node restarted. Check the result and send it again if it did not run"
                        .to_owned(),
                ),
            );
        }
    }

    /// Returns whether `id` is explicitly referenced by an active seal body, deferred seal
    /// proposal, or certified BFT DAG wave for the active epoch, routing its ingress/response
    /// through the isolated consensus budget so gossip floods cannot starve seal convergence.
    pub(super) fn is_seal_or_dag_referenced_op(&self, id: &Hash32) -> bool {
        if self.consensus.seal.round.as_ref().is_some_and(|state| {
            state.bodies.values().any(|body| body.ops.contains(id))
                || state.deferred_proposals.values().any(|(_, msg)| {
                    matches!(msg, P2pMessage::SealProposal { ops, .. } if ops.contains(id))
                })
        }) {
            return true;
        }
        self.consensus
            .bft_dag
            .certified_waves
            .values()
            .any(|(_, ops)| ops.contains(id))
    }

    /// A contract operation from a peer. It is kept, and passed on if it is new here and would
    /// change something as this node's ledger stands. It is not run.
    pub(super) fn on_contract_op(&mut self, src: SocketAddr, msg: P2pMessage) -> io::Result<Flow> {
        let P2pMessage::ContractOp { encoded_rpc } = msg else {
            unreachable!("dispatched by message type")
        };
        let now = Instant::now();
        if self.consensus.standby_locked {
            return Ok(Flow::Continue);
        }
        let id = xcr_p2p::contract_op_id(&encoded_rpc);
        // Check deduplication BEFORE deducting from either request bucket.
        if let Some(existing) = self.settlement.contract_ops.held.get(&id) {
            if existing.eligible {
                self.maybe_issue_relay_ack(src, xcr_ponc::RelayTrafficKind::ContractOp, 5, &id);
            }
            return Ok(Flow::Continue);
        }
        let allowed = if self.is_seal_or_dag_referenced_op(&id) {
            self.peers.p2p_request_budget.allow_consensus_request(src, now)
        } else {
            self.peers.p2p_request_budget.allow_gossip_request(src, now)
        };
        if !allowed {
            return Ok(Flow::Continue);
        }
        let Some(req) = decode_contract_op_with_stage2(&encoded_rpc) else {
            self.record_peer_misbehavior(src, 1);
            return Ok(Flow::Continue);
        };
        if !self.peers.endpoint.admin_received_on_loopback(src)
            && matches!(
                req,
                NodeRpcRequest::RegisterAccount { .. }
                    | NodeRpcRequest::SponsoredRegisterAccount { .. }
            )
            && !account_registration_allowed(src.ip(), now)
        {
            return Ok(Flow::Continue);
        }
        // Lane 1 ingress policy: refuse to propose/gossip blocked ops (`eligible = false`), while
        // STILL retaining the body in `held` so any certified seal naming it executes cleanly.
        let eligible = self.lane1_ingress_block_reason_for_req(&req).is_none()
            && matches!(
                self.check_contract_op(&req, encoded_rpc.len()),
                Ok(OpCheck::WouldRun { .. })
            );
        if eligible {
            // If it ran before, it would run again: its old result is out of date.
            self.settlement.contract_ops.drop_receipt(&id);
            self.maybe_issue_relay_ack(src, xcr_ponc::RelayTrafficKind::ContractOp, 5, &id);
        }
        let admitted = self
            .settlement
            .contract_ops
            .admit(id, encoded_rpc.clone(), eligible, now);
        if self.consensus.bft_dag.is_certified_op(&id) {
            self.settlement
                .contract_ops
                .persist_certified_dag_op(self.consensus.active_epoch, id);
        }
        if admitted && eligible {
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
        self.peers.sketch_tracker.mark_ops_dirty();
        if self.peers.sessions.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT + 1 {
            broadcast_reliable(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                &mut self.peers.gossip_outbox,
                exclude,
                msg,
            );
        } else {
            let ready_peers: Vec<SocketAddr> = self
                .peers
                .sessions
                .iter()
                .filter(|(_, p)| p.hello.is_some())
                .map(|(&a, _)| a)
                .collect();
            let (eager_peers, _) = self
                .peers
                .sketch_tracker
                .partition_peers(&ready_peers, exclude);
            send_reliable_to_peers(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                &mut self.peers.gossip_outbox,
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
        let now = Instant::now();
        if self.consensus.standby_locked {
            return Ok(Flow::Continue);
        }
        let is_consensus_ref = ids
            .iter()
            .take(64)
            .any(|id| self.is_seal_or_dag_referenced_op(id));
        let allowed = if is_consensus_ref {
            self.peers.p2p_request_budget.allow_consensus_request(src, now)
        } else {
            self.peers.p2p_request_budget.allow_gossip_request(src, now)
        };
        if !allowed {
            return Ok(Flow::Continue);
        }
        for id in ids.into_iter().take(64) {
            if let Some((encoded, is_ctx)) = self.settlement.contract_ops.body_with_kind(&id) {
                let reply = if is_ctx {
                    P2pMessage::ConsensusTxOp {
                        tx: encoded.to_vec(),
                    }
                } else {
                    P2pMessage::ContractOp {
                        encoded_rpc: encoded.to_vec(),
                    }
                };
                if !self.peers.p2p_request_budget.allow_response_bytes(
                    src,
                    reply.encoded_size_hint(),
                    is_consensus_ref,
                    now,
                ) {
                    break;
                }
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    src,
                    &reply,
                );
            }
        }
        Ok(Flow::Continue)
    }

    /// Asks for the operations in `ids` this node lacks: `from` if it is known who has them,
    /// every peer otherwise. Returns whether any are lacking.
    pub(super) fn request_missing_ops(&mut self, ids: &[Hash32], from: Option<SocketAddr>) -> bool {
        let missing = self.settlement.contract_ops.missing(ids);
        if missing.is_empty() {
            return false;
        }
        let now = Instant::now();
        if self
            .settlement
            .contract_ops
            .last_request
            .is_some_and(|at| now.saturating_duration_since(at) < OP_REQUEST_EVERY)
        {
            return true;
        }
        self.settlement.contract_ops.last_request = Some(now);
        let request = P2pMessage::RequestContractOps { ids: missing };
        match from {
            Some(peer) => {
                let _ = send_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    peer,
                    &request,
                );
            }
            None => broadcast_encrypted(
                &mut self.peers.endpoint,
                &mut self.peers.sessions,
                None,
                &request,
            ),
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
        if self.updater.swarm_updater.shadow_running() {
            self.updater
                .swarm_updater
                .expect_shadow_checkpoint(epoch.0, &self.durability.ledger);
        }
        // Everything the seal does from here runs at its epoch and time (`account_spending`).
        self.durability
            .ledger
            .append_nosync(WalRecord::OpenSeal { epoch, time_unix })?;
        let allowed_accounts: BTreeSet<Address> = reserves
            .account_nonce_pins
            .iter()
            .map(|(account, _)| *account)
            .collect();
        self.durability
            .ledger
            .restrict_debited_accounts(allowed_accounts.clone());
        self.settlement.reserved_seal_accounts = Some(allowed_accounts);
        self.settlement.sealed_stealth = Some(reserves.stealth.iter().copied().collect());
        let ran = self.run_listed_ops(epoch, time_unix, ops);
        self.durability.ledger.end_spend_guard();
        self.settlement.reserved_seal_accounts = None;
        self.settlement.sealed_stealth = None;
        ran?;
        self.settle_due_contracts(time_unix)?;
        self.durability.ledger.flush_wal()
    }

    fn run_listed_ops(&mut self, epoch: EpochId, time_unix: u64, ops: &[Hash32]) -> io::Result<()> {
        let in_open_group = self.durability.ledger.engine().has_open_group();
        for id in ops {
            let Some((encoded, is_ctx)) = (if in_open_group {
                self.settlement
                    .contract_ops
                    .body_with_kind(id)
                    .map(|(b, k)| (b.to_vec(), k))
            } else {
                self.settlement
                    .contract_ops
                    .forget_with_kind(id)
                    .or_else(|| {
                        self.settlement
                            .contract_ops
                            .body_with_kind(id)
                            .map(|(b, k)| (b.to_vec(), k))
                    })
            }) else {
                // The seal is applied only once every operation it lists is held.
                return Err(io::Error::other(format!(
                    "seal of epoch {} lists a contract operation this node does not hold",
                    epoch.0
                )));
            };
            let receipt = match ContractOps::decode_held_request(&encoded, is_ctx) {
                Some(req) => self.run_one_sealed_op(&req, time_unix)?,
                // Not an operation at all: it does nothing, on every node alike.
                None => NodeRpcResponse::Error("not a contract operation".to_owned()),
            };
            if in_open_group {
                // [RB3-MED-03]: Defer mutating `contract_ops.held`, cancelling `private_relay`,
                // and appending `contract_receipts.bin` until AFTER `seal_chain.append` and
                // `ledger.commit_group()` succeed!
                self.settlement
                    .pending_seal_sidecars
                    .contract_receipts
                    .push((epoch, *id, encoded, is_ctx, receipt));
            } else {
                self.peers.private_relay.cancel(id);
                self.settlement
                    .contract_ops
                    .record_with_kind(epoch, *id, encoded, is_ctx, receipt);
            }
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
        if let Some(allowed) = &self.settlement.reserved_seal_accounts {
            let explicit =
                explicit_operation_spenders(&self.config.chain, req, &self.durability.ledger);
            if !explicit.is_subset(allowed) {
                return Ok(NodeRpcResponse::Error(
                    "this operation was not run: it spends from a Pocket its seal had not set \
                     aside for it. Send it again"
                        .to_owned(),
                ));
            }
        }

        let mut rules_now = xcr_state_transition::sealed_execution_rules(
            self.config.rules.rules_at(self.consensus.active_epoch),
        );
        // [MD-14]: Enforce the active contract room's elastic fee floor inside `run_one_sealed_op`
        // for non-safety ops, matching `check_contract_op_at` identically!
        if !is_safety_contract_op(req) {
            rules_now.min_base_fee_bits = self.contract_min_fee_bits();
        }
        let active_epoch = self.consensus.active_epoch;
        let mut staged_fee_bits = self.settlement.unsettled_fee_bits;
        // Local non-consensus telemetry mirror only (`RB3-CRIT-03`): canonical batch-auction
        // commit/reveal consensus state lives 100% in WAL (`state_bond_locks` +
        // `spent_nullifiers`) inside `xcr-ledger-executor`, identical across restarts/syncs.
        let mut staged_crp = self.settlement.commit_reveal_pool.clone();
        let mut staged_stealth = self.settlement.sealed_stealth.clone();
        // [HI-23]: Use a lightweight touched-address overlay instead of cloning the entire
        // `65,536`-entry `stealth_announcements` map per contract op (`~19 GiB/seal` saved!).
        let mut staged_announcements: BTreeMap<Address, StealthAnnouncement> = BTreeMap::new();
        let executor = &self.settlement.executor;
        let in_open_group = self.durability.ledger.engine().has_open_group();

        let atomic_res = self.durability.ledger.execute_atomic_operation(|ledger| {
            run_contract_request(
                executor,
                Some(&mut staged_crp),
                req,
                ledger,
                &mut staged_announcements,
                None,
                &mut staged_fee_bits,
                active_epoch,
                &rules_now,
                staged_stealth.as_mut(),
                time_unix,
            )
        });

        match atomic_res {
            Ok((receipt, mutated, new_anns)) => {
                self.settlement.unsettled_fee_bits = staged_fee_bits;
                self.settlement.commit_reveal_pool = staged_crp;
                self.settlement.sealed_stealth = staged_stealth;
                for (addr, ann) in staged_announcements {
                    if in_open_group {
                        self.settlement
                            .pending_seal_sidecars
                            .stealth_undo
                            .record_announcement_before(
                                addr,
                                &self.durability.stealth_announcements,
                            );
                    }
                    self.durability.stealth_announcements.insert(addr, ann);
                }
                if mutated
                    && let NodeRpcRequest::ClaimStealthUtxo {
                        one_time_address, ..
                    }
                    | NodeRpcRequest::ClaimStealthUtxoV3 {
                        one_time_address, ..
                    } = req
                    && !self
                        .durability
                        .ledger
                        .stealth_utxos
                        .contains_key(one_time_address)
                {
                    if in_open_group {
                        self.settlement
                            .pending_seal_sidecars
                            .stealth_undo
                            .record_removed_stealth_address(
                                *one_time_address,
                                &self.durability.stealth_announcements,
                                &self.durability.stealth_extra_candidates,
                                &self.durability.stealth_memos,
                                &self.durability.stealth_v3_meta,
                            );
                    }
                    self.durability
                        .stealth_announcements
                        .remove(one_time_address);
                    self.durability
                        .stealth_extra_candidates
                        .remove(one_time_address);
                    self.durability.stealth_memos.remove(one_time_address);
                    self.durability
                        .stealth_v3_meta
                        .retain(|(addr, _), _| addr != one_time_address);
                    if !in_open_group {
                        let live_anns = &self.durability.stealth_announcements;
                        self.durability
                            .stealth_hot_order
                            .retain(|a| live_anns.contains_key(a));
                        let live_memos = &self.durability.stealth_memos;
                        self.durability
                            .stealth_memos_order
                            .retain(|a| live_memos.contains_key(a));
                        let live_v3 = &self.durability.stealth_v3_meta;
                        self.durability
                            .stealth_v3_meta_order
                            .retain(|k| live_v3.contains_key(k));
                    }
                }
                for (addr, (eph, vt, kem_ct)) in new_anns {
                    if in_open_group {
                        // [RB3-MED-03]: Defer disk sidecar append and gossip broadcast until
                        // AFTER `seal_chain.append` and `ledger.commit_group()` succeed!
                        self.settlement
                            .pending_seal_sidecars
                            .stealth_announcements
                            .push((addr, (eph, vt, kem_ct)));
                    } else {
                        if let Err(err) = xcr_ledger_executor::append_stealth_announcement_nosync(
                            &self.config.cfg.data_dir,
                            &addr,
                            &eph,
                            vt,
                            &kem_ct,
                        ) {
                            crate::logging::log_event(
                                crate::logging::LogLevel::Error,
                                "stealth",
                                &format!("failed to append sealed stealth announcement: {err}"),
                            );
                        } else {
                            self.durability.stealth_disk_dirty = true;
                            let _ = self
                                .durability
                                .stealth_log
                                .sync_out_of_band_appends(active_epoch);
                        }
                        broadcast_reliable(
                            &mut self.peers.endpoint,
                            &mut self.peers.sessions,
                            &mut self.peers.gossip_outbox,
                            None,
                            &P2pMessage::GossipStealthOutput {
                                one_time_address: addr,
                                ephemeral_pub: eph,
                                view_tag: vt,
                                kem_ciphertext: kem_ct,
                            },
                        );
                    }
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
            .settlement
            .contract_ops
            .held
            .iter()
            .map(|(id, op)| (*id, op.eligible))
            .collect();
        for (id, was_eligible) in ids {
            let Some((encoded_len, req)) = self
                .settlement
                .contract_ops
                .body_with_kind(&id)
                .and_then(|(enc, is_ctx)| {
                    ContractOps::decode_held_request(enc, is_ctx).map(|r| (enc.len(), r))
                })
            else {
                self.settlement.contract_ops.forget(&id);
                continue;
            };
            match self.check_contract_op(&req, encoded_len) {
                Ok(OpCheck::WouldRun { .. }) => {
                    if let Some(op) = self.settlement.contract_ops.held.get_mut(&id) {
                        op.eligible = true;
                    }
                }
                Ok(OpCheck::Answer(resp)) => {
                    if let Some((encoded, is_ctx)) =
                        self.settlement.contract_ops.forget_with_kind(&id)
                    {
                        self.peers.private_relay.cancel(&id);
                        if was_eligible {
                            self.settlement.contract_ops.record_with_kind(
                                self.consensus.active_epoch,
                                id,
                                encoded,
                                is_ctx,
                                resp,
                            );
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
    ///
    /// Operations already referenced by an active-epoch certified BFT DAG wave are exempt from
    /// `HELD_OP_LIFETIME` eviction until the epoch seals so stalled seal rounds cannot drop
    /// certified op bodies out from under `runnable_certified_ops_for_seal`.
    pub(super) fn tend_contract_ops(&mut self) {
        let now = Instant::now();
        let certified_dag_ops: BTreeSet<Hash32> = if self.bft_dag_active() {
            bft_dag_ordering::flatten_certified_ops(&self.consensus.bft_dag.certified_waves)
                .into_iter()
                .collect()
        } else {
            BTreeSet::new()
        };
        let expired: Vec<Hash32> = self
            .settlement
            .contract_ops
            .held
            .iter()
            .filter(|(id, op)| {
                !certified_dag_ops.contains(id)
                    && now.saturating_duration_since(op.since) >= HELD_OP_LIFETIME
            })
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.settlement.contract_ops.forget(&id);
        }
        let mut resend = Vec::new();
        for op in self.settlement.contract_ops.held.values_mut() {
            if op.eligible && now.saturating_duration_since(op.last_sent) >= HELD_OP_RESEND_EVERY {
                op.last_sent = now;
                resend.push((op.encoded.clone(), op.is_consensus_tx));
            }
        }
        if resend.is_empty() {
            return;
        }
        if self.peers.sessions.len() <= xcr_p2p::EAGER_GOSSIP_FANOUT + 1 {
            for (encoded, is_ctx) in resend {
                let msg = if is_ctx {
                    P2pMessage::ConsensusTxOp { tx: encoded }
                } else {
                    P2pMessage::ContractOp {
                        encoded_rpc: encoded,
                    }
                };
                broadcast_encrypted(
                    &mut self.peers.endpoint,
                    &mut self.peers.sessions,
                    None,
                    &msg,
                );
            }
        } else {
            self.peers.sketch_tracker.mark_ops_dirty();
            let ready_peers: Vec<SocketAddr> = self
                .peers
                .sessions
                .iter()
                .filter(|(_, p)| p.hello.is_some())
                .map(|(&a, _)| a)
                .collect();
            let (eager_peers, _) = self
                .peers
                .sketch_tracker
                .partition_peers(&ready_peers, None);
            for (encoded, is_ctx) in resend {
                let msg = if is_ctx {
                    P2pMessage::ConsensusTxOp { tx: encoded }
                } else {
                    P2pMessage::ContractOp {
                        encoded_rpc: encoded,
                    }
                };
                for &peer_addr in &eager_peers {
                    let _ = send_encrypted(
                        &mut self.peers.endpoint,
                        &mut self.peers.sessions,
                        peer_addr,
                        &msg,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_state_transition::epoch_ordering::{MAX_SINGLE_POOL_SEAL_SLOTS, contract_op_fee_bits};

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
            memo: "spam".repeat(16),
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
                fee: Amount::from_bits(u128::from(fee_bits)),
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
