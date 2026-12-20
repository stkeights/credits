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

//! Group pledges, polls, burn receipts and held payments for wallets that keep the seed in
//! memory: Credits Desktop and Credits Mobile.
//!
//! Everything here is wallet-side. It signs with the requests the node already accepts and
//! reads with the queries it already answers, so nothing on the wire or in consensus changes:
//!
//! - a group pledge's progress comes from `GetSupplyAndContractsSummary`;
//! - polls come from `GetPollSummary`, and only on networks whose rules allow them
//!   ([`polls_allowed`]; mainnet never does);
//! - a burn receipt ([`BurnReceipt`]) holds everything the burn id is made from, so anyone can
//!   recompute the id and ask any node whether that burn is on chain ([`check_burn`]);
//! - a held payment's state is read from whether its claim or its refund is on chain
//!   ([`held_payment_status`]): the node records each under an id the wallet can compute.
//!
//! What this wallet created or joined is kept in a small encrypted book next to the wallet
//! ([`CommunityBook`]), so the apps can list "your held payments", "your pledges" and "your burn
//! receipts" without the node having to answer "what belongs to this address".

use std::io;
use std::net::SocketAddr;

use crate::node_rpc::rpc_call;
use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, Hash32};
#[cfg(test)]
use xcr_sdk::hex_encode;
use xcr_sdk::{
    held_payment_claim_digest, hex_decode_array, sign_burn_receipt_with_fee,
    sign_group_pledge_create, sign_group_pledge_join, sign_held_payment_create, sign_poll_create,
    sign_poll_delegate, sign_poll_vote,
};

use crate::{DEFAULT_RPC_TIMEOUT, cli_resolve_account_address};

pub use crate::community_book::{
    CommunityBook, CommunitySnapshot, HeldPaymentView, community_book_path, refresh_community,
};
pub use xcr_sdk::BurnReceipt;

/// Where people read how Credits' rules really change. Every poll screen links here.
pub const UPGRADES_DOC_URL: &str = "https://github.com/xcr-org/.github/blob/main/docs/UPGRADES.md";

/// What every poll screen says, in these words, before anything else.
pub const POLLS_CHANGE_NO_RULE: &str = "Polls only record what people think. A poll changes no rule, and its result is never applied. Credits' rules change only through upgrades that miners signal for.";

/// Longest group pledge title and burn memo the node accepts, in bytes.
pub const MAX_TITLE_BYTES: usize = 48;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn fee() -> Amount {
    Amount::from_bits(crate::helpers::HYBRID_CONTRACT_OP_FEE_BITS)
}

/// A 64-hex id, with or without spaces around it.
pub fn parse_id(s: &str, what: &str) -> io::Result<Hash32> {
    hex_decode_array::<32>(s.trim())
        .map(Hash32::from_bytes)
        .ok_or_else(|| invalid(format!("{what} must be 64 hex characters")))
}

/// Collapses a contract receipt into `Ok(message)` or `Err(why)`.
pub fn receipt_result(resp: io::Result<NodeRpcResponse>) -> Result<(Amount, String), String> {
    match resp {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            amount,
            message,
            ..
        }) => Ok((amount, message)),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(other) => Err(format!("Unexpected reply from the node: {other:?}")),
        Err(e) => Err(e.to_string()),
    }
}

// ---------------------------------------------------------------------------------------------
// Group pledges
// ---------------------------------------------------------------------------------------------

/// Where a group pledge stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PledgeOutcome {
    /// Still collecting.
    Open,
    /// The goal was reached and everything went to the beneficiary.
    Funded,
    /// The deadline passed short of the goal and every backer got their money back.
    Refunded,
}

impl PledgeOutcome {
    fn from_code(c: u8) -> Self {
        match c {
            1 => Self::Funded,
            2 => Self::Refunded,
            _ => Self::Open,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Funded => "Goal reached: paid out",
            Self::Refunded => "Goal missed: everyone refunded",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupPledgeView {
    pub id: Hash32,
    pub title: String,
    pub pledged: Amount,
    pub goal: Amount,
    pub deadline_unix: u64,
    pub outcome: PledgeOutcome,
}

impl GroupPledgeView {
    /// Share of the goal reached, `0.0..=1.0`.
    pub fn progress(&self) -> f32 {
        if self.goal.is_zero() {
            return 0.0;
        }
        (self.pledged.bits() as f64 / self.goal.bits() as f64).min(1.0) as f32
    }

    /// Anyone may close it now: the goal is met, or the deadline has passed.
    pub fn can_close(&self, now_unix: u64) -> bool {
        self.outcome == PledgeOutcome::Open
            && (self.pledged >= self.goal || now_unix >= self.deadline_unix)
    }

    /// What closing it now would do.
    pub fn close_effect(&self) -> &'static str {
        if self.pledged >= self.goal {
            "Pays everything pledged to the beneficiary."
        } else {
            "Gives every backer their money back."
        }
    }
}

/// Opens a group pledge for `beneficiary` (an address or @handle that is already registered).
/// Nothing is paid to open one; backers pay when they join.
#[allow(clippy::too_many_arguments)]
pub fn group_pledge_create_with_seed(
    seed: &[u8; 32],
    beneficiary: &str,
    title: &str,
    goal: Amount,
    deadline_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, NodeRpcResponse)> {
    let title = title.trim();
    if title.is_empty() || title.len() > MAX_TITLE_BYTES {
        return Err(invalid(format!(
            "The title must be 1 to {MAX_TITLE_BYTES} characters."
        )));
    }
    if goal.is_zero() {
        return Err(invalid("The goal must be more than zero."));
    }
    let beneficiary = cli_resolve_account_address(beneficiary, node_addr)?;
    let fee = fee();
    let (creator, creator_pubkey, group_pledge_id, signature_bytes) = sign_group_pledge_create(
        &crate::cli_chain(),
        seed,
        &beneficiary,
        title,
        goal,
        deadline_unix,
        fee,
        salt,
    )
    .map_err(invalid)?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::CreateGroupPledge {
            group_pledge_id,
            creator,
            creator_pubkey,
            beneficiary,
            title: title.to_owned(),
            goal_amount: goal,
            deadline_unix,
            fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((group_pledge_id, resp))
}

/// Pledges `amount` to a group pledge. The money is held until the pledge closes.
pub fn group_pledge_join_with_seed(
    seed: &[u8; 32],
    group_pledge_id: &Hash32,
    amount: Amount,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    if amount.is_zero() {
        return Err(invalid("The amount must be more than zero."));
    }
    crate::recipient_shield::gate(seed, &crate::recipient_shield::ShieldTo::nobody(), amount)?;
    let fee = fee();
    let (backer, backer_pubkey, pledge_id, signature_bytes) = sign_group_pledge_join(
        &crate::cli_chain(),
        seed,
        group_pledge_id,
        amount,
        fee,
        salt,
    );
    rpc_call(
        node_addr,
        &NodeRpcRequest::JoinGroupPledge {
            pledge_id,
            group_pledge_id: *group_pledge_id,
            backer,
            backer_pubkey,
            amount,
            fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Closes a group pledge: pays out if the goal is met, refunds everyone if the deadline passed.
/// Anyone may ask; the node decides which, so it needs no signature.
pub fn group_pledge_close(
    group_pledge_id: &Hash32,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node_addr,
        &NodeRpcRequest::FinalizeGroupPledge {
            group_pledge_id: *group_pledge_id,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Every group pledge the node knows, newest deadline first.
pub fn list_group_pledges(node_addr: SocketAddr) -> io::Result<Vec<GroupPledgeView>> {
    match rpc_call(
        node_addr,
        &NodeRpcRequest::GetSupplyAndContractsSummary,
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::SupplyAndContractsSummary { group_pledges, .. } => {
            let mut v: Vec<_> = group_pledges
                .into_iter()
                .map(
                    |(id, title, pledged, goal, deadline_unix, status)| GroupPledgeView {
                        id,
                        title,
                        pledged,
                        goal,
                        deadline_unix,
                        outcome: PledgeOutcome::from_code(status),
                    },
                )
                .collect();
            v.sort_by_key(|p| std::cmp::Reverse(p.deadline_unix));
            Ok(v)
        }
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

// ---------------------------------------------------------------------------------------------
// Polls (advisory only; never on mainnet)
// ---------------------------------------------------------------------------------------------

/// Whether `network`'s rules at `epoch` accept polls. Apps show polls only when this is true.
pub fn polls_allowed(network: NetworkProfile, epoch: u64) -> bool {
    RuleSchedule::for_network(network)
        .rules_at(EpochId(epoch))
        .polls_enabled
}

/// What a poll can be about. Polls about the emission schedule, a premine, or freezing or
/// clawing back coins are refused by every node: those can never change.
pub const POLL_TOPICS: [(&str, &str); 4] = [
    ("public_goods_signal", "General question"),
    ("min_relay_fee_bits", "Smallest network fee (bits)"),
    ("max_credscript_ops", "Largest script size (steps)"),
    (
        "dormant_threshold_epochs",
        "When an unused account counts as dormant (epochs)",
    ),
];

/// The plain-words name of a poll topic.
pub fn poll_topic_label(param_key: &str) -> &str {
    POLL_TOPICS
        .iter()
        .find(|(k, _)| *k == param_key)
        .map_or(param_key, |(_, l)| *l)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollChoice {
    No = 0,
    Yes = 1,
    Abstain = 2,
}

impl PollChoice {
    pub fn label(self) -> &'static str {
        match self {
            Self::No => "No",
            Self::Yes => "Yes",
            Self::Abstain => "Abstain",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollView {
    pub id: Hash32,
    pub title: String,
    pub topic: String,
    pub value: u64,
    /// Votes are weighted by the voter's balance, in bits.
    pub yes: u64,
    pub no: u64,
    pub abstain: u64,
    pub deadline_unix: u64,
}

impl PollView {
    pub fn is_open(&self, now_unix: u64) -> bool {
        now_unix < self.deadline_unix
    }
}

/// Opens a poll. Costs the smallest network fee.
pub fn poll_create_with_seed(
    seed: &[u8; 32],
    title: &str,
    topic: &str,
    value: u64,
    deadline_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(Hash32, NodeRpcResponse)> {
    let (actor, actor_pubkey, tx_id, signature_bytes) = sign_poll_create(
        &crate::cli_chain(),
        seed,
        title,
        topic,
        value,
        deadline_unix,
        salt,
    )
    .map_err(invalid)?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 0,
            tx_id,
            actor,
            actor_pubkey,
            target_id: Hash32::ZERO,
            title: title.trim().to_owned(),
            param_key: topic.trim().to_owned(),
            param_value: value,
            deadline_unix,
            choice: 0,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((tx_id, resp))
}

/// Votes on a poll.
pub fn poll_vote_with_seed(
    seed: &[u8; 32],
    poll_id: &Hash32,
    choice: PollChoice,
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let choice = choice as u8;
    let (actor, actor_pubkey, tx_id, signature_bytes) =
        sign_poll_vote(&crate::cli_chain(), seed, poll_id, choice).map_err(invalid)?;
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 2,
            tx_id,
            actor,
            actor_pubkey,
            target_id: *poll_id,
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: 0,
            choice,
            salt: [0u8; 16],
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Lets `delegate` (an address or @handle) vote in polls for this wallet.
pub fn poll_delegate_with_seed(
    seed: &[u8; 32],
    delegate: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let delegate = cli_resolve_account_address(delegate, node_addr)?;
    let (actor, actor_pubkey, tx_id, signature_bytes) =
        sign_poll_delegate(&crate::cli_chain(), seed, &delegate, salt);
    rpc_call(
        node_addr,
        &NodeRpcRequest::PollAction {
            kind: 1,
            tx_id,
            actor,
            actor_pubkey,
            target_id: Hash32(delegate.0),
            title: String::new(),
            param_key: String::new(),
            param_value: 0,
            deadline_unix: 0,
            choice: 0,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )
}

/// Every poll the node knows, newest deadline first, and how many wallets have a delegate.
pub fn list_polls(node_addr: SocketAddr) -> io::Result<(Vec<PollView>, u32)> {
    let (delegates, polls) = crate::cli_list_polls(node_addr)?;
    let mut v: Vec<_> = polls
        .into_iter()
        .map(
            |(id, title, topic, value, yes, no, abstain, deadline_unix)| PollView {
                id,
                title,
                topic,
                value,
                yes: u64::try_from(yes).unwrap_or(u64::MAX),
                no: u64::try_from(no).unwrap_or(u64::MAX),
                abstain: u64::try_from(abstain).unwrap_or(u64::MAX),
                deadline_unix,
            },
        )
        .collect();
    v.sort_by_key(|p| std::cmp::Reverse(p.deadline_unix));
    Ok((v, u32::try_from(delegates).unwrap_or(u32::MAX)))
}

// ---------------------------------------------------------------------------------------------
// Burn receipts
// ---------------------------------------------------------------------------------------------

/// Destroys `amount` (bits of XCR, or units of `asset_id`) for good, with a public memo.
/// Returns the receipt to keep and share, and the node's reply.
pub fn burn_with_seed(
    seed: &[u8; 32],
    asset_id: Option<Hash32>,
    amount: u64,
    memo: &str,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(BurnReceipt, NodeRpcResponse)> {
    let memo = memo.trim();
    if memo.len() > MAX_TITLE_BYTES {
        return Err(invalid(format!(
            "The memo can be at most {MAX_TITLE_BYTES} characters."
        )));
    }
    if amount == 0 {
        return Err(invalid("The amount must be more than zero."));
    }
    let fee = fee();
    let (burner, burner_pubkey, burn_id, signature_bytes) = sign_burn_receipt_with_fee(
        &crate::cli_chain(),
        seed,
        asset_id.as_ref(),
        u128::from(amount),
        memo,
        fee,
        salt,
    )
    .map_err(invalid)?;
    let receipt = BurnReceipt {
        burner,
        asset_id,
        amount: u128::from(amount),
        memo: memo.to_owned(),
        salt,
    };
    debug_assert_eq!(receipt.burn_id(), burn_id);
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::BurnWithReceipt {
            burn_id,
            burner,
            burner_pubkey,
            asset_id,
            amount_bits_or_units: u128::from(amount),
            memo: memo.to_owned(),
            fee,
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((receipt, resp))
}

/// What looking up a burn found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BurnCheck {
    pub burn_id: Hash32,
    /// The full receipt, when one was given (a bare id only proves that some burn happened).
    pub receipt: Option<BurnReceipt>,
    /// A node has this burn on chain.
    pub on_chain: bool,
}

impl BurnCheck {
    /// One line saying what was found, in plain words.
    pub fn summary(&self) -> String {
        match (&self.receipt, self.on_chain) {
            (_, false) => String::from(
                "Not found on chain. The receipt may be mistyped, doctored, or from another network.",
            ),
            (None, true) => String::from(
                "A burn with this id is on chain. Paste the full xcrburn1_ receipt to see what it destroyed.",
            ),
            (Some(r), true) => {
                let what = match r.asset_id {
                    None => Amount::from_bits(r.amount).format_display(),
                    Some(a) => format!("{} units of token {}…", r.amount, &a.to_hex()[..12]),
                };
                let memo = if r.memo.is_empty() {
                    String::new()
                } else {
                    format!(" Memo: \"{}\".", r.memo)
                };
                format!(
                    "Confirmed on chain: {} destroyed {what} for good.{memo}",
                    r.burner.short_hex()
                )
            }
        }
    }
}

/// Is a burn on chain? Accepts a full `xcrburn1_` receipt or a bare 64-hex burn id.
pub fn check_burn(text: &str, node_addr: SocketAddr) -> io::Result<BurnCheck> {
    let t = text.trim();
    let (burn_id, receipt) = if t.starts_with(xcr_sdk::BURN_RECEIPT_PREFIX) {
        let r = BurnReceipt::from_uri(t)
            .ok_or_else(|| invalid("That isn't a valid xcrburn1_ receipt."))?;
        (r.burn_id(), Some(r))
    } else {
        (parse_id(t, "A burn id")?, None)
    };
    Ok(BurnCheck {
        burn_id,
        receipt,
        on_chain: is_on_chain(&burn_id, node_addr)?,
    })
}

/// Whether the node has a transaction with exactly this id.
pub fn is_on_chain(id: &Hash32, node_addr: SocketAddr) -> io::Result<bool> {
    let hex = id.to_hex();
    match rpc_call(
        node_addr,
        &NodeRpcRequest::InspectQuery { query: hex.clone() },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::InspectResult {
            kind: 2,
            target_hex,
            ..
        } => Ok(target_hex.eq_ignore_ascii_case(&hex)),
        NodeRpcResponse::InspectResult { .. } => Ok(false),
        other => Err(io::Error::other(format!("unexpected reply: {other:?}"))),
    }
}

// ---------------------------------------------------------------------------------------------
// Held payments
// ---------------------------------------------------------------------------------------------

/// A held payment this wallet made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldPaymentRecord {
    pub claim_id: Hash32,
    pub recipient: Address,
    pub amount: Amount,
    pub expiry_unix: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldStatus {
    /// Waiting for the recipient. The sender can take it back once it expires.
    Waiting,
    Claimed,
    /// It expired and the sender took it back.
    Reclaimed,
    /// The node couldn't be asked.
    Unknown,
}

impl HeldStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Waiting => "Waiting to be claimed",
            Self::Claimed => "Claimed",
            Self::Reclaimed => "Taken back",
            Self::Unknown => "Checking…",
        }
    }
}

/// Parses a held payment's recipient: a full payable address (`address:…` or 64 hex), which may
/// not be registered yet, or an @handle / short address of a registered one.
pub fn held_payment_recipient(text: &str, node_addr: SocketAddr) -> io::Result<Address> {
    let t = text.trim();
    if let Some(addr) = xcr_crypto::parse_payable_address(t) {
        return Ok(addr);
    }
    cli_resolve_account_address(t, node_addr)
}

/// Holds `amount` for `recipient` until they claim it; refundable by the sender after
/// `expiry_unix`.
pub fn held_payment_create_with_seed(
    seed: &[u8; 32],
    recipient: Address,
    amount: Amount,
    expiry_unix: u64,
    salt: [u8; 16],
    node_addr: SocketAddr,
) -> io::Result<(HeldPaymentRecord, NodeRpcResponse)> {
    crate::recipient_shield::gate(
        seed,
        &crate::recipient_shield::ShieldTo::address(recipient),
        amount,
    )?;
    let (_, sender_pubkey, claim_id, signature_bytes) = sign_held_payment_create(
        &crate::cli_chain(),
        seed,
        &recipient,
        amount,
        expiry_unix,
        fee(),
        salt,
    )
    .map_err(invalid)?;
    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::CreateHeldPayment {
            claim_id,
            sender: sender_pubkey.to_address(),
            sender_pubkey,
            recipient,
            amount,
            expiry_unix,
            fee: fee(),
            salt,
            signature_bytes,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    Ok((
        HeldPaymentRecord {
            claim_id,
            recipient,
            amount,
            expiry_unix,
        },
        resp,
    ))
}

/// Whether a held payment was claimed, taken back, or is still waiting. `sender` is the address
/// that made it.
pub fn held_payment_status(
    rec: &HeldPaymentRecord,
    sender: &Address,
    node_addr: SocketAddr,
) -> HeldStatus {
    let claimed = held_payment_claim_digest(&crate::cli_chain(), &rec.claim_id, &rec.recipient);
    let reclaimed = held_payment_claim_digest(&crate::cli_chain(), &rec.claim_id, sender);
    match (
        is_on_chain(&claimed, node_addr),
        is_on_chain(&reclaimed, node_addr),
    ) {
        (Ok(true), _) => HeldStatus::Claimed,
        (_, Ok(true)) => HeldStatus::Reclaimed,
        (Ok(false), Ok(false)) => HeldStatus::Waiting,
        _ => HeldStatus::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polls_follow_the_network_rules() {
        assert!(!polls_allowed(NetworkProfile::Mainnet, 0));
        assert!(!polls_allowed(NetworkProfile::Mainnet, 10_000_000));
        assert!(polls_allowed(NetworkProfile::TestnetBeta, 0));
        assert!(polls_allowed(NetworkProfile::LocalDevnet, 0));
    }

    #[test]
    fn pledge_can_close_once_met_or_past_its_deadline() {
        let p = GroupPledgeView {
            id: Hash32::ZERO,
            title: "Roof".into(),
            pledged: Amount::from_credits(5).unwrap(),
            goal: Amount::from_credits(10).unwrap(),
            deadline_unix: 1_000,
            outcome: PledgeOutcome::Open,
        };
        assert!(!p.can_close(999));
        assert!(p.can_close(1_000));
        assert_eq!(p.close_effect(), "Gives every backer their money back.");
        assert!((p.progress() - 0.5).abs() < 1e-6);
        let met = GroupPledgeView {
            pledged: Amount::from_credits(10).unwrap(),
            ..p.clone()
        };
        assert!(met.can_close(0));
        assert_eq!(
            met.close_effect(),
            "Pays everything pledged to the beneficiary."
        );
        let done = GroupPledgeView {
            outcome: PledgeOutcome::Funded,
            ..met
        };
        assert!(!done.can_close(5_000));
    }

    #[test]
    fn held_payment_recipient_takes_unregistered_full_addresses() {
        // A full address never needs the node, so an unreachable one is fine.
        let nowhere: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let a = Address::from_bytes([0xab; 32]);
        let hex = hex_encode(a.as_bytes());
        assert!(held_payment_recipient(&hex, nowhere).is_err());
        assert_eq!(
            held_payment_recipient(&xcr_crypto::format_payable_address(&a), nowhere).unwrap(),
            a
        );
    }
}
