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

//! **Pre-signed recurring subscription schedules and pay-button JSON helper.**
//!
//! Signs and verifies consecutive [`PresignedTransferV2`] schedules on a dedicated payment lane,
//! cancellable at any time via a lane sequence advance.

use xcr_primitives::{Address, Amount, ChainDomain};

use crate::lanes::{MAX_LANE_ADVANCE_SEQ, MAX_LANE_ID};
use crate::presigned_transfers::{PresignedTransferV2, SignedPresignedTransferV2};

/// The most payments one subscription schedule may hold: ten years of monthly payments. Each
/// signed payment is about 5.4 kB.
pub const MAX_SCHEDULE_PAYMENTS: u32 = 120;

/// What a subscription schedule pays, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionTerms {
    pub recipient: Address,
    /// A lane used for this subscription and nothing else, `1..=10000`.
    pub lane_id: u32,
    /// The lane's next sequence number, as the node reports it (0 for a lane never used).
    pub first_lane_seq: u64,
    /// What each payment moves.
    pub amount: Amount,
    /// The network fee each payment carries.
    pub fee: Amount,
    /// The earliest time of the first payment.
    pub first_not_before_unix: u64,
    /// Seconds from one payment's earliest time to the next's.
    pub interval_secs: u64,
    /// How many payments, `1..=MAX_SCHEDULE_PAYMENTS`.
    pub count: u32,
}

/// A signed subscription: `count` pre-signed payments on one lane, consecutive in sequence and
/// each valid `interval_secs` after the one before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionSchedule {
    pub payments: Vec<SignedPresignedTransferV2>,
}

impl SubscriptionSchedule {
    /// The sequence number that cancels every payment of the schedule not yet made, when the
    /// lane is moved forward to it (`xcr_contracts::lanes::sign_lane_advance`).
    pub fn cancel_seq(&self) -> Option<u64> {
        self.payments.last()?.transfer.lane_seq.checked_add(1)
    }

    /// Everything the schedule can ever take from the Account, fees included.
    pub fn total_with_fees(&self) -> Option<Amount> {
        self.payments.iter().try_fold(Amount::ZERO, |sum, p| {
            sum.checked_add(p.transfer.amount)?
                .checked_add(p.transfer.fee)
        })
    }

    /// The codes to hand to the recipient, first payment first.
    pub fn codes(&self) -> Vec<String> {
        self.payments
            .iter()
            .map(SignedPresignedTransferV2::code)
            .collect()
    }
}

/// Signs a subscription: `terms.count` payments of `terms.amount` to `terms.recipient` on lane
/// `terms.lane_id`, numbered `first_lane_seq, first_lane_seq + 1, ...` and valid from
/// `first_not_before_unix, first_not_before_unix + interval_secs, ...`.
///
/// The recipient sends each payment when its time has come. A lane takes its payments strictly
/// in order, so the recipient can never take a later payment before an earlier one, nor any
/// payment before its time, nor more than `count` of them. A payment the recipient did not send
/// when it fell due stays valid: it can still be sent later, followed at once by any others
/// whose time has also come.
///
/// The lane must carry nothing else: any other payment on it takes a sequence number the
/// schedule needs and leaves the rest of the schedule unusable.
pub fn presign_subscription_schedule(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    terms: &SubscriptionTerms,
) -> Result<SubscriptionSchedule, &'static str> {
    if terms.count == 0 || terms.count > MAX_SCHEDULE_PAYMENTS {
        return Err("a subscription holds 1 to 120 payments");
    }
    if terms.interval_secs == 0 {
        return Err("the time between payments must be more than 0 seconds");
    }
    if terms.amount.is_zero() {
        return Err("each payment must move more than 0 XCR");
    }
    if terms.lane_id == 0 || terms.lane_id > MAX_LANE_ID {
        return Err("lane_id must be 1..=10000");
    }
    let sender = crate::wallet_keys::account_keypair(master_seed).address();
    if sender == terms.recipient {
        return Err("you can't subscribe to yourself");
    }
    // Check the whole schedule fits before signing any of it.
    let steps = u64::from(terms.count - 1);
    let last_seq = terms
        .first_lane_seq
        .checked_add(steps)
        .filter(|s| *s < MAX_LANE_ADVANCE_SEQ)
        .ok_or("the lane has too few sequence numbers left")?;
    terms
        .interval_secs
        .checked_mul(steps)
        .and_then(|span| terms.first_not_before_unix.checked_add(span))
        .ok_or("the last payment's time is out of range")?;
    let per_payment = terms
        .amount
        .checked_add(terms.fee)
        .ok_or("amount and fee are out of range")?;
    per_payment
        .bits()
        .checked_mul(u128::from(terms.count))
        .ok_or("the schedule's total is out of range")?;

    let mut payments = Vec::with_capacity(terms.count as usize);
    for i in 0..u64::from(terms.count) {
        let transfer = PresignedTransferV2 {
            sender,
            recipient: terms.recipient,
            lane_id: terms.lane_id,
            lane_seq: terms.first_lane_seq + i,
            amount: terms.amount,
            fee: terms.fee,
            not_before_unix: terms.first_not_before_unix + terms.interval_secs * i,
        };
        let (pubkey, sig) = transfer.sign_offline(chain, master_seed)?;
        payments.push(SignedPresignedTransferV2 {
            transfer,
            pubkey,
            sig,
        });
    }
    debug_assert_eq!(payments.last().map(|p| p.transfer.lane_seq), Some(last_seq));
    Ok(SubscriptionSchedule { payments })
}

/// Checks a schedule someone handed over, as the recipient should before relying on it: every
/// payment is signed by one sender, pays `recipient` the same amount on one lane, the sequence
/// numbers are consecutive and no payment is valid earlier than the one before it. Returns the
/// sender.
pub fn verify_subscription_schedule(
    chain: &ChainDomain,
    codes: &[&str],
    recipient: &Address,
) -> Result<Address, &'static str> {
    let mut parsed = Vec::with_capacity(codes.len());
    for code in codes {
        parsed.push(
            SignedPresignedTransferV2::parse(chain, code)
                .ok_or("a payment's code is malformed or its signature is wrong")?,
        );
    }
    let first = parsed.first().ok_or("the schedule is empty")?.clone();
    if parsed.len() > MAX_SCHEDULE_PAYMENTS as usize {
        return Err("a subscription holds 1 to 120 payments");
    }
    let mut prev: Option<&PresignedTransferV2> = None;
    for p in &parsed {
        let t = &p.transfer;
        if t.sender != first.transfer.sender
            || p.pubkey != first.pubkey
            || t.recipient != *recipient
            || t.lane_id != first.transfer.lane_id
            || t.amount != first.transfer.amount
            || t.fee != first.transfer.fee
            || t.amount.is_zero()
        {
            return Err("the payments don't all belong to one subscription to you");
        }
        if let Some(q) = prev
            && (q.lane_seq.checked_add(1) != Some(t.lane_seq)
                || t.not_before_unix < q.not_before_unix)
        {
            return Err("the payments are not in order");
        }
        prev = Some(t);
    }
    Ok(first.transfer.sender)
}

/// Formats a pay button (`xcr-pay-button-v1`): JSON a website serves and a wallet opens, shows
/// and pays. See [`crate::merchant_checkout::PayButton`].
pub fn format_pay_button_json(target: &str, amount_xcr: &str, label: &str) -> String {
    crate::merchant_checkout::PayButton::standard(target, amount_xcr, label).to_json()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terms(seed: &[u8; 32], count: u32) -> (Address, SubscriptionTerms) {
        (
            crate::wallet_keys::account_keypair(seed).address(),
            SubscriptionTerms {
                recipient: Address::from_bytes([0x88; 32]),
                lane_id: 4_000,
                first_lane_seq: 0,
                amount: Amount::from_credits(9).unwrap(),
                fee: Amount::from_bits(500),
                first_not_before_unix: 1_900_000_000,
                interval_secs: 30 * 86_400,
                count,
            },
        )
    }

    #[test]
    fn pay_button_json_schema_format() {
        let pay_button = format_pay_button_json("@alice.xcr", "5.00", "Coffee");
        assert!(pay_button.contains(r#""schema":"xcr-pay-button-v1""#));
    }

    #[test]
    fn subscription_schedule_is_consecutive_and_increasing() {
        let seed = [0x21; 32];
        let (sender, tm) = terms(&seed, 4);
        let s = presign_subscription_schedule(&crate::TEST_CHAIN, &seed, &tm).unwrap();
        assert_eq!(s.payments.len(), 4);
        for (i, p) in s.payments.iter().enumerate() {
            let i = i as u64;
            assert_eq!(p.transfer.sender, sender);
            assert_eq!(p.transfer.recipient, tm.recipient);
            assert_eq!(p.transfer.lane_id, 4_000);
            assert_eq!(p.transfer.lane_seq, i);
            assert_eq!(p.transfer.not_before_unix, 1_900_000_000 + i * 30 * 86_400);
            assert_eq!(p.transfer.amount, tm.amount);
            assert!(crate::lanes::verify_lane_sig(
                &p.pubkey,
                &sender,
                &p.transfer.signing_digest(&crate::TEST_CHAIN),
                &p.sig
            ));
        }
        assert_eq!(s.cancel_seq(), Some(4));
        assert_eq!(
            s.total_with_fees(),
            Some(Amount::from_bits(
                4 * (9 * xcr_primitives::BITS_PER_CREDIT + 500)
            ))
        );
        let codes = s.codes();
        let refs: Vec<&str> = codes.iter().map(String::as_str).collect();
        assert_eq!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &refs, &tm.recipient),
            Ok(sender)
        );
        // Meant for someone else.
        assert!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &refs, &Address::from_bytes([1; 32]))
                .is_err()
        );
        // A payment left out, or two swapped, is noticed.
        assert!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &[refs[0], refs[2]], &tm.recipient)
                .is_err()
        );
        assert!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &[refs[1], refs[0]], &tm.recipient)
                .is_err()
        );
        assert!(verify_subscription_schedule(&crate::TEST_CHAIN, &[], &tm.recipient).is_err());
        // A payment from another schedule (other amount) is noticed.
        let mut other = tm;
        other.amount = Amount::from_credits(10).unwrap();
        other.first_lane_seq = 1;
        let o = presign_subscription_schedule(&crate::TEST_CHAIN, &seed, &other)
            .unwrap()
            .codes();
        assert!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &[refs[0], &o[0]], &tm.recipient)
                .is_err()
        );
        // A payment signed by someone else is noticed.
        let mut theirs = tm;
        theirs.first_lane_seq = 1;
        let x = presign_subscription_schedule(&crate::TEST_CHAIN, &[0x22; 32], &theirs)
            .unwrap()
            .codes();
        assert!(
            verify_subscription_schedule(&crate::TEST_CHAIN, &[refs[0], &x[0]], &tm.recipient)
                .is_err()
        );
        // A schedule that starts on a used lane carries on from the lane's number.
        let mut later = tm;
        later.first_lane_seq = 17;
        later.count = 2;
        let l = presign_subscription_schedule(&crate::TEST_CHAIN, &seed, &later).unwrap();
        assert_eq!(l.payments[1].transfer.lane_seq, 18);
        assert_eq!(l.cancel_seq(), Some(19));
    }

    #[test]
    fn subscription_schedule_refuses_bad_terms_without_overflow() {
        let seed = [0x21; 32];
        let (sender, good) = terms(&seed, 2);
        let bad = |f: &dyn Fn(&mut SubscriptionTerms)| {
            let mut t = good;
            f(&mut t);
            presign_subscription_schedule(&crate::TEST_CHAIN, &seed, &t).is_err()
        };
        assert!(bad(&|t| t.count = 0));
        assert!(bad(&|t| t.count = MAX_SCHEDULE_PAYMENTS + 1));
        assert!(bad(&|t| t.interval_secs = 0));
        assert!(bad(&|t| t.amount = Amount::ZERO));
        assert!(bad(&|t| t.lane_id = 0));
        assert!(bad(&|t| t.lane_id = 10_001));
        assert!(bad(&|t| t.recipient = sender));
        assert!(bad(&|t| t.first_lane_seq = u64::MAX));
        assert!(bad(&|t| t.first_lane_seq = MAX_LANE_ADVANCE_SEQ - 1));
        assert!(bad(&|t| t.first_not_before_unix = u64::MAX));
        assert!(bad(&|t| t.interval_secs = u64::MAX));
        assert!(bad(&|t| t.amount = Amount::from_bits(u128::MAX)));
        assert!(bad(&|t| t.amount = Amount::from_bits(u128::MAX / 2)));
        assert!(!bad(&|t| t.first_lane_seq = MAX_LANE_ADVANCE_SEQ - 2));
    }
}
