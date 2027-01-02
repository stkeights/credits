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

//! Choosing which of the wallet's unspent outputs pay for a transaction, and working out the
//! fee and change.
//!
//! Fee rates are whole numbers of smallest units per 1000 vbytes (`sat/kvB`), so 1 sat/vB is
//! `1000` and fractional rates such as 1.5 sat/vB (`1500`) need no floating point. A fee is the
//! rate times the largest virtual size the signed transaction can have, rounded up, so the
//! rate actually paid is never below the rate asked for.

use super::tx::{INPUT_VSIZE, Txid, max_vsize};
use crate::keys::Branch;

/// The lowest fee rate nodes relay by default: 1 smallest unit per vbyte.
pub const MIN_RELAY_FEE_RATE: u64 = 1000;

/// Script length of a native-SegWit (P2WPKH) output, the kind the wallet's change uses.
pub const P2WPKH_SCRIPT_LEN: usize = 22;

/// How many combinations the changeless search looks at before giving up.
const BNB_MAX_TRIES: u32 = 100_000;

/// One unspent output the wallet can sign for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Utxo {
    pub txid: Txid,
    pub vout: u32,
    /// Smallest units.
    pub value: u64,
    /// Which of the wallet's addresses holds it.
    pub branch: Branch,
    pub index: u32,
    /// Whether its transaction is in a block.
    pub confirmed: bool,
}

/// How much to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SendAmount {
    /// Exactly this many smallest units reach the recipient; the fee is on top.
    Exact(u64),
    /// Everything spendable, less the fee. No change.
    All,
}

/// What a payment needs to be planned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub amount: SendAmount,
    /// Length of the recipient's output script.
    pub recipient_script_len: usize,
    /// Length of the change output script.
    pub change_script_len: usize,
    /// Smallest units per 1000 vbytes.
    pub fee_rate: u64,
    /// Outputs below this are not relayed.
    pub dust_limit: u64,
    /// Whether outputs not yet in a block may be spent.
    pub allow_unconfirmed: bool,
}

/// The inputs chosen for a payment and where their value goes.
/// `inputs` total = `amount + change + fee`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selection {
    pub inputs: Vec<Utxo>,
    /// What the recipient gets.
    pub amount: u64,
    pub fee: u64,
    /// What comes back to the wallet; zero means no change output.
    pub change: u64,
    /// The largest virtual size the signed transaction can have; the fee was worked out on it.
    pub max_vsize: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelectError {
    /// Nothing spendable at this fee rate.
    NothingToSpend,
    /// The spendable outputs fall short of the amount plus fee by `missing`.
    InsufficientFunds { missing: u64 },
    /// The recipient would get less than the network relays.
    AmountBelowDust { dust_limit: u64 },
    /// The numbers do not fit in 64 bits.
    Overflow,
}

/// The fee for `vsize` vbytes at `fee_rate`, rounded up.
pub fn fee_for(vsize: u64, fee_rate: u64) -> u64 {
    ((vsize as u128 * fee_rate as u128).div_ceil(1000)).min(u64::MAX as u128) as u64
}

/// What spending one more of the wallet's outputs adds to the fee.
pub fn input_fee(fee_rate: u64) -> u64 {
    fee_for(INPUT_VSIZE, fee_rate)
}

impl Request {
    fn vsize(&self, inputs: usize, with_change: bool) -> u64 {
        if with_change {
            max_vsize(inputs, &[self.recipient_script_len, self.change_script_len])
        } else {
            max_vsize(inputs, &[self.recipient_script_len])
        }
    }

    fn fee(&self, inputs: usize, with_change: bool) -> u64 {
        fee_for(self.vsize(inputs, with_change), self.fee_rate)
    }

    /// The outputs worth spending: allowed by the confirmation rule, and worth more than
    /// they cost to spend. Largest first, then by outpoint so the order is always the same.
    fn candidates(&self, utxos: &[Utxo]) -> Vec<Utxo> {
        let cost = input_fee(self.fee_rate);
        let mut out: Vec<Utxo> = utxos
            .iter()
            .filter(|u| (u.confirmed || self.allow_unconfirmed) && u.value > cost)
            .copied()
            .collect();
        out.sort_by(|a, b| {
            b.value
                .cmp(&a.value)
                .then(a.txid.cmp(&b.txid))
                .then(a.vout.cmp(&b.vout))
        });
        out.dedup_by(|a, b| a.txid == b.txid && a.vout == b.vout);
        out
    }
}

/// Chooses inputs for `request` from `utxos`.
///
/// For an exact amount it first looks for a set that pays the amount and fee with nothing
/// worth returning (Branch and Bound), which makes a smaller transaction and leaves no change
/// to link later payments. Failing that it takes the largest outputs until there is enough,
/// and returns the rest as change. Change too small to relay goes to the fee.
pub fn select_coins(utxos: &[Utxo], request: &Request) -> Result<Selection, SelectError> {
    let pool = request.candidates(utxos);
    if pool.is_empty() {
        return Err(SelectError::NothingToSpend);
    }
    match request.amount {
        SendAmount::All => fill(request, &[], &pool),
        SendAmount::Exact(amount) => {
            if amount < request.dust_limit {
                return Err(SelectError::AmountBelowDust {
                    dust_limit: request.dust_limit,
                });
            }
            if let Some(found) = branch_and_bound(request, &pool, amount) {
                return Ok(found);
            }
            fill(request, &[], &pool)
        }
    }
}

/// Takes all of `fixed`, then outputs from `pool` in order, until the request is covered.
/// For [`SendAmount::All`] it takes everything.
pub(super) fn fill(
    request: &Request,
    fixed: &[Utxo],
    pool: &[Utxo],
) -> Result<Selection, SelectError> {
    let mut inputs: Vec<Utxo> = fixed.to_vec();
    let mut total: u64 = 0;
    for u in &inputs {
        total = total.checked_add(u.value).ok_or(SelectError::Overflow)?;
    }
    let mut rest = pool
        .iter()
        .filter(|p| !fixed.iter().any(|f| f.txid == p.txid && f.vout == p.vout));

    let amount = match request.amount {
        SendAmount::All => {
            for u in rest {
                total = total.checked_add(u.value).ok_or(SelectError::Overflow)?;
                inputs.push(*u);
            }
            if inputs.is_empty() {
                return Err(SelectError::NothingToSpend);
            }
            let fee = request.fee(inputs.len(), false);
            let amount = total.saturating_sub(fee);
            if total < fee || amount < request.dust_limit {
                return Err(SelectError::InsufficientFunds {
                    missing: (fee.saturating_add(request.dust_limit)).saturating_sub(total),
                });
            }
            return Ok(Selection {
                max_vsize: request.vsize(inputs.len(), false),
                inputs,
                amount,
                fee,
                change: 0,
            });
        }
        SendAmount::Exact(amount) => amount,
    };
    if amount < request.dust_limit {
        return Err(SelectError::AmountBelowDust {
            dust_limit: request.dust_limit,
        });
    }

    loop {
        if !inputs.is_empty() {
            let n = inputs.len();
            let with_change = amount
                .checked_add(request.fee(n, true))
                .and_then(|x| x.checked_add(request.dust_limit))
                .ok_or(SelectError::Overflow)?;
            if total >= with_change {
                let fee = request.fee(n, true);
                return Ok(Selection {
                    max_vsize: request.vsize(n, true),
                    inputs,
                    amount,
                    fee,
                    change: total - amount - fee,
                });
            }
            let without_change = amount
                .checked_add(request.fee(n, false))
                .ok_or(SelectError::Overflow)?;
            if total >= without_change {
                // What is left over is too small to relay as change: it goes to the fee.
                return Ok(Selection {
                    max_vsize: request.vsize(n, false),
                    inputs,
                    amount,
                    fee: total - amount,
                    change: 0,
                });
            }
        }
        match rest.next() {
            Some(u) => {
                total = total.checked_add(u.value).ok_or(SelectError::Overflow)?;
                inputs.push(*u);
            }
            None => {
                let needed = amount.saturating_add(request.fee(inputs.len().max(1), false));
                return Err(SelectError::InsufficientFunds {
                    missing: needed.saturating_sub(total),
                });
            }
        }
    }
}

/// Looks for inputs whose total is the amount plus fee, give or take what adding change and
/// later spending it would cost. `pool` is sorted largest first and holds only outputs worth
/// more than they cost to spend, so adding one never lowers the surplus.
fn branch_and_bound(request: &Request, pool: &[Utxo], amount: u64) -> Option<Selection> {
    // Past this surplus, change is the cheaper choice.
    let tolerance = fee_for(
        8 + 1 + request.change_script_len as u64 + INPUT_VSIZE,
        request.fee_rate,
    )
    .max(request.dust_limit);

    // remaining[i] = total value of pool[i..].
    let mut remaining = vec![0u128; pool.len() + 1];
    for i in (0..pool.len()).rev() {
        remaining[i] = remaining[i + 1] + pool[i].value as u128;
    }

    let mut picked: Vec<usize> = Vec::new();
    let mut total: u128 = 0;
    let mut best: Option<(Vec<usize>, u128)> = None;
    let mut next = 0usize;
    let mut tries = 0u32;

    loop {
        tries += 1;
        if tries > BNB_MAX_TRIES {
            break;
        }
        let need = amount as u128 + request.fee(picked.len(), false) as u128;
        let mut backtrack = false;
        if !picked.is_empty() && total >= need {
            let surplus = total - need;
            if surplus <= tolerance as u128 && best.as_ref().is_none_or(|(_, s)| surplus < *s) {
                best = Some((picked.clone(), surplus));
                if surplus == 0 {
                    break;
                }
            }
            // More inputs only add surplus.
            backtrack = true;
        } else if next >= pool.len() || total + remaining[next] < need {
            // Even everything left cannot reach the amount.
            backtrack = true;
        }

        if backtrack {
            // Drop the last pick and carry on from the output after it.
            let Some(last) = picked.pop() else { break };
            total -= pool[last].value as u128;
            next = last + 1;
        } else {
            picked.push(next);
            total += pool[next].value as u128;
            next += 1;
        }
    }

    let (indexes, _) = best?;
    let inputs: Vec<Utxo> = indexes.iter().map(|&i| pool[i]).collect();
    let total: u64 = inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.value))?;
    let fee = total.checked_sub(amount)?;
    Some(Selection {
        max_vsize: request.vsize(inputs.len(), false),
        fee,
        inputs,
        amount,
        change: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utxo(n: u8, value: u64) -> Utxo {
        Utxo {
            txid: [n; 32],
            vout: 0,
            value,
            branch: Branch::Receive,
            index: n as u32,
            confirmed: true,
        }
    }

    fn request(amount: SendAmount, fee_rate: u64) -> Request {
        Request {
            amount,
            recipient_script_len: P2WPKH_SCRIPT_LEN,
            change_script_len: P2WPKH_SCRIPT_LEN,
            fee_rate,
            dust_limit: 546,
            allow_unconfirmed: false,
        }
    }

    fn check(s: &Selection) {
        let total: u64 = s.inputs.iter().map(|u| u.value).sum();
        assert_eq!(total, s.amount + s.change + s.fee);
    }

    #[test]
    fn fees_round_up() {
        assert_eq!(fee_for(141, 1000), 141);
        assert_eq!(fee_for(141, 1500), 212);
        assert_eq!(fee_for(1, 1), 1);
        assert_eq!(fee_for(0, 1000), 0);
        assert_eq!(input_fee(2000), 136);
    }

    /// One input, one output is 110 vbytes; at 10 per vbyte the fee is 1100. An output of
    /// exactly amount + 1100 is spent alone, with no change, even though a bigger one exists.
    #[test]
    fn finds_a_changeless_match() {
        let utxos = [utxo(1, 500_000), utxo(2, 51_100), utxo(3, 20_000)];
        let s = select_coins(&utxos, &request(SendAmount::Exact(50_000), 10_000)).unwrap();
        check(&s);
        assert_eq!(s.inputs, vec![utxo(2, 51_100)]);
        assert_eq!(
            (s.amount, s.fee, s.change, s.max_vsize),
            (50_000, 1100, 0, 110)
        );
    }

    /// Two smaller outputs together match exactly: 2 inputs, 1 output is 178 vbytes.
    #[test]
    fn finds_a_changeless_pair() {
        let utxos = [
            utxo(1, 900_000),
            utxo(2, 40_000),
            utxo(3, 11_780),
            utxo(4, 7_000),
        ];
        let s = select_coins(&utxos, &request(SendAmount::Exact(50_000), 10_000)).unwrap();
        check(&s);
        assert_eq!(s.inputs, vec![utxo(2, 40_000), utxo(3, 11_780)]);
        assert_eq!((s.fee, s.change, s.max_vsize), (1780, 0, 178));
    }

    #[test]
    fn falls_back_to_largest_first_with_change() {
        let utxos = [utxo(1, 30_000), utxo(2, 100_000), utxo(3, 80_000)];
        let s = select_coins(&utxos, &request(SendAmount::Exact(120_000), 2000)).unwrap();
        check(&s);
        assert_eq!(s.inputs, vec![utxo(2, 100_000), utxo(3, 80_000)]);
        // Two inputs, two outputs: 209 vbytes at 2 per vbyte.
        assert_eq!((s.fee, s.max_vsize), (418, 209));
        assert_eq!(s.change, 180_000 - 120_000 - 418);
    }

    /// The surplus is past what a changeless match tolerates, yet after paying for a change
    /// output what is left is under the dust limit: it all goes to the fee.
    #[test]
    fn dust_change_is_folded_into_the_fee() {
        let utxos = [utxo(1, 100_000)];
        let amount = 100_000 - 110 - 560;
        let s = select_coins(&utxos, &request(SendAmount::Exact(amount), 1000)).unwrap();
        check(&s);
        assert_eq!((s.change, s.fee, s.max_vsize), (0, 670, 110));
        assert_eq!(s.amount, amount);
    }

    #[test]
    fn insufficient_funds_says_how_much_is_missing() {
        let utxos = [utxo(1, 10_000), utxo(2, 5_000)];
        // Two inputs, one output: 178 vbytes.
        assert_eq!(
            select_coins(&utxos, &request(SendAmount::Exact(20_000), 1000)),
            Err(SelectError::InsufficientFunds { missing: 5_178 })
        );
        assert_eq!(
            select_coins(&[], &request(SendAmount::Exact(20_000), 1000)),
            Err(SelectError::NothingToSpend)
        );
        assert_eq!(
            select_coins(&utxos, &request(SendAmount::Exact(545), 1000)),
            Err(SelectError::AmountBelowDust { dust_limit: 546 })
        );
    }

    #[test]
    fn send_all_spends_everything_without_change() {
        let utxos = [utxo(1, 10_000), utxo(2, 5_000), utxo(3, 60)];
        let s = select_coins(&utxos, &request(SendAmount::All, 1000)).unwrap();
        check(&s);
        // The 60-unit output costs 68 to spend, so it stays behind.
        assert_eq!(s.inputs.len(), 2);
        assert_eq!((s.amount, s.fee, s.change), (15_000 - 178, 178, 0));

        let tiny = [utxo(1, 700)];
        assert_eq!(
            select_coins(&tiny, &request(SendAmount::All, 2000)),
            Err(SelectError::InsufficientFunds { missing: 66 })
        );
    }

    #[test]
    fn unconfirmed_outputs_need_permission() {
        let mut pending = utxo(1, 100_000);
        pending.confirmed = false;
        let mut req = request(SendAmount::Exact(50_000), 1000);
        assert_eq!(
            select_coins(&[pending], &req),
            Err(SelectError::NothingToSpend)
        );
        req.allow_unconfirmed = true;
        assert_eq!(
            select_coins(&[pending], &req).unwrap().inputs,
            vec![pending]
        );
    }

    /// Many equal outputs make the changeless search hit its limit; it still answers.
    #[test]
    fn search_is_bounded() {
        let utxos: Vec<Utxo> = (0..60).map(|i| utxo(i, 10_000 + (i as u64 % 3))).collect();
        let s = select_coins(&utxos, &request(SendAmount::Exact(155_555), 1000)).unwrap();
        check(&s);
        assert!(s.amount == 155_555);
    }
}
