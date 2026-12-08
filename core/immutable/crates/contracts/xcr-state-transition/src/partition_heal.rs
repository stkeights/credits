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

//! Partition heal for an offline allowance (`docs/LONG_TERM_SUSTAINABILITY.md` #26).
//!
//! After a long split, each side may have recorded offline spends the other has not seen.
//! [`apply_partition_heal`] asks [`merge_offline_allowances`] whether those spends fit in the
//! one allowance. It returns the allowance record both sides can keep. It does not credit an
//! account, burn a fee, or write the ledger. Short partitions are not handled here.

use xcr_primitives::Amount;
use xcr_state::offline_allowances::{
    MAX_STORED_OFFLINE_CLAIMS, OfflineAllowanceMergeReject, OfflineAllowancePartition,
    OfflineAllowanceSpend, StoredOfflineAllowance, StoredOfflineClaim, merge_offline_allowances,
};

const _: () = assert!(
    xcr_state::offline_allowances::MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS
        == xcr_consensus::rules::MAX_OFFLINE_ALLOWANCE_AT_GENESIS_BITS
);

/// The allowance both sides of a long partition can keep.
///
/// On success the claims are the distinct spends, sorted by payment id, with `paid_out` equal
/// to what those claims say was paid. Account balances are left untouched: a node that adopts
/// the result writes this allowance itself.
pub fn apply_partition_heal(
    local: &StoredOfflineAllowance,
    remote: &StoredOfflineAllowance,
) -> Result<StoredOfflineAllowance, OfflineAllowanceMergeReject> {
    if local.allowance_id != remote.allowance_id
        || local.owner != remote.owner
        || local.owner_pubkey != remote.owner_pubkey
        || local.amount != remote.amount
        || local.pay_until_unix != remote.pay_until_unix
        || local.claims_until_unix != remote.claims_until_unix
        || local.closed != remote.closed
    {
        return Err(OfflineAllowanceMergeReject::AllowanceMismatch);
    }
    let merged = merge_offline_allowances(&partition_of(local), &partition_of(remote))?;
    let claims = union_claims(&local.claims, &remote.claims)?;
    let mut paid = 0u128;
    let mut spent = 0u128;
    for claim in &claims {
        paid = paid.saturating_add(u128::from(claim.paid.bits()));
        spent = spent.saturating_add(u128::from(claim.amount.bits()));
    }
    let Ok(paid_bits) = u64::try_from(paid) else {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    };
    if spent != u128::from(merged.spent_bits) || paid_bits > local.amount.bits() {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    }
    Ok(StoredOfflineAllowance {
        allowance_id: local.allowance_id,
        owner: local.owner,
        owner_pubkey: local.owner_pubkey,
        amount: local.amount,
        pay_until_unix: local.pay_until_unix,
        claims_until_unix: local.claims_until_unix,
        paid_out: Amount::from_bits(paid_bits),
        double_spent: local.double_spent || remote.double_spent,
        closed: local.closed,
        claims,
    })
}

fn partition_of(allowance: &StoredOfflineAllowance) -> OfflineAllowancePartition {
    OfflineAllowancePartition {
        allowance_bits: allowance.amount.bits(),
        spends: allowance
            .claims
            .iter()
            .map(|claim| OfflineAllowanceSpend {
                nonce: claim.counter,
                payment_id: claim.payment_id,
                amount_bits: claim.amount.bits(),
            })
            .collect(),
    }
}

/// Distinct claims, sorted by payment id. The same claim on both sides is kept once. The same
/// payment id with different fields is a nonce reused for a different spend.
fn union_claims(
    local: &[StoredOfflineClaim],
    remote: &[StoredOfflineClaim],
) -> Result<Vec<StoredOfflineClaim>, OfflineAllowanceMergeReject> {
    let mut all: Vec<StoredOfflineClaim> = local.iter().chain(remote.iter()).cloned().collect();
    all.sort_by_key(|claim| claim.payment_id);
    let mut out: Vec<StoredOfflineClaim> = Vec::with_capacity(all.len());
    for claim in all {
        if let Some(prev) = out.last()
            && prev.payment_id == claim.payment_id
        {
            if prev == &claim {
                continue;
            }
            return Err(OfflineAllowanceMergeReject::NonceReuse);
        }
        out.push(claim);
    }
    if out.len() > MAX_STORED_OFFLINE_CLAIMS {
        return Err(OfflineAllowanceMergeReject::OverAllowance);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{Address, Amount, Hash32};
    use xcr_state::offline_allowances::{CLAIM_PAID, OfflineAllowanceMergeReject};

    use super::*;

    fn claim(nonce: u32, amount_bits: u64, payment: u8) -> StoredOfflineClaim {
        StoredOfflineClaim {
            payment_id: Hash32::from_bytes([payment; 32]),
            recipient: Address::from_bytes([payment; 32]),
            counter: nonce,
            slice_start: Amount::ZERO,
            amount: Amount::from_bits(amount_bits),
            status: CLAIM_PAID,
            paid: Amount::from_bits(amount_bits),
        }
    }

    fn allowance(claims: Vec<StoredOfflineClaim>) -> StoredOfflineAllowance {
        StoredOfflineAllowance {
            allowance_id: Hash32::from_bytes([0x11; 32]),
            owner: Address::from_bytes([0x22; 32]),
            owner_pubkey: PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: Hash32::from_bytes([0x33; 32]),
            },
            amount: Amount::from_bits(100),
            pay_until_unix: 1_000,
            claims_until_unix: 2_000,
            paid_out: Amount::ZERO,
            double_spent: false,
            closed: false,
            claims,
        }
    }

    #[test]
    fn heal_merges_disjoint_claims_and_does_not_apply_balances() {
        let local = allowance(vec![claim(2, 10, 2), claim(1, 40, 1)]);
        let remote = allowance(vec![claim(3, 50, 3)]);
        let merged = apply_partition_heal(&local, &remote).unwrap();
        let swapped = apply_partition_heal(&remote, &local).unwrap();
        assert_eq!(merged, swapped);
        assert_eq!(merged.paid_out, Amount::from_bits(100));
        assert_eq!(merged.amount, local.amount);
        assert!(!merged.double_spent);
        assert_eq!(
            merged.claims.iter().map(|c| c.counter).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(
            merged
                .claims
                .windows(2)
                .all(|pair| pair[0].payment_id < pair[1].payment_id)
        );
    }

    #[test]
    fn heal_rejects_a_reused_nonce() {
        let local = allowance(vec![claim(1, 10, 1)]);
        let remote = allowance(vec![claim(1, 10, 2)]);
        assert_eq!(
            apply_partition_heal(&local, &remote),
            Err(OfflineAllowanceMergeReject::NonceReuse)
        );
    }
}
