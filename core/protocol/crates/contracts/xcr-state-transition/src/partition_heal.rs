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

use xcr_state::offline_allowances::{OfflineAllowanceMergeReject, StoredOfflineAllowance};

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
    xcr_state::heal_allowance_replicas(local, remote)
}

#[cfg(test)]
mod tests {
    use xcr_crypto::{PublicKey, SignatureScheme};
    use xcr_primitives::{Address, Amount, Hash32};
    use xcr_state::offline_allowances::{
        CLAIM_PAID, OfflineAllowanceMergeReject, StoredOfflineClaim,
    };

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
