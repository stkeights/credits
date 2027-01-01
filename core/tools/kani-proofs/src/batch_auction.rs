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

//! Target 4: `clear_uniform_price_batch_auction` (exact bid/ask conservation, limit-price
//! enforcement, permutation invariance, zero overflow).

use xcr_contracts::order_book::{BatchAuctionOrder, clear_uniform_price_batch_auction};

/// Verifies conservation, per-order cap, limit-price enforcement, checked notional non-overflow,
/// and order-permutation invariance for `clear_uniform_price_batch_auction`.
pub fn check_batch_auction_invariants(orders: &[BatchAuctionOrder]) {
    let res = match clear_uniform_price_batch_auction(orders) {
        Ok(r) => r,
        Err(_) => return,
    };

    let mut bid_filled = 0u128;
    let mut ask_filled = 0u128;
    for fill in &res.fills {
        assert!(fill.filled_units > 0);
        assert_eq!(fill.clearing_price_bits, res.clearing_price_bits);
        assert!(fill.checked_notional_bits().is_some());
        let orig = orders
            .iter()
            .find(|o| o.order_id == fill.order_id)
            .expect("every fill must reference an input order");
        assert_eq!(orig.owner, fill.owner);
        assert_eq!(orig.is_bid, fill.is_bid);
        assert!(fill.filled_units <= orig.units);
        if fill.is_bid {
            assert!(orig.limit_price_bits >= res.clearing_price_bits);
            bid_filled = bid_filled
                .checked_add(fill.filled_units)
                .expect("bid filled sum must not overflow");
        } else {
            assert!(orig.limit_price_bits <= res.clearing_price_bits);
            ask_filled = ask_filled
                .checked_add(fill.filled_units)
                .expect("ask filled sum must not overflow");
        }
    }
    assert_eq!(bid_filled, res.total_matched_units);
    assert_eq!(ask_filled, res.total_matched_units);
    assert!(res.total_notional_bits().is_some());

    // Reversed input permutation must yield bit-for-bit identical clearing outcome.
    let reversed: Vec<BatchAuctionOrder> = orders.iter().rev().cloned().collect();
    let rev_res = clear_uniform_price_batch_auction(&reversed)
        .expect("reversed permutation of valid orders must also succeed");
    assert_eq!(rev_res, res);
}

#[cfg(kani)]
mod kani_harnesses {
    use super::*;
    use xcr_primitives::{Address, Hash32};

    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_batch_auction_conservation_4_orders() {
        let mut orders = Vec::with_capacity(4);
        for i in 0u8..4 {
            let is_bid: bool = kani::any();
            let units: u32 = kani::any();
            let price: u32 = kani::any();
            kani::assume(units > 0 && units <= 10_000);
            kani::assume(price > 0 && price <= 10_000);
            let mut id = [0u8; 32];
            id[0] = i + 1;
            let mut owner = [0u8; 32];
            owner[0] = i + 10;
            orders.push(BatchAuctionOrder {
                order_id: Hash32(id),
                owner: Address::from_bytes(owner),
                is_bid,
                units: u128::from(units),
                limit_price_bits: u128::from(price),
                fee_bits: 0,
            });
        }
        check_batch_auction_invariants(&orders);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::{Address, Hash32};

    fn mk_order(id: u8, is_bid: bool, units: u128, price: u128) -> BatchAuctionOrder {
        let mut h = [0u8; 32];
        h[0] = id;
        let mut a = [0u8; 32];
        a[0] = id;
        BatchAuctionOrder {
            order_id: Hash32(h),
            owner: Address::from_bytes(a),
            is_bid,
            units,
            limit_price_bits: price,
            fee_bits: 0,
        }
    }

    #[test]
    fn exhaustive_small_books_and_overflow_rejection() {
        let prices = [10u128, 20, 30];
        let units = [1u128, 3, 7];
        for &bp1 in &prices {
            for &bp2 in &prices {
                for &ap1 in &prices {
                    for &ap2 in &prices {
                        for &u in &units {
                            let book = [
                                mk_order(1, true, u, bp1),
                                mk_order(2, true, u + 2, bp2),
                                mk_order(3, false, u + 1, ap1),
                                mk_order(4, false, u + 3, ap2),
                            ];
                            check_batch_auction_invariants(&book);
                        }
                    }
                }
            }
        }

        // Extreme overflow-inducing orders must reject cleanly without panic.
        let overflow_book = [
            mk_order(1, true, u128::MAX, u128::MAX),
            mk_order(2, false, u128::MAX, 1),
        ];
        assert!(clear_uniform_price_batch_auction(&overflow_book).is_err());

        let vol_overflow = [
            mk_order(1, true, u128::MAX, 1),
            mk_order(2, true, 1, 1),
            mk_order(3, false, 1, 1),
        ];
        assert!(clear_uniform_price_batch_auction(&vol_overflow).is_err());
    }
}
