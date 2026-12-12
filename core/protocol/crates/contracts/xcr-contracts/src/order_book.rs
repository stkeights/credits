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

//! **Order book, converting payments and fees paid in tokens.**
//!
//! 1. **Order book (`LimitOrder`):** Makers post `Ask` (sell `asset_id` for `XCR`) or
//!    `Bid` (buy `asset_id` with escrowed `XCR`) orders matched via deterministic price-time
//!    priority at the maker's resting price (**zero EVM sandwich `MEV`**, zero `approve()` drainers).
//! 2. **Converting payments:** pay with token A while the recipient gets exact `XCR`, or token B
//!    (`A -> XCR -> B` across two order books), in one atomic step.
//! 3. **Fee paid in token:** someone holding no `XCR` can still send a token, by offering
//!    `fee_token_units` of it. The offer is sold at the best resting bids to pay the network fee.

use xcr_crypto::{PublicKey, Signature, chain_domain_hash};
use xcr_primitives::{Address, Amount, ChainDomain, Hash32};

/// Signed Layer-1 limit order on the `(asset_id / XCR)` native orderbook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitOrder {
    pub order_id: Hash32,
    pub maker: Address,
    pub maker_pubkey: PublicKey,
    pub asset_id: Hash32,
    /// `true` = Ask (selling `asset_units` for `XCR`), `false` = Bid (buying `asset_units` with `XCR`).
    pub is_sell_asset: bool,
    pub asset_units: u64,
    /// Price per `1` asset unit expressed in `XCR` bits (`1 XCR = 1_000_000 bits`).
    pub price_bits_per_unit: u64,
    pub immediate_or_cancel: bool,
    pub fee: Amount,
    pub salt: [u8; 16],
    pub signature_bytes: Vec<u8>,
}

impl LimitOrder {
    #[allow(clippy::too_many_arguments)]
    pub fn compute_id(
        chain: &ChainDomain,
        maker: &Address,
        asset_id: &Hash32,
        is_sell_asset: bool,
        asset_units: u64,
        price_bits_per_unit: u64,
        immediate_or_cancel: bool,
        fee: Amount,
        salt: &[u8; 16],
    ) -> Hash32 {
        chain_domain_hash(
            "XCR.ORDER_BOOK.ORDER_ID.V2",
            chain,
            &[
                maker.as_bytes(),
                asset_id.as_bytes(),
                &[is_sell_asset as u8],
                &asset_units.to_le_bytes(),
                &price_bits_per_unit.to_le_bytes(),
                &[immediate_or_cancel as u8],
                &fee.bits().to_le_bytes(),
                salt,
            ],
        )
    }

    /// Computes exact total `XCR` bits required for `units * price_bits_per_unit` using `u128` overflow checks.
    pub fn checked_quote_bits(units: u64, price_bits_per_unit: u64) -> Option<u64> {
        let prod = (units as u128).checked_mul(price_bits_per_unit as u128)?;
        u64::try_from(prod).ok()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        chain: &ChainDomain,
        master_seed: &[u8; 32],
        asset_id: Hash32,
        is_sell_asset: bool,
        asset_units: u64,
        price_bits_per_unit: u64,
        immediate_or_cancel: bool,
        fee: Amount,
        salt: [u8; 16],
    ) -> Result<Self, &'static str> {
        if asset_units == 0 || price_bits_per_unit == 0 {
            return Err("asset_units and price_bits_per_unit must be > 0");
        }
        if Self::checked_quote_bits(asset_units, price_bits_per_unit).is_none() {
            return Err("order quote overflows u64 XCR bits");
        }
        let mut kp = crate::keys::account_keypair(master_seed);
        let maker = kp.address();
        let maker_pubkey = kp.public_key();
        let order_id = Self::compute_id(
            chain,
            &maker,
            &asset_id,
            is_sell_asset,
            asset_units,
            price_bits_per_unit,
            immediate_or_cancel,
            fee,
            &salt,
        );
        let signature_bytes = crate::keys::sign_self_contained(&mut kp, order_id.as_bytes());
        Ok(Self {
            order_id,
            maker,
            maker_pubkey,
            asset_id,
            is_sell_asset,
            asset_units,
            price_bits_per_unit,
            immediate_or_cancel,
            fee,
            salt,
            signature_bytes,
        })
    }

    /// Stateless: valid if the account has not rotated its key (`docs/KEY_ROTATION_PLAN.md` §4,
    /// problem 1). A node checks through the ledger with the `_in` form.
    pub fn verify(&self, chain: &ChainDomain) -> bool {
        self.verify_in(&crate::key_rotation::NotRotated, chain)
    }

    /// The same check as the ledger `keys` says: the key must be the one that may act for the account now.
    pub fn verify_in(
        &self,
        keys: &dyn crate::key_rotation::AccountKeys,
        chain: &ChainDomain,
    ) -> bool {
        if self.asset_units == 0
            || self.price_bits_per_unit == 0
            || Self::checked_quote_bits(self.asset_units, self.price_bits_per_unit).is_none()
            || !crate::key_rotation::may_act(keys, &self.maker, &self.maker_pubkey)
        {
            return false;
        }
        let expected = Self::compute_id(
            chain,
            &self.maker,
            &self.asset_id,
            self.is_sell_asset,
            self.asset_units,
            self.price_bits_per_unit,
            self.immediate_or_cancel,
            self.fee,
            &self.salt,
        );
        if expected != self.order_id {
            return false;
        }
        let Some(sig) = Signature::from_bytes(&self.signature_bytes) else {
            return false;
        };
        self.maker_pubkey.verify(self.order_id.as_bytes(), &sig)
    }
}

pub fn order_cancel_digest(chain: &ChainDomain, maker: &Address, order_id: &Hash32) -> Hash32 {
    chain_domain_hash(
        "XCR.ORDER_BOOK.CANCEL.V2",
        chain,
        &[maker.as_bytes(), order_id.as_bytes()],
    )
}

pub fn sign_order_cancel(
    chain: &ChainDomain,
    master_seed: &[u8; 32],
    order_id: &Hash32,
) -> (Address, PublicKey, Vec<u8>) {
    let mut kp = crate::keys::account_keypair(master_seed);
    let maker = kp.address();
    let digest = order_cancel_digest(chain, &maker, order_id);
    let signature_bytes = crate::keys::sign_self_contained(&mut kp, digest.as_bytes());
    (maker, kp.public_key(), signature_bytes)
}

pub use crate::token_payments::{
    converting_payment_digest, sign_converting_payment, sign_token_fee_transfer,
    token_fee_transfer_digest,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dex_limit_order_signature_and_quote_verify() {
        let asset = Hash32::from_bytes([0x44; 32]);
        let ord = LimitOrder::sign_new(
            &crate::TEST_CHAIN,
            &[0x11; 32],
            asset,
            false,
            100,
            25_000,
            false,
            Amount::from_bits(500),
            [1u8; 16],
        )
        .unwrap();
        assert!(ord.verify(&crate::TEST_CHAIN));
        assert_eq!(LimitOrder::checked_quote_bits(100, 25_000), Some(2_500_000));
    }
}
