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

//! Matching the fee to the size of the payment: a warning before someone pays a few dollars of
//! network fee on a coffee, with a pointer to the rails that would cost a fraction of a cent.

/// How a fee compares with the payment it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeeLevel {
    /// At most 1% of the payment.
    Fair,
    /// Above 1% and up to 2%: shown, not warned about.
    Noticeable,
    /// Above 2% of the payment, or more than 1.50 on a payment under 25.00.
    High,
}

/// A fee judged against its payment, both in cents of the same currency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeCheck {
    pub level: FeeLevel,
    /// The fee as a share of the payment, in hundredths of a percent. Saturates for a fee many
    /// times the payment.
    pub ratio_bps: u32,
    pub fee_cents: u64,
    pub amount_cents: u64,
}

const NOTICE_BPS: u64 = 100;
const HIGH_BPS: u64 = 200;
const SMALL_PAYMENT_CENTS: u64 = 2500;
const SMALL_PAYMENT_FEE_CENTS: u64 = 150;

pub fn check_fee(amount_cents: u64, fee_cents: u64) -> FeeCheck {
    let ratio = (fee_cents as u128 * 10_000) / (amount_cents.max(1) as u128);
    let ratio_bps = u32::try_from(ratio).unwrap_or(u32::MAX);
    let high = ratio > HIGH_BPS as u128
        || (amount_cents < SMALL_PAYMENT_CENTS && fee_cents > SMALL_PAYMENT_FEE_CENTS);
    let level = if high {
        FeeLevel::High
    } else if ratio > NOTICE_BPS as u128 {
        FeeLevel::Noticeable
    } else {
        FeeLevel::Fair
    };
    FeeCheck {
        level,
        ratio_bps,
        fee_cents,
        amount_cents,
    }
}

impl FeeCheck {
    /// The banner for a high fee, such as: "Network fee is $2.40 AUD (16% of your $15.00
    /// payment). If the recipient accepts XCR, switching would save almost all of it."
    /// `None` unless the fee is high.
    pub fn warning(&self, currency: &str) -> Option<String> {
        if self.level != FeeLevel::High {
            return None;
        }
        let percent = if self.ratio_bps >= 100 {
            format!("{}%", (self.ratio_bps as u64 + 50) / 100)
        } else {
            format!("{}.{:02}%", self.ratio_bps / 100, self.ratio_bps % 100)
        };
        Some(format!(
            "Network fee is {} {currency} ({percent} of your {} payment). If the recipient \
             accepts XCR, switching would save almost all of it.",
            money_in(self.fee_cents, currency),
            money_in(self.amount_cents, currency),
        ))
    }
}

/// The currency symbol for a fiat code (`€` for EUR, `£` for GBP, `$` otherwise).
pub fn currency_symbol(currency: &str) -> &'static str {
    match currency {
        "EUR" => "€",
        "GBP" => "£",
        _ => "$",
    }
}

/// Cents formatted with the symbol for `currency`, e.g. `€12.34`, `£12.34`, `$12.34`.
pub fn money_in(cents: u64, currency: &str) -> String {
    format!(
        "{}{}.{:02}",
        currency_symbol(currency),
        cents / 100,
        cents % 100
    )
}

/// Cents as `$12.34`.
pub fn money(cents: u64) -> String {
    money_in(cents, "USD")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels() {
        assert_eq!(check_fee(10_000, 100).level, FeeLevel::Fair);
        assert_eq!(check_fee(10_000, 101).level, FeeLevel::Noticeable);
        assert_eq!(check_fee(10_000, 200).level, FeeLevel::Noticeable);
        assert_eq!(check_fee(10_000, 201).level, FeeLevel::High);
        // A large payment can carry a fee over 1.50 without a warning.
        assert_eq!(check_fee(100_000, 400).level, FeeLevel::Fair);
        // A payment under 25.00 with a fee over 1.50 always warns.
        assert_eq!(check_fee(2499, 151).level, FeeLevel::High);
        assert_eq!(check_fee(2500, 50).level, FeeLevel::Noticeable);
        assert_eq!(check_fee(0, 0).level, FeeLevel::Fair);
        assert_eq!(check_fee(0, 1).level, FeeLevel::High);
        assert_eq!(check_fee(1, u64::MAX).ratio_bps, u32::MAX);
    }

    #[test]
    fn warning_reads_like_the_example() {
        let c = check_fee(1500, 240);
        assert_eq!(c.ratio_bps, 1600);
        assert_eq!(
            c.warning("AUD").unwrap(),
            "Network fee is $2.40 AUD (16% of your $15.00 payment). If the recipient accepts \
             XCR, switching would save almost all of it."
        );
        assert_eq!(
            c.warning("EUR").unwrap(),
            "Network fee is €2.40 EUR (16% of your €15.00 payment). If the recipient accepts \
             XCR, switching would save almost all of it."
        );
        assert_eq!(
            c.warning("GBP").unwrap(),
            "Network fee is £2.40 GBP (16% of your £15.00 payment). If the recipient accepts \
             XCR, switching would save almost all of it."
        );
        assert_eq!(check_fee(10_000, 50).warning("AUD"), None);
    }
}
