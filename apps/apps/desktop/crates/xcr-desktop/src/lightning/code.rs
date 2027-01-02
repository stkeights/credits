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

//! The code a payer sends to the person with Lightning, and that person's check of the
//! lock it names before they pay.

use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{hex_decode_array, verify_htlc_preimage};
use xcr_wallet::atomic_swaps::HtlcView;

use super::{
    CODE_PREFIX, Invoice, MAKER_MIN_SECS, MAKER_WARN_SECS, MAX_CODE_LEN, MAX_INVOICE_LEN,
    span_words,
};

/// What a payer's code names: the lock on the Credits chain, the XCR it holds, and the
/// invoice it pays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockCode {
    pub escrow_id: Hash32,
    pub xcr: Amount,
    /// The invoice, lower case.
    pub invoice: String,
}

/// Why a code was refused.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeError {
    NotACode,
    Damaged,
}

impl CodeError {
    pub fn words(self) -> &'static str {
        match self {
            Self::NotACode => {
                "That isn't a code for paying a Lightning invoice. Ask the person you're paying for to copy it again from Credits."
            }
            Self::Damaged => {
                "That code is incomplete or damaged. Ask them to copy it again, or scan it."
            }
        }
    }
}

/// `xcrlnpay1_<lock, 64 hex>_<XCR in bits>_<invoice>`. Every part is letters and digits, so
/// the code survives a text message, and an invoice never contains `_`.
pub fn encode_code(c: &LockCode) -> String {
    format!(
        "{CODE_PREFIX}{}_{}_{}",
        c.escrow_id.to_hex(),
        c.xcr.bits(),
        c.invoice
    )
}

/// Reads a code. Spaces and line breaks around it are ignored; anything else that isn't
/// exactly such a code is refused, never half-read.
pub fn parse_code(text: &str) -> Result<LockCode, CodeError> {
    let t = text.trim();
    let rest = match t.get(..CODE_PREFIX.len()) {
        Some(p) if p.eq_ignore_ascii_case(CODE_PREFIX) => &t[CODE_PREFIX.len()..],
        _ => return Err(CodeError::NotACode),
    };
    if t.len() > MAX_CODE_LEN {
        return Err(CodeError::Damaged);
    }
    let mut parts = rest.split('_');
    let (Some(id), Some(bits), Some(invoice), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(CodeError::Damaged);
    };
    let escrow_id = (id.len() == 64)
        .then(|| hex_decode_array::<32>(id))
        .flatten()
        .map(Hash32)
        .ok_or(CodeError::Damaged)?;
    let bits: u128 = (!bits.starts_with('+'))
        .then(|| bits.parse().ok())
        .flatten()
        .filter(|b| *b > 0)
        .ok_or(CodeError::Damaged)?;
    let invoice = invoice.to_ascii_lowercase();
    if invoice.is_empty()
        || invoice.len() > MAX_INVOICE_LEN
        || !invoice.starts_with("ln")
        || !invoice.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(CodeError::Damaged);
    }
    Ok(LockCode {
        escrow_id,
        xcr: Amount::from_bits(bits),
        invoice,
    })
}

// ------------------------------------------------------------------------------------------
// The person with Lightning: checking a lock before paying
// ------------------------------------------------------------------------------------------

/// What the Credits network says about a code's lock, for the person with Lightning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MakerCheck {
    /// No such lock on the network (yet).
    NotFound,
    /// The lock pays someone else.
    NotForYou,
    /// The lock isn't tied to this invoice: paying the invoice wouldn't unlock it.
    WrongHash,
    /// The lock holds another amount than the code says.
    WrongAmount { on_chain: Amount },
    /// Already claimed.
    AlreadyClaimed,
    /// The time limit passed: the XCR is going, or went, back to the payer.
    TooLate,
    /// The invoice itself can no longer be paid.
    InvoiceExpired,
    /// Less than [`MAKER_MIN_SECS`] left.
    TooLittleTime { left_secs: u64 },
    /// Safe to pay. `hurry` when less than [`MAKER_WARN_SECS`] is left.
    Ready {
        payer: Address,
        expiry_unix: u64,
        hurry: bool,
    },
}

impl MakerCheck {
    /// Why not to pay, in words, or `None` when it's safe.
    pub fn refusal(&self) -> Option<String> {
        Some(match self {
            Self::NotFound => String::from(
                "This lock isn't on the Credits network this phone uses. If they only just locked it, wait a minute and check again. Don't pay until it shows.",
            ),
            Self::NotForYou => String::from(
                "This lock pays a different wallet, not this one. Don't pay the invoice: you couldn't claim the XCR.",
            ),
            Self::WrongHash => String::from(
                "This lock isn't tied to this invoice, so paying it wouldn't let you claim the XCR. Don't pay.",
            ),
            Self::WrongAmount { on_chain } => format!(
                "The lock holds {}, not what the code says. Don't pay until you both agree.",
                on_chain.format_display()
            ),
            Self::AlreadyClaimed => String::from("This lock was already claimed. Don't pay."),
            Self::TooLate => String::from(
                "This lock's time limit has passed, so the XCR goes back to them. Don't pay.",
            ),
            Self::InvoiceExpired => String::from("This invoice has run out. Don't pay."),
            Self::TooLittleTime { left_secs } => format!(
                "Only {} left before the XCR goes back to them: too little to pay and claim safely. Don't pay; ask them for a new invoice and lock.",
                span_words(*left_secs)
            ),
            Self::Ready { .. } => return None,
        })
    }
}

/// Checks the lock a code names against the network's list of locks, for the wallet `me`.
pub fn check_lock(
    code: &LockCode,
    inv: &Invoice,
    htlcs: &[HtlcView],
    me: &Address,
    now: u64,
) -> MakerCheck {
    let Some(h) = htlcs.iter().find(|h| h.escrow_id == code.escrow_id) else {
        return MakerCheck::NotFound;
    };
    if h.recipient != *me {
        return MakerCheck::NotForYou;
    }
    if h.hashlock != inv.payment_hash {
        return MakerCheck::WrongHash;
    }
    if h.amount != code.xcr {
        return MakerCheck::WrongAmount { on_chain: h.amount };
    }
    match h.status {
        HtlcView::OPEN => {}
        HtlcView::CLAIMED => return MakerCheck::AlreadyClaimed,
        _ => return MakerCheck::TooLate,
    }
    if now >= h.expiry_unix {
        return MakerCheck::TooLate;
    }
    if inv.expires_unix <= now {
        return MakerCheck::InvoiceExpired;
    }
    let left_secs = h.expiry_unix - now;
    if left_secs < MAKER_MIN_SECS {
        return MakerCheck::TooLittleTime { left_secs };
    }
    MakerCheck::Ready {
        payer: h.sender,
        expiry_unix: h.expiry_unix,
        hurry: left_secs < MAKER_WARN_SECS,
    }
}

/// The payment proof a Lightning wallet shows after paying (the preimage): 64 hex characters.
/// Spaces inside and `0x` in front are ignored.
pub fn parse_preimage(text: &str) -> Option<[u8; 32]> {
    let t: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let t = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(&t);
    if t.len() != 64 {
        return None;
    }
    hex_decode_array::<32>(&t.to_ascii_lowercase())
}

/// Whether `preimage` is the proof for `payment_hash` (its SHA-256).
pub fn proof_fits(preimage: &[u8; 32], payment_hash: &Hash32) -> bool {
    verify_htlc_preimage(preimage, payment_hash)
}
