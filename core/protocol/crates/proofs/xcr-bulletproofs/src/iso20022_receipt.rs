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

//! Encrypted `ISO-20022` commercial invoice and travel-rule receipt envelopes (`Iso20022Memo`,
//! `EncryptedIso20022Receipt`).

use xcr_crypto::domain_hash;
use xcr_primitives::{Amount, Hash32};

/// Structured commercial / point-of-sale invoice metadata aligned with ISO 20022 (`remt` / `pacs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iso20022Memo {
    pub message_id: String,
    pub purpose_code: [u8; 4], // e.g., *b"GDDS" (Goods), *b"SALA" (Salary)
    pub jurisdiction: String,
    pub invoice_ref: String,
    pub tax_amount: Amount,
}

impl Iso20022Memo {
    pub fn serialize(&self) -> Vec<u8> {
        let cap = 24 + self.message_id.len() + self.jurisdiction.len() + self.invoice_ref.len();
        let mut out = Vec::with_capacity(cap);
        push_lp_str(&mut out, &self.message_id);
        out.extend_from_slice(&self.purpose_code);
        push_lp_str(&mut out, &self.jurisdiction);
        push_lp_str(&mut out, &self.invoice_ref);
        out.extend_from_slice(&self.tax_amount.bits().to_le_bytes());
        out
    }

    pub fn deserialize(bytes: &[u8]) -> Option<Self> {
        let mut pos = 0usize;
        let message_id = read_lp_str(bytes, &mut pos)?;
        let purpose_end = pos.checked_add(4)?;
        let purpose_code: [u8; 4] = bytes.get(pos..purpose_end)?.try_into().ok()?;
        pos = purpose_end;
        let jurisdiction = read_lp_str(bytes, &mut pos)?;
        let invoice_ref = read_lp_str(bytes, &mut pos)?;
        let tax_end = pos.checked_add(8)?;
        if tax_end != bytes.len() {
            return None;
        }
        let tax_bits = u64::from_le_bytes(bytes.get(pos..tax_end)?.try_into().ok()?);
        Some(Self {
            message_id,
            purpose_code,
            jurisdiction,
            invoice_ref,
            tax_amount: Amount::from_bits(tax_bits),
        })
    }
}

/// End-to-end encrypted ISO-20022 commercial receipt readable strictly via `view_key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedIso20022Receipt {
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub auth_tag: Hash32,
}

impl EncryptedIso20022Receipt {
    pub fn encrypt(memo: &Iso20022Memo, view_key: &[u8; 32], nonce: [u8; 16]) -> Self {
        let mut plain = memo.serialize();
        let ciphertext = xor_keystream(&plain, view_key, &nonce);
        xcr_crypto::zeroize_vec(&mut plain);
        let auth_tag = domain_hash("XCR.ISO20022.MAC.V1", &[view_key, &nonce, &ciphertext]);
        Self {
            nonce,
            ciphertext,
            auth_tag,
        }
    }

    pub fn decrypt(&self, view_key: &[u8; 32]) -> Option<Iso20022Memo> {
        let expected_tag = domain_hash(
            "XCR.ISO20022.MAC.V1",
            &[view_key, &self.nonce, &self.ciphertext],
        );
        if !xcr_crypto::ct_eq_slice(expected_tag.as_bytes(), self.auth_tag.as_bytes()) {
            return None;
        }
        let mut plain = xor_keystream(&self.ciphertext, view_key, &self.nonce);
        let memo = Iso20022Memo::deserialize(&plain);
        xcr_crypto::zeroize_vec(&mut plain);
        memo
    }
}

fn xor_keystream(input: &[u8], key: &[u8; 32], nonce: &[u8; 16]) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    for (block_idx, chunk) in input.chunks(32).enumerate() {
        let ctr = (block_idx as u64).to_le_bytes();
        let mut stream = domain_hash("XCR.ISO20022.ENC.V1", &[key, nonce, &ctr]).0;
        let base = block_idx * 32;
        for (i, &b) in chunk.iter().enumerate() {
            out[base + i] = b ^ stream[i];
        }
        xcr_crypto::zeroize_bytes(&mut stream);
    }
    out
}

fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn read_lp_str(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len_end = pos.checked_add(4)?;
    let len = u32::from_le_bytes(bytes.get(*pos..len_end)?.try_into().ok()?) as usize;
    let str_end = len_end.checked_add(len)?;
    let s = core::str::from_utf8(bytes.get(len_end..str_end)?)
        .ok()?
        .to_owned();
    *pos = str_end;
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialize_rejects_overflowing_string_length_without_wrapping() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 32]);
        assert!(Iso20022Memo::deserialize(&bytes).is_none());
    }
}
