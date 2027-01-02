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

//! Base58 and Base58Check for Bitcoin and Litecoin.

use zeroize::Zeroize;

use crate::hash::sha256d;

pub const BITCOIN: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
pub const RIPPLE: &[u8; 58] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

pub fn encode(alphabet: &[u8; 58], data: &[u8]) -> String {
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    // Base-58 digits, least significant first.
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 138 / 100 + 1);
    for &byte in &data[zeros..] {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    for _ in 0..zeros {
        out.push(alphabet[0] as char);
    }
    for &d in digits.iter().rev() {
        out.push(alphabet[d as usize] as char);
    }
    digits.zeroize();
    out
}

/// The longest text [`decode`] reads. Nothing this wallet decodes comes close: an address is
/// at most 47 characters and an extended key 112.
pub const MAX_DECODE_CHARS: usize = 128;

/// Decodes `text`, or `None` if it has a character outside `alphabet` or is longer than
/// [`MAX_DECODE_CHARS`]. Decoding takes time that grows with the square of the length, and the
/// text is often a stranger's (a scanned code, the clipboard), so the length is capped: a
/// 200,000-character paste would otherwise freeze the screen for half a minute.
pub fn decode(alphabet: &[u8; 58], text: &str) -> Option<Vec<u8>> {
    if text.len() > MAX_DECODE_CHARS {
        return None;
    }
    let zeros = text.bytes().take_while(|&c| c == alphabet[0]).count();
    // Bytes, least significant first.
    let mut bytes: Vec<u8> = Vec::with_capacity(text.len());
    for c in text.bytes().skip(zeros) {
        let mut carry = alphabet.iter().position(|&a| a == c)? as u32;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push(carry as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}

/// Appends the four-byte double-SHA-256 checksum and encodes.
pub fn encode_check(alphabet: &[u8; 58], payload: &[u8]) -> String {
    let mut data = payload.to_vec();
    data.extend_from_slice(&sha256d(payload)[..4]);
    let out = encode(alphabet, &data);
    data.zeroize();
    out
}

/// Decodes and returns the payload only when its checksum is right.
pub fn decode_check(alphabet: &[u8; 58], text: &str) -> Option<Vec<u8>> {
    let mut data = decode(alphabet, text)?;
    if data.len() < 4 {
        data.zeroize();
        return None;
    }
    let mut sum = data.split_off(data.len() - 4);
    let ok = sha256d(&data)[..4] == sum[..];
    sum.zeroize();
    if ok {
        Some(data)
    } else {
        data.zeroize();
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn bitcoin_vectors() {
        assert_eq!(encode(BITCOIN, b"Hello World!"), "2NEpo7TZRRrLZSi2U");
        assert_eq!(
            decode(BITCOIN, "2NEpo7TZRRrLZSi2U").unwrap(),
            b"Hello World!"
        );
        assert_eq!(encode(BITCOIN, &[0, 0, 0x28, 0x7f, 0xb4, 0xcd]), "11233QC4");
        assert_eq!(
            decode(BITCOIN, "11233QC4").unwrap(),
            [0, 0, 0x28, 0x7f, 0xb4, 0xcd]
        );
        assert_eq!(encode(BITCOIN, &[]), "");
        assert_eq!(decode(BITCOIN, "0OIl"), None);
    }

    #[test]
    fn text_longer_than_anything_real_is_refused_before_the_slow_part() {
        // The longest things decoded here: a 64-byte signature or key pair, an extended key.
        let longest = encode(BITCOIN, &[0xff; 82]);
        assert!(longest.len() <= MAX_DECODE_CHARS, "{}", longest.len());
        assert_eq!(decode(BITCOIN, &longest).unwrap(), [0xff; 82]);
        assert!(decode(BITCOIN, &"z".repeat(MAX_DECODE_CHARS)).is_some());
        assert_eq!(decode(BITCOIN, &"z".repeat(MAX_DECODE_CHARS + 1)), None);
        // A pasted wall of text comes back at once instead of after half a minute.
        let started = std::time::Instant::now();
        for alphabet in [BITCOIN, RIPPLE] {
            assert_eq!(decode(alphabet, &"z".repeat(1_000_000)), None);
            assert_eq!(decode_check(alphabet, &"r".repeat(1_000_000)), None);
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn check_round_trip_and_tamper() {
        // The address of the Bitcoin genesis block's coinbase output.
        let mut payload = vec![0u8];
        payload.extend(hex::decode("62e907b15cbf27d5425399ebf6f0fb50ebb88f18").unwrap());
        let addr = encode_check(BITCOIN, &payload);
        assert_eq!(addr, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        assert_eq!(decode_check(BITCOIN, &addr).unwrap(), payload);
        assert_eq!(
            decode_check(BITCOIN, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
            None
        );
    }
}
