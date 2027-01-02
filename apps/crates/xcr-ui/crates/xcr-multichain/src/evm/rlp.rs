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

//! Recursive Length Prefix encoding, as far as transactions need it.

/// Encodes a byte string.
pub fn bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return vec![data[0]];
    }
    let mut out = length_prefix(data.len(), 0x80);
    out.extend_from_slice(data);
    out
}

/// Encodes an unsigned integer: big-endian with no leading zeros, and zero as the empty string.
pub fn uint(value: u128) -> Vec<u8> {
    let be = value.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    bytes(&be[start..])
}

/// Wraps already-encoded items as a list.
pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let len: usize = items.iter().map(Vec::len).sum();
    let mut out = length_prefix(len, 0xc0);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn length_prefix(len: usize, offset: u8) -> Vec<u8> {
    if len < 56 {
        return vec![offset + len as u8];
    }
    let be = (len as u64).to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(7);
    let mut out = vec![offset + 55 + (8 - start) as u8];
    out.extend_from_slice(&be[start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    /// Examples from the Ethereum RLP specification.
    #[test]
    fn specification_examples() {
        assert_eq!(hex::encode(&bytes(b"dog")), "83646f67");
        assert_eq!(hex::encode(&bytes(b"")), "80");
        assert_eq!(hex::encode(&bytes(&[0x0f])), "0f");
        assert_eq!(hex::encode(&bytes(&[0x80])), "8180");
        assert_eq!(hex::encode(&uint(0)), "80");
        assert_eq!(hex::encode(&uint(15)), "0f");
        assert_eq!(hex::encode(&uint(1024)), "820400");
        assert_eq!(hex::encode(&list(&[])), "c0");
        assert_eq!(
            hex::encode(&list(&[bytes(b"cat"), bytes(b"dog")])),
            "c88363617483646f67"
        );
        let long = b"Lorem ipsum dolor sit amet, consectetur adipisicing elit";
        let enc = bytes(long);
        assert_eq!(&enc[..2], &[0xb8, 0x38]);
        assert_eq!(&enc[2..], long);
    }
}
