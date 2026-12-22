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

//! Ethereum addresses and the EIP-55 mixed-case checksum. One address serves Ethereum, Base
//! and Arbitrum.

use crate::hash::keccak256;
use crate::hex;

pub type Address = [u8; 20];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressError {
    /// Not `0x` followed by 40 hex digits.
    Malformed,
    /// Mixed-case, but the capitals do not match the EIP-55 checksum: almost certainly a
    /// mistyped or altered address.
    BadChecksum,
}

/// The address of an uncompressed public key (`0x04 || X || Y`).
pub fn from_public_key(uncompressed: &[u8; 65]) -> Address {
    let mut out = [0u8; 20];
    out.copy_from_slice(&keccak256(&uncompressed[1..])[12..]);
    out
}

/// The address written with its EIP-55 checksum.
pub fn to_checksum(address: &Address) -> String {
    let lower = hex::encode(address);
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = (hash[i / 2] >> (4 * (1 - i % 2))) & 15;
        out.push(if nibble >= 8 {
            c.to_ascii_uppercase()
        } else {
            c
        });
    }
    out
}

/// Reads an address. All-lower-case and all-upper-case hex carry no checksum and are accepted
/// as they are; mixed case must match EIP-55 exactly.
pub fn parse(text: &str) -> Result<Address, AddressError> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .ok_or(AddressError::Malformed)?;
    if digits.len() != 40 {
        return Err(AddressError::Malformed);
    }
    let address: Address = hex::decode_array(digits).ok_or(AddressError::Malformed)?;
    let has_lower = digits.bytes().any(|c| c.is_ascii_lowercase());
    let has_upper = digits.bytes().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper && to_checksum(&address)[2..] != *digits {
        return Err(AddressError::BadChecksum);
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::{ExternalAsset, Network};

    /// The test addresses in EIP-55 itself.
    #[test]
    fn eip55_vectors() {
        for addr in [
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
            "0xde709f2102306220921060314715629080e2fb77",
            "0x27b1fdb04752bbc536007a920d24acb045561c26",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            let parsed = parse(addr).unwrap();
            assert_eq!(to_checksum(&parsed), addr);
        }
    }

    #[test]
    fn rejects_wrong_case_and_shape() {
        assert_eq!(
            parse("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
            Err(AddressError::BadChecksum)
        );
        assert_eq!(
            parse("5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
            Err(AddressError::Malformed)
        );
        assert_eq!(
            parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAe"),
            Err(AddressError::Malformed)
        );
        assert_eq!(
            parse("0xzzAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
            Err(AddressError::Malformed)
        );
        assert!(parse("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").is_ok());
    }

    /// Every pinned token contract is written with a valid checksum, so a single wrong
    /// character in the registry fails the build's tests.
    #[test]
    fn pinned_contracts_have_valid_checksums() {
        let mut seen = 0;
        for asset in ExternalAsset::ALL {
            for network in [Network::Mainnet, Network::Practice] {
                if let Some(id) = asset.token_id(network).filter(|_| asset.chain().is_evm()) {
                    let parsed = parse(id).unwrap_or_else(|e| panic!("{id}: {e:?}"));
                    assert_eq!(to_checksum(&parsed), id);
                    seen += 1;
                }
            }
        }
        assert_eq!(seen, 7);
    }
}
