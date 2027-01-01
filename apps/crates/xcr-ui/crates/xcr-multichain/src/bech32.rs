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

//! Bech32 (BIP-173) and Bech32m (BIP-350) segregated-witness addresses.

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> impl Iterator<Item = u8> + '_ {
    hrp.bytes()
        .map(|c| c >> 5)
        .chain(std::iter::once(0))
        .chain(hrp.bytes().map(|c| c & 31))
}

/// Regroups bits. `pad` adds zero bits to fill the last group (encoding); without it, leftover
/// bits must be zero padding shorter than one input group (decoding).
fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let max = (1u32 << to) - 1;
    let mut out = Vec::with_capacity(data.len() * from as usize / to as usize + 1);
    for &v in data {
        if (v as u32) >> from != 0 {
            return None;
        }
        acc = (acc << from) | v as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & max) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & max) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & max) != 0 {
        return None;
    }
    Some(out)
}

/// Encodes a 20-byte SegWit version 0 (P2WPKH) witness program as a Bech32 address.
///
/// A 20-byte program divides into 32 exact 5-bit groups with no padding, so encoding is
/// infallible for every valid HRP.
pub fn encode_segwit_v0_20(hrp: &str, program: &[u8; 20]) -> String {
    let mut data = [0u8; 33];
    data[0] = 0; // witness version 0
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut idx = 1;
    for &byte in program {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data[idx] = ((acc >> bits) & 31) as u8;
            idx += 1;
        }
    }
    let pm = polymod(hrp_expand(hrp).chain(data.iter().copied()).chain([0u8; 6])) ^ BECH32_CONST;
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in data {
        out.push(CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        out.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    out
}

/// Encodes a witness program as an address: Bech32 for version 0, Bech32m for 1 to 16.
pub fn encode_segwit(hrp: &str, version: u8, program: &[u8]) -> Option<String> {
    if !valid_program(version, program) {
        return None;
    }
    let mut data = vec![version];
    data.extend(convert_bits(program, 8, 5, true)?);
    let constant = if version == 0 {
        BECH32_CONST
    } else {
        BECH32M_CONST
    };
    let pm = polymod(hrp_expand(hrp).chain(data.iter().copied()).chain([0u8; 6])) ^ constant;
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in data {
        out.push(CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        out.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    Some(out)
}

/// Decodes an address for the network named by `hrp` into its witness version and program.
/// Rejects mixed case, a wrong network, a bad checksum, and the wrong checksum kind for the
/// version (a version 0 address in Bech32m or a later one in Bech32).
pub fn decode_segwit(hrp: &str, address: &str) -> Option<(u8, Vec<u8>)> {
    if address.len() > 90 || !address.is_ascii() {
        return None;
    }
    let has_lower = address.bytes().any(|c| c.is_ascii_lowercase());
    let has_upper = address.bytes().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return None;
    }
    let lower = address.to_ascii_lowercase();
    let sep = lower.rfind('1')?;
    let (got_hrp, rest) = (&lower[..sep], &lower[sep + 1..]);
    if got_hrp != hrp || rest.len() < 7 {
        return None;
    }
    let data: Vec<u8> = rest
        .bytes()
        .map(|c| CHARSET.iter().position(|&x| x == c).map(|p| p as u8))
        .collect::<Option<_>>()?;
    let constant = polymod(hrp_expand(got_hrp).chain(data.iter().copied()));
    let version = data[0];
    let want = if version == 0 {
        BECH32_CONST
    } else {
        BECH32M_CONST
    };
    if constant != want {
        return None;
    }
    let program = convert_bits(&data[1..data.len() - 6], 5, 8, false)?;
    valid_program(version, &program).then_some((version, program))
}

fn valid_program(version: u8, program: &[u8]) -> bool {
    version <= 16
        && (2..=40).contains(&program.len())
        && (version != 0 || program.len() == 20 || program.len() == 32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn bip173_and_bip350_valid_addresses() {
        // (address, hrp, version, program hex) from the two BIPs' test vectors.
        let cases = [
            (
                "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
                "bc",
                0,
                "751e76e8199196d454941c45d1b3a323f1433bd6",
            ),
            (
                "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
                "tb",
                0,
                "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
            ),
            (
                "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
                "bc",
                1,
                "751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
            ),
            ("BC1SW50QGDZ25J", "bc", 16, "751e"),
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                "bc",
                1,
                "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            ),
        ];
        for (addr, hrp, version, program) in cases {
            let (v, p) = decode_segwit(hrp, addr).unwrap_or_else(|| panic!("{addr}"));
            assert_eq!((v, hex::encode(&p)), (version, program.to_owned()));
            assert_eq!(
                encode_segwit(hrp, v, &p).unwrap(),
                addr.to_ascii_lowercase()
            );
        }
    }

    #[test]
    fn invalid_addresses_are_rejected() {
        for (hrp, addr) in [
            // Wrong network.
            ("bc", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"),
            // Bad checksum.
            ("bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"),
            // Version 0 with a Bech32m checksum.
            ("bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh"),
            // Version 1 with a Bech32 checksum.
            (
                "bc",
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
            ),
            // Mixed case.
            (
                "tb",
                "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
            ),
            // Version 0 program of the wrong length.
            ("bc", "bc1qr508d6qejxtdg4y5r3zarvaryv98gj9p"),
            // Non-zero padding.
            (
                "tb",
                "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv",
            ),
            // Empty data.
            ("bc", "bc1gmk9yu"),
        ] {
            assert_eq!(decode_segwit(hrp, addr), None, "{addr}");
        }
    }
}
