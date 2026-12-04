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

//! Bitcoin and Litecoin addresses: the wallet's own native-SegWit addresses, and every kind of
//! address it can pay.

use zeroize::Zeroize;

use super::params::UtxoParams;
use crate::base58::{self, BITCOIN};
use crate::bech32;
use crate::hash::hash160;

/// The native-SegWit (P2WPKH) address of a compressed public key.
pub fn p2wpkh_address(params: &UtxoParams, public_key: &[u8; 33]) -> String {
    bech32::encode_segwit(params.bech32_hrp, 0, &hash160(public_key))
        .expect("a 20-byte version 0 program is always valid")
}

/// The output script that pays a P2WPKH key hash: `OP_0 <20 bytes>`.
pub fn p2wpkh_script(key_hash: &[u8; 20]) -> Vec<u8> {
    let mut script = vec![0x00, 0x14];
    script.extend_from_slice(key_hash);
    script
}

/// The output script that pays `address`, or `None` when it is not a valid address for this
/// chain and network. Accepts SegWit version 0 (`bc1q…`), Taproot and later versions
/// (`bc1p…`), and legacy Base58 addresses (`1…`, `3…`, `L…`, `M…`).
pub fn script_for_address(params: &UtxoParams, address: &str) -> Option<Vec<u8>> {
    if let Some((version, program)) = bech32::decode_segwit(params.bech32_hrp, address) {
        // OP_0, or OP_1 to OP_16, then a push of the program.
        let opcode = if version == 0 { 0x00 } else { 0x50 + version };
        let mut script = vec![opcode, program.len() as u8];
        script.extend_from_slice(&program);
        return Some(script);
    }
    let payload = base58::decode_check(BITCOIN, address)?;
    if payload.len() != 21 {
        return None;
    }
    let hash = &payload[1..];
    let mut script = Vec::with_capacity(25);
    if payload[0] == params.p2pkh_prefix {
        // OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
        script.extend_from_slice(&[0x76, 0xa9, 0x14]);
        script.extend_from_slice(hash);
        script.extend_from_slice(&[0x88, 0xac]);
    } else if payload[0] == params.p2sh_prefix {
        // OP_HASH160 <20> OP_EQUAL
        script.extend_from_slice(&[0xa9, 0x14]);
        script.extend_from_slice(hash);
        script.push(0x87);
    } else {
        return None;
    }
    Some(script)
}

/// A private key in wallet import format, marked as belonging to a compressed public key.
pub fn to_wif(params: &UtxoParams, private_key: &[u8; 32]) -> String {
    let mut payload = Vec::with_capacity(34);
    payload.push(params.wif_prefix);
    payload.extend_from_slice(private_key);
    payload.push(0x01);
    let out = base58::encode_check(BITCOIN, &payload);
    payload.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::{ChainId, Network};
    use crate::hex;

    fn params(chain: ChainId, network: Network) -> UtxoParams {
        UtxoParams::for_chain(chain, network).unwrap()
    }

    #[test]
    fn scripts_for_every_address_kind() {
        let btc = params(ChainId::Bitcoin, Network::Mainnet);
        let ltc = params(ChainId::Litecoin, Network::Mainnet);
        let cases = [
            (
                &btc,
                "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                "0014751e76e8199196d454941c45d1b3a323f1433bd6",
            ),
            (
                &btc,
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            ),
            (
                &btc,
                "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac",
            ),
            (
                &btc,
                "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
                "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87",
            ),
            (
                &ltc,
                "ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25",
                "00141bda0e2d39758607f3192c9a6d91340e6f2fe068",
            ),
        ];
        for (p, address, script) in cases {
            assert_eq!(
                hex::encode(&script_for_address(p, address).unwrap()),
                script,
                "{address}"
            );
        }
    }

    #[test]
    fn addresses_for_another_chain_or_network_are_refused() {
        let btc = params(ChainId::Bitcoin, Network::Mainnet);
        let ltc = params(ChainId::Litecoin, Network::Mainnet);
        let signet = params(ChainId::Bitcoin, Network::Practice);
        // A Litecoin address must never be paid as Bitcoin, or the reverse.
        assert_eq!(
            script_for_address(&btc, "ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25"),
            None
        );
        assert_eq!(
            script_for_address(&ltc, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            None
        );
        assert_eq!(
            script_for_address(&ltc, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
            None
        );
        assert_eq!(
            script_for_address(&signet, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            None
        );
        assert_eq!(
            script_for_address(&btc, "tb1qe26kwdaskhqq8ud570razgvzuanmtg5emg37ln"),
            None
        );
        assert_eq!(script_for_address(&btc, "not an address"), None);
    }
}
