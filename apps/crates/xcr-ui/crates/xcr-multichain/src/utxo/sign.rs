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

//! Signing the wallet's own native-SegWit (P2WPKH) inputs: the BIP-143 signature hash and an
//! ECDSA signature over it.

use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};

use super::tx::{Transaction, write_varint};
use crate::hash::{hash160, sha256d};

/// Signs every input and output, the only mode the wallet uses.
pub const SIGHASH_ALL: u8 = 0x01;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignError {
    /// No such input.
    InputOutOfRange,
    /// The private key is not a valid secp256k1 key.
    InvalidKey,
    Signing,
}

/// The script BIP-143 signs for a P2WPKH input: the classic pay-to-key-hash script of the
/// same key hash.
pub fn p2wpkh_script_code(key_hash: &[u8; 20]) -> Vec<u8> {
    let mut script = Vec::with_capacity(25);
    script.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script.extend_from_slice(key_hash);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

/// The BIP-143 hash that the signature of input `index` covers, for `SIGHASH_ALL`. `value` is
/// the amount of the output being spent; committing to it is what lets a signer be sure of
/// the fee.
pub fn sighash_all(
    tx: &Transaction,
    index: usize,
    script_code: &[u8],
    value: u64,
) -> Result<[u8; 32], SignError> {
    let input = tx.inputs.get(index).ok_or(SignError::InputOutOfRange)?;

    let mut prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    let mut sequences = Vec::with_capacity(tx.inputs.len() * 4);
    for i in &tx.inputs {
        prevouts.extend_from_slice(&i.txid);
        prevouts.extend_from_slice(&i.vout.to_le_bytes());
        sequences.extend_from_slice(&i.sequence.to_le_bytes());
    }
    let mut outputs = Vec::new();
    for o in &tx.outputs {
        outputs.extend_from_slice(&o.value.to_le_bytes());
        write_varint(&mut outputs, o.script_pubkey.len() as u64);
        outputs.extend_from_slice(&o.script_pubkey);
    }

    let mut pre = Vec::with_capacity(200);
    pre.extend_from_slice(&tx.version.to_le_bytes());
    pre.extend_from_slice(&sha256d(&prevouts));
    pre.extend_from_slice(&sha256d(&sequences));
    pre.extend_from_slice(&input.txid);
    pre.extend_from_slice(&input.vout.to_le_bytes());
    write_varint(&mut pre, script_code.len() as u64);
    pre.extend_from_slice(script_code);
    pre.extend_from_slice(&value.to_le_bytes());
    pre.extend_from_slice(&input.sequence.to_le_bytes());
    pre.extend_from_slice(&sha256d(&outputs));
    pre.extend_from_slice(&tx.locktime.to_le_bytes());
    pre.extend_from_slice(&(SIGHASH_ALL as u32).to_le_bytes());
    Ok(sha256d(&pre))
}

/// The compressed public key of `private_key`.
pub fn public_key(private_key: &[u8; 32]) -> Result<[u8; 33], SignError> {
    let key = SigningKey::from_bytes(private_key.into()).map_err(|_| SignError::InvalidKey)?;
    let point = key.verifying_key().to_sec1_point(true);
    point
        .as_bytes()
        .try_into()
        .map_err(|_| SignError::InvalidKey)
}

/// Signs input `index`, which must spend a P2WPKH output of `private_key` worth `value`, and
/// stores the witness (signature, public key) on it.
///
/// The signature is deterministic (RFC 6979), DER-encoded, and has `s` in the lower half of
/// the curve order as the network's relay rules require.
pub fn sign_p2wpkh_input(
    tx: &mut Transaction,
    index: usize,
    private_key: &[u8; 32],
    value: u64,
) -> Result<(), SignError> {
    let key = SigningKey::from_bytes(private_key.into()).map_err(|_| SignError::InvalidKey)?;
    let public: [u8; 33] = key
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .map_err(|_| SignError::InvalidKey)?;
    let script_code = p2wpkh_script_code(&hash160(&public));
    let hash = sighash_all(tx, index, &script_code, value)?;
    let signature: Signature = key.sign_prehash(&hash).map_err(|_| SignError::Signing)?;
    let signature = signature.normalize_s();
    let mut der = signature.to_der().as_bytes().to_vec();
    der.push(SIGHASH_ALL);
    tx.inputs[index].witness = vec![der, public.to_vec()];
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use crate::utxo::tx::{TxIn, TxOut};

    /// The native P2WPKH example in BIP-143 itself: the signature hash of its second input,
    /// the signature, and the whole signed transaction, byte for byte.
    #[test]
    fn bip143_p2wpkh_example() {
        let input = |txid: &str, vout: u32, sequence: u32| TxIn {
            txid: hex::decode_array(txid).unwrap(),
            vout,
            sequence,
            script_sig: Vec::new(),
            witness: Vec::new(),
        };
        let output = |value: u64, script: &str| TxOut {
            value,
            script_pubkey: hex::decode(script).unwrap(),
        };
        let mut tx = Transaction {
            version: 1,
            inputs: vec![
                input(
                    "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f",
                    0,
                    0xffff_ffee,
                ),
                input(
                    "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a",
                    1,
                    0xffff_ffff,
                ),
            ],
            outputs: vec![
                output(
                    112_340_000,
                    "76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac",
                ),
                output(
                    223_450_000,
                    "76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac",
                ),
            ],
            locktime: 0x11,
        };
        assert_eq!(
            hex::encode(&tx.serialize()),
            "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000"
        );

        let key: [u8; 32] =
            hex::decode_array("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9")
                .unwrap();
        let public = public_key(&key).unwrap();
        assert_eq!(
            hex::encode(&public),
            "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357"
        );
        let key_hash = hash160(&public);
        assert_eq!(
            hex::encode(&key_hash),
            "1d0f172a0ecb48aee1be1f2687d2963ae33f71a1"
        );
        let hash = sighash_all(&tx, 1, &p2wpkh_script_code(&key_hash), 600_000_000).unwrap();
        assert_eq!(
            hex::encode(&hash),
            "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
        );
        assert_eq!(sighash_all(&tx, 2, &[], 0), Err(SignError::InputOutOfRange));

        // The first input is an ordinary pay-to-public-key spend, signed in the BIP.
        tx.inputs[0].script_sig = hex::decode(
            "4830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01",
        )
        .unwrap();
        sign_p2wpkh_input(&mut tx, 1, &key, 600_000_000).unwrap();
        assert_eq!(
            hex::encode(&tx.inputs[1].witness[0]),
            "304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee01"
        );
        assert_eq!(
            hex::encode(&tx.serialize()),
            "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000"
        );
    }

    #[test]
    fn bad_keys_are_refused() {
        let mut tx = Transaction::new(
            vec![TxIn {
                txid: [0; 32],
                vout: 0,
                sequence: 0,
                script_sig: Vec::new(),
                witness: Vec::new(),
            }],
            Vec::new(),
        );
        assert_eq!(
            sign_p2wpkh_input(&mut tx, 0, &[0; 32], 1),
            Err(SignError::InvalidKey)
        );
        assert_eq!(public_key(&[0xff; 32]), Err(SignError::InvalidKey));
    }
}
