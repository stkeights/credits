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

//! The Bitcoin and Litecoin transaction format: fields, serialisation, ids and sizes.

use crate::hash::sha256d;
use crate::hex;

/// The sequence number the wallet puts on every input. It signals BIP-125 replace-by-fee, so
/// a payment stuck with too low a fee can be sent again with a higher one.
pub const RBF_SEQUENCE: u32 = 0xffff_fffd;

/// A transaction id in the byte order transactions carry it in. Explorers and node APIs show
/// the same bytes reversed; see [`txid_from_hex`] and [`txid_to_hex`].
pub type Txid = [u8; 32];

/// Reads a transaction id as explorers and node APIs write it.
pub fn txid_from_hex(text: &str) -> Option<Txid> {
    let mut id: Txid = hex::decode_array(text)?;
    id.reverse();
    Some(id)
}

/// Writes a transaction id as explorers and node APIs show it.
pub fn txid_to_hex(txid: &Txid) -> String {
    let mut shown = *txid;
    shown.reverse();
    hex::encode(&shown)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    /// The transaction whose output is being spent.
    pub txid: Txid,
    /// Which of its outputs.
    pub vout: u32,
    pub sequence: u32,
    /// Empty for the SegWit outputs this wallet spends.
    pub script_sig: Vec<u8>,
    /// The witness stack: for P2WPKH, the signature then the public key.
    pub witness: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    /// Smallest units (satoshis, litoshis).
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub locktime: u32,
}

impl Transaction {
    /// A version 2 transaction with no lock time.
    pub fn new(inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> Self {
        Self {
            version: 2,
            inputs,
            outputs,
            locktime: 0,
        }
    }

    fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    fn write(&self, with_witness: bool) -> Vec<u8> {
        let with_witness = with_witness && self.has_witness();
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(&self.version.to_le_bytes());
        if with_witness {
            // Marker and flag (BIP-144).
            out.extend_from_slice(&[0x00, 0x01]);
        }
        write_varint(&mut out, self.inputs.len() as u64);
        for input in &self.inputs {
            out.extend_from_slice(&input.txid);
            out.extend_from_slice(&input.vout.to_le_bytes());
            write_varint(&mut out, input.script_sig.len() as u64);
            out.extend_from_slice(&input.script_sig);
            out.extend_from_slice(&input.sequence.to_le_bytes());
        }
        write_varint(&mut out, self.outputs.len() as u64);
        for output in &self.outputs {
            out.extend_from_slice(&output.value.to_le_bytes());
            write_varint(&mut out, output.script_pubkey.len() as u64);
            out.extend_from_slice(&output.script_pubkey);
        }
        if with_witness {
            for input in &self.inputs {
                write_varint(&mut out, input.witness.len() as u64);
                for item in &input.witness {
                    write_varint(&mut out, item.len() as u64);
                    out.extend_from_slice(item);
                }
            }
        }
        out.extend_from_slice(&self.locktime.to_le_bytes());
        out
    }

    /// The bytes that are broadcast: the SegWit form when any input has a witness.
    pub fn serialize(&self) -> Vec<u8> {
        self.write(true)
    }

    /// The form without witnesses, which the transaction id is the hash of.
    pub fn serialize_without_witness(&self) -> Vec<u8> {
        self.write(false)
    }

    /// The transaction id. Signatures are not part of it.
    pub fn txid(&self) -> Txid {
        sha256d(&self.serialize_without_witness())
    }

    /// Weight (BIP-141): witness bytes count once, every other byte four times.
    pub fn weight(&self) -> u64 {
        let base = self.serialize_without_witness().len() as u64;
        let total = self.serialize().len() as u64;
        base * 3 + total
    }

    /// Virtual size in vbytes, the size fees are charged on: weight / 4, rounded up.
    pub fn vsize(&self) -> u64 {
        self.weight().div_ceil(4)
    }
}

/// Appends Bitcoin's variable-length integer.
pub fn write_varint(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

/// How many bytes [`write_varint`] uses for `n`.
pub fn varint_len(n: u64) -> u64 {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Bytes of one P2WPKH input outside the witness: outpoint, empty script, sequence.
const INPUT_BASE_BYTES: u64 = 32 + 4 + 1 + 4;
/// The most a P2WPKH witness takes: item count, a 72-byte signature and a 33-byte public key,
/// each with a length byte. Most signatures are one byte shorter.
const INPUT_WITNESS_BYTES_MAX: u64 = 1 + 1 + 72 + 1 + 33;

/// The largest weight a transaction spending `inputs` of the wallet's P2WPKH outputs to
/// outputs with the given script lengths can have. The signed transaction is this or up to
/// one weight unit per input lighter.
pub fn max_weight(inputs: usize, output_script_lens: &[usize]) -> u64 {
    let outputs: u64 = output_script_lens
        .iter()
        .map(|&len| 8 + varint_len(len as u64) + len as u64)
        .sum();
    let base = 4
        + varint_len(inputs as u64)
        + inputs as u64 * INPUT_BASE_BYTES
        + varint_len(output_script_lens.len() as u64)
        + outputs
        + 4;
    // Two more for the SegWit marker and flag.
    base * 4 + 2 + inputs as u64 * INPUT_WITNESS_BYTES_MAX
}

/// [`max_weight`] in vbytes: the size the wallet pays fees on.
pub fn max_vsize(inputs: usize, output_script_lens: &[usize]) -> u64 {
    max_weight(inputs, output_script_lens).div_ceil(4)
}

/// Vbytes one more P2WPKH input adds, rounded up.
pub const INPUT_VSIZE: u64 = (INPUT_BASE_BYTES * 4 + INPUT_WITNESS_BYTES_MAX).div_ceil(4);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        for (n, bytes) in [
            (0u64, vec![0u8]),
            (0xfc, vec![0xfc]),
            (0xfd, vec![0xfd, 0xfd, 0x00]),
            (0xffff, vec![0xfd, 0xff, 0xff]),
            (0x1_0000, vec![0xfe, 0, 0, 1, 0]),
            (0x1_0000_0000, vec![0xff, 0, 0, 0, 0, 1, 0, 0, 0]),
        ] {
            let mut out = Vec::new();
            write_varint(&mut out, n);
            assert_eq!(out, bytes);
            assert_eq!(varint_len(n), bytes.len() as u64);
        }
    }

    #[test]
    fn txid_text_is_byte_reversed() {
        let text = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
        let id = txid_from_hex(text).unwrap();
        assert_eq!(id[0], 0x6f);
        assert_eq!(txid_to_hex(&id), text);
        assert_eq!(txid_from_hex("abcd"), None);
    }

    /// A transaction without witnesses serialises in the legacy form, and the size bounds
    /// match the sizes everyone quotes for P2WPKH.
    #[test]
    fn sizes() {
        let tx = Transaction::new(
            vec![TxIn {
                txid: [1; 32],
                vout: 0,
                sequence: RBF_SEQUENCE,
                script_sig: Vec::new(),
                witness: Vec::new(),
            }],
            vec![TxOut {
                value: 1,
                script_pubkey: vec![0; 22],
            }],
        );
        assert_eq!(tx.serialize(), tx.serialize_without_witness());
        assert_eq!(tx.serialize().len(), 4 + 1 + 41 + 1 + 31 + 4);
        assert_eq!(tx.weight(), 82 * 4);
        assert_eq!(INPUT_VSIZE, 68);
        // One input, two P2WPKH outputs: the familiar 141 vbytes.
        assert_eq!(max_vsize(1, &[22, 22]), 141);
        assert_eq!(max_vsize(2, &[22, 22]), 209);
    }
}
