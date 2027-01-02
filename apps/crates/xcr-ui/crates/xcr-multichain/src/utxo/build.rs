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

//! Turning a coin selection into a signed transaction, and raising the fee of one that is
//! stuck.

use zeroize::Zeroize;

use super::select::{
    MIN_RELAY_FEE_RATE, Request, SelectError, Selection, SendAmount, Utxo, fee_for, fill,
};
use super::sign::{self, sign_p2wpkh_input};
use super::tx::{RBF_SEQUENCE, Transaction, TxIn, TxOut, txid_to_hex};
use crate::hex;
use crate::keys::Branch;

/// Where change goes: one of the wallet's own change addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeTarget {
    pub script: Vec<u8>,
    /// The address's index on the change branch, so the caller knows it is now used.
    pub index: u32,
}

/// A signed payment ready to broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPayment {
    pub transaction: Transaction,
    /// The transaction in hex, as node and explorer APIs take it.
    pub raw_hex: String,
    /// The transaction id as explorers show it.
    pub txid: String,
    /// What the recipient gets.
    pub amount: u64,
    pub fee: u64,
    /// Virtual size of the signed transaction.
    pub vsize: u64,
    /// The change address index that was used, when there is a change output.
    pub change_index: Option<u32>,
    /// Position of the change output in the transaction, when there is one.
    pub change_vout: Option<u32>,
    /// What came back as change; zero when there is none.
    pub change: u64,
    /// The outputs spent, in the order of the transaction's inputs.
    pub inputs: Vec<Utxo>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildError {
    NoInputs,
    /// The selection's inputs do not add up to amount + change + fee.
    Unbalanced,
    /// The key source had no key for one of the inputs.
    MissingKey {
        branch: Branch,
        index: u32,
    },
    /// The selection has change but no change address was given.
    MissingChangeTarget,
    Sign(sign::SignError),
}

/// Builds and signs the transaction for `selection`, paying `recipient_script` (from
/// [`super::address::script_for_address`]).
///
/// `key_for` supplies the private key of the wallet address at a branch and index; the copy
/// it returns is wiped after use. Inputs and outputs are put in the lexicographic order of
/// BIP-69, so the position of the change output says nothing about which output it is.
pub fn build_and_sign(
    selection: &Selection,
    recipient_script: &[u8],
    change: Option<&ChangeTarget>,
    key_for: impl Fn(Branch, u32) -> Option<[u8; 32]>,
) -> Result<SignedPayment, BuildError> {
    if selection.inputs.is_empty() {
        return Err(BuildError::NoInputs);
    }
    let total = selection
        .inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.value));
    let spent = selection
        .amount
        .checked_add(selection.change)
        .and_then(|x| x.checked_add(selection.fee));
    if total.is_none() || total != spent {
        return Err(BuildError::Unbalanced);
    }

    let mut inputs = selection.inputs.clone();
    inputs.sort_by(|a, b| {
        // BIP-69 compares transaction ids as they are displayed.
        a.txid
            .iter()
            .rev()
            .cmp(b.txid.iter().rev())
            .then(a.vout.cmp(&b.vout))
    });

    let mut outputs = vec![TxOut {
        value: selection.amount,
        script_pubkey: recipient_script.to_vec(),
    }];
    let change_script = if selection.change > 0 {
        let target = change.ok_or(BuildError::MissingChangeTarget)?;
        outputs.push(TxOut {
            value: selection.change,
            script_pubkey: target.script.clone(),
        });
        Some(target)
    } else {
        None
    };
    outputs.sort_by(|a, b| {
        a.value
            .cmp(&b.value)
            .then_with(|| a.script_pubkey.cmp(&b.script_pubkey))
    });
    // When the recipient and change outputs are identical, either position is right.
    let change_vout = change_script.and_then(|t| {
        outputs
            .iter()
            .rposition(|o| o.value == selection.change && o.script_pubkey == t.script)
            .map(|p| p as u32)
    });

    let mut tx = Transaction::new(
        inputs
            .iter()
            .map(|u| TxIn {
                txid: u.txid,
                vout: u.vout,
                sequence: RBF_SEQUENCE,
                script_sig: Vec::new(),
                witness: Vec::new(),
            })
            .collect(),
        outputs,
    );
    for (i, u) in inputs.iter().enumerate() {
        let mut key = key_for(u.branch, u.index).ok_or(BuildError::MissingKey {
            branch: u.branch,
            index: u.index,
        })?;
        let signed = sign_p2wpkh_input(&mut tx, i, &key, u.value);
        key.zeroize();
        signed.map_err(BuildError::Sign)?;
    }

    Ok(SignedPayment {
        raw_hex: hex::encode(&tx.serialize()),
        txid: txid_to_hex(&tx.txid()),
        amount: selection.amount,
        fee: selection.fee,
        vsize: tx.vsize(),
        change_index: change_script.map(|t| t.index),
        change_vout,
        change: selection.change,
        inputs,
        transaction: tx,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BumpError {
    /// The new fee would not be enough for nodes to accept the replacement. It must be at
    /// least `minimum_fee`: the old fee plus the relay cost of the new transaction.
    FeeTooLow {
        minimum_fee: u64,
    },
    Select(SelectError),
}

/// Plans a replacement for a payment that is stuck, at a higher `request.fee_rate`.
///
/// The replacement spends all of `original_inputs`, so it conflicts with the original and
/// only one of the two can confirm. If the higher fee needs more than they hold, confirmed
/// outputs from `spare` are added (BIP-125 forbids new unconfirmed inputs). `request.amount`
/// is what the original paid, or [`SendAmount::All`] to take the extra fee out of the
/// amount sent, as a send-everything payment must.
///
/// Enforces BIP-125 rule 4: the new fee exceeds `original_fee` by at least the new
/// transaction's size at the minimum relay rate.
pub fn plan_fee_bump(
    original_inputs: &[Utxo],
    original_fee: u64,
    spare: &[Utxo],
    request: &Request,
) -> Result<Selection, BumpError> {
    let cost = super::select::input_fee(request.fee_rate);
    let mut pool: Vec<Utxo> = match request.amount {
        // A send-everything payment took all there was; adding inputs would change what
        // "everything" meant.
        SendAmount::All => Vec::new(),
        SendAmount::Exact(_) => spare
            .iter()
            .filter(|u| u.confirmed && u.value > cost)
            .copied()
            .collect(),
    };
    pool.sort_by(|a, b| {
        b.value
            .cmp(&a.value)
            .then(a.txid.cmp(&b.txid))
            .then(a.vout.cmp(&b.vout))
    });

    let selection = fill(request, original_inputs, &pool).map_err(BumpError::Select)?;
    let minimum_fee = original_fee.saturating_add(fee_for(selection.max_vsize, MIN_RELAY_FEE_RATE));
    if selection.fee >= minimum_fee {
        return Ok(selection);
    }
    // The rate asked for is not enough of a raise; say what the least acceptable fee is.
    Err(BumpError::FeeTooLow { minimum_fee })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::{ChainId, Network};
    use crate::base58;
    use crate::utxo::address::script_for_address;
    use crate::utxo::params::UtxoParams;
    use crate::utxo::select::{P2WPKH_SCRIPT_LEN, select_coins};
    use crate::utxo::tx::{max_vsize, txid_from_hex};

    // Keys of the test seed 01 02 … 20 (see `keys.rs`), in wallet import format.
    const RECEIVE_0: &str = "Kwn46Vs8JAUBzwxJhfY8GzaWVQidvQMZTvTdFVCfNp1ThKZCD3vw";
    const CHANGE_0: &str = "L4iGQPz6goMGbH2x8Pc7hSDRbosCB7det6LrvC7qdGRZHXnsH7ce";
    const LTC_RECEIVE_0: &str = "T7QvH81sR8HW2ki3r1nqRtizr6ohYbbF7UmFg9dvhEsEhEPrWNda";

    fn wif(text: &str) -> [u8; 32] {
        let payload = base58::decode_check(base58::BITCOIN, text).unwrap();
        payload[1..33].try_into().unwrap()
    }

    fn btc_keys(branch: Branch, index: u32) -> Option<[u8; 32]> {
        match (branch, index) {
            (Branch::Receive, 0) => Some(wif(RECEIVE_0)),
            (Branch::Change, 0) => Some(wif(CHANGE_0)),
            _ => None,
        }
    }

    fn utxo(txid: &str, vout: u32, value: u64, branch: Branch) -> Utxo {
        Utxo {
            txid: txid_from_hex(txid).unwrap(),
            vout,
            value,
            branch,
            index: 0,
            confirmed: true,
        }
    }

    fn btc() -> UtxoParams {
        UtxoParams::for_chain(ChainId::Bitcoin, Network::Mainnet).unwrap()
    }

    // The expected transactions below were built and signed by the embit library (over
    // libsecp256k1, RFC 6979 nonces, low-R grinding switched off) from the same keys, inputs
    // and outputs. They match byte for byte.

    /// One input, a payment and change.
    #[test]
    fn one_input_two_outputs_matches_reference() {
        let t1 = format!("{}01", "aa".repeat(31));
        let selection = Selection {
            inputs: vec![utxo(&t1, 1, 100_000, Branch::Receive)],
            amount: 60_000,
            fee: 1000,
            change: 39_000,
            max_vsize: max_vsize(1, &[22, 22]),
        };
        let recipient =
            script_for_address(&btc(), "bc1qtr6rh04jl055lrmp9f77kltdwh3a27uggmm8ly").unwrap();
        let change = ChangeTarget {
            script: script_for_address(&btc(), "bc1q7gegha7p4r4lrrjtlrehuczp33gjx4ta07c2ry")
                .unwrap(),
            index: 0,
        };
        let signed = build_and_sign(&selection, &recipient, Some(&change), btc_keys).unwrap();
        assert_eq!(
            signed.raw_hex,
            "0200000000010101aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0100000000fdffffff025898000000000000160014f2328bf7c1a8ebf18e4bf8f37e60418c5123557d60ea00000000000016001458f43bbeb2fbe94f8f612a7deb7d6d75e3d57b8802473044022021ca9996c8c4f268972cbb302d4f6e5f4f70a26d2728ca401eda591fe21102b302207f7bc2bfb9b47337668d761af02da305508bc3f4898992b9053fcfe230cb00810121031f8c33f699a90aa035c9dda8b55db5603c5995b9d7cc4adb815f623da092406e00000000"
        );
        assert_eq!(
            signed.txid,
            "82ab9c5de578f57ae0af2f2aedc849f2118e972a59b2599907747a332550497c"
        );
        assert_eq!(
            (signed.fee, signed.amount, signed.change),
            (1000, 60_000, 39_000)
        );
        // The smaller change output sorts first.
        assert_eq!(
            (signed.change_index, signed.change_vout),
            (Some(0), Some(0))
        );
        assert_eq!(signed.vsize, signed.transaction.vsize());
        assert_eq!(signed.vsize, 141);
        assert!(signed.vsize <= selection.max_vsize);
    }

    /// Two inputs held by different keys, paying a Taproot address, with the second output
    /// going to a legacy address.
    #[test]
    fn two_inputs_taproot_and_legacy_outputs_match_reference() {
        let t1 = format!("{}01", "aa".repeat(31));
        let t2 = format!("{}02", "0b".repeat(31));
        let selection = Selection {
            inputs: vec![
                utxo(&t1, 0, 50_000, Branch::Receive),
                utxo(&t2, 3, 70_000, Branch::Change),
            ],
            amount: 90_000,
            fee: 2000,
            change: 28_000,
            max_vsize: max_vsize(2, &[34, 25]),
        };
        let recipient = script_for_address(
            &btc(),
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        )
        .unwrap();
        let other = ChangeTarget {
            script: script_for_address(&btc(), "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap(),
            index: 5,
        };
        let signed = build_and_sign(&selection, &recipient, Some(&other), btc_keys).unwrap();
        assert_eq!(
            signed.raw_hex,
            "02000000000102020b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0300000000fdffffff01aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000fdffffff02606d0000000000001976a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac905f01000000000022512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179802473044022009542710fd49d33ee21c223512f031ad14b7e54122f21cdf96be8756e2423e020220168793d0cf56136716817cd84a7faf2219a4fde33d669ecf89857f7a44459fab0121033b57a4b3c4e4b7ab56e93109e7469778fbf643cfca1d25135748fc51817498e80247304402206271e94430b6e97ff390b9b9dc70d5b373ca54029b177b656afe22751cf2fcbe02205613c49744c346aa4cef4bacf1f6a30a9e343762aa31e5655014cdc1029e2c750121031f8c33f699a90aa035c9dda8b55db5603c5995b9d7cc4adb815f623da092406e00000000"
        );
        assert_eq!(
            signed.txid,
            "a29d0234034747f5eddbeb0671313fa278163e1fbf1b2c7347e2c505ad478af5"
        );
        // Inputs were reordered by transaction id.
        assert_eq!(signed.inputs[0].branch, Branch::Change);
        assert_eq!(
            (signed.change_index, signed.change_vout),
            (Some(5), Some(0))
        );
        assert_eq!(signed.vsize, signed.transaction.vsize());
        assert!(signed.vsize <= selection.max_vsize && selection.max_vsize - signed.vsize <= 1);
    }

    /// Litecoin, sending everything: one output and no change.
    #[test]
    fn litecoin_send_all_matches_reference() {
        let ltc = UtxoParams::for_chain(ChainId::Litecoin, Network::Mainnet).unwrap();
        let selection = Selection {
            inputs: vec![utxo(&"cc".repeat(32), 0, 5_000_000, Branch::Receive)],
            amount: 4_999_000,
            fee: 1000,
            change: 0,
            max_vsize: max_vsize(1, &[22]),
        };
        let recipient =
            script_for_address(&ltc, "ltc1ql2dnu4tz0yn5ld6ns2lcqrnt5yny9vhpjfcfe3").unwrap();
        let signed = build_and_sign(&selection, &recipient, None, |_, _| {
            Some(wif(LTC_RECEIVE_0))
        })
        .unwrap();
        assert_eq!(
            signed.raw_hex,
            "02000000000101cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc0000000000fdffffff0158474c0000000000160014fa9b3e556279274fb75382bf800e6ba12642b2e10247304402200cacf735b81ef03e37833f82f7824b80a703d6021ac9507d3d6642b6f2197f4b0220630d69effa366b6f4b280ef592a343147170e1b96b7261b3b4a55fdc2e97657b012103c74836ca8a77c7db9cc53fc263bb33cfcf7d735c893f4c5ae37233f114c5313600000000"
        );
        assert_eq!(
            signed.txid,
            "425ba4334c8df6bc144efc734d2dc6490dbec5e7df9f31c56c7cf36f4c19dc70"
        );
        assert_eq!((signed.change_index, signed.change_vout), (None, None));
    }

    fn request(amount: SendAmount, fee_rate: u64) -> Request {
        Request {
            amount,
            recipient_script_len: P2WPKH_SCRIPT_LEN,
            change_script_len: P2WPKH_SCRIPT_LEN,
            fee_rate,
            dust_limit: 546,
            allow_unconfirmed: false,
        }
    }

    /// Selection and building agree: the size the fee was worked out on is the size of the
    /// signed transaction, or at most a vbyte more when signatures come out short.
    #[test]
    fn selected_payment_has_the_planned_size_and_fee() {
        let t1 = format!("{}01", "aa".repeat(31));
        let t2 = format!("{}02", "0b".repeat(31));
        let utxos = [
            utxo(&t1, 0, 50_000, Branch::Receive),
            utxo(&t2, 3, 70_000, Branch::Change),
        ];
        let recipient =
            script_for_address(&btc(), "bc1qtr6rh04jl055lrmp9f77kltdwh3a27uggmm8ly").unwrap();
        let change = ChangeTarget {
            script: script_for_address(&btc(), "bc1q7gegha7p4r4lrrjtlrehuczp33gjx4ta07c2ry")
                .unwrap(),
            index: 0,
        };
        for amount in [
            SendAmount::Exact(90_000),
            SendAmount::Exact(20_000),
            SendAmount::All,
        ] {
            let selection = select_coins(&utxos, &request(amount, 3000)).unwrap();
            let signed = build_and_sign(&selection, &recipient, Some(&change), btc_keys).unwrap();
            assert!(signed.vsize <= selection.max_vsize);
            assert!(selection.max_vsize - signed.vsize <= 1);
            assert!(signed.fee * 1000 >= signed.vsize * 3000);
            let out: u64 = signed.transaction.outputs.iter().map(|o| o.value).sum();
            let inp: u64 = signed.inputs.iter().map(|u| u.value).sum();
            assert_eq!(inp - out, signed.fee);
            assert!(
                signed
                    .transaction
                    .inputs
                    .iter()
                    .all(|i| i.sequence == RBF_SEQUENCE)
            );
        }
    }

    #[test]
    fn refuses_bad_selections_and_missing_keys() {
        let t1 = format!("{}01", "aa".repeat(31));
        let mut selection = Selection {
            inputs: vec![utxo(&t1, 1, 100_000, Branch::Receive)],
            amount: 60_000,
            fee: 1000,
            change: 39_000,
            max_vsize: 141,
        };
        let script = vec![0u8; 22];
        assert_eq!(
            build_and_sign(&selection, &script, None, btc_keys),
            Err(BuildError::MissingChangeTarget)
        );
        let change = ChangeTarget {
            script: script.clone(),
            index: 0,
        };
        assert_eq!(
            build_and_sign(&selection, &script, Some(&change), |_, _| None),
            Err(BuildError::MissingKey {
                branch: Branch::Receive,
                index: 0
            })
        );
        selection.fee = 999;
        assert_eq!(
            build_and_sign(&selection, &script, Some(&change), btc_keys),
            Err(BuildError::Unbalanced)
        );
        selection.inputs.clear();
        assert_eq!(
            build_and_sign(&selection, &script, Some(&change), btc_keys),
            Err(BuildError::NoInputs)
        );
    }

    #[test]
    fn fee_bump_keeps_inputs_and_pays_more() {
        let t1 = format!("{}01", "aa".repeat(31));
        let t2 = format!("{}02", "0b".repeat(31));
        let original = [utxo(&t1, 1, 100_000, Branch::Receive)];
        // The original paid 60 000 at 1 per vbyte: 141 fee, change 39 859.
        let bumped = plan_fee_bump(
            &original,
            141,
            &[],
            &request(SendAmount::Exact(60_000), 5000),
        )
        .unwrap();
        assert_eq!(bumped.inputs, original.to_vec());
        assert_eq!((bumped.fee, bumped.change), (705, 100_000 - 60_000 - 705));

        // A raise too small to pay for relaying the replacement is refused: rule 4.
        assert_eq!(
            plan_fee_bump(
                &original,
                141,
                &[],
                &request(SendAmount::Exact(60_000), 1500)
            ),
            Err(BumpError::FeeTooLow { minimum_fee: 282 })
        );

        // When the original inputs cannot cover the new fee, a confirmed spare one is added
        // and an unconfirmed one is not.
        let tight = [utxo(&t1, 1, 60_200, Branch::Receive)];
        let mut pending = utxo(&"cc".repeat(32), 0, 90_000, Branch::Receive);
        pending.confirmed = false;
        let spare = [pending, utxo(&t2, 3, 70_000, Branch::Change)];
        let bumped = plan_fee_bump(
            &tight,
            200,
            &spare,
            &request(SendAmount::Exact(60_000), 5000),
        )
        .unwrap();
        assert_eq!(bumped.inputs.len(), 2);
        assert_eq!(bumped.inputs[0], tight[0]);
        assert_eq!(bumped.inputs[1].value, 70_000);
        assert_eq!(bumped.fee, 209 * 5);
        assert_eq!(
            plan_fee_bump(
                &tight,
                200,
                &[pending],
                &request(SendAmount::Exact(60_000), 5000)
            ),
            Err(BumpError::Select(SelectError::InsufficientFunds {
                missing: 60_000 + 550 - 60_200
            }))
        );

        // Sending everything: the higher fee comes out of the amount.
        let bumped =
            plan_fee_bump(&original, 110, &spare, &request(SendAmount::All, 4000)).unwrap();
        assert_eq!(bumped.inputs, original.to_vec());
        assert_eq!(
            (bumped.amount, bumped.fee, bumped.change),
            (100_000 - 440, 440, 0)
        );
    }
}
