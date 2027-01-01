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

//! Ready-made payments: send SOL, or send a token such as USDC or USDT.

use ed25519_dalek::SigningKey;

use super::address::Pubkey;
use super::instruction::{
    Instruction, create_associated_token_account_idempotent, memo as memo_instruction,
    set_compute_unit_limit, set_compute_unit_price, system_transfer, token_transfer_checked,
};
use super::message::{Blockhash, Message, SignedTransaction, TxError};
use super::pda::associated_token_address;

/// A priority fee, paid on top of the base fee to be included sooner when the network is busy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority {
    /// The most compute units the transaction may use.
    pub compute_unit_limit: u32,
    /// The price of one compute unit, in millionths of a lamport.
    pub micro_lamports_per_unit: u64,
}

impl Priority {
    /// The priority fee in lamports, rounded up as the network charges it.
    pub fn fee_lamports(&self) -> u64 {
        let micro = self.compute_unit_limit as u128 * self.micro_lamports_per_unit as u128;
        u64::try_from(micro.div_ceil(1_000_000)).unwrap_or(u64::MAX)
    }

    fn instructions(priority: Option<Self>) -> Vec<Instruction> {
        match priority {
            Some(p) => vec![
                set_compute_unit_limit(p.compute_unit_limit),
                set_compute_unit_price(p.micro_lamports_per_unit),
            ],
            None => Vec::new(),
        }
    }
}

/// Sends `lamports` of SOL from `from`'s account to `to`.
pub fn sol_transfer(
    from: &SigningKey,
    to: &Pubkey,
    lamports: u64,
    recent_blockhash: Blockhash,
    priority: Option<Priority>,
) -> Result<SignedTransaction, TxError> {
    let sender = from.verifying_key().to_bytes();
    let mut instructions = Priority::instructions(priority);
    instructions.push(system_transfer(&sender, to, lamports));
    Message::compile(&sender, &instructions, recent_blockhash)?.sign(&[from])
}

/// Sends `amount` smallest units of the token `mint` from `owner`'s token account to
/// `recipient_wallet`'s. Give the recipient's wallet address, not a token account: the token
/// account is derived here, the same way every wallet derives it.
///
/// Set `create_recipient_ata` when the recipient has no token account for this mint yet. The
/// transaction then opens it first, and `owner` pays its rent deposit, which the app must show
/// before asking for confirmation. Setting it when the account exists is harmless.
///
/// `decimals` must be the mint's real decimals (6 for USDC and USDT) or the chain refuses the
/// transfer. `memo` and `references` carry a Solana Pay request's memo and reference keys.
#[allow(clippy::too_many_arguments)]
pub fn spl_transfer(
    owner: &SigningKey,
    recipient_wallet: &Pubkey,
    mint: &Pubkey,
    amount: u64,
    decimals: u8,
    create_recipient_ata: bool,
    recent_blockhash: Blockhash,
    priority: Option<Priority>,
    memo: Option<&str>,
    references: &[Pubkey],
) -> Result<SignedTransaction, TxError> {
    let sender = owner.verifying_key().to_bytes();
    let (source, _) =
        associated_token_address(&sender, mint).ok_or(TxError::NoAssociatedAccount)?;
    let (destination, _) =
        associated_token_address(recipient_wallet, mint).ok_or(TxError::NoAssociatedAccount)?;

    let mut instructions = Priority::instructions(priority);
    if create_recipient_ata {
        instructions.push(create_associated_token_account_idempotent(
            &sender,
            &destination,
            recipient_wallet,
            mint,
        ));
    }
    instructions.push(token_transfer_checked(
        &source,
        mint,
        &destination,
        &sender,
        amount,
        decimals,
        references,
    ));
    if let Some(text) = memo {
        instructions.push(memo_instruction(text, &sender));
    }
    Message::compile(&sender, &instructions, recent_blockhash)?.sign(&[owner])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use crate::solana::address;

    // Every expected transaction below was built and signed by `solders` (the Python bindings
    // to Solana's own Rust SDK types) for the same key, accounts and blockhash. Ed25519
    // signatures are deterministic, so the bytes must match exactly.
    const SECRET: &str = "0359c994b8d47fc1f3b6bd3e24a5808e10fe007773892780031749a3ee624ac1";
    const RECIPIENT: &str = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
    const BLOCKHASH: &str = "EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N";
    const USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
    const USDT: &str = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
    const REFERENCE: &str = "6XvcVaNx48hbnfafoDeXfeCosYpwW42fT8EQ1Xs7A6yV";

    fn key() -> SigningKey {
        SigningKey::from_bytes(&hex::decode_array(SECRET).unwrap())
    }

    fn pk(text: &str) -> Pubkey {
        address::parse(text).unwrap()
    }

    #[test]
    fn key_is_the_expected_account() {
        assert_eq!(
            address::to_string(&key().verifying_key().to_bytes()),
            "DVEqKrqiNPB8XLN9UmgLuEjEbdEovS9qKiLfcENTo23F"
        );
    }

    #[test]
    fn sol_transfer_matches_reference() {
        let tx = sol_transfer(&key(), &pk(RECIPIENT), 1_500_000_000, pk(BLOCKHASH), None).unwrap();
        assert_eq!(
            hex::encode(&tx.bytes),
            "0196024ad0f981fea602bbdccb8eb9c356fb87968f5df114dca6caadd1de8dce641177a1cd509a9c7e120170df81e5268bba14dc431b9fae69ba9520a94031eb0001000103b98825a2810ffd75d6f33037e022d5cc0162e6f74612f9e9407c923fa3d50356f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f70000000000000000000000000000000000000000000000000000000000000000cc490e928cd2e3873bb343fc95da33179ca60f4dbf46c2c36e91299d55d4e6b901020200010c02000000002f685900000000"
        );
        assert_eq!(
            tx.id(),
            "3zxB1657uvnPwXpgmGwR1FjkZrAGmC56nSJooNpNm7tY6uLcbw4DeBc9NwDzh5ws7NXmP2zojYGNokdS39gHfkH5"
        );
        assert_eq!(
            tx.to_base64(),
            "AZYCStD5gf6mArvcy465w1b7h5aPXfEU3KbKrdHejc5kEXehzVCanH4SAXDfgeUmi7oU3EMbn65pupUgqUAx6wABAAEDuYglooEP/XXW8zA34CLVzAFi5vdGEvnpQHySP6PVA1bwNidiRqdbneM0ntQrFeIy9lGPwg9fzU8dZOgfm9JY9wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAzEkOkozS44c7s0P8ldozF5ymD02/RsLDbpEpnVXU5rkBAgIAAQwCAAAAAC9oWQAAAAA="
        );
    }

    #[test]
    fn sol_transfer_with_priority_fee_matches_reference() {
        let priority = Priority {
            compute_unit_limit: 450,
            micro_lamports_per_unit: 25_000,
        };
        let tx = sol_transfer(&key(), &pk(RECIPIENT), 1, pk(BLOCKHASH), Some(priority)).unwrap();
        assert_eq!(
            hex::encode(&tx.bytes),
            "01556aaa57d1bfa690591efa4c894acde7154fb040dac6373e7cbcb0d6a386dc2df90ad794705d965e4a594de81dd92c27a9358c4c27b54d7495f3b3cbd077c60401000204b98825a2810ffd75d6f33037e022d5cc0162e6f74612f9e9407c923fa3d50356f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f700000000000000000000000000000000000000000000000000000000000000000306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a40000000cc490e928cd2e3873bb343fc95da33179ca60f4dbf46c2c36e91299d55d4e6b90303000502c201000003000903a861000000000000020200010c020000000100000000000000"
        );
        assert_eq!(
            tx.id(),
            "2i3t35SYdrUJqcpAU98Sp2v3RF9shW632ZCApES7VJHRTUyUn3Jaug5nX3TurqV78gYBRb3RC75PMXXaAVgoDSyq"
        );
    }

    /// Paying yourself lists the account once.
    #[test]
    fn sol_transfer_to_self_matches_reference() {
        let me = key().verifying_key().to_bytes();
        let tx = sol_transfer(&key(), &me, 5, pk(BLOCKHASH), None).unwrap();
        assert_eq!(
            hex::encode(&tx.bytes),
            "01ef085f1249660d8eff42cb555dcbf4091af39ec38230ecc2fd7405b52faf0d7b7eabb82a27cd5ea552d8ae26deb9405e75c5f2dbf95a3a4764d401a5a446b00201000102b98825a2810ffd75d6f33037e022d5cc0162e6f74612f9e9407c923fa3d503560000000000000000000000000000000000000000000000000000000000000000cc490e928cd2e3873bb343fc95da33179ca60f4dbf46c2c36e91299d55d4e6b901010200000c020000000500000000000000"
        );
    }

    fn usdc(
        create: bool,
        priority: Option<Priority>,
        memo: Option<&str>,
        references: &[Pubkey],
    ) -> SignedTransaction {
        spl_transfer(
            &key(),
            &pk(RECIPIENT),
            &pk(USDC),
            12_500_000,
            6,
            create,
            pk(BLOCKHASH),
            priority,
            memo,
            references,
        )
        .unwrap()
    }

    #[test]
    fn usdc_transfer_matches_reference() {
        let tx = usdc(false, None, None, &[]);
        assert_eq!(
            hex::encode(&tx.bytes),
            "014a4123b4e4f6c855c05e3f2279b23e7e0ed787f8471db40ba4a4097a75a817d75dd594358184694f203697c042b9c94f9402b9c6f5556048f455d6b3d4defe0f01000205b98825a2810ffd75d6f33037e022d5cc0162e6f74612f9e9407c923fa3d503560f916895433dd665e7818c8077fd01ab80cb03f3afb6cb79fae9d7c59d82cfaa40d2f27c461f29e9feba1ab8acd39496a9c65b0ae62a713f01f941a993bf55ed06ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a9c6fa7af3bedbad3a3d65f36aabc97431b1bbe4c2d2f6e0e47ca60203452f5d61cc490e928cd2e3873bb343fc95da33179ca60f4dbf46c2c36e91299d55d4e6b9010304010402000a0c20bcbe000000000006"
        );
        assert_eq!(
            tx.id(),
            "2V79DRGgzi8CeWDFiTawWNMTGSRUe9mYx8SZQaowJtgzoBQA6RNqJ2LjQdDnftnGbqipFdAFzsHTrDBiJFEiNhsc"
        );
    }

    #[test]
    fn usdc_transfer_that_opens_the_recipient_account_matches_reference() {
        let tx = usdc(true, None, None, &[]);
        assert_eq!(
            hex::encode(&tx.bytes),
            "01243dac97ba835b104fb8e5c71c1d1b6aaebcad8ae3781b241442b41868d5e22b3bf22588dbfd3a2728e8f960c1de09c79eda3c7a3072e1dfa516a8475084310c01000508b98825a2810ffd75d6f33037e022d5cc0162e6f74612f9e9407c923fa3d503560f916895433dd665e7818c8077fd01ab80cb03f3afb6cb79fae9d7c59d82cfaa40d2f27c461f29e9feba1ab8acd39496a9c65b0ae62a713f01f941a993bf55ed000000000000000000000000000000000000000000000000000000000000000006ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a98c97258f4e2489f1bb3d1029148e0d830b5a1399daff1084048e7bd8dbe9f859c6fa7af3bedbad3a3d65f36aabc97431b1bbe4c2d2f6e0e47ca60203452f5d61f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7cc490e928cd2e3873bb343fc95da33179ca60f4dbf46c2c36e91299d55d4e6b902050600020706030401010404010602000a0c20bcbe000000000006"
        );
        assert_eq!(
            tx.id(),
            "j2TgkB18duzUBLZ7b8Np9x4btCY3NgAaSqS1167dJCdULNXPp8P4PhCnfshS2NPRNeNFgP3WtrR5iqGfG7vtPKR"
        );
    }

    /// Everything at once: priority fee, account creation, a Solana Pay reference and a memo
    /// with a non-ASCII character.
    #[test]
    fn full_solana_pay_usdc_transfer_matches_reference() {
        let priority = Priority {
            compute_unit_limit: 60_000,
            micro_lamports_per_unit: 1_000,
        };
        let tx = usdc(true, Some(priority), Some("order #42 ☕"), &[pk(REFERENCE)]);
        assert_eq!(
            hex::encode(&tx.bytes),
            "0149aeb0db9daaf7fc9e48a105081a9c65188d5ec4ad5d55ff8b0945f8c455b14e00e6a2f9f0d89c8bf19dacd041abbba8300f8b3f602e51ae629075091d4070010100080bb98825a2810ffd75d6f33037e022d5cc0162e6f74612f9e9407c923fa3d503560f916895433dd665e7818c8077fd01ab80cb03f3afb6cb79fae9d7c59d82cfaa40d2f27c461f29e9feba1ab8acd39496a9c65b0ae62a713f01f941a993bf55ed00000000000000000000000000000000000000000000000000000000000000000306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a40000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d06ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a952367a6622b19f08825e915fad80c542ad4f4c34dbcebad9f5007994b3e392088c97258f4e2489f1bb3d1029148e0d830b5a1399daff1084048e7bd8dbe9f859c6fa7af3bedbad3a3d65f36aabc97431b1bbe4c2d2f6e0e47ca60203452f5d61f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7cc490e928cd2e3873bb343fc95da33179ca60f4dbf46c2c36e91299d55d4e6b9050400050260ea000004000903e803000000000000080600020a0903060101060501090200070a0c20bcbe0000000000060501000d6f726465722023343220e29895"
        );
        assert_eq!(
            tx.id(),
            "2USfe1M3tQwzEFSrzoqfGS19kcUU6qeENKefX3HXtcEFHJQ599LhTCCiWxbK3msSowYveRaPrCw2KjpKqkfgjPwn"
        );
        assert_eq!(priority.fee_lamports(), 60);
    }

    /// USDT, two reference keys (one of them a program already in the transaction) and a memo.
    #[test]
    fn usdt_transfer_with_references_matches_reference() {
        let tx = spl_transfer(
            &key(),
            &pk(RECIPIENT),
            &pk(USDT),
            1,
            6,
            false,
            pk(BLOCKHASH),
            None,
            Some("x"),
            &[pk(REFERENCE), [0u8; 32]],
        )
        .unwrap();
        assert_eq!(
            hex::encode(&tx.bytes),
            "010028625630d6d8e8d2e99e9fd50922e22dc499ec94fefe5589863ab949a1cfeb58f1bd91354477f04d1504c18d88bb4b53de198027c6634de61d877d7d85260301000508b98825a2810ffd75d6f33037e022d5cc0162e6f74612f9e9407c923fa3d503563b94bf973007d4bf98af3b0970cec5bb7fe2b1b4674ffaf9be0d94296f7dfa2956774582627fbc31b4480f9466a1e49f098563be208c61eaf28859d9840db8c70000000000000000000000000000000000000000000000000000000000000000054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d06ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a952367a6622b19f08825e915fad80c542ad4f4c34dbcebad9f5007994b3e39208ce010e60afedb22717bd63192f54145a3f965a33bb82d2c7029eb2ce1e208264cc490e928cd2e3873bb343fc95da33179ca60f4dbf46c2c36e91299d55d4e6b90205060107020006030a0c0100000000000000060401000178"
        );
        assert_eq!(
            tx.id(),
            "1BcNXP1xvEAEdUL7EekPEV3skSatFbajvfjSiuPYeGpM5FdYvVSk3fYkPnsXJ3sQDt2n2HDyWw7mmnPH2ZwjoFp"
        );
    }

    #[test]
    fn priority_fee_rounds_up_and_does_not_overflow() {
        let p = |limit, price| Priority {
            compute_unit_limit: limit,
            micro_lamports_per_unit: price,
        };
        assert_eq!(p(450, 25_000).fee_lamports(), 12);
        assert_eq!(p(1, 1).fee_lamports(), 1);
        assert_eq!(p(0, 1_000).fee_lamports(), 0);
        assert_eq!(p(200_000, 1_000_000).fee_lamports(), 200_000);
        assert_eq!(p(u32::MAX, u64::MAX).fee_lamports(), u64::MAX);
    }
}
