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

//! Program-derived addresses, and the one the wallet needs: the associated token account that
//! holds a wallet's balance of one token.
//!
//! A program-derived address is a hash that is deliberately not a public key, so no private
//! key can exist for it and only the owning program can act for it. The hash includes a
//! one-byte "bump", counted down from 255 until the result falls off the curve.

use super::address::Pubkey;
use super::programs::{ASSOCIATED_TOKEN_PROGRAM, TOKEN_PROGRAM};
use sha2::{Digest, Sha256};

/// Whether `bytes` is the compressed form of a point on the Ed25519 curve.
///
/// Solana defines this as "the point decompresses". `VerifyingKey::from_bytes` in
/// ed25519-dalek 2 fails exactly when decompression fails and makes no other check (it accepts
/// small-order points), so the two agree; the tests hold both outcomes against the reference.
pub fn is_on_curve(bytes: &Pubkey) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(bytes).is_ok()
}

/// The address for `seeds` and one `bump` under `program_id`, or `None` when that hash is a
/// valid public key and so cannot be used.
pub fn create_program_address(seeds: &[&[u8]], bump: u8, program_id: &Pubkey) -> Option<Pubkey> {
    let mut hasher = Sha256::new();
    for seed in seeds {
        hasher.update(seed);
    }
    hasher.update([bump]);
    hasher.update(program_id);
    hasher.update(b"ProgramDerivedAddress");
    let hash: Pubkey = hasher.finalize().into();
    (!is_on_curve(&hash)).then_some(hash)
}

/// The canonical address for `seeds` under `program_id`, with its bump: the first that works
/// counting down from 255. `None` only if all 256 fail, which does not happen in practice.
pub fn find_program_address(seeds: &[&[u8]], program_id: &Pubkey) -> Option<(Pubkey, u8)> {
    (0..=255u8)
        .rev()
        .find_map(|bump| create_program_address(seeds, bump, program_id).map(|a| (a, bump)))
}

/// The token account that holds `owner`'s balance of `mint`, with its bump. Every wallet and
/// exchange derives the same one, so a payment can be addressed to a wallet rather than to a
/// token account.
pub fn associated_token_address(owner: &Pubkey, mint: &Pubkey) -> Option<(Pubkey, u8)> {
    find_program_address(&[owner, &TOKEN_PROGRAM, mint], &ASSOCIATED_TOKEN_PROGRAM)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;
    use crate::solana::address;

    const USDC: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
    const USDT: &str = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";

    /// Associated token accounts and bumps from `solders` (`Pubkey.find_program_address`),
    /// chosen to cover bumps from 255 down to 249.
    #[test]
    fn associated_token_accounts_match_reference() {
        let cases = [
            (
                "DVEqKrqiNPB8XLN9UmgLuEjEbdEovS9qKiLfcENTo23F",
                USDC,
                "23miVxgDC5wMG8eJYUmfsLwu1G2ktNrWBR6gK9GRup1F",
                255,
            ),
            (
                "DVEqKrqiNPB8XLN9UmgLuEjEbdEovS9qKiLfcENTo23F",
                USDT,
                "51acGLZxq6pZDLF54B9Tgu2rwiByZyDGwwt6oAKg93S8",
                255,
            ),
            (
                "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk",
                USDC,
                "5N3f1tj9v1vc5TUZ8S7mCAnVmjVKrfnzXWhxLaxyZAgt",
                254,
            ),
            (
                "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk",
                USDT,
                "6pXYguUixhfdydHDMgsvSy3sAWjStL2eEYh4KeYJAUDk",
                249,
            ),
            (
                "11111111111111111111111111111111",
                USDC,
                "HJt8Tjdsc9ms9i4WCZEzhzr4oyf3ANcdzXrNdLPFqm3M",
                255,
            ),
            (
                "11111111111111111111111111111111",
                USDT,
                "8rnaGxt5r69eGeZw8geGVcQnJaRBDJQQGd1qd8PZQZVM",
                254,
            ),
            (
                "8zRNkGuvMwxJfDRhywTzTr2bE6GAu1H8RQcACXnK9RTh",
                USDC,
                "6M7sbhYXfXBbnATjRHMvvxp3ZANknRvsngUJRhHWBJEQ",
                252,
            ),
            (
                "99WgspL7gdz6b3btPwduJbeyWrUSzYzWxzfCMY6bXcda",
                USDC,
                "MvqY7aqykn91X99bgmUzaUhegM9DposqRRRxPXBUVPz",
                250,
            ),
            (
                "5cqWhSWeigwLMQiwwH82QVSDvsNFL3awB1rfW5BbUT49",
                USDC,
                "4JcsdyJzJvTJ9TcPZ6wkixSQWMrfXDRKeXJpDXTYoQvF",
                252,
            ),
            (
                "5cqWhSWeigwLMQiwwH82QVSDvsNFL3awB1rfW5BbUT49",
                USDT,
                "ERn7pUMGj8CvLR3u2DKvda7ypM3btfUnqc82SRjNkGkg",
                255,
            ),
        ];
        for (owner, mint, expected, bump) in cases {
            let got = associated_token_address(
                &address::parse(owner).unwrap(),
                &address::parse(mint).unwrap(),
            )
            .unwrap();
            assert_eq!(
                (address::to_string(&got.0), got.1),
                (expected.to_owned(), bump),
                "{owner} {mint}"
            );
            assert!(!is_on_curve(&got.0));
        }
    }

    /// `Pubkey.is_on_curve` from `solders` for twelve hashes, both outcomes.
    #[test]
    fn curve_membership_matches_reference() {
        let cases = [
            (
                "df299516b500f8bd486b00b46686c8c5229a94539ffff63664c0890934d1ef4f",
                false,
            ),
            (
                "1676e820cd6100968f689719f2af91083c36612aa3ad411cbfbdc30dc489ac2f",
                false,
            ),
            (
                "7b90b08d7676d79df0ce8c4768991529b25d908dde3b6b99f2ef900163e935a8",
                false,
            ),
            (
                "e2e7256451e07e1205f11ca96ef1c61b56e9c9eaa5ecb24d98c44bff08b5b5a5",
                true,
            ),
            (
                "f6866ca10994a5c324e8cdaf99a389f4a83883022861c615063248822d7ea7e8",
                true,
            ),
            (
                "4bf7fe7a76a5a9a514bffb0f92eeb3f2ddd8bd19f7ad4a3764b2c97f6ea5d4a4",
                true,
            ),
            (
                "785e43a85294d8ce1d8c1ffc7434c24e0d02613b7371030e4065b2b3ae481b61",
                false,
            ),
            (
                "c3b721b14c56a235bde44cbf1cac02cd3983c911538af7a3523bab1d3aa33fe7",
                false,
            ),
            (
                "4af11568fb0ce1971db851c4b730ef1947779e7fdd529231651fdb8c80ae1b88",
                true,
            ),
            (
                "2e2ea0ea5ae660156e1c7f46920a9639ca2b5ed23ec16c53c9869bf12fef71d0",
                true,
            ),
            (
                "e20562d9d4edea587b4ba7e46dc9964bf93ac19f19532b55248e3c14ec990b5f",
                true,
            ),
            (
                "b6e1e95b8b0e508a802fee67e53bc21371ce9968918df0eb5b93cb947eeb4281",
                true,
            ),
        ];
        for (bytes, on_curve) in cases {
            let key: Pubkey = hex::decode_array(bytes).unwrap();
            assert_eq!(is_on_curve(&key), on_curve, "{bytes}");
        }
        // Small-order points are on the curve too: the identity, and the point of order two.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(is_on_curve(&identity));
        assert!(is_on_curve(&[0u8; 32]));
        let mut order_two = [0xffu8; 32];
        order_two[0] = 0xec;
        order_two[31] = 0x7f;
        assert!(is_on_curve(&order_two));
    }
}
