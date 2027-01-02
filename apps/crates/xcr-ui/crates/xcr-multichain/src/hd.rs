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

//! Hierarchical key derivation: BIP-32 for secp256k1 (Bitcoin, Litecoin, and feature-gated
//! Ethereum) and SLIP-0010 for Ed25519 (feature-gated Solana and XRP Ledger).
//!
//! A Credits recovery phrase encodes the wallet's 32-byte master seed directly. It is not a
//! BIP-39 phrase, so there is no PBKDF2 step: the master seed is the seed both schemes start
//! from. Other wallets therefore cannot restore these keys from the words alone, which is why
//! the app can export every external key in the format each chain's own wallets import.
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]`
//!
//! Zero L1 fork impact, but changing BIP-32/SLIP-0010 HMAC keys or derivation mechanics strands
//! users' external-chain funds derived from their Credits recovery phrase.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

#[cfg(any(feature = "solana", feature = "xrpl"))]
pub use xcr_crypto::multichain_hd::SLIP10_ED25519_HMAC_KEY;
pub use xcr_crypto::multichain_hd::{
    BIP32_HMAC_KEY, ExtendedKey, HARDENED, MultichainHdError as HdError, VERSION_VPRV,
    VERSION_XPRV, VERSION_ZPRV, hardened as h,
};

/// A SLIP-0010 Ed25519 node: a 32-byte secret (the Ed25519 seed) and its chain code. Wiped
/// when dropped.
#[cfg(any(feature = "solana", feature = "xrpl"))]
#[derive(Clone)]
pub struct Ed25519Node(xcr_crypto::multichain_hd::Ed25519Node);

#[cfg(any(feature = "solana", feature = "xrpl"))]
impl Ed25519Node {
    pub fn master(seed: &[u8]) -> Self {
        Self(xcr_crypto::multichain_hd::Ed25519Node::master(seed))
    }

    /// The hardened child at `index`. Ed25519 has no other kind.
    pub fn child(&self, index: u32) -> Result<Self, HdError> {
        self.0.child(index).map(Self)
    }

    pub fn derive(&self, path: &[u32]) -> Result<Self, HdError> {
        self.0.derive(path).map(Self)
    }

    /// The Ed25519 secret seed (RFC 8032's 32-byte private key).
    pub fn secret(&self) -> &[u8; 32] {
        self.0.secret()
    }

    pub fn signing_key(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(self.0.secret())
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    /// BIP-32 test vector 1.
    #[test]
    fn bip32_vector_1() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let m = ExtendedKey::master(&seed).unwrap();
        let steps: [(&[u32], &str); 4] = [
            (
                &[],
                "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
            ),
            (
                &[h(0)],
                "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
            ),
            (
                &[h(0), 1],
                "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
            ),
            (
                &[h(0), 1, h(2), 2, 1_000_000_000],
                "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
            ),
        ];
        for (path, xprv) in steps {
            assert_eq!(
                m.derive(path).unwrap().to_extended_private(VERSION_XPRV),
                xprv
            );
        }
    }

    /// BIP-32 test vector 2: a 64-byte seed and the largest indexes.
    #[test]
    fn bip32_vector_2() {
        let seed = hex::decode(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        )
        .unwrap();
        let m = ExtendedKey::master(&seed).unwrap();
        assert_eq!(
            m.to_extended_private(VERSION_XPRV),
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"
        );
        assert_eq!(
            m.derive(&[0, h(2_147_483_647), 1, h(2_147_483_646), 2])
                .unwrap()
                .to_extended_private(VERSION_XPRV),
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j"
        );
    }

    /// BIP-32 test vector 3: a master key whose private key has a leading zero byte, which must
    /// be kept in the hardened child's input.
    #[test]
    fn bip32_vector_3_keeps_leading_zeros() {
        let seed = hex::decode(
            "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
        )
        .unwrap();
        let m = ExtendedKey::master(&seed).unwrap();
        assert_eq!(
            m.to_extended_private(VERSION_XPRV),
            "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6"
        );
        assert_eq!(
            m.derive(&[h(0)]).unwrap().to_extended_private(VERSION_XPRV),
            "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L"
        );
    }

    /// BIP-32 test vector 4: leading zeros in a hardened child's private key, kept when it is
    /// derived from further.
    #[test]
    fn bip32_vector_4_keeps_leading_zeros() {
        let seed = hex::decode("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678")
            .unwrap();
        let m = ExtendedKey::master(&seed).unwrap();
        let steps: [(&[u32], &str); 3] = [
            (
                &[],
                "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv",
            ),
            (
                &[h(0)],
                "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G",
            ),
            (
                &[h(0), h(1)],
                "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1",
            ),
        ];
        for (path, xprv) in steps {
            assert_eq!(
                m.derive(path).unwrap().to_extended_private(VERSION_XPRV),
                xprv
            );
        }
    }

    /// SLIP-0010 test vector 2 for Ed25519: a 64-byte seed and the largest hardened indexes.
    #[cfg(any(feature = "solana", feature = "xrpl"))]
    #[test]
    fn slip10_ed25519_vector_2() {
        let seed = hex::decode(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        )
        .unwrap();
        let m = Ed25519Node::master(&seed);
        // (path, private key, public key without SLIP-0010's leading 00 byte)
        let steps: [(&[u32], &str, &str); 6] = [
            (
                &[],
                "171cb88b1b3c1db25add599712e36245d75bc65a1a5c9e18d76f9f2b1eab4012",
                "8fe9693f8fa62a4305a140b9764c5ee01e455963744fe18204b4fb948249308a",
            ),
            (
                &[h(0)],
                "1559eb2bbec5790b0c65d8693e4d0875b1747f4970ae8b650486ed7470845635",
                "86fab68dcb57aa196c77c5f264f215a112c22a912c10d123b0d03c3c28ef1037",
            ),
            (
                &[h(0), h(2_147_483_647)],
                "ea4f5bfe8694d8bb74b7b59404632fd5968b774ed545e810de9c32a4fb4192f4",
                "5ba3b9ac6e90e83effcd25ac4e58a1365a9e35a3d3ae5eb07b9e4d90bcf7506d",
            ),
            (
                &[h(0), h(2_147_483_647), h(1)],
                "3757c7577170179c7868353ada796c839135b3d30554bbb74a4b1e4a5a58505c",
                "2e66aa57069c86cc18249aecf5cb5a9cebbfd6fadeab056254763874a9352b45",
            ),
            (
                &[h(0), h(2_147_483_647), h(1), h(2_147_483_646)],
                "5837736c89570de861ebc173b1086da4f505d4adb387c6a1b1342d5e4ac9ec72",
                "e33c0f7d81d843c572275f287498e8d408654fdf0d1e065b84e2e6f157aab09b",
            ),
            (
                &[h(0), h(2_147_483_647), h(1), h(2_147_483_646), h(2)],
                "551d333177df541ad876a60ea71f00447931c0a9da16f227c11ea080d7391b8d",
                "47150c75db263559a70d5778bf36abbab30fb061ad69f69ece61a72b0cfa4fc0",
            ),
        ];
        for (path, private, public) in steps {
            let node = m.derive(path).unwrap();
            assert_eq!(hex::encode(node.secret()), private, "{path:?}");
            assert_eq!(hex::encode(&node.public_key()), public, "{path:?}");
        }
    }

    /// SLIP-0010 test vector 1 for Ed25519.
    #[cfg(any(feature = "solana", feature = "xrpl"))]
    #[test]
    fn slip10_ed25519_vector_1() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let m = Ed25519Node::master(&seed);
        assert_eq!(
            hex::encode(m.secret()),
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
        assert_eq!(
            hex::encode(&m.public_key()),
            "a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed"
        );
        let c = m.child(h(0)).unwrap();
        assert_eq!(
            hex::encode(c.secret()),
            "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3"
        );
        assert_eq!(
            hex::encode(&c.public_key()),
            "8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c"
        );
        let last = m
            .derive(&[h(0), h(1), h(2), h(2), h(1_000_000_000)])
            .unwrap();
        assert_eq!(
            hex::encode(last.secret()),
            "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793"
        );
        assert_eq!(
            hex::encode(&last.public_key()),
            "3c24da049451555d51a7014a37337aa4e12d41e485abccfa46b47dfb2af54b7a"
        );
        assert_eq!(m.child(0).err(), Some(HdError::NotHardened));
    }
}
