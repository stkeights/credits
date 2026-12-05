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

//! Hierarchical key derivation: BIP-32 for secp256k1 (Bitcoin and Litecoin).
//!
//! A Credits recovery phrase encodes the wallet's 32-byte master seed directly. It is not a
//! BIP-39 phrase, so there is no PBKDF2 step: the master seed is the seed both schemes start
//! from. Other wallets therefore cannot restore these keys from the words alone, which is why
//! the app can export every external key in the format each chain's own wallets import.

use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{NonZeroScalar, PublicKey, Scalar};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::base58;
use crate::hash::{hash160, hmac_sha512};

/// Marks a path step as hardened.
pub const HARDENED: u32 = 0x8000_0000;

/// A hardened path step, written `n'`.
pub const fn h(n: u32) -> u32 {
    n | HARDENED
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdError {
    /// The derived key is not a valid secp256k1 scalar. BIP-32 says to move to the next index;
    /// the chance is below one in 2^127.
    InvalidKey,
    /// More than 255 steps.
    TooDeep,
}

/// The HMAC-SHA512 key of BIP-32 master key generation (secp256k1). Frozen.
pub const BIP32_HMAC_KEY: &[u8] = b"Bitcoin seed";

/// A BIP-32 extended private key. Wiped when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ExtendedKey {
    key: [u8; 32],
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

impl ExtendedKey {
    /// The root key for `seed` (BIP-32 "master key generation").
    pub fn master(seed: &[u8]) -> Result<Self, HdError> {
        let mut i = hmac_sha512(BIP32_HMAC_KEY, seed);
        let mut key = [0u8; 32];
        let mut chain_code = [0u8; 32];
        key.copy_from_slice(&i[..32]);
        chain_code.copy_from_slice(&i[32..]);
        i.zeroize();
        let ok = scalar(&key).is_some();
        let out = Self {
            key,
            chain_code,
            depth: 0,
            parent_fingerprint: [0; 4],
            child_number: 0,
        };
        // The arrays are `Copy`: wipe the stack copies the struct was built from.
        key.zeroize();
        chain_code.zeroize();
        if ok {
            Ok(out)
        } else {
            Err(HdError::InvalidKey)
        }
    }

    /// The child at `index`; hardened when [`HARDENED`] is set.
    pub fn child(&self, index: u32) -> Result<Self, HdError> {
        let mut parent = scalar(&self.key).ok_or(HdError::InvalidKey)?;
        let public = compressed_public(&parent);
        let mut data = Vec::with_capacity(37);
        if index & HARDENED != 0 {
            data.push(0);
            data.extend_from_slice(&self.key);
        } else {
            data.extend_from_slice(&public);
        }
        data.extend_from_slice(&index.to_be_bytes());
        let mut i = hmac_sha512(&self.chain_code, &data);
        data.zeroize();

        let mut il = [0u8; 32];
        il.copy_from_slice(&i[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&i[32..]);
        i.zeroize();

        // A tweak at or above the curve order, or a zero child key, is invalid.
        let tweak: Option<Scalar> = Scalar::from_repr(il.into()).into();
        il.zeroize();
        let Some(mut tweak) = tweak else {
            parent.zeroize();
            chain_code.zeroize();
            return Err(HdError::InvalidKey);
        };
        let mut sum = tweak + *parent;
        tweak.zeroize();
        parent.zeroize();
        let child: Option<NonZeroScalar> = NonZeroScalar::new(sum).into();
        sum.zeroize();
        let Some(mut child) = child else {
            chain_code.zeroize();
            return Err(HdError::InvalidKey);
        };
        let mut key: [u8; 32] = child.to_bytes().into();
        child.zeroize();

        let mut fingerprint = [0u8; 4];
        fingerprint.copy_from_slice(&hash160(&public)[..4]);
        let depth = self.depth.checked_add(1).ok_or(HdError::TooDeep);
        let out = depth.map(|depth| Self {
            key,
            chain_code,
            depth,
            parent_fingerprint: fingerprint,
            child_number: index,
        });
        key.zeroize();
        chain_code.zeroize();
        out
    }

    /// Follows `path` from this key.
    pub fn derive(&self, path: &[u32]) -> Result<Self, HdError> {
        let mut key = self.clone();
        for &index in path {
            key = key.child(index)?;
        }
        Ok(key)
    }

    pub fn private_key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The 33-byte compressed public key.
    pub fn public_key(&self) -> [u8; 33] {
        compressed_public(&scalar(&self.key).expect("checked when derived"))
    }

    /// Serialises the private key under four `version` bytes: `xprv`, or SLIP-132's `zprv` for
    /// a native-SegWit account. This string spends every address below this key.
    pub fn to_extended_private(&self, version: [u8; 4]) -> String {
        let mut raw = Vec::with_capacity(78);
        raw.extend_from_slice(&version);
        raw.push(self.depth);
        raw.extend_from_slice(&self.parent_fingerprint);
        raw.extend_from_slice(&self.child_number.to_be_bytes());
        raw.extend_from_slice(&self.chain_code);
        raw.push(0);
        raw.extend_from_slice(&self.key);
        let out = base58::encode_check(base58::BITCOIN, &raw);
        raw.zeroize();
        out
    }
}

/// `xprv`: a mainnet BIP-32 private key.
pub const VERSION_XPRV: [u8; 4] = [0x04, 0x88, 0xad, 0xe4];
/// `zprv`: a mainnet BIP-84 (native SegWit) account private key, as wallets import it.
pub const VERSION_ZPRV: [u8; 4] = [0x04, 0xb2, 0x43, 0x0c];
/// `vprv`: the test-network BIP-84 account private key.
pub const VERSION_VPRV: [u8; 4] = [0x04, 0x5f, 0x18, 0xbc];

fn scalar(key: &[u8; 32]) -> Option<NonZeroScalar> {
    NonZeroScalar::from_repr((*key).into()).into()
}

fn compressed_public(key: &NonZeroScalar) -> [u8; 33] {
    let point = PublicKey::from_secret_scalar(key).to_sec1_point(true);
    point.as_bytes().try_into().expect("33 bytes")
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
}
