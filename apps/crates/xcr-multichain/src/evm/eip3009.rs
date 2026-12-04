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

//! Gasless USDC: an EIP-3009 `TransferWithAuthorization` signed off-chain (EIP-712), which
//! whoever is being paid submits and pays the gas for. The wallet needs no ether.
//!
//! The signature covers the token contract and chain through the EIP-712 domain. Before
//! signing, compare [`Domain::separator`] with the contract's own `DOMAIN_SEPARATOR()`: if they
//! differ, the signature would be useless there and the wallet must not produce it.

use super::address::Address;
use super::tx::{SignError, pad_address, pad_u128, sign_hash};
use crate::hash::keccak256;

/// The EIP-712 domain of a token contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    pub name: String,
    pub version: String,
    pub chain_id: u64,
    pub verifying_contract: Address,
}

impl Domain {
    pub fn separator(&self) -> [u8; 32] {
        let type_hash = keccak256(
            b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
        );
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(&type_hash);
        buf.extend_from_slice(&keccak256(self.name.as_bytes()));
        buf.extend_from_slice(&keccak256(self.version.as_bytes()));
        buf.extend_from_slice(&pad_u128(self.chain_id as u128));
        buf.extend_from_slice(&pad_address(&self.verifying_contract));
        keccak256(&buf)
    }
}

/// Permission for one transfer of `value` from `from` to `to`, usable once (`nonce`) and only
/// between `valid_after` and `valid_before` (Unix seconds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferAuthorization {
    pub from: Address,
    pub to: Address,
    pub value: u128,
    pub valid_after: u64,
    pub valid_before: u64,
    /// Random, and never reused for the same `from`.
    pub nonce: [u8; 32],
}

/// The signature the token contract checks, as `v`, `r`, `s`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorizationSignature {
    pub v: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

impl TransferAuthorization {
    pub fn struct_hash(&self) -> [u8; 32] {
        let type_hash = keccak256(
            b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
        );
        let mut buf = Vec::with_capacity(224);
        buf.extend_from_slice(&type_hash);
        buf.extend_from_slice(&pad_address(&self.from));
        buf.extend_from_slice(&pad_address(&self.to));
        buf.extend_from_slice(&pad_u128(self.value));
        buf.extend_from_slice(&pad_u128(self.valid_after as u128));
        buf.extend_from_slice(&pad_u128(self.valid_before as u128));
        buf.extend_from_slice(&self.nonce);
        keccak256(&buf)
    }

    /// The EIP-712 digest: `keccak256(0x19 0x01 || domain separator || struct hash)`.
    pub fn digest(&self, domain_separator: &[u8; 32]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(66);
        buf.extend_from_slice(&[0x19, 0x01]);
        buf.extend_from_slice(domain_separator);
        buf.extend_from_slice(&self.struct_hash());
        keccak256(&buf)
    }

    pub fn sign(
        &self,
        domain_separator: &[u8; 32],
        private_key: &[u8; 32],
    ) -> Result<AuthorizationSignature, SignError> {
        let (r, s, parity) = sign_hash(private_key, &self.digest(domain_separator))?;
        Ok(AuthorizationSignature {
            v: 27 + parity,
            r,
            s,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evm::address;
    use crate::hex;

    fn authorization() -> TransferAuthorization {
        TransferAuthorization {
            from: address::parse("0x250Cd076687dbDB7b6B88E83aF5a5d8Eba850f6e").unwrap(),
            to: address::parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap(),
            value: 12_500_000,
            valid_after: 0,
            valid_before: 1_800_000_000,
            nonce: [0x11; 32],
        }
    }

    /// Expected values come from eth-account's EIP-712 implementation. The Ethereum separator
    /// is also the value USDC's contract reports from `DOMAIN_SEPARATOR()`.
    #[test]
    fn matches_reference_signatures() {
        let key: [u8; 32] =
            hex::decode_array("4f7efdb6f999e8f90d09f23c84c9c404f297c92d790dab48307959f3b9fc9cce")
                .unwrap();
        let cases = [
            (
                1u64,
                "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                "06c37168a7db5138defc7866392bb87a741f9b3d104deb5094588ce041cae335",
                "0678bc8ea612eb89c536be7740dd25fbb44b4e6d2439f2119874fab9bfade234465e8a1563c0eaf1de0aa38f5cef5ff433e9808198549f11702d8e2d130322e01c",
            ),
            (
                8453,
                "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "02fa7265e7c5d81118673727957699e4d68f74cd74b7db77da710fe8a2c7834f",
                "f3283399af57ef4e746de445a225f216aa4ba979237d4164902d1b9f982e67fe68c199719b34251d8e521d1115ae7cdc0c7674defd8bd87627c6fc8a497c4d341c",
            ),
        ];
        for (chain_id, contract, separator, signature) in cases {
            let domain = Domain {
                name: "USD Coin".into(),
                version: "2".into(),
                chain_id,
                verifying_contract: address::parse(contract).unwrap(),
            };
            let sep = domain.separator();
            assert_eq!(hex::encode(&sep), separator);
            let auth = authorization();
            assert_eq!(
                hex::encode(&auth.struct_hash()),
                "13cf02de98450f205e9cf756789a249884fe5b9f2c0c140c1b50b9395874ea01"
            );
            let sig = auth.sign(&sep, &key).unwrap();
            let mut joined = sig.r.to_vec();
            joined.extend_from_slice(&sig.s);
            joined.push(sig.v);
            assert_eq!(hex::encode(&joined), signature);
        }
    }
}
