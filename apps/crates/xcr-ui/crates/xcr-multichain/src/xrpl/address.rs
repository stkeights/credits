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

//! XRP Ledger keys and addresses: classic `r…` addresses, X-addresses that carry a destination
//! tag, and Ed25519 family seeds (`sEd…`).

use zeroize::Zeroize;

use crate::asset::Network;
use crate::base58::{self, RIPPLE};
use crate::hash::{hash160, sha512_half};

pub type AccountId = [u8; 20];

const CLASSIC_PREFIX: u8 = 0x00;
const ED25519_SEED_PREFIX: [u8; 3] = [0x01, 0xe1, 0x4b];
const X_PREFIX_MAINNET: [u8; 2] = [0x05, 0x44];
const X_PREFIX_TESTNET: [u8; 2] = [0x04, 0x93];

/// The Ed25519 secret key the ledger derives from a 16-byte family seed.
pub fn ed25519_secret_from_seed(seed: &[u8; 16]) -> [u8; 32] {
    sha512_half(seed)
}

/// The 33-byte public key as the ledger writes it: `0xED` then the Ed25519 key.
pub fn ledger_public_key(ed25519_public: &[u8; 32]) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = 0xed;
    out[1..].copy_from_slice(ed25519_public);
    out
}

pub fn account_id(ledger_public_key: &[u8; 33]) -> AccountId {
    hash160(ledger_public_key)
}

pub fn classic_address(account: &AccountId) -> String {
    let mut payload = vec![CLASSIC_PREFIX];
    payload.extend_from_slice(account);
    base58::encode_check(RIPPLE, &payload)
}

pub fn parse_classic(text: &str) -> Option<AccountId> {
    let payload = base58::decode_check(RIPPLE, text)?;
    if payload.len() != 21 || payload[0] != CLASSIC_PREFIX {
        return None;
    }
    payload[1..].try_into().ok()
}

/// A family seed in the `sEd…` form that XRP Ledger wallets import.
pub fn encode_ed25519_seed(seed: &[u8; 16]) -> String {
    let mut payload = ED25519_SEED_PREFIX.to_vec();
    payload.extend_from_slice(seed);
    let out = base58::encode_check(RIPPLE, &payload);
    payload.zeroize();
    out
}

pub fn decode_ed25519_seed(text: &str) -> Option<[u8; 16]> {
    let payload = base58::decode_check(RIPPLE, text)?;
    if payload.len() != 19 || payload[..3] != ED25519_SEED_PREFIX {
        return None;
    }
    payload[3..].try_into().ok()
}

/// An X-address (XLS-5): the account and an optional destination tag in one checksummed
/// string, so a tag an exchange requires cannot be left off.
pub fn x_address(account: &AccountId, tag: Option<u32>, network: Network) -> String {
    let mut payload = match network {
        Network::Mainnet => X_PREFIX_MAINNET,
        Network::Practice => X_PREFIX_TESTNET,
    }
    .to_vec();
    payload.extend_from_slice(account);
    payload.push(tag.is_some() as u8);
    payload.extend_from_slice(&tag.unwrap_or(0).to_le_bytes());
    payload.extend_from_slice(&[0u8; 4]);
    base58::encode_check(RIPPLE, &payload)
}

/// Reads an X-address into its account, tag and the network it was made for.
pub fn parse_x_address(text: &str) -> Option<(AccountId, Option<u32>, Network)> {
    let payload = base58::decode_check(RIPPLE, text)?;
    if payload.len() != 31 {
        return None;
    }
    let network = if payload[..2] == X_PREFIX_MAINNET {
        Network::Mainnet
    } else if payload[..2] == X_PREFIX_TESTNET {
        Network::Practice
    } else {
        return None;
    };
    let account: AccountId = payload[2..22].try_into().ok()?;
    let tag = u32::from_le_bytes(payload[23..27].try_into().ok()?);
    // Flag 1 means a 32-bit tag; the reserved upper half must be zero. Any other flag is a
    // format this wallet does not know and must not guess at.
    let tag = match payload[22] {
        0 if tag == 0 => None,
        1 => Some(tag),
        _ => return None,
    };
    (payload[27..] == [0u8; 4]).then_some((account, tag, network))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seed made from the passphrase "masterpassphrase". Expected values come from the
    /// XRP Ledger Foundation's reference library (xrpl-py).
    #[test]
    fn masterpassphrase_ed25519_account() {
        let mut seed = [0u8; 16];
        seed.copy_from_slice(&sha512_half(b"masterpassphrase")[..16]);
        assert_eq!(
            encode_ed25519_seed(&seed),
            "sEdVQ4wvD1AaTG6JA54qt38TengAuiz"
        );
        assert_eq!(
            decode_ed25519_seed("sEdVQ4wvD1AaTG6JA54qt38TengAuiz"),
            Some(seed)
        );
        let secret = ed25519_secret_from_seed(&seed);
        assert_eq!(
            crate::hex::encode(&secret),
            "93d09224d09221b8845e7a9772e0d6259cd01029c557cd95978cc674e0192b25"
        );
        let public = ed25519_dalek::SigningKey::from_bytes(&secret)
            .verifying_key()
            .to_bytes();
        assert_eq!(
            crate::hex::encode(&ledger_public_key(&public)),
            "edaac3f98bb94f451804ef5993c847daaa4e6154f455635659d88aa5c80f156303"
        );
        let account = account_id(&ledger_public_key(&public));
        assert_eq!(
            classic_address(&account),
            "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf"
        );
        assert_eq!(
            parse_classic("rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf"),
            Some(account)
        );
    }

    /// A second seed, so the test does not rest on one value.
    #[test]
    fn second_seed_account() {
        let seed = decode_ed25519_seed("sEdTM1uX8pu2do5XvTnutH6HsouMaM2").unwrap();
        assert_eq!(
            crate::hex::encode(&seed),
            "4c3a1d213fbdfb14c7c28d609469b341"
        );
        let public = ed25519_dalek::SigningKey::from_bytes(&ed25519_secret_from_seed(&seed))
            .verifying_key()
            .to_bytes();
        assert_eq!(
            classic_address(&account_id(&ledger_public_key(&public))),
            "rG31cLyErnqeVj2eomEjBZtq7PYaupGYzL"
        );
    }

    /// X-addresses (XLS-5) as the reference library (xrpl-py) writes them.
    #[test]
    fn x_address_vectors() {
        let account = parse_classic("rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf").unwrap();
        let cases = [
            (
                None,
                Network::Mainnet,
                "XVLhHMPHU98es4dbozjVtdWzVrDjtV5fdx1mHp98tDMoQXb",
            ),
            (
                Some(0),
                Network::Mainnet,
                "XVLhHMPHU98es4dbozjVtdWzVrDjtV8AqEL4xcZj5whKbmc",
            ),
            (
                Some(1),
                Network::Mainnet,
                "XVLhHMPHU98es4dbozjVtdWzVrDjtV8xvjGQTYPiAx6gwDC",
            ),
            (
                Some(u32::MAX),
                Network::Mainnet,
                "XVLhHMPHU98es4dbozjVtdWzVrDjtV18pX8yuPT7y4xaEHi",
            ),
            (
                None,
                Network::Practice,
                "TVE26TYGhfLC7tQDno7G8dGtxSkYQn49b3qD26PK7FcGSKE",
            ),
            (
                Some(12345),
                Network::Practice,
                "TVE26TYGhfLC7tQDno7G8dGtxSkYQn7h4mkJyVSGxTcrDFJ",
            ),
        ];
        for (tag, network, text) in cases {
            assert_eq!(x_address(&account, tag, network), text);
            assert_eq!(parse_x_address(text), Some((account, tag, network)));
        }
        assert_eq!(parse_x_address("rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf"), None);
        assert_eq!(parse_classic("rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpg"), None);
    }
}
