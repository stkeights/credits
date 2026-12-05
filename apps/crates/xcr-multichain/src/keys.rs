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

//! Every external-chain key of one wallet, derived from its master seed.
//!
//! The seed to pass is the wallet's 32-byte master seed (`UnlockedSeed::master()` in
//! `xcr-sdk`), never the per-network seed Credits signs with: other chains tell mainnet from
//! test networks by coin type and chain id, and a key derived from the per-network seed could
//! not be found again from the recovery phrase by anything but this exact build.
//!
//! | Chain | Scheme | Mainnet path | Practice path |
//! |---|---|---|---|
//! | Bitcoin | BIP-32, BIP-84 | `m/84'/0'/0'/change/i` | `m/84'/1'/0'/change/i` |
//! | Litecoin | BIP-32, BIP-84 | `m/84'/2'/0'/change/i` | `m/84'/1'/0'/change/i` |

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::asset::{ChainId, Network};
use crate::hd::{ExtendedKey, HdError, h};
use crate::utxo::UtxoParams;
use crate::utxo;

// The derivation paths below are frozen: a user's funds sit at these paths, so changing one
// would show an empty wallet for the same recovery phrase. A new key type gets a new path
// next to the old ones (`tests/frozen_seed_derivation.rs` pins every one of them).

/// BIP-84 purpose: native SegWit accounts on Bitcoin and Litecoin.
pub const BIP84_PURPOSE: u32 = h(84);

/// `m/84'/coin'/0'`: the BIP-84 account of a UTXO chain on `network`, or `None` for a chain
/// that is not UTXO-based.
pub fn utxo_account_path(chain: ChainId, network: Network) -> Option<[u32; 3]> {
    let params = UtxoParams::for_chain(chain, network)?;
    Some([BIP84_PURPOSE, h(params.coin_type), h(0)])
}

/// Addresses looked at past the last used one before a chain is taken to hold nothing more
/// (BIP-44's gap limit).
pub const GAP_LIMIT: u32 = 20;

/// Which side of a Bitcoin or Litecoin account an address is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Branch {
    /// Addresses given out to be paid.
    Receive = 0,
    /// Addresses that take the change of the wallet's own payments.
    Change = 1,
}

/// One wallet's keys on every external chain. Everything secret is wiped when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ExternalKeys {
    #[zeroize(skip)]
    network: Network,
    bitcoin_account: ExtendedKey,
    litecoin_account: ExtendedKey,
}

impl ExternalKeys {
    pub fn derive(master_seed: &[u8; 32], network: Network) -> Result<Self, HdError> {
        let root = ExtendedKey::master(master_seed)?;
        let account =
            |chain| root.derive(&utxo_account_path(chain, network).expect("a UTXO chain"));
        Ok(Self {
            network,
            bitcoin_account: account(ChainId::Bitcoin)?,
            litecoin_account: account(ChainId::Litecoin)?,
        })
    }

    pub fn network(&self) -> Network {
        self.network
    }

    fn utxo_account(&self, chain: ChainId) -> Option<(&ExtendedKey, UtxoParams)> {
        let params = UtxoParams::for_chain(chain, self.network)?;
        Some(match chain {
            ChainId::Bitcoin => (&self.bitcoin_account, params),
            _ => (&self.litecoin_account, params),
        })
    }

    /// The key of one Bitcoin or Litecoin address. `None` for any other chain.
    pub fn utxo_key(&self, chain: ChainId, branch: Branch, index: u32) -> Option<ExtendedKey> {
        let (account, _) = self.utxo_account(chain)?;
        account.derive(&[branch as u32, index]).ok()
    }

    /// One Bitcoin or Litecoin native-SegWit address. `None` for any other chain.
    pub fn utxo_address(&self, chain: ChainId, branch: Branch, index: u32) -> Option<String> {
        let (_, params) = self.utxo_account(chain)?;
        let key = self.utxo_key(chain, branch, index)?;
        Some(utxo::address::p2wpkh_address(&params, &key.public_key()))
    }

    /// The address people pay on `chain`. This is the first receive address; the app moves on
    /// to later ones as each is used.
    pub fn address(&self, chain: ChainId) -> String {
        self.utxo_address(chain, Branch::Receive, 0)
            .expect("a UTXO chain")
    }

    /// The secret that restores `chain`'s funds in that chain's own wallets, so nobody is
    /// locked into this app. Show it only after the owner has unlocked and confirmed.
    pub fn export(&self, chain: ChainId) -> KeyExport {
        match chain {
            ChainId::Bitcoin | ChainId::Litecoin => {
                let (account, params) = self.utxo_account(chain).expect("a UTXO chain");
                let first = self
                    .utxo_key(chain, Branch::Receive, 0)
                    .expect("a UTXO chain");
                KeyExport {
                    format: "BIP-84 account private key",
                    secret: account.to_extended_private(params.account_key_version),
                    note: "Import as a native SegWit (BIP-84) account in a wallet such as \
                           Sparrow or Electrum. It restores every address of this account.",
                    extra_label: "First address private key (WIF)",
                    extra: Some(utxo::address::to_wif(&params, first.private_key())),
                }
            }
        }
    }
}

/// A chain's secret in the form its own wallets import. Wiped when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyExport {
    /// What kind of secret this is.
    #[zeroize(skip)]
    pub format: &'static str,
    pub secret: String,
    /// How to use it elsewhere.
    #[zeroize(skip)]
    pub note: &'static str,
    /// What [`Self::extra`] is, when there is one.
    #[zeroize(skip)]
    pub extra_label: &'static str,
    /// A second form some wallets want.
    pub extra: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seed `01 02 … 20`. Every expected value below was produced by independent
    /// reference libraries (bip_utils for BIP-32, BIP-84 and SLIP-0010; xrpl-py for the XRP
    /// Ledger), not by this crate.
    fn seed() -> [u8; 32] {
        core::array::from_fn(|i| i as u8 + 1)
    }

    #[test]
    fn mainnet_addresses_match_reference_wallets() {
        let keys = ExternalKeys::derive(&seed(), Network::Mainnet).unwrap();
        let u = |chain, branch, i| keys.utxo_address(chain, branch, i).unwrap();
        assert_eq!(
            u(ChainId::Bitcoin, Branch::Receive, 0),
            "bc1qdzhknwz3lgkjnfad07qrnvdeqyfamgthajllzx"
        );
        assert_eq!(
            u(ChainId::Bitcoin, Branch::Receive, 1),
            "bc1qtr6rh04jl055lrmp9f77kltdwh3a27uggmm8ly"
        );
        assert_eq!(
            u(ChainId::Bitcoin, Branch::Change, 0),
            "bc1q7gegha7p4r4lrrjtlrehuczp33gjx4ta07c2ry"
        );
        assert_eq!(
            u(ChainId::Bitcoin, Branch::Change, 1),
            "bc1qa5k3kle7sdv2z6mslu7z7x5pyu7jzyk7l83a3v"
        );
        assert_eq!(
            u(ChainId::Litecoin, Branch::Receive, 0),
            "ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25"
        );
        assert_eq!(
            u(ChainId::Litecoin, Branch::Receive, 1),
            "ltc1ql2dnu4tz0yn5ld6ns2lcqrnt5yny9vhpjfcfe3"
        );
        assert_eq!(
            u(ChainId::Litecoin, Branch::Change, 0),
            "ltc1qx622h2w73sjzkpzdwlu8fdn2gefyts0clala0s"
        );
    }

    #[test]
    fn practice_addresses_use_test_networks() {
        let keys = ExternalKeys::derive(&seed(), Network::Practice).unwrap();
        assert_eq!(
            keys.address(ChainId::Bitcoin),
            "tb1qe26kwdaskhqq8ud570razgvzuanmtg5emg37ln"
        );
        assert_eq!(
            keys.utxo_address(ChainId::Bitcoin, Branch::Change, 1)
                .unwrap(),
            "tb1qd86fgphasge93nr8wgckrzlktpppr7kjzxxqps"
        );
        assert_eq!(
            keys.address(ChainId::Litecoin),
            "tltc1qe26kwdaskhqq8ud570razgvzuanmtg5ezqnq06"
        );
    }

    #[test]
    fn exports_open_the_same_accounts_elsewhere() {
        let keys = ExternalKeys::derive(&seed(), Network::Mainnet).unwrap();
        let btc = keys.export(ChainId::Bitcoin);
        assert_eq!(
            btc.secret,
            "zprvAdjKRGvM2ErMHBjg7AKG6HCLYfFLk2t4vnhRxmPdnqziNJgKSPPda5eu1Y6FP1ungZCRp2YhvWLPrBteSQ3M7uzY7MVXQFwfUSUpfm2ytR7"
        );
        assert_eq!(
            btc.extra.as_ref().unwrap(),
            "Kwn46Vs8JAUBzwxJhfY8GzaWVQidvQMZTvTdFVCfNp1ThKZCD3vw"
        );
        let ltc = keys.export(ChainId::Litecoin);
        assert_eq!(
            ltc.secret,
            "zprvAcfwWwngbxUDPns3oZzqgNFUfkwxMLjPFT1akUs4xSqvKGwFgzyNUBesm3KXCvLh3cdUm5S1i1huUTiNS7VpwJUURHonauLvRvJ4dLnekRB"
        );
        assert_eq!(
            ltc.extra.as_ref().unwrap(),
            "T7QvH81sR8HW2ki3r1nqRtizr6ohYbbF7UmFg9dvhEsEhEPrWNda"
        );

        let practice = ExternalKeys::derive(&seed(), Network::Practice).unwrap();
        assert_eq!(
            practice.export(ChainId::Bitcoin).secret,
            "vprv9K9zEqhS6xcN3h1j3hx6zt6d82nzTmJHHiG7Xqc7V7Mh4HoaPueixUPwfGxe4Z4VWcUGXkJy21JDeMM3JC1i3jfTwbGbtoBP1hNcjJAi7Vu"
        );
        assert_eq!(
            practice.export(ChainId::Litecoin).secret,
            "ttpv9BzQ7yKdMoGf7mDz4AcNC1q69DXcozDWdSKyccmyX3WHvpLbn4X4pm9v1CATN1N4s22pUxKQRpoKUGNRsMZriV4YskPC4Y8oMtHSi5LnLTv"
        );
    }

    /// Bitcoin and Litecoin keys and Credits' own keys come from the same master seed by
    /// different functions: BIP-32 (HMAC-SHA512 keyed "Bitcoin seed") at hardened purpose,
    /// coin-type and account levels here, and `xcr-core`'s length-prefixed SHA-256 `domain_hash`
    /// under `XCR.WALLET.*` tags there. Neither tree contains a key of the other.
    #[test]
    fn external_keys_are_separate_from_credits_keys() {
        let master = seed();
        let keys = ExternalKeys::derive(&master, Network::Mainnet).unwrap();
        let practice = ExternalKeys::derive(&master, Network::Practice).unwrap();
        // What `xcr-core` derives from the master seed itself (`xcr-secrets` `network_seed`,
        // `xcr-sdk` `wallet_keys`, `history`, `subscriptions`, guardian keys).
        let mut credits: Vec<[u8; 32]> = vec![master];
        for chain_id in ["xcr-mainnet-2027", "xcr-testnet-beta-2027"] {
            credits.push(
                xcr_crypto::domain_hash(
                    "XCR.WALLET.NETWORK_SEED.V1",
                    &[chain_id.as_bytes(), &master],
                )
                .0,
            );
        }
        for tag in [
            "XCR.WALLET.STEALTH_KEY.V1",
            "XCR.WALLET.POCKET_KEY.V1",
            "XCR.WALLET.HISTORY_KEY.V1",
            "XCR.WALLET.SUBS_KEY.V1",
            "XCR.WALLET.PQ_GUARDIAN.V1",
        ] {
            credits.push(xcr_crypto::domain_hash(tag, &[&master]).0);
        }

        let mut external: Vec<[u8; 32]> = Vec::new();
        for k in [&keys, &practice] {
            for chain in [ChainId::Bitcoin, ChainId::Litecoin] {
                let (account, _) = k.utxo_account(chain).unwrap();
                external.push(*account.private_key());
                for branch in [Branch::Receive, Branch::Change] {
                    external.push(*k.utxo_key(chain, branch, 0).unwrap().private_key());
                }
            }
        }
        for e in &external {
            assert!(
                !credits.contains(e),
                "an external key equals a Credits value"
            );
        }

        // Every chain sits under its own hardened purpose and coin type; the account-based
        // chains keep one key for all networks (chain ids and clusters tell those apart).
        let distinct_mainnet = [
            *keys.bitcoin_account.private_key(),
            *keys.litecoin_account.private_key(),
        ];
        for (i, a) in distinct_mainnet.iter().enumerate() {
            for b in &distinct_mainnet[i + 1..] {
                assert_ne!(a, b);
            }
        }
        // On the test networks Bitcoin and Litecoin share BIP-44's testnet coin type 1, as other
        // wallets do, so their practice keys are the same (test coins only).
        assert_eq!(
            practice.bitcoin_account.private_key(),
            practice.litecoin_account.private_key()
        );
    }

    #[test]
    fn a_different_seed_gives_unrelated_keys() {
        let a = ExternalKeys::derive(&seed(), Network::Mainnet).unwrap();
        let b = ExternalKeys::derive(&[7u8; 32], Network::Mainnet).unwrap();
        for chain in ChainId::ALL {
            assert_ne!(a.address(chain), b.address(chain));
        }
    }

    /// None of the secret key types can be printed: they have no `Debug` at all, so a stray
    /// `{:?}` or `dbg!` cannot leak them into a log (checked by autoref method resolution).
    #[test]
    #[allow(clippy::needless_borrow)] // the borrow is what selects the method
    fn secret_key_types_have_no_debug() {
        use core::marker::PhantomData;
        struct Probe<T>(PhantomData<T>);
        trait HasDebug {
            fn has_debug(&self) -> bool {
                true
            }
        }
        impl<T: core::fmt::Debug> HasDebug for Probe<T> {}
        trait NoDebug {
            fn has_debug(&self) -> bool {
                false
            }
        }
        impl<T> NoDebug for &Probe<T> {}

        // The probe itself tells the two apart.
        assert!((&Probe::<u8>(PhantomData)).has_debug());
        assert!(!(&Probe::<ExtendedKey>(PhantomData)).has_debug());
        assert!(!(&Probe::<ExternalKeys>(PhantomData)).has_debug());
        assert!(!(&Probe::<KeyExport>(PhantomData)).has_debug());
    }
}
