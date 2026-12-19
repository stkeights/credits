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
//! | Ethereum, Base, Arbitrum | BIP-32, BIP-44 | `m/44'/60'/0'/0/0` | the same |
//! | Solana | SLIP-0010 | `m/44'/501'/0'/0'` | the same |
//! | XRP Ledger | SLIP-0010, then a family seed | `m/44'/144'/0'/0'/0'` | the same |
//!
//! The XRP Ledger's own wallets import an Ed25519 key only as a 16-byte family seed (`sEd…`),
//! not as a raw key. So the first 16 bytes of the SLIP-0010 key at the path above become the
//! family seed, and the account key comes from that seed the way the ledger defines. The
//! exported `sEd…` string then opens the same account in any XRP Ledger wallet.
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]`
//!
//! Zero L1 fork impact, but changing BIP-32/BIP-84/BIP-44/SLIP-0010 derivation paths or XRPL
//! family-seed extraction strands users' external-chain funds for the same recovery phrase.
//! See `xcr-org/.github/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use xcr_crypto::multichain_hd::{
    self, MultichainId, MultichainNetwork, UtxoBranch,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::asset::{ChainId, Network};
#[cfg(feature = "evm")]
use crate::evm;
use crate::hd::{ExtendedKey, HdError};
#[cfg(feature = "solana")]
use crate::solana;
#[cfg(feature = "xrpl")]
use crate::xrpl;

// The derivation paths below are frozen: a user's funds sit at these paths, so changing one
// would show an empty wallet for the same recovery phrase. A new key type gets a new path
// next to the old ones (`tests/frozen_seed_derivation.rs` pins every one of them).

/// BIP-84 purpose: native SegWit accounts on Bitcoin and Litecoin.
pub const BIP84_PURPOSE: u32 = multichain_hd::BIP84_PURPOSE;
/// `m/44'/60'/0'/0/0`: the Ethereum key, also used on Base and Arbitrum.
#[cfg(feature = "evm")]
pub const EVM_PATH: [u32; 5] = multichain_hd::EVM_PATH;
/// `m/44'/501'/0'/0'`: the Solana key (SLIP-0010 Ed25519).
#[cfg(feature = "solana")]
pub const SOLANA_PATH: [u32; 4] = multichain_hd::SOLANA_PATH;
/// `m/44'/144'/0'/0'/0'`: the SLIP-0010 Ed25519 key whose first 16 bytes are the XRP Ledger
/// family seed.
#[cfg(feature = "xrpl")]
pub const XRPL_PATH: [u32; 5] = multichain_hd::XRPL_PATH;

const fn to_protocol_network(network: Network) -> MultichainNetwork {
    match network {
        Network::Mainnet => MultichainNetwork::Mainnet,
        Network::Practice => MultichainNetwork::Practice,
    }
}

const fn from_protocol_network(network: MultichainNetwork) -> Network {
    match network {
        MultichainNetwork::Mainnet => Network::Mainnet,
        MultichainNetwork::Practice => Network::Practice,
    }
}

const fn to_protocol_chain(chain: ChainId) -> MultichainId {
    match chain {
        ChainId::Bitcoin => MultichainId::Bitcoin,
        ChainId::Litecoin => MultichainId::Litecoin,
        #[cfg(feature = "evm")]
        ChainId::Ethereum => MultichainId::Ethereum,
        #[cfg(feature = "evm")]
        ChainId::Base => MultichainId::Base,
        #[cfg(feature = "evm")]
        ChainId::Arbitrum => MultichainId::Arbitrum,
        #[cfg(feature = "solana")]
        ChainId::Solana => MultichainId::Solana,
        #[cfg(feature = "xrpl")]
        ChainId::Xrpl => MultichainId::Xrpl,
    }
}

const fn to_protocol_branch(branch: Branch) -> UtxoBranch {
    match branch {
        Branch::Receive => UtxoBranch::Receive,
        Branch::Change => UtxoBranch::Change,
    }
}

/// `m/84'/coin'/0'`: the BIP-84 account of a UTXO chain on `network`, or `None` for a chain
/// that is not UTXO-based.
pub fn utxo_account_path(chain: ChainId, network: Network) -> Option<[u32; 3]> {
    multichain_hd::utxo_account_path(to_protocol_chain(chain), to_protocol_network(network))
}

/// Addresses looked at past the last used one before a chain is taken to hold nothing more
/// (BIP-44's gap limit).
pub const GAP_LIMIT: u32 = multichain_hd::GAP_LIMIT;

/// Which side of a Bitcoin or Litecoin account an address is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Branch {
    /// Addresses given out to be paid.
    Receive = 0,
    /// Addresses that take the change of the wallet's own payments.
    Change = 1,
}

/// One wallet's keys on every external chain. Everything secret is wiped when dropped.
pub struct ExternalKeys {
    inner: multichain_hd::ExternalKeys,
}

impl ExternalKeys {
    pub fn derive(master_seed: &[u8; 32], network: Network) -> Result<Self, HdError> {
        let inner =
            multichain_hd::ExternalKeys::derive(master_seed, to_protocol_network(network))?;
        Ok(Self { inner })
    }

    pub fn network(&self) -> Network {
        from_protocol_network(self.inner.network())
    }

    /// The key of one Bitcoin or Litecoin address. `None` for any other chain.
    pub fn utxo_key(&self, chain: ChainId, branch: Branch, index: u32) -> Option<ExtendedKey> {
        self.inner
            .utxo_key(to_protocol_chain(chain), to_protocol_branch(branch), index)
    }

    /// One Bitcoin or Litecoin native-SegWit address. `None` for any other chain.
    pub fn utxo_address(&self, chain: ChainId, branch: Branch, index: u32) -> Option<String> {
        self.inner
            .utxo_address(to_protocol_chain(chain), to_protocol_branch(branch), index)
    }

    /// The key that signs on Ethereum, Base and Arbitrum.
    #[cfg(feature = "evm")]
    pub fn evm_key(&self) -> &ExtendedKey {
        self.inner.evm_key()
    }

    #[cfg(feature = "evm")]
    pub fn evm_address(&self) -> evm::address::Address {
        self.inner.evm_address()
    }

    #[cfg(feature = "solana")]
    pub fn solana_signing_key(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(self.inner.solana_node().secret())
    }

    #[cfg(feature = "solana")]
    pub fn solana_pubkey(&self) -> solana::address::Pubkey {
        self.inner.solana_pubkey()
    }

    #[cfg(feature = "xrpl")]
    pub fn xrpl_signing_key(&self) -> ed25519_dalek::SigningKey {
        let mut secret = self.inner.xrpl_ed25519_secret();
        let key = ed25519_dalek::SigningKey::from_bytes(&secret);
        secret.zeroize();
        key
    }

    /// The 33-byte public key as the XRP Ledger writes it.
    #[cfg(feature = "xrpl")]
    pub fn xrpl_public_key(&self) -> [u8; 33] {
        self.inner.xrpl_public_key()
    }

    #[cfg(feature = "xrpl")]
    pub fn xrpl_account(&self) -> xrpl::address::AccountId {
        self.inner.xrpl_account()
    }

    /// The address people pay on `chain`. For Bitcoin and Litecoin this is the first receive
    /// address; the app moves on to later ones as each is used.
    pub fn address(&self, chain: ChainId) -> String {
        self.inner.address(to_protocol_chain(chain))
    }

    /// The secret that restores `chain`'s funds in that chain's own wallets, so nobody is
    /// locked into this app. Show it only after the owner has unlocked and confirmed.
    pub fn export(&self, chain: ChainId) -> KeyExport {
        let mut exported = self.inner.export(to_protocol_chain(chain));
        let note = match chain {
            ChainId::Bitcoin | ChainId::Litecoin => {
                "Import as a native SegWit (BIP-84) account in a wallet such as \
                 Sparrow or Electrum. It restores every address of this account."
            }
            #[cfg(feature = "evm")]
            ChainId::Ethereum | ChainId::Base | ChainId::Arbitrum => {
                "Import as a private key in any Ethereum wallet. The same key holds \
                 your Ethereum, Base and Arbitrum balances."
            }
            #[cfg(feature = "solana")]
            ChainId::Solana => {
                "Import as a private key in a Solana wallet such as Phantom or \
                 Solflare."
            }
            #[cfg(feature = "xrpl")]
            ChainId::Xrpl => {
                "Import as a family seed (secret) in an XRP Ledger wallet such as Xaman."
            }
        };
        KeyExport {
            format: exported.format,
            secret: core::mem::take(&mut exported.secret),
            note,
            extra_label: exported.extra_label,
            extra: exported.extra.take(),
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
        #[cfg(feature = "evm")]
        for chain in [ChainId::Ethereum, ChainId::Base, ChainId::Arbitrum] {
            assert_eq!(
                keys.address(chain),
                "0x250Cd076687dbDB7b6B88E83aF5a5d8Eba850f6e"
            );
        }
        #[cfg(feature = "solana")]
        {
            assert_eq!(
                keys.address(ChainId::Solana),
                "DVEqKrqiNPB8XLN9UmgLuEjEbdEovS9qKiLfcENTo23F"
            );
            assert_eq!(keys.utxo_address(ChainId::Solana, Branch::Receive, 0), None);
        }
        #[cfg(feature = "xrpl")]
        assert_eq!(
            keys.address(ChainId::Xrpl),
            "raH4GCtncpFBZHtxTsZAU5ieinSp9yCchk"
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
        // Account-based chains keep their address; the chain id or cluster tells networks
        // apart.
        #[cfg(any(feature = "evm", feature = "solana", feature = "xrpl"))]
        {
            let main = ExternalKeys::derive(&seed(), Network::Mainnet).unwrap();
            #[cfg(feature = "evm")]
            assert_eq!(
                keys.address(ChainId::Ethereum),
                main.address(ChainId::Ethereum)
            );
            #[cfg(feature = "solana")]
            assert_eq!(keys.address(ChainId::Solana), main.address(ChainId::Solana));
            #[cfg(feature = "xrpl")]
            assert_eq!(keys.address(ChainId::Xrpl), main.address(ChainId::Xrpl));
        }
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
        #[cfg(feature = "evm")]
        assert_eq!(
            keys.export(ChainId::Base).secret,
            "0x4f7efdb6f999e8f90d09f23c84c9c404f297c92d790dab48307959f3b9fc9cce"
        );
        #[cfg(feature = "solana")]
        assert_eq!(
            keys.export(ChainId::Solana).secret,
            "4tMvCfpxGWqtyyoo8mt6Vix1s5pKQCwKn2Zoy7LM7cvwPDSg3kpNHVjsY9UgGLm7aELkmLw5kZ3iSrwnCyHbLr1"
        );
        #[cfg(feature = "xrpl")]
        assert_eq!(
            keys.export(ChainId::Xrpl).secret,
            "sEdT5XZZwwbcxzpgRsvH7XGwPnGfYLZ"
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

    /// Keys for other chains and Credits' own keys come from the same master seed by different
    /// functions: BIP-32 and SLIP-0010 (HMAC-SHA512 keyed "Bitcoin seed" or "ed25519 seed") at
    /// hardened purpose, coin-type and account levels here, and `xcr-core`'s length-prefixed
    /// SHA-256 `domain_hash` under `XCR.WALLET.*` tags there. Neither tree contains a key of the
    /// other, and no external key is the seed or a value Credits derives from it directly.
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

        let root = ExtendedKey::master(&master).unwrap();
        let account_key = |chain, network| {
            root.derive(&utxo_account_path(chain, network).unwrap())
                .unwrap()
        };
        let mut external: Vec<[u8; 32]> = Vec::new();
        for k in [&keys, &practice] {
            for chain in [ChainId::Bitcoin, ChainId::Litecoin] {
                external.push(*account_key(chain, k.network()).private_key());
                for branch in [Branch::Receive, Branch::Change] {
                    external.push(*k.utxo_key(chain, branch, 0).unwrap().private_key());
                }
            }
            #[cfg(feature = "evm")]
            external.push(*k.evm_key().private_key());
            #[cfg(feature = "solana")]
            {
                external.push(*k.inner.solana_node().secret());
                external.push(k.solana_signing_key().to_bytes());
            }
            #[cfg(feature = "xrpl")]
            external.push(k.xrpl_signing_key().to_bytes());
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
            *account_key(ChainId::Bitcoin, Network::Mainnet).private_key(),
            *account_key(ChainId::Litecoin, Network::Mainnet).private_key(),
            #[cfg(feature = "evm")]
            *keys.evm_key().private_key(),
            #[cfg(feature = "solana")]
            *keys.inner.solana_node().secret(),
            #[cfg(feature = "xrpl")]
            keys.xrpl_signing_key().to_bytes(),
        ];
        for (i, a) in distinct_mainnet.iter().enumerate() {
            for b in &distinct_mainnet[i + 1..] {
                assert_ne!(a, b);
            }
        }
        // On the test networks Bitcoin and Litecoin share BIP-44's testnet coin type 1, as other
        // wallets do, so their practice keys are the same (test coins only).
        assert_eq!(
            account_key(ChainId::Bitcoin, Network::Practice).private_key(),
            account_key(ChainId::Litecoin, Network::Practice).private_key()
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
        #[cfg(any(feature = "solana", feature = "xrpl"))]
        assert!(!(&Probe::<crate::hd::Ed25519Node>(PhantomData)).has_debug());
        assert!(!(&Probe::<ExternalKeys>(PhantomData)).has_debug());
        assert!(!(&Probe::<KeyExport>(PhantomData)).has_debug());
    }
}
