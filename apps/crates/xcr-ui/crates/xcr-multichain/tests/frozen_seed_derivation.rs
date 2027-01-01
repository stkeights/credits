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

//! Frozen golden vectors for external chains: one fixed, public test recovery phrase and the
//! addresses and exported keys it gives on Bitcoin, Litecoin, and feature-gated Ethereum, Base,
//! Arbitrum, Solana and the XRP Ledger, on mainnet and on the test networks (`xcr-core`
//! `docs/UPGRADES.md` §8, CLAIM-REL-07).
//!
//! **These values must never change.** If one of these tests fails, the change would lose
//! users' funds: the same 24 words would open a different, empty wallet on that chain. Undo the
//! change and add a new versioned derivation (a new path) next to the old one instead.
//!
//! The phrase is public test data from the master seed `01 02 … 20`; never send money to it.
//! Its XCR keys and addresses are frozen in `xcr-core`
//! (`crates/xcr-wallet/tests/frozen_seed_derivation.rs`). Every value below was also produced
//! by independent reference libraries, not by this crate: bip_utils (BIP-32, BIP-84, BIP-44,
//! SLIP-0010, Base58) and xrpl-py (the XRP Ledger family seed and account).

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[cfg(any(feature = "solana", feature = "xrpl"))]
use xcr_multichain::hd::SLIP10_ED25519_HMAC_KEY;
use xcr_multichain::hd::{BIP32_HMAC_KEY, h};
#[cfg(feature = "evm")]
use xcr_multichain::keys::EVM_PATH;
#[cfg(feature = "solana")]
use xcr_multichain::keys::SOLANA_PATH;
#[cfg(feature = "xrpl")]
use xcr_multichain::keys::XRPL_PATH;
use xcr_multichain::keys::{BIP84_PURPOSE, utxo_account_path};
use xcr_multichain::{Branch, ChainId, ExternalKeys, Network};

const LOSES_FUNDS: &str = "this would lose users' funds; add a new versioned derivation instead";

/// The public test phrase in Credits' word list (seed `01 02 … 20`). Never use it for money.
const TEST_PHRASE: &str = "amberborn april grainborn apexedge chalkbeam crown atlasarc berrycove \
                           apple cliffbeam crestline aspenarc aprilcast apexdale breezebay \
                           fieldgate arborgold grainbolt birchfold badgefall graindrop dunegold \
                           coralbell arbordrop";

fn master_seed() -> [u8; 32] {
    let seed = xcr_sdk::decode_mnemonic_24(TEST_PHRASE).expect("the test phrase is valid");
    assert_eq!(
        seed,
        core::array::from_fn(|i| i as u8 + 1),
        "the phrase no longer opens the same seed: {LOSES_FUNDS}"
    );
    seed
}

/// `(chain, [receive 0, receive 1, change 0, change 1])` for the UTXO chains.
type Utxo = [(ChainId, [&'static str; 4]); 2];

const MAINNET_UTXO: Utxo = [
    (
        ChainId::Bitcoin,
        [
            "bc1qdzhknwz3lgkjnfad07qrnvdeqyfamgthajllzx",
            "bc1qtr6rh04jl055lrmp9f77kltdwh3a27uggmm8ly",
            "bc1q7gegha7p4r4lrrjtlrehuczp33gjx4ta07c2ry",
            "bc1qa5k3kle7sdv2z6mslu7z7x5pyu7jzyk7l83a3v",
        ],
    ),
    (
        ChainId::Litecoin,
        [
            "ltc1qr0dqutfewkrq0uce9jdxmyf5pehjlcrg8nzk25",
            "ltc1ql2dnu4tz0yn5ld6ns2lcqrnt5yny9vhpjfcfe3",
            "ltc1qx622h2w73sjzkpzdwlu8fdn2gefyts0clala0s",
            "ltc1qfqufgs446qsyvgjj2ru2x28wzttcdfz4yhsxvw",
        ],
    ),
];

fn check_addresses(network: Network, utxo: &Utxo) {
    let keys = ExternalKeys::derive(&master_seed(), network).unwrap();
    for (chain, want) in utxo {
        let got = [
            keys.utxo_address(*chain, Branch::Receive, 0),
            keys.utxo_address(*chain, Branch::Receive, 1),
            keys.utxo_address(*chain, Branch::Change, 0),
            keys.utxo_address(*chain, Branch::Change, 1),
        ];
        for (got, want) in got.iter().zip(want) {
            assert_eq!(
                got.as_deref(),
                Some(*want),
                "{network:?} {chain:?} address changed: {LOSES_FUNDS}"
            );
        }
        assert_eq!(keys.address(*chain), want[0], "{LOSES_FUNDS}");
    }
    #[cfg(feature = "evm")]
    for chain in [ChainId::Ethereum, ChainId::Base, ChainId::Arbitrum] {
        assert_eq!(
            keys.address(chain),
            "0x250Cd076687dbDB7b6B88E83aF5a5d8Eba850f6e",
            "{network:?} {chain:?} address changed: {LOSES_FUNDS}"
        );
    }
    #[cfg(feature = "solana")]
    assert_eq!(
        keys.address(ChainId::Solana),
        "DVEqKrqiNPB8XLN9UmgLuEjEbdEovS9qKiLfcENTo23F",
        "{network:?} Solana address changed: {LOSES_FUNDS}"
    );
    #[cfg(feature = "xrpl")]
    assert_eq!(
        keys.address(ChainId::Xrpl),
        "raH4GCtncpFBZHtxTsZAU5ieinSp9yCchk",
        "{network:?} Xrpl address changed: {LOSES_FUNDS}"
    );
}

#[test]
fn mainnet_addresses_are_frozen() {
    check_addresses(Network::Mainnet, &MAINNET_UTXO);
}

#[test]
fn test_network_addresses_are_isolated_from_mainnet() {
    let main = ExternalKeys::derive(&master_seed(), Network::Mainnet).unwrap();
    let practice = ExternalKeys::derive(&master_seed(), Network::Practice).unwrap();
    for (chain, prefix) in [(ChainId::Bitcoin, "tb1q"), (ChainId::Litecoin, "tltc1q")] {
        for (branch, idx) in [
            (Branch::Receive, 0),
            (Branch::Receive, 1),
            (Branch::Change, 0),
            (Branch::Change, 1),
        ] {
            let addr = practice
                .utxo_address(chain, branch, idx)
                .expect("UTXO address must derive");
            assert!(
                addr.starts_with(prefix),
                "{chain:?} {branch:?} {idx}: {addr}"
            );
            assert_ne!(
                Some(addr.as_str()),
                main.utxo_address(chain, branch, idx).as_deref(),
                "ID-10: Practice must never share Mainnet UTXO address"
            );
        }
    }
    // `ID-10`: Practice mode isolates its root seed via `MULTICHAIN_PRACTICE_SEED_DOMAIN` so
    // practice exports and signing NEVER share private keys or addresses with Mainnet.
    for chain in ChainId::ALL {
        assert_ne!(
            practice.address(chain),
            main.address(chain),
            "ID-10: Practice and Mainnet must not share address for {chain:?}"
        );
        assert_ne!(
            practice.export(chain).secret,
            main.export(chain).secret,
            "ID-10: Practice and Mainnet must not share private key export for {chain:?}"
        );
    }
}

/// What the export screen shows: these open the same funds in other wallets, so they are
/// frozen too.
#[test]
fn exported_keys_are_frozen() {
    let main = ExternalKeys::derive(&master_seed(), Network::Mainnet).unwrap();
    let practice = ExternalKeys::derive(&master_seed(), Network::Practice).unwrap();
    let cases = [
        (
            &main,
            ChainId::Bitcoin,
            "zprvAdjKRGvM2ErMHBjg7AKG6HCLYfFLk2t4vnhRxmPdnqziNJgKSPPda5eu1Y6FP1ungZCRp2YhvWLPrBteSQ3M7uzY7MVXQFwfUSUpfm2ytR7",
            Some("Kwn46Vs8JAUBzwxJhfY8GzaWVQidvQMZTvTdFVCfNp1ThKZCD3vw"),
        ),
        (
            &main,
            ChainId::Litecoin,
            "zprvAcfwWwngbxUDPns3oZzqgNFUfkwxMLjPFT1akUs4xSqvKGwFgzyNUBesm3KXCvLh3cdUm5S1i1huUTiNS7VpwJUURHonauLvRvJ4dLnekRB",
            Some("T7QvH81sR8HW2ki3r1nqRtizr6ohYbbF7UmFg9dvhEsEhEPrWNda"),
        ),
        #[cfg(feature = "evm")]
        (
            &main,
            ChainId::Ethereum,
            "0x4f7efdb6f999e8f90d09f23c84c9c404f297c92d790dab48307959f3b9fc9cce",
            None,
        ),
        #[cfg(feature = "solana")]
        (
            &main,
            ChainId::Solana,
            "4tMvCfpxGWqtyyoo8mt6Vix1s5pKQCwKn2Zoy7LM7cvwPDSg3kpNHVjsY9UgGLm7aELkmLw5kZ3iSrwnCyHbLr1",
            None,
        ),
        #[cfg(feature = "xrpl")]
        (
            &main,
            ChainId::Xrpl,
            "sEdT5XZZwwbcxzpgRsvH7XGwPnGfYLZ",
            None,
        ),
    ];
    for (keys, chain, secret, extra) in cases {
        let export = keys.export(chain);
        assert_eq!(
            export.secret,
            secret,
            "{:?} {chain:?} export changed: {LOSES_FUNDS}",
            keys.network()
        );
        assert_eq!(export.extra.as_deref(), extra, "{chain:?}: {LOSES_FUNDS}");
    }
    let p_btc = practice.export(ChainId::Bitcoin);
    let p_ltc = practice.export(ChainId::Litecoin);
    assert!(p_btc.secret.starts_with("vprv"));
    assert!(p_ltc.secret.starts_with("ttpv"));
    assert!(p_btc.extra.as_deref().is_some_and(|w| w.starts_with('c')));
    assert_eq!(p_btc.extra, p_ltc.extra);
}

/// Every path and HMAC key the external-chain keys come from.
#[test]
fn derivation_paths_and_hmac_keys_are_frozen() {
    assert_eq!(BIP32_HMAC_KEY, b"Bitcoin seed", "{LOSES_FUNDS}");
    #[cfg(any(feature = "solana", feature = "xrpl"))]
    assert_eq!(SLIP10_ED25519_HMAC_KEY, b"ed25519 seed", "{LOSES_FUNDS}");
    assert_eq!(BIP84_PURPOSE, h(84), "{LOSES_FUNDS}");
    #[cfg(feature = "evm")]
    assert_eq!(EVM_PATH, [h(44), h(60), h(0), 0, 0], "{LOSES_FUNDS}");
    #[cfg(feature = "solana")]
    assert_eq!(SOLANA_PATH, [h(44), h(501), h(0), h(0)], "{LOSES_FUNDS}");
    #[cfg(feature = "xrpl")]
    assert_eq!(
        XRPL_PATH,
        [h(44), h(144), h(0), h(0), h(0)],
        "{LOSES_FUNDS}"
    );
    let utxo = [
        (ChainId::Bitcoin, Network::Mainnet, 0),
        (ChainId::Litecoin, Network::Mainnet, 2),
        (ChainId::Bitcoin, Network::Practice, 1),
        (ChainId::Litecoin, Network::Practice, 1),
    ];
    for (chain, network, coin) in utxo {
        assert_eq!(
            utxo_account_path(chain, network),
            Some([h(84), h(coin), h(0)]),
            "{network:?} {chain:?}: {LOSES_FUNDS}"
        );
    }
}
