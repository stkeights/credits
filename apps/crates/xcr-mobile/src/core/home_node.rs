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

//! Your own computer as this phone's node: the code Credits Desktop shows under Node, "Use this
//! computer from your phone", what this wallet keeps about it, and the public key a computer
//! can earn into.
//!
//! The code only says where the computer's node listens on the local network
//! (`xcrhome1_<network>_<ip:port>[,<ip:port>…]`). Nothing in it is secret and nothing in it
//! lets either side control the other: the phone talks to that node as it talks to any node,
//! unencrypted, and checks its answers against another node as usual. So a code is only
//! accepted for addresses on a local network, never one on the internet: someone who slips a
//! phone a code can at most point it at a node in the same building.
//!
//! The record of the computer is kept per wallet and network in the wallet's data folder
//! ([`crate::core::storage::Paths::data`]), so the duress PIN's decoy never sees it.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use xcr_crypto::PublicKey;
use xcr_primitives::{Address, Hash32};

use super::net::Network;

/// What every code from "Use this computer from your phone" starts with.
pub const PREFIX: &str = "xcrhome1_";
/// A code longer than this was not made by Credits Desktop.
pub const MAX_CODE_LEN: usize = 400;
/// At most this many addresses in one code (a computer on Wi-Fi and a cable, say).
pub const MAX_ADDRESSES: usize = 4;

/// Where a computer's node listens, read from its code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeCode {
    pub network: Network,
    pub addrs: Vec<SocketAddr>,
}

/// Why a code was refused, in words for the person.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeError {
    /// Not a code from "Use this computer from your phone" at all.
    NotACode,
    /// It starts like one but the rest doesn't read.
    Damaged,
    /// An address in it isn't on a local network.
    NotLocal,
}

impl CodeError {
    pub fn words(self) -> &'static str {
        match self {
            Self::NotACode => {
                "That isn't a code from Credits Desktop. On your computer open Node, then Use this computer from your phone."
            }
            Self::Damaged => {
                "That code is incomplete or damaged. Copy it again from your computer, or scan it."
            }
            Self::NotLocal => {
                "That code points outside your local network, so it isn't added. A code from your own computer only names addresses on your Wi-Fi or home network."
            }
        }
    }
}

/// The code for `code`: what Credits Desktop shows, and what [`parse`] reads back.
pub fn encode(code: &HomeCode) -> String {
    let addrs: Vec<String> = code.addrs.iter().map(SocketAddr::to_string).collect();
    format!("{PREFIX}{}_{}", code.network.code(), addrs.join(","))
}

/// Reads a code. Spaces and line breaks around it are ignored; anything else that isn't
/// exactly a code from Credits Desktop is refused, never half-read.
pub fn parse(text: &str) -> Result<HomeCode, CodeError> {
    let t = text.trim();
    let Some(rest) = t.strip_prefix(PREFIX) else {
        return Err(CodeError::NotACode);
    };
    if t.len() > MAX_CODE_LEN {
        return Err(CodeError::Damaged);
    }
    let (net, list) = rest.split_once('_').ok_or(CodeError::Damaged)?;
    let network = match net {
        "testnet" => Network::Testnet,
        "mainnet" => Network::Mainnet,
        _ => return Err(CodeError::Damaged),
    };
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for part in list.split(',') {
        let addr: SocketAddr = part.parse().map_err(|_| CodeError::Damaged)?;
        if addr.port() == 0 {
            return Err(CodeError::Damaged);
        }
        if !is_local_network(&addr.ip()) {
            return Err(CodeError::NotLocal);
        }
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    if addrs.is_empty() || addrs.len() > MAX_ADDRESSES {
        return Err(CodeError::Damaged);
    }
    Ok(HomeCode { network, addrs })
}

/// An address on a home or office network: IPv4 private ranges (10/8, 172.16/12, 192.168/16)
/// and IPv6 unique local addresses (fc00::/7). The same rule as Credits Desktop's.
pub fn is_local_network(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// The wallet's public key as 66 hex characters (its scheme, then its key root), exactly as
/// `xcr_wallet::cold_signing::cli_export_watch_pubkey_hex` writes it. A computer can earn into the
/// wallet with it; nobody can spend with it.
pub fn watch_key_hex(pk: &PublicKey) -> String {
    format!("{:02x}{}", pk.scheme as u8, pk.merkle_root.to_hex())
}

/// The last eight characters of an address, to compare with what Credits Desktop shows.
pub fn ending(addr: &Address) -> String {
    let hex = Hash32(addr.0).to_hex();
    hex[hex.len() - 8..].to_owned()
}

/// The short address and its ending in one line ("address:3a3a3a3a3a3a, ending 5f0c19aa"), the
/// same on the phone and on the computer.
pub fn compare_line(addr: &Address) -> String {
    format!("{}, ending {}", addr.short_hex(), ending(addr))
}

/// This wallet's record of its computer on `network`, in its data folder.
pub fn record_path(dir: &Path, owner: &Address, network: Network) -> PathBuf {
    dir.join(format!(
        "home-node-{}-{}.txt",
        owner.short_hex(),
        network.tag()
    ))
}

/// The computer's addresses this wallet keeps for `network`; empty when it has none. Lines that
/// don't read (or name an address off the local network) are skipped.
pub fn load(dir: &Path, owner: &Address, network: Network) -> Vec<SocketAddr> {
    let Ok(text) = std::fs::read_to_string(record_path(dir, owner, network)) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| l.trim().parse::<SocketAddr>().ok())
        .filter(|a| is_local_network(&a.ip()))
        .take(MAX_ADDRESSES)
        .collect()
}

/// Keeps `addrs` as this wallet's computer on `network`.
pub fn save(dir: &Path, owner: &Address, network: Network, addrs: &[SocketAddr]) -> io::Result<()> {
    xcr_secrets::ensure_owner_only_dir(dir)?;
    let text: String = addrs.iter().map(|a| format!("{a}\n")).collect();
    super::storage::write_atomic(&record_path(dir, owner, network), text.as_bytes())
}

/// Forgets this wallet's computer on `network`.
pub fn forget(dir: &Path, owner: &Address, network: Network) {
    let _ = std::fs::remove_file(record_path(dir, owner, network));
}

/// The computer as the Settings screens show it: only for the wallet and network it was read
/// for, so a wallet opened next (the decoy's, another network's) never shows another's.
#[derive(Clone, Debug, Default)]
pub struct HomeNodeView {
    /// The wallet and network this was read for.
    pub scope: Option<(Address, Network)>,
    /// The computer's node addresses; empty when none is set up.
    pub computer: Vec<SocketAddr>,
    /// The one that answered last time the phone checked, if any.
    pub reachable: Option<SocketAddr>,
}

impl HomeNodeView {
    /// The computer's addresses for the wallet and network open now.
    pub fn computer_for(&self, owner: Address, network: Network) -> &[SocketAddr] {
        if self.scope == Some((owner, network)) {
            &self.computer
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(net: Network, addrs: &[&str]) -> HomeCode {
        HomeCode {
            network: net,
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn a_code_reads_back_as_written() {
        for c in [
            code(Network::Mainnet, &["192.168.1.20:9500"]),
            code(Network::Testnet, &["10.0.0.5:9501", "[fd12:3456::7]:9501"]),
        ] {
            assert_eq!(parse(&encode(&c)), Ok(c.clone()));
            // Spaces and line breaks from a paste don't matter.
            assert_eq!(parse(&format!("  {}\n", encode(&c))), Ok(c));
        }
    }

    #[test]
    fn the_same_code_as_credits_desktop_writes() {
        // Credits Desktop's `home_node::encode` writes exactly this for the same computer.
        let text = "xcrhome1_mainnet_192.168.1.20:9500,10.0.0.5:9500";
        assert_eq!(
            parse(text),
            Ok(code(
                Network::Mainnet,
                &["192.168.1.20:9500", "10.0.0.5:9500"]
            ))
        );
    }

    #[test]
    fn bad_codes_are_refused_whole() {
        let refused = [
            ("", CodeError::NotACode),
            ("192.168.1.20:9500", CodeError::NotACode),
            ("xcrlink1_abc", CodeError::NotACode),
            ("xcrhome1_", CodeError::Damaged),
            ("xcrhome1_mainnet", CodeError::Damaged),
            ("xcrhome1_mainnet_", CodeError::Damaged),
            ("xcrhome1_devnet_192.168.1.20:9500", CodeError::Damaged),
            ("xcrhome1_mainnet_192.168.1.20", CodeError::Damaged),
            ("xcrhome1_mainnet_192.168.1.20:0", CodeError::Damaged),
            ("xcrhome1_mainnet_192.168.1.20:99999", CodeError::Damaged),
            ("xcrhome1_mainnet_192.168.1.20:9500,", CodeError::Damaged),
            (
                "xcrhome1_mainnet_192.168.1.20:9500 extra",
                CodeError::Damaged,
            ),
            ("xcrhome1_mainnet_node.example:9500", CodeError::Damaged),
            ("xcrhome1_mainnet_8.8.8.8:9500", CodeError::NotLocal),
            ("xcrhome1_mainnet_127.0.0.1:9500", CodeError::NotLocal),
            ("xcrhome1_mainnet_0.0.0.0:9500", CodeError::NotLocal),
            ("xcrhome1_mainnet_[2001:db8::1]:9500", CodeError::NotLocal),
            ("xcrhome1_mainnet_[::1]:9500", CodeError::NotLocal),
            (
                "xcrhome1_mainnet_192.168.1.20:9500,203.0.113.9:9500",
                CodeError::NotLocal,
            ),
        ];
        for (text, why) in refused {
            assert_eq!(parse(text), Err(why), "{text:?}");
        }
        let five = (1..=5)
            .map(|i| format!("192.168.1.{i}:9500"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse(&format!("xcrhome1_mainnet_{five}")),
            Err(CodeError::Damaged)
        );
        let long = format!(
            "xcrhome1_mainnet_192.168.1.20:9500{}",
            " ".repeat(500) + "x"
        );
        assert!(parse(&long).is_err());
    }

    #[test]
    fn the_same_address_twice_is_kept_once() {
        let c = parse("xcrhome1_testnet_192.168.1.20:9501,192.168.1.20:9501").unwrap();
        assert_eq!(c.addrs.len(), 1);
    }

    #[test]
    fn the_watch_key_is_what_core_exports() {
        let kp = xcr_sdk::account_keypair(&[7; 32]);
        let hex = watch_key_hex(&kp.public_key());
        assert_eq!(hex.len(), 66);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        // The same layout as `cli_export_watch_pubkey_hex`: scheme byte, then the key root.
        let pk = kp.public_key();
        assert_eq!(&hex[..2], &format!("{:02x}", pk.scheme as u8));
        assert_eq!(&hex[2..], pk.merkle_root.to_hex());
    }

    #[test]
    fn the_record_is_per_wallet_and_network() {
        let dir = std::env::temp_dir().join(format!("xcr-home-node-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (a, b) = (Address::from_bytes([1; 32]), Address::from_bytes([2; 32]));
        let addrs: Vec<SocketAddr> = vec!["192.168.1.20:9500".parse().unwrap()];
        save(&dir, &a, Network::Mainnet, &addrs).unwrap();
        assert_eq!(load(&dir, &a, Network::Mainnet), addrs);
        assert!(load(&dir, &a, Network::Testnet).is_empty());
        assert!(load(&dir, &b, Network::Mainnet).is_empty());
        forget(&dir, &a, Network::Mainnet);
        assert!(load(&dir, &a, Network::Mainnet).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
