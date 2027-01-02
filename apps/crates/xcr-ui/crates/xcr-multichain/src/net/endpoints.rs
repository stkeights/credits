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

//! Which servers the wallet asks about each chain. Every default is a public service the chain's
//! own community runs or recommends, and every one can be replaced with the user's own node in
//! Settings, so nobody has to tell a third party which addresses are theirs.

use std::collections::BTreeMap;

use super::transport::url_is_allowed;
use crate::asset::{ChainId, Network};

/// The servers tried for a chain, in order. Later ones are fallbacks.
pub fn defaults(chain: ChainId, network: Network) -> &'static [&'static str] {
    use ChainId::*;
    use Network::*;
    match (chain, network) {
        // Esplora REST APIs.
        (Bitcoin, Mainnet) => &["https://mempool.space/api", "https://blockstream.info/api"],
        (Bitcoin, Practice) => &["https://mempool.space/signet/api"],
        (Litecoin, Mainnet) => &["https://litecoinspace.org/api"],
        (Litecoin, Practice) => &["https://litecoinspace.org/testnet/api"],
        // Ethereum JSON-RPC.
        #[cfg(feature = "evm")]
        (Ethereum, Mainnet) => &[
            "https://ethereum-rpc.publicnode.com",
            "https://eth.drpc.org",
        ],
        #[cfg(feature = "evm")]
        (Ethereum, Practice) => &["https://ethereum-sepolia-rpc.publicnode.com"],
        #[cfg(feature = "evm")]
        (Base, Mainnet) => &[
            "https://mainnet.base.org",
            "https://base-rpc.publicnode.com",
        ],
        #[cfg(feature = "evm")]
        (Base, Practice) => &["https://sepolia.base.org"],
        #[cfg(feature = "evm")]
        (Arbitrum, Mainnet) => &[
            "https://arb1.arbitrum.io/rpc",
            "https://arbitrum-one-rpc.publicnode.com",
        ],
        #[cfg(feature = "evm")]
        (Arbitrum, Practice) => &["https://sepolia-rollup.arbitrum.io/rpc"],
        // Solana JSON-RPC.
        #[cfg(feature = "solana")]
        (Solana, Mainnet) => &["https://api.mainnet-beta.solana.com"],
        #[cfg(feature = "solana")]
        (Solana, Practice) => &["https://api.devnet.solana.com"],
        // rippled JSON-RPC.
        #[cfg(feature = "xrpl")]
        (Xrpl, Mainnet) => &["https://xrplcluster.com", "https://s1.ripple.com:51234"],
        #[cfg(feature = "xrpl")]
        (Xrpl, Practice) => &["https://s.altnet.rippletest.net:51234"],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointError {
    /// Not `https://`, and not plain HTTP to this device or the local network.
    Insecure,
    /// Has spaces, control characters or is too long to be a server address.
    Malformed,
}

/// The user's own choice of servers, where they made one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Endpoints {
    overrides: BTreeMap<(ChainId, Network), String>,
}

impl Endpoints {
    /// The servers to try for `chain`: the user's own if set (and only that one, so a private
    /// node is never bypassed), otherwise the defaults.
    pub fn for_chain(&self, chain: ChainId, network: Network) -> Vec<String> {
        match self.overrides.get(&(chain, network)) {
            Some(url) => vec![url.clone()],
            None => defaults(chain, network)
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }

    pub fn override_for(&self, chain: ChainId, network: Network) -> Option<&str> {
        self.overrides.get(&(chain, network)).map(String::as_str)
    }

    /// Sets the user's server for `chain`, or goes back to the defaults when `url` is empty.
    pub fn set(
        &mut self,
        chain: ChainId,
        network: Network,
        url: &str,
    ) -> Result<(), EndpointError> {
        let url = url.trim().trim_end_matches('/');
        if url.is_empty() {
            self.overrides.remove(&(chain, network));
            return Ok(());
        }
        if url.len() > 300
            || url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#'))
        {
            return Err(EndpointError::Malformed);
        }
        if !url_is_allowed(url) {
            return Err(EndpointError::Insecure);
        }
        self.overrides.insert((chain, network), url.to_owned());
        Ok(())
    }

    /// One line per override, `chain network url`, for the app's settings file.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for ((chain, network), url) in &self.overrides {
            let network = match network {
                Network::Mainnet => "mainnet",
                Network::Practice => "practice",
            };
            out.push_str(&format!("{} {network} {url}\n", chain.slug()));
        }
        out
    }

    /// Reads [`Self::to_text`]. Lines that are not valid are skipped, so a damaged settings file
    /// falls back to the defaults for that chain.
    pub fn from_text(text: &str) -> Self {
        let mut out = Self::default();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(chain), Some(network), Some(url), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let network = match network {
                "mainnet" => Network::Mainnet,
                "practice" => Network::Practice,
                _ => continue,
            };
            if let Some(chain) = ChainId::from_slug(chain) {
                let _ = out.set(chain, network, url);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_chain_has_secure_defaults() {
        for chain in ChainId::ALL {
            for network in [Network::Mainnet, Network::Practice] {
                let urls = defaults(chain, network);
                assert!(!urls.is_empty());
                for url in urls {
                    assert!(url.starts_with("https://"), "{url}");
                    assert!(!url.ends_with('/'), "{url}");
                }
            }
        }
    }

    #[test]
    fn overrides_replace_defaults_and_round_trip() {
        let mut e = Endpoints::default();
        assert_eq!(
            e.for_chain(ChainId::Bitcoin, Network::Mainnet)[0],
            "https://mempool.space/api"
        );
        e.set(
            ChainId::Bitcoin,
            Network::Mainnet,
            " http://192.168.1.5:3002/api/ ",
        )
        .unwrap();
        e.set(
            ChainId::Litecoin,
            Network::Practice,
            "https://my.node.example",
        )
        .unwrap();
        assert_eq!(
            e.for_chain(ChainId::Bitcoin, Network::Mainnet),
            ["http://192.168.1.5:3002/api"]
        );
        assert_eq!(
            e.set(
                ChainId::Litecoin,
                Network::Mainnet,
                "http://litecoinspace.org"
            ),
            Err(EndpointError::Insecure)
        );
        assert_eq!(
            e.set(ChainId::Litecoin, Network::Mainnet, "https://a b"),
            Err(EndpointError::Malformed)
        );
        assert_eq!(
            e.set(
                ChainId::Bitcoin,
                Network::Mainnet,
                "https://my.node.example/api?key=1"
            ),
            Err(EndpointError::Malformed)
        );
        assert_eq!(
            e.set(
                ChainId::Bitcoin,
                Network::Mainnet,
                "https://my.node.example/api#frag"
            ),
            Err(EndpointError::Malformed)
        );
        let again = Endpoints::from_text(&e.to_text());
        assert_eq!(again, e);
        e.set(ChainId::Bitcoin, Network::Mainnet, "").unwrap();
        assert_eq!(e.override_for(ChainId::Bitcoin, Network::Mainnet), None);
        assert_eq!(
            Endpoints::from_text("btc mainnet http://evil.example\nnonsense\n"),
            Endpoints::default()
        );
    }
}
