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

//! Asks every default server and price source a real question, with the wallet's own code.
//!
//! This needs the internet and depends on other people's servers, so it is not part of the
//! normal test run. Run it with `cargo test -p xcr-multichain --test live -- --ignored
//! --nocapture`, or from the "Live servers" workflow. It uses a throwaway wallet that holds
//! nothing, reads only, and sends nothing.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_multichain::net::endpoints::defaults;
use xcr_multichain::net::{Endpoints, HttpsTransport, NetError, Transport};
use xcr_multichain::rates::{self, FIAT_CURRENCIES, RateSource};
use xcr_multichain::wallet::{Ctx, ScanDepth, refresh};
use xcr_multichain::{ChainId, ExternalAsset, ExternalKeys, Network};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Reports every result, then fails if anything failed.
fn finish(what: &str, failures: Vec<String>) {
    assert!(
        failures.is_empty(),
        "{} {what} failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
#[ignore = "needs the internet"]
fn every_default_server_answers_a_balance_read() {
    let transport = HttpsTransport::new();
    let mut failures = Vec::new();
    for network in [Network::Mainnet, Network::Practice] {
        let keys = ExternalKeys::derive(&[0x5a; 32], network).expect("throwaway seed derives");
        for chain in ChainId::ALL {
            for url in defaults(chain, network) {
                // On its own, so a working fallback can't hide a dead first choice.
                let mut endpoints = Endpoints::default();
                endpoints
                    .set(chain, network, url)
                    .expect("a default is an allowed address");
                let ctx = Ctx {
                    transport: &transport,
                    endpoints: &endpoints,
                    network,
                };
                match refresh(ctx, &keys, chain, ScanDepth::Light, None, now()) {
                    Ok(snapshot) => {
                        let assets = snapshot.balances.len();
                        println!("ok    {network:?} {chain:?} {url} ({assets} assets read)");
                    }
                    Err(e) => {
                        // Tell a server that is down from one that tired of this machine.
                        let alive = match chain {
                            ChainId::Bitcoin | ChainId::Litecoin => {
                                match transport.get(&format!("{url}/blocks/tip/height")) {
                                    Ok(body) => format!(
                                        " (answers a single request: block {})",
                                        String::from_utf8_lossy(&body)
                                    ),
                                    Err(e) => format!(" (single request: {e:?})"),
                                }
                            }
                            #[cfg(any(feature = "evm", feature = "solana", feature = "xrpl"))]
                            _ => String::new(),
                        };
                        println!("FAIL  {network:?} {chain:?} {url}: {e:?}{alive}");
                        failures.push(format!("{network:?} {chain:?} {url}: {e:?}{alive}"));
                    }
                }
            }
        }
    }
    finish("servers", failures);
}

#[test]
#[ignore = "needs the internet"]
fn every_price_source_prices_every_asset() {
    let transport = HttpsTransport::new();
    let mut failures = Vec::new();
    // One of each asset (prices do not depend on the chain a token is on).
    let mut assets: Vec<ExternalAsset> = Vec::new();
    for asset in ExternalAsset::ALL {
        if !assets.iter().any(|a| a.ticker() == asset.ticker()) {
            assets.push(asset);
        }
    }
    for source in [RateSource::Coinbase, RateSource::CoinGecko] {
        // Every asset in one currency, then one asset in every currency.
        let pairs = assets.iter().map(|a| (*a, "AUD")).chain(
            FIAT_CURRENCIES
                .into_iter()
                .filter(|c| *c != "AUD")
                .map(|c| (ExternalAsset::Btc, c)),
        );
        for (asset, currency) in pairs {
            let mut result = rates::fetch(&transport, &source, asset, currency, now());
            // A shared build machine is often told to slow down; that is not a broken source.
            if let Err(NetError::RateLimited { retry_after }) = result {
                std::thread::sleep(Duration::from_secs(retry_after.unwrap_or(60).min(90) + 5));
                result = rates::fetch(&transport, &source, asset, currency, now());
            }
            match result {
                Ok(Some(rate)) => println!(
                    "ok    {} {} = {}.{:06} {currency}",
                    source.name(),
                    asset.ticker(),
                    rate.unit_rate_micros / 1_000_000,
                    rate.unit_rate_micros % 1_000_000
                ),
                other => {
                    println!(
                        "FAIL  {} {} {currency}: {other:?}",
                        source.name(),
                        asset.ticker()
                    );
                    failures.push(format!(
                        "{} {} {currency}: {other:?}",
                        source.name(),
                        asset.ticker()
                    ));
                }
            }
            // CoinGecko's public API allows only a few requests a minute.
            if source == RateSource::CoinGecko {
                std::thread::sleep(Duration::from_secs(15));
            }
        }
    }
    finish("prices", failures);
}
