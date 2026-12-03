// SPDX-License-Identifier: Apache-2.0

//! Asks every default server and price source a real question, with the wallet's own code.
//!
//! This needs the internet and depends on other people's servers, so it is not part of the
//! normal test run. Run it with `cargo test -p xcr-multichain --test live -- --ignored
//! --nocapture`, or from the "Live servers" workflow. It uses a throwaway wallet that holds
//! nothing, reads only, and sends nothing.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xcr_multichain::net::endpoints::defaults;
use xcr_multichain::net::{Endpoints, HttpsTransport};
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
                        println!("FAIL  {network:?} {chain:?} {url}: {e:?}");
                        failures.push(format!("{network:?} {chain:?} {url}: {e:?}"));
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
        let pairs = assets
            .iter()
            .map(|a| (*a, "AUD"))
            .chain(FIAT_CURRENCIES.into_iter().map(|c| (ExternalAsset::Btc, c)));
        for (asset, currency) in pairs {
            match rates::fetch(&transport, &source, asset, currency, now()) {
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
                std::thread::sleep(Duration::from_secs(7));
            }
        }
    }
    finish("prices", failures);
}
