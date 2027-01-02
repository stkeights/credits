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

//! What the other-chain wallet keeps on the device besides its history: the owner's choices
//! (plain text, nothing secret) and, encrypted, the last balances seen and the payments still
//! on their way.
//!
//! # Post-Launch Change Impact: `[CUSTODY-STORAGE-FROZEN]`
//!
//! Zero L1 fork impact, but changing `XCRXSTA1` encrypted state keys/format or persisted store
//! encoding breaks existing wallets' encrypted multichain state and in-flight payment records.
//! See `stkeights/credits/docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::asset::{ChainId, ExternalAsset, Network};
use crate::net::Endpoints;
use crate::rates::{FIAT_CURRENCIES, RateSource};
use crate::sealed::{self, Reader};
use crate::tax::TaxClock;

pub(crate) fn network_tag(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "mainnet",
        Network::Practice => "practice",
    }
}

pub(crate) fn settings_path(dir: &Path) -> PathBuf {
    dir.join("external-settings.txt")
}

pub(crate) fn history_path(dir: &Path, network: Network) -> PathBuf {
    dir.join(format!("external-history-{}.dat", network_tag(network)))
}

pub(crate) fn state_path(dir: &Path, network: Network) -> PathBuf {
    dir.join(format!("external-state-{}.dat", network_tag(network)))
}

/// The owner's choices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    pub enabled: bool,
    pub currency: String,
    pub rate_source: RateSource,
    pub tax_clock: TaxClock,
    pub endpoints: Endpoints,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            currency: "AUD".into(),
            rate_source: RateSource::Coinbase,
            tax_clock: TaxClock::AustraliaEastern,
            endpoints: Endpoints::default(),
        }
    }
}

const CLOCKS: [(TaxClock, &str); 6] = [
    (TaxClock::Utc, "utc"),
    (TaxClock::AustraliaEastern, "au-east"),
    (TaxClock::Queensland, "au-qld"),
    (TaxClock::SouthAustralia, "au-sa"),
    (TaxClock::NorthernTerritory, "au-nt"),
    (TaxClock::WesternAustralia, "au-wa"),
];

impl Settings {
    pub fn load(dir: &Path) -> Self {
        let mut s = Self::default();
        let Ok(raw) = fs::read_to_string(settings_path(dir)) else {
            return s;
        };
        let mut nodes = String::new();
        for line in raw.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "enabled" => s.enabled = value == "1",
                "currency" if FIAT_CURRENCIES.contains(&value) => s.currency = value.to_owned(),
                "rates" => {
                    s.rate_source = match value {
                        "coinbase" => RateSource::Coinbase,
                        "coingecko" => RateSource::CoinGecko,
                        "off" => RateSource::Off,
                        other => match other.strip_prefix("custom ") {
                            Some(url) if crate::net::transport::url_is_allowed(url) => {
                                RateSource::Custom(url.to_owned())
                            }
                            _ => continue,
                        },
                    }
                }
                "clock" => {
                    if let Some((clock, _)) = CLOCKS.iter().find(|(_, slug)| *slug == value) {
                        s.tax_clock = *clock;
                    }
                }
                "node" => {
                    nodes.push_str(value);
                    nodes.push('\n');
                }
                _ => {}
            }
        }
        s.endpoints = Endpoints::from_text(&nodes);
        s
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let rates = match &self.rate_source {
            RateSource::Coinbase => "coinbase".to_owned(),
            RateSource::CoinGecko => "coingecko".to_owned(),
            RateSource::Off => "off".to_owned(),
            RateSource::Custom(url) => format!("custom {url}"),
        };
        let clock = CLOCKS
            .iter()
            .find(|(c, _)| *c == self.tax_clock)
            .map_or("utc", |(_, slug)| slug);
        let mut body = format!(
            "enabled={}\ncurrency={}\nrates={rates}\nclock={clock}\n",
            u8::from(self.enabled),
            self.currency
        );
        for line in self.endpoints.to_text().lines() {
            body.push_str(&format!("node={line}\n"));
        }
        sealed::write_atomic(&settings_path(dir), body.as_bytes())
    }
}

/// Where a payment that has left stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingState {
    Waiting,
    /// Settled at this time: `confirmed` is false for one that was included but failed.
    Settled {
        confirmed: bool,
        at_unix: u64,
    },
}

/// A payment that has left and is not yet reflected in the balances the wallet goes by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub asset: ExternalAsset,
    pub amount: u128,
    pub fee_asset: ExternalAsset,
    pub fee: u128,
    pub recipient: String,
    pub tx_id: String,
    pub sent_unix: u64,
    /// No server confirmed receiving it.
    pub unacknowledged: bool,
    /// When to conclude it never left, if it has not been seen by then. Zero: never.
    pub give_up_unix: u64,
    pub state: PendingState,
}

/// The balances last accounted for on one chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Baseline {
    pub balances: Vec<(ExternalAsset, u128)>,
    /// When they were read.
    pub seen_unix: u64,
    pub next_receive: u32,
    pub next_change: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Saved {
    pub baselines: BTreeMap<ChainId, Baseline>,
    pub pending: Vec<Pending>,
}

const STATE: sealed::Kind = sealed::Kind {
    magic: *b"XCRXSTA1",
    key_domain: "XCR.MULTICHAIN.STATE_KEY.V1",
    nonce_domain: "XCR.MULTICHAIN.STATE_NONCE.V1",
};
const MAX_TEXT: usize = 512;
const MAX_ITEMS: u32 = 10_000;

fn put_asset(out: &mut Vec<u8>, asset: ExternalAsset) {
    sealed::put_text(out, asset.chain().slug(), MAX_TEXT);
    sealed::put_text(out, asset.ticker(), MAX_TEXT);
}

fn asset(r: &mut Reader<'_>) -> Option<ExternalAsset> {
    let chain = ChainId::from_slug(&r.text()?)?;
    let ticker = r.text()?;
    ExternalAsset::ALL
        .into_iter()
        .find(|a| a.chain() == chain && a.ticker() == ticker)
}

impl Saved {
    /// Reads the state at `path`. A missing or unreadable file is an empty state: everything
    /// in it can be read again from the chains.
    pub fn load(path: &Path, master_seed: &[u8; 32]) -> Self {
        fs::read(path)
            .ok()
            .and_then(|raw| sealed::open(&STATE, master_seed, &raw))
            .and_then(|data| Self::decode(&data))
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path, master_seed: &[u8; 32]) -> std::io::Result<()> {
        sealed::write_atomic(path, &sealed::seal(&STATE, master_seed, self.encode()))
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![1u8];
        out.extend_from_slice(&(self.baselines.len() as u32).to_le_bytes());
        for (chain, b) in &self.baselines {
            sealed::put_text(&mut out, chain.slug(), MAX_TEXT);
            out.extend_from_slice(&b.seen_unix.to_le_bytes());
            out.extend_from_slice(&b.next_receive.to_le_bytes());
            out.extend_from_slice(&b.next_change.to_le_bytes());
            out.extend_from_slice(&(b.balances.len() as u32).to_le_bytes());
            for (a, units) in &b.balances {
                put_asset(&mut out, *a);
                out.extend_from_slice(&units.to_le_bytes());
            }
        }
        out.extend_from_slice(&(self.pending.len() as u32).to_le_bytes());
        for p in &self.pending {
            put_asset(&mut out, p.asset);
            out.extend_from_slice(&p.amount.to_le_bytes());
            put_asset(&mut out, p.fee_asset);
            out.extend_from_slice(&p.fee.to_le_bytes());
            sealed::put_text(&mut out, &p.recipient, MAX_TEXT);
            sealed::put_text(&mut out, &p.tx_id, MAX_TEXT);
            out.extend_from_slice(&p.sent_unix.to_le_bytes());
            out.push(u8::from(p.unacknowledged));
            out.extend_from_slice(&p.give_up_unix.to_le_bytes());
            match p.state {
                PendingState::Waiting => out.push(0),
                PendingState::Settled { confirmed, at_unix } => {
                    out.push(if confirmed { 1 } else { 2 });
                    out.extend_from_slice(&at_unix.to_le_bytes());
                }
            }
        }
        out
    }

    fn decode(data: &[u8]) -> Option<Self> {
        let mut r = Reader::new(data, MAX_TEXT);
        if r.u8()? != 1 {
            return None;
        }
        let mut saved = Self::default();
        let chains = r.u32()?;
        if chains > MAX_ITEMS {
            return None;
        }
        for _ in 0..chains {
            let chain = ChainId::from_slug(&r.text()?)?;
            let mut b = Baseline {
                seen_unix: r.u64()?,
                next_receive: r.u32()?,
                next_change: r.u32()?,
                balances: Vec::new(),
            };
            let n = r.u32()?;
            if n > MAX_ITEMS {
                return None;
            }
            for _ in 0..n {
                let a = asset(&mut r)?;
                b.balances.push((a, r.u128()?));
            }
            saved.baselines.insert(chain, b);
        }
        let n = r.u32()?;
        if n > MAX_ITEMS {
            return None;
        }
        for _ in 0..n {
            let asset_ = asset(&mut r)?;
            let amount = r.u128()?;
            let fee_asset = asset(&mut r)?;
            let fee = r.u128()?;
            let recipient = r.text()?;
            let tx_id = r.text()?;
            let sent_unix = r.u64()?;
            let unacknowledged = r.u8()? == 1;
            let give_up_unix = r.u64()?;
            let state = match r.u8()? {
                0 => PendingState::Waiting,
                code @ (1 | 2) => PendingState::Settled {
                    confirmed: code == 1,
                    at_unix: r.u64()?,
                },
                _ => return None,
            };
            saved.pending.push(Pending {
                asset: asset_,
                amount,
                fee_asset,
                fee,
                recipient,
                tx_id,
                sent_unix,
                unacknowledged,
                give_up_unix,
                state,
            });
        }
        r.at_end().then_some(saved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xcr-mc-store-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        xcr_secrets::ensure_owner_only_dir(&d).unwrap();
        d
    }

    #[test]
    fn settings_round_trip_and_ignore_bad_lines() {
        let dir = temp("settings");
        let mut s = Settings {
            enabled: true,
            currency: "NZD".into(),
            rate_source: RateSource::Custom("https://rates.example/v1".into()),
            tax_clock: TaxClock::Queensland,
            endpoints: Endpoints::default(),
        };
        s.endpoints
            .set(
                ChainId::Bitcoin,
                Network::Mainnet,
                "https://node.example/api",
            )
            .unwrap();
        s.save(&dir).unwrap();
        assert_eq!(Settings::load(&dir), s);

        fs::write(
            settings_path(&dir),
            "enabled=1\ncurrency=XXX\nrates=custom http://evil.example\nclock=mars\nnode=btc mainnet ftp://x\n",
        )
        .unwrap();
        let loaded = Settings::load(&dir);
        assert_eq!(
            loaded,
            Settings {
                enabled: true,
                ..Settings::default()
            }
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_round_trips_and_is_bound_to_the_wallet() {
        let dir = temp("state");
        let coin = ExternalAsset::Btc;
        let fee_coin = ExternalAsset::Btc;
        let mut saved = Saved::default();
        saved.baselines.insert(
            ChainId::Bitcoin,
            Baseline {
                balances: vec![(coin, 5), (fee_coin, u128::MAX)],
                seen_unix: 99,
                next_receive: 3,
                next_change: 1,
            },
        );
        for state in [
            PendingState::Waiting,
            PendingState::Settled {
                confirmed: false,
                at_unix: 7,
            },
        ] {
            saved.pending.push(Pending {
                asset: coin,
                amount: 12,
                fee_asset: fee_coin,
                fee: 3,
                recipient: "0xabc".into(),
                tx_id: "0xdef".into(),
                sent_unix: 50,
                unacknowledged: true,
                give_up_unix: 80,
                state,
            });
        }
        let path = state_path(&dir, Network::Mainnet);
        saved.save(&path, &[7; 32]).unwrap();
        assert_eq!(Saved::load(&path, &[7; 32]), saved);
        assert_eq!(Saved::load(&path, &[8; 32]), Saved::default());
        let _ = fs::remove_dir_all(&dir);
    }
}
