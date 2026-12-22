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

//! Reading what the wallet holds on a chain.

use std::sync::atomic::{AtomicBool, Ordering};

use super::Ctx;
use crate::asset::{ChainId, ExternalAsset};
#[cfg(feature = "evm")]
use crate::evm;
use crate::hex;
use crate::keys::{Branch, ExternalKeys, GAP_LIMIT};
use crate::ledger::{EntryKind, LedgerEntry, Valuation};
use crate::net::NetError;
use crate::net::esplora::EsploraClient;
#[cfg(feature = "evm")]
use crate::net::evm::EvmClient;
#[cfg(feature = "solana")]
use crate::net::solana::SolanaClient;
#[cfg(feature = "xrpl")]
use crate::net::xrpl::XrplClient;
use crate::rates::Rate;
#[cfg(feature = "solana")]
use crate::solana::{self, associated_token_address};
use crate::utxo::tx::txid_from_hex;
use crate::utxo::{Utxo, UtxoParams};
#[cfg(feature = "xrpl")]
use crate::xrpl::guard::spendable_drops;

/// The coins of a Bitcoin or Litecoin account and where its next addresses are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UtxoAccount {
    pub utxos: Vec<Utxo>,
    /// The first receive address never seen on-chain: the one to show next.
    pub next_receive: u32,
    /// The first change address never seen on-chain.
    pub next_change: u32,
}

/// How far to look for a Bitcoin or Litecoin account's addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanDepth {
    /// Up to twenty unused addresses past the last used one, on both branches: finds
    /// everything, including coins received through another wallet using the same keys. For
    /// first unlock and manual refresh.
    Deep,
    /// Only the addresses already known to be used and the next one of each branch. For the
    /// regular poll.
    Light,
}

/// What the wallet holds on one chain at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSnapshot {
    pub chain: ChainId,
    /// Every asset on this chain with its balance in smallest units, the chain's coin first.
    pub balances: Vec<(ExternalAsset, u128)>,
    /// Part of the coin's balance that cannot be spent: the XRP Ledger's account reserve.
    pub locked: u128,
    /// Part of the coin's balance still waiting for its first confirmation.
    pub unconfirmed: u128,
    /// The address to show for receiving.
    pub receive_address: String,
    /// Bitcoin and Litecoin only.
    pub account: Option<UtxoAccount>,
    pub fetched_unix: u64,
}

impl ChainSnapshot {
    pub fn balance(&self, asset: ExternalAsset) -> u128 {
        self.balances
            .iter()
            .find(|(a, _)| *a == asset)
            .map_or(0, |(_, units)| *units)
    }
}

/// Upper bound on BIP-44/BIP-84 derivation index scanned per branch so a malicious
/// or malfunctioning Esplora server cannot trigger an unbounded scan loop.
pub const MAX_SCAN_INDEX: u32 = 10_000;

/// Reads `chain`. Pass the previous snapshot's account for a light Bitcoin or Litecoin scan.
pub fn refresh(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    chain: ChainId,
    depth: ScanDepth,
    previous: Option<&UtxoAccount>,
    now_unix: u64,
) -> Result<ChainSnapshot, NetError> {
    refresh_with_cancel(ctx, keys, chain, depth, previous, now_unix, None)
}

pub(crate) fn refresh_with_cancel(
    ctx: Ctx<'_>,
    keys: &ExternalKeys,
    chain: ChainId,
    depth: ScanDepth,
    previous: Option<&UtxoAccount>,
    now_unix: u64,
    cancel: Option<&AtomicBool>,
) -> Result<ChainSnapshot, NetError> {
    let native = chain.native_asset();
    #[cfg(any(feature = "evm", feature = "solana"))]
    let tokens = ExternalAsset::ALL
        .into_iter()
        .filter(|a| a.chain() == chain && !a.is_native() && a.available_on(ctx.network));
    let mut snapshot = ChainSnapshot {
        chain,
        balances: Vec::new(),
        locked: 0,
        unconfirmed: 0,
        receive_address: keys.address(chain),
        account: None,
        fetched_unix: now_unix,
    };
    match chain {
        ChainId::Bitcoin | ChainId::Litecoin => {
            let client = EsploraClient {
                transport: ctx.transport,
                urls: ctx.urls(chain),
            };
            let account = scan_utxo_account(&client, keys, chain, depth, previous, cancel)?;
            let total: u128 = account.utxos.iter().map(|u| u.value as u128).sum();
            snapshot.unconfirmed = account
                .utxos
                .iter()
                .filter(|u| !u.confirmed)
                .map(|u| u.value as u128)
                .sum();
            snapshot.balances.push((native, total));
            snapshot.receive_address = keys
                .utxo_address(chain, Branch::Receive, account.next_receive)
                .unwrap_or(snapshot.receive_address);
            snapshot.account = Some(account);
        }
        #[cfg(feature = "evm")]
        ChainId::Ethereum | ChainId::Base | ChainId::Arbitrum => {
            let chain_id = chain
                .evm_chain_id(ctx.network)
                .ok_or_else(|| NetError::BadReply("missing EVM chain id".into()))?;
            let client = EvmClient {
                transport: ctx.transport,
                urls: ctx.urls(chain),
                chain_id,
            };
            client.check_chain()?;
            let me = keys.evm_address();
            snapshot.balances.push((native, client.balance(&me)?));
            for token in tokens {
                let contract = token
                    .token_id(ctx.network)
                    .and_then(|id| evm::address::parse(id).ok())
                    .ok_or_else(|| NetError::BadReply("invalid token contract".into()))?;
                snapshot
                    .balances
                    .push((token, client.token_balance(&contract, &me)?));
            }
        }
        #[cfg(feature = "solana")]
        ChainId::Solana => {
            let client = SolanaClient {
                transport: ctx.transport,
                urls: ctx.urls(chain),
            };
            client.check_cluster(ctx.network)?;
            let me = keys.solana_pubkey();
            snapshot
                .balances
                .push((native, client.balance(&me)? as u128));
            for token in tokens {
                let mint = token
                    .token_id(ctx.network)
                    .and_then(solana::address::parse)
                    .ok_or_else(|| NetError::BadReply("invalid token mint".into()))?;
                let account = associated_token_address(&me, &mint)
                    .ok_or_else(|| NetError::BadReply("no token account address".into()))?
                    .0;
                snapshot
                    .balances
                    .push((token, client.token_balance(&account, &mint)? as u128));
            }
        }
        #[cfg(feature = "xrpl")]
        ChainId::Xrpl => {
            let client = XrplClient {
                transport: ctx.transport,
                urls: ctx.urls(chain),
            };
            match client.account_info(&keys.xrpl_account())? {
                Some(info) => {
                    let ledger = client.ledger_state()?;
                    let spendable = spendable_drops(
                        info.balance_drops,
                        info.owner_count,
                        ledger.reserve_base_drops,
                        ledger.reserve_inc_drops,
                    );
                    snapshot.locked = (info.balance_drops - spendable) as u128;
                    snapshot.balances.push((native, info.balance_drops as u128));
                }
                // Never funded: the account does not exist yet.
                None => snapshot.balances.push((native, 0)),
            }
        }
    }
    Ok(snapshot)
}

pub(crate) fn scan_utxo_account(
    client: &EsploraClient<'_>,
    keys: &ExternalKeys,
    chain: ChainId,
    depth: ScanDepth,
    previous: Option<&UtxoAccount>,
    cancel: Option<&AtomicBool>,
) -> Result<UtxoAccount, NetError> {
    let params = UtxoParams::for_chain(chain, keys.network())
        .ok_or_else(|| NetError::BadReply("not a UTXO chain".into()))?;
    let _ = params;
    let mut account = UtxoAccount::default();
    for branch in [Branch::Receive, Branch::Change] {
        let known_next = previous.map_or(0, |p| match branch {
            Branch::Receive => p.next_receive,
            Branch::Change => p.next_change,
        });
        // A light scan stops after the first unused address past what is already known; a
        // deep one keeps going for a full gap.
        let gap = match (depth, previous) {
            (ScanDepth::Light, Some(_)) => 1,
            _ => GAP_LIMIT,
        };
        let mut next = 0u32;
        let mut unused_run = 0u32;
        let mut index = 0u32;
        while (unused_run < gap || index < known_next) && index < MAX_SCAN_INDEX {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(NetError::Unreachable("cancelled".into()));
            }
            let address = keys
                .utxo_address(chain, branch, index)
                .ok_or_else(|| NetError::BadReply("address derivation failed".into()))?;
            let stats = client.address_stats(&address)?;
            if stats.tx_count == 0 {
                unused_run += 1;
            } else {
                unused_run = 0;
                next = index + 1;
                if stats.confirmed_balance > 0 || stats.pending_delta != 0 {
                    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                        return Err(NetError::Unreachable("cancelled".into()));
                    }
                    for unspent in client.unspent(&address)? {
                        account.utxos.push(Utxo {
                            txid: txid_from_hex(&hex::encode(&unspent.txid))
                                .ok_or_else(|| NetError::BadReply("bad txid".into()))?,
                            vout: unspent.vout,
                            value: unspent.value,
                            branch,
                            index,
                            confirmed: unspent.confirmed,
                        });
                    }
                }
            }
            index += 1;
        }
        match branch {
            Branch::Receive => account.next_receive = next.max(known_next).min(MAX_SCAN_INDEX),
            Branch::Change => account.next_change = next.max(known_next).min(MAX_SCAN_INDEX),
        }
    }
    Ok(account)
}

/// History entries for balances that rose between two snapshots of a chain. Public servers do
/// not all report who paid in, so an arrival is recorded from the balance itself: the amount
/// and time are exact, the sender is not known. Call only when no payment of the wallet's own
/// was confirmed in between.
pub fn observe_received(
    before: &ChainSnapshot,
    after: &ChainSnapshot,
    rate_for: impl Fn(ExternalAsset) -> Option<Rate>,
) -> Vec<LedgerEntry> {
    let mut entries = Vec::new();
    for &(asset, now) in &after.balances {
        let was = before.balance(asset);
        if now <= was {
            continue;
        }
        let units = now - was;
        let valuation = rate_for(asset).and_then(|rate| {
            Some(Valuation {
                total_cents: rate.value_cents(units, asset.decimals())?,
                currency: rate.currency,
                unit_rate_micros: rate.unit_rate_micros,
                fee_cents: 0,
                source: rate.source,
            })
        });
        entries.push(LedgerEntry {
            timestamp_unix: after.fetched_unix,
            kind: EntryKind::Received,
            chain: after.chain.slug().to_owned(),
            asset_ticker: asset.ticker().to_owned(),
            raw_units: units,
            decimals: asset.decimals(),
            fee_raw_units: 0,
            fee_asset_ticker: after.chain.native_asset().ticker().to_owned(),
            fee_decimals: after.chain.native_asset().decimals(),
            valuation,
            tx_reference: String::new(),
            counterparty: String::new(),
            swap_group: None,
            memo: format!("Received at {}", after.receive_address),
        });
    }
    entries
}
