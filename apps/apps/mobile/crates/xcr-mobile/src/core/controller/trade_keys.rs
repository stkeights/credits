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

//! Trading keys: a key another app holds that can place orders for one token, only inside a
//! price band and daily caps the owner sets, and that can never move the owner's money.
//!
//! A child of the controller, so it runs on the command thread with the worker's own helpers.
//! Core binds such a key from a wallet file (`xcr_wallet::cli_bind_trade_key`), which a phone does
//! not have, so this signs with the unlocked seed (`xcr_sdk::sign_trade_key_bind`) and sends the
//! same request. The network has no way to list the keys bound to a wallet, so the ones bound
//! from this phone are kept in an encrypted book beside the wallet, to show and revoke them.

use std::path::{Path, PathBuf};

use xcr_crypto::PublicKey;
use xcr_p2p::{NodeRpcRequest, rpc_call};
use xcr_primitives::{Address, Amount};
use xcr_sdk::hex::{hex_decode, hex_encode};
use xcr_sdk::history::EncryptedActivityLog;
use xcr_sdk::{KEY_ROLE_REVOKE, TradeKeyBand, sign_restricted_key_bind, sign_trade_key_bind};
use xcr_wallet::community::receipt_result;
use xcr_wallet::fiat_escrow::decode_pubkey_hex66;

use super::{Worker, fee, mutate, network_error, read};
use crate::core::net::Network;

const KIND_BOUND: &str = "trade_key_bound";
const KIND_REVOKED: &str = "trade_key_revoked";
/// How long a bind or a revoke waits for the node, as core's own calls do.
const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// What the trading-key part of Limited keys asks for.
#[derive(Debug)]
pub enum TradeKeyCommand {
    Refresh,
    /// Binds the other app's key (`delegate`, its 66-hex key code) with `band`.
    Bind {
        name: String,
        delegate: String,
        band: TradeKeyBand,
    },
    /// Takes the band and the key's power away.
    Revoke {
        delegate: String,
    },
}

impl TradeKeyCommand {
    /// What the snackbar says while it runs.
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Refresh => None,
            Self::Bind { .. } => Some("Setting up the key…"),
            Self::Revoke { .. } => Some("Revoking…"),
        }
    }
}

/// A trading key bound from this phone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundTradeKey {
    pub name: String,
    /// The key code the other app gave, as 66 hex characters.
    pub delegate: String,
    /// The address that key signs as.
    pub delegate_address: Address,
    pub band: TradeKeyBand,
    pub bound_unix: u64,
    pub revoked: bool,
}

/// Everything the trading-key part shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TradeKeysView {
    pub loaded: bool,
    /// The wallet and network everything here belongs to.
    pub owner: Option<(Address, Network)>,
    /// Keys bound from this phone, newest first.
    pub keys: Vec<BoundTradeKey>,
}

/// The book's file for one wallet on one network.
pub fn trade_key_book_file(dir: &Path, wallet: &Address, net: &str) -> PathBuf {
    dir.join(format!("tradekeys-{}-{net}.dat", wallet.short_hex()))
}

/// The key code as the book and the screen spell it: lower-case hex of the scheme and root.
fn key_code(pk: &PublicKey) -> String {
    let mut raw = [0u8; 33];
    raw[0] = pk.scheme as u8;
    raw[1..].copy_from_slice(pk.merkle_root.as_bytes());
    hex_encode(&raw)
}

fn append(path: &Path, seed: &[u8; 32], kind: &str, reference: String, memo: &str) {
    let mut log = EncryptedActivityLog::load(path, seed);
    let r = xcr_crypto::os_random_32();
    let nonce = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]]);
    log.record_now(kind, Amount::ZERO, reference, memo);
    if let Err(e) = log.save(path, seed, nonce) {
        // The key is bound on the network either way; only this phone's list misses it.
        log::warn!("couldn't save the trading-key book: {e}");
    }
}

/// The keys in the book, newest first. A key bound again later shows once, with its latest band;
/// a revoke after the last bind marks it revoked.
pub fn load_keys(path: &Path, seed: &[u8; 32]) -> Vec<BoundTradeKey> {
    let mut keys: Vec<BoundTradeKey> = Vec::new();
    for e in EncryptedActivityLog::load(path, seed).entries() {
        match e.kind.as_str() {
            KIND_BOUND => {
                let Some((code, band_hex)) = e.reference.split_once(':') else {
                    continue;
                };
                let (Some(pk), Some(band)) = (
                    decode_pubkey_hex66(code),
                    hex_decode(band_hex).and_then(|b| TradeKeyBand::decode(&b)),
                ) else {
                    continue;
                };
                keys.retain(|k| k.delegate != code);
                keys.push(BoundTradeKey {
                    name: e.memo.clone(),
                    delegate: code.to_owned(),
                    delegate_address: pk.to_address(),
                    band,
                    bound_unix: e.timestamp_unix,
                    revoked: false,
                });
            }
            KIND_REVOKED => {
                if let Some(k) = keys.iter_mut().find(|k| k.delegate == e.reference) {
                    k.revoked = true;
                }
            }
            _ => {}
        }
    }
    keys.reverse();
    keys
}

impl Worker {
    fn trade_key_book(&self) -> PathBuf {
        let st = read(&self.state);
        trade_key_book_file(&self.paths.data(), &st.address, st.network.tag())
    }

    fn refresh_trade_keys(&self, seed: &[u8; 32]) {
        let keys = load_keys(&self.trade_key_book(), seed);
        mutate(&self.state, |s| {
            s.trade_keys = TradeKeysView {
                loaded: true,
                owner: Some((s.address, s.network)),
                keys,
            };
        });
    }

    pub(super) fn handle_trade_keys(&self, cmd: TradeKeyCommand) {
        if let TradeKeyCommand::Refresh = cmd {
            // A background refresh stays quiet while the wallet is locked.
            let seed = self.seed.lock().unwrap().as_ref().map(|z| *z.as_bytes());
            if let Some(seed) = seed {
                self.refresh_trade_keys(&seed);
            }
            return;
        }
        let Some(seed) = self.seed() else { return };
        let ep = self.endpoint();
        let chain = self.chain();
        let salt = xcr_crypto::os_random_16();
        match cmd {
            TradeKeyCommand::Bind {
                name,
                delegate,
                band,
            } => {
                let Some(pk) = decode_pubkey_hex66(&delegate) else {
                    return self.fail("That isn't a key code. Copy it from the trading app again.");
                };
                if !self.spendable_check(fee()) {
                    return;
                }
                let (owner, owner_pubkey, tx_id, signature_bytes) =
                    match sign_trade_key_bind(&chain, &seed, &pk, &band, fee(), salt) {
                        Ok(x) => x,
                        Err(e) => return self.fail(sentence(&e.to_string())),
                    };
                if pk.to_address() == owner {
                    return self.fail("That is this wallet's own key. Use the trading app's key.");
                }
                let res = rpc_call(
                    ep,
                    &NodeRpcRequest::BindTradeKey {
                        tx_id,
                        owner,
                        owner_pubkey,
                        proxy_pubkey: pk,
                        band_bytes: band.encode().to_vec(),
                        fee: fee(),
                        salt,
                        signature_bytes,
                    },
                    RPC_TIMEOUT,
                );
                match receipt_result(res.map_err(|e| std::io::Error::other(network_error(&e)))) {
                    Ok(_) => {
                        let code = key_code(&pk);
                        let reference = format!("{code}:{}", hex_encode(&band.encode()));
                        append(&self.trade_key_book(), &seed, KIND_BOUND, reference, &name);
                        self.ok(format!(
                            "\"{name}\" can now trade inside the limits you set. Revoke it here \
                             any time."
                        ));
                    }
                    Err(e) => self.fail(sentence(&e)),
                }
            }
            TradeKeyCommand::Revoke { delegate } => {
                let Some(pk) = decode_pubkey_hex66(&delegate) else {
                    return self.fail("That isn't a key code.");
                };
                if !self.spendable_check(fee()) {
                    return;
                }
                let (owner, actor_pubkey, tx_id, signature_bytes) =
                    match sign_restricted_key_bind(&chain, &seed, &pk, KEY_ROLE_REVOKE, salt) {
                        Ok(x) => x,
                        Err(e) => return self.fail(sentence(e)),
                    };
                let res = rpc_call(
                    ep,
                    &NodeRpcRequest::BindOrUseRestrictedKey {
                        is_execute: false,
                        tx_id,
                        owner,
                        actor_pubkey,
                        proxy_pubkey: pk,
                        role: KEY_ROLE_REVOKE,
                        target_id: xcr_primitives::Hash32::ZERO,
                        vote_choice_or_side: 0,
                        units: 0,
                        price_bits: 0,
                        fee: fee(),
                        salt,
                        signature_bytes,
                    },
                    RPC_TIMEOUT,
                );
                match receipt_result(res.map_err(|e| std::io::Error::other(network_error(&e)))) {
                    Ok(_) => {
                        append(
                            &self.trade_key_book(),
                            &seed,
                            KIND_REVOKED,
                            key_code(&pk),
                            "",
                        );
                        self.ok("Revoked. That key can't place any more orders for you.");
                    }
                    Err(e) => self.fail(sentence(&e)),
                }
            }
            TradeKeyCommand::Refresh => {}
        }
        self.refresh_trade_keys(&seed);
    }
}

/// A reason as a sentence: it starts with a capital and ends with a stop.
fn sentence(why: &str) -> String {
    let mut c = why.trim().chars();
    let mut s: String = match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => return String::new(),
    };
    if !s.ends_with(['.', '!', '?']) {
        s.push('.');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn band(asset: u8) -> TradeKeyBand {
        TradeKeyBand {
            asset_id: xcr_primitives::Hash32::from_bytes([asset; 32]),
            min_sell_price_bits: 2_000,
            max_buy_price_bits: 1_000,
            max_units_per_order: Some(5),
            max_units_per_day: 50,
            max_fee_bits_per_order: 10,
            max_fee_bits_per_day: 100,
        }
    }

    #[test]
    fn the_book_keeps_each_key_once_with_its_latest_band_and_its_revoke() {
        let dir = std::env::temp_dir().join(format!("xcr_mobile_tradekeys_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let book = trade_key_book_file(&dir, &Address::from_bytes([1; 32]), "practice");
        let seed = [0x51; 32];
        let a = key_code(&xcr_sdk::account_keypair(&[0x52; 32]).public_key());
        let b = key_code(&xcr_sdk::account_keypair(&[0x53; 32]).public_key());
        let row =
            |code: &str, band: &TradeKeyBand| format!("{code}:{}", hex_encode(&band.encode()));
        append(&book, &seed, KIND_BOUND, row(&a, &band(1)), "Bot");
        append(&book, &seed, KIND_BOUND, row(&b, &band(2)), "Other");
        append(&book, &seed, KIND_BOUND, row(&a, &band(3)), "Bot again");
        append(&book, &seed, KIND_REVOKED, b.clone(), "");
        append(&book, &seed, KIND_BOUND, String::from("damaged"), "Bad");

        let keys = load_keys(&book, &seed);
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].delegate, a);
        assert_eq!(keys[0].name, "Bot again");
        assert_eq!(keys[0].band, band(3));
        assert!(!keys[0].revoked);
        assert_eq!(keys[1].delegate, b);
        assert!(keys[1].revoked);
        assert_eq!(
            keys[0].delegate_address,
            xcr_sdk::account_keypair(&[0x52; 32]).address()
        );
        // Another wallet's seed opens nothing.
        assert!(load_keys(&book, &[0x54; 32]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_key_code_reads_back_as_the_same_key() {
        let pk = xcr_sdk::account_keypair(&[0x55; 32]).public_key();
        assert_eq!(decode_pubkey_hex66(&key_code(&pk)), Some(pk));
    }
}
