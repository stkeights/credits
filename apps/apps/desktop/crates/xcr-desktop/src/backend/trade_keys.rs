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
//! A child of `backend`, so it runs on the command thread with the [`Worker`]'s helpers. Core
//! binds such a key from a wallet file (`xcr_wallet::cli_bind_trade_key`), which reads the file's
//! password from the environment, so this signs with the unlocked seed
//! (`xcr_sdk::sign_trade_key_bind`) and sends the same request. The network has no way to list
//! the keys bound to a wallet, so the ones bound from this computer are kept in an encrypted
//! book beside the wallet, to show and revoke them.

use std::path::{Path, PathBuf};

use xcr_crypto::PublicKey;
use xcr_p2p::{NodeRpcRequest, rpc_call};
use xcr_primitives::{Address, Amount};
use xcr_sdk::hex::{hex_decode, hex_encode};
use xcr_sdk::history::EncryptedActivityLog;
use xcr_sdk::{KEY_ROLE_REVOKE, TradeKeyBand, sign_restricted_key_bind, sign_trade_key_bind};
use xcr_wallet::community::receipt_result;
use xcr_wallet::fiat_escrow::decode_pubkey_hex66;

use super::mutate_state as mutate;
use super::snapshot::ActiveNetworkMode as Network;
use super::worker::{Worker, fee, network_error, sentence};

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

/// A trading key bound from this computer.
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
    /// Keys bound from this computer, newest first.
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
    // The key is bound on the network either way; only this computer's list misses it.
    let _ = log.save(path, seed, nonce);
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

impl Worker<'_> {
    fn trade_key_book(&self) -> PathBuf {
        trade_key_book_file(&self.data(), &self.address(), self.net_tag())
    }

    fn refresh_trade_keys(&self, seed: &[u8; 32]) {
        let keys = load_keys(&self.trade_key_book(), seed);
        mutate(self.state(), |s| {
            s.trade_keys = TradeKeysView {
                loaded: true,
                owner: Some((s.account_address, s.active_mode)),
                keys,
            };
        });
    }

    pub(super) fn handle_trade_keys(&self, cmd: TradeKeyCommand) {
        if let TradeKeyCommand::Refresh = cmd {
            // A background refresh stays quiet while the wallet is locked.
            if let Some(seed) = self.seed_quiet() {
                self.refresh_trade_keys(&seed);
            }
            return;
        }
        let Some(seed) = self.seed() else { return };
        match cmd {
            TradeKeyCommand::Bind {
                name,
                delegate,
                band,
            } => {
                let Some(pk) = decode_pubkey_hex66(&delegate) else {
                    return self.fail("That isn't a key code. Copy it from the trading app again.");
                };
                match self.bind_trade_key(&seed, &name, &pk, &band) {
                    Ok(()) => self.ok(format!(
                        "\"{name}\" can now trade inside the limits you set. Revoke it here any \
                         time."
                    )),
                    Err(e) => self.say(e, sentence),
                }
            }
            TradeKeyCommand::Revoke { delegate } => {
                let Some(pk) = decode_pubkey_hex66(&delegate) else {
                    return self.fail("That isn't a key code.");
                };
                match self.revoke_trade_key(&seed, &pk) {
                    Ok(()) => self.ok("Revoked. That key can't place any more orders for you."),
                    Err(e) => self.say(e, sentence),
                }
            }
            TradeKeyCommand::Refresh => {}
        }
    }

    /// Binds `pk` as a trading key under `band`, paying the fee, and keeps it in this
    /// computer's book as `name`. The Limited keys card and the spread bot both bind here.
    pub(super) fn bind_trade_key(
        &self,
        seed: &[u8; 32],
        name: &str,
        pk: &PublicKey,
        band: &TradeKeyBand,
    ) -> Result<(), KeyFailed> {
        if !self.spendable_check(fee()) {
            return Err(KeyFailed::Toasted);
        }
        let req = bind_request(&self.chain(), seed, pk, band, xcr_crypto::os_random_16())?;
        self.send_key_request(&req)?;
        let reference = format!("{}:{}", key_code(pk), hex_encode(&band.encode()));
        append(&self.trade_key_book(), seed, KIND_BOUND, reference, name);
        self.refresh_trade_keys(seed);
        Ok(())
    }

    /// Takes a trading key's power and its limits away, paying the fee, and marks it revoked in
    /// the book. The Limited keys card and the spread bot both revoke here.
    pub(super) fn revoke_trade_key(
        &self,
        seed: &[u8; 32],
        pk: &PublicKey,
    ) -> Result<(), KeyFailed> {
        if !self.spendable_check(fee()) {
            return Err(KeyFailed::Toasted);
        }
        let req = revoke_request(&self.chain(), seed, pk, xcr_crypto::os_random_16())?;
        self.send_key_request(&req)?;
        append(&self.trade_key_book(), seed, KIND_REVOKED, key_code(pk), "");
        self.refresh_trade_keys(seed);
        Ok(())
    }

    /// Toasts why a bind or a revoke didn't happen, unless a toast said it already.
    fn say(&self, e: KeyFailed, words: impl FnOnce(&str) -> String) {
        if let Some(said) = e.said(words) {
            self.fail(said);
        }
    }

    fn send_key_request(&self, req: &NodeRpcRequest) -> Result<(), KeyFailed> {
        match rpc_call(self.endpoint(), req, RPC_TIMEOUT) {
            Err(e) => Err(KeyFailed::Said(network_error(&e))),
            Ok(resp) => receipt_result(Ok(resp))
                .map(|_| ())
                .map_err(KeyFailed::Refused),
        }
    }
}

/// Why binding or revoking a trading key didn't happen.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum KeyFailed {
    /// Already said in a toast (not enough XCR for the fee).
    Toasted,
    /// In plain words already: a check on this computer, or the network couldn't be reached.
    Said(String),
    /// The network's own reason, for the caller to put in its words.
    Refused(String),
}

impl KeyFailed {
    /// What to tell the person, with `words` turning the network's reason into the caller's;
    /// nothing when a toast has said it already.
    pub(super) fn said(self, words: impl FnOnce(&str) -> String) -> Option<String> {
        match self {
            Self::Toasted => None,
            Self::Said(s) => Some(s),
            Self::Refused(r) => Some(words(&r)),
        }
    }
}

/// The signed request binding `pk` as a trading key under `band` (core's
/// `NodeRpcRequest::BindTradeKey`, as `xcr_wallet::cli_bind_trade_key` builds it). A band core
/// refuses, or the wallet's own key, is said in plain words and nothing is signed for the
/// network.
pub(super) fn bind_request(
    chain: &xcr_primitives::ChainDomain,
    seed: &[u8; 32],
    pk: &PublicKey,
    band: &TradeKeyBand,
    salt: [u8; 16],
) -> Result<NodeRpcRequest, KeyFailed> {
    let (owner, owner_pubkey, tx_id, signature_bytes) =
        sign_trade_key_bind(chain, seed, pk, band, fee(), salt)
            .map_err(|e| KeyFailed::Said(sentence(&e.to_string())))?;
    if pk.to_address() == owner {
        return Err(KeyFailed::Said(String::from(
            "That is this wallet's own key. Use the trading app's key.",
        )));
    }
    Ok(NodeRpcRequest::BindTradeKey {
        tx_id,
        owner,
        owner_pubkey,
        proxy_pubkey: *pk,
        band_bytes: band.encode().to_vec(),
        fee: fee(),
        salt,
        signature_bytes,
    })
}

/// The signed request revoking trading key `pk`: core's one way to take a restricted key away
/// (`KEY_ROLE_REVOKE` through `NodeRpcRequest::BindOrUseRestrictedKey`), which ends its limits
/// too.
pub(super) fn revoke_request(
    chain: &xcr_primitives::ChainDomain,
    seed: &[u8; 32],
    pk: &PublicKey,
    salt: [u8; 16],
) -> Result<NodeRpcRequest, KeyFailed> {
    let (owner, actor_pubkey, tx_id, signature_bytes) =
        sign_restricted_key_bind(chain, seed, pk, KEY_ROLE_REVOKE, salt)
            .map_err(|e| KeyFailed::Said(sentence(e)))?;
    Ok(NodeRpcRequest::BindOrUseRestrictedKey {
        is_execute: false,
        tx_id,
        owner,
        actor_pubkey,
        proxy_pubkey: *pk,
        role: KEY_ROLE_REVOKE,
        target_id: xcr_primitives::Hash32::ZERO,
        vote_choice_or_side: 0,
        units: 0,
        price_bits: 0,
        fee: fee(),
        salt,
        signature_bytes,
    })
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
        let dir =
            std::env::temp_dir().join(format!("xcr_desktop_tradekeys_{}", std::process::id()));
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

    /// The spread bot's key, bound with the limits its card suggests, goes out as core's bind
    /// with limits, which the network checks exactly as here (`verify_trade_key_bind`); the
    /// first form of bind, which core always refuses for a trading key, is never sent.
    #[test]
    fn the_bots_key_is_bound_with_its_limits_and_revoked_by_the_revoke_path() {
        let seed = [0x61; 32];
        let bot = crate::exchange::trade_key_pubkey(&crate::exchange::derive_trade_key_seed(&seed));
        let band = TradeKeyBand {
            max_units_per_order: Some(5),
            max_buy_price_bits: 2_000,
            ..band(7)
        };
        let chain = xcr_consensus::NetworkProfile::TestnetBeta.chain_domain();
        let salt = [0x0f; 16];
        let Ok(NodeRpcRequest::BindTradeKey {
            tx_id,
            owner,
            owner_pubkey,
            proxy_pubkey,
            band_bytes,
            fee: paid,
            salt: sent_salt,
            signature_bytes,
        }) = bind_request(&chain, &seed, &bot, &band, salt)
        else {
            panic!("a bind with limits");
        };
        assert_eq!(owner, xcr_sdk::account_keypair(&seed).address());
        assert_eq!(proxy_pubkey, bot);
        assert_eq!(TradeKeyBand::decode(&band_bytes), Some(band));
        assert_eq!((paid, sent_salt), (fee(), salt));
        assert_eq!(
            xcr_sdk::verify_trade_key_bind(
                &chain,
                &owner,
                &owner_pubkey,
                &proxy_pubkey,
                &band,
                paid,
                &salt,
                &tx_id,
                &signature_bytes
            ),
            Ok(())
        );

        // Limits core refuses are said before anything is signed for the network.
        let bad = TradeKeyBand {
            max_buy_price_bits: 3_000,
            ..band
        };
        assert_eq!(
            bind_request(&chain, &seed, &bot, &bad, salt),
            Err(KeyFailed::Said(String::from(
                "The highest buy price can't be above the lowest sell price."
            )))
        );
        // So is the wallet's own key.
        let own = xcr_sdk::account_keypair(&seed).public_key();
        assert!(matches!(
            bind_request(&chain, &seed, &own, &band, salt),
            Err(KeyFailed::Said(_))
        ));

        let Ok(NodeRpcRequest::BindOrUseRestrictedKey {
            is_execute,
            role,
            proxy_pubkey,
            owner,
            ..
        }) = revoke_request(&chain, &seed, &bot, salt)
        else {
            panic!("a revoke");
        };
        assert!(!is_execute);
        assert_eq!(role, KEY_ROLE_REVOKE);
        assert_eq!(proxy_pubkey, bot);
        assert_eq!(owner, xcr_sdk::account_keypair(&seed).address());
    }
}
