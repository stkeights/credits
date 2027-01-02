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

//! The open wallet's identity on each network, and what is shown when the network or the
//! session changes.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_primitives::{Address, Amount, Hash32, VaultState};
use xcr_sdk::{ZeroizingSeed, hex_decode_array};

use crate::exchange::ExchangeSnapshot;

use super::UnlockedSeed;
use super::persist::{apply_settings_text, load_vault_state_for_mode};
use super::snapshot::{ActiveNetworkMode, SharedUiState, UiSnapshot, mutate_state};

pub(super) struct DerivedIdentity {
    pub(super) account_address: Address,
    pub(super) account_pubkey: PublicKey,
    /// The earning keys on each network, whichever is in use.
    pub(super) practice_pubkey: PublicKey,
    pub(super) mainnet_pubkey: PublicKey,
    pub(super) short_address: String,
    pub(super) full_address_hex: String,
    pub(super) stealth_uri: String,
    pub(super) pubkey_cache_hex: String,
    /// The seed for the network in use ([`UnlockedSeed::as_bytes`]), zeroized on drop.
    pub(super) keys_seed: ZeroizingSeed,
}

/// The wallet with master seed `master` as seen on `mode`'s network (genesis key only; use
/// [`derive_identity_from_seed_for_wallet`] when opening a non-decoy wallet file so rotated
/// `<wallet>.accountbinding` accounts are honored).
pub(super) fn derive_identity_from_seed(
    master: &[u8; 32],
    mode: ActiveNetworkMode,
) -> DerivedIdentity {
    derive_identity_from_seed_for_wallet(master, mode, None)
}

/// The wallet with master seed `master` as seen on `mode`'s network, honoring any persisted
/// `<wallet>.accountbinding` rotation when `wallet_path` is `Some` (primary wallet, never decoy;
/// `C-30`).
pub(super) fn derive_identity_from_seed_for_wallet(
    master: &[u8; 32],
    mode: ActiveNetworkMode,
    wallet_path: Option<&Path>,
) -> DerivedIdentity {
    let keys_seed = ZeroizingSeed::new(xcr_sdk::network_seed(master, mode.network()));
    let (addr, kp, _) = xcr_wallet::key_change::active_account_for_wallet_on_network(
        wallet_path,
        keys_seed.as_bytes(),
        mode.network(),
    );
    let pk = kp.public_key();
    let stealth_uri = xcr_sdk::stealth_keypair(keys_seed.as_bytes())
        .meta_address()
        .to_uri();
    let earning_key = |m: ActiveNetworkMode| {
        let net_seed = xcr_sdk::network_seed(master, m.network());
        if m == mode {
            return pk;
        }
        if let Some(wp) = wallet_path {
            let bp = xcr_wallet::sidecar_path_for_network(wp, m.network(), "accountbinding");
            if let Ok(raw) = xcr_sdk::owner_only::read_owner_only_file(&bp)
                && let Some(rec) =
                    xcr_crypto::custody_codecs::sidecars::decode_account_binding(&raw)
                && let Some(rot_kp) =
                    xcr_sdk::account_keypair_for_scheme(&net_seed, rec.active_scheme)
            {
                return rot_kp.public_key();
            }
        }
        xcr_sdk::account_keypair(&net_seed).public_key()
    };
    let practice_pubkey = earning_key(ActiveNetworkMode::PracticeTestnet);
    let mainnet_pubkey = earning_key(ActiveNetworkMode::MainnetLiveOrStandby);
    let pubkey_cache_hex = format!(
        "practice={}\nmainnet={}\n",
        pubkey_hex66(&practice_pubkey),
        pubkey_hex66(&mainnet_pubkey)
    );
    DerivedIdentity {
        account_address: addr,
        account_pubkey: pk,
        practice_pubkey,
        mainnet_pubkey,
        short_address: addr.short_hex(),
        full_address_hex: Hash32(addr.0).to_hex(),
        stealth_uri,
        pubkey_cache_hex,
        keys_seed,
    }
}

fn pubkey_hex66(pk: &PublicKey) -> String {
    format!("{:02x}{}", pk.scheme as u8, pk.merkle_root)
}

/// The earning keys written down for the practice network and mainnet
/// ([`DerivedIdentity::pubkey_cache_hex`]), so earning can start while the wallet is locked.
/// A cache from before keys were per network names a key neither network uses, so it's ignored.
pub(super) fn read_identity_cache(file: &Path) -> Option<(PublicKey, PublicKey)> {
    let text = fs::read_to_string(file).ok()?;
    let key = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| parse_pubkey_hex66(v.trim()))
    };
    Some((key("practice=")?, key("mainnet=")?))
}

/// Shows a locked wallet's address on `st`'s network, from its cached earning keys.
pub(super) fn apply_cached_identity(st: &mut UiSnapshot, practice: PublicKey, mainnet: PublicKey) {
    st.practice_pubkey = Some(practice);
    st.mainnet_pubkey = Some(mainnet);
    let pk = match st.active_mode {
        ActiveNetworkMode::PracticeTestnet => practice,
        ActiveNetworkMode::MainnetLiveOrStandby => mainnet,
    };
    let addr = pk.to_address();
    st.account_address = addr;
    st.account_pubkey = Some(pk);
    st.short_address = addr.short_hex();
    st.full_address_hex = Hash32(addr.0).to_hex();
    st.stealth_uri.clear();
}

/// Switches the app to `mode`: isolates all per-network state (`vault`, `legacy`,
/// `claimed_handle`, `exchange` / `spread_bot`, `bot_proxy_seed`, and wallet identity/notebook)
/// so Testnet state never leaks into Mainnet UI or vice versa.
pub(crate) fn switch_network(
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
    bot_proxy_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
    mode: ActiveNetworkMode,
) {
    // Pause and clear any active trade-only proxy seed so Testnet bot keys never cross networks.
    *bot_proxy_seed.lock().unwrap() = None;
    // Core keeps one network per process: tell it before anything runs on the new one, so
    // network-dependent limits (cancel windows, the SOS kit's file) are the new network's.
    xcr_wallet::set_cli_network(mode.network());

    let scoped_dir = crate::safety_tab::data_dir(app_dir);
    let primary_wallet_path = (scoped_dir == app_dir).then(|| app_dir.join("wallet.dat"));
    // The seed's lock is released before the UI state's is taken.
    let derived = unlocked_seed.lock().unwrap().as_mut().map(|seed| {
        seed.set_network(mode.network());
        if let Some(wp) = &primary_wallet_path {
            xcr_wallet::key_change::register_active_account_wallet_for_network(
                seed.as_bytes(),
                wp.clone(),
                mode.network(),
            );
        }
        derive_identity_from_seed_for_wallet(seed.master(), mode, primary_wallet_path.as_deref())
    });
    mutate_state(state, |st| {
        st.active_mode = mode;
        st.balance = Amount::ZERO;
        st.session_start_balance = None;
        st.session_earned = Amount::ZERO;
        st.balance_history.clear();
        st.epoch = 0;
        st.circulating_supply = Amount::ZERO;
        st.total_burned = Amount::ZERO;
        st.connected_peers = 0;
        st.active_miners = 0;
        st.node_online = false;
        st.node_telemetry = Default::default();
        st.activity_history.clear();

        // Re-scope Vault, Legacy, Guardian, Handle, and Spread Bot / Exchange state:
        st.vault = VaultState::new(Amount::ZERO, 86_400_000, 2, Hash32::ZERO);
        st.vault_onchain = false;
        load_vault_state_for_mode(&scoped_dir, mode, &mut st.vault);
        st.legacy = crate::state::LegacyUiState::default();
        st.guardian = Default::default();
        st.family = Default::default();
        st.payments = Default::default();
        st.offline = Default::default();
        st.outbox = Default::default();
        st.lightning = Default::default();
        st.home_node = Default::default();
        st.merchant = Default::default();
        st.tills = Default::default();
        st.warranty = Default::default();
        st.together = Default::default();
        st.group_tabs = Default::default();
        st.milestones = Default::default();
        st.cash_links = Default::default();
        st.metered = Default::default();
        st.trade_keys = Default::default();
        st.tax = Default::default();
        st.presigned_later = Default::default();
        st.ownership = Default::default();
        st.cancellable = Default::default();
        st.shield = Default::default();
        st.estate = Default::default();
        st.sos = Default::default();
        st.shielded_pool = Default::default();
        st.key_rotation = Default::default();
        st.multisig = Default::default();
        st.cold_sign = Default::default();
        st.subscriptions = Default::default();
        st.latest_drop.clear();
        st.claimed_handle = match mode {
            ActiveNetworkMode::PracticeTestnet => st.practice_claimed_handle.clone(),
            ActiveNetworkMode::MainnetLiveOrStandby => st.mainnet_claimed_handle.clone(),
        };
        st.exchange = ExchangeSnapshot::default();
        st.exchange.spread_bot.last_status = String::from(
            "Paused when the network changed. Start it again here if you want it on this network.",
        );
        st.atomic_swaps.offers.clear();
        st.atomic_swaps.htlcs.clear();
        st.atomic_swaps.local_secrets.clear();
        super::swap_ops::clear_swap_session_state();
        st.p2p_fiat.fiat_offers.clear();
        st.p2p_fiat.my_completed_trades = 0;
        st.p2p_fiat.network_trade_endorsements.clear();

        match derived {
            Some(d) => {
                let keys = ZeroizingSeed::new(*d.keys_seed.as_bytes());
                let acct_addr = d.account_address;
                apply_derived_identity(st, d);
                super::history::load_activity_history_into_snapshot(
                    &scoped_dir,
                    acct_addr,
                    mode,
                    keys.as_bytes(),
                    st,
                );
                crate::safety_tab::reload_notebook(app_dir, st, keys.as_bytes());
                st.atomic_swaps.local_secrets =
                    super::swap_ops::load_scoped_swap_state(&scoped_dir, acct_addr, mode);
            }
            None => {
                if let (Some(p), Some(m)) = (st.practice_pubkey, st.mainnet_pubkey) {
                    apply_cached_identity(st, p, m);
                }
            }
        }
    });
}

pub(super) fn apply_derived_identity(st: &mut UiSnapshot, id: DerivedIdentity) {
    st.practice_pubkey = Some(id.practice_pubkey);
    st.mainnet_pubkey = Some(id.mainnet_pubkey);
    st.account_address = id.account_address;
    st.account_pubkey = Some(id.account_pubkey);
    st.short_address = id.short_address;
    st.full_address_hex = id.full_address_hex;
    st.stealth_uri = id.stealth_uri;
    st.locked = false;
}

/// Forgets everything shown for the wallet that was open (vault, swaps, handle, history
/// figures...), for a decoy session that must start from nothing.
pub(super) fn clear_wallet_view(st: &mut UiSnapshot) {
    let fresh = UiSnapshot::default();
    st.claimed_handle = fresh.claimed_handle;
    st.practice_claimed_handle = fresh.practice_claimed_handle;
    st.mainnet_claimed_handle = fresh.mainnet_claimed_handle;
    st.balance = fresh.balance;
    st.session_start_balance = fresh.session_start_balance;
    st.session_earned = fresh.session_earned;
    st.balance_history = fresh.balance_history;
    st.vault = fresh.vault;
    st.vault_onchain = fresh.vault_onchain;
    st.legacy = fresh.legacy;
    st.shamir = fresh.shamir;
    st.guardian = fresh.guardian;
    st.family = fresh.family;
    st.offline = fresh.offline;
    st.outbox = fresh.outbox;
    st.lightning = fresh.lightning;
    st.home_node = fresh.home_node;
    st.merchant = fresh.merchant;
    st.tills = fresh.tills;
    st.warranty = fresh.warranty;
    st.cancellable = fresh.cancellable;
    st.exchange = fresh.exchange;
    st.atomic_swaps = fresh.atomic_swaps;
    st.p2p_fiat = fresh.p2p_fiat;
    st.recent_events = fresh.recent_events;
    st.activity_history = fresh.activity_history;
    st.latest_drop = fresh.latest_drop;
    st.last_tax_export = fresh.last_tax_export;
    st.wallet_move = fresh.wallet_move;
    st.phrase_checked = fresh.phrase_checked;
    st.undo = fresh.undo;
    st.ownership = fresh.ownership;
    st.payments = fresh.payments;
    st.together = fresh.together;
    st.group_tabs = fresh.group_tabs;
    st.milestones = fresh.milestones;
    st.cash_links = fresh.cash_links;
    st.metered = fresh.metered;
    st.trade_keys = fresh.trade_keys;
    st.tax = fresh.tax;
    st.presigned_later = fresh.presigned_later;
    st.safety = fresh.safety;
    st.shield = fresh.shield;
    st.estate = fresh.estate;
    st.sos = fresh.sos;
    st.shielded_pool = fresh.shielded_pool;
    st.key_rotation = fresh.key_rotation;
    st.multisig = fresh.multisig;
    st.cold_sign = fresh.cold_sign;
    st.subscriptions = fresh.subscriptions;
    st.daily_limit = fresh.daily_limit;
}

/// After a decoy session: the real wallet's view as it was when the decoy opened (its network
/// and settings), and its files and cached identity.
pub(super) fn restore_real_wallet_view(
    app_dir: &Path,
    pubkey_cache_file: &Path,
    st: &mut UiSnapshot,
    real: &crate::safety_tab::RealView,
) {
    clear_wallet_view(st);
    // The network first: the handle shown and the vault loaded below are the network's.
    st.active_mode = real.mode;
    apply_settings_text(&real.settings, st);
    // The real wallet's network is back: core follows it.
    xcr_wallet::set_cli_network(st.active_mode.network());
    load_vault_state_for_mode(app_dir, st.active_mode, &mut st.vault);
    // Do not load atomic swap secrets or fiat escrows while locked.
    super::swap_ops::clear_swap_session_state();
    if let Some((practice, mainnet)) = read_identity_cache(pubkey_cache_file) {
        apply_cached_identity(st, practice, mainnet);
    }
}

fn parse_pubkey_hex66(s: &str) -> Option<PublicKey> {
    let raw = hex_decode_array::<33>(s)?;
    let scheme = SignatureScheme::from_u8(raw[0])?;
    Some(PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(raw[1..33].try_into().ok()?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotated_account_binding_is_honored_for_primary_wallet_and_isolated_from_decoy() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_desk_c30_rot_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("wallet.dat");
        let master = [0x44u8; 32];
        let mode = ActiveNetworkMode::PracticeTestnet;
        xcr_wallet::set_cli_network(mode.network());

        let genesis = derive_identity_from_seed(&master, mode);
        let preserved = Address::from_bytes([0x9au8; 32]);
        assert_ne!(genesis.account_address, preserved);

        let rec = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
            account_address: preserved,
            active_scheme: SignatureScheme::HybridMlDsa87,
            generation: 3,
        };
        let encoded = xcr_crypto::custody_codecs::sidecars::encode_account_binding(&rec).unwrap();
        let bp =
            xcr_wallet::sidecar_path_for_network(&wallet_path, mode.network(), "accountbinding");
        xcr_secrets::write_owner_only_file(&bp, &encoded).unwrap();

        let rotated = derive_identity_from_seed_for_wallet(&master, mode, Some(&wallet_path));
        assert_eq!(rotated.account_address, preserved);
        assert_eq!(
            rotated.account_pubkey.scheme,
            SignatureScheme::HybridMlDsa87
        );

        // Decoy (wallet_path = None) MUST NOT inherit the primary wallet's rotation binding.
        let decoy = derive_identity_from_seed_for_wallet(&master, mode, None);
        assert_eq!(decoy.account_address, genesis.account_address);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn switch_network_registers_rotated_account_wallet_for_seed_helpers() {
        let _guards = super::super::guards_test_lock();
        let dir = std::env::temp_dir().join(format!(
            "xcr_desk_s6_netswitch_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("wallet.dat");

        // Fresh unique master seed so registry keys cannot collide with any other test.
        let master = xcr_sdk::new_master_seed();
        let mainnet_preserved = Address::from_bytes([0x61u8; 32]);
        let testnet_preserved = Address::from_bytes([0x62u8; 32]);

        for (mode, addr, scheme) in [
            (
                ActiveNetworkMode::MainnetLiveOrStandby,
                mainnet_preserved,
                SignatureScheme::SlhDsa256s,
            ),
            (
                ActiveNetworkMode::PracticeTestnet,
                testnet_preserved,
                SignatureScheme::HybridMlDsa87,
            ),
        ] {
            let rec = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
                account_address: addr,
                active_scheme: scheme,
                generation: 1,
            };
            let encoded =
                xcr_crypto::custody_codecs::sidecars::encode_account_binding(&rec).unwrap();
            let bp = xcr_wallet::sidecar_path_for_network(
                &wallet_path,
                mode.network(),
                "accountbinding",
            );
            xcr_secrets::write_owner_only_file(&bp, &encoded).unwrap();
        }

        let state: SharedUiState = Arc::new(Mutex::new(Arc::new(UiSnapshot::default())));
        let unlocked = Arc::new(Mutex::new(Some(UnlockedSeed::new(
            ZeroizingSeed::new(master),
            ActiveNetworkMode::PracticeTestnet.network(),
        ))));
        let bot_proxy = Arc::new(Mutex::new(None));

        // Ensure primary (non-decoy) session is active so `data_dir(&dir) == dir`.
        let init_net_seed = *unlocked.lock().unwrap().as_ref().unwrap().as_bytes();
        mutate_state(&state, |st| {
            crate::safety_tab::begin_session(&dir, st, &init_net_seed, xcr_sdk::SlotRole::Alone);
        });

        switch_network(
            &dir,
            &state,
            &unlocked,
            &bot_proxy,
            ActiveNetworkMode::MainnetLiveOrStandby,
        );
        let main_net_seed = *unlocked.lock().unwrap().as_ref().unwrap().as_bytes();
        let (resolved_main, kp_main, _) =
            xcr_wallet::key_change::resolve_active_account_for_seed(&main_net_seed);
        assert_eq!(resolved_main, mainnet_preserved);
        assert_eq!(kp_main.public_key().scheme, SignatureScheme::SlhDsa256s);
        assert_eq!(
            super::super::snapshot::read_state(&state).account_address,
            mainnet_preserved
        );

        switch_network(
            &dir,
            &state,
            &unlocked,
            &bot_proxy,
            ActiveNetworkMode::PracticeTestnet,
        );
        let test_net_seed = *unlocked.lock().unwrap().as_ref().unwrap().as_bytes();
        let (resolved_test, kp_test, _) =
            xcr_wallet::key_change::resolve_active_account_for_seed(&test_net_seed);
        assert_eq!(resolved_test, testnet_preserved);
        assert_eq!(kp_test.public_key().scheme, SignatureScheme::HybridMlDsa87);
        assert_eq!(
            super::super::snapshot::read_state(&state).account_address,
            testnet_preserved
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
