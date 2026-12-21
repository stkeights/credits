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

//! Helpers shared by the command thread, the poller and the controller's children: the
//! snapshot accessors, toasts, the tax history and the node-reply helpers.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Hash32};
use xcr_sdk::{AccountBook, UnlockedSeed};
use xcr_wallet::fiat_escrow::my_trade_pubkey_hex;

use super::Shared;
use crate::core::net::Network;
use crate::core::state::{Activity, Snapshot};
pub(super) use crate::core::{fee, now_secs};

/// The wallet's tax history ([`xcr_sdk::AccountBook`]): one per wallet and network, so practice
/// coins never mix with real ones. Shared by the UI, the command thread and the poller.
#[derive(Clone, Default)]
pub(super) struct Books(Arc<Mutex<Option<AccountBook>>>);

impl Books {
    pub(super) fn with<R>(
        &self,
        dir: &std::path::Path,
        addr: Address,
        net: Network,
        f: impl FnOnce(&mut AccountBook) -> R,
    ) -> R {
        let label = net.tag();
        let path = dir.join(format!("history-{}-{label}.dat", addr.short_hex()));
        let mut guard = self.0.lock().unwrap();
        if guard
            .as_ref()
            .is_none_or(|b| b.history_path() != path.as_path())
        {
            *guard = Some(AccountBook::open(path));
        }
        f(guard.as_mut().expect("just opened"))
    }

    /// `with` for the wallet and network `state` shows.
    pub(super) fn current<R>(
        &self,
        dir: &std::path::Path,
        state: &Shared,
        f: impl FnOnce(&mut AccountBook) -> R,
    ) -> R {
        let snap = read(state);
        self.with(dir, snap.address, snap.network, f)
    }
}

pub(super) fn mutate<R>(state: &Shared, f: impl FnOnce(&mut Snapshot) -> R) -> R {
    let mut g = state.lock().unwrap();
    f(Arc::make_mut(&mut g))
}

pub(super) fn read(state: &Shared) -> Arc<Snapshot> {
    Arc::clone(&state.lock().unwrap())
}

pub(super) fn toast(st: &mut Snapshot, msg: impl Into<String>, ok: bool) {
    let text = msg.into();
    st.activity.push_front(Activity {
        text: text.clone(),
        ok,
        at_unix: now_secs(),
    });
    st.activity.truncate(40);
    st.toast = Some((text, ok, Instant::now()));
}

/// Shows the unlocked wallet as it is on the network in use (keys are per network).
/// Use [`apply_identity_for_wallet`] for non-decoy wallets so persisted `<wallet>.accountbinding`
/// rotations are honored (`C-30`).
pub(super) fn apply_identity(st: &mut Snapshot, unlocked: &UnlockedSeed) {
    apply_identity_for_wallet(st, unlocked, None);
}

/// Shows the unlocked wallet as it is on the network in use, honoring any persisted
/// `<wallet>.accountbinding` key rotation when `wallet_path` is `Some` (primary wallet, never
/// decoy; `C-30`).
pub(super) fn apply_identity_for_wallet(
    st: &mut Snapshot,
    unlocked: &UnlockedSeed,
    wallet_path: Option<&std::path::Path>,
) {
    let seed = unlocked.as_bytes();
    let (addr, kp, binding) = xcr_wallet::key_change::active_account_for_wallet_on_network(
        wallet_path,
        seed,
        st.network.profile(),
    );
    let pubkey = kp.public_key();
    let stealth_kp = xcr_sdk::stealth_keypair(seed);
    st.address = addr;
    st.short_address = addr.short_hex();
    st.full_address_hex = Hash32(addr.0).to_hex();
    st.stealth_uri = stealth_kp.meta_address().to_uri();
    st.stealth_code.clear();
    st.trade_key_hex = my_trade_pubkey_hex(seed);
    st.watch_key_hex = crate::core::home_node::watch_key_hex(&pubkey);
    st.seed_outdated = !xcr_sdk::is_current_seed(unlocked.master());
    super::private_pool::populate_local_keys(&mut st.private_pool, seed, st.network);
    st.key_upgrade.active_scheme = super::key_upgrade::scheme_label(pubkey.scheme);
    st.key_upgrade.generation = binding.map_or(0, |b| b.generation);
    st.multisig.my_signing_key_hex = st.watch_key_hex.clone();
    st.cold_sign.watch_descriptor_uri = xcr_sdk::WatchOnlyDescriptor {
        account_address: addr,
        account_pubkey: pubkey,
        stealth_view_key: xcr_crypto::wallet_derivation::stealth_view_key(seed),
        handle_hint: (!st.handle.trim().is_empty()).then(|| st.handle.trim().to_owned()),
    }
    .encode_uri();
    st.locked = false;
}

/// Collapses the `ContractReceipt` pattern every order book call returns into `Ok(message)` / `Err(why)`.
pub(super) fn receipt(res: std::io::Result<NodeRpcResponse>) -> Result<String, String> {
    match res {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted: true,
            message,
            ..
        }) => Ok(message),
        Ok(NodeRpcResponse::ContractReceipt { message, .. }) => Err(message),
        Ok(other) => Err(format!("Unexpected reply from node: {other:?}")),
        Err(e) => Err(network_error(&e)),
    }
}

pub(super) fn network_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut | WouldBlock | ConnectionRefused | ConnectionReset | ConnectionAborted
        | NotConnected | HostUnreachable | NetworkUnreachable => {
            String::from("Couldn't reach the network. Check your connection and try again.")
        }
        _ => e.to_string(),
    }
}

pub(super) fn short(s: &str) -> String {
    if s.chars().count() <= 20 {
        s.to_owned()
    } else {
        let head: String = s.chars().take(14).collect();
        let tail: String = s
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{head}…{tail}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::net::Network;
    use xcr_sdk::ZeroizingSeed;

    #[test]
    fn rotated_account_binding_is_honored_for_primary_wallet_and_isolated_from_decoy() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_mob_c30_rot_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("wallet.dat");
        let net = Network::Testnet;
        xcr_wallet::set_cli_network(net.profile());

        let unlocked = UnlockedSeed::new(ZeroizingSeed::new([0x55u8; 32]), net.profile());
        let mut st_gen = Snapshot {
            network: net,
            ..Snapshot::default()
        };
        apply_identity(&mut st_gen, &unlocked);

        let preserved = Address::from_bytes([0x8cu8; 32]);
        assert_ne!(st_gen.address, preserved);
        let rec = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
            account_address: preserved,
            active_scheme: xcr_crypto::SignatureScheme::HybridMlDsa87,
            generation: 2,
        };
        let encoded = xcr_crypto::custody_codecs::sidecars::encode_account_binding(&rec).unwrap();
        let bp =
            xcr_wallet::sidecar_path_for_network(&wallet_path, net.profile(), "accountbinding");
        xcr_secrets::write_owner_only_file(&bp, &encoded).unwrap();

        let mut st_rot = Snapshot {
            network: net,
            ..Snapshot::default()
        };
        apply_identity_for_wallet(&mut st_rot, &unlocked, Some(&wallet_path));
        assert_eq!(st_rot.address, preserved);

        let mut st_decoy = Snapshot {
            network: net,
            ..Snapshot::default()
        };
        apply_identity_for_wallet(&mut st_decoy, &unlocked, None);
        assert_eq!(st_decoy.address, st_gen.address);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
