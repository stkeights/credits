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

//! Other chains (Bitcoin, Ethereum, stablecoins, Solana, XRP, Litecoin): the app's one
//! `xcr_multichain::app::Engine`, and keeping it in step with the wallet so it holds keys only
//! while this wallet is unlocked, and always those of the wallet, network and data folder in
//! use.

use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use xcr_multichain::app::{Action, Engine, View};

use super::UnlockedSeed;
use super::dispatch::CommandCtx;
use super::snapshot::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, mutate_state, read_state, set_toast,
};

static ENGINE: OnceLock<Arc<Engine>> = OnceLock::new();
/// A fingerprint of the master seed, network and data folder the engine holds; `None` while
/// it is locked.
static HOLDS: Mutex<Option<[u8; 32]>> = Mutex::new(None);

/// Starts the engine. `repaint` is called whenever what it shows changes.
pub(super) fn start(repaint: Arc<dyn Fn() + Send + Sync>) {
    let _ = ENGINE.set(Arc::new(Engine::start(
        Arc::new(xcr_multichain::net::HttpsTransport::new()),
        repaint,
    )));
}

/// The engine. Before [`start`] it is one that shows a fixed wallet: locked and empty, or in
/// tests and screenshots the sample holdings.
pub fn engine() -> &'static Engine {
    #[cfg(not(test))]
    let fixed = View::default;
    #[cfg(test)]
    let fixed = sample_view;
    ENGINE.get_or_init(|| Arc::new(Engine::showing(fixed())))
}

/// Sample holdings on the practice network, for tests and screenshots.
#[cfg(test)]
fn sample_view() -> View {
    use xcr_multichain::app::{ChainView, Holding, PendingView};
    use xcr_multichain::{ChainId, ExternalAsset, Network};

    let network = Network::Practice;
    let keys = xcr_multichain::keys::ExternalKeys::derive(&[0x5a; 32], network)
        .expect("sample seed derives");
    let usdc_base = ExternalAsset::Usdc {
        chain: ChainId::Base,
    };
    let eth_base = ExternalAsset::Eth {
        chain: ChainId::Base,
    };
    // Test coins have no price, so there are no values.
    let held: &[(ExternalAsset, u128)] = &[
        (ExternalAsset::Btc, 1_250_000),
        (eth_base, 40_000_000_000_000_000),
        (usdc_base, 250_000_000),
        (ExternalAsset::Sol, 3_500_000_000),
        (ExternalAsset::Xrp, 120_000_000),
    ];
    let holdings = ExternalAsset::ALL
        .into_iter()
        .filter(|a| a.available_on(network))
        .map(|asset| Holding {
            asset,
            units: Some(
                held.iter()
                    .find(|(a, _)| *a == asset)
                    .map_or(0, |(_, u)| *u),
            ),
            cents: None,
        })
        .collect();
    let chains = ChainId::ALL
        .into_iter()
        .map(|chain| ChainView {
            chain,
            address: keys.address(chain),
            locked: if chain == ChainId::Xrpl { 1_000_000 } else { 0 },
            unconfirmed: 0,
            synced_unix: Some(super::display::now_unix_secs()),
            error: None,
        })
        .collect();
    View {
        unlocked: true,
        enabled: true,
        network,
        holdings,
        chains,
        pending: vec![PendingView {
            asset: usdc_base,
            amount: 12_500_000,
            recipient: "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed".into(),
            tx_id: "0x61d8c11defd63395feb2cfbf0f649a7d502577a447269942b11fd862d5fc28df".into(),
            sent_unix: super::display::now_unix_secs(),
            unacknowledged: false,
        }],
        history_len: 14,
        ..View::default()
    }
}

/// The other chains' network that goes with a Credits network: real money with mainnet, test
/// coins with the practice network.
pub fn external_network(mode: ActiveNetworkMode) -> xcr_multichain::Network {
    match mode {
        ActiveNetworkMode::MainnetLiveOrStandby => xcr_multichain::Network::Mainnet,
        ActiveNetworkMode::PracticeTestnet => xcr_multichain::Network::Practice,
    }
}

/// Hands the engine the wallet now unlocked, or locks it. Called after every command, so
/// unlock, lock, a network switch and the decoy wallet opening or closing all reach it.
pub(super) fn sync(
    real_app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<UnlockedSeed>>>,
) {
    let st = read_state(state);
    let dir = crate::safety_tab::data_dir(real_app_dir);
    // A wallet whose seed an earlier build made guessable gets no keys on other chains: they
    // would be guessable too. It gets them once moved to a new wallet.
    let master = if st.initialized && !st.locked && !st.seed_outdated {
        unlocked_seed.lock().unwrap().as_ref().map(|s| *s.master())
    } else {
        None
    };
    let network = external_network(st.active_mode);
    let want = master.as_ref().map(|seed| {
        let tag = [u8::from(network == xcr_multichain::Network::Mainnet)];
        xcr_crypto::domain_hash(
            "XCR.DESKTOP.EXTERNAL_SESSION.V1",
            &[seed, &tag, dir.to_string_lossy().as_bytes()],
        )
        .0
    });
    let mut holds = HOLDS.lock().unwrap();
    if *holds == want {
        return;
    }
    match &master {
        // The master seed, not the per-network Credits seed: other chains tell their own
        // networks apart, and the recovery words must restore these keys.
        Some(seed) => engine().unlock(seed, network, dir),
        None => engine().lock(),
    }
    *holds = want;
}

/// Passes what the user asked for on another chain to the engine.
pub(super) fn handle_action(action: Action, _ctx: &CommandCtx<'_>) {
    engine().act(action);
}

/// Shows a message from the engine where every other message shows.
pub(super) fn handle_notify(text: String, ok: bool, ctx: &CommandCtx<'_>) {
    mutate_state(ctx.state, |st: &mut UiSnapshot| set_toast(st, text, ok));
}
