// SPDX-License-Identifier: Apache-2.0

//! Core keeps one network for the whole process (`xcr_cli::cli_network`): the scam shield's
//! cancel windows, the Silent SOS kit's name and the decoy's keys follow it. The app tells it
//! the saved network at start and every network chosen after.

use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore};

#[test]
fn core_follows_the_network_the_app_is_on() {
    let dir = std::env::temp_dir().join(format!("xcr-core-network-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store.clone()));
    let follows = |n: Network, want: NetworkProfile| {
        ctrl.send(Command::SetNetwork(n));
        let start = Instant::now();
        while ctrl.snapshot().network != n || xcr_cli::cli_network() != want {
            assert!(start.elapsed() < Duration::from_secs(30), "{n:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    follows(Network::Testnet, NetworkProfile::TestnetBeta);
    follows(Network::Mainnet, NetworkProfile::Mainnet);
    follows(Network::Testnet, NetworkProfile::TestnetBeta);
    drop(ctrl);

    // A new start with the saved network tells core before anything runs.
    xcr_cli::set_cli_network(NetworkProfile::Mainnet);
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    assert_eq!(ctrl.snapshot().network, Network::Testnet);
    assert_eq!(xcr_cli::cli_network(), NetworkProfile::TestnetBeta);
    drop(ctrl);
    let _ = std::fs::remove_dir_all(&dir);
}
