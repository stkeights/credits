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

//! On-device persistence: settings and the Safety Vault ledger.
//!
//! The wallet file itself uses the same two-slot keystore format as `xcr-desktop`. The Safety
//! Vault ledger is sealed for the wallet's seed on the network in use (`xcr_sdk::seal_vault_ledger`,
//! shared with Credits Desktop): without the seed it is random bytes of a fixed size, so it shows
//! neither the vault's balance nor whose it is, and it can only be read once the wallet is open.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use xcr_primitives::VaultState;
use xcr_sdk::VaultLedgerRead;
use xcr_wallet::duress_pin::DecoyScratch;

use super::net::Network;
use super::state::Appearance;

pub struct Paths {
    /// The app's data folder. Wallet data goes through [`Paths::data`] instead.
    pub dir: PathBuf,
    /// While the duress PIN's decoy is open: the throwaway folder its data goes to, so the
    /// app's folder never shows a second wallet (`xcr_wallet::duress_pin`).
    decoy: Mutex<Option<DecoyScratch>>,
}

impl Paths {
    pub fn new(dir: PathBuf) -> Self {
        let _ = xcr_secrets::ensure_owner_only_dir(&dir);
        Self {
            dir,
            decoy: Mutex::new(None),
        }
    }

    pub fn wallet(&self) -> PathBuf {
        self.dir.join("wallet.dat")
    }

    /// Where wallet data (history, settings, vault, notebook...) is read and written: the data
    /// folder, or the decoy session's throwaway folder.
    pub fn data(&self) -> PathBuf {
        match self.decoy.lock().unwrap().as_ref() {
            Some(s) => s.path().to_path_buf(),
            None => self.dir.clone(),
        }
    }

    /// Starts a decoy session.
    pub fn begin_decoy(&self) {
        *self.decoy.lock().unwrap() = DecoyScratch::create().ok();
    }

    /// Ends a decoy session, deleting its folder. `true` if one was open.
    pub fn end_decoy(&self) -> bool {
        self.decoy.lock().unwrap().take().is_some()
    }

    pub fn decoy_open(&self) -> bool {
        self.decoy.lock().unwrap().is_some()
    }

    fn settings(&self) -> PathBuf {
        self.data().join("settings.txt")
    }

    /// The clear-text practice-network ledger of the earliest builds, read once to move it.
    fn vault(&self) -> PathBuf {
        self.data().join(xcr_sdk::VAULT_LEDGER_FILE)
    }

    fn vault_for_network(&self, network: Network) -> PathBuf {
        self.data().join(format!("vault-{}.dat", network.code()))
    }

    fn handle_for_network(&self, network: Network) -> PathBuf {
        self.data().join(format!("handle-{}.txt", network.code()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub appearance: Appearance,
    pub hide_figures: bool,
    pub network: Network,
    pub handle: String,
    pub backup_confirmed: bool,
    /// The wallet file is encrypted with this device.s key as well as the passcode.
    pub device_bound: bool,
    pub biometric_unlock: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            appearance: Appearance::System,
            hide_figures: false,
            network: Network::default_for_now(),
            handle: String::new(),
            backup_confirmed: false,
            device_bound: false,
            biometric_unlock: false,
        }
    }
}

impl Settings {
    pub fn load(paths: &Paths) -> Self {
        let mut s = Self::default();
        let Ok(raw) = fs::read_to_string(paths.settings()) else {
            return s;
        };
        for line in raw.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k {
                "appearance" => s.appearance = Appearance::from_code(v),
                // Settings from before the System option: keep the user's choice.
                "dark_mode" if v == "1" => s.appearance = Appearance::Dark,
                "hide_figures" => s.hide_figures = v == "1",
                "network" => s.network = Network::from_code(v),
                "handle" => s.handle = v.to_owned(),
                "backup_confirmed" => s.backup_confirmed = v == "1",
                "device_bound" => s.device_bound = v == "1",
                "biometric_unlock" => s.biometric_unlock = v == "1",
                _ => {}
            }
        }
        s
    }

    pub fn save(&self, paths: &Paths) {
        let body = format!(
            "appearance={}\nhide_figures={}\nnetwork={}\nhandle={}\nbackup_confirmed={}\n\
             device_bound={}\nbiometric_unlock={}\n",
            self.appearance.code(),
            u8::from(self.hide_figures),
            self.network.code(),
            self.handle,
            u8::from(self.backup_confirmed),
            u8::from(self.device_bound),
            u8::from(self.biometric_unlock),
        );
        let _ = write_atomic(&paths.settings(), body.as_bytes());
    }
}

/// Reads the Safety Vault ledger cached for `network` into `vault`, for the wallet whose seed on
/// that network is `seed`. A clear-text ledger an earlier build wrote is read once and sealed over
/// at once (the practice network's oldest file, `vault_state.txt`, is moved into the network's
/// own file and deleted). A ledger this wallet can't open (another wallet's, or damaged) loads
/// nothing and is left as it is: the vault is unknown until the node says otherwise.
pub fn load_vault_for_network(
    paths: &Paths,
    network: Network,
    seed: &[u8; 32],
    vault: &mut VaultState,
) {
    if let Ok(raw) = fs::read(paths.vault_for_network(network)) {
        if xcr_sdk::open_vault_ledger(seed, &raw, vault) == VaultLedgerRead::LegacyPlainText {
            let _ = save_vault_for_network(paths, network, seed, vault);
        }
    } else if network == Network::Testnet {
        let legacy = paths.vault();
        if let Ok(raw) = fs::read(&legacy)
            && xcr_sdk::open_vault_ledger(seed, &raw, vault) == VaultLedgerRead::LegacyPlainText
            && save_vault_for_network(paths, network, seed, vault).is_ok()
        {
            let _ = fs::remove_file(&legacy);
        }
    }
}

/// Seals `vault` for the wallet whose seed on `network` is `seed` and writes it over the
/// network's ledger: after the person acted on the vault, or a clear-text ledger was read.
pub fn save_vault_for_network(
    paths: &Paths,
    network: Network,
    seed: &[u8; 32],
    vault: &VaultState,
) -> std::io::Result<()> {
    write_atomic(
        &paths.vault_for_network(network),
        &xcr_sdk::seal_vault_ledger(seed, vault),
    )
}

/// [`save_vault_for_network`] for what the node said in the background: a ledger this wallet
/// can't open is left as it is (core: write over it only when the person acts on the vault).
pub fn refresh_vault_for_network(
    paths: &Paths,
    network: Network,
    seed: &[u8; 32],
    vault: &VaultState,
) {
    let path = paths.vault_for_network(network);
    if let Ok(raw) = fs::read(&path) {
        let mut probe = vault.clone();
        if xcr_sdk::open_vault_ledger(seed, &raw, &mut probe) == VaultLedgerRead::NotThisWallet {
            return;
        }
    }
    let _ = save_vault_for_network(paths, network, seed, vault);
}

/// Reads the claimed `@handle` scoped to `network`, falling back to `settings.handle` only when
/// `network == settings.network`.
pub fn load_network_handle(paths: &Paths, network: Network, settings: &Settings) -> String {
    if let Ok(raw) = fs::read_to_string(paths.handle_for_network(network)) {
        return raw.trim().to_owned();
    }
    if network == settings.network {
        settings.handle.clone()
    } else {
        String::new()
    }
}

pub fn save_network_handle(paths: &Paths, network: Network, handle: &str) {
    let _ = write_atomic(&paths.handle_for_network(network), handle.trim().as_bytes());
}

/// Writes through a temp file and renames, so a crash or the OS killing a backgrounded app can't
/// leave a half-written wallet or ledger behind.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xcr-mobile-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn settings_round_trip() {
        let paths = Paths::new(temp_dir("settings"));
        let s = Settings {
            appearance: Appearance::Dark,
            hide_figures: true,
            network: Network::Mainnet,
            handle: "@alice.xcr".into(),
            backup_confirmed: true,
            device_bound: true,
            biometric_unlock: true,
        };
        s.save(&paths);
        assert_eq!(Settings::load(&paths), s);
        let _ = fs::remove_dir_all(&paths.dir);
    }

    fn vault_with(bits: u128) -> VaultState {
        VaultState::new(
            xcr_primitives::Amount::from_bits(bits),
            xcr_sdk::DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
            2,
            xcr_primitives::Hash32::ZERO,
        )
    }

    #[test]
    fn the_vault_ledger_is_sealed_for_its_wallet_and_clear_text_is_sealed_over() {
        let paths = Paths::new(temp_dir("vault"));
        let (mine, other) = ([1u8; 32], [2u8; 32]);
        let practice = paths.vault_for_network(Network::Testnet);
        // An earlier build's clear text, in the practice network's oldest file: read once,
        // sealed into the network's own file, and deleted.
        fs::write(
            paths.vault(),
            xcr_sdk::format_vault_ledger(&vault_with(7_000)),
        )
        .unwrap();
        let mut v = vault_with(0);
        load_vault_for_network(&paths, Network::Testnet, &mine, &mut v);
        assert_eq!(v.balance.bits(), 7_000);
        assert!(
            !paths.vault().exists(),
            "the clear-text ledger stays behind"
        );
        let sealed = fs::read(&practice).unwrap();
        assert_eq!(sealed.len(), xcr_sdk::VAULT_LEDGER_SEALED_LEN);
        assert!(!sealed.starts_with(b"balance_bits"));

        // Another wallet reads nothing from it, and what the node says in the background
        // doesn't write over it.
        let mut theirs = vault_with(0);
        load_vault_for_network(&paths, Network::Testnet, &other, &mut theirs);
        assert!(theirs.balance.is_zero());
        refresh_vault_for_network(&paths, Network::Testnet, &other, &vault_with(1));
        assert_eq!(fs::read(&practice).unwrap(), sealed);

        // A clear-text ledger in a network's own file is sealed over at the first read.
        let main = paths.vault_for_network(Network::Mainnet);
        fs::write(&main, xcr_sdk::format_vault_ledger(&vault_with(9))).unwrap();
        let mut m = vault_with(0);
        load_vault_for_network(&paths, Network::Mainnet, &mine, &mut m);
        assert_eq!(m.balance.bits(), 9);
        assert_eq!(
            fs::read(&main).unwrap().len(),
            xcr_sdk::VAULT_LEDGER_SEALED_LEN
        );
        // The wallet's own ledger follows the node.
        refresh_vault_for_network(&paths, Network::Mainnet, &mine, &vault_with(11));
        let mut again = vault_with(0);
        load_vault_for_network(&paths, Network::Mainnet, &mine, &mut again);
        assert_eq!(again.balance.bits(), 11);
        let _ = fs::remove_dir_all(&paths.dir);
    }
}
