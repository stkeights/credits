// SPDX-License-Identifier: Apache-2.0

//! Silent SOS and the decoy: what someone holding the computer in a decoy session can and
//! can't learn. Each test here opens wallets through the command thread's own entry point,
//! so it holds the lock on the process-wide state (the decoy session, core's network and armed
//! wallet) while it runs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use xcr_cli::silent_sos::SOS_SETUP_REFUSED;
use xcr_consensus::NetworkProfile;
use xcr_sdk::{UnlockedSeed, ZeroizingSeed, encode_mnemonic_24};
use xcr_types::Amount;

use super::super::dispatch::{CommandCtx, handle_command};
use super::super::shield::ShieldCommand;
use super::super::worker::Worker;
use super::super::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, guards_test_lock, read_state,
};
use super::{NETWORKS, SosCommand};
use crate::safety_tab::SafetyCommand;

const PASSWORD: &str = "correct horse battery";
const PIN: &str = "258046";

/// One app folder and the command thread's shared state.
struct App {
    dir: PathBuf,
    state: SharedUiState,
    unlocked: Arc<Mutex<Option<UnlockedSeed>>>,
    bot: Arc<Mutex<Option<ZeroizingSeed>>>,
    t_port: Arc<Mutex<Option<u16>>>,
    m_port: Arc<Mutex<Option<u16>>>,
}

impl App {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("xcr-desk-sos-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            state: Arc::new(Mutex::new(Arc::new(UiSnapshot::default()))),
            unlocked: Arc::new(Mutex::new(None)),
            bot: Arc::new(Mutex::new(None)),
            t_port: Arc::new(Mutex::new(None)),
            m_port: Arc::new(Mutex::new(None)),
        }
    }

    fn run(&self, cmd: UserCommand) {
        handle_command(
            cmd,
            &self.dir,
            &self.state,
            &self.unlocked,
            &self.bot,
            &self.t_port,
            &self.m_port,
        );
    }

    /// The last toast, cleared.
    fn toast(&self) -> String {
        let said = read_state(&self.state)
            .toast
            .clone()
            .map(|(s, ..)| s)
            .unwrap_or_default();
        super::super::mutate_state(&self.state, |st| st.toast = None);
        said
    }

    fn snap(&self) -> Arc<UiSnapshot> {
        read_state(&self.state)
    }

    fn wallet(&self) -> PathBuf {
        self.dir.join("wallet.dat")
    }

    /// Runs `f` with a command context as the command thread would make one now.
    fn ctx<T>(&self, f: impl FnOnce(&CommandCtx<'_>) -> T) -> T {
        let wallet = self.wallet();
        let cache = self.dir.join("public_identity.hex");
        let ctx = CommandCtx {
            real_app_dir: &self.dir,
            state: &self.state,
            unlocked_seed: &self.unlocked,
            bot_proxy_seed: &self.bot,
            t_port: &self.t_port,
            m_port: &self.m_port,
            wallet_file: &wallet,
            pubkey_cache_file: &cache,
        };
        f(&ctx)
    }

    /// Runs `f` with a worker as the command thread would make one now.
    fn worker<T>(&self, f: impl FnOnce(&Worker<'_>) -> T) -> T {
        let wallet = self.wallet();
        let cache = self.dir.join("public_identity.hex");
        let ctx = CommandCtx {
            real_app_dir: &self.dir,
            state: &self.state,
            unlocked_seed: &self.unlocked,
            bot_proxy_seed: &self.bot,
            t_port: &self.t_port,
            m_port: &self.m_port,
            wallet_file: &wallet,
            pubkey_cache_file: &cache,
        };
        f(&Worker::new(&ctx))
    }

    /// A new wallet with a duress PIN whose decoy is `decoy`, left locked.
    fn with_duress_pin(name: &str, decoy: &[u8; 32]) -> Self {
        let app = Self::new(name);
        app.run(UserCommand::CreateOrSetupWallet {
            password: Some(PASSWORD.into()),
            recovery_words: None,
        });
        app.run(UserCommand::Safety(SafetyCommand::SetDuressPin {
            password: PASSWORD.into(),
            pin: PIN.into(),
            decoy_words: encode_mnemonic_24(decoy),
        }));
        assert_eq!(app.toast(), "Duress PIN is on.");
        app.run(UserCommand::LockWallet);
        app
    }
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Every file under `dir` and its bytes.
fn contents(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut all = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else {
                all.insert(p.clone(), std::fs::read(&p).unwrap_or_default());
            }
        }
    }
    all
}

/// True while the duress PIN's decoy is open in `app` (its data goes to a throwaway folder).
fn in_decoy(app: &App) -> bool {
    crate::safety_tab::data_dir(&app.dir) != app.dir
}

fn covers(wallet: &Path) -> Vec<(PathBuf, u64)> {
    NETWORKS
        .iter()
        .map(|n| {
            let p = xcr_cli::sidecar_path_for_network(wallet, *n, "sos");
            let len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            (p, len)
        })
        .collect()
}

#[test]
fn a_decoy_session_looks_like_a_wallet_without_sos_and_leaves_the_app_folder_alone() {
    let _guards = guards_test_lock();
    let decoy = xcr_sdk::new_master_seed();
    let app = App::with_duress_pin("decoy", &decoy);

    // The real wallet: the password and the duress PIN open the setup for the decoy; any other
    // pair gets core's one refusal.
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(!in_decoy(&app));
    let expected = xcr_cli::cli_keys_seed(&decoy);
    assert_eq!(
        app.worker(|w| w.decoy_seed(PASSWORD, PIN)),
        Ok(expected),
        "the real wallet opens its decoy's setup"
    );
    app.run(UserCommand::Sos(SosCommand::Open {
        password: PASSWORD.into(),
        pin: "999999".into(),
    }));
    let real_refusal = app.toast();
    assert_eq!(real_refusal, SOS_SETUP_REFUSED);
    app.run(UserCommand::LockWallet);
    assert_eq!(
        *super::ARMED.lock().unwrap(),
        None,
        "locking tells core no wallet is open"
    );

    // The decoy, opened by the duress PIN.
    let before = contents(&app.dir);
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(in_decoy(&app));
    let scratch = crate::safety_tab::data_dir(&app.dir);
    assert_ne!(scratch, app.dir);
    let me = app.snap().pocket_address;
    assert_eq!(
        super::ARMED.lock().unwrap().as_ref().map(|(a, _)| *a),
        Some(me),
        "core watches the decoy exactly as it watches a real wallet"
    );

    // Every pair, the real password and the real duress PIN included, gets the same answer as
    // a wrong pair in the real wallet.
    for (password, pin) in [(PASSWORD, PIN), (PIN, PIN), (PIN, "999999"), ("", "")] {
        app.run(UserCommand::Sos(SosCommand::Open {
            password: password.into(),
            pin: pin.into(),
        }));
        assert_eq!(app.toast(), real_refusal, "pair ({password:?}, {pin:?})");
        assert!(!app.snap().sos.open);
    }

    // A duress PIN set inside the decoy opens a working setup for the wallet it would open, as
    // a new duress PIN does in a real wallet.
    let session_decoy = xcr_sdk::new_master_seed();
    app.run(UserCommand::Safety(SafetyCommand::SetDuressPin {
        password: PIN.into(),
        pin: "731905".into(),
        decoy_words: encode_mnemonic_24(&session_decoy),
    }));
    assert_eq!(app.toast(), "Duress PIN is on.");
    assert_eq!(
        app.worker(|w| w.session_decoy_seed(PIN, "731905")),
        Ok(xcr_cli::cli_keys_seed(&session_decoy))
    );
    for (password, pin) in [(PASSWORD, "731905"), (PIN, PIN), (PASSWORD, PIN)] {
        assert_eq!(
            app.worker(|w| w.session_decoy_seed(password, pin)),
            Err(SOS_SETUP_REFUSED.to_owned()),
            "pair ({password:?}, {pin:?})"
        );
    }
    // Its kit is in the session's throwaway folder, never beside the wallet file.
    assert!(app.worker(|w| w.settings_kit()).starts_with(&scratch));

    // What a decoy session saves goes to its throwaway folder: the shield book, the guardian's
    // delay.
    app.run(UserCommand::Shield(ShieldCommand::Set {
        on: true,
        threshold: Amount::from_credits(50).unwrap(),
        window_secs: xcr_sdk::co_pilot::DEFAULT_SHIELD_WINDOW_SECS,
    }));
    assert_eq!(app.toast(), "Your scam shield is on.");
    app.run(UserCommand::Sos(SosCommand::SetDelay(1_800)));
    assert_eq!(app.snap().sos.delay_secs, 1_800);
    let mode = app.snap().active_mode;
    assert!(
        super::super::shield::shield_book_path(&scratch, &me, mode).exists(),
        "the decoy's shield book is in its throwaway folder"
    );

    // Locking ends the session: the app's folder is as it was before it opened.
    app.run(UserCommand::LockWallet);
    assert!(!in_decoy(&app));
    assert!(!scratch.exists());
    assert!(crate::safety_tab::session_decoy(&app.dir, "731905").is_none());
    let after = contents(&app.dir);
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>(),
        "a decoy session adds no file to the app's folder"
    );
    assert!(
        before == after,
        "a decoy session changes no file in the app's folder"
    );
}

#[test]
fn kit_covers_are_written_alike_whether_a_wallet_first_opens_real_or_decoy() {
    let _guards = guards_test_lock();
    let decoy = xcr_sdk::new_master_seed();
    let real_first = App::with_duress_pin("real-first", &decoy);
    let decoy_first = App::with_duress_pin("decoy-first", &decoy);
    // Made before Silent SOS: no covers yet.
    for app in [&real_first, &decoy_first] {
        for (p, _) in covers(&app.wallet()) {
            let _ = std::fs::remove_file(p);
        }
        assert!(covers(&app.wallet()).iter().all(|(_, len)| *len == 0));
    }

    real_first.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    real_first.run(UserCommand::LockWallet);
    decoy_first.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(in_decoy(&decoy_first));
    decoy_first.run(UserCommand::LockWallet);

    let a = covers(&real_first.wallet());
    let b = covers(&decoy_first.wallet());
    assert_eq!(a.len(), NETWORKS.len());
    for ((pa, la), (pb, lb)) in a.iter().zip(&b) {
        assert!(*la > 0, "a cover for every network");
        assert_eq!(la, lb);
        assert_eq!(pa.file_name(), pb.file_name());
    }
    let names = |dir: &Path| -> Vec<_> {
        contents(dir)
            .into_keys()
            .filter_map(|p| p.file_name().map(|n| n.to_owned()))
            .filter(|n| n.to_string_lossy().contains("sos"))
            .collect()
    };
    assert_eq!(names(&real_first.dir), names(&decoy_first.dir));

    // A later opening changes no cover, whichever wallet and network.
    let kept: Vec<Vec<u8>> = a.iter().map(|(p, _)| std::fs::read(p).unwrap()).collect();
    real_first.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    real_first.run(UserCommand::LockWallet);
    real_first.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    real_first.run(UserCommand::LockWallet);
    let now: Vec<Vec<u8>> = a.iter().map(|(p, _)| std::fs::read(p).unwrap()).collect();
    assert!(kept == now);
}

#[test]
fn core_is_told_the_network_whenever_the_app_chooses_one() {
    let _guards = guards_test_lock();
    let app = App::with_duress_pin("network", &xcr_sdk::new_master_seed());
    let net = |app: &App| app.snap().active_mode.network();

    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert_eq!(xcr_cli::cli_network(), net(&app));
    for mode in [
        ActiveNetworkMode::MainnetLiveOrStandby,
        ActiveNetworkMode::PracticeTestnet,
    ] {
        super::super::session::switch_network(&app.dir, &app.state, &app.unlocked, &app.bot, mode);
        assert_eq!(app.snap().active_mode, mode);
        assert_eq!(xcr_cli::cli_network(), mode.network());
    }
    app.run(UserCommand::LockWallet);

    // The decoy switches network; when it locks, the real wallet's view is back on its own
    // network, and core with it.
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(in_decoy(&app));
    super::super::session::switch_network(
        &app.dir,
        &app.state,
        &app.unlocked,
        &app.bot,
        ActiveNetworkMode::MainnetLiveOrStandby,
    );
    assert_eq!(xcr_cli::cli_network(), NetworkProfile::Mainnet);
    app.run(UserCommand::LockWallet);
    assert!(!in_decoy(&app));
    assert_eq!(xcr_cli::cli_network(), net(&app));
    assert_eq!(net(&app), NetworkProfile::TestnetBeta);
}

#[test]
fn a_command_context_follows_the_session_its_own_command_opens_and_closes() {
    let _guards = guards_test_lock();
    let app = App::with_duress_pin("one-ctx", &xcr_sdk::new_master_seed());
    // One context for the unlock and for what runs after it, as the command thread has.
    app.ctx(|ctx| {
        assert_eq!(ctx.data_dir(), app.dir);
        super::super::keystore_ops::handle_unlock_wallet(
            UserCommand::UnlockWallet {
                password: PIN.into(),
            },
            ctx,
        );
        let scratch = ctx.data_dir();
        assert_ne!(
            scratch, app.dir,
            "the decoy's data goes to its own folder at once"
        );
        assert_eq!(Worker::new(ctx).data(), scratch);
        // What the same command does next goes there, not to the app's folder.
        Worker::new(ctx).sync_guards();
        let me = app.snap().pocket_address;
        let mode = app.snap().active_mode;
        assert!(
            !super::super::shield::shield_book_path(&app.dir, &me, mode).exists()
                && !std::fs::read_dir(&app.dir)
                    .unwrap()
                    .flatten()
                    .any(|e| e.file_name().to_string_lossy().contains(&me.short_hex())),
            "nothing of the decoy's in the app's folder"
        );
        super::super::keystore_ops::handle_lock_wallet(ctx);
        assert_eq!(ctx.data_dir(), app.dir);
        assert!(!scratch.exists());
    });
}

#[test]
fn the_poller_never_pairs_a_seed_with_another_wallets_folder() {
    let _guards = guards_test_lock();
    let app = App::with_duress_pin("poller", &xcr_sdk::new_master_seed());
    let seed = |dir: &Path| super::super::poller::session_seed(&app.dir, dir, &app.unlocked);
    // A tick that began in the decoy's session.
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    let scratch = crate::safety_tab::data_dir(&app.dir);
    assert!(seed(&scratch).is_some());
    assert!(seed(&app.dir).is_none());
    // The decoy locks and the real wallet opens while that tick runs: it gets no seed.
    app.run(UserCommand::LockWallet);
    assert!(seed(&scratch).is_none());
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(seed(&scratch).is_none());
    assert!(seed(&app.dir).is_some());
    // And the other way round.
    app.run(UserCommand::LockWallet);
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(
        seed(&app.dir).is_none(),
        "the decoy's seed with the app's folder"
    );
    app.run(UserCommand::LockWallet);
}

#[test]
fn a_decoy_takes_only_its_own_password_for_the_duress_pin_as_a_real_wallet_does() {
    let _guards = guards_test_lock();
    let app = App::with_duress_pin("own-password", &xcr_sdk::new_master_seed());
    let set = |password: &str, pin: &str| {
        app.run(UserCommand::Safety(SafetyCommand::SetDuressPin {
            password: password.into(),
            pin: pin.into(),
            decoy_words: String::new(),
        }));
        app.toast()
    };
    let remove = |password: &str| {
        app.run(UserCommand::Safety(SafetyCommand::RemoveDuressPin {
            password: password.into(),
        }));
        app.toast()
    };

    // The real wallet refuses the other wallet's password (its duress PIN), and takes its own.
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    let refused = set(PIN, "731905");
    assert_eq!(refused, xcr_sdk::DuressError::NotTheWallet.to_string());
    assert_eq!(remove(PIN), refused);
    app.run(UserCommand::LockWallet);

    // The decoy refuses the other wallet's password (the real one) with the same words, and
    // takes its own: the duress PIN that opened it.
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(in_decoy(&app));
    assert_eq!(set(PASSWORD, "731905"), refused);
    assert_eq!(remove(PASSWORD), refused);
    assert_eq!(set("not a password", "731905"), refused);
    assert_eq!(set(PIN, "731905"), "Duress PIN is on.");
    assert!(crate::safety_tab::session_decoy(&app.dir, "731905").is_some());
    assert_eq!(remove(PASSWORD), refused);
    assert!(crate::safety_tab::session_decoy(&app.dir, "731905").is_some());
    assert_eq!(remove(PIN), "Duress PIN is off.");
    assert!(crate::safety_tab::session_decoy(&app.dir, "731905").is_none());
    app.run(UserCommand::LockWallet);
}

#[test]
fn after_a_decoy_the_real_wallet_is_back_on_its_own_network_and_settings() {
    let _guards = guards_test_lock();
    let app = App::with_duress_pin("real-view", &xcr_sdk::new_master_seed());
    let practice = ActiveNetworkMode::PracticeTestnet;
    for settings_saved in [false, true] {
        if settings_saved {
            // The real wallet saves its settings once.
            app.run(UserCommand::UnlockWallet {
                password: PASSWORD.into(),
            });
            app.run(UserCommand::SetDarkMode(false));
            app.run(UserCommand::LockWallet);
        }
        assert_eq!(app.dir.join("settings.txt").exists(), settings_saved);
        assert_eq!(app.snap().active_mode, practice);

        // The decoy moves to mainnet and changes a setting.
        app.run(UserCommand::UnlockWallet {
            password: PIN.into(),
        });
        assert!(in_decoy(&app));
        super::super::session::switch_network(
            &app.dir,
            &app.state,
            &app.unlocked,
            &app.bot,
            ActiveNetworkMode::MainnetLiveOrStandby,
        );
        app.run(UserCommand::SetDarkMode(true));
        assert!(app.snap().dark_mode);
        assert_eq!(xcr_cli::cli_network(), NetworkProfile::Mainnet);

        app.run(UserCommand::LockWallet);
        let snap = app.snap();
        assert_eq!(
            snap.active_mode, practice,
            "settings saved: {settings_saved}"
        );
        assert!(!snap.dark_mode, "settings saved: {settings_saved}");
        assert_eq!(xcr_cli::cli_network(), practice.network());
    }
}

#[test]
fn a_second_duress_pin_does_in_the_decoy_what_it_does_in_the_real_wallet() {
    let _guards = guards_test_lock();
    let app = App::with_duress_pin("second-pin", &xcr_sdk::new_master_seed());
    let set = |password: &str, pin: &str| {
        app.run(UserCommand::Safety(SafetyCommand::SetDuressPin {
            password: password.into(),
            pin: pin.into(),
            decoy_words: String::new(),
        }));
        app.toast()
    };

    // The real wallet: a second PIN replaces the first, and the card shows the PIN as on.
    app.run(UserCommand::UnlockWallet {
        password: PASSWORD.into(),
    });
    assert!(app.snap().safety.duress_on, "the card offers only Turn off");
    let real_answer = set(PASSWORD, "864209");
    assert_eq!(real_answer, "Duress PIN is on.");
    assert!(app.snap().safety.duress_on);
    app.run(UserCommand::LockWallet);
    app.run(UserCommand::UnlockWallet {
        password: PIN.into(),
    });
    assert!(
        app.toast().starts_with("Incorrect password"),
        "the first PIN no longer opens"
    );
    app.run(UserCommand::UnlockWallet {
        password: "864209".into(),
    });
    assert!(in_decoy(&app), "the second one does");

    // The decoy: the same steps give the same answers, and the second PIN replaces the first.
    assert!(!app.snap().safety.duress_on);
    assert_eq!(set("864209", "731905"), real_answer);
    assert!(app.snap().safety.duress_on, "the card offers only Turn off");
    assert_eq!(set("864209", "550217"), real_answer);
    assert!(app.snap().safety.duress_on);
    assert!(crate::safety_tab::session_decoy(&app.dir, "550217").is_some());
    assert!(crate::safety_tab::session_decoy(&app.dir, "731905").is_none());
    app.run(UserCommand::LockWallet);
}
