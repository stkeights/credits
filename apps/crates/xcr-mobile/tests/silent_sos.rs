// SPDX-License-Identifier: Apache-2.0

//! Silent SOS through the wallet controller, offline: the settings open only with the passcode
//! and the duress PIN, in the real wallet; they reach the same decoy the duress PIN opens; and
//! the decoy answers every attempt exactly as a wallet without a decoy does, writes nothing,
//! and shows nothing of SOS.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::controller::safety::sos::SosCommand;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};

const PASSCODE: &str = "correct horse";
const PIN: &str = "135790";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-sos-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn wait(ctrl: &Controller, what: &str, done: impl Fn(&Snapshot) -> bool) -> Arc<Snapshot> {
    let start = Instant::now();
    loop {
        let s = ctrl.snapshot();
        if done(&s) && s.busy.is_none() {
            return s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "timed out waiting for {what}: {:?} {:?} {:?}",
            s.toast,
            s.busy,
            s.activity
                .iter()
                .take(4)
                .map(|a| a.text.clone())
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn start(dir: &Path, store: &Arc<MemoryStore>) -> Controller {
    let store: Arc<dyn SecureStore> = store.clone();
    let ctrl = Controller::start(dir.to_path_buf(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::SetNetwork(Network::Mainnet));
    ctrl
}

fn sos(c: SosCommand) -> Command {
    Command::Safety(SafetyCommand::Sos(c))
}

fn open(passcode: &str, pin: &str) -> Command {
    sos(SosCommand::Open {
        passcode: passcode.into(),
        pin: pin.into(),
    })
}

fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().is_file())
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

fn toast(s: &Snapshot) -> String {
    s.toast.as_ref().map(|t| t.0.clone()).unwrap_or_default()
}

#[test]
fn sos_settings_open_only_in_the_real_wallet_and_the_decoy_shows_nothing() {
    let dir = temp_dir("flow");
    let store = Arc::new(MemoryStore::new(None));
    let ctrl = start(&dir, &store);
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    wait(&ctrl, "wallet", |s| s.ready());
    // Every wallet has its kit file, of one size, from the first time it opens.
    let kit = dir.join("wallet.sos");
    wait(&ctrl, "kit", |_| kit.exists());
    let kit_len = std::fs::read(&kit).unwrap().len();
    assert_eq!(kit_len, xcr_sdk::SOS_KIT_FILE_LEN);

    // Without a duress PIN: core's one refusal.
    ctrl.send(open(PASSCODE, PIN));
    let s = wait(&ctrl, "refused", |s| !toast(s).is_empty());
    let refusal = toast(&s);
    assert_eq!(refusal, xcr_cli::silent_sos::SOS_SETUP_REFUSED);
    assert!(!s.sos.open);

    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    let s = wait(&ctrl, "duress on", |s| s.safety.duress_on);
    let (decoy_short, _) = s.safety.new_decoy.clone().unwrap();

    // A wrong PIN: the same refusal.
    ctrl.send(open(PASSCODE, "000000"));
    let s = wait(&ctrl, "wrong pin", |s| !s.sos.open && toast(s) == refusal);
    assert!(!s.sos.open);

    // The right ones open the settings, for the decoy the duress PIN opens.
    ctrl.send(open(PASSCODE, PIN));
    let s = wait(&ctrl, "open", |s| s.sos.open);
    assert_eq!(s.sos.decoy.unwrap().short_hex(), decoy_short);
    assert!(s.sos.guardians.is_empty());

    // Locking forgets them.
    ctrl.send(Command::Lock);
    let s = wait(&ctrl, "lock", |s| s.locked);
    assert!(!s.sos.open && s.sos.decoy.is_none());
    let before = files(&dir);

    // The decoy: nothing of SOS shows, every attempt gets the refusal a wallet without a
    // decoy gets, and nothing in the app's folder changes.
    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let s = wait(&ctrl, "decoy", |s| s.ready());
    assert_eq!(s.short_address, decoy_short);
    assert!(!s.sos.open && s.sos.guardians.is_empty() && s.sos.wards.is_empty());
    for (pass, pin) in [(PIN, PIN), (PIN, PASSCODE), (PASSCODE, PIN)] {
        let last = ctrl.snapshot().toast.as_ref().map(|t| t.2);
        ctrl.send(open(pass, pin));
        // A new toast, not the one before.
        let s = wait(&ctrl, "decoy refusal", |s| {
            s.toast.as_ref().is_some_and(|t| Some(t.2) != last)
        });
        assert_eq!(toast(&s), refusal, "{pass} {pin}");
        assert!(!s.sos.open);
    }
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    assert_eq!(files(&dir), before, "the decoy changed the app's folder");
    let _ = std::fs::remove_dir_all(&dir);
}
