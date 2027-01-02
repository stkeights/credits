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

//! Your computer as this phone's node (`core::home_node`): a code from Credits Desktop adds it
//! through the same list as "Add a node", Remove takes it off again, a code for another network
//! or off the local network is refused, and the duress PIN's decoy never sees the real wallet's
//! computer (nor the real wallet the decoy's).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xcr_mobile::core::controller::home_node::HomeNodeCommand;
use xcr_mobile::core::controller::safety::SafetyCommand;
use xcr_mobile::core::home_node::record_path;
use xcr_mobile::core::{Command, Controller, MemoryStore, Network, SecureStore, Snapshot};

const PASSCODE: &str = "correct horse";
const PIN: &str = "13579024";
/// Private addresses nothing answers on, so the tests never wait on a real node.
const HOME: &str = "10.255.255.1:9501";
const DECOY_HOME: &str = "10.255.255.2:9501";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xcr-home-node-{tag}-{}", std::process::id()));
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
            "timed out waiting for {what}: {:?}",
            s.toast
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn toast_has(s: &Snapshot, words: &str) -> bool {
    s.toast.as_ref().is_some_and(|(t, ..)| t.contains(words))
}

fn add(ctrl: &Controller, code: &str) {
    ctrl.send(Command::HomeNode(HomeNodeCommand::Add {
        code: code.into(),
    }));
}

fn computer(s: &Snapshot) -> Vec<String> {
    s.home_node
        .computer_for(s.address, s.network)
        .iter()
        .map(ToString::to_string)
        .collect()
}

fn on_list(dir: &Path, addr: &str) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("peers-testnet.txt")).unwrap_or_default();
    text.lines()
        .find(|l| l.split_whitespace().next() == Some(addr))
        .map(str::to_owned)
}

fn start(tag: &str) -> (PathBuf, Controller) {
    let dir = temp_dir(tag);
    let store: Arc<dyn SecureStore> = Arc::new(MemoryStore::new(None));
    let ctrl = Controller::start(dir.clone(), Arc::new(|| {}), Some(store));
    ctrl.send(Command::CreateWallet {
        passcode: PASSCODE.into(),
        recovery_words: None,
    });
    wait(&ctrl, "wallet", |s| s.ready());
    (dir, ctrl)
}

#[test]
fn a_code_adds_your_computer_as_a_node_and_remove_takes_it_off() {
    let (dir, ctrl) = start("add");
    let me = ctrl.snapshot().address;

    // Another network's code, and one off the local network, are refused with a reason.
    add(&ctrl, "xcrhome1_mainnet_192.168.1.20:9500");
    wait(&ctrl, "network refused", |s| {
        toast_has(s, "That code is for the Mainnet")
    });
    add(&ctrl, "xcrhome1_testnet_203.0.113.9:9501");
    wait(&ctrl, "internet refused", |s| {
        toast_has(s, "outside your local network")
    });
    assert!(computer(&ctrl.snapshot()).is_empty());
    assert!(!record_path(&dir, &me, Network::Testnet).exists());

    // A good code: on the list as a node added by hand, and in this wallet's record.
    add(&ctrl, &format!("xcrhome1_testnet_{HOME}"));
    let s = wait(&ctrl, "added", |s| !computer(s).is_empty());
    assert_eq!(computer(&s), vec![HOME.to_owned()]);
    assert!(toast_has(&s, "Added your computer"), "{:?}", s.toast);
    // Nothing answers there: the phone says so and uses other nodes meanwhile.
    assert!(toast_has(&s, "didn't answer yet"), "{:?}", s.toast);
    assert!(s.home_node.reachable.is_none());
    assert_eq!(
        on_list(&dir, HOME).as_deref(),
        Some(&*format!("{HOME} hand"))
    );
    assert!(record_path(&dir, &me, Network::Testnet).exists());

    // Remove: off the list and out of the record.
    ctrl.send(Command::HomeNode(HomeNodeCommand::Remove));
    let s = wait(&ctrl, "removed", |s| computer(s).is_empty());
    assert!(toast_has(&s, "Removed your computer"), "{:?}", s.toast);
    assert_eq!(on_list(&dir, HOME), None);
    assert!(!record_path(&dir, &me, Network::Testnet).exists());

    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_decoy_never_sees_the_real_wallets_computer() {
    let (dir, ctrl) = start("decoy");
    ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
        passcode: PASSCODE.into(),
        pin: PIN.into(),
        decoy_words: String::new(),
    }));
    let real = wait(&ctrl, "duress on", |s| s.safety.duress_on);
    add(&ctrl, &format!("xcrhome1_testnet_{HOME}"));
    wait(&ctrl, "added", |s| !computer(s).is_empty());

    ctrl.send(Command::Lock);
    let locked = wait(&ctrl, "lock", |s| s.locked);
    assert!(computer(&locked).is_empty());
    ctrl.send(Command::Unlock {
        passcode: PIN.into(),
    });
    let decoy = wait(&ctrl, "decoy", |s| {
        s.ready() && s.address != real.address && s.home_node.scope == Some((s.address, s.network))
    });
    assert!(
        computer(&decoy).is_empty(),
        "the decoy shows the real computer"
    );

    // The decoy adds its own; it is kept in the decoy's folder, not the app's.
    add(&ctrl, &format!("xcrhome1_testnet_{DECOY_HOME}"));
    let d = wait(&ctrl, "decoy added", |s| !computer(s).is_empty());
    assert_eq!(computer(&d), vec![DECOY_HOME.to_owned()]);
    assert!(!record_path(&dir, &d.address, Network::Testnet).exists());

    assert!(on_list(&dir, DECOY_HOME).is_some());
    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    // The decoy's computer left the app's node list with it; the real wallet's stays.
    assert_eq!(on_list(&dir, DECOY_HOME), None);
    assert!(on_list(&dir, HOME).is_some());
    ctrl.send(Command::Unlock {
        passcode: PASSCODE.into(),
    });
    let back = wait(&ctrl, "real again", |s| {
        s.ready() && s.address == real.address && s.home_node.scope == Some((s.address, s.network))
    });
    assert_eq!(computer(&back), vec![HOME.to_owned()]);

    ctrl.send(Command::Lock);
    wait(&ctrl, "lock", |s| s.locked);
    let _ = std::fs::remove_dir_all(&dir);
}
