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

//! Your own computer as this phone's node (`core::home_node`): adding it from its code,
//! removing it, and keeping the node list's first choice in step with the wallet that is open.
//!
//! The computer goes on the network's list through the same path as "Add a node" (a node added
//! by hand, kept even after it fails), and this wallet keeps a record of it in its data folder.
//! While the record is there the phone asks the computer first whenever it answers on the
//! local network, and other nodes otherwise. It never controls the computer.

use xcr_primitives::Address;

use super::Worker;
use super::shared::{mutate, read};
use crate::core::home_node::{self, HomeNodeView};
use crate::core::net::{Network, Nodes};
use crate::core::state::Snapshot;
use crate::core::storage::Paths;

/// What the "Your computer" screen asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeNodeCommand {
    /// Adds the computer named by a code from Credits Desktop (scanned or pasted).
    Add { code: String },
    /// Stops using the computer: off the list and out of this wallet's record.
    Remove,
}

impl HomeNodeCommand {
    pub fn busy_label(&self) -> Option<&'static str> {
        match self {
            Self::Add { .. } => Some("Looking for your computer…"),
            Self::Remove => None,
        }
    }
}

/// Reads the open wallet's computer into the view and the node list's first choice. Called by
/// the poller when the wallet or network changes, and after each command here.
pub(super) fn sync(
    state: &super::Shared,
    paths: &Paths,
    nodes: &Nodes,
    owner: Address,
    network: Network,
) {
    let addrs = home_node::load(&paths.data(), &owner, network);
    nodes.set_home(network, &addrs);
    let reachable = nodes.home_up(network);
    mutate(state, |st| {
        st.home_node = HomeNodeView {
            scope: Some((owner, network)),
            computer: addrs,
            reachable,
        };
    });
}

/// After a lock: no wallet is open, so no computer is anyone's first choice.
pub(super) fn clear(state: &super::Shared, nodes: &Nodes) {
    for n in [Network::Testnet, Network::Mainnet] {
        nodes.set_home(n, &[]);
    }
    mutate(state, |st| st.home_node = HomeNodeView::default());
}

/// Records whether the computer answered, for the screen.
pub(super) fn note_reachable(
    state: &super::Shared,
    owner: Address,
    network: Network,
    up: Option<std::net::SocketAddr>,
) {
    mutate(state, |st| {
        if st.home_node.scope == Some((owner, network)) {
            st.home_node.reachable = up;
        }
    });
}

/// The words after adding: what happened and what happens next.
pub fn added_words(addr: std::net::SocketAddr, answered: bool) -> String {
    if answered {
        format!(
            "Added your computer ({addr}). This phone now asks it first whenever you're on the same network, and other nodes when you're away."
        )
    } else {
        format!(
            "Added your computer ({addr}), but it didn't answer yet. Check that Credits Desktop is open and that both are on the same Wi-Fi; until then this phone uses other nodes."
        )
    }
}

impl Worker {
    /// Reads the open wallet's computer at once after an unlock or a network switch, rather
    /// than waiting for the poller's next round.
    pub(super) fn load_home_node(&self) {
        let st = read(&self.state);
        if st.ready() {
            sync(
                &self.state,
                &self.paths,
                &self.nodes,
                st.address,
                st.network,
            );
        }
    }

    /// Before a decoy session ends: the computer it added leaves the app's node list with it,
    /// so the real wallet finds the list as it left it. A computer that a wallet in the app's
    /// own folder also uses stays.
    pub(super) fn forget_decoy_home_node(&self) {
        if !self.paths.decoy_open() {
            return;
        }
        let owner = read(&self.state).address;
        let kept = real_computers(&self.paths.dir);
        for network in [Network::Testnet, Network::Mainnet] {
            for a in home_node::load(&self.paths.data(), &owner, network) {
                if !kept.contains(&a) {
                    self.nodes.forget(network, a);
                }
            }
        }
    }

    pub(super) fn handle_home_node(&self, cmd: HomeNodeCommand) {
        let (owner, network) = {
            let st: std::sync::Arc<Snapshot> = read(&self.state);
            if !st.ready() {
                return self.fail("Unlock your wallet first.");
            }
            (st.address, st.network)
        };
        let dir = self.paths.data();
        match cmd {
            HomeNodeCommand::Add { code } => {
                let code = match home_node::parse(&code) {
                    Ok(c) => c,
                    Err(e) => return self.fail(e.words()),
                };
                if code.network != network {
                    return self.fail(format!(
                        "That code is for the {} and this phone is on the {}. On your computer, switch Node to the same network, or switch this phone in Settings, then try again.",
                        network_words(code.network),
                        network_words(network),
                    ));
                }
                // A computer added before (another address, say after a new router) is replaced
                // rather than kept beside the new one.
                for old in home_node::load(&dir, &owner, network) {
                    if !code.addrs.contains(&old) {
                        self.nodes.forget(network, old);
                    }
                }
                if let Err(e) = home_node::save(&dir, &owner, network, &code.addrs) {
                    return self.fail(format!("Couldn't save your computer on this phone: {e}"));
                }
                // The same path as "Add a node": a node added by hand stays on the list.
                for a in &code.addrs {
                    self.nodes.book(network).lock().unwrap().add_by_hand(*a);
                }
                sync(&self.state, &self.paths, &self.nodes, owner, network);
                let answered = self.nodes.check_home(network);
                note_reachable(&self.state, owner, network, answered);
                self.ok(added_words(
                    answered.unwrap_or(code.addrs[0]),
                    answered.is_some(),
                ));
            }
            HomeNodeCommand::Remove => {
                let addrs = home_node::load(&dir, &owner, network);
                if addrs.is_empty() {
                    return;
                }
                for a in &addrs {
                    self.nodes.forget(network, *a);
                }
                home_node::forget(&dir, &owner, network);
                sync(&self.state, &self.paths, &self.nodes, owner, network);
                self.ok(
                    "Removed your computer. This phone uses other nodes now; add it again any time with its code.",
                );
            }
        }
    }
}

/// Every computer a wallet in the app's own folder keeps, on any network.
fn real_computers(dir: &std::path::Path) -> Vec<std::net::SocketAddr> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("home-node-") && n.ends_with(".txt"))
        })
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .flat_map(|t| {
            t.lines()
                .filter_map(|l| l.trim().parse().ok())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn network_words(n: Network) -> &'static str {
    match n {
        Network::Testnet => "practice network",
        Network::Mainnet => "Mainnet",
    }
}

/// Away from home, checking for the computer costs a short wait on the local network, so it
/// runs about once a minute; while it answers, the node list's own failures say when it stops.
const CHECK_HOME_EVERY_TICKS: u64 = 15;

/// The poller's side: which wallet's computer is in use, and whether it answers.
#[derive(Default)]
pub(super) struct Watch {
    scope: Option<(Address, Network)>,
}

impl Watch {
    /// Each poller tick. On lock the computer is forgotten; for each wallet and network its own
    /// record is read; and a computer that isn't answering is asked again now and then.
    pub(super) fn tick(
        &mut self,
        state: &super::Shared,
        paths: &Paths,
        nodes: &Nodes,
        st: &Snapshot,
        tick: u64,
    ) {
        if !st.ready() {
            if self.scope.take().is_some() {
                clear(state, nodes);
            }
            return;
        }
        let (owner, network) = (st.address, st.network);
        if self.scope != Some((owner, network)) {
            self.scope = Some((owner, network));
            sync(state, paths, nodes, owner, network);
        }
        if nodes.home(network).is_empty() {
            return;
        }
        if nodes.home_up(network).is_none() && tick.is_multiple_of(CHECK_HOME_EVERY_TICKS) {
            nodes.check_home(network);
        }
        let up = nodes.home_up(network);
        if read(state).home_node.reachable != up {
            note_reachable(state, owner, network, up);
        }
    }
}
