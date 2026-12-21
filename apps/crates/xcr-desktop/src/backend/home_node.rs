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

//! "Use this computer from your phone" (Node): each network's node on a port chosen once and
//! kept, the code a phone reads to use that node, and sending this computer's mining rewards to
//! a phone's wallet. The same code and rules as Credits Mobile's `core::home_node`.
//!
//! What this is not: a remote control. The phone reads the network from this computer's node
//! as from any node, over the local network and unencrypted (core's wallet requests are plain
//! UDP), and checks its answers against another node. Nothing the phone sends can change a
//! setting here; turning earning on or off from the phone would need an authenticated,
//! encrypted channel that core doesn't have.
//!
//! Where things are kept:
//!
//! - The port is app-wide, like the miner's threads: chosen once in the app's own folder. A
//!   change made while the duress PIN's decoy is open is kept in the decoy's throwaway folder,
//!   takes effect at once, and goes when it locks ([`super::app_wide::put_back`] moves the node
//!   back to the real port).
//! - The phone to earn for is the open wallet's own choice, kept per wallet and network in its
//!   data folder, so the decoy has its own and never sees the real wallet's.

use std::fs;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_primitives::{Address, Hash32};

use super::snapshot::{ActiveNetworkMode, mutate_state, read_state, set_toast};

/// What every code from "Use this computer from your phone" starts with.
pub const PREFIX: &str = "xcrhome1_";
/// At most this many addresses in one code.
pub const MAX_ADDRESSES: usize = 4;

/// The port each network's node listens on the first time, if it is free.
const USUAL_PORT: [u16; 2] = [9501, 9500];

fn slot(is_mainnet: bool) -> usize {
    usize::from(is_mainnet)
}

fn network_code(is_mainnet: bool) -> &'static str {
    if is_mainnet { "mainnet" } else { "testnet" }
}

// ---------------------------------------------------------------------------------------------
// The code
// ---------------------------------------------------------------------------------------------

/// The code a phone scans or pastes: the network and where this computer's node listens on the
/// local network (`xcrhome1_<network>_<ip:port>[,<ip:port>…]`).
pub fn encode(is_mainnet: bool, addrs: &[SocketAddr]) -> String {
    let list: Vec<String> = addrs.iter().map(SocketAddr::to_string).collect();
    format!("{PREFIX}{}_{}", network_code(is_mainnet), list.join(","))
}

/// Reads a code back, as Credits Mobile does: `None` for anything that isn't exactly one, or
/// that names an address off the local network. Only the phone reads codes; this keeps the
/// two sides' format checked against each other in the tests.
#[cfg(test)]
pub fn parse(text: &str) -> Option<(bool, Vec<SocketAddr>)> {
    let t = text.trim();
    if t.len() > 400 {
        return None;
    }
    let (net, list) = t.strip_prefix(PREFIX)?.split_once('_')?;
    let is_mainnet = match net {
        "testnet" => false,
        "mainnet" => true,
        _ => return None,
    };
    let mut addrs = Vec::new();
    for part in list.split(',') {
        let a: SocketAddr = part.parse().ok()?;
        if a.port() == 0 || !is_local_network(&a.ip()) {
            return None;
        }
        if !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    (!addrs.is_empty() && addrs.len() <= MAX_ADDRESSES).then_some((is_mainnet, addrs))
}

/// An address on a home or office network: IPv4 private ranges (10/8, 172.16/12, 192.168/16)
/// and IPv6 unique local addresses (fc00::/7). The same rule as Credits Mobile's.
pub fn is_local_network(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// This computer's addresses on its local networks. For each kind of network, the system is
/// asked which address it would send from (a UDP "connect" sends nothing), so a computer on
/// Wi-Fi and a cable shows both; addresses that aren't on a local network are left out.
pub fn lan_addresses() -> Vec<IpAddr> {
    const PROBES: [&str; 6] = [
        "192.168.254.254:9",
        "10.254.254.254:9",
        "172.31.254.254:9",
        "198.51.100.1:9",
        "[fd00::1]:9",
        "[2001:db8::1]:9",
    ];
    let mut out: Vec<IpAddr> = Vec::new();
    for probe in PROBES {
        let Ok(to) = probe.parse::<SocketAddr>() else {
            continue;
        };
        let bind = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let found = UdpSocket::bind(bind)
            .and_then(|s| s.connect(to).and_then(|()| s.local_addr()))
            .map(|a| a.ip());
        if let Ok(ip) = found
            && is_local_network(&ip)
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out.truncate(MAX_ADDRESSES);
    out
}

// ---------------------------------------------------------------------------------------------
// The port
// ---------------------------------------------------------------------------------------------

/// The fixed port that was taken by another program when each network's node last started.
static BUSY: Mutex<[Option<u16>; 2]> = Mutex::new([None, None]);

fn port_file(dir: &Path, is_mainnet: bool) -> PathBuf {
    dir.join(if is_mainnet {
        "node-port-mainnet.txt"
    } else {
        "node-port-practice.txt"
    })
}

fn read_port(file: &Path) -> Option<u16> {
    fs::read_to_string(file)
        .ok()?
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p >= 1024)
}

fn port_free(port: u16) -> bool {
    UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], port))).is_ok()
}

fn any_free_port() -> u16 {
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .unwrap_or(19501)
}

/// The port `is_mainnet`'s node uses, for the app whose own folder is `real`: one the open
/// session changed (a decoy's lives in its throwaway folder), else the app's. Chosen the first
/// time (the usual port if it's free, else any free one) and kept in the app's folder.
pub(crate) fn fixed_port(real: &Path, is_mainnet: bool) -> u16 {
    let session = crate::safety_tab::data_dir(real);
    if let Some(p) = read_port(&port_file(&session, is_mainnet)) {
        return p;
    }
    if let Some(p) = read_port(&port_file(real, is_mainnet)) {
        return p;
    }
    let usual = USUAL_PORT[slot(is_mainnet)];
    let other = read_port(&port_file(real, !is_mainnet));
    let p = if Some(usual) != other && port_free(usual) {
        usual
    } else {
        any_free_port()
    };
    let _ = fs::write(port_file(real, is_mainnet), format!("{p}\n"));
    p
}

/// The port to start `is_mainnet`'s node on now: the fixed one, or, if another program holds
/// it, any free one for this run (the Node screen says so and offers to choose another).
pub(super) fn port_to_start(real: &Path, is_mainnet: bool) -> u16 {
    let fixed = fixed_port(real, is_mainnet);
    let free = port_free(fixed);
    BUSY.lock().unwrap()[slot(is_mainnet)] = (!free).then_some(fixed);
    if free { fixed } else { any_free_port() }
}

/// `true` when `is_mainnet`'s node runs on another port than the app's own fixed one now says:
/// a decoy moved it. Called after the decoy ended.
pub(super) fn moved_off_fixed_port(real: &Path, is_mainnet: bool) -> bool {
    let running = super::node_supervisor::running_node(is_mainnet).map(|n| n.port);
    let busy = BUSY.lock().unwrap()[slot(is_mainnet)].is_some();
    running.is_some_and(|p| p != fixed_port(real, is_mainnet)) && !busy
}

/// Checks a port typed to replace `is_mainnet`'s, and keeps it for the open session.
pub(super) fn set_port(real: &Path, is_mainnet: bool, text: &str) -> Result<u16, String> {
    let port: u16 = text
        .trim()
        .parse()
        .ok()
        .filter(|p| *p >= 1024)
        .ok_or("Use a number from 1024 to 65535.")?;
    if port == fixed_port(real, !is_mainnet) {
        return Err(format!(
            "Port {port} is the other network's node. Choose another."
        ));
    }
    let running = super::node_supervisor::running_node(is_mainnet).map(|n| n.port);
    if running != Some(port) && !port_free(port) {
        return Err(format!(
            "Port {port} is taken by another program on this computer. Try another, such as {}.",
            any_free_port()
        ));
    }
    let dir = crate::safety_tab::data_dir(real);
    fs::write(port_file(&dir, is_mainnet), format!("{port}\n"))
        .map_err(|e| format!("Couldn't save the port: {e}"))?;
    Ok(port)
}

// ---------------------------------------------------------------------------------------------
// Rewards to a phone
// ---------------------------------------------------------------------------------------------

/// The open wallet's choice of phone to earn for, kept beside its other data.
fn reward_file(dir: &Path, own: &PublicKey, is_mainnet: bool) -> PathBuf {
    dir.join(format!(
        "phone-rewards-{}-{}.txt",
        own.to_address().short_hex(),
        if is_mainnet { "mainnet" } else { "practice" }
    ))
}

/// The phone wallet the wallet whose key is `own` chose to earn for on `is_mainnet`, in its
/// data folder `dir`.
pub(crate) fn phone_reward(dir: &Path, own: &PublicKey, is_mainnet: bool) -> Option<PublicKey> {
    let text = fs::read_to_string(reward_file(dir, own, is_mainnet)).ok()?;
    parse_watch_key(&text, Some(own)).ok()
}

/// Who `is_mainnet`'s node earns for when the wallet whose key is `own` starts it: a phone's
/// wallet if the open session chose one, else `own`. `None` when it may not earn at all: on
/// mainnet a wallet whose own key an earlier build made guessable (`seed_checked_current`)
/// never earns for itself; an explicit choice of a phone's wallet is the one exception, as the
/// phone's key is not this computer's.
pub(super) fn earn_for(real: &Path, is_mainnet: bool, own: PublicKey) -> Option<PublicKey> {
    let session = crate::safety_tab::data_dir(real);
    if let Some(phone) = phone_reward(&session, &own, is_mainnet) {
        return Some(phone);
    }
    (!is_mainnet || super::wallet_move_ops::seed_checked_current(real, &own)).then_some(own)
}

/// Why a pasted key isn't a phone wallet's key, in words for the person.
pub fn parse_watch_key(text: &str, own: Option<&PublicKey>) -> Result<PublicKey, &'static str> {
    let t = text.trim();
    if t.len() != 66 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(
            "A phone wallet's key is 66 characters, 0 to 9 and a to f. Copy it again from your phone.",
        );
    }
    let raw: [u8; 33] =
        xcr_sdk::hex_decode_array::<33>(&t.to_ascii_lowercase()).ok_or("That key doesn't read.")?;
    let scheme = SignatureScheme::from_u8(raw[0])
        .filter(|s| s.is_quantum_safe_account())
        .ok_or("That isn't a wallet key Credits can pay. Copy it again from your phone.")?;
    let root: [u8; 32] = raw[1..].try_into().map_err(|_| "That key doesn't read.")?;
    let pk = PublicKey {
        scheme,
        merkle_root: Hash32::from_bytes(root),
    };
    if own == Some(&pk) {
        return Err(
            "That's this computer's own wallet. Copy the key from your phone instead: You, Settings, Your computer.",
        );
    }
    Ok(pk)
}

/// A key as 66 hex characters, as Credits Mobile shows it.
pub fn watch_key_hex(pk: &PublicKey) -> String {
    format!("{:02x}{}", pk.scheme as u8, pk.merkle_root.to_hex())
}

/// The last eight characters of an address, to compare with what the phone shows.
pub fn ending(addr: &Address) -> String {
    let hex = Hash32(addr.0).to_hex();
    hex[hex.len() - 8..].to_owned()
}

/// The short address and its ending, the same on the phone and here.
pub fn compare_line(addr: &Address) -> String {
    format!("{}, ending {}", addr.short_hex(), ending(addr))
}

// ---------------------------------------------------------------------------------------------
// The view and the commands
// ---------------------------------------------------------------------------------------------

/// What the card on Node shows, for the wallet and network it was read for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HomeNodeView {
    pub scope: Option<(Address, ActiveNetworkMode)>,
    /// The node's fixed port on this network.
    pub port: u16,
    /// The port the node runs on now, if it runs.
    pub running_port: Option<u16>,
    /// The fixed port was taken by another program when the node started.
    pub port_busy: bool,
    /// This computer's addresses on its local networks.
    pub lan: Vec<IpAddr>,
    /// The code for the phone; empty when the computer isn't on a local network.
    pub code: String,
    /// The phone wallet this computer earns for on this network, if the wallet chose one.
    pub phone: Option<PublicKey>,
}

/// Reads the view for the wallet and network open now.
pub(super) fn view_now(
    real: &Path,
    mode: ActiveNetworkMode,
    own: Option<PublicKey>,
    addr: Address,
) -> HomeNodeView {
    let is_mainnet = mode == ActiveNetworkMode::MainnetLiveOrStandby;
    let port = fixed_port(real, is_mainnet);
    let lan = lan_addresses();
    let addrs: Vec<SocketAddr> = lan.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
    let session = crate::safety_tab::data_dir(real);
    HomeNodeView {
        scope: Some((addr, mode)),
        port,
        running_port: super::node_supervisor::running_node(is_mainnet).map(|n| n.port),
        port_busy: BUSY.lock().unwrap()[slot(is_mainnet)].is_some(),
        code: if addrs.is_empty() {
            String::new()
        } else {
            encode(is_mainnet, &addrs)
        },
        lan,
        phone: own.and_then(|k| phone_reward(&session, &k, is_mainnet)),
    }
}

/// The open wallet's own key on `mode`'s network.
fn own_key(st: &super::UiSnapshot, mode: ActiveNetworkMode) -> Option<PublicKey> {
    match mode {
        ActiveNetworkMode::PracticeTestnet => st.practice_pubkey,
        ActiveNetworkMode::MainnetLiveOrStandby => st.mainnet_pubkey,
    }
}

/// Refreshes the view in the snapshot (the poller calls this every few seconds).
pub(super) fn refresh(real: &Path, state: &super::SharedUiState) {
    let st = read_state(state);
    if !st.initialized || st.locked {
        if st.home_node != HomeNodeView::default() {
            mutate_state(state, |s| s.home_node = HomeNodeView::default());
        }
        return;
    }
    let v = view_now(
        real,
        st.active_mode,
        own_key(&st, st.active_mode),
        st.account_address,
    );
    if st.home_node != v {
        mutate_state(state, |s| s.home_node = v);
    }
}

/// What the card asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HomeNodeCommand {
    /// Reads the card's figures again.
    Refresh,
    /// Moves the open network's node to another port.
    SetPort(String),
    /// Earns for the phone wallet with this key from now on, after the person agreed on the
    /// card.
    SendRewardsTo { key_hex: String },
    /// Earns for this computer's own wallet again.
    KeepRewardsHere,
}

pub(super) fn handle(cmd: HomeNodeCommand, ctx: &super::dispatch::CommandCtx<'_>) {
    let real = ctx.real_app_dir;
    let st = read_state(ctx.state);
    let mode = st.active_mode;
    let is_mainnet = mode == ActiveNetworkMode::MainnetLiveOrStandby;
    let say = |msg: String, ok: bool| mutate_state(ctx.state, |s| set_toast(s, msg, ok));
    match cmd {
        HomeNodeCommand::Refresh => {}
        HomeNodeCommand::SetPort(text) => match set_port(real, is_mainnet, &text) {
            Ok(port) => {
                restart(ctx, is_mainnet);
                say(
                    format!(
                        "The node now uses port {port}. Show your phone the new code: the old one no longer reaches this computer."
                    ),
                    true,
                );
            }
            Err(why) => say(why, false),
        },
        HomeNodeCommand::SendRewardsTo { key_hex } => {
            let Some(own) = own_key(&st, mode) else {
                return say(String::from("Unlock your wallet first."), false);
            };
            if st.locked {
                return say(String::from("Unlock your wallet first."), false);
            }
            let phone = match parse_watch_key(&key_hex, Some(&own)) {
                Ok(k) => k,
                Err(why) => return say(why.to_owned(), false),
            };
            let dir = ctx.data_dir();
            let _ = xcr_secrets::ensure_owner_only_dir(&dir);
            if let Err(e) = fs::write(
                reward_file(&dir, &own, is_mainnet),
                format!("{}\n", watch_key_hex(&phone)),
            ) {
                return say(format!("Couldn't save your choice: {e}"), false);
            }
            restart(ctx, is_mainnet);
            say(
                format!(
                    "Rewards this computer earns from now on go to the phone wallet {}. What it earned before stays in this computer's wallet.",
                    compare_line(&phone.to_address())
                ),
                true,
            );
        }
        HomeNodeCommand::KeepRewardsHere => {
            let Some(own) = own_key(&st, mode) else {
                return;
            };
            let _ = fs::remove_file(reward_file(&ctx.data_dir(), &own, is_mainnet));
            restart(ctx, is_mainnet);
            say(
                String::from("Rewards this computer earns from now on go to its own wallet again."),
                true,
            );
        }
    }
    refresh(real, ctx.state);
}

/// Starts `is_mainnet`'s node again, if it runs, so a new port or reward key takes effect: for
/// the wallet open now, as any switch in that wallet would.
fn restart(ctx: &super::dispatch::CommandCtx<'_>, is_mainnet: bool) {
    let slot = if is_mainnet { ctx.m_port } else { ctx.t_port };
    let Some(old) = *slot.lock().unwrap() else {
        return;
    };
    let st = read_state(ctx.state);
    let own = if is_mainnet {
        st.mainnet_pubkey
    } else {
        st.practice_pubkey
    };
    let Some(own) = own else {
        return;
    };
    super::node_supervisor::stop_node_if_running(slot);
    super::node_supervisor::wait_for_node_to_end(old);
    super::node_supervisor::ensure_node_running(ctx.real_app_dir, is_mainnet, own, slot);
}

#[cfg(test)]
mod tests;
