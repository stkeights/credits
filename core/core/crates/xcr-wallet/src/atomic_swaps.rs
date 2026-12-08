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

//! Cross-chain HTLC atomic swaps: secret journaling, offer partitioning and HTLC claims/refunds.
//!
//! P2P fiat escrow and `SwapBoard` live in [`crate::fiat_escrow`].
//!
//! A maker picks a secret, posts an offer locked to its hash, and each side locks funds in an
//! HTLC on its own chain. Revealing the secret to claim one side lets the other side claim
//! theirs. Secrets are written to disk (`sync_all`) *before* anything is broadcast, so a crash
//! mid-swap never strands funds, and the poller claims any incoming HTLC whose hash matches a
//! secret we hold.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::node_rpc::rpc_call;
use xcr_crypto::domain_hash;
use xcr_p2p::{HtlcWireRecord, NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{
    AtomicSwapOffer, decode_hex_32, generate_htlc_secret, hex_encode, random_salt16,
    verify_htlc_preimage,
};

use crate::{cli_htlc_lock_with_seed, cli_post_swap_offer_with_seed};

/// One RPC call against whichever node the app prefers. Reads take this so each app keeps its
/// own failover (the desktop prefers its local node, mobile rotates through public seeds).
pub type Rpc<'a> = dyn FnMut(&NodeRpcRequest) -> io::Result<NodeRpcResponse> + 'a;

/// Offers whose counter asset starts with this are P2P fiat offers, not cross-chain ones.
pub const FIAT_OFFER_PREFIX: &str = "FIAT:";

/// Coins you can swap XCR with at launch: `(code, plain name)`. Bitcoin, Litecoin and Lightning.
pub const EXTERNAL_RAILS: &[(&str, &str)] = &[
    ("BTC", "Bitcoin"),
    ("LN-BTC", "Bitcoin Lightning"),
    ("LTC", "Litecoin"),
];

/// The shortest time an HTLC or swap offer may lock funds for.
pub const MIN_TIMELOCK_SECS: u64 = 900;
/// How long a posted offer stays on the board.
pub const OFFER_LIFETIME_SECS: u64 = 86_400;

const SECRETS_FILE: &str = "atomic_swap_secrets.txt";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A swap secret we generated, saved before it was ever used.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredSwapSecret {
    pub hashlock: Hash32,
    pub preimage: [u8; 32],
    pub created_unix: u64,
    pub label: String,
}

impl std::fmt::Debug for StoredSwapSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSwapSecret")
            .field("hashlock", &self.hashlock)
            .field("preimage", &"<redacted>")
            .field("created_unix", &self.created_unix)
            .field("label", &self.label)
            .finish()
    }
}

impl Drop for StoredSwapSecret {
    fn drop(&mut self) {
        xcr_sdk::wipe_bytes(&mut self.preimage);
    }
}

/// An HTLC on the Credits chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtlcView {
    pub escrow_id: Hash32,
    pub sender: Address,
    pub recipient: Address,
    pub amount: Amount,
    pub hashlock: Hash32,
    pub expiry_unix: u64,
    /// `0 = open`, `1 = claimed (secret revealed)`, `2 = refunded`.
    pub status: u8,
    pub revealed_preimage: Option<[u8; 32]>,
}

impl HtlcView {
    pub const OPEN: u8 = 0;
    pub const CLAIMED: u8 = 1;
    pub const REFUNDED: u8 = 2;

    pub fn is_open(&self) -> bool {
        self.status == Self::OPEN
    }

    /// Open, ours, and past its expiry, so we can take the money back.
    pub fn refundable_by(&self, me: &Address, now_unix: u64) -> bool {
        self.is_open() && self.sender == *me && now_unix >= self.expiry_unix
    }
}

#[derive(Clone, Debug, Default)]
pub struct AtomicSwapSnapshot {
    pub offers: Vec<AtomicSwapOffer>,
    pub htlcs: Vec<HtlcView>,
    pub local_secrets: Vec<StoredSwapSecret>,
    pub btc_address_probe_status: String,
}

/// Appends `secret` to the secrets journal and flushes it to disk.
pub fn persist_swap_secret(app_dir: &Path, secret: &StoredSwapSecret) {
    let safe_label = secret.label.replace(['\n', '\r', '|'], " ");
    let line = format!(
        "{}|{}|{}|{}\n",
        secret.hashlock.to_hex(),
        hex_encode(&secret.preimage),
        secret.created_unix,
        safe_label
    );
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut f) = opts.open(app_dir.join(SECRETS_FILE)) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        let _ = f.write_all(line.as_bytes());
        let _ = f.sync_all();
    }
}

/// Every saved secret whose preimage still matches its hash.
pub fn load_swap_secrets(app_dir: &Path) -> Vec<StoredSwapSecret> {
    let Ok(raw) = fs::read_to_string(app_dir.join(SECRETS_FILE)) else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|ln| {
            let parts: Vec<&str> = ln.splitn(4, '|').collect();
            if parts.len() != 4 {
                return None;
            }
            let hl = Hash32(decode_hex_32(parts[0])?);
            let pre = decode_hex_32(parts[1])?;
            let ts = parts[2].parse::<u64>().ok()?;
            verify_htlc_preimage(&pre, &hl).then(|| StoredSwapSecret {
                hashlock: hl,
                preimage: pre,
                created_unix: ts,
                label: parts[3].to_owned(),
            })
        })
        .collect()
}

/// Makes a new swap secret and saves it before returning.
pub fn create_and_persist_swap_secret(
    app_dir: &Path,
    master_seed: &[u8; 32],
    label: &str,
) -> StoredSwapSecret {
    let ent = domain_hash(
        "XCR.SWAPS.SECRET.V1",
        &[
            master_seed,
            &xcr_crypto::os_random_32(),
            &std::process::id().to_le_bytes(),
            label.as_bytes(),
        ],
    )
    .0;
    let (preimage, hashlock) = generate_htlc_secret(&ent);
    let rec = StoredSwapSecret {
        hashlock,
        preimage,
        created_unix: now_secs(),
        label: label.to_owned(),
    };
    persist_swap_secret(app_dir, &rec);
    rec
}

/// Verifies raw offers and splits them into `(cross_chain, fiat)`.
pub fn partition_raw_swap_offers(
    offers: Vec<Vec<u8>>,
) -> (Vec<AtomicSwapOffer>, Vec<AtomicSwapOffer>) {
    offers
        .iter()
        .filter_map(|raw| AtomicSwapOffer::from_bytes(&crate::cli_chain(), raw))
        .partition(|off| !off.counter_asset.starts_with(FIAT_OFFER_PREFIX))
}

pub fn map_wire_htlcs(escrows: Vec<HtlcWireRecord>) -> Vec<HtlcView> {
    escrows
        .into_iter()
        .map(
            |(
                escrow_id,
                sender,
                recipient,
                amount,
                hashlock,
                expiry_unix,
                status,
                revealed_preimage,
            )| HtlcView {
                escrow_id,
                sender,
                recipient,
                amount,
                hashlock,
                expiry_unix,
                status,
                revealed_preimage,
            },
        )
        .collect()
}

/// Makes and saves a secret, then posts an offer to swap `xcr` for `counter_amount` of
/// `counter_asset`. Returns the secret even when the post fails, since it's already on disk.
#[allow(clippy::too_many_arguments)]
pub fn post_cross_chain_offer(
    app_dir: &Path,
    seed: &[u8; 32],
    xcr: Amount,
    counter_asset: &str,
    counter_amount: &str,
    timelock_secs: u64,
    node: SocketAddr,
) -> (StoredSwapSecret, io::Result<NodeRpcResponse>) {
    let secret =
        create_and_persist_swap_secret(app_dir, seed, &format!("{counter_asset}:{counter_amount}"));
    let res = cli_post_swap_offer_with_seed(
        seed,
        xcr,
        counter_asset,
        counter_amount,
        &secret.hashlock.to_hex(),
        timelock_secs.max(MIN_TIMELOCK_SECS),
        now_secs().saturating_add(OFFER_LIFETIME_SECS),
        node,
    )
    .map(|(_, resp)| resp);
    (secret, res)
}

/// Locks `xcr` in an HTLC to `recipient` that they can claim with the secret behind
/// `hashlock`, or that we can refund after `timelock_secs`.
pub fn lock_htlc(
    seed: &[u8; 32],
    recipient: &str,
    xcr: Amount,
    hashlock: Hash32,
    timelock_secs: u64,
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    let expiry = now_secs().saturating_add(timelock_secs.max(MIN_TIMELOCK_SECS));
    cli_htlc_lock_with_seed(
        seed,
        recipient.trim(),
        xcr,
        &hashlock.to_hex(),
        expiry,
        random_salt16("XCR.SWAPS.HTLC_LOCK.V1"),
        node,
    )
}

/// Claims an HTLC with a secret.
pub fn claim_htlc(
    escrow_id: Hash32,
    preimage: [u8; 32],
    node: SocketAddr,
) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node,
        &NodeRpcRequest::ClaimHtlc {
            escrow_id,
            preimage,
        },
        Duration::from_secs(3),
    )
}

/// Takes back an expired HTLC we locked.
pub fn refund_htlc(escrow_id: Hash32, node: SocketAddr) -> io::Result<NodeRpcResponse> {
    rpc_call(
        node,
        &NodeRpcRequest::RefundHtlc { escrow_id },
        Duration::from_secs(3),
    )
}

/// Open HTLCs paying `me` that one of our saved secrets unlocks, with that secret.
pub fn claimable_htlcs<'a>(
    htlcs: &'a [HtlcView],
    me: &Address,
    secrets: &[StoredSwapSecret],
) -> Vec<(&'a HtlcView, [u8; 32])> {
    htlcs
        .iter()
        .filter(|h| h.is_open() && h.recipient == *me)
        .filter_map(|h| {
            secrets
                .iter()
                .find(|s| s.hashlock == h.hashlock)
                .map(|s| (h, s.preimage))
        })
        .collect()
}
