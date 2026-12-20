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

//! Fetching the Bitcoin header chain that proves the mainnet genesis block, from public Bitcoin peers.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use xcr_consensus::{
    BitcoinCheckpoint, BitcoinGenesisChainProof, MAINNET_BTC_GENESIS_CHECKPOINT,
    MAINNET_GENESIS_UNIX, VerifiableGenesisBeacon,
};
use xcr_crypto::sha256;

pub(super) const BTC_MAINNET_MAGIC: [u8; 4] = [0xf9, 0xbe, 0xb4, 0xd9];

/// Public Bitcoin DNS seeds (`:8333`) queried directly by any laptop/desktop node after
/// `2027-01-01T00:00:00Z` for the headers that follow the pinned checkpoint, with zero Credits
/// servers and zero Python scripts. None of them is trusted: whatever a peer returns has to pass
/// `VerifiableGenesisBeacon::from_mainnet_bitcoin_chain`.
pub const BITCOIN_DNS_SEEDS: &[&str] = &[
    "seed.bitcoin.sipa.be:8333",
    "dnsseed.bluematt.me:8333",
    "seed.bitcoinstats.com:8333",
    "seed.btc.petertodd.net:8333",
    "seed.bitcoin.jonasschnelli.ch:8333",
    "seed.bitcoin.sprovoost.nl:8333",
];

pub(super) fn write_btc_msg(
    stream: &mut TcpStream,
    command: &[u8],
    payload: &[u8],
) -> io::Result<()> {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&BTC_MAINNET_MAGIC);
    let n = command.len().min(12);
    hdr[4..4 + n].copy_from_slice(&command[..n]);
    hdr[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let csum = sha256(&sha256(payload));
    hdr[20..24].copy_from_slice(&csum[..4]);
    stream.write_all(&hdr)?;
    stream.write_all(payload)?;
    stream.flush()
}

pub(super) fn read_btc_msg(stream: &mut TcpStream) -> io::Result<([u8; 12], Vec<u8>)> {
    let mut hdr = [0u8; 24];
    stream.read_exact(&mut hdr)?;
    if hdr[0..4] != BTC_MAINNET_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bitcoin P2P magic mismatch",
        ));
    }
    let mut cmd = [0u8; 12];
    cmd.copy_from_slice(&hdr[4..16]);
    let len = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
    if len > 4 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bitcoin P2P message too large",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    let csum = sha256(&sha256(&payload));
    if csum[..4] != hdr[20..24] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bitcoin P2P checksum mismatch",
        ));
    }
    Ok((cmd, payload))
}

/// Asks public Bitcoin `:8333` peers for the headers that follow the release's pinned checkpoint
/// and returns the Mainnet genesis proof, already verified and in its shortest form, once the
/// first block of 2027 is six blocks deep. Safe to run in a background thread; returns `None`
/// cleanly if offline, if this release has no pinned checkpoint, or while the proof does not
/// exist yet.
///
/// Which peer answers first does not matter. A peer on a stale branch cannot supply six blocks
/// on top of its block, and a peer that does not know the checkpoint answers from somewhere
/// else on the chain; both fail verification and the next peer is asked.
pub fn try_fetch_mainnet_bitcoin_genesis_chain() -> Option<BitcoinGenesisChainProof> {
    let checkpoint = MAINNET_BTC_GENESIS_CHECKPOINT?;
    let extra_specs: Vec<String> = std::env::var("XCR_BTC_PEERS")
        .ok()
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let candidates = crate::wallet_peers::resolve_bootstrap_specs_bounded(
        BITCOIN_DNS_SEEDS,
        &extra_specs,
        &[],
        Duration::from_secs(3),
    );
    for peer_addr in candidates.into_iter().take(12) {
        if let Some(proof) = fetch_from_single_btc_peer(peer_addr, &checkpoint) {
            return Some(proof);
        }
    }
    None
}

pub(super) fn fetch_from_single_btc_peer(
    peer_addr: std::net::SocketAddr,
    checkpoint: &BitcoinCheckpoint,
) -> Option<BitcoinGenesisChainProof> {
    let mut stream = TcpStream::connect_timeout(&peer_addr, Duration::from_secs(3)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));

    // Minimal 86-byte Bitcoin `version` handshake (`70016`, `NODE_NONE`, `relay = false`).
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(MAINNET_GENESIS_UNIX, |d| d.as_secs()) as i64;
    let mut ver = Vec::with_capacity(86);
    ver.extend_from_slice(&70016i32.to_le_bytes()); // protocol version
    ver.extend_from_slice(&0u64.to_le_bytes()); // services
    ver.extend_from_slice(&now_unix.to_le_bytes()); // wall-clock timestamp
    ver.extend_from_slice(&[0u8; 26]); // addr_recv
    ver.extend_from_slice(&[0u8; 26]); // addr_from
    ver.extend_from_slice(&0x5843_5234_2027_0001u64.to_le_bytes()); // nonce
    ver.push(0); // empty user-agent var_str
    ver.extend_from_slice(&0i32.to_le_bytes()); // start_height
    ver.push(0); // relay = false
    write_btc_msg(&mut stream, b"version", &ver).ok()?;

    // Complete BOTH directions of the Bitcoin version/verack handshake regardless of peer
    // message ordering (a peer may send `verack` before `version`).
    let mut got_verack = false;
    let mut sent_verack = false;
    for _ in 0..32 {
        let (cmd, payload) = read_btc_msg(&mut stream).ok()?;
        if &cmd[..7] == b"version" {
            write_btc_msg(&mut stream, b"verack", &[]).ok()?;
            sent_verack = true;
        } else if &cmd[..6] == b"verack" {
            got_verack = true;
        } else if &cmd[..4] == b"ping" && payload.len() == 8 {
            let _ = write_btc_msg(&mut stream, b"pong", &payload);
        }
        if got_verack && sent_verack {
            break;
        }
    }
    if !(got_verack && sent_verack) {
        return None;
    }

    // One `getheaders` from the checkpoint returns up to 2,000 headers, more than a proof may
    // hold, so a single round is enough.
    let mut gh = Vec::with_capacity(69);
    gh.extend_from_slice(&70016u32.to_le_bytes());
    gh.push(1); // 1 hash locator
    gh.extend_from_slice(&xcr_consensus::bitcoin_sha256d(&checkpoint.header));
    gh.extend_from_slice(&[0u8; 32]); // hash_stop = 0
    write_btc_msg(&mut stream, b"getheaders", &gh).ok()?;

    let mut headers_payload = None;
    for _ in 0..64 {
        let (cmd, payload) = read_btc_msg(&mut stream).ok()?;
        if &cmd[..7] == b"headers" {
            headers_payload = Some(payload);
            break;
        } else if &cmd[..4] == b"ping" && payload.len() == 8 {
            let _ = write_btc_msg(&mut stream, b"pong", &payload);
        }
    }
    let candidate =
        genesis_chain_candidate_from_headers_reply(&headers_payload?, MAINNET_GENESIS_UNIX)?;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (_, crossing) =
        VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(now_unix, &candidate).ok()?;
    Some(candidate.canonical(&crossing))
}

/// Reads a Bitcoin P2P variable-length integer.
fn read_btc_varint(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let b = *bytes.get(*pos)?;
    *pos += 1;
    match b {
        0..=0xfc => Some(b as usize),
        0xfd => {
            let v = u16::from_le_bytes(bytes.get(*pos..*pos + 2)?.try_into().ok()?);
            *pos += 2;
            Some(v as usize)
        }
        0xfe => {
            let v = u32::from_le_bytes(bytes.get(*pos..*pos + 4)?.try_into().ok()?);
            *pos += 4;
            Some(v as usize)
        }
        0xff => None,
    }
}

/// Cuts a candidate genesis proof out of a Bitcoin P2P `headers` reply to a `getheaders` that
/// named the pinned checkpoint: every header from the first one in the reply up to the sixth
/// after the first header dated at or after `target_unix`.
///
/// `None` when the reply is malformed, does not reach that depth yet, or would need more
/// headers than a proof may hold. Nothing here is trusted: the candidate still has to pass the
/// full verifier, which is where a reply from a peer on another chain is thrown out.
pub fn genesis_chain_candidate_from_headers_reply(
    headers_payload: &[u8],
    target_unix: u64,
) -> Option<BitcoinGenesisChainProof> {
    let mut pos = 0usize;
    let count = read_btc_varint(headers_payload, &mut pos)?;
    let mut headers: Vec<[u8; 80]> = Vec::new();
    let mut crossing_at: Option<usize> = None;
    for index in 0..count.min(xcr_consensus::MAX_GENESIS_CHAIN_HEADERS) {
        let hdr: [u8; 80] = headers_payload.get(pos..pos + 80)?.try_into().ok()?;
        pos += 80;
        // Each entry ends with a transaction count, always zero in a `headers` message.
        let _tx_count = read_btc_varint(headers_payload, &mut pos)?;
        if crossing_at.is_none()
            && u64::from(xcr_consensus::bitcoin_header_time(&hdr)) >= target_unix
        {
            crossing_at = Some(index);
        }
        headers.push(hdr);
        if crossing_at.is_some_and(|at| index == at + xcr_consensus::GENESIS_CROSSING_CONFIRMATIONS)
        {
            return BitcoinGenesisChainProof::new(headers).ok();
        }
    }
    None
}
