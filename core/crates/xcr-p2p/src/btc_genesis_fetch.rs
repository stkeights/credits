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

//! Fetching the Bitcoin header chain that proves the mainnet genesis block, from public Bitcoin peers.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use xcr_consensus::{
    BitcoinCheckpoint, BitcoinGenesisChainProof, MAINNET_BTC_GENESIS_CHECKPOINT,
    MAINNET_GENESIS_UNIX, VerifiableGenesisBeacon,
};
use xcr_crypto::sha256;
use xcr_primitives::Hash32;

pub(super) const BTC_MAINNET_MAGIC: [u8; 4] = [0xf9, 0xbe, 0xb4, 0xd9];

/// Hard wall-clock deadline for talking to a single Bitcoin P2P peer (`10 F-07`), eliminating
/// Slowloris 1-byte-per-3.9s trickle stalls (which previously could hang for >170 days!).
pub const MAX_PEER_FETCH_DURATION: Duration = Duration::from_secs(20);
/// Hard aggregate wall-clock cap across all candidate Bitcoin peers in one fetch attempt.
const MAX_TOTAL_FETCH_DURATION: Duration = Duration::from_secs(60);
/// Per-syscall I/O slice cap (clamped to remaining total deadline on every chunk).
const PER_IO_SLICE_TIMEOUT: Duration = Duration::from_secs(4);
/// Maximum accepted Bitcoin P2P message payload (`256 KiB` — comfortably holds a 2,000-header
/// `headers` reply of `162,009` bytes while defeating 4 MiB memory-amplification attacks).
const MAX_BTC_MSG_BYTES: usize = 256 * 1024;
/// Maximum messages drained while waiting for the `headers` response (`>= 1,024`, matching
/// `MAX_GENESIS_CHAIN_HEADERS`, strictly bounded by `MAX_PEER_FETCH_DURATION`, `10 F-07`).
const MAX_HEADERS_WAIT_MESSAGES: usize = 1_024;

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

fn remaining_io_slice(deadline: Instant) -> io::Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    Ok(deadline
        .saturating_duration_since(now)
        .min(PER_IO_SLICE_TIMEOUT)
        .max(Duration::from_millis(1)))
}

fn read_exact_deadline(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buf.is_empty() {
        let slice = remaining_io_slice(deadline)?;
        stream.set_read_timeout(Some(slice))?;
        match stream.read(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Bitcoin P2P peer closed connection early",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_all_deadline(stream: &mut TcpStream, mut buf: &[u8], deadline: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        let slice = remaining_io_slice(deadline)?;
        stream.set_write_timeout(Some(slice))?;
        match stream.write(buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Bitcoin P2P peer stopped accepting writes",
                ));
            }
            Ok(n) => {
                buf = &buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let slice = remaining_io_slice(deadline)?;
    stream.set_write_timeout(Some(slice))?;
    stream.flush()
}

/// Checks that a 12-byte Bitcoin P2P command field equals `expected` followed strictly by zero
/// padding bytes (`10 F-07`).
#[inline]
fn btc_command_eq(cmd: &[u8; 12], expected: &[u8]) -> bool {
    expected.len() <= 12
        && &cmd[..expected.len()] == expected
        && cmd[expected.len()..].iter().all(|&b| b == 0)
}

pub(super) fn write_btc_msg_deadline(
    stream: &mut TcpStream,
    command: &[u8],
    payload: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&BTC_MAINNET_MAGIC);
    let n = command.len().min(12);
    hdr[4..4 + n].copy_from_slice(&command[..n]);
    hdr[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let csum = sha256(&sha256(payload));
    hdr[20..24].copy_from_slice(&csum[..4]);
    write_all_deadline(stream, &hdr, deadline)?;
    write_all_deadline(stream, payload, deadline)
}

#[cfg(test)]
pub(super) fn write_btc_msg(
    stream: &mut TcpStream,
    command: &[u8],
    payload: &[u8],
) -> io::Result<()> {
    write_btc_msg_deadline(
        stream,
        command,
        payload,
        Instant::now() + MAX_PEER_FETCH_DURATION,
    )
}

pub(super) fn read_btc_msg_deadline(
    stream: &mut TcpStream,
    deadline: Instant,
) -> io::Result<([u8; 12], Vec<u8>)> {
    let mut hdr = [0u8; 24];
    read_exact_deadline(stream, &mut hdr, deadline)?;
    if hdr[0..4] != BTC_MAINNET_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bitcoin P2P magic mismatch",
        ));
    }
    let mut cmd = [0u8; 12];
    cmd.copy_from_slice(&hdr[4..16]);
    let len_bytes: [u8; 4] = hdr[16..20]
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid length header"))?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > MAX_BTC_MSG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bitcoin P2P message too large",
        ));
    }
    let mut payload = vec![0u8; len];
    read_exact_deadline(stream, &mut payload, deadline)?;
    let csum = sha256(&sha256(&payload));
    if csum[..4] != hdr[20..24] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Bitcoin P2P checksum mismatch",
        ));
    }
    Ok((cmd, payload))
}

#[cfg(test)]
pub(super) fn read_btc_msg(stream: &mut TcpStream) -> io::Result<([u8; 12], Vec<u8>)> {
    read_btc_msg_deadline(stream, Instant::now() + MAX_PEER_FETCH_DURATION)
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
    try_fetch_mainnet_bitcoin_genesis_chain_with_expected_crossing(None)
}

/// Like [`try_fetch_mainnet_bitcoin_genesis_chain`], additionally enforcing an optional
/// `xcr-core`-owned operational `expected_crossing` block hash pin via
/// [`VerifiableGenesisBeacon::from_mainnet_bitcoin_chain_with_crossing`] (`HI-29`).
pub fn try_fetch_mainnet_bitcoin_genesis_chain_with_expected_crossing(
    expected_crossing: Option<&Hash32>,
) -> Option<BitcoinGenesisChainProof> {
    let checkpoint = MAINNET_BTC_GENESIS_CHECKPOINT?;
    let total_deadline = Instant::now() + MAX_TOTAL_FETCH_DURATION;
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
        let remaining = total_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let peer_budget = remaining.min(MAX_PEER_FETCH_DURATION);
        if let Some(proof) = fetch_from_single_btc_peer_with_expected_crossing(
            peer_addr,
            &checkpoint,
            peer_budget,
            expected_crossing,
        ) {
            return Some(proof);
        }
    }
    None
}

/// Verifies a candidate [`BitcoinGenesisChainProof`] against the Mainnet checkpoint AND an
/// optional operational `expected_crossing` pin, returning the canonical shortest proof if valid
/// (`HI-29`). If `candidate` is `None`, attempts a live fetch via
/// [`try_fetch_mainnet_bitcoin_genesis_chain_with_expected_crossing`].
pub fn verify_or_fetch_with_expected_crossing(
    candidate: Option<&BitcoinGenesisChainProof>,
    now_unix: u64,
    expected_crossing: Option<&Hash32>,
) -> Option<BitcoinGenesisChainProof> {
    if let Some(proof) = candidate {
        let (_, crossing) = VerifiableGenesisBeacon::from_mainnet_bitcoin_chain_with_crossing(
            now_unix,
            proof,
            expected_crossing,
        )
        .ok()?;
        return Some(proof.canonical(&crossing));
    }
    try_fetch_mainnet_bitcoin_genesis_chain_with_expected_crossing(expected_crossing)
}

#[cfg(test)]
pub(super) fn fetch_from_single_btc_peer_with_deadline(
    peer_addr: SocketAddr,
    checkpoint: &BitcoinCheckpoint,
    max_duration: Duration,
) -> Option<BitcoinGenesisChainProof> {
    fetch_from_single_btc_peer_with_expected_crossing(peer_addr, checkpoint, max_duration, None)
}

pub(super) fn fetch_from_single_btc_peer_with_expected_crossing(
    peer_addr: SocketAddr,
    checkpoint: &BitcoinCheckpoint,
    max_duration: Duration,
    expected_crossing: Option<&Hash32>,
) -> Option<BitcoinGenesisChainProof> {
    if max_duration.is_zero() {
        return None;
    }
    let deadline = Instant::now() + max_duration;
    let connect_timeout = max_duration.min(Duration::from_secs(3));
    let mut stream = TcpStream::connect_timeout(&peer_addr, connect_timeout).ok()?;

    // Minimal 86-byte Bitcoin `version` handshake (`70016`, `NODE_NONE`, `relay = false`) with
    // per-connection cryptographic random nonce (`10 F-07`).
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(MAINNET_GENESIS_UNIX, |d| d.as_secs()) as i64;
    let mut nonce_bytes = [0u8; 8];
    xcr_crypto::os_random_fill(&mut nonce_bytes);
    let mut ver = Vec::with_capacity(86);
    ver.extend_from_slice(&70016i32.to_le_bytes()); // protocol version
    ver.extend_from_slice(&0u64.to_le_bytes()); // services
    ver.extend_from_slice(&now_unix.to_le_bytes()); // wall-clock timestamp
    ver.extend_from_slice(&[0u8; 26]); // addr_recv
    ver.extend_from_slice(&[0u8; 26]); // addr_from
    ver.extend_from_slice(&nonce_bytes); // random nonce
    ver.push(0); // empty user-agent var_str
    ver.extend_from_slice(&0i32.to_le_bytes()); // start_height
    ver.push(0); // relay = false
    write_btc_msg_deadline(&mut stream, b"version", &ver, deadline).ok()?;

    // Complete BOTH directions of the Bitcoin version/verack handshake regardless of peer
    // message ordering (a peer may send `verack` before `version`).
    let mut got_verack = false;
    let mut sent_verack = false;
    for _ in 0..32 {
        if Instant::now() >= deadline {
            return None;
        }
        let (cmd, payload) = read_btc_msg_deadline(&mut stream, deadline).ok()?;
        if btc_command_eq(&cmd, b"version") {
            write_btc_msg_deadline(&mut stream, b"verack", &[], deadline).ok()?;
            sent_verack = true;
        } else if btc_command_eq(&cmd, b"verack") {
            got_verack = true;
        } else if btc_command_eq(&cmd, b"ping") && payload.len() == 8 {
            let _ = write_btc_msg_deadline(&mut stream, b"pong", &payload, deadline);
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
    write_btc_msg_deadline(&mut stream, b"getheaders", &gh, deadline).ok()?;

    let max_wait_msgs = xcr_consensus::MAX_GENESIS_CHAIN_HEADERS.max(MAX_HEADERS_WAIT_MESSAGES);
    let mut headers_payload = None;
    for _ in 0..max_wait_msgs {
        if Instant::now() >= deadline {
            return None;
        }
        let (cmd, payload) = read_btc_msg_deadline(&mut stream, deadline).ok()?;
        if btc_command_eq(&cmd, b"headers") {
            headers_payload = Some(payload);
            break;
        } else if btc_command_eq(&cmd, b"ping") && payload.len() == 8 {
            let _ = write_btc_msg_deadline(&mut stream, b"pong", &payload, deadline);
        }
    }
    let candidate =
        genesis_chain_candidate_from_headers_reply(&headers_payload?, MAINNET_GENESIS_UNIX)?;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (_, crossing) = VerifiableGenesisBeacon::from_mainnet_bitcoin_chain_with_crossing(
        now_unix,
        &candidate,
        expected_crossing,
    )
    .ok()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn slowloris_trickle_peer_aborts_within_total_deadline_10_f07() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            // Drain client's `version` then trickle 1 byte every 35 ms forever (Slowloris attack!).
            let _ = read_btc_msg(&mut stream);
            for _ in 0..30 {
                if stream.write_all(&[BTC_MAINNET_MAGIC[0]]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(35));
            }
        });

        let cp = BitcoinCheckpoint {
            height: 900_000,
            header: [0u8; 80],
            period_start_time: 0,
        };
        let t0 = Instant::now();
        let res = fetch_from_single_btc_peer_with_deadline(addr, &cp, Duration::from_millis(160));
        assert!(res.is_none());
        assert!(
            t0.elapsed() < Duration::from_millis(600),
            "Slowloris peer must be aborted at total deadline, elapsed {:?}",
            t0.elapsed()
        );
        let _ = server.join();
    }

    #[test]
    fn oversized_btc_message_rejected_before_allocation_10_f07() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut hdr = [0u8; 24];
            hdr[0..4].copy_from_slice(&BTC_MAINNET_MAGIC);
            hdr[4..11].copy_from_slice(b"headers");
            // Advertise 4 MiB (> 256 KiB cap) without even sending payload!
            hdr[16..20].copy_from_slice(&(4 * 1024 * 1024u32).to_le_bytes());
            let _ = stream.write_all(&hdr);
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let err = read_btc_msg_deadline(&mut client, Instant::now() + Duration::from_secs(1))
            .expect_err("oversized 4 MiB message must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
    }

    #[test]
    fn exact_btc_command_matching_and_headers_loop_past_16_chatter_msgs_10_f07() {
        let mut exact = [0u8; 12];
        exact[..7].copy_from_slice(b"headers");
        assert!(btc_command_eq(&exact, b"headers"));
        let mut trailing_junk = exact;
        trailing_junk[7] = b'X';
        assert!(!btc_command_eq(&trailing_junk, b"headers"));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (pongs_tx, pongs_rx) = std::sync::mpsc::channel::<usize>();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let (cmd, _) = read_btc_msg(&mut stream).unwrap();
            assert!(btc_command_eq(&cmd, b"version"));
            write_btc_msg(&mut stream, b"version", &[0u8; 86]).unwrap();
            write_btc_msg(&mut stream, b"verack", &[]).unwrap();
            let (cmd2, _) = read_btc_msg(&mut stream).unwrap();
            assert!(btc_command_eq(&cmd2, b"verack"));
            let (cmd3, _) = read_btc_msg(&mut stream).unwrap();
            assert!(btc_command_eq(&cmd3, b"getheaders"));

            // Send 24 chatter messages (> legacy 16-msg limit!), including 2 pings, before `headers`.
            for i in 0..22u8 {
                write_btc_msg(&mut stream, b"inv", &[i; 8]).unwrap();
            }
            write_btc_msg(&mut stream, b"ping", &[0x11; 8]).unwrap();
            write_btc_msg(&mut stream, b"ping", &[0x22; 8]).unwrap();
            // Send an empty `headers` message (count = 0) so the client breaks cleanly after >16 msgs!
            write_btc_msg(&mut stream, b"headers", &[0u8]).unwrap();

            let mut pongs = 0usize;
            let deadline = Instant::now() + Duration::from_millis(400);
            while let Ok((c, _)) = read_btc_msg_deadline(&mut stream, deadline) {
                if btc_command_eq(&c, b"pong") {
                    pongs += 1;
                    if pongs == 2 {
                        break;
                    }
                }
            }
            let _ = pongs_tx.send(pongs);
        });

        let cp = BitcoinCheckpoint {
            height: 900_000,
            header: [0u8; 80],
            period_start_time: 0,
        };
        assert!(
            fetch_from_single_btc_peer_with_deadline(addr, &cp, Duration::from_secs(2)).is_none()
        );
        assert_eq!(
            pongs_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            2,
            "client must stay in headers loop past 16 chatter messages and answer both pings"
        );
        server.join().unwrap();
    }

    #[test]
    fn verify_or_fetch_with_expected_crossing_rejects_mismatched_pin_hi_29() {
        let dummy_chain = BitcoinGenesisChainProof::new(vec![[0u8; 80]; 7]).unwrap();
        let wrong_pin = Hash32([0xfe; 32]);
        assert!(
            verify_or_fetch_with_expected_crossing(
                Some(&dummy_chain),
                MAINNET_GENESIS_UNIX + 7_200,
                Some(&wrong_pin),
            )
            .is_none(),
            "mismatched expected_crossing pin must fail closed"
        );
    }
}
