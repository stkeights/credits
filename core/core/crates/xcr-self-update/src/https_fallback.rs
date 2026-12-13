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

//! The HTTPS fallback for a release binary that no peer serves: `curl` runs on a worker thread
//! and hands the bytes back over a channel, so the node's event loop, which also runs
//! consensus, never waits on a download. What comes back is checked against the signed
//! manifest (length, SHA-256, chunk root) like any swarm download before it is staged.

use std::ffi::OsString;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use super::*;

/// The longest one fallback download may take.
const HTTPS_FETCH_MAX_SECS: &str = "30";

fn ipv4_is_non_public(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0
        // RFC 6598 Carrier-Grade NAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

fn ipv6_is_non_public(ip: &Ipv6Addr) -> bool {
    let seg = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
        return ipv4_is_non_public(&v4);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fe80::/10 link-local
        || (seg[0] & 0xffc0) == 0xfe80
        // fc00::/7 unique-local
        || (seg[0] & 0xfe00) == 0xfc00
}

fn port_is_valid(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// Whether the node may fetch `url`: `https://` over a public host, with no spaces, control
/// characters, userinfo, globbing exploits, loopback (`localhost`, `127.0.0.0/8`, `[::1]`),
/// `.local` mDNS names, RFC1918 private addresses (`10/8`, `172.16/12`, `192.168/16`), or
/// link-local / cloud-metadata addresses (`169.254/16`, `[fe80::/10]`).
pub(super) fn https_url_is_acceptable(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
        || rest.contains('\\')
    {
        return false;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return false;
    }

    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip6_str, after_close)) = after_open.split_once(']') else {
            return false;
        };
        if ip6_str.is_empty() || ip6_str.contains('%') {
            return false;
        }
        if !after_close.is_empty() {
            let Some(port) = after_close.strip_prefix(':') else {
                return false;
            };
            if !port_is_valid(port) {
                return false;
            }
        }
        let Ok(ip6) = ip6_str.parse::<Ipv6Addr>() else {
            return false;
        };
        return !ipv6_is_non_public(&ip6);
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(port) = port_opt
        && !port_is_valid(port)
    {
        return false;
    }
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }

    let lower = host.to_ascii_lowercase();
    if !lower.contains('.')
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "local"
        || lower.ends_with(".local")
    {
        return false;
    }

    let last_label = lower.rsplit('.').next().unwrap_or("");
    if last_label
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_digit())
    {
        // Numeric TLD implies an IPv4 literal (rejecting octal/hex/short-form IPv4 tricks).
        let Ok(ip4) = lower.parse::<Ipv4Addr>() else {
            return false;
        };
        if lower
            .split('.')
            .any(|seg| seg.len() > 1 && seg.starts_with('0'))
        {
            return false;
        }
        return !ipv4_is_non_public(&ip4);
    }
    if let Ok(ip4) = lower.parse::<Ipv4Addr>() {
        return !ipv4_is_non_public(&ip4);
    }
    true
}

/// One fallback download running on its worker thread.
pub(super) struct HttpsFetch {
    result: Receiver<Result<Vec<u8>, String>>,
}

impl HttpsFetch {
    /// Starts fetching `url` (at most `max_bytes`) into `tmp` with `curl` (the program named by
    /// `curl`) on a new thread. Returns at once.
    pub(super) fn start(
        curl: OsString,
        url: String,
        tmp: PathBuf,
        max_bytes: u64,
    ) -> io::Result<Self> {
        let (tx, result) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("xcr-update-https".to_owned())
            .spawn(move || {
                let out = fetch(&curl, &url, &tmp, max_bytes);
                let _ = fs::remove_file(&tmp);
                let _ = tx.send(out);
            })?;
        Ok(Self { result })
    }

    /// The download's outcome once it has finished; `None` while it is still running. Never
    /// blocks.
    pub(super) fn poll(&self) -> Option<Result<Vec<u8>, String>> {
        match self.result.try_recv() {
            Ok(out) => Some(out),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err("the download thread stopped".to_owned())),
        }
    }
}

pub(super) const CURL_SAFE_HTTPS_FLAGS: [&str; 11] = [
    "--proto",
    "=https",
    "--proto-redir",
    "=https",
    "--tlsv1.2",
    "--max-redirs",
    "0",
    "--globoff",
    "-fsS",
    "--max-time",
    HTTPS_FETCH_MAX_SECS,
];

fn fetch(curl: &OsString, url: &str, tmp: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    if !https_url_is_acceptable(url) {
        return Err("refused unacceptable HTTPS fallback URL".to_owned());
    }
    crate::binary_swap::ensure_not_symlink(tmp)
        .map_err(|e| format!("refused unsafe download temp path: {e}"))?;
    let status = Command::new(curl)
        .args(CURL_SAFE_HTTPS_FLAGS)
        .arg("--max-filesize")
        .arg(max_bytes.to_string())
        .arg("-o")
        .arg(tmp)
        .arg("--")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("could not run curl: {e}"))?;
    if !status.success() {
        return Err(format!("curl failed: {status}"));
    }
    let bytes =
        crate::binary_swap::read_regular_bytes(tmp).map_err(|e| format!("read download: {e}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err("the download is larger than the signed binary".to_owned());
    }
    Ok(bytes)
}
