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

//! Watch-only & treasury audit wallet operations (`xcrwatch1:` export/import, remote Merkle
//! light-proof balance corroboration, V2 stealth output scanning, and sanitized tax CSV export).

use std::io;
use std::net::SocketAddr;
use std::path::Path;

use xcr_crypto::domain_hash;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_primitives::{Address, Amount, EpochId, Hash32};
use xcr_sdk::{WatchOnlyDescriptor, WatchedStealthReceipt};
use xcr_state::{StateLeaf, verify_account_inclusion_proof};

use crate::node_rpc::{
    DEFAULT_RPC_TIMEOUT, cli_get_status, enforce_monotonic_root_pin, node_ip_class, rpc_call,
};
use crate::stealth::{StealthScanOptions, stream_stealth_outputs_since};
use crate::wallet_file::{WalletFile, cli_network, load_wallet_seed};

/// Aggregated read-only treasury audit report across an `Account` and its unspent private stealth
/// outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchAuditReport {
    pub account_address: Address,
    pub stealth_short_code: String,
    pub handle_hint: Option<String>,
    pub account_balance: Amount,
    pub account_nonce: u64,
    pub unspent_stealth_balance: Amount,
    pub total_balance: Amount,
    pub stealth_outputs: Vec<WatchedStealthReceipt>,
}

/// Exports a non-spending `xcrwatch1:...` descriptor URI for `wallet_path` on the active CLI
/// network, optionally embedding a trimmed lowercase `@name.xcr` handle hint.
pub fn cli_export_watch_descriptor(
    wallet_path: &WalletFile,
    handle_hint: Option<&str>,
) -> io::Result<String> {
    let mut seed = load_wallet_seed(wallet_path)?;
    let desc = WatchOnlyDescriptor::from_master_seed(&seed, handle_hint);
    xcr_sdk::wipe_bytes(&mut seed);
    Ok(desc.encode_uri())
}

/// In-memory seed variant of [`cli_export_watch_descriptor`].
pub fn cli_export_watch_descriptor_with_seed(seed: &[u8; 32], handle_hint: Option<&str>) -> String {
    WatchOnlyDescriptor::from_master_seed(seed, handle_hint).encode_uri()
}

/// Validates a `xcrwatch1:...` descriptor URI and persists it to `watch_file` (`XCRWCH01` header)
/// with owner-only file permissions.
pub fn cli_import_watch_descriptor(
    watch_file: &Path,
    descriptor_uri: &str,
) -> io::Result<WatchOnlyDescriptor> {
    let desc = WatchOnlyDescriptor::decode_uri(descriptor_uri)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    desc.save_watch_file(watch_file)?;
    Ok(desc)
}

fn query_remote_status_root(node_addr: SocketAddr) -> io::Result<(EpochId, Hash32, Amount)> {
    match cli_get_status(node_addr)? {
        NodeRpcResponse::Status {
            epoch,
            state_root,
            circulating_supply,
            ..
        }
        | NodeRpcResponse::NetworkTelemetry {
            epoch,
            state_root,
            circulating_supply,
            ..
        } => {
            if state_root == Hash32::ZERO {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SECURITY ALERT: remote node returned all-zero state_root",
                ));
            }
            Ok((epoch, state_root, circulating_supply))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected GetStatus reply: {other:?}"),
        )),
    }
}

fn verify_remote_root_pin_only(
    watch_file: &Path,
    desc: &WatchOnlyDescriptor,
    node_addr: SocketAddr,
) -> io::Result<(EpochId, Hash32, Amount)> {
    let mut vk_bytes = desc.stealth_view_key.to_bytes();
    let pin_key = domain_hash("XCR.WATCH_ONLY.ROOTPIN.V1", &[&vk_bytes]).0;
    xcr_sdk::wipe_bytes(&mut vk_bytes);

    let (epoch, state_root, max_supply) = query_remote_status_root(node_addr)?;
    enforce_monotonic_root_pin(
        watch_file,
        &pin_key,
        cli_network(),
        node_addr,
        epoch,
        state_root,
    )?;
    Ok((epoch, state_root, max_supply))
}

fn verify_remote_watch_balance(
    watch_file: &Path,
    desc: &WatchOnlyDescriptor,
    node_addr: SocketAddr,
) -> io::Result<(Amount, u64)> {
    let (_epoch, state_root, max_supply) =
        verify_remote_root_pin_only(watch_file, desc, node_addr)?;

    let resp = rpc_call(
        node_addr,
        &NodeRpcRequest::GetLightAccountProof {
            address: desc.account_address,
        },
        DEFAULT_RPC_TIMEOUT,
    )?;
    let NodeRpcResponse::LightAccountProof {
        found: true,
        authenticated_root,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        key_record_commitment,
        public_key,
        last_touched_epoch,
        inclusion_proof_bytes,
    } = resp
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote node reported registered Account without a valid LightAccountProof",
        ));
    };
    if authenticated_root != state_root {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "SECURITY ALERT: remote LightAccountProof root {authenticated_root} != status root {state_root}"
            ),
        ));
    }
    if balance > max_supply {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote LightAccountProof balance exceeds circulating_supply",
        ));
    }
    let leaf = StateLeaf {
        address: desc.account_address,
        public_key,
        balance,
        nonce,
        daily_limit,
        daily_spent,
        current_day,
        last_touched_epoch,
        key_record_commitment,
    };
    if !verify_account_inclusion_proof(&inclusion_proof_bytes, &leaf, &authenticated_root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SECURITY ALERT: remote node returned forged Account balance failing Merkle proof!",
        ));
    }
    Ok((balance, nonce))
}

/// Streams stealth announcements page-by-page (`O(1)` RAM, zero 16.77M truncation; `[S5-E3]`)
/// and collects ONLY outputs matching `desc`.
fn scan_watched_stealth_outputs_streaming(
    desc: &WatchOnlyDescriptor,
    node_addr: SocketAddr,
    options: &StealthScanOptions,
) -> io::Result<Vec<WatchedStealthReceipt>> {
    let mut owned = Vec::new();
    let mut seen_addrs = std::collections::HashSet::new();
    stream_stealth_outputs_since(node_addr, 0, options, DEFAULT_RPC_TIMEOUT, |batch| {
        let recs: Vec<xcr_sdk::AnnouncedStealthRecord> =
            batch.iter().map(|(_, rec)| rec.clone()).collect();
        for item in desc.scan_watched_outputs(&recs) {
            if seen_addrs.insert(item.one_time_address) {
                owned.push(item);
            }
        }
        Ok(())
    })?;
    Ok(owned)
}

/// Loads `watch_file`, queries the watched `Account` balance (enforcing Merkle `LightAccountProof`
/// verification when talking to a remote non-loopback RPC node), streams announced stealth
/// outputs page-by-page via compact headers (`[S5-E3]`, constant RAM), decrypts owned memos, and
/// computes `total_balance = account_balance + unspent_stealth_balance`.
pub fn cli_watch_audit_report(
    watch_file: &Path,
    node_addr: SocketAddr,
) -> io::Result<WatchAuditReport> {
    cli_watch_audit_report_with_options(watch_file, node_addr, &StealthScanOptions::default())
}

/// [`cli_watch_audit_report`] with explicit [`StealthScanOptions`] (birthday epoch / view-tag
/// filtering; `[S5-E3]`).
pub fn cli_watch_audit_report_with_options(
    watch_file: &Path,
    node_addr: SocketAddr,
    options: &StealthScanOptions,
) -> io::Result<WatchAuditReport> {
    let desc = WatchOnlyDescriptor::load_watch_file(watch_file)?;
    let (account_found, mut account_balance, mut account_nonce) = match rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount {
            address: desc.account_address,
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::AccountInfo {
            found: true,
            balance,
            nonce,
            ..
        } => (true, balance, nonce),
        NodeRpcResponse::AccountInfo { found: false, .. } => (false, Amount::ZERO, 0),
        NodeRpcResponse::Error(e) => return Err(io::Error::other(e)),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected GetAccount reply: {other:?}"),
            ));
        }
    };

    if node_ip_class(node_addr).is_some() {
        if !account_found {
            // A remote non-loopback node cannot prove account non-existence without a
            // non-inclusion Merkle proof; refuse to silently present unverified `found: false`
            // as a verified zero balance!
            let _ = verify_remote_root_pin_only(watch_file, &desc, node_addr)?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SECURITY ALERT: remote node reported account not found without a non-existence proof; refusing to report an unverified zero balance (query a trusted local node to confirm an unfunded account)",
            ));
        }
        let (verified_bal, verified_nonce) =
            verify_remote_watch_balance(watch_file, &desc, node_addr)?;
        account_balance = verified_bal;
        account_nonce = verified_nonce;
    }

    let stealth_outputs = scan_watched_stealth_outputs_streaming(&desc, node_addr, options)?;

    let mut unspent_stealth_balance = Amount::ZERO;
    for item in &stealth_outputs {
        unspent_stealth_balance = unspent_stealth_balance
            .checked_add(item.amount)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unspent stealth balance overflow",
                )
            })?;
    }
    let total_balance = account_balance
        .checked_add(unspent_stealth_balance)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "total watched treasury balance overflow",
            )
        })?;

    Ok(WatchAuditReport {
        account_address: desc.account_address,
        stealth_short_code: desc.stealth_short_code(),
        handle_hint: desc.handle_hint,
        account_balance,
        account_nonce,
        unspent_stealth_balance,
        total_balance,
        stealth_outputs,
    })
}

/// Sanitizes an arbitrary text cell for RFC-4180 CSV output and defuses spreadsheet formula
/// injection (`=`, `+`, `-`, `@`, fullwidth formula prefixes, and control characters).
pub fn sanitize_watch_csv_cell(s: &str) -> String {
    let single_line: String = s
        .chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = single_line.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let first = trimmed
        .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .chars()
        .next();
    let formula = matches!(
        first,
        Some('=' | '+' | '-' | '@' | '\u{ff1d}' | '\u{ff0b}' | '\u{ff0d}' | '\u{ff20}')
    );
    let defused = if formula {
        format!("'{trimmed}")
    } else {
        trimmed.to_owned()
    };
    if defused.contains([',', '"']) {
        format!("\"{}\"", defused.replace('"', "\"\""))
    } else {
        defused
    }
}

/// Formats a [`WatchAuditReport`] as a clean accounting/tax CSV
/// (`kind,address_or_output,amount_xcr,amount_bits,memo`) and returns `(csv_text, row_count)`.
pub fn format_watch_audit_tax_csv(report: &WatchAuditReport) -> (String, usize) {
    let mut csv = String::from("kind,address_or_output,amount_xcr,amount_bits,memo\n");
    let account_memo = report
        .handle_hint
        .as_deref()
        .map(sanitize_watch_csv_cell)
        .unwrap_or_default();
    csv.push_str(&format!(
        "account,{},{},{},{}\n",
        report.account_address.to_hex(),
        report.account_balance.to_decimal_string(),
        report.account_balance.bits(),
        account_memo,
    ));
    for out in &report.stealth_outputs {
        let memo_cell = out
            .memo
            .as_deref()
            .map(sanitize_watch_csv_cell)
            .unwrap_or_default();
        csv.push_str(&format!(
            "stealth_output,{},{},{},{}\n",
            out.one_time_address.to_hex(),
            out.amount.to_decimal_string(),
            out.amount.bits(),
            memo_cell,
        ));
    }
    let rows = 1 + report.stealth_outputs.len();
    (csv, rows)
}

/// Queries a live [`WatchAuditReport`] from `node_addr` and writes a sanitized accounting/tax CSV
/// (`kind,address_or_output,amount_xcr,amount_bits,memo`) to `csv_path`, returning the number of
/// exported rows.
pub fn cli_watch_export_tax_csv(
    watch_file: &Path,
    csv_path: &Path,
    node_addr: SocketAddr,
) -> io::Result<usize> {
    let report = cli_watch_audit_report(watch_file, node_addr)?;
    let (csv, rows) = format_watch_audit_tax_csv(&report);
    xcr_sdk::owner_only::write_owner_only_file(csv_path, csv.as_bytes())?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_file::save_wallet_seed;
    use std::fs;
    use std::time::Duration;
    use xcr_crypto::{derive_stealth_output_with_memo_key, seal_stealth_memo};
    use xcr_p2p::{ChannelTag, DatagramEndpoint};
    use xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT;

    #[test]
    fn watch_tax_csv_sanitizes_formula_injection_and_commas() {
        let report = WatchAuditReport {
            account_address: Address::from_bytes([0x11; 32]),
            stealth_short_code: String::from("xcrsid1_test"),
            handle_hint: Some(String::from("@treasury.xcr")),
            account_balance: Amount::from_credits(500).unwrap(),
            account_nonce: 4,
            unspent_stealth_balance: Amount::from_bits(
                12 * xcr_primitives::BITS_PER_CREDIT + xcr_primitives::BITS_PER_CREDIT / 2,
            ),
            total_balance: Amount::from_bits(
                512 * xcr_primitives::BITS_PER_CREDIT + xcr_primitives::BITS_PER_CREDIT / 2,
            ),
            stealth_outputs: vec![WatchedStealthReceipt {
                one_time_address: Address::from_bytes([0x22; 32]),
                amount: Amount::from_bits(
                    12 * xcr_primitives::BITS_PER_CREDIT + xcr_primitives::BITS_PER_CREDIT / 2,
                ),
                view_tag: 0x07,
                stealth_tweak: [0x33; 32],
                memo: Some(String::from("=CMD|' /C calc'!A0, \"Invoice #9\"")),
            }],
        };

        let (csv, rows) = format_watch_audit_tax_csv(&report);
        assert_eq!(rows, 2);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "kind,address_or_output,amount_xcr,amount_bits,memo"
        );
        assert!(lines[1].starts_with("account,11111111"));
        assert!(lines[1].ends_with(",500.000000000000,500000000000000,'@treasury.xcr"));
        assert!(lines[2].starts_with("stealth_output,22222222"));
        assert!(lines[2].ends_with(
            ",12.500000000000,12500000000000,\"'=CMD|' /C calc'!A0, \"\"Invoice #9\"\"\""
        ));
    }

    #[test]
    fn export_import_and_live_watch_audit_report_over_rpc() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_wallet_watch_audit_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let wallet_file = WalletFile::new(dir.join("treasury.wallet"));
        let watch_file = dir.join("treasury.watch");
        let csv_file = dir.join("audit.csv");
        let master_seed = xcr_sdk::new_master_seed();
        save_wallet_seed(&wallet_file, &master_seed).unwrap();

        let uri = cli_export_watch_descriptor(&wallet_file, Some("@CoreTreasury.xcr")).unwrap();
        let imported = cli_import_watch_descriptor(&watch_file, &uri).unwrap();
        assert_eq!(imported.handle_hint.as_deref(), Some("@coretreasury.xcr"));

        let (stealth_out, _tweak, memo_key) =
            derive_stealth_output_with_memo_key(&imported.stealth_meta_address(), &[0x61; 32])
                .unwrap();
        let enc_memo = seal_stealth_memo(&memo_key, "Ecosystem Grant #7");

        let expected_addr = imported.account_address;
        let mut ep = DatagramEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            0x7719_0001,
            Duration::from_millis(150),
        )
        .unwrap();
        let node_addr = ep.local_addr();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = stop.clone();

        let server = std::thread::spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                if pkt.frame.channel != ChannelTag::ClientRpcRequest {
                    continue;
                }
                let Some(req) = NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                let resp = match req {
                    NodeRpcRequest::GetAccount { address } => {
                        assert_eq!(address, expected_addr);
                        NodeRpcResponse::AccountInfo {
                            found: true,
                            balance: Amount::from_credits(250).unwrap(),
                            nonce: 9,
                            daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
                        }
                    }
                    NodeRpcRequest::GetStealthHeadersSince { since_seq, .. } => {
                        let all = [xcr_p2p::rpc::CompactStealthHeaderWire {
                            seq: 0,
                            view_tag: stealth_out.view_tag,
                            pq_view_tag: stealth_out.view_tag,
                            epoch_hint: 5,
                            short_digest: [
                                stealth_out.one_time_address.0[0],
                                stealth_out.one_time_address.0[1],
                            ],
                        }];
                        let start = (since_seq as usize).min(all.len());
                        NodeRpcResponse::StealthHeadersSince {
                            headers: all[start..].to_vec(),
                            next_seq: all.len() as u64,
                            total_seq: all.len() as u64,
                            has_more: false,
                        }
                    }
                    NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs } => {
                        let rec = (
                            stealth_out.one_time_address,
                            Amount::from_credits(45).unwrap(),
                            stealth_out.ephemeral_pub,
                            stealth_out.view_tag,
                            enc_memo.clone(),
                            stealth_out.kem_ciphertext.clone(),
                            stealth_out.janus_tag,
                            stealth_out.out_ciphertext.clone(),
                        );
                        let records = seqs
                            .into_iter()
                            .filter(|&s| s == 0)
                            .map(|s| (s, rec.clone()))
                            .collect();
                        NodeRpcResponse::StealthAnnouncementsBySeq { records }
                    }
                    other => panic!("unexpected RPC request: {other:?}"),
                };
                ep.send_1rtt_raw(src, ChannelTag::ClientRpcResponse, &resp.encode())
                    .unwrap();
            }
        });

        let report = cli_watch_audit_report(&watch_file, node_addr).unwrap();
        assert_eq!(report.account_address, expected_addr);
        assert_eq!(report.account_balance, Amount::from_credits(250).unwrap());
        assert_eq!(report.account_nonce, 9);
        assert_eq!(
            report.unspent_stealth_balance,
            Amount::from_credits(45).unwrap()
        );
        assert_eq!(report.total_balance, Amount::from_credits(295).unwrap());
        assert_eq!(report.stealth_outputs.len(), 1);
        assert_eq!(
            report.stealth_outputs[0].memo.as_deref(),
            Some("Ecosystem Grant #7")
        );

        let rows = cli_watch_export_tax_csv(&watch_file, &csv_file, node_addr).unwrap();
        assert_eq!(rows, 2);
        assert!(xcr_sdk::owner_only::is_owner_only(&csv_file));
        let csv_bytes = xcr_sdk::owner_only::read_owner_only_file(&csv_file).unwrap();
        let csv_text = String::from_utf8(csv_bytes).unwrap();
        assert!(csv_text.contains("Ecosystem Grant #7"));
        assert!(csv_text.contains("250.000000000000"));
        assert!(csv_text.contains("45.000000000000"));

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server.join();
        let _ = fs::remove_dir_all(&dir);
    }
}
