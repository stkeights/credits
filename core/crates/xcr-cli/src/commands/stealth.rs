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

//! The private receiving address and scanning for payments to it.

use std::fs;
use std::io;
use std::path::Path;

use xcr_cli::{
    cli_reannounce_stealth_output, cli_scan_and_claim_stealth_v2_with_options,
    cli_send_direct_stealth_transfer, cli_sidecar_path_for_role,
    pq_wallet::load_wallet_birthday_epoch,
    stealth::{StealthScanOptions, reset_stealth_cursor},
};
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, Hash32};
use xcr_sdk::{hex_decode, sanitize_terminal_text};

use crate::{CliOpts, clean_term, fail};

/// Formats a `scan` / `claim-stealth` output line with terminal escape & BiDi sanitization (`H6`).
pub(crate) fn format_stealth_match_line(
    ot_addr: &Address,
    amt: Amount,
    claimed: bool,
    new_bal: Amount,
    dec_memo: Option<&str>,
) -> String {
    let memo_tag = dec_memo
        .map(|m| format!(" | Memo: \"{}\"", sanitize_terminal_text(m)))
        .unwrap_or_default();
    if claimed {
        format!(
            "  [CLAIMED] {ot_addr} -> +{} (New Pocket Balance: {}){memo_tag}",
            amt.format_symbolic(),
            new_bal.format_symbolic()
        )
    } else {
        format!(
            "  [UNCLAIMED] {ot_addr} : {}{memo_tag} (run `claim-stealth` to sweep into Pocket)",
            amt.format_symbolic()
        )
    }
}

/// Decodes hex bytes either inline (`deadbeef...`) or from `@<path>` (reading text/hex).
pub(crate) fn decode_hex_or_file(spec: &str, label: &str) -> Result<Vec<u8>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let hex_str = if let Some(path) = trimmed.strip_prefix('@') {
        fs::read_to_string(path)
            .map_err(|e| format!("could not read {label} file `{path}`: {e}"))?
    } else {
        trimmed.to_owned()
    };
    let clean: String = hex_str.chars().filter(|c| !c.is_whitespace()).collect();
    hex_decode(&clean).ok_or_else(|| format!("{label} must be valid hexadecimal bytes"))
}

/// `xcr-cli stealth-address [--v4]`: prints the wallet's V3 stealth receiving URI (or Year-80/150
/// `ML-KEM-1024 + SHAKE256 + SLH-DSA-256s` V4 stealth receiving URI with `--v4`, `[S5-E3]`).
pub(crate) fn cmd_stealth_address(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("stealth-address failed: {e}")));
    let account_addr = unlocked.account_address(opts.wallet_path.path());
    if opts.use_v4 {
        let kp = xcr_sdk::stealth_keypair_v4(unlocked.network_seed());
        let meta = kp.meta_address();
        let uri = xcr_crypto::format_private_address(&meta.to_bytes());
        let vk = xcr_sdk::stealth_view_key_v4(unlocked.network_seed());
        let _ = vk;
        println!("Wallet File       : {}", opts.wallet_path.display());
        println!("Pocket Address    : {account_addr}");
        println!(
            "Stealth Version   : V4 (KEM suite 0x{:02x} ML-KEM-1024 + SHAKE256 + SLH-DSA-256s)",
            meta.scan_kem_ek.suite as u8
        );
        println!("PQ Spend Root     : {}", Hash32(meta.pq_spend_root));
        println!(
            "KEM Encap Key Len : {} bytes",
            meta.scan_kem_ek.payload.len()
        );
        println!("Stealth URI (V4)  : {uri}");
        return;
    }
    let stealth_uri = xcr_sdk::stealth_keypair(unlocked.network_seed())
        .meta_address()
        .to_uri();
    println!("Wallet File    : {}", opts.wallet_path.display());
    println!("Pocket Address : {account_addr}");
    println!("Stealth URI    : {stealth_uri}");
}

/// Resets stealth scan cursor/pending sidecars strictly inside the unlocked slot's scope (`HI-30`):
/// - Real sessions (`Alone` / `Guarded`) reset primary `.stealthcursor` & `.stealthpending`.
/// - Duress decoy sessions (`SlotRole::Decoy`) ONLY reset their isolated decoy scratch scope and
///   NEVER touch or wipe the primary wallet's `.stealthcursor` or `.stealthpending`.
pub(crate) fn reset_stealth_cursor_for_role(
    wallet_path: &Path,
    net_seed: &[u8; 32],
    role: xcr_sdk::SlotRole,
) -> io::Result<()> {
    if !role.is_decoy() {
        return reset_stealth_cursor(wallet_path);
    }
    for ext in ["stealthcursor", "stealthpending"] {
        let p = cli_sidecar_path_for_role(wallet_path, net_seed, role, ext);
        match fs::remove_file(p) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Formats a clear multi-window pagination summary header for `scan` / `claim-stealth` (`MD-17`).
pub(crate) fn format_scan_summary_header(scanned: usize, owned: usize, has_more: bool) -> String {
    if has_more {
        format!(
            "Scanned {scanned} stealth headers/outputs ({owned} owned by wallet; has_more=true — more pages remain):"
        )
    } else {
        format!(
            "Scanned {scanned} stealth headers/outputs ({owned} owned by wallet; caught up, has_more=false):"
        )
    }
}

/// Detects when a multi-window stealth scan hit `MAX_STEALTH_SCAN_WINDOWS` with `has_more=true`
/// (`MD-17`) and formats actionable resume guidance (cursor progress was already persisted).
pub(crate) fn format_scan_ceiling_error(
    cmd: &str,
    wallet_display: &str,
    err: &io::Error,
) -> Option<String> {
    let msg = err.to_string();
    if msg.contains("MAX_STEALTH_SCAN_WINDOWS") || msg.contains("has_more") {
        Some(format!(
            "{cmd} reached bounded multi-window stealth scan ceiling (has_more=true): {msg}. Partial scan cursor progress was saved — re-run `xcr-cli {cmd} --wallet {wallet_display}` to continue scanning remaining stealth outputs."
        ))
    } else {
        None
    }
}

/// `xcr-cli scan` / `xcr-cli claim-stealth` (supports `--birthday-epoch`, `--view-tag`,
/// `--pq-view-tag`, `--reset-cursor`, multi-window pagination surfacing, and multi-peer failover,
/// `[S5-E3]`, `[S5-H6]`, `HI-30`, `MD-17`).
pub(crate) fn cmd_scan(opts: &CliOpts) {
    let cmd = opts.cmd.as_str();
    let do_claim = cmd == "claim-stealth";
    // `HI-30`: Always unlock FIRST so `--reset-cursor` under a duress decoy PIN NEVER resets or
    // wipes the primary wallet's `.stealthcursor` / `.stealthpending` sidecars!
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("{cmd} failed: {e}")));
    if opts.reset_cursor {
        if let Err(e) = reset_stealth_cursor_for_role(
            opts.wallet_path.path(),
            unlocked.network_seed(),
            unlocked.role(),
        ) {
            fail(&format!("{cmd} failed resetting stealth cursor: {e}"));
        }
        println!(
            "Reset stealth scan cursor for {} — rescanning from genesis/birthday.",
            opts.wallet_path.display()
        );
    }
    let birthday_epoch = opts.birthday_epoch.or_else(|| {
        load_wallet_birthday_epoch(&opts.wallet_path)
            .ok()
            .flatten()
            .map(|(ep, _)| ep)
    });
    let scan_opts = StealthScanOptions {
        birthday_epoch,
        view_tag_filter: opts.view_tag_filter,
        pq_view_tag_filter: opts.pq_view_tag_filter,
        ..StealthScanOptions::default()
    };
    match opts.call_rpc(|peer| {
        cli_scan_and_claim_stealth_v2_with_options(&opts.wallet_path, peer, do_claim, &scan_opts)
    }) {
        Ok((scanned, matches)) => {
            // `cli_scan_and_claim_stealth_v2_with_options` streams across all `has_more` windows
            // up to `MAX_STEALTH_SCAN_WINDOWS` and returns `Err(InvalidData)` if `has_more` is
            // still true at the ceiling; `Ok(...)` proves `has_more == false`.
            println!(
                "{}",
                format_scan_summary_header(scanned, matches.len(), false)
            );
            for (ot_addr, amt, claimed, new_bal, dec_memo) in matches {
                println!(
                    "{}",
                    format_stealth_match_line(&ot_addr, amt, claimed, new_bal, dec_memo.as_deref())
                );
            }
        }
        Err(e) => {
            let wallet_disp = opts.wallet_path.display().to_string();
            if let Some(ceiling_msg) = format_scan_ceiling_error(cmd, &wallet_disp, &e) {
                fail(&ceiling_msg);
            }
            fail(&format!("{cmd} failed: {e}"));
        }
    }
}

/// `xcr-cli reannounce-stealth --output-hex <HEX|@FILE> [--memo-hex <HEX|@FILE>]`:
/// explicitly re-announces a previously derived V3 stealth output (`AnnounceStealthOutputV3`,
/// `[S5-H6]`) when the original announcement was missed by a node.
pub(crate) fn cmd_reannounce_stealth(opts: &CliOpts) {
    if opts.output_hex.trim().is_empty() {
        fail("pass `--output-hex <HEX|@FILE>` with the serialized V3 stealth output bytes");
    }
    let output_bytes = decode_hex_or_file(&opts.output_hex, "--output-hex")
        .unwrap_or_else(|e| fail(&format!("reannounce-stealth failed: {e}")));
    let memo_bytes = decode_hex_or_file(&opts.memo_hex, "--memo-hex")
        .unwrap_or_else(|e| fail(&format!("reannounce-stealth failed: {e}")));
    match opts.call_rpc(|peer| {
        cli_reannounce_stealth_output(peer, output_bytes.clone(), memo_bytes.clone())
    }) {
        Ok(()) => println!(
            "Re-announced V3 stealth output ({} bytes, {} memo bytes) — node confirmed AckStealthAnnounce.",
            output_bytes.len(),
            memo_bytes.len()
        ),
        Err(e) => fail(&format!("reannounce-stealth failed: {e}")),
    }
}

/// `xcr-cli direct-stealth --to <recipient> --amount <XCR> [--memo TEXT]` (`IFR-10`):
/// spends a received stealth output directly to a recipient stealth output without touching any
/// public `Account` balance.
pub(crate) fn cmd_direct_stealth(opts: &CliOpts) {
    let recipient = opts.require_recipient();
    let amount = opts.require_amount();
    match opts.call_rpc(|peer| {
        cli_send_direct_stealth_transfer(
            &opts.wallet_path,
            recipient,
            amount,
            &opts.memo,
            None,
            peer,
        )
    }) {
        Ok(NodeRpcResponse::FastPayReceipt {
            accepted,
            tx_id,
            finality_latency_ms,
            fee_worker,
            fee_burned,
            new_state_root,
            message,
        }) => {
            println!("Direct Stealth  : {accepted} ({})", clean_term(&message));
            println!("Tx ID           : {tx_id}");
            println!("Finality        : {finality_latency_ms} ms (0 public account link)");
            println!("Fee Split       : worker={fee_worker} | burned={fee_burned}");
            println!("WAL State Root  : {new_state_root}");
            if !accepted {
                std::process::exit(1);
            }
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("direct-stealth failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_hex_or_file_handles_inline_whitespace_and_at_files() {
        assert_eq!(
            decode_hex_or_file("de ad\nbe ef", "test").unwrap(),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert!(decode_hex_or_file("zz", "test").is_err());

        let path =
            std::env::temp_dir().join(format!("xcr_reannounce_hex_{}.txt", std::process::id()));
        fs::write(&path, "01 02 03 04\n").unwrap();
        let spec = format!("@{}", path.display());
        assert_eq!(decode_hex_or_file(&spec, "test").unwrap(), vec![1, 2, 3, 4]);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn stealth_match_line_sanitizes_terminal_escapes_and_bidi_in_memo() {
        let addr = Address::from_bytes([0x11; 32]);
        let amt = Amount::from_credits(3).unwrap();
        let bal = Amount::from_credits(10).unwrap();
        let poisoned = "invoice \x1b[31m#42\x1b[0m \x1b]8;;https://evil.example\x07link\x1b]8;;\x07 \u{202E}999\r\nSPOOF";
        let claimed = format_stealth_match_line(&addr, amt, true, bal, Some(poisoned));
        assert!(!claimed.contains('\x1b'));
        assert!(!claimed.contains('\x07'));
        assert!(!claimed.contains('\u{202E}'));
        assert!(!claimed.contains('\n'));
        assert!(!claimed.contains('\r'));
        assert!(claimed.contains("Memo: \"invoice #42 link 999SPOOF\""));

        let unclaimed = format_stealth_match_line(&addr, amt, false, Amount::ZERO, Some(poisoned));
        assert!(!unclaimed.contains('\x1b'));
        assert!(!unclaimed.contains('\u{202E}'));
        assert!(unclaimed.contains("Memo: \"invoice #42 link 999SPOOF\""));
    }

    #[test]
    fn hi30_reset_stealth_cursor_for_role_preserves_primary_sidecars_under_decoy() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_hi30_stealth_reset_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet = dir.join("owner.wallet");
        let real_seed = [0x71u8; 32];
        let decoy_seed = [0x72u8; 32];

        let primary_cursor = xcr_cli::stealth_cursor_path(&wallet);
        let primary_pending = xcr_cli::stealth_pending_path(&wallet);
        xcr_secrets::write_owner_only_file(&primary_cursor, b"primary-cursor").unwrap();
        xcr_secrets::write_owner_only_file(&primary_pending, b"primary-pending").unwrap();

        let decoy_cursor = cli_sidecar_path_for_role(
            &wallet,
            &decoy_seed,
            xcr_sdk::SlotRole::Decoy,
            "stealthcursor",
        );
        xcr_secrets::write_owner_only_file(&decoy_cursor, b"decoy-cursor").unwrap();

        // Decoy reset MUST remove ONLY decoy scratch cursor and NEVER touch primary cursor/pending!
        reset_stealth_cursor_for_role(&wallet, &decoy_seed, xcr_sdk::SlotRole::Decoy).unwrap();
        assert!(
            primary_cursor.exists(),
            "HI-30: decoy --reset-cursor MUST NOT wipe primary .stealthcursor"
        );
        assert!(
            primary_pending.exists(),
            "HI-30: decoy --reset-cursor MUST NOT wipe primary .stealthpending"
        );
        assert!(!decoy_cursor.exists());

        // Primary reset removes primary cursor & pending cleanly.
        reset_stealth_cursor_for_role(&wallet, &real_seed, xcr_sdk::SlotRole::Guarded).unwrap();
        assert!(!primary_cursor.exists());
        assert!(!primary_pending.exists());

        if let Some(p) = decoy_cursor.parent() {
            let _ = fs::remove_dir_all(p);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn md17_scan_pagination_surfaces_has_more_and_bounded_ceiling_errors() {
        let done = format_scan_summary_header(128, 2, false);
        assert!(done.contains("has_more=false"), "{done}");
        assert!(done.contains("caught up"), "{done}");

        let more = format_scan_summary_header(16_777_216, 1, true);
        assert!(more.contains("has_more=true"), "{more}");

        let ceiling_err = io::Error::new(
            io::ErrorKind::InvalidData,
            "stealth scan reached MAX_STEALTH_SCAN_WINDOWS (64) with has_more still true at seq 1073741824; refusing silent truncation",
        );
        let msg = format_scan_ceiling_error("scan", "./credit.wallet", &ceiling_err)
            .expect("ceiling error must be detected");
        assert!(msg.contains("has_more=true"), "{msg}");
        assert!(
            msg.contains("re-run `xcr-cli scan --wallet ./credit.wallet`"),
            "{msg}"
        );

        let unrelated = io::Error::new(io::ErrorKind::TimedOut, "peer timed out");
        assert!(format_scan_ceiling_error("scan", "./credit.wallet", &unrelated).is_none());
    }
}
