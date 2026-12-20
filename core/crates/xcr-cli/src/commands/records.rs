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

//! History, tax export, inspection and watching an address.

use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use xcr_cli::{
    StealthScanMatchV2, cli_inspect_query, cli_scan_and_claim_stealth_v2_since, cli_sidecar_path,
    stealth_cursor_path,
};
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount};
use xcr_sdk::{ActivityEntry, EncryptedActivityLog, SlotRole, sanitize_terminal_text};
use xcr_secrets::{read_owner_only_file, write_owner_only_file};

use crate::{CliOpts, clean_term, fail};

const STEALTH_CURSOR_MAGIC: [u8; 8] = *b"XCRSCUR1";
const STEALTH_CURSOR_BYTES: usize = 8 + 32 + 8;

const WATCH_BASE_INTERVAL_MS: u64 = 2_500;
const WATCH_IDLE_MAX_MS: u64 = 30_000;
const WATCH_ERROR_MAX_MS: u64 = 60_000;

/// Formats one history line with terminal escape / BiDi sanitization (`H6`).
pub(crate) fn format_history_line(idx: usize, e: &ActivityEntry) -> String {
    let kind = sanitize_terminal_text(&e.kind);
    let reference = sanitize_terminal_text(&e.reference);
    let note = if e.memo.is_empty() {
        String::new()
    } else {
        format!(" | \"{}\"", sanitize_terminal_text(&e.memo))
    };
    format!(
        "  {:>2}. [{:<11}] {:<18} | ref={}{}",
        idx + 1,
        kind,
        e.amount.format_symbolic(),
        reference,
        note
    )
}

/// Formats one `watch` auto-swept stealth payment line with terminal sanitization (`H6`).
pub(crate) fn format_watch_claim_line(
    ot_addr: &Address,
    amt: Amount,
    new_bal: Amount,
    dec_memo: Option<&str>,
) -> String {
    let m = dec_memo
        .map(|s| format!(" | Memo: \"{}\"", sanitize_terminal_text(s)))
        .unwrap_or_default();
    format!(
        "  [AUTO-SWEPT] {ot_addr} -> +{} (Pocket: {}){m}",
        amt.format_symbolic(),
        new_bal.format_symbolic()
    )
}

/// `xcr-cli tax-export`.
pub(crate) fn cmd_tax_export(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("tax-export failed: {e}")));
    let entries = if unlocked.role().is_decoy() {
        Vec::new()
    } else {
        EncryptedActivityLog::load(
            &cli_sidecar_path(opts.wallet_path.path(), "history"),
            unlocked.network_seed(),
        )
        .entries()
        .to_vec()
    };
    let csv = xcr_sdk::tax_csv(&entries, opts.tax_year);
    let rows = csv.lines().count().saturating_sub(1);
    let path = opts.out_path.clone().unwrap_or_else(|| {
        PathBuf::from(match opts.tax_year {
            Some(y) => format!("./credits-tax-{y}.csv"),
            None => "./credits-tax.csv".to_string(),
        })
    });
    if let Err(e) = write_owner_only_file(&path, csv.as_bytes()) {
        fail(&format!("couldn't write {}: {e}", path.display()));
    }
    println!(
        "Wrote {rows} payment{} to {}. Built on this computer from your encrypted history; nothing was sent anywhere.",
        if rows == 1 { "" } else { "s" },
        path.display()
    );
    println!("Money out is negative. Dates are UTC. Check your local rules for how to report it.");
}

/// `xcr-cli history`.
pub(crate) fn cmd_history(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("history read failed: {e}")));
    let entries = if unlocked.role().is_decoy() {
        Vec::new()
    } else {
        EncryptedActivityLog::load(
            &cli_sidecar_path(opts.wallet_path.path(), "history"),
            unlocked.network_seed(),
        )
        .entries()
        .to_vec()
    };
    println!(
        "Encrypted Activity History for {} ({} entries):",
        opts.wallet_path.display(),
        entries.len()
    );
    for (idx, e) in entries.iter().enumerate() {
        println!("{}", format_history_line(idx, e));
    }
}

/// `xcr-cli inspect`.
pub(crate) fn cmd_inspect(opts: &CliOpts) {
    let query_arg = opts.query_arg.clone();
    if query_arg.trim().is_empty() {
        fail("pass `--query <address:... | tx_id_hex>`");
    }
    match opts.call_with_failover(|peer| cli_inspect_query(peer, &query_arg)) {
        Ok((
            _peer,
            (
                NodeRpcResponse::InspectResult {
                    kind: 1,
                    target_hex,
                    balance,
                    nonce,
                    daily_limit,
                    daily_spent,
                    current_day,
                    epoch,
                    authenticated_root,
                    inclusion_proof_bytes,
                    ..
                },
                merkle_ok,
            ),
        )) => {
            let target_hex = clean_term(&target_hex);
            println!("Inspect Type       : Pocket Account ({target_hex})");
            println!("Balance            : {}", balance.format_symbolic());
            println!("Nonce              : {nonce} (Epoch {})", epoch.0);
            println!(
                "Daily Limit        : {} ({} spent on day {current_day})",
                daily_limit.format_symbolic(),
                daily_spent.format_symbolic()
            );
            println!(
                "Merkle Inclusion   : verified={merkle_ok} ({} bytes, root {authenticated_root})",
                inclusion_proof_bytes.len()
            );
        }
        Ok((
            _peer,
            (
                NodeRpcResponse::InspectResult {
                    kind: 2,
                    target_hex,
                    epoch,
                    authenticated_root,
                    ..
                },
                _,
            ),
        )) => {
            let target_hex = clean_term(&target_hex);
            println!("Inspect Type       : 1-RTT Finalized Transaction");
            println!("Tx ID              : {target_hex}");
            println!("Node Epoch         : {}", epoch.0);
            println!("WAL State Root     : {authenticated_root}");
        }
        Ok((peer, _)) => fail(&format!("`{}` not found on {peer}", clean_term(&query_arg))),
        Err(e) => fail(&format!("inspect RPC failed: {e}")),
    }
}

fn load_persisted_watch_cursor(wallet_path: &Path, account_addr: &Address) -> u64 {
    let Ok(bytes) = read_owner_only_file(&stealth_cursor_path(wallet_path)) else {
        return 0;
    };
    if bytes.len() != STEALTH_CURSOR_BYTES || bytes[..8] != STEALTH_CURSOR_MAGIC {
        return 0;
    }
    if &bytes[8..40] != account_addr.as_bytes() {
        return 0;
    }
    u64::from_le_bytes(bytes[40..48].try_into().expect("8 bytes"))
}

fn save_persisted_watch_cursor(wallet_path: &Path, account_addr: &Address, next_seq: u64) {
    let mut buf = [0u8; STEALTH_CURSOR_BYTES];
    buf[..8].copy_from_slice(&STEALTH_CURSOR_MAGIC);
    buf[8..40].copy_from_slice(account_addr.as_bytes());
    buf[40..48].copy_from_slice(&next_seq.to_le_bytes());
    let _ = write_owner_only_file(&stealth_cursor_path(wallet_path), &buf);
}

/// Cursor and jittered exponential backoff state for `xcr-cli watch` (`C3`).
#[derive(Clone, Debug)]
pub(crate) struct WatchPollState {
    pub cursor: u64,
    pub idle_streak: u32,
    pub error_streak: u32,
}

impl WatchPollState {
    pub(crate) fn new(initial_cursor: u64) -> Self {
        Self {
            cursor: initial_cursor,
            idle_streak: 0,
            error_streak: 0,
        }
    }

    /// Computes the next polling delay using jittered exponential backoff when idle or on error,
    /// resetting to the base interval whenever activity is observed.
    pub(crate) fn next_delay(&self, jitter_byte: u8) -> Duration {
        let base_ms = if self.error_streak > 0 {
            let shift = self.error_streak.saturating_sub(1).min(5);
            WATCH_BASE_INTERVAL_MS
                .saturating_mul(1u64 << shift)
                .min(WATCH_ERROR_MAX_MS)
        } else if self.idle_streak > 0 {
            let shift = self.idle_streak.saturating_sub(1).min(4);
            WATCH_BASE_INTERVAL_MS
                .saturating_mul(1u64 << shift)
                .min(WATCH_IDLE_MAX_MS)
        } else {
            WATCH_BASE_INTERVAL_MS
        };
        // Apply symmetric ±15% jitter derived from OS entropy byte so polling fleets desynchronize.
        let jitter_span = base_ms * 15 / 100;
        let offset = (u64::from(jitter_byte) * jitter_span.saturating_mul(2)) / 255;
        let delay_ms = base_ms
            .saturating_sub(jitter_span)
            .saturating_add(offset)
            .max(500);
        Duration::from_millis(delay_ms)
    }
}

/// Executes one polling tick of `watch` using an already-unlocked seed (zero Argon2id KDF per
/// tick), monotonic cursor progression, and `SlotRole::Decoy` sidecar isolation (`C3`, `H3`, `H6`).
pub(crate) fn watch_poll_tick<F>(
    seed: &[u8; 32],
    account_addr: &Address,
    role: SlotRole,
    wallet_path: &Path,
    state: &mut WatchPollState,
    mut scan_since: F,
) -> Vec<String>
where
    F: FnMut(u64) -> io::Result<(usize, u64, Vec<StealthScanMatchV2>)>,
{
    let sidecar_wallet = (!role.is_decoy()).then_some(wallet_path);
    match scan_since(state.cursor) {
        Ok((scanned, next_cursor, matches)) => {
            let prev_cursor = state.cursor;
            state.cursor = next_cursor;
            if let Some(wp) = sidecar_wallet
                && next_cursor != prev_cursor
            {
                save_persisted_watch_cursor(wp, account_addr, next_cursor);
            }
            let had_activity = scanned > 0 || !matches.is_empty();
            state.error_streak = 0;
            if had_activity {
                state.idle_streak = 0;
            } else {
                state.idle_streak = state.idle_streak.saturating_add(1);
            }
            let mut lines = Vec::new();
            for (ot_addr, amt, claimed, new_bal, dec_memo) in matches {
                if claimed {
                    if let Some(wp) = sidecar_wallet {
                        EncryptedActivityLog::append_and_persist(
                            &cli_sidecar_path(wp, "history"),
                            seed,
                            "received",
                            amt,
                            ot_addr.short_hex(),
                            dec_memo.as_deref().unwrap_or(""),
                        );
                    }
                    lines.push(format_watch_claim_line(
                        &ot_addr,
                        amt,
                        new_bal,
                        dec_memo.as_deref(),
                    ));
                }
            }
            lines
        }
        Err(_) => {
            state.error_streak = state.error_streak.saturating_add(1);
            Vec::new()
        }
    }
}

/// `xcr-cli watch`.
///
/// Unlocks the wallet ONCE before entering the polling loop (zero Argon2id KDF derivations per
/// tick), scans monotonically via `cli_scan_and_claim_stealth_v2_since` with multi-peer failover
/// (`[S5-C7]`), honors `SlotRole::Decoy` sidecar isolation, sanitizes decrypted memos, and backs
/// off exponentially with jitter when idle or on RPC error (`C3`, `H3`, `H6`).
pub(crate) fn cmd_watch(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("watch failed to unlock wallet: {e}")));
    let role = unlocked.role();
    let account_addr = unlocked.account_address(opts.wallet_path.path());
    let initial_cursor = if role.is_decoy() {
        0
    } else {
        load_persisted_watch_cursor(opts.wallet_path.path(), &account_addr)
    };
    let mut state = WatchPollState::new(initial_cursor);
    let mut active_peer = opts.node_addr;
    println!(
        "Watching 1-byte stealth view tags via {active_peer} (failover enabled) for {} from cursor {} (Ctrl+C to stop)...",
        opts.wallet_path.display(),
        state.cursor
    );
    loop {
        let mut switched_to = None;
        let lines = watch_poll_tick(
            unlocked.network_seed(),
            &account_addr,
            role,
            opts.wallet_path.path(),
            &mut state,
            |from_seq| {
                let (peer, res) = opts.call_with_failover(|peer| {
                    cli_scan_and_claim_stealth_v2_since(
                        unlocked.network_seed(),
                        peer,
                        from_seq,
                        true,
                    )
                })?;
                if peer != active_peer {
                    switched_to = Some(peer);
                }
                Ok(res)
            },
        );
        if let Some(peer) = switched_to {
            active_peer = peer;
            println!("  [FAILOVER] Switched stealth watch peer -> {peer}");
        }
        for line in lines {
            println!("{line}");
        }
        let jitter = xcr_crypto::os_random_32()[0];
        thread::sleep(state.next_delay(jitter));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xcr_cli::WalletFile;
    use xcr_sdk::{ZeroizingPassphrase, set_decoy};

    #[test]
    fn history_and_watch_lines_sanitize_ansi_csi_osc_and_bidi_injections() {
        let entry = ActivityEntry {
            timestamp_unix: 1_700_000_000,
            kind: "received\x1b[31m".to_owned(),
            amount: Amount::from_credits(5).unwrap(),
            reference: "ref\x1b]8;;https://evil.test\x07click\x1b]8;;\x07".to_owned(),
            memo: "rent \u{202E}005\x1b]52;c;cHduZWQ=\x07\r\nFAKE LINE".to_owned(),
        };
        let hist = format_history_line(0, &entry);
        assert!(!hist.contains('\x1b'), "ESC leaked: {hist:?}");
        assert!(!hist.contains('\u{202E}'), "BiDi RLO leaked: {hist:?}");
        assert!(!hist.contains('\n'), "newline injection leaked: {hist:?}");
        assert!(!hist.contains('\r'), "CR injection leaked: {hist:?}");
        assert!(hist.contains("received"));
        assert!(hist.contains("refclick"));
        assert!(hist.contains("rent 005FAKE LINE"));

        let watch_line = format_watch_claim_line(
            &Address::from_bytes([0xAB; 32]),
            Amount::from_credits(2).unwrap(),
            Amount::from_credits(7).unwrap(),
            Some("coffee \x1b[2J\u{2066}paid\u{2069}\x07"),
        );
        assert!(!watch_line.contains('\x1b'), "ESC leaked: {watch_line:?}");
        assert!(!watch_line.contains('\x07'), "BEL leaked: {watch_line:?}");
        assert!(
            !watch_line.contains('\u{2066}'),
            "BiDi leaked: {watch_line:?}"
        );
        assert!(watch_line.contains("Memo: \"coffee paid\""));
    }

    #[test]
    fn cmd_watch_single_unlock_cursor_progression_backoff_and_decoy_isolation() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_watch_c3_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_file_path = dir.join("watch.wallet");
        let real_seed = xcr_sdk::new_master_seed();
        let decoy_seed = xcr_sdk::new_master_seed();
        let sealed = xcr_sdk::seal_paired_wallet(&real_seed, "real watch pass").unwrap();
        let paired = set_decoy(&sealed, "real watch pass", &decoy_seed, "25809134").unwrap();
        write_owner_only_file(&wallet_file_path, &paired).unwrap();

        // Prompt counter proves wallet unlock (Argon2id) runs strictly ONCE before the tick loop.
        let unlock_prompts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&unlock_prompts);
        let wf = WalletFile::asking(
            &wallet_file_path,
            Arc::new(move |_| {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(ZeroizingPassphrase::from("real watch pass"))
            }),
        );
        let (seed, role) = xcr_cli::load_wallet_seed_with_role_zeroizing(&wf).unwrap();
        assert_eq!(role, SlotRole::Guarded);
        assert_eq!(unlock_prompts.load(Ordering::SeqCst), 1);

        let account_addr = xcr_sdk::account_keypair(seed.as_bytes()).address();
        let mut state = WatchPollState::new(load_persisted_watch_cursor(
            &wallet_file_path,
            &account_addr,
        ));
        assert_eq!(state.cursor, 0);

        let mut seen_from_seqs = Vec::new();
        // Tick 1: finds 1 claimed match at seq 0..3 -> cursor advances to 3, backoff stays at base.
        let ot = Address::from_bytes([0x42; 32]);
        let lines1 = watch_poll_tick(
            seed.as_bytes(),
            &account_addr,
            role,
            &wallet_file_path,
            &mut state,
            |from_seq| {
                seen_from_seqs.push(from_seq);
                Ok((
                    3,
                    3,
                    vec![(
                        ot,
                        Amount::from_credits(1).unwrap(),
                        true,
                        Amount::from_credits(10).unwrap(),
                        Some("ok\x1b[31m".to_owned()),
                    )],
                ))
            },
        );
        assert_eq!(lines1.len(), 1);
        assert!(!lines1[0].contains('\x1b'));
        assert_eq!(state.cursor, 3);
        assert_eq!(state.idle_streak, 0);
        assert_eq!(
            load_persisted_watch_cursor(&wallet_file_path, &account_addr),
            3
        );
        assert!(xcr_secrets::is_owner_only(&stealth_cursor_path(
            &wallet_file_path
        )));
        let hist_path = cli_sidecar_path(&wallet_file_path, "history");
        let hist_seg0 = hist_path.with_file_name(format!(
            "{}.seg.000000",
            hist_path.file_name().unwrap().to_string_lossy()
        ));
        assert!(
            hist_path.exists() || hist_seg0.exists(),
            "expected encrypted activity log sidecar"
        );
        assert_eq!(
            EncryptedActivityLog::load(&hist_path, seed.as_bytes())
                .entries()
                .len(),
            1
        );

        // Tick 2 & 3: idle ticks advance idle_streak and grow delay exponentially (cursor stays 3).
        let base_delay = state.next_delay(128);
        for _ in 0..3 {
            let lines = watch_poll_tick(
                seed.as_bytes(),
                &account_addr,
                role,
                &wallet_file_path,
                &mut state,
                |from_seq| {
                    seen_from_seqs.push(from_seq);
                    Ok((0, 3, Vec::new()))
                },
            );
            assert!(lines.is_empty());
        }
        assert_eq!(state.idle_streak, 3);
        let idle_delay = state.next_delay(128);
        assert!(
            idle_delay > base_delay,
            "idle backoff must exceed base delay: {idle_delay:?} vs {base_delay:?}"
        );

        // Tick 5: RPC error increments error_streak without advancing cursor.
        let lines_err = watch_poll_tick(
            seed.as_bytes(),
            &account_addr,
            role,
            &wallet_file_path,
            &mut state,
            |from_seq| {
                seen_from_seqs.push(from_seq);
                Err(io::Error::new(io::ErrorKind::TimedOut, "timeout"))
            },
        );
        assert!(lines_err.is_empty());
        assert_eq!(state.error_streak, 1);
        assert_eq!(state.cursor, 3);
        assert_eq!(seen_from_seqs, vec![0, 3, 3, 3, 3]);
        // Still only 1 unlock across all 5 ticks!
        assert_eq!(unlock_prompts.load(Ordering::SeqCst), 1);

        // Decoy session isolation: never writes `.stealthcursor` or `.history`.
        let decoy_dir = dir.join("decoy_sub");
        std::fs::create_dir_all(&decoy_dir).unwrap();
        let decoy_wallet = decoy_dir.join("decoy.wallet");
        let decoy_addr = xcr_sdk::account_keypair(&decoy_seed).address();
        let mut decoy_state = WatchPollState::new(0);
        let decoy_lines = watch_poll_tick(
            &decoy_seed,
            &decoy_addr,
            SlotRole::Decoy,
            &decoy_wallet,
            &mut decoy_state,
            |_| {
                Ok((
                    2,
                    2,
                    vec![(
                        ot,
                        Amount::from_credits(1).unwrap(),
                        true,
                        Amount::from_credits(1).unwrap(),
                        Some("decoy".to_owned()),
                    )],
                ))
            },
        );
        assert_eq!(decoy_lines.len(), 1);
        assert_eq!(decoy_state.cursor, 2);
        assert!(!stealth_cursor_path(&decoy_wallet).exists());
        let decoy_hist = cli_sidecar_path(&decoy_wallet, "history");
        let decoy_hist_seg0 = decoy_hist.with_file_name(format!(
            "{}.seg.000000",
            decoy_hist.file_name().unwrap().to_string_lossy()
        ));
        assert!(!decoy_hist.exists() && !decoy_hist_seg0.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
