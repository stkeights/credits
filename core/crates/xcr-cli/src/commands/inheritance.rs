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

//! Legacy-split and estate-seal commands.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;

use crate::session::canonical_network_tag;
use crate::{CliOpts, clean_term, fail};

/// Role-scoped guardian directory for `legacy-cancel-claim --use-guardian` (`HI-30`):
/// routes `SlotRole::Decoy` into an isolated scratch directory so duress sessions never read or
/// mutate the primary wallet's `guardian/` directory.
pub(crate) fn legacy_guardian_dir_for_role(
    wallet_path: &Path,
    seed: &[u8; 32],
    role: xcr_sdk::SlotRole,
    network: xcr_consensus::NetworkProfile,
) -> PathBuf {
    if role.is_decoy() {
        let dir = xcr_cli::SidecarScope::for_role(wallet_path, seed, role).resolve_path(
            wallet_path,
            network,
            xcr_cli::SidecarKind::GuardianDir,
        );
        let _ = xcr_secrets::create_owner_only_dir(&dir);
        dir
    } else {
        wallet_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    }
}

/// Resolves local aliases and on-chain `@handle.xcr` entries inside `LegacyRecipientSpec` strictly
/// within `(wallet_path, seed, role)` (`HI-30`):
/// - Local aliases are read ONLY from `cli_sidecar_path_for_role(..., "aliases")`.
/// - On-chain `@handle.xcr` TOFU pins are checked/recorded ONLY against
///   `handle_pins_anchor_for_role(wallet_path, role)` (never primary `.handlepins` or ambient
///   `default.wallet.handlepins` when `role.is_decoy()`).
pub(crate) fn resolve_legacy_specs_for_role(
    wallet_path: &Path,
    seed: &[u8; 32],
    role: xcr_sdk::SlotRole,
    specs: &[xcr_cli::inheritance::LegacyRecipientSpec],
    peer: SocketAddr,
) -> std::io::Result<Vec<xcr_cli::inheritance::LegacyRecipientSpec>> {
    let aliases_path = xcr_cli::cli_sidecar_path_for_role(wallet_path, seed, role, "aliases");
    let alias_book = xcr_sdk::LocalHandleBook::load(&aliases_path);
    let pin_anchor = xcr_cli::handle_pins_anchor_for_role(wallet_path, role);
    let mut resolved = Vec::with_capacity(specs.len());
    for spec in specs {
        let trimmed = spec.recipient.trim();
        let mut next = spec.clone();
        if xcr_crypto::StealthMetaAddress::from_uri(trimmed).is_some()
            || xcr_crypto::parse_payable_address(trimmed).is_some()
        {
            resolved.push(next);
            continue;
        }
        if let Some(meta) = alias_book.resolve(trimmed) {
            next.recipient = meta.to_uri();
            resolved.push(next);
            continue;
        }
        if trimmed.starts_with('@') || trimmed.to_ascii_lowercase().ends_with(".xcr") {
            // Single-RPC TOFU-pinned resolution strictly at `pin_anchor` (decoy-isolated,
            // zero TOCTOU double-fetch window).
            match xcr_cli::lookup_onchain_handle_with_pins(
                Some(pin_anchor.as_path()),
                trimmed,
                peer,
            )? {
                xcr_sdk::HandleLookup::Found { stealth_uri } => {
                    let meta = xcr_crypto::StealthMetaAddress::from_uri(&stealth_uri).ok_or_else(
                        || {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("RPC returned invalid stealth URI for handle `{trimmed}`"),
                            )
                        },
                    )?;
                    next.recipient = meta.to_uri();
                }
                xcr_sdk::HandleLookup::NotFound => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("handle `{trimmed}` is not registered"),
                    ));
                }
            }
        }
        resolved.push(next);
    }
    Ok(resolved)
}

/// Returns the `wallet_path_opt` argument passed to legacy-scan/build helpers (`HI-30`):
/// strictly `None` when `role.is_decoy()` so primary sidecars are never touched.
#[inline]
pub(crate) fn legacy_sidecar_wallet_for_role(
    wallet_path: &Path,
    role: xcr_sdk::SlotRole,
) -> Option<&Path> {
    (!role.is_decoy()).then_some(wallet_path)
}

pub(crate) fn cmd_legacy_set(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("legacy-set failed loading wallet: {e}")));
    let seed = unlocked.network_seed();
    let role = unlocked.role();
    let raw_specs = if !opts.legacy_recipients.is_empty() {
        opts.legacy_recipients.join(";")
    } else {
        opts.batch_spec.clone()
    };
    let specs = xcr_cli::inheritance::parse_legacy_recipient_specs(&raw_specs)
        .unwrap_or_else(|e| fail(&format!("legacy-set invalid recipients: {e}")));
    let (peer, policy) = opts
        .call_with_failover(|peer| {
            let scoped_specs =
                resolve_legacy_specs_for_role(opts.wallet_path.path(), seed, role, &specs, peer)?;
            xcr_cli::inheritance::build_legacy_policy_from_specs(
                seed,
                legacy_sidecar_wallet_for_role(opts.wallet_path.path(), role),
                &scoped_specs,
                opts.inactivity_epochs,
                opts.grace_epochs,
                opts.deeds_recipient_index,
                peer,
            )
        })
        .unwrap_or_else(|e| fail(&format!("legacy-set failed building policy: {e}")));
    let fee = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS);
    match xcr_cli::inheritance::set_legacy_policy_with_seed(seed, Some(policy), fee, peer) {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            new_state_root,
            message,
            ..
        }) => {
            println!(
                "Heartbeat Legacy Split Saved : {accepted} ({})",
                clean_term(&message)
            );
            println!(
                "Privacy Guarantee            : Beneficiaries cannot see or detect this plan while you are alive."
            );
            println!("Tx ID                        : {contract_id}");
            println!("State Root                   : {new_state_root}");
        }
        Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("legacy-set failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_clear(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("legacy-clear failed loading wallet: {e}")));
    let fee = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS);
    match opts.call_with_failover(|peer| {
        xcr_cli::inheritance::set_legacy_policy_with_seed(unlocked.network_seed(), None, fee, peer)
    }) {
        Ok((
            _peer,
            NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                message,
                ..
            },
        )) => {
            println!(
                "Heartbeat Legacy Split Cleared : {accepted} ({})",
                clean_term(&message)
            );
            println!("Tx ID                          : {contract_id}");
        }
        Ok((_peer, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("legacy-clear failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_ping(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("legacy-ping failed loading wallet: {e}")));
    match opts.call_with_failover(|peer| {
        xcr_cli::inheritance::heartbeat_ping_with_seed(unlocked.network_seed(), peer)
    }) {
        Ok((
            _peer,
            NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                message,
                ..
            },
        )) => {
            println!("Heartbeat Check-In : {accepted} ({})", clean_term(&message));
            println!("Tx ID              : {contract_id}");
        }
        Ok((_peer, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("legacy-ping failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_cancel_claim(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("legacy-cancel-claim failed loading wallet: {e}")));
    let seed = unlocked.network_seed();
    let res = if opts.use_guardian {
        let network = xcr_cli::cli_network();
        let dir =
            legacy_guardian_dir_for_role(opts.wallet_path.path(), seed, unlocked.role(), network);
        let net_tag = canonical_network_tag(network);
        opts.call_with_failover(|peer| {
            let mut ctx = xcr_cli::payments::PaymentsCtx {
                seed: Some(*seed),
                node: peer,
                dir: &dir,
                network: net_tag,
                now_unix: opts.now_unix,
            };
            let out = xcr_cli::inheritance::cancel_legacy_claim_with_seed(seed, Some(&ctx), peer);
            if let Some(ref mut s) = ctx.seed {
                xcr_crypto::zeroize_bytes(s);
            }
            out
        })
    } else {
        opts.call_with_failover(|peer| {
            xcr_cli::inheritance::cancel_legacy_claim_with_seed(seed, None, peer)
        })
    };
    match res {
        Ok((
            _peer,
            NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                message,
                ..
            },
        )) => {
            println!(
                "Legacy Claim Vetoed : {accepted} ({})",
                clean_term(&message)
            );
            println!("Tx ID               : {contract_id}");
        }
        Ok((_peer, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("legacy-cancel-claim failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_status(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("legacy-status failed loading wallet: {e}")));
    match opts.call_with_failover(|peer| {
        xcr_cli::inheritance::fetch_legacy_owner_status_with_seed(unlocked.network_seed(), peer)
    }) {
        Ok((_peer, st)) => {
            println!("Owner Pocket        : {}", st.owner);
            println!("Active Plan         : {}", st.has_policy);
            println!("Recipients (blinded): {}", st.recipient_count);
            println!("Inactivity Window   : {} epochs", st.inactivity_epochs);
            println!("Live-Veto Grace     : {} epochs", st.grace_epochs);
            println!("Last Active Epoch   : {}", st.last_active_epoch);
            println!("Current Chain Epoch : {}", st.active_epoch);
            if let Some(started) = st.claim_started_epoch {
                println!(
                    "ALERT: Legacy claim is in grace (started epoch {started})! Run `xcr-cli legacy-cancel-claim` to veto."
                );
            }
            if let Some(fin) = st.finalized_epoch {
                println!("Finalized Epoch     : {fin}");
            }
        }
        Err(e) => fail(&format!("legacy-status failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_export_executor_card(opts: &CliOpts) {
    let unlocked = opts.unlock_wallet().unwrap_or_else(|e| {
        fail(&format!(
            "legacy-export-executor-card failed loading wallet: {e}"
        ))
    });
    let (owner, key_uri) = xcr_cli::inheritance::export_executor_card(unlocked.network_seed());
    println!("=== CREDITS 4.0 SHIELDED POOL EXECUTOR CARD (NO SPEND KEY) ===");
    println!("Owner Account     : {owner}");
    println!("Legacy Sweep Key  : {key_uri}");
    println!(
        "Note: This card CANNOT spend funds while you are alive. After your Legacy Split finalizes,"
    );
    println!(
        "anyone holding it can run `xcr-cli legacy-sweep-pool --owner {owner} --executor-key <KEY>`"
    );
    println!(
        "to sweep private shielded pool notes strictly into your on-chain beneficiary percentages."
    );
    println!(
        "Privacy: this key contains your full viewing key. Whoever holds it can SEE your shielded pool"
    );
    println!(
        "notes and when you spend them, now. To leave it with guardians none of whom can do that alone,"
    );
    println!("use `xcr-cli estate-seal-split --threshold K --shares N` instead.");
}

pub(crate) fn cmd_legacy_sweep_pool(opts: &CliOpts) {
    let target =
        crate::session::resolve_scoped_query_account_address(opts, &opts.owner_arg, opts.node_addr)
            .unwrap_or_else(|e| fail(&format!("pass `--owner <address>`: {e}")));
    let key_uri = if !opts.executor_key_uri.trim().is_empty() {
        opts.executor_key_uri.trimmed_owned()
    } else {
        opts.viewing_key.trimmed_owned()
    };
    if key_uri.is_empty() {
        fail("pass `--executor-key xcrlegacy1_...`");
    }
    match xcr_cli::inheritance::sweep_legacy_pool(key_uri.as_str(), target, opts.node_addr) {
        Ok(batches) if batches.is_empty() => {
            println!("No unspent shielded notes remaining for {target}.");
        }
        Ok(batches) => {
            for (idx, (amt, resp)) in batches.iter().enumerate() {
                println!(
                    "Sweep Batch #{}: {} -> {}",
                    idx + 1,
                    amt.format_symbolic(),
                    clean_term(&format!("{resp:?}"))
                );
            }
        }
        Err(e) => fail(&format!("legacy-sweep-pool failed: {e}")),
    }
}

pub(crate) fn cmd_legacy_scan(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("legacy-scan failed loading wallet: {e}")));
    let sidecar_wallet = legacy_sidecar_wallet_for_role(opts.wallet_path.path(), unlocked.role());
    match opts.call_with_failover(|peer| {
        xcr_cli::inheritance::scan_and_optionally_claim_finalized_legacies_with_seed(
            unlocked.network_seed(),
            sidecar_wallet,
            true,
            peer,
        )
    }) {
        Ok((_peer, found)) if found.is_empty() => {
            println!("No finalized Legacy gifts found for this wallet.");
        }
        Ok((_peer, found)) => {
            for item in found {
                println!(
                    "From {} (finalized epoch {}, share {}.{:02}%):",
                    item.deceased_owner,
                    item.finalized_epoch,
                    item.share_bps / 100,
                    item.share_bps % 100
                );
                println!("  Stealth Destination : {}", item.one_time_address);
                println!(
                    "  Claimed Now         : {} ({})",
                    item.claimed,
                    item.claimed_amount.format_symbolic()
                );
                if !item.personal_note.is_empty() {
                    println!(
                        "  Personal Message    : \"{}\"",
                        clean_term(&item.personal_note)
                    );
                }
            }
        }
        Err(e) => fail(&format!("legacy-scan failed: {e}")),
    }
}

/// The cards of `--cards`, or an explanation of how to pass them.
fn estate_cards(opts: &CliOpts, cmd: &str) -> Vec<xcr_sdk::EstateCard> {
    if opts.shares_list.trim().is_empty() {
        fail(&format!(
            "{cmd}: pass `--cards <card>,<card>,...` (each a card's text, its xcrpart1_ parts, or @file)"
        ));
    }
    xcr_cli::estate_seal::read_estate_cards_argument(&opts.shares_list)
        .unwrap_or_else(|e| fail(&format!("{cmd} failed reading the cards: {e}")))
}

fn describe_estate_stage(stage: xcr_cli::estate_seal::EstateStage) -> String {
    use xcr_cli::estate_seal::EstateStage;
    match stage {
        EstateStage::NoPlan => "no Legacy Split plan on this account".to_owned(),
        EstateStage::OwnerActive { epochs_left } => {
            format!("owner is counted as active; a claim can begin in {epochs_left} epoch(s)")
        }
        EstateStage::ClaimCanBegin => {
            "inactivity window has passed; the claim begins at the next epoch seal".to_owned()
        }
        EstateStage::InGrace { epochs_left } => {
            format!("claim begun; the owner can still veto it for {epochs_left} more epoch(s)")
        }
        EstateStage::CanFinalize => {
            "grace window has passed; the plan finalizes at the next epoch seal".to_owned()
        }
        EstateStage::NotFinalized => {
            "not finalized (the chain says no more while the owner may be alive)".to_owned()
        }
        EstateStage::Finalized { epoch } => format!("finalized at epoch {epoch}"),
    }
}

/// `xcr-cli estate-seal-split`: the owner's inheritance kit as K-of-N guardian cards.
pub(crate) fn cmd_estate_seal_split(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("estate-seal-split failed: {e}")));
    let mut ent = xcr_crypto::os_random_32();
    let split_res = xcr_cli::estate_seal::split_estate_seal_with_seed(
        unlocked.network_seed(),
        opts.threshold,
        opts.total_shares,
        &opts.memo,
        &ent,
    );
    xcr_sdk::wipe_bytes(&mut ent);
    let cards = split_res.unwrap_or_else(|e| fail(&format!("estate-seal-split failed: {e}")));
    let Some(first) = cards.first() else {
        fail("estate-seal-split made no cards");
    };
    println!("=== CREDITS ESTATE SEAL ===");
    println!("Estate ID        : {}", first.estate_id_hex());
    println!(
        "Guardian Cards   : {} (any {} together open the estate)",
        first.total_cards(),
        first.threshold()
    );
    println!(
        "Letter Enclosed  : {}",
        if opts.memo.trim().is_empty() {
            "no"
        } else {
            "yes"
        }
    );
    let status = opts
        .call_with_failover(|peer| {
            xcr_cli::inheritance::fetch_legacy_owner_status_with_seed(unlocked.network_seed(), peer)
        })
        .map(|(_, st)| st);
    match status {
        Ok(st) if st.has_policy => println!(
            "Legacy Plan      : on chain ({} recipient(s))",
            st.recipient_count
        ),
        Ok(_) => println!(
            "Legacy Plan      : NOT SET. The cards claim nothing until you run `xcr-cli legacy-set`."
        ),
        Err(_) => println!(
            "Legacy Plan      : not checked (no node reached). The cards need a plan saved with `xcr-cli legacy-set`."
        ),
    }
    match &opts.out_path {
        Some(dir) => {
            let paths = xcr_cli::estate_seal::write_estate_card_files(dir, &cards)
                .unwrap_or_else(|e| fail(&format!("could not write the cards: {e}")));
            for path in paths {
                println!("Card Written     : {}", path.display());
            }
        }
        None => {
            for card in &cards {
                println!("\n{}", card.format_guardian_card());
            }
        }
    }
    println!(
        "Give each guardian one card. One card alone opens nothing and shows no address, balance or key."
    );
    println!(
        "Any {} guardians who combine their cards can VIEW your shielded pool notes even while you are alive;",
        first.threshold()
    );
    println!(
        "they cannot spend or sweep anything until your Legacy Split plan has finalized on chain."
    );
}

/// `xcr-cli estate-seal-inspect`: what cards say about themselves, without opening anything.
pub(crate) fn cmd_estate_seal_inspect(opts: &CliOpts) {
    for card in estate_cards(opts, "estate-seal-inspect") {
        println!(
            "Estate {} : card #{} of {} (any {} open the estate), version {}, checksum OK",
            card.estate_id_hex(),
            card.index(),
            card.total_cards(),
            card.threshold(),
            card.version()
        );
    }
}

/// `xcr-cli estate-seal-combine`: opens the estate kit from K cards and prints it.
pub(crate) fn cmd_estate_seal_combine(opts: &CliOpts) {
    let cards = estate_cards(opts, "estate-seal-combine");
    let opened = xcr_cli::estate_seal::open_estate_seal(&cards)
        .unwrap_or_else(|e| fail(&format!("estate-seal-combine failed: {e}")));
    println!(
        "=== CREDITS ESTATE KIT (OPENED FROM {} CARDS) ===",
        cards.len()
    );
    println!("Estate ID         : {}", opened.estate_id);
    println!("Owner Account     : {}", opened.owner);
    if !opened.letter.is_empty() {
        println!("Letter            : \"{}\"", clean_term(&opened.letter));
    }
    println!("Legacy Sweep Key  : {}", opened.legacy_key_uri);
    println!(
        "Note: this key cannot spend, but it shows the owner's shielded pool notes. Keep it private."
    );
    println!(
        "Once the plan has finalized (the chain does that by itself), run `xcr-cli estate-seal-claim --cards ...`"
    );
    println!(
        "or `legacy-sweep-pool --owner {} --executor-key <KEY>`.",
        opened.owner
    );
}

/// `xcr-cli estate-seal-claim`: opens the estate from K cards and, once the plan has finalized,
/// sweeps the owner's shielded notes into its recipients.
pub(crate) fn cmd_estate_seal_claim(opts: &CliOpts) {
    let cards = estate_cards(opts, "estate-seal-claim");
    let report = xcr_cli::estate_seal::claim_estate_seal(&cards, opts.node_addr)
        .unwrap_or_else(|e| fail(&format!("estate-seal-claim failed: {e}")));
    println!("Estate ID       : {}", report.estate_id);
    println!("Owner Account   : {}", report.owner);
    if !report.letter.is_empty() {
        println!("Letter          : \"{}\"", clean_term(&report.letter));
    }
    println!(
        "Plan Was        : {}",
        describe_estate_stage(report.stage_before)
    );
    let show = |what: &str, resp: &NodeRpcResponse| match resp {
        NodeRpcResponse::ContractReceipt {
            accepted,
            amount,
            message,
            ..
        } => println!(
            "{what}: {accepted} ({}; {})",
            clean_term(message),
            amount.format_symbolic()
        ),
        other => println!(
            "{what}: unexpected reply {}",
            clean_term(&format!("{other:?}"))
        ),
    };
    for (idx, (amt, resp)) in report.sweeps.iter().enumerate() {
        show(&format!("Pool Sweep #{:<4}", idx + 1), resp);
        println!(
            "                  {} routed to the plan's recipients",
            amt.format_symbolic()
        );
    }
    if matches!(
        report.stage_after,
        xcr_cli::estate_seal::EstateStage::Finalized { .. }
    ) {
        println!(
            "Swept From Pool : {}",
            report.swept_total().format_symbolic()
        );
        println!(
            "Recipients collect their shares with `xcr-cli legacy-scan` from their own wallets."
        );
    }
    println!(
        "Plan Is Now     : {}",
        describe_estate_stage(report.stage_after)
    );
}

/// `xcr-cli heartbeat-schedule --first-epoch <N> --interval-epochs <N> --count <1..=120> --out <PATH>`
/// (`XCRHBS01`, `IFR-14`): pre-signs an offline watch-only schedule of future `ProofOfLife`
/// check-ins containing zero secret keys.
pub(crate) fn cmd_heartbeat_schedule(opts: &CliOpts) {
    let first_epoch = opts.first_epoch.or(opts.from_epoch).unwrap_or_else(|| {
        fail("heartbeat-schedule requires `--first-epoch <EPOCH>` (or `--from-epoch <EPOCH>`)")
    });
    let interval_epochs = opts.interval_epochs.unwrap_or(1_440);
    let count = opts.count_arg.unwrap_or(12);
    let Some(ref out_path) = opts.out_path else {
        fail("heartbeat-schedule requires `--out <PATH>` for the XCRHBS01 schedule file");
    };
    match xcr_cli::inheritance::cli_export_presigned_heartbeats(
        &opts.wallet_path,
        xcr_primitives::EpochId(first_epoch),
        interval_epochs,
        count,
        out_path,
    ) {
        Ok(n) => {
            println!(
                "Exported {n} pre-signed XCRHBS01 ProofOfLife heartbeat(s) -> {}",
                out_path.display()
            );
            println!(
                "Schedule Range  : first epoch {first_epoch}, every {interval_epochs} epoch(s)"
            );
            println!(
                "Key Safety      : schedule holds ZERO secret keys; run `xcr-cli heartbeat-submit --schedule {}` from any watch-only machine.",
                out_path.display()
            );
        }
        Err(e) => fail(&format!("heartbeat-schedule failed: {e}")),
    }
}

/// `xcr-cli heartbeat-submit --schedule <PATH>` (`XCRHBS01`, `IFR-14`): submits whichever
/// pre-signed `ProofOfLife` entry is due for the node's current epoch without opening any wallet.
pub(crate) fn cmd_heartbeat_submit(opts: &CliOpts) {
    let Some(schedule_path) = opts
        .schedule_path
        .as_ref()
        .or(opts.request_file.as_ref())
        .or(opts.out_path.as_ref())
    else {
        fail("heartbeat-submit requires `--schedule <XCRHBS01 PATH>`");
    };
    match opts.call_rpc(|peer| {
        xcr_cli::inheritance::cli_submit_due_presigned_heartbeat(schedule_path, peer)
    }) {
        Ok(None) => {
            println!(
                "No pre-signed heartbeat in {} is currently due for the node's active epoch.",
                schedule_path.display()
            );
        }
        Ok(Some((
            target_epoch,
            NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            },
        ))) => {
            println!(
                "Heartbeat Submitted : {accepted} (target epoch {}, {})",
                target_epoch.0,
                clean_term(&message)
            );
            println!("Tx ID               : {contract_id}");
            println!("WAL State Root      : {new_state_root}");
            if !accepted {
                std::process::exit(1);
            }
        }
        Ok(Some((target_epoch, other))) => println!(
            "Target epoch {} unexpected reply: {}",
            target_epoch.0,
            clean_term(&format!("{other:?}"))
        ),
        Err(e) => fail(&format!("heartbeat-submit failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hi30_legacy_commands_isolate_decoy_aliases_guardian_dir_and_scan_sidecars() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_hi30_legacy_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet = dir.join("owner.wallet");
        let real_seed = [0x81u8; 32];
        let decoy_seed = [0x82u8; 32];

        // 1. Guardian dir isolation (`legacy-cancel-claim --use-guardian`).
        let primary_gdir = legacy_guardian_dir_for_role(
            &wallet,
            &real_seed,
            xcr_sdk::SlotRole::Guarded,
            xcr_consensus::NetworkProfile::Mainnet,
        );
        let decoy_gdir = legacy_guardian_dir_for_role(
            &wallet,
            &decoy_seed,
            xcr_sdk::SlotRole::Decoy,
            xcr_consensus::NetworkProfile::Mainnet,
        );
        assert_eq!(primary_gdir, dir);
        assert_ne!(decoy_gdir, primary_gdir);
        assert!(!decoy_gdir.starts_with(&dir));

        // 2. `legacy-scan` MUST NEVER pass primary wallet_path when Decoy!
        assert_eq!(
            legacy_sidecar_wallet_for_role(&wallet, xcr_sdk::SlotRole::Guarded),
            Some(wallet.as_path())
        );
        assert_eq!(
            legacy_sidecar_wallet_for_role(&wallet, xcr_sdk::SlotRole::Decoy),
            None
        );

        // 3. `legacy-set` alias lookup under Decoy MUST NOT see primary `.aliases`!
        let real_heir_uri = xcr_sdk::stealth_keypair(&[0x91u8; 32])
            .meta_address()
            .to_uri();
        let decoy_heir_uri = xcr_sdk::stealth_keypair(&[0x92u8; 32])
            .meta_address()
            .to_uri();
        let primary_aliases = xcr_cli::cli_sidecar_path(&wallet, "aliases");
        let mut primary_book = xcr_sdk::LocalHandleBook::default();
        assert!(primary_book.upsert("@heir", &real_heir_uri));
        primary_book.save(&primary_aliases).unwrap();

        let decoy_aliases = xcr_cli::cli_sidecar_path_for_role(
            &wallet,
            &decoy_seed,
            xcr_sdk::SlotRole::Decoy,
            "aliases",
        );
        let mut decoy_book = xcr_sdk::LocalHandleBook::default();
        assert!(decoy_book.upsert("@heir", &decoy_heir_uri));
        decoy_book.save(&decoy_aliases).unwrap();

        let specs = vec![xcr_cli::inheritance::LegacyRecipientSpec {
            recipient: "@heir".to_owned(),
            share_bps: 10_000,
            personal_note: String::new(),
        }];
        let dummy_peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let resolved_real = resolve_legacy_specs_for_role(
            &wallet,
            &real_seed,
            xcr_sdk::SlotRole::Guarded,
            &specs,
            dummy_peer,
        )
        .unwrap();
        let resolved_decoy = resolve_legacy_specs_for_role(
            &wallet,
            &decoy_seed,
            xcr_sdk::SlotRole::Decoy,
            &specs,
            dummy_peer,
        )
        .unwrap();
        assert_eq!(resolved_real[0].recipient, real_heir_uri);
        assert_eq!(resolved_decoy[0].recipient, decoy_heir_uri);

        let _ = std::fs::remove_dir_all(&decoy_gdir);
        if let Some(p) = decoy_aliases.parent() {
            let _ = std::fs::remove_dir_all(p);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_set_handle_resolution_uses_single_tofu_pinned_rpc_without_toctou() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::time::Duration;

        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_legacy_toctou_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet = dir.join("owner.wallet");
        let seed = [0x61u8; 32];

        let honest_owner = xcr_primitives::Address::from_bytes([0x21; 32]);
        let honest_uri = xcr_sdk::stealth_keypair(&[0x22; 32])
            .meta_address()
            .to_uri();
        let attacker_uri = xcr_sdk::stealth_keypair(&[0x99; 32])
            .meta_address()
            .to_uri();
        assert_ne!(honest_uri, attacker_uri);

        let mut ep =
            xcr_p2p::DatagramEndpoint::bind_loopback(0xa577, Duration::from_millis(100)).unwrap();
        let peer = ep.local_addr();
        let resolve_calls = Arc::new(AtomicUsize::new(0));
        let resolve_calls_bg = Arc::clone(&resolve_calls);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let honest_uri_bg = honest_uri.clone();
        let attacker_uri_bg = attacker_uri.clone();

        // Malicious RPC responder: serves honest key on call #1 (to pass any first TOFU check),
        // then swaps in an attacker stealth URI on call #2+ for `@alice.xcr`, and returns
        // `found: false` for `@missing.xcr`.
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(xcr_p2p::NodeRpcRequest::ResolveHandle { name }) =
                    xcr_p2p::NodeRpcRequest::decode(&pkt.frame.payload)
                else {
                    continue;
                };
                let resp = if name.to_ascii_lowercase().contains("missing") {
                    xcr_p2p::NodeRpcResponse::HandleResolution {
                        found: false,
                        normalized_name: "missing".to_owned(),
                        owner: xcr_primitives::Address::from_bytes([0u8; 32]),
                        stealth_uri: String::new(),
                        owner_since_epoch: 0,
                    }
                } else {
                    let call_idx = resolve_calls_bg.fetch_add(1, Ordering::SeqCst);
                    xcr_p2p::NodeRpcResponse::HandleResolution {
                        found: true,
                        normalized_name: "alice".to_owned(),
                        owner: honest_owner,
                        stealth_uri: if call_idx == 0 {
                            honest_uri_bg.clone()
                        } else {
                            attacker_uri_bg.clone()
                        },
                        owner_since_epoch: 10,
                    }
                };
                let _ =
                    ep.send_1rtt_raw(src, xcr_p2p::ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let alice_specs = vec![xcr_cli::inheritance::LegacyRecipientSpec {
            recipient: "@alice.xcr".to_owned(),
            share_bps: 10_000,
            personal_note: String::new(),
        }];

        // 1. Single-RPC TOFU resolution must issue exactly 1 RPC and return the honest URI.
        let resolved = resolve_legacy_specs_for_role(
            &wallet,
            &seed,
            xcr_sdk::SlotRole::Guarded,
            &alice_specs,
            peer,
        )
        .unwrap();
        assert_eq!(resolved[0].recipient, honest_uri);
        assert_eq!(
            resolve_calls.load(Ordering::SeqCst),
            1,
            "legacy-set must perform strictly 1 ResolveHandle RPC (no TOCTOU double-fetch)"
        );

        // 2. Subsequent call receiving attacker's swapped stealth URI must fail closed on TOFU pin.
        let err = resolve_legacy_specs_for_role(
            &wallet,
            &seed,
            xcr_sdk::SlotRole::Guarded,
            &alice_specs,
            peer,
        )
        .expect_err("TOFU pin must reject swapped stealth URI on subsequent resolution");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        // 3. Unregistered handle must fail closed with NotFound (no Decoy fallthrough).
        let missing_specs = vec![xcr_cli::inheritance::LegacyRecipientSpec {
            recipient: "@missing.xcr".to_owned(),
            share_bps: 10_000,
            personal_note: String::new(),
        }];
        let missing_err = resolve_legacy_specs_for_role(
            &wallet,
            &seed,
            xcr_sdk::SlotRole::Decoy,
            &missing_specs,
            peer,
        )
        .expect_err("missing handle must return NotFound");
        assert_eq!(missing_err.kind(), std::io::ErrorKind::NotFound);

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
