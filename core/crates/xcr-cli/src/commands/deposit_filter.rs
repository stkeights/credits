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

//! Deposit-filter commands.

use std::net::SocketAddr;

use xcr_cli::cli_set_deposit_filter;
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;

use crate::{CliOpts, clean_term, fail};

/// `xcr-cli deposit-filter`.
pub(crate) fn cmd_deposit_filter(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        wallet_path,
        amount_override,
        chips,
        strict_shield,
        allowlist_csv,
        ..
    } = opts.clone();
    let resolved_amount = || -> Amount {
        amount_override
            .unwrap_or_else(|| Amount::from_chips(chips).unwrap_or_else(|| fail("amount overflow")))
    };
    {
        let os_ent = xcr_crypto::os_random_32();
        let h = domain_hash("XCR.CLI.SHIELD.V1", &[&os_ent]).0;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&h[..16]);
        match cli_set_deposit_filter(
            &wallet_path,
            resolved_amount(),
            strict_shield,
            &allowlist_csv,
            salt,
            node_addr,
        ) {
            Ok(NodeRpcResponse::ContractReceipt {
                accepted,
                contract_id,
                new_state_root,
                message,
                ..
            }) => {
                println!("Deposit filter : {accepted} ({})", clean_term(&message));
                println!("Tx ID          : {contract_id}");
                println!("WAL State Root : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("deposit-filter failed: {e}")),
        }
    }
}

/// `xcr-cli deposit-filter-show [--to <@handle or address>]`: your deposit filter, or someone
/// else's.
pub(crate) fn cmd_deposit_filter_show(opts: &CliOpts) {
    let owner = if opts.recipient.trim().is_empty() {
        let unlocked = opts
            .unlock_wallet()
            .unwrap_or_else(|e| fail(&format!("deposit-filter-show failed: {e}")));
        unlocked.account_address(opts.wallet_path.path())
    } else {
        opts.call_with_failover(|peer| {
            crate::session::resolve_scoped_query_account_address(opts, &opts.recipient, peer)
        })
        .map(|(_, addr)| addr)
        .unwrap_or_else(|e| fail(&format!("deposit-filter-show failed: {e}")))
    };
    match opts.call_with_failover(|peer| xcr_cli::deposit_filter::get_deposit_filter(owner, peer)) {
        Ok((_peer, f)) => {
            println!("Deposit filter : {}", clean_term(&f.summary()));
            if f.active && !f.only_approved {
                println!("Minimum        : {}", f.min_deposit.format_display());
            }
            for a in &f.allowlist {
                println!(
                    "Approved       : {}",
                    xcr_primitives::hex_encode(a.as_bytes())
                );
            }
        }
        Err(e) => fail(&format!("deposit-filter-show failed: {e}")),
    }
}

/// `xcr-cli deposit-filter-clear`: turns your deposit filter off.
pub(crate) fn cmd_deposit_filter_clear(opts: &CliOpts) {
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("deposit-filter-clear failed: {e}")));
    let salt = xcr_sdk::random_salt16("XCR.CLI.DEPOSIT_FILTER_CLEAR.V1");
    match opts.call_with_failover(|peer| {
        xcr_cli::deposit_filter::clear_deposit_filter_with_seed(unlocked.network_seed(), salt, peer)
    }) {
        Ok((_peer, NodeRpcResponse::ContractReceipt { accepted: true, .. })) => {
            println!("Deposit filter : off. You accept payments of any size from anyone.")
        }
        Ok((_peer, NodeRpcResponse::ContractReceipt { message, .. })) => {
            fail(&format!("deposit-filter-clear refused: {message}"))
        }
        Ok((_peer, other)) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
        Err(e) => fail(&format!("deposit-filter-clear failed: {e}")),
    }
}

/// After a refused payment, says plainly if the recipient's deposit filter refused it.
pub(crate) fn explain_deposit_filter_refusal(
    opts: &CliOpts,
    accepted: bool,
    message: &str,
    recipient: &str,
    node_addr: SocketAddr,
) {
    if accepted {
        return;
    }
    let filter = crate::session::resolve_scoped_query_account_address(opts, recipient, node_addr)
        .ok()
        .and_then(|a| xcr_cli::deposit_filter::get_deposit_filter(a, node_addr).ok());
    if let Some(why) = xcr_cli::deposit_filter::explain_refusal(message, recipient, filter.as_ref())
    {
        println!("{}", clean_term(&why));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use xcr_cli::WalletFile;
    use xcr_primitives::Address;
    use xcr_sdk::ZeroizingPassphrase;

    /// `[RB3-M2]` (`RB2-H5`): Proves BOTH `commands::node::resolve_transport_locator_filter` and
    /// `explain_deposit_filter_refusal` route `@handle` resolution strictly through
    /// `resolve_scoped_query_account_address`, so a Decoy-unlocked wallet NEVER reads/mutates the
    /// primary `.handlepins` file (even when a conflicting primary pin exists) and NEVER creates
    /// `.decoy.*` files in `wallet_dir`!
    #[test]
    fn rb3_m2_transport_locators_and_deposit_filter_refusal_use_scoped_handle_pins() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_rb3_m2_scoped_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("owner.wallet");

        // Create a real dual-slot encrypted wallet with primary + duress Decoy PIN.
        let primary_wf = WalletFile::with_passphrase(
            &wallet_path,
            ZeroizingPassphrase::from("primary-pass-2027"),
        );
        let primary_seed = xcr_sdk::new_master_seed();
        xcr_cli::save_wallet_seed(&primary_wf, &primary_seed).unwrap();
        xcr_cli::duress_pin::set_duress_pin(&wallet_path, "primary-pass-2027", "24681357", None)
            .unwrap();

        // Pre-populate a primary `.handlepins` pin for `@alice.xcr` pointing to a DIFFERENT
        // owner address (`0x11..11`) so any unscoped lookup against primary `.handlepins` would
        // collide with a TOFU mismatch or mutate the file!
        let primary_owner = Address::from_bytes([0x11; 32]);
        let decoy_owner = Address::from_bytes([0x44; 32]);
        let uri_primary = xcr_sdk::stealth_keypair(&[0x12; 32])
            .meta_address()
            .to_uri();
        let uri_decoy = xcr_sdk::stealth_keypair(&[0x45; 32])
            .meta_address()
            .to_uri();

        let mut ep =
            xcr_p2p::DatagramEndpoint::bind_loopback(0xa533, Duration::from_millis(100)).unwrap();
        let peer = ep.local_addr();
        let phase_decoy = Arc::new(AtomicBool::new(false));
        let phase_decoy_bg = Arc::clone(&phase_decoy);
        let filter_queries = Arc::new(AtomicUsize::new(0));
        let filter_queries_bg = Arc::clone(&filter_queries);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(req) = xcr_p2p::NodeRpcRequest::decode(&pkt.frame.payload) else {
                    continue;
                };
                match req {
                    xcr_p2p::NodeRpcRequest::ResolveHandle { .. } => {
                        let (owner, uri) = if phase_decoy_bg.load(Ordering::Relaxed) {
                            (decoy_owner, uri_decoy.clone())
                        } else {
                            (primary_owner, uri_primary.clone())
                        };
                        let resp = xcr_p2p::NodeRpcResponse::HandleResolution {
                            found: true,
                            normalized_name: "alice".to_owned(),
                            owner,
                            stealth_uri: uri,
                            owner_since_epoch: 10,
                        };
                        let _ = ep.send_1rtt_raw(
                            src,
                            xcr_p2p::ChannelTag::ClientRpcResponse,
                            &resp.encode(),
                        );
                    }
                    xcr_p2p::NodeRpcRequest::GetDepositFilter { owner } => {
                        if owner == decoy_owner {
                            filter_queries_bg.fetch_add(1, Ordering::Relaxed);
                        }
                        let resp = xcr_p2p::NodeRpcResponse::DepositFilterRecord {
                            owner,
                            active: true,
                            min_deposit: Amount::from_bits(5_000),
                            strict_allowlist_only: false,
                            allowlist: Vec::new(),
                        };
                        let _ = ep.send_1rtt_raw(
                            src,
                            xcr_p2p::ChannelTag::ClientRpcResponse,
                            &resp.encode(),
                        );
                    }
                    _ => {}
                }
            }
        });

        // Pin `@alice.xcr` -> `primary_owner` under the primary wallet anchor.
        let got_primary = xcr_cli::cli_resolve_account_address_for_wallet(
            Some(wallet_path.as_path()),
            "@alice.xcr",
            peer,
        )
        .unwrap();
        assert_eq!(got_primary, primary_owner);
        let primary_pins_before =
            xcr_cli::load_handle_pins(&wallet_path).expect("primary handlepins created");
        assert_eq!(primary_pins_before.len(), 1);
        assert_eq!(
            primary_pins_before[0].owner_hex,
            xcr_primitives::hex_encode(primary_owner.as_bytes())
        );
        let handlepin_files_before: std::collections::BTreeSet<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("handlepins"))
            .collect();

        // Switch server response to `decoy_owner` and unlock the wallet with the Decoy PIN.
        phase_decoy.store(true, Ordering::Relaxed);
        let decoy_wf =
            WalletFile::with_passphrase(&wallet_path, ZeroizingPassphrase::from("24681357"));
        let mut opts = CliOpts::test_fixture(decoy_wf, peer);
        opts.address_arg = "@alice.xcr".to_owned();

        // 1. `transport-locators --address @alice.xcr` uses the scoped Decoy anchor -> resolves
        //    `decoy_owner` cleanly without conflicting with primary `.handlepins`!
        let resolved_filter = crate::commands::node::resolve_transport_locator_filter(&opts)
            .expect("RB3-M2: Decoy transport-locators filter must resolve via scoped handle pins");
        assert_eq!(resolved_filter, Some(decoy_owner));

        // 2. `explain_deposit_filter_refusal` uses the scoped Decoy anchor -> resolves
        //    `decoy_owner` and queries its deposit filter cleanly!
        explain_deposit_filter_refusal(
            &opts,
            false,
            "payment refused by recipient deposit filter",
            "@alice.xcr",
            peer,
        );
        assert_eq!(
            filter_queries.load(Ordering::Relaxed),
            1,
            "RB3-M2: explain_deposit_filter_refusal must query deposit filter for scoped decoy_owner"
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        // Primary `.handlepins` is untouched and ZERO `.decoy.*` files exist in `dir`.
        let primary_pins_after =
            xcr_cli::load_handle_pins(&wallet_path).expect("primary handlepins intact");
        assert_eq!(primary_pins_before, primary_pins_after);
        let all_files_after: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let handlepin_files_after: std::collections::BTreeSet<String> = all_files_after
            .iter()
            .filter(|n| n.contains("handlepins"))
            .cloned()
            .collect();
        assert_eq!(handlepin_files_before, handlepin_files_after);
        for name in &all_files_after {
            assert!(
                !name.contains(".decoy"),
                "RB3-M2: unexpected decoy sidecar `{name}` created inside wallet_dir"
            );
        }

        let decoy_anchor =
            xcr_cli::handle_pins_anchor_for_role(&wallet_path, xcr_sdk::SlotRole::Decoy);
        if let Some(p) = decoy_anchor.parent() {
            let _ = fs::remove_dir_all(p);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
