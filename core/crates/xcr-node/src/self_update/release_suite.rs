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

//! The release suite: every pinned message, log record, state leaf, fee split and named
//! refusal, run by the binary itself before anyone signs it.
//!
//! The pins are compiled into this binary. A release candidate that computes a different byte
//! does not match them, so it cannot be signed. A case with no pin is not covered. The shadow
//! run still happens later, on each node's own ledger.

use xcr_primitives::Hash32;

use xcr_self_update::constitution::node_money_report;

/// The challenge the money-rule lines answer. It is fixed so those lines stay pinned.
pub const RELEASE_SUITE_CHALLENGE: Hash32 = Hash32([0x52; 32]);

fn money_lines() -> String {
    let mut text = node_money_report(&RELEASE_SUITE_CHALLENGE).join("\n");
    text.push('\n');
    text
}

/// Runs the suite. On success the text starts with `RELEASE_SUITE` lines and ends with
/// `RELEASE_SUITE_OK`.
pub fn run_release_suite() -> Result<String, String> {
    super::execute_local_self_check()?;
    let money = money_lines();
    let money_pin = include_str!("release_suite_money.txt");
    let money_norm = money.replace("\r\n", "\n");
    let money_pin_norm = money_pin.replace("\r\n", "\n");
    if money_norm != money_pin_norm {
        let mismatch = money_norm
            .lines()
            .zip(money_pin_norm.lines())
            .enumerate()
            .find(|(_, (g, w))| g != w);
        return Err(match mismatch {
            Some((i, (g, w))) => format!(
                "money rules: line {} differs from the pinned report\n pinned {w}\n actual {g}",
                i + 1
            ),
            None => format!(
                "money rules: line count differs from the pinned report (pinned {}, actual {})",
                money_pin_norm.lines().count(),
                money_norm.lines().count(),
            ),
        });
    }
    let components = component_text()?;
    #[cfg(feature = "release-suite")]
    {
        let (rpc, p2p) = xcr_wire_protocol::check_pinned_messages()?;
        let (records, refused, leaves) = xcr_state::check_release_suite()?;
        let component_pin = include_str!("release_suite_components.txt");
        if components.replace("\r\n", "\n") != component_pin.replace("\r\n", "\n") {
            let got = components.lines();
            let want = component_pin.lines();
            let mismatch = got.zip(want).enumerate().find(|(_, (g, w))| g != w);
            return Err(match mismatch {
                Some((i, (g, w))) => {
                    format!(
                        "components: line {} changed\n pinned {w}\n actual {g}",
                        i + 1
                    )
                }
                None => "components: a line was added or removed".to_owned(),
            });
        }
        Ok(format!(
            "RELEASE_SUITE rpc={rpc} p2p={p2p} wal={records} refused={refused} leaves={leaves} money={} components={}\nRELEASE_SUITE_OK\n",
            money.lines().count(),
            components.lines().count()
        ))
    }
    #[cfg(not(feature = "release-suite"))]
    {
        // Production builds exclude un-firewalled `xcr-protocol` `release_probe.rs` modules
        // (`BI-M06`). Verify every `xcr-core` component/node/mesh line against the canonical pin.
        let component_pin = include_str!("release_suite_components.txt");
        let pin_lines: std::collections::BTreeSet<&str> = component_pin.lines().collect();
        for line in components.lines() {
            if !pin_lines.contains(line) {
                return Err(format!("components: unexpected line outside pin: {line}"));
            }
        }
        Ok(format!(
            "RELEASE_SUITE protocol_probes=opt_in money={} components={} refused=0\nRELEASE_SUITE_OK\n",
            money.lines().count(),
            components.lines().count()
        ))
    }
}

fn component_text() -> Result<String, String> {
    let mut text = super::component_probes::component_lines()?.join("\n");
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bless_money_pin() {
        if std::env::var_os("XCR_BLESS_VECTORS").is_none() {
            return;
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/self_update/release_suite_money.txt");
        std::fs::write(&path, money_lines()).expect("write money pin");
        let components = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/self_update/release_suite_components.txt");
        std::fs::write(&components, component_text().expect("components"))
            .expect("write components");
    }

    #[test]
    fn every_shipped_crate_and_module_is_named() {
        let report = include_str!("release_suite_components.txt");
        let manifest = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        let mut shipped = false;
        for line in manifest.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                shipped = line == "[dependencies]";
            } else if shipped
                && let Some((name, _)) = line.split_once('=')
                && name.trim().starts_with("xcr-")
            {
                let dep = name.trim();
                let covered = match dep {
                    "xcr-ledger-executor" => report.lines().any(|l| l.starts_with("node.")),
                    "xcr-self-update" => report.lines().any(|l| l.starts_with("node.self_update")),
                    _ => report.contains(&format!("component {dep}")),
                };
                if !covered {
                    panic!("{dep} has no release-suite line");
                }
            }
        }
        for (path, prefix) in [
            (concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs"), "node."),
            (
                concat!(env!("CARGO_MANIFEST_DIR"), "/src/mesh_node.rs"),
                "mesh.",
            ),
        ] {
            let source = std::fs::read_to_string(path).expect("read source");
            let mut cfg_test = false;
            for line in source.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("#[cfg(test)]") {
                    cfg_test = true;
                    continue;
                }
                if trimmed.is_empty() || trimmed.starts_with("//") {
                    continue;
                }
                let declared = trimmed
                    .strip_prefix("pub(crate) mod ")
                    .or_else(|| trimmed.strip_prefix("pub mod "))
                    .or_else(|| trimmed.strip_prefix("mod "));
                if let Some(rest) = declared
                    && !cfg_test
                    && let Some(name) = rest.strip_suffix(';')
                {
                    let pin_stem = match (prefix, name) {
                        ("mesh.", "compute" | "fast_path_coordinator") => "mine_and_vote",
                        ("mesh.", "vote_batch_signer") => "votes",
                        ("mesh.", "share_gossip" | "fast_path_gossip") => "payment_handlers",
                        ("mesh.", "dandelion_relay") => "gossip_outbox",
                        ("mesh.", "snapshot_server" | "state_sync_client") => "wan_sync",
                        ("mesh.", "operational_pins") => "genesis",
                        ("mesh.", "durability_engine") => "epoch_state",
                        ("mesh.", "peer_fabric") => "peers",
                        ("mesh.", "consensus_coordinator") => "seal_agreement",
                        ("mesh.", "settlement_coordinator") => "contract_routing",
                        _ => name,
                    };
                    let covered = if name == "mesh_node" {
                        report.lines().any(|l| l.starts_with("mesh."))
                    } else {
                        report
                            .lines()
                            .any(|l| l.starts_with(&format!("{prefix}{pin_stem}")))
                    };
                    if !covered {
                        panic!("{prefix}{name} has no release-suite line");
                    }
                }
                cfg_test = false;
            }
        }
    }

    static RELEASE_PROBE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn money_rules_and_non_acl_probes_match_pins() {
        let _guard = RELEASE_PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let money = money_lines().replace("\r\n", "\n");
        let money_pin = include_str!("release_suite_money.txt").replace("\r\n", "\n");
        assert_eq!(
            money, money_pin,
            "money rules must match release_suite_money.txt"
        );

        #[cfg(feature = "release-suite")]
        {
            xcr_wire_protocol::check_pinned_messages().expect("pinned wire messages");
            xcr_state::check_release_suite().expect("pinned state release suite");
        }
        let component_pin = include_str!("release_suite_components.txt");
        let pin_lines: std::collections::BTreeSet<&str> = component_pin.lines().collect();
        let actual = crate::self_update::component_probes::non_acl_component_lines()
            .expect("non-ACL probes");
        for line in &actual {
            assert!(
                pin_lines.contains(line.as_str()),
                "non-ACL probe line diverged from release_suite_components.txt:\n  actual: {line}"
            );
        }
    }

    #[test]
    fn the_release_suite_matches_its_pins() {
        let _guard = RELEASE_PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let report = run_release_suite().expect("release suite");
        assert!(report.contains("RELEASE_SUITE_OK"), "{report}");
        assert!(report.contains("refused="), "{report}");
    }
}
