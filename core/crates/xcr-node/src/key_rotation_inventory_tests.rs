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

//! The inventory of `docs/KEY_ROTATION_PLAN.md` §2, kept by a scan of the node's own sources: no
//! handler decides who may act for an account by hashing a key and comparing it with the
//! account's address, or through a stateless helper that does, outside the exceptions listed
//! here with their reasons. Each exception must still be found, so the list cannot rot.

use std::fs;
use std::path::{Path, PathBuf};

/// The stateless forms that hash a key and compare it with an account (each has a ledger-aware
/// `_in` twin in `xcr-contracts`). Wallets keep using these; a node must not.
const STATELESS_CALLS: &[&str] = &[
    "verify_address_sig(",
    "verify_lane_sig(",
    "verify_bundle_sig(",
    "verify_gift_or_burn_sig(",
    "verify_gov_sig(",
    "verify_shield_sig(",
    "verify_free_transfer_sig(",
    "verify_deed_sig(",
    "verify_endorsement_sig(",
    "verify_handle_sig(",
    "verify_price_sig(",
    "verify_pool_sig(",
    "verify_owner_sig(",
    "verify_guardian_sig(",
    "verify_allowance_open(",
    "verify_guardian_registration_sig(",
    "verify_limited_key_adjust_sig(",
    "verify_trade_key_bind(",
    "check_metered_cash(",
    "check_metered_cancel(",
    "DigitalCheque::from_bytes(",
    "MeteredCheque::from_bytes(",
    "LimitedKeyGrant::from_bytes(",
    "AtomicSwapOffer::from_bytes(",
    ".verify_grant(",
    ".verify_signature(",
];

/// Where a key may still be hashed or checked statelessly, and why that is not "may this key act
/// for this account": `(file under crates/, the whole line, trimmed, reason)`.
const EXCEPTIONS: &[(&str, &str, &str)] = &[
    (
        "xcr-state-transition/src/cosigner_cancel.rs",
        "let cancel_id = copilot_cancel_digest(chain, send_id, sender, &copilot_pubkey.to_address());",
        "the co-pilot is a delegated key, registered and checked as a key, not as an account",
    ),
    (
        "xcr-state-transition/src/restricted_keys.rs",
        "let delegate = proxy_pubkey.to_address();",
        "looks up or stores a delegated key under its own hash",
    ),
    (
        "xcr-state-transition/src/restricted_keys.rs",
        "proxy_pubkey.to_address().short_hex(),",
        "names a delegated key in a message",
    ),
    (
        "xcr-state-transition/src/restricted_keys.rs",
        "proxy_pubkey.to_address().short_hex()",
        "names a delegated key in a message",
    ),
    (
        "xcr-state-transition/src/restricted_keys.rs",
        "let delegate = actor_pubkey.to_address();",
        "looks up a delegated key, which is stored under its own hash",
    ),
    (
        "xcr-state/src/ledger_apply/keys.rs",
        "let del = pk.to_address();",
        "stores a delegated key under its own hash",
    ),
    (
        "xcr-state/src/trade_keys.rs",
        "let delegate = pk.to_address();",
        "looks up a delegated trade key under its own hash",
    ),
    (
        "xcr-state/src/archival.rs",
        "if record.is_none() && leaf.public_key.to_address() != leaf.address {",
        "revival checks a never-rotated leaf; a rotated one is checked against its key record",
    ),
    (
        "xcr-state-transition/src/key_rotation.rs",
        "if !new_pubkey.verify(id.as_bytes(), new_key_pop_sig) {",
        "verifies proof-of-possession on the replacement key itself, not current-account authorization",
    ),
    (
        "xcr-state-transition/src/restricted_keys.rs",
        "let agent = policy.agent_key.to_address();",
        "looks up or stores a delegated AgentQuotaPolicy under its delegated agent key hash",
    ),
    (
        "xcr-state/src/ledger_state.rs",
        "let agent = policy.agent_key.to_address();",
        "stores a delegated AgentQuotaPolicy under its delegated agent key hash",
    ),
    (
        "xcr-state/src/disk_formats/node_envelopes.rs",
        "let owner_addr = self.owner_pubkey.to_address();",
        "local pay_to.policy file signature is self-contained and verified against owner_pubkey on disk before ledger load",
    ),
    (
        "xcr-state/src/disk_formats/node_envelopes.rs",
        "xcr_contracts::handles::verify_handle_sig(",
        "verifies self-contained hybrid signature of local pay_to.policy against owner_pubkey",
    ),
    (
        "xcr-state/src/undo.rs",
        "let agent = policy.agent_key.to_address();",
        "records undo entry for a delegated AgentQuotaPolicy stored under its delegated agent key hash",
    ),
    (
        "xcr-state/src/undo.rs",
        "let del = pk.to_address();",
        "records undo entry for a delegated key stored under its own hash",
    ),
    (
        "xcr-state/src/undo.rs",
        "let del = key.proxy_pubkey.to_address();",
        "records undo entry for a delegated trade key stored under its own hash",
    ),
    (
        "xcr-node/src/mesh_node/identity.rs",
        ".find(|h| h.owner == genesis_addr && h.owner_pubkey.to_address() == genesis_addr)",
        "recovers a handle's canonical genesis reward pubkey whose to_address matches the genesis account address, never authorizing spends",
    ),
    (
        "xcr-state/src/key_records.rs",
        "let old_active_addr = old_rec.active_pubkey.to_address();",
        "maintains the canonical active_pubkey_to_account reverse index inside xcr-state",
    ),
    (
        "xcr-state/src/key_records.rs",
        ".entry(new_rec.active_pubkey.to_address())",
        "maintains the canonical active_pubkey_to_account reverse index inside xcr-state",
    ),
    (
        "xcr-state/src/key_records.rs",
        ".entry(rec.active_pubkey.to_address())",
        "rebuilds the canonical active_pubkey_to_account reverse index inside xcr-state",
    ),
    (
        "xcr-state/src/key_records.rs",
        "let derived = pk.to_address();",
        "keys the canonical active_pubkey_to_account reverse index inside xcr-state",
    ),
    (
        "xcr-state/src/key_records.rs",
        "if rec.active_pubkey.to_address() == derived {",
        "fallback scan for canonical_account_for_pubkey inside xcr-state",
    ),
    (
        "xcr-state/src/key_records.rs",
        ".any(|(other, rec)| other != account && rec.active_pubkey.to_address() == derived)",
        "collision check for is_active_pubkey_claimed_by_other inside xcr-state",
    ),
    (
        "xcr-state/src/key_records.rs",
        ".find(|(_, rec)| rec.active_pubkey.to_address() == *addr)",
        "fallback lookup for canonical_genesis_pubkey_for_account inside xcr-state",
    ),
    (
        "xcr-node/src/mesh_node/identity.rs",
        "let direct = pk.to_address();",
        "maps a mining reward pubkey to its canonical genesis account address, never authorizing spends",
    ),
    (
        "xcr-node/src/mesh_node/identity.rs",
        "if handle.owner_pubkey.to_address() == handle.owner {",
        "keeps a handle's canonical genesis reward pubkey for mining payouts so rotated accounts receive rewards without creating orphans",
    ),
    (
        "xcr-node/src/mesh_node/share_gossip.rs",
        "if self.peers.wan_sync.peer.is_none() && author_pubkey.to_address() == share.author",
        "a share's author is a node identity, not an account",
    ),
    (
        "xcr-node/src/mesh_node/share_gossip.rs",
        "let addr = pk.to_address();",
        "a validator's key bundle names its node identity",
    ),
    (
        "xcr-node/src/mesh_node/relay_rewards.rs",
        "pubkey.to_address()",
        "an EdgeRelay share's author address is derived from its share public key, not an account spend authorization",
    ),
    (
        "xcr-node/src/mesh_node/startup.rs",
        ".to_address();",
        "a validator's key bundle names its node identity",
    ),
    (
        "xcr-node/src/mesh_node/seal_agreement/messages.rs",
        "|| !proposal.verify_signature(&chain, state.engine.committee())",
        "a seal proposal's committee signature, not an account's",
    ),
    (
        "xcr-state/src/light_client.rs",
        "if pk.to_address() != *addr || directory.insert(*addr, (pk, *w)).is_some() {",
        "validates a committee directory entry's validator node identity, not an account spend key",
    ),
    (
        "xcr-node/src/mesh_node/payment_verify.rs",
        "if job.share.epoch != job.epoch || job.author_pubkey.to_address() != job.share.author {",
        "a share's author is a validator node identity, not an account spend key",
    ),
    (
        "xcr-node/src/mesh_node.rs",
        "|| val_pk.to_address() != sh.author",
        "a seal share's author is a validator node identity, not an account spend key",
    ),
    (
        "xcr-state/src/ledger_apply/pq_pool.rs",
        "if supplied.to_address() != recipient {",
        "emergency pool exit binds a brand-new absent recipient account key only after verifying no key_record exists",
    ),
];

fn is_test_source(rel: &str) -> bool {
    rel.split('/').any(|part| {
        let stem = part.strip_suffix(".rs").unwrap_or(part);
        stem == "tests"
            || stem.ends_with("_tests")
            || stem.starts_with("test_")
            || stem.ends_with("_test_kit")
            || stem == "wire_test_kit"
    })
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Locates `xcr-protocol/crates` (or legacy `xcr-immutable/crates`) from Cargo's
/// `$CARGO_HOME/git/checkouts` cache matching `Cargo.lock`, or from a sibling checkout.
pub(crate) fn locate_immutable_crates(core_root: &Path) -> PathBuf {
    let lock_sha = fs::read_to_string(core_root.join("Cargo.lock"))
        .ok()
        .and_then(|lock| {
            lock.lines().find_map(|l| {
                let s = l
                    .strip_prefix("source = \"git+https://github.com/xcr-org/xcr-protocol.git")
                    .or_else(|| {
                        l.strip_prefix("source = \"git+https://github.com/xcr-org/xcr-protocol.git")
                    })?;
                let (_, sha) = s.trim_end_matches('"').rsplit_once('#')?;
                Some(sha.to_owned())
            })
        });
    if let Some(sha) = &lock_sha {
        let cargo_home = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(|h| PathBuf::from(h).join(".cargo"))
            });
        if let Some(home) = cargo_home
            && let Ok(repos) = fs::read_dir(home.join("git").join("checkouts"))
        {
            for repo in repos.flatten() {
                let repo_name = repo.file_name();
                let repo_str = repo_name.to_string_lossy();
                if !repo_str.starts_with("xcr-protocol-") && !repo_str.starts_with("xcr-immutable-")
                {
                    continue;
                }
                if let Ok(revs) = fs::read_dir(repo.path()) {
                    for rev in revs.flatten() {
                        let crates_dir = rev.path().join("crates");
                        let rev_name = rev.file_name();
                        let rev_str = rev_name.to_string_lossy();
                        if crates_dir.is_dir()
                            && !rev_str.is_empty()
                            && sha.starts_with(rev_str.as_ref())
                        {
                            return crates_dir;
                        }
                    }
                }
            }
        }
    }
    for dir_name in [
        "../protocol/crates",
        "../xcr-protocol/crates",
        "../xcr-immutable/crates",
    ] {
        let sibling = core_root.join(dir_name);
        if sibling.is_dir() {
            return sibling;
        }
    }
    core_root.join("../protocol/crates")
}

/// The non-test lines of every scanned source: `(file under crates/, line number, line)`. An
/// inline `#[cfg(test)] mod … {` block runs to the end of its file and is left out.
fn node_source_lines() -> Vec<(String, usize, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let core_root = crates.parent().unwrap();
    let rules = locate_immutable_crates(core_root);
    let roots = [
        (
            "xcr-state-transition/src",
            rules.join("contracts/xcr-state-transition/src"),
        ),
        ("xcr-node/src", crates.join("xcr-node/src")),
        ("xcr-state/src", rules.join("ledger/xcr-state/src")),
        ("xcr-wal-store/src", crates.join("xcr-wal-store/src")),
    ];
    let mut lines = Vec::new();
    for (label, dir) in roots {
        let mut files = Vec::new();
        rust_files(&dir, &mut files);
        files.sort();
        for path in files {
            let rest = path
                .strip_prefix(&dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let rel = if rest.is_empty() {
                label.to_owned()
            } else {
                format!("{label}/{rest}")
            };
            if is_test_source(&rel) {
                continue;
            }
            let text = fs::read_to_string(&path).unwrap();
            let all: Vec<&str> = text.lines().collect();
            for (i, line) in all.iter().enumerate() {
                if line.trim() == "#[cfg(test)]"
                    && all.get(i + 1).is_some_and(|next| {
                        let next = next.trim();
                        next.starts_with("mod ") && next.ends_with('{')
                    })
                {
                    break;
                }
                lines.push((rel.clone(), i + 1, (*line).to_owned()));
            }
        }
    }
    lines
}

/// What is wrong with one non-test source line: `may_act_near` says whether `may_act(` is within
/// three lines of it. An exception that excuses the line is marked in `used`.
fn problems_on(file: &str, line: &str, may_act_near: bool, used: &mut [bool]) -> Vec<String> {
    let code = line.trim();
    if code.starts_with("//") {
        return Vec::new();
    }
    let excused = EXCEPTIONS
        .iter()
        .position(|(f, whole, _)| *f == file && code == *whole);
    if let Some(i) = excused {
        used[i] = true;
        return Vec::new();
    }
    let mut problems = Vec::new();
    if code.contains("to_address()") {
        problems.push("hashes a key to an address".to_owned());
    }
    for call in STATELESS_CALLS {
        let found = code.match_indices(call).any(|(pos, _)| {
            call.starts_with('.')
                || call.contains("::")
                || !code[..pos]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
        });
        if found {
            problems.push(format!("calls the stateless `{call}`"));
        }
    }
    // A handler that checks a raw signature by an actor's key asks `may_act` right next to it.
    if file.starts_with("xcr-state-transition/")
        && (code.contains("pubkey.verify(") || code.contains("sp_pk.verify("))
        && !may_act_near
    {
        problems
            .push("checks an actor's signature without asking the ledger who may act".to_owned());
    }
    problems
}

/// Proves CLAIM-SAFE-04b: every handler that decides whether a key may act for an account asks
/// the ledger (`may_act`, `verify_account_sig_in` or an `_in` twin), so a rotated account's old
/// key acts nowhere. The only keys still matched by their hash are new accounts (an address is
/// born from its first key), delegated keys and node identities, each listed with its reason.
#[test]
fn no_node_handler_matches_an_account_to_a_key_by_hashing_the_key() {
    let lines = node_source_lines();
    assert!(lines.len() > 20_000, "the scan found the sources");
    let mut used = vec![false; EXCEPTIONS.len()];
    let mut problems = Vec::new();
    for (i, (file, no, line)) in lines.iter().enumerate() {
        let near = lines[i.saturating_sub(3)..(i + 4).min(lines.len())]
            .iter()
            .any(|(f, _, l)| f == file && l.contains("may_act("));
        for problem in problems_on(file, line, near, &mut used) {
            problems.push(format!(
                "crates/{file}:{no}: {}\n    {problem}",
                line.trim()
            ));
        }
    }
    for (i, (file, whole, why)) in EXCEPTIONS.iter().enumerate() {
        assert!(!why.is_empty());
        if !used[i] {
            problems.push(format!(
                "the exception `{whole}` in crates/{file} matches nothing: remove it"
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "{} places decide who may act for an account without the ledger \
         (docs/KEY_ROTATION_PLAN.md section 2):\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// The scan catches what it is for: a handler that hashes a key, calls a stateless helper, or
/// checks a raw signature with no `may_act` near it; and it skips test sources only.
#[test]
fn the_inventory_scan_catches_a_hashed_key_comparison() {
    let mut used = vec![false; EXCEPTIONS.len()];
    let htlc = "xcr-state-transition/src/htlc.rs";
    let hashed = "    if sender_pubkey.to_address() != *sender {";
    assert_eq!(problems_on(htlc, hashed, true, &mut used).len(), 1);
    let stateless = "    if !verify_address_sig(&d.public_key, &d.from, &id, &d.signature) {";
    assert_eq!(problems_on(htlc, stateless, true, &mut used).len(), 1);
    let twin = "    if !verify_address_sig_in(state, &d.public_key, &d.from, &id, &d.signature) {";
    assert!(problems_on(htlc, twin, true, &mut used).is_empty());
    let raw = "        .is_some_and(|s| sender_pubkey.verify(expected_id.as_bytes(), &s));";
    assert_eq!(problems_on(htlc, raw, false, &mut used).len(), 1);
    assert!(problems_on(htlc, raw, true, &mut used).is_empty());
    // An exception excuses its own line in its own file only.
    let delegate = "let delegate = actor_pubkey.to_address();";
    assert!(
        problems_on(
            "xcr-state-transition/src/restricted_keys.rs",
            delegate,
            false,
            &mut used
        )
        .is_empty()
    );
    assert_eq!(problems_on(htlc, delegate, false, &mut used).len(), 1);
    assert!(is_test_source("xcr-node/src/key_rotation_tests.rs"));
    assert!(is_test_source("xcr-node/src/mesh_node/tests/seal.rs"));
    assert!(!is_test_source("xcr-state-transition/src/htlc.rs"));
}
