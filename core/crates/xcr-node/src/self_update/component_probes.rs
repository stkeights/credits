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

//! One accept and one refuse for every crate compiled into this binary, and for every node
//! module whose decision can run on fixed inputs. The kernel is checked through every decision
//! it makes, because a kernel change ships inside this binary. The mesh's socket loop is named
//! by [`crate::mesh_node`] and is not started.

use std::collections::BTreeMap;
use std::path::PathBuf;

use xcr_consensus::{NetworkProfile, RuleSchedule};
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_primitives::{Amount, EpochId, Hash32};
use xcr_wal_store::PersistentLedger;

use xcr_self_update::auto_update_mode_from_env_value;
use xcr_self_update::health::{HealthMeter, HealthWatch, NO_SEAL_ROLLBACK, rollback_reason};
use xcr_self_update::shadow::required_shadow_seals;
use xcr_self_update::{AutoUpdateMode, is_release_side_document};

pub(super) fn component_lines() -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    #[cfg(feature = "release-suite")]
    {
        lines.extend(xcr_primitives::release_probe()?);
        lines.extend(xcr_codec::release_probe()?);
        lines.extend(xcr_csprng::release_probe()?);
        lines.extend(xcr_crypto::release_probe()?);
    }
    lines.extend(crypto_simd_lines()?);
    #[cfg(feature = "release-suite")]
    {
        lines.extend(xcr_ponc::release_probe()?);
        lines.extend(xcr_bulletproofs::release_probe()?);
        lines.extend(xcr_consensus::release_probe()?);
    }
    lines.extend(xcr_p2p::release_probe()?);
    #[cfg(feature = "release-suite")]
    {
        lines.extend(xcr_wire_protocol::release_probe()?);
        lines.extend(xcr_state::release_probe()?);
    }
    lines.extend(xcr_wal_store::release_probe()?);
    #[cfg(feature = "release-suite")]
    lines.extend(xcr_contracts::release_probe()?);
    lines.extend(xcr_release::release_probe()?);
    lines.extend(xcr_secrets::release_probe()?);
    #[cfg(feature = "release-suite")]
    {
        lines.extend(xcr_stark::release_probe()?);
        lines.extend(xcr_stark_circuits::release_probe()?);
    }
    lines.extend(xcr_gpu_sys::release_probe()?);
    #[cfg(feature = "release-suite")]
    {
        lines.extend(kernel_lines()?);
        lines.extend(xcr_state_transition::release_probe()?);
    }
    lines.extend(xcr_durable_fs::release_probe()?);
    lines.extend(node_lines()?);
    lines.extend(crate::mesh_node::mesh_component_lines()?);
    Ok(lines)
}

#[cfg(test)]
pub(super) fn non_acl_component_lines() -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    #[cfg(feature = "release-suite")]
    {
        lines.extend(xcr_primitives::release_probe()?);
        lines.extend(xcr_codec::release_probe()?);
        lines.extend(xcr_csprng::release_probe()?);
        lines.extend(xcr_crypto::release_probe()?);
    }
    lines.extend(crypto_simd_lines()?);
    #[cfg(feature = "release-suite")]
    {
        lines.extend(xcr_ponc::release_probe()?);
        lines.extend(xcr_bulletproofs::release_probe()?);
        lines.extend(xcr_consensus::release_probe()?);
    }
    lines.extend(xcr_p2p::release_probe()?);
    #[cfg(feature = "release-suite")]
    {
        lines.extend(xcr_wire_protocol::release_probe()?);
        lines.extend(xcr_state::release_probe()?);
    }
    lines.extend(xcr_wal_store::release_probe()?);
    #[cfg(feature = "release-suite")]
    lines.extend(xcr_contracts::release_probe()?);
    lines.extend(xcr_release::release_probe()?);
    #[cfg(feature = "release-suite")]
    {
        lines.extend(xcr_stark::release_probe()?);
        lines.extend(xcr_stark_circuits::release_probe()?);
    }
    lines.extend(xcr_gpu_sys::release_probe()?);
    #[cfg(feature = "release-suite")]
    {
        lines.extend(kernel_lines()?);
        lines.extend(xcr_state_transition::release_probe()?);
    }
    lines.extend(xcr_durable_fs::release_probe()?);
    lines.extend(node_lines()?);
    Ok(lines)
}

fn crypto_simd_lines() -> Result<Vec<String>, String> {
    xcr_crypto_simd::SimdBackend::detect()
        .verify_bit_exact()
        .map_err(|e| format!("xcr-crypto-simd parity failed: {e}"))?;
    Ok(vec![
        "component xcr-crypto-simd parity=bit_exact".to_owned(),
    ])
}

#[cfg(feature = "release-suite")]
fn kernel_lines() -> Result<Vec<String>, String> {
    xcr_epoch_kernel::release_probe()
}

fn node_lines() -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let dir = temp_dir("node")?;
    let mut ledger = PersistentLedger::open(dir.join("node.wal")).map_err(|e| e.to_string())?;
    let network = NetworkProfile::LocalDevnet;
    let chain = network.chain_domain();
    let rules = *RuleSchedule::for_network(network).rules_at(EpochId(0));
    let mut fees = 0i128;

    let seed = [0x61; 32];
    let limit = Amount::from_credits(40).ok_or("limit")?;
    let (address, public_key, sig) = xcr_contracts::account_registration::sign_account_registration(
        &chain,
        &seed,
        limit,
        Amount::ZERO,
    );
    let bad = crate::account_ops::execute_account_rpc(
        &chain,
        &xcr_p2p::NodeRpcRequest::RegisterAccount {
            address,
            public_key,
            grant_from_miner: Amount::ZERO,
            daily_limit: Amount::from_bits(1),
            signature: sig.clone(),
        },
        &mut ledger,
        &mut BTreeMap::new(),
        &mut fees,
        &rules,
        network,
        None,
        0,
    )
    .map_err(|e| format!("node.account_ops: {e}"))?;
    let opened = crate::account_ops::execute_account_rpc(
        &chain,
        &xcr_p2p::NodeRpcRequest::RegisterAccount {
            address,
            public_key,
            grant_from_miner: Amount::ZERO,
            daily_limit: limit,
            signature: sig,
        },
        &mut ledger,
        &mut BTreeMap::new(),
        &mut fees,
        &rules,
        network,
        None,
        0,
    )
    .map_err(|e| format!("node.account_ops: {e}"))?;
    let bad_is_error = bad
        .as_ref()
        .is_some_and(|(resp, _, _)| matches!(resp, xcr_p2p::NodeRpcResponse::Error(_)));
    let opened_ok = ledger.accounts.contains_key(&address);
    if !bad_is_error || !opened_ok || opened.is_none() {
        return Err("node.account_ops opened a Pocket for a signature of a different limit, or refused the owner's own".to_owned());
    }
    lines.push("node.account_ops wrong_limit_refused owner_opened".to_owned());

    let swaps = crate::contracts::execute_contract_rpc_at(
        &chain,
        &xcr_p2p::NodeRpcRequest::GetSwapOffers,
        &mut ledger,
        &mut BTreeMap::new(),
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.contracts: {e}"))?;
    let junk = crate::contracts::execute_contract_rpc_at(
        &chain,
        &xcr_p2p::NodeRpcRequest::PostSwapOffer {
            offer_bytes: vec![0],
        },
        &mut ledger,
        &mut BTreeMap::new(),
        &mut fees,
        &rules,
        0,
    );
    let junk_refused = match &junk {
        Err(_) => true,
        Ok((xcr_p2p::NodeRpcResponse::Error(_), _)) => true,
        Ok((
            xcr_p2p::NodeRpcResponse::ContractReceipt {
                accepted: false, ..
            },
            _,
        )) => true,
        Ok(_) => false,
    };
    if !matches!(swaps.0, xcr_p2p::NodeRpcResponse::SwapOfferList { .. }) || !junk_refused {
        return Err(format!("node.contracts list={:?} junk={junk:?}", swaps.0));
    }
    lines.push("node.contracts offer_list_accepted junk_offer_refused".to_owned());

    let polls = crate::exchange::execute_exchange_rpc_at(
        &chain,
        &xcr_p2p::NodeRpcRequest::GetPollSummary,
        &mut ledger,
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.exchange_and_polls: {e}"))?;
    let cancel = crate::exchange::execute_exchange_rpc_at(
        &chain,
        &xcr_p2p::NodeRpcRequest::CancelOrder {
            order_id: Hash32::ZERO,
            maker: address,
            maker_pubkey: Keypair::from_seed(
                SignatureScheme::HybridSchnorr25519MlDsa65,
                [0x62; 32],
            )
            .public_key(),
            signature_bytes: Vec::new(),
        },
        &mut ledger,
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.exchange_and_polls: {e}"))?;
    let cancel_refused = matches!(
        cancel.0,
        xcr_p2p::NodeRpcResponse::Error(_)
            | xcr_p2p::NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
    );
    if matches!(polls.0, xcr_p2p::NodeRpcResponse::Error(_)) || !cancel_refused {
        return Err(format!(
            "node.exchange_and_polls summary={:?} cancel={:?}",
            polls.0, cancel.0
        ));
    }
    lines.push("node.exchange_and_polls summary_accepted unsigned_cancel_refused".to_owned());

    let proof = xcr_consensus::BitcoinGenesisChainProof::new(vec![[0u8; 80]; 7])
        .map_err(|e| format!("node.genesis_unlock: {e}"))?;
    if xcr_consensus::BitcoinGenesisChainProof::new(Vec::new()).is_ok() {
        return Err("node.genesis_unlock accepted a proof with no headers".to_owned());
    }
    if crate::genesis_unlock::genesis_chain_candidate_from_headers_reply(&[], 0).is_some() {
        return Err("node.genesis_unlock read a genesis proof out of an empty reply".to_owned());
    }
    let refused = crate::genesis_unlock::judge_genesis_proof(true, None, &proof, |_| Err("bad"));
    if refused.is_ok() {
        return Err("node.genesis_unlock unlocked from a proof its verifier refused".to_owned());
    }
    lines.push("node.genesis_unlock empty_refused verifier_refused".to_owned());

    let grant = limited_grant();
    let (spend, expiry) = xcr_state_transition::session_keys::effective_limits(&ledger, &grant);
    if spend != grant.max_spend || expiry != grant.expiry_unix {
        return Err(
            "node.guardian_and_family ignored a grant that is not on the ledger".to_owned(),
        );
    }
    ledger.limited_key_limits.insert(
        grant.session_id,
        xcr_state::StoredLimitedKeyLimits {
            session_id: grant.session_id,
            max_spend: Amount::from_bits(1),
            expiry_unix: 1,
            version: 1,
        },
    );
    let (spend, _) = xcr_state_transition::session_keys::effective_limits(&ledger, &grant);
    if spend != Amount::from_bits(1) {
        return Err("node.guardian_and_family ignored the limit stored for a grant".to_owned());
    }
    lines.push("node.guardian_and_family grant_used stored_limit_used".to_owned());

    let notes = crate::pq_pool::execute_pq_pool_rpc_full(
        &chain,
        &xcr_p2p::NodeRpcRequest::GetPqPoolNotes { start_index: 0 },
        &mut ledger,
        &mut BTreeMap::new(),
        None,
        &mut fees,
        &rules,
    )
    .map_err(|e| format!("node.pq_pool: {e}"))?;
    let bad_tx = crate::pq_pool::execute_pq_pool_rpc_full(
        &chain,
        &xcr_p2p::NodeRpcRequest::PqPoolTransact { tx_bytes: vec![0] },
        &mut ledger,
        &mut BTreeMap::new(),
        None,
        &mut fees,
        &rules,
    );
    let notes_ok = matches!(
        notes,
        Some((ref resp, _, _)) if !matches!(resp, xcr_p2p::NodeRpcResponse::Error(_))
    );
    let bad_refused = match &bad_tx {
        Err(_) => true,
        Ok(Some((
            xcr_p2p::NodeRpcResponse::Error(_)
            | xcr_p2p::NodeRpcResponse::ContractReceipt {
                accepted: false, ..
            },
            _,
            _,
        ))) => true,
        Ok(_) => false,
    };
    if !notes_ok || !bad_refused {
        return Err(format!("node.pq_pool notes={notes:?} bad={bad_tx:?}"));
    }
    lines.push("node.pq_pool notes_accepted bad_tx_refused".to_owned());

    let prices = crate::execute_pools_rpc_at(
        &chain,
        &xcr_p2p::NodeRpcRequest::GetPoolsAndPrices,
        &mut ledger,
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.pools_and_onboarding: {e}"))?;
    let unsigned_price = crate::execute_pools_rpc_at(
        &chain,
        &xcr_p2p::NodeRpcRequest::SubmitPriceReport {
            tx_id: Hash32::ZERO,
            reporter: address,
            reporter_pubkey: Keypair::from_seed(
                SignatureScheme::HybridSchnorr25519MlDsa65,
                [0x64; 32],
            )
            .public_key(),
            feed_id: "aud".to_owned(),
            price_micros: 1,
            timestamp_unix: 0,
            signature_bytes: Vec::new(),
        },
        &mut ledger,
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.pools_and_onboarding: {e}"))?;
    let price_refused = matches!(
        unsigned_price.0,
        xcr_p2p::NodeRpcResponse::Error(_)
            | xcr_p2p::NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
    );
    if matches!(prices.0, xcr_p2p::NodeRpcResponse::Error(_)) || !price_refused {
        return Err(format!(
            "node.pools_and_onboarding prices={:?} report={:?}",
            prices.0, unsigned_price.0
        ));
    }
    lines.push("node.pools_and_onboarding prices_accepted unsigned_report_refused".to_owned());

    let status = crate::cosigner_cancel::copilot_status_reply(&ledger, &address, &rules, 0);
    if !matches!(
        status,
        xcr_p2p::NodeRpcResponse::CopilotStatus { in_force: None, .. }
    ) {
        return Err("node.cancel_copilot reported a co-pilot that was never registered".to_owned());
    }
    lines.push("node.cancel_copilot none_in_force".to_owned());

    let settled = crate::cancellable_sends::settle_due_cancellable_sends(&mut ledger, &rules, 0)
        .map_err(|e| format!("node.cancellable_sends: {e}"))?;
    let unsigned = crate::cancellable_sends::execute_cancellable_send_rpc(
        &chain,
        &xcr_p2p::NodeRpcRequest::CancelCancellableSend {
            send_id: Hash32::ZERO,
            sender: address,
            sender_pubkey: Keypair::from_seed(
                SignatureScheme::HybridSchnorr25519MlDsa65,
                [0x63; 32],
            )
            .public_key(),
            sig: Vec::new(),
        },
        &mut ledger,
        &mut fees,
        &rules,
        0,
    )
    .map_err(|e| format!("node.cancellable_sends: {e}"))?;
    let unsigned_refused = matches!(
        unsigned.0,
        xcr_p2p::NodeRpcResponse::Error(_)
            | xcr_p2p::NodeRpcResponse::ContractReceipt {
                accepted: false,
                ..
            }
    );
    if settled != 0 || !unsigned_refused {
        return Err(format!(
            "node.cancellable_sends settled={settled} cancel={:?}",
            unsigned.0
        ));
    }
    lines.push("node.cancellable_sends none_due unsigned_cancel_refused".to_owned());

    let vault_read = xcr_p2p::NodeRpcRequest::GetVaultState { owner: address };
    let not_vault = xcr_p2p::NodeRpcRequest::GetStatus;
    if !crate::vault::is_vault_read_rpc(&vault_read)
        || crate::vault::is_vault_read_rpc(&not_vault)
        || crate::inheritance::is_legacy_read_rpc(&not_vault)
    {
        return Err("node.vault_and_legacy classified a vault read as a write, or a status read as a vault read".to_owned());
    }
    lines.push("node.vault_and_legacy vault_read_is_read status_is_not".to_owned());

    let day = required_shadow_seals(None, 0);
    let short = required_shadow_seals(Some(10), 0);
    if day < short {
        return Err(
            "node.self_update asked for fewer shadow seals when there is no deadline".to_owned(),
        );
    }
    if auto_update_mode_from_env_value(Some("canary")) != Ok(Some(AutoUpdateMode::Canary))
        || auto_update_mode_from_env_value(Some("nope")).is_ok()
    {
        return Err("node.self_update accepted an auto-update mode that is not one".to_owned());
    }
    if !is_release_side_document("format=XCR_RELEASE_POLICY_ROTATION_V1\n")
        || is_release_side_document("format=XCR_NODE_RELEASE_V1\n")
    {
        return Err("node.self_update treated a node release as a side document, or a policy as a binary release".to_owned());
    }
    let watch = HealthWatch {
        previous_build: 1,
        build: 2,
        seal_ms: None,
        confirm_ms: None,
        until_epoch: 10,
    };
    let meter = HealthMeter::default();
    if rollback_reason(&watch, &meter, &[], std::time::Duration::ZERO).is_some()
        || rollback_reason(&watch, &meter, &[], NO_SEAL_ROLLBACK).is_none()
    {
        return Err("node.self_update rolled back a release that just started, or kept one that had sealed nothing".to_owned());
    }
    lines.push(format!(
        "node.self_update shadow_day={day} shadow_deadline={short} mode_parsed side_document health_rollback"
    ));

    if crate::logging::parse_log_format(Some("json")) != crate::logging::LogFormat::Json
        || crate::logging::parse_log_format(Some("text")) != crate::logging::LogFormat::Text
        || crate::logging::parse_log_format(None) != crate::logging::LogFormat::Text
    {
        return Err("node.logging mis-parsed log format selector".to_owned());
    }
    if crate::logging::format_rfc3339_utc(1_798_761_600) != "2027-01-01T00:00:00Z" {
        return Err("node.logging formatted Mainnet genesis timestamp incorrectly".to_owned());
    }
    let json_line = crate::logging::format_log_line(
        crate::logging::LogFormat::Json,
        1_798_761_600,
        crate::logging::LogLevel::Warn,
        "node",
        "a\"b\x1b[31m\nc",
    );
    let text_line = crate::logging::format_log_line(
        crate::logging::LogFormat::Text,
        1_798_761_600,
        crate::logging::LogLevel::Info,
        "node",
        "hello\x1b[31m\nworld",
    );
    if !json_line.contains("\\\"b\\u001b[31m\\nc")
        || json_line.contains('\n')
        || json_line.contains('\x1b')
        || text_line.contains('\n')
        || text_line.contains('\x1b')
    {
        return Err("node.logging failed to escape JSON or sanitize control bytes".to_owned());
    }
    lines.push("node.logging json_escaped text_sanitized rfc3339_genesis".to_owned());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(lines)
}

fn limited_grant() -> xcr_contracts::session_keys::LimitedKeyGrant {
    let owner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x71; 32]);
    let session = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x72; 32]);
    xcr_contracts::session_keys::LimitedKeyGrant {
        session_id: Hash32([0x73; 32]),
        owner: owner.address(),
        owner_pubkey: owner.public_key(),
        session_pubkey: session.public_key(),
        max_spend: Amount::from_bits(50),
        allowed_recipient: None,
        expiry_unix: 100,
        salt: [0; 16],
        owner_signature_bytes: Vec::new(),
        session_secret: None,
        allowed_opcodes: Vec::new(),
        per_asset_caps: Vec::new(),
        allowed_recipients: None,
        p256_webauthn_pk: None,
        webauthn_rp_id: String::new(),
        webauthn_origin: String::new(),
    }
}

fn temp_dir(name: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("xcr-release-suite-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{name} folder: {e}"))?;
    Ok(dir)
}
