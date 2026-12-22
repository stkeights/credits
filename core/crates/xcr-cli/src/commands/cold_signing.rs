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

//! Cold signing commands: prepare online, sign offline, broadcast; and claiming private
//! payments sent to a cold wallet the same way.

use xcr_cli::{
    ColdSignOutput, cli_cold_broadcast, cli_cold_claim_broadcast,
    cli_cold_claim_prepare_for_account, cli_cold_sign_offline,
    cli_cold_sign_offline_allow_unchecked, cli_export_view_key, cli_export_watch_pubkey_hex,
    cold_prepare_for_account, with_terminal_qr,
};
use xcr_crypto::domain_hash;
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::{Address, Amount, MIN_BASE_FEE_BITS};

use crate::{CliOpts, clean_term, fail};

/// Parses an optional rotated canonical `--address` (`address:...` or 64-hex) for cold-signing
/// online preparation commands (`DA-C4-07`), rejecting malformed or all-zero addresses.
pub(crate) fn parse_optional_cold_account(raw: &str) -> Result<Option<Address>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let addr = xcr_crypto::parse_payable_address(trimmed)
        .or_else(|| xcr_sdk::hex_decode_array::<32>(trimmed).map(Address::from_bytes))
        .ok_or_else(|| {
            format!(
                "invalid account address `{}` (expected checksummed `address:...` or 64-hex)",
                clean_term(trimmed)
            )
        })?;
    if addr == Address::default() {
        return Err(String::from("account address cannot be all-zero"));
    }
    Ok(Some(addr))
}

/// Returns the human-readable label for the actual signature scheme carried by `out` (`DA-C4-07`).
pub(crate) fn cold_sign_scheme_label(out: &ColdSignOutput) -> String {
    if let Ok(signed) = xcr_sdk::SignedColdTransfer::from_uri(&out.reply) {
        let scheme = match signed.signature() {
            xcr_crypto::Signature::FastSchnorr { scheme, .. }
            | xcr_crypto::Signature::PqWots { scheme, .. } => *scheme,
            xcr_crypto::Signature::Hybrid { .. } => {
                xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65
            }
            xcr_crypto::Signature::Hybrid87 { .. } => xcr_crypto::SignatureScheme::HybridMlDsa87,
            xcr_crypto::Signature::Multisig { .. } => xcr_crypto::SignatureScheme::HybridMultisig,
            xcr_crypto::Signature::SlhDsa(raw) => {
                if raw.len() == xcr_crypto::SLH_DSA_256S_SIG_WITH_PK_BYTES {
                    xcr_crypto::SignatureScheme::SlhDsa256s
                } else {
                    xcr_crypto::SignatureScheme::SlhDsa
                }
            }
        };
        return format!(
            "{} (quantum-safe)",
            crate::session::scheme_display_name(scheme)
        );
    }
    if out.reply.starts_with("xcrclaimsig1_") {
        return String::from("Stealth V3 unlinkable PQ spend claim");
    }
    String::from("quantum-safe")
}

/// `xcr-cli export-pubkey`.
pub(crate) fn cmd_export_pubkey(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_watch_pubkey_hex(&wallet_path) {
        Ok((addr, hex66)) => {
            println!("Pocket Address      : {addr}");
            println!("Watch-Only Pubkey   : {hex66}");
        }
        Err(e) => fail(&format!("export-pubkey failed: {e}")),
    };
}

/// `xcr-cli cold-prepare`.
pub(crate) fn cmd_cold_prepare(opts: &CliOpts) {
    let amount = opts.require_amount();
    if amount.is_zero() {
        fail("cold-prepare requires a non-zero `--amount <XCR>` (or `--chips <N>`)");
    }
    let account_address = parse_optional_cold_account(&opts.address_arg)
        .unwrap_or_else(|e| fail(&format!("cold-prepare invalid --address: {e}")));
    let CliOpts {
        node_addr,
        bundle_path,
        recipient,
        memo,
        pubkey_hex,
        ..
    } = opts.clone();
    {
        if pubkey_hex.trim().is_empty() {
            fail("pass `--pubkey <66-HEX>` from `export-pubkey`");
        }
        let os_ent = xcr_crypto::os_random_32();
        let ent = domain_hash("XCR.CLI.COLD_ENT.V1", &[&os_ent]).0;
        let bundle = match cold_prepare_for_account(
            account_address,
            &pubkey_hex,
            &recipient,
            amount,
            Amount::from_bits(MIN_BASE_FEE_BITS),
            &memo,
            ent,
            node_addr,
        ) {
            Ok(bundle) => bundle,
            Err(e) => fail(&format!("cold-prepare failed: {e}")),
        };
        if let Err(e) = bundle.save(&bundle_path) {
            fail(&format!("cold-prepare failed: {e}"));
        }
        println!(
            "Saved public Bulletproof bundle : {}",
            bundle_path.display()
        );
        println!(
            "Unsigned Air-Gap Payload        : {}\n",
            bundle.request_uri()
        );
        let parts = with_terminal_qr(bundle.request_qr_parts());
        let n = parts.len();
        println!(
            "Show these {n} QR codes to the offline device, in any order (`cold-sign --unsigned` also takes the parts as text). It checks who the payment goes to before it signs:"
        );
        for (i, (part, qr)) in parts.iter().enumerate() {
            println!("\n--- QR code {} of {n} ---", i + 1);
            println!("{qr}");
            println!("{part}");
        }
    }
}

/// Prints what the offline device signed and the reply to show the online device.
fn print_cold_sign_output(out: &ColdSignOutput) {
    println!("=== AIR-GAPPED OFFLINE SIGNER VERIFICATION (0 NETWORK SOCKETS) ===");
    for line in out.review.lines() {
        println!("{}", clean_term(&line));
    }
    if let Some(u) = out.unsigned() {
        println!("Nonce        : {}", u.nonce);
    }
    println!("Signature    : {}", cold_sign_scheme_label(out));
    println!("Signed Reply : {}\n", out.reply);
    let n = out.qr_parts.len();
    println!(
        "Or show these {n} QR codes to the watch-only device, in any order (its broadcast command also takes the parts as text):"
    );
    for (i, (part, qr)) in out.qr_parts.iter().enumerate() {
        println!("\n--- QR code {} of {n} ---", i + 1);
        println!("{qr}");
        println!("{part}");
    }
}

/// `xcr-cli cold-sign`.
pub(crate) fn cmd_cold_sign(opts: &CliOpts) {
    let CliOpts {
        wallet_path,
        unsigned_uri,
        allow_unchecked,
        ..
    } = opts.clone();
    {
        if unsigned_uri.trim().is_empty() {
            fail(
                "pass `--unsigned \"xcrunsigned2_...\"` (the whole request, or its xcrpart1_ QR parts; claim requests too)",
            );
        }
        let res = if allow_unchecked {
            cli_cold_sign_offline_allow_unchecked(&wallet_path, &unsigned_uri)
        } else {
            cli_cold_sign_offline(&wallet_path, &unsigned_uri)
        };
        match res {
            Ok(out) => print_cold_sign_output(&out),
            Err(e) => fail(&format!("cold-sign failed: {e}")),
        }
    }
}

/// `xcr-cli cold-broadcast`.
pub(crate) fn cmd_cold_broadcast(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        bundle_path,
        signed_uri,
        ..
    } = opts.clone();
    {
        if signed_uri.trim().is_empty() {
            fail("pass `--signed \"xcrsigned2_...\"` (the whole reply, or its xcrpart1_ QR parts)");
        }
        match cli_cold_broadcast(&bundle_path, &signed_uri, node_addr) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted,
                tx_id,
                finality_latency_ms,
                new_state_root,
                message,
                ..
            }) => {
                println!(
                    "Air-Gapped Tx Accepted : {accepted} ({})",
                    clean_term(&message)
                );
                println!("Tx ID                  : {tx_id}");
                println!("1-RTT WAN Latency      : {finality_latency_ms} ms");
                println!("New WAL State Root     : {new_state_root}");
            }
            Ok(other) => println!("Unexpected reply: {}", clean_term(&format!("{other:?}"))),
            Err(e) => fail(&format!("cold-broadcast failed: {e}")),
        }
    }
}

/// `xcr-cli export-view-key`.
pub(crate) fn cmd_export_view_key(opts: &CliOpts) {
    let CliOpts { wallet_path, .. } = opts.clone();
    match cli_export_view_key(&wallet_path) {
        Ok(view_key) => {
            println!("View Key            : {view_key}");
            println!(
                "Give it only to your own watch-only device: it finds your private payments so they can be claimed, and can't spend or claim anything, but it shows which payments are yours."
            );
        }
        Err(e) => fail(&format!("export-view-key failed: {e}")),
    };
}

/// `xcr-cli cold-claim-prepare`.
pub(crate) fn cmd_cold_claim_prepare(opts: &CliOpts) {
    let account_address = parse_optional_cold_account(&opts.address_arg)
        .unwrap_or_else(|e| fail(&format!("cold-claim-prepare invalid --address: {e}")));
    let CliOpts {
        node_addr,
        bundle_path,
        viewing_key,
        pubkey_hex,
        ..
    } = opts.clone();
    if viewing_key.trim().is_empty() || pubkey_hex.trim().is_empty() {
        fail(
            "pass `--viewing-key <xcrview1_...>` from `export-view-key` and `--pubkey <66-HEX>` from `export-pubkey`",
        );
    }
    let prepared = match cli_cold_claim_prepare_for_account(
        &viewing_key,
        account_address,
        &pubkey_hex,
        &bundle_path,
        node_addr,
    ) {
        Ok(prepared) => prepared,
        Err(e) => fail(&format!("cold-claim-prepare failed: {e}")),
    };
    println!("Scanned outputs : {}", prepared.scanned);
    println!("Your payments   : {}", prepared.found.len());
    for p in &prepared.found {
        println!(
            "  {} {}  {}",
            p.one_time_address,
            p.amount,
            clean_term(p.memo.as_deref().unwrap_or(""))
        );
    }
    let Some(bundle) = prepared.bundle else {
        println!("Nothing to claim.");
        return;
    };
    let claims = bundle.request.claims().len();
    println!(
        "Saved claim bundle : {} ({claims} payment(s) in this round)",
        bundle_path.display()
    );
    println!("Claim Request      : {}\n", bundle.request.to_uri());
    let parts = with_terminal_qr(bundle.request_qr_parts());
    let n = parts.len();
    println!("Show these {n} QR code(s) to the offline device (`cold-sign --unsigned`):");
    for (i, (part, qr)) in parts.iter().enumerate() {
        println!("\n--- QR code {} of {n} ---", i + 1);
        println!("{qr}");
        println!("{part}");
    }
}

/// `xcr-cli cold-claim-broadcast`.
pub(crate) fn cmd_cold_claim_broadcast(opts: &CliOpts) {
    let CliOpts {
        node_addr,
        bundle_path,
        signed_uri,
        ..
    } = opts.clone();
    if signed_uri.trim().is_empty() {
        fail("pass `--signed \"xcrclaimsig1_...\"` (the whole reply, or its xcrpart1_ QR parts)");
    }
    match cli_cold_claim_broadcast(&bundle_path, &signed_uri, node_addr) {
        Ok(outcomes) => {
            for o in outcomes {
                println!(
                    "{} claimed: {} {} ({}); Pocket balance {}",
                    o.one_time_address,
                    o.accepted,
                    o.claimed,
                    clean_term(&o.message),
                    o.new_account_balance
                );
            }
        }
        Err(e) => fail(&format!("cold-claim-broadcast failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::SignatureScheme;

    #[test]
    fn da_c4_07_cold_account_parser_and_active_scheme_label() {
        assert_eq!(parse_optional_cold_account("").unwrap(), None);
        assert_eq!(parse_optional_cold_account("   ").unwrap(), None);
        let addr = Address::from_bytes([0x3A; 32]);
        assert_eq!(
            parse_optional_cold_account(&xcr_crypto::format_payable_address(&addr)).unwrap(),
            Some(addr)
        );
        assert_eq!(
            parse_optional_cold_account(&xcr_sdk::hex_encode(addr.as_bytes())).unwrap(),
            Some(addr)
        );
        assert!(parse_optional_cold_account(&"00".repeat(32)).is_err());
        assert!(parse_optional_cold_account("not-an-address").is_err());

        // Verify `cold_sign_scheme_label` reports the actual active scheme (e.g. SLH-DSA-256s vs
        // Hybrid65) rather than hardcoding a legacy string.
        let chain = xcr_consensus::NetworkProfile::LocalDevnet.chain_domain();
        let unsigned = xcr_sdk::UnsignedColdTransfer {
            from: addr,
            to_stealth: Address::from_bytes([0x4B; 32]),
            stealth_view_tag: 0x07,
            amount: Amount::from_credits(1).unwrap(),
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            nonce: 0,
            value_commitment: [0x11; 32],
        };
        let mut slh_kp =
            xcr_sdk::account_keypair_for_scheme(&[0x77; 32], SignatureScheme::SlhDsa256s).unwrap();
        let signed = unsigned
            .sign_offline_with_keypair(&chain, addr, &mut slh_kp)
            .unwrap();
        let out = ColdSignOutput {
            review: xcr_sdk::ColdReview {
                from: Some(addr),
                recipient: xcr_sdk::ColdReviewRecipient::Unchecked {
                    one_time_address: unsigned.to_stealth,
                },
                amount: unsigned.amount,
                fee: unsigned.fee,
                total: unsigned.amount.saturating_add(unsigned.fee),
                memo: None,
                nonce: Some(unsigned.nonce),
                claims: 0,
            },
            request: xcr_sdk::ColdSignRequest::UncheckedTransfer(unsigned),
            reply: signed.to_uri(),
            qr_parts: Vec::new(),
        };
        let label = cold_sign_scheme_label(&out);
        assert!(
            label.contains("SLH-DSA-256s"),
            "expected SLH-DSA-256s in cold sign scheme label, got `{label}`"
        );
    }
}
