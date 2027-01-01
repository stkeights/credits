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

//! 2-of-3 P2P fiat-escrow CLI commands (`C-29b`):
//! - `fiat-escrow-lock`: seller locks `trade_xcr + seller_bond_xcr` with explicit buyer & mediator keys
//! - `fiat-escrow-inspect`: decodes and validates an `xcrfiat1_...` escrow ticket for the active network
//! - `fiat-escrow-buyer-sign`: buyer signs the canonical happy-path release after sending fiat
//! - `fiat-escrow-release`: seller co-signs the buyer's signature and settles the 2-of-3 CredScript vault

use xcr_cli::fiat_escrow::{
    buyer_sign_fiat_sent, decode_fiat_escrow_ticket_for_network, encode_fiat_escrow_ticket,
    lock_fiat_escrow_with_mediator, seller_release_fiat_escrow,
};
use xcr_consensus::NetworkProfile;
use xcr_crypto::{PublicKey, SignatureScheme};
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::Amount;
use xcr_sdk::hex_decode;

use crate::{CliOpts, clean_term, fail};

/// Decodes a 66-hex self-tagged public key (`scheme_byte (1B) || key_bytes (32B)`).
pub(crate) fn parse_tagged_pubkey_hex(raw: &str, flag: &str) -> Result<PublicKey, String> {
    let bytes = hex_decode(raw.trim())
        .ok_or_else(|| format!("{flag} must be 66 hex characters (1-byte scheme + 32-byte key)"))?;
    if bytes.len() != 33 {
        return Err(format!(
            "{flag} must be 66 hex characters (33 bytes), got {} bytes",
            bytes.len()
        ));
    }
    let scheme = SignatureScheme::from_u8(bytes[0]).ok_or_else(|| {
        format!(
            "{flag} contains unknown signature scheme 0x{:02x}",
            bytes[0]
        )
    })?;
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[1..33]);
    Ok(PublicKey {
        scheme,
        merkle_root: xcr_primitives::Hash32(root),
    })
}

/// Validates mediator key presence for `fiat-escrow-lock`: Mainnet strictly requires an explicit
/// `--mediator-pubkey <66-hex>` (never silently falling back to the Testnet demo mediator, `C-29b`).
pub(crate) fn resolve_mediator_pubkey_for_network(
    network: NetworkProfile,
    mediator_hex: &str,
) -> Result<Option<PublicKey>, String> {
    let trimmed = mediator_hex.trim();
    if trimmed.is_empty() {
        if network == NetworkProfile::Mainnet {
            return Err(String::from(
                "Mainnet fiat-escrow-lock requires an explicit quantum-safe `--mediator-pubkey <66-hex>` (the Testnet demo mediator is disabled on Mainnet)",
            ));
        }
        return Ok(None);
    }
    parse_tagged_pubkey_hex(trimmed, "--mediator-pubkey").map(Some)
}

/// `xcr-cli fiat-escrow-lock --pubkey <buyer-66-hex> --amount <trade-XCR> [--bond <bond-XCR>]
/// [--mediator-pubkey <mediator-66-hex>] [--fiat-label <e.g. "USD 100 via SEPA">]`.
pub(crate) fn cmd_fiat_escrow_lock(opts: &CliOpts) {
    let buyer_pk = parse_tagged_pubkey_hex(&opts.pubkey_hex, "--pubkey")
        .unwrap_or_else(|e| fail(&format!("fiat-escrow-lock failed: {e}")));
    let mediator_pk =
        resolve_mediator_pubkey_for_network(xcr_cli::cli_network(), &opts.mediator_pubkey_hex)
            .unwrap_or_else(|e| fail(&format!("fiat-escrow-lock failed: {e}")));
    let trade_xcr = opts.require_amount();
    let bond_xcr = opts.bond_amount.unwrap_or(Amount::ZERO);
    let fiat_label = if opts.fiat_label.trim().is_empty() {
        "FIAT"
    } else {
        opts.fiat_label.trim()
    };
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("fiat-escrow-lock failed opening wallet: {e}")));
    match opts.call_rpc(|peer| {
        lock_fiat_escrow_with_mediator(
            unlocked.network_seed(),
            buyer_pk,
            mediator_pk,
            trade_xcr,
            bond_xcr,
            fiat_label,
            peer,
        )
    }) {
        Ok((escrow, resp)) => {
            let ticket = encode_fiat_escrow_ticket(&escrow);
            match resp {
                NodeRpcResponse::ContractReceipt {
                    accepted,
                    contract_id,
                    new_state_root,
                    message,
                    ..
                } => {
                    println!("Fiat Escrow Locked : {accepted} ({})", clean_term(&message));
                    println!("Vault ID           : {contract_id}");
                    println!(
                        "Trade XCR          : {}",
                        escrow.trade_xcr.format_symbolic()
                    );
                    println!(
                        "Seller Bond        : {}",
                        escrow.seller_bond_xcr.format_symbolic()
                    );
                    println!("Fiat Terms         : {}", clean_term(&escrow.fiat_label));
                    println!("WAL State Root     : {new_state_root}");
                    println!("Escrow Ticket      : {ticket}");
                    if !accepted {
                        std::process::exit(1);
                    }
                }
                other => println!("Unexpected reply   : {}", clean_term(&format!("{other:?}"))),
            }
        }
        Err(e) => fail(&format!("fiat-escrow-lock failed: {e}")),
    }
}

/// `xcr-cli fiat-escrow-inspect --ticket <xcrfiat1_...>`.
pub(crate) fn cmd_fiat_escrow_inspect(opts: &CliOpts) {
    let ticket = opts.ticket_arg.trim();
    if ticket.is_empty() {
        fail("fiat-escrow-inspect requires `--ticket <xcrfiat1_...>`");
    }
    let Some(esc) = decode_fiat_escrow_ticket_for_network(ticket, xcr_cli::cli_network()) else {
        fail(
            "fiat-escrow-inspect rejected ticket: malformed, duplicate parties, invalid script hash, or non-PQ/demo mediator on Mainnet",
        );
    };
    println!("Vault ID       : {}", esc.vault_id);
    println!("Seller Address : {}", esc.seller_address);
    println!("Buyer Address  : {}", esc.buyer_address);
    println!("Trade Amount   : {}", esc.trade_xcr.format_symbolic());
    println!("Seller Bond    : {}", esc.seller_bond_xcr.format_symbolic());
    println!("Fiat Terms     : {}", clean_term(&esc.fiat_label));
    println!("CredScript URI : {}", clean_term(&esc.script_uri));
}

/// `xcr-cli fiat-escrow-buyer-sign --ticket <xcrfiat1_...>`.
pub(crate) fn cmd_fiat_escrow_buyer_sign(opts: &CliOpts) {
    let ticket = opts.ticket_arg.trim();
    if ticket.is_empty() {
        fail("fiat-escrow-buyer-sign requires `--ticket <xcrfiat1_...>`");
    }
    let Some(esc) = decode_fiat_escrow_ticket_for_network(ticket, xcr_cli::cli_network()) else {
        fail("fiat-escrow-buyer-sign rejected ticket for the active network");
    };
    let unlocked = opts.unlock_wallet().unwrap_or_else(|e| {
        fail(&format!(
            "fiat-escrow-buyer-sign failed opening wallet: {e}"
        ))
    });
    match buyer_sign_fiat_sent(unlocked.network_seed(), &esc) {
        Ok(sig_hex) => {
            println!("Vault ID            : {}", esc.vault_id);
            println!("Buyer Co-Signature  : {sig_hex}");
            println!(
                "Send this signature to the seller to run `xcr-cli fiat-escrow-release --ticket <TICKET> --signatures <SIG>`."
            );
        }
        Err(e) => fail(&format!("fiat-escrow-buyer-sign failed: {e}")),
    }
}

/// `xcr-cli fiat-escrow-release --ticket <xcrfiat1_...> --signatures <buyer-sig-hex>`.
pub(crate) fn cmd_fiat_escrow_release(opts: &CliOpts) {
    let ticket = opts.ticket_arg.trim();
    if ticket.is_empty() {
        fail("fiat-escrow-release requires `--ticket <xcrfiat1_...>`");
    }
    let buyer_sig = opts.multisig_signatures_csv.as_str().trim();
    if buyer_sig.is_empty() {
        fail("fiat-escrow-release requires `--signatures <buyer-cosig-hex>`");
    }
    let Some(esc) = decode_fiat_escrow_ticket_for_network(ticket, xcr_cli::cli_network()) else {
        fail("fiat-escrow-release rejected ticket for the active network");
    };
    let unlocked = opts
        .unlock_wallet()
        .unwrap_or_else(|e| fail(&format!("fiat-escrow-release failed opening wallet: {e}")));
    match opts
        .call_rpc(|peer| seller_release_fiat_escrow(unlocked.network_seed(), &esc, buyer_sig, peer))
    {
        Ok(NodeRpcResponse::ContractReceipt {
            accepted,
            contract_id,
            amount,
            new_state_root,
            message,
        }) => {
            println!(
                "Fiat Escrow Released : {accepted} ({})",
                clean_term(&message)
            );
            println!("Vault ID             : {contract_id}");
            println!("Settled Amount       : {}", amount.format_symbolic());
            println!("WAL State Root       : {new_state_root}");
            if !accepted {
                std::process::exit(1);
            }
        }
        Ok(other) => println!(
            "Unexpected reply     : {}",
            clean_term(&format!("{other:?}"))
        ),
        Err(e) => fail(&format!("fiat-escrow-release failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fiat_escrow_requires_explicit_mediator_on_mainnet() {
        let err = resolve_mediator_pubkey_for_network(NetworkProfile::Mainnet, "").unwrap_err();
        assert!(err.contains("--mediator-pubkey"));
        assert_eq!(
            resolve_mediator_pubkey_for_network(NetworkProfile::LocalDevnet, "").unwrap(),
            None
        );
        assert!(parse_tagged_pubkey_hex("not-hex", "--pubkey").is_err());
    }
}
