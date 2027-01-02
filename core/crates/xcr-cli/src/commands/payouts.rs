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

//! Atomic multi-payout (`batch-pay` / `pay-multi`, `IFR-13`) and split-bill commands.

use xcr_cli::{BatchPaymentItem, cli_send_batch_fast_transfer, cli_split_bill_invoices};
use xcr_p2p::NodeRpcResponse;
use xcr_primitives::MAX_BATCH_FAST_OUTPUTS;
use xcr_sdk::parse_decimal_xcr;

use crate::{CliOpts, clean_term, fail};

/// Parses a comma-separated batch specification (`"dest1:4.50:Coffee,dest2:0.50:Tip"`) into
/// [`BatchPaymentItem`] records for atomic [`cli_send_batch_fast_transfer`] (`IFR-13`).
pub(crate) fn parse_batch_payment_items(spec: &str) -> Result<Vec<BatchPaymentItem>, String> {
    let mut out = Vec::new();
    for raw_entry in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        // Note: stealth/public URIs may contain `:` (`address/private:...`, `address:...`, `xcr:...`).
        // Split from the right or handle known URI prefixes cleanly:
        let (recipient, amount_str, memo) = split_batch_entry(raw_entry)?;
        let amount = parse_decimal_xcr(amount_str).ok_or_else(|| {
            format!(
                "invalid decimal XCR amount `{}` in batch entry `{}`",
                clean_term(amount_str),
                clean_term(raw_entry)
            )
        })?;
        if amount.is_zero() {
            return Err(format!(
                "batch entry `{}` must have a non-zero amount",
                clean_term(raw_entry)
            ));
        }
        out.push(BatchPaymentItem {
            recipient: recipient.to_owned(),
            amount,
            memo: memo.to_owned(),
        });
    }
    if out.is_empty() {
        return Err(String::from(
            "pass `--batch \"dest1:4.50:Coffee,dest2:0.50:Tip\"`",
        ));
    }
    Ok(out)
}

fn split_batch_entry(entry: &str) -> Result<(&str, &str, &str), String> {
    // Handles both plain handles (`@alice.xcr:4.50:Coffee`) and colon-bearing URIs
    // (`address/private:deadbeef...:4.50:Coffee` or `address:deadbeef...:4.50`).
    let mut start_search = 0usize;
    for prefix in ["address/private:", "address/shielded:", "address:", "xcr:"] {
        if entry.starts_with(prefix) {
            start_search = prefix.len();
            break;
        }
    }
    let rest = &entry[start_search..];
    let Some(rel_sep) = rest.find(':') else {
        return Err(format!(
            "batch entry `{}` must be `<recipient>:<amount>[:<memo>]`",
            clean_term(entry)
        ));
    };
    let split_at = start_search + rel_sep;
    let recipient = entry[..split_at].trim();
    if recipient.is_empty() {
        return Err(format!(
            "batch entry `{}` is missing a recipient",
            clean_term(entry)
        ));
    }
    let after = &entry[split_at + 1..];
    let (amount_str, memo) = match after.split_once(':') {
        Some((a, m)) => (a.trim(), m.trim()),
        None => (after.trim(), ""),
    };
    Ok((recipient, amount_str, memo))
}

/// `xcr-cli batch-pay` / `xcr-cli pay-multi` (`IFR-13` atomic `BatchFastTransfer`).
pub(crate) fn cmd_pay_multi(opts: &CliOpts) {
    let items = parse_batch_payment_items(&opts.batch_spec)
        .unwrap_or_else(|e| fail(&format!("{} failed: {e}", opts.cmd)));
    let total_batches = items.len().div_ceil(MAX_BATCH_FAST_OUTPUTS);
    let mut settled_legs = 0usize;
    for (batch_idx, chunk) in items.chunks(MAX_BATCH_FAST_OUTPUTS).enumerate() {
        match opts.call_rpc(|peer| {
            cli_send_batch_fast_transfer(&opts.wallet_path, chunk, None, None, peer)
        }) {
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: true,
                tx_id,
                finality_latency_ms,
                fee_worker,
                fee_burned,
                new_state_root,
                message,
            }) => {
                settled_legs += chunk.len();
                println!(
                    "Atomic Batch {}/{total_batches} Settled ({} recipients, {finality_latency_ms} ms): {}",
                    batch_idx + 1,
                    chunk.len(),
                    clean_term(&message)
                );
                println!("  Tx ID          : {tx_id}");
                println!("  Fee Split      : worker={fee_worker} | burned={fee_burned}");
                println!("  WAL State Root : {new_state_root}");
                for (idx, item) in chunk.iter().enumerate() {
                    let memo_note = if item.memo.is_empty() {
                        String::new()
                    } else {
                        format!(" | memo=\"{}\"", clean_term(&item.memo))
                    };
                    println!(
                        "  {:>2}. {:<24} | {}{memo_note}",
                        idx + 1,
                        clean_term(&item.recipient),
                        item.amount.format_symbolic()
                    );
                }
            }
            Ok(NodeRpcResponse::FastPayReceipt {
                accepted: false,
                message,
                ..
            }) => fail(&format!(
                "{} batch {}/{total_batches} refused: {}",
                opts.cmd,
                batch_idx + 1,
                clean_term(&message)
            )),
            Ok(other) => fail(&format!(
                "{} unexpected reply: {}",
                opts.cmd,
                clean_term(&format!("{other:?}"))
            )),
            Err(e) => fail(&format!(
                "{} batch {}/{total_batches} failed: {e}",
                opts.cmd,
                batch_idx + 1
            )),
        }
    }
    println!("Total Settled    : {settled_legs} recipient(s) across {total_batches} atomic tx(s)");
}

/// `xcr-cli split-bill`.
pub(crate) fn cmd_split_bill(opts: &CliOpts) {
    let amount = opts.require_amount();
    let CliOpts {
        wallet_path,
        memo,
        split_ways,
        ..
    } = opts.clone();
    match cli_split_bill_invoices(&wallet_path, amount, split_ways, &memo) {
        Ok(items) => {
            println!(
                "Split {} across {split_ways} shares:",
                amount.format_symbolic()
            );
            for (idx, amt, uri) in items {
                println!("  Share #{idx}: {} -> {uri}", amt.format_symbolic());
            }
        }
        Err(e) => fail(&format!("split-bill failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_batch_payment_items_supports_handles_and_colon_uris() {
        let items = parse_batch_payment_items(
            "@alice.xcr:4.50:Coffee,address/private:abcd1234:0.50:Tip,address:deadbeef:1.25",
        )
        .unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].recipient, "@alice.xcr");
        assert_eq!(items[0].amount, parse_decimal_xcr("4.50").unwrap());
        assert_eq!(items[0].memo, "Coffee");
        assert_eq!(items[1].recipient, "address/private:abcd1234");
        assert_eq!(items[1].amount, parse_decimal_xcr("0.50").unwrap());
        assert_eq!(items[1].memo, "Tip");
        assert_eq!(items[2].recipient, "address:deadbeef");
        assert_eq!(items[2].amount, parse_decimal_xcr("1.25").unwrap());
        assert_eq!(items[2].memo, "");

        assert!(parse_batch_payment_items("").is_err());
        assert!(parse_batch_payment_items("@alice.xcr:0:Zero").is_err());
        assert!(parse_batch_payment_items("@alice.xcr:notanumber").is_err());
    }
}
