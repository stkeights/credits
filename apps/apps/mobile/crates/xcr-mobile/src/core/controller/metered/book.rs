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

//! The book of metered cheques this wallet wrote: each cheque's meter key and the highest
//! running total signed for it, encrypted with the wallet's seed. Written in the format core's
//! `MeterBook` reads (`xcr_wallet::metered_cheques`), so the same file opens in Credits Desktop's
//! wallet tools.

use std::path::{Path, PathBuf};

use xcr_primitives::{Address, Amount, ChainDomain, Hash32};
use xcr_sdk::hex::hex_encode;
use xcr_sdk::history::EncryptedActivityLog;
use xcr_sdk::{MeterReading, MeteredCheque, meter_keypair};
use xcr_wallet::{MeterBook, WrittenMeteredCheck};

/// The book's entry kinds. The first two are core's (`xcr_wallet::metered_cheques`), so its
/// `MeterBook` reads what is written here; the third is this app's note that the wallet
/// cancelled a cheque, which core's reader skips.
const KIND_WRITTEN: &str = "metered_check";
const KIND_READING: &str = "meter_reading";
pub(super) const KIND_CANCELLED: &str = "metered_cancelled";

/// The book's file for one wallet on one network.
pub fn meter_book_file(dir: &Path, wallet: &Address, net: &str) -> PathBuf {
    dir.join(format!("meters-{}-{net}.dat", wallet.short_hex()))
}

/// Adds one entry to the book and waits for it to be written. A failure is an error: a meter
/// key that was not saved cannot sign readings later.
pub(super) fn append(
    path: &Path,
    seed: &[u8; 32],
    kind: &str,
    amount: Amount,
    reference: String,
) -> Result<(), String> {
    let mut log = EncryptedActivityLog::load(path, seed);
    let r = xcr_crypto::os_random_32();
    let nonce = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]]);
    log.record_now(kind, amount, reference, "");
    log.save(path, seed, nonce)
        .map_err(|e| format!("Couldn't save to this phone: {e}"))
}

/// The ids of the cheques the book says this wallet cancelled.
pub(super) fn cancelled_in(path: &Path, seed: &[u8; 32]) -> Vec<String> {
    EncryptedActivityLog::load(path, seed)
        .entries()
        .iter()
        .filter(|e| e.kind == KIND_CANCELLED)
        .map(|e| e.reference.clone())
        .collect()
}

/// Writes a cheque for the network `chain` and saves its meter key before returning it.
/// Nothing is sent anywhere.
pub fn write_cheque(
    chain: &ChainDomain,
    book: &Path,
    seed: &[u8; 32],
    payee: Address,
    ceiling: Amount,
    expiry_unix: u64,
) -> Result<MeteredCheque, String> {
    let meter_secret = xcr_crypto::os_random_32();
    let salt = xcr_crypto::os_random_16();
    let check = MeteredCheque::issue(
        chain,
        seed,
        payee,
        ceiling,
        expiry_unix,
        meter_keypair(&meter_secret).public_key(),
        salt,
    )
    .map_err(|e| e.to_string())?;
    let reference = format!(
        "{}:{}:{}:{}:{}",
        check.check_id.to_hex(),
        hex_encode(payee.as_bytes()),
        expiry_unix,
        hex_encode(&salt),
        hex_encode(&meter_secret),
    );
    append(book, seed, KIND_WRITTEN, ceiling, reference)?;
    Ok(check)
}

/// One of this wallet's cheques from the book, signed again in full for the network `chain`.
/// The id it gets must be the one stored, so a damaged entry is never signed for. (Core's
/// `WrittenMeteredCheck::rebuild` does the same for the process-wide CLI network; this takes
/// the network of the node in use instead.)
pub(super) fn written(
    chain: &ChainDomain,
    book: &Path,
    seed: &[u8; 32],
    check_id: &Hash32,
) -> Result<(WrittenMeteredCheck, MeteredCheque), String> {
    let found = MeterBook::load(book, seed)
        .written
        .into_iter()
        .find(|w| w.check_id == *check_id)
        .ok_or("This wallet did not write that cheque on this phone.")?;
    let check = MeteredCheque::issue(
        chain,
        seed,
        found.payee,
        found.max_amount,
        found.expiry_unix,
        meter_keypair(&found.meter_secret).public_key(),
        found.salt,
    )
    .map_err(|e| e.to_string())?;
    if check.check_id != found.check_id {
        return Err(String::from(
            "This phone's record of that cheque is damaged, so it can't be signed for.",
        ));
    }
    Ok((found, check))
}

/// Signs the next reading for one of this wallet's cheques: `total` is everything owed so
/// far. The total is on record before the reading is returned. Needs no network.
pub fn sign_reading(
    chain: &ChainDomain,
    book: &Path,
    seed: &[u8; 32],
    check_id: &Hash32,
    total: Amount,
) -> Result<MeterReading, String> {
    let (found, check) = written(chain, book, seed, check_id)?;
    let reading = MeterReading::sign(
        chain,
        &found.meter_secret,
        &check,
        total,
        found.last_reading,
    )
    .map_err(|e| e.to_string())?;
    if found.last_reading != Some(total) {
        append(book, seed, KIND_READING, total, check_id.to_hex())?;
    }
    Ok(reading)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_sdk::sign_metered_cash;

    fn chain() -> ChainDomain {
        crate::core::net::Network::Testnet.profile().chain_domain()
    }

    fn xcr(n: u64) -> Amount {
        Amount::from_credits(u128::from(n)).unwrap()
    }

    fn temp_book(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("xcr_mobile_meter_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        xcr_secrets::ensure_owner_only_dir(&dir).unwrap();
        meter_book_file(&dir, &Address::from_bytes([9; 32]), "practice")
    }

    #[test]
    fn a_written_cheque_is_kept_in_the_book_core_reads_and_signs_rising_readings() {
        let book = temp_book("book");
        let payer = [0x41; 32];
        let payee_seed = [0x42; 32];
        let payee = xcr_sdk::account_keypair(&payee_seed).address();
        let check = write_cheque(&chain(), &book, &payer, payee, xcr(20), 1_900_000_000).unwrap();
        assert!(check.verify(&chain()).is_ok());
        assert_eq!(
            MeteredCheque::from_uri(&chain(), &check.to_uri()),
            Some(check.clone())
        );

        // Core's own reader finds the cheque and its meter key.
        let core = MeterBook::load(&book, &payer);
        assert_eq!(core.written.len(), 1);
        assert_eq!(core.written[0].check_id, check.check_id);
        assert_eq!(
            written(&chain(), &book, &payer, &check.check_id)
                .unwrap()
                .1
                .check_id,
            check.check_id
        );
        // Signed for another network, the cheque is not the one in the book.
        let mainnet = crate::core::net::Network::Mainnet.profile().chain_domain();
        assert!(written(&mainnet, &book, &payer, &check.check_id).is_err());
        // Another wallet's seed opens nothing.
        assert!(MeterBook::load(&book, &payee_seed).written.is_empty());

        let first = sign_reading(&chain(), &book, &payer, &check.check_id, xcr(3)).unwrap();
        assert!(first.verify_for(&chain(), &check).is_ok());
        let second = sign_reading(&chain(), &book, &payer, &check.check_id, xcr(7)).unwrap();
        assert_eq!(second.cumulative_amount, xcr(7));
        assert_eq!(
            MeterBook::load(&book, &payer).written[0].last_reading,
            Some(xcr(7))
        );

        // A running total never goes down and never passes the ceiling.
        let down = sign_reading(&chain(), &book, &payer, &check.check_id, xcr(5)).unwrap_err();
        assert!(down.contains("cannot go down"), "{down}");
        let over = sign_reading(&chain(), &book, &payer, &check.check_id, xcr(21)).unwrap_err();
        assert!(over.contains("ceiling"), "{over}");
        assert_eq!(
            MeterBook::load(&book, &payer).written[0].last_reading,
            Some(xcr(7))
        );

        // The payee can sign a cash for the reading's total, and for no more.
        assert!(sign_metered_cash(&chain(), &payee_seed, &check, &second, xcr(7)).is_ok());
        assert!(sign_metered_cash(&chain(), &payee_seed, &check, &second, xcr(8)).is_err());
        assert!(sign_metered_cash(&chain(), &payer, &check, &second, xcr(7)).is_err());
    }

    #[test]
    fn a_cancel_note_is_kept_without_disturbing_cores_reader() {
        let book = temp_book("cancel");
        let payer = [0x43; 32];
        let payee = Address::from_bytes([0x44; 32]);
        let a = write_cheque(&chain(), &book, &payer, payee, xcr(5), 1_900_000_000).unwrap();
        let b = write_cheque(&chain(), &book, &payer, payee, xcr(6), 1_900_000_000).unwrap();
        append(
            &book,
            &payer,
            KIND_CANCELLED,
            Amount::ZERO,
            a.check_id.to_hex(),
        )
        .unwrap();
        assert_eq!(cancelled_in(&book, &payer), vec![a.check_id.to_hex()]);
        let core = MeterBook::load(&book, &payer);
        assert_eq!(
            core.written.iter().map(|w| w.check_id).collect::<Vec<_>>(),
            vec![a.check_id, b.check_id]
        );
    }
}
