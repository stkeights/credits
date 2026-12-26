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

use super::*;
use xcr_crypto::derive_stealth_output;

#[test]
fn receipt_book_round_trips_encrypted() {
    let dir = std::env::temp_dir().join(format!("xcr_receipt_book_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let seed = [0x44; 32];
    let path = receipt_book_path(&dir, &seed, "practice");
    let shop = xcr_sdk::stealth_keypair(&[0x45; 32]);
    let customer = xcr_sdk::stealth_keypair(&seed);
    let (output, _) = derive_stealth_output(&shop.meta_address(), &[1; 32]).unwrap();
    let receipt = PaymentReceipt {
        created_unix: 5,
        invoice: "INV-1".into(),
        payment: PaymentEvidence::Private {
            from: Address([3; 32]),
            amount: Amount::from_credits(2).unwrap(),
            fee: fee(),
            nonce: 1,
            commitment: Hash32([4; 32]),
            output,
            expires_epoch: None,
        },
        iso20022: None,
        travel_rule: None,
        return_address: ReturnAddress::new(&customer.meta_address(), [2; 32], "Refund"),
    };
    let mut book = ReceiptBook::default();
    book.records.push(ReceiptRecord {
        receipt: receipt.clone(),
        received_unix: 9,
        confirmed: true,
        refunded: Amount::ZERO,
        refund_tx: None,
    });
    book.save(&path, &seed).unwrap();
    let seg0 = dir.join(format!(
        "{}.seg.000000",
        path.file_name().unwrap().to_string_lossy()
    ));
    assert!(
        xcr_sdk::owner_only::is_owner_only(&seg0),
        "receipt book segment must be written owner-only"
    );
    let raw = xcr_sdk::owner_only::read_owner_only_file(&seg0).unwrap();
    assert!(!raw.windows(5).any(|w| w == b"INV-1"));
    let back = ReceiptBook::load(&path, &seed).unwrap();
    assert_eq!(back.records, book.records);
    let rows = back.rows();
    assert!(rows[0].can_refund);
    assert_eq!(back.find_invoice("INV-1").unwrap().receipt, receipt);

    // Wrong wallet key MUST return Err(InvalidData), never silently return empty (H12).
    let wrong_key_err = ReceiptBook::load(&path, &[0x99; 32]).unwrap_err();
    assert_eq!(wrong_key_err.kind(), io::ErrorKind::InvalidData);

    // Corrupted segment header authentication MUST return Err(InvalidData) and refund_receipt
    // MUST refuse without overwriting or truncating the damaged file (H12).
    let mut corrupted = raw.clone();
    corrupted[30] ^= 0xFF;
    xcr_sdk::owner_only::write_owner_only_file(&seg0, &corrupted).unwrap();
    let corrupt_err = ReceiptBook::load(&path, &seed).unwrap_err();
    assert_eq!(corrupt_err.kind(), io::ErrorKind::InvalidData);
    let refund_err = refund_receipt(
        &seed,
        &path,
        &receipt.id(&crate::cli_chain()),
        Amount::from_credits(1).unwrap(),
        10,
        "127.0.0.1:1".parse().unwrap(),
    )
    .unwrap_err();
    assert!(
        refund_err.contains("Couldn't open the receipt book"),
        "expected corruption propagation, got: {refund_err}"
    );
    assert_eq!(
        xcr_sdk::owner_only::read_owner_only_file(&seg0).unwrap(),
        corrupted,
        "corrupted receipt book must never be overwritten with empty state"
    );

    // Verify persistent OS lock acquisition serializes concurrent access:
    let lock = ReceiptBook::lock_file(&path).unwrap();
    assert!(ReceiptBook::lock_path(&path).exists());
    drop(lock);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn receipt_book_exceeds_16_mib_across_rolling_segments_with_o1_append_and_migrates_legacy() {
    let dir = std::env::temp_dir().join(format!(
        "xcr_receipt_book_16mib_{}_{}",
        std::process::id(),
        xcr_crypto::os_random_32()[0]
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let seed = [0x54; 32];
    let path = receipt_book_path(&dir, &seed, "practice");
    let shop = xcr_sdk::stealth_keypair(&[0x55; 32]);
    let customer = xcr_sdk::stealth_keypair(&seed);
    let (output, _) = derive_stealth_output(&shop.meta_address(), &[7; 32]).unwrap();
    let ret = ReturnAddress::new(&customer.meta_address(), [8; 32], "Refund");

    // 1. Legacy monolithic receipt book loads and auto-migrates on first `append_record`.
    let legacy_rec = ReceiptRecord {
        receipt: PaymentReceipt {
            created_unix: 1,
            invoice: "LEGACY-0".into(),
            payment: PaymentEvidence::Private {
                from: Address([1; 32]),
                amount: Amount::from_credits(1).unwrap(),
                fee: fee(),
                nonce: 0,
                commitment: Hash32([1; 32]),
                output: output.clone(),
                expires_epoch: None,
            },
            iso20022: None,
            travel_rule: None,
            return_address: ret.clone(),
        },
        received_unix: 1,
        confirmed: true,
        refunded: Amount::ZERO,
        refund_tx: None,
    };
    let legacy_book = ReceiptBook {
        records: vec![legacy_rec.clone()],
    };
    legacy_book.save_legacy_monolithic(&path, &seed).unwrap();
    assert!(!xcr_sdk::EncryptedSegmentedLog::has_segments(&path));
    assert_eq!(ReceiptBook::load(&path, &seed).unwrap().records.len(), 1);

    // 2. Append 10,050 receipts (> 16 MiB total across rolling 4 MiB segments!) via batch + O(1) append.
    let mut bulk = ReceiptBook {
        records: Vec::with_capacity(10_050),
    };
    bulk.records.push(legacy_rec);
    for i in 1..10_050u64 {
        let mut cm = [0u8; 32];
        cm[..8].copy_from_slice(&i.to_le_bytes());
        bulk.records.push(ReceiptRecord {
            receipt: PaymentReceipt {
                created_unix: 10 + i,
                invoice: format!("INV-{i:06}-{}", "X".repeat(32)),
                payment: PaymentEvidence::Private {
                    from: Address([3; 32]),
                    amount: Amount::from_bits(1_000 + i as u128),
                    fee: fee(),
                    nonce: i,
                    commitment: Hash32(cm),
                    output: output.clone(),
                    expires_epoch: None,
                },
                iso20022: None,
                travel_rule: None,
                return_address: ret.clone(),
            },
            received_unix: 10 + i,
            confirmed: true,
            refunded: Amount::ZERO,
            refund_tx: None,
        });
    }
    bulk.save(&path, &seed).unwrap();
    assert!(
        !path.exists(),
        "legacy monolithic file must be removed after migration"
    );

    // Append one more receipt in O(1) and one O(1) refund delta.
    let extra = ReceiptRecord {
        receipt: PaymentReceipt {
            created_unix: 99_999,
            invoice: "INV-EXTRA".into(),
            payment: PaymentEvidence::Private {
                from: Address([9; 32]),
                amount: Amount::from_credits(3).unwrap(),
                fee: fee(),
                nonce: 99_999,
                commitment: Hash32([9; 32]),
                output,
                expires_epoch: None,
            },
            iso20022: None,
            travel_rule: None,
            return_address: ret,
        },
        received_unix: 99_999,
        confirmed: true,
        refunded: Amount::ZERO,
        refund_tx: None,
    };
    let extra_id = ReceiptBook::append_record(&path, &seed, &extra).unwrap();
    let refund_tx = Hash32([0xee; 32]);
    ReceiptBook::append_refund(
        &path,
        &seed,
        &extra_id,
        Amount::from_credits(1).unwrap(),
        Some(refund_tx),
    )
    .unwrap();

    // Verify multiple rolling 4 MiB segments totaling > 16 MiB on disk.
    let prefix = format!("{}.seg.", path.file_name().unwrap().to_string_lossy());
    let mut seg_count = 0usize;
    let mut total_bytes = 0u64;
    for entry in fs::read_dir(&dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(&prefix) {
            seg_count += 1;
            total_bytes += entry.metadata().unwrap().len();
        }
    }
    assert!(
        seg_count >= 5,
        "expected >= 5 rolling segments, got {seg_count}"
    );
    assert!(
        total_bytes > 16 * 1024 * 1024,
        "expected > 16 MiB total segmented receipt book, got {total_bytes}"
    );

    // Direct lookup & full reload both reflect the O(1) append and O(1) refund delta.
    let found = ReceiptBook::find_in_store(&path, &seed, &extra_id)
        .unwrap()
        .expect("extra receipt must be found");
    assert_eq!(found.refunded, Amount::from_credits(1).unwrap());
    assert_eq!(found.refund_tx, Some(refund_tx));

    let reloaded = ReceiptBook::load(&path, &seed).unwrap();
    assert_eq!(reloaded.records.len(), 10_051);
    assert_eq!(reloaded.id_index().len(), 10_051);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn links_say_where_receipts_go_and_what_they_need() {
    let meta = xcr_sdk::stealth_keypair(&[1; 32]).meta_address().to_uri();
    let link = xcr_sdk::payment_receipts::with_receipt(
        &format!("xcr:{meta}?amount=4&invoice=POS-9"),
        "http://127.0.0.1:1/api/receipt",
        None,
        false,
    );
    // Default (non-devnet) SSRF policy blocks loopback receipt URLs (`16 H-09`); explicit
    // local-dev policy allows them.
    assert!(
        read_receipt_link_with_policy(&link, crate::wallet_http::HttpPolicy::remote_only())
            .is_err()
    );
    let l = read_receipt_link_with_policy(&link, crate::wallet_http::HttpPolicy::allow_loopback())
        .unwrap();
    assert_eq!(l.invoice, "POS-9");
    assert_eq!(l.amount, Amount::from_credits(4));
    assert_eq!(l.post_to.as_deref(), Some("http://127.0.0.1:1/api/receipt"));
    assert!(!l.public_account && !l.wants_travel_rule);

    // Cleartext non-loopback `receipt=http://...` MUST be refused (H10).
    let insecure_link = xcr_sdk::payment_receipts::with_receipt(
        &format!("xcr:{meta}?amount=4&invoice=POS-10"),
        "http://shop.example/api/receipt",
        None,
        false,
    );
    let insecure_err = read_receipt_link(&insecure_link).unwrap_err();
    assert!(
        insecure_err.contains("https://") || insecure_err.contains("cleartext"),
        "expected non-loopback cleartext HTTP refusal, got: {insecure_err}"
    );

    // Private/metadata HTTPS URLs MUST be refused (`16 H-09`).
    let meta_ssrf = xcr_sdk::payment_receipts::with_receipt(
        &format!("xcr:{meta}?amount=4&invoice=POS-10B"),
        "https://169.254.169.254/latest/meta-data/",
        None,
        false,
    );
    assert!(read_receipt_link(&meta_ssrf).is_err());

    // HTTPS non-loopback `receipt=https://...` is accepted by link parsing.
    let https_link = xcr_sdk::payment_receipts::with_receipt(
        &format!("xcr:{meta}?amount=4&invoice=POS-11"),
        "https://shop.example/api/receipt",
        None,
        false,
    );
    assert_eq!(
        read_receipt_link(&https_link).unwrap().post_to.as_deref(),
        Some("https://shop.example/api/receipt")
    );

    let deposit = xcr_sdk::payment_receipts::with_receipt(
        &format!(
            "xcr:{}?vasp=Example%20Exchange",
            xcr_crypto::format_payable_address(&Address::from_bytes([0xab; 32]))
        ),
        "https://exchange.example/api/receipt",
        Some("xcrsid1_abc"),
        true,
    );
    let d = read_receipt_link(&deposit).unwrap();
    assert!(d.public_account && d.wants_travel_rule);
    assert_eq!(d.vasp, "Example Exchange");
}
