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

//! The wallet's encrypted record of offline money: what is set aside, sent, received and
//! waiting to be passed on.

use super::*;

/// The first entry of a record written before relayed payments kept their tries (read, never
/// written).
pub(super) const K_HEADER_V1: &str = "offline_book_v1";
/// The first entry of the record as it is written now. A version of the apps that only knows
/// [`K_HEADER_V1`] finds the record unreadable and so refuses to pay offline, rather than save
/// over what it can't read.
pub(super) const K_HEADER: &str = "offline_book_v2";
pub(super) const K_ALLOWANCE: &str = "offline_allowance";
pub(super) const K_SENT: &str = "offline_sent";
pub(super) const K_RECEIVED: &str = "offline_received";
pub(super) const K_OUTBOX: &str = "relay_outbox";
pub(super) const K_LIMIT: &str = "offline_limit";
pub(super) const K_FOUND: &str = "offline_found";
/// Payment lanes this wallet used for relayed payments it has since removed from its list, so
/// a new one never takes the same lane.
pub(super) const K_LANES: &str = "relay_lanes_used";
/// The rest of the previous entry's reference: the history file keeps at most 4,096 bytes per
/// field, and signed payments are longer.
pub(super) const K_MORE: &str = "offline_more";
pub(super) const CHUNK: usize = 4_000;

/// Records an entry whose reference may be longer than one field holds.
pub(super) fn record_long(
    log: &mut EncryptedActivityLog,
    kind: &str,
    amount: Amount,
    reference: &str,
    memo: String,
) {
    let mut chunks = reference
        .as_bytes()
        .chunks(CHUNK)
        .map(|c| String::from_utf8_lossy(c).into_owned());
    log.record_now(kind, amount, chunks.next().unwrap_or_default(), memo);
    for c in chunks {
        log.record_now(K_MORE, Amount::ZERO, c, "");
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SentRecord {
    pub(super) allowance_id: Hash32,
    pub(super) counter: u32,
    pub(super) slice_start: Amount,
    pub(super) amount: Amount,
    pub(super) recipient: Address,
    pub(super) made_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReceivedRecord {
    pub(super) payment: OfflinePayment,
    pub(super) status: String,
}

/// A signed payment waiting to reach the network: one this wallet signed for someone to pass
/// on, or someone else's code this phone was given to pass on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OutboxRecord {
    pub(super) code: String,
    pub(super) tx_id: Hash32,
    /// Who signed it. Read from the code, not stored.
    pub(super) from: Address,
    pub(super) to: Address,
    pub(super) amount: Amount,
    /// The payment lane (0 for an offline payment, which has none).
    pub(super) lane_id: u32,
    /// A payment made from an offline allowance (`xcroffline1_`), handed in rather than sent.
    /// Read from the code, not stored.
    pub(super) offline_payment: bool,
    /// When it was signed (this wallet's own) or kept (someone else's).
    pub(super) made_unix: u64,
    pub(super) via: String,
    /// `waiting`, `settled`, `held`, `cancelled`, `gaveup` or `refused:<reason>`.
    pub(super) status: String,
    /// Tries that couldn't reach the network since it was kept, or since it was last sent by
    /// hand.
    pub(super) tries: u32,
    /// Not sent again by itself before this time.
    pub(super) next_try_unix: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct OfflineBook {
    pub(super) allowances: Vec<OfflineAllowanceTerms>,
    pub(super) sent: Vec<SentRecord>,
    pub(super) received: Vec<ReceivedRecord>,
    pub(super) outbox: Vec<OutboxRecord>,
    pub(super) limit: Option<Amount>,
    /// Allowances the network says this wallet owns that it has no record of.
    pub(super) found: Vec<(Hash32, Amount, u64, u64)>,
    /// Lanes of this wallet's relayed payments removed from [`Self::outbox`].
    pub(super) used_lanes: Vec<u32>,
}

/// The encrypted record of one wallet's offline payments on one network.
pub fn offline_book_path(dir: &Path, wallet: &Address, network: &str) -> PathBuf {
    dir.join(format!("offline-{}-{network}.dat", wallet.short_hex()))
}

pub(super) enum BookLoad {
    Fresh,
    Loaded(OfflineBook),
    Unreadable,
}

impl OfflineBook {
    pub(super) fn load(path: &Path, seed: &[u8; 32]) -> BookLoad {
        if !xcr_sdk::EncryptedSegmentedLog::has_segments(path) {
            match fs::metadata(path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return BookLoad::Fresh,
                Err(_) => return BookLoad::Unreadable,
                Ok(m) if m.len() == 0 => return BookLoad::Unreadable,
                Ok(_) => {}
            }
        }
        let log = EncryptedActivityLog::load(path, seed);
        let mut entries: Vec<xcr_sdk::history::ActivityEntry> = Vec::new();
        for e in log.entries() {
            match entries.last_mut() {
                Some(prev) if e.kind == K_MORE => prev.reference.push_str(&e.reference),
                _ => entries.push(e.clone()),
            }
        }
        let version = match entries.first().map(|e| e.kind.as_str()) {
            Some(K_HEADER_V1) => 1,
            Some(K_HEADER) => 2,
            _ => return BookLoad::Unreadable,
        };
        let mut b = Self::default();
        for e in &entries[1..] {
            match e.kind.as_str() {
                K_ALLOWANCE => {
                    let Some(t) = b64url_decode(&e.reference)
                        .and_then(|bytes| OfflineAllowanceTerms::decode_at(&bytes, &mut 0))
                    else {
                        return BookLoad::Unreadable;
                    };
                    b.allowances.push(t);
                }
                K_SENT => {
                    let Some(s) = parse_sent(&e.reference, e.amount) else {
                        return BookLoad::Unreadable;
                    };
                    b.sent.push(s);
                }
                K_RECEIVED => {
                    let Some(payment) = OfflinePayment::from_text(&e.reference) else {
                        return BookLoad::Unreadable;
                    };
                    b.received.push(ReceivedRecord {
                        payment,
                        status: e.memo.clone(),
                    });
                }
                K_OUTBOX => {
                    let Some(o) = parse_outbox(&e.reference, &e.memo, e.amount, version) else {
                        return BookLoad::Unreadable;
                    };
                    if !b.outbox.iter().any(|x| x.tx_id == o.tx_id) {
                        b.outbox.push(o);
                    }
                }
                K_LIMIT => b.limit = Some(e.amount),
                K_LANES => b
                    .used_lanes
                    .extend(e.reference.split(',').filter_map(|l| l.parse::<u32>().ok())),
                K_FOUND => {
                    let mut it = e.reference.split(':');
                    if let (Some(id), Some(p), Some(r)) = (it.next(), it.next(), it.next())
                        && let (Some(id), Ok(p), Ok(r)) =
                            (hex_decode_array::<32>(id), p.parse(), r.parse())
                    {
                        b.found.push((Hash32::from_bytes(id), e.amount, p, r));
                    }
                }
                _ => {}
            }
        }
        BookLoad::Loaded(b)
    }

    /// Writes the whole record to a temporary file and renames it over the old one.
    pub(super) fn save(&self, path: &Path, seed: &[u8; 32], now_unix: u64) -> io::Result<()> {
        let mut log = EncryptedActivityLog::default();
        log.record_now(K_HEADER, Amount::ZERO, "", "");
        for t in &self.allowances {
            let mut bytes = Vec::new();
            t.encode_into(&mut bytes);
            log.record_now(K_ALLOWANCE, t.amount, b64url_encode(&bytes), "");
        }
        for s in &self.sent {
            log.record_now(
                K_SENT,
                s.amount,
                format!(
                    "{}:{}:{}:{}:{}",
                    s.allowance_id.to_hex(),
                    s.counter,
                    s.slice_start.bits(),
                    hex_encode(s.recipient.as_bytes()),
                    s.made_unix
                ),
                "",
            );
        }
        for r in &self.received {
            record_long(
                &mut log,
                K_RECEIVED,
                r.payment.amount,
                &r.payment.to_text(),
                r.status.clone(),
            );
        }
        for o in &self.outbox {
            record_long(
                &mut log,
                K_OUTBOX,
                o.amount,
                &o.code,
                format!(
                    "{}|{}|{}|{}|{}|{}|{}",
                    hex_encode(o.to.as_bytes()),
                    o.lane_id,
                    o.made_unix,
                    o.tries,
                    o.next_try_unix,
                    o.via.replace('|', "/"),
                    o.status.replace('|', "/")
                ),
            );
        }
        if let Some(l) = self.limit {
            log.record_now(K_LIMIT, l, "", "");
        }
        if !self.used_lanes.is_empty() {
            let lanes: Vec<String> = self.used_lanes.iter().map(u32::to_string).collect();
            log.record_now(K_LANES, Amount::ZERO, lanes.join(","), "");
        }
        for (id, amount, pay_until, returns) in &self.found {
            log.record_now(
                K_FOUND,
                *amount,
                format!("{}:{pay_until}:{returns}", id.to_hex()),
                "",
            );
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            xcr_sdk::owner_only::create_owner_only_dir(parent)?;
        }
        // A fresh random nonce for every save. The key stream depends only on the key and the
        // nonce, so two versions of the record saved with the same nonce (it is often saved more
        // than once within a second) would give away what changed.
        let r = xcr_crypto::os_random_32();
        let nonce = u64::from_le_bytes([r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]]) ^ now_unix;
        // The log's own save is crash-safe: temporary file, fsync, rename, folder fsync.
        log.save(path, seed, nonce)
    }

    pub(super) fn sent_from(&self, id: &Hash32) -> impl Iterator<Item = &SentRecord> {
        self.sent.iter().filter(move |s| s.allowance_id == *id)
    }

    /// The next counter and slice start for an allowance.
    pub(super) fn position(&self, id: &Hash32) -> (u32, Amount) {
        let mut counter = 0u32;
        let mut end = Amount::ZERO;
        for s in self.sent_from(id) {
            counter = counter.max(s.counter);
            end = end.max(s.slice_start.saturating_add(s.amount));
        }
        (counter + 1, end)
    }
}

pub(super) fn parse_sent(reference: &str, amount: Amount) -> Option<SentRecord> {
    let mut it = reference.split(':');
    let allowance_id = Hash32::from_bytes(hex_decode_array::<32>(it.next()?)?);
    let counter = it.next()?.parse().ok()?;
    let slice_start = Amount::from_bits(it.next()?.parse().ok()?);
    let recipient = Address::from_bytes(hex_decode_array::<32>(it.next()?)?);
    let made_unix = it.next()?.parse().ok()?;
    Some(SentRecord {
        allowance_id,
        counter,
        slice_start,
        amount,
        recipient,
        made_unix,
    })
}

/// Extracts `(tx_id, from, offline_payment)` from a stored outbox code.
///
/// Tries stateless [`read_relay_code`] first (fast path for unrotated accounts). If that fails
/// (for example, because the signer or recipient rotated their account key, `DA-C4-05`,
/// `RC-CORE-3-03`, and `OfflineBook::load` has no network handle to query `GetKeyRecord`), falls
/// back to structural decoding of the already AEAD-authenticated local `EncryptedActivityLog`
/// entry without requiring `NotRotated`. Every network submission path (`forward_outbox`,
/// `send_now`, `cancel_relayed`) still re-verifies cryptographically via
/// [`read_relay_code_for_node`].
fn decode_outbox_code_meta(code: &str) -> Option<(Hash32, Address, bool)> {
    if let Ok(r) = read_relay_code(code) {
        return Some((
            r.tx_id,
            r.from,
            matches!(r.request, NodeRpcRequest::ClaimOfflinePayment { .. }),
        ));
    }
    let t = code.trim();
    if t.starts_with(OFFLINE_PAYMENT_PREFIX) {
        let p = OfflinePayment::from_text(t)?;
        return Some((p.payment_id(&crate::cli_chain()), p.terms.owner, true));
    }
    let body = t.strip_prefix(RELAY_PREFIX)?;
    let bytes = b64url_decode(body)?;
    match NodeRpcRequest::decode(&bytes)? {
        NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender,
            recipient,
            lane_id,
            lane_seq,
            amount,
            fee,
            ..
        } => {
            let expected = parallel_lane_pay_digest(
                &crate::cli_chain(),
                &sender,
                &recipient,
                lane_id,
                lane_seq,
                amount,
                fee,
            );
            if expected != tx_id {
                return None;
            }
            Some((tx_id, sender, false))
        }
        NodeRpcRequest::ClaimOfflinePayment { payment_bytes, .. } => {
            let p = OfflinePayment::decode(&payment_bytes)?;
            Some((p.payment_id(&crate::cli_chain()), p.terms.owner, true))
        }
        _ => None,
    }
}

/// Reads one outbox entry: the code, and `to|lane|made|via|status` (version 1) or
/// `to|lane|made|tries|next_try|via|status` (version 2). A code that no longer checks out is
/// dropped.
pub(super) fn parse_outbox(
    code: &str,
    memo: &str,
    amount: Amount,
    version: u8,
) -> Option<OutboxRecord> {
    let mut it = memo.splitn(if version >= 2 { 7 } else { 5 }, '|');
    let to = Address::from_bytes(hex_decode_array::<32>(it.next()?)?);
    let lane_id = it.next()?.parse().ok()?;
    let made_unix = it.next()?.parse().ok()?;
    let (tries, next_try_unix) = if version >= 2 {
        (it.next()?.parse().ok()?, it.next()?.parse().ok()?)
    } else {
        (0, 0)
    };
    let via = it.next()?.to_owned();
    let status = it.next()?.to_owned();
    let (tx_id, from, offline_payment) = decode_outbox_code_meta(code)?;
    Some(OutboxRecord {
        code: code.to_owned(),
        tx_id,
        from,
        to,
        amount,
        lane_id,
        offline_payment,
        made_unix,
        via,
        status,
        tries,
        next_try_unix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_book_load_returns_fresh_only_on_not_found_and_fails_closed_on_zero_byte_file() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_h10_offline_book_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let seed = [0x77; 32];

        // 1. Missing file -> `BookLoad::Fresh` (`16 H-10`).
        let missing = dir.join("missing.off");
        assert!(matches!(
            OfflineBook::load(&missing, &seed),
            BookLoad::Fresh
        ));

        // 2. Unexpected 0-byte truncated file -> `BookLoad::Unreadable` (NEVER silently Fresh!).
        let truncated = dir.join("truncated.off");
        fs::write(&truncated, []).unwrap();
        assert!(matches!(
            OfflineBook::load(&truncated, &seed),
            BookLoad::Unreadable
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc_core_3_03_rotated_slh_dsa_256s_outbox_reloads_cleanly_without_unreadable() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_rc3_03_offline_book_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let seed = [0x44; 32];
        let canonical_sender = Address::from_bytes([0xC1; 32]);
        let recipient = Address::from_bytes([0xD2; 32]);
        let mut slh_kp =
            xcr_sdk::account_keypair_for_scheme(&seed, xcr_crypto::SignatureScheme::SlhDsa256s)
                .unwrap();
        let slh_pk = slh_kp.public_key();
        assert_ne!(slh_pk.to_address(), canonical_sender);

        let amount = Amount::from_credits(3).unwrap();
        let fee = Amount::from_credits(1).unwrap();
        let tx_id = parallel_lane_pay_digest(
            &crate::cli_chain(),
            &canonical_sender,
            &recipient,
            7,
            0,
            amount,
            fee,
        );
        let sig = xcr_sdk::sign_self_contained(&mut slh_kp, tx_id.as_bytes());
        let req = NodeRpcRequest::ParallelLanePay {
            tx_id,
            sender: canonical_sender,
            sender_pubkey: slh_pk,
            recipient,
            lane_id: 7,
            lane_seq: 0,
            amount,
            fee,
            signature_bytes: sig,
        };
        let code = relay_code(&req);
        // Stateless `read_relay_code` (`NotRotated`) rejects the rotated signer:
        assert!(read_relay_code(&code).is_err());

        // Saving into `OfflineBook` and reloading MUST succeed cleanly (NOT `BookLoad::Unreadable`).
        let mut book = OfflineBook::default();
        book.outbox.push(OutboxRecord {
            code: code.clone(),
            tx_id,
            from: canonical_sender,
            to: recipient,
            amount,
            lane_id: 7,
            offline_payment: false,
            made_unix: 1_900_000_000,
            via: "sms".into(),
            status: "waiting".into(),
            tries: 0,
            next_try_unix: 1_900_000_000,
        });
        let path = offline_book_path(&dir, &canonical_sender, "practice");
        book.save(&path, &seed, 1_900_000_000).unwrap();

        let loaded = match OfflineBook::load(&path, &seed) {
            BookLoad::Loaded(b) => b,
            BookLoad::Fresh => panic!("expected Loaded, got Fresh"),
            BookLoad::Unreadable => {
                panic!("RC-CORE-3-03: rotated SLH-DSA-256s outbox bricked OfflineBook::load")
            }
        };
        assert_eq!(loaded.outbox.len(), 1);
        assert_eq!(loaded.outbox[0].tx_id, tx_id);
        assert_eq!(loaded.outbox[0].from, canonical_sender);
        assert_eq!(loaded.outbox[0].to, recipient);
        assert_eq!(loaded.outbox[0].code, code);
        assert!(!loaded.outbox[0].offline_payment);

        // Corrupt / unsupported outbox entries MUST still fail closed as `BookLoad::Unreadable`.
        let bad_path = dir.join("bad_outbox.dat");
        let mut bad_book = OfflineBook::default();
        bad_book.outbox.push(OutboxRecord {
            code: relay_code(&NodeRpcRequest::ShutdownDaemon),
            tx_id,
            from: canonical_sender,
            to: recipient,
            amount,
            lane_id: 7,
            offline_payment: false,
            made_unix: 1_900_000_000,
            via: String::new(),
            status: "waiting".into(),
            tries: 0,
            next_try_unix: 1_900_000_000,
        });
        bad_book.save(&bad_path, &seed, 1_900_000_001).unwrap();
        assert!(matches!(
            OfflineBook::load(&bad_path, &seed),
            BookLoad::Unreadable
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
