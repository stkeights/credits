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

//! Instant payments: checking a fast transfer against the ledger, the RPC that submits one and writing a finalized one to the log.

use super::*;

/// The quick checks of a payment against the ledger: not a duplicate, the commitment and fee
/// are right, no conflicting lock, and the sender can afford it. The signature is checked
/// separately, off the main loop, by [`check_fast_transfer_signature`].
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_fast_transfer_state(
    chain: &ChainDomain,
    tx: &Transaction,
    value_commitment: &[u8; 32],
    bulletproof_672: &[u8],
    ledger: &PersistentLedger,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
    record_lock: bool,
    min_fee_bits: u64,
    active_epoch: EpochId,
    day: u64,
    frozen_accounts: Option<&BTreeSet<Address>>,
    frozen_stealth: Option<&BTreeSet<Address>>,
) -> Result<(), PaymentRejection> {
    if ledger.finalized_txs.contains(&tx.id) {
        return Err(PaymentRejection::Duplicate);
    }
    tx.check_expiry_at(active_epoch)
        .map_err(PaymentRejection::Expired)?;

    match &tx.kind {
        TransactionKind::FastTransfer {
            from,
            amount,
            fee,
            nonce,
            commitment,
            ..
        } => {
            if amount.checked_add(*fee).is_none() {
                return Err(PaymentRejection::AmountOverflow);
            }
            if bulletproof_672.is_empty() {
                let (expected_vc, expected_commit) =
                    xcr_consensus::plaintext_fast_transfer_commitment(from, *nonce, *amount);
                if *value_commitment != expected_vc || *commitment != expected_commit {
                    return Err(PaymentRejection::CommitmentMismatch);
                }
            } else {
                let expected_commitment = domain_hash("XCR.CLI.COMMIT_TAG.V1", &[value_commitment]);
                if *commitment != expected_commitment {
                    return Err(PaymentRejection::CommitmentMismatch);
                }
            }
            if fee.bits() < tx.required_min_fee_bits(min_fee_bits) {
                return Err(PaymentRejection::FeeTooLow);
            }
            if let Some(&locked) = locks.get(&(*from, *nonce))
                && locked != tx.id
            {
                return Err(PaymentRejection::EquivocationLock);
            }
            // This validator voted for a seal that reserves the sender's Account: it votes for
            // none of the Account's payments until the epoch is sealed (`payment_guards`, rule 2).
            if frozen_accounts.is_some_and(|frozen| frozen.contains(from)) {
                return Err(PaymentRejection::HeldForSeal);
            }
            let stored = ledger
                .accounts
                .get(from)
                .ok_or(PaymentRejection::UnknownSender)?;
            if tx.id != tx_signing_digest(chain, &tx.kind) {
                return Err(PaymentRejection::InvalidSignature);
            }
            let mut dry_run = stored.state.clone();
            let debit = amount
                .checked_add(*fee)
                .ok_or(PaymentRejection::AmountOverflow)?;
            dry_run
                .spend_fast(debit, *nonce, day)
                .map_err(PaymentRejection::Account)?;
            if record_lock {
                locks.insert((*from, *nonce), tx.id);
            }
            Ok(())
        }
        TransactionKind::BatchFastTransfer {
            from, fee, nonce, ..
        } => {
            if !bulletproof_672.is_empty() {
                return Err(PaymentRejection::InvalidBulletproof);
            }
            let total_out = tx
                .checked_output_sum()
                .ok_or(PaymentRejection::AmountOverflow)?;
            if total_out.checked_add(*fee).is_none() {
                return Err(PaymentRejection::AmountOverflow);
            }
            if *value_commitment != xcr_consensus::plain_wire_value_commitment(&tx.id) {
                return Err(PaymentRejection::CommitmentMismatch);
            }
            if fee.bits() < tx.required_min_fee_bits(min_fee_bits) {
                return Err(PaymentRejection::FeeTooLow);
            }
            if let Some(&locked) = locks.get(&(*from, *nonce))
                && locked != tx.id
            {
                return Err(PaymentRejection::EquivocationLock);
            }
            if frozen_accounts.is_some_and(|frozen| frozen.contains(from)) {
                return Err(PaymentRejection::HeldForSeal);
            }
            let stored = ledger
                .accounts
                .get(from)
                .ok_or(PaymentRejection::UnknownSender)?;
            if tx.id != tx_signing_digest(chain, &tx.kind) {
                return Err(PaymentRejection::InvalidSignature);
            }
            let mut dry_run = stored.state.clone();
            let debit = total_out
                .checked_add(*fee)
                .ok_or(PaymentRejection::AmountOverflow)?;
            dry_run
                .spend_fast(debit, *nonce, day)
                .map_err(PaymentRejection::Account)?;
            if record_lock {
                locks.insert((*from, *nonce), tx.id);
            }
            Ok(())
        }
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            input_amount,
            spend_pub,
            stealth_tweak,
            fee,
            ..
        } => {
            if !bulletproof_672.is_empty() {
                return Err(PaymentRejection::InvalidBulletproof);
            }
            if input_amount.is_zero() {
                return Err(PaymentRejection::AmountOverflow);
            }
            let total_out = tx
                .checked_output_sum()
                .ok_or(PaymentRejection::AmountOverflow)?;
            let total_spent = total_out
                .checked_add(*fee)
                .ok_or(PaymentRejection::AmountOverflow)?;
            if total_spent != *input_amount {
                return Err(PaymentRejection::Account(
                    AccountError::InsufficientBalance {
                        available: *input_amount,
                        requested: total_spent,
                    },
                ));
            }
            if *value_commitment != xcr_consensus::plain_wire_value_commitment(&tx.id) {
                return Err(PaymentRejection::CommitmentMismatch);
            }
            if fee.bits() < tx.required_min_fee_bits(min_fee_bits) {
                return Err(PaymentRejection::FeeTooLow);
            }
            if let Some(&locked) = locks.get(&(*input_one_time_address, 0))
                && locked != tx.id
            {
                return Err(PaymentRejection::EquivocationLock);
            }
            if frozen_stealth.is_some_and(|frozen| frozen.contains(input_one_time_address)) {
                return Err(PaymentRejection::HeldForSeal);
            }
            let held = ledger
                .stealth_utxos
                .get(input_one_time_address)
                .copied()
                .filter(|a| !a.is_zero())
                .ok_or(PaymentRejection::UnknownSender)?;
            if held != *input_amount {
                return Err(PaymentRejection::Account(
                    AccountError::InsufficientBalance {
                        available: held,
                        requested: *input_amount,
                    },
                ));
            }
            if xcr_crypto::one_time_address_for(spend_pub, stealth_tweak) != *input_one_time_address
                || tx.id != tx_signing_digest(chain, &tx.kind)
            {
                return Err(PaymentRejection::InvalidSignature);
            }
            if record_lock {
                locks.insert((*input_one_time_address, 0), tx.id);
            }
            Ok(())
        }
        _ => Err(PaymentRejection::NotFastTransfer),
    }
}

/// Checks a payment's sender or stealth-spend signature. Hybrid accounts verify against the key
/// bundle on record, or must publish it with their first spend (D4); direct stealth spends verify
/// `(input_one_time_address, spend_pub, stealth_tweak)` and the hybrid spend signature (`IFR-10`).
pub(super) fn check_fast_transfer_signature(
    chain: &ChainDomain,
    tx: &Transaction,
    sender: &SenderKey,
) -> Verdict {
    if let TransactionKind::DirectStealthTransfer {
        input_one_time_address,
        spend_pub,
        stealth_tweak,
        ..
    } = &tx.kind
    {
        if tx.signature_bytes.len() > xcr_crypto::HYBRID_SIGNATURE_WITH_KEY_BYTES {
            return Err(PaymentRejection::MalformedSignature);
        }
        if Signature::from_bytes(&tx.signature_bytes).is_none() {
            return Err(PaymentRejection::MalformedSignature);
        }
        let digest = tx_signing_digest(chain, &tx.kind);
        if tx.id != digest
            || sender.public_key.scheme != SignatureScheme::HybridSchnorr25519MlDsa65
            || sender.public_key.merkle_root != Hash32(*spend_pub)
            || !xcr_crypto::verify_stealth_claim(
                chain,
                input_one_time_address,
                &Address(digest.0),
                spend_pub,
                stealth_tweak,
                &tx.signature_bytes,
            )
        {
            return Err(PaymentRejection::InvalidSignature);
        }
        return Ok(());
    }
    let sig =
        Signature::from_bytes(&tx.signature_bytes).ok_or(PaymentRejection::MalformedSignature)?;
    let digest = tx_signing_digest(chain, &tx.kind);
    if tx.id != digest {
        return Err(PaymentRejection::InvalidSignature);
    }
    verify_account_spend(
        &sender.public_key,
        digest.as_bytes(),
        &sig,
        sender.bundle.as_ref(),
    )
    .map_err(|e| match e {
        SpendSignatureError::Invalid => PaymentRejection::InvalidSignature,
        SpendSignatureError::KeyBundleRequired => PaymentRejection::KeyBundleRequired(e),
    })
    .map(|_| ())
}

/// Writes a certified payment to the log. `epoch` is the epoch it was certified in and `day`
/// the day that epoch opened, so every node writes the same record whenever it applies it.
/// The record burns the fee's burned share, as the rules of `epoch` split it
/// ([`crate::charge_split`] with their `legacy_supply_floor_bps`); the caller counts the rest as
/// unsettled ([`crate::add_unsettled_fee`]).
///
/// A `BatchFastTransfer` or `DirectStealthTransfer` puts the debit and every output in one
/// [`PersistentLedger::append_batch`]. None of those records are applied unless that whole
/// batch is what gets written, so a crash cannot leave the debit in the log and the outputs out.
pub(super) fn apply_finalized_tx_to_wal(
    tx: &Transaction,
    epoch: EpochId,
    day: u64,
    legacy_supply_floor_bps: u16,
    ledger: &mut PersistentLedger,
    locks: &mut BTreeMap<(Address, u64), Hash32>,
) -> io::Result<bool> {
    if ledger.finalized_txs.contains(&tx.id) || tx.check_expiry_at(epoch).is_err() {
        return Ok(false);
    }
    match &tx.kind {
        TransactionKind::FastTransfer {
            from,
            to_stealth,
            amount,
            fee,
            nonce,
            innocence_nullifier,
            ..
        } => {
            let Some(stored) = ledger.accounts.get(from) else {
                return Ok(false);
            };
            let split = crate::charge_split(legacy_supply_floor_bps, *fee);
            let mut next_state = stored.state.clone();
            let Some(debit) = amount.checked_add(*fee) else {
                return Ok(false);
            };
            if next_state.spend_fast(debit, *nonce, day).is_err() {
                return Ok(false);
            }
            locks.insert((*from, *nonce), tx.id);
            let sig = Signature::from_bytes(&tx.signature_bytes);
            if let Some(bundle) = sig.as_ref().and_then(Signature::hybrid_key_bundle)
                && ledger.key_bundle_fits(from, bundle)
            {
                ledger.append_nosync(WalRecord::PublishKeyBundle {
                    address: *from,
                    bundle: bundle.clone(),
                })?;
            }
            ledger.append_nosync(WalRecord::RecordFastFinality {
                tx_id: tx.id,
                sender: *from,
                new_nonce: next_state.nonce,
                new_balance: next_state.balance,
                new_daily_spent: next_state.daily_spent,
                day_index: next_state.current_day,
                recipient_stealth: *to_stealth,
                stealth_amount: *amount,
                fee_worker: split.worker_reward,
                fee_burned: split.burned,
                nullifier: *innocence_nullifier,
                epoch,
            })?;
            Ok(true)
        }
        TransactionKind::BatchFastTransfer {
            from,
            outputs,
            fee,
            nonce,
            ..
        } => {
            let Some(total_out) = tx.checked_output_sum() else {
                return Ok(false);
            };
            let Some(stored) = ledger.accounts.get(from) else {
                return Ok(false);
            };
            let split = crate::charge_split(legacy_supply_floor_bps, *fee);
            let mut next_state = stored.state.clone();
            let Some(debit) = total_out.checked_add(*fee) else {
                return Ok(false);
            };
            if next_state.spend_fast(debit, *nonce, day).is_err() {
                return Ok(false);
            }
            let sig = Signature::from_bytes(&tx.signature_bytes);
            let mut records = Vec::with_capacity(outputs.len() + 2);
            if let Some(bundle) = sig.as_ref().and_then(Signature::hybrid_key_bundle)
                && ledger.key_bundle_fits(from, bundle)
            {
                records.push(WalRecord::PublishKeyBundle {
                    address: *from,
                    bundle: bundle.clone(),
                });
            }
            let recipient_stealth = outputs.first().map_or(Address::ZERO, |o| o.to_stealth);
            let stealth_amount = outputs.first().map_or(Amount::ZERO, |o| o.amount);
            records.push(WalRecord::RecordFastFinality {
                tx_id: tx.id,
                sender: *from,
                new_nonce: next_state.nonce,
                new_balance: next_state.balance,
                new_daily_spent: next_state.daily_spent,
                day_index: next_state.current_day,
                recipient_stealth,
                stealth_amount,
                fee_worker: split.worker_reward,
                fee_burned: split.burned,
                nullifier: None,
                epoch,
            });
            for extra in outputs.iter().skip(1) {
                records.push(WalRecord::KeepStealthRemainder {
                    one_time_address: extra.to_stealth,
                    amount: extra.amount,
                });
            }
            ledger.append_batch(records)?;
            locks.insert((*from, *nonce), tx.id);
            Ok(true)
        }
        TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            input_amount,
            spend_pub,
            stealth_tweak,
            outputs,
            fee,
            ..
        } => {
            if input_amount.is_zero()
                || xcr_crypto::one_time_address_for(spend_pub, stealth_tweak)
                    != *input_one_time_address
            {
                return Ok(false);
            }
            let Some(total_out) = tx.checked_output_sum() else {
                return Ok(false);
            };
            if total_out.checked_add(*fee) != Some(*input_amount) {
                return Ok(false);
            }
            if ledger.stealth_utxos.get(input_one_time_address).copied() != Some(*input_amount) {
                return Ok(false);
            }
            let base_nullifier = domain_hash(
                "XCR.STEALTH.CLAIM_NULL.V1",
                &[input_one_time_address.as_bytes()],
            );
            let mut wave = 0u64;
            let claim_nullifier = loop {
                let nf = if wave == 0 {
                    base_nullifier
                } else {
                    domain_hash(
                        "XCR.STEALTH.CLAIM_NULL.V2",
                        &[input_one_time_address.as_bytes(), &wave.to_le_bytes()],
                    )
                };
                if !ledger.spent_nullifiers.contains(&nf) {
                    break nf;
                }
                wave += 1;
                if wave > 1024 {
                    return Ok(false);
                }
            };
            let split = crate::charge_split(legacy_supply_floor_bps, *fee);
            let mut records = Vec::with_capacity(outputs.len() + 1);
            records.push(WalRecord::ClaimStealthUtxo {
                tx_id: tx.id,
                one_time_address: *input_one_time_address,
                claimant_account: Address::ZERO,
                new_account_balance: Amount::ZERO,
                fee_burned: split.burned,
                claim_nullifier,
            });
            for out in outputs {
                records.push(WalRecord::KeepStealthRemainder {
                    one_time_address: out.to_stealth,
                    amount: out.amount,
                });
            }
            ledger.append_batch(records)?;
            locks.insert((*input_one_time_address, 0), tx.id);
            Ok(true)
        }
        _ => Ok(false),
    }
}

impl NodeState {
    pub(super) fn rpc_submit_bulletproof_fast_pay(
        &mut self,
        src: SocketAddr,
        req: NodeRpcRequest,
    ) -> io::Result<Flow> {
        let NodeRpcRequest::SubmitBulletproofFastPay {
            tx,
            value_commitment,
            bulletproof_672,
        } = req
        else {
            unreachable!("dispatched by message type")
        };
        {
            if self.standby_locked {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: format!(
                            "Mainnet locked in Genesis Standby until {MAINNET_GENESIS_ISO8601}"
                        )
                        .to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            if self.ledger.finalized_txs.contains(&tx.id) {
                let fs = crate::charge_split(
                    effective_legacy_floor_bps(self.rules.rules_at(self.active_epoch)),
                    tx.fee(),
                );
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: true,
                        tx_id: tx.id,
                        finality_latency_ms: 1,
                        fee_worker: fs.worker_reward,
                        fee_burned: fs.burned,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: "already finalized (idempotent receipt)".to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            if self.committee.is_none() {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: "mesh quorum still bootstrapping Epoch 0".to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            let min_fee_bits = self.fast_pay_min_fee_bits();
            if let Err(reason) = validate_fast_transfer_state(
                &self.chain,
                &tx,
                &value_commitment,
                &bulletproof_672,
                &self.ledger,
                &mut self.non_equivocation_locks,
                false,
                min_fee_bits,
                self.active_epoch,
                self.seal.last_seal_time_unix / 86_400,
                self.payment_guards.frozen_in(self.active_epoch),
                self.payment_guards.frozen_stealth_in(self.active_epoch),
            ) {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: reason.to_string(),
                    },
                );
                return Ok(Flow::Continue);
            }
            let Some(sender) = SenderKey::of(&tx, &self.ledger) else {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: PaymentRejection::UnknownSender.to_string(),
                    },
                );
                return Ok(Flow::Continue);
            };
            // `NODE-10`: Verify account signature BEFORE inserting into `in_flight_client_txs` or
            // queuing expensive Bulletproof verification, and enforce bounded queue + per-(sender, nonce) dedup.
            if let Err(reason) = check_fast_transfer_signature(&self.chain, &tx, &sender) {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: reason.to_string(),
                    },
                );
                return Ok(Flow::Continue);
            }
            let Some(sender_nonce) = fast_path_slot(&tx) else {
                unreachable!("checked in validate_fast_transfer_state");
            };
            if self.in_flight_client_txs.contains(&tx.id) {
                return Ok(Flow::Continue);
            }
            if self.in_flight_client_txs.len() >= MAX_PENDING_BP_VERIFY_JOBS
                || self.in_flight_sender_nonces.contains(&sender_nonce)
            {
                let _ = send_rpc_reply(
                    &mut self.endpoint,
                    src,
                    &NodeRpcResponse::FastPayReceipt {
                        accepted: false,
                        tx_id: tx.id,
                        finality_latency_ms: 0,
                        fee_worker: Amount::ZERO,
                        fee_burned: Amount::ZERO,
                        new_state_root: self.ledger.state_merkle_root(),
                        message: "rejected: verifier queue busy or sender nonce already in flight"
                            .to_owned(),
                    },
                );
                return Ok(Flow::Continue);
            }
            match self.bp_pool.job_tx.try_send(VerifyTask::ClientFastPay {
                client_addr: src,
                tx: tx.clone(),
                sender,
                value_commitment,
                bulletproof_672,
            }) {
                Ok(()) => {
                    self.in_flight_client_txs.insert(tx.id);
                    self.in_flight_sender_nonces.insert(sender_nonce);
                }
                Err(_) => {
                    let _ = send_rpc_reply(
                        &mut self.endpoint,
                        src,
                        &NodeRpcResponse::FastPayReceipt {
                            accepted: false,
                            tx_id: tx.id,
                            finality_latency_ms: 0,
                            fee_worker: Amount::ZERO,
                            fee_burned: Amount::ZERO,
                            new_state_root: self.ledger.state_merkle_root(),
                            message: "rejected: verifier queue full; retry shortly".to_owned(),
                        },
                    );
                }
            }
        }
        Ok(Flow::Continue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_crypto::{StealthKeypair, derive_stealth_output};
    use xcr_primitives::{
        DEFAULT_ACCOUNT_DAILY_LIMIT, MAX_BATCH_FAST_OUTPUTS, MAX_TX_EXPIRY_HORIZON_EPOCHS,
        MIN_BASE_FEE_BITS, StealthTransferOutput,
    };

    fn temp_test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("xcr_fast_pay_v1_{tag}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed_hybrid_account(
        ledger: &mut PersistentLedger,
        seed: [u8; 32],
        balance: Amount,
    ) -> Keypair {
        let kp = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, seed);
        ledger
            .append_batch(vec![
                WalRecord::RecordEpochSettlement {
                    epoch: EpochId(0),
                    minted_emission: balance,
                    worker_fees: Amount::ZERO,
                    burned_fees: Amount::ZERO,
                    payouts: Vec::new(),
                },
                WalRecord::UpsertAccount {
                    address: kp.address(),
                    public_key: kp.public_key(),
                    state: AccountState::new(balance, DEFAULT_ACCOUNT_DAILY_LIMIT),
                },
            ])
            .unwrap();
        kp
    }

    fn sign_account_tx(
        chain: &ChainDomain,
        kp: &mut Keypair,
        kind: TransactionKind,
        publish_bundle: bool,
    ) -> Transaction {
        let id = tx_signing_digest(chain, &kind);
        let sig = if publish_bundle {
            kp.sign_publishing_key_bundle(id.as_bytes()).unwrap()
        } else {
            kp.sign(id.as_bytes())
        };
        Transaction {
            id,
            kind,
            signature_bytes: sig.to_bytes(),
        }
    }

    fn sign_direct_stealth_tx(
        chain: &ChainDomain,
        stealth_seed: &[u8; 32],
        kind: TransactionKind,
    ) -> Transaction {
        let id = tx_signing_digest(chain, &kind);
        let TransactionKind::DirectStealthTransfer {
            input_one_time_address,
            ..
        } = &kind
        else {
            panic!("expected DirectStealthTransfer");
        };
        let stealth_kp = xcr_crypto::StealthKeypair::from_seed(stealth_seed);
        let signature_bytes = stealth_kp.sign_claim(chain, input_one_time_address, &Address(id.0));
        Transaction {
            id,
            kind,
            signature_bytes,
        }
    }

    fn assert_supply_conserved(
        ledger: &PersistentLedger,
        unsettled_fee_bits: i64,
        before_supply: Amount,
        before_burned: Amount,
    ) {
        assert!(unsettled_fee_bits >= 0);
        let burned_delta = ledger.total_burned.bits() - before_burned.bits();
        assert_eq!(
            before_supply.bits(),
            ledger.circulating_supply.bits() + burned_delta,
            "circulating supply + newly burned bits must equal prior supply"
        );
        assert_eq!(
            ledger.total_live_accounted_bits() + unsettled_fee_bits as u128,
            ledger.circulating_supply.bits() as u128,
            "live account + stealth + unsettled fees must equal circulating_supply"
        );
    }

    #[test]
    fn compact_zero_proof_fast_transfer_accepts_valid_commitment_and_rejects_forgeries() {
        let dir = temp_test_dir("compact_fast");
        let chain = crate::test_chain();
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        let mut alice =
            seed_hybrid_account(&mut ledger, [0x11; 32], Amount::from_credits(50).unwrap());
        let before_supply = ledger.circulating_supply;
        let before_burned = ledger.total_burned;

        let amount = Amount::from_credits(7).unwrap();
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let to_stealth = Address::from_bytes([0x22; 32]);
        let (vc, commit) =
            xcr_consensus::plaintext_fast_transfer_commitment(&alice.address(), 0, amount);
        let kind = TransactionKind::FastTransfer {
            from: alice.address(),
            to_stealth,
            stealth_view_tag: 3,
            amount,
            fee,
            nonce: 0,
            commitment: commit,
            innocence_nullifier: None,
        };
        let tx = sign_account_tx(&chain, &mut alice, kind, true);

        // 1. Valid compact (0-byte Bulletproof) FastTransfer validates on state & verifier pool:
        let mut locks = BTreeMap::new();
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &tx,
                &vc,
                &[],
                &ledger,
                &mut locks,
                false,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                100,
                None,
                None,
            ),
            Ok(())
        );

        let sender = SenderKey::of(&tx, &ledger).expect("sender key");
        assert_eq!(check_fast_transfer_signature(&chain, &tx, &sender), Ok(()));

        let pool = BulletproofVerifierPool::new(chain);
        let dummy_client: SocketAddr = "127.0.0.1:19001".parse().unwrap();
        pool.job_tx
            .send(VerifyTask::ClientFastPay {
                client_addr: dummy_client,
                tx: tx.clone(),
                sender: SenderKey::of(&tx, &ledger).unwrap(),
                value_commitment: vc,
                bulletproof_672: Vec::new(),
            })
            .unwrap();
        let (_, verdict) = pool
            .done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("verifier pool verdict");
        assert_eq!(verdict, Ok(()));

        // 2. Forged `value_commitment` with empty proof fails closed with `CommitmentMismatch`:
        let (wrong_vc, _) =
            xcr_consensus::plaintext_fast_transfer_commitment(&alice.address(), 1, amount);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &tx,
                &wrong_vc,
                &[],
                &ledger,
                &mut locks,
                false,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                100,
                None,
                None,
            ),
            Err(PaymentRejection::CommitmentMismatch)
        );
        pool.job_tx
            .send(VerifyTask::ClientFastPay {
                client_addr: dummy_client,
                tx: tx.clone(),
                sender: SenderKey::of(&tx, &ledger).unwrap(),
                value_commitment: wrong_vc,
                bulletproof_672: Vec::new(),
            })
            .unwrap();
        let (_, bad_verdict) = pool.done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(bad_verdict, Err(PaymentRejection::CommitmentMismatch));

        // 3. Forged signed `commitment` (legacy Pedersen tag over arbitrary vc, with empty proof)
        //    is also rejected with `CommitmentMismatch`:
        let fake_vc = [0x99u8; 32];
        let legacy_kind = TransactionKind::FastTransfer {
            from: alice.address(),
            to_stealth,
            stealth_view_tag: 3,
            amount,
            fee,
            nonce: 0,
            commitment: domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&fake_vc]),
            innocence_nullifier: None,
        };
        let forged_tx = sign_account_tx(&chain, &mut alice, legacy_kind, true);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &forged_tx,
                &fake_vc,
                &[],
                &ledger,
                &mut locks,
                false,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                100,
                None,
                None,
            ),
            Err(PaymentRejection::CommitmentMismatch)
        );

        // 4. WAL application credits stealth output and conserves supply:
        let mut unsettled = 0i64;
        assert!(
            apply_finalized_tx_to_wal(&tx, EpochId(1), 100, 0, &mut ledger, &mut locks).unwrap()
        );
        crate::add_unsettled_fee(&mut unsettled, &crate::charge_split(0, fee));
        assert_eq!(ledger.stealth_utxos.get(&to_stealth), Some(&amount));
        assert_eq!(ledger.accounts[&alice.address()].state.nonce, 1);
        assert!(ledger.key_bundles.contains_key(&alice.address()));
        assert_supply_conserved(&ledger, unsettled, before_supply, before_burned);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_fast_transfer_8_outputs_expiry_and_zero_output_nonce_cancel_conserve_supply() {
        let dir = temp_test_dir("batch_cancel_expiry");
        let chain = crate::test_chain();
        let wal_path = dir.join("credit.wal");
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        let mut alice =
            seed_hybrid_account(&mut ledger, [0x31; 32], Amount::from_credits(100).unwrap());
        let before_supply = ledger.circulating_supply;
        let before_burned = ledger.total_burned;

        let outputs: Vec<StealthTransferOutput> = (0..MAX_BATCH_FAST_OUTPUTS)
            .map(|i| StealthTransferOutput {
                to_stealth: Address::from_bytes([(i as u8) + 0x50; 32]),
                stealth_view_tag: i as u8,
                amount: Amount::from_bits(1_000_000 * (i as u64 + 1)),
            })
            .collect();
        // 8 outputs => 1x + 7 * 0.5x = 45 bits when MIN_BASE_FEE_BITS = 10:
        let min_batch_fee = Amount::from_bits(45);

        // 1. Fee below `45` bits is rejected with `FeeTooLow`:
        let underpaid_kind = TransactionKind::BatchFastTransfer {
            from: alice.address(),
            outputs: outputs.clone(),
            fee: Amount::from_bits(44),
            nonce: 0,
            expires_epoch: EpochId(20),
        };
        let underpaid_tx = sign_account_tx(&chain, &mut alice, underpaid_kind, true);
        let underpaid_vc = xcr_consensus::plain_wire_value_commitment(&underpaid_tx.id);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &underpaid_tx,
                &underpaid_vc,
                &[],
                &ledger,
                &mut BTreeMap::new(),
                false,
                MIN_BASE_FEE_BITS,
                EpochId(10),
                100,
                None,
                None,
            ),
            Err(PaymentRejection::FeeTooLow)
        );

        // 2. Expiry checks (`IFR-12`): expired (`active_epoch > expires_epoch`) and >24h horizon:
        let valid_kind = TransactionKind::BatchFastTransfer {
            from: alice.address(),
            outputs: outputs.clone(),
            fee: min_batch_fee,
            nonce: 0,
            expires_epoch: EpochId(15),
        };
        let batch_tx = sign_account_tx(&chain, &mut alice, valid_kind, true);
        let batch_vc = xcr_consensus::plain_wire_value_commitment(&batch_tx.id);

        let expired_err = validate_fast_transfer_state(
            &chain,
            &batch_tx,
            &batch_vc,
            &[],
            &ledger,
            &mut BTreeMap::new(),
            false,
            MIN_BASE_FEE_BITS,
            EpochId(16),
            100,
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(
            expired_err,
            PaymentRejection::Expired("transaction expired")
        );
        assert_eq!(expired_err.to_string(), "rejected: transaction expired");

        let far_kind = TransactionKind::BatchFastTransfer {
            from: alice.address(),
            outputs: outputs.clone(),
            fee: min_batch_fee,
            nonce: 0,
            expires_epoch: EpochId(10 + MAX_TX_EXPIRY_HORIZON_EPOCHS + 1),
        };
        let far_tx = sign_account_tx(&chain, &mut alice, far_kind, true);
        let far_vc = xcr_consensus::plain_wire_value_commitment(&far_tx.id);
        let far_err = validate_fast_transfer_state(
            &chain,
            &far_tx,
            &far_vc,
            &[],
            &ledger,
            &mut BTreeMap::new(),
            false,
            MIN_BASE_FEE_BITS,
            EpochId(10),
            100,
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(
            far_err.to_string(),
            "rejected: transaction expiry horizon exceeds 24-hour maximum"
        );

        // 3. Valid 8-output `BatchFastTransfer` passes state validation, verifier pool, and WAL:
        let mut locks = BTreeMap::new();
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &batch_tx,
                &batch_vc,
                &[],
                &ledger,
                &mut locks,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(15),
                100,
                None,
                None,
            ),
            Ok(())
        );
        for out in &outputs {
            assert!(tx_funds_stealth_output(&batch_tx, &out.to_stealth));
        }

        let pool = BulletproofVerifierPool::new(chain);
        let dummy_client: SocketAddr = "127.0.0.1:19002".parse().unwrap();
        pool.job_tx
            .send(VerifyTask::ClientFastPay {
                client_addr: dummy_client,
                tx: batch_tx.clone(),
                sender: SenderKey::of(&batch_tx, &ledger).unwrap(),
                value_commitment: batch_vc,
                bulletproof_672: Vec::new(),
            })
            .unwrap();
        let (_, verdict) = pool.done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(verdict, Ok(()));

        // Certified in epoch 15 (`<= expires_epoch = 15`), applied on a catching-up peer:
        let mut unsettled = 0i64;
        assert!(
            apply_finalized_tx_to_wal(&batch_tx, EpochId(15), 100, 0, &mut ledger, &mut locks)
                .unwrap()
        );
        crate::add_unsettled_fee(&mut unsettled, &crate::charge_split(0, min_batch_fee));
        for out in &outputs {
            assert_eq!(ledger.stealth_utxos.get(&out.to_stealth), Some(&out.amount));
        }
        assert_eq!(ledger.accounts[&alice.address()].state.nonce, 1);
        assert_supply_conserved(&ledger, unsettled, before_supply, before_burned);

        // 4. `0`-output `CancelPendingNonce` (`IFR-14`) at `nonce = 1`:
        //    Requires `2x` base fee (`20` bits) and advances sender nonce `1 -> 2` with zero outputs!
        let low_cancel_kind = TransactionKind::BatchFastTransfer {
            from: alice.address(),
            outputs: Vec::new(),
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            nonce: 1,
            expires_epoch: EpochId(20),
        };
        let low_cancel_tx = sign_account_tx(&chain, &mut alice, low_cancel_kind, false);
        let low_cancel_vc = xcr_consensus::plain_wire_value_commitment(&low_cancel_tx.id);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &low_cancel_tx,
                &low_cancel_vc,
                &[],
                &ledger,
                &mut locks,
                false,
                MIN_BASE_FEE_BITS,
                EpochId(15),
                100,
                None,
                None,
            ),
            Err(PaymentRejection::FeeTooLow)
        );

        let cancel_fee = Amount::from_bits(MIN_BASE_FEE_BITS * 2);
        let cancel_kind = TransactionKind::BatchFastTransfer {
            from: alice.address(),
            outputs: Vec::new(),
            fee: cancel_fee,
            nonce: 1,
            expires_epoch: EpochId(20),
        };
        let cancel_tx = sign_account_tx(&chain, &mut alice, cancel_kind, false);
        assert!(cancel_tx.is_nonce_cancel());
        let cancel_vc = xcr_consensus::plain_wire_value_commitment(&cancel_tx.id);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &cancel_tx,
                &cancel_vc,
                &[],
                &ledger,
                &mut locks,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(15),
                100,
                None,
                None,
            ),
            Ok(())
        );
        let sender_after_bundle = SenderKey::of(&cancel_tx, &ledger).unwrap();
        assert!(sender_after_bundle.bundle.is_some());
        assert_eq!(
            check_fast_transfer_signature(&chain, &cancel_tx, &sender_after_bundle),
            Ok(())
        );
        assert!(
            apply_finalized_tx_to_wal(&cancel_tx, EpochId(15), 100, 0, &mut ledger, &mut locks)
                .unwrap()
        );
        crate::add_unsettled_fee(&mut unsettled, &crate::charge_split(0, cancel_fee));
        assert_eq!(ledger.accounts[&alice.address()].state.nonce, 2);
        assert!(!ledger.stealth_utxos.contains_key(&Address::ZERO));
        assert_supply_conserved(&ledger, unsettled, before_supply, before_burned);

        // Reload WAL from disk and confirm deterministic state-root parity:
        ledger.flush_wal().unwrap();
        let root_before = ledger.state_merkle_root();
        drop(ledger);
        let reloaded = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reloaded.state_merkle_root(), root_before);
        assert_eq!(reloaded.accounts[&alice.address()].state.nonce, 2);
        for out in &outputs {
            assert_eq!(
                reloaded.stealth_utxos.get(&out.to_stealth),
                Some(&out.amount)
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_stealth_transfer_spends_utxo_to_stealth_with_change_interlocks_seals_and_blocks_double_spend()
     {
        let dir = temp_test_dir("direct_stealth");
        let chain = crate::test_chain();
        let wal_path = dir.join("credit.wal");
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);

        // Fund a real quantum-safe stealth output owned by `bob_stealth_seed` without registering
        // any public Account for Bob!
        let mut alice =
            seed_hybrid_account(&mut ledger, [0x71; 32], Amount::from_credits(25).unwrap());
        let before_supply = ledger.circulating_supply;
        let before_burned = ledger.total_burned;
        let initial_account_count = ledger.accounts.len();

        let bob_stealth_seed = [0x82u8; 32];
        let bob_stealth = StealthKeypair::from_seed(&bob_stealth_seed);
        let (bob_in_out, bob_tweak) =
            derive_stealth_output(&bob_stealth.meta_address(), &[0x91; 32]).unwrap();
        let bob_spend_pub = bob_stealth.meta_address().spend_pub;
        let input_amount = Amount::from_credits(10).unwrap();
        let fund_fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let (fund_vc, fund_commit) =
            xcr_consensus::plaintext_fast_transfer_commitment(&alice.address(), 0, input_amount);
        let fund_kind = TransactionKind::FastTransfer {
            from: alice.address(),
            to_stealth: bob_in_out.one_time_address,
            stealth_view_tag: bob_in_out.view_tag,
            amount: input_amount,
            fee: fund_fee,
            nonce: 0,
            commitment: fund_commit,
            innocence_nullifier: None,
        };
        let fund_tx = sign_account_tx(&chain, &mut alice, fund_kind, true);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &fund_tx,
                &fund_vc,
                &[],
                &ledger,
                &mut BTreeMap::new(),
                false,
                MIN_BASE_FEE_BITS,
                EpochId(2),
                100,
                None,
                None,
            ),
            Ok(())
        );
        let mut locks = BTreeMap::new();
        let mut unsettled = 0i64;
        assert!(
            apply_finalized_tx_to_wal(&fund_tx, EpochId(2), 100, 0, &mut ledger, &mut locks)
                .unwrap()
        );
        crate::add_unsettled_fee(&mut unsettled, &crate::charge_split(0, fund_fee));
        assert_eq!(
            ledger.stealth_utxos.get(&bob_in_out.one_time_address),
            Some(&input_amount)
        );

        // Derive recipient Carol stealth output + Bob's own stealth change output:
        let carol_stealth = StealthKeypair::from_seed(&[0x83; 32]);
        let (carol_out, _) =
            derive_stealth_output(&carol_stealth.meta_address(), &[0x92; 32]).unwrap();
        let (bob_change_out, bob_change_tweak) =
            derive_stealth_output(&bob_stealth.meta_address(), &[0x93; 32]).unwrap();

        // 2 outputs => required fee = 1.5x base fee = 15 bits:
        let direct_fee = Amount::from_bits(15);
        let pay_carol = Amount::from_credits(6).unwrap();
        let bob_change = input_amount
            .checked_sub(pay_carol)
            .unwrap()
            .checked_sub(direct_fee)
            .unwrap();
        let direct_outputs = vec![
            StealthTransferOutput {
                to_stealth: carol_out.one_time_address,
                stealth_view_tag: carol_out.view_tag,
                amount: pay_carol,
            },
            StealthTransferOutput {
                to_stealth: bob_change_out.one_time_address,
                stealth_view_tag: bob_change_out.view_tag,
                amount: bob_change,
            },
        ];

        // 1. Mismatched output sum (`outputs + fee != input_amount`) is rejected:
        let partial_kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: bob_in_out.one_time_address,
            input_amount,
            spend_pub: bob_spend_pub,
            stealth_tweak: bob_tweak,
            outputs: vec![StealthTransferOutput {
                to_stealth: carol_out.one_time_address,
                stealth_view_tag: carol_out.view_tag,
                amount: pay_carol,
            }],
            fee: direct_fee,
            expires_epoch: EpochId(10),
        };
        let partial_tx = sign_direct_stealth_tx(&chain, &bob_stealth_seed, partial_kind);
        let partial_vc = xcr_consensus::plain_wire_value_commitment(&partial_tx.id);
        assert!(matches!(
            validate_fast_transfer_state(
                &chain,
                &partial_tx,
                &partial_vc,
                &[],
                &ledger,
                &mut BTreeMap::new(),
                false,
                MIN_BASE_FEE_BITS,
                EpochId(3),
                100,
                None,
                None,
            ),
            Err(PaymentRejection::Account(
                AccountError::InsufficientBalance { .. }
            ))
        ));

        // 2. Wrong stealth owner key (`carol` trying to spend `bob`'s stealth output) is rejected:
        let forged_kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: bob_in_out.one_time_address,
            input_amount,
            spend_pub: carol_stealth.meta_address().spend_pub,
            stealth_tweak: bob_tweak,
            outputs: direct_outputs.clone(),
            fee: direct_fee,
            expires_epoch: EpochId(10),
        };
        let forged_tx = sign_direct_stealth_tx(&chain, &[0x83; 32], forged_kind);
        let forged_sender = SenderKey::of(&forged_tx, &ledger).unwrap();
        assert_eq!(
            check_fast_transfer_signature(&chain, &forged_tx, &forged_sender),
            Err(PaymentRejection::InvalidSignature)
        );

        // 3. Valid 2-output `DirectStealthTransfer`:
        let direct_kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: bob_in_out.one_time_address,
            input_amount,
            spend_pub: bob_spend_pub,
            stealth_tweak: bob_tweak,
            outputs: direct_outputs,
            fee: direct_fee,
            expires_epoch: EpochId(10),
        };
        let direct_tx = sign_direct_stealth_tx(&chain, &bob_stealth_seed, direct_kind);
        let direct_vc = xcr_consensus::plain_wire_value_commitment(&direct_tx.id);

        // 4. `PaymentGuards` Rule 2 (`HeldForSeal`): when a seal vote in Epoch 3 froze this
        //    stealth output, `DirectStealthTransfer` is refused with `HeldForSeal`!
        let mut guards = payment_guards::PaymentGuards::default();
        guards.freeze_reserves(
            EpochId(3),
            std::iter::empty(),
            [bob_in_out.one_time_address],
        );
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &direct_tx,
                &direct_vc,
                &[],
                &ledger,
                &mut BTreeMap::new(),
                false,
                MIN_BASE_FEE_BITS,
                EpochId(3),
                100,
                guards.frozen_in(EpochId(3)),
                guards.frozen_stealth_in(EpochId(3)),
            ),
            Err(PaymentRejection::HeldForSeal)
        );

        // In Epoch 4 (seal completed, no longer frozen), validation, signature, and verifier pool pass:
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &direct_tx,
                &direct_vc,
                &[],
                &ledger,
                &mut locks,
                true,
                MIN_BASE_FEE_BITS,
                EpochId(4),
                100,
                guards.frozen_in(EpochId(4)),
                guards.frozen_stealth_in(EpochId(4)),
            ),
            Ok(())
        );
        let direct_sender = SenderKey::of(&direct_tx, &ledger).expect("stealth sender key");
        assert_eq!(
            check_fast_transfer_signature(&chain, &direct_tx, &direct_sender),
            Ok(())
        );

        let pool = BulletproofVerifierPool::new(chain);
        let dummy_client: SocketAddr = "127.0.0.1:19003".parse().unwrap();
        pool.job_tx
            .send(VerifyTask::ClientFastPay {
                client_addr: dummy_client,
                tx: direct_tx.clone(),
                sender: direct_sender,
                value_commitment: direct_vc,
                bulletproof_672: Vec::new(),
            })
            .unwrap();
        let (_, verdict) = pool.done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(verdict, Ok(()));

        // `PaymentGuards` Rule 1: locking `direct_tx` blocks any seal attempting to reserve
        // `bob_in_out.one_time_address`:
        guards.lock(payment_guards::LockedPayment {
            tx: direct_tx.clone(),
            value_commitment: direct_vc,
            bulletproof_672: Vec::new(),
        });
        assert_eq!(
            guards.blocked_stealth_reserve(&SealReserves {
                account_nonce_pins: Vec::new(),
                stealth: vec![(bob_in_out.one_time_address, input_amount)],
                ..SealReserves::default()
            }),
            Some(bob_in_out.one_time_address)
        );

        // Equivocation lock blocks a conflicting `DirectStealthTransfer` spending the same UTXO:
        let rival_kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: bob_in_out.one_time_address,
            input_amount,
            spend_pub: bob_spend_pub,
            stealth_tweak: bob_tweak,
            outputs: vec![StealthTransferOutput {
                to_stealth: carol_out.one_time_address,
                stealth_view_tag: carol_out.view_tag,
                amount: input_amount
                    .checked_sub(Amount::from_bits(MIN_BASE_FEE_BITS))
                    .unwrap(),
            }],
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
            expires_epoch: EpochId(10),
        };
        let rival_tx = sign_direct_stealth_tx(&chain, &bob_stealth_seed, rival_kind);
        let rival_vc = xcr_consensus::plain_wire_value_commitment(&rival_tx.id);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &rival_tx,
                &rival_vc,
                &[],
                &ledger,
                &mut locks,
                false,
                MIN_BASE_FEE_BITS,
                EpochId(4),
                100,
                None,
                None,
            ),
            Err(PaymentRejection::EquivocationLock)
        );

        // 5. Out-of-order chained `DirectStealthTransfer` (`bob_change_out -> dave_out`) queued in
        //    `CommitTracker::apply_or_defer` BEFORE `direct_tx` applies, then both apply cleanly!
        let dave_stealth = StealthKeypair::from_seed(&[0x84; 32]);
        let (dave_out, _) =
            derive_stealth_output(&dave_stealth.meta_address(), &[0x94; 32]).unwrap();
        let hop2_fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let hop2_amt = bob_change.checked_sub(hop2_fee).unwrap();
        let hop2_kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: bob_change_out.one_time_address,
            input_amount: bob_change,
            spend_pub: bob_spend_pub,
            stealth_tweak: bob_change_tweak,
            outputs: vec![StealthTransferOutput {
                to_stealth: dave_out.one_time_address,
                stealth_view_tag: dave_out.view_tag,
                amount: hop2_amt,
            }],
            fee: hop2_fee,
            expires_epoch: EpochId(10),
        };
        let hop2_tx = sign_direct_stealth_tx(&chain, &bob_stealth_seed, hop2_kind);

        let mut tracker = CommitTracker::open(&dir).unwrap();
        tracker.note_epoch_opened(EpochId(4), 100 * 86_400);

        let split_hop2 = crate::charge_split(0, hop2_fee);
        let commit_hop2 = CertifiedCommit {
            tx: hop2_tx.clone(),
            fee_worker: split_hop2.worker_reward,
            fee_burned: split_hop2.burned,
            certificate: QuorumCertificate {
                epoch: EpochId(4),
                votes: Vec::new(),
            },
        };
        // `bob_change_out` does not exist yet, so `hop2` defers cleanly:
        assert!(
            !tracker
                .apply_or_defer(
                    &commit_hop2,
                    &mut ledger,
                    &mut locks,
                    &mut unsettled,
                    &rules
                )
                .unwrap()
        );
        assert!(tracker.is_deferred(&hop2_tx));

        let split_hop1 = crate::charge_split(0, direct_fee);
        let commit_hop1 = CertifiedCommit {
            tx: direct_tx.clone(),
            fee_worker: split_hop1.worker_reward,
            fee_burned: split_hop1.burned,
            certificate: QuorumCertificate {
                epoch: EpochId(4),
                votes: Vec::new(),
            },
        };
        // Applying `hop1` funds `bob_change_out` AND automatically drains `hop2`!
        assert!(
            tracker
                .apply_or_defer(
                    &commit_hop1,
                    &mut ledger,
                    &mut locks,
                    &mut unsettled,
                    &rules
                )
                .unwrap()
        );
        assert!(ledger.finalized_txs.contains(&direct_tx.id));
        assert!(ledger.finalized_txs.contains(&hop2_tx.id));
        assert!(!tracker.is_deferred(&hop2_tx));

        // Zero public Accounts touched or created (`Address::ZERO` is absent):
        assert_eq!(ledger.accounts.len(), initial_account_count);
        assert!(!ledger.accounts.contains_key(&Address::ZERO));

        // Original input and intermediate change UTXO are spent; Carol and Dave hold exact outputs:
        assert!(
            !ledger
                .stealth_utxos
                .contains_key(&bob_in_out.one_time_address)
        );
        assert!(
            !ledger
                .stealth_utxos
                .contains_key(&bob_change_out.one_time_address)
        );
        assert_eq!(
            ledger.stealth_utxos.get(&carol_out.one_time_address),
            Some(&pay_carol)
        );
        assert_eq!(
            ledger.stealth_utxos.get(&dave_out.one_time_address),
            Some(&hop2_amt)
        );
        assert!(ledger.spent_nullifiers.contains(&domain_hash(
            "XCR.STEALTH.CLAIM_NULL.V1",
            &[bob_in_out.one_time_address.as_bytes()],
        )));
        assert!(ledger.spent_nullifiers.contains(&domain_hash(
            "XCR.STEALTH.CLAIM_NULL.V1",
            &[bob_change_out.one_time_address.as_bytes()],
        )));

        // 6. Double-spend attempt on the already-spent `bob_in_out.one_time_address` is rejected:
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &rival_tx,
                &rival_vc,
                &[],
                &ledger,
                &mut BTreeMap::new(),
                false,
                MIN_BASE_FEE_BITS,
                EpochId(4),
                100,
                None,
                None,
            ),
            Err(PaymentRejection::UnknownSender)
        );
        assert!(
            !apply_finalized_tx_to_wal(&rival_tx, EpochId(4), 100, 0, &mut ledger, &mut locks)
                .unwrap()
        );

        // Exact bit-for-bit supply conservation + WAL reload root parity:
        assert_supply_conserved(&ledger, unsettled, before_supply, before_burned);
        ledger.flush_wal().unwrap();
        let root_before = ledger.state_merkle_root();
        drop(ledger);
        let reloaded = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reloaded.state_merkle_root(), root_before);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mesh_component_probes_and_mixed_verifier_batches_match_pins_and_preserve_672b_bulletproofs()
    {
        // 1. Verify `mesh_component_lines()` matches `release_suite_components.txt` (`mesh.*`):
        let actual_mesh = crate::mesh_node::mesh_component_lines().expect("mesh component probes");
        let pinned_mesh: Vec<&str> = include_str!("../self_update/release_suite_components.txt")
            .lines()
            .filter(|l| l.starts_with("mesh."))
            .collect();
        assert_eq!(actual_mesh, pinned_mesh);

        // 2. Verify legacy 672-byte `BulletproofRange64` `FastTransfer` continues passing
        //    alongside compact `FastTransfer` in `BulletproofVerifierPool`:
        let dir = temp_test_dir("mixed_bp_pool");
        let chain = crate::test_chain();
        let mut ledger = PersistentLedger::open(dir.join("credit.wal")).unwrap();
        let mut alice =
            seed_hybrid_account(&mut ledger, [0x44; 32], Amount::from_credits(20).unwrap());
        let amount = Amount::from_bits(250_000);
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let blind = xcr_crypto::Scalar::hash_from_parts("XCR.TEST.BP_BLIND", &[&[0x44; 32]]);
        let (pedersen_vc, bp) = BulletproofRange64::prove(amount, blind, 64, &[0x55; 32]).unwrap();
        let vc_bytes = pedersen_vc.to_bytes();
        let bp_bytes = bp.to_bytes();
        assert_eq!(bp_bytes.len(), 672);

        let legacy_kind = TransactionKind::FastTransfer {
            from: alice.address(),
            to_stealth: Address::from_bytes([0x66; 32]),
            stealth_view_tag: 5,
            amount,
            fee,
            nonce: 0,
            commitment: domain_hash("XCR.CLI.COMMIT_TAG.V1", &[&vc_bytes]),
            innocence_nullifier: None,
        };
        let legacy_tx = sign_account_tx(&chain, &mut alice, legacy_kind, true);
        assert_eq!(
            validate_fast_transfer_state(
                &chain,
                &legacy_tx,
                &vc_bytes,
                &bp_bytes,
                &ledger,
                &mut BTreeMap::new(),
                false,
                MIN_BASE_FEE_BITS,
                EpochId(1),
                100,
                None,
                None,
            ),
            Ok(())
        );

        let pool = BulletproofVerifierPool::new(chain);
        let dummy_client: SocketAddr = "127.0.0.1:19004".parse().unwrap();
        pool.job_tx
            .send(VerifyTask::ClientFastPay {
                client_addr: dummy_client,
                tx: legacy_tx.clone(),
                sender: SenderKey::of(&legacy_tx, &ledger).unwrap(),
                value_commitment: vc_bytes,
                bulletproof_672: bp_bytes.clone(),
            })
            .unwrap();
        let (_, legacy_ok) = pool.done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(legacy_ok, Ok(()));

        // Corrupted 672-byte Bulletproof still fails closed with `InvalidBulletproof`:
        let mut corrupted_bp = bp_bytes;
        corrupted_bp[12] ^= 0xff;
        pool.job_tx
            .send(VerifyTask::ClientFastPay {
                client_addr: dummy_client,
                tx: legacy_tx.clone(),
                sender: SenderKey::of(&legacy_tx, &ledger).unwrap(),
                value_commitment: vc_bytes,
                bulletproof_672: corrupted_bp,
            })
            .unwrap();
        let (_, legacy_bad) = pool.done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(legacy_bad, Err(PaymentRejection::InvalidBulletproof));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_finalized_batch_commits_debit_with_every_output() {
        let dir = temp_test_dir("batch_atomic");
        let chain = crate::test_chain();
        let wal_path = dir.join("credit.wal");
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();
        let mut alice =
            seed_hybrid_account(&mut ledger, [0x3A; 32], Amount::from_credits(20).unwrap());
        let outputs: Vec<StealthTransferOutput> = (0..3)
            .map(|i| StealthTransferOutput {
                to_stealth: Address::from_bytes([0xB0 + i; 32]),
                stealth_view_tag: i,
                amount: Amount::from_bits(1_000 * (u64::from(i) + 1)),
            })
            .collect();
        let fee = Amount::from_bits(20);
        let kind = TransactionKind::BatchFastTransfer {
            from: alice.address(),
            outputs: outputs.clone(),
            fee,
            nonce: 0,
            expires_epoch: EpochId(20),
        };
        let batch_tx = sign_account_tx(&chain, &mut alice, kind, true);
        let balance_before = ledger.accounts[&alice.address()].state.balance;
        let records_before = ledger.record_count();
        let root_before = ledger.state_merkle_root();
        let mut locks = BTreeMap::new();

        // The debit is inside the same batch as the key bundle and every output. Refusing that
        // batch leaves the account, the key, and every output untouched.
        ledger.restrict_debited_accounts(BTreeSet::new());
        let refused =
            apply_finalized_tx_to_wal(&batch_tx, EpochId(10), 100, 0, &mut ledger, &mut locks)
                .unwrap_err();
        assert_eq!(
            xcr_wal_store::undeclared_debit(&refused),
            Some(alice.address())
        );
        assert_eq!(ledger.record_count(), records_before);
        assert_eq!(ledger.state_merkle_root(), root_before);
        assert_eq!(
            ledger.accounts[&alice.address()].state.balance,
            balance_before
        );
        assert_eq!(ledger.accounts[&alice.address()].state.nonce, 0);
        assert!(ledger.key_bundles.is_empty());
        assert!(ledger.stealth_utxos.is_empty());
        assert!(!ledger.finalized_txs.contains(&batch_tx.id));
        assert!(locks.is_empty());
        ledger.end_spend_guard();

        assert!(
            apply_finalized_tx_to_wal(&batch_tx, EpochId(10), 100, 0, &mut ledger, &mut locks)
                .unwrap()
        );
        assert_eq!(ledger.accounts[&alice.address()].state.nonce, 1);
        assert!(ledger.key_bundles.contains_key(&alice.address()));
        assert!(ledger.finalized_txs.contains(&batch_tx.id));
        assert_eq!(locks.get(&(alice.address(), 0)), Some(&batch_tx.id));
        for out in &outputs {
            assert_eq!(ledger.stealth_utxos.get(&out.to_stealth), Some(&out.amount));
        }
        // Key bundle, the debit (with the first output), and one record per later output.
        assert_eq!(
            ledger.record_count(),
            records_before + 1 + 1 + (outputs.len() as u64 - 1)
        );

        let root = ledger.state_merkle_root();
        drop(ledger);
        let reloaded = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reloaded.state_merkle_root(), root);
        assert_eq!(reloaded.accounts[&alice.address()].state.nonce, 1);
        for out in &outputs {
            assert_eq!(
                reloaded.stealth_utxos.get(&out.to_stealth),
                Some(&out.amount)
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_finalized_direct_stealth_commits_claim_with_every_output() {
        let dir = temp_test_dir("direct_atomic");
        let chain = crate::test_chain();
        let wal_path = dir.join("credit.wal");
        let mut ledger = PersistentLedger::open(&wal_path).unwrap();

        let bob_seed = [0x82u8; 32];
        let bob = StealthKeypair::from_seed(&bob_seed);
        let (bob_in, bob_tweak) = derive_stealth_output(&bob.meta_address(), &[0x91; 32]).unwrap();
        let input_amount = Amount::from_bits(10_000);
        ledger
            .append_batch(vec![WalRecord::KeepStealthRemainder {
                one_time_address: bob_in.one_time_address,
                amount: input_amount,
            }])
            .unwrap();

        let carol = StealthKeypair::from_seed(&[0x83; 32]);
        let (carol_out, _) = derive_stealth_output(&carol.meta_address(), &[0x92; 32]).unwrap();
        let (change_out, _) = derive_stealth_output(&bob.meta_address(), &[0x93; 32]).unwrap();
        let fee = Amount::from_bits(15);
        let pay = Amount::from_bits(6_000);
        let change = input_amount
            .checked_sub(pay)
            .unwrap()
            .checked_sub(fee)
            .unwrap();
        let outputs = vec![
            StealthTransferOutput {
                to_stealth: carol_out.one_time_address,
                stealth_view_tag: carol_out.view_tag,
                amount: pay,
            },
            StealthTransferOutput {
                to_stealth: change_out.one_time_address,
                stealth_view_tag: change_out.view_tag,
                amount: change,
            },
        ];
        let kind = TransactionKind::DirectStealthTransfer {
            input_one_time_address: bob_in.one_time_address,
            input_amount,
            spend_pub: bob.meta_address().spend_pub,
            stealth_tweak: bob_tweak,
            outputs: outputs.clone(),
            fee,
            expires_epoch: EpochId(10),
        };
        let direct_tx = sign_direct_stealth_tx(&chain, &bob_seed, kind);
        let records_before = ledger.record_count();
        let mut locks = BTreeMap::new();
        assert!(
            apply_finalized_tx_to_wal(&direct_tx, EpochId(4), 100, 0, &mut ledger, &mut locks)
                .unwrap()
        );
        assert!(!ledger.stealth_utxos.contains_key(&bob_in.one_time_address));
        assert_eq!(
            ledger.stealth_utxos.get(&carol_out.one_time_address),
            Some(&pay)
        );
        assert_eq!(
            ledger.stealth_utxos.get(&change_out.one_time_address),
            Some(&change)
        );
        assert!(ledger.spent_nullifiers.contains(&domain_hash(
            "XCR.STEALTH.CLAIM_NULL.V1",
            &[bob_in.one_time_address.as_bytes()],
        )));
        assert_eq!(
            locks.get(&(bob_in.one_time_address, 0)),
            Some(&direct_tx.id)
        );
        // The claim and every output are one batch.
        assert_eq!(
            ledger.record_count(),
            records_before + 1 + outputs.len() as u64
        );

        let root = ledger.state_merkle_root();
        drop(ledger);
        let reloaded = PersistentLedger::open(&wal_path).unwrap();
        assert_eq!(reloaded.state_merkle_root(), root);
        assert!(
            !reloaded
                .stealth_utxos
                .contains_key(&bob_in.one_time_address)
        );
        assert_eq!(
            reloaded.stealth_utxos.get(&carol_out.one_time_address),
            Some(&pay)
        );
        assert_eq!(
            reloaded.stealth_utxos.get(&change_out.one_time_address),
            Some(&change)
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
