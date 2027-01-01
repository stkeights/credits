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

//! The supply floor (`docs/LONG_TERM_SUSTAINABILITY.md` #16) on the node's real charging and
//! seal paths: under rules with a floor, nothing burns when a payment or an operation charges its
//! fee, and the seal that settles the fees burns `15%` of them while supply is at or above the
//! floor, or sends that `15%` to the Security Endurance Pool while it is below. Workers get `70%`
//! either way, and money is conserved to the bit.

use super::*;
use std::fs;
use xcr_primitives::FeeSplit;

const ALICE: [u8; 32] = [0xA7; 32];
const BOB: [u8; 32] = [0xB7; 32];
const SEAL_TIME: u64 = 1_800_000_000;

fn xcr(n: u128) -> Amount {
    Amount::from_credits(n).unwrap()
}

/// A local schedule with Mainnet's supply line from Epoch 0.
fn floor_rules() -> RuleSchedule {
    RuleSchedule::for_network(NetworkProfile::LocalDevnet)
        .with_local_test_activation(EpochId(0), |r| {
            r.supply_line = true;
        })
        .unwrap()
}

/// A ledger that has issued `issued` and burned `burned` of it; Alice and Bob hold the rest.
fn world(name: &str, burned: u128) -> (PersistentLedger, std::path::PathBuf) {
    let emission_xcr =
        EpochShareDag::phase1_epoch_emission(EpochId(1)).bits() / xcr_primitives::BITS_PER_CREDIT;
    let issued_xcr = (emission_xcr * 20).max(400);
    let dir = std::env::temp_dir().join(format!("xcr_supply_floor_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let mut l = PersistentLedger::open(dir.join("credit.wal")).unwrap();
    l.append(WalRecord::RecordEpochSettlement {
        epoch: EpochId(1),
        minted_emission: xcr(issued_xcr),
        worker_fees: Amount::ZERO,
        burned_fees: xcr(burned),
        payouts: Vec::new(),
    })
    .unwrap();
    let left = issued_xcr - burned;
    for (seed, balance) in [(&ALICE, xcr(left / 3)), (&BOB, xcr(left - left / 3))] {
        let kp = xcr_contracts::keys::account_keypair(seed);
        l.append(WalRecord::UpsertAccount {
            address: kp.address(),
            public_key: kp.public_key(),
            state: AccountState::new(balance, xcr(issued_xcr)),
        })
        .unwrap();
    }
    (l, dir)
}

/// Everything held (ledger, fees waiting for the seal, the pool), and the burned total.
fn held_and_burned(l: &PersistentLedger, fees: i128, pool: &SecurityEndurancePool) -> (u128, u128) {
    (
        l.total_live_accounted_bits() + fees as u128 + pool.balance.bits(),
        l.total_burned.bits(),
    )
}

struct Settled {
    fees: Amount,
    burned_by_seal: u128,
    pool_deposit: u128,
    worker_fees: u128,
}

/// Charges an instant payment from Bob and a cancellable send from Alice under the supply-line
/// rules, as a node does, then applies the seal that settles their fees.
fn charge_and_seal(name: &str, burned_before: u128, trailing_fee_ems_bits: u128) -> Settled {
    let mut schedule = floor_rules();
    let rules = *schedule.rules_at(EpochId(0));
    let (mut l, dir) = world(name, burned_before);
    if trailing_fee_ems_bits > 0 {
        l.append(WalRecord::SetTrailingFeeEms {
            trailing_fee_ems_bits,
            unreplenished_archived_bits: 0,
        })
        .unwrap();
    }
    let mut fees = 0i128;
    let mut pool = SecurityEndurancePool::new();
    let start = held_and_burned(&l, fees, &pool);

    // An instant payment with a heavy fee (> emission / 0.15) so the supply-line guard engages
    // when live supply is at or below `trailing_fee_ems_bits`.
    let emission = EpochShareDag::phase1_epoch_emission(EpochId(1)).bits();
    let fee = Amount::from_bits(emission * 8);
    let kind = TransactionKind::FastTransfer {
        from: xcr_contracts::keys::account_keypair(&BOB).address(),
        to_stealth: Address::from_bytes([7; 32]),
        stealth_view_tag: 0,
        amount: xcr(1),
        fee,
        nonce: 0,
        commitment: Hash32::ZERO,
        innocence_nullifier: None,
    };
    let tx = Transaction::new(
        tx_signing_digest(&crate::test_chain(), &kind),
        kind,
        Vec::new(),
    );
    let floor_bps = schedule.rules_at(EpochId(0)).effective_legacy_floor_bps();
    assert!(
        apply_finalized_tx_to_wal(
            &tx,
            EpochId(0),
            20_000,
            floor_bps,
            &mut l,
            &mut BTreeMap::new()
        )
        .unwrap()
    );
    crate::add_unsettled_fee(&mut fees, &crate::charge_split(floor_bps, tx.fee()));

    // A contract operation that charges a fee: a cancellable send from Alice.
    let s = xcr_contracts::cancellable_sends::sign_cancellable_send(
        &crate::test_chain(),
        &ALICE,
        &xcr_contracts::keys::account_keypair(&BOB).address(),
        xcr(5),
        SEAL_TIME + 600,
        Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS * 100 + 3),
        [9; 16],
    )
    .unwrap();
    let op_fee = s.fee;
    let create = NodeRpcRequest::CreateCancellableSend {
        send_id: s.send_id,
        sender: s.sender,
        sender_pubkey: s.sender_pubkey,
        recipient: s.recipient,
        amount: s.amount,
        cancel_until_unix: s.cancel_until_unix,
        fee: s.fee,
        salt: s.salt,
        sig: s.sig,
    };
    let exec =
        xcr_ledger_executor::LedgerExecutor::new(crate::test_chain(), NetworkProfile::LocalDevnet);
    let (_, mutated, _) = run_contract_request(
        &exec,
        None,
        &create,
        &mut l,
        &mut BTreeMap::new(),
        None,
        &mut fees,
        EpochId(0),
        &rules,
        None,
        SEAL_TIME,
    )
    .unwrap();
    assert!(mutated);

    // Nothing burned when the fees were charged: both wait whole for the seal.
    let charged = held_and_burned(&l, fees, &pool);
    assert_eq!(charged, start, "a charge burns nothing and moves every bit");
    assert_eq!(fees as u128, fee.bits() + op_fee.bits());

    // The seal of Epoch 2 settles them (the ledger was funded by a settlement at Epoch 1).
    let seed = Hash32::from_bytes([0x7b; 32]);
    let r1 = schedule.rules_at(EpochId(2));
    let miner = Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x72; 32]);
    let share = ComputeShare::mine_cpu_share(
        EpochId(2),
        &seed,
        miner.address(),
        None,
        vec![],
        0,
        r1.min_cpu_zero_bits,
        &r1.ponc_vm,
    );
    let sealed = [(share, miner.public_key(), miner.public_key())];
    let (mut epoch, mut epoch_seed) = (EpochId(2), seed);
    let mut dag = new_share_dag(&schedule, epoch, epoch_seed);
    let settled = Amount::from_bits(fees as u128);
    apply_epoch_seal(
        &mut schedule,
        EpochId(2),
        settled,
        SEAL_TIME,
        &sealed,
        &mut epoch,
        &mut epoch_seed,
        &mut dag,
        &mut BTreeMap::new(),
        &mut fees,
        &mut pool,
        &mut l,
        &mut BTreeMap::new(),
        Some(&dir),
        &mut None,
        &mut Vec::new(),
        &mut Instant::now(),
        &mut false,
    )
    .unwrap();
    assert_eq!(fees, 0);
    let minted = EpochShareDag::phase1_epoch_emission(EpochId(1)).bits();
    let (held, burned) = held_and_burned(&l, fees, &pool);
    let burned_by_seal = burned - charged.1;
    // Conservation: what is held grows by the emission less what the seal burned.
    assert_eq!(held + burned_by_seal, charged.0 + minted);
    let paid = l.accounts[&miner.address()].state.balance.bits();
    let _ = fs::remove_dir_all(dir);
    Settled {
        fees: settled,
        burned_by_seal,
        pool_deposit: pool.balance.bits(),
        worker_fees: paid - minted,
    }
}

/// Proves CLAIM-SAFE-16 on the node: under Mainnet's supply line, fees burn nothing when charged;
/// the seal burns their full `15%` while live supply is well above the supply line, and caps the
/// burn at epoch emission while live supply is at or below the supply line — diverting the excess
/// burn to the Security Endurance Pool and paying workers `70%` either way.
#[test]
fn the_seal_burns_fees_above_the_supply_floor_and_pools_the_burn_below_it() {
    let mainnet = RuleSchedule::for_network(NetworkProfile::Mainnet);
    assert!(mainnet.rules_at(EpochId(0)).supply_line);

    let emission = EpochShareDag::phase1_epoch_emission(EpochId(1)).bits();

    // Live supply well above the supply line (trailing fee EMS = 0): full 15% burn is taken.
    let above = charge_and_seal("above", 100, 0);
    let split = FeeSplit::compute(above.fees);
    assert!(split.burned.bits() > emission);
    assert_eq!(above.burned_by_seal, split.burned.bits());
    assert_eq!(above.pool_deposit, split.endurance_deposit.bits());
    assert_eq!(above.worker_fees, split.worker_reward.bits());

    // Live supply below the supply line (trailing fee EMS > live supply): burn is capped at epoch
    // emission and the diverted burn share goes to the Security Endurance Pool.
    let below = charge_and_seal("below", 100, emission * 100);
    assert_eq!(below.fees, above.fees);
    assert_eq!(below.burned_by_seal, emission);
    assert_eq!(
        below.pool_deposit,
        split.endurance_deposit.bits() + (split.burned.bits() - emission)
    );
    assert_eq!(below.worker_fees, split.worker_reward.bits());
}

/// What one charge did: the fee it took, what it burned at once, and what it left for the seal.
struct Charge {
    what: &'static str,
    fee: u128,
    burned_now: u128,
    left_for_seal: u128,
}

/// Runs every operation that used to burn its fee when charged (a Safety Vault deposit and a
/// queued withdrawal, an inheritance plan, a handle registration and an HTLC lock) through the
/// node's contract router under `rules`, and reports what each charge burned and left for the
/// seal. Money is conserved at every step.
fn charge_every_late_path(name: &str, rules: &ProtocolRules) -> Vec<Charge> {
    use xcr_contracts::inheritance::legacy_set_policy_digest;
    use xcr_contracts::vault::{
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS, sign_vault_owner, vault_deposit_digest,
        vault_queue_withdrawal_digest,
    };
    use xcr_p2p::{LegacySetPolicyWire, VaultDepositWire, VaultQueueWire};

    let chain = crate::test_chain();
    let (mut l, dir) = world(name, 0);
    let mut owner = xcr_contracts::keys::account_keypair(&ALICE);
    let bob = xcr_contracts::keys::account_keypair(&BOB).address();
    let fee = Amount::from_bits(xcr_primitives::MIN_BASE_FEE_BITS * 100 + 7);

    let dep_salt = [1u8; 16];
    let dep_id = vault_deposit_digest(
        &chain,
        &owner.address(),
        xcr(10),
        DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        &dep_salt,
    );
    let deposit = NodeRpcRequest::VaultDeposit(VaultDepositWire {
        tx_id: dep_id,
        owner: owner.address(),
        owner_pubkey: owner.public_key(),
        amount: xcr(10),
        timelock_ms: DEFAULT_SAFETY_VAULT_TIMELOCK_MS,
        fee,
        salt: dep_salt,
        sig: sign_vault_owner(&mut owner, &dep_id),
    });
    let q_salt = [2u8; 16];
    let q_id = vault_queue_withdrawal_digest(&chain, &owner.address(), &bob, xcr(1), fee, &q_salt);
    let queue = NodeRpcRequest::VaultQueueWithdrawal(VaultQueueWire {
        tx_id: q_id,
        owner: owner.address(),
        owner_pubkey: owner.public_key(),
        destination: bob,
        amount: xcr(1),
        fee,
        salt: q_salt,
        sig: sign_vault_owner(&mut owner, &q_id),
    });
    let p_salt = [3u8; 16];
    let p_id = legacy_set_policy_digest(&chain, &owner.address(), true, None, fee, &p_salt);
    let plan = NodeRpcRequest::SetLegacySplitPolicy(LegacySetPolicyWire {
        tx_id: p_id,
        owner: owner.address(),
        owner_pubkey: owner.public_key(),
        clear: true,
        policy: None,
        fee,
        salt: p_salt,
        sig: sign_vault_owner(&mut owner, &p_id),
    });
    let (handle, actor, actor_pk, handle_fee, h_id, h_sig) =
        xcr_contracts::handles::sign_handle_register(
            &chain,
            &ALICE,
            "@alice.xcr",
            "address/private:t",
        )
        .unwrap();
    let register = NodeRpcRequest::RegisterOrTransferHandle {
        is_transfer: false,
        tx_id: h_id,
        normalized_name: handle,
        actor,
        actor_pubkey: actor_pk,
        target_owner: actor,
        stealth_uri: "address/private:t".to_owned(),
        fee: handle_fee,
        salt: [0u8; 16],
        signature_bytes: h_sig,
    };
    let (_, hashlock) = xcr_contracts::htlc::generate_htlc_secret(&[0x55; 32]);
    let (snd, snd_pk, escrow_id, lock_sig) = xcr_contracts::htlc::sign_htlc_lock(
        &chain,
        &ALICE,
        &bob,
        xcr(2),
        fee,
        &hashlock,
        SEAL_TIME + 3_600,
        [4u8; 16],
    );
    let lock = NodeRpcRequest::LockHtlc {
        escrow_id,
        sender: snd,
        sender_pubkey: snd_pk,
        recipient: bob,
        amount: xcr(2),
        fee,
        hashlock,
        expiry_unix: SEAL_TIME + 3_600,
        salt: [4u8; 16],
        signature_bytes: lock_sig,
    };

    let mut fees = 0i128;
    let mut charges = Vec::new();
    for (what, req, paid) in [
        ("Safety Vault deposit", deposit, fee),
        ("Safety Vault queued withdrawal", queue, fee),
        ("inheritance plan", plan, fee),
        ("handle registration", register, handle_fee),
        ("HTLC lock", lock, fee),
    ] {
        let (held, burned) = (l.total_live_accounted_bits() + fees as u128, l.total_burned);
        let fees_before = fees;
        let exec = xcr_ledger_executor::LedgerExecutor::new(chain, NetworkProfile::LocalDevnet);
        let (reply, mutated, _) = run_contract_request(
            &exec,
            None,
            &req,
            &mut l,
            &mut BTreeMap::new(),
            None,
            &mut fees,
            EpochId(0),
            rules,
            None,
            SEAL_TIME,
        )
        .unwrap();
        assert!(mutated, "{what}: {reply:?}");
        let burned_now = l.total_burned.bits() - burned.bits();
        let left_for_seal = (fees - fees_before) as u128;
        assert_eq!(
            l.total_live_accounted_bits() + fees as u128 + burned_now,
            held,
            "{what}: money conserved"
        );
        charges.push(Charge {
            what,
            fee: paid.bits(),
            burned_now,
            left_for_seal,
        });
    }
    let _ = fs::remove_dir_all(dir);
    charges
}

/// Proves CLAIM-SAFE-16: under rules with a supply floor, no charge path burns when it charges:
/// a Safety Vault deposit and queued withdrawal, an inheritance plan, a handle registration and
/// an HTLC lock each leave their whole fee for the seal, which alone decides between the burn
/// and the Endurance Pool. Under rules without a floor the same charges burn their `15%` at once.
#[test]
fn every_charge_path_leaves_its_whole_fee_for_the_seal_under_a_supply_floor() {
    let schedule = floor_rules();
    for c in charge_every_late_path("late_floor", schedule.rules_at(EpochId(0))) {
        assert_eq!(c.burned_now, 0, "{} burned when charged", c.what);
        assert_eq!(c.left_for_seal, c.fee, "{}", c.what);
    }

    let no_floor = crate::test_genesis_rules();
    assert!(!no_floor.supply_line);
    for c in charge_every_late_path("late_no_floor", &no_floor) {
        let split = FeeSplit::compute(Amount::from_bits(c.fee));
        assert!(c.burned_now > 0, "{}", c.what);
        assert_eq!(c.burned_now, split.burned.bits(), "{}", c.what);
        assert_eq!(c.left_for_seal, split.unburned().bits(), "{}", c.what);
    }
}

/// No handler splits a fee by hand: outside the one rule (`xcr_state_transition::charge_split`), nothing in
/// the node or the sealed operations calls `FeeSplit::compute`, which would burn at once on a
/// network with a supply floor.
#[test]
fn no_handler_splits_a_fee_outside_charge_split() {
    fn scan(dir: &std::path::Path, found: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let file = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                scan(&path, found);
            } else if file.ends_with(".rs") && file != "tests.rs" && !file.ends_with("_tests.rs") {
                let text = fs::read_to_string(&path).unwrap();
                for (n, line) in text.lines().enumerate() {
                    if line.contains("FeeSplit::compute(") && !line.trim_start().starts_with("//") {
                        found.push(format!("{}:{}", path.display(), n + 1));
                    }
                }
            }
        }
    }
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let node_src = manifest_dir.join("src");
    let core_root = manifest_dir.parent().unwrap().parent().unwrap();
    let immutable_crates = crate::key_rotation_inventory_tests::locate_immutable_crates(core_root);
    let handlers = {
        let renamed = immutable_crates.join("contracts/xcr-state-transition/src");
        if renamed.is_dir() {
            renamed
        } else {
            immutable_crates.join("contracts/xcr-request-handlers/src")
        }
    };
    let mut found = Vec::new();
    scan(&node_src, &mut found);
    scan(&handlers, &mut found);
    // `lib.rs` is the one allowed call. Compare the path with one slash direction:
    // `read_dir` on Windows keeps a `/` from the joined prefix and a `\` after it.
    found.retain(|f| {
        let path = f.rsplit_once(':').map(|(p, _)| p).unwrap_or(f.as_str());
        let norm = path.replace('\\', "/");
        !norm.ends_with("xcr-state-transition/src/lib.rs")
            && !norm.ends_with("xcr-request-handlers/src/lib.rs")
    });
    assert!(
        found.is_empty(),
        "fees split outside charge_split: {found:?}"
    );
    assert!(
        fs::read_to_string(handlers.join("lib.rs"))
            .unwrap()
            .contains("FeeSplit::compute(fee)"),
        "the one rule is still in xcr-request-handlers"
    );
}

/// Freeze pin: Mainnet supply-line seal math keeps both archival-relief branches bit-exact
/// (`relief = 0` spam vs `relief > 0` key-loss), matching `xcr-primitives` freeze vectors.
#[test]
fn mainnet_supply_line_relief_branches_match_freeze_pins() {
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let mainnet = schedule.rules_at(EpochId(0));
    assert!(mainnet.supply_line);

    let bpc = xcr_primitives::BITS_PER_CREDIT;
    let emission = Amount::from_credits(5).unwrap();
    let fee = Amount::from_credits(100).unwrap();
    let line = 52_560_000u128 * bpc;

    let (spam, relief0) = FeeSplit::compute_with_supply_line(fee, emission, line / 2, line, 0);
    assert_eq!(relief0, 0);
    assert_eq!(spam.burned.bits(), 5 * bpc);
    assert_eq!(spam.endurance_deposit.bits(), 25 * bpc);
    assert_eq!(spam.worker_reward.bits(), 70 * bpc);

    let (key_loss, relief) =
        FeeSplit::compute_with_supply_line(fee, emission, line / 2, line, 10 * bpc);
    assert_eq!(relief, 2 * bpc + bpc / 2);
    assert_eq!(key_loss.burned.bits(), 2 * bpc + bpc / 2);
    assert_eq!(key_loss.endurance_deposit.bits(), 27 * bpc + bpc / 2);
    assert_eq!(key_loss.worker_reward.bits(), 70 * bpc);
    assert_eq!(
        key_loss.worker_reward.bits() + key_loss.endurance_deposit.bits() + key_loss.burned.bits(),
        fee.bits()
    );
}
