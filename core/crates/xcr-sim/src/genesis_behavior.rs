//! Launch posture of the rules that stay fixed at genesis.

use xcr_consensus::{FEE_FLOOR_MIN_BITS, NetworkProfile, RuleSchedule};
use xcr_primitives::{EpochId, Hash32, MIN_BASE_FEE_BITS, StateCommitment};

/// CLAIM-GEN-01
#[test]
fn relay_rewards_are_active_at_genesis() {
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let genesis = schedule.rules_at(EpochId(0));
    assert!(genesis.edge_relay_rewards);
}

/// CLAIM-GEN-02
#[test]
fn the_live_state_commitment_at_genesis_is_256_bits() {
    assert_eq!(StateCommitment::v1(Hash32::ZERO).bit_width(), 256);
}

/// CLAIM-GEN-03
#[test]
fn the_genesis_minimum_base_fee_stays_above_one_bit() {
    let schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let genesis = schedule.rules_at(EpochId(0));
    assert_eq!(genesis.min_base_fee_bits, MIN_BASE_FEE_BITS);
    const {
        assert!(MIN_BASE_FEE_BITS > FEE_FLOOR_MIN_BITS as u128);
    }
}
