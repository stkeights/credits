//! Consensus-critical order in which a node applies a sealed epoch (`docs/UPGRADES.md` §10).
//!
//! The node (`xcr-node`) used to own this ordering in `mesh_node::apply_seal`. Anything peers
//! must agree on belongs in the rules layer behind the sealed firewall. This module is the
//! single source of truth for that sequence; the node is a thin adapter that loads facts and
//! persists side effects for each step.

use xcr_primitives::EpochId;

/// One step of the sealed-epoch apply pipeline. Nodes must run these in [`SEAL_APPLY_ORDER`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealApplyStep {
    /// Apply certified pool spends before any sealed contract op can touch their nullifiers.
    ApplyPoolSpends,
    /// Run the seal's listed contract operations under the seal's reserved accounts.
    RunContractOps,
    /// Pay epoch rewards / settle fees / advance epoch seed and committee (`apply_verified_seal`).
    ApplySettlement,
    /// Advance heartbeat-legacy policies at the newly opened epoch.
    AdvanceLegacyPolicies,
    /// Release abandoned on-chain handles at the newly opened epoch.
    ReleaseAbandonedHandles,
    /// Daily dormant-account archival and superseded fast-tx id pruning when the schedule says so.
    ArchiveAndPrune,
}

/// The only legal order for applying a sealed epoch. Changing this is Tier 3.
pub const SEAL_APPLY_ORDER: &[SealApplyStep] = &[
    SealApplyStep::ApplyPoolSpends,
    SealApplyStep::RunContractOps,
    SealApplyStep::ApplySettlement,
    SealApplyStep::AdvanceLegacyPolicies,
    SealApplyStep::ReleaseAbandonedHandles,
    SealApplyStep::ArchiveAndPrune,
];

/// Facts the node supplies for one seal apply. Pure rules do not open sockets or clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealApplyContext {
    pub sealing_epoch: EpochId,
    pub seal_time_unix: u64,
}

/// Walks [`SEAL_APPLY_ORDER`], calling `run` for each step. Stops on the first error.
pub fn run_seal_apply_order<E>(
    ctx: SealApplyContext,
    mut run: impl FnMut(SealApplyStep, SealApplyContext) -> Result<(), E>,
) -> Result<(), E> {
    for step in SEAL_APPLY_ORDER {
        run(*step, ctx)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_spends_precede_contract_ops_and_settlement() {
        let pool = SEAL_APPLY_ORDER
            .iter()
            .position(|s| *s == SealApplyStep::ApplyPoolSpends)
            .unwrap();
        let ops = SEAL_APPLY_ORDER
            .iter()
            .position(|s| *s == SealApplyStep::RunContractOps)
            .unwrap();
        let settle = SEAL_APPLY_ORDER
            .iter()
            .position(|s| *s == SealApplyStep::ApplySettlement)
            .unwrap();
        assert!(pool < ops);
        assert!(ops < settle);
    }

    #[test]
    fn driver_invokes_every_step_exactly_once_in_order() {
        let mut seen = Vec::new();
        run_seal_apply_order(
            SealApplyContext {
                sealing_epoch: EpochId(7),
                seal_time_unix: 1_700_000_000,
            },
            |step, ctx| {
                assert_eq!(ctx.sealing_epoch, EpochId(7));
                seen.push(step);
                Ok::<(), ()>(())
            },
        )
        .unwrap();
        assert_eq!(seen.as_slice(), SEAL_APPLY_ORDER);
    }

    #[test]
    fn driver_stops_on_first_error() {
        let mut seen = 0usize;
        let err = run_seal_apply_order(
            SealApplyContext {
                sealing_epoch: EpochId(1),
                seal_time_unix: 1,
            },
            |step, _| {
                seen += 1;
                if step == SealApplyStep::RunContractOps {
                    Err("boom")
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert_eq!(err, "boom");
        assert_eq!(seen, 2, "stopped at contract ops (second step)");
    }
}
