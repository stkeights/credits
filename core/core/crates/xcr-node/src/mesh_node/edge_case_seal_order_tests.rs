// ============================================================================================== //
// Edge-case source locks for seal apply order (CONSENSUS_PONC §4.2.1).
// Behavioural admit/missing cases live in `contract_ops::tests` (private helpers).
// ============================================================================================== //

/// Source lock: apply walks the seal's id list in order and fails closed when a body is absent.
#[test]
fn run_listed_ops_source_fails_closed_on_missing_body() {
    let src = include_str!("contract_ops.rs");
    assert!(
        src.contains("seal of epoch") && src.contains("does not hold"),
        "run_listed_ops must hard-error when a listed body is missing"
    );
    assert!(
        src.contains("for id in ops"),
        "apply must iterate the seal's listed ids in order"
    );
    assert!(
        src.contains("execute_atomic_operation"),
        "each sealed op must run under atomic WAL staging"
    );
}
