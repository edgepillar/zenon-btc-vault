//! Runs every recorded call of the directory `CALLS` again, without a prover.

#[test]
#[ignore = "needs the calls that record_calls.py lets the executor write down"]
fn the_interpreter_agrees_with_the_executor() {
    let directory = std::env::var("CALLS").expect("the directory with the calls");
    let calls = contract_call::recorded::all(directory.as_ref());
    assert!(calls.len() > 100, "{} calls only", calls.len());
    let others = contract_call::recorded::others();
    for call in calls {
        let (before, after, proofs) = call.state(&others);
        call.replay(before, after, &proofs);
    }
}
