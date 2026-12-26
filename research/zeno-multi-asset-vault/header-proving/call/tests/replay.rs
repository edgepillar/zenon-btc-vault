//! Runs every recorded call of the directory `CALLS` again, without a prover.

use contract_call::Prepared;

#[test]
#[ignore = "needs the calls that record_calls.py lets the executor write down"]
fn the_interpreter_agrees_with_the_executor() {
    let directory = std::env::var("CALLS").expect("the directory with the calls");
    let calls = contract_call::recorded::all(directory.as_ref());
    assert!(calls.len() > 100, "{} calls only", calls.len());
    let others = contract_call::recorded::others();
    let [eager, lazy] = [false, true].map(|lazy| Prepared::new(&calls[0].module, lazy));
    for call in &calls {
        let (before, after, proofs) = call.state(&others);
        for prepared in [&eager, &lazy] {
            call.replay(prepared, before, after, &proofs);
        }
    }
}
