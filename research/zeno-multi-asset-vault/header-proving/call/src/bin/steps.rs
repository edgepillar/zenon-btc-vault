//! Counts what the interpreter does in recorded calls, with a copy of it that `count_steps.py` has changed.
//!
//!     steps <directory with the calls> <file with the test's output> <name of a call>...
//!
//! Zeno puts counters into a module: one function charges the gas of each block of code, and two keep the stack's depth
//! at each call of a function. They are the only functions that always run so many steps.

use contract_call::recorded::{all, named, others};
use contract_call::Prepared;
use wasmi::steps::{counted, Function};

/// The steps in the counters: for a block of code, and at a function's start and end. The caller takes two more for
/// each.
const CHARGE: u64 = 6;
const DEPTH: [u64; 2] = [11, 7];
const CALLER: u64 = 2;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [directory, log, names @ ..] = &arguments[..] else {
        panic!("expected the directory with the calls, the test's output and names of calls");
    };
    let log = std::fs::read_to_string(log).expect("the test's output");
    let (calls, others) = (all(directory.as_ref()), others());
    for name in names {
        let gas = named(&log, name);
        let call = calls.iter().find(|call| call.gas == gas);
        let call = call.expect("the recorded call");
        let (before, after, proofs) = call.state(&others);
        let prepared = Prepared::new(&call.module, false);
        counted();
        call.replay(&prepared, before, after, &proofs);
        let functions = counted();
        let steps: u64 = functions.iter().map(|function| function.steps).sum();
        // The charge runs most often. The other two lie behind it and run once for each function.
        let charge = functions.iter().max_by_key(|function| function.calls);
        let charge = charge.expect("a function");
        let mut behind: Vec<&Function> = functions
            .iter()
            .filter(|function| function.at > charge.at)
            .collect();
        behind.sort_by_key(|function| function.at);
        let [start, end, ..] = behind[..] else {
            panic!("no counters of the depth");
        };
        assert_eq!(charge.steps, CHARGE * charge.calls);
        for (function, each) in [start, end].into_iter().zip(DEPTH) {
            let at = (function.calls, function.steps);
            assert_eq!(at, (start.calls, each * start.calls));
        }
        let counters = [charge, start, end].map(|counter| counter.steps + CALLER * counter.calls);
        println!(
            "STEPS {name}: {steps} for {} gas, {} of them for the counters at {} blocks of code and {} functions",
            call.engine_gas,
            counters.iter().sum::<u64>(),
            charge.calls,
            start.calls,
        );
    }
}
