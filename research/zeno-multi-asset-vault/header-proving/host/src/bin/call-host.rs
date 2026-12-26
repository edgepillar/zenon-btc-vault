//! Runs recorded calls of a Zeno contract inside SP1 and beside it, and prints what a prover would have to prove.
//!
//!     call-host <guest> <directory with the calls> <file with the test's output> <name of a call>...
//!
//! `record_calls.py` makes the pinned executor write the calls down, and the contract's cost test names each with its
//! gas. The values that a call needs lie in a state tree among 100,000 others. With PROVE=<name> the program then proves
//! that call, checks the proof and prints how long that took.

use contract_call::recorded::{all, others, Recorded};
use contract_call::{Prepared, Prices};
use sha3::{Digest, Sha3_256};
use sp1_sdk::{Elf, ProveRequest, Prover, ProverClient, ProvingKey, SP1Stdin};
use state_tree::Hash;
use std::time::Instant;

/// The names that the contract's test gives calls with so much gas.
fn named(log: &str, name: &str) -> u64 {
    let mut lines = log
        .lines()
        .filter_map(|line| line.trim().strip_prefix("GAS ")?.rsplit_once(": "));
    let found = lines
        .find(|line| line.0 == name)
        .unwrap_or_else(|| panic!("no call is named {name}"));
    found.1.parse().expect("the call's gas")
}

fn input(call: &Recorded, root: &Hash, proofs: &[u8], lazy: bool, times: u32) -> SP1Stdin {
    let mut input = SP1Stdin::new();
    let Prices {
        page,
        read,
        read_word,
        witness,
    } = call.prices;
    for number in [page, read, read_word, witness, call.budget] {
        input.write(&number);
    }
    input.write(&lazy);
    input.write(&times);
    let quota = call.quota.clone().unwrap_or_default();
    for part in [
        &root[..],
        &call.contract,
        &call.module,
        &call.frame,
        proofs,
        &quota,
    ] {
        input.write_vec(part.to_vec());
    }
    input
}

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [guest, directory, log, names @ ..] = &arguments[..] else {
        panic!("expected the guest, the directory with the calls, the test's output and names of calls");
    };
    let guest = Elf::from(std::fs::read(guest).expect("the guest"));
    let log = std::fs::read_to_string(log).expect("the test's output");
    let calls = all(directory.as_ref());
    let client = ProverClient::builder().light().build().await;
    let others = others();
    let to_prove = std::env::var("PROVE").ok();
    for name in names {
        let gas = named(&log, name);
        let call = calls
            .iter()
            .find(|call| call.gas == gas)
            .expect("the recorded call");
        let (before, after, proofs) = call.state(&others);
        call.replay(&Prepared::new(&call.module, false), before, after, &proofs);
        let shown = [
            &before[..],
            &Sha3_256::digest(&call.frame),
            &after,
            &call.engine_gas.to_be_bytes(),
        ]
        .concat();
        for lazy in [false, true] {
            // A second call in the same proof shows what one costs once the module is ready.
            let mut costs = Vec::new();
            for times in [1, 2] {
                let input = input(call, &before, &proofs, lazy, times);
                let run = client.execute(guest.clone(), input);
                let (output, report) = run.await.expect("a run");
                assert_eq!(report.exit_code, 0, "the guest refused the call");
                assert_eq!(output.as_slice(), shown, "{name}");
                let cycles = report.total_instruction_count() + report.total_syscall_count();
                costs.push((cycles, report.gas().expect("the proving cost")));
            }
            let [(cycles, units), (_, both)] = costs[..] else {
                unreachable!("two runs");
            };
            println!(
                "PROVING {name}{}: {cycles} cycles, {units} units for {gas} gas, {} units for another one of {} gas \
                 without its module, {} values, {} bytes of proofs",
                if lazy { ", translated lazily" } else { "" },
                both - units,
                call.engine_gas,
                call.leaves.len(),
                proofs.len(),
            );
        }
        if to_prove.as_ref() != Some(name) {
            continue;
        }
        let prover = ProverClient::builder().cpu().build().await;
        let key = prover.setup(guest.clone()).await.expect("the guest's key");
        let started = Instant::now();
        let proof = prover
            .prove(&key, input(call, &before, &proofs, true, 1))
            .core()
            .await;
        let (proof, took) = (proof.expect("a proof"), started.elapsed());
        let holds = prover.verify(&proof, key.verifying_key(), None);
        holds.expect("a proof that holds");
        assert_eq!(proof.public_values.as_slice(), shown);
        println!(
            "PROVED {name} in {} seconds on {} CPUs",
            took.as_secs(),
            std::thread::available_parallelism().expect("the CPUs")
        );
    }
}
