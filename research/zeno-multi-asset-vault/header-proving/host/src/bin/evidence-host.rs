//! Runs the evidence guest over the calls of the vault's gas probe and prints what a prover would have to prove.
//!
//!     evidence-host <guest> <fixture>
//!
//! The fixture's blocks hold 4,001 transactions, so each branch has twelve levels, as in a full mainnet block. Two of
//! its calls prove a transaction over the same headers that another call presents alone.

use sp1_sdk::{Elf, Prover, ProverClient, SP1Stdin};

const CONFIRMATIONS: u32 = 7;

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
        .collect()
}

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [guest, fixture] = &arguments[..] else {
        panic!("expected the guest and the probe's fixture");
    };
    let guest = Elf::from(std::fs::read(guest).expect("the guest"));
    let fixture = std::fs::read_to_string(fixture).expect("the fixture");
    let field = |name: &str| {
        let mut lines = fixture.lines().filter_map(|line| line.split_once(' '));
        bytes(lines.find(|(key, _)| *key == name).expect("a field").1)
    };
    let client = ProverClient::builder().light().build().await;
    let calls = [
        ("a txid proof", "hold", "reanchor", false, "reanchor_block"),
        (
            "a witness proof",
            "replace_hold",
            "replace",
            true,
            "replacement_block",
        ),
    ];
    for (what, alone, with, witness, block) in calls {
        let mut costs = [(0, 0); 2];
        for (cost, name) in costs.iter_mut().zip([alone, with]) {
            let mut input = SP1Stdin::new();
            input.write_vec(field("checkpoint"));
            input.write(&CONFIRMATIONS);
            input.write(&witness);
            input.write_vec(field(name));
            let run = client.execute(guest.clone(), input);
            let (output, report) = run.await.expect("a run");
            assert_eq!(report.exit_code, 0, "the guest refused {name}");
            let shown = output.as_slice();
            assert_eq!(shown.len(), if name == with { 96 } else { 32 });
            if name == with {
                assert_eq!(shown[64..], field(block));
            }
            *cost = (
                report.total_instruction_count() + report.total_syscall_count(),
                report.gas().expect("the proving cost"),
            );
        }
        let [(low, less), (cycles, units)] = costs;
        println!(
            "PROVING {what} in a block of 4,001 transactions: {} cycles, {} units; the headers alone {low} cycles, {less} units",
            cycles - low,
            units - less,
        );
    }
}
