//! Runs the header guest over mainnet's blocks and prints what a prover would have to prove.
//!
//!     header-host <guest> <headers> <first height> <start height> <count>...
//!
//! The headers, 80 bytes each, begin with a difficulty period. The first count is the base of the others' figures per
//! header, so that what a run costs once stays out of them. With PROVE=<count> it then proves that many headers, checks
//! the proof and prints how long that took.

use sp1_sdk::{Elf, ProveRequest, Prover, ProverClient, ProvingKey, SP1Stdin};
use std::time::Instant;
use vault_spv::{compact_header, ChainPoint, CheckpointPin, Network, U256};

/// Mainnet's headers after a pinned block, and what the guest has to make of them.
struct Stretch<'a> {
    pin: CheckpointPin,
    above: &'a [[u8; 80]],
}

impl Stretch<'_> {
    fn input(&self, count: usize) -> SP1Stdin {
        let records: Vec<u8> = self.above[..count]
            .iter()
            .flat_map(compact_header)
            .collect();
        let mut input = SP1Stdin::new();
        input.write_vec(self.pin.point.to_bytes().to_vec());
        input.write(&u64::MAX);
        input.write(&self.pin.floor);
        input.write_vec(records);
        input
    }

    /// The guest shows the point that it started from and the one that the headers lead to, which the next header names
    /// as its parent.
    fn check(&self, count: usize, shown: &[u8]) {
        let (from, to) = shown.split_at(80);
        assert_eq!(from, self.pin.point.to_bytes());
        let tip = ChainPoint::from_bytes(to.try_into().expect("a chain point"));
        assert_eq!(tip.height, self.pin.point.height + count as u32);
        assert_eq!(tip.hash, self.above[count][4..36]);
    }
}

fn number(text: &str) -> usize {
    text.parse().expect("a number")
}

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [guest, headers, first, start, counts @ ..] = &arguments[..] else {
        panic!("expected the guest, the headers' file, two heights and how many headers to check");
    };
    let guest = Elf::from(std::fs::read(guest).expect("the guest"));
    let bytes = std::fs::read(headers).expect("the headers' file");
    let headers = bytes.as_chunks::<80>().0;
    let (first, start) = (number(first), number(start));
    let (below, above) = headers.split_at(start - first + 1);
    let pin = CheckpointPin::derive(Network::Bitcoin, first as u32, below, U256::ONE)
        .expect("headers that make a pin");
    let stretch = Stretch { pin, above };
    let client = ProverClient::builder().light().build().await;
    let mut base = None;
    for count in counts.iter().map(|count| number(count)) {
        let run = client.execute(guest.clone(), stretch.input(count));
        let (output, report) = run.await.expect("a run");
        assert_eq!(report.exit_code, 0, "the guest refused the headers");
        stretch.check(count, output.as_slice());
        let cycles = report.total_instruction_count() + report.total_syscall_count();
        let units = report.gas().expect("the proving cost");
        let (fewer, low, less) = *base.get_or_insert((count, cycles, units));
        let each = |more: u64, less: u64| (more - less) / (count - fewer).max(1) as u64;
        println!(
            "PROVING {count} headers: {cycles} cycles, {} syscalls, {units} units; each header more {} cycles, {} units",
            report.total_syscall_count(),
            each(cycles, low),
            each(units, less),
        );
    }
    let Ok(count) = std::env::var("PROVE") else {
        return;
    };
    let count = number(&count);
    let prover = ProverClient::builder().cpu().build().await;
    let key = prover.setup(guest).await.expect("the guest's key");
    let started = Instant::now();
    let proof = prover.prove(&key, stretch.input(count)).core().await;
    let (proof, took) = (proof.expect("a proof"), started.elapsed());
    prover
        .verify(&proof, key.verifying_key(), None)
        .expect("a proof that holds");
    stretch.check(count, proof.public_values.as_slice());
    println!(
        "PROVED {count} headers in {} seconds on {} CPUs",
        took.as_secs(),
        std::thread::available_parallelism().expect("the CPUs")
    );
}
