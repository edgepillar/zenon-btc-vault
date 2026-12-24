//! Runs the header guest over mainnet's blocks and prints what a prover would have to prove.
//!
//!     header-host <guest> <headers> <first height> <start height> <count>...
//!
//! The headers, 80 bytes each, begin with a difficulty period. The first count is the base of the others' figures per
//! header, so that what a run costs once stays out of them.

use sp1_sdk::{Elf, Prover, ProverClient, SP1Stdin};
use vault_spv::{compact_header, ChainPoint, CheckpointPin, Network, U256};

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [guest, headers, first, start, counts @ ..] = &arguments[..] else {
        panic!("expected the guest, the headers' file, two heights and how many headers to check");
    };
    let number = |text: &String| text.parse::<usize>().expect("a number");
    let guest = Elf::Dynamic(std::fs::read(guest).expect("the guest").into());
    let bytes = std::fs::read(headers).expect("the headers' file");
    let headers = bytes.as_chunks::<80>().0;
    let (first, start) = (number(first), number(start));
    let above = start - first + 1;
    let pin = CheckpointPin::derive(
        Network::Bitcoin,
        first as u32,
        &headers[..above],
        U256::ONE,
    )
    .expect("headers that make a pin");
    let client = ProverClient::builder().light().build().await;
    let mut base = None;
    for count in counts.iter().map(number) {
        let records: Vec<u8> = headers[above..above + count]
            .iter()
            .flat_map(compact_header)
            .collect();
        let mut input = SP1Stdin::new();
        input.write_vec(pin.point.to_bytes().to_vec());
        input.write(&u64::MAX);
        input.write(&pin.floor);
        input.write_vec(records);
        let (output, report) = client.execute(guest.clone(), input).await.expect("a run");
        assert_eq!(report.exit_code, 0, "the guest refused the headers");
        // The guest shows the point that it started from and the one that the headers lead to, which the next header
        // names as its parent.
        let (from, to) = output.as_slice().split_at(80);
        assert_eq!(from, pin.point.to_bytes());
        let tip = ChainPoint::from_bytes(to.try_into().expect("a chain point"));
        assert_eq!(tip.height as usize, start + count);
        assert_eq!(tip.hash, headers[above + count][4..36]);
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
}
