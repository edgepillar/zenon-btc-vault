//! Runs the light client over mainnet's blocks, inside SP1 and beside it, and prints what a prover would have to prove.
//!
//!     client-host <guest> <headers> <first height> <start height>
//!
//! One input brings more headers than the client needs for a block to be deep enough, and then each block comes in an
//! input of its own, ten minutes after the one before. The root moves by one block with each of the second day's.

use btc_light_client::{LightClient, Momentum, Rules};
use sp1_sdk::{Elf, Prover, ProverClient, SP1Stdin};
use vault_spv::{compact_header, CheckpointPin, Network, ANCESTOR_TIMES, U256};

/// Four days deep for an hour. An input every ten minutes keeps the clock running.
const RULES: Rules = Rules {
    network: Network::Bitcoin,
    depth: 576,
    delay: 360,
    patience: 60,
};
/// The difficulty falls by 27.9 percent among these, and the client waits for the work of 576 blocks from before.
const FIRST: usize = 800;
const DAY: usize = 144;

fn time(header: &[u8; 80]) -> u32 {
    u32::from_le_bytes(header[68..72].try_into().expect("4 bytes"))
}

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [guest, headers, first, start] = &arguments[..] else {
        panic!("expected the guest, the headers' file and two heights");
    };
    let guest = Elf::from(std::fs::read(guest).expect("the guest"));
    let bytes = std::fs::read(headers).expect("the headers' file");
    let headers = bytes.as_chunks::<80>().0;
    let (first, start): (usize, usize) = (
        first.parse().expect("a height"),
        start.parse().expect("a height"),
    );
    let (below, above) = headers.split_at(start - first + 1);
    let pin = CheckpointPin::derive(Network::Bitcoin, first as u32, below, U256::ONE);
    let root = pin.expect("headers that make a pin").point;
    let oldest = below.len() - 1 - ANCESTOR_TIMES;
    let below: [u32; ANCESTOR_TIMES] = core::array::from_fn(|index| time(&below[oldest + index]));
    let client = ProverClient::builder().light().build().await;
    let mut costs = Vec::new();
    for later in [0, DAY, 2 * DAY] {
        let mut input = SP1Stdin::new();
        input.write(&RULES.depth);
        input.write(&RULES.delay);
        input.write(&RULES.patience);
        input.write_vec(root.to_bytes().to_vec());
        input.write(&below);
        input.write(&0u64);
        input.write(&(1 + later as u32));
        let mut beside = LightClient::new(RULES, root, below, 0);
        let mut taken = 0;
        for index in 0..=later {
            let stretch = &above[taken..FIRST + index];
            taken = FIRST + index;
            let parent: [u8; 32] = stretch[0][4..36].try_into().expect("32 bytes");
            let records: Vec<u8> = stretch.iter().flat_map(compact_header).collect();
            let now = Momentum {
                height: 60 * index as u64,
                time: u64::from(time(&stretch[stretch.len() - 1])),
            };
            beside
                .relay(&parent, &records, now)
                .expect("headers that the client takes");
            input.write(&now.height);
            input.write(&now.time);
            input.write(&parent);
            input.write_vec(records);
        }
        let (output, report) = client.execute(guest.clone(), input).await.expect("a run");
        assert_eq!(report.exit_code, 0, "the guest refused the inputs");
        let shown = [beside.root().to_bytes(), beside.tip().to_bytes()].concat();
        assert_eq!(output.as_slice(), shown);
        assert_eq!(beside.tip().hash, above[taken][4..36]);
        // A block waits an hour after the one that made it deep enough, which is five more blocks.
        let deep = (FIRST + later + 1).saturating_sub(576 + 6);
        let passed = if later > 0 { deep } else { 0 };
        assert_eq!(beside.root().height, root.height + passed as u32);
        costs.push((
            report.total_instruction_count() + report.total_syscall_count(),
            report.gas().expect("the proving cost"),
        ));
    }
    let [(first, units), (low, less), (high, more)] = costs[..] else {
        unreachable!()
    };
    println!(
        "PROVING the client's first {FIRST} headers in one input: {first} cycles, {units} units"
    );
    println!(
        "PROVING the client's second day, a block an input: {} cycles, {} units a block",
        (high - low) / DAY as u64,
        (more - less) / DAY as u64,
    );
}
