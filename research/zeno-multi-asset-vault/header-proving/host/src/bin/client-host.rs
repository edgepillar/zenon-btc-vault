//! Runs the light client over mainnet's blocks, inside SP1 and beside it, and prints what a prover would have to prove.
//!
//!     client-host <guest> <headers> <first height> <start height>
//!
//! The client's values lie in a state tree among 100,000 others. The guest knows only the tree's root, and each input
//! brings a proof of every value that the client touches.

use btc_light_client::{LightClient, Momentum, Rules, Store};
use sha3::{Digest, Sha3_256};
use sp1_sdk::{Elf, Prover, ProverClient, SP1Stdin};
use state_tree::{Hash, Tree};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use vault_spv::{compact_header, CheckpointPin, Network, ANCESTOR_TIMES, U256};

/// Four days deep for an hour. An input every ten minutes keeps the clock running.
const RULES: Rules = Rules {
    network: Network::Bitcoin,
    depth: 576,
    delay: 360,
    patience: 60,
};
const OTHERS: u32 = 100_000;
const DAY: usize = 144;

/// The domain's state, with the keys that the client touches.
#[derive(Clone, Default)]
struct State {
    values: BTreeMap<Vec<u8>, Vec<u8>>,
    read: RefCell<BTreeSet<Vec<u8>>>,
    written: BTreeSet<Vec<u8>>,
}

impl Store for State {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.read.borrow_mut().insert(key.to_vec());
        self.values.get(key).cloned()
    }

    fn set(&mut self, key: &[u8], value: Option<Vec<u8>>) {
        self.written.insert(key.to_vec());
        self.values.set(key, value);
    }
}

fn path(key: &[u8]) -> Hash {
    Sha3_256::digest(key).into()
}

struct Domain<'a> {
    tree: Tree,
    client: LightClient<State>,
    /// The headers that the client does not know yet.
    above: &'a [[u8; 80]],
    momentum: u64,
}

impl Domain<'_> {
    /// Relays the next headers ten minutes after the last ones, writes the input for the guest and says how many
    /// values it touches and writes.
    fn relay(&mut self, count: usize, input: &mut SP1Stdin) -> (usize, usize) {
        let (stretch, rest) = self.above.split_at(count);
        self.above = rest;
        self.momentum += 60;
        let parent: Hash = stretch[0][4..36].try_into().expect("32 bytes");
        let records: Vec<u8> = stretch.iter().flat_map(compact_header).collect();
        let last = &stretch[count - 1];
        let now = Momentum {
            height: self.momentum,
            time: u64::from(u32::from_le_bytes(
                last[68..72].try_into().expect("4 bytes"),
            )),
        };
        let before = State {
            values: self.client.store().values.clone(),
            ..State::default()
        };
        self.client = LightClient::open(RULES, before.clone()).expect("a client");
        let taken = self.client.relay(&parent, &records, now);
        taken.expect("headers that the client takes");
        let State {
            values,
            read,
            written,
        } = self.client.store();
        let touched: BTreeSet<Vec<u8>> = read.borrow().union(written).cloned().collect();
        let mut proofs = Vec::new();
        for key in &touched {
            let proof = self.tree.prove(&path(key)).expect("a proof");
            for part in [Some(key), before.values.get(key), Some(&proof)] {
                let length = part.map_or(u32::MAX, |part| part.len() as u32);
                proofs.extend(length.to_be_bytes());
                proofs.extend(part.into_iter().flatten());
            }
        }
        let paths: Vec<_> = written
            .iter()
            .map(|key| (path(key), values.get(key)))
            .collect();
        let writes = paths
            .iter()
            .map(|(path, value)| (path, value.map(|value| &value[..])));
        self.tree.apply(writes).expect("the whole tree");
        input.write(&now.height);
        input.write(&now.time);
        input.write_vec(parent.to_vec());
        input.write_vec(records);
        input.write_vec(proofs);
        (touched.len(), written.len())
    }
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
    let below: [u32; ANCESTOR_TIMES] = core::array::from_fn(|index| {
        let time = &below[oldest + index][68..72];
        u32::from_le_bytes(time.try_into().expect("4 bytes"))
    });
    let client = LightClient::new(RULES, root, below, 0, State::default());
    let mut tree = Tree::default();
    for other in 0..OTHERS {
        let (path, value) = (path(&other.to_be_bytes()), path(b"value"));
        tree.apply([(&path, Some(&value[..]))])
            .expect("the whole tree");
    }
    for (key, value) in &client.store().values {
        tree.apply([(&path(key), Some(&value[..]))])
            .expect("the whole tree");
    }
    let mut domain = Domain {
        tree,
        client,
        above,
        momentum: 0,
    };
    // Four days of blocks before the first input that counts, and another one until the root moves with every block.
    for count in std::iter::once(4 * DAY + 48).chain([1; DAY]) {
        domain.relay(count, &mut SP1Stdin::new());
    }
    let prover = ProverClient::builder().light().build().await;
    let mut costs = Vec::new();
    for counts in [&[1][..], &[1; 1 + DAY], &[48]] {
        // Each run goes on from the same state.
        let mut domain = Domain {
            tree: domain.tree.clone(),
            client: domain.client.clone(),
            above: domain.above,
            momentum: domain.momentum,
        };
        let from = domain.tree.root();
        let mut input = SP1Stdin::new();
        input.write(&RULES.depth);
        input.write(&RULES.delay);
        input.write(&RULES.patience);
        input.write_vec(from.to_vec());
        input.write(&(counts.len() as u32));
        let mut values = (0, 0);
        for count in counts {
            values = domain.relay(*count, &mut input);
        }
        let run = prover.execute(guest.clone(), input);
        let (output, report) = run.await.expect("a run");
        assert_eq!(report.exit_code, 0, "the guest refused the inputs");
        assert_eq!(output.as_slice(), [from, domain.tree.root()].concat());
        costs.push((
            report.total_instruction_count() + report.total_syscall_count(),
            report.gas().expect("the proving cost"),
            values,
        ));
    }
    let [(low, less, _), (high, more, (touched, written)), (cycles, units, stretch)] = costs[..]
    else {
        unreachable!()
    };
    let day = DAY as u64;
    println!(
        "PROVING the client's day, a block an input: {} cycles, {} units each, with {touched} values, {written} of them written",
        (high - low) / day,
        (more - less) / day,
    );
    println!(
        "PROVING the client's 48 blocks in one input: {cycles} cycles, {units} units, with {} values, {} of them written",
        stretch.0, stretch.1,
    );
}
