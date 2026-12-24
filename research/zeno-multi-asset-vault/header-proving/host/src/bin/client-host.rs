//! Runs the light client over mainnet's blocks, inside SP1 and beside it, and prints what a prover would have to prove.
//!
//!     client-host <guest> <headers> <first height> <start height> <fixture>
//!
//! The client's values lie in a state tree among 100,000 others. The guest knows only the tree's root, and each input
//! brings a proof of every value that the client touches. The fixture of the vault's gas probe has a refund in a regtest
//! block of 4,001 transactions, which one more input asks for.

use btc_light_client::{Depth, LightClient, Momentum, Rules, Store};
use sha3::{Digest, Sha3_256};
use sp1_sdk::{Elf, Prover, ProverClient, SP1Stdin};
use state_tree::{Hash, Tree};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use vault_spv::{
    compact_header, ChainPoint, CheckpointPin, Network, WitnessProof, ANCESTOR_TIMES, U256,
};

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

struct Domain {
    rules: Rules,
    tree: Tree,
    client: LightClient<State>,
    momentum: u64,
}

impl Domain {
    /// Puts a new client's values into a tree among others.
    fn new(rules: Rules, root: ChainPoint, below: [u32; ANCESTOR_TIMES], mut tree: Tree) -> Self {
        let client = LightClient::new(rules, root, below, 0, State::default());
        for (key, value) in &client.store().values {
            tree.apply([(&path(key), Some(&value[..]))])
                .expect("the whole tree");
        }
        Self {
            rules,
            tree,
            client,
            momentum: 0,
        }
    }

    /// Relays headers, asks for a transaction or both, ten minutes after the last input. Writes the input for the guest
    /// and says how many values it touches and writes.
    fn run(&mut self, headers: &[[u8; 80]], asked: &[u8], input: &mut SP1Stdin) -> (usize, usize) {
        self.momentum += 60;
        let time = headers.last().map_or(0, |last| {
            u32::from_le_bytes(last[68..72].try_into().expect("4 bytes"))
        });
        let now = Momentum {
            height: self.momentum,
            time: u64::from(time),
        };
        let before = State {
            values: self.client.store().values.clone(),
            ..State::default()
        };
        self.client = LightClient::open(self.rules, before.clone()).expect("a client");
        let mut relayed = Vec::new();
        if let Some(first) = headers.first() {
            let height = self.client.tip().height;
            let parent: Hash = first[4..36].try_into().expect("32 bytes");
            let records: Vec<u8> = headers.iter().flat_map(compact_header).collect();
            let taken = self.client.relay(height, &parent, &records, now);
            taken.expect("headers that the client takes");
            relayed = [&height.to_be_bytes()[..], &parent, &records].concat();
        } else {
            self.client.tick(now);
        }
        if let Some((header, rest)) = asked.split_first_chunk() {
            let (depth, proof) = rest.split_first_chunk().expect("a depth");
            let proof = WitnessProof::decode(proof).expect("a proof");
            let found = self.client.witness(header, &proof).expect("a transaction");
            let time = self
                .client
                .deep_for(found.height, u32::from_be_bytes(*depth));
            assert!(matches!(time, Some(Depth::For(_))));
        }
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
        input.write_vec(relayed);
        input.write_vec(asked.to_vec());
        input.write_vec(proofs);
        (touched.len(), written.len())
    }

    /// What the guest reads before some inputs.
    fn start(&mut self, inputs: usize) -> SP1Stdin {
        let mut input = SP1Stdin::new();
        input.write(&(self.rules.network == Network::Bitcoin));
        input.write(&self.rules.depth);
        input.write(&self.rules.delay);
        input.write(&self.rules.patience);
        input.write_vec(self.tree.root().to_vec());
        input.write(&(inputs as u32));
        input
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = (0..text.len()).step_by(2);
    digits
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
        .collect()
}

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [guest, headers, first, start, fixture] = &arguments[..] else {
        panic!("expected the guest, the headers' file, two heights and the probe's fixture");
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
    let mut others = Tree::default();
    for other in 0..OTHERS {
        let (path, value) = (path(&other.to_be_bytes()), path(b"value"));
        others
            .apply([(&path, Some(&value[..]))])
            .expect("the whole tree");
    }
    others.root();
    let mut domain = Domain::new(RULES, root, below, others.clone());
    // Four days of blocks before the first input that counts, and another one until the root moves with every block.
    let (first, above) = above.split_at(4 * DAY + 48);
    let (day, above) = above.split_at(DAY);
    domain.run(first, &[], &mut SP1Stdin::new());
    for header in day {
        domain.run(std::slice::from_ref(header), &[], &mut SP1Stdin::new());
    }
    let prover = ProverClient::builder().light().build().await;
    let mut costs = Vec::new();
    for counts in [&[1][..], &[1; 1 + DAY], &[48]] {
        // Each run goes on from the same state.
        let mut domain = Domain {
            tree: domain.tree.clone(),
            client: domain.client.clone(),
            ..domain
        };
        let from = domain.tree.root();
        let mut input = domain.start(counts.len());
        let (mut above, mut values) = (above, (0, 0));
        for count in counts {
            let (stretch, rest) = above.split_at(*count);
            values = domain.run(stretch, &[], &mut input);
            above = rest;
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
        "PROVING the client's day, a block an input: {} cycles, {} units each, {touched} values, {written} written",
        (high - low) / day,
        (more - less) / day,
    );
    println!(
        "PROVING the client's 48 blocks in one input: {cycles} cycles, {units} units, {} values, {} written",
        stretch.0, stretch.1,
    );

    // A refund with its witness at height 11, thirteen blocks below the tip.
    let fixture = std::fs::read_to_string(fixture).expect("the fixture");
    let field = |name: &str| {
        let mut lines = fixture.lines().filter_map(|line| line.split_once(' '));
        unhex(lines.find(|(key, _)| *key == name).expect("a field").1)
    };
    let root = field("checkpoint").try_into().expect("a chain point");
    let root = ChainPoint::from_bytes(&root);
    let rules = Rules {
        network: Network::Regtest,
        ..RULES
    };
    let mut domain = Domain::new(rules, root, [root.time; ANCESTOR_TIMES], others);
    let headers = field("replacement_headers");
    let headers = headers.as_chunks::<80>().0;
    domain.run(headers, &[], &mut SP1Stdin::new());
    let asked = [
        &headers[10][..],
        &7u32.to_be_bytes(),
        &field("replace_witness"),
    ]
    .concat();
    let from = domain.tree.root();
    let mut input = domain.start(1);
    let (touched, written) = domain.run(&[], &asked, &mut input);
    let run = prover.execute(guest, input);
    let (output, report) = run.await.expect("a run");
    assert_eq!(report.exit_code, 0, "the guest refused the refund");
    // The client's clock has run for ten minutes, or 60 Momentums.
    let shown = [
        &from[..],
        &field("replacement_txid"),
        &60u64.to_be_bytes(),
        &domain.tree.root(),
    ];
    assert_eq!(output.as_slice(), shown.concat());
    println!(
        "PROVING a refund that a call asks for: {} cycles, {} units, {touched} values, {written} written",
        report.total_instruction_count() + report.total_syscall_count(),
        report.gas().expect("the proving cost"),
    );
}
