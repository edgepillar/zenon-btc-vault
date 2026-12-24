//! The client on mainnet's own forks. From December 2025 to November 2026 two
//! miners found a block at the same height 25 times, and once the branch that
//! lost had two blocks. `mainnet-forks.txt` has the headers.

mod common;

use btc_light_client::{Depth, LightClient, Momentum, Rules};
use common::{header_hash, Kept};
use vault_spv::{compact_header, ChainPoint, Network, ANCESTOR_TIMES, U256};

const RULES: Rules = Rules {
    network: Network::Bitcoin,
    depth: 100,
    delay: 1_000,
    patience: 100,
    steps: 8,
    kept: 1,
};

type Header = [u8; 80];

struct Fork {
    root: ChainPoint,
    below: [u32; ANCESTOR_TIMES],
    /// The branch that lost.
    stale: Vec<Header>,
    /// The other one, up to the block that decided it.
    main: Vec<Header>,
}

fn header(hex: &str) -> Header {
    assert_eq!(hex.len(), 160);
    core::array::from_fn(|index| u8::from_str_radix(&hex[2 * index..][..2], 16).unwrap())
}

fn field(header: &Header, offset: usize) -> u32 {
    u32::from_le_bytes(header[offset..][..4].try_into().unwrap())
}

fn forks() -> Vec<Fork> {
    let mut forks = Vec::<Fork>::new();
    let mut place = [0; 2 + ANCESTOR_TIMES];
    let lines = include_str!("mainnet-forks.txt").lines();
    for line in lines.filter(|line| !line.starts_with('#')) {
        let (kind, rest) = line.split_once(' ').unwrap();
        match kind {
            "fork" => {
                let numbers: Vec<u32> = rest.split(' ').map(|word| word.parse().unwrap()).collect();
                place = numbers.try_into().unwrap();
            }
            "root" => {
                let root = header(rest);
                let [height, period_start_time, below @ ..] = place;
                forks.push(Fork {
                    root: ChainPoint {
                        hash: header_hash(&root),
                        height,
                        bits: field(&root, 72),
                        time: field(&root, 68),
                        period_start_time,
                        // Only the work above the root decides between branches.
                        chain_work: U256::ZERO,
                    },
                    below,
                    stale: Vec::new(),
                    main: Vec::new(),
                });
            }
            "stale" => forks.last_mut().unwrap().stale.push(header(rest)),
            "main" => forks.last_mut().unwrap().main.push(header(rest)),
            other => panic!("no such line: {other}"),
        }
    }
    forks
}

/// A client at the block before the fork, which gets one header per Momentum.
struct Relayed {
    client: LightClient<Kept>,
    now: Momentum,
}

impl Relayed {
    fn new(fork: &Fork) -> Self {
        let now = Momentum {
            height: 1_000,
            time: u64::from(field(fork.main.last().unwrap(), 68)),
        };
        let client = LightClient::new(RULES, fork.root, fork.below, now.height, Kept::default());
        Self { client, now }
    }

    fn relay(&mut self, height: u32, header: &Header) {
        self.now.height += 1;
        let parent = header[4..36].try_into().unwrap();
        let record = compact_header(header);
        self.client
            .relay(height - 1, &parent, &record, self.now)
            .unwrap();
    }

    /// Whether the best chain ends with `branch`, all of it above the root.
    fn follows(&self, fork: &Fork, branch: &[Header]) -> bool {
        let heights = fork.root.height + 1..;
        self.client.tip().hash == header_hash(branch.last().unwrap())
            && heights
                .zip(branch)
                .all(|(height, header)| self.client.hash_at(height) == Some(header_hash(header)))
    }
}

#[test]
fn the_client_takes_the_side_that_mainnet_took() {
    let forks = forks();
    for fork in &forks {
        let (first, length) = (fork.root.height + 1, fork.stale.len());
        println!("fork at {first}");
        assert_eq!(fork.main.len(), length + 1);
        // The losing branch arrives first and leads until the other has more
        // work. Then the count of its depth starts anew.
        let mut relayed = Relayed::new(fork);
        for (height, header) in (first..).zip(&fork.stale) {
            relayed.relay(height, header);
        }
        for (height, header) in (first..).zip(&fork.main[..length]) {
            relayed.relay(height, header);
            assert!(relayed.follows(fork, &fork.stale));
        }
        let waited = Some(Depth::For(2 * length as u64 - 1));
        assert_eq!(relayed.client.deep_for(first, 1), waited);
        relayed.relay(first + length as u32, &fork.main[length]);
        assert!(relayed.follows(fork, &fork.main));
        assert_eq!(relayed.client.deep_for(first, 1), Some(Depth::For(0)));
        // The other way round nothing changes.
        let mut relayed = Relayed::new(fork);
        for branch in [&fork.main, &fork.stale] {
            for (height, header) in (first..).zip(branch) {
                relayed.relay(height, header);
            }
        }
        assert!(relayed.follows(fork, &fork.main));
        let waited = Some(Depth::For(2 * length as u64));
        assert_eq!(relayed.client.deep_for(first, 1), waited);
    }
    assert_eq!(forks.len(), 25);
    assert_eq!(forks.iter().filter(|fork| fork.stale.len() == 2).count(), 1);
}
