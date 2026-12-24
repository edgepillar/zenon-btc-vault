//! Random worlds: miners extend any block of a regtest chain, some with bad
//! work, times or versions, and relayers bring stretches of any branch in any
//! order. After each input the client must agree with a plain model, which keeps
//! every accepted block and every past best chain and works everything out anew.
//!
//! `FIRST=<n> WORLDS=<n> cargo test --release --test worlds` runs others.

mod common;

use std::collections::HashMap;

use btc_light_client::{Depth, Hash, LightClient, Momentum, Refusal, Rules};
use common::{mine_version, records, Kept, Mined, Random};
use vault_spv::{ChainPoint, Error, Network, ANCESTOR_TIMES, MAX_FUTURE_BLOCK_TIME};

/// How many inputs a world takes.
const INPUTS: usize = 120;

struct Model {
    rules: Rules,
    /// Every accepted block, by hash.
    accepted: HashMap<Hash, Mined>,
    /// The best chain from genesis on, and the last root in it.
    best: Vec<Hash>,
    root: usize,
    clock: u64,
    last: u64,
    /// The best chain and the clock after each input.
    past: Vec<(u64, Vec<Hash>)>,
}

impl Model {
    fn new(rules: Rules, genesis: Mined, height: u64) -> Self {
        Self {
            rules,
            accepted: HashMap::from([(genesis.hash, genesis)]),
            best: vec![genesis.hash],
            root: 0,
            clock: 0,
            last: height,
            past: vec![(0, vec![genesis.hash])],
        }
    }

    fn chain(&self, tip: &Hash) -> Vec<Hash> {
        let mut chain = vec![*tip];
        while let Some(block) = self.accepted.get(chain.last().unwrap()) {
            if block.height == 0 {
                break;
            }
            chain.push(block.parent);
        }
        chain.reverse();
        chain
    }

    fn descends(&self, hash: &Hash) -> bool {
        self.accepted.contains_key(hash)
            && self.chain(hash).get(self.root) == Some(&self.best[self.root])
    }

    /// Every block above the root stays, even if it does not descend from it.
    fn known(&self) -> usize {
        let blocks = self.accepted.values();
        let above = blocks.filter(|block| block.height as usize > self.root);
        above.count()
    }

    fn deep_for(&self, height: usize, depth: usize) -> Option<Depth> {
        let top = height + depth.max(1) - 1;
        if height <= self.root {
            return Some(Depth::Final);
        }
        let hash = self.best.get(top)?;
        let held = |entry: &&(u64, Vec<Hash>)| entry.1.get(top) == Some(hash);
        let (since, _) = self.past.iter().rev().take_while(held).last()?;
        Some(Depth::For(self.clock - since))
    }

    fn tick(&mut self, now: Momentum) {
        self.clock += (now.height - self.last).min(self.rules.patience);
        self.last = now.height;
        self.past.push((self.clock, self.best.clone()));
        let depth = self.rules.depth as usize;
        let deep = |height: &usize| match self.deep_for(*height, depth) {
            Some(Depth::For(time)) => time >= self.rules.delay,
            _ => false,
        };
        if let Some(root) = (self.root + 1..self.best.len()).rev().find(deep) {
            self.root = root.min(self.root + self.rules.steps as usize);
        }
    }

    fn relay(&mut self, blocks: &[Mined], now: Momentum) -> Result<(), Refusal> {
        self.tick(now);
        let parent = blocks[0].parent;
        if !self.descends(&parent) {
            return Err(Refusal::UnknownParent);
        }
        if blocks.iter().any(|block| !block.works) {
            return Err(Refusal::Headers(Error::InsufficientProofOfWork));
        }
        let chain = self.chain(&parent);
        let mut times: Vec<u32> = chain.iter().map(|hash| self.accepted[hash].time).collect();
        for block in blocks {
            let mut last: Vec<u32> = times.iter().rev().take(11).copied().collect();
            // The genesis block's time stands for the ancestors it lacks.
            last.resize(11, times[0]);
            last.sort_unstable();
            if block.time <= last[5] {
                return Err(Refusal::TimeTooOld);
            }
            if u64::from(block.time) > now.time + MAX_FUTURE_BLOCK_TIME {
                return Err(Refusal::TimeTooNew);
            }
            if block.header[..4] != 4i32.to_le_bytes() {
                return Err(Refusal::VersionTooOld);
            }
            times.push(block.time);
        }
        let old = self.accepted.len();
        self.accepted
            .extend(blocks.iter().map(|block| (block.hash, *block)));
        if self.accepted.len() == old {
            return Err(Refusal::NothingNew);
        }
        let tip = blocks.last().unwrap();
        if tip.height as usize >= self.best.len() {
            self.best = self.chain(&tip.hash);
        }
        self.past.push((self.clock, self.best.clone()));
        Ok(())
    }

    fn agree(&self, client: &LightClient<Kept>, random: &mut Random) {
        assert_eq!(client.root().hash, self.best[self.root]);
        assert_eq!(client.tip().hash, *self.best.last().unwrap());
        assert_eq!(client.store().blocks(), self.known());
        for (height, hash) in self.best.iter().enumerate() {
            let kept = height >= self.root || height % self.rules.kept as usize == 0;
            assert_eq!(client.hash_at(height as u32), kept.then_some(*hash));
        }
        assert_eq!(client.hash_at(self.best.len() as u32), None);
        for _ in 0..4 {
            let height = random.below(self.best.len() as u64 + 2) as usize;
            let depth = random.below(9) as usize;
            assert_eq!(
                client.deep_for(height as u32, depth as u32),
                self.deep_for(height, depth),
                "height {height}, depth {depth}"
            );
        }
    }
}

/// What the worlds saw, so that a run shows that it tried everything.
#[derive(Debug, Default)]
struct Seen {
    accepted: usize,
    reorganized: usize,
    settled: usize,
    pruned: usize,
    refused: HashMap<String, usize>,
}

fn relay(client: &mut LightClient<Kept>, blocks: &[Mined], now: Momentum) -> Result<(), Refusal> {
    let first = blocks[0];
    client.relay(first.height - 1, &first.parent, &records(blocks), now)
}

fn world(seed: u64, seen: &mut Seen) {
    let mut random = Random::new(seed);
    let genesis = ChainPoint::genesis(Network::Regtest);
    let delay = 2 + random.below(40);
    let rules = Rules {
        network: Network::Regtest,
        depth: 1 + random.below(6) as u32,
        delay,
        patience: 1 + random.below(delay - 1),
        steps: 1 + random.below(8) as u32,
        kept: 1 + random.below(4) as u32,
    };
    let mut now = Momentum {
        height: 1_000,
        time: u64::from(genesis.time) + 600,
    };
    let below = [genesis.time; ANCESTOR_TIMES];
    let mut client = LightClient::new(rules, genesis, below, now.height, Kept::default());
    let mut mined = vec![Mined {
        hash: genesis.hash,
        parent: [0; 32],
        height: 0,
        time: genesis.time,
        header: [0; 80],
        works: true,
    }];
    let mut places = HashMap::from([(genesis.hash, 0)]);
    let mut model = Model::new(rules, mined[0], now.height);
    for _ in 0..INPUTS {
        let passed = match random.below(12) {
            0 => random.below(500),
            _ => random.below(4),
        };
        now.height += passed;
        // Nothing but the store outlives an input.
        client = LightClient::open(rules, client.store().afresh()).expect("a client");
        now.time += 10 * passed;
        // Someone mines, most often on one of the newest blocks.
        let recent = match random.below(6) {
            0 => mined.len() as u64,
            _ => 6.min(mined.len() as u64),
        };
        let mut parent = mined[mined.len() - 1 - random.below(recent) as usize];
        for _ in 0..random.below(5) {
            let time = match random.below(40) {
                0 => parent.time.saturating_sub(random.below(3_000) as u32),
                1 => (now.time + MAX_FUTURE_BLOCK_TIME) as u32 + random.below(2) as u32,
                _ => parent.time.max(now.time as u32 - 300) + random.below(20) as u32,
            };
            let works = random.below(60) > 0;
            let version = match random.below(80) {
                0 => random.below(4) as i32,
                _ => 4,
            };
            let block = mine_version(version, &parent, time, works, &mut random);
            places.insert(block.hash, mined.len());
            mined.push(block);
            // Few miners build on a block that nobody accepts.
            if works && version == 4 || random.below(8) == 0 {
                parent = block;
            }
        }
        let before = (model.best.clone(), model.root, model.known());
        if random.below(8) == 0 {
            client.tick(now);
            model.tick(now);
        } else {
            // Someone relays a stretch that ends at any block.
            let recent = match random.below(6) {
                0 => mined.len() as u64,
                _ => 8.min(mined.len() as u64),
            };
            let mut stretch = vec![mined[mined.len() - 1 - random.below(recent) as usize]];
            // Most start at a block that the client knows, if one is near.
            let (length, blind) = (1 + random.below(20), random.below(6) == 0);
            while stretch.last().unwrap().height > 1 {
                let parent = stretch.last().unwrap().parent;
                let enough = stretch.len() >= length as usize;
                if enough && (blind || stretch.len() > 60 || model.descends(&parent)) {
                    break;
                }
                stretch.push(mined[places[&parent]]);
            }
            stretch.reverse();
            if stretch[0].height == 0 {
                continue;
            }
            let expected = model.relay(&stretch, now);
            assert_eq!(relay(&mut client, &stretch, now), expected);
            match expected {
                Ok(()) => seen.accepted += 1,
                Err(refusal) => *seen.refused.entry(format!("{refusal:?}")).or_default() += 1,
            }
        }
        model.agree(&client, &mut random);
        // What the root has passed never changes.
        assert_eq!(before.0[..=before.1], model.best[..=before.1]);
        let kept = before
            .0
            .iter()
            .zip(&model.best)
            .all(|(old, new)| old == new);
        seen.reorganized += usize::from(!kept);
        seen.settled += model.root - before.1;
        seen.pruned += usize::from(before.2 > model.known() + model.root - before.1);
    }
}

#[test]
fn the_client_agrees_with_a_plain_model() {
    let number = |name: &str, usual: u64| {
        std::env::var(name).map_or(usual, |text| text.parse().expect("a number"))
    };
    let (first, worlds) = (number("FIRST", 1), number("WORLDS", 200));
    let mut seen = Seen::default();
    for seed in first..first + worlds {
        println!("world {seed}");
        world(seed, &mut seen);
    }
    println!("{seen:?}");
    let least = worlds as usize;
    assert!(seen.accepted > least && seen.reorganized > least / 2);
    assert!(seen.settled > least && seen.pruned > least / 20);
    assert_eq!(seen.refused.len(), 6, "every refusal");
}
