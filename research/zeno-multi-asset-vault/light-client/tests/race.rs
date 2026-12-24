//! A miner keeps a branch of their own from the network and shows it to the
//! client only. Settlement pauses at random, the miner's inputs come first, and
//! one honest relayer shows the public chain, but only after the client has
//! lagged behind it for a while without a pause.
//!
//! The client may then take the miner's branch for settled only if the public
//! chain has not led for as long as the relayer needs, for the whole delay less
//! that time and less `patience` for every pause. It must also be deep enough.
//!
//! `FIRST=<n> RACES=<n> cargo test --release --test race` runs other races.

mod common;

use btc_light_client::{Depth, LightClient, Momentum, Rules};
use common::{mine, records, Kept, Mined, Random};
use vault_spv::{ChainPoint, Network, ANCESTOR_TIMES};

/// How many Momentums a race takes at most.
const LENGTH: u64 = 1_000;
/// The public chain finds a block in one of so many Momentums.
const PACE: u64 = 8;

/// A chain from genesis on. Every block has the same work.
type Chain = Vec<Mined>;

fn extend(chain: &mut Chain, random: &mut Random) {
    let parent = chain.last().unwrap();
    let block = mine(parent, parent.time + 1, true, random);
    chain.push(block);
}

/// Relays what the client lacks of a chain, unless the root has left it.
fn show(client: &mut LightClient<Kept>, chain: &Chain, now: Momentum) {
    let holds = |block: &&Mined| client.hash_at(block.height) == Some(block.hash);
    let fork = *chain.iter().rev().find(holds).unwrap();
    let blocks = &chain[fork.height as usize + 1..];
    if fork.height >= client.root().height && !blocks.is_empty() {
        let shown = client.relay(fork.height, &fork.hash, &records(blocks), now);
        // The relay's own steps may have moved the root past the fork.
        assert!(shown.is_ok() || fork.height < client.root().height);
    }
}

/// The lowest block that the public chain does not hold, from the root on, if
/// the client takes it for settled. No block above it has been deep for longer.
fn deceived(client: &LightClient<Kept>, public: &Chain, rules: &Rules) -> Option<u32> {
    let stray = |height: &u32| {
        let block = public.get(*height as usize);
        client.hash_at(*height) != block.map(|block| block.hash)
    };
    let lowest = (client.root().height..=client.tip().height).find(stray)?;
    let settled = match client.deep_for(lowest, rules.depth)? {
        Depth::For(time) => time >= rules.delay,
        Depth::Final => true,
    };
    settled.then_some(lowest)
}

/// What the races saw, so that a run shows that they were close.
#[derive(Debug)]
struct Seen {
    /// How often the relayer took the lead from the miner's branch.
    answered: usize,
    deceived: usize,
    /// The least that a miner had beyond the delay who deceived the client.
    spare: u64,
    settled: u64,
}

fn race(seed: u64, seen: &mut Seen) {
    let mut random = Random::new(seed);
    let delay = 30 + random.below(60);
    let rules = Rules {
        network: Network::Regtest,
        depth: 1 + random.below(6) as u32,
        delay,
        patience: 1 + random.below(delay / 4),
        steps: 1 + random.below(8) as u32,
        kept: 1,
    };
    let reaction = 1 + random.below(delay / 3);
    // Some races pause often and some hardly ever.
    let calm = 20 + random.below(500);
    // The miner shows the branch as soon as it leads, or only once it is deep.
    let least = [1, rules.depth][random.below(2) as usize];
    let genesis = ChainPoint::genesis(Network::Regtest);
    let mut public = vec![Mined {
        hash: genesis.hash,
        parent: [0; 32],
        height: 0,
        time: genesis.time,
        header: [0; 80],
        works: true,
    }];
    let mut private = public.clone();
    let mut now = Momentum {
        height: 1_000,
        time: u64::from(genesis.time) + 1_000_000,
    };
    let below = [genesis.time; ANCESTOR_TIMES];
    let mut client = LightClient::new(rules, genesis, below, now.height, Kept::default());
    let mut fork = 0;
    let mut strength = 1;
    let mut pause = 0;
    // For how long the client and the miner's branch have lagged behind the
    // public chain since the last pause.
    let (mut waited, mut behind) = (0, 0);
    // The Momentums that took inputs, and the pauses, since the public chain
    // last led for as long as the relayer needs. The relayer has shown it then,
    // but the miner may have passed the block it showed a little earlier.
    let (mut open, mut pauses) = (0, 0);
    for _ in 0..LENGTH {
        now.height += 1;
        if random.below(200) == 0 {
            // Mostly less hashrate than the network, and at times half as much
            // again.
            strength = match random.below(12) {
                0 => 12,
                _ => 1 + random.below(7),
            };
        }
        if random.below(PACE) == 0 {
            extend(&mut public, &mut random);
        }
        if random.below(PACE * 8) < strength {
            extend(&mut private, &mut random);
        }
        // The miner gives a branch up once it lies too far behind.
        if private.len() + 3 < public.len() || fork < client.root().height {
            fork = public.last().unwrap().height;
            private = public.clone();
        }
        if pause == 0 && random.below(calm) == 0 {
            pause = 1 + random.below(3 * rules.patience);
            pauses += 1;
            (waited, behind) = (0, 0);
        }
        if pause > 0 {
            pause -= 1;
            continue;
        }
        open += 1;
        client.tick(now);
        let above = private.last().unwrap().height - fork;
        if above >= least && private.last().unwrap().height > client.tip().height {
            show(&mut client, &private, now);
        }
        if let Some(lowest) = deceived(&client, &public, &rules) {
            let time = open + reaction + pauses * rules.patience;
            assert!(time >= delay, "race {seed}: {time} of {delay}");
            assert!(client.tip().height - lowest + 1 >= rules.depth);
            seen.deceived += 1;
            seen.spare = seen.spare.min(time - delay);
            break;
        }
        waited = match public.last().unwrap().height > client.tip().height {
            true => waited + 1,
            false => 0,
        };
        if waited == reaction {
            let stray = client.hash_at(fork + 1) != public.get(fork as usize + 1).map(|b| b.hash);
            seen.answered += usize::from(stray && above > 0);
            show(&mut client, &public, now);
            assert_eq!(client.tip().hash, public.last().unwrap().hash);
            waited = 0;
        }
        behind = match public.len() > private.len() {
            true => behind + 1,
            false => 0,
        };
        if behind >= reaction {
            (open, pauses) = (0, 0);
        }
    }
    seen.settled += u64::from(client.root().height);
}

#[test]
fn a_private_branch_settles_only_if_it_keeps_up_for_the_whole_delay() {
    let number = |name: &str, usual: u64| {
        std::env::var(name).map_or(usual, |text| text.parse().expect("a number"))
    };
    let (first, races) = (number("FIRST", 1), number("RACES", 200));
    let mut seen = Seen {
        answered: 0,
        deceived: 0,
        spare: u64::MAX,
        settled: 0,
    };
    for seed in first..first + races {
        race(seed, &mut seen);
    }
    println!("{seen:?}");
    // Some miners were strong enough, most were answered, and it was close.
    let least = races as usize;
    assert!(seen.answered > least && seen.deceived > least / 10);
    assert!(seen.spare < 10 && seen.settled > races);
}
