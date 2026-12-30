//! What the client's rules are for, one at a time.

mod common;

use btc_light_client::{Depth, LightClient, Momentum, Refusal, Rules};
use common::{header_hash, mine, mine_version, records, Kept, Mined, Random};
use vault_spv::{compact_header, ChainPoint, Error, Network, ANCESTOR_TIMES, U256};

const DEPTH: u32 = 6;
const DELAY: u64 = 60;
const PATIENCE: u64 = 10;
const STEPS: u32 = 8;
const START: Momentum = Momentum {
    height: 5_000,
    time: 1_400_000_000,
};

fn after(momentums: u64) -> Momentum {
    Momentum {
        height: START.height + momentums,
        time: START.time + 10 * momentums,
    }
}

type Client = LightClient<Kept>;

fn client() -> (Client, Mined) {
    client_with(DEPTH)
}

fn rules_with(depth: u32) -> Rules {
    Rules {
        network: Network::Regtest,
        depth,
        delay: DELAY,
        patience: PATIENCE,
        steps: STEPS,
        kept: 1,
    }
}

fn client_with(depth: u32) -> (Client, Mined) {
    let genesis = ChainPoint::genesis(Network::Regtest);
    let block = Mined {
        hash: genesis.hash,
        parent: [0; 32],
        height: 0,
        time: genesis.time,
        header: [0; 80],
        works: true,
    };
    let below = [genesis.time; ANCESTOR_TIMES];
    let client = LightClient::new(
        rules_with(depth),
        genesis,
        below,
        START.height,
        Kept::default(),
    );
    (client, block)
}

fn branch(from: &Mined, blocks: usize, random: &mut Random) -> Vec<Mined> {
    let mut parent = *from;
    let mut next = || {
        parent = mine(&parent, parent.time + 600, true, random);
        parent
    };
    (0..blocks).map(|_| next()).collect()
}

fn relay(client: &mut Client, blocks: &[Mined], now: Momentum) -> Result<(), Refusal> {
    client.relay(
        blocks[0].height - 1,
        &blocks[0].parent,
        &records(blocks),
        now,
    )
}

/// Lets the time pass as on a chain where inputs arrive all the time.
fn pass(client: &mut Client, from: u64, to: u64) {
    for momentum in from..=to {
        client.tick(after(momentum));
    }
}

#[test]
fn a_private_branch_waits_until_the_public_chain_can_answer() {
    let mut random = Random::new(1);
    let (mut client, genesis) = client();
    let public = branch(&genesis, 9, &mut random);
    relay(&mut client, &public[..2], after(0)).unwrap();
    // Nobody relays for a while, and a miner shows blocks that they kept.
    let private = branch(&public[1], 6, &mut random);
    relay(&mut client, &private, after(5)).unwrap();
    assert_eq!(client.deep_for(3, DEPTH), Some(Depth::For(0)));
    // At the last moment somebody relays the public chain, which has more work.
    pass(&mut client, 6, 64);
    assert_eq!(client.deep_for(3, DEPTH), Some(Depth::For(59)));
    relay(&mut client, &public[2..], after(64)).unwrap();
    assert_eq!(client.tip().hash, public[8].hash);
    assert_eq!(client.deep_for(3, DEPTH), Some(Depth::For(0)));
    assert_eq!(client.deep_for(2, DEPTH), Some(Depth::For(0)));
    // The blocks below the fork settled long before, so they stay.
    assert_eq!(client.root().height, 0);
    pass(&mut client, 65, 124);
    assert_eq!(client.root().height, 4);
    assert_eq!(client.deep_for(4, DEPTH), Some(Depth::Final));
    // Five public and four private blocks lie above the root, but nobody can go
    // on with the private branch.
    assert_eq!(client.store().blocks(), 9);
    let more = branch(&private[5], 20, &mut random);
    let refused = relay(&mut client, &more, after(125));
    assert_eq!(refused, Err(Refusal::UnknownParent));
}

#[test]
fn a_pause_gives_a_private_branch_no_time() {
    let mut random = Random::new(2);
    let (mut client, genesis) = client();
    let private = branch(&genesis, 6, &mut random);
    relay(&mut client, &private, after(0)).unwrap();
    // No input arrives for a day, as while Settlement takes none.
    client.tick(after(8_640));
    assert_eq!(client.deep_for(1, DEPTH), Some(Depth::For(PATIENCE)));
    assert_eq!(client.root().height, 0);
    // The others still have the rest of the delay.
    let public = branch(&genesis, 7, &mut random);
    pass(&mut client, 8_641, 8_689);
    relay(&mut client, &public, after(8_689)).unwrap();
    assert_eq!(client.tip().hash, public[6].hash);
}

#[test]
fn the_first_of_two_equal_branches_stays() {
    let mut random = Random::new(3);
    let (mut client, genesis) = client();
    let (first, second) = (
        branch(&genesis, 3, &mut random),
        branch(&genesis, 4, &mut random),
    );
    relay(&mut client, &first, after(0)).unwrap();
    relay(&mut client, &second[..3], after(1)).unwrap();
    assert_eq!(client.tip().hash, first[2].hash);
    // A heavier branch may arrive in pieces, each of them too light alone.
    relay(&mut client, &second[3..], after(2)).unwrap();
    assert_eq!(client.tip().hash, second[3].hash);
    assert_eq!(
        (client.store().blocks(), client.hash_at(1)),
        (7, Some(second[0].hash))
    );
}

#[test]
fn a_header_keeps_bitcoins_bounds_on_time() {
    let mut random = Random::new(4);
    let (mut client, genesis) = client();
    let blocks = branch(&genesis, 12, &mut random);
    relay(&mut client, &blocks, after(0)).unwrap();
    // The eleven blocks up to the parent are 2 to 12, so the seventh's time is
    // their median.
    let median = blocks[6].time;
    let late = START.time as u32 + 7_200;
    let mut attempt = |time: u32| {
        let block = mine(&blocks[11], time, true, &mut random);
        relay(&mut client, &[block], after(0))
    };
    assert_eq!(attempt(median), Err(Refusal::TimeTooOld));
    assert_eq!(attempt(late + 1), Err(Refusal::TimeTooNew));
    assert_eq!(attempt(median + 1), Ok(()));
    assert_eq!(attempt(late), Ok(()));
}

/// Times that jump back and forth. Each block comes in an input of its own, which
/// opens the client anew as the contract does. So the storage has to tell the times
/// of all the eleven blocks that bound the next one.
#[test]
fn a_header_keeps_the_bound_on_time_across_inputs() {
    let mut random = Random::new(6);
    let (mut client, genesis) = client();
    let (mut tip, mut times) = (genesis, [genesis.time; 11]);
    for _ in 0..200 {
        let mut sorted = times;
        sorted.sort();
        let median = sorted[5];
        let early = mine(&tip, median, true, &mut random);
        let refused = relay(&mut client, &[early], after(0));
        assert_eq!(refused, Err(Refusal::TimeTooOld));
        // Half of them have the earliest time that there is.
        let later = random.below(2) * random.below(7_200);
        tip = mine(&tip, median + 1 + later as u32, true, &mut random);
        relay(&mut client, &[tip], after(0)).unwrap();
        times.rotate_left(1);
        times[10] = tip.time;
        let stored = client.store().afresh();
        client = LightClient::open(rules_with(DEPTH), stored).expect("a client");
    }
    assert_eq!(client.tip().hash, tip.hash);
}

#[test]
fn a_refused_stretch_changes_nothing() {
    let mut random = Random::new(5);
    let (mut client, genesis) = client();
    let mut blocks = branch(&genesis, 4, &mut random);
    blocks[3] = mine(&blocks[2], blocks[2].time + 1, false, &mut random);
    let refused = relay(&mut client, &blocks, after(0));
    let expected = Error::InsufficientProofOfWork;
    assert_eq!(refused, Err(Refusal::Headers(expected)));
    assert_eq!((client.store().blocks(), client.tip().height), (0, 0));
    relay(&mut client, &blocks[..3], after(0)).unwrap();
}

#[test]
fn known_blocks_only_keep_the_clock_running() {
    let mut random = Random::new(5);
    let (mut client, genesis) = client();
    let blocks = branch(&genesis, 3, &mut random);
    relay(&mut client, &blocks, after(0)).unwrap();
    assert_eq!(client.deep_for(3, 1), Some(Depth::For(0)));
    relay(&mut client, &blocks[1..], after(4)).unwrap();
    assert_eq!(client.deep_for(3, 1), Some(Depth::For(4)));
    client.relay(0, &genesis.hash, &[], after(7)).unwrap();
    assert_eq!(client.deep_for(3, 1), Some(Depth::For(7)));
    assert_eq!((client.store().blocks(), client.tip().height), (3, 3));
}

/// Mainnet's blocks around the retarget of 3 July 2021, when the difficulty
/// fell by 27.9 percent at height 689,472.
#[test]
fn easier_blocks_count_for_less_until_the_root_passes_the_retarget() {
    let text = include_str!("../../vault-spv/tests/mainnet-retarget.txt");
    let lines = text.lines().filter(|line| !line.starts_with('#'));
    let blocks: Vec<(u32, [u8; 80])> = lines
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let byte = |at: usize| u8::from_str_radix(&fields[2][at..at + 2], 16).unwrap();
            let header = core::array::from_fn(|index| byte(2 * index));
            (fields[0].parse().unwrap(), header)
        })
        .collect();
    let field =
        |header: &[u8; 80], at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
    let (start, last) = (&blocks[0].1, &blocks[1]);
    let root = ChainPoint {
        hash: header_hash(&last.1),
        height: last.0,
        bits: field(&last.1, 72),
        time: field(&last.1, 68),
        period_start_time: field(start, 68),
        chain_work: U256::ZERO,
    };
    let rules = Rules {
        network: Network::Bitcoin,
        depth: 7,
        delay: 2,
        patience: 1,
        steps: STEPS,
        kept: 1,
    };
    let now = |height| Momentum {
        height,
        time: u64::from(root.time) + 100_000,
    };
    let mut client = LightClient::new(
        rules,
        root,
        [root.time - 1; ANCESTOR_TIMES],
        0,
        Kept::default(),
    );
    let (mut parent, first) = (root.hash, root.height + 1);
    // Seven blocks carry the work of about five at the root's difficulty.
    for (height, header) in &blocks[2..12] {
        assert_eq!(client.deep_for(first, 7), None, "below {height}");
        client
            .relay(*height - 1, &parent, &compact_header(header), now(0))
            .unwrap();
        parent = header_hash(header);
    }
    assert_eq!(client.deep_for(first, 7), Some(Depth::For(0)));
    assert_eq!(client.deep_for(first + 1, 7), None);
    // Past the retarget, seven blocks are enough again.
    client.tick(now(1));
    assert_eq!(client.root().height, first - 1);
    client.tick(now(2));
    assert_eq!(client.root().height, first + 3);
    assert_eq!(client.tip().height, first + 9);
}

#[test]
fn a_parent_lies_at_its_height() {
    let mut random = Random::new(8);
    let (mut client, genesis) = client();
    let (best, other) = (
        branch(&genesis, 3, &mut random),
        branch(&genesis, 2, &mut random),
    );
    relay(&mut client, &best, after(0)).unwrap();
    relay(&mut client, &other, after(0)).unwrap();
    let block = branch(&other[0], 1, &mut random);
    let mut attempt = |height| client.relay(height, &other[0].hash, &records(&block), after(0));
    for height in [0, 2, 3, 4, u32::MAX] {
        assert_eq!(attempt(height), Err(Refusal::UnknownParent));
    }
    assert_eq!(attempt(1), Ok(()));
}

#[test]
fn a_header_needs_a_version_of_today() {
    let mut random = Random::new(7);
    let (mut client, genesis) = client();
    // The highest bit of a version is its sign.
    for (version, expected) in [
        (3, Err(Refusal::VersionTooOld)),
        (0, Err(Refusal::VersionTooOld)),
        (i32::MIN + 4, Err(Refusal::VersionTooOld)),
        (4, Ok(())),
        (0x2000_0000, Ok(())),
        (i32::MAX, Ok(())),
    ] {
        let block = mine_version(version, &genesis, genesis.time + 600, true, &mut random);
        assert_eq!(relay(&mut client, &[block], after(0)), expected);
    }
    // One such header is enough to refuse those around it.
    let mut blocks = branch(&genesis, 2, &mut random);
    blocks.push(mine_version(
        2,
        &blocks[1],
        genesis.time + 1_800,
        true,
        &mut random,
    ));
    blocks.extend(branch(&blocks[2], 1, &mut random));
    let refused = relay(&mut client, &blocks, after(0));
    assert_eq!(refused, Err(Refusal::VersionTooOld));
    assert_eq!(client.tip().height, 1);
}

#[test]
fn a_client_with_a_later_root_keeps_the_same_bounds() {
    let mut random = Random::new(6);
    let (mut client, genesis) = client();
    let blocks = branch(&genesis, 20, &mut random);
    relay(&mut client, &blocks, after(0)).unwrap();
    // The root needs two inputs for its fifteen blocks.
    let settled = after(DELAY + 1);
    pass(&mut client, 1, DELAY + 1);
    let root = *client.root();
    assert_eq!(root.height, 15);
    let below = core::array::from_fn(|index| blocks[4 + index].time);
    let rules = rules_with(DEPTH);
    let mut later = LightClient::new(rules, root, below, settled.height, Kept::default());
    // The root is block 15, so the median of its eleven times is block 10's.
    for (time, expected) in [
        (blocks[9].time, Err(Refusal::TimeTooOld)),
        (blocks[9].time + 1, Ok(())),
    ] {
        let block = mine(&blocks[14], time, true, &mut random);
        for client in [&mut client, &mut later] {
            assert_eq!(relay(client, &[block], settled), expected);
        }
    }
}

/// A proof has to show every value that an input touches, which costs more
/// than the header itself.
#[test]
fn an_ordinary_block_touches_five_values_at_any_depth() {
    for depth in [6, 60, 576] {
        let mut random = Random::new(u64::from(depth));
        let (mut client, genesis) = client_with(depth);
        let blocks = branch(&genesis, depth as usize + 30, &mut random);
        let rules = rules_with(depth);
        let (first, later) = blocks.split_at(depth as usize + 10);
        relay(&mut client, first, after(0)).unwrap();
        for (index, block) in later.iter().enumerate() {
            let momentum = PATIENCE * (index as u64 + 1);
            let store = client.store().afresh();
            client = LightClient::open(rules, store).unwrap();
            let root = client.root().height;
            relay(&mut client, &[*block], after(momentum)).unwrap();
            // From the seventh on, each block moves the root by one.
            if index > 6 {
                assert_eq!(client.root().height, root + 1);
                // The head, the new height, the new root's, and those of the
                // two blocks that made one deep enough.
                assert_eq!(client.store().touched(), (5, 3), "depth {depth}");
                // A chain that never changed is one part.
                assert_eq!(client.store().head(), 276);
            }
        }
        // To ask for a block takes the head, its height and the one of the
        // block that made it deep enough.
        let store = client.store().afresh();
        let client = LightClient::open(rules, store).unwrap();
        let height = client.tip().height - 5;
        assert!(client.hash_at(height).is_some());
        assert!(client.deep_for(height, 3).is_some());
        assert_eq!(client.store().touched(), (3, 0), "depth {depth}");
    }
}

/// A domain bounds the work of an input, so none may have to go through a whole
/// branch, neither when it takes the lead nor when the root passes it.
#[test]
fn no_input_works_for_a_whole_branch() {
    let mut random = Random::new(9);
    let (mut client, genesis) = client_with(200);
    let next = |client: &Client| {
        let store = client.store().afresh();
        LightClient::open(rules_with(200), store).unwrap()
    };
    let first = branch(&genesis, 300, &mut random);
    let heavier = branch(&genesis, 301, &mut random);
    for piece in first.chunks(20).chain(heavier.chunks(20)) {
        client = next(&client);
        relay(&mut client, piece, after(0)).unwrap();
        // The new heights, their parent's, the first of the branch, those that
        // the root asks for, and the head.
        assert!(client.store().touched().0 <= piece.len() + 5);
    }
    assert_eq!(client.tip().hash, heavier[300].hash);
    for momentum in 1..DELAY {
        client.tick(after(momentum));
    }
    // The first 102 of 301 blocks are 200 deep, all at the same moment.
    for input in 0..13 {
        client = next(&client);
        client.tick(after(DELAY + input));
        assert_eq!(client.root().height, 102.min(8 * (input as u32 + 1)));
        // The head, and for each step its height and the one that is deep
        // enough above it.
        assert!(client.store().touched().0 <= 1 + 2 * STEPS as usize);
    }
}
