//! What the client's rules are for, one at a time.

mod common;

use btc_light_client::{Depth, LightClient, Momentum, Refusal, Rules};
use common::{header_hash, mine, records, Mined, Random};
use vault_spv::{compact_header, ChainPoint, Error, Network, ANCESTOR_TIMES, U256};

const DEPTH: u32 = 6;
const DELAY: u64 = 60;
const PATIENCE: u64 = 10;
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

fn client() -> (LightClient, Mined) {
    let genesis = ChainPoint::genesis(Network::Regtest);
    let rules = Rules {
        network: Network::Regtest,
        depth: DEPTH,
        delay: DELAY,
        patience: PATIENCE,
    };
    let block = Mined {
        hash: genesis.hash,
        parent: [0; 32],
        height: 0,
        time: genesis.time,
        header: [0; 80],
        works: true,
    };
    let below = [genesis.time; ANCESTOR_TIMES];
    (LightClient::new(rules, genesis, below, START.height), block)
}

fn branch(from: &Mined, blocks: usize, random: &mut Random) -> Vec<Mined> {
    let mut parent = *from;
    let mut next = || {
        parent = mine(&parent, parent.time + 600, true, random);
        parent
    };
    (0..blocks).map(|_| next()).collect()
}

fn relay(client: &mut LightClient, blocks: &[Mined], now: Momentum) -> Result<(), Refusal> {
    client.relay(&blocks[0].parent, &records(blocks), now)
}

/// Lets the time pass as on a chain where inputs arrive all the time.
fn pass(client: &mut LightClient, from: u64, to: u64) {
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
    assert_eq!((client.root().height, client.known()), (4, 5));
    assert_eq!(client.deep_for(4, DEPTH), Some(Depth::Final));
    // The private branch is gone, so nobody can bring it back.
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
        (client.known(), client.hash_at(1)),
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

#[test]
fn a_refused_stretch_changes_nothing() {
    let mut random = Random::new(5);
    let (mut client, genesis) = client();
    let mut blocks = branch(&genesis, 4, &mut random);
    blocks[3] = mine(&blocks[2], blocks[2].time + 1, false, &mut random);
    let refused = relay(&mut client, &blocks, after(0));
    let expected = Error::InsufficientProofOfWork;
    assert_eq!(refused, Err(Refusal::Headers(expected)));
    assert_eq!((client.known(), client.tip().height), (0, 0));
    relay(&mut client, &blocks[..3], after(0)).unwrap();
    let again = relay(&mut client, &blocks[1..3], after(0));
    assert_eq!(again, Err(Refusal::NothingNew));
    let empty = client.relay(&genesis.hash, &[], after(0));
    assert_eq!(empty, Err(Refusal::NothingNew));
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
    };
    let now = |height| Momentum {
        height,
        time: u64::from(root.time) + 100_000,
    };
    let mut client = LightClient::new(rules, root, [root.time - 1; ANCESTOR_TIMES], 0);
    let (mut parent, first) = (root.hash, root.height + 1);
    // Seven blocks carry the work of about five at the root's difficulty.
    for (height, header) in &blocks[2..12] {
        assert_eq!(client.deep_for(first, 7), None, "below {height}");
        client
            .relay(&parent, &compact_header(header), now(0))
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
fn a_client_with_a_later_root_keeps_the_same_bounds() {
    let mut random = Random::new(6);
    let (mut client, genesis) = client();
    let blocks = branch(&genesis, 20, &mut random);
    relay(&mut client, &blocks, after(0)).unwrap();
    pass(&mut client, 1, DELAY);
    let root = *client.root();
    assert_eq!(root.height, 15);
    let below = core::array::from_fn(|index| blocks[4 + index].time);
    let rules = Rules {
        network: Network::Regtest,
        depth: DEPTH,
        delay: DELAY,
        patience: PATIENCE,
    };
    let mut later = LightClient::new(rules, root, below, START.height + DELAY);
    // The root is block 15, so the median of its eleven times is block 10's.
    for (time, expected) in [
        (blocks[9].time, Err(Refusal::TimeTooOld)),
        (blocks[9].time + 1, Ok(())),
    ] {
        let block = mine(&blocks[14], time, true, &mut random);
        for client in [&mut client, &mut later] {
            assert_eq!(relay(client, &[block], after(DELAY)), expected);
        }
    }
}

#[test]
fn a_final_block_proves_older_ones() {
    let mut random = Random::new(7);
    let (mut client, genesis) = client();
    let blocks = branch(&genesis, 12, &mut random);
    relay(&mut client, &blocks, after(0)).unwrap();
    pass(&mut client, 1, DELAY);
    assert_eq!(client.root().height, 7);
    let links =
        |blocks: &[Mined]| -> Vec<u8> { blocks.iter().flat_map(|block| block.header).collect() };
    // From any block that the root has passed, however long ago.
    for top in [5, 7] {
        let headers = links(&blocks[2..top]);
        let chain = client.settled(&headers, top as u32).expect("links");
        assert_eq!(chain.hash_at(3), Some(blocks[2].hash));
        assert_eq!(chain.top(), top as u32);
    }
    // But from none that a branch may still replace.
    assert!(client.settled(&links(&blocks[2..8]), 8).is_none());
    assert!(client.settled(&links(&blocks[2..6]), 7).is_none());
}
