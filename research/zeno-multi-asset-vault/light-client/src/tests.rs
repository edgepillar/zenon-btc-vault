//! Branches of different difficulty. Nobody can mine them for a test, so the
//! blocks here skip the verifier, and only their work is real.

use alloc::collections::BTreeMap;

use super::*;

/// The bits of a block that weighs one, and of one that weighs two.
const ONE: u32 = 0x207f_ffff;
const TWO: u32 = 0x203f_ffff;

fn work(blocks: u64) -> U256 {
    let each = U256::block_work(U256::from_compact(ONE).unwrap());
    (0..blocks).fold(U256::ZERO, |sum, _| sum.checked_add(each).unwrap())
}

/// A client whose blocks have the weights that a test gives them.
struct World {
    client: LightClient<BTreeMap<Vec<u8>, Vec<u8>>>,
    names: u8,
}

impl World {
    fn new(bits: u32) -> Self {
        let rules = Rules {
            network: Network::Regtest,
            depth: 20,
            delay: 100,
            patience: 99,
        };
        let mut root = ChainPoint::genesis(Network::Regtest);
        root.bits = bits;
        Self {
            client: LightClient::new(rules, root, [root.time; ANCESTOR_TIMES], 0, BTreeMap::new()),
            names: 0,
        }
    }

    /// Adds a branch of blocks with these weights, one input for each.
    fn branch(&mut self, parent: Hash, weights: &[u64], momentum: u64) -> Hash {
        let now = Momentum {
            height: momentum,
            time: 0,
        };
        self.client.tick(now);
        weights.iter().fold(parent, |parent, weight| {
            let mut point = match self.client.store.block(&parent) {
                Some(block) => block.point,
                None => *self.client.root(),
            };
            self.names += 1;
            point.hash = [self.names; 32];
            point.height += 1;
            point.chain_work = point.chain_work.checked_add(work(*weight)).unwrap();
            let times = [0; ANCESTOR_TIMES];
            let block = Block {
                point,
                parent,
                times,
            };
            self.client.accept(vec![block]).unwrap();
            point.hash
        })
    }
}

#[test]
fn a_shorter_branch_with_more_work_leads() {
    let mut world = World::new(ONE);
    let root = world.client.root().hash;
    let long = world.branch(root, &[1, 1, 1, 1, 1], 0);
    assert_eq!(world.client.tip().hash, long);
    let short = world.branch(root, &[2, 4], 1);
    let client = &world.client;
    assert_eq!((client.tip().hash, client.tip().height), (short, 2));
    // Nothing of the longer branch is left above the new tip.
    assert_eq!(client.hash_at(3), None);
    assert_eq!(client.deep_for(1, 2), Some(Depth::For(0)));
    assert_eq!(client.deep_for(1, 3), None);
}

#[test]
fn heavy_blocks_count_once_each() {
    let mut world = World::new(ONE);
    let root = world.client.root().hash;
    let second = world.branch(root, &[5, 5], 0);
    assert_eq!(world.client.deep_for(1, 3), None);
    world.branch(second, &[5], 10);
    assert_eq!(world.client.deep_for(1, 3), Some(Depth::For(0)));
}

#[test]
fn light_blocks_count_from_the_one_that_brings_the_work() {
    let mut world = World::new(TWO);
    let mut parent = world.client.root().hash;
    for momentum in 0..20 {
        parent = world.branch(parent, &[1], momentum);
    }
    // Two blocks carry the work of one at the root's difficulty.
    for depth in 1..=10 {
        let came = 2 * u64::from(depth) - 1;
        let expected = Some(Depth::For(19 - came));
        assert_eq!(world.client.deep_for(1, depth), expected, "depth {depth}");
    }
    assert_eq!(world.client.deep_for(1, 11), None);
}
