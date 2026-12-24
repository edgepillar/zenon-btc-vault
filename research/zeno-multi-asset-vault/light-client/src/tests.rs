//! Branches of different difficulty. Nobody can mine them for a test, so the
//! blocks here skip the verifier, and only their work is real.

use alloc::collections::BTreeMap;

use super::*;

/// The bits of a block with so many times the work of regtest's.
fn bits(weight: u32) -> u32 {
    0x2000_0000 | 0x7f_ffff / weight
}

/// A client whose blocks have the weights that a test gives them.
struct World {
    client: LightClient<BTreeMap<Vec<u8>, Vec<u8>>>,
    names: u8,
}

impl World {
    fn new(weight: u32) -> Self {
        let rules = Rules {
            network: Network::Regtest,
            depth: 20,
            delay: 100,
            patience: 99,
            steps: 100,
        };
        let mut root = ChainPoint::genesis(Network::Regtest);
        root.bits = bits(weight);
        Self {
            client: LightClient::new(rules, root, [root.time; ANCESTOR_TIMES], 0, BTreeMap::new()),
            names: 0,
        }
    }

    /// Adds a branch of blocks with these weights, one input for each.
    fn branch(&mut self, parent: Hash, weights: &[u32], momentum: u64) -> Hash {
        let now = Momentum {
            height: momentum,
            time: 0,
        };
        self.client.tick(now);
        weights.iter().fold(parent, |parent, weight| {
            let mut heights = 0..=self.client.tip().height;
            let place = heights.find_map(|height| self.client.place(height, &parent));
            let (mut place, line) = place.expect("a known parent");
            let point = &mut place.point;
            self.names += 1;
            point.hash = [self.names; 32];
            point.height += 1;
            point.bits = bits(*weight);
            let work = U256::block_work(U256::from_compact(point.bits).unwrap());
            point.chain_work = point.chain_work.checked_add(work).unwrap();
            self.client.accept(line, &[place]).unwrap();
            place.point.hash
        })
    }
}

#[test]
fn a_shorter_branch_with_more_work_leads() {
    let mut world = World::new(1);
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
fn nothing_stays_of_a_longer_branch_that_the_root_passes() {
    let mut world = World::new(1);
    let root = world.client.root().hash;
    world.branch(root, &[1; 30], 0);
    let mut tip = world.branch(root, &[2; 22], 1);
    let settle = |world: &mut World, tip: Hash, height: u64, root: u32| {
        for height in [height, height + 1] {
            world.client.tick(Momentum { height, time: 0 });
        }
        assert_eq!(world.client.tip().hash, tip);
        assert_eq!(world.client.root().height, root);
        world.client.store.len()
    };
    // The first three of 22 blocks are twenty deep. The head stays, four final
    // heights and those up to the longer branch's end.
    assert_eq!(settle(&mut world, tip, 100, 3), 1 + 4 + 27);
    // But nobody can go on with that branch.
    for height in 4..=30 {
        for block in world.client.store.level(height) {
            let known = world.client.place(height, &block.place.point.hash);
            assert_eq!(known.is_some(), block.place.point.bits == bits(2));
        }
    }
    tip = world.branch(tip, &[2; 40], 102);
    // The first 43 of 62 blocks, and nineteen above them.
    assert_eq!(settle(&mut world, tip, 300, 43), 1 + 44 + 19);
}

#[test]
fn heavy_blocks_count_once_each() {
    let mut world = World::new(1);
    let root = world.client.root().hash;
    let second = world.branch(root, &[5, 5], 0);
    assert_eq!(world.client.deep_for(1, 3), None);
    world.branch(second, &[5], 10);
    assert_eq!(world.client.deep_for(1, 3), Some(Depth::For(0)));
}

#[test]
fn light_blocks_count_from_the_one_that_brings_the_work() {
    let mut world = World::new(2);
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
