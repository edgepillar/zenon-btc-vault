//! Branches of different difficulty. Nobody can mine them for a test, so the
//! blocks here skip the verifier, and only their work is real.

use alloc::collections::{BTreeMap, BTreeSet};

use super::*;

/// A store that counts the values that an input touches.
#[derive(Clone, Default)]
struct Counted {
    values: BTreeMap<Vec<u8>, Vec<u8>>,
    touched: RefCell<BTreeSet<Vec<u8>>>,
}

impl Store for Counted {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.touched.borrow_mut().insert(key.to_vec());
        self.values.get(key).cloned()
    }

    fn set(&mut self, key: &[u8], value: Option<Vec<u8>>) {
        self.touched.get_mut().insert(key.to_vec());
        self.values.set(key, value);
    }
}

/// The bits of a block with so many times the work of regtest's.
fn bits(weight: u32) -> u32 {
    0x2000_0000 | 0x7f_ffff / weight
}

/// A client whose blocks have the weights that a test gives them.
struct World {
    client: LightClient<Counted>,
    names: u32,
}

impl World {
    fn new(weight: u32) -> Self {
        Self::with(weight, 20, 100)
    }

    fn with(weight: u32, depth: u32, steps: u32) -> Self {
        let rules = Rules {
            network: Network::Regtest,
            depth,
            delay: 100,
            patience: 99,
            steps,
            kept: 1,
        };
        let mut root = ChainPoint::genesis(Network::Regtest);
        root.bits = bits(weight);
        Self {
            client: LightClient::new(
                rules,
                root,
                [root.time; ANCESTOR_TIMES],
                0,
                Counted::default(),
            ),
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
            point.hash[..4].copy_from_slice(&self.names.to_be_bytes());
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
        world.client.store.values.len()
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

/// The work of a block with this weight, which is small on regtest.
fn work(weight: u32) -> u64 {
    let work = U256::block_work(U256::from_compact(bits(weight)).unwrap());
    u64::from_be_bytes(*work.to_be_bytes().last_chunk().unwrap())
}

/// However the difficulty changes on the way, the search for the block that brings
/// the work finds the one that a walk from the bottom finds.
#[test]
fn the_search_finds_what_a_walk_finds() {
    let mut random = 1u32;
    for start in 1..=6 {
        let mut world = World::with(start, 10_000, 1);
        let (mut weights, mut parent) = (vec![start], world.client.root().hash);
        for _ in 0..12 {
            // A stretch of one difficulty.
            random = random.wrapping_mul(69_069).wrapping_add(1);
            let (weight, blocks) = (1 + (random >> 16) % 6, 1 + (random >> 24) % 12);
            for _ in 0..blocks {
                // Each block joins at its height's time.
                parent = world.branch(parent, &[weight], weights.len() as u64);
                weights.push(weight);
            }
        }
        for height in 1..weights.len() {
            for depth in 1..=weights.len() - height + 1 {
                let goal = depth as u64 * work(start);
                let mut sum = 0;
                let mut walk = (height..weights.len()).filter(|above| {
                    sum += work(weights[*above]);
                    sum >= goal && above - height + 1 >= depth
                });
                let time = |above| Depth::For((weights.len() - 1 - above) as u64);
                let expected = walk.next().map(time);
                let deep = world.client.deep_for(height as u32, depth as u32);
                assert_eq!(deep, expected, "{start}, {height}, {depth}");
            }
        }
    }
}

/// No chain changes its difficulty with every block, where a block's own work says
/// little about the others. Halves then find the block, in not many looks more.
#[test]
fn the_search_ends_soon_whatever_the_blocks_weigh() {
    let mut random = 1u32;
    let mut most = 0;
    for start in 4..=6 {
        let mut world = World::with(start, 10_000, 1);
        let mut weights = vec![start];
        weights.extend((0..1_500).map(|_| {
            random = random.wrapping_mul(69_069).wrapping_add(1);
            [1, 1, 1, 9][(random >> 16) as usize % 4]
        }));
        let root = world.client.root().hash;
        world.branch(root, &weights[1..], 0);
        // All of them came at once, so the work tells which block it is.
        let sums: Vec<u64> = weights
            .iter()
            .scan(0, |sum, weight| {
                *sum += work(*weight);
                Some(*sum)
            })
            .collect();
        for depth in (100..1_500).step_by(7) {
            let goal = depth as u64 * work(start);
            let found = (depth..=1_500).find(|above| sums[*above] - sums[0] >= goal);
            world.client.store.touched.take();
            let deep = world.client.deep_for(1, depth as u32);
            assert_eq!(deep, found.map(|_| Depth::For(0)), "{start}, {depth}");
            let touched = world.client.store.touched.take();
            if let Some(found) = found {
                let key = [&b"level/"[..], &(found as u32).to_be_bytes()].concat();
                assert!(touched.contains(&key), "{start}, {depth}");
            }
            most = most.max(touched.len());
        }
    }
    assert!(
        (GUESSES as usize + 1..=GUESSES as usize + 11).contains(&most),
        "{most}"
    );
}

#[test]
fn a_fall_of_the_difficulty_costs_an_input_few_values() {
    for depth in [50, 200, 800] {
        // Blocks with three quarters of the root's work.
        let mut world = World::with(4, depth, 4);
        let mut parent = world.client.root().hash;
        let mut momentum = 0;
        let mut most = 0;
        while world.client.root().height < 100 {
            momentum += 10;
            world.client.store.touched.take();
            parent = world.branch(parent, &[3], momentum);
            most = most.max(world.client.store.touched.borrow().len());
        }
        // Two for the new block, and for up to two steps of the root the heights
        // that they pass and three or four where the work is reached.
        assert!(most <= 10, "depth {depth}: {most}");
    }
}

/// A client that nobody relayed to for long gets all the blocks at once, over
/// several changes of the difficulty. The root then has to pass them in inputs that
/// cost no more than usual, or it never would.
#[test]
fn a_root_far_behind_costs_an_input_few_values() {
    let depth = 200;
    let mut world = World::with(6, depth, 4);
    let weights: Vec<u32> = [6, 4, 5, 3, 4, 6]
        .iter()
        .flat_map(|weight| vec![*weight; 700])
        .collect();
    let root = world.client.root().hash;
    world.branch(root, &weights, 0);
    let (mut momentum, mut most, mut last) = (0, 0, 0);
    loop {
        momentum += 100;
        world.client.store.touched.take();
        world.client.tick(Momentum {
            height: momentum,
            time: 0,
        });
        most = most.max(world.client.store.touched.borrow().len());
        let root = world.client.root().height;
        if root == last && momentum > 200 {
            break;
        }
        last = root;
    }
    assert_eq!(last, weights.len() as u32 - depth + 1);
    // The head, four heights that the root passes, and five or six above.
    assert!(most <= 10, "{most}");
}
