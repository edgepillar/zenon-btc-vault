//! Compares the tree with its definition, and what opens from proofs with the
//! whole tree, over random states and writes. The published vectors are read
//! from a file: `SMT_VECTORS=<file> cargo test -- --include-ignored`.

use std::collections::BTreeMap;

use sha3::{Digest, Sha3_256};
use state_tree::{Hash, Invalid, Tree, Unopened, EMPTY};

type State = BTreeMap<Hash, Vec<u8>>;

fn sha3(parts: &[&[u8]]) -> Hash {
    Sha3_256::digest(parts.concat()).into()
}

/// The root as the format defines it, worked out from the leaves alone.
fn root(leaves: &[(&Hash, &Vec<u8>)]) -> Hash {
    match leaves {
        [] => EMPTY,
        [(path, value)] => {
            let len = (value.len() as u32).to_be_bytes();
            sha3(&[&[0], &path[..], &len, &sha3(&[value])])
        }
        _ => {
            let bit = |path: &Hash, at: usize| path[at / 8] >> (7 - at % 8) & 1;
            let parts = |at: &usize| {
                let first = bit(leaves[0].0, *at);
                leaves.iter().any(|(path, _)| bit(path, *at) != first)
            };
            let level = (0..256).find(parts).unwrap();
            let (left, right): (Vec<_>, Vec<_>) =
                leaves.iter().partition(|(path, _)| bit(path, level) == 0);
            sha3(&[&[1, level as u8], &root(&left), &root(&right)])
        }
    }
}

fn root_of(state: &State) -> Hash {
    root(&state.iter().collect::<Vec<_>>())
}

fn tree_of(state: &State) -> Tree {
    let mut tree = Tree::default();
    let leaves = state.iter().map(|(path, value)| (path, Some(&value[..])));
    tree.apply(leaves).unwrap();
    tree
}

/// SplitMix64.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (mixed ^ (mixed >> 31)) % limit
    }

    /// A path with few bits set, so that many share long beginnings.
    fn path(&mut self) -> Hash {
        let mut path = [0; 32];
        for _ in 0..self.below(5) {
            let at = [0, 1, 2, 7, 8, 9, 100, 254, 255][self.below(9) as usize];
            path[at / 8] |= 0x80 >> (at % 8);
        }
        path
    }

    fn value(&mut self) -> Vec<u8> {
        let length = self.below(4) as usize;
        (0..length).map(|_| self.below(256) as u8).collect()
    }
}

#[test]
fn an_input_applied_from_its_proofs_gives_the_whole_trees_root() {
    let mut random = Random(1);
    let (mut removed, mut unopened) = (0, 0);
    for _ in 0..20_000 {
        let state: State = (0..random.below(12))
            .map(|_| (random.path(), random.value()))
            .collect();
        let mut whole = tree_of(&state);
        assert_eq!(whole.root(), root_of(&state));
        // Any keys, present or not, in any order.
        let keys: Vec<Hash> = (0..1 + random.below(6)).map(|_| random.path()).collect();
        let mut opened = Tree::closed(whole.root());
        for key in &keys {
            let proof = whole.prove(key).unwrap();
            let value = state.get(key).map(|value| &value[..]);
            opened.open(key, value, &proof).unwrap();
            // What is open already proves the same, and opens again.
            assert_eq!(opened.prove(key), Ok(proof.clone()));
            opened.open(key, value, &proof).unwrap();
            // The proof shows nothing else.
            let other = match value {
                Some(_) => None,
                None => Some(&b"x"[..]),
            };
            for tree in [&mut opened, &mut Tree::closed(whole.root())] {
                assert_eq!(tree.open(key, other, &proof), Err(Invalid));
                assert_eq!(tree.open(key, Some(b"another"), &proof), Err(Invalid));
            }
        }
        assert_eq!(opened.root(), whole.root());
        let writes: BTreeMap<Hash, Option<Vec<u8>>> = keys
            .iter()
            .map(|key| (*key, (random.below(3) > 0).then(|| random.value())))
            .collect();
        let mut after = state.clone();
        for (key, value) in &writes {
            match value {
                Some(value) => _ = after.insert(*key, value.clone()),
                None => removed += usize::from(after.remove(key).is_some()),
            }
        }
        let writes = || writes.iter().map(|(key, value)| (key, value.as_deref()));
        opened.apply(writes()).unwrap();
        whole.apply(writes()).unwrap();
        assert_eq!(opened.root(), root_of(&after));
        assert_eq!(whole.root(), root_of(&after));
        // A key that no proof opened stays out of reach.
        if let Some(key) = after.keys().find(|key| opened.prove(key).is_err()) {
            unopened += 1;
            assert_eq!(opened.apply([(key, Some(&b"x"[..]))]), Err(Unopened));
            assert_eq!(opened.apply([(key, None)]), Err(Unopened));
        }
    }
    println!("{removed} removals, {unopened} trees with a part that stays closed");
    assert!(removed > 2_000 && unopened > 5_000);
}

#[test]
fn a_changed_proof_opens_nothing() {
    let mut random = Random(2);
    for _ in 0..300 {
        let state: State = (0..random.below(8))
            .map(|_| (random.path(), random.value()))
            .collect();
        let mut whole = tree_of(&state);
        let key = random.path();
        let value = state.get(&key).map(|value| &value[..]);
        let proof = whole.prove(&key).unwrap();
        let mut changes = vec![
            proof[..proof.len() - 1].to_vec(),
            [&proof[..], &[0]].concat(),
        ];
        for at in 0..proof.len() {
            let mut changed = proof.clone();
            changed[at] ^= 1 << random.below(8);
            changes.push(changed);
        }
        // The deepest level one lower, or one level more with something there.
        let set = |at: &usize| proof[1 + at / 8] >> (7 - at % 8) & 1 == 1;
        if let Some(at) = (0..256).rev().find(set).filter(|at| *at < 255) {
            let mut changed = proof.clone();
            changed[1 + (at + 1) / 8] ^= 0x80 >> ((at + 1) % 8);
            let mut longer = changed.clone();
            longer.splice(33..33, [7; 32]);
            changed[1 + at / 8] ^= 0x80 >> (at % 8);
            changes.extend([changed, longer]);
        }
        // Neither from the root alone nor where the walk is open already.
        let mut opened = Tree::closed(whole.root());
        opened.open(&key, value, &proof).unwrap();
        for changed in changes {
            for mut tree in [Tree::closed(whole.root()), opened.clone()] {
                assert_eq!(tree.open(&key, value, &changed), Err(Invalid));
            }
        }
    }
}

mod vectors {
    use super::*;
    use serde_json::Value;

    fn bytes(value: &Value) -> Vec<u8> {
        let text = value.as_str().expect("hex");
        let digits = (0..text.len()).step_by(2);
        digits
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn hash(value: &Value) -> Hash {
        bytes(value).try_into().expect("32 bytes")
    }

    fn state(value: &Value) -> State {
        let entries = value.as_object().expect("a state").iter();
        entries
            .map(|(key, value)| (hash(&Value::from(key.as_str())), bytes(value)))
            .collect()
    }

    fn optional(value: &Value) -> Option<Vec<u8>> {
        (!value.is_null() && value != "EMPTY").then(|| bytes(value))
    }

    #[test]
    #[ignore = "needs the published vectors in SMT_VECTORS"]
    fn the_published_vectors_hold() {
        let path = std::env::var("SMT_VECTORS").expect("SMT_VECTORS names the file");
        let suite: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let (mut states, mut proofs, mut refused, mut diffs) = (0, 0, 0, 0);
        for vector in suite["vectors"].as_array().unwrap() {
            println!("{}", vector["id"]);
            if vector["resulting_state"].is_object() && vector["expected_root"].is_string() {
                let after = state(&vector["resulting_state"]);
                let expected = hash(&vector["expected_root"]);
                let mut tree = tree_of(&state(&vector["initial_state"]));
                for operation in vector["operations"].as_array().unwrap() {
                    let key = hash(&operation["key"]);
                    let value = ["value", "new_value"].map(|name| optional(&operation[name]));
                    let value = value.iter().flatten().next();
                    let removes = operation["op"] == "delete" || operation["new_value"] == "EMPTY";
                    assert_eq!(value.is_none(), removes);
                    tree.apply([(&key, value.map(|value| &value[..]))]).unwrap();
                }
                assert_eq!(tree.root(), expected);
                assert_eq!(tree_of(&after).root(), expected);
                assert_eq!(root_of(&after), expected);
                states += 1;
                for name in ["expected_inclusion_proof", "expected_non_inclusion_proof"] {
                    let given = &vector[name];
                    if given.is_object() {
                        let key = hash(&given["key"]);
                        let proof = bytes(&given["serialized"]);
                        assert_eq!(tree.prove(&key), Ok(proof.clone()));
                        let value = optional(&given["value"]);
                        assert_eq!(value.is_some(), given["present"] == true);
                        let mut opened = Tree::closed(expected);
                        opened.open(&key, value.as_deref(), &proof).unwrap();
                        proofs += 1;
                    }
                }
            }
            for given in vector["invalid_proofs"].as_array().into_iter().flatten() {
                let mut tree = Tree::closed(hash(&given["root"]));
                let (key, proof) = (hash(&given["key"]), bytes(&given["serialized"]));
                let value = optional(&given["value"]);
                let opened = tree.open(&key, value.as_deref(), &proof);
                assert_eq!(opened, Err(Invalid), "{}", given["reason"]);
                refused += 1;
            }
            let mut tree = Tree::default();
            for step in vector["diff_steps"].as_array().into_iter().flatten() {
                for entry in step["diff"].as_array().unwrap() {
                    let value = optional(&entry["new_value"]);
                    tree.apply([(&hash(&entry["key"]), value.as_deref())])
                        .unwrap();
                }
                let expected = hash(&step["incremental_root"]);
                assert_eq!(tree.root(), expected);
                assert_eq!(root_of(&state(&step["resulting_state"])), expected);
                diffs += 1;
            }
            if let Some(witnesses) = vector["witnesses"].as_array() {
                let mut tree = Tree::closed(hash(&vector["pre_state_root"]));
                for given in witnesses {
                    let value = optional(&given["value"]);
                    let proof = bytes(&given["proof"]);
                    tree.open(&hash(&given["key"]), value.as_deref(), &proof)
                        .unwrap();
                }
                let diff = vector["statediff"].as_array().unwrap().iter();
                let writes: Vec<(Hash, Option<Vec<u8>>)> = diff
                    .map(|entry| (hash(&entry["key"]), optional(&entry["new_value"])))
                    .collect();
                let writes = writes.iter().map(|(key, value)| (key, value.as_deref()));
                tree.apply(writes).unwrap();
                assert_eq!(tree.root(), hash(&vector["expected_post_state_root"]));
                diffs += 1;
            }
        }
        println!("{states} states, {proofs} proofs, {refused} refused, {diffs} from proofs");
        assert!(states >= 23 && proofs >= 25 && refused >= 10 && diffs == 6);
    }
}
