//! Calls that `record_calls.py` has made the pinned executor write down, and the state that each needs.

use std::format;
use std::path::Path;
use std::vec::Vec;

use sha3::{Digest, Sha3_256};
use state_tree::{Hash, Tree};

use crate::{path, run, writes, Call, Prepared, Prices, ABSENT};

/// How many other values the state holds.
const OTHERS: u32 = 100_000;

fn unhex(text: &str) -> Vec<u8> {
    let digits = (0..text.len()).step_by(2);
    digits
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
        .collect()
}

/// A call as the executor wrote it down.
pub struct Recorded {
    pub prices: Prices,
    pub contract: Hash,
    pub module: Vec<u8>,
    pub frame: Vec<u8>,
    pub budget: u64,
    /// What the interpreter's part of the call used, and what the receipt says.
    pub engine_gas: u64,
    pub gas: u64,
    pub result: Vec<u8>,
    /// Every value that the call needs, by its path.
    pub leaves: Vec<(Hash, Option<Vec<u8>>)>,
    pub quota: Option<Vec<u8>>,
}

impl Recorded {
    fn read(file: &Path) -> Self {
        let text = std::fs::read_to_string(file).expect("a recorded call");
        let lines: Vec<(&str, &str)> = text
            .lines()
            .filter_map(|line| line.split_once(' '))
            .collect();
        let field = |name: &str| lines.iter().find(|line| line.0 == name).map(|line| line.1);
        let bytes = |name: &str| unhex(field(name).expect("a field of bytes"));
        let number = |name: &str| {
            field(name)
                .expect("a number")
                .parse::<u64>()
                .expect("a number")
        };
        let leaves = lines.iter().filter(|line| line.0 == "leaf").map(|line| {
            let (path, value) = line.1.split_once(' ').expect("a path and a value");
            let value = (value != "-").then(|| unhex(value));
            (unhex(path).try_into().expect("a path"), value)
        });
        let module = format!(
            "{}.wasm",
            &field("code_hash").expect("the module's hash")[..16]
        );
        Self {
            prices: Prices {
                page: number("page"),
                read: number("read"),
                read_word: number("read_word"),
                witness: number("witness"),
            },
            contract: bytes("contract").try_into().expect("a contract's ID"),
            module: std::fs::read(file.with_file_name(module)).expect("the call's module"),
            frame: bytes("frame"),
            budget: number("budget"),
            engine_gas: number("engine_gas"),
            gas: number("gas"),
            result: bytes("result"),
            leaves: leaves.collect(),
            quota: field("quota").map(unhex),
        }
    }

    /// The state's root before the call and after it, and the proofs of what the call needs, among other values.
    pub fn state(&self, others: &Tree) -> (Hash, Hash, Vec<u8>) {
        let mut tree = others.clone();
        let there = self.leaves.iter().filter(|(_, value)| value.is_some());
        for (path, value) in there {
            tree.apply([(path, value.as_deref())])
                .expect("the whole tree");
        }
        let (before, mut proofs) = (tree.root(), Vec::new());
        for (path, value) in &self.leaves {
            proofs.extend(path);
            let proof = tree.prove(path).expect("a proof");
            for part in [value.as_ref(), Some(&proof)] {
                proofs.extend(part.map_or(ABSENT, |part| part.len() as u32).to_be_bytes());
                proofs.extend(part.into_iter().flatten());
            }
        }
        let mut changed = writes(&self.result, &self.contract);
        if let Some(quota) = &self.quota {
            changed.push((path(&self.contract, &[0, 5]), Some(quota)));
        }
        for (path, value) in changed {
            tree.apply([(&path, value)]).expect("the whole tree");
        }
        (before, tree.root(), proofs)
    }

    /// Runs the call again and compares what the executor has written down.
    pub fn replay(&self, prepared: &Prepared, before: Hash, after: Hash, proofs: &[u8]) {
        let call = Call {
            prices: self.prices,
            contract: self.contract,
            frame: &self.frame,
            budget: self.budget,
            proofs,
            quota: self.quota.as_deref(),
        };
        let again = run(prepared, before, &call);
        assert_eq!((again.gas, again.root), (self.engine_gas, after));
        assert_eq!(again.result, self.result);
    }
}

/// A state of so many other values.
pub fn others() -> Tree {
    let mut tree = Tree::default();
    for other in 0..OTHERS {
        let key: Hash = Sha3_256::digest(other.to_be_bytes()).into();
        tree.apply([(&key, Some(&other.to_be_bytes()[..]))])
            .expect("the whole tree");
    }
    tree.root();
    tree
}

/// The calls in a directory.
pub fn all(directory: &Path) -> Vec<Recorded> {
    let files = std::fs::read_dir(directory).expect("the directory with the calls");
    let files = files.map(|file| file.expect("a file").path());
    let calls = files.filter(|file| file.extension().is_some_and(|kind| kind == "call"));
    calls.map(|file| Recorded::read(&file)).collect()
}

/// The gas of the call that the contract's test gives this name.
pub fn named(log: &str, name: &str) -> u64 {
    let mut lines = log
        .lines()
        .filter_map(|line| line.trim().strip_prefix("GAS ")?.rsplit_once(": "));
    let found = lines
        .find(|line| line.0 == name)
        .unwrap_or_else(|| panic!("no call is named {name}"));
    found.1.parse().expect("the call's gas")
}
