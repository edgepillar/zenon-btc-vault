//! The light client's work in a domain's proof. The program knows only the root of the domain's state. Each input brings
//! headers, and a proof of every value that the client touches with them. The proof shows the root that the state had
//! and the one that the inputs lead to.
#![no_main]
sp1_zkvm::entrypoint!(main);

use btc_light_client::{LightClient, Momentum, Rules, Store};
use sha3::{Digest, Sha3_256};
use sp1_zkvm::io;
use state_tree::{Hash, Tree};
use std::collections::BTreeMap;
use vault_spv::Network;

/// The values that an input's proofs show, and what the client makes of them.
struct Shown(BTreeMap<Vec<u8>, Value>);

struct Value {
    path: Hash,
    now: Option<Vec<u8>>,
    written: bool,
}

impl Store for Shown {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get(key).expect("a proof of the value").now.clone()
    }

    fn set(&mut self, key: &[u8], value: Option<Vec<u8>>) {
        let shown = self.0.get_mut(key).expect("a proof of the value");
        shown.now = value;
        shown.written = true;
    }
}

/// Splits off a part that its length in four bytes precedes, or nothing for the greatest length.
fn part<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = bytes.split_first_chunk().expect("a length");
    let length = u32::from_be_bytes(*length);
    let (part, rest) = rest.split_at(if length == u32::MAX {
        0
    } else {
        length as usize
    });
    *bytes = rest;
    (length < u32::MAX).then_some(part)
}

fn main() {
    let rules = Rules {
        network: Network::Bitcoin,
        depth: io::read(),
        delay: io::read(),
        patience: io::read(),
    };
    let mut root: Hash = io::read_vec().try_into().expect("a root");
    io::commit_slice(&root);
    for _ in 0..io::read::<u32>() {
        let now = Momentum {
            height: io::read(),
            time: io::read(),
        };
        let parent = io::read_vec().try_into().expect("a hash");
        let (records, proofs) = (io::read_vec(), io::read_vec());
        let mut tree = Tree::closed(root);
        let mut shown = Shown(BTreeMap::new());
        let mut rest = &proofs[..];
        while !rest.is_empty() {
            let key = part(&mut rest).expect("a key");
            let (value, proof) = (part(&mut rest), part(&mut rest).expect("a proof"));
            let path = Sha3_256::digest(key).into();
            tree.open(&path, value, proof)
                .expect("a proof of the value");
            let value = Value {
                path,
                now: value.map(<[u8]>::to_vec),
                written: false,
            };
            shown.0.insert(key.to_vec(), value);
        }
        let mut client = LightClient::open(rules, shown).expect("a client");
        let taken = client.relay(&parent, &records, now);
        taken.expect("headers that the client takes");
        let values = client.store().0.values();
        let writes = values.filter(|value| value.written);
        let writes = writes.map(|value| (&value.path, value.now.as_deref()));
        tree.apply(writes)
            .expect("proofs of what the client writes");
        root = tree.root();
    }
    io::commit_slice(&root);
}
