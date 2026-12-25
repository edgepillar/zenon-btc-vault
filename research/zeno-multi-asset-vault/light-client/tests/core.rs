//! Compares the client with Bitcoin Core over a random tree of blocks. The
//! node's answers come from `tests/regtest_light_client_core.py` at the root of
//! this repository, whose first lines say what they look like.
//!
//! `CORE_ANSWERS=<file> cargo test --release --test core -- --ignored`

mod common;

use std::collections::{BTreeMap, HashMap};

use btc_light_client::{Depth, Hash, LightClient, Momentum, Refusal, Rules};
use common::{header_hash, Kept, Random};
use vault_spv::{compact_header, ChainPoint, Error, Network, ANCESTOR_TIMES};

/// No branch of the script leaves the best chain below the root.
const RULES: Rules = Rules {
    network: Network::Regtest,
    depth: 30,
    delay: 60,
    patience: 20,
    steps: 8,
    kept: 1,
};

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    core::array::from_fn(|index| u8::from_str_radix(&hex[2 * index..][..2], 16).unwrap())
}

/// What the client must say where Bitcoin Core gives this answer.
fn expected(answer: &str) -> Result<(), Refusal> {
    match answer {
        // The client takes a block that it has already as well.
        "accepted" | "inconclusive" | "duplicate" | "duplicate-inconclusive" => Ok(()),
        "prev-blk-not-found" => Err(Refusal::UnknownParent),
        "high-hash" => Err(Refusal::Headers(Error::InsufficientProofOfWork)),
        "time-too-old" => Err(Refusal::TimeTooOld),
        "time-too-new" => Err(Refusal::TimeTooNew),
        version if version.starts_with("bad-version(") => Err(Refusal::VersionTooOld),
        other => panic!("no such answer: {other}"),
    }
}

/// The chain that Bitcoin Core keeps, and the headers it accepted with their
/// heights.
struct Core {
    headers: HashMap<Hash, (u32, [u8; 80])>,
    best: Vec<Hash>,
}

impl Core {
    /// Follows the node to its best block. Returns whether that dropped any.
    fn follow(&mut self, best: Hash) -> bool {
        let mut new = vec![best];
        while !self.best.contains(new.last().unwrap()) {
            let (_, header) = &self.headers[new.last().unwrap()];
            new.push(header[4..36].try_into().unwrap());
        }
        let fork = new.pop().unwrap();
        let kept = self.best.iter().rposition(|hash| *hash == fork).unwrap() + 1;
        let dropped = kept < self.best.len();
        self.best.truncate(kept);
        self.best.extend(new.iter().rev());
        dropped
    }

    /// Relays the part of the best chain that a client lacks, in one input.
    fn catch_up(&self, client: &mut LightClient<Kept>, now: Momentum) {
        let holds = |place: &usize| client.hash_at(*place as u32) == Some(self.best[*place]);
        let fork = (0..self.best.len()).rev().find(holds).unwrap();
        let headers = self.best[fork + 1..]
            .iter()
            .map(|hash| &self.headers[hash].1);
        let records: Vec<u8> = headers.flat_map(compact_header).collect();
        client
            .relay(fork as u32, &self.best[fork], &records, now)
            .unwrap();
    }

    fn agree(&self, client: &LightClient<Kept>) {
        assert_eq!(client.tip().hash, *self.best.last().unwrap());
        for (height, hash) in self.best.iter().enumerate() {
            assert_eq!(client.hash_at(height as u32), Some(*hash));
        }
        assert_eq!(client.hash_at(self.best.len() as u32), None);
    }
}

fn client(now: Momentum) -> LightClient<Kept> {
    let genesis = ChainPoint::genesis(Network::Regtest);
    let below = [genesis.time; ANCESTOR_TIMES];
    LightClient::new(RULES, genesis, below, now.height, Kept::default())
}

#[test]
#[ignore = "needs the answers of a node"]
fn the_client_agrees_with_bitcoin_core() {
    let file = std::env::var("CORE_ANSWERS").expect("a file with the node's answers");
    let text = std::fs::read_to_string(file).unwrap();
    let mut random = Random::new(1);
    let genesis = ChainPoint::genesis(Network::Regtest);
    let mut core = Core {
        headers: HashMap::new(),
        best: vec![genesis.hash],
    };
    let start = Momentum {
        height: u64::from(genesis.time) / 10,
        time: u64::from(genesis.time),
    };
    // One client gets every block, as the node does. Another one hears only now
    // and then, and then gets the whole best chain that it lacks.
    let (mut client, mut late) = (client(start), client(start));
    let mut seen = BTreeMap::<String, usize>::new();
    let (mut dropped, mut asked, mut caught_up) = (0, [0; 2], 0);
    for line in text.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words[..] {
            ["core", version] => println!("{version}"),
            ["block", time, header, answer, best] => {
                let time = time.parse().unwrap();
                let now = Momentum {
                    height: time / 10,
                    time,
                };
                let header: [u8; 80] = bytes(header);
                let hash = header_hash(&header);
                let parent = header[4..36].try_into().unwrap();
                // A parent that the node refused has no height.
                let place = core.headers.get(&parent).map_or(0, |(height, _)| *height);
                let said = client.relay(place, &parent, &compact_header(&header), now);
                assert_eq!(said, expected(answer), "{line}");
                if said.is_ok() {
                    core.headers.insert(hash, (place + 1, header));
                }
                dropped += usize::from(core.follow(bytes(best)));
                core.agree(&client);
                let kind = match answer.starts_with("duplicate") {
                    true => "Known".into(),
                    false => format!("{said:?}"),
                };
                *seen.entry(kind).or_default() += 1;
                if random.below(12) == 0 && late.tip().hash != client.tip().hash {
                    core.catch_up(&mut late, now);
                    core.agree(&late);
                    caught_up += 1;
                }
            }
            ["confirmations", hash, number] => {
                let hash: Hash = bytes(hash);
                let place = core.best.iter().rposition(|known| *known == hash);
                asked[usize::from(place.is_some())] += 1;
                let Some(height) = place.map(|height| height as u32) else {
                    assert_eq!(number, "-1");
                    continue;
                };
                let number: u32 = number.parse().unwrap();
                let depth = client.deep_for(height, number);
                assert!(depth.is_some(), "{line}");
                // One more would be too deep, unless the block is final.
                match client.deep_for(height, number + 1) {
                    None => assert!(matches!(depth, Some(Depth::For(_)))),
                    more => assert_eq!(more, Some(Depth::Final)),
                }
            }
            _ => panic!("no such line: {line}"),
        }
    }
    let root = client.root().height;
    println!("{seen:?}\nroot {root}, tip {}", client.tip().height);
    println!("{dropped} reorganizations, {caught_up} times late, {asked:?} questions");
    // The node took blocks, had some already and refused some for each of the
    // client's reasons.
    assert_eq!(seen.len(), 7);
    assert!(dropped > 20 && caught_up > 50);
    assert!(root > 0 && asked[0] > 100 && asked[1] > 100);
}
