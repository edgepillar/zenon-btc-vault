//! The light client's work in a domain's proof: it takes some inputs with headers, and the proof shows its root and the
//! tip of the best chain. A runtime would read the client's state piece by piece from the domain's, with a proof of
//! each piece, which this leaves out.
#![no_main]
sp1_zkvm::entrypoint!(main);

use btc_light_client::{LightClient, Momentum, Rules};
use sp1_zkvm::io;
use vault_spv::{ChainPoint, Network};

fn main() {
    let rules = Rules {
        network: Network::Bitcoin,
        depth: io::read(),
        delay: io::read(),
        patience: io::read(),
    };
    let root: [u8; 80] = io::read_vec().try_into().expect("a chain point");
    let root = ChainPoint::from_bytes(&root);
    let mut client = LightClient::new(rules, root, io::read(), io::read());
    for _ in 0..io::read::<u32>() {
        let now = Momentum {
            height: io::read(),
            time: io::read(),
        };
        let parent = io::read();
        let taken = client.relay(&parent, &io::read_vec(), now);
        taken.expect("headers that the client takes");
    }
    io::commit_slice(&client.root().to_bytes());
    io::commit_slice(&client.tip().to_bytes());
}
