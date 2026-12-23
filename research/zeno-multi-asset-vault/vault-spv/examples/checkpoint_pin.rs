//! Prints what a mainnet deployment of the vault pins for its first
//! checkpoint, the last of the real headers in a file, as the constants that
//! it changes in `contract-spv/src/lib.rs`.
//!
//!     cargo run --example checkpoint_pin -- <headers> <first height> <chain work>
//!
//! The headers, 80 bytes each, have to reach back to the first block of the
//! checkpoint's difficulty period and to its tenth ancestor. They do not
//! prove their height or the checkpoint's chain work, 64 hex digits, which a
//! node reports.

use vault_spv::{CheckpointPin, Network, U256};

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [headers, first, work] = &arguments[..] else {
        panic!("expected the headers' file, the first one's height and the chain work");
    };
    let bytes = std::fs::read(headers).expect("the headers' file");
    let (headers, rest) = bytes.as_chunks::<80>();
    assert!(rest.is_empty(), "the file ends within a header");
    let first = first.parse().expect("the first header's height");
    assert_eq!(work.len(), 64, "the chain work takes 64 hex digits");
    let mut chain_work = [0; 32];
    for (byte, digits) in chain_work.iter_mut().zip(work.as_bytes().chunks(2)) {
        let digits = std::str::from_utf8(digits).expect("hex digits");
        *byte = u8::from_str_radix(digits, 16).expect("hex digits");
    }
    let chain_work = U256::from_be_bytes(chain_work);
    let pin = CheckpointPin::derive(Network::Bitcoin, first, headers, chain_work)
        .expect("headers that make a pin");
    println!("const NETWORK: Network = Network::Bitcoin;");
    println!("const CHECKPOINT: [u8; 80] = {:?};", pin.point.to_bytes());
    println!(
        "const CHECKPOINT_ANCESTOR_TIMES: [u32; ANCESTORS] = {:?};",
        pin.ancestor_times
    );
    println!("const CHECKPOINT_FLOOR: u32 = {};", pin.floor);
}
