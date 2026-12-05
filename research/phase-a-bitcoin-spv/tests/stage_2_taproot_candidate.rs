//! Bitcoin-side derivation for the candidate built from the listed v5 widths.

use bitcoin::hashes::Hash;
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Parity, Secp256k1, XOnlyPublicKey};
use bitcoin::taproot::{TapNodeHash, TapTweakHash};
use bitcoin::ScriptBuf;

const VECTOR: &str = include_str!("stage_2_taproot_candidate.txt");

fn field(label: &str) -> &'static str {
    VECTOR
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(key, value)| (key == label).then_some(value))
        .expect("candidate vector field")
}

#[test]
fn derives_candidate_taproot_output() {
    let secp = Secp256k1::verification_only();
    let key: XOnlyPublicKey = field("internal_key").parse().expect("x-only internal key");
    // Use the SHA3 digest bytes as the 32-byte suffix in the BIP341 tweak.
    let root: TapNodeHash = field("sha3_256").parse().expect("checkpoint digest bytes");
    let tweak = TapTweakHash::from_key_and_tweak(key, Some(root));
    let (output, parity) = key.tap_tweak(&secp, Some(root));
    let script = ScriptBuf::new_p2tr(&secp, key, Some(root));

    assert_eq!(tweak.to_string(), field("tap_tweak"));
    assert_eq!(output.to_x_only_public_key().to_string(), field("output_key"));
    assert_eq!(
        match parity {
            Parity::Even => "even",
            Parity::Odd => "odd",
        },
        field("output_parity")
    );
    assert_eq!(script.to_hex_string(), field("script_pubkey"));

    let mut changed = root.to_byte_array();
    changed[31] ^= 1;
    assert_ne!(
        script,
        ScriptBuf::new_p2tr(&secp, key, Some(TapNodeHash::from_byte_array(changed)))
    );
    assert_ne!(script, ScriptBuf::new_p2tr(&secp, key, None));
}
