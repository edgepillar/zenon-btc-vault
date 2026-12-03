use ark_bn254::{Bn254, Fr};
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use ark_snark::SNARK;
use std::io::{self, Read};

const KEY_BYTES: usize = 360;
const PROOF_BYTES: usize = 128;
const INPUT_BYTES: usize = 96;
const PACKET_BYTES: usize = KEY_BYTES + PROOF_BYTES + INPUT_BYTES;

fn decode<T: CanonicalDeserialize>(mut input: &[u8]) -> T {
    let value = T::deserialize_compressed(&mut input).expect("invalid compressed Arkworks input");
    assert!(input.is_empty(), "unexpected Arkworks trailing bytes");
    value
}

fn main() {
    // The archive reader checks the registered key and statement before this algebraic check.
    let mut packet = Vec::with_capacity(PACKET_BYTES + 1);
    io::stdin()
        .lock()
        .take((PACKET_BYTES + 1) as u64)
        .read_to_end(&mut packet)
        .expect("cannot read the projected profile");
    assert_eq!(packet.len(), PACKET_BYTES, "unexpected profile packet size");
    let (key_bytes, remainder) = packet.split_at(KEY_BYTES);
    let (proof_bytes, input_bytes) = remainder.split_at(PROOF_BYTES);
    let key: VerifyingKey<Bn254> = decode(key_bytes);
    let proof: Proof<Bn254> = decode(proof_bytes);
    let inputs: [Fr; 3] = decode(input_bytes);
    assert_eq!(key.gamma_abc_g1.len(), inputs.len() + 1);
    assert!(Groth16::<Bn254>::verify(&key, &inputs, &proof).expect("Groth16 verification failed"));
    println!("ARKWORKS_PROJECTED_PROOF_VERIFIED");
}
