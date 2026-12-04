use ark_bn254::{Bn254, Fr};
use ark_ec::{AffineRepr, CurveGroup, pairing::Pairing};
use ark_ff::PrimeField;
use ark_groth16::{Groth16, Proof, VerifyingKey, prepare_verifying_key};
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

fn check_babe_equation(key: &VerifyingKey<Bn254>, proof: &Proof<Bn254>, inputs: [Fr; 3]) {
    let prepared = prepare_verifying_key(key);
    let native_input = Groth16::<Bn254>::prepare_inputs(&prepared, &inputs)
        .expect("cannot prepare the archived Groth16 inputs");

    // The archive pins slots 0 and 2. The journal supplies slot 1.
    let bases = &key.gamma_abc_g1;
    let fixed = bases[0].into_group()
        + bases[1].mul_bigint(inputs[0].into_bigint())
        + bases[3].mul_bigint(inputs[2].into_bigint());
    let full = fixed + bases[2].mul_bigint(inputs[1].into_bigint());
    assert_eq!(full, native_input, "the projected input point must match Arkworks");

    // BABE Section 4 uses the Groth16 target Y = e(alpha, beta) + e(X, gamma).
    // Compute its fixed and journal terms independently for the pinned slots.
    let alpha_beta = Bn254::pairing(key.alpha_g1, key.beta_g2);
    let fixed_target = alpha_beta + &Bn254::pairing(fixed.into_affine(), key.gamma_g2);
    let journal_target = Bn254::pairing(bases[2], key.gamma_g2);
    let target = |journal: Fr| fixed_target + &(journal_target * journal);
    let registered_target = target(inputs[1]);
    assert_eq!(
        registered_target,
        alpha_beta + &Bn254::pairing(native_input.into_affine(), key.gamma_g2),
        "the split terms must give the same Groth16 target"
    );

    let c_delta = Bn254::pairing(proof.c, key.delta_g2);
    let witness = Bn254::pairing(proof.a, proof.b) - &c_delta;
    assert_eq!(witness, registered_target, "the archived proof must satisfy the public equation");

    let mut changed_journal = inputs;
    changed_journal[1] += Fr::from(1u64);
    assert_ne!(witness, target(changed_journal[1]), "the equation must reject a changed journal");
    assert!(!Groth16::<Bn254>::verify(key, &changed_journal, proof).unwrap());

    let mut changed_proof = proof.clone();
    changed_proof.a = (-proof.a.into_group()).into_affine();
    let changed_witness = Bn254::pairing(changed_proof.a, proof.b) - &c_delta;
    assert_ne!(changed_witness, registered_target, "the equation must reject a changed proof A");
    assert!(!Groth16::<Bn254>::verify(key, &inputs, &changed_proof).unwrap());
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
    check_babe_equation(&key, &proof, inputs);
    println!("ARKWORKS_PROJECTED_PROOF_VERIFIED");
    println!("BABE_PUBLIC_PAIRING_EQUATION_VERIFIED changed_journal=rejected changed_proof_a=rejected");
}
